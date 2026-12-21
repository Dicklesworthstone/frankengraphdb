//! Durable standing-query subscriptions with authenticated dual-slot checkpoints,
//! deterministic operator-state reconstruction, monotone/idempotent ACKs,
//! bounded replay retention, and fail-closed replacement-baseline refusals
//! (`Dicklesworthstone/frankengraphdb#7`).

mod codec;
mod store;

use super::{
    NativeSubscription, NativeSubscriptionSetup, StandingQueryError, StandingQueryFailure,
    SubscribeError, SubscriptionBatch, SubscriptionError, SubscriptionReceipt,
};
use crate::{
    Database, DeltaReplayError, PreparedNativeRead, QueryValue, ReadError, chain_commitment_at,
    empty_delta_window_at,
};
use asupersync::fs::Vfs;
use fgdb_delta_types::{DeltaRow, LimbLimit, LogicalDeltaBatch, SchemaEpoch, ZSet};
use fgdb_gql::{GqlParameters, GqlQueryPolicy, GraphSymbolResolver};
use fgdb_types::ids::ObjectId;
use fgdb_types::{CommitCx, CommitSeq, QueryCx};
use fgdb_warden::PlannerPredicates;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;

const LIMBS: LimbLimit = LimbLimit::new(4);
const DEFAULT_MAX_TICKS: usize = 1024;
const DEFAULT_MAX_ROWS: usize = 100_000;
const DEFAULT_MAX_PAYLOAD_UNITS: usize = 1 << 22;
const DEFAULT_MAX_CHECKPOINT_BYTES: usize = 16 << 20;
const MAX_SUBSCRIPTION_ID_BYTES: usize = 128;

/// Bounded retention and checkpoint limits for one durable standing subscription.
///
/// All four limits must be nonzero. Replay state is bounded in retained ticks,
/// changed support rows, and logical payload units; on-disk checkpoint slots
/// are bounded by `max_checkpoint_bytes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DurableRetentionPolicy {
    pub max_ticks: usize,
    pub max_rows: usize,
    pub max_payload_units: usize,
    pub max_checkpoint_bytes: usize,
}

impl Default for DurableRetentionPolicy {
    fn default() -> Self {
        Self {
            max_ticks: DEFAULT_MAX_TICKS,
            max_rows: DEFAULT_MAX_ROWS,
            max_payload_units: DEFAULT_MAX_PAYLOAD_UNITS,
            max_checkpoint_bytes: DEFAULT_MAX_CHECKPOINT_BYTES,
        }
    }
}

impl DurableRetentionPolicy {
    #[must_use]
    pub const fn new(
        max_ticks: usize,
        max_rows: usize,
        max_payload_units: usize,
        max_checkpoint_bytes: usize,
    ) -> Self {
        Self {
            max_ticks,
            max_rows,
            max_payload_units,
            max_checkpoint_bytes,
        }
    }

    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.max_ticks != 0
            && self.max_rows != 0
            && self.max_payload_units != 0
            && self.max_checkpoint_bytes >= 512
    }

    #[must_use]
    pub const fn as_replay_limits(&self) -> [usize; 3] {
        [self.max_ticks, self.max_rows, self.max_payload_units]
    }
}

/// Configuration for registering or resuming one durable standing subscription.
#[derive(Clone, Debug)]
pub struct DurableSubscriptionConfig {
    /// Stable caller-chosen subscription identifier (`1..=128` bytes of
    /// `[A-Za-z0-9_.-]`).
    pub subscription_id: String,
    /// Per-node maintenance policy installed on the circuit and replay sink.
    pub maintenance: GqlQueryPolicy,
    /// Delivery policy for baseline/delta extraction.
    pub delivery: GqlQueryPolicy,
    /// Bounded replay retention and checkpoint byte ceiling.
    pub retention: DurableRetentionPolicy,
    /// Optional authority commitment (e.g. policy epoch + namespace digest).
    /// Direct embedded callers may leave this zeroed; served hosts bind the
    /// served database's authority commitment so policy-epoch bumps fail closed.
    pub authority_commitment: [u8; 32],
}

impl DurableSubscriptionConfig {
    #[must_use]
    pub fn new(
        subscription_id: impl Into<String>,
        maintenance: GqlQueryPolicy,
        delivery: GqlQueryPolicy,
    ) -> Self {
        Self {
            subscription_id: subscription_id.into(),
            maintenance,
            delivery,
            retention: DurableRetentionPolicy::default(),
            authority_commitment: [0u8; 32],
        }
    }

    #[must_use]
    pub fn with_retention(mut self, retention: DurableRetentionPolicy) -> Self {
        self.retention = retention;
        self
    }

    #[must_use]
    pub fn with_authority_commitment(mut self, commitment: [u8; 32]) -> Self {
        self.authority_commitment = commitment;
        self
    }
}

pub(crate) fn validate_subscription_id(id: &str) -> Result<(), DurableSubscriptionError> {
    if id.is_empty()
        || id.len() > MAX_SUBSCRIPTION_ID_BYTES
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
    {
        return Err(DurableSubscriptionError::InvalidSubscriptionId);
    }
    Ok(())
}

/// Authenticated, opaque resume token minted at durable subscription creation
/// and after every durable acknowledgement.
///
/// Carries a BLAKE3 keyed MAC binding the database namespace, subscription id,
/// subscription generation, checkpoint generation, query identity, authorization
/// scope, schema epoch, and acknowledged progress. Tampering, truncation, or
/// presenting a superseded generation fails closed on resume.
#[derive(Clone, PartialEq, Eq)]
pub struct DurableResumeToken {
    raw: Vec<u8>,
    fields: codec::TokenFields,
}

impl core::fmt::Debug for DurableResumeToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DurableResumeToken")
            .field(
                "subscription_generation",
                &self.fields.subscription_generation,
            )
            .field("checkpoint_generation", &self.fields.checkpoint_generation)
            .field(
                "acknowledged_visible_seq",
                &self
                    .fields
                    .acknowledged_physical_seq
                    .map(|_| self.fields.acknowledged_visible_seq),
            )
            .field("acknowledged_serial", &self.fields.acknowledged_serial)
            .field("schema_epoch", &self.fields.schema_epoch)
            .field("mac", &"[REDACTED]")
            .finish()
    }
}

impl DurableResumeToken {
    fn mint(keys: &crate::DatabaseKeys, record: &codec::CheckpointRecord) -> Self {
        let fields = codec::TokenFields::from_checkpoint(record);
        let raw = fields.encode(keys);
        Self { raw, fields }
    }

    /// Encode this resume token as canonical authenticated bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.raw.clone()
    }

    /// Decode raw token bytes without checking the database MAC yet.
    /// Full cryptographic verification occurs during `resume_durable`.
    pub fn decode(bytes: &[u8]) -> Result<Self, DurableSubscriptionError> {
        let (fields, _) = codec::TokenFields::decode_unverified(bytes)
            .map_err(DurableSubscriptionError::Codec)?;
        Ok(Self {
            raw: bytes.to_vec(),
            fields,
        })
    }

    /// Encode this token as lowercase hex text.
    #[must_use]
    pub fn to_hex(&self) -> String {
        let mut hex = String::with_capacity(self.raw.len() * 2);
        for byte in &self.raw {
            use core::fmt::Write as _;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        hex
    }

    /// Decode a token from hex text.
    pub fn from_hex(hex: &str) -> Result<Self, DurableSubscriptionError> {
        let trimmed = hex.trim();
        if trimmed.len() != codec::TOKEN_ENCODED_BYTES * 2
            || !trimmed.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(DurableSubscriptionError::Codec(
                "invalid hex durable resume token".to_owned(),
            ));
        }
        let digit = |byte: u8| -> Result<u8, DurableSubscriptionError> {
            match byte {
                b'0'..=b'9' => Ok(byte - b'0'),
                b'a'..=b'f' => Ok(byte - b'a' + 10),
                b'A'..=b'F' => Ok(byte - b'A' + 10),
                _ => Err(DurableSubscriptionError::Codec(
                    "invalid hex durable resume token".to_owned(),
                )),
            }
        };
        let mut raw = Vec::with_capacity(codec::TOKEN_ENCODED_BYTES);
        for &[hi, lo] in trimmed.as_bytes().as_chunks::<2>().0 {
            raw.push((digit(hi)? << 4) | digit(lo)?);
        }
        Self::decode(&raw)
    }

    #[must_use]
    pub const fn subscription_generation(&self) -> u64 {
        self.fields.subscription_generation
    }

    #[must_use]
    pub const fn checkpoint_generation(&self) -> u64 {
        self.fields.checkpoint_generation
    }

    #[must_use]
    pub fn acknowledged_frontier(&self) -> Option<CommitSeq> {
        self.fields
            .acknowledged_physical_seq
            .map(|_| self.fields.acknowledged_visible_seq)
    }

    #[must_use]
    pub const fn acknowledged_serial(&self) -> u64 {
        self.fields.acknowledged_serial
    }

    #[must_use]
    pub const fn schema_epoch(&self) -> SchemaEpoch {
        self.fields.schema_epoch
    }
}

/// Specific reason continuity could not be proven and a fresh replacement
/// baseline is required before serving any further updates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContinuityRefusalReason {
    /// No durable checkpoint exists for this subscription id.
    CheckpointMissing,
    /// A published checkpoint or retention-floor slot failed BLAKE3 MAC,
    /// length, magic, or structural validation (corrupted or torn file).
    CorruptedCheckpoint { detail: String },
    /// The supplied resume token failed BLAKE3 MAC authentication, was
    /// malformed, or belonged to another database/subscription.
    InvalidResumeToken,
    /// The resume token's subscription generation, checkpoint generation, or
    /// acknowledged progress disagrees with the authoritative durable slot.
    StaleResumeToken {
        token_subscription_generation: u64,
        current_subscription_generation: u64,
        token_checkpoint_generation: u64,
        current_checkpoint_generation: u64,
        token_acknowledged_serial: u64,
        current_acknowledged_serial: u64,
    },
    /// Query text, bound plan, symbol bindings, columns, or parameters changed.
    QueryIdentityChanged,
    /// Capability graph scope, rights, branch, or authority policy epoch changed.
    AuthorizationChanged,
    /// Database schema catalog epoch or catalog root changed.
    SchemaEpochChanged {
        expected: SchemaEpoch,
        observed: SchemaEpoch,
    },
    /// Committed history was compacted or retired past the acknowledged cut.
    HistoryCompacted {
        acknowledged_seq: CommitSeq,
        retention_floor: CommitSeq,
        head_seq: CommitSeq,
    },
    /// Unacknowledged backlog exceeded bounded replay retention limits.
    RetentionLimitExceeded {
        acknowledged_seq: CommitSeq,
        retained_after: CommitSeq,
        head_seq: CommitSeq,
        max_ticks: usize,
    },
    /// Checkpoint cut lies ahead of Chronicle's committed head or its chain
    /// commitment disagrees with Chronicle's marker chain.
    HistoryDiverged {
        checkpoint_seq: CommitSeq,
        head_seq: CommitSeq,
    },
    /// Deterministically reconstructed operator state disagreed with the
    /// authenticated operator-state digest persisted at the checkpoint cut.
    OperatorStateMismatch { cut: CommitSeq },
}

impl core::fmt::Display for ContinuityRefusalReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::CheckpointMissing => f.write_str("durable subscription checkpoint not found"),
            Self::CorruptedCheckpoint { detail } => {
                write!(f, "durable subscription checkpoint corrupted: {detail}")
            }
            Self::InvalidResumeToken => {
                f.write_str("durable resume token failed authentication or binding checks")
            }
            Self::StaleResumeToken {
                token_subscription_generation,
                current_subscription_generation,
                token_checkpoint_generation,
                current_checkpoint_generation,
                token_acknowledged_serial,
                current_acknowledged_serial,
            } => write!(
                f,
                "stale durable resume token (gen {token_subscription_generation}/{token_checkpoint_generation} serial {token_acknowledged_serial}, current {current_subscription_generation}/{current_checkpoint_generation} serial {current_acknowledged_serial})"
            ),
            Self::QueryIdentityChanged => {
                f.write_str("standing query definition, parameters, or symbol bindings changed")
            }
            Self::AuthorizationChanged => {
                f.write_str("authorization scope, rights, or policy epoch changed")
            }
            Self::SchemaEpochChanged { expected, observed } => write!(
                f,
                "schema epoch changed from {} to {}",
                expected.0, observed.0
            ),
            Self::HistoryCompacted {
                acknowledged_seq,
                retention_floor,
                head_seq,
            } => write!(
                f,
                "committed history compacted past acknowledged cut {} (retention floor {}, head {})",
                acknowledged_seq.0, retention_floor.0, head_seq.0
            ),
            Self::RetentionLimitExceeded {
                acknowledged_seq,
                retained_after,
                head_seq,
                max_ticks,
            } => write!(
                f,
                "replay retention exceeded for acknowledged cut {} (retained after {}, head {}, max_ticks {max_ticks})",
                acknowledged_seq.0, retained_after.0, head_seq.0
            ),
            Self::HistoryDiverged {
                checkpoint_seq,
                head_seq,
            } => write!(
                f,
                "checkpoint cut {} disagrees with Chronicle history at head {}",
                checkpoint_seq.0, head_seq.0
            ),
            Self::OperatorStateMismatch { cut } => write!(
                f,
                "reconstructed operator state at cut {} disagreed with checkpoint digest",
                cut.0
            ),
        }
    }
}

/// Typed fail-closed refusal demanding an explicit replacement baseline before
/// serving any further subscription updates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplacementBaselineRequired {
    pub subscription_id: String,
    pub reason: ContinuityRefusalReason,
    pub last_acknowledged_frontier: Option<CommitSeq>,
    pub current_generation: Option<u64>,
}

impl core::fmt::Display for ReplacementBaselineRequired {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "replacement baseline required for subscription {:?}: {}",
            self.subscription_id, self.reason
        )
    }
}

impl core::error::Error for ReplacementBaselineRequired {}

#[derive(Debug)]
pub enum DurableSubscriptionError {
    InvalidSubscriptionId,
    InvalidRetentionPolicy,
    CheckpointTooLarge { limit: usize, observed: usize },
    ReplacementBaselineRequired(ReplacementBaselineRequired),
    Subscription(SubscriptionError),
    Subscribe(SubscribeError),
    Read(ReadError),
    Io(std::io::Error),
    Interrupted(Box<asupersync::error::Error>),
    Replay(Box<DeltaReplayError>),
    Codec(String),
}

impl DurableSubscriptionError {
    #[must_use]
    pub fn replacement_baseline_required(&self) -> Option<&ReplacementBaselineRequired> {
        match self {
            Self::ReplacementBaselineRequired(req) => Some(req),
            _ => None,
        }
    }
}

impl core::fmt::Display for DurableSubscriptionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidSubscriptionId => {
                f.write_str("subscription id must be 1..=128 bytes of [A-Za-z0-9_.-]")
            }
            Self::InvalidRetentionPolicy => {
                f.write_str("durable retention policy requires nonzero limits")
            }
            Self::CheckpointTooLarge { limit, observed } => write!(
                f,
                "durable subscription checkpoint size {observed} exceeds limit {limit}"
            ),
            Self::ReplacementBaselineRequired(req) => req.fmt(f),
            Self::Subscription(error) => error.fmt(f),
            Self::Subscribe(error) => error.fmt(f),
            Self::Read(error) => error.fmt(f),
            Self::Io(error) => error.fmt(f),
            Self::Interrupted(error) => error.fmt(f),
            Self::Replay(error) => error.fmt(f),
            Self::Codec(error) => f.write_str(error),
        }
    }
}

impl core::error::Error for DurableSubscriptionError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::ReplacementBaselineRequired(req) => Some(req),
            Self::Subscription(error) => Some(error),
            Self::Subscribe(error) => Some(error),
            Self::Read(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Interrupted(error) => Some(error.as_ref()),
            Self::Replay(error) => Some(error.as_ref()),
            Self::InvalidSubscriptionId
            | Self::InvalidRetentionPolicy
            | Self::CheckpointTooLarge { .. }
            | Self::Codec(_) => None,
        }
    }
}

impl From<SubscriptionError> for DurableSubscriptionError {
    fn from(error: SubscriptionError) -> Self {
        Self::Subscription(error)
    }
}

impl From<StandingQueryError> for DurableSubscriptionError {
    fn from(error: StandingQueryError) -> Self {
        Self::Subscription(error.into())
    }
}

impl From<SubscribeError> for DurableSubscriptionError {
    fn from(error: SubscribeError) -> Self {
        Self::Subscribe(error)
    }
}

impl From<ReadError> for DurableSubscriptionError {
    fn from(error: ReadError) -> Self {
        Self::Read(error)
    }
}

impl From<DeltaReplayError> for DurableSubscriptionError {
    fn from(error: DeltaReplayError) -> Self {
        match error {
            DeltaReplayError::Interrupted(error) => Self::Interrupted(error),
            other => Self::Replay(Box::new(other)),
        }
    }
}

/// Receipt returned after an acknowledgement is durably persisted to disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DurableAckReceipt {
    pub frontier: CommitSeq,
    pub physical_frontier: CommitSeq,
    pub serial: u64,
    pub checkpoint_generation: u64,
    pub subscription_generation: u64,
    pub resume_token: DurableResumeToken,
    /// True when this call was an idempotent retry of the already-persisted
    /// last acknowledgement.
    pub duplicate: bool,
}

/// Live retention and backpressure diagnostics for a durable subscription.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DurableBackpressureStatus {
    pub acknowledged_frontier: Option<CommitSeq>,
    pub current_frontier: CommitSeq,
    pub retained_after: CommitSeq,
    pub unacknowledged_ticks: u64,
    pub retained_ticks: usize,
    pub max_ticks: usize,
    pub retained_rows: usize,
    pub max_rows: usize,
    pub retained_payload_units: usize,
    pub max_payload_units: usize,
    pub pending_unacknowledged_frame: bool,
    pub backpressure_active: bool,
    pub continuity_evicted: bool,
}

#[derive(Clone)]
struct LastDurableAck {
    serial: u64,
    frontier: CommitSeq,
    physical_frontier: CommitSeq,
    checkpoint_generation: u64,
    resume_token: DurableResumeToken,
}

/// A live standing-query subscription backed by crash-safe dual-slot BLAKE3
/// authenticated checkpoints on disk.
///
/// Only explicit calls to [`Self::acknowledge_durable`] advance the durable
/// checkpoint on disk (and only after atomic staged `sync_all` + `rename` +
/// directory sync succeed). Process loss before commit, after commit before
/// delivery, after delivery before ACK, or after ACK resumes deterministically
/// without lost events or false durable acknowledgements.
pub struct DurableSubscription {
    subscription_id: String,
    consumer: NativeSubscription,
    columns: Vec<String>,
    statement: String,
    parameters_canonical: Vec<u8>,
    query_identity_digest: [u8; 32],
    auth_scope_digest: [u8; 32],
    source_identity_hash: [u8; 32],
    schema_epoch: SchemaEpoch,
    catalog_root: Option<ObjectId>,
    subscription_generation: u64,
    checkpoint_generation: u64,
    maintenance_policy: GqlQueryPolicy,
    delivery_policy: GqlQueryPolicy,
    retention: DurableRetentionPolicy,
    acknowledged_physical: Option<CommitSeq>,
    acknowledged_bag: Option<ZSet<Vec<QueryValue>>>,
    last_durable_ack: Option<LastDurableAck>,
    current_token: DurableResumeToken,
}

impl core::fmt::Debug for DurableSubscription {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DurableSubscription")
            .field("subscription_id", &self.subscription_id)
            .field("subscription_generation", &self.subscription_generation)
            .field("checkpoint_generation", &self.checkpoint_generation)
            .field(
                "acknowledged_frontier",
                &self.consumer.acknowledged_frontier(),
            )
            .field("acknowledged_physical", &self.acknowledged_physical)
            .field("closed", &self.consumer.is_closed())
            .finish_non_exhaustive()
    }
}

struct SnapshotPinGuard<'a, V: Vfs + Clone> {
    database: &'a mut Database<V>,
    original: Option<Arc<crate::Snapshot>>,
}

impl<V: Vfs + Clone> Drop for SnapshotPinGuard<'_, V> {
    fn drop(&mut self) {
        if let Some(original) = self.original.take() {
            self.database.snapshot = original;
        }
    }
}

fn replacement_required(
    subscription_id: &str,
    reason: ContinuityRefusalReason,
    last_acknowledged_frontier: Option<CommitSeq>,
    current_generation: Option<u64>,
) -> DurableSubscriptionError {
    DurableSubscriptionError::ReplacementBaselineRequired(ReplacementBaselineRequired {
        subscription_id: subscription_id.to_owned(),
        reason,
        last_acknowledged_frontier,
        current_generation,
    })
}

fn has_schema_change(
    batch: &LogicalDeltaBatch,
    expected_epoch: SchemaEpoch,
) -> Option<SchemaEpoch> {
    for entry in batch.coordinate_entries() {
        if entry.graph != crate::GRAPH || entry.branch != crate::BRANCH {
            continue;
        }
        if entry.schema_transition.is_some() {
            let observed = entry
                .rows
                .iter()
                .find_map(|row| match row {
                    DeltaRow::Schema { after_epoch, .. } => Some(*after_epoch),
                    _ => None,
                })
                .unwrap_or(SchemaEpoch(entry.schema_epoch.0.saturating_add(1)));
            return Some(observed);
        }
        if entry.schema_epoch != expected_epoch {
            return Some(entry.schema_epoch);
        }
        for row in &entry.rows {
            match row {
                DeltaRow::Schema { after_epoch, .. } => return Some(*after_epoch),
                DeltaRow::Constraint { .. } => {
                    return Some(SchemaEpoch(entry.schema_epoch.0.saturating_add(1)));
                }
                _ => {}
            }
        }
    }
    None
}

fn clone_bag(
    bag: &ZSet<Vec<QueryValue>>,
) -> Result<ZSet<Vec<QueryValue>>, DurableSubscriptionError> {
    bag.checked_clone(LIMBS, &mut |_| Ok::<_, ()>(()))
        .map_err(|_| DurableSubscriptionError::Codec("failed to clone durable ZSet bag".to_owned()))
}

impl PreparedNativeRead {
    /// Register a new durable standing-query subscription with an authenticated
    /// dual-slot checkpoint on disk and return its pending initial baseline and
    /// initial resume token.
    ///
    /// If a checkpoint already exists for `config.subscription_id`, this creates
    /// a fresh replacement baseline at `subscription_generation + 1` (invalidating
    /// all prior resume tokens) and cleanly heals both slots without deleting
    /// files. The returned initial baseline is NOT yet acknowledged; call
    /// [`DurableSubscription::acknowledge_durable`] after applying it.
    #[allow(clippy::too_many_arguments)]
    pub async fn subscribe_durable<V: Vfs + Clone>(
        &self,
        database: &mut Database<V>,
        commit_cx: &CommitCx,
        query_cx: &QueryCx,
        statement: &str,
        params: &GqlParameters,
        scope: Option<&PlannerPredicates>,
        config: DurableSubscriptionConfig,
    ) -> Result<
        (
            DurableSubscription,
            Arc<SubscriptionBatch>,
            DurableResumeToken,
        ),
        DurableSubscriptionError,
    > {
        validate_subscription_id(&config.subscription_id)?;
        if !config.retention.is_valid() {
            return Err(DurableSubscriptionError::InvalidRetentionPolicy);
        }
        commit_cx
            .checkpoint()
            .map_err(DurableSubscriptionError::Interrupted)?;
        query_cx
            .checkpoint()
            .map_err(DurableSubscriptionError::Interrupted)?;
        database.ensure_readable()?;

        let db_dir = database.coordinator.database_dir().to_path_buf();
        let paths = store::slot_paths(&db_dir, &database.keys, &config.subscription_id);
        let (subscription_generation, checkpoint_generation) = match store::load_dual_slot(
            commit_cx,
            &database.vfs,
            &paths,
            &database.keys,
            config
                .retention
                .max_checkpoint_bytes
                .max(DEFAULT_MAX_CHECKPOINT_BYTES),
        )
        .await?
        {
            store::SlotLoadOutcome::Missing => (1_u64, 1_u64),
            store::SlotLoadOutcome::Valid(prev) => (
                prev.subscription_generation.checked_add(1).ok_or_else(|| {
                    DurableSubscriptionError::Codec("subscription generation exhausted".to_owned())
                })?,
                prev.checkpoint_generation.checked_add(1).ok_or_else(|| {
                    DurableSubscriptionError::Codec("checkpoint generation exhausted".to_owned())
                })?,
            ),
            store::SlotLoadOutcome::Corrupted { highest_valid, .. } => {
                // Anchor healed generations above `database.slot_generation` so
                // even total dual-slot corruption never reuses an earlier
                // generation that an old resume token might carry.
                let floor_gen = database.slot_generation.saturating_add(2).max(2);
                match highest_valid {
                    Some(prev) => (
                        prev.subscription_generation
                            .saturating_add(1)
                            .max(floor_gen),
                        prev.checkpoint_generation.saturating_add(1).max(floor_gen),
                    ),
                    None => (floor_gen, floor_gen),
                }
            }
        };

        let auth_scope_digest = codec::auth_scope_digest(scope, config.authority_commitment)?;
        let source_identity_hash = codec::source_identity_hash(&database.delta_replay_identity());
        let schema_epoch = database.snapshot.schema.catalog.epoch();
        let catalog_root = database.snapshot.schema.reference.map(|r| r.root.0);
        let setup = NativeSubscriptionSetup {
            maintenance: config.maintenance,
            delivery: config.delivery,
            retention: config.retention.as_replay_limits(),
        };

        let (mut consumer, (columns, initial_batch)) = match scope {
            Some(predicates) if !predicates.is_unrestricted_graph() => self.subscribe_authorized(
                database,
                query_cx,
                params,
                predicates,
                setup,
                |names, batch| Ok::<_, SubscriptionError>((names.to_vec(), Arc::clone(batch))),
            )?,
            _ => self.subscribe_scoped(database, query_cx, params, setup, |names, batch| {
                Ok::<_, SubscriptionError>((names.to_vec(), Arc::clone(batch)))
            })?,
        };

        let persist_result = async {
            let source_cut = initial_batch.physical_frontier();
            let source_cut_chain_hash =
                chain_commitment_at(database.coordinator.chain(), source_cut).ok_or_else(|| {
                    DurableSubscriptionError::Codec(
                        "missing Chronicle chain commitment at subscription cut".to_owned(),
                    )
                })?;
            let query_identity_digest = codec::query_identity_digest(self, params, &columns);
            let encoded_bag =
                codec::encode_bag(initial_batch.rows(), config.retention.max_checkpoint_bytes)?;
            let operator_state_digest = codec::bag_digest(&encoded_bag);
            let record = codec::CheckpointRecord {
                namespace: database.keys.namespace.0,
                subscription_id_hash: codec::subscription_id_hash(
                    &database.keys,
                    &config.subscription_id,
                ),
                subscription_generation,
                checkpoint_generation,
                source_identity_hash,
                query_identity_digest,
                auth_scope_digest,
                schema_epoch,
                catalog_root,
                source_cut,
                source_cut_chain_hash,
                visible_frontier: initial_batch.frontier(),
                acknowledged_physical_seq: None,
                acknowledged_chain_hash: fgdb_crypto::Digest([0u8; 32]),
                acknowledged_visible_seq: CommitSeq::ORIGIN,
                acknowledged_serial: 0,
                retention: config.retention,
                operator_state_digest,
                subscription_id: config.subscription_id.clone(),
                statement: statement.to_owned(),
                parameters_canonical: params.canonical_bytes(),
                columns: columns.clone(),
                materialized_bag: encoded_bag,
            };
            let encoded_slot =
                record.encode(&database.keys, config.retention.max_checkpoint_bytes)?;
            store::write_both_checkpoint_slots(
                commit_cx,
                &database.vfs,
                &db_dir,
                &paths,
                &encoded_slot,
            )
            .await?;
            let token = DurableResumeToken::mint(&database.keys, &record);
            Ok::<_, DurableSubscriptionError>((query_identity_digest, token))
        }
        .await;

        let (query_identity_digest, token) = match persist_result {
            Ok(ok) => ok,
            Err(error) => {
                let _ = consumer.close_and_release_for_shutdown(database, query_cx);
                return Err(error);
            }
        };

        let durable = DurableSubscription {
            subscription_id: config.subscription_id,
            consumer,
            columns,
            statement: statement.to_owned(),
            parameters_canonical: params.canonical_bytes(),
            query_identity_digest,
            auth_scope_digest,
            source_identity_hash,
            schema_epoch,
            catalog_root,
            subscription_generation,
            checkpoint_generation,
            maintenance_policy: config.maintenance,
            delivery_policy: config.delivery,
            retention: config.retention,
            acknowledged_physical: None,
            acknowledged_bag: None,
            last_durable_ack: None,
            current_token: token.clone(),
        };
        Ok((durable, initial_batch, token))
    }

    /// Deterministically resume a durable standing-query subscription from its
    /// authenticated on-disk checkpoint and `token`, replaying any committed
    /// Chronicle suffix `(resume_cut..=head]` into the reconstructed circuit.
    ///
    /// Fails closed with [`DurableSubscriptionError::ReplacementBaselineRequired`]
    /// whenever continuity cannot be cryptographically and structurally proven:
    /// invalid/stale tokens, corrupted/missing checkpoints, changed query or
    /// authorization scope, schema epoch changes, compacted history past the
    /// retention floor, exceeded retention bounds, history divergence, or
    /// operator-state mismatch.
    #[allow(clippy::too_many_arguments)]
    pub async fn resume_durable<V: Vfs + Clone>(
        &self,
        database: &mut Database<V>,
        commit_cx: &CommitCx,
        query_cx: &QueryCx,
        statement: &str,
        params: &GqlParameters,
        scope: Option<&PlannerPredicates>,
        config: DurableSubscriptionConfig,
        token: &DurableResumeToken,
    ) -> Result<DurableSubscription, DurableSubscriptionError> {
        validate_subscription_id(&config.subscription_id)?;
        if !config.retention.is_valid() {
            return Err(DurableSubscriptionError::InvalidRetentionPolicy);
        }
        commit_cx
            .checkpoint()
            .map_err(DurableSubscriptionError::Interrupted)?;
        query_cx
            .checkpoint()
            .map_err(DurableSubscriptionError::Interrupted)?;
        database.ensure_readable()?;

        let sub_id = &config.subscription_id;
        let expected_sub_hash = codec::subscription_id_hash(&database.keys, sub_id);

        // 1. Authenticate the caller's resume token with the database's MAC key.
        let verified_token = match codec::TokenFields::verify_raw(&database.keys, &token.raw) {
            Ok(fields) if fields.subscription_id_hash == expected_sub_hash => fields,
            _ => {
                return Err(replacement_required(
                    sub_id,
                    ContinuityRefusalReason::InvalidResumeToken,
                    None,
                    None,
                ));
            }
        };

        // 2. Load and authenticate BOTH durable checkpoint slots on disk.
        let db_dir = database.coordinator.database_dir().to_path_buf();
        let paths = store::slot_paths(&db_dir, &database.keys, sub_id);
        let max_read_bytes = config
            .retention
            .max_checkpoint_bytes
            .max(DEFAULT_MAX_CHECKPOINT_BYTES);
        let checkpoint = match store::load_dual_slot(
            commit_cx,
            &database.vfs,
            &paths,
            &database.keys,
            max_read_bytes,
        )
        .await?
        {
            store::SlotLoadOutcome::Missing => {
                return Err(replacement_required(
                    sub_id,
                    ContinuityRefusalReason::CheckpointMissing,
                    None,
                    None,
                ));
            }
            store::SlotLoadOutcome::Corrupted {
                detail,
                highest_valid,
            } => {
                let last_ack = highest_valid.as_ref().and_then(|r| {
                    r.acknowledged_physical_seq
                        .map(|_| r.acknowledged_visible_seq)
                });
                let current_gen = highest_valid.as_ref().map(|r| r.subscription_generation);
                return Err(replacement_required(
                    sub_id,
                    ContinuityRefusalReason::CorruptedCheckpoint { detail },
                    last_ack,
                    current_gen,
                ));
            }
            store::SlotLoadOutcome::Valid(record) => record,
        };

        let last_ack_visible = checkpoint
            .acknowledged_physical_seq
            .map(|_| checkpoint.acknowledged_visible_seq);
        let cur_gen = Some(checkpoint.subscription_generation);

        // 3. Enforce token freshness / generation monotonicity.
        if verified_token.subscription_generation != checkpoint.subscription_generation
            || verified_token.checkpoint_generation != checkpoint.checkpoint_generation
            || verified_token.acknowledged_serial != checkpoint.acknowledged_serial
            || verified_token.acknowledged_physical_seq != checkpoint.acknowledged_physical_seq
            || verified_token.acknowledged_visible_seq != checkpoint.acknowledged_visible_seq
            || !codec::constant_time_eq_32(
                &verified_token.acknowledged_chain_hash.0,
                &checkpoint.acknowledged_chain_hash.0,
            )
        {
            return Err(replacement_required(
                sub_id,
                ContinuityRefusalReason::StaleResumeToken {
                    token_subscription_generation: verified_token.subscription_generation,
                    current_subscription_generation: checkpoint.subscription_generation,
                    token_checkpoint_generation: verified_token.checkpoint_generation,
                    current_checkpoint_generation: checkpoint.checkpoint_generation,
                    token_acknowledged_serial: verified_token.acknowledged_serial,
                    current_acknowledged_serial: checkpoint.acknowledged_serial,
                },
                last_ack_visible,
                cur_gen,
            ));
        }

        // 4. Verify authorization scope, grants, and policy-epoch commitment.
        let current_auth_digest = codec::auth_scope_digest(scope, config.authority_commitment)?;
        if !codec::constant_time_eq_32(&current_auth_digest, &checkpoint.auth_scope_digest)
            || !codec::constant_time_eq_32(&current_auth_digest, &verified_token.auth_scope_digest)
        {
            return Err(replacement_required(
                sub_id,
                ContinuityRefusalReason::AuthorizationChanged,
                last_ack_visible,
                cur_gen,
            ));
        }

        // 5. Verify query identity (bound plan + parameters + output columns).
        let current_query_digest = codec::query_identity_digest(self, params, &checkpoint.columns);
        if !codec::constant_time_eq_32(&current_query_digest, &checkpoint.query_identity_digest)
            || !codec::constant_time_eq_32(
                &current_query_digest,
                &verified_token.query_identity_digest,
            )
        {
            return Err(replacement_required(
                sub_id,
                ContinuityRefusalReason::QueryIdentityChanged,
                last_ack_visible,
                cur_gen,
            ));
        }

        // 6. Verify schema catalog epoch and root.
        let current_schema_epoch = database.snapshot.schema.catalog.epoch();
        let current_catalog_root = database.snapshot.schema.reference.map(|r| r.root.0);
        if current_schema_epoch != checkpoint.schema_epoch
            || current_catalog_root != checkpoint.catalog_root
            || current_schema_epoch != verified_token.schema_epoch
        {
            return Err(replacement_required(
                sub_id,
                ContinuityRefusalReason::SchemaEpochChanged {
                    expected: checkpoint.schema_epoch,
                    observed: current_schema_epoch,
                },
                last_ack_visible,
                cur_gen,
            ));
        }

        // 7. Verify Chronicle source identity, cut bounds, and chain commitment.
        let head_seq = database.frontier()?;
        let current_source_hash = codec::source_identity_hash(&database.delta_replay_identity());
        let (resume_cut, expected_chain_hash, expected_visible_cut) =
            match checkpoint.acknowledged_physical_seq {
                Some(ack_seq) => (
                    ack_seq,
                    checkpoint.acknowledged_chain_hash,
                    checkpoint.acknowledged_visible_seq,
                ),
                None => (
                    checkpoint.source_cut,
                    checkpoint.source_cut_chain_hash,
                    checkpoint.visible_frontier,
                ),
            };
        let chain_matches = chain_commitment_at(database.coordinator.chain(), resume_cut)
            .is_some_and(|observed| {
                codec::constant_time_eq_32(&observed.0, &expected_chain_hash.0)
            });
        if !codec::constant_time_eq_32(&current_source_hash, &checkpoint.source_identity_hash)
            || resume_cut > head_seq
            || !chain_matches
        {
            return Err(replacement_required(
                sub_id,
                ContinuityRefusalReason::HistoryDiverged {
                    checkpoint_seq: resume_cut,
                    head_seq,
                },
                last_ack_visible,
                cur_gen,
            ));
        }

        // 8. Check durable and in-memory history retention floors (compaction).
        let durable_floor =
            match store::load_retention_floor(commit_cx, &database.vfs, &db_dir, &database.keys)
                .await?
            {
                store::RetentionFloorLoad::Missing => CommitSeq::ORIGIN,
                store::RetentionFloorLoad::Valid(record) => record.floor,
                store::RetentionFloorLoad::Corrupted(detail) => {
                    return Err(replacement_required(
                        sub_id,
                        ContinuityRefusalReason::CorruptedCheckpoint { detail },
                        last_ack_visible,
                        cur_gen,
                    ));
                }
            };
        let effective_floor = durable_floor.max(database.effective_delta_retention_floor());
        if resume_cut < effective_floor {
            return Err(replacement_required(
                sub_id,
                ContinuityRefusalReason::HistoryCompacted {
                    acknowledged_seq: resume_cut,
                    retention_floor: effective_floor,
                    head_seq,
                },
                last_ack_visible,
                cur_gen,
            ));
        }

        // 9. Enforce bounded replay tick retention BEFORE pulling Chronicle suffix.
        let effective_retention = DurableRetentionPolicy {
            max_ticks: config
                .retention
                .max_ticks
                .min(checkpoint.retention.max_ticks),
            max_rows: config.retention.max_rows.min(checkpoint.retention.max_rows),
            max_payload_units: config
                .retention
                .max_payload_units
                .min(checkpoint.retention.max_payload_units),
            max_checkpoint_bytes: config
                .retention
                .max_checkpoint_bytes
                .min(checkpoint.retention.max_checkpoint_bytes),
        };
        let pending_commits = head_seq.0 - resume_cut.0;
        if pending_commits > effective_retention.max_ticks as u64 {
            let retained_after = CommitSeq(head_seq.0 - effective_retention.max_ticks as u64);
            return Err(replacement_required(
                sub_id,
                ContinuityRefusalReason::RetentionLimitExceeded {
                    acknowledged_seq: resume_cut,
                    retained_after,
                    head_seq,
                    max_ticks: effective_retention.max_ticks,
                },
                last_ack_visible,
                cur_gen,
            ));
        }

        // 10. Authenticate and pull the bounded Chronicle delta suffix (resume_cut..=head].
        let mut cursor = match database.delta_replay(resume_cut, head_seq) {
            Ok(cursor) => cursor,
            Err(DeltaReplayError::Read(ReadError::DeltaCursorRetired {
                retained_after, ..
            })) => {
                return Err(replacement_required(
                    sub_id,
                    ContinuityRefusalReason::HistoryCompacted {
                        acknowledged_seq: resume_cut,
                        retention_floor: retained_after,
                        head_seq,
                    },
                    last_ack_visible,
                    cur_gen,
                ));
            }
            Err(error) => return Err(error.into()),
        };

        let mut catchup_batches = Vec::with_capacity(pending_commits as usize);
        while !cursor.is_exhausted() {
            let expected_seq = CommitSeq(cursor.position().0 + 1);
            let batch = match database.next_delta_replay(commit_cx, &mut cursor).await {
                Ok(Some(batch)) => batch,
                Ok(None) => {
                    return Err(replacement_required(
                        sub_id,
                        ContinuityRefusalReason::HistoryCompacted {
                            acknowledged_seq: resume_cut,
                            retention_floor: expected_seq,
                            head_seq,
                        },
                        last_ack_visible,
                        cur_gen,
                    ));
                }
                Err(DeltaReplayError::Read(ReadError::DeltaCursorRetired {
                    retained_after,
                    ..
                })) => {
                    return Err(replacement_required(
                        sub_id,
                        ContinuityRefusalReason::HistoryCompacted {
                            acknowledged_seq: resume_cut,
                            retention_floor: retained_after,
                            head_seq,
                        },
                        last_ack_visible,
                        cur_gen,
                    ));
                }
                Err(DeltaReplayError::Reconstruction(rebuild))
                    if matches!(rebuild.as_ref(), crate::RebuildError::MissingCapsule { .. }) =>
                {
                    return Err(replacement_required(
                        sub_id,
                        ContinuityRefusalReason::HistoryCompacted {
                            acknowledged_seq: resume_cut,
                            retention_floor: expected_seq,
                            head_seq,
                        },
                        last_ack_visible,
                        cur_gen,
                    ));
                }
                Err(error) => return Err(error.into()),
            };
            if let Some(observed_epoch) = has_schema_change(&batch, checkpoint.schema_epoch) {
                return Err(replacement_required(
                    sub_id,
                    ContinuityRefusalReason::SchemaEpochChanged {
                        expected: checkpoint.schema_epoch,
                        observed: observed_epoch,
                    },
                    last_ack_visible,
                    cur_gen,
                ));
            }
            catchup_batches.push(batch);
        }

        // 11. Decode the persisted operator bag for cross-checking against
        //     deterministic historical reconstruction at `resume_cut`.
        let saved_bag = codec::decode_bag(
            &checkpoint.materialized_bag,
            checkpoint.columns.len(),
            database
                .keys
                .scalar_resolver
                .as_deref()
                .map(|resolver| resolver as &dyn fgdb_types::CanonicalScalarResolver),
        )
        .map_err(|detail| {
            replacement_required(
                sub_id,
                ContinuityRefusalReason::CorruptedCheckpoint { detail },
                last_ack_visible,
                cur_gen,
            )
        })?;

        // 12. Deterministically reconstruct the private standing-query circuit at
        //     `resume_cut` under a scoped RAII snapshot pin (zero `.await` points).
        let boundary_delta = empty_delta_window_at(commit_cx, &database.coordinator, resume_cut)
            .map_err(DeltaReplayError::from)?;
        let setup = NativeSubscriptionSetup {
            maintenance: config.maintenance,
            delivery: config.delivery,
            retention: effective_retention.as_replay_limits(),
        };

        let first = database.standing_queries.len();
        let (mut consumer, columns, reconstructed_batch) = {
            let original_snapshot = Arc::clone(&database.snapshot);
            let historical_snapshot = crate::Snapshot {
                read_caches: Arc::new(crate::query::ReadCaches::default()),
                blocks: original_snapshot.blocks.clone(),
                relation_edges: crate::gql_exec::source::RelationEdgeIndex::build(
                    &[] as &[&[fgdb_strata::AdjacencyEntry]]
                ),
                adjacency: std::sync::OnceLock::new(),
                property_index: std::sync::OnceLock::new(),
                exact_counts: crate::gql_exec::source::exact_counts::ExactCounts::default(),
                block_props: original_snapshot.block_props.clone(),
                patches: original_snapshot.patches.clone(),
                frontier: resume_cut,
                root: original_snapshot.root,
                sealed_source_root: None,
                manifest: original_snapshot.manifest,
                schema: original_snapshot.schema.clone(),
                delta_index: boundary_delta,
            };
            let pin_guard = SnapshotPinGuard {
                database,
                original: Some(original_snapshot),
            };
            pin_guard.database.snapshot = Arc::new(historical_snapshot);

            let registered = match scope {
                Some(predicates) if !predicates.is_unrestricted_graph() => self
                    .subscribe_authorized_with_visible(
                        pin_guard.database,
                        query_cx,
                        params,
                        predicates,
                        Some(expected_visible_cut),
                        setup,
                        |names, batch| {
                            Ok::<_, SubscriptionError>((names.to_vec(), Arc::clone(batch)))
                        },
                    ),
                _ => self.subscribe_scoped(
                    pin_guard.database,
                    query_cx,
                    params,
                    setup,
                    |names, batch| Ok::<_, SubscriptionError>((names.to_vec(), Arc::clone(batch))),
                ),
            };
            drop(pin_guard);
            let (consumer, (columns, batch)) = registered?;
            (consumer, columns, batch)
        };

        // 13. Cross-check reconstructed operator state at `resume_cut` against
        //     the authenticated persisted digest and bag.
        let reconstructed_bag_bytes = codec::encode_bag(
            reconstructed_batch.rows(),
            effective_retention.max_checkpoint_bytes,
        );
        let state_matches = columns == checkpoint.columns
            && matches!(
                &reconstructed_bag_bytes,
                Ok(bytes)
                    if codec::constant_time_eq_32(
                        &codec::bag_digest(bytes),
                        &checkpoint.operator_state_digest,
                    )
            )
            && reconstructed_batch.rows() == &saved_bag;
        if !state_matches {
            database.standing_queries.truncate(first);
            return Err(replacement_required(
                sub_id,
                ContinuityRefusalReason::OperatorStateMismatch { cut: resume_cut },
                last_ack_visible,
                cur_gen,
            ));
        }

        // 14. Replay every authenticated Chronicle batch (resume_cut..=head]
        //     through the newly reconstructed private circuit slice.
        let range = consumer
            .ownership_range()
            .unwrap_or(first..database.standing_queries.len());
        for batch in &catchup_batches {
            super::publish_range(
                &mut database.standing_queries,
                range.clone(),
                commit_cx,
                &database.snapshot.schema,
                batch,
            );
        }

        // Verify replay health and non-eviction of `expected_visible_cut`.
        let replay_handle = consumer.private_replay_handle().cloned().ok_or_else(|| {
            database.standing_queries.truncate(first);
            DurableSubscriptionError::Subscription(SubscriptionError::NotPrivate)
        })?;
        match database.standing_replay_window(query_cx, &replay_handle) {
            Ok(window) => {
                if window.retained_after > expected_visible_cut {
                    database.standing_queries.truncate(first);
                    return Err(replacement_required(
                        sub_id,
                        ContinuityRefusalReason::RetentionLimitExceeded {
                            acknowledged_seq: expected_visible_cut,
                            retained_after: window.retained_after,
                            head_seq,
                            max_ticks: effective_retention.max_ticks,
                        },
                        last_ack_visible,
                        cur_gen,
                    ));
                }
            }
            Err(StandingQueryError::Unavailable {
                frontier,
                reason:
                    StandingQueryFailure::ResultBudget
                    | StandingQueryFailure::ScratchBudget
                    | StandingQueryFailure::WorkBudget,
            }) => {
                database.standing_queries.truncate(first);
                return Err(replacement_required(
                    sub_id,
                    ContinuityRefusalReason::RetentionLimitExceeded {
                        acknowledged_seq: expected_visible_cut,
                        retained_after: frontier,
                        head_seq,
                        max_ticks: effective_retention.max_ticks,
                    },
                    last_ack_visible,
                    cur_gen,
                ));
            }
            Err(error) => {
                database.standing_queries.truncate(first);
                return Err(error.into());
            }
        }

        // 15. Restore consumer cursor at the exact durable ACK boundary.
        let (acknowledged_bag, restore_res) = match checkpoint.acknowledged_physical_seq {
            Some(_) => (
                Some(saved_bag),
                consumer.restore_durable_cursor(
                    Some(checkpoint.acknowledged_visible_seq),
                    checkpoint.acknowledged_serial,
                    None,
                ),
            ),
            None => (
                None,
                consumer.restore_durable_cursor(
                    None,
                    checkpoint.acknowledged_serial,
                    Some((
                        checkpoint.visible_frontier,
                        checkpoint.source_cut,
                        saved_bag,
                    )),
                ),
            ),
        };
        if let Err(error) = restore_res {
            database.standing_queries.truncate(first);
            return Err(error.into());
        }

        let current_token = DurableResumeToken::mint(&database.keys, &checkpoint);
        Ok(DurableSubscription {
            subscription_id: config.subscription_id,
            consumer,
            columns,
            statement: statement.to_owned(),
            parameters_canonical: params.canonical_bytes(),
            query_identity_digest: checkpoint.query_identity_digest,
            auth_scope_digest: checkpoint.auth_scope_digest,
            source_identity_hash: checkpoint.source_identity_hash,
            schema_epoch: checkpoint.schema_epoch,
            catalog_root: checkpoint.catalog_root,
            subscription_generation: checkpoint.subscription_generation,
            checkpoint_generation: checkpoint.checkpoint_generation,
            maintenance_policy: config.maintenance,
            delivery_policy: config.delivery,
            retention: effective_retention,
            acknowledged_physical: checkpoint.acknowledged_physical_seq,
            acknowledged_bag,
            last_durable_ack: None,
            current_token,
        })
    }
}

impl DurableSubscription {
    #[must_use]
    pub fn subscription_id(&self) -> &str {
        &self.subscription_id
    }

    #[must_use]
    pub fn columns(&self) -> &[String] {
        &self.columns
    }

    #[must_use]
    pub const fn subscription_generation(&self) -> u64 {
        self.subscription_generation
    }

    #[must_use]
    pub const fn checkpoint_generation(&self) -> u64 {
        self.checkpoint_generation
    }

    #[must_use]
    pub fn acknowledged_frontier(&self) -> Option<CommitSeq> {
        self.consumer.acknowledged_frontier()
    }

    #[must_use]
    pub const fn acknowledged_physical_frontier(&self) -> Option<CommitSeq> {
        self.acknowledged_physical
    }

    #[must_use]
    pub fn current_resume_token(&self) -> &DurableResumeToken {
        &self.current_token
    }

    #[must_use]
    pub const fn retention_policy(&self) -> DurableRetentionPolicy {
        self.retention
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.consumer.is_closed()
    }

    #[must_use]
    pub fn can_release_registration(&self) -> bool {
        self.consumer.can_release_registration()
    }

    fn translate_poll_error<V: Vfs + Clone>(
        &self,
        database: &Database<V>,
        error: SubscriptionError,
    ) -> DurableSubscriptionError {
        let head_seq = database.frontier().unwrap_or(CommitSeq::ORIGIN);
        let last_ack = self.consumer.acknowledged_frontier();
        let cur_gen = Some(self.subscription_generation);
        match error {
            SubscriptionError::Query(StandingQueryError::ReplayGap {
                after,
                retained_after,
                frontier,
            }) => replacement_required(
                &self.subscription_id,
                ContinuityRefusalReason::RetentionLimitExceeded {
                    acknowledged_seq: after,
                    retained_after,
                    head_seq: frontier,
                    max_ticks: self.retention.max_ticks,
                },
                last_ack,
                cur_gen,
            ),
            SubscriptionError::Query(
                StandingQueryError::DeltaGap { after, frontier }
                | StandingQueryError::DeltaUnavailable {
                    from: after,
                    frontier,
                },
            ) => replacement_required(
                &self.subscription_id,
                ContinuityRefusalReason::RetentionLimitExceeded {
                    acknowledged_seq: after,
                    retained_after: frontier,
                    head_seq: frontier,
                    max_ticks: self.retention.max_ticks,
                },
                last_ack,
                cur_gen,
            ),
            SubscriptionError::Query(StandingQueryError::Unavailable {
                frontier,
                reason:
                    StandingQueryFailure::ResultBudget
                    | StandingQueryFailure::ScratchBudget
                    | StandingQueryFailure::WorkBudget,
            }) => replacement_required(
                &self.subscription_id,
                ContinuityRefusalReason::RetentionLimitExceeded {
                    acknowledged_seq: last_ack.unwrap_or(CommitSeq::ORIGIN),
                    retained_after: frontier,
                    head_seq,
                    max_ticks: self.retention.max_ticks,
                },
                last_ack,
                cur_gen,
            ),
            other => DurableSubscriptionError::Subscription(other),
        }
    }

    /// Poll the next complete baseline or one-tick delta frame.
    ///
    /// At most one frame is in flight at a time (natural bounded backpressure):
    /// calling `poll` again before [`Self::acknowledge_durable`] redelivers the
    /// exact same immutable batch without advancing state. If the replay window
    /// evicted the consumer's acknowledged cut, fails closed with
    /// [`DurableSubscriptionError::ReplacementBaselineRequired`].
    pub fn poll<V: Vfs + Clone>(
        &mut self,
        database: &Database<V>,
        cx: &QueryCx,
        policy: GqlQueryPolicy,
    ) -> Result<Option<Arc<SubscriptionBatch>>, DurableSubscriptionError> {
        self.consumer
            .poll(database, cx, policy)
            .map_err(|error| self.translate_poll_error(database, error))
    }

    /// Poll a baseline or one coalesced net delta spanning up to `max_ticks`
    /// consecutive retained commits.
    pub fn poll_coalesced<V: Vfs + Clone>(
        &mut self,
        database: &Database<V>,
        cx: &QueryCx,
        max_ticks: NonZeroUsize,
        policy: GqlQueryPolicy,
    ) -> Result<Option<Arc<SubscriptionBatch>>, DurableSubscriptionError> {
        self.consumer
            .poll_coalesced(database, cx, max_ticks, policy)
            .map_err(|error| self.translate_poll_error(database, error))
    }

    /// Durably acknowledge a delivered batch to the alternating on-disk dual
    /// slot before advancing in-memory progress.
    ///
    /// - **Idempotent**: retrying the immediately preceding ACK receipt returns
    ///   `Ok(DurableAckReceipt { duplicate: true, .. })` without rewriting disk.
    /// - **Monotone**: superseded, foreign, or unissued receipts fail with
    ///   `SubscriptionError::InvalidReceipt`.
    /// - **No false durable acknowledgement**: if staging, `sync_all`, `rename`,
    ///   or directory sync fails or is cancelled, neither the on-disk active
    ///   slot nor the in-memory consumer advances.
    pub async fn acknowledge_durable<V: Vfs + Clone>(
        &mut self,
        database: &Database<V>,
        commit_cx: &CommitCx,
        receipt: &SubscriptionReceipt,
    ) -> Result<DurableAckReceipt, DurableSubscriptionError> {
        if self.consumer.is_closed() {
            return Err(SubscriptionError::Closed.into());
        }
        commit_cx
            .checkpoint()
            .map_err(DurableSubscriptionError::Interrupted)?;
        database.ensure_readable()?;

        if !receipt.belongs_to(self.consumer.owner_token()) {
            return Err(SubscriptionError::InvalidReceipt.into());
        }
        if let Some(last) = &self.last_durable_ack
            && last.serial == receipt.serial()
        {
            return Ok(DurableAckReceipt {
                frontier: last.frontier,
                physical_frontier: last.physical_frontier,
                serial: last.serial,
                checkpoint_generation: last.checkpoint_generation,
                subscription_generation: self.subscription_generation,
                resume_token: last.resume_token.clone(),
                duplicate: true,
            });
        }

        let pending = self
            .consumer
            .pending_batch()
            .filter(|batch| batch.receipt().serial() == receipt.serial())
            .cloned()
            .ok_or(SubscriptionError::InvalidReceipt)?;

        if !Arc::ptr_eq(
            &database.handle_owner,
            &self.consumer.private_handle().owner,
        ) {
            return Err(StandingQueryError::ForeignHandle.into());
        }

        // Stage the exact materialized bag at the acknowledged frontier before
        // any disk write or consumer state change.
        let next_bag = if pending.is_snapshot() {
            clone_bag(pending.rows())?
        } else {
            let mut staged = match &self.acknowledged_bag {
                Some(bag) => clone_bag(bag)?,
                None => {
                    return Err(DurableSubscriptionError::Codec(
                        "missing acknowledged baseline bag for delta acknowledgement".to_owned(),
                    ));
                }
            };
            staged
                .integrate(pending.rows(), LIMBS, &mut |_| Ok::<_, ()>(()))
                .map_err(|_| {
                    DurableSubscriptionError::Codec(
                        "failed to integrate delta into durable checkpoint bag".to_owned(),
                    )
                })?;
            staged
        };

        let encoded_bag = codec::encode_bag(&next_bag, self.retention.max_checkpoint_bytes)?;
        let operator_state_digest = codec::bag_digest(&encoded_bag);
        let physical_seq = pending.physical_frontier();
        let visible_seq = pending.frontier();
        let chain_hash = chain_commitment_at(database.coordinator.chain(), physical_seq)
            .ok_or_else(|| {
                DurableSubscriptionError::Codec(
                    "missing Chronicle chain commitment for acknowledged batch".to_owned(),
                )
            })?;
        let next_ckpt_gen = self.checkpoint_generation.checked_add(1).ok_or_else(|| {
            DurableSubscriptionError::Codec("checkpoint generation exhausted".to_owned())
        })?;

        let record = codec::CheckpointRecord {
            namespace: database.keys.namespace.0,
            subscription_id_hash: codec::subscription_id_hash(
                &database.keys,
                &self.subscription_id,
            ),
            subscription_generation: self.subscription_generation,
            checkpoint_generation: next_ckpt_gen,
            source_identity_hash: self.source_identity_hash,
            query_identity_digest: self.query_identity_digest,
            auth_scope_digest: self.auth_scope_digest,
            schema_epoch: self.schema_epoch,
            catalog_root: self.catalog_root,
            source_cut: physical_seq,
            source_cut_chain_hash: chain_hash,
            visible_frontier: visible_seq,
            acknowledged_physical_seq: Some(physical_seq),
            acknowledged_chain_hash: chain_hash,
            acknowledged_visible_seq: visible_seq,
            acknowledged_serial: receipt.serial(),
            retention: self.retention,
            operator_state_digest,
            subscription_id: self.subscription_id.clone(),
            statement: self.statement.clone(),
            parameters_canonical: self.parameters_canonical.clone(),
            columns: self.columns.clone(),
            materialized_bag: encoded_bag,
        };
        let encoded_slot = record.encode(&database.keys, self.retention.max_checkpoint_bytes)?;
        let db_dir = database.coordinator.database_dir().to_path_buf();
        let paths = store::slot_paths(&db_dir, &database.keys, &self.subscription_id);
        let slot_index = (next_ckpt_gen as usize) % 2;

        // Durable persistence precedes in-memory ACK advancement.
        store::write_checkpoint_slot(
            commit_cx,
            &database.vfs,
            &db_dir,
            &paths,
            slot_index,
            &encoded_slot,
        )
        .await?;

        let acked_visible = self.consumer.acknowledge(receipt)?;
        debug_assert_eq!(acked_visible, visible_seq);
        let next_token = DurableResumeToken::mint(&database.keys, &record);
        self.acknowledged_physical = Some(physical_seq);
        self.acknowledged_bag = Some(next_bag);
        self.checkpoint_generation = next_ckpt_gen;
        self.current_token = next_token.clone();
        self.last_durable_ack = Some(LastDurableAck {
            serial: receipt.serial(),
            frontier: visible_seq,
            physical_frontier: physical_seq,
            checkpoint_generation: next_ckpt_gen,
            resume_token: next_token.clone(),
        });

        Ok(DurableAckReceipt {
            frontier: visible_seq,
            physical_frontier: physical_seq,
            serial: receipt.serial(),
            checkpoint_generation: next_ckpt_gen,
            subscription_generation: self.subscription_generation,
            resume_token: next_token,
            duplicate: false,
        })
    }

    /// Explicitly establish a fresh replacement baseline at the current
    /// committed frontier after a retention gap or circuit failure.
    ///
    /// Bumps `subscription_generation` (invalidating all older resume tokens and
    /// receipts), heals both checkpoint slots atomically, and returns the new
    /// pending replacement baseline batch and new resume token.
    pub async fn reset_to_replacement_baseline<V: Vfs + Clone>(
        &mut self,
        database: &mut Database<V>,
        commit_cx: &CommitCx,
        query_cx: &QueryCx,
    ) -> Result<(Arc<SubscriptionBatch>, DurableResumeToken), DurableSubscriptionError> {
        if self.consumer.is_closed() {
            return Err(SubscriptionError::Closed.into());
        }
        commit_cx
            .checkpoint()
            .map_err(DurableSubscriptionError::Interrupted)?;
        query_cx
            .checkpoint()
            .map_err(DurableSubscriptionError::Interrupted)?;
        database.ensure_readable()?;

        let source_handle = self.consumer.private_handle().clone();
        if !Arc::ptr_eq(&database.handle_owner, &source_handle.owner) {
            return Err(StandingQueryError::ForeignHandle.into());
        }
        if database
            .admitted_standing_query(query_cx, &source_handle)
            .is_err()
        {
            database.rebuild_standing_query(query_cx, &source_handle, self.maintenance_policy)?;
        }
        if let Some(replay_handle) = self.consumer.private_replay_handle().cloned()
            && database
                .standing_replay_window(query_cx, &replay_handle)
                .is_err()
        {
            database.rebuild_standing_query(query_cx, &replay_handle, self.maintenance_policy)?;
        }

        // Verify current baseline fits checkpoint ceiling before mutating cursor.
        let (_, preview_bag) =
            database.standing_native_bag(query_cx, &source_handle, self.delivery_policy)?;
        let encoded_bag = codec::encode_bag(&preview_bag, self.retention.max_checkpoint_bytes)?;
        let operator_state_digest = codec::bag_digest(&encoded_bag);

        let next_sub_gen = self.subscription_generation.checked_add(1).ok_or_else(|| {
            DurableSubscriptionError::Codec("subscription generation exhausted".to_owned())
        })?;
        let next_ckpt_gen = self.checkpoint_generation.checked_add(1).ok_or_else(|| {
            DurableSubscriptionError::Codec("checkpoint generation exhausted".to_owned())
        })?;

        self.consumer.restart_from_current()?;
        let baseline = self
            .consumer
            .poll(database, query_cx, self.delivery_policy)?
            .ok_or_else(|| {
                DurableSubscriptionError::Codec(
                    "replacement baseline poll returned no snapshot".to_owned(),
                )
            })?;

        let source_cut = baseline.physical_frontier();
        let chain_hash =
            chain_commitment_at(database.coordinator.chain(), source_cut).ok_or_else(|| {
                DurableSubscriptionError::Codec(
                    "missing Chronicle chain commitment at replacement baseline".to_owned(),
                )
            })?;
        let schema_epoch = database.snapshot.schema.catalog.epoch();
        let catalog_root = database.snapshot.schema.reference.map(|r| r.root.0);

        let record = codec::CheckpointRecord {
            namespace: database.keys.namespace.0,
            subscription_id_hash: codec::subscription_id_hash(
                &database.keys,
                &self.subscription_id,
            ),
            subscription_generation: next_sub_gen,
            checkpoint_generation: next_ckpt_gen,
            source_identity_hash: self.source_identity_hash,
            query_identity_digest: self.query_identity_digest,
            auth_scope_digest: self.auth_scope_digest,
            schema_epoch,
            catalog_root,
            source_cut,
            source_cut_chain_hash: chain_hash,
            visible_frontier: baseline.frontier(),
            acknowledged_physical_seq: None,
            acknowledged_chain_hash: fgdb_crypto::Digest([0u8; 32]),
            acknowledged_visible_seq: CommitSeq::ORIGIN,
            acknowledged_serial: 0,
            retention: self.retention,
            operator_state_digest,
            subscription_id: self.subscription_id.clone(),
            statement: self.statement.clone(),
            parameters_canonical: self.parameters_canonical.clone(),
            columns: self.columns.clone(),
            materialized_bag: encoded_bag,
        };
        let encoded_slot = record.encode(&database.keys, self.retention.max_checkpoint_bytes)?;
        let db_dir = database.coordinator.database_dir().to_path_buf();
        let paths = store::slot_paths(&db_dir, &database.keys, &self.subscription_id);
        store::write_both_checkpoint_slots(
            commit_cx,
            &database.vfs,
            &db_dir,
            &paths,
            &encoded_slot,
        )
        .await?;

        let new_token = DurableResumeToken::mint(&database.keys, &record);
        self.subscription_generation = next_sub_gen;
        self.checkpoint_generation = next_ckpt_gen;
        self.schema_epoch = schema_epoch;
        self.catalog_root = catalog_root;
        self.acknowledged_physical = None;
        self.acknowledged_bag = None;
        self.last_durable_ack = None;
        self.current_token = new_token.clone();

        Ok((baseline, new_token))
    }

    /// Inspect current bounded replay retention and backpressure state without
    /// advancing or mutating the subscription.
    pub fn backpressure_status<V: Vfs + Clone>(
        &self,
        database: &Database<V>,
        cx: &QueryCx,
    ) -> Result<DurableBackpressureStatus, DurableSubscriptionError> {
        if self.consumer.is_closed() {
            return Err(SubscriptionError::Closed.into());
        }
        let replay = self
            .consumer
            .private_replay_handle()
            .ok_or(SubscriptionError::NotPrivate)?;
        let ack = self.consumer.acknowledged_frontier();
        let pending_unacknowledged_frame = self.consumer.pending_batch().is_some();
        match database.standing_replay_window(cx, replay) {
            Ok(window) => {
                let unacknowledged_ticks =
                    ack.map_or(0, |from| window.frontier.0.saturating_sub(from.0));
                let continuity_evicted = ack.is_some_and(|from| from < window.retained_after);
                let backpressure_active = pending_unacknowledged_frame
                    || continuity_evicted
                    || window.ticks >= self.retention.max_ticks
                    || window.rows >= self.retention.max_rows
                    || window.payload_units >= self.retention.max_payload_units;
                Ok(DurableBackpressureStatus {
                    acknowledged_frontier: ack,
                    current_frontier: window.frontier,
                    retained_after: window.retained_after,
                    unacknowledged_ticks,
                    retained_ticks: window.ticks,
                    max_ticks: self.retention.max_ticks,
                    retained_rows: window.rows,
                    max_rows: self.retention.max_rows,
                    retained_payload_units: window.payload_units,
                    max_payload_units: self.retention.max_payload_units,
                    pending_unacknowledged_frame,
                    backpressure_active,
                    continuity_evicted,
                })
            }
            Err(StandingQueryError::Unavailable {
                frontier,
                reason:
                    StandingQueryFailure::ResultBudget
                    | StandingQueryFailure::ScratchBudget
                    | StandingQueryFailure::WorkBudget,
            }) => Ok(DurableBackpressureStatus {
                acknowledged_frontier: ack,
                current_frontier: frontier,
                retained_after: frontier,
                unacknowledged_ticks: ack.map_or(0, |from| frontier.0.saturating_sub(from.0)),
                retained_ticks: self.retention.max_ticks,
                max_ticks: self.retention.max_ticks,
                retained_rows: self.retention.max_rows,
                max_rows: self.retention.max_rows,
                retained_payload_units: self.retention.max_payload_units,
                max_payload_units: self.retention.max_payload_units,
                pending_unacknowledged_frame,
                backpressure_active: true,
                continuity_evicted: true,
            }),
            Err(error) => Err(error.into()),
        }
    }

    /// Close this in-memory delivery handle while keeping its durable on-disk
    /// checkpoint intact for later resume.
    pub fn close(&mut self) {
        self.consumer.close();
    }

    /// Close this in-memory handle and reclaim its private standing-query
    /// circuit nodes while preserving its durable on-disk checkpoint.
    pub fn close_and_release<V: Vfs + Clone>(
        &mut self,
        database: &mut Database<V>,
        cx: &QueryCx,
        policy: GqlQueryPolicy,
    ) -> Result<usize, SubscriptionError> {
        self.consumer.close_and_release(database, cx, policy)
    }

    /// Host-owned bounded shutdown reclamation preserving the on-disk checkpoint.
    pub fn close_and_release_for_shutdown<V: Vfs + Clone>(
        &mut self,
        database: &mut Database<V>,
        cx: &QueryCx,
    ) -> Result<usize, SubscriptionError> {
        self.consumer.close_and_release_for_shutdown(database, cx)
    }

    /// Consume this wrapper and yield its private `NativeSubscription` solely
    /// for host-worker circuit retirement (preserving on-disk durability).
    pub fn into_native_for_retirement(self) -> NativeSubscription {
        self.consumer
    }
}

impl<V: Vfs + Clone> Database<V> {
    /// Prepare `SUBSCRIBE TO <query>` and register a durable standing-query
    /// subscription with crash-safe dual-slot checkpoints on disk.
    #[allow(clippy::too_many_arguments)]
    pub async fn subscribe_durable_native(
        &mut self,
        commit_cx: &CommitCx,
        query_cx: &QueryCx,
        statement: &str,
        params: &GqlParameters,
        resolver: impl GraphSymbolResolver,
        scope: Option<&PlannerPredicates>,
        config: DurableSubscriptionConfig,
    ) -> Result<
        (
            DurableSubscription,
            Arc<SubscriptionBatch>,
            DurableResumeToken,
        ),
        DurableSubscriptionError,
    > {
        commit_cx
            .checkpoint()
            .map_err(DurableSubscriptionError::Interrupted)?;
        query_cx
            .checkpoint()
            .map_err(DurableSubscriptionError::Interrupted)?;
        self.ensure_readable()?;
        let lowered = fgdb_gql::GqlMapArgumentText::lower_fields(statement, params);
        let (text, params) = lowered
            .as_ref()
            .map_or((statement, params), |(lowered, derived)| {
                (lowered.text(), derived)
            });
        let prepared = PreparedNativeRead::prepare_subscription(query_cx, text, params, resolver)?;
        prepared
            .subscribe_durable(self, commit_cx, query_cx, text, params, scope, config)
            .await
    }

    /// Prepare `SUBSCRIBE TO <query>` and resume a durable standing-query
    /// subscription from its authenticated checkpoint and `token`.
    #[allow(clippy::too_many_arguments)]
    pub async fn resume_durable_native(
        &mut self,
        commit_cx: &CommitCx,
        query_cx: &QueryCx,
        statement: &str,
        params: &GqlParameters,
        resolver: impl GraphSymbolResolver,
        scope: Option<&PlannerPredicates>,
        config: DurableSubscriptionConfig,
        token: &DurableResumeToken,
    ) -> Result<DurableSubscription, DurableSubscriptionError> {
        commit_cx
            .checkpoint()
            .map_err(DurableSubscriptionError::Interrupted)?;
        query_cx
            .checkpoint()
            .map_err(DurableSubscriptionError::Interrupted)?;
        self.ensure_readable()?;
        let lowered = fgdb_gql::GqlMapArgumentText::lower_fields(statement, params);
        let (text, params) = lowered
            .as_ref()
            .map_or((statement, params), |(lowered, derived)| {
                (lowered.text(), derived)
            });
        let prepared = PreparedNativeRead::prepare_subscription(query_cx, text, params, resolver)?;
        prepared
            .resume_durable(
                self, commit_cx, query_cx, text, params, scope, config, token,
            )
            .await
    }

    /// Durably advance the standing-query history retention floor to `floor`.
    ///
    /// Persists an authenticated dual-slot retention floor record under
    /// `<db_dir>/derived/standing/` and also retires the in-memory delta window
    /// through `floor`. Any durable subscription resuming from a cut strictly
    /// below `floor` fails closed with `HistoryCompacted` even after reopen.
    pub async fn advance_standing_retention_floor(
        &mut self,
        cx: &CommitCx,
        floor: CommitSeq,
    ) -> Result<CommitSeq, DurableSubscriptionError> {
        cx.checkpoint()
            .map_err(DurableSubscriptionError::Interrupted)?;
        self.ensure_readable()?;
        self.snapshot.check_frontier(floor)?;
        let db_dir = self.coordinator.database_dir().to_path_buf();
        let (prev_gen, prev_floor) =
            match store::load_retention_floor(cx, &self.vfs, &db_dir, &self.keys).await? {
                store::RetentionFloorLoad::Missing => (0_u64, CommitSeq::ORIGIN),
                store::RetentionFloorLoad::Valid(record) => (record.generation, record.floor),
                store::RetentionFloorLoad::Corrupted(detail) => {
                    return Err(DurableSubscriptionError::Codec(format!(
                        "existing standing retention floor is corrupted: {detail}"
                    )));
                }
            };
        let next_floor = floor.max(prev_floor).max(self.delta_retention_floor);
        let next_gen = prev_gen.checked_add(1).ok_or_else(|| {
            DurableSubscriptionError::Codec("retention floor generation exhausted".to_owned())
        })?;
        store::write_retention_floor(
            cx,
            &self.vfs,
            &db_dir,
            &self.keys,
            codec::RetentionFloorRecord {
                generation: next_gen,
                floor: next_floor,
            },
        )
        .await?;
        let _ = self.retire_delta_history(next_floor)?;
        Ok(next_floor)
    }

    /// Inspect the effective durable + in-memory standing-query history
    /// retention floor.
    pub async fn standing_retention_floor(
        &self,
        cx: &CommitCx,
    ) -> Result<CommitSeq, DurableSubscriptionError> {
        cx.checkpoint()
            .map_err(DurableSubscriptionError::Interrupted)?;
        self.ensure_readable()?;
        let db_dir = self.coordinator.database_dir();
        let durable = match store::load_retention_floor(cx, &self.vfs, db_dir, &self.keys).await? {
            store::RetentionFloorLoad::Missing => CommitSeq::ORIGIN,
            store::RetentionFloorLoad::Valid(record) => record.floor,
            store::RetentionFloorLoad::Corrupted(detail) => {
                return Err(DurableSubscriptionError::Codec(detail));
            }
        };
        Ok(durable.max(self.effective_delta_retention_floor()))
    }

    /// Locate the two alternating durable checkpoint slot paths on disk for
    /// `subscription_id` (for operator diagnostics and fault-injection tests).
    pub fn durable_standing_query_slot_paths(
        &self,
        subscription_id: &str,
    ) -> Result<[PathBuf; 2], DurableSubscriptionError> {
        validate_subscription_id(subscription_id)?;
        let paths = store::slot_paths(self.coordinator.database_dir(), &self.keys, subscription_id);
        Ok(paths.slots)
    }
}
