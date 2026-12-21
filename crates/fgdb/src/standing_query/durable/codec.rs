//! Canonical authenticated binary codecs for durable standing-query checkpoints,
//! resume tokens, and durable retention floors (`#![forbid(unsafe_code)]`).
//!
//! All on-disk records and resume tokens are authenticated with domain-separated
//! BLAKE3 keyed hashes derived from `DatabaseKeys`, checked in constant time,
//! and require exact length consumption with zero trailing bytes.

use super::{DurableRetentionPolicy, DurableSubscriptionError};
use crate::{DatabaseKeys, NativePlanCertificate, PreparedNativeRead, QueryValue};
use fgdb_chronicle::root::IdentityTuple;
use fgdb_crypto::{Digest, Hasher, derive_key, keyed_hash};
use fgdb_delta_types::{LimbLimit, SchemaEpoch, ZSet, ZWeight};
use fgdb_gql::algebra::GraphValueRow;
use fgdb_gql::{GqlParameters, GraphExactAverage};
use fgdb_types::ids::ObjectId;
use fgdb_types::{CanonicalScalarResolver, CommitSeq};
use fgdb_warden::PlannerPredicates;

const CHECKPOINT_MAGIC: [u8; 4] = *b"FGDS";
const CHECKPOINT_VERSION_V1: u16 = 1;
const TOKEN_MAGIC: [u8; 4] = *b"FGRT";
const TOKEN_VERSION_V1: u16 = 1;
const RETENTION_FLOOR_MAGIC: [u8; 4] = *b"FGSR";
const RETENTION_FLOOR_VERSION_V1: u16 = 1;
const BAG_DOMAIN: &[u8] = b"fgdb:durable-standing-bag:v1\0";

const MAX_COLUMNS: usize = 1024;
const MAX_COLUMN_NAME_BYTES: usize = 4096;
const MAX_STATEMENT_BYTES: usize = 1 << 20;
const MAX_PARAMETERS_BYTES: usize = 4 * 1024 * 1024;
const MAX_SUBSCRIPTION_ID_BYTES: usize = 128;
const LIMBS: LimbLimit = LimbLimit::new(4);

pub(super) const TOKEN_ENCODED_BYTES: usize =
    4 + 2 + 2 + 32 + 32 + 8 + 8 + 32 + 32 + 8 + 1 + 8 + 8 + 8 + 32 + 32;
pub(super) const RETENTION_FLOOR_ENCODED_BYTES: usize = 4 + 2 + 2 + 32 + 8 + 8 + 32;

pub(super) fn slot_mac_key(keys: &DatabaseKeys) -> [u8; 32] {
    derive_key("fgdb:durable-standing-query:slot-mac:v1", keys.dek())
}

pub(super) fn token_mac_key(keys: &DatabaseKeys) -> [u8; 32] {
    derive_key("fgdb:durable-standing-query:token-mac:v1", keys.dek())
}

pub(super) fn retention_floor_mac_key(keys: &DatabaseKeys) -> [u8; 32] {
    derive_key("fgdb:durable-standing-query:floor-mac:v1", keys.dek())
}

pub(super) fn subscription_id_hash(keys: &DatabaseKeys, subscription_id: &str) -> [u8; 32] {
    let key = derive_key("fgdb:durable-standing-query:sub-id:v1", keys.k_oid());
    let mut input = Vec::with_capacity(32 + subscription_id.len());
    input.extend_from_slice(&keys.namespace.0);
    input.extend_from_slice(subscription_id.as_bytes());
    keyed_hash(&key, &input).0
}

pub(super) fn subscription_dir_stem(keys: &DatabaseKeys, subscription_id: &str) -> String {
    let digest = subscription_id_hash(keys, subscription_id);
    let mut hex = String::with_capacity(32);
    for byte in &digest[..16] {
        use core::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

pub(super) fn source_identity_hash(identity: &IdentityTuple) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update(b"fgdb:durable-standing-query:source-identity:v1\0");
    hasher.update(&identity.database_id);
    hasher.update(&identity.database_security_namespace_id);
    hasher.update(&identity.cluster_incarnation.to_le_bytes());
    hasher.update(&identity.incarnation_continuity_profile_id.to_le_bytes());
    hasher.update(&identity.cluster_incarnation_continuity_digest);
    hasher.update(&identity.continuity_cas_version.to_le_bytes());
    hasher.update(&identity.service_visibility_epoch.to_le_bytes());
    hasher.finalize().0
}

pub(super) fn query_identity_digest(
    prepared: &PreparedNativeRead,
    params: &GqlParameters,
    columns: &[String],
) -> [u8; 32] {
    let plan_cert = NativePlanCertificate::new(prepared, CommitSeq::ORIGIN);
    let params_bytes = params.canonical_bytes();
    let mut hasher = Hasher::new();
    hasher.update(b"fgdb:durable-standing-query:query-identity:v1\0");
    hasher.update(&plan_cert.digest.0);
    hasher.update(&(params_bytes.len() as u64).to_le_bytes());
    hasher.update(&params_bytes);
    hasher.update(&(columns.len() as u64).to_le_bytes());
    for column in columns {
        hasher.update(&(column.len() as u64).to_le_bytes());
        hasher.update(column.as_bytes());
    }
    hasher.finalize().0
}

pub(super) fn auth_scope_digest(
    scope: Option<&PlannerPredicates>,
    authority_commitment: [u8; 32],
) -> Result<[u8; 32], DurableSubscriptionError> {
    let mut hasher = Hasher::new();
    hasher.update(b"fgdb:durable-standing-query:auth-scope:v1\0");
    hasher.update(&authority_commitment);
    match scope {
        None => {
            hasher.update(&[0u8]);
        }
        Some(predicates) => {
            let identity = predicates.authorization_scope_identity().ok_or_else(|| {
                DurableSubscriptionError::Codec(
                    "authorization scope exceeds durable identity ceiling".to_owned(),
                )
            })?;
            hasher.update(&[1u8]);
            hasher.update(&(identity.len() as u64).to_le_bytes());
            hasher.update(&identity);
        }
    }
    Ok(hasher.finalize().0)
}

pub(super) fn bag_digest(encoded_bag: &[u8]) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update(b"fgdb:durable-standing-query:operator-bag:v1\0");
    hasher.update(&(encoded_bag.len() as u64).to_le_bytes());
    hasher.update(encoded_bag);
    hasher.finalize().0
}

pub(super) fn constant_time_eq_32(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn ct_eq_32(left: &[u8; 32], right: &[u8; 32]) -> bool {
    constant_time_eq_32(left, right)
}

struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], String> {
        let (head, tail) = self
            .bytes
            .split_at_checked(len)
            .ok_or_else(|| "truncated durable standing-query record".to_owned())?;
        self.bytes = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, String> {
        let mut buf = [0u8; 2];
        buf.copy_from_slice(self.take(2)?);
        Ok(u16::from_le_bytes(buf))
    }

    fn u64(&mut self) -> Result<u64, String> {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(buf))
    }

    fn i128(&mut self) -> Result<i128, String> {
        let mut buf = [0u8; 16];
        buf.copy_from_slice(self.take(16)?);
        Ok(i128::from_le_bytes(buf))
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], String> {
        let mut buf = [0u8; N];
        buf.copy_from_slice(self.take(N)?);
        Ok(buf)
    }

    fn bytes_prefixed(&mut self, max_len: usize) -> Result<&'a [u8], String> {
        let len = usize::try_from(self.u64()?)
            .map_err(|_| "durable standing-query length overflow".to_owned())?;
        if len > max_len {
            return Err("durable standing-query field exceeds maximum size".to_owned());
        }
        self.take(len)
    }

    fn string_prefixed(&mut self, max_len: usize) -> Result<String, String> {
        let raw = self.bytes_prefixed(max_len)?;
        std::str::from_utf8(raw)
            .map(ToOwned::to_owned)
            .map_err(|_| "durable standing-query field is not valid UTF-8".to_owned())
    }

    fn finish(&self) -> Result<(), String> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err("trailing bytes in durable standing-query record".to_owned())
        }
    }
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

/// Lossless canonical encoding of one compressed `ZSet<Vec<QueryValue>>` bag.
pub(super) fn encode_bag(
    bag: &ZSet<Vec<QueryValue>>,
    max_bytes: usize,
) -> Result<Vec<u8>, DurableSubscriptionError> {
    let mut out = Vec::new();
    let check_limit = |current: usize, extra: usize| -> Result<(), DurableSubscriptionError> {
        let next =
            current
                .checked_add(extra)
                .ok_or(DurableSubscriptionError::CheckpointTooLarge {
                    limit: max_bytes,
                    observed: usize::MAX,
                })?;
        if next > max_bytes {
            return Err(DurableSubscriptionError::CheckpointTooLarge {
                limit: max_bytes,
                observed: next,
            });
        }
        Ok(())
    };
    check_limit(out.len(), BAG_DOMAIN.len() + 8)?;
    out.extend_from_slice(BAG_DOMAIN);
    out.extend_from_slice(&(bag.len() as u64).to_le_bytes());
    for (row, weight) in bag.iter() {
        let (sign, limbs) = weight.canonical_sign_and_limbs();
        let sign_tag = match sign {
            1 => 1u8,
            -1 => 2u8,
            _ => {
                return Err(DurableSubscriptionError::Codec(
                    "noncanonical ZSet weight sign in durable bag".to_owned(),
                ));
            }
        };
        if limbs.is_empty() || limbs.len() > LIMBS.max_limbs() {
            return Err(DurableSubscriptionError::Codec(
                "noncanonical ZSet weight in durable bag".to_owned(),
            ));
        }
        let limb_count = u8::try_from(limbs.len()).map_err(|_| {
            DurableSubscriptionError::Codec(
                "ZSet weight limb count exceeds u8 in durable bag".to_owned(),
            )
        })?;
        check_limit(out.len(), 2 + limbs.len() * 8 + 8)?;
        out.push(sign_tag);
        out.push(limb_count);
        for limb in limbs {
            out.extend_from_slice(&limb.to_le_bytes());
        }
        out.extend_from_slice(&(row.len() as u64).to_le_bytes());
        for cell in row {
            match cell {
                QueryValue::Count(value) => {
                    check_limit(out.len(), 1 + 8)?;
                    out.push(0);
                    out.extend_from_slice(&value.to_le_bytes());
                }
                QueryValue::Integer(value) => {
                    check_limit(out.len(), 1 + 16)?;
                    out.push(1);
                    out.extend_from_slice(&value.to_le_bytes());
                }
                QueryValue::Value(value) => {
                    let wrapped = GraphValueRow::from_owned_values(vec![value.clone()]);
                    let encoded = wrapped.canonical_bytes().map_err(|error| {
                        DurableSubscriptionError::Codec(format!("graph value encode: {error}"))
                    })?;
                    check_limit(out.len(), 1 + 8 + encoded.len())?;
                    out.push(2);
                    push_bytes(&mut out, &encoded);
                }
                QueryValue::Average(avg) => {
                    check_limit(out.len(), 1 + 16 + 8)?;
                    out.push(3);
                    out.extend_from_slice(&avg.numerator().to_le_bytes());
                    out.extend_from_slice(&avg.denominator().to_le_bytes());
                }
            }
        }
    }
    Ok(out)
}

pub(super) fn decode_bag(
    bytes: &[u8],
    expected_columns: usize,
    resolver: Option<&dyn CanonicalScalarResolver>,
) -> Result<ZSet<Vec<QueryValue>>, String> {
    let mut reader = Reader::new(bytes);
    if reader.take(BAG_DOMAIN.len())? != BAG_DOMAIN {
        return Err("invalid durable bag domain".to_owned());
    }
    let entry_count = usize::try_from(reader.u64()?)
        .map_err(|_| "durable bag entry count overflow".to_owned())?;
    // Each entry requires at least sign(1)+limbs_len(1)+1 limb(8)+cols(8)=18 bytes.
    if entry_count > reader.bytes.len() / 18 {
        return Err("durable bag entry count exceeds buffer".to_owned());
    }
    let mut bag = ZSet::new();
    for _ in 0..entry_count {
        let sign_tag = reader.u8()?;
        let sign = match sign_tag {
            1 => 1_i8,
            2 => -1_i8,
            _ => return Err("invalid durable bag weight sign".to_owned()),
        };
        let limb_count = usize::from(reader.u8()?);
        if limb_count == 0 || limb_count > LIMBS.max_limbs() {
            return Err("invalid durable bag weight limb count".to_owned());
        }
        let mut limbs = Vec::with_capacity(limb_count);
        for _ in 0..limb_count {
            limbs.push(reader.u64()?);
        }
        let weight = ZWeight::from_canonical_sign_and_limbs(sign, &limbs, LIMBS)
            .ok_or_else(|| "noncanonical durable bag weight".to_owned())?;
        let width = usize::try_from(reader.u64()?)
            .map_err(|_| "durable bag row width overflow".to_owned())?;
        if width != expected_columns || width > MAX_COLUMNS {
            return Err("durable bag row width disagrees with column schema".to_owned());
        }
        let mut row = Vec::with_capacity(width);
        for _ in 0..width {
            let tag = reader.u8()?;
            let cell = match tag {
                0 => QueryValue::Count(reader.u64()?),
                1 => QueryValue::Integer(reader.i128()?),
                2 => {
                    let raw = reader.bytes_prefixed(bytes.len())?;
                    let decoded = match resolver {
                        Some(resolver) => {
                            GraphValueRow::decode_canonical_with_resolver(raw, resolver)
                        }
                        None => GraphValueRow::decode_stored(raw),
                    }
                    .map_err(|error| format!("durable bag graph value decode: {error}"))?;
                    let values = decoded.values();
                    let [single] = values else {
                        return Err("durable bag cell wrapper must contain one value".to_owned());
                    };
                    QueryValue::Value(single.clone())
                }
                3 => {
                    let numerator = reader.i128()?;
                    let denominator = reader.u64()?;
                    let avg = GraphExactAverage::new(numerator, denominator)
                        .ok_or_else(|| "invalid zero denominator in durable bag".to_owned())?;
                    QueryValue::Average(avg)
                }
                _ => return Err("unknown durable bag cell tag".to_owned()),
            };
            row.push(cell);
        }
        bag.accumulate(row, weight, LIMBS, &mut |_| Ok::<_, ()>(()))
            .map_err(|_| "durable bag ZSet accumulation failed".to_owned())?;
    }
    reader.finish()?;
    if bag.len() != entry_count {
        return Err("durable bag contained duplicate or cancelling keys".to_owned());
    }
    Ok(bag)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CheckpointRecord {
    pub(super) namespace: [u8; 32],
    pub(super) subscription_id_hash: [u8; 32],
    pub(super) subscription_generation: u64,
    pub(super) checkpoint_generation: u64,
    pub(super) source_identity_hash: [u8; 32],
    pub(super) query_identity_digest: [u8; 32],
    pub(super) auth_scope_digest: [u8; 32],
    pub(super) schema_epoch: SchemaEpoch,
    pub(super) catalog_root: Option<ObjectId>,
    pub(super) source_cut: CommitSeq,
    pub(super) source_cut_chain_hash: Digest,
    pub(super) visible_frontier: CommitSeq,
    pub(super) acknowledged_physical_seq: Option<CommitSeq>,
    pub(super) acknowledged_chain_hash: Digest,
    pub(super) acknowledged_visible_seq: CommitSeq,
    pub(super) acknowledged_serial: u64,
    pub(super) retention: DurableRetentionPolicy,
    pub(super) operator_state_digest: [u8; 32],
    pub(super) subscription_id: String,
    pub(super) statement: String,
    pub(super) parameters_canonical: Vec<u8>,
    pub(super) columns: Vec<String>,
    pub(super) materialized_bag: Vec<u8>,
}

impl CheckpointRecord {
    pub(super) fn encode(
        &self,
        keys: &DatabaseKeys,
        max_bytes: usize,
    ) -> Result<Vec<u8>, DurableSubscriptionError> {
        let mut out = Vec::new();
        out.extend_from_slice(&CHECKPOINT_MAGIC);
        out.extend_from_slice(&CHECKPOINT_VERSION_V1.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&self.namespace);
        out.extend_from_slice(&self.subscription_id_hash);
        out.extend_from_slice(&self.subscription_generation.to_le_bytes());
        out.extend_from_slice(&self.checkpoint_generation.to_le_bytes());
        out.extend_from_slice(&self.source_identity_hash);
        out.extend_from_slice(&self.query_identity_digest);
        out.extend_from_slice(&self.auth_scope_digest);
        out.extend_from_slice(&self.schema_epoch.0.to_le_bytes());
        match self.catalog_root {
            Some(oid) => {
                out.push(1);
                out.extend_from_slice(&oid.0);
            }
            None => {
                out.push(0);
                out.extend_from_slice(&[0u8; 32]);
            }
        }
        out.extend_from_slice(&self.source_cut.0.to_le_bytes());
        out.extend_from_slice(&self.source_cut_chain_hash.0);
        out.extend_from_slice(&self.visible_frontier.0.to_le_bytes());
        match self.acknowledged_physical_seq {
            Some(seq) => {
                out.push(1);
                out.extend_from_slice(&seq.0.to_le_bytes());
            }
            None => {
                out.push(0);
                out.extend_from_slice(&0u64.to_le_bytes());
            }
        }
        out.extend_from_slice(&self.acknowledged_chain_hash.0);
        out.extend_from_slice(&self.acknowledged_visible_seq.0.to_le_bytes());
        out.extend_from_slice(&self.acknowledged_serial.to_le_bytes());
        out.extend_from_slice(&(self.retention.max_ticks as u64).to_le_bytes());
        out.extend_from_slice(&(self.retention.max_rows as u64).to_le_bytes());
        out.extend_from_slice(&(self.retention.max_payload_units as u64).to_le_bytes());
        out.extend_from_slice(&(self.retention.max_checkpoint_bytes as u64).to_le_bytes());
        out.extend_from_slice(&self.operator_state_digest);

        push_bytes(&mut out, self.subscription_id.as_bytes());
        push_bytes(&mut out, self.statement.as_bytes());
        push_bytes(&mut out, &self.parameters_canonical);
        out.extend_from_slice(&(self.columns.len() as u64).to_le_bytes());
        for column in &self.columns {
            push_bytes(&mut out, column.as_bytes());
        }
        push_bytes(&mut out, &self.materialized_bag);

        let total_with_mac = out.len().saturating_add(32);
        if total_with_mac > max_bytes {
            return Err(DurableSubscriptionError::CheckpointTooLarge {
                limit: max_bytes,
                observed: total_with_mac,
            });
        }
        let mac = keyed_hash(&slot_mac_key(keys), &out).0;
        out.extend_from_slice(&mac);
        Ok(out)
    }

    pub(super) fn decode_and_verify(keys: &DatabaseKeys, raw: &[u8]) -> Result<Self, String> {
        if raw.len() < 32 + 8 {
            return Err("checkpoint file is truncated".to_owned());
        }
        let (body, mac_slice) = raw.split_at(raw.len() - 32);
        let mut stored_mac = [0u8; 32];
        stored_mac.copy_from_slice(mac_slice);
        let expected_mac = keyed_hash(&slot_mac_key(keys), body).0;
        if !ct_eq_32(&expected_mac, &stored_mac) {
            return Err("checkpoint BLAKE3 MAC authentication failed".to_owned());
        }
        let mut reader = Reader::new(body);
        if reader.array::<4>()? != CHECKPOINT_MAGIC {
            return Err("checkpoint magic mismatch".to_owned());
        }
        let version = reader.u16()?;
        let flags = reader.u16()?;
        if version != CHECKPOINT_VERSION_V1 || flags != 0 {
            return Err("unsupported checkpoint version or flags".to_owned());
        }
        let namespace = reader.array::<32>()?;
        if namespace != keys.namespace.0 {
            return Err("checkpoint namespace mismatch".to_owned());
        }
        let sub_id_hash = reader.array::<32>()?;
        let subscription_generation = reader.u64()?;
        let checkpoint_generation = reader.u64()?;
        if subscription_generation == 0 || checkpoint_generation == 0 {
            return Err("checkpoint generation must be nonzero".to_owned());
        }
        let source_identity_hash = reader.array::<32>()?;
        let query_identity_digest = reader.array::<32>()?;
        let auth_scope_digest = reader.array::<32>()?;
        let schema_epoch = SchemaEpoch(reader.u64()?);
        let catalog_root_present = reader.u8()?;
        let catalog_root_bytes = reader.array::<32>()?;
        let catalog_root = match catalog_root_present {
            0 => {
                if catalog_root_bytes != [0u8; 32] {
                    return Err("nonzero absent catalog root".to_owned());
                }
                None
            }
            1 => Some(ObjectId(catalog_root_bytes)),
            _ => return Err("invalid catalog root presence tag".to_owned()),
        };
        let source_cut = CommitSeq(reader.u64()?);
        let source_cut_chain_hash = Digest(reader.array::<32>()?);
        let visible_frontier = CommitSeq(reader.u64()?);
        let ack_present = reader.u8()?;
        let ack_seq_raw = reader.u64()?;
        let acknowledged_physical_seq = match ack_present {
            0 => {
                if ack_seq_raw != 0 {
                    return Err("nonzero unacknowledged sequence".to_owned());
                }
                None
            }
            1 => Some(CommitSeq(ack_seq_raw)),
            _ => return Err("invalid acknowledgement presence tag".to_owned()),
        };
        let acknowledged_chain_hash = Digest(reader.array::<32>()?);
        let acknowledged_visible_seq = CommitSeq(reader.u64()?);
        let acknowledged_serial = reader.u64()?;
        let max_ticks = usize::try_from(reader.u64()?)
            .map_err(|_| "retention max_ticks overflow".to_owned())?;
        let max_rows =
            usize::try_from(reader.u64()?).map_err(|_| "retention max_rows overflow".to_owned())?;
        let max_payload_units = usize::try_from(reader.u64()?)
            .map_err(|_| "retention max_payload_units overflow".to_owned())?;
        let max_checkpoint_bytes = usize::try_from(reader.u64()?)
            .map_err(|_| "retention max_checkpoint_bytes overflow".to_owned())?;
        let retention = DurableRetentionPolicy {
            max_ticks,
            max_rows,
            max_payload_units,
            max_checkpoint_bytes,
        };
        if !retention.is_valid() {
            return Err("checkpoint retention policy is invalid".to_owned());
        }
        let operator_state_digest = reader.array::<32>()?;

        let subscription_id = reader.string_prefixed(MAX_SUBSCRIPTION_ID_BYTES)?;
        if subscription_id_hash(keys, &subscription_id) != sub_id_hash {
            return Err("checkpoint subscription id hash mismatch".to_owned());
        }
        let statement = reader.string_prefixed(MAX_STATEMENT_BYTES)?;
        let parameters_canonical = reader.bytes_prefixed(MAX_PARAMETERS_BYTES)?.to_vec();
        let col_count = usize::try_from(reader.u64()?)
            .map_err(|_| "checkpoint column count overflow".to_owned())?;
        if col_count > MAX_COLUMNS {
            return Err("checkpoint column count exceeds limit".to_owned());
        }
        let mut columns = Vec::with_capacity(col_count);
        for _ in 0..col_count {
            columns.push(reader.string_prefixed(MAX_COLUMN_NAME_BYTES)?);
        }
        let materialized_bag = reader.bytes_prefixed(body.len())?.to_vec();
        reader.finish()?;

        if bag_digest(&materialized_bag) != operator_state_digest {
            return Err("checkpoint operator state digest disagrees with stored bag".to_owned());
        }

        Ok(Self {
            namespace,
            subscription_id_hash: sub_id_hash,
            subscription_generation,
            checkpoint_generation,
            source_identity_hash,
            query_identity_digest,
            auth_scope_digest,
            schema_epoch,
            catalog_root,
            source_cut,
            source_cut_chain_hash,
            visible_frontier,
            acknowledged_physical_seq,
            acknowledged_chain_hash,
            acknowledged_visible_seq,
            acknowledged_serial,
            retention,
            operator_state_digest,
            subscription_id,
            statement,
            parameters_canonical,
            columns,
            materialized_bag,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TokenFields {
    pub(super) namespace: [u8; 32],
    pub(super) subscription_id_hash: [u8; 32],
    pub(super) subscription_generation: u64,
    pub(super) checkpoint_generation: u64,
    pub(super) query_identity_digest: [u8; 32],
    pub(super) auth_scope_digest: [u8; 32],
    pub(super) schema_epoch: SchemaEpoch,
    pub(super) acknowledged_physical_seq: Option<CommitSeq>,
    pub(super) acknowledged_visible_seq: CommitSeq,
    pub(super) acknowledged_serial: u64,
    pub(super) acknowledged_chain_hash: Digest,
}

impl TokenFields {
    pub(super) fn from_checkpoint(record: &CheckpointRecord) -> Self {
        Self {
            namespace: record.namespace,
            subscription_id_hash: record.subscription_id_hash,
            subscription_generation: record.subscription_generation,
            checkpoint_generation: record.checkpoint_generation,
            query_identity_digest: record.query_identity_digest,
            auth_scope_digest: record.auth_scope_digest,
            schema_epoch: record.schema_epoch,
            acknowledged_physical_seq: record.acknowledged_physical_seq,
            acknowledged_visible_seq: record.acknowledged_visible_seq,
            acknowledged_serial: record.acknowledged_serial,
            acknowledged_chain_hash: record.acknowledged_chain_hash,
        }
    }

    pub(super) fn encode(&self, keys: &DatabaseKeys) -> Vec<u8> {
        let mut out = Vec::with_capacity(TOKEN_ENCODED_BYTES);
        out.extend_from_slice(&TOKEN_MAGIC);
        out.extend_from_slice(&TOKEN_VERSION_V1.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&self.namespace);
        out.extend_from_slice(&self.subscription_id_hash);
        out.extend_from_slice(&self.subscription_generation.to_le_bytes());
        out.extend_from_slice(&self.checkpoint_generation.to_le_bytes());
        out.extend_from_slice(&self.query_identity_digest);
        out.extend_from_slice(&self.auth_scope_digest);
        out.extend_from_slice(&self.schema_epoch.0.to_le_bytes());
        match self.acknowledged_physical_seq {
            Some(seq) => {
                out.push(1);
                out.extend_from_slice(&seq.0.to_le_bytes());
            }
            None => {
                out.push(0);
                out.extend_from_slice(&0u64.to_le_bytes());
            }
        }
        out.extend_from_slice(&self.acknowledged_visible_seq.0.to_le_bytes());
        out.extend_from_slice(&self.acknowledged_serial.to_le_bytes());
        out.extend_from_slice(&self.acknowledged_chain_hash.0);
        let mac = keyed_hash(&token_mac_key(keys), &out).0;
        out.extend_from_slice(&mac);
        debug_assert_eq!(out.len(), TOKEN_ENCODED_BYTES);
        out
    }

    pub(super) fn decode_unverified(raw: &[u8]) -> Result<(Self, [u8; 32]), String> {
        if raw.len() != TOKEN_ENCODED_BYTES {
            return Err("resume token length mismatch".to_owned());
        }
        let (body, mac_slice) = raw.split_at(TOKEN_ENCODED_BYTES - 32);
        let mut stored_mac = [0u8; 32];
        stored_mac.copy_from_slice(mac_slice);
        let mut reader = Reader::new(body);
        if reader.array::<4>()? != TOKEN_MAGIC {
            return Err("resume token magic mismatch".to_owned());
        }
        let version = reader.u16()?;
        let flags = reader.u16()?;
        if version != TOKEN_VERSION_V1 || flags != 0 {
            return Err("unsupported resume token version or flags".to_owned());
        }
        let namespace = reader.array::<32>()?;
        let subscription_id_hash = reader.array::<32>()?;
        let subscription_generation = reader.u64()?;
        let checkpoint_generation = reader.u64()?;
        if subscription_generation == 0 || checkpoint_generation == 0 {
            return Err("resume token generation must be nonzero".to_owned());
        }
        let query_identity_digest = reader.array::<32>()?;
        let auth_scope_digest = reader.array::<32>()?;
        let schema_epoch = SchemaEpoch(reader.u64()?);
        let ack_present = reader.u8()?;
        let ack_seq_raw = reader.u64()?;
        let acknowledged_physical_seq = match ack_present {
            0 => {
                if ack_seq_raw != 0 {
                    return Err("nonzero unacknowledged token sequence".to_owned());
                }
                None
            }
            1 => Some(CommitSeq(ack_seq_raw)),
            _ => return Err("invalid token acknowledgement tag".to_owned()),
        };
        let acknowledged_visible_seq = CommitSeq(reader.u64()?);
        let acknowledged_serial = reader.u64()?;
        let acknowledged_chain_hash = Digest(reader.array::<32>()?);
        reader.finish()?;
        Ok((
            Self {
                namespace,
                subscription_id_hash,
                subscription_generation,
                checkpoint_generation,
                query_identity_digest,
                auth_scope_digest,
                schema_epoch,
                acknowledged_physical_seq,
                acknowledged_visible_seq,
                acknowledged_serial,
                acknowledged_chain_hash,
            },
            stored_mac,
        ))
    }

    pub(super) fn verify_raw(keys: &DatabaseKeys, raw: &[u8]) -> Result<Self, String> {
        let (fields, stored_mac) = Self::decode_unverified(raw)?;
        let expected_mac = keyed_hash(&token_mac_key(keys), &raw[..TOKEN_ENCODED_BYTES - 32]).0;
        if !ct_eq_32(&expected_mac, &stored_mac) {
            return Err("resume token MAC verification failed".to_owned());
        }
        if fields.namespace != keys.namespace.0 {
            return Err("resume token namespace mismatch".to_owned());
        }
        Ok(fields)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RetentionFloorRecord {
    pub(super) generation: u64,
    pub(super) floor: CommitSeq,
}

impl RetentionFloorRecord {
    pub(super) fn encode(self, keys: &DatabaseKeys) -> Vec<u8> {
        let mut out = Vec::with_capacity(RETENTION_FLOOR_ENCODED_BYTES);
        out.extend_from_slice(&RETENTION_FLOOR_MAGIC);
        out.extend_from_slice(&RETENTION_FLOOR_VERSION_V1.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&keys.namespace.0);
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.floor.0.to_le_bytes());
        let mac = keyed_hash(&retention_floor_mac_key(keys), &out).0;
        out.extend_from_slice(&mac);
        debug_assert_eq!(out.len(), RETENTION_FLOOR_ENCODED_BYTES);
        out
    }

    pub(super) fn decode_and_verify(keys: &DatabaseKeys, raw: &[u8]) -> Result<Self, String> {
        if raw.len() != RETENTION_FLOOR_ENCODED_BYTES {
            return Err("retention floor record length mismatch".to_owned());
        }
        let (body, mac_slice) = raw.split_at(RETENTION_FLOOR_ENCODED_BYTES - 32);
        let mut stored_mac = [0u8; 32];
        stored_mac.copy_from_slice(mac_slice);
        let expected_mac = keyed_hash(&retention_floor_mac_key(keys), body).0;
        if !ct_eq_32(&expected_mac, &stored_mac) {
            return Err("retention floor MAC verification failed".to_owned());
        }
        let mut reader = Reader::new(body);
        if reader.array::<4>()? != RETENTION_FLOOR_MAGIC {
            return Err("retention floor magic mismatch".to_owned());
        }
        let version = reader.u16()?;
        let flags = reader.u16()?;
        if version != RETENTION_FLOOR_VERSION_V1 || flags != 0 {
            return Err("unsupported retention floor version or flags".to_owned());
        }
        let namespace = reader.array::<32>()?;
        if namespace != keys.namespace.0 {
            return Err("retention floor namespace mismatch".to_owned());
        }
        let generation = reader.u64()?;
        let floor = CommitSeq(reader.u64()?);
        reader.finish()?;
        if generation == 0 {
            return Err("retention floor generation must be nonzero".to_owned());
        }
        Ok(Self { generation, floor })
    }
}
