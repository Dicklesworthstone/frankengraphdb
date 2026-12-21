//! `fgdbd`: FrankenGraphDB's server posture (plan §13 item 2, Appendix D).
//!
//! The server composes the embedded engine behind `fgdb-protocol`'s FGP
//! connection machine over asupersync TCP or TLS 1.3. It reimplements none of the
//! engine: every statement runs through the same capability-authorized
//! sessions an embedded host would use. Autocommit creates a fresh session;
//! explicit transactions retain their original native owner and cumulative
//! Warden allowance. Signature, scope, expiry, signed budgets and issuer
//! retirement remain checked at every statement and completion, and
//! security applies before expansion (FG-INV-20), never as a result filter.
//!
//! FGP also rechecks the selected issuer's cooperative retirement fence and
//! token expiry before every physical output write and flush, including READY,
//! credit-delayed results, subscription batches, and resumed partial writes.
//! These checks use the existing host clock; they do not implement the plan's
//! durable audit release, time-authority evidence, or revocation barriers.
//!
//! # What is served (a subset of Appendix D, never a substitute)
//!
//! - The handshake `HELLO -> HELLO_ACK -> AUTH -> AUTH_OK -> SELECT_DATABASE
//!   -> READY`, with the session binding derived from the HELLO/HELLO_ACK/AUTH
//!   transcript under a per-process server secret before AUTH_OK is encoded,
//!   plus live credential rotation via `AUTH_REFRESH -> AUTH_REFRESHED`.
//!   A nonexistent and an unauthorized database share one failure surface.
//! - WebSocket binary transport at `/v1/fgp` with the `fgp.v1` subprotocol,
//!   explicit Host and browser Origin allowlists, and the same FGP machine.
//!   One 30-second establishment budget covers upgrade through READY; TLS
//!   configuration applies with HTTP/1.1 ALPN. Fragmented and coalesced binary
//!   messages preserve the FGP byte stream, while text messages refuse.
//! - Native FGP over one bidirectional HTTP/2 POST at `/v1/fgp`, with
//!   `application/fgp` bodies and an explicit authority allowlist. Native FGP
//!   streams, credit and authorization remain inside that one transport stream.
//!   TLS uses `h2` ALPN; cleartext requires HTTP/2 prior knowledge. One setup
//!   deadline covers the HTTP/2 preface through the FGP READY flush.
//! - `EXECUTE` of one GQL read (`Read`, `ReadStream`, or `ReadOrdered` when
//!   `--query-scratch-dir` is configured), one autocommit write program
//!   (`Write`), or one live changefeed subscription (`Subscribe` delivering
//!   `SUBSCRIPTION_BATCH` frames and `SUBSCRIPTION_RESET` on authoritative
//!   recovery), plus `EXECUTE_BATCH` for atomic parameterized no-`RETURN`
//!   writes and connection-scoped reusable read and stats-only write templates via
//!   `PREPARE`/`PREPARED`, `EXECUTE_PREPARED`, and
//!   `RELEASE_PREPARED`/`PREPARED_RELEASED`.
//!   Authorized write chains carry bindings across `WITH`, compose creation,
//!   vertex and relationship `MERGE` steps, and support `ON CREATE`/`ON MATCH`
//!   actions plus terminal `SET`, `REMOVE`, and `DELETE`. Creating MERGE
//!   chains hold admitted effects for one ordered preparation and commit.
//! - Connection-scoped explicit FGP writes through `BEGIN_TRANSACTION`,
//!   `EXECUTE_TRANSACTION`, `COMMIT_TRANSACTION` and `ROLLBACK_TRANSACTION`.
//!   Statements share one authorized native workspace, see staged effects and
//!   deliver distinct provisional `TRANSACTION_RESULT_CHUNK/END` frames.
//!   Only COMMIT publishes. Failed statements, rejected delivery (including a
//!   late cancellation), disconnect, drain and recovery discard the prefix.
//!   The retained owner holds no database lock between messages.
//! - Results as the session-owned, ephemeral `SNAPSHOT_RESULT_CHUNK` /
//!   `SNAPSHOT_RESULT_END` class on a server-minted child stream, under
//!   per-stream byte-and-row flow credit replenished by `WINDOW_UPDATE`.
//! - `QUERY_CANCEL` (sender control only), `PING`/`PONG`, `DRAIN`/`GOODBYE`,
//!   and supervised authoritative recovery per served database.
//! - HTTP/1.1 JSON (`/v1/health`, `/v1/databases/<name>/schema`, `/query`,
//!   `/write`, `/write-batch`, Admin-only `/compact` and `/scrub`) and the Bolt-compat profile
//!   (the `BoltCompatProfileV1` read base plus bounded autocommit writes with
//!   `RETURN` and explicit native write transactions) over the same authorized
//!   execution boundary; optional TLS 1.3 protects every configured listener.
//!   Explicit writes retain one private workspace across statements, expose
//!   read-your-own-writes for graph reads and exact aggregates, and publish
//!   only at `COMMIT`. Preparation shares the retained capability allowance.
//!   Provisional output
//!   remains bounded and capability-masked; `ROLLBACK`, `RESET` and disconnect
//!   discard the unpublished workspace.
//! - Trusted embedding hosts can compact and scrub a served database through
//!   [`Server::compact_database`] and [`Server::scrub_database`] while its
//!   writer lease remains held. Maintenance shares ordinary write admission,
//!   snapshot publication, and supervised recovery. Operators
//!   can opt in per database to fixed compaction/scrub intervals in `fgdbd`;
//!   [`Server::run_maintenance`] drives the same operations under host ownership.
//!   The HTTP maintenance routes use the same engine operations and require
//!   a separate unrestricted Warden Admin token;
//!   ordinary read/write tokens cannot authorize it. Admin grants no queries.
//!
//! Not served, and refused with a typed error rather than approximated: the
//! durable `PublishedResultStream` class with `RESULT_ACK`/`RESULT_RELEASE`,
//! durable transaction ownership/reattachment, durable subscriptions, and
//! gRPC, HTTP/2 JSON routes, and HTTP/2 transport-stream multiplexing.
//! Results are ephemeral. Autocommit results follow native completion, while
//! explicit transaction rows are provisional until `COMMIT`. Disconnect can
//! lose undelivered rows and abandons an uncommitted explicit workspace; it
//! cannot undo a published commit or establish an ambiguous commit's outcome.
//!
//! Served databases resolve names from the selected durable catalog. Resident
//! reads can use additional operator-declared [`Symbols`]. Buffered reads
//! require every configured binding to exist in the selected catalog.

#![forbid(unsafe_code)]
// The authorized write path's future (execute::write -> AuthorizedWriteSession
// -> native script session -> RestrictedFuture) nests deeper than the default
// limit of 128 when proving it Send, which the recursion_depth_exceeding_limit
// future-incompatibility lint (rust-lang/rust#159228) rejects under -D warnings.
#![recursion_limit = "256"]

pub mod aegis;
mod backup;
mod beacon;
mod bolt;
mod buffered;
mod commits;
mod connection;
mod convert;
mod execute;
mod http;
mod keys;
mod maintenance;
mod ordered;
mod recovery;
mod shutdown;
mod symbols;
mod tls;
mod websocket;

pub use aegis::{AegisReplicaCoordinator, SingleMemberPublisher};
pub use backup::{BackupError, HistoryBackup};
pub use beacon::{BeaconCheckpointReport, BeaconIndexConfig, BeaconIndexStatus};
pub use buffered::{BufferedDefaultRead, BufferedReadConfig};
pub use execute::{DurableDelivery, ServedDurableError, ServedDurableSubscription};
pub use fgdb_protocol::http2::Http2Config;
pub use fgdb_resource::{
    Admitted as AdmittedResources, ResourceAxis, ResourceCeiling, ResourceError, ResourceVector,
};
pub use keys::{
    KeyFileError, parse_key_lines, read_database_keys, read_database_keys_with_options,
    read_issuer_key, read_passphrase_file,
};
pub use maintenance::{
    HistoryBackupSchedule, MaintenanceEvent, MaintenanceSchedule, MaintenanceScheduleError,
    ScheduledMaintenanceEvent,
};
pub use ordered::OrderedReadConfig;
pub use recovery::DatabaseStatus;
pub use shutdown::Shutdown;
pub use symbols::{SymbolConflict, Symbols};
pub use tls::{TlsConfig, TlsConfigError};
pub use websocket::{WebSocketConfig, WebSocketConfigError};

use asupersync::Cx;
use asupersync::http::h1::server::{HostPolicy, Http1Config, Http1Server};
use asupersync::http::h1::types::Response;
use asupersync::net::TcpListener;
use asupersync::runtime::TaskHandle;
use asupersync::security::key::AuthKey;
use asupersync::server::shutdown::ShutdownSignal;
use core::future::poll_fn;
use core::task::Poll;
use fgdb::{Database, DatabaseKeys};
use fgdb_delta_types::{RelationId, SchemaEpoch};
use fgdb_gql::{GqlQueryPolicy, GraphWriteProgramPolicy};
use fgdb_protocol::MAX_HEADER_LEN;
use fgdb_protocol::transport::DuplexIo;
use fgdb_types::PurposeContexts;
use fgdb_warden::{Authority, CapabilityToken, Grant, Restriction};
use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

/// The branch every served capability is scoped to: the engine serves one
/// trunk coordinate per database today.
pub const TRUNK: &str = "main";
/// The graph name bound into every served issuer's signed identity.
pub const GRAPH_NAME: &str = "main";

/// The highest FGP body version this server speaks.
pub const SERVED_VERSION: u16 = fgdb_protocol::PROTOCOL_VERSION;

/// Connection-level ceilings. Every value is a real bound, never "unlimited".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerLimits {
    /// The largest frame the server accepts; it also never sends a frame
    /// larger than the smaller of this and the client's HELLO limit.
    pub max_frame_len: u32,
    /// Flow credit a result stream starts with.
    pub initial_window_bytes: u64,
    pub initial_window_rows: u64,
    /// The most credit a stream may accumulate.
    pub max_window_bytes: u64,
    pub max_window_rows: u64,
    /// Concurrent connections; further connections are closed on accept.
    pub max_connections: usize,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            max_frame_len: 1 << 20,
            initial_window_bytes: 4 << 20,
            initial_window_rows: 1 << 16,
            max_window_bytes: 64 << 20,
            max_window_rows: 1 << 20,
            max_connections: 256,
        }
    }
}

impl ServerLimits {
    fn validate(&self) -> Result<(), ServerError> {
        let frame = u64::from(self.max_frame_len);
        if (self.max_frame_len as usize) < MAX_HEADER_LEN + 1024
            || self.initial_window_bytes < frame
            || self.initial_window_rows == 0
            || self.max_window_bytes < self.initial_window_bytes
            || self.max_window_rows < self.initial_window_rows
            || self.max_connections == 0
        {
            return Err(ServerError::InvalidLimits);
        }
        Ok(())
    }

    /// Inclusive [`ResourceCeiling`] derived from these connection and frame limits.
    #[must_use]
    pub fn frame_resource_ceiling(&self) -> ResourceCeiling {
        ResourceCeiling::new(ResourceVector {
            cpu_micros: u64::MAX,
            memory_bytes: self.max_window_bytes,
            io_bytes: u64::MAX,
            io_ops: self.max_connections as u64,
            network_bytes: u64::from(self.max_frame_len),
        })
    }

    /// Check one frame's network payload and connection window footprint against
    /// [`Self::frame_resource_ceiling`].
    pub fn admit_frame_resources(
        &self,
        payload_bytes: u64,
        window_bytes: u64,
    ) -> Result<AdmittedResources, ResourceError> {
        let mut requested = ResourceVector::ZERO;
        requested.network_bytes = payload_bytes;
        requested.memory_bytes = window_bytes;
        self.frame_resource_ceiling().admit(requested)
    }
}

/// Everything the operator decides about one served database.
pub struct DatabaseConfig {
    /// The selector clients name in SELECT_DATABASE.
    pub name: String,
    pub keys: DatabaseKeys,
    /// Exact time-zone artifact shared by argument binding, query evaluation,
    /// writes, and recovery for this database.
    pub tzdb: Option<Arc<fgdb::PinnedTzdb>>,
    /// The Warden root key whose capabilities this database accepts.
    pub issuer_key: AuthKey,
    /// Bumping the policy epoch invalidates every token issued under the old one.
    pub policy_epoch: u64,
    /// Optional operator declarations layered over the selected durable names.
    /// Exact durable redeclarations are allowed; conflicting names or ids refuse
    /// startup. Extra declarations remain process-local and are not persisted.
    pub symbols: Symbols,
    /// Optional publication pin for configuration bound through a prior
    /// metadata-only open. Startup refuses if that publication has changed.
    pub catalog_frontier: Option<fgdb_types::CommitSeq>,
    /// The native mutation coordinate (the CLI's `--write-relation`).
    pub write_relation: RelationId,
    pub query_policy: GqlQueryPolicy,
    /// Retained read-acceleration budgets for this served database. Other
    /// databases have independent owners; recovery preserves this policy.
    pub read_cache_limits: fgdb::ReadCacheLimits,
    /// Optional mounted Chronicle database whose native capsules can repair
    /// lost objects during startup and supervised recovery. Only the local
    /// verified marker history selects objects. Request bodies cannot set it.
    pub capsule_donor: Option<std::path::PathBuf>,
    /// Additional operator-selected directories to try per missing capsule,
    /// in order. The complete list admits at most eight distinct directories.
    pub capsule_donor_fallbacks: Vec<std::path::PathBuf>,
    /// Operator-declared, commit-maintained text/vector indexes. Definitions
    /// are restored from authenticated checkpoints with bounded delta catch-up,
    /// or rebuilt before startup and authoritative recovery admit readers.
    /// They are bounded process configuration, not a durable schema catalog.
    pub beacon_indexes: Vec<BeaconIndexConfig>,
    pub write_policy: GraphWriteProgramPolicy,
    /// Host ceiling on expanded statements per write program and on sequential
    /// statements in an explicit read-only transaction.
    pub max_statements: usize,
    /// Subscription registrations this database admits over the server's
    /// lifetime: a registration lives as long as the open database.
    pub max_subscriptions: usize,
    /// Bounded replay retention and on-disk checkpoint ceiling for served
    /// standing-query subscriptions.
    pub subscription_retention: fgdb::DurableRetentionPolicy,
    /// Maximum consecutive retained commits combined into one subscription
    /// delta. One preserves atomic tick delivery. Larger values opt every
    /// subscription on this database into exact net-state catch-up: transient
    /// intermediate rows may cancel, while the delivered frontier advances
    /// through the entire range, including empty ticks. Each pull still has
    /// one cumulative signed work/scratch/row allowance. This does not extend
    /// replay retention or enable resumption after disconnect.
    pub subscription_max_coalesced_ticks: NonZeroUsize,
    /// External ordered FGP reads are disabled unless the host supplies a
    /// trusted scratch directory and physical limits. Request bodies cannot
    /// replace those files, limits or the database's shared resident pool.
    pub ordered_reads: Option<OrderedReadConfig>,
    /// Opt FGP source streams and configured ordered reads into bounded
    /// cold-storage sources with shared admission. Ordered reads also require
    /// `ordered_reads`. Durable catalog names and admitted native profiles
    /// are required; differences and the live writer retain resident owners.
    pub buffered_reads: Option<BufferedReadConfig>,
    /// Serve one authenticated publication without opening a writer. Only
    /// buffered FGP source and ordered reads can execute on this database.
    pub buffered_read_only: bool,
}

impl DatabaseConfig {
    /// The `fgdb` CLI's default query limits, in [`Self::set_query_limits`] order.
    pub const DEFAULT_QUERY_LIMITS: [u64; 4] = [100_000, 100_000, 10_000_000, 10_000_000];

    /// The defaults the `fgdb` CLI uses for one invocation.
    #[must_use]
    pub fn new(name: impl Into<String>, keys: DatabaseKeys, issuer_key: AuthKey) -> Self {
        let [records, rows, work, scratch] = Self::DEFAULT_QUERY_LIMITS;
        let query_policy = GqlQueryPolicy::new(records, rows, work, scratch);
        Self {
            name: name.into(),
            keys,
            issuer_key,
            tzdb: None,
            policy_epoch: 1,
            symbols: Symbols::new(),
            catalog_frontier: None,
            write_relation: RelationId(1),
            query_policy,
            read_cache_limits: fgdb::ReadCacheLimits::default(),
            beacon_indexes: Vec::new(),
            write_policy: GraphWriteProgramPolicy::new(query_policy, 100_000, 100_000, 100_000),
            max_statements: 64,
            max_subscriptions: 64,
            subscription_retention: fgdb::DurableRetentionPolicy::default(),
            subscription_max_coalesced_ticks: NonZeroUsize::MIN,
            ordered_reads: None,
            buffered_reads: None,
            buffered_read_only: false,
            capsule_donor: None,
            capsule_donor_fallbacks: Vec::new(),
        }
    }

    /// Replace the per-statement query limits: snapshot records, result rows,
    /// work units and scratch entries, in [`GqlQueryPolicy::new`] order. The
    /// write policy's selection phase gets the same limits, so a write's MATCH
    /// admits exactly what a read can; its effect ceilings are unchanged.
    pub fn set_query_limits(&mut self, [records, rows, work, scratch]: [u64; 4]) {
        self.query_policy = GqlQueryPolicy::new(records, rows, work, scratch);
        self.write_policy.mutations.query = self.query_policy;
    }
}

/// The issuer a served database verifies capabilities with. Token minting
/// (`fgdbd token`) and serving construct it identically, so a token is valid
/// exactly for the database namespace, graph and policy epoch it names.
pub fn issuer(
    key: AuthKey,
    keys: &DatabaseKeys,
    policy_epoch: u64,
) -> Result<Authority, fgdb_warden::Error> {
    Authority::new(
        key,
        keys.namespace,
        GRAPH_NAME,
        SchemaEpoch(0),
        policy_epoch,
    )
}

/// Mint one capability token for `grant`, scoped to [`TRUNK`].
pub fn issue_token(authority: &Authority, grant: &Grant) -> Result<Vec<u8>, fgdb_warden::Error> {
    Ok(authority.issue_at(grant, unix_millis())?.encode())
}

/// Delegate a narrower token offline (`fgdbd attenuate`): append each
/// restriction as a caveat. No issuer key is needed and nothing is
/// authenticated here; a caveat can only narrow, because admission requires
/// every caveat to hold. A malformed or oversized token is refused.
pub fn attenuate_token(
    token: &[u8],
    restrictions: &[Restriction],
) -> Result<Vec<u8>, fgdb_warden::Error> {
    let mut token = CapabilityToken::decode(token)?;
    for restriction in restrictions {
        token = token.attenuate(restriction.clone())?;
    }
    Ok(token.encode())
}

#[derive(Debug)]
pub enum ServerError {
    InvalidLimits,
    DuplicateDatabase(String),
    InvalidDatabaseName,
    Open(fgdb::OpenError),
    BufferedOpen(fgdb::BufferedOpenError),
    InvalidBufferedReadOnly,
    InvalidBufferedDefaultRead,
    CapsuleRecovery(fgdb::CapsuleRecoveryError),
    CapsuleDonorList(fgdb_chronicle::commit::donor::DonorListError),
    Catalog(fgdb::ReadError),
    Symbols(SymbolConflict),
    BufferedSymbols,
    CatalogChanged {
        expected: fgdb_types::CommitSeq,
        actual: fgdb_types::CommitSeq,
    },
    ReadCache(Box<asupersync::error::Error>),
    BeaconConfig {
        name: String,
        reason: String,
    },
    BeaconIndex {
        name: String,
        source: fgdb::DerivedCheckpointError,
    },
    Issuer(fgdb_warden::Error),
    OrderedScratch(std::io::Error),
    Spawn,
}

impl core::fmt::Display for ServerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidLimits => f.write_str("invalid server limits"),
            Self::DuplicateDatabase(name) => write!(f, "database {name:?} is served twice"),
            Self::InvalidDatabaseName => {
                f.write_str("a database name must be 1..=128 bytes of [A-Za-z0-9_.-]")
            }
            Self::Open(error) => write!(f, "cannot open database: {error}"),
            Self::BufferedOpen(error) => write!(f, "cannot open buffered database: {error}"),
            Self::InvalidBufferedReadOnly => f.write_str(
                "a buffered read-only database needs buffered reads and cannot use capsule donors, Beacon indexes or live writer admission",
            ),
            Self::InvalidBufferedDefaultRead => f.write_str(
                "ordered default reads require a buffered read-only database and ordered scratch",
            ),
            Self::CapsuleRecovery(error) => write!(f, "cannot recover served database: {error}"),
            Self::CapsuleDonorList(error) => write!(f, "invalid capsule donors: {error}"),
            Self::Catalog(error) => write!(f, "cannot read database symbol catalog: {error}"),
            Self::Symbols(error) => write!(f, "cannot configure database symbols: {error}"),
            Self::BufferedSymbols => f.write_str(
                "buffered source reads require operator declarations to match durable catalog names",
            ),
            Self::CatalogChanged { expected, actual } => write!(
                f,
                "database publication changed from {} to {} while binding its symbol catalog; retry startup",
                expected.0, actual.0,
            ),
            Self::ReadCache(error) => write!(f, "cannot configure read-cache retention: {error}"),
            Self::BeaconConfig { name, reason } => {
                write!(f, "invalid Beacon index {name:?}: {reason}")
            }
            Self::BeaconIndex { name, source } => {
                write!(
                    f,
                    "cannot restore or rebuild Beacon index {name:?}: {source}"
                )
            }
            Self::Issuer(error) => write!(f, "invalid issuer: {error}"),
            Self::OrderedScratch(error) => write!(f, "cannot configure ordered scratch: {error}"),
            Self::Spawn => f.write_str("the runtime refused to spawn a connection task"),
        }
    }
}
impl core::error::Error for ServerError {}

/// A trusted host's maintenance request could not complete. Engine failures
/// retain their typed source; lifecycle diagnostics are never sent to a client.
#[derive(Debug)]
pub enum MaintenanceError {
    UnknownDatabase(String),
    Interrupted,
    Draining,
    DatabaseUnavailable(DatabaseStatus),
    Engine(fgdb::RebuildError),
}

impl MaintenanceError {
    fn unavailable(cx: &Cx, database: &Served) -> Self {
        if cx.checkpoint().is_err() {
            Self::Interrupted
        } else {
            Self::DatabaseUnavailable(database.db.status())
        }
    }
}

impl core::fmt::Display for MaintenanceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnknownDatabase(name) => write!(f, "database {name:?} is not served"),
            Self::Interrupted => f.write_str("database maintenance was interrupted"),
            Self::Draining => f.write_str("the server is draining"),
            Self::DatabaseUnavailable(status) => {
                write!(f, "database maintenance is unavailable: {status:?}")
            }
            Self::Engine(error) => write!(f, "database maintenance failed: {error}"),
        }
    }
}

impl core::error::Error for MaintenanceError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Engine(error) => Some(error),
            _ => None,
        }
    }
}

/// A type-erased connection or request future: one `Send` proof per task
/// instead of one through every nested engine future (the same reason the
/// engine erases its commit boundary futures).
type ConnectionFuture<T> = core::pin::Pin<Box<dyn core::future::Future<Output = T> + Send>>;

/// A capability token from its hex text, decoded but not yet verified.
pub(crate) fn capability_from_hex(hex: &str) -> Option<CapabilityToken> {
    let hex = hex.trim();
    if hex.is_empty() || !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let digit = |b: u8| {
        if b.is_ascii_digit() {
            b - b'0'
        } else {
            b.to_ascii_lowercase() - b'a' + 10
        }
    };
    let bytes: Vec<u8> = (hex.as_bytes().as_chunks::<2>().0.iter())
        .map(|pair| (digit(pair[0]) << 4) | digit(pair[1]))
        .collect();
    CapabilityToken::decode(&bytes).ok()
}

/// One served database and its fixed authority inputs.
pub(crate) struct Served {
    pub(crate) db: recovery::DatabaseSlot,
    /// The same trusted binding-time authority installed on the native owner.
    /// Direct transport binders use it before handing off immutable operands.
    pub(crate) statement_clock: fgdb::StatementClock,
    pub(crate) authority: Authority,
    /// Startup names for surfaces which retain this immutable generation.
    pub(crate) symbols: Symbols,
    pub(crate) write_relation: RelationId,
    pub(crate) query_policy: GqlQueryPolicy,
    pub(crate) write_policy: GraphWriteProgramPolicy,
    pub(crate) max_statements: usize,
    pub(crate) max_subscriptions: usize,
    pub(crate) subscription_retention: fgdb::DurableRetentionPolicy,
    pub(crate) subscription_max_coalesced_ticks: NonZeroUsize,
    pub(crate) subscriptions: Arc<AtomicUsize>,
    pub(crate) commits: Arc<commits::CommitSignal>,
    pub(crate) namespace: [u8; 32],
    pub(crate) incarnation: [u8; 32],
    pub(crate) authority_commitment: [u8; 32],
    pub(crate) ordered_reads: Option<ordered::OrderedReads>,
    pub(crate) buffered_reads: Option<buffered::BufferedReads>,
}

impl Served {
    pub(crate) fn parameters(
        &self,
        arguments: &[(String, fgdb_protocol::body::WireValue)],
    ) -> Result<fgdb_gql::GqlParameters, convert::ArgumentError> {
        convert::parameters(
            arguments,
            self.symbols.zones.as_ref().map(|zones| zones.resolver()),
        )
    }

    /// Verify a capability against this database's issuer at the host clock.
    pub(crate) fn admits(&self, token: &CapabilityToken) -> bool {
        self.authority
            .verify_at(token, TRUNK, unix_millis())
            .is_ok()
    }
}

/// The server: a set of served databases plus connection limits.
pub struct Server {
    pub(crate) databases: BTreeMap<String, Arc<Served>>,
    pub(crate) secret: [u8; 32],
    pub(crate) limits: ServerLimits,
    pub(crate) shutdown: Shutdown,
    tls: Option<TlsConfig>,
}

impl core::fmt::Debug for Server {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Server")
            .field("databases", &self.databases.keys().collect::<Vec<_>>())
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl Server {
    /// A server with a fresh per-process session secret drawn from the
    /// context's entropy capability.
    pub fn new(cx: &Cx, limits: ServerLimits) -> Result<Self, ServerError> {
        limits.validate()?;
        let mut secret = [0u8; 32];
        cx.random_bytes(&mut secret);
        Ok(Self {
            databases: BTreeMap::new(),
            secret,
            limits,
            shutdown: Shutdown::new(),
            tls: None,
        })
    }

    /// Require TLS 1.3 on every subsequently served listener, using this
    /// identity. Configure before sharing the Server or accepting connections.
    /// FGP requires ALPN `fgp/1`; HTTPS and WSS require `http/1.1`; Bolt keeps its
    /// ordinary encrypted magic/version negotiation without mandatory ALPN.
    pub fn enable_tls(&mut self, config: TlsConfig) {
        self.tls = Some(config);
    }

    /// Open the database at `path` and serve it under `config`.
    ///
    /// For a writable database, `cx` owns the recovery child and must belong to the host
    /// region that lives with this server. Ending a temporary opening region
    /// interrupts that child and fences the database; listener drain joins
    /// it before returning.
    pub async fn open_database(
        &mut self,
        cx: &Cx,
        path: &Path,
        mut config: DatabaseConfig,
    ) -> Result<(), ServerError> {
        if let Some(tzdb) = config.tzdb {
            config.keys = config.keys.with_scalar_resolver(tzdb.clone());
            config.symbols.zones = fgdb_gql::GqlTimeZones::new(tzdb.clone(), tzdb.object_id());
        }
        let name = &config.name;
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            return Err(ServerError::InvalidDatabaseName);
        }
        if self.databases.contains_key(name) {
            return Err(ServerError::DuplicateDatabase(name.clone()));
        }
        if config
            .buffered_reads
            .as_ref()
            .is_some_and(|reads| reads.default_reads == BufferedDefaultRead::Ordered)
            && (!config.buffered_read_only || config.ordered_reads.is_none())
        {
            return Err(ServerError::InvalidBufferedDefaultRead);
        }
        if config.buffered_read_only
            && (config
                .buffered_reads
                .as_ref()
                .is_none_or(|reads| reads.reuse_live_admission)
                || config.capsule_donor.is_some()
                || !config.capsule_donor_fallbacks.is_empty()
                || !config.beacon_indexes.is_empty())
        {
            return Err(ServerError::InvalidBufferedReadOnly);
        }
        beacon::validate(&config.beacon_indexes)?;
        let authority = issuer(config.issuer_key, &config.keys, config.policy_epoch)
            .map_err(ServerError::Issuer)?;
        let ordered_reads = match config.ordered_reads {
            Some(config) => Some(ordered::OrderedReads::open(cx, config).await?),
            None => None,
        };
        let buffered_reads = config
            .buffered_reads
            .map(buffered::BufferedReads::new)
            .transpose()?;
        let namespace = config.keys.namespace.0;
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        let statement_clock = fgdb::StatementClock::new(|_| {
            let elapsed = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()?;
            let nanos = i128::try_from(elapsed.as_nanos()).ok()?;
            fgdb_types::CanonicalTimestamp::offset_only(nanos, 0).ok()
        });
        let mut incarnation_input = b"fgdb-server:incarnation:v1".to_vec();
        incarnation_input.extend_from_slice(&namespace);
        let incarnation = fgdb_crypto::keyed_hash(&self.secret, &incarnation_input).0;
        let mut commitment_input = b"fgdb-server:authority:v1".to_vec();
        commitment_input.extend_from_slice(&namespace);
        commitment_input.extend_from_slice(&config.policy_epoch.to_be_bytes());
        let authority_commitment = fgdb_crypto::hash(&commitment_input).0;
        let commits = Arc::new(commits::CommitSignal::default());
        let subscriptions = Arc::new(AtomicUsize::new(0));
        let check_frontier = |actual| {
            if let Some(expected) = config.catalog_frontier
                && expected != actual
            {
                return Err(ServerError::CatalogChanged { expected, actual });
            }
            Ok(())
        };
        let bind_symbols = |catalog: &fgdb_delta_types::catalog::SymbolCatalog| {
            let symbols = config
                .symbols
                .with_catalog(catalog)
                .map_err(ServerError::Symbols)?;
            if buffered_reads.is_some() && !symbols.matches_catalog(catalog) {
                return Err(ServerError::BufferedSymbols);
            }
            Ok(symbols)
        };
        let (db, symbols) = if config.buffered_read_only {
            let fixed = buffered_reads
                .as_ref()
                .ok_or(ServerError::InvalidBufferedReadOnly)?
                .open_fixed(&contexts.commit(), path, config.keys)
                .await?;
            check_frontier(fixed.publication.frontier())?;
            let symbols = bind_symbols(fixed.catalog.symbol_catalog())?;
            let slot = recovery::DatabaseSlot::fixed(
                fixed,
                Arc::clone(&commits),
                Arc::clone(&subscriptions),
            );
            (slot, symbols)
        } else {
            use fgdb_chronicle::commit::donor::{CapsuleDonors, DonorListError};
            let donor_configuration = match config.capsule_donor {
                Some(primary) => Some((primary, config.capsule_donor_fallbacks)),
                None if config.capsule_donor_fallbacks.is_empty() => None,
                None => {
                    return Err(ServerError::CapsuleDonorList(
                        DonorListError::MissingPrimary,
                    ));
                }
            };
            let mut db = match donor_configuration.as_ref() {
                Some((primary, fallbacks)) => Database::open_with_capsule_donors(
                    &contexts.commit(),
                    &contexts.repl(),
                    path,
                    config.keys,
                    CapsuleDonors::with_fallbacks(primary, fallbacks)
                        .map_err(ServerError::CapsuleDonorList)?,
                )
                .await
                .map_err(ServerError::CapsuleRecovery)?,
                None => Database::open(&contexts.commit(), path, config.keys)
                    .await
                    .map_err(ServerError::Open)?,
            };
            if config.catalog_frontier.is_some() {
                check_frontier(db.frontier().map_err(ServerError::Catalog)?)?;
            }
            let symbols = bind_symbols(db.symbol_catalog().map_err(ServerError::Catalog)?)?;
            db.set_statement_clock(Some(statement_clock.clone()));
            db.set_read_cache_limits(&contexts.query(), config.read_cache_limits)
                .map_err(ServerError::ReadCache)?;
            let beacon = beacon::ConfiguredIndexes {
                handles: beacon::register(
                    &contexts.commit(),
                    &contexts.query(),
                    &mut db,
                    &config.beacon_indexes,
                )
                .await?,
                definitions: config.beacon_indexes,
            };
            let slot = recovery::DatabaseSlot::new(
                cx,
                db,
                Arc::clone(&commits),
                Arc::clone(&subscriptions),
                beacon,
                donor_configuration,
            )?;
            (slot, symbols)
        };
        self.databases.insert(
            config.name,
            Arc::new(Served {
                db,
                statement_clock,
                authority,
                symbols,
                write_relation: config.write_relation,
                query_policy: config.query_policy,
                write_policy: config.write_policy,
                max_statements: config.max_statements,
                max_subscriptions: config.max_subscriptions,
                subscription_retention: config.subscription_retention,
                subscription_max_coalesced_ticks: config.subscription_max_coalesced_ticks,
                subscriptions,
                commits,
                namespace,
                incarnation,
                authority_commitment,
                ordered_reads,
                buffered_reads,
            }),
        );
        Ok(())
    }

    /// The drain signal. Triggering it stops admission and drains every
    /// connection at its next receive point; [`Server::serve`] then returns
    /// once every connection has closed.
    #[must_use]
    pub fn shutdown(&self) -> Shutdown {
        self.shutdown.clone()
    }

    /// Inspect a served database's lifecycle from the trusted host. This is
    /// not exposed by the unauthenticated health endpoint. A failed recovery
    /// retains its diagnostic and never silently retries or serves the old pin.
    pub fn database_status(&self, cx: &Cx, name: &str) -> Option<DatabaseStatus> {
        cx.checkpoint().ok()?;
        self.databases
            .get(name)
            .map(|database| database.db.status())
    }

    /// Register a durable standing-query subscription on `database` with a
    /// verified Warden capability token. Persists an authenticated dual-slot
    /// checkpoint on disk and returns the live subscription handle, pending
    /// initial baseline delivery, and initial resume token.
    pub async fn subscribe_durable(
        &self,
        cx: &Cx,
        database: &str,
        token: &CapabilityToken,
        subscription_id: &str,
        statement: &str,
        parameters: &[(String, fgdb_protocol::body::WireValue)],
    ) -> Result<
        (
            ServedDurableSubscription,
            DurableDelivery,
            fgdb::DurableResumeToken,
        ),
        ServedDurableError,
    > {
        let served = self
            .databases
            .get(database)
            .ok_or_else(|| ServedDurableError::UnknownDatabase(database.to_owned()))?;
        execute::subscribe_durable(
            cx,
            served,
            database,
            token,
            subscription_id,
            statement,
            parameters,
        )
        .await
    }

    /// Resume a durable standing-query subscription from its authenticated
    /// on-disk checkpoint and `resume_token`, replaying committed Chronicle
    /// history since the last durable acknowledgement.
    ///
    /// Fails closed with [`ServedDurableError::ReplacementBaselineRequired`]
    /// when continuity cannot be proven (stale/invalid token, compacted history,
    /// changed authorization scope/grants/policy epoch, schema epoch change,
    /// or corrupted checkpoint files).
    #[allow(clippy::too_many_arguments)]
    pub async fn resume_durable_subscription(
        &self,
        cx: &Cx,
        database: &str,
        token: &CapabilityToken,
        subscription_id: &str,
        statement: &str,
        parameters: &[(String, fgdb_protocol::body::WireValue)],
        resume_token: &fgdb::DurableResumeToken,
    ) -> Result<ServedDurableSubscription, ServedDurableError> {
        let served = self
            .databases
            .get(database)
            .ok_or_else(|| ServedDurableError::UnknownDatabase(database.to_owned()))?;
        execute::resume_durable(
            cx,
            served,
            database,
            token,
            subscription_id,
            statement,
            parameters,
            resume_token,
        )
        .await
    }

    /// Poll the next baseline or delta batch from a served durable subscription.
    pub async fn poll_durable_subscription(
        &self,
        cx: &Cx,
        token: &CapabilityToken,
        subscription: &mut ServedDurableSubscription,
    ) -> Result<Option<DurableDelivery>, ServedDurableError> {
        let served = self
            .databases
            .get(subscription.database_name())
            .ok_or_else(|| {
                ServedDurableError::UnknownDatabase(subscription.database_name().to_owned())
            })?;
        execute::poll_durable(cx, served, token, subscription).await
    }

    /// Durably acknowledge a delivered batch to disk before advancing progress.
    pub async fn acknowledge_durable_subscription(
        &self,
        cx: &Cx,
        token: &CapabilityToken,
        subscription: &mut ServedDurableSubscription,
        receipt: &fgdb::SubscriptionReceipt,
    ) -> Result<fgdb::DurableAckReceipt, ServedDurableError> {
        let served = self
            .databases
            .get(subscription.database_name())
            .ok_or_else(|| {
                ServedDurableError::UnknownDatabase(subscription.database_name().to_owned())
            })?;
        execute::acknowledge_durable(cx, served, token, subscription, receipt).await
    }

    /// Explicitly reset a served durable subscription to a fresh replacement
    /// baseline after retention eviction or circuit unavailability.
    pub async fn reset_durable_subscription(
        &self,
        cx: &Cx,
        token: &CapabilityToken,
        subscription: &mut ServedDurableSubscription,
    ) -> Result<(DurableDelivery, fgdb::DurableResumeToken), ServedDurableError> {
        let served = self
            .databases
            .get(subscription.database_name())
            .ok_or_else(|| {
                ServedDurableError::UnknownDatabase(subscription.database_name().to_owned())
            })?;
        execute::reset_durable(cx, served, token, subscription).await
    }

    /// Inspect bounded retention and backpressure diagnostics for a served
    /// durable subscription.
    pub async fn durable_subscription_backpressure(
        &self,
        cx: &Cx,
        token: &CapabilityToken,
        subscription: &ServedDurableSubscription,
    ) -> Result<fgdb::DurableBackpressureStatus, ServedDurableError> {
        let served = self
            .databases
            .get(subscription.database_name())
            .ok_or_else(|| {
                ServedDurableError::UnknownDatabase(subscription.database_name().to_owned())
            })?;
        execute::backpressure_durable(cx, served, token, subscription).await
    }

    /// Trusted-host maintenance operation advancing a served database's durable
    /// standing-query history retention floor.
    pub async fn advance_standing_retention_floor(
        &self,
        cx: &Cx,
        database: &str,
        floor: fgdb_types::CommitSeq,
    ) -> Result<fgdb_types::CommitSeq, ServedDurableError> {
        let served = self
            .databases
            .get(database)
            .ok_or_else(|| ServedDurableError::UnknownDatabase(database.to_owned()))?;
        let _operation = served
            .db
            .enter()
            .map_err(|_| ServedDurableError::Unavailable(served.db.status()))?;
        let mut guard = served
            .db
            .write(cx)
            .await
            .map_err(|_| ServedDurableError::Unavailable(served.db.status()))?;
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        guard
            .advance_standing_retention_floor(&contexts.commit(), floor)
            .await
            .map_err(ServedDurableError::from)
    }

    /// Trusted-host diagnostic returning the two alternating on-disk checkpoint
    /// slot paths for `subscription_id`.
    pub async fn durable_standing_query_slot_paths(
        &self,
        cx: &Cx,
        database: &str,
        subscription_id: &str,
    ) -> Result<[std::path::PathBuf; 2], ServedDurableError> {
        let served = self
            .databases
            .get(database)
            .ok_or_else(|| ServedDurableError::UnknownDatabase(database.to_owned()))?;
        let _operation = served
            .db
            .enter()
            .map_err(|_| ServedDurableError::Unavailable(served.db.status()))?;
        let guard = served
            .db
            .read(cx)
            .await
            .map_err(|_| ServedDurableError::Unavailable(served.db.status()))?;
        guard
            .durable_standing_query_slot_paths(subscription_id)
            .map_err(ServedDurableError::from)
    }

    /// Inspect configured retrieval-index freshness, checkpoint admission and
    /// maintenance/save failures without reading their corpus. This is a
    /// trusted-host diagnostic. An
    /// unavailable database, unknown name or cancelled admission returns None.
    /// A healthy stopped owner remains inspectable after graceful shutdown,
    /// including its final checkpoint sequence and any save failure.
    pub async fn database_beacon_status(
        &self,
        cx: &Cx,
        name: &str,
    ) -> Option<Vec<BeaconIndexStatus>> {
        self.databases.get(name)?.db.beacon_status(cx).await.ok()
    }

    /// Persist each configured retrieval index at the current committed cut.
    /// Startup and authoritative recovery authenticate these checkpoints and
    /// catch up their complete retained Chronicle suffix, or rebuild when a
    /// checkpoint is absent, incompatible or corrupt.
    ///
    /// This trusted-host operation shares maintenance admission and the writer
    /// lease. It creates no graph commit and is never part of an ordinary
    /// write's completion. Each index reports a separate outcome; save failure
    /// leaves the database and healthy resident indexes available. A later
    /// attempt may safely replace the derived checkpoint. The maintenance
    /// scheduler and graceful shutdown use this same checkpoint owner, skipping
    /// healthy indexes already saved at the current cut. This explicit call
    /// forces a save even when a current checkpoint is already known.
    pub async fn checkpoint_beacon_indexes(
        &self,
        cx: &Cx,
        name: &str,
    ) -> Result<Vec<BeaconCheckpointReport>, MaintenanceError> {
        self.save_beacon_indexes(cx, name, true).await
    }

    async fn save_beacon_indexes(
        &self,
        cx: &Cx,
        name: &str,
        force: bool,
    ) -> Result<Vec<BeaconCheckpointReport>, MaintenanceError> {
        let (served, _operation) = self.maintenance_admission(cx, name)?;
        served
            .db
            .checkpoint_beacon_indexes(cx, force)
            .await
            .map_err(|_| MaintenanceError::unavailable(cx, served))
    }

    /// Inspect retained read-cache bytes and limits beside lifecycle status.
    /// This is a trusted-host diagnostic, never a capability-holder endpoint.
    /// Admission pins the current served owner, including after recovery;
    /// unknown, unavailable or cancelled admissions return `None`.
    pub async fn database_read_cache_status(
        &self,
        cx: &Cx,
        name: &str,
    ) -> Option<fgdb::ReadCacheStatus> {
        let database = self.databases.get(name)?;
        let (view, _) = database.db.read_view(cx).await.ok()?;
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        view.read_cache_status(&contexts.query()).ok()
    }

    /// Consolidate a served database without relinquishing its writer lease
    /// or advancing its committed frontier. Existing readers keep their
    /// immutable snapshots; later readers use the compacted publication.
    ///
    /// This is a trusted host operation, like opening a database, not a query
    /// capability or remote administration route. The caller chooses when to
    /// run it; no background pacing policy is implied. Ambiguous publication,
    /// including cancellation during root publication, fences the database and
    /// wakes its recovery worker before another request can reuse the old writer.
    pub async fn compact_database(&self, cx: &Cx, name: &str) -> Result<(), MaintenanceError> {
        let (served, _operation) = self.maintenance_admission(cx, name)?;
        let mut database = served
            .db
            .write(cx)
            .await
            .map_err(|_| MaintenanceError::unavailable(cx, served))?;
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        database
            .compact(&contexts.commit())
            .await
            .map_err(MaintenanceError::Engine)
    }

    /// Verify the served database's published capsules and current Strata
    /// generation, repairing capsule redundancy where the engine can do so.
    /// This uses the same trusted host authority and writer admission as
    /// [`Server::compact_database`].
    ///
    /// A clean sweep preserves readers and the committed frontier. The
    /// returned summary can report lost objects: such a report, an I/O error,
    /// or cancellation leaves the handle fenced for supervised authoritative
    /// recovery. Call [`Server::database_status`] to inspect recovery progress.
    pub async fn scrub_database(
        &self,
        cx: &Cx,
        name: &str,
    ) -> Result<fgdb::ScrubSummary, MaintenanceError> {
        let (served, _operation) = self.maintenance_admission(cx, name)?;
        let mut database = served
            .db
            .write(cx)
            .await
            .map_err(|_| MaintenanceError::unavailable(cx, served))?;
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        database
            .scrub(&contexts.commit())
            .await
            .map_err(|error| MaintenanceError::Engine(error.into()))
    }

    fn maintenance_admission(
        &self,
        cx: &Cx,
        name: &str,
    ) -> Result<(&Served, recovery::Operation), MaintenanceError> {
        cx.checkpoint().map_err(|_| MaintenanceError::Interrupted)?;
        if self.shutdown.is_triggered() {
            return Err(MaintenanceError::Draining);
        }
        let database = self
            .databases
            .get(name)
            .ok_or_else(|| MaintenanceError::UnknownDatabase(name.to_owned()))?;
        let operation = database
            .db
            .enter()
            .map_err(|_| MaintenanceError::unavailable(cx, database))?;
        // Keep this operation alive until after the writer drops, including
        // cancellation: drain/recovery must not retire the worker while a
        // maintenance operation can still publish or fence its handle.
        Ok((database, operation))
    }

    /// Finish trusted host shutdown after its listener and maintenance tasks
    /// have been joined. This also retires database workers if startup failed
    /// before any listener began serving. Repeated calls are harmless.
    pub async fn finish_shutdown(&self, cx: &Cx) {
        self.shutdown.trigger();
        self.join_database_workers(cx).await;
    }

    async fn join_database_workers(&self, cx: &Cx) {
        for database in self.databases.values() {
            database.db.stop_and_join(cx).await;
        }
    }

    /// Accept and serve FGP connections until the drain signal fires or `cx`
    /// is cancelled, then wait for every connection task to finish.
    pub async fn serve(self: Arc<Self>, cx: &Cx, listener: TcpListener) -> Result<(), ServerError> {
        let connections = self
            .accept(
                cx,
                &listener,
                tls::Protocol::Fgp,
                |server, child, stream, _local| {
                    Box::pin(async move {
                        connection::run(&child, &server, stream).await;
                    })
                },
            )
            .await;
        // Admission is closed. Every connection drains at its next receive
        // point (an admitted statement finishes first), so this join is
        // bounded by in-flight statements, never by an idle client.
        self.shutdown.trigger();
        let connections = match connections {
            Ok(connections) => connections,
            Err(error) => {
                self.join_database_workers(cx).await;
                return Err(error);
            }
        };
        for mut handle in connections {
            let _ = handle.join(cx).await;
        }
        self.join_database_workers(cx).await;
        Ok(())
    }

    /// Serve native FGP at `/v1/fgp` over WebSocket binary messages using the
    /// `fgp.v1` subprotocol. The same FGP authentication, execution, flow-credit
    /// and drain owners serve TCP and WebSocket clients. The explicit Host and
    /// Origin policy admits only the HTTP upgrade; it grants no database rights.
    /// TLS-enabled servers require TLS 1.3 with HTTP/1.1 ALPN on this listener.
    pub async fn serve_websocket(
        self: Arc<Self>,
        cx: &Cx,
        listener: TcpListener,
        config: WebSocketConfig,
    ) -> Result<(), ServerError> {
        let connections = self
            .accept(
                cx,
                &listener,
                tls::Protocol::Http,
                move |server, child, stream, _local| {
                    let config = config.clone();
                    Box::pin(async move {
                        websocket::run(&child, &server, stream, &config).await;
                    })
                },
            )
            .await;
        self.shutdown.trigger();
        let connections = match connections {
            Ok(connections) => connections,
            Err(error) => {
                self.join_database_workers(cx).await;
                return Err(error);
            }
        };
        for mut handle in connections {
            let _ = handle.join(cx).await;
        }
        self.join_database_workers(cx).await;
        Ok(())
    }

    /// Serve native FGP on one bidirectional HTTP/2 POST to `/v1/fgp` per
    /// connection, with `application/fgp` request and response bodies. FGP
    /// retains its own multiplexed streams, authentication, credit, transaction
    /// and cancellation owners inside that transport stream.
    ///
    /// Cleartext clients use HTTP/2 prior knowledge; TLS-enabled servers require
    /// TLS 1.3 and `h2` ALPN. HTTP/1 upgrade, browser Origin, additional HTTP/2
    /// streams and JSON routes are outside this listener's profile. The explicit
    /// authority allowlist grants no database rights. One setup deadline covers
    /// the HTTP/2 preface and request through the native FGP READY flush.
    pub async fn serve_http2(
        self: Arc<Self>,
        cx: &Cx,
        listener: TcpListener,
        config: Http2Config,
    ) -> Result<(), ServerError> {
        let connections = self
            .accept(
                cx,
                &listener,
                tls::Protocol::Http2,
                move |server, child, stream, _local| {
                    let config = config.clone();
                    Box::pin(async move {
                        let Ok(stream) = fgdb_protocol::http2::Http2Io::server(
                            &child,
                            stream,
                            config,
                            server.tls.is_some(),
                        ) else {
                            return;
                        };
                        connection::run(&child, &server, Box::new(stream)).await;
                    })
                },
            )
            .await;
        self.shutdown.trigger();
        let connections = match connections {
            Ok(connections) => connections,
            Err(error) => {
                self.join_database_workers(cx).await;
                return Err(error);
            }
        };
        for mut handle in connections {
            let _ = handle.join(cx).await;
        }
        self.join_database_workers(cx).await;
        Ok(())
    }

    /// Serve the Bolt-compat adapter (`BoltCompatProfileV1`, see the `bolt`
    /// module) until the drain signal fires or `cx` is cancelled: official
    /// Neo4j drivers run read-only statements under a capability token.
    pub async fn serve_bolt(
        self: Arc<Self>,
        cx: &Cx,
        listener: TcpListener,
    ) -> Result<(), ServerError> {
        let connections = self
            .accept(
                cx,
                &listener,
                tls::Protocol::Bolt,
                |server, child, stream, local| {
                    Box::pin(async move {
                        bolt::run(&child, &server, stream, local).await;
                    })
                },
            )
            .await;
        self.shutdown.trigger();
        let connections = match connections {
            Ok(connections) => connections,
            Err(error) => {
                self.join_database_workers(cx).await;
                return Err(error);
            }
        };
        for mut handle in connections {
            let _ = handle.join(cx).await;
        }
        self.join_database_workers(cx).await;
        Ok(())
    }

    /// Serve the HTTP/1.1 JSON adapter (see the `http` module) until the drain
    /// signal fires or `cx` is cancelled. Only requests whose `Host` names one
    /// of `allowed_hosts` (without port) are answered, which defeats DNS
    /// rebinding against a loopback listener.
    pub async fn serve_http(
        self: Arc<Self>,
        cx: &Cx,
        listener: TcpListener,
        allowed_hosts: Vec<String>,
    ) -> Result<(), ServerError> {
        let config = Http1Config::default()
            .max_body_size(8 << 20)
            .host_policy(HostPolicy::allow_list(allowed_hosts))
            .idle_timeout(Some(Duration::from_secs(30)));
        let signal = ShutdownSignal::new();
        let connections = {
            let signal = signal.clone();
            self.accept(
                cx,
                &listener,
                tls::Protocol::Http,
                move |server, child, stream, _local| {
                    let config = config.clone();
                    let signal = signal.clone();
                    Box::pin(async move {
                        // Both the handler and transport borrow this connection's
                        // server owner, so verified output authority survives every
                        // pending write without a self-referential Arc container.
                        let server = &*server;
                        let output = Arc::new(http::OutputAuthority::new());
                        let io = http::GuardedIo::new(stream, child.clone(), Arc::clone(&output));
                        let handler = move |request| {
                            let child = child.clone();
                            let output = Arc::clone(&output);
                            let answer: core::pin::Pin<
                                Box<dyn core::future::Future<Output = Response> + Send + '_>,
                            > = Box::pin(async move {
                                http::respond(&child, server, request, &output).await
                            });
                            answer
                        };
                        let _ = Http1Server::with_config(handler, config)
                            .with_shutdown_signal(signal)
                            .serve(io)
                            .await;
                    })
                },
            )
            .await
        };
        // Stop reading new requests on every keep-alive connection; a request
        // already being answered completes first.
        let _ = signal.begin_drain(Duration::from_secs(5));
        self.shutdown.trigger();
        let connections = match connections {
            Ok(connections) => connections,
            Err(error) => {
                self.join_database_workers(cx).await;
                return Err(error);
            }
        };
        for mut handle in connections {
            let _ = handle.join(cx).await;
        }
        self.join_database_workers(cx).await;
        Ok(())
    }

    /// The shared admission loop: accept until the drain signal or a
    /// cancelled context, bound the live connection count, and spawn one task
    /// per connection. Returns the live connection tasks to join.
    async fn accept<F>(
        self: &Arc<Self>,
        cx: &Cx,
        listener: &TcpListener,
        protocol: tls::Protocol,
        connect: F,
    ) -> Result<Vec<TaskHandle<()>>, ServerError>
    where
        F: Fn(
                Arc<Self>,
                Cx,
                Box<dyn DuplexIo>,
                Option<std::net::SocketAddr>,
            ) -> ConnectionFuture<()>
            + Send
            + Sync
            + 'static,
    {
        let waiter = self.shutdown.waiter();
        let connect = Arc::new(connect);
        let mut connections: Vec<TaskHandle<()>> = Vec::new();
        loop {
            let accepted = poll_fn(|task| {
                if waiter.poll_triggered(task) || cx.checkpoint().is_err() {
                    return Poll::Ready(None);
                }
                listener.poll_accept(task).map(Some)
            })
            .await;
            let Some(accepted) = accepted else { break };
            // A failed accept (a peer reset before acceptance, a transient
            // descriptor shortage) affects no admitted connection.
            let Ok((stream, _peer)) = accepted else {
                continue;
            };
            connections.retain(|handle| !handle.is_finished());
            if connections.len() >= self.limits.max_connections {
                drop(stream);
                continue;
            }
            // The concrete local address this peer reached, read before TLS
            // boxes the socket (Bolt routing advertises it).
            let local = stream.local_addr().ok();
            let server = Arc::clone(self);
            let connect = Arc::clone(&connect);
            let handle = cx.spawn(move |child| async move {
                let waiter = server.shutdown.waiter();
                let Some(stream) =
                    tls::establish(&child, &waiter, stream, server.tls.as_ref(), protocol).await
                else {
                    return;
                };
                connect(server, child, stream, local).await;
            });
            let handle = match handle {
                Ok(handle) => handle,
                Err(_) => {
                    self.shutdown.trigger();
                    for mut handle in connections {
                        let _ = handle.join(cx).await;
                    }
                    return Err(ServerError::Spawn);
                }
            };
            connections.push(handle);
        }
        Ok(connections)
    }
}

/// The host's trusted wall clock in Unix milliseconds, made monotone for the
/// life of the process: Warden refuses time that moves backwards, so a system
/// clock step back holds the last reading instead of failing every session.
pub(crate) fn unix_millis() -> u64 {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        });
    LAST.fetch_max(now, Ordering::AcqRel).max(now)
}

/// Warden charges that may share one [`unix_millis`] sample (fgdb-er71y).
/// Authorized execution charges several times per admitted record, and
/// reading the wall clock on every charge was 22-55% of fgdbd's busy CPU on
/// real graphs. A few hundred charges are microseconds of work; each
/// execution still samples on its first charge and on every delivery.
const HOST_CLOCK_INTERVAL: core::num::NonZeroU32 = match core::num::NonZeroU32::new(256) {
    Some(interval) => interval,
    None => panic!("a nonzero interval"),
};

/// The query context every served statement runs under: the request's own,
/// sampling [`unix_millis`] once per [`HOST_CLOCK_INTERVAL`] charges.
pub(crate) fn query_cx(contexts: &PurposeContexts) -> fgdb_types::QueryCx {
    contexts
        .query()
        .with_host_clock_interval(HOST_CLOCK_INTERVAL)
}
