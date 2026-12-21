//! Durable multi-graph and multi-branch catalog with native GQL DDL, explicit
//! revision selectors, 3-way merge conflict detection, retained-snapshot drop
//! isolation, Warden capability enforcement, and dual-slot crash recovery
//! (issue #9, FrankenOS §3.3 / STA.09).
//!
//! Each graph and branch is backed by a real [`Database`] directory (Chronicle
//! capsules/markers + Strata Tier-D blocks + dual-slot `manifest.root`).
//! Mutations and catalog DDL stage into fresh copy-on-write shadow branch
//! directories and commit atomically through a BLAKE3-authenticated dual-slot
//! catalog manifest (`catalog_meta/slot_0.bin` and `catalog_meta/slot_1.bin`).
//!
//! Because backing branch generations are immutable once published:
//! - A crash or error before slot publication leaves the previous catalog and
//!   data generation untouched (zero partial visibility, zero unintended prefix
//!   commit in multi-statement scripts).
//! - A crash immediately after slot publication recovers the complete successor
//!   catalog and data atomically on reopen.
//! - Retained [`CatalogBranchSnapshot`] handles remain readable at their pinned
//!   revision even after `DROP BRANCH` or `DROP GRAPH` removes the live name.

use crate::{
    Database, DatabaseKeys, EmbeddedReadView, OpenError, PreparedNativeRead, QueryError,
    QueryResult, QueryWriteError, ReadError, SymbolCatalogError, WriteBatch, WriteError,
    WriteTxnError, sync_vfs_directory,
};
use asupersync::fs::{OpenOptions, UnixVfs, Vfs, VfsFile};
use asupersync::io::AsyncWriteExt;
use fgdb_delta_types::catalog::{CatalogSymbol, SymbolCatalog};
use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId};
use fgdb_gql::{
    CatalogDdlError, CatalogScriptStep, GqlHostCapabilities, GqlParameters, GqlQueryPolicy,
    GqlUnsupportedConstruct, GraphBranchSelector, GraphCatalogDdl, GraphRevisionSelector,
    GraphSymbol, GraphSymbolKind, GraphSymbolResolver, GraphWriteProgramPolicy,
    PreparedGraphCatalogScript, ReverseSymbolCatalog,
};
use fgdb_types::{CanonicalPropertyValue, CommitCx, CommitSeq, EId, QueryCx, TxnCx, VId};
use fgdb_warden::{Authority, CapabilityToken, Error as AuthError};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

/// Built-in default graph name mapped onto the root database directory.
pub const DEFAULT_GRAPH_NAME: &str = "default";

/// Built-in default branch name created for every graph.
pub const DEFAULT_BRANCH_NAME: &str = "trunk";

const CATALOG_META_DIR: &str = "catalog_meta";
const SLOT_MAGIC: &[u8; 8] = b"FGDBCAT1";
const SLOT_MAC_DOMAIN: &[u8] = b"fgdb.graph-catalog.slot-mac.v1";
const BRANCH_KOID_DOMAIN: &[u8] = b"fgdb.graph-catalog.branch-k-oid.v1";
const CATALOG_FORMAT_VERSION: u32 = 1;
const MAX_SLOT_BYTES: usize = 4 * 1024 * 1024;

/// Deterministic crash injection points around dual-slot catalog publication
/// for crash-recovery testing on both sides of publication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogCrashPoint {
    /// Fail after all shadow branch databases are fsynced, immediately before
    /// writing the inactive catalog manifest slot.
    BeforeSlotWrite,
    /// Write a truncated prefix of the inactive catalog manifest slot and fail
    /// before completing or syncing it (simulating a torn slot write).
    TornSlotWrite,
    /// Fail immediately after the new catalog manifest slot and directory sync
    /// have durably completed.
    AfterSlotPublish,
}

/// Public metadata for one live branch in the durable catalog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogBranchInfo {
    pub graph: String,
    pub branch: String,
    pub graph_id: u64,
    pub branch_id: u64,
    pub parent_branch: Option<String>,
    pub fork_base_seq: CommitSeq,
    pub published_seq: CommitSeq,
    pub catalog_generation: u64,
    pub active_readers: usize,
}

/// Exact element-level or schema-level incompatibility detected by 3-way merge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CatalogMergeConflictKind {
    VertexUpdatedBothSides { vid: VId },
    VertexPropertyConflict { vid: VId, key: PropertyKeyId },
    VertexDeletedVsModified { vid: VId },
    EdgeUpdatedBothSides { eid: EId },
    EdgePropertyConflict { eid: EId, key: PropertyKeyId },
    EdgeDeletedVsModified { eid: EId },
    DanglingEdgeEndpoint { eid: EId, missing_vertex: VId },
    SymbolBindingConflict { name: String },
}

/// Step classification recorded in [`CatalogStepReceipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogStepKind {
    CreateGraph,
    DropGraph,
    CreateBranch,
    MergeBranch,
    DropBranch,
    Write,
    Read,
}

/// Per-step execution summary for a committed catalog transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogStepReceipt {
    pub kind: CatalogStepKind,
    pub graph: String,
    pub branch: String,
    pub revision: CommitSeq,
    pub retained_readers: usize,
}

/// Result returned by [`GraphCatalog::execute_gql`] and
/// [`GraphCatalog::execute_gql_authorized`].
#[derive(Clone, Debug)]
pub enum CatalogExecutionOutcome {
    Rows {
        graph: String,
        branch: String,
        revision: CommitSeq,
        catalog_generation: u64,
        result: QueryResult,
    },
    CatalogUpdated {
        catalog_generation: u64,
        statements: usize,
        affected: Vec<CatalogStepReceipt>,
    },
}

/// Typed errors returned by [`GraphCatalog`] operations.
#[derive(Debug)]
pub enum GraphCatalogError {
    Parse(CatalogDdlError),
    UnsupportedHost(GqlUnsupportedConstruct),
    Authorization(AuthError),
    GraphAlreadyExists {
        graph: String,
        offset: usize,
    },
    GraphNotFound {
        graph: String,
        offset: usize,
    },
    BranchAlreadyExists {
        graph: String,
        branch: String,
        offset: usize,
    },
    BranchNotFound {
        graph: String,
        branch: String,
        offset: usize,
    },
    CannotDropDefaultGraph {
        graph: String,
        offset: usize,
    },
    CannotDropDefaultBranch {
        graph: String,
        branch: String,
        offset: usize,
    },
    LiveReadersActive {
        graph: String,
        branch: String,
        active_readers: usize,
        offset: usize,
    },
    RevisionOutOfRange {
        graph: String,
        branch: String,
        requested: CommitSeq,
        published: CommitSeq,
        offset: usize,
    },
    MergeSameBranch {
        graph: String,
        branch: String,
        offset: usize,
    },
    MergeCrossGraph {
        source_graph: String,
        target_graph: String,
        offset: usize,
    },
    MergeBaseMoved {
        graph: String,
        branch: String,
        expected_base: CommitSeq,
        actual_base: CommitSeq,
        offset: usize,
    },
    MergeConflict {
        graph: String,
        source: String,
        target: String,
        base_seq: CommitSeq,
        target_seq: CommitSeq,
        conflicts: Vec<CatalogMergeConflictKind>,
        offset: usize,
    },
    ConcurrentModification {
        expected_generation: u64,
        actual_generation: u64,
    },
    ReadOnlyHost {
        offset: usize,
    },
    Query {
        offset: usize,
        source: Box<QueryError>,
    },
    Write {
        offset: usize,
        source: Box<QueryWriteError<WriteTxnError>>,
    },
    Open(Box<OpenError>),
    Read(ReadError),
    WriteBatch(Box<WriteError>),
    SymbolCatalog(Box<SymbolCatalogError>),
    Io(std::io::Error),
    CorruptCatalog(String),
    InjectedCrash(CatalogCrashPoint),
}

impl GraphCatalogError {
    /// Byte offset associated with this failure when caused by a statement.
    #[must_use]
    pub const fn offset(&self) -> Option<usize> {
        match self {
            Self::Parse(e) => Some(e.offset),
            Self::UnsupportedHost(c) => Some(c.offset),
            Self::GraphAlreadyExists { offset, .. }
            | Self::GraphNotFound { offset, .. }
            | Self::BranchAlreadyExists { offset, .. }
            | Self::BranchNotFound { offset, .. }
            | Self::CannotDropDefaultGraph { offset, .. }
            | Self::CannotDropDefaultBranch { offset, .. }
            | Self::LiveReadersActive { offset, .. }
            | Self::RevisionOutOfRange { offset, .. }
            | Self::MergeSameBranch { offset, .. }
            | Self::MergeCrossGraph { offset, .. }
            | Self::MergeBaseMoved { offset, .. }
            | Self::MergeConflict { offset, .. }
            | Self::ReadOnlyHost { offset }
            | Self::Query { offset, .. }
            | Self::Write { offset, .. } => Some(*offset),
            Self::Authorization(_)
            | Self::ConcurrentModification { .. }
            | Self::Open(_)
            | Self::Read(_)
            | Self::WriteBatch(_)
            | Self::SymbolCatalog(_)
            | Self::Io(_)
            | Self::CorruptCatalog(_)
            | Self::InjectedCrash(_) => None,
        }
    }
}

impl core::fmt::Display for GraphCatalogError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Parse(e) => e.fmt(f),
            Self::UnsupportedHost(c) => c.fmt(f),
            Self::Authorization(e) => write!(f, "authorization denied: {e}"),
            Self::GraphAlreadyExists { graph, offset } => {
                write!(f, "byte {offset}: graph `{graph}` already exists")
            }
            Self::GraphNotFound { graph, offset } => {
                write!(f, "byte {offset}: graph `{graph}` does not exist")
            }
            Self::BranchAlreadyExists {
                graph,
                branch,
                offset,
            } => write!(
                f,
                "byte {offset}: branch `{branch}` already exists in graph `{graph}`"
            ),
            Self::BranchNotFound {
                graph,
                branch,
                offset,
            } => write!(
                f,
                "byte {offset}: branch `{branch}` does not exist in graph `{graph}`"
            ),
            Self::CannotDropDefaultGraph { graph, offset } => {
                write!(
                    f,
                    "byte {offset}: cannot drop built-in default graph `{graph}`"
                )
            }
            Self::CannotDropDefaultBranch {
                graph,
                branch,
                offset,
            } => write!(
                f,
                "byte {offset}: cannot drop default branch `{branch}` of graph `{graph}`"
            ),
            Self::LiveReadersActive {
                graph,
                branch,
                active_readers,
                offset,
            } => write!(
                f,
                "byte {offset}: cannot drop `{graph}@{branch}` with {active_readers} active snapshot reader(s)"
            ),
            Self::RevisionOutOfRange {
                graph,
                branch,
                requested,
                published,
                offset,
            } => write!(
                f,
                "byte {offset}: revision {} exceeds published frontier {} of `{graph}@{branch}`",
                requested.0, published.0
            ),
            Self::MergeSameBranch {
                graph,
                branch,
                offset,
            } => write!(
                f,
                "byte {offset}: cannot merge branch `{graph}@{branch}` into itself"
            ),
            Self::MergeCrossGraph {
                source_graph,
                target_graph,
                offset,
            } => write!(
                f,
                "byte {offset}: cannot merge across graphs `{source_graph}` and `{target_graph}`"
            ),
            Self::MergeBaseMoved {
                graph,
                branch,
                expected_base,
                actual_base,
                offset,
            } => write!(
                f,
                "byte {offset}: merge target `{graph}@{branch}` moved from expected base {} to {}",
                expected_base.0, actual_base.0
            ),
            Self::MergeConflict {
                graph,
                source,
                target,
                base_seq,
                target_seq,
                conflicts,
                offset,
            } => write!(
                f,
                "byte {offset}: merge conflict merging `{graph}@{source}` into `{graph}@{target}` (base {}, target {}, {} conflict(s))",
                base_seq.0,
                target_seq.0,
                conflicts.len()
            ),
            Self::ConcurrentModification {
                expected_generation,
                actual_generation,
            } => write!(
                f,
                "catalog generation moved concurrently from {expected_generation} to {actual_generation}"
            ),
            Self::ReadOnlyHost { offset } => write!(
                f,
                "byte {offset}: query is read-only: run this write or DDL statement with a write host"
            ),
            Self::Query { offset, source } => write!(f, "byte {offset}: {source}"),
            Self::Write { offset, source } => write!(f, "byte {offset}: {source}"),
            Self::Open(e) => e.fmt(f),
            Self::Read(e) => e.fmt(f),
            Self::WriteBatch(e) => e.fmt(f),
            Self::SymbolCatalog(e) => e.fmt(f),
            Self::Io(e) => e.fmt(f),
            Self::CorruptCatalog(msg) => write!(f, "corrupt catalog manifest: {msg}"),
            Self::InjectedCrash(point) => write!(f, "injected catalog crash at {point:?}"),
        }
    }
}

impl core::error::Error for GraphCatalogError {}

/// Immutable pinned snapshot of one graph branch at a specific revision.
///
/// Retaining this snapshot registers a live reader lease with the catalog and
/// guarantees uninterrupted reads even if the branch or graph is subsequently
/// mutated, merged, or dropped.
#[derive(Clone)]
pub struct CatalogBranchSnapshot {
    graph: String,
    branch: String,
    revision: CommitSeq,
    catalog_generation: u64,
    view: EmbeddedReadView,
    _lease: Arc<()>,
}

impl CatalogBranchSnapshot {
    #[must_use]
    pub fn graph(&self) -> &str {
        &self.graph
    }

    #[must_use]
    pub fn branch(&self) -> &str {
        &self.branch
    }

    #[must_use]
    pub const fn revision(&self) -> CommitSeq {
        self.revision
    }

    #[must_use]
    pub const fn catalog_generation(&self) -> u64 {
        self.catalog_generation
    }

    #[must_use]
    pub fn view(&self) -> &EmbeddedReadView {
        &self.view
    }

    /// Execute a read-only native GQL statement against this pinned snapshot's
    /// exact revision.
    pub fn query(
        &self,
        cx: &QueryCx,
        text: &str,
        params: &GqlParameters,
        mut resolver: impl GraphSymbolResolver,
        policy: GqlQueryPolicy,
    ) -> Result<QueryResult, QueryError> {
        let catalog = self.symbol_catalog();
        let merged = CatalogSymbolResolver::new(&catalog, &mut resolver);
        let prepared = PreparedNativeRead::prepare(text, params, merged)?;
        prepared.execute_in_view_at_seq(&self.view, cx, params, policy, self.revision)
    }

    #[must_use]
    pub fn symbol_catalog(&self) -> SymbolCatalog {
        self.view
            .symbol_catalog_at(self.revision)
            .unwrap_or_else(|_| self.view.symbol_catalog().clone())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CatalogState {
    generation: u64,
    next_graph_id: u64,
    next_branch_id: u64,
    active_graph: String,
    graphs: BTreeMap<String, GraphEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct GraphEntry {
    id: u64,
    name: String,
    default_branch: String,
    branches: BTreeMap<String, BranchEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BranchEntry {
    id: u64,
    name: String,
    storage_rel_path: String,
    parent_branch: Option<String>,
    fork_base_storage: Option<String>,
    fork_base_seq: u64,
    published_seq: u64,
    last_merged_parent_seq: u64,
}

impl CatalogState {
    fn initial(root_frontier: CommitSeq) -> Self {
        let mut branches = BTreeMap::new();
        branches.insert(
            DEFAULT_BRANCH_NAME.to_owned(),
            BranchEntry {
                id: 1,
                name: DEFAULT_BRANCH_NAME.to_owned(),
                storage_rel_path: ".".to_owned(),
                parent_branch: None,
                fork_base_storage: None,
                fork_base_seq: 0,
                published_seq: root_frontier.0,
                last_merged_parent_seq: 0,
            },
        );
        let mut graphs = BTreeMap::new();
        graphs.insert(
            DEFAULT_GRAPH_NAME.to_owned(),
            GraphEntry {
                id: 1,
                name: DEFAULT_GRAPH_NAME.to_owned(),
                default_branch: DEFAULT_BRANCH_NAME.to_owned(),
                branches,
            },
        );
        Self {
            generation: 0,
            next_graph_id: 2,
            next_branch_id: 2,
            active_graph: DEFAULT_GRAPH_NAME.to_owned(),
            graphs,
        }
    }

    fn encode_payload(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&CATALOG_FORMAT_VERSION.to_le_bytes());
        buf.extend_from_slice(&self.next_graph_id.to_le_bytes());
        buf.extend_from_slice(&self.next_branch_id.to_le_bytes());
        put_str(&mut buf, &self.active_graph);
        buf.extend_from_slice(&(self.graphs.len() as u32).to_le_bytes());
        for graph in self.graphs.values() {
            buf.extend_from_slice(&graph.id.to_le_bytes());
            put_str(&mut buf, &graph.name);
            put_str(&mut buf, &graph.default_branch);
            buf.extend_from_slice(&(graph.branches.len() as u32).to_le_bytes());
            for branch in graph.branches.values() {
                buf.extend_from_slice(&branch.id.to_le_bytes());
                put_str(&mut buf, &branch.name);
                put_str(&mut buf, &branch.storage_rel_path);
                put_opt_str(&mut buf, branch.parent_branch.as_deref());
                put_opt_str(&mut buf, branch.fork_base_storage.as_deref());
                buf.extend_from_slice(&branch.fork_base_seq.to_le_bytes());
                buf.extend_from_slice(&branch.published_seq.to_le_bytes());
                buf.extend_from_slice(&branch.last_merged_parent_seq.to_le_bytes());
            }
        }
        buf
    }

    fn decode_payload(generation: u64, payload: &[u8]) -> Result<Self, String> {
        let mut cur = Cursor::new(payload);
        let version = cur.u32()?;
        if version != CATALOG_FORMAT_VERSION {
            return Err(format!("unsupported catalog format version {version}"));
        }
        let next_graph_id = cur.u64()?;
        let next_branch_id = cur.u64()?;
        let active_graph = cur.string()?;
        let graph_count = cur.u32()? as usize;
        let mut graphs = BTreeMap::new();
        for _ in 0..graph_count {
            let id = cur.u64()?;
            let name = cur.string()?;
            let default_branch = cur.string()?;
            let branch_count = cur.u32()? as usize;
            let mut branches = BTreeMap::new();
            for _ in 0..branch_count {
                let bid = cur.u64()?;
                let bname = cur.string()?;
                let storage_rel_path = cur.string()?;
                let parent_branch = cur.opt_string()?;
                let fork_base_storage = cur.opt_string()?;
                let fork_base_seq = cur.u64()?;
                let published_seq = cur.u64()?;
                let last_merged_parent_seq = cur.u64()?;
                branches.insert(
                    bname.clone(),
                    BranchEntry {
                        id: bid,
                        name: bname,
                        storage_rel_path,
                        parent_branch,
                        fork_base_storage,
                        fork_base_seq,
                        published_seq,
                        last_merged_parent_seq,
                    },
                );
            }
            graphs.insert(
                name.clone(),
                GraphEntry {
                    id,
                    name,
                    default_branch,
                    branches,
                },
            );
        }
        if !cur.is_eof() {
            return Err("trailing bytes in catalog manifest payload".to_owned());
        }
        Ok(Self {
            generation,
            next_graph_id,
            next_branch_id,
            active_graph,
            graphs,
        })
    }
}

fn put_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn put_opt_str(buf: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(v) => {
            buf.push(1);
            put_str(buf, v);
        }
        None => buf.push(0),
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos == self.bytes.len()
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "catalog decode overflow".to_owned())?;
        if end > self.bytes.len() {
            return Err("unexpected EOF in catalog manifest".to_owned());
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, String> {
        let arr: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| "short u32".to_owned())?;
        Ok(u32::from_le_bytes(arr))
    }

    fn u64(&mut self) -> Result<u64, String> {
        let arr: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| "short u64".to_owned())?;
        Ok(u64::from_le_bytes(arr))
    }

    fn string(&mut self) -> Result<String, String> {
        let len = self.u32()? as usize;
        let raw = self.take(len)?;
        std::str::from_utf8(raw)
            .map(ToOwned::to_owned)
            .map_err(|_| "invalid UTF-8 in catalog manifest".to_owned())
    }

    fn opt_string(&mut self) -> Result<Option<String>, String> {
        match self.u8()? {
            0 => Ok(None),
            1 => self.string().map(Some),
            other => Err(format!("invalid option tag {other} in catalog manifest")),
        }
    }
}

fn slot_mac(keys: &DatabaseKeys, frame_without_mac: &[u8]) -> [u8; 32] {
    let mut hasher = fgdb_crypto::Hasher::new_keyed(keys.dek());
    hasher.update(SLOT_MAC_DOMAIN);
    hasher.update(&keys.namespace.0);
    hasher.update(frame_without_mac);
    hasher.finalize().0
}

fn encode_slot(keys: &DatabaseKeys, state: &CatalogState) -> Vec<u8> {
    let payload = state.encode_payload();
    let mut frame = Vec::with_capacity(8 + 8 + 4 + payload.len() + 32);
    frame.extend_from_slice(SLOT_MAGIC);
    frame.extend_from_slice(&state.generation.to_le_bytes());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&payload);
    let mac = slot_mac(keys, &frame);
    frame.extend_from_slice(&mac);
    frame
}

fn decode_slot(keys: &DatabaseKeys, raw: &[u8]) -> Result<CatalogState, String> {
    if raw.len() < 8 + 8 + 4 + 32 || raw.len() > MAX_SLOT_BYTES {
        return Err(format!("invalid slot byte length {}", raw.len()));
    }
    if &raw[0..8] != SLOT_MAGIC {
        return Err("invalid catalog slot magic".to_owned());
    }
    let generation = u64::from_le_bytes(raw[8..16].try_into().expect("8 bytes"));
    let payload_len = u32::from_le_bytes(raw[16..20].try_into().expect("4 bytes")) as usize;
    let expected_len = 20usize
        .checked_add(payload_len)
        .and_then(|n| n.checked_add(32))
        .ok_or_else(|| "slot length overflow".to_owned())?;
    if raw.len() != expected_len {
        return Err(format!(
            "slot length mismatch: expected {expected_len}, got {}",
            raw.len()
        ));
    }
    let body = &raw[..20 + payload_len];
    let stored_mac = &raw[20 + payload_len..];
    let computed_mac = slot_mac(keys, body);
    // Constant-time byte comparison.
    let mut diff = 0u8;
    for (a, b) in stored_mac.iter().zip(computed_mac.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err("catalog slot MAC verification failed".to_owned());
    }
    CatalogState::decode_payload(generation, &raw[20..20 + payload_len])
}

/// Durable graph and branch catalog host over any [`Vfs`].
pub struct GraphCatalog<V: Vfs + Clone = UnixVfs> {
    root: PathBuf,
    vfs: V,
    keys: DatabaseKeys,
    capabilities: GqlHostCapabilities,
    state: CatalogState,
    readers: BTreeMap<(String, String), Vec<Weak<()>>>,
    crash_point: Option<CatalogCrashPoint>,
}

impl GraphCatalog<UnixVfs> {
    /// Create a brand-new durable graph catalog at `root`.
    pub async fn create(
        cx: &CommitCx,
        root: impl AsRef<Path>,
        keys: DatabaseKeys,
    ) -> Result<Self, GraphCatalogError> {
        Self::create_with_vfs(cx, UnixVfs::new(), root, keys).await
    }

    /// Open an existing durable graph catalog (or initialize catalog metadata
    /// over an existing single-graph `Database` directory).
    pub async fn open(
        cx: &CommitCx,
        root: impl AsRef<Path>,
        keys: DatabaseKeys,
    ) -> Result<Self, GraphCatalogError> {
        Self::open_with_vfs(cx, UnixVfs::new(), root, keys).await
    }
}

impl GraphCatalog<crate::MemVfs> {
    /// Create an in-memory durable-protocol graph catalog backed by [`crate::MemVfs`].
    pub async fn open_memory(cx: &CommitCx, keys: DatabaseKeys) -> Result<Self, GraphCatalogError> {
        let vfs = crate::MemVfs::new().map_err(GraphCatalogError::Io)?;
        let root = vfs.database_dir().to_path_buf();
        Self::create_with_vfs(cx, vfs, root, keys).await
    }
}

impl<V: Vfs + Clone> GraphCatalog<V> {
    /// Create a new catalog over an explicit [`Vfs`].
    pub async fn create_with_vfs(
        cx: &CommitCx,
        vfs: V,
        root: impl AsRef<Path>,
        keys: DatabaseKeys,
    ) -> Result<Self, GraphCatalogError> {
        let root = root.as_ref().to_path_buf();
        let db = Database::create_with_vfs(cx, vfs.clone(), &root, keys.clone())
            .await
            .map_err(|e| GraphCatalogError::Open(Box::new(e)))?;
        let frontier = db.frontier().map_err(GraphCatalogError::Read)?;
        drop(db);

        let mut state = CatalogState::initial(frontier);
        state.generation = 1;
        let mut catalog = Self {
            root,
            vfs,
            keys,
            capabilities: GqlHostCapabilities::full_catalog(),
            state: CatalogState::initial(frontier),
            readers: BTreeMap::new(),
            crash_point: None,
        };
        catalog.publish_slot(cx, state).await?;
        Ok(catalog)
    }

    /// Open an existing catalog or existing single-graph database directory over
    /// an explicit [`Vfs`], recovering the highest authenticated manifest slot.
    pub async fn open_with_vfs(
        cx: &CommitCx,
        vfs: V,
        root: impl AsRef<Path>,
        keys: DatabaseKeys,
    ) -> Result<Self, GraphCatalogError> {
        let root = root.as_ref().to_path_buf();
        let recovered = load_latest_slot(cx, &vfs, &root, &keys).await?;
        let state = match recovered {
            Some(mut state) => {
                // Keep default/trunk published_seq aligned if an ordinary
                // non-catalog Database::write advanced the root directory.
                if let Some(default_graph) = state.graphs.get_mut(DEFAULT_GRAPH_NAME)
                    && let Some(trunk) = default_graph.branches.get_mut(DEFAULT_BRANCH_NAME)
                    && trunk.storage_rel_path == "."
                {
                    let view =
                        Database::open_read_view_with_vfs(cx, vfs.clone(), &root, keys.clone())
                            .await
                            .map_err(|e| GraphCatalogError::Open(Box::new(e)))?;
                    if view.frontier().0 > trunk.published_seq {
                        trunk.published_seq = view.frontier().0;
                    }
                }
                state
            }
            None => {
                let view = Database::open_read_view_with_vfs(cx, vfs.clone(), &root, keys.clone())
                    .await
                    .map_err(|e| GraphCatalogError::Open(Box::new(e)))?;
                CatalogState::initial(view.frontier())
            }
        };
        Ok(Self {
            root,
            vfs,
            keys,
            capabilities: GqlHostCapabilities::full_catalog(),
            state,
            readers: BTreeMap::new(),
            crash_point: None,
        })
    }

    /// Configure the host capability profile (for explicitly refusing DDL or
    /// `AT BRANCH` on unsupported hosts).
    #[must_use]
    pub fn with_capabilities(mut self, capabilities: GqlHostCapabilities) -> Self {
        self.capabilities = capabilities;
        self
    }

    /// Arm a one-shot crash injection point around dual-slot catalog publication.
    pub fn arm_crash_point(&mut self, point: Option<CatalogCrashPoint>) {
        self.crash_point = point;
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[must_use]
    pub fn vfs(&self) -> &V {
        &self.vfs
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.state.generation
    }

    #[must_use]
    pub fn active_graph(&self) -> &str {
        &self.state.active_graph
    }

    /// List all live graph names in sorted order.
    #[must_use]
    pub fn graph_names(&self) -> Vec<String> {
        self.state.graphs.keys().cloned().collect()
    }

    /// Inspect metadata for one live branch.
    #[must_use]
    pub fn branch_info(&self, graph: &str, branch: &str) -> Option<CatalogBranchInfo> {
        let g = self.state.graphs.get(graph)?;
        let b = g.branches.get(branch)?;
        Some(CatalogBranchInfo {
            graph: g.name.clone(),
            branch: b.name.clone(),
            graph_id: g.id,
            branch_id: b.id,
            parent_branch: b.parent_branch.clone(),
            fork_base_seq: CommitSeq(b.fork_base_seq),
            published_seq: CommitSeq(b.published_seq),
            catalog_generation: self.state.generation,
            active_readers: self.active_readers(graph, branch),
        })
    }

    /// Number of currently retained live [`CatalogBranchSnapshot`] handles on
    /// `(graph, branch)`.
    #[must_use]
    pub fn active_readers(&self, graph: &str, branch: &str) -> usize {
        self.readers
            .get(&(graph.to_owned(), branch.to_owned()))
            .map_or(0, |list| {
                list.iter().filter(|w| w.strong_count() > 0).count()
            })
    }

    /// Pin an immutable snapshot of `(graph, branch)` at its published frontier
    /// (or at an explicit `as_of` revision).
    pub async fn pin_branch_snapshot(
        &mut self,
        cx: &CommitCx,
        graph: &str,
        branch: &str,
        as_of: Option<CommitSeq>,
    ) -> Result<CatalogBranchSnapshot, GraphCatalogError> {
        let (gid, entry) = self.resolve_branch_entry(graph, branch, 0)?;
        let published = CommitSeq(entry.published_seq);
        let revision = match as_of {
            Some(req) if req > published => {
                return Err(GraphCatalogError::RevisionOutOfRange {
                    graph: graph.to_owned(),
                    branch: branch.to_owned(),
                    requested: req,
                    published,
                    offset: 0,
                });
            }
            Some(req) => req,
            None => published,
        };
        let keys = self.branch_keys(gid, entry.id);
        let path = self.resolve_storage_path(&entry.storage_rel_path);
        let view = Database::open_read_view_with_vfs(cx, self.vfs.clone(), &path, keys)
            .await
            .map_err(|e| GraphCatalogError::Open(Box::new(e)))?;
        let lease = Arc::new(());
        let slot = self
            .readers
            .entry((graph.to_owned(), branch.to_owned()))
            .or_default();
        slot.retain(|w| w.strong_count() > 0);
        slot.push(Arc::downgrade(&lease));
        Ok(CatalogBranchSnapshot {
            graph: graph.to_owned(),
            branch: branch.to_owned(),
            revision,
            catalog_generation: self.state.generation,
            view,
            _lease: lease,
        })
    }

    /// Execute a read-only GQL statement (optionally qualified with `AT GRAPH` /
    /// `AT BRANCH` / `AT SEQ`). Refuses any DDL or write statement cleanly.
    #[allow(clippy::too_many_arguments)]
    pub async fn query_gql(
        &self,
        commit_cx: &CommitCx,
        query_cx: &QueryCx,
        text: &str,
        params: &GqlParameters,
        mut resolver: impl GraphSymbolResolver,
        policy: GqlQueryPolicy,
    ) -> Result<CatalogExecutionOutcome, GraphCatalogError> {
        self.check_host_capabilities(text)?;
        let script = PreparedGraphCatalogScript::parse_with_params(text, params)
            .map_err(GraphCatalogError::Parse)?;
        if script.steps().len() != 1 {
            return Err(GraphCatalogError::ReadOnlyHost {
                offset: script.steps()[1].offset(),
            });
        }
        match &script.steps()[0] {
            CatalogScriptStep::Ddl(ddl) => Err(GraphCatalogError::ReadOnlyHost {
                offset: ddl.offset(),
            }),
            CatalogScriptStep::Data {
                offset,
                selector,
                statement,
            } => {
                let (graph, branch, gid, entry) =
                    self.resolve_selector(&self.state, selector, *offset)?;
                let revision =
                    resolve_revision(&graph, &branch, entry, selector.revision, *offset)?;
                let keys = self.branch_keys(gid, entry.id);
                let path = self.resolve_storage_path(&entry.storage_rel_path);
                let view =
                    Database::open_read_view_with_vfs(commit_cx, self.vfs.clone(), &path, keys)
                        .await
                        .map_err(|e| GraphCatalogError::Open(Box::new(e)))?;
                let effective_params =
                    strip_consumed_param(params, selector.consumed_parameter.as_deref());
                let durable_catalog = view
                    .symbol_catalog_at(revision)
                    .unwrap_or_else(|_| view.symbol_catalog().clone());
                let merged_resolver = CatalogSymbolResolver::new(&durable_catalog, &mut resolver);
                let trimmed = statement.trim_start();
                let is_explain = trimmed.len() >= 7
                    && trimmed[..7].eq_ignore_ascii_case("EXPLAIN")
                    && trimmed
                        .as_bytes()
                        .get(7)
                        .is_none_or(|b| b.is_ascii_whitespace() || *b == b'(');
                let result = if is_explain {
                    let (res, _) = view
                        .query_with_snapshot(
                            query_cx,
                            statement,
                            effective_params.as_ref(),
                            merged_resolver,
                            policy,
                        )
                        .map_err(|err| GraphCatalogError::Query {
                            offset: *offset,
                            source: Box::new(err),
                        })?;
                    res
                } else {
                    let prepared = PreparedNativeRead::prepare(
                        statement,
                        effective_params.as_ref(),
                        merged_resolver,
                    )
                    .map_err(|err| {
                        if looks_like_write_statement(statement) {
                            GraphCatalogError::ReadOnlyHost { offset: *offset }
                        } else {
                            GraphCatalogError::Query {
                                offset: *offset,
                                source: Box::new(err),
                            }
                        }
                    })?;
                    prepared
                        .execute_in_view_at_seq(
                            &view,
                            query_cx,
                            effective_params.as_ref(),
                            policy,
                            revision,
                        )
                        .map_err(|err| GraphCatalogError::Query {
                            offset: *offset,
                            source: Box::new(err),
                        })?
                };
                Ok(CatalogExecutionOutcome::Rows {
                    graph,
                    branch,
                    revision,
                    catalog_generation: self.state.generation,
                    result,
                })
            }
        }
    }

    /// Execute a single statement or multi-statement GQL script (DDL, writes,
    /// and/or reads) atomically against the durable catalog.
    ///
    /// If any statement in the script fails parsing, conflict checking, or
    /// execution, no catalog manifest slot is published and no earlier prefix
    /// becomes visible.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_gql(
        &mut self,
        txn_cx: &TxnCx,
        query_cx: &QueryCx,
        commit_cx: &CommitCx,
        text: &str,
        params: &GqlParameters,
        mut resolver: impl GraphSymbolResolver,
        relation: RelationId,
        policy: GqlQueryPolicy,
    ) -> Result<CatalogExecutionOutcome, GraphCatalogError> {
        self.execute_gql_inner(
            txn_cx,
            query_cx,
            commit_cx,
            None,
            text,
            params,
            &mut resolver,
            relation,
            policy,
            None,
        )
        .await
    }

    /// Same as [`Self::execute_gql`], enforcing Warden capability authorization
    /// BEFORE any catalog or graph mutation or observation occurs.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_gql_authorized(
        &mut self,
        txn_cx: &TxnCx,
        query_cx: &QueryCx,
        commit_cx: &CommitCx,
        authority: &Authority,
        token: &CapabilityToken,
        text: &str,
        params: &GqlParameters,
        mut resolver: impl GraphSymbolResolver,
        relation: RelationId,
        policy: GqlQueryPolicy,
        mut clock: impl FnMut() -> u64,
    ) -> Result<CatalogExecutionOutcome, GraphCatalogError> {
        if authority.namespace() != self.keys.namespace {
            return Err(GraphCatalogError::Authorization(AuthError::WrongAuthority));
        }
        let now = clock();
        self.execute_gql_inner(
            txn_cx,
            query_cx,
            commit_cx,
            Some((authority, token, now)),
            text,
            params,
            &mut resolver,
            relation,
            policy,
            None,
        )
        .await
    }

    /// Execute a script requiring the catalog generation to equal
    /// `expected_generation` (optimistic concurrency CAS for racing clients).
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_gql_if_generation(
        &mut self,
        txn_cx: &TxnCx,
        query_cx: &QueryCx,
        commit_cx: &CommitCx,
        expected_generation: u64,
        text: &str,
        params: &GqlParameters,
        mut resolver: impl GraphSymbolResolver,
        relation: RelationId,
        policy: GqlQueryPolicy,
    ) -> Result<CatalogExecutionOutcome, GraphCatalogError> {
        self.execute_gql_inner(
            txn_cx,
            query_cx,
            commit_cx,
            None,
            text,
            params,
            &mut resolver,
            relation,
            policy,
            Some(expected_generation),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_gql_inner(
        &mut self,
        txn_cx: &TxnCx,
        query_cx: &QueryCx,
        commit_cx: &CommitCx,
        auth: Option<(&Authority, &CapabilityToken, u64)>,
        text: &str,
        params: &GqlParameters,
        resolver: &mut impl GraphSymbolResolver,
        relation: RelationId,
        policy: GqlQueryPolicy,
        expected_generation: Option<u64>,
    ) -> Result<CatalogExecutionOutcome, GraphCatalogError> {
        self.check_host_capabilities(text)?;
        let script = PreparedGraphCatalogScript::parse_with_params(text, params)
            .map_err(GraphCatalogError::Parse)?;

        // Check on-disk generation before staging if CAS or concurrent writers exist.
        let disk_gen = load_latest_slot(commit_cx, &self.vfs, &self.root, &self.keys)
            .await?
            .map_or(0, |s| s.generation);
        let baseline_gen = expected_generation.unwrap_or(self.state.generation);
        if disk_gen != baseline_gen {
            return Err(GraphCatalogError::ConcurrentModification {
                expected_generation: baseline_gen,
                actual_generation: disk_gen,
            });
        }

        // Fast path: single read-only data statement -> no catalog write, no shadow dir.
        if script.steps().len() == 1
            && let CatalogScriptStep::Data {
                offset,
                selector,
                statement,
            } = &script.steps()[0]
            && !looks_like_write_statement(statement)
        {
            let (graph, branch, gid, entry) =
                self.resolve_selector(&self.state, selector, *offset)?;
            if let Some((authority, token, now)) = auth {
                verify_catalog_permission(authority, token, &graph, &branch, false, now)?;
            }
            let revision = resolve_revision(&graph, &branch, entry, selector.revision, *offset)?;
            let keys = self.branch_keys(gid, entry.id);
            let path = self.resolve_storage_path(&entry.storage_rel_path);
            let view = Database::open_read_view_with_vfs(commit_cx, self.vfs.clone(), &path, keys)
                .await
                .map_err(|e| GraphCatalogError::Open(Box::new(e)))?;
            let effective_params =
                strip_consumed_param(params, selector.consumed_parameter.as_deref());
            let durable_catalog = view
                .symbol_catalog_at(revision)
                .unwrap_or_else(|_| view.symbol_catalog().clone());
            let merged_resolver = CatalogSymbolResolver::new(&durable_catalog, &mut *resolver);
            if let Ok(prepared) =
                PreparedNativeRead::prepare(statement, effective_params.as_ref(), merged_resolver)
            {
                let result = prepared
                    .execute_in_view_at_seq(
                        &view,
                        query_cx,
                        effective_params.as_ref(),
                        policy,
                        revision,
                    )
                    .map_err(|err| GraphCatalogError::Query {
                        offset: *offset,
                        source: Box::new(err),
                    })?;
                return Ok(CatalogExecutionOutcome::Rows {
                    graph,
                    branch,
                    revision,
                    catalog_generation: self.state.generation,
                    result,
                });
            }
        }

        // Pre-authorize EVERY step in the script before staging or touching any branch!
        if let Some((authority, token, now)) = auth {
            self.preauthorize_script(authority, token, now, script.steps())?;
        }

        // Stage the entire multi-statement script against a cloned pending_state
        // and fresh shadow branch directories so any error leaves self.state and
        // on-disk catalog slots 100% untouched.
        let next_generation = self.state.generation + 1;
        let mut pending = self.state.clone();
        pending.generation = next_generation;
        let mut receipts = Vec::with_capacity(script.steps().len());
        let mut last_read: Option<(String, String, CommitSeq, QueryResult)> = None;
        let mut mutated = false;
        let mut stage_counter = 0u64;

        for step in script.steps() {
            stage_counter += 1;
            match step {
                CatalogScriptStep::Ddl(ddl) => {
                    mutated = true;
                    let receipt = self
                        .stage_ddl(commit_cx, &mut pending, ddl, next_generation, stage_counter)
                        .await?;
                    receipts.push(receipt);
                }
                CatalogScriptStep::Data {
                    offset,
                    selector,
                    statement,
                } => {
                    let (graph, branch, gid, entry) =
                        self.resolve_selector(&pending, selector, *offset)?;
                    let effective_params =
                        strip_consumed_param(params, selector.consumed_parameter.as_deref());
                    let is_write = looks_like_write_statement(statement);

                    if !is_write {
                        let revision =
                            resolve_revision(&graph, &branch, entry, selector.revision, *offset)?;
                        let keys = self.branch_keys(gid, entry.id);
                        let path = self.resolve_storage_path(&entry.storage_rel_path);
                        let view = Database::open_read_view_with_vfs(
                            commit_cx,
                            self.vfs.clone(),
                            &path,
                            keys,
                        )
                        .await
                        .map_err(|e| GraphCatalogError::Open(Box::new(e)))?;
                        let durable_catalog = view
                            .symbol_catalog_at(revision)
                            .unwrap_or_else(|_| view.symbol_catalog().clone());
                        let merged_resolver =
                            CatalogSymbolResolver::new(&durable_catalog, &mut *resolver);
                        let prepared = PreparedNativeRead::prepare(
                            statement,
                            effective_params.as_ref(),
                            merged_resolver,
                        )
                        .map_err(|err| GraphCatalogError::Query {
                            offset: *offset,
                            source: Box::new(err),
                        })?;
                        let result = prepared
                            .execute_in_view_at_seq(
                                &view,
                                query_cx,
                                effective_params.as_ref(),
                                policy,
                                revision,
                            )
                            .map_err(|err| GraphCatalogError::Query {
                                offset: *offset,
                                source: Box::new(err),
                            })?;
                        receipts.push(CatalogStepReceipt {
                            kind: CatalogStepKind::Read,
                            graph: graph.clone(),
                            branch: branch.clone(),
                            revision,
                            retained_readers: self.active_readers(&graph, &branch),
                        });
                        last_read = Some((graph, branch, revision, result));
                        continue;
                    }

                    // Write statement: cannot target a historical revision.
                    if let GraphRevisionSelector::CommitSeq(req) = selector.revision {
                        return Err(GraphCatalogError::RevisionOutOfRange {
                            graph,
                            branch,
                            requested: CommitSeq(req),
                            published: CommitSeq(entry.published_seq),
                            offset: *offset,
                        });
                    }
                    mutated = true;
                    let bid = entry.id;
                    let src_rel = entry.storage_rel_path.clone();
                    let src_path = self.resolve_storage_path(&src_rel);
                    let (shadow_rel, shadow_path) = self
                        .allocate_stage_storage_rel(
                            commit_cx,
                            gid,
                            bid,
                            next_generation,
                            stage_counter,
                        )
                        .await?;
                    clone_database_dir_with_vfs(commit_cx, &self.vfs, &src_path, &shadow_path)
                        .await?;

                    let keys = self.branch_keys(gid, bid);
                    let mut db =
                        Database::open_with_vfs(commit_cx, self.vfs.clone(), &shadow_path, keys)
                            .await
                            .map_err(|e| GraphCatalogError::Open(Box::new(e)))?;

                    // Collect caller-declared symbol bindings used by this write and persist
                    // any new ones onto this branch's durable SymbolCatalog atomically.
                    let existing_catalog = db
                        .symbol_catalog()
                        .map_err(GraphCatalogError::Read)?
                        .clone();
                    let mut recording =
                        RecordingSymbolResolver::new(&existing_catalog, &mut *resolver);
                    let write_policy =
                        GraphWriteProgramPolicy::new(policy, 100_000, 100_000, 100_000);
                    let write_result = db
                        .query_write_engine(
                            txn_cx,
                            query_cx,
                            commit_cx,
                            statement,
                            effective_params.as_ref(),
                            &mut recording,
                            relation,
                            write_policy,
                        )
                        .await
                        .map_err(|err| GraphCatalogError::Write {
                            offset: *offset,
                            source: Box::new(err),
                        })?;
                    let discovered = recording.into_newly_discovered();
                    if !discovered.is_empty() {
                        db.register_symbols(commit_cx, &discovered)
                            .await
                            .map_err(|e| GraphCatalogError::SymbolCatalog(Box::new(e)))?;
                    }
                    let new_frontier = db.frontier().map_err(GraphCatalogError::Read)?;
                    drop(db);

                    let branch_entry = pending
                        .graphs
                        .get_mut(&graph)
                        .and_then(|g| g.branches.get_mut(&branch))
                        .expect("resolved branch exists in pending state");
                    branch_entry.storage_rel_path = shadow_rel;
                    branch_entry.published_seq = new_frontier.0;

                    receipts.push(CatalogStepReceipt {
                        kind: CatalogStepKind::Write,
                        graph: graph.clone(),
                        branch: branch.clone(),
                        revision: new_frontier,
                        retained_readers: self.active_readers(&graph, &branch),
                    });
                    if matches!(write_result, QueryResult::Rows { .. }) {
                        last_read = Some((graph, branch, new_frontier, write_result));
                    }
                }
            }
        }

        if mutated {
            // Re-verify on-disk generation right before publishing to catch any
            // concurrent publisher that raced during staging.
            let current_disk_gen = load_latest_slot(commit_cx, &self.vfs, &self.root, &self.keys)
                .await?
                .map_or(0, |s| s.generation);
            if current_disk_gen != self.state.generation {
                return Err(GraphCatalogError::ConcurrentModification {
                    expected_generation: self.state.generation,
                    actual_generation: current_disk_gen,
                });
            }
            self.publish_slot(commit_cx, pending).await?;
        }

        if let Some((graph, branch, revision, result)) = last_read
            && script.steps().len() == 1
        {
            return Ok(CatalogExecutionOutcome::Rows {
                graph,
                branch,
                revision,
                catalog_generation: self.state.generation,
                result,
            });
        }

        Ok(CatalogExecutionOutcome::CatalogUpdated {
            catalog_generation: self.state.generation,
            statements: script.steps().len(),
            affected: receipts,
        })
    }

    async fn stage_ddl(
        &self,
        commit_cx: &CommitCx,
        pending: &mut CatalogState,
        ddl: &GraphCatalogDdl,
        next_generation: u64,
        stage_counter: u64,
    ) -> Result<CatalogStepReceipt, GraphCatalogError> {
        match ddl {
            GraphCatalogDdl::CreateGraph {
                name,
                if_not_exists,
                or_replace,
                offset,
                ..
            } => {
                if pending.graphs.contains_key(name) {
                    if *if_not_exists {
                        let g = &pending.graphs[name];
                        let b = &g.branches[&g.default_branch];
                        return Ok(CatalogStepReceipt {
                            kind: CatalogStepKind::CreateGraph,
                            graph: name.clone(),
                            branch: b.name.clone(),
                            revision: CommitSeq(b.published_seq),
                            retained_readers: self.active_readers(name, &b.name),
                        });
                    }
                    if !*or_replace {
                        return Err(GraphCatalogError::GraphAlreadyExists {
                            graph: name.clone(),
                            offset: *offset,
                        });
                    }
                    if name == DEFAULT_GRAPH_NAME {
                        return Err(GraphCatalogError::CannotDropDefaultGraph {
                            graph: name.clone(),
                            offset: *offset,
                        });
                    }
                }
                let gid = pending.next_graph_id;
                let bid = pending.next_branch_id;
                pending.next_graph_id += 1;
                pending.next_branch_id += 1;

                let (rel, path) = self
                    .allocate_stage_storage_rel(commit_cx, gid, bid, next_generation, stage_counter)
                    .await?;
                let keys = self.branch_keys(gid, bid);
                let db = Database::create_with_vfs(commit_cx, self.vfs.clone(), &path, keys)
                    .await
                    .map_err(|e| GraphCatalogError::Open(Box::new(e)))?;
                let frontier = db.frontier().map_err(GraphCatalogError::Read)?;
                drop(db);

                let mut branches = BTreeMap::new();
                branches.insert(
                    DEFAULT_BRANCH_NAME.to_owned(),
                    BranchEntry {
                        id: bid,
                        name: DEFAULT_BRANCH_NAME.to_owned(),
                        storage_rel_path: rel,
                        parent_branch: None,
                        fork_base_storage: None,
                        fork_base_seq: frontier.0,
                        published_seq: frontier.0,
                        last_merged_parent_seq: frontier.0,
                    },
                );
                pending.graphs.insert(
                    name.clone(),
                    GraphEntry {
                        id: gid,
                        name: name.clone(),
                        default_branch: DEFAULT_BRANCH_NAME.to_owned(),
                        branches,
                    },
                );
                Ok(CatalogStepReceipt {
                    kind: CatalogStepKind::CreateGraph,
                    graph: name.clone(),
                    branch: DEFAULT_BRANCH_NAME.to_owned(),
                    revision: frontier,
                    retained_readers: 0,
                })
            }

            GraphCatalogDdl::DropGraph {
                name,
                if_exists,
                restrict,
                offset,
                ..
            } => {
                if name == DEFAULT_GRAPH_NAME {
                    return Err(GraphCatalogError::CannotDropDefaultGraph {
                        graph: name.clone(),
                        offset: *offset,
                    });
                }
                let Some(existing) = pending.graphs.get(name) else {
                    if *if_exists {
                        return Ok(CatalogStepReceipt {
                            kind: CatalogStepKind::DropGraph,
                            graph: name.clone(),
                            branch: DEFAULT_BRANCH_NAME.to_owned(),
                            revision: CommitSeq::ORIGIN,
                            retained_readers: 0,
                        });
                    }
                    return Err(GraphCatalogError::GraphNotFound {
                        graph: name.clone(),
                        offset: *offset,
                    });
                };
                let mut retained = 0usize;
                for branch_name in existing.branches.keys() {
                    let count = self.active_readers(name, branch_name);
                    if *restrict && count > 0 {
                        return Err(GraphCatalogError::LiveReadersActive {
                            graph: name.clone(),
                            branch: branch_name.clone(),
                            active_readers: count,
                            offset: *offset,
                        });
                    }
                    retained += count;
                }
                pending.graphs.remove(name);
                if pending.active_graph == *name {
                    pending.active_graph = DEFAULT_GRAPH_NAME.to_owned();
                }
                Ok(CatalogStepReceipt {
                    kind: CatalogStepKind::DropGraph,
                    graph: name.clone(),
                    branch: DEFAULT_BRANCH_NAME.to_owned(),
                    revision: CommitSeq::ORIGIN,
                    retained_readers: retained,
                })
            }

            GraphCatalogDdl::CreateBranch {
                name,
                if_not_exists,
                target_graph,
                source_graph,
                source_branch,
                source_revision,
                offset,
            } => {
                let graph_name = target_graph
                    .as_deref()
                    .or(source_graph.as_deref())
                    .unwrap_or(&pending.active_graph)
                    .to_owned();
                let Some(graph) = pending.graphs.get(&graph_name) else {
                    return Err(GraphCatalogError::GraphNotFound {
                        graph: graph_name,
                        offset: *offset,
                    });
                };
                if let Some(existing) = graph.branches.get(name) {
                    if *if_not_exists {
                        return Ok(CatalogStepReceipt {
                            kind: CatalogStepKind::CreateBranch,
                            graph: graph_name.clone(),
                            branch: name.clone(),
                            revision: CommitSeq(existing.published_seq),
                            retained_readers: self.active_readers(&graph_name, name),
                        });
                    }
                    return Err(GraphCatalogError::BranchAlreadyExists {
                        graph: graph_name,
                        branch: name.clone(),
                        offset: *offset,
                    });
                }
                let src_graph_name = source_graph.as_deref().unwrap_or(&graph_name);
                if src_graph_name != graph_name {
                    return Err(GraphCatalogError::MergeCrossGraph {
                        source_graph: src_graph_name.to_owned(),
                        target_graph: graph_name,
                        offset: *offset,
                    });
                }
                let src_branch_name = source_branch
                    .as_deref()
                    .unwrap_or(&graph.default_branch)
                    .to_owned();
                let Some(src_entry) = graph.branches.get(&src_branch_name) else {
                    return Err(GraphCatalogError::BranchNotFound {
                        graph: graph_name,
                        branch: src_branch_name,
                        offset: *offset,
                    });
                };
                let fork_seq = resolve_revision(
                    &graph_name,
                    &src_branch_name,
                    src_entry,
                    *source_revision,
                    *offset,
                )?;

                let gid = graph.id;
                let src_bid = src_entry.id;
                let src_rel = src_entry.storage_rel_path.clone();
                let new_bid = pending.next_branch_id;
                pending.next_branch_id += 1;

                // Materialize the exact graph state + symbol catalog at `fork_seq`
                // into a fresh Database with the new branch's derived `k_oid`.
                let image = self
                    .read_branch_image(commit_cx, gid, src_bid, &src_rel, fork_seq)
                    .await?;
                let (dst_rel, dst_path) = self
                    .allocate_stage_storage_rel(
                        commit_cx,
                        gid,
                        new_bid,
                        next_generation,
                        stage_counter,
                    )
                    .await?;
                let dst_keys = self.branch_keys(gid, new_bid);
                let published_seq = self
                    .materialize_image(commit_cx, &dst_path, dst_keys, &image)
                    .await?;

                let graph_mut = pending
                    .graphs
                    .get_mut(&graph_name)
                    .expect("validated graph");
                graph_mut.branches.insert(
                    name.clone(),
                    BranchEntry {
                        id: new_bid,
                        name: name.clone(),
                        storage_rel_path: dst_rel,
                        parent_branch: Some(src_branch_name),
                        fork_base_storage: Some(src_rel),
                        fork_base_seq: fork_seq.0,
                        published_seq: published_seq.0,
                        last_merged_parent_seq: fork_seq.0,
                    },
                );
                Ok(CatalogStepReceipt {
                    kind: CatalogStepKind::CreateBranch,
                    graph: graph_name,
                    branch: name.clone(),
                    revision: published_seq,
                    retained_readers: 0,
                })
            }

            GraphCatalogDdl::MergeBranch {
                source,
                target,
                expected_base,
                offset,
            } => {
                let src_graph_name = source
                    .graph
                    .as_deref()
                    .or_else(|| target.as_ref().and_then(|t| t.graph.as_deref()))
                    .unwrap_or(&pending.active_graph)
                    .to_owned();
                let tgt_graph_name = target
                    .as_ref()
                    .and_then(|t| t.graph.as_deref())
                    .unwrap_or(&src_graph_name)
                    .to_owned();
                if src_graph_name != tgt_graph_name {
                    return Err(GraphCatalogError::MergeCrossGraph {
                        source_graph: src_graph_name,
                        target_graph: tgt_graph_name,
                        offset: *offset,
                    });
                }
                let Some(graph) = pending.graphs.get(&src_graph_name) else {
                    return Err(GraphCatalogError::GraphNotFound {
                        graph: src_graph_name,
                        offset: *offset,
                    });
                };
                let Some(src_entry) = graph.branches.get(&source.branch) else {
                    return Err(GraphCatalogError::BranchNotFound {
                        graph: src_graph_name,
                        branch: source.branch.clone(),
                        offset: *offset,
                    });
                };
                let tgt_branch_name = target
                    .as_ref()
                    .map(|t| t.branch.clone())
                    .or_else(|| src_entry.parent_branch.clone())
                    .unwrap_or_else(|| graph.default_branch.clone());
                if source.branch == tgt_branch_name {
                    return Err(GraphCatalogError::MergeSameBranch {
                        graph: src_graph_name,
                        branch: tgt_branch_name,
                        offset: *offset,
                    });
                }
                let Some(tgt_entry) = graph.branches.get(&tgt_branch_name) else {
                    return Err(GraphCatalogError::BranchNotFound {
                        graph: src_graph_name,
                        branch: tgt_branch_name,
                        offset: *offset,
                    });
                };

                if let Some(exp) = expected_base
                    && tgt_entry.published_seq != *exp
                {
                    return Err(GraphCatalogError::MergeBaseMoved {
                        graph: src_graph_name,
                        branch: tgt_branch_name,
                        expected_base: CommitSeq(*exp),
                        actual_base: CommitSeq(tgt_entry.published_seq),
                        offset: *offset,
                    });
                }

                let gid = graph.id;
                let src_bid = src_entry.id;
                let tgt_bid = tgt_entry.id;
                let base_rel = src_entry
                    .fork_base_storage
                    .as_deref()
                    .unwrap_or(&tgt_entry.storage_rel_path);
                let base_seq = CommitSeq(src_entry.fork_base_seq);
                let src_seq = CommitSeq(src_entry.published_seq);
                let tgt_seq = CommitSeq(tgt_entry.published_seq);

                let base_img = self
                    .read_branch_image(commit_cx, gid, tgt_bid, base_rel, base_seq)
                    .await?;
                let src_img = self
                    .read_branch_image(
                        commit_cx,
                        gid,
                        src_bid,
                        &src_entry.storage_rel_path,
                        src_seq,
                    )
                    .await?;
                let tgt_img = self
                    .read_branch_image(
                        commit_cx,
                        gid,
                        tgt_bid,
                        &tgt_entry.storage_rel_path,
                        tgt_seq,
                    )
                    .await?;

                let merged =
                    three_way_merge(&base_img, &src_img, &tgt_img).map_err(|conflicts| {
                        GraphCatalogError::MergeConflict {
                            graph: src_graph_name.clone(),
                            source: source.branch.clone(),
                            target: tgt_branch_name.clone(),
                            base_seq,
                            target_seq: tgt_seq,
                            conflicts,
                            offset: *offset,
                        }
                    })?;

                // Clone target's full MVCC history into a shadow directory, then
                // commit the exact diff as a successor revision on target so all
                // pre-merge historical revisions remain queryable via AT SEQ.
                let src_tgt_path = self.resolve_storage_path(&tgt_entry.storage_rel_path);
                let (shadow_rel, shadow_path) = self
                    .allocate_stage_storage_rel(
                        commit_cx,
                        gid,
                        tgt_bid,
                        next_generation,
                        stage_counter,
                    )
                    .await?;
                clone_database_dir_with_vfs(commit_cx, &self.vfs, &src_tgt_path, &shadow_path)
                    .await?;

                let tgt_keys = self.branch_keys(gid, tgt_bid);
                let new_seq = self
                    .apply_image_diff(commit_cx, &shadow_path, tgt_keys, &tgt_img, &merged)
                    .await?;

                let graph_mut = pending
                    .graphs
                    .get_mut(&src_graph_name)
                    .expect("validated graph");
                let tgt_mut = graph_mut
                    .branches
                    .get_mut(&tgt_branch_name)
                    .expect("validated target branch");
                tgt_mut.storage_rel_path = shadow_rel.clone();
                tgt_mut.published_seq = new_seq.0;

                if let Some(src_mut) = graph_mut.branches.get_mut(&source.branch) {
                    src_mut.fork_base_storage = Some(shadow_rel);
                    src_mut.fork_base_seq = new_seq.0;
                    src_mut.last_merged_parent_seq = new_seq.0;
                }

                Ok(CatalogStepReceipt {
                    kind: CatalogStepKind::MergeBranch,
                    graph: src_graph_name.clone(),
                    branch: tgt_branch_name.clone(),
                    revision: new_seq,
                    retained_readers: self.active_readers(&src_graph_name, &tgt_branch_name),
                })
            }

            GraphCatalogDdl::DropBranch {
                target,
                if_exists,
                restrict,
                offset,
            } => {
                let graph_name = target
                    .graph
                    .as_deref()
                    .unwrap_or(&pending.active_graph)
                    .to_owned();
                let Some(graph) = pending.graphs.get(&graph_name) else {
                    if *if_exists {
                        return Ok(CatalogStepReceipt {
                            kind: CatalogStepKind::DropBranch,
                            graph: graph_name,
                            branch: target.branch.clone(),
                            revision: CommitSeq::ORIGIN,
                            retained_readers: 0,
                        });
                    }
                    return Err(GraphCatalogError::GraphNotFound {
                        graph: graph_name,
                        offset: *offset,
                    });
                };
                if target.branch == graph.default_branch {
                    return Err(GraphCatalogError::CannotDropDefaultBranch {
                        graph: graph_name,
                        branch: target.branch.clone(),
                        offset: *offset,
                    });
                }
                if !graph.branches.contains_key(&target.branch) {
                    if *if_exists {
                        return Ok(CatalogStepReceipt {
                            kind: CatalogStepKind::DropBranch,
                            graph: graph_name,
                            branch: target.branch.clone(),
                            revision: CommitSeq::ORIGIN,
                            retained_readers: 0,
                        });
                    }
                    return Err(GraphCatalogError::BranchNotFound {
                        graph: graph_name,
                        branch: target.branch.clone(),
                        offset: *offset,
                    });
                }
                let retained = self.active_readers(&graph_name, &target.branch);
                if *restrict && retained > 0 {
                    return Err(GraphCatalogError::LiveReadersActive {
                        graph: graph_name,
                        branch: target.branch.clone(),
                        active_readers: retained,
                        offset: *offset,
                    });
                }
                pending
                    .graphs
                    .get_mut(&graph_name)
                    .expect("validated graph")
                    .branches
                    .remove(&target.branch);
                Ok(CatalogStepReceipt {
                    kind: CatalogStepKind::DropBranch,
                    graph: graph_name,
                    branch: target.branch.clone(),
                    revision: CommitSeq::ORIGIN,
                    retained_readers: retained,
                })
            }
        }
    }

    fn check_host_capabilities(&self, text: &str) -> Result<(), GraphCatalogError> {
        if let Some(unsupported) = GqlUnsupportedConstruct::find_for_host(text, self.capabilities) {
            return Err(GraphCatalogError::UnsupportedHost(unsupported));
        }
        Ok(())
    }

    fn preauthorize_script(
        &self,
        authority: &Authority,
        token: &CapabilityToken,
        now: u64,
        steps: &[CatalogScriptStep],
    ) -> Result<(), GraphCatalogError> {
        let mut simulated_active = self.state.active_graph.clone();
        for step in steps {
            match step {
                CatalogScriptStep::Ddl(GraphCatalogDdl::CreateGraph { name, .. })
                | CatalogScriptStep::Ddl(GraphCatalogDdl::DropGraph { name, .. }) => {
                    verify_catalog_permission(
                        authority,
                        token,
                        name,
                        DEFAULT_BRANCH_NAME,
                        true,
                        now,
                    )?;
                }
                CatalogScriptStep::Ddl(GraphCatalogDdl::CreateBranch {
                    name,
                    target_graph,
                    source_graph,
                    source_branch,
                    ..
                }) => {
                    let g = target_graph
                        .as_deref()
                        .or(source_graph.as_deref())
                        .unwrap_or(&simulated_active);
                    let src_b = source_branch.as_deref().unwrap_or(DEFAULT_BRANCH_NAME);
                    verify_catalog_permission(authority, token, g, src_b, false, now)?;
                    verify_catalog_permission(authority, token, g, name, true, now)?;
                }
                CatalogScriptStep::Ddl(GraphCatalogDdl::MergeBranch { source, target, .. }) => {
                    let g = source
                        .graph
                        .as_deref()
                        .or_else(|| target.as_ref().and_then(|t| t.graph.as_deref()))
                        .unwrap_or(&simulated_active);
                    let tgt_b = target
                        .as_ref()
                        .map(|t| t.branch.as_str())
                        .unwrap_or(DEFAULT_BRANCH_NAME);
                    verify_catalog_permission(authority, token, g, &source.branch, false, now)?;
                    verify_catalog_permission(authority, token, g, tgt_b, true, now)?;
                }
                CatalogScriptStep::Ddl(GraphCatalogDdl::DropBranch { target, .. }) => {
                    let g = target.graph.as_deref().unwrap_or(&simulated_active);
                    verify_catalog_permission(authority, token, g, &target.branch, true, now)?;
                }
                CatalogScriptStep::Data {
                    selector,
                    statement,
                    ..
                } => {
                    let g = selector.graph.as_deref().unwrap_or(&simulated_active);
                    let b = selector.branch.as_deref().unwrap_or(DEFAULT_BRANCH_NAME);
                    let needs_write = looks_like_write_statement(statement);
                    verify_catalog_permission(authority, token, g, b, needs_write, now)?;
                }
            }
            if let CatalogScriptStep::Ddl(GraphCatalogDdl::DropGraph { name, .. }) = step
                && simulated_active == *name
            {
                simulated_active = DEFAULT_GRAPH_NAME.to_owned();
            }
        }
        Ok(())
    }

    fn resolve_branch_entry(
        &self,
        graph: &str,
        branch: &str,
        offset: usize,
    ) -> Result<(u64, &BranchEntry), GraphCatalogError> {
        let g = self
            .state
            .graphs
            .get(graph)
            .ok_or_else(|| GraphCatalogError::GraphNotFound {
                graph: graph.to_owned(),
                offset,
            })?;
        let b = g
            .branches
            .get(branch)
            .ok_or_else(|| GraphCatalogError::BranchNotFound {
                graph: graph.to_owned(),
                branch: branch.to_owned(),
                offset,
            })?;
        Ok((g.id, b))
    }

    fn resolve_selector<'a>(
        &self,
        state: &'a CatalogState,
        selector: &GraphBranchSelector,
        offset: usize,
    ) -> Result<(String, String, u64, &'a BranchEntry), GraphCatalogError> {
        let graph_name = selector
            .graph
            .as_deref()
            .unwrap_or(&state.active_graph)
            .to_owned();
        let g = state
            .graphs
            .get(&graph_name)
            .ok_or_else(|| GraphCatalogError::GraphNotFound {
                graph: graph_name.clone(),
                offset,
            })?;
        let branch_name = selector
            .branch
            .as_deref()
            .unwrap_or(&g.default_branch)
            .to_owned();
        let b = g
            .branches
            .get(&branch_name)
            .ok_or_else(|| GraphCatalogError::BranchNotFound {
                graph: graph_name.clone(),
                branch: branch_name.clone(),
                offset,
            })?;
        Ok((graph_name, branch_name, g.id, b))
    }

    fn resolve_storage_path(&self, rel: &str) -> PathBuf {
        if rel == "." {
            self.root.clone()
        } else {
            self.root.join(rel)
        }
    }

    fn branch_keys(&self, graph_id: u64, branch_id: u64) -> DatabaseKeys {
        if graph_id == 1 && branch_id == 1 {
            return self.keys.clone();
        }
        let mut hasher = fgdb_crypto::Hasher::new_keyed(self.keys.k_oid());
        hasher.update(BRANCH_KOID_DOMAIN);
        hasher.update(&graph_id.to_le_bytes());
        hasher.update(&branch_id.to_le_bytes());
        let derived_k_oid = hasher.finalize().0;
        let mut keys = DatabaseKeys::new(derived_k_oid, self.keys.namespace, *self.keys.dek());
        if let Some(resolver) = &self.keys.scalar_resolver {
            keys = keys.with_scalar_resolver(Arc::clone(resolver));
        }
        if let Some(ecs) = &self.keys.strata_ecs {
            keys = keys.with_strata_ecs(ecs.clone());
        }
        keys
    }

    async fn read_branch_image(
        &self,
        cx: &CommitCx,
        graph_id: u64,
        branch_id: u64,
        rel_path: &str,
        as_of: CommitSeq,
    ) -> Result<BranchImage, GraphCatalogError> {
        let keys = self.branch_keys(graph_id, branch_id);
        let path = self.resolve_storage_path(rel_path);
        let view = Database::open_read_view_with_vfs(cx, self.vfs.clone(), &path, keys)
            .await
            .map_err(|e| GraphCatalogError::Open(Box::new(e)))?;
        let symbols = view
            .symbol_catalog_at(as_of)
            .map_err(|e| GraphCatalogError::SymbolCatalog(Box::new(e)))?;
        let vertices = view
            .vertices_at(as_of)
            .map_err(GraphCatalogError::Read)?
            .into_iter()
            .map(|row| {
                let labels: BTreeSet<LabelId> = row.labels.into_iter().collect();
                let props: BTreeMap<PropertyKeyId, CanonicalPropertyValue> =
                    row.props.into_iter().collect();
                (row.vid, (labels, props))
            })
            .collect();
        let edges = view
            .edges_at(as_of)
            .map_err(GraphCatalogError::Read)?
            .into_iter()
            .map(|rec| {
                let props: BTreeMap<PropertyKeyId, CanonicalPropertyValue> =
                    rec.props.into_iter().collect();
                (
                    rec.entry.eid,
                    EdgeImage {
                        src: rec.entry.src,
                        dst: rec.entry.dst,
                        relation: rec.entry.relation,
                        props,
                    },
                )
            })
            .collect();
        Ok(BranchImage {
            symbols,
            vertices,
            edges,
        })
    }

    async fn materialize_image(
        &self,
        cx: &CommitCx,
        dst_path: &Path,
        dst_keys: DatabaseKeys,
        image: &BranchImage,
    ) -> Result<CommitSeq, GraphCatalogError> {
        let mut db = Database::create_with_vfs(cx, self.vfs.clone(), dst_path, dst_keys)
            .await
            .map_err(|e| GraphCatalogError::Open(Box::new(e)))?;
        if !image.symbols.is_empty() {
            db.register_symbols(cx, &image.symbols)
                .await
                .map_err(|e| GraphCatalogError::SymbolCatalog(Box::new(e)))?;
        }
        if !image.vertices.is_empty() {
            let mut batch = WriteBatch::new(RelationId(1));
            for (vid, (labels, props)) in &image.vertices {
                batch.create_vertex_values(
                    *vid,
                    labels.iter().copied().collect(),
                    props.iter().map(|(k, v)| (*k, v.clone())).collect(),
                );
            }
            db.write(cx, batch)
                .await
                .map_err(|e| GraphCatalogError::WriteBatch(Box::new(e)))?;
        }
        let mut by_rel: BTreeMap<RelationId, Vec<(EId, &EdgeImage)>> = BTreeMap::new();
        for (eid, edge) in &image.edges {
            by_rel.entry(edge.relation).or_default().push((*eid, edge));
        }
        for (rel, rel_edges) in by_rel {
            let mut batch = WriteBatch::new(rel);
            for (eid, edge) in rel_edges {
                batch.add_edge_values(
                    eid,
                    edge.src,
                    edge.dst,
                    edge.props.iter().map(|(k, v)| (*k, v.clone())).collect(),
                );
            }
            db.write(cx, batch)
                .await
                .map_err(|e| GraphCatalogError::WriteBatch(Box::new(e)))?;
        }
        let frontier = db.frontier().map_err(GraphCatalogError::Read)?;
        Ok(frontier)
    }

    async fn apply_image_diff(
        &self,
        cx: &CommitCx,
        dst_path: &Path,
        dst_keys: DatabaseKeys,
        current: &BranchImage,
        desired: &BranchImage,
    ) -> Result<CommitSeq, GraphCatalogError> {
        let mut db = Database::open_with_vfs(cx, self.vfs.clone(), dst_path, dst_keys)
            .await
            .map_err(|e| GraphCatalogError::Open(Box::new(e)))?;

        // 1. Register any newly merged symbol bindings.
        let mut new_symbols = SymbolCatalog::default();
        for (sym, name) in desired.symbols.bindings() {
            if current.symbols.resolve(sym.kind(), name).is_none() {
                let _ = new_symbols.bind(name, sym);
            }
        }
        if !new_symbols.is_empty() {
            db.register_symbols(cx, &new_symbols)
                .await
                .map_err(|e| GraphCatalogError::SymbolCatalog(Box::new(e)))?;
        }

        // 2. Build vertex + delete mutations in one batch.
        let mut base_batch = WriteBatch::new(RelationId(1));
        let mut has_base_ops = false;

        // Delete removed edges or edges whose endpoints/relation changed.
        for (eid, cur_edge) in &current.edges {
            let needs_delete = match desired.edges.get(eid) {
                None => true,
                Some(des_edge) => {
                    des_edge.src != cur_edge.src
                        || des_edge.dst != cur_edge.dst
                        || des_edge.relation != cur_edge.relation
                }
            };
            if needs_delete {
                base_batch.delete_edge_if_present(*eid);
                has_base_ops = true;
            }
        }

        // Delete removed vertices.
        for vid in current.vertices.keys() {
            if !desired.vertices.contains_key(vid) {
                base_batch.delete_vertex_if_present(*vid);
                has_base_ops = true;
            }
        }

        // Create new vertices or update labels/properties on existing vertices.
        for (vid, (des_labels, des_props)) in &desired.vertices {
            match current.vertices.get(vid) {
                None => {
                    base_batch.create_vertex_values(
                        *vid,
                        des_labels.iter().copied().collect(),
                        des_props.iter().map(|(k, v)| (*k, v.clone())).collect(),
                    );
                    has_base_ops = true;
                }
                Some((cur_labels, cur_props)) => {
                    for &l in des_labels.difference(cur_labels) {
                        base_batch.set_vertex_label(*vid, l, true);
                        has_base_ops = true;
                    }
                    for &l in cur_labels.difference(des_labels) {
                        base_batch.set_vertex_label(*vid, l, false);
                        has_base_ops = true;
                    }
                    for (k, v) in des_props {
                        if cur_props.get(k) != Some(v) {
                            base_batch.set_vertex_property_value(*vid, *k, Some(v.clone()));
                            has_base_ops = true;
                        }
                    }
                    for k in cur_props.keys() {
                        if !des_props.contains_key(k) {
                            base_batch.set_vertex_property_value(*vid, *k, None);
                            has_base_ops = true;
                        }
                    }
                }
            }
        }

        if has_base_ops {
            db.write(cx, base_batch)
                .await
                .map_err(|e| GraphCatalogError::WriteBatch(Box::new(e)))?;
        }

        // 3. Create new/recreated edges and update edge properties grouped by RelationId.
        let mut adds_by_rel: BTreeMap<RelationId, Vec<(EId, &EdgeImage)>> = BTreeMap::new();
        let mut prop_updates: Vec<(EId, PropertyKeyId, Option<CanonicalPropertyValue>)> =
            Vec::new();
        for (eid, des_edge) in &desired.edges {
            match current.edges.get(eid) {
                None => {
                    adds_by_rel
                        .entry(des_edge.relation)
                        .or_default()
                        .push((*eid, des_edge));
                }
                Some(cur_edge)
                    if cur_edge.src != des_edge.src
                        || cur_edge.dst != des_edge.dst
                        || cur_edge.relation != des_edge.relation =>
                {
                    adds_by_rel
                        .entry(des_edge.relation)
                        .or_default()
                        .push((*eid, des_edge));
                }
                Some(cur_edge) => {
                    for (k, v) in &des_edge.props {
                        if cur_edge.props.get(k) != Some(v) {
                            prop_updates.push((*eid, *k, Some(v.clone())));
                        }
                    }
                    for k in cur_edge.props.keys() {
                        if !des_edge.props.contains_key(k) {
                            prop_updates.push((*eid, *k, None));
                        }
                    }
                }
            }
        }

        for (rel, rel_edges) in adds_by_rel {
            let mut batch = WriteBatch::new(rel);
            for (eid, edge) in rel_edges {
                batch.add_edge_values(
                    eid,
                    edge.src,
                    edge.dst,
                    edge.props.iter().map(|(k, v)| (*k, v.clone())).collect(),
                );
            }
            db.write(cx, batch)
                .await
                .map_err(|e| GraphCatalogError::WriteBatch(Box::new(e)))?;
        }

        if !prop_updates.is_empty() {
            let mut batch = WriteBatch::new(RelationId(1));
            for (eid, key, val) in prop_updates {
                batch.set_edge_property_value(eid, key, val);
            }
            db.write(cx, batch)
                .await
                .map_err(|e| GraphCatalogError::WriteBatch(Box::new(e)))?;
        }

        db.frontier().map_err(GraphCatalogError::Read)
    }

    async fn allocate_stage_storage_rel(
        &self,
        cx: &CommitCx,
        gid: u64,
        bid: u64,
        next_generation: u64,
        stage_counter: u64,
    ) -> Result<(String, PathBuf), GraphCatalogError> {
        ensure_catalog_meta_dir(cx, &self.vfs, &self.root).await?;
        let base =
            format!("{CATALOG_META_DIR}/g_{gid}_b_{bid}_gen_{next_generation}_s_{stage_counter}");
        for attempt in 0u64..10_000 {
            let rel = if attempt == 0 {
                base.clone()
            } else {
                format!("{base}_a_{attempt}")
            };
            let path = self.resolve_storage_path(&rel);
            match cx
                .with_restriction_async(self.vfs.symlink_metadata(&path))
                .await
            {
                Ok(_) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((rel, path)),
                Err(e) => return Err(GraphCatalogError::Io(e)),
            }
        }
        Err(GraphCatalogError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("exhausted fresh staging storage paths for {base}"),
        )))
    }

    async fn publish_slot(
        &mut self,
        cx: &CommitCx,
        next_state: CatalogState,
    ) -> Result<(), GraphCatalogError> {
        ensure_catalog_meta_dir(cx, &self.vfs, &self.root).await?;
        let slot_index = next_state.generation % 2;
        let meta_dir = self.root.join(CATALOG_META_DIR);
        let slot_path = meta_dir.join(format!("slot_{slot_index}.bin"));
        let bytes = encode_slot(&self.keys, &next_state);

        if let Some(CatalogCrashPoint::BeforeSlotWrite) = self.crash_point {
            self.crash_point = None;
            return Err(GraphCatalogError::InjectedCrash(
                CatalogCrashPoint::BeforeSlotWrite,
            ));
        }

        if let Some(CatalogCrashPoint::TornSlotWrite) = self.crash_point {
            self.crash_point = None;
            let partial = &bytes[..bytes.len() / 2];
            let mut file = cx
                .with_restriction_async(self.vfs.open(
                    &slot_path,
                    &OpenOptions::new().write(true).create(true).truncate(true),
                ))
                .await
                .map_err(GraphCatalogError::Io)?;
            cx.with_restriction_async(file.write_all(partial))
                .await
                .map_err(GraphCatalogError::Io)?;
            cx.with_restriction_async(file.flush())
                .await
                .map_err(GraphCatalogError::Io)?;
            return Err(GraphCatalogError::InjectedCrash(
                CatalogCrashPoint::TornSlotWrite,
            ));
        }

        let mut file = cx
            .with_restriction_async(self.vfs.open(
                &slot_path,
                &OpenOptions::new().write(true).create(true).truncate(true),
            ))
            .await
            .map_err(GraphCatalogError::Io)?;
        cx.with_restriction_async(file.write_all(&bytes))
            .await
            .map_err(GraphCatalogError::Io)?;
        cx.with_restriction_async(file.flush())
            .await
            .map_err(GraphCatalogError::Io)?;
        cx.with_restriction_async(file.sync_all())
            .await
            .map_err(GraphCatalogError::Io)?;
        drop(file);
        sync_vfs_directory(cx, &self.vfs, &meta_dir)
            .await
            .map_err(GraphCatalogError::Io)?;
        sync_vfs_directory(cx, &self.vfs, &self.root)
            .await
            .map_err(GraphCatalogError::Io)?;

        self.state = next_state;

        if let Some(CatalogCrashPoint::AfterSlotPublish) = self.crash_point {
            self.crash_point = None;
            return Err(GraphCatalogError::InjectedCrash(
                CatalogCrashPoint::AfterSlotPublish,
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EdgeImage {
    src: VId,
    dst: VId,
    relation: RelationId,
    props: BTreeMap<PropertyKeyId, CanonicalPropertyValue>,
}

#[derive(Clone, Debug)]
struct BranchImage {
    symbols: SymbolCatalog,
    vertices: BTreeMap<
        VId,
        (
            BTreeSet<LabelId>,
            BTreeMap<PropertyKeyId, CanonicalPropertyValue>,
        ),
    >,
    edges: BTreeMap<EId, EdgeImage>,
}

fn three_way_merge(
    base: &BranchImage,
    source: &BranchImage,
    target: &BranchImage,
) -> Result<BranchImage, Vec<CatalogMergeConflictKind>> {
    let mut conflicts = Vec::new();

    // 1. Merge symbol catalogs.
    let mut symbols = target.symbols.clone();
    for (sym, name) in source.symbols.bindings() {
        match target.symbols.resolve(sym.kind(), name) {
            Some(existing) if existing == sym => {}
            Some(_) => conflicts.push(CatalogMergeConflictKind::SymbolBindingConflict {
                name: name.to_owned(),
            }),
            None => {
                if symbols.bind(name, sym).is_err() {
                    conflicts.push(CatalogMergeConflictKind::SymbolBindingConflict {
                        name: name.to_owned(),
                    });
                }
            }
        }
    }

    // 2. Three-way vertex merge.
    let mut all_vids = BTreeSet::new();
    all_vids.extend(base.vertices.keys().copied());
    all_vids.extend(source.vertices.keys().copied());
    all_vids.extend(target.vertices.keys().copied());

    let mut vertices = BTreeMap::new();
    for vid in all_vids {
        let b = base.vertices.get(&vid);
        let s = source.vertices.get(&vid);
        let t = target.vertices.get(&vid);
        if s == b {
            if let Some(tv) = t {
                vertices.insert(vid, tv.clone());
            }
            continue;
        }
        if t == b {
            if let Some(sv) = s {
                vertices.insert(vid, sv.clone());
            }
            continue;
        }
        if s == t {
            if let Some(tv) = t {
                vertices.insert(vid, tv.clone());
            }
            continue;
        }
        match (b, s, t) {
            (Some((bl, bp)), Some((sl, sp)), Some((tl, tp))) => {
                let merged_labels = if sl == bl {
                    tl.clone()
                } else if tl == bl || sl == tl {
                    sl.clone()
                } else {
                    conflicts.push(CatalogMergeConflictKind::VertexUpdatedBothSides { vid });
                    tl.clone()
                };
                let mut merged_props = BTreeMap::new();
                let mut keys = BTreeSet::new();
                keys.extend(bp.keys().copied());
                keys.extend(sp.keys().copied());
                keys.extend(tp.keys().copied());
                for k in keys {
                    let bv = bp.get(&k);
                    let sv = sp.get(&k);
                    let tv = tp.get(&k);
                    let chosen = if sv == bv {
                        tv
                    } else if tv == bv || sv == tv {
                        sv
                    } else {
                        conflicts
                            .push(CatalogMergeConflictKind::VertexPropertyConflict { vid, key: k });
                        tv
                    };
                    if let Some(v) = chosen {
                        merged_props.insert(k, v.clone());
                    }
                }
                vertices.insert(vid, (merged_labels, merged_props));
            }
            (Some(_), None, Some(_)) | (Some(_), Some(_), None) => {
                conflicts.push(CatalogMergeConflictKind::VertexDeletedVsModified { vid });
            }
            (None, Some(_), Some(_)) => {
                conflicts.push(CatalogMergeConflictKind::VertexUpdatedBothSides { vid });
            }
            _ => {}
        }
    }

    // 3. Three-way edge merge.
    let mut all_eids = BTreeSet::new();
    all_eids.extend(base.edges.keys().copied());
    all_eids.extend(source.edges.keys().copied());
    all_eids.extend(target.edges.keys().copied());

    let mut edges = BTreeMap::new();
    for eid in all_eids {
        let b = base.edges.get(&eid);
        let s = source.edges.get(&eid);
        let t = target.edges.get(&eid);
        if s == b {
            if let Some(te) = t {
                edges.insert(eid, te.clone());
            }
            continue;
        }
        if t == b {
            if let Some(se) = s {
                edges.insert(eid, se.clone());
            }
            continue;
        }
        if s == t {
            if let Some(te) = t {
                edges.insert(eid, te.clone());
            }
            continue;
        }
        match (b, s, t) {
            (Some(be), Some(se), Some(te)) => {
                if se.src != te.src || se.dst != te.dst || se.relation != te.relation {
                    conflicts.push(CatalogMergeConflictKind::EdgeUpdatedBothSides { eid });
                    continue;
                }
                let mut merged_props = BTreeMap::new();
                let mut keys = BTreeSet::new();
                keys.extend(be.props.keys().copied());
                keys.extend(se.props.keys().copied());
                keys.extend(te.props.keys().copied());
                for k in keys {
                    let bv = be.props.get(&k);
                    let sv = se.props.get(&k);
                    let tv = te.props.get(&k);
                    let chosen = if sv == bv {
                        tv
                    } else if tv == bv || sv == tv {
                        sv
                    } else {
                        conflicts
                            .push(CatalogMergeConflictKind::EdgePropertyConflict { eid, key: k });
                        tv
                    };
                    if let Some(v) = chosen {
                        merged_props.insert(k, v.clone());
                    }
                }
                edges.insert(
                    eid,
                    EdgeImage {
                        src: te.src,
                        dst: te.dst,
                        relation: te.relation,
                        props: merged_props,
                    },
                );
            }
            (Some(_), None, Some(_)) | (Some(_), Some(_), None) => {
                conflicts.push(CatalogMergeConflictKind::EdgeDeletedVsModified { eid });
            }
            (None, Some(_), Some(_)) => {
                conflicts.push(CatalogMergeConflictKind::EdgeUpdatedBothSides { eid });
            }
            _ => {}
        }
    }

    // 4. Referential integrity: no surviving edge may point at a deleted vertex.
    for (eid, edge) in &edges {
        if !vertices.contains_key(&edge.src) {
            conflicts.push(CatalogMergeConflictKind::DanglingEdgeEndpoint {
                eid: *eid,
                missing_vertex: edge.src,
            });
        }
        if !vertices.contains_key(&edge.dst) {
            conflicts.push(CatalogMergeConflictKind::DanglingEdgeEndpoint {
                eid: *eid,
                missing_vertex: edge.dst,
            });
        }
    }

    if !conflicts.is_empty() {
        return Err(conflicts);
    }

    Ok(BranchImage {
        symbols,
        vertices,
        edges,
    })
}

fn resolve_revision(
    graph: &str,
    branch: &str,
    entry: &BranchEntry,
    requested: GraphRevisionSelector,
    offset: usize,
) -> Result<CommitSeq, GraphCatalogError> {
    let published = CommitSeq(entry.published_seq);
    match requested {
        GraphRevisionSelector::Current => Ok(published),
        GraphRevisionSelector::CommitSeq(seq) => {
            if seq > published.0 {
                return Err(GraphCatalogError::RevisionOutOfRange {
                    graph: graph.to_owned(),
                    branch: branch.to_owned(),
                    requested: CommitSeq(seq),
                    published,
                    offset,
                });
            }
            Ok(CommitSeq(seq))
        }
    }
}

fn verify_catalog_permission(
    authority: &Authority,
    token: &CapabilityToken,
    graph: &str,
    branch: &str,
    write: bool,
    now: u64,
) -> Result<(), GraphCatalogError> {
    let canonical = format!("{graph}@{branch}");
    let (verified, matched_scope) = match authority.verify_at(token, &canonical, now) {
        Ok(v) => (v, canonical),
        Err(AuthError::ScopeDenied) if graph == DEFAULT_GRAPH_NAME => {
            let v = authority
                .verify_at(token, branch, now)
                .map_err(GraphCatalogError::Authorization)?;
            (v, branch.to_owned())
        }
        Err(err) => return Err(GraphCatalogError::Authorization(err)),
    };
    if write {
        let _permit = verified
            .begin_write_at(&matched_scope, now)
            .map_err(GraphCatalogError::Authorization)?;
    } else {
        let _permit = verified
            .begin_read_at(&matched_scope, now)
            .map_err(GraphCatalogError::Authorization)?;
    }
    Ok(())
}

fn strip_consumed_param<'a>(
    params: &'a GqlParameters,
    consumed: Option<&str>,
) -> std::borrow::Cow<'a, GqlParameters> {
    let Some(name) = consumed else {
        return std::borrow::Cow::Borrowed(params);
    };
    let mut filtered = GqlParameters::new();
    for (k, _) in params.parameter_types() {
        if k != name
            && let Some(v) = params.get(k)
        {
            let _ = filtered.insert(k, v.clone());
        }
    }
    if let Some(st) = params.statement_time()
        && let Ok(with_st) = filtered.clone().with_statement_time(st.clone())
    {
        filtered = with_st;
    }
    std::borrow::Cow::Owned(filtered)
}

/// Inspect top-level keywords (skipping comments and quoted literals) to
/// classify whether a data statement mutates graph state.
fn looks_like_write_statement(statement: &str) -> bool {
    let bytes = statement.as_bytes();
    let mut at = 0usize;
    let mut prev_punct: Option<u8> = None;
    let mut depth = 0usize;
    while at < bytes.len() {
        let b = bytes[at];
        if (b == b'/' && matches!(bytes.get(at + 1), Some(b'/' | b'*')))
            || matches!(b, b'\'' | b'"' | b'`')
        {
            if let Some(end) = skip_opaque(statement, at) {
                prev_punct = None;
                at = end;
                continue;
            }
            return false;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = at;
            while bytes
                .get(at)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
            {
                at += 1;
            }
            if depth == 0 && !matches!(prev_punct, Some(b'.' | b':')) {
                let word = &statement[start..at];
                if [
                    "CREATE", "INSERT", "SET", "DELETE", "DETACH", "REMOVE", "MERGE", "FOREACH",
                ]
                .iter()
                .any(|kw| word.eq_ignore_ascii_case(kw))
                {
                    return true;
                }
            }
            prev_punct = None;
            continue;
        }
        let ch = statement[at..].chars().next().expect("UTF-8 boundary");
        at += ch.len_utf8();
        if ch.is_whitespace() {
            continue;
        }
        if matches!(b, b'(' | b'[' | b'{') {
            depth += 1;
            prev_punct = Some(b);
        } else if matches!(b, b')' | b']' | b'}') {
            depth = depth.saturating_sub(1);
            prev_punct = Some(b);
        } else if b.is_ascii() {
            prev_punct = Some(b);
        } else {
            prev_punct = None;
        }
    }
    false
}

fn skip_opaque(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    match bytes.get(start)? {
        b'/' if bytes.get(start + 1) == Some(&b'/') => {
            let mut i = start + 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            Some(i)
        }
        b'/' if bytes.get(start + 1) == Some(&b'*') => {
            let mut i = start + 2;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    return Some(i + 2);
                }
                i += 1;
            }
            None
        }
        q @ (b'\'' | b'"' | b'`') => {
            let mut i = start + 1;
            while i < bytes.len() {
                if *q != b'`' && bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == *q {
                    if bytes.get(i + 1) == Some(q) {
                        i += 2;
                        continue;
                    }
                    return Some(i + 1);
                }
                i += 1;
            }
            None
        }
        _ => None,
    }
}

async fn ensure_catalog_meta_dir<V: Vfs + Clone>(
    cx: &CommitCx,
    vfs: &V,
    root: &Path,
) -> Result<(), GraphCatalogError> {
    let meta = root.join(CATALOG_META_DIR);
    match cx.with_restriction_async(vfs.symlink_metadata(&meta)).await {
        Ok(m) if m.file_type().is_dir() => Ok(()),
        Ok(_) => Err(GraphCatalogError::CorruptCatalog(
            "catalog_meta exists and is not a directory".to_owned(),
        )),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            cx.with_restriction_async(vfs.create_dir(&meta))
                .await
                .map_err(GraphCatalogError::Io)?;
            sync_vfs_directory(cx, vfs, &meta)
                .await
                .map_err(GraphCatalogError::Io)?;
            sync_vfs_directory(cx, vfs, root)
                .await
                .map_err(GraphCatalogError::Io)?;
            Ok(())
        }
        Err(err) => Err(GraphCatalogError::Io(err)),
    }
}

async fn load_latest_slot<V: Vfs + Clone>(
    cx: &CommitCx,
    vfs: &V,
    root: &Path,
    keys: &DatabaseKeys,
) -> Result<Option<CatalogState>, GraphCatalogError> {
    let meta = root.join(CATALOG_META_DIR);
    match cx.with_restriction_async(vfs.symlink_metadata(&meta)).await {
        Ok(m) if m.file_type().is_dir() => {}
        Ok(_) => {
            return Err(GraphCatalogError::CorruptCatalog(
                "catalog_meta is not a directory".to_owned(),
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(GraphCatalogError::Io(err)),
    }

    let mut best: Option<CatalogState> = None;
    let mut present_count = 0usize;
    let mut last_error: Option<String> = None;

    for idx in [0u8, 1u8] {
        let slot_path = meta.join(format!("slot_{idx}.bin"));
        let raw = match cx.with_restriction_async(Vfs::read(vfs, &slot_path)).await {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(GraphCatalogError::Io(err)),
        };
        present_count += 1;
        match decode_slot(keys, &raw) {
            Ok(state) => {
                if best
                    .as_ref()
                    .is_none_or(|cur| state.generation > cur.generation)
                {
                    best = Some(state);
                }
            }
            Err(msg) => {
                last_error = Some(msg);
            }
        }
    }

    if best.is_none() && present_count > 0 {
        return Err(GraphCatalogError::CorruptCatalog(
            last_error.unwrap_or_else(|| "no valid authenticated catalog slot".to_owned()),
        ));
    }
    Ok(best)
}

async fn clone_database_dir_with_vfs<V: Vfs + Clone>(
    cx: &CommitCx,
    vfs: &V,
    src_root: &Path,
    dst_root: &Path,
) -> Result<(), GraphCatalogError> {
    cx.with_restriction_async(vfs.create_dir(dst_root))
        .await
        .map_err(GraphCatalogError::Io)?;

    let mut stack = vec![(src_root.to_path_buf(), dst_root.to_path_buf())];
    let mut dirs_to_sync = vec![dst_root.to_path_buf()];

    while let Some((src_dir, dst_dir)) = stack.pop() {
        let mut entries = cx
            .with_restriction_async(vfs.read_dir(&src_dir))
            .await
            .map_err(GraphCatalogError::Io)?;
        let mut names = Vec::new();
        while let Some(entry) = cx
            .with_restriction_async(entries.next_entry())
            .await
            .map_err(GraphCatalogError::Io)?
        {
            names.push(entry.file_name());
        }
        names.sort();

        for name in names {
            let name_str = name.to_string_lossy();
            if name_str == CATALOG_META_DIR
                || name_str == ".commit-coordinator.lock"
                || name_str == ".block-publication.lock"
                || name_str == ".block-publication.staging"
            {
                continue;
            }
            let src_child = src_dir.join(&name);
            let dst_child = dst_dir.join(&name);
            let meta = cx
                .with_restriction_async(vfs.symlink_metadata(&src_child))
                .await
                .map_err(GraphCatalogError::Io)?;
            if meta.file_type().is_dir() {
                cx.with_restriction_async(vfs.create_dir(&dst_child))
                    .await
                    .map_err(GraphCatalogError::Io)?;
                dirs_to_sync.push(dst_child.clone());
                stack.push((src_child, dst_child));
            } else if meta.file_type().is_file() {
                let bytes = cx
                    .with_restriction_async(Vfs::read(vfs, &src_child))
                    .await
                    .map_err(GraphCatalogError::Io)?;
                let mut out = cx
                    .with_restriction_async(vfs.open(
                        &dst_child,
                        &OpenOptions::new().write(true).create(true).truncate(true),
                    ))
                    .await
                    .map_err(GraphCatalogError::Io)?;
                cx.with_restriction_async(out.write_all(&bytes))
                    .await
                    .map_err(GraphCatalogError::Io)?;
                cx.with_restriction_async(out.flush())
                    .await
                    .map_err(GraphCatalogError::Io)?;
                cx.with_restriction_async(out.sync_all())
                    .await
                    .map_err(GraphCatalogError::Io)?;
            }
        }
    }

    for dir in dirs_to_sync.into_iter().rev() {
        sync_vfs_directory(cx, vfs, &dir)
            .await
            .map_err(GraphCatalogError::Io)?;
    }
    if let Some(parent) = dst_root.parent() {
        sync_vfs_directory(cx, vfs, parent)
            .await
            .map_err(GraphCatalogError::Io)?;
    }
    Ok(())
}

/// Symbol resolver combining a branch's durable [`SymbolCatalog`] with a caller
/// fallback resolver.
struct CatalogSymbolResolver<'a, 'b, R: ?Sized> {
    durable: &'a SymbolCatalog,
    fallback: &'b mut R,
}

impl<'a, 'b, R: ?Sized> CatalogSymbolResolver<'a, 'b, R> {
    fn new(durable: &'a SymbolCatalog, fallback: &'b mut R) -> Self {
        Self { durable, fallback }
    }
}

impl<R: GraphSymbolResolver + ?Sized> GraphSymbolResolver for CatalogSymbolResolver<'_, '_, R> {
    fn resolve_symbol(&mut self, kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        let catalog_kind = match kind {
            GraphSymbolKind::Label => fgdb_delta_types::catalog::CatalogSymbolKind::Label,
            GraphSymbolKind::Relation => fgdb_delta_types::catalog::CatalogSymbolKind::Relation,
            GraphSymbolKind::Property => fgdb_delta_types::catalog::CatalogSymbolKind::Property,
        };
        if let Some(sym) = self.durable.resolve(catalog_kind, name) {
            return Some(match sym {
                CatalogSymbol::Label(id) => GraphSymbol::Label(id),
                CatalogSymbol::Relation(id) => GraphSymbol::Relation(id),
                CatalogSymbol::Property(id) => GraphSymbol::Property(id),
            });
        }
        self.fallback.resolve_symbol(kind, name)
    }

    fn reverse_catalog(&self) -> Option<ReverseSymbolCatalog> {
        let mut rev = self.fallback.reverse_catalog().unwrap_or_default();
        for (sym, name) in self.durable.bindings() {
            match sym {
                CatalogSymbol::Label(id) => {
                    rev.insert_label(id, name.to_owned());
                }
                CatalogSymbol::Relation(id) => {
                    rev.insert_relation(id, name.to_owned());
                }
                CatalogSymbol::Property(id) => {
                    rev.insert_property(id, name.to_owned());
                }
            }
        }
        Some(rev)
    }

    fn time_zones(&self) -> Option<fgdb_gql::GqlTimeZones> {
        self.fallback.time_zones()
    }
}

/// Resolver wrapper used during writes that records any symbol resolved from
/// the caller fallback so it can be persisted into the branch's durable
/// [`SymbolCatalog`].
struct RecordingSymbolResolver<'a, 'b, R: ?Sized> {
    durable: &'a SymbolCatalog,
    fallback: &'b mut R,
    discovered: SymbolCatalog,
}

impl<'a, 'b, R: ?Sized> RecordingSymbolResolver<'a, 'b, R> {
    fn new(durable: &'a SymbolCatalog, fallback: &'b mut R) -> Self {
        Self {
            durable,
            fallback,
            discovered: SymbolCatalog::default(),
        }
    }

    fn into_newly_discovered(self) -> SymbolCatalog {
        self.discovered
    }
}

impl<R: GraphSymbolResolver + ?Sized> GraphSymbolResolver
    for &mut RecordingSymbolResolver<'_, '_, R>
{
    fn resolve_symbol(&mut self, kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        let catalog_kind = match kind {
            GraphSymbolKind::Label => fgdb_delta_types::catalog::CatalogSymbolKind::Label,
            GraphSymbolKind::Relation => fgdb_delta_types::catalog::CatalogSymbolKind::Relation,
            GraphSymbolKind::Property => fgdb_delta_types::catalog::CatalogSymbolKind::Property,
        };
        if let Some(sym) = self.durable.resolve(catalog_kind, name) {
            return Some(match sym {
                CatalogSymbol::Label(id) => GraphSymbol::Label(id),
                CatalogSymbol::Relation(id) => GraphSymbol::Relation(id),
                CatalogSymbol::Property(id) => GraphSymbol::Property(id),
            });
        }
        let resolved = self.fallback.resolve_symbol(kind, name)?;
        let catalog_sym = match resolved {
            GraphSymbol::Label(id) => CatalogSymbol::Label(id),
            GraphSymbol::Relation(id) => CatalogSymbol::Relation(id),
            GraphSymbol::Property(id) => CatalogSymbol::Property(id),
        };
        let _ = self.discovered.bind(name, catalog_sym);
        Some(resolved)
    }

    fn reverse_catalog(&self) -> Option<ReverseSymbolCatalog> {
        let mut rev = self.fallback.reverse_catalog().unwrap_or_default();
        for (sym, name) in self.durable.bindings() {
            match sym {
                CatalogSymbol::Label(id) => {
                    rev.insert_label(id, name.to_owned());
                }
                CatalogSymbol::Relation(id) => {
                    rev.insert_relation(id, name.to_owned());
                }
                CatalogSymbol::Property(id) => {
                    rev.insert_property(id, name.to_owned());
                }
            }
        }
        Some(rev)
    }

    fn time_zones(&self) -> Option<fgdb_gql::GqlTimeZones> {
        self.fallback.time_zones()
    }
}
