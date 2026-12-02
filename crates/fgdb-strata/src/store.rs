//! The block store: where a partition stops needing the whole stream.
//!
//! Until now a Strata partition could only be produced by folding the entire
//! commit history — correct, and not a storage tier. Blocks persisted here are
//! read back by identity, so a partition root can be resolved without replaying
//! anything.
//!
//! **CONTENT-ADDRESSED, SO THE PATH IS NOT THE NAME.** A block's filename is
//! derived from its identity, and a read RE-DERIVES that identity from the bytes
//! it found and refuses a mismatch. The path is therefore a hint about where to
//! look, never evidence about what was found: a store that trusted its own layout
//! would return whatever sat at the expected path, which is exactly the failure a
//! content-addressed store exists to prevent (doctrine 5).
//!
//! **A WRITE IS NOT DONE UNTIL BOTH THE INODE AND ITS NAME ARE DURABLE.** The
//! block file is synced first, then the `strata-blocks` directory; opening the
//! store likewise syncs that directory before its entry in the database
//! directory. Every step runs through `&CommitCx` as doctrine 3 requires, and
//! every durable byte moves through the [`Vfs`] the store was opened with —
//! the SAME trait Chronicle's coordinator uses, so one injected filesystem
//! faults the commit log and the derived objects alike (fgdb-tvg8.1).
//! Production is [`UnixVfs`]; the lab hands in a faulting one and injects
//! fsync lies and torn writes at exactly these boundaries.
//!
//! Two deliberate `std::fs` exceptions remain, for Chronicle's own reason: the
//! publication lock's `flock` is process-liveness authority, not durable state
//! (`Vfs` has no lock surface — a filesystem that could "lie" about lock
//! ownership would model nothing real), and the staging-inode link-count probe
//! reads a field asupersync's `Metadata` does not carry. Both are probes of
//! the live host, never durability I/O, and every lab `Vfs` writes back
//! through the real filesystem, so both stay truthful under fault injection.
//!
//! **ORDINARY PUBLICATION NEVER REWRITES AN EXISTING BLOCK.** Blocks are immutable and
//! content-addressed, so a second write of the same identity is either the same
//! bytes (no content rewrite), damage whose bytes derive a different identity, or
//! a true identity collision (both refusals). Truncating and rewriting would take
//! a durable object that is currently readable and make it briefly absent, to
//! replace it with what it already contained — the hazard
//! `fgdb-capsule-no-overwrite-pysi` names for capsules, avoided here for the same
//! reason.
//!
//! Explicit authoritative recovery can use
//! [`BlockStore::repair_data_publication_batch`] after authenticating the root
//! authority and replaying the complete committed history. That batch restores
//! regenerated data as loose copies; it replaces only physically invalid loose
//! data through a synced, verified staging inode and atomic rename. It preserves
//! packs, metadata, collision evidence and nonregular paths. Ordinary writes
//! retain their refusal behavior, and no repair receipt escapes before the
//! replacement names are durable.
//!
//! **A PARTIAL FILE IS NEVER CANONICAL.** Publication is serialized by a
//! process-death-released filesystem lease represented inside this module by a
//! non-clone permit. The permit owner writes and syncs a staging inode first,
//! then moves that complete inode to the content-addressed path and syncs the
//! directory. An identical loser can therefore observe only absence or the
//! winner's complete bytes — never the winner halfway through `write_all`.
//! A publication batch writes all of a commit's staging inodes before it syncs
//! any, then syncs them together, so the filesystem can retire those syncs in
//! shared journal commits instead of one device flush per object.
//!
//! **READS USE THE SHARED STORAGE AUTHORITY CONTRACT.** Every synchronous read
//! accepts `&impl StorageReadCx` and performs its filesystem work under that
//! role's restriction. The sealed workspace contract admits query, transaction,
//! commit, maintenance, and replication contexts while leaving deterministic
//! merge evaluation unable to express storage I/O (doctrine 3).
//!
//! **WHAT IS DELIBERATELY ABSENT.** Blocks are stored as their canonical bytes,
//! NOT sealed into capsules. `strata_blocks_are_durable_objects.rs` proves a block
//! survives the whole §5.1 pipeline including erasure recovery, so that composition
//! is established; wiring it in here would duplicate Chronicle's capsule store
//! rather than reuse it, and which store owns Strata's objects is a placement
//! question this slice has no business answering. What is here is the smallest
//! honest thing: bytes on disk, addressed by identity, verified on read.

use crate::edge_props::{
    BlockProps, EdgePropertyPatchVersion, read_property_patch_inner,
    validate_block_patch_consistency,
};
use crate::vertex::{VertexPatchRows, VertexPatchVersion, decode_patch_inner, vertex_patch_id};
use crate::{BlockError, DeltaBlockVersion, PartitionRootVersion, block_id, decode_block};
use asupersync::fs::{OpenOptions, UnixVfs, Vfs, VfsFile};
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use fgdb_crypto::zeroize::SharedSecret;
use fgdb_types::context::CommitCx;
use fgdb_types::ids::{DatabaseSecurityNamespaceId, ObjectId};
use fgdb_types::{BranchId, CanonicalScalarResolver, CommitSeq, GraphId, StorageReadCx};
use std::collections::BTreeMap;
use std::fs::File;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;

mod bounded_read;
pub(crate) use bounded_read::ReopenedSealingAdjacency;
use bounded_read::RootReadEvent;
pub use bounded_read::{PostSealBlocks, ReopenedAdjacency, RootReadError, RootReadLimits};
pub mod ecs_extent;
pub use ecs_extent::{
    DecodedExtent, ExtentError, ExtentFrameSize, ExtentObjectKind, KeyEnvelopeError,
    StrataEcsConfig, is_encoded_extent, is_key_envelope_v1, open_key_envelope_v1,
    seal_key_envelope_v1,
};
mod pack;
mod runs;
pub use pack::{PACK_DIR, PACK_MIN_OBJECTS, inspect_host_pack_table, read_host_pack_slice};

/// The fewest new root segments (with index segments) a root publication
/// packs together; fewer stay loose, as a small transaction's objects do.
pub const ROOT_SEGMENT_PACK_MIN: usize = 8;
mod buffered_read;
pub(crate) use buffered_read::{BufferedRelationBlocks, NativeRunRow, NativeRunSuffix};
#[cfg(test)]
mod pack_tests;
pub use buffered_read::{
    BufferedEdge, BufferedHistoryCounts, BufferedPartition, BufferedReadCx, BufferedReadError,
    BufferedReadLimits, BufferedRootSelection, BufferedScanError, BufferedScanEvent, BufferedValue,
    BufferedVertexCandidate, BufferedVertexProperties, BufferedVertexScan, BufferedVertexScanState,
    BufferedVertexTopology,
};

/// Directory holding a database's Strata blocks.
pub const BLOCK_DIR: &str = "strata-blocks";

/// One durable, empty inode whose process-scoped lock mints the non-clone block
/// publication permit. It is not transaction authority: it serializes only the
/// instant at which a complete immutable inode gains its canonical name.
const PUBLICATION_LOCK_FILE: &str = ".block-publication.lock";

/// The noncanonical inode name a single-object publication stages under; a
/// publication batch stages its n-th object under this name suffixed `.n`
/// (n < [`BATCH_SYNCS_IN_FLIGHT`]). Only the permit owner touches them. A crash
/// may leave any of them incomplete; the next permit owner to use a name
/// rewrites it before it can become canonical, and nothing reads a staging
/// name as an object.
const PUBLICATION_STAGING_FILE: &str = ".block-publication.staging";

/// The largest persisted BLOCK, vertex patch, edge-property patch, or
/// manifest this store will materialize.
///
/// A block entry occupies 56 bytes, so 64 bytes per admitted entry leaves
/// room for the block header. The bound follows the format's cardinality
/// ceiling instead of being an unrelated process-local allocation policy.
/// ROOTS are NOT covered by this constant: their own layout declares a much
/// larger lawful maximum (crate::root::MAX_ENCODED_ROOT_BYTES -- up to
/// MAX_ROOT_BLOCKS x MAX_ROOT_PATCHES references), and admitting them here
/// against the block-derived bound fenced every handle whose root reference
/// enumeration outgrew 16 KiB, with rebuild re-offering the same lawful root
/// forever (fgdb-a7sz). Admission is per-family: see
/// put_object_with_steps.
pub(crate) const MAX_STORED_OBJECT_BYTES: u64 = (crate::MAX_BLOCK_ENTRIES as u64) * 64;

/// The largest manifest this store will materialize: header plus the record
/// ceiling, derived beside the format exactly as the root ceiling is.
const MANIFEST_HEADER_AND_RECORDS_CEILING: u64 = crate::manifest::MAX_ENCODED_MANIFEST_BYTES as u64;

/// Creation-only crash instants that distinguish inode durability from
/// namespace durability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockStoreCrashPoint {
    /// The `strata-blocks` directory inode is durable, but the database
    /// directory has not yet made that name durable.
    AfterStoreDirectorySyncBeforeDatabaseDirectorySync,
    /// The block inode is durable, but `strata-blocks` has not yet made the
    /// block's content-addressed name durable.
    AfterBlockFileSyncBeforeStoreDirectorySync,
    /// The staging inode is complete and durable, but it has not yet acquired
    /// the content-addressed canonical name.
    AfterStagingFileSyncBeforePublication,
    /// Every staged batch inode has all offered bytes, before their syncs.
    AfterBatchStagingWrite,
    /// The last batch rename completed, before the shared directory barrier.
    AfterBatchRenames,
    /// Every batch inode was synced and checked, before directory durability.
    AfterBatchFileSyncs,
    /// The shared directory barrier completed, before any receipts escape.
    AfterBatchDirectorySync,
}

/// Make every directory entry currently visible in `directory` durable,
/// through the same [`Vfs`] every other durable operation uses.
async fn sync_directory<V: Vfs>(cx: &CommitCx, vfs: &V, directory: &Path) -> std::io::Result<()> {
    cx.with_restriction_async(async {
        let directory = vfs.open(directory, &OpenOptions::new().read(true)).await?;
        directory.sync_all().await
    })
    .await
}

/// Whether an existing noncanonical staging name is the inode's only link.
/// Rewriting a multiply linked staging inode could silently rewrite a canonical
/// block reached through another name, violating immutability.
///
/// This is the second deliberate `std::fs` probe (module doc): asupersync's
/// `Metadata` carries no link count, and every lab [`Vfs`] writes back through
/// the real filesystem, so the real inode is the truthful witness. Platforms
/// that cannot report the link count — and a probe that cannot reach the
/// inode at all — fail closed instead of guessing.
fn staging_inode_is_exclusive(cx: &CommitCx, staging_path: &Path) -> bool {
    let Ok(metadata) = cx.with_restriction(|| std::fs::symlink_metadata(staging_path)) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        metadata.nlink() == 1
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.number_of_links() == Some(1)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = metadata;
        false
    }
}

/// Run the ordered durability work for a new or previously uncertain file
/// entry. The hook lets crash tests stop between inode and namespace durability
/// without maintaining a second, weaker write path.
async fn sync_file_and_directory<V: Vfs>(
    cx: &CommitCx,
    vfs: &V,
    file: &mut V::File,
    parent_directory: &Path,
    after_file_sync: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<()> {
    // `move` captures the `&mut` itself. A non-move closure would capture
    // `*file` by shared borrow, and `VfsFile` is not `Sync` (fgdb-a5y6m).
    run_ordered_creation_barrier(
        move || cx.with_restriction_async(file.sync_all()),
        after_file_sync,
        || sync_directory(cx, vfs, parent_directory),
    )
    .await
}

async fn run_ordered_creation_barrier<InodeFut, ParentFut>(
    sync_created_inode: impl FnOnce() -> InodeFut,
    after_inode_sync: impl FnOnce() -> std::io::Result<()>,
    sync_parent_directory: impl FnOnce() -> ParentFut,
) -> std::io::Result<()>
where
    InodeFut: Future<Output = std::io::Result<()>>,
    ParentFut: Future<Output = std::io::Result<()>>,
{
    sync_created_inode().await?;
    after_inode_sync()?;
    sync_parent_directory().await
}

/// Exclusive authority to publish one complete staging inode.
///
/// The file descriptor owns a process-death-released whole-inode lock. This
/// type is deliberately neither public nor cloneable, so the code that moves a
/// staging name to a canonical name cannot run without visibly acquiring the
/// publication authority first. Dropping the descriptor releases the lock on
/// every return path, including an injected crash error.
#[derive(Debug)]
struct ObjectPublicationPermit {
    _locked_file: File,
}

/// Selects the authoritative identity transcript for one immutable store object.
///
/// Block and root derivations intentionally produce the same bits today. Keeping
/// the choice explicit on both write and read prevents that present equivalence
/// from becoming a hidden compatibility dependency if either transcript changes.
#[derive(Clone, Copy, Debug)]
pub(crate) enum StoredObjectKind {
    Block,
    AdjRun,
    Root,
    /// A V4 or V5 root's full reference segment (fgdb-d5vo4).
    Segment,
    /// A V5 root's full index segment (fgdb-5gzaa).
    IndexSegment,
    VertexPatch,
    EdgePropertyPatch,
    Manifest,
    SchemaCatalog,
    SchemaTransition,
}

impl StoredObjectKind {
    fn extent_kind(self) -> ExtentObjectKind {
        match self {
            Self::Block => ExtentObjectKind::Block,
            Self::AdjRun => ExtentObjectKind::AdjRun,
            Self::Root => ExtentObjectKind::Root,
            Self::Segment => ExtentObjectKind::Segment,
            Self::IndexSegment => ExtentObjectKind::IndexSegment,
            Self::VertexPatch => ExtentObjectKind::VertexPatch,
            Self::EdgePropertyPatch => ExtentObjectKind::EdgePropertyPatch,
            Self::Manifest => ExtentObjectKind::Manifest,
            Self::SchemaCatalog => ExtentObjectKind::SchemaCatalog,
            Self::SchemaTransition => ExtentObjectKind::SchemaTransition,
        }
    }

    fn identity(
        self,
        k_oid: &[u8; 32],
        namespace: DatabaseSecurityNamespaceId,
        bytes: &[u8],
    ) -> ObjectId {
        match self {
            Self::Block => block_id(k_oid, namespace, bytes),
            Self::AdjRun => crate::tiered::sealed::adj_run_id(k_oid, namespace, bytes),
            Self::Root => crate::root::root_id(k_oid, namespace, bytes),
            Self::Segment => crate::root_segment::segment_id(k_oid, namespace, bytes),
            Self::IndexSegment => crate::root_segment::index_id(k_oid, namespace, bytes),
            Self::VertexPatch => crate::vertex::vertex_patch_id(k_oid, namespace, bytes),
            Self::EdgePropertyPatch => {
                crate::edge_props::property_patch_id(k_oid, namespace, bytes)
            }
            Self::Manifest => crate::manifest::manifest_id(k_oid, namespace, bytes),
            Self::SchemaCatalog => crate::catalog::catalog_id(k_oid, namespace, bytes),
            Self::SchemaTransition => crate::catalog::transition_id(k_oid, namespace, bytes),
        }
    }

    /// The largest object of this family the store will write.
    ///
    /// fgdb-a7sz: each stored family admits against ITS OWN format ceiling.
    /// Roots encode up to MAX_ENCODED_ROOT_BYTES (the layout's declared
    /// MAX_ROOT_BLOCKS/MAX_ROOT_PATCHES x REF_LEN, which reads via get_root
    /// have always admitted) -- admitting them against the block-derived
    /// bound fenced every handle whose root reference enumeration
    /// legitimately outgrew 16 KiB, and rebuild re-offered the same lawful
    /// root forever: the directory admitted no recovery.
    fn stored_limit(self) -> u64 {
        match self {
            Self::AdjRun => crate::tiered::sealed::MAX_ADJ_RUN_BYTES as u64,
            Self::Root => crate::root::MAX_ENCODED_ROOT_BYTES as u64,
            Self::Segment => crate::root_segment::MAX_SEGMENT_BYTES as u64,
            Self::IndexSegment => crate::root_segment::INDEX_BYTES as u64,
            Self::Manifest => crate::manifest::MAX_ENCODED_MANIFEST_BYTES as u64,
            Self::SchemaCatalog => crate::catalog::MAX_CATALOG_BYTES as u64,
            Self::SchemaTransition => crate::catalog::MAX_TRANSITION_BYTES as u64,
            _ => MAX_STORED_OBJECT_BYTES,
        }
    }

    fn is_data(self) -> bool {
        matches!(
            self,
            Self::Block | Self::VertexPatch | Self::EdgePropertyPatch
        )
    }
}

/// Objects a publication batch stages before it flushes them. It bounds the
/// descriptors a batch holds open, and is the most inode syncs one flush has
/// in flight at once. A bulk chunk commit stages hundreds of objects, and
/// every flush round is one more serial journal commit: measured 2026-09-25,
/// fgdb-bench bulk-load median 411 edges/s at 64 vs 656 at 256 (same
/// invocation, interleaved). 256 open staging inodes plus the database's own
/// descriptors stay well under the common 1024 soft limit.
pub const BATCH_SYNCS_IN_FLIGHT: usize = 256;

/// Object reads a full-root walk keeps in flight ahead of admission. Opening a
/// database walks every object its root names, one file each. Measured
/// 2026-10-05 on a bulk-loaded 900k-edge database (376k object files, warm
/// cache): reading them all one at a time took 14.65 s of wall, almost all
/// kernel time, against 2.33 s sixteen at a time.
pub const OPEN_READS_IN_FLIGHT: usize = 32;

/// Object reads with up to a window in flight, consumed strictly in the order
/// they were issued. Only the reads overlap: the caller admits each result in
/// that order, so what is accepted, and the first error reported, are the
/// serial walk's. A read has no effects, so one started early and dropped
/// unconsumed changes nothing. Under the lab runtime each read completes
/// inline on its first poll, in order, as `sync_files_together`'s syncs do.
// The reads already need pinning; erase their concrete future types at this
// owner so callers' Send proofs stop before the recovery pipeline.
struct OrderedReads<'a, T> {
    reads: std::collections::VecDeque<InFlightRead<'a, T>>,
}

/// A read in flight, with its result once it completes.
type InFlightRead<'a, T> = (
    std::pin::Pin<Box<dyn Future<Output = T> + Send + 'a>>,
    Option<T>,
);

/// A root-named block's identity-verified bytes, beside the result of decoding
/// them (entries plus the hosted property-patch reference and locators).
type DecodedBlockRead = (
    Vec<u8>,
    Result<(Vec<crate::AdjacencyEntry>, Option<(ObjectId, Vec<u8>)>), BlockError>,
);

/// A [`DecodedBlockRead`] beside its hosted property patch when the walk read
/// that patch ahead of the block's admission; `None` when it did not (the
/// block hosts no patch, or admission reads it).
type BlockRead = (DecodedBlockRead, Option<PrefetchedPatch>);

/// Keep a patch's I/O outcome separate from its identity/format proof, so
/// physical-copy recovery preserves the root walk's existing error attribution.
type HostedPatchRead = (
    Vec<u8>,
    Result<Vec<crate::edge_props::EdgePropertyRow>, StoreError>,
);

/// A block's hosted property patch, read ahead of the block's admission, with
/// [`prove_block_patch`] already run on its bytes. Admission replays both
/// outcomes in the serial order, so a prefetched patch is accepted or refused,
/// and its first error reported, exactly as one read at admission.
enum PrefetchedPatch {
    /// The read failed; there were no bytes to prove.
    Unread(StoreError),
    /// The bytes, and the proof's outcome on them (their identity included).
    Read(
        Vec<u8>,
        Result<Vec<crate::edge_props::EdgePropertyRow>, StoreError>,
    ),
}

/// Objects at most this many bytes are proven on the calling task. Hashing and
/// decoding a few hundred bytes takes about a microsecond, while a blocking-
/// pool round trip wakes and parks a thread for several times that: on a
/// packed road-ny (about 495k objects of ~450 bytes) the open spent more
/// kernel time handing proofs to the pool than proving them.
const INLINE_PROOF_BYTES: usize = 4096;

/// Run a CPU-only proof over `bytes` bytes on the blocking pool, or inline
/// when it is small enough that the hand-off would cost more than the work.
/// Without a pool (the lab runtime) both complete inline, in order.
async fn prove_off_task<T: Send + 'static>(
    bytes: usize,
    proof: impl FnOnce() -> T + Send + 'static,
) -> T {
    if bytes <= INLINE_PROOF_BYTES {
        proof()
    } else {
        asupersync::runtime::spawn_blocking(proof).await
    }
}

/// Blocks an unmetered root walk reads ahead and proves together. A road
/// graph's blocks are ~450 bytes, far below [`INLINE_PROOF_BYTES`], so every
/// proof of an open ran on the walk's one task: about a quarter of a
/// compacted road-ny CLI open. A window's proofs go to the blocking pool
/// [`PROOF_CHUNK`] objects at a time, one hand-off per chunk.
const PROOF_WINDOW: usize = 4096;

/// Objects one blocking-pool task proves: eight tasks per window. At 32 per
/// task a web-google open (743k blocks) made 23k hand-offs, and the walk's
/// task spent about a sixth of its time contending for the pool's queue.
/// Measured 2026-10-15, CLI point reads interleaved on a loaded host, against
/// 256 / 32: web-google 3.54-3.93 -> 3.20-3.28 s, road-ny 1.11-1.79 ->
/// 0.98-1.29 s; 2048 / 256 and 2048 / 128 fell between.
const PROOF_CHUNK: usize = 512;

/// `proof` applied to every item on the blocking pool, [`PROOF_CHUNK`] items
/// per task with every task in flight at once; the results in item order.
/// Without a pool (the lab runtime) each task completes inline, in order.
async fn prove_chunks<I: Send + 'static, T: Send + 'static>(
    items: Vec<I>,
    proof: impl Fn(I) -> T + Clone + Send + 'static,
) -> Vec<T> {
    let mut tasks = OrderedReads::new();
    let mut items = items.into_iter().peekable();
    while items.peek().is_some() {
        let chunk: Vec<I> = items.by_ref().take(PROOF_CHUNK).collect();
        let proof = proof.clone();
        tasks.push(asupersync::runtime::spawn_blocking(move || {
            chunk.into_iter().map(proof).collect::<Vec<T>>()
        }));
    }
    let mut proven = Vec::new();
    while let Some(chunk) = tasks.next().await {
        proven.extend(chunk);
    }
    proven
}

/// A root walk's next window, polled while the current one is admitted so
/// its reads and pool proofs run meanwhile; its result is kept once ready.
/// Erase the already-boxed read future here so downstream open tasks do not
/// recursively prove its entire I/O and proof pipeline is Send.
enum Ahead<'a, T> {
    Running(std::pin::Pin<Box<dyn Future<Output = T> + Send + 'a>>),
    Done(T),
}

impl<T> Ahead<'_, T> {
    /// Poll once without waiting.
    async fn advance(&mut self) {
        std::future::poll_fn(|task| {
            if let Self::Running(read) = self
                && let std::task::Poll::Ready(output) = read.as_mut().poll(task)
            {
                *self = Self::Done(output);
            }
            std::task::Poll::Ready(())
        })
        .await;
    }

    async fn finish(self) -> T {
        match self {
            Self::Running(read) => read.await,
            Self::Done(output) => output,
        }
    }
}

/// The patch half of a propertied block's admission, once its bytes are in
/// hand: the patch's identity and format, the joint locator bijection, and
/// the joint logical digest (V5) the block's header declares. A propertied
/// block's transcript needs its rows, so this is the seam that owns that law;
/// decode proved the propertyless half already. Pure CPU, so a root walk runs
/// it on the blocking pool.
#[allow(clippy::too_many_arguments)]
fn prove_block_patch(
    k_oid: &[u8; 32],
    namespace: DatabaseSecurityNamespaceId,
    resolver: Option<&dyn CanonicalScalarResolver>,
    patch_id: ObjectId,
    patch_bytes: &[u8],
    locators: &[u8],
    entries: &[crate::AdjacencyEntry],
    declared_digest: [u8; 32],
) -> Result<Vec<crate::edge_props::EdgePropertyRow>, StoreError> {
    let rows = read_property_patch_inner(
        k_oid,
        namespace,
        patch_bytes,
        EdgePropertyPatchVersion(patch_id),
        resolver,
    )
    .map_err(StoreError::MalformedEdgePropertyPatch)?;
    validate_block_patch_consistency(locators, rows.len())
        .map_err(StoreError::MalformedEdgePropertyPatch)?;
    let per_entry = crate::rows_by_entry(locators, &rows);
    let recomputed =
        crate::block_logical_digest(entries, &per_entry).map_err(StoreError::Malformed)?;
    if recomputed != declared_digest {
        return Err(StoreError::Malformed(BlockError::LogicalDigestMismatch {
            declared: declared_digest,
            recomputed,
        }));
    }
    Ok(rows)
}

impl<'a, T> OrderedReads<'a, T> {
    fn new() -> Self {
        Self {
            reads: std::collections::VecDeque::new(),
        }
    }

    fn len(&self) -> usize {
        self.reads.len()
    }

    fn push(&mut self, read: impl Future<Output = T> + Send + 'a) {
        self.reads.push_back((Box::pin(read), None));
    }

    /// The oldest read's result, polling every read still in flight meanwhile;
    /// `None` when nothing was issued.
    async fn next(&mut self) -> Option<T> {
        let reads = &mut self.reads;
        std::future::poll_fn(|task| {
            for (read, outcome) in reads.iter_mut() {
                if outcome.is_none()
                    && let std::task::Poll::Ready(result) = read.as_mut().poll(task)
                {
                    *outcome = Some(result);
                }
            }
            match reads.front() {
                None => std::task::Poll::Ready(None),
                Some((_, Some(_))) => {
                    std::task::Poll::Ready(reads.pop_front().and_then(|(_, outcome)| outcome))
                }
                Some((_, None)) => std::task::Poll::Pending,
            }
        })
        .await
    }
}

/// One batch object whose inode is fully written but not yet synced.
struct StagedObject<F> {
    file: F,
    /// The noncanonical name of a new inode, renamed to `path` once synced;
    /// `None` for a canonical inode that already existed and is re-synced.
    staging: Option<PathBuf>,
    path: PathBuf,
    bytes: Vec<u8>,
    disk_bytes: Vec<u8>,
    disk_limit: u64,
    limit: u64,
    kind: StoredObjectKind,
    id: ObjectId,
}

/// Sync every file with all of the syncs in flight at once. Under a runtime
/// with a blocking pool each sync runs on its own worker, and the filesystem
/// retires concurrent syncs in shared journal commits; without a pool (the
/// lab runtime) each completes inline on its first poll, in order. Every sync
/// runs to completion before the first failure in order is reported, so none
/// is abandoned mid-flight.
///
/// Files are borrowed `&mut`: `VfsFile` is `Send` but not `Sync`, and this
/// future holds its argument, so shared borrows would make every commit future
/// unprovably `Send` for a generic Vfs (fgdb-a5y6m).
async fn sync_files_together<'f, F: VfsFile + 'f>(
    cx: &CommitCx,
    files: impl Iterator<Item = &'f mut F>,
) -> std::io::Result<()> {
    let mut syncs: Vec<_> = files
        .map(|file| (Box::pin(file.sync_all()), None))
        .collect();
    cx.with_restriction_async(std::future::poll_fn(|task| {
        let mut done = true;
        for (sync, outcome) in &mut syncs {
            if outcome.is_none() {
                match sync.as_mut().poll(task) {
                    std::task::Poll::Ready(result) => *outcome = Some(result),
                    std::task::Poll::Pending => done = false,
                }
            }
        }
        if done {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    }))
    .await;
    syncs
        .into_iter()
        .filter_map(|(_, outcome)| outcome)
        .collect()
}

/// Why an immutable Strata object could not be stored or loaded.
#[derive(Debug)]
pub enum StoreError {
    Io(std::io::Error),
    /// An attached registered run failed identity, scope or column admission.
    MalformedAdjRun(Box<crate::tiered::sealed::AdjRunError>),
    /// A persisted object exceeds the finite byte ceiling this store can read.
    ObjectTooLarge {
        limit: u64,
        observed: u64,
    },
    /// A caller's root-reference cap refused metadata before V4 flattening.
    RootReferenceLimit {
        resource: &'static str,
        requested: usize,
        limit: usize,
    },
    /// The bytes at the block's path are not the block that path names.
    ///
    /// Damage, or a store that was written by something that did not derive the
    /// path from the content. Either way the bytes are not what was asked for and
    /// returning them would be worse than failing.
    IdentityMismatch {
        expected: ObjectId,
        actual: ObjectId,
    },
    /// An existing canonical path contains bytes whose own identity names a
    /// different object.
    ///
    /// This is damage or a nonconforming writer, not a hash collision: a true
    /// collision requires two different byte strings that both derive the same
    /// identity. Ordinary publication preserves the existing inode for diagnosis;
    /// only explicit derived-data repair may replace this invalid realization.
    DamagedExisting {
        expected: ObjectId,
        actual: ObjectId,
    },
    /// Two different byte strings derived the same identity.
    ///
    /// Under a keyed 256-bit identity this is not expected to occur. Bytes at the
    /// path that derive a *different* identity are [`StoreError::DamagedExisting`]
    /// instead, so ordinary corruption is never mislabeled as cryptographic
    /// evidence.
    Collision {
        object_id: ObjectId,
    },
    /// The stored bytes are not a lawful block.
    Malformed(BlockError),
    /// The stored bytes are not a lawful partition root, or a block it names
    /// disagreed with what the root claimed about it.
    ///
    /// Separate from `Malformed`: a caller reopening a partition needs to know
    /// whether the ROOT is wrong or one of the BLOCKS is, because those are
    /// different objects to go and look at.
    MalformedRoot(crate::root::RootError),
    /// Loading one of a root's named blocks failed at the storage boundary.
    ///
    /// Kept distinct from `MalformedRoot`: an absent inode, an oversized object,
    /// and a false block identity are storage diagnoses, not evidence that the
    /// authenticated root's own byte layout is malformed.
    RootBlockLoad {
        at: usize,
        error: Box<StoreError>,
    },
    /// The stored bytes are not a lawful vertex patch — the patch counterpart
    /// of [`StoreError::Malformed`] (fgdb-3xoi).
    MalformedPatch(crate::vertex::VertexPatchError),
    /// Loading one of a root's named vertex patches failed at the storage
    /// boundary — the patch counterpart of [`StoreError::RootBlockLoad`].
    RootPatchLoad {
        at: usize,
        error: Box<StoreError>,
    },
    /// The stored bytes are not a lawful partition manifest (fgdb-63w2).
    MalformedManifest(crate::manifest::ManifestError),
    /// A catalog or transition violated its versioned, bounded canonical form.
    MalformedCatalog(crate::catalog::CatalogError),
    /// Loading one of a manifest's named partition roots failed — the missing
    /// identity is IN the error, because a manifest that quietly resolved to
    /// fewer partitions would look exactly like correct operation.
    ManifestRootLoad {
        at: usize,
        root: ObjectId,
        error: Box<StoreError>,
    },
    /// The stored bytes are not a lawful edge property patch, or a block and
    /// its hosted patch violated the locator bijection (fgdb-yqor).
    MalformedEdgePropertyPatch(crate::edge_props::EdgePropertyPatchError),
    /// Loading a block's hosted edge property patch failed at the storage
    /// boundary — the block-hosted counterpart of
    /// [`StoreError::RootBlockLoad`], reached through the block rather than
    /// the root.
    BlockPatchLoad {
        at: usize,
        error: Box<StoreError>,
    },
    /// Authenticated `FGEC` extent coding / decryption / RaptorQ recovery failed.
    Extent(ExtentError),
}

impl core::fmt::Display for StoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "block store io: {error}"),
            Self::MalformedAdjRun(error) => write!(f, "stored adjacency run is malformed: {error}"),
            Self::ObjectTooLarge { limit, observed } => write!(
                f,
                "stored object has at least {observed} bytes, above the {limit}-byte limit"
            ),
            Self::RootReferenceLimit {
                resource,
                requested,
                limit,
            } => write!(
                f,
                "ResourceExhausted: {resource} needs {requested}, limit {limit}"
            ),
            Self::IdentityMismatch { expected, actual } => write!(
                f,
                "the bytes stored for {expected:?} are actually {actual:?}"
            ),
            Self::DamagedExisting { expected, actual } => write!(
                f,
                "the existing path for {expected:?} contains object {actual:?}"
            ),
            Self::Collision { object_id } => {
                write!(f, "{object_id:?} already exists with different bytes")
            }
            Self::Malformed(error) => write!(f, "stored block is malformed: {error}"),
            Self::MalformedRoot(error) => write!(f, "stored root is malformed: {error}"),
            Self::RootBlockLoad { at, error } => {
                write!(f, "loading root block {at}: {error}")
            }
            Self::MalformedPatch(error) => {
                write!(f, "stored vertex patch is malformed: {error}")
            }
            Self::RootPatchLoad { at, error } => {
                write!(f, "loading root vertex patch {at}: {error}")
            }
            Self::MalformedEdgePropertyPatch(error) => {
                write!(f, "stored edge property patch is malformed: {error}")
            }
            Self::BlockPatchLoad { at, error } => {
                write!(f, "loading block {at}'s hosted property patch: {error}")
            }
            Self::MalformedManifest(error) => {
                write!(f, "stored manifest is malformed: {error}")
            }
            Self::MalformedCatalog(error) => {
                write!(f, "stored schema object is malformed: {error}")
            }
            Self::ManifestRootLoad { at, root, error } => {
                write!(f, "loading manifest record {at}'s root {root:?}: {error}")
            }
            Self::Extent(error) => write!(f, "strata extent coding: {error}"),
        }
    }
}

impl core::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Extent(error) => Some(error),
            Self::MalformedAdjRun(error) => Some(error.as_ref()),
            Self::Malformed(error) => Some(error),
            Self::MalformedRoot(error) => Some(error),
            Self::MalformedPatch(error) => Some(error),
            Self::MalformedEdgePropertyPatch(error) => Some(error),
            Self::MalformedManifest(error) => Some(error),
            Self::MalformedCatalog(error) => Some(error),
            Self::RootBlockLoad { error, .. }
            | Self::RootPatchLoad { error, .. }
            | Self::ManifestRootLoad { error, .. }
            | Self::BlockPatchLoad { error, .. } => Some(error.as_ref()),
            Self::ObjectTooLarge { .. }
            | Self::RootReferenceLimit { .. }
            | Self::IdentityMismatch { .. }
            | Self::DamagedExisting { .. }
            | Self::Collision { .. } => None,
        }
    }
}

impl From<std::io::Error> for StoreError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<ExtentError> for StoreError {
    fn from(error: ExtentError) -> Self {
        Self::Extent(error)
    }
}

fn read_interrupted(error: &StoreError) -> bool {
    match error {
        // Admission refusal is terminal too: looking for another physical copy
        // cannot grant the query any additional resident capacity.
        StoreError::Extent(ExtentError::Memory(_)) => true,
        StoreError::Io(error) => error.kind() == std::io::ErrorKind::Interrupted,
        StoreError::MalformedAdjRun(error) => matches!(
            error.as_ref(),
            crate::tiered::sealed::AdjRunError::Sealed(
                crate::tiered::sealed::SealedError::Interrupted(_)
            )
        ),
        StoreError::RootBlockLoad { error, .. }
        | StoreError::RootPatchLoad { error, .. }
        | StoreError::ManifestRootLoad { error, .. }
        | StoreError::BlockPatchLoad { error, .. } => read_interrupted(error),
        _ => false,
    }
}

fn ensure_size_within_limit(observed: u64, limit: u64) -> Result<(), StoreError> {
    if observed > limit {
        return Err(StoreError::ObjectTooLarge { limit, observed });
    }
    Ok(())
}

fn publication_checkpoint(cx: &CommitCx) -> Result<(), StoreError> {
    cx.checkpoint().map_err(|error| {
        StoreError::Io(std::io::Error::new(std::io::ErrorKind::Interrupted, error))
    })
}

/// The most bytes one read asks for: asupersync's file reads cap one blocking
/// op at 128 KiB, so asking for more buys nothing.
const READ_OP_BYTES: usize = 128 * 1024;

async fn read_bounded<F: VfsFile>(
    cx: &impl StorageReadCx,
    file: F,
    limit: u64,
) -> Result<Vec<u8>, StoreError> {
    cx.with_restriction_async(async move {
        let mut file = file;
        // Metadata is only an early refusal, not authority: the inode could grow
        // after it was read. It spares an oversized inode's bytes from being
        // materialized, so it is asked only when the ceiling is larger than one
        // read: below that, the refusal costs the same op it would save.
        if limit >= READ_OP_BYTES as u64 {
            ensure_size_within_limit(file.metadata().await?.len(), limit)?;
        }
        // The read itself is the bound: it never asks past limit + 1 bytes, and
        // the one extra byte distinguishes the exact ceiling from an over-limit
        // stream without ever materializing the unbounded tail. Each read asks
        // for everything still allowed, so an object costs one data op plus
        // the end-of-file op.
        //
        // The read window is zeroed once as it grows, never again per read:
        // the end-of-file probe reuses what the data read left unfilled. The
        // result keeps only the bytes read. An open reads every stored object
        // of a partition and holds them until each is proven; at a 16 KiB
        // ceiling a ceiling-sized buffer per object cost road-ny (about 495k
        // objects of ~450 bytes) ~8 GB of zero-filled, retained capacity
        // (fgdb-2n2a2). The window grows amortized, not exactly: a manifest
        // of tens of MB is read in READ_OP_BYTES ops, and exact growth would
        // copy everything read so far once per op.
        let allowed = usize::try_from(limit.saturating_add(1)).unwrap_or(usize::MAX);
        let mut bytes = Vec::new();
        let mut filled = 0;
        while filled < allowed {
            let ask = (allowed - filled).min(READ_OP_BYTES);
            if bytes.len() < filled + ask {
                bytes.try_reserve(filled + ask - bytes.len()).map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::OutOfMemory,
                        "stored object read allocation failed",
                    )
                })?;
                bytes.resize(filled + ask, 0);
            }
            let read = file.read(&mut bytes[filled..filled + ask]).await?;
            filled += read;
            if read == 0 {
                break;
            }
        }
        bytes.truncate(filled);
        bytes.shrink_to_fit();
        let observed = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        ensure_size_within_limit(observed, limit)?;
        Ok(bytes)
    })
    .await
}

/// A directory of content-addressed Strata blocks.
///
/// The keyed object-identity material is deliberately absent from `Debug`.
/// `BlockStore` is nested inside the embedded database handle, so deriving the
/// formatter here would bypass the redaction on that handle's explicit key
/// holder and disclose `K_oid` through an ordinary diagnostic.
#[derive(Clone)]
pub struct BlockStore<V: Vfs = UnixVfs> {
    vfs: V,
    dir: PathBuf,
    publication_lock_path: PathBuf,
    k_oid: SharedSecret<32>,
    namespace: DatabaseSecurityNamespaceId,
    scalar_resolver: Option<Arc<dyn CanonicalScalarResolver + Send + Sync>>,
    ecs_coding: Option<StrataEcsConfig>,
    /// Where packed objects are, shared by every clone of this store.
    packs: Arc<pack::PackIndex>,
    /// Per-reader policy: bounded source profiles read one packed object,
    /// without loading or borrowing a whole-pack payload cache.
    direct_pack_reads: bool,
    /// Temporary coded-frame and repair allocations belong to this reader's
    /// source pool, independently of the shared pack index and its caches.
    extent_read_pool: Option<crate::tiered::memory::MemoryPool>,
    /// Bounded metadata hint for one authenticated immutable root. It avoids a
    /// second read for legacy opens; actual run selection always reauthenticates.
    root_run_presence: Arc<std::sync::Mutex<Option<(PartitionRootVersion, bool)>>>,
}

impl<V: Vfs> core::fmt::Debug for BlockStore<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("BlockStore([REDACTED])")
    }
}

/// Proof that one authenticated root was checked against every block it names.
///
/// The token borrows the exact store that performed admission. Its fields are
/// private and it is not cloneable, so range-based skipping cannot be requested
/// with a caller-constructed [`crate::root::PartitionRoot`]. A fresh process must
/// pay the full admission read once; later snapshots may act on the proven range
/// summaries without materializing blocks that begin after the snapshot.
#[derive(Debug)]
pub struct AdmittedPartitionRoot<'store, V: Vfs = UnixVfs> {
    store: &'store BlockStore<V>,
    root_id: PartitionRootVersion,
    root: crate::root::PartitionRoot,
}

impl<V: Vfs> AdmittedPartitionRoot<'_, V> {
    /// The content identity of the admitted root.
    pub const fn root_id(&self) -> PartitionRootVersion {
        self.root_id
    }

    /// The authenticated root whose block ranges were admitted.
    pub const fn root(&self) -> &crate::root::PartitionRoot {
        &self.root
    }

    /// Load the blocks that can contribute to `as_of`.
    pub async fn resolve_blocks_at(
        &self,
        cx: &impl StorageReadCx,
        as_of: CommitSeq,
    ) -> Result<Vec<Vec<crate::AdjacencyEntry>>, StoreError> {
        self.store
            .resolve_admitted_root_blocks_at(cx, &self.root, as_of)
            .await
    }

    /// Load the vertex patches that can contribute to `as_of`.
    pub async fn resolve_patches_at(
        &self,
        cx: &impl StorageReadCx,
        as_of: CommitSeq,
    ) -> Result<Vec<VertexPatchRows>, StoreError> {
        self.store
            .resolve_admitted_root_patches_at(cx, &self.root, as_of)
            .await
    }
}

impl BlockStore<UnixVfs> {
    /// Open the block store on the real filesystem — the production shape.
    pub async fn open(
        cx: &CommitCx,
        database_dir: impl AsRef<Path>,
        k_oid: impl Into<SharedSecret<32>>,
        namespace: DatabaseSecurityNamespaceId,
    ) -> Result<Self, StoreError> {
        Self::open_with_vfs(cx, UnixVfs::new(), database_dir, k_oid, namespace).await
    }

    /// [`BlockStore::open`], stopping at the named creation crash instant.
    #[doc(hidden)]
    pub async fn open_with_crash(
        cx: &CommitCx,
        database_dir: impl AsRef<Path>,
        k_oid: impl Into<SharedSecret<32>>,
        namespace: DatabaseSecurityNamespaceId,
        crash_at: Option<BlockStoreCrashPoint>,
    ) -> Result<Self, StoreError> {
        Self::open_with_vfs_at_crash(cx, UnixVfs::new(), database_dir, k_oid, namespace, crash_at)
            .await
    }
}

impl<V: Vfs> BlockStore<V> {
    /// Attach the explicit pinned artifacts used when decoding property scalars.
    /// The store never falls back to the host's locale or timezone database.
    pub fn with_scalar_resolver(
        mut self,
        resolver: Arc<dyn CanonicalScalarResolver + Send + Sync>,
    ) -> Self {
        self.scalar_resolver = Some(resolver);
        self
    }

    /// Enable page-framed AEAD + stripe-RaptorQ (`FGEC`) coding for all durable
    /// Strata objects (`FGSB`, `FGSP`, `FGVP`, `FGRN`, `FGPK`, manifests, roots,
    /// and segments), re-indexing existing packs under the configured DEK and
    /// coordinates.
    pub async fn with_ecs_coding(
        mut self,
        cx: &impl StorageReadCx,
        config: StrataEcsConfig,
    ) -> Result<Self, StoreError> {
        let coding = Some((config.clone(), self.namespace));
        let packs = match &self.extent_read_pool {
            Some(pool) => {
                pack::PackIndex::load_buffered_with_ecs(
                    cx,
                    &self.vfs,
                    self.dir.join(PACK_DIR),
                    coding,
                    pool.clone(),
                )
                .await?
            }
            None => {
                pack::PackIndex::load_with_ecs(cx, &self.vfs, self.dir.join(PACK_DIR), coding)
                    .await?
            }
        };
        self.packs = Arc::new(packs);
        self.ecs_coding = Some(config);
        Ok(self)
    }

    /// Active page-framed AEAD + stripe-RaptorQ configuration, if enabled.
    pub fn ecs_coding(&self) -> Option<&StrataEcsConfig> {
        self.ecs_coding.as_ref()
    }

    fn disk_limit_for(&self, logical_limit: u64) -> u64 {
        match &self.ecs_coding {
            Some(cfg) => ecs_extent::max_encoded_bytes_for_limit(logical_limit, cfg),
            None => logical_limit,
        }
    }

    fn encode_disk_bytes(
        &self,
        cx: &CommitCx,
        kind: ExtentObjectKind,
        id: ObjectId,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, StoreError> {
        match &self.ecs_coding {
            Some(cfg) => ecs_extent::encode_extent_controlled(
                cfg,
                self.namespace,
                kind,
                id,
                plaintext,
                &mut || publication_checkpoint(cx),
            ),
            None => Ok(plaintext.to_vec()),
        }
    }

    /// Borrow the optional artifact capability retained by this store.
    pub fn scalar_resolver(&self) -> Option<&(dyn CanonicalScalarResolver + Send + Sync)> {
        self.scalar_resolver.as_deref()
    }

    fn decode_resolver(&self) -> Option<&dyn CanonicalScalarResolver> {
        self.scalar_resolver()
            .map(|resolver| resolver as &dyn CanonicalScalarResolver)
    }

    /// Borrow the retained identity authority for ownership-law tests.
    ///
    /// This never returns an owned key and is not a general data API.
    #[doc(hidden)]
    pub fn k_oid(&self) -> &[u8; 32] {
        self.k_oid.expose()
    }

    /// Open the block store through an explicit [`Vfs`] — the constructor the
    /// lab uses to interpose a faulting filesystem on Strata's derived
    /// objects, exactly as `CommitCoordinator::open_with_vfs` interposes one
    /// on the commit log (fgdb-tvg8.1).
    pub async fn open_with_vfs(
        cx: &CommitCx,
        vfs: V,
        database_dir: impl AsRef<Path>,
        k_oid: impl Into<SharedSecret<32>>,
        namespace: DatabaseSecurityNamespaceId,
    ) -> Result<Self, StoreError> {
        Self::open_with_vfs_at_crash_and_ecs(cx, vfs, database_dir, k_oid, namespace, None, None)
            .await
    }

    /// Open the block store through an explicit [`Vfs`] with optional `FGEC`
    /// extent coding active during initial pack-index admission.
    pub async fn open_with_vfs_and_ecs(
        cx: &CommitCx,
        vfs: V,
        database_dir: impl AsRef<Path>,
        k_oid: impl Into<SharedSecret<32>>,
        namespace: DatabaseSecurityNamespaceId,
        ecs_coding: Option<StrataEcsConfig>,
    ) -> Result<Self, StoreError> {
        Self::open_with_vfs_at_crash_and_ecs(
            cx,
            vfs,
            database_dir,
            k_oid,
            namespace,
            None,
            ecs_coding,
        )
        .await
    }

    /// Open the block store, optionally stopping between durability of the
    /// store directory and durability of its name in the database directory.
    /// The normal path delegates here so the crash matrix exercises the exact
    /// production ordering.
    #[doc(hidden)]
    pub async fn open_with_vfs_at_crash(
        cx: &CommitCx,
        vfs: V,
        database_dir: impl AsRef<Path>,
        k_oid: impl Into<SharedSecret<32>>,
        namespace: DatabaseSecurityNamespaceId,
        crash_at: Option<BlockStoreCrashPoint>,
    ) -> Result<Self, StoreError> {
        Self::open_with_vfs_at_crash_and_ecs(
            cx,
            vfs,
            database_dir,
            k_oid,
            namespace,
            crash_at,
            None,
        )
        .await
    }

    async fn open_with_vfs_at_crash_and_ecs(
        cx: &CommitCx,
        vfs: V,
        database_dir: impl AsRef<Path>,
        k_oid: impl Into<SharedSecret<32>>,
        namespace: DatabaseSecurityNamespaceId,
        crash_at: Option<BlockStoreCrashPoint>,
        ecs_coding: Option<StrataEcsConfig>,
    ) -> Result<Self, StoreError> {
        let k_oid = k_oid.into();
        let database_dir = database_dir.as_ref().to_path_buf();
        let dir = database_dir.join(BLOCK_DIR);
        match cx.with_restriction_async(vfs.create_dir(&dir)).await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                if !cx
                    .with_restriction_async(vfs.symlink_metadata(&dir))
                    .await?
                    .file_type()
                    .is_dir()
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "strata block path exists but is not a directory",
                    )
                    .into());
                }
            }
            Err(error) => return Err(error.into()),
        }

        let publication_lock_path = dir.join(PUBLICATION_LOCK_FILE);
        let create_lock = OpenOptions::new().read(true).write(true).create_new(true);
        let publication_lock = match cx
            .with_restriction_async(vfs.open(&publication_lock_path, &create_lock))
            .await
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                if !cx
                    .with_restriction_async(vfs.symlink_metadata(&publication_lock_path))
                    .await?
                    .file_type()
                    .is_file()
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "object publication lock path exists but is not a regular file",
                    )
                    .into());
                }
                let reopen_lock = OpenOptions::new().read(true).write(true);
                cx.with_restriction_async(vfs.open(&publication_lock_path, &reopen_lock))
                    .await?
            }
            Err(error) => return Err(error.into()),
        };

        // The lock inode belongs to the store-directory creation closure. Sync
        // it before the child directory, then the child before its name in the
        // database parent. A successful open therefore never relies on a
        // volatile lock-file dirent for writer exclusion after restart.
        cx.with_restriction_async(publication_lock.sync_all())
            .await?;

        // Re-sync on every open. Besides closing a newly created directory,
        // this repairs the uncertainty left by an earlier process that failed
        // between the child-directory and database-directory barriers.
        run_ordered_creation_barrier(
            || sync_directory(cx, &vfs, &dir),
            || {
                if crash_at
                    == Some(
                        BlockStoreCrashPoint::AfterStoreDirectorySyncBeforeDatabaseDirectorySync,
                    )
                {
                    return Err(std::io::Error::other(
                        "crash: strata-blocks durable before database directory entry",
                    ));
                }
                Ok(())
            },
            || sync_directory(cx, &vfs, &database_dir),
        )
        .await?;

        let packs = Arc::new(
            pack::PackIndex::load_with_ecs(
                cx,
                &vfs,
                dir.join(PACK_DIR),
                ecs_coding.as_ref().map(|cfg| (cfg.clone(), namespace)),
            )
            .await?,
        );
        Ok(Self {
            vfs,
            dir,
            publication_lock_path,
            k_oid,
            namespace,
            scalar_resolver: None,
            ecs_coding,
            packs,
            direct_pack_reads: false,
            extent_read_pool: None,
            root_run_presence: Arc::default(),
        })
    }

    /// Open an EXISTING block store to read already-published objects. Unlike
    /// [`Self::open_with_vfs`], it creates no directory or publication-lock
    /// file and issues no sync: a read-only view costs no durability barrier
    /// (on Apple platforms each one is an `F_FULLFSYNC`) and leaves the
    /// database directory untouched. Only the database's own read paths
    /// construct it, and they never publish through it.
    pub async fn open_existing_for_read_with_vfs(
        cx: &CommitCx,
        vfs: V,
        database_dir: impl AsRef<Path>,
        k_oid: impl Into<SharedSecret<32>>,
        namespace: DatabaseSecurityNamespaceId,
    ) -> Result<Self, StoreError> {
        Self::open_existing_for_read_with_vfs_and_ecs(cx, vfs, database_dir, k_oid, namespace, None)
            .await
    }

    /// Read-only store open with optional `FGEC` extent coding active during
    /// initial pack-index admission.
    pub async fn open_existing_for_read_with_vfs_and_ecs(
        cx: &CommitCx,
        vfs: V,
        database_dir: impl AsRef<Path>,
        k_oid: impl Into<SharedSecret<32>>,
        namespace: DatabaseSecurityNamespaceId,
        ecs_coding: Option<StrataEcsConfig>,
    ) -> Result<Self, StoreError> {
        Self::open_existing_read(cx, vfs, database_dir, k_oid, namespace, ecs_coding, None).await
    }

    /// Open an existing read-only store with pack discovery and subsequent
    /// object reads admitted by the same pool. Location metadata retains its
    /// reservation across store clones; failed or cancelled discovery refunds
    /// its partial state. This creates no directories or durability barriers.
    pub async fn open_existing_for_buffered_read_with_vfs_and_ecs(
        cx: &CommitCx,
        vfs: V,
        database_dir: impl AsRef<Path>,
        k_oid: impl Into<SharedSecret<32>>,
        namespace: DatabaseSecurityNamespaceId,
        ecs_coding: Option<StrataEcsConfig>,
        pool: crate::tiered::memory::MemoryPool,
    ) -> Result<Self, StoreError> {
        Self::open_existing_read(
            cx,
            vfs,
            database_dir,
            k_oid,
            namespace,
            ecs_coding,
            Some(pool),
        )
        .await
    }

    async fn open_existing_read(
        cx: &CommitCx,
        vfs: V,
        database_dir: impl AsRef<Path>,
        k_oid: impl Into<SharedSecret<32>>,
        namespace: DatabaseSecurityNamespaceId,
        ecs_coding: Option<StrataEcsConfig>,
        pool: Option<crate::tiered::memory::MemoryPool>,
    ) -> Result<Self, StoreError> {
        let dir = database_dir.as_ref().join(BLOCK_DIR);
        if !cx
            .with_restriction_async(vfs.symlink_metadata(&dir))
            .await?
            .file_type()
            .is_dir()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "strata block path exists but is not a directory",
            )
            .into());
        }
        let coding = ecs_coding.as_ref().map(|cfg| (cfg.clone(), namespace));
        let packs = Arc::new(match &pool {
            Some(pool) => {
                pack::PackIndex::load_buffered_with_ecs(
                    cx,
                    &vfs,
                    dir.join(PACK_DIR),
                    coding,
                    pool.clone(),
                )
                .await?
            }
            None => pack::PackIndex::load_with_ecs(cx, &vfs, dir.join(PACK_DIR), coding).await?,
        });
        Ok(Self {
            vfs,
            publication_lock_path: dir.join(PUBLICATION_LOCK_FILE),
            dir,
            k_oid: k_oid.into(),
            namespace,
            scalar_resolver: None,
            ecs_coding,
            packs,
            direct_pack_reads: pool.is_some(),
            extent_read_pool: pool,
            root_run_presence: Arc::default(),
        })
    }

    /// Use direct member reads and charge coded frame and repair scratch to
    /// this reader. Other handles can still use their ordinary pack cache.
    /// Existing location metadata remains owned by the source store. Standalone
    /// readers must use `open_existing_for_buffered_read_with_vfs_and_ecs` to
    /// admit discovery itself before any table or repair scratch is allocated.
    #[must_use]
    pub fn with_buffered_reads(mut self, pool: crate::tiered::memory::MemoryPool) -> Self {
        self.direct_pack_reads = true;
        self.extent_read_pool = Some(pool);
        self
    }

    /// Acquire independent physical reads for one integrity sweep.
    ///
    /// Pack tables are re-admitted from the filesystem, and every packed
    /// object read bypasses payload caches. A previous successful open or
    /// sweep therefore cannot conceal later table damage, missing files or
    /// payload corruption. Family-specific getters still verify the exact
    /// keyed identity and enforce their ordinary allocation ceilings.
    ///
    /// This creates no directories, writes no bytes and changes no ordinary
    /// reader's cache. The caller must create a new reader for each sweep;
    /// location metadata is fixed at admission, not an atomic filesystem
    /// snapshot or a substitute for the caller's retained object inventory.
    pub async fn verification_reader(&self, cx: &impl StorageReadCx) -> Result<Self, StoreError>
    where
        V: Clone,
    {
        let coding = self
            .ecs_coding
            .as_ref()
            .map(|cfg| (cfg.clone(), self.namespace));
        let packs = match &self.extent_read_pool {
            Some(pool) => {
                pack::PackIndex::load_buffered_with_ecs(
                    cx,
                    &self.vfs,
                    self.dir.join(PACK_DIR),
                    coding,
                    pool.clone(),
                )
                .await?
            }
            None => {
                pack::PackIndex::load_for_verification_with_ecs(
                    cx,
                    &self.vfs,
                    self.dir.join(PACK_DIR),
                    coding,
                )
                .await?
            }
        };
        Ok(Self {
            vfs: self.vfs.clone(),
            dir: self.dir.clone(),
            publication_lock_path: self.publication_lock_path.clone(),
            k_oid: self.k_oid.clone(),
            namespace: self.namespace,
            scalar_resolver: self.scalar_resolver.clone(),
            ecs_coding: self.ecs_coding.clone(),
            packs: Arc::new(packs),
            direct_pack_reads: true,
            extent_read_pool: self.extent_read_pool.clone(),
            root_run_presence: Arc::default(),
        })
    }

    /// Where a block of this identity lives.
    ///
    /// Hex rather than any shorter encoding, because a filename is read by humans
    /// during recovery and a base-N alphabet that varies by platform or locale is
    /// a bad thing to have in a durable layout.
    pub fn path(&self, block_id: ObjectId) -> PathBuf {
        let mut name = String::with_capacity(64);
        for byte in block_id.0 {
            name.push(char::from_digit(u32::from(byte >> 4), 16).expect("nibble"));
            name.push(char::from_digit(u32::from(byte & 0xf), 16).expect("nibble"));
        }
        self.dir.join(format!("{name}.block"))
    }

    /// Store `bytes`, returning the identity they were stored under.
    ///
    /// The identity is DERIVED from the bytes, never accepted, so a caller cannot
    /// name one block and store another. An existing file holding the same bytes
    /// is not rewritten, but its durability is re-established before success;
    /// one holding different bytes is a refusal.
    pub async fn put(&self, cx: &CommitCx, bytes: &[u8]) -> Result<DeltaBlockVersion, StoreError> {
        self.put_with_crash(cx, bytes, None).await
    }

    /// Acquire the sole block-publication authority through the capability
    /// context. Opening a fresh descriptor per acquisition matters: whole-file
    /// locks on duplicated descriptors may be re-entrant within one process,
    /// whereas two independent opens contend just like two processes do.
    ///
    /// This is the one deliberate `std::fs` exception on the write path
    /// (module doc): the whole-file lock is process-liveness authority, not
    /// durable state — it is released by process death and never read back,
    /// and [`Vfs`] has no lock surface. The lock inode's own durability was
    /// established through the [`Vfs`] at open time; only the `flock` lives
    /// on `std::fs`, exactly as Chronicle's writer lease does.
    fn acquire_publication_permit(
        &self,
        cx: &CommitCx,
    ) -> Result<ObjectPublicationPermit, StoreError> {
        let locked_file = cx.with_restriction(|| {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&self.publication_lock_path)
        })?;
        cx.with_restriction(|| File::lock(&locked_file))?;
        Ok(ObjectPublicationPermit {
            _locked_file: locked_file,
        })
    }

    /// Store bytes while optionally stopping between block-inode and block-name
    /// durability. The normal path delegates here so crash tests cannot drift
    /// from production ordering.
    #[doc(hidden)]
    pub async fn put_with_crash(
        &self,
        cx: &CommitCx,
        bytes: &[u8],
        crash_at: Option<BlockStoreCrashPoint>,
    ) -> Result<DeltaBlockVersion, StoreError> {
        self.put_with_steps(cx, bytes, crash_at, || {}, || {}).await
    }

    /// The exact production path with two deterministic observation points.
    /// Unit tests use them to order a loser before the winner publishes without
    /// sleeps; ordinary and crash-test callers both supply no-op hooks.
    async fn put_with_steps(
        &self,
        cx: &CommitCx,
        bytes: &[u8],
        crash_at: Option<BlockStoreCrashPoint>,
        before_lock: impl FnOnce(),
        after_staging_sync: impl FnOnce(),
    ) -> Result<DeltaBlockVersion, StoreError> {
        self.put_object_with_steps(
            StoredObjectKind::Block,
            cx,
            bytes,
            crash_at,
            before_lock,
            after_staging_sync,
        )
        .await
        .map(DeltaBlockVersion)
    }

    async fn put_object_with_steps(
        &self,
        kind: StoredObjectKind,
        cx: &CommitCx,
        bytes: &[u8],
        crash_at: Option<BlockStoreCrashPoint>,
        before_lock: impl FnOnce(),
        after_staging_sync: impl FnOnce(),
    ) -> Result<ObjectId, StoreError> {
        before_lock();
        let permit = self.acquire_publication_permit(cx)?;
        self.put_object_under_permit(kind, cx, bytes, crash_at, after_staging_sync, &permit)
            .await
    }

    async fn put_object_under_permit(
        &self,
        kind: StoredObjectKind,
        cx: &CommitCx,
        bytes: &[u8],
        crash_at: Option<BlockStoreCrashPoint>,
        after_staging_sync: impl FnOnce(),
        _permit: &ObjectPublicationPermit,
    ) -> Result<ObjectId, StoreError> {
        let limit = kind.stored_limit();
        ensure_size_within_limit(u64::try_from(bytes.len()).unwrap_or(u64::MAX), limit)?;
        let id = kind.identity(self.k_oid.expose(), self.namespace, bytes);
        let path = self.path(id);
        let disk_bytes = self.encode_disk_bytes(cx, kind.extent_kind(), id, bytes)?;
        let disk_limit = self.disk_limit_for(limit);

        if let Some(mut file) = self
            .existing_canonical(kind, cx, id, &path, bytes, limit, &disk_bytes, disk_limit)
            .await?
        {
            sync_file_and_directory(cx, &self.vfs, &mut file, &self.dir, || {
                if crash_at
                    == Some(BlockStoreCrashPoint::AfterBlockFileSyncBeforeStoreDirectorySync)
                {
                    return Err(std::io::Error::other(
                        "crash: strata block inode durable before directory entry",
                    ));
                }
                Ok(())
            })
            .await?;
            return Ok(id);
        }

        let staging_path = self.dir.join(PUBLICATION_STAGING_FILE);
        let mut staging = self.open_staging_inode(cx, &staging_path).await?;
        staging.write_all(&disk_bytes).await?;
        cx.with_restriction_async(staging.sync_all()).await?;
        after_staging_sync();
        if crash_at == Some(BlockStoreCrashPoint::AfterStagingFileSyncBeforePublication) {
            return Err(StoreError::Io(std::io::Error::other(
                "crash: complete staging inode before canonical publication",
            )));
        }

        // Close before rename for platforms that refuse to move an open file.
        // Publication is atomic for conforming writers because the non-clone
        // permit spans the absence check, staging write, and move.
        drop(staging);
        self.vfs.rename(&staging_path, &path).await?;

        let published_opts = OpenOptions::new().read(true).write(true);
        let mut published = cx
            .with_restriction_async(self.vfs.open(&path, &published_opts))
            .await?;
        sync_file_and_directory(cx, &self.vfs, &mut published, &self.dir, || {
            if crash_at == Some(BlockStoreCrashPoint::AfterBlockFileSyncBeforeStoreDirectorySync) {
                return Err(std::io::Error::other(
                    "crash: strata block inode durable before directory entry",
                ));
            }
            Ok(())
        })
        .await?;
        Ok(id)
    }

    /// Write one batch object's inode without syncing it. The batch syncs
    /// everything it staged together at its next flush, and only then gives a
    /// new inode its canonical name. `slot` picks this object's noncanonical
    /// staging name.
    /// `id` is `bytes`' identity under `kind`, which the batch already derived.
    #[allow(clippy::too_many_arguments)]
    async fn stage_object_under_permit(
        &self,
        kind: StoredObjectKind,
        cx: &CommitCx,
        id: ObjectId,
        bytes: &[u8],
        slot: usize,
        repair_data: bool,
        _permit: &ObjectPublicationPermit,
    ) -> Result<StagedObject<V::File>, StoreError> {
        let limit = kind.stored_limit();
        ensure_size_within_limit(u64::try_from(bytes.len()).unwrap_or(u64::MAX), limit)?;
        debug_assert_eq!(
            id,
            kind.identity(self.k_oid.expose(), self.namespace, bytes)
        );
        let path = self.path(id);
        let disk_bytes = self.encode_disk_bytes(cx, kind.extent_kind(), id, bytes)?;
        let disk_limit = self.disk_limit_for(limit);

        if let Some(file) = self
            .existing_batch_object_disk(
                kind,
                cx,
                id,
                &path,
                bytes,
                limit,
                &disk_bytes,
                disk_limit,
                repair_data,
            )
            .await?
        {
            return Ok(StagedObject {
                file,
                staging: None,
                path,
                bytes: bytes.to_vec(),
                disk_bytes,
                disk_limit,
                limit,
                kind,
                id,
            });
        }

        let staging_path = self.dir.join(format!("{PUBLICATION_STAGING_FILE}.{slot}"));
        let mut staging = self.open_staging_inode(cx, &staging_path).await?;
        staging.write_all(&disk_bytes).await?;
        Ok(StagedObject {
            file: staging,
            staging: Some(staging_path),
            path,
            bytes: bytes.to_vec(),
            disk_bytes,
            disk_limit,
            limit,
            kind,
            id,
        })
    }

    /// Recovery may replace only an unusable data realization. The offered
    /// bytes have already passed the batch's ordinary identity and payload
    /// admission. Equal-identity unequal bytes remain collision evidence;
    /// filesystem errors and nonregular paths never become repair permission.
    #[allow(clippy::too_many_arguments, dead_code)]
    async fn existing_batch_object(
        &self,
        kind: StoredObjectKind,
        cx: &CommitCx,
        id: ObjectId,
        path: &Path,
        bytes: &[u8],
        limit: u64,
        repair_data: bool,
    ) -> Result<Option<V::File>, StoreError> {
        let disk_bytes = self.encode_disk_bytes(cx, kind.extent_kind(), id, bytes)?;
        let disk_limit = self.disk_limit_for(limit);
        self.existing_batch_object_disk(
            kind,
            cx,
            id,
            path,
            bytes,
            limit,
            &disk_bytes,
            disk_limit,
            repair_data,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn existing_batch_object_disk(
        &self,
        kind: StoredObjectKind,
        cx: &CommitCx,
        id: ObjectId,
        path: &Path,
        bytes: &[u8],
        limit: u64,
        disk_bytes: &[u8],
        disk_limit: u64,
        repair_data: bool,
    ) -> Result<Option<V::File>, StoreError> {
        let existing = self
            .existing_canonical(kind, cx, id, path, bytes, limit, disk_bytes, disk_limit)
            .await;
        match existing {
            Err(StoreError::DamagedExisting { .. } | StoreError::ObjectTooLarge { .. })
                if repair_data && kind.is_data() =>
            {
                Ok(None)
            }
            result => result,
        }
    }

    /// The canonical inode already holding exactly `bytes`, opened on a handle
    /// whose cursor never moved; `None` when the canonical name is absent.
    ///
    /// The canonical path is inspected only while publication authority is
    /// held, so a conforming writer can see either no winner or one complete
    /// winner. Equal bytes are never rewritten, but the caller re-syncs them
    /// because visibility alone is not a durability receipt.
    #[allow(clippy::too_many_arguments)]
    async fn existing_canonical(
        &self,
        kind: StoredObjectKind,
        cx: &CommitCx,
        id: ObjectId,
        path: &Path,
        bytes: &[u8],
        limit: u64,
        disk_bytes: &[u8],
        disk_limit: u64,
    ) -> Result<Option<V::File>, StoreError> {
        match cx
            .with_restriction_async(self.vfs.symlink_metadata(path))
            .await
        {
            Ok(metadata) => {
                if !metadata.file_type().is_file() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "canonical object path exists but is not a regular file",
                    )
                    .into());
                }
                let existing_opts = OpenOptions::new().read(true).write(true);
                let file = cx
                    .with_restriction_async(self.vfs.open(path, &existing_opts))
                    .await?;
                // Re-read through a second descriptor: `read_bounded` consumes
                // the handle it reads, while durability re-establishment needs
                // one whose cursor never moved.
                let reread = cx
                    .with_restriction_async(self.vfs.open(path, &existing_opts))
                    .await?;
                let raw = read_bounded(cx, reread, disk_limit).await?;
                if let Some(cfg) = &self.ecs_coding {
                    if raw == disk_bytes {
                        return Ok(Some(file));
                    }
                    let Ok(decoded) = ecs_extent::decode_extent(
                        cfg,
                        self.namespace,
                        kind.extent_kind(),
                        id,
                        limit,
                        &raw,
                        true,
                    ) else {
                        return Err(StoreError::DamagedExisting {
                            expected: id,
                            actual: ObjectId([0u8; 32]),
                        });
                    };
                    let actual =
                        kind.identity(self.k_oid.expose(), self.namespace, &decoded.plaintext);
                    if actual != id {
                        return Err(StoreError::DamagedExisting {
                            expected: id,
                            actual,
                        });
                    }
                    if decoded.plaintext != bytes {
                        return Err(StoreError::Collision { object_id: id });
                    }
                    // Plaintext matched via RaptorQ recovery (`needs_rewrite`), so
                    // the physical disk realization is degraded rather than equal.
                    return Err(StoreError::DamagedExisting {
                        expected: id,
                        actual: ObjectId([0u8; 32]),
                    });
                }
                let existing = raw;
                let actual = kind.identity(self.k_oid.expose(), self.namespace, &existing);
                if actual != id {
                    return Err(StoreError::DamagedExisting {
                        expected: id,
                        actual,
                    });
                }
                if existing != bytes {
                    return Err(StoreError::Collision { object_id: id });
                }
                Ok(Some(file))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Open a noncanonical staging name for a complete write. Only a permit
    /// owner touches staging names, and an interrupted prior owner may have
    /// left partial bytes, so an existing name is rewritten — but only while
    /// it is a regular file and its inode's only link. The canonical name
    /// stays absent until this inode is complete and synced.
    async fn open_staging_inode(
        &self,
        cx: &CommitCx,
        staging_path: &Path,
    ) -> Result<V::File, StoreError> {
        let create_staging = OpenOptions::new().read(true).write(true).create_new(true);
        match cx
            .with_restriction_async(self.vfs.open(staging_path, &create_staging))
            .await
        {
            Ok(file) => Ok(file),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let metadata = cx
                    .with_restriction_async(self.vfs.symlink_metadata(staging_path))
                    .await?;
                if !metadata.file_type().is_file() || !staging_inode_is_exclusive(cx, staging_path)
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "object staging path is not an exclusive regular-file inode",
                    )
                    .into());
                }
                let rewrite_staging = OpenOptions::new().read(true).write(true).truncate(true);
                Ok(cx
                    .with_restriction_async(self.vfs.open(staging_path, &rewrite_staging))
                    .await?)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Like Chronicle's root evidence reread, sample the VFS durable backing,
    /// not another handle into the same volatile inode cache. UnixVfs still
    /// relies on the filesystem profile's truthful-flush assumption.
    async fn verify_durable_bytes(
        &self,
        cx: &CommitCx,
        path: &Path,
        expected: &[u8],
        limit: u64,
    ) -> Result<(), StoreError> {
        cx.with_restriction_async(async {
            ensure_size_within_limit(self.vfs.metadata(path).await?.len(), limit)?;
            let durable = Vfs::read(&self.vfs, path).await?;
            ensure_size_within_limit(u64::try_from(durable.len()).unwrap_or(u64::MAX), limit)?;
            if durable != expected {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Strata inode sync did not make the offered bytes durable",
                )
                .into());
            }
            Ok(())
        })
        .await
    }

    /// Hold publication authority across one commit's data objects. A batch
    /// syncs each unreceipted inode once — staged inodes together, at each
    /// flush — and the directory once; roots and manifests must be published
    /// only after `finish` succeeds.
    pub fn publication_batch<'a>(
        &'a self,
        cx: &CommitCx,
        receipts: &'a mut PublishReceipts,
        crash_at: Option<BlockStoreCrashPoint>,
    ) -> Result<BlockPublicationBatch<'a, V>, StoreError> {
        Ok(BlockPublicationBatch {
            store: self,
            receipts,
            permit: self.acquire_publication_permit(cx)?,
            objects: std::collections::BTreeSet::new(),
            unflushed: Vec::new(),
            unflushed_bytes: 0,
            packed: false,
            pending: Vec::new(),
            crash_at,
            failed: false,
            repair_data: false,
        })
    }

    /// Restore derived data regenerated by a complete authenticated replay.
    ///
    /// The caller must hold the database writer lease, authenticate its
    /// selected manifest/root against the committed chain, and authenticate
    /// and fold every retained source capsule before offering any bytes. This
    /// constructor supplies physical publication authority, not that recovery
    /// proof. It refuses nonempty receipts so a proof from before corruption
    /// cannot skip a repair or its durability checks.
    ///
    /// Only blocks and their hosted edge-property patches, and vertex patches,
    /// are repairable. Root and manifest publication remain ordinary writes.
    /// Data is published as loose copies: a damaged pack and its other members
    /// are never rewritten, and verified reads can use the replacement copy.
    /// A damaged loose data file is replaced atomically only after the offered
    /// bytes are synced and durably reread; healthy equal bytes are re-synced.
    /// Collisions, nonregular paths and I/O failures still refuse. All receipts
    /// remain pending until the directory durability barrier succeeds.
    ///
    /// Failure or cancellation may leave a verified subset restored. The
    /// caller must return no serving handle until full recovery and normal
    /// root publication succeed. Retrying with fresh receipts is safe.
    pub fn repair_data_publication_batch<'a>(
        &'a self,
        cx: &CommitCx,
        receipts: &'a mut PublishReceipts,
        crash_at: Option<BlockStoreCrashPoint>,
    ) -> Result<BlockPublicationBatch<'a, V>, StoreError> {
        publication_checkpoint(cx)?;
        if !receipts.spans.is_empty()
            || !receipts.chains.is_empty()
            || !receipts.patch_spans.is_empty()
            || !receipts.block_descriptors.is_empty()
            || !receipts.patch_descriptors.is_empty()
            || !receipts.property_patches.is_empty()
            || receipts.root_memo.is_some()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "derived-data repair requires fresh publication receipts",
            )
            .into());
        }
        // Even an empty history admission must not carry validator state
        // from an earlier publication into authoritative replay.
        *receipts = PublishReceipts::new();
        let mut batch = self.publication_batch(cx, receipts, crash_at)?;
        batch.repair_data = true;
        Ok(batch)
    }

    /// Load and decode the block named by `id`.
    ///
    /// **THE IDENTITY IS RE-DERIVED FROM THE BYTES**, not assumed from the path. A
    /// store that trusted its own layout would return whatever happened to sit at
    /// the expected path — the exact failure content-addressing exists to prevent,
    /// and the one that is silent.
    pub async fn get(
        &self,
        cx: &impl StorageReadCx,
        id: DeltaBlockVersion,
    ) -> Result<Vec<crate::AdjacencyEntry>, StoreError> {
        let bytes = self.get_bytes(cx, id).await?;
        decode_block(&bytes).map_err(StoreError::Malformed)
    }

    /// The first candidate bytes of `id`: a known pack or a loose file.
    /// The location never proves identity. Ordinary
    /// readers use `read_object_proven`; batched root proofs use this seam
    /// directly and retry failed proofs through that same verified reader.
    async fn read_object_bytes(
        &self,
        cx: &impl StorageReadCx,
        kind: StoredObjectKind,
        id: ObjectId,
        limit: u64,
    ) -> Result<Vec<u8>, StoreError> {
        if let Some(bytes) = self.read_packed(cx, id, limit).await? {
            return Ok(bytes);
        }
        self.read_loose(cx, kind, id, limit).await
    }

    async fn read_loose(
        &self,
        cx: &impl StorageReadCx,
        kind: StoredObjectKind,
        id: ObjectId,
        limit: u64,
    ) -> Result<Vec<u8>, StoreError> {
        let file = cx
            .with_restriction_async(self.vfs.open_read(&self.path(id)))
            .await?;
        self.decode_loose_file(cx, file, kind, id, limit).await
    }

    async fn decode_loose_file(
        &self,
        cx: &impl StorageReadCx,
        file: V::File,
        kind: StoredObjectKind,
        id: ObjectId,
        limit: u64,
    ) -> Result<Vec<u8>, StoreError> {
        if let (Some(cfg), Some(pool)) = (&self.ecs_coding, &self.extent_read_pool) {
            return ecs_extent::read_admitted_object(
                cx,
                file,
                cfg,
                self.namespace,
                kind.extent_kind(),
                id,
                limit,
                pool,
            )
            .await
            .map_err(|error| match error {
                Ok(ExtentError::PlaintextTooLarge { limit, observed }) => {
                    StoreError::ObjectTooLarge { limit, observed }
                }
                Ok(error) => StoreError::Extent(error),
                Err(error) => StoreError::Io(error),
            });
        }
        let raw = read_bounded(cx, file, self.disk_limit_for(limit)).await?;
        if let Some(cfg) = &self.ecs_coding {
            return ecs_extent::decode_extent(
                cfg,
                self.namespace,
                kind.extent_kind(),
                id,
                limit,
                &raw,
                false,
            )
            .map(|decoded| decoded.plaintext)
            .map_err(|err| match err {
                ExtentError::PlaintextTooLarge { limit, observed } => {
                    StoreError::ObjectTooLarge { limit, observed }
                }
                other => StoreError::Extent(other),
            });
        }
        if ecs_extent::is_encoded_extent(&raw) {
            return Err(StoreError::Extent(ExtentError::AuthenticationFailed));
        }
        Ok(raw)
    }

    /// Prove a candidate using the caller's exact family/decoder, then try
    /// other locations only if that candidate fails. A repair can be loose,
    /// in an older pack, or in a pack published since this handle opened;
    /// none depends on an unrelated cache miss to become readable (fgdb-0qjmf).
    ///
    /// The healthy path performs the original proof exactly once. Failed
    /// candidates keep the original error when no sound copy exists. Every
    /// retry retains the caller's byte ceiling. Cancellation and extent memory
    /// admission failures are terminal across every physical copy.
    async fn read_object_proven<T, Proof, Proven>(
        &self,
        cx: &impl StorageReadCx,
        kind: StoredObjectKind,
        id: ObjectId,
        limit: u64,
        proof: Proof,
    ) -> Result<T, StoreError>
    where
        T: Send,
        Proof: FnMut(Vec<u8>) -> Proven + Send,
        Proven: Future<Output = Result<T, StoreError>> + Send,
    {
        self.read_object_selected(cx, kind, id, limit, proof, |_| true)
            .await
    }

    /// The same authenticated-copy selection with actual encoded-output
    /// capacity retained until the decoder consumes it. Intended for decoders
    /// whose own image allowance can only be known after frame authentication.
    #[allow(clippy::too_many_arguments)]
    async fn read_object_proven_owned<T, Proof, Proven>(
        &self,
        cx: &impl StorageReadCx,
        kind: StoredObjectKind,
        id: ObjectId,
        limit: u64,
        pool: &crate::tiered::memory::MemoryPool,
        proof: Proof,
    ) -> Result<T, StoreError>
    where
        Proof: FnMut(Vec<u8>) -> Proven,
        Proven: Future<Output = Result<T, StoreError>>,
    {
        self.read_object_selected_owned(cx, kind, id, limit, proof, |_| true, Some(pool))
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn prove_object_candidate<T, Proof, Proven>(
        &self,
        cx: &impl StorageReadCx,
        kind: StoredObjectKind,
        id: ObjectId,
        limit: u64,
        location: Option<pack::Location>,
        pool: Option<&crate::tiered::memory::MemoryPool>,
        proof: &mut Proof,
    ) -> Result<T, StoreError>
    where
        Proof: FnMut(Vec<u8>) -> Proven,
        Proven: Future<Output = Result<T, StoreError>>,
    {
        let Some(pool) = pool else {
            let bytes = match location {
                Some(location) => self.read_pack_location(cx, location, limit).await?,
                None => self.read_loose(cx, kind, id, limit).await?,
            };
            return proof(bytes).await;
        };
        let memory_error = |error| StoreError::Extent(ExtentError::Memory(error));
        // Declare the owner before the bytes: proof's future consumes and
        // destroys its encoded input before this reservation is refunded.
        let mut charge;
        let bytes = if let Some(location) = location {
            ensure_size_within_limit(location.len(), limit)?;
            let length = usize::try_from(location.len())
                .map_err(|_| memory_error(crate::tiered::memory::MemoryError::SizeOverflow))?;
            charge = pool.reserve(cx, length).map_err(memory_error)?;
            self.packs
                .read_uncached(cx, &self.vfs, location, limit, Some(pool))
                .await?
        } else {
            let file = cx
                .with_restriction_async(self.vfs.open_read(&self.path(id)))
                .await?;
            if let Some(config) = &self.ecs_coding {
                let owned = ecs_extent::read_admitted_object_owned(
                    cx,
                    file,
                    config,
                    self.namespace,
                    kind.extent_kind(),
                    id,
                    limit,
                    pool,
                )
                .await
                .map_err(|error| match error {
                    Ok(ExtentError::PlaintextTooLarge { limit, observed }) => {
                        StoreError::ObjectTooLarge { limit, observed }
                    }
                    Ok(error) => StoreError::Extent(error),
                    Err(error) => StoreError::Io(error),
                })?;
                charge = owned.1;
                owned.0
            } else {
                let mut file = file;
                let observed = cx.with_restriction_async(file.metadata()).await?.len();
                ensure_size_within_limit(observed, limit)?;
                let length = usize::try_from(observed)
                    .map_err(|_| memory_error(crate::tiered::memory::MemoryError::SizeOverflow))?;
                let mut owner = pool.reserve(cx, length).map_err(memory_error)?;
                let mut bytes = Vec::new();
                bytes.try_reserve_exact(length).map_err(|_| {
                    memory_error(crate::tiered::memory::MemoryError::AllocationFailed {
                        requested: length,
                    })
                })?;
                if bytes.capacity() > length {
                    owner
                        .grow(cx, bytes.capacity() - length)
                        .map_err(memory_error)?;
                }
                bytes.resize(length, 0);
                cx.with_restriction_async(async {
                    file.read_exact(&mut bytes).await?;
                    // Metadata controls capacity, never content authority. A
                    // growing inode cannot escape the admitted length, and an
                    // early EOF refuses through read_exact above.
                    let mut extra = [0_u8; 1];
                    if file.read(&mut extra).await? != 0 {
                        return Err(StoreError::ObjectTooLarge {
                            limit: observed,
                            observed: observed.saturating_add(1),
                        });
                    }
                    Ok(())
                })
                .await?;
                if ecs_extent::is_encoded_extent(&bytes) {
                    return Err(StoreError::Extent(ExtentError::AuthenticationFailed));
                }
                charge = owner;
                bytes
            }
        };
        if bytes.capacity() > charge.bytes() {
            charge
                .grow(cx, bytes.capacity() - charge.bytes())
                .map_err(memory_error)?;
        }
        let result = proof(bytes).await;
        drop(charge);
        result
    }

    // Buffered extents use the already-admitted checksum as their selector.
    // If every candidate fails that check, return the original bytes so the
    // buffer's own completion reports its existing ChecksumMismatch class.
    fn read_object_selected<'a, T, Proof, Proven>(
        &'a self,
        cx: &'a impl StorageReadCx,
        kind: StoredObjectKind,
        id: ObjectId,
        limit: u64,
        proof: Proof,
        accepts: impl Fn(&T) -> bool + Send + 'a,
    ) -> impl Future<Output = Result<T, StoreError>> + Send + 'a
    where
        T: Send + 'a,
        Proof: FnMut(Vec<u8>) -> Proven + Send + 'a,
        Proven: Future<Output = Result<T, StoreError>> + Send + 'a,
    {
        // Bound the Send proof for callers before it reaches physical-copy
        // retries, extent admission and their underlying VFS reads.
        self.read_object_selected_owned(cx, kind, id, limit, proof, accepts, None)
    }

    #[allow(clippy::too_many_arguments)]
    async fn read_object_selected_owned<T, Proof, Proven>(
        &self,
        cx: &impl StorageReadCx,
        kind: StoredObjectKind,
        id: ObjectId,
        limit: u64,
        mut proof: Proof,
        accepts: impl Fn(&T) -> bool,
        pool: Option<&crate::tiered::memory::MemoryPool>,
    ) -> Result<T, StoreError>
    where
        Proof: FnMut(Vec<u8>) -> Proven,
        Proven: Future<Output = Result<T, StoreError>>,
    {
        let location = self.packs.locate(id).iter().next();
        let first = self
            .prove_object_candidate(cx, kind, id, limit, location, pool, &mut proof)
            .await;
        let original = match first {
            Ok(value) if accepts(&value) => return Ok(value),
            Err(error) if read_interrupted(&error) => return Err(error),
            original => original,
        };
        for refreshed in [false, true] {
            if refreshed {
                // A bounded source owns frame/decoder scratch, not newly
                // discovered pack tables retained by the shared index. Keep
                // its original refusal after trying indexed and loose copies;
                // reopening performs discovery through owner admission.
                if self.extent_read_pool.is_some() {
                    break;
                }
                match self.packs.refresh(cx, &self.vfs).await {
                    Ok(true) => {}
                    Err(error) if read_interrupted(&error) => return Err(error),
                    Ok(false) => break,
                    // Refresh can admit the repair before encountering an
                    // unrelated damaged/unreadable pack. Recheck the index
                    // it did extend, while retaining the original refusal if
                    // that partial discovery supplied no sound copy.
                    Err(_) => {}
                }
            }
            let copies = self.packs.locate(id);
            for location in copies.iter() {
                let candidate = self
                    .prove_object_candidate(cx, kind, id, limit, Some(location), pool, &mut proof)
                    .await;
                match candidate {
                    Ok(value) if accepts(&value) => return Ok(value),
                    Err(error) if read_interrupted(&error) => return Err(error),
                    _ => {}
                }
            }
            if !refreshed {
                let loose = self
                    .prove_object_candidate(cx, kind, id, limit, None, pool, &mut proof)
                    .await;
                match loose {
                    Ok(value) if accepts(&value) => return Ok(value),
                    Err(error) if read_interrupted(&error) => return Err(error),
                    _ => {}
                }
            }
        }
        original
    }

    /// One location candidate, without guessing which family its bytes could
    /// belong to. Verification and copy fallback are owned by the caller's
    /// actual transcript in `read_object_proven`.
    async fn read_packed(
        &self,
        cx: &impl StorageReadCx,
        id: ObjectId,
        limit: u64,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let Some(location) = self.packs.locate(id).iter().next() else {
            return Ok(None);
        };
        self.read_pack_location(cx, location, limit).await.map(Some)
    }

    async fn read_pack_location(
        &self,
        cx: &impl StorageReadCx,
        location: pack::Location,
        limit: u64,
    ) -> Result<Vec<u8>, StoreError> {
        if self.direct_pack_reads {
            self.packs
                .read_uncached(
                    cx,
                    &self.vfs,
                    location,
                    limit,
                    self.extent_read_pool.as_ref(),
                )
                .await
        } else {
            self.packs.read(cx, &self.vfs, location, limit).await
        }
    }

    /// Fill `out` with the block object `id`, whose admitted length is `out.len()`.
    #[allow(dead_code)]
    pub(crate) async fn read_object_exact(
        &self,
        cx: &impl StorageReadCx,
        id: ObjectId,
        checksum: [u8; 32],
        out: &mut [u8],
    ) -> Result<(), StoreError> {
        self.read_object_exact_kind(cx, StoredObjectKind::Block, id, checksum, out)
            .await
    }

    /// Fill `out` with the object `id` of family `kind`, whose admitted length is
    /// `out.len()`. A stored object of any other length is refused.
    pub(crate) async fn read_object_exact_kind(
        &self,
        cx: &impl StorageReadCx,
        kind: StoredObjectKind,
        id: ObjectId,
        checksum: [u8; 32],
        out: &mut [u8],
    ) -> Result<(), StoreError> {
        let changed = || {
            StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "admitted object length changed",
            ))
        };
        let bytes = self
            .read_object_selected(
                cx,
                kind,
                id,
                out.len() as u64,
                |bytes| async { Ok(bytes) },
                |bytes| {
                    bytes.len() == out.len()
                        && crate::tiered::buffer::extent_checksum(bytes) == checksum
                },
            )
            .await
            .map_err(|error| match error {
                StoreError::ObjectTooLarge { .. } => changed(),
                error => error,
            })?;
        if bytes.len() != out.len() {
            return Err(changed());
        }
        out.copy_from_slice(&bytes);
        Ok(())
    }

    /// `O(1)` page-framed random read on an `FGEC`-coded sealed `AdjRun` (`FGRN`):
    /// seeks directly to `frame_ordinal` and authenticates/decrypts only that
    /// single `16 KiB` or `64 KiB` page (recovering via that stripe's RaptorQ
    /// repair symbols if damaged). Returns `(plaintext_frame, healed_from_stripe)`.
    pub async fn read_adj_run_frame(
        &self,
        cx: &impl StorageReadCx,
        run: crate::tiered::sealed::AdjRunSegmentVersion,
        frame_ordinal: u32,
    ) -> Result<(Vec<u8>, bool), StoreError> {
        if let Some(cfg) = &self.ecs_coding {
            let path = self.path(run.0);
            match cx.with_restriction_async(self.vfs.open_read(&path)).await {
                Ok(file) => {
                    return ecs_extent::read_extent_frame_from_file(
                        cx,
                        file,
                        cfg,
                        self.namespace,
                        ExtentObjectKind::AdjRun,
                        run.0,
                        frame_ordinal,
                    )
                    .await
                    .map_err(|err| match err {
                        Ok(ext_err) => StoreError::Extent(ext_err),
                        Err(io_err) => StoreError::Io(io_err),
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(StoreError::Io(error)),
            }
        }
        let frame_bytes = self
            .ecs_coding
            .as_ref()
            .map_or(ExtentFrameSize::KiB16.bytes(), |cfg| cfg.frame_size.bytes());
        let all = self.get_adj_run_bytes(cx, run).await?;
        let total_frames = if all.is_empty() {
            1u32
        } else {
            u32::try_from(all.len().div_ceil(frame_bytes)).unwrap_or(u32::MAX)
        };
        if frame_ordinal >= total_frames {
            return Err(StoreError::Extent(ExtentError::FrameOutOfBounds {
                requested: frame_ordinal,
                frame_count: total_frames,
            }));
        }
        let start = (frame_ordinal as usize) * frame_bytes;
        let end = (start + frame_bytes).min(all.len());
        Ok((
            if all.is_empty() {
                Vec::new()
            } else {
                all[start..end].to_vec()
            },
            false,
        ))
    }

    /// Sweep every `FGEC`-coded pack in `strata-blocks/packs/`, verifying full
    /// header + stripe RaptorQ redundancy and atomically rewriting any pack that
    /// healed bit-rot or tail truncation (`<= R` symbols per stripe). Returns the
    /// set of member `ObjectId`s contained in packs repaired during this sweep.
    pub async fn scrub_packs(
        &self,
        cx: &CommitCx,
    ) -> Result<std::collections::BTreeSet<ObjectId>, StoreError> {
        let mut repaired_members = std::collections::BTreeSet::new();
        let Some(cfg) = &self.ecs_coding else {
            return Ok(repaired_members);
        };
        let pack_dir = self.dir.join(PACK_DIR);
        let mut entries = match cx
            .with_restriction_async(self.vfs.read_dir(&pack_dir))
            .await
        {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(repaired_members);
            }
            Err(error) => return Err(error.into()),
        };
        let mut candidates = Vec::new();
        while let Some(entry) = cx.with_restriction_async(entries.next_entry()).await? {
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "pack")
                && let Some(pack_id) = pack::pack_id_from_path(&path)
            {
                candidates.push((path, pack_id));
            }
        }
        candidates.sort_by_key(|a| a.1);
        let disk_limit = self.disk_limit_for(pack::MAX_PACK_BYTES);
        for (pack_path, pack_id) in candidates {
            publication_checkpoint(cx)?;
            let file = match cx
                .with_restriction_async(self.vfs.open_read(&pack_path))
                .await
            {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            let Ok(raw) = read_bounded(cx, file, disk_limit).await else {
                continue;
            };
            let Ok(decoded) = ecs_extent::decode_extent(
                cfg,
                self.namespace,
                ExtentObjectKind::Pack,
                pack_id,
                pack::MAX_PACK_BYTES,
                &raw,
                true,
            ) else {
                continue;
            };
            if !decoded.needs_rewrite {
                continue;
            }
            if fgdb_crypto::blake3::hash(&decoded.plaintext).0 != pack_id.0 {
                continue;
            }
            let Some(members) = pack::member_ids(&decoded.plaintext) else {
                continue;
            };
            let _permit = self.acquire_publication_permit(cx)?;
            let clean_disk =
                self.encode_disk_bytes(cx, ExtentObjectKind::Pack, pack_id, &decoded.plaintext)?;
            let staging_path = pack_dir.join(pack::PACK_STAGING_FILE);
            let mut staging = self.open_staging_inode(cx, &staging_path).await?;
            staging.write_all(&clean_disk).await?;
            cx.with_restriction_async(staging.sync_all()).await?;
            self.verify_durable_bytes(cx, &staging_path, &clean_disk, disk_limit)
                .await?;
            drop(staging);
            self.vfs.rename(&staging_path, &pack_path).await?;
            sync_directory(cx, &self.vfs, &pack_dir).await?;
            repaired_members.extend(members);
        }
        Ok(repaired_members)
    }

    async fn scrub_object_bytes_inner(
        &self,
        cx: &CommitCx,
        id: ObjectId,
        kind: StoredObjectKind,
        limit: u64,
        repaired_pack_members: &std::collections::BTreeSet<ObjectId>,
    ) -> Result<(Vec<u8>, bool), StoreError> {
        if let Some(cfg) = &self.ecs_coding {
            let path = self.path(id);
            match cx
                .with_restriction_async(self.vfs.symlink_metadata(&path))
                .await
            {
                Ok(meta) if meta.file_type().is_file() => {
                    let disk_limit = self.disk_limit_for(limit);
                    if let Ok(file) = cx.with_restriction_async(self.vfs.open_read(&path)).await
                        && let Ok(raw) = read_bounded(cx, file, disk_limit).await
                        && let Ok(decoded) = ecs_extent::decode_extent(
                            cfg,
                            self.namespace,
                            kind.extent_kind(),
                            id,
                            limit,
                            &raw,
                            true,
                        )
                    {
                        let actual =
                            kind.identity(self.k_oid.expose(), self.namespace, &decoded.plaintext);
                        if actual == id {
                            if decoded.needs_rewrite {
                                let _permit = self.acquire_publication_permit(cx)?;
                                let clean_disk = self.encode_disk_bytes(
                                    cx,
                                    kind.extent_kind(),
                                    id,
                                    &decoded.plaintext,
                                )?;
                                let staging_path = self.dir.join(PUBLICATION_STAGING_FILE);
                                let mut staging =
                                    self.open_staging_inode(cx, &staging_path).await?;
                                staging.write_all(&clean_disk).await?;
                                cx.with_restriction_async(staging.sync_all()).await?;
                                self.verify_durable_bytes(
                                    cx,
                                    &staging_path,
                                    &clean_disk,
                                    disk_limit,
                                )
                                .await?;
                                drop(staging);
                                self.vfs.rename(&staging_path, &path).await?;
                                sync_directory(cx, &self.vfs, &self.dir).await?;
                                return Ok((decoded.plaintext, true));
                            }
                            return Ok((decoded.plaintext, false));
                        }
                    }
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        let bytes = self.read_metadata_bytes(cx, id, kind, limit).await?;
        Ok((bytes, repaired_pack_members.contains(&id)))
    }

    pub async fn scrub_block_bytes(
        &self,
        cx: &CommitCx,
        id: DeltaBlockVersion,
        repaired_pack_members: &std::collections::BTreeSet<ObjectId>,
    ) -> Result<(Vec<u8>, bool), StoreError> {
        self.scrub_object_bytes_inner(
            cx,
            id.0,
            StoredObjectKind::Block,
            MAX_STORED_OBJECT_BYTES,
            repaired_pack_members,
        )
        .await
    }

    pub async fn scrub_adj_run_bytes(
        &self,
        cx: &CommitCx,
        id: crate::tiered::sealed::AdjRunSegmentVersion,
        repaired_pack_members: &std::collections::BTreeSet<ObjectId>,
    ) -> Result<(Vec<u8>, bool), StoreError> {
        self.scrub_object_bytes_inner(
            cx,
            id.0,
            StoredObjectKind::AdjRun,
            crate::tiered::sealed::MAX_ADJ_RUN_BYTES as u64,
            repaired_pack_members,
        )
        .await
    }

    pub async fn scrub_edge_property_patch_bytes(
        &self,
        cx: &CommitCx,
        id: ObjectId,
        repaired_pack_members: &std::collections::BTreeSet<ObjectId>,
    ) -> Result<(Vec<u8>, bool), StoreError> {
        self.scrub_object_bytes_inner(
            cx,
            id,
            StoredObjectKind::EdgePropertyPatch,
            MAX_STORED_OBJECT_BYTES,
            repaired_pack_members,
        )
        .await
    }

    pub async fn scrub_patch_bytes(
        &self,
        cx: &CommitCx,
        id: VertexPatchVersion,
        repaired_pack_members: &std::collections::BTreeSet<ObjectId>,
    ) -> Result<(Vec<u8>, bool), StoreError> {
        self.scrub_object_bytes_inner(
            cx,
            id.0,
            StoredObjectKind::VertexPatch,
            MAX_STORED_OBJECT_BYTES,
            repaired_pack_members,
        )
        .await
    }

    /// Verify and, when possible, repair every authenticated physical extent
    /// used for an admitted catalog without following any other metadata.
    pub async fn scrub_catalog_bytes(
        &self,
        cx: &CommitCx,
        id: crate::catalog::CatalogVersion,
        repaired_pack_members: &std::collections::BTreeSet<ObjectId>,
    ) -> Result<(Vec<u8>, bool), StoreError> {
        self.scrub_object_bytes_inner(
            cx,
            id.0,
            StoredObjectKind::SchemaCatalog,
            crate::catalog::MAX_CATALOG_BYTES as u64,
            repaired_pack_members,
        )
        .await
    }

    /// Re-verify the sequence-neutral transition retained by a schema effect.
    pub async fn scrub_schema_transition_bytes(
        &self,
        cx: &CommitCx,
        id: crate::catalog::SchemaTransitionVersion,
        repaired_pack_members: &std::collections::BTreeSet<ObjectId>,
    ) -> Result<(Vec<u8>, bool), StoreError> {
        self.scrub_object_bytes_inner(
            cx,
            id.0,
            StoredObjectKind::SchemaTransition,
            crate::catalog::MAX_TRANSITION_BYTES as u64,
            repaired_pack_members,
        )
        .await
    }

    pub async fn scrub_manifest_bytes(
        &self,
        cx: &CommitCx,
        id: crate::manifest::ManifestVersion,
        repaired_pack_members: &std::collections::BTreeSet<ObjectId>,
    ) -> Result<(Vec<u8>, bool), StoreError> {
        self.scrub_object_bytes_inner(
            cx,
            id.0,
            StoredObjectKind::Manifest,
            MANIFEST_HEADER_AND_RECORDS_CEILING,
            repaired_pack_members,
        )
        .await
    }

    pub async fn scrub_root_bytes(
        &self,
        cx: &CommitCx,
        id: PartitionRootVersion,
        repaired_pack_members: &std::collections::BTreeSet<ObjectId>,
    ) -> Result<(Vec<u8>, bool), StoreError> {
        self.scrub_object_bytes_inner(
            cx,
            id.0,
            StoredObjectKind::Root,
            crate::root::MAX_ENCODED_ROOT_BYTES as u64,
            repaired_pack_members,
        )
        .await
    }

    pub async fn scrub_root_segment_bytes(
        &self,
        cx: &CommitCx,
        id: ObjectId,
        repaired_pack_members: &std::collections::BTreeSet<ObjectId>,
    ) -> Result<(Vec<u8>, bool), StoreError> {
        self.scrub_object_bytes_inner(
            cx,
            id,
            StoredObjectKind::Segment,
            crate::root_segment::MAX_SEGMENT_BYTES as u64,
            repaired_pack_members,
        )
        .await
    }

    pub async fn scrub_root_index_segment_bytes(
        &self,
        cx: &CommitCx,
        id: ObjectId,
        repaired_pack_members: &std::collections::BTreeSet<ObjectId>,
    ) -> Result<(Vec<u8>, bool), StoreError> {
        self.scrub_object_bytes_inner(
            cx,
            id,
            StoredObjectKind::IndexSegment,
            crate::root_segment::INDEX_BYTES as u64,
            repaired_pack_members,
        )
        .await
    }

    /// Load the raw bytes of a block, verifying identity but not decoding.
    ///
    /// For a caller that needs the bytes themselves — sealing into a capsule,
    /// copying to a replica — and must not pay to decode them.
    pub async fn get_bytes(
        &self,
        cx: &impl StorageReadCx,
        id: DeltaBlockVersion,
    ) -> Result<Vec<u8>, StoreError> {
        self.read_metadata_bytes(cx, id.0, StoredObjectKind::Block, MAX_STORED_OBJECT_BYTES)
            .await
    }

    /// Read one immutable publication-metadata object independently of its
    /// children. The family supplies both the allocation ceiling and the
    /// identity transcript; no filename or decoded child can choose either.
    async fn read_metadata_bytes(
        &self,
        cx: &impl StorageReadCx,
        id: ObjectId,
        kind: StoredObjectKind,
        limit: u64,
    ) -> Result<Vec<u8>, StoreError> {
        self.read_object_proven(cx, kind, id, limit, |bytes| async move {
            let actual = kind.identity(self.k_oid.expose(), self.namespace, &bytes);
            if actual != id {
                return Err(StoreError::IdentityMismatch {
                    expected: id,
                    actual,
                });
            }
            Ok(bytes)
        })
        .await
    }

    /// Re-read an admitted manifest without following its root references.
    /// This is an identity check, not a new root admission. Scrub uses its
    /// retained inventory so a damaged parent cannot conceal damaged children.
    pub async fn get_manifest_bytes(
        &self,
        cx: &impl StorageReadCx,
        id: crate::manifest::ManifestVersion,
    ) -> Result<Vec<u8>, StoreError> {
        self.read_metadata_bytes(
            cx,
            id.0,
            StoredObjectKind::Manifest,
            MANIFEST_HEADER_AND_RECORDS_CEILING,
        )
        .await
    }

    /// Re-read an admitted V3, V4 or V5 partition-root frame without loading
    /// its segments. The exact root identity is checked under the root byte
    /// cap.
    pub async fn get_root_bytes(
        &self,
        cx: &impl StorageReadCx,
        id: PartitionRootVersion,
    ) -> Result<Vec<u8>, StoreError> {
        self.read_metadata_bytes(
            cx,
            id.0,
            StoredObjectKind::Root,
            crate::root::MAX_ENCODED_ROOT_BYTES as u64,
        )
        .await
    }

    /// Re-read one admitted root segment under its own identity transcript
    /// and fixed format ceiling, without following its block/patch references.
    pub async fn get_root_segment_bytes(
        &self,
        cx: &impl StorageReadCx,
        id: ObjectId,
    ) -> Result<Vec<u8>, StoreError> {
        self.read_metadata_bytes(
            cx,
            id,
            StoredObjectKind::Segment,
            crate::root_segment::MAX_SEGMENT_BYTES as u64,
        )
        .await
    }

    /// Re-read one admitted V5 root index segment under its own identity
    /// transcript and fixed format ceiling, without following the segments it
    /// names.
    pub async fn get_root_index_segment_bytes(
        &self,
        cx: &impl StorageReadCx,
        id: ObjectId,
    ) -> Result<Vec<u8>, StoreError> {
        self.read_metadata_bytes(
            cx,
            id,
            StoredObjectKind::IndexSegment,
            crate::root_segment::INDEX_BYTES as u64,
        )
        .await
    }

    /// [`BlockStore::get_bytes`] for a root walk, with its CPU-heavy proof
    /// moved off the async task: once the bytes are read, the identity check
    /// and the block's one decode run on the runtime's blocking pool, so a
    /// window of reads also hashes and decodes in parallel. Without a pool
    /// (the lab runtime) the closure runs inline, in order. The identity
    /// refusal is `get_bytes`'s own; a decode failure comes back beside the
    /// bytes for the root walk to attribute to its position.
    ///
    /// With `prefetch_patch`, a decoded block's hosted property patch is read
    /// in the same future and [`prove_block_patch`] runs on the pool too, so
    /// the patch read overlaps the window instead of stalling admission and
    /// its hash, decode and joint digest leave the async task. A walk whose
    /// observer meters each object before its read starts must pass `false`.
    async fn read_block_decoded(
        &self,
        cx: &impl StorageReadCx,
        id: ObjectId,
        prefetch_patch: bool,
    ) -> Result<BlockRead, StoreError> {
        let namespace = self.namespace;
        let (bytes, decoded) = self
            .read_object_proven(
                cx,
                StoredObjectKind::Block,
                id,
                MAX_STORED_OBJECT_BYTES,
                |bytes| {
                    let k_oid = self.k_oid.clone();
                    prove_off_task(bytes.len(), move || {
                        let actual = block_id(k_oid.expose(), namespace, &bytes);
                        if actual != id {
                            return Err(StoreError::IdentityMismatch {
                                expected: id,
                                actual,
                            });
                        }
                        let decoded = crate::decode_block_with_properties(&bytes);
                        Ok((bytes, decoded))
                    })
                },
            )
            .await?;
        let (entries, patch_id, locators) = match decoded {
            Ok((entries, Some((patch_id, locators)))) if prefetch_patch => {
                (entries, patch_id, locators)
            }
            decoded => return Ok(((bytes, decoded), None)),
        };
        let patch_bytes = match self
            .read_object_bytes(
                cx,
                StoredObjectKind::EdgePropertyPatch,
                patch_id,
                MAX_STORED_OBJECT_BYTES,
            )
            .await
        {
            Ok(patch_bytes) => patch_bytes,
            Err(error) => {
                let decoded = Ok((entries, Some((patch_id, locators))));
                let read = ((bytes, decoded), Some(PrefetchedPatch::Unread(error)));
                return self.recover_prefetched_patch(cx, read).await;
            }
        };
        let k_oid = self.k_oid.clone();
        let resolver = self.scalar_resolver.clone();
        let read = prove_off_task(bytes.len() + patch_bytes.len(), move || {
            let (_, declared_digest) = crate::header_partition_and_digest(&bytes);
            let proof = prove_block_patch(
                k_oid.expose(),
                namespace,
                resolver
                    .as_deref()
                    .map(|resolver| resolver as &dyn CanonicalScalarResolver),
                patch_id,
                &patch_bytes,
                &locators,
                &entries,
                declared_digest,
            );
            let decoded = Ok((entries, Some((patch_id, locators))));
            (
                (bytes, decoded),
                Some(PrefetchedPatch::Read(patch_bytes, proof)),
            )
        })
        .await;
        self.recover_prefetched_patch(cx, read).await
    }

    /// A failed prefetched patch can have another sound physical copy. Healthy
    /// prefetched proofs stay on the original batched/pool path, with no extra
    /// hash or decode. Only failures enter this recovery reader.
    async fn recover_prefetched_patch(
        &self,
        cx: &impl StorageReadCx,
        mut read: BlockRead,
    ) -> Result<BlockRead, StoreError> {
        let original = match &read.1 {
            Some(PrefetchedPatch::Unread(error) | PrefetchedPatch::Read(_, Err(error))) => error,
            _ => return Ok(read),
        };
        if read_interrupted(original) {
            // Keep the original attribution at the block's patch seam; no
            // other physical read is attempted after an interruption.
            return Ok(read);
        }
        let (bytes, decoded) = &read.0;
        let Ok((entries, Some((patch_id, locators)))) = decoded else {
            return Ok(read);
        };
        let (_, digest) = crate::header_partition_and_digest(bytes);
        match self
            .read_hosted_patch(cx, *patch_id, locators, entries, digest)
            .await
        {
            Ok((bytes, Ok(rows))) => read.1 = Some(PrefetchedPatch::Read(bytes, Ok(rows))),
            Ok((_, Err(error))) if read_interrupted(&error) => {
                read.1 = Some(PrefetchedPatch::Unread(error));
            }
            Err(error) if read_interrupted(&error) => {
                read.1 = Some(PrefetchedPatch::Unread(error));
            }
            _ => {}
        }
        Ok(read)
    }

    async fn read_hosted_patch(
        &self,
        cx: &impl StorageReadCx,
        patch_id: ObjectId,
        locators: &[u8],
        entries: &[crate::AdjacencyEntry],
        declared_digest: [u8; 32],
    ) -> Result<HostedPatchRead, StoreError> {
        self.read_object_selected(
            cx,
            StoredObjectKind::EdgePropertyPatch,
            patch_id,
            MAX_STORED_OBJECT_BYTES,
            |bytes| async move {
                let rows = prove_block_patch(
                    self.k_oid.expose(),
                    self.namespace,
                    self.decode_resolver(),
                    patch_id,
                    &bytes,
                    locators,
                    entries,
                    declared_digest,
                );
                Ok((bytes, rows))
            },
            |(_, rows)| rows.is_ok(),
        )
        .await
    }

    /// [`Self::read_block_decoded`] with the hosted patch prefetched, for
    /// every block in `ids`, in order and with the same results. Reads
    /// overlap as a root walk's do; block proofs, then hosted-patch proofs,
    /// run on the blocking pool through [`prove_chunks`].
    async fn read_block_window(
        &self,
        cx: &impl StorageReadCx,
        ids: Vec<ObjectId>,
    ) -> Vec<Result<BlockRead, StoreError>> {
        let mut fetched = Vec::with_capacity(ids.len());
        let mut reads = OrderedReads::new();
        let mut issued = 0;
        while fetched.len() < ids.len() {
            while issued < ids.len() && reads.len() < OPEN_READS_IN_FLIGHT {
                reads.push(self.read_object_bytes(
                    cx,
                    StoredObjectKind::Block,
                    ids[issued],
                    MAX_STORED_OBJECT_BYTES,
                ));
                issued += 1;
            }
            fetched.push(reads.next().await.expect("a read is in flight"));
        }
        let k_oid = self.k_oid.clone();
        let namespace = self.namespace;
        let blocks = prove_chunks(
            ids.iter().copied().zip(fetched).collect(),
            move |(id, bytes): (ObjectId, Result<Vec<u8>, StoreError>)| {
                let bytes = bytes?;
                let actual = block_id(k_oid.expose(), namespace, &bytes);
                if actual != id {
                    return Err(StoreError::IdentityMismatch {
                        expected: id,
                        actual,
                    });
                }
                let decoded = crate::decode_block_with_properties(&bytes);
                Ok((bytes, decoded))
            },
        )
        .await;
        let mut done: Vec<Option<Result<BlockRead, StoreError>>> = Vec::with_capacity(ids.len());
        let mut hosting = Vec::new();
        for (at, block) in blocks.into_iter().enumerate() {
            match block {
                Ok((bytes, Ok((entries, Some((patch_id, locators)))))) => {
                    hosting.push((at, bytes, entries, patch_id, locators));
                    done.push(None);
                }
                Ok(read) => done.push(Some(Ok((read, None)))),
                Err(error) if read_interrupted(&error) => done.push(Some(Err(error))),
                Err(original) => {
                    // The window's common path hashes once, on the pool.
                    // Only a failed candidate needs location discovery and
                    // the single-object verified recovery path.
                    let recovered = self.read_block_decoded(cx, ids[at], true).await;
                    done.push(Some(match recovered {
                        Ok(read) => Ok(read),
                        Err(error) if read_interrupted(&error) => Err(error),
                        Err(_) => Err(original),
                    }));
                }
            }
        }
        let mut patches = Vec::with_capacity(hosting.len());
        let mut reads = OrderedReads::new();
        let mut issued = 0;
        while patches.len() < hosting.len() {
            while issued < hosting.len() && reads.len() < OPEN_READS_IN_FLIGHT {
                reads.push(self.read_object_bytes(
                    cx,
                    StoredObjectKind::EdgePropertyPatch,
                    hosting[issued].3,
                    MAX_STORED_OBJECT_BYTES,
                ));
                issued += 1;
            }
            patches.push(reads.next().await.expect("a read is in flight"));
        }
        let mut proving = Vec::with_capacity(hosting.len());
        for ((at, bytes, entries, patch_id, locators), patch) in hosting.into_iter().zip(patches) {
            match patch {
                Ok(patch_bytes) => {
                    proving.push((at, bytes, entries, patch_id, locators, patch_bytes))
                }
                Err(error) => {
                    let decoded = Ok((entries, Some((patch_id, locators))));
                    done[at] = Some(Ok(((bytes, decoded), Some(PrefetchedPatch::Unread(error)))));
                }
            }
        }
        let k_oid = self.k_oid.clone();
        let resolver = self.scalar_resolver.clone();
        let proven = prove_chunks(
            proving,
            move |(at, bytes, entries, patch_id, locators, patch_bytes): (
                usize,
                Vec<u8>,
                Vec<crate::AdjacencyEntry>,
                ObjectId,
                Vec<u8>,
                Vec<u8>,
            )| {
                let (_, declared_digest) = crate::header_partition_and_digest(&bytes);
                let proof = prove_block_patch(
                    k_oid.expose(),
                    namespace,
                    resolver
                        .as_deref()
                        .map(|resolver| resolver as &dyn CanonicalScalarResolver),
                    patch_id,
                    &patch_bytes,
                    &locators,
                    &entries,
                    declared_digest,
                );
                let decoded = Ok((entries, Some((patch_id, locators))));
                (
                    at,
                    (
                        (bytes, decoded),
                        Some(PrefetchedPatch::Read(patch_bytes, proof)),
                    ),
                )
            },
        )
        .await;
        for (at, read) in proven {
            done[at] = Some(Ok(read));
        }
        let mut resolved = Vec::with_capacity(done.len());
        for read in done {
            resolved.push(match read.expect("every block in the window was read") {
                Ok(read) => self.recover_prefetched_patch(cx, read).await,
                Err(error) => Err(error),
            });
        }
        resolved
    }

    /// Store a vertex patch's bytes — the same derived-identity discipline and
    /// durable path as [`BlockStore::put`], under the patch object kind.
    pub async fn put_patch(
        &self,
        cx: &CommitCx,
        bytes: &[u8],
    ) -> Result<VertexPatchVersion, StoreError> {
        self.put_object_with_steps(StoredObjectKind::VertexPatch, cx, bytes, None, || {}, || {})
            .await
            .map(VertexPatchVersion)
    }

    /// Store a block-hosted edge property patch's bytes (fgdb-yqor) — the
    /// same derived-identity discipline, under the FGSP object kind. The
    /// caller stores the patch BEFORE the block's root is published, or
    /// admission fails closed on the unreachable patch.
    pub async fn put_edge_property_patch(
        &self,
        cx: &CommitCx,
        bytes: &[u8],
    ) -> Result<EdgePropertyPatchVersion, StoreError> {
        self.put_object_with_steps(
            StoredObjectKind::EdgePropertyPatch,
            cx,
            bytes,
            None,
            || {},
            || {},
        )
        .await
        .map(EdgePropertyPatchVersion)
    }

    /// Store a complete immutable catalog before its Schema effect is ordered.
    /// Publication through this method alone does not make its names visible.
    pub async fn put_catalog(
        &self,
        cx: &CommitCx,
        catalog: &crate::catalog::SchemaCatalog,
    ) -> Result<crate::catalog::CatalogVersion, StoreError> {
        let bytes = catalog
            .canonical_bytes()
            .map_err(StoreError::MalformedCatalog)?;
        self.put_object_with_steps(
            StoredObjectKind::SchemaCatalog,
            cx,
            &bytes,
            None,
            || {},
            || {},
        )
        .await
        .map(crate::catalog::CatalogVersion)
    }

    /// Load by the catalog's registered identity, preserving the existing
    /// authenticated extent, physical-copy recovery and finite-byte rules.
    pub async fn get_catalog(
        &self,
        cx: &impl StorageReadCx,
        id: crate::catalog::CatalogVersion,
    ) -> Result<crate::catalog::SchemaCatalog, StoreError> {
        self.read_object_proven(
            cx,
            StoredObjectKind::SchemaCatalog,
            id.0,
            crate::catalog::MAX_CATALOG_BYTES as u64,
            |bytes| async move {
                let actual =
                    crate::catalog::catalog_id(self.k_oid.expose(), self.namespace, &bytes);
                if actual != id.0 {
                    return Err(StoreError::IdentityMismatch {
                        expected: id.0,
                        actual,
                    });
                }
                crate::catalog::SchemaCatalog::decode(&bytes).map_err(StoreError::MalformedCatalog)
            },
        )
        .await
    }

    pub async fn put_schema_transition(
        &self,
        cx: &CommitCx,
        transition: &crate::catalog::SchemaTransition,
    ) -> Result<crate::catalog::SchemaTransitionVersion, StoreError> {
        let bytes = transition
            .canonical_bytes()
            .map_err(StoreError::MalformedCatalog)?;
        self.put_object_with_steps(
            StoredObjectKind::SchemaTransition,
            cx,
            &bytes,
            None,
            || {},
            || {},
        )
        .await
        .map(crate::catalog::SchemaTransitionVersion)
    }

    pub async fn get_schema_transition(
        &self,
        cx: &impl StorageReadCx,
        id: crate::catalog::SchemaTransitionVersion,
    ) -> Result<crate::catalog::SchemaTransition, StoreError> {
        self.read_object_proven(
            cx,
            StoredObjectKind::SchemaTransition,
            id.0,
            crate::catalog::MAX_TRANSITION_BYTES as u64,
            |bytes| async move {
                let actual =
                    crate::catalog::transition_id(self.k_oid.expose(), self.namespace, &bytes);
                if actual != id.0 {
                    return Err(StoreError::IdentityMismatch {
                        expected: id.0,
                        actual,
                    });
                }
                crate::catalog::SchemaTransition::decode(&bytes)
                    .map_err(StoreError::MalformedCatalog)
            },
        )
        .await
    }

    /// Read one catalog from a mounted native history archive using this
    /// store's keys and encoding profile. No donor journal, pack inventory
    /// or graph root participates in choosing the requested identity.
    pub async fn read_archive_catalog(
        &self,
        cx: &fgdb_types::ReplCx,
        archive: &Path,
        id: crate::catalog::CatalogVersion,
    ) -> Result<crate::catalog::SchemaCatalog, StoreError> {
        let bytes = self
            .read_archive_schema_bytes(cx, archive, StoredObjectKind::SchemaCatalog, id.0)
            .await?;
        crate::catalog::SchemaCatalog::decode(&bytes).map_err(StoreError::MalformedCatalog)
    }

    /// Read one locally named schema transition from an archive without
    /// opening a donor writer or discovering unrelated objects.
    pub async fn read_archive_transition(
        &self,
        cx: &fgdb_types::ReplCx,
        archive: &Path,
        id: crate::catalog::SchemaTransitionVersion,
    ) -> Result<crate::catalog::SchemaTransition, StoreError> {
        let bytes = self
            .read_archive_schema_bytes(cx, archive, StoredObjectKind::SchemaTransition, id.0)
            .await?;
        crate::catalog::SchemaTransition::decode(&bytes).map_err(StoreError::MalformedCatalog)
    }

    async fn read_archive_schema_bytes(
        &self,
        cx: &fgdb_types::ReplCx,
        archive: &Path,
        kind: StoredObjectKind,
        id: ObjectId,
    ) -> Result<Vec<u8>, StoreError> {
        cx.with_restriction_async(async {
            let checkpoint = || {
                cx.checkpoint()
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::Interrupted, e))
            };
            checkpoint()?;
            let dir = archive.join(BLOCK_DIR);
            let invalid = || {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid archive schema object path",
                )
            };
            if !self.vfs.symlink_metadata(&dir).await?.file_type().is_dir() {
                return Err(invalid().into());
            }
            let name = self.path(id);
            let path = dir.join(name.file_name().expect("object IDs always have a filename"));
            if !self
                .vfs
                .symlink_metadata(&path)
                .await?
                .file_type()
                .is_file()
            {
                return Err(invalid().into());
            }
            let file = self.vfs.open_read(&path).await?;
            if !file.metadata().await?.file_type().is_file() {
                return Err(invalid().into());
            }
            let bytes = self
                .decode_loose_file(cx, file, kind, id, kind.stored_limit())
                .await?;
            checkpoint()?;
            let actual = kind.identity(self.k_oid.expose(), self.namespace, &bytes);
            if actual != id {
                return Err(StoreError::IdentityMismatch {
                    expected: id,
                    actual,
                });
            }
            Ok(bytes)
        })
        .await
    }

    /// Store a partition manifest's canonical bytes (fgdb-63w2) — the object
    /// a database's `root_manifest_oid` resolves to. The caller stores every
    /// root the manifest names FIRST, or [`BlockStore::resolve_manifest`]
    /// fails closed on the unreachable partition.
    pub async fn put_manifest(
        &self,
        cx: &CommitCx,
        records: &[crate::manifest::ManifestRecord],
    ) -> Result<crate::manifest::ManifestVersion, StoreError> {
        self.put_manifest_with_reservations(cx, records, None).await
    }

    /// Store a manifest that also preserves the database's reserved identity
    /// upper bounds. Selecting its identity in a durable root slot remains the
    /// caller's responsibility; writing an unselected object grants no IDs.
    pub async fn put_manifest_with_reservations(
        &self,
        cx: &CommitCx,
        records: &[crate::manifest::ManifestRecord],
        identity_reservation: Option<crate::manifest::IdentityReservation>,
    ) -> Result<crate::manifest::ManifestVersion, StoreError> {
        let bytes =
            crate::manifest::encode_manifest_with_reservations(records, identity_reservation)
                .map_err(StoreError::MalformedManifest)?;
        self.put_object_with_steps(StoredObjectKind::Manifest, cx, &bytes, None, || {}, || {})
            .await
            .map(crate::manifest::ManifestVersion)
    }

    /// Authenticate a manifest and retain both its partition records and its
    /// reserved identity upper bounds, without following partition references.
    pub async fn get_manifest_with_reservations(
        &self,
        cx: &impl StorageReadCx,
        id: crate::manifest::ManifestVersion,
    ) -> Result<crate::manifest::DecodedManifest, StoreError> {
        self.read_object_proven(
            cx,
            StoredObjectKind::Manifest,
            id.0,
            MANIFEST_HEADER_AND_RECORDS_CEILING,
            |bytes| async move {
                crate::manifest::read_manifest_with_reservations(
                    self.k_oid.expose(),
                    self.namespace,
                    &bytes,
                    id,
                )
                .map_err(StoreError::MalformedManifest)
            },
        )
        .await
    }

    /// Resolve a manifest to every partition root it names, failing closed —
    /// with the missing identity in the error — rather than ever answering a
    /// silently smaller graph (fgdb-63w2, the ge6a law).
    pub async fn resolve_manifest(
        &self,
        cx: &impl StorageReadCx,
        id: crate::manifest::ManifestVersion,
    ) -> Result<Vec<(crate::manifest::ManifestRecord, crate::root::PartitionRoot)>, StoreError>
    {
        let records = self.get_manifest_with_reservations(cx, id).await?.records;
        let mut resolved = Vec::with_capacity(records.len());
        for (at, record) in records.into_iter().enumerate() {
            let root = self.get_root(cx, record.root).await.map_err(|error| {
                StoreError::ManifestRootLoad {
                    at,
                    root: record.root.0,
                    error: Box::new(error),
                }
            })?;
            resolved.push((record, root));
        }
        Ok(resolved)
    }

    /// Load the raw bytes of a block-hosted edge property patch, verifying
    /// identity but not decoding — the FGSP counterpart of
    /// [`BlockStore::get_bytes`] (fgdb-ge6a fast open reads sealed patches
    /// back beside their blocks).
    pub async fn get_edge_property_patch_bytes(
        &self,
        cx: &impl StorageReadCx,
        id: ObjectId,
    ) -> Result<Vec<u8>, StoreError> {
        self.read_metadata_bytes(
            cx,
            id,
            StoredObjectKind::EdgePropertyPatch,
            MAX_STORED_OBJECT_BYTES,
        )
        .await
    }

    /// Load the raw bytes of a vertex patch, verifying identity but not
    /// decoding — the patch counterpart of [`BlockStore::get_bytes`].
    pub async fn get_patch_bytes(
        &self,
        cx: &impl StorageReadCx,
        id: VertexPatchVersion,
    ) -> Result<Vec<u8>, StoreError> {
        self.read_metadata_bytes(
            cx,
            id.0,
            StoredObjectKind::VertexPatch,
            MAX_STORED_OBJECT_BYTES,
        )
        .await
    }

    /// Load and decode the vertex patch named by `id`, re-deriving the
    /// identity from the bytes exactly as [`BlockStore::get`] does for blocks.
    pub async fn get_patch(
        &self,
        cx: &impl StorageReadCx,
        id: VertexPatchVersion,
    ) -> Result<VertexPatchRows, StoreError> {
        let bytes = self.get_patch_bytes(cx, id).await?;
        decode_patch_inner(&bytes, self.decode_resolver()).map_err(StoreError::MalformedPatch)
    }

    async fn resolve_root_block(
        &self,
        cx: &impl StorageReadCx,
        at: usize,
        partition: u64,
        reference: &crate::root::BlockRef,
    ) -> Result<ResolvedBlock, StoreError> {
        self.resolve_root_block_observed(cx, at, partition, reference, &mut |_| {
            Ok::<(), StoreError>(())
        })
        .await
        .map(|read| read.resolved)
    }

    async fn resolve_root_block_observed<E: From<StoreError>>(
        &self,
        cx: &impl StorageReadCx,
        at: usize,
        partition: u64,
        reference: &crate::root::BlockRef,
        observe: &mut impl FnMut(RootReadEvent) -> Result<(), E>,
    ) -> Result<ReadRootBlock, E> {
        observe(RootReadEvent::ObjectStart)?;
        let read = self.read_block_decoded(cx, reference.block_id, false).await;
        self.admit_root_block(cx, at, partition, reference, read, observe)
            .await
    }

    /// Admit one root-named block from the result of reading and decoding it
    /// ([`BlockStore::read_block_decoded`]): every check after the read, in
    /// the order a serial resolver makes them. The serial resolver and the
    /// prefetching root walk both admit here, so a block is accepted or refused
    /// identically however its bytes, and its hosted patch's, were read.
    async fn admit_root_block<E: From<StoreError>>(
        &self,
        cx: &impl StorageReadCx,
        at: usize,
        partition: u64,
        reference: &crate::root::BlockRef,
        read: Result<BlockRead, StoreError>,
        observe: &mut impl FnMut(RootReadEvent) -> Result<(), E>,
    ) -> Result<ReadRootBlock, E> {
        let ((bytes, decoded), prefetched) = read.map_err(|error| StoreError::RootBlockLoad {
            at,
            error: Box::new(error),
        })?;
        observe(RootReadEvent::SourceBytes(bytes.len()))?;
        // The root's proof of the block: its identity (checked with the read),
        // its format, and the range the root declared for it.
        let (entries, patch) = decoded
            .map_err(|error| crate::root::RootError::Block { at, error })
            .and_then(|(entries, patch)| {
                crate::root::check_block_span(at, reference, &entries).map(|()| (entries, patch))
            })
            .map_err(StoreError::MalformedRoot)?;
        observe(RootReadEvent::Incidences(entries.len()))?;
        // The block's hosted property patch is part of the block's truth
        // (fgdb-yqor): reachability is root -> block -> patch, so admitting
        // the block admits its patch — identity, format, and the joint
        // locator bijection, with both objects in hand. The proven rows ride
        // back with the entries rather than being re-read per answer.
        // The block durably names its owning partition (V5, fgdb-da6b); a
        // transplant into a foreign partition's root refuses here, at the
        // seam where the root and the block's own bytes first meet.
        let (block_partition, declared_digest) = crate::header_partition_and_digest(&bytes);
        let predecessor = crate::header_predecessor(&bytes);
        if block_partition != partition {
            return Err(StoreError::MalformedRoot(
                crate::root::RootError::BlockPartitionMismatch {
                    at,
                    root_partition: partition,
                    block_partition,
                },
            )
            .into());
        }
        let (props, property_patch) = if let Some((patch_id, locators)) = patch {
            observe(RootReadEvent::ObjectStart)?;
            let (patch_bytes, proof) = match prefetched {
                Some(PrefetchedPatch::Read(patch_bytes, proof)) => (Ok(patch_bytes), Some(proof)),
                Some(PrefetchedPatch::Unread(error)) => (Err(error), None),
                None => match self
                    .read_hosted_patch(cx, patch_id, &locators, &entries, declared_digest)
                    .await
                {
                    Ok((bytes, rows)) => (Ok(bytes), Some(rows)),
                    Err(error) => (Err(error), None),
                },
            };
            let patch_bytes = patch_bytes.map_err(|error| StoreError::BlockPatchLoad {
                at,
                error: Box::new(error),
            })?;
            observe(RootReadEvent::SourceBytes(patch_bytes.len()))?;
            let rows = match proof {
                Some(proof) => proof,
                None => prove_block_patch(
                    self.k_oid.expose(),
                    self.namespace,
                    self.decode_resolver(),
                    patch_id,
                    &patch_bytes,
                    &locators,
                    &entries,
                    declared_digest,
                ),
            }?;
            (
                Some(BlockProps { locators, rows }),
                Some((patch_id, patch_bytes)),
            )
        } else {
            (None, None)
        };
        Ok(ReadRootBlock {
            resolved: (entries, props, predecessor),
            bytes,
            property_patch,
        })
    }

    /// Prove every block named by an already-structural root while retaining only
    /// the caller-selected decoded blocks.
    ///
    /// Each encoded block is dropped once admitted, so at most
    /// [`OPEN_READS_IN_FLIGHT`] are held at once, each with its hosted property
    /// patch when it has one. One canonical statement per
    /// EId remains in the incremental history validator so a future block
    /// cannot reuse an identity and still mint a selective-read token. This is
    /// the fresh admission path: even a block outside the requested snapshot is
    /// checked, because neither an unproved range nor an unproved identity is
    /// permission to skip that block.
    #[allow(clippy::type_complexity)]
    async fn inspect_root_blocks(
        &self,
        cx: &impl StorageReadCx,
        root: &crate::root::PartitionRoot,
        retain: impl FnMut(usize, &crate::root::BlockRef) -> bool,
    ) -> Result<Vec<(Vec<crate::AdjacencyEntry>, Option<BlockProps>)>, StoreError> {
        let mut retain = retain;
        self.inspect_root_blocks_observed(
            cx,
            root,
            |at, reference, read| retain(at, reference).then(|| decoded_block(read)),
            &mut |_| Ok::<(), StoreError>(()),
            OPEN_READS_IN_FLIGHT,
            &mut RootWalk::default(),
        )
        .await
    }

    /// Admit every block named by `root`, in publication order, and keep what
    /// `keep` returns for each. Every block is proven whether or not it is
    /// kept; `keep` only decides what survives the read.
    ///
    /// Up to `in_flight` block reads run ahead of admission. A caller whose
    /// `observe` meters or refuses work passes 1: each block's read then starts
    /// only after its [`RootReadEvent::ObjectStart`], exactly as a serial walk.
    ///
    /// `walk` must be fresh; it is left holding the edge-history and chain
    /// state after the last block, for a caller that keeps it.
    async fn inspect_root_blocks_observed<E: From<StoreError>, T>(
        &self,
        cx: &impl StorageReadCx,
        root: &crate::root::PartitionRoot,
        mut keep: impl FnMut(usize, &crate::root::BlockRef, ReadRootBlock) -> Option<T>,
        observe: &mut impl FnMut(RootReadEvent) -> Result<(), E>,
        in_flight: usize,
        walk: &mut RootWalk,
    ) -> Result<Vec<T>, E> {
        crate::root::validate_root(root).map_err(StoreError::MalformedRoot)?;
        self.packs.rearm(
            root.blocks
                .iter()
                .map(|block| block.block_id)
                .chain(root.vertex_patches.iter().map(|patch| patch.patch_id)),
        );

        let mut blocks = Vec::new();
        let RootWalk {
            history,
            chain_heads,
            latest_edges,
            ..
        } = walk;
        let mut reads = OrderedReads::new();
        let mut issued = 0;
        // An unmetered walk reads and proves PROOF_WINDOW blocks at a time,
        // the next window running ahead while this one is admitted; a
        // metering walk (in_flight 1) reads each block after its event.
        let window_ids = |start: usize| -> Vec<ObjectId> {
            root.blocks[start..root.blocks.len().min(start + PROOF_WINDOW)]
                .iter()
                .map(|block| block.block_id)
                .collect()
        };
        let mut window = std::collections::VecDeque::new();
        let mut ahead = None;
        for (at, reference) in root.blocks.iter().enumerate() {
            observe(RootReadEvent::ObjectStart)?;
            let fetched = if in_flight > 1 {
                if window.is_empty() {
                    window = match ahead.take() {
                        Some(next) => Ahead::finish(next).await,
                        None => self.read_block_window(cx, window_ids(at)).await,
                    }
                    .into();
                    let next = at + window.len();
                    if next < root.blocks.len() {
                        let mut running =
                            Ahead::Running(Box::pin(self.read_block_window(cx, window_ids(next))));
                        running.advance().await;
                        ahead = Some(running);
                    }
                } else if let Some(running) = ahead.as_mut() {
                    running.advance().await;
                }
                window.pop_front()
            } else {
                // Block `at` is always issued by now.
                while let Some(next) = root.blocks.get(issued)
                    && issued <= at
                {
                    reads.push(self.read_block_decoded(cx, next.block_id, false));
                    issued += 1;
                }
                reads.next().await
            }
            .ok_or_else(|| {
                StoreError::Io(std::io::Error::other(
                    "root block walk consumed a read it never issued",
                ))
            })?;
            let read = self
                .admit_root_block(cx, at, root.partition, reference, fetched, observe)
                .await?;
            let (entries, _, predecessor) = &read.resolved;
            // THE CHAIN LAW (V6, fgdb-4391): a family's blocks link in exactly
            // this root's publication order — finite, acyclic, newer-first by
            // construction. Checked here so every full read of a root walks a
            // lawful chain, not only the publish that minted it.
            if let Some(first) = entries.first() {
                let family = (first.src, first.relation);
                let expected = chain_heads.get(&family).copied();
                if predecessor.map(|link| link.0) != expected {
                    return Err(StoreError::MalformedRoot(
                        crate::root::RootError::BlockChainMismatch {
                            at,
                            declared: predecessor.map(|link| link.0),
                            expected,
                        },
                    )
                    .into());
                }
                chain_heads.insert(family, reference.block_id);
            }
            match latest_edges {
                Some(latest) => latest.observe_block(history, at, entries),
                None => history.observe_block(at, entries),
            }
            .map_err(StoreError::MalformedRoot)?;
            if let Some(kept) = keep(at, reference, read) {
                blocks.try_reserve(1).map_err(|_| {
                    StoreError::Io(std::io::Error::new(
                        std::io::ErrorKind::OutOfMemory,
                        "root block collection allocation failed",
                    ))
                })?;
                blocks.push(kept);
            }
        }
        Ok(blocks)
    }

    /// Load and validate every block named by an already-structural root.
    #[allow(clippy::type_complexity)]
    async fn resolve_root_blocks(
        &self,
        cx: &impl StorageReadCx,
        root: &crate::root::PartitionRoot,
    ) -> Result<Vec<(Vec<crate::AdjacencyEntry>, Option<BlockProps>)>, StoreError> {
        self.inspect_root_blocks(cx, root, |_, _| true).await
    }

    async fn resolve_root_patch(
        &self,
        cx: &impl StorageReadCx,
        at: usize,
        reference: &crate::root::PatchRef,
    ) -> Result<VertexPatchRows, StoreError> {
        self.resolve_root_patch_observed(cx, at, reference, &mut |_| Ok::<(), StoreError>(()))
            .await
            .map(|(rows, _)| rows)
    }

    /// One root-named vertex patch, admitted: its decoded rows and the
    /// identity-verified bytes they came from.
    async fn resolve_root_patch_observed<E: From<StoreError>>(
        &self,
        cx: &impl StorageReadCx,
        at: usize,
        reference: &crate::root::PatchRef,
        observe: &mut impl FnMut(RootReadEvent) -> Result<(), E>,
    ) -> Result<(VertexPatchRows, Vec<u8>), E> {
        observe(RootReadEvent::ObjectStart)?;
        let bytes = self
            .get_patch_bytes(cx, VertexPatchVersion(reference.patch_id))
            .await;
        self.admit_root_patch(at, reference, bytes, observe)
    }

    /// Admit one root-named vertex patch from the result of reading its bytes:
    /// every check after the read, shared by the serial resolver and the
    /// prefetching root walk.
    fn admit_root_patch<E: From<StoreError>>(
        &self,
        at: usize,
        reference: &crate::root::PatchRef,
        bytes: Result<Vec<u8>, StoreError>,
        observe: &mut impl FnMut(RootReadEvent) -> Result<(), E>,
    ) -> Result<(VertexPatchRows, Vec<u8>), E> {
        let bytes = bytes.map_err(|error| StoreError::RootPatchLoad {
            at,
            error: Box::new(error),
        })?;
        observe(RootReadEvent::SourceBytes(bytes.len()))?;
        let rows = crate::root::resolve_patch_ref(
            self.k_oid.expose(),
            self.namespace,
            at,
            reference,
            &bytes,
            self.decode_resolver(),
        )
        .map_err(StoreError::MalformedRoot)?;
        observe(RootReadEvent::VertexVersions(rows.len()))?;
        Ok((rows, bytes))
    }

    /// Prove every vertex patch named by an already-structural root while
    /// retaining only the caller-selected decoded patches — the patch
    /// counterpart of [`BlockStore::inspect_root_blocks`], including the
    /// incremental vertex-history admission so a future patch cannot reuse a
    /// VId and still mint a selective-read token.
    async fn inspect_root_patches(
        &self,
        cx: &impl StorageReadCx,
        root: &crate::root::PartitionRoot,
        retain: impl FnMut(usize, &crate::root::PatchRef) -> bool,
    ) -> Result<Vec<VertexPatchRows>, StoreError> {
        let mut retain = retain;
        let mut history = crate::root::VertexHistoryValidator::default();
        self.inspect_root_patches_observed(
            cx,
            root,
            |at, reference, (rows, _)| retain(at, reference).then_some(rows),
            &mut |_| Ok::<(), StoreError>(()),
            OPEN_READS_IN_FLIGHT,
            |at, rows, _| history.observe_patch(at, rows),
        )
        .await
    }

    /// Reopening a whole partition retains every patch. Validate each
    /// statement against those rows while preserving publication order.
    async fn read_all_root_patches(
        &self,
        cx: &impl StorageReadCx,
        root: &crate::root::PartitionRoot,
    ) -> Result<RetainedVertexHistory, StoreError> {
        let mut statements = BTreeMap::new();
        let patches = self
            .inspect_root_patches_observed(
                cx,
                root,
                |_, _, (rows, _)| Some(rows),
                &mut |_| Ok::<(), StoreError>(()),
                OPEN_READS_IN_FLIGHT,
                |at, rows, prior: &[VertexPatchRows]| {
                    for index in 0..rows.len() {
                        crate::root::admit_retained_vertex_statement(
                            &mut statements,
                            (at, index),
                            |&(patch, row)| {
                                if patch == at {
                                    &rows[row]
                                } else {
                                    &prior[patch][row]
                                }
                            },
                        )?;
                    }
                    Ok(())
                },
            )
            .await?;
        Ok(RetainedVertexHistory {
            patches,
            statements,
        })
    }

    /// Admit every vertex patch named by `root` and keep what `keep` returns
    /// for each; every patch is proven whether or not it is kept. `in_flight`
    /// bounds the reads running ahead of admission, as for blocks; a metering
    /// `observe` passes 1. History admission runs before retention and can
    /// refer to rows the caller has already kept.
    async fn inspect_root_patches_observed<E: From<StoreError>, T>(
        &self,
        cx: &impl StorageReadCx,
        root: &crate::root::PartitionRoot,
        mut keep: impl FnMut(usize, &crate::root::PatchRef, (VertexPatchRows, Vec<u8>)) -> Option<T>,
        observe: &mut impl FnMut(RootReadEvent) -> Result<(), E>,
        in_flight: usize,
        mut admit_history: impl FnMut(
            usize,
            &VertexPatchRows,
            &[T],
        ) -> Result<(), crate::root::RootError>,
    ) -> Result<Vec<T>, E> {
        let mut patches = Vec::new();
        let mut reads = OrderedReads::new();
        let mut issued = 0;
        for (at, reference) in root.vertex_patches.iter().enumerate() {
            observe(RootReadEvent::ObjectStart)?;
            while let Some(next) = root.vertex_patches.get(issued)
                && (issued <= at || reads.len() < in_flight)
            {
                reads.push(self.get_patch_bytes(cx, VertexPatchVersion(next.patch_id)));
                issued += 1;
            }
            let bytes = reads.next().await.ok_or_else(|| {
                StoreError::Io(std::io::Error::other(
                    "root patch walk consumed a read it never issued",
                ))
            })?;
            let read = self.admit_root_patch(at, reference, bytes, observe)?;
            admit_history(at, &read.0, &patches).map_err(StoreError::MalformedRoot)?;
            if let Some(kept) = keep(at, reference, read) {
                patches.try_reserve(1).map_err(|_| {
                    StoreError::Io(std::io::Error::new(
                        std::io::ErrorKind::OutOfMemory,
                        "root patch collection allocation failed",
                    ))
                })?;
                patches.push(kept);
            }
        }
        // The patches close every root walk.
        self.packs.release();
        Ok(patches)
    }

    /// Resolve only blocks selected by an already-minted admission token.
    ///
    /// `selected` comes from the shared root skip rule and is walked in lockstep
    /// with publication order. Unlike fresh admission, skipped blocks are not
    /// opened: their range summaries were proved when the token was minted.
    async fn resolve_admitted_root_blocks_at(
        &self,
        cx: &impl StorageReadCx,
        root: &crate::root::PartitionRoot,
        as_of: CommitSeq,
    ) -> Result<Vec<Vec<crate::AdjacencyEntry>>, StoreError> {
        crate::root::validate_root(root).map_err(StoreError::MalformedRoot)?;
        let selected = crate::root::blocks_visible_at(root, as_of);
        let mut selected = selected.into_iter().peekable();
        let mut blocks = Vec::with_capacity(selected.len());
        for (at, reference) in root.blocks.iter().enumerate() {
            if selected.peek() != Some(&at) {
                continue;
            }
            selected.next();
            blocks.push(
                self.resolve_root_block(cx, at, root.partition, reference)
                    .await?
                    .0,
            );
        }
        debug_assert!(selected.next().is_none());
        Ok(blocks)
    }

    /// Resolve only vertex patches selected by an already-minted admission
    /// token — the patch counterpart of
    /// [`BlockStore::resolve_admitted_root_blocks_at`].
    async fn resolve_admitted_root_patches_at(
        &self,
        cx: &impl StorageReadCx,
        root: &crate::root::PartitionRoot,
        as_of: CommitSeq,
    ) -> Result<Vec<VertexPatchRows>, StoreError> {
        crate::root::validate_root(root).map_err(StoreError::MalformedRoot)?;
        let selected = crate::root::patches_visible_at(root, as_of);
        let mut selected = selected.into_iter().peekable();
        let mut patches = Vec::with_capacity(selected.len());
        for (at, reference) in root.vertex_patches.iter().enumerate() {
            if selected.peek() != Some(&at) {
                continue;
            }
            selected.next();
            patches.push(self.resolve_root_patch(cx, at, reference).await?);
        }
        debug_assert!(selected.next().is_none());
        Ok(patches)
    }

    /// Store a partition root, returning the identity it was stored under.
    ///
    /// **A ROOT IS AN OBJECT LIKE ANY OTHER**, which is what makes reopening a
    /// partition possible at all: the root is content-addressed and immutable, so
    /// publishing a new one never mutates the old, and a reader that holds a root
    /// identity can prove the bytes it found are that root. `manifest.root` remains
    /// the only mutable object in the database (doctrine 5) — what would live there
    /// is a POINTER to the current root's identity, and choosing where that pointer
    /// lives is Chronicle's question rather than this store's.
    ///
    /// The root is admitted against every named block before publication. That
    /// binds each authenticated range to the actual block bytes, so a future
    /// range-skipping reader cannot inherit a lie minted by a privileged caller.
    /// Publication then delegates to the same immutable-object path as blocks.
    pub async fn put_root(
        &self,
        cx: &CommitCx,
        root: &crate::root::PartitionRoot,
    ) -> Result<PartitionRootVersion, StoreError> {
        self.put_root_verified(cx, root, &mut PublishReceipts::new())
            .await
    }

    /// Write a root's new segments, then its new index segments, each under
    /// its own kind, before the root that names them.
    async fn put_segments(
        &self,
        cx: &CommitCx,
        segments: &[(ObjectId, Vec<u8>)],
        index_segments: &[(ObjectId, Vec<u8>)],
    ) -> Result<(), StoreError> {
        for (kind, objects) in [
            (StoredObjectKind::Segment, segments),
            (StoredObjectKind::IndexSegment, index_segments),
        ] {
            for (_, bytes) in objects {
                self.put_object_with_steps(kind, cx, bytes, None, || {}, || {})
                    .await?;
            }
        }
        Ok(())
    }

    /// [`BlockStore::put_patch`], memoised under `receipts` — the patch
    /// counterpart of [`BlockStore::put_verified`], earning the same span and
    /// vertex-history admission the root publication would otherwise re-derive
    /// from disk.
    pub async fn put_patch_verified(
        &self,
        cx: &CommitCx,
        bytes: &[u8],
        receipts: &mut PublishReceipts,
    ) -> Result<VertexPatchVersion, StoreError> {
        let id = vertex_patch_id(self.k_oid.expose(), self.namespace, bytes);
        if receipts.patch_spans.contains_key(&id) {
            return Ok(VertexPatchVersion(id));
        }
        let stored = self.put_patch(cx, bytes).await?;
        debug_assert_eq!(stored.0, id, "put derives identity from the same bytes");
        let rows = decode_patch_inner(bytes, self.decode_resolver())
            .map_err(StoreError::MalformedPatch)?;
        receipts
            .vertex_validator
            .observe_patch(receipts.patch_spans.len(), &rows)
            .map_err(StoreError::MalformedRoot)?;
        if let Some(span) = crate::vertex::span_of_rows(&rows) {
            receipts.patch_spans.insert(id, span);
            receipts.patch_descriptors.insert(
                id,
                crate::root::descriptor::PatchDescriptor::admitted(id, bytes, &rows)
                    .map_err(StoreError::MalformedRoot)?,
            );
        }
        Ok(stored)
    }

    /// [`BlockStore::put`], memoised under `receipts` (fgdb-gieu).
    ///
    /// A block whose identity already carries a receipt is returned without
    /// touching the filesystem: this store made those exact bytes durable
    /// earlier in the receipts' lifetime, and content addressing makes the
    /// identity the proof that "these bytes" and "those bytes" are one object.
    /// A block without a receipt takes the ordinary durable path, then earns
    /// its receipt by passing the same decode and edge-history admission that
    /// [`BlockStore::put_root`] would otherwise re-derive from disk on every
    /// later publication — measured at O(blocks) redundant reads, hashes and
    /// fsyncs per commit on the live publish loop.
    ///
    /// An empty decoded block earns no receipt and is deliberately not an
    /// error here: the slow path accepts those bytes too, and the refusal
    /// belongs to root admission, which is where it always lived.
    pub async fn put_verified(
        &self,
        cx: &CommitCx,
        bytes: &[u8],
        patch_bytes: Option<&[u8]>,
        receipts: &mut PublishReceipts,
    ) -> Result<DeltaBlockVersion, StoreError> {
        self.put_verified_with_crash(cx, bytes, patch_bytes, receipts, None)
            .await
    }

    /// The exact receipt-earning production path with one optional block-store
    /// crash instant. The integrated database crash matrix uses this rather
    /// than bypassing receipt admission or maintaining a test-only publisher.
    ///
    /// A crash point is reached only when this call takes the durable block
    /// path. If `receipts` already proves the identity, no filesystem operation
    /// occurs and therefore no filesystem crash instant exists to inject.
    #[doc(hidden)]
    pub async fn put_verified_with_crash(
        &self,
        cx: &CommitCx,
        bytes: &[u8],
        patch_bytes: Option<&[u8]>,
        receipts: &mut PublishReceipts,
        crash_at: Option<BlockStoreCrashPoint>,
    ) -> Result<DeltaBlockVersion, StoreError> {
        let id = block_id(self.k_oid.expose(), self.namespace, bytes);
        if receipts.spans.contains_key(&id) {
            return Ok(DeltaBlockVersion(id));
        }
        // The hosted patch becomes durable BEFORE the block earns a receipt,
        // so a receipted block's patch is never unreachable (fgdb-yqor).
        if let Some(patch_bytes) = patch_bytes {
            self.put_edge_property_patch(cx, patch_bytes).await?;
        }
        let stored = self.put_with_crash(cx, bytes, crash_at).await?;
        debug_assert_eq!(stored.0, id, "put derives identity from the same bytes");
        let (entries, descriptor) = self
            .verify_block_payload(cx, bytes, patch_bytes, receipts.spans.len())
            .await?;
        receipts.admit_block(id, &entries, crate::header_predecessor(bytes), descriptor)?;
        Ok(stored)
    }

    async fn verify_block_payload(
        &self,
        cx: &CommitCx,
        bytes: &[u8],
        patch_bytes: Option<&[u8]>,
        at: usize,
    ) -> Result<
        (
            Vec<crate::AdjacencyEntry>,
            crate::root::descriptor::BlockDescriptor,
        ),
        StoreError,
    > {
        let (entries, declared_patch) =
            crate::decode_block_with_properties(bytes).map_err(StoreError::Malformed)?;
        let id = block_id(self.k_oid.expose(), self.namespace, bytes);
        let mut descriptor =
            crate::root::descriptor::BlockDescriptor::admitted(id, bytes, &entries, None)
                .map_err(StoreError::MalformedRoot)?;
        if let Some((patch_id, locators)) = declared_patch {
            // Prove the declared patch from the bytes in hand, or from disk
            // when the caller supplied none — either way the receipt is
            // earned only after the joint bijection law holds.
            let (_, declared_digest) = crate::header_partition_and_digest(bytes);
            let owned;
            let proof_bytes: &[u8] = match patch_bytes {
                Some(bytes) => {
                    prove_block_patch(
                        self.k_oid.expose(),
                        self.namespace,
                        self.decode_resolver(),
                        patch_id,
                        bytes,
                        &locators,
                        &entries,
                        declared_digest,
                    )?;
                    bytes
                }
                None => {
                    let (bytes, proof) = self
                        .read_hosted_patch(cx, patch_id, &locators, &entries, declared_digest)
                        .await
                        .map_err(|error| StoreError::BlockPatchLoad {
                            at,
                            error: Box::new(error),
                        })?;
                    proof?;
                    owned = bytes;
                    &owned
                }
            };
            // The joint digest law (V5) at the standalone-admission seam too:
            // the receipt must not be earned by a block whose declared digest
            // disowns the rows it hosts. Partition agreement is a root-side
            // law — no root is in hand here.
            descriptor.properties = Some(
                crate::root::descriptor::extent(patch_id, proof_bytes)
                    .map_err(StoreError::MalformedRoot)?,
            );
        }
        Ok((entries, descriptor))
    }

    /// [`BlockStore::put_root`], with admission memoised under `receipts`
    /// (fgdb-gieu).
    ///
    /// Full admission re-reads and re-decodes every named block from disk to
    /// prove three things: the bytes are the block the root means, the block
    /// spans exactly the range the root claims, and the whole history agrees
    /// on EId identity and lifecycle. For the live publish loop those proofs
    /// were already earned — at [`BlockStore::put_verified`] time for new
    /// blocks, or by an earlier call's disk fallback here — so a reference
    /// whose identity AND claimed range both match its receipt is admitted
    /// without I/O. A reference with no receipt, or whose claimed range
    /// contradicts its receipt, takes the full disk path (and earns a
    /// receipt), so a root that lies about a range is refused by exactly the
    /// check that always refused it, and a fresh receipts value degrades to
    /// one full admission rather than to weaker checking.
    ///
    /// The edge-history law is not weakened either, only accumulated: the
    /// receipts' validator has observed every receipted block's entries once,
    /// and blocks are immutable, so re-observing them per publication proves
    /// nothing the retained state does not already prove. Restated statements
    /// (a tombstone repeating its birth) pass the validator identically on
    /// both paths.
    pub async fn put_root_verified(
        &self,
        cx: &CommitCx,
        root: &crate::root::PartitionRoot,
        receipts: &mut PublishReceipts,
    ) -> Result<PartitionRootVersion, StoreError> {
        let verified = self.verify_root(cx, root, receipts).await?;
        self.put_segments(cx, &verified.segments, &verified.index_segments)
            .await?;
        let published = self
            .put_object_with_steps(
                StoredObjectKind::Root,
                cx,
                &verified.bytes,
                None,
                || {},
                || {},
            )
            .await
            .map(PartitionRootVersion)?;
        receipts.root_memo = Some(verified.memo);
        Ok(published)
    }

    /// Run every root-scope admission check [`Self::put_root_verified`] runs,
    /// without writing anything. The result can be published only through
    /// [`Self::publish_root_and_manifest`], and the verification memo reaches
    /// the receipts only after that publication succeeds.
    pub async fn verify_root(
        &self,
        cx: &CommitCx,
        root: &crate::root::PartitionRoot,
        receipts: &mut PublishReceipts,
    ) -> Result<VerifiedRoot, StoreError> {
        // Resume after the prefix this handle already verified, if this root
        // extends it exactly; otherwise verify from the first reference.
        let identity = self.root_identity_domain();
        let memo = receipts.root_memo.take().filter(|memo| {
            memo.partition == root.partition
                && memo
                    .binding
                    .as_ref()
                    .is_some_and(|binding| binding.identity == identity)
                && root.blocks.starts_with(&memo.blocks)
                && root.vertex_patches.starts_with(&memo.patches)
        });
        let mut memo = memo.unwrap_or_default();
        memo.partition = root.partition;
        // The memo's segments and index segments chunk the prefix it just
        // proved this root extends, so only those this root newly fills are
        // sealed and hashed (fgdb-d5vo4, fgdb-5gzaa).
        crate::root::validate_root(root).map_err(StoreError::MalformedRoot)?;
        let carried = (memo.blocks.len(), memo.patches.len());
        memo.blocks.extend_from_slice(&root.blocks[carried.0..]);
        memo.patches
            .extend_from_slice(&root.vertex_patches[carried.1..]);
        self.verify_root_suffix(cx, &mut memo, carried, receipts)
            .await?;
        self.finish_verified_root(root.graph, root.branch, root.published_at, carried, memo)
    }

    /// Verify an append to the exact root these receipts last published or
    /// admitted from a published slot. The memo owns the unchanged reference
    /// vectors; only the supplied suffix is copied and checked, including its
    /// boundary with each carried list. Encoding uses the same canonical V5
    /// encoder as [`Self::verify_root`].
    ///
    /// `Ok(None)` leaves the receipts unchanged: the basis, coordinate, counts
    /// or publication did not match a current memo, and the caller must supply
    /// a complete root to [`Self::verify_root`]. An eligible append takes the
    /// memo, which is restored only after durable publication. Dropping the
    /// result or refusing any check cannot make an unpublished suffix eligible.
    pub async fn verify_root_append(
        &self,
        cx: &CommitCx,
        append: RootAppend<'_>,
        receipts: &mut PublishReceipts,
    ) -> Result<Option<VerifiedRoot>, StoreError> {
        let identity = self.root_identity_domain();
        let eligible = receipts.root_memo.as_ref().is_some_and(|memo| {
            memo.partition == append.partition
                && memo.blocks.len() == append.carried_blocks
                && memo.patches.len() == append.carried_patches
                && memo.binding.as_ref().is_some_and(|binding| {
                    binding.identity == identity
                        && binding.root == append.basis
                        && binding.graph == append.graph
                        && binding.branch == append.branch
                        && binding.published_at <= append.published_at
                })
        });
        if !eligible {
            return Ok(None);
        }
        let mut memo = receipts.root_memo.take().expect("eligible memo");
        let carried = (memo.blocks.len(), memo.patches.len());
        // Refuse an excessive append before copying it into the memo. Counts
        // are checked again by the shared encoder with the structural laws.
        let declared =
            u32::try_from(carried.0.saturating_add(append.blocks.len())).unwrap_or(u32::MAX);
        if declared > crate::root::MAX_ROOT_BLOCKS {
            return Err(StoreError::MalformedRoot(
                crate::root::RootError::ImplausibleBlockCount { declared },
            ));
        }
        let declared = u32::try_from(carried.1.saturating_add(append.vertex_patches.len()))
            .unwrap_or(u32::MAX);
        if declared > crate::root::MAX_ROOT_PATCHES {
            return Err(StoreError::MalformedRoot(
                crate::root::RootError::ImplausiblePatchCount { declared },
            ));
        }
        memo.blocks.extend_from_slice(append.blocks);
        memo.patches.extend_from_slice(append.vertex_patches);
        crate::root::validate_root_suffix(
            crate::root::PartitionRootRef {
                graph: append.graph,
                branch: append.branch,
                partition: append.partition,
                published_at: append.published_at,
                blocks: &memo.blocks,
                vertex_patches: &memo.patches,
            },
            carried,
        )
        .map_err(StoreError::MalformedRoot)?;
        self.verify_root_suffix(cx, &mut memo, carried, receipts)
            .await?;
        self.finish_verified_root(
            append.graph,
            append.branch,
            append.published_at,
            carried,
            memo,
        )
        .map(Some)
    }

    /// Both entry points use identical span, history and chain admission. A
    /// durable object receipt can skip a read, never its root-order chain law.
    async fn verify_root_suffix(
        &self,
        cx: &CommitCx,
        memo: &mut RootMemo,
        carried: (usize, usize),
        receipts: &mut PublishReceipts,
    ) -> Result<(), StoreError> {
        for (at, reference) in memo.blocks.iter().enumerate().skip(carried.0) {
            cx.checkpoint().map_err(|_| {
                StoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "root admission interrupted",
                ))
            })?;
            let receipted = receipts.spans.get(&reference.block_id)
                == Some(&(reference.first_seq, reference.last_seq))
                && receipts.block_descriptors.contains_key(&reference.block_id);
            let (family, predecessor) = if receipted {
                *receipts
                    .chains
                    .get(&reference.block_id)
                    .expect("every span receipt records its chain fields in the same insertion")
            } else {
                let read = self
                    .resolve_root_block_observed(cx, at, memo.partition, reference, &mut |_| {
                        Ok::<(), StoreError>(())
                    })
                    .await?;
                let descriptor = crate::root::descriptor::BlockDescriptor::admitted(
                    reference.block_id,
                    &read.bytes,
                    &read.resolved.0,
                    read.property_patch
                        .as_ref()
                        .map(|(id, bytes)| (*id, bytes.as_slice())),
                )
                .map_err(StoreError::MalformedRoot)?;
                let (entries, _props, predecessor) = read.resolved;
                receipts
                    .validator
                    .observe_block(at, &entries)
                    .map_err(StoreError::MalformedRoot)?;
                let family = entries.first().map(|entry| (entry.src, entry.relation));
                // `resolve_root_block` proved the actual span equals the claim.
                receipts.spans.insert(
                    reference.block_id,
                    (reference.first_seq, reference.last_seq),
                );
                receipts
                    .chains
                    .insert(reference.block_id, (family, predecessor));
                receipts
                    .block_descriptors
                    .insert(reference.block_id, descriptor);
                (family, predecessor)
            };
            // THE CHAIN LAW (V6) holds on the memoised path too: receipts
            // prove a block admissible, never that a root ORDERS it lawfully.
            if let Some(family) = family {
                let expected = memo.chain_heads.get(&family).copied();
                if predecessor.map(|link| link.0) != expected {
                    return Err(StoreError::MalformedRoot(
                        crate::root::RootError::BlockChainMismatch {
                            at,
                            declared: predecessor.map(|link| link.0),
                            expected,
                        },
                    ));
                }
                memo.chain_heads.insert(family, reference.block_id);
            }
            memo.descriptors.blocks.push(
                *receipts
                    .block_descriptors
                    .get(&reference.block_id)
                    .expect("successful admission records descriptor"),
            );
        }
        for (at, reference) in memo.patches.iter().enumerate().skip(carried.1) {
            cx.checkpoint().map_err(|_| {
                StoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "root admission interrupted",
                ))
            })?;
            if receipts.patch_spans.get(&reference.patch_id)
                != Some(&(reference.first_seq, reference.last_seq))
                || !receipts.patch_descriptors.contains_key(&reference.patch_id)
            {
                let (rows, bytes) = self
                    .resolve_root_patch_observed(cx, at, reference, &mut |_| {
                        Ok::<(), StoreError>(())
                    })
                    .await?;
                receipts
                    .vertex_validator
                    .observe_patch(at, &rows)
                    .map_err(StoreError::MalformedRoot)?;
                // `resolve_root_patch` proved the actual span equals the claim.
                receipts.patch_spans.insert(
                    reference.patch_id,
                    (reference.first_seq, reference.last_seq),
                );
                receipts.patch_descriptors.insert(
                    reference.patch_id,
                    crate::root::descriptor::PatchDescriptor::admitted(
                        reference.patch_id,
                        &bytes,
                        &rows,
                    )
                    .map_err(StoreError::MalformedRoot)?,
                );
            }
            memo.descriptors.patches.push(
                *receipts
                    .patch_descriptors
                    .get(&reference.patch_id)
                    .expect("successful admission records descriptor"),
            );
        }
        Ok(())
    }

    fn finish_verified_root(
        &self,
        graph: GraphId,
        branch: BranchId,
        published_at: CommitSeq,
        carried: (usize, usize),
        mut memo: RootMemo,
    ) -> Result<VerifiedRoot, StoreError> {
        let encoded = crate::root::encode_root_v6_append(
            crate::root::PartitionRootRef {
                graph,
                branch,
                partition: memo.partition,
                published_at,
                blocks: &memo.blocks,
                vertex_patches: &memo.patches,
            },
            carried,
            &memo.descriptors,
            (self.k_oid.expose(), self.namespace),
            &mut memo.segments,
        )
        .map_err(StoreError::MalformedRoot)?;
        let id =
            StoredObjectKind::Root.identity(self.k_oid.expose(), self.namespace, &encoded.bytes);
        let id = PartitionRootVersion(id);
        memo.binding = Some(self.root_binding(id, graph, branch, published_at));
        Ok(VerifiedRoot {
            id,
            bytes: encoded.bytes,
            embedded_base_root: None,
            segments: encoded.new_segments,
            index_segments: encoded.new_index_segments,
            memo,
        })
    }

    fn root_identity_domain(&self) -> ObjectId {
        // An opaque tag for this key and security namespace, not another
        // copy of key material and not a claim that a root exists on disk.
        StoredObjectKind::Root.identity(self.k_oid.expose(), self.namespace, &[])
    }

    fn root_binding(
        &self,
        root: PartitionRootVersion,
        graph: GraphId,
        branch: BranchId,
        published_at: CommitSeq,
    ) -> RootBinding {
        RootBinding {
            identity: self.root_identity_domain(),
            root,
            verified_root: root,
            graph,
            branch,
            published_at,
        }
    }

    /// Publish a verified root together with the manifest that names it: both
    /// inodes are staged and synced with their syncs in flight together, each
    /// one's durable bytes are read back, both are renamed, and one directory
    /// barrier makes both names durable. That is the protection the block
    /// batch gives its objects, in place of each object's own post-rename sync
    /// and directory barrier (fgdb-90i03). Neither object is reachable until
    /// the root slot names the manifest, which the caller publishes only after
    /// this returns, so publishing them together orders nothing wrongly.
    ///
    /// `records` builds the manifest from the root's identity. Returns the
    /// manifest identity and its encoded length.
    pub async fn publish_root_and_manifest(
        &self,
        cx: &CommitCx,
        root: VerifiedRoot,
        records: &[crate::manifest::ManifestRecord],
        receipts: &mut PublishReceipts,
    ) -> Result<(crate::manifest::ManifestVersion, usize), StoreError> {
        self.publish_root_and_manifest_with_reservations(cx, root, records, None, receipts)
            .await
    }

    /// Publish a verified root and preserve the selected database allocator
    /// reservation in the same immutable manifest and durability barrier.
    pub async fn publish_root_and_manifest_with_reservations(
        &self,
        cx: &CommitCx,
        root: VerifiedRoot,
        records: &[crate::manifest::ManifestRecord],
        identity_reservation: Option<crate::manifest::IdentityReservation>,
        receipts: &mut PublishReceipts,
    ) -> Result<(crate::manifest::ManifestVersion, usize), StoreError> {
        let manifest =
            crate::manifest::encode_manifest_with_reservations(records, identity_reservation)
                .map_err(StoreError::MalformedManifest)?;
        let manifest_id =
            StoredObjectKind::Manifest.identity(self.k_oid.expose(), self.namespace, &manifest);
        let VerifiedRoot {
            id,
            bytes,
            embedded_base_root,
            segments,
            index_segments,
            memo,
        } = root;
        let mut batch = self.publication_batch(cx, receipts, None)?;
        // A root's new segments and index segments ride its batch, staged
        // before it: nothing names them until the root slot names this
        // manifest.
        for (kind, objects) in [
            (StoredObjectKind::Segment, &segments),
            (StoredObjectKind::IndexSegment, &index_segments),
        ] {
            for (segment_id, segment) in objects {
                batch.put_object(cx, kind, *segment_id, segment).await?;
            }
        }
        // A bulk commit fills about 16 segments. One pack makes them one
        // inode sync instead of one each, and one file an open reads instead
        // of one per 256 references (2,905 files on a web-google root). The
        // root and manifest stay loose, where slot recovery and the damage
        // tooling address them by path.
        if segments.len() + index_segments.len() >= ROOT_SEGMENT_PACK_MIN {
            batch.flush_as_pack(cx).await?;
        }
        if let Some((base_id, base_bytes)) = &embedded_base_root {
            batch
                .put_object(cx, StoredObjectKind::Root, *base_id, base_bytes)
                .await?;
        }
        batch
            .put_object(cx, StoredObjectKind::Root, id.0, &bytes)
            .await?;
        batch
            .put_object(cx, StoredObjectKind::Manifest, manifest_id, &manifest)
            .await?;
        batch.finish(cx).await?;
        receipts.root_memo = Some(memo);
        if let Some((base_id, _)) = embedded_base_root {
            self.note_root_run_presence(PartitionRootVersion(base_id), false);
        }
        self.note_root_run_presence(
            id,
            bytes.len() >= 6
                && crate::root::runs::is_run_root_format(u16::from_be_bytes([bytes[4], bytes[5]])),
        );
        Ok((
            crate::manifest::ManifestVersion(manifest_id),
            manifest.len(),
        ))
    }

    /// Wrap an admitted base root in a V7/V8 run-membership envelope before
    /// publishing it with [`Self::publish_root_and_manifest`]. Returns the
    /// embedded base [`PartitionRootVersion`] that owns the Tier-D membership.
    pub fn attach_runs_to_verified_root(
        &self,
        root: &mut VerifiedRoot,
        runs: &[crate::root::runs::AdjRunRef],
    ) -> Result<PartitionRootVersion, StoreError> {
        let base_root = root.id;
        let wrapped =
            crate::root::runs::encode_root_runs_with_source(&root.bytes, base_root.0, runs)
                .map_err(StoreError::MalformedRoot)?;
        let id = StoredObjectKind::Root.identity(self.k_oid.expose(), self.namespace, &wrapped);
        let id = PartitionRootVersion(id);
        let base_bytes = core::mem::replace(&mut root.bytes, wrapped);
        root.embedded_base_root = Some((base_root.0, base_bytes));
        root.id = id;
        if let Some(binding) = &mut root.memo.binding {
            binding.root = id;
            // This envelope contains the exact bytes whose descriptors
            // were verified above.
            binding.verified_root = id;
        }
        Ok(base_root)
    }

    /// Load the partition root named by `id`, using the root format's exact byte
    /// ceiling and root-specific identity verifier before structural decoding.
    /// A V4 or V5 root's segments (a V5 root's index segments first) are read,
    /// authenticated and flattened back into the one
    /// [`crate::root::PartitionRoot`] every reader sees.
    pub async fn get_root(
        &self,
        cx: &impl StorageReadCx,
        id: PartitionRootVersion,
    ) -> Result<crate::root::PartitionRoot, StoreError> {
        self.get_root_with_byte_limit(cx, id, crate::root::MAX_ROOT_READ_BYTES)
            .await
    }

    /// Reopen a whole partition: the root, every block, and every vertex
    /// patch it names.
    ///
    /// **THIS IS THE PAYOFF OF EVERYTHING ABOVE.** No commit stream is replayed and
    /// no writer runs: a root identity, a directory, and the two checks that make a
    /// content-addressed store trustworthy — the bytes are the object asked for, and
    /// each block and patch spans what the root claimed about it.
    #[allow(clippy::type_complexity)]
    pub async fn reopen(
        &self,
        cx: &impl StorageReadCx,
        id: PartitionRootVersion,
    ) -> Result<
        (
            crate::root::PartitionRoot,
            Vec<Vec<crate::AdjacencyEntry>>,
            Vec<Option<BlockProps>>,
            Vec<VertexPatchRows>,
        ),
        StoreError,
    > {
        let root = self.get_root(cx, id).await?;
        let resolved = self.resolve_root_blocks(cx, &root).await?;
        let mut blocks = Vec::with_capacity(resolved.len());
        let mut block_props = Vec::with_capacity(resolved.len());
        for (entries, props) in resolved {
            blocks.push(entries);
            block_props.push(props);
        }
        let patches = self.read_all_root_patches(cx, &root).await?.patches;
        Ok((root, blocks, block_props, patches))
    }

    /// Reopen a whole partition while deriving current-count inputs from the
    /// same admitted histories. The callback borrows only live vertex labels
    /// and edge relations at the root's own publication frontier.
    ///
    /// Edge history is dropped before vertex admission starts, preserving
    /// `reopen`'s two-phase memory bound. No writer, copied history, sorting,
    /// sealed payload retention, or second object read is needed.
    ///
    /// The initial and final work events fence even an empty pass; every
    /// examined statement/head also emits work before its visibility test.
    /// Events are provisional until this entire call succeeds. A caller must
    /// discard its accumulated summary if admission or the callback fails.
    #[allow(clippy::type_complexity)]
    pub async fn reopen_counted<E: From<StoreError>>(
        &self,
        cx: &impl StorageReadCx,
        id: PartitionRootVersion,
        mut visit: impl FnMut(AdmittedCountEvent<'_>) -> Result<(), E>,
    ) -> Result<
        (
            crate::root::PartitionRoot,
            Vec<Vec<crate::AdjacencyEntry>>,
            Vec<Option<BlockProps>>,
            Vec<VertexPatchRows>,
        ),
        E,
    > {
        visit(AdmittedCountEvent::Work)?;
        let root = self.get_root(cx, id).await?;
        let resolved = {
            let mut walk = RootWalk::default();
            let resolved = self
                .inspect_root_blocks_observed(
                    cx,
                    &root,
                    |_, _, read| Some(decoded_block(read)),
                    &mut |_| Ok::<(), E>(()),
                    OPEN_READS_IN_FLIGHT,
                    &mut walk,
                )
                .await?;
            walk.visit_current_edges(root.published_at, &mut visit)?;
            resolved
        };
        let mut blocks = Vec::with_capacity(resolved.len());
        let mut block_props = Vec::with_capacity(resolved.len());
        for (entries, props) in resolved {
            blocks.push(entries);
            block_props.push(props);
        }
        let patches = {
            let RetainedVertexHistory {
                patches,
                statements,
            } = self.read_all_root_patches(cx, &root).await?;
            visit_current_vertices(
                statements
                    .values()
                    .map(|&(patch, row)| &patches[patch][row]),
                root.published_at,
                &mut visit,
            )?;
            patches
        };
        visit(AdmittedCountEvent::Work)?;
        Ok((root, blocks, block_props, patches))
    }

    /// [`BlockStore::reopen`], also returning the sealed bytes a retained
    /// writer needs, taken from the same identity-verified reads. A caller that
    /// rebuilds a writer from a reopened partition must not read and verify
    /// every block and patch a second time to get bytes it already had. The
    /// same holds for the walk's admission state, returned as a
    /// [`RootAdmission`].
    pub async fn reopen_sealed(
        &self,
        cx: &impl StorageReadCx,
        id: PartitionRootVersion,
    ) -> Result<ReopenedPartition, StoreError> {
        let (root, mut segments) = self
            .get_root_and_segments(cx, id, crate::root::MAX_ROOT_READ_BYTES)
            .await?;
        let mut walk = RootWalk {
            latest_edges: Some(crate::root::LatestEdgeRows::default()),
            ..RootWalk::default()
        };
        let read = self
            .inspect_root_blocks_observed(
                cx,
                &root,
                |_, reference, read| Some((*reference, read)),
                &mut |_| Ok::<(), StoreError>(()),
                OPEN_READS_IN_FLIGHT,
                &mut walk,
            )
            .await?;
        let mut blocks = Vec::with_capacity(read.len());
        let mut block_props = Vec::with_capacity(read.len());
        let mut sealed_blocks = Vec::with_capacity(read.len());
        let mut chains = Vec::with_capacity(read.len());
        let mut property_patches = std::collections::BTreeSet::new();
        let mut descriptors = crate::root::descriptor::RootDescriptors::default();
        for (reference, read) in read {
            descriptors.blocks.push(
                crate::root::descriptor::BlockDescriptor::admitted(
                    reference.block_id,
                    &read.bytes,
                    &read.resolved.0,
                    read.property_patch
                        .as_ref()
                        .map(|(id, bytes)| (*id, bytes.as_slice())),
                )
                .map_err(StoreError::MalformedRoot)?,
            );
            let property_patch = read.property_patch.map(|(patch_id, bytes)| {
                property_patches.insert(patch_id);
                crate::writer::SealedPropertyPatch {
                    patch_id,
                    bytes: bytes.into(),
                }
            });
            sealed_blocks.push(crate::writer::SealedBlock {
                block_id: reference.block_id,
                bytes: read.bytes.into(),
                first_seq: reference.first_seq,
                last_seq: reference.last_seq,
                property_patch,
            });
            let (entries, props, predecessor) = read.resolved;
            chains.push((
                entries.first().map(|entry| (entry.src, entry.relation)),
                predecessor,
            ));
            blocks.push(entries);
            block_props.push(props);
        }
        let read = self
            .inspect_root_patches_observed(
                cx,
                &root,
                |_, reference, read| Some((*reference, read)),
                &mut |_| Ok::<(), StoreError>(()),
                OPEN_READS_IN_FLIGHT,
                |_, rows, _| walk.vertex_history.observe_published_patch(rows),
            )
            .await?;
        let mut patches = Vec::with_capacity(read.len());
        let mut sealed_patches = Vec::with_capacity(read.len());
        for (reference, (rows, bytes)) in read {
            descriptors.patches.push(
                crate::root::descriptor::PatchDescriptor::admitted(
                    reference.patch_id,
                    &bytes,
                    &rows,
                )
                .map_err(StoreError::MalformedRoot)?,
            );
            sealed_patches.push(crate::writer::SealedPatch {
                patch_id: reference.patch_id,
                bytes: bytes.into(),
                first_seq: reference.first_seq,
                last_seq: reference.last_seq,
            });
            patches.push(rows);
        }
        if segments
            .descriptors
            .take()
            .is_some_and(|published| published != descriptors)
        {
            return Err(StoreError::MalformedRoot(
                crate::root::RootError::InvalidDescriptor,
            ));
        }
        let admission = RootAdmission {
            partition: root.partition,
            binding: self.root_binding(id, root.graph, root.branch, root.published_at),
            blocks: root.blocks.clone(),
            chains,
            patches: root.vertex_patches.clone(),
            property_patches,
            walk,
            segments,
            descriptors,
        };
        Ok(ReopenedPartition {
            root,
            blocks,
            block_props,
            patches,
            sealed_blocks,
            sealed_patches,
            admission,
        })
    }

    /// Admit a stored root against every named block and patch without
    /// retaining the decoded partition.
    pub async fn admit_root(
        &self,
        cx: &impl StorageReadCx,
        id: PartitionRootVersion,
    ) -> Result<AdmittedPartitionRoot<'_, V>, StoreError> {
        let root = self.get_root(cx, id).await?;
        self.inspect_root_blocks(cx, &root, |_, _| false).await?;
        self.inspect_root_patches(cx, &root, |_, _| false).await?;
        Ok(AdmittedPartitionRoot {
            store: self,
            root_id: id,
            root,
        })
    }

    /// Reopen a partition for one snapshot while minting a reusable admission
    /// token for later selective reads.
    ///
    /// A fresh root cannot skip I/O on the strength of its own unproved ranges,
    /// so this first call reads and verifies every named block. It retains only
    /// blocks that can affect `as_of`; the returned token makes later calls to
    /// [`AdmittedPartitionRoot::resolve_blocks_at`] genuinely selective.
    #[allow(clippy::type_complexity)]
    pub async fn reopen_at(
        &self,
        cx: &impl StorageReadCx,
        id: PartitionRootVersion,
        as_of: CommitSeq,
    ) -> Result<
        (
            AdmittedPartitionRoot<'_, V>,
            Vec<Vec<crate::AdjacencyEntry>>,
            Vec<VertexPatchRows>,
        ),
        StoreError,
    > {
        let root = self.get_root(cx, id).await?;
        let visible = crate::root::blocks_visible_at(&root, as_of);
        let mut visible = visible.into_iter().peekable();
        let blocks: Vec<Vec<crate::AdjacencyEntry>> = self
            .inspect_root_blocks(cx, &root, |at, _| {
                if visible.peek() != Some(&at) {
                    return false;
                }
                visible.next();
                true
            })
            .await?
            .into_iter()
            .map(|(entries, _)| entries)
            .collect();
        debug_assert!(visible.next().is_none());
        let visible_patches = crate::root::patches_visible_at(&root, as_of);
        let mut visible_patches = visible_patches.into_iter().peekable();
        let patches = self
            .inspect_root_patches(cx, &root, |at, _| {
                if visible_patches.peek() != Some(&at) {
                    return false;
                }
                visible_patches.next();
                true
            })
            .await?;
        debug_assert!(visible_patches.next().is_none());
        let admitted = AdmittedPartitionRoot {
            store: self,
            root_id: id,
            root,
        };
        Ok((admitted, blocks, patches))
    }

    /// Does this store hold the block named by `id`?
    ///
    /// **IT VERIFIES, IT DOES NOT JUST STAT.** A path check would answer "yes" for
    /// a file this store cannot actually serve — most visibly when two stores under
    /// different keys share a directory, where one key's block sits at a path the
    /// other would never resolve. A `contains` that can disagree with `get` is a
    /// trap: every caller that guards a `get` with it would be told the block is
    /// there and then handed a refusal.
    ///
    /// Found by a law about two keys sharing a directory, which failed against the
    /// stat-only version. Reading the file to answer is the cost of the answer
    /// being true, and this crate is never optimized (§15).
    pub async fn contains(&self, cx: &impl StorageReadCx, id: DeltaBlockVersion) -> bool {
        self.get_bytes(cx, id).await.is_ok()
    }
}

/// One root-named block, fully admitted: its decoded entries, its hosted
/// property column, and its declared predecessor link (V6, fgdb-4391).
type ResolvedBlock = (
    Vec<crate::AdjacencyEntry>,
    Option<BlockProps>,
    Option<DeltaBlockVersion>,
);

/// One root-named block exactly as admission read it: the proven decode, the
/// identity-verified bytes, and its hosted property patch's id and bytes.
struct ReadRootBlock {
    resolved: ResolvedBlock,
    bytes: Vec<u8>,
    property_patch: Option<(ObjectId, Vec<u8>)>,
}

fn decoded_block(read: ReadRootBlock) -> (Vec<crate::AdjacencyEntry>, Option<BlockProps>) {
    let (entries, props, _) = read.resolved;
    (entries, props)
}

/// A whole partition reopened from one verified read of every object: the
/// decoded state [`BlockStore::reopen`] returns, plus the sealed bytes a
/// retained [`crate::writer::BlockWriter`] holds, in root order.
pub struct ReopenedPartition {
    pub root: crate::root::PartitionRoot,
    pub blocks: Vec<Vec<crate::AdjacencyEntry>>,
    pub block_props: Vec<Option<BlockProps>>,
    pub patches: Vec<VertexPatchRows>,
    pub sealed_blocks: Vec<crate::writer::SealedBlock>,
    pub sealed_patches: Vec<crate::writer::SealedPatch>,
    pub admission: RootAdmission,
}

/// Each version points to its last admitted (patch, row) in publication order.
struct RetainedVertexHistory {
    patches: Vec<VertexPatchRows>,
    statements: BTreeMap<(fgdb_types::VId, CommitSeq), (usize, usize)>,
}

/// The cross-object state one root walk accumulates beside the objects it
/// keeps: the edge-history and chain-law state after the last block, and the
/// vertex-history state after the last patch.
#[derive(Debug, Default)]
struct RootWalk {
    history: crate::root::EdgeHistoryValidator,
    /// Only writable reopen needs the latest row coordinates. Admission still
    /// proves every statement, including those no longer visible at the root.
    latest_edges: Option<crate::root::LatestEdgeRows>,
    chain_heads: BTreeMap<(fgdb_types::VId, fgdb_delta_types::RelationId), ObjectId>,
    vertex_history: crate::root::VertexHistoryValidator,
}

/// Borrowed inputs for a bounded current-cut cardinality summary.
///
/// These events grant no durability or query authority. They are valid only
/// for the exact root whose complete admission succeeded, and never substitute
/// for admission of the underlying objects.
#[derive(Clone, Copy, Debug)]
pub enum AdmittedCountEvent<'a> {
    /// A cancellation/work boundary, including for a retired statement.
    Work,
    /// The labels of one live vertex at the admitted root's frontier.
    Vertex(&'a [fgdb_delta_types::LabelId]),
    /// One live edge at the admitted root's frontier. A self-loop binds one
    /// orientation in an undirected scan; every other edge binds two.
    Edge {
        relation: fgdb_delta_types::RelationId,
        self_loop: bool,
    },
}

impl RootWalk {
    fn visit_current_edges<E>(
        &self,
        frontier: CommitSeq,
        visit: &mut impl FnMut(AdmittedCountEvent<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        for entry in self.history.latest_statements() {
            visit(AdmittedCountEvent::Work)?;
            if entry.visible_at(frontier) {
                visit(AdmittedCountEvent::Edge {
                    relation: entry.relation,
                    self_loop: entry.src == entry.dst,
                })?;
            }
        }
        Ok(())
    }
}

fn visit_current_vertices<'a, E>(
    statements: impl Iterator<Item = &'a crate::vertex::VertexRow>,
    frontier: CommitSeq,
    visit: &mut impl FnMut(AdmittedCountEvent<'_>) -> Result<(), E>,
) -> Result<(), E> {
    for row in statements {
        visit(AdmittedCountEvent::Work)?;
        if row.visible_at(frontier) {
            visit(AdmittedCountEvent::Vertex(&row.labels))?;
        }
    }
    Ok(())
}

/// What [`BlockStore::reopen_sealed`] proved about one root, besides the
/// objects it returned. For each named block: its identity, claimed span and
/// chain fields. For each named vertex patch: its identity and claimed span.
/// Also the hosted edge-property patches, the history validators after the
/// whole root, and the root's proven V4 segments.
///
/// This is admission only. It says nothing about durability, so it grants
/// nothing until [`PublishReceipts::for_published_root`] is called on it.
#[derive(Debug)]
pub struct RootAdmission {
    partition: u64,
    /// The stored identity is retained verbatim: a reopened V3 or V4 root
    /// must not be silently rebound to its re-encoding as V5.
    binding: RootBinding,
    blocks: Vec<crate::root::BlockRef>,
    /// Parallel to `blocks`: each block's descriptor family and declared
    /// predecessor.
    #[allow(clippy::type_complexity)]
    chains: Vec<(
        Option<(fgdb_types::VId, fgdb_delta_types::RelationId)>,
        Option<DeltaBlockVersion>,
    )>,
    patches: Vec<crate::root::PatchRef>,
    property_patches: std::collections::BTreeSet<ObjectId>,
    walk: RootWalk,
    segments: crate::root::SegmentCache,
    descriptors: crate::root::descriptor::RootDescriptors,
}

impl RootAdmission {
    /// Visit count inputs at this admission's immutable publication frontier.
    /// Histories are borrowed directly; labels, properties, and older edge
    /// statements are neither cloned nor sorted. Work is reported before each
    /// examined row/head and at both ends, including for an empty root.
    /// A refused visit leaves the admission unchanged and publishes no summary.
    pub fn visit_current_counts<E>(
        &self,
        mut visit: impl FnMut(AdmittedCountEvent<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        visit(AdmittedCountEvent::Work)?;
        self.walk
            .visit_current_edges(self.binding.published_at, &mut visit)?;
        visit_current_vertices(
            self.walk.vertex_history.statements(),
            self.binding.published_at,
            &mut visit,
        )?;
        visit(AdmittedCountEvent::Work)
    }

    /// The canonical edge history this walk admitted: one row per content
    /// statement, keyed `(eid, created_at)`, exactly the collapse of the
    /// root's blocks in order. A writable open builds its writer from it
    /// instead of validating every block a second time (fgdb-e8gr4). Built
    /// on each call from the walk's per-EId chains (fgdb-2n2a2).
    pub fn edge_statements(
        &self,
    ) -> std::collections::BTreeMap<(fgdb_types::EId, CommitSeq), crate::AdjacencyEntry> {
        self.walk.history.statements()
    }

    /// The immutable coordinates this admission proved. The writer constructor
    /// takes its frontier here rather than accepting an unrelated caller cut.
    pub(crate) fn coordinates(&self) -> (GraphId, BranchId, u64, CommitSeq) {
        (
            self.binding.graph,
            self.binding.branch,
            self.partition,
            self.binding.published_at,
        )
    }

    pub(crate) fn live_vertices(&self) -> Vec<crate::root::AdmittedVertexRow> {
        self.walk
            .vertex_history
            .live_statements(self.binding.published_at)
            .cloned()
            .collect()
    }

    pub(crate) fn edge_identities(&self) -> impl ExactSizeIterator<Item = fgdb_types::EId> + '_ {
        self.walk.history.identities()
    }

    pub(crate) fn vertex_identities(&self) -> impl Iterator<Item = fgdb_types::VId> + '_ {
        self.walk.vertex_history.identities()
    }

    #[allow(clippy::type_complexity)]
    pub(crate) fn live_edges(
        &self,
        block_props: &[Option<BlockProps>],
    ) -> Result<
        Vec<(crate::AdjacencyEntry, crate::edge_props::EdgePropertyRow)>,
        crate::root::RootError,
    > {
        if block_props.len() != self.blocks.len() {
            return Err(crate::root::RootError::BlockPropsArity {
                blocks: self.blocks.len(),
                props: block_props.len(),
            });
        }
        self.walk
            .latest_edges
            .as_ref()
            .expect("a reopened root retains its latest row coordinates")
            .live_edges(&self.walk.history, block_props, self.binding.published_at)
    }
}

/// Durability-and-verification receipts for one live publish lineage
/// (fgdb-gieu): which block identities a [`BlockStore`] has already made
/// durable and admitted, plus the cross-block edge-history state those
/// admissions accumulated.
///
/// The receipt transfers no authority a caller could not earn on the slow
/// path. An identity enters the map in one of three ways:
/// - the store itself wrote the bytes durably ([`BlockStore::put_verified`]);
/// - the store read them back from disk ([`BlockStore::put_root_verified`]'s
///   fallback);
/// - a published root named them ([`Self::for_published_root`]).
///
/// In every case the entries passed the same identity, span, and edge-history
/// checks full admission runs. What a receipt buys is memoisation: the proof
/// already happened in this process over these immutable content-addressed
/// bytes, so re-deriving it from disk on every subsequent publication is
/// O(blocks) work per commit with no new information in it.
///
/// Scope it like the fold it accompanies: one receipts value per open
/// database session, dropped with the session. It is never persisted. A
/// fresh process seeds it from the root it opens ([`Self::for_published_root`]),
/// or starts empty and re-earns each proof from disk through the fallback
/// path on its first publication.
#[derive(Debug, Default)]
pub struct PublishReceipts {
    validator: crate::root::EdgeHistoryValidator,
    spans: BTreeMap<ObjectId, (CommitSeq, CommitSeq)>,
    /// Each receipted block's descriptor family and declared predecessor —
    /// recorded beside its span so the memoised publish path can still run
    /// the root-scope chain law (V6, fgdb-4391).
    #[allow(clippy::type_complexity)]
    chains: BTreeMap<
        ObjectId,
        (
            Option<(fgdb_types::VId, fgdb_delta_types::RelationId)>,
            Option<DeltaBlockVersion>,
        ),
    >,
    vertex_validator: crate::root::VertexHistoryValidator,
    patch_spans: BTreeMap<ObjectId, (CommitSeq, CommitSeq)>,
    block_descriptors: BTreeMap<ObjectId, crate::root::descriptor::BlockDescriptor>,
    patch_descriptors: BTreeMap<ObjectId, crate::root::descriptor::PatchDescriptor>,
    /// Edge-property patches this session made durable (fgdb-8y2jj). A later
    /// block hosting byte-identical property rows names the same patch; like a
    /// block or vertex-patch receipt, it is then a filesystem skip rather than
    /// a re-read, re-hash and re-sync. The block's own admission still proves
    /// the joint block/patch laws over the bytes the caller passes.
    property_patches: std::collections::BTreeSet<ObjectId>,
    /// The root-scope checks' state after the longest root prefix this handle
    /// has already verified (fgdb-d5vo4). A later root that extends that
    /// prefix, reference for reference (identities AND span claims), resumes
    /// from here instead of re-walking every block and patch on every commit.
    /// Taken on entry and stored back only after a successful publication, so
    /// any refusal falls back to full verification next time.
    root_memo: Option<RootMemo>,
}

/// A partition root that passed every root-scope admission check and has not
/// been written yet ([`BlockStore::verify_root`]).
#[derive(Debug)]
pub struct VerifiedRoot {
    id: PartitionRootVersion,
    bytes: Vec<u8>,
    /// Retained standalone base root when `bytes` wraps it in a V7/V8 run envelope.
    embedded_base_root: Option<(ObjectId, Vec<u8>)>,
    /// Full segments this root names that were never published before; they
    /// are written, before the root, in the same publication.
    segments: Vec<(ObjectId, Vec<u8>)>,
    /// The same for full index segments (fgdb-5gzaa).
    index_segments: Vec<(ObjectId, Vec<u8>)>,
    memo: RootMemo,
}

/// A proposed extension of one exact, already admitted partition root.
/// Membership slices contain only new references; the previous publication
/// supplies the prefix. A stale or mismatched basis takes the full-root path.
#[derive(Clone, Copy, Debug)]
pub struct RootAppend<'a> {
    pub basis: PartitionRootVersion,
    pub graph: GraphId,
    pub branch: BranchId,
    pub partition: u64,
    pub published_at: CommitSeq,
    pub carried_blocks: usize,
    pub carried_patches: usize,
    pub blocks: &'a [crate::root::BlockRef],
    pub vertex_patches: &'a [crate::root::PatchRef],
}

impl VerifiedRoot {
    /// The identity the root will be stored under.
    pub fn id(&self) -> PartitionRootVersion {
        self.id
    }
}

/// See [`PublishReceipts::root_memo`].
#[derive(Debug, Default)]
struct RootMemo {
    partition: u64,
    binding: Option<RootBinding>,
    blocks: Vec<crate::root::BlockRef>,
    chain_heads: BTreeMap<(fgdb_types::VId, fgdb_delta_types::RelationId), ObjectId>,
    patches: Vec<crate::root::PatchRef>,
    /// The full segments and index segments chunking the verified prefix.
    /// Valid exactly as long as the memo is: a root that does not extend the
    /// prefix drops both.
    segments: crate::root::SegmentCache,
    descriptors: crate::root::descriptor::RootDescriptors,
}

/// Exact publication provenance for the append fast path. The identity tag
/// binds both the key and security namespace; block/patch counts and partition
/// are carried by the enclosing memo.
#[derive(Clone, Copy, Debug)]
struct RootBinding {
    identity: ObjectId,
    root: PartitionRootVersion,
    // A caller may rebind the full memo, whose membership and descriptors
    // are checked again at reuse. That operation cannot confer this proof.
    verified_root: PartitionRootVersion,
    graph: GraphId,
    branch: BranchId,
    published_at: CommitSeq,
}

/// A copyable, in-process proof of admission for one authenticated root.
/// It contains no payload, descriptor copy, writer lease or query authority.
#[derive(Clone, Copy, Debug)]
pub struct BufferedRootAdmission {
    binding: RootBinding,
    partition: u64,
}

impl PublishReceipts {
    pub fn new() -> Self {
        Self::default()
    }

    /// Capture proof for the exact root earned by verification. A manually
    /// rebound root needs its own verification before it can be captured.
    pub fn buffered_root_admission(
        &self,
        root: PartitionRootVersion,
    ) -> Option<BufferedRootAdmission> {
        let memo = self.root_memo.as_ref()?;
        let binding = memo.binding?;
        (binding.root == root && binding.verified_root == root).then_some(BufferedRootAdmission {
            binding,
            partition: memo.partition,
        })
    }

    /// Advance the memoised root identity when an envelope wraps the exact
    /// base or predecessor root without altering block or vertex-patch lists.
    pub fn rebind_root_binding(
        &mut self,
        expected: PartitionRootVersion,
        replacement: PartitionRootVersion,
    ) {
        if let Some(memo) = &mut self.root_memo
            && let Some(binding) = &mut memo.binding
            && binding.root == expected
        {
            binding.root = replacement;
        }
    }

    /// Enumerate root segments and index segments, each with its level, only
    /// when this memo covers the caller's exact admitted partition
    /// membership. An absent or prefix-only memo refuses; neither can silently
    /// certify an incomplete scrub inventory. This lends identities for
    /// re-verification and mints no new durability receipts.
    pub fn root_segment_ids(
        &self,
        partition: u64,
        blocks: &[crate::root::BlockRef],
        patches: &[crate::root::PatchRef],
    ) -> Option<impl Iterator<Item = (ObjectId, crate::root_segment::SegmentLevel)> + '_> {
        self.root_memo
            .as_ref()
            .filter(|memo| {
                memo.partition == partition
                    && memo.blocks.as_slice() == blocks
                    && memo.patches.as_slice() == patches
            })
            .map(|memo| memo.segments.object_ids())
    }

    /// Receipts for every object a published root names, built from that
    /// root's full admission (fgdb-ibbuq; owner ruling 2026-10-06, "trust
    /// publication").
    ///
    /// The admission half is already proven: the reopen walk checked every
    /// identity, claimed span, chain link and history law that publication
    /// checks, over the bytes on disk. The durability half is what this step
    /// trusts, and only the caller can vouch for it: pass the admission of a
    /// root that the root slot selected. The publish protocol syncs every
    /// object a root names, then the root and its manifest, before the slot
    /// names them, so they were durable before the root became reachable.
    ///
    /// A directory copied without a sync breaks that premise. Its objects can
    /// still sit in the page cache only, and a commit that trusted them could
    /// publish a root over bytes a crash then loses. Such a copy must be
    /// adopted (every file and directory synced) before it is opened for
    /// writing.
    pub fn for_published_root(admission: RootAdmission) -> Self {
        let RootAdmission {
            partition,
            binding,
            blocks,
            chains,
            patches,
            property_patches,
            walk,
            segments,
            descriptors,
        } = admission;
        let RootWalk {
            history,
            chain_heads,
            vertex_history,
            latest_edges: _,
        } = walk;
        let mut spans = BTreeMap::new();
        let mut chain_fields = BTreeMap::new();
        for (reference, chain) in blocks.iter().zip(chains) {
            spans.insert(
                reference.block_id,
                (reference.first_seq, reference.last_seq),
            );
            chain_fields.insert(reference.block_id, chain);
        }
        let patch_spans = patches
            .iter()
            .map(|reference| {
                (
                    reference.patch_id,
                    (reference.first_seq, reference.last_seq),
                )
            })
            .collect();
        Self {
            validator: history,
            spans,
            chains: chain_fields,
            vertex_validator: vertex_history,
            patch_spans,
            block_descriptors: descriptors
                .blocks
                .iter()
                .map(|d| (d.block.object(), *d))
                .collect(),
            patch_descriptors: descriptors
                .patches
                .iter()
                .map(|d| (d.extent.object(), *d))
                .collect(),
            property_patches,
            root_memo: Some(RootMemo {
                partition,
                binding: Some(binding),
                blocks,
                chain_heads,
                patches,
                segments,
                descriptors,
            }),
        }
    }

    fn admit_block(
        &mut self,
        id: ObjectId,
        entries: &[crate::AdjacencyEntry],
        predecessor: Option<DeltaBlockVersion>,
        descriptor: crate::root::descriptor::BlockDescriptor,
    ) -> Result<(), StoreError> {
        self.validator
            .observe_block(self.spans.len(), entries)
            .map_err(StoreError::MalformedRoot)?;
        if let Some(span) = crate::root::span_of(entries) {
            self.spans.insert(id, span);
            self.block_descriptors.insert(id, descriptor);
            self.chains.insert(
                id,
                (
                    entries.first().map(|entry| (entry.src, entry.relation)),
                    predecessor,
                ),
            );
        }
        Ok(())
    }

    /// Is this identity already durable-and-admitted under these receipts?
    pub fn holds(&self, id: DeltaBlockVersion) -> bool {
        self.spans.contains_key(&id.0)
    }

    /// The vertex-patch counterpart of [`Self::holds`].
    /// Whether this session made the edge-property patch `id` durable.
    pub fn holds_property_patch(&self, id: ObjectId) -> bool {
        self.property_patches.contains(&id)
    }

    pub fn holds_patch(&self, id: VertexPatchVersion) -> bool {
        self.patch_spans.contains_key(&id.0)
    }

    /// How many leading block and vertex-patch references of `partition`'s
    /// last successfully published root this handle has verified. Every one of
    /// them holds a receipt. `(0, 0)` after open, before the first publication.
    pub fn verified_root_prefix(&self, partition: u64) -> (usize, usize) {
        self.root_memo
            .as_ref()
            .filter(|memo| memo.partition == partition)
            .map_or((0, 0), |memo| (memo.blocks.len(), memo.patches.len()))
    }
}

enum PendingAdmission {
    Block(
        ObjectId,
        Vec<crate::AdjacencyEntry>,
        Option<DeltaBlockVersion>,
        crate::root::descriptor::BlockDescriptor,
    ),
    Patch(
        ObjectId,
        VertexPatchRows,
        crate::root::descriptor::PatchDescriptor,
    ),
    PropertyPatch(ObjectId),
}

/// Exclusive, non-clone publication session. Dropping it discards all pending
/// receipts. Complete canonical inodes can remain, but a subsequent publisher
/// must re-establish their durability before admitting them.
pub struct BlockPublicationBatch<'a, V: Vfs> {
    store: &'a BlockStore<V>,
    receipts: &'a mut PublishReceipts,
    permit: ObjectPublicationPermit,
    objects: std::collections::BTreeSet<ObjectId>,
    /// Objects staged since the last flush, in staging order. Nothing is
    /// written until a flush decides between one pack and loose files.
    unflushed: Vec<(StoredObjectKind, ObjectId, Vec<u8>)>,
    unflushed_bytes: usize,
    /// Whether this batch published or reused a pack, whose name `finish`
    /// must make durable in the pack directory before receipts escape.
    packed: bool,
    pending: Vec<PendingAdmission>,
    crash_at: Option<BlockStoreCrashPoint>,
    failed: bool,
    /// Explicit, batch-local repair authority. It cannot escape into a
    /// subsequent ordinary publication or a cloned store.
    repair_data: bool,
}

impl<V: Vfs> BlockPublicationBatch<'_, V> {
    /// Stage `bytes`, whose identity under `kind` the caller already derived.
    async fn put_object(
        &mut self,
        cx: &CommitCx,
        kind: StoredObjectKind,
        id: ObjectId,
        bytes: &[u8],
    ) -> Result<(), StoreError> {
        if self.repair_data {
            publication_checkpoint(cx)?;
            if !kind.is_data() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "derived-data repair cannot publish metadata",
                )
                .into());
            }
        }
        if !self.objects.contains(&id) {
            let limit = kind.stored_limit();
            ensure_size_within_limit(u64::try_from(bytes.len()).unwrap_or(u64::MAX), limit)?;
            if self.unflushed_bytes + bytes.len() > pack::PACK_TARGET_BYTES {
                self.flush_staged(cx).await?;
            }
            self.unflushed_bytes += bytes.len();
            self.unflushed.push((kind, id, bytes.to_vec()));
            self.objects.insert(id);
        }
        Ok(())
    }

    /// The bytes of an object this batch staged but has not yet flushed: it
    /// has no canonical location until the flush publishes it.
    fn staged_bytes(&self, id: ObjectId) -> Option<Vec<u8>> {
        self.unflushed
            .iter()
            .find(|(_, staged, _)| *staged == id)
            .map(|(_, _, bytes)| bytes.clone())
    }

    /// Make every object staged so far canonical: as one pack when there are
    /// at least [`PACK_MIN_OBJECTS`], else as loose files whose inodes sync
    /// with every sync in flight at once. Either way the durable bytes are
    /// proven by a read-back before anything is named. The names become
    /// durable only at `finish`'s directory barrier, and receipts escape only
    /// after it. A failed or cancelled flush poisons this batch.
    pub async fn flush(&mut self, cx: &CommitCx) -> Result<(), StoreError> {
        self.check_live()?;
        self.failed = true;
        self.flush_staged(cx).await?;
        self.failed = false;
        Ok(())
    }

    /// Publish everything staged so far as one pack, however few objects
    /// it is; the root publication packs a bulk commit's segments this way.
    async fn flush_as_pack(&mut self, cx: &CommitCx) -> Result<(), StoreError> {
        if self.repair_data {
            return self.flush(cx).await;
        }
        self.check_live()?;
        self.failed = true;
        let objects = std::mem::take(&mut self.unflushed);
        self.unflushed_bytes = 0;
        let objects = self.reuse_packed(cx, objects, true).await?;
        if !objects.is_empty() {
            self.flush_pack(cx, &objects).await?;
        }
        self.failed = false;
        Ok(())
    }

    async fn flush_staged(&mut self, cx: &CommitCx) -> Result<(), StoreError> {
        let objects = std::mem::take(&mut self.unflushed);
        self.unflushed_bytes = 0;
        // Keep the original publication unit after removing duplicates. A
        // packed batch can become a small pack, while a loose batch keeps its
        // existing canonical-file verification and refusal behavior.
        let packed = !self.repair_data && objects.len() >= PACK_MIN_OBJECTS;
        let objects = if self.repair_data {
            objects
        } else {
            self.reuse_packed(cx, objects, packed).await?
        };
        if packed {
            return if objects.is_empty() {
                Ok(())
            } else {
                self.flush_pack(cx, &objects).await
            };
        }
        for chunk in objects.chunks(BATCH_SYNCS_IN_FLIGHT) {
            let mut staged = Vec::with_capacity(chunk.len());
            for (slot, (kind, id, bytes)) in chunk.iter().enumerate() {
                staged.push(
                    self.store
                        .stage_object_under_permit(
                            *kind,
                            cx,
                            *id,
                            bytes,
                            slot,
                            self.repair_data,
                            &self.permit,
                        )
                        .await?,
                );
            }
            self.flush_loose(cx, staged).await?;
        }
        Ok(())
    }

    /// Reuse packed members only after proving their current physical bytes
    /// and re-establishing durability. Cached payloads and location tables are
    /// hints, not receipts. One bounded file read, sync and durable reread
    /// serves every offered member of a candidate pack.
    ///
    /// Existing whole-pack or loose publication targets keep their ordinary
    /// checks. Deduplication must not turn a refused damaged target into an
    /// implicit repair by choosing another layout. Other unusable copies may
    /// be bypassed by the newly offered bytes, as the existing copy-fallback
    /// reader already permits. Genuine collisions and I/O failures still fail.
    async fn reuse_packed(
        &mut self,
        cx: &CommitCx,
        objects: Vec<(StoredObjectKind, ObjectId, Vec<u8>)>,
        packed: bool,
    ) -> Result<Vec<(StoredObjectKind, ObjectId, Vec<u8>)>, StoreError> {
        let store = self.store;
        let candidates = store
            .packs
            .reuse_candidates(objects.iter().map(|(_, id, _)| *id));
        if candidates.is_empty() {
            return Ok(objects);
        }
        publication_checkpoint(cx)?;
        if packed {
            let entries: Vec<_> = objects
                .iter()
                .map(|(_, id, bytes)| (*id, bytes.as_slice()))
                .collect();
            let incumbent = store.packs.dir().join(pack::name_of(&entries));
            match cx
                .with_restriction_async(store.vfs.symlink_metadata(&incumbent))
                .await
            {
                // flush_pack performs the complete ordinary verification,
                // including its nonregular-path and damaged-byte refusals.
                Ok(_) => return Ok(objects),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        let mut reused = vec![false; objects.len()];
        for candidate in candidates {
            publication_checkpoint(cx)?;
            match cx
                .with_restriction_async(store.vfs.symlink_metadata(&candidate.path))
                .await
            {
                Ok(metadata) if metadata.file_type().is_file() => {}
                Ok(_) => continue,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            }
            let options = OpenOptions::new().read(true).write(true);
            let file = match cx
                .with_restriction_async(store.vfs.open(&candidate.path, &options))
                .await
            {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            let reread = cx
                .with_restriction_async(store.vfs.open_read(&candidate.path))
                .await?;
            let disk_limit = store.disk_limit_for(pack::MAX_PACK_BYTES);
            let disk_bytes = match read_bounded(cx, reread, disk_limit).await {
                Ok(bytes) => bytes,
                Err(StoreError::ObjectTooLarge { .. }) => continue,
                Err(error) => return Err(error),
            };
            let logical_bytes = if let Some(cfg) = &store.ecs_coding {
                let Some(pack_id) = pack::pack_id_from_path(&candidate.path) else {
                    continue;
                };
                let Ok(decoded) = ecs_extent::decode_extent(
                    cfg,
                    store.namespace,
                    ExtentObjectKind::Pack,
                    pack_id,
                    pack::MAX_PACK_BYTES,
                    &disk_bytes,
                    true,
                ) else {
                    continue;
                };
                if decoded.needs_rewrite {
                    continue;
                }
                decoded.plaintext
            } else {
                if ecs_extent::is_encoded_extent(&disk_bytes) {
                    return Err(StoreError::Extent(ExtentError::AuthenticationFailed));
                }
                disk_bytes.clone()
            };
            let Some(members) = candidate.members(&logical_bytes) else {
                continue;
            };
            let mut matched = Vec::new();
            for (at, id, existing) in members {
                publication_checkpoint(cx)?;
                let (kind, offered_id, offered) = &objects[at];
                debug_assert_eq!(*offered_id, id);
                if !packed {
                    match cx
                        .with_restriction_async(store.vfs.symlink_metadata(&store.path(id)))
                        .await
                    {
                        Ok(_) => continue,
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error.into()),
                    }
                }
                if existing.len() as u64 > kind.stored_limit()
                    || kind.identity(store.k_oid.expose(), store.namespace, existing) != id
                {
                    continue;
                }
                if existing != offered.as_slice() {
                    return Err(StoreError::Collision { object_id: id });
                }
                matched.push(at);
            }
            if matched.is_empty() {
                continue;
            }
            publication_checkpoint(cx)?;
            cx.with_restriction_async(file.sync_all()).await?;
            store
                .verify_durable_bytes(cx, &candidate.path, &disk_bytes, disk_limit)
                .await?;
            // The pack may have come from an interrupted publication. Its
            // inode proof alone is insufficient: finish must also sync both
            // the pack directory and the directory that names it.
            self.packed = true;
            for at in matched {
                reused[at] = true;
            }
        }
        Ok(objects
            .into_iter()
            .zip(reused)
            .filter_map(|(object, reused)| (!reused).then_some(object))
            .collect())
    }

    /// Publish `objects` as one pack: write it under the staging name, sync
    /// it, prove its durable bytes, then give it its content-addressed name
    /// in the pack directory. A pack already published under that name (the
    /// same bytes, by a batch that failed before its receipts) is re-synced,
    /// never rewritten, as an existing loose object is.
    async fn flush_pack(
        &mut self,
        cx: &CommitCx,
        objects: &[(StoredObjectKind, ObjectId, Vec<u8>)],
    ) -> Result<(), StoreError> {
        let store = self.store;
        let dir = store.packs.dir().to_path_buf();
        match cx.with_restriction_async(store.vfs.create_dir(&dir)).await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                if !cx
                    .with_restriction_async(store.vfs.symlink_metadata(&dir))
                    .await?
                    .file_type()
                    .is_dir()
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "strata pack path exists but is not a directory",
                    )
                    .into());
                }
            }
            Err(error) => return Err(error.into()),
        }
        let entries: Vec<(ObjectId, &[u8])> = objects
            .iter()
            .map(|(_, id, bytes)| (*id, bytes.as_slice()))
            .collect();
        let raw_pack_bytes = pack::encode(&entries);
        let pack_id = ObjectId(fgdb_crypto::blake3::hash(&raw_pack_bytes).0);
        let path = dir.join(pack::name(&raw_pack_bytes));
        let disk_bytes =
            store.encode_disk_bytes(cx, ExtentObjectKind::Pack, pack_id, &raw_pack_bytes)?;
        let disk_limit = store.disk_limit_for(pack::MAX_PACK_BYTES);
        match cx
            .with_restriction_async(store.vfs.symlink_metadata(&path))
            .await
        {
            Ok(metadata) => {
                if !metadata.file_type().is_file() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "canonical pack path exists but is not a regular file",
                    )
                    .into());
                }
                let existing_opts = OpenOptions::new().read(true).write(true);
                let existing = cx
                    .with_restriction_async(store.vfs.open(&path, &existing_opts))
                    .await?;
                let reread = cx
                    .with_restriction_async(store.vfs.open(&path, &existing_opts))
                    .await?;
                if read_bounded(cx, reread, disk_limit).await? != disk_bytes {
                    return Err(StoreError::Collision { object_id: pack_id });
                }
                cx.with_restriction_async(existing.sync_all()).await?;
                // A prior pathname and same-cache equality are not receipts.
                // Re-establish the same durable-byte proof as a new pack.
                store
                    .verify_durable_bytes(cx, &path, &disk_bytes, disk_limit)
                    .await?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let staging_path = dir.join(pack::PACK_STAGING_FILE);
                let mut staging = store.open_staging_inode(cx, &staging_path).await?;
                staging.write_all(&disk_bytes).await?;
                if self.crash_at == Some(BlockStoreCrashPoint::AfterBatchStagingWrite) {
                    return Err(std::io::Error::other(
                        "crash: batch staging bytes before inode sync",
                    )
                    .into());
                }
                cx.with_restriction_async(staging.sync_all()).await?;
                store
                    .verify_durable_bytes(cx, &staging_path, &disk_bytes, disk_limit)
                    .await?;
                if self.crash_at
                    == Some(BlockStoreCrashPoint::AfterStagingFileSyncBeforePublication)
                {
                    return Err(StoreError::Io(std::io::Error::other(
                        "crash: complete staging inode before canonical publication",
                    )));
                }
                // Close before rename for platforms that refuse to move an
                // open file. The batch's permit spans the absence check, the
                // staging write and the move.
                drop(staging);
                store.vfs.rename(&staging_path, &path).await?;
                if self.crash_at
                    == Some(BlockStoreCrashPoint::AfterBlockFileSyncBeforeStoreDirectorySync)
                {
                    return Err(std::io::Error::other(
                        "crash: strata block inode durable before directory entry",
                    )
                    .into());
                }
            }
            Err(error) => return Err(error.into()),
        }
        store.packs.published(cx, path, &raw_pack_bytes)?;
        self.packed = true;
        Ok(())
    }

    async fn flush_loose(
        &mut self,
        cx: &CommitCx,
        mut staged: Vec<StagedObject<V::File>>,
    ) -> Result<(), StoreError> {
        let creates = staged.iter().any(|object| object.staging.is_some());
        if creates && self.crash_at == Some(BlockStoreCrashPoint::AfterBatchStagingWrite) {
            return Err(
                std::io::Error::other("crash: batch staging bytes before inode sync").into(),
            );
        }
        sync_files_together(cx, staged.iter_mut().map(|object| &mut object.file)).await?;
        // `&mut`, not `&`: a shared borrow of a staged object held across the
        // await needs `V::File: Sync`, which `VfsFile` does not promise, so the
        // commit future would not be provably `Send` for a generic Vfs.
        for object in &mut staged {
            let durable = object.staging.as_deref().unwrap_or(&object.path);
            self.store
                .verify_durable_bytes(cx, durable, &object.disk_bytes, object.disk_limit)
                .await?;
        }
        if creates
            && self.crash_at == Some(BlockStoreCrashPoint::AfterStagingFileSyncBeforePublication)
        {
            return Err(StoreError::Io(std::io::Error::other(
                "crash: complete staging inode before canonical publication",
            )));
        }
        for object in staged {
            // Close before rename for platforms that refuse to move an open
            // file. Publication is atomic for conforming writers because the
            // batch's non-clone permit spans the absence check, the staging
            // write, and the move.
            drop(object.file);
            if let Some(staging) = object.staging {
                if self.repair_data {
                    publication_checkpoint(cx)?;
                    // Recheck the canonical path after the staging barrier.
                    // A path substituted with a symlink/nonregular inode, or
                    // genuine collision evidence, must not be overwritten.
                    if let Some(existing) = self
                        .store
                        .existing_batch_object_disk(
                            object.kind,
                            cx,
                            object.id,
                            &object.path,
                            &object.bytes,
                            object.limit,
                            &object.disk_bytes,
                            object.disk_limit,
                            true,
                        )
                        .await?
                    {
                        cx.with_restriction_async(existing.sync_all()).await?;
                        self.store
                            .verify_durable_bytes(
                                cx,
                                &object.path,
                                &object.disk_bytes,
                                object.disk_limit,
                            )
                            .await?;
                        continue;
                    }
                }
                cx.with_restriction_async(self.store.vfs.rename(&staging, &object.path))
                    .await?;
            }
        }
        if creates
            && self.crash_at
                == Some(BlockStoreCrashPoint::AfterBlockFileSyncBeforeStoreDirectorySync)
        {
            return Err(std::io::Error::other(
                "crash: strata block inode durable before directory entry",
            )
            .into());
        }
        Ok(())
    }

    /// Stage a block and its hosted patch without exposing a receipt. A failed
    /// or cancelled operation poisons this batch even if the caller retains it.
    pub async fn put_verified(
        &mut self,
        cx: &CommitCx,
        bytes: &[u8],
        patch_bytes: Option<&[u8]>,
    ) -> Result<DeltaBlockVersion, StoreError> {
        self.check_live()?;
        self.failed = true;
        let id = block_id(self.store.k_oid.expose(), self.store.namespace, bytes);
        if !self.receipts.spans.contains_key(&id) && !self.objects.contains(&id) {
            // If the patch was omitted, admit the declared on-disk patch but
            // still establish its durability under this batch's permit.
            let (_, declared_patch) =
                crate::decode_block_with_properties(bytes).map_err(StoreError::Malformed)?;
            let owned;
            let patch_bytes = if let Some(bytes) = patch_bytes {
                Some(bytes)
            } else if let Some((patch_id, _)) = declared_patch {
                owned = match self.staged_bytes(patch_id) {
                    Some(bytes) => bytes,
                    None => {
                        self.store
                            .get_edge_property_patch_bytes(cx, patch_id)
                            .await?
                    }
                };
                Some(owned.as_slice())
            } else {
                None
            };
            let (entries, descriptor) = self
                .store
                .verify_block_payload(
                    cx,
                    bytes,
                    patch_bytes,
                    self.receipts.spans.len() + self.pending.len(),
                )
                .await?;
            if let Some(patch_bytes) = patch_bytes {
                let kind = StoredObjectKind::EdgePropertyPatch;
                let patch_id =
                    kind.identity(self.store.k_oid.expose(), self.store.namespace, patch_bytes);
                if !self.receipts.property_patches.contains(&patch_id) {
                    self.put_object(cx, kind, patch_id, patch_bytes).await?;
                    self.pending.push(PendingAdmission::PropertyPatch(patch_id));
                }
            }
            self.put_object(cx, StoredObjectKind::Block, id, bytes)
                .await?;
            self.pending.push(PendingAdmission::Block(
                id,
                entries,
                crate::header_predecessor(bytes),
                descriptor,
            ));
        }
        self.failed = false;
        Ok(DeltaBlockVersion(id))
    }

    /// Stage a vertex patch; its history/span admission escapes only at finish.
    pub async fn put_patch_verified(
        &mut self,
        cx: &CommitCx,
        bytes: &[u8],
    ) -> Result<VertexPatchVersion, StoreError> {
        self.check_live()?;
        self.failed = true;
        let id = vertex_patch_id(self.store.k_oid.expose(), self.store.namespace, bytes);
        if !self.receipts.patch_spans.contains_key(&id) && !self.objects.contains(&id) {
            let rows = decode_patch_inner(bytes, self.store.decode_resolver())
                .map_err(StoreError::MalformedPatch)?;
            self.put_object(cx, StoredObjectKind::VertexPatch, id, bytes)
                .await?;
            let descriptor = crate::root::descriptor::PatchDescriptor::admitted(id, bytes, &rows)
                .map_err(StoreError::MalformedRoot)?;
            self.pending
                .push(PendingAdmission::Patch(id, rows, descriptor));
        }
        self.failed = false;
        Ok(VertexPatchVersion(id))
    }

    fn check_live(&self) -> Result<(), StoreError> {
        if self.failed {
            return Err(std::io::Error::other("publication batch failed or was cancelled").into());
        }
        Ok(())
    }

    /// Complete namespace durability before changing the borrowed receipts.
    /// No await follows admission: cancellation can never expose a partially
    /// durable batch. History errors clear the memoization rather than leave
    /// a partially advanced validator for a caller to reuse.
    pub async fn finish(mut self, cx: &CommitCx) -> Result<(), StoreError> {
        self.check_live()?;
        if self.repair_data {
            publication_checkpoint(cx)?;
        }
        self.flush_staged(cx).await?;
        if !self.objects.is_empty() {
            if matches!(
                self.crash_at,
                Some(
                    BlockStoreCrashPoint::AfterBatchRenames
                        | BlockStoreCrashPoint::AfterBatchFileSyncs
                )
            ) {
                return Err(std::io::Error::other(
                    "crash: batch inodes durable before directory barrier",
                )
                .into());
            }
            if self.packed {
                // The packs' names, then (below) the pack directory's own
                // entry, which this batch may have created.
                sync_directory(cx, &self.store.vfs, self.store.packs.dir()).await?;
            }
            if self.repair_data {
                publication_checkpoint(cx)?;
            }
            sync_directory(cx, &self.store.vfs, &self.store.dir).await?;
            if self.crash_at == Some(BlockStoreCrashPoint::AfterBatchDirectorySync) {
                return Err(std::io::Error::other(
                    "crash: batch directory durable before receipts",
                )
                .into());
            }
        }
        for admission in self.pending {
            let result = match admission {
                PendingAdmission::Block(id, entries, predecessor, descriptor) => self
                    .receipts
                    .admit_block(id, &entries, predecessor, descriptor),
                PendingAdmission::Patch(id, rows, descriptor) => self
                    .receipts
                    .vertex_validator
                    .observe_patch(self.receipts.patch_spans.len(), &rows)
                    .map_err(StoreError::MalformedRoot)
                    .map(|()| {
                        if let Some(span) = crate::vertex::span_of_rows(&rows) {
                            self.receipts.patch_spans.insert(id, span);
                            self.receipts.patch_descriptors.insert(id, descriptor);
                        }
                    }),
                PendingAdmission::PropertyPatch(id) => {
                    self.receipts.property_patches.insert(id);
                    Ok(())
                }
            };
            if let Err(error) = result {
                *self.receipts = PublishReceipts::new();
                return Err(error);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod durability_tests {
    use super::{
        BlockStore, MAX_STORED_OBJECT_BYTES, PUBLICATION_STAGING_FILE, StoreError, read_bounded,
        run_ordered_creation_barrier,
    };
    use crate::DeltaBlockVersion;
    use asupersync::fs::{UnixVfs, Vfs};
    use asupersync::lab::run_async_under_lab;
    use fgdb_types::context::{CommitCx, PurposeContexts};
    use fgdb_types::ids::{DatabaseSecurityNamespaceId, ObjectId};
    use std::fs::File;
    use std::future::Future;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, mpsc::sync_channel};
    use std::thread::JoinHandle;

    const K_OID: [u8; 32] = [0xa5; 32];
    const NAMESPACE: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([0x17; 32]);

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fgdb-block-publication-{}-{name}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    fn under_lab<T, Fut>(seed: u64, test: impl FnOnce(CommitCx) -> Fut + Send + 'static) -> T
    where
        T: Send + 'static,
        Fut: Future<Output = T> + Send,
    {
        let (output, report) = run_async_under_lab(seed, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            test(contexts.commit()).await
        });
        assert!(
            report.invariant_violations.is_empty(),
            "lab invariant violation: {report:?}"
        );
        output
    }

    #[test]
    fn ecs_encoding_interruptions_precede_loose_and_batch_staging() {
        use super::{ExtentObjectKind, StoredObjectKind, StrataEcsConfig};
        use fgdb_types::context::SimulationCheckpointProbe;

        under_lab(0xec5_9e10, |cx| async move {
            let directory = scratch_dir("controlled-extent-publication");
            let store = BlockStore::open_with_vfs_and_ecs(
                &cx,
                UnixVfs::new(),
                &directory,
                K_OID,
                NAMESPACE,
                Some(StrataEcsConfig::new([0x37; 32])),
            )
            .await
            .unwrap();
            let plain = vec![0x51; 16 * 1024 + 13];
            let id = super::block_id(&K_OID, NAMESPACE, &plain);
            let probe = Arc::new(SimulationCheckpointProbe::new(None));
            let observed = cx.with_checkpoint_probe(probe.clone());
            let expected = store
                .encode_disk_bytes(&observed, ExtentObjectKind::Block, id, &plain)
                .unwrap();
            let calls = probe.calls();
            assert!(calls > 8);
            let permit = store.acquire_publication_permit(&cx).unwrap();
            for stop in 1..=calls {
                let probe = Arc::new(SimulationCheckpointProbe::new(Some(stop)));
                let interrupted = cx.with_checkpoint_probe(probe.clone());
                let result = store
                    .put_object_under_permit(
                        StoredObjectKind::Block,
                        &interrupted,
                        &plain,
                        None,
                        || panic!("an interrupted encoding cannot reach staging sync"),
                        &permit,
                    )
                    .await;
                assert!(matches!(result, Err(StoreError::Io(error))
                    if error.kind() == std::io::ErrorKind::Interrupted));
                assert_eq!(probe.calls(), stop);
                assert!(!store.path(id).exists());
                assert!(!store.dir.join(PUBLICATION_STAGING_FILE).exists());

                let probe = Arc::new(SimulationCheckpointProbe::new(Some(stop)));
                let interrupted = cx.with_checkpoint_probe(probe.clone());
                let result = store
                    .stage_object_under_permit(
                        StoredObjectKind::Block,
                        &interrupted,
                        id,
                        &plain,
                        0,
                        false,
                        &permit,
                    )
                    .await;
                assert!(matches!(result, Err(StoreError::Io(error))
                    if error.kind() == std::io::ErrorKind::Interrupted));
                assert_eq!(probe.calls(), stop);
                assert!(!store.path(id).exists());
                assert!(
                    !store
                        .dir
                        .join(format!("{PUBLICATION_STAGING_FILE}.0"))
                        .exists()
                );
            }
            drop(permit);
            let version = store.put(&cx, &plain).await.unwrap();
            assert_eq!(version.0, id);
            assert_eq!(std::fs::read(store.path(id)).unwrap(), expected);
            assert_eq!(store.get_bytes(&cx, version).await.unwrap(), plain);
        });
    }

    #[test]
    fn ecs_packed_publication_observes_encoding_cancellation_before_staging() {
        use super::{ExtentObjectKind, PublishReceipts, StoredObjectKind, StrataEcsConfig, pack};
        use fgdb_types::context::SimulationCheckpointProbe;

        under_lab(0xec5_9e11, |cx| async move {
            let directory = scratch_dir("controlled-extent-pack");
            let store = BlockStore::open_with_vfs_and_ecs(
                &cx,
                UnixVfs::new(),
                &directory,
                K_OID,
                NAMESPACE,
                Some(StrataEcsConfig::new([0x38; 32])),
            )
            .await
            .unwrap();
            let objects: Vec<_> = (0_u8..2)
                .map(|value| {
                    let bytes = vec![value; 16 * 1024 + 13];
                    (
                        StoredObjectKind::Block,
                        super::block_id(&K_OID, NAMESPACE, &bytes),
                        bytes,
                    )
                })
                .collect();
            let entries: Vec<_> = objects
                .iter()
                .map(|(_, id, bytes)| (*id, bytes.as_slice()))
                .collect();
            let packed = pack::encode(&entries);
            let id = ObjectId(fgdb_crypto::blake3::hash(&packed).0);
            let path = store.packs.dir().join(pack::name(&packed));
            let probe = Arc::new(SimulationCheckpointProbe::new(None));
            let observed = cx.with_checkpoint_probe(probe.clone());
            let expected = store
                .encode_disk_bytes(&observed, ExtentObjectKind::Pack, id, &packed)
                .unwrap();
            let calls = probe.calls();
            let mut receipts = PublishReceipts::default();
            let mut batch = store.publication_batch(&cx, &mut receipts, None).unwrap();
            for stop in [1, calls / 2, calls] {
                let probe = Arc::new(SimulationCheckpointProbe::new(Some(stop)));
                let interrupted = cx.with_checkpoint_probe(probe.clone());
                let result = batch.flush_pack(&interrupted, &objects).await;
                assert!(matches!(result, Err(StoreError::Io(error))
                    if error.kind() == std::io::ErrorKind::Interrupted));
                assert_eq!(probe.calls(), stop);
                assert!(!path.exists());
                assert!(!store.packs.dir().join(pack::PACK_STAGING_FILE).exists());
            }
            batch.flush_pack(&cx, &objects).await.unwrap();
            batch.finish(&cx).await.unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), expected);
            for (_, id, bytes) in objects {
                assert_eq!(
                    store.get_bytes(&cx, DeltaBlockVersion(id)).await.unwrap(),
                    bytes
                );
            }
        });
    }

    #[test]
    fn buffered_open_owns_pack_discovery_across_clones_and_integrity_readers() {
        use super::{ExtentError, ExtentObjectKind, StrataEcsConfig, pack};
        use crate::tiered::memory::MemoryPool;

        under_lab(0xec5_9e02, move |cx| async move {
            for coding in [None, Some(StrataEcsConfig::new([0x79; 32]))] {
                let dir = scratch_dir(if coding.is_some() {
                    "buffered-coded-pack-discovery"
                } else {
                    "buffered-plain-pack-discovery"
                });
                let publisher = BlockStore::open_with_vfs_and_ecs(
                    &cx,
                    UnixVfs::new(),
                    &dir,
                    K_OID,
                    NAMESPACE,
                    coding.clone(),
                )
                .await
                .unwrap();
                let objects: Vec<_> = (0_u64..64)
                    .map(|value| {
                        let bytes = value.to_le_bytes();
                        (super::block_id(&K_OID, NAMESPACE, &bytes), bytes)
                    })
                    .collect();
                let members: Vec<_> = objects
                    .iter()
                    .map(|(id, bytes)| (*id, bytes.as_slice()))
                    .collect();
                let packed = pack::encode(&members);
                let pack_id = ObjectId(fgdb_crypto::blake3::hash(&packed).0);
                let disk = publisher
                    .encode_disk_bytes(&cx, ExtentObjectKind::Pack, pack_id, &packed)
                    .unwrap();
                std::fs::create_dir_all(publisher.packs.dir()).unwrap();
                std::fs::write(publisher.packs.dir().join(pack::name(&packed)), disk).unwrap();
                drop(publisher);

                let refused = MemoryPool::new(1, 0).unwrap();
                assert!(matches!(
                    BlockStore::open_existing_for_buffered_read_with_vfs_and_ecs(
                        &cx,
                        UnixVfs::new(),
                        &dir,
                        K_OID,
                        NAMESPACE,
                        coding.clone(),
                        refused.clone(),
                    )
                    .await,
                    Err(StoreError::Extent(ExtentError::Memory(_)))
                ));
                assert_eq!(refused.used(), 0);

                let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
                let reader = BlockStore::open_existing_for_buffered_read_with_vfs_and_ecs(
                    &cx,
                    UnixVfs::new(),
                    &dir,
                    K_OID,
                    NAMESPACE,
                    coding,
                    pool.clone(),
                )
                .await
                .unwrap();
                let retained = pool.used();
                assert!(
                    retained > 0,
                    "discovery metadata must retain its reservation"
                );
                for (id, bytes) in &objects {
                    assert_eq!(
                        reader.get_bytes(&cx, DeltaBlockVersion(*id)).await.unwrap(),
                        bytes.as_slice()
                    );
                    assert_eq!(
                        pool.used(),
                        retained,
                        "temporary decode charges are refunded"
                    );
                }
                let shared = reader.clone();
                drop(reader);
                assert_eq!(pool.used(), retained, "the clone still owns the pack index");

                let physical = shared.verification_reader(&cx).await.unwrap();
                assert!(
                    pool.used() > retained,
                    "a fresh index needs its own admission"
                );
                assert_eq!(
                    physical
                        .get_bytes(&cx, DeltaBlockVersion(objects[0].0))
                        .await
                        .unwrap(),
                    objects[0].1.as_slice()
                );
                drop(physical);
                assert_eq!(pool.used(), retained);
                drop(shared);
                assert_eq!(pool.used(), 0);
            }
        });
    }

    #[test]
    fn bounded_ecs_reads_do_not_discover_uncharged_repair_pack_tables() {
        use super::{ExtentError, ExtentObjectKind, StrataEcsConfig, ecs_extent, pack};
        use crate::tiered::memory::MemoryPool;

        let dir = scratch_dir("bounded-ecs-repair-discovery");
        under_lab(0xec5_9e01, move |cx| async move {
            let config = StrataEcsConfig::new([0x77; 32]);
            let publisher = BlockStore::open_with_vfs_and_ecs(
                &cx,
                UnixVfs::new(),
                &dir,
                K_OID,
                NAMESPACE,
                Some(config.clone()),
            )
            .await
            .unwrap();
            let plain = b"repairable block bytes";
            let version = publisher.put(&cx, plain).await.unwrap();
            let mut bounded = BlockStore::open_existing_for_read_with_vfs_and_ecs(
                &cx,
                UnixVfs::new(),
                &dir,
                K_OID,
                NAMESPACE,
                Some(config.clone()),
            )
            .await
            .unwrap();
            let ordinary = BlockStore::open_existing_for_read_with_vfs_and_ecs(
                &cx,
                UnixVfs::new(),
                &dir,
                K_OID,
                NAMESPACE,
                Some(config.clone()),
            )
            .await
            .unwrap();
            let pool = MemoryPool::new(80 * 1024, 0).unwrap();
            bounded.extent_read_pool = Some(pool.clone());
            bounded.direct_pack_reads = true;

            // Introduce a new coded repair pack after both readers opened.
            // Damage its frame tag, so discovering its table would invoke FEC
            // before the requested member ever reaches admitted range reads.
            let packed = pack::encode(&[(version.0, plain.as_slice())]);
            let pack_id = ObjectId(fgdb_crypto::blake3::hash(&packed).0);
            let mut encoded = ecs_extent::encode_extent(
                &config,
                NAMESPACE,
                ExtentObjectKind::Pack,
                pack_id,
                &packed,
            )
            .unwrap();
            let damaged_tag = encoded.len() - 128 - 1;
            encoded[damaged_tag] ^= 0xff;
            std::fs::create_dir_all(publisher.packs.dir()).unwrap();
            std::fs::write(publisher.packs.dir().join(pack::name(&packed)), encoded).unwrap();
            std::fs::write(publisher.path(version.0), b"damaged loose extent").unwrap();

            assert!(matches!(
                bounded.get_bytes(&cx, version).await,
                Err(StoreError::Extent(ExtentError::MalformedHeader)),
            ));
            assert!(matches!(
                bounded.packs.locate(version.0),
                pack::Located::None
            ));
            assert_eq!(pool.used(), 0);

            // Ordinary store recovery retains discovery and repair behavior.
            assert_eq!(ordinary.get_bytes(&cx, version).await.unwrap(), plain);
            assert!(matches!(
                bounded.packs.locate(version.0),
                pack::Located::None
            ));

            // Reopening admits the newly published index. Bounded reads can
            // then recover its member using query-owned decoder capacity.
            let mut reopened = BlockStore::open_existing_for_read_with_vfs_and_ecs(
                &cx,
                UnixVfs::new(),
                &dir,
                K_OID,
                NAMESPACE,
                Some(config),
            )
            .await
            .unwrap();
            let larger = MemoryPool::new(2 * 1024 * 1024, 0).unwrap();
            reopened.extent_read_pool = Some(larger.clone());
            reopened.direct_pack_reads = true;
            assert_eq!(reopened.get_bytes(&cx, version).await.unwrap(), plain);
            assert_eq!(larger.used(), 0);
        });
    }

    #[test]
    fn owned_packed_reads_charge_actual_bytes_through_proof_and_bypass_cached_payloads() {
        use super::{ExtentError, ExtentObjectKind, StoredObjectKind, StrataEcsConfig, pack};
        use crate::tiered::memory::MemoryPool;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::task::Poll;

        for coded in [false, true] {
            let dir = scratch_dir(if coded {
                "owned-coded-pack"
            } else {
                "owned-raw-pack"
            });
            under_lab(0xec5_9e02 + u64::from(coded), move |cx| async move {
                let config = coded.then(|| StrataEcsConfig::new([0x78; 32]));
                let store = BlockStore::open_with_vfs_and_ecs(
                    &cx,
                    UnixVfs::new(),
                    &dir,
                    K_OID,
                    NAMESPACE,
                    config,
                )
                .await
                .unwrap();
                let plain = b"query-owned packed object";
                let id = super::block_id(&K_OID, NAMESPACE, plain);
                let packed = pack::encode(&[(id, plain.as_slice())]);
                let pack_id = ObjectId(fgdb_crypto::blake3::hash(&packed).0);
                let disk = store
                    .encode_disk_bytes(&cx, ExtentObjectKind::Pack, pack_id, &packed)
                    .unwrap();
                std::fs::create_dir_all(store.packs.dir()).unwrap();
                let path = store.packs.dir().join(pack::name(&packed));
                std::fs::write(&path, disk).unwrap();
                store.packs.published(&cx, path.clone(), &packed).unwrap();
                let version = DeltaBlockVersion(id);

                // An ordinary reader is still allowed to populate and use the
                // shared pack cache. Bounded owners must use physical ranges.
                assert_eq!(store.get_bytes(&cx, version).await.unwrap(), plain);
                let pool = MemoryPool::new(2 * 1024 * 1024, 0).unwrap();
                store
                    .read_object_proven_owned(
                        &cx,
                        StoredObjectKind::Block,
                        id,
                        MAX_STORED_OBJECT_BYTES,
                        &pool,
                        |bytes| {
                            assert_eq!(bytes, plain);
                            assert_eq!(pool.used(), bytes.capacity());
                            std::future::ready(Ok(()))
                        },
                    )
                    .await
                    .unwrap();
                assert_eq!(pool.used(), 0);

                let too_small = MemoryPool::new(plain.len() - 1, 0).unwrap();
                let entered = AtomicBool::new(false);
                assert!(matches!(
                    store
                        .read_object_proven_owned(
                            &cx,
                            StoredObjectKind::Block,
                            id,
                            MAX_STORED_OBJECT_BYTES,
                            &too_small,
                            |_| {
                                entered.store(true, Ordering::SeqCst);
                                std::future::ready(Ok(()))
                            },
                        )
                        .await,
                    Err(StoreError::Extent(ExtentError::Memory(_)))
                ));
                assert!(!entered.load(Ordering::SeqCst));
                assert_eq!(too_small.used(), 0);

                // Dropping a pending proof must destroy the encoded payload
                // before refunding its owner, even when no decoder completes.
                let entered = AtomicBool::new(false);
                let mut pending = Box::pin(store.read_object_proven_owned(
                    &cx,
                    StoredObjectKind::Block,
                    id,
                    MAX_STORED_OBJECT_BYTES,
                    &pool,
                    |bytes| async {
                        let retained = bytes;
                        entered.store(true, Ordering::SeqCst);
                        let result = std::future::pending::<Result<(), StoreError>>().await;
                        drop(retained);
                        result
                    },
                ));
                std::future::poll_fn(|task| {
                    assert!(pending.as_mut().poll(task).is_pending());
                    if entered.load(Ordering::SeqCst) {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
                assert_eq!(pool.used(), plain.len());
                drop(pending);
                assert_eq!(pool.used(), 0);

                std::fs::write(&path, b"damaged physical pack").unwrap();
                assert_eq!(store.get_bytes(&cx, version).await.unwrap(), plain);
                assert!(
                    store
                        .read_object_proven_owned(
                            &cx,
                            StoredObjectKind::Block,
                            id,
                            MAX_STORED_OBJECT_BYTES,
                            &pool,
                            |bytes| {
                                assert_eq!(bytes, plain);
                                std::future::ready(Ok(()))
                            },
                        )
                        .await
                        .is_err()
                );
                assert_eq!(pool.used(), 0);
            });
        }
    }

    #[test]
    fn persisted_object_reads_refuse_the_limit_plus_one_byte() {
        let dir = scratch_dir("bounded-read");
        let path = dir.join("object");
        std::fs::write(&path, [1, 2, 3]).expect("fixture");

        assert!(matches!(
            under_lab(49, move |cx| async move {
                let file = UnixVfs::new().open_read(&path).await.expect("open fixture");
                read_bounded(&cx, file, 2).await
            }),
            Err(StoreError::ObjectTooLarge {
                limit: 2,
                observed: 3
            })
        ));
    }

    /// The read loop returns a file of exactly the ceiling whole and refuses
    /// one byte more, on both sides of the metadata early refusal: an object
    /// ceiling one read covers, and a ceiling that takes several reads.
    #[test]
    fn bounded_reads_return_the_exact_ceiling_whole_across_read_ops() {
        let dir = scratch_dir("bounded-read-ops");
        let large = 3 * super::READ_OP_BYTES as u64 + 7;
        for (name, limit) in [("object", MAX_STORED_OBJECT_BYTES), ("large", large)] {
            let fill = |len: u64| (0..len).map(|at| (at % 251) as u8).collect::<Vec<u8>>();
            let (exact, over) = (
                dir.join(format!("{name}-exact")),
                dir.join(format!("{name}-over")),
            );
            std::fs::write(&exact, fill(limit)).expect("fixture");
            std::fs::write(&over, fill(limit + 1)).expect("fixture");
            let (read_exact, read_over) = under_lab(50, move |cx| async move {
                let vfs = UnixVfs::new();
                let file = vfs.open_read(&exact).await.expect("open fixture");
                let read_exact = read_bounded(&cx, file, limit).await;
                let file = vfs.open_read(&over).await.expect("open fixture");
                (read_exact, read_bounded(&cx, file, limit).await)
            });
            let read_exact = read_exact.expect("the exact ceiling reads");
            assert!(
                read_exact == fill(limit),
                "{name}: read {} of {limit} bytes",
                read_exact.len()
            );
            assert!(
                matches!(read_over, Err(StoreError::ObjectTooLarge { limit: found, observed })
                    if found == limit && observed == limit + 1),
                "{name}"
            );
        }
    }

    /// A read returns exactly the object's bytes and holds no more capacity
    /// than it read, whatever the ceiling: an open keeps every object's bytes
    /// until it is proven, so ceiling-sized buffers were most of its peak
    /// resident memory (fgdb-2n2a2). Small, exact-ceiling, multi-read and
    /// empty objects alike.
    #[test]
    fn bounded_reads_keep_only_the_bytes_they_read() {
        let dir = scratch_dir("bounded-read-exact-capacity");
        let large = 3 * super::READ_OP_BYTES as u64 + 7;
        let cases = [
            ("empty", 0, MAX_STORED_OBJECT_BYTES),
            ("one", 1, MAX_STORED_OBJECT_BYTES),
            ("typical", 450, MAX_STORED_OBJECT_BYTES),
            ("ceiling", MAX_STORED_OBJECT_BYTES, MAX_STORED_OBJECT_BYTES),
            ("one-op-of-large", super::READ_OP_BYTES as u64, large),
            ("large", large, large),
        ];
        for (name, len, limit) in cases {
            let fill = |len: u64| (0..len).map(|at| (at % 251) as u8).collect::<Vec<u8>>();
            let path = dir.join(name);
            std::fs::write(&path, fill(len)).expect("fixture");
            let read = under_lab(51, move |cx| async move {
                let file = UnixVfs::new().open_read(&path).await.expect("open fixture");
                read_bounded(&cx, file, limit).await
            })
            .expect("within the ceiling");
            assert!(
                read == fill(len),
                "{name}: read {} of {len} bytes",
                read.len()
            );
            assert_eq!(read.capacity(), read.len(), "{name}: retained capacity");
        }
    }

    #[test]
    fn oversized_canonical_inode_is_refused_before_identity_materialization() {
        let dir = scratch_dir("oversized-canonical-inode");
        under_lab(48, move |cx| async move {
            let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
                .await
                .expect("opens");
            let id = ObjectId([0x48; 32]);
            let file = File::create(store.path(id)).expect("create sparse fixture");
            file.set_len(MAX_STORED_OBJECT_BYTES + 1)
                .expect("extend sparse fixture");

            assert!(matches!(
                store.get_bytes(&cx, DeltaBlockVersion(id)).await,
                Err(StoreError::ObjectTooLarge {
                    limit: MAX_STORED_OBJECT_BYTES,
                    observed
                }) if observed == MAX_STORED_OBJECT_BYTES + 1
            ));
        });
    }

    /// Each metadata family refuses one byte past its ceiling before identity
    /// or decode. The read never materializes more than ceiling + 1 bytes; a
    /// family whose ceiling is at least one read op (manifest, root) refuses
    /// from the inode's length before reading any, while a smaller ceiling
    /// (segment, index) is read to ceiling + 1 and refused from that count
    /// (fgdb-2n2a2: the length probe would cost the op it saves).
    #[test]
    fn metadata_reads_refuse_each_family_ceiling_before_materializing_sparse_bytes() {
        let dir = scratch_dir("oversized-metadata-inodes");
        under_lab(0x5c12, move |cx| async move {
            let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
                .await
                .expect("opens");
            for (kind, limit) in [
                (0, super::MANIFEST_HEADER_AND_RECORDS_CEILING),
                (1, crate::root::MAX_ENCODED_ROOT_BYTES as u64),
                (2, crate::root_segment::MAX_SEGMENT_BYTES as u64),
                (3, crate::root_segment::INDEX_BYTES as u64),
            ] {
                let id = ObjectId([0x60 + kind; 32]);
                let file = File::create(store.path(id)).expect("private sparse fixture");
                file.set_len(limit + 1).expect("one byte past format cap");
                let result = match kind {
                    0 => {
                        store
                            .get_manifest_bytes(&cx, crate::manifest::ManifestVersion(id))
                            .await
                    }
                    1 => {
                        store
                            .get_root_bytes(&cx, crate::PartitionRootVersion(id))
                            .await
                    }
                    2 => store.get_root_segment_bytes(&cx, id).await,
                    _ => store.get_root_index_segment_bytes(&cx, id).await,
                };
                assert!(
                    matches!(result, Err(StoreError::ObjectTooLarge {
                        limit: found_limit, observed
                    }) if found_limit == limit && observed == limit + 1),
                    "metadata family {kind}: bound must precede identity/decode"
                );
            }
        });
    }

    #[test]
    fn scrub_segment_inventory_requires_the_exact_admitted_membership() {
        use crate::root::{BlockRef, PartitionRoot, PatchRef, SegmentCache, encode_root_v5};
        use crate::root_segment::SEGMENT_REFS;
        use fgdb_types::{BranchId, CommitSeq, GraphId};

        let id = |kind, at: usize| {
            let mut bytes = [kind; 32];
            bytes[..8].copy_from_slice(&(at as u64).to_be_bytes());
            ObjectId(bytes)
        };
        let root = PartitionRoot {
            graph: GraphId(1),
            branch: BranchId(1),
            partition: 7,
            published_at: CommitSeq(1),
            blocks: (0..SEGMENT_REFS)
                .map(|at| BlockRef {
                    block_id: id(1, at),
                    first_seq: CommitSeq(1),
                    last_seq: CommitSeq(1),
                })
                .collect(),
            vertex_patches: (0..SEGMENT_REFS)
                .map(|at| PatchRef {
                    patch_id: id(2, at),
                    first_seq: CommitSeq(1),
                    last_seq: CommitSeq(1),
                })
                .collect(),
        };
        let mut segments = SegmentCache::default();
        let encoded = encode_root_v5(&root, &K_OID, NAMESPACE, &mut segments).unwrap();
        assert_eq!(
            encoded.new_segments.len(),
            2,
            "both reference families are segmented"
        );
        let receipts = super::PublishReceipts {
            root_memo: Some(super::RootMemo {
                partition: root.partition,
                blocks: root.blocks.clone(),
                patches: root.vertex_patches.clone(),
                segments,
                ..super::RootMemo::default()
            }),
            ..super::PublishReceipts::default()
        };
        assert_eq!(
            receipts
                .root_segment_ids(7, &root.blocks, &root.vertex_patches)
                .unwrap()
                .collect::<Vec<_>>(),
            encoded
                .new_segments
                .iter()
                .map(|(id, _)| (*id, crate::root_segment::SegmentLevel::Leaf))
                .collect::<Vec<_>>()
        );
        for (partition, blocks, patches) in [
            (8, root.blocks.as_slice(), root.vertex_patches.as_slice()),
            (
                7,
                &root.blocks[..SEGMENT_REFS - 1],
                root.vertex_patches.as_slice(),
            ),
            (
                7,
                root.blocks.as_slice(),
                &root.vertex_patches[..SEGMENT_REFS - 1],
            ),
        ] {
            assert!(
                receipts
                    .root_segment_ids(partition, blocks, patches)
                    .is_none()
            );
        }
        assert!(
            super::PublishReceipts::default()
                .root_segment_ids(7, &root.blocks, &root.vertex_patches)
                .is_none()
        );
    }

    /// fgdb-a7sz, pinned where the seam lives: a lawful root larger than the
    /// block-derived bound is admitted under the root family's own ceiling.
    /// A stored V5 root (fgdb-5gzaa) outgrows 16 KiB only once it names 51
    /// segment references beside a full tail. At most 15 of those can be
    /// segments, so it needs 36 index references: 151,551 references, which
    /// end to end costs as many synced blocks. The root object here therefore
    /// names no stored ones.
    #[test]
    fn a_root_object_past_the_block_bound_is_admitted_by_its_own_ceiling() {
        use crate::root::{BlockRef, PartitionRoot, SegmentCache, encode_root_v5};
        use crate::root_segment::{INDEX_REFS, SEGMENT_REFS};
        use fgdb_types::{BranchId, CommitSeq, GraphId};

        let refs =
            36 * INDEX_REFS * SEGMENT_REFS + (INDEX_REFS - 1) * SEGMENT_REFS + (SEGMENT_REFS - 1);
        let root = PartitionRoot {
            graph: GraphId(1),
            branch: BranchId(1),
            partition: 0,
            published_at: CommitSeq(2),
            blocks: (0..refs)
                .map(|k| {
                    let mut id = [0; 32];
                    id[..8].copy_from_slice(&(k as u64).to_be_bytes());
                    BlockRef {
                        block_id: ObjectId(id),
                        first_seq: CommitSeq(1),
                        last_seq: CommitSeq(1),
                    }
                })
                .collect(),
            vertex_patches: vec![],
        };
        let bytes = encode_root_v5(&root, &K_OID, NAMESPACE, &mut SegmentCache::default())
            .expect("a lawful root")
            .bytes;
        assert!(
            bytes.len() as u64 > MAX_STORED_OBJECT_BYTES,
            "{}",
            bytes.len()
        );

        let dir = scratch_dir("root-family-ceiling");
        under_lab(52, move |cx| async move {
            let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
                .await
                .expect("opens");
            let id = store
                .put_object_with_steps(
                    super::StoredObjectKind::Root,
                    &cx,
                    &bytes,
                    None,
                    || {},
                    || {},
                )
                .await
                .expect("admitted under the root family's ceiling");
            assert_eq!(std::fs::read(store.path(id)).expect("stored"), bytes);
        });
    }

    /// fgdb-5gzaa at the object layer: a V5 root naming an index segment is
    /// read back through it. The index segment is authenticated like any
    /// object (a flipped byte is refused, restoring it restores the read), its
    /// bytes are charged to the read budget (the exact sum admits, one byte
    /// less is refused), and the scrub inventory names it as an index. A full
    /// index covers 4,096 references, as many synced blocks end to end, so
    /// the root names no stored ones: the read path proves the root, the index
    /// and the segments, never the blocks.
    #[test]
    fn a_v5_root_reads_through_its_index_segment_under_its_budget() {
        use crate::root::{BlockRef, PartitionRoot, SegmentCache, encode_root_v5};
        use crate::root_segment::{INDEX_BYTES, INDEX_REFS, SEGMENT_BYTES, SEGMENT_REFS};
        use fgdb_types::{BranchId, CommitSeq, GraphId};

        let refs = SEGMENT_REFS * INDEX_REFS + 300;
        let root = PartitionRoot {
            graph: GraphId(1),
            branch: BranchId(1),
            partition: 0,
            published_at: CommitSeq(2),
            blocks: (0..refs)
                .map(|k| {
                    let mut id = [0x0b; 32];
                    id[..8].copy_from_slice(&(k as u64).to_be_bytes());
                    BlockRef {
                        block_id: ObjectId(id),
                        first_seq: CommitSeq(1),
                        last_seq: CommitSeq(1),
                    }
                })
                .collect(),
            vertex_patches: vec![],
        };
        let encoded = encode_root_v5(&root, &K_OID, NAMESPACE, &mut SegmentCache::default())
            .expect("a lawful root");
        assert_eq!(encoded.new_segments.len(), INDEX_REFS + 1);
        assert_eq!(encoded.new_index_segments.len(), 1);
        // The index, one more segment, and the 44-reference tail.
        assert_eq!(encoded.bytes.len(), 94 + 2 * 80 + 44 * 48);

        let dir = scratch_dir("v5-root-index-segment");
        under_lab(53, move |cx| async move {
            let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
                .await
                .expect("opens");
            for (kind, objects) in [
                (super::StoredObjectKind::Segment, &encoded.new_segments),
                (
                    super::StoredObjectKind::IndexSegment,
                    &encoded.new_index_segments,
                ),
            ] {
                for (_, bytes) in objects {
                    store
                        .put_object_with_steps(kind, &cx, bytes, None, || {}, || {})
                        .await
                        .expect("segment stored");
                }
            }
            let id = crate::PartitionRootVersion(
                store
                    .put_object_with_steps(
                        super::StoredObjectKind::Root,
                        &cx,
                        &encoded.bytes,
                        None,
                        || {},
                        || {},
                    )
                    .await
                    .expect("root stored"),
            );
            assert_eq!(store.get_root(&cx, id).await.expect("reads"), root);

            let exact = encoded.bytes.len() + INDEX_BYTES + (INDEX_REFS + 1) * SEGMENT_BYTES;
            let (read, segments) = store
                .get_root_and_segments(&cx, id, exact)
                .await
                .expect("the exact budget admits");
            assert_eq!(read, root);
            let (index_id, _) = encoded.new_index_segments[0];
            assert_eq!(
                segments
                    .object_ids()
                    .filter(|(_, level)| *level == crate::root_segment::SegmentLevel::Index)
                    .collect::<Vec<_>>(),
                [(index_id, crate::root_segment::SegmentLevel::Index)]
            );
            assert_eq!(segments.object_ids().count(), INDEX_REFS + 2);
            assert!(matches!(
                store.get_root_and_segments(&cx, id, exact - 1).await,
                Err(StoreError::ObjectTooLarge { .. })
            ));
            assert_eq!(
                store
                    .get_root_index_segment_bytes(&cx, index_id)
                    .await
                    .expect("re-reads"),
                encoded.new_index_segments[0].1
            );

            let path = store.path(index_id);
            let genuine = std::fs::read(&path).expect("index object");
            let mut flipped = genuine.clone();
            flipped[300] ^= 1;
            std::fs::write(&path, &flipped).expect("plant damage");
            assert!(matches!(
                store.get_root(&cx, id).await,
                Err(StoreError::MalformedRoot(crate::root::RootError::Segment(
                    crate::root_segment::SegmentError::IdentityMismatch { .. }
                )))
            ));
            std::fs::write(&path, &genuine).expect("restore");
            assert_eq!(store.get_root(&cx, id).await.expect("restored"), root);
        });
    }

    #[test]
    fn creation_barrier_runs_inode_hook_then_parent() {
        under_lab(50, move |_cx| async move {
            let order = Mutex::new(Vec::new());
            run_ordered_creation_barrier(
                || async {
                    order.lock().expect("order log").push("inode");
                    Ok(())
                },
                || {
                    order.lock().expect("order log").push("hook");
                    Ok(())
                },
                || async {
                    order.lock().expect("order log").push("parent");
                    Ok(())
                },
            )
            .await
            .expect("barrier");
            assert_eq!(
                *order.lock().expect("order log"),
                ["inode", "hook", "parent"]
            );
        });
    }

    #[test]
    fn crash_hook_prevents_parent_directory_publication() {
        under_lab(51, move |_cx| async move {
            let order = Mutex::new(Vec::new());
            let outcome = run_ordered_creation_barrier(
                || async {
                    order.lock().expect("order log").push("inode");
                    Ok(())
                },
                || {
                    order.lock().expect("order log").push("hook");
                    Err(std::io::Error::other("crash"))
                },
                || async {
                    order.lock().expect("order log").push("parent");
                    Ok(())
                },
            )
            .await;
            assert!(outcome.is_err());
            assert_eq!(*order.lock().expect("order log"), ["inode", "hook"]);
        });
    }

    /// The interleaving is channel-driven, not timing-driven: the winner holds
    /// the non-clone permit with a fully synced staging inode, then the loser
    /// announces that it is immediately about to acquire the same permit. Only
    /// after that handshake may the winner publish. The loser therefore cannot
    /// read an empty or partial canonical file and both calls must return the
    /// same identity.
    #[test]
    fn an_identical_loser_observes_only_the_complete_winner() {
        type PutHandle = JoinHandle<Result<DeltaBlockVersion, StoreError>>;

        let dir = scratch_dir("identical-loser");
        let bytes = b"one complete immutable block".to_vec();
        let loser_bytes = bytes.clone();
        let loser_dir = dir.clone();
        let (loser_attempting_tx, loser_attempting_rx) = sync_channel(0);
        let loser_handle: Arc<Mutex<Option<PutHandle>>> = Arc::new(Mutex::new(None));
        let hook_handle = Arc::clone(&loser_handle);

        let winner = under_lab(45, move |cx| async move {
            let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
                .await
                .expect("winner opens");
            store
                .put_with_steps(
                    &cx,
                    &bytes,
                    None,
                    || {},
                    move || {
                        let handle = std::thread::spawn(move || {
                            under_lab(46, move |loser_cx| async move {
                                let store =
                                    BlockStore::open(&loser_cx, &loser_dir, K_OID, NAMESPACE)
                                        .await
                                        .expect("loser opens");
                                store
                                    .put_with_steps(
                                        &loser_cx,
                                        &loser_bytes,
                                        None,
                                        move || {
                                            loser_attempting_tx
                                                .send(())
                                                .expect("attempt handshake");
                                        },
                                        || {},
                                    )
                                    .await
                            })
                        });
                        *hook_handle.lock().expect("handle slot") = Some(handle);
                        loser_attempting_rx
                            .recv()
                            .expect("loser reached the permit boundary");
                    },
                )
                .await
        })
        .expect("winner publishes");

        let loser = loser_handle
            .lock()
            .expect("handle slot")
            .take()
            .expect("loser was spawned")
            .join()
            .expect("loser thread")
            .expect("identical loser succeeds");
        assert_eq!(loser, winner);
    }

    /// A staging pathname is noncanonical, but its inode still might have been
    /// hard-linked to a canonical block by a corrupt or nonconforming actor.
    /// Reusing that inode must fail closed before truncation.
    #[test]
    fn a_multiply_linked_staging_inode_cannot_rewrite_a_canonical_block() {
        let dir = scratch_dir("multiply-linked-staging");
        under_lab(47, move |cx| async move {
            let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
                .await
                .expect("opens");
            let original = b"already canonical";
            let original_id = store.put(&cx, original).await.expect("initial publication");
            std::fs::hard_link(
                store.path(original_id.0),
                store.dir.join(PUBLICATION_STAGING_FILE),
            )
            .expect("construct multiply linked staging control");

            assert!(matches!(
                store.put(&cx, b"a different block").await,
                Err(StoreError::Io(error))
                    if error.kind() == std::io::ErrorKind::InvalidData
            ));
            assert_eq!(
                store
                    .get_bytes(&cx, original_id)
                    .await
                    .expect("original survives"),
                original
            );
        });
    }
}

#[cfg(test)]
mod ordered_reads_tests {
    use super::OrderedReads;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::task::{Context, Poll, Waker};

    /// Ready on its `(left + 1)`-th poll, counting every poll it receives.
    struct Countdown {
        left: u32,
        value: usize,
        polls: Arc<AtomicU32>,
    }

    impl Future for Countdown {
        type Output = usize;
        fn poll(mut self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<usize> {
            self.polls.fetch_add(1, Ordering::Relaxed);
            if self.left == 0 {
                Poll::Ready(self.value)
            } else {
                self.left -= 1;
                task.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    fn next(reads: &mut OrderedReads<'_, usize>) -> Option<usize> {
        let mut task = Context::from_waker(Waker::noop());
        let mut next = std::pin::pin!(reads.next());
        loop {
            if let Poll::Ready(value) = next.as_mut().poll(&mut task) {
                return value;
            }
        }
    }

    /// The window's whole contract: results come back in issue order even when
    /// later reads finish first, every read in flight progresses while the
    /// oldest is awaited, and a finished read is never polled again.
    #[test]
    fn ordered_reads_yield_in_issue_order_while_every_read_progresses() {
        // (ready after this many extra polls, polls counter)
        let lefts = [3, 0, 2, 0];
        let polls: Vec<_> = lefts.iter().map(|_| Arc::new(AtomicU32::new(0))).collect();
        let mut reads = OrderedReads::new();
        for (value, (left, polls)) in lefts.iter().zip(&polls).enumerate() {
            reads.push(Countdown {
                left: *left,
                value,
                polls: Arc::clone(polls),
            });
        }
        let count = |read: usize| polls[read].load(Ordering::Relaxed);

        assert_eq!(next(&mut reads), Some(0));
        // While read 0 took four polls, read 2 finished (three polls) and
        // reads 1 and 3 finished on their first; none was polled after.
        assert_eq!([count(0), count(1), count(2), count(3)], [4, 1, 3, 1]);
        assert_eq!(next(&mut reads), Some(1));
        assert_eq!(next(&mut reads), Some(2));
        assert_eq!(next(&mut reads), Some(3));
        assert_eq!([count(0), count(1), count(2), count(3)], [4, 1, 3, 1]);
        assert_eq!(next(&mut reads), None);
        assert_eq!(reads.len(), 0);
    }
}
