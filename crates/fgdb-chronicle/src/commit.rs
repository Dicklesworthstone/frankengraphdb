//! The two-fsync commit protocol.
//!
//! This is where everything else in the crate composes into a commit, and the
//! whole design is about one question: **what does a crash at each instant
//! leave behind?**
//!
//! ```text
//!   build capsule  ──▶  D1: capsule durable  ──▶  append marker  ──▶  D2: marker durable
//!        │                      │                       │                     │
//!   nothing written      orphan capsule,          orphan capsule,        COMMITTED
//!                        NOT committed            NOT committed
//! ```
//!
//! **The marker is the commit.** A capsule on disk with no marker naming it is
//! not a commit that half-happened — it is bytes nobody referenced, and
//! recovery discards it. That is what makes the protocol safe with only two
//! barriers and no double-write journal: there is exactly one durable fact
//! that means "committed", and it is written last.
//!
//! D1 must precede the marker for the mirror reason: a marker naming a capsule
//! that is not durable would be a commit pointing at bytes that may not exist.
//! The order is therefore not an optimisation, it is the correctness argument.
//!
//! THE TORN-TAIL RULE. A crash during D2 can leave a partial marker entry at
//! the end of the log. Recovery **truncates a torn tail rather than erroring**:
//! an incomplete final entry means the commit never completed, which is a
//! normal outcome of crashing, not corruption. A torn entry anywhere EARLIER
//! is corruption, because entries before it were durable.

pub mod backup;
pub mod donor;
pub mod restore;
pub mod verify;

use crate::capsule::{
    CapsuleError, CapsuleKeys, MAX_CAPSULE_CONTAINER_BYTES_V1, decode_container, encode_container,
};
use crate::identity::CryptoVerificationSink;
use crate::marker::{
    CHAIN_ORIGIN, ChainError, ChainVerifyCause, ChainVerifyFailure, CommitMarker, EffectSource,
    MarkerChain, MarkerPrefix,
};
use crate::scrub::{
    CapsuleScrubSummary, LostCapsule, LostReason, ScrubCrashPoint, ScrubVerdict, scrub_object,
};
use crate::store::{sync_created_entry, sync_directory, sync_file};
use crate::symbol::SymbolRecord;
use crate::symbolize::{RecoveryTarget, SymbolizeError};
use crate::validate::{CommitDraft, CommitValidator, PassThroughValidator, ValidationRejection};
use asupersync::fs::{OpenOptions, UnixVfs, Vfs, VfsFile};
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use fgdb_crypto::Digest;
use fgdb_types::StorageReadCx;
use fgdb_types::context::CommitCx;
use fgdb_types::ids::ObjectId;
use fgdb_types::{BranchId, CommitSeq, GraphId, MarkerRef};
use std::collections::BTreeSet;
use std::fs::TryLockError;
use std::path::{Path, PathBuf};

/// Sub-directory holding capsule bytes.
pub const CAPSULE_DIR: &str = "capsules";

/// The append-only marker log.
pub const COMMIT_LOG_NAME: &str = "commits.log";

/// Stable inode whose whole-file lock is the sole live-writer authority for a
/// database's commit stream. The file is durable layout scaffolding; the lock
/// itself is process-death-released and never interpreted as durable state.
const COORDINATOR_LOCK_NAME: &str = ".commit-coordinator.lock";

/// Stack buffer used to compare an existing immutable capsule with the
/// deterministic candidate without allocating a second capsule-sized `Vec`.
const CAPSULE_COMPARE_BUFFER_BYTES: usize = 8 * 1024;

/// Stack buffer used by the bounded capsule reader. The allocation grows only
/// after each successful bounded read rather than reserving the entire V1
/// ceiling for every small capsule.
const CAPSULE_READ_BUFFER_BYTES: usize = 8 * 1024;

/// Version-3 per-entry framing magic.
///
/// Version 3 widens marker graph/branch coordinates to their canonical 128-bit
/// representation. Recovery deliberately rejects the narrower version-2 shape:
/// accepting two shapes without a migration contract would make field boundaries
/// ambiguous and could alias distinct high-bit identities.
pub const ENTRY_MAGIC: [u8; 4] = *b"FGC3";

/// End sentinel for a complete version-3 entry.
const ENTRY_TRAILER_MAGIC: [u8; 4] = *b"FGE3";

const ENTRY_HEADER_BYTES: usize = 8;
const CHAIN_HASH_BYTES: usize = 32;
const ENTRY_TRAILER_BYTES: usize = 8;

/// The largest entry body the writer will ever emit.
///
/// This bound is load-bearing for the torn-tail rule rather than a defensive
/// habit: it is what lets recovery tell "the file ends early" from "the length
/// field is damaged". Without it, a length corrupted to a huge value reads
/// exactly like a truncated tail, and recovery would silently discard every
/// entry after it. A marker is a bounded record — `head_updates` is the only
/// variable part — so a body beyond this is not a marker this code wrote.
pub const MAX_ENTRY_BODY: usize = 64 * 1024;

/// A verified complete marker prefix and the commitment at one requested cut.
///
/// This is produced only by [`CommitCoordinator::scan_committed_prefix`]. The
/// scan validates every complete entry, including entries after the requested
/// checkpoint. It retains no marker bodies or branch-head table on return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitScanSummary {
    frontier: CommitSeq,
    chain_value: Digest,
    requested: CommitSeq,
    commitment: Option<Digest>,
}

impl CommitScanSummary {
    /// The last complete verified commit, or the origin for an empty log.
    pub fn frontier(&self) -> CommitSeq {
        self.frontier
    }

    /// The commitment to the complete verified prefix, not merely the
    /// requested checkpoint's prefix.
    pub fn chain_value(&self) -> Digest {
        self.chain_value
    }

    /// The commitment at the cut requested when this summary was scanned.
    ///
    /// A future cut returns `None`. A different cut also returns `None`: the
    /// summary is deliberately not a retained random-access marker history.
    pub fn checkpoint_commitment(&self, at: CommitSeq) -> Option<Digest> {
        (at == self.requested).then_some(self.commitment).flatten()
    }
}

/// Both history recovery and checkpoint-only selection use the same framed
/// scanner and marker admission law; only the retained output differs.
trait ScanCollector: Send {
    fn chain_value(&self) -> Digest;
    fn next_commit_seq(&self) -> Result<CommitSeq, ChainError>;
    fn check_torn_successor(
        &self,
        body: &[u8],
        complete: Option<&CommitMarker>,
    ) -> Result<(), ChainError>;
    fn append_marker(
        &mut self,
        marker: CommitMarker,
        stored_hash: Digest,
    ) -> Result<(), ChainVerifyFailure>;
}

impl ScanCollector for MarkerChain {
    fn chain_value(&self) -> Digest {
        self.chain_value()
    }

    fn next_commit_seq(&self) -> Result<CommitSeq, ChainError> {
        self.next_commit_seq()
    }

    fn check_torn_successor(
        &self,
        body: &[u8],
        complete: Option<&CommitMarker>,
    ) -> Result<(), ChainError> {
        self.check_torn_successor(body, complete)
    }

    fn append_marker(
        &mut self,
        marker: CommitMarker,
        stored_hash: Digest,
    ) -> Result<(), ChainVerifyFailure> {
        self.recover(marker, stored_hash)
    }
}

struct PrefixScan {
    prefix: MarkerPrefix,
    branch_probe: Option<(GraphId, BranchId, CommitSeq)>,
    recorded_branch: Option<MarkerRef>,
    requested: CommitSeq,
    commitment: Option<Digest>,
}

impl PrefixScan {
    fn new(requested: CommitSeq) -> Self {
        Self {
            prefix: MarkerPrefix::default(),
            branch_probe: None,
            recorded_branch: None,
            requested,
            commitment: (requested == CommitSeq::ORIGIN).then_some(CHAIN_ORIGIN),
        }
    }

    fn finish(self) -> CommitScanSummary {
        CommitScanSummary {
            frontier: self.prefix.frontier(),
            chain_value: self.prefix.chain_value(),
            requested: self.requested,
            commitment: self.commitment,
        }
    }
}

impl ScanCollector for PrefixScan {
    fn chain_value(&self) -> Digest {
        self.prefix.chain_value()
    }

    fn next_commit_seq(&self) -> Result<CommitSeq, ChainError> {
        self.prefix.next_commit_seq()
    }

    fn check_torn_successor(
        &self,
        body: &[u8],
        complete: Option<&CommitMarker>,
    ) -> Result<(), ChainError> {
        self.prefix.check_torn_successor(body, complete)
    }

    fn append_marker(
        &mut self,
        marker: CommitMarker,
        stored_hash: Digest,
    ) -> Result<(), ChainVerifyFailure> {
        // A marker can update several heads or only the global stream. Its
        // global identity alone does not establish coordinate membership.
        let matched = self.branch_probe.is_some_and(|(graph, branch, at)| {
            at.0 == marker.commit_seq
                && marker
                    .head_updates
                    .binary_search_by_key(&(graph, branch), |update| (update.graph, update.branch))
                    .is_ok()
        });
        self.prefix.recover(marker, stored_hash)?;
        if matched {
            self.recorded_branch = Some(MarkerRef {
                commit_seq: self.prefix.frontier(),
                marker_oid: ObjectId(self.prefix.chain_value().0),
            });
        }
        if self.prefix.frontier() == self.requested {
            self.commitment = Some(self.prefix.chain_value());
        }
        Ok(())
    }
}

/// Check the framing shape before accepting a body or a torn header.
/// A length prefix outside both bounds cannot be completed to a legal V3
/// marker by appending bytes.
fn entry_body_len(bytes: &[u8]) -> Result<usize, EntryDefect> {
    let magic_len = bytes.len().min(ENTRY_MAGIC.len());
    if bytes[..magic_len] != ENTRY_MAGIC[..magic_len] {
        return Err(EntryDefect::Corrupt);
    }
    let observed = bytes
        .get(ENTRY_MAGIC.len()..bytes.len().min(ENTRY_HEADER_BYTES))
        .ok_or(EntryDefect::Truncated)?;
    let min = (crate::marker::MIN_CANONICAL_MARKER_BYTES as u32).to_be_bytes();
    let max = (MAX_ENTRY_BODY as u32).to_be_bytes();
    if observed < &min[..observed.len()] || observed > &max[..observed.len()] {
        return Err(EntryDefect::Corrupt);
    }
    let encoded = observed.try_into().map_err(|_| EntryDefect::Truncated)?;
    Ok(u32::from_be_bytes(encoded) as usize)
}

/// A writer admits a successor before writing its first frame byte. Even
/// without a complete trailer, bytes that contradict the recovered chain
/// cannot be dismissed as an interrupted append.
fn check_torn_successor<C: ScanCollector>(frame: &[u8], chain: &C) -> Result<(), CommitError> {
    let expected = chain.next_commit_seq()?;
    let corrupt = || CommitError::CorruptLogEntry {
        commit_seq: expected.0,
    };
    let Some(body) = frame.get(ENTRY_HEADER_BYTES..) else {
        return chain.check_torn_successor(&[], None).map_err(|_| corrupt());
    };
    // V3 starts with the logical command sequence followed by the commit
    // sequence, both big-endian u64s. Check even a partially written number.
    if let Some(bytes) = body.get(8..) {
        let seen = bytes.len().min(8);
        if bytes[..seen] != expected.0.to_be_bytes()[..seen] {
            return Err(corrupt());
        }
    }
    let body_len = u32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]]) as usize;
    let marker = body
        .get(..body_len)
        .map(|complete| crate::marker::decode_canonical(complete).ok_or_else(corrupt))
        .transpose()?;
    chain
        .check_torn_successor(body, marker.as_ref())
        .map_err(|_| corrupt())
}

fn recovered_marker_error(failure: ChainVerifyFailure) -> CommitError {
    let commit_seq = failure.commit_seq;
    match failure.cause {
        ChainVerifyCause::DerivedValueMismatch => CommitError::ChainDiverged { commit_seq },
        ChainVerifyCause::Structure(_) => CommitError::CorruptLogEntry { commit_seq },
    }
}

fn scan_checkpoint(cx: &CommitCx) -> Result<(), CommitError> {
    cx.checkpoint().map_err(|error| {
        CommitError::Io(std::io::Error::new(std::io::ErrorKind::Interrupted, error))
    })
}

async fn read_bounded_capsule_container<R: AsyncRead + Unpin>(
    reader: R,
) -> Result<Vec<u8>, CapsuleError> {
    read_bounded_capsule_container_with_limit(reader, MAX_CAPSULE_CONTAINER_BYTES_V1).await
}

async fn read_bounded_capsule_container_with_limit<R: AsyncRead + Unpin>(
    reader: R,
    max: usize,
) -> Result<Vec<u8>, CapsuleError> {
    let probe_limit = max.saturating_add(1);
    let mut reader = reader.take(u64::try_from(probe_limit).unwrap_or(u64::MAX));
    let mut bytes = Vec::new();
    let mut chunk = [0u8; CAPSULE_READ_BUFFER_BYTES];
    loop {
        let read = reader.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        if bytes.capacity() - bytes.len() < read {
            bytes
                .try_reserve_exact(read)
                .map_err(|_| CapsuleError::AllocationFailed)?;
        }
        bytes.extend_from_slice(&chunk[..read]);
    }
    if bytes.len() > max {
        return Err(CapsuleError::ContainerTooLarge {
            observed_at_least: bytes.len(),
            max,
        });
    }
    Ok(bytes)
}

/// Why a commit or a recovery failed.
#[derive(Debug)]
pub enum CommitError {
    Io(std::io::Error),
    /// The marker violated a structural law of the chain.
    Chain(ChainError),
    /// The caller's capsule identity disagrees with the identity authenticated
    /// by the marker. Writing either object would create an unopenable commit.
    CapsuleRefMismatch {
        capsule_oid: ObjectId,
        marker_capsule_ref: ObjectId,
    },
    /// The marker body is outside the framing profile recovery accepts.
    MarkerTooLarge {
        body_len: usize,
        max_body_len: usize,
    },
    /// The content-addressed capsule path already exists with bytes other than
    /// the deterministic container this commit would publish. Existing
    /// capsule objects are immutable, so the coordinator refuses rather than
    /// overwrite either the prior object or evidence of corruption.
    CapsulePathConflict {
        capsule_oid: ObjectId,
    },
    /// A log entry before the final one is malformed. Unlike a torn tail this
    /// is corruption: entries preceding it were durable, so the damage is not
    /// explained by a crash.
    CorruptLogEntry {
        commit_seq: u64,
    },
    /// The recovered chain does not verify at this sequence.
    ChainDiverged {
        commit_seq: u64,
    },
    /// Sealing or recovering a capsule failed. A capsule that cannot be sealed
    /// must not be committed, and one that cannot be recovered is not a commit
    /// this database can honour.
    Capsule(CapsuleError),
    /// The installed steps-2–3 validator refused the draft. Unlike every
    /// other arm this is a verdict, not a failure: nothing durable was
    /// written, the sequence was not consumed, and the coordinator is not
    /// poisoned — the caller may repair the draft and resubmit.
    Rejected(ValidationRejection),
    /// Another live coordinator already owns this database's commit stream.
    /// Recovery and sequence allocation must never run concurrently against
    /// one log, even inside one process.
    WriterAlreadyOpen,
    /// A previous commit failed at or after the marker write, so this
    /// coordinator can no longer know whether the durable log contains that
    /// entry. Reopen the directory to find out.
    Poisoned,
}

impl core::fmt::Display for CommitError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "commit I/O failed: {error}"),
            Self::Chain(error) => write!(f, "marker rejected: {error}"),
            Self::CapsuleRefMismatch {
                capsule_oid,
                marker_capsule_ref,
            } => write!(
                f,
                "capsule identity {capsule_oid:?} disagrees with marker reference \
                 {marker_capsule_ref:?}"
            ),
            Self::MarkerTooLarge {
                body_len,
                max_body_len,
            } => write!(
                f,
                "marker body is {body_len} bytes, above the {max_body_len}-byte framing limit"
            ),
            Self::CapsulePathConflict { capsule_oid } => write!(
                f,
                "immutable capsule path for {capsule_oid:?} contains different bytes"
            ),
            Self::CorruptLogEntry { commit_seq } => {
                write!(f, "commit log entry at seq {commit_seq} is corrupt")
            }
            Self::ChainDiverged { commit_seq } => {
                write!(f, "commit chain diverges at seq {commit_seq}")
            }
            Self::Capsule(error) => write!(f, "capsule: {error}"),
            Self::Rejected(rejection) => write!(f, "commit not published: {rejection}"),
            Self::WriterAlreadyOpen => {
                f.write_str("another commit coordinator already owns this database")
            }
            Self::Poisoned => write!(
                f,
                "coordinator poisoned by an interrupted commit; reopen the database directory"
            ),
        }
    }
}

impl core::error::Error for CommitError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Chain(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for CommitError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<CapsuleError> for CommitError {
    fn from(error: CapsuleError) -> Self {
        Self::Capsule(error)
    }
}

impl From<ChainError> for CommitError {
    fn from(error: ChainError) -> Self {
        Self::Chain(error)
    }
}

/// Where a commit may be interrupted. Test-facing: the crash-point matrix
/// (§15) needs to place a failure at an exact instant, and naming the instants
/// in the protocol itself keeps the test honest about which step it stopped
/// after.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashPoint {
    /// Before anything is written. Nothing durable changes.
    BeforeCapsule,
    /// Capsule bytes written, D1 barrier NOT reached.
    AfterCapsuleBeforeD1,
    /// The capsule inode is durable, but its entry in `capsules/` is not yet
    /// directory-durable.
    AfterCapsuleFileSyncBeforeDirectorySync,
    /// The capsule entry is durable inside `capsules/`, but the database
    /// directory has not yet made a newly opened capsule directory durable.
    AfterCapsuleDirectorySyncBeforeParentDirectorySync,
    /// D1 complete: the capsule is durable, but no marker exists yet.
    AfterD1,
    /// Marker bytes appended, D2 barrier NOT reached.
    AfterMarkerBeforeD2,
    /// The marker-log inode is durable, but a newly created `commits.log`
    /// entry has not yet been made durable in the database directory.
    AfterMarkerFileSyncBeforeDirectorySync,
}

/// The single-actor commit coordinator.
///
/// One actor allocates every `CommitSeq`, which is what makes the sequence
/// gap-free without coordination: there is no second allocator to race. The
/// type retains a process-death-released whole-file lease for its lifetime, so
/// a caller cannot hold two coordinators over one log.
///
/// Every durable read and write goes through the [`Vfs`] the coordinator was
/// opened with; production is [`UnixVfs`], the lab hands in a faulting one.
/// The one deliberate exception is the writer lease below.
#[derive(Debug)]
pub struct CommitCoordinator<V: Vfs = UnixVfs> {
    vfs: V,
    dir: PathBuf,
    /// The whole-file lock is process-liveness authority, not durable state:
    /// it is released by process death and never read back. `Vfs` has no lock
    /// surface — a faulting filesystem that could "lie" about lock ownership
    /// would model nothing real — so the lease stays on `std::fs` on purpose.
    _writer_lease: std::fs::File,
    keys: CapsuleKeys,
    chain: MarkerChain,
    /// The steps-2–3 validation seam (plan §5.2), consulted once per commit
    /// before the first durable byte. Opens as the deterministic
    /// [`PassThroughValidator`]; the w4 validator stack replaces the instance
    /// via [`CommitCoordinator::set_validator`], never the seam.
    validator: Box<dyn CommitValidator + Send + Sync>,
    discarded_tail_bytes: usize,
    poisoned: bool,
    capsule_directory_parent_sync_pending: bool,
    commit_log_parent_sync_pending: bool,
}

impl<V: Vfs> Drop for CommitCoordinator<V> {
    fn drop(&mut self) {
        // `flock` ownership follows the open file description on Unix. A
        // descriptor duplicated by `fork` or `try_clone` can therefore keep
        // the lease alive after this coordinator's descriptor closes, even
        // though the process that owned the coordinator has dropped it. An
        // explicit unlock changes the shared lock state before close, so a
        // transient fork-to-exec child cannot make an immediate authoritative
        // reopen nondeterministically report `WriterAlreadyOpen`.
        //
        // Drop cannot return an I/O error. Closing this descriptor remains the
        // platform fallback if explicit unlock is unsupported or fails.
        let _ = self._writer_lease.unlock();
    }
}

/// How an entry failed to decode. The two arms ARE the torn-tail rule: bytes
/// missing at the end of the file is a crash, bytes present but wrong is
/// damage. See [`CommitCoordinator::recover_chain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryDefect {
    /// Fewer bytes remain than a complete entry needs.
    Truncated,
    /// Enough bytes are present, but they are not an entry this writer emitted.
    Corrupt,
}

/// One decoded commit-log frame and one bounded reader step. Naming both keeps
/// the streaming reader's result vocabulary legible without boxing a marker on
/// every successful entry.
type DecodedEntry = (CommitMarker, Digest, usize);
type EntryRead = Option<Result<DecodedEntry, EntryDefect>>;

impl CommitCoordinator<UnixVfs> {
    /// Open a database directory's commit stream on the real filesystem,
    /// recovering whatever is durable.
    pub async fn open(
        cx: &CommitCx,
        database_dir: impl AsRef<Path>,
        keys: CapsuleKeys,
    ) -> Result<Self, CommitError> {
        Self::open_with_vfs(cx, UnixVfs::new(), database_dir, keys).await
    }
}

impl<V: Vfs> CommitCoordinator<V> {
    /// Open a database directory's commit stream through an explicit [`Vfs`],
    /// recovering whatever is durable. This is the constructor the lab uses to
    /// interpose a faulting filesystem; [`CommitCoordinator::open`] is the
    /// production shape.
    pub async fn open_with_vfs(
        cx: &CommitCx,
        vfs: V,
        database_dir: impl AsRef<Path>,
        keys: CapsuleKeys,
    ) -> Result<Self, CommitError> {
        let dir = database_dir.as_ref().to_path_buf();
        let writer_lease = Self::acquire_writer_lease(cx, &dir)?;
        let capsule_dir = dir.join(CAPSULE_DIR);
        cx.with_restriction_async(async {
            match vfs.create_dir(&capsule_dir).await {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    if !vfs
                        .symlink_metadata(&capsule_dir)
                        .await?
                        .file_type()
                        .is_dir()
                    {
                        return Err(CommitError::from(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "capsule path exists but is not a directory",
                        )));
                    }
                    Ok(())
                }
                Err(error) => Err(error.into()),
            }
        })
        .await?;
        let (chain, discarded_tail_bytes) = Self::recover_chain(cx, &vfs, &dir, true).await?;
        Ok(Self {
            vfs,
            dir,
            _writer_lease: writer_lease,
            keys,
            chain,
            validator: Box::new(PassThroughValidator),
            discarded_tail_bytes,
            poisoned: false,
            // Re-sync once after every open. This both closes a newly created
            // directory/log entry and safely repairs the uncertainty left by
            // an earlier process that failed between inode and parent sync.
            capsule_directory_parent_sync_pending: true,
            commit_log_parent_sync_pending: true,
        })
    }

    /// Mint the sole live-writer authority before recovery can inspect or
    /// truncate the log. Opening an independent descriptor is load-bearing:
    /// duplicated handles can share lock ownership on some platforms, whereas
    /// independent opens contend both within one process and across processes.
    fn acquire_writer_lease(cx: &CommitCx, dir: &Path) -> Result<std::fs::File, CommitError> {
        cx.with_restriction(|| {
            let path = dir.join(COORDINATOR_LOCK_NAME);
            let lease = match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    if !std::fs::symlink_metadata(&path)?.file_type().is_file() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "commit coordinator lock path exists but is not a regular file",
                        )
                        .into());
                    }
                    std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&path)?
                }
                Err(error) => return Err(error.into()),
            };
            match lease.try_lock() {
                Ok(()) => Ok(lease),
                Err(TryLockError::WouldBlock) => Err(CommitError::WriterAlreadyOpen),
                Err(TryLockError::Error(error)) => Err(error.into()),
            }
        })
    }

    pub fn chain(&self) -> &MarkerChain {
        &self.chain
    }

    /// The committed marker chain, read WITHOUT the writer lease and without
    /// repairing anything, for a read-only observer of a database that a live
    /// writer (another process, or another handle) may be appending to. The
    /// opened log's length fixes the scan boundary: later appends belong to a
    /// subsequent scan. The chain stops at the last complete entry within that
    /// boundary; damage to a complete entry or a shrinking log still fails
    /// closed. A missing log is an empty chain, as for `open`.
    pub async fn scan_committed_chain(
        cx: &CommitCx,
        vfs: &V,
        database_dir: impl AsRef<Path>,
    ) -> Result<MarkerChain, CommitError> {
        Self::recover_chain(cx, vfs, database_dir.as_ref(), false)
            .await
            .map(|(chain, _)| chain)
    }

    /// Verify the complete committed prefix without retaining its history.
    ///
    /// Like [`Self::scan_committed_chain`], this takes no writer lease, writes
    /// nothing, ignores only a genuinely torn final entry within the captured
    /// log extent, and refuses damage to any complete entry. Finding `requested`
    /// does not stop the scan: a checkpoint selector must still detect later
    /// commits and corrupt suffixes within that extent. A concurrent writer
    /// cannot extend the scan by appending more entries after it starts.
    ///
    /// Working memory is bounded by one maximum frame and the current head for
    /// each distinct graph/branch, rather than by the number of commits. The
    /// returned summary retains just the verified frontier and two commitments;
    /// origin is a valid requested cut, and a future cut has no commitment.
    pub async fn scan_committed_prefix(
        cx: &CommitCx,
        vfs: &V,
        database_dir: impl AsRef<Path>,
        requested: CommitSeq,
    ) -> Result<CommitScanSummary, CommitError> {
        let mut scan = PrefixScan::new(requested);
        Self::scan_chain_into(cx, vfs, database_dir.as_ref(), false, &mut scan).await?;
        Ok(scan.finish())
    }

    /// Select a checkpoint commitment and authenticate an exact branch update
    /// in the same captured log extent. The probe may precede the checkpoint.
    /// A global-only marker, another coordinate, or the wrong digest misses.
    /// Corruption anywhere in the captured complete prefix is an error even
    /// after a match. No marker history is retained.
    pub async fn scan_committed_branch_prefix(
        cx: &CommitCx,
        vfs: &V,
        database_dir: impl AsRef<Path>,
        checkpoint: CommitSeq,
        graph: GraphId,
        branch: BranchId,
        at: MarkerRef,
    ) -> Result<(CommitScanSummary, bool), CommitError> {
        Self::scan_committed_branch_at(
            cx,
            vfs,
            database_dir,
            checkpoint,
            graph,
            branch,
            at.commit_seq,
        )
        .await
        .map(|(scan, marker)| (scan, marker == Some(at)))
    }

    /// Resolve the recorded coordinate update at one sequence while validating
    /// the checkpoint against the same captured log. A global-only marker or
    /// an unrelated coordinate returns no revision, even if an older head exists.
    pub async fn scan_committed_branch_at(
        cx: &CommitCx,
        vfs: &V,
        database_dir: impl AsRef<Path>,
        checkpoint: CommitSeq,
        graph: GraphId,
        branch: BranchId,
        sequence: CommitSeq,
    ) -> Result<(CommitScanSummary, Option<MarkerRef>), CommitError> {
        let mut scan = PrefixScan::new(checkpoint);
        scan.branch_probe = Some((graph, branch, sequence));
        Self::scan_chain_into(cx, vfs, database_dir.as_ref(), false, &mut scan).await?;
        let marker = scan.recorded_branch;
        Ok((scan.finish(), marker))
    }

    /// Install the steps-2–3 validator every subsequent commit is judged by.
    ///
    /// This is how the w4 stack (FCW/SSI validation, merge ladder,
    /// constraints, durable-quota ledger) plugs into the protocol. Replacing
    /// the validator affects only future drafts: verdicts already rendered
    /// licensed exactly the drafts they saw.
    pub fn set_validator(&mut self, validator: Box<dyn CommitValidator + Send + Sync>) {
        self.validator = validator;
    }

    /// The directory whose durable stream this coordinator owns.
    ///
    /// Recovery/verification layers use its canonical identity to bind
    /// independently materialized reference views to one database. They must not
    /// reconstruct this path from capsule or log filenames, which are private
    /// storage details.
    pub fn database_dir(&self) -> &Path {
        &self.dir
    }

    /// Bytes of partial entry this open discarded as a torn tail.
    ///
    /// Reported rather than swallowed: discarding a tail is correct, but it is
    /// also the signature of a crash mid-D2, and an operator investigating a
    /// missing write is entitled to see that recovery dropped something.
    pub fn discarded_tail_bytes(&self) -> usize {
        self.discarded_tail_bytes
    }

    /// Has an interrupted commit left this coordinator unable to speak for the
    /// durable log?
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    pub fn next_commit_seq(&self) -> Result<CommitSeq, ChainError> {
        self.chain.next_commit_seq()
    }

    fn log_path(&self) -> PathBuf {
        self.dir.join(COMMIT_LOG_NAME)
    }

    fn capsule_path(dir: &Path, capsule_oid: ObjectId) -> PathBuf {
        let mut name = String::with_capacity(64);
        for byte in capsule_oid.0 {
            name.push(char::from_digit(u32::from(byte >> 4), 16).expect("nibble"));
            name.push(char::from_digit(u32::from(byte & 0xf), 16).expect("nibble"));
        }
        dir.join(CAPSULE_DIR).join(format!("{name}.capsule"))
    }

    /// Compare a freshly opened existing capsule with the bytes deterministic
    /// sealing produced for the same object identity.
    ///
    /// This is deliberately streaming: a capsule is already materialized once
    /// for publication, and deduplication must not require another
    /// capsule-sized allocation. A strict exact prefix can be the residue of
    /// an interrupted pre-D1 write; it is eligible for completion only after
    /// the caller proves that no committed marker names it. Different bytes
    /// and overlong files are conflicts; genuine read failures remain I/O
    /// errors. The cursor is left at the verified prefix's end.
    async fn existing_capsule_prefix_len(
        cx: &impl StorageReadCx,
        file: &mut V::File,
        expected: &[u8],
    ) -> Result<Option<usize>, CommitError> {
        cx.with_restriction_async(async {
            let expected_len = u64::try_from(expected.len()).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "capsule container length does not fit u64",
                )
            })?;
            let metadata = file.metadata().await?;
            if !metadata.file_type().is_file() || metadata.len() > expected_len {
                return Ok(None);
            }
            // The preceding comparison proves this fits the expected Vec's
            // addressable length, including on a narrower host.
            let prefix_len = metadata.len() as usize;

            let mut actual = [0u8; CAPSULE_COMPARE_BUFFER_BYTES];
            for expected_chunk in expected[..prefix_len].chunks(actual.len()) {
                match file.read_exact(&mut actual[..expected_chunk.len()]).await {
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                        return Ok(None);
                    }
                    Err(error) => return Err(error.into()),
                }
                // ubs:ignore -- durable encrypted container bytes, not secret material.
                if actual[..expected_chunk.len()] != expected_chunk[..] {
                    return Ok(None);
                }
            }

            // Defend the exact comparison against a file that grew after the
            // metadata read. Same-directory writer exclusion is a separate
            // protocol concern, but accepting bytes we did not compare would still
            // be wrong here.
            let mut trailing = [0u8; 1];
            Ok((file.read(&mut trailing).await? == 0).then_some(prefix_len))
        })
        .await
    }

    /// A partial canonical pathname is still uncommitted staging, but a hard
    /// link could alias a different, already referenced capsule. Completion
    /// therefore requires an exclusive regular-file inode. Like Strata's
    /// staging probe, this uses the capability-scoped host metadata because
    /// Vfs metadata has no link count; supported lab VFSes retain real shadow
    /// inodes. Unknown link counts fail closed.
    fn incomplete_capsule_inode_is_exclusive(cx: &CommitCx, path: &Path) -> bool {
        let Ok(metadata) = cx.with_restriction(|| std::fs::symlink_metadata(path)) else {
            return false;
        };
        if !metadata.file_type().is_file() {
            return false;
        }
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
            false
        }
    }

    /// Read a durable capsule's bytes back.
    ///
    /// Recovery needs this and nothing else could provide it: the capsule file
    /// name is derived from the object id by a private rule, so a caller that
    /// had to rebuild the path would be duplicating that rule and would drift
    /// from it the first time it changed.
    ///
    /// The bytes are returned UNINTERPRETED. This layer knows a capsule is
    /// content addressed and durable; what the bytes *mean* belongs to whoever
    /// wrote them, and the marker already carries the digests that let a reader
    /// prove it got the object it asked for.
    pub async fn read_capsule(
        &self,
        cx: &impl StorageReadCx,
        capsule_oid: ObjectId,
        verification: &mut dyn crate::identity::CryptoVerificationSink,
    ) -> Result<Vec<u8>, CommitError> {
        cx.with_restriction_async(Self::read_capsule_from(
            &self.vfs,
            &self.dir,
            &self.keys,
            capsule_oid,
            verification,
        ))
        .await
    }

    async fn read_capsule_from(
        vfs: &V,
        dir: &Path,
        keys: &CapsuleKeys,
        capsule_oid: ObjectId,
        verification: &mut dyn CryptoVerificationSink,
    ) -> Result<Vec<u8>, CommitError> {
        let file = vfs.open_read(&Self::capsule_path(dir, capsule_oid)).await?;
        let container = read_bounded_capsule_container(file).await?;
        let (descriptor, symbols) = decode_container(&container)?;
        Ok(keys.recover(&descriptor, &symbols, capsule_oid, verification)?)
    }

    /// Inspect the committed prefix and atomically restore each recoverable
    /// capsule's original encoding. The lifetime writer lease excludes another
    /// coordinator, and borrowing this handle excludes concurrent commits.
    pub async fn scrub_capsules(
        &self,
        cx: &CommitCx,
        through: CommitSeq,
        crash_at: Option<ScrubCrashPoint>,
        verification: &mut dyn CryptoVerificationSink,
    ) -> Result<CapsuleScrubSummary, CommitError> {
        if self.poisoned {
            return Err(CommitError::Poisoned);
        }
        let mut seen = BTreeSet::new();
        let mut summary = CapsuleScrubSummary::default();
        for entry in self.chain.entries() {
            if entry.marker.commit_seq > through.0 {
                break;
            }
            let EffectSource::Local {
                capsule_ref: object_id,
                ..
            } = entry.marker.effect_source;
            if !seen.insert(object_id) {
                continue;
            }
            summary.objects += 1;
            match self
                .scrub_one(cx, object_id, crash_at, verification)
                .await?
            {
                ScrubDisposition::Intact => summary.clean.push(object_id),
                ScrubDisposition::Repaired => summary.repaired.push(object_id),
                ScrubDisposition::Lost(reason) => {
                    summary.lost.push(LostCapsule { object_id, reason })
                }
            }
        }
        Ok(summary)
    }

    async fn scrub_one(
        &self,
        cx: &CommitCx,
        object_id: ObjectId,
        crash_at: Option<ScrubCrashPoint>,
        verification: &mut dyn CryptoVerificationSink,
    ) -> Result<ScrubDisposition, CommitError> {
        let path = Self::capsule_path(&self.dir, object_id);
        let read = cx
            .with_restriction_async(async {
                let file = self.vfs.open_read(&path).await.map_err(CapsuleError::Io)?;
                let bytes = read_bounded_capsule_container(file).await?;
                decode_container(&bytes)
            })
            .await;
        let (descriptor, symbols) = match read {
            Ok(value) => value,
            Err(error) => {
                return Ok(ScrubDisposition::Lost(capsule_loss(error)?));
            }
        };
        let encoding = match descriptor.validated_encoding(object_id, verification) {
            Ok(encoding) => encoding,
            Err(error) => {
                return Ok(ScrubDisposition::Lost(capsule_loss(error)?));
            }
        };
        let report = scrub_object(
            &encoding,
            &symbols,
            RecoveryTarget {
                k_oid: self.keys.k_oid(),
                namespace: self.keys.namespace(),
                object_id,
                canonical_header: &[],
                protected_len: descriptor.protected_len() as usize,
            },
            self.keys.dek(),
            verification,
        );
        if let ScrubVerdict::Lost { reason } = report.verdict {
            return Ok(ScrubDisposition::Lost(reason));
        }
        // Intact describes only supplied symbols. A truncated tail or an
        // authenticated duplicate can still leave the canonical inventory
        // short of its registered source-plus-repair budget.
        let expected = report.source_symbols + descriptor.repair_symbols as usize;
        let complete = if matches!(report.verdict, ScrubVerdict::Intact)
            && symbols.len() == expected
            && report.symbols_distinct_authentic == expected
        {
            symbols.iter().all(|bytes| {
                SymbolRecord::verify(bytes, &encoding, self.keys.dek(), verification).is_ok_and(
                    |record| record.source_block == 0 && (record.esi as usize) < expected,
                )
            })
        } else {
            false
        };
        if complete {
            return Ok(ScrubDisposition::Intact);
        }
        let repaired = match self
            .keys
            .repair(&descriptor, &symbols, object_id, verification)
        {
            Ok(repaired) => repaired,
            Err(error) => {
                return Ok(ScrubDisposition::Lost(capsule_loss(error)?));
            }
        };
        let bytes = encode_container(&repaired);
        self.replace_scrubbed_capsule(cx, &path, &bytes, crash_at)
            .await?;
        Ok(ScrubDisposition::Repaired)
    }

    async fn replace_scrubbed_capsule(
        &self,
        cx: &CommitCx,
        path: &Path,
        bytes: &[u8],
        crash_at: Option<ScrubCrashPoint>,
    ) -> Result<(), CommitError> {
        cx.with_restriction_async(async {
            // Never reuse a partial staging inode from an interrupted attempt.
            // create_new also makes simultaneous scrub attempts collision-safe.
            let mut attempt = 0u64;
            let (temporary, mut file) = loop {
                let temporary = path.with_extension(format!("scrub-{attempt}.tmp"));
                match self
                    .vfs
                    .open(&temporary, &OpenOptions::new().write(true).create_new(true))
                    .await
                {
                    Ok(file) => break (temporary, file),
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        attempt = attempt.checked_add(1).ok_or_else(|| {
                            std::io::Error::new(
                                std::io::ErrorKind::AlreadyExists,
                                "scrub temporary names exhausted",
                            )
                        })?;
                    }
                    Err(error) => return Err(CommitError::Io(error)),
                }
            };
            scrub_stop(crash_at, ScrubCrashPoint::AfterTempCreate)?;
            file.write_all(bytes).await?;
            scrub_stop(crash_at, ScrubCrashPoint::AfterTempWrite)?;
            file.flush().await?;
            scrub_stop(crash_at, ScrubCrashPoint::AfterTempFlush)?;
            sync_file(cx, &mut file).await?;
            scrub_stop(crash_at, ScrubCrashPoint::AfterTempFileSync)?;
            self.vfs.rename(&temporary, path).await?;
            scrub_stop(crash_at, ScrubCrashPoint::AfterRename)?;
            sync_directory(cx, &self.vfs, &self.dir.join(CAPSULE_DIR)).await?;
            scrub_stop(crash_at, ScrubCrashPoint::AfterDirectorySync)?;
            Ok(())
        })
        .await
    }

    /// The identity `plaintext` will have as a capsule under this database's
    /// keys, without sealing it.
    pub fn capsule_id(&self, plaintext: &[u8]) -> ObjectId {
        self.keys.identify(plaintext)
    }

    pub fn keys(&self) -> &CapsuleKeys {
        &self.keys
    }

    /// Does a non-empty regular capsule pathname exist?
    ///
    /// This is a presence predicate, not proof that D1 completed. In
    /// particular, `create_new` followed by a zero-byte write refusal leaves an
    /// empty staging pathname; that is neither a capsule nor an orphan.
    pub async fn capsule_exists(&self, cx: &impl StorageReadCx, capsule_oid: ObjectId) -> bool {
        cx.with_restriction_async(async {
            matches!(
                self.vfs
                    .symlink_metadata(&Self::capsule_path(&self.dir, capsule_oid))
                    .await,
                Ok(metadata) if metadata.is_file() && !metadata.is_empty()
            )
        })
        .await
    }

    /// The file component of a durability barrier, named for the same reason
    /// `RootStore`'s is: it is the step a benchmark is most tempted to drop,
    /// and doctrine 7 forbids reporting a non-durable mode as a result. D1 and
    /// D2 compose this inode sync with every directory sync their creation
    /// operations owe.
    ///
    /// It goes through the capability context because that boundary is where a
    /// lab runtime attaches fsync lies, latency, and crash injection — the two
    /// barriers are exactly the instants a durability test needs to control.
    async fn barrier(cx: &CommitCx, file: &mut V::File) -> Result<(), CommitError> {
        sync_file(cx, file).await?;
        Ok(())
    }

    /// Reinforce one completed logical barrier against one transient sync lie.
    ///
    /// A same-media readback cannot certify durability: the kernel may satisfy
    /// it from the same dirty cache whose flush just lied. Repeating the sync
    /// on the still-open handle is different. If the first successful call was
    /// a transient no-op, the dirty bytes remain attached to this handle and a
    /// later honest call persists them before publication advances. The lab
    /// VFS models exactly that write-back behavior.
    ///
    /// This is deliberately a bounded hardening, not a claim that software can
    /// prove truthful hardware. The registered filesystem profile still owns
    /// the base guarantee that a successful flush is durable; this extra call
    /// prevents one transient successful no-op from becoming an acknowledged
    /// loss. D1 and D2 remain the protocol's two *logical* barriers.
    async fn reinforce_barrier(cx: &CommitCx, file: &mut V::File) -> Result<(), CommitError> {
        sync_file(cx, file).await?;
        Ok(())
    }

    fn capsule_is_referenced(&self, capsule_oid: ObjectId) -> bool {
        self.chain.entries().iter().any(|entry| {
            matches!(
                &entry.marker.effect_source,
                EffectSource::Local { capsule_ref, .. } if *capsule_ref == capsule_oid
            )
        })
    }

    /// Tear `bytes` off the end of the commit log, modelling a crash that left
    /// an un-fsynced entry only partly written.
    ///
    /// Test-facing, and it exists because the honest crash model for
    /// `AfterMarkerBeforeD2` is that those bytes MAY be lost: a suite that only
    /// exercised "the tail happened to survive" would never reach the torn-tail
    /// rule it claims to test. Takes a path rather than `&mut self` so a test
    /// can tear the log with no coordinator alive — which is what a crash
    /// actually looks like from the file's side.
    pub fn tear_log_tail_for_test(
        database_dir: impl AsRef<Path>,
        bytes: u64,
    ) -> Result<(), CommitError> {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(database_dir.as_ref().join(COMMIT_LOG_NAME))?;
        let len = file.metadata()?.len();
        file.set_len(len.saturating_sub(bytes))?;
        Ok(())
    }

    /// Commit: build → D1 → marker → D2.
    ///
    /// `marker_for` receives the allocated `commit_seq` and returns the marker
    /// to append. It is a callback because the sequence is allocated HERE, by
    /// the single actor — a caller that chose its own sequence could not be
    /// gap-free.
    pub async fn commit(
        &mut self,
        cx: &CommitCx,
        plaintext: &[u8],
        marker_for: impl FnOnce(u64, ObjectId) -> CommitMarker,
    ) -> Result<MarkerRef, CommitError> {
        self.commit_with_crash(cx, plaintext, marker_for, None)
            .await
    }

    /// Commit, optionally stopping at a crash point. The crash path is the
    /// same code as the durable path up to the stopping instant, which is the
    /// only way a crash test says anything about the real protocol.
    pub async fn commit_with_crash(
        &mut self,
        cx: &CommitCx,
        plaintext: &[u8],
        marker_for: impl FnOnce(u64, ObjectId) -> CommitMarker,
        crash_at: Option<CrashPoint>,
    ) -> Result<MarkerRef, CommitError> {
        if self.poisoned {
            return Err(CommitError::Poisoned);
        }
        let commit_seq = self.next_commit_seq()?.0;
        if crash_at == Some(CrashPoint::BeforeCapsule) {
            return Err(CommitError::Io(std::io::Error::other(
                "crash: before capsule",
            )));
        }

        // ---- Validate the marker and its framing BEFORE writing the capsule.
        // Writer/reader symmetry is a durability law: acknowledging a marker
        // that recovery must reject is data loss on the next restart. The
        // capsule reference is part of the marker's authenticated transcript,
        // so it must name the exact object this call is about.
        // ---- Seal the capsule. The identity is DERIVED from the bytes, never
        // accepted from the caller, so it is impossible to name one object and
        // store another. `marker_for` is handed the derived id precisely so it
        // can name the right one.
        let sealed = self.keys.seal(plaintext)?;
        let capsule_oid = sealed.object_id;

        let marker = marker_for(commit_seq, capsule_oid);
        let marker_capsule_ref = match &marker.effect_source {
            EffectSource::Local { capsule_ref, .. } => *capsule_ref,
        };
        // ubs:ignore -- authenticated public object identity, not secret material.
        if marker_capsule_ref != capsule_oid {
            return Err(CommitError::CapsuleRefMismatch {
                capsule_oid,
                marker_capsule_ref,
            });
        }
        let chained = self.chain.validate(&marker)?;
        let chain_hash = chained.chain_hash;
        let entry = Self::encode_entry(&marker, chain_hash)?;
        let marker_ref = MarkerRef {
            marker_oid: chained.marker_oid,
            commit_seq: CommitSeq(chained.marker.commit_seq),
        };

        // ---- Steps 2–3: the validation seam. The draft is structurally
        // complete (sealed, chained, framed) and nothing is durable yet, so a
        // rejection aborts with no durable trace, no consumed sequence, and
        // no poisoning — the one point in the protocol where refusing is
        // free. The validator receives no Cx on purpose: see crate::validate.
        self.validator
            .validate(&CommitDraft {
                commit_seq: CommitSeq(commit_seq),
                capsule_oid,
                capsule_plaintext: plaintext,
                marker: &marker,
            })
            .map_err(CommitError::Rejected)?;

        // ---- Build + D1: the capsule becomes durable BEFORE any marker can
        // name it. A marker pointing at non-durable bytes would be a commit
        // pointing at bytes that may not exist.
        let capsule_path = Self::capsule_path(&self.dir, capsule_oid);
        let encoded_capsule = encode_container(&sealed);
        let mut capsule_file = match self
            .vfs
            .open(
                &capsule_path,
                &OpenOptions::new().read(true).write(true).create_new(true),
            )
            .await
        {
            Ok(mut file) => {
                file.write_all(&encoded_capsule).await?;
                file.flush().await?;
                file
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let metadata = cx
                    .with_restriction_async(self.vfs.symlink_metadata(&capsule_path))
                    .await?;
                if !metadata.file_type().is_file() {
                    return Err(CommitError::CapsulePathConflict { capsule_oid });
                }
                let mut file = cx
                    .with_restriction_async(self.vfs.open_read(&capsule_path))
                    .await?;
                let prefix_len =
                    Self::existing_capsule_prefix_len(cx, &mut file, &encoded_capsule).await?;
                if prefix_len == Some(encoded_capsule.len()) {
                    file
                } else if prefix_len.is_some() && !self.capsule_is_referenced(capsule_oid) {
                    // `create_new` publishes the pathname before the first
                    // write. Failure or cancellation may leave an exact
                    // nonempty prefix too. Finish only an unreferenced prefix,
                    // without truncating or overwriting any accepted byte.
                    // Revalidate the reopened handle: the earlier read-only
                    // comparison cannot authorize writing another path target.
                    drop(file);
                    if !Self::incomplete_capsule_inode_is_exclusive(cx, &capsule_path) {
                        return Err(CommitError::CapsulePathConflict { capsule_oid });
                    }
                    let mut repair = self
                        .vfs
                        .open(&capsule_path, &OpenOptions::new().read(true).write(true))
                        .await?;
                    let Some(prefix_len) =
                        Self::existing_capsule_prefix_len(cx, &mut repair, &encoded_capsule)
                            .await?
                    else {
                        return Err(CommitError::CapsulePathConflict { capsule_oid });
                    };
                    if !Self::incomplete_capsule_inode_is_exclusive(cx, &capsule_path) {
                        return Err(CommitError::CapsulePathConflict { capsule_oid });
                    }
                    repair.write_all(&encoded_capsule[prefix_len..]).await?;
                    repair.flush().await?;
                    repair
                } else {
                    return Err(CommitError::CapsulePathConflict { capsule_oid });
                }
            }
            Err(error) => return Err(error.into()),
        };
        if crash_at == Some(CrashPoint::AfterCapsuleBeforeD1) {
            return Err(CommitError::Io(std::io::Error::other("crash: before D1")));
        }
        let capsule_dir = self.dir.join(CAPSULE_DIR);
        sync_created_entry(cx, &self.vfs, &mut capsule_file, &capsule_dir, || {
            if crash_at == Some(CrashPoint::AfterCapsuleFileSyncBeforeDirectorySync) {
                return Err(std::io::Error::other(
                    "crash: capsule inode durable before directory entry",
                ));
            }
            Ok(())
        })
        .await?;
        if self.capsule_directory_parent_sync_pending {
            if crash_at == Some(CrashPoint::AfterCapsuleDirectorySyncBeforeParentDirectorySync) {
                return Err(CommitError::Io(std::io::Error::other(
                    "crash: capsule directory durable before database directory entry",
                )));
            }
            sync_directory(cx, &self.vfs, &self.dir).await?;
            self.capsule_directory_parent_sync_pending = false;
        }
        // `sync_created_entry` performed D1's primary file sync. Keep the
        // handle live for one reinforcement before any marker may name it.
        Self::reinforce_barrier(cx, &mut capsule_file).await?;
        if crash_at == Some(CrashPoint::AfterD1) {
            return Err(CommitError::Io(std::io::Error::other("crash: after D1")));
        }

        // ---- The marker. Every structural and framing law was checked before
        // D1, so a log entry that exists is an entry recovery can decode.
        let log_path = self.log_path();
        // The log is append-only by protocol, not by open mode. O_APPEND's
        // write-position atomicity is not load-bearing under the exclusive
        // writer lease, and an append-mode cursor is the one piece of open
        // state a `Vfs` implementation cannot observe (`OpenOptions` exposes
        // no getters) — so the position is taken explicitly, where every
        // implementation of the trait can honour it.
        let (mut log, log_created) = match self
            .vfs
            .open(&log_path, &OpenOptions::new().write(true).create_new(true))
            .await
        {
            Ok(file) => (file, true),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (
                self.vfs
                    .open(&log_path, &OpenOptions::new().write(true))
                    .await?,
                false,
            ),
            Err(error) => return Err(error.into()),
        };
        log.seek(std::io::SeekFrom::End(0)).await?;

        // Past this point the durable log MAY contain this entry, so this
        // coordinator can no longer know the truth by looking at itself. It is
        // poisoned until someone reopens the directory and reads what is
        // actually there. Without this, a caller that ignored the error and
        // committed again would re-issue `commit_seq` and append a duplicate —
        // turning a survivable crash into a log that fails recovery outright.
        self.poisoned = true;
        log.write_all(&entry).await?;
        log.flush().await?;
        if crash_at == Some(CrashPoint::AfterMarkerBeforeD2) {
            return Err(CommitError::Io(std::io::Error::other("crash: before D2")));
        }
        if log_created || self.commit_log_parent_sync_pending {
            sync_created_entry(cx, &self.vfs, &mut log, &self.dir, || {
                if crash_at == Some(CrashPoint::AfterMarkerFileSyncBeforeDirectorySync) {
                    return Err(std::io::Error::other(
                        "crash: marker-log inode durable before directory entry",
                    ));
                }
                Ok(())
            })
            .await?;
            self.commit_log_parent_sync_pending = false;
        } else {
            Self::barrier(cx, &mut log).await?;
            if crash_at == Some(CrashPoint::AfterMarkerFileSyncBeforeDirectorySync) {
                return Err(CommitError::Io(std::io::Error::other(
                    "crash: marker-log inode durable",
                )));
            }
        }
        // The branch above performed D2's primary file sync. A commit is not
        // acknowledged until one reinforcement has had the opportunity to
        // persist bytes a transient successful no-op left dirty.
        Self::reinforce_barrier(cx, &mut log).await?;

        // Only now is the commit real, so only now does in-memory state move.
        self.chain.adopt(chained)?;
        self.poisoned = false;
        Ok(marker_ref)
    }

    /// One log entry: version magic, length, canonical marker bytes, chain
    /// hash, duplicated length, trailer magic.
    ///
    /// The trailer makes a complete frame self-delimiting without trusting the
    /// leading length. The chain hash is stored rather than recomputed on the
    /// fly so recovery can detect content tampering as well as framing damage.
    fn encode_entry(marker: &CommitMarker, chain_hash: Digest) -> Result<Vec<u8>, CommitError> {
        let body = marker.canonical_bytes()?;
        if body.len() > MAX_ENTRY_BODY {
            return Err(CommitError::MarkerTooLarge {
                body_len: body.len(),
                max_body_len: MAX_ENTRY_BODY,
            });
        }
        let body_len = u32::try_from(body.len()).map_err(|_| CommitError::MarkerTooLarge {
            body_len: body.len(),
            max_body_len: MAX_ENTRY_BODY,
        })?;
        let mut entry = Vec::with_capacity(
            ENTRY_HEADER_BYTES + body.len() + CHAIN_HASH_BYTES + ENTRY_TRAILER_BYTES,
        );
        entry.extend_from_slice(&ENTRY_MAGIC);
        entry.extend_from_slice(&body_len.to_be_bytes());
        entry.extend_from_slice(&body);
        entry.extend_from_slice(&chain_hash.0);
        entry.extend_from_slice(&body_len.to_be_bytes());
        entry.extend_from_slice(&ENTRY_TRAILER_MAGIC);
        Ok(entry)
    }

    /// Recover the chain from the durable log.
    ///
    /// THE TORN-TAIL RULE lives here, and it turns on one distinction:
    /// **missing bytes versus wrong bytes.** The file ending mid-entry is a
    /// crash during D2 — a commit that never completed — so the partial entry
    /// is truncated and recovery succeeds. Bytes that are *present but not a
    /// valid entry* are damage to something that was already durable, and that
    /// fails closed.
    ///
    /// The distinction is what keeps the rule safe for entries that are NOT
    /// last. A damaged middle entry is followed by more bytes, so it can never
    /// present as "missing bytes" — it fails the magic, the body decode, or the
    /// length bound, all of which are corruption. Treating any malformed entry
    /// as a tail would let one bad entry silently delete every commit after it
    /// while recovery reported success, which is the worst outcome available to
    /// a commit log: durable data lost with a green light.
    ///
    /// `repair_tail` truncates a torn tail, which only the lease holder may
    /// do. A read-only scan leaves the file untouched: its torn tail is an
    /// append still in flight, or a crash the next writer repairs, and in
    /// either case not a committed entry.
    async fn recover_chain(
        cx: &CommitCx,
        vfs: &V,
        dir: &Path,
        repair_tail: bool,
    ) -> Result<(MarkerChain, usize), CommitError> {
        let mut chain = MarkerChain::new();
        let discarded_tail_bytes =
            Self::scan_chain_into(cx, vfs, dir, repair_tail, &mut chain).await?;
        Ok((chain, discarded_tail_bytes))
    }

    async fn scan_chain_into<C: ScanCollector>(
        cx: &CommitCx,
        vfs: &V,
        dir: &Path,
        repair_tail: bool,
        chain: &mut C,
    ) -> Result<usize, CommitError> {
        cx.with_restriction_async(async {
            scan_checkpoint(cx)?;
            let path = dir.join(COMMIT_LOG_NAME);
            let mut file = match vfs.open_read(&path).await {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(0);
                }
                Err(error) => return Err(error.into()),
            };
            // Read-only scans do not own the writer lease. Capture the extent
            // from this opened inode once, then impose an EOF at that boundary:
            // an active writer must not keep recovery chasing a moving tail.
            // A partial final frame at the captured cut remains an in-flight
            // append, even if the writer completes it while earlier entries are
            // being authenticated. Existing complete entries still all verify.
            let file_len = file.metadata().await?.len();
            let mut reader = (&mut file).take(file_len);

            let mut cursor = 0usize;
            // One bounded entry buffer replaces whole-log materialization. A valid
            // writer entry is at most MAX_ENTRY_BODY plus its fixed framing, so a
            // hostile sparse or multi-gigabyte log can never demand a matching
            // allocation merely because it exists on disk.
            let mut entry = Vec::with_capacity(
                ENTRY_HEADER_BYTES + MAX_ENTRY_BODY + CHAIN_HASH_BYTES + ENTRY_TRAILER_BYTES,
            );
            loop {
                scan_checkpoint(cx)?;
                let Some(decoded) =
                    Self::read_next_entry(&mut reader, &mut entry, chain.chain_value()).await?
                else {
                    break;
                };
                let (marker, stored_chain_hash, consumed) = match decoded {
                    Ok(decoded) => decoded,
                    // Reachable only when the remaining bytes run out, which by
                    // construction means end of file.
                    Err(EntryDefect::Truncated) => {
                        check_torn_successor(&entry, chain)?;
                        break;
                    }
                    Err(EntryDefect::Corrupt) => {
                        return Err(CommitError::CorruptLogEntry {
                            commit_seq: chain.next_commit_seq()?.0,
                        });
                    }
                };
                chain
                    .append_marker(marker, stored_chain_hash)
                    .map_err(recovered_marker_error)?;
                cursor = cursor.checked_add(consumed).ok_or_else(|| {
                    CommitError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "commit log length exceeds this platform's address space",
                    ))
                })?;
            }
            scan_checkpoint(cx)?;
            let valid_len = u64::try_from(cursor).map_err(|_| {
                CommitError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "commit log length does not fit u64",
                ))
            })?;
            // `read_next_entry` clears its buffer before each frame, leaving
            // only an incomplete final frame (or an empty boundary EOF) here.
            // A physical EOF before the captured cut is shrinkage, not a torn
            // append. Accepting it could silently discard a committed suffix.
            let observed_len = cursor.checked_add(entry.len()).ok_or_else(|| {
                CommitError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "commit log length exceeds this platform's address space",
                ))
            })?;
            if u64::try_from(observed_len).ok() != Some(file_len) {
                return Err(CommitError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "commit log ended before its captured extent",
                )));
            }
            let current_len = file.metadata().await?.len();
            scan_checkpoint(cx)?;
            if current_len < file_len || (repair_tail && current_len != file_len) {
                // The exclusive recovery owner must not truncate bytes that
                // appeared outside its admitted extent, even if an unexpected
                // external writer bypassed the ordinary lease protocol.
                return Err(CommitError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "commit log length changed during recovery",
                )));
            }
            let discarded_tail_bytes =
                usize::try_from(file_len.checked_sub(valid_len).ok_or_else(|| {
                    CommitError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "commit log shrank during recovery",
                    ))
                })?)
                .map_err(|_| {
                    CommitError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "discarded commit-log tail does not fit usize",
                    ))
                })?;
            if repair_tail && discarded_tail_bytes != 0 {
                // O_APPEND uses the file's physical end, not the recovered
                // chain's logical end. Leaving the torn bytes in place would put
                // the next acknowledged entry after an undecodable prefix; the
                // following restart would stop at that old prefix and silently
                // lose the acknowledged commit. The next successful D2 sync makes
                // this truncation durable together with the appended entry.
                vfs.open(&path, &OpenOptions::new().write(true))
                    .await?
                    .set_len(valid_len)
                    .await?;
            }
            Ok(discarded_tail_bytes)
        })
        .await
    }

    /// Read and decode exactly one bounded entry.
    ///
    /// `None` is a clean entry-boundary EOF. A partial header/body is handed to
    /// `decode_entry`, which preserves the same missing-versus-wrong-byte rule
    /// as the in-memory decoder without ever reading beyond one maximum entry.
    async fn read_next_entry<R: AsyncRead + Unpin>(
        reader: &mut R,
        entry: &mut Vec<u8>,
        prior_chain: Digest,
    ) -> std::io::Result<EntryRead> {
        entry.clear();
        if !Self::read_until_len(reader, entry, ENTRY_HEADER_BYTES).await? {
            return if entry.is_empty() {
                Ok(None)
            } else {
                Ok(Some(Self::decode_entry(entry, prior_chain)))
            };
        }

        // Refuse impossible framing from the fixed header before asking the
        // reader for any claimed body bytes. This is what makes an invalid
        // prefix in front of an enormous file cheap and fail-closed.
        let body_len = match entry_body_len(entry) {
            Ok(body_len) => body_len,
            Err(defect) => return Ok(Some(Err(defect))),
        };
        let total = ENTRY_HEADER_BYTES + body_len + CHAIN_HASH_BYTES + ENTRY_TRAILER_BYTES;
        let _complete = Self::read_until_len(reader, entry, total).await?;
        Ok(Some(Self::decode_entry(entry, prior_chain)))
    }

    /// Extend `bytes` to `target_len`, returning false only when EOF arrives
    /// first. Reads use a fixed stack chunk so even a corrupt length field never
    /// controls a single allocation or read request.
    async fn read_until_len<R: AsyncRead + Unpin>(
        reader: &mut R,
        bytes: &mut Vec<u8>,
        target_len: usize,
    ) -> std::io::Result<bool> {
        let mut chunk = [0u8; 8 * 1024];
        while bytes.len() < target_len {
            let wanted = (target_len - bytes.len()).min(chunk.len());
            match reader.read(&mut chunk[..wanted]).await {
                Ok(0) => return Ok(false),
                Ok(read) => bytes.extend_from_slice(&chunk[..read]),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(true)
    }

    /// Decode one entry, or say which way it failed.
    fn decode_entry(
        bytes: &[u8],
        prior_chain: Digest,
    ) -> Result<(CommitMarker, Digest, usize), EntryDefect> {
        let body_len = entry_body_len(bytes)?;
        let total = ENTRY_HEADER_BYTES + body_len + CHAIN_HASH_BYTES + ENTRY_TRAILER_BYTES;
        if bytes.len() < total {
            // A damaged leading length must not hide a present illegal marker
            // tag. Distinguish corrupt bytes from missing fields before any
            // caller can classify this suffix as disposable torn staging.
            return Err(Self::incomplete_entry_defect(
                &bytes[ENTRY_HEADER_BYTES..],
                body_len,
                prior_chain,
            ));
        }
        let body_end = ENTRY_HEADER_BYTES + body_len;
        let marker = crate::marker::decode_canonical(&bytes[ENTRY_HEADER_BYTES..body_end])
            .ok_or(EntryDefect::Corrupt)?;
        let chain_end = body_end + CHAIN_HASH_BYTES;
        let mut chain_hash = [0u8; 32];
        chain_hash.copy_from_slice(&bytes[body_end..chain_end]);
        let duplicated_body_len = u32::from_be_bytes([
            bytes[chain_end],
            bytes[chain_end + 1],
            bytes[chain_end + 2],
            bytes[chain_end + 3],
        ]) as usize;
        if duplicated_body_len != body_len || bytes[chain_end + 4..total] != ENTRY_TRAILER_MAGIC {
            return Err(EntryDefect::Corrupt);
        }
        Ok((marker, Digest(chain_hash), total))
    }

    /// A torn append must be a possible prefix of the declared frame. After
    /// the marker is decoded, both its exact extent and every byte of the
    /// suffix are known, even if the final trailer never arrived.
    fn incomplete_entry_defect(bytes: &[u8], body_len: usize, prior_chain: Digest) -> EntryDefect {
        let body = &bytes[..bytes.len().min(body_len)];
        let marker = match crate::marker::decode_canonical_prefix(body, body_len) {
            Ok((marker, consumed)) if consumed == body_len => marker,
            Err(crate::marker::MarkerDecodeError::Truncated) if body.len() < body_len => {
                return EntryDefect::Truncated;
            }
            _ => return EntryDefect::Corrupt,
        };
        let observed_suffix = &bytes[body_len..];
        if observed_suffix.is_empty() {
            return EntryDefect::Truncated;
        }
        let Ok(hash) = marker.chain_hash(prior_chain) else {
            return EntryDefect::Corrupt;
        };
        let mut expected_suffix = [0; CHAIN_HASH_BYTES + ENTRY_TRAILER_BYTES];
        expected_suffix[..CHAIN_HASH_BYTES].copy_from_slice(&hash.0);
        expected_suffix[CHAIN_HASH_BYTES..CHAIN_HASH_BYTES + 4]
            .copy_from_slice(&(body_len as u32).to_be_bytes());
        expected_suffix[CHAIN_HASH_BYTES + 4..].copy_from_slice(&ENTRY_TRAILER_MAGIC);
        if expected_suffix.starts_with(observed_suffix) {
            EntryDefect::Truncated
        } else {
            EntryDefect::Corrupt
        }
    }

    /// Capsules on disk that no committed marker names.
    ///
    /// These are the residue of commits that crashed between D1 and D2. They
    /// are NOT partial commits — they are bytes nobody referenced — and
    /// reclaiming them is ordinary maintenance rather than recovery.
    ///
    /// An interrupted marker publication makes the retained chain insufficient
    /// to prove absence: the durable log may already name a capsule that this
    /// handle has not adopted. Refuse while poisoned, before inspecting any
    /// pathname. Reopen must resolve that uncertainty before orphan discovery
    /// can classify the capsule as unreferenced.
    pub async fn orphan_capsules(
        &self,
        cx: &impl StorageReadCx,
    ) -> Result<Vec<ObjectId>, CommitError> {
        if self.poisoned {
            return Err(CommitError::Poisoned);
        }
        let mut referenced: Vec<ObjectId> = self
            .chain
            .entries()
            .iter()
            // Exhaustive by design: when the `Global` arm lands it carries no
            // local capsule, and this match stops compiling until someone
            // decides what that means for orphan reclamation. Silently
            // skipping an unknown arm would report live capsules as orphans.
            .map(|entry| match &entry.marker.effect_source {
                crate::marker::EffectSource::Local { capsule_ref, .. } => *capsule_ref,
            })
            .collect();
        // Directory order is unrelated to commit order. Index the admitted
        // identities once so a full sweep doesn't scan the chain per file.
        referenced.sort_unstable();
        referenced.dedup();

        cx.with_restriction_async(async {
            let mut orphans = Vec::new();
            let capsule_dir = self.dir.join(CAPSULE_DIR);
            let mut entries = self.vfs.read_dir(&capsule_dir).await?;
            while let Some(entry) = entries.next_entry().await? {
                let name = entry.file_name();
                let Some(oid) = name
                    .to_str()
                    .and_then(|name| name.strip_suffix(".capsule"))
                    .and_then(decode_hex_oid)
                else {
                    continue;
                };
                if referenced.binary_search(&oid).is_err()
                    && entry.file_type().await?.is_file()
                    && !entry.metadata().await?.is_empty()
                {
                    orphans.push(oid);
                }
            }
            orphans.sort_by_key(|oid| oid.0);
            Ok(orphans)
        })
        .await
    }
}

fn scrub_stop(requested: Option<ScrubCrashPoint>, point: ScrubCrashPoint) -> std::io::Result<()> {
    if requested == Some(point) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "injected scrub crash",
        ));
    }
    Ok(())
}

enum ScrubDisposition {
    Intact,
    Repaired,
    Lost(LostReason),
}

fn capsule_loss(error: CapsuleError) -> Result<LostReason, CommitError> {
    match error {
        CapsuleError::Io(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(LostReason::InsufficientSymbols)
        }
        CapsuleError::Io(error) => Err(CommitError::Io(error)),
        error @ (CapsuleError::AllocationFailed
        | CapsuleError::Recovery(SymbolizeError::AllocationFailed)) => {
            Err(CommitError::Capsule(error))
        }
        CapsuleError::DescriptorMismatch(_) => Ok(LostReason::IdentityMismatch),
        CapsuleError::Recovery(SymbolizeError::InsufficientSymbols) => {
            Ok(LostReason::InsufficientSymbols)
        }
        CapsuleError::Recovery(SymbolizeError::AuthenticationFailed) => {
            Ok(LostReason::AuthenticationFailed)
        }
        CapsuleError::Recovery(
            SymbolizeError::IdentityMismatch | SymbolizeError::CiphertextIdentityMismatch,
        ) => Ok(LostReason::IdentityMismatch),
        _ => Ok(LostReason::Unusable),
    }
}

fn decode_hex_oid(hex: &str) -> Option<ObjectId> {
    // capsule_path emits exactly two lowercase hex digits per byte.
    // A numeric alias in another directory entry is not that capsule.
    if hex.len() != 64 || !hex.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(ObjectId(out))
}

#[cfg(test)]
mod tests {
    use super::{
        COMMIT_LOG_NAME, CommitCoordinator, CommitError, ENTRY_HEADER_BYTES, EntryDefect,
        PrefixScan, ScanCollector, UnixVfs, read_bounded_capsule_container_with_limit,
    };
    use crate::capsule::{CapsuleError, CapsuleKeys, CapsuleProfile};
    use crate::marker::{
        CHAIN_ORIGIN, ChainError, ChainVerifyFailure, CommitMarker, EffectSource, MarkerChain,
    };
    use asupersync::io::{AsyncRead, ReadBuf};
    use asupersync::lab::run_async_under_lab;
    use fgdb_crypto::Digest;
    use fgdb_types::CommitSeq;
    use fgdb_types::context::PurposeContexts;
    use fgdb_types::ids::{DatabaseSecurityNamespaceId, ObjectId};
    use std::future::Future;
    use std::io;
    use std::pin::{Pin, pin};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};

    /// A hostile source with an invalid fixed header and an arbitrarily large
    /// suffix. Touching the suffix panics, so this is a direct negative control
    /// for the old whole-log `read_to_end` behavior.
    struct InvalidHeaderWithForbiddenSuffix {
        header_delivered: bool,
    }

    struct EndlessReadyReader {
        delivered: Arc<AtomicUsize>,
    }

    impl AsyncRead for EndlessReadyReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _task: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let offered = buf.remaining();
            assert!(offered > 0, "the reader must offer a nonempty buffer");
            let fill = [0xa5; 128];
            let written = offered.min(fill.len());
            buf.put_slice(&fill[..written]);
            self.delivered.fetch_add(written, Ordering::Relaxed);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for InvalidHeaderWithForbiddenSuffix {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _task: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            assert!(
                !self.header_delivered,
                "recovery read past a corrupt header"
            );
            assert_eq!(buf.remaining(), ENTRY_HEADER_BYTES);
            buf.put_slice(b"BAD!\0\0\0\0");
            self.header_delivered = true;
            Poll::Ready(Ok(()))
        }
    }

    /// Drive a future that never actually suspends: the hostile source always
    /// returns `Ready`, so a `Pending` would mean the reader, not the source,
    /// blocked.
    fn poll_once<F: Future>(future: F) -> Poll<F::Output> {
        let waker = Waker::noop();
        let mut task = Context::from_waker(waker);
        pin!(future).poll(&mut task)
    }

    #[test]
    fn corrupt_header_is_rejected_before_its_unbounded_suffix_is_read() {
        let mut source = InvalidHeaderWithForbiddenSuffix {
            header_delivered: false,
        };
        let mut entry = Vec::new();
        let polled = poll_once(CommitCoordinator::<UnixVfs>::read_next_entry(
            &mut source,
            &mut entry,
            CHAIN_ORIGIN,
        ));
        assert!(
            matches!(polled, Poll::Ready(_)),
            "read future suspended over a ready-only source"
        );
        let Poll::Ready(decoded) = polled else {
            return;
        };
        let decoded = decoded
            .expect("the source itself is readable")
            .expect("a header was present");
        assert!(matches!(decoded, Err(EntryDefect::Corrupt)));
        assert_eq!(entry.len(), ENTRY_HEADER_BYTES);
    }

    #[test]
    fn capsule_reader_stops_after_the_first_byte_past_its_limit() {
        const LIMIT: usize = 64;
        let delivered = Arc::new(AtomicUsize::new(0));
        let source = EndlessReadyReader {
            delivered: Arc::clone(&delivered),
        };
        let polled = poll_once(read_bounded_capsule_container_with_limit(source, LIMIT));
        assert!(
            matches!(polled, Poll::Ready(_)),
            "ready-only hostile source unexpectedly suspended"
        );
        let Poll::Ready(result) = polled else {
            return;
        };
        assert!(matches!(
            result,
            Err(CapsuleError::ContainerTooLarge {
                observed_at_least: 65,
                max: LIMIT,
            })
        ));
        assert_eq!(
            delivered.load(Ordering::Relaxed),
            LIMIT + 1,
            "the hostile suffix must not be consumed past the proof byte"
        );
    }

    fn scan_fixture_frames() -> Vec<Vec<u8>> {
        let mut chain = MarkerChain::new();
        (1..=3)
            .map(|seq| {
                let marker = CommitMarker {
                    logical_command_seq: seq,
                    commit_seq: seq,
                    effect_source: EffectSource::Local {
                        capsule_ref: ObjectId([0x11; 32]),
                        logical_delta_template_digest: Digest([0x22; 32]),
                    },
                    prev_global: None,
                    head_updates: Vec::new(),
                    merge_record_oid: None,
                    coordinate_schema_transition_digest: Digest([0x33; 32]),
                    topology_epoch: 1,
                    policy_epoch: 1,
                    revocation_index: 1,
                    txn_token: [0x44; 16],
                    commit_hlc: seq,
                    final_effect_digest: Digest([0x55; 32]),
                    authorization_decision_digest: Digest([0x66; 32]),
                    resource_effect_digest: Digest([0x77; 32]),
                    payload_availability_certificate_oid: None,
                    flags: 0,
                    identity_counters: None,
                };
                let accepted = chain.append(marker).unwrap();
                CommitCoordinator::<UnixVfs>::encode_entry(&accepted.marker, accepted.chain_hash)
                    .unwrap()
            })
            .collect()
    }

    #[test]
    fn common_history_checks_both_pinned_tails_after_a_fork() {
        use super::verify::{HistoryComparisonError, HistoryVerificationError};
        use fgdb_types::MarkerRef;
        use std::num::NonZeroU64;

        let ((), report) = run_async_under_lab(0xc0a1_0001, |root| async move {
            let cx = PurposeContexts::narrow_runtime_root(&root).commit();
            let dir = std::env::temp_dir().join(format!("fgdb-history-base-{}", std::process::id()));
            let left = dir.join("left");
            let right = dir.join("right");
            std::fs::create_dir_all(&left).unwrap();
            std::fs::create_dir_all(&right).unwrap();
            let frames = scan_fixture_frames();
            let vfs = UnixVfs::new();
            let write = |dir: &std::path::Path, fork_at: u64| {
                let mut prior = CHAIN_ORIGIN;
                let mut chain = MarkerChain::new();
                let mut bytes = Vec::new();
                let mut tips = Vec::new();
                for frame in &frames {
                    let (mut marker, original, _) =
                        CommitCoordinator::<UnixVfs>::decode_entry(frame, prior).unwrap();
                    prior = original;
                    if marker.commit_seq == fork_at {
                        marker.final_effect_digest = Digest([0xaa; 32]);
                    }
                    let entry = chain.append(marker).unwrap();
                    bytes.extend(
                        CommitCoordinator::<UnixVfs>::encode_entry(&entry.marker, entry.chain_hash)
                            .unwrap(),
                    );
                    tips.push((NonZeroU64::new(entry.marker.commit_seq).unwrap(), entry.chain_hash));
                }
                std::fs::write(dir.join(COMMIT_LOG_NAME), bytes).unwrap();
                tips
            };
            let base = write(&left, 0);
            let fork = write(&right, 2);
            let compare = |a, b| {
                CommitCoordinator::common_history_through(&cx, &vfs, &left, a, &right, b)
            };
            for (a, b) in [(0, 0), (0, 2), (2, 0), (1, 1), (2, 2)] {
                let common = compare(base[a], fork[b]).await.unwrap();
                assert_eq!(common, Some(MarkerRef {
                    commit_seq: CommitSeq::FIRST,
                    marker_oid: ObjectId(base[0].1.0),
                }));
            }
            // A known divergence never excuses an unverified terminal marker.
            assert!(matches!(
                compare(base[0], base[2]).await,
                Err(HistoryComparisonError::Right(HistoryVerificationError::Marker(
                    CommitError::ChainDiverged { commit_seq: 3 }
                )))
            ));
            assert!(matches!(
                compare(fork[2], fork[0]).await,
                Err(HistoryComparisonError::Left(_))
            ));
            let other = write(&right, 1);
            assert_eq!(compare(base[2], other[2]).await.unwrap(), None);
            // Equal prefixes remain valid with a torn tail beyond either cut.
            let journal = right.join(COMMIT_LOG_NAME);
            let bytes = std::fs::read(&journal).unwrap();
            std::fs::write(&journal, &bytes[..bytes.len() - 1]).unwrap();
            assert_eq!(compare(base[1], other[1]).await.unwrap(), None);
            assert!(matches!(
                compare(base[1], other[2]).await,
                Err(HistoryComparisonError::Right(HistoryVerificationError::Unreached { .. }))
            ));
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn every_honest_frame_prefix_remains_torn_even_with_an_embedded_fake_trailer() {
        use crate::marker::{HeadUpdate, IdentityCounters};
        use fgdb_types::{BranchId, GraphId, MarkerRef};

        let frames = scan_fixture_frames();
        let (mut marker, _, _) =
            CommitCoordinator::<UnixVfs>::decode_entry(&frames[1], CHAIN_ORIGIN)
                .expect("complete fixture");
        let previous = MarkerRef {
            marker_oid: ObjectId([0x91; 32]),
            commit_seq: CommitSeq::FIRST,
        };
        marker.prev_global = Some(previous);
        marker.head_updates = vec![
            HeadUpdate {
                graph: GraphId(1),
                branch: BranchId(1),
                expected_previous: Some(previous),
            },
            HeadUpdate {
                graph: GraphId(1),
                branch: BranchId(2),
                expected_previous: None,
            },
        ];
        marker.merge_record_oid = Some(ObjectId([0x92; 32]));
        marker.payload_availability_certificate_oid = Some(ObjectId([0x93; 32]));
        marker = marker.with_identity_counters(IdentityCounters {
            vertex: 7,
            edge: 11,
        });
        marker.final_effect_digest = Digest([0xa5; 32]);
        let body = marker.canonical_bytes().expect("marker encodes");
        let digest_offset = body
            .windows(32)
            .position(|window| window == [0xa5; 32])
            .expect("unique fixture digest");
        // Make an internally consistent short-frame trailer inside a legal
        // digest. Searching raw trailer bytes would misclassify the prefix
        // ending here as corruption instead of an ordinary interrupted append.
        let fake_body_len = digest_offset - super::CHAIN_HASH_BYTES;
        marker.final_effect_digest.0[..4].copy_from_slice(&(fake_body_len as u32).to_be_bytes());
        marker.final_effect_digest.0[4..8].copy_from_slice(&super::ENTRY_TRAILER_MAGIC);
        let hash = marker
            .chain_hash(crate::marker::CHAIN_ORIGIN)
            .expect("marker hashes");
        let frame = CommitCoordinator::<UnixVfs>::encode_entry(&marker, hash).expect("frame");
        for length in 0..frame.len() {
            assert!(
                matches!(
                    CommitCoordinator::<UnixVfs>::decode_entry(&frame[..length], CHAIN_ORIGIN),
                    Err(EntryDefect::Truncated)
                ),
                "honest frame prefix of {length} bytes must remain repairable"
            );
            let mut reader = &frame[..length];
            let mut retained = Vec::new();
            let Poll::Ready(result) = poll_once(CommitCoordinator::<UnixVfs>::read_next_entry(
                &mut reader,
                &mut retained,
                CHAIN_ORIGIN,
            )) else {
                panic!("a slice reader cannot suspend");
            };
            let result = result.expect("slice reader");
            if length == 0 {
                assert!(result.is_none(), "boundary EOF is not a partial frame");
            } else {
                assert!(
                    matches!(result, Some(Err(EntryDefect::Truncated))),
                    "streaming prefix of {length} bytes must remain repairable"
                );
            }
        }
        let (decoded, actual_hash, consumed) =
            CommitCoordinator::<UnixVfs>::decode_entry(&frame, CHAIN_ORIGIN)
                .expect("complete frame");
        assert_eq!(decoded, marker);
        assert_eq!(actual_hash, hash);
        assert_eq!(consumed, frame.len());
    }

    #[test]
    fn incomplete_length_must_have_a_legal_completion() {
        let min = crate::marker::MIN_CANONICAL_MARKER_BYTES as u32;
        let max = super::MAX_ENTRY_BODY as u32;
        assert_eq!(min, 268, "the smallest local V3 marker");
        for bound in [0, min - 1, min, min + 1, max - 1, max, max + 1, u32::MAX] {
            let mut header = super::ENTRY_MAGIC.to_vec();
            header.extend_from_slice(&bound.to_be_bytes());
            for seen in 0..=4 {
                let byte_mask = u32::MAX.checked_shr(8 * seen).unwrap_or_default();
                let overlaps = (bound & !byte_mask) <= max && (bound | byte_mask) >= min;
                let result = super::entry_body_len(&header[..4 + seen as usize]);
                match (overlaps, seen) {
                    (false, _) => assert_eq!(result, Err(EntryDefect::Corrupt)),
                    (true, 4) => assert_eq!(result, Ok(bound as usize)),
                    (true, _) => assert_eq!(result, Err(EntryDefect::Truncated)),
                }
            }
        }
    }

    #[test]
    fn torn_command_prefixes_must_intersect_the_remaining_command_domain() {
        let frames = scan_fixture_frames();
        let (first, _, _) =
            CommitCoordinator::<UnixVfs>::decode_entry(&frames[0], CHAIN_ORIGIN).unwrap();
        for previous in [
            0,
            1,
            0xfe,
            0xff,
            0x100,
            0x01ff_ffff_ffff_ffff,
            u64::MAX - 1,
            u64::MAX,
        ] {
            for clock in [1, u64::MAX] {
                let mut first = first.clone();
                first.logical_command_seq = previous;
                first.commit_hlc = clock;
                let mut chain = MarkerChain::new();
                let hash = chain.append(first.clone()).unwrap().chain_hash;
                let mut summary = PrefixScan::new(CommitSeq::FIRST);
                summary.append_marker(first, hash).unwrap();
                for seen in 0..=8 {
                    // Independent oracle: a prefix selects one half-open bin
                    // of 2^(missing bits) values in the u64 domain. It must
                    // contain at least one integer strictly above `previous`.
                    let width = 1_u128 << (8 * (8 - seen));
                    for command in [
                        0,
                        previous.saturating_sub(1),
                        previous,
                        previous.saturating_add(1),
                        u64::MAX,
                    ] {
                        let end = (u128::from(command) / width + 1) * width;
                        let possible = clock != u64::MAX && u128::from(previous) + 1 < end;
                        let mut frame = frames[1][..ENTRY_HEADER_BYTES].to_vec();
                        frame.extend_from_slice(&command.to_be_bytes()[..seen]);
                        assert_eq!(
                            super::check_torn_successor(&frame, &chain).is_ok(),
                            possible
                        );
                        assert_eq!(
                            super::check_torn_successor(&frame, &summary).is_ok(),
                            possible,
                        );
                    }
                }
                let header_only = &frames[1][..3];
                assert_eq!(
                    super::check_torn_successor(header_only, &chain).is_ok(),
                    previous != u64::MAX && clock != u64::MAX,
                );
            }
        }
    }

    #[test]
    fn recovery_preserves_impossible_tails_and_repairs_only_a_valid_successor() {
        use crate::marker::{HeadUpdate, IdentityCounters};
        use fgdb_types::{BranchId, GraphId, MarkerRef};

        let ((), report) = run_async_under_lab(0x5441_494c, |root| async move {
            let cx = PurposeContexts::narrow_runtime_root(&root).commit();
            let dir =
                std::env::temp_dir().join(format!("fgdb-impossible-tail-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join(COMMIT_LOG_NAME);
            let frames = scan_fixture_frames();
            let (first, _, _) =
                CommitCoordinator::<UnixVfs>::decode_entry(&frames[0], CHAIN_ORIGIN).unwrap();
            let first = first.with_identity_counters(IdentityCounters { vertex: 9, edge: 7 });
            let prior = first.chain_hash(CHAIN_ORIGIN).unwrap();
            let committed = CommitCoordinator::<UnixVfs>::encode_entry(&first, prior).unwrap();
            let (next, _, _) =
                CommitCoordinator::<UnixVfs>::decode_entry(&frames[1], prior).unwrap();
            let wrong = MarkerRef {
                marker_oid: ObjectId([0xee; 32]),
                commit_seq: CommitSeq::FIRST,
            };
            let mut invalid = vec![next.clone(); 6];
            invalid[0].commit_seq = 1;
            invalid[1].logical_command_seq = 1;
            invalid[2].commit_hlc = 1;
            invalid[3].prev_global = Some(wrong);
            invalid[4].head_updates.push(HeadUpdate {
                graph: GraphId(1),
                branch: BranchId(1),
                expected_previous: Some(wrong),
            });
            invalid[5] = next
                .clone()
                .with_identity_counters(IdentityCounters { vertex: 8, edge: 7 });
            let mut tails = vec![b"FGC3\xff".to_vec()];
            let mut stale_command = frames[1][..ENTRY_HEADER_BYTES].to_vec();
            stale_command.extend_from_slice(&1_u64.to_be_bytes());
            tails.push(stale_command);
            let mut partial_seq = frames[1][..ENTRY_HEADER_BYTES + 9].to_vec();
            partial_seq[ENTRY_HEADER_BYTES + 8] = 0xff;
            tails.push(partial_seq);
            for marker in invalid {
                let frame = CommitCoordinator::<UnixVfs>::encode_entry(
                    &marker,
                    marker.chain_hash(prior).unwrap(),
                )
                .unwrap();
                let body_end = ENTRY_HEADER_BYTES + marker.canonical_bytes().unwrap().len();
                for cut in [body_end, frame.len() - 1] {
                    tails.push(frame[..cut].to_vec());
                }
            }
            for tail in tails {
                let damaged = [committed.as_slice(), &tail].concat();
                std::fs::write(&path, &damaged).unwrap();
                let summary = CommitCoordinator::scan_committed_prefix(
                    &cx,
                    &UnixVfs::new(),
                    &dir,
                    CommitSeq::FIRST,
                )
                .await;
                assert!(matches!(
                    summary,
                    Err(CommitError::CorruptLogEntry { commit_seq: 2 })
                ));
                let recovery =
                    CommitCoordinator::recover_chain(&cx, &UnixVfs::new(), &dir, true).await;
                assert!(matches!(
                    recovery,
                    Err(CommitError::CorruptLogEntry { commit_seq: 2 })
                ));
                assert_eq!(std::fs::read(&path).unwrap(), damaged);
            }
            let valid =
                CommitCoordinator::<UnixVfs>::encode_entry(&next, next.chain_hash(prior).unwrap())
                    .unwrap();
            let tail = &valid[..valid.len() - 1];
            std::fs::write(&path, [committed.as_slice(), tail].concat()).unwrap();
            let (chain, discarded) =
                CommitCoordinator::recover_chain(&cx, &UnixVfs::new(), &dir, true)
                    .await
                    .unwrap();
            assert_eq!(chain.entries().len(), 1);
            assert_eq!(discarded, tail.len());
            assert_eq!(std::fs::read(&path).unwrap(), committed);
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn head_counts_must_leave_room_for_the_fixed_suffix_before_reading_updates() {
        // Independent format offsets: the fixed fields through the absent
        // global predecessor occupy 82 body bytes, then the u32 head count.
        let count_at = super::ENTRY_HEADER_BYTES + 82;
        let mut prefix = scan_fixture_frames()[0][..count_at + 4].to_vec();
        for (body_len, head_count, expected) in [
            (268_u32, 0_u32, EntryDefect::Truncated),
            (300, 1, EntryDefect::Corrupt),
            (301, 1, EntryDefect::Truncated),
            (65_509, 1_977, EntryDefect::Truncated),
            (65_536, 1_978, EntryDefect::Corrupt),
            (65_536, u32::MAX, EntryDefect::Corrupt),
        ] {
            prefix[4..8].copy_from_slice(&body_len.to_be_bytes());
            prefix[count_at..count_at + 4].copy_from_slice(&head_count.to_be_bytes());
            assert_eq!(
                CommitCoordinator::<UnixVfs>::decode_entry(&prefix, CHAIN_ORIGIN),
                Err(expected),
                "declared body {body_len}, head count {head_count}"
            );
            let mut reader = prefix.as_slice();
            let mut retained = Vec::new();
            let Poll::Ready(result) = poll_once(CommitCoordinator::<UnixVfs>::read_next_entry(
                &mut reader,
                &mut retained,
                CHAIN_ORIGIN,
            )) else {
                panic!("a slice reader cannot suspend");
            };
            assert_eq!(
                result.expect("slice reader"),
                Some(Err(expected)),
                "streamed declared body {body_len}, head count {head_count}"
            );
        }
    }

    // Change the physical log after its first complete entry has passed the
    // real recovery checks. Both production collectors use this same scanner;
    // the seam changes only concurrent filesystem activity, never decoding.
    struct MutateDuringScan<C, F> {
        collector: C,
        after_first: Option<F>,
    }

    impl<C: ScanCollector, F: FnOnce() + Send> ScanCollector for MutateDuringScan<C, F> {
        fn chain_value(&self) -> Digest {
            self.collector.chain_value()
        }

        fn next_commit_seq(&self) -> Result<CommitSeq, ChainError> {
            self.collector.next_commit_seq()
        }

        fn check_torn_successor(
            &self,
            body: &[u8],
            complete: Option<&CommitMarker>,
        ) -> Result<(), ChainError> {
            self.collector.check_torn_successor(body, complete)
        }

        fn append_marker(
            &mut self,
            marker: CommitMarker,
            stored_hash: Digest,
        ) -> Result<(), ChainVerifyFailure> {
            self.collector.append_marker(marker, stored_hash)?;
            if let Some(mutate) = self.after_first.take() {
                mutate();
            }
            Ok(())
        }
    }

    #[test]
    fn read_only_scans_stop_at_the_captured_extent_despite_concurrent_appends() {
        let ((), report) = run_async_under_lab(0x5052_4558, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let cx = contexts.commit();
            let frames = scan_fixture_frames();
            let complete = frames.concat();
            for partial in [
                0,
                4,
                ENTRY_HEADER_BYTES + 5,
                frames[1].len() - 1,
                frames[1].len(),
            ] {
                for summary in [false, true] {
                    let dir = std::env::temp_dir().join(format!(
                        "fgdb-scan-captured-{}-{partial}-{summary}",
                        std::process::id()
                    ));
                    std::fs::create_dir_all(&dir).unwrap();
                    let path = dir.join(COMMIT_LOG_NAME);
                    let captured_len = frames[0].len() + partial;
                    std::fs::write(&path, &complete[..captured_len]).unwrap();
                    let append = || {
                        use std::io::Write;
                        std::fs::OpenOptions::new()
                            .append(true)
                            .open(&path)
                            .unwrap()
                            .write_all(&complete[captured_len..])
                            .unwrap();
                    };
                    let expected_frontier = if partial == frames[1].len() { 2 } else { 1 };
                    let expected_tail = if expected_frontier == 2 { 0 } else { partial };
                    let tail = if summary {
                        let mut collector = MutateDuringScan {
                            collector: PrefixScan::new(CommitSeq::FIRST),
                            after_first: Some(append),
                        };
                        let tail = CommitCoordinator::scan_chain_into(
                            &cx,
                            &UnixVfs::new(),
                            &dir,
                            false,
                            &mut collector,
                        )
                        .await
                        .expect("a captured prefix is a finite valid read");
                        assert_eq!(
                            collector.collector.finish().frontier(),
                            CommitSeq(expected_frontier)
                        );
                        tail
                    } else {
                        let mut collector = MutateDuringScan {
                            collector: MarkerChain::new(),
                            after_first: Some(append),
                        };
                        let tail = CommitCoordinator::scan_chain_into(
                            &cx,
                            &UnixVfs::new(),
                            &dir,
                            false,
                            &mut collector,
                        )
                        .await
                        .expect("a captured history is a finite valid read");
                        assert_eq!(
                            collector.collector.entries().len() as u64,
                            expected_frontier
                        );
                        tail
                    };
                    assert_eq!(tail, expected_tail, "new bytes are not a discarded tail");
                    assert_eq!(std::fs::read(&path).unwrap(), complete);
                    let next = CommitCoordinator::scan_committed_prefix(
                        &cx,
                        &UnixVfs::new(),
                        &dir,
                        CommitSeq::FIRST,
                    )
                    .await
                    .expect("the subsequent scan sees the completed append");
                    assert_eq!(next.frontier(), CommitSeq(3));
                }
            }
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn captured_extent_scans_refuse_shrinkage_and_never_repair_an_uncaptured_append() {
        let ((), report) = run_async_under_lab(0x5052_5348, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let cx = contexts.commit();
            let frames = scan_fixture_frames();
            let complete = frames.concat();
            for repair in [false, true] {
                for partial in [0, 4] {
                    let dir = std::env::temp_dir().join(format!(
                        "fgdb-scan-shrink-{}-{partial}-{repair}",
                        std::process::id()
                    ));
                    std::fs::create_dir_all(&dir).unwrap();
                    let path = dir.join(COMMIT_LOG_NAME);
                    std::fs::write(&path, &complete).unwrap();
                    let new_len = frames[0].len() + partial;
                    let mut collector = MutateDuringScan {
                        collector: PrefixScan::new(CommitSeq::FIRST),
                        after_first: Some(|| {
                            std::fs::OpenOptions::new()
                                .write(true)
                                .open(&path)
                                .unwrap()
                                .set_len(new_len as u64)
                                .unwrap();
                        }),
                    };
                    let result = CommitCoordinator::scan_chain_into(
                        &cx,
                        &UnixVfs::new(),
                        &dir,
                        repair,
                        &mut collector,
                    )
                    .await;
                    assert!(matches!(
                        result,
                        Err(CommitError::Io(ref error))
                            if error.kind() == io::ErrorKind::UnexpectedEof
                    ));
                    assert_eq!(std::fs::read(&path).unwrap(), complete[..new_len]);
                }
            }

            let dir = std::env::temp_dir().join(format!(
                "fgdb-scan-repair-moving-tail-{}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join(COMMIT_LOG_NAME);
            let captured_len = frames[0].len() + 4;
            std::fs::write(&path, &complete[..captured_len]).unwrap();
            let mut collector = MutateDuringScan {
                collector: MarkerChain::new(),
                after_first: Some(|| {
                    use std::io::Write;
                    std::fs::OpenOptions::new()
                        .append(true)
                        .open(&path)
                        .unwrap()
                        .write_all(&complete[captured_len..])
                        .unwrap();
                }),
            };
            let result = CommitCoordinator::scan_chain_into(
                &cx,
                &UnixVfs::new(),
                &dir,
                true,
                &mut collector,
            )
            .await;
            assert!(matches!(
                result,
                Err(CommitError::Io(ref error)) if error.kind() == io::ErrorKind::InvalidData
            ));
            assert_eq!(std::fs::read(&path).unwrap(), complete);
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn captured_extent_scan_still_authenticates_the_complete_suffix_after_the_requested_cut() {
        let ((), report) = run_async_under_lab(0x5052_434f, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let cx = contexts.commit();
            let frames = scan_fixture_frames();
            let mut initial = [frames[0].clone(), frames[1].clone()].concat();
            *initial.last_mut().unwrap() ^= 1;
            let dir = std::env::temp_dir().join(format!(
                "fgdb-scan-captured-corruption-{}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join(COMMIT_LOG_NAME);
            std::fs::write(&path, &initial).unwrap();
            let mut collector = MutateDuringScan {
                collector: PrefixScan::new(CommitSeq::FIRST),
                after_first: Some(|| {
                    use std::io::Write;
                    std::fs::OpenOptions::new()
                        .append(true)
                        .open(&path)
                        .unwrap()
                        .write_all(&frames[2])
                        .unwrap();
                }),
            };
            let result = CommitCoordinator::scan_chain_into(
                &cx,
                &UnixVfs::new(),
                &dir,
                false,
                &mut collector,
            )
            .await;
            assert!(matches!(
                result,
                Err(CommitError::CorruptLogEntry { commit_seq: 2 })
            ));
            initial.extend_from_slice(&frames[2]);
            assert_eq!(std::fs::read(&path).unwrap(), initial);
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn prefix_scan_observes_cancellation_after_the_requested_marker_was_verified() {
        struct CancelAfterFirst {
            scan: PrefixScan,
            cancel: asupersync::Cx,
        }

        impl ScanCollector for CancelAfterFirst {
            fn chain_value(&self) -> Digest {
                self.scan.chain_value()
            }

            fn next_commit_seq(&self) -> Result<CommitSeq, ChainError> {
                self.scan.next_commit_seq()
            }

            fn check_torn_successor(
                &self,
                body: &[u8],
                complete: Option<&CommitMarker>,
            ) -> Result<(), ChainError> {
                self.scan.check_torn_successor(body, complete)
            }

            fn append_marker(
                &mut self,
                marker: CommitMarker,
                stored_hash: Digest,
            ) -> Result<(), ChainVerifyFailure> {
                self.scan.append_marker(marker, stored_hash)?;
                self.cancel
                    .set_cancel_reason(asupersync::CancelReason::user(
                        "cancel after checkpoint commitment was found",
                    ));
                Ok(())
            }
        }

        let ((), report) = run_async_under_lab(0x5052_4342, |root| async move {
            let dir = std::env::temp_dir().join(format!(
                "fgdb-prefix-mid-scan-cancel-{}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let mut chain = MarkerChain::new();
            let mut bytes = Vec::new();
            for seq in 1..=3 {
                let marker = CommitMarker {
                    logical_command_seq: seq,
                    commit_seq: seq,
                    effect_source: EffectSource::Local {
                        capsule_ref: ObjectId([0x11; 32]),
                        logical_delta_template_digest: Digest([0x22; 32]),
                    },
                    prev_global: None,
                    head_updates: Vec::new(),
                    merge_record_oid: None,
                    coordinate_schema_transition_digest: Digest([0x33; 32]),
                    topology_epoch: 1,
                    policy_epoch: 1,
                    revocation_index: 1,
                    txn_token: [0x44; 16],
                    commit_hlc: seq,
                    final_effect_digest: Digest([0x55; 32]),
                    authorization_decision_digest: Digest([0x66; 32]),
                    resource_effect_digest: Digest([0x77; 32]),
                    payload_availability_certificate_oid: None,
                    flags: 0,
                    identity_counters: None,
                };
                let accepted = chain.append(marker).unwrap();
                bytes.extend(
                    CommitCoordinator::<UnixVfs>::encode_entry(
                        &accepted.marker,
                        accepted.chain_hash,
                    )
                    .unwrap(),
                );
            }
            std::fs::write(dir.join(COMMIT_LOG_NAME), &bytes).unwrap();
            let mut child = root
                .spawn(move |child| async move {
                    let contexts = PurposeContexts::narrow_runtime_root(&child);
                    let mut collector = CancelAfterFirst {
                        scan: PrefixScan::new(CommitSeq::FIRST),
                        cancel: child,
                    };
                    let result = CommitCoordinator::scan_chain_into(
                        &contexts.commit(),
                        &UnixVfs::new(),
                        &dir,
                        false,
                        &mut collector,
                    )
                    .await;
                    assert!(matches!(
                        result,
                        Err(CommitError::Io(ref error)) if error.kind() == io::ErrorKind::Interrupted
                    ));
                    assert_eq!(collector.scan.prefix.frontier(), CommitSeq::FIRST);
                    assert!(collector.scan.commitment.is_some());
                    assert_eq!(std::fs::read(dir.join(COMMIT_LOG_NAME)).unwrap(), bytes);
                })
                .unwrap();
            assert_eq!(child.join(&root).await, Ok(()));
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn dropping_the_owner_explicitly_unlocks_a_duplicated_lease_descriptor() {
        let ((), report) = run_async_under_lab(0x514c_554e_4c4f_434b, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let cx = contexts.commit();
            let epoch = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
            assert!(epoch.is_ok(), "the system clock is after the Unix epoch");
            let Ok(epoch) = epoch else {
                return;
            };
            let process_epoch = epoch.as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "fgdb-commit-explicit-unlock-{}-{process_epoch}",
                std::process::id()
            ));
            let created = std::fs::create_dir(&dir);
            assert!(created.is_ok(), "scratch directory is fresh: {created:?}");
            if created.is_err() {
                return;
            }
            let keys = CapsuleKeys::new(
                [0x5a; 32],
                DatabaseSecurityNamespaceId([0x77; 32]),
                [0x3c; 32],
                0x0274,
                CapsuleProfile::balanced(),
            );

            // Sixty-four immediate handoffs keep this a lock-lifecycle stress,
            // not a one-shot example that happens to pass once on the host.
            for iteration in 0..64 {
                let owner = CommitCoordinator::open(&cx, &dir, keys.clone()).await;
                assert!(
                    owner.is_ok(),
                    "owner opens at iteration {iteration}: {owner:?}"
                );
                let Ok(owner) = owner else {
                    return;
                };
                // `try_clone` duplicates the same open file description on
                // Unix, exactly the lock-retention shape produced by fork
                // before exec.
                let inherited = owner._writer_lease.try_clone();
                assert!(
                    inherited.is_ok(),
                    "lease descriptor duplicates at iteration {iteration}: {inherited:?}"
                );
                let Ok(inherited) = inherited else {
                    return;
                };
                drop(owner);

                let successor = CommitCoordinator::open(&cx, &dir, keys.clone()).await;
                assert!(
                    successor.is_ok(),
                    "owner drop unlocks inherited descriptor at iteration {iteration}: \
                     {successor:?}"
                );
                let Ok(successor) = successor else {
                    return;
                };
                drop(successor);
                drop(inherited);
            }
        });
        assert!(
            report.lab_test_passed(),
            "lab run failed (quiescence, oracle, or invariant channel): {report:?}"
        );
    }
}
