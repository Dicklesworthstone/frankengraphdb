//! Standalone Chronicle history backups at an independently identified marker.

use super::donor::{CapsuleDonors, retry_donor_read};
use super::verify::{HistoryFrames, HistoryVerificationError};
use super::{
    CAPSULE_DIR, COMMIT_LOG_NAME, CapsuleKeys, CommitCoordinator, CommitError, OpenOptions,
    read_bounded_capsule_container, scan_checkpoint, sync_directory, sync_file,
};
use crate::capsule::CapsuleError;
use crate::symbolize::SymbolizeError;
use crate::transfer::VerifiedObject;
use asupersync::fs::{Vfs, VfsFile};
use asupersync::io::AsyncWriteExt;
use fgdb_crypto::Digest;
use fgdb_types::{CommitCx, CommitSeq, MarkerRef, ObjectId, ReplCx};
use std::io;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

/// The side of an archive operation that failed. Destination errors cannot
/// establish that the live source needs recovery, even when validating an
/// already copied destination capsule produces the same capsule error.
#[derive(Debug)]
pub enum HistoryBackupFailure {
    Source(HistoryVerificationError),
    Destination(HistoryVerificationError),
    Interrupted(HistoryVerificationError),
}

impl HistoryBackupFailure {
    /// Preserve the original verification error for existing archive callers.
    pub fn into_verification(self) -> HistoryVerificationError {
        match self {
            Self::Source(error) | Self::Destination(error) | Self::Interrupted(error) => error,
        }
    }

    /// True only when an observation of the selected source proves that its
    /// required committed history is missing or invalid.
    pub fn requires_source_recovery(&self) -> bool {
        matches!(self, Self::Source(error) if source_requires_recovery(error))
    }
}

impl core::fmt::Display for HistoryBackupFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Source(error) => write!(f, "backup source: {error}"),
            Self::Destination(error) => write!(f, "backup destination: {error}"),
            Self::Interrupted(error) => write!(f, "backup interrupted: {error}"),
        }
    }
}

impl core::error::Error for HistoryBackupFailure {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Source(error) | Self::Destination(error) | Self::Interrupted(error) => {
                Some(error)
            }
        }
    }
}

/// Classify an error already known to describe source history selected by an
/// authenticated committed cut. A caller-invented expected hash is not proof
/// that a different valid source prefix is corrupt.
/// Never apply this to an unclassified archive error: destination validation
/// can produce identical variants. Resource refusal, interrupted work and
/// transient/access I/O failures do not prove source corruption.
pub fn source_requires_recovery(error: &HistoryVerificationError) -> bool {
    match error {
        HistoryVerificationError::Unreached { .. }
        | HistoryVerificationError::TemplateDigestMismatch { .. } => true,
        HistoryVerificationError::Marker(error)
        | HistoryVerificationError::Capsule { source: error, .. } => {
            source_commit_requires_recovery(error)
        }
    }
}

/// Classify a commit error already proved to describe the authenticated source.
/// Like source_requires_recovery, this must never inspect destination errors.
pub fn source_commit_requires_recovery(error: &CommitError) -> bool {
    match error {
        CommitError::Io(error) => source_io_requires_recovery(error),
        CommitError::Capsule(CapsuleError::Io(error)) => source_io_requires_recovery(error),
        CommitError::Capsule(CapsuleError::AllocationFailed)
        | CommitError::Capsule(CapsuleError::Recovery(
            SymbolizeError::AllocationFailed
            | SymbolizeError::EncoderUnavailable
            | SymbolizeError::DecodeFailed,
        )) => false,
        CommitError::Capsule(_)
        | CommitError::Chain(_)
        | CommitError::CapsuleRefMismatch { .. }
        | CommitError::MarkerTooLarge { .. }
        | CommitError::CapsulePathConflict { .. }
        | CommitError::CorruptLogEntry { .. }
        | CommitError::ChainDiverged { .. } => true,
        CommitError::Rejected(_) | CommitError::WriterAlreadyOpen | CommitError::Poisoned => false,
    }
}

fn source_io_requires_recovery(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound
            | io::ErrorKind::InvalidData
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::NotADirectory
            | io::ErrorKind::IsADirectory
    )
}

fn destination_io(error: io::Error) -> HistoryBackupFailure {
    HistoryBackupFailure::Destination(CommitError::Io(error).into())
}

fn interrupted(error: CommitError) -> HistoryBackupFailure {
    HistoryBackupFailure::Interrupted(error.into())
}

/// A private archive whose committed journal has not been published.
///
/// The owner may add mandatory payload dependencies while consuming
/// next_capsule. Publication requires a complete independent readback of the
/// copied journal and capsules. A failed or dropped read fences this token:
/// skipping a failed entry can never produce a successful archive.
/// Dropping the token leaves incomplete destination files for inspection;
/// it never publishes, removes files, copies keys or modifies the source.
#[must_use = "consume and publish the prepared archive to make its journal visible"]
pub struct PreparedHistoryBackup<'a, V: Vfs> {
    vfs: &'a V,
    keys: &'a CapsuleKeys,
    destination: PathBuf,
    recovery_sources: Vec<PathBuf>,
    pending: PathBuf,
    through: CommitSeq,
    chain_hash: Digest,
    journal_len: u64,
    template_digest: fn(&[u8]) -> Digest,
    frames: Option<HistoryFrames<V>>,
    read_through: CommitSeq,
    failed: bool,
}

impl<V: Vfs> PreparedHistoryBackup<'_, V> {
    /// The exclusively created destination under the admitted parent.
    /// Hosts may publish referenced immutable dependency objects here before
    /// the archive journal is made visible.
    pub fn destination(&self) -> &Path {
        &self.destination
    }

    /// Canonical mounted object sources in lookup order for this restore.
    /// Empty for ordinary backups.
    pub fn recovery_sources(&self) -> &[PathBuf] {
        &self.recovery_sources
    }

    /// Read one independently authenticated copied capsule in commit order.
    /// Its marker is derived from the same verified journal frame. The
    /// returned plaintext owns no source-file or journal-buffer borrow.
    ///
    /// Work retains one frame, one capsule's bounded recovery workspace, and
    /// the marker verifier's distinct branch heads. There is no history-sized
    /// list of capsules. A read refusal or cancellation is terminal for this
    /// prepared token, including when the caller drops a pending read future.
    pub async fn next_capsule(
        &mut self,
        cx: &CommitCx,
    ) -> Result<Option<(MarkerRef, Vec<u8>)>, HistoryVerificationError> {
        cx.with_restriction_async(async {
            if self.failed {
                return Err(invalid("prepared history readback previously failed"));
            }
            // Fence even an entry checkpoint refusal or a cancelled EOF read.
            // Only a successful row/EOF clears this flag. Dropping a pending
            // future after its frame advances can never skip that frame.
            self.failed = true;
            scan_checkpoint(cx)?;
            if self.read_through == self.through {
                self.failed = false;
                return Ok(None);
            }
            let (seq, capsule, expected_digest, chain_hash) = {
                let frames = self
                    .frames
                    .as_mut()
                    .ok_or_else(|| invalid("prepared history has no pending journal reader"))?;
                let frame = frames.next(cx).await?;
                (
                    frame.seq,
                    frame.capsule,
                    frame.template_digest,
                    frame.chain_hash,
                )
            };
            let bytes = CommitCoordinator::<V>::read_capsule_from(
                self.vfs,
                &self.destination,
                self.keys,
                capsule,
                &mut Vec::new(),
            )
            .await
            .map_err(|source| HistoryVerificationError::Capsule {
                commit_seq: seq,
                object_id: capsule,
                source,
            })?;
            if (self.template_digest)(&bytes) != expected_digest {
                return Err(HistoryVerificationError::TemplateDigestMismatch {
                    commit_seq: seq,
                    object_id: capsule,
                });
            }
            if seq == self.through && chain_hash != self.chain_hash {
                return Err(invalid(
                    "copied history differs from the expected chain cut",
                ));
            }
            scan_checkpoint(cx)?;
            self.read_through = seq;
            self.failed = false;
            Ok(Some((
                MarkerRef {
                    commit_seq: seq,
                    marker_oid: ObjectId(chain_hash.0),
                },
                bytes,
            )))
        })
        .await
    }

    /// Publish the complete, independently read-back journal after the host
    /// has made every required dependency durable. No replacing rename is
    /// used: a concurrently created committed journal makes this fail closed.
    /// An error after linking can leave the final journal name on disk. Verify
    /// the archive independently before use if publication returned an error.
    pub async fn publish(self, cx: &CommitCx) -> Result<Digest, HistoryVerificationError> {
        cx.with_restriction_async(async {
            scan_checkpoint(cx)?;
            if self.failed || self.read_through != self.through {
                return Err(invalid(
                    "history publication requires complete authenticated readback",
                ));
            }
            let Self {
                vfs,
                destination,
                pending,
                through,
                chain_hash,
                journal_len,
                frames,
                ..
            } = self;
            drop(frames);
            let cut = (through, chain_hash);
            verify_archive_journal(cx, vfs, &pending, cut, journal_len).await?;
            // A new public name, never a replacing rename. A crash from this
            // point on may leave a complete archive without its caller's receipt.
            let published = destination.join(COMMIT_LOG_NAME);
            vfs.hard_link(&pending, &published)
                .await
                .map_err(CommitError::Io)?;
            vfs.remove_file(&pending).await.map_err(CommitError::Io)?;
            sync_directory(cx, vfs, &destination)
                .await
                .map_err(CommitError::Io)?;
            verify_archive_journal(cx, vfs, &published, cut, journal_len).await?;
            Ok(chain_hash)
        })
        .await
    }
}

/// The capsule readback can precede a long dependency copy. Reopen the named
/// journal and prove its exact extent and marker chain before trusting it.
async fn verify_archive_journal<V: Vfs>(
    cx: &CommitCx,
    vfs: &V,
    path: &Path,
    (through, expected_chain): (CommitSeq, Digest),
    journal_len: u64,
) -> Result<(), HistoryVerificationError> {
    let mut frames = HistoryFrames::open_path(cx, vfs, path, through).await?;
    if frames.remaining_bytes() != journal_len {
        return Err(invalid("archive journal has a different extent"));
    }
    if through != CommitSeq::ORIGIN {
        loop {
            let frame = frames.next(cx).await?;
            if frame.seq == through {
                if frame.chain_hash != expected_chain {
                    return Err(invalid("archive journal has a different chain commitment"));
                }
                break;
            }
        }
    }
    if frames.remaining_bytes() != 0 {
        return Err(invalid("archive journal has bytes after its selected cut"));
    }
    scan_checkpoint(cx)?;
    Ok(())
}

fn invalid(message: &'static str) -> HistoryVerificationError {
    CommitError::Io(io::Error::new(io::ErrorKind::InvalidData, message)).into()
}

impl<V: Vfs> CommitCoordinator<V> {
    /// Copy the exact marker frames and their authenticated native capsule containers
    /// through a trusted (sequence, chain hash) cut, beside a live source writer.
    /// The host supplies a new destination below an existing, trusted parent.
    ///
    /// No journal becomes visible until all source capsules and template digests,
    /// the terminal hash, destination barriers and independent readback succeed.
    /// If publication is interrupted, inspect the destination with
    /// verify_history_through or retry into a fresh directory. This operation
    /// never overwrites an existing directory and never copies private keys.
    /// It archives committed effects, not the host's other state or authority.
    pub async fn backup_history_through(
        cx: &CommitCx,
        vfs: &V,
        source: &Path,
        destination: &Path,
        keys: &CapsuleKeys,
        cut: (NonZeroU64, Digest),
        template_digest: fn(&[u8]) -> Digest,
    ) -> Result<Digest, HistoryVerificationError> {
        Self::backup_history_through_classified(
            cx,
            vfs,
            source,
            destination,
            keys,
            cut,
            template_digest,
        )
        .await
        .map_err(HistoryBackupFailure::into_verification)
    }

    /// The same complete copy and independent readback with failure provenance.
    /// Only source observations can establish that a live writer needs recovery.
    pub async fn backup_history_through_classified(
        cx: &CommitCx,
        vfs: &V,
        source: &Path,
        destination: &Path,
        keys: &CapsuleKeys,
        cut: (NonZeroU64, Digest),
        template_digest: fn(&[u8]) -> Digest,
    ) -> Result<Digest, HistoryBackupFailure> {
        let mut prepared = Self::prepare_history_backup_through_classified(
            cx,
            vfs,
            source,
            destination,
            keys,
            (CommitSeq(cut.0.get()), cut.1),
            template_digest,
        )
        .await?;
        while prepared
            .next_capsule(cx)
            .await
            .map_err(HistoryBackupFailure::Destination)?
            .is_some()
        {}
        prepared
            .publish(cx)
            .await
            .map_err(HistoryBackupFailure::Destination)
    }

    /// Stage an exact history prefix without publishing its journal. Payload
    /// owners use this to copy their mandatory immutable dependency closure
    /// before the ordinary commits.log name becomes visible.
    ///
    /// Origin is an empty prefix and requires CHAIN_ORIGIN. A nonzero cut
    /// verifies every complete marker/capsule through that cut using one fixed
    /// source extent. The host authenticates database identity for an empty
    /// prefix, which contains no capsule capable of authenticating its keys.
    pub async fn prepare_history_backup_through<'a>(
        cx: &CommitCx,
        vfs: &'a V,
        source: &Path,
        destination: &Path,
        keys: &'a CapsuleKeys,
        cut: (CommitSeq, Digest),
        template_digest: fn(&[u8]) -> Digest,
    ) -> Result<PreparedHistoryBackup<'a, V>, HistoryVerificationError> {
        Self::prepare_history_backup_through_classified(
            cx,
            vfs,
            source,
            destination,
            keys,
            cut,
            template_digest,
        )
        .await
        .map_err(HistoryBackupFailure::into_verification)
    }

    /// Prepare the same archive with source/destination failure provenance.
    /// Reads and publication through the returned token concern only its
    /// private destination; hosts must not classify those as source damage.
    pub async fn prepare_history_backup_through_classified<'a>(
        cx: &CommitCx,
        vfs: &'a V,
        source: &Path,
        destination: &Path,
        keys: &'a CapsuleKeys,
        cut: (CommitSeq, Digest),
        template_digest: fn(&[u8]) -> Digest,
    ) -> Result<PreparedHistoryBackup<'a, V>, HistoryBackupFailure> {
        Self::prepare_history_copy_from_sources(
            cx, vfs, source, destination, keys, cut, template_digest, None,
        )
        .await
    }

    /// Stage an exact source journal prefix, optionally reading named capsule
    /// objects from mounted archives under the replication context. The journal
    /// becomes publishable only after the full source cut and copy verify.
    pub async fn prepare_history_copy_from_sources<'a>(
        cx: &CommitCx,
        vfs: &'a V,
        source: &Path,
        destination: &Path,
        keys: &'a CapsuleKeys,
        cut: (CommitSeq, Digest),
        template_digest: fn(&[u8]) -> Digest,
        donors: Option<(&ReplCx, CapsuleDonors<'_>)>,
    ) -> Result<PreparedHistoryBackup<'a, V>, HistoryBackupFailure> {
        cx.with_restriction_async(async {
            scan_checkpoint(cx).map_err(interrupted)?;
            if cut.0 == CommitSeq::ORIGIN && cut.1 != crate::marker::CHAIN_ORIGIN {
                return Err(HistoryBackupFailure::Destination(invalid(
                    "origin backup requires the origin chain commitment",
                )));
            }
            let parent = destination
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let parent = vfs.canonicalize(parent).await.map_err(destination_io)?;
            let source = vfs
                .canonicalize(source)
                .await
                .map_err(|error| HistoryBackupFailure::Source(CommitError::Io(error).into()))?;
            if parent.starts_with(&source) {
                return Err(destination_io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "backup destination must be outside the source database",
                )));
            }
            let mut donor_directories = Vec::new();
            if let Some((repl, donors)) = donors {
                for directory in donors.directories() {
                    let donor = match repl.with_restriction_async(vfs.canonicalize(directory)).await {
                        Ok(path) => path,
                        Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                        Err(error) => return Err(destination_io(error)),
                    };
                    if source == donor || parent.starts_with(&donor) || donor_directories.contains(&donor) {
                        return Err(destination_io(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "restore requires distinct sources and a destination outside every donor",
                        )));
                    }
                    donor_directories.push(donor);
                }
            }
            let leaf = destination.file_name().ok_or_else(|| {
                destination_io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "backup destination must name a new directory",
                ))
            })?;
            let destination = parent.join(leaf);
            let mut frames = if let Some(through) = NonZeroU64::new(cut.0.0) {
                Some(
                    HistoryFrames::open(cx, vfs, &source, through)
                        .await
                        .map_err(HistoryBackupFailure::Source)?,
                )
            } else {
                None
            };
            vfs.create_dir(&destination).await.map_err(destination_io)?;
            let capsules = destination.join(CAPSULE_DIR);
            vfs.create_dir(&capsules).await.map_err(destination_io)?;
            let pending = destination.join("commits.pending");
            let mut journal = vfs
                .open(&pending, &OpenOptions::new().write(true).create_new(true))
                .await
                .map_err(destination_io)?;
            let archive = CapsuleArchive {
                vfs,
                source: &source,
                destination: &destination,
                keys,
                template_digest,
            };
            let mut journal_len = 0_u64;
            let hash = if let Some(frames) = &mut frames {
                loop {
                    let frame = frames
                        .next(cx)
                        .await
                        .map_err(HistoryBackupFailure::Source)?;
                    archive
                        .copy(
                            cx, frame.seq, frame.capsule, frame.template_digest,
                            donors.map(|(repl, _)| repl), &donor_directories,
                        )
                        .await?;
                    journal_len = journal_len
                        .checked_add(frame.bytes.len() as u64)
                        .ok_or_else(|| {
                            HistoryBackupFailure::Destination(invalid(
                                "backup journal length overflow",
                            ))
                        })?;
                    journal
                        .write_all(frame.bytes)
                        .await
                        .map_err(destination_io)?;
                    scan_checkpoint(cx).map_err(interrupted)?;
                    if frame.seq == cut.0 {
                        break frame.chain_hash;
                    }
                }
            } else {
                crate::marker::CHAIN_ORIGIN
            };
            if hash != cut.1 {
                return Err(HistoryBackupFailure::Source(invalid(
                    "backup cut differs from the expected marker chain hash",
                )));
            }
            sync_directory(cx, vfs, &capsules)
                .await
                .map_err(destination_io)?;
            sync_file(cx, &mut journal).await.map_err(destination_io)?;
            drop(journal);
            // Persist the capsule directory entry before the journal can survive
            // a power loss. Syncing its contents alone does not persist its name.
            sync_directory(cx, vfs, &destination)
                .await
                .map_err(destination_io)?;
            sync_directory(cx, vfs, &parent)
                .await
                .map_err(destination_io)?;
            scan_checkpoint(cx).map_err(interrupted)?;
            let frames = if cut.0 != CommitSeq::ORIGIN {
                Some(
                    HistoryFrames::open_path(cx, vfs, &pending, cut.0)
                        .await
                        .map_err(HistoryBackupFailure::Destination)?,
                )
            } else {
                None
            };
            if donors.is_some() {
                donor_directories.insert(0, source);
            }
            Ok(PreparedHistoryBackup {
                vfs,
                keys,
                destination,
                pending,
                recovery_sources: donor_directories,
                through: cut.0,
                chain_hash: hash,
                journal_len,
                template_digest,
                frames,
                read_through: CommitSeq::ORIGIN,
                failed: false,
            })
        })
        .await
    }
}

struct CapsuleArchive<'a, V> {
    vfs: &'a V,
    source: &'a Path,
    destination: &'a Path,
    keys: &'a CapsuleKeys,
    template_digest: fn(&[u8]) -> Digest,
}

fn retry_capsule_read(error: &HistoryBackupFailure) -> bool {
    match error {
        HistoryBackupFailure::Source(HistoryVerificationError::Capsule { source, .. }) => match source {
            CommitError::Io(error) => retry_donor_read(error),
            CommitError::Capsule(error) => super::donor::source_failure(error),
            _ => false,
        },
        _ => false,
    }
}

impl<V: Vfs> CapsuleArchive<'_, V> {
    async fn read(
        &self,
        cx: &CommitCx,
        directory: &Path,
        commit_seq: CommitSeq,
        object_id: ObjectId,
        expected_digest: Digest,
    ) -> Result<Vec<u8>, HistoryBackupFailure> {
        let vfs = self.vfs;
        let path = CommitCoordinator::<V>::capsule_path(directory, object_id);
        let failure = |source| {
            HistoryBackupFailure::Source(HistoryVerificationError::Capsule {
                commit_seq,
                object_id,
                source,
            })
        };
        let regular = || {
            failure(CommitError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "backup capsule is not a regular file",
            )))
        };
        if directory != self.source
            && !vfs.symlink_metadata(&directory.join(CAPSULE_DIR)).await
                .map_err(|e| failure(e.into()))?.file_type().is_dir()
        {
            return Err(failure(CommitError::Io(io::Error::new(
                io::ErrorKind::InvalidData, "archive capsule directory is not a directory",
            ))));
        }
        if !vfs
            .symlink_metadata(&path)
            .await
            .map_err(|e| failure(e.into()))?
            .file_type()
            .is_file()
        {
            return Err(regular());
        }
        let file = vfs.open_read(&path).await.map_err(|e| failure(e.into()))?;
        if !file
            .metadata()
            .await
            .map_err(|e| failure(e.into()))?
            .file_type()
            .is_file()
        {
            return Err(regular());
        }
        let bytes = read_bounded_capsule_container(file)
            .await
            .map_err(|e| failure(e.into()))?;
        scan_checkpoint(cx).map_err(interrupted)?;
        let object =
            VerifiedObject::from_capsule_container(self.keys, object_id, &bytes, &mut Vec::new())
                .map_err(|e| failure(e.into()))?;
        if (self.template_digest)(object.plaintext()) != expected_digest {
            return Err(HistoryBackupFailure::Source(
                HistoryVerificationError::TemplateDigestMismatch {
                    commit_seq,
                    object_id,
                },
            ));
        }
        Ok(bytes)
    }

    async fn copy(
        &self,
        cx: &CommitCx,
        commit_seq: CommitSeq,
        object_id: ObjectId,
        expected_digest: Digest,
        repl: Option<&ReplCx>,
        donors: &[PathBuf],
    ) -> Result<(), HistoryBackupFailure> {
        let vfs = self.vfs;
        let local = self.read(cx, self.source, commit_seq, object_id, expected_digest).await;
        let bytes = match (local, repl) {
            (Err(first), Some(repl)) if retry_capsule_read(&first) => {
                let checkpoint = || repl.checkpoint().map_err(|e| {
                    interrupted(io::Error::new(io::ErrorKind::Interrupted, e).into())
                });
                let mut selected = Err(first);
                for donor in donors {
                    scan_checkpoint(cx).map_err(interrupted)?;
                    checkpoint()?;
                    match repl.with_restriction_async(
                        self.read(cx, donor, commit_seq, object_id, expected_digest)
                    ).await {
                        Err(error) if retry_capsule_read(&error) => continue,
                        result => {
                            selected = result;
                            break;
                        }
                    }
                }
                checkpoint()?;
                selected?
            }
            (result, _) => result?,
        };
        scan_checkpoint(cx).map_err(interrupted)?;
        let target = CommitCoordinator::<V>::capsule_path(self.destination, object_id);
        match vfs
            .open(&target, &OpenOptions::new().write(true).create_new(true))
            .await
        {
            Ok(mut copy) => {
                copy.write_all(&bytes).await.map_err(destination_io)?;
                sync_file(cx, &mut copy).await.map_err(destination_io)?;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                // More than one marker may reference the same object. Check the
                // actual destination, so reusing a file never weakens validation.
                let existing = CommitCoordinator::<V>::read_capsule_from(
                    vfs,
                    self.destination,
                    self.keys,
                    object_id,
                    &mut Vec::new(),
                )
                .await
                .map_err(|source| {
                    HistoryBackupFailure::Destination(HistoryVerificationError::Capsule {
                        commit_seq,
                        object_id,
                        source,
                    })
                })?;
                if (self.template_digest)(&existing) != expected_digest {
                    return Err(HistoryBackupFailure::Destination(
                        HistoryVerificationError::TemplateDigestMismatch {
                            commit_seq,
                            object_id,
                        },
                    ));
                }
            }
            Err(error) => return Err(destination_io(error)),
        }
        Ok(())
    }
}
