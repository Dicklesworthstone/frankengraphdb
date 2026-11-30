//! Standalone Chronicle history backups at an independently identified marker.

use super::verify::{HistoryFrames, HistoryVerificationError};
use super::{
    CAPSULE_DIR, COMMIT_LOG_NAME, CapsuleKeys, CommitCoordinator, CommitError, OpenOptions,
    read_bounded_capsule_container, scan_checkpoint, sync_directory, sync_file,
};
use crate::transfer::VerifiedObject;
use asupersync::fs::{Vfs, VfsFile};
use asupersync::io::AsyncWriteExt;
use fgdb_crypto::Digest;
use fgdb_types::{CommitCx, CommitSeq, MarkerRef, ObjectId};
use std::io;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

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
    /// Cancellation after publication can leave a complete archive without a
    /// successful receipt; ordinary verification/recovery decides its state.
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
                chain_hash,
                journal_len,
                frames,
                ..
            } = self;
            drop(frames);
            let metadata = vfs
                .symlink_metadata(&pending)
                .await
                .map_err(CommitError::Io)?;
            if !metadata.file_type().is_file() || metadata.len() != journal_len {
                return Err(invalid("pending history changed after its admitted copy"));
            }
            // A new public name, never a replacing rename. A crash from this
            // point on may leave a complete archive without its caller's receipt.
            vfs.hard_link(&pending, &destination.join(COMMIT_LOG_NAME))
                .await
                .map_err(CommitError::Io)?;
            vfs.remove_file(&pending).await.map_err(CommitError::Io)?;
            sync_directory(cx, vfs, &destination)
                .await
                .map_err(CommitError::Io)?;
            scan_checkpoint(cx)?;
            Ok(chain_hash)
        })
        .await
    }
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
        let mut prepared = Self::prepare_history_backup_through(
            cx,
            vfs,
            source,
            destination,
            keys,
            (CommitSeq(cut.0.get()), cut.1),
            template_digest,
        )
        .await?;
        while prepared.next_capsule(cx).await?.is_some() {}
        prepared.publish(cx).await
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
        cx.with_restriction_async(async {
            scan_checkpoint(cx)?;
            if cut.0 == CommitSeq::ORIGIN && cut.1 != crate::marker::CHAIN_ORIGIN {
                return Err(invalid(
                    "origin backup requires the origin chain commitment",
                ));
            }
            let parent = destination
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let parent = vfs.canonicalize(parent).await.map_err(CommitError::Io)?;
            let source = vfs.canonicalize(source).await.map_err(CommitError::Io)?;
            if parent.starts_with(&source) {
                return Err(CommitError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "backup destination must be outside the source database",
                ))
                .into());
            }
            let leaf = destination.file_name().ok_or_else(|| {
                CommitError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "backup destination must name a new directory",
                ))
            })?;
            let destination = parent.join(leaf);
            let mut frames = if let Some(through) = NonZeroU64::new(cut.0.0) {
                Some(HistoryFrames::open(cx, vfs, &source, through).await?)
            } else {
                None
            };
            vfs.create_dir(&destination)
                .await
                .map_err(CommitError::Io)?;
            let capsules = destination.join(CAPSULE_DIR);
            vfs.create_dir(&capsules).await.map_err(CommitError::Io)?;
            let pending = destination.join("commits.pending");
            let mut journal = vfs
                .open(&pending, &OpenOptions::new().write(true).create_new(true))
                .await
                .map_err(CommitError::Io)?;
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
                    let frame = frames.next(cx).await?;
                    archive
                        .copy(cx, frame.seq, frame.capsule, frame.template_digest)
                        .await?;
                    journal_len = journal_len
                        .checked_add(frame.bytes.len() as u64)
                        .ok_or_else(|| invalid("backup journal length overflow"))?;
                    journal
                        .write_all(frame.bytes)
                        .await
                        .map_err(CommitError::Io)?;
                    scan_checkpoint(cx)?;
                    if frame.seq == cut.0 {
                        break frame.chain_hash;
                    }
                }
            } else {
                crate::marker::CHAIN_ORIGIN
            };
            if hash != cut.1 {
                return Err(invalid(
                    "backup cut differs from the expected marker chain hash",
                ));
            }
            sync_directory(cx, vfs, &capsules)
                .await
                .map_err(CommitError::Io)?;
            sync_file(cx, &mut journal).await.map_err(CommitError::Io)?;
            drop(journal);
            // Persist the capsule directory entry before the journal can survive
            // a power loss. Syncing its contents alone does not persist its name.
            sync_directory(cx, vfs, &destination)
                .await
                .map_err(CommitError::Io)?;
            sync_directory(cx, vfs, &parent)
                .await
                .map_err(CommitError::Io)?;
            scan_checkpoint(cx)?;
            let frames = if let Some(through) = NonZeroU64::new(cut.0.0) {
                Some(HistoryFrames::open_path(cx, vfs, &pending, through).await?)
            } else {
                None
            };
            Ok(PreparedHistoryBackup {
                vfs,
                keys,
                destination,
                pending,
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

impl<V: Vfs> CapsuleArchive<'_, V> {
    async fn copy(
        &self,
        cx: &CommitCx,
        commit_seq: CommitSeq,
        object_id: ObjectId,
        expected_digest: Digest,
    ) -> Result<(), HistoryVerificationError> {
        let vfs = self.vfs;
        let path = CommitCoordinator::<V>::capsule_path(self.source, object_id);
        let failure = |source| HistoryVerificationError::Capsule {
            commit_seq,
            object_id,
            source,
        };
        let regular = || {
            failure(CommitError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "backup capsule is not a regular file",
            )))
        };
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
        scan_checkpoint(cx)?;
        let object =
            VerifiedObject::from_capsule_container(self.keys, object_id, &bytes, &mut Vec::new())
                .map_err(|e| failure(e.into()))?;
        if (self.template_digest)(object.plaintext()) != expected_digest {
            return Err(HistoryVerificationError::TemplateDigestMismatch {
                commit_seq,
                object_id,
            });
        }
        drop(object);
        scan_checkpoint(cx)?;
        let target = CommitCoordinator::<V>::capsule_path(self.destination, object_id);
        match vfs
            .open(&target, &OpenOptions::new().write(true).create_new(true))
            .await
        {
            Ok(mut copy) => {
                copy.write_all(&bytes).await.map_err(CommitError::Io)?;
                sync_file(cx, &mut copy).await.map_err(CommitError::Io)?;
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
                .map_err(failure)?;
                if (self.template_digest)(&existing) != expected_digest {
                    return Err(HistoryVerificationError::TemplateDigestMismatch {
                        commit_seq,
                        object_id,
                    });
                }
            }
            Err(error) => return Err(CommitError::Io(error).into()),
        }
        Ok(())
    }
}
