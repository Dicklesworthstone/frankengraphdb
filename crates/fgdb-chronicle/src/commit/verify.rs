//! Read-only verification of the authoritative history through one exact commit.

use super::{
    COMMIT_LOG_NAME, CapsuleKeys, CommitCoordinator, CommitError, EffectSource, EntryDefect,
    MarkerPrefix, recovered_marker_error, scan_checkpoint,
};
use crate::marker::ChainedMarker;
use asupersync::fs::{Metadata, Vfs, VfsFile};
use asupersync::io::{AsyncReadExt, AsyncSeekExt};
use fgdb_crypto::Digest;
use fgdb_types::{CommitCx, CommitSeq, MarkerRef, ObjectId};
use std::num::NonZeroU64;
use std::path::Path;

/// The first failure to prove a requested history prefix.
#[derive(Debug)]
pub enum HistoryVerificationError {
    Marker(CommitError),
    /// End of the captured log, including a torn final frame, before the cut.
    Unreached {
        requested: CommitSeq,
        verified: CommitSeq,
    },
    Capsule {
        commit_seq: CommitSeq,
        object_id: ObjectId,
        source: CommitError,
    },
    TemplateDigestMismatch {
        commit_seq: CommitSeq,
        object_id: ObjectId,
    },
}

impl core::fmt::Display for HistoryVerificationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Marker(error) => write!(f, "history verification: {error}"),
            Self::Unreached {
                requested,
                verified,
            } => write!(
                f,
                "requested commit {} is absent; verified through {}",
                requested.0, verified.0
            ),
            Self::Capsule {
                commit_seq,
                object_id,
                source,
            } => write!(
                f,
                "commit {} capsule {object_id:?} cannot be recovered: {source}",
                commit_seq.0
            ),
            Self::TemplateDigestMismatch {
                commit_seq,
                object_id,
            } => write!(
                f,
                "commit {} capsule {object_id:?} has the wrong logical template digest",
                commit_seq.0
            ),
        }
    }
}

impl core::error::Error for HistoryVerificationError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Marker(error) | Self::Capsule { source: error, .. } => Some(error),
            _ => None,
        }
    }
}

impl From<CommitError> for HistoryVerificationError {
    fn from(error: CommitError) -> Self {
        Self::Marker(error)
    }
}

/// The journal whose supplied checkpoint could not be verified.
#[derive(Debug)]
pub enum HistoryComparisonError {
    Left(HistoryVerificationError),
    Right(HistoryVerificationError),
}

impl core::fmt::Display for HistoryComparisonError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Left(error) => write!(f, "left history: {error}"),
            Self::Right(error) => write!(f, "right history: {error}"),
        }
    }
}

impl std::error::Error for HistoryComparisonError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Left(error) | Self::Right(error) => Some(error),
        }
    }
}

fn journal_file_state(
    metadata: Metadata,
) -> Result<(u64, Option<std::time::SystemTime>), CommitError> {
    if !metadata.file_type().is_file() {
        return Err(CommitError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "history journal is not a regular file",
        )));
    }
    // A VFS may not supply modification times. Its name is then fully
    // reverified by content on a second descriptor.
    Ok((metadata.len(), metadata.modified().ok()))
}

fn changed_journal() -> CommitError {
    CommitError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "journal changed during scrub",
    ))
}

impl<V: Vfs> CommitCoordinator<V> {
    /// Find the last common global marker through two independently pinned cuts.
    /// Both complete prefixes must pass Chronicle's marker and branch-head laws
    /// and end at their supplied chain commitments. Later appends are ignored.
    /// `None` means that the two verified histories differ at their first marker.
    ///
    /// The scan retains a frame and branch-head state per journal and reads no
    /// capsules, roots or graph rows. The returned marker identifies a common
    /// journal prefix, including global-only commits. It grants no write authority.
    pub async fn common_history_through(
        cx: &CommitCx,
        vfs: &V,
        left_dir: &Path,
        left_cut: (NonZeroU64, Digest),
        right_dir: &Path,
        right_cut: (NonZeroU64, Digest),
    ) -> Result<Option<MarkerRef>, HistoryComparisonError> {
        use HistoryComparisonError::{Left, Right};
        cx.with_restriction_async(async {
            let mut left = HistoryFrames::open(cx, vfs, left_dir, left_cut.0)
                .await
                .map_err(Left)?;
            let mut right = HistoryFrames::open(cx, vfs, right_dir, right_cut.0)
                .await
                .map_err(Right)?;
            let mut common = None;
            let shared_len = left_cut.0.min(right_cut.0).get();
            for _ in 0..shared_len {
                let a = left.next_ref(cx, left_cut).await.map_err(Left)?;
                let b = right.next_ref(cx, right_cut).await.map_err(Right)?;
                // Marker identity commits to every preceding frame.
                if a == b {
                    common = Some(a);
                }
            }
            for _ in shared_len..left_cut.0.get() {
                left.next_ref(cx, left_cut).await.map_err(Left)?;
            }
            for _ in shared_len..right_cut.0.get() {
                right.next_ref(cx, right_cut).await.map_err(Right)?;
            }
            Ok(common)
        })
        .await
    }

    /// Re-read the live writer's complete journal before a maintenance sweep.
    /// Every physical frame must match the canonical bytes already admitted by
    /// this writer. Under its exclusive lease even a partial trailing frame is
    /// unexpected. Leave the journal untouched and fence further commits on
    /// error, cancellation or a dropped in-flight verification.
    /// A fresh open of the name rechecks the terminal frame and chain commitment,
    /// or the whole journal when the VFS cannot provide modification times.
    /// The single-pass interior check assumes exclusive ownership: a concurrent
    /// noncanonical rewrite preserving both timestamps and the terminal frame
    /// can evade this final binding.
    pub async fn scrub_journal(&mut self, cx: &CommitCx) -> Result<(), CommitError> {
        if self.poisoned {
            return Err(CommitError::Poisoned);
        }
        self.poisoned = true;
        cx.with_restriction_async(async {
            scan_checkpoint(cx)?;
            let path = self.dir.join(COMMIT_LOG_NAME);
            let metadata = match self.vfs.symlink_metadata(&path).await {
                Ok(metadata) => metadata,
                Err(error)
                    if error.kind() == std::io::ErrorKind::NotFound && self.chain.is_empty() =>
                {
                    return scan_checkpoint(cx);
                }
                Err(error) => return Err(CommitError::Io(error)),
            };
            let admitted = journal_file_state(metadata)?;
            let mut file = self.vfs.open_read(&path).await?;
            if journal_file_state(file.metadata().await?)? != admitted {
                return Err(changed_journal());
            }
            let entries = self.chain.entries();
            let last_frame_bytes = self.compare_journal_frames(cx, &mut file, entries).await?;
            if journal_file_state(file.metadata().await?)? != admitted
                || journal_file_state(self.vfs.symlink_metadata(&path).await?)? != admitted
            {
                return Err(changed_journal());
            }

            // A rename can leave the first descriptor reading a detached inode.
            // Bind the name again through the same VFS. Every distinct valid
            // history has a different terminal chain commitment, even if the
            // replacement preserves the length and modification time.
            let mut named = self.vfs.open_read(&path).await?;
            if journal_file_state(named.metadata().await?)? != admitted {
                return Err(changed_journal());
            }
            let verify = if admitted.1.is_some()
                && let Some(last) = entries.last()
            {
                let start = admitted
                    .0
                    .checked_sub(last_frame_bytes as u64)
                    .ok_or_else(changed_journal)?;
                named.seek(std::io::SeekFrom::Start(start)).await?;
                std::slice::from_ref(last)
            } else {
                entries
            };
            self.compare_journal_frames(cx, &mut named, verify).await?;
            if journal_file_state(named.metadata().await?)? != admitted
                || journal_file_state(self.vfs.symlink_metadata(&path).await?)? != admitted
            {
                return Err(changed_journal());
            }
            scan_checkpoint(cx)
        })
        .await?;
        self.poisoned = false;
        Ok(())
    }

    async fn compare_journal_frames(
        &self,
        cx: &CommitCx,
        file: &mut V::File,
        entries: &[ChainedMarker],
    ) -> Result<usize, CommitError> {
        let mut observed = Vec::new();
        let mut last_frame_bytes = 0;
        for admitted in entries {
            scan_checkpoint(cx)?;
            let expected = Self::encode_entry(&admitted.marker, admitted.chain_hash)?;
            observed.clear();
            if !Self::read_until_len(file, &mut observed, expected.len()).await?
                || observed != expected
            {
                return Err(CommitError::ChainDiverged {
                    commit_seq: admitted.marker.commit_seq,
                });
            }
            last_frame_bytes = expected.len();
        }
        observed.clear();
        if Self::read_until_len(file, &mut observed, 1).await? {
            return Err(CommitError::CorruptLogEntry {
                commit_seq: self.chain.next_commit_seq()?.0,
            });
        }
        Ok(last_frame_bytes)
    }

    /// Verify the complete marker ancestry, recover each referenced capsule
    /// with the supplied keys, and check each marker's logical template digest
    /// using its payload owner's digest function. Return the chain commitment
    /// at exactly `through` for comparison with a trusted checkpoint.
    ///
    /// A live writer can keep appending. Only the captured log extent is visible
    /// and the frame after the requested cut is never read. No lease, root
    /// admission, truncation or object repair participates. Memory tracks only
    /// branch heads, the current marker, and one capsule's recovery workspace.
    pub async fn verify_history_through(
        cx: &CommitCx,
        vfs: &V,
        database_dir: impl AsRef<Path>,
        keys: &CapsuleKeys,
        through: NonZeroU64,
        template_digest: fn(&[u8]) -> Digest,
    ) -> Result<Digest, HistoryVerificationError> {
        Self::visit_verified_history_through(
            cx,
            vfs,
            database_dir,
            keys,
            through,
            template_digest,
            async |_, _| Ok(()),
        )
        .await
    }

    /// Verify the same finite history prefix while an owner authenticates
    /// dependencies named inside each verified plaintext. Delivery follows
    /// commit order. A visitor refusal stops before reading the next frame;
    /// only the final return attests to the complete requested prefix.
    pub async fn visit_verified_history_through<E: From<HistoryVerificationError>>(
        cx: &CommitCx,
        vfs: &V,
        database_dir: impl AsRef<Path>,
        keys: &CapsuleKeys,
        through: NonZeroU64,
        template_digest: fn(&[u8]) -> Digest,
        mut visit: impl AsyncFnMut(MarkerRef, Vec<u8>) -> Result<(), E>,
    ) -> Result<Digest, E> {
        let dir = database_dir.as_ref();
        cx.with_restriction_async(async {
            let mut frames = HistoryFrames::open(cx, vfs, dir, through).await?;
            loop {
                let frame = frames.next(cx).await?;
                let bytes = Self::verified_frame_payload(vfs, dir, keys, &frame, template_digest)
                    .await?;
                let marker = MarkerRef {
                    commit_seq: frame.seq,
                    marker_oid: ObjectId(frame.chain_hash.0),
                };
                scan_checkpoint(cx).map_err(HistoryVerificationError::from)?;
                visit(marker, bytes).await?;
                scan_checkpoint(cx).map_err(HistoryVerificationError::from)?;
                if frame.seq.0 == through.get() {
                    return Ok(frame.chain_hash);
                }
            }
        })
        .await
    }

    /// Stream the committed payloads in (after, through] beside a live writer.
    /// Both revisions name the global marker by sequence and chain hash. None
    /// starts at origin. Earlier frames are checked without opening their
    /// capsules, so an acknowledged prefix need not retain its old payloads.
    ///
    /// Only a successful return verifies the complete interval. A wrong start
    /// delivers nothing. A later failure can follow earlier visitor calls.
    /// Consumers must stage effects until the terminal commitment is confirmed.
    pub async fn visit_verified_history_range<E: From<HistoryVerificationError>>(
        cx: &CommitCx,
        vfs: &V,
        directory: impl AsRef<Path>,
        keys: &CapsuleKeys,
        range: (Option<MarkerRef>, MarkerRef),
        template_digest: fn(&[u8]) -> Digest,
        mut visit: impl FnMut(MarkerRef, Vec<u8>) -> Result<(), E>,
    ) -> Result<Digest, E> {
        let (after, through) = range;
        let invalid = || HistoryVerificationError::from(CommitError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "change history requires a positive end and an ordered interval",
        )));
        let end = NonZeroU64::new(through.commit_seq.0).ok_or_else(invalid)?;
        let dir = directory.as_ref();
        cx.with_restriction_async(async {
            let start = after.map(|marker| {
                let seq = NonZeroU64::new(marker.commit_seq.0).filter(|seq| *seq <= end)
                    .ok_or_else(invalid)?;
                Ok::<_, HistoryVerificationError>((seq, Digest(marker.marker_oid.0)))
            }).transpose()?;
            let mut frames = HistoryFrames::open(cx, vfs, dir, end).await?;
            if let Some(cut) = start {
                for _ in 0..cut.0.get() {
                    frames.next_ref(cx, cut).await?;
                }
                if cut.0 == end {
                    if cut.1.0 != through.marker_oid.0 {
                        return Err(HistoryVerificationError::from(CommitError::ChainDiverged {
                            commit_seq: end.get(),
                        }).into());
                    }
                    return Ok(cut.1);
                }
            }
            loop {
                let frame = frames.next(cx).await?;
                let last = frame.seq == through.commit_seq;
                if last && frame.chain_hash.0 != through.marker_oid.0 {
                    return Err(HistoryVerificationError::from(CommitError::ChainDiverged {
                        commit_seq: end.get(),
                    }).into());
                }
                let bytes = Self::verified_frame_payload(vfs, dir, keys, &frame, template_digest)
                    .await?;
                scan_checkpoint(cx).map_err(HistoryVerificationError::from)?;
                visit(MarkerRef {
                    commit_seq: frame.seq,
                    marker_oid: ObjectId(frame.chain_hash.0),
                }, bytes)?;
                scan_checkpoint(cx).map_err(HistoryVerificationError::from)?;
                if last {
                    return Ok(frame.chain_hash);
                }
            }
        }).await
    }

    async fn verified_frame_payload(
        vfs: &V,
        dir: &Path,
        keys: &CapsuleKeys,
        frame: &HistoryFrame<'_>,
        template_digest: fn(&[u8]) -> Digest,
    ) -> Result<Vec<u8>, HistoryVerificationError> {
        let bytes = Self::read_capsule_from(vfs, dir, keys, frame.capsule, &mut Vec::new())
            .await
            .map_err(|source| HistoryVerificationError::Capsule {
                commit_seq: frame.seq,
                object_id: frame.capsule,
                source,
            })?;
        if template_digest(&bytes) != frame.template_digest {
            return Err(HistoryVerificationError::TemplateDigestMismatch {
                commit_seq: frame.seq,
                object_id: frame.capsule,
            });
        }
        Ok(bytes)
    }

    /// Visit the capsule named by each structurally verified marker through an
    /// exact cut, in commit order, even if the capsule itself is missing. No
    /// capsule, key file, writer lease or root is opened. The returned chain
    /// hash can be compared with an independently retained commitment.
    ///
    /// The visitor receives one record at a time. Earlier records may have
    /// been delivered on error. Only a successful return covers the whole cut.
    pub async fn visit_capsule_refs_through(
        cx: &CommitCx,
        vfs: &V,
        database_dir: impl AsRef<Path>,
        through: NonZeroU64,
        mut visit: impl FnMut(CommitSeq, ObjectId) -> std::io::Result<()>,
    ) -> Result<Digest, HistoryVerificationError> {
        let dir = database_dir.as_ref();
        cx.with_restriction_async(async {
            let mut frames = HistoryFrames::open(cx, vfs, dir, through).await?;
            loop {
                let frame = frames.next(cx).await?;
                visit(frame.seq, frame.capsule).map_err(CommitError::Io)?;
                scan_checkpoint(cx)?;
                if frame.seq.0 == through.get() {
                    return Ok(frame.chain_hash);
                }
            }
        })
        .await
    }
}

/// One acquired log extent and its verified prefix. All consumers read the
/// same frames, including the archive writer that must preserve the exact bytes.
pub(super) struct HistoryFrames<V: Vfs> {
    reader: asupersync::io::Take<V::File>,
    prefix: MarkerPrefix,
    bytes: Vec<u8>,
    requested: CommitSeq,
}

pub(super) struct HistoryFrame<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) seq: CommitSeq,
    pub(super) capsule: ObjectId,
    pub(super) template_digest: Digest,
    pub(super) chain_hash: Digest,
}

impl<V: Vfs> HistoryFrames<V> {
    pub(super) async fn open(
        cx: &CommitCx,
        vfs: &V,
        dir: &Path,
        through: NonZeroU64,
    ) -> Result<Self, HistoryVerificationError> {
        Self::open_path(cx, vfs, &dir.join(COMMIT_LOG_NAME), CommitSeq(through.get())).await
    }

    /// The archive owner uses the same finite frame reader before publishing
    /// its private pending journal under the ordinary committed name.
    pub(super) async fn open_path(
        cx: &CommitCx,
        vfs: &V,
        path: &Path,
        requested: CommitSeq,
    ) -> Result<Self, HistoryVerificationError> {
        scan_checkpoint(cx)?;
        let missing_or_io = |error: std::io::Error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                HistoryVerificationError::Unreached {
                    requested,
                    verified: CommitSeq::ORIGIN,
                }
            } else {
                CommitError::Io(error).into()
            }
        };
        let invalid = || {
            CommitError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "history journal is not a regular file",
            ))
        };
        if !vfs
            .symlink_metadata(path)
            .await
            .map_err(missing_or_io)?
            .file_type()
            .is_file()
        {
            return Err(invalid().into());
        }
        let file = vfs.open_read(path).await.map_err(missing_or_io)?;
        let meta = file.metadata().await.map_err(CommitError::Io)?;
        if !meta.file_type().is_file() {
            return Err(invalid().into());
        }
        Ok(Self {
            reader: file.take(meta.len()),
            prefix: MarkerPrefix::default(),
            bytes: Vec::new(),
            requested,
        })
    }

    async fn next_ref(
        &mut self,
        cx: &CommitCx,
        cut: (NonZeroU64, Digest),
    ) -> Result<MarkerRef, HistoryVerificationError> {
        let frame = self.next(cx).await?;
        if frame.seq.0 == cut.0.get() && frame.chain_hash != cut.1 {
            return Err(CommitError::ChainDiverged {
                commit_seq: frame.seq.0,
            }
            .into());
        }
        Ok(MarkerRef {
            commit_seq: frame.seq,
            marker_oid: ObjectId(frame.chain_hash.0),
        })
    }

    /// Bytes left in the extent captured from this reader's open file.
    pub(super) fn remaining_bytes(&self) -> u64 {
        self.reader.limit()
    }

    pub(super) async fn next(
        &mut self,
        cx: &CommitCx,
    ) -> Result<HistoryFrame<'_>, HistoryVerificationError> {
        scan_checkpoint(cx)?;
        let decoded = CommitCoordinator::<V>::read_next_entry(
            &mut self.reader,
            &mut self.bytes,
            self.prefix.chain_value(),
        )
        .await
        .map_err(CommitError::Io)?;
        let (marker, hash, _) = match decoded {
            Some(Ok(frame)) => frame,
            None | Some(Err(EntryDefect::Truncated)) => {
                return Err(HistoryVerificationError::Unreached {
                    requested: self.requested,
                    verified: self.prefix.frontier(),
                });
            }
            Some(Err(EntryDefect::Corrupt)) => {
                return Err(CommitError::CorruptLogEntry {
                    commit_seq: self.prefix.next_commit_seq().map_err(CommitError::from)?.0,
                }
                .into());
            }
        };
        let EffectSource::Local {
            capsule_ref,
            logical_delta_template_digest,
        } = marker.effect_source;
        self.prefix
            .recover(marker, hash)
            .map_err(recovered_marker_error)?;
        Ok(HistoryFrame {
            bytes: &self.bytes,
            seq: self.prefix.frontier(),
            capsule: capsule_ref,
            template_digest: logical_delta_template_digest,
            chain_hash: hash,
        })
    }
}
