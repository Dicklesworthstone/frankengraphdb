//! Crash-safe dual-slot on-disk persistence for durable standing queries.
//!
//! Layout under `<db_dir>/derived/standing/`:
//! - `<stem>/slot_0.fgsq` + `<stem>/slot_1.fgsq` (alternating dual slots)
//! - `<stem>/slot_0.staging` + `<stem>/slot_1.staging` (atomic staging files)
//! - `floor_0.fgsr` + `floor_1.fgsr` (dual-slot durable history retention floor)
//!
//! Every write goes to a `.staging` file, flushes with `sync_all`, atomically
//! replaces the target slot via `rename`, and fsyncs the directory hierarchy.
//! Unrenamed `.staging` files left behind by a crash are ignored on read; any
//! corrupted or truncated published slot file fails closed.

use super::DurableSubscriptionError;
use super::codec::{
    CheckpointRecord, RETENTION_FLOOR_ENCODED_BYTES, RetentionFloorRecord, subscription_dir_stem,
};
use crate::{DatabaseKeys, sync_vfs_directory};
use asupersync::fs::{OpenOptions, Vfs, VfsFile};
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use fgdb_types::CommitCx;
use std::path::{Path, PathBuf};

pub(super) struct SlotPaths {
    pub(super) derived_root: PathBuf,
    pub(super) standing_root: PathBuf,
    pub(super) sub_dir: PathBuf,
    pub(super) slots: [PathBuf; 2],
    pub(super) stagings: [PathBuf; 2],
}

pub(super) fn slot_paths(db_dir: &Path, keys: &DatabaseKeys, subscription_id: &str) -> SlotPaths {
    let derived_root = db_dir.join("derived");
    let standing_root = derived_root.join("standing");
    let stem = subscription_dir_stem(keys, subscription_id);
    let sub_dir = standing_root.join(stem);
    let slots = [sub_dir.join("slot_0.fgsq"), sub_dir.join("slot_1.fgsq")];
    let stagings = [
        sub_dir.join("slot_0.staging"),
        sub_dir.join("slot_1.staging"),
    ];
    SlotPaths {
        derived_root,
        standing_root,
        sub_dir,
        slots,
        stagings,
    }
}

pub(super) struct RetentionFloorPaths {
    pub(super) derived_root: PathBuf,
    pub(super) standing_root: PathBuf,
    pub(super) slots: [PathBuf; 2],
    pub(super) stagings: [PathBuf; 2],
}

pub(super) fn retention_floor_paths(db_dir: &Path) -> RetentionFloorPaths {
    let derived_root = db_dir.join("derived");
    let standing_root = derived_root.join("standing");
    let slots = [
        standing_root.join("floor_0.fgsr"),
        standing_root.join("floor_1.fgsr"),
    ];
    let stagings = [
        standing_root.join("floor_0.staging"),
        standing_root.join("floor_1.staging"),
    ];
    RetentionFloorPaths {
        derived_root,
        standing_root,
        slots,
        stagings,
    }
}

pub(super) async fn write_file_atomic<V: Vfs>(
    cx: &CommitCx,
    vfs: &V,
    staging_path: &Path,
    final_path: &Path,
    dirs_to_sync: &[&Path],
    bytes: &[u8],
) -> Result<(), DurableSubscriptionError> {
    cx.checkpoint()
        .map_err(DurableSubscriptionError::Interrupted)?;
    if let Some(parent) = final_path.parent() {
        cx.with_restriction_async(vfs.create_dir_all(parent))
            .await
            .map_err(DurableSubscriptionError::Io)?;
    }
    cx.with_restriction_async(async {
        let mut file = vfs
            .open(
                staging_path,
                &OpenOptions::new().write(true).create(true).truncate(true),
            )
            .await?;
        file.write_all(bytes).await?;
        file.sync_all().await
    })
    .await
    .map_err(DurableSubscriptionError::Io)?;
    cx.with_restriction_async(vfs.rename(staging_path, final_path))
        .await
        .map_err(DurableSubscriptionError::Io)?;
    for dir in dirs_to_sync {
        sync_vfs_directory(cx, vfs, dir)
            .await
            .map_err(DurableSubscriptionError::Io)?;
    }
    Ok(())
}

pub(super) async fn write_checkpoint_slot<V: Vfs>(
    cx: &CommitCx,
    vfs: &V,
    db_dir: &Path,
    paths: &SlotPaths,
    slot_index: usize,
    bytes: &[u8],
) -> Result<(), DurableSubscriptionError> {
    let (staging, slot) = match slot_index % 2 {
        0 => (&paths.stagings[0], &paths.slots[0]),
        _ => (&paths.stagings[1], &paths.slots[1]),
    };
    let dirs = [
        paths.sub_dir.as_path(),
        paths.standing_root.as_path(),
        paths.derived_root.as_path(),
        db_dir,
    ];
    write_file_atomic(cx, vfs, staging, slot, &dirs, bytes).await
}

/// Atomically write the same valid checkpoint generation to both dual slots.
/// Used on explicit fresh subscription creation or replacement-baseline reset
/// so any previously corrupted slot is cleanly overwritten without deleting
/// any files.
pub(super) async fn write_both_checkpoint_slots<V: Vfs>(
    cx: &CommitCx,
    vfs: &V,
    db_dir: &Path,
    paths: &SlotPaths,
    bytes: &[u8],
) -> Result<(), DurableSubscriptionError> {
    write_checkpoint_slot(cx, vfs, db_dir, paths, 0, bytes).await?;
    write_checkpoint_slot(cx, vfs, db_dir, paths, 1, bytes).await
}

enum RawFileOutcome {
    Present(Vec<u8>),
    Missing,
    Unreadable(String),
}

async fn read_bounded_file<V: Vfs>(
    cx: &CommitCx,
    vfs: &V,
    path: &Path,
    max_bytes: usize,
) -> Result<RawFileOutcome, DurableSubscriptionError> {
    cx.checkpoint()
        .map_err(DurableSubscriptionError::Interrupted)?;
    let opened = cx
        .with_restriction_async(vfs.open(path, &OpenOptions::new().read(true)))
        .await;
    cx.checkpoint()
        .map_err(DurableSubscriptionError::Interrupted)?;
    let mut file = match opened {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RawFileOutcome::Missing);
        }
        Err(error) => {
            return Ok(RawFileOutcome::Unreadable(format!(
                "failed to open checkpoint slot: {error}"
            )));
        }
    };
    let metadata = cx.with_restriction_async(file.metadata()).await;
    cx.checkpoint()
        .map_err(DurableSubscriptionError::Interrupted)?;
    match metadata {
        Ok(meta) if meta.len() <= max_bytes as u64 => {}
        Ok(meta) => {
            return Ok(RawFileOutcome::Unreadable(format!(
                "checkpoint slot length {} exceeds limit {}",
                meta.len(),
                max_bytes
            )));
        }
        Err(error) => {
            return Ok(RawFileOutcome::Unreadable(format!(
                "failed to stat checkpoint slot: {error}"
            )));
        }
    }
    read_stream_bounded(cx, &mut file, max_bytes).await
}

async fn read_stream_bounded<R: AsyncRead + Unpin>(
    cx: &CommitCx,
    reader: &mut R,
    max_bytes: usize,
) -> Result<RawFileOutcome, DurableSubscriptionError> {
    const CHUNK: usize = 16 * 1024;
    let mut buf = Vec::new();
    let mut chunk = [0u8; CHUNK];
    loop {
        cx.checkpoint()
            .map_err(DurableSubscriptionError::Interrupted)?;
        let remaining = max_bytes - buf.len();
        let requested = remaining.saturating_add(1).min(chunk.len());
        let Some(target) = chunk.get_mut(..requested) else {
            return Ok(RawFileOutcome::Unreadable(
                "checkpoint read window exceeded buffer".to_owned(),
            ));
        };
        let read = cx.with_restriction_async(reader.read(target)).await;
        cx.checkpoint()
            .map_err(DurableSubscriptionError::Interrupted)?;
        let count = match read {
            Ok(count) if count <= remaining => count,
            Ok(_) => {
                return Ok(RawFileOutcome::Unreadable(
                    "checkpoint slot grew past maximum size".to_owned(),
                ));
            }
            Err(error) => {
                return Ok(RawFileOutcome::Unreadable(format!(
                    "checkpoint slot read failed: {error}"
                )));
            }
        };
        if count == 0 {
            return Ok(RawFileOutcome::Present(buf));
        }
        buf.extend_from_slice(&chunk[..count]);
    }
}

pub(super) enum SlotLoadOutcome {
    Missing,
    Valid(Box<CheckpointRecord>),
    Corrupted {
        detail: String,
        highest_valid: Option<Box<CheckpointRecord>>,
    },
}

/// Load and authenticate both dual slots.
///
/// Any published slot file that exists on disk and fails BLAKE3 authentication
/// or structural validation yields `Corrupted` (fail-closed). Unrenamed
/// `.staging` files from interrupted writes are ignored.
pub(super) async fn load_dual_slot<V: Vfs>(
    cx: &CommitCx,
    vfs: &V,
    paths: &SlotPaths,
    keys: &DatabaseKeys,
    max_encoded_bytes: usize,
) -> Result<SlotLoadOutcome, DurableSubscriptionError> {
    let mut best: Option<Box<CheckpointRecord>> = None;
    let mut first_corrupt: Option<String> = None;
    let mut any_present = false;

    for (idx, path) in paths.slots.iter().enumerate() {
        match read_bounded_file(cx, vfs, path, max_encoded_bytes).await? {
            RawFileOutcome::Missing => {}
            RawFileOutcome::Unreadable(reason) => {
                any_present = true;
                first_corrupt.get_or_insert_with(|| format!("slot {idx}: {reason}"));
            }
            RawFileOutcome::Present(raw) => {
                any_present = true;
                match CheckpointRecord::decode_and_verify(keys, &raw) {
                    Ok(record) => {
                        let replace = best.as_ref().is_none_or(|existing| {
                            record.checkpoint_generation > existing.checkpoint_generation
                        });
                        if replace {
                            best = Some(Box::new(record));
                        }
                    }
                    Err(reason) => {
                        first_corrupt.get_or_insert_with(|| format!("slot {idx}: {reason}"));
                    }
                }
            }
        }
    }

    if let Some(detail) = first_corrupt {
        return Ok(SlotLoadOutcome::Corrupted {
            detail,
            highest_valid: best,
        });
    }
    if !any_present {
        return Ok(SlotLoadOutcome::Missing);
    }
    match best {
        Some(record) => Ok(SlotLoadOutcome::Valid(record)),
        None => Ok(SlotLoadOutcome::Missing),
    }
}

pub(super) enum RetentionFloorLoad {
    Missing,
    Valid(RetentionFloorRecord),
    Corrupted(String),
}

pub(super) async fn load_retention_floor<V: Vfs>(
    cx: &CommitCx,
    vfs: &V,
    db_dir: &Path,
    keys: &DatabaseKeys,
) -> Result<RetentionFloorLoad, DurableSubscriptionError> {
    let paths = retention_floor_paths(db_dir);
    let mut best: Option<RetentionFloorRecord> = None;
    let mut first_corrupt: Option<String> = None;
    let mut any_present = false;

    for (idx, path) in paths.slots.iter().enumerate() {
        match read_bounded_file(cx, vfs, path, RETENTION_FLOOR_ENCODED_BYTES).await? {
            RawFileOutcome::Missing => {}
            RawFileOutcome::Unreadable(reason) => {
                any_present = true;
                first_corrupt
                    .get_or_insert_with(|| format!("retention floor slot {idx}: {reason}"));
            }
            RawFileOutcome::Present(raw) => {
                any_present = true;
                match RetentionFloorRecord::decode_and_verify(keys, &raw) {
                    Ok(record) => {
                        let replace = best
                            .as_ref()
                            .is_none_or(|existing| record.generation > existing.generation);
                        if replace {
                            best = Some(record);
                        }
                    }
                    Err(reason) => {
                        first_corrupt
                            .get_or_insert_with(|| format!("retention floor slot {idx}: {reason}"));
                    }
                }
            }
        }
    }

    if let Some(detail) = first_corrupt {
        return Ok(RetentionFloorLoad::Corrupted(detail));
    }
    if !any_present {
        return Ok(RetentionFloorLoad::Missing);
    }
    match best {
        Some(record) => Ok(RetentionFloorLoad::Valid(record)),
        None => Ok(RetentionFloorLoad::Missing),
    }
}

pub(super) async fn write_retention_floor<V: Vfs>(
    cx: &CommitCx,
    vfs: &V,
    db_dir: &Path,
    keys: &DatabaseKeys,
    record: RetentionFloorRecord,
) -> Result<(), DurableSubscriptionError> {
    let paths = retention_floor_paths(db_dir);
    let encoded = record.encode(keys);
    let idx = (record.generation as usize) % 2;
    let dirs = [
        paths.standing_root.as_path(),
        paths.derived_root.as_path(),
        db_dir,
    ];
    write_file_atomic(
        cx,
        vfs,
        &paths.stagings[idx],
        &paths.slots[idx],
        &dirs,
        &encoded,
    )
    .await
}
