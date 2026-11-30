//! Catalog-complete history archives using the ordinary recovery formats.
//!
//! Capsules contain graph effects but Schema effects name immutable Strata
//! objects. An archive is independently recoverable only when those transition
//! and catalog dependencies survive with the authenticated marker prefix.

use crate::{Database, DatabaseKeys, OpenError, RebuildError, SchemaState};
use asupersync::fs::{UnixVfs, Vfs};
use fgdb_chronicle::commit::verify::HistoryVerificationError;
use fgdb_chronicle::{CommitCoordinator, RootStore};
use fgdb_crypto::Digest;
use fgdb_delta_types::DeltaRow;
use fgdb_strata::catalog::SchemaTransitionVersion;
use fgdb_strata::store::{BlockStore, StoreError};
use fgdb_types::{CommitCx, CommitSeq, MarkerRef};
use std::path::Path;

/// Failure to build and independently reopen one exact history archive.
/// A refusal never reports successful publication. After an interrupted final
/// publication the new destination can nevertheless hold a complete archive;
/// inspect/reopen that destination instead of overwriting it.
#[derive(Debug)]
pub enum DatabaseBackupError {
    History(Box<HistoryVerificationError>),
    Open(Box<OpenError>),
    Rebuild(Box<RebuildError>),
    Interrupted(Box<asupersync::error::Error>),
    /// A database backup requires an authenticated published source identity,
    /// including when the selected history prefix is empty.
    UnpublishedSource,
    /// This embedded database profile owns one graph/branch coordinate.
    UnsupportedCoordinate {
        commit_seq: CommitSeq,
    },
    /// Independent destination admission did not reproduce the selected cut.
    DestinationMismatch,
}

impl core::fmt::Display for DatabaseBackupError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::History(error) => error.fmt(f),
            Self::Open(error) => error.fmt(f),
            Self::Rebuild(error) => error.fmt(f),
            Self::Interrupted(error) => error.fmt(f),
            Self::UnpublishedSource => {
                f.write_str("database backup requires an authenticated published source")
            }
            Self::UnsupportedCoordinate { commit_seq } => write!(
                f,
                "commit {} contains a coordinate outside this embedded database profile",
                commit_seq.0,
            ),
            Self::DestinationMismatch => {
                f.write_str("independent backup recovery disagrees with the selected history cut")
            }
        }
    }
}

impl core::error::Error for DatabaseBackupError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::History(error) => Some(error.as_ref()),
            Self::Open(error) => Some(error.as_ref()),
            Self::Rebuild(error) => Some(error.as_ref()),
            Self::Interrupted(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

impl From<HistoryVerificationError> for DatabaseBackupError {
    fn from(error: HistoryVerificationError) -> Self {
        Self::History(Box::new(error))
    }
}

impl From<OpenError> for DatabaseBackupError {
    fn from(error: OpenError) -> Self {
        Self::Open(Box::new(error))
    }
}

impl From<RebuildError> for DatabaseBackupError {
    fn from(error: RebuildError) -> Self {
        Self::Rebuild(Box::new(error))
    }
}

impl From<StoreError> for DatabaseBackupError {
    fn from(error: StoreError) -> Self {
        Self::Rebuild(Box::new(RebuildError::Store(error)))
    }
}

impl Database<UnixVfs> {
    /// Create an independently reopenable database at the exact trusted
    /// (sequence, chain commitment) cut. See backup_history_through_with_vfs
    /// for the retained closure, publication and resource contracts.
    pub async fn backup_history_through(
        cx: &CommitCx,
        source: impl AsRef<Path>,
        destination: impl AsRef<Path>,
        keys: DatabaseKeys,
        cut: (CommitSeq, Digest),
    ) -> Result<Digest, DatabaseBackupError> {
        Self::backup_history_through_with_vfs(cx, UnixVfs::new(), source, destination, keys, cut)
            .await
    }
}

impl<V: Vfs + Clone> Database<V> {
    /// Archive a complete ordinary embedded history prefix into a new directory.
    ///
    /// The independently supplied cut binds every marker, capsule and template
    /// digest. Every Schema effect additionally retains its exact immutable
    /// transition and both catalog roots, using the existing keyed identities
    /// and configured Strata encoding. Catalog succession is validated against
    /// the exact preceding marker before the destination journal is published.
    /// Historical graph values, symbol names and allocation floors therefore
    /// recover from the same source history, including names no longer used by
    /// live elements. A later source commit cannot enter the selected prefix.
    ///
    /// The source is read-only and may retain its live writer. Its published
    /// opener and metadata authenticate identity, including at an empty cut;
    /// no source lease, repair, publication or key copying occurs. The caller
    /// supplies a trusted destination parent outside the source. An existing
    /// destination, wrong key, missing dependency or interrupted copy refuses.
    /// Origin requires fgdb_chronicle::marker::CHAIN_ORIGIN.
    ///
    /// No commits.log is published until the copied capsule prefix and schema
    /// closure have been authenticated and made durable. Ordinary destination
    /// open then independently replays that exact prefix and publishes its
    /// rebuilt graph root. Success is returned only after this reopen checks
    /// the full chain cut and final catalog. Cancellation after journal
    /// publication can leave a complete recoverable archive without a success
    /// receipt; retry never overwrites that directory.
    ///
    /// The copy phase visits one capsule and catalog transition at a time.
    /// Final verification has ordinary resident Database::open recovery costs;
    /// this is not a bounded-memory restore claim. Restore preserves the
    /// security namespace and requires the same keys and scalar-artifact
    /// profile. It is not a cloned identity, durable source pin, remote archive
    /// protocol, key escrow or backup of process-local subscriptions/indexes.
    pub async fn backup_history_through_with_vfs(
        cx: &CommitCx,
        vfs: V,
        source: impl AsRef<Path>,
        destination: impl AsRef<Path>,
        keys: DatabaseKeys,
        cut: (CommitSeq, Digest),
    ) -> Result<Digest, DatabaseBackupError> {
        let source = source.as_ref();
        let destination = destination.as_ref();
        cx.checkpoint().map_err(DatabaseBackupError::Interrupted)?;
        crate::require_database_dir(cx, &vfs, source).await?;
        let source_store = crate::open_block_store_for_read(cx, &vfs, source, &keys)
            .await?
            .ok_or(DatabaseBackupError::UnpublishedSource)?;
        let source_root = RootStore::with_vfs(vfs.clone(), source);
        let Some((_, resolved)) = crate::read_slot_with_source_limits(
            cx,
            &source_store,
            &source_root,
            &keys,
            source,
            None,
        )
        .await?
        else {
            return Err(DatabaseBackupError::UnpublishedSource);
        };
        if !matches!(resolved.as_slice(), [(record, root)]
            if record.graph == crate::GRAPH && record.branch == crate::BRANCH
                && record.partition == crate::PARTITION
                && root.graph == crate::GRAPH && root.branch == crate::BRANCH
                && root.partition == crate::PARTITION)
        {
            return Err(DatabaseBackupError::UnpublishedSource);
        }
        drop(resolved);
        let capsule_keys = keys.capsule_keys();
        let mut archive = CommitCoordinator::prepare_history_backup_through(
            cx,
            &vfs,
            source,
            destination,
            &capsule_keys,
            cut,
            crate::template_digest,
        )
        .await?;
        let destination = archive.destination().to_path_buf();
        let destination_store = crate::open_block_store(cx, &vfs, &destination, &keys).await?;
        let mut schema = SchemaState::empty();
        let mut predecessor: Option<MarkerRef> = None;
        while let Some((marker, bytes)) = archive.next_capsule(cx).await? {
            let template = keys
                .decode_template(&bytes)
                .map_err(|error| RebuildError::Decode {
                    commit_seq: marker.commit_seq.0,
                    error,
                })?;
            for coordinate in template.coordinate_entries() {
                cx.checkpoint().map_err(DatabaseBackupError::Interrupted)?;
                if (coordinate.graph, coordinate.branch) != (crate::GRAPH, crate::BRANCH) {
                    return Err(DatabaseBackupError::UnsupportedCoordinate {
                        commit_seq: marker.commit_seq,
                    });
                }
                for row in &coordinate.rows {
                    cx.checkpoint().map_err(DatabaseBackupError::Interrupted)?;
                    if let DeltaRow::Schema { transition_oid, .. } = row {
                        copy_schema_closure(
                            cx,
                            &source_store,
                            &destination_store,
                            SchemaTransitionVersion(*transition_oid),
                        )
                        .await?;
                    }
                }
            }
            // Reuse the same schema admission as authoritative origin recovery.
            // The auditor retains only the current catalog, not its history.
            schema
                .audit_entries(
                    cx,
                    &destination_store,
                    template.coordinate_entries(),
                    predecessor,
                )
                .await?;
            predecessor = Some(marker);
        }
        cx.checkpoint().map_err(DatabaseBackupError::Interrupted)?;
        let hash = archive.publish(cx).await?;
        drop(destination_store);

        // This is an independent physical reopen. It does not use source graph
        // blocks or the copy phase's catalog objects as a recovery shortcut.
        let recovered = Self::open_with_vfs(cx, vfs, &destination, keys).await?;
        if recovered.snapshot.frontier != cut.0
            || recovered.coordinator.chain().chain_value() != hash
            || hash != cut.1
            || recovered.snapshot.schema.reference != schema.reference
            || recovered.snapshot.schema.catalog != schema.catalog
        {
            return Err(DatabaseBackupError::DestinationMismatch);
        }
        cx.checkpoint().map_err(DatabaseBackupError::Interrupted)?;
        drop(recovered);
        Ok(hash)
    }
}

async fn copy_schema_closure<V: Vfs>(
    cx: &CommitCx,
    source: &BlockStore<V>,
    destination: &BlockStore<V>,
    version: SchemaTransitionVersion,
) -> Result<(), DatabaseBackupError> {
    let transition = source.get_schema_transition(cx, version).await?;
    for reference in transition.before.into_iter().chain([transition.after]) {
        cx.checkpoint().map_err(DatabaseBackupError::Interrupted)?;
        let catalog = source.get_catalog(cx, reference.root).await?;
        if destination.put_catalog(cx, &catalog).await? != reference.root {
            return Err(DatabaseBackupError::DestinationMismatch);
        }
    }
    if destination.put_schema_transition(cx, &transition).await? != version {
        return Err(DatabaseBackupError::DestinationMismatch);
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests;
