//! Catalog-complete history archives using the ordinary recovery formats.
//!
//! Capsules contain graph effects but Schema effects name immutable Strata
//! objects. An archive is independently recoverable only when those transition
//! and catalog dependencies survive with the authenticated marker prefix.

use crate::{Database, DatabaseKeys, OpenError, ReadError, RebuildError, SchemaState};
use asupersync::fs::{UnixVfs, Vfs};
use fgdb_chronicle::commit::backup::{
    HistoryBackupFailure, source_commit_requires_recovery, source_requires_recovery,
};
use fgdb_chronicle::commit::donor::CapsuleDonors;
use fgdb_chronicle::commit::verify::HistoryVerificationError;
use fgdb_chronicle::{CommitCoordinator, RootStore};
use fgdb_crypto::Digest;
use fgdb_delta_types::DeltaRow;
use fgdb_strata::catalog::SchemaTransitionVersion;
use fgdb_strata::store::{BlockStore, StoreError};
use fgdb_types::{CommitCx, CommitSeq, MarkerRef, ReplCx};
use std::path::{Path, PathBuf};

/// A completed native history archive at the captured branch marker.
///
/// Returned only after the complete selected history and schema closure are
/// authenticated, published, and independently reopened. Keys remain external.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryBackup {
    pub marker: MarkerRef,
    pub destination: PathBuf,
}

/// A history cut could not be captured or its archive did not complete.
#[derive(Debug)]
pub enum HistoryBackupError {
    Source(ReadError),
    /// Verification failed while reading the captured source history.
    SourceHistory(HistoryVerificationError),
    /// A source opener, catalog dependency, or schema succession failed.
    SourceDatabase(DatabaseBackupError),
    /// Origin and untracked frontiers have no recorded branch revision to
    /// bind an archive. A later ordinary write can establish a recorded head.
    UnrecordedHead {
        frontier: CommitSeq,
    },
    /// The requested full marker identity is absent from this published branch.
    UnknownRevision(MarkerRef),
    Archive(HistoryVerificationError),
    /// A destination catalog write, readback, or independent reopen failed.
    DatabaseArchive(DatabaseBackupError),
}

impl core::fmt::Display for HistoryBackupError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Source(error) => write!(f, "history backup source: {error}"),
            Self::SourceHistory(error) => write!(f, "history backup source: {error}"),
            Self::SourceDatabase(error) => write!(f, "history backup source: {error}"),
            Self::UnrecordedHead { frontier } => write!(
                f,
                "history backup needs a recorded nonempty branch head at sequence {}",
                frontier.0
            ),
            Self::UnknownRevision(marker) => write!(
                f,
                "history backup revision {marker:?} is absent from the published branch"
            ),
            Self::Archive(error) => write!(f, "history backup: {error}"),
            Self::DatabaseArchive(error) => write!(f, "history backup: {error}"),
        }
    }
}

impl core::error::Error for HistoryBackupError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Source(error) => Some(error),
            Self::SourceHistory(error) | Self::Archive(error) => Some(error),
            Self::SourceDatabase(error) | Self::DatabaseArchive(error) => Some(error),
            Self::UnrecordedHead { .. } | Self::UnknownRevision(_) => None,
        }
    }
}

impl HistoryBackupError {
    /// Missing or invalid committed source bytes require an authoritative
    /// reopen. Destination failure, cancellation and resource refusal do not.
    #[must_use]
    pub fn requires_source_recovery(&self) -> bool {
        match self {
            Self::SourceHistory(error) => source_requires_recovery(error),
            Self::SourceDatabase(error) => source_database_requires_recovery(error),
            _ => false,
        }
    }
}

/// Bounded source metadata and key ownership for an exact captured revision.
///
/// This owns no decoded graph or mutable database borrow, so an embedding host
/// can release its graph lock before archive I/O. The host must retain the
/// selected source history throughout the copy; this descriptor is not a
/// durable retention pin or a writer lease. Missing or changed source data
/// refuses authentication instead of substituting a later cut.
pub struct HistoryBackupSource<V: Vfs = UnixVfs> {
    vfs: V,
    source: PathBuf,
    keys: DatabaseKeys,
    marker: MarkerRef,
}

impl<V: Vfs> core::fmt::Debug for HistoryBackupSource<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HistoryBackupSource")
            .field("source", &self.source)
            .field("marker", &self.marker)
            .finish_non_exhaustive()
    }
}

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

#[derive(Debug)]
enum DatabaseBackupFailure {
    Source(DatabaseBackupError),
    Destination(DatabaseBackupError),
    Interrupted(DatabaseBackupError),
}

impl DatabaseBackupFailure {
    fn source(error: impl Into<DatabaseBackupError>) -> Self {
        Self::Source(error.into())
    }

    fn destination(error: impl Into<DatabaseBackupError>) -> Self {
        Self::Destination(error.into())
    }

    fn interrupted(error: Box<asupersync::error::Error>) -> Self {
        Self::Interrupted(DatabaseBackupError::Interrupted(error))
    }

    fn into_error(self) -> DatabaseBackupError {
        match self {
            Self::Source(error) | Self::Destination(error) | Self::Interrupted(error) => error,
        }
    }

    fn into_captured_error(self) -> HistoryBackupError {
        match self {
            Self::Source(DatabaseBackupError::History(error)) => {
                HistoryBackupError::SourceHistory(*error)
            }
            Self::Source(error) => HistoryBackupError::SourceDatabase(error),
            Self::Destination(DatabaseBackupError::History(error))
            | Self::Interrupted(DatabaseBackupError::History(error)) => {
                HistoryBackupError::Archive(*error)
            }
            Self::Destination(error) | Self::Interrupted(error) => {
                HistoryBackupError::DatabaseArchive(error)
            }
        }
    }
}

impl From<HistoryBackupFailure> for DatabaseBackupFailure {
    fn from(failure: HistoryBackupFailure) -> Self {
        match failure {
            HistoryBackupFailure::Source(error) => Self::source(error),
            HistoryBackupFailure::Destination(error) => Self::destination(error),
            HistoryBackupFailure::Interrupted(error) => Self::Interrupted(error.into()),
        }
    }
}

// These predicates only see errors tagged at a source operation and only
// decide recovery for a cut captured from the healthy live owner. Incompatible
// formats, admission limits, cancellation and ambiguous I/O do not prove loss.
fn source_database_requires_recovery(error: &DatabaseBackupError) -> bool {
    match error {
        DatabaseBackupError::History(error) => source_requires_recovery(error),
        DatabaseBackupError::Open(error) => source_open_requires_recovery(error),
        DatabaseBackupError::Rebuild(error) => source_rebuild_requires_recovery(error),
        DatabaseBackupError::UnpublishedSource
        | DatabaseBackupError::UnsupportedCoordinate { .. } => true,
        DatabaseBackupError::Interrupted(_) | DatabaseBackupError::DestinationMismatch => false,
    }
}

fn source_io_requires_recovery(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound
            | std::io::ErrorKind::InvalidData
            | std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::NotADirectory
            | std::io::ErrorKind::IsADirectory
    )
}

fn source_open_requires_recovery(error: &OpenError) -> bool {
    match error {
        OpenError::Io(error) => source_io_requires_recovery(error),
        OpenError::Store(error) => source_store_requires_recovery(error),
        OpenError::Commit(error) => source_commit_requires_recovery(error),
        OpenError::Rebuild(error) => source_rebuild_requires_recovery(error),
        OpenError::Slot(error) => source_slot_requires_recovery(error),
        OpenError::NotADirectory { .. }
        | OpenError::NotADatabase { .. }
        | OpenError::ForeignSlot { .. }
        | OpenError::WrongDek { .. }
        | OpenError::SlotDisagreesWithStream { .. }
        | OpenError::SlotUnrecoverable { .. } => true,
        OpenError::AlreadyADatabase { .. }
        | OpenError::SlotGenerationExhausted(_)
        | OpenError::UnsupportedStorageFormat { .. }
        | OpenError::UnsupportedManifestFormat { .. }
        | OpenError::NotEmpty { .. }
        | OpenError::InjectedCreateCrash(_) => false,
    }
}

fn source_slot_requires_recovery(error: &fgdb_chronicle::store::StoreError) -> bool {
    use fgdb_chronicle::store::StoreError;
    match error {
        StoreError::Io(error) => source_io_requires_recovery(error),
        StoreError::MalformedFile { .. }
        | StoreError::NoCredibleRoot
        | StoreError::DivergentPair { .. } => true,
        StoreError::NonMonotonicGeneration { .. }
        | StoreError::PublicationNotObservable { .. }
        | StoreError::ContinuityUnavailable(_)
        | StoreError::ContinuityVersionSkew { .. }
        | StoreError::ContinuityForked { .. } => false,
    }
}

fn source_rebuild_requires_recovery(error: &RebuildError) -> bool {
    match error {
        RebuildError::Store(error) => source_store_requires_recovery(error),
        RebuildError::Commit(error) => source_commit_requires_recovery(error),
        RebuildError::Slot(error) => source_slot_requires_recovery(error),
        RebuildError::MissingCapsule { .. } | RebuildError::TemplateDigestMismatch { .. } => true,
        RebuildError::Decode { error, .. } | RebuildError::Version { error, .. } => {
            use fgdb_delta_types::CanonicalError;
            matches!(
                error,
                CanonicalError::Truncated
                    | CanonicalError::UnknownTag { .. }
                    | CanonicalError::FormatMismatch { .. }
                    | CanonicalError::TrailingBytes { .. }
                    | CanonicalError::ImplausibleCount { .. }
                    | CanonicalError::NonCanonicalCoordinateOrder { .. }
                    | CanonicalError::NonCanonicalRowOrder { .. }
                    | CanonicalError::NonCanonicalLabelOrder { .. }
                    | CanonicalError::NonCanonicalPropertyOrder { .. }
                    | CanonicalError::NonCanonicalRetiredEdgeOrder { .. }
            )
        }
        RebuildError::Interrupted(_)
        | RebuildError::HandleNotHealthy(_)
        | RebuildError::Fold { .. }
        | RebuildError::InjectedPublicationFailure(_)
        | RebuildError::SlotGenerationExhausted(_)
        | RebuildError::Index { .. } => false,
    }
}

fn source_store_requires_recovery(error: &StoreError) -> bool {
    use fgdb_strata::catalog::CatalogError;
    use fgdb_strata::store::ecs_extent::ExtentError;
    match error {
        StoreError::Io(error) => source_io_requires_recovery(error),
        StoreError::IdentityMismatch { .. }
        | StoreError::DamagedExisting { .. }
        | StoreError::Collision { .. } => true,
        StoreError::MalformedCatalog(CatalogError::UnsupportedFormat { .. }) => false,
        StoreError::MalformedCatalog(_) => true,
        StoreError::RootBlockLoad { error, .. }
        | StoreError::RootPatchLoad { error, .. }
        | StoreError::ManifestRootLoad { error, .. }
        | StoreError::BlockPatchLoad { error, .. } => source_store_requires_recovery(error),
        StoreError::Extent(
            ExtentError::MalformedHeader
            | ExtentError::AuthenticationFailed
            | ExtentError::InsufficientSymbols { .. }
            | ExtentError::FrameOutOfBounds { .. }
            | ExtentError::MerkleMismatch,
        ) => true,
        StoreError::Extent(
            ExtentError::Memory(_)
            | ExtentError::InvalidParameters(_)
            | ExtentError::PlaintextTooLarge { .. },
        )
        | StoreError::ObjectTooLarge { .. }
        | StoreError::RootReferenceLimit { .. }
        | StoreError::MalformedAdjRun(_)
        | StoreError::Malformed(_)
        | StoreError::MalformedRoot(_)
        | StoreError::MalformedPatch(_)
        | StoreError::MalformedManifest(_)
        | StoreError::MalformedEdgePropertyPatch(_) => false,
    }
}

enum HistoryCopySource<'a, V: Vfs> {
    Published(BlockStore<V>),
    Journal,
    Mounted(&'a ReplCx, CapsuleDonors<'a>),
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

    /// Restore from the primary journal into a fresh database. Mounted archive
    /// directories can supply named native capsules and loose schema objects.
    /// Neither a donor journal nor a donor graph root is read.
    pub async fn restore_history_with_donors(
        cx: &CommitCx,
        repl: &ReplCx,
        source: &Path,
        destination: &Path,
        keys: DatabaseKeys,
        cut: (std::num::NonZeroU64, Digest),
        donors: CapsuleDonors<'_>,
    ) -> Result<Digest, DatabaseBackupError> {
        let vfs = UnixVfs::new();
        crate::check_database_directory(cx, &vfs, source, true).await?;
        Self::copy_committed_history(
            cx, vfs, source, destination, keys, (CommitSeq(cut.0.get()), cut.1),
            HistoryCopySource::Mounted(repl, donors),
        )
        .await
        .map_err(DatabaseBackupFailure::into_error)
    }

}

impl<V: Vfs + Clone> Database<V> {
    /// Verify a nonempty history prefix and every schema dependency needed to
    /// interpret it. Opens existing storage read-only, including beside a live
    /// writer. The selected prefix can be older than the current graph root.
    /// The result is its chain commitment for comparison to a trusted receipt.
    /// This audits canonical deltas and catalog succession, without rebuilding
    /// or certifying materialized graph blocks or testing a destination reopen.
    pub async fn verify_history_catalogs_with_vfs(
        cx: &CommitCx,
        vfs: V,
        source: impl AsRef<Path>,
        keys: DatabaseKeys,
        through: std::num::NonZeroU64,
    ) -> Result<Digest, DatabaseBackupError> {
        let source = source.as_ref();
        let store = crate::open_block_store_for_read(cx, &vfs, source, &keys, None)
            .await?
            .ok_or(DatabaseBackupError::UnpublishedSource)?;
        let mut schema = SchemaState::empty();
        let mut predecessor = None;
        let capsule_keys = keys.capsule_keys();
        // The visitor owns everything it touches. With borrowed captures its
        // call futures borrow for a higher-ranked lifetime, and rustc can then
        // never prove this function's future Send. A CommitCx clone shares
        // the caller's cancellation and budget state.
        let visit_cx = cx.clone();
        CommitCoordinator::visit_verified_history_through(
            cx,
            &vfs,
            source,
            &capsule_keys,
            through,
            crate::template_digest,
            async move |marker, bytes| {
                let template =
                    keys.decode_template(&bytes)
                        .map_err(|error| RebuildError::Decode {
                            commit_seq: marker.commit_seq.0,
                            error,
                        })?;
                for coordinate in template.coordinate_entries() {
                    visit_cx
                        .checkpoint()
                        .map_err(DatabaseBackupError::Interrupted)?;
                    if (coordinate.graph, coordinate.branch) != (crate::GRAPH, crate::BRANCH) {
                        return Err(DatabaseBackupError::UnsupportedCoordinate {
                            commit_seq: marker.commit_seq,
                        });
                    }
                }
                schema
                    .audit_entries(
                        &visit_cx,
                        &store,
                        template.coordinate_entries(),
                        predecessor,
                    )
                    .await?;
                predecessor = Some(marker);
                Ok(())
            },
        )
        .await
    }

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
        Self::backup_history_through_classified(
            cx,
            vfs,
            source.as_ref(),
            destination.as_ref(),
            keys,
            cut,
        )
        .await
        .map_err(DatabaseBackupFailure::into_error)
    }

    /// Reconstruct a fresh database from a nonempty retained marker prefix
    /// whose exact chain commitment the caller has independently retained.
    /// The selected capsules authenticate under the supplied keys. Schema
    /// effects additionally require the immutable transitions and catalog roots
    /// they name. Neither the source graph publication nor its derived data
    /// blocks are consulted, and no repair or write is performed on the source.
    ///
    /// The destination must be new and outside the source. As with backup,
    /// an interrupted attempt can leave a partial directory. Completion means
    /// ordinary recovery independently reopened the exact cut and final catalog.
    pub async fn restore_history_through_with_vfs(
        cx: &CommitCx,
        vfs: V,
        source: impl AsRef<Path>,
        destination: impl AsRef<Path>,
        keys: DatabaseKeys,
        cut: (std::num::NonZeroU64, Digest),
    ) -> Result<Digest, DatabaseBackupError> {
        let source = source.as_ref();
        crate::require_database_dir(cx, &vfs, source).await?;
        Self::copy_committed_history(
            cx,
            vfs,
            source,
            destination.as_ref(),
            keys,
            (CommitSeq(cut.0.get()), cut.1),
            HistoryCopySource::Journal,
        )
        .await
        .map_err(DatabaseBackupFailure::into_error)
    }

    // The static API and a captured live cut share this sole catalog-complete
    // copy owner. Keep the provenance attached before projecting legacy errors.
    async fn backup_history_through_classified(
        cx: &CommitCx,
        vfs: V,
        source: &Path,
        destination: &Path,
        keys: DatabaseKeys,
        cut: (CommitSeq, Digest),
    ) -> Result<Digest, DatabaseBackupFailure> {
        cx.checkpoint()
            .map_err(DatabaseBackupFailure::interrupted)?;
        crate::require_database_dir(cx, &vfs, source)
            .await
            .map_err(DatabaseBackupFailure::source)?;
        let source_store = crate::open_block_store_for_read(cx, &vfs, source, &keys, None)
            .await
            .map_err(DatabaseBackupFailure::source)?
            .ok_or_else(|| DatabaseBackupFailure::source(DatabaseBackupError::UnpublishedSource))?;
        let source_root = RootStore::with_vfs(vfs.clone(), source);
        let Some((_, resolved)) = crate::read_slot_with_source_limits(
            cx,
            &source_store,
            &source_root,
            &keys,
            source,
            None,
        )
        .await
        .map_err(DatabaseBackupFailure::source)?
        else {
            return Err(DatabaseBackupFailure::source(
                DatabaseBackupError::UnpublishedSource,
            ));
        };
        if !matches!(resolved.as_slice(), [(record, root)]
            if record.graph == crate::GRAPH && record.branch == crate::BRANCH
                && record.partition == crate::PARTITION
                && root.graph == crate::GRAPH && root.branch == crate::BRANCH
                && root.partition == crate::PARTITION)
        {
            return Err(DatabaseBackupFailure::source(
                DatabaseBackupError::UnpublishedSource,
            ));
        }
        drop(resolved);
        Self::copy_committed_history(cx, vfs, source, destination, keys, cut, HistoryCopySource::Published(source_store))
            .await
    }

    async fn copy_committed_history(
        cx: &CommitCx,
        vfs: V,
        source: &Path,
        destination: &Path,
        keys: DatabaseKeys,
        cut: (CommitSeq, Digest),
        inputs: HistoryCopySource<'_, V>,
    ) -> Result<Digest, DatabaseBackupFailure> {
        let capsule_keys = keys.capsule_keys();
        let (mut source_store, donors) = match inputs {
            HistoryCopySource::Published(store) => (Some(store), None),
            HistoryCopySource::Journal => (None, None),
            HistoryCopySource::Mounted(repl, donors) => (None, Some((repl, donors))),
        };
        let mut archive = CommitCoordinator::prepare_history_copy_from_sources(
            cx,
            &vfs,
            source,
            destination,
            &capsule_keys,
            cut,
            crate::template_digest,
            donors,
        )
        .await?;
        let destination = archive.destination().to_path_buf();
        let destination_store = crate::open_block_store(cx, &vfs, &destination, &keys)
            .await
            .map_err(DatabaseBackupFailure::destination)?;
        let sources = archive.recovery_sources().to_vec();
        let directories: Vec<_> = sources.iter().map(PathBuf::as_path).collect();
        let mounted = donors.map(|(repl, _)| crate::schema_catalog::ArchiveDonors {
            repl,
            directories: &directories,
        });
        let mut tried_source_store = source_store.is_some();
        let mut schema = SchemaState::empty();
        let mut source_schema = SchemaState::empty();
        let mut predecessor: Option<MarkerRef> = None;
        while let Some((marker, bytes)) = archive
            .next_capsule(cx)
            .await
            .map_err(DatabaseBackupFailure::destination)?
        {
            let template = keys.decode_template(&bytes).map_err(|error| {
                DatabaseBackupFailure::source(RebuildError::Decode {
                    commit_seq: marker.commit_seq.0,
                    error,
                })
            })?;
            for coordinate in template.coordinate_entries() {
                cx.checkpoint()
                    .map_err(DatabaseBackupFailure::interrupted)?;
                if (coordinate.graph, coordinate.branch) != (crate::GRAPH, crate::BRANCH) {
                    return Err(DatabaseBackupFailure::source(
                        DatabaseBackupError::UnsupportedCoordinate {
                            commit_seq: marker.commit_seq,
                        },
                    ));
                }
                for row in &coordinate.rows {
                    cx.checkpoint()
                        .map_err(DatabaseBackupFailure::interrupted)?;
                    if let DeltaRow::Schema { transition_oid, .. } = row {
                        // A graph-only disaster restore needs no source Strata
                        // directory. Open its catalog store on the first schema effect.
                        if !tried_source_store {
                            tried_source_store = true;
                            match crate::open_block_store_for_read(cx, &vfs, source, &keys, None).await {
                                Ok(store) => source_store = store,
                                Err(error) if mounted.is_some() && source_open_requires_recovery(&error) => {}
                                Err(error) => return Err(DatabaseBackupFailure::source(error)),
                            }
                        }
                        copy_schema_closure(
                            cx,
                            source_store.as_ref(),
                            &destination_store,
                            mounted,
                            SchemaTransitionVersion(*transition_oid),
                        )
                        .await?;
                    }
                }
            }
            // Authenticate source succession separately, so destination read
            // failures cannot be mistaken for a broken live catalog. Both
            // auditors reuse authoritative recovery and retain only their
            // current catalog, never a history-sized catalog collection.
            if mounted.is_none() && let Some(store) = &source_store {
                source_schema
                    .audit_entries(cx, store, template.coordinate_entries(), predecessor)
                    .await
                    .map_err(DatabaseBackupFailure::source)?;
            }
            schema
                .audit_entries(
                    cx,
                    &destination_store,
                    template.coordinate_entries(),
                    predecessor,
                )
                .await
                .map_err(DatabaseBackupFailure::destination)?;
            predecessor = Some(marker);
        }
        cx.checkpoint()
            .map_err(DatabaseBackupFailure::interrupted)?;
        let hash = archive
            .publish(cx)
            .await
            .map_err(DatabaseBackupFailure::destination)?;
        drop(destination_store);

        // This is an independent physical reopen. It does not use source graph
        // blocks or the copy phase's catalog objects as a recovery shortcut.
        let recovered = Self::open_with_vfs(cx, vfs, &destination, keys)
            .await
            .map_err(DatabaseBackupFailure::destination)?;
        if recovered.snapshot.frontier != cut.0
            || recovered.coordinator.chain().chain_value() != hash
            || hash != cut.1
            || recovered.snapshot.schema.reference != schema.reference
            || recovered.snapshot.schema.catalog != schema.catalog
        {
            return Err(DatabaseBackupFailure::destination(
                DatabaseBackupError::DestinationMismatch,
            ));
        }
        cx.checkpoint()
            .map_err(DatabaseBackupFailure::interrupted)?;
        drop(recovered);
        Ok(hash)
    }
}

/// Preserve ordinary primary reads, including packed schema objects. Only
/// retryable source errors can select an explicitly mounted archive.
async fn restore_schema_object<'a, T, F: std::future::Future<Output = Result<T, StoreError>>>(
    local: Result<T, StoreError>,
    mounted: Option<crate::schema_catalog::ArchiveDonors<'a>>,
    read: impl Fn(&'a ReplCx, &'a Path) -> F,
) -> Result<T, DatabaseBackupFailure> {
    match (local, mounted) {
        (Err(error), Some(mounted)) if crate::schema_catalog::unavailable_archive_object(&error) => {
            crate::schema_catalog::read_archive_fallback(error, mounted, read)
                .await
                .map_err(DatabaseBackupFailure::source)
        }
        (result, _) => result.map_err(DatabaseBackupFailure::source),
    }
}

async fn copy_schema_closure<V: Vfs>(
    cx: &CommitCx,
    source: Option<&BlockStore<V>>,
    destination: &BlockStore<V>,
    mounted: Option<crate::schema_catalog::ArchiveDonors<'_>>,
    version: SchemaTransitionVersion,
) -> Result<(), DatabaseBackupFailure> {
    let missing = || StoreError::Io(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "committed schema transition requires a retained Strata object",
    ));
    let local = match source {
        Some(store) => store.get_schema_transition(cx, version).await,
        None => Err(missing()),
    };
    let transition = restore_schema_object(local, mounted, |repl, directory| {
        destination.read_archive_transition(repl, directory, version)
    }).await?;
    for reference in transition.before.into_iter().chain([transition.after]) {
        cx.checkpoint()
            .map_err(DatabaseBackupFailure::interrupted)?;
        let local = match source {
            Some(store) => store.get_catalog(cx, reference.root).await,
            None => Err(missing()),
        };
        let catalog = restore_schema_object(local, mounted, |repl, directory| {
            destination.read_archive_catalog(repl, directory, reference.root)
        }).await?;
        if destination
            .put_catalog(cx, &catalog)
            .await
            .map_err(DatabaseBackupFailure::destination)?
            != reference.root
        {
            return Err(DatabaseBackupFailure::destination(
                DatabaseBackupError::DestinationMismatch,
            ));
        }
    }
    if destination
        .put_schema_transition(cx, &transition)
        .await
        .map_err(DatabaseBackupFailure::destination)?
        != version
    {
        return Err(DatabaseBackupFailure::destination(
            DatabaseBackupError::DestinationMismatch,
        ));
    }
    Ok(())
}

impl<V: Vfs + Clone> Database<V> {
    /// Fence retained source state after a trusted host proves that committed
    /// history is missing or invalid, for example through a classified backup
    /// failure. Only authoritative recovery can make this writer usable again.
    ///
    /// The host must first stop admitting work against its published views.
    /// Existing uncertain-write evidence is preserved. This transition performs
    /// no I/O and uses the same full-history recovery state as native scrub.
    pub fn require_history_recovery(&mut self) {
        if matches!(self.state, crate::DatabaseState::Healthy { .. }) {
            self.state =
                crate::DatabaseState::NeedsAuthoritativeRecovery(crate::RecoveryRequired {
                    durable_frontier: self.snapshot.frontier,
                    published_frontier: self.snapshot.frontier,
                    failed_stage: crate::DerivedPublicationStage::FoldCommittedTemplate,
                });
        }
    }

    /// Capture the current recorded branch head from one healthy writer view.
    ///
    /// No I/O occurs here. Keep the source owner and its immutable history
    /// available while calling the returned descriptor's backup_to method. The
    /// descriptor retains the same injected filesystem, keys, scalar artifacts
    /// and Strata profile; it cannot fall back to a different configuration.
    pub fn capture_history_backup(&self) -> Result<HistoryBackupSource<V>, HistoryBackupError> {
        let marker = self
            .branch_head()
            .map_err(HistoryBackupError::Source)?
            .ok_or(HistoryBackupError::UnrecordedHead {
                frontier: self.snapshot.frontier,
            })?;
        if marker.commit_seq == CommitSeq::ORIGIN {
            return Err(HistoryBackupError::UnrecordedHead {
                frontier: self.snapshot.frontier,
            });
        }
        Ok(self.history_backup_source(marker))
    }

    /// Capture an exact recorded revision while the writer may already be ahead.
    ///
    /// The sequence and marker identity must name a published update of this
    /// graph and branch. Validation uses the admitted in-memory marker chain
    /// and performs no I/O. An unknown revision leaves the source healthy.
    pub fn capture_history_backup_at(
        &self,
        marker: MarkerRef,
    ) -> Result<HistoryBackupSource<V>, HistoryBackupError> {
        self.ensure_readable().map_err(HistoryBackupError::Source)?;
        if !self.contains_branch_revision(marker) {
            return Err(HistoryBackupError::UnknownRevision(marker));
        }
        Ok(self.history_backup_source(marker))
    }

    fn history_backup_source(&self, marker: MarkerRef) -> HistoryBackupSource<V> {
        HistoryBackupSource {
            vfs: self.vfs.clone(),
            source: self.path().to_path_buf(),
            keys: self.keys.clone(),
            marker,
        }
    }
}

impl<V: Vfs + Clone> HistoryBackupSource<V> {
    #[must_use]
    pub fn marker(&self) -> MarkerRef {
        self.marker
    }

    /// Archive the captured prefix into a new directory outside the source.
    ///
    /// Later writes cannot move this cut. The catalog-complete archive owner
    /// verifies each capsule, template, schema transition and catalog root,
    /// audits source and copied succession, then publishes the journal and
    /// independently reopens the destination at the exact selected cut.
    /// No source object, root, writer state or key file is modified here.
    /// A host must act on requires_source_recovery errors by fencing its served
    /// views and using the source owner's authoritative history recovery.
    ///
    /// A failed or cancelled attempt may have created a partial destination,
    /// or even a complete archive after its last publication but before the
    /// caller received success. It never yields a completion receipt. Inspect
    /// that destination independently or retry into a new directory.
    pub async fn backup_to(
        &self,
        cx: &CommitCx,
        destination: &Path,
    ) -> Result<HistoryBackup, HistoryBackupError> {
        let destination = destination.to_path_buf();
        // Chronicle marker identity is the full hash-chain commitment.
        Database::<V>::backup_history_through_classified(
            cx,
            self.vfs.clone(),
            &self.source,
            &destination,
            self.keys.clone(),
            (self.marker.commit_seq, Digest(self.marker.marker_oid.0)),
        )
        .await
        .map_err(DatabaseBackupFailure::into_captured_error)?;
        Ok(HistoryBackup {
            marker: self.marker,
            destination,
        })
    }
}

#[cfg(all(test, unix))]
mod tests;
