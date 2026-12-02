//! Maintenance of published capsules and the admitted Strata generation.

use asupersync::fs::Vfs;
use fgdb_chronicle::CommitError;
use fgdb_strata::catalog::{CatalogVersion, SchemaTransition, SchemaTransitionVersion};
use fgdb_strata::vertex::VertexPatchVersion;
use fgdb_strata::{DeltaBlockVersion, store::StoreError};
use fgdb_types::{CommitCx, ObjectId};
use std::collections::{BTreeMap, BTreeSet};

use crate::Database;
use fgdb_chronicle::scrub::LostReason;
pub use fgdb_chronicle::scrub::{LostCapsule, ScrubCrashPoint};
#[cfg(not(target_arch = "wasm32"))]
use fgdb_chronicle::{commit::restore::CapsuleRestoreError, transfer::VerifiedObject};

/// A recovered capsule failed admission/restoration, or authoritative database
/// recovery still refused the repaired storage. Neither error returns a
/// database handle that could serve retained, unauthenticated graph state.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
pub enum CapsuleRecoveryError {
    Open(crate::OpenError),
    Capsule {
        object_id: ObjectId,
        source: CapsuleRestoreError,
    },
}

#[cfg(not(target_arch = "wasm32"))]
impl core::fmt::Display for CapsuleRecoveryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Open(error) => write!(f, "database capsule recovery: {error}"),
            Self::Capsule { object_id, source } => {
                write!(f, "database capsule recovery for {object_id:?}: {source}")
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl core::error::Error for CapsuleRecoveryError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Open(error) => Some(error),
            Self::Capsule { source, .. } => Some(source),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl From<crate::OpenError> for CapsuleRecoveryError {
    fn from(error: crate::OpenError) -> Self {
        Self::Open(error)
    }
}

/// Capsule repair results and separate audits of the current generation's data
/// (FGSB/FGSP/FGVP/FGRN) and metadata (manifest, root, root segments). Strata objects
/// have no local redundancy: this sweep reports lost objects. Explicit
/// [`Database::open_repairing_derived`] may reconstruct data from the complete
/// authenticated history; the sweep never substitutes cached graph state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScrubSummary {
    pub objects: usize,
    pub clean: Vec<ObjectId>,
    pub repaired: Vec<ObjectId>,
    pub lost: Vec<LostCapsule>,
    pub block_objects: usize,
    pub block_clean: Vec<ObjectId>,
    pub block_repaired: Vec<ObjectId>,
    pub block_lost: Vec<LostCapsule>,
    pub metadata_objects: usize,
    pub metadata_clean: Vec<ObjectId>,
    pub metadata_repaired: Vec<ObjectId>,
    pub metadata_lost: Vec<LostCapsule>,
}

#[derive(Clone, Copy)]
enum DataKind {
    Block,
    AdjRun,
    EdgeProperties,
    VertexPatch,
}

#[derive(Clone, Copy)]
enum MetadataKind {
    Manifest,
    Root,
    Segment,
    IndexSegment,
    Catalog,
}

fn record_verification(
    object_id: ObjectId,
    result: Result<(Vec<u8>, bool), StoreError>,
    clean: &mut Vec<ObjectId>,
    repaired: &mut Vec<ObjectId>,
    lost: &mut Vec<LostCapsule>,
) -> Result<(), CommitError> {
    match result {
        Ok((_, false)) => clean.push(object_id),
        Ok((_, true)) => repaired.push(object_id),
        Err(StoreError::IdentityMismatch { .. }) => lost.push(LostCapsule {
            object_id,
            reason: LostReason::IdentityMismatch,
        }),
        Err(StoreError::Extent(fgdb_strata::store::ExtentError::AuthenticationFailed)) => {
            lost.push(LostCapsule {
                object_id,
                reason: LostReason::AuthenticationFailed,
            });
        }
        Err(StoreError::Extent(fgdb_strata::store::ExtentError::InsufficientSymbols {
            ..
        })) => {
            lost.push(LostCapsule {
                object_id,
                reason: LostReason::InsufficientSymbols,
            });
        }
        Err(StoreError::Io(error)) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(CommitError::Io(error));
        }
        Err(_) => lost.push(LostCapsule {
            object_id,
            reason: LostReason::Unusable,
        }),
    }
    Ok(())
}

fn checkpoint(cx: &CommitCx) -> Result<(), CommitError> {
    cx.checkpoint().map_err(|error| {
        CommitError::Io(std::io::Error::new(std::io::ErrorKind::Interrupted, error))
    })
}

#[cfg(not(target_arch = "wasm32"))]
impl Database<asupersync::fs::UnixVfs> {
    /// Reconstruct derived graph data from the complete authenticated commit
    /// history and reopen the database under its exclusive writer lease.
    ///
    /// The selected root metadata must still authenticate and belong to the
    /// recovered marker chain. Every retained capsule is authenticated and
    /// folded before any data repair is published. Missing or damaged root
    /// metadata and unrecoverable capsules remain errors, never authority to
    /// invent another history. No commit or marker is appended.
    /// Replaying a previously compacted database may publish a different
    /// derived generation while preserving the committed frontier and history.
    ///
    /// Damaged loose data is replaced atomically with verified regenerated
    /// bytes. Packed payloads can be recovered through authenticated loose
    /// copies, preserving the original pack and unrelated historical objects.
    /// Valid existing bytes, identity collisions and nonregular paths retain
    /// their ordinary fail-closed publication rules. This operation can leave
    /// a verified subset repaired if storage fails or cancellation interrupts
    /// it; no serving handle is returned until complete admission succeeds.
    /// Retrying is safe. Ordinary [`Database::open`] does not enable repair.
    pub async fn open_repairing_derived(
        cx: &CommitCx,
        path: impl AsRef<std::path::Path>,
        keys: crate::DatabaseKeys,
    ) -> Result<Self, crate::OpenError> {
        Self::open_repairing_derived_with_vfs(cx, asupersync::fs::UnixVfs::new(), path, keys).await
    }

    /// Reopen a damaged database using authenticated copies of committed
    /// capsules, including capsules that local redundancy cannot recover.
    ///
    /// `recovered` must come through Chronicle's authenticated object transfer.
    /// The recovered marker chain and local identity keys select which objects
    /// may be restored; donor keys, encoding layouts and arbitrary paths never
    /// become local storage authority. Every supplied object's identity,
    /// namespace, capsule format and chain membership are checked before any
    /// capsule is replaced, and the selected root opener authenticates first.
    ///
    /// The exclusive writer lease stays held from chain recovery through
    /// capsule replacement and authoritative replay. Every retained source
    /// capsule is authenticated and folded before a serving handle returns;
    /// a selected checkpoint cannot hide another missing or damaged capsule.
    /// Repair appends no markers and does not advance the committed frontier.
    /// Missing or damaged derived objects can still make admission fail.
    ///
    /// Storage errors or cancellation can leave an already verified subset
    /// restored. They return no serving handle; retrying with the same objects
    /// is safe. Capsule files must still be inside an existing database
    /// directory, under the same fail-closed rules as [`Database::open`].
    pub async fn open_restoring_capsules(
        cx: &CommitCx,
        path: impl AsRef<std::path::Path>,
        keys: crate::DatabaseKeys,
        recovered: &[VerifiedObject],
    ) -> Result<Self, CapsuleRecoveryError> {
        Self::open_restoring_capsules_with_vfs(
            cx,
            asupersync::fs::UnixVfs::new(),
            path,
            keys,
            recovered,
        )
        .await
    }

    /// Restore supplied committed capsules and reconstruct derived graph data
    /// in one exclusive recovery session. Authenticate the selected metadata
    /// against the local marker chain before replacing any capsule. Replay the
    /// entire restored history before publishing any reconstructed data.
    /// A failed replay can leave verified capsule repairs available for retry.
    /// The reconstructed Tier-D graph retains the committed history. Re-seal
    /// relations to restore any optional run attachments after full recovery.
    pub async fn open_restoring_capsules_and_derived(
        cx: &CommitCx,
        path: impl AsRef<std::path::Path>,
        keys: crate::DatabaseKeys,
        recovered: &[VerifiedObject],
    ) -> Result<Self, CapsuleRecoveryError> {
        Self::restore_capsules_with_replay(
            cx,
            asupersync::fs::UnixVfs::new(),
            path.as_ref(),
            keys,
            recovered,
            crate::OpenReplay::RepairDerived,
        )
        .await
    }

    /// Open using a mounted native Chronicle donor to replace capsules lost
    /// from the locally committed history. The host supplies both contexts and
    /// the donor database directory. Donor markers and roots have no authority
    /// over this database. The donor must use compatible capsule keys.
    ///
    /// Authenticate the selected local checkpoint and its chain binding before
    /// repairing anything. Scrub local redundancy first, then fetch only lost
    /// objects, one bounded native container at a time. A storage failure,
    /// unavailable donor object or cancellation can leave verified repairs on
    /// disk. Retrying resumes from the actual contents. A serving handle is
    /// returned only after replay of the entire repaired local history. A
    /// missing local capsule directory can be recreated when the retained
    /// journal and selected keyed root identify the existing database.
    pub async fn open_with_capsule_donor(
        cx: &CommitCx,
        repl: &fgdb_types::ReplCx,
        path: &std::path::Path,
        keys: crate::DatabaseKeys,
        donor: &std::path::Path,
    ) -> Result<Self, CapsuleRecoveryError> {
        Self::open_with_capsule_donors(
            cx,
            repl,
            path,
            keys,
            fgdb_chronicle::commit::donor::CapsuleDonors::new(donor),
        )
        .await
    }

    /// Open from an ordered, bounded set of native donor replicas or archives.
    /// Missing schema transitions and catalogs can be restored from loose objects
    /// in these archives when exact local history selects them during replay.
    /// Existing damaged schema objects are refused. Each lost capsule is
    /// recovered independently, including the key
    /// witness required by legacy roots after a complete directory loss.
    pub async fn open_with_capsule_donors(
        cx: &CommitCx,
        repl: &fgdb_types::ReplCx,
        path: &std::path::Path,
        keys: crate::DatabaseKeys,
        donors: fgdb_chronicle::commit::donor::CapsuleDonors<'_>,
    ) -> Result<Self, CapsuleRecoveryError> {
        let vfs = asupersync::fs::UnixVfs::new();
        let ceiling =
            std::num::NonZeroUsize::new(fgdb_chronicle::capsule::MAX_CAPSULE_CONTAINER_BYTES_V1)
                .expect("native capsule framing has a nonempty header");
        let mut verification = Vec::new();
        match crate::require_database_dir(cx, &vfs, path).await {
            Ok(()) => {}
            Err(
                error @ crate::OpenError::NotADatabase {
                    missing: fgdb_chronicle::commit::CAPSULE_DIR,
                    ..
                },
            ) => {
                // A complete capsule-directory loss is repairable only with
                // independent local authority. Refuse nonregular directories
                // and ordinary empty paths before the coordinator may create
                // its replacement directory. Recheck the root under its lease.
                let missing = cx
                    .with_restriction_async(
                        vfs.symlink_metadata(&path.join(fgdb_chronicle::commit::CAPSULE_DIR)),
                    )
                    .await;
                if !missing.is_err_and(|io| io.kind() == std::io::ErrorKind::NotFound) {
                    return Err(error.into());
                }
                let journal = cx
                    .with_restriction_async(
                        vfs.symlink_metadata(&path.join(fgdb_chronicle::commit::COMMIT_LOG_NAME)),
                    )
                    .await
                    .map_err(crate::OpenError::Io)?;
                if !journal.file_type().is_file() {
                    return Err(error.into());
                }
                let root = fgdb_chronicle::RootStore::with_vfs(vfs, path);
                let slot = root.current(cx).await.map_err(crate::OpenError::Slot)?;
                crate::validate_plain_slot(&slot, &keys, path)?;
                let chain = fgdb_chronicle::CommitCoordinator::scan_committed_chain(cx, &vfs, path)
                    .await
                    .map_err(crate::OpenError::from)?;
                let Some(store) =
                    crate::open_block_store_for_read(cx, &vfs, path, &keys, None).await?
                else {
                    return Err(error.into());
                };
                if crate::select_checkpoint(cx, &chain, &store, &root, &keys, path)
                    .await?
                    .is_none()
                {
                    return Err(error.into());
                }
                if slot.format_minor == 0 {
                    // This older opener has no DEK commitment. Authenticate
                    // a locally named donor capsule before creating even the
                    // replacement directory. An empty legacy root has no such
                    // evidence and must remain untouched.
                    let Some(first) = chain.entries().first() else {
                        return Err(error.into());
                    };
                    let fgdb_chronicle::marker::EffectSource::Local {
                        capsule_ref: object_id,
                        ..
                    } = first.marker.effect_source;
                    donors
                        .read(
                            repl,
                            &keys.capsule_keys(),
                            object_id,
                            ceiling,
                            &mut verification,
                        )
                        .await
                        .map_err(|source| CapsuleRecoveryError::Capsule {
                            object_id,
                            source: source.into(),
                        })?;
                }
            }
            Err(error) => return Err(error.into()),
        }
        let mut coordinator =
            fgdb_chronicle::CommitCoordinator::open_with_vfs(cx, vfs, path, keys.capsule_keys())
                .await
                .map_err(crate::OpenError::from)?;
        let root = crate::authenticated_root_store(cx, &vfs, path, &keys).await?;
        let store = crate::open_block_store(cx, &vfs, path, &keys).await?;
        crate::select_checkpoint(cx, coordinator.chain(), &store, &root, &keys, path)
            .await?
            .ok_or_else(|| crate::OpenError::NotADatabase {
                path: path.to_path_buf(),
                missing: "an authenticated published checkpoint for donor recovery",
            })?;
        use fgdb_chronicle::commit::donor::DonorRepairError;
        coordinator
            .restore_lost_from_donors(cx, repl, donors, ceiling, &mut verification)
            .await
            .map_err(|error| match error {
                DonorRepairError::Coordinator(error) => CapsuleRecoveryError::Open(error.into()),
                DonorRepairError::Capsule { object_id, source } => {
                    CapsuleRecoveryError::Capsule { object_id, source }
                }
            })?;
        let directories: Vec<_> = donors.directories().collect();
        Self::finish_capsule_recovery(
            cx,
            vfs,
            path,
            keys,
            coordinator,
            verification,
            crate::OpenReplay::RecoverArchives(crate::schema_catalog::ArchiveDonors {
                repl,
                directories: &directories,
            }),
        )
        .await
    }

    /// When supervision fences a writer, resume from its on-disk history and
    /// obtain lost capsules from the configured donor. A healthy owner keeps
    /// its current generation. Cache limits and the statement clock survive
    /// a successful reopen just as in ordinary authoritative recovery.
    pub async fn recover_with_capsule_donor(
        self,
        cx: &CommitCx,
        repl: &fgdb_types::ReplCx,
        donor: &std::path::Path,
    ) -> Result<Self, CapsuleRecoveryError> {
        self.recover_with_capsule_donors(
            cx,
            repl,
            fgdb_chronicle::commit::donor::CapsuleDonors::new(donor),
        )
        .await
    }

    /// Resume a fenced writer using the same authorized sources as its startup.
    pub async fn recover_with_capsule_donors(
        self,
        cx: &CommitCx,
        repl: &fgdb_types::ReplCx,
        donors: fgdb_chronicle::commit::donor::CapsuleDonors<'_>,
    ) -> Result<Self, CapsuleRecoveryError> {
        if matches!(self.state(), crate::DatabaseState::Healthy { .. }) {
            return Ok(self);
        }
        let path = self.path().to_owned();
        let keys = self.keys.clone();
        let read_caches = std::sync::Arc::clone(&self.snapshot.read_caches);
        let statement_clock = self.statement_clock.clone();
        drop(self);
        let mut database = Self::open_with_capsule_donors(cx, repl, &path, keys, donors).await?;
        std::sync::Arc::make_mut(&mut database.snapshot).read_caches = read_caches;
        database.statement_clock = statement_clock;
        Ok(database)
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl<V: Vfs + Clone> Database<V> {
    /// The caller-selected filesystem form of
    /// [`Database::open_restoring_capsules`], with identical admission and
    /// writer-lease rules. The supplied VFS owns both repairs and recovery replay.
    pub async fn open_restoring_capsules_with_vfs(
        cx: &CommitCx,
        vfs: V,
        path: impl AsRef<std::path::Path>,
        keys: crate::DatabaseKeys,
        recovered: &[VerifiedObject],
    ) -> Result<Self, CapsuleRecoveryError> {
        Self::restore_capsules_with_replay(
            cx,
            vfs,
            path.as_ref(),
            keys,
            recovered,
            crate::OpenReplay::Rebuild,
        )
        .await
    }

    async fn restore_capsules_with_replay(
        cx: &CommitCx,
        vfs: V,
        path: &std::path::Path,
        keys: crate::DatabaseKeys,
        recovered: &[VerifiedObject],
        replay: crate::OpenReplay<'_>,
    ) -> Result<Self, CapsuleRecoveryError> {
        crate::require_database_dir(cx, &vfs, path).await?;
        let mut coordinator = fgdb_chronicle::CommitCoordinator::open_with_vfs(
            cx,
            vfs.clone(),
            path,
            keys.capsule_keys(),
        )
        .await
        .map_err(crate::OpenError::from)?;
        // An otherwise valid recovered capsule must not let a wrong DEK or a
        // foreign selected root mutate this database's physical encoding.
        let root = crate::authenticated_root_store(cx, &vfs, path, &keys).await?;
        if matches!(replay, crate::OpenReplay::RepairDerived) {
            let store = crate::open_block_store(cx, &vfs, path, &keys).await?;
            // Keep the nested checkpoint opener's Send proof inside the
            // engine instead of expanding it in each restore caller.
            let checkpoint: crate::SendFuture<'_, Result<(), crate::OpenError>> =
                Box::pin(crate::require_repair_checkpoint(
                    cx,
                    coordinator.chain(),
                    &store,
                    &root,
                    &keys,
                    path,
                ));
            checkpoint.await?;
        }
        for object in recovered {
            checkpoint(cx).map_err(crate::OpenError::from)?;
            let object_id = object.object_id();
            coordinator
                .validate_capsule_restore(object_id, object)
                .map_err(|source| CapsuleRecoveryError::Capsule { object_id, source })?;
        }
        let mut verification = Vec::new();
        for object in recovered {
            checkpoint(cx).map_err(crate::OpenError::from)?;
            let object_id = object.object_id();
            coordinator
                .restore_capsule(cx, object_id, object, &mut verification)
                .await
                .map_err(|source| CapsuleRecoveryError::Capsule { object_id, source })?;
        }
        Self::finish_capsule_recovery(cx, vfs, path, keys, coordinator, verification, replay).await
    }

    async fn finish_capsule_recovery(
        cx: &CommitCx,
        vfs: V,
        path: &std::path::Path,
        keys: crate::DatabaseKeys,
        coordinator: fgdb_chronicle::CommitCoordinator<V>,
        mut verification: Vec<crate::CryptoVerificationEvent>,
        replay: crate::OpenReplay<'_>,
    ) -> Result<Self, CapsuleRecoveryError> {
        // Move the lease-owning coordinator into the authoritative binder.
        // Checkpoint selection could hide an unrepaired retained capsule;
        // force the same full fold as recover_authoritatively. Dropping the
        // coordinator and reopening would admit an intervening writer between
        // repair and replay. Keep ordinary open's erased Send boundary.
        let admission: crate::SendFuture<'_, Result<Self, crate::OpenError>> =
            Box::pin(Self::bind_with_coordinator(
                cx,
                vfs,
                path,
                keys,
                replay,
                crate::ReplayRootCapacity::DURABLE,
                coordinator,
            ));
        let mut database = admission.await?;
        verification.append(&mut database.crypto_verification_events);
        database.crypto_verification_events = verification;
        Ok(database)
    }
}

impl<V: Vfs + Clone> Database<V> {
    /// The caller-selected filesystem form of
    /// [`Database::open_repairing_derived`]. The same VFS owns history reads,
    /// staged data repair, durability verification and final root admission.
    pub async fn open_repairing_derived_with_vfs(
        cx: &CommitCx,
        vfs: V,
        path: impl AsRef<std::path::Path>,
        keys: crate::DatabaseKeys,
    ) -> Result<Self, crate::OpenError> {
        let path = path.as_ref();
        crate::require_database_dir(cx, &vfs, path).await?;
        let coordinator = fgdb_chronicle::CommitCoordinator::open_with_vfs(
            cx,
            vfs.clone(),
            path,
            keys.capsule_keys(),
        )
        .await?;
        // Keep the exact writer lease from chain selection through repair.
        // The binder validates root metadata first, then completes the entire
        // fold with fresh receipts before enabling data-only repair.
        let admission: crate::SendFuture<'_, Result<Self, crate::OpenError>> =
            Box::pin(Self::bind_with_coordinator(
                cx,
                vfs,
                path,
                keys,
                crate::OpenReplay::RepairDerived,
                crate::ReplayRootCapacity::DURABLE,
                coordinator,
            ));
        admission.await
    }

    /// Verify every capsule named by the published history and restore damaged
    /// redundancy without changing object, ciphertext, or encoding identity.
    /// Lost objects are reported individually and are never overwritten.
    /// First verify the journal on disk against the writer's complete admitted
    /// history. A changed marker, missing commit or unexpected tail fences the
    /// handle before any object repair.
    /// Also re-read the admitted generation's manifest, partition root, V4
    /// segments, FGSB blocks, hosted FGSP properties, FGVP vertex patches and
    /// attached FGRN adjacency runs, the selected name catalog and the schema
    /// transitions/catalogs referenced by the complete retained capsule history.
    /// Packed objects use freshly admitted location tables and uncached
    /// payload reads, so a prior successful sweep cannot hide later damage.
    /// The complete inventory comes from admission metadata retained before
    /// this sweep, so damage to a parent cannot hide a child. Unreachable
    /// staging objects and superseded fallback-slot generations are not swept.
    pub async fn scrub(&mut self, cx: &CommitCx) -> Result<ScrubSummary, CommitError> {
        self.scrub_with_crash(cx, None).await
    }

    /// Run the ordinary scrub path, optionally stopping at a repair I/O boundary.
    /// A stopped repair requires a cold reopen before further maintenance.
    #[doc(hidden)]
    pub async fn scrub_with_crash(
        &mut self,
        cx: &CommitCx,
        crash_at: Option<ScrubCrashPoint>,
    ) -> Result<ScrubSummary, CommitError> {
        // The retained fold is no longer authority once verification begins.
        // Cancellation or loss requires an authoritative reopen; never serve
        // cached rows after discovering their source cannot be folded.
        if !matches!(self.state, crate::DatabaseState::Healthy { .. }) {
            return Err(CommitError::Poisoned);
        }
        let previous_state = self.state;
        self.state = crate::DatabaseState::NeedsAuthoritativeRecovery(crate::RecoveryRequired {
            durable_frontier: self.snapshot.frontier,
            published_frontier: self.snapshot.frontier,
            failed_stage: crate::DerivedPublicationStage::FoldCommittedTemplate,
        });
        self.coordinator.scrub_journal(cx).await?;
        let segments = self
            .receipts
            .root_segment_ids(
                crate::PARTITION,
                &self.published_root.blocks,
                &self.published_root.vertex_patches,
            )
            .ok_or_else(|| {
                CommitError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "scrub has no complete admission inventory for the current root",
                ))
            })?;
        let mut metadata = BTreeMap::from([
            (self.snapshot.manifest.0, MetadataKind::Manifest),
            (self.snapshot.root.0, MetadataKind::Root),
        ]);
        if let Some(reference) = self.snapshot.schema.reference {
            metadata.insert(reference.root.0, MetadataKind::Catalog);
        }
        metadata.extend(segments.map(|(id, level)| {
            let kind = match level {
                fgdb_strata::root_segment::SegmentLevel::Leaf => MetadataKind::Segment,
                fgdb_strata::root_segment::SegmentLevel::Index => MetadataKind::IndexSegment,
            };
            (id, kind)
        }));
        let capsules = self
            .coordinator
            .scrub_capsules(
                cx,
                self.snapshot.frontier,
                crash_at,
                &mut self.crypto_verification_events,
            )
            .await?;
        let mut summary = ScrubSummary {
            objects: capsules.objects,
            clean: capsules.clean,
            repaired: capsules.repaired,
            lost: capsules.lost,
            ..ScrubSummary::default()
        };
        // Heal any degraded FGEC pack files before opening the uncached
        // verification reader so its pack re-index sees repaired pack bytes,
        // while tracking which member OIDs required physical repair.
        let repaired_pack_members = self.store.scrub_packs(cx).await.map_err(|error| {
            CommitError::Io(match error {
                StoreError::Io(error) => error,
                error => std::io::Error::other(error),
            })
        })?;
        // An ordinary store can retain both a previously admitted pack table
        // and its complete bytes. Neither is evidence of today's physical
        // storage. Keep the authenticated inventory above, but resolve every
        // object through a fresh, uncached verification reader for this sweep.
        let store = self.store.verification_reader(cx).await.map_err(|error| {
            CommitError::Io(match error {
                StoreError::Io(error) => error,
                error => std::io::Error::other(error),
            })
        })?;
        // Each readable marker can independently name a schema transition.
        // A lost capsule fences the handle, but does not hide dependencies
        // declared by earlier or later authenticated capsules.
        let lost_capsules: BTreeSet<_> = summary.lost.iter().map(|lost| lost.object_id).collect();
        let mut transitions = BTreeSet::new();
        for entry in self.coordinator.chain().entries() {
            if entry.marker.commit_seq > self.snapshot.frontier.0 {
                break;
            }
            checkpoint(cx)?;
            let fgdb_chronicle::marker::EffectSource::Local { capsule_ref, .. } =
                entry.marker.effect_source;
            if lost_capsules.contains(&capsule_ref) {
                continue;
            }
            let batch = crate::read_delta_batch(
                cx,
                &self.coordinator,
                &self.keys,
                entry,
                &mut self.crypto_verification_events,
            )
            .await
            .map_err(|error| CommitError::Io(std::io::Error::other(error)))?;
            for coordinate in batch.coordinate_entries() {
                if (coordinate.graph, coordinate.branch) != (crate::GRAPH, crate::BRANCH) {
                    continue;
                }
                for row in &coordinate.rows {
                    if let fgdb_delta_types::DeltaRow::Schema { transition_oid, .. } = row {
                        transitions.insert(*transition_oid);
                    }
                }
            }
        }
        for object_id in transitions {
            checkpoint(cx)?;
            let result = store
                .scrub_schema_transition_bytes(
                    cx,
                    SchemaTransitionVersion(object_id),
                    &repaired_pack_members,
                )
                .await
                .and_then(|(bytes, repaired)| {
                    let transition =
                        SchemaTransition::decode(&bytes).map_err(StoreError::MalformedCatalog)?;
                    metadata.insert(transition.after.root.0, MetadataKind::Catalog);
                    if let Some(before) = transition.before {
                        metadata.insert(before.root.0, MetadataKind::Catalog);
                    }
                    Ok((bytes, repaired))
                });
            summary.metadata_objects += 1;
            record_verification(
                object_id,
                result,
                &mut summary.metadata_clean,
                &mut summary.metadata_repaired,
                &mut summary.metadata_lost,
            )?;
        }
        let mut objects: BTreeMap<_, _> = self
            .published_root
            .blocks
            .iter()
            .map(|reference| (reference.block_id, DataKind::Block))
            .collect();
        // The retained writer carries the admitted block-to-patch relationship,
        // including when a block can no longer be decoded from storage.
        for block in self.writer.sealed() {
            if objects.contains_key(&block.block_id)
                && let Some(patch) = &block.property_patch
            {
                objects.insert(patch.patch_id, DataKind::EdgeProperties);
            }
        }
        for reference in &self.published_root.vertex_patches {
            objects.insert(reference.patch_id, DataKind::VertexPatch);
        }
        for run in self.attached_runs.values() {
            objects.insert(run.run, DataKind::AdjRun);
        }
        summary.block_objects = objects.len();
        for (object_id, kind) in objects {
            checkpoint(cx)?;
            let result = match kind {
                DataKind::Block => {
                    store
                        .scrub_block_bytes(cx, DeltaBlockVersion(object_id), &repaired_pack_members)
                        .await
                }
                DataKind::AdjRun => {
                    store
                        .scrub_adj_run_bytes(
                            cx,
                            fgdb_strata::tiered::sealed::AdjRunSegmentVersion(object_id),
                            &repaired_pack_members,
                        )
                        .await
                }
                DataKind::EdgeProperties => {
                    store
                        .scrub_edge_property_patch_bytes(cx, object_id, &repaired_pack_members)
                        .await
                }
                DataKind::VertexPatch => {
                    store
                        .scrub_patch_bytes(
                            cx,
                            VertexPatchVersion(object_id),
                            &repaired_pack_members,
                        )
                        .await
                }
            };
            record_verification(
                object_id,
                result,
                &mut summary.block_clean,
                &mut summary.block_repaired,
                &mut summary.block_lost,
            )?;
        }
        summary.metadata_objects += metadata.len();
        for (object_id, kind) in metadata {
            checkpoint(cx)?;
            let result = match kind {
                MetadataKind::Manifest => {
                    store
                        .scrub_manifest_bytes(cx, self.snapshot.manifest, &repaired_pack_members)
                        .await
                }
                MetadataKind::Root => {
                    store
                        .scrub_root_bytes(cx, self.snapshot.root, &repaired_pack_members)
                        .await
                }
                MetadataKind::Segment => {
                    store
                        .scrub_root_segment_bytes(cx, object_id, &repaired_pack_members)
                        .await
                }
                MetadataKind::IndexSegment => {
                    store
                        .scrub_root_index_segment_bytes(cx, object_id, &repaired_pack_members)
                        .await
                }
                MetadataKind::Catalog => {
                    store
                        .scrub_catalog_bytes(cx, CatalogVersion(object_id), &repaired_pack_members)
                        .await
                }
            };
            record_verification(
                object_id,
                result,
                &mut summary.metadata_clean,
                &mut summary.metadata_repaired,
                &mut summary.metadata_lost,
            )?;
        }
        if summary.lost.is_empty()
            && summary.block_lost.is_empty()
            && summary.metadata_lost.is_empty()
        {
            self.state = previous_state;
        }
        Ok(summary)
    }
}
