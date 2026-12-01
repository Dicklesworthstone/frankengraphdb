//! Live host backups retain an exact Chronicle cut without taking another writer.

use super::*;
use crate::recovery::tests::{served, served_with_config, settled, vertex};
use crate::{DatabaseConfig, MaintenanceError, ServerLimits};
use asupersync::fs::UnixVfs;
use asupersync::lab::run_async_under_lab;
use asupersync::security::key::AuthKey;
use fgdb::{Database, DatabaseKeys};
use fgdb_chronicle::CommitCoordinator;
use fgdb_chronicle::commit::verify::HistoryVerificationError;
use fgdb_types::{CommitSeq, DatabaseSecurityNamespaceId, MarkerRef, PurposeContexts, VId};
use std::future::Future;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::task::{Context, Waker};

fn keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0x91; 32],
        DatabaseSecurityNamespaceId([0x92; 32]),
        [0x93; 32],
    )
}

fn archive(source: &Path, name: &str) -> PathBuf {
    source.with_extension(name)
}

async fn verify(cx: &asupersync::Cx, path: &Path, marker: MarkerRef) {
    let commit = PurposeContexts::narrow_runtime_root(cx).commit();
    let hash = CommitCoordinator::verify_history_through(
        &commit,
        &UnixVfs::new(),
        path,
        &keys().capsule_keys(),
        NonZeroU64::new(marker.commit_seq.0).unwrap(),
        fgdb::template_digest,
    )
    .await
    .unwrap();
    assert_eq!(hash.0, marker.marker_oid.0);
}

#[test]
fn captured_backup_keeps_the_exact_prefix_while_the_served_writer_advances() {
    let ((), report) = run_async_under_lab(0x79a0_ba01, |root| async move {
        let (server, _, path) = served(&root, "online-backup-captured-cut").await;
        let private_name = "operator-only.key";
        let private_bytes = b"synthetic operator-only material; not a database key";
        std::fs::write(path.join(private_name), private_bytes).unwrap();
        let db = &server.databases["test"];
        let commit = PurposeContexts::narrow_runtime_root(&root).commit();
        let expected = {
            let mut writer = db.db.write(&root).await.unwrap();
            for id in [1, 2] {
                writer.write(&commit, vertex(id)).await.unwrap();
            }
            writer.branch_head().unwrap().unwrap()
        };
        assert_eq!(expected.commit_seq, CommitSeq(2));
        let prefix = std::fs::read(path.join("commits.log")).unwrap();

        // The live server still owns the sole writer lease. The backup must
        // reuse its captured authority, not attempt another writer open.
        assert!(Database::open(&commit, &path, keys()).await.is_err());
        let captured = server
            .capture_database_backup(&root, "test", None)
            .await
            .unwrap();
        assert_eq!(captured.source.marker(), expected);
        assert_eq!(
            db.db
                .write(&root)
                .await
                .unwrap()
                .write(&commit, vertex(3))
                .await
                .unwrap(),
            CommitSeq(3)
        );
        let complete = std::fs::read(path.join("commits.log")).unwrap();
        assert!(complete.len() > prefix.len());

        let destination = archive(&path, "captured");
        let receipt = captured.publish(&root, &destination).await.unwrap();
        assert_eq!(receipt.marker, expected);
        assert!(!destination.join(private_name).exists());
        assert_eq!(
            std::fs::canonicalize(&receipt.destination).unwrap(),
            std::fs::canonicalize(&destination).unwrap()
        );
        assert_eq!(
            std::fs::read(destination.join("commits.log")).unwrap(),
            prefix
        );
        verify(&root, &destination, expected).await;
        assert!(matches!(
            CommitCoordinator::verify_history_through(
                &commit,
                &UnixVfs::new(),
                &destination,
                &keys().capsule_keys(),
                NonZeroU64::new(3).unwrap(),
                fgdb::template_digest,
            )
            .await,
            Err(HistoryVerificationError::Unreached { requested, verified })
                if requested == CommitSeq(3) && verified == CommitSeq(2)
        ));

        // Reconstruct graph state from the archived effects, independently
        // of the source's retained snapshot and derived storage.
        let recovered = Database::open(&commit, &destination, keys()).await.unwrap();
        assert_eq!(recovered.frontier().unwrap(), CommitSeq(2));
        assert_eq!(recovered.branch_head().unwrap(), Some(expected));
        assert!(recovered.vertex(VId(1)).unwrap().is_some());
        assert!(recovered.vertex(VId(2)).unwrap().is_some());
        assert!(recovered.vertex(VId(3)).unwrap().is_none());
        assert!(recovered.vertex_at(VId(2), CommitSeq(1)).unwrap().is_none());
        drop(recovered);

        let latest = archive(&path, "latest");
        let receipt = server
            .backup_database(&root, "test", &latest)
            .await
            .unwrap();
        assert_eq!(receipt.marker.commit_seq, CommitSeq(3));
        assert_eq!(std::fs::read(latest.join("commits.log")).unwrap(), complete);
        verify(&root, &latest, receipt.marker).await;
        // Complete database archives also publish the independently rebuilt
        // graph/catalog root, while private key material remains external.
        assert!(latest.join("manifest.root").is_file());
        assert!(!latest.join("keys").exists());
        assert!(!latest.join(private_name).exists());
        assert!(!latest.join("commits.pending").exists());
        assert_eq!(
            std::fs::read(path.join(private_name)).unwrap(),
            private_bytes
        );
        assert_eq!(std::fs::read(path.join("commits.log")).unwrap(), complete);
        server.finish_shutdown(&root).await;
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn backup_at_a_prior_revision_reopens_only_that_prefix_and_refuses_wrong_identities() {
    let ((), report) = run_async_under_lab(0x79a0_ba07, |root| async move {
        let (server, _, path) = served(&root, "online-backup-prior-revision").await;
        let db = &server.databases["test"];
        let commit = PurposeContexts::narrow_runtime_root(&root).commit();
        let (first, second) = {
            let mut writer = db.db.write(&root).await.unwrap();
            writer.write(&commit, vertex(1)).await.unwrap();
            let first = writer.branch_head().unwrap().unwrap();
            writer.write(&commit, vertex(2)).await.unwrap();
            (first, writer.branch_head().unwrap().unwrap())
        };
        let refused = archive(&path, "refused-revision");
        for invalid in [
            MarkerRef {
                marker_oid: second.marker_oid,
                ..first
            },
            MarkerRef {
                commit_seq: CommitSeq::ORIGIN,
                ..first
            },
            MarkerRef {
                commit_seq: CommitSeq(3),
                ..first
            },
        ] {
            assert!(matches!(
                server.backup_database_at(&root, "test", invalid, &refused).await,
                Err(BackupError::History(fgdb::HistoryBackupError::UnknownRevision(marker)))
                    if marker == invalid
            ));
            assert!(!refused.exists());
        }

        let destination = archive(&path, "prior-revision");
        let receipt = server
            .backup_database_at(&root, "test", first, &destination)
            .await
            .unwrap();
        assert_eq!(receipt.marker, first);
        verify(&root, &destination, first).await;
        let recovered = Database::open(&commit, &destination, keys()).await.unwrap();
        assert_eq!(recovered.branch_head().unwrap(), Some(first));
        assert!(recovered.vertex(VId(1)).unwrap().is_some());
        assert!(recovered.vertex(VId(2)).unwrap().is_none());
        let mut writer = db.db.write(&root).await.unwrap();
        assert_eq!(writer.branch_head().unwrap(), Some(second));
        assert_eq!(
            writer.write(&commit, vertex(3)).await.unwrap(),
            CommitSeq(3)
        );
        drop(writer);
        server.finish_shutdown(&root).await;
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn captured_online_backup_reopens_its_catalog_closure_after_later_schema_and_data_commits() {
    use fgdb::WriteBatch;
    use fgdb_delta_types::catalog::{CatalogSymbol, CatalogSymbolKind, SymbolCatalog};
    use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId};
    use fgdb_types::{CanonicalScalar, EId};

    let ((), report) = run_async_under_lab(0x79a0_ba06, |root| async move {
        let (server, _, path) = served(&root, "online-backup-catalog-cut").await;
        let db = &server.databases["test"];
        let commit = PurposeContexts::narrow_runtime_root(&root).commit();
        let mut initial = SymbolCatalog::default();
        initial
            .bind_all([
                ("Person", CatalogSymbol::Label(LabelId(1))),
                ("Knows", CatalogSymbol::Relation(RelationId(7))),
                ("score", CatalogSymbol::Property(PropertyKeyId(11))),
            ])
            .unwrap();
        let mut reserved = SymbolCatalog::default();
        reserved
            .bind_all([
                ("UnusedLabel", CatalogSymbol::Label(LabelId(41))),
                ("UnusedRelation", CatalogSymbol::Relation(RelationId(42))),
                (
                    "unused_property",
                    CatalogSymbol::Property(PropertyKeyId(43)),
                ),
            ])
            .unwrap();
        let (marker, catalog, vertices, edges) = {
            let mut writer = db.db.write(&root).await.unwrap();
            assert_eq!(
                writer.register_symbols(&commit, &initial).await.unwrap(),
                CommitSeq(1)
            );
            let mut batch = WriteBatch::new(RelationId(7));
            for (id, score) in [(1, 10), (2, 20)] {
                batch.create_vertex(
                    VId(id),
                    vec![LabelId(1)],
                    vec![(PropertyKeyId(11), CanonicalScalar::Int(score))],
                );
            }
            batch.add_edge(
                EId(1),
                VId(1),
                VId(2),
                vec![(PropertyKeyId(11), CanonicalScalar::Int(50))],
            );
            assert_eq!(writer.write(&commit, batch).await.unwrap(), CommitSeq(2));
            // A second transition requires both its predecessor and successor
            // catalogs even though none of these new names is used by data.
            assert_eq!(
                writer.register_symbols(&commit, &reserved).await.unwrap(),
                CommitSeq(3)
            );
            (
                writer.branch_head().unwrap().unwrap(),
                writer.symbol_catalog().unwrap().clone(),
                writer.vertices().unwrap(),
                writer.edges().unwrap(),
            )
        };
        let prefix = std::fs::read(path.join("commits.log")).unwrap();
        let captured = server
            .capture_database_backup(&root, "test", None)
            .await
            .unwrap();
        assert_eq!(captured.source.marker(), marker);
        {
            let mut later = SymbolCatalog::default();
            later
                .bind_all([
                    ("LaterLabel", CatalogSymbol::Label(LabelId(99))),
                    ("LaterRelation", CatalogSymbol::Relation(RelationId(100))),
                    (
                        "later_property",
                        CatalogSymbol::Property(PropertyKeyId(101)),
                    ),
                ])
                .unwrap();
            let mut writer = db.db.write(&root).await.unwrap();
            assert_eq!(
                writer.register_symbols(&commit, &later).await.unwrap(),
                CommitSeq(4)
            );
            let mut batch = WriteBatch::new(RelationId(7));
            batch.set_vertex_property(VId(1), PropertyKeyId(11), Some(CanonicalScalar::Int(99)));
            batch.delete_edge(EId(1));
            batch.create_vertex(
                VId(3),
                vec![LabelId(99)],
                vec![(PropertyKeyId(101), CanonicalScalar::Int(30))],
            );
            assert_eq!(writer.write(&commit, batch).await.unwrap(), CommitSeq(5));
        }
        let source_history = std::fs::read(path.join("commits.log")).unwrap();
        let destination = archive(&path, "captured-catalog");
        let receipt = captured.publish(&root, &destination).await.unwrap();
        assert_eq!(receipt.marker, marker);
        assert_eq!(receipt.marker.commit_seq, CommitSeq(3));
        assert_eq!(
            std::fs::read(destination.join("commits.log")).unwrap(),
            prefix
        );
        assert!(destination.join("manifest.root").is_file());
        assert!(!destination.join("keys").exists());
        verify(&root, &destination, marker).await;

        // The independent open cannot borrow a catalog, transition or graph
        // object from the source. Restore the fixture pathname before
        // inspecting its result so a failed assertion never strands the owner.
        let unavailable = archive(&path, "unavailable-during-archive-open");
        std::fs::rename(&path, &unavailable).unwrap();
        let reopened = Database::open(&commit, &destination, keys()).await;
        std::fs::rename(&unavailable, &path).unwrap();
        let mut restored = reopened.unwrap();
        assert_eq!(restored.frontier().unwrap(), CommitSeq(3));
        assert_eq!(restored.branch_head().unwrap(), Some(marker));
        assert_eq!(restored.vertices().unwrap(), vertices);
        assert_eq!(restored.edges().unwrap(), edges);
        assert_eq!(restored.symbol_catalog().unwrap(), &catalog);
        assert_eq!(restored.symbol_catalog_at(CommitSeq(1)).unwrap(), initial);
        assert_eq!(restored.symbol_catalog_at(CommitSeq(2)).unwrap(), initial);
        for (kind, name, high_water) in [
            (CatalogSymbolKind::Label, "LaterLabel", 41),
            (CatalogSymbolKind::Relation, "LaterRelation", 42),
            (CatalogSymbolKind::Property, "later_property", 43),
        ] {
            assert_eq!(restored.symbol_catalog().unwrap().resolve(kind, name), None);
            assert_eq!(
                restored.symbol_catalog().unwrap().high_water_mark(kind),
                high_water
            );
        }
        let mut allocation = restored.symbol_catalog().unwrap().clone();
        assert_eq!(
            allocation
                .intern(CatalogSymbolKind::Label, "NextRestoredLabel")
                .unwrap(),
            CatalogSymbol::Label(LabelId(42))
        );
        assert_eq!(
            allocation
                .intern(CatalogSymbolKind::Relation, "NextRestoredRelation")
                .unwrap(),
            CatalogSymbol::Relation(RelationId(43))
        );
        assert_eq!(
            allocation
                .intern(CatalogSymbolKind::Property, "next_restored_property")
                .unwrap(),
            CatalogSymbol::Property(PropertyKeyId(44))
        );
        let mut append = WriteBatch::new(RelationId(7));
        append.create_vertex(
            VId(4),
            vec![LabelId(1)],
            vec![(PropertyKeyId(11), CanonicalScalar::Int(40))],
        );
        assert_eq!(restored.write(&commit, append).await.unwrap(), CommitSeq(4));
        drop(restored);
        assert_eq!(
            std::fs::read(path.join("commits.log")).unwrap(),
            source_history
        );
        let writer = db.db.read(&root).await.unwrap();
        assert_eq!(writer.frontier().unwrap(), CommitSeq(5));
        assert_eq!(
            writer
                .symbol_catalog()
                .unwrap()
                .resolve(CatalogSymbolKind::Label, "LaterLabel"),
            Some(CatalogSymbol::Label(LabelId(99)))
        );
        drop(writer);
        server.finish_shutdown(&root).await;
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn empty_unknown_existing_and_nested_destinations_never_replace_the_source() {
    let ((), report) = run_async_under_lab(0x79a0_ba02, |root| async move {
        let (server, _, path) = served(&root, "online-backup-admission").await;
        let empty = archive(&path, "empty");
        assert!(matches!(
            server.backup_database(&root, "test", &empty).await,
            Err(BackupError::History(fgdb::HistoryBackupError::UnrecordedHead { frontier }))
                if frontier == CommitSeq::ORIGIN
        ));
        assert!(!empty.exists());
        let unknown = archive(&path, "unknown");
        assert!(matches!(
            server.backup_database(&root, "absent", &unknown).await,
            Err(BackupError::Admission(MaintenanceError::UnknownDatabase(_)))
        ));
        assert!(!unknown.exists());

        let db = &server.databases["test"];
        let commit = PurposeContexts::narrow_runtime_root(&root).commit();
        db.db
            .write(&root)
            .await
            .unwrap()
            .write(&commit, vertex(1))
            .await
            .unwrap();
        let source = std::fs::read(path.join("commits.log")).unwrap();
        let existing = archive(&path, "existing");
        std::fs::create_dir(&existing).unwrap();
        std::fs::write(existing.join("keep"), b"operator-owned destination").unwrap();
        assert!(matches!(
            server.backup_database(&root, "test", &existing).await,
            Err(BackupError::History(fgdb::HistoryBackupError::Archive(_)))
        ));
        assert_eq!(
            std::fs::read(existing.join("keep")).unwrap(),
            b"operator-owned destination"
        );
        assert!(!existing.join("commits.log").exists());
        let nested = path.join("not-an-archive-parent");
        assert!(
            server
                .backup_database(&root, "test", &nested)
                .await
                .is_err()
        );
        assert!(!nested.exists());
        assert_eq!(std::fs::read(path.join("commits.log")).unwrap(), source);

        assert_eq!(
            db.db
                .write(&root)
                .await
                .unwrap()
                .write(&commit, vertex(2))
                .await
                .unwrap(),
            CommitSeq(2)
        );
        let destination = archive(&path, "after-refusal");
        let receipt = server
            .backup_database(&root, "test", &destination)
            .await
            .unwrap();
        assert_eq!(receipt.marker.commit_seq, CommitSeq(2));
        verify(&root, &destination, receipt.marker).await;
        server.shutdown().trigger();
        let draining = archive(&path, "draining");
        assert!(matches!(
            server.backup_database(&root, "test", &draining).await,
            Err(BackupError::Admission(MaintenanceError::Draining))
        ));
        assert!(!draining.exists());
        server.finish_shutdown(&root).await;
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn capsule_verification_failure_fences_and_recovers_from_a_prior_online_backup() {
    let ((), report) = run_async_under_lab(0x79a0_ba05, |root| async move {
        let donor = std::env::temp_dir().join(format!(
            "fgdb-server-online-backup-recovery-donor-{}",
            std::process::id()
        ));
        let (server, _, path) =
            served_with_config(&root, "online-backup-corrupt-capsule", |config| {
                config.capsule_donor = Some(donor.clone());
            })
            .await;
        let db = &server.databases["test"];
        let commit = PurposeContexts::narrow_runtime_root(&root).commit();
        db.db
            .write(&root)
            .await
            .unwrap()
            .write(&commit, vertex(1))
            .await
            .unwrap();
        let baseline = server.backup_database(&root, "test", &donor).await.unwrap();
        verify(&root, &donor, baseline.marker).await;
        let (_, old_generation) = db.db.read_view(&root).await.unwrap();
        let capsules: Vec<_> = std::fs::read_dir(path.join("capsules"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|file| {
                file.extension()
                    .is_some_and(|extension| extension == "capsule")
            })
            .collect();
        assert_eq!(capsules.len(), 1);
        let history = std::fs::read(path.join("commits.log")).unwrap();
        // A warm graph image cannot substitute for authenticating the
        // authoritative history. The failed attempt must invalidate it.
        std::fs::write(&capsules[0], b"unrecoverable fixture capsule").unwrap();
        let failed = archive(&path, "verification-failure");
        assert!(matches!(
            server.backup_database(&root, "test", &failed).await,
            Err(BackupError::History(
                fgdb::HistoryBackupError::SourceHistory(HistoryVerificationError::Capsule { .. })
            ))
        ));
        assert!(!failed.join("commits.log").exists());
        assert!(old_generation.check().is_err());
        assert_eq!(
            settled(db).await,
            crate::DatabaseStatus::Ready { generation: 2 }
        );
        assert_eq!(std::fs::read(path.join("commits.log")).unwrap(), history);
        verify(&root, &path, baseline.marker).await;

        // The ordinary supervised donor recovery, not a manual byte repair,
        // supplies the new admitted generation used by the retry and write.
        let destination = archive(&path, "after-verification-failure");
        let receipt = server
            .backup_database(&root, "test", &destination)
            .await
            .unwrap();
        assert_eq!(receipt.marker, baseline.marker);
        verify(&root, &destination, receipt.marker).await;
        assert_eq!(
            db.db
                .write(&root)
                .await
                .unwrap()
                .write(&commit, vertex(2))
                .await
                .unwrap(),
            CommitSeq(2)
        );
        server.finish_shutdown(&root).await;
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cancelled_and_dropped_backup_acquisition_release_admission_for_reuse() {
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap();
    let cancelled = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
    cancelled.cancel_fast(asupersync::types::CancelKind::User);
    let ((), report) = run_async_under_lab(0x79a0_ba03, move |root| async move {
        let (server, _, path) = served(&root, "online-backup-cancellation").await;
        let db = &server.databases["test"];
        let commit = PurposeContexts::narrow_runtime_root(&root).commit();
        db.db
            .write(&root)
            .await
            .unwrap()
            .write(&commit, vertex(1))
            .await
            .unwrap();
        let refused = archive(&path, "cancelled");
        assert!(matches!(
            server.backup_database(&cancelled, "test", &refused).await,
            Err(BackupError::Admission(MaintenanceError::Interrupted))
        ));
        assert!(!refused.exists());

        // Force an actual pending acquisition, then drop that future. No
        // filesystem work or successful receipt is possible before capture.
        let writer = db.db.write(&root).await.unwrap();
        let abandoned = archive(&path, "dropped");
        let mut pending = Box::pin(server.backup_database(&root, "test", &abandoned));
        assert!(
            pending
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        drop(pending);
        drop(writer);
        assert!(!abandoned.exists());

        assert_eq!(
            db.db
                .write(&root)
                .await
                .unwrap()
                .write(&commit, vertex(2))
                .await
                .unwrap(),
            CommitSeq(2)
        );
        let destination = archive(&path, "after-cancellation");
        let receipt = server
            .backup_database(&root, "test", &destination)
            .await
            .unwrap();
        assert_eq!(receipt.marker.commit_seq, CommitSeq(2));
        verify(&root, &destination, receipt.marker).await;
        // A leaked admission from the dropped future would prevent this join.
        server.finish_shutdown(&root).await;
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn live_backup_is_a_usable_capsule_donor_after_server_restart() {
    let ((), report) = run_async_under_lab(0x79a0_ba04, |root| async move {
        let (server, _, path) = served(&root, "online-backup-donor-restart").await;
        let commit = PurposeContexts::narrow_runtime_root(&root).commit();
        {
            let mut writer = server.databases["test"].db.write(&root).await.unwrap();
            for id in [1, 2] {
                writer.write(&commit, vertex(id)).await.unwrap();
            }
        }
        let destination = archive(&path, "donor");
        let receipt = server
            .backup_database(&root, "test", &destination)
            .await
            .unwrap();
        assert_eq!(receipt.marker.commit_seq, CommitSeq(2));
        verify(&root, &destination, receipt.marker).await;
        let history = std::fs::read(path.join("commits.log")).unwrap();
        server.finish_shutdown(&root).await;
        drop(server);

        let mut capsules: Vec<_> = std::fs::read_dir(path.join("capsules"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|file| {
                file.extension()
                    .is_some_and(|extension| extension == "capsule")
            })
            .collect();
        capsules.sort();
        assert_eq!(capsules.len(), 2);
        let lost = &capsules[0];
        std::fs::rename(lost, path.join("saved-original.capsule")).unwrap();
        assert!(!lost.exists());

        let mut reopened = Server::new(&root, ServerLimits::default()).unwrap();
        let mut config = DatabaseConfig::new("test", keys(), AuthKey::from_seed(791));
        config.capsule_donor = Some(destination.clone());
        reopened.open_database(&root, &path, config).await.unwrap();
        assert!(lost.is_file());
        assert_eq!(std::fs::read(path.join("commits.log")).unwrap(), history);
        let (view, generation) = reopened.databases["test"]
            .db
            .read_view(&root)
            .await
            .unwrap();
        assert_eq!(view.frontier(), CommitSeq(2));
        assert!(view.vertex(VId(1)).unwrap().is_some());
        assert!(view.vertex(VId(2)).unwrap().is_some());
        generation.check().unwrap();
        verify(&root, &path, receipt.marker).await;
        assert_eq!(
            reopened.databases["test"]
                .db
                .write(&root)
                .await
                .unwrap()
                .write(&commit, vertex(3))
                .await
                .unwrap(),
            CommitSeq(3)
        );
        drop(view);
        drop(generation);
        reopened.finish_shutdown(&root).await;
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
