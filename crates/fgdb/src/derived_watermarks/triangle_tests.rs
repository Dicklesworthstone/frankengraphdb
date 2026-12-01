//! Direct triangle checkpoint identity, admission and atomic-publication laws.

use super::*;
use crate::{MemVfs, StandingQueryFailure, WriteBatch};
use asupersync::lab::run_async_under_lab;
use fgdb_types::{DatabaseSecurityNamespaceId, EId, PurposeContexts, VId};
use std::sync::Arc;

fn keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0xd7; 32],
        DatabaseSecurityNamespaceId([0xd8; 32]),
        [0xd9; 32],
    )
}

fn policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(100, 100, 1_000_000, 1_000_000)
}

fn seed() -> WriteBatch {
    let mut seed = WriteBatch::new(RelationId(1));
    for vertex in [1, 2, 3, 9] {
        seed.create_vertex(VId(vertex), vec![], vec![]);
    }
    for (id, a, b) in [(1, 1, 2), (2, 2, 1), (3, 2, 3), (4, 3, 1)] {
        seed.add_edge(EId(id), VId(a), VId(b), vec![]);
    }
    seed
}

async fn restore(
    db: &mut Database<MemVfs>,
    commit: &CommitCx,
    query: &QueryCx,
    policy: GqlQueryPolicy,
) -> Result<(StandingQueryHandle, DerivedCheckpointOutcome), DerivedCheckpointError> {
    db.load_or_rebuild_standing_triangles_checkpoint(
        commit,
        query,
        "triangles",
        RelationId(1),
        TriangleQuantifier::All,
        policy,
    )
    .await
}

#[test]
fn reauthenticated_triangle_answers_and_inner_anchors_cannot_bypass_reconstruction() {
    let ((), report) = run_async_under_lab(0xc198_0020, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        let vfs = MemVfs::new().unwrap();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        db.write(&commit, seed()).await.unwrap();
        let original = db
            .register_standing_triangles(&query, RelationId(1), TriangleQuantifier::All, policy())
            .unwrap();
        let (watermark, payload) = db
            .export_standing_triangles_checkpoint(&query, &original, usize::MAX)
            .unwrap();
        let chain_hash = chain_commitment_at(db.coordinator.chain(), watermark).unwrap();
        let paths = checkpoint_paths(
            &vfs.database_dir(),
            &db.keys,
            CheckpointKind::RippleTriangles,
            "triangles",
        );
        assert_eq!(&payload[..8], b"FGTC\x01\x00\x01\x01");
        assert_eq!(payload[48], 1);
        let no_scan = GqlQueryPolicy::new(0, 100, 1_000_000, 1_000_000);
        for with_suffix in [false, true] {
            if with_suffix {
                let mut suffix = WriteBatch::new(RelationId(1));
                suffix.delete_edge(EId(1));
                db.write(&commit, suffix).await.unwrap();
            }
            for corruption in 0..5 {
                let mut incompatible = payload.clone();
                let length = incompatible.len();
                match corruption {
                    0 => incompatible[57] ^= 0x80, // Exact embedded marker OID.
                    1 => incompatible[89] ^= 0x80, // Exact embedded template.
                    2 => {
                        // Positive and structurally valid for ALL, but the
                        // saved topology has two triangle occurrences.
                        incompatible[length - 8..].copy_from_slice(&3_u64.to_le_bytes());
                    }
                    3 => {
                        // Vertex 9 exists, but replacing vertex 3 by the
                        // isolate is only detected by topology reconstruction.
                        incompatible[length - 32..length - 16]
                            .copy_from_slice(&9_u128.to_le_bytes());
                    }
                    _ => {
                        // Canonical empty sink omits the supported triangle.
                        incompatible[length - 72..length - 64]
                            .copy_from_slice(&0_u64.to_le_bytes());
                        incompatible.truncate(length - 64);
                    }
                }
                // Deliberately valid outer authentication and Chronicle cut:
                // the inner proof must reject these semantically false bytes.
                let container = encode_checkpoint_container(
                    &db.keys,
                    CheckpointKind::RippleTriangles,
                    watermark,
                    chain_hash,
                    &incompatible,
                )
                .unwrap();
                write_checkpoint_atomic(&commit, &vfs, &vfs.database_dir(), &paths, &container)
                    .await
                    .unwrap();
                let snapshot = Arc::clone(&db.snapshot);
                let window = db.delta_index().unwrap().clone();
                let registrations = db.standing_queries.len();
                assert!(restore(&mut db, &commit, &query, no_scan).await.is_err());
                assert_eq!(db.standing_queries.len(), registrations);
                assert!(Arc::ptr_eq(&snapshot, &db.snapshot));
                assert_eq!(db.delta_index().unwrap(), &window);
                let (rebuilt, outcome) = restore(&mut db, &commit, &query, policy()).await.unwrap();
                assert_eq!(
                    outcome,
                    DerivedCheckpointOutcome::RebuiltFromChronicle {
                        reason: DerivedRebuildReason::CorruptOrIncompatible,
                    }
                );
                assert_eq!(
                    db.standing_triangles(&query, &rebuilt).unwrap().rows(),
                    db.standing_triangles(&query, &original).unwrap().rows(),
                );
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn triangle_save_ceiling_and_cumulative_replay_refusals_preserve_the_saved_and_live_state() {
    let ((), report) = run_async_under_lab(0xc198_0021, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        let vfs = MemVfs::new().unwrap();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        db.write(&commit, seed()).await.unwrap();
        let original = db
            .register_standing_triangles(&query, RelationId(1), TriangleQuantifier::All, policy())
            .unwrap();
        let before = db
            .export_standing_triangles_checkpoint(&query, &original, usize::MAX)
            .unwrap();
        let limit = before.1.len();
        assert!(matches!(
            db.save_standing_triangles_checkpoint_bounded(
                &commit,
                &query,
                &original,
                "triangles",
                0
            )
            .await,
            Err(DerivedCheckpointError::Extent(
                ExtentError::PlaintextTooLarge { .. }
            ))
        ));
        assert!(
            vfs.metadata(&vfs.database_dir().join("derived"))
                .await
                .is_err()
        );
        assert_eq!(
            db.save_standing_triangles_checkpoint_bounded(
                &commit,
                &query,
                &original,
                "triangles",
                limit
            )
            .await
            .unwrap(),
            before.0,
        );
        let path = vfs
            .database_dir()
            .join(db.standing_triangles_checkpoint_relative_path("triangles"));
        let saved = vfs.read(&path).await.unwrap();
        for ceiling in [0, limit - 1] {
            assert!(matches!(
                db.save_standing_triangles_checkpoint_bounded(&commit, &query, &original, "triangles", ceiling).await,
                Err(DerivedCheckpointError::Extent(ExtentError::PlaintextTooLarge { limit, observed }))
                if limit == ceiling as u64 && observed > limit
            ));
            assert_eq!(vfs.read(&path).await.unwrap(), saved);
        }
        assert_eq!(
            db.export_standing_triangles_checkpoint(&query, &original, limit)
                .unwrap(),
            before
        );
        let mut second = WriteBatch::new(RelationId(1));
        second.delete_edge(EId(1));
        db.write(&commit, second).await.unwrap();
        let mut third = WriteBatch::new(RelationId(1));
        third.add_edge(EId(5), VId(1), VId(2), vec![]);
        db.write(&commit, third).await.unwrap();
        let no_scan = GqlQueryPolicy::new(0, 100, 1_000_000, 1_000_000);
        let (restored, outcome) = restore(&mut db, &commit, &query, no_scan).await.unwrap();
        assert!(matches!(
            outcome,
            DerivedCheckpointOutcome::CatchUp {
                commits_replayed: 2,
                ..
            }
        ));
        let used = *db
            .standing_triangles(&query, &restored)
            .unwrap()
            .last_maintenance();
        assert!(used.work_units > 0 && used.scratch_entries > 0);
        let snapshot = Arc::clone(&db.snapshot);
        let window = db.delta_index().unwrap().clone();
        let registrations = db.standing_queries.len();
        let live = db
            .export_standing_triangles_checkpoint(&query, &original, usize::MAX)
            .unwrap();
        for (tight, expected) in [
            (
                GqlQueryPolicy::new(0, 100, used.work_units - 1, used.scratch_entries),
                StandingQueryFailure::WorkBudget,
            ),
            (
                GqlQueryPolicy::new(0, 100, used.work_units, used.scratch_entries - 1),
                StandingQueryFailure::ScratchBudget,
            ),
            (
                GqlQueryPolicy::new(0, 1, used.work_units, used.scratch_entries),
                StandingQueryFailure::ResultBudget,
            ),
        ] {
            assert!(matches!(
                restore(&mut db, &commit, &query, tight).await,
                Err(DerivedCheckpointError::Standing(StandingQueryError::Maintenance(failure))) if failure == expected
            ));
            assert_eq!(db.standing_queries.len(), registrations);
            assert!(Arc::ptr_eq(&snapshot, &db.snapshot));
            assert_eq!(db.delta_index().unwrap(), &window);
            assert_eq!(vfs.read(&path).await.unwrap(), saved);
            assert_eq!(
                db.export_standing_triangles_checkpoint(&query, &original, usize::MAX)
                    .unwrap(),
                live
            );
        }
        let (exact, _) = restore(
            &mut db,
            &commit,
            &query,
            GqlQueryPolicy::new(0, 100, used.work_units, used.scratch_entries),
        )
        .await
        .unwrap();
        assert_eq!(
            db.standing_triangles(&query, &exact).unwrap().rows(),
            db.standing_triangles(&query, &original).unwrap().rows(),
        );
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn native_triangle_count_save_admission_preserves_the_named_checkpoint_and_live_rows() {
    let ((), report) = run_async_under_lab(0xc198_0022, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        for clustering in [false, true] {
            let vfs = MemVfs::new().unwrap();
            let mut db =
                Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                    .await
                    .unwrap();
            db.write(&commit, seed()).await.unwrap();
            let original = if clustering {
                db.register_standing_clustering_coefficients(&query, None, policy())
            } else {
                db.register_standing_triangle_counts(&query, None, policy())
            }
            .unwrap();
            let before = db
                .export_standing_triangle_counts_checkpoint(&query, &original, usize::MAX)
                .unwrap();
            let before_rows = db.standing_native_bag(&query, &original, policy()).unwrap();
            let limit = before.1.len();
            assert!(limit > 0);
            assert!(matches!(
                db.save_standing_triangle_counts_checkpoint_bounded(
                    &commit,
                    &query,
                    &original,
                    "per-vertex",
                    0,
                )
                .await,
                Err(DerivedCheckpointError::Extent(
                    ExtentError::PlaintextTooLarge { .. }
                ))
            ));
            assert!(
                vfs.metadata(&vfs.database_dir().join("derived"))
                    .await
                    .is_err()
            );
            assert_eq!(
                db.save_standing_triangle_counts_checkpoint_bounded(
                    &commit,
                    &query,
                    &original,
                    "per-vertex",
                    limit,
                )
                .await
                .unwrap(),
                before.0,
            );
            let path = vfs
                .database_dir()
                .join(db.standing_triangle_counts_checkpoint_relative_path("per-vertex"));
            let saved = vfs.read(&path).await.unwrap();
            for ceiling in [0, limit - 1] {
                assert!(matches!(
                    db.save_standing_triangle_counts_checkpoint_bounded(
                        &commit, &query, &original, "per-vertex", ceiling,
                    )
                    .await,
                    Err(DerivedCheckpointError::Extent(
                        ExtentError::PlaintextTooLarge { limit, observed }
                    )) if limit == ceiling as u64 && observed > limit
                ));
                assert_eq!(vfs.read(&path).await.unwrap(), saved);
                assert_eq!(
                    db.standing_native_bag(&query, &original, policy()).unwrap(),
                    before_rows,
                );
                assert_eq!(
                    db.export_standing_triangle_counts_checkpoint(&query, &original, limit)
                        .unwrap(),
                    before,
                );
            }
            let no_scan = GqlQueryPolicy::new(0, 100, 1_000_000, 1_000_000);
            let (restored, outcome) = if clustering {
                db.load_or_rebuild_standing_clustering_coefficients_checkpoint(
                    &commit,
                    &query,
                    "per-vertex",
                    None,
                    no_scan,
                )
                .await
            } else {
                db.load_or_rebuild_standing_triangle_counts_checkpoint(
                    &commit,
                    &query,
                    "per-vertex",
                    None,
                    no_scan,
                )
                .await
            }
            .unwrap();
            assert!(matches!(
                outcome,
                DerivedCheckpointOutcome::CatchUp {
                    commits_replayed: 0,
                    ..
                }
            ));
            assert_eq!(
                db.standing_native_bag(&query, &restored, policy()).unwrap(),
                before_rows,
            );
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
