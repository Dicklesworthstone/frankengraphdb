//! Direct component checkpoint refusal and authenticated-identity laws.

use super::*;
use crate::{MemVfs, WriteBatch};
use asupersync::lab::run_async_under_lab;
use fgdb_types::{DatabaseSecurityNamespaceId, EId, PurposeContexts, VId};
use std::sync::Arc;

fn keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0xc4; 32],
        DatabaseSecurityNamespaceId([0xc5; 32]),
        [0xc6; 32],
    )
}

fn policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(100, 100, 1_000_000, 1_000_000)
}

async fn restore(
    database: &mut Database<MemVfs>,
    commit: &CommitCx,
    query: &QueryCx,
    strong: bool,
    policy: GqlQueryPolicy,
) -> Result<(StandingQueryHandle, DerivedCheckpointOutcome), DerivedCheckpointError> {
    if strong {
        database
            .load_or_rebuild_standing_strong_components_checkpoint(
                commit,
                query,
                "components",
                RelationId(1),
                policy,
            )
            .await
    } else {
        database
            .load_or_rebuild_standing_components_checkpoint(
                commit,
                query,
                "components",
                RelationId(1),
                policy,
            )
            .await
    }
}

#[test]
fn embedded_marker_template_and_membership_are_verified_before_publication() {
    let ((), report) = run_async_under_lab(0xc198_0010, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        for strong in [false, true] {
            let vfs = MemVfs::new().unwrap();
            let mut db =
                Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                    .await
                    .unwrap();
            let mut seed = WriteBatch::new(RelationId(1));
            for vertex in [1, 2, 9] {
                seed.create_vertex(VId(vertex), vec![], vec![]);
            }
            seed.add_edge(EId(1), VId(1), VId(2), vec![]);
            db.write(&commit, seed).await.unwrap();
            let original = if strong {
                db.register_standing_strong_components(&query, RelationId(1), policy())
            } else {
                db.register_standing_components(&query, RelationId(1), policy())
            }
            .unwrap();
            let (watermark, payload) = db
                .export_standing_components_checkpoint(&query, &original, usize::MAX)
                .unwrap();
            let chain_hash = chain_commitment_at(db.coordinator.chain(), watermark).unwrap();
            let paths = checkpoint_paths(
                &vfs.database_dir(),
                &db.keys,
                CheckpointKind::RippleComponents,
                "components",
            );
            assert_eq!(&payload[..4], b"FGCC");
            assert_eq!(payload[48], 1);
            let no_scan = GqlQueryPolicy::new(0, 100, 1_000_000, 1_000_000);
            for with_suffix in [false, true] {
                if with_suffix {
                    let mut suffix = WriteBatch::new(RelationId(1));
                    suffix.add_edge(EId(2), VId(2), VId(1), vec![]);
                    db.write(&commit, suffix).await.unwrap();
                }
                for corruption in 0..3 {
                    let mut incompatible = payload.clone();
                    match corruption {
                        0 => incompatible[57] ^= 0x80, // Exact embedded marker OID.
                        1 => incompatible[89] ^= 0x80, // Template identity.
                        _ => {
                            // A plausible but false label: vertex 9 is an
                            // isolate, and vertex 1 exists and is smaller.
                            let last_root = incompatible.len() - 16;
                            incompatible[last_root..].copy_from_slice(&1_u128.to_le_bytes());
                        }
                    }
                    // Re-authenticate the outer container, so the inner
                    // identity/membership check must detect each corruption.
                    let container = encode_checkpoint_container(
                        &db.keys,
                        CheckpointKind::RippleComponents,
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
                    assert!(
                        restore(&mut db, &commit, &query, strong, no_scan)
                            .await
                            .is_err()
                    );
                    assert_eq!(db.standing_queries.len(), registrations);
                    assert!(Arc::ptr_eq(&snapshot, &db.snapshot));
                    assert_eq!(db.delta_index().unwrap(), &window);
                    let (rebuilt, outcome) = restore(&mut db, &commit, &query, strong, policy())
                        .await
                        .unwrap();
                    assert_eq!(
                        outcome,
                        DerivedCheckpointOutcome::RebuiltFromChronicle {
                            reason: DerivedRebuildReason::CorruptOrIncompatible,
                        }
                    );
                    assert_eq!(
                        db.standing_components(&query, &rebuilt).unwrap().rows(),
                        db.standing_components(&query, &original).unwrap().rows(),
                    );
                }
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn core_checkpoint_rejects_authenticated_false_values_and_embedded_anchors() {
    let ((), report) = run_async_under_lab(0xc198_0015, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        let vfs = MemVfs::new().unwrap();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        let mut seed = WriteBatch::new(RelationId(1));
        for vertex in [1, 2, 3, 9] {
            seed.create_vertex(VId(vertex), vec![], vec![]);
        }
        seed.add_edge(EId(1), VId(1), VId(2), vec![]);
        seed.add_edge(EId(2), VId(2), VId(3), vec![]);
        seed.add_edge(EId(3), VId(3), VId(1), vec![]);
        db.write(&commit, seed).await.unwrap();
        let original = db
            .register_standing_core_numbers(&query, RelationId(1), policy())
            .unwrap();
        let (watermark, payload) = db
            .export_standing_core_numbers_checkpoint(&query, &original, usize::MAX)
            .unwrap();
        let chain_hash = chain_commitment_at(db.coordinator.chain(), watermark).unwrap();
        let paths = checkpoint_paths(
            &vfs.database_dir(),
            &db.keys,
            CheckpointKind::RippleCoreNumbers,
            "cores",
        );
        assert_eq!(&payload[..4], b"FGKC");
        assert_eq!(payload[48], 1);
        let no_scan = GqlQueryPolicy::new(0, 100, 1_000_000, 1_000_000);
        for with_suffix in [false, true] {
            if with_suffix {
                let mut suffix = WriteBatch::new(RelationId(1));
                suffix.delete_edge(EId(3));
                db.write(&commit, suffix).await.unwrap();
            }
            for corruption in 0..3 {
                let mut incompatible = payload.clone();
                match corruption {
                    0 => incompatible[57] ^= 0x80,
                    1 => incompatible[89] ^= 0x80,
                    _ => {
                        // Core 1 is structurally legal for this population,
                        // but the saved vertex 9 is an isolate. Only replaying
                        // the saved topology can detect this false value.
                        let last_core = incompatible.len() - 8;
                        incompatible[last_core..].copy_from_slice(&1_u64.to_le_bytes());
                    }
                }
                // Reauthenticate the container: the inner marker, template or
                // value proof must reject it even when AEAD and the chain cut
                // are valid, both at the exact head and before suffix replay.
                let container = encode_checkpoint_container(
                    &db.keys,
                    CheckpointKind::RippleCoreNumbers,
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
                assert!(
                    db.load_or_rebuild_standing_core_numbers_checkpoint(
                        &commit,
                        &query,
                        "cores",
                        RelationId(1),
                        no_scan,
                    )
                    .await
                    .is_err()
                );
                assert_eq!(db.standing_queries.len(), registrations);
                assert!(Arc::ptr_eq(&snapshot, &db.snapshot));
                assert_eq!(db.delta_index().unwrap(), &window);
                let (rebuilt, outcome) = db
                    .load_or_rebuild_standing_core_numbers_checkpoint(
                        &commit,
                        &query,
                        "cores",
                        RelationId(1),
                        policy(),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    outcome,
                    DerivedCheckpointOutcome::RebuiltFromChronicle {
                        reason: DerivedRebuildReason::CorruptOrIncompatible,
                    }
                );
                assert_eq!(
                    db.standing_core_numbers(&query, &rebuilt).unwrap().rows(),
                    db.standing_core_numbers(&query, &original).unwrap().rows(),
                );
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn core_checkpoint_at_origin_remains_live_through_the_first_commit() {
    let ((), report) = run_async_under_lab(0xc198_0016, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        let vfs = MemVfs::new().unwrap();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        let original = db
            .register_standing_core_numbers(&query, RelationId(1), policy())
            .unwrap();
        assert_eq!(
            db.save_standing_core_numbers_checkpoint(&commit, &query, &original, "empty")
                .await
                .unwrap(),
            CommitSeq::ORIGIN,
        );
        drop(db);
        let mut db = Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        let no_scan = GqlQueryPolicy::new(0, 100, 1_000_000, 1_000_000);
        let (restored, outcome) = db
            .load_or_rebuild_standing_core_numbers_checkpoint(
                &commit,
                &query,
                "empty",
                RelationId(1),
                no_scan,
            )
            .await
            .unwrap();
        assert!(matches!(
            outcome,
            DerivedCheckpointOutcome::CatchUp {
                watermark_seq: CommitSeq::ORIGIN,
                head_seq: CommitSeq::ORIGIN,
                commits_replayed: 0,
                ..
            }
        ));
        assert!(
            db.standing_core_numbers(&query, &restored)
                .unwrap()
                .rows()
                .is_empty()
        );
        let mut seed = WriteBatch::new(RelationId(1));
        for vertex in [1, 2, 9] {
            seed.create_vertex(VId(vertex), vec![], vec![]);
        }
        seed.add_edge(EId(1), VId(1), VId(2), vec![]);
        db.write(&commit, seed).await.unwrap();
        for (vertex, expected) in [(1, 1), (2, 1), (9, 0)] {
            assert_eq!(
                db.standing_core_number(&query, &restored, VId(vertex))
                    .unwrap(),
                Some(expected),
            );
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn save_ceiling_and_cumulative_restore_refusals_preserve_live_and_published_state() {
    let ((), report) = run_async_under_lab(0xc198_0011, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        for strong in [false, true] {
            let vfs = MemVfs::new().unwrap();
            let mut db =
                Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                    .await
                    .unwrap();
            let mut seed = WriteBatch::new(RelationId(1));
            for vertex in [1, 2, 9] {
                seed.create_vertex(VId(vertex), vec![], vec![]);
            }
            seed.add_edge(EId(1), VId(1), VId(2), vec![]);
            db.write(&commit, seed).await.unwrap();
            let original = if strong {
                db.register_standing_strong_components(&query, RelationId(1), policy())
            } else {
                db.register_standing_components(&query, RelationId(1), policy())
            }
            .unwrap();
            let original_payload = db
                .export_standing_components_checkpoint(&query, &original, usize::MAX)
                .unwrap();
            let limit = original_payload.1.len();
            assert!(matches!(
                db.save_standing_components_checkpoint_bounded(
                    &commit,
                    &query,
                    &original,
                    "components",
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
                db.save_standing_components_checkpoint_bounded(
                    &commit,
                    &query,
                    &original,
                    "components",
                    limit,
                )
                .await
                .unwrap(),
                original_payload.0,
            );
            let path = vfs
                .database_dir()
                .join(db.standing_components_checkpoint_relative_path("components"));
            let ReadOutcome::Present(before) =
                read_checkpoint_optional(&commit, &vfs, &path, checkpoint_encoded_limit(&db.keys))
                    .await
                    .unwrap()
            else {
                panic!("exact-bound save did not publish its checkpoint")
            };
            for ceiling in [0, limit - 1] {
                assert!(matches!(
                    db.save_standing_components_checkpoint_bounded(
                        &commit, &query, &original, "components", ceiling,
                    ).await,
                    Err(DerivedCheckpointError::Extent(
                        ExtentError::PlaintextTooLarge { limit, observed }
                    )) if limit == ceiling as u64 && observed > limit
                ));
            }
            let ReadOutcome::Present(after) =
                read_checkpoint_optional(&commit, &vfs, &path, checkpoint_encoded_limit(&db.keys))
                    .await
                    .unwrap()
            else {
                panic!("refused save removed the published checkpoint")
            };
            assert_eq!(after, before);
            assert_eq!(
                db.export_standing_components_checkpoint(&query, &original, limit)
                    .unwrap(),
                original_payload,
            );

            let mut suffix = WriteBatch::new(RelationId(1));
            suffix.add_edge(EId(2), VId(2), VId(1), vec![]);
            db.write(&commit, suffix).await.unwrap();
            let mut last = WriteBatch::new(RelationId(1));
            last.delete_vertex(VId(9));
            db.write(&commit, last).await.unwrap();
            let no_scan = GqlQueryPolicy::new(0, 100, 1_000_000, 1_000_000);
            let (restored, outcome) = restore(&mut db, &commit, &query, strong, no_scan)
                .await
                .unwrap();
            assert!(matches!(
                outcome,
                DerivedCheckpointOutcome::CatchUp {
                    commits_replayed: 2,
                    ..
                }
            ));
            let used = *db
                .standing_components(&query, &restored)
                .unwrap()
                .last_maintenance();
            let snapshot = Arc::clone(&db.snapshot);
            let window = db.delta_index().unwrap().clone();
            let registrations = db.standing_queries.len();
            let live = db
                .export_standing_components_checkpoint(&query, &original, usize::MAX)
                .unwrap();
            for tight in [
                GqlQueryPolicy::new(0, 100, used.work_units - 1, used.scratch_entries),
                GqlQueryPolicy::new(0, 100, used.work_units, used.scratch_entries - 1),
                GqlQueryPolicy::new(0, 1, used.work_units, used.scratch_entries),
            ] {
                assert!(matches!(
                    restore(&mut db, &commit, &query, strong, tight).await,
                    Err(DerivedCheckpointError::Standing(
                        StandingQueryError::Maintenance(_)
                    ))
                ));
                assert_eq!(db.standing_queries.len(), registrations);
                assert!(Arc::ptr_eq(&snapshot, &db.snapshot));
                assert_eq!(db.delta_index().unwrap(), &window);
                assert_eq!(
                    db.export_standing_components_checkpoint(&query, &original, usize::MAX)
                        .unwrap(),
                    live,
                );
            }
            let (exact, _) = restore(
                &mut db,
                &commit,
                &query,
                strong,
                GqlQueryPolicy::new(0, 100, used.work_units, used.scratch_entries),
            )
            .await
            .unwrap();
            assert_eq!(
                db.standing_components(&query, &exact).unwrap().rows(),
                db.standing_components(&query, &original).unwrap().rows(),
            );
            assert!(
                db.standing_component_delta(&query, &exact)
                    .unwrap()
                    .is_none()
            );
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
