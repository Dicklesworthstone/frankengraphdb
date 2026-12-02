//! Real committed writes and independently recomputed unordered triangle bags.
//! No test graph substitutes for the database/Chronicle/Strata maintenance path.

use asupersync::fs::Vfs;
use asupersync::lab::run_async_under_lab;
use fgdb::{
    Database, DatabaseKeys, DerivedCheckpointOutcome, DerivedRebuildReason, MemVfs,
    StandingQueryError, StandingQueryFailure, StandingQueryHandle, WriteBatch,
};
use fgdb_delta_types::zset::triangles::TriangleQuantifier;
use fgdb_delta_types::{PropertyKeyId, RelationId};
use fgdb_gql::GqlQueryPolicy;
use fgdb_types::{
    CanonicalScalar, CommitSeq, DatabaseSecurityNamespaceId, EId, PurposeContexts, QueryCx, VId,
};
use std::collections::BTreeMap;

type Triple = (VId, VId, VId);
const R: RelationId = RelationId(1);
const S: RelationId = RelationId(2);
fn keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0xd1; 32],
        DatabaseSecurityNamespaceId([0xd2; 32]),
        [0xd3; 32],
    )
}
fn policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(100_000, 100_000, 10_000_000, 10_000_000)
}
fn bounded(rows: u64) -> GqlQueryPolicy {
    GqlQueryPolicy::new(100_000, rows, 10_000_000, 10_000_000)
}

fn oracle(
    db: &Database<MemVfs>,
    relation: Option<RelationId>,
    quantifier: TriangleQuantifier,
) -> BTreeMap<Triple, i128> {
    let mut edges = BTreeMap::new();
    for row in db.edges().unwrap() {
        let e = row.entry;
        if relation.is_some_and(|selected| e.relation != selected) {
            continue;
        }
        let pair = if e.src < e.dst {
            (e.src, e.dst)
        } else {
            (e.dst, e.src)
        };
        *edges.entry(pair).or_insert(0i128) += 1;
    }
    let mut vertices: Vec<_> = db
        .vertices()
        .unwrap()
        .into_iter()
        .map(|row| row.vid)
        .collect();
    vertices.sort();
    let mut out = BTreeMap::new();
    for (i, &a) in vertices.iter().enumerate() {
        for (j, &b) in vertices.iter().enumerate().skip(i + 1) {
            for &c in vertices.iter().skip(j + 1) {
                let count = edges.get(&(a, b)).copied().unwrap_or(0)
                    * edges.get(&(a, c)).copied().unwrap_or(0)
                    * edges.get(&(b, c)).copied().unwrap_or(0);
                if count != 0 {
                    out.insert(
                        (a, b, c),
                        if quantifier == TriangleQuantifier::All {
                            count
                        } else {
                            1
                        },
                    );
                }
            }
        }
    }
    out
}
fn check(
    db: &Database<MemVfs>,
    cx: &QueryCx,
    handle: &StandingQueryHandle,
    relation: impl Into<Option<RelationId>>,
    quantifier: TriangleQuantifier,
) {
    let expected = oracle(db, relation.into(), quantifier);
    let view = db.standing_triangles(cx, handle).unwrap();
    assert_eq!(view.frontier(), db.frontier().unwrap());
    assert!(view.ordered_rows().is_none());
    let actual: BTreeMap<_, _> = view
        .rows()
        .iter()
        .map(|(key, weight)| {
            assert!(key.0 < key.1 && key.1 < key.2);
            (*key, weight.to_i128().unwrap())
        })
        .collect();
    assert_eq!(actual, expected);
    assert_eq!(
        db.standing_triangle_total(cx, handle).unwrap().to_i128(),
        Some(expected.values().sum::<i128>())
    );
}

#[test]
fn durable_triangles_restore_without_base_scans_then_maintain_exact_bags() {
    let ((), report) = run_async_under_lab(0x7472_6940, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        let no_scan = GqlQueryPolicy::new(0, 100_000, 10_000_000, 10_000_000);
        for relation in [Some(R), Some(S), None] {
            for quantifier in [TriangleQuantifier::Distinct, TriangleQuantifier::All] {
                let vfs = MemVfs::new().unwrap();
                let mut db =
                    Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                        .await
                        .unwrap();
                let wide = 1_u128 << 100;
                let mut seed = WriteBatch::new(R);
                for id in [0, 1, 2, wide] {
                    seed.create_vertex(VId(id), vec![], vec![]);
                }
                for (id, a, b) in [
                    (1, 0, 1),
                    (2, 1, 0),
                    (3, 1, wide),
                    (wide, wide, 0),
                    (5, wide, wide),
                ] {
                    seed.add_edge(EId(id), VId(a), VId(b), vec![]);
                }
                let saved = db.write(&commit, seed).await.unwrap();
                let original = db
                    .register_standing_triangles(&query, relation, quantifier, policy())
                    .unwrap();
                db.save_standing_triangles_checkpoint(&commit, &query, &original, "triangles")
                    .await
                    .unwrap();
                let path = vfs
                    .database_dir()
                    .join(db.standing_triangles_checkpoint_relative_path("triangles"));
                let saved_bytes = vfs.read(&path).await.unwrap();
                drop(db);

                // An unchanged head still verifies the exact embedded anchor.
                let mut db =
                    Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                        .await
                        .unwrap();
                let (restored, outcome) = db
                    .load_or_rebuild_standing_triangles_checkpoint(
                        &commit,
                        &query,
                        "triangles",
                        relation,
                        quantifier,
                        no_scan,
                    )
                    .await
                    .unwrap();
                assert!(matches!(
                    outcome,
                    DerivedCheckpointOutcome::CatchUp {
                        watermark_seq,
                        head_seq,
                        commits_replayed: 0,
                        ..
                    } if watermark_seq == saved && head_seq == saved
                ));
                check(&db, &query, &restored, relation, quantifier);

                // New relation types, opposite orientations and last-support
                // retractions all survive the detached checkpoint replay path.
                let mut second = WriteBatch::new(S);
                second.add_edge(EId(6), VId(0), VId(2), vec![]);
                second.add_edge(EId(7), VId(2), VId(wide), vec![]);
                second.add_edge(EId(8), VId(0), VId(wide), vec![]);
                db.write(&commit, second).await.unwrap();
                let mut third = WriteBatch::new(R);
                third.delete_edge(EId(1));
                third.delete_edge(EId(5));
                let current = db.write(&commit, third).await.unwrap();
                check(&db, &query, &restored, relation, quantifier);
                drop(db);

                let mut db =
                    Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                        .await
                        .unwrap();
                let retained_window = db.delta_index().unwrap().clone();
                let (restored, outcome) = db
                    .load_or_rebuild_standing_triangles_checkpoint(
                        &commit,
                        &query,
                        "triangles",
                        relation,
                        quantifier,
                        no_scan,
                    )
                    .await
                    .unwrap();
                assert!(matches!(
                    outcome,
                    DerivedCheckpointOutcome::CatchUp {
                        watermark_seq,
                        head_seq,
                        commits_replayed: 2,
                        ..
                    } if watermark_seq == saved && head_seq == current
                ));
                assert_eq!(db.delta_index().unwrap(), &retained_window);
                assert_eq!(vfs.read(&path).await.unwrap(), saved_bytes);
                check(&db, &query, &restored, relation, quantifier);
                let mut fourth = WriteBatch::new(R);
                fourth.delete_vertex(VId(wide));
                db.write(&commit, fourth).await.unwrap();
                check(&db, &query, &restored, relation, quantifier);
                assert_eq!(
                    db.standing_triangle_total(&query, &restored)
                        .unwrap()
                        .to_i128(),
                    Some(0)
                );
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn triangle_checkpoint_definition_and_corruption_rebuild_from_authoritative_state() {
    let ((), report) = run_async_under_lab(0x7472_6941, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        let vfs = MemVfs::new().unwrap();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        let mut seed = WriteBatch::new(R);
        for id in 1..=3 {
            seed.create_vertex(VId(id), vec![], vec![]);
        }
        for (id, a, b) in [(1, 1, 2), (2, 2, 1), (3, 2, 3), (4, 3, 1)] {
            seed.add_edge(EId(id), VId(a), VId(b), vec![]);
        }
        db.write(&commit, seed).await.unwrap();
        let original = db
            .register_standing_triangles(&query, R, TriangleQuantifier::All, policy())
            .unwrap();
        db.save_standing_triangles_checkpoint(&commit, &query, &original, "triangles")
            .await
            .unwrap();
        for (relation, quantifier) in [
            (Some(R), TriangleQuantifier::Distinct),
            (Some(S), TriangleQuantifier::All),
            (None, TriangleQuantifier::All),
        ] {
            let (rebuilt, outcome) = db
                .load_or_rebuild_standing_triangles_checkpoint(
                    &commit,
                    &query,
                    "triangles",
                    relation,
                    quantifier,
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
            check(&db, &query, &rebuilt, relation, quantifier);
        }
        let manifest = vfs
            .read(&vfs.database_dir().join("manifest.root"))
            .await
            .unwrap();
        let path = vfs
            .database_dir()
            .join(db.standing_triangles_checkpoint_relative_path("triangles"));
        vfs.write(&path, &[0xff; 200]).await.unwrap();
        drop(db);
        let mut db = Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        let (rebuilt, outcome) = db
            .load_or_rebuild_standing_triangles_checkpoint(
                &commit,
                &query,
                "triangles",
                R,
                TriangleQuantifier::All,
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
        check(&db, &query, &rebuilt, R, TriangleQuantifier::All);
        assert_eq!(
            vfs.read(&vfs.database_dir().join("manifest.root"))
                .await
                .unwrap(),
            manifest
        );
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn ordinary_commits_maintain_mixed_and_single_relation_triangle_bags_and_cascades() {
    let ((), report) = run_async_under_lab(0x7472_6901, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut handles = Vec::new();
        for relation in [Some(R), Some(S), None] {
            for q in [TriangleQuantifier::Distinct, TriangleQuantifier::All] {
                handles.push((
                    db.register_standing_triangles(&cx, relation, q, policy())
                        .unwrap(),
                    relation,
                    q,
                ));
            }
        }
        let reach = db.register_standing_reachability(&cx, R, policy()).unwrap();
        let verify = |db: &Database<MemVfs>| {
            for (handle, relation, q) in &handles {
                check(db, &cx, handle, *relation, *q);
            }
            assert_eq!(
                db.standing_reachability(&cx, &reach).unwrap().frontier(),
                db.frontier().unwrap()
            );
        };
        verify(&db);
        let wide = 1u128 << 100;
        let mut seed = WriteBatch::new(R);
        for id in [0, 1, 2, 3, wide] {
            seed.create_vertex(VId(id), vec![], vec![]);
        }
        db.write(&commit, seed).await.unwrap();
        let mut a = WriteBatch::new(R);
        for (id, from, to) in [(1, 0, 1), (2, 1, 0), (3, 1, wide), (4, wide, 0), (5, 2, 2)] {
            a.add_edge(EId(id), VId(from), VId(to), vec![]);
        }
        let mut b = WriteBatch::new(S);
        for (id, from, to) in [
            (10, 0, 2),
            (11, 2, 3),
            (12, 3, 0),
            (13, 1, 2),
            (14, wide, 1),
        ] {
            b.add_edge(EId(id), VId(from), VId(to), vec![]);
        }
        db.write_atomic(&commit, vec![b, a]).await.unwrap();
        verify(&db);
        assert_eq!(
            db.standing_triangle_total(&cx, &handles[1].0)
                .unwrap()
                .to_i128(),
            Some(2)
        );
        // One mixed-type triangle, one R triangle with cross-type parallel
        // choices, and one pure S triangle. The two views count 2 + 4 + 1
        // edge choices versus three distinct triples.
        assert_eq!(
            db.standing_triangle_total(&cx, &handles[4].0)
                .unwrap()
                .to_i128(),
            Some(3)
        );
        assert_eq!(
            db.standing_triangle_total(&cx, &handles[5].0)
                .unwrap()
                .to_i128(),
            Some(7)
        );
        let late = db
            .register_standing_triangles(&cx, None, TriangleQuantifier::All, policy())
            .unwrap();
        check(&db, &cx, &late, None, TriangleQuantifier::All);
        let mut mixed = WriteBatch::new(R);
        mixed.delete_edge(EId(1));
        mixed.add_edge(EId(6), VId(wide), VId(1), vec![]);
        mixed.add_edge(EId(7), VId(0), VId(wide), vec![]);
        db.write(&commit, mixed).await.unwrap();
        verify(&db);
        assert_eq!(
            db.standing_triangle_total(&cx, &handles[1].0)
                .unwrap()
                .to_i128(),
            Some(4)
        );
        // A relation type first seen after both registrations supplies an
        // additional edge choice on an existing unordered side.
        let mut fresh = WriteBatch::new(RelationId(99));
        fresh.add_edge(EId(90), VId(1), VId(0), vec![]);
        db.write(&commit, fresh).await.unwrap();
        verify(&db);
        check(&db, &cx, &late, None, TriangleQuantifier::All);
        assert_eq!(
            db.standing_triangle_total(&cx, &late).unwrap().to_i128(),
            Some(15)
        );
        db.rebuild_standing_query(&cx, &late, policy()).unwrap();
        check(&db, &cx, &late, None, TriangleQuantifier::All);
        let mut property = WriteBatch::new(R);
        property.set_vertex_property(VId(0), PropertyKeyId(1), Some(CanonicalScalar::Int(42)));
        db.write(&commit, property).await.unwrap();
        verify(&db);
        let basis = db.frontier().unwrap();
        let mut invalid = WriteBatch::new(R);
        invalid.add_edge(EId(99), VId(999), VId(0), vec![]);
        assert!(db.write(&commit, invalid).await.is_err());
        assert_eq!(db.frontier().unwrap(), basis);
        verify(&db);
        let mut cascade = WriteBatch::new(S);
        cascade.delete_vertex(VId(0));
        db.write(&commit, cascade).await.unwrap();
        verify(&db);
        for (handle, _, _) in &handles {
            assert!(
                db.standing_triangles(&cx, handle)
                    .unwrap()
                    .rows()
                    .is_empty()
            );
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn all_occurrences_are_bounded_and_failed_views_rebuild_from_current_not_historical_state() {
    let ((), report) = run_async_under_lab(0x7472_6902, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(R);
        for id in 1..=3 {
            seed.create_vertex(VId(id), vec![], vec![]);
        }
        for (id, a, b) in [(1, 1, 2), (2, 2, 3), (3, 3, 1)] {
            seed.add_edge(EId(id), VId(a), VId(b), vec![]);
        }
        let basis = db.write(&commit, seed).await.unwrap();
        let all = db
            .register_standing_triangles(&cx, R, TriangleQuantifier::All, bounded(2))
            .unwrap();
        let distinct = db
            .register_standing_triangles(&cx, R, TriangleQuantifier::Distinct, bounded(1))
            .unwrap();
        let mut more = WriteBatch::new(R);
        more.add_edge(EId(4), VId(2), VId(1), vec![]);
        more.add_edge(EId(5), VId(3), VId(2), vec![]);
        let accepted = db.write(&commit, more).await.unwrap();
        assert!(accepted > basis);
        assert_eq!(
            oracle(&db, Some(R), TriangleQuantifier::All)
                .values()
                .sum::<i128>(),
            4
        );
        assert!(
            matches!(db.standing_triangles(&cx, &all), Err(StandingQueryError::Unavailable {
            frontier, reason: StandingQueryFailure::ResultBudget }) if frontier == basis)
        );
        assert!(matches!(
            db.standing_triangle_total(&cx, &all),
            Err(StandingQueryError::Unavailable { .. })
        ));
        check(&db, &cx, &distinct, R, TriangleQuantifier::Distinct);
        assert!(matches!(
            db.rebuild_standing_query(&cx, &all, bounded(2)),
            Err(StandingQueryError::Maintenance(
                StandingQueryFailure::ResultBudget
            ))
        ));
        let mut less = WriteBatch::new(R);
        less.delete_edge(EId(4));
        less.delete_edge(EId(5));
        let current = db.write(&commit, less).await.unwrap();
        assert!(
            matches!(db.standing_triangles(&cx, &all), Err(StandingQueryError::Unavailable {
            frontier, .. }) if frontier == basis)
        );
        assert_eq!(
            db.rebuild_standing_query(&cx, &all, bounded(1)).unwrap(),
            current
        );
        check(&db, &cx, &all, R, TriangleQuantifier::All);
        let late = db
            .register_standing_triangles(&cx, R, TriangleQuantifier::All, bounded(1))
            .unwrap();
        check(&db, &cx, &late, R, TriangleQuantifier::All);
        assert_eq!(
            db.standing_triangles(&cx, &late)
                .unwrap()
                .last_maintenance()
                .delta_rows,
            0
        );
        let before = *db.standing_triangles(&cx, &all).unwrap().last_maintenance();
        assert!(matches!(
            db.rebuild_standing_query(&cx, &all, GqlQueryPolicy::new(0, 1, 100_000, 100_000)),
            Err(StandingQueryError::Maintenance(
                StandingQueryFailure::SnapshotBudget
            ))
        ));
        check(&db, &cx, &all, R, TriangleQuantifier::All);
        assert_eq!(
            db.standing_triangles(&cx, &all).unwrap().last_maintenance(),
            &before
        );
        let mut delete = WriteBatch::new(R);
        delete.delete_edge(EId(1));
        db.write(&commit, delete).await.unwrap();
        for handle in [&all, &late] {
            check(&db, &cx, handle, R, TriangleQuantifier::All);
        }
        check(&db, &cx, &distinct, R, TriangleQuantifier::Distinct);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn final_cardinality_swaps_do_not_charge_transient_insertion_prefixes() {
    let ((), report) = run_async_under_lab(0x7472_6903, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(R);
        for id in [1, 2, 3, 9, 10, 11] {
            seed.create_vertex(VId(id), vec![], vec![]);
        }
        for (id, a, b) in [(1, 9, 10), (2, 10, 11), (3, 11, 9)] {
            seed.add_edge(EId(id), VId(a), VId(b), vec![]);
        }
        db.write(&commit, seed).await.unwrap();
        let view = db
            .register_standing_triangles(&cx, R, TriangleQuantifier::All, bounded(1))
            .unwrap();
        let mut change = WriteBatch::new(R);
        change.delete_edge(EId(1));
        for (id, a, b) in [(4, 1, 2), (5, 2, 3), (6, 3, 1)] {
            change.add_edge(EId(id), VId(a), VId(b), vec![]);
        }
        db.write(&commit, change).await.unwrap();
        check(&db, &cx, &view, R, TriangleQuantifier::All);
        assert_eq!(
            db.standing_triangles(&cx, &view)
                .unwrap()
                .rows()
                .iter()
                .next()
                .unwrap()
                .0,
            &(VId(1), VId(2), VId(3))
        );
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn all_four_vertex_simple_graphs_match_independent_recomputation_after_real_commits() {
    let ((), report) = run_async_under_lab(0x7472_6904, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let ids = [0, 1, 2, 1u128 << 100];
        let mut seed = WriteBatch::new(R);
        for id in ids {
            seed.create_vertex(VId(id), vec![], vec![]);
        }
        db.write(&commit, seed).await.unwrap();
        let all = db
            .register_standing_triangles(&cx, R, TriangleQuantifier::All, policy())
            .unwrap();
        let distinct = db
            .register_standing_triangles(&cx, R, TriangleQuantifier::Distinct, policy())
            .unwrap();
        let sides = [(0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)];
        let mut live = [None; 6];
        let mut next = 1u128;
        for mask in 0..64usize {
            let mut change = WriteBatch::new(R);
            let mut changed = false;
            for (bit, (a, b)) in sides.iter().copied().enumerate() {
                let wanted = mask & (1 << bit) != 0;
                if wanted && live[bit].is_none() {
                    let (a, b) = if (mask + bit) % 2 == 0 {
                        (a, b)
                    } else {
                        (b, a)
                    };
                    let eid = EId(next);
                    next += 1;
                    change.add_edge(eid, VId(ids[a]), VId(ids[b]), vec![]);
                    live[bit] = Some(eid);
                    changed = true;
                } else if !wanted && let Some(eid) = live[bit].take() {
                    change.delete_edge(eid);
                    changed = true;
                }
            }
            if changed {
                db.write(&commit, change).await.unwrap();
            }
            check(&db, &cx, &all, R, TriangleQuantifier::All);
            check(&db, &cx, &distinct, R, TriangleQuantifier::Distinct);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn typed_access_and_foreign_handles_refuse_without_disrupting_healthy_views() {
    let ((), report) = run_async_under_lab(0x7472_6905, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let triangle = db
            .register_standing_triangles(&cx, R, TriangleQuantifier::All, policy())
            .unwrap();
        let reach = db.register_standing_reachability(&cx, R, policy()).unwrap();
        assert!(matches!(
            db.standing_query(&cx, &triangle),
            Err(StandingQueryError::Unsupported)
        ));
        assert!(matches!(
            db.standing_rows(&cx, &triangle),
            Err(StandingQueryError::Unsupported)
        ));
        assert!(matches!(
            db.standing_reachability(&cx, &triangle),
            Err(StandingQueryError::Unsupported)
        ));
        assert!(matches!(
            db.standing_triangles(&cx, &reach),
            Err(StandingQueryError::Unsupported)
        ));
        assert!(matches!(
            db.standing_triangle_total(&cx, &reach),
            Err(StandingQueryError::Unsupported)
        ));
        let mut foreign = Database::open_memory(&commit, keys()).await.unwrap();
        assert!(matches!(
            foreign.standing_triangles(&cx, &triangle),
            Err(StandingQueryError::ForeignHandle)
        ));
        assert!(matches!(
            foreign.standing_triangle_total(&cx, &triangle),
            Err(StandingQueryError::ForeignHandle)
        ));
        assert!(matches!(
            foreign.rebuild_standing_query(&cx, &triangle, policy()),
            Err(StandingQueryError::ForeignHandle)
        ));
        assert_eq!(
            db.rebuild_standing_query(&cx, &triangle, policy()).unwrap(),
            CommitSeq::ORIGIN
        );
        check(&db, &cx, &triangle, R, TriangleQuantifier::All);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn live_numeric_topology_follows_catalog_ticks_and_older_prepared_writes() {
    use fgdb::{QueryResult, QueryValue};
    use fgdb_delta_types::LabelId;
    use fgdb_delta_types::catalog::{CatalogSymbol, SymbolCatalog};
    use fgdb_delta_types::zset::components::kcore::CoreProjection;
    use fgdb_gql::algebra::GraphValue;
    use fgdb_gql::{GqlParameters, GraphSymbol, GraphSymbolKind};
    use fgdb_types::CanonicalF64;

    let ((), report) = run_async_under_lab(0x7472_6906, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(R);
        for vertex in 1..=4 {
            seed.create_vertex(VId(vertex), vec![], vec![]);
        }
        for (edge, source, target) in [(1, 1, 2), (2, 2, 3), (3, 1, 3)] {
            seed.add_edge(EId(edge), VId(source), VId(target), vec![]);
        }
        assert_eq!(db.write(&commit, seed).await.unwrap(), CommitSeq(1));
        let quantifier = TriangleQuantifier::Distinct;
        let triangles = db
            .register_standing_triangles(&cx, R, quantifier, policy())
            .unwrap();
        let reachability = db.register_standing_reachability(&cx, R, policy()).unwrap();
        let weak = [Some(R), None].map(|relation| {
            db.register_standing_components(&cx, relation, policy())
                .unwrap()
        });
        let strong = [Some(R), None].map(|relation| {
            db.register_standing_strong_components(&cx, relation, policy())
                .unwrap()
        });
        let cores = [CoreProjection::Undirected, CoreProjection::Directed].map(|projection| {
            db.register_standing_projected_core_numbers(&cx, R, projection, policy())
                .unwrap()
        });
        let mut counted = Vec::new();
        for relation in [Some(R), None] {
            counted.push((
                false,
                db.register_standing_triangle_counts(&cx, relation, policy())
                    .unwrap(),
            ));
            counted.push((
                true,
                db.register_standing_clustering_coefficients(&cx, relation, policy())
                    .unwrap(),
            ));
        }
        let replays: Vec<_> = counted
            .iter()
            .map(|(_, handle)| {
                db.register_standing_replay(&cx, handle, 8, 100, 10_000, policy())
                    .unwrap()
            })
            .collect();
        let params = GqlParameters::new();
        let symbols = |kind, name: &str| match (kind, name) {
            (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(R)),
            _ => None,
        };
        // Distances already consume a selected row parent. Exercise that
        // source and downstream aggregation through the same catalog ticks.
        let distance_text = "CALL fnx.single_source_shortest_path_length(\
            source => 1, relation => 'R', parallel => 'collapse') \
            YIELD vertex,distance RETURN distance,COUNT(*) AS members \
            GROUP BY distance ORDER BY distance LIMIT 8";
        let distances = db
            .register_standing_native(&cx, distance_text, &params, symbols, policy())
            .unwrap();
        let verify = |db: &Database<MemVfs>,
                      at,
                      pairs: &[(u128, u128)],
                      total,
                      fourth_root,
                      expected: &[(u128, u64, i64, f64)]| {
            check(db, &cx, &triangles, R, quantifier);
            assert_eq!(
                db.standing_triangle_total(&cx, &triangles)
                    .unwrap()
                    .to_i128(),
                Some(total)
            );
            let view = db.standing_reachability(&cx, &reachability).unwrap();
            assert_eq!(view.frontier(), at);
            let actual: Vec<_> = view
                .rows()
                .iter()
                .map(|(&(from, to), weight)| {
                    assert_eq!(weight.to_i128(), Some(1));
                    (from.0, to.0)
                })
                .collect();
            assert_eq!(actual, pairs);
            for handle in &weak {
                let view = db.standing_components(&cx, handle).unwrap();
                assert_eq!(view.frontier(), at);
                assert_eq!(view.rows().len(), expected.len());
                for &(vertex, _, _, _) in expected {
                    let representative = if vertex == 4 { fourth_root } else { 1 };
                    assert_eq!(
                        db.standing_component(&cx, handle, VId(vertex)).unwrap(),
                        Some(VId(representative))
                    );
                }
            }
            for handle in &strong {
                let view = db.standing_components(&cx, handle).unwrap();
                assert_eq!(view.frontier(), at);
                assert_eq!(view.rows().len(), expected.len());
                // Every revision of this fixture remains a directed DAG.
                for &(vertex, _, _, _) in expected {
                    assert_eq!(
                        db.standing_component(&cx, handle, VId(vertex)).unwrap(),
                        Some(VId(vertex))
                    );
                }
            }
            for handle in &cores {
                let view = db.standing_core_numbers(&cx, handle).unwrap();
                assert_eq!(view.frontier(), at);
                assert_eq!(view.rows().len(), expected.len());
                for &(vertex, core, _, _) in expected {
                    assert_eq!(
                        db.standing_core_number(&cx, handle, VId(vertex)).unwrap(),
                        Some(core)
                    );
                }
            }
            for (clustering, handle) in &counted {
                let (frontier, rows) = db.standing_native_bag(&cx, handle, policy()).unwrap();
                assert_eq!(frontier, at);
                let actual: BTreeMap<_, _> = rows
                    .iter()
                    .map(|(row, weight)| {
                        assert_eq!(weight.to_i128(), Some(1));
                        let [
                            QueryValue::Value(GraphValue::Vertex(vertex)),
                            QueryValue::Value(GraphValue::Scalar(value)),
                        ] = row.as_slice()
                        else {
                            panic!("numeric topology row: {row:?}");
                        };
                        (*vertex, value.clone())
                    })
                    .collect();
                let expected: BTreeMap<_, _> = expected
                    .iter()
                    .map(|&(vertex, _, count, score)| {
                        let value = if *clustering {
                            CanonicalScalar::Float(CanonicalF64::new(score))
                        } else {
                            CanonicalScalar::Int(count)
                        };
                        (VId(vertex), value)
                    })
                    .collect();
                assert_eq!(actual, expected);
            }
            let QueryResult::Rows { mut rows, .. } = db
                .query(&cx, distance_text, &params, symbols, policy())
                .unwrap()
            else {
                panic!("distance aggregate rows");
            };
            rows.sort();
            let (frontier, maintained) = db.standing_native_bag(&cx, &distances, policy()).unwrap();
            assert_eq!(frontier, at);
            let actual: Vec<_> = maintained
                .iter()
                .map(|(row, weight)| {
                    assert_eq!(weight.to_i128(), Some(1));
                    row.clone()
                })
                .collect();
            assert_eq!(actual, rows);
            for replay in &replays {
                assert_eq!(db.standing_replay_window(&cx, replay).unwrap().frontier, at);
            }
        };
        let initial = [(1, 2), (1, 3), (2, 3)];
        let expanded = [(1, 2), (1, 3), (1, 4), (2, 3), (2, 4), (3, 4)];
        let initial_values = [
            (1, 2, 1, 1.0),
            (2, 2, 1, 1.0),
            (3, 2, 1, 1.0),
            (4, 0, 0, 0.0),
        ];
        verify(&db, CommitSeq(1), &initial, 1, 4, &initial_values);

        let mut old = WriteBatch::new(R);
        old.add_edge(EId(4), VId(3), VId(4), vec![]);
        let old = db.prepare_write(old).unwrap();
        let mut catalog = SymbolCatalog::default();
        catalog
            .bind_all([("Added", CatalogSymbol::Label(LabelId(1)))])
            .unwrap();
        db.register_symbols(&commit, &catalog).await.unwrap();
        verify(&db, CommitSeq(2), &initial, 1, 4, &initial_values);
        for replay in &replays {
            let tick = db
                .standing_replay_next(&cx, replay, CommitSeq(1), policy())
                .unwrap()
                .unwrap();
            assert_eq!(tick.frontier(), CommitSeq(2));
            assert!(tick.rows().is_empty());
        }

        assert_eq!(
            db.commit_prepared(&commit, old).await.unwrap(),
            CommitSeq(3)
        );
        verify(
            &db,
            CommitSeq(3),
            &expanded,
            1,
            1,
            &[
                (1, 2, 1, 1.0),
                (2, 2, 1, 1.0),
                (3, 2, 1, 1.0 / 3.0),
                (4, 1, 0, 0.0),
            ],
        );
        let mut current = WriteBatch::new(R);
        current.add_edge(EId(5), VId(1), VId(4), vec![]);
        assert_eq!(db.write(&commit, current).await.unwrap(), CommitSeq(4));
        let current_values = [
            (1, 2, 2, 2.0 / 3.0),
            (2, 2, 1, 1.0),
            (3, 2, 2, 2.0 / 3.0),
            (4, 2, 1, 1.0),
        ];
        verify(&db, CommitSeq(4), &expanded, 2, 1, &current_values);

        let mut floors = SymbolCatalog::default();
        floors.reserve_through(CatalogSymbol::Property(PropertyKeyId(99)));
        assert_eq!(
            db.register_symbols(&commit, &floors).await.unwrap(),
            CommitSeq(5)
        );
        verify(&db, CommitSeq(5), &expanded, 2, 1, &current_values);
        for replay in &replays {
            let tick = db
                .standing_replay_next(&cx, replay, CommitSeq(4), policy())
                .unwrap()
                .unwrap();
            assert_eq!(tick.frontier(), CommitSeq(5));
            assert!(tick.rows().is_empty());
        }
        // A later cross-relation cascade proves the source's retained edge
        // identities and vertex lifetimes still agree after both epoch shifts.
        let mut delete = WriteBatch::new(S);
        delete.delete_vertex(VId(3));
        assert_eq!(db.write(&commit, delete).await.unwrap(), CommitSeq(6));
        verify(
            &db,
            CommitSeq(6),
            &[(1, 2), (1, 4)],
            0,
            1,
            &[(1, 1, 0, 0.0), (2, 1, 0, 0.0), (4, 1, 0, 0.0)],
        );
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[derive(Clone, Copy, Debug)]
enum CatalogCheckpointFamily {
    Reachability,
    Triangles,
    Components,
    StrongComponents,
    Core(fgdb_delta_types::zset::components::kcore::CoreProjection),
    TriangleCounts,
    Clustering,
}

impl CatalogCheckpointFamily {
    fn register(
        self,
        db: &mut Database<MemVfs>,
        query: &QueryCx,
        relation: Option<RelationId>,
    ) -> StandingQueryHandle {
        match self {
            Self::Reachability => {
                db.register_standing_reachability(query, relation.unwrap(), policy())
            }
            Self::Triangles => db.register_standing_triangles(
                query,
                relation,
                TriangleQuantifier::Distinct,
                policy(),
            ),
            Self::Components => db.register_standing_components(query, relation, policy()),
            Self::StrongComponents => {
                db.register_standing_strong_components(query, relation, policy())
            }
            Self::Core(projection) => db.register_standing_projected_core_numbers(
                query,
                relation.unwrap(),
                projection,
                policy(),
            ),
            Self::TriangleCounts => db.register_standing_triangle_counts(query, relation, policy()),
            Self::Clustering => {
                db.register_standing_clustering_coefficients(query, relation, policy())
            }
        }
        .unwrap()
    }

    async fn save(
        self,
        db: &mut Database<MemVfs>,
        commit: &fgdb_types::CommitCx,
        query: &QueryCx,
        handle: &StandingQueryHandle,
    ) -> CommitSeq {
        match self {
            Self::Reachability => {
                db.save_standing_reachability_checkpoint(commit, query, handle, "catalog")
                    .await
            }
            Self::Triangles => {
                db.save_standing_triangles_checkpoint(commit, query, handle, "catalog")
                    .await
            }
            Self::Components | Self::StrongComponents => {
                db.save_standing_components_checkpoint(commit, query, handle, "catalog")
                    .await
            }
            Self::Core(_) => {
                db.save_standing_core_numbers_checkpoint(commit, query, handle, "catalog")
                    .await
            }
            Self::TriangleCounts | Self::Clustering => {
                db.save_standing_triangle_counts_checkpoint(commit, query, handle, "catalog")
                    .await
            }
        }
        .unwrap()
    }

    async fn load(
        self,
        db: &mut Database<MemVfs>,
        commit: &fgdb_types::CommitCx,
        query: &QueryCx,
        relation: Option<RelationId>,
    ) -> (StandingQueryHandle, DerivedCheckpointOutcome) {
        let no_scan = GqlQueryPolicy::new(0, 100_000, 10_000_000, 10_000_000);
        match self {
            Self::Reachability => {
                db.load_or_rebuild_standing_reachability_checkpoint(
                    commit,
                    query,
                    "catalog",
                    relation.unwrap(),
                    no_scan,
                )
                .await
            }
            Self::Triangles => {
                db.load_or_rebuild_standing_triangles_checkpoint(
                    commit,
                    query,
                    "catalog",
                    relation,
                    TriangleQuantifier::Distinct,
                    no_scan,
                )
                .await
            }
            Self::Components => {
                db.load_or_rebuild_standing_components_checkpoint(
                    commit, query, "catalog", relation, no_scan,
                )
                .await
            }
            Self::StrongComponents => {
                db.load_or_rebuild_standing_strong_components_checkpoint(
                    commit, query, "catalog", relation, no_scan,
                )
                .await
            }
            Self::Core(projection) => {
                db.load_or_rebuild_standing_projected_core_numbers_checkpoint(
                    commit,
                    query,
                    "catalog",
                    relation.unwrap(),
                    projection,
                    no_scan,
                )
                .await
            }
            Self::TriangleCounts => {
                db.load_or_rebuild_standing_triangle_counts_checkpoint(
                    commit, query, "catalog", relation, no_scan,
                )
                .await
            }
            Self::Clustering => {
                db.load_or_rebuild_standing_clustering_coefficients_checkpoint(
                    commit, query, "catalog", relation, no_scan,
                )
                .await
            }
        }
        .unwrap_or_else(|error| panic!("{self:?}, relation {relation:?}: {error:?}"))
    }

    fn check(
        self,
        db: &Database<MemVfs>,
        query: &QueryCx,
        handle: &StandingQueryHandle,
        relation: Option<RelationId>,
        expected: &[(u128, u128, u64, i64, f64)],
    ) {
        use fgdb::QueryValue;
        use fgdb_gql::algebra::GraphValue;
        use fgdb_types::CanonicalF64;
        use std::collections::BTreeSet;

        let frontier = db.frontier().unwrap();
        match self {
            Self::Reachability => {
                // Independent positive transitive closure of the physical
                // records, including cycle-induced reflexive reachability.
                let mut closure: BTreeSet<_> = db
                    .edges()
                    .unwrap()
                    .into_iter()
                    .filter(|edge| Some(edge.entry.relation) == relation)
                    .map(|edge| (edge.entry.src, edge.entry.dst))
                    .collect();
                loop {
                    let previous = closure.clone();
                    for &(from, via) in &previous {
                        for &(candidate, to) in &previous {
                            if via == candidate {
                                closure.insert((from, to));
                            }
                        }
                    }
                    if closure.len() == previous.len() {
                        break;
                    }
                }
                let view = db.standing_reachability(query, handle).unwrap();
                assert_eq!(view.frontier(), frontier);
                let actual: BTreeSet<_> = view
                    .rows()
                    .iter()
                    .map(|(pair, weight)| {
                        assert_eq!(weight.to_i128(), Some(1));
                        *pair
                    })
                    .collect();
                assert_eq!(actual, closure);
            }
            Self::Triangles => {
                check(db, query, handle, relation, TriangleQuantifier::Distinct);
            }
            Self::Components | Self::StrongComponents => {
                let view = db.standing_components(query, handle).unwrap();
                assert_eq!(view.frontier(), frontier);
                assert_eq!(view.rows().len(), expected.len());
                for &(vertex, strong, _, _, _) in expected {
                    let representative = if matches!(self, Self::Components) {
                        1
                    } else {
                        strong
                    };
                    assert_eq!(
                        db.standing_component(query, handle, VId(vertex)).unwrap(),
                        Some(VId(representative))
                    );
                }
            }
            Self::Core(_) => {
                let view = db.standing_core_numbers(query, handle).unwrap();
                assert_eq!(view.frontier(), frontier);
                assert_eq!(view.rows().len(), expected.len());
                for &(vertex, _, core, _, _) in expected {
                    assert_eq!(
                        db.standing_core_number(query, handle, VId(vertex)).unwrap(),
                        Some(core)
                    );
                }
            }
            Self::TriangleCounts | Self::Clustering => {
                let (at, rows) = db.standing_native_bag(query, handle, policy()).unwrap();
                assert_eq!(at, frontier);
                let actual: BTreeMap<_, _> = rows
                    .iter()
                    .map(|(row, weight)| {
                        assert_eq!(weight.to_i128(), Some(1));
                        let [
                            QueryValue::Value(GraphValue::Vertex(vertex)),
                            QueryValue::Value(GraphValue::Scalar(value)),
                        ] = row.as_slice()
                        else {
                            panic!("unexpected numeric topology row: {row:?}");
                        };
                        (*vertex, value.clone())
                    })
                    .collect();
                assert_eq!(actual.len(), rows.len());
                let expected: BTreeMap<_, _> = expected
                    .iter()
                    .map(|&(vertex, _, _, triangles, clustering)| {
                        let value = if matches!(self, Self::Clustering) {
                            CanonicalScalar::Float(CanonicalF64::new(clustering))
                        } else {
                            CanonicalScalar::Int(triangles)
                        };
                        (VId(vertex), value)
                    })
                    .collect();
                assert_eq!(actual, expected);
            }
        }
    }
}

#[test]
fn cold_catalog_checkpoint_recovery_preserves_live_numeric_maintenance() {
    use fgdb_delta_types::LabelId;
    use fgdb_delta_types::catalog::{CatalogSymbol, SymbolCatalog};
    use fgdb_delta_types::zset::components::kcore::CoreProjection;

    let ((), report) = run_async_under_lab(0x7472_6950, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        for family in [
            CatalogCheckpointFamily::Reachability,
            CatalogCheckpointFamily::Triangles,
            CatalogCheckpointFamily::Components,
            CatalogCheckpointFamily::StrongComponents,
            CatalogCheckpointFamily::Core(CoreProjection::Undirected),
            CatalogCheckpointFamily::Core(CoreProjection::Directed),
            CatalogCheckpointFamily::TriangleCounts,
            CatalogCheckpointFamily::Clustering,
        ] {
            for relation in [Some(R), None] {
                if relation.is_none()
                    && matches!(
                        family,
                        CatalogCheckpointFamily::Reachability | CatalogCheckpointFamily::Core(_)
                    )
                {
                    continue;
                }
                let vfs = MemVfs::new().unwrap();
                let mut db =
                    Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                        .await
                        .unwrap();
                let mut seed = WriteBatch::new(R);
                for vertex in 1..=4 {
                    seed.create_vertex(VId(vertex), vec![], vec![]);
                }
                for (edge, source, target) in [(1, 1, 2), (2, 2, 3), (3, 1, 3)] {
                    seed.add_edge(EId(edge), VId(source), VId(target), vec![]);
                }
                assert_eq!(db.write(&commit, seed).await.unwrap(), CommitSeq(1));
                let original = family.register(&mut db, &query, relation);
                let saved = family.save(&mut db, &commit, &query, &original).await;
                assert_eq!(saved, CommitSeq(1));
                let mut old = WriteBatch::new(R);
                old.add_edge(EId(4), VId(3), VId(4), vec![]);
                let old = db.prepare_write(old).unwrap();
                let mut names = SymbolCatalog::default();
                names
                    .bind_all([("Added", CatalogSymbol::Label(LabelId(1)))])
                    .unwrap();
                assert_eq!(
                    db.register_symbols(&commit, &names).await.unwrap(),
                    CommitSeq(2)
                );
                assert_eq!(
                    db.commit_prepared(&commit, old).await.unwrap(),
                    CommitSeq(3)
                );
                let mut current = WriteBatch::new(R);
                current.add_edge(EId(5), VId(1), VId(4), vec![]);
                assert_eq!(db.write(&commit, current).await.unwrap(), CommitSeq(4));
                let mut floors = SymbolCatalog::default();
                floors.reserve_through(CatalogSymbol::Property(PropertyKeyId(99)));
                assert_eq!(
                    db.register_symbols(&commit, &floors).await.unwrap(),
                    CommitSeq(5)
                );
                drop(db);

                let mut db =
                    Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                        .await
                        .unwrap();
                let retained = db.delta_index().unwrap().clone();
                assert!(db.symbol_catalog_at(CommitSeq::ORIGIN).is_err());
                let (restored, outcome) = family.load(&mut db, &commit, &query, relation).await;
                assert!(matches!(
                    outcome,
                    DerivedCheckpointOutcome::CatchUp {
                        watermark_seq: CommitSeq(1),
                        head_seq: CommitSeq(5),
                        commits_replayed: 4,
                        touched_vertices: 0,
                        ..
                    }
                ));
                assert_eq!(db.delta_index().unwrap(), &retained);
                assert!(
                    db.symbol_catalog_at(CommitSeq::ORIGIN).is_err(),
                    "numeric-lineage evidence must not invent historical name availability"
                );
                family.check(
                    &db,
                    &query,
                    &restored,
                    relation,
                    &[
                        (1, 1, 2, 2, 2.0 / 3.0),
                        (2, 2, 2, 1, 1.0),
                        (3, 3, 2, 2, 2.0 / 3.0),
                        (4, 4, 2, 1, 1.0),
                    ],
                );

                // Ended on a catalog tick: the very next current-epoch graph
                // write must maintain the restored arrangement, not stale it.
                let mut cyclic = WriteBatch::new(R);
                cyclic.add_edge(EId(6), VId(4), VId(2), vec![]);
                assert_eq!(db.write(&commit, cyclic).await.unwrap(), CommitSeq(6));
                let cyclic_values = [
                    (1, 1, 3, 3, 1.0),
                    (2, 2, 3, 3, 1.0),
                    (3, 2, 3, 3, 1.0),
                    (4, 2, 3, 3, 1.0),
                ];
                family.check(&db, &query, &restored, relation, &cyclic_values);
                let mut old = WriteBatch::new(R);
                old.add_edge(EId(7), VId(4), VId(1), vec![]);
                let old = db.prepare_write(old).unwrap();
                let mut later = SymbolCatalog::default();
                later
                    .bind_all([("Later", CatalogSymbol::Label(LabelId(2)))])
                    .unwrap();
                assert_eq!(
                    db.register_symbols(&commit, &later).await.unwrap(),
                    CommitSeq(7)
                );
                family.check(&db, &query, &restored, relation, &cyclic_values);
                assert_eq!(
                    db.commit_prepared(&commit, old).await.unwrap(),
                    CommitSeq(8)
                );
                family.check(
                    &db,
                    &query,
                    &restored,
                    relation,
                    &[
                        (1, 1, 3, 3, 1.0),
                        (2, 1, 3, 3, 1.0),
                        (3, 1, 3, 3, 1.0),
                        (4, 1, 3, 3, 1.0),
                    ],
                );
                let mut deletion = WriteBatch::new(S);
                deletion.delete_vertex(VId(3));
                assert_eq!(db.write(&commit, deletion).await.unwrap(), CommitSeq(9));
                let final_values = [(1, 1, 2, 1, 1.0), (2, 2, 2, 1, 1.0), (4, 1, 2, 1, 1.0)];
                family.check(&db, &query, &restored, relation, &final_values);
                drop(db);

                // The numeric evidence is an optional opened-lineage cache.
                // A second cold open reconstructs it from authenticated history.
                let mut db =
                    Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                        .await
                        .unwrap();
                let retained = db.delta_index().unwrap().clone();
                let (restored, outcome) = family.load(&mut db, &commit, &query, relation).await;
                assert!(matches!(
                    outcome,
                    DerivedCheckpointOutcome::CatchUp {
                        watermark_seq: CommitSeq(1),
                        head_seq: CommitSeq(9),
                        commits_replayed: 8,
                        touched_vertices: 0,
                        ..
                    }
                ));
                assert_eq!(db.delta_index().unwrap(), &retained);
                assert!(db.symbol_catalog_at(CommitSeq::ORIGIN).is_err());
                family.check(&db, &query, &restored, relation, &final_values);
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_current_epoch_views_and_unchanged_checkpoints_follow_new_catalog_ticks() {
    use fgdb_delta_types::LabelId;
    use fgdb_delta_types::catalog::{CatalogSymbol, SymbolCatalog};
    use fgdb_delta_types::zset::components::kcore::CoreProjection;

    let ((), report) = run_async_under_lab(0x7472_6951, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        for family in [
            CatalogCheckpointFamily::Reachability,
            CatalogCheckpointFamily::Triangles,
            CatalogCheckpointFamily::Components,
            CatalogCheckpointFamily::StrongComponents,
            CatalogCheckpointFamily::Core(CoreProjection::Undirected),
            CatalogCheckpointFamily::Core(CoreProjection::Directed),
            CatalogCheckpointFamily::TriangleCounts,
            CatalogCheckpointFamily::Clustering,
        ] {
            for relation in [Some(R), None] {
                if relation.is_none()
                    && matches!(
                        family,
                        CatalogCheckpointFamily::Reachability | CatalogCheckpointFamily::Core(_)
                    )
                {
                    continue;
                }
                let vfs = MemVfs::new().unwrap();
                let mut db =
                    Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                        .await
                        .unwrap();
                let mut names = SymbolCatalog::default();
                names
                    .bind("Initial", CatalogSymbol::Label(LabelId(1)))
                    .unwrap();
                assert_eq!(
                    db.register_symbols(&commit, &names).await.unwrap(),
                    CommitSeq(1)
                );
                let mut seed = WriteBatch::new(R);
                for vertex in 1..=4 {
                    seed.create_vertex(VId(vertex), vec![], vec![]);
                }
                for (edge, source, target) in
                    [(1, 1, 2), (2, 2, 3), (3, 1, 3), (4, 3, 4), (5, 1, 4)]
                {
                    seed.add_edge(EId(edge), VId(source), VId(target), vec![]);
                }
                assert_eq!(db.write(&commit, seed).await.unwrap(), CommitSeq(2));
                let original = family.register(&mut db, &query, relation);
                assert_eq!(
                    family.save(&mut db, &commit, &query, &original).await,
                    CommitSeq(2)
                );
                drop(db);

                let mut db =
                    Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                        .await
                        .unwrap();
                let retained = db.delta_index().unwrap().clone();
                let (restored, outcome) = family.load(&mut db, &commit, &query, relation).await;
                assert!(matches!(
                    outcome,
                    DerivedCheckpointOutcome::CatchUp {
                        watermark_seq: CommitSeq(2),
                        head_seq: CommitSeq(2),
                        commits_replayed: 0,
                        touched_vertices: 0,
                        ..
                    }
                ));
                assert_eq!(db.delta_index().unwrap(), &retained);
                let fresh = family.register(&mut db, &query, relation);
                assert!(db.symbol_catalog_at(CommitSeq::ORIGIN).is_err());
                let initial = [
                    (1, 1, 2, 2, 2.0 / 3.0),
                    (2, 2, 2, 1, 1.0),
                    (3, 3, 2, 2, 2.0 / 3.0),
                    (4, 4, 2, 1, 1.0),
                ];
                for handle in [&restored, &fresh] {
                    family.check(&db, &query, handle, relation, &initial);
                }

                // The untouched write was prepared at the admitted cold root,
                // before the new catalog. Its epoch is inside the proven tail.
                let mut old = WriteBatch::new(R);
                old.add_edge(EId(6), VId(4), VId(2), vec![]);
                let old = db.prepare_write(old).unwrap();
                let mut later = SymbolCatalog::default();
                later
                    .bind("Later", CatalogSymbol::Label(LabelId(2)))
                    .unwrap();
                assert_eq!(
                    db.register_symbols(&commit, &later).await.unwrap(),
                    CommitSeq(3)
                );
                for handle in [&restored, &fresh] {
                    family.check(&db, &query, handle, relation, &initial);
                }
                assert_eq!(
                    db.commit_prepared(&commit, old).await.unwrap(),
                    CommitSeq(4)
                );
                let cyclic = [
                    (1, 1, 3, 3, 1.0),
                    (2, 2, 3, 3, 1.0),
                    (3, 2, 3, 3, 1.0),
                    (4, 2, 3, 3, 1.0),
                ];
                for handle in [&restored, &fresh] {
                    family.check(&db, &query, handle, relation, &cyclic);
                }
                let mut current = WriteBatch::new(R);
                current.add_edge(EId(7), VId(4), VId(1), vec![]);
                assert_eq!(db.write(&commit, current).await.unwrap(), CommitSeq(5));
                let connected = [
                    (1, 1, 3, 3, 1.0),
                    (2, 1, 3, 3, 1.0),
                    (3, 1, 3, 3, 1.0),
                    (4, 1, 3, 3, 1.0),
                ];
                for handle in [&restored, &fresh] {
                    family.check(&db, &query, handle, relation, &connected);
                }
                let mut floors = SymbolCatalog::default();
                floors.reserve_through(CatalogSymbol::Property(PropertyKeyId(99)));
                assert_eq!(
                    db.register_symbols(&commit, &floors).await.unwrap(),
                    CommitSeq(6)
                );
                for handle in [&restored, &fresh] {
                    family.check(&db, &query, handle, relation, &connected);
                }
                let mut deletion = WriteBatch::new(S);
                deletion.delete_vertex(VId(3));
                assert_eq!(db.write(&commit, deletion).await.unwrap(), CommitSeq(7));
                let final_values = [(1, 1, 2, 1, 1.0), (2, 2, 2, 1, 1.0), (4, 1, 2, 1, 1.0)];
                for handle in [&restored, &fresh] {
                    family.check(&db, &query, handle, relation, &final_values);
                }
                assert_eq!(
                    db.delta_index().unwrap().retained_after_commit_seq(),
                    retained.retained_after_commit_seq()
                );
                assert!(db.symbol_catalog_at(CommitSeq::ORIGIN).is_err());
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_current_catalog_does_not_rebind_older_checkpoint_epochs() {
    use fgdb_delta_types::LabelId;
    use fgdb_delta_types::catalog::{CatalogSymbol, SymbolCatalog};

    let ((), report) = run_async_under_lab(0x7472_6952, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        let vfs = MemVfs::new().unwrap();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        let mut seed = WriteBatch::new(R);
        for vertex in 1..=3 {
            seed.create_vertex(VId(vertex), vec![], vec![]);
        }
        seed.add_edge(EId(1), VId(1), VId(2), vec![]);
        assert_eq!(db.write(&commit, seed).await.unwrap(), CommitSeq(1));
        let original = db
            .register_standing_components(&query, R, policy())
            .unwrap();
        let mut names = SymbolCatalog::default();
        names
            .bind("First", CatalogSymbol::Label(LabelId(1)))
            .unwrap();
        assert_eq!(
            db.register_symbols(&commit, &names).await.unwrap(),
            CommitSeq(2)
        );
        // The catalog tick did not rewrite the arrangement's remembered
        // relation epoch. Its checkpoint is current, but its input remains 0.
        db.save_standing_components_checkpoint(&commit, &query, &original, "floor")
            .await
            .unwrap();
        drop(db);

        let mut db = Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        let (restored, outcome) = db
            .load_or_rebuild_standing_components_checkpoint(
                &commit,
                &query,
                "floor",
                R,
                GqlQueryPolicy::new(0, 100_000, 10_000_000, 10_000_000),
            )
            .await
            .unwrap();
        assert!(matches!(
            outcome,
            DerivedCheckpointOutcome::CatchUp {
                commits_replayed: 0,
                ..
            }
        ));
        let fresh = db
            .register_standing_components(&query, R, policy())
            .unwrap();
        let mut current = WriteBatch::new(R);
        current.add_edge(EId(2), VId(2), VId(3), vec![]);
        assert_eq!(db.write(&commit, current).await.unwrap(), CommitSeq(3));
        assert!(matches!(
            db.standing_components(&query, &restored),
            Err(StandingQueryError::Unavailable {
                frontier: CommitSeq(2),
                reason: StandingQueryFailure::InvalidDelta,
            })
        ));
        assert_eq!(
            db.standing_components(&query, &fresh).unwrap().frontier(),
            CommitSeq(3)
        );
        assert_eq!(
            db.standing_component(&query, &fresh, VId(3)).unwrap(),
            Some(VId(1))
        );
        assert_eq!(db.edges().unwrap().len(), 2);
        assert!(db.symbol_catalog_at(CommitSeq::ORIGIN).is_err());
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
