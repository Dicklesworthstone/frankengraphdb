//! Public component analytics over the real Chronicle/Strata lab composition.
use asupersync::lab::run_async_under_lab;
use fgdb::{
    Database, DatabaseKeys, MemVfs, StandingQueryError, StandingQueryFailure, StandingQueryHandle,
    WriteBatch,
};
use fgdb_delta_types::{PropertyKeyId, RelationId, ZWeight};
use fgdb_gql::GqlQueryPolicy;
use fgdb_types::{
    CanonicalScalar, CommitSeq, DatabaseSecurityNamespaceId, EId, PurposeContexts, QueryCx, VId,
};
use std::collections::{BTreeMap, BTreeSet};

const R: RelationId = RelationId(1);
const S: RelationId = RelationId(2);
fn policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(100_000, 100_000, 10_000_000, 10_000_000)
}
fn keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0xa1; 32],
        DatabaseSecurityNamespaceId([0xa2; 32]),
        [0xa3; 32],
    )
}
// Recompute by full-graph minimum propagation from ordinary source reads.
// No maintained member/neighbor index or component implementation is consulted.
fn oracle(db: &Database<MemVfs>, relation: RelationId) -> BTreeMap<VId, VId> {
    let mut labels: BTreeMap<_, _> = db
        .vertices()
        .unwrap()
        .iter()
        .map(|row| (row.vid, row.vid))
        .collect();
    let edges = db.edges().unwrap();
    loop {
        let mut changed = false;
        for edge in &edges {
            let edge = &edge.entry;
            if edge.relation != relation {
                continue;
            }
            let root = labels[&edge.src].min(labels[&edge.dst]);
            for vertex in [edge.src, edge.dst] {
                if labels[&vertex] != root {
                    labels.insert(vertex, root);
                    changed = true;
                }
            }
        }
        if !changed {
            return labels;
        }
    }
}
fn check(db: &Database<MemVfs>, cx: &QueryCx, handle: &StandingQueryHandle, relation: RelationId) {
    let expected = oracle(db, relation);
    let view = db.standing_components(cx, handle).unwrap();
    assert_eq!(view.frontier(), db.frontier().unwrap());
    assert!(view.ordered_rows().is_none());
    let rows: BTreeMap<_, _> = view
        .rows()
        .iter()
        .map(|((v, root), weight)| {
            assert_eq!(weight, &ZWeight::ONE);
            (*v, *root)
        })
        .collect();
    assert_eq!(rows, expected);
    assert_eq!(
        db.standing_component_count(cx, handle).unwrap(),
        expected.values().collect::<BTreeSet<_>>().len()
    );
    for (vertex, root) in expected {
        assert_eq!(
            db.standing_component(cx, handle, vertex).unwrap(),
            Some(root)
        );
    }
    assert_eq!(
        db.standing_component(cx, handle, VId(999_999)).unwrap(),
        None
    );
}

#[test]
fn writes_maintain_isolates_parallel_edges_relation_scope_and_vertex_cascades() {
    let ((), report) = run_async_under_lab(0x6363_6401, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let r = db.register_standing_components(&cx, R, policy()).unwrap();
        let s = db.register_standing_components(&cx, S, policy()).unwrap();
        let reachability = db.register_standing_reachability(&cx, R, policy()).unwrap();
        check(&db, &cx, &r, R);
        check(&db, &cx, &s, S);
        let wide = 1_u128 << 100;
        let mut seed = WriteBatch::new(S);
        for v in [0, 1, 2, 3, 4, wide] {
            seed.create_vertex(VId(v), vec![], vec![]);
        }
        db.write(&commit, seed).await.unwrap();
        assert_eq!(db.standing_component_count(&cx, &r).unwrap(), 6);
        let mut a = WriteBatch::new(R);
        for (id, from, to) in [
            (10, 0, 1),
            (11, 1, 0),
            (12, 1, 2),
            (13, 2, 0),
            (14, 2, 3),
            (15, 4, 4),
        ] {
            a.add_edge(EId(id), VId(from), VId(to), vec![]);
        }
        let mut b = WriteBatch::new(S);
        b.add_edge(EId(20), VId(0), VId(wide), vec![]);
        b.add_edge(EId(21), VId(3), VId(4), vec![]);
        db.write_atomic(&commit, vec![b, a]).await.unwrap();
        check(&db, &cx, &r, R);
        check(&db, &cx, &s, S);
        assert_eq!(db.standing_component_count(&cx, &r).unwrap(), 3);
        let mut props = WriteBatch::new(R);
        props.set_vertex_property(VId(0), PropertyKeyId(1), Some(CanonicalScalar::Int(7)));
        db.write(&commit, props).await.unwrap();
        assert_eq!(
            db.standing_components(&cx, &r)
                .unwrap()
                .last_maintenance()
                .affected_vertices,
            0
        );
        let mut partial = WriteBatch::new(R);
        partial.delete_edge(EId(10));
        db.write(&commit, partial).await.unwrap();
        assert_eq!(
            db.standing_components(&cx, &r)
                .unwrap()
                .last_maintenance()
                .affected_vertices,
            0
        );
        check(&db, &cx, &r, R);
        // The vertex was created under S, has R and S incident edges, and is
        // retired under S. Every registry observes the same complete cascade.
        let mut cascade = WriteBatch::new(S);
        cascade.delete_vertex(VId(0));
        db.write(&commit, cascade).await.unwrap();
        check(&db, &cx, &r, R);
        check(&db, &cx, &s, S);
        assert_eq!(db.standing_component(&cx, &r, VId(0)).unwrap(), None);
        assert_eq!(
            db.standing_reachability(&cx, &reachability)
                .unwrap()
                .frontier(),
            db.frontier().unwrap()
        );
        let mut split = WriteBatch::new(R);
        split.delete_edge(EId(12));
        split.delete_edge(EId(14));
        db.write(&commit, split).await.unwrap();
        check(&db, &cx, &r, R);
        check(&db, &cx, &s, S);
        assert_eq!(db.standing_component_count(&cx, &r).unwrap(), 5);
        let basis = db.frontier().unwrap();
        let mut invalid = WriteBatch::new(R);
        invalid.add_edge(EId(99), VId(0), VId(1), vec![]);
        assert!(db.write(&commit, invalid).await.is_err());
        assert_eq!(db.frontier().unwrap(), basis);
        check(&db, &cx, &r, R);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn failure_fences_only_the_derived_view_and_rebuild_uses_current_membership() {
    let ((), report) = run_async_under_lab(0x6363_6402, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let two = GqlQueryPolicy::new(100_000, 2, 10_000_000, 10_000_000);
        let limited = db.register_standing_components(&cx, R, two).unwrap();
        let healthy = db.register_standing_components(&cx, R, policy()).unwrap();
        let mut seed = WriteBatch::new(R);
        for v in 0..3 {
            seed.create_vertex(VId(v), vec![], vec![]);
        }
        seed.add_edge(EId(1), VId(0), VId(1), vec![]);
        let advanced = db.write(&commit, seed).await.unwrap();
        assert!(advanced > CommitSeq::ORIGIN);
        assert!(matches!(
            db.standing_components(&cx, &limited),
            Err(StandingQueryError::Unavailable {
                frontier: CommitSeq::ORIGIN,
                reason: StandingQueryFailure::ResultBudget
            })
        ));
        assert!(matches!(
            db.standing_component_count(&cx, &limited),
            Err(StandingQueryError::Unavailable { .. })
        ));
        assert!(matches!(
            db.standing_component(&cx, &limited, VId(100)),
            Err(StandingQueryError::Unavailable { .. })
        ));
        check(&db, &cx, &healthy, R);
        assert!(matches!(
            db.rebuild_standing_query(&cx, &limited, two),
            Err(StandingQueryError::Maintenance(
                StandingQueryFailure::ResultBudget
            ))
        ));
        let mut retire = WriteBatch::new(S);
        retire.delete_vertex(VId(0));
        let now = db.write(&commit, retire).await.unwrap();
        assert_eq!(db.rebuild_standing_query(&cx, &limited, two).unwrap(), now);
        check(&db, &cx, &limited, R);
        check(&db, &cx, &healthy, R);
        let before = *db
            .standing_components(&cx, &limited)
            .unwrap()
            .last_maintenance();
        assert!(matches!(
            db.rebuild_standing_query(&cx, &limited, GqlQueryPolicy::new(0, 2, 100_000, 100_000)),
            Err(StandingQueryError::Maintenance(
                StandingQueryFailure::SnapshotBudget
            ))
        ));
        check(&db, &cx, &limited, R);
        assert_eq!(
            db.standing_components(&cx, &limited)
                .unwrap()
                .last_maintenance(),
            &before
        );
        let late = db.register_standing_components(&cx, R, two).unwrap();
        assert_eq!(
            db.standing_components(&cx, &late)
                .unwrap()
                .last_maintenance()
                .delta_rows,
            0
        );
        check(&db, &cx, &late, R);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn equal_size_membership_replacement_is_admitted_at_exact_final_row_limit() {
    let ((), report) = run_async_under_lab(0x6363_6403, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(R);
        for v in [9, 10] {
            seed.create_vertex(VId(v), vec![], vec![]);
        }
        seed.add_edge(EId(1), VId(9), VId(10), vec![]);
        db.write(&commit, seed).await.unwrap();
        let handle = db
            .register_standing_components(&cx, R, GqlQueryPolicy::new(100_000, 2, 100_000, 100_000))
            .unwrap();
        let mut swap = WriteBatch::new(R);
        swap.create_vertex(VId(1), vec![], vec![]);
        swap.delete_vertex(VId(9));
        swap.add_edge(EId(2), VId(1), VId(10), vec![]);
        db.write(&commit, swap).await.unwrap();
        check(&db, &cx, &handle, R);
        assert_eq!(
            db.standing_component(&cx, &handle, VId(10)).unwrap(),
            Some(VId(1))
        );
        assert_eq!(db.standing_component_count(&cx, &handle).unwrap(), 1);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn all_four_vertex_simple_graphs_agree_with_independent_source_recomputation() {
    let ((), report) = run_async_under_lab(0x6363_6404, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        for mask in 0..64 {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let handle = db.register_standing_components(&cx, R, policy()).unwrap();
            let mut batch = WriteBatch::new(R);
            for v in 0..4 {
                batch.create_vertex(VId(v), vec![], vec![]);
            }
            let sides = [(0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)];
            for (index, (a, b)) in sides.into_iter().enumerate() {
                if mask & (1 << index) != 0 {
                    batch.add_edge(EId(index as u128 + 1), VId(a), VId(b), vec![]);
                }
            }
            db.write(&commit, batch).await.unwrap();
            check(&db, &cx, &handle, R);
            let mut delete = WriteBatch::new(R);
            delete.delete_vertex(VId(0));
            db.write(&commit, delete).await.unwrap();
            check(&db, &cx, &handle, R);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn compaction_reopen_and_handle_kind_checks_preserve_current_state_boundaries() {
    let ((), report) = run_async_under_lab(0x6363_6405, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let vfs = MemVfs::new().unwrap();
        let path = vfs.database_dir();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
            .await
            .unwrap();
        let handle = db.register_standing_components(&cx, R, policy()).unwrap();
        let reach = db.register_standing_reachability(&cx, R, policy()).unwrap();
        let mut seed = WriteBatch::new(R);
        for v in [0, 1, u128::MAX] {
            seed.create_vertex(VId(v), vec![], vec![]);
        }
        seed.add_edge(EId(1), VId(1), VId(u128::MAX), vec![]);
        db.write(&commit, seed).await.unwrap();
        assert!(matches!(
            db.standing_components(&cx, &reach),
            Err(StandingQueryError::Unsupported)
        ));
        assert!(matches!(
            db.standing_component_count(&cx, &reach),
            Err(StandingQueryError::Unsupported)
        ));
        assert!(matches!(
            db.standing_reachability(&cx, &handle),
            Err(StandingQueryError::Unsupported)
        ));
        assert!(matches!(
            db.standing_query(&cx, &handle),
            Err(StandingQueryError::Unsupported)
        ));
        db.compact(&commit).await.unwrap();
        db.rebuild_standing_query(&cx, &handle, policy()).unwrap();
        check(&db, &cx, &handle, R);
        drop(db);
        let mut db = Database::open_with_vfs(&commit, vfs, &path, keys())
            .await
            .unwrap();
        assert!(matches!(
            db.standing_components(&cx, &handle),
            Err(StandingQueryError::ForeignHandle)
        ));
        assert!(matches!(
            db.rebuild_standing_query(&cx, &handle, policy()),
            Err(StandingQueryError::ForeignHandle)
        ));
        let fresh = db.register_standing_components(&cx, R, policy()).unwrap();
        check(&db, &cx, &fresh, R);
        let mut split = WriteBatch::new(R);
        split.delete_edge(EId(1));
        db.write(&commit, split).await.unwrap();
        check(&db, &cx, &fresh, R);
        assert_eq!(db.standing_component_count(&cx, &fresh).unwrap(), 3);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

// An independent all-source BFS oracle for directed SCCs. Component kernels,
// checkpoint bytes and maintained rows never participate in expected answers.
fn checkpoint_oracle(
    db: &Database<MemVfs>,
    relation: RelationId,
    strong: bool,
) -> BTreeMap<VId, VId> {
    if !strong {
        return oracle(db, relation);
    }
    let vertices: BTreeSet<_> = db.vertices().unwrap().iter().map(|row| row.vid).collect();
    let edges = db.edges().unwrap();
    let mut reachable = BTreeMap::new();
    for &start in &vertices {
        let mut seen = BTreeSet::from([start]);
        let mut pending = vec![start];
        while let Some(vertex) = pending.pop() {
            for edge in &edges {
                if edge.entry.relation == relation
                    && edge.entry.src == vertex
                    && seen.insert(edge.entry.dst)
                {
                    pending.push(edge.entry.dst);
                }
            }
        }
        reachable.insert(start, seen);
    }
    vertices
        .iter()
        .map(|&vertex| {
            let representative = vertices
                .iter()
                .copied()
                .find(|candidate| {
                    reachable[&vertex].contains(candidate) && reachable[candidate].contains(&vertex)
                })
                .unwrap();
            (vertex, representative)
        })
        .collect()
}

fn check_checkpoint(
    db: &Database<MemVfs>,
    query: &QueryCx,
    handle: &StandingQueryHandle,
    strong: bool,
) {
    let view = db.standing_components(query, handle).unwrap();
    let actual: BTreeMap<_, _> = view
        .rows()
        .iter()
        .map(|(pair, weight)| {
            assert_eq!(weight, &ZWeight::ONE);
            *pair
        })
        .collect();
    assert_eq!(actual, checkpoint_oracle(db, R, strong));
    assert_eq!(view.frontier(), db.frontier().unwrap());
    let native: BTreeMap<_, _> = db
        .standing_component_rows(query, handle)
        .unwrap()
        .rows()
        .iter()
        .map(|(row, weight)| {
            assert_eq!(weight, &ZWeight::ONE);
            match row.values() {
                [
                    fgdb_gql::algebra::GraphValue::Vertex(vertex),
                    fgdb_gql::algebra::GraphValue::Vertex(component),
                ] => (*vertex, *component),
                _ => panic!("component restore narrowed a native vertex identity"),
            }
        })
        .collect();
    assert_eq!(native, actual);
    assert_eq!(
        db.standing_native_columns(query, handle).unwrap(),
        &["vertex", "component"]
    );
}

fn check_checkpoint_delta(
    db: &Database<MemVfs>,
    query: &QueryCx,
    handle: &StandingQueryHandle,
    strong: bool,
    before: &BTreeMap<VId, VId>,
) {
    let after = checkpoint_oracle(db, R, strong);
    let mut expected = BTreeMap::new();
    for (&vertex, &component) in before {
        if after.get(&vertex) != Some(&component) {
            expected.insert((vertex, component), -1_i128);
        }
    }
    for (&vertex, &component) in &after {
        if before.get(&vertex) != Some(&component) {
            expected.insert((vertex, component), 1_i128);
        }
    }
    let actual: BTreeMap<_, _> = db
        .standing_component_delta(query, handle)
        .unwrap()
        .expect("a real successor must publish its derivative")
        .rows()
        .iter()
        .map(|(row, weight)| match row.values() {
            [
                fgdb_gql::algebra::GraphValue::Vertex(vertex),
                fgdb_gql::algebra::GraphValue::Vertex(component),
            ] => ((*vertex, *component), weight.to_i128().unwrap()),
            _ => panic!("component derivative lost its native identity schema"),
        })
        .collect();
    assert_eq!(actual, expected);
}

async fn load_components(
    db: &mut Database<MemVfs>,
    commit: &fgdb_types::CommitCx,
    query: &QueryCx,
    name: &str,
    strong: bool,
    policy: GqlQueryPolicy,
) -> Result<(StandingQueryHandle, fgdb::DerivedCheckpointOutcome), fgdb::DerivedCheckpointError> {
    if strong {
        db.load_or_rebuild_standing_strong_components_checkpoint(commit, query, name, R, policy)
            .await
    } else {
        db.load_or_rebuild_standing_components_checkpoint(commit, query, name, R, policy)
            .await
    }
}

#[test]
fn named_component_checkpoints_resume_parallel_support_and_scc_splits_after_restart() {
    let ((), report) = run_async_under_lab(0x6363_6410, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        for strong in [false, true] {
            let vfs = MemVfs::new().unwrap();
            let path = vfs.database_dir();
            let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
                .await
                .unwrap();
            let wide = 1_u128 << 100;
            let mut seed = WriteBatch::new(R);
            for vertex in [0, 1, 2, 9, wide] {
                seed.create_vertex(VId(vertex), vec![], vec![]);
            }
            for (id, src, dst) in [(1, 0, 1), (2, 0, 1), (3, 1, 2), (4, 2, 0), (5, 2, wide)] {
                seed.add_edge(EId(id), VId(src), VId(dst), vec![]);
            }
            let mut other = WriteBatch::new(S);
            other.add_edge(EId(wide), VId(wide), VId(9), vec![]);
            db.write_atomic(&commit, vec![seed, other]).await.unwrap();
            let handle = if strong {
                db.register_standing_strong_components(&query, R, policy())
                    .unwrap()
            } else {
                db.register_standing_components(&query, R, policy())
                    .unwrap()
            };
            let saved = db
                .save_standing_components_checkpoint(&commit, &query, &handle, "components")
                .await
                .unwrap();
            let mut partial = WriteBatch::new(R);
            partial.delete_edge(EId(1));
            db.write(&commit, partial).await.unwrap();
            let mut property_only = WriteBatch::new(S);
            property_only.set_vertex_property(
                VId(9),
                PropertyKeyId(1),
                Some(CanonicalScalar::Int(7)),
            );
            let head = db.write(&commit, property_only).await.unwrap();
            db.compact(&commit).await.unwrap();
            drop(db);

            let mut db = Database::open_with_vfs(&commit, vfs.clone(), &path, keys())
                .await
                .unwrap();
            let before_window = db.delta_index().unwrap().clone();
            let no_scan = GqlQueryPolicy::new(0, 100, 10_000_000, 10_000_000);
            let (restored, outcome) =
                load_components(&mut db, &commit, &query, "components", strong, no_scan)
                    .await
                    .unwrap();
            assert!(matches!(outcome, fgdb::DerivedCheckpointOutcome::CatchUp {
                watermark_seq, head_seq, commits_replayed: 2, ..
            } if watermark_seq == saved && head_seq == head));
            assert_eq!(db.delta_index().unwrap(), &before_window);
            assert!(
                db.standing_component_delta(&query, &restored)
                    .unwrap()
                    .is_none()
            );
            check_checkpoint(&db, &query, &restored, strong);

            // Exact cumulative restore budgets include kernel reconstruction
            // and both replay ticks, not a fresh allowance for each phase.
            let used = *db
                .standing_components(&query, &restored)
                .unwrap()
                .last_maintenance();
            for tight in [
                GqlQueryPolicy::new(0, 100, used.work_units - 1, used.scratch_entries),
                GqlQueryPolicy::new(0, 100, used.work_units, used.scratch_entries - 1),
                GqlQueryPolicy::new(0, 4, used.work_units, used.scratch_entries),
            ] {
                assert!(
                    load_components(&mut db, &commit, &query, "components", strong, tight,)
                        .await
                        .is_err()
                );
                check_checkpoint(&db, &query, &restored, strong);
            }
            let (exact, _) = load_components(
                &mut db,
                &commit,
                &query,
                "components",
                strong,
                GqlQueryPolicy::new(0, 100, used.work_units, used.scratch_entries),
            )
            .await
            .unwrap();
            check_checkpoint(&db, &query, &exact, strong);

            let before_split = checkpoint_oracle(&db, R, strong);
            let mut last_support = WriteBatch::new(R);
            last_support.delete_edge(EId(2));
            db.write(&commit, last_support).await.unwrap();
            check_checkpoint(&db, &query, &restored, strong);
            check_checkpoint_delta(&db, &query, &restored, strong, &before_split);
            // A cascade also retracts the unselected-relation EId retained by
            // the checkpoint. Losing that input would fail this later tick.
            let mut cascade = WriteBatch::new(S);
            cascade.delete_vertex(VId(wide));
            db.write(&commit, cascade).await.unwrap();
            check_checkpoint(&db, &query, &restored, strong);
            db.save_standing_components_checkpoint(&commit, &query, &restored, "components")
                .await
                .unwrap();
            let expected = checkpoint_oracle(&db, R, strong);
            drop(db);
            let mut db = Database::open_with_vfs(&commit, vfs, &path, keys())
                .await
                .unwrap();
            let (restored, outcome) =
                load_components(&mut db, &commit, &query, "components", strong, no_scan)
                    .await
                    .unwrap();
            assert!(matches!(
                outcome,
                fgdb::DerivedCheckpointOutcome::CatchUp {
                    commits_replayed: 0,
                    ..
                }
            ));
            assert_eq!(checkpoint_oracle(&db, R, strong), expected);
            assert!(
                db.standing_component_delta(&query, &restored)
                    .unwrap()
                    .is_none()
            );
            check_checkpoint(&db, &query, &restored, strong);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn whole_graph_checkpoints_restore_cross_relation_cycles_and_retract_last_support() {
    let ((), report) = run_async_under_lab(0x6363_6412, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        let vfs = MemVfs::new().unwrap();
        let path = vfs.database_dir();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
            .await
            .unwrap();
        let a = VId(1);
        let b = VId(1_u128 << 100);
        let isolate = VId(9);
        let mut r = WriteBatch::new(R);
        for vertex in [a, b, isolate] {
            r.create_vertex(vertex, vec![], vec![]);
        }
        r.add_edge(EId(1), a, b, vec![]);
        r.add_edge(EId(2), b, a, vec![]);
        let mut s = WriteBatch::new(S);
        s.add_edge(EId(3), a, b, vec![]);
        let saved = db.write_atomic(&commit, vec![r, s]).await.unwrap();
        let weak = db
            .register_standing_components(&query, None, policy())
            .unwrap();
        let strong = db
            .register_standing_strong_components(&query, None, policy())
            .unwrap();
        for (handle, name) in [(&weak, "whole-weak"), (&strong, "whole-strong")] {
            assert_eq!(
                db.save_standing_components_checkpoint(&commit, &query, handle, name)
                    .await
                    .unwrap(),
                saved
            );
        }
        let mut retract = WriteBatch::new(R);
        retract.delete_edge(EId(1));
        let head = db.write(&commit, retract).await.unwrap();
        drop(db);

        let mut db = Database::open_with_vfs(&commit, vfs, &path, keys())
            .await
            .unwrap();
        let no_scan = GqlQueryPolicy::new(0, 100, 10_000_000, 10_000_000);
        let (weak, weak_outcome) = db
            .load_or_rebuild_standing_components_checkpoint(
                &commit,
                &query,
                "whole-weak",
                None,
                no_scan,
            )
            .await
            .unwrap();
        let (strong, strong_outcome) = db
            .load_or_rebuild_standing_strong_components_checkpoint(
                &commit,
                &query,
                "whole-strong",
                None,
                no_scan,
            )
            .await
            .unwrap();
        for (handle, outcome) in [(&weak, weak_outcome), (&strong, strong_outcome)] {
            assert!(
                matches!(outcome, fgdb::DerivedCheckpointOutcome::CatchUp { watermark_seq, head_seq, commits_replayed: 1, .. } if watermark_seq == saved && head_seq == head)
            );
            assert_eq!(db.standing_component(&query, handle, b).unwrap(), Some(a));
            assert_eq!(
                db.standing_component(&query, handle, isolate).unwrap(),
                Some(isolate)
            );
            assert!(
                db.standing_component_delta(&query, handle)
                    .unwrap()
                    .is_none()
            );
        }
        // The checkpoint and caller both name strong components, but R alone
        // has no cycle after the replayed deletion.
        let (only_r, mismatched) = db
            .load_or_rebuild_standing_strong_components_checkpoint(
                &commit,
                &query,
                "whole-strong",
                R,
                policy(),
            )
            .await
            .unwrap();
        assert!(matches!(
            mismatched,
            fgdb::DerivedCheckpointOutcome::RebuiltFromChronicle {
                reason: fgdb::DerivedRebuildReason::CorruptOrIncompatible
            }
        ));
        assert_eq!(db.standing_component(&query, &only_r, b).unwrap(), Some(b));

        let mut reverse = WriteBatch::new(R);
        reverse.delete_edge(EId(2));
        db.write(&commit, reverse).await.unwrap();
        assert_eq!(db.standing_component(&query, &strong, b).unwrap(), Some(b));
        assert_eq!(db.standing_component(&query, &weak, b).unwrap(), Some(a));
        let mut last = WriteBatch::new(S);
        last.delete_edge(EId(3));
        db.write(&commit, last).await.unwrap();
        assert_eq!(db.standing_component(&query, &weak, b).unwrap(), Some(b));
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn component_checkpoint_modes_relations_and_missing_files_rebuild_explicitly() {
    let ((), report) = run_async_under_lab(0x6363_6411, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(R);
        seed.create_vertex(VId(1), vec![], vec![]);
        seed.create_vertex(VId(2), vec![], vec![]);
        seed.add_edge(EId(1), VId(1), VId(2), vec![]);
        db.write(&commit, seed).await.unwrap();
        let (weak, missing) = load_components(&mut db, &commit, &query, "missing", false, policy())
            .await
            .unwrap();
        assert_eq!(
            missing,
            fgdb::DerivedCheckpointOutcome::RebuiltFromChronicle {
                reason: fgdb::DerivedRebuildReason::Missing,
            }
        );
        db.save_standing_components_checkpoint(&commit, &query, &weak, "same")
            .await
            .unwrap();
        let (strong, mismatched) =
            load_components(&mut db, &commit, &query, "same", true, policy())
                .await
                .unwrap();
        assert_eq!(
            mismatched,
            fgdb::DerivedCheckpointOutcome::RebuiltFromChronicle {
                reason: fgdb::DerivedRebuildReason::CorruptOrIncompatible,
            }
        );
        check_checkpoint(&db, &query, &strong, true);
        let (_, mismatch) = db
            .load_or_rebuild_standing_components_checkpoint(&commit, &query, "same", S, policy())
            .await
            .unwrap();
        assert_eq!(
            mismatch,
            fgdb::DerivedCheckpointOutcome::RebuiltFromChronicle {
                reason: fgdb::DerivedRebuildReason::CorruptOrIncompatible,
            }
        );
        let reachability = db
            .register_standing_reachability(&query, R, policy())
            .unwrap();
        assert!(matches!(
            db.save_standing_components_checkpoint(&commit, &query, &reachability, "wrong-kind",)
                .await,
            Err(fgdb::DerivedCheckpointError::Standing(
                StandingQueryError::Unsupported
            ))
        ));
        assert!(matches!(
            db.save_standing_components_checkpoint(&commit, &query, &weak, "",)
                .await,
            Err(fgdb::DerivedCheckpointError::EmptyName)
        ));
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
