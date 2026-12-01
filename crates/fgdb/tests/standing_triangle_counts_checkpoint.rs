//! Durable per-vertex analytics are checked against an independent simple-graph
//! oracle through real commits, detached checkpoint replay and ordinary reopen.
//! A restored arrangement is a new delivery baseline, not a saved subscriber.

use asupersync::fs::Vfs;
use asupersync::lab::run_async_under_lab;
use fgdb::{
    Database, DatabaseKeys, DerivedCheckpointError, DerivedCheckpointOutcome, DerivedRebuildReason,
    MemVfs, QueryValue, StandingQueryError, StandingQueryFailure, StandingQueryHandle, WriteBatch,
};
use fgdb_delta_types::{PropertyKeyId, RelationId};
use fgdb_gql::algebra::GraphValue;
use fgdb_gql::{GqlParameters, GqlQueryPolicy, GraphSymbol, GraphSymbolKind};
use fgdb_types::context::SimulationCheckpointProbe;
use fgdb_types::{
    CanonicalF64, CanonicalScalar, CommitCx, CommitSeq, DatabaseSecurityNamespaceId, EId,
    PurposeContexts, QueryCx, VId,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const R: RelationId = RelationId(1);
const S: RelationId = RelationId(2);
const WIDE: u128 = 1_u128 << 100;

#[derive(Clone, Copy, Debug)]
enum Output {
    Triangles,
    Clustering,
}

impl Output {
    fn column(self) -> &'static str {
        match self {
            Self::Triangles => "triangles",
            Self::Clustering => "score",
        }
    }

    fn register(
        self,
        db: &mut Database<MemVfs>,
        cx: &QueryCx,
        relation: Option<RelationId>,
    ) -> StandingQueryHandle {
        match self {
            Self::Triangles => db.register_standing_triangle_counts(cx, relation, policy()),
            Self::Clustering => {
                db.register_standing_clustering_coefficients(cx, relation, policy())
            }
        }
        .unwrap()
    }

    async fn load(
        self,
        db: &mut Database<MemVfs>,
        commit: &CommitCx,
        query: &QueryCx,
        name: &str,
        relation: Option<RelationId>,
        policy: GqlQueryPolicy,
    ) -> Result<(StandingQueryHandle, DerivedCheckpointOutcome), DerivedCheckpointError> {
        match self {
            Self::Triangles => {
                db.load_or_rebuild_standing_triangle_counts_checkpoint(
                    commit, query, name, relation, policy,
                )
                .await
            }
            Self::Clustering => {
                db.load_or_rebuild_standing_clustering_coefficients_checkpoint(
                    commit, query, name, relation, policy,
                )
                .await
            }
        }
    }
}

fn keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0xe1; 32],
        DatabaseSecurityNamespaceId([0xe2; 32]),
        [0xe3; 32],
    )
}

fn policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(100_000, 100_000, 10_000_000, 10_000_000)
}

fn no_scan() -> GqlQueryPolicy {
    GqlQueryPolicy::new(0, 100_000, 10_000_000, 10_000_000)
}

fn assert_send<T: Send>(value: T) -> T {
    value
}

fn seed() -> WriteBatch {
    let mut batch = WriteBatch::new(R);
    for id in [0, 1, 2, 3, WIDE] {
        batch.create_vertex(VId(id), vec![], vec![]);
    }
    for (id, source, target) in [
        (10, 0, 1),
        (11, 1, 0),
        (12, 0, 1),
        (13, 1, 2),
        (14, 2, 0),
        (15, 2, 3),
        (16, 3, 3),
        (17, 0, 0),
    ] {
        batch.add_edge(EId(id), VId(source), VId(target), vec![]);
    }
    batch
}

type Values = BTreeMap<VId, CanonicalScalar>;

// Build simple undirected neighborhoods from the visible physical graph. For
// each vertex independently enumerate adjacent neighbor pairs. No maintained
// triangle kernel, checkpoint decoder or Prism routine participates.
fn oracle(db: &Database<MemVfs>, relation: Option<RelationId>, output: Output) -> Values {
    let mut neighbors: BTreeMap<_, BTreeSet<_>> = db
        .vertices()
        .unwrap()
        .into_iter()
        .map(|row| (row.vid, BTreeSet::new()))
        .collect();
    for edge in db.edges().unwrap() {
        let edge = edge.entry;
        if relation.is_some_and(|selected| edge.relation != selected) || edge.src == edge.dst {
            continue;
        }
        assert!(neighbors.contains_key(&edge.src) && neighbors.contains_key(&edge.dst));
        neighbors.get_mut(&edge.src).unwrap().insert(edge.dst);
        neighbors.get_mut(&edge.dst).unwrap().insert(edge.src);
    }
    neighbors
        .iter()
        .map(|(&vertex, adjacent)| {
            let adjacent: Vec<_> = adjacent.iter().copied().collect();
            let mut links = 0_i64;
            for (i, first) in adjacent.iter().enumerate() {
                for second in adjacent.iter().skip(i + 1) {
                    if neighbors[first].contains(second) {
                        links += 1;
                    }
                }
            }
            let value = match output {
                Output::Triangles => CanonicalScalar::Int(links),
                Output::Clustering => {
                    let degree = adjacent.len();
                    let score = if degree < 2 {
                        0.0
                    } else {
                        links as f64 / ((degree * (degree - 1)) / 2) as f64
                    };
                    CanonicalScalar::Float(CanonicalF64::new(score))
                }
            };
            (vertex, value)
        })
        .collect()
}

fn check(
    db: &Database<MemVfs>,
    query: &QueryCx,
    handle: &StandingQueryHandle,
    relation: Option<RelationId>,
    output: Output,
) -> Values {
    let expected = oracle(db, relation, output);
    assert_eq!(
        db.standing_native_columns(query, handle).unwrap(),
        &["vertex".to_owned(), output.column().to_owned()]
    );
    let (frontier, bag) = db.standing_native_bag(query, handle, policy()).unwrap();
    assert_eq!(frontier, db.frontier().unwrap());
    let actual: Values = bag
        .iter()
        .map(|(row, weight)| {
            assert_eq!(weight.to_i128(), Some(1));
            let [
                QueryValue::Value(GraphValue::Vertex(vertex)),
                QueryValue::Value(GraphValue::Scalar(value)),
            ] = row.as_slice()
            else {
                panic!("unexpected analytic row: {row:?}");
            };
            (*vertex, value.clone())
        })
        .collect();
    assert_eq!(actual.len(), bag.len(), "one row per live vertex");
    assert_eq!(actual, expected, "{output:?}, relation {relation:?}");
    actual
}

fn cells(vertex: VId, value: &CanonicalScalar) -> Vec<QueryValue> {
    vec![
        QueryValue::Value(GraphValue::Vertex(vertex)),
        QueryValue::Value(GraphValue::Scalar(value.clone())),
    ]
}

fn check_delta(
    db: &Database<MemVfs>,
    query: &QueryCx,
    handle: &StandingQueryHandle,
    from: CommitSeq,
    before: &Values,
    after: &Values,
) {
    let mut expected = BTreeMap::<_, i128>::new();
    for (&vertex, value) in before {
        *expected.entry(cells(vertex, value)).or_default() -= 1;
    }
    for (&vertex, value) in after {
        *expected.entry(cells(vertex, value)).or_default() += 1;
    }
    expected.retain(|_, weight| *weight != 0);
    let (frontier, delta) = db
        .standing_native_delta(query, handle, from, policy())
        .unwrap();
    assert_eq!(frontier, db.frontier().unwrap());
    let actual: BTreeMap<_, _> = delta
        .iter()
        .map(|(row, weight)| (row.clone(), weight.to_i128().unwrap()))
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn reopened_counts_and_clustering_replay_without_scans_then_emit_exact_signed_changes() {
    let ((), report) = run_async_under_lab(0x7472_7801, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        for output in [Output::Triangles, Output::Clustering] {
            for relation in [Some(R), Some(S), None] {
                let vfs = MemVfs::new().unwrap();
                let mut db =
                    Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                        .await
                        .unwrap();
                let watermark = db.write(&commit, seed()).await.unwrap();
                let original = output.register(&mut db, &query, relation);
                check(&db, &query, &original, relation, output);
                assert_eq!(
                    db.save_standing_triangle_counts_checkpoint(
                        &commit, &query, &original, "values",
                    )
                    .await
                    .unwrap(),
                    watermark
                );
                let path = vfs
                    .database_dir()
                    .join(db.standing_triangle_counts_checkpoint_relative_path("values"));
                let saved = vfs.read(&path).await.unwrap();
                drop(db);

                let mut db =
                    Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                        .await
                        .unwrap();
                let (restored, outcome) = assert_send(output.load(
                    &mut db,
                    &commit,
                    &query,
                    "values",
                    relation,
                    no_scan(),
                ))
                .await
                .unwrap();
                assert!(matches!(outcome, DerivedCheckpointOutcome::CatchUp {
                    watermark_seq, head_seq, commits_replayed: 0, ..
                } if watermark_seq == watermark && head_seq == watermark));
                let before = check(&db, &query, &restored, relation, output);

                // A physical support retraction and loop deletion change no
                // simple-graph count or coefficient, but still advance the cut.
                let mut partial = WriteBatch::new(R);
                partial.delete_edge(EId(10));
                partial.delete_edge(EId(16));
                let at = db.write(&commit, partial).await.unwrap();
                let after = check(&db, &query, &restored, relation, output);
                assert_eq!(after, before);
                check_delta(&db, &query, &restored, watermark, &before, &after);

                // None includes relation types first introduced after the
                // checkpoint. Explicit selectors retain their exact scope.
                let mut other = WriteBatch::new(S);
                other.add_edge(EId(20), VId(0), VId(3), vec![]);
                other.add_edge(EId(21), VId(3), VId(1), vec![]);
                let next = db.write(&commit, other).await.unwrap();
                let before = after;
                let after = check(&db, &query, &restored, relation, output);
                check_delta(&db, &query, &restored, at, &before, &after);
                let mut last = WriteBatch::new(R);
                last.delete_edge(EId(11));
                last.delete_edge(EId(12));
                let head = db.write(&commit, last).await.unwrap();
                let before = after;
                let after = check(&db, &query, &restored, relation, output);
                check_delta(&db, &query, &restored, next, &before, &after);
                drop(db);

                let mut db =
                    Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                        .await
                        .unwrap();
                let retained = db.delta_index().unwrap().clone();
                let (restored, outcome) = output
                    .load(&mut db, &commit, &query, "values", relation, no_scan())
                    .await
                    .unwrap();
                assert!(matches!(outcome, DerivedCheckpointOutcome::CatchUp {
                    watermark_seq, head_seq, commits_replayed: 3, ..
                } if watermark_seq == watermark && head_seq == head));
                assert_eq!(db.delta_index().unwrap(), &retained);
                assert_eq!(vfs.read(&path).await.unwrap(), saved);
                let before = check(&db, &query, &restored, relation, output);
                assert_eq!(before, after);
                assert!(matches!(
                    db.standing_native_delta(&query, &restored, next, policy()),
                    Err(StandingQueryError::DeltaUnavailable { .. })
                ));

                // Cascades include unselected relation records; retaining only
                // projected edges in the checkpoint would fail this successor.
                let mut cascade = WriteBatch::new(S);
                cascade.delete_vertex(VId(2));
                cascade.create_vertex(VId(6), vec![], vec![]);
                db.write(&commit, cascade).await.unwrap();
                let after = check(&db, &query, &restored, relation, output);
                assert!(!after.contains_key(&VId(2)));
                assert!(after.contains_key(&VId(WIDE)) && after.contains_key(&VId(6)));
                check_delta(&db, &query, &restored, head, &before, &after);
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn decode_and_complete_tail_share_limits_and_failed_restores_preserve_live_state() {
    let ((), report) = run_async_under_lab(0x7472_7802, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        for output in [Output::Triangles, Output::Clustering] {
            let vfs = MemVfs::new().unwrap();
            let mut db =
                Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                    .await
                    .unwrap();
            db.write(&commit, seed()).await.unwrap();
            let original = output.register(&mut db, &query, None);
            db.save_standing_triangle_counts_checkpoint(&commit, &query, &original, "bounded")
                .await
                .unwrap();
            let path = vfs
                .database_dir()
                .join(db.standing_triangle_counts_checkpoint_relative_path("bounded"));
            let saved = vfs.read(&path).await.unwrap();
            for id in [6, 7] {
                let mut batch = WriteBatch::new(S);
                batch.create_vertex(VId(id), vec![], vec![]);
                batch.add_edge(EId(30 + id), VId(0), VId(id), vec![]);
                db.write(&commit, batch).await.unwrap();
            }
            let mut last = WriteBatch::new(R);
            last.delete_edge(EId(13));
            db.write(&commit, last).await.unwrap();
            drop(db);
            let mut db = Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                .await
                .unwrap();
            let retained = db.delta_index().unwrap().clone();
            let probe = Arc::new(SimulationCheckpointProbe::new(None));
            let observed = query.with_checkpoint_probe(Arc::clone(&probe));
            let (healthy, outcome) = output
                .load(&mut db, &commit, &observed, "bounded", None, no_scan())
                .await
                .unwrap();
            assert!(matches!(
                outcome,
                DerivedCheckpointOutcome::CatchUp {
                    commits_replayed: 3,
                    ..
                }
            ));
            let expected = check(&db, &query, &healthy, None, output);
            assert_eq!(expected.len(), 7);
            let stats: Vec<_> = db
                .standing_query_node_stats(&query, &healthy)
                .unwrap()
                .copied()
                .collect();
            assert_eq!(stats.len(), 1);
            let used = stats[0];
            assert!(used.work_units > 0 && used.scratch_entries > 0);
            for (denied, reason) in [
                (
                    GqlQueryPolicy::new(0, 100, used.work_units - 1, used.scratch_entries),
                    StandingQueryFailure::WorkBudget,
                ),
                (
                    GqlQueryPolicy::new(0, 100, used.work_units, used.scratch_entries - 1),
                    StandingQueryFailure::ScratchBudget,
                ),
                (
                    GqlQueryPolicy::new(0, 6, used.work_units, used.scratch_entries),
                    StandingQueryFailure::ResultBudget,
                ),
            ] {
                assert!(matches!(
                    output.load(&mut db, &commit, &query, "bounded", None, denied).await,
                    Err(DerivedCheckpointError::Standing(StandingQueryError::Maintenance(actual)))
                        if actual == reason
                ));
                assert_eq!(check(&db, &query, &healthy, None, output), expected);
                assert_eq!(db.delta_index().unwrap(), &retained);
                assert_eq!(vfs.read(&path).await.unwrap(), saved);
                assert_eq!(
                    db.standing_query_node_stats(&query, &healthy)
                        .unwrap()
                        .copied()
                        .collect::<Vec<_>>(),
                    stats
                );
            }
            let calls = probe.calls();
            assert!(calls > 2);
            for stop in [1, calls / 2, calls] {
                let interrupted = query
                    .with_checkpoint_probe(Arc::new(SimulationCheckpointProbe::new(Some(stop))));
                let error = output
                    .load(&mut db, &commit, &interrupted, "bounded", None, no_scan())
                    .await
                    .unwrap_err();
                assert!(matches!(
                    error,
                    DerivedCheckpointError::Interrupted(_)
                        | DerivedCheckpointError::Standing(StandingQueryError::Interrupted(_))
                        | DerivedCheckpointError::Standing(StandingQueryError::Maintenance(
                            StandingQueryFailure::Interrupted
                        ))
                ));
                assert_eq!(check(&db, &query, &healthy, None, output), expected);
                assert_eq!(db.delta_index().unwrap(), &retained);
                assert_eq!(vfs.read(&path).await.unwrap(), saved);
            }
            let (retry, retry_outcome) = output
                .load(
                    &mut db,
                    &commit,
                    &query,
                    "bounded",
                    None,
                    GqlQueryPolicy::new(0, 100, used.work_units, used.scratch_entries),
                )
                .await
                .unwrap();
            assert_eq!(retry_outcome, outcome);
            assert_eq!(check(&db, &query, &retry, None, output), expected);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn definition_mismatch_optional_damage_and_selected_parent_exports_keep_their_boundaries() {
    let ((), report) = run_async_under_lab(0x7472_7803, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        let vfs = MemVfs::new().unwrap();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        db.write(&commit, seed()).await.unwrap();
        let direct = Output::Triangles.register(&mut db, &query, Some(R));
        db.save_standing_triangle_counts_checkpoint(&commit, &query, &direct, "values")
            .await
            .unwrap();
        let path = vfs
            .database_dir()
            .join(db.standing_triangle_counts_checkpoint_relative_path("values"));
        let saved = vfs.read(&path).await.unwrap();
        for (output, relation) in [
            (Output::Clustering, Some(R)),
            (Output::Triangles, Some(S)),
            (Output::Triangles, None),
        ] {
            let (rebuilt, outcome) = output
                .load(&mut db, &commit, &query, "values", relation, policy())
                .await
                .unwrap();
            assert_eq!(
                outcome,
                DerivedCheckpointOutcome::RebuiltFromChronicle {
                    reason: DerivedRebuildReason::CorruptOrIncompatible,
                }
            );
            check(&db, &query, &rebuilt, relation, output);
            assert_eq!(vfs.read(&path).await.unwrap(), saved);
        }
        let source = db
            .register_standing_native(
                &query,
                "MATCH (a)-[:R]->(b) RETURN a,b",
                &GqlParameters::new(),
                |kind, name: &str| match (kind, name) {
                    (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(R)),
                    _ => None,
                },
                policy(),
            )
            .unwrap();
        let selected = db
            .register_standing_triangle_counts_from_rows(&query, &source, [0, 1], policy())
            .unwrap();
        let clustering = db
            .register_standing_clustering_coefficients_from_rows(&query, &source, [0, 1], policy())
            .unwrap();
        let components = db
            .register_standing_components(&query, R, policy())
            .unwrap();
        for refused in [&selected, &clustering, &components] {
            assert!(matches!(
                db.save_standing_triangle_counts_checkpoint(&commit, &query, refused, "values")
                    .await,
                Err(DerivedCheckpointError::Standing(
                    StandingQueryError::Unsupported
                ))
            ));
            assert_eq!(vfs.read(&path).await.unwrap(), saved);
        }
        let mut foreign = Database::open_memory(&commit, keys()).await.unwrap();
        assert!(matches!(
            foreign
                .save_standing_triangle_counts_checkpoint(&commit, &query, &direct, "values")
                .await,
            Err(DerivedCheckpointError::Standing(
                StandingQueryError::ForeignHandle
            ))
        ));
        assert!(matches!(
            db.save_standing_triangle_counts_checkpoint(&commit, &query, &direct, "")
                .await,
            Err(DerivedCheckpointError::EmptyName)
        ));
        assert!(matches!(
            Output::Triangles
                .load(&mut db, &commit, &query, "", Some(R), policy())
                .await,
            Err(DerivedCheckpointError::EmptyName)
        ));
        let (missing, outcome) = Output::Clustering
            .load(&mut db, &commit, &query, "absent", Some(R), policy())
            .await
            .unwrap();
        assert_eq!(
            outcome,
            DerivedCheckpointOutcome::RebuiltFromChronicle {
                reason: DerivedRebuildReason::Missing,
            }
        );
        check(&db, &query, &missing, Some(R), Output::Clustering);

        let root_path = vfs.database_dir().join("manifest.root");
        let manifest = vfs.read(&root_path).await.unwrap();
        let retained = db.delta_index().unwrap().clone();
        vfs.write(&path, b"truncated optional triangle counts")
            .await
            .unwrap();
        assert!(matches!(
            Output::Triangles
                .load(&mut db, &commit, &query, "values", Some(R), no_scan())
                .await,
            Err(DerivedCheckpointError::Standing(
                StandingQueryError::Maintenance(StandingQueryFailure::SnapshotBudget)
            ))
        ));
        let (rebuilt, outcome) = Output::Triangles
            .load(&mut db, &commit, &query, "values", Some(R), policy())
            .await
            .unwrap();
        assert_eq!(
            outcome,
            DerivedCheckpointOutcome::RebuiltFromChronicle {
                reason: DerivedRebuildReason::CorruptOrIncompatible,
            }
        );
        check(&db, &query, &rebuilt, Some(R), Output::Triangles);
        check(&db, &query, &direct, Some(R), Output::Triangles);
        assert_eq!(vfs.read(&root_path).await.unwrap(), manifest);
        assert_eq!(db.delta_index().unwrap(), &retained);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn authentic_checkpoints_ahead_of_or_from_another_history_never_supply_ghost_vertices() {
    let ((), report) = run_async_under_lab(0x7472_7804, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        for output in [Output::Triangles, Output::Clustering] {
            let source_vfs = MemVfs::new().unwrap();
            let mut source = Database::create_with_vfs(
                &commit,
                source_vfs.clone(),
                source_vfs.database_dir(),
                keys(),
            )
            .await
            .unwrap();
            source.write(&commit, seed()).await.unwrap();
            let mut extra = WriteBatch::new(S);
            extra.create_vertex(VId(77), vec![], vec![]);
            extra.add_edge(EId(99), VId(77), VId(0), vec![]);
            let watermark = source.write(&commit, extra).await.unwrap();
            let handle = output.register(&mut source, &query, None);
            source
                .save_standing_triangle_counts_checkpoint(&commit, &query, &handle, "values")
                .await
                .unwrap();
            let relative = source.standing_triangle_counts_checkpoint_relative_path("values");
            let checkpoint = source_vfs
                .read(&source_vfs.database_dir().join(&relative))
                .await
                .unwrap();

            let target_vfs = MemVfs::new().unwrap();
            let mut target = Database::create_with_vfs(
                &commit,
                target_vfs.clone(),
                target_vfs.database_dir(),
                keys(),
            )
            .await
            .unwrap();
            let head = target.write(&commit, seed()).await.unwrap();
            let target_path = target_vfs.database_dir().join(relative);
            target_vfs
                .create_dir_all(target_path.parent().unwrap())
                .await
                .unwrap();
            target_vfs.write(&target_path, &checkpoint).await.unwrap();
            drop(target);
            let mut target = Database::open_with_vfs(
                &commit,
                target_vfs.clone(),
                target_vfs.database_dir(),
                keys(),
            )
            .await
            .unwrap();
            let (restored, outcome) = output
                .load(&mut target, &commit, &query, "values", None, policy())
                .await
                .unwrap();
            assert_eq!(
                outcome,
                DerivedCheckpointOutcome::RebuiltFromChronicle {
                    reason: DerivedRebuildReason::AheadOfChronicleHead {
                        watermark_seq: watermark,
                        head_seq: head,
                    },
                }
            );
            assert!(!check(&target, &query, &restored, None, output).contains_key(&VId(77)));

            let mut divergent = WriteBatch::new(S);
            divergent.create_vertex(VId(88), vec![], vec![]);
            divergent.set_vertex_property(VId(0), PropertyKeyId(1), Some(CanonicalScalar::Int(88)));
            assert_eq!(target.write(&commit, divergent).await.unwrap(), watermark);
            drop(target);
            let mut target = Database::open_with_vfs(
                &commit,
                target_vfs.clone(),
                target_vfs.database_dir(),
                keys(),
            )
            .await
            .unwrap();
            let (restored, outcome) = output
                .load(&mut target, &commit, &query, "values", None, policy())
                .await
                .unwrap();
            assert_eq!(
                outcome,
                DerivedCheckpointOutcome::RebuiltFromChronicle {
                    reason: DerivedRebuildReason::ChainMismatch {
                        watermark_seq: watermark
                    },
                }
            );
            let result = check(&target, &query, &restored, None, output);
            assert!(!result.contains_key(&VId(77)));
            assert!(result.contains_key(&VId(88)));
            assert_eq!(target_vfs.read(&target_path).await.unwrap(), checkpoint);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
