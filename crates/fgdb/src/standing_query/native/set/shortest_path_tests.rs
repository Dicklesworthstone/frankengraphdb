use super::*;
use crate::{DatabaseKeys, MemVfs, WriteBatch};
use asupersync::lab::run_async_under_lab;
use fgdb_delta_types::{LabelId, LimbLimit, PropertyKeyId, ZWeight};
use fgdb_gql::algebra::GraphValue;
use fgdb_gql::{GqlParameters, GraphSymbol, GraphSymbolKind};
use fgdb_types::{CanonicalScalar, DatabaseSecurityNamespaceId, EId, PurposeContexts};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const R: RelationId = RelationId(1);
const L: LabelId = LabelId(1);
const LIMBS: LimbLimit = LimbLimit::new(4);

fn policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(100_000, 100_000, 10_000_000, 10_000_000)
}

fn keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0x8d; 32],
        DatabaseSecurityNamespaceId([0x8e; 32]),
        [0x8f; 32],
    )
}

fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(R)),
        (GraphSymbolKind::Label, "L") => Some(GraphSymbol::Label(L)),
        _ => None,
    }
}

fn seed() -> WriteBatch {
    let mut batch = WriteBatch::new(R);
    for vertex in 0..8 {
        batch.create_vertex(VId(vertex), vec![L], vec![]);
    }
    batch.create_vertex(VId(u128::MAX), vec![L], vec![]);
    for (id, source, target) in [
        (10, 0, 1),
        (11, 1, 2),
        (12, 2, 3),
        (13, 3, 1),
        (14, 0, 4),
        (15, 4, 5),
        (16, 0, 1),
        (17, 5, 6),
        (18, 6, 3),
        (19, 0, 0),
        (20, 7, 0),
        (21, 6, u128::MAX),
    ] {
        batch.add_edge(EId(id), VId(source), VId(target), vec![]);
    }
    batch
}

fn call(direction: &str, cutoff: Option<u64>, labelled: bool) -> String {
    let cutoff = cutoff.map_or_else(|| "NULL".into(), |value| value.to_string());
    let label = if labelled { "label => 'L'," } else { "" };
    format!(
        "CALL fnx.single_source_shortest_path_length(\
        source => 0, cutoff => {cutoff}, relation => 'R', {label}\
        direction => '{direction}', parallel => 'collapse', self_loops => 'keep') \
        YIELD distance AS hops,vertex AS node RETURN node,hops"
    )
}

fn result_bag(result: QueryResult) -> ZSet<Vec<QueryValue>> {
    let QueryResult::Rows { rows, .. } = result else {
        panic!("distance rows");
    };
    ZSet::from_updates(
        rows.into_iter().map(|row| (row, ZWeight::ONE)),
        LIMBS,
        &mut |_| Ok::<_, ()>(()),
    )
    .unwrap()
}

fn eager(
    db: &Database<MemVfs>,
    cx: &QueryCx,
    text: &str,
    params: &GqlParameters,
) -> ZSet<Vec<QueryValue>> {
    result_bag(
        db.query(cx, text, params, symbols, policy())
            .unwrap_or_else(|error| panic!("{text}: {error:?}")),
    )
}

// Independent breadth-first search over complete database rows. This does not
// use the delta kernel, its orientation adapter or Prism's distance execution.
fn oracle(
    db: &Database<MemVfs>,
    direction: &str,
    cutoff: Option<u64>,
    labelled: bool,
) -> ZSet<Vec<QueryValue>> {
    let live: BTreeSet<_> = db
        .vertices()
        .unwrap()
        .iter()
        .filter(|vertex| !labelled || vertex.labels.contains(&L))
        .map(|vertex| vertex.vid)
        .collect();
    assert!(live.contains(&VId(0)));
    let mut arcs = BTreeSet::new();
    for edge in db.edges().unwrap().iter() {
        let edge = &edge.entry;
        if edge.relation != R || !live.contains(&edge.src) || !live.contains(&edge.dst) {
            continue;
        }
        if direction != "reversed" {
            arcs.insert((edge.src, edge.dst));
        }
        if direction != "directed" {
            arcs.insert((edge.dst, edge.src));
        }
    }
    let mut distances = BTreeMap::from([(VId(0), 0_u64)]);
    let mut queue = VecDeque::from([VId(0)]);
    while let Some(vertex) = queue.pop_front() {
        let depth = distances[&vertex];
        if cutoff == Some(depth) {
            continue;
        }
        for &(left, right) in &arcs {
            if left == vertex && !distances.contains_key(&right) {
                distances.insert(right, depth + 1);
                queue.push_back(right);
            }
        }
    }
    ZSet::from_updates(
        distances.into_iter().map(|(vertex, depth)| {
            (
                vec![
                    QueryValue::Value(GraphValue::Vertex(vertex)),
                    QueryValue::Value(GraphValue::Scalar(CanonicalScalar::Int(
                        i64::try_from(depth).unwrap(),
                    ))),
                ],
                ZWeight::ONE,
            )
        }),
        LIMBS,
        &mut |_| Ok::<_, ()>(()),
    )
    .unwrap()
}

#[test]
fn native_shortest_paths_match_batch_and_independent_bfs_across_complete_ticks() {
    let ((), report) = run_async_under_lab(0x6e73_7001, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        db.write(&commit, seed()).await.unwrap();
        let mut hidden_relation = WriteBatch::new(RelationId(2));
        hidden_relation.add_edge(EId(90), VId(0), VId(6), vec![]);
        db.write(&commit, hidden_relation).await.unwrap();
        let params = GqlParameters::new();
        let mut cases = Vec::new();
        for direction in ["directed", "reversed", "undirected"] {
            for cutoff in [None, Some(0), Some(1), Some(3)] {
                for labelled in [false, true] {
                    let text = call(direction, cutoff, labelled);
                    let prepared = PreparedNativeRead::prepare(&text, &params, symbols).unwrap();
                    let (bound, width) = prepared.subscription_footprint(&cx, &params).unwrap();
                    assert_eq!(width, 2);
                    let before = db.standing_queries.len();
                    let handle = prepared
                        .register_standing(&mut db, &cx, &params, policy())
                        .unwrap_or_else(|error| panic!("{text}: {error:?}"));
                    assert!(db.standing_queries.len() - before <= usize::try_from(bound).unwrap());
                    assert_eq!(
                        db.standing_native_columns(&cx, &handle).unwrap(),
                        ["node", "hops"]
                    );
                    cases.push((text, direction, cutoff, labelled, handle));
                }
            }
        }
        let grouped_text = call("directed", None, true).replace(
            "RETURN node,hops",
            "RETURN hops,COUNT(*) AS members GROUP BY hops ORDER BY hops LIMIT 16",
        );
        let grouped = db
            .register_standing_native(&cx, &grouped_text, &params, symbols, policy())
            .unwrap();
        let page_text = format!(
            "{} ORDER BY hops,node LIMIT 3",
            call("undirected", None, false)
        );
        let page = db
            .register_standing_native(&cx, &page_text, &params, symbols, policy())
            .unwrap();
        for tick in 0..=9 {
            for (text, direction, cutoff, labelled, handle) in &cases {
                let (at, actual) = db.standing_native_bag(&cx, handle, policy()).unwrap();
                assert_eq!(at, db.frontier().unwrap());
                assert_eq!(
                    actual,
                    oracle(&db, direction, *cutoff, *labelled),
                    "tick={tick}: {text}"
                );
                assert_eq!(
                    actual,
                    eager(&db, &cx, text, &params),
                    "Prism tick={tick}: {text}"
                );
            }
            for (text, handle) in [(&grouped_text, &grouped), (&page_text, &page)] {
                assert_eq!(
                    db.standing_native_bag(&cx, handle, policy()).unwrap().1,
                    eager(&db, &cx, text, &params)
                );
            }
            if tick == 9 {
                break;
            }
            let mut change = WriteBatch::new(R);
            match tick {
                0 => {
                    change.set_vertex_property(
                        VId(0),
                        PropertyKeyId(1),
                        Some(CanonicalScalar::Bool(true)),
                    );
                }
                1 => {
                    change.delete_edge(EId(16));
                }
                2 => {
                    change.delete_edge(EId(10));
                }
                3 => {
                    change.add_edge(EId(30), VId(0), VId(2), vec![]);
                }
                4 => {
                    change.delete_vertex(VId(2));
                }
                5 => {
                    change.create_vertex(VId(8), vec![L], vec![]);
                    change.add_edge(EId(31), VId(5), VId(8), vec![]);
                }
                6 => {
                    change.set_vertex_label(VId(3), L, false);
                }
                7 => {
                    change.set_vertex_label(VId(3), L, true);
                }
                _ => {
                    change.delete_edge(EId(15));
                }
            }
            db.write(&commit, change).await.unwrap();
            if tick == 2 || tick == 6 {
                for (_, _, _, _, handle) in &cases {
                    db.rebuild_standing_query(&cx, handle, policy()).unwrap();
                }
                for handle in [&grouped, &page] {
                    db.rebuild_standing_query(&cx, handle, policy()).unwrap();
                }
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn shortest_path_missing_filtered_or_deleted_source_fences_without_empty_results() {
    let ((), report) = run_async_under_lab(0x6e73_7002, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        db.write(&commit, seed()).await.unwrap();
        let params = GqlParameters::new();
        let text = call("directed", None, true);
        let handle = db
            .register_standing_native(&cx, &text, &params, symbols, policy())
            .unwrap();
        let before = db.standing_queries.len();
        for suffix in ["", " LIMIT 0"] {
            let missing = format!("{}{suffix}", text.replace("source => 0", "source => 99"));
            assert!(matches!(
                db.register_standing_native(&cx, &missing, &params, symbols, policy()),
                Err(StandingQueryError::Maintenance(
                    StandingQueryFailure::UnknownAnalyticSource
                ))
            ));
            assert_eq!(db.standing_queries.len(), before);
            assert!(db.query(&cx, &missing, &params, symbols, policy()).is_err());
        }
        let basis = db.frontier().unwrap();
        let mut hidden = WriteBatch::new(R);
        hidden.set_vertex_label(VId(0), L, false);
        db.write(&commit, hidden).await.unwrap();
        assert!(db.standing_native_bag(&cx, &handle, policy()).is_err());
        let source = db
            .standing_queries
            .iter()
            .find_map(|query| match query {
                StandingQuery::ShortestPaths(query) if query.profile.source == VId(0) => {
                    Some(query)
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(source.frontier, basis);
        assert_eq!(
            source.failure,
            Some(StandingQueryFailure::UnknownAnalyticSource)
        );
        assert!(
            !source.rows().is_empty(),
            "retain accepted state behind the failure fence"
        );
        assert!(db.rebuild_standing_query(&cx, &handle, policy()).is_err());
        assert_eq!(db.standing_queries.len(), before);
        let mut visible = WriteBatch::new(R);
        visible.set_vertex_label(VId(0), L, true);
        db.write(&commit, visible).await.unwrap();
        db.rebuild_standing_query(&cx, &handle, policy()).unwrap();
        assert_eq!(
            db.standing_native_bag(&cx, &handle, policy()).unwrap().1,
            eager(&db, &cx, &text, &params)
        );
        let mut removed = WriteBatch::new(R);
        removed.delete_vertex(VId(0));
        db.write(&commit, removed).await.unwrap();
        assert!(db.standing_native_bag(&cx, &handle, policy()).is_err());
        assert!(db.query(&cx, &text, &params, symbols, policy()).is_err());
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn shortest_path_bound_parameters_and_admission_keep_the_registry_atomic() {
    let ((), report) = run_async_under_lab(0x6e73_7003, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        db.write(&commit, seed()).await.unwrap();
        let params = GqlParameters::new()
            .with_int64("source", 0)
            .unwrap()
            .with_int64("cutoff", 1)
            .unwrap();
        let text = "CALL fnx.single_source_shortest_path_length(args => [$source,$cutoff], relation => 'R',parallel => 'collapse') YIELD vertex,distance";
        let handle = db
            .register_standing_native(&cx, text, &params, symbols, policy())
            .unwrap();
        assert_eq!(
            db.standing_native_bag(&cx, &handle, policy()).unwrap().1,
            eager(&db, &cx, text, &params)
        );
        let before = db.standing_queries.len();
        for rejected in [
            text.replace("[$source,$cutoff]", "[$source+0,$cutoff]"),
            text.replace("parallel => 'collapse'", "parallel => 'reject'"),
            text.replace(
                "parallel => 'collapse'",
                "parallel => 'collapse',self_loops => 'reject'",
            ),
        ] {
            assert!(
                db.register_standing_native(&cx, &rejected, &params, symbols, policy())
                    .is_err()
            );
            assert_eq!(db.standing_queries.len(), before);
        }
        for tight in [
            GqlQueryPolicy::new(0, 100_000, 10_000_000, 10_000_000),
            GqlQueryPolicy::new(100_000, 0, 10_000_000, 10_000_000),
            GqlQueryPolicy::new(100_000, 100_000, 0, 10_000_000),
            GqlQueryPolicy::new(100_000, 100_000, 10_000_000, 0),
        ] {
            assert!(
                db.register_standing_native(&cx, text, &params, symbols, tight)
                    .is_err()
            );
            assert_eq!(db.standing_queries.len(), before);
        }
        db.rebuild_standing_query(&cx, &handle, policy()).unwrap();
        assert_eq!(
            db.standing_native_bag(&cx, &handle, policy()).unwrap().1,
            eager(&db, &cx, text, &params)
        );
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
