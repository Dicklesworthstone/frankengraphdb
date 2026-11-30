//! Directed-cycle maintenance through native circuits and replay delivery.
//! The full-source oracle uses indegree elimination, independently of SCCs.

use super::*;
use crate::{DatabaseKeys, MemVfs, WriteBatch};
use asupersync::lab::run_async_under_lab;
use fgdb_delta_types::{LabelId, LimbLimit, PropertyKeyId};
use fgdb_gql::algebra::GraphValue;
use fgdb_gql::{GqlParameters, GraphSymbol, GraphSymbolKind, PreparedGraphSetText};
use fgdb_types::{CanonicalScalar, DatabaseSecurityNamespaceId, EId, PurposeContexts};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const R: RelationId = RelationId(1);
const S: RelationId = RelationId(2);
const LIMBS: LimbLimit = LimbLimit::new(4);

fn policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(100_000, 1, 10_000_000, 10_000_000)
}
fn delivery() -> GqlQueryPolicy {
    // A one-row Boolean replacement has two signed delta occurrences.
    GqlQueryPolicy::new(0, 2, 10_000_000, 10_000_000)
}
fn keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0xd1; 32],
        DatabaseSecurityNamespaceId([0xd2; 32]),
        [0xd3; 32],
    )
}
fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(R)),
        (GraphSymbolKind::Relation, "S") => Some(GraphSymbol::Relation(S)),
        (GraphSymbolKind::Label, "L") => Some(GraphSymbol::Label(LabelId(1))),
        (GraphSymbolKind::Label, "M") => Some(GraphSymbol::Label(LabelId(2))),
        (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(PropertyKeyId(1))),
        (GraphSymbolKind::Label, name) => name
            .strip_prefix('L')
            .and_then(|id| id.parse::<u64>().ok())
            .map(|id| GraphSymbol::Label(LabelId(id))),
        (GraphSymbolKind::Relation, name) => name
            .strip_prefix('R')
            .and_then(|id| id.parse::<u64>().ok())
            .map(|id| GraphSymbol::Relation(RelationId(id))),
        _ => None,
    }
}
fn call(selection: &str, keep_self_loops: bool, reversed: bool) -> String {
    format!(
        "CALL fnx.is_directed_acyclic_graph({{{selection}direction:'{}',parallel:'collapse',self_loops:'{}'}}) \
         YIELD acyclic RETURN acyclic",
        if reversed { "reversed" } else { "directed" },
        if keep_self_loops { "keep" } else { "drop" },
    )
}
fn value(value: bool) -> Vec<QueryValue> {
    vec![QueryValue::Value(GraphValue::Scalar(
        CanonicalScalar::Bool(value),
    ))]
}
fn bag(answer: bool) -> ZSet<Vec<QueryValue>> {
    ZSet::from_updates([(value(answer), ZWeight::ONE)], LIMBS, &mut |_| {
        Ok::<_, ()>(())
    })
    .unwrap()
}
fn derivative(before: bool, after: bool) -> ZSet<Vec<QueryValue>> {
    ZSet::from_updates(
        [
            (value(before), ZWeight::from_i128(-1)),
            (value(after), ZWeight::ONE),
        ],
        LIMBS,
        &mut |_| Ok::<_, ()>(()),
    )
    .unwrap()
}
fn eager(db: &Database<MemVfs>, cx: &QueryCx, text: &str) -> ZSet<Vec<QueryValue>> {
    let QueryResult::Rows { columns, rows } = db
        .query(cx, text, &GqlParameters::new(), symbols, policy())
        .unwrap_or_else(|error| panic!("{text}: {error:?}"))
    else {
        panic!("native Boolean result");
    };
    assert_eq!(columns, ["acyclic"]);
    assert_eq!(rows.len(), 1);
    ZSet::from_updates(
        rows.into_iter().map(|row| (row, ZWeight::ONE)),
        LIMBS,
        &mut |_| Ok::<_, ()>(()),
    )
    .unwrap()
}

fn oracle(
    db: &Database<MemVfs>,
    relations: &[RelationId],
    labels: &[LabelId],
    keep_self_loops: bool,
    reversed: bool,
) -> bool {
    let vertices: BTreeSet<_> = db
        .vertices()
        .unwrap()
        .iter()
        .filter(|row| labels.is_empty() || labels.iter().any(|label| row.labels.contains(label)))
        .map(|row| row.vid)
        .collect();
    let edges: BTreeSet<_> = db
        .edges()
        .unwrap()
        .iter()
        .map(|row| &row.entry)
        .filter(|edge| {
            (relations.is_empty() || relations.contains(&edge.relation))
                && vertices.contains(&edge.src)
                && vertices.contains(&edge.dst)
                && (keep_self_loops || edge.src != edge.dst)
        })
        .map(|edge| {
            if reversed {
                (edge.dst, edge.src)
            } else {
                (edge.src, edge.dst)
            }
        })
        .collect();
    let mut indegree: BTreeMap<_, usize> = vertices.iter().map(|&vertex| (vertex, 0)).collect();
    for &(_, target) in &edges {
        *indegree.get_mut(&target).unwrap() += 1;
    }
    let mut ready: VecDeque<_> = indegree
        .iter()
        .filter_map(|(&vertex, &degree)| (degree == 0).then_some(vertex))
        .collect();
    let mut removed = 0;
    while let Some(vertex) = ready.pop_front() {
        removed += 1;
        for &(source, target) in &edges {
            if source == vertex {
                let degree = indegree.get_mut(&target).unwrap();
                *degree -= 1;
                if *degree == 0 {
                    ready.push_back(target);
                }
            }
        }
    }
    removed == vertices.len()
}

#[test]
fn native_dag_subscriptions_track_parallel_cycles_real_loops_and_exact_replacements() {
    let ((), report) = run_async_under_lab(0x6e64_6101, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let params = GqlParameters::new();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut consumers = Vec::new();
        for keep in [false, true] {
            for reversed in [false, true] {
                let text = call("relations:['R'],", keep, reversed);
                let prepared = PreparedNativeRead::prepare(&text, &params, symbols).unwrap();
                let setup = NativeSubscriptionSetup {
                    maintenance: policy(),
                    delivery: delivery(),
                    retention: [32, 1000, 100_000],
                };
                let (mut consumer, baseline) = prepared
                    .subscribe_replaying(&mut db, &cx, &params, setup, |_, batch| {
                        Ok::<_, SubscriptionError>(Arc::clone(batch))
                    })
                    .unwrap();
                assert_eq!(baseline.frontier(), CommitSeq::ORIGIN);
                assert_eq!(baseline.rows(), &bag(true), "empty graph: {text}");
                consumer.acknowledge(baseline.receipt()).unwrap();
                consumers.push((text, keep, reversed, consumer, true));
            }
        }
        for tick in 0..13 {
            let mut change = WriteBatch::new(R);
            match tick {
                0 => {
                    for vertex in [0, 1, 2, 9, u128::MAX] {
                        change.create_vertex(VId(vertex), vec![], vec![]);
                    }
                    change.add_edge(EId(1), VId(0), VId(1), vec![]);
                    change.add_edge(EId(2), VId(0), VId(1), vec![]);
                    change.add_edge(EId(3), VId(1), VId(2), vec![])
                }
                1 => change.add_edge(EId(4), VId(2), VId(0), vec![]),
                2 => change.add_edge(EId(5), VId(2), VId(0), vec![]),
                3 => change.delete_edge(EId(4)),
                4 => change.delete_edge(EId(5)),
                5 => change.add_edge(EId(6), VId(u128::MAX), VId(u128::MAX), vec![]),
                6 => change.add_edge(EId(7), VId(u128::MAX), VId(u128::MAX), vec![]),
                7 => change.delete_edge(EId(6)),
                8 => change.delete_edge(EId(7)),
                9 => change.add_edge(EId(8), VId(2), VId(0), vec![]),
                10 => change.delete_vertex(VId(1)),
                11 => change.delete_vertex(VId(9)),
                _ => change.set_vertex_property(
                    VId(0),
                    PropertyKeyId(1),
                    Some(CanonicalScalar::Int(9)),
                ),
            };
            let at = db.write(&commit, change).await.unwrap();
            for (text, keep, reversed, consumer, before) in &mut consumers {
                let expected = oracle(&db, &[R], &[], *keep, *reversed);
                assert_eq!(eager(&db, &cx, text), bag(expected), "tick {tick}: {text}");
                assert_eq!(
                    db.standing_native_bag(&cx, consumer.handle(), delivery())
                        .unwrap(),
                    (at, bag(expected)),
                );
                let frame = consumer.poll(&db, &cx, delivery()).unwrap().unwrap();
                assert_eq!(frame.from(), Some(CommitSeq(at.0 - 1)));
                assert_eq!(frame.frontier(), at);
                assert!(!frame.is_snapshot());
                assert_eq!(
                    frame.rows(),
                    &derivative(*before, expected),
                    "tick {tick}: {text}"
                );
                assert!(Arc::ptr_eq(
                    &frame,
                    &consumer.poll(&db, &cx, delivery()).unwrap().unwrap(),
                ));
                consumer.acknowledge(frame.receipt()).unwrap();
                *before = expected;
                assert!(consumer.poll(&db, &cx, delivery()).unwrap().is_none());
            }
        }
        for (text, keep, reversed, consumer, _) in &mut consumers {
            db.rebuild_standing_query(&cx, consumer.handle(), policy())
                .unwrap();
            consumer.restart_from_current().unwrap();
            let baseline = consumer.poll(&db, &cx, delivery()).unwrap().unwrap();
            assert!(baseline.is_snapshot());
            assert_eq!(
                baseline.rows(),
                &bag(oracle(&db, &[R], &[], *keep, *reversed)),
                "{text}",
            );
            consumer.acknowledge(baseline.receipt()).unwrap();
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn native_dag_selectors_share_lifetimes_and_keep_real_loop_membership_separate() {
    let ((), report) = run_async_under_lab(0x6e64_6102, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let params = GqlParameters::new();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut first = WriteBatch::new(R);
        for (vertex, labels) in [
            (0, vec![LabelId(1)]),
            (1, vec![LabelId(1), LabelId(2)]),
            (2, vec![LabelId(2)]),
            (3, vec![LabelId(3)]),
            (u128::MAX, vec![LabelId(1)]),
        ] {
            first.create_vertex(VId(vertex), labels, vec![]);
        }
        first.add_edge(EId(1), VId(0), VId(1), vec![]);
        first.add_edge(EId(2), VId(1), VId(2), vec![]);
        let mut second = WriteBatch::new(S);
        second.add_edge(EId(3), VId(2), VId(0), vec![]);
        second.add_edge(EId(4), VId(3), VId(3), vec![]);
        db.write_atomic(&commit, vec![first, second]).await.unwrap();
        let mut cases = Vec::new();
        for (selection, relations, labels) in [
            (
                "labels:['L'],relations:['R','S'],",
                vec![R, S],
                vec![LabelId(1)],
            ),
            (
                "labels:['L','M'],relations:['R','S'],",
                vec![R, S],
                vec![LabelId(1), LabelId(2)],
            ),
            (
                "labels:['L','M'],relations:['R'],",
                vec![R],
                vec![LabelId(1), LabelId(2)],
            ),
            ("relations:['R','S'],", vec![R, S], vec![]),
            ("labels:['L','M'],", vec![], vec![LabelId(1), LabelId(2)]),
        ] {
            for keep in [false, true] {
                let text = call(selection, keep, false);
                let prepared = PreparedNativeRead::prepare(&text, &params, symbols).unwrap();
                let (bound, width) = prepared.subscription_footprint(&cx, &params).unwrap();
                let first = db.standing_queries.len();
                let handle = prepared
                    .register_standing(&mut db, &cx, &params, policy())
                    .unwrap();
                assert_eq!(width, 2);
                assert_eq!(
                    bound,
                    u64::try_from(db.standing_queries.len() - first + 1).unwrap(),
                    "all private owners plus the reserved terminal window",
                );
                cases.push((text, relations.clone(), labels.clone(), keep, handle));
            }
        }
        for tick in 0..=7 {
            for (text, relations, labels, keep, handle) in &cases {
                let expected = bag(oracle(&db, relations, labels, *keep, false));
                assert_eq!(eager(&db, &cx, text), expected, "tick {tick}: {text}");
                assert_eq!(
                    db.standing_native_bag(&cx, handle, delivery()).unwrap().1,
                    expected,
                    "tick {tick}: {text}",
                );
            }
            if tick == 7 {
                break;
            }
            let mut change = WriteBatch::new(if tick == 3 { S } else { R });
            match tick {
                0 => change.set_vertex_label(VId(2), LabelId(2), false),
                1 => change.set_vertex_label(VId(2), LabelId(1), true),
                2 => change.set_vertex_label(VId(1), LabelId(1), false),
                3 => change.delete_edge(EId(3)),
                4 => change.add_edge(EId(5), VId(2), VId(2), vec![]),
                5 => change.delete_vertex(VId(2)),
                _ => change.set_vertex_label(VId(3), LabelId(1), true),
            };
            db.write(&commit, change).await.unwrap();
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

fn addresses(db: &Database<MemVfs>, first: usize, root: usize) -> Vec<usize> {
    db.standing_queries[first..=root]
        .iter()
        .map(|query| match query {
            StandingQuery::Components(query) => query.as_ref() as *const _ as usize,
            StandingQuery::Projection(query) => query.as_ref() as *const _ as usize,
            StandingQuery::Rows { output, .. } => output.as_ref() as *const _ as usize,
            StandingQuery::Set(query) => query.as_ref() as *const _ as usize,
            StandingQuery::Join(query) => query.as_ref() as *const _ as usize,
            StandingQuery::Constant(query) => query.as_ref() as *const _ as usize,
            _ => panic!("DAG circuit contains only registered topology and row owners"),
        })
        .collect()
}

#[test]
fn native_dag_dense_inputs_use_one_result_row_and_refusals_preserve_all_live_state() {
    let ((), report) = run_async_under_lab(0x6e64_6103, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let params = GqlParameters::new();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut dense = WriteBatch::new(R);
        for vertex in 0..12 {
            dense.create_vertex(VId(vertex), vec![LabelId(1)], vec![]);
        }
        for vertex in 0..12 {
            for target in 0..12 {
                dense.add_edge(
                    EId(vertex * 12 + target + 1),
                    VId(vertex),
                    VId(target),
                    vec![],
                );
            }
        }
        db.write(&commit, dense).await.unwrap();
        let names = |prefix: char| {
            (1..=16)
                .map(|id| format!("'{prefix}{id}'"))
                .collect::<Vec<_>>()
                .join(",")
        };
        for text in [
            call("relations:['R'],", false, false),
            call("labels:['L'],relations:['R'],", true, false),
            call(
                &format!("labels:[{}],relations:[{}],", names('L'), names('R')),
                true,
                true,
            ),
        ] {
            let query = PreparedGraphSetText::prepare(&text, symbols)
                .unwrap()
                .bind_parameters(&params)
                .unwrap();
            let handle = register(&mut db, &cx, &query, policy()).unwrap();
            let Layout::Circuit { first, .. } = handle.native.as_deref().unwrap() else {
                panic!("native DAG circuit");
            };
            let (first, last) = (*first, handle.index);
            let before = db.standing_queries.len();
            let snapshot = Arc::clone(&db.snapshot);
            let answer = db.standing_native_bag(&cx, &handle, delivery()).unwrap();
            assert_eq!(answer.1, bag(false));
            let prepared = PreparedNativeRead::prepare(&text, &params, symbols).unwrap();
            let (bound, width) = prepared.subscription_footprint(&cx, &params).unwrap();
            assert_eq!(width, 2);
            assert_eq!(bound, u64::try_from(last - first + 2).unwrap());
            for tight in [
                GqlQueryPolicy::new(0, 1, 10_000_000, 10_000_000),
                GqlQueryPolicy::new(100_000, 0, 10_000_000, 10_000_000),
                GqlQueryPolicy::new(100_000, 1, 0, 10_000_000),
                GqlQueryPolicy::new(100_000, 1, 10_000_000, 0),
            ] {
                let identity = addresses(&db, first, last);
                assert!(register(&mut db, &cx, &query, tight).is_err());
                assert!(db.rebuild_standing_query(&cx, &handle, tight).is_err());
                assert_eq!(db.standing_queries.len(), before);
                assert_eq!(addresses(&db, first, last), identity);
                assert!(Arc::ptr_eq(&snapshot, &db.snapshot));
                assert_eq!(
                    db.standing_native_bag(&cx, &handle, delivery()).unwrap(),
                    answer
                );
            }
            let mut calls = 0;
            {
                let mut staged = Staging::new(&mut db);
                staged
                    .compile_root(&cx, &query, policy(), &mut || {
                        calls += 1;
                        Ok(())
                    })
                    .unwrap();
            }
            assert!(calls > 0);
            assert_eq!(db.standing_queries.len(), before);
            for stop in 1..=calls {
                let mut seen = 0;
                let identity = addresses(&db, first, last);
                {
                    let mut staged = Staging::new(&mut db);
                    assert!(
                        staged
                            .compile_root(&cx, &query, policy(), &mut || {
                                seen += 1;
                                if seen == stop {
                                    Err(StandingQueryError::Maintenance(
                                        StandingQueryFailure::Interrupted,
                                    ))
                                } else {
                                    Ok(())
                                }
                            })
                            .is_err()
                    );
                }
                assert_eq!(seen, stop);
                assert_eq!(db.standing_queries.len(), before);
                assert_eq!(addresses(&db, first, last), identity);
                assert!(Arc::ptr_eq(&snapshot, &db.snapshot));
                assert_eq!(
                    db.standing_native_bag(&cx, &handle, delivery()).unwrap(),
                    answer
                );
            }
            let private_inputs = handle.native.as_deref().unwrap().private_inputs().unwrap();
            let mut calls = 0;
            rebuild_checked(
                &mut db,
                &cx,
                first,
                last,
                private_inputs,
                policy(),
                &mut || {
                    calls += 1;
                    Ok(())
                },
            )
            .unwrap();
            for stop in 1..=calls {
                let identity = addresses(&db, first, last);
                let mut seen = 0;
                assert!(
                    rebuild_checked(
                        &mut db,
                        &cx,
                        first,
                        last,
                        private_inputs,
                        policy(),
                        &mut || {
                            seen += 1;
                            if seen == stop {
                                Err(StandingQueryError::Maintenance(
                                    StandingQueryFailure::Interrupted,
                                ))
                            } else {
                                Ok(())
                            }
                        },
                    )
                    .is_err()
                );
                assert_eq!(seen, stop);
                assert_eq!(db.standing_queries.len(), before);
                assert_eq!(addresses(&db, first, last), identity);
                assert!(Arc::ptr_eq(&snapshot, &db.snapshot));
                assert_eq!(
                    db.standing_native_bag(&cx, &handle, delivery()).unwrap(),
                    answer
                );
            }
        }

        let before = db.standing_queries.len();
        for projection in [
            "relations:['R'],direction:'undirected',parallel:'collapse',self_loops:'drop'",
            "relations:['R'],parallel:'reject',self_loops:'drop'",
            "relations:['R'],parallel:'collapse',self_loops:'reject'",
            "relations:['R'],weight:'p',parallel:'collapse',self_loops:'drop'",
        ] {
            for suffix in ["", " LIMIT 0"] {
                let text = format!(
                    "CALL fnx.is_directed_acyclic_graph({{{projection}}}) YIELD acyclic RETURN acyclic{suffix}"
                );
                if let Ok(prepared) = PreparedNativeRead::prepare(&text, &params, symbols) {
                    assert!(prepared.subscription_footprint(&cx, &params).is_err());
                }
                assert!(
                    db.register_standing_native(&cx, &text, &params, symbols, policy())
                        .is_err()
                );
                assert_eq!(db.standing_queries.len(), before);
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
