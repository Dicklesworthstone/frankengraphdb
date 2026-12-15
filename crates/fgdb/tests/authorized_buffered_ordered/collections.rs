//! Fixed correlated pattern collections retain scoped cold witnesses in order.
use super::*;
use fgdb_gql::algebra::GraphPath;

type Edge = (u128, u128, u128, i64);

fn edges(current: bool) -> Vec<Edge> {
    if current {
        vec![(101, 1, 2, 17), (103, 2, 3, 5), (104, 3, 3, 11)]
    } else {
        vec![(101, 1, 2, 7), (102, 1, 2, 9), (103, 2, 3, 5)]
    }
}

fn list(values: Vec<GraphValue>) -> GraphValue {
    GraphValue::List(values.into_boxed_slice())
}

// Finite visible relation products, independent of either GLA evaluator. The
// local edge identities determine list order, parallel edges remain separate,
// and a self-loop has one undirected orientation. The two-hop body has its own
// DifferentEdges domain; its first edge may equal the outer MATCH edge.
fn witnesses(edges: &[Edge], anchor: u128, shape: usize, minimum: i64) -> GraphValue {
    let mut witnesses = Vec::new();
    for &(first, from, to, score) in edges {
        if score < minimum {
            continue;
        }
        let orientations = match shape {
            0 => vec![(from, to)],
            1 => vec![(to, from)],
            _ if from == to => vec![(from, to)],
            _ => vec![(from, to), (to, from)],
        };
        for (start, end) in orientations {
            if start != anchor {
                continue;
            }
            if shape == 3 {
                for &(second, next_from, next_to, next_score) in edges {
                    if second == first || next_score < minimum {
                        continue;
                    }
                    let continuations = if next_from == next_to {
                        vec![(next_from, next_to)]
                    } else {
                        vec![(next_from, next_to), (next_to, next_from)]
                    };
                    for (next, target) in continuations {
                        if next == end {
                            witnesses.push(GraphValue::Path(GraphPath::new(
                                VId(anchor),
                                vec![(EId(first), VId(end)), (EId(second), VId(target))]
                                    .into_boxed_slice(),
                            )));
                        }
                    }
                }
            } else {
                witnesses.push(GraphValue::Edge(EId(first)));
            }
        }
    }
    list(witnesses)
}

fn root_score(vid: u128, current: bool) -> GraphValue {
    scalar(match vid {
        1 if current => 30,
        1 | 3 => 3,
        2 => 1,
        4 => -1,
        5 => 2,
        _ => unreachable!(),
    })
}

fn expected(current: bool, shape: usize, minimum: i64) -> Vec<Vec<GraphValue>> {
    let edges = edges(current);
    edges
        .iter()
        .map(|&(root, a, b, _)| {
            vec![
                GraphValue::Edge(EId(root)),
                root_score(a, current),
                witnesses(&edges, if shape == 1 { a } else { b }, shape, minimum),
            ]
        })
        .collect()
}

fn expected_vertices(current: bool, shape: usize, minimum: i64) -> Vec<Vec<GraphValue>> {
    let edges = edges(current);
    (1..=5)
        .map(|vid| {
            vec![
                GraphValue::Vertex(VId(vid)),
                root_score(vid, current),
                witnesses(&edges, vid, shape, minimum),
            ]
        })
        .collect()
}

#[test]
fn cold_pattern_collections_keep_identity_order_masks_and_the_exact_cut() {
    let ((), report) = run_async_under_lab(0xa8_0280, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let authority = issuer();
        let token = authority.issue_at(&grant(10_000, 100), 100).unwrap();
        for hidden in [false, true] {
            let (vfs, mut db, old, _) = fixture(&commit, hidden).await;
            let mut edit = WriteBatch::new(R);
            edit.delete_edge(EId(102));
            edit.add_edge(
                EId(104),
                VId(3),
                VId(3),
                vec![(P, CanonicalScalar::Int(11))],
            );
            let current = db.write(&commit, edit).await.unwrap();
            for (at, changed) in [(old, false), (current, true), (old, false)] {
                let pool = memory();
                let (mut ordered, _) = session(
                    &commit,
                    &cx,
                    &vfs,
                    &pool,
                    &authority,
                    &token,
                    at,
                    || 100,
                    policy(100),
                )
                .await;
                for vertex_root in [false, true] {
                    let (head, root, property) = if vertex_root {
                        ("MATCH (n)", "n", "n.score")
                    } else {
                        ("MATCH (a)-[r:R]->(b)", "r", "a.score")
                    };
                    for (shape, body, value) in if vertex_root {
                        [
                            (0, "(n)-[s:R|S]->(c)", "s"),
                            (1, "(n)<-[s:R|S]-(c)", "s"),
                            (2, "(n)-[s:R|S]-(c)", "s"),
                            (3, "p = (n)-[s:R|S]-(c)-[t:R|S]-(d)", "p"),
                        ]
                    } else {
                        [
                            (0, "(b)-[s:R|S]->(c)", "s"),
                            (1, "(a)<-[s:R|S]-(c)", "s"),
                            (2, "(b)-[s:R|S]-(c)", "s"),
                            (3, "p = (b)-[s:R|S]-(c)-[t:R|S]-(d)", "p"),
                        ]
                    } {
                        for minimum in [0, 10] {
                            let args = GqlParameters::new().with_int64("minimum", minimum).unwrap();
                            let second = if shape == 3 {
                                " AND t.score >= $minimum AND t.secret IS NULL"
                            } else {
                                ""
                            };
                            let text = format!(
                                "{head} RETURN {root},{property} AS score,\
                             [{body} WHERE s.score >= $minimum AND c.score > 0 \
                             AND s.secret IS NULL{second} | {value}] AS found ORDER BY {root}",
                            );
                            let catalog = db.symbol_catalog_at(at).unwrap();
                            let native = PreparedNativeRead::prepare(
                                &text,
                                &args,
                                CatalogSymbolResolver::new(&catalog),
                            )
                            .unwrap();
                            assert!(matches!(native, PreparedNativeRead::Pattern(_)));
                            let prepared = ordered.prepare(&cx, &text, &args).unwrap();
                            let mut cursor = ordered
                                .execute_ordered(&cx, &prepared, &args)
                                .unwrap()
                                .await
                                .unwrap_or_else(|error| panic!("{text}: {error:?}"));
                            assert_eq!(cursor.snapshot_seq(), at);
                            assert_eq!(
                                values(&mut cursor).await,
                                if vertex_root {
                                    expected_vertices(changed, shape, minimum)
                                } else {
                                    expected(changed, shape, minimum)
                                },
                                "hidden={hidden}; cut={at:?}; {text}",
                            );
                            drop(cursor);
                            assert!(!ordered.is_closed());
                        }
                    }
                }
                drop(ordered);
                assert_eq!(pool.used(), 0);
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

const COLLECT: &str = "MATCH (a)-[r:R]->(b) \
    RETURN r,[(b)-[s:R|S]->(c) | s] AS found ORDER BY r";

const VERTEX_COLLECT: &str = "MATCH (n) \
    RETURN n,[(n)-[s:R|S]->(c) | s] AS found ORDER BY n";

#[test]
fn cold_vertex_collections_keep_anonymous_order_and_compose_with_row_stages() {
    let ((), report) = run_async_under_lab(0xa8_0285, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let authority = issuer();
        let token = authority.issue_at(&grant(1000, 100), 100).unwrap();
        let args = GqlParameters::new();
        for hidden in [false, true] {
            let (vfs, mut db, _, _) = fixture(&commit, hidden).await;
            let mut edit = WriteBatch::new(R);
            // Opposite edge/endpoint orders distinguish the anonymous
            // endpoint law from the identified-edge witness law.
            edit.add_edge(EId(104), VId(1), VId(5), Vec::new());
            edit.add_edge(EId(105), VId(1), VId(3), Vec::new());
            let at = db.write(&commit, edit).await.unwrap();
            let pool = memory();
            let (mut ordered, _) = session(
                &commit,
                &cx,
                &vfs,
                &pool,
                &authority,
                &token,
                at,
                || 100,
                policy(100),
            )
            .await;
            let vertex_list =
                |ids: &[u128]| list(ids.iter().map(|&id| GraphValue::Vertex(VId(id))).collect());
            let topology = [
                (1, vec![2, 2, 3, 5], vec![]),
                (2, vec![3], vec![1, 1]),
                (3, vec![], vec![1, 2]),
                (4, vec![], vec![]),
                (5, vec![], vec![1]),
            ];
            for (text, expected) in [
                (
                    "MATCH (n) RETURN n,[(n)-[:R|S]->(m) | m] AS outgoing,\
                     [(n)<-[:R|S]-(m) | m] AS incoming ORDER BY n",
                    topology
                        .iter()
                        .map(|(n, outgoing, incoming)| {
                            vec![
                                GraphValue::Vertex(VId(*n)),
                                vertex_list(outgoing),
                                vertex_list(incoming),
                            ]
                        })
                        .collect::<Vec<_>>(),
                ),
                (
                    "MATCH (n) RETURN n,[(n)-[:R|S]->(m) | m.score] AS scores ORDER BY n",
                    topology
                        .iter()
                        .map(|(n, outgoing, _)| {
                            vec![
                                GraphValue::Vertex(VId(*n)),
                                list(outgoing.iter().map(|&id| root_score(id, true)).collect()),
                            ]
                        })
                        .collect(),
                ),
                (
                    "MATCH (n) WITH n,[(n)-[r:R|S]->(m) | r] AS outgoing \
                     UNWIND outgoing AS r RETURN n,r ORDER BY n,r",
                    [(1, 101), (1, 102), (1, 104), (1, 105), (2, 103)]
                        .into_iter()
                        .map(|(n, r)| vec![GraphValue::Vertex(VId(n)), GraphValue::Edge(EId(r))])
                        .collect(),
                ),
            ] {
                let prepared = ordered.prepare(&cx, text, &args).unwrap();
                let mut cursor = ordered
                    .execute_ordered(&cx, &prepared, &args)
                    .unwrap()
                    .await
                    .unwrap_or_else(|error| panic!("{text}: {error:?}"));
                assert_eq!(
                    values(&mut cursor).await,
                    expected,
                    "{text}; hidden={hidden}"
                );
                drop(cursor);
            }
            let prepared = ordered
                .prepare(
                    &cx,
                    "MATCH (n) WITH n,[(n)-[r:R|S]->(m) | r] AS outgoing \
                 RETURN count(*) AS roots,sum(size(outgoing)) AS incidences",
                    &args,
                )
                .unwrap();
            let mut cursor = ordered
                .execute_ordered_aggregate(&cx, &prepared, &args)
                .unwrap()
                .await
                .unwrap();
            assert_eq!(
                aggregates(&mut cursor).await,
                vec![vec![
                    GraphAggregateValue::Count(5),
                    GraphAggregateValue::Integer(5),
                ]]
            );
            drop(cursor);
            drop(ordered);
            assert_eq!(pool.used(), 0);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_pattern_collections_share_the_signed_source_budget_and_restore_after_refusal() {
    let ((), report) = run_async_under_lab(0xa8_0281, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let authority = issuer();
        let args = GqlParameters::new();
        for hidden in [false, true] {
            let (vfs, _db, at, _) = fixture(&commit, hidden).await;
            for (text, required, rows, vertex_root) in
                [(COLLECT, 10, 3, false), (VERTEX_COLLECT, 11, 5, true)]
            {
                for nodes in [required - 1, required] {
                    // Six root endpoints and four in the two collection
                    // invocations; or five vertex roots and six child endpoints.
                    // Copied correlations spend no new allowance.
                    let token = authority.issue_at(&grant(nodes, rows), 100).unwrap();
                    let pool = memory();
                    let (mut ordered, _) = session(
                        &commit,
                        &cx,
                        &vfs,
                        &pool,
                        &authority,
                        &token,
                        at,
                        || 100,
                        policy(rows),
                    )
                    .await;
                    let prepared = ordered.prepare(&cx, text, &args).unwrap();
                    {
                        let result = ordered
                            .execute_ordered(&cx, &prepared, &args)
                            .unwrap()
                            .await;
                        if nodes < required {
                            assert!(matches!(result, Err(NativeSpoolError::Authorized(error))
                            if matches!(*error, QueryError::Authorization(
                                Error::LimitExceeded(LimitDimension::Nodes)))));
                        } else {
                            let mut cursor = result.unwrap();
                            assert_eq!(
                                values(&mut cursor).await,
                                (if vertex_root {
                                    expected_vertices(false, 0, 0)
                                } else {
                                    expected(false, 0, 0)
                                })
                                .into_iter()
                                .map(|row| vec![row[0].clone(), row[2].clone()])
                                .collect::<Vec<_>>(),
                            );
                        }
                    }
                    assert!(!ordered.is_closed());
                    let retry = ordered
                        .prepare(&cx, "MATCH (a)-[r:R]->(b) RETURN r ORDER BY r", &args)
                        .unwrap();
                    let mut cursor = ordered
                        .execute_ordered(&cx, &retry, &args)
                        .unwrap()
                        .await
                        .unwrap();
                    assert_eq!(values(&mut cursor).await.len(), 3);
                    drop(cursor);
                    drop(ordered);
                    assert_eq!(pool.used(), 0);
                }
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_pattern_collection_errors_and_lazy_predicates_precede_the_final_page() {
    let ((), report) = run_async_under_lab(0xa8_0282, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let authority = issuer();
        let token = authority.issue_at(&grant(100, 10), 100).unwrap();
        let args = GqlParameters::new();
        let (vfs, _db, at, _) = fixture(&commit, true).await;
        let pool = memory();
        let (mut ordered, _) = session(
            &commit,
            &cx,
            &vfs,
            &pool,
            &authority,
            &token,
            at,
            || 100,
            policy(10),
        )
        .await;
        for (head, anchor, root) in [("MATCH (a)-[r:R]->(b)", "b", "r"), ("MATCH (n)", "n", "n")] {
            for (expression, fails) in [
                ("1 / (s.score - 5)", true),
                ("CASE WHEN true THEN 1 ELSE 1 / (s.score - 5) END", false),
            ] {
                let text = format!(
                    "{head} RETURN {root},\
                 [({anchor})-[s:R]->(c) WHERE {expression} > 0 | s] AS found \
                 ORDER BY {root} SKIP 100 LIMIT 0",
                );
                let prepared = ordered.prepare(&cx, &text, &args).unwrap();
                {
                    let result = ordered
                        .execute_ordered(&cx, &prepared, &args)
                        .unwrap()
                        .await;
                    if fails {
                        assert!(matches!(result, Err(NativeSpoolError::Authorized(error))
                        if matches!(*error, QueryError::EdgeStream(fgdb_gql::GqlQueryError::Data(error))
                            | QueryError::Stream(fgdb_gql::GqlQueryError::Data(error))
                            if error.kind == fgdb_gql::GraphIntegerErrorKind::DivisionByZero)));
                    } else {
                        let mut cursor = result.unwrap();
                        assert!(values(&mut cursor).await.is_empty());
                    }
                }
                assert!(!ordered.is_closed());
            }
        }
        drop(ordered);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_pattern_collection_rows_keep_their_reservations_through_spill_and_delivery() {
    let ((), report) = run_async_under_lab(0xa8_0283, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let authority = issuer();
        let token = authority.issue_at(&grant(100, 10), 100).unwrap();
        let args = GqlParameters::new();
        let (vfs, _db, at, _) = fixture(&commit, true).await;
        for (text, expected_first) in [
            (
                COLLECT,
                vec![
                    GraphValue::Edge(EId(101)),
                    list(vec![GraphValue::Edge(EId(103))]),
                ],
            ),
            (
                VERTEX_COLLECT,
                vec![
                    GraphValue::Vertex(VId(1)),
                    list(vec![GraphValue::Edge(EId(101)), GraphValue::Edge(EId(102))]),
                ],
            ),
        ] {
            let pool = memory();
            let (mut ordered, files) = session(
                &commit,
                &cx,
                &vfs,
                &pool,
                &authority,
                &token,
                at,
                || 100,
                policy(10),
            )
            .await;
            let prepared = ordered.prepare(&cx, text, &args).unwrap();
            let before = observations(&files);
            let baseline = pool.used();
            vfs.reset();
            drop(ordered.execute_ordered(&cx, &prepared, &args).unwrap());
            assert_eq!(observations(&files), before);
            assert_eq!(vfs.reads.load(Ordering::SeqCst), 0);
            assert_eq!(pool.used(), baseline);
            assert!(!ordered.is_closed());
            for file in &files {
                file.0.lock().unwrap().pending_write = true;
            }
            let mut pending = Box::pin(ordered.execute_ordered(&cx, &prepared, &args).unwrap());
            poll_fn(|task| {
                assert!(pending.as_mut().poll(task).is_pending());
                Poll::Ready(())
            })
            .await;
            assert_ne!(observations(&files), before);
            assert!(vfs.reads.load(Ordering::SeqCst) > 0);
            assert!(pool.used() > baseline);
            drop(pending);
            assert!(ordered.is_closed());
            drop(ordered);
            assert_eq!(pool.used(), 0);

            let (mut ordered, _) = session(
                &commit,
                &cx,
                &vfs,
                &pool,
                &authority,
                &token,
                at,
                || 100,
                policy(10),
            )
            .await;
            let prepared = ordered.prepare(&cx, text, &args).unwrap();
            let mut cursor = ordered
                .execute_ordered(&cx, &prepared, &args)
                .unwrap()
                .await
                .unwrap();
            let retained = cursor.next_row().await.unwrap().unwrap();
            drop(cursor);
            drop(ordered);
            assert!(pool.used() > 0);
            assert_eq!(
                GraphValueRow::decode_canonical(retained.as_ref())
                    .unwrap()
                    .values(),
                expected_first.as_slice(),
            );
            drop(retained);
            assert_eq!(pool.used(), 0);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_pattern_collections_refuse_unproved_roots_and_bodies_before_io() {
    let ((), report) = run_async_under_lab(0xa8_0284, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let authority = issuer();
        let token = authority.issue_at(&grant(100, 10), 100).unwrap();
        let args = GqlParameters::new();
        let (vfs, _db, at, _) = fixture(&commit, false).await;
        let pool = memory();
        let (mut ordered, files) = session(
            &commit,
            &cx,
            &vfs,
            &pool,
            &authority,
            &token,
            at,
            || 100,
            policy(10),
        )
        .await;
        for text in [
            "MATCH (n) RETURN n,[(x)-[s:R]->(m) | s] AS found LIMIT 0",
            "MATCH (n) RETURN n,[p = (n)-[:R*1..2]->(m) | p] AS found LIMIT 0",
            "MATCH (n) RETURN n,[(n)-[s:R]->(m) \
             WHERE EXISTS { MATCH (m)-[:R]->(d) } | s] AS found LIMIT 0",
            "MATCH (a)-[r:R]->(b) RETURN r,[(x)-[s:R]->(c) | s] AS found LIMIT 0",
            "MATCH (a)-[r:R]->(b) RETURN r,[p = (b)-[:R*1..2]->(c) | p] AS found LIMIT 0",
            "MATCH (a)-[r:R]->(b) RETURN r,[(b)-[s:R]->(c) \
             WHERE EXISTS { MATCH (c)-[:R]->(d) } | s] AS found LIMIT 0",
        ] {
            let prepared = ordered.prepare(&cx, text, &args).unwrap();
            vfs.reset();
            let before = observations(&files);
            assert!(
                ordered.execute_ordered(&cx, &prepared, &args).is_err(),
                "{text}"
            );
            assert_eq!(vfs.reads.load(Ordering::SeqCst), 0);
            assert_eq!(observations(&files), before);
            assert!(!ordered.is_closed());
        }
        drop(ordered);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
