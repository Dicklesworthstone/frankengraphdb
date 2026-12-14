//! Complete cold element metadata keeps its original cut, visibility, budgets
//! and affine source through relational stages, aggregate inputs and outputs.

use super::*;
use fgdb_types::{CanonicalList, CanonicalPropertyValue};

fn metadata_text(value: &str) -> GraphValue {
    GraphValue::Scalar(CanonicalScalar::ucs_basic_text(value).unwrap())
}

fn score_map(value: Option<i64>) -> GraphValue {
    GraphValue::map(
        value
            .map(|value| vec![("score".into(), scalar(value))])
            .unwrap_or_default(),
    )
    .unwrap()
}

fn score_keys(present: bool) -> GraphValue {
    GraphValue::List(
        if present {
            vec![metadata_text("score")]
        } else {
            Vec::new()
        }
        .into_boxed_slice(),
    )
}

#[test]
fn cold_leaf_metadata_distinct_and_hidden_order_use_completed_values() {
    let ((), report) = run_async_under_lab(0xa8_0233, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let authority = issuer();
        let token = authority.issue_at(&grant(200, 8), 100).unwrap();
        let args = GqlParameters::new();
        for hidden in [false, true] {
            let (vfs, _db, old, _) = fixture(&commit, hidden).await;
            let pool = memory();
            let (mut ordered, _) = session(
                &commit,
                &cx,
                &vfs,
                &pool,
                &authority,
                &token,
                old,
                || 100,
                policy(8),
            )
            .await;
            for (text, expected) in [
                (
                    "MATCH (n:L) RETURN DISTINCT properties(n) AS fields",
                    vec![
                        vec![score_map(Some(-1))],
                        vec![score_map(Some(1))],
                        vec![score_map(Some(2))],
                        vec![score_map(Some(3))],
                    ],
                ),
                (
                    "MATCH (n:L) RETURN DISTINCT keys(n) AS names",
                    vec![vec![score_keys(true)]],
                ),
                (
                    "MATCH (n:L) RETURN properties(n) AS fields \
                     ORDER BY n.score DESC,n DESC SKIP 1 LIMIT 2",
                    vec![vec![score_map(Some(3))], vec![score_map(Some(2))]],
                ),
                (
                    "MATCH (n:L) RETURN labels(n) AS labels,properties(n) AS fields \
                     ORDER BY n LIMIT 1",
                    vec![vec![
                        GraphValue::List(vec![metadata_text("L")].into_boxed_slice()),
                        score_map(Some(3)),
                    ]],
                ),
                (
                    "MATCH (a)-[r:R]->(b) RETURN type(r) AS relation,properties(r) AS fields \
                     ORDER BY r LIMIT 1",
                    vec![vec![metadata_text("R"), score_map(Some(7))]],
                ),
                (
                    "MATCH (a:L)-[:R*1..2]->(b) RETURN a,properties(b) AS fields \
                     ORDER BY a LIMIT 2",
                    vec![
                        vec![GraphValue::Vertex(VId(1)), score_map(Some(1))],
                        vec![GraphValue::Vertex(VId(1)), score_map(Some(1))],
                    ],
                ),
                (
                    "MATCH (n:L) RETURN properties(n) AS fields ORDER BY n LIMIT 0",
                    Vec::new(),
                ),
            ] {
                let prepared = ordered.prepare(&cx, text, &args).unwrap();
                let execution = ordered.execute_ordered(&cx, &prepared, &args).unwrap();
                assert_send(&execution);
                let mut cursor = execution.await.unwrap();
                assert_eq!(cursor.snapshot_seq(), old);
                assert_eq!(
                    values(&mut cursor).await,
                    expected,
                    "{text}; hidden={hidden}"
                );
                drop(cursor);
                assert!(!ordered.is_closed());
            }
            drop(ordered);
            assert_eq!(pool.used(), 0);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_complete_metadata_composes_at_historical_cuts_after_clear_and_restore() {
    use GraphAggregateValue::{Count, Value};

    let ((), report) = run_async_under_lab(0xa8_0227, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let authority = issuer();
        let token = authority.issue_at(&grant(200, 5), 100).unwrap();
        let args = GqlParameters::new();
        for hidden in [false, true] {
            let (vfs, mut db, old, current) = fixture(&commit, hidden).await;
            let mut clear = WriteBatch::new(R);
            clear.set_vertex_property(VId(1), P, None);
            clear.set_edge_property(EId(101), P, None);
            let cleared = db.write(&commit, clear).await.unwrap();
            let mut restore = WriteBatch::new(R);
            restore.set_vertex_property(VId(1), P, Some(CanonicalScalar::Int(31)));
            restore.set_edge_property(EId(101), P, Some(CanonicalScalar::Int(19)));
            let restored = db.write(&commit, restore).await.unwrap();

            for (at, vertex, edge) in [
                (old, Some(3), Some(7)),
                (current, Some(30), Some(17)),
                (cleared, None, None),
                (restored, Some(31), Some(19)),
                (old, Some(3), Some(7)),
            ] {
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
                    policy(5),
                )
                .await;
                for (text, expected) in [
                    (
                        "MATCH (n:L) RETURN n,properties(n) AS fields,keys(n) AS names \
                         ORDER BY n LIMIT 2",
                        vec![
                            vec![
                                GraphValue::Vertex(VId(1)),
                                score_map(vertex),
                                score_keys(vertex.is_some()),
                            ],
                            vec![
                                GraphValue::Vertex(VId(2)),
                                score_map(Some(1)),
                                score_keys(true),
                            ],
                        ],
                    ),
                    (
                        "MATCH (a)-[r:R]->(b) RETURN r,properties(r) AS fields, \
                         keys(r) AS names ORDER BY r LIMIT 2",
                        vec![
                            vec![
                                GraphValue::Edge(EId(101)),
                                score_map(edge),
                                score_keys(edge.is_some()),
                            ],
                            vec![
                                GraphValue::Edge(EId(102)),
                                score_map(Some(9)),
                                score_keys(true),
                            ],
                        ],
                    ),
                    (
                        "MATCH (a)-[r:R]->(b) RETURN r,properties(a) AS source, \
                         keys(b) AS target_keys ORDER BY r LIMIT 2",
                        vec![
                            vec![
                                GraphValue::Edge(EId(101)),
                                score_map(vertex),
                                score_keys(true),
                            ],
                            vec![
                                GraphValue::Edge(EId(102)),
                                score_map(vertex),
                                score_keys(true),
                            ],
                        ],
                    ),
                    (
                        "MATCH (n:L) RETURN properties(n) AS fields \
                         ORDER BY n DESC SKIP 1 LIMIT 2",
                        vec![vec![score_map(Some(-1))], vec![score_map(Some(3))]],
                    ),
                    (
                        "MATCH (a)-[r:R]->(b)-[s:R]->(c) \
                         RETURN r,s,properties(c) AS fields ORDER BY r,s",
                        vec![
                            vec![
                                GraphValue::Edge(EId(101)),
                                GraphValue::Edge(EId(103)),
                                score_map(Some(3)),
                            ],
                            vec![
                                GraphValue::Edge(EId(102)),
                                GraphValue::Edge(EId(103)),
                                score_map(Some(3)),
                            ],
                        ],
                    ),
                    (
                        "MATCH (n:L) WITH n,[n] AS items RETURN n, \
                         properties(items[0]) AS fields,keys(items[0]) AS names \
                         ORDER BY n LIMIT 2",
                        vec![
                            vec![
                                GraphValue::Vertex(VId(1)),
                                score_map(vertex),
                                score_keys(vertex.is_some()),
                            ],
                            vec![
                                GraphValue::Vertex(VId(2)),
                                score_map(Some(1)),
                                score_keys(true),
                            ],
                        ],
                    ),
                    (
                        "MATCH (a)-[r:R]->(b) WITH r,[r] AS links RETURN r, \
                         properties(links[0]) AS fields,keys(links[0]) AS names \
                         ORDER BY r LIMIT 2",
                        vec![
                            vec![
                                GraphValue::Edge(EId(101)),
                                score_map(edge),
                                score_keys(edge.is_some()),
                            ],
                            vec![
                                GraphValue::Edge(EId(102)),
                                score_map(Some(9)),
                                score_keys(true),
                            ],
                        ],
                    ),
                    (
                        "MATCH (a)-[r:R]->(b) WITH [r] AS links CALL(links) { \
                         RETURN properties(startNode(links[0])) AS source, \
                         keys(endNode(links[0])) AS target_keys } \
                         RETURN links[0] AS relationship,source,target_keys \
                         ORDER BY relationship LIMIT 2",
                        vec![
                            vec![
                                GraphValue::Edge(EId(101)),
                                score_map(vertex),
                                score_keys(true),
                            ],
                            vec![
                                GraphValue::Edge(EId(102)),
                                score_map(vertex),
                                score_keys(true),
                            ],
                        ],
                    ),
                    (
                        "MATCH (n:L) WITH properties(collect(n)[0]) AS fields, \
                         keys(collect(n)[0]) AS names RETURN fields,names",
                        vec![vec![score_map(vertex), score_keys(vertex.is_some())]],
                    ),
                ] {
                    let prepared = ordered.prepare(&cx, text, &args).unwrap();
                    let execution = ordered.execute_ordered(&cx, &prepared, &args).unwrap();
                    assert_send(&execution);
                    let mut cursor = execution.await.unwrap();
                    assert_send(&cursor);
                    assert_eq!(cursor.snapshot_seq(), at);
                    assert_eq!(
                        values(&mut cursor).await,
                        expected,
                        "{text}; hidden={hidden}; at={at:?}"
                    );
                    drop(cursor);
                    assert!(!ordered.is_closed());
                }
                let vertex_fields: Vec<_> = [vertex, Some(1), Some(3), Some(-1), Some(2)]
                    .into_iter()
                    .map(score_map)
                    .collect();
                let mut property_groups = std::collections::BTreeMap::new();
                for fields in &vertex_fields {
                    *property_groups.entry(fields.clone()).or_insert(0_u64) += 1;
                }
                let property_groups: Vec<_> = property_groups
                    .into_iter()
                    .map(|(fields, count)| vec![Value(fields), Count(count)])
                    .collect();
                // Complete map inputs use the native materialized source's
                // canonical whole-row order, unlike selected scalar properties.
                let mut collected_fields = vertex_fields.clone();
                collected_fields.sort();
                let mut distinct_fields = collected_fields.clone();
                distinct_fields.dedup();
                // A computed keys() argument retains the complete source row
                // as its leading key: properties first, then the identity.
                let mut computed_source: Vec<_> =
                    vertex_fields.iter().cloned().zip(1_u128..=5).collect();
                computed_source.sort();
                for (text, expected) in [
                    (
                        "MATCH (n:L) RETURN properties(collect(n)[0]) AS fields, \
                         keys(collect(n)[0]) AS names,count(*) AS rows",
                        vec![vec![
                            Value(score_map(vertex)),
                            Value(score_keys(vertex.is_some())),
                            Count(5),
                        ]],
                    ),
                    (
                        "MATCH (a)-[r:R]->(b) RETURN properties(collect(r)[0]) AS fields, \
                         keys(collect(r)[0]) AS names,count(*) AS rows",
                        vec![vec![
                            Value(score_map(edge)),
                            Value(score_keys(edge.is_some())),
                            Count(3),
                        ]],
                    ),
                    (
                        "MATCH (n:L) RETURN properties(n) AS fields,count(*) AS copies \
                         ORDER BY fields",
                        property_groups,
                    ),
                    (
                        "MATCH (n:L) RETURN keys(n) AS names,count(*) AS copies \
                         ORDER BY names",
                        if vertex.is_some() {
                            vec![vec![Value(score_keys(true)), Count(5)]]
                        } else {
                            vec![
                                vec![Value(score_keys(false)), Count(1)],
                                vec![Value(score_keys(true)), Count(4)],
                            ]
                        },
                    ),
                    (
                        "MATCH (n:L) RETURN collect(properties(n)) AS fields, \
                         collect(DISTINCT properties(n)) AS distinct_fields,count(*) AS rows",
                        vec![vec![
                            Value(GraphValue::List(collected_fields.into_boxed_slice())),
                            Value(GraphValue::List(distinct_fields.into_boxed_slice())),
                            Count(5),
                        ]],
                    ),
                    (
                        "MATCH (n:L) RETURN collect(n) AS owners, \
                         collect(properties(n)) AS fields",
                        vec![vec![
                            Value(GraphValue::List(
                                (1_u128..=5).map(|id| GraphValue::Vertex(VId(id))).collect(),
                            )),
                            Value(GraphValue::List(vertex_fields.into_boxed_slice())),
                        ]],
                    ),
                    (
                        "MATCH (n:L) RETURN collect(keys(n)) AS names,collect(n) AS owners",
                        vec![vec![
                            Value(GraphValue::List(
                                computed_source
                                    .iter()
                                    .map(|(_, id)| score_keys(*id != 1 || vertex.is_some()))
                                    .collect(),
                            )),
                            Value(GraphValue::List(
                                computed_source
                                    .iter()
                                    .map(|(_, id)| GraphValue::Vertex(VId(*id)))
                                    .collect(),
                            )),
                        ]],
                    ),
                    (
                        "MATCH (a)-[r:R]->(b) WITH r,properties(r) AS fields \
                         ORDER BY r DESC SKIP 1 LIMIT 2 \
                         RETURN collect(fields) AS fields,count(*) AS rows",
                        vec![vec![
                            Value(GraphValue::List(
                                vec![score_map(Some(9)), score_map(edge)].into_boxed_slice(),
                            )),
                            Count(2),
                        ]],
                    ),
                    (
                        "MATCH (a)-[r:R]->(b)-[s:R]->(c) \
                         RETURN properties(c) AS fields,count(*) AS copies",
                        vec![vec![Value(score_map(Some(3))), Count(2)]],
                    ),
                    (
                        "MATCH (n:L) WITH [n] AS items UNWIND keys(items[0]) AS name \
                         RETURN name,count(*) AS total GROUP BY name",
                        vec![vec![
                            Value(metadata_text("score")),
                            Count(if vertex.is_some() { 5 } else { 4 }),
                        ]],
                    ),
                ] {
                    let prepared = ordered.prepare(&cx, text, &args).unwrap();
                    let execution = ordered
                        .execute_ordered_aggregate(&cx, &prepared, &args)
                        .unwrap();
                    assert_send(&execution);
                    let mut cursor = execution.await.unwrap();
                    assert_send(&cursor);
                    assert_eq!(cursor.snapshot_seq(), at);
                    assert_eq!(
                        aggregates(&mut cursor).await,
                        expected,
                        "{text}; hidden={hidden}; at={at:?}"
                    );
                    drop(cursor);
                    assert!(!ordered.is_closed());
                }
                drop(ordered);
                assert_eq!(pool.used(), 0);
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_metadata_aggregate_inputs_keep_cumulative_allowances_and_empty_page_effects() {
    use GraphAggregateValue::{Count, Value};

    let ((), report) = run_async_under_lab(0xa8_0234, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, _db, old, current) = fixture(&commit, true).await;
        let authority = issuer();
        let args = GqlParameters::new();
        // Five visible source records and their five reached metadata reads
        // share one allowance before grouping, even for a final empty page.
        // Hidden vertices and property names must add neither rows nor reads.
        for (operand, expected) in [
            (
                "properties(n)",
                vec![
                    vec![Value(score_map(Some(-1))), Count(1)],
                    vec![Value(score_map(Some(1))), Count(1)],
                    vec![Value(score_map(Some(2))), Count(1)],
                    vec![Value(score_map(Some(3))), Count(2)],
                ],
            ),
            ("keys(n)", vec![vec![Value(score_keys(true)), Count(5)]]),
        ] {
            for empty_page in [false, true] {
                let page = if empty_page { " LIMIT 0" } else { "" };
                let text = format!(
                    "MATCH (n:L) RETURN {operand} AS metadata,count(*) AS copies \
                     ORDER BY metadata{page}"
                );
                for (nodes, records) in [(10, 10), (9, 10), (10, 9)] {
                    let token = authority.issue_at(&grant(nodes, 5), 100).unwrap();
                    let pool = memory();
                    let (mut ordered, files) = session(
                        &commit,
                        &cx,
                        &vfs,
                        &pool,
                        &authority,
                        &token,
                        old,
                        || 100,
                        GqlQueryPolicy::new(records, 5, 1_000_000, 1_000_000),
                    )
                    .await;
                    let prepared = ordered.prepare(&cx, &text, &args).unwrap();
                    let before = observations(&files);
                    let bytes = pool.used();
                    vfs.reset();
                    let execution = ordered
                        .execute_ordered_aggregate(&cx, &prepared, &args)
                        .unwrap();
                    assert_send(&execution);
                    drop(execution);
                    assert_eq!(vfs.reads.load(Ordering::SeqCst), 0, "{text}");
                    assert_eq!(observations(&files), before, "{text}");
                    assert_eq!(pool.used(), bytes, "{text}");
                    assert!(!ordered.is_closed());

                    let result = ordered
                        .execute_ordered_aggregate(&cx, &prepared, &args)
                        .unwrap()
                        .await;
                    if nodes == 10 && records == 10 {
                        let mut cursor = result.unwrap();
                        assert_eq!(cursor.snapshot_seq(), old);
                        let actual = aggregates(&mut cursor).await;
                        if empty_page {
                            assert!(actual.is_empty(), "{text}");
                        } else {
                            assert_eq!(actual, expected, "{text}");
                        }
                    } else if nodes == 9 {
                        assert!(
                            matches!(result.unwrap_err(), NativeSpoolError::Authorized(error)
                            if matches!(*error, QueryError::Authorization(
                                Error::LimitExceeded(LimitDimension::Nodes)))),
                            "{text}"
                        );
                    } else {
                        assert!(
                            matches!(result.unwrap_err(), NativeSpoolError::Authorized(error)
                            if matches!(*error, QueryError::Set(fgdb_gql::GqlQueryError::Rows(error))
                                if error.dimension == fgdb_gql::GqlBudgetDimension::SnapshotRecords
                                    && error.limit == 9 && error.observed == 10)),
                            "{text}"
                        );
                    }
                    assert!(!ordered.is_closed());
                    drop(ordered);
                    assert_eq!(pool.used(), 0);
                }
            }
        }

        let token = authority.issue_at(&grant(10, 5), 100).unwrap();
        let pool = memory();
        let (mut ordered, files) = session(
            &commit,
            &cx,
            &vfs,
            &pool,
            &authority,
            &token,
            old,
            || 100,
            policy(5),
        )
        .await;
        let selected = GqlParameters::new().with_uint64("cut", current.0).unwrap();
        for text in [
            "MATCH (n:L) FOR SYSTEM_TIME AS OF SEQ $cut \
             RETURN properties(n) AS fields,count(*) AS copies LIMIT 0",
            "MATCH (n:L) FOR SYSTEM_TIME AS OF SEQ $cut \
             WITH properties(n) AS fields RETURN collect(fields) AS fields LIMIT 0",
        ] {
            let prepared = ordered.prepare(&cx, text, &selected).unwrap();
            let before = observations(&files);
            vfs.reset();
            assert!(
                matches!(ordered.execute_ordered_aggregate(&cx, &prepared, &selected),
                Err(NativeSpoolError::BufferedSession(error))
                    if matches!(*error, AuthorizedBufferedError::DifferentCut { requested, bound }
                        if requested == current && bound == old)),
                "{text}"
            );
            assert_eq!(vfs.reads.load(Ordering::SeqCst), 0, "{text}");
            assert_eq!(observations(&files), before, "{text}");
            assert!(!ordered.is_closed());
        }
        drop(ordered);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_complete_metadata_masks_before_charging_the_shared_point_allowance() {
    use GraphAggregateValue::{Count, Value};

    let ((), report) = run_async_under_lab(0xa8_0228, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, _db, _, at) = fixture(&commit, true).await;
        let authority = issuer();
        let args = GqlParameters::new()
            .with_list(
                "refs",
                vec![
                    GraphValue::Vertex(VId(1)),
                    GraphValue::Vertex(VId(10)),
                    GraphValue::Vertex(VId(99)),
                    GraphValue::Edge(EId(101)),
                    GraphValue::Edge(EId(10)),
                    GraphValue::Edge(EId(201)),
                    GraphValue::Edge(EId(999)),
                ],
            )
            .unwrap();

        for kind in ["properties", "keys"] {
            for no_properties in [false, true] {
                // Supplied identities consume no source records. The visible
                // vertex costs one node and the edge costs its two endpoints;
                // hidden/missing elements consume neither visible allowance.
                for (nodes, records) in [(3, 2), (2, 2), (3, 1)] {
                    let mut scope = grant(nodes, 1);
                    if no_properties {
                        scope.properties = Scope::only([]);
                    }
                    let token = authority.issue_at(&scope, 100).unwrap();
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
                        GqlQueryPolicy::new(records, 1, 1_000_000, 1_000_000),
                    )
                    .await;
                    let text = format!(
                        "UNWIND $refs AS item RETURN \
                         [v IN collect(item) | {kind}(v)] AS items,count(*) AS rows"
                    );
                    let prepared = ordered.prepare(&cx, &text, &args).unwrap();
                    let result = ordered
                        .execute_ordered_aggregate(&cx, &prepared, &args)
                        .unwrap()
                        .await;
                    if nodes == 3 && records == 2 {
                        let mut cursor = result.unwrap();
                        let visible = |value| {
                            if kind == "keys" {
                                score_keys(!no_properties)
                            } else {
                                score_map((!no_properties).then_some(value))
                            }
                        };
                        assert_eq!(
                            aggregates(&mut cursor).await,
                            vec![vec![
                                Value(GraphValue::List(
                                    vec![
                                        visible(30),
                                        null(),
                                        null(),
                                        visible(17),
                                        null(),
                                        null(),
                                        null(),
                                    ]
                                    .into_boxed_slice(),
                                )),
                                Count(7),
                            ]],
                            "{kind}; no_properties={no_properties}"
                        );
                    } else {
                        let error = result.unwrap_err();
                        if nodes == 2 {
                            assert!(matches!(error, NativeSpoolError::Authorized(error)
                                if matches!(*error, QueryError::Authorization(
                                    Error::LimitExceeded(LimitDimension::Nodes)))));
                        } else {
                            assert!(matches!(error, NativeSpoolError::Authorized(error)
                                if matches!(*error, QueryError::Set(fgdb_gql::GqlQueryError::Rows(error))
                                    if error.dimension == fgdb_gql::GqlBudgetDimension::SnapshotRecords
                                        && error.limit == 1 && error.observed == 2)));
                        }
                    }
                    assert!(!ordered.is_closed());
                    drop(ordered);
                    assert_eq!(pool.used(), 0);
                }
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_complete_metadata_is_lazy_but_reached_empty_pages_observe_it() {
    let ((), report) = run_async_under_lab(0xa8_0229, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, _db, _, at) = fixture(&commit, true).await;
        let authority = issuer();
        let token = authority.issue_at(&grant(0, 1), 100).unwrap();
        let args = GqlParameters::new()
            .with_list("refs", vec![GraphValue::Vertex(VId(1))])
            .unwrap();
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
            GqlQueryPolicy::new(0, 1, 1_000_000, 1_000_000),
        )
        .await;
        for (kind, literal, expected) in [
            ("properties", "{}", score_map(None)),
            ("keys", "[]", score_keys(false)),
        ] {
            for expression in [
                format!("CASE WHEN true THEN {literal} ELSE {kind}(carried[0]) END"),
                format!("coalesce({literal},{kind}(carried[0]))"),
            ] {
                let text = format!(
                    "UNWIND $refs AS item WITH [item] AS carried RETURN {expression} AS value"
                );
                let prepared = ordered.prepare(&cx, &text, &args).unwrap();
                vfs.reset();
                let mut cursor = ordered
                    .execute_ordered(&cx, &prepared, &args)
                    .unwrap()
                    .await
                    .unwrap();
                assert_eq!(values(&mut cursor).await, vec![vec![expected.clone()]]);
                drop(cursor);
                assert_eq!(vfs.reads.load(Ordering::SeqCst), 0, "{text}");
                assert!(!ordered.is_closed());
            }
            for expression in [
                format!("CASE WHEN false THEN {literal} ELSE {kind}(carried[0]) END"),
                format!("coalesce(NULL,{kind}(carried[0]))"),
            ] {
                let text = format!(
                    "UNWIND $refs AS item WITH [item] AS carried \
                     RETURN {expression} AS value LIMIT 0"
                );
                let prepared = ordered.prepare(&cx, &text, &args).unwrap();
                let error = ordered
                    .execute_ordered(&cx, &prepared, &args)
                    .unwrap()
                    .await
                    .unwrap_err();
                assert!(matches!(error, NativeSpoolError::Authorized(error)
                    if matches!(*error, QueryError::Authorization(
                        Error::LimitExceeded(LimitDimension::Nodes)))));
                assert!(!ordered.is_closed());
            }
        }
        drop(ordered);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

struct MissingSecretCatalog(SymbolCatalog);

impl GraphSymbolResolver for MissingSecretCatalog {
    fn resolve_symbol(&mut self, kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        CatalogSymbolResolver::new(&self.0).resolve_symbol(kind, name)
    }

    fn time_zones(&self) -> Option<fgdb_gql::GqlTimeZones> {
        CatalogSymbolResolver::new(&self.0).time_zones()
    }

    fn reverse_catalog(&self) -> Option<ReverseSymbolCatalog> {
        let mut catalog = CatalogSymbolResolver::new(&self.0).reverse_catalog()?;
        catalog.properties.remove(&SECRET);
        Some(catalog)
    }

    fn reverse_label(&self, id: LabelId) -> Option<String> {
        CatalogSymbolResolver::new(&self.0).reverse_label(id)
    }

    fn reverse_relation(&self, id: RelationId) -> Option<String> {
        CatalogSymbolResolver::new(&self.0).reverse_relation(id)
    }
}

#[test]
fn cold_complete_metadata_only_names_authorized_present_properties() {
    let ((), report) = run_async_under_lab(0xa8_0230, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, _db, _, at) = fixture(&commit, true).await;
        let authority = issuer();
        for (item, score) in [
            (GraphValue::Vertex(VId(1)), 30),
            (GraphValue::Edge(EId(101)), 17),
        ] {
            let args = GqlParameters::new().with_list("refs", vec![item]).unwrap();
            for reveal_secret in [false, true] {
                let mut scope = grant(2, 1);
                if reveal_secret {
                    scope.properties = Scope::All;
                }
                let token = authority.issue_at(&scope, 100).unwrap();
                let pool = memory();
                let (scratch, _) = file(&cx, &pool).await;
                let (destination, _) = file(&cx, &pool).await;
                let (auxiliary, _) = file(&cx, &pool).await;
                let mut ordered = Database::open_buffered_publication_with_vfs(
                    &commit,
                    vfs.clone(),
                    vfs.memory.database_dir(),
                    keys(),
                    pool.clone(),
                    cold_limits(),
                )
                .await
                .unwrap()
                .into_authorized_ordered_read_session_with_resolver(
                    &commit,
                    &cx,
                    &authority,
                    &token,
                    "main",
                    at,
                    policy(1),
                    || 100,
                    |catalog| Ok::<_, String>(MissingSecretCatalog(catalog)),
                    scratch,
                    destination,
                    auxiliary,
                    limits(),
                )
                .await
                .unwrap();
                for kind in ["properties", "keys"] {
                    for empty_page in [false, true] {
                        let suffix = if empty_page { " LIMIT 0" } else { "" };
                        let text = format!(
                            "UNWIND $refs AS item WITH [item] AS carried \
                             RETURN {kind}(carried[0]) AS value{suffix}"
                        );
                        let prepared = ordered.prepare(&cx, &text, &args).unwrap();
                        let result = ordered
                            .execute_ordered(&cx, &prepared, &args)
                            .unwrap()
                            .await;
                        if reveal_secret {
                            let error = result.unwrap_err();
                            assert!(
                                matches!(error, NativeSpoolError::Authorized(error)
                                if matches!(*error, QueryError::Set(
                                    fgdb_gql::GqlQueryError::Source(
                                        fgdb_gql::GraphSetExecutionError::Source(
                                            fgdb::GqlError::Read(fgdb::ReadError::UnmappedProperty(key))
                                        )
                                    )
                                ) if key == SECRET)),
                                "{text}"
                            );
                        } else {
                            let mut cursor = result.unwrap();
                            let expected = if empty_page {
                                Vec::new()
                            } else {
                                vec![vec![if kind == "keys" {
                                    score_keys(true)
                                } else {
                                    score_map(Some(score))
                                }]]
                            };
                            assert_eq!(values(&mut cursor).await, expected, "{text}");
                        }
                        assert!(!ordered.is_closed());
                    }
                }
                drop(ordered);
                assert_eq!(pool.used(), 0);
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_keys_keep_large_property_values_out_of_the_bounded_output_row() {
    let ((), report) = run_async_under_lab(0xa8_0231, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, mut db, _, _) = fixture(&commit, false).await;
        let value = CanonicalPropertyValue::List(
            CanonicalList::try_new(vec![CanonicalScalar::Int(7).into(); 200]).unwrap(),
        );
        assert!(value.canonical_encoded_len().unwrap() < 16 * 1024);
        let mut edit = WriteBatch::new(R);
        edit.set_vertex_property_value(VId(1), P, Some(value.clone()));
        edit.set_edge_property_value(EId(101), P, Some(value));
        let at = db.write(&commit, edit).await.unwrap();
        let authority = issuer();
        let token = authority.issue_at(&grant(10, 1), 100).unwrap();
        let pool = memory();
        let (scratch, _) = file(&cx, &pool).await;
        let (destination, _) = file(&cx, &pool).await;
        let (auxiliary, _) = file(&cx, &pool).await;
        let mut bounded = limits();
        bounded.max_row_bytes = 512;
        let mut ordered = Database::open_buffered_publication_with_vfs(
            &commit,
            vfs.clone(),
            vfs.memory.database_dir(),
            keys(),
            pool.clone(),
            cold_limits(),
        )
        .await
        .unwrap()
        .into_authorized_ordered_read_session(
            &commit,
            &cx,
            &authority,
            &token,
            "main",
            at,
            policy(1),
            || 100,
            scratch,
            destination,
            auxiliary,
            bounded,
        )
        .await
        .unwrap();

        for item in [GraphValue::Vertex(VId(1)), GraphValue::Edge(EId(101))] {
            let args = GqlParameters::new().with_list("refs", vec![item]).unwrap();
            for kind in ["keys", "properties"] {
                let text = format!(
                    "UNWIND $refs AS item WITH [item] AS carried \
                     RETURN {kind}(carried[0]) AS value"
                );
                let prepared = ordered.prepare(&cx, &text, &args).unwrap();
                let result = ordered
                    .execute_ordered(&cx, &prepared, &args)
                    .unwrap()
                    .await;
                if kind == "keys" {
                    let mut cursor = result.unwrap();
                    assert_eq!(cursor.snapshot_seq(), at);
                    assert_eq!(values(&mut cursor).await, vec![vec![score_keys(true)]]);
                } else {
                    assert!(matches!(result.unwrap_err(),
                        NativeSpoolError::RowTooLarge { bytes, limit: 512 } if bytes > 512));
                }
                assert!(!ordered.is_closed());
            }
        }
        // Final scalar counts and LIMIT zero cannot bypass the original
        // bounded metadata row before the aggregate consumes its input.
        let args = GqlParameters::new();
        for text in [
            "MATCH (n:L) RETURN count(properties(n)) AS rows LIMIT 0",
            "MATCH (n:L) WITH properties(n) AS fields RETURN count(fields) AS rows LIMIT 0",
        ] {
            let prepared = ordered.prepare(&cx, text, &args).unwrap();
            let error = ordered
                .execute_ordered_aggregate(&cx, &prepared, &args)
                .unwrap()
                .await
                .unwrap_err();
            assert!(
                matches!(error,
                NativeSpoolError::RowTooLarge { bytes, limit: 512 } if bytes > 512),
                "{text}"
            );
            assert!(!ordered.is_closed());
        }
        drop(ordered);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_direct_keys_keep_large_values_out_of_vertex_and_edge_rows() {
    let ((), report) = run_async_under_lab(0xa8_0235, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, mut db, _, _) = fixture(&commit, false).await;
        let value = CanonicalPropertyValue::List(
            CanonicalList::try_new(vec![CanonicalScalar::Int(7).into(); 200]).unwrap(),
        );
        assert!(value.canonical_encoded_len().unwrap() < 16 * 1024);
        let mut edit = WriteBatch::new(R);
        edit.set_vertex_property_value(VId(1), P, Some(value.clone()));
        edit.set_edge_property_value(EId(101), P, Some(value));
        let at = db.write(&commit, edit).await.unwrap();
        let authority = issuer();
        let token = authority.issue_at(&grant(200, 8), 100).unwrap();
        let pool = memory();
        let (scratch, _) = file(&cx, &pool).await;
        let (destination, _) = file(&cx, &pool).await;
        let (auxiliary, _) = file(&cx, &pool).await;
        let mut bounded = limits();
        bounded.max_row_bytes = 512;
        let mut ordered = Database::open_buffered_publication_with_vfs(
            &commit,
            vfs.clone(),
            vfs.memory.database_dir(),
            keys(),
            pool.clone(),
            cold_limits(),
        )
        .await
        .unwrap()
        .into_authorized_ordered_read_session(
            &commit,
            &cx,
            &authority,
            &token,
            "main",
            at,
            policy(8),
            || 100,
            scratch,
            destination,
            auxiliary,
            bounded,
        )
        .await
        .unwrap();
        let args = GqlParameters::new();

        // A direct bare keys() must use the names-only reader just like the
        // carried-identity spelling. The 200 values cannot fit this row bound;
        // their single property name can. Final ordering, DISTINCT and pages
        // belong to the completed key lists, not the discarded property maps.
        for (text, copies) in [
            ("MATCH (n:L) RETURN keys(n) AS names", 5),
            ("MATCH (n:L) RETURN DISTINCT keys(n) AS names", 1),
            ("MATCH (n:L) RETURN keys(n) AS names ORDER BY n LIMIT 1", 1),
            ("MATCH (n:L) RETURN keys(n) AS names LIMIT 0", 0),
            ("MATCH (a)-[r:R]->(b) RETURN keys(r) AS names", 3),
            (
                "MATCH (a)-[r:R]->(b) RETURN keys(r) AS names ORDER BY r LIMIT 1",
                1,
            ),
        ] {
            let prepared = ordered.prepare(&cx, text, &args).unwrap();
            let execution = ordered.execute_ordered(&cx, &prepared, &args).unwrap();
            assert_send(&execution);
            let mut cursor = execution.await.unwrap();
            assert_eq!(cursor.snapshot_seq(), at);
            assert_eq!(
                values(&mut cursor).await,
                vec![vec![score_keys(true)]; copies],
                "{text}"
            );
            drop(cursor);
            assert!(!ordered.is_closed());
        }

        // Counting names keeps the scalar SIZE evaluator but needs no stored
        // property payload. A shared keys()/size(keys()) source is still one
        // names-only read, including when its counts feed aggregate inputs.
        for (text, expected) in [
            (
                "MATCH (n:L) RETURN size(keys(n)) AS width",
                vec![vec![scalar(1)]; 5],
            ),
            (
                "MATCH (a)-[r:R]->(b) RETURN size(keys(r)) AS width",
                vec![vec![scalar(1)]; 3],
            ),
            (
                "MATCH (n:L) RETURN keys(n) AS names,size(keys(n)) AS width",
                vec![vec![score_keys(true), scalar(1)]; 5],
            ),
            (
                "MATCH (n:L) RETURN DISTINCT size(keys(n)) AS width",
                vec![vec![scalar(1)]],
            ),
            (
                "MATCH (n:L) RETURN size(keys(n)) AS width ORDER BY n DESC LIMIT 1",
                vec![vec![scalar(1)]],
            ),
            (
                "MATCH (n:L) RETURN size(keys(n)) AS width LIMIT 0",
                Vec::new(),
            ),
        ] {
            let prepared = ordered.prepare(&cx, text, &args).unwrap();
            let execution = ordered.execute_ordered(&cx, &prepared, &args).unwrap();
            assert_send(&execution);
            let mut cursor = execution.await.unwrap();
            assert_eq!(cursor.snapshot_seq(), at);
            assert_eq!(values(&mut cursor).await, expected, "{text}");
            drop(cursor);
            assert!(!ordered.is_closed());
        }

        // Aggregate inputs use the same cold relation, including deduplicated
        // key lists and grouping. None of these reducers observes map values.
        for (text, expected) in [
            (
                "MATCH (n:L) WITH size(keys(n)) AS width \
                 RETURN count(width) AS rows,sum(width) AS total",
                vec![vec![
                    GraphAggregateValue::Count(5),
                    GraphAggregateValue::Integer(5),
                ]],
            ),
            (
                "MATCH (a)-[r:R]->(b) WITH size(keys(r)) AS width \
                 RETURN count(width) AS rows,sum(width) AS total",
                vec![vec![
                    GraphAggregateValue::Count(3),
                    GraphAggregateValue::Integer(3),
                ]],
            ),
            (
                "MATCH (n:L) RETURN count(keys(n)) AS rows",
                vec![vec![GraphAggregateValue::Count(5)]],
            ),
            (
                "MATCH (a)-[r:R]->(b) RETURN count(keys(r)) AS rows",
                vec![vec![GraphAggregateValue::Count(3)]],
            ),
            (
                "MATCH (n:L) RETURN count(DISTINCT keys(n)) AS rows",
                vec![vec![GraphAggregateValue::Count(1)]],
            ),
            (
                "MATCH (n:L) RETURN keys(n) AS names,count(*) AS rows",
                vec![vec![
                    GraphAggregateValue::Value(score_keys(true)),
                    GraphAggregateValue::Count(5),
                ]],
            ),
        ] {
            let prepared = ordered.prepare(&cx, text, &args).unwrap();
            let execution = ordered
                .execute_ordered_aggregate(&cx, &prepared, &args)
                .unwrap();
            assert_send(&execution);
            let mut cursor = execution.await.unwrap();
            assert_eq!(cursor.snapshot_seq(), at);
            assert_eq!(aggregates(&mut cursor).await, expected, "{text}");
            drop(cursor);
            assert!(!ordered.is_closed());
        }

        // A separately reached map still owns its complete payload and bound.
        // keys(properties(n)) deliberately reaches that map before taking keys;
        // a private map rank also cannot be replaced by a names-only rank.
        for text in [
            "MATCH (n:L) RETURN keys(n) AS names,properties(n) AS fields LIMIT 1",
            "MATCH (a)-[r:R]->(b) RETURN keys(r) AS names,properties(r) AS fields LIMIT 1",
            "MATCH (n:L) RETURN keys(properties(n)) AS names LIMIT 1",
            "MATCH (n:L) RETURN keys(n) AS names ORDER BY properties(n) LIMIT 1",
            "MATCH (n:L) RETURN properties(n) AS fields LIMIT 0",
            "MATCH (n:L) RETURN size(keys(n)) AS width,properties(n) AS fields LIMIT 1",
            "MATCH (a)-[r:R]->(b) RETURN size(keys(r)) AS width,properties(r) AS fields LIMIT 1",
            "MATCH (n:L) RETURN size(keys(properties(n))) AS width LIMIT 1",
        ] {
            let prepared = ordered.prepare(&cx, text, &args).unwrap();
            let error = ordered
                .execute_ordered(&cx, &prepared, &args)
                .unwrap()
                .await
                .unwrap_err();
            assert!(
                matches!(&error,
                    NativeSpoolError::RowTooLarge { bytes, limit: 512 } if *bytes > 512),
                "{text}: {error:?}"
            );
            assert!(!ordered.is_closed());
        }
        drop(ordered);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_complete_metadata_pending_drop_retires_stage_and_aggregate_sources() {
    let ((), report) = run_async_under_lab(0xa8_0232, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, _db, at, _) = fixture(&commit, true).await;
        let authority = issuer();
        let token = authority.issue_at(&grant(1, 1), 100).unwrap();
        let args = GqlParameters::new()
            .with_list("refs", vec![GraphValue::Vertex(VId(1))])
            .unwrap();
        for terminal in [false, true] {
            for kind in ["properties", "keys"] {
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
                    GqlQueryPolicy::new(1, 1, 1_000_000, 1_000_000),
                )
                .await;
                let text = if terminal {
                    format!("UNWIND $refs AS item RETURN {kind}(collect(item)[0]) AS value")
                } else {
                    format!(
                        "UNWIND $refs AS item WITH [item] AS carried \
                         RETURN {kind}(carried[0]) AS value"
                    )
                };
                let prepared = ordered.prepare(&cx, &text, &args).unwrap();
                let baseline = pool.used();
                let before = observations(&files);
                vfs.reset();
                // Construct the native execution before wrapping its result.
                // Dropping this future must leave that unpolled execution inert.
                let unpolled: Pin<
                    Box<dyn Future<Output = Result<(), NativeSpoolError>> + Send + '_>,
                > = if terminal {
                    let execution = ordered
                        .execute_ordered_aggregate(&cx, &prepared, &args)
                        .unwrap();
                    assert_send(&execution);
                    Box::pin(async move {
                        drop(execution.await?);
                        Ok(())
                    })
                } else {
                    let execution = ordered.execute_ordered(&cx, &prepared, &args).unwrap();
                    assert_send(&execution);
                    Box::pin(async move {
                        drop(execution.await?);
                        Ok(())
                    })
                };
                drop(unpolled);
                assert!(!ordered.is_closed());
                assert_eq!(pool.used(), baseline);
                assert_eq!(observations(&files), before);
                assert_eq!(vfs.reads.load(Ordering::SeqCst), 0);

                // The parameter input needs no graph payload. This gate can
                // suspend only a reached metadata operand at the pinned cut.
                vfs.pause.store(true, Ordering::SeqCst);
                let mut pending: Pin<
                    Box<dyn Future<Output = Result<(), NativeSpoolError>> + Send + '_>,
                > = if terminal {
                    let execution = ordered
                        .execute_ordered_aggregate(&cx, &prepared, &args)
                        .unwrap();
                    Box::pin(async move {
                        drop(execution.await?);
                        Ok(())
                    })
                } else {
                    let execution = ordered.execute_ordered(&cx, &prepared, &args).unwrap();
                    Box::pin(async move {
                        drop(execution.await?);
                        Ok(())
                    })
                };
                let mut polls = 0;
                poll_fn(|task| {
                    polls += 1;
                    assert!(polls <= 1024, "metadata must reach its cold payload");
                    assert!(pending.as_mut().poll(task).is_pending());
                    if vfs.reads.load(Ordering::SeqCst) != 0 {
                        Poll::Ready(())
                    } else {
                        task.waker().wake_by_ref();
                        Poll::Pending
                    }
                })
                .await;
                drop(pending);
                assert!(ordered.is_closed(), "{text}");
                drop(ordered);
                assert_eq!(pool.used(), 0);
                vfs.pause.store(false, Ordering::SeqCst);
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
