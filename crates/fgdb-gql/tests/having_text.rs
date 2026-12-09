//! Compound HAVING compares complete aggregate cells before ranking/pages.
//! Expected groups come from owned occurrence enumeration, not another plan.
use fgdb_delta_types::{PropertyKeyId, RelationId};
use fgdb_gql::algebra::{GraphValue, IntegerComparison, ScalarPredicate};
use fgdb_gql::{
    GqlParameterType, GqlParameters, GqlQueryError, GqlQueryPolicy, GraphAggregateColumn,
    GraphAggregateError, GraphAggregateFilter, GraphAggregateOrder, GraphAggregateTest,
    GraphHavingExpression, GraphHavingOp as Op, GraphHavingOperand as Arg,
    GraphPatternTextErrorKind, GraphSymbol, GraphSymbolKind, MAX_AGGREGATE_FILTERS,
    PreparedGraphAggregate, PreparedGraphAggregateText,
};
use fgdb_types::{CanonicalPropertyValue, CanonicalScalar, CanonicalScalarKind, VId};
use std::collections::BTreeMap;

type Edge = (VId, RelationId, VId);
fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(RelationId(1))),
        (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(PropertyKeyId(1))),
        _ => None,
    }
}
fn wide() -> GqlQueryPolicy {
    GqlQueryPolicy::new(10_000, 10_000, 2_000_000, 1_000_000)
}
fn prepare(text: &str) -> PreparedGraphAggregate {
    PreparedGraphAggregateText::prepare(text, symbols)
        .unwrap()
        .bind_parameters(&GqlParameters::new())
        .unwrap()
}
fn cmp(left: Arg, comparison: IntegerComparison, right: Arg) -> Op {
    Op::Compare {
        left,
        comparison,
        right,
    }
}

#[test]
fn ordinary_having_is_unchanged_and_compound_text_equals_the_typed_expression() {
    use GraphAggregateColumn::{Aggregate as A, GroupKey as K};
    let head = "MATCH (a)-[:R]->(b) RETURN COUNT(*) AS n,a,SUM(b.p) AS total GROUP BY a";
    let plain = prepare(head);
    let flat = prepare(&format!(
        "{head} HAVING n>=2 AND total IS NOT NULL ORDER BY total DESC"
    ));
    let expected = plain
        .clone()
        .with_result_clauses(
            &[
                GraphAggregateFilter {
                    column: A(0),
                    test: GraphAggregateTest::Integer {
                        comparison: IntegerComparison::GreaterOrEqual,
                        value: 2,
                    },
                },
                GraphAggregateFilter {
                    column: A(1),
                    test: GraphAggregateTest::IsNotNull,
                },
            ],
            &[GraphAggregateOrder::descending(A(1))],
        )
        .unwrap();
    assert_eq!(flat, expected);
    assert!(flat.having_expression().is_none());
    let text = format!("{head} HAVING (n>total OR total IS NULL) AND NOT (n=0) ORDER BY a");
    let mut calls = BTreeMap::new();
    let template = PreparedGraphAggregateText::prepare(&text, |kind, name| {
        *calls.entry((kind, name.to_owned())).or_insert(0) += 1;
        symbols(kind, name)
    })
    .unwrap();
    let expr = GraphHavingExpression::prepare(&[
        cmp(
            Arg::Column(A(0)),
            IntegerComparison::Greater,
            Arg::Column(A(1)),
        ),
        Op::IsNull {
            operand: Arg::Column(A(1)),
            is_null: true,
        },
        Op::Or,
        cmp(Arg::Column(A(0)), IntegerComparison::Equal, Arg::Integer(0)),
        Op::Not,
        Op::And,
    ])
    .unwrap();
    let typed = plain
        .with_result_clauses(&[], &[GraphAggregateOrder::ascending(K(0))])
        .unwrap()
        .with_having_expression(&expr)
        .unwrap();
    let bound = template.bind_parameters(&GqlParameters::new()).unwrap();
    assert_eq!(bound, typed);
    assert_eq!(template.columns(), &["n", "a", "total"]);
    assert!(calls.values().all(|count| *count == 1));
    assert_eq!(
        bound.canonical_bytes(),
        prepare(&text.replace("n>total", "COUNT(*)>SUM_INT(b.p)")).canonical_bytes()
    );
    assert!(bound.having().is_empty());
    assert!(bound.having_expression().is_some());
}

#[test]
fn compound_filter_precedence_matches_independent_multigraph_group_and_page_oracle() {
    let universe = [
        (VId(0), RelationId(1), VId(0)),
        (VId(0), RelationId(1), VId(1)),
        (VId(1), RelationId(1), VId(0)),
        (VId(1), RelationId(1), VId(1)),
    ];
    let conditions = [
        "n>present OR total>0 AND present=1",
        "(n>present OR total>0) AND NOT (present=0)",
        "NOT (total<=0) OR total IS NULL",
    ];
    for mask in 0..16 {
        for (direction, arrow) in [(0, "-[:R]->"), (1, "<-[:R]-"), (2, "-[:R]-")] {
            let mut edges: Vec<_> = universe
                .iter()
                .enumerate()
                .filter(|(at, _)| mask & (1 << at) != 0)
                .map(|(_, edge)| *edge)
                .collect();
            if let Some(edge) = edges.first().copied() {
                edges.push(edge);
            }
            for left in [None, Some(-3), Some(4)] {
                for right in [None, Some(-3), Some(4)] {
                    let raw = [left, right];
                    let values = raw.map(|value| {
                        value.map(|n| CanonicalPropertyValue::Scalar(CanonicalScalar::Int(n)))
                    });
                    let mut groups: BTreeMap<VId, Vec<Option<i64>>> = BTreeMap::new();
                    for &(s, _, d) in &edges {
                        let oriented = if direction == 1 {
                            vec![(d, s)]
                        } else if direction == 2 && s != d {
                            vec![(s, d), (d, s)]
                        } else {
                            vec![(s, d)]
                        };
                        for (a, b) in oriented {
                            groups.entry(a).or_default().push(raw[b.0 as usize]);
                        }
                    }
                    for (which, condition) in conditions.iter().enumerate() {
                        let mut expected = Vec::new();
                        for (&owner, items) in &groups {
                            let n = items.len() as u64;
                            let present = items.iter().flatten().count() as u64;
                            let total = (present != 0).then(|| {
                                items.iter().flatten().map(|n| i128::from(*n)).sum::<i128>()
                            });
                            let positive = total.is_some_and(|value| value > 0);
                            let accepted = match which {
                                0 => n > present || (positive && present == 1),
                                1 => (n > present || positive) && present != 0,
                                _ => positive || total.is_none(),
                            };
                            if accepted {
                                expected.push((owner, n, present, total));
                            }
                        }
                        expected.sort_by_key(|row| (std::cmp::Reverse(row.1), row.0));
                        for (offset, count) in [(0, None), (0, Some(0)), (1, Some(1))] {
                            let text = format!(
                                "MATCH (a){arrow}(b) RETURN a,COUNT(*) AS n,COUNT(b.p) AS present,SUM(b.p) AS total \
                        GROUP BY a HAVING {condition} ORDER BY n DESC,a SKIP {offset}{}",
                                count.map_or(String::new(), |n| format!(" LIMIT {n}"))
                            );
                            let actual = prepare(&text)
                                .execute_governed(
                                    edges.len() as u64,
                                    [],
                                    edges.iter().copied(),
                                    |_, _| Ok::<_, ()>(true),
                                    |vid, _| Ok(values[vid.0 as usize].as_ref()),
                                    wide(),
                                    || Ok::<_, ()>(()),
                                )
                                .unwrap();
                            let actual: Vec<_> = actual
                                .value
                                .iter()
                                .map(|row| {
                                    (
                                        row.keys()[0].as_vertex().unwrap(),
                                        row.get(0).unwrap().as_count().unwrap(),
                                        row.get(1).unwrap().as_count().unwrap(),
                                        row.get(2).unwrap().as_integer(),
                                    )
                                })
                                .collect();
                            assert_eq!(
                                actual,
                                expected
                                    .iter()
                                    .copied()
                                    .skip(offset)
                                    .take(count.unwrap_or(usize::MAX))
                                    .collect::<Vec<_>>(),
                                "{text}, mask={mask}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn scalar_and_unsigned_arguments_rebind_without_reparsing_or_catalog_reads() {
    let text = "MATCH (a) RETURN a.p AS category,COUNT(*) AS n GROUP BY a.p \
        HAVING (category=$wanted OR category IS NULL) AND NOT (n>$ceiling) LIMIT $take";
    let mut resolves = 0;
    let template = PreparedGraphAggregateText::prepare_with_parameter_types(
        text,
        &[
            (
                "wanted",
                GqlParameterType::Scalar(CanonicalScalarKind::Text),
            ),
            ("ceiling", GqlParameterType::UInt64),
        ],
        |kind, name| {
            resolves += 1;
            symbols(kind, name)
        },
    )
    .unwrap();
    assert_eq!(resolves, 1);
    let args = GqlParameters::new()
        .with_text("wanted", "O'Brien $take")
        .unwrap()
        .with_uint64("ceiling", u64::MAX)
        .unwrap()
        .with_uint64("take", 10)
        .unwrap();
    let first = template.bind_parameters(&args).unwrap();
    let frozen = first.canonical_bytes();
    let changed = GqlParameters::new()
        .with_text("wanted", "other")
        .unwrap()
        .with_uint64("ceiling", u64::MAX)
        .unwrap()
        .with_uint64("take", 10)
        .unwrap();
    assert_ne!(
        template
            .bind_parameters(&changed)
            .unwrap()
            .canonical_bytes(),
        frozen
    );
    assert_eq!(first.canonical_bytes(), frozen);
    assert_eq!(resolves, 1);
    let values = [
        CanonicalScalar::ucs_basic_text("O'Brien $take").unwrap(),
        CanonicalScalar::ucs_basic_text("other").unwrap(),
        CanonicalScalar::Null,
    ];
    let stored = values.clone().map(CanonicalPropertyValue::from);
    let run = |query: &PreparedGraphAggregate| {
        query
            .execute_governed(
                3,
                [VId(0), VId(1), VId(2)],
                [],
                |_, _| Ok::<_, ()>(true),
                |vid, _| Ok(Some(&stored[vid.0 as usize])),
                wide(),
                || Ok::<_, ()>(()),
            )
            .unwrap()
            .value
    };
    assert_eq!(run(&first).len(), 2);
    assert_eq!(run(&first)[1].keys()[0].as_scalar(), Some(&values[0]));
    let null = GqlParameters::new()
        .with_null("wanted")
        .unwrap()
        .with_uint64("ceiling", u64::MAX)
        .unwrap()
        .with_uint64("take", 10)
        .unwrap();
    let rows = run(&template.bind_parameters(&null).unwrap());
    assert_eq!(rows.len(), 1);
    assert!(rows[0].keys()[0].is_null());
    assert!(matches!(
        template
            .bind_parameters(&GqlParameters::new())
            .unwrap_err()
            .kind,
        GraphPatternTextErrorKind::MissingParameter
    ));
    let wrong = GqlParameters::new()
        .with_bool("wanted", true)
        .unwrap()
        .with_uint64("ceiling", 1)
        .unwrap()
        .with_uint64("take", 1)
        .unwrap();
    assert!(matches!(
        template.bind_parameters(&wrong).unwrap_err().kind,
        GraphPatternTextErrorKind::ParameterTypeMismatch { .. }
    ));
    let literal = prepare(
        "MATCH (a) RETURN a.p AS category,COUNT(*) AS n GROUP BY a.p HAVING category='O''Brien $take'",
    );
    assert_eq!(run(&literal).len(), 1);
    assert_eq!(run(&literal)[0].keys()[0].as_scalar(), Some(&values[0]));
    let scalar = ScalarPredicate::new(values[0].clone(), IntegerComparison::Equal).unwrap();
    assert!(!format!("{scalar:?} {template:?}").contains("O'Brien"));
}

#[test]
fn computed_operands_share_aliases_aggregates_and_frozen_parameter_binding() {
    let text = "MATCH (a) RETURN COUNT(*) + 1 AS adjusted,COUNT(*) AS raw \
        HAVING (adjusted - 1) * 2 = raw * 2 \
        AND COUNT(*) + $delta BETWEEN $minimum + 1 AND $maximum - 1 \
        AND abs(adjusted - COUNT(*)) IN [1 + 0, NULL]";
    let mut calls = 0;
    let template = PreparedGraphAggregateText::prepare(text, |kind, name| {
        calls += 1;
        symbols(kind, name)
    })
    .unwrap();
    assert_eq!(calls, 0);
    assert_eq!(template.columns(), &["adjusted", "raw"]);
    assert!(
        template
            .parameter_schema()
            .iter()
            .all(|arg| arg.occurrences == 1)
    );
    let bind = |delta| {
        template
            .bind_parameters(
                &GqlParameters::new()
                    .with_int64("delta", delta)
                    .unwrap()
                    .with_int64("minimum", 2)
                    .unwrap()
                    .with_int64("maximum", 6)
                    .unwrap(),
            )
            .unwrap()
    };
    for (delta, expected) in [(1, 1), (9, 0)] {
        let query = bind(delta);
        let frozen = query.canonical_bytes();
        let rows = query
            .execute_governed(
                3,
                [VId(1), VId(2), VId(3)],
                [],
                |_, _| Ok::<_, ()>(true),
                |_, _| Ok(None),
                wide(),
                || Ok::<_, ()>(()),
            )
            .unwrap()
            .value;
        assert_eq!(rows.len(), expected);
        if let Some(row) = rows.first() {
            assert_eq!(row.values()[0].as_integer(), Some(4));
            assert_eq!(row.values()[1].as_count(), Some(3));
        }
        assert_eq!(query.canonical_bytes(), frozen);
    }
    assert_ne!(bind(1).canonical_bytes(), bind(9).canonical_bytes());
    assert_eq!(calls, 0);
}

#[test]
fn computed_having_retains_wide_sums_and_exact_fractional_averages() {
    let values = [i64::MAX, i64::MAX - 1]
        .map(|value| CanonicalPropertyValue::from(CanonicalScalar::Int(value)));
    for text in [
        "MATCH (a) RETURN COUNT(*) AS n HAVING \
         SUM(a.p) + 1 = COUNT(*) * 9223372036854775807 \
         AND COALESCE(AVG(a.p), 0) > 9223372036854775807 - 1 \
         AND COALESCE(AVG(a.p), 0) < 9223372036854775807",
        "MATCH (a) RETURN SUM(a.p) + 1 AS total,COALESCE(AVG(a.p), 0) AS mean HAVING \
         total - 1 = SUM(a.p) AND COALESCE(mean, 0) > 9223372036854775807 - 1 \
         AND COALESCE(mean, 0) < 9223372036854775807",
        "MATCH (a) RETURN CASE WHEN TRUE THEN SUM(a.p) ELSE [] END AS total, \
         CASE WHEN TRUE THEN AVG(a.p) ELSE [] END AS mean HAVING \
         CASE WHEN TRUE THEN total ELSE [] END = SUM(a.p) \
         AND COALESCE(mean, 0) > 9223372036854775807 - 1 \
         AND COALESCE(mean, 0) < 9223372036854775807",
    ] {
        let rows = prepare(text)
            .execute_governed(
                2,
                [VId(0), VId(1)],
                [],
                |_, _| Ok::<_, ()>(true),
                |vid, _| Ok(Some(&values[vid.0 as usize])),
                wide(),
                || Ok::<_, ()>(()),
            )
            .unwrap()
            .value;
        assert_eq!(rows.len(), 1, "{text}");
    }
}

#[test]
fn computed_having_null_functions_and_parentheses_keep_three_valued_logic() {
    for (condition, expected) in [
        ("SUM(a.p) + 1 IS NULL", 1),
        ("SUM(a.p) + 1 > 0", 0),
        ("NOT (SUM(a.p) + 1 > 0)", 0),
        ("COALESCE(SUM(a.p), COUNT(*) + 1) = 1", 1),
        ("((COUNT(*) + 1) * 2) BETWEEN 1 + 1 AND 2 + 1", 1),
        ("((COUNT(*) + 1) > 0 OR SUM(a.p) + 1 = 0)", 1),
        ("(COUNT(*) + 1) NOT IN [2 + 0, NULL]", 0),
    ] {
        let text = format!("MATCH (a) RETURN COUNT(*) AS n HAVING {condition}");
        let rows = prepare(&text)
            .execute_governed(
                0,
                [],
                [],
                |_, _| Ok::<_, ()>(true),
                |_, _| Ok(None),
                wide(),
                || Ok::<_, ()>(()),
            )
            .unwrap()
            .value;
        assert_eq!(rows.len(), expected, "{condition}");
    }
}

#[test]
fn scalar_aliases_in_lazy_having_branches_do_not_evaluate_unselected_errors() {
    for condition in [
        "CASE WHEN TRUE THEN 0 ELSE bad END = 1",
        "COALESCE(0, bad) = 1",
        "CASE COUNT(*) WHEN 0 THEN 0 ELSE bad END = 1",
    ] {
        let text = format!("MATCH (a) RETURN COUNT(*) / 0 AS bad HAVING {condition}");
        let rows = prepare(&text)
            .execute_governed(
                0,
                [],
                [],
                |_, _| Ok::<_, ()>(true),
                |_, _| Ok(None),
                wide(),
                || Ok::<_, ()>(()),
            )
            .unwrap()
            .value;
        assert!(rows.is_empty(), "{condition}");
    }
    for condition in [
        "CASE WHEN FALSE THEN 0 ELSE bad END = 1",
        "COALESCE(NULL, bad) = 1",
    ] {
        let text = format!("MATCH (a) RETURN COUNT(*) / 0 AS bad HAVING {condition} LIMIT 0");
        assert!(
            matches!(
                prepare(&text).execute_governed(
                    0,
                    [],
                    [],
                    |_, _| Ok::<_, ()>(true),
                    |_, _| Ok(None),
                    wide(),
                    || Ok::<_, ()>(()),
                ),
                Err(GqlQueryError::Source(
                    GraphAggregateError::OutputExpression {
                        error: fgdb_gql::GraphIntegerError {
                            kind: fgdb_gql::GraphIntegerErrorKind::DivisionByZero,
                            ..
                        },
                        ..
                    }
                ))
            ),
            "{condition}"
        );
    }
}

#[test]
fn deferred_composite_aliases_evaluate_only_at_reached_having_use_sites() {
    let value = CanonicalPropertyValue::from(CanonicalScalar::Int(1));
    for condition in [
        "CASE WHEN TRUE THEN 0 ELSE bad END = 1",
        "COALESCE(0, bad) = 1",
        // Reject the group, so the visible bad output is never requested.
        "size([x IN [] | bad]) = 1",
    ] {
        let text = format!("MATCH (a) RETURN [SUM(a.p) / 0][0] AS bad HAVING {condition}");
        let rows = prepare(&text)
            .execute_governed(
                1,
                [VId(1)],
                [],
                |_, _| Ok::<_, ()>(true),
                |_, _| Ok(Some(&value)),
                wide(),
                || Ok::<_, ()>(()),
            )
            .unwrap()
            .value;
        assert!(rows.is_empty(), "{condition}");
    }
    for condition in [
        "CASE WHEN FALSE THEN 0 ELSE bad END = 1",
        "COALESCE(NULL, bad) = 1",
        "size([x IN [1] | bad]) = 1",
        // The empty comprehension itself is lazy, but selecting the group
        // still evaluates its visible output before the final page.
        "size([x IN [] | bad]) = 0",
    ] {
        let text = format!("MATCH (a) RETURN [SUM(a.p) / 0][0] AS bad HAVING {condition} LIMIT 0");
        assert!(
            matches!(
                prepare(&text).execute_governed(
                    1,
                    [VId(1)],
                    [],
                    |_, _| Ok::<_, ()>(true),
                    |_, _| Ok(Some(&value)),
                    wide(),
                    || Ok::<_, ()>(()),
                ),
                Err(GqlQueryError::Source(
                    GraphAggregateError::OutputExpression {
                        error: fgdb_gql::GraphIntegerError {
                            kind: fgdb_gql::GraphIntegerErrorKind::DivisionByZero,
                            ..
                        },
                        ..
                    }
                ))
            ),
            "{condition}"
        );
    }
    let query = prepare(
        "MATCH (a) RETURN [SUM(a.p) / 0][0] AS bad \
         HAVING CASE WHEN TRUE THEN 0 ELSE bad END = 1 LIMIT 0",
    );
    assert!(matches!(
        query.execute_governed(
            1,
            [VId(1)],
            [],
            |_, _| Ok::<_, &str>(true),
            |_, _| Err::<Option<&CanonicalPropertyValue>, _>("unreadable input"),
            wide(),
            || Ok::<_, ()>(()),
        ),
        Err(GqlQueryError::Source(GraphAggregateError::Source(
            "unreadable input"
        )))
    ));
}

#[test]
fn deferred_composite_aliases_keep_closed_locals_and_parameter_identity() {
    let template = PreparedGraphAggregateText::prepare(
        "MATCH (a) RETURN [x IN [COUNT(*)] | $delta + [x][0]][0] AS kept \
         HAVING head([x IN [9] | kept]) = $expected",
        symbols,
    )
    .unwrap();
    assert!(
        template
            .parameter_schema()
            .iter()
            .all(|p| p.occurrences == 1)
    );
    let identity = template.canonical_template_bytes();
    for (delta, expected, accepted) in [(1, 3, true), (4, 6, true), (1, 9, false)] {
        let query = template
            .bind_parameters(
                &GqlParameters::new()
                    .with_int64("delta", delta)
                    .unwrap()
                    .with_int64("expected", expected)
                    .unwrap(),
            )
            .unwrap();
        let rows = query
            .execute_governed(
                2,
                [VId(1), VId(2)],
                [],
                |_, _| Ok::<_, ()>(true),
                |_, _| Ok(None),
                wide(),
                || Ok::<_, ()>(()),
            )
            .unwrap()
            .value;
        assert_eq!(rows.len(), usize::from(accepted));
        if let Some(row) = rows.first() {
            assert_eq!(
                row.values()[0].as_value(),
                Some(&GraphValue::Scalar(CanonicalScalar::Int(expected)))
            );
        }
    }
    assert_eq!(template.canonical_template_bytes(), identity);
}

#[test]
fn pipeline_having_uses_the_same_lazy_composite_aliases() {
    use fgdb_gql::algebra::{GraphValueRow, PreparedGraphPattern};
    use fgdb_gql::{GqlQueryExecution, PreparedGraphPipelineAggregateText};

    fn no_source(
        _: &PreparedGraphPattern<GraphValueRow>,
        _: GqlQueryPolicy,
    ) -> Result<GqlQueryExecution<GraphValueRow>, GqlQueryError<(), usize>> {
        panic!("source-free HAVING must not invoke a graph adapter")
    }

    for (condition, skipped) in [
        ("CASE WHEN TRUE THEN 0 ELSE bad END = 1", true),
        ("COALESCE(0, bad) = 1", true),
        ("size([x IN [] | bad]) = 1", true),
        ("CASE WHEN FALSE THEN 0 ELSE bad END = 1", false),
        ("COALESCE(NULL, bad) = 1", false),
        ("size([x IN [1] | bad]) = 1", false),
    ] {
        let text = format!(
            "UNWIND [] AS x WITH x RETURN [COUNT(*) / 0][0] AS bad \
             HAVING {condition} LIMIT 0"
        );
        let query = PreparedGraphPipelineAggregateText::prepare(&text, |_, _| {
            panic!("source-free HAVING must not resolve graph symbols")
        })
        .unwrap()
        .bind_relation_parameters(&GqlParameters::new())
        .unwrap();
        let result = query.execute_governed(wide(), no_source, || Ok(()));
        if skipped {
            assert!(result.unwrap().value.is_empty(), "{condition}");
        } else {
            assert!(
                matches!(
                    result,
                    Err(GqlQueryError::Source(
                        GraphAggregateError::OutputExpression {
                            error: fgdb_gql::GraphIntegerError {
                                kind: fgdb_gql::GraphIntegerErrorKind::DivisionByZero,
                                ..
                            },
                            ..
                        }
                    ))
                ),
                "{condition}"
            );
        }
    }
}

#[test]
fn deferred_alias_expansion_refuses_excess_depth_and_nodes_before_catalog_access() {
    let nested =
        |value: &str, depth| format!("{}{}{}", "[".repeat(depth), value, "]".repeat(depth));
    let deep_alias = nested("COUNT(*)", 33);
    let deep_use = nested("items", 33);
    let wide_alias = format!("[COUNT(*),{}]", vec!["0"; 255].join(","));
    let wide_use = format!("[{}]", vec!["items"; 256].join(","));
    for (alias, use_site) in [(deep_alias, deep_use), (wide_alias, wide_use)] {
        // Each parsed side is independently admitted; only substitution
        // exceeds the shared bound, even inside the skipped CASE branch.
        prepare(&format!("MATCH (a)-[:R]->(b) RETURN {alias} AS items"));
        prepare(&format!(
            "MATCH (a)-[:R]->(b) RETURN COUNT(*) AS items \
             HAVING CASE WHEN TRUE THEN NULL ELSE {use_site} END IS NULL"
        ));
        let mut calls = 0;
        let text = format!(
            "MATCH (a)-[:R]->(b) RETURN {alias} AS items \
             HAVING CASE WHEN TRUE THEN NULL ELSE {use_site} END IS NULL"
        );
        let failure = PreparedGraphAggregateText::prepare(&text, |kind, name| {
            calls += 1;
            symbols(kind, name)
        })
        .unwrap_err();
        assert!(matches!(
            failure.kind,
            GraphPatternTextErrorKind::Expected("bounded computed HAVING operand")
        ));
        assert_eq!(calls, 0);
    }
}

#[test]
fn unsupported_deferred_alias_shapes_keep_their_admission_boundaries() {
    for text in [
        "MATCH (a)-[:R]->(b) RETURN [COUNT(*) / 0][0] AS bad \
         HAVING CASE WHEN TRUE THEN 0 ELSE abs(bad) END = 1",
        "MATCH (a)-[:R]->(b) RETURN [COUNT(*),rand()][1] AS draw \
         HAVING size([x IN [] | draw]) = 1",
    ] {
        let mut calls = 0;
        assert!(
            PreparedGraphAggregateText::prepare(text, |kind, name| {
                calls += 1;
                symbols(kind, name)
            })
            .is_err(),
            "{text}"
        );
        assert_eq!(calls, 0, "{text}");
    }
    let head = "MATCH (a) RETURN collect(a)[0].p AS hidden";
    prepare(head);
    let definition = PreparedGraphAggregateText::prepare(
        &format!("{head} HAVING CASE WHEN TRUE THEN 0 ELSE hidden END = 1"),
        symbols,
    )
    .unwrap();
    // A skipped alias still cannot grant HAVING a property reader.
    assert!(definition.bind_parameters(&GqlParameters::new()).is_err());
}

#[test]
fn computed_alias_operands_preserve_element_identity_and_collection_values() {
    for text in [
        "MATCH (a) RETURN collect(a)[0] AS first HAVING id(first) + 1 = 8",
        "MATCH (a) RETURN collect(a)[0] AS first HAVING elementId(first) = '7'",
        "MATCH (a) RETURN tail(collect(a)) AS rest HAVING size(rest) + 1 = 2",
        "MATCH (a) RETURN collect(a)[0] AS first \
         HAVING CASE WHEN TRUE THEN first ELSE NULL END = first",
        "MATCH (a) RETURN tail(collect(a)) AS rest HAVING size(COALESCE(rest, [])) = 1",
    ] {
        let rows = prepare(text)
            .execute_governed(
                2,
                [VId(7), VId(8)],
                [],
                |_, _| Ok::<_, ()>(true),
                |_, _| Ok(None),
                wide(),
                || Ok::<_, ()>(()),
            )
            .unwrap()
            .value;
        assert_eq!(rows.len(), 1, "{text}");
    }
}

#[test]
fn bare_boolean_having_reads_grouping_keys_computed_aliases_and_value_predicates() {
    let flags =
        [true, false, true].map(|flag| CanonicalPropertyValue::from(CanonicalScalar::Bool(flag)));
    let grouped = prepare("MATCH (a) RETURN a.p AS flag,COUNT(*) AS n GROUP BY a.p HAVING flag")
        .execute_governed(
            4,
            [VId(0), VId(1), VId(2), VId(3)],
            [],
            |_, _| Ok::<_, ()>(true),
            |vid, _| Ok(flags.get(vid.0 as usize)),
            wide(),
            || Ok::<_, ()>(()),
        )
        .unwrap()
        .value;
    assert_eq!(grouped.len(), 1);
    assert_eq!(
        grouped[0].keys(),
        &[GraphValue::Scalar(CanonicalScalar::Bool(true))]
    );
    assert_eq!(grouped[0].values()[0].as_count(), Some(2));

    let values = [1, 7].map(|n| CanonicalPropertyValue::from(CanonicalScalar::Int(n)));
    for (predicate, accepted) in [
        ("any(x IN collect(a.p) WHERE x>5)", true),
        ("all(x IN collect(a.p) WHERE x>0)", true),
        ("none(x IN collect(a.p) WHERE x<0)", true),
        ("single(x IN collect(a.p) WHERE x>5)", true),
        ("any(x IN collect(a.p) WHERE x>10)", false),
        ("CASE WHEN n=3 THEN TRUE ELSE FALSE END", true),
        (
            "COALESCE(CASE WHEN n=3 THEN NULL ELSE TRUE END,FALSE)",
            false,
        ),
        ("CASE WHEN n=3 THEN NULL ELSE TRUE END", false),
    ] {
        let text = format!("MATCH (a) RETURN COUNT(*) AS n HAVING {predicate}");
        let rows = prepare(&text)
            .execute_governed(
                3,
                [VId(0), VId(1), VId(2)],
                [],
                |_, _| Ok::<_, ()>(true),
                |vid, _| Ok(values.get(vid.0 as usize)),
                wide(),
                || Ok::<_, ()>(()),
            )
            .unwrap()
            .value;
        assert_eq!(rows.len(), usize::from(accepted), "{predicate}");
        if let Some(row) = rows.first() {
            assert_eq!(row.values()[0].as_count(), Some(3), "{predicate}");
        }
    }
    for (computed, alias, tail, accepted) in [
        ("COUNT(*)>1", "selected", "HAVING selected", true),
        ("[COUNT(*)>1][0]", "selected", "HAVING selected", true),
        ("COUNT(*)>0", "not", "HAVING not", true),
        ("COUNT(*)>0", "not", "HAVING (not)", true),
        ("COUNT(*)>0", "not", "HAVING NOT not", false),
        ("COUNT(*)>0", "not", "HAVING not XOR FALSE", true),
        ("COUNT(*)>0", "not", "HAVING not ORDER BY n LIMIT 1", true),
    ] {
        let rows = prepare(&format!(
            "MATCH (a) RETURN {computed} AS {alias},COUNT(*) AS n {tail}"
        ))
        .execute_governed(
            2,
            [VId(0), VId(1)],
            [],
            |_, _| Ok::<_, ()>(true),
            |_, _| Ok(None),
            wide(),
            || Ok::<_, ()>(()),
        )
        .unwrap()
        .value;
        assert_eq!(rows.len(), usize::from(accepted), "{computed} / {tail}");
        if let Some(row) = rows.first() {
            assert_eq!(
                row.values()[0].as_value(),
                Some(&GraphValue::Scalar(CanonicalScalar::Bool(true)))
            );
            assert_eq!(row.values()[1].as_count(), Some(2));
        }
    }
}

#[test]
fn having_xor_has_three_valued_truth_and_its_own_precedence_level() {
    let truths = [("FALSE", Some(false)), ("TRUE", Some(true)), ("NULL", None)];
    let mut cases = Vec::new();
    for (left_text, left) in truths {
        for (right_text, right) in truths {
            cases.push((
                format!("{left_text} XOR {right_text}"),
                left.zip(right).is_some_and(|(left, right)| left ^ right),
            ));
        }
    }
    cases.extend(
        [
            ("TRUE OR TRUE XOR TRUE", true),
            ("(TRUE OR TRUE) XOR TRUE", false),
            ("TRUE XOR TRUE AND FALSE", true),
            ("(TRUE XOR TRUE) AND FALSE", false),
            ("NOT TRUE XOR TRUE", true),
            ("NOT (TRUE XOR TRUE)", true),
            ("NULL XOR TRUE OR TRUE", true),
            ("NULL XOR (TRUE OR TRUE)", false),
            ("CASE WHEN n=0 THEN TRUE ELSE FALSE END XOR FALSE", true),
        ]
        .map(|(text, accepted)| (text.to_owned(), accepted)),
    );
    for (predicate, accepted) in cases {
        let rows = prepare(&format!(
            "MATCH (a) RETURN COUNT(*) AS n HAVING {predicate}"
        ))
        .execute_governed(
            0,
            [],
            [],
            |_, _| Ok::<_, ()>(true),
            |_, _| Ok(None),
            wide(),
            || Ok::<_, ()>(()),
        )
        .unwrap()
        .value;
        assert_eq!(rows.len(), usize::from(accepted), "{predicate}");
        if let Some(row) = rows.first() {
            assert_eq!(row.values()[0].as_count(), Some(0), "{predicate}");
        }
    }
}

#[test]
fn bare_boolean_having_parameters_rebind_without_changing_the_template_or_prior_binding() {
    let template = PreparedGraphAggregateText::prepare_with_parameter_types(
        "MATCH (a) RETURN COUNT(*) AS n HAVING $enabled XOR FALSE",
        &[(
            "enabled",
            GqlParameterType::Scalar(CanonicalScalarKind::Bool),
        )],
        symbols,
    )
    .unwrap();
    assert_eq!(template.parameter_schema().len(), 1);
    assert_eq!(template.parameter_schema()[0].occurrences, 1);
    let identity = template.canonical_template_bytes();
    let first = template
        .bind_parameters(&GqlParameters::new().with_bool("enabled", true).unwrap())
        .unwrap();
    let first_identity = first.canonical_bytes();
    for enabled in [Some(true), Some(false), None] {
        let parameters = match enabled {
            Some(value) => GqlParameters::new().with_bool("enabled", value).unwrap(),
            None => GqlParameters::new().with_null("enabled").unwrap(),
        };
        let rows = template
            .bind_parameters(&parameters)
            .unwrap()
            .execute_governed(
                0,
                [],
                [],
                |_, _| Ok::<_, ()>(true),
                |_, _| Ok(None),
                wide(),
                || Ok::<_, ()>(()),
            )
            .unwrap()
            .value;
        assert_eq!(rows.len(), usize::from(enabled == Some(true)));
        if let Some(row) = rows.first() {
            assert_eq!(row.values()[0].as_count(), Some(0));
        }
    }
    assert_eq!(template.canonical_template_bytes(), identity);
    assert_eq!(first.canonical_bytes(), first_identity);
    assert!(
        template
            .bind_parameters(&GqlParameters::new().with_int64("enabled", 1).unwrap())
            .is_err()
    );
}

#[test]
fn bare_boolean_having_checks_dynamic_domains_even_under_decisive_connectors_and_empty_pages() {
    for predicate in ["flag", "TRUE OR flag", "FALSE AND flag", "FALSE XOR flag"] {
        let query = prepare(&format!(
            "MATCH (a) RETURN MIN(a.p) AS flag HAVING {predicate} LIMIT 0"
        ));
        for value in [
            CanonicalScalar::Int(7),
            CanonicalScalar::ucs_basic_text("not a Boolean").unwrap(),
        ] {
            let stored = CanonicalPropertyValue::from(value);
            assert!(
                matches!(
                    query.execute_governed(
                        1,
                        [VId(0)],
                        [],
                        |_, _| Ok::<_, ()>(true),
                        |_, _| Ok(Some(&stored)),
                        wide(),
                        || Ok::<_, ()>(()),
                    ),
                    Err(GqlQueryError::Source(
                        GraphAggregateError::OutputExpression {
                            error: fgdb_gql::GraphIntegerError {
                                kind: fgdb_gql::GraphIntegerErrorKind::NonBoolean,
                                ..
                            },
                            ..
                        }
                    ))
                ),
                "{predicate}"
            );
        }
    }
    for literal in ["1", "1.5", "'text'", "[]", "[TRUE]", "{flag:TRUE}"] {
        let mut calls = 0;
        let text = format!("MATCH (a)-[:R]->(b) RETURN COUNT(*) AS n HAVING {literal}");
        assert!(
            PreparedGraphAggregateText::prepare(&text, |kind, name| {
                calls += 1;
                symbols(kind, name)
            })
            .is_err(),
            "{literal}"
        );
        assert_eq!(calls, 0, "{literal}");
    }
}

#[test]
fn bare_boolean_having_keeps_alias_branches_lazy_and_reached_errors_visible() {
    for (predicate, skipped) in [
        ("CASE WHEN TRUE THEN FALSE ELSE bad END", true),
        ("COALESCE(FALSE,bad)", true),
        ("any(x IN [] WHERE bad)", true),
        ("CASE WHEN FALSE THEN FALSE ELSE bad END", false),
        ("COALESCE(NULL,bad)", false),
        ("any(x IN [1] WHERE bad)", false),
        ("TRUE OR bad", false),
        ("FALSE AND bad", false),
    ] {
        let query = prepare(&format!(
            "MATCH (a) RETURN [COUNT(*)/0=0][0] AS bad HAVING {predicate} LIMIT 0"
        ));
        let result = query.execute_governed(
            1,
            [VId(0)],
            [],
            |_, _| Ok::<_, ()>(true),
            |_, _| Ok(None),
            wide(),
            || Ok::<_, ()>(()),
        );
        if skipped {
            assert!(result.unwrap().value.is_empty(), "{predicate}");
        } else {
            assert!(
                matches!(
                    result,
                    Err(GqlQueryError::Source(
                        GraphAggregateError::OutputExpression {
                            error: fgdb_gql::GraphIntegerError {
                                kind: fgdb_gql::GraphIntegerErrorKind::DivisionByZero,
                                ..
                            },
                            ..
                        }
                    ))
                ),
                "{predicate}"
            );
        }
    }
}

#[test]
fn pipeline_boolean_having_preserves_exact_groups_and_domain_errors_without_a_source() {
    use fgdb_gql::algebra::{GraphValueRow, PreparedGraphPattern};
    use fgdb_gql::{GqlQueryExecution, PreparedGraphPipelineAggregateText};

    fn no_source(
        _: &PreparedGraphPattern<GraphValueRow>,
        _: GqlQueryPolicy,
    ) -> Result<GqlQueryExecution<GraphValueRow>, GqlQueryError<(), usize>> {
        panic!("source-free Boolean HAVING must not invoke a graph adapter")
    }

    let bind = |text: &str| {
        PreparedGraphPipelineAggregateText::prepare(text, |_, _| {
            panic!("source-free Boolean HAVING must not resolve graph symbols")
        })
        .unwrap()
        .bind_relation_parameters(&GqlParameters::new())
        .unwrap()
    };
    let groups = bind(
        "UNWIND [TRUE,FALSE,NULL,TRUE] AS x WITH x \
         RETURN x AS flag,COUNT(*) AS n HAVING flag",
    )
    .execute_governed(wide(), no_source, || Ok(()))
    .unwrap();
    assert_eq!(groups.rows.snapshot_records, 0);
    assert_eq!(groups.value.len(), 1);
    assert_eq!(
        groups.value[0].keys(),
        &[GraphValue::Scalar(CanonicalScalar::Bool(true))]
    );
    assert_eq!(groups.value[0].values()[0].as_count(), Some(2));
    for (predicate, accepted) in [
        ("any(item IN collect(x) WHERE item>5)", true),
        ("CASE WHEN n=2 THEN TRUE ELSE FALSE END XOR FALSE", true),
        (
            "COALESCE(CASE WHEN n=2 THEN NULL ELSE TRUE END,FALSE)",
            false,
        ),
        ("NULL XOR CASE WHEN n=2 THEN TRUE ELSE FALSE END", false),
    ] {
        let text = format!("UNWIND [1,7] AS x WITH x RETURN COUNT(*) AS n HAVING {predicate}");
        let rows = bind(&text)
            .execute_governed(wide(), no_source, || Ok(()))
            .unwrap()
            .value;
        assert_eq!(rows.len(), usize::from(accepted), "{predicate}");
        if let Some(row) = rows.first() {
            assert_eq!(row.values()[0].as_count(), Some(2), "{predicate}");
        }
    }
    for predicate in ["flag", "TRUE OR flag", "FALSE AND flag"] {
        let text =
            format!("UNWIND [7] AS x WITH x RETURN MIN(x) AS flag HAVING {predicate} LIMIT 0");
        assert!(
            matches!(
                bind(&text).execute_governed(wide(), no_source, || Ok(())),
                Err(GqlQueryError::Source(
                    GraphAggregateError::OutputExpression {
                        error: fgdb_gql::GraphIntegerError {
                            kind: fgdb_gql::GraphIntegerErrorKind::NonBoolean,
                            ..
                        },
                        ..
                    }
                ))
            ),
            "{predicate}"
        );
    }
    for (predicate, skipped) in [
        ("CASE WHEN TRUE THEN FALSE ELSE bad END", true),
        ("COALESCE(FALSE,bad)", true),
        ("CASE WHEN FALSE THEN FALSE ELSE bad END", false),
        ("COALESCE(NULL,bad)", false),
    ] {
        let text = format!(
            "UNWIND [] AS x WITH x RETURN [COUNT(*)/0=0][0] AS bad \
             HAVING {predicate} LIMIT 0"
        );
        let result = bind(&text).execute_governed(wide(), no_source, || Ok(()));
        if skipped {
            assert!(result.unwrap().value.is_empty(), "{predicate}");
        } else {
            assert!(
                matches!(
                    result,
                    Err(GqlQueryError::Source(
                        GraphAggregateError::OutputExpression {
                            error: fgdb_gql::GraphIntegerError {
                                kind: fgdb_gql::GraphIntegerErrorKind::DivisionByZero,
                                ..
                            },
                            ..
                        }
                    ))
                ),
                "{predicate}"
            );
        }
    }
}

#[test]
fn global_empty_null_negation_aliases_and_optional_groups_preserve_semantics() {
    for (condition, expected) in [
        ("NOT (total=0)", 0),
        ("total IS NULL OR total>n", 1),
        ("NOT FALSE AND (TRUE OR NULL)", 1),
        ("NULL OR FALSE", 0),
        ("n=0 AND total IS NULL", 1),
    ] {
        let query = prepare(&format!(
            "MATCH (a) RETURN COUNT(*) AS n,SUM(a.p) AS total HAVING {condition}"
        ));
        assert_eq!(
            query
                .execute_governed(
                    0,
                    [],
                    [],
                    |_, _| Ok::<_, ()>(true),
                    |_, _| Ok(None),
                    wide(),
                    || Ok::<_, ()>(())
                )
                .unwrap()
                .value
                .len(),
            expected
        );
    }
    let aliases = prepare(
        "MATCH (a) RETURN COUNT(*) AS not,COUNT(a) AS true HAVING not=true AND NOT (not=0)",
    );
    assert_eq!(
        aliases
            .execute_governed(
                1,
                [VId(u128::MAX)],
                [],
                |_, _| Ok::<_, ()>(true),
                |_, _| Ok(None),
                wide(),
                || Ok::<_, ()>(())
            )
            .unwrap()
            .value
            .len(),
        1
    );
    let query = prepare(
        "MATCH (a) OPTIONAL MATCH (a)-[:R]->(b) RETURN a,COUNT(*) AS n,COUNT(b) AS present \
        GROUP BY a HAVING n>present OR NOT (present=1) ORDER BY a",
    );
    let edges = [
        (VId(1), RelationId(1), VId(2)),
        (VId(1), RelationId(1), VId(2)),
    ];
    let result = query
        .execute_governed(
            4,
            [VId(0), VId(1)],
            edges,
            |_, _| Ok::<_, ()>(true),
            |_, _| Ok(None),
            wide(),
            || Ok::<_, ()>(()),
        )
        .unwrap();
    assert_eq!(result.value.len(), 2);
    assert_eq!(result.value[0].get(1).unwrap().as_count(), Some(0));
    assert_eq!(result.value[1].get(0).unwrap().as_count(), Some(2));
}

#[test]
fn malformed_hidden_columns_and_structural_limits_refuse_before_catalog_access() {
    let head = "MATCH (a)-[:R]->(b) RETURN a,COUNT(*) AS n,SUM(b.p) AS total GROUP BY a HAVING";
    let mut cases = vec![
        "",
        "()",
        "NOT",
        "n>0 OR OR n<0",
        "(n>0",
        "n>0)",
        "n>missing",
        "MIN(*)>0",
        "a.p='x'",
        "n+>0",
        "n>0;",
        "n IS TRUE",
        "1",
        "n>0 XOR XOR n<3",
        "EXISTS { MATCH (a) }",
        "n>$x LIMIT $x",
        "n>9223372036854775808",
        "n< -9223372036854775809",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<Vec<_>>();
    cases.push(format!("{}n>0{}", "(".repeat(65), ")".repeat(65)));
    cases.push(format!("{}n>0", "NOT ".repeat(65)));
    cases.push(vec!["n>0"; MAX_AGGREGATE_FILTERS + 1].join(" OR "));
    for tail in cases {
        let mut calls = 0;
        assert!(
            PreparedGraphAggregateText::prepare(&format!("{head} {tail}"), |kind, name| {
                calls += 1;
                symbols(kind, name)
            })
            .is_err(),
            "{tail}"
        );
        assert_eq!(calls, 0);
    }
    assert!(
        PreparedGraphAggregateText::prepare(
            &format!("{head} {}n>0{}", "(".repeat(64), ")".repeat(64)),
            symbols
        )
        .is_ok()
    );
    assert!(
        PreparedGraphAggregateText::prepare(
            &format!("{head} {}", vec!["n>0"; 64].join(" OR ")),
            symbols
        )
        .is_ok()
    );
    let source = "MATCH (a) RETURN COUNT(*) AS n HAVING NOT (n=0 OR n>2)";
    for at in (0..=source.len()).filter(|at| source.is_char_boundary(*at)) {
        let _ = PreparedGraphAggregateText::prepare(&source[..at], symbols);
    }
    let mut calls = 0;
    assert!(
        PreparedGraphAggregateText::prepare_with_parameter_types(
            source,
            &[("unused", GqlParameterType::Int64)],
            |kind, name| {
                calls += 1;
                symbols(kind, name)
            }
        )
        .is_err()
    );
    assert_eq!(calls, 0);
}

#[test]
fn having_uses_exact_shared_limits_and_every_interruption_checkpoint() {
    let query = prepare(
        "MATCH (a)-[:R]->(b) RETURN a,COUNT(*) AS n,SUM(b.p) AS total GROUP BY a \
        HAVING NOT (n>=total) OR total IS NULL ORDER BY total DESC NULLS LAST LIMIT 2",
    );
    let edges: Vec<Edge> = (0..4).map(|id| (VId(id), RelationId(1), VId(id))).collect();
    let values = [
        CanonicalScalar::Int(3),
        CanonicalScalar::Int(2),
        CanonicalScalar::Null,
        CanonicalScalar::Int(-1),
    ]
    .map(CanonicalPropertyValue::from);
    let run = |policy| {
        query.execute_governed(
            4,
            [],
            edges.iter().copied(),
            |_, _| Ok::<_, ()>(true),
            |vid, _| Ok(Some(&values[vid.0 as usize])),
            policy,
            || Ok::<_, usize>(()),
        )
    };
    let result = run(wide()).unwrap();
    assert_eq!(result.value.len(), 2);
    let exact = GqlQueryPolicy::new(
        4,
        2,
        result.evaluator.work_units,
        result.evaluator.scratch_entries,
    );
    assert_eq!(run(exact).unwrap(), result);
    for policy in [
        GqlQueryPolicy::new(3, 2, u64::MAX, u64::MAX),
        GqlQueryPolicy::new(4, 1, u64::MAX, u64::MAX),
        GqlQueryPolicy::new(4, 2, result.evaluator.work_units - 1, u64::MAX),
        GqlQueryPolicy::new(4, 2, u64::MAX, result.evaluator.scratch_entries - 1),
    ] {
        assert!(run(policy).is_err());
    }
    let mut calls = 0;
    query
        .execute_governed(
            4,
            [],
            edges.iter().copied(),
            |_, _| Ok::<_, ()>(true),
            |vid, _| Ok(Some(&values[vid.0 as usize])),
            wide(),
            || {
                calls += 1;
                Ok::<_, usize>(())
            },
        )
        .unwrap();
    for stop in 1..=calls {
        let mut at = 0;
        let result = query.execute_governed(
            4,
            [],
            edges.iter().copied(),
            |_, _| Ok::<_, ()>(true),
            |vid, _| Ok(Some(&values[vid.0 as usize])),
            wide(),
            || {
                at += 1;
                if at == stop { Err(stop) } else { Ok(()) }
            },
        );
        assert!(matches!(result,Err(GqlQueryError::Interrupted(value)) if value==stop));
        assert_eq!(at, stop);
    }
}

#[test]
fn decisive_having_never_masks_input_errors_or_numeric_domain_refusals() {
    for suffix in [
        "HAVING TRUE OR least>0",
        "HAVING FALSE AND least>0",
        "HAVING (least>0)",
    ] {
        let query = prepare(&format!(
            "MATCH (a) RETURN MIN(a.p) AS least {suffix} LIMIT 0"
        ));
        let bad = CanonicalPropertyValue::from(CanonicalScalar::Bool(true));
        let result = query.execute_governed(
            1,
            [VId(1)],
            [],
            |_, _| Ok::<_, &str>(true),
            |_, _| Ok(Some(&bad)),
            wide(),
            || Ok::<_, ()>(()),
        );
        assert!(matches!(
            result,
            Err(GqlQueryError::Source(
                GraphAggregateError::NonIntegerHaving { .. }
            ))
        ));
        let error = query.execute_governed(
            1,
            [VId(1)],
            [],
            |_, _| Ok(true),
            |_, _| Err::<Option<&CanonicalPropertyValue>, _>("unreadable input"),
            wide(),
            || Ok::<_, ()>(()),
        );
        assert!(matches!(
            error,
            Err(GqlQueryError::Source(GraphAggregateError::Source(
                "unreadable input"
            )))
        ));
    }
}

#[test]
fn full_width_counts_and_sums_reach_having_without_narrowing_or_child_bags() {
    // 63 self-loop atoms over two parallel edges: 2^63 homomorphisms, which
    // REPEATABLE ELEMENTS counts (DIFFERENT EDGES would admit none; fgdb-vexfr).
    let mut text = "MATCH REPEATABLE ELEMENTS (a)".to_owned();
    for _ in 0..63 {
        text.push_str("-[:R]->(a)");
    }
    text.push_str(" RETURN COUNT(*) AS n,COUNT(a) AS present HAVING n=present AND NOT (n<=9223372036854775807)");
    let query = prepare(&text);
    let result = query
        .execute_governed(
            2,
            [],
            [(VId(7), RelationId(1), VId(7)); 2],
            |_, _| Ok::<_, ()>(true),
            |_, _| Ok(None),
            GqlQueryPolicy::new(2, 1, 65_536, 4096),
            || Ok::<_, ()>(()),
        )
        .unwrap();
    assert_eq!(
        result.value[0].get(0).unwrap().as_count(),
        Some(1_u64 << 63)
    );
    let query = prepare(
        "MATCH (a)-[:R]->(b) RETURN SUM(b.p) AS total,COUNT(*) AS n HAVING total>n AND total>9223372036854775807",
    );
    let value = CanonicalPropertyValue::from(CanonicalScalar::Int(i64::MAX));
    let result = query
        .execute_governed(
            2,
            [],
            [(VId(0), RelationId(1), VId(1)); 2],
            |_, _| Ok::<_, ()>(true),
            |_, _| Ok(Some(&value)),
            wide(),
            || Ok::<_, ()>(()),
        )
        .unwrap();
    assert_eq!(
        result.value[0].get(0).unwrap().as_integer(),
        Some(2 * i128::from(i64::MAX))
    );
}

mod evaluated_membership {
    use super::*;
    use fgdb_gql::algebra::{GraphValueRow, PreparedGraphPattern};
    use fgdb_gql::{GqlQueryExecution, GraphAggregateRow, PreparedGraphPipelineAggregateText};
    use fgdb_types::{CanonicalF64, EId};

    fn int(value: i64) -> GraphValue {
        GraphValue::Scalar(CanonicalScalar::Int(value))
    }

    fn null() -> GraphValue {
        GraphValue::Scalar(CanonicalScalar::Null)
    }

    fn float(value: f64) -> GraphValue {
        GraphValue::Scalar(CanonicalScalar::Float(CanonicalF64::new(value)))
    }

    fn list(values: Vec<GraphValue>) -> GraphValue {
        GraphValue::List(values.into_boxed_slice())
    }

    fn run(
        query: &PreparedGraphAggregate,
        values: &[CanonicalPropertyValue],
    ) -> Vec<GraphAggregateRow> {
        query
            .execute_governed(
                values.len() as u64,
                (0..values.len()).map(|at| VId(at as u128)),
                [],
                |_, _| Ok::<_, ()>(true),
                |vid, _| Ok(values.get(vid.0 as usize)),
                wide(),
                || Ok::<_, ()>(()),
            )
            .unwrap()
            .value
    }

    fn no_source(
        _: &PreparedGraphPattern<GraphValueRow>,
        _: GqlQueryPolicy,
    ) -> Result<GqlQueryExecution<GraphValueRow>, GqlQueryError<(), usize>> {
        panic!("source-free membership must not invoke a graph adapter")
    }

    #[test]
    fn list_parameters_infer_rebind_and_keep_template_and_occurrence_identity() {
        let text = "MATCH (a) RETURN COUNT(*) AS n \
                    HAVING n IN $allowed OR (n IN $allowed AND FALSE)";
        let inferred = PreparedGraphAggregateText::prepare(text, symbols).unwrap();
        let declared = PreparedGraphAggregateText::prepare_with_parameter_types(
            text,
            &[("allowed", GqlParameterType::List)],
            symbols,
        )
        .unwrap();
        assert_eq!(
            inferred.canonical_template_bytes(),
            declared.canonical_template_bytes()
        );
        for template in [&inferred, &declared] {
            assert_eq!(template.parameter_schema().len(), 1);
            assert_eq!(
                template.parameter_schema()[0].parameter_type,
                GqlParameterType::List
            );
            assert_eq!(template.parameter_schema()[0].occurrences, 2);
            let identity = template.canonical_template_bytes();
            let first = template
                .bind_parameters(
                    &GqlParameters::new()
                        .with_list("allowed", vec![int(0)])
                        .unwrap(),
                )
                .unwrap();
            let first_identity = first.canonical_bytes();
            let mut identities = Vec::new();
            for (members, accepted) in [
                (Some(vec![int(0), int(0), null()]), true),
                (Some(vec![float(0.0)]), true),
                (Some(vec![int(1)]), false),
                (Some(vec![]), false),
                (Some(vec![null()]), false),
                (None, false),
            ] {
                let arguments = match members {
                    Some(values) => GqlParameters::new().with_list("allowed", values).unwrap(),
                    None => GqlParameters::new().with_null("allowed").unwrap(),
                };
                let bound = template.bind_parameters(&arguments).unwrap();
                let rows = run(&bound, &[]);
                assert_eq!(rows.len(), usize::from(accepted));
                if let Some(row) = rows.first() {
                    assert_eq!(row.values()[0].as_count(), Some(0));
                }
                identities.push(bound.canonical_bytes());
            }
            assert_ne!(
                identities[3], identities[4],
                "empty and null-member lists differ"
            );
            assert_ne!(identities[3], identities[5], "empty and NULL lists differ");
            assert_eq!(template.canonical_template_bytes(), identity);
            assert_eq!(first.canonical_bytes(), first_identity);
            assert_eq!(run(&first, &[]).len(), 1);
            for arguments in [
                GqlParameters::new(),
                GqlParameters::new().with_int64("allowed", 0).unwrap(),
                GqlParameters::new().with_map("allowed", vec![]).unwrap(),
                GqlParameters::new()
                    .with_list("allowed", vec![])
                    .unwrap()
                    .with_int64("extra", 0)
                    .unwrap(),
            ] {
                assert!(template.bind_parameters(&arguments).is_err());
            }
        }
        let null_only = PreparedGraphAggregateText::prepare_with_parameter_types(
            "MATCH (a) RETURN COUNT(*) AS n HAVING n NOT IN $allowed",
            &[(
                "allowed",
                GqlParameterType::Scalar(CanonicalScalarKind::Null),
            )],
            symbols,
        )
        .unwrap()
        .bind_parameters(&GqlParameters::new().with_null("allowed").unwrap())
        .unwrap();
        assert!(run(&null_only, &[]).is_empty());
    }

    #[test]
    fn evaluated_lists_keep_literal_having_truth_for_scalars_nulls_and_composites() {
        // HAVING's existing comparison contract leaves two composite cells
        // UNKNOWN; evaluated RHS lists preserve it rather than adopting the
        // separate recursive equality of RETURN value expressions.
        let cases = [
            ("0", "[]", vec![], false, true),
            ("NULL", "[]", vec![], false, true),
            ("NULL", "[0]", vec![int(0)], false, false),
            ("0", "[NULL,1]", vec![null(), int(1)], false, false),
            ("0", "[NULL,0]", vec![null(), int(0)], true, false),
            ("0", "[0,NULL]", vec![int(0), null()], true, false),
            (
                "0",
                "[TRUE]",
                vec![GraphValue::Scalar(CanonicalScalar::Bool(true))],
                false,
                true,
            ),
            (
                "TRUE",
                "[TRUE]",
                vec![GraphValue::Scalar(CanonicalScalar::Bool(true))],
                true,
                false,
            ),
            ("0", "[0.0]", vec![float(0.0)], true, false),
            ("[1]", "[[1]]", vec![list(vec![int(1)])], false, false),
            (
                "[NULL,1]",
                "[[NULL,2]]",
                vec![list(vec![null(), int(2)])],
                false,
                false,
            ),
        ];
        for (left, literal, members, positive, negative) in cases {
            let arguments = GqlParameters::new().with_list("allowed", members).unwrap();
            let no_arguments = GqlParameters::new();
            for (operator, accepted) in [("IN", positive), ("NOT IN", negative)] {
                for rhs in [literal, "$allowed"] {
                    let text =
                        format!("MATCH (a) RETURN COUNT(*) AS n HAVING {left} {operator} {rhs}");
                    let template = PreparedGraphAggregateText::prepare(&text, symbols).unwrap();
                    let bound = template
                        .bind_parameters(if rhs == "$allowed" {
                            &arguments
                        } else {
                            &no_arguments
                        })
                        .unwrap();
                    assert_eq!(run(&bound, &[]).len(), usize::from(accepted), "{text}");
                }
            }
        }
        for condition in [
            "0 IN NULL",
            "0 NOT IN NULL",
            "NULL IN NULL",
            "NULL NOT IN NULL",
        ] {
            let query = prepare(&format!(
                "MATCH (a) RETURN COUNT(*) AS n HAVING {condition}"
            ));
            assert!(run(&query, &[]).is_empty(), "{condition}");
        }
    }

    #[test]
    fn aliases_hidden_collect_list_functions_and_map_fields_are_membership_values() {
        let values =
            [1, 2, 7].map(|value| CanonicalPropertyValue::from(CanonicalScalar::Int(value)));
        for (condition, accepted) in [
            ("n IN values", false),
            ("n - 1 IN values", true),
            ("7 IN collect(a.p)", true),
            ("7 IN reverse(values)", true),
            ("0 NOT IN values", true),
            ("1 IN CASE WHEN n=3 THEN values ELSE [] END", true),
            ("1 IN COALESCE(NULL, values)", true),
            ("1 IN range(1,n)", true),
        ] {
            let text =
                format!("MATCH (a) RETURN COUNT(*) AS n,collect(a.p) AS values HAVING {condition}");
            let template = PreparedGraphAggregateText::prepare(&text, symbols).unwrap();
            assert_eq!(template.columns(), &["n", "values"]);
            let bound = template.bind_parameters(&GqlParameters::new()).unwrap();
            let rows = run(&bound, &values);
            assert_eq!(rows.len(), usize::from(accepted), "{condition}");
            if let Some(row) = rows.first() {
                assert_eq!(row.values()[0].as_count(), Some(3));
            }
        }
        let template = PreparedGraphAggregateText::prepare_with_parameter_types(
            "MATCH (a) RETURN COUNT(*) AS n HAVING n IN $options.allowed",
            &[("options", GqlParameterType::Map)],
            symbols,
        )
        .unwrap();
        assert_eq!(
            template.parameter_schema()[0].parameter_type,
            GqlParameterType::Map
        );
        assert_eq!(template.parameter_schema()[0].occurrences, 1);
        let arguments = GqlParameters::new()
            .with_map("options", vec![("allowed".into(), list(vec![int(3)]))])
            .unwrap();
        assert_eq!(
            run(&template.bind_parameters(&arguments).unwrap(), &values).len(),
            1
        );
    }

    #[test]
    fn graph_membership_preserves_full_width_element_identity_and_domains() {
        for (operator, null_member, expected) in [
            ("IN", true, vec![VId(u128::MAX)]),
            ("NOT IN", false, vec![VId(1)]),
            ("NOT IN", true, vec![]),
        ] {
            let text = format!(
                "MATCH (a) RETURN a,COUNT(*) AS n GROUP BY a HAVING a {operator} $allowed ORDER BY a"
            );
            let template = PreparedGraphAggregateText::prepare(&text, symbols).unwrap();
            let mut members = vec![GraphValue::Edge(EId(1)), GraphValue::Vertex(VId(u128::MAX))];
            if null_member {
                members.push(null());
            }
            let query = template
                .bind_parameters(&GqlParameters::new().with_list("allowed", members).unwrap())
                .unwrap();
            let rows = query
                .execute_governed(
                    2,
                    [VId(1), VId(u128::MAX)],
                    [],
                    |_, _| Ok::<_, ()>(true),
                    |_, _| Ok(None),
                    wide(),
                    || Ok::<_, ()>(()),
                )
                .unwrap()
                .value;
            assert_eq!(
                rows.iter()
                    .map(|row| row.keys()[0].as_vertex().unwrap())
                    .collect::<Vec<_>>(),
                expected,
                "{operator}, NULL member={null_member}"
            );
            assert!(rows.iter().all(|row| row.values()[0].as_count() == Some(1)));
        }
    }

    #[test]
    fn membership_compares_wide_sums_and_fractional_averages_without_float_rounding() {
        for (values, aggregate, literal, members, accepted) in [
            (
                [i64::MAX, i64::MAX],
                "SUM",
                "[18446744073709551616.0]",
                vec![float(18_446_744_073_709_551_616.0)],
                false,
            ),
            (
                [i64::MAX, i64::MAX],
                "AVG",
                "[9223372036854775808.0]",
                vec![float(9_223_372_036_854_775_808.0)],
                false,
            ),
            (
                [9_007_199_254_740_992, 9_007_199_254_740_993],
                "AVG",
                "[9007199254740992,9007199254740993,9007199254740992.0]",
                vec![
                    int(9_007_199_254_740_992),
                    int(9_007_199_254_740_993),
                    float(9_007_199_254_740_992.0),
                ],
                false,
            ),
            (
                [9_007_199_254_740_993, 9_007_199_254_740_993],
                "AVG",
                "[9007199254740993]",
                vec![int(9_007_199_254_740_993)],
                true,
            ),
            ([1, 2], "AVG", "[1.5]", vec![float(1.5)], true),
        ] {
            let values =
                values.map(|value| CanonicalPropertyValue::from(CanonicalScalar::Int(value)));
            let arguments = GqlParameters::new().with_list("allowed", members).unwrap();
            let no_arguments = GqlParameters::new();
            for (operator, accepted) in [("IN", accepted), ("NOT IN", !accepted)] {
                for rhs in [literal, "$allowed"] {
                    let text = format!(
                        "MATCH (a) RETURN COUNT(*) AS n HAVING {aggregate}(a.p) {operator} {rhs}"
                    );
                    let template = PreparedGraphAggregateText::prepare(&text, symbols).unwrap();
                    let bound = template
                        .bind_parameters(if rhs == "$allowed" {
                            &arguments
                        } else {
                            &no_arguments
                        })
                        .unwrap();
                    let rows = run(&bound, &values);
                    assert_eq!(rows.len(), usize::from(accepted), "{text}");
                    if let Some(row) = rows.first() {
                        assert_eq!(row.values()[0].as_count(), Some(2));
                    }
                }
            }
        }
    }

    #[test]
    fn collection_domain_and_source_errors_survive_decisive_connectors_and_limit_zero() {
        for condition in [
            "1 IN candidate",
            "TRUE OR 1 IN candidate",
            "FALSE AND 1 IN candidate",
        ] {
            let query = prepare(&format!(
                "MATCH (a) RETURN MIN(a.p) AS candidate HAVING {condition} LIMIT 0"
            ));
            let stored = CanonicalPropertyValue::from(CanonicalScalar::Int(7));
            assert!(
                matches!(
                    query.execute_governed(
                        1,
                        [VId(0)],
                        [],
                        |_, _| Ok::<_, ()>(true),
                        |_, _| Ok(Some(&stored)),
                        wide(),
                        || Ok::<_, ()>(()),
                    ),
                    Err(GqlQueryError::Source(
                        GraphAggregateError::OutputExpression {
                            error: fgdb_gql::GraphIntegerError {
                                kind: fgdb_gql::GraphIntegerErrorKind::IncompatibleOperands,
                                ..
                            },
                            ..
                        }
                    ))
                ),
                "{condition}"
            );
        }
        for rhs in ["7", "'text'", "{items:[1]}"] {
            assert!(
                PreparedGraphAggregateText::prepare(
                    &format!("MATCH (a)-[:R]->(b) RETURN COUNT(*) AS n HAVING n IN {rhs} LIMIT 0"),
                    |_, _| panic!(
                        "known non-list membership must refuse before catalog resolution"
                    ),
                )
                .is_err(),
                "{rhs}"
            );
        }
        for kind in [
            GqlParameterType::Int64,
            GqlParameterType::Map,
            GqlParameterType::Scalar(CanonicalScalarKind::Text),
        ] {
            assert!(
                PreparedGraphAggregateText::prepare_with_parameter_types(
                    "MATCH (a)-[:R]->(b) RETURN COUNT(*) AS n HAVING n IN $allowed",
                    &[("allowed", kind)],
                    |_, _| panic!(
                        "declared non-list membership must refuse before catalog resolution"
                    ),
                )
                .is_err(),
                "{kind:?}"
            );
        }
        assert!(
            PreparedGraphAggregateText::prepare(
                "MATCH (a)-[:R]->(b) RETURN COUNT(*)+$allowed AS n HAVING n IN $allowed",
                |_, _| panic!("conflicting parameter uses must refuse before catalog resolution"),
            )
            .is_err()
        );
        let query = PreparedGraphAggregateText::prepare(
            "MATCH (a) RETURN COUNT(*) AS n HAVING TRUE OR MIN(a.p) IN $allowed LIMIT 0",
            symbols,
        )
        .unwrap()
        .bind_parameters(&GqlParameters::new().with_list("allowed", vec![]).unwrap())
        .unwrap();
        assert!(matches!(
            query.execute_governed(
                1,
                [VId(0)],
                [],
                |_, _| Ok::<_, &str>(true),
                |_, _| Err::<Option<&CanonicalPropertyValue>, _>("unreadable input"),
                wide(),
                || Ok::<_, ()>(()),
            ),
            Err(GqlQueryError::Source(GraphAggregateError::Source(
                "unreadable input"
            )))
        ));
    }

    #[test]
    fn source_free_pipeline_membership_keeps_groups_aliases_and_dynamic_errors() {
        let text = "UNWIND [1,2,2,7,NULL] AS x WITH x \
                    RETURN x AS value,COUNT(*) AS n HAVING value IN $allowed ORDER BY value";
        let template = PreparedGraphPipelineAggregateText::prepare(text, |_, _| {
            panic!("source-free membership must not resolve graph symbols")
        })
        .unwrap();
        assert_eq!(
            template.parameter_schema()[0].parameter_type,
            GqlParameterType::List
        );
        let rows = template
            .bind_relation_parameters(
                &GqlParameters::new()
                    .with_list("allowed", vec![int(2), null()])
                    .unwrap(),
            )
            .unwrap()
            .execute_governed(wide(), no_source, || Ok(()))
            .unwrap()
            .value;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].keys(), &[int(2)]);
        assert_eq!(rows[0].values()[0].as_count(), Some(2));

        for (condition, accepted) in [
            ("2 IN values AND 7 IN collect(x) AND n IN $allowed", true),
            ("2 NOT IN values", false),
            ("NULL NOT IN tail([])", true),
            ("NULL IN tail([])", false),
        ] {
            let text = format!(
                "UNWIND [1,2,7] AS x WITH x RETURN COUNT(*) AS n,collect(x) AS values HAVING {condition}"
            );
            let template = PreparedGraphPipelineAggregateText::prepare(&text, |_, _| {
                panic!("source-free membership must not resolve graph symbols")
            })
            .unwrap();
            let arguments = if condition.contains("$allowed") {
                GqlParameters::new()
                    .with_list("allowed", vec![int(3)])
                    .unwrap()
            } else {
                GqlParameters::new()
            };
            let rows = template
                .bind_relation_parameters(&arguments)
                .unwrap()
                .execute_governed(wide(), no_source, || Ok(()))
                .unwrap()
                .value;
            assert_eq!(rows.len(), usize::from(accepted), "{condition}");
        }
        for condition in [
            "1 IN candidate",
            "TRUE OR 1 IN candidate",
            "FALSE AND 1 IN candidate",
        ] {
            let text = format!(
                "UNWIND [7] AS x WITH x RETURN MIN(x) AS candidate HAVING {condition} LIMIT 0"
            );
            let query = PreparedGraphPipelineAggregateText::prepare(&text, |_, _| {
                panic!("source-free membership must not resolve graph symbols")
            })
            .unwrap()
            .bind_relation_parameters(&GqlParameters::new())
            .unwrap();
            assert!(
                matches!(
                    query.execute_governed(wide(), no_source, || Ok(())),
                    Err(GqlQueryError::Source(
                        GraphAggregateError::OutputExpression {
                            error: fgdb_gql::GraphIntegerError {
                                kind: fgdb_gql::GraphIntegerErrorKind::IncompatibleOperands,
                                ..
                            },
                            ..
                        }
                    ))
                ),
                "{condition}"
            );
        }
    }
}
