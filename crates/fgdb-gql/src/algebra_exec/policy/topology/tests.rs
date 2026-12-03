use super::*;
use crate::algebra::{BindingSlot, GraphColumn, GraphPatternBuilder, VertexPredicate};
use crate::{
    GqlParameters, GqlQueryError, GqlQueryExecution, GqlQueryPolicy, GraphAggregate,
    GraphAggregateError, GraphAggregateRow, GraphSymbol, GraphSymbolKind, PreparedGraphAggregate,
    PreparedGraphAggregateText,
};
use core::convert::Infallible;
use fgdb_delta_types::{LabelId, PropertyKeyId};
use fgdb_types::EId;
use std::cell::Cell;
use std::collections::BTreeSet;

fn allow(_: GlaExecutionEvent) -> Result<(), Infallible> {
    Ok(())
}
fn wide(records: usize) -> GqlQueryPolicy {
    GqlQueryPolicy::new(records as u64, u64::MAX, u64::MAX, u64::MAX)
}
fn triangle(directions: [GlaDirection; 3]) -> GraphPatternBuilder {
    let mut builder = GraphPatternBuilder::default();
    for name in ["a", "b", "c"] {
        builder.vertex(name).unwrap();
    }
    builder
        .edge("a", RelationId(1), directions[0], "b")
        .unwrap();
    builder
        .edge("b", RelationId(2), directions[1], "c")
        .unwrap();
    builder
        .edge("c", RelationId(3), directions[2], "a")
        .unwrap();
    builder
}
fn forward() -> GraphPatternBuilder {
    triangle([GlaDirection::Forward; 3])
}
fn edges() -> Vec<(VId, RelationId, VId)> {
    vec![
        (VId(0), RelationId(1), VId(1)),
        (VId(0), RelationId(1), VId(1)),
        (VId(1), RelationId(2), VId(u128::MAX)),
        (VId(u128::MAX), RelationId(3), VId(0)),
        (VId(u128::MAX), RelationId(3), VId(0)),
        (VId(0), RelationId(1), VId(0)),
        (VId(0), RelationId(2), VId(0)),
        (VId(0), RelationId(3), VId(0)),
    ]
}

#[test]
fn governed_generic_join_matches_the_existing_evaluator_for_oriented_multigraphs() {
    let directions = [
        GlaDirection::Forward,
        GlaDirection::Reverse,
        GlaDirection::Undirected,
    ];
    let mut seed = 7_u64;
    for _ in 0..12 {
        let mut input = Vec::new();
        for relation in 1..=3 {
            for source in [VId(0), VId(1), VId(u128::MAX)] {
                for target in [VId(0), VId(1), VId(u128::MAX)] {
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                    for _ in 0..(seed >> 32) % 3 {
                        input.push((source, RelationId(relation), target));
                    }
                }
            }
        }
        for a in directions {
            for b in directions {
                for c in directions {
                    let builder = triangle([a, b, c]);
                    for duplicate in [false, true] {
                        for (offset, count) in [(0, None), (1, Some(3)), (99, Some(0))] {
                            let mut prepared = builder
                                .prepare_bindings(&["b", "a", "c"], offset, count)
                                .unwrap();
                            if duplicate {
                                prepared = prepared.with_duplicates();
                            }
                            let plan = prepared.plan();
                            assert!(compile(plan.operators(), &mut allow).unwrap().is_some());
                            let expected = plan
                                .execute([], input.iter().copied(), |_, _| {
                                    Ok::<_, Infallible>(true)
                                })
                                .unwrap();
                            let result = plan
                                .execute_governed(
                                    input.len() as u64,
                                    [],
                                    input.iter().copied(),
                                    |_, _| -> Result<bool, Infallible> {
                                        panic!("topology has no predicate reads")
                                    },
                                    wide(input.len()),
                                    || Ok::<_, Infallible>(()),
                                )
                                .unwrap();
                            assert_eq!(result.value, expected);
                            assert_eq!(result.rows.result_rows, expected.len() as u64);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn equality_classes_diagonals_and_inequalities_preserve_real_occurrences() {
    for equal in [false, true] {
        let mut builder = forward();
        builder.identity("a", "b", equal).unwrap();
        let prepared = builder
            .prepare_bindings(&["a", "b", "c"], 0, None)
            .unwrap()
            .with_duplicates();
        let input = edges();
        let plan = prepared.plan();
        let expected = plan
            .execute([], input.clone(), |_, _| Ok::<_, Infallible>(true))
            .unwrap();
        let result = plan
            .execute_governed(
                input.len() as u64,
                [],
                input,
                |_, _| Ok::<_, Infallible>(true),
                wide(8),
                || Ok::<_, Infallible>(()),
            )
            .unwrap();
        assert_eq!(result.value, expected);
        assert_eq!(result.value.len(), if equal { 1 } else { 4 });
    }
}

#[test]
fn all_public_governed_value_adapters_select_the_same_topology_plan() {
    let prepared = forward()
        .prepare_values(
            &[
                GraphColumn::Vertex {
                    name: "last",
                    variable: "c",
                },
                GraphColumn::Vertex {
                    name: "first",
                    variable: "a",
                },
            ],
            1,
            Some(3),
        )
        .unwrap()
        .with_duplicates();
    let plan = prepared.plan();
    let input = edges();
    let expected = plan
        .execute_with_properties_control(
            [],
            input.clone(),
            |_, _| Ok::<_, crate::GqlQueryError<&str, ()>>(true),
            |_, _| Err(crate::GqlQueryError::Source("property read")),
            |_| Ok(()),
        )
        .unwrap();
    let plain = plan
        .execute_governed_with_properties(
            8,
            [],
            input.clone(),
            |_, _| Err("predicate read"),
            |_, _| Err("property read"),
            wide(8),
            || Ok::<_, Infallible>(()),
        )
        .unwrap();
    assert_eq!(plain.value, expected);
    let identified = || {
        input
            .iter()
            .copied()
            .enumerate()
            .map(|(at, (s, r, d))| (EId(at as u128), s, r, d))
    };
    let ids = plan
        .execute_governed_with_identified_properties(
            8,
            [],
            identified(),
            |_, _| Err("predicate read"),
            |_, _| Err("property read"),
            wide(8),
            || Ok::<_, Infallible>(()),
        )
        .unwrap();
    let elements = plan
        .execute_governed_with_element_accessors(
            8,
            [],
            identified(),
            |_, _| Err("predicate read"),
            |_, _| Err("property read"),
            |_, _| Err("edge read"),
            |_| Err("label read"),
            |_| Err("type read"),
            wide(8),
            || Ok::<_, Infallible>(()),
        )
        .unwrap();
    assert_eq!(ids.value, expected);
    assert_eq!(elements.value, expected);
    assert_eq!(plain.evaluator, ids.evaluator);
    assert_eq!(plain.evaluator, elements.evaluator);
}

#[test]
fn scopes_reads_paths_and_nonterminal_shapes_never_enter_the_join_island() {
    let prepared = forward().prepare("a", 0, None).unwrap();
    let original = prepared.plan().operators();
    for barrier in [
        GlaOperator::Select {
            slot: BindingSlot(0),
            predicates: vec![],
        },
        GlaOperator::Optional {
            group: 0,
            end: 4,
            slots: 2,
        },
        GlaOperator::Probe {
            group: 0,
            end: 4,
            anti: false,
        },
        GlaOperator::BindVertex {
            source: BindingSlot(0),
        },
        GlaOperator::CapturePath {
            capture: 0,
            start: BindingSlot(0),
            segments: vec![BindingSlot(1)],
        },
        GlaOperator::DifferentEdges {
            segments: vec![BindingSlot(1), BindingSlot(2)],
        },
        GlaOperator::ScanVertices,
    ] {
        let mut operators = original.to_vec();
        operators.insert(1, barrier);
        assert!(
            compile(&operators, &mut |_| -> Result<(), Infallible> {
                panic!("unselected lane must retain its event trace")
            })
            .unwrap()
            .is_none()
        );
    }
    let mut properties = forward();
    properties
        .filter("b", VertexPredicate::HasLabel(LabelId(9)))
        .unwrap();
    let prepared = properties.prepare("a", 0, None).unwrap();
    assert!(
        compile(prepared.plan().operators(), &mut allow)
            .unwrap()
            .is_none()
    );
    let result = prepared.plan().execute_governed(
        8,
        [],
        edges(),
        |_, _| Err("source predicate failed"),
        wide(8),
        || Ok::<_, Infallible>(()),
    );
    assert!(matches!(
        result,
        Err(GqlQueryError::Source("source predicate failed"))
    ));
    let prepared = forward()
        .prepare_values(
            &[GraphColumn::Property {
                name: "value",
                variable: "a",
                key: PropertyKeyId(1),
            }],
            0,
            None,
        )
        .unwrap();
    assert!(
        compile(prepared.plan().operators(), &mut allow)
            .unwrap()
            .is_none()
    );
    let result = prepared.plan().execute_governed_with_properties(
        8,
        [],
        edges(),
        |_, _| Ok(true),
        |_, _| Err("source property failed"),
        wide(8),
        || Ok::<_, Infallible>(()),
    );
    assert!(matches!(
        result,
        Err(GqlQueryError::Source("source property failed"))
    ));
}

#[test]
fn admission_is_before_compilation_and_input_is_consumed_exactly_once() {
    let prepared = forward().prepare("a", 0, None).unwrap();
    let consumed = Cell::new(0);
    let input = || {
        edges()
            .into_iter()
            .inspect(|_| consumed.set(consumed.get() + 1))
    };
    let rejected = prepared.plan().execute_governed(
        8,
        [],
        input(),
        |_, _| Ok::<_, Infallible>(true),
        wide(7),
        || Ok::<_, Infallible>(()),
    );
    assert!(matches!(rejected, Err(GqlQueryError::Rows(_))));
    assert_eq!(consumed.get(), 0);
    prepared
        .plan()
        .execute_governed(
            8,
            [],
            input(),
            |_, _| Ok::<_, Infallible>(true),
            wide(8),
            || Ok::<_, Infallible>(()),
        )
        .unwrap();
    assert_eq!(consumed.get(), 8);
    let budgeted = prepared
        .plan()
        .execute_budgeted(
            8,
            [],
            edges(),
            |_, _| Ok::<_, Infallible>(true),
            crate::GqlExecutionBudget::new(8, 1),
        )
        .unwrap();
    assert_eq!(budgeted.value, vec![VId(0)]);
    assert_eq!(budgeted.stats.result_rows, 1);
}

#[test]
fn every_selected_checkpoint_refuses_without_further_work_or_partial_success() {
    let prepared = forward()
        .prepare_bindings(&["a", "b", "c"], 0, Some(3))
        .unwrap()
        .with_duplicates();
    let mut total = 0;
    let complete = prepared
        .plan()
        .execute_governed(
            8,
            [],
            edges(),
            |_, _| Ok::<_, Infallible>(true),
            wide(8),
            || {
                total += 1;
                Ok::<_, usize>(())
            },
        )
        .unwrap();
    for stop in 0..total {
        let mut observed = 0;
        let result = prepared.plan().execute_governed(
            8,
            [],
            edges(),
            |_, _| Ok::<_, Infallible>(true),
            wide(8),
            || {
                let at = observed;
                observed += 1;
                if at == stop { Err(at) } else { Ok(()) }
            },
        );
        assert!(matches!(result, Err(GqlQueryError::Interrupted(at)) if at == stop));
        assert_eq!(observed, stop + 1);
    }
    let exact = GqlQueryPolicy::new(
        8,
        3,
        complete.evaluator.work_units,
        complete.evaluator.scratch_entries,
    );
    assert_eq!(
        prepared
            .plan()
            .execute_governed(
                8,
                [],
                edges(),
                |_, _| Ok::<_, Infallible>(true),
                exact,
                || Ok::<_, usize>(())
            )
            .unwrap(),
        complete
    );
    for policy in [
        GqlQueryPolicy::new(8, 2, u64::MAX, u64::MAX),
        GqlQueryPolicy::new(8, 3, exact.evaluator.max_work_units - 1, u64::MAX),
        GqlQueryPolicy::new(8, 3, u64::MAX, exact.evaluator.max_scratch_entries - 1),
    ] {
        assert!(
            prepared
                .plan()
                .execute_governed(
                    8,
                    [],
                    edges(),
                    |_, _| Ok::<_, Infallible>(true),
                    policy,
                    || Ok::<_, Infallible>(())
                )
                .is_err()
        );
    }
}

#[test]
fn finite_pages_and_distinct_do_not_expand_exponential_parallel_edge_products() {
    let mut builder = GraphPatternBuilder::default();
    builder.vertex("a").unwrap();
    for _ in 0..50 {
        builder
            .edge("a", RelationId(1), GlaDirection::Forward, "a")
            .unwrap();
    }
    let input = vec![(VId(0), RelationId(1), VId(0)); 100];
    for duplicate in [false, true] {
        let mut prepared = builder
            .prepare("a", 0, if duplicate { Some(2) } else { None })
            .unwrap();
        if duplicate {
            prepared = prepared.with_duplicates();
        }
        assert!(
            compile(prepared.plan().operators(), &mut allow)
                .unwrap()
                .is_some()
        );
        let result = prepared
            .plan()
            .execute_governed(
                100,
                [],
                input.clone(),
                |_, _| Ok::<_, Infallible>(true),
                GqlQueryPolicy::new(100, 2, 100_000, 100_000),
                || Ok::<_, Infallible>(()),
            )
            .unwrap();
        assert_eq!(result.value, vec![VId(0); if duplicate { 2 } else { 1 }]);
        // 100^50 occurrences exceed u128; no joined cardinality is fabricated
        // or multiplied merely to retain two identical canonical output rows.
        assert!(result.evaluator.work_units < 100_000);
    }
}

fn clique(directions: [GlaDirection; 6]) -> GraphPatternBuilder {
    let mut builder = GraphPatternBuilder::default();
    for name in ["a", "b", "c", "d"] {
        builder.vertex(name).unwrap();
    }
    for ((from, relation, to), direction) in [
        ("a", 1, "b"),
        ("a", 2, "c"),
        ("a", 3, "d"),
        ("b", 4, "c"),
        ("b", 5, "d"),
        ("c", 6, "d"),
    ]
    .into_iter()
    .zip(directions)
    {
        builder
            .edge(from, RelationId(relation), direction, to)
            .unwrap();
    }
    builder
}

fn clique_counts(builder: &GraphPatternBuilder) -> PreparedGraphAggregate {
    let input = builder
        .prepare_values(&[GraphColumn::vertex("a", "a")], 0, None)
        .unwrap()
        .with_duplicates();
    PreparedGraphAggregate::prepare(
        input,
        &[],
        &[
            GraphAggregate::count_rows("n"),
            GraphAggregate::count("m", 0),
            GraphAggregate::count_distinct("d", 0),
        ],
        0,
        None,
    )
    .unwrap()
}

fn run_counts(
    query: &PreparedGraphAggregate,
    edges: &[(VId, RelationId, VId)],
    policy: GqlQueryPolicy,
    checkpoint: impl FnMut() -> Result<(), usize>,
) -> Result<
    GqlQueryExecution<GraphAggregateRow>,
    GqlQueryError<GraphAggregateError<&'static str>, usize>,
> {
    query.execute_governed(
        edges.len() as u64,
        [],
        edges.iter().copied(),
        |_, _| Err("unexpected predicate read"),
        |_, _| Err("unexpected property read"),
        policy,
        checkpoint,
    )
}

fn clique_text(tail: &str) -> PreparedGraphAggregate {
    PreparedGraphAggregateText::prepare(
        &format!(
            "MATCH (a)-[:R]->(b),(a)-[:S]->(c),(a)-[:T]->(d),\
             (b)-[:U]->(c),(b)-[:V]->(d),(c)-[:W]->(d) {tail}"
        ),
        |kind, name| {
            if kind != GraphSymbolKind::Relation {
                return None;
            }
            ["R", "S", "T", "U", "V", "W"]
                .iter()
                .position(|symbol| *symbol == name)
                .map(|at| GraphSymbol::Relation(RelationId(at as u64 + 1)))
        },
    )
    .unwrap()
    .bind_parameters(&GqlParameters::new())
    .unwrap()
}

fn clique_loops(copies: usize) -> Vec<(VId, RelationId, VId)> {
    (1..=6)
        .flat_map(|relation| std::iter::repeat_n((VId(0), RelationId(relation), VId(0)), copies))
        .collect()
}

#[test]
fn count_core_matches_the_non_free_join_evaluator_for_oriented_multigraphs() {
    use GlaDirection::{Forward as F, Reverse as R, Undirected as U};
    let mut seed = 19_u64;
    for sample in 0..8 {
        let mut edges = Vec::new();
        for relation in 1..=6 {
            for source in [VId(0), VId(1), VId(u128::MAX)] {
                for target in [VId(0), VId(1), VId(u128::MAX)] {
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                    let copies = if sample == 0 { 0 } else { (seed >> 32) % 3 };
                    for _ in 0..copies {
                        edges.push((source, RelationId(relation), target));
                    }
                }
            }
        }
        // Both engines see only the same already-authorized source. Removing
        // a capability-hidden endpoint must not be undone by physical indexing.
        if sample == 1 {
            edges.retain(|(a, _, b)| *a != VId(u128::MAX) && *b != VId(u128::MAX));
        }
        for directions in [[F; 6], [R; 6], [U; 6], [F, R, U, F, U, R]] {
            for equal in [None, Some(false), Some(true)] {
                let mut builder = clique(directions);
                if let Some(equal) = equal {
                    builder.identity("a", "b", equal).unwrap();
                }
                let query = clique_counts(&builder);
                let input = query.input_pattern().plan();
                assert_eq!(
                    compile_count(input.operators(), &mut allow)
                        .unwrap()
                        .is_some(),
                    equal != Some(true),
                    "identifying two clique variables leaves a degree-two graph"
                );
                // This public ordinary evaluator visits actual occurrences;
                // it does not call governed topology lowering or weighted COUNT.
                let expected = input
                    .execute_with_properties_control(
                        [],
                        edges.iter().copied(),
                        |_, _| Ok::<_, GqlQueryError<&str, ()>>(true),
                        |_, _| Err(GqlQueryError::Source("unexpected property read")),
                        |_| Ok(()),
                    )
                    .unwrap();
                let identities = expected.iter().collect::<BTreeSet<_>>().len() as u64;
                let result = run_counts(&query, &edges, wide(edges.len()), || Ok(())).unwrap();
                assert_eq!(result.value.len(), 1);
                for (at, count) in [expected.len() as u64, expected.len() as u64, identities]
                    .into_iter()
                    .enumerate()
                {
                    assert_eq!(result.value[0].get(at).unwrap().as_count(), Some(count));
                }
            }
        }
    }
}

#[test]
fn count_profile_keeps_cheap_contractions_reads_and_child_row_semantics() {
    let prepared = clique([GlaDirection::Forward; 6])
        .prepare_values(&[GraphColumn::vertex("a", "a")], 0, None)
        .unwrap()
        .with_duplicates();
    let original = prepared.plan().operators();
    let projection = original
        .iter()
        .position(|op| matches!(op, GlaOperator::ProjectValues { .. }))
        .unwrap();
    let mut empty = original.to_vec();
    empty[projection] = GlaOperator::ProjectValues { columns: vec![] };
    assert!(compile_count(&empty, &mut allow).unwrap().is_some());
    assert!(compile(&empty, &mut allow).unwrap().is_none());

    let mut distinct = original.to_vec();
    distinct.insert(projection + 1, GlaOperator::Distinct);
    let mut paged = original.to_vec();
    *paged.last_mut().unwrap() = GlaOperator::Limit {
        offset: 1,
        count: None,
    };
    let mut limited = original.to_vec();
    *limited.last_mut().unwrap() = GlaOperator::Limit {
        offset: 0,
        count: Some(0),
    };
    let mut properties = original.to_vec();
    properties[projection] = GlaOperator::ProjectValues {
        columns: vec![ValueProjection::Property {
            slot: BindingSlot(0),
            key: PropertyKeyId(1),
        }],
    };
    let mut nullable = original.to_vec();
    nullable.insert(
        1,
        GlaOperator::Optional {
            group: 0,
            end: 4,
            slots: 2,
        },
    );
    let mut predicates = original.to_vec();
    predicates.insert(
        1,
        GlaOperator::Select {
            slot: BindingSlot(0),
            predicates: vec![],
        },
    );
    let mut identified = original.to_vec();
    identified.insert(
        1,
        GlaOperator::DifferentEdges {
            segments: vec![BindingSlot(1), BindingSlot(2)],
        },
    );
    let triangle = forward()
        .prepare_values(&[GraphColumn::vertex("a", "a")], 0, None)
        .unwrap()
        .with_duplicates();
    let mut triangle = triangle.plan().operators().to_vec();
    // Repeating the same valid equality cannot make one cycle irreducible.
    let closure = triangle
        .iter()
        .find(|operator| matches!(operator, GlaOperator::VertexIdentity { equal: true, .. }))
        .unwrap()
        .clone();
    let projection = triangle
        .iter()
        .position(|op| matches!(op, GlaOperator::ProjectValues { .. }))
        .unwrap();
    triangle.insert(projection, closure.clone());
    triangle.insert(projection, closure);
    let mut loops = GraphPatternBuilder::default();
    loops.vertex("a").unwrap();
    for _ in 0..5 {
        loops
            .edge("a", RelationId(1), GlaDirection::Forward, "a")
            .unwrap();
    }
    let loops = loops
        .prepare_values(&[GraphColumn::vertex("a", "a")], 0, None)
        .unwrap()
        .with_duplicates();
    for operators in [
        distinct.as_slice(),
        paged.as_slice(),
        limited.as_slice(),
        properties.as_slice(),
        nullable.as_slice(),
        predicates.as_slice(),
        identified.as_slice(),
        triangle.as_slice(),
        loops.plan().operators(),
    ] {
        assert!(
            compile_count(operators, &mut |_| -> Result<(), Infallible> {
                panic!("declined count profiles must preserve their existing event trace")
            })
            .unwrap()
            .is_none()
        );
    }
}

#[test]
fn native_counts_keep_the_shared_finalizer_and_do_not_flatten_parallel_products() {
    let edges = clique_loops(32);
    let query = clique_text("RETURN COUNT(*) AS n,COUNT(a) AS m,COUNT(DISTINCT a) AS d");
    assert!(
        compile_count(query.input_pattern().plan().operators(), &mut allow)
            .unwrap()
            .is_some()
    );
    let result = run_counts(
        &query,
        &edges,
        GqlQueryPolicy::new(edges.len() as u64, 1, 20_000, 20_000),
        || Ok(()),
    )
    .unwrap();
    assert_eq!(
        result.value[0].get(0).unwrap().as_count(),
        Some(32_u64.pow(6))
    );
    assert_eq!(
        result.value[0].get(1).unwrap().as_count(),
        Some(32_u64.pow(6))
    );
    assert_eq!(result.value[0].get(2).unwrap().as_count(), Some(1));
    assert!(
        result.evaluator.work_units < 20_000,
        "one billion occurrences stay factored"
    );
    assert_eq!(result.rows.snapshot_records, edges.len() as u64);

    let edges = clique_loops(2);
    for (tail, expected) in [
        ("RETURN COUNT(*) AS n HAVING n = 64", Some(64)),
        ("RETURN COUNT(*) AS n HAVING n > 64", None),
        ("RETURN COUNT(*) AS n SKIP 1", None),
        ("RETURN COUNT(*) AS n LIMIT 0", None),
    ] {
        let query = clique_text(tail);
        assert!(
            compile_count(query.input_pattern().plan().operators(), &mut allow)
                .unwrap()
                .is_some()
        );
        let result = run_counts(&query, &edges, wide(edges.len()), || Ok(())).unwrap();
        assert_eq!(
            result
                .value
                .first()
                .and_then(|row| row.get(0).unwrap().as_count()),
            expected
        );
    }
    let query = clique_text("RETURN 1 / (COUNT(*) - COUNT(*)) AS n LIMIT 0");
    assert!(
        compile_count(query.input_pattern().plan().operators(), &mut allow)
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        run_counts(&query, &edges, wide(edges.len()), || Ok(())),
        Err(GqlQueryError::Source(
            GraphAggregateError::OutputExpression {
                column: 0,
                error: crate::GraphIntegerError {
                    kind: crate::GraphIntegerErrorKind::DivisionByZero,
                    ..
                },
            }
        ))
    ));
}

#[test]
fn count_overflow_is_delayed_until_a_surviving_exact_count_contributes() {
    let edges = clique_loops(2_000);
    let count = clique_text("RETURN COUNT(*) AS n");
    assert!(matches!(
        run_counts(&count, &edges, wide(edges.len()), || Ok(())),
        Err(GqlQueryError::Source(
            GraphAggregateError::ArithmeticOverflow { aggregate: 0 }
        ))
    ));
    let support = clique_text("RETURN COUNT(DISTINCT a) AS n");
    let result = run_counts(
        &support,
        &edges,
        GqlQueryPolicy::new(edges.len() as u64, 1, 500_000, 500_000),
        || Ok(()),
    )
    .unwrap();
    assert_eq!(result.value[0].get(0).unwrap().as_count(), Some(1));
    assert!(result.evaluator.work_units < 500_000);
    let mut unequal = clique([GlaDirection::Forward; 6]);
    unequal.identity("a", "b", false).unwrap();
    for (query, input) in [
        (clique_counts(&unequal), edges.clone()),
        (
            count.clone(),
            edges
                .iter()
                .copied()
                .filter(|(_, r, _)| *r != RelationId(6))
                .collect(),
        ),
        (count, vec![]),
    ] {
        let result = run_counts(&query, &input, wide(input.len()), || Ok(())).unwrap();
        assert_eq!(result.value[0].get(0).unwrap().as_count(), Some(0));
    }

    // Each complete witness fits u64; adding two such witnesses does not.
    let mut edges = clique_loops(1_500);
    edges.extend(
        clique_loops(1_500)
            .into_iter()
            .map(|(_, relation, _)| (VId(u128::MAX), relation, VId(u128::MAX))),
    );
    assert!(1_500_u64.checked_pow(6).is_some());
    assert!(1_500_u64.pow(6).checked_mul(2).is_none());
    assert!(matches!(
        run_counts(
            &clique_text("RETURN COUNT(*) AS n"),
            &edges,
            wide(edges.len()),
            || Ok(())
        ),
        Err(GqlQueryError::Source(
            GraphAggregateError::ArithmeticOverflow { aggregate: 0 }
        ))
    ));
    let result = run_counts(&support, &edges, wide(edges.len()), || Ok(())).unwrap();
    assert_eq!(result.value[0].get(0).unwrap().as_count(), Some(2));
}

#[test]
fn property_null_counts_keep_the_existing_fallible_read_path() {
    let input = clique([GlaDirection::Forward; 6])
        .prepare_values(
            &[GraphColumn::Property {
                name: "p",
                variable: "a",
                key: PropertyKeyId(1),
            }],
            0,
            None,
        )
        .unwrap()
        .with_duplicates();
    assert!(
        compile_count(input.plan().operators(), &mut allow)
            .unwrap()
            .is_none()
    );
    let query = PreparedGraphAggregate::prepare(
        input,
        &[],
        &[
            GraphAggregate::count_rows("n"),
            GraphAggregate::count("m", 0),
            GraphAggregate::count_distinct("d", 0),
        ],
        0,
        None,
    )
    .unwrap();
    let edges = clique_loops(2);
    let mut reads = 0;
    let result = query
        .execute_governed(
            edges.len() as u64,
            [],
            edges.iter().copied(),
            |_, _| Ok::<_, Infallible>(true),
            |_, _| {
                reads += 1;
                Ok(None)
            },
            wide(edges.len()),
            || Ok::<_, usize>(()),
        )
        .unwrap();
    assert_eq!(reads, 64);
    for (at, expected) in [64, 0, 0].into_iter().enumerate() {
        assert_eq!(result.value[0].get(at).unwrap().as_count(), Some(expected));
    }
}

#[test]
fn count_core_preserves_admission_single_consumption_and_every_checkpoint() {
    let query = clique_counts(&clique([GlaDirection::Forward; 6]));
    let edges = clique_loops(2);
    let consumed = Cell::new(0);
    for admitted in [false, true] {
        let result = query.execute_governed(
            edges.len() as u64,
            [],
            edges
                .iter()
                .copied()
                .inspect(|_| consumed.set(consumed.get() + 1)),
            |_, _| Ok::<_, Infallible>(true),
            |_, _| Ok(None),
            wide(if admitted {
                edges.len()
            } else {
                edges.len() - 1
            }),
            || Ok::<_, usize>(()),
        );
        if admitted {
            result.unwrap();
        } else {
            assert!(matches!(result, Err(GqlQueryError::Rows(_))));
        }
        assert_eq!(consumed.get(), if admitted { edges.len() } else { 0 });
    }
    let mut checkpoints = 0;
    let complete = run_counts(&query, &edges, wide(edges.len()), || {
        checkpoints += 1;
        Ok(())
    })
    .unwrap();
    for stop in 0..checkpoints {
        let mut observed = 0;
        let result = run_counts(&query, &edges, wide(edges.len()), || {
            let at = observed;
            observed += 1;
            if at == stop { Err(at) } else { Ok(()) }
        });
        assert!(matches!(result, Err(GqlQueryError::Interrupted(at)) if at == stop));
        assert_eq!(observed, stop + 1);
    }
    let exact = GqlQueryPolicy::new(
        edges.len() as u64,
        1,
        complete.evaluator.work_units,
        complete.evaluator.scratch_entries,
    );
    assert_eq!(
        run_counts(&query, &edges, exact, || Ok(())).unwrap(),
        complete
    );
    for policy in [
        GqlQueryPolicy::new(edges.len() as u64, 0, u64::MAX, u64::MAX),
        GqlQueryPolicy::new(
            edges.len() as u64,
            1,
            exact.evaluator.max_work_units - 1,
            u64::MAX,
        ),
        GqlQueryPolicy::new(
            edges.len() as u64,
            1,
            u64::MAX,
            exact.evaluator.max_scratch_entries - 1,
        ),
    ] {
        assert!(run_counts(&query, &edges, policy, || Ok(())).is_err());
    }
}
