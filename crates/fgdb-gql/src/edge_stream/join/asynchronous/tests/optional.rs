use super::*;

fn optional_plan(text: &str) -> AsyncEdgeJoinPlan {
    let definition = prepared(text);
    let identity = definition.plan().canonical_bytes();
    let (plan, _) = AsyncEdgeJoinPlan::compile_sort_input(definition.plan()).unwrap();
    assert_eq!(definition.plan().canonical_bytes(), identity);
    assert!(AsyncEdgeJoinPlan::compile(definition.plan()).is_err());
    plan
}

fn source(mask: usize) -> Source {
    let mut source = Source::new(mask);
    source.expected_output_records = 0;
    source
}

fn eager(text: &str, source: &Source) -> Vec<Vec<GraphValue>> {
    let mut vertices = BTreeMap::new();
    for image in source.images.values() {
        vertices.insert(image.from, &image.left);
        vertices.insert(image.to, &image.right);
    }
    prepared(text)
        .plan()
        .execute_governed_with_element_properties(
            (vertices.len() + source.images.len()) as u64,
            vertices.keys().copied(),
            source
                .images
                .iter()
                .map(|(&id, image)| (id, image.from, image.relation, image.to)),
            |id, predicates| {
                Ok::<_, ()>(predicates.iter().all(|predicate| {
                    let property = predicate.property_key().and_then(|key| {
                        vertices[&id]
                            .iter()
                            .find(|entry| entry.0 == key)
                            .map(|entry| (entry.0, &entry.1))
                    });
                    predicate.matches_borrowed(None, property)
                }))
            },
            |id, key| {
                Ok(vertices[&id]
                    .iter()
                    .find(|entry| entry.0 == key)
                    .map(|entry| &entry.1))
            },
            |id, key| {
                Ok(source.images[&id]
                    .props
                    .iter()
                    .find(|entry| entry.0 == key)
                    .map(|entry| &entry.1))
            },
            policy(),
            ok,
        )
        .unwrap()
        .value
        .into_iter()
        .map(|row| row.values().to_vec())
        .collect()
}

#[test]
fn terminal_optional_streams_exact_witness_bags_in_every_direction() {
    let directions = [
        GlaDirection::Forward,
        GlaDirection::Reverse,
        GlaDirection::Undirected,
    ];
    let mut cases = 0;
    for mask in [0, 2, 6, 10, 63] {
        for first in directions {
            for second in directions {
                for filter in ["", "WHERE s.p >= 0", "WHERE c.p > a.p"] {
                    let text = format!(
                        "MATCH (a){} OPTIONAL MATCH (b){} {filter} \
                         RETURN r,a,b,s,c,r.p AS rp,s.p AS sp,c.p AS cp",
                        atom("r", "b", first, false),
                        atom("s", "c", second, true),
                    );
                    let input = source(mask);
                    let expected = eager(&text, &input);
                    let counts = input.counts.clone();
                    let mut cursor =
                        AsyncEdgeJoinCursor::new(input, optional_plan(&text), policy(), ok);
                    let mut rows = Vec::new();
                    while let Some(row) = run(cursor.next()) {
                        rows.push(row.unwrap().values().to_vec());
                    }
                    rows.sort(); // The external consumer owns canonical order.
                    assert_eq!(rows, expected, "{text}; mask {mask}");
                    assert_eq!(cursor.state(), EdgeScanState::Exhausted);
                    assert!(counts.peak.load(Ordering::SeqCst) <= 2);
                    assert_eq!(counts.records.load(Ordering::SeqCst), 0);
                    assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 135);
}

#[test]
fn optional_absence_is_one_null_extension_and_parallel_witnesses_keep_outer_duplicates() {
    let text = "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (a)-[s:R]->(c) \
                WHERE s.p >= 0 RETURN r,s,c";
    let mut cursor = AsyncEdgeJoinCursor::new(source(6), optional_plan(text), policy(), ok);
    let mut rows = Vec::new();
    while let Some(row) = run(cursor.next()) {
        rows.push(row.unwrap().values().to_vec());
    }
    assert_eq!(
        rows,
        vec![
            vec![
                GraphValue::Edge(EId(1)),
                GraphValue::Edge(EId(2)),
                GraphValue::Vertex(IDS[1])
            ],
            vec![
                GraphValue::Edge(EId(2)),
                GraphValue::Edge(EId(2)),
                GraphValue::Vertex(IDS[1])
            ],
        ]
    );
    let text = "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (b)-[s:R]->(c) RETURN r,a,b,s,c,s.p AS value";
    let mut cursor = AsyncEdgeJoinCursor::new(source(6), optional_plan(text), policy(), ok);
    for id in [1, 2] {
        let row = run(cursor.next()).unwrap().unwrap();
        assert_eq!(
            row.values(),
            &[
                GraphValue::Edge(EId(id)),
                GraphValue::Vertex(IDS[0]),
                GraphValue::Vertex(IDS[1]),
                GraphValue::Scalar(CanonicalScalar::Null),
                GraphValue::Scalar(CanonicalScalar::Null),
                GraphValue::Scalar(CanonicalScalar::Null),
            ]
        );
    }
    assert!(run(cursor.next()).is_none());
}

#[test]
fn optional_invisible_candidates_do_not_supply_witnesses_and_empty_outer_skips_intake() {
    let text = "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (a)-[s:R]->(c) \
                WHERE s.p >= 0 RETURN r,s,c";
    let mut input = source(6);
    input.hidden = Some(EId(2));
    let counts = input.counts.clone();
    let mut cursor = AsyncEdgeJoinCursor::new(input, optional_plan(text), policy(), ok);
    let row = run(cursor.next()).unwrap().unwrap();
    assert_eq!(
        row.values(),
        &[
            GraphValue::Edge(EId(1)),
            GraphValue::Scalar(CanonicalScalar::Null),
            GraphValue::Scalar(CanonicalScalar::Null),
        ]
    );
    drop(row);
    assert!(run(cursor.next()).is_none());
    assert!(cursor.row_stats().snapshot_records >= 4);
    assert_eq!(counts.records.load(Ordering::SeqCst), 0);
    assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
    let mut input = source(0);
    input.suspend = true;
    input.unavailable = true;
    let counts = input.counts.clone();
    let mut cursor = AsyncEdgeJoinCursor::new(input, optional_plan(text), policy(), ok);
    assert!(run(cursor.next()).is_none());
    assert_eq!(counts.seeks.load(Ordering::SeqCst), 0);
    assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
}

#[test]
fn optional_multihop_paths_preserve_captures_repetition_rules_and_no_match() {
    for text in [
        "MATCH (a)-[r:R]->(b) OPTIONAL MATCH p=(b)-[s]->(c)-[t]->(d) RETURN r,p,s,t,d",
        "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (b)-[s:R]->(c)-[t:R]->(b) RETURN r,s,t,c",
        "MATCH (a)-[r:R]->(b) OPTIONAL MATCH REPEATABLE ELEMENTS (b)-[s:R]->(c)-[t:R]->(b) RETURN r,s,t,c",
        "MATCH root=(a)-[r:R]->(b) OPTIONAL MATCH p=(b)-[s:R]->(c) RETURN root,p,c",
        "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (a) WHERE a.p > 5 RETURN r,a",
    ] {
        let input = source(63);
        let expected = eager(text, &input);
        let counts = input.counts.clone();
        let mut cursor = AsyncEdgeJoinCursor::new(input, optional_plan(text), policy(), ok);
        let mut rows = Vec::new();
        while let Some(row) = run(cursor.next()) {
            rows.push(row.unwrap().values().to_vec());
        }
        rows.sort();
        assert_eq!(rows, expected, "{text}");
        assert!(counts.peak.load(Ordering::SeqCst) <= 3);
        assert_eq!(counts.records.load(Ordering::SeqCst), 0);
        assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn optional_refusals_never_become_absence_and_limit_zero_keeps_body_failures() {
    let text = "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (b)-[s:R]->(c) RETURN r,s,c LIMIT 0";
    for mode in 0..4 {
        let mut input = source(6);
        match mode {
            0 => input.unavailable = true,
            1 => input.fail_seek = Some(0),
            2 => input.admission = Admission::Missing,
            _ => input.fail_reserve = true,
        }
        // The malformed candidate case needs an actual local witness.
        if mode == 2 {
            input = source(63);
            input.admission = Admission::Missing;
        }
        let counts = input.counts.clone();
        let mut cursor = AsyncEdgeJoinCursor::new(input, optional_plan(text), policy(), ok);
        assert!(run(cursor.next()).unwrap().is_err());
        assert_eq!(cursor.state(), EdgeScanState::Failed);
        assert!(run(cursor.next()).is_none());
        assert_eq!(counts.records.load(Ordering::SeqCst), 0);
        assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
    }
    for limits in [
        GqlQueryPolicy::new(0, 100, 100_000, 100_000),
        GqlQueryPolicy::new(100, 0, 100_000, 100_000),
        GqlQueryPolicy::new(100, 100, 0, 100_000),
        GqlQueryPolicy::new(100, 100, 100_000, 0),
    ] {
        let input = source(6);
        let counts = input.counts.clone();
        let mut cursor = AsyncEdgeJoinCursor::new(input, optional_plan(text), limits, ok);
        assert!(run(cursor.next()).unwrap().is_err());
        assert_eq!(counts.records.load(Ordering::SeqCst), 0);
        assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn pending_optional_pull_drops_its_whole_private_traversal() {
    let text = "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (b)-[s:R]->(c) RETURN r,s";
    let mut input = source(6);
    input.suspend = true;
    let counts = input.counts.clone();
    let mut cursor = AsyncEdgeJoinCursor::new(input, optional_plan(text), policy(), ok);
    let mut pull = Box::pin(cursor.next());
    let mut context = Context::from_waker(Waker::noop());
    assert!(pull.as_mut().poll(&mut context).is_pending());
    assert_eq!(counts.records.load(Ordering::SeqCst), 1);
    assert!(counts.guards.load(Ordering::SeqCst) >= 2);
    drop(pull);
    assert_eq!(counts.records.load(Ordering::SeqCst), 0);
    assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
    assert_eq!(cursor.state(), EdgeScanState::Failed);
    assert!(run(cursor.next()).is_none());
}

#[test]
fn optional_cancellation_at_each_checkpoint_keeps_only_completed_rows() {
    let text = "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (a)-[s:R]->(c) \
                OPTIONAL MATCH (a)-[t:R]->(d) RETURN r,s,t,c,d";
    let checkpoints = Arc::new(AtomicUsize::new(0));
    let observed = checkpoints.clone();
    let mut cursor =
        AsyncEdgeJoinCursor::new(source(6), optional_plan(text), policy(), move || {
            observed.fetch_add(1, Ordering::SeqCst);
            Ok::<_, usize>(())
        });
    let mut complete = Vec::new();
    while let Some(row) = run(cursor.next()) {
        complete.push(row.unwrap().values().to_vec());
    }
    let total = checkpoints.load(Ordering::SeqCst);
    let rows = cursor.row_stats();
    let stats = cursor.evaluator_stats();
    assert_eq!(complete.len(), 8);
    assert!(rows.snapshot_records > 2);
    for stop in 0..total {
        let input = source(6);
        let counts = input.counts.clone();
        let mut checkpoint = 0;
        let mut cursor =
            AsyncEdgeJoinCursor::new(input, optional_plan(text), policy(), move || {
                let current = checkpoint;
                checkpoint += 1;
                if current == stop { Err(stop) } else { Ok(()) }
            });
        let mut rows = Vec::new();
        let mut refused = false;
        while let Some(row) = run(cursor.next()) {
            match row {
                Ok(row) => rows.push(row.values().to_vec()),
                Err(GqlQueryError::Interrupted(actual)) => {
                    assert_eq!(actual, stop);
                    refused = true;
                    break;
                }
                Err(error) => panic!("unexpected refusal at {stop}: {error:?}"),
            }
        }
        assert!(refused, "checkpoint {stop} of {total}");
        assert_eq!(rows, complete[..rows.len()]);
        assert!(run(cursor.next()).is_none());
        assert_eq!(counts.records.load(Ordering::SeqCst), 0);
        assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
    }
    for dimension in 0..4 {
        for exact in [true, false] {
            let mut limits = [
                rows.snapshot_records,
                rows.result_rows,
                stats.work_units,
                stats.scratch_entries,
            ];
            if !exact {
                limits[dimension] -= 1;
            }
            let input = source(6);
            let counts = input.counts.clone();
            let mut cursor = AsyncEdgeJoinCursor::new(
                input,
                optional_plan(text),
                GqlQueryPolicy::new(limits[0], limits[1], limits[2], limits[3]),
                ok,
            );
            let mut result = Vec::new();
            let mut refused = false;
            while let Some(row) = run(cursor.next()) {
                match row {
                    Ok(row) => result.push(row.values().to_vec()),
                    Err(_) => {
                        refused = true;
                        break;
                    }
                }
            }
            assert_eq!(refused, !exact, "dimension {dimension}, exact {exact}");
            if exact {
                assert_eq!(result, complete);
            } else {
                assert_eq!(result, complete[..result.len()]);
            }
            assert!(run(cursor.next()).is_none());
            assert_eq!(counts.records.load(Ordering::SeqCst), 0);
            assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
        }
    }
}

#[test]
fn unsupported_optional_scopes_refuse_before_any_source_is_opened() {
    for text in [
        "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (c)-[s:R]->(d) RETURN r,s LIMIT 0",
        "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (b)-[:R*1..2]->(c) RETURN r,c LIMIT 0",
        "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (b)-[s:R]->(c) OPTIONAL MATCH (d)-[t:R]->(e) RETURN r,s,t LIMIT 0",
        "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (b)-[s:R]->(c) MATCH (c)-[:R*1..2]->(d) RETURN r,s,d LIMIT 0",
    ] {
        let definition = prepared(text);
        assert!(
            AsyncEdgeJoinPlan::compile_sort_input(definition.plan()).is_err(),
            "{text}"
        );
    }
}

#[test]
fn optional_compilation_never_erases_a_middle_instruction_or_a_second_projection() {
    let definition =
        prepared("MATCH (a)-[r:R]->(b) OPTIONAL MATCH (b)-[s:R]->(c) RETURN r,s LIMIT 0");
    let original = definition.plan().operators();
    let end = original
        .iter()
        .position(|op| matches!(op, GlaOperator::OptionalEnd { .. }))
        .unwrap();
    for middle in [
        GlaOperator::Select {
            slot: crate::algebra::BindingSlot(0),
            predicates: Vec::new(),
        },
        GlaOperator::Limit {
            offset: 1,
            count: Some(0),
        },
        original[end + 1].clone(),
    ] {
        let mut operators = original.to_vec();
        operators.insert(end + 2, middle);
        operators.insert(end + 3, original[end + 1].clone());
        let malformed = GlaPlan::from_operators(operators);
        assert!(
            crate::scan_stream::ScanSortTail::compile(&malformed).is_ok(),
            "the valid terminal tail alone is insufficient"
        );
        assert!(AsyncEdgeJoinPlan::compile_sort_input(&malformed).is_err());
    }
}

fn aggregate_input_plan(text: &str) -> AsyncEdgeJoinPlan {
    let definition = prepared(text);
    let transcript = definition.plan().canonical_bytes();
    let plan = AsyncEdgeJoinPlan::compile_aggregate(definition.plan()).unwrap();
    assert_eq!(definition.plan().canonical_bytes(), transcript);
    plan
}

#[test]
fn optional_aggregate_input_preserves_bags_without_spending_delivered_row_quota() {
    let directions = [
        GlaDirection::Forward,
        GlaDirection::Reverse,
        GlaDirection::Undirected,
    ];
    for mask in [0, 2, 6, 10, 63] {
        for first in directions {
            for second in directions {
                for filter in ["", "WHERE s.p >= 0", "WHERE c.p > a.p"] {
                    let text = format!(
                        "MATCH (a){} OPTIONAL MATCH (b){} {filter} \
                         RETURN r,a,b,s,c,r.p AS rp,s.p AS sp,c.p AS cp",
                        atom("r", "b", first, false),
                        atom("s", "c", second, true),
                    );
                    let input = source(mask);
                    let expected = eager(&text, &input);
                    let counts = input.counts.clone();
                    let mut cursor = AsyncEdgeJoinCursor::new(
                        input,
                        aggregate_input_plan(&text),
                        GqlQueryPolicy::new(100_000, 0, 10_000_000, 10_000_000),
                        ok,
                    );
                    let mut rows = Vec::new();
                    while let Some(row) = run(cursor.next_inner::<false, ()>()) {
                        rows.push(row.unwrap().values().to_vec());
                    }
                    rows.sort(); // Numeric reduction consumes a bag, not this order.
                    assert_eq!(rows, expected, "{text}; mask {mask}");
                    assert_eq!(cursor.row_stats().result_rows, 0);
                    assert_eq!(cursor.state(), EdgeScanState::Exhausted);
                    assert!(counts.peak.load(Ordering::SeqCst) <= 2);
                    assert_eq!(counts.records.load(Ordering::SeqCst), 0);
                    assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
                }
            }
        }
    }
}

#[test]
fn optional_numeric_definition_selects_join_even_without_an_expansion() {
    use crate::spill_aggregate::AsyncSpillAggregatePlan;

    for body in [
        "OPTIONAL MATCH (b)-[s:R]->(c) RETURN COUNT(*) AS rows,SUM(s.p) AS total",
        "OPTIONAL MATCH (b) WHERE b.p < 0 RETURN COUNT(*) AS rows",
    ] {
        let definition = crate::PreparedGraphAggregateText::prepare(
            &format!("MATCH (a)-[r:R]->(b) {body}"),
            symbols,
        )
        .unwrap()
        .bind_parameters(&GqlParameters::new())
        .unwrap();
        assert!(definition.input_relation().is_none());
        let identity = definition.canonical_bytes();
        let plan = AsyncSpillAggregatePlan::compile(&definition).unwrap();
        let AsyncSpillAggregatePlan::Join(plan) = plan else {
            panic!("direct OPTIONAL numeric input must use the bounded join driver");
        };
        assert!(plan.selected_property_demand().is_some());
        assert_eq!(definition.canonical_bytes(), identity);
    }
}

#[test]
fn optional_aggregate_input_keeps_child_barriers_and_unproved_scopes() {
    let head = "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (b)-[s:R]->(c)";
    for tail in [
        "RETURN DISTINCT r,s",
        "RETURN r,s ORDER BY s.p",
        "RETURN r,s SKIP 1",
        "RETURN r,s LIMIT 0",
        "RETURN r,s LIMIT 1",
    ] {
        let definition = prepared(&format!("{head} {tail}"));
        assert!(AsyncEdgeJoinPlan::compile_aggregate(definition.plan()).is_err());
        // The complete external sort owner still admits and preserves them.
        assert!(AsyncEdgeJoinPlan::compile_sort_input(definition.plan()).is_ok());
    }
    for text in [
        "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (c)-[s:R]->(d) RETURN r,s",
        "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (b)-[:R*1..2]->(c) RETURN r,c",
        "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (b)-[s:R]->(c) OPTIONAL MATCH (d)-[t:R]->(e) RETURN r,s,t",
        "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (b)-[s:R]->(c) MATCH (c)-[:R*1..2]->(d) RETURN r,s,d",
    ] {
        let definition = prepared(text);
        assert!(AsyncEdgeJoinPlan::compile_aggregate(definition.plan()).is_err());
    }
    let definition = prepared(&format!("{head} RETURN r,s"));
    let mut hidden = GlaPlan::from_operators(definition.plan().operators().to_vec());
    hidden.visible_columns = Some(1);
    assert!(AsyncEdgeJoinPlan::compile_aggregate(&hidden).is_err());
    let mut operators = definition.plan().operators().to_vec();
    let optional = operators
        .iter_mut()
        .find(|op| matches!(op, GlaOperator::Optional { .. }))
        .unwrap();
    let GlaOperator::Optional { end, .. } = optional else {
        unreachable!("selected OPTIONAL")
    };
    *end = u32::MAX;
    let malformed = GlaPlan::from_operators(operators);
    assert!(AsyncEdgeJoinPlan::compile_aggregate(&malformed).is_err());
    assert!(AsyncEdgeJoinPlan::compile_sort_input(&malformed).is_err());
}

#[test]
fn optional_aggregate_input_owns_rows_and_fails_closed_on_incomplete_absence() {
    let text = "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (b)-[s:R]->(c) RETURN r,s,c";
    let allowance = GqlQueryPolicy::new(100_000, 0, 10_000_000, 10_000_000);
    let input = source(6);
    let counts = input.counts.clone();
    let mut cursor = AsyncEdgeJoinCursor::new(input, aggregate_input_plan(text), allowance, ok);
    let row = run(cursor.next_inner::<false, ()>()).unwrap().unwrap();
    drop(cursor);
    assert_eq!(counts.records.load(Ordering::SeqCst), 0);
    assert_eq!(counts.guards.load(Ordering::SeqCst), 1);
    assert_eq!(
        row.values(),
        &[
            GraphValue::Edge(EId(1)),
            GraphValue::Scalar(CanonicalScalar::Null),
            GraphValue::Scalar(CanonicalScalar::Null),
        ]
    );
    drop(row);
    assert_eq!(counts.guards.load(Ordering::SeqCst), 0);

    for completed in [0, 1] {
        let mut input = source(6);
        input.fail_seek = Some(completed);
        let counts = input.counts.clone();
        let mut cursor = AsyncEdgeJoinCursor::new(input, aggregate_input_plan(text), allowance, ok);
        for _ in 0..completed {
            assert!(run(cursor.next_inner::<false, ()>()).unwrap().is_ok());
        }
        assert!(run(cursor.next_inner::<false, ()>()).unwrap().is_err());
        assert_eq!(cursor.state(), EdgeScanState::Failed);
        assert_eq!(cursor.row_stats().result_rows, 0);
        assert!(run(cursor.next_inner::<false, ()>()).is_none());
        assert_eq!(counts.records.load(Ordering::SeqCst), 0);
        assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
    }

    let mut input = source(6);
    input.suspend = true;
    let counts = input.counts.clone();
    let mut cursor = AsyncEdgeJoinCursor::new(input, aggregate_input_plan(text), allowance, ok);
    let mut pull = Box::pin(cursor.next_inner::<false, ()>());
    let mut context = Context::from_waker(Waker::noop());
    assert!(pull.as_mut().poll(&mut context).is_pending());
    assert_eq!(counts.records.load(Ordering::SeqCst), 1);
    drop(pull);
    assert_eq!(cursor.state(), EdgeScanState::Failed);
    assert_eq!(counts.records.load(Ordering::SeqCst), 0);
    assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
    assert!(run(cursor.next_inner::<false, ()>()).is_none());
}

#[test]
fn sequential_optional_scopes_preserve_each_nullable_bag_and_where_boundary() {
    let directions = [
        GlaDirection::Forward,
        GlaDirection::Reverse,
        GlaDirection::Undirected,
    ];
    for mask in [0, 6, 10, 63] {
        for second in directions {
            for third in directions {
                for filter in ["", "WHERE t.p >= 0", "WHERE d.p > a.p"] {
                    let text = format!(
                        "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (b){} WHERE s.p >= 0 \
                         OPTIONAL MATCH (c){} {filter} \
                         RETURN r,a,b,s,c,t,d,r.p AS rp,s.p AS sp,t.p AS tp,c.p AS cp,d.p AS dp",
                        atom("s", "c", second, true),
                        atom("t", "d", third, true),
                    );
                    let input = source(mask);
                    let expected = eager(&text, &input);
                    let counts = input.counts.clone();
                    let plan = optional_plan(&text);
                    assert!(plan.selected_property_demand().is_some());
                    let mut cursor = AsyncEdgeJoinCursor::new(input, plan, policy(), ok);
                    let mut rows = Vec::new();
                    while let Some(row) = run(cursor.next()) {
                        rows.push(row.unwrap().values().to_vec());
                    }
                    rows.sort();
                    assert_eq!(rows, expected, "{text}; mask {mask}");
                    assert!(counts.peak.load(Ordering::SeqCst) <= 3);
                    assert_eq!(counts.records.load(Ordering::SeqCst), 0);
                    assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
                }
            }
        }
    }
}

#[test]
fn later_scopes_can_use_an_earlier_nonnull_binding_after_a_missing_optional() {
    for tail in ["OPTIONAL MATCH (a)-[t:R]->(d)", "MATCH (a)-[t:R]->(d)"] {
        let text = format!(
            "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (b)-[s:R]->(c) \
             {tail} RETURN r,s,c,t,d"
        );
        let input = source(6);
        let expected = [1, 2]
            .into_iter()
            .flat_map(|root| {
                [1, 2].into_iter().map(move |later| {
                    vec![
                        GraphValue::Edge(EId(root)),
                        GraphValue::Scalar(CanonicalScalar::Null),
                        GraphValue::Scalar(CanonicalScalar::Null),
                        GraphValue::Edge(EId(later)),
                        GraphValue::Vertex(IDS[1]),
                    ]
                })
            })
            .collect::<Vec<_>>();
        assert_eq!(eager(&text, &input), expected);
        let mut cursor = AsyncEdgeJoinCursor::new(input, optional_plan(&text), policy(), ok);
        let mut rows = Vec::new();
        while let Some(row) = run(cursor.next()) {
            rows.push(row.unwrap().values().to_vec());
        }
        assert_eq!(rows, expected, "{text}");
    }
    // The first optional succeeds, but its required suffix has no witness.
    // This must remove the incoming row, not null-extend the first optional.
    for first in ["(a)-[s:R]->(c)", "(b)-[s:R]->(c)"] {
        let text = format!(
            "MATCH (a)-[r:R]->(b) OPTIONAL MATCH {first} \
             MATCH (c)-[t:R]->(d) RETURN r,s,c,t,d"
        );
        let input = source(6);
        assert!(eager(&text, &input).is_empty());
        let counts = input.counts.clone();
        let mut cursor = AsyncEdgeJoinCursor::new(input, optional_plan(&text), policy(), ok);
        assert!(run(cursor.next()).is_none(), "{text}");
        assert_eq!(counts.records.load(Ordering::SeqCst), 0);
        assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn required_stages_between_optionals_keep_paths_fields_and_clause_local_edge_uniqueness() {
    for text in [
        "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (a)-[s:R]->(c) MATCH (a)-[t:R]->(d) OPTIONAL MATCH (d)-[u:R]->(e) RETURN r,s,c,t,d,u,e",
        "MATCH root=(a)-[r:R]->(b) OPTIONAL MATCH p=(a)-[s]->(c)-[t]->(d) OPTIONAL MATCH q=(d)-[u]->(e) RETURN root,p,s,t,q,u,e,a.p AS ap,c.p AS cp,d.p AS dp,e.p AS ep",
        "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (a)-[s:R]->(c) WHERE c.p > a.p MATCH (c)-[t]->(d) WHERE d.p >= a.p OPTIONAL MATCH (a)-[u:R]->(e) WHERE e.p > a.p RETURN r,s,t,u,c,d,e",
        "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (a) WHERE a.p < 0 OPTIONAL MATCH (b) WHERE b.p > 0 RETURN r,a,b",
    ] {
        for mask in [6, 63] {
            let input = source(mask);
            let expected = eager(text, &input);
            let counts = input.counts.clone();
            let mut cursor = AsyncEdgeJoinCursor::new(input, optional_plan(text), policy(), ok);
            let mut rows = Vec::new();
            while let Some(row) = run(cursor.next()) {
                rows.push(row.unwrap().values().to_vec());
            }
            rows.sort();
            assert_eq!(rows, expected, "{text}; mask {mask}");
            assert!(counts.peak.load(Ordering::SeqCst) <= 4);
            assert_eq!(counts.records.load(Ordering::SeqCst), 0);
            assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
        }
    }
}

#[test]
fn sequential_optional_aggregate_inputs_keep_all_occurrences_and_no_delivered_row_charge() {
    for text in [
        "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (b)-[s:R]->(c) OPTIONAL MATCH (a)-[t:R]->(d) RETURN r,s,c,t,d",
        "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (a)-[s:R]->(c) MATCH (a)-[t:R]->(d) OPTIONAL MATCH (d)-[u:R]->(e) RETURN r,s,c,t,d,u,e",
    ] {
        let input = source(6);
        let expected = eager(text, &input);
        let counts = input.counts.clone();
        let plan = aggregate_input_plan(text);
        assert!(plan.selected_property_demand().is_some());
        let mut cursor = AsyncEdgeJoinCursor::new(
            input,
            plan,
            GqlQueryPolicy::new(100_000, 0, 10_000_000, 10_000_000),
            ok,
        );
        let mut rows = Vec::new();
        while let Some(row) = run(cursor.next_inner::<false, ()>()) {
            rows.push(row.unwrap().values().to_vec());
        }
        rows.sort();
        assert_eq!(rows, expected, "{text}");
        assert_eq!(cursor.row_stats().result_rows, 0);
        assert_eq!(counts.records.load(Ordering::SeqCst), 0);
        assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn suspended_or_failed_later_optional_releases_earlier_scope_records_without_null_success() {
    let text = "MATCH (a)-[r:R]->(b) OPTIONAL MATCH (a)-[s:R]->(c) \
                OPTIONAL MATCH (a)-[t:R]->(d) RETURN r,s,t,c,d LIMIT 0";
    let mut input = source(6);
    input.suspend_seek = Some(1);
    let counts = input.counts.clone();
    let mut cursor = AsyncEdgeJoinCursor::new(input, optional_plan(text), policy(), ok);
    let mut pull = Box::pin(cursor.next());
    let mut context = Context::from_waker(Waker::noop());
    assert!(pull.as_mut().poll(&mut context).is_pending());
    assert_eq!(counts.records.load(Ordering::SeqCst), 2);
    assert_eq!(counts.seeks.load(Ordering::SeqCst), 2);
    drop(pull);
    assert_eq!(cursor.state(), EdgeScanState::Failed);
    assert_eq!(counts.records.load(Ordering::SeqCst), 0);
    assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
    assert!(run(cursor.next()).is_none());

    let mut input = source(6);
    input.fail_seek = Some(1);
    let counts = input.counts.clone();
    let mut cursor = AsyncEdgeJoinCursor::new(input, optional_plan(text), policy(), ok);
    assert!(matches!(
        run(cursor.next()),
        Some(Err(GqlQueryError::Source(EdgeScanError::Source(
            "incident I/O"
        ))))
    ));
    assert_eq!(cursor.row_stats().result_rows, 0);
    assert_eq!(cursor.state(), EdgeScanState::Failed);
    assert_eq!(counts.records.load(Ordering::SeqCst), 0);
    assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
    assert!(run(cursor.next()).is_none());
}

#[test]
fn completed_sequential_optional_paths_outlive_all_active_scope_records() {
    let text = "MATCH root=(a)-[r:R]->(b) OPTIONAL MATCH p=(a)-[s:R]->(c) \
                OPTIONAL MATCH q=(c)-[t]->(d) RETURN root,p,q,s.p AS sp,t.p AS tp";
    let input = source(63);
    let counts = input.counts.clone();
    let mut cursor = AsyncEdgeJoinCursor::new(input, optional_plan(text), policy(), ok);
    let row = run(cursor.next()).unwrap().unwrap();
    let values = row.values().to_vec();
    drop(cursor);
    assert_eq!(row.values(), values);
    assert!(matches!(row.values()[0], GraphValue::Path(_)));
    assert!(matches!(row.values()[1], GraphValue::Path(_)));
    assert_eq!(counts.records.load(Ordering::SeqCst), 0);
    assert_eq!(counts.guards.load(Ordering::SeqCst), 1);
    drop(row);
    assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
}
