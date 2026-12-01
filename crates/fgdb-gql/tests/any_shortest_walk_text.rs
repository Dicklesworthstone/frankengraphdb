//! Native ANY shortest is an explicit search selector, not RETURN DISTINCT.

use fgdb_delta_types::{PropertyKeyId, RelationId};
use fgdb_gql::algebra::{
    GlaDirection, GlaOperator, GraphColumn, GraphMatchMode, GraphPatternBuilder, GraphValueRow,
    GraphWalkSearch, IntegerComparison, PreparedGraphPattern, VertexPredicate,
};
use fgdb_gql::{
    GqlParameters, GqlQueryPolicy, GraphPatternTextErrorKind, GraphSymbol, GraphSymbolKind,
    GraphWalkBounds, GraphWriteStatement, PreparedGraphAggregateText, PreparedGraphText,
    PreparedGraphWriteScript,
};
use fgdb_types::{CanonicalPropertyValue, EId, VId};
use std::cell::Cell;
use std::collections::BTreeSet;

const R: RelationId = RelationId(1);
const P: PropertyKeyId = PropertyKeyId(1);
fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(R)),
        (GraphSymbolKind::Relation, "S") => Some(GraphSymbol::Relation(RelationId(2))),
        (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(P)),
        (GraphSymbolKind::Property, "q") => Some(GraphSymbol::Property(PropertyKeyId(2))),
        _ => None,
    }
}
fn wide() -> GqlQueryPolicy {
    GqlQueryPolicy::new(10_000, 10_000, 1_000_000, 1_000_000)
}
fn prepare(text: &str) -> PreparedGraphPattern<GraphValueRow> {
    PreparedGraphText::prepare(text, symbols)
        .unwrap()
        .bind_parameters(&GqlParameters::new())
        .unwrap()
}
fn modes(pattern: &PreparedGraphPattern<GraphValueRow>) -> Vec<GraphWalkSearch> {
    pattern
        .plan()
        .operators()
        .iter()
        .filter_map(|op| match op {
            GlaOperator::VarLengthExpand { search, .. } => Some(*search),
            _ => None,
        })
        .collect()
}

#[test]
fn native_any_directions_and_rebinding_match_the_typed_builder_exactly() {
    for (atom, direction) in [
        ("(a)-[:R*0..3]->(b)", GlaDirection::Forward),
        ("(a)<-[:R*0..3]-(b)", GlaDirection::Reverse),
        ("(a)-[:R*0..3]-(b)", GlaDirection::Undirected),
    ] {
        let text = format!(
            "match any shortest walk {atom} WHERE a.p=$key RETURN ALL a,b SKIP $off LIMIT $count"
        );
        let mut calls = BTreeSet::new();
        let prepared = PreparedGraphText::prepare(&text, |kind: GraphSymbolKind, name: &str| {
            assert!(calls.insert((kind, name.to_owned())));
            symbols(kind, name)
        })
        .unwrap();
        let args = GqlParameters::new()
            .with_int64("key", 7)
            .unwrap()
            .with_uint64("off", 1)
            .unwrap()
            .with_uint64("count", 3)
            .unwrap();
        let mut builder = GraphPatternBuilder::new();
        builder.match_mode(GraphMatchMode::DifferentEdges);
        builder.vertex("a").unwrap().vertex("b").unwrap();
        builder
            .any_shortest_walk("a", R, direction, "b", GraphWalkBounds::new(0, 3).unwrap())
            .unwrap();
        builder
            .filter(
                "a",
                VertexPredicate::IntegerProperty {
                    key: P,
                    comparison: IntegerComparison::Equal,
                    value: 7,
                },
            )
            .unwrap();
        let expected = builder
            .prepare_values(
                &[GraphColumn::vertex("a", "a"), GraphColumn::vertex("b", "b")],
                1,
                Some(3),
            )
            .unwrap()
            .with_duplicates();
        assert_eq!(prepared.bind_parameters(&args).unwrap(), expected);
        assert_eq!(
            prepared.bind_parameters(&args).unwrap().canonical_bytes(),
            expected.canonical_bytes()
        );
        assert_eq!(calls.len(), 2);
        assert_eq!(modes(&expected), vec![GraphWalkSearch::AnyShortest]);
        assert!(!format!("{prepared:?}").contains("shortest"));
    }
}

#[test]
fn native_any_preserves_zero_hops_lower_bounds_and_separate_return_quantifiers() {
    let edges = [(EId(1), VId(1), R, VId(1)), (EId(2), VId(1), R, VId(1))];
    for (selector, interval, tail, expected) in [
        ("ANY SHORTEST WALK", "1..3", "a,b", 1),
        ("ALL SHORTEST WALK", "1..3", "a,b", 2),
        ("WALK", "1..3", "a,b", 4),
        ("REPEATABLE ELEMENTS WALK", "1..3", "a,b", 14),
        ("ANY SHORTEST WALK", "2..3", "a,b", 1),
        ("ANY SHORTEST WALK", "0", "a,b", 2),
        ("ANY SHORTEST WALK", "1..3", "DISTINCT a,b", 1),
        ("ANY SHORTEST WALK", "1..3", "ALL a,b SKIP 1 LIMIT 1", 0),
    ] {
        let query = prepare(&format!(
            "MATCH {selector} (a)-[:R*{interval}]->(b) RETURN {tail}"
        ));
        let rows = query
            .plan()
            .execute_governed_with_identified_properties(
                4,
                [VId(1), VId(9)],
                edges,
                |_, _| Ok::<_, ()>(true),
                |_, _| Ok(None),
                wide(),
                || Ok::<_, ()>(()),
            )
            .unwrap();
        assert_eq!(rows.value.len(), expected, "{selector}, {interval}, {tail}");
    }
}

#[test]
fn scoped_any_aggregation_counts_pairs_and_existence_never_multiplies_outer_rows() {
    let query = PreparedGraphAggregateText::prepare(
        "MATCH (a) OPTIONAL MATCH ANY SHORTEST WALK (a)-[:R*1..3]->(b) RETURN a,COUNT(*) AS pairs,COUNT(b) AS matched GROUP BY a ORDER BY a",
        symbols,
    ).unwrap().bind_parameters(&GqlParameters::new()).unwrap();
    let rows = query
        .execute_governed_with_identified_properties(
            4,
            [VId(1), VId(2)],
            [(EId(1), VId(1), R, VId(1)), (EId(2), VId(1), R, VId(1))],
            |_, _| Ok::<_, ()>(true),
            |_, _| Ok::<Option<&CanonicalPropertyValue>, ()>(None),
            wide(),
            || Ok::<_, ()>(()),
        )
        .unwrap()
        .value;
    let counts = rows
        .iter()
        .map(|row| {
            (
                row.keys()[0].as_vertex().unwrap(),
                row.values()[0].as_count().unwrap(),
                row.values()[1].as_count().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(counts, vec![(VId(1), 1, 1), (VId(2), 1, 0)]);
    for (quantifier, expected) in [("EXISTS", VId(1)), ("NOT EXISTS", VId(2))] {
        let query = prepare(&format!(
            "MATCH (a) WHERE {quantifier} {{ MATCH ANY SHORTEST WALK (a)-[:R*1..3]->(b) }} RETURN a"
        ));
        let rows = query
            .plan()
            .execute_governed_with_identified_properties(
                4,
                [VId(1), VId(2)],
                [(EId(1), VId(1), R, VId(1)), (EId(2), VId(1), R, VId(1))],
                |_, _| Ok::<_, ()>(true),
                |_, _| Ok(None),
                wide(),
                || Ok::<_, ()>(()),
            )
            .unwrap();
        assert_eq!(rows.value.len(), 1);
        assert_eq!(rows.value[0].values()[0].as_vertex(), Some(expected));
    }
    let mixed = prepare(
        "MATCH ALL SHORTEST WALK (s)-[:R*1..3]->(a) OPTIONAL MATCH ANY SHORTEST WALK (a)-[:S*0..2]->(b) RETURN s,a,b",
    );
    assert_eq!(
        modes(&mixed),
        vec![GraphWalkSearch::AllShortest, GraphWalkSearch::AnyShortest]
    );
}

#[test]
fn per_hop_bounds_select_the_shortest_admissible_route_before_settlement() {
    use fgdb_gql::{GqlParameterType, GraphIntegerError};
    use fgdb_types::CanonicalScalar;

    let edges = [
        (EId(10), VId(1), R, VId(3)),
        (EId(11), VId(1), R, VId(2)),
        (EId(12), VId(2), R, VId(3)),
        (EId(13), VId(2), R, VId(3)),
        (EId(14), VId(1), R, VId(3)),
        (EId(15), VId(1), R, VId(3)),
    ];
    let weights: Vec<CanonicalPropertyValue> = [
        CanonicalScalar::Int(10),
        CanonicalScalar::Int(2),
        CanonicalScalar::Int(3),
        CanonicalScalar::Int(3),
        CanonicalScalar::Null,
    ]
    .into_iter()
    .map(Into::into)
    .collect();
    for atom in [
        "[r:R*0..3 WHERE r.p >= 2 AND r.p <= $bound]->",
        "[r:R WHERE r.p >= 2 AND r.p <= $bound]->{0,3}",
    ] {
        let text = format!("MATCH p = ALL SHORTEST WALK (a)-{atom}(b) RETURN a,b,p");
        let prepared = PreparedGraphText::prepare_with_parameter_types(
            &text,
            &[("bound", GqlParameterType::Int64)],
            symbols,
        )
        .unwrap();
        for (bound, expected) in [
            (2, vec![]),
            (3, vec![vec![EId(11), EId(12)], vec![EId(11), EId(13)]]),
            (10, vec![vec![EId(10)]]),
        ] {
            let args = GqlParameters::new().with_int64("bound", bound).unwrap();
            let query = prepared.bind_parameters(&args).unwrap();
            let rows = query
                .plan()
                .execute_with_element_properties_control(
                    [VId(1), VId(2), VId(3), VId(4)],
                    edges,
                    |_, _| Ok::<_, GraphIntegerError>(true),
                    |_, _| Ok(None),
                    |edge, key| {
                        assert_eq!(key, P);
                        Ok(weights.get((edge.0 - 10) as usize))
                    },
                    |_| Ok(None),
                    |_| Ok(None),
                    |_| Ok(()),
                )
                .unwrap();
            let routes = |start, end| {
                let mut found = rows
                    .iter()
                    .filter(|row| {
                        row.values()[0].as_vertex() == Some(start)
                            && row.values()[1].as_vertex() == Some(end)
                    })
                    .map(|row| {
                        row.values()[2]
                            .as_path()
                            .unwrap()
                            .edges()
                            .collect::<Vec<_>>()
                    })
                    .collect::<Vec<_>>();
                found.sort();
                found
            };
            assert_eq!(routes(VId(1), VId(3)), expected, "{atom}, bound={bound}");
            assert_eq!(routes(VId(4), VId(4)), vec![Vec::<EId>::new()]);
        }
    }
}

#[test]
fn walk_guard_definition_commits_the_comparison_and_rejects_unbound_operands() {
    let mut templates = BTreeSet::new();
    let mut plans = BTreeSet::new();
    for op in ["=", "<>", "<", "<=", ">", ">="] {
        let text = format!("MATCH (a)-[r:R*1..3 WHERE r.p {op} 3]->(b) RETURN a,b");
        let template = PreparedGraphText::prepare(&text, symbols).unwrap();
        assert!(templates.insert(template.template_bytes()));
        let bound = template.bind_parameters(&GqlParameters::new()).unwrap();
        assert!(plans.insert(bound.canonical_bytes()));
    }
    let map = prepare("MATCH (a)-[r:R*1..3 {p:3}]->(b) RETURN a,b");
    let equal = prepare("MATCH (a)-[r:R*1..3 WHERE r.p = 3]->(b) RETURN a,b");
    assert_eq!(map.canonical_bytes(), equal.canonical_bytes());
    for text in [
        "MATCH (a)-[r:R*1..3 WHERE x.p > 0]->(b) RETURN a",
        "MATCH (a)-[r:R*1..3 WHERE r.p > a.p]->(b) RETURN a",
        "MATCH (a)-[r:R*1..3 WHERE r.p > 0 OR r.q < 2]->(b) RETURN a",
        "MATCH (a)-[r:R*1..3 WHERE r.p > 0 AND]->(b) RETURN a",
    ] {
        let calls = Cell::new(0);
        let result = PreparedGraphText::prepare(text, |kind, name| {
            calls.set(calls.get() + 1);
            symbols(kind, name)
        });
        assert!(result.is_err(), "{text}");
        assert_eq!(calls.get(), 0, "{text}");
    }
}

#[test]
fn malformed_any_selectors_and_compound_paths_refuse_before_catalog_access() {
    for text in [
        "MATCH ANY 2 WALK (a)-[:R*1..3]->(b) RETURN a",
        "MATCH ANY ALL SHORTEST WALK (a)-[:R*1..3]->(b) RETURN a",
        "MATCH ANY SHORTEST WALK (a) RETURN a",
        "MATCH ANY SHORTEST WALK (a)-[:R]->(b) RETURN a",
        "MATCH ANY SHORTEST WALK (a)-[:R*$hops]->(b) RETURN a",
        "MATCH ANY SHORTEST WALK (a)-[:R*1..1025]->(b) RETURN a LIMIT 0",
        "MATCH ANY SHORTEST WALK (a)-[:R*1..3]->(b)-[:S]->(c) RETURN a LIMIT 0",
        "MATCH ANY SHORTEST WALK (a)-[:R*1..3]->(b),(c) RETURN a LIMIT 0",
        "MATCH (a) OPTIONAL MATCH ANY SHORTEST WALK (a)-[:R*1..3]->(b),(c) RETURN a",
    ] {
        let calls = Cell::new(0);
        assert!(
            PreparedGraphText::prepare(text, |kind: GraphSymbolKind, name: &str| {
                calls.set(calls.get() + 1);
                symbols(kind, name)
            })
            .is_err(),
            "{text}"
        );
        assert_eq!(calls.get(), 0, "{text}");
    }
}

#[test]
fn any_scripts_and_parameter_batches_lower_all_write_selections_without_reparsing() {
    let text = "MATCH ANY SHORTEST WALK (a)-[:R*1..3]->(b) WHERE a.p=$key CREATE (n {q:1});\n\
        MATCH ANY SHORTEST WALK (a)-[:R*1..3]->(b) WHERE a.p=$key SET b.q=2;\n\
        MATCH ANY SHORTEST WALK (a)-[:R*1..3]->(b) WHERE a.p=$key DELETE b";
    let mut calls = BTreeSet::new();
    let script = PreparedGraphWriteScript::prepare(text, R, |kind, name| {
        assert!(calls.insert((kind, name.to_owned())));
        symbols(kind, name)
    })
    .unwrap();
    let args = GqlParameters::new().with_int64("key", 1).unwrap();
    let batch = script.bind_parameter_sets(&[args.clone(), args]).unwrap();
    assert_eq!(batch.argument_sets(), 2);
    for group in batch.program().statements().as_chunks::<3>().0 {
        let [
            GraphWriteStatement::Insert(insert),
            GraphWriteStatement::Mutation(update),
            GraphWriteStatement::Delete(delete),
        ] = group
        else {
            panic!("wrong write dispatch")
        };
        for selection in [
            insert.selection().unwrap(),
            update.selection().unwrap(),
            delete.selection(),
        ] {
            assert_eq!(modes(selection), vec![GraphWalkSearch::AnyShortest]);
        }
    }
    assert_eq!(calls.len(), 3);
    assert_eq!(batch.location(5).unwrap().argument_set, 1);
    assert_eq!(batch.location(5).unwrap().statement, 2);
}

#[test]
fn any_binding_errors_preserve_utf8_offsets_and_reject_unrecognized_arguments() {
    let text =
        "\u{2003}MATCH ANY SHORTEST WALK (a)-[:R*1..3]->(b) WHERE a.p=$key RETURN b LIMIT $count";
    let prepared = PreparedGraphText::prepare(text, symbols).unwrap();
    let error = prepared.bind_parameters(&GqlParameters::new()).unwrap_err();
    assert_eq!(error.offset, text.find('$').unwrap());
    assert_eq!(error.kind, GraphPatternTextErrorKind::MissingParameter);
    let wrong = GqlParameters::new()
        .with_uint64("key", 1)
        .unwrap()
        .with_uint64("count", 2)
        .unwrap();
    assert!(matches!(
        prepared.bind_parameters(&wrong).unwrap_err().kind,
        GraphPatternTextErrorKind::ParameterTypeMismatch { .. }
    ));
    let extra = GqlParameters::new()
        .with_int64("key", 1)
        .unwrap()
        .with_uint64("count", 2)
        .unwrap()
        .with_int64("extra", 3)
        .unwrap();
    assert_eq!(
        prepared.bind_parameters(&extra).unwrap_err().kind,
        GraphPatternTextErrorKind::UnexpectedArguments
    );
    for at in (0..=text.len()).filter(|at| text.is_char_boundary(*at)) {
        let _ = PreparedGraphText::prepare(&text[..at], symbols);
    }
}

#[test]
fn single_path_selector_spellings_have_the_same_public_compiled_plan() {
    let expected = prepare("MATCH ANY SHORTEST WALK (a)-[:R*0..3]->(b) RETURN ALL a,b");
    for selector in [
        "ANY",
        "ANY 1",
        "ANY WALK",
        "ANY 1 PATHS",
        "ANY SHORTEST",
        "SHORTEST WALK",
        "SHORTEST 1",
    ] {
        let text = format!("MATCH {selector} (a)-[:R]->{{0,3}}(b) RETURN ALL a,b");
        let actual = prepare(&text);
        assert_eq!(actual, expected, "{selector}");
        assert_eq!(actual.canonical_bytes(), expected.canonical_bytes());
    }
}

/// openCypher's shortestPath(...) and allShortestPaths(...) (fgdb-20foe) are
/// the GQL ANY SHORTEST and ALL SHORTEST selectors: the same compiled plan,
/// byte for byte, with or without a path binding, in any letter case, and
/// with or without an upper hop bound (`*`, `*k..`).
#[test]
fn opencypher_shortest_path_functions_compile_to_the_gql_selectors() {
    for (function, selector) in [
        ("shortestPath", "ANY SHORTEST"),
        ("SHORTESTPATH", "ANY SHORTEST"),
        ("allShortestPaths", "ALL SHORTEST"),
    ] {
        for (pattern, tail) in [
            ("(a)-[:R*1..3]->(b)", "RETURN ALL a,b"),
            ("(a)<-[:R*0..2]-(b)", "WHERE a.p = 1 RETURN ALL a,b"),
            ("(a)-[:R*]->(b)", "RETURN ALL a,b"),
            ("(a)-[:R*0..]-(b)", "WHERE a.p = 1 RETURN ALL a,b"),
        ] {
            for binding in ["", "p = "] {
                let expected = prepare(&format!("MATCH {binding}{selector} {pattern} {tail}"));
                let actual = prepare(&format!("MATCH {binding}{function}({pattern}) {tail}"));
                assert_eq!(actual, expected, "{binding}{function}({pattern})");
                assert_eq!(actual.canonical_bytes(), expected.canonical_bytes());
            }
        }
    }
    for text in [
        "MATCH p = shortestPath((a)-[:R*1..3]->(b) RETURN a",
        "MATCH p = shortestPath((a)-[:R]->(b)) RETURN a",
        "MATCH p = shortestPath((a)-[:R*]->(b), (c)) RETURN a",
        "MATCH p = shortestPath((a)-[:R*1..3]->(b), (c)) RETURN a",
        "MATCH p = shortestPath((a)-[:R*1..3]->(b)-[:R*1..2]->(c)) RETURN a",
        "MATCH p = shortestPath ANY SHORTEST (a)-[:R*1..3]->(b) RETURN a",
    ] {
        let calls = Cell::new(0);
        assert!(
            PreparedGraphText::prepare(text, |kind: GraphSymbolKind, name: &str| {
                calls.set(calls.get() + 1);
                symbols(kind, name)
            })
            .is_err(),
            "{text}"
        );
        assert_eq!(calls.get(), 0, "{text}");
    }
}

/// `MATCH (a), (b), p = shortestPath((a)-[*]-(b))` (LDBC SNB IC13; IC14 with
/// allShortestPaths): a named path after node-only comma parts is its own
/// required clause, the same plan byte for byte as `MATCH (a), (b) MATCH p =
/// shortestPath(...)`. A clause scopes relationship uniqueness, and the
/// parts before the comma bind no relationship. Parts that bind one, an
/// OPTIONAL MATCH and a part after the selector keep the one clause, and
/// still refuse.
#[test]
fn a_named_path_after_node_only_comma_parts_is_its_own_clause() {
    for (comma, clauses) in [
        (
            "MATCH (a {p: 1}), (b {p: 2}), p = shortestPath((a)-[:R*]-(b)) RETURN ALL p",
            "MATCH (a {p: 1}), (b {p: 2}) MATCH p = shortestPath((a)-[:R*]-(b)) RETURN ALL p",
        ),
        (
            "MATCH (a), p = allShortestPaths((a)-[:R*0..]-(b)) WHERE b.p = 1 RETURN ALL a, b",
            "MATCH (a) MATCH p = allShortestPaths((a)-[:R*0..]-(b)) WHERE b.p = 1 RETURN ALL a, b",
        ),
        (
            "MATCH (a), p = (a)-[:R]->(b) RETURN ALL p",
            "MATCH (a) MATCH p = (a)-[:R]->(b) RETURN ALL p",
        ),
        (
            "MATCH (x) MATCH (a), (b), p = shortestPath((a)-[:R*]-(b)) RETURN ALL x, p",
            "MATCH (x) MATCH (a), (b) MATCH p = shortestPath((a)-[:R*]-(b)) RETURN ALL x, p",
        ),
    ] {
        let split = prepare(comma);
        assert_eq!(split, prepare(clauses), "{comma}");
        assert_eq!(
            split.canonical_bytes(),
            prepare(clauses).canonical_bytes(),
            "{comma}"
        );
    }
    for text in [
        "MATCH (a)-[:R]->(c), p = shortestPath((a)-[:R*]-(b)) RETURN ALL p",
        "MATCH (x) OPTIONAL MATCH (a), p = shortestPath((a)-[:R*]-(b)) RETURN ALL p",
        "MATCH (a), (b), p = shortestPath((a)-[:R*]-(b)), (c) RETURN ALL p",
    ] {
        assert!(PreparedGraphText::prepare(text, symbols).is_err(), "{text}");
    }
}
