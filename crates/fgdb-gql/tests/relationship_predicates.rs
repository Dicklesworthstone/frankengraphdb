//! Relationship predicates execute through real identified-edge GLA sources.
//! Equal endpoints do not make parallel relationships the same identity.

use fgdb_delta_types::RelationId;
use fgdb_gql::algebra::{GraphValue, GraphValueRow};
use fgdb_gql::{
    GqlParameters, GqlQueryError, GqlQueryExecution, GqlQueryPolicy, GraphSetExecutionError,
    GraphSymbol, GraphSymbolKind, PreparedGraphPipelineAggregateText, PreparedGraphSet,
    PreparedGraphSetText,
};
use fgdb_types::{CanonicalScalar, EId, VId};
use std::cell::RefCell;

const R: RelationId = RelationId(1);
const EDGES: [(EId, VId, RelationId, VId); 4] = [
    (EId(11), VId(1), R, VId(2)),
    (EId(12), VId(1), R, VId(2)),
    (EId(13), VId(2), R, VId(3)),
    (EId(14), VId(3), R, VId(3)),
];
fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    (kind == GraphSymbolKind::Relation && name == "R").then_some(GraphSymbol::Relation(R))
}
fn wide() -> GqlQueryPolicy {
    GqlQueryPolicy::new(u64::MAX, u64::MAX, u64::MAX, u64::MAX)
}
fn prepare(text: &str) -> PreparedGraphSet {
    PreparedGraphSetText::prepare(text, symbols)
        .unwrap()
        .bind_parameters(&GqlParameters::new())
        .unwrap()
}
fn run(
    query: &PreparedGraphSet,
    policy: GqlQueryPolicy,
    checkpoint: &mut impl FnMut() -> Result<(), usize>,
) -> Result<
    GqlQueryExecution<GraphValueRow>,
    GqlQueryError<GraphSetExecutionError<&'static str>, usize>,
> {
    let checkpoint = RefCell::new(checkpoint);
    query.execute_governed(
        policy,
        |pattern, remaining| {
            pattern.plan().execute_governed_with_identified_properties(
                7,
                (1..=3).map(VId),
                EDGES,
                |_, tests| Ok::<_, &'static str>(tests.is_empty()),
                |_, _| Ok(None),
                remaining,
                || (checkpoint.borrow_mut())(),
            )
        },
        || (checkpoint.borrow_mut())(),
    )
}
fn execute(text: &str) -> Vec<GraphValueRow> {
    run(&prepare(text), wide(), &mut || Ok(())).unwrap().value
}
fn pair(left: u128, right: Option<u128>) -> GraphValueRow {
    GraphValueRow::from_owned_values(vec![
        GraphValue::Edge(EId(left)),
        right.map_or(GraphValue::Scalar(CanonicalScalar::Null), |id| {
            GraphValue::Edge(EId(id))
        }),
    ])
}

#[test]
fn relationship_equality_and_inequality_agree_in_row_filters_and_match_on() {
    for (operator, equal) in [("=", true), ("<>", false), ("!=", false)] {
        let expected: Vec<_> = (11..=14)
            .flat_map(|r| (11..=14).map(move |s| (r, s)))
            .filter(|(r, s)| (r == s) == equal)
            .map(|(r, s)| pair(r, Some(s)))
            .collect();
        assert_eq!(expected.len(), if equal { 4 } else { 12 });
        for predicate in [format!("r {operator} s"), format!("s {operator} r")] {
            for boundary in ["", "WITH r,s "] {
                let text = format!(
                    "MATCH (a)-[r:R]->(b) WITH r MATCH (c)-[s:R]->(d) \
                     {boundary}WHERE {predicate} RETURN r,s ORDER BY r,s"
                );
                assert_eq!(execute(&text), expected, "{text}");
            }
        }
    }
}

#[test]
fn relationship_values_through_unwind_preserve_duplicates_and_never_equal_non_edges() {
    for (operator, equal) in [("=", true), ("<>", false)] {
        let mut expected = Vec::new();
        for r in 11..=14 {
            for s in 11..=14 {
                if (r == s) == equal {
                    expected.extend([pair(r, Some(s)), pair(r, Some(s))]);
                }
            }
        }
        // The integer 11 is of another domain than every relationship
        // (fgdb-v6ku6): never `=`, always `<>`. Numbers order after
        // relationships; each carried r contributes one 11.
        if !equal {
            for s in 11..=14 {
                for _ in 11..=14 {
                    expected.push(GraphValueRow::from_owned_values(vec![
                        GraphValue::Scalar(CanonicalScalar::Int(11)),
                        GraphValue::Edge(EId(s)),
                    ]));
                }
            }
        }
        let text = format!(
            "MATCH (a)-[r:R]->(b) WITH r UNWIND [r,r,NULL,11] AS saved WITH saved \
             MATCH (c)-[s:R]->(d) WHERE saved {operator} s \
             RETURN saved,s ORDER BY saved,s"
        );
        assert_eq!(execute(&text), expected, "{text}");
    }
}

#[test]
fn optional_relationship_inequality_keeps_the_carried_edge_when_no_witness_exists() {
    // Only edge 14 is a self-loop. It witnesses every other carried edge,
    // but cannot witness itself: ON must run before the left null extension.
    assert_eq!(
        execute(
            "MATCH (a)-[r:R]->(b) WITH r OPTIONAL MATCH (c)-[s:R]->(d) \
             WHERE r <> s AND c = d RETURN r,s ORDER BY r"
        ),
        vec![
            pair(11, Some(14)),
            pair(12, Some(14)),
            pair(13, Some(14)),
            pair(14, None)
        ],
    );
}

#[test]
fn relationship_aggregate_terminals_count_matches_not_null_extensions() {
    for optional in [false, true] {
        let continuation = if optional { "OPTIONAL MATCH" } else { "MATCH" };
        let local = if optional { " AND c = d" } else { "" };
        let text = format!(
            "MATCH (a)-[r:R]->(b) WITH r {continuation} (c)-[s:R]->(d) \
             WHERE r <> s{local} RETURN r,COUNT(*) AS rows,COUNT(s) AS matches,\
             COUNT(DISTINCT s) AS distincts ORDER BY r"
        );
        let query = PreparedGraphPipelineAggregateText::prepare(&text, symbols)
            .unwrap()
            .bind_relation_parameters(&GqlParameters::new())
            .unwrap();
        let result = query
            .execute_governed(
                wide(),
                |pattern, remaining| {
                    pattern.plan().execute_governed_with_identified_properties(
                        7,
                        (1..=3).map(VId),
                        EDGES,
                        |_, tests| Ok::<_, &'static str>(tests.is_empty()),
                        |_, _| Ok(None),
                        remaining,
                        || Ok::<_, usize>(()),
                    )
                },
                || Ok::<_, usize>(()),
            )
            .unwrap();
        assert_eq!(result.value.len(), 4);
        for (r, row) in (11..=14).zip(result.value) {
            let witnesses = EDGES
                .iter()
                .filter(|(s, from, _, to)| s.0 != r && (!optional || from == to))
                .count() as u64;
            assert_eq!(row.keys(), &[GraphValue::Edge(EId(r))]);
            assert_eq!(
                row.values()[0].as_count(),
                Some(witnesses.max(u64::from(optional)))
            );
            assert_eq!(row.values()[1].as_count(), Some(witnesses));
            assert_eq!(row.values()[2].as_count(), Some(witnesses));
        }
    }
}

#[test]
fn relationship_match_predicates_keep_budgets_and_cancellation_atomic() {
    let query = prepare(
        "MATCH (a)-[r:R]->(b) WITH r OPTIONAL MATCH (c)-[s:R]->(d) \
         WHERE r <> s AND c = d RETURN r,s ORDER BY r",
    );
    let mut calls = 0;
    let measured = run(&query, wide(), &mut || {
        calls += 1;
        Ok(())
    })
    .unwrap();
    let caps = [
        measured.rows.snapshot_records,
        measured.rows.result_rows,
        measured.evaluator.work_units,
        measured.evaluator.scratch_entries,
    ];
    assert_eq!(
        run(
            &query,
            GqlQueryPolicy::new(caps[0], caps[1], caps[2], caps[3]),
            &mut || Ok(())
        )
        .unwrap(),
        measured,
    );
    for dimension in 0..4 {
        let mut limits = caps;
        assert!(limits[dimension] > 0);
        limits[dimension] -= 1;
        assert!(
            run(
                &query,
                GqlQueryPolicy::new(limits[0], limits[1], limits[2], limits[3]),
                &mut || Ok(()),
            )
            .is_err()
        );
    }
    for stop in 1..=calls {
        let mut seen = 0;
        let result = run(&query, wide(), &mut || {
            seen += 1;
            if seen == stop { Err(stop) } else { Ok(()) }
        });
        assert!(matches!(result, Err(GqlQueryError::Interrupted(value)) if value == stop));
        assert_eq!(seen, stop);
    }
}

/// Relationships and paths compare by identity in a projection, as in WHERE:
/// parallel relationships between the same endpoints are different, a path
/// compares node by node and relationship by relationship, so a self-loop
/// traversed either way is one path (TCK Comparison1 [14]).
/// A scalar conjunct beside a named path (`id(a) < id(b)`) filters exactly as
/// it does without the path name, and ends at its AND, so a path predicate on
/// either side still binds at the root. The named-path WHERE once read only
/// property atoms, and `id(a)` refused as an unknown variable.
#[test]
fn a_named_path_keeps_scalar_conjuncts_beside_its_path_predicates() {
    let count = |text: &str| execute(text).len();
    // 1->2 twice, 2->3, and the loop 3->3, which id(a) < id(b) drops.
    for text in [
        "MATCH p = (a)-[:R]->(b) WHERE id(a) < id(b) RETURN p",
        "MATCH (a)-[:R]->(b) WHERE id(a) < id(b) RETURN a",
    ] {
        assert_eq!(count(text), 3, "{text}");
    }
    // Trails of one or two hops: three of each pass, the two-hop ones being
    // 11 then 13, 12 then 13 (1 to 3) and 13 then 14 (2 to 3).
    for text in [
        "MATCH p = (a)-[:R*1..2]->(b) WHERE id(a) < id(b) RETURN p",
        "MATCH (a)-[:R*1..2]->(b) WHERE id(a) < id(b) RETURN a",
    ] {
        assert_eq!(count(text), 6, "{text}");
    }
    for text in [
        "MATCH p = (a)-[:R*1..2]->(b) WHERE id(a) < id(b) AND length(p) = 2 RETURN p",
        "MATCH p = (a)-[:R*1..2]->(b) WHERE length(p) = 2 AND id(a) < id(b) RETURN p",
    ] {
        assert_eq!(count(text), 3, "{text}");
    }
}

#[test]
fn relationships_and_paths_compare_by_identity_in_projections() {
    let truth = |value: bool| {
        GraphValueRow::from_owned_values(vec![GraphValue::Scalar(CanonicalScalar::Bool(value))])
    };
    let bag = |text: &str| {
        let mut rows = execute(text);
        rows.sort();
        rows
    };
    // Same endpoints: 11 and 12 are parallel, 13 and the loop 14 alone.
    assert_eq!(
        bag("MATCH (a)-[r:R]->(b) MATCH (a)-[s:R]->(b) RETURN r = s AS same"),
        vec![
            truth(false),
            truth(false),
            truth(true),
            truth(true),
            truth(true),
            truth(true)
        ]
    );
    assert_eq!(
        bag("MATCH (a)-[r:R]->(b) MATCH (a)-[s:R]->(b) RETURN r <> s AS different"),
        vec![
            truth(false),
            truth(false),
            truth(false),
            truth(false),
            truth(true),
            truth(true)
        ]
    );
    assert_eq!(
        bag("MATCH (a)-[r:R]->(b) RETURN CASE WHEN r = r THEN true ELSE false END AS c"),
        vec![truth(true); 4]
    );
    assert_eq!(
        bag("MATCH p = (a)-[:R]->(b) RETURN p = p AS same"),
        vec![truth(true); 4]
    );
    assert_eq!(
        bag("MATCH p1 = (a)-[:R]->(a) MATCH p2 = (a)<-[:R]-(a) RETURN p1 = p2 AS same"),
        vec![truth(true)]
    );
}

#[test]
fn adjacent_matches_bind_the_same_edge_inside_each_undirected_path() {
    // openCypher Match4 [7]. Each physical edge occurs twice in the
    // undirected input, once for each orientation.
    const PREFIX: &str = "MATCH ()-[r:EDGE]-() MATCH p = (n)-[*0..1]-()-[r]-()-[*0..1]-(m)";
    let resolve = |kind, name: &str| {
        (kind == GraphSymbolKind::Relation && name == "EDGE").then_some(GraphSymbol::Relation(R))
    };
    let count = PreparedGraphPipelineAggregateText::prepare(
        &format!("{PREFIX} RETURN count(p) AS c"),
        resolve,
    )
    .unwrap()
    .bind_relation_parameters(&GqlParameters::new())
    .unwrap();
    let witnesses = PreparedGraphSetText::prepare(&format!("{PREFIX} RETURN r,p"), resolve)
        .unwrap()
        .bind_parameters(&GqlParameters::new())
        .unwrap();
    for reverse in [false, true] {
        let edges = [1, 2, 3].map(|id| {
            let (a, b) = if reverse { (id + 1, id) } else { (id, id + 1) };
            (EId(id), VId(a), R, VId(b))
        });
        let read = |pattern: &fgdb_gql::algebra::PreparedGraphPattern<GraphValueRow>, remaining| {
            pattern.plan().execute_governed_with_identified_properties(
                7,
                (1..=4).map(VId),
                edges,
                |_, tests| Ok::<_, &'static str>(tests.is_empty()),
                |_, _| Ok(None),
                remaining,
                || Ok::<_, usize>(()),
            )
        };
        let counts = count
            .execute_governed(wide(), read, || Ok::<_, usize>(()))
            .unwrap()
            .value;
        assert_eq!(counts.len(), 1);
        assert_eq!(counts[0].values()[0].as_count(), Some(32));

        let rows = witnesses
            .execute_governed(wide(), read, || Ok::<_, usize>(()))
            .unwrap()
            .value;
        let mut occurrences = [0; 3];
        for row in rows {
            let [GraphValue::Edge(bound), GraphValue::Path(path)] = row.values() else {
                panic!("expected a relationship and a path");
            };
            assert_eq!(path.steps().iter().filter(|(id, _)| id == bound).count(), 1);
            occurrences[bound.0 as usize - 1] += 1;
        }
        assert_eq!(occurrences, [8, 16, 8]);
    }
}

#[test]
fn parallel_edges_and_optional_failures_keep_the_imported_identity() {
    let rows = |clauses: &str| {
        execute(&format!("{clauses} RETURN r,p ORDER BY r"))
            .iter()
            .map(|row| {
                let [GraphValue::Edge(r), p] = row.values() else {
                    panic!("expected a bound relationship and its nullable path");
                };
                pair(
                    r.0,
                    p.as_path().map(|path| {
                        let [(edge, _)] = path.steps() else {
                            panic!("expected exactly one step");
                        };
                        edge.0
                    }),
                )
            })
            .collect::<Vec<_>>()
    };
    // Parallel edges with equal endpoints correlate separately. Only the
    // self-loop satisfies the optional clause's endpoint constraint.
    assert_eq!(
        rows("MATCH ()-[r:R]->() MATCH p = ()-[r]->()"),
        (11..=14).map(|id| pair(id, Some(id))).collect::<Vec<_>>(),
    );
    assert_eq!(
        rows("MATCH ()-[r:R]->() OPTIONAL MATCH p = (n)-[r]->(n)"),
        vec![
            pair(11, None),
            pair(12, None),
            pair(13, None),
            pair(14, Some(14)),
        ],
    );
    // Two vertices have no loop; their NULL relationship cannot turn into
    // a new relationship when the following required MATCH reads it.
    assert_eq!(
        rows("MATCH (n) OPTIONAL MATCH (n)-[r:R]->(n) MATCH p = ()-[r]->()"),
        vec![pair(14, Some(14))],
    );
}
