//! Aggregate write RETURN consumes the statement's frozen occurrence bag.
//! Expectations enumerate those occurrences, independently of the reducer.
//! The source callbacks below execute native GLA, never a second matcher.

use fgdb_delta_types::{ElementId, LabelId, PropertyKeyId, RelationId};
use fgdb_gql::algebra::{GraphValue, GraphValueRow};
use fgdb_gql::insertion::{GraphInsertPolicy, GraphInsertRequest};
use fgdb_gql::{
    GqlBudgetDimension, GqlParameters, GqlQueryError, GqlQueryExecution, GqlQueryPolicy,
    GraphInsertQueryBatch, GraphInsertQueryError, GraphMutationPolicy, GraphMutationQueryBatch,
    GraphMutationQueryError, GraphSetColumnType, GraphSymbol, GraphSymbolKind,
    PreparedGraphInsertQuery, PreparedGraphInsertQueryText, PreparedGraphMutationQueryText,
    PreparedGraphVertexUpsertQueryText,
};
use fgdb_types::{CanonicalF64, CanonicalPropertyValue, CanonicalScalar, EId, VId};
use std::cell::Cell;
use std::collections::BTreeMap;

const R: RelationId = RelationId(1);
const ITEM: LabelId = LabelId(1);
const P: PropertyKeyId = PropertyKeyId(1);
const Q: PropertyKeyId = PropertyKeyId(2);
type CreateResult =
    Result<GraphInsertQueryBatch, GqlQueryError<GraphInsertQueryError<(), ()>, usize>>;
type Props = BTreeMap<(VId, PropertyKeyId), CanonicalPropertyValue>;

fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(R)),
        (GraphSymbolKind::Label, "Item") => Some(GraphSymbol::Label(ITEM)),
        (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(P)),
        (GraphSymbolKind::Property, "q") => Some(GraphSymbol::Property(Q)),
        _ => None,
    }
}

fn policy(rows: u64) -> GraphInsertPolicy {
    GraphInsertPolicy::new(GqlQueryPolicy::new(0, rows, 2_000_000, 1_000_000), 100, 100)
}

fn identity(request: GraphInsertRequest) -> Result<ElementId, ()> {
    Ok(match request {
        GraphInsertRequest::Vertex { row, vertex } => {
            ElementId::Vertex(VId(100 + row as u128 * 16 + vertex as u128))
        }
        GraphInsertRequest::Edge { row, edge } => {
            ElementId::Edge(EId(1_000 + row as u128 * 16 + edge as u128))
        }
    })
}

fn prepare(text: &str) -> PreparedGraphInsertQuery {
    PreparedGraphInsertQueryText::prepare(text, R, symbols)
        .expect(text)
        .bind_parameters(&GqlParameters::new())
        .expect(text)
}

fn create(
    query: &PreparedGraphInsertQuery,
    policy: GraphInsertPolicy,
    checkpoint: impl FnMut() -> Result<(), usize>,
) -> CreateResult {
    query.execute_governed(
        policy,
        |_, _| -> Result<GqlQueryExecution<GraphValueRow>, GqlQueryError<(), usize>> {
            panic!("source-free CREATE grouping must not invent a graph scan")
        },
        identity,
        checkpoint,
    )
}

fn int(value: i64) -> GraphValue {
    GraphValue::Scalar(CanonicalScalar::Int(value))
}

fn null() -> GraphValue {
    GraphValue::Scalar(CanonicalScalar::Null)
}

fn list(values: Vec<GraphValue>) -> GraphValue {
    GraphValue::List(values.into_boxed_slice())
}

fn rows(execution: &GqlQueryExecution<GraphValueRow>) -> Vec<Vec<GraphValue>> {
    execution
        .value
        .iter()
        .map(|row| row.values().to_vec())
        .collect()
}

#[test]
fn write_aggregates_evaluate_all_predicates_without_consuming_the_function_name() {
    let predicate = "ALL(value IN [n.p] WHERE value > 1)";
    for tail in [
        format!(
            "RETURN count({predicate}) AS known, collect({predicate}) AS flags, \
             sum(ALL n.p) AS total"
        ),
        format!(
            "RETURN count({predicate}) + 0 AS known, collect({predicate}) + [] AS flags, \
             sum(ALL n.p) + 0 AS total"
        ),
        format!(
            "WITH count({predicate}) AS known, collect({predicate}) AS flags, \
             sum(ALL n.p) AS total RETURN known,flags,total"
        ),
    ] {
        let text = format!("UNWIND [1,2,3] AS x CREATE (n:Item {{p:x}}) {tail}");
        let batch = create(&prepare(&text), policy(100), || Ok(())).unwrap();
        assert_eq!(batch.insertion().stats().created_vertices, 3, "{text}");
        assert_eq!(
            rows(batch.returning()),
            vec![vec![
                int(3),
                list(
                    [false, true, true]
                        .map(|value| GraphValue::Scalar(CanonicalScalar::Bool(value)))
                        .to_vec()
                ),
                int(6),
            ]],
            "{text}"
        );
    }
}

#[test]
fn computed_write_return_pages_never_limit_the_statements_effects() {
    let query = prepare(
        "UNWIND [1,2,3] AS x CREATE (n:Item {p:x}) \
         RETURN n.p AS p,count(*) AS occurrences ORDER BY p SKIP (2 - 1) LIMIT 3 - 2",
    );
    let batch = create(&query, policy(1), || Ok(())).unwrap();
    assert_eq!(batch.insertion().stats().created_vertices, 3);
    assert_eq!(rows(batch.returning()), vec![vec![int(2), int(1)]]);

    let query =
        prepare("UNWIND [1,2,3] AS x CREATE (n:Item {p:x}) RETURN count(*) AS n LIMIT (1 - 1)");
    let batch = create(&query, policy(0), || Ok(())).unwrap();
    assert_eq!(batch.insertion().stats().created_vertices, 3);
    assert!(batch.returning().value.is_empty());
}

#[test]
fn computed_write_with_ordering_preserves_pages_groups_and_frozen_property_columns() {
    for (statement, created, expected) in [
        (
            "UNWIND [3,1,2] AS x CREATE (n {p:x}) \
             WITH n.p AS p ORDER BY -p SKIP 1 LIMIT 1 RETURN p",
            3,
            vec![vec![int(2)]],
        ),
        (
            "UNWIND [3,1,2] AS x CREATE (n {p:x}) \
             WITH n AS saved ORDER BY -saved.p SKIP 1 LIMIT 1 RETURN saved.p AS p",
            3,
            vec![vec![int(2)]],
        ),
        (
            "UNWIND [3,1,2] AS x CREATE (n {p:x}) \
             WITH n.p AS p ORDER BY p%2 LIMIT 2 RETURN p",
            3,
            vec![vec![int(1)], vec![int(2)]],
        ),
        (
            "UNWIND [3,1,2] AS x CREATE (n {p:x}) \
             WITH n.p AS p ORDER BY n.p * -1 LIMIT 1 RETURN p",
            3,
            vec![vec![int(3)]],
        ),
        (
            "UNWIND [3,1,2] AS x CREATE (n {p:x}) \
             WITH n,n.p AS p ORDER BY n.p * -1 LIMIT 1 RETURN n.p AS p",
            3,
            vec![vec![int(3)]],
        ),
        (
            "UNWIND [3,1,2] AS x CREATE (n {p:x,q:x*10}) \
             WITH n.p AS score,n AS saved ORDER BY n.p * -1 LIMIT 1 RETURN saved.q AS q",
            3,
            vec![vec![int(30)]],
        ),
        (
            "UNWIND [3,1,1,2] AS x CREATE (n {p:x}) \
             WITH DISTINCT n.p AS p ORDER BY n.p * -1 RETURN p",
            4,
            vec![vec![int(1)], vec![int(2)], vec![int(3)]],
        ),
        (
            "UNWIND [3,1,1,2] AS x CREATE (n {p:x}) \
             WITH n.p AS p,count(*) AS copies \
             ORDER BY p+copies DESC,-p LIMIT 2 RETURN p,copies",
            4,
            vec![vec![int(2), int(1)], vec![int(3), int(1)]],
        ),
        (
            "UNWIND [3,1,1,2] AS x CREATE (n {p:x}) \
             WITH n.p AS p,count(*) AS copies \
             ORDER BY p+copies DESC,-p LIMIT 2 RETURN p,copies ORDER BY p DESC",
            4,
            vec![vec![int(3), int(1)], vec![int(2), int(1)]],
        ),
        (
            "UNWIND [3,1,1,2] AS x CREATE (n {p:x}) \
             WITH n.p AS p,count(*) AS copies ORDER BY p+copies DESC,-p \
             RETURN collect(p) AS ranked",
            4,
            vec![vec![list(vec![int(3), int(2), int(1)])]],
        ),
        (
            "UNWIND [3,1,2] AS x CREATE (n {p:x}) \
             WITH n AS saved,count(*) AS copies ORDER BY -saved.p LIMIT 1 \
             UNWIND [saved.p,copies] AS part RETURN sum(part) AS total",
            3,
            vec![vec![int(4)]],
        ),
        (
            "UNWIND [3,1,2] AS x CREATE (n {p:x}) \
             WITH n.p AS n ORDER BY n+1 LIMIT 1 RETURN n",
            3,
            vec![vec![int(1)]],
        ),
    ] {
        let query = prepare(statement);
        let batch = create(&query, policy(expected.len() as u64), || Ok(())).expect(statement);
        let actual = rows(batch.returning());
        let numeric: Vec<Vec<_>> = actual
            .iter()
            .map(|row| {
                row.iter()
                    .map(|value| match value {
                        GraphValue::Scalar(CanonicalScalar::Int(value)) => Some(*value),
                        _ => None,
                    })
                    .collect()
            })
            .collect();
        assert_eq!(actual, expected, "{statement}; integer cells: {numeric:?}");
        assert_eq!(
            batch.insertion().stats().created_vertices,
            created,
            "{statement}"
        );
        assert_eq!(batch.returning().rows.snapshot_records, 0, "{statement}");
        assert!(
            query
                .columns()
                .iter()
                .all(|name| !name.starts_with("__fg_"))
        );
    }
}

#[test]
fn computed_write_with_ordering_rebinds_parameters_and_reaches_each_write_front_end() {
    use fgdb_gql::{
        PreparedGraphEdgeMergeQueryText, PreparedGraphEdgeUpsertQueryText,
        PreparedGraphWriteChainText,
    };

    let statement = "UNWIND [3,1,2] AS x CREATE (n {p:x}) \
                     WITH n.p AS p ORDER BY p*$direction LIMIT 2 RETURN p";
    let template = PreparedGraphInsertQueryText::prepare(statement, R, symbols).unwrap();
    let descending = GqlParameters::new().with_int64("direction", -1).unwrap();
    let ascending = GqlParameters::new().with_int64("direction", 1).unwrap();
    let down = template.bind_parameters(&descending).unwrap();
    let up = template.bind_parameters(&ascending).unwrap();
    assert_ne!(down.canonical_bytes(), up.canonical_bytes());
    for (query, expected) in [(&down, [2, 3]), (&up, [1, 2])] {
        let batch = create(query, policy(2), || Ok(())).unwrap();
        assert_eq!(
            rows(batch.returning()),
            expected
                .into_iter()
                .map(|p| vec![int(p)])
                .collect::<Vec<_>>()
        );
        assert_eq!(query.columns(), &["p"]);
        assert_eq!(batch.insertion().stats().created_vertices, 3);
    }

    let vertex = PreparedGraphVertexUpsertQueryText::prepare(
        "MERGE (n:Item {p:1}) SET n.q=2 \
         WITH n.q AS q ORDER BY q*$direction RETURN q",
        R,
        symbols,
    )
    .unwrap()
    .bind_parameters(&descending)
    .unwrap();
    assert_eq!(vertex.columns(), &["q"]);
    let edge = PreparedGraphEdgeMergeQueryText::prepare(
        "MATCH (a),(b) MERGE (a)-[r:R {p:1}]->(b) \
         WITH r.p AS p ORDER BY p*$direction RETURN p",
        R,
        symbols,
    )
    .unwrap()
    .bind_parameters(&descending)
    .unwrap();
    assert_eq!(edge.columns(), &["p"]);
    let upsert = PreparedGraphEdgeUpsertQueryText::prepare(
        "MATCH (a),(b) MERGE (a)-[r:R]->(b) ON CREATE SET r.p=1 \
         WITH r.p AS p ORDER BY p*$direction RETURN p",
        R,
        symbols,
    )
    .unwrap()
    .bind_parameters(&descending)
    .unwrap();
    assert_eq!(upsert.columns(), &["p"]);
    let empty = GqlParameters::new();
    for text in [
        "UNWIND [1,2] AS x MERGE (n:Item {p:x}) \
         WITH n.p AS p ORDER BY p*$direction RETURN p",
        "CREATE (a {p:1}),(b {p:2}) MERGE (a)-[r:R {p:3}]->(b) \
         WITH r.p AS p ORDER BY p*$direction RETURN p",
        "CREATE (n {p:1}) WITH n ORDER BY -n.p \
         SET n.q=2 RETURN n.q AS p",
    ] {
        let chain = PreparedGraphWriteChainText::prepare(text, R, symbols)
            .expect(text)
            .bind_parameters(if text.contains("$direction") {
                &descending
            } else {
                &empty
            })
            .expect(text);
        assert_eq!(chain.columns(), &["p"], "{text}");
    }
}

#[test]
fn computed_write_ordering_ranks_completed_groups_and_keeps_private_cells_private() {
    // A property alias keeps its stored-value domain in the resolved ORDER
    // scope. COALESCE must consume that operand once, including when nested
    // in arithmetic or a lazy CASE arm, and leave the surrounding operators
    // to their ordinary precedence rules.
    for rank in [
        "coalesce(key,0)+copies",
        "(coalesce(key,0))+copies",
        "coalesce(NULL,coalesce(key,0))+copies",
        "coalesce(key,0)*2+copies-coalesce(key,0)",
        "CASE WHEN copies>0 THEN coalesce(key,0) ELSE 1/0 END+copies",
        "coalesce(CASE WHEN key IS NULL THEN 0 ELSE key END,1/0)+copies",
    ] {
        let statement = format!(
            "UNWIND [1,1,2,3,3,3,NULL] AS x CREATE (n:Item {{p:x}}) \
             RETURN n.p AS key,count(*) AS copies \
             ORDER BY {rank} DESC,-key ASC NULLS FIRST SKIP 1 LIMIT 2"
        );
        let query = prepare(&statement);
        assert_eq!(query.columns(), &["key", "copies"]);
        let batch = create(&query, policy(2), || Ok(())).expect(&statement);
        assert_eq!(
            rows(batch.returning()),
            vec![vec![int(2), int(1)], vec![int(1), int(2)]],
            "{statement}"
        );
        assert_eq!(batch.insertion().stats().created_vertices, 7);
        assert_eq!(batch.returning().rows.result_rows, 2);
        assert_eq!(batch.returning().rows.snapshot_records, 0);
    }

    // DISTINCT acts on visible values, never on appended rank cells.
    let distinct = prepare(
        "UNWIND [1,2,1,3,2] AS x CREATE (n {p:x}) \
         RETURN DISTINCT n.p AS p ORDER BY -p,-p DESC SKIP 1 LIMIT 1",
    );
    let batch = create(&distinct, policy(1), || Ok(())).unwrap();
    assert_eq!(rows(batch.returning()), vec![vec![int(2)]]);
    assert_eq!(batch.insertion().stats().created_vertices, 5);

    let repeated_source =
        prepare("UNWIND [1,3,2] AS x CREATE (n {p:x}) RETURN n.p AS p ORDER BY n.p * -1");
    let alias = prepare("UNWIND [1,3,2] AS x CREATE (n {p:x}) RETURN n.p AS p ORDER BY p * -1");
    assert_eq!(repeated_source.canonical_bytes(), alias.canonical_bytes());
    assert_eq!(
        rows(create(&alias, policy(3), || Ok(())).unwrap().returning()),
        vec![vec![int(3)], vec![int(2)], vec![int(1)]],
    );
    assert_ne!(
        alias.canonical_bytes(),
        prepare("UNWIND [1,3,2] AS x CREATE (n {p:x}) RETURN n.p AS p ORDER BY p * 1")
            .canonical_bytes(),
    );

    let named = prepare("UNWIND [3,1,2] AS x CREATE (:Item) RETURN x AS value ORDER BY value");
    for text in [
        "UNWIND [3,1,2] AS x CREATE (:Item) RETURN x AS value ORDER BY x",
        "UNWIND [3,1,2] AS x CREATE (:Item) RETURN `x` AS value ORDER BY x",
    ] {
        let repeated = prepare(text);
        assert_eq!(repeated.canonical_bytes(), named.canonical_bytes());
        assert_eq!(
            rows(create(&repeated, policy(3), || Ok(())).unwrap().returning()),
            vec![vec![int(1)], vec![int(2)], vec![int(3)]],
        );
    }

    // An output alias takes precedence over the pre-write graph binding.
    let shadowed = prepare("UNWIND [3,1,2] AS x CREATE (n {p:x}) RETURN n.p AS n ORDER BY n+1");
    assert_eq!(shadowed.columns(), &["n"]);
    assert_eq!(
        rows(create(&shadowed, policy(3), || Ok(())).unwrap().returning()),
        vec![vec![int(1)], vec![int(2)], vec![int(3)]],
    );

    // Returning the unchanged identity alongside its property must retain
    // the old projected-column path, with no newly required point reader.
    let projected_property =
        prepare("UNWIND [3,1,2] AS x CREATE (n {p:x}) RETURN n,n.p AS p ORDER BY n.p");
    let projected_alias =
        prepare("UNWIND [3,1,2] AS x CREATE (n {p:x}) RETURN n,n.p AS p ORDER BY p");
    assert_eq!(
        projected_property.canonical_bytes(),
        projected_alias.canonical_bytes(),
    );
    assert_eq!(
        rows(
            create(&projected_property, policy(3), || Ok(()))
                .unwrap()
                .returning()
        ),
        vec![
            vec![GraphValue::Vertex(VId(116)), int(1)],
            vec![GraphValue::Vertex(VId(132)), int(2)],
            vec![GraphValue::Vertex(VId(100)), int(3)],
        ],
    );
}

#[test]
fn computed_write_ordering_preserves_failures_and_shared_resource_boundaries() {
    for text in [
        "UNWIND [1,2,3] AS x CREATE (n {p:x}) RETURN n.p AS p ORDER BY 1/(3-p) LIMIT 0",
        "UNWIND [1,2,3] AS x CREATE (n {p:x}) RETURN n.p AS p,count(*) AS c \
         ORDER BY c/(3-p) LIMIT 0",
    ] {
        assert!(
            matches!(
                create(&prepare(text), policy(0), || Ok(())),
                Err(GqlQueryError::Source(GraphInsertQueryError::Returning(_)))
            ),
            "{text}"
        );
    }

    let query = prepare(
        "UNWIND [1,1,2,3] AS x CREATE (n {p:x}) \
         RETURN n.p AS p,count(*) AS c ORDER BY p+c DESC LIMIT 1",
    );
    let visits = Cell::new(0_usize);
    let baseline = create(&query, policy(1), || {
        visits.set(visits.get() + 1);
        Ok(())
    })
    .unwrap();
    let stats = baseline.returning().evaluator;
    let exact = GraphInsertPolicy::new(
        GqlQueryPolicy::new(0, 1, stats.work_units, stats.scratch_entries),
        100,
        100,
    );
    assert_eq!(
        create(&query, exact, || Ok(())).unwrap().returning(),
        baseline.returning()
    );
    for limits in [
        GqlQueryPolicy::new(0, 1, stats.work_units - 1, stats.scratch_entries),
        GqlQueryPolicy::new(0, 1, stats.work_units, stats.scratch_entries - 1),
    ] {
        assert!(matches!(
            create(&query, GraphInsertPolicy::new(limits, 100, 100), || Ok(())),
            Err(GqlQueryError::Evaluator(_))
        ));
    }
    let stop = visits.get() - 1;
    let observed = Cell::new(0_usize);
    assert!(matches!(
        create(&query, policy(1), || {
            let at = observed.get();
            observed.set(at + 1);
            if at == stop { Err(at) } else { Ok(()) }
        }),
        Err(GqlQueryError::Interrupted(at)) if at == stop
    ));
    assert_eq!(
        create(&query, policy(1), || Ok(())).unwrap().returning(),
        baseline.returning()
    );
}

#[test]
fn computed_write_ordering_cannot_capture_unreturned_bindings() {
    for text in [
        "UNWIND [1,2] AS x CREATE (:Item) RETURN x+1 AS value ORDER BY x",
        "CREATE (n:Item {p:1,q:2}) RETURN n.p AS p ORDER BY n.q+1",
        "CREATE (n:Item {p:1,q:2}) RETURN DISTINCT n.p AS p ORDER BY n.q+1",
        "CREATE (n:Item {p:1}) RETURN count(*) AS c ORDER BY n.p+1",
        "CREATE (n:Item {p:1,q:2}) WITH n.p AS p ORDER BY n.q+1 RETURN p",
        "CREATE (n:Item {p:1,q:2}) WITH DISTINCT n.p AS p ORDER BY n.q+1 RETURN p",
        "CREATE (n:Item {p:1}) WITH n.p+1 AS p ORDER BY n.p+1*2 RETURN p",
        "CREATE (n:Item {p:1}) WITH n.p AS p ORDER BY -p RETURN n.p",
        "CREATE (n:Item {p:1}) WITH n.p AS p RETURN n.p",
        "CREATE (n:Item {p:1}) WITH n.p AS p ORDER BY -p RETURN -n.p",
        "CREATE (n:Item {p:1}) WITH n.p AS p RETURN -n.p",
    ] {
        let calls = Cell::new(0);
        let result = PreparedGraphInsertQueryText::prepare(text, R, |kind, name: &str| {
            calls.set(calls.get() + 1);
            symbols(kind, name)
        });
        assert!(result.is_err(), "{text}");
        assert_eq!(calls.get(), 0, "refuse before catalog access: {text}");
    }
}

#[test]
fn computed_ordering_binds_each_write_return_front_end_and_its_parameters() {
    use fgdb_gql::{
        PreparedGraphEdgeMergeQueryText, PreparedGraphEdgeUpsertQueryText,
        PreparedGraphWriteChainText,
    };

    let arguments = GqlParameters::new().with_int64("direction", -1).unwrap();
    let calls = Cell::new(0_usize);
    let template = PreparedGraphInsertQueryText::prepare(
        "UNWIND [3,1,2] AS x CREATE (n {p:x}) RETURN n.p AS p ORDER BY p*$direction",
        R,
        |kind, name: &str| {
            calls.set(calls.get() + 1);
            symbols(kind, name)
        },
    )
    .unwrap();
    let catalog_calls = calls.get();
    let descending = template.bind_parameters(&arguments).unwrap();
    let ascending = template
        .bind_parameters(&GqlParameters::new().with_int64("direction", 1).unwrap())
        .unwrap();
    assert_eq!(
        calls.get(),
        catalog_calls,
        "bind never re-enters the catalog"
    );
    assert_ne!(descending.canonical_bytes(), ascending.canonical_bytes());
    assert_eq!(
        rows(
            create(&descending, policy(3), || Ok(()))
                .unwrap()
                .returning()
        ),
        vec![vec![int(3)], vec![int(2)], vec![int(1)]],
    );

    let vertex = PreparedGraphVertexUpsertQueryText::prepare(
        "MERGE (n:Item {p:1}) SET n.q=2 RETURN n.q AS q ORDER BY q*$direction",
        R,
        symbols,
    )
    .unwrap()
    .bind_parameters(&arguments)
    .unwrap();
    assert_eq!(vertex.columns(), &["q"]);
    let edge = PreparedGraphEdgeMergeQueryText::prepare(
        "MATCH (a),(b) MERGE (a)-[r:R {p:1}]->(b) RETURN r.p AS p ORDER BY p*$direction",
        R,
        symbols,
    )
    .unwrap()
    .bind_parameters(&arguments)
    .unwrap();
    assert_eq!(edge.columns(), &["p"]);
    let upsert = PreparedGraphEdgeUpsertQueryText::prepare(
        "MATCH (a),(b) MERGE (a)-[r:R]->(b) ON CREATE SET r.p=1 \
         RETURN r.p AS p ORDER BY p*$direction",
        R,
        symbols,
    )
    .unwrap()
    .bind_parameters(&arguments)
    .unwrap();
    assert_eq!(upsert.columns(), &["p"]);
    for text in [
        "UNWIND [1,2] AS x MERGE (n:Item {p:x}) RETURN n.p AS p ORDER BY p*$direction",
        "CREATE (a {p:1}),(b {p:2}) MERGE (a)-[r:R {p:3}]->(b) \
         RETURN r.p AS p ORDER BY p*$direction",
        "CREATE (n {p:1}) WITH n SET n.q=2 RETURN n.q AS p ORDER BY p*$direction",
    ] {
        let chain = PreparedGraphWriteChainText::prepare(text, R, symbols)
            .expect(text)
            .bind_parameters(&arguments)
            .expect(text);
        assert_eq!(chain.columns(), &["p"], "{text}");
    }
}

#[test]
fn computed_write_ordering_reads_returned_elements_at_the_final_statement_cut() {
    use fgdb_gql::insertion::GraphInsertIntent;

    let vertices = [VId(1), VId(2)];
    let properties = Props::from([
        ((vertices[0], P), CanonicalScalar::Int(5).into()),
        ((vertices[1], P), CanonicalScalar::Int(10).into()),
    ]);
    for text in [
        "MATCH (n) SET n.p=-n.p RETURN DISTINCT n AS saved ORDER BY -saved.p LIMIT 1",
        "MATCH (n) SET n.p=-n.p RETURN DISTINCT n AS saved \
         ORDER BY coalesce(saved.missing,0)-saved.p LIMIT 1",
    ] {
        let batch = mutate(text, &vertices, &[], &properties).unwrap();
        assert_eq!(
            rows(batch.returning()),
            vec![vec![GraphValue::Vertex(vertices[0])]],
            "{text}"
        );
        assert_eq!(batch.mutation().stats().effects, 2, "{text}");
    }

    for text in [
        "UNWIND [3,1,2] AS x CREATE (n {p:x}) RETURN n ORDER BY -n.p",
        "UNWIND [3,1,2] AS x CREATE (n {p:x}) RETURN DISTINCT n AS saved ORDER BY -saved.p",
    ] {
        let query = prepare(text);
        // Pure proposals cannot read identities that have not been staged.
        assert!(create(&query, policy(3), || Ok(())).is_err(), "{text}");
        let collection = query
            .collect_governed_over(
                None,
                policy(3),
                |_: &fgdb_gql::algebra::PreparedGraphPattern<GraphValueRow>,
                 _: GqlQueryPolicy|
                 -> Result<GqlQueryExecution<GraphValueRow>, GqlQueryError<(), usize>> {
                    Err(GqlQueryError::Source(()))
                },
                identity,
                || Ok(()),
            )
            .unwrap();
        let (insertion, output) = collection.into_parts();
        assert_eq!(insertion.stats().created_vertices, 3);
        assert!(
            insertion
                .intents()
                .iter()
                .all(|intent| matches!(intent, GraphInsertIntent::Vertex { .. }))
        );
        let mut properties = Props::new();
        for intent in insertion.intents() {
            if let GraphInsertIntent::Vertex {
                vertex,
                properties: values,
                ..
            } = intent
            {
                for (key, value) in values {
                    properties.insert((*vertex, *key), value.clone());
                }
            }
        }
        // The real host stages this complete native intent bag before the
        // output phase. Supply exactly those records at the same boundary.
        let returned = output
            .finish_governed_reading::<(), usize>(
                |element, key| {
                    assert!(
                        matches!(element, ElementId::Vertex(_)),
                        "only vertex property reads in this fixture"
                    );
                    Ok(match element {
                        ElementId::Vertex(vertex) => properties.get(&(vertex, key)).cloned(),
                        ElementId::Edge(_) => None,
                    })
                },
                || Ok(()),
            )
            .unwrap();
        assert_eq!(
            rows(&returned),
            vec![
                vec![GraphValue::Vertex(VId(100))],
                vec![GraphValue::Vertex(VId(132))],
                vec![GraphValue::Vertex(VId(116))],
            ],
            "{text}"
        );
    }
}

#[test]
fn create_groups_actual_frozen_identities_and_null_keys() {
    let query = prepare(
        "UNWIND [1,1,2,NULL] AS x CREATE (n:Item {p:x}) \
         RETURN n.p AS key,count(*) AS occurrences,count(n.p) AS nonnull, \
         sum(n.p) AS total,collect(n) AS nodes,collect(DISTINCT n.p) AS values \
         ORDER BY key NULLS LAST",
    );
    assert_eq!(
        query.column_types(),
        &[
            GraphSetColumnType::Stored,
            GraphSetColumnType::Scalar,
            GraphSetColumnType::Scalar,
            GraphSetColumnType::Scalar,
            GraphSetColumnType::List,
            GraphSetColumnType::List,
        ],
    );
    let batch = create(&query, policy(3), || Ok(())).unwrap();
    assert_eq!(
        rows(batch.returning()),
        vec![
            vec![
                int(1),
                int(2),
                int(2),
                int(2),
                list(vec![
                    GraphValue::Vertex(VId(100)),
                    GraphValue::Vertex(VId(116))
                ]),
                list(vec![int(1)]),
            ],
            vec![
                int(2),
                int(1),
                int(1),
                int(2),
                list(vec![GraphValue::Vertex(VId(132))]),
                list(vec![int(2)]),
            ],
            vec![
                null(),
                int(1),
                int(0),
                null(),
                list(vec![GraphValue::Vertex(VId(148))]),
                list(vec![]),
            ],
        ],
    );
    assert_eq!(batch.insertion().stats().created_vertices, 4);
    assert_eq!(batch.returning().rows.result_rows, 3);
    assert_eq!(batch.returning().rows.snapshot_records, 0);
}

#[test]
fn all_native_scalar_and_collection_aggregates_keep_occurrence_and_distinct_semantics() {
    let query = prepare(
        "UNWIND [1,3,3,NULL] AS x CREATE (n {p:x}) \
         RETURN count(*) AS rows,count(n.p) AS nonnull,count(DISTINCT n.p) AS unique, \
         sum(n.p) AS total,sum(DISTINCT n.p) AS unique_total,min(n.p) AS lo,max(n.p) AS hi, \
         collect(n.p) AS values,collect(DISTINCT n.p) AS unique_values",
    );
    let batch = create(&query, policy(1), || Ok(())).unwrap();
    assert_eq!(
        rows(batch.returning()),
        vec![vec![
            int(4),
            int(3),
            int(2),
            int(7),
            int(4),
            int(1),
            int(3),
            list(vec![int(1), int(3), int(3)]),
            list(vec![int(1), int(3)]),
        ]],
    );
    assert_eq!(batch.insertion().stats().created_vertices, 4);

    // Exact native binary64 accumulation keeps the small term, even when an
    // ordinary left-to-right floating sum would lose it.
    let floating = create(
        &prepare(
            "UNWIND [1.0,9007199254740992.0,-9007199254740992.0] AS x \
             CREATE (n {p:x}) RETURN sum(n.p) AS total,avg(n.p) AS mean",
        ),
        policy(1),
        || Ok(()),
    )
    .unwrap();
    assert_eq!(
        rows(floating.returning()),
        vec![vec![
            GraphValue::Scalar(CanonicalScalar::Float(CanonicalF64::new(1.0))),
            GraphValue::Scalar(CanonicalScalar::Float(CanonicalF64::new(1.0 / 3.0))),
        ]],
    );
}

#[test]
fn empty_keyless_and_grouped_sources_keep_native_empty_group_semantics() {
    let global = create(
        &prepare(
            "UNWIND [] AS x CREATE (n {p:x}) \
             RETURN count(*) AS rows,count(n.p) AS nonnull,sum(n.p) AS total, \
             min(n.p) AS lo,max(n.p) AS hi,collect(n) AS nodes,avg(n.p) AS mean",
        ),
        policy(1),
        || Ok(()),
    )
    .unwrap();
    assert_eq!(global.insertion().stats().created_vertices, 0);
    assert_eq!(
        rows(global.returning()),
        vec![vec![
            int(0),
            int(0),
            null(),
            null(),
            null(),
            list(vec![]),
            null()
        ]],
    );
    let grouped = create(
        &prepare("UNWIND [] AS x CREATE (n {p:x}) RETURN n.p AS p,count(*) AS rows"),
        policy(0),
        || Ok(()),
    )
    .unwrap();
    assert!(grouped.returning().value.is_empty());
    assert_eq!(grouped.insertion().stats().created_vertices, 0);
}

fn mutate(
    text: &str,
    vertices: &[VId],
    edges: &[(VId, RelationId, VId)],
    properties: &Props,
) -> Result<GraphMutationQueryBatch, GqlQueryError<GraphMutationQueryError<()>, ()>> {
    let query = PreparedGraphMutationQueryText::prepare(text, R, symbols)
        .expect(text)
        .bind_parameters(&GqlParameters::new())
        .expect(text);
    query.execute_governed(
        GraphMutationPolicy::new(GqlQueryPolicy::new(1_000, 1, 2_000_000, 1_000_000), 100),
        |selection, budget| {
            selection.plan().execute_governed_with_properties(
                (vertices.len() + edges.len()) as u64,
                vertices.iter().copied(),
                edges.iter().copied(),
                |vertex, predicates| {
                    Ok::<_, ()>(predicates.iter().all(|predicate| {
                        predicate.matches_borrowed(
                            [],
                            properties.iter().filter_map(|(&(owner, key), value)| {
                                (owner == vertex).then_some((key, value))
                            }),
                        )
                    }))
                },
                |vertex, key| Ok(properties.get(&(vertex, key))),
                budget,
                || Ok::<_, ()>(()),
            )
        },
        || Ok(()),
    )
}

#[test]
fn mutation_groups_post_statement_values_and_duplicate_matches_without_rematching() {
    let properties = Props::from([
        ((VId(1), P), CanonicalScalar::Int(5).into()),
        ((VId(2), P), CanonicalScalar::Int(7).into()),
        ((VId(3), P), CanonicalScalar::Int(11).into()),
    ]);
    let edges = [
        (VId(1), R, VId(2)),
        (VId(1), R, VId(2)),
        (VId(1), R, VId(3)),
    ];
    let batch = mutate(
        "MATCH (a)-[:R]->(b) SET a.p=a.p+1,b.q=0 \
         RETURN a.p AS p,count(*) AS matches,count(DISTINCT b) AS neighbors, \
         sum(b.p) AS total,collect(b.q) AS assigned",
        &[VId(1), VId(2), VId(3)],
        &edges,
        &properties,
    )
    .unwrap();
    assert_eq!(
        rows(batch.returning()),
        vec![vec![
            int(6),
            int(3),
            int(2),
            int(25),
            list(vec![int(0), int(0), int(0)])
        ]],
    );
    assert_eq!(batch.mutation().stats().effects, 3);
    assert_eq!(batch.mutation().stats().selection.result_rows, 3);
    assert_eq!(batch.returning().rows.result_rows, 1);
    assert_eq!(batch.returning().rows.snapshot_records, 6);

    let empty = mutate(
        "MATCH (n {p:99}) SET n.q=1 RETURN count(*) AS rows,sum(n.p) AS total",
        &[VId(1), VId(2), VId(3)],
        &edges,
        &properties,
    )
    .unwrap();
    assert_eq!(rows(empty.returning()), vec![vec![int(0), null()]]);
    assert_eq!(empty.mutation().stats().effects, 0);
}

#[test]
fn ordering_paging_and_zero_final_allowance_never_limit_effects() {
    let query = prepare(
        "UNWIND [3,1,2,1] AS x CREATE (n {p:x}) \
         RETURN n.p AS p,count(*) AS rows ORDER BY p DESC SKIP 1 LIMIT 1",
    );
    let batch = create(&query, policy(1), || Ok(())).unwrap();
    assert_eq!(rows(batch.returning()), vec![vec![int(2), int(1)]]);
    assert_eq!(batch.insertion().stats().created_vertices, 4);

    let hidden = prepare(
        "UNWIND [3,1,2,1] AS x CREATE (n {p:x}) \
         RETURN count(*) AS rows,sum(n.p) AS total LIMIT 0",
    );
    let batch = create(&hidden, policy(0), || Ok(())).unwrap();
    assert!(batch.returning().value.is_empty());
    assert_eq!(batch.insertion().stats().created_vertices, 4);

    let error = create(
        &prepare("UNWIND [1,2,3] AS x CREATE (n {p:x}) RETURN count(*) AS rows"),
        policy(0),
        || Ok(()),
    )
    .unwrap_err();
    assert!(matches!(
        error,
        GqlQueryError::Rows(error) if error.dimension == GqlBudgetDimension::ResultRows
    ));
}

#[test]
fn late_argument_and_output_conversion_errors_survive_limit_zero() {
    for statement in [
        "UNWIND [1,2] AS x CREATE (n {p:x}) RETURN sum(10/(2-n.p)) AS broken LIMIT 0",
        "UNWIND [1,'bad'] AS x CREATE (n {p:x}) RETURN sum(n.p) AS broken LIMIT 0",
        "UNWIND [9223372036854775807,1] AS x CREATE (n {p:x}) RETURN sum(n.p) AS wide LIMIT 0",
    ] {
        let error = create(&prepare(statement), policy(0), || Ok(())).unwrap_err();
        assert!(
            matches!(
                error,
                GqlQueryError::Source(GraphInsertQueryError::Returning(_))
            ),
            "{statement}: {error:?}"
        );
    }
    // An integer AVG converts to its row value without failing: openCypher's
    // Float, the binary64 nearest the exact mean (fgdb-y255t), here 4/3.
    let exact = "UNWIND [1,1,2] AS x CREATE (n {p:x}) RETURN avg(n.p) AS mean";
    assert!(
        create(&prepare(&format!("{exact} LIMIT 0")), policy(0), || Ok(()))
            .unwrap()
            .returning()
            .value
            .is_empty()
    );
    assert_eq!(
        rows(
            create(&prepare(exact), policy(1), || Ok(()))
                .unwrap()
                .returning()
        ),
        vec![vec![GraphValue::Scalar(CanonicalScalar::Float(
            CanonicalF64::new(4.0 / 3.0)
        ))]],
    );
}

#[test]
fn grouping_continues_the_complete_write_work_and_scratch_allowances() {
    let query = prepare(
        "UNWIND [1,2,2,3] AS x CREATE (n {p:x}) \
         RETURN count(*) AS rows,sum(n.p) AS total,collect(n) AS nodes",
    );
    let baseline = create(&query, policy(1), || Ok(())).unwrap();
    let stats = baseline.returning().evaluator;
    let exact = GraphInsertPolicy::new(
        GqlQueryPolicy::new(0, 1, stats.work_units, stats.scratch_entries),
        100,
        100,
    );
    let repeated = create(&query, exact, || Ok(())).unwrap();
    assert_eq!(repeated.returning(), baseline.returning());
    assert_eq!(repeated.insertion(), baseline.insertion());
    for policy in [
        GraphInsertPolicy::new(
            GqlQueryPolicy::new(0, 1, stats.work_units - 1, stats.scratch_entries),
            100,
            100,
        ),
        GraphInsertPolicy::new(
            GqlQueryPolicy::new(0, 1, stats.work_units, stats.scratch_entries - 1),
            100,
            100,
        ),
    ] {
        assert!(matches!(
            create(&query, policy, || Ok(())),
            Err(GqlQueryError::Evaluator(_))
        ));
    }
}

#[test]
fn cancelled_grouping_retries_from_frozen_definition_without_partial_output() {
    let query =
        prepare("UNWIND [1,2,2,3] AS x CREATE (n {p:x}) RETURN n.p AS p,collect(n) AS nodes");
    let visits = Cell::new(0_usize);
    let expected = create(&query, policy(3), || {
        visits.set(visits.get() + 1);
        Ok(())
    })
    .unwrap();
    for stop in [0, visits.get() / 2, visits.get() - 1] {
        let observed = Cell::new(0_usize);
        let result = create(&query, policy(3), || {
            let at = observed.get();
            observed.set(at + 1);
            if at == stop { Err(stop) } else { Ok(()) }
        });
        assert!(matches!(result, Err(GqlQueryError::Interrupted(at)) if at == stop));
        let retried = create(&query, policy(3), || Ok(())).unwrap();
        assert_eq!(retried.returning(), expected.returning());
        assert_eq!(retried.insertion(), expected.insertion());
    }
}

#[test]
fn malformed_aggregate_forms_refuse_before_catalog_access_for_every_write_family() {
    for text in [
        "CREATE (n:Item {p:1}) RETURN sum(n)",
        "CREATE (n:Item {p:1}) RETURN count(DISTINCT *)",
        // A compound summary is a valid form (cd3f2a84); an identity is
        // still never a numeric argument, inside a compound item or not.
        "CREATE (n:Item {p:1}) RETURN sum(n)+1",
        "CREATE (n:Item {p:1}) RETURN count(*) AS same,max(n.p) AS same",
        // rand() in an aggregate's argument is a non-constant expression.
        "CREATE (n:Item {p:1}) RETURN count(rand())",
    ] {
        let calls = Cell::new(0);
        assert!(
            PreparedGraphInsertQueryText::prepare(text, R, |kind, name: &str| {
                calls.set(calls.get() + 1);
                symbols(kind, name)
            })
            .is_err(),
            "{text}"
        );
        assert_eq!(calls.get(), 0, "{text}");
    }
    // A numeric aggregate inside a compound RETURN expression is admitted
    // (92e83e49): it is not a malformed form, and it answers.
    let compound = prepare("CREATE (n:Item {p:1}) RETURN sum(n.p)+1 AS s");
    assert_eq!(
        rows(create(&compound, policy(1), || Ok(())).unwrap().returning()),
        vec![vec![int(2)]]
    );
    let calls = Cell::new(0);
    assert!(
        PreparedGraphMutationQueryText::prepare(
            "MATCH (n:Item) SET n.p=2 RETURN sum(n)",
            R,
            |kind, name: &str| {
                calls.set(calls.get() + 1);
                symbols(kind, name)
            },
        )
        .is_err()
    );
    assert_eq!(calls.get(), 0);
    assert!(
        PreparedGraphVertexUpsertQueryText::prepare(
            "MERGE (n:Item {p:1}) RETURN count(DISTINCT *)",
            R,
            |kind, name: &str| {
                calls.set(calls.get() + 1);
                symbols(kind, name)
            },
        )
        .is_err()
    );
    assert_eq!(calls.get(), 0);
}

#[test]
fn grouping_definition_binds_parameters_once_and_separates_aggregate_semantics() {
    let template = PreparedGraphInsertQueryText::prepare(
        "CREATE (n {p:$p}) RETURN sum(n.p+$step) AS total LIMIT $limit",
        R,
        symbols,
    )
    .unwrap();
    let arguments = GqlParameters::new()
        .with_int64("p", 7)
        .unwrap()
        .with_int64("step", 3)
        .unwrap()
        .with_uint64("limit", 1)
        .unwrap();
    let query = template.bind_parameters(&arguments).unwrap();
    assert_eq!(
        rows(create(&query, policy(1), || Ok(())).unwrap().returning()),
        vec![vec![int(10)]]
    );
    assert_eq!(
        query.canonical_bytes(),
        template
            .bind_parameters(&arguments)
            .unwrap()
            .canonical_bytes()
    );

    let sum = prepare("UNWIND [1,1] AS x CREATE (n {p:x}) RETURN sum(n.p) AS answer");
    let distinct = prepare("UNWIND [1,1] AS x CREATE (n {p:x}) RETURN sum(DISTINCT n.p) AS answer");
    let count = prepare("UNWIND [1,1] AS x CREATE (n {p:x}) RETURN count(n.p) AS answer");
    assert_ne!(sum.canonical_bytes(), distinct.canonical_bytes());
    assert_ne!(sum.canonical_bytes(), count.canonical_bytes());
    let renamed = prepare("UNWIND [1,1] AS x CREATE (n {p:x}) RETURN sum(n.p) AS renamed");
    assert_eq!(sum.canonical_bytes(), renamed.canonical_bytes());
}
