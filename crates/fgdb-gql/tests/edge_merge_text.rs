//! Native directed relationship MERGE frontend laws.

use fgdb_delta_types::{PropertyKeyId, RelationId};
use fgdb_gql::{
    GqlParameters, GraphEdgeMergeTextErrorKind, GraphPatternTextErrorKind, GraphSymbol,
    GraphSymbolKind, PreparedGraphEdgeMergeText,
};
use std::cell::Cell;

const R: RelationId = RelationId(1);
const P: PropertyKeyId = PropertyKeyId(1);
fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(R)),
        (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(P)),
        _ => None,
    }
}

#[test]
fn computed_merge_endpoints_refine_only_the_successful_output_scope() {
    use fgdb_gql::{
        GraphSetColumnType, PreparedGraphEdgeMergeQueryText, PreparedGraphWriteChainText,
    };

    let text = "MATCH (n) WITH collect(n) AS ns \
        WITH head(ns) AS x,last(ns) AS y,ns[2] AS spare \
        MERGE (x)-[r:R]->(y) \
        RETURN x,y,spare,x.p AS value,properties(x) AS properties,x{.*} AS projected";
    let query = PreparedGraphEdgeMergeQueryText::prepare(text, R, symbols)
        .unwrap()
        .bind_parameters(&GqlParameters::new())
        .unwrap();
    let input = query.merge().input_column_types();
    assert_eq!(
        input[query.merge().source_column()],
        GraphSetColumnType::Any
    );
    assert_eq!(
        input[query.merge().destination_column()],
        GraphSetColumnType::Any
    );
    assert_eq!(
        &query.column_types()[..3],
        &[
            GraphSetColumnType::Vertex,
            GraphSetColumnType::Vertex,
            GraphSetColumnType::Any,
        ]
    );

    // The same proof belongs to a self-loop and to each ordinary continuation,
    // including aliases and an aggregate that carries the endpoint identity.
    for tail in [
        "RETURN x{.*,value:x.p} AS projected",
        "WITH x AS saved RETURN saved.p AS value,properties(saved) AS properties",
        "WITH x AS saved,count(*) AS occurrences RETURN saved{.*} AS projected,occurrences",
        "WITH x AS saved CREATE (copy {p:saved.p}) RETURN copy.p AS value",
        "CREATE (copy {p:x.p}) RETURN copy.p AS value",
    ] {
        let statement = format!(
            "MATCH (n) WITH collect(n) AS ns UNWIND ns AS x \
             MERGE (x)-[r:R]->(x) ON CREATE SET x.p=7 {tail}"
        );
        PreparedGraphWriteChainText::prepare(&statement, R, symbols)
            .unwrap_or_else(|error| panic!("{statement}: {error}"))
            .bind_parameters(&GqlParameters::new())
            .unwrap_or_else(|error| panic!("{statement}: {error}"));
    }

    // A different open column has not been checked as a MERGE endpoint.
    // Its map source must keep the existing refusal before catalog access.
    let invalid = "MATCH (n) WITH collect(n) AS ns \
        WITH head(ns) AS x,last(ns) AS y,ns[2] AS spare \
        MERGE (x)-[r:R]->(y) RETURN spare{.*} AS projected";
    let calls = Cell::new(0);
    assert!(
        PreparedGraphEdgeMergeQueryText::prepare(invalid, R, |kind, name: &str| {
            calls.set(calls.get() + 1);
            symbols(kind, name)
        })
        .is_err()
    );
    assert_eq!(calls.get(), 0);
}

#[test]
fn relationship_merge_final_tails_bind_and_read_computed_identities() {
    use fgdb_delta_types::ElementId;
    use fgdb_gql::algebra::{GraphPath, GraphPathFunction, GraphValue, GraphValueRow};
    use fgdb_gql::{
        GlaExecutionStats, GqlExecutionStats, GqlQueryPolicy, GraphEdgeMergeBinding,
        GraphEdgeMergeRowAction, GraphEdgeUpsertValue, GraphWriteChainStep,
        PreparedGraphWriteChainText,
    };
    use fgdb_types::{CanonicalPropertyValue, CanonicalScalar, EId, VId};

    let text = "MATCH (a),(b) MERGE route=(a)<-[r:R]-(b) \
        ON CREATE SET r.p=$value ON MATCH SET r.p=r.p+1 \
        WITH route AS saved UNWIND relationships(saved) AS edge \
        RETURN edge.p AS value,length(saved) AS hops";
    assert!(PreparedGraphWriteChainText::is_chain(text).unwrap());
    let calls = Cell::new(0);
    let template = PreparedGraphWriteChainText::prepare(text, R, |kind, name: &str| {
        calls.set(calls.get() + 1);
        symbols(kind, name)
    })
    .unwrap();
    let resolved = calls.get();
    assert!(template.returns_rows());
    let mut read_identities = Vec::new();
    let mut action_identities = Vec::new();
    for value in [7, 19] {
        let bound = template
            .bind_parameters(&GqlParameters::new().with_int64("value", value).unwrap())
            .unwrap();
        assert_eq!(
            calls.get(),
            resolved,
            "rebinding cannot resolve the catalog"
        );
        assert!(bound.returns_rows());
        assert!(bound.read_continuation().is_none());
        assert_eq!(bound.columns(), &["value", "hops"]);
        let [GraphWriteChainStep::EdgeUpsertQuery { upsert, query }] = bound.steps() else {
            panic!("the existing MERGE query owner must execute its final tail");
        };
        assert!(matches!(
            upsert.actions().on_create.as_slice(),
            [GraphEdgeMergeRowAction::Edge(action)]
                if action.key == P && matches!(
                    &action.value,
                    GraphEdgeUpsertValue::Literal(literal)
                        if literal.value() == &CanonicalScalar::Int(value)
                )
        ));
        assert_eq!(upsert.actions().on_match.len(), 1);
        assert!(upsert.actions().after.is_empty());
        assert_eq!(
            query.bindings(),
            &[GraphEdgeMergeBinding::Path {
                reverse: true,
                function: GraphPathFunction::Value,
            }]
        );
        let path = GraphValue::Path(GraphPath::new(VId(1), vec![(EId(9), VId(2))].into()));
        let mut reads = Vec::new();
        let result = query
            .finish_governed_reading(
                vec![vec![path]],
                GqlExecutionStats::default(),
                GlaExecutionStats::default(),
                GqlQueryPolicy::new(0, 1, 10_000, 10_000),
                |element, key| {
                    reads.push((element, key));
                    Ok::<_, ()>(Some(CanonicalPropertyValue::Scalar(CanonicalScalar::Int(
                        value,
                    ))))
                },
                || Ok::<_, ()>(()),
            )
            .unwrap();
        assert_eq!(reads, vec![(ElementId::Edge(EId(9)), P)]);
        assert_eq!(
            result.value,
            vec![GraphValueRow::from_owned_values(vec![
                GraphValue::Scalar(CanonicalScalar::Int(value)),
                GraphValue::Scalar(CanonicalScalar::Int(1)),
            ])]
        );
        assert_eq!(result.rows.result_rows, 1);
        // Cancellation after the selected element read must still discard
        // the tail; a computed-identity reader cannot escape its live control.
        let read = Cell::new(false);
        let cancelled = query
            .finish_governed_reading(
                vec![vec![GraphValue::Path(GraphPath::new(
                    VId(1),
                    vec![(EId(9), VId(2))].into(),
                ))]],
                GqlExecutionStats::default(),
                GlaExecutionStats::default(),
                GqlQueryPolicy::new(0, 1, 10_000, 10_000),
                |_, _| {
                    read.set(true);
                    Ok::<_, ()>(Some(CanonicalPropertyValue::Scalar(CanonicalScalar::Int(
                        value,
                    ))))
                },
                || if read.get() { Err("cancelled") } else { Ok(()) },
            )
            .unwrap_err();
        assert!(matches!(
            cancelled,
            fgdb_gql::GqlQueryError::Interrupted("cancelled")
        ));
        read_identities.push(query.canonical_bytes());
        action_identities.push(upsert.canonical_bytes());
    }
    // The selection and final read tail do not use $value. Its selected ON
    // action belongs to the separate upsert carried by the same chain step.
    assert_eq!(read_identities[0], read_identities[1]);
    assert_ne!(
        action_identities[0], action_identities[1],
        "the bound action retains its parameter"
    );
}

#[test]
fn relationship_merge_tails_keep_write_boundaries_and_lexical_scope() {
    use fgdb_gql::{GraphWriteChainStep, PreparedGraphWriteChainText};

    for text in [
        "CREATE (a),(b) MERGE (a)-[r:R]->(b) WITH r AS saved RETURN saved",
        "MERGE (a)-[r:R]->(b) ON CREATE SET r.p=7 \
         WITH r AS saved UNWIND [saved,null] AS edge RETURN edge.p AS value",
        "MATCH (a),(b) MERGE path=(a)-[r:R]->(b) ON MATCH SET r.p=r.p+1 \
         WITH path AS saved UNWIND relationships(saved) AS edge RETURN count(edge)",
    ] {
        let template = PreparedGraphWriteChainText::prepare(text, R, symbols).expect(text);
        let bound = template.bind_parameters(&GqlParameters::new()).expect(text);
        assert!(template.returns_rows() && bound.returns_rows(), "{text}");
        assert!(bound.read_continuation().is_none(), "{text}");
        assert!(
            matches!(
                bound.steps().last(),
                Some(GraphWriteChainStep::EdgeMergeQuery(_))
                    | Some(GraphWriteChainStep::EdgeUpsertQuery { .. })
            ),
            "{text}"
        );
    }
    let continued = "MATCH (a),(b) MERGE path=(a)-[r:R]->(b) ON CREATE SET r.p=7 \
        WITH path AS saved UNWIND relationships(saved) AS edge \
        CREATE (marker {p:edge.p}) RETURN marker.p AS value";
    let bound = PreparedGraphWriteChainText::prepare(continued, R, symbols)
        .unwrap()
        .bind_parameters(&GqlParameters::new())
        .unwrap();
    assert_eq!(bound.steps().len(), 2);
    assert!(matches!(
        bound.steps().last(),
        Some(GraphWriteChainStep::Query(_))
    ));
    for text in [
        "MATCH (a),(b) MERGE path=(a)-[r:R]->(b) ON CREATE SET r.p=7 WITH path AS saved",
        "MATCH (a),(b) MERGE path=(a)-[r:R]->(b) ON CREATE SET r.p=7 \
         WITH path AS saved WITH 1 AS value RETURN saved",
        "MATCH (a),(b) MERGE path=(a)-[r:R]->(b) ON CREATE SET r.p=7 \
         WITH path AS saved RETURN saved; CREATE ()",
    ] {
        assert!(
            PreparedGraphWriteChainText::prepare(text, R, symbols).is_err(),
            "{text}"
        );
    }
}

#[test]
fn relationship_map_projection_respects_visible_element_and_shorthand_scopes() {
    use fgdb_gql::PreparedGraphEdgeMergeQueryText;

    for text in [
        "MATCH (a),(b) MERGE (a)-[r:R]->(b) RETURN r{.*,p:1,a} AS document,a{.p} AS source",
        "MATCH (a),(b) WITH a,b,7 AS marker MERGE (a)-[r:R]->(b) RETURN r{.*,marker} AS document",
        "MATCH (a),(b) MERGE path=(a)-[r:R]->(b) RETURN r{.*,path} AS document",
        "MATCH (a),(b) MERGE (a)-[r:R]->(b) RETURN b{.*} AS target,count(*) AS n",
    ] {
        PreparedGraphEdgeMergeQueryText::prepare(text, R, symbols)
            .unwrap_or_else(|error| panic!("{text}: {error:?}"))
            .bind_parameters(&GqlParameters::new())
            .unwrap_or_else(|error| panic!("{text}: {error:?}"));
    }
    for text in [
        "MATCH (a),(b) MERGE (a)-[r:R]->(b) RETURN missing{.*}",
        "MATCH (a),(b) MERGE (a)-[r:R]->(b) RETURN r{.*,missing}",
        "MATCH (a),(b) MERGE path=(a)-[r:R]->(b) RETURN path{.*}",
        "MATCH (a),(b) MERGE path=(a)-[r:R]->(b) RETURN path{.p}",
        "MATCH (a),(b) WITH a,b,7 AS marker MERGE (a)-[r:R]->(b) RETURN marker{.*}",
        "MATCH (a),(b) WITH a,b MERGE (a)-[r:R]->(b) RETURN r{.*,p:1,p:2}",
    ] {
        let calls = Cell::new(0);
        let result = PreparedGraphEdgeMergeQueryText::prepare(text, R, |kind, name: &str| {
            calls.set(calls.get() + 1);
            symbols(kind, name)
        });
        assert!(result.is_err(), "{text}");
        assert_eq!(
            calls.get(),
            0,
            "invalid map scope reached the catalog: {text}"
        );
    }
}

#[test]
fn whole_pattern_actions_keep_lazy_reads_of_resolved_endpoint_fields() {
    use fgdb_gql::algebra::{GraphValue, GraphValueRow};
    use fgdb_gql::{GraphEdgeMergeRowAction, GraphWriteChainStep, PreparedGraphWriteChainText};
    use fgdb_types::{CanonicalPropertyValue, CanonicalScalar, VId};

    let statement = "MATCH (a) UNWIND [0,0] AS occurrence \
        MERGE (a)-[r:R]->(b {p:1}) \
        ON MATCH SET b.p=CASE WHEN occurrence=0 THEN b.p+1 ELSE size(b.hidden) END";
    let program = PreparedGraphWriteChainText::prepare(statement, R, |kind, name: &str| {
        if (kind, name) == (GraphSymbolKind::Property, "hidden") {
            Some(GraphSymbol::Property(PropertyKeyId(2)))
        } else {
            symbols(kind, name)
        }
    })
    .unwrap()
    .bind_parameters(&GqlParameters::new())
    .unwrap();
    let GraphWriteChainStep::EdgeUpsert(upsert) = &program.steps()[0] else {
        panic!("whole-pattern ON MATCH must retain its row-action owner");
    };
    let merge = upsert.merge();
    let row = GraphValueRow::from_owned_values(vec![
        GraphValue::Vertex(VId(1)),
        GraphValue::Scalar(CanonicalScalar::Int(0)),
        GraphValue::Vertex(VId(1)),
    ]);
    assert_eq!(row.values().len(), merge.input_column_types().len());
    let [GraphEdgeMergeRowAction::RowVertex { column, value, .. }] = &upsert.actions().on_match[..]
    else {
        panic!("the endpoint property must remain an explicit row-vertex assignment");
    };
    assert_eq!(*column, merge.destination_column());
    let reads = Cell::new(0);
    let written = value
        .written_with_elements(&row, &mut |_| Ok::<_, ()>(()), &mut |element, key| {
            assert_eq!(element, fgdb_delta_types::ElementId::Vertex(VId(1)));
            assert_eq!(key, P, "an unselected CASE branch must not read hidden");
            reads.set(reads.get() + 1);
            Ok(Some(CanonicalPropertyValue::Scalar(CanonicalScalar::Int(
                3,
            ))))
        })
        .unwrap();
    assert_eq!(written, Some(CanonicalScalar::Int(4).into()));
    assert_eq!(reads.get(), 1);

    let selected_failure = GraphValueRow::from_owned_values(vec![
        GraphValue::Vertex(VId(1)),
        GraphValue::Scalar(CanonicalScalar::Int(1)),
        GraphValue::Vertex(VId(1)),
    ]);
    let error = value
        .written_with_elements(
            &selected_failure,
            &mut |_| Ok::<_, &str>(()),
            &mut |_, key| {
                assert_eq!(key, PropertyKeyId(2));
                Err("selected endpoint read failed")
            },
        )
        .unwrap_err();
    assert!(matches!(
        error,
        fgdb_gql::GraphIntegerEvaluationError::Control("selected endpoint read failed")
    ));
}

#[test]
fn computed_element_coalesce_keeps_stored_payloads_and_selected_read_errors() {
    use fgdb_gql::algebra::{GraphValue, GraphValueRow};
    use fgdb_gql::{GraphEdgeMergeRowAction, GraphWriteChainStep, PreparedGraphWriteChainText};
    use fgdb_types::{CanonicalScalar, VId};

    let statement = "MATCH (a),(b) WITH a,b,[a,a] AS targets UNWIND targets AS target \
        MERGE (a)-[r:R]->(b) ON CREATE SET target.p=coalesce(target.hidden,target.p)";
    let program = PreparedGraphWriteChainText::prepare(statement, R, |kind, name: &str| {
        if (kind, name) == (GraphSymbolKind::Property, "hidden") {
            Some(GraphSymbol::Property(PropertyKeyId(2)))
        } else {
            symbols(kind, name)
        }
    })
    .unwrap()
    .bind_parameters(&GqlParameters::new())
    .unwrap();
    let GraphWriteChainStep::EdgeUpsert(upsert) = &program.steps()[0] else {
        panic!("computed endpoint actions retain their row owner");
    };
    let row = GraphValueRow::from_owned_values(vec![
        GraphValue::Vertex(VId(1)),
        GraphValue::Vertex(VId(2)),
        GraphValue::List(vec![GraphValue::Vertex(VId(1)), GraphValue::Vertex(VId(1))].into()),
        GraphValue::Vertex(VId(1)),
    ]);
    assert_eq!(
        row.values().len(),
        upsert.merge().input_column_types().len()
    );
    let [GraphEdgeMergeRowAction::RowVertex { value, .. }] = &upsert.actions().on_create[..] else {
        panic!("the carried target is a row-vertex assignment");
    };
    let payload = CanonicalScalar::bytes(vec![7; 32]).unwrap();
    for first_present in [false, true] {
        let mut reads = Vec::new();
        let written = value
            .written_with_elements(&row, &mut |_| Ok::<_, ()>(()), &mut |_, key| {
                reads.push(key);
                if key == PropertyKeyId(2) {
                    Ok(first_present.then(|| payload.clone().into()))
                } else {
                    assert_eq!(key, P);
                    assert!(
                        !first_present,
                        "a non-NULL first argument must skip the suffix"
                    );
                    Ok(Some(payload.clone().into()))
                }
            })
            .unwrap();
        assert_eq!(written, Some(payload.clone().into()));
        assert_eq!(
            reads,
            if first_present {
                vec![PropertyKeyId(2)]
            } else {
                vec![PropertyKeyId(2), P]
            }
        );
    }
    let error = value
        .written_with_elements(&row, &mut |_| Ok::<_, &str>(()), &mut |_, _| {
            Err("first coalesce read failed")
        })
        .unwrap_err();
    assert!(matches!(
        error,
        fgdb_gql::GraphIntegerEvaluationError::Control("first coalesce read failed")
    ));
}

#[test]
fn forward_reverse_and_renamed_forms_compile_to_the_same_directed_definition() {
    let forward_text = "MATCH (a),(b) WHERE a.p=$left AND b.p=$right MERGE (a)-[:R]->(b)";
    let calls = Cell::new(0);
    let forward = PreparedGraphEdgeMergeText::prepare(forward_text, R, |kind, name| {
        calls.set(calls.get() + 1);
        symbols(kind, name)
    })
    .unwrap();
    let resolved = calls.get();
    assert_eq!(forward.parameter_schema().len(), 2);
    let args = GqlParameters::new()
        .with_int64("left", 1)
        .unwrap()
        .with_int64("right", 2)
        .unwrap();
    let forward = forward.bind_parameters(&args).unwrap();
    assert_eq!(
        calls.get(),
        resolved,
        "binding must not re-enter the catalog"
    );
    assert_eq!(
        (forward.source_column(), forward.destination_column()),
        (0, 1)
    );

    let reverse = PreparedGraphEdgeMergeText::prepare(
        "MATCH (a),(b) WHERE a.p=$left AND b.p=$right MERGE (b)<-[:R]-(a)",
        R,
        symbols,
    )
    .unwrap()
    .bind_parameters(&args)
    .unwrap();
    assert_eq!(forward.canonical_bytes(), reverse.canonical_bytes());

    let renamed = PreparedGraphEdgeMergeText::prepare(
        "MATCH (x),(y) WHERE x.p=$left AND y.p=$right MERGE (x)-[:R]->(y)",
        R,
        symbols,
    )
    .unwrap()
    .bind_parameters(&args)
    .unwrap();
    assert_eq!(forward.canonical_bytes(), renamed.canonical_bytes());
}

/// fgdb-at06q: a relationship variable, a property map and an undirected
/// pattern all compile. The variable names nothing the plain MERGE uses, so
/// its definition is the anonymous one. The map's values bind to exact
/// properties. An undirected MERGE is its own definition, distinct from the
/// directed one with the same endpoints.
#[test]
fn relationship_variables_property_maps_and_undirected_merges_compile() {
    use fgdb_types::CanonicalScalar;
    let bind = |text: &str, args: &GqlParameters| {
        PreparedGraphEdgeMergeText::prepare(text, R, symbols)
            .unwrap()
            .bind_parameters(args)
            .unwrap()
    };
    let none = GqlParameters::new();
    let anonymous = bind("MATCH (a),(b) MERGE (a)-[:R]->(b)", &none);
    let named = bind("MATCH (a),(b) MERGE (a)-[e:R]->(b)", &none);
    assert_eq!(named.canonical_bytes(), anonymous.canonical_bytes());
    assert!(!anonymous.undirected());
    assert!(anonymous.properties().is_empty());

    let literal = bind("MATCH (a),(b) MERGE (a)-[e:R {p: 1}]->(b)", &none);
    let parameter = bind(
        "MATCH (a),(b) MERGE (a)-[e:R {p: $p}]->(b)",
        &GqlParameters::new().with_int64("p", 1).unwrap(),
    );
    assert_eq!(literal.properties().len(), 1);
    assert_eq!(literal.properties()[0].0, P);
    assert_eq!(literal.properties()[0].1.value(), &CanonicalScalar::Int(1));
    assert_eq!(literal.canonical_bytes(), parameter.canonical_bytes());
    assert_ne!(literal.canonical_bytes(), anonymous.canonical_bytes());

    let undirected = bind("MATCH (a),(b) MERGE (a)-[:R]-(b)", &none);
    assert!(undirected.undirected());
    assert_eq!(
        (undirected.source_column(), undirected.destination_column()),
        (0, 1)
    );
    assert_ne!(undirected.canonical_bytes(), anonymous.canonical_bytes());

    // A NULL map value can neither match nor be created.
    let null = fgdb_gql::GqlScalarParameter::new(CanonicalScalar::Null).unwrap();
    assert_eq!(
        fgdb_gql::PreparedGraphEdgeMerge::prepare(
            anonymous
                .selection()
                .expect("a MATCH-prefixed MERGE")
                .clone(),
            R,
            0,
            1,
            vec![(P, null)],
        )
        .unwrap_err(),
        fgdb_gql::GraphEdgeMergeBuildError::NullProperty { key: P }
    );
}

/// A map value over a MATCH binding (`{p: a.p}`, fgdb-at06q) is computed per
/// row: the MERGE reads the MATCH rows as `WITH *` carries them, and the key
/// is read by the existence predicate, so hosts authorize it. A different
/// value is a different definition. Engine semantics:
/// fgdb/tests/gql_insert_statement.rs relationship_merge_maps_read_the_row.
#[test]
fn relationship_merge_map_values_may_read_match_bindings() {
    let none = GqlParameters::new();
    let bind = |text: &str| {
        PreparedGraphEdgeMergeText::prepare(text, R, symbols)
            .expect(text)
            .bind_parameters(&none)
            .expect(text)
    };
    let source = bind("MATCH (a),(b) MERGE (a)-[:R {p: a.p}]->(b)");
    assert!(source.input_relation().is_some());
    assert!(source.selection().is_none());
    assert!(source.has_row_properties());
    assert!(source.properties().is_empty());
    assert_eq!(source.property_keys().collect::<Vec<_>>(), vec![P]);
    let destination = bind("MATCH (a),(b) MERGE (a)-[:R {p: b.p}]->(b)");
    assert!(destination.has_row_properties());
    assert_ne!(source.canonical_bytes(), destination.canonical_bytes());
    // A map reading no binding keeps the MATCH pattern input and constants.
    let constant = bind("MATCH (a),(b) MERGE (a)-[:R {p: 1}]->(b)");
    assert!(constant.selection().is_some());
    assert!(!constant.has_row_properties());
    assert_eq!(constant.properties().len(), 1);
}

#[test]
fn malformed_relationship_forms_refuse_before_catalog() {
    for text in [
        "MATCH (a),(b) MERGE (a)<-[:R]->(b)",
        "MATCH (a),(b) MERGE (a)-[a:R]->(b)",
        "MATCH (a),(b) MERGE (a)-[:R {}]->(b)",
        "MATCH (a),(b) MERGE (a)-[:R {p: null}]->(b)",
        "MATCH (a),(b) MERGE (a)-[:R {p: 1, p: 2}]->(b)",
        // A graph element is no property value; `{p: a.p}` is one
        // (relationship_merge_map_values_may_read_match_bindings).
        "MATCH (a),(b) MERGE (a)-[:R {p: a}]->(b)",
        "MATCH (a),(b) MERGE (a:Label)-[:R]->(b)",
        "MATCH (a) MERGE (a)-[:R]->(missing)",
        "MATCH (a),(b) MERGE (a)-[:R]->(b) ON CREATE SET a.p=1",
    ] {
        let calls = Cell::new(0);
        assert!(
            PreparedGraphEdgeMergeText::prepare(text, R, |kind, name| {
                calls.set(calls.get() + 1);
                symbols(kind, name)
            })
            .is_err(),
            "{text}"
        );
        assert_eq!(
            calls.get(),
            0,
            "malformed relationship MERGE reached catalog: {text}"
        );
    }
}

#[test]
fn resolved_relation_overrides_default_and_argument_errors_remain_typed() {
    let text = "MATCH (a),(b) WHERE a.p=$x AND b.p=$y MERGE (a)-[:R]->(b)";
    let template = PreparedGraphEdgeMergeText::prepare(text, RelationId(9), symbols).unwrap();
    let args = GqlParameters::new()
        .with_int64("x", 1)
        .unwrap()
        .with_int64("y", 2)
        .unwrap();
    assert_eq!(template.bind_parameters(&args).unwrap().relation(), R);
    let missing = template.bind_parameters(&GqlParameters::new()).unwrap_err();
    assert!(matches!(
        missing.kind,
        GraphEdgeMergeTextErrorKind::Query(GraphPatternTextErrorKind::MissingParameter)
    ));
    let wrong = GqlParameters::new()
        .with_uint64("x", 1)
        .unwrap()
        .with_int64("y", 2)
        .unwrap();
    assert!(matches!(
        template.bind_parameters(&wrong).unwrap_err().kind,
        GraphEdgeMergeTextErrorKind::Query(GraphPatternTextErrorKind::ParameterTypeMismatch { .. })
    ));
}

#[test]
fn self_loop_uses_one_projected_vertex_column_for_both_endpoints() {
    let merge = PreparedGraphEdgeMergeText::prepare(
        "MATCH (a) WHERE a.p=1 MERGE (a)-[:R]->(a)",
        R,
        symbols,
    )
    .unwrap()
    .bind_parameters(&GqlParameters::new())
    .unwrap();
    assert_eq!((merge.source_column(), merge.destination_column()), (0, 0));
}

/// fgdb-at06q: only a MATCH prefix, one relationship MERGE and RETURN directly
/// after the pattern route to relationship MERGE RETURN. A vertex MERGE, a
/// clause before the MERGE, ON branches or a second MERGE keep their own
/// owners. Quoted text, property keys and plain reads never route.
#[test]
fn only_a_match_merge_with_a_later_top_level_return_routes_to_merge_return() {
    use fgdb_gql::PreparedGraphEdgeMergeQueryText;
    for (text, routed) in [
        (
            "MATCH (a),(b) MERGE (a)-[r:R]->(b) RETURN count(r) AS n",
            true,
        ),
        ("MATCH (a),(b) MERGE (a)-[:R]-(b) RETURN a", true),
        (
            "MATCH (a),(b) WHERE a.p = 1 MERGE (a)<-[:R]-(b) RETURN a",
            true,
        ),
        ("MATCH (a),(b) MERGE (a)-[:R]->(b)", false),
        ("MATCH (a),(b) MERGE (a)-[:R {p: 'RETURN'}]->(b)", false),
        ("MATCH (a) RETURN a", false),
        ("MATCH (a) WITH a RETURN a", false),
        ("MERGE (n {p: 1}) RETURN n", false),
        ("CREATE (a) RETURN a", false),
        // A vertex MERGE after MATCH is not a relationship pattern.
        ("MATCH (a) MERGE (b:L) RETURN b", false),
        // A WITH row may precede the MERGE (fgdb-cpny9); other clauses the
        // MATCH prefix cannot carry before it.
        ("MATCH (n) WITH n AS a MERGE (a)-[:R]->(a) RETURN a", true),
        (
            "MATCH (n) WITH n AS a CREATE (b) MERGE (a)-[:R]->(b) RETURN a",
            false,
        ),
        (
            "MATCH (a)-[t:R]->(b) DELETE t MERGE (a)-[:R]->(b) RETURN a",
            false,
        ),
        // ON branches and a second MERGE before the RETURN.
        (
            "MATCH (a),(b) MERGE (a)-[r:R]->(b) ON CREATE SET r.p = 1 RETURN r",
            false,
        ),
        (
            "MATCH (a),(b) MERGE (a)-[:R]->(b) MERGE (b)-[:R]->(a) RETURN a",
            false,
        ),
    ] {
        assert_eq!(
            PreparedGraphEdgeMergeQueryText::has_return_clause(text).unwrap(),
            routed,
            "{text}"
        );
    }
}

/// fgdb-at06q: RETURN names the merged relationship, its final properties,
/// its own endpoints (and their properties) and frozen MATCH bindings. The
/// shared kernel then projects the host's rows, one per selected row and
/// resolved relationship, including an aggregate over them.
#[test]
fn relationship_merge_return_binds_the_edge_its_endpoints_and_match_bindings() {
    use fgdb_gql::algebra::GraphValue;
    use fgdb_gql::{
        GlaExecutionStats, GqlExecutionStats, GqlQueryPolicy, GraphEdgeMergeBinding,
        PreparedGraphEdgeMergeQueryText,
    };
    use fgdb_types::{CanonicalScalar, EId, VId};
    let prepare = |text: &str| {
        PreparedGraphEdgeMergeQueryText::prepare(text, R, symbols)
            .unwrap()
            .bind_parameters(&GqlParameters::new())
            .unwrap()
    };
    let query = prepare(
        "MATCH (a),(b) MERGE (a)-[r:R {p: 2}]-(b) \
         RETURN r AS r, r.p AS rp, startNode(r) AS s, endNode(r).p AS ep, a.p AS ap",
    );
    assert_eq!(query.columns(), &["r", "rp", "s", "ep", "ap"]);
    assert!(query.merge().undirected());
    // The endpoints lead the selection, so a.p is its third column.
    assert_eq!(
        query.bindings(),
        &[
            GraphEdgeMergeBinding::Edge,
            GraphEdgeMergeBinding::Property(P),
            GraphEdgeMergeBinding::Endpoint { start: true },
            GraphEdgeMergeBinding::EndpointProperty {
                start: false,
                key: P,
            },
            GraphEdgeMergeBinding::Input(2),
        ]
    );
    assert_eq!(
        (
            query.merge().source_column(),
            query.merge().destination_column()
        ),
        (0, 1)
    );

    let int = |value| GraphValue::Scalar(CanonicalScalar::Int(value));
    let count =
        prepare("MATCH (a),(b) MERGE (a)-[r:R]->(b) RETURN count(r) AS n, count(*) AS rows");
    let policy = GqlQueryPolicy::new(100, 100, 10_000, 10_000);
    let finished = count
        .finish_governed::<(), ()>(
            vec![
                vec![GraphValue::Edge(EId(1))],
                vec![GraphValue::Edge(EId(2))],
            ],
            GqlExecutionStats::default(),
            GlaExecutionStats::default(),
            policy,
            || Ok(()),
        )
        .unwrap();
    assert_eq!(
        finished
            .value
            .iter()
            .map(|row| row.values().to_vec())
            .collect::<Vec<_>>(),
        vec![vec![int(2), int(2)]]
    );
    // A cell of the wrong kind is refused before any projection runs.
    assert!(
        count
            .finish_governed::<(), ()>(
                vec![vec![GraphValue::Vertex(VId(1))]],
                GqlExecutionStats::default(),
                GlaExecutionStats::default(),
                policy,
                || Ok(()),
            )
            .is_err()
    );
}

#[test]
fn relationship_merge_return_refuses_star_unknown_variables_and_trailing_text() {
    use fgdb_gql::PreparedGraphEdgeMergeQueryText;
    for text in [
        "MATCH (a),(b) MERGE (a)-[r:R]->(b) RETURN *",
        "MATCH (a),(b) MERGE (a)-[r:R]->(b) RETURN missing",
        "MATCH (a),(b) MERGE (a)-[:R]->(b) RETURN r",
        "MATCH (a),(b) MERGE (a)-[r:R]->(b) RETURN r MERGE (a)",
    ] {
        assert!(
            PreparedGraphEdgeMergeQueryText::prepare(text, R, symbols).is_err(),
            "{text}"
        );
    }
}

#[test]
fn stored_list_keys_bind_immutably_and_preserve_literal_parameter_identity() {
    use fgdb_gql::algebra::GraphValue;
    use fgdb_gql::{GqlParameterType, PreparedGraphEdgeUpsertText};
    use fgdb_types::CanonicalScalar;
    let calls = Cell::new(0);
    let text = "MATCH (a),(b) MERGE (a)-[:R {p:$key}]->(b)";
    let template = PreparedGraphEdgeMergeText::prepare_with_parameter_types(
        text,
        R,
        &[("key", GqlParameterType::List)],
        |kind, name| {
            calls.set(calls.get() + 1);
            symbols(kind, name)
        },
    )
    .unwrap();
    let resolved = calls.get();
    let args = |n| {
        GqlParameters::new()
            .with_list("key", vec![GraphValue::Scalar(CanonicalScalar::Int(n))])
            .unwrap()
    };
    let first = template.bind_parameters(&args(7)).unwrap();
    let original = first.canonical_bytes();
    assert_ne!(
        original,
        template
            .bind_parameters(&args(8))
            .unwrap()
            .canonical_bytes()
    );
    assert_eq!(
        original,
        template
            .bind_parameters(&args(7))
            .unwrap()
            .canonical_bytes()
    );
    assert_eq!(calls.get(), resolved);
    let literal = PreparedGraphEdgeMergeText::prepare(
        "MATCH (a),(b) MERGE (a)-[:R {p:[7]}]->(b)",
        R,
        symbols,
    )
    .unwrap()
    .bind_parameters(&GqlParameters::new())
    .unwrap();
    assert_eq!(original, literal.canonical_bytes());
    let cloned = first.clone();
    assert!(std::ptr::eq(
        first.stored_properties().next().unwrap().1,
        cloned.stored_properties().next().unwrap().1,
    ));
    let upsert = PreparedGraphEdgeUpsertText::prepare(
        "MATCH (a),(b) MERGE (a)-[r:R {p:[]}]->(b) ON CREATE SET r.p=[7]",
        R,
        symbols,
    )
    .unwrap()
    .bind_parameters(&GqlParameters::new())
    .unwrap();
    assert_eq!(upsert.merge().stored_properties().len(), 1);
}

#[test]
fn stored_merge_comparisons_keep_numeric_peers_empty_lists_and_unknown_children() {
    use fgdb_gql::{GraphIntegerError, PreparedGraphEdgeMerge};
    fn prepared(value: &str) -> PreparedGraphEdgeMerge {
        PreparedGraphEdgeMergeText::prepare(
            &format!("MATCH (a),(b) MERGE (a)-[:R {{p:{value}}}]->(b)"),
            R,
            symbols,
        )
        .unwrap()
        .bind_parameters(&GqlParameters::new())
        .unwrap()
    }
    for (wanted, actual, expected) in [
        ("[1,[2],[]]", "[1.0,[2.0],[]]", true),
        ("[9007199254740993]", "[9007199254740992.0]", false),
        ("[]", "[]", true),
        ("[1,NULL]", "[1,NULL]", false),
        ("[1,NULL]", "[2,NULL]", false),
        ("[1]", "[1,2]", false),
    ] {
        let merge = prepared(wanted);
        let stored = prepared(actual);
        let (_, value) = stored.stored_properties().next().unwrap();
        assert_eq!(merge.matches_stored_properties(
            |_| Some(value), &mut |_| Ok::<_, GraphIntegerError>(()),
        ).unwrap(), expected, "{wanted} = {actual}");
    }
    assert!(prepared("[]").shares_pair_outcomes());
    assert!(!prepared("[1,NULL]").shares_pair_outcomes());
}

#[test]
fn stored_key_comparison_and_creation_propagate_every_control_failure() {
    use fgdb_gql::{GlaExecutionEvent, GraphIntegerError};
    #[derive(Debug, PartialEq)]
    enum Failure {
        Stop(usize),
        Data(GraphIntegerError),
    }
    impl From<GraphIntegerError> for Failure {
        fn from(error: GraphIntegerError) -> Self {
            Self::Data(error)
        }
    }
    let merge = PreparedGraphEdgeMergeText::prepare(
        "MATCH (a),(b) MERGE (a)-[:R {p:[1,[2,3],[]]}]->(b)",
        R,
        symbols,
    )
    .unwrap()
    .bind_parameters(&GqlParameters::new())
    .unwrap();
    let original = merge.canonical_bytes();
    let stored = merge.stored_properties().next().unwrap().1;
    for copying in [false, true] {
        let run = |control: &mut dyn FnMut(GlaExecutionEvent) -> Result<(), Failure>| {
            if copying {
                merge
                    .creation_properties_with_control(&mut |event| control(event))
                    .map(|_| true)
            } else {
                merge.matches_stored_properties(|_| Some(stored), &mut |event| control(event))
            }
        };
        let mut calls = 0;
        assert!(
            run(&mut |_| {
                calls += 1;
                Ok(())
            })
            .unwrap()
        );
        assert!(calls > 4);
        for stop in 1..=calls {
            let mut at = 0;
            assert_eq!(
                run(&mut |_| {
                    at += 1;
                    if at == stop {
                        Err(Failure::Stop(stop))
                    } else {
                        Ok(())
                    }
                }),
                Err(Failure::Stop(stop))
            );
            assert_eq!(at, stop);
            assert_eq!(merge.canonical_bytes(), original);
        }
    }
}

#[test]
fn stored_merge_keys_refuse_invalid_domains_aliases_and_payloads_before_execution() {
    use fgdb_gql::algebra::GraphValue;
    use fgdb_gql::{GqlParameterType, GraphEdgeMergeBuildError};
    use fgdb_types::{CanonicalPropertyValue, CanonicalScalar};
    let template = PreparedGraphEdgeMergeText::prepare_with_parameter_types(
        "MATCH (a),(b) MERGE (a)-[:R {p:$key}]->(b)",
        R,
        &[("key", GqlParameterType::List)],
        symbols,
    )
    .unwrap();
    for args in [
        GqlParameters::new().with_null("key").unwrap(),
        GqlParameters::new()
            .with_list(
                "key",
                vec![
                    GraphValue::map(vec![(
                        "x".into(),
                        GraphValue::Scalar(CanonicalScalar::Int(1)),
                    )])
                    .unwrap(),
                ],
            )
            .unwrap(),
        GqlParameters::new()
            .with_list(
                "key",
                vec![GraphValue::Scalar(
                    CanonicalScalar::ucs_basic_text(&"x".repeat(65_536)).unwrap(),
                )],
            )
            .unwrap(),
    ] {
        assert!(template.bind_parameters(&args).is_err());
    }
    let scalar =
        PreparedGraphEdgeMergeText::prepare("MATCH (a),(b) MERGE (a)-[:R {p:1}]->(b)", R, symbols)
            .unwrap()
            .bind_parameters(&GqlParameters::new())
            .unwrap();
    let before = scalar.canonical_bytes();
    assert_eq!(
        scalar
            .clone()
            .with_stored_properties(Vec::new())
            .unwrap()
            .canonical_bytes(),
        before
    );
    assert!(matches!(
        scalar.with_stored_properties(vec![(
            P,
            CanonicalPropertyValue::Scalar(CanonicalScalar::Int(2))
        )]),
        Err(GraphEdgeMergeBuildError::DuplicateProperty),
    ));
    let alias = PreparedGraphEdgeMergeText::prepare(
        "MATCH (a),(b) MERGE (a)-[:R {p:1,alias:[2]}]->(b)",
        R,
        |kind, name| {
            if name == "alias" && kind == GraphSymbolKind::Property {
                Some(GraphSymbol::Property(P))
            } else {
                symbols(kind, name)
            }
        },
    )
    .unwrap();
    assert!(alias.bind_parameters(&GqlParameters::new()).is_err());
}

mod matched_chain {
    use super::*;
    use fgdb_gql::{GqlParameterType, PreparedGraphWriteChainText};

    fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        if (kind, name) == (GraphSymbolKind::Property, "q") {
            Some(GraphSymbol::Property(PropertyKeyId(2)))
        } else {
            super::symbols(kind, name)
        }
    }

    #[test]
    fn matched_relationship_merge_keeps_its_native_owner_and_continuations() {
        for text in [
            "CREATE (a) WITH a MATCH (b) MERGE (a)-[:R]->(b)",
            "CREATE (a) WITH a OPTIONAL MATCH (b) MERGE (a)-[:R]->(b)",
            "CREATE (a) WITH a MATCH (b) MERGE (a)<-[r:R]-(b) RETURN r",
            "CREATE (a) WITH a MATCH (b) MERGE (a)-[r:R]-(b) RETURN b.p, r.p",
            "CREATE (a) WITH a UNWIND [1, 1, 2] AS k MATCH (b {p:k}) \
             MERGE (a)-[r:R]->(b) ON CREATE SET r.p=b.p ON MATCH SET r.p=r.p+1 \
             RETURN r.p",
            "CREATE (a) WITH a MATCH (b) WITH a,b ORDER BY b.p LIMIT 2 \
             MERGE (a)-[r:R]->(b) WITH a,b,r CREATE (a)-[:R {q:r.p}]->(b)",
            "CREATE (a) WITH a MATCH (b) MERGE (a)-[r:R]->(b) CREATE (b)-[:R]->(a)",
            "CREATE (a) WITH a MATCH (b) MERGE (a)-[:R]->(b) MATCH (a)-[:R]->(b) \
             RETURN b",
            "CREATE (a {p:1}) WITH a,a.p AS merge MATCH (b) WHERE b.p=merge \
             MERGE (a)-[:R]->(b)",
        ] {
            assert!(
                PreparedGraphWriteChainText::is_chain(text).unwrap(),
                "{text}"
            );
            let template = PreparedGraphWriteChainText::prepare(text, R, symbols).expect(text);
            let bound = template.bind_parameters(&GqlParameters::new()).expect(text);
            assert_eq!(template.returns_rows(), bound.returns_rows(), "{text}");
            assert!(bound.steps().len() >= 2, "{text}");
            if text == "CREATE (a) WITH a OPTIONAL MATCH (b) MERGE (a)-[:R]->(b)" {
                assert!(matches!(
                    bound.steps(),
                    [
                        fgdb_gql::GraphWriteChainStep::Query(_),
                        fgdb_gql::GraphWriteChainStep::EdgeMerge(_)
                            | fgdb_gql::GraphWriteChainStep::EdgeUpsert(_),
                    ]
                ));
            }
        }
        // Whole-pattern MERGE may declare a new endpoint, including a name
        // dropped by WITH. It must retain that declaration rather than revive
        // the earlier binding through the read continuation.
        for text in [
            "CREATE (a) WITH a.p AS p MATCH (b) MERGE (a)-[:R]->(b)",
            "CREATE (a) WITH a MATCH (b) MERGE (a)-[:R]->(unknown)",
        ] {
            let bound = PreparedGraphWriteChainText::prepare(text, R, symbols)
                .expect(text)
                .bind_parameters(&GqlParameters::new())
                .expect(text);
            let merge = match bound.steps().last().unwrap() {
                fgdb_gql::GraphWriteChainStep::EdgeUpsert(upsert)
                | fgdb_gql::GraphWriteChainStep::EdgeUpsertRows { upsert, .. }
                | fgdb_gql::GraphWriteChainStep::EdgeUpsertQuery { upsert, .. } => upsert.merge(),
                _ => panic!("the new endpoint needs whole-pattern resolution: {text}"),
            };
            assert_eq!(merge.unbound_columns().count(), 1, "{text}");
        }
        // A carried scalar cannot become a vertex. The supported OPTIONAL
        // case above has at least the staged a available to its MATCH.
        let text = "CREATE (a) WITH a.p AS a MATCH (b) MERGE (a)-[:R]->(b)";
        assert!(
            PreparedGraphWriteChainText::prepare(text, R, symbols).is_err(),
            "{text}"
        );
    }

    #[test]
    fn matched_relationship_merge_rebinds_all_steps_without_resolving_again() {
        let text = "CREATE (a {p:$created}) WITH a MATCH (b {p:$lookup}) \
            MERGE (a)-[r:R {p:$key}]->(b) ON CREATE SET r.q=$assigned \
            RETURN b.p AS found,r.q AS written";
        let calls = Cell::new(0);
        let template = PreparedGraphWriteChainText::prepare_with_parameter_types(
            text,
            R,
            &[
                ("created", GqlParameterType::Int64),
                ("lookup", GqlParameterType::Int64),
                ("key", GqlParameterType::Int64),
                ("assigned", GqlParameterType::Int64),
            ],
            |kind, name: &str| {
                calls.set(calls.get() + 1);
                symbols(kind, name)
            },
        )
        .unwrap();
        let prepared_calls = calls.get();
        assert!(prepared_calls > 0);
        let parameters = |lookup, assigned| {
            GqlParameters::new()
                .with_int64("created", 1)
                .unwrap()
                .with_int64("lookup", lookup)
                .unwrap()
                .with_int64("key", 3)
                .unwrap()
                .with_int64("assigned", assigned)
                .unwrap()
        };
        let first = template.bind_parameters(&parameters(2, 4)).unwrap();
        assert_ne!(first, template.bind_parameters(&parameters(5, 6)).unwrap());
        assert_eq!(first, template.bind_parameters(&parameters(2, 4)).unwrap());
        assert_eq!(first.columns(), &["found", "written"]);
        assert_eq!(calls.get(), prepared_calls);
        assert!(template.bind_parameters(&GqlParameters::new()).is_err());
        assert!(
            template
                .bind_parameters(&parameters(2, 4).with_int64("extra", 0).unwrap())
                .is_err()
        );
    }

    #[test]
    fn relationship_merge_with_wildcard_carries_visible_bindings_into_optional_match_count() {
        use fgdb_delta_types::LabelId;
        use fgdb_gql::PreparedGraphWriteChainText;

        let resolve = |kind, name: &str| match (kind, name) {
            (GraphSymbolKind::Label, "Person") => Some(GraphSymbol::Label(LabelId(1))),
            (GraphSymbolKind::Relation, "KNOWS") => Some(GraphSymbol::Relation(R)),
            _ => symbols(kind, name),
        };
        let tck_match8_2 = "MATCH (a:Person), (b:Person) \
                            MERGE (a)-[:KNOWS]->(b) \
                            WITH * \
                            OPTIONAL MATCH (a)--(c) \
                            RETURN count(*) AS n";
        let template = PreparedGraphWriteChainText::prepare(tck_match8_2, R, resolve)
            .expect("WITH * after relationship MERGE must prepare as a write chain");
        assert!(template.returns_rows());
        let bound = template
            .bind_parameters(&GqlParameters::new())
            .expect("zero-parameter chain binds");
        assert_eq!(bound.columns(), &["n"]);

        // Standalone RETURN * after relationship MERGE remains explicitly refused.
        let unprojected = "MATCH (a:Person), (b:Person) MERGE (a)-[:KNOWS]->(b) RETURN *";
        assert!(PreparedGraphWriteChainText::prepare(unprojected, R, resolve).is_err());
    }
}
