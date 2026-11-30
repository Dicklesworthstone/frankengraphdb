use super::*;
use crate::scan_stream::ScanError;
use crate::{
    GraphElementKey, GraphSetProjection, GraphSetQuantifier, GraphSetValue, PreparedGraphSet,
};

fn root(text: &str) -> PreparedGraphSet {
    PreparedGraphText::prepare(text, symbols)
        .unwrap()
        .bind_parameters(&GqlParameters::new())
        .unwrap()
        .into()
}

fn property(column: usize, key: PropertyKeyId) -> GraphSetValue {
    GraphSetValue::MapGet {
        map: Box::new(GraphSetValue::Column(column)),
        key: format!("p{}", key.0).into(),
        property: GraphElementKey::Property(key),
    }
}

fn projected_root(direction: GlaDirection, any: bool) -> PreparedGraphSet {
    let (left, right) = match direction {
        GlaDirection::Forward => ("-", "->"),
        GlaDirection::Reverse => ("<-", "-"),
        GlaDirection::Undirected => ("-", "-"),
    };
    let relation = if any { "" } else { ":R" };
    root(&format!(
        "MATCH (a){left}[r{relation}]{right}(b) RETURN r,a,b"
    ))
    .project(
        vec![
            GraphSetProjection::new("r", GraphSetValue::Column(0)),
            GraphSetProjection::new("a", GraphSetValue::Column(1)),
            GraphSetProjection::new("b", GraphSetValue::Column(2)),
            GraphSetProjection::new("ep", property(0, P)),
            GraphSetProjection::new("ap", property(1, P)),
            GraphSetProjection::new("bp", property(2, P)),
        ],
        GraphSetQuantifier::All,
    )
    .unwrap()
}

#[test]
fn computed_edge_reads_match_independent_orientation_oracle_without_another_history() {
    for direction in [
        GlaDirection::Forward,
        GlaDirection::Reverse,
        GlaDirection::Undirected,
    ] {
        for any in [false, true] {
            for page in [None, Some((1, 2))] {
                let mut query = projected_root(direction, any);
                if let Some((offset, count)) = page {
                    query = query.with_page(offset, Some(count));
                }
                let compiled = AsyncEdgeProjectionPlan::compile(&query).unwrap();
                assert_eq!(compiled.root_direction(), direction);
                assert_eq!(
                    compiled.selected_property_demand(),
                    EdgeScanPropertySelection {
                        edge: PropertySelection::one(P),
                        endpoints: PropertySelection::one(P),
                    }
                );
                let input = inputs();
                let expected = oracle(
                    &input,
                    direction,
                    any,
                    0,
                    page.map_or(0, |(offset, _)| offset as usize),
                    page.map_or(usize::MAX, |(_, count)| count as usize),
                );
                let input_len = input.len();
                let mut source = Source::new(input);
                source.expected_columns = 3;
                let counts = source.counts.clone();
                let mut cursor = AsyncEdgeProjectionCursor::new(source, compiled, policy(), ok);
                let mut rows = Vec::new();
                while let Some(row) = run(cursor.next()) {
                    rows.push(row.unwrap());
                }
                assert_eq!(
                    rows.iter()
                        .map(|row| row.values().to_vec())
                        .collect::<Vec<_>>(),
                    expected
                );
                assert_eq!(cursor.snapshot_seq(), CommitSeq(11));
                assert_eq!(cursor.row_stats().snapshot_records, input_len as u64);
                assert_eq!(cursor.row_stats().result_rows, rows.len() as u64);
                assert_eq!(counts.reads.load(Ordering::SeqCst), input_len + 1);
                assert_eq!(counts.built.load(Ordering::SeqCst), input_len - 1);
                assert_eq!(counts.maximum_records.load(Ordering::SeqCst), 1);
                assert_eq!(counts.records.load(Ordering::SeqCst), 0);
                assert_eq!(counts.drops.load(Ordering::SeqCst), 1);
                drop(rows);
                assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
            }
        }
    }
}

#[test]
fn computed_edge_demand_is_complete_bounded_and_rejects_unproved_or_joined_reads() {
    let make = |overflow: Option<usize>| {
        let mut cells = vec![
            GraphSetProjection::new("r", GraphSetValue::Column(0)),
            GraphSetProjection::new("a", GraphSetValue::Column(1)),
        ];
        for (name, column) in [("edge", 0), ("endpoint", 1)] {
            let fields = GraphSetValue::List(
                (0..16)
                    .map(|key| property(column, PropertyKeyId(key)))
                    .collect(),
            );
            let value = if overflow == Some(column) {
                GraphSetValue::Case {
                    arms: vec![(
                        GraphSetValue::Value(GraphValue::Scalar(CanonicalScalar::Bool(true))),
                        fields,
                    )],
                    otherwise: Some(Box::new(GraphSetValue::List(vec![property(
                        column,
                        PropertyKeyId(16),
                    )]))),
                }
            } else {
                fields
            };
            cells.push(GraphSetProjection::new(name, value));
        }
        root("MATCH (a)-[r:R]->(b) WHERE r.p > 0 AND a.p > 0 RETURN r,a,b")
            .project(cells, GraphSetQuantifier::All)
            .unwrap()
    };
    let selected = AsyncEdgeProjectionPlan::compile(&make(None))
        .unwrap()
        .selected_property_demand();
    assert_eq!(selected.edge.len(), 16);
    assert_eq!(selected.endpoints.len(), 16);
    assert!(AsyncEdgeProjectionPlan::compile(&make(Some(0))).is_err());
    assert!(AsyncEdgeProjectionPlan::compile(&make(Some(1))).is_err());

    let indirect = root("MATCH (a)-[r:R]->(b) RETURN r,a,b")
        .project(
            vec![
                GraphSetProjection::new("r", GraphSetValue::Column(0)),
                GraphSetProjection::new(
                    "value",
                    GraphSetValue::MapGet {
                        map: Box::new(GraphSetValue::Index {
                            list: Box::new(GraphSetValue::List(vec![GraphSetValue::Column(0)])),
                            index: Box::new(GraphSetValue::Value(GraphValue::Scalar(
                                CanonicalScalar::Int(0),
                            ))),
                        }),
                        key: "p".into(),
                        property: GraphElementKey::Property(P),
                    },
                ),
            ],
            GraphSetQuantifier::All,
        )
        .unwrap();
    assert_eq!(
        AsyncEdgeProjectionPlan::compile(&indirect)
            .unwrap()
            .selected_property_demand(),
        EdgeScanPropertySelection {
            edge: PropertySelection::one(P),
            endpoints: PropertySelection::EMPTY,
        }
    );
    for text in [
        "MATCH (a)-[r:R]->(b) RETURN r.p + 1 AS cost ORDER BY r",
        "MATCH (a)-[r:R]->(b) RETURN r, r.p + 1 AS cost ORDER BY r DESC",
        "MATCH (a)-[r:R]->(b)-[s:R]->(c) RETURN r,s,r.p+s.p AS cost",
    ] {
        let query = crate::PreparedGraphSetText::prepare(text, symbols)
            .unwrap()
            .bind_parameters(&GqlParameters::new())
            .unwrap();
        assert!(AsyncEdgeProjectionPlan::compile(&query).is_err(), "{text}");
    }
}

#[test]
fn computed_edge_suffix_errors_and_pending_drop_preserve_the_orientation_owner() {
    for count in [0, 1] {
        let query = crate::PreparedGraphSetText::prepare(
            &format!("MATCH (a)-[r:R]->(b) RETURN r,10/r.p AS quotient LIMIT {count}"),
            symbols,
        )
        .unwrap()
        .bind_parameters(&GqlParameters::new())
        .unwrap();
        let compiled = AsyncEdgeProjectionPlan::compile(&query).unwrap();
        let mut input = inputs();
        input.truncate(3);
        let mut zero = (**input[2].1.as_ref().unwrap()).clone();
        zero.properties = vec![(P, CanonicalScalar::Int(0).into())];
        input[2].1 = Some(Arc::new(zero));
        let mut source = Source::new(input);
        source.expected_columns = 2;
        let counts = source.counts.clone();
        let mut cursor = AsyncEdgeProjectionCursor::new(source, compiled, policy(), ok);
        if count == 1 {
            drop(run(cursor.next()).unwrap().unwrap());
        }
        assert!(matches!(
            run(cursor.next()),
            Some(Err(GqlQueryError::Source(ScanError::Projection {
                row: 1,
                column: 1,
                ..
            })))
        ));
        assert_eq!(cursor.row_stats().result_rows, count);
        assert_eq!(cursor.row_stats().snapshot_records, 3);
        assert_eq!(cursor.state(), EdgeScanState::Failed);
        assert_eq!(counts.records.load(Ordering::SeqCst), 0);
        assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
        assert_eq!(counts.drops.load(Ordering::SeqCst), 1);
        assert!(run(cursor.next()).is_none());
    }

    let query = projected_root(GlaDirection::Undirected, false).with_page(0, Some(1));
    let compiled = AsyncEdgeProjectionPlan::compile(&query).unwrap();
    let mut source = Source::new(inputs());
    source.expected_columns = 3;
    let counts = source.counts.clone();
    let mut cursor = AsyncEdgeProjectionCursor::new(source, compiled, policy(), ok);
    let held = run(cursor.next()).unwrap().unwrap();
    assert_eq!(
        counts.records.load(Ordering::SeqCst),
        1,
        "second orientation retains the same record"
    );
    assert_eq!(counts.built.load(Ordering::SeqCst), 1);
    let mut pending = Box::pin(cursor.next());
    fn assert_send<T: Send>(_: &T) {}
    assert_send(&pending);
    assert!(
        pending
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    drop(pending);
    assert_eq!(cursor.state(), EdgeScanState::Failed);
    assert_eq!(counts.records.load(Ordering::SeqCst), 0);
    assert_eq!(counts.drops.load(Ordering::SeqCst), 1);
    assert_eq!(
        counts.guards.load(Ordering::SeqCst),
        1,
        "earlier delivery keeps its guard"
    );
    assert!(run(cursor.next()).is_none());
    drop(held);
    assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
}

#[test]
fn indirect_edge_and_endpoint_receivers_keep_orientation_and_source_ownership() {
    let field = |receiver| GraphSetValue::MapGet {
        map: Box::new(receiver),
        key: "p".into(),
        property: GraphElementKey::Property(P),
    };
    for direction in [
        GlaDirection::Forward,
        GlaDirection::Reverse,
        GlaDirection::Undirected,
    ] {
        for any in [false, true] {
            let (left, right) = match direction {
                GlaDirection::Forward => ("-", "->"),
                GlaDirection::Reverse => ("<-", "-"),
                GlaDirection::Undirected => ("-", "-"),
            };
            let relation = if any { "" } else { ":R" };
            let query = root(&format!(
                "MATCH (a){left}[r{relation}]{right}(b) RETURN r,a,b"
            ))
            .project(
                vec![
                    GraphSetProjection::new("r", GraphSetValue::Column(0)),
                    GraphSetProjection::new("a", GraphSetValue::Column(1)),
                    GraphSetProjection::new("b", GraphSetValue::Column(2)),
                    GraphSetProjection::new(
                        "ep",
                        field(GraphSetValue::Function {
                            function: crate::GraphValueFunction::Coalesce,
                            argument: Box::new(GraphSetValue::List(vec![
                                GraphSetValue::Value(GraphValue::Scalar(CanonicalScalar::Null)),
                                GraphSetValue::Column(0),
                            ])),
                        }),
                    ),
                    GraphSetProjection::new(
                        "ap",
                        field(GraphSetValue::Index {
                            list: Box::new(GraphSetValue::List(vec![
                                GraphSetValue::Column(1),
                                GraphSetValue::Column(2),
                            ])),
                            index: Box::new(GraphSetValue::Value(GraphValue::Scalar(
                                CanonicalScalar::Int(0),
                            ))),
                        }),
                    ),
                    GraphSetProjection::new(
                        "bp",
                        field(GraphSetValue::Case {
                            arms: vec![(
                                GraphSetValue::Value(GraphValue::Scalar(CanonicalScalar::Bool(
                                    false,
                                ))),
                                GraphSetValue::Column(1),
                            )],
                            otherwise: Some(Box::new(GraphSetValue::Column(2))),
                        }),
                    ),
                ],
                GraphSetQuantifier::All,
            )
            .unwrap();
            let plan = AsyncEdgeProjectionPlan::compile(&query).unwrap();
            assert_eq!(
                plan.selected_property_demand(),
                EdgeScanPropertySelection {
                    edge: PropertySelection::one(P),
                    endpoints: PropertySelection::one(P),
                }
            );
            let input = inputs();
            let expected = oracle(&input, direction, any, 0, 0, usize::MAX);
            let input_len = input.len();
            let mut source = Source::new(input);
            source.expected_columns = 3;
            let counts = source.counts.clone();
            let mut cursor = AsyncEdgeProjectionCursor::new(source, plan, policy(), ok);
            let mut rows = Vec::new();
            while let Some(row) = run(cursor.next()) {
                rows.push(row.unwrap());
            }
            assert_eq!(
                rows.iter()
                    .map(|row| row.values().to_vec())
                    .collect::<Vec<_>>(),
                expected
            );
            assert_eq!(cursor.row_stats().snapshot_records, input_len as u64);
            assert_eq!(counts.reads.load(Ordering::SeqCst), input_len + 1);
            assert_eq!(counts.maximum_records.load(Ordering::SeqCst), 1);
            assert_eq!(counts.records.load(Ordering::SeqCst), 0);
            assert_eq!(counts.drops.load(Ordering::SeqCst), 1);
            drop(rows);
            assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
        }
    }
}

#[test]
fn conditional_receiver_demands_both_element_kinds_even_when_one_arm_is_unselected() {
    let key = PropertyKeyId(19);
    let query = root("MATCH (a)-[r:R]->(b) RETURN r,a,b")
        .project(
            vec![
                GraphSetProjection::new("r", GraphSetValue::Column(0)),
                GraphSetProjection::new(
                    "choice",
                    GraphSetValue::MapGet {
                        map: Box::new(GraphSetValue::Case {
                            arms: vec![(
                                GraphSetValue::Value(GraphValue::Scalar(CanonicalScalar::Bool(
                                    true,
                                ))),
                                GraphSetValue::Column(0),
                            )],
                            otherwise: Some(Box::new(GraphSetValue::Column(1))),
                        }),
                        key: "p19".into(),
                        property: GraphElementKey::Property(key),
                    },
                ),
            ],
            GraphSetQuantifier::All,
        )
        .unwrap();
    assert_eq!(
        AsyncEdgeProjectionPlan::compile(&query.with_page(0, Some(0)))
            .unwrap()
            .selected_property_demand(),
        EdgeScanPropertySelection {
            edge: PropertySelection::one(key),
            endpoints: PropertySelection::one(key),
        }
    );
}

fn endpoint_scalar(value: CanonicalScalar) -> GraphSetValue {
    GraphSetValue::Value(GraphValue::Scalar(value))
}

fn stored_endpoint(kind: crate::GraphElementMetadata, value: GraphSetValue) -> GraphSetValue {
    GraphSetValue::ElementMetadata {
        kind,
        value: Box::new(value),
        catalog: None,
    }
}

fn endpoint_field(value: GraphSetValue, key: PropertyKeyId) -> GraphSetValue {
    GraphSetValue::MapGet {
        map: Box::new(value),
        key: format!("p{}", key.0).into(),
        property: GraphElementKey::Property(key),
    }
}

#[test]
fn stored_endpoints_follow_physical_edges_through_reverse_aliases_and_owned_outputs() {
    use crate::GraphElementMetadata::{EndNode, StartNode};

    for direction in [
        GlaDirection::Forward,
        GlaDirection::Reverse,
        GlaDirection::Undirected,
    ] {
        for any in [false, true] {
            for page in [None, Some((1, 2))] {
                let (left, right) = match direction {
                    GlaDirection::Forward => ("-", "->"),
                    GlaDirection::Reverse => ("<-", "-"),
                    GlaDirection::Undirected => ("-", "-"),
                };
                let relation = if any { "" } else { ":R" };
                let mut query = root(&format!(
                    "MATCH (a){left}[r{relation}]{right}(b) RETURN r,a,b"
                ))
                .project(
                    vec![
                        GraphSetProjection::new("r", GraphSetValue::Column(0)),
                        GraphSetProjection::new("a", GraphSetValue::Column(1)),
                        GraphSetProjection::new("b", GraphSetValue::Column(2)),
                        GraphSetProjection::new(
                            "from",
                            stored_endpoint(
                                StartNode,
                                GraphSetValue::Index {
                                    list: Box::new(GraphSetValue::List(vec![
                                        GraphSetValue::Column(0),
                                    ])),
                                    index: Box::new(endpoint_scalar(CanonicalScalar::Int(0))),
                                },
                            ),
                        ),
                        GraphSetProjection::new(
                            "to",
                            GraphSetValue::Let {
                                values: vec![GraphSetValue::Column(0)],
                                body: Box::new(stored_endpoint(EndNode, GraphSetValue::Local(0))),
                            },
                        ),
                        GraphSetProjection::new(
                            "from_fields",
                            GraphSetValue::Comprehension {
                                list: Box::new(GraphSetValue::List(vec![GraphSetValue::Column(0)])),
                                filter: None,
                                map: Some(Box::new(endpoint_field(
                                    stored_endpoint(StartNode, GraphSetValue::Local(0)),
                                    P,
                                ))),
                            },
                        ),
                        GraphSetProjection::new(
                            "to_field",
                            endpoint_field(
                                GraphSetValue::Index {
                                    list: Box::new(GraphSetValue::List(vec![stored_endpoint(
                                        EndNode,
                                        GraphSetValue::Column(0),
                                    )])),
                                    index: Box::new(endpoint_scalar(CanonicalScalar::Int(0))),
                                },
                                P,
                            ),
                        ),
                    ],
                    GraphSetQuantifier::All,
                )
                .unwrap();
                if let Some((offset, count)) = page {
                    query = query.with_page(offset, Some(count));
                }
                let plan = AsyncEdgeProjectionPlan::compile(&query).unwrap();
                assert_eq!(
                    plan.selected_property_demand(),
                    EdgeScanPropertySelection {
                        edge: PropertySelection::EMPTY,
                        endpoints: PropertySelection::one(P),
                    }
                );
                let input = inputs();
                let mut expected = oracle(
                    &input,
                    direction,
                    any,
                    0,
                    page.map_or(0, |(offset, _)| offset as usize),
                    page.map_or(usize::MAX, |(_, count)| count as usize),
                );
                for row in &mut expected {
                    let GraphValue::Edge(eid) = row[0] else {
                        panic!("independent edge identity");
                    };
                    let image = input
                        .iter()
                        .find(|(id, _)| *id == eid)
                        .unwrap()
                        .1
                        .as_ref()
                        .unwrap();
                    let field = |vid| {
                        let vertex = image
                            .vertices
                            .iter()
                            .find(|vertex| vertex.id == vid)
                            .unwrap();
                        scalar(
                            vertex
                                .properties
                                .first()
                                .map(|(_, value)| value.as_scalar().unwrap()),
                        )
                    };
                    row.truncate(3);
                    row.extend([
                        GraphValue::Vertex(image.source),
                        GraphValue::Vertex(image.target),
                        GraphValue::List(vec![field(image.source)].into()),
                        field(image.target),
                    ]);
                }
                let input_len = input.len();
                let mut source = Source::new(input);
                source.expected_columns = 3;
                let counts = source.counts.clone();
                let mut cursor = AsyncEdgeProjectionCursor::new(source, plan, policy(), ok);
                let mut rows = Vec::new();
                while let Some(row) = run(cursor.next()) {
                    rows.push(row.unwrap());
                }
                assert_eq!(
                    rows.iter()
                        .map(|row| row.values().to_vec())
                        .collect::<Vec<_>>(),
                    expected,
                    "{direction:?}, any {any}, page {page:?}"
                );
                assert_eq!(counts.reads.load(Ordering::SeqCst), input_len + 1);
                assert_eq!(counts.built.load(Ordering::SeqCst), input_len - 1);
                assert_eq!(counts.maximum_records.load(Ordering::SeqCst), 1);
                assert_eq!(counts.records.load(Ordering::SeqCst), 0);
                assert_eq!(counts.drops.load(Ordering::SeqCst), 1);
                assert_eq!(counts.guards.load(Ordering::SeqCst), rows.len());
                drop(cursor);
                assert_eq!(
                    rows.iter()
                        .map(|row| row.values().to_vec())
                        .collect::<Vec<_>>(),
                    expected
                );
                drop(rows);
                assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
            }
        }
    }
}

#[test]
fn endpoint_demands_keep_edge_and_vertex_domains_and_scan_every_lazy_operand() {
    use crate::GraphElementMetadata::{EndNode, StartNode};

    let make = |overflow| {
        let fields = GraphSetValue::List(
            (0..16)
                .map(|key| {
                    endpoint_field(
                        stored_endpoint(StartNode, GraphSetValue::Column(0)),
                        PropertyKeyId(key),
                    )
                })
                .collect(),
        );
        let fields = if overflow {
            GraphSetValue::Case {
                arms: vec![(endpoint_scalar(CanonicalScalar::Bool(true)), fields)],
                otherwise: Some(Box::new(endpoint_field(
                    stored_endpoint(EndNode, GraphSetValue::Column(0)),
                    PropertyKeyId(16),
                ))),
            }
        } else {
            fields
        };
        root("MATCH (a)-[r:R]->(b) RETURN r,a,b")
            .project(
                vec![
                    GraphSetProjection::new("r", GraphSetValue::Column(0)),
                    GraphSetProjection::new("fields", fields),
                    GraphSetProjection::new("edge_field", property(0, PropertyKeyId(99))),
                ],
                GraphSetQuantifier::All,
            )
            .unwrap()
            .with_page(0, Some(0))
    };
    let selected = AsyncEdgeProjectionPlan::compile(&make(false))
        .unwrap()
        .selected_property_demand();
    assert_eq!(selected.edge, PropertySelection::one(PropertyKeyId(99)));
    assert_eq!(selected.endpoints.len(), 16);
    assert!(AsyncEdgeProjectionPlan::compile(&make(true)).is_err());

    let mixed_key = PropertyKeyId(99);
    let mixed = root("MATCH (a)-[r:R]->(b) RETURN r,a,b")
        .project(
            vec![
                GraphSetProjection::new("r", GraphSetValue::Column(0)),
                GraphSetProjection::new(
                    "field",
                    endpoint_field(
                        GraphSetValue::Case {
                            arms: vec![(
                                endpoint_scalar(CanonicalScalar::Bool(true)),
                                GraphSetValue::Column(0),
                            )],
                            otherwise: Some(Box::new(stored_endpoint(
                                StartNode,
                                GraphSetValue::Column(0),
                            ))),
                        },
                        mixed_key,
                    ),
                ),
            ],
            GraphSetQuantifier::All,
        )
        .unwrap()
        .with_page(0, Some(0));
    assert_eq!(
        AsyncEdgeProjectionPlan::compile(&mixed)
            .unwrap()
            .selected_property_demand(),
        EdgeScanPropertySelection {
            edge: PropertySelection::one(mixed_key),
            endpoints: PropertySelection::one(mixed_key),
        }
    );

    for receiver in [
        GraphSetValue::Value(GraphValue::Edge(EId(1))),
        GraphSetValue::Index {
            list: Box::new(GraphSetValue::Value(GraphValue::List(
                vec![GraphValue::Edge(EId(1))].into(),
            ))),
            index: Box::new(endpoint_scalar(CanonicalScalar::Int(0))),
        },
        GraphSetValue::Case {
            arms: vec![(
                endpoint_scalar(CanonicalScalar::Bool(true)),
                GraphSetValue::Column(0),
            )],
            otherwise: Some(Box::new(GraphSetValue::Value(GraphValue::Edge(EId(1))))),
        },
    ] {
        let query = root("MATCH (a)-[r:R]->(b) RETURN r,a,b")
            .project(
                vec![
                    GraphSetProjection::new("r", GraphSetValue::Column(0)),
                    GraphSetProjection::new("outside", stored_endpoint(StartNode, receiver)),
                ],
                GraphSetQuantifier::All,
            )
            .unwrap()
            .with_page(0, Some(0));
        assert!(AsyncEdgeProjectionPlan::compile(&query).is_err());
    }
}

#[test]
fn endpoint_null_and_wrong_type_keep_skipped_and_suffix_failures() {
    use crate::GraphElementMetadata::StartNode;

    for (offset, count) in [(0, 0), (0, 1), (2, 1)] {
        let query = root("MATCH (a)-[r:R]->(b) RETURN r,a,b")
            .project(
                vec![
                    GraphSetProjection::new("r", GraphSetValue::Column(0)),
                    GraphSetProjection::new("from", stored_endpoint(StartNode, property(0, P))),
                ],
                GraphSetQuantifier::All,
            )
            .unwrap()
            .with_page(offset, Some(count));
        let plan = AsyncEdgeProjectionPlan::compile(&query).unwrap();
        let mut input = inputs();
        input.truncate(3);
        let mut missing = (**input[1].1.as_ref().unwrap()).clone();
        missing.properties.clear();
        input[1].1 = Some(Arc::new(missing));
        let mut source = Source::new(input);
        source.expected_columns = 3;
        let counts = source.counts.clone();
        let mut cursor = AsyncEdgeProjectionCursor::new(source, plan, policy(), ok);
        if offset == 0 && count == 1 {
            let first = run(cursor.next()).unwrap().unwrap();
            assert_eq!(first.values()[1], GraphValue::Scalar(CanonicalScalar::Null));
        }
        assert!(matches!(
            run(cursor.next()),
            Some(Err(GqlQueryError::Source(ScanError::Projection {
                row: 1,
                column: 1,
                error,
            }))) if error.kind == crate::GraphIntegerErrorKind::IncompatibleOperands
        ));
        assert_eq!(
            cursor.row_stats().result_rows,
            u64::from(offset == 0 && count == 1)
        );
        assert_eq!(cursor.state(), EdgeScanState::Failed);
        assert!(run(cursor.next()).is_none());
        assert_eq!(counts.records.load(Ordering::SeqCst), 0);
        assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
        assert_eq!(counts.drops.load(Ordering::SeqCst), 1);
    }
}
