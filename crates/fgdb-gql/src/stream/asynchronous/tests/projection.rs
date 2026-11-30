use super::*;
use crate::scan_stream::ScanError;
use crate::{
    GraphElementKey, GraphSetProjection, GraphSetQuantifier, GraphSetValue, PreparedGraphSet,
};

fn input(text: &str) -> PreparedGraphSet {
    PreparedGraphText::prepare(text, |kind, name: &str| {
        (kind == GraphSymbolKind::Property)
            .then(|| {
                name.strip_prefix('p')
                    .and_then(|name| name.parse::<u64>().ok())
                    .map(|id| GraphSymbol::Property(PropertyKeyId(id)))
            })
            .flatten()
    })
    .unwrap()
    .bind_parameters(&GqlParameters::new())
    .unwrap()
    .into()
}

fn property(key: u64, receiver: GraphSetValue) -> GraphSetValue {
    GraphSetValue::MapGet {
        map: Box::new(receiver),
        key: format!("p{key}").into(),
        property: GraphElementKey::Property(PropertyKeyId(key)),
    }
}

fn projected(value: GraphSetValue) -> PreparedGraphSet {
    input("MATCH (n) RETURN n AS id")
        .project(
            vec![
                GraphSetProjection::new("id", GraphSetValue::Column(0)),
                GraphSetProjection::new("value", value),
            ],
            GraphSetQuantifier::All,
        )
        .unwrap()
}

#[test]
fn computed_demand_unions_native_and_lazy_root_reads_before_any_source_is_opened() {
    let fields = (1..16)
        .map(|key| property(key, GraphSetValue::Column(0)))
        .collect();
    let make = |value| {
        input("MATCH (n) WHERE n.p0 = 1 RETURN n AS id")
            .project(
                vec![
                    GraphSetProjection::new("id", GraphSetValue::Column(0)),
                    GraphSetProjection::new("values", value),
                ],
                GraphSetQuantifier::All,
            )
            .unwrap()
    };
    let accepted = make(GraphSetValue::List(fields));
    let plan = AsyncVertexProjectionPlan::compile(&accepted).unwrap();
    let VertexScanPropertyDemand::Properties(keys) = plan.property_demand() else {
        panic!("complete root demand must be selected properties");
    };
    assert_eq!(keys.keys(), &(0..16).map(PropertyKeyId).collect::<Vec<_>>());

    // A statically unselected branch still participates. Its sixteenth VM key
    // plus the native predicate exceeds the physical source's total bound.
    let refused = make(GraphSetValue::Case {
        arms: vec![(
            GraphSetValue::Value(GraphValue::Scalar(CanonicalScalar::Bool(true))),
            GraphSetValue::List(
                (1..16)
                    .map(|key| property(key, GraphSetValue::Column(0)))
                    .collect(),
            ),
        )],
        otherwise: Some(Box::new(GraphSetValue::List(vec![property(
            16,
            GraphSetValue::Column(0),
        )]))),
    });
    assert!(AsyncVertexProjectionPlan::compile(&refused).is_err());

    let indirect = projected(property(
        1,
        GraphSetValue::Index {
            list: Box::new(GraphSetValue::List(vec![GraphSetValue::Column(0)])),
            index: Box::new(GraphSetValue::Value(GraphValue::Scalar(
                CanonicalScalar::Int(0),
            ))),
        },
    ));
    assert_eq!(
        AsyncVertexProjectionPlan::compile(&indirect)
            .unwrap()
            .property_demand(),
        VertexScanPropertyDemand::Properties(PropertySelection::one(PropertyKeyId(1)))
    );
}

#[test]
fn computed_dynamic_root_reads_keep_the_current_record_and_one_candidate_charge() {
    // Build a real element-read VM cell, rather than a text property already
    // hoisted to a native source column. The source pattern itself needs only n.
    let query = projected(property(1, GraphSetValue::Column(0)));
    let compiled = AsyncVertexProjectionPlan::compile(&query).unwrap();
    assert_eq!(
        compiled.property_demand(),
        VertexScanPropertyDemand::Properties(PropertySelection::one(PropertyKeyId(1)))
    );
    let input = source(vec![
        sample(1, Some(CanonicalScalar::Int(99)), false),
        sample(2, Some(CanonicalScalar::Int(7)), true),
        sample(3, None, true),
    ]);
    let signals = input.signals.clone();
    let mut cursor = AsyncVertexProjectionCursor::new(input, compiled, wide(), || Ok::<_, ()>(()));
    let first = ready(cursor.next()).unwrap().unwrap();
    assert_eq!(
        first.values(),
        &[
            GraphValue::Vertex(VId(2)),
            GraphValue::Scalar(CanonicalScalar::Int(7))
        ]
    );
    drop(first);
    let second = ready(cursor.next()).unwrap().unwrap();
    assert_eq!(
        second.values(),
        &[
            GraphValue::Vertex(VId(3)),
            GraphValue::Scalar(CanonicalScalar::Null)
        ]
    );
    drop(second);
    assert!(ready(cursor.next()).is_none());
    assert_eq!(cursor.row_stats().snapshot_records, 3);
    assert_eq!(cursor.row_stats().result_rows, 2);
    assert_eq!(
        signals.reads.get(),
        3,
        "VM property access must not reopen a source history"
    );
    assert!(signals.dropped.get());
    assert_eq!(signals.live_outputs.get(), 0);
    assert_eq!(signals.live_evaluation.get(), 0);
}

#[test]
fn computed_suffix_failure_uses_matching_row_ordinal_and_pending_drop_fuses() {
    let query = crate::PreparedGraphSetText::prepare(
        "MATCH (n) RETURN n, 10 / n.p AS quotient LIMIT 1",
        |kind, name: &str| {
            (kind == GraphSymbolKind::Property && name == "p")
                .then_some(GraphSymbol::Property(PropertyKeyId(1)))
        },
    )
    .unwrap()
    .bind_parameters(&GqlParameters::new())
    .unwrap();
    let compiled = AsyncVertexProjectionPlan::compile(&query).unwrap();
    let input = source(vec![
        sample(1, Some(CanonicalScalar::Int(0)), false),
        sample(2, Some(CanonicalScalar::Int(2)), true),
        sample(3, Some(CanonicalScalar::Int(0)), true),
    ]);
    let signals = input.signals.clone();
    let mut cursor =
        AsyncVertexProjectionCursor::new(input, compiled.clone(), wide(), || Ok::<_, ()>(()));
    drop(ready(cursor.next()).unwrap().unwrap());
    assert!(matches!(
        ready(cursor.next()),
        Some(Err(GqlQueryError::Source(ScanError::Projection {
            row: 1,
            column: 1,
            ..
        })))
    ));
    assert_eq!(cursor.row_stats().snapshot_records, 3);
    assert_eq!(cursor.row_stats().result_rows, 1);
    assert_eq!(cursor.state(), VertexScanState::Failed);
    assert!(signals.dropped.get());
    assert!(ready(cursor.next()).is_none());

    let mut input = source(vec![sample(1, Some(CanonicalScalar::Int(2)), true)]);
    input.pending_at = Some(0);
    let signals = input.signals.clone();
    let mut cursor = AsyncVertexProjectionCursor::new(input, compiled, wide(), || Ok::<_, ()>(()));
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
    assert_eq!(cursor.state(), VertexScanState::Failed);
    assert!(signals.dropped.get());
    assert!(ready(cursor.next()).is_none());
}

fn selected(list: GraphSetValue, index: i64) -> GraphSetValue {
    GraphSetValue::Index {
        list: Box::new(list),
        index: Box::new(GraphSetValue::Value(GraphValue::Scalar(
            CanonicalScalar::Int(index),
        ))),
    }
}

#[test]
fn computed_indirect_receivers_keep_the_current_root_through_values_and_locals() {
    let root = GraphSetValue::Column(0);
    let null = GraphSetValue::Value(GraphValue::Scalar(CanonicalScalar::Null));
    let wrapped = GraphSetValue::List(vec![root.clone()]);
    let map = GraphSetValue::MapLiteral {
        keys: vec![Box::<str>::from("node")].into_boxed_slice(),
        values: vec![wrapped.clone()],
        guard: None,
    };
    let receivers = vec![
        selected(wrapped.clone(), 0),
        selected(selected(GraphSetValue::List(vec![wrapped.clone()]), 0), 0),
        selected(
            GraphSetValue::MapGet {
                map: Box::new(map),
                key: "node".into(),
                property: GraphElementKey::Missing,
            },
            0,
        ),
        GraphSetValue::Case {
            arms: vec![(
                GraphSetValue::Value(GraphValue::Scalar(CanonicalScalar::Bool(true))),
                root.clone(),
            )],
            otherwise: Some(Box::new(null.clone())),
        },
        GraphSetValue::Function {
            function: crate::GraphValueFunction::Coalesce,
            argument: Box::new(GraphSetValue::List(vec![null.clone(), root.clone()])),
        },
        // The typed builder's unary coalesce preserves its actual argument.
        GraphSetValue::Function {
            function: crate::GraphValueFunction::Coalesce,
            argument: Box::new(root.clone()),
        },
        selected(
            GraphSetValue::Function {
                function: crate::GraphValueFunction::Reverse,
                argument: Box::new(GraphSetValue::List(vec![null.clone(), root.clone()])),
            },
            0,
        ),
        selected(
            GraphSetValue::Slice {
                list: Box::new(GraphSetValue::List(vec![null.clone(), root.clone()])),
                from: Some(Box::new(GraphSetValue::Value(GraphValue::Scalar(
                    CanonicalScalar::Int(1),
                )))),
                to: None,
            },
            0,
        ),
        // Both inner initializers read the original outer Local(0). Pushing
        // the first initializer early would incorrectly bind the second to NULL.
        GraphSetValue::Let {
            values: vec![root.clone()],
            body: Box::new(GraphSetValue::Let {
                values: vec![null.clone(), GraphSetValue::Local(0)],
                body: Box::new(GraphSetValue::Local(0)),
            }),
        },
        // The scalar VM's list concatenation can carry a graph identity.
        // It must not erase this lexical input's selected-property demand.
        GraphSetValue::Let {
            values: vec![wrapped],
            body: Box::new(selected(
                GraphSetValue::Integer(
                    crate::GraphIntegerExpression::prepare_scalar(&[
                        crate::GraphIntegerOp::Local(0),
                        crate::GraphIntegerOp::Literal(Some(1)),
                        crate::GraphIntegerOp::Binary(crate::GraphIntegerBinary::Add),
                    ])
                    .unwrap(),
                ),
                0,
            )),
        },
    ];
    for (case, receiver) in receivers.into_iter().enumerate() {
        let query = projected(property(1, receiver));
        let compiled = AsyncVertexProjectionPlan::compile(&query).unwrap();
        assert_eq!(
            compiled.property_demand(),
            VertexScanPropertyDemand::Properties(PropertySelection::one(PropertyKeyId(1))),
            "case {case}"
        );
        let input = source(vec![
            sample(1, Some(CanonicalScalar::Int(99)), false),
            sample(2, Some(CanonicalScalar::Int(7)), true),
            sample(3, None, true),
        ]);
        let signals = input.signals.clone();
        let mut cursor =
            AsyncVertexProjectionCursor::new(input, compiled, wide(), || Ok::<_, ()>(()));
        let mut rows = Vec::new();
        while let Some(row) = ready(cursor.next()) {
            rows.push(row.unwrap().values().to_vec());
        }
        assert_eq!(
            rows,
            vec![
                vec![
                    GraphValue::Vertex(VId(2)),
                    GraphValue::Scalar(CanonicalScalar::Int(7)),
                ],
                vec![
                    GraphValue::Vertex(VId(3)),
                    GraphValue::Scalar(CanonicalScalar::Null),
                ],
            ],
            "case {case}"
        );
        assert_eq!(cursor.row_stats().snapshot_records, 3, "case {case}");
        assert_eq!(signals.reads.get(), 3, "case {case}");
        assert!(signals.dropped.get());
        assert_eq!(signals.live_outputs.get(), 0);
        assert_eq!(signals.live_evaluation.get(), 0);
    }
}

#[test]
fn computed_comprehension_and_quantifier_locals_keep_property_demand_and_nulls() {
    let root = GraphSetValue::Column(0);
    let null = GraphSetValue::Value(GraphValue::Scalar(CanonicalScalar::Null));
    let value = GraphSetValue::List(vec![
        GraphSetValue::Comprehension {
            list: Box::new(GraphSetValue::List(vec![root.clone(), null.clone()])),
            filter: None,
            map: Some(Box::new(property(1, GraphSetValue::Local(0)))),
        },
        GraphSetValue::Quantifier {
            kind: crate::GraphListQuantifier::All,
            list: Box::new(GraphSetValue::List(vec![root])),
            predicate: Box::new(GraphSetValue::Equal {
                left: Box::new(property(1, GraphSetValue::Local(0))),
                right: Box::new(GraphSetValue::Value(GraphValue::Scalar(
                    CanonicalScalar::Int(7),
                ))),
            }),
        },
    ]);
    let compiled = AsyncVertexProjectionPlan::compile(&projected(value)).unwrap();
    assert_eq!(
        compiled.property_demand(),
        VertexScanPropertyDemand::Properties(PropertySelection::one(PropertyKeyId(1)))
    );
    let input = source(vec![
        sample(2, Some(CanonicalScalar::Int(7)), true),
        sample(3, None, true),
    ]);
    let signals = input.signals.clone();
    let mut cursor = AsyncVertexProjectionCursor::new(input, compiled, wide(), || Ok::<_, ()>(()));
    let null = GraphValue::Scalar(CanonicalScalar::Null);
    for (id, field, truth) in [
        (
            2,
            GraphValue::Scalar(CanonicalScalar::Int(7)),
            GraphValue::Scalar(CanonicalScalar::Bool(true)),
        ),
        (3, null.clone(), null.clone()),
    ] {
        let row = ready(cursor.next()).unwrap().unwrap();
        assert_eq!(
            row.values(),
            &[
                GraphValue::Vertex(VId(id)),
                GraphValue::List(
                    vec![
                        GraphValue::List(vec![field, null.clone()].into_boxed_slice()),
                        truth,
                    ]
                    .into_boxed_slice()
                ),
            ]
        );
        drop(row);
    }
    assert!(ready(cursor.next()).is_none());
    assert_eq!(signals.reads.get(), 2);
    assert_eq!(signals.live_outputs.get(), 0);
}

#[test]
fn computed_receiver_provenance_rejects_unretained_ids_and_preserves_lazy_demands() {
    let foreign = GraphSetValue::Value(GraphValue::Vertex(VId(2)));
    let root = GraphSetValue::Column(0);
    let unknowns = vec![
        foreign.clone(),
        selected(GraphSetValue::List(vec![root.clone(), foreign.clone()]), 0),
        GraphSetValue::Case {
            arms: vec![(
                GraphSetValue::Value(GraphValue::Scalar(CanonicalScalar::Bool(true))),
                root.clone(),
            )],
            otherwise: Some(Box::new(foreign.clone())),
        },
        GraphSetValue::Let {
            values: vec![GraphSetValue::Value(GraphValue::List(
                vec![GraphValue::List(
                    vec![GraphValue::Vertex(VId(2))].into_boxed_slice(),
                )]
                .into_boxed_slice(),
            ))],
            body: Box::new(selected(selected(GraphSetValue::Local(0), 0), 0)),
        },
        GraphSetValue::Let {
            values: vec![GraphSetValue::List(vec![foreign])],
            body: Box::new(selected(
                GraphSetValue::Integer(
                    crate::GraphIntegerExpression::prepare_scalar(&[
                        crate::GraphIntegerOp::Local(0),
                        crate::GraphIntegerOp::Literal(Some(1)),
                        crate::GraphIntegerOp::Binary(crate::GraphIntegerBinary::Add),
                    ])
                    .unwrap(),
                ),
                0,
            )),
        },
    ];
    for receiver in unknowns {
        assert!(AsyncVertexProjectionPlan::compile(&projected(property(1, receiver))).is_err());
    }

    // Every lazy key remains an admission demand, even with LIMIT zero.
    let keys = GraphSetValue::Comprehension {
        list: Box::new(GraphSetValue::List(vec![root])),
        filter: None,
        map: Some(Box::new(GraphSetValue::Case {
            arms: vec![(
                GraphSetValue::Value(GraphValue::Scalar(CanonicalScalar::Bool(true))),
                GraphSetValue::List(
                    (0..16)
                        .map(|key| property(key, GraphSetValue::Local(0)))
                        .collect(),
                ),
            )],
            otherwise: Some(Box::new(property(16, GraphSetValue::Local(0)))),
        })),
    };
    assert!(AsyncVertexProjectionPlan::compile(&projected(keys).with_page(0, Some(0))).is_err());

    // An ordinary stored map's entries cannot introduce graph identities.
    let nested = projected(property(2, property(1, GraphSetValue::Column(0))));
    assert_eq!(
        AsyncVertexProjectionPlan::compile(&nested)
            .unwrap()
            .property_demand(),
        VertexScanPropertyDemand::Properties(PropertySelection::one(PropertyKeyId(1)))
    );
}
