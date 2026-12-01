use super::*;
use crate::{GlaExecutionEvent, GqlScalarParameter, GraphIntegerExpression, GraphIntegerOp};
use fgdb_types::CanonicalScalar;

fn literal(value: i64) -> GraphSetValue {
    GraphSetValue::Literal(GqlScalarParameter::new(CanonicalScalar::Int(value)).unwrap())
}

fn call(arguments: Vec<GraphSetValue>) -> PreparedProcedureCall {
    PreparedProcedureCall {
        namespace: "fnx".into(),
        name: "single_source_shortest_path_length".into(),
        arguments,
        input_types: Vec::new(),
        names: Vec::new(),
        graph_projection: None,
        catalog_symbols: None,
        outputs: vec!["vertex".into(), "distance".into()],
        vertices: vec![0],
    }
}

#[test]
fn fixed_argument_copy_retains_wide_id_null_and_named_envelope() {
    let source = GraphValue::Vertex(VId(u128::MAX));
    let null = GraphSetValue::TypedNull(super::super::GraphSetColumnType::Any);
    let ordinary = call(vec![GraphSetValue::Value(source.clone()), null.clone()]);
    let expected = [source.clone(), GraphValue::Scalar(CanonicalScalar::Null)];
    assert_eq!(
        ordinary
            .fixed_arguments_with_control(&mut |_| Ok::<_, ()>(()))
            .unwrap()
            .unwrap(),
        expected
    );
    let mut named = call(vec![GraphSetValue::List(vec![
        GraphSetValue::Value(source),
        null,
    ])]);
    named.names.push("args".into());
    let values = named
        .fixed_arguments_with_control(&mut |_| Ok::<_, ()>(()))
        .unwrap()
        .unwrap();
    assert_eq!(values, [GraphValue::List(expected.into())]);
    let parameter = call(vec![GraphSetValue::Value(values[0].clone())]);
    assert_eq!(
        parameter
            .fixed_arguments_with_control(&mut |_| Ok::<_, ()>(()))
            .unwrap()
            .unwrap(),
        values
    );
}

#[test]
fn computed_correlated_and_nested_arguments_refuse_without_execution() {
    let computed = GraphIntegerExpression::prepare(&[
        GraphIntegerOp::Literal(Some(1)),
        GraphIntegerOp::Literal(Some(0)),
        GraphIntegerOp::Binary(crate::GraphIntegerBinary::Divide),
    ])
    .unwrap();
    for argument in [
        GraphSetValue::Integer(computed),
        GraphSetValue::Range {
            start: Box::new(literal(0)),
            end: Box::new(literal(i64::MAX)),
            step: None,
        },
        GraphSetValue::List(vec![GraphSetValue::List(vec![literal(1)])]),
        GraphSetValue::Value(GraphValue::List(
            vec![GraphValue::List(
                vec![GraphValue::Scalar(CanonicalScalar::Int(1))].into(),
            )]
            .into(),
        )),
    ] {
        let mut events = 0;
        assert!(
            call(vec![argument])
                .fixed_arguments_with_control(&mut |_| {
                    events += 1;
                    Ok::<_, ()>(())
                })
                .unwrap()
                .is_none()
        );
        assert!(events < 10, "no computed program or nested value traversal");
    }
    let mut correlated = call(vec![literal(1)]);
    correlated
        .input_types
        .push(super::super::GraphSetColumnType::Vertex);
    assert!(
        correlated
            .fixed_arguments_with_control(&mut |_| -> Result<(), ()> {
                panic!("correlated call cannot copy a fixed argument")
            })
            .unwrap()
            .is_none()
    );
}

#[test]
fn fixed_argument_copy_is_cancellable_before_each_growth_and_retryable() {
    let call = call(vec![GraphSetValue::List(vec![literal(7), literal(2)])]);
    let mut events = Vec::new();
    let expected = call
        .fixed_arguments_with_control(&mut |event| {
            assert_ne!(event, GlaExecutionEvent::ResultRow);
            events.push(event);
            Ok::<_, usize>(())
        })
        .unwrap()
        .unwrap();
    assert!(events.contains(&GlaExecutionEvent::ScratchEntry));
    for refusal in 0..events.len() {
        let mut seen = 0;
        let result = call.fixed_arguments_with_control(&mut |event| {
            assert_eq!(event, events[seen]);
            let at = seen;
            seen += 1;
            if at == refusal { Err(refusal) } else { Ok(()) }
        });
        assert!(matches!(result, Err(at) if at == refusal));
    }
    assert_eq!(
        call.fixed_arguments_with_control(&mut |_| Ok::<_, ()>(()))
            .unwrap()
            .unwrap(),
        expected
    );
}
