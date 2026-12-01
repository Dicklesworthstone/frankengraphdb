//! Maintained analytic admission reads bound values without running a program.

use fgdb_delta_types::RelationId;
use fgdb_gql::algebra::GraphValue;
use fgdb_gql::{
    GlaExecutionEvent, GqlParameters, GraphSetValue, GraphSymbol, GraphSymbolKind,
    PreparedGraphSet, PreparedGraphSetText,
};
use fgdb_types::{CanonicalScalar, VId};

fn int(value: i64) -> GraphValue {
    GraphValue::Scalar(CanonicalScalar::Int(value))
}

fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    matches!((kind, name), (GraphSymbolKind::Relation, "R"))
        .then_some(GraphSymbol::Relation(RelationId(7)))
}

fn leaf(query: &PreparedGraphSet) -> &PreparedGraphSet {
    if let Some(input) = query.incremental_scope() {
        return leaf(input);
    }
    if let Some((input, _, _)) = query.incremental_projection() {
        return leaf(input);
    }
    query
}

#[test]
fn parsed_parameters_keep_source_cutoff_named_recipe_and_inline_graph_identity() {
    let parameters = GqlParameters::new()
        .with_int64("source", 42)
        .unwrap()
        .with_int64("cutoff", 3)
        .unwrap();
    for text in [
        "CALL fnx.single_source_shortest_path_length($source,$cutoff) YIELD vertex,distance",
        "CALL fnx.single_source_shortest_path_length({relations:['R'],parallel:'collapse'},$source,$cutoff) YIELD vertex,distance",
        "CALL fnx.single_source_shortest_path_length(source => $source,cutoff => $cutoff,relation => 'R',parallel => 'collapse') YIELD vertex,distance",
    ] {
        let query = PreparedGraphSetText::prepare(text, symbols)
            .unwrap()
            .bind_parameters(&parameters)
            .unwrap();
        let source = leaf(&query);
        assert!(
            source.incremental_procedure().is_none(),
            "zero-argument accessor stays narrow"
        );
        let (call, values) = source
            .incremental_fixed_procedure_with_control(&mut |_| Ok::<_, ()>(()))
            .unwrap()
            .unwrap_or_else(|| panic!("{text}"));
        assert_eq!(&values[..2], &[int(42), int(3)]);
        assert_eq!(call.name(), "single_source_shortest_path_length");
        if text.contains("source =>") {
            assert_eq!(
                call.argument_names(),
                ["source", "cutoff", "relation", "parallel"]
            );
            assert_eq!(values[2], int(7));
        }
        if text.contains("{relations") {
            assert_eq!(
                call.graph_projection().unwrap().relations.single(),
                Some(RelationId(7))
            );
        }
        assert!(
            source
                .clone()
                .with_page(0, Some(0))
                .incremental_fixed_procedure_with_control(&mut |_| Ok::<_, ()>(()))
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn declared_list_parameter_retains_a_wide_source_and_computed_arguments_refuse() {
    let arguments = vec![GraphValue::Vertex(VId(u128::MAX)), int(0)];
    let parameters = GqlParameters::new()
        .with_list("args", arguments.clone())
        .unwrap();
    let text = "CALL fnx.single_source_shortest_path_length(args => $args,parallel => 'collapse') YIELD vertex,distance";
    assert!(
        PreparedGraphSetText::prepare(text, symbols)
            .unwrap()
            .bind_parameters(&parameters)
            .is_err(),
        "undeclared text arguments retain the existing Int64 default"
    );
    // The native host declares the supplied parameter domains before parsing;
    // the low-level undeclared text API otherwise defaults this position to Int64.
    let declarations: Vec<_> = parameters.parameter_types().collect();
    let query = PreparedGraphSetText::prepare_with_parameter_types(text, &declarations, symbols)
        .unwrap()
        .bind_parameters(&parameters)
        .unwrap();
    let (call, values) = leaf(&query)
        .incremental_fixed_procedure_with_control(&mut |_| Ok::<_, ()>(()))
        .unwrap()
        .unwrap();
    assert_eq!(call.argument_names(), ["args", "parallel"]);
    assert_eq!(values[0], GraphValue::List(arguments.into_boxed_slice()));
    for text in [
        "CALL fnx.single_source_shortest_path_length(1+0) YIELD vertex,distance",
        "CALL fnx.single_source_shortest_path_length(args => range(0,999999999)) YIELD vertex,distance",
    ] {
        let query = PreparedGraphSetText::prepare(text, symbols)
            .unwrap()
            .bind_parameters(&GqlParameters::new())
            .unwrap();
        let mut events = 0;
        assert!(
            leaf(&query)
                .incremental_fixed_procedure_with_control(&mut |_| {
                    events += 1;
                    Ok::<_, ()>(())
                })
                .unwrap()
                .is_none()
        );
        assert!(events < 20, "computed arguments were not evaluated");
    }
}

#[test]
fn flat_argument_slots_are_reserved_before_copying_any_list_member() {
    let query = PreparedGraphSet::singleton()
        .procedure_call(
            "fnx".into(),
            "single_source_shortest_path_length".into(),
            vec![GraphSetValue::List(vec![
                GraphSetValue::Value(int(7));
                1024
            ])],
            vec!["args".into()],
            vec![("vertex".into(), "vertex".into())],
            vec![0],
        )
        .unwrap();
    let mut scratch = 0;
    let mut work = 0;
    let refused = query.incremental_fixed_procedure_with_control(&mut |event| {
        match event {
            GlaExecutionEvent::ScratchEntry => {
                scratch += 1;
                if scratch > 8 {
                    return Err(());
                }
            }
            GlaExecutionEvent::Work => work += 1,
            _ => panic!("fixed values never produce results or source events"),
        }
        Ok(())
    });
    assert!(refused.is_err());
    assert_eq!(
        work, 1,
        "refuse the list's reserved slots before visiting a member"
    );
    let (_, arguments) = query
        .incremental_fixed_procedure_with_control(&mut |_| Ok::<_, ()>(()))
        .unwrap()
        .unwrap();
    let GraphValue::List(items) = &arguments[0] else {
        panic!("fixed list");
    };
    assert_eq!(items.len(), 1024);
}
