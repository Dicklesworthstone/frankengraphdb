use super::*;
use crate::algebra::IntegerComparison;
use crate::row_join::IncrementalRowJoin;
use crate::row_projection::IncrementalRowProjection;
use crate::{GqlParameters, GraphIntegerBinary, PreparedGraphSetText, PreparedGraphText};
use fgdb_delta_types::zset::set::{IncrementalSet, SetOperation};
use fgdb_delta_types::{LimbLimit, ZSet, ZWeight};
use fgdb_types::CanonicalF64;
use std::collections::{BTreeMap, BTreeSet};

const LIMBS: LimbLimit = LimbLimit::new(4);
type Bag = BTreeMap<GraphValueRow, i128>;

fn allow(_: GlaExecutionEvent) -> Result<(), usize> {
    Ok(())
}

fn int(value: i64) -> GraphValue {
    GraphValue::Scalar(CanonicalScalar::Int(value))
}

fn null() -> GraphValue {
    GraphValue::Scalar(CanonicalScalar::Null)
}

fn row(values: Vec<GraphValue>) -> GraphValueRow {
    GraphValueRow::from_owned_values(values)
}

fn bag(rows: impl IntoIterator<Item = (GraphValueRow, i128)>) -> ZSet<GraphValueRow> {
    ZSet::from_updates(
        rows.into_iter()
            .map(|(row, weight)| (row, ZWeight::from_i128(weight))),
        LIMBS,
        &mut |_| Ok::<_, ()>(()),
    )
    .unwrap()
}

fn plain(rows: &ZSet<GraphValueRow>) -> Bag {
    rows.iter()
        .map(|(row, weight)| (row.clone(), weight.to_i128().unwrap()))
        .collect()
}

fn difference(after: &ZSet<GraphValueRow>, before: &ZSet<GraphValueRow>) -> ZSet<GraphValueRow> {
    bag(plain(after).into_iter().chain(
        plain(before)
            .into_iter()
            .map(|(row, weight)| (row, -weight)),
    ))
}

fn leaf() -> PreparedGraphSet {
    PreparedGraphText::prepare("MATCH (n) RETURN n AS id", |_, _: &str| None)
        .unwrap()
        .bind_parameters(&GqlParameters::new())
        .unwrap()
        .with_duplicates()
        .into()
}

// The circuit receives the complete native source bags. These total source
// projections admit each fixture schema without a stored-property read that
// the conditional-effect proof deliberately excludes from a shared RHS.
fn source(prefix: &str, types: &[GraphSetColumnType]) -> PreparedGraphSet {
    leaf()
        .project(
            types
                .iter()
                .enumerate()
                .map(|(column, kind)| {
                    let value = match kind {
                        GraphSetColumnType::Scalar => GraphSetValue::Value(int(0)),
                        GraphSetColumnType::Vertex => GraphSetValue::Column(0),
                        GraphSetColumnType::Edge => GraphSetValue::Value(GraphValue::Edge(EId(1))),
                        _ => GraphSetValue::TypedNull(*kind),
                    };
                    GraphSetProjection::new(format!("{prefix}{column}"), value)
                })
                .collect(),
            GraphSetQuantifier::All,
        )
        .unwrap()
}

fn arguments(types: Vec<GraphSetColumnType>) -> PreparedGraphSet {
    PreparedGraphSet::arguments(
        (0..types.len())
            .map(|column| format!("a{column}"))
            .collect(),
        types,
    )
    .unwrap()
}

fn equal(left: usize, right: usize) -> GraphSetPredicateOp {
    GraphSetPredicateOp::Compare {
        left: GraphSetOperand::Column(left),
        comparison: IntegerComparison::Equal,
        right: GraphSetOperand::Column(right),
    }
}

struct Circuit {
    outer: IncrementalRowProjection,
    arguments: IncrementalRowProjection,
    join: IncrementalRowJoin,
    body: Vec<IncrementalRowProjection>,
    restore: IncrementalRowJoin,
    output: Vec<IncrementalRowProjection>,
}

impl Circuit {
    fn new(query: &PreparedGraphSet) -> Self {
        let recipe = query
            .incremental_apply_distinct_with_control(&mut allow)
            .unwrap()
            .expect("the proved DISTINCT invocation must admit");
        Self {
            outer: IncrementalRowProjection::new(recipe.outer),
            arguments: IncrementalRowProjection::new(recipe.arguments),
            join: IncrementalRowJoin::new(recipe.join),
            body: recipe
                .body
                .into_iter()
                .map(IncrementalRowProjection::new)
                .collect(),
            restore: IncrementalRowJoin::new(recipe.restore),
            output: recipe
                .output
                .into_iter()
                .map(IncrementalRowProjection::new)
                .collect(),
        }
    }

    fn tick(
        &mut self,
        left: &ZSet<GraphValueRow>,
        right: &ZSet<GraphValueRow>,
    ) -> Result<ZSet<GraphValueRow>, ()> {
        let outer = self
            .outer
            .prepare(left, LIMBS, None, &mut |_| Ok::<_, ()>(()))
            .map_err(|_| ())?
            .commit();
        let arguments = self
            .arguments
            .prepare(&outer, LIMBS, None, &mut |_| Ok::<_, ()>(()))
            .map_err(|_| ())?
            .commit();
        let mut delta = self
            .join
            .prepare(&arguments, right, LIMBS, None, &mut |_| Ok::<_, ()>(()))
            .map_err(|_| ())?
            .commit();
        for projection in &mut self.body {
            delta = projection
                .prepare(&delta, LIMBS, None, &mut |_| Ok::<_, ()>(()))
                .map_err(|_| ())?
                .commit();
        }
        delta = self
            .restore
            .prepare(&outer, &delta, LIMBS, None, &mut |_| Ok::<_, ()>(()))
            .map_err(|_| ())?
            .commit();
        for projection in &mut self.output {
            delta = projection
                .prepare(&delta, LIMBS, None, &mut |_| Ok::<_, ()>(()))
                .map_err(|_| ())?
                .commit();
        }
        Ok(delta)
    }

    fn rows(&self) -> &ZSet<GraphValueRow> {
        self.output.last().unwrap().rows()
    }
}

fn query(optional: bool) -> PreparedGraphSet {
    let outer = source(
        "outer",
        &[
            GraphSetColumnType::Stored,
            GraphSetColumnType::Vertex,
            GraphSetColumnType::Stored,
        ],
    );
    let args = arguments(vec![GraphSetColumnType::Stored; 3])
        .project(
            vec![
                GraphSetProjection::new("token", GraphSetValue::Column(1)),
                GraphSetProjection::new("wanted", GraphSetValue::Column(2)),
                GraphSetProjection::new("again", GraphSetValue::Column(0)),
            ],
            GraphSetQuantifier::All,
        )
        .unwrap();
    let right = source(
        "right",
        &[
            GraphSetColumnType::Vertex,
            GraphSetColumnType::Stored,
            GraphSetColumnType::Edge,
        ],
    );
    let body = args
        .cross_join(right)
        .unwrap()
        .filter(&[equal(1, 4)])
        .unwrap()
        .project(
            vec![
                GraphSetProjection::new("child", GraphSetValue::Column(3)),
                GraphSetProjection::new("token", GraphSetValue::Column(0)),
                GraphSetProjection::new("copied", GraphSetValue::Column(2)),
            ],
            GraphSetQuantifier::Distinct,
        )
        .unwrap();
    if optional {
        outer.optional_apply(body, vec![2, 0, 2]).unwrap()
    } else {
        outer.apply(body, vec![2, 0, 2]).unwrap()
    }
}

fn left_rows(mask: usize) -> ZSet<GraphValueRow> {
    bag([
        (row(vec![int(3), GraphValue::Vertex(VId(17)), int(10)]), 2),
        (row(vec![int(3), GraphValue::Vertex(VId(19)), int(10)]), 3),
    ]
    .into_iter()
    .enumerate()
    .filter_map(|(at, item)| (mask & (1 << at) != 0).then_some(item)))
}

fn right_rows(mask: usize) -> ZSet<GraphValueRow> {
    bag([
        (
            row(vec![
                GraphValue::Vertex(VId(1)),
                int(10),
                GraphValue::Edge(EId(11)),
            ]),
            2,
        ),
        (
            row(vec![
                GraphValue::Vertex(VId(1)),
                int(10),
                GraphValue::Edge(EId(12)),
            ]),
            3,
        ),
        (
            row(vec![
                GraphValue::Vertex(VId(2)),
                int(10),
                GraphValue::Edge(EId(13)),
            ]),
            5,
        ),
    ]
    .into_iter()
    .enumerate()
    .filter_map(|(at, item)| (mask & (1 << at) != 0).then_some(item)))
}

// Enumerate complete source occurrences independently of the recipe's private
// keys. DISTINCT belongs to each invocation's export; the original outer
// multiplicity is restored only after deduplicating the selected children.
fn oracle(left: &ZSet<GraphValueRow>, right: &ZSet<GraphValueRow>, optional: bool) -> Bag {
    let mut output = Bag::new();
    for (a, weight) in left.iter() {
        let children: BTreeSet<_> = right
            .iter()
            .filter(|(b, _)| b.values()[1] == a.values()[2])
            .map(|(b, _)| b.values()[0].clone())
            .collect();
        if optional && children.is_empty() {
            let mut values = a.values().to_vec();
            values.extend([null(), null(), null()]);
            output.insert(row(values), weight.to_i128().unwrap());
        } else {
            for child in children {
                let mut values = a.values().to_vec();
                values.extend([child, a.values()[0].clone(), a.values()[2].clone()]);
                output.insert(row(values), weight.to_i128().unwrap());
            }
        }
    }
    output
}

#[test]
fn every_weighted_transition_preserves_outer_occurrences_and_per_invocation_distinct() {
    for optional in [false, true] {
        let query = query(optional);
        let frozen = query.canonical_bytes();
        let recipe = query
            .incremental_apply_distinct_with_control(&mut allow)
            .unwrap()
            .unwrap();
        assert_eq!(
            recipe.restore.kind(),
            if optional {
                RowJoinKind::Left
            } else {
                RowJoinKind::Inner
            }
        );
        assert_eq!(
            recipe.output.last().unwrap().columns().collect::<Vec<_>>(),
            query
                .columns()
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
        );
        for before in 0..32 {
            for after in 0..32 {
                let mut circuit = Circuit::new(&query);
                let old_left = left_rows(before & 3);
                let old_right = right_rows(before >> 2);
                circuit.tick(&old_left, &old_right).unwrap();
                assert_eq!(
                    plain(circuit.rows()),
                    oracle(&old_left, &old_right, optional)
                );
                let next_left = left_rows(after & 3);
                let next_right = right_rows(after >> 2);
                let delta = circuit
                    .tick(
                        &difference(&next_left, &old_left),
                        &difference(&next_right, &old_right),
                    )
                    .unwrap();
                assert_eq!(
                    plain(circuit.rows()),
                    oracle(&next_left, &next_right, optional)
                );
                let expected = bag(oracle(&next_left, &next_right, optional).into_iter().chain(
                    oracle(&old_left, &old_right, optional)
                        .into_iter()
                        .map(|(row, weight)| (row, -weight)),
                ));
                assert_eq!(delta, expected);
            }
        }
        assert_eq!(query.canonical_bytes(), frozen);
    }
}

#[test]
fn null_invocation_keys_do_not_collide_with_any_native_domain_filler() {
    for (kind, values) in [
        (
            GraphSetColumnType::Scalar,
            vec![
                null(),
                GraphValue::Scalar(CanonicalScalar::Bool(false)),
                int(0),
                GraphValue::Scalar(CanonicalScalar::Float(CanonicalF64::new(0.0))),
            ],
        ),
        (
            GraphSetColumnType::Stored,
            vec![
                null(),
                GraphValue::Scalar(CanonicalScalar::Bool(false)),
                GraphValue::List(vec![int(0)].into_boxed_slice()),
                GraphValue::map(vec![("p".into(), int(0))]).unwrap(),
            ],
        ),
        (
            GraphSetColumnType::Vertex,
            vec![
                null(),
                GraphValue::Vertex(VId(0)),
                GraphValue::Vertex(VId(1)),
            ],
        ),
        (
            GraphSetColumnType::Edge,
            vec![null(), GraphValue::Edge(EId(0)), GraphValue::Edge(EId(1))],
        ),
        (
            GraphSetColumnType::List,
            vec![
                null(),
                GraphValue::List(Box::new([])),
                GraphValue::List(vec![null()].into()),
                GraphValue::List(vec![int(1)].into()),
                GraphValue::List(
                    vec![GraphValue::Scalar(CanonicalScalar::Float(
                        CanonicalF64::new(1.0),
                    ))]
                    .into(),
                ),
                GraphValue::List(vec![GraphValue::map(vec![("p".into(), null())]).unwrap()].into()),
            ],
        ),
        (
            GraphSetColumnType::Path,
            vec![
                null(),
                GraphValue::Path(GraphPath::new(VId(0), Box::new([]))),
                GraphValue::Path(GraphPath::new(VId(1), Box::new([]))),
                GraphValue::Path(GraphPath::new(
                    VId(1),
                    Box::new([(EId(2), VId(3)), (EId(4), VId(1))]),
                )),
                GraphValue::Path(GraphPath::new(
                    VId(1),
                    Box::new([(EId(4), VId(3)), (EId(2), VId(1))]),
                )),
            ],
        ),
        (
            GraphSetColumnType::Vertices,
            vec![
                null(),
                GraphValue::Vertices(Box::new([])),
                GraphValue::Vertices(Box::new([VId(0), VId(u128::MAX)])),
                GraphValue::Vertices(Box::new([VId(u128::MAX), VId(0)])),
            ],
        ),
        (
            GraphSetColumnType::Edges,
            vec![
                null(),
                GraphValue::Edges(Box::new([])),
                GraphValue::Edges(Box::new([EId(0), EId(u128::MAX)])),
                GraphValue::Edges(Box::new([EId(u128::MAX), EId(0)])),
            ],
        ),
        (
            GraphSetColumnType::Any,
            vec![
                null(),
                GraphValue::Scalar(CanonicalScalar::Bool(false)),
                int(1),
                GraphValue::Scalar(CanonicalScalar::Float(CanonicalF64::new(1.0))),
                GraphValue::List(Box::new([])),
                GraphValue::Vertices(Box::new([])),
                GraphValue::Edges(Box::new([])),
                GraphValue::List(vec![GraphValue::Vertex(VId(1))].into()),
                GraphValue::Vertices(Box::new([VId(1)])),
                GraphValue::map(vec![("p".into(), null())]).unwrap(),
                GraphValue::map(vec![("p".into(), int(1))]).unwrap(),
                GraphValue::Path(GraphPath::new(VId(0), Box::new([]))),
            ],
        ),
    ] {
        let body = arguments(vec![kind])
            .cross_join(leaf())
            .unwrap()
            .project(
                vec![
                    GraphSetProjection::new("copied", GraphSetValue::Column(0)),
                    GraphSetProjection::new("child", GraphSetValue::Column(1)),
                ],
                GraphSetQuantifier::Distinct,
            )
            .unwrap();
        let query = source("outer", &[GraphSetColumnType::Scalar, kind])
            .apply(body, vec![1])
            .unwrap();
        let input = bag(values
            .iter()
            .enumerate()
            .map(|(at, value)| (row(vec![int(at as i64), value.clone()]), at as i128 + 2)));
        let child = GraphValue::Vertex(VId(99));
        let expected: Bag = values
            .iter()
            .enumerate()
            .map(|(at, value)| {
                (
                    row(vec![
                        int(at as i64),
                        value.clone(),
                        value.clone(),
                        child.clone(),
                    ]),
                    at as i128 + 2,
                )
            })
            .collect();
        let mut circuit = Circuit::new(&query);
        circuit
            .tick(&input, &bag([(row(vec![child.clone()]), 11)]))
            .unwrap();
        assert_eq!(plain(circuit.rows()), expected, "{kind:?}");
        // Losing all but one duplicate child cannot retract a DISTINCT row.
        assert!(
            circuit
                .tick(&ZSet::new(), &bag([(row(vec![child.clone()]), -10)]))
                .unwrap()
                .is_empty()
        );
        assert_eq!(plain(circuit.rows()), expected);
        circuit
            .tick(&ZSet::new(), &bag([(row(vec![child]), -1)]))
            .unwrap();
        assert!(circuit.rows().is_empty());
    }
}

#[test]
fn an_all_projection_after_distinct_retains_multiplicity_and_real_null_witnesses() {
    let body = arguments(vec![GraphSetColumnType::Scalar])
        .cross_join(leaf())
        .unwrap()
        .project(
            vec![GraphSetProjection::new("child", GraphSetValue::Column(1))],
            GraphSetQuantifier::Distinct,
        )
        .unwrap()
        .project(
            vec![GraphSetProjection::new(
                "value",
                GraphSetValue::Value(null()),
            )],
            GraphSetQuantifier::All,
        )
        .unwrap();
    let query = source("outer", &[GraphSetColumnType::Scalar])
        .optional_apply(body, vec![0])
        .unwrap();
    let left = bag([(row(vec![int(7)]), 3)]);
    let first = row(vec![GraphValue::Vertex(VId(1))]);
    let second = row(vec![GraphValue::Vertex(VId(2))]);
    let result = row(vec![int(7), null()]);
    let mut circuit = Circuit::new(&query);
    circuit
        .tick(&left, &bag([(first.clone(), 5), (second.clone(), 9)]))
        .unwrap();
    assert_eq!(plain(circuit.rows()), Bag::from([(result.clone(), 6)]));
    let delta = circuit
        .tick(&ZSet::new(), &bag([(first.clone(), -5)]))
        .unwrap();
    assert_eq!(plain(&delta), Bag::from([(result.clone(), -3)]));
    assert_eq!(plain(circuit.rows()), Bag::from([(result.clone(), 3)]));
    // The last real NULL row is replaced by one optional NULL row. Public
    // bytes and weight do not change, but its internal absence state must.
    assert!(
        circuit
            .tick(&ZSet::new(), &bag([(second, -9)]))
            .unwrap()
            .is_empty()
    );
    assert_eq!(plain(circuit.rows()), Bag::from([(result.clone(), 3)]));
    assert!(
        circuit
            .tick(&ZSet::new(), &bag([(first, 7)]))
            .unwrap()
            .is_empty()
    );
    assert_eq!(plain(circuit.rows()), Bag::from([(result, 3)]));
}

#[test]
fn optional_empty_and_filtered_bodies_never_evaluate_a_fabricated_export() {
    let divide = GraphSetValue::Integer(
        GraphIntegerExpression::prepare(&[
            GraphIntegerOp::Literal(Some(12)),
            GraphIntegerOp::Column(0),
            GraphIntegerOp::Binary(GraphIntegerBinary::Divide),
        ])
        .unwrap(),
    );
    let body = arguments(vec![GraphSetColumnType::Scalar])
        .cross_join(leaf())
        .unwrap()
        .project(
            vec![GraphSetProjection::new("computed", divide)],
            GraphSetQuantifier::Distinct,
        )
        .unwrap()
        .filter(&[GraphSetPredicateOp::Truth(Some(false))])
        .unwrap()
        .project(
            vec![GraphSetProjection::new(
                "literal",
                GraphSetValue::Value(int(7)),
            )],
            GraphSetQuantifier::All,
        )
        .unwrap();
    let query = source("outer", &[GraphSetColumnType::Scalar])
        .optional_apply(body, vec![0])
        .unwrap();
    let zero = bag([(row(vec![int(0)]), 3)]);
    let child = bag([(row(vec![GraphValue::Vertex(VId(1))]), 5)]);
    let mut empty = Circuit::new(&query);
    empty.tick(&zero, &ZSet::new()).unwrap();
    assert_eq!(
        plain(empty.rows()),
        Bag::from([(row(vec![int(0), null()]), 3)])
    );
    let mut filtered = Circuit::new(&query);
    filtered
        .tick(&bag([(row(vec![int(4)]), 2)]), &child)
        .unwrap();
    assert_eq!(
        plain(filtered.rows()),
        Bag::from([(row(vec![int(4), null()]), 2)])
    );
    let mut failure = Circuit::new(&query);
    assert!(
        failure.tick(&zero, &child).is_err(),
        "a later FALSE must not erase division by zero"
    );
}

#[test]
fn no_import_invocation_activates_once_and_restores_every_outer_occurrence() {
    let body = leaf()
        .project(
            vec![GraphSetProjection::new(
                "value",
                GraphSetValue::Value(int(7)),
            )],
            GraphSetQuantifier::Distinct,
        )
        .unwrap();
    let query = source("outer", &[GraphSetColumnType::Scalar])
        .apply(body, vec![])
        .unwrap();
    let right = bag([(row(vec![GraphValue::Vertex(VId(1))]), 13)]);
    let left = bag([(row(vec![int(2)]), 3), (row(vec![int(4)]), 5)]);
    let mut circuit = Circuit::new(&query);
    circuit.tick(&ZSet::new(), &right).unwrap();
    assert!(circuit.rows().is_empty());
    circuit.tick(&left, &ZSet::new()).unwrap();
    assert_eq!(
        plain(circuit.rows()),
        Bag::from([
            (row(vec![int(2), int(7)]), 3),
            (row(vec![int(4), int(7)]), 5)
        ])
    );
    circuit
        .tick(&difference(&ZSet::new(), &left), &ZSet::new())
        .unwrap();
    assert!(circuit.rows().is_empty());
    circuit
        .tick(&left, &difference(&ZSet::new(), &right))
        .unwrap();
    assert!(circuit.rows().is_empty());
    circuit.tick(&ZSet::new(), &right).unwrap();
    assert_eq!(
        plain(circuit.rows()),
        Bag::from([
            (row(vec![int(2), int(7)]), 3),
            (row(vec![int(4), int(7)]), 5)
        ])
    );
}

#[test]
fn typed_join_keys_and_residual_on_operands_keep_the_original_argument_frame() {
    let outer = source(
        "outer",
        &[
            GraphSetColumnType::Scalar,
            GraphSetColumnType::Vertex,
            GraphSetColumnType::Scalar,
        ],
    );
    let args = arguments(vec![
        GraphSetColumnType::Vertex,
        GraphSetColumnType::Scalar,
        GraphSetColumnType::Scalar,
    ])
    .project(
        vec![
            GraphSetProjection::new("token", GraphSetValue::Column(2)),
            GraphSetProjection::new("owner", GraphSetValue::Column(0)),
            GraphSetProjection::new("wanted", GraphSetValue::Column(1)),
        ],
        GraphSetQuantifier::All,
    )
    .unwrap();
    let right = source(
        "right",
        &[GraphSetColumnType::Vertex, GraphSetColumnType::Scalar],
    );
    let join = RowJoinSpec::new(args.column_types(), right.column_types(), &[(1, 0)])
        .unwrap()
        .with_predicate(&[equal(2, 4)])
        .unwrap();
    let body = args
        .join(right, join)
        .unwrap()
        .project(
            vec![
                GraphSetProjection::new("child", GraphSetValue::Column(3)),
                GraphSetProjection::new("score", GraphSetValue::Column(4)),
            ],
            GraphSetQuantifier::Distinct,
        )
        .unwrap();
    let query = outer.optional_apply(body, vec![1, 2, 0]).unwrap();
    let first = row(vec![int(2), GraphValue::Vertex(VId(7)), int(10)]);
    let second = row(vec![int(3), GraphValue::Vertex(VId(7)), int(11)]);
    let third = row(vec![int(2), GraphValue::Vertex(VId(8)), int(10)]);
    let left = bag([(first.clone(), 3), (second.clone(), 2), (third.clone(), 5)]);
    let old_right = bag([
        (row(vec![GraphValue::Vertex(VId(7)), int(10)]), 7),
        (row(vec![GraphValue::Vertex(VId(8)), int(12)]), 3),
    ]);
    let next_right = bag([
        (row(vec![GraphValue::Vertex(VId(7)), int(11)]), 13),
        (row(vec![GraphValue::Vertex(VId(8)), int(12)]), 3),
    ]);
    let output = |outer: &GraphValueRow, child, value| {
        let mut values = outer.values().to_vec();
        values.extend([child, value]);
        row(values)
    };
    let before = Bag::from([
        (output(&first, GraphValue::Vertex(VId(7)), int(10)), 3),
        (output(&second, null(), null()), 2),
        (output(&third, null(), null()), 5),
    ]);
    let after = Bag::from([
        (output(&first, null(), null()), 3),
        (output(&second, GraphValue::Vertex(VId(7)), int(11)), 2),
        (output(&third, null(), null()), 5),
    ]);
    let mut circuit = Circuit::new(&query);
    circuit.tick(&left, &old_right).unwrap();
    assert_eq!(plain(circuit.rows()), before);
    let delta = circuit
        .tick(&ZSet::new(), &difference(&next_right, &old_right))
        .unwrap();
    assert_eq!(plain(circuit.rows()), after);
    assert_eq!(delta, difference(&bag(after), &bag(before)));
}

#[test]
fn every_preparation_checkpoint_preserves_definition_identity_and_recipe() {
    let query = query(true);
    let frozen = query.canonical_bytes();
    let mut count = 0;
    let expected = query
        .incremental_apply_distinct_with_control(&mut |_| {
            count += 1;
            Ok::<_, usize>(())
        })
        .unwrap()
        .unwrap();
    assert!(count > 1);
    for stop in 1..=count {
        let mut seen = 0;
        let result = query.incremental_apply_distinct_with_control(&mut |_| {
            seen += 1;
            if seen == stop { Err(stop) } else { Ok(()) }
        });
        assert!(matches!(result, Err(at) if at == stop));
        assert_eq!(seen, stop);
        assert_eq!(query.canonical_bytes(), frozen);
    }
    assert_eq!(
        query
            .incremental_apply_distinct_with_control(&mut allow)
            .unwrap()
            .unwrap(),
        expected
    );
}

#[test]
fn real_outer_windows_remain_typed_refusals() {
    let query = query(false);
    assert!(
        query
            .with_page(0, Some(0))
            .incremental_apply_distinct_with_control(&mut allow)
            .unwrap()
            .is_none()
    );
}

#[test]
fn null_default_proof_keeps_the_admitted_domain_and_refuses_arbitrary_type_assertions() {
    let spec = RowProjectionSpec::new(
        vec![
            GraphSetColumnType::Scalar,
            GraphSetColumnType::Vertex,
            GraphSetColumnType::Stored,
        ],
        vec![
            GraphSetProjection::new("scalar", GraphSetValue::Column(0)),
            GraphSetProjection::new("vertex", GraphSetValue::Column(1)),
            GraphSetProjection::new("stored", GraphSetValue::Column(2)),
        ],
        GraphSetQuantifier::All,
    )
    .unwrap();
    let no = GraphValue::Scalar(CanonicalScalar::Bool(false));
    let normalized = spec
        .clone()
        .with_null_default(0, no.clone())
        .unwrap()
        .with_null_default(1, GraphValue::Vertex(VId(0)))
        .unwrap()
        .with_null_default(2, no.clone())
        .unwrap();
    assert_eq!(normalized.column_types(), spec.column_types());
    let stored = GraphValue::List(vec![int(9)].into_boxed_slice());
    let mut rows = IncrementalRowProjection::new(normalized);
    rows.prepare(
        &bag([
            (row(vec![null(), null(), null()]), 2),
            (
                row(vec![int(7), GraphValue::Vertex(VId(3)), stored.clone()]),
                3,
            ),
        ]),
        LIMBS,
        None,
        &mut |_| Ok::<_, ()>(()),
    )
    .unwrap()
    .commit();
    assert_eq!(
        plain(rows.rows()),
        Bag::from([
            (
                row(vec![no.clone(), GraphValue::Vertex(VId(0)), no.clone()]),
                2
            ),
            (row(vec![int(7), GraphValue::Vertex(VId(3)), stored]), 3),
        ])
    );
    for (column, fallback) in [
        (0, null()),
        (0, GraphValue::Vertex(VId(0))),
        (1, no.clone()),
        (3, no.clone()),
    ] {
        assert!(spec.clone().with_null_default(column, fallback).is_err());
    }
    let literal = RowProjectionSpec::new(
        vec![],
        vec![GraphSetProjection::new(
            "value",
            GraphSetValue::Value(int(7)),
        )],
        GraphSetQuantifier::All,
    )
    .unwrap();
    assert!(literal.with_null_default(0, no.clone()).is_err());
    let expanded = RowProjectionSpec::unwind(
        vec![GraphSetColumnType::Scalar],
        vec!["input".into()],
        "item".into(),
        GraphSetValue::List(vec![GraphSetValue::Value(int(1))]),
    )
    .unwrap();
    assert!(expanded.with_null_default(0, no).is_err());
}

fn unwind_definition(optional: bool, distinct: bool, graph: bool) -> PreparedGraphSet {
    let outer = source(
        "outer",
        &[GraphSetColumnType::Vertex, GraphSetColumnType::Stored],
    );
    let mut body = arguments(vec![GraphSetColumnType::Stored; 2])
        .project(
            vec![
                GraphSetProjection::new("repeated", GraphSetValue::Column(1)),
                GraphSetProjection::new("original", GraphSetValue::Column(0)),
            ],
            GraphSetQuantifier::All,
        )
        .unwrap();
    if graph {
        body = body.cross_join(leaf()).unwrap();
    }
    let item = body.column_types().len();
    let body = body
        .unwind("item".into(), GraphSetValue::Column(0))
        .unwrap()
        .project(
            vec![
                GraphSetProjection::new("item", GraphSetValue::Column(item)),
                GraphSetProjection::new("imported", GraphSetValue::Column(1)),
            ],
            if distinct {
                GraphSetQuantifier::Distinct
            } else {
                GraphSetQuantifier::All
            },
        )
        .unwrap()
        .unwind(
            "copy".into(),
            GraphSetValue::List(vec![GraphSetValue::Column(0), GraphSetValue::Column(0)]),
        )
        .unwrap()
        .project(
            vec![
                GraphSetProjection::new("item", GraphSetValue::Column(2)),
                GraphSetProjection::new("imported", GraphSetValue::Column(1)),
            ],
            GraphSetQuantifier::All,
        )
        .unwrap();
    if optional {
        outer.optional_apply(body, vec![1, 1]).unwrap()
    } else {
        outer.apply(body, vec![1, 1]).unwrap()
    }
}

fn unwind_left(mask: usize) -> ZSet<GraphValueRow> {
    let repeated = GraphValue::List(vec![int(1), int(1), null()].into_boxed_slice());
    bag([
        (row(vec![GraphValue::Vertex(VId(1)), repeated.clone()]), 2),
        (row(vec![GraphValue::Vertex(VId(2)), repeated]), 3),
        (
            row(vec![
                GraphValue::Vertex(VId(3)),
                GraphValue::List(Box::new([])),
            ]),
            5,
        ),
        (row(vec![GraphValue::Vertex(VId(4)), null()]), 7),
    ]
    .into_iter()
    .enumerate()
    .filter_map(|(at, item)| (mask & (1 << at) != 0).then_some(item)))
}

fn unwind_right(mask: usize) -> ZSet<GraphValueRow> {
    bag([
        (row(vec![GraphValue::Vertex(VId(50))]), 3),
        (row(vec![GraphValue::Vertex(VId(60))]), 5),
    ]
    .into_iter()
    .enumerate()
    .filter_map(|(at, item)| (mask & (1 << at) != 0).then_some(item)))
}

// Enumerate each invocation from its public source values, independently of
// normalized keys, private frames and the derivative's operator decomposition.
fn unwind_oracle(
    left: &ZSet<GraphValueRow>,
    right: &ZSet<GraphValueRow>,
    optional: bool,
    distinct: bool,
) -> Bag {
    let right_count: i128 = right
        .iter()
        .map(|(_, weight)| weight.to_i128().unwrap())
        .sum();
    let mut output = Bag::new();
    for (outer, weight) in left.iter() {
        let mut local = BTreeMap::new();
        if let GraphValue::List(values) = &outer.values()[1]
            && right_count > 0
        {
            for value in values.iter() {
                *local.entry(value.clone()).or_insert(0_i128) += right_count;
            }
        }
        if local.is_empty() && optional {
            let mut values = outer.values().to_vec();
            values.extend([null(), null()]);
            *output.entry(row(values)).or_default() += weight.to_i128().unwrap();
        }
        for (value, count) in local {
            let mut values = outer.values().to_vec();
            values.extend([value, outer.values()[1].clone()]);
            // The second UNWIND follows DISTINCT and introduces two genuine
            // occurrences even when the first expansion deduplicates them.
            let count = if distinct { 1 } else { count };
            *output.entry(row(values)).or_default() += 2 * count * weight.to_i128().unwrap();
        }
    }
    output
}

#[test]
fn weighted_unwind_invocations_preserve_shared_arguments_nulls_and_nested_expansion() {
    for optional in [false, true] {
        for distinct in [false, true] {
            for graph in [false, true] {
                let query = unwind_definition(optional, distinct, graph);
                let frozen = query.canonical_bytes();
                let mut circuit = Circuit::new(&query);
                let mut old_left = ZSet::new();
                let mut old_right = ZSet::new();
                let mut old_output = ZSet::new();
                // An odd permutation visits every combination of the four
                // outer lifetimes and the two independent graph witnesses.
                for step in 0..=64 {
                    let state = if step == 64 { 0 } else { (step * 37) % 64 };
                    let left = unwind_left(state & 15);
                    let right = if graph {
                        unwind_right(state >> 4)
                    } else {
                        bag([(row(vec![]), 1)])
                    };
                    let expected = bag(unwind_oracle(&left, &right, optional, distinct));
                    let delta = circuit
                        .tick(
                            &difference(&left, &old_left),
                            &difference(&right, &old_right),
                        )
                        .unwrap();
                    assert_eq!(
                        circuit.rows(),
                        &expected,
                        "optional={optional}, distinct={distinct}, graph={graph}, step={step}"
                    );
                    assert_eq!(delta, difference(&expected, &old_output));
                    old_left = left;
                    old_right = right;
                    old_output = expected;
                }
                assert_eq!(query.canonical_bytes(), frozen);
            }
        }
    }
}

#[test]
fn no_import_range_activates_once_and_restores_each_outer_occurrence() {
    let body = PreparedGraphSet::singleton()
        .unwind(
            "item".into(),
            GraphSetValue::Range {
                start: Box::new(GraphSetValue::Value(int(3))),
                end: Box::new(GraphSetValue::Value(int(-1))),
                step: Some(Box::new(GraphSetValue::Value(int(-2)))),
            },
        )
        .unwrap();
    let query = source("outer", &[GraphSetColumnType::Scalar])
        .apply(body, vec![])
        .unwrap();
    let unit = bag([(row(vec![]), 1)]);
    let left = bag([(row(vec![int(2)]), 3), (row(vec![int(4)]), 5)]);
    let mut circuit = Circuit::new(&query);
    circuit.tick(&ZSet::new(), &unit).unwrap();
    assert!(circuit.rows().is_empty());
    circuit.tick(&left, &ZSet::new()).unwrap();
    let expected = bag([(2, 3), (4, 5)].into_iter().flat_map(|(outer, count)| {
        [3, 1, -1]
            .into_iter()
            .map(move |item| (row(vec![int(outer), int(item)]), count))
    }));
    assert_eq!(circuit.rows(), &expected);
    let delta = circuit
        .tick(&difference(&ZSet::new(), &left), &ZSet::new())
        .unwrap();
    assert_eq!(delta, difference(&ZSet::new(), &expected));
    assert!(circuit.rows().is_empty());
    circuit.tick(&left, &ZSet::new()).unwrap();
    assert_eq!(circuit.rows(), &expected);
}

#[test]
fn uninvoked_unwind_errors_remain_conditional_and_prior_filters_keep_their_order() {
    for before in [false, true] {
        let mut body = PreparedGraphSet::singleton();
        if before {
            body = body
                .filter(&[GraphSetPredicateOp::Truth(Some(false))])
                .unwrap();
        }
        body = body
            .unwind("item".into(), GraphSetValue::Value(int(7)))
            .unwrap();
        if !before {
            body = body
                .filter(&[GraphSetPredicateOp::Truth(Some(false))])
                .unwrap();
        }
        let body = body
            .project(
                vec![GraphSetProjection::new(
                    "literal",
                    GraphSetValue::Value(int(9)),
                )],
                GraphSetQuantifier::All,
            )
            .unwrap();
        let query = source("outer", &[GraphSetColumnType::Scalar])
            .optional_apply(body, vec![])
            .unwrap();
        let mut circuit = Circuit::new(&query);
        circuit
            .tick(&ZSet::new(), &bag([(row(vec![]), 1)]))
            .unwrap();
        assert!(circuit.rows().is_empty());
        let result = circuit.tick(&bag([(row(vec![int(2)]), 3)]), &ZSet::new());
        if before {
            result.unwrap();
            assert_eq!(
                plain(circuit.rows()),
                Bag::from([(row(vec![int(2), null()]), 3)])
            );
        } else {
            assert!(result.is_err(), "a later FALSE cannot hide a scalar UNWIND");
            assert!(circuit.rows().is_empty(), "no public partial result");
        }
    }
}

#[test]
fn unwind_recipe_cancellation_preserves_both_definition_and_owned_unit() {
    let query = unwind_definition(true, false, false);
    let frozen = query.canonical_bytes();
    let mut calls = 0;
    let expected = query
        .incremental_apply_distinct_with_control(&mut |_| {
            calls += 1;
            Ok::<_, usize>(())
        })
        .unwrap()
        .unwrap();
    assert!(matches!(&expected.right, Cow::Owned(_)));
    assert_eq!(expected.right.operand_count(), 0);
    assert!(expected.right.column_types().is_empty());
    for stop in 1..=calls {
        let mut seen = 0;
        let result = query.incremental_apply_distinct_with_control(&mut |_| {
            seen += 1;
            if seen == stop { Err(stop) } else { Ok(()) }
        });
        assert!(matches!(result, Err(at) if at == stop));
        assert_eq!(seen, stop);
        assert_eq!(query.canonical_bytes(), frozen);
    }
    assert_eq!(
        query
            .incremental_apply_distinct_with_control(&mut allow)
            .unwrap()
            .unwrap(),
        expected
    );
}

struct UnionArmCircuit {
    arguments: IncrementalRowProjection,
    join: IncrementalRowJoin,
    body: Vec<IncrementalRowProjection>,
}

enum UnionBodyCircuit {
    Arm(Box<UnionArmCircuit>),
    Union {
        left: Box<Self>,
        right: Box<Self>,
        set: IncrementalSet<GraphValueRow>,
    },
}

impl UnionBodyCircuit {
    fn new(body: MaintainedUnionBody<'_>) -> Self {
        match body {
            MaintainedUnionBody::Arm(arm) => Self::Arm(Box::new(UnionArmCircuit {
                arguments: IncrementalRowProjection::new(arm.arguments),
                join: IncrementalRowJoin::new(arm.join),
                body: arm
                    .body
                    .into_iter()
                    .map(IncrementalRowProjection::new)
                    .collect(),
            })),
            MaintainedUnionBody::Union {
                quantifier,
                left,
                right,
            } => Self::Union {
                left: Box::new(Self::new(*left)),
                right: Box::new(Self::new(*right)),
                set: IncrementalSet::new(match quantifier {
                    GraphSetQuantifier::All => SetOperation::UnionAll,
                    GraphSetQuantifier::Distinct => SetOperation::UnionDistinct,
                }),
            },
        }
    }

    fn tick(
        &mut self,
        outer: &ZSet<GraphValueRow>,
        sources: &[&ZSet<GraphValueRow>],
        source: &mut usize,
    ) -> Result<ZSet<GraphValueRow>, ()> {
        match self {
            Self::Arm(arm) => {
                let arguments = arm
                    .arguments
                    .prepare(outer, LIMBS, None, &mut |_| Ok::<_, ()>(()))
                    .map_err(|_| ())?
                    .commit();
                let right = sources[*source];
                *source += 1;
                let mut delta = arm
                    .join
                    .prepare(&arguments, right, LIMBS, None, &mut |_| Ok::<_, ()>(()))
                    .map_err(|_| ())?
                    .commit();
                for projection in &mut arm.body {
                    delta = projection
                        .prepare(&delta, LIMBS, None, &mut |_| Ok::<_, ()>(()))
                        .map_err(|_| ())?
                        .commit();
                }
                Ok(delta)
            }
            Self::Union { left, right, set } => {
                let left = left.tick(outer, sources, source)?;
                let right = right.tick(outer, sources, source)?;
                Ok(set
                    .prepare(&left, &right, LIMBS, &mut |_| Ok::<_, ()>(()))
                    .map_err(|_| ())?
                    .commit())
            }
        }
    }
}

struct UnionCircuit {
    outer: IncrementalRowProjection,
    body: UnionBodyCircuit,
    restore: IncrementalRowJoin,
    output: Vec<IncrementalRowProjection>,
}

impl UnionCircuit {
    fn new(query: &PreparedGraphSet) -> Self {
        let recipe = query
            .incremental_apply_union_with_control(&mut allow)
            .unwrap()
            .expect("a complete invocation-local union recipe");
        Self {
            outer: IncrementalRowProjection::new(recipe.outer),
            body: UnionBodyCircuit::new(recipe.body),
            restore: IncrementalRowJoin::new(recipe.restore),
            output: recipe
                .output
                .into_iter()
                .map(IncrementalRowProjection::new)
                .collect(),
        }
    }

    fn tick(
        &mut self,
        left: &ZSet<GraphValueRow>,
        sources: &[&ZSet<GraphValueRow>],
    ) -> Result<ZSet<GraphValueRow>, ()> {
        let outer = self
            .outer
            .prepare(left, LIMBS, None, &mut |_| Ok::<_, ()>(()))
            .map_err(|_| ())?
            .commit();
        let mut source = 0;
        let mut delta = self.body.tick(&outer, sources, &mut source)?;
        assert_eq!(source, sources.len());
        delta = self
            .restore
            .prepare(&outer, &delta, LIMBS, None, &mut |_| Ok::<_, ()>(()))
            .map_err(|_| ())?
            .commit();
        for projection in &mut self.output {
            delta = projection
                .prepare(&delta, LIMBS, None, &mut |_| Ok::<_, ()>(()))
                .map_err(|_| ())?
                .commit();
        }
        Ok(delta)
    }

    fn rows(&self) -> &ZSet<GraphValueRow> {
        self.output.last().unwrap().rows()
    }
}

fn union_definition(optional: bool, distinct: bool, arm_distinct: bool) -> PreparedGraphSet {
    let imports = vec![GraphSetColumnType::Any; 2];
    let first = arguments(imports.clone())
        .project(
            vec![GraphSetProjection::new("items", GraphSetValue::Column(0))],
            GraphSetQuantifier::All,
        )
        .unwrap()
        .cross_join(leaf())
        .unwrap()
        .unwind("item".into(), GraphSetValue::Column(0))
        .unwrap()
        .project(
            vec![GraphSetProjection::new("value", GraphSetValue::Column(2))],
            if arm_distinct {
                GraphSetQuantifier::Distinct
            } else {
                GraphSetQuantifier::All
            },
        )
        .unwrap()
        // Model an explicit CALL scope restoring a sibling-only import after
        // WITH. The restored original must disappear before the set merge.
        .cross_join(
            arguments(imports.clone())
                .project(
                    vec![GraphSetProjection::new("saved", GraphSetValue::Column(1))],
                    GraphSetQuantifier::All,
                )
                .unwrap(),
        )
        .unwrap()
        .project(
            vec![GraphSetProjection::new("value", GraphSetValue::Column(0))],
            GraphSetQuantifier::All,
        )
        .unwrap();
    let second = arguments(imports)
        .project(
            vec![GraphSetProjection::new("other", GraphSetValue::Column(1))],
            GraphSetQuantifier::All,
        )
        .unwrap()
        .cross_join(leaf())
        .unwrap()
        // A concrete Scalar arm combines with the first arm's open Any domain.
        .project(
            vec![GraphSetProjection::new(
                "value",
                GraphSetValue::Value(null()),
            )],
            GraphSetQuantifier::All,
        )
        .unwrap();
    let body = first
        .combine(
            GraphSetOperation::Union,
            if distinct {
                GraphSetQuantifier::Distinct
            } else {
                GraphSetQuantifier::All
            },
            second,
        )
        .unwrap()
        .project(
            vec![GraphSetProjection::new("renamed", GraphSetValue::Column(0))],
            GraphSetQuantifier::All,
        )
        .unwrap()
        .nested()
        .unwrap();
    let outer = source(
        "outer",
        &[
            GraphSetColumnType::Vertex,
            GraphSetColumnType::Any,
            GraphSetColumnType::Any,
        ],
    );
    if optional {
        outer.optional_apply(body, vec![1, 2]).unwrap()
    } else {
        outer.apply(body, vec![1, 2]).unwrap()
    }
}

fn union_left(mask: usize) -> ZSet<GraphValueRow> {
    let nested_null = GraphValue::List(Box::new([null()]));
    let repeated = GraphValue::List(Box::new([int(1), int(1), null()]));
    bag([
        (
            row(vec![
                GraphValue::Vertex(VId(1)),
                nested_null.clone(),
                int(1),
            ]),
            2,
        ),
        (
            row(vec![
                GraphValue::Vertex(VId(2)),
                nested_null.clone(),
                int(1),
            ]),
            3,
        ),
        (
            row(vec![GraphValue::Vertex(VId(3)), nested_null, int(2)]),
            5,
        ),
        (row(vec![GraphValue::Vertex(VId(4)), null(), int(1)]), 7),
        (
            row(vec![
                GraphValue::Vertex(VId(5)),
                GraphValue::List(Box::new([])),
                GraphValue::map(vec![("p".into(), null())]).unwrap(),
            ]),
            2,
        ),
        (row(vec![GraphValue::Vertex(VId(6)), repeated, null()]), 4),
    ]
    .into_iter()
    .enumerate()
    .filter_map(|(index, value)| (mask & (1 << (index % 4)) != 0).then_some(value)))
}

// Ordinary occurrence enumeration: no private invocation encoding, derivative
// terms or native projection/join/set implementation is used by this oracle.
fn union_oracle(
    left: &ZSet<GraphValueRow>,
    first: &ZSet<GraphValueRow>,
    second: &ZSet<GraphValueRow>,
    optional: bool,
    distinct: bool,
    arm_distinct: bool,
) -> Bag {
    let first_count: i128 = first
        .iter()
        .map(|(_, weight)| weight.to_i128().unwrap())
        .sum();
    let second_count: i128 = second
        .iter()
        .map(|(_, weight)| weight.to_i128().unwrap())
        .sum();
    let mut output = Bag::new();
    for (outer, weight) in left.iter() {
        let mut values = BTreeMap::new();
        if let GraphValue::List(items) = &outer.values()[1]
            && first_count > 0
        {
            for item in items.iter() {
                *values.entry(item.clone()).or_insert(0_i128) += first_count;
            }
        }
        if arm_distinct {
            values.values_mut().for_each(|count| *count = 1);
        }
        if second_count > 0 {
            *values.entry(null()).or_insert(0) += second_count;
        }
        if distinct {
            values.values_mut().for_each(|count| *count = 1);
        }
        if values.is_empty() && optional {
            values.insert(null(), 1);
        }
        for (value, count) in values {
            let mut cells = outer.values().to_vec();
            cells.push(value);
            *output.entry(row(cells)).or_default() += count * weight.to_i128().unwrap();
        }
    }
    output
}

#[test]
fn union_keeps_shared_full_imports_branch_distinct_and_outer_occurrence_weights() {
    for optional in [false, true] {
        for distinct in [false, true] {
            for arm_distinct in [false, true] {
                let query = union_definition(optional, distinct, arm_distinct);
                let original = query.canonical_bytes();
                let mut circuit = UnionCircuit::new(&query);
                let mut previous_left = ZSet::new();
                let mut previous_first = ZSet::new();
                let mut previous_second = ZSet::new();
                let mut previous = ZSet::new();
                // Cover all independent outer/source lifetime combinations,
                // with simultaneous insertions, retractions and hidden support.
                for tick in 0..=256 {
                    let state = (tick * 149) % 256;
                    let left = union_left(state & 15);
                    let first = unwind_right((state >> 4) & 3);
                    let second = unwind_right((state >> 6) & 3);
                    let expected = bag(union_oracle(
                        &left,
                        &first,
                        &second,
                        optional,
                        distinct,
                        arm_distinct,
                    ));
                    let delta = circuit
                        .tick(
                            &difference(&left, &previous_left),
                            &[
                                &difference(&first, &previous_first),
                                &difference(&second, &previous_second),
                            ],
                        )
                        .unwrap();
                    assert_eq!(
                        circuit.rows(),
                        &expected,
                        "optional {optional}, distinct {distinct}, arm {arm_distinct}, tick {tick}"
                    );
                    assert_eq!(delta, difference(&expected, &previous));
                    previous_left = left;
                    previous_first = first;
                    previous_second = second;
                    previous = expected;
                }
                assert_eq!(query.canonical_bytes(), original);
            }
        }
    }
}

#[test]
fn union_binary_quantifiers_keep_their_tree_and_source_free_arms_stay_conditional() {
    let arm = arguments(vec![GraphSetColumnType::Any])
        .unwind("item".into(), GraphSetValue::Column(0))
        .unwrap()
        .project(
            vec![GraphSetProjection::new("item", GraphSetValue::Column(1))],
            GraphSetQuantifier::All,
        )
        .unwrap();
    let body = arm
        .clone()
        .combine(
            GraphSetOperation::Union,
            GraphSetQuantifier::Distinct,
            arm.clone(),
        )
        .unwrap()
        .nested()
        .unwrap()
        .combine(GraphSetOperation::Union, GraphSetQuantifier::All, arm)
        .unwrap();
    let query = source(
        "outer",
        &[GraphSetColumnType::Vertex, GraphSetColumnType::Any],
    )
    .apply(body, vec![1])
    .unwrap();
    let mut circuit = UnionCircuit::new(&query);
    let unit = bag([(row(vec![]), 1)]);
    // Unit admission has no effect until an invocation becomes active.
    assert!(
        circuit
            .tick(&ZSet::new(), &[&unit, &unit, &unit])
            .unwrap()
            .is_empty()
    );
    let list = GraphValue::List(Box::new([int(1), int(1), null()]));
    let left = bag([(row(vec![GraphValue::Vertex(VId(1)), list.clone()]), 5)]);
    let expected = bag([
        (
            row(vec![GraphValue::Vertex(VId(1)), list.clone(), int(1)]),
            15,
        ),
        (row(vec![GraphValue::Vertex(VId(1)), list, null()]), 10),
    ]);
    assert_eq!(
        circuit
            .tick(&left, &[&ZSet::new(), &ZSet::new(), &ZSet::new()])
            .unwrap(),
        expected
    );
    assert_eq!(circuit.rows(), &expected);
    assert_eq!(
        circuit
            .tick(
                &difference(&ZSet::new(), &left),
                &[&ZSet::new(), &ZSet::new(), &ZSet::new()]
            )
            .unwrap(),
        difference(&ZSet::new(), &expected)
    );
    assert!(circuit.rows().is_empty());
}

#[test]
fn union_values_siblings_keep_null_and_exact_value_identity_with_or_without_imports() {
    for no_imports in [false, true] {
        for distinct in [false, true] {
            let literal = || {
                PreparedGraphSet::singleton()
                    .project(
                        vec![GraphSetProjection::new(
                            "value",
                            GraphSetValue::Value(int(7)),
                        )],
                        GraphSetQuantifier::All,
                    )
                    .unwrap()
            };
            let first = if no_imports {
                literal()
            } else {
                arguments(vec![GraphSetColumnType::Any])
                    .project(
                        vec![GraphSetProjection::new("value", GraphSetValue::Column(0))],
                        GraphSetQuantifier::All,
                    )
                    .unwrap()
            };
            let body = first
                .combine(
                    GraphSetOperation::Union,
                    if distinct {
                        GraphSetQuantifier::Distinct
                    } else {
                        GraphSetQuantifier::All
                    },
                    literal(),
                )
                .unwrap();
            let query = source(
                "outer",
                &[GraphSetColumnType::Vertex, GraphSetColumnType::Any],
            )
            .apply(body, if no_imports { vec![] } else { vec![1] })
            .unwrap();
            let mut circuit = UnionCircuit::new(&query);
            let values = [
                int(7),
                GraphValue::Scalar(CanonicalScalar::Float(CanonicalF64::new(7.0))),
                null(),
                GraphValue::map(vec![("p".into(), null())]).unwrap(),
                GraphValue::List(Box::new([null()])),
            ];
            let left = bag(values.into_iter().enumerate().map(|(index, value)| {
                (
                    row(vec![GraphValue::Vertex(VId(index as u128 + 1)), value]),
                    index as i128 + 2,
                )
            }));
            let mut expected = Vec::new();
            for (outer, weight) in left.iter() {
                let first = if no_imports {
                    int(7)
                } else {
                    outer.values()[1].clone()
                };
                let mut cells = outer.values().to_vec();
                cells.push(first.clone());
                expected.push((row(cells), weight.to_i128().unwrap()));
                if !distinct || first != int(7) {
                    let mut cells = outer.values().to_vec();
                    cells.push(int(7));
                    expected.push((row(cells), weight.to_i128().unwrap()));
                }
            }
            let expected = bag(expected);
            let unit = bag([(row(vec![]), 1)]);
            assert_eq!(circuit.tick(&left, &[&unit, &unit]).unwrap(), expected);
            assert_eq!(circuit.rows(), &expected);
            circuit
                .tick(
                    &difference(&ZSet::new(), &left),
                    &[&ZSet::new(), &ZSet::new()],
                )
                .unwrap();
            assert!(circuit.rows().is_empty());
        }
    }
}

#[test]
fn union_dormant_failures_and_filters_preserve_conditional_stage_execution() {
    for before in [false, true] {
        let mut failing = PreparedGraphSet::singleton();
        if before {
            failing = failing
                .filter(&[GraphSetPredicateOp::Truth(Some(false))])
                .unwrap();
        }
        failing = failing
            .unwind("item".into(), GraphSetValue::Value(int(7)))
            .unwrap();
        if !before {
            failing = failing
                .filter(&[GraphSetPredicateOp::Truth(Some(false))])
                .unwrap();
        }
        failing = failing
            .project(
                vec![GraphSetProjection::new(
                    "value",
                    GraphSetValue::Value(int(9)),
                )],
                GraphSetQuantifier::All,
            )
            .unwrap();
        let first = arguments(vec![GraphSetColumnType::Scalar])
            .project(
                vec![GraphSetProjection::new("value", GraphSetValue::Column(0))],
                GraphSetQuantifier::All,
            )
            .unwrap();
        let body = first
            .combine(GraphSetOperation::Union, GraphSetQuantifier::All, failing)
            .unwrap();
        let query = source("outer", &[GraphSetColumnType::Scalar])
            .optional_apply(body, vec![0])
            .unwrap();
        let mut circuit = UnionCircuit::new(&query);
        let unit = bag([(row(vec![]), 1)]);
        assert!(
            circuit
                .tick(&ZSet::new(), &[&unit, &unit])
                .unwrap()
                .is_empty()
        );
        let result = circuit.tick(
            &bag([(row(vec![int(4)]), 3)]),
            &[&ZSet::new(), &ZSet::new()],
        );
        if before {
            result.unwrap();
            assert_eq!(
                plain(circuit.rows()),
                Bag::from([(row(vec![int(4), int(4)]), 3)])
            );
        } else {
            assert!(
                result.is_err(),
                "a later FALSE cannot erase the second branch's scalar UNWIND"
            );
            assert!(
                circuit.rows().is_empty(),
                "the first arm cannot publish a partial union"
            );
        }
    }
}

#[test]
fn parsed_union_calls_keep_legacy_import_alignment_scopes_and_complete_sources() {
    for text in [
        "MATCH (n) CALL (n) { RETURN n AS value UNION ALL RETURN n AS value } RETURN n, value",
        "MATCH (n) CALL { WITH n RETURN n AS value UNION MATCH (m) RETURN m AS value } RETURN n, value",
        "MATCH (n) WITH n, id(n) AS a, 0 AS b CALL { WITH a RETURN a AS value UNION WITH b, a RETURN b AS value } RETURN n, value",
        "MATCH (n) CALL (n) { WITH 1 AS local RETURN n AS value UNION ALL WITH n AS kept RETURN kept AS value } RETURN n, value",
        "MATCH (n) CALL { WITH n RETURN id(n) AS value UNION RETURN 7 AS value } RETURN n, value",
        "MATCH (n) CALL (n) { RETURN n AS a, id(n) AS b UNION ALL RETURN id(n) AS b, n AS a } RETURN n, a, b",
    ] {
        let query = PreparedGraphSetText::prepare(text, |_, _: &str| None)
            .unwrap()
            .bind_parameters(&GqlParameters::new())
            .unwrap();
        let original = query.canonical_bytes();
        assert!(query.incremental_window_sequence_compatible());
        let mut node = &query;
        loop {
            match &node.node {
                SetNode::Scope(input)
                | SetNode::Project { input, .. }
                | SetNode::Filter { input, .. }
                | SetNode::Unwind { input, .. } => node = input,
                SetNode::Apply { .. } => {
                    assert!(
                        node.incremental_apply_union_with_control(&mut allow)
                            .unwrap()
                            .is_some(),
                        "{text}"
                    );
                    break;
                }
                _ => panic!("the compiled CALL must retain its Apply"),
            }
        }
        assert_eq!(query.canonical_bytes(), original);
    }
}

#[test]
fn union_recipe_cancellation_and_sequence_barriers_leave_the_original_definition_intact() {
    let query = union_definition(true, true, true);
    let original = query.canonical_bytes();
    let mut calls = 0;
    let expected = query
        .incremental_apply_union_with_control(&mut |_| {
            calls += 1;
            Ok::<_, usize>(())
        })
        .unwrap()
        .unwrap();
    for stop in 1..=calls {
        let mut seen = 0;
        let result = query.incremental_apply_union_with_control(&mut |_| {
            seen += 1;
            if seen == stop { Err(stop) } else { Ok(()) }
        });
        assert!(matches!(result, Err(at) if at == stop));
        assert_eq!(seen, stop);
        assert_eq!(query.canonical_bytes(), original);
    }
    assert_eq!(
        query
            .incremental_apply_union_with_control(&mut allow)
            .unwrap()
            .unwrap(),
        expected
    );
    assert!(
        query
            .with_page(0, Some(0))
            .incremental_apply_union_with_control(&mut allow)
            .unwrap()
            .is_none()
    );
    let arm = arguments(vec![GraphSetColumnType::Scalar])
        .project(
            vec![GraphSetProjection::new("value", GraphSetValue::Column(0))],
            GraphSetQuantifier::All,
        )
        .unwrap();
    let union = arm
        .clone()
        .combine(
            GraphSetOperation::Union,
            GraphSetQuantifier::All,
            arm.clone(),
        )
        .unwrap();
    for body in [
        union.clone().with_page(0, Some(0)),
        union
            .clone()
            .project(
                vec![GraphSetProjection::new(
                    "value",
                    GraphSetValue::Value(int(1)),
                )],
                GraphSetQuantifier::All,
            )
            .unwrap(),
        union
            .clone()
            .filter(&[GraphSetPredicateOp::Truth(Some(false))])
            .unwrap(),
        arm.clone()
            .with_page(0, Some(0))
            .combine(
                GraphSetOperation::Union,
                GraphSetQuantifier::All,
                arm.clone(),
            )
            .unwrap(),
        arm.clone()
            .combine(
                GraphSetOperation::Intersect,
                GraphSetQuantifier::All,
                arm.clone(),
            )
            .unwrap(),
        arm.clone()
            .combine(GraphSetOperation::Except, GraphSetQuantifier::Distinct, arm)
            .unwrap(),
    ] {
        let query = source("outer", &[GraphSetColumnType::Scalar])
            .apply(body, vec![0])
            .unwrap();
        assert!(
            query
                .incremental_apply_union_with_control(&mut allow)
                .unwrap()
                .is_none()
        );
    }
}
