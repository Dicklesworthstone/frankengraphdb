//! Checked three-valued HAVING over borrowed completed groups.
//!
//! This is a scalar result-stage program, not a second graph executor. Every
//! leaf is evaluated in order; neither Boolean decisions nor pagination hide
//! invalid numeric operands. Counts, integer sums and exact-average fractions
//! share overflow-free rational comparisons, including binary64 operands,
//! without rounding either side. Other
//! scalars compare only within their canonical kind. Null is UNKNOWN. Values
//! of different domains are unequal and unordered (fgdb-v6ku6).

use super::*;
use crate::algebra::ScalarPredicate;
use std::sync::Arc;

pub const MAX_HAVING_INSTRUCTIONS: usize = 1024;

#[derive(Clone, PartialEq, Eq)]
pub enum GraphHavingOperand {
    Column(GraphAggregateColumn),
    Integer(i128),
    /// Already checked, immutable literal; its encoded payload is shared.
    Scalar(ScalarPredicate),
    /// A pure post-group expression over keys followed by summaries.
    /// The ordinary result evaluator retains its exact numeric domains and
    /// governed temporaries. `column` is its diagnostic output position.
    Expression {
        value: Arc<crate::GraphSetValue>,
        column: usize,
    },
    /// A post-group expression that also reads computed RETURN aliases.
    /// Each input reads the frozen keys and summaries. The value program reads
    /// those resolved cells, retaining counts, wide sums and exact averages.
    ResolvedExpression {
        inputs: Arc<[crate::GraphSetValue]>,
        value: Arc<crate::GraphSetValue>,
        column: usize,
    },
}

#[derive(Clone, PartialEq, Eq)]
pub enum GraphHavingOp {
    Compare {
        left: GraphHavingOperand,
        comparison: IntegerComparison,
        right: GraphHavingOperand,
    },
    IsNull {
        operand: GraphHavingOperand,
        is_null: bool,
    },
    /// A Boolean value used directly as a condition. NULL is UNKNOWN;
    /// every reached non-Boolean value is a typed expression failure.
    Predicate {
        operand: GraphHavingOperand,
    },
    /// Membership in one evaluated list. Both operands execute once and every
    /// member uses the same exact comparison domain as an ordinary HAVING leaf.
    In {
        value: GraphHavingOperand,
        list: GraphHavingOperand,
    },
    Truth(Option<bool>),
    And,
    Or,
    Xor,
    Not,
}

impl core::fmt::Debug for GraphHavingOperand {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("GraphHavingOperand([REDACTED])")
    }
}
impl core::fmt::Debug for GraphHavingOp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("GraphHavingOp([REDACTED])")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GraphHavingError {
    Empty,
    TooManyInstructions {
        limit: usize,
        observed: usize,
    },
    TooManyPredicates {
        limit: usize,
        observed: usize,
    },
    InvalidStack {
        instruction: usize,
    },
    UnknownColumn {
        column: GraphAggregateColumn,
    },
    InvalidExpression {
        column: usize,
        error: crate::GraphSetProjectionError,
    },
    ExpressionElementRead {
        column: usize,
    },
    NonBooleanPredicate {
        predicate: usize,
    },
    NonListOperand {
        predicate: usize,
    },
    ExpressionInputSchema,
}
impl core::fmt::Display for GraphHavingError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid HAVING expression: ")?;
        match self {
            Self::Empty => f.write_str("it is empty"),
            Self::TooManyInstructions { limit, observed } => {
                write!(f, "{observed} instructions, limit {limit}")
            }
            Self::TooManyPredicates { limit, observed } => {
                write!(f, "{observed} predicates, limit {limit}")
            }
            Self::InvalidStack { instruction } => {
                write!(f, "instruction {instruction} lacks an operand")
            }
            Self::UnknownColumn { column } => write!(f, "it references unknown {column}"),
            Self::InvalidExpression { column, error } => {
                write!(f, "computed alias {column}: {error}")
            }
            Self::ExpressionElementRead { column } => {
                write!(f, "computed alias {column} requires element-property reads")
            }
            Self::NonBooleanPredicate { predicate } => {
                write!(f, "predicate {predicate} requires a Boolean or NULL value")
            }
            Self::NonListOperand { predicate } => {
                write!(f, "predicate {predicate} requires a list or NULL after IN")
            }
            Self::ExpressionInputSchema => f.write_str("its computed input schema is invalid"),
        }
    }
}
impl core::error::Error for GraphHavingError {}

/// Immutable postfix program, validated before any group can execute it.
/// Literal encodings are already checked by ScalarPredicate and remain shared.
#[derive(Clone, PartialEq, Eq)]
pub struct GraphHavingExpression {
    program: Arc<[GraphHavingOp]>,
    // Maintained correlated groups prepend a private invocation identity.
    // Keep the checked program in its original key/aggregate coordinate space.
    key_prefix: usize,
}
impl core::fmt::Debug for GraphHavingExpression {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GraphHavingExpression")
            .field("instructions", &self.program.len())
            .field("definition", &"[REDACTED]")
            .finish()
    }
}

// One interpreter consumes either borrowed batch accumulators or already
// summarized maintained cells. Neither adapter owns or recomputes any input.
pub(super) trait GroupCells<'a>: Copy {
    fn cell(self, column: GraphAggregateColumn) -> Cell<'a>;
    fn schema(self) -> (usize, usize);
}

#[derive(Clone, Copy)]
struct HavingGroup<G> {
    group: G,
    key_prefix: usize,
}
impl<'a, G: GroupCells<'a>> GroupCells<'a> for HavingGroup<G> {
    fn cell(self, column: GraphAggregateColumn) -> Cell<'a> {
        self.group.cell(match column {
            GraphAggregateColumn::GroupKey(at) => {
                GraphAggregateColumn::GroupKey(self.key_prefix + at)
            }
            column => column,
        })
    }
    fn schema(self) -> (usize, usize) {
        let (keys, aggregates) = self.group.schema();
        // validate_columns checks the prefix before a definition can execute.
        (keys - self.key_prefix, aggregates)
    }
}
impl<'g, 'a: 'g> GroupCells<'g> for Group<'g, 'a> {
    fn cell(self, column: GraphAggregateColumn) -> Cell<'g> {
        Group::cell(self, column)
    }
    fn schema(self) -> (usize, usize) {
        (self.key.len(), self.state.len())
    }
}

#[derive(Clone, Copy)]
struct MaintainedGroup<'a>(&'a GraphAggregateRow);
impl<'a> GroupCells<'a> for MaintainedGroup<'a> {
    fn schema(self) -> (usize, usize) {
        (self.0.keys.len(), self.0.values.len())
    }
    fn cell(self, column: GraphAggregateColumn) -> Cell<'a> {
        let value = |value: &'a GraphValue| match value {
            GraphValue::Scalar(value) => Cell::Value(ValueRef::Scalar(value)),
            GraphValue::Vertex(value) => Cell::Value(ValueRef::Vertex(*value)),
            GraphValue::Edge(value) => Cell::Value(ValueRef::Edge(*value)),
            GraphValue::Path(value) => Cell::Value(ValueRef::Path(value)),
            GraphValue::Vertices(value) => Cell::Value(ValueRef::Vertices(value)),
            GraphValue::Edges(value) => Cell::Value(ValueRef::Edges(value)),
            GraphValue::List(value) => Cell::Value(ValueRef::List(value)),
            GraphValue::Map { keys, values } => Cell::Value(ValueRef::Map { keys, values }),
        };
        match column {
            GraphAggregateColumn::GroupKey(at) => value(&self.0.keys[at]),
            GraphAggregateColumn::Aggregate(at) => match &self.0.values[at] {
                GraphAggregateValue::Count(count) => Cell::Count(*count),
                GraphAggregateValue::Integer(integer) => Cell::Integer(*integer),
                GraphAggregateValue::Average(average) => Cell::Average {
                    sum: average.numerator(),
                    count: average.denominator(),
                },
                GraphAggregateValue::Value(cell) => value(cell),
            },
        }
    }
}

impl GraphHavingExpression {
    pub fn prepare(program: &[GraphHavingOp]) -> Result<Self, GraphHavingError> {
        if program.is_empty() {
            return Err(GraphHavingError::Empty);
        }
        if program.len() > MAX_HAVING_INSTRUCTIONS {
            return Err(GraphHavingError::TooManyInstructions {
                limit: MAX_HAVING_INSTRUCTIONS,
                observed: program.len(),
            });
        }
        let mut depth = 0;
        let mut leaves = 0;
        for (at, op) in program.iter().enumerate() {
            if let GraphHavingOp::In { list, .. } = op
                && matches!(
                    list,
                    GraphHavingOperand::Integer(_) | GraphHavingOperand::Scalar(_)
                )
                && non_list_literal(list)
            {
                return Err(GraphHavingError::NonListOperand { predicate: leaves });
            }
            if let GraphHavingOp::Predicate { operand } = op {
                let invalid = match operand {
                    GraphHavingOperand::Integer(_) => true,
                    GraphHavingOperand::Scalar(value) => !matches!(
                        value.value(),
                        CanonicalScalar::Bool(_) | CanonicalScalar::Null
                    ),
                    _ => false,
                };
                if invalid {
                    return Err(GraphHavingError::NonBooleanPredicate { predicate: leaves });
                }
            }
            match op {
                GraphHavingOp::And | GraphHavingOp::Or | GraphHavingOp::Xor if depth >= 2 => {
                    depth -= 1
                }
                GraphHavingOp::Not if depth >= 1 => {}
                GraphHavingOp::Compare { .. }
                | GraphHavingOp::IsNull { .. }
                | GraphHavingOp::Predicate { .. }
                | GraphHavingOp::In { .. }
                | GraphHavingOp::Truth(_) => {
                    depth += 1;
                    leaves += 1;
                    if leaves > MAX_AGGREGATE_FILTERS {
                        return Err(GraphHavingError::TooManyPredicates {
                            limit: MAX_AGGREGATE_FILTERS,
                            observed: leaves,
                        });
                    }
                }
                _ => return Err(GraphHavingError::InvalidStack { instruction: at }),
            }
        }
        if depth != 1 {
            return Err(GraphHavingError::InvalidStack {
                instruction: program.len(),
            });
        }
        let normalized = program
            .iter()
            .map(|op| match op {
                GraphHavingOp::Compare {
                    left,
                    comparison,
                    right,
                } => GraphHavingOp::Compare {
                    left: normalize(left),
                    comparison: *comparison,
                    right: normalize(right),
                },
                GraphHavingOp::IsNull { operand, is_null } => GraphHavingOp::IsNull {
                    operand: normalize(operand),
                    is_null: *is_null,
                },
                GraphHavingOp::Predicate { operand } => GraphHavingOp::Predicate {
                    operand: normalize(operand),
                },
                GraphHavingOp::In { value, list } => GraphHavingOp::In {
                    value: normalize(value),
                    list: normalize(list),
                },
                op => op.clone(),
            })
            .collect::<Vec<_>>();
        Ok(Self {
            program: normalized.into(),
            key_prefix: 0,
        })
    }

    /// Hide newly prepended private keys from the original checked program.
    /// Both direct operands and nested scalar/alias expressions retain their
    /// original coordinates. The group adapter borrows exact aggregate cells;
    /// it never materializes or narrows them to an ordinary value row.
    pub(crate) fn with_group_key_prefix(&self, prefix: usize) -> Option<Self> {
        Some(Self {
            program: Arc::clone(&self.program),
            key_prefix: self.key_prefix.checked_add(prefix)?,
        })
    }

    pub(super) fn validate_columns(
        &self,
        keys: usize,
        aggregates: usize,
        types: Option<&[crate::GraphSetColumnType]>,
    ) -> Result<(), GraphHavingError> {
        let keys = keys
            .checked_sub(self.key_prefix)
            .ok_or(GraphHavingError::ExpressionInputSchema)?;
        let types = types
            .map(|types| {
                types
                    .get(self.key_prefix..)
                    .ok_or(GraphHavingError::ExpressionInputSchema)
            })
            .transpose()?;
        let validate = |operand: &GraphHavingOperand| {
            if let GraphHavingOperand::Column(column) = operand {
                let valid = match column {
                    GraphAggregateColumn::GroupKey(at) => *at < keys,
                    GraphAggregateColumn::Aggregate(at) => *at < aggregates,
                };
                if !valid {
                    return Err(GraphHavingError::UnknownColumn { column: *column });
                }
            }
            let admit =
                |value: &crate::GraphSetValue, types: &[crate::GraphSetColumnType], column| {
                    let kind = crate::GraphSetProjection::admit_output(value, types, column)
                        .map_err(|error| GraphHavingError::InvalidExpression { column, error })?;
                    if value.may_read_element_properties() {
                        return Err(GraphHavingError::ExpressionElementRead { column });
                    }
                    Ok(kind)
                };
            match operand {
                GraphHavingOperand::Expression { value, column } => Ok(Some(admit(
                    value,
                    types.ok_or(GraphHavingError::ExpressionInputSchema)?,
                    *column,
                )?)),
                GraphHavingOperand::ResolvedExpression {
                    inputs,
                    value,
                    column,
                } => {
                    if inputs.len() > crate::MAX_GRAPH_INTEGER_INSTRUCTIONS {
                        return Err(GraphHavingError::InvalidExpression {
                            column: *column,
                            error: crate::GraphSetProjectionError::TooManyColumns {
                                limit: crate::MAX_GRAPH_INTEGER_INSTRUCTIONS,
                                observed: inputs.len(),
                            },
                        });
                    }
                    let types = types.ok_or(GraphHavingError::ExpressionInputSchema)?;
                    let resolved = inputs
                        .iter()
                        .map(|input| admit(input, types, *column))
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok(Some(admit(value, &resolved, *column)?))
                }
                GraphHavingOperand::Column(column) => {
                    let index = match column {
                        GraphAggregateColumn::GroupKey(index) => *index,
                        GraphAggregateColumn::Aggregate(index) => keys + index,
                    };
                    types
                        .map(|types| {
                            types
                                .get(index)
                                .copied()
                                .ok_or(GraphHavingError::ExpressionInputSchema)
                        })
                        .transpose()
                }
                GraphHavingOperand::Integer(_) | GraphHavingOperand::Scalar(_) => {
                    Ok(Some(crate::GraphSetColumnType::Scalar))
                }
            }
        };
        let mut predicate = 0;
        for op in self.program.iter() {
            match op {
                GraphHavingOp::Compare { left, right, .. } => {
                    validate(left)?;
                    validate(right)?;
                }
                GraphHavingOp::IsNull { operand, .. } => {
                    validate(operand)?;
                }
                GraphHavingOp::In { value, list } => {
                    validate(value)?;
                    let kind = validate(list)?.ok_or(GraphHavingError::ExpressionInputSchema)?;
                    let typed_null = matches!(
                        list,
                        GraphHavingOperand::Expression { value, .. }
                            | GraphHavingOperand::ResolvedExpression { value, .. }
                            if matches!(value.as_ref(), crate::GraphSetValue::TypedNull(_))
                    );
                    // Scalar/Stored/Any inputs may contain NULL. A reached
                    // non-list still fails, even when the candidate is NULL.
                    if non_list_literal(list)
                        || !(typed_null
                            || matches!(
                                kind,
                                crate::GraphSetColumnType::List
                                    | crate::GraphSetColumnType::Vertices
                                    | crate::GraphSetColumnType::Edges
                                    | crate::GraphSetColumnType::Any
                                    | crate::GraphSetColumnType::Scalar
                                    | crate::GraphSetColumnType::Stored
                            ))
                    {
                        return Err(GraphHavingError::NonListOperand { predicate });
                    }
                }
                GraphHavingOp::Predicate { operand } => {
                    let kind = validate(operand)?.ok_or(GraphHavingError::ExpressionInputSchema)?;
                    let (invalid_literal, typed_null) = match operand {
                        GraphHavingOperand::Expression { value, .. }
                        | GraphHavingOperand::ResolvedExpression { value, .. } => {
                            match value.as_ref() {
                                crate::GraphSetValue::Literal(value) => (
                                    !matches!(
                                        value.value(),
                                        CanonicalScalar::Bool(_) | CanonicalScalar::Null
                                    ),
                                    false,
                                ),
                                crate::GraphSetValue::Value(value) => (
                                    !matches!(
                                        value,
                                        GraphValue::Scalar(
                                            CanonicalScalar::Bool(_) | CanonicalScalar::Null
                                        )
                                    ),
                                    false,
                                ),
                                crate::GraphSetValue::TypedNull(_) => (false, true),
                                crate::GraphSetValue::MapLiteral { .. } => (true, false),
                                _ => (false, false),
                            }
                        }
                        _ => (false, false),
                    };
                    // Existing output kinds distinguish collections and
                    // elements, but Scalar/Stored/Any still require the
                    // ordinary evaluator's Boolean check at each reached use.
                    if invalid_literal
                        || !(typed_null
                            || kind.is_scalar_like()
                            || kind == crate::GraphSetColumnType::Any)
                    {
                        return Err(GraphHavingError::NonBooleanPredicate { predicate });
                    }
                }
                GraphHavingOp::Truth(_) => {}
                _ => continue,
            }
            predicate += 1;
        }
        Ok(())
    }

    pub(super) fn evaluate<'g, E, C>(
        &'g self,
        group: impl GroupCells<'g>,
        control: &mut impl FnMut(
            GlaExecutionEvent,
        ) -> Result<(), GqlQueryError<GraphAggregateError<E>, C>>,
    ) -> Result<bool, GqlQueryError<GraphAggregateError<E>, C>> {
        let group = HavingGroup {
            group,
            key_prefix: self.key_prefix,
        };
        let (keys, aggregates) = group.schema();
        let mut stack = [None::<bool>; MAX_AGGREGATE_FILTERS];
        let mut depth = 0;
        let mut predicate = 0;
        for op in self.program.iter() {
            control(GlaExecutionEvent::Work)?;
            let value = match op {
                GraphHavingOp::Compare {
                    left,
                    comparison,
                    right,
                } => {
                    let left = resolve(left, group, keys, aggregates, control)?;
                    let right = resolve(right, group, keys, aggregates, control)?;
                    let result =
                        compare(left.cell(), right.cell(), *comparison, predicate, control)?;
                    predicate += 1;
                    result
                }
                GraphHavingOp::IsNull { operand, is_null } => {
                    predicate += 1;
                    Some(
                        resolve(operand, group, keys, aggregates, control)?
                            .cell()
                            .is_null()
                            == *is_null,
                    )
                }
                GraphHavingOp::Predicate { operand } => {
                    let column = match operand {
                        GraphHavingOperand::Expression { column, .. }
                        | GraphHavingOperand::ResolvedExpression { column, .. } => *column,
                        _ => predicate,
                    };
                    let value = resolve(operand, group, keys, aggregates, control)?;
                    let truth = projection::element_truth(value.cell(), column)?;
                    predicate += 1;
                    truth
                }
                GraphHavingOp::In { value, list } => {
                    let column = match list {
                        GraphHavingOperand::Expression { column, .. }
                        | GraphHavingOperand::ResolvedExpression { column, .. } => *column,
                        _ => predicate,
                    };
                    let value = resolve(value, group, keys, aggregates, control)?;
                    let list = resolve(list, group, keys, aggregates, control)?;
                    let truth =
                        projection::membership(list.cell(), column, control, |member, control| {
                            control(GlaExecutionEvent::Work)?;
                            compare(
                                value.cell(),
                                member.cell(),
                                IntegerComparison::Equal,
                                predicate,
                                control,
                            )
                        })?;
                    predicate += 1;
                    truth
                }
                GraphHavingOp::Truth(value) => {
                    predicate += 1;
                    *value
                }
                GraphHavingOp::Not => {
                    stack[depth - 1] = stack[depth - 1].map(|value| !value);
                    continue;
                }
                GraphHavingOp::And | GraphHavingOp::Or | GraphHavingOp::Xor => {
                    let right = stack[depth - 1];
                    depth -= 1;
                    let left = stack[depth - 1];
                    stack[depth - 1] = match (op, left, right) {
                        (GraphHavingOp::Xor, left, right) => left.zip(right).map(|(a, b)| a ^ b),
                        (GraphHavingOp::And, Some(false), _)
                        | (GraphHavingOp::And, _, Some(false)) => Some(false),
                        (GraphHavingOp::Or, Some(true), _) | (GraphHavingOp::Or, _, Some(true)) => {
                            Some(true)
                        }
                        (_, Some(left), Some(right)) => Some(if matches!(op, GraphHavingOp::And) {
                            left && right
                        } else {
                            left || right
                        }),
                        _ => None,
                    };
                    continue;
                }
            };
            stack[depth] = value;
            depth += 1;
        }
        debug_assert_eq!(depth, 1);
        Ok(stack[0] == Some(true))
    }

    pub(crate) fn append_transcript(&self, bytes: &mut Vec<u8>) {
        if self.key_prefix != 0 {
            // Preserve existing unprefixed identities while binding the
            // private frame of a reconstructed maintained definition.
            bytes.extend_from_slice(b"fgdb:aggregate-having-expression:key-prefix:v1\0");
            bytes.extend_from_slice(&(self.key_prefix as u64).to_be_bytes());
        }
        bytes.extend_from_slice(b"fgdb:aggregate-having-expression:v1\0");
        bytes.extend_from_slice(&(self.program.len() as u64).to_be_bytes());
        for op in self.program.iter() {
            match op {
                GraphHavingOp::Compare {
                    left,
                    comparison,
                    right,
                } => {
                    bytes.push(0);
                    append_operand(left, bytes);
                    bytes.push(match comparison {
                        IntegerComparison::Equal => 0,
                        IntegerComparison::NotEqual => 1,
                        IntegerComparison::Greater => 2,
                        IntegerComparison::Less => 3,
                        IntegerComparison::GreaterOrEqual => 4,
                        IntegerComparison::LessOrEqual => 5,
                    });
                    append_operand(right, bytes);
                }
                GraphHavingOp::IsNull { operand, is_null } => {
                    bytes.push(1);
                    append_operand(operand, bytes);
                    bytes.push(u8::from(*is_null));
                }
                GraphHavingOp::Predicate { operand } => {
                    bytes.push(7);
                    append_operand(operand, bytes);
                }
                GraphHavingOp::In { value, list } => {
                    bytes.push(8);
                    append_operand(value, bytes);
                    append_operand(list, bytes);
                }
                GraphHavingOp::Truth(value) => {
                    bytes.push(2);
                    bytes.push(match value {
                        None => 0,
                        Some(false) => 1,
                        Some(true) => 2,
                    });
                }
                GraphHavingOp::And => bytes.push(3),
                GraphHavingOp::Or => bytes.push(4),
                GraphHavingOp::Not => bytes.push(5),
                GraphHavingOp::Xor => bytes.push(6),
            }
        }
    }
}

fn non_list_literal(operand: &GraphHavingOperand) -> bool {
    match operand {
        GraphHavingOperand::Integer(_) => true,
        GraphHavingOperand::Scalar(value) => !matches!(value.value(), CanonicalScalar::Null),
        GraphHavingOperand::Expression { value, .. }
        | GraphHavingOperand::ResolvedExpression { value, .. } => match value.as_ref() {
            crate::GraphSetValue::Literal(value) => !matches!(value.value(), CanonicalScalar::Null),
            crate::GraphSetValue::Value(value) => {
                !value.is_null()
                    && !matches!(
                        value,
                        GraphValue::List(_) | GraphValue::Vertices(_) | GraphValue::Edges(_)
                    )
            }
            crate::GraphSetValue::MapLiteral { .. } => true,
            _ => false,
        },
        _ => false,
    }
}

fn normalize(operand: &GraphHavingOperand) -> GraphHavingOperand {
    match operand {
        GraphHavingOperand::Scalar(value) => {
            GraphHavingOperand::Scalar(value.with_comparison(IntegerComparison::Equal))
        }
        value => value.clone(),
    }
}

fn append_operand(operand: &GraphHavingOperand, bytes: &mut Vec<u8>) {
    match operand {
        GraphHavingOperand::Column(column) => {
            let (tag, at) = match column {
                GraphAggregateColumn::GroupKey(at) => (0, *at),
                GraphAggregateColumn::Aggregate(at) => (1, *at),
            };
            bytes.push(tag);
            bytes.extend_from_slice(&(at as u64).to_be_bytes());
        }
        GraphHavingOperand::Integer(value) => {
            bytes.push(2);
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        GraphHavingOperand::Scalar(value) => {
            bytes.push(3);
            let encoded = value.canonical_value_bytes();
            bytes.extend_from_slice(&(encoded.len() as u64).to_be_bytes());
            bytes.extend_from_slice(encoded);
        }
        GraphHavingOperand::Expression { value, column } => {
            bytes.push(4);
            bytes.extend_from_slice(&(*column as u64).to_be_bytes());
            value.append_canonical_bytes(bytes);
        }
        GraphHavingOperand::ResolvedExpression {
            inputs,
            value,
            column,
        } => {
            bytes.push(5);
            bytes.extend_from_slice(&(*column as u64).to_be_bytes());
            bytes.extend_from_slice(&(inputs.len() as u64).to_be_bytes());
            for input in inputs.iter() {
                input.append_canonical_bytes(bytes);
            }
            value.append_canonical_bytes(bytes);
        }
    }
}

fn resolve<'a, E, C>(
    operand: &'a GraphHavingOperand,
    group: impl GroupCells<'a>,
    keys: usize,
    aggregates: usize,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), GqlQueryError<GraphAggregateError<E>, C>>,
) -> Result<projection::OutputValue<'a>, GqlQueryError<GraphAggregateError<E>, C>> {
    control(GlaExecutionEvent::Work)?;
    let cell = match operand {
        GraphHavingOperand::Column(column) => group.cell(*column),
        GraphHavingOperand::Integer(value) => Cell::Integer(*value),
        GraphHavingOperand::Scalar(value) => Cell::Value(ValueRef::Scalar(value.value())),
        GraphHavingOperand::Expression { value, column } => {
            return projection::having_value(
                value,
                |at| {
                    if at < keys {
                        Ok(group.cell(GraphAggregateColumn::GroupKey(at)))
                    } else if at - keys < aggregates {
                        Ok(group.cell(GraphAggregateColumn::Aggregate(at - keys)))
                    } else {
                        Err(crate::GraphIntegerErrorKind::MissingColumn)
                    }
                },
                keys + aggregates,
                *column,
                control,
            );
        }
        GraphHavingOperand::ResolvedExpression {
            inputs,
            value,
            column,
        } => {
            return projection::having_resolved_value(
                inputs,
                value,
                |at| {
                    if at < keys {
                        Ok(group.cell(GraphAggregateColumn::GroupKey(at)))
                    } else if at - keys < aggregates {
                        Ok(group.cell(GraphAggregateColumn::Aggregate(at - keys)))
                    } else {
                        Err(crate::GraphIntegerErrorKind::MissingColumn)
                    }
                },
                keys + aggregates,
                *column,
                control,
            );
        }
    };
    Ok(projection::OutputValue::Borrowed(cell))
}

fn compare<E, C>(
    left: Cell<'_>,
    right: Cell<'_>,
    comparison: IntegerComparison,
    predicate: usize,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), GqlQueryError<GraphAggregateError<E>, C>>,
) -> Result<Option<bool>, GqlQueryError<GraphAggregateError<E>, C>> {
    for cell in [left, right] {
        for _ in 0..cell.payload_units() {
            control(GlaExecutionEvent::Work)?;
        }
    }
    if left.is_null() || right.is_null() {
        return Ok(None);
    }
    let order = match left.numeric_comparison(right) {
        Some(order) => order,
        None if left.numeric().is_some()
            || right.numeric().is_some()
            || left.float().is_some()
            || right.float().is_some() =>
        {
            // A number is unequal to a value of another domain (fgdb-v6ku6).
            if matches!(
                comparison,
                IntegerComparison::Equal | IntegerComparison::NotEqual
            ) && (left.not_a_number() || right.not_a_number())
            {
                return Ok(comparison.across_domains());
            }
            // Preserve the existing numeric HAVING domain refusal, even under
            // OR TRUE / AND FALSE. Never make adding parentheses hide it.
            return Err(GqlQueryError::Source(
                GraphAggregateError::NonIntegerHaving { predicate },
            ));
        }
        None => match (left, right) {
            (Cell::Value(ValueRef::Scalar(a)), Cell::Value(ValueRef::Scalar(b)))
                if core::mem::discriminant(a) == core::mem::discriminant(b) =>
            {
                a.cmp(b)
            }
            (Cell::Value(ValueRef::Vertex(a)), Cell::Value(ValueRef::Vertex(b))) => a.cmp(&b),
            // Relationships are equal or not; they have no order.
            (Cell::Value(ValueRef::Edge(a)), Cell::Value(ValueRef::Edge(b))) => {
                if !matches!(
                    comparison,
                    IntegerComparison::Equal | IntegerComparison::NotEqual
                ) {
                    return Ok(None);
                }
                a.cmp(&b)
            }
            // Like the row filter IR, HAVING borrows its cells and does not
            // equate two composites: UNKNOWN.
            (Cell::Value(a), Cell::Value(b)) if composite(a) && composite(b) => return Ok(None),
            // Values of different domains are unequal and unordered.
            _ => return Ok(comparison.across_domains()),
        },
    };
    Ok(Some(match comparison {
        IntegerComparison::Equal => order == Ordering::Equal,
        IntegerComparison::NotEqual => order != Ordering::Equal,
        IntegerComparison::Greater => order == Ordering::Greater,
        IntegerComparison::Less => order == Ordering::Less,
        IntegerComparison::GreaterOrEqual => order != Ordering::Less,
        IntegerComparison::LessOrEqual => order != Ordering::Greater,
    }))
}

fn composite(value: ValueRef<'_>) -> bool {
    !matches!(
        value,
        ValueRef::Scalar(_) | ValueRef::Vertex(_) | ValueRef::Edge(_)
    )
}

impl PreparedGraphAggregate {
    /// Replace HAVING only; preserve child, groups, output schema, ORDER BY and
    /// pagination. with_result_clauses subsequently replaces this expression.
    /// No query runs until all referenced output columns have been checked.
    pub fn with_having_expression(
        mut self,
        expression: &GraphHavingExpression,
    ) -> Result<Self, GraphHavingError> {
        let needs_types = expression.program.iter().any(|op| match op {
            GraphHavingOp::Predicate { .. } | GraphHavingOp::In { .. } => true,
            GraphHavingOp::Compare { left, right, .. } => {
                matches!(
                    left,
                    GraphHavingOperand::Expression { .. }
                        | GraphHavingOperand::ResolvedExpression { .. }
                ) || matches!(
                    right,
                    GraphHavingOperand::Expression { .. }
                        | GraphHavingOperand::ResolvedExpression { .. }
                )
            }
            GraphHavingOp::IsNull { operand, .. } => {
                matches!(
                    operand,
                    GraphHavingOperand::Expression { .. }
                        | GraphHavingOperand::ResolvedExpression { .. }
                )
            }
            _ => false,
        });
        let types = needs_types
            .then(|| self.output_input_types())
            .transpose()
            .map_err(|_| GraphHavingError::ExpressionInputSchema)?;
        expression.validate_columns(self.keys.len(), self.aggregates.len(), types.as_deref())?;
        self.having.clear();
        self.having_expression = Some(expression.clone());
        Ok(self)
    }
    #[must_use]
    pub fn having_expression(&self) -> Option<&GraphHavingExpression> {
        self.having_expression.as_ref()
    }

    /// Complete groups over checked row-local or relational inputs may be
    /// maintained and filtered by HAVING. Input topology
    /// and aggregate functions still require consumer admission. Ordering, pages,
    /// computed outputs and output DISTINCT remain outside this profile.
    #[must_use]
    pub fn supports_incremental_maintenance_with_having(&self) -> bool {
        self.supports_incremental_input()
            && self.output_projection.is_none()
            && !self.output_distinct
            && self.offset == 0
            && self.count.is_none()
            && self.ordering.is_empty()
            && self.key_output.is_none()
            && self.output_aggregates == self.aggregates.len()
    }

    /// Test one complete maintained group using the SAME HAVING interpreter and
    /// exact comparator as batch execution. Direct operands borrow payloads;
    /// computed aliases use governed temporaries in the result evaluator.
    ///
    /// Some(false) is a valid group rejected by FALSE/UNKNOWN. None means the
    /// definition or row schema is outside the admitted profile. Numeric-domain
    /// and control failures remain typed errors, never false predicates. Every
    /// declared predicate executes even after a decisive Boolean result.
    /// The caller must retain filtered-out groups and publish result changes
    /// atomically with its aggregate state; this gate performs no publication.
    pub fn evaluate_incremental_having<C>(
        &self,
        row: &GraphAggregateRow,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<bool>, GqlQueryError<GraphAggregateError<core::convert::Infallible>, C>>
    {
        let mut govern = |event| -> Result<
            _,
            GqlQueryError<GraphAggregateError<core::convert::Infallible>, C>,
        > { control(event).map_err(GqlQueryError::Interrupted) };
        govern(GlaExecutionEvent::Work)?;
        if !self.supports_incremental_maintenance_with_having() {
            return Ok(None);
        }
        for _ in row.keys.iter() {
            govern(GlaExecutionEvent::Work)?;
        }
        for _ in row.values.iter() {
            govern(GlaExecutionEvent::Work)?;
        }
        if !self.accepts_incremental_row(&row.keys, &row.values) {
            return Ok(None);
        }
        let group = MaintainedGroup(row);
        let keep = if let Some(expression) = &self.having_expression {
            expression.evaluate(group, &mut govern)?
        } else {
            let mut keep = true;
            for (predicate, filter) in self.having.iter().enumerate() {
                govern(GlaExecutionEvent::Work)?;
                let cell = group.cell(filter.column);
                let accepted = match filter.test {
                    GraphAggregateTest::IsNull => cell.is_null(),
                    GraphAggregateTest::IsNotNull => !cell.is_null(),
                    GraphAggregateTest::Integer { comparison, value } => {
                        compare(
                            cell,
                            Cell::Integer(value),
                            comparison,
                            predicate,
                            &mut govern,
                        )? == Some(true)
                    }
                };
                keep &= accepted;
            }
            keep
        };
        govern(GlaExecutionEvent::Work)?;
        Ok(Some(keep))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algebra::{GraphColumn, GraphPatternBuilder};
    use GraphAggregateColumn::{Aggregate as A, GroupKey as K};
    use GraphHavingOp as Op;
    use GraphHavingOperand as Arg;

    fn cmp(left: Arg, comparison: IntegerComparison, right: Arg) -> Op {
        Op::Compare {
            left,
            comparison,
            right,
        }
    }
    fn expression(ops: &[Op]) -> GraphHavingExpression {
        GraphHavingExpression::prepare(ops).unwrap()
    }
    fn evaluate(ops: &[Op], group: Group<'_, '_>) -> bool {
        expression(ops)
            .evaluate(group, &mut |_| {
                Ok::<_, GqlQueryError<GraphAggregateError<()>, ()>>(())
            })
            .unwrap()
    }
    fn definition(offset: u64, count: Option<u64>) -> PreparedGraphAggregate {
        let mut builder = GraphPatternBuilder::new();
        builder.vertex("n").unwrap();
        let input = builder
            .prepare_values(
                &[
                    GraphColumn::vertex("owner", "n"),
                    GraphColumn::property("value", "n", PropertyKeyId(1)),
                ],
                0,
                None,
            )
            .unwrap()
            .with_duplicates();
        PreparedGraphAggregate::prepare(
            input,
            &[0],
            &[
                GraphAggregate::count_rows("n"),
                GraphAggregate::sum_int("total", 1),
            ],
            offset,
            count,
        )
        .unwrap()
    }

    #[test]
    fn private_key_prefix_keeps_nested_expressions_and_exact_cells_in_original_frame() {
        use crate::{GraphSetColumnType, GraphSetValue};

        let program = expression(&[
            cmp(Arg::Column(K(0)), IntegerComparison::Equal, Arg::Integer(7)),
            Op::IsNull {
                operand: Arg::Column(K(1)),
                is_null: true,
            },
            Op::And,
            Op::In {
                value: Arg::Expression {
                    value: Arc::new(GraphSetValue::Column(0)),
                    column: 0,
                },
                list: Arg::Expression {
                    value: Arc::new(GraphSetValue::Let {
                        values: vec![GraphSetValue::Column(0)],
                        body: Box::new(GraphSetValue::List(vec![
                            GraphSetValue::Local(0),
                            GraphSetValue::Value(GraphValue::Scalar(CanonicalScalar::Null)),
                        ])),
                    }),
                    column: 0,
                },
            },
            Op::And,
            cmp(
                Arg::Column(A(0)),
                IntegerComparison::Greater,
                Arg::Integer(i128::from(i64::MAX)),
            ),
            Op::And,
            cmp(
                Arg::ResolvedExpression {
                    inputs: vec![GraphSetValue::Column(3), GraphSetValue::Column(0)].into(),
                    value: Arc::new(GraphSetValue::Column(0)),
                    column: 3,
                },
                IntegerComparison::Greater,
                Arg::Integer(3),
            ),
            Op::And,
        ]);
        let row = GraphAggregateRow {
            keys: vec![
                GraphValue::Scalar(CanonicalScalar::Int(7)),
                GraphValue::Scalar(CanonicalScalar::Null),
            ]
            .into_boxed_slice(),
            values: vec![
                GraphAggregateValue::Integer(i128::from(i64::MAX) + 1),
                GraphAggregateValue::Average(GraphExactAverage::new(7, 2).unwrap()),
            ]
            .into_boxed_slice(),
        };
        let mut keys = vec![
            GraphValue::Vertex(VId(101)),
            GraphValue::Scalar(CanonicalScalar::Int(-99)),
        ];
        keys.extend(row.keys.iter().cloned());
        let prefixed = GraphAggregateRow {
            keys: keys.into_boxed_slice(),
            values: row.values.clone(),
        };
        let shifted = program.with_group_key_prefix(2).unwrap();
        assert!(Arc::ptr_eq(&program.program, &shifted.program));
        program
            .validate_columns(2, 2, Some(&[GraphSetColumnType::Scalar; 4]))
            .unwrap();
        shifted
            .validate_columns(
                4,
                2,
                Some(&[
                    GraphSetColumnType::Vertex,
                    GraphSetColumnType::Scalar,
                    GraphSetColumnType::Scalar,
                    GraphSetColumnType::Scalar,
                    GraphSetColumnType::Scalar,
                    GraphSetColumnType::Scalar,
                ]),
            )
            .unwrap();
        for (expression, row) in [(&program, &row), (&shifted, &prefixed)] {
            assert!(
                expression
                    .evaluate(MaintainedGroup(row), &mut |_| {
                        Ok::<_, GqlQueryError<GraphAggregateError<()>, ()>>(())
                    })
                    .unwrap()
            );
        }
        let key_value = CanonicalScalar::Int(7);
        let private_value = CanonicalScalar::Int(-99);
        let keys = [
            ValueRef::Vertex(VId(101)),
            ValueRef::Scalar(&private_value),
            ValueRef::Scalar(&key_value),
            ValueRef::Scalar(&CanonicalScalar::Null),
        ];
        let state = [
            Accumulator::Sum {
                value: i128::from(i64::MAX) + 1,
                present: true,
            },
            Accumulator::Count(4),
        ];
        for (expression, keys) in [(&program, &keys[2..]), (&shifted, &keys[..])] {
            assert!(
                expression
                    .evaluate(Group { key: keys, state: &state }, &mut |_| {
                        Ok::<_, GqlQueryError<GraphAggregateError<()>, ()>>(())
                    })
                    .unwrap()
            );
        }
        assert_eq!(
            shifted.validate_columns(1, 2, None),
            Err(GraphHavingError::ExpressionInputSchema)
        );
        assert!(
            program
                .with_group_key_prefix(usize::MAX)
                .unwrap()
                .with_group_key_prefix(1)
                .is_none()
        );
        let mut original_bytes = Vec::new();
        program.append_transcript(&mut original_bytes);
        let mut unchanged_bytes = Vec::new();
        program
            .with_group_key_prefix(0)
            .unwrap()
            .append_transcript(&mut unchanged_bytes);
        assert_eq!(original_bytes, unchanged_bytes);
        let mut shifted_bytes = Vec::new();
        shifted.append_transcript(&mut shifted_bytes);
        assert_ne!(original_bytes, shifted_bytes);
        assert!(shifted_bytes.ends_with(&original_bytes));
    }

    #[test]
    fn postfix_validation_and_complete_three_valued_truth_tables() {
        let group = Group {
            key: &[],
            state: &[],
        };
        let values = [Some(false), None, Some(true)];
        let and = [[0, 0, 0], [0, 1, 1], [0, 1, 2]];
        let or = [[0, 1, 2], [1, 1, 2], [2, 2, 2]];
        let xor = [[0, 1, 2], [1, 1, 1], [2, 1, 0]];
        for (i, left) in values.iter().copied().enumerate() {
            assert_eq!(
                evaluate(&[Op::Truth(left), Op::Not], group),
                left == Some(false)
            );
            for (j, right) in values.iter().copied().enumerate() {
                for (op, expected) in [
                    (Op::And, values[and[i][j]]),
                    (Op::Or, values[or[i][j]]),
                    (Op::Xor, values[xor[i][j]]),
                ] {
                    assert_eq!(
                        evaluate(&[Op::Truth(left), Op::Truth(right), op.clone()], group),
                        expected == Some(true)
                    );
                    assert_eq!(
                        evaluate(&[Op::Truth(left), Op::Truth(right), op, Op::Not], group),
                        expected == Some(false)
                    );
                }
            }
        }
        for ops in [
            vec![],
            vec![Op::Not],
            vec![Op::Truth(None), Op::And],
            vec![Op::Truth(None), Op::Truth(None)],
        ] {
            assert!(GraphHavingExpression::prepare(&ops).is_err());
        }
        let mut too_many = vec![Op::Truth(Some(true)); MAX_AGGREGATE_FILTERS + 1];
        too_many.extend(vec![Op::And; MAX_AGGREGATE_FILTERS]);
        assert!(matches!(
            GraphHavingExpression::prepare(&too_many),
            Err(GraphHavingError::TooManyPredicates { .. })
        ));
        let mut longest = vec![Op::Truth(Some(true))];
        longest.extend(vec![Op::Not; MAX_HAVING_INSTRUCTIONS - 1]);
        assert!(GraphHavingExpression::prepare(&longest).is_ok());
        longest.push(Op::Not);
        assert!(matches!(
            GraphHavingExpression::prepare(&longest),
            Err(GraphHavingError::TooManyInstructions { .. })
        ));
    }

    fn predicate_definition(offset: u64, count: Option<u64>) -> PreparedGraphAggregate {
        let mut builder = GraphPatternBuilder::new();
        builder.vertex("n").unwrap();
        let input = builder
            .prepare_values(
                &[GraphColumn::property("flag", "n", PropertyKeyId(1))],
                0,
                None,
            )
            .unwrap()
            .with_duplicates();
        PreparedGraphAggregate::prepare(
            input,
            &[0],
            &[GraphAggregate::count_rows("copies")],
            offset,
            count,
        )
        .unwrap()
    }

    #[test]
    fn membership_borrows_list_representations_and_preserves_nullable_element_identity() {
        let int = |value| GraphValue::Scalar(CanonicalScalar::Int(value));
        let null = || GraphValue::Scalar(CanonicalScalar::Null);
        let list = |values: Vec<_>| GraphValue::List(values.into_boxed_slice());
        for (value, members, truth) in [
            (null(), list(vec![]), Some(false)),
            (null(), list(vec![int(1)]), None),
            (int(1), null(), None),
            (int(1), list(vec![null(), int(1)]), Some(true)),
            (int(1), list(vec![int(1), null()]), Some(true)),
            (int(1), list(vec![null(), int(2)]), None),
            (int(1), list(vec![int(2), int(3)]), Some(false)),
            (
                GraphValue::Vertex(VId(7)),
                GraphValue::Vertices(vec![VId(7), VId(8)].into_boxed_slice()),
                Some(true),
            ),
            (
                GraphValue::Edge(EId(7)),
                GraphValue::Edges(vec![EId(8), EId(7)].into_boxed_slice()),
                Some(true),
            ),
            (
                GraphValue::Vertex(VId(7)),
                GraphValue::Edges(vec![EId(7)].into_boxed_slice()),
                Some(false),
            ),
            // Literal-list HAVING compares two composites as UNKNOWN. A
            // runtime list preserves that contract, including under NOT.
            (list(vec![int(1)]), list(vec![list(vec![int(1)])]), None),
        ] {
            let row = GraphAggregateRow {
                keys: vec![value, members].into_boxed_slice(),
                values: Box::new([]),
            };
            let keys = row
                .keys
                .iter()
                .map(projection::value_ref)
                .collect::<Vec<_>>();
            let group = Group {
                key: &keys,
                state: &[],
            };
            for negate in [false, true] {
                let mut ops = vec![Op::In {
                    value: Arg::Column(K(0)),
                    list: Arg::Column(K(1)),
                }];
                if negate {
                    ops.push(Op::Not);
                }
                let expected = if negate {
                    truth == Some(false)
                } else {
                    truth == Some(true)
                };
                assert_eq!(evaluate(&ops, group), expected);
                assert_eq!(
                    expression(&ops)
                        .evaluate(MaintainedGroup(&row), &mut |_| {
                            Ok::<_, GqlQueryError<GraphAggregateError<()>, ()>>(())
                        })
                        .unwrap(),
                    expected,
                );
            }
        }

        let stored = fgdb_types::CanonicalPropertyValue::List(
            fgdb_types::CanonicalList::try_new(vec![
                CanonicalScalar::Null.into(),
                CanonicalScalar::Int(7).into(),
            ])
            .unwrap(),
        );
        let keys = [ValueRef::Stored(&stored)];
        let group = Group {
            key: &keys,
            state: &[],
        };
        assert!(evaluate(
            &[Op::In {
                value: Arg::Integer(7),
                list: Arg::Column(K(0))
            }],
            group,
        ));
        assert!(!evaluate(
            &[
                Op::In {
                    value: Arg::Integer(8),
                    list: Arg::Column(K(0))
                },
                Op::Not
            ],
            group,
        ));
    }

    #[test]
    fn maintained_membership_keeps_counts_wide_sums_and_averages_exact() {
        let mut builder = GraphPatternBuilder::new();
        builder.vertex("n").unwrap();
        let input = builder
            .prepare_values(
                &[GraphColumn::property("value", "n", PropertyKeyId(1))],
                0,
                None,
            )
            .unwrap()
            .with_duplicates();
        let base = PreparedGraphAggregate::prepare(
            input,
            &[],
            &[
                GraphAggregate::count_rows("count"),
                GraphAggregate::sum_int("sum", 0),
                GraphAggregate::average_int("average", 0),
            ],
            0,
            None,
        )
        .unwrap();
        let row = base
            .materialize_incremental_row(
                vec![],
                vec![
                    GraphAggregateValue::Count(u64::MAX),
                    GraphAggregateValue::Integer(2 * i128::from(i64::MAX)),
                    GraphAggregateValue::Average(
                        GraphExactAverage::new(9_007_199_254_740_993, 1).unwrap(),
                    ),
                ],
            )
            .unwrap();
        let int = |value| GraphValue::Scalar(CanonicalScalar::Int(value));
        let float = |value| {
            GraphValue::Scalar(CanonicalScalar::Float(fgdb_types::CanonicalF64::new(value)))
        };
        let null = || GraphValue::Scalar(CanonicalScalar::Null);
        for (column, members, truth) in [
            (0, vec![], Some(false)),
            (0, vec![int(i64::MAX)], Some(false)),
            (0, vec![float(18_446_744_073_709_551_616.0)], Some(false)),
            (1, vec![float(18_446_744_073_709_551_616.0)], Some(false)),
            (2, vec![int(9_007_199_254_740_992)], Some(false)),
            (2, vec![int(9_007_199_254_740_993)], Some(true)),
            (2, vec![null(), int(9_007_199_254_740_993)], Some(true)),
            (2, vec![int(9_007_199_254_740_993), null()], Some(true)),
            (2, vec![null(), int(9_007_199_254_740_992)], None),
        ] {
            for negate in [false, true] {
                let mut ops = vec![Op::In {
                    value: Arg::Column(A(column)),
                    list: Arg::Expression {
                        value: Arc::new(crate::GraphSetValue::Value(GraphValue::List(
                            members.clone().into_boxed_slice(),
                        ))),
                        column: 4,
                    },
                }];
                if negate {
                    ops.push(Op::Not);
                }
                let query = base
                    .clone()
                    .with_having_expression(&expression(&ops))
                    .unwrap();
                assert_eq!(
                    query
                        .evaluate_incremental_having(&row, &mut |_| Ok::<_, ()>(()))
                        .unwrap(),
                    Some(if negate {
                        truth == Some(false)
                    } else {
                        truth == Some(true)
                    }),
                );
            }
        }
    }

    #[test]
    fn membership_rejects_nonlists_and_late_numeric_failures_before_pages_and_decisions() {
        let members = vec![
            GraphValue::Scalar(CanonicalScalar::Int(1)),
            GraphValue::Scalar(CanonicalScalar::Decimal(
                fgdb_types::CanonicalDecimal::default(),
            )),
        ];
        let inputs = [
            GraphValue::Scalar(CanonicalScalar::Bool(true)),
            GraphValue::Scalar(CanonicalScalar::Int(1)),
            GraphValue::Map {
                keys: Box::new([]),
                values: Box::new([]),
            },
            GraphValue::List(members.into_boxed_slice()),
        ];
        for (at, input) in inputs.iter().enumerate() {
            let numeric = at == inputs.len() - 1;
            let groups = BTreeMap::from([(
                vec![projection::value_ref(input)],
                vec![Accumulator::Count(1)],
            )]);
            for (truth, op) in [(false, Op::And), (true, Op::Or)] {
                for count in [None, Some(0)] {
                    let value = if numeric {
                        Arg::Column(A(0))
                    } else {
                        Arg::Scalar(
                            ScalarPredicate::new(CanonicalScalar::Null, IntegerComparison::Equal)
                                .unwrap(),
                        )
                    };
                    let query = predicate_definition(u64::MAX, count)
                        .with_having_expression(&expression(&[
                            Op::Truth(Some(truth)),
                            Op::In {
                                value,
                                list: Arg::Column(K(0)),
                            },
                            op.clone(),
                        ]))
                        .unwrap();
                    let result = query.finish_groups(&groups, &mut |_| {
                        Ok::<_, GqlQueryError<GraphAggregateError<()>, ()>>(())
                    });
                    if numeric {
                        assert!(matches!(
                            result,
                            Err(GqlQueryError::Source(
                                GraphAggregateError::NonIntegerHaving { predicate: 1 }
                            ))
                        ));
                    } else {
                        assert!(matches!(
                            result,
                            Err(GqlQueryError::Source(
                                GraphAggregateError::OutputExpression {
                                    column: 1,
                                    error: crate::GraphIntegerError {
                                        kind: crate::GraphIntegerErrorKind::IncompatibleOperands,
                                        ..
                                    },
                                }
                            ))
                        ));
                    }
                }
            }
        }
    }

    #[test]
    fn membership_admission_checks_rhs_shapes_columns_effects_and_bounds() {
        for list in [
            Arg::Integer(1),
            Arg::Scalar(
                ScalarPredicate::new(CanonicalScalar::Bool(true), IntegerComparison::Equal)
                    .unwrap(),
            ),
        ] {
            assert!(matches!(
                GraphHavingExpression::prepare(&[Op::In {
                    value: Arg::Integer(1),
                    list
                }]),
                Err(GraphHavingError::NonListOperand { predicate: 0 }),
            ));
        }
        let membership = |value| {
            expression(&[Op::In {
                value: Arg::Integer(1),
                list: Arg::Expression {
                    value: Arc::new(value),
                    column: 3,
                },
            }])
        };
        for value in [
            crate::GraphSetValue::Value(GraphValue::Scalar(CanonicalScalar::Int(1))),
            crate::GraphSetValue::Value(GraphValue::Vertex(VId(1))),
            crate::GraphSetValue::MapLiteral {
                keys: Box::new([]),
                values: vec![],
                guard: None,
            },
        ] {
            assert!(matches!(
                predicate_definition(0, None).with_having_expression(&membership(value)),
                Err(GraphHavingError::NonListOperand { predicate: 0 }),
            ));
        }
        for kind in [
            crate::GraphSetColumnType::List,
            crate::GraphSetColumnType::Vertex,
            crate::GraphSetColumnType::Any,
        ] {
            assert!(
                predicate_definition(0, None)
                    .with_having_expression(&membership(crate::GraphSetValue::TypedNull(kind)))
                    .is_ok()
            );
        }
        assert!(matches!(
            definition(0, None).with_having_expression(&expression(&[Op::In {
                value: Arg::Integer(1),
                list: Arg::Column(K(0))
            }])),
            Err(GraphHavingError::NonListOperand { predicate: 0 }),
        ));
        assert!(matches!(
            predicate_definition(0, None).with_having_expression(&expression(&[Op::In {
                value: Arg::Integer(1),
                list: Arg::Column(K(99))
            }])),
            Err(GraphHavingError::UnknownColumn { column: K(99) }),
        ));
        assert!(matches!(
            predicate_definition(0, None)
                .with_having_expression(&membership(crate::GraphSetValue::Column(99))),
            Err(GraphHavingError::InvalidExpression {
                column: 3,
                error: crate::GraphSetProjectionError::UnknownInput { input: 99, .. }
            }),
        ));
        assert!(matches!(
            definition(0, None).with_having_expression(&membership(crate::GraphSetValue::MapGet {
                map: Box::new(crate::GraphSetValue::Column(0)),
                key: "p".into(),
                property: crate::GraphElementKey::Property(PropertyKeyId(1)),
            })),
            Err(GraphHavingError::ExpressionElementRead { column: 3 }),
        ));
        let leaf = Op::In {
            value: Arg::Integer(1),
            list: Arg::Scalar(
                ScalarPredicate::new(CanonicalScalar::Null, IntegerComparison::Equal).unwrap(),
            ),
        };
        let mut excessive = vec![leaf; MAX_AGGREGATE_FILTERS + 1];
        excessive.extend(vec![Op::And; MAX_AGGREGATE_FILTERS]);
        assert!(matches!(
            GraphHavingExpression::prepare(&excessive),
            Err(GraphHavingError::TooManyPredicates { .. })
        ));
    }

    #[test]
    fn membership_resolves_once_and_keeps_every_checkpoint_after_a_match() {
        #[derive(Clone, Copy)]
        struct Counted<'a> {
            cells: &'a [Cell<'a>],
            reads: &'a core::cell::Cell<usize>,
        }
        impl<'a> GroupCells<'a> for Counted<'a> {
            fn cell(self, column: GraphAggregateColumn) -> Cell<'a> {
                self.reads.set(self.reads.get() + 1);
                let K(at) = column else {
                    unreachable!("only group keys")
                };
                self.cells[at]
            }
            fn schema(self) -> (usize, usize) {
                (self.cells.len(), 0)
            }
        }
        let members = [VId(1), VId(2), VId(3), VId(4)];
        let cells = [
            Cell::Value(ValueRef::Vertex(VId(1))),
            Cell::Value(ValueRef::Vertices(&members)),
        ];
        let reads = core::cell::Cell::new(0);
        let group = Counted {
            cells: &cells,
            reads: &reads,
        };
        let query = expression(&[Op::In {
            value: Arg::Column(K(0)),
            list: Arg::Column(K(1)),
        }]);
        let mut calls = 0;
        assert!(
            query
                .evaluate(group, &mut |event| {
                    assert_eq!(event, GlaExecutionEvent::Work);
                    calls += 1;
                    Ok::<_, GqlQueryError<GraphAggregateError<()>, usize>>(())
                })
                .unwrap()
        );
        assert_eq!(reads.get(), 2);
        assert!(calls >= members.len() + 3);
        for stop in 1..=calls {
            let mut seen = 0;
            assert!(matches!(query.evaluate(group, &mut |_| {
                seen += 1;
                if seen == stop { Err(GqlQueryError::<GraphAggregateError<()>, _>::Interrupted(stop)) }
                else { Ok(()) }
            }), Err(GqlQueryError::Interrupted(at)) if at == stop));
            assert_eq!(seen, stop);
        }
        let mut bytes = Vec::new();
        query.append_transcript(&mut bytes);
        let prefix = b"fgdb:aggregate-having-expression:v1\0";
        assert_eq!(bytes[prefix.len() + 8], 8);
        let mut reversed = Vec::new();
        expression(&[Op::In {
            value: Arg::Column(K(1)),
            list: Arg::Column(K(0)),
        }])
        .append_transcript(&mut reversed);
        assert_ne!(bytes, reversed);
    }

    #[test]
    fn predicates_share_nullable_boolean_semantics_with_maintained_groups() {
        for truth in [None, Some(false), Some(true)] {
            let scalar = truth.map_or(CanonicalScalar::Null, CanonicalScalar::Bool);
            let key = [ValueRef::Scalar(&scalar)];
            let state = [Accumulator::Count(2)];
            let group = Group {
                key: &key,
                state: &state,
            };
            for operand in [
                Arg::Column(K(0)),
                Arg::Expression {
                    value: Arc::new(crate::GraphSetValue::Column(0)),
                    column: 7,
                },
                Arg::ResolvedExpression {
                    inputs: vec![crate::GraphSetValue::Column(0)].into(),
                    value: Arc::new(crate::GraphSetValue::Column(0)),
                    column: 9,
                },
            ] {
                for (tail, expected) in [
                    (vec![], truth == Some(true)),
                    (vec![Op::Not], truth == Some(false)),
                    (vec![Op::Truth(Some(false)), Op::And], false),
                    (vec![Op::Truth(Some(true)), Op::Or], true),
                    (vec![Op::Truth(Some(true)), Op::Xor], truth == Some(false)),
                ] {
                    let mut program = vec![Op::Predicate {
                        operand: operand.clone(),
                    }];
                    program.extend(tail);
                    let expression = expression(&program);
                    let query = predicate_definition(0, None)
                        .with_having_expression(&expression)
                        .unwrap();
                    let row = query
                        .materialize_incremental_row(
                            vec![GraphValue::Scalar(scalar.clone())],
                            vec![GraphAggregateValue::Count(2)],
                        )
                        .unwrap();
                    assert_eq!(
                        expression
                            .evaluate(group, &mut |_| {
                                Ok::<_, GqlQueryError<GraphAggregateError<()>, ()>>(())
                            })
                            .unwrap(),
                        expected,
                    );
                    assert_eq!(
                        query
                            .evaluate_incremental_having(&row, &mut |_| Ok::<_, ()>(()))
                            .unwrap(),
                        Some(expected),
                    );
                }
            }
        }
    }

    #[test]
    fn predicates_do_not_coerce_nonbooleans_or_hide_them_behind_decisions_and_pages() {
        let integer = CanonicalScalar::Int(1);
        let text = CanonicalScalar::ucs_basic_text("true").unwrap();
        let list = [GraphValue::Scalar(CanonicalScalar::Bool(true))];
        for value in [
            ValueRef::Scalar(&integer),
            ValueRef::Scalar(&text),
            ValueRef::List(&list),
        ] {
            let groups = BTreeMap::from([(vec![value], vec![Accumulator::Count(1)])]);
            for (operand, column) in [
                (Arg::Column(K(0)), 1),
                (
                    Arg::Expression {
                        value: Arc::new(crate::GraphSetValue::Column(0)),
                        column: 7,
                    },
                    7,
                ),
                (
                    Arg::ResolvedExpression {
                        inputs: vec![crate::GraphSetValue::Column(0)].into(),
                        value: Arc::new(crate::GraphSetValue::Column(0)),
                        column: 9,
                    },
                    9,
                ),
            ] {
                for (truth, op) in [(false, Op::And), (true, Op::Or)] {
                    for count in [None, Some(0)] {
                        let query = predicate_definition(u64::MAX, count)
                            .with_having_expression(&expression(&[
                                Op::Truth(Some(truth)),
                                Op::Predicate {
                                    operand: operand.clone(),
                                },
                                op.clone(),
                            ]))
                            .unwrap();
                        assert!(matches!(
                            query.finish_groups(&groups, &mut |_| {
                                Ok::<_, GqlQueryError<GraphAggregateError<()>, ()>>(())
                            }),
                            Err(GqlQueryError::Source(GraphAggregateError::OutputExpression {
                                column: actual,
                                error: crate::GraphIntegerError {
                                    kind: crate::GraphIntegerErrorKind::NonBoolean,
                                    ..
                                },
                            })) if actual == column
                        ));
                    }
                }
            }
        }
    }

    #[test]
    fn predicate_admission_checks_constants_shapes_columns_effects_and_bounds() {
        let scalar = |value| ScalarPredicate::new(value, IntegerComparison::Equal).unwrap();
        for operand in [
            Arg::Integer(1),
            Arg::Scalar(scalar(CanonicalScalar::Int(1))),
            Arg::Scalar(scalar(CanonicalScalar::ucs_basic_text("true").unwrap())),
        ] {
            assert!(matches!(
                GraphHavingExpression::prepare(&[Op::Predicate { operand }]),
                Err(GraphHavingError::NonBooleanPredicate { predicate: 0 })
            ));
        }
        let predicate = |value| {
            expression(&[Op::Predicate {
                operand: Arg::Expression {
                    value: Arc::new(value),
                    column: 3,
                },
            }])
        };
        for kind in [
            crate::GraphSetColumnType::Scalar,
            crate::GraphSetColumnType::List,
            crate::GraphSetColumnType::Any,
            crate::GraphSetColumnType::Vertex,
        ] {
            let null = predicate(crate::GraphSetValue::TypedNull(kind));
            assert!(
                predicate_definition(0, None)
                    .with_having_expression(&null)
                    .is_ok()
            );
            assert!(
                !null
                    .evaluate(
                        Group {
                            key: &[],
                            state: &[]
                        },
                        &mut |_| { Ok::<_, GqlQueryError<GraphAggregateError<()>, ()>>(()) }
                    )
                    .unwrap()
            );
        }
        for value in [
            crate::GraphSetValue::Literal(
                crate::GqlScalarParameter::new(CanonicalScalar::Int(1)).unwrap(),
            ),
            crate::GraphSetValue::Value(GraphValue::Scalar(CanonicalScalar::Int(1))),
            crate::GraphSetValue::List(vec![]),
            crate::GraphSetValue::MapLiteral {
                keys: Box::new([]),
                values: vec![],
                guard: None,
            },
        ] {
            assert!(matches!(
                predicate_definition(0, None).with_having_expression(&predicate(value)),
                Err(GraphHavingError::NonBooleanPredicate { predicate: 0 })
            ));
        }
        let vertex = expression(&[Op::Predicate {
            operand: Arg::Column(K(0)),
        }]);
        assert!(matches!(
            definition(0, None).with_having_expression(&vertex),
            Err(GraphHavingError::NonBooleanPredicate { predicate: 0 })
        ));
        assert!(matches!(
            predicate_definition(0, None).with_having_expression(&expression(&[Op::Predicate {
                operand: Arg::Column(K(99))
            },])),
            Err(GraphHavingError::UnknownColumn { column: K(99) })
        ));
        assert!(matches!(
            predicate_definition(0, None)
                .with_having_expression(&predicate(crate::GraphSetValue::Column(99))),
            Err(GraphHavingError::InvalidExpression {
                column: 3,
                error: crate::GraphSetProjectionError::UnknownInput { input: 99, .. },
            })
        ));
        assert!(matches!(
            definition(0, None).with_having_expression(&predicate(crate::GraphSetValue::MapGet {
                map: Box::new(crate::GraphSetValue::Column(0)),
                key: "p".into(),
                property: crate::GraphElementKey::Property(PropertyKeyId(1)),
            })),
            Err(GraphHavingError::ExpressionElementRead { column: 3 })
        ));
        let leaf = Op::Predicate {
            operand: Arg::Scalar(scalar(CanonicalScalar::Bool(true))),
        };
        let mut excessive = vec![leaf.clone(); MAX_AGGREGATE_FILTERS + 1];
        excessive.extend(vec![Op::And; MAX_AGGREGATE_FILTERS]);
        assert!(matches!(
            GraphHavingExpression::prepare(&excessive),
            Err(GraphHavingError::TooManyPredicates { .. })
        ));
        let mut longest = vec![leaf];
        longest.extend(vec![Op::Not; MAX_HAVING_INSTRUCTIONS - 1]);
        assert!(GraphHavingExpression::prepare(&longest).is_ok());
        longest.push(Op::Not);
        assert!(matches!(
            GraphHavingExpression::prepare(&longest),
            Err(GraphHavingError::TooManyInstructions { .. })
        ));
    }

    #[test]
    fn predicate_work_checkpoints_and_transcripts_remain_distinct() {
        let scalar =
            ScalarPredicate::new(CanonicalScalar::Bool(true), IntegerComparison::Less).unwrap();
        let predicate = expression(&[Op::Predicate {
            operand: Arg::Scalar(scalar.clone()),
        }]);
        assert_eq!(
            predicate,
            expression(&[Op::Predicate {
                operand: Arg::Scalar(scalar.with_comparison(IntegerComparison::Greater)),
            }])
        );
        let mut bytes = Vec::new();
        predicate.append_transcript(&mut bytes);
        let mut comparison = Vec::new();
        expression(&[cmp(
            Arg::Scalar(
                ScalarPredicate::new(CanonicalScalar::Bool(true), IntegerComparison::Equal)
                    .unwrap(),
            ),
            IntegerComparison::Equal,
            Arg::Scalar(
                ScalarPredicate::new(CanonicalScalar::Bool(true), IntegerComparison::Equal)
                    .unwrap(),
            ),
        )])
        .append_transcript(&mut comparison);
        assert_ne!(bytes, comparison);
        let group = Group {
            key: &[],
            state: &[],
        };
        let mut calls = 0;
        assert!(
            predicate
                .evaluate(group, &mut |_| {
                    calls += 1;
                    Ok::<_, GqlQueryError<GraphAggregateError<()>, usize>>(())
                })
                .unwrap()
        );
        assert!(calls > 0);
        for stop in 1..=calls {
            let mut seen = 0;
            assert!(matches!(predicate.evaluate(group, &mut |_| {
                seen += 1;
                if seen == stop { Err(GqlQueryError::<GraphAggregateError<()>, _>::Interrupted(stop)) }
                else { Ok(()) }
            }), Err(GqlQueryError::Interrupted(at)) if at == stop));
            assert_eq!(seen, stop);
        }
    }

    #[test]
    fn count_sum_and_scalar_integers_compare_without_narrowing() {
        let choices = [
            i128::MIN,
            i128::from(i64::MIN),
            -1,
            0,
            i128::from(i64::MAX),
            i128::from(u64::MAX),
            i128::MAX,
        ];
        for left in choices {
            for right in choices {
                let state = [
                    Accumulator::Sum {
                        value: left,
                        present: true,
                    },
                    Accumulator::Sum {
                        value: right,
                        present: true,
                    },
                ];
                let group = Group {
                    key: &[],
                    state: &state,
                };
                for (comparison, expected) in [
                    (IntegerComparison::Equal, left == right),
                    (IntegerComparison::NotEqual, left != right),
                    (IntegerComparison::Less, left < right),
                    (IntegerComparison::Greater, left > right),
                    (IntegerComparison::LessOrEqual, left <= right),
                    (IntegerComparison::GreaterOrEqual, left >= right),
                ] {
                    assert_eq!(
                        evaluate(
                            &[cmp(Arg::Column(A(0)), comparison, Arg::Column(A(1)))],
                            group
                        ),
                        expected
                    );
                    assert_eq!(
                        evaluate(
                            &[
                                cmp(Arg::Integer(left), comparison, Arg::Column(A(1))),
                                Op::Not
                            ],
                            group
                        ),
                        !expected
                    );
                }
            }
        }
        let state = [
            Accumulator::Count(u64::MAX),
            Accumulator::Sum {
                value: i128::from(u64::MAX),
                present: true,
            },
        ];
        assert!(evaluate(
            &[cmp(
                Arg::Column(A(0)),
                IntegerComparison::Equal,
                Arg::Column(A(1))
            )],
            Group {
                key: &[],
                state: &state
            }
        ));
        let scalar = CanonicalScalar::Int(i64::MIN);
        assert!(evaluate(
            &[cmp(
                Arg::Column(K(0)),
                IntegerComparison::Equal,
                Arg::Integer(i128::from(i64::MIN))
            )],
            Group {
                key: &[ValueRef::Scalar(&scalar)],
                state: &[]
            }
        ));
    }

    /// fgdb-v6ku6: a relationship equals only itself and has no order; a
    /// value of another domain is unequal to it, under NOT too. Two
    /// composites stay UNKNOWN: HAVING does not equate them. (A number
    /// against another domain keeps its ordering refusal; see below.)
    #[test]
    fn group_cells_of_different_domains_are_unequal_and_unordered() {
        let (one, text, list) = (
            CanonicalScalar::Int(1),
            CanonicalScalar::ucs_basic_text("a").unwrap(),
            [GraphValue::Scalar(CanonicalScalar::Int(1))],
        );
        let (first, second) = (ValueRef::Edge(EId(1)), ValueRef::Edge(EId(2)));
        for (left, comparison, right, truth) in [
            (first, IntegerComparison::Equal, first, Some(true)),
            (first, IntegerComparison::Equal, second, Some(false)),
            (first, IntegerComparison::NotEqual, second, Some(true)),
            (first, IntegerComparison::Less, second, None),
            (
                first,
                IntegerComparison::Equal,
                ValueRef::Scalar(&one),
                Some(false),
            ),
            (
                first,
                IntegerComparison::NotEqual,
                ValueRef::Vertex(VId(1)),
                Some(true),
            ),
            (
                ValueRef::List(&list),
                IntegerComparison::Equal,
                ValueRef::Scalar(&one),
                Some(false),
            ),
            (
                ValueRef::List(&list),
                IntegerComparison::Less,
                ValueRef::Scalar(&text),
                None,
            ),
            (
                ValueRef::List(&list),
                IntegerComparison::NotEqual,
                ValueRef::Scalar(&text),
                Some(true),
            ),
            (
                ValueRef::List(&list),
                IntegerComparison::Equal,
                ValueRef::List(&list),
                None,
            ),
        ] {
            let group = Group {
                key: &[left, right],
                state: &[],
            };
            let compare = cmp(Arg::Column(K(0)), comparison, Arg::Column(K(1)));
            assert_eq!(
                evaluate(std::slice::from_ref(&compare), group),
                truth == Some(true)
            );
            assert_eq!(evaluate(&[compare, Op::Not], group), truth == Some(false));
        }
    }

    /// NULL stays UNKNOWN under NOT. A value of another domain is unequal
    /// (fgdb-v6ku6), so NOT of its equality keeps the group.
    #[test]
    fn null_and_incompatible_values_remain_unknown_under_not() {
        let wanted =
            ScalarPredicate::new(CanonicalScalar::Bool(true), IntegerComparison::Equal).unwrap();
        for actual in [
            CanonicalScalar::Null,
            CanonicalScalar::Bool(false),
            CanonicalScalar::Bool(true),
            CanonicalScalar::ucs_basic_text("true").unwrap(),
        ] {
            let group = Group {
                key: &[ValueRef::Scalar(&actual)],
                state: &[],
            };
            assert_eq!(
                evaluate(
                    &[
                        cmp(
                            Arg::Column(K(0)),
                            IntegerComparison::Equal,
                            Arg::Scalar(wanted.clone())
                        ),
                        Op::Not
                    ],
                    group
                ),
                matches!(
                    actual,
                    CanonicalScalar::Bool(false) | CanonicalScalar::Text(_)
                )
            );
        }
        let missing = [Accumulator::Sum {
            value: 0,
            present: false,
        }];
        let group = Group {
            key: &[],
            state: &missing,
        };
        assert!(!evaluate(
            &[
                cmp(
                    Arg::Column(A(0)),
                    IntegerComparison::NotEqual,
                    Arg::Integer(0)
                ),
                Op::Not
            ],
            group
        ));
        assert!(evaluate(
            &[Op::IsNull {
                operand: Arg::Column(A(0)),
                is_null: true
            }],
            group
        ));
        assert!(evaluate(
            &[
                cmp(Arg::Column(A(0)), IntegerComparison::Equal, Arg::Integer(0)),
                Op::IsNull {
                    operand: Arg::Column(A(0)),
                    is_null: true
                },
                Op::Or
            ],
            group
        ));
    }

    #[test]
    fn schema_and_replacement_are_checked_without_changing_existing_definitions() {
        let base = definition(2, Some(3));
        let original = base.canonical_bytes();
        let order = GraphAggregateOrder::descending(A(1));
        let expr = expression(&[cmp(
            Arg::Column(A(0)),
            IntegerComparison::Less,
            Arg::Column(A(1)),
        )]);
        let changed = base
            .clone()
            .with_result_clauses(&[], &[order])
            .unwrap()
            .with_having_expression(&expr)
            .unwrap();
        assert!(changed.having().is_empty());
        assert_eq!(changed.having_expression(), Some(&expr));
        assert_eq!(changed.ordering(), &[order]);
        assert_eq!(base.canonical_bytes(), original);
        assert_ne!(changed.canonical_bytes(), original);
        assert_eq!(
            changed
                .with_result_clauses(&[], &[])
                .unwrap()
                .canonical_bytes(),
            original
        );
        for column in [K(1), A(2)] {
            let invalid = expression(&[cmp(
                Arg::Integer(1),
                IntegerComparison::Equal,
                Arg::Column(column),
            )]);
            assert!(matches!(
                base.clone().with_having_expression(&invalid),
                Err(GraphHavingError::UnknownColumn { .. })
            ));
        }
        let secret = ScalarPredicate::new(
            CanonicalScalar::ucs_basic_text("private-value").unwrap(),
            IntegerComparison::Less,
        )
        .unwrap();
        let a = expression(&[Op::IsNull {
            operand: Arg::Scalar(secret.clone()),
            is_null: false,
        }]);
        let b = expression(&[Op::IsNull {
            operand: Arg::Scalar(secret.with_comparison(IntegerComparison::Greater)),
            is_null: false,
        }]);
        assert_eq!(a, b);
        assert!(!format!("{a:?}").contains("private-value"));
    }

    #[test]
    fn filtering_precedes_pages_and_every_checkpoint_without_cloning_payloads() {
        let mut groups = BTreeMap::new();
        for id in 0..8_u128 {
            groups.insert(
                vec![ValueRef::Vertex(VId(id))],
                vec![
                    Accumulator::Count(2),
                    Accumulator::Sum {
                        value: id as i128,
                        present: id != 7,
                    },
                ],
            );
        }
        let expr = expression(&[
            cmp(
                Arg::Column(A(1)),
                IntegerComparison::Greater,
                Arg::Column(A(0)),
            ),
            Op::IsNull {
                operand: Arg::Column(A(1)),
                is_null: true,
            },
            Op::Or,
        ]);
        for ordered in [false, true] {
            let mut query = definition(1, Some(2));
            if ordered {
                query = query
                    .with_result_clauses(&[], &[GraphAggregateOrder::descending(A(1))])
                    .unwrap();
            }
            query = query.with_having_expression(&expr).unwrap();
            let mut calls = 0;
            let measured = query
                .finish_groups(&groups, &mut |_| {
                    calls += 1;
                    Ok::<_, GqlQueryError<GraphAggregateError<()>, usize>>(())
                })
                .unwrap();
            let ids: Vec<_> = measured
                .iter()
                .map(|row| row.keys()[0].as_vertex().unwrap())
                .collect();
            assert_eq!(
                ids,
                if ordered {
                    vec![VId(5), VId(4)]
                } else {
                    vec![VId(4), VId(5)]
                }
            );
            for stop in 1..=calls {
                let mut at = 0;
                let result = query.finish_groups(&groups, &mut |_| {
                    at += 1;
                    if at == stop {
                        Err(GqlQueryError::<GraphAggregateError<()>, _>::Interrupted(
                            stop,
                        ))
                    } else {
                        Ok(())
                    }
                });
                assert!(matches!(result,Err(GqlQueryError::Interrupted(value)) if value==stop));
                assert_eq!(at, stop);
            }
        }
        let payload = CanonicalScalar::bytes(vec![7; 8192]).unwrap();
        let scalar = ScalarPredicate::new(payload.clone(), IntegerComparison::Equal).unwrap();
        let expr = expression(&[cmp(
            Arg::Column(K(0)),
            IntegerComparison::Equal,
            Arg::Scalar(scalar),
        )]);
        let mut work = 0;
        assert!(
            expr.evaluate(
                Group {
                    key: &[ValueRef::Scalar(&payload)],
                    state: &[]
                },
                &mut |event| {
                    assert_eq!(event, GlaExecutionEvent::Work);
                    work += 1;
                    Ok::<_, GqlQueryError<GraphAggregateError<()>, ()>>(())
                }
            )
            .unwrap()
        );
        assert!(work >= 2 * 8192 / GRAPH_VALUE_PAYLOAD_UNIT_BYTES);
    }

    #[test]
    fn decisive_truth_and_zero_pages_cannot_hide_invalid_numeric_domains() {
        let boolean = CanonicalScalar::Bool(true);
        let mut groups = BTreeMap::new();
        groups.insert(
            vec![ValueRef::Scalar(&boolean)],
            vec![Accumulator::Count(0), Accumulator::Extreme(None)],
        );
        // An ordering: `true = 1` is FALSE across domains (fgdb-v6ku6).
        for (truth, op) in [(false, Op::And), (true, Op::Or)] {
            let expr = expression(&[
                Op::Truth(Some(truth)),
                cmp(Arg::Column(K(0)), IntegerComparison::Less, Arg::Integer(1)),
                op,
            ]);
            for count in [None, Some(0)] {
                for ordered in [false, true] {
                    let query = definition(u64::MAX, count)
                        .with_result_clauses(
                            &[],
                            &if ordered {
                                vec![GraphAggregateOrder::ascending(A(0))]
                            } else {
                                vec![]
                            },
                        )
                        .unwrap()
                        .with_having_expression(&expr)
                        .unwrap();
                    let result = query.finish_groups(&groups, &mut |_| {
                        Ok::<_, GqlQueryError<GraphAggregateError<()>, ()>>(())
                    });
                    assert!(matches!(
                        result,
                        Err(GqlQueryError::Source(
                            GraphAggregateError::NonIntegerHaving { predicate: 1 }
                        ))
                    ));
                }
            }
        }
    }

    #[test]
    fn maintained_having_uses_exact_averages_and_checks_complete_row_schema() {
        let mut builder = GraphPatternBuilder::new();
        builder.vertex("n").unwrap();
        let input = builder
            .prepare_values(
                &[GraphColumn::property("value", "n", PropertyKeyId(1))],
                0,
                None,
            )
            .unwrap()
            .with_duplicates();
        let base = PreparedGraphAggregate::prepare(
            input,
            &[],
            &[
                GraphAggregate::average_int("average", 0),
                GraphAggregate::count_rows("count"),
            ],
            0,
            None,
        )
        .unwrap();
        for numerator in [i128::MIN, -7, 0, 7, i128::MAX] {
            for denominator in [1, 2, u64::MAX] {
                let average = GraphExactAverage::new(numerator, denominator).unwrap();
                for threshold in [i128::MIN, -2, 0, 2, i128::MAX] {
                    let filter = GraphAggregateFilter {
                        column: A(0),
                        test: GraphAggregateTest::Integer {
                            comparison: IntegerComparison::Greater,
                            value: threshold,
                        },
                    };
                    let ordinary = base.clone().with_result_clauses(&[filter], &[]).unwrap();
                    let boolean = base
                        .clone()
                        .with_having_expression(&expression(&[cmp(
                            Arg::Column(A(0)),
                            IntegerComparison::Greater,
                            Arg::Integer(threshold),
                        )]))
                        .unwrap();
                    for query in [ordinary, boolean] {
                        assert!(!query.supports_incremental_maintenance());
                        assert!(query.supports_incremental_maintenance_with_having());
                        let row = query
                            .materialize_incremental_row(
                                vec![],
                                vec![
                                    GraphAggregateValue::Average(average),
                                    GraphAggregateValue::Count(u64::MAX),
                                ],
                            )
                            .unwrap();
                        assert_eq!(
                            query
                                .evaluate_incremental_having(&row, &mut |_| Ok::<_, ()>(()))
                                .unwrap(),
                            Some(average.compare_integer(threshold) == Ordering::Greater)
                        );
                        let malformed = GraphAggregateRow {
                            keys: Box::new([]),
                            values: vec![
                                GraphAggregateValue::Integer(1),
                                GraphAggregateValue::Count(1),
                            ]
                            .into_boxed_slice(),
                        };
                        assert_eq!(
                            query
                                .evaluate_incremental_having(&malformed, &mut |_| Ok::<_, ()>(()))
                                .unwrap(),
                            None
                        );
                    }
                }
            }
        }
        let row = base
            .materialize_incremental_row(
                vec![],
                vec![
                    GraphAggregateValue::Value(GraphValue::Scalar(CanonicalScalar::Null)),
                    GraphAggregateValue::Count(0),
                ],
            )
            .unwrap();
        let filtered = base
            .clone()
            .with_having_expression(&expression(&[
                cmp(Arg::Column(A(0)), IntegerComparison::Equal, Arg::Integer(0)),
                Op::Not,
            ]))
            .unwrap();
        assert_eq!(
            filtered
                .evaluate_incremental_having(&row, &mut |_| Ok::<_, ()>(()))
                .unwrap(),
            Some(false)
        );
        for query in [
            base.clone().with_distinct_output(true),
            base.clone().with_aggregate_output_prefix(1).unwrap(),
            base.with_result_clauses(&[], &[GraphAggregateOrder::ascending(A(0))])
                .unwrap(),
            definition(1, None),
            definition(0, Some(0)),
        ] {
            assert!(!query.supports_incremental_maintenance_with_having());
            assert_eq!(
                query
                    .evaluate_incremental_having(&row, &mut |_| Ok::<_, ()>(()))
                    .unwrap(),
                None
            );
        }
    }

    #[test]
    fn maintained_having_borrows_payloads_and_every_checkpoint_is_retryable() {
        let mut builder = GraphPatternBuilder::new();
        builder.vertex("n").unwrap();
        let input = builder
            .prepare_values(
                &[GraphColumn::property("group", "n", PropertyKeyId(1))],
                0,
                None,
            )
            .unwrap()
            .with_duplicates();
        let base = PreparedGraphAggregate::prepare(
            input,
            &[0],
            &[GraphAggregate::count_rows("count")],
            0,
            None,
        )
        .unwrap();
        let payload = CanonicalScalar::bytes(vec![7; 8192]).unwrap();
        let wanted = ScalarPredicate::new(payload.clone(), IntegerComparison::Equal).unwrap();
        let query = base
            .clone()
            .with_having_expression(&expression(&[cmp(
                Arg::Column(K(0)),
                IntegerComparison::Equal,
                Arg::Scalar(wanted),
            )]))
            .unwrap();
        let row = query
            .materialize_incremental_row(
                vec![GraphValue::Scalar(payload)],
                vec![GraphAggregateValue::Count(2)],
            )
            .unwrap();
        let before = query.canonical_bytes();
        let mut calls = 0;
        assert_eq!(
            query
                .evaluate_incremental_having(&row, &mut |event| {
                    assert_eq!(event, GlaExecutionEvent::Work);
                    calls += 1;
                    Ok::<_, usize>(())
                })
                .unwrap(),
            Some(true)
        );
        assert!(calls >= 2 * 8192 / GRAPH_VALUE_PAYLOAD_UNIT_BYTES);
        for stop in 1..=calls {
            let mut seen = 0;
            assert!(matches!(query.evaluate_incremental_having(&row, &mut |_| {
                seen += 1;
                if seen == stop { Err(stop) } else { Ok(()) }
            }), Err(GqlQueryError::Interrupted(at)) if at == stop));
            assert_eq!(seen, stop);
            assert_eq!(query.canonical_bytes(), before);
            assert_eq!(
                query
                    .evaluate_incremental_having(&row, &mut |_| Ok::<_, ()>(()))
                    .unwrap(),
                Some(true)
            );
        }
        let boolean = base
            .materialize_incremental_row(
                vec![GraphValue::Scalar(CanonicalScalar::Bool(true))],
                vec![GraphAggregateValue::Count(1)],
            )
            .unwrap();
        for (truth, op) in [(true, Op::Or), (false, Op::And)] {
            let invalid = query
                .clone()
                .with_having_expression(&expression(&[
                    Op::Truth(Some(truth)),
                    cmp(Arg::Column(K(0)), IntegerComparison::Less, Arg::Integer(1)),
                    op.clone(),
                ]))
                .unwrap();
            assert!(matches!(
                invalid.evaluate_incremental_having(&boolean, &mut |_| Ok::<_, ()>(())),
                Err(GqlQueryError::Source(
                    GraphAggregateError::NonIntegerHaving { predicate: 1 }
                ))
            ));
            // Equality is decided across domains (fgdb-v6ku6): `true = 1` is
            // FALSE, so only OR TRUE keeps the row.
            let decided = query
                .clone()
                .with_having_expression(&expression(&[
                    Op::Truth(Some(truth)),
                    cmp(Arg::Column(K(0)), IntegerComparison::Equal, Arg::Integer(1)),
                    op,
                ]))
                .unwrap();
            assert_eq!(
                decided
                    .evaluate_incremental_having(&boolean, &mut |_| Ok::<_, ()>(()))
                    .unwrap(),
                Some(truth)
            );
        }
        let invalid = query
            .with_result_clauses(
                &[
                    GraphAggregateFilter {
                        column: A(0),
                        test: GraphAggregateTest::Integer {
                            comparison: IntegerComparison::Less,
                            value: 0,
                        },
                    },
                    // An ordering: `true = 1` is decided FALSE (fgdb-v6ku6).
                    GraphAggregateFilter {
                        column: K(0),
                        test: GraphAggregateTest::Integer {
                            comparison: IntegerComparison::LessOrEqual,
                            value: 1,
                        },
                    },
                ],
                &[],
            )
            .unwrap();
        assert!(matches!(
            invalid.evaluate_incremental_having(&boolean, &mut |_| Ok::<_, ()>(())),
            Err(GqlQueryError::Source(
                GraphAggregateError::NonIntegerHaving { predicate: 1 }
            ))
        ));
    }
}
