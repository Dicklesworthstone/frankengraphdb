//! Bounded three-valued predicates over a complete positive-pattern binding.
//!
//! The program is checked postfix, not query text or an executable callback.
//! Operands use the same immutable property source and canonical comparison as
//! ordinary selections. Evaluation is eager, left-to-right: Boolean results do
//! not suppress fallible reads. Only a final TRUE survives WHERE. No program,
//! literal value or variable name is exposed by Debug.

use super::GraphValue;
use super::{
    BindingSlot, IntegerComparison, MAX_PATTERN_NAME_BYTES, MAX_PATTERN_PREDICATES,
    PatternBuildError, ScalarPredicate, ScalarPredicateError,
};
use crate::{GlaExecutionEvent, GraphIntegerEvaluationError};
use fgdb_delta_types::PropertyKeyId;
use fgdb_types::{CanonicalPropertyValue, CanonicalPropertyValueError, CanonicalScalar, EId, VId};
use std::sync::Arc;

pub const MAX_BOOLEAN_INSTRUCTIONS: usize = 1024;

#[derive(Clone, Copy)]
pub enum GraphBooleanOperand<'a> {
    Vertex(&'a str),
    /// A captured single-step relationship as an element: a scalar
    /// expression input (id(r)), a NULL test, or an edge equality.
    Edge(&'a str),
    Property {
        variable: &'a str,
        key: PropertyKeyId,
    },
    EdgeProperty {
        variable: &'a str,
        key: PropertyKeyId,
    },
    Literal(&'a CanonicalScalar),
    /// A stored value, including a List or Map. Preparation checks the full
    /// canonical size before copying; execution compares it through the same
    /// governed three-valued comparator as two stored properties.
    StoredLiteral(&'a CanonicalPropertyValue),
    /// Reuse an already admitted operand and its canonical encoding.
    CheckedLiteral(&'a ScalarPredicate),
}

#[derive(Clone, Copy)]
pub enum GraphBooleanOp<'a> {
    Compare {
        left: GraphBooleanOperand<'a>,
        comparison: IntegerComparison,
        right: GraphBooleanOperand<'a>,
    },
    IsNull {
        operand: GraphBooleanOperand<'a>,
        is_null: bool,
    },
    Truth(Option<bool>),
    /// A whole typed scalar program evaluated by the shared expression
    /// engine. Ordered inputs feed its value columns; the result must be a
    /// canonical Boolean or null to select rows.
    Expression {
        expression: &'a crate::GraphIntegerExpression,
        columns: &'a [GraphBooleanOperand<'a>],
    },
    And,
    Or,
    Xor,
    Not,
}

impl core::fmt::Debug for GraphBooleanOperand<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("GraphBooleanOperand([REDACTED])")
    }
}
impl core::fmt::Debug for GraphBooleanOp<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("GraphBooleanOp([REDACTED])")
    }
}

#[derive(Debug)]
pub enum GraphBooleanError {
    Empty,
    TooManyInstructions { limit: usize, observed: usize },
    TooManyPredicates { limit: usize, observed: usize },
    InvalidStack { instruction: usize },
    InvalidVariableName,
    InvalidElementComparison,
    InvalidExpressionColumn,
    Scalar(ScalarPredicateError),
    StoredLiteralTooLarge { limit: usize, observed: usize },
    StoredEncoding(CanonicalPropertyValueError),
}
impl core::fmt::Display for GraphBooleanError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Empty => f.write_str("Boolean expression requires an operand"),
            Self::TooManyInstructions { limit, observed } => write!(
                f,
                "Boolean expression has {observed} instructions, limit {limit}"
            ),
            Self::TooManyPredicates { limit, observed } => write!(
                f,
                "Boolean expression has {observed} predicates, limit {limit}"
            ),
            Self::InvalidStack { instruction } => {
                write!(f, "invalid Boolean stack at instruction {instruction}")
            }
            Self::InvalidVariableName => f.write_str("invalid Boolean variable name"),
            Self::InvalidElementComparison => {
                f.write_str("vertex and edge operands require equality or inequality of one kind")
            }
            Self::InvalidExpressionColumn => {
                f.write_str("Boolean expression references an unknown value column")
            }
            Self::Scalar(error) => core::fmt::Display::fmt(error, f),
            Self::StoredLiteralTooLarge { limit, observed } => write!(
                f,
                "stored predicate literal uses {observed} bytes, limit {limit}"
            ),
            Self::StoredEncoding(error) => {
                write!(f, "stored predicate encoding failed: {error}")
            }
        }
    }
}
impl core::error::Error for GraphBooleanError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Scalar(error) => Some(error),
            Self::StoredEncoding(error) => Some(error),
            _ => None,
        }
    }
}

/// Definition-owned immutable bytes, shared by binding and slot remapping.
/// Scalars keep ScalarPredicate and its existing transcript representation.
#[derive(PartialEq, Eq)]
struct StoredOperand {
    value: CanonicalPropertyValue,
    encoded: Box<[u8]>,
}

#[derive(Clone, PartialEq, Eq)]
enum Operand<S> {
    Vertex(S),
    Edge(S),
    Property { variable: S, key: PropertyKeyId },
    EdgeProperty { variable: S, key: PropertyKeyId },
    Literal(ScalarPredicate),
    StoredLiteral(Arc<StoredOperand>),
}
#[derive(Clone, PartialEq, Eq)]
enum Instruction<S> {
    Compare {
        left: Operand<S>,
        comparison: IntegerComparison,
        right: Operand<S>,
    },
    IsNull {
        operand: Operand<S>,
        is_null: bool,
    },
    Truth(Option<bool>),
    Expression {
        expression: crate::GraphIntegerExpression,
        columns: Vec<Operand<S>>,
    },
    And,
    Or,
    Xor,
    Not,
}

impl<S> Operand<S> {
    fn try_map<T, E>(
        &self,
        map: &mut impl FnMut(&S, bool) -> Result<T, E>,
    ) -> Result<Operand<T>, E> {
        Ok(match self {
            Self::Vertex(slot) => Operand::Vertex(map(slot, false)?),
            Self::Edge(slot) => Operand::Edge(map(slot, true)?),
            Self::Property { variable, key } => Operand::Property {
                variable: map(variable, false)?,
                key: *key,
            },
            Self::EdgeProperty { variable, key } => Operand::EdgeProperty {
                variable: map(variable, true)?,
                key: *key,
            },
            Self::Literal(value) => Operand::Literal(value.clone()),
            Self::StoredLiteral(value) => Operand::StoredLiteral(value.clone()),
        })
    }
}
impl<S> Instruction<S> {
    fn try_map<T, E>(
        &self,
        map: &mut impl FnMut(&S, bool) -> Result<T, E>,
    ) -> Result<Instruction<T>, E> {
        Ok(match self {
            Self::Compare {
                left,
                comparison,
                right,
            } => Instruction::Compare {
                left: left.try_map(map)?,
                comparison: *comparison,
                right: right.try_map(map)?,
            },
            Self::IsNull { operand, is_null } => Instruction::IsNull {
                operand: operand.try_map(map)?,
                is_null: *is_null,
            },
            Self::Expression {
                expression,
                columns,
            } => {
                let mut mapped = Vec::with_capacity(columns.len());
                for column in columns {
                    mapped.push(column.try_map(map)?);
                }
                Instruction::Expression {
                    expression: expression.clone(),
                    columns: mapped,
                }
            }
            Self::Truth(value) => Instruction::Truth(*value),
            Self::And => Instruction::And,
            Self::Or => Instruction::Or,
            Self::Xor => Instruction::Xor,
            Self::Not => Instruction::Not,
        })
    }
}

/// An immutable bounded postfix Boolean expression. Construct it once, then
/// attach it to a builder with filter_boolean. Literal encodings are checked
/// once and shared; binding names are replaced by slots during compilation.
#[derive(Clone, PartialEq, Eq)]
pub struct GraphBooleanExpression {
    program: Arc<[Instruction<String>]>,
    predicates: usize,
}
impl core::fmt::Debug for GraphBooleanExpression {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GraphBooleanExpression")
            .field("instructions", &self.program.len())
            .field("definition", &"[REDACTED]")
            .finish()
    }
}

fn name(value: &str) -> Result<String, GraphBooleanError> {
    let bytes = value.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_PATTERN_NAME_BYTES
        || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(GraphBooleanError::InvalidVariableName);
    }
    Ok(value.to_owned())
}
fn own(operand: GraphBooleanOperand<'_>) -> Result<Operand<String>, GraphBooleanError> {
    Ok(match operand {
        GraphBooleanOperand::Vertex(variable) => Operand::Vertex(name(variable)?),
        GraphBooleanOperand::Edge(variable) => Operand::Edge(name(variable)?),
        GraphBooleanOperand::Property { variable, key } => Operand::Property {
            variable: name(variable)?,
            key,
        },
        GraphBooleanOperand::EdgeProperty { variable, key } => Operand::EdgeProperty {
            variable: name(variable)?,
            key,
        },
        GraphBooleanOperand::CheckedLiteral(value) => {
            Operand::Literal(value.with_comparison(IntegerComparison::Equal))
        }
        GraphBooleanOperand::StoredLiteral(value) => {
            if let Some(value) = value.as_scalar() {
                return own(GraphBooleanOperand::Literal(value));
            }
            let observed = value
                .canonical_encoded_len()
                .map_err(GraphBooleanError::StoredEncoding)?;
            if observed > super::MAX_SCALAR_PREDICATE_BYTES {
                return Err(GraphBooleanError::StoredLiteralTooLarge {
                    limit: super::MAX_SCALAR_PREDICATE_BYTES,
                    observed,
                });
            }
            let encoded = value.encode().map_err(GraphBooleanError::StoredEncoding)?;
            Operand::StoredLiteral(Arc::new(StoredOperand {
                value: value.clone(),
                encoded: encoded.into_boxed_slice(),
            }))
        }
        GraphBooleanOperand::Literal(value) => {
            // Check variable payload BEFORE cloning it. ScalarPredicate then
            // checks the complete canonical encoding, including fixed headers.
            let bytes = match value {
                CanonicalScalar::Bytes(value) => value.as_slice().len(),
                CanonicalScalar::Text(value) => value
                    .len()
                    .saturating_add(value.canonical_sort_key().map_or(0, <[u8]>::len)),
                CanonicalScalar::Timestamp(value) => {
                    value.zone().map_or(0, |zone| zone.identifier().len())
                }
                _ => 0,
            };
            if bytes > super::MAX_SCALAR_PREDICATE_BYTES {
                return Err(GraphBooleanError::Scalar(
                    ScalarPredicateError::LiteralTooLarge {
                        limit: super::MAX_SCALAR_PREDICATE_BYTES,
                        observed: bytes,
                    },
                ));
            }
            Operand::Literal(
                ScalarPredicate::new(value.clone(), IntegerComparison::Equal)
                    .map_err(GraphBooleanError::Scalar)?,
            )
        }
    })
}

impl GraphBooleanExpression {
    pub fn prepare(instructions: &[GraphBooleanOp<'_>]) -> Result<Self, GraphBooleanError> {
        if instructions.is_empty() {
            return Err(GraphBooleanError::Empty);
        }
        if instructions.len() > MAX_BOOLEAN_INSTRUCTIONS {
            return Err(GraphBooleanError::TooManyInstructions {
                limit: MAX_BOOLEAN_INSTRUCTIONS,
                observed: instructions.len(),
            });
        }
        let mut depth = 0_usize;
        let mut predicates = 0_usize;
        // Validate the complete stack and limits before owning any operand.
        for (at, instruction) in instructions.iter().enumerate() {
            match instruction {
                GraphBooleanOp::And | GraphBooleanOp::Or | GraphBooleanOp::Xor if depth >= 2 => {
                    depth -= 1;
                }
                GraphBooleanOp::Not if depth >= 1 => {}
                GraphBooleanOp::Compare { .. }
                | GraphBooleanOp::IsNull { .. }
                | GraphBooleanOp::Truth(_)
                | GraphBooleanOp::Expression { .. } => {
                    depth += 1;
                    predicates += 1;
                    if predicates > MAX_PATTERN_PREDICATES {
                        return Err(GraphBooleanError::TooManyPredicates {
                            limit: MAX_PATTERN_PREDICATES,
                            observed: predicates,
                        });
                    }
                }
                _ => return Err(GraphBooleanError::InvalidStack { instruction: at }),
            }
        }
        if depth != 1 {
            return Err(GraphBooleanError::InvalidStack {
                instruction: instructions.len(),
            });
        }
        let mut program = Vec::new();
        for instruction in instructions {
            program.push(match *instruction {
                GraphBooleanOp::Compare {
                    left,
                    comparison,
                    right,
                } => {
                    // An element compares only for (in)equality. Against a
                    // value of another kind it is unequal (fgdb-v6ku6).
                    let element = |operand: &GraphBooleanOperand<'_>| {
                        matches!(
                            operand,
                            GraphBooleanOperand::Vertex(_) | GraphBooleanOperand::Edge(_)
                        )
                    };
                    if (element(&left) || element(&right))
                        && !matches!(
                            comparison,
                            IntegerComparison::Equal | IntegerComparison::NotEqual
                        )
                    {
                        return Err(GraphBooleanError::InvalidElementComparison);
                    }
                    Instruction::Compare {
                        left: own(left)?,
                        comparison,
                        right: own(right)?,
                    }
                }
                GraphBooleanOp::IsNull { operand, is_null } => Instruction::IsNull {
                    operand: own(operand)?,
                    is_null,
                },
                GraphBooleanOp::Expression {
                    expression,
                    columns,
                } => {
                    if expression
                        .referenced_columns()
                        .any(|column| column >= columns.len())
                    {
                        return Err(GraphBooleanError::InvalidExpressionColumn);
                    }
                    let mut mapped = Vec::with_capacity(columns.len());
                    for column in columns {
                        mapped.push(own(*column)?);
                    }
                    Instruction::Expression {
                        expression: expression.clone(),
                        columns: mapped,
                    }
                }
                GraphBooleanOp::Truth(value) => Instruction::Truth(value),
                GraphBooleanOp::And => Instruction::And,
                GraphBooleanOp::Or => Instruction::Or,
                GraphBooleanOp::Xor => Instruction::Xor,
                GraphBooleanOp::Not => Instruction::Not,
            });
        }
        Ok(Self {
            program: program.into(),
            predicates,
        })
    }
    #[must_use]
    pub fn predicate_count(&self) -> usize {
        self.predicates
    }

    pub(crate) fn bind(
        &self,
        mut binding: impl FnMut(&str) -> Result<usize, PatternBuildError>,
        mut capture: impl FnMut(&str) -> Result<usize, PatternBuildError>,
    ) -> Result<BoundBooleanExpression, PatternBuildError> {
        let program = self
            .program
            .iter()
            .map(|instruction| {
                instruction.try_map(&mut |name: &String, edge| {
                    if edge { capture(name) } else { binding(name) }
                        .map(|slot| BindingSlot(slot as u32))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(BoundBooleanExpression {
            program: program.into(),
        })
    }

    /// Whether any operand reads a captured relationship, its identity or a
    /// property. Such a program needs the element executor, which supplies
    /// the captured paths, never a vertex-only one.
    #[must_use]
    #[allow(dead_code)]
    pub(crate) fn contains_captured_edge(&self) -> bool {
        fn operand<S>(operand: &Operand<S>) -> bool {
            matches!(operand, Operand::Edge(_) | Operand::EdgeProperty { .. })
        }
        self.program.iter().any(|instruction| match instruction {
            Instruction::Compare { left, right, .. } => operand(left) || operand(right),
            Instruction::IsNull {
                operand: checked, ..
            } => operand(checked),
            Instruction::Expression { columns, .. } => columns.iter().any(operand),
            Instruction::Truth(_)
            | Instruction::And
            | Instruction::Or
            | Instruction::Xor
            | Instruction::Not => false,
        })
    }
}

/// Compiler-owned slot program. There is no public unchecked constructor.
#[derive(Clone, PartialEq, Eq)]
pub struct BoundBooleanExpression {
    program: Arc<[Instruction<BindingSlot>]>,
}
impl core::fmt::Debug for BoundBooleanExpression {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BoundBooleanExpression")
            .field("instructions", &self.program.len())
            .field("definition", &"[REDACTED]")
            .finish()
    }
}

impl BoundBooleanExpression {
    /// A necessary scalar IN-list conjunct on the single root vertex.
    /// Literal IN lists also lower to ORs of equality comparisons. AND keeps
    /// either necessary bound; OR keeps one only when both sides require the
    /// same property. NOT discards its bound. Arithmetic, computed members,
    /// another vertex, and captured relationships decline the access path.
    /// Scalar-expression membership requires a source proof that this property's
    /// histories contain no stored collections: loading an oversized collection
    /// could otherwise raise before membership rejects it. The original Boolean
    /// program still evaluates every resolved row, with its ordinary three-valued
    /// NULL and mixed-domain semantics.
    #[must_use]
    pub fn literal_membership_conjunct(
        &self,
    ) -> Option<(
        PropertyKeyId,
        impl Iterator<Item = std::borrow::Cow<'_, CanonicalScalar>>,
    )> {
        let local = |operand: &Operand<BindingSlot>| match operand {
            Operand::Vertex(variable) | Operand::Property { variable, .. } => {
                variable.ordinal() == 0
            }
            Operand::Literal(_) => true,
            Operand::StoredLiteral(_) | Operand::Edge(_) | Operand::EdgeProperty { .. } => false,
        };
        fn member(
            instruction: &Instruction<BindingSlot>,
        ) -> Option<(PropertyKeyId, &CanonicalScalar)> {
            match instruction {
                Instruction::Compare {
                    left: Operand::Property { variable, key },
                    comparison: IntegerComparison::Equal,
                    right: Operand::Literal(value),
                }
                | Instruction::Compare {
                    left: Operand::Literal(value),
                    comparison: IntegerComparison::Equal,
                    right: Operand::Property { variable, key },
                } if variable.ordinal() == 0 => Some((*key, value.value())),
                _ => None,
            }
        }
        let mut stack = [None; MAX_PATTERN_PREDICATES];
        let mut depth = 0;
        let mut expression_key = None;
        for instruction in self.program.iter() {
            let bound = match instruction {
                Instruction::Expression {
                    expression,
                    columns,
                } => {
                    if columns.len() != 1 || !columns.iter().all(&local) {
                        return None;
                    }
                    let (column, _) = expression.scalar_membership_literals()?;
                    let Operand::Property { variable, key } = columns.get(column)? else {
                        return None;
                    };
                    if variable.ordinal() != 0 {
                        return None;
                    }
                    if expression_key.is_some_and(|previous| previous != *key) {
                        return None;
                    }
                    expression_key = Some(*key);
                    Some(*key)
                }
                Instruction::Compare { left, right, .. }
                    if local(left)
                        && local(right)
                        && (matches!(left, Operand::Literal(_))
                            || matches!(right, Operand::Literal(_))) =>
                {
                    member(instruction).map(|(key, _)| key)
                }
                Instruction::IsNull { operand, .. } if local(operand) => None,
                Instruction::Truth(_) => None,
                Instruction::And | Instruction::Or => {
                    let right = stack[depth - 1];
                    depth -= 1;
                    let left = &mut stack[depth - 1];
                    *left = if matches!(instruction, Instruction::And) {
                        (*left).or(right)
                    } else {
                        (*left).filter(|key| Some(*key) == right)
                    };
                    continue;
                }
                Instruction::Not => {
                    stack[depth - 1] = None;
                    continue;
                }
                _ => return None,
            };
            stack[depth] = bound;
            depth += 1;
        }
        debug_assert_eq!(depth, 1);
        // The native empty literal-list lowering preserves the property read
        // as `(property IS NULL AND FALSE)`. It has no matching posting.
        let empty_key = match self.program.as_ref() {
            [
                Instruction::IsNull {
                    operand: Operand::Property { variable, key },
                    ..
                },
                Instruction::Truth(Some(false)),
                Instruction::And,
            ] if variable.ordinal() == 0 => Some(*key),
            _ => None,
        };
        let key = stack[0].or(empty_key)?;
        if expression_key.is_some_and(|property| property != key) {
            return None;
        }
        Some((
            key,
            self.program.iter().flat_map(move |instruction| {
                let scalar = member(instruction)
                    .filter(|(property, _)| *property == key)
                    .map(|(_, value)| std::borrow::Cow::Borrowed(value));
                let literals = match instruction {
                    Instruction::Expression {
                        expression,
                        columns,
                    } => expression
                        .scalar_membership_literals()
                        .and_then(|(column, values)| {
                            matches!(
                                columns.get(column),
                                Some(Operand::Property { key: property, .. }) if *property == key
                            )
                            .then_some(values)
                        }),
                    _ => None,
                };
                scalar.into_iter().chain(literals.into_iter().flatten())
            }),
        ))
    }

    /// A direct STARTS WITH conjunct over one vertex slot. The original
    /// expression must still be evaluated on the resolved visible rows.
    /// OR, NOT, nested scalar programs and captured-edge operands are not
    /// eligible. This exposes semantic facts, never unchecked bytecode.
    #[must_use]
    pub fn starts_with_conjunct(&self) -> Option<(PropertyKeyId, &str)> {
        let local = |operand: &Operand<BindingSlot>| match operand {
            Operand::Vertex(variable) | Operand::Property { variable, .. } => {
                variable.ordinal() == 0
            }
            Operand::Literal(_) | Operand::StoredLiteral(_) => true,
            Operand::Edge(_) | Operand::EdgeProperty { .. } => false,
        };
        let mut selected = None;
        for instruction in self.program.iter() {
            match instruction {
                Instruction::Expression {
                    expression,
                    columns,
                } => {
                    if !columns.iter().all(&local) {
                        return None;
                    }
                    let (column, prefix) = expression.starts_with_literal()?;
                    let Operand::Property { variable, key } = columns.get(column)? else {
                        return None;
                    };
                    if variable.ordinal() != 0 {
                        return None;
                    }
                    if let Some((chosen, _)) = selected {
                        if chosen != *key {
                            return None;
                        }
                    } else {
                        selected = Some((*key, prefix));
                    }
                }
                Instruction::Compare { left, right, .. } if local(left) && local(right) => {}
                Instruction::IsNull { operand, .. } if local(operand) => {}
                Instruction::Truth(_) | Instruction::And => {}
                _ => return None,
            }
        }
        selected
    }
    /// Whether any already-bound operand reads a captured relationship, its
    /// identity or a property.
    #[must_use]
    pub(crate) fn contains_captured_edge(&self) -> bool {
        fn operand<S>(operand: &Operand<S>) -> bool {
            matches!(operand, Operand::Edge(_) | Operand::EdgeProperty { .. })
        }
        self.program.iter().any(|instruction| match instruction {
            Instruction::Compare { left, right, .. } => operand(left) || operand(right),
            Instruction::IsNull {
                operand: checked, ..
            } => operand(checked),
            Instruction::Expression { columns, .. } => columns.iter().any(operand),
            Instruction::Truth(_)
            | Instruction::And
            | Instruction::Or
            | Instruction::Xor
            | Instruction::Not => false,
        })
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Truth {
    False,
    Unknown,
    True,
}
impl Truth {
    fn from(value: Option<bool>) -> Self {
        match value {
            Some(false) => Self::False,
            None => Self::Unknown,
            Some(true) => Self::True,
        }
    }
    fn not(self) -> Self {
        match self {
            Self::False => Self::True,
            Self::True => Self::False,
            Self::Unknown => Self::Unknown,
        }
    }
    fn and(self, other: Self) -> Self {
        if self == Self::False || other == Self::False {
            Self::False
        } else if self == Self::Unknown || other == Self::Unknown {
            Self::Unknown
        } else {
            Self::True
        }
    }
    fn xor(self, other: Self) -> Self {
        match self {
            Self::False => other,
            Self::True => other.not(),
            Self::Unknown => Self::Unknown,
        }
    }
    fn or(self, other: Self) -> Self {
        if self == Self::True || other == Self::True {
            Self::True
        } else if self == Self::Unknown || other == Self::Unknown {
            Self::Unknown
        } else {
            Self::False
        }
    }
}

enum Value<'a> {
    Scalar(Option<&'a CanonicalScalar>),
    /// A stored List or Map property (fgdb-k3nub): present, never NULL.
    Stored(&'a CanonicalPropertyValue),
    Vertex(Option<VId>),
    Edge(Option<EId>),
}
impl<'a> Value<'a> {
    fn property(value: Option<&'a CanonicalPropertyValue>) -> Self {
        match value {
            None => Self::Scalar(None),
            Some(CanonicalPropertyValue::Scalar(scalar)) => Self::Scalar(Some(scalar)),
            Some(value) => Self::Stored(value),
        }
    }
    fn is_null(&self) -> bool {
        match self {
            Self::Vertex(value) => value.is_none(),
            Self::Edge(value) => value.is_none(),
            Self::Scalar(value) => value.is_none_or(|v| matches!(v, CanonicalScalar::Null)),
            Self::Stored(_) => false,
        }
    }
}
fn resolve<'source: 'borrow, 'borrow, E>(
    operand: &'borrow Operand<BindingSlot>,
    bindings: &[Option<VId>],
    edges: EdgeFrame<'_>,
    property: &mut impl FnMut(VId, PropertyKeyId) -> Result<Option<&'source CanonicalPropertyValue>, E>,
    edge_property: &mut impl FnMut(
        EId,
        PropertyKeyId,
    ) -> Result<Option<&'source CanonicalPropertyValue>, E>,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<Value<'borrow>, E> {
    control(GlaExecutionEvent::Work)?;
    Ok(match operand {
        Operand::Vertex(slot) => {
            Value::Vertex(bindings.get(slot.ordinal() as usize).copied().flatten())
        }
        Operand::Property { variable, key } => Value::property(
            match bindings.get(variable.ordinal() as usize).copied().flatten() {
                Some(vertex) => property(vertex, *key)?,
                None => None,
            },
        ),
        Operand::Edge(slot) => Value::Edge(edges.identity(*slot, control)?),
        Operand::EdgeProperty { variable, key } => {
            Value::property(match edges.identity(*variable, control)? {
                Some(edge) => edge_property(edge, *key)?,
                None => None,
            })
        }
        Operand::Literal(value) => Value::Scalar(Some(value.value())),
        Operand::StoredLiteral(value) => Value::property(Some(&value.value)),
    })
}
/// The one relationship of a captured single-step path, or None for a NULL
/// capture (an OPTIONAL MATCH miss).
fn captured_edge(paths: &[Option<super::GraphPath>], slot: BindingSlot) -> Option<EId> {
    let path = paths.get(slot.ordinal() as usize)?.as_ref()?;
    let [(edge, _)] = path.steps() else {
        unreachable!("edge captures contain exactly one relationship")
    };
    Some(*edge)
}

/// Only identity lookup varies between snapshot paths and borrowed maintained
/// occurrences. Both sources run the same Boolean/scalar instruction loop.
#[derive(Clone, Copy)]
enum EdgeFrame<'a> {
    Paths(&'a [Option<super::GraphPath>]),
    Captures(&'a [(u32, Option<EId>)]),
}

impl EdgeFrame<'_> {
    fn identity<E>(
        self,
        slot: BindingSlot,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<Option<EId>, E> {
        match self {
            Self::Paths(paths) => Ok(captured_edge(paths, slot)),
            Self::Captures(captures) => {
                Ok(capture_binding(captures, slot.ordinal(), control)?.flatten())
            }
        }
    }
}

fn capture_binding<E>(
    captures: &[(u32, Option<EId>)],
    requested: u32,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<Option<Option<EId>>, E> {
    for &(capture, identity) in captures {
        control(GlaExecutionEvent::Work)?;
        if capture == requested {
            return Ok(Some(identity));
        }
    }
    Ok(None)
}
fn compare<E: From<crate::GraphIntegerError>>(
    left: &Value<'_>,
    right: &Value<'_>,
    comparison: IntegerComparison,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<Truth, E> {
    if left.is_null() || right.is_null() {
        return Ok(Truth::Unknown);
    }
    let element = |equal: bool| {
        Truth::from(Some(if comparison == IntegerComparison::Equal {
            equal
        } else {
            !equal
        }))
    };
    Ok(match (left, right) {
        (Value::Vertex(Some(left)), Value::Vertex(Some(right))) => element(left == right),
        (Value::Edge(Some(left)), Value::Edge(Some(right))) => element(left == right),
        (Value::Scalar(Some(left)), Value::Scalar(Some(right))) => {
            Truth::from(comparison.evaluate_scalar_pair(Some(*left), Some(*right)))
        }
        // Two stored collections compare as composite values do: element by
        // element, three-valued (fgdb-9cawv, fgdb-k3nub). Against a scalar, a
        // vertex or an edge, a collection is of another domain, as any other
        // pair of unrelated kinds is: unequal, and unordered (fgdb-v6ku6).
        (Value::Stored(left), Value::Stored(right)) => Truth::from(
            crate::algebra_exec::compare_stored(comparison, left, right, control)?,
        ),
        _ => Truth::from(comparison.across_domains()),
    })
}

impl BoundBooleanExpression {
    pub(crate) fn remap(&self, mut map: impl FnMut(BindingSlot) -> BindingSlot) -> Self {
        self.remap_elements(&mut map, |capture| capture)
    }

    pub(crate) fn remap_elements(
        &self,
        mut map: impl FnMut(BindingSlot) -> BindingSlot,
        mut capture: impl FnMut(u32) -> u32,
    ) -> Self {
        let program = self
            .program
            .iter()
            .map(|instruction| {
                let result: Result<_, core::convert::Infallible> =
                    instruction.try_map(&mut |slot, edge| {
                        Ok(if edge {
                            BindingSlot(capture(slot.ordinal()))
                        } else {
                            map(*slot)
                        })
                    });
                match result {
                    Ok(value) => value,
                    Err(never) => match never {},
                }
            })
            .collect::<Vec<_>>();
        Self {
            program: program.into(),
        }
    }

    pub(crate) fn try_remap_elements(
        &self,
        mut map: impl FnMut(BindingSlot) -> Option<BindingSlot>,
        mut capture: impl FnMut(u32) -> Option<u32>,
    ) -> Option<Self> {
        let mut program = Vec::with_capacity(self.program.len());
        for instruction in self.program.iter() {
            program.push(
                instruction
                    .try_map(&mut |slot, edge| {
                        if edge {
                            capture(slot.ordinal()).map(BindingSlot).ok_or(())
                        } else {
                            map(*slot).ok_or(())
                        }
                    })
                    .ok()?,
            );
        }
        Some(Self {
            program: program.into(),
        })
    }

    /// Versioned, value-independent transcript of the compiled boolean
    /// template. Resolved binding slots, property keys, comparisons and
    /// literal constants are encoded; no database values, statement text or
    /// diagnostic offsets appear. The certificate layer hashes this with its
    /// own domain prefix, so the encoding here needs no extra framing.
    #[must_use]
    pub(crate) fn template_bytes(&self) -> Vec<u8> {
        let mut bytes = b"fgdb:gql:boolean-template:v1\0".to_vec();
        self.append_transcript(&mut bytes);
        bytes
    }

    pub(crate) fn evaluate<'a, E: From<crate::GraphIntegerError>>(
        &self,
        bindings: &[Option<VId>],
        property: &mut impl FnMut(VId, PropertyKeyId) -> Result<Option<&'a CanonicalPropertyValue>, E>,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<bool, E> {
        self.evaluate_elements(
            bindings,
            &[],
            property,
            &mut |_, _| {
                Err(crate::GraphIntegerError {
                    instruction: 0,
                    kind: crate::GraphIntegerErrorKind::ElementSourceRequired,
                }
                .into())
            },
            control,
        )
    }

    pub(crate) fn evaluate_elements<'a, E: From<crate::GraphIntegerError>>(
        &self,
        bindings: &[Option<VId>],
        paths: &[Option<super::GraphPath>],
        property: &mut impl FnMut(VId, PropertyKeyId) -> Result<Option<&'a CanonicalPropertyValue>, E>,
        edge_property: &mut impl FnMut(
            EId,
            PropertyKeyId,
        ) -> Result<Option<&'a CanonicalPropertyValue>, E>,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<bool, E> {
        self.evaluate_frame(
            bindings,
            EdgeFrame::Paths(paths),
            property,
            edge_property,
            control,
        )
    }

    fn evaluate_frame<'a, E: From<crate::GraphIntegerError>>(
        &self,
        bindings: &[Option<VId>],
        edges: EdgeFrame<'_>,
        property: &mut impl FnMut(VId, PropertyKeyId) -> Result<Option<&'a CanonicalPropertyValue>, E>,
        edge_property: &mut impl FnMut(
            EId,
            PropertyKeyId,
        ) -> Result<Option<&'a CanonicalPropertyValue>, E>,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<bool, E> {
        let mut stack = [Truth::Unknown; MAX_PATTERN_PREDICATES];
        let mut depth = 0_usize;
        for instruction in self.program.iter() {
            control(GlaExecutionEvent::Work)?;
            let value = match instruction {
                Instruction::Compare {
                    left,
                    comparison,
                    right,
                } => {
                    let left = resolve(left, bindings, edges, property, edge_property, control)?;
                    let right = resolve(right, bindings, edges, property, edge_property, control)?;
                    for value in [&left, &right] {
                        if let Value::Scalar(Some(value)) = value {
                            crate::algebra_exec::charge_payload(value, control)?;
                        }
                    }
                    compare(&left, &right, *comparison, control)?
                }
                Instruction::IsNull { operand, is_null } => Truth::from(Some(
                    resolve(operand, bindings, edges, property, edge_property, control)?.is_null()
                        == *is_null,
                )),
                Instruction::Expression {
                    expression,
                    columns,
                } => {
                    for _ in columns {
                        control(GlaExecutionEvent::ScratchEntry)?;
                    }
                    let mut values = Vec::with_capacity(columns.len());
                    let mut collection = false;
                    for column in columns {
                        let value = match resolve(
                            column,
                            bindings,
                            edges,
                            property,
                            edge_property,
                            control,
                        )? {
                            Value::Vertex(Some(vertex)) => GraphValue::Vertex(vertex),
                            Value::Edge(Some(edge)) => GraphValue::Edge(edge),
                            Value::Scalar(Some(value)) => {
                                // This operand is owned by the scalar VM, so
                                // every payload quantum must be admitted for
                                // allocation as well as comparison work before
                                // cloning text, bytes or a timestamp zone.
                                crate::algebra_exec::charge_payload(value, &mut |event| {
                                    control(event)?;
                                    control(GlaExecutionEvent::ScratchEntry)
                                })?;
                                GraphValue::Scalar(value.clone())
                            }
                            // The scalar VM reads a stored collection as the
                            // List or Map it is (size(), IN, indexing).
                            Value::Stored(value) => {
                                collection = true;
                                GraphValue::admit_property_value(value, control)?
                            }
                            Value::Vertex(None) | Value::Edge(None) | Value::Scalar(None) => {
                                GraphValue::Scalar(CanonicalScalar::Null)
                            }
                        };
                        values.push(value);
                    }
                    // An arithmetic data exception (division by zero,
                    // overflow) raises, as it does in every other family. A
                    // value that does not fit its operator (a mixed-type
                    // property), NULL, or a non-Boolean result is UNKNOWN.
                    match expression.evaluate_value_with_control(&values, control) {
                        Ok(GraphValue::Scalar(CanonicalScalar::Bool(value))) => {
                            Truth::from(Some(value))
                        }
                        Err(GraphIntegerEvaluationError::Value(error))
                            if error.kind.is_arithmetic_exception() =>
                        {
                            return Err(E::from(error));
                        }
                        // Unsupported collection operations still raise, as
                        // the same expression in RETURN does. SIZE accepts a
                        // List, but a Map has no SIZE and CHAR_LENGTH remains
                        // text-only. UNKNOWN must never hide those refusals.
                        Err(GraphIntegerEvaluationError::Value(error))
                            if collection
                                && matches!(
                                    error.kind,
                                    crate::GraphIntegerErrorKind::NonScalar
                                        | crate::GraphIntegerErrorKind::NonText
                                ) =>
                        {
                            return Err(E::from(error));
                        }
                        Ok(_) | Err(GraphIntegerEvaluationError::Value(_)) => Truth::Unknown,
                        Err(GraphIntegerEvaluationError::Control(error)) => return Err(error),
                    }
                }
                Instruction::Truth(value) => Truth::from(*value),
                Instruction::Not => {
                    stack[depth - 1] = stack[depth - 1].not();
                    continue;
                }
                Instruction::And | Instruction::Or | Instruction::Xor => {
                    let right = stack[depth - 1];
                    depth -= 1;
                    let left = stack[depth - 1];
                    stack[depth - 1] = match instruction {
                        Instruction::And => left.and(right),
                        Instruction::Or => left.or(right),
                        _ => left.xor(right),
                    };
                    continue;
                }
            };
            stack[depth] = value;
            depth += 1;
        }
        debug_assert_eq!(depth, 1);
        Ok(stack[0] == Truth::True)
    }

    pub(crate) fn append_transcript(&self, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(&(self.program.len() as u64).to_be_bytes());
        for instruction in self.program.iter() {
            match instruction {
                Instruction::Compare {
                    left,
                    comparison,
                    right,
                } => {
                    bytes.push(0);
                    append_operand(left, bytes);
                    bytes.push(comparison.tag());
                    append_operand(right, bytes);
                }
                Instruction::IsNull { operand, is_null } => {
                    bytes.push(1);
                    append_operand(operand, bytes);
                    bytes.push(u8::from(*is_null));
                }
                Instruction::Truth(value) => {
                    bytes.push(2);
                    bytes.push(match value {
                        None => 0,
                        Some(false) => 1,
                        Some(true) => 2,
                    });
                }
                Instruction::And => bytes.push(3),
                Instruction::Or => bytes.push(4),
                Instruction::Not => bytes.push(5),
                Instruction::Xor => bytes.push(7),
                Instruction::Expression {
                    expression,
                    columns,
                } => {
                    bytes.push(6);
                    let encoded = expression.canonical_bytes();
                    bytes.extend_from_slice(&(encoded.len() as u64).to_be_bytes());
                    bytes.extend_from_slice(&encoded);
                    bytes.extend_from_slice(&(columns.len() as u64).to_be_bytes());
                    for column in columns {
                        append_operand(column, bytes);
                    }
                }
            }
        }
    }
}
fn append_operand(operand: &Operand<BindingSlot>, bytes: &mut Vec<u8>) {
    match operand {
        Operand::Vertex(slot) => {
            bytes.push(0);
            bytes.extend_from_slice(&slot.ordinal().to_be_bytes());
        }
        Operand::Edge(slot) => {
            bytes.push(4);
            bytes.extend_from_slice(&slot.ordinal().to_be_bytes());
        }
        Operand::Property { variable, key } => {
            bytes.push(1);
            bytes.extend_from_slice(&variable.ordinal().to_be_bytes());
            bytes.extend_from_slice(&key.0.to_be_bytes());
        }
        Operand::EdgeProperty { variable, key } => {
            bytes.push(3);
            bytes.extend_from_slice(&variable.ordinal().to_be_bytes());
            bytes.extend_from_slice(&key.0.to_be_bytes());
        }
        Operand::Literal(value) => {
            bytes.push(2);
            let encoded = value.canonical_value_bytes();
            bytes.extend_from_slice(&(encoded.len() as u64).to_be_bytes());
            bytes.extend_from_slice(encoded);
        }
        Operand::StoredLiteral(value) => {
            bytes.push(5);
            bytes.extend_from_slice(&(value.encoded.len() as u64).to_be_bytes());
            bytes.extend_from_slice(&value.encoded);
        }
    }
}

impl BoundBooleanExpression {
    // Borrow all eager input operands, including scalar-program columns that
    // are not ultimately selected by CASE/COALESCE. No payload is cloned.
    fn operands(&self) -> impl Iterator<Item = &Operand<BindingSlot>> {
        self.program.iter().flat_map(|instruction| {
            let (pair, columns): ([Option<&Operand<BindingSlot>>; 2], &[Operand<BindingSlot>]) =
                match instruction {
                    Instruction::Compare { left, right, .. } => ([Some(left), Some(right)], &[]),
                    Instruction::IsNull { operand, .. } => ([Some(operand), None], &[]),
                    Instruction::Expression { columns, .. } => ([None, None], columns),
                    Instruction::Truth(_)
                    | Instruction::And
                    | Instruction::Or
                    | Instruction::Xor
                    | Instruction::Not => ([None, None], &[]),
                };
            pair.into_iter().flatten().chain(columns)
        })
    }

    /// Whether a vertex-only binding frame can evaluate this entire program.
    /// Captured-edge operands are not vertex slots and are never interpreted
    /// as missing properties. Nullable entries inside the frame are legal.
    #[must_use]
    pub fn supports_vertex_bindings(&self, width: usize) -> bool {
        self.supports_element_bindings(width, |_| false)
    }

    /// Whether a vertex frame and its proved single-edge captures cover every
    /// operand. Capture IDs occupy their own domain, never vertex slot space.
    #[must_use]
    pub fn supports_element_bindings(
        &self,
        width: usize,
        mut capture: impl FnMut(u32) -> bool,
    ) -> bool {
        self.operands().all(|operand| match operand {
            Operand::Vertex(slot) | Operand::Property { variable: slot, .. } => {
                (slot.ordinal() as usize) < width
            }
            Operand::Literal(_) | Operand::StoredLiteral(_) => true,
            Operand::Edge(slot) | Operand::EdgeProperty { variable: slot, .. } => {
                capture(slot.ordinal())
            }
        })
    }

    /// Every vertex-property read in program order, including repeated keys
    /// and eager scalar inputs. Incremental consumers must retain/invalidate
    /// these even when the property is absent from the result projection or
    /// another Boolean leaf currently determines the answer. This iterator
    /// allocates nothing and exposes neither literals nor private bytecode.
    pub fn referenced_vertex_properties(
        &self,
    ) -> impl Iterator<Item = (BindingSlot, PropertyKeyId)> + '_ {
        self.operands().filter_map(|operand| match operand {
            Operand::Property { variable, key } => Some((*variable, *key)),
            _ => None,
        })
    }

    /// Captured-edge properties are a separate domain from vertex properties,
    /// including eager scalar inputs that do not determine the final truth.
    pub fn referenced_edge_properties(
        &self,
    ) -> impl Iterator<Item = (BindingSlot, PropertyKeyId)> + '_ {
        self.operands().filter_map(|operand| match operand {
            Operand::EdgeProperty { variable, key } => Some((*variable, *key)),
            Operand::Vertex(_)
            | Operand::Edge(_)
            | Operand::Property { .. }
            | Operand::Literal(_)
            | Operand::StoredLiteral(_) => None,
        })
    }

    /// Every captured relationship read, including identity comparisons and
    /// eager scalar inputs. Repetitions are intentional; this borrows the
    /// program and allocates nothing. Callers may retain one entry per ID.
    pub fn referenced_edge_captures(&self) -> impl Iterator<Item = u32> + '_ {
        self.operands().filter_map(|operand| match operand {
            Operand::Edge(slot) | Operand::EdgeProperty { variable: slot, .. } => {
                Some(slot.ordinal())
            }
            _ => None,
        })
    }

    /// Evaluate a borrowed vertex/relationship occurrence through snapshot
    /// GLA's Boolean/scalar engine. Captures contain unique explicit IDs;
    /// `(id, None)` is a legal NULL extension, while an absent or duplicate ID
    /// refuses the frame with None. Vertex slots have the same distinction:
    /// an in-frame None is NULL, an out-of-frame slot is a profile refusal.
    ///
    /// Admission, capture searches and execution are all checkpointed. Every
    /// eager operand retains its ordinary source and arithmetic error behavior,
    /// including operands after true OR/false AND. No graph scan or GraphPath
    /// allocation occurs, and neither the definition nor the frame is mutated.
    pub fn evaluate_element_binding<'a, E: From<crate::GraphIntegerError>>(
        &self,
        bindings: &[Option<VId>],
        captures: &[(u32, Option<EId>)],
        property: &mut impl FnMut(VId, PropertyKeyId) -> Result<Option<&'a CanonicalPropertyValue>, E>,
        edge_property: &mut impl FnMut(
            EId,
            PropertyKeyId,
        ) -> Result<Option<&'a CanonicalPropertyValue>, E>,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<Option<bool>, E> {
        control(GlaExecutionEvent::Work)?;
        for (at, &(capture, _)) in captures.iter().enumerate() {
            control(GlaExecutionEvent::Work)?;
            for &(previous, _) in &captures[..at] {
                control(GlaExecutionEvent::Work)?;
                if previous == capture {
                    return Ok(None);
                }
            }
        }
        for operand in self.operands() {
            control(GlaExecutionEvent::Work)?;
            let supported = match operand {
                Operand::Vertex(slot) | Operand::Property { variable: slot, .. } => {
                    (slot.ordinal() as usize) < bindings.len()
                }
                Operand::Edge(slot) | Operand::EdgeProperty { variable: slot, .. } => {
                    capture_binding(captures, slot.ordinal(), control)?.is_some()
                }
                Operand::Literal(_) | Operand::StoredLiteral(_) => true,
            };
            if !supported {
                return Ok(None);
            }
        }
        self.evaluate_frame(
            bindings,
            EdgeFrame::Captures(captures),
            property,
            edge_property,
            control,
        )
        .map(Some)
    }

    /// Evaluate a complete caller-owned vertex frame through the SAME engine
    /// as snapshot GLA. Some(true) means WHERE accepts; Some(false) includes
    /// SQL FALSE and UNKNOWN. None is a profile refusal (captured-edge input
    /// or an out-of-frame slot), never SQL NULL. A present None binding is a
    /// legitimate null extension and is distinguished from a missing slot.
    ///
    /// Admission and execution are checkpointed. All source/control errors
    /// propagate, including reads after true OR/false AND. The definition and
    /// caller's retained state are never mutated. No source scan is performed.
    pub fn evaluate_vertex_binding<'a, E: From<crate::GraphIntegerError>>(
        &self,
        bindings: &[Option<VId>],
        property: &mut impl FnMut(VId, PropertyKeyId) -> Result<Option<&'a CanonicalPropertyValue>, E>,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<Option<bool>, E> {
        control(GlaExecutionEvent::Work)?;
        for operand in self.operands() {
            control(GlaExecutionEvent::Work)?;
            let supported = match operand {
                Operand::Vertex(slot) | Operand::Property { variable: slot, .. } => {
                    (slot.ordinal() as usize) < bindings.len()
                }
                Operand::Literal(_) | Operand::StoredLiteral(_) => true,
                Operand::Edge(_) | Operand::EdgeProperty { .. } => false,
            };
            if !supported {
                return Ok(None);
            }
        }
        self.evaluate(bindings, property, control).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A caller's own source or control failure, or a data exception the
    /// evaluator raised. The evaluator never folds the second into the first.
    #[derive(Debug, PartialEq)]
    enum Failure<S> {
        Source(S),
        Data(crate::GraphIntegerError),
    }
    impl<S> From<crate::GraphIntegerError> for Failure<S> {
        fn from(error: crate::GraphIntegerError) -> Self {
            Self::Data(error)
        }
    }
    use GraphBooleanOp as Op;
    use GraphBooleanOperand as Arg;

    fn bound(ops: &[Op<'_>]) -> BoundBooleanExpression {
        GraphBooleanExpression::prepare(ops)
            .unwrap()
            .bind(
                |name| match name {
                    "a" => Ok(0),
                    "b" => Ok(1),
                    _ => Err(PatternBuildError::UnknownVariable),
                },
                |name| match name {
                    "a" | "b" => Ok(0),
                    _ => Err(PatternBuildError::UnknownVariable),
                },
            )
            .unwrap()
    }

    #[test]
    fn stored_literals_are_bounded_shared_and_keep_scalar_transcripts() {
        let scalar = CanonicalScalar::Int(7);
        let stored_scalar = CanonicalPropertyValue::from(scalar.clone());
        let make = |right| {
            bound(&[Op::Compare {
                left: Arg::Property {
                    variable: "a",
                    key: PropertyKeyId(1),
                },
                comparison: IntegerComparison::Equal,
                right,
            }])
        };
        assert_eq!(
            make(Arg::Literal(&scalar)).template_bytes(),
            make(Arg::StoredLiteral(&stored_scalar)).template_bytes()
        );
        let value = CanonicalPropertyValue::List(
            fgdb_types::CanonicalList::try_new(vec![scalar.clone().into()]).unwrap(),
        );
        let program = make(Arg::StoredLiteral(&value));
        assert!(program.supports_vertex_bindings(1));
        assert!(!program.supports_vertex_bindings(0));
        assert_eq!(
            program.referenced_vertex_properties().collect::<Vec<_>>(),
            vec![(BindingSlot(0), PropertyKeyId(1))]
        );
        let moved = program.remap(|_| BindingSlot(2));
        let operand = |program: &BoundBooleanExpression| {
            let Instruction::Compare {
                right: Operand::StoredLiteral(value),
                ..
            } = &program.program[0]
            else {
                panic!("checked collection literal");
            };
            Arc::as_ptr(value)
        };
        assert_eq!(operand(&program), operand(&moved));
        assert_ne!(program.template_bytes(), moved.template_bytes());
        let oversized = CanonicalPropertyValue::List(
            fgdb_types::CanonicalList::try_new(vec![
                CanonicalScalar::bytes(vec![0x61; super::super::MAX_SCALAR_PREDICATE_BYTES])
                    .unwrap()
                    .into(),
            ])
            .unwrap(),
        );
        assert!(matches!(
            GraphBooleanExpression::prepare(&[Op::IsNull {
                operand: Arg::StoredLiteral(&oversized),
                is_null: false,
            }]),
            Err(GraphBooleanError::StoredLiteralTooLarge {
                limit: super::super::MAX_SCALAR_PREDICATE_BYTES,
                observed,
            }) if observed > super::super::MAX_SCALAR_PREDICATE_BYTES
        ));
    }

    #[test]
    fn stored_literal_null_children_preserve_unknown_under_negation() {
        let list = |items: Vec<CanonicalScalar>| {
            CanonicalPropertyValue::List(
                fgdb_types::CanonicalList::try_new(items.into_iter().map(Into::into).collect())
                    .unwrap(),
            )
        };
        let actual = list(vec![CanonicalScalar::Int(1), CanonicalScalar::Null]);
        for (wanted, negated) in [
            (vec![CanonicalScalar::Int(1), CanonicalScalar::Null], false),
            (
                vec![
                    CanonicalScalar::Float(fgdb_types::CanonicalF64::new(1.0)),
                    CanonicalScalar::Null,
                ],
                false,
            ),
            (vec![CanonicalScalar::Int(2), CanonicalScalar::Null], true),
            (
                vec![CanonicalScalar::Int(1), CanonicalScalar::Int(2)],
                false,
            ),
            (vec![CanonicalScalar::Int(1)], true),
        ] {
            let wanted = list(wanted);
            for negate in [false, true] {
                let mut ops = vec![Op::Compare {
                    left: Arg::Property {
                        variable: "a",
                        key: PropertyKeyId(1),
                    },
                    comparison: IntegerComparison::Equal,
                    right: Arg::StoredLiteral(&wanted),
                }];
                if negate {
                    ops.push(Op::Not);
                }
                assert_eq!(
                    bound(&ops).evaluate(
                        &[Some(VId(1))],
                        &mut |_, _| Ok(Some(&actual)),
                        &mut |_| Ok::<_, Failure<()>>(()),
                    ),
                    Ok(negate && negated)
                );
            }
        }
    }

    #[test]
    fn stored_literal_comparison_preserves_every_governed_interruption() {
        let value = CanonicalPropertyValue::List(
            fgdb_types::CanonicalList::try_new(vec![
                CanonicalScalar::ucs_basic_text(&"x".repeat(129))
                    .unwrap()
                    .into(),
                CanonicalScalar::Int(2).into(),
            ])
            .unwrap(),
        );
        let expression = bound(&[Op::Compare {
            left: Arg::Property {
                variable: "a",
                key: PropertyKeyId(1),
            },
            comparison: IntegerComparison::Equal,
            right: Arg::StoredLiteral(&value),
        }]);
        let original = expression.template_bytes();
        let mut events = Vec::new();
        assert_eq!(
            expression.evaluate(
                &[Some(VId(1))],
                &mut |_, _| Ok(Some(&value)),
                &mut |event| {
                    events.push(event);
                    Ok::<_, Failure<&str>>(())
                },
            ),
            Ok(true)
        );
        assert!(events.contains(&GlaExecutionEvent::Work));
        assert!(events.contains(&GlaExecutionEvent::ScratchEntry));
        for stopped in 0..events.len() {
            let mut reached = 0;
            assert_eq!(
                expression.evaluate(&[Some(VId(1))], &mut |_, _| Ok(Some(&value)), &mut |_| {
                    let at = reached;
                    reached += 1;
                    if at == stopped {
                        Err(Failure::Source("cancelled collection comparison"))
                    } else {
                        Ok(())
                    }
                },),
                Err(Failure::Source("cancelled collection comparison")),
                "checkpoint {stopped}"
            );
            assert_eq!(reached, stopped + 1);
        }
        assert_eq!(expression.template_bytes(), original);
        assert_eq!(
            expression.evaluate(
                &[Some(VId(1))],
                &mut |_, _| Err(Failure::Source("property source failed")),
                &mut |_| Ok(()),
            ),
            Err(Failure::Source("property source failed"))
        );
    }

    #[test]
    fn scalar_operand_payload_is_allocation_admitted_before_the_vm_copies_it() {
        let value = CanonicalPropertyValue::from(
            CanonicalScalar::ucs_basic_text(&"large".repeat(100)).unwrap(),
        );
        let scalar =
            crate::GraphIntegerExpression::prepare_scalar(&[crate::GraphIntegerOp::ScalarColumn(
                0,
            )])
            .unwrap();
        let columns = [Arg::Property {
            variable: "a",
            key: PropertyKeyId(1),
        }];
        let expression = bound(&[Op::Expression {
            expression: &scalar,
            columns: &columns,
        }]);
        let read = std::cell::Cell::new(false);
        let mut after_read = Vec::new();
        let result = expression.evaluate(
            &[Some(VId(1))],
            &mut |_, _| {
                read.set(true);
                Ok(Some(&value))
            },
            &mut |event| {
                if read.get() {
                    after_read.push(event);
                    if after_read.len() == 2 {
                        return Err(Failure::Source("allocation refused"));
                    }
                }
                Ok(())
            },
        );
        assert_eq!(result, Err(Failure::Source("allocation refused")));
        assert_eq!(
            after_read,
            [GlaExecutionEvent::Work, GlaExecutionEvent::ScratchEntry]
        );
    }

    #[test]
    fn collection_size_admits_payload_before_allocation_and_obeys_interruption() {
        let value = CanonicalPropertyValue::List(
            fgdb_types::CanonicalList::try_new(
                (0..256)
                    .map(|index| CanonicalScalar::Int(index).into())
                    .collect(),
            )
            .unwrap(),
        );
        let scalar = crate::GraphIntegerExpression::prepare_scalar(&[
            crate::GraphIntegerOp::ScalarColumn(0),
            crate::GraphIntegerOp::Size,
            crate::GraphIntegerOp::Literal(Some(256)),
            crate::GraphIntegerOp::Compare(IntegerComparison::Equal),
        ])
        .unwrap();
        let columns = [Arg::Property {
            variable: "a",
            key: PropertyKeyId(1),
        }];
        let expression = bound(&[Op::Expression {
            expression: &scalar,
            columns: &columns,
        }]);
        for refused in [GlaExecutionEvent::Work, GlaExecutionEvent::ScratchEntry] {
            let read = std::cell::Cell::new(false);
            let result = expression.evaluate(
                &[Some(VId(1))],
                &mut |_, _| {
                    read.set(true);
                    Ok(Some(&value))
                },
                &mut |event| {
                    if read.get() && event == refused {
                        Err(Failure::Source("collection admission refused"))
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(result, Err(Failure::Source("collection admission refused")));
        }
        assert_eq!(
            expression.evaluate(
                &[Some(VId(1))],
                &mut |_, _| Ok(Some(&value)),
                &mut |_| Ok::<_, Failure<()>>(()),
            ),
            Ok(true)
        );
    }

    #[test]
    fn complete_three_valued_truth_tables_and_de_morgan_laws() {
        let values = [Truth::False, Truth::Unknown, Truth::True];
        let and = [[0, 0, 0], [0, 1, 1], [0, 1, 2]];
        let or = [[0, 1, 2], [1, 1, 2], [2, 2, 2]];
        let xor = [[0, 1, 2], [1, 1, 1], [2, 1, 0]];
        for (i, left) in values.into_iter().enumerate() {
            assert_eq!(left.not().not(), left);
            for (j, right) in values.into_iter().enumerate() {
                assert_eq!(left.and(right), values[and[i][j]]);
                assert_eq!(left.or(right), values[or[i][j]]);
                assert_eq!(left.and(right).not(), left.not().or(right.not()));
                assert_eq!(left.or(right).not(), left.not().and(right.not()));
                for (op, expected) in [
                    (Op::And, values[and[i][j]]),
                    (Op::Or, values[or[i][j]]),
                    (Op::Xor, values[xor[i][j]]),
                ] {
                    let literal = |value| match value {
                        Truth::False => Some(false),
                        Truth::Unknown => None,
                        Truth::True => Some(true),
                    };
                    let program = bound(&[Op::Truth(literal(left)), Op::Truth(literal(right)), op]);
                    let actual = program
                        .evaluate(
                            &[],
                            &mut |_, _| {
                                Err::<Option<&CanonicalPropertyValue>, _>(Failure::Source(
                                    "unexpected source",
                                ))
                            },
                            &mut |_| Ok(()),
                        )
                        .unwrap();
                    assert_eq!(actual, expected == Truth::True);
                }
            }
        }
    }

    /// NOT keeps a missing or NULL operand UNKNOWN. A Bool against an Int
    /// is of another domain (fgdb-v6ku6): unequal, so NOT `=` admits it and
    /// NOT `<>` does not, and unordered, so NOT of an ordering stays UNKNOWN.
    #[test]
    fn negation_does_not_admit_missing_null_or_incompatible_values() {
        let expected = CanonicalScalar::Int(7);
        let values = [
            None,
            Some(CanonicalScalar::Null),
            Some(CanonicalScalar::Bool(true)),
            Some(CanonicalScalar::Int(7)),
            Some(CanonicalScalar::Int(8)),
            Some(CanonicalScalar::Float(fgdb_types::CanonicalF64::new(7.0))),
            Some(CanonicalScalar::Float(fgdb_types::CanonicalF64::new(8.0))),
        ];
        for comparison in [
            IntegerComparison::Equal,
            IntegerComparison::NotEqual,
            IntegerComparison::Greater,
            IntegerComparison::Less,
            IntegerComparison::GreaterOrEqual,
            IntegerComparison::LessOrEqual,
        ] {
            let program = bound(&[
                Op::Compare {
                    left: Arg::Property {
                        variable: "a",
                        key: PropertyKeyId(3),
                    },
                    comparison,
                    right: Arg::Literal(&expected),
                },
                Op::Not,
            ]);
            for value in &values {
                let stored = value.clone().map(CanonicalPropertyValue::Scalar);
                let actual = program
                    .evaluate(
                        &[Some(VId(0))],
                        &mut |_, _| Ok::<_, Failure<()>>(stored.as_ref()),
                        &mut |_| Ok(()),
                    )
                    .unwrap();
                let expected = match value {
                    Some(CanonicalScalar::Int(n)) => !comparison.accepts(*n, 7),
                    Some(CanonicalScalar::Float(n)) => !comparison.accepts(n.get() as i64, 7),
                    Some(CanonicalScalar::Bool(_)) => comparison == IntegerComparison::Equal,
                    _ => false,
                };
                assert_eq!(actual, expected);
            }
        }
        let null = bound(&[Op::IsNull {
            operand: Arg::Property {
                variable: "a",
                key: PropertyKeyId(3),
            },
            is_null: true,
        }]);
        assert!(
            null.evaluate(
                &[None],
                &mut |_, _| Err::<Option<&CanonicalPropertyValue>, _>(Failure::Source("null read")),
                &mut |_| Ok(())
            )
            .unwrap()
        );
    }

    #[test]
    fn mixed_numeric_literals_do_not_round_large_integer_properties() {
        let actual = CanonicalPropertyValue::from(CanonicalScalar::Int(9_007_199_254_740_993));
        let literal =
            CanonicalScalar::Float(fgdb_types::CanonicalF64::new(9_007_199_254_740_992.0));
        for (comparison, expected) in [
            (IntegerComparison::Equal, false),
            (IntegerComparison::NotEqual, true),
            (IntegerComparison::Greater, true),
            (IntegerComparison::Less, false),
            (IntegerComparison::GreaterOrEqual, true),
            (IntegerComparison::LessOrEqual, false),
        ] {
            let expression = bound(&[Op::Compare {
                left: Arg::Property {
                    variable: "a",
                    key: PropertyKeyId(3),
                },
                comparison,
                right: Arg::Literal(&literal),
            }]);
            assert_eq!(
                expression
                    .evaluate_vertex_binding(
                        &[Some(VId(1))],
                        &mut |_, _| Ok::<_, Failure<()>>(Some(&actual)),
                        &mut |_| Ok(())
                    )
                    .unwrap(),
                Some(expected)
            );
        }
    }

    #[test]
    fn all_leaf_reads_are_fallible_even_after_true_disjunction_or_false_conjunction() {
        let value = CanonicalScalar::Int(1);
        for (left, operator) in [(true, Op::Or), (false, Op::And)] {
            let expression = bound(&[
                Op::Truth(Some(left)),
                Op::Compare {
                    left: Arg::Property {
                        variable: "a",
                        key: PropertyKeyId(1),
                    },
                    comparison: IntegerComparison::Equal,
                    right: Arg::Literal(&value),
                },
                operator,
            ]);
            let mut reads = 0;
            let result = expression.evaluate(
                &[Some(VId(u128::MAX))],
                &mut |vid, _| {
                    assert_eq!(vid, VId(u128::MAX));
                    reads += 1;
                    Err::<Option<&CanonicalPropertyValue>, _>(Failure::Source("unreadable"))
                },
                &mut |_| Ok(()),
            );
            assert_eq!(result, Err(Failure::Source("unreadable")));
            assert_eq!(reads, 1);
        }
    }

    #[test]
    fn admission_validates_stack_limits_and_names_before_binding() {
        assert!(matches!(
            GraphBooleanExpression::prepare(&[]),
            Err(GraphBooleanError::Empty)
        ));
        for program in [
            vec![Op::And],
            vec![Op::Not],
            vec![Op::Truth(None), Op::Truth(None)],
            vec![Op::Truth(None), Op::Or],
        ] {
            assert!(matches!(
                GraphBooleanExpression::prepare(&program),
                Err(GraphBooleanError::InvalidStack { .. })
            ));
        }
        assert!(matches!(
            GraphBooleanExpression::prepare(&vec![Op::Truth(None); MAX_BOOLEAN_INSTRUCTIONS + 1]),
            Err(GraphBooleanError::TooManyInstructions { .. })
        ));
        let mut maximal = vec![Op::Truth(Some(true)); MAX_PATTERN_PREDICATES];
        maximal.extend(std::iter::repeat_n(Op::And, MAX_PATTERN_PREDICATES - 1));
        assert!(
            bound(&maximal)
                .evaluate(&[], &mut |_, _| Ok::<_, Failure<()>>(None), &mut |_| Ok(()))
                .unwrap()
        );
        maximal.insert(0, Op::Truth(None));
        assert!(matches!(
            GraphBooleanExpression::prepare(&maximal),
            Err(GraphBooleanError::TooManyPredicates { .. })
        ));
        let bad = [Op::IsNull {
            operand: Arg::Vertex("not valid"),
            is_null: true,
        }];
        assert!(matches!(
            GraphBooleanExpression::prepare(&bad),
            Err(GraphBooleanError::InvalidVariableName)
        ));
        let literal = CanonicalScalar::Int(1);
        // An element has no order, against anything.
        for (left, comparison, right) in [
            (Arg::Edge("r"), IntegerComparison::Less, Arg::Edge("s")),
            (
                Arg::Vertex("a"),
                IntegerComparison::Greater,
                Arg::Vertex("b"),
            ),
            (
                Arg::Literal(&literal),
                IntegerComparison::LessOrEqual,
                Arg::Edge("r"),
            ),
        ] {
            assert!(matches!(
                GraphBooleanExpression::prepare(&[Op::Compare {
                    left,
                    comparison,
                    right
                }]),
                Err(GraphBooleanError::InvalidElementComparison)
            ));
        }
        // An element is unequal to a value of another kind (fgdb-v6ku6).
        for (left, right) in [
            (Arg::Vertex("a"), Arg::Literal(&literal)),
            (Arg::Literal(&literal), Arg::Vertex("a")),
            (
                Arg::Vertex("a"),
                Arg::Property {
                    variable: "a",
                    key: PropertyKeyId(3),
                },
            ),
        ] {
            for (comparison, expected) in [
                (IntegerComparison::Equal, false),
                (IntegerComparison::NotEqual, true),
            ] {
                let program = bound(&[Op::Compare {
                    left,
                    comparison,
                    right,
                }]);
                let stored = CanonicalPropertyValue::from(CanonicalScalar::Int(1));
                assert_eq!(
                    program
                        .evaluate(
                            &[Some(VId(1))],
                            &mut |_, _| Ok::<_, Failure<()>>(Some(&stored)),
                            &mut |_| Ok(())
                        )
                        .unwrap(),
                    expected
                );
            }
        }
        assert!(
            GraphBooleanExpression::prepare(&[Op::Compare {
                left: Arg::Edge("r"),
                comparison: IntegerComparison::Equal,
                right: Arg::Vertex("a"),
            }])
            .is_ok()
        );
        assert!(
            GraphBooleanExpression::prepare(&[Op::Compare {
                left: Arg::Edge("r"),
                comparison: IntegerComparison::NotEqual,
                right: Arg::Edge("s"),
            }])
            .is_ok()
        );
    }

    #[test]
    fn checked_operands_share_storage_and_transcripts_use_slots_not_names() {
        let scalar = ScalarPredicate::new(
            CanonicalScalar::ucs_basic_text("private").unwrap(),
            IntegerComparison::Greater,
        )
        .unwrap();
        let build = |name| {
            GraphBooleanExpression::prepare(&[Op::Compare {
                left: Arg::Property {
                    variable: name,
                    key: PropertyKeyId(1),
                },
                comparison: IntegerComparison::Equal,
                right: Arg::CheckedLiteral(&scalar),
            }])
            .unwrap()
        };
        let first = build("secret");
        let Instruction::Compare {
            right: Operand::Literal(stored),
            ..
        } = &first.program[0]
        else {
            panic!("literal");
        };
        assert!(std::ptr::eq(
            stored.canonical_value_bytes().as_ptr(),
            scalar.canonical_value_bytes().as_ptr()
        ));
        let mut one = Vec::new();
        let mut two = Vec::new();
        let first = first.bind(|_| Ok(0), |_| Ok(0)).unwrap();
        let renamed = build("renamed").bind(|_| Ok(0), |_| Ok(0)).unwrap();
        first.append_transcript(&mut one);
        renamed.append_transcript(&mut two);
        assert_eq!(one, two);
        let moved = first.remap(|slot| BindingSlot(slot.ordinal() + 7));
        two.clear();
        moved.append_transcript(&mut two);
        assert_ne!(one, two);
        assert!(!format!("{first:?}").contains("private"));
        assert!(!format!("{first:?}").contains("secret"));
    }

    #[test]
    fn every_expression_checkpoint_preserves_interruptions_and_definition() {
        let value = CanonicalScalar::ucs_basic_text(&"q".repeat(129)).unwrap();
        let expression = bound(&[
            Op::Compare {
                left: Arg::Property {
                    variable: "a",
                    key: PropertyKeyId(1),
                },
                comparison: IntegerComparison::Equal,
                right: Arg::Literal(&value),
            },
            Op::Not,
            Op::IsNull {
                operand: Arg::Vertex("b"),
                is_null: true,
            },
            Op::Or,
        ]);
        let stored = CanonicalPropertyValue::Scalar(value.clone());
        let mut calls = 0;
        assert!(
            expression
                .evaluate(
                    &[Some(VId(0)), None],
                    &mut |_, _| Ok::<_, Failure<usize>>(Some(&stored)),
                    &mut |_| {
                        calls += 1;
                        Ok(())
                    }
                )
                .unwrap()
        );
        let before = expression.clone();
        for stop in 1..=calls {
            let mut at = 0;
            let result = expression.evaluate(
                &[Some(VId(0)), None],
                &mut |_, _| Ok(Some(&stored)),
                &mut |_| {
                    at += 1;
                    if at == stop {
                        Err(Failure::Source(stop))
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(result, Err(Failure::Source(stop)));
            assert_eq!(at, stop);
            assert_eq!(expression, before);
        }
    }
    #[test]
    fn template_bytes_are_deterministic_and_structure_sensitive() {
        let int = CanonicalScalar::Int(7);
        let build = || {
            bound(&[
                Op::Compare {
                    left: Arg::Property {
                        variable: "a",
                        key: PropertyKeyId(3),
                    },
                    comparison: IntegerComparison::Greater,
                    right: Arg::Literal(&int),
                },
                Op::IsNull {
                    operand: Arg::Vertex("b"),
                    is_null: false,
                },
                Op::And,
            ])
        };
        // Determinism: two independently bound copies of the same template.
        let first = build();
        let second = build();
        assert_eq!(first.template_bytes(), second.template_bytes());

        // Property identity, comparison, slots and program structure are bound.
        let different_key = bound(&[
            Op::Compare {
                left: Arg::Property {
                    variable: "a",
                    key: PropertyKeyId(4),
                },
                comparison: IntegerComparison::Greater,
                right: Arg::Literal(&int),
            },
            Op::IsNull {
                operand: Arg::Vertex("b"),
                is_null: false,
            },
            Op::And,
        ]);
        assert_ne!(first.template_bytes(), different_key.template_bytes());

        let different_comparison = bound(&[
            Op::Compare {
                left: Arg::Property {
                    variable: "a",
                    key: PropertyKeyId(3),
                },
                comparison: IntegerComparison::Less,
                right: Arg::Literal(&int),
            },
            Op::IsNull {
                operand: Arg::Vertex("b"),
                is_null: false,
            },
            Op::And,
        ]);
        assert_ne!(
            first.template_bytes(),
            different_comparison.template_bytes()
        );

        let different_slot = bound(&[
            Op::Compare {
                left: Arg::Property {
                    variable: "a",
                    key: PropertyKeyId(3),
                },
                comparison: IntegerComparison::Greater,
                right: Arg::Literal(&int),
            },
            Op::IsNull {
                operand: Arg::Vertex("a"),
                is_null: false,
            },
            Op::And,
        ]);
        assert_ne!(first.template_bytes(), different_slot.template_bytes());

        let different_structure = bound(&[Op::Truth(Some(true)), Op::Not]);
        assert_ne!(first.template_bytes(), different_structure.template_bytes());

        // Same template, different slot remapping: different bytes.
        let remapped = first.remap(|slot| BindingSlot(slot.ordinal() + 10));
        assert_ne!(first.template_bytes(), remapped.template_bytes());
    }

    #[test]
    fn maintenance_dependencies_include_hidden_and_eager_scalar_inputs() {
        let scalar =
            crate::GraphIntegerExpression::prepare_scalar(&[crate::GraphIntegerOp::ScalarColumn(
                0,
            )])
            .unwrap();
        let columns = [
            Arg::Property {
                variable: "a",
                key: PropertyKeyId(7),
            },
            // Not used by scalar bytecode, but the enclosing Boolean operand
            // loader reads it eagerly. It is still an invalidation dependency.
            Arg::Property {
                variable: "b",
                key: PropertyKeyId(8),
            },
        ];
        let expression = bound(&[
            Op::Expression {
                expression: &scalar,
                columns: &columns,
            },
            Op::IsNull {
                operand: Arg::Property {
                    variable: "a",
                    key: PropertyKeyId(9),
                },
                is_null: true,
            },
            Op::Or,
        ]);
        assert_eq!(
            expression
                .referenced_vertex_properties()
                .map(|(slot, key)| (slot.ordinal(), key))
                .collect::<Vec<_>>(),
            vec![
                (0, PropertyKeyId(7)),
                (1, PropertyKeyId(8)),
                (0, PropertyKeyId(9))
            ]
        );
        assert!(!expression.supports_vertex_bindings(1));
        assert!(expression.supports_vertex_bindings(2));
        let moved = expression.remap(|slot| BindingSlot(slot.ordinal() + 3));
        assert!(!moved.supports_vertex_bindings(4));
        assert!(moved.supports_vertex_bindings(5));
    }

    #[test]
    fn maintained_binding_refusal_is_not_a_null_extension_or_false_result() {
        let expression = bound(&[Op::IsNull {
            operand: Arg::Vertex("b"),
            is_null: true,
        }]);
        let mut reads = 0;
        let mut source = |_, _| {
            reads += 1;
            Err::<Option<&CanonicalPropertyValue>, _>(Failure::Source("unexpected source"))
        };
        assert_eq!(
            expression
                .evaluate_vertex_binding(&[Some(VId(1))], &mut source, &mut |_| Ok(()))
                .unwrap(),
            None
        );
        assert_eq!(
            expression
                .evaluate_vertex_binding(&[Some(VId(1)), None], &mut source, &mut |_| Ok(()))
                .unwrap(),
            Some(true)
        );
        assert_eq!(
            expression
                .evaluate_vertex_binding(
                    &[Some(VId(1)), Some(VId(2))],
                    &mut source,
                    &mut |_| Ok(())
                )
                .unwrap(),
            Some(false)
        );
        let edge = bound(&[Op::IsNull {
            operand: Arg::EdgeProperty {
                variable: "a",
                key: PropertyKeyId(1),
            },
            is_null: true,
        }]);
        assert!(!edge.supports_vertex_bindings(2));
        assert_eq!(
            edge.evaluate_vertex_binding(&[Some(VId(1)), Some(VId(2))], &mut source, &mut |_| Ok(
                ()
            ))
            .unwrap(),
            None
        );
        assert_eq!(reads, 0);
    }

    #[test]
    fn maintained_edge_frames_preserve_sparse_captures_nulls_and_hidden_inputs() {
        let program = GraphBooleanExpression::prepare(&[
            Op::Compare {
                left: Arg::Edge("r"),
                comparison: IntegerComparison::NotEqual,
                right: Arg::Edge("s"),
            },
            Op::Compare {
                left: Arg::EdgeProperty {
                    variable: "r",
                    key: PropertyKeyId(7),
                },
                comparison: IntegerComparison::Greater,
                right: Arg::Property {
                    variable: "a",
                    key: PropertyKeyId(8),
                },
            },
            Op::And,
        ])
        .unwrap()
        .bind(
            |_| Ok(0),
            |name| match name {
                "r" => Ok(3),
                "s" => Ok(9),
                _ => Err(PatternBuildError::UnknownVariable),
            },
        )
        .unwrap();
        let template = program.template_bytes();
        assert!(!program.supports_vertex_bindings(1));
        assert!(program.supports_element_bindings(1, |capture| [3, 9].contains(&capture)));
        assert!(!program.supports_element_bindings(1, |capture| capture == 3));
        assert!(!program.supports_element_bindings(0, |_| true));
        assert_eq!(
            program.referenced_edge_captures().collect::<Vec<_>>(),
            [3, 9, 3]
        );
        assert_eq!(
            program
                .referenced_edge_properties()
                .map(|(capture, key)| (capture.ordinal(), key))
                .collect::<Vec<_>>(),
            [(3, PropertyKeyId(7))]
        );
        let threshold = CanonicalPropertyValue::from(CanonicalScalar::Int(7));
        for (actual, expected) in [
            (None, false),
            (Some(CanonicalScalar::Null), false),
            (Some(CanonicalScalar::Bool(true)), false),
            (Some(CanonicalScalar::Int(7)), false),
            (Some(CanonicalScalar::Int(8)), true),
        ] {
            let actual = actual.map(CanonicalPropertyValue::from);
            let captures = [(9, Some(EId(u128::MAX))), (3, Some(EId(0)))];
            let mut paths = vec![None; 10];
            for &(capture, edge) in &captures {
                paths[capture as usize] = edge.map(|edge| {
                    super::super::GraphPath::new(VId(1), vec![(edge, VId(2))].into_boxed_slice())
                });
            }
            assert_eq!(
                program
                    .evaluate_elements(
                        &[Some(VId(1))],
                        &paths,
                        &mut |_, key| {
                            assert_eq!(key, PropertyKeyId(8));
                            Ok::<_, Failure<()>>(Some(&threshold))
                        },
                        &mut |eid, key| {
                            assert_eq!((eid, key), (EId(0), PropertyKeyId(7)));
                            Ok(actual.as_ref())
                        },
                        &mut |_| Ok(())
                    )
                    .unwrap(),
                expected
            );
            assert_eq!(
                program
                    .evaluate_element_binding(
                        &[Some(VId(1))],
                        &captures,
                        &mut |_, _| Ok::<_, Failure<()>>(Some(&threshold)),
                        &mut |_, _| Ok(actual.as_ref()),
                        &mut |_| Ok(())
                    )
                    .unwrap(),
                Some(expected)
            );
        }
        for captures in [
            vec![(3, Some(EId(0)))],
            vec![(3, Some(EId(0))), (9, Some(EId(1))), (3, Some(EId(2)))],
        ] {
            assert_eq!(
                program
                    .evaluate_element_binding(
                        &[Some(VId(1))],
                        &captures,
                        &mut |_, _| Err::<Option<&CanonicalPropertyValue>, _>(Failure::Source(
                            "unexpected read"
                        )),
                        &mut |_, _| Err(Failure::Source("unexpected edge read")),
                        &mut |_| Ok(())
                    )
                    .unwrap(),
                None
            );
        }
        for captures in [
            // Different capture IDs may name the same physical relationship.
            [(3, Some(EId(0))), (9, Some(EId(0)))],
            [(3, None), (9, Some(EId(0)))],
        ] {
            let greater = CanonicalPropertyValue::from(CanonicalScalar::Int(8));
            assert_eq!(
                program
                    .evaluate_element_binding(
                        &[Some(VId(1))],
                        &captures,
                        &mut |_, _| Ok::<_, Failure<()>>(Some(&threshold)),
                        &mut |_, _| Ok(Some(&greater)),
                        &mut |_| Ok(()),
                    )
                    .unwrap(),
                Some(false)
            );
        }
        let nullable = bound(&[Op::IsNull {
            operand: Arg::Edge("a"),
            is_null: true,
        }]);
        assert_eq!(
            nullable
                .evaluate_element_binding(
                    &[],
                    &[(0, None)],
                    &mut |_, _| Err::<Option<&CanonicalPropertyValue>, _>(Failure::Source(
                        "unexpected read"
                    )),
                    &mut |_, _| Err(Failure::Source("unexpected edge read")),
                    &mut |_| Ok(())
                )
                .unwrap(),
            Some(true)
        );
        assert_eq!(program.template_bytes(), template);
    }

    #[test]
    fn maintained_edge_programs_keep_eager_errors_and_every_checkpoint() {
        let scalar = crate::GraphIntegerExpression::prepare_scalar(&[
            crate::GraphIntegerOp::ScalarColumn(0),
            crate::GraphIntegerOp::Literal(Some(0)),
            crate::GraphIntegerOp::Binary(crate::GraphIntegerBinary::Divide),
        ])
        .unwrap();
        let columns = [Arg::EdgeProperty {
            variable: "a",
            key: PropertyKeyId(7),
        }];
        let division = bound(&[
            Op::Truth(Some(true)),
            Op::Expression {
                expression: &scalar,
                columns: &columns,
            },
            Op::Or,
        ]);
        assert_eq!(division.referenced_edge_captures().collect::<Vec<_>>(), [0]);
        assert_eq!(
            division.referenced_edge_properties().next().unwrap().1,
            PropertyKeyId(7)
        );
        let value = CanonicalPropertyValue::from(CanonicalScalar::Int(8));
        let result = division.evaluate_element_binding(
            &[],
            &[(0, Some(EId(0)))],
            &mut |_, _| Ok::<_, Failure<()>>(None),
            &mut |_, _| Ok(Some(&value)),
            &mut |_| Ok(()),
        );
        assert!(
            matches!(result, Err(Failure::Data(error)) if error.kind.is_arithmetic_exception())
        );
        for truth in [true, false] {
            let program = bound(&[
                Op::Truth(Some(truth)),
                Op::IsNull {
                    operand: columns[0],
                    is_null: true,
                },
                if truth { Op::Or } else { Op::And },
            ]);
            assert_eq!(
                program.evaluate_element_binding(
                    &[],
                    &[(0, Some(EId(0)))],
                    &mut |_, _| Ok::<_, Failure<usize>>(None),
                    &mut |_, _| Err(Failure::Source(0)),
                    &mut |_| Ok(()),
                ),
                Err(Failure::Source(0))
            );
            let mut calls = 0;
            assert_eq!(
                program
                    .evaluate_element_binding(
                        &[],
                        &[(0, Some(EId(0)))],
                        &mut |_, _| Ok::<_, Failure<usize>>(None),
                        &mut |_, _| Ok(Some(&value)),
                        &mut |_| {
                            calls += 1;
                            Ok(())
                        },
                    )
                    .unwrap(),
                Some(truth)
            );
            for stop in 1..=calls {
                let mut seen = 0;
                assert_eq!(
                    program.evaluate_element_binding(
                        &[],
                        &[(0, Some(EId(0)))],
                        &mut |_, _| Ok::<_, Failure<usize>>(None),
                        &mut |_, _| Ok(Some(&value)),
                        &mut |_| {
                            seen += 1;
                            if seen == stop {
                                Err(Failure::Source(stop))
                            } else {
                                Ok(())
                            }
                        },
                    ),
                    Err(Failure::Source(stop))
                );
                assert_eq!(seen, stop);
            }
        }
    }

    #[test]
    fn maintained_boolean_evaluation_keeps_unknown_eager_errors_and_all_checkpoints() {
        let value = CanonicalScalar::Int(7);
        let expression = bound(&[
            Op::Compare {
                left: Arg::Property {
                    variable: "a",
                    key: PropertyKeyId(1),
                },
                comparison: IntegerComparison::Equal,
                right: Arg::Literal(&value),
            },
            Op::Not,
        ]);
        for actual in [
            None,
            Some(CanonicalScalar::Null),
            Some(CanonicalScalar::Bool(true)),
            Some(CanonicalScalar::Int(7)),
            Some(CanonicalScalar::Int(8)),
        ] {
            let actual = actual.map(CanonicalPropertyValue::Scalar);
            let expected = expression
                .evaluate(
                    &[Some(VId(1))],
                    &mut |_, _| Ok::<_, Failure<()>>(actual.as_ref()),
                    &mut |_| Ok(()),
                )
                .unwrap();
            assert_eq!(
                expression
                    .evaluate_vertex_binding(
                        &[Some(VId(1))],
                        &mut |_, _| Ok::<_, Failure<()>>(actual.as_ref()),
                        &mut |_| Ok(())
                    )
                    .unwrap(),
                Some(expected)
            );
        }
        let eager = bound(&[
            Op::Truth(Some(true)),
            Op::IsNull {
                operand: Arg::Property {
                    variable: "a",
                    key: PropertyKeyId(1),
                },
                is_null: true,
            },
            Op::Or,
        ]);
        assert_eq!(
            eager.evaluate_vertex_binding(
                &[Some(VId(1))],
                &mut |_, _| Err::<Option<&CanonicalPropertyValue>, _>(Failure::Source("source")),
                &mut |_| Ok(())
            ),
            Err(Failure::Source("source"))
        );
        let stored = CanonicalPropertyValue::Scalar(value.clone());
        let mut calls = 0;
        let expected = eager
            .evaluate_vertex_binding(
                &[Some(VId(1))],
                &mut |_, _| Ok::<_, Failure<usize>>(Some(&stored)),
                &mut |_| {
                    calls += 1;
                    Ok(())
                },
            )
            .unwrap();
        for stop in 1..=calls {
            let mut seen = 0;
            assert_eq!(
                eager.evaluate_vertex_binding(
                    &[Some(VId(1))],
                    &mut |_, _| Ok(Some(&stored)),
                    &mut |_| {
                        seen += 1;
                        if seen == stop {
                            Err(Failure::Source(stop))
                        } else {
                            Ok(())
                        }
                    }
                ),
                Err(Failure::Source(stop))
            );
            assert_eq!(seen, stop);
            assert_eq!(
                eager
                    .evaluate_vertex_binding(
                        &[Some(VId(1))],
                        &mut |_, _| Ok::<_, Failure<usize>>(Some(&stored)),
                        &mut |_| Ok(())
                    )
                    .unwrap(),
                expected
            );
        }
    }
}
