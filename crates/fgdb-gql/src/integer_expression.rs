//! Checked nullable scalar expressions over a frozen, typed value row.
//!
//! Bounded typed postfix IR compiles to private linear bytecode. CASE and
//! COALESCE are lazy. Integer arithmetic remains checked. Scalar Int/Float
//! arithmetic uses finite binary64 with integer-only rounding; counts and wide
//! sums never implicitly convert to float. An exact average that arithmetic
//! or a conversion reads is its correctly rounded binary64 first, as
//! openCypher's avg is a Float (fgdb-y255t); comparisons keep it exact.
//! Int/Float comparisons use exact numeric value, not storage type ranks.
//! Text operations use Unicode scalar positions and UCS_BASIC result collation.

mod compile;
mod numeric;

use crate::GlaExecutionEvent;
use crate::algebra::{
    GRAPH_VALUE_PAYLOAD_UNIT_BYTES, GraphValue, IntegerComparison, ScalarPredicate,
};
use fgdb_types::CanonicalScalar;
use std::borrow::Cow;

pub const MAX_GRAPH_INTEGER_INSTRUCTIONS: usize = 1_024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphIntegerUnary {
    Plus,
    Negate,
    Abs,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphIntegerBinary {
    Add,
    Subtract,
    Multiply,
    Divide,
    Remainder,
    NullIf,
}

/// Postfix construction IR. The integer-root API admits nullable integers;
/// scalar preparation additionally admits finite Int/Float arithmetic, rounding
/// the integer operand to binary64 only when paired with a float. Int/Float
/// comparisons remain exact and CASE/COALESCE do not convert result kinds.
/// Case consumes (condition, then_value, else_value); only the selected
/// result executes. Nest Case in the else operand for ordered WHEN clauses.
/// SimpleCase consumes (selector, when, then, ..., default), evaluates its
/// selector once, and selects the first nonnull equality. Conditions use eager
/// three-valued Boolean evaluation; unselected CASE arms are not executed.
/// A one-operand numeric function (openCypher). Every result is binary64
/// except sign's Int.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphNumericFunction {
    ToFloat,
    Floor,
    Ceil,
    /// Nearest integral value, exact half ties toward positive infinity.
    Round,
    Sqrt,
    /// e^x, natural and base-10 logarithms, and the trigonometric functions
    /// in radians: fgdb-types' pinned kernels, the same bits on every target.
    Exp,
    Log,
    Log10,
    Sin,
    Cos,
    Tan,
    /// 1 / tan(x).
    Cot,
    Asin,
    Acos,
    Atan,
    /// Radians to degrees and back, one multiplication by the binary64
    /// nearest 180/pi or pi/180.
    Degrees,
    Radians,
    /// (1 - cos(x)) / 2.
    Haversin,
    /// -1, 0 or 1 as an Int.
    Sign,
}

impl GraphNumericFunction {
    const fn tag(self) -> u8 {
        match self {
            Self::ToFloat => 0,
            Self::Floor => 1,
            Self::Ceil => 2,
            Self::Round => 3,
            Self::Sqrt => 4,
            Self::Exp => 5,
            Self::Log => 6,
            Self::Log10 => 7,
            Self::Sin => 8,
            Self::Cos => 9,
            Self::Tan => 10,
            Self::Cot => 11,
            Self::Asin => 12,
            Self::Acos => 13,
            Self::Atan => 14,
            Self::Degrees => 15,
            Self::Radians => 16,
            Self::Haversin => 17,
            Self::Sign => 18,
        }
    }

    /// The function a name spells, case-insensitively. Out of line, with a
    /// static table: the scalar parser's unary level repeats once per nested
    /// parenthesis and must not widen.
    #[inline(never)]
    pub(crate) fn named(name: &str) -> Option<Self> {
        static NAMES: [(&str, GraphNumericFunction); 19] = [
            ("TOFLOAT", GraphNumericFunction::ToFloat),
            ("FLOOR", GraphNumericFunction::Floor),
            ("CEIL", GraphNumericFunction::Ceil),
            ("ROUND", GraphNumericFunction::Round),
            ("SQRT", GraphNumericFunction::Sqrt),
            ("EXP", GraphNumericFunction::Exp),
            ("LOG", GraphNumericFunction::Log),
            ("LOG10", GraphNumericFunction::Log10),
            ("SIN", GraphNumericFunction::Sin),
            ("COS", GraphNumericFunction::Cos),
            ("TAN", GraphNumericFunction::Tan),
            ("COT", GraphNumericFunction::Cot),
            ("ASIN", GraphNumericFunction::Asin),
            ("ACOS", GraphNumericFunction::Acos),
            ("ATAN", GraphNumericFunction::Atan),
            ("DEGREES", GraphNumericFunction::Degrees),
            ("RADIANS", GraphNumericFunction::Radians),
            ("HAVERSIN", GraphNumericFunction::Haversin),
            ("SIGN", GraphNumericFunction::Sign),
        ];
        NAMES
            .iter()
            .find(|(spelling, _)| name.eq_ignore_ascii_case(spelling))
            .map(|&(_, function)| function)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum GraphIntegerOp {
    Column(usize),
    Literal(Option<i64>),
    Scalar(ScalarPredicate),
    ScalarColumn(usize),
    /// openCypher id(x) (an Int) or elementId(x) (`text`) of the vertex or
    /// edge a column holds (fgdb-j687q); NULL for NULL. An identity above
    /// i64::MAX has no Int and fails typed (Overflow).
    IdentityColumn {
        column: usize,
        text: bool,
    },
    /// The operand of IS [NOT] NULL over a column of any domain, such as an
    /// open UNWIND column that may hold an element: NULL for NULL, TRUE for
    /// any other value. Only the NULL-ness the test reads is observed, so no
    /// element value ever enters the scalar stack (fgdb-j687q).
    PresenceColumn(usize),
    /// A list-comprehension element (fgdb-20foe): the scalar `k` positions
    /// before the END of the input row. An element scope evaluates over its
    /// row followed by one value per enclosing element binding, innermost
    /// last, so the address needs no final row width at preparation.
    Local(usize),
    Upper,
    Lower,
    Trim,
    /// openCypher lTrim and rTrim: Trim's whitespace, from one end only.
    LTrim,
    RTrim,
    CharLength,
    /// LENGTH of a dynamic value: hop count for a Path, Unicode scalar
    /// count for text, and NULL for NULL. CHAR_LENGTH stays text-only.
    Length,
    /// openCypher size: Unicode scalar count for text, top-level member
    /// count for a List, and NULL for NULL. CHAR_LENGTH remains text-only.
    Size,
    /// openCypher toString: NULL, integer, Boolean or text to text.
    ToText,
    /// openCypher toInteger: NULL, integer, Boolean or integer text to an
    /// integer; other text is NULL, as in openCypher. A float truncates
    /// toward zero; a non-finite float is NULL.
    ToInteger,
    /// openCypher toBoolean: NULL, a Boolean, or the text `true` or `false` in
    /// any case to a Boolean; other text is NULL. An integer is FALSE only at
    /// zero. A float or any other value is an error.
    ToBoolean,
    /// openCypher `base ^ exponent`: always a float, NULL when either operand
    /// is. The exponent must be integral; see `power` for exactness.
    Power,
    /// openCypher `atan2(y, x)`: the angle of the point (x, y), a float in
    /// (-pi, pi]; NULL when either operand is. The pinned kernel's.
    Atan2,
    /// Neo4j's `round(value, precision)`: the value's shortest decimal
    /// spelling rounded half away from zero to `precision` fraction digits,
    /// a float; NULL when either operand is. See `round_to`.
    RoundTo,
    /// An openCypher one-operand numeric function over a number.
    Numeric(GraphNumericFunction),
    /// openCypher `text =~ pattern`: a whole-string match of a pattern
    /// compiled once, at preparation (fgdb regex profile 1).
    Matches(Box<crate::regex::CompiledRegex>),
    /// GQL/SQL SUBSTRING(text FROM start FOR length): `length` characters
    /// from the 1-based start. Positions outside the text clamp.
    Substring,
    /// SUBSTRING(text FROM start) without FOR: every character from the
    /// 1-based start on, clamped as SUBSTRING clamps (fgdb-20foe).
    SubstringFrom,
    /// openCypher substring(text, start, length): `length` characters from
    /// the 0-based start. A negative start or length is InvalidSubstring, as
    /// in Neo4j; a start past the end is the empty text (fgdb-qkeq2).
    CypherSubstring,
    /// openCypher substring(text, start): every character from the 0-based
    /// start on (fgdb-qkeq2).
    CypherSubstringToEnd,
    /// openCypher left(text, length) and right(text, length): the first or
    /// last `length` characters (Unicode scalars), or all of a shorter text.
    /// A negative length is InvalidSubstring (fgdb-20foe).
    Left,
    Right,
    /// openCypher replace(text, search, replacement): every non-overlapping
    /// occurrence, left to right. An empty search matches at every character
    /// boundary, both ends included, as Java's String.replace does for
    /// Neo4j (fgdb-20foe).
    Replace,
    Concat,
    StartsWith,
    EndsWith,
    Contains,
    InList {
        members: usize,
    },
    /// Bound scalar members with one stack slot for the probe.
    InParameter(crate::GqlListParameter),
    Unary(GraphIntegerUnary),
    Binary(GraphIntegerBinary),
    Coalesce,
    Truth(Option<bool>),
    Compare(IntegerComparison),
    IsNull(bool),
    Not,
    And,
    Or,
    /// openCypher `a XOR b`: NULL when either side is NULL, else `a != b`.
    Xor,
    Case,
    SimpleCase {
        alternatives: usize,
    },
}

impl GraphIntegerOp {
    /// Append one postfix template instruction, without compiling expressions
    /// or replacing parameter holes with arbitrary values. Tags common to the
    /// executable bytecode retain that encoding; lazy template forms are distinct.
    pub(crate) fn append_template_transcript(&self, bytes: &mut Vec<u8>) {
        match self {
            Self::Column(column) => {
                bytes.push(0);
                bytes.extend_from_slice(&(*column as u64).to_be_bytes());
            }
            Self::Literal(value) => {
                bytes.extend_from_slice(&[1, u8::from(value.is_some())]);
                if let Some(value) = value {
                    bytes.extend_from_slice(&value.to_be_bytes());
                }
            }
            Self::Unary(op) => bytes.extend_from_slice(&[
                2,
                match op {
                    GraphIntegerUnary::Plus => 0,
                    GraphIntegerUnary::Negate => 1,
                    GraphIntegerUnary::Abs => 2,
                },
            ]),
            Self::Binary(op) => bytes.extend_from_slice(&[
                3,
                match op {
                    GraphIntegerBinary::Add => 0,
                    GraphIntegerBinary::Subtract => 1,
                    GraphIntegerBinary::Multiply => 2,
                    GraphIntegerBinary::Divide => 3,
                    GraphIntegerBinary::Remainder => 4,
                    GraphIntegerBinary::NullIf => 5,
                },
            ]),
            Self::Truth(value) => bytes.extend_from_slice(&[
                5,
                match value {
                    None => 0,
                    Some(false) => 1,
                    Some(true) => 2,
                },
            ]),
            Self::Compare(comparison) => {
                bytes.extend_from_slice(&[
                    6,
                    match comparison {
                        IntegerComparison::Equal => 0,
                        IntegerComparison::NotEqual => 1,
                        IntegerComparison::Less => 2,
                        IntegerComparison::LessOrEqual => 3,
                        IntegerComparison::Greater => 4,
                        IntegerComparison::GreaterOrEqual => 5,
                    },
                ]);
                crate::set_ops::projection::membership::append_comparison_semantics(
                    *comparison,
                    bytes,
                );
            }
            Self::IsNull(is_null) => bytes.extend_from_slice(&[7, u8::from(*is_null)]),
            Self::Not => bytes.push(8),
            Self::And => bytes.push(9),
            Self::Or => bytes.push(10),
            Self::Xor => bytes.push(36),
            Self::Scalar(value) => {
                bytes.push(15);
                let value = value.canonical_value_bytes();
                bytes.extend_from_slice(&(value.len() as u64).to_be_bytes());
                bytes.extend_from_slice(value);
            }
            Self::ScalarColumn(column) => {
                bytes.push(16);
                bytes.extend_from_slice(&(*column as u64).to_be_bytes());
            }
            Self::Upper => bytes.push(17),
            Self::Lower => bytes.push(18),
            Self::Trim => bytes.push(19),
            Self::LTrim => bytes.push(50),
            Self::RTrim => bytes.push(51),
            Self::CharLength => bytes.push(20),
            Self::Length => bytes.push(47),
            Self::Size => bytes.push(46),
            Self::ToText => bytes.push(30),
            Self::ToInteger => bytes.push(31),
            Self::ToBoolean => bytes.push(37),
            Self::Power => bytes.push(38),
            Self::Atan2 => bytes.push(39),
            Self::RoundTo => bytes.push(49),
            Self::Numeric(function) => bytes.extend_from_slice(&[34, function.tag()]),
            Self::Matches(regex) => {
                bytes.push(32);
                let source = regex.source().as_bytes();
                bytes.extend_from_slice(&(source.len() as u64).to_be_bytes());
                bytes.extend_from_slice(source);
            }
            Self::Substring => bytes.push(21),
            Self::SubstringFrom => bytes.push(40),
            Self::CypherSubstring => bytes.push(44),
            Self::CypherSubstringToEnd => bytes.push(45),
            Self::Left => bytes.push(41),
            Self::Right => bytes.push(42),
            Self::Replace => bytes.push(43),
            Self::Concat => bytes.push(22),
            Self::StartsWith => bytes.push(23),
            Self::EndsWith => bytes.push(24),
            Self::Contains => bytes.push(25),
            Self::InList { members } => {
                bytes.push(26);
                bytes.extend_from_slice(&(*members as u64).to_be_bytes());
            }
            Self::InParameter(list) => append_list_operand(list, bytes),
            Self::Coalesce => bytes.push(27),
            Self::Case => bytes.push(28),
            Self::SimpleCase { alternatives } => {
                bytes.push(29);
                bytes.extend_from_slice(&(*alternatives as u64).to_be_bytes());
            }
            Self::Local(offset) => {
                bytes.push(33);
                bytes.extend_from_slice(&(*offset as u64).to_be_bytes());
            }
            Self::IdentityColumn { column, text } => {
                bytes.extend_from_slice(&[35, u8::from(*text)]);
                bytes.extend_from_slice(&(*column as u64).to_be_bytes());
            }
            Self::PresenceColumn(column) => {
                bytes.push(48);
                bytes.extend_from_slice(&(*column as u64).to_be_bytes());
            }
        }
    }
}
impl core::fmt::Debug for GraphIntegerOp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Column(_) => f.write_str("Column([REDACTED])"),
            Self::Literal(_) => f.write_str("Literal([REDACTED])"),
            Self::Scalar(_) => f.write_str("Scalar([REDACTED])"),
            Self::ScalarColumn(_) => f.write_str("ScalarColumn([REDACTED])"),
            Self::IdentityColumn { text, .. } => f
                .debug_struct("IdentityColumn")
                .field("column", &"[REDACTED]")
                .field("text", text)
                .finish(),
            Self::PresenceColumn(_) => f.write_str("PresenceColumn([REDACTED])"),
            Self::Local(_) => f.write_str("Local([REDACTED])"),
            Self::Upper => f.write_str("Upper"),
            Self::Lower => f.write_str("Lower"),
            Self::Trim => f.write_str("Trim"),
            Self::LTrim => f.write_str("LTrim"),
            Self::RTrim => f.write_str("RTrim"),
            Self::CharLength => f.write_str("CharLength"),
            Self::Length => f.write_str("Length"),
            Self::Size => f.write_str("Size"),
            Self::ToText => f.write_str("ToText"),
            Self::ToInteger => f.write_str("ToInteger"),
            Self::ToBoolean => f.write_str("ToBoolean"),
            Self::Power => f.write_str("Power"),
            Self::Atan2 => f.write_str("Atan2"),
            Self::RoundTo => f.write_str("RoundTo"),
            Self::Numeric(function) => write!(f, "{function:?}"),
            Self::Matches(_) => f.write_str("Matches([REDACTED])"),
            Self::Substring => f.write_str("Substring"),
            Self::SubstringFrom => f.write_str("SubstringFrom"),
            Self::CypherSubstring => f.write_str("CypherSubstring"),
            Self::CypherSubstringToEnd => f.write_str("CypherSubstringToEnd"),
            Self::Left => f.write_str("Left"),
            Self::Right => f.write_str("Right"),
            Self::Replace => f.write_str("Replace"),
            Self::Concat => f.write_str("Concat"),
            Self::StartsWith => f.write_str("StartsWith"),
            Self::EndsWith => f.write_str("EndsWith"),
            Self::Contains => f.write_str("Contains"),
            Self::InList { members } => f.debug_struct("InList").field("members", members).finish(),
            Self::InParameter(_) => f.write_str("InParameter([REDACTED])"),
            Self::Unary(op) => op.fmt(f),
            Self::Binary(op) => op.fmt(f),
            Self::Coalesce => f.write_str("Coalesce"),
            Self::Truth(_) => f.write_str("Truth([REDACTED])"),
            Self::Compare(op) => op.fmt(f),
            Self::IsNull(_) => f.write_str("IsNull"),
            Self::Not => f.write_str("Not"),
            Self::And => f.write_str("And"),
            Self::Or => f.write_str("Or"),
            Self::Xor => f.write_str("Xor"),
            Self::Case => f.write_str("Case"),
            Self::SimpleCase { alternatives } => f
                .debug_struct("SimpleCase")
                .field("alternatives", alternatives)
                .finish(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GraphIntegerBuildError {
    Empty,
    TooManyInstructions { limit: usize, observed: usize },
    MissingOperand { instruction: usize },
    ExtraOperands { remaining: usize },
    OperandType { instruction: usize },
    EmptyCase { instruction: usize },
}
impl core::fmt::Display for GraphIntegerBuildError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Empty => f.write_str("empty scalar expression"),
            Self::TooManyInstructions { limit, observed } => {
                write!(
                    f,
                    "scalar expression has {observed} instructions, limit {limit}"
                )
            }
            Self::MissingOperand { instruction } => {
                write!(
                    f,
                    "scalar expression instruction {instruction} lacks an operand"
                )
            }
            Self::ExtraOperands { remaining } => {
                write!(f, "scalar expression leaves {remaining} unused operands")
            }
            Self::OperandType { instruction } => write!(
                f,
                "scalar expression instruction {instruction} has an operand of the wrong type"
            ),
            Self::EmptyCase { instruction } => {
                write!(
                    f,
                    "CASE at scalar expression instruction {instruction} has no branch"
                )
            }
        }
    }
}
impl core::error::Error for GraphIntegerBuildError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphIntegerErrorKind {
    MissingColumn,
    NonInteger,
    Overflow,
    DivisionByZero,
    NonText,
    NonBoolean,
    NonScalar,
    /// The plan requires edge properties, vertex labels or relationship types,
    /// but its executor supplies only vertex properties.
    ElementSourceRequired,
    /// A bound graph element requires an enumerating property-map source.
    PropertyMapSourceRequired,
    /// A property-map source returned a non-map or a noncanonical map.
    NonMap,
    IncompatibleOperands,
    InvalidSubstring,
    /// openCypher range() with a step of 0 (fgdb-20foe).
    InvalidRangeStep,
    TextConstruction,
    /// A temporal constructor's argument names no value: an unknown or
    /// non-integer field, a mix of calendars, malformed text, or a day that
    /// does not exist (fgdb-txbg9).
    TemporalConstruction,
    /// A field a temporal value does not have, such as `d.hour` of a date.
    TemporalField,
    /// A stored List or Map property exceeds the query value bounds
    /// (`GraphValue::MAX_LIST_NODES`, `MAX_LIST_DEPTH`), so no complete
    /// query value can hold it (fgdb-k3nub). It is never truncated.
    StoredValueBounds,
    /// A stored List or Map property reached an operator that reads only
    /// scalars, such as a MERGE action operand (fgdb-k3nub).
    /// Refused, never read as NULL: NULL would silently change the answer.
    StoredCollection,
    /// An argument outside its function's domain: a percentile outside
    /// [0, 1] (openCypher ArgumentError NumberOutOfRange, fgdb-qbaex).
    NumberOutOfRange,
    /// A pattern comprehension's list reached an executor that does not
    /// collect it (fgdb-7nwox).
    CollectionSourceRequired,
    /// A pattern comprehension collected more than one query value holds
    /// (`GraphValue::MAX_LIST_NODES`, `MAX_LIST_DEPTH`). It is never
    /// truncated.
    CollectionBounds,
}
impl GraphIntegerErrorKind {
    /// A data exception that every statement family raises, a WHERE predicate
    /// included: division by zero, numeric overflow (GQL class 22), a stored
    /// value or a collected list too large to read whole, a stored value read
    /// by a scalar-only operator, and an argument outside its function's
    /// domain. The other kinds are a
    /// value that does not fit its operator. A Boolean predicate reads those
    /// as UNKNOWN, so a property holding mixed types never escapes as a
    /// query error.
    #[must_use]
    pub const fn is_arithmetic_exception(self) -> bool {
        matches!(
            self,
            Self::DivisionByZero
                | Self::Overflow
                | Self::StoredValueBounds
                | Self::StoredCollection
                | Self::NumberOutOfRange
                | Self::CollectionBounds
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GraphIntegerError {
    pub instruction: usize,
    pub kind: GraphIntegerErrorKind,
}
impl core::fmt::Display for GraphIntegerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "integer expression {:?} at instruction {}",
            self.kind, self.instruction
        )
    }
}
impl core::error::Error for GraphIntegerError {}

#[derive(Debug)]
pub enum GraphIntegerEvaluationError<E> {
    Control(E),
    Value(GraphIntegerError),
}
impl<E: core::fmt::Display> core::fmt::Display for GraphIntegerEvaluationError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Control(error) => error.fmt(f),
            Self::Value(error) => error.fmt(f),
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for GraphIntegerEvaluationError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Control(error) => Some(error),
            Self::Value(error) => Some(error),
        }
    }
}

/// Borrowed scalar payloads and exact aggregate values share one execution frame.
pub(crate) enum ExpressionCell<'a> {
    Scalar(Cow<'a, CanonicalScalar>),
    Count(u64),
    Integer(i128),
    Average(crate::GraphExactAverage),
    /// A List or Map only evaluate_value_with_control loads (fgdb-bqri3).
    /// `+` joins a List (list_plus), SIZE counts its members, a comparison
    /// compares either as the value language does (compare_cells), and a
    /// text predicate over either is NULL. Other instructions refuse it.
    Composite(Cow<'a, GraphValue>),
}

impl ExpressionCell<'_> {
    pub(crate) fn is_null(&self) -> bool {
        matches!(self, Self::Scalar(value) if matches!(value.as_ref(), CanonicalScalar::Null))
    }

    /// A loaded or joined List, which `+` concatenates with.
    fn is_list(&self) -> bool {
        matches!(self, Self::Composite(value) if value.as_list().is_some())
    }

    /// A text scalar, which `+` concatenates with.
    fn is_text(&self) -> bool {
        matches!(self, Self::Scalar(value) if matches!(value.as_ref(), CanonicalScalar::Text(_)))
    }

    pub(crate) fn integer(&self) -> Result<Option<i128>, GraphIntegerErrorKind> {
        match self {
            Self::Scalar(value) => scalar_integer(value).map(|value| value.map(i128::from)),
            Self::Count(value) => Ok(Some(i128::from(*value))),
            Self::Integer(value) => Ok(Some(*value)),
            Self::Average(_) => Err(GraphIntegerErrorKind::NonInteger),
            Self::Composite(_) => Err(GraphIntegerErrorKind::NonScalar),
        }
    }

    /// Arithmetic reads an exact average as openCypher's Float: replace it
    /// with its correctly rounded binary64 (fgdb-y255t, option C). True when
    /// this cell was an average.
    fn round_average(&mut self) -> bool {
        let Self::Average(average) = self else {
            return false;
        };
        *self = CanonicalScalar::Float(average.binary64()).into();
        true
    }

    fn float(&self) -> Option<fgdb_types::CanonicalF64> {
        match self {
            Self::Scalar(value) => match value.as_ref() {
                CanonicalScalar::Float(value) => Some(*value),
                _ => None,
            },
            _ => None,
        }
    }

    fn boolean(&self) -> Result<Option<bool>, GraphIntegerErrorKind> {
        match self {
            Self::Scalar(value) => scalar_boolean(value),
            _ => Err(GraphIntegerErrorKind::NonBoolean),
        }
    }

    fn text(&self) -> Result<Option<&str>, GraphIntegerErrorKind> {
        match self {
            // A List is not text: a text predicate over it is NULL
            // (predicate_text), any other text function refuses.
            Self::Scalar(value) => scalar_text(value),
            _ => Err(GraphIntegerErrorKind::NonText),
        }
    }

    fn check_scalar(&self) -> Result<(), GraphIntegerErrorKind> {
        match self {
            Self::Scalar(value)
                if !matches!(
                    value.as_ref(),
                    CanonicalScalar::Null
                        | CanonicalScalar::Int(_)
                        | CanonicalScalar::Float(_)
                        | CanonicalScalar::Decimal(_)
                        | CanonicalScalar::Bool(_)
                        | CanonicalScalar::Text(_)
                        | CanonicalScalar::Date(_)
                        | CanonicalScalar::LocalTime(_)
                        | CanonicalScalar::Time(_)
                        | CanonicalScalar::LocalDateTime(_)
                        | CanonicalScalar::Timestamp(_)
                        | CanonicalScalar::Duration(_)
                ) =>
            {
                Err(GraphIntegerErrorKind::NonScalar)
            }
            _ => Ok(()),
        }
    }

    fn from_integer(value: Option<i128>, exact: bool) -> Result<Self, GraphIntegerErrorKind> {
        match value {
            None => Ok(CanonicalScalar::Null.into()),
            Some(value) if exact => Ok(Self::Integer(value)),
            Some(value) => i64::try_from(value)
                .map(|value| CanonicalScalar::Int(value).into())
                .map_err(|_| GraphIntegerErrorKind::Overflow),
        }
    }
}

impl From<CanonicalScalar> for ExpressionCell<'_> {
    fn from(value: CanonicalScalar) -> Self {
        Self::Scalar(Cow::Owned(value))
    }
}

#[derive(Clone, PartialEq, Eq)]
enum Instruction {
    Column(usize),
    Literal(Option<i64>),
    Unary(GraphIntegerUnary),
    NumericUnary(GraphIntegerUnary),
    Scalar(ScalarPredicate),
    ScalarColumn(usize),
    IdentityColumn { column: usize, text: bool },
    PresenceColumn(usize),
    Local(usize),
    Upper,
    Lower,
    Trim,
    LTrim,
    RTrim,
    CharLength,
    Length,
    Size,
    ToText,
    ToInteger,
    ToBoolean,
    Power,
    Atan2,
    RoundTo,
    Numeric(GraphNumericFunction),
    Matches(Box<crate::regex::CompiledRegex>),
    Substring,
    SubstringFrom,
    CypherSubstring,
    CypherSubstringToEnd,
    Left,
    Right,
    Replace,
    Concat,
    StartsWith,
    EndsWith,
    Contains,
    InList { members: usize },
    InParameter(crate::GqlListParameter),
    Binary(GraphIntegerBinary),
    NumericBinary(GraphIntegerBinary),
    JumpIfPresent(usize),
    Truth(Option<bool>),
    Compare(IntegerComparison),
    IsNull(bool),
    Not,
    And,
    Or,
    Xor,
    JumpUnlessTrue(usize),
    JumpUnlessEqual(usize),
    Jump(usize),
    Drop,
}

fn append_list_operand(list: &crate::GqlListParameter, bytes: &mut Vec<u8>) {
    bytes.push(52);
    let payload = list.canonical_bytes();
    bytes.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    bytes.extend_from_slice(payload);
}

/// Immutable checked scalar program. It owns no database, parameter map,
/// authority, source callback or mutable execution frame.
#[derive(Clone, PartialEq, Eq)]
pub struct GraphIntegerExpression {
    code: Box<[Instruction]>,
    stack_entries: usize,
}
impl core::fmt::Debug for GraphIntegerExpression {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GraphIntegerExpression")
            .field("instructions", &self.code.len())
            .field("definition", &"[REDACTED]")
            .finish()
    }
}
impl GraphIntegerExpression {
    /// Validate all stack shapes and operand types, including unreachable
    /// branches, before compiling. Compilation and evaluation are iterative.
    /// The final result must be integer/null; Boolean-to-integer casts are not
    /// implicit. Existing arithmetic-only definitions retain their bytecode.
    pub fn prepare(ops: &[GraphIntegerOp]) -> Result<Self, GraphIntegerBuildError> {
        compile::prepare(ops)
    }

    /// Admit an integer, float, Boolean, text or null root, including dynamic columns.
    pub fn prepare_scalar(ops: &[GraphIntegerOp]) -> Result<Self, GraphIntegerBuildError> {
        compile::prepare_scalar(ops)
    }

    /// Recognize only a direct property-column prefix test, after parameters
    /// have become admitted scalar literals. Computed and nested forms stay out.
    pub(crate) fn starts_with_literal(&self) -> Option<(usize, &str)> {
        match self.code.as_ref() {
            [
                Instruction::ScalarColumn(column),
                Instruction::Scalar(value),
                Instruction::StartsWith,
            ] => match value.value() {
                CanonicalScalar::Text(text) => Some((*column, text.as_str())),
                _ => None,
            },
            _ => None,
        }
    }

    /// A direct column membership test over already bound scalar literals.
    /// Computed members, NOT, and arithmetic stay in the ordinary evaluator:
    /// using them as an access bound could suppress a required exception.
    /// Borrow payloads from the checked definition; inspecting the bound does
    /// not allocate a second list or evaluate a database value.
    pub(crate) fn scalar_membership_literals(
        &self,
    ) -> Option<(usize, impl Iterator<Item = Cow<'_, CanonicalScalar>>)> {
        let (column, literals, bound) = match self.code.as_ref() {
            [
                Instruction::ScalarColumn(column),
                Instruction::InParameter(list),
            ] => (column, &[][..], list.values()),
            [
                Instruction::ScalarColumn(column),
                literals @ ..,
                Instruction::InList { members },
            ] if literals.len() == *members => (column, literals, &[][..]),
            _ => return None,
        };
        if !literals.iter().all(|instruction| {
            matches!(
                instruction,
                Instruction::Literal(_) | Instruction::Scalar(_) | Instruction::Truth(_)
            )
        }) {
            return None;
        }
        Some((
            *column,
            literals
                .iter()
                .map(|instruction| match instruction {
                    Instruction::Literal(value) => {
                        Cow::Owned(value.map_or(CanonicalScalar::Null, CanonicalScalar::Int))
                    }
                    Instruction::Scalar(value) => Cow::Borrowed(value.value()),
                    Instruction::Truth(value) => {
                        Cow::Owned(value.map_or(CanonicalScalar::Null, CanonicalScalar::Bool))
                    }
                    _ => unreachable!("membership members were checked above"),
                })
                .chain(bound.iter().map(|value| match value {
                    GraphValue::Scalar(value) => Cow::Borrowed(value),
                    _ => unreachable!("bound membership admitted scalar members"),
                })),
        ))
    }

    /// The element offsets (Local) this program reads; each must lie within
    /// the element scopes enclosing it (fgdb-20foe).
    pub fn referenced_locals(&self) -> impl Iterator<Item = usize> + '_ {
        self.code.iter().filter_map(|op| match op {
            Instruction::Local(offset) => Some(*offset),
            _ => None,
        })
    }

    /// Every input column this program reads, scalar or element.
    pub fn referenced_columns(&self) -> impl Iterator<Item = usize> + '_ {
        self.code.iter().filter_map(|op| match op {
            Instruction::Column(column)
            | Instruction::ScalarColumn(column)
            | Instruction::IdentityColumn { column, .. }
            | Instruction::PresenceColumn(column) => Some(*column),
            _ => None,
        })
    }

    /// Preserve this checked program when its input row moves one column.
    /// Lexical locals and branch targets address different coordinate spaces.
    pub(crate) fn with_relocated_column<E>(
        &self,
        from: usize,
        to: usize,
        mut checkpoint: impl FnMut() -> Result<(), E>,
    ) -> Result<Self, E> {
        let mut code = Vec::new();
        for instruction in &self.code {
            checkpoint()?;
            let mut instruction = instruction.clone();
            match &mut instruction {
                Instruction::Column(slot)
                | Instruction::ScalarColumn(slot)
                | Instruction::IdentityColumn { column: slot, .. }
                | Instruction::PresenceColumn(slot)
                    if *slot == from =>
                {
                    *slot = to
                }
                _ => {}
            }
            code.push(instruction);
        }
        Ok(Self {
            code: code.into_boxed_slice(),
            stack_entries: self.stack_entries,
        })
    }

    /// Bound preparation-time or governed dependency inspection without
    /// materializing this program's canonical transcript.
    pub(crate) fn instruction_count(&self) -> usize {
        self.code.len()
    }

    /// Whether a `+` here may join a List (fgdb-bqri3): an Add or a text
    /// Concat, which evaluate_value_with_control applies to a List input.
    pub fn joins_values(&self) -> bool {
        self.code.iter().any(|op| {
            matches!(
                op,
                Instruction::Concat
                    | Instruction::Binary(GraphIntegerBinary::Add)
                    | Instruction::NumericBinary(GraphIntegerBinary::Add)
            )
        })
    }

    /// The input columns read as scalars; each must admit a scalar.
    pub fn scalar_columns(&self) -> impl Iterator<Item = usize> + '_ {
        self.code.iter().filter_map(|op| match op {
            Instruction::Column(column) | Instruction::ScalarColumn(column) => Some(*column),
            _ => None,
        })
    }

    /// The input columns read for id()/elementId(); each must admit a vertex
    /// or an edge (fgdb-j687q).
    pub fn element_columns(&self) -> impl Iterator<Item = usize> + '_ {
        self.code.iter().filter_map(|op| match op {
            Instruction::IdentityColumn { column, .. } => Some(*column),
            _ => None,
        })
    }

    /// Reserve the finite private frame before allocation, then checkpoint
    /// every executed instruction, including branches. Unselected CASE arms
    /// and COALESCE fallbacks do no arithmetic or column lookup here. The
    /// enclosing selection still owns eager storage reads and source failures.
    pub fn evaluate_with_control<E>(
        &self,
        values: &[GraphValue],
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<Option<i64>, GraphIntegerEvaluationError<E>> {
        scalar_integer(&self.evaluate_scalar_with_control(values, control)?).map_err(|kind| {
            GraphIntegerEvaluationError::Value(GraphIntegerError {
                instruction: self.code.len(),
                kind,
            })
        })
    }

    /// Evaluate borrowed inputs without copying their payloads. Each payload
    /// scan is charged in work units; new payload storage is reserved through
    /// ScratchEntry checkpoints before allocation, including the owned return.
    pub fn evaluate_scalar_with_control<E>(
        &self,
        values: &[GraphValue],
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<CanonicalScalar, GraphIntegerEvaluationError<E>> {
        let value = self.evaluate_loaded_with_control(
            values.len(),
            |column| match values.get(column) {
                Some(GraphValue::Scalar(value)) => Ok(ExpressionCell::Scalar(Cow::Borrowed(value))),
                Some(_) => Err(GraphIntegerErrorKind::NonScalar),
                None => Err(GraphIntegerErrorKind::MissingColumn),
            },
            |column| element_identity(values.get(column)),
            control,
        )?;
        let ExpressionCell::Scalar(value) = value else {
            unreachable!("ordinary scalar inputs cannot produce exact aggregate cells")
        };
        if let Cow::Borrowed(value) = &value {
            charge_payload(scalar_payload_bytes(value), true, control)?;
        }
        Ok(value.into_owned())
    }

    /// As evaluate_scalar_with_control, except that a List input may meet
    /// `+` or SIZE: openCypher concatenates two lists and appends or prepends
    /// any other value, while SIZE counts top-level members. A Path input
    /// may meet LENGTH, which counts hops without copying the path. Comparisons
    /// preserve the value language's three-valued collection semantics. A
    /// text predicate over a List or Map input is NULL, as over any non-text
    /// value. Unsupported operations still refuse the collection.
    pub fn evaluate_value_with_control<E>(
        &self,
        values: &[GraphValue],
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<GraphValue, GraphIntegerEvaluationError<E>> {
        let value = self.evaluate_loaded_with_control(
            values.len(),
            |column| match values.get(column) {
                Some(GraphValue::Scalar(value)) => Ok(ExpressionCell::Scalar(Cow::Borrowed(value))),
                Some(
                    value @ (GraphValue::List(_) | GraphValue::Map { .. } | GraphValue::Path(_)),
                ) => Ok(ExpressionCell::Composite(Cow::Borrowed(value))),
                Some(_) => Err(GraphIntegerErrorKind::NonScalar),
                None => Err(GraphIntegerErrorKind::MissingColumn),
            },
            |column| element_identity(values.get(column)),
            control,
        )?;
        match value {
            ExpressionCell::Scalar(value) => {
                if let Cow::Borrowed(value) = &value {
                    charge_payload(scalar_payload_bytes(value), true, control)?;
                }
                Ok(GraphValue::Scalar(value.into_owned()))
            }
            // Only a join (list_plus) makes a composite result. A List, Map
            // or Path an input only passes through (coalesce, CASE) still refuses, as
            // the scalar loader does, so only a joining program, which
            // value_type admits as Stored, ever answers a List.
            ExpressionCell::Composite(Cow::Owned(value)) => Ok(value),
            ExpressionCell::Composite(Cow::Borrowed(_)) => {
                Err(GraphIntegerEvaluationError::Value(GraphIntegerError {
                    instruction: self.code.len(),
                    kind: GraphIntegerErrorKind::NonScalar,
                }))
            }
            ExpressionCell::Count(_) | ExpressionCell::Integer(_) | ExpressionCell::Average(_) => {
                unreachable!("ordinary inputs cannot produce exact aggregate cells")
            }
        }
    }

    /// Execute the same bytecode over scalar-compatible loaded cells. Exact
    /// operands widen arithmetic to checked i128; scalar-only arithmetic still
    /// checks i64 bounds. Returned payloads remain borrowed until their caller
    /// reserves storage for an owned output. `width` is the loaded row's
    /// width: a Local(k) element loads column `width - 1 - k`. `load_element`
    /// answers only IdentityColumn: the identity of the vertex or edge a column
    /// holds, None for NULL. Every other instruction reads scalars through
    /// `load`, so no element ever reaches the stack (fgdb-j687q).
    pub(crate) fn evaluate_loaded_with_control<'a, E>(
        &'a self,
        width: usize,
        mut load: impl FnMut(usize) -> Result<ExpressionCell<'a>, GraphIntegerErrorKind>,
        mut load_element: impl FnMut(usize) -> Result<Option<u128>, GraphIntegerErrorKind>,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<ExpressionCell<'a>, GraphIntegerEvaluationError<E>> {
        // Keep the caller's error outside the VM, so its complete instruction
        // body and payload helpers are shared across control-error types too.
        // No error is cloned, boxed, or given a stronger lifetime bound.
        let mut refusal = None;
        let result = self.evaluate_loaded_dyn(width, &mut load, &mut load_element, &mut |event| {
            control(event).map_err(|source| {
                refusal = Some(source);
            })
        });
        result.map_err(|error| match error {
            GraphIntegerEvaluationError::Value(error) => GraphIntegerEvaluationError::Value(error),
            GraphIntegerEvaluationError::Control(()) => GraphIntegerEvaluationError::Control(
                refusal.expect("VM control errors originate in the caller's control"),
            ),
        })
    }

    #[inline(never)]
    fn evaluate_loaded_dyn<'a>(
        &'a self,
        width: usize,
        load: &mut dyn FnMut(usize) -> Result<ExpressionCell<'a>, GraphIntegerErrorKind>,
        load_element: &mut dyn FnMut(usize) -> Result<Option<u128>, GraphIntegerErrorKind>,
        mut control: &mut dyn FnMut(GlaExecutionEvent) -> Result<(), ()>,
    ) -> Result<ExpressionCell<'a>, GraphIntegerEvaluationError<()>> {
        let control = &mut control;
        for _ in 0..self.stack_entries {
            control(GlaExecutionEvent::ScratchEntry)
                .map_err(GraphIntegerEvaluationError::Control)?;
        }
        let mut stack: Vec<ExpressionCell<'a>> = Vec::with_capacity(self.stack_entries);
        let mut at = 0;
        while let Some(op) = self.code.get(at) {
            control(GlaExecutionEvent::Work).map_err(GraphIntegerEvaluationError::Control)?;
            let failure = |kind| {
                GraphIntegerEvaluationError::Value(GraphIntegerError {
                    instruction: at,
                    kind,
                })
            };
            match op {
                Instruction::Column(column) | Instruction::ScalarColumn(column) => {
                    let value = load(*column).map_err(|kind| {
                        failure(
                            if matches!(op, Instruction::Column(_))
                                && kind == GraphIntegerErrorKind::NonScalar
                            {
                                GraphIntegerErrorKind::NonInteger
                            } else {
                                kind
                            },
                        )
                    })?;
                    if matches!(op, Instruction::Column(_)) {
                        value.integer().map_err(failure)?;
                    }
                    stack.push(value);
                }
                Instruction::Local(offset) => {
                    let column = width
                        .checked_sub(offset + 1)
                        .ok_or_else(|| failure(GraphIntegerErrorKind::MissingColumn))?;
                    let value = match load(column) {
                        // A computed endpoint may be a vertex, but an
                        // immediate NULL test observes only its presence.
                        // Keep every other consumer's scalar-domain check;
                        // the local's producer is still evaluated once.
                        Err(GraphIntegerErrorKind::NonScalar)
                            if matches!(self.code.get(at + 1), Some(Instruction::IsNull(_))) =>
                        {
                            CanonicalScalar::Bool(true).into()
                        }
                        value => value.map_err(failure)?,
                    };
                    stack.push(value);
                }
                Instruction::IdentityColumn { column, text } => {
                    let value = match load_element(*column).map_err(failure)? {
                        None => CanonicalScalar::Null,
                        Some(identity) if *text => {
                            control(GlaExecutionEvent::ScratchEntry)
                                .map_err(GraphIntegerEvaluationError::Control)?;
                            make_text(&identity.to_string(), at, control)?
                        }
                        Some(identity) => CanonicalScalar::Int(
                            i64::try_from(identity)
                                .map_err(|_| failure(GraphIntegerErrorKind::Overflow))?,
                        ),
                    };
                    stack.push(value.into());
                }
                Instruction::PresenceColumn(column) => {
                    // An element or path a scalar loader refuses is present;
                    // only its NULL-ness reaches the stack.
                    let present = match load(*column) {
                        Ok(value) => !value.is_null(),
                        Err(GraphIntegerErrorKind::NonScalar) => true,
                        Err(kind) => return Err(failure(kind)),
                    };
                    stack.push(
                        if present {
                            CanonicalScalar::Bool(true)
                        } else {
                            CanonicalScalar::Null
                        }
                        .into(),
                    );
                }
                Instruction::Scalar(value) => {
                    stack.push(ExpressionCell::Scalar(Cow::Borrowed(value.value())));
                }
                Instruction::Literal(value) => stack.push(integer_scalar(*value).into()),
                Instruction::Truth(value) => stack.push(boolean_scalar(*value).into()),
                Instruction::Unary(op) | Instruction::NumericUnary(op) => {
                    let value = stack.last_mut().expect("validated unary stack");
                    let averaged = value.round_average();
                    if (averaged || matches!(self.code[at], Instruction::NumericUnary(_)))
                        && let Some(result) = numeric::unary(*op, value).map_err(failure)?
                    {
                        *value = result.into();
                        at += 1;
                        continue;
                    }
                    let number = value.integer().map_err(failure)?;
                    let result = match number {
                        None => None,
                        Some(number) => Some(
                            match op {
                                GraphIntegerUnary::Plus => Some(number),
                                GraphIntegerUnary::Negate => number.checked_neg(),
                                GraphIntegerUnary::Abs => number.checked_abs(),
                            }
                            .ok_or_else(|| failure(GraphIntegerErrorKind::Overflow))?,
                        ),
                    };
                    *value = ExpressionCell::from_integer(
                        result,
                        !matches!(value, ExpressionCell::Scalar(_)),
                    )
                    .map_err(failure)?;
                }
                Instruction::Binary(op) | Instruction::NumericBinary(op) => {
                    let mut right = stack.pop().expect("validated right operand");
                    let left = stack.last_mut().expect("validated left operand");
                    if *op == GraphIntegerBinary::Add && (left.is_list() || right.is_list()) {
                        let joined = list_plus(left, &right, at, control)?;
                        *left = joined;
                        at += 1;
                        continue;
                    }
                    // `+` over a text concatenates, as the value language's
                    // sum_value does. Only an operand typed at preparation
                    // compiles to Concat; a dynamically typed one (`n.a + n.b`,
                    // a WITH alias, a reduce accumulator) reaches Add here.
                    if *op == GraphIntegerBinary::Add && (left.is_text() || right.is_text()) {
                        *left = concat_cells(left, &right, at, control)?.into();
                        at += 1;
                        continue;
                    }
                    // Arithmetic rounds each average operand once; NULLIF is
                    // an equality and keeps it exact.
                    let averaged = *op != GraphIntegerBinary::NullIf
                        && (left.round_average() | right.round_average());
                    if averaged || matches!(self.code[at], Instruction::NumericBinary(_)) {
                        if *op == GraphIntegerBinary::NullIf {
                            // Equality stays exact; do not round an integer
                            // merely to decide whether NULLIF should retain it.
                            numeric::check(left).map_err(failure)?;
                            numeric::check(&right).map_err(failure)?;
                            if compare_cells(IntegerComparison::Equal, left, &right, at, control)?
                                == Some(true)
                            {
                                *left = CanonicalScalar::Null.into();
                            }
                            at += 1;
                            continue;
                        }
                        // A temporal operand takes openCypher's temporal
                        // arithmetic (TCK Temporal8) before the binary64 kernel.
                        if let (ExpressionCell::Scalar(a), ExpressionCell::Scalar(b)) =
                            (&*left, &right)
                            && let Some(result) =
                                crate::set_ops::temporal_arithmetic(*op, a.as_ref(), b.as_ref())
                                    .map_err(failure)?
                        {
                            *left = result.into();
                            at += 1;
                            continue;
                        }
                        if let Some(result) = numeric::binary(*op, left, &right).map_err(failure)? {
                            *left = result.into();
                            at += 1;
                            continue;
                        }
                    }
                    let a = left.integer().map_err(failure)?;
                    let b = right.integer().map_err(failure)?;
                    if *op == GraphIntegerBinary::NullIf {
                        if a.is_some() && a == b {
                            *left = CanonicalScalar::Null.into();
                        }
                    } else {
                        let exact = !matches!(left, ExpressionCell::Scalar(_))
                            || !matches!(right, ExpressionCell::Scalar(_));
                        *left = if exact {
                            ExpressionCell::from_integer(
                                apply_exact_binary(*op, a, b).map_err(failure)?,
                                true,
                            )
                            .map_err(failure)?
                        } else {
                            let narrow = |value| {
                                i64::try_from(value).expect("scalar integer operands are i64")
                            };
                            integer_scalar(
                                apply_binary(*op, a.map(narrow), b.map(narrow)).map_err(failure)?,
                            )
                            .into()
                        };
                    }
                }
                Instruction::JumpIfPresent(target) => {
                    if !stack.last().expect("validated coalesce operand").is_null() {
                        at = *target;
                        continue;
                    }
                    let _ = stack.pop();
                }
                Instruction::Compare(comparison) => {
                    let right = stack.pop().expect("validated comparison right operand");
                    let left = stack.last_mut().expect("validated comparison left operand");
                    let result = compare_cells(*comparison, left, &right, at, control)?;
                    *left = boolean_scalar(result).into();
                }
                Instruction::IsNull(is_null) => {
                    let value = stack.last_mut().expect("validated null operand");
                    *value = CanonicalScalar::Bool(value.is_null() == *is_null).into();
                }
                Instruction::Not => {
                    let value = stack.last_mut().expect("validated Boolean operand");
                    *value = boolean_scalar(value.boolean().map_err(failure)?.map(|value| !value))
                        .into();
                }
                Instruction::And | Instruction::Or | Instruction::Xor => {
                    let right = stack.pop().expect("validated Boolean right operand");
                    let left = stack.last_mut().expect("validated Boolean left operand");
                    let a = left.boolean().map_err(failure)?;
                    let b = right.boolean().map_err(failure)?;
                    let result = if matches!(op, Instruction::Xor) {
                        // Three-valued XOR has no short circuit: either
                        // unknown side makes the result unknown.
                        a.zip(b).map(|(a, b)| a != b)
                    } else if matches!(op, Instruction::And) {
                        if a == Some(false) || b == Some(false) {
                            Some(false)
                        } else if a.is_none() || b.is_none() {
                            None
                        } else {
                            Some(true)
                        }
                    } else if a == Some(true) || b == Some(true) {
                        Some(true)
                    } else if a.is_none() || b.is_none() {
                        None
                    } else {
                        Some(false)
                    };
                    *left = boolean_scalar(result).into();
                }
                Instruction::Matches(regex) => {
                    let value = stack.last_mut().expect("validated text operand");
                    let result = if let Some(text) = value.text().map_err(failure)? {
                        // The Pike VM takes at most one step per character and
                        // instruction; charge that bound before running it.
                        let steps = text
                            .len()
                            .checked_mul(regex.program_len())
                            .ok_or_else(|| failure(GraphIntegerErrorKind::Overflow))?;
                        charge_payload(steps, false, control)?;
                        // Two thread sets and the epsilon-closure stack are
                        // bounded by the checked program. Admit their slots
                        // before the matcher allocates, including empty text.
                        for _ in 0..regex.program_len() {
                            control(GlaExecutionEvent::ScratchEntry)
                                .map_err(GraphIntegerEvaluationError::Control)?;
                        }
                        Some(regex.is_match(text))
                    } else {
                        None
                    };
                    *value = boolean_scalar(result).into();
                }
                Instruction::ToText | Instruction::ToInteger => {
                    let value = stack.last_mut().expect("validated conversion operand");
                    let result = convert(value, matches!(op, Instruction::ToText), at, control)?;
                    *value = result.into();
                }
                Instruction::ToBoolean => {
                    let value = stack.last_mut().expect("validated conversion operand");
                    let result = to_boolean(value, at, control)?;
                    *value = result.into();
                }
                Instruction::Power => {
                    let exponent = stack.pop().expect("validated exponent operand");
                    let base = stack.last_mut().expect("validated base operand");
                    let result = power(base, &exponent).map_err(failure)?;
                    *base = result.into();
                }
                Instruction::Atan2 => {
                    let x = stack.pop().expect("validated atan2 x operand");
                    let y = stack.last_mut().expect("validated atan2 y operand");
                    control(GlaExecutionEvent::Work)
                        .map_err(GraphIntegerEvaluationError::Control)?;
                    let result = atan2(y, &x).map_err(failure)?;
                    *y = result.into();
                }
                Instruction::RoundTo => {
                    let precision = stack.pop().expect("validated round precision operand");
                    let value = stack.last_mut().expect("validated round value operand");
                    control(GlaExecutionEvent::Work)
                        .map_err(GraphIntegerEvaluationError::Control)?;
                    let result = round_to(value, &precision, at, control)?;
                    *value = result.into();
                }
                Instruction::Numeric(function) => {
                    let value = stack.last_mut().expect("validated numeric operand");
                    let result = numeric(value, *function, at, control)?;
                    *value = result.into();
                }
                Instruction::Upper
                | Instruction::Lower
                | Instruction::Trim
                | Instruction::LTrim
                | Instruction::RTrim
                | Instruction::CharLength
                | Instruction::Length
                | Instruction::Size => {
                    let value = stack.last_mut().expect("validated text operand");
                    if matches!(op, Instruction::Length)
                        && let ExpressionCell::Composite(path) = value
                        && let GraphValue::Path(path) = path.as_ref()
                    {
                        *value = CanonicalScalar::Int(
                            i64::try_from(path.len())
                                .map_err(|_| failure(GraphIntegerErrorKind::Overflow))?,
                        )
                        .into();
                        at += 1;
                        continue;
                    }
                    if matches!(op, Instruction::Size)
                        && let ExpressionCell::Composite(collection) = value
                    {
                        let members = collection
                            .as_list()
                            .ok_or_else(|| failure(GraphIntegerErrorKind::NonScalar))?
                            .len();
                        *value = CanonicalScalar::Int(
                            i64::try_from(members)
                                .map_err(|_| failure(GraphIntegerErrorKind::Overflow))?,
                        )
                        .into();
                        at += 1;
                        continue;
                    }
                    let result = if let Some(text) = value.text().map_err(failure)? {
                        charge_payload(text.len(), false, control)?;
                        match op {
                            Instruction::CharLength | Instruction::Length | Instruction::Size => {
                                CanonicalScalar::Int(
                                    i64::try_from(text.chars().count())
                                        .map_err(|_| failure(GraphIntegerErrorKind::Overflow))?,
                                )
                            }
                            Instruction::Trim => make_text(text.trim(), at, control)?,
                            Instruction::LTrim => make_text(text.trim_start(), at, control)?,
                            Instruction::RTrim => make_text(text.trim_end(), at, control)?,
                            _ => {
                                // Unicode case mapping expands a scalar by at most three
                                // times its UTF-8 bytes. Reserve before str allocates.
                                let bound = text
                                    .len()
                                    .checked_mul(3)
                                    .ok_or_else(|| failure(GraphIntegerErrorKind::Overflow))?;
                                charge_payload(bound, true, control)?;
                                let mapped = if matches!(op, Instruction::Upper) {
                                    text.to_uppercase()
                                } else {
                                    text.to_lowercase()
                                };
                                make_text(&mapped, at, control)?
                            }
                        }
                    } else {
                        CanonicalScalar::Null
                    };
                    *value = result.into();
                }
                Instruction::Concat
                | Instruction::StartsWith
                | Instruction::EndsWith
                | Instruction::Contains => {
                    let right = stack.pop().expect("validated text right operand");
                    let left = stack.last_mut().expect("validated text left operand");
                    // `n.tags + 'x'` compiles to Concat; over a List it appends.
                    if matches!(op, Instruction::Concat) {
                        *left = if left.is_list() || right.is_list() {
                            list_plus(left, &right, at, control)?
                        } else {
                            concat_cells(left, &right, at, control)?.into()
                        };
                        at += 1;
                        continue;
                    }
                    let a = predicate_text(left.text()).map_err(failure)?;
                    let b = predicate_text(right.text()).map_err(failure)?;
                    let result = if let (Some(a), Some(b)) = (a, b) {
                        charge_payload(a.len(), false, control)?;
                        charge_payload(b.len(), false, control)?;
                        match op {
                            Instruction::StartsWith => CanonicalScalar::Bool(a.starts_with(b)),
                            Instruction::EndsWith => CanonicalScalar::Bool(a.ends_with(b)),
                            _ => CanonicalScalar::Bool(a.contains(b)),
                        }
                    } else {
                        CanonicalScalar::Null
                    };
                    *left = result.into();
                }
                Instruction::Substring
                | Instruction::SubstringFrom
                | Instruction::CypherSubstring
                | Instruction::CypherSubstringToEnd => {
                    let length =
                        matches!(op, Instruction::Substring | Instruction::CypherSubstring)
                            .then(|| stack.pop().expect("validated substring length"));
                    let start = stack.pop().expect("validated substring start");
                    let value = stack.last_mut().expect("validated substring text");
                    let text = value.text().map_err(failure)?;
                    let start = start.integer().map_err(failure)?;
                    // Without a length, SUBSTRING runs to the end of the text.
                    let length = match length {
                        Some(length) => length.integer().map_err(failure)?,
                        None => Some(i128::MAX),
                    };
                    if length.is_some_and(|length| length < 0) {
                        return Err(failure(GraphIntegerErrorKind::InvalidSubstring));
                    }
                    // openCypher's comma form counts from 0 and refuses a
                    // negative start, as Neo4j does; SUBSTRING ... FROM counts
                    // from 1 and clamps (fgdb-qkeq2).
                    let zero_based = matches!(
                        op,
                        Instruction::CypherSubstring | Instruction::CypherSubstringToEnd
                    );
                    if zero_based && start.is_some_and(|start| start < 0) {
                        return Err(failure(GraphIntegerErrorKind::InvalidSubstring));
                    }
                    let start = start.map(|start| start.saturating_add(i128::from(zero_based)));
                    let result =
                        if let (Some(text), Some(start), Some(length)) = (text, start, length) {
                            charge_payload(text.len(), false, control)?;
                            // Clamp exact positions outside the finite string domain
                            // without overflowing at either i128 boundary.
                            let begin = start.saturating_sub(1).max(0);
                            let end = start.saturating_add(length.saturating_sub(1)).max(0);
                            let mut first = text.len();
                            let mut last = text.len();
                            for (position, (byte, _)) in text.char_indices().enumerate() {
                                let position = position as i128;
                                if position == begin {
                                    first = byte;
                                }
                                if position == end {
                                    last = byte;
                                    break;
                                }
                            }
                            make_text(&text[first..last], at, control)?
                        } else {
                            CanonicalScalar::Null
                        };
                    *value = result.into();
                }
                Instruction::Left | Instruction::Right => {
                    let length = stack.pop().expect("validated left/right length");
                    let value = stack.last_mut().expect("validated left/right text");
                    let text = value.text().map_err(failure)?;
                    let length = length.integer().map_err(failure)?;
                    if length.is_some_and(|length| length < 0) {
                        return Err(failure(GraphIntegerErrorKind::InvalidSubstring));
                    }
                    let result = if let (Some(text), Some(length)) = (text, length) {
                        charge_payload(text.len(), false, control)?;
                        // A length beyond any text keeps all of it.
                        let length = usize::try_from(length).unwrap_or(usize::MAX);
                        let kept = if matches!(op, Instruction::Left) {
                            let end = text
                                .char_indices()
                                .nth(length)
                                .map_or(text.len(), |(byte, _)| byte);
                            &text[..end]
                        } else if length == 0 {
                            ""
                        } else {
                            let begin = text
                                .char_indices()
                                .rev()
                                .nth(length - 1)
                                .map_or(0, |(byte, _)| byte);
                            &text[begin..]
                        };
                        make_text(kept, at, control)?
                    } else {
                        CanonicalScalar::Null
                    };
                    *value = result.into();
                }
                Instruction::Replace => {
                    let replacement = stack.pop().expect("validated replacement text");
                    let search = stack.pop().expect("validated search text");
                    let value = stack.last_mut().expect("validated replaced text");
                    let text = value.text().map_err(failure)?;
                    let search = search.text().map_err(failure)?;
                    let replacement = replacement.text().map_err(failure)?;
                    let result = if let (Some(text), Some(search), Some(replacement)) =
                        (text, search, replacement)
                    {
                        // Counting the occurrences is one scan; it sizes the
                        // result, reserved before the second scan builds it.
                        charge_payload(text.len(), false, control)?;
                        charge_payload(search.len(), false, control)?;
                        charge_payload(replacement.len(), false, control)?;
                        let count = text.matches(search).count();
                        let size = count
                            .checked_mul(replacement.len())
                            .and_then(|added| {
                                (text.len() - count * search.len()).checked_add(added)
                            })
                            .ok_or_else(|| failure(GraphIntegerErrorKind::Overflow))?;
                        charge_payload(text.len(), false, control)?;
                        charge_payload(size, true, control)?;
                        make_text(&text.replace(search, replacement), at, control)?
                    } else {
                        CanonicalScalar::Null
                    };
                    *value = result.into();
                }
                Instruction::InList { members } => {
                    let base = stack.len() - *members - 1;
                    let mut result = Some(false);
                    for candidate in &stack[base + 1..] {
                        let equal = compare_cells(
                            IntegerComparison::Equal,
                            &stack[base],
                            candidate,
                            at,
                            control,
                        )?;
                        if equal == Some(true) {
                            result = Some(true);
                        } else if equal.is_none() && result != Some(true) {
                            result = None;
                        }
                    }
                    stack.truncate(base);
                    stack.push(boolean_scalar(result).into());
                }
                Instruction::InParameter(list) => {
                    let left = stack.last_mut().expect("validated membership probe");
                    let mut result = Some(false);
                    for member in list.values() {
                        control(GlaExecutionEvent::Work)
                            .map_err(GraphIntegerEvaluationError::Control)?;
                        let GraphValue::Scalar(member) = member else {
                            unreachable!("bound membership admitted scalar members")
                        };
                        let right = ExpressionCell::Scalar(Cow::Borrowed(member));
                        match compare_cells(IntegerComparison::Equal, left, &right, at, control)? {
                            Some(true) => result = Some(true),
                            None if result != Some(true) => result = None,
                            _ => {}
                        }
                    }
                    *left = boolean_scalar(result).into();
                }
                Instruction::JumpUnlessTrue(target) => {
                    let condition = stack.pop().expect("validated CASE condition");
                    if condition.boolean().map_err(failure)? != Some(true) {
                        at = *target;
                        continue;
                    }
                }
                Instruction::JumpUnlessEqual(target) => {
                    let candidate = stack.pop().expect("validated WHEN operand");
                    let selector = stack.last().expect("validated CASE selector");
                    if compare_cells(IntegerComparison::Equal, selector, &candidate, at, control)?
                        != Some(true)
                    {
                        at = *target;
                        continue;
                    }
                    let _ = stack.pop();
                }
                Instruction::Jump(target) => {
                    at = *target;
                    continue;
                }
                Instruction::Drop => {
                    let _ = stack.pop().expect("validated unmatched selector");
                }
            }
            debug_assert!(stack.len() <= self.stack_entries);
            at += 1;
        }
        debug_assert_eq!(stack.len(), 1);
        let value = stack.pop().expect("one validated scalar result");
        value.check_scalar().map_err(|kind| {
            GraphIntegerEvaluationError::Value(GraphIntegerError {
                instruction: self.code.len(),
                kind,
            })
        })?;
        Ok(value)
    }

    /// Value-bearing application transcript. Existing instruction tags remain
    /// unchanged; added closed tags encode exact conditional jump targets and
    /// three-valued tests. This is not a durable scalar format or host numeric
    /// environment. No unexecuted literal or input is omitted from identity.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = b"fgdb:checked-integer-expression:v1\0".to_vec();
        bytes.extend_from_slice(&(self.code.len() as u64).to_be_bytes());
        for instruction in &self.code {
            match instruction {
                Instruction::Column(column) => {
                    bytes.push(0);
                    bytes.extend_from_slice(&(*column as u64).to_be_bytes());
                }
                Instruction::Literal(value) => {
                    bytes.extend_from_slice(&[1, u8::from(value.is_some())]);
                    if let Some(value) = value {
                        bytes.extend_from_slice(&value.to_be_bytes());
                    }
                }
                Instruction::Unary(op) | Instruction::NumericUnary(op) => {
                    bytes.extend_from_slice(&[
                        if matches!(instruction, Instruction::NumericUnary(_)) {
                            31
                        } else {
                            2
                        },
                        match op {
                            GraphIntegerUnary::Plus => 0,
                            GraphIntegerUnary::Negate => 1,
                            GraphIntegerUnary::Abs => 2,
                        },
                    ])
                }
                Instruction::Binary(op) | Instruction::NumericBinary(op) => bytes
                    .extend_from_slice(&[
                        if matches!(instruction, Instruction::NumericBinary(_)) {
                            32
                        } else {
                            3
                        },
                        match op {
                            GraphIntegerBinary::Add => 0,
                            GraphIntegerBinary::Subtract => 1,
                            GraphIntegerBinary::Multiply => 2,
                            GraphIntegerBinary::Divide => 3,
                            GraphIntegerBinary::Remainder => 4,
                            GraphIntegerBinary::NullIf => 5,
                        },
                    ]),
                Instruction::JumpIfPresent(target) => {
                    bytes.push(4);
                    bytes.extend_from_slice(&(*target as u64).to_be_bytes());
                }
                Instruction::Truth(value) => bytes.extend_from_slice(&[
                    5,
                    match value {
                        None => 0,
                        Some(false) => 1,
                        Some(true) => 2,
                    },
                ]),
                Instruction::Compare(comparison) => {
                    bytes.extend_from_slice(&[
                        6,
                        match comparison {
                            IntegerComparison::Equal => 0,
                            IntegerComparison::NotEqual => 1,
                            IntegerComparison::Less => 2,
                            IntegerComparison::LessOrEqual => 3,
                            IntegerComparison::Greater => 4,
                            IntegerComparison::GreaterOrEqual => 5,
                        },
                    ]);
                    crate::set_ops::projection::membership::append_comparison_semantics(
                        *comparison,
                        &mut bytes,
                    );
                }
                Instruction::IsNull(is_null) => bytes.extend_from_slice(&[7, u8::from(*is_null)]),
                Instruction::Not => bytes.push(8),
                Instruction::And => bytes.push(9),
                Instruction::Or => bytes.push(10),
                Instruction::Xor => bytes.push(36),
                Instruction::JumpUnlessTrue(target) => {
                    bytes.push(11);
                    bytes.extend_from_slice(&(*target as u64).to_be_bytes());
                }
                Instruction::JumpUnlessEqual(target) => {
                    bytes.push(12);
                    bytes.extend_from_slice(&(*target as u64).to_be_bytes());
                }
                Instruction::Jump(target) => {
                    bytes.push(13);
                    bytes.extend_from_slice(&(*target as u64).to_be_bytes());
                }
                Instruction::Drop => bytes.push(14),
                Instruction::Scalar(value) => {
                    bytes.push(15);
                    let value = value.canonical_value_bytes();
                    bytes.extend_from_slice(&(value.len() as u64).to_be_bytes());
                    bytes.extend_from_slice(value);
                }
                Instruction::ScalarColumn(column) => {
                    bytes.push(16);
                    bytes.extend_from_slice(&(*column as u64).to_be_bytes());
                }
                Instruction::Upper => bytes.push(17),
                Instruction::Lower => bytes.push(18),
                Instruction::Trim => bytes.push(19),
                Instruction::LTrim => bytes.push(50),
                Instruction::RTrim => bytes.push(51),
                Instruction::CharLength => bytes.push(20),
                Instruction::Length => bytes.push(47),
                Instruction::Size => bytes.push(46),
                Instruction::ToText => bytes.push(27),
                Instruction::ToInteger => bytes.push(28),
                Instruction::ToBoolean => bytes.push(37),
                Instruction::Power => bytes.push(38),
                Instruction::Atan2 => bytes.push(39),
                Instruction::RoundTo => bytes.push(49),
                Instruction::Numeric(function) => bytes.extend_from_slice(&[34, function.tag()]),
                Instruction::Matches(regex) => {
                    bytes.push(29);
                    let source = regex.source().as_bytes();
                    bytes.extend_from_slice(&(source.len() as u64).to_be_bytes());
                    bytes.extend_from_slice(source);
                }
                Instruction::Substring => bytes.push(21),
                Instruction::SubstringFrom => bytes.push(40),
                Instruction::CypherSubstring => bytes.push(44),
                Instruction::CypherSubstringToEnd => bytes.push(45),
                Instruction::Left => bytes.push(41),
                Instruction::Right => bytes.push(42),
                Instruction::Replace => bytes.push(43),
                Instruction::Concat => bytes.push(22),
                Instruction::StartsWith => bytes.push(23),
                Instruction::EndsWith => bytes.push(24),
                Instruction::Contains => bytes.push(25),
                Instruction::InList { members } => {
                    bytes.push(26);
                    bytes.extend_from_slice(&(*members as u64).to_be_bytes());
                }
                Instruction::InParameter(list) => append_list_operand(list, &mut bytes),
                Instruction::Local(offset) => {
                    bytes.push(30);
                    bytes.extend_from_slice(&(*offset as u64).to_be_bytes());
                }
                Instruction::IdentityColumn { column, text } => {
                    bytes.extend_from_slice(&[35, u8::from(*text)]);
                    bytes.extend_from_slice(&(*column as u64).to_be_bytes());
                }
                Instruction::PresenceColumn(column) => {
                    bytes.push(48);
                    bytes.extend_from_slice(&(*column as u64).to_be_bytes());
                }
            }
        }
        bytes
    }
}

fn integer_scalar(value: Option<i64>) -> CanonicalScalar {
    value.map_or(CanonicalScalar::Null, CanonicalScalar::Int)
}

fn boolean_scalar(value: Option<bool>) -> CanonicalScalar {
    value.map_or(CanonicalScalar::Null, CanonicalScalar::Bool)
}

fn scalar_integer(value: &CanonicalScalar) -> Result<Option<i64>, GraphIntegerErrorKind> {
    match value {
        CanonicalScalar::Null => Ok(None),
        CanonicalScalar::Int(value) => Ok(Some(*value)),
        _ => Err(GraphIntegerErrorKind::NonInteger),
    }
}

fn scalar_boolean(value: &CanonicalScalar) -> Result<Option<bool>, GraphIntegerErrorKind> {
    match value {
        CanonicalScalar::Null => Ok(None),
        CanonicalScalar::Bool(value) => Ok(Some(*value)),
        _ => Err(GraphIntegerErrorKind::NonBoolean),
    }
}

/// openCypher: STARTS WITH, ENDS WITH and CONTAINS over a scalar that is not
/// text are NULL, as they are in WHERE (TCK String8-10 [8]). Concatenation
/// still requires text.
fn predicate_text(
    text: Result<Option<&str>, GraphIntegerErrorKind>,
) -> Result<Option<&str>, GraphIntegerErrorKind> {
    match text {
        Err(GraphIntegerErrorKind::NonText) => Ok(None),
        text => text,
    }
}

fn scalar_text(value: &CanonicalScalar) -> Result<Option<&str>, GraphIntegerErrorKind> {
    match value {
        CanonicalScalar::Null => Ok(None),
        CanonicalScalar::Text(value) => Ok(Some(value.as_str())),
        _ => Err(GraphIntegerErrorKind::NonText),
    }
}

fn scalar_payload_bytes(value: &CanonicalScalar) -> usize {
    match value {
        CanonicalScalar::Text(value) => value
            .len()
            .saturating_add(value.canonical_sort_key().map_or(0, <[u8]>::len)),
        CanonicalScalar::Bytes(value) => value.as_slice().len(),
        CanonicalScalar::Timestamp(value) => value.zone().map_or(0, |zone| zone.identifier().len()),
        _ => 0,
    }
}

fn charge_payload<E>(
    bytes: usize,
    allocate: bool,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<(), GraphIntegerEvaluationError<E>> {
    for _ in 0..bytes.div_ceil(GRAPH_VALUE_PAYLOAD_UNIT_BYTES) {
        control(GlaExecutionEvent::Work).map_err(GraphIntegerEvaluationError::Control)?;
        if allocate {
            control(GlaExecutionEvent::ScratchEntry)
                .map_err(GraphIntegerEvaluationError::Control)?;
        }
    }
    Ok(())
}

/// openCypher toString / toInteger (fgdb-j687q). NULL stays NULL. Text that
/// is not an i64 literal converts to NULL under toInteger, as openCypher
/// defines it. Decimal conversion stays exact: toString uses the canonical
/// fixed-scale spelling and toInteger truncates its scale-18 coefficient
/// toward zero without a binary64 intermediate. Bytes remain a typed
/// failure; an exact average converts as its correctly rounded binary64.
/// openCypher `base ^ exponent` (TCK Precedence2, Return2 [1]): a float, NULL
/// when either operand is. A Count or wide sum, or a non-number, is an error;
/// an exact average is its correctly rounded binary64 (fgdb-y255t). The
/// exponent must be integral (a fractional one is NonInteger, never a host
/// `powf`, whose last bit differs across platforms).
///
/// An integer base to a non-negative integer power is computed exactly and
/// rounded once, so `4 ^ 18` is exactly 68719476736.0. Any other integral
/// exponent multiplies by squaring with checked binary64 steps: deterministic
/// on every target, though not always the correctly rounded power. A
/// non-finite result is Overflow, as every float operation here.
fn power(
    base: &ExpressionCell<'_>,
    exponent: &ExpressionCell<'_>,
) -> Result<CanonicalScalar, GraphIntegerErrorKind> {
    use fgdb_types::CanonicalF64;

    let number = |cell: &ExpressionCell<'_>| match cell {
        ExpressionCell::Scalar(value) => match value.as_ref() {
            CanonicalScalar::Null => Ok(None),
            CanonicalScalar::Int(value) => {
                Ok(Some((Some(*value), CanonicalF64::from_i64_rounded(*value))))
            }
            CanonicalScalar::Float(value) => Ok(Some((None, *value))),
            _ => Err(GraphIntegerErrorKind::IncompatibleOperands),
        },
        ExpressionCell::Average(average) => Ok(Some((None, average.binary64()))),
        _ => Err(GraphIntegerErrorKind::IncompatibleOperands),
    };
    let (base, exponent) = (number(base)?, number(exponent)?);
    let (Some((base_int, base)), Some((exponent_int, exponent))) = (base, exponent) else {
        return Ok(CanonicalScalar::Null);
    };
    let exponent = match exponent_int {
        Some(exponent) => exponent,
        None => {
            let value = exponent.get();
            if !value.is_finite() || value.fract() != 0.0 || value.abs() > f64::from(i32::MAX) {
                return Err(GraphIntegerErrorKind::NonInteger);
            }
            // Integral and within i32, so this conversion is exact.
            value as i64
        }
    };
    if let (Some(base), Ok(exponent)) = (base_int, u32::try_from(exponent))
        && let Some(exact) = i128::from(base).checked_pow(exponent)
    {
        // Rust rounds an i128 to the nearest binary64, ties to even.
        return Ok(CanonicalScalar::Float(CanonicalF64::new(exact as f64)));
    }
    let overflow = |_| GraphIntegerErrorKind::Overflow;
    let one = CanonicalF64::from_i64_rounded(1);
    let (mut result, mut square, mut remaining) = (one, base, exponent.unsigned_abs());
    while remaining > 0 {
        if remaining & 1 == 1 {
            result = result.checked_mul(square).map_err(overflow)?;
        }
        remaining >>= 1;
        if remaining > 0 {
            square = square.checked_mul(square).map_err(overflow)?;
        }
    }
    if exponent < 0 {
        result = one.checked_div(result).map_err(|error| match error {
            fgdb_types::FloatArithmeticError::DivisionByZero => {
                GraphIntegerErrorKind::DivisionByZero
            }
            _ => GraphIntegerErrorKind::Overflow,
        })?;
    }
    Ok(CanonicalScalar::Float(result))
}

/// A numeric cell as the nearest binary64: counts, integers and exact
/// averages round once; a float is itself. None for NULL.
fn binary64(
    cell: &ExpressionCell<'_>,
) -> Result<Option<fgdb_types::CanonicalF64>, GraphIntegerErrorKind> {
    use fgdb_types::ExactBinary64Sum;
    let integer = |value: i128| {
        let mut exact = ExactBinary64Sum::new();
        exact.add_integer(value);
        exact.sum()
    };
    Ok(Some(match cell {
        ExpressionCell::Count(value) => integer(i128::from(*value)),
        ExpressionCell::Integer(value) => integer(*value),
        ExpressionCell::Average(average) => average.binary64(),
        ExpressionCell::Scalar(scalar) => match scalar.as_ref() {
            CanonicalScalar::Null => return Ok(None),
            CanonicalScalar::Int(value) => integer(i128::from(*value)),
            CanonicalScalar::Float(value) => *value,
            _ => return Err(GraphIntegerErrorKind::IncompatibleOperands),
        },
        ExpressionCell::Composite(_) => return Err(GraphIntegerErrorKind::NonScalar),
    }))
}

/// A pinned kernel's refusal: a pole divides by zero, a finite argument whose
/// result leaves binary64 overflows, as the arithmetic kernel reports them.
fn kernel_error(error: fgdb_types::FloatArithmeticError) -> GraphIntegerErrorKind {
    match error {
        fgdb_types::FloatArithmeticError::DivisionByZero => GraphIntegerErrorKind::DivisionByZero,
        fgdb_types::FloatArithmeticError::Overflow
        | fgdb_types::FloatArithmeticError::NonFinite => GraphIntegerErrorKind::Overflow,
    }
}

/// openCypher atan2(y, x) by the pinned kernel; NULL when either is NULL.
fn atan2(
    y: &ExpressionCell<'_>,
    x: &ExpressionCell<'_>,
) -> Result<CanonicalScalar, GraphIntegerErrorKind> {
    let (Some(y), Some(x)) = (binary64(y)?, binary64(x)?) else {
        return Ok(CanonicalScalar::Null);
    };
    y.atan2(x).map(CanonicalScalar::Float).map_err(kernel_error)
}

/// openCypher toBoolean (TCK TypeConversion1): NULL stays NULL, a Boolean is
/// itself, and the text `true` or `false` in any case converts. Any other
/// text is NULL, untrimmed (`' tru '` is NULL). An integer is FALSE only at
/// zero, as in Neo4j. A float, an average or any other value is an error.
fn to_boolean<E>(
    cell: &ExpressionCell<'_>,
    instruction: usize,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<CanonicalScalar, GraphIntegerEvaluationError<E>> {
    let failure =
        |kind| GraphIntegerEvaluationError::Value(GraphIntegerError { instruction, kind });
    Ok(match cell {
        ExpressionCell::Count(value) => CanonicalScalar::Bool(*value != 0),
        ExpressionCell::Integer(value) => CanonicalScalar::Bool(*value != 0),
        ExpressionCell::Average(_) => {
            return Err(failure(GraphIntegerErrorKind::IncompatibleOperands));
        }
        ExpressionCell::Composite(_) => return Err(failure(GraphIntegerErrorKind::NonScalar)),
        ExpressionCell::Scalar(value) => match value.as_ref() {
            CanonicalScalar::Null => CanonicalScalar::Null,
            CanonicalScalar::Bool(value) => CanonicalScalar::Bool(*value),
            CanonicalScalar::Int(value) => CanonicalScalar::Bool(*value != 0),
            CanonicalScalar::Text(text) => {
                let text = text.as_str();
                charge_payload(text.len(), false, control)?;
                if text.eq_ignore_ascii_case("true") {
                    CanonicalScalar::Bool(true)
                } else if text.eq_ignore_ascii_case("false") {
                    CanonicalScalar::Bool(false)
                } else {
                    CanonicalScalar::Null
                }
            }
            _ => return Err(failure(GraphIntegerErrorKind::IncompatibleOperands)),
        },
    })
}

fn convert<E>(
    cell: &ExpressionCell<'_>,
    to_text: bool,
    instruction: usize,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<CanonicalScalar, GraphIntegerEvaluationError<E>> {
    let failure =
        |kind| GraphIntegerEvaluationError::Value(GraphIntegerError { instruction, kind });
    let number = match cell {
        ExpressionCell::Count(value) => i128::from(*value),
        ExpressionCell::Integer(value) => *value,
        // openCypher avg is a Float: convert its correctly rounded binary64
        // (fgdb-y255t).
        ExpressionCell::Average(average) => {
            let float = CanonicalScalar::Float(average.binary64()).into();
            return convert(&float, to_text, instruction, control);
        }
        ExpressionCell::Composite(_) => return Err(failure(GraphIntegerErrorKind::NonScalar)),
        ExpressionCell::Scalar(value) => match value.as_ref() {
            CanonicalScalar::Null => return Ok(CanonicalScalar::Null),
            CanonicalScalar::Int(value) => i128::from(*value),
            CanonicalScalar::Bool(value) => {
                return if to_text {
                    make_text(if *value { "true" } else { "false" }, instruction, control)
                } else {
                    Ok(CanonicalScalar::Int(i64::from(*value)))
                };
            }
            CanonicalScalar::Text(text) => {
                let text = text.as_str();
                return if to_text {
                    make_text(text, instruction, control)
                } else {
                    charge_payload(text.len(), false, control)?;
                    // openCypher parses the text as a number and truncates a
                    // fraction toward zero: toInteger('2.9') is 2 (TCK
                    // TypeConversion2 [4], [5]). Text that is not a finite
                    // number, or does not fit an i64, is NULL.
                    Ok(match text.parse::<i64>() {
                        Ok(integer) => CanonicalScalar::Int(integer),
                        Err(_) => text
                            .parse::<f64>()
                            .ok()
                            .filter(|value| value.is_finite())
                            .and_then(|value| {
                                fgdb_types::CanonicalF64::new(value)
                                    .checked_to_i64_truncated()
                                    .ok()
                            })
                            .map_or(CanonicalScalar::Null, CanonicalScalar::Int),
                    })
                };
            }
            CanonicalScalar::Float(value) => {
                return if to_text {
                    // Binary64's shortest decimal spelling has a fixed small
                    // bound. Formatting owns a String before make_text sees it.
                    control(GlaExecutionEvent::ScratchEntry)
                        .map_err(GraphIntegerEvaluationError::Control)?;
                    make_text(&float_text(*value), instruction, control)
                } else {
                    match value.checked_to_i64_truncated() {
                        Ok(integer) => Ok(CanonicalScalar::Int(integer)),
                        Err(fgdb_types::FloatArithmeticError::Overflow) => {
                            Err(failure(GraphIntegerErrorKind::Overflow))
                        }
                        Err(_) => Ok(CanonicalScalar::Null),
                    }
                };
            }
            CanonicalScalar::Decimal(value) => {
                if to_text {
                    // The fixed-scale decimal spelling is bounded by its
                    // canonical profile. Reserve the temporary formatter and
                    // then the returned text payload under the same evaluator.
                    control(GlaExecutionEvent::ScratchEntry)
                        .map_err(GraphIntegerEvaluationError::Control)?;
                    return make_text(&value.to_string(), instruction, control);
                }
                let unit = 10_i128.pow(fgdb_types::STRICT_PORTABLE_DECIMAL_SCALE);
                let integer = value.coefficient() / unit;
                return i64::try_from(integer)
                    .map(CanonicalScalar::Int)
                    .map_err(|_| failure(GraphIntegerErrorKind::Overflow));
            }
            // toString of a temporal value is its ISO 8601 text with the
            // java.time spelling (fgdb-txbg9); a temporal value is not a number.
            CanonicalScalar::Date(_)
            | CanonicalScalar::LocalTime(_)
            | CanonicalScalar::Time(_)
            | CanonicalScalar::LocalDateTime(_)
            | CanonicalScalar::Timestamp(_)
            | CanonicalScalar::Duration(_)
                if to_text =>
            {
                // At most a zone's 255 bytes past the fixed temporal text;
                // make_text reserves the payload of what formatting built.
                control(GlaExecutionEvent::ScratchEntry)
                    .map_err(GraphIntegerEvaluationError::Control)?;
                let text = match value.as_ref() {
                    CanonicalScalar::Date(value) => value.to_string(),
                    CanonicalScalar::LocalTime(value) => value.to_string(),
                    CanonicalScalar::Time(value) => value.to_string(),
                    CanonicalScalar::LocalDateTime(value) => value.to_string(),
                    CanonicalScalar::Duration(value) => value.to_string(),
                    CanonicalScalar::Timestamp(value) => {
                        crate::set_ops::timestamp_text(value).map_err(failure)?
                    }
                    _ => unreachable!("the arm admits only temporal kinds"),
                };
                return make_text(&text, instruction, control);
            }
            _ => return Err(failure(GraphIntegerErrorKind::IncompatibleOperands)),
        },
    };
    if to_text {
        // An i128 spelling fits in 40 bytes, but formatting allocates before
        // make_text's payload reservation. Keep that temporary governed too.
        control(GlaExecutionEvent::ScratchEntry).map_err(GraphIntegerEvaluationError::Control)?;
        make_text(&number.to_string(), instruction, control)
    } else {
        i64::try_from(number)
            .map(CanonicalScalar::Int)
            .map_err(|_| failure(GraphIntegerErrorKind::Overflow))
    }
}

/// openCypher toString of a float: the shortest text that reads back as the
/// same binary64 (`1.0`, `0.1`, `1e100`), and Infinity/-Infinity/NaN.
fn float_text(value: fgdb_types::CanonicalF64) -> String {
    let value = value.get();
    if value.is_nan() {
        "NaN".to_owned()
    } else if value.is_infinite() {
        if value > 0.0 { "Infinity" } else { "-Infinity" }.to_owned()
    } else {
        format!("{value:?}")
    }
}

/// Neo4j's `round(value, precision)`: the value's shortest decimal spelling
/// (the digits toString writes) rounded half away from zero to `precision`
/// fraction digits, read back as the nearest binary64, as
/// `BigDecimal.valueOf(value).setScale(precision, HALF_UP).doubleValue()`
/// is. It is decimal rounding: 1.005 rounds to 1.01 although its binary64
/// lies below the tie. Integers, counts and averages become the nearest
/// binary64 first, as in the one-operand functions; text refuses. NaN and the
/// infinities are unchanged, a rounded zero is +0.0, a negative precision is
/// NumberOutOfRange, and NULL in either operand is NULL.
fn round_to<E>(
    cell: &ExpressionCell<'_>,
    precision: &ExpressionCell<'_>,
    instruction: usize,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<CanonicalScalar, GraphIntegerEvaluationError<E>> {
    use fgdb_types::CanonicalF64;
    let failure =
        |kind| GraphIntegerEvaluationError::Value(GraphIntegerError { instruction, kind });
    if let ExpressionCell::Scalar(value) = cell
        && matches!(value.as_ref(), CanonicalScalar::Text(_))
    {
        return Err(failure(GraphIntegerErrorKind::IncompatibleOperands));
    }
    let CanonicalScalar::Float(value) =
        numeric(cell, GraphNumericFunction::ToFloat, instruction, control)?
    else {
        return Ok(CanonicalScalar::Null);
    };
    let Some(precision) = precision.integer().map_err(failure)? else {
        return Ok(CanonicalScalar::Null);
    };
    if precision < 0 {
        return Err(failure(GraphIntegerErrorKind::NumberOutOfRange));
    }
    let value = value.get();
    if !value.is_finite() {
        return Ok(CanonicalScalar::Float(CanonicalF64::new(value)));
    }
    if value == 0.0 {
        // BigDecimal has no negative zero.
        return Ok(CanonicalScalar::Float(CanonicalF64::new(0.0)));
    }
    // `d.ddde±x`: the shortest digits that read back as the value, so the
    // value is the integer of `digits` times 10^(exponent + 1 - len).
    control(GlaExecutionEvent::ScratchEntry).map_err(GraphIntegerEvaluationError::Control)?;
    let spelled = format!("{:e}", value.abs());
    let (mantissa, exponent) = spelled
        .split_once('e')
        .expect("LowerExp writes an exponent");
    let digits: Vec<u8> = mantissa.bytes().filter(u8::is_ascii_digit).collect();
    let exponent: i128 = exponent
        .parse()
        .expect("LowerExp writes a decimal exponent");
    // The digits at or above 10^-precision.
    let kept = (exponent + 1).saturating_add(precision);
    if kept >= digits.len() as i128 {
        return Ok(CanonicalScalar::Float(CanonicalF64::new(value)));
    }
    let (mut rounded, up) = match usize::try_from(kept) {
        Ok(kept) => (digits[..kept].to_vec(), digits[kept] >= b'5'),
        // Every digit lies below 10^-precision, and the first dropped one
        // is an implicit zero.
        Err(_) => (Vec::new(), false),
    };
    if up {
        // Half away from zero on the magnitude; a carry may add a digit in
        // front, which leaves the scale below unchanged.
        match rounded.iter().rposition(|digit| *digit != b'9') {
            Some(at) => {
                rounded[at] += 1;
                rounded[at + 1..].fill(b'0');
            }
            None => {
                rounded.fill(b'0');
                rounded.insert(0, b'1');
            }
        }
    }
    if rounded.iter().all(|digit| *digit == b'0') {
        return Ok(CanonicalScalar::Float(CanonicalF64::new(0.0)));
    }
    let scale = exponent + 1 - kept.max(0);
    let sign = if value < 0.0 { "-" } else { "" };
    let rounded = core::str::from_utf8(&rounded).expect("ASCII digits");
    let result: f64 = format!("{sign}{rounded}e{scale}")
        .parse()
        .expect("a finite decimal reads back");
    Ok(CanonicalScalar::Float(CanonicalF64::new(result)))
}

/// The one-operand numeric functions. Integers (counts and exact averages
/// too) become the nearest binary64 first; numeric text is toFloat's alone.
/// Finite values use the integer-only binary64 kernel, rounding once, and
/// exp, log, log10 and the trigonometric functions its pinned kernels. NaN
/// and the infinities follow IEEE 754; an argument outside a function's real
/// domain is NaN (sqrt or log of a negative, asin(2)); a pole (log 0, cot 0)
/// is DivisionByZero and a finite overflow (exp 710) Overflow, as arithmetic
/// reports them. NULL is NULL.
fn numeric<E>(
    cell: &ExpressionCell<'_>,
    function: GraphNumericFunction,
    instruction: usize,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<CanonicalScalar, GraphIntegerEvaluationError<E>> {
    use fgdb_types::{CanonicalF64, ExactBinary64Sum};
    let failure =
        |kind| GraphIntegerEvaluationError::Value(GraphIntegerError { instruction, kind });
    let incompatible = || failure(GraphIntegerErrorKind::IncompatibleOperands);
    let integer = |value: i128| {
        let mut exact = ExactBinary64Sum::new();
        exact.add_integer(value);
        exact.sum()
    };
    let value = match cell {
        ExpressionCell::Count(value) => integer(i128::from(*value)),
        ExpressionCell::Integer(value) => integer(*value),
        ExpressionCell::Average(average) => average.binary64(),
        ExpressionCell::Composite(_) => return Err(failure(GraphIntegerErrorKind::NonScalar)),
        ExpressionCell::Scalar(scalar) => match scalar.as_ref() {
            CanonicalScalar::Null => return Ok(CanonicalScalar::Null),
            CanonicalScalar::Int(value) => integer(i128::from(*value)),
            CanonicalScalar::Float(value) => *value,
            CanonicalScalar::Text(text) if function == GraphNumericFunction::ToFloat => {
                let text = text.as_str();
                charge_payload(text.len(), false, control)?;
                return Ok(text
                    .trim()
                    .parse::<f64>()
                    .map_or(CanonicalScalar::Null, |value| {
                        CanonicalScalar::Float(CanonicalF64::new(value))
                    }));
            }
            _ => return Err(incompatible()),
        },
    };
    control(GlaExecutionEvent::Work).map_err(GraphIntegerEvaluationError::Control)?;
    let finite = value.get().is_finite();
    let kernel = |result: Result<CanonicalF64, fgdb_types::FloatArithmeticError>| {
        result.map_err(|error| failure(kernel_error(error)))
    };
    let one = CanonicalF64::from_i64_rounded(1);
    let result = match function {
        GraphNumericFunction::Sign => {
            // NaN has no sign and is 0, as Java's (long) Math.signum(NaN).
            let value = value.get();
            return Ok(CanonicalScalar::Int(if value > 0.0 {
                1
            } else if value < 0.0 {
                -1
            } else {
                0
            }));
        }
        GraphNumericFunction::ToFloat => value,
        GraphNumericFunction::Floor
        | GraphNumericFunction::Ceil
        | GraphNumericFunction::Round
        | GraphNumericFunction::Degrees
        | GraphNumericFunction::Radians
            if !finite =>
        {
            value
        }
        GraphNumericFunction::Floor => value.checked_floor().map_err(|_| incompatible())?,
        GraphNumericFunction::Ceil => value.checked_ceil().map_err(|_| incompatible())?,
        GraphNumericFunction::Round => value.checked_round().map_err(|_| incompatible())?,
        GraphNumericFunction::Sqrt => match value.checked_sqrt() {
            Ok(root) => root,
            // +Infinity is its own root; NaN, -Infinity and negatives are NaN.
            Err(_) if value.get() == f64::INFINITY => value,
            Err(_) => CanonicalF64::new(f64::NAN),
        },
        GraphNumericFunction::Exp => kernel(value.exp())?,
        GraphNumericFunction::Log => kernel(value.ln())?,
        GraphNumericFunction::Log10 => kernel(value.log10())?,
        GraphNumericFunction::Sin => kernel(value.sin())?,
        GraphNumericFunction::Cos => kernel(value.cos())?,
        GraphNumericFunction::Tan => kernel(value.tan())?,
        GraphNumericFunction::Asin => kernel(value.asin())?,
        GraphNumericFunction::Acos => kernel(value.acos())?,
        GraphNumericFunction::Atan => kernel(value.atan())?,
        GraphNumericFunction::Cot => {
            // cot(0) is a pole, as 1 / 0 is; a NaN tangent stays NaN.
            let tangent = kernel(value.tan())?;
            if tangent.get().is_nan() {
                tangent
            } else {
                kernel(one.checked_div(tangent))?
            }
        }
        // Java's toDegrees and toRadians: one multiplication by the binary64
        // nearest 180/pi (0x404CA5DC1A63C1F8) or pi/180 (0x3F91DF46A2529D39).
        GraphNumericFunction::Degrees => {
            kernel(value.checked_mul(CanonicalF64::new(f64::from_bits(0x404C_A5DC_1A63_C1F8))))?
        }
        GraphNumericFunction::Radians => {
            kernel(value.checked_mul(CanonicalF64::new(f64::from_bits(0x3F91_DF46_A252_9D39))))?
        }
        GraphNumericFunction::Haversin => {
            let cosine = kernel(value.cos())?;
            if cosine.get().is_nan() {
                cosine
            } else {
                let two = CanonicalF64::from_i64_rounded(2);
                kernel(one.checked_sub(cosine).and_then(|gap| gap.checked_div(two)))?
            }
        }
    };
    Ok(CanonicalScalar::Float(result))
}

/// The identity an IdentityColumn reads from one loaded row value: a vertex
/// or an edge has one, NULL has none, anything else is not an element.
pub(crate) fn element_identity(
    value: Option<&GraphValue>,
) -> Result<Option<u128>, GraphIntegerErrorKind> {
    match value {
        Some(GraphValue::Vertex(vertex)) => Ok(Some(vertex.0)),
        Some(GraphValue::Edge(edge)) => Ok(Some(edge.0)),
        Some(GraphValue::Scalar(CanonicalScalar::Null)) => Ok(None),
        Some(_) => Err(GraphIntegerErrorKind::IncompatibleOperands),
        None => Err(GraphIntegerErrorKind::MissingColumn),
    }
}

fn make_text<E>(
    text: &str,
    instruction: usize,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<CanonicalScalar, GraphIntegerEvaluationError<E>> {
    charge_payload(text.len(), true, control)?;
    CanonicalScalar::ucs_basic_text(text).map_err(|_| {
        GraphIntegerEvaluationError::Value(GraphIntegerError {
            instruction,
            kind: GraphIntegerErrorKind::TextConstruction,
        })
    })
}

/// `left || right`, or `+` meeting a text: NULL when either side is NULL,
/// otherwise both sides must be text (NonText). Both payloads are scanned and
/// the joined text is reserved before it exists.
fn concat_cells<E>(
    left: &ExpressionCell<'_>,
    right: &ExpressionCell<'_>,
    instruction: usize,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<CanonicalScalar, GraphIntegerEvaluationError<E>> {
    let failure =
        |kind| GraphIntegerEvaluationError::Value(GraphIntegerError { instruction, kind });
    let a = left.text().map_err(failure)?;
    let b = right.text().map_err(failure)?;
    let (Some(a), Some(b)) = (a, b) else {
        return Ok(CanonicalScalar::Null);
    };
    charge_payload(a.len(), false, control)?;
    charge_payload(b.len(), false, control)?;
    let size = (a.len())
        .checked_add(b.len())
        .ok_or_else(|| failure(GraphIntegerErrorKind::Overflow))?;
    charge_payload(size, true, control)?;
    let mut joined = String::with_capacity(size);
    joined.push_str(a);
    joined.push_str(b);
    make_text(&joined, instruction, control)
}

/// openCypher `+` with a List operand (fgdb-bqri3, as the value language's
/// sum_value, fgdb-c4i0d): NULL on either side is NULL, two lists
/// concatenate, and a list with any other value appends or prepends it. An
/// exact count or sum joins as its Int, an exact average as its binary64.
/// Every copied element is reserved before the joined list exists.
fn list_plus<'a, E>(
    left: &ExpressionCell<'a>,
    right: &ExpressionCell<'a>,
    instruction: usize,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<ExpressionCell<'a>, GraphIntegerEvaluationError<E>> {
    if left.is_null() || right.is_null() {
        return Ok(CanonicalScalar::Null.into());
    }
    let overflow = || {
        GraphIntegerEvaluationError::Value(GraphIntegerError {
            instruction,
            kind: GraphIntegerErrorKind::Overflow,
        })
    };
    let mut joined = Vec::new();
    for cell in [left, right] {
        if let ExpressionCell::Composite(value) = cell {
            // A List joins by its members; a Map is one member.
            let members = value
                .as_list()
                .unwrap_or_else(|| core::slice::from_ref(value.as_ref()));
            for value in members {
                joined.push(
                    value
                        .copy_with_control(control)
                        .map_err(GraphIntegerEvaluationError::Control)?,
                );
            }
        } else {
            // Keep variable-size payloads borrowed until their existing
            // admission succeeds. Fixed-size conversions retain their error
            // precedence before the first output-member event.
            let scalar = match cell {
                ExpressionCell::Scalar(value) => Cow::Borrowed(value.as_ref()),
                ExpressionCell::Count(value) => Cow::Owned(CanonicalScalar::Int(
                    i64::try_from(*value).map_err(|_| overflow())?,
                )),
                ExpressionCell::Integer(value) => Cow::Owned(CanonicalScalar::Int(
                    i64::try_from(*value).map_err(|_| overflow())?,
                )),
                ExpressionCell::Average(average) => {
                    Cow::Owned(CanonicalScalar::Float(average.binary64()))
                }
                ExpressionCell::Composite(_) => unreachable!("composites join as values below"),
            };
            control(GlaExecutionEvent::ScratchEntry)
                .map_err(GraphIntegerEvaluationError::Control)?;
            charge_payload(scalar_payload_bytes(scalar.as_ref()), true, control)?;
            joined.push(GraphValue::Scalar(scalar.into_owned()));
        }
    }
    control(GlaExecutionEvent::ScratchEntry).map_err(GraphIntegerEvaluationError::Control)?;
    Ok(ExpressionCell::Composite(Cow::Owned(GraphValue::List(
        joined.into_boxed_slice(),
    ))))
}

fn compare_cells<E>(
    comparison: IntegerComparison,
    left: &ExpressionCell<'_>,
    right: &ExpressionCell<'_>,
    instruction: usize,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<Option<bool>, GraphIntegerEvaluationError<E>> {
    use core::cmp::Ordering;

    if left.is_null() || right.is_null() {
        return Ok(None);
    }
    if let (ExpressionCell::Scalar(left), ExpressionCell::Scalar(right)) = (left, right) {
        return compare_scalars(comparison, left, right, instruction, control);
    }
    // A List, Map or Path compares as the value language compares it: two of them
    // element by element, and either against any other non-null value is
    // unequal (fgdb-v6ku6) and unordered.
    if let (ExpressionCell::Composite(left), ExpressionCell::Composite(right)) = (left, right) {
        use crate::set_ops::projection::membership;
        return match comparison {
            IntegerComparison::Equal => membership::equal(left, right, control),
            IntegerComparison::NotEqual => {
                membership::equal(left, right, control).map(|equal| equal.map(|equal| !equal))
            }
            _ => membership::order(comparison, left, right, control),
        }
        .map_err(GraphIntegerEvaluationError::Control);
    }
    if matches!(left, ExpressionCell::Composite(_)) || matches!(right, ExpressionCell::Composite(_))
    {
        return Ok(comparison.across_domains());
    }
    // Every other cell is a number: a count, a wide sum or an exact average.
    // It is unequal to a scalar of another domain (fgdb-v6ku6).
    if matches!(
        comparison,
        IntegerComparison::Equal | IntegerComparison::NotEqual
    ) && [left, right].into_iter().any(|cell| {
        matches!(cell, ExpressionCell::Scalar(value) if !crate::algebra::numeric_domain(value))
    }) {
        return Ok(comparison.across_domains());
    }
    let incompatible = |_| {
        GraphIntegerEvaluationError::Value(GraphIntegerError {
            instruction,
            kind: GraphIntegerErrorKind::IncompatibleOperands,
        })
    };
    let compare_float = |floating: fgdb_types::CanonicalF64, exact: &ExpressionCell<'_>| {
        let (numerator, denominator) = match exact {
            ExpressionCell::Average(average) => (average.numerator(), average.denominator()),
            _ => (
                exact
                    .integer()
                    .map_err(incompatible)?
                    .expect("nonnull integer operand"),
                1,
            ),
        };
        Ok::<_, GraphIntegerEvaluationError<E>>(
            floating.compare_rational(
                numerator,
                core::num::NonZeroU64::new(denominator)
                    .expect("aggregate fractions have positive denominators"),
            ),
        )
    };
    let order = if let Some(floating) = left.float() {
        compare_float(floating, right)?
    } else if let Some(floating) = right.float() {
        compare_float(floating, left)?.reverse()
    } else {
        match (left, right) {
            (ExpressionCell::Average(left), ExpressionCell::Average(right)) => left.cmp(right),
            (ExpressionCell::Average(left), right) => left.compare_integer(
                right
                    .integer()
                    .map_err(incompatible)?
                    .expect("nonnull integer operand"),
            ),
            (left, ExpressionCell::Average(right)) => right
                .compare_integer(
                    left.integer()
                        .map_err(incompatible)?
                        .expect("nonnull integer operand"),
                )
                .reverse(),
            (left, right) => left
                .integer()
                .map_err(incompatible)?
                .cmp(&right.integer().map_err(incompatible)?),
        }
    };
    Ok(Some(match comparison {
        IntegerComparison::Equal => order == Ordering::Equal,
        IntegerComparison::NotEqual => order != Ordering::Equal,
        IntegerComparison::Less => order == Ordering::Less,
        IntegerComparison::LessOrEqual => order != Ordering::Greater,
        IntegerComparison::Greater => order == Ordering::Greater,
        IntegerComparison::GreaterOrEqual => order != Ordering::Less,
    }))
}

fn compare_scalars<E>(
    comparison: IntegerComparison,
    left: &CanonicalScalar,
    right: &CanonicalScalar,
    instruction: usize,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<Option<bool>, GraphIntegerEvaluationError<E>> {
    if matches!(left, CanonicalScalar::Null) || matches!(right, CanonicalScalar::Null) {
        return Ok(None);
    }
    let numeric_pair = matches!(
        (left, right),
        (CanonicalScalar::Int(_), CanonicalScalar::Float(_))
            | (CanonicalScalar::Float(_), CanonicalScalar::Int(_))
    );
    // `=` and `<>` answer across value domains (fgdb-v6ku6). An ordering
    // across domains, and Decimal against Int or Float, remain typed errors.
    let across_domains = matches!(
        comparison,
        IntegerComparison::Equal | IntegerComparison::NotEqual
    ) && !(crate::algebra::numeric_domain(left)
        && crate::algebra::numeric_domain(right));
    if !numeric_pair
        && !across_domains
        && core::mem::discriminant(left) != core::mem::discriminant(right)
    {
        return Err(GraphIntegerEvaluationError::Value(GraphIntegerError {
            instruction,
            kind: GraphIntegerErrorKind::IncompatibleOperands,
        }));
    }
    // Reserve variable-size scans before invoking the shared comparator.
    charge_payload(scalar_payload_bytes(left), false, control)?;
    charge_payload(scalar_payload_bytes(right), false, control)?;
    Ok(comparison.evaluate_scalar_pair(Some(left), Some(right)))
}

fn apply_binary(
    op: GraphIntegerBinary,
    left: Option<i64>,
    right: Option<i64>,
) -> Result<Option<i64>, GraphIntegerErrorKind> {
    apply_exact_binary(op, left.map(i128::from), right.map(i128::from))?
        .map(|value| i64::try_from(value).map_err(|_| GraphIntegerErrorKind::Overflow))
        .transpose()
}

fn apply_exact_binary(
    op: GraphIntegerBinary,
    left: Option<i128>,
    right: Option<i128>,
) -> Result<Option<i128>, GraphIntegerErrorKind> {
    if op == GraphIntegerBinary::NullIf {
        return Ok(if left.is_some() && left == right {
            None
        } else {
            left
        });
    }
    let (Some(left), Some(right)) = (left, right) else {
        return Ok(None);
    };
    if right == 0
        && matches!(
            op,
            GraphIntegerBinary::Divide | GraphIntegerBinary::Remainder
        )
    {
        return Err(GraphIntegerErrorKind::DivisionByZero);
    }
    let result = match op {
        GraphIntegerBinary::Add => left.checked_add(right),
        GraphIntegerBinary::Subtract => left.checked_sub(right),
        GraphIntegerBinary::Multiply => left.checked_mul(right),
        GraphIntegerBinary::Divide => left.checked_div(right),
        GraphIntegerBinary::Remainder if right == -1 => Some(0),
        GraphIntegerBinary::Remainder => left.checked_rem(right),
        GraphIntegerBinary::NullIf => unreachable!("NULLIF handled before null propagation"),
    };
    result.map(Some).ok_or(GraphIntegerErrorKind::Overflow)
}

#[cfg(test)]
mod tests {
    use super::*;
    use GraphIntegerOp::{Binary, Coalesce, Column, Literal, Unary};

    #[test]
    fn bound_membership_borrows_a_constant_frame_and_meters_every_member() {
        let large = 9_007_199_254_740_993_i64;
        let members = crate::GqlListParameter::new(vec![
            GraphValue::Scalar(CanonicalScalar::Int(large)),
            GraphValue::Scalar(CanonicalScalar::Null),
            GraphValue::Scalar(CanonicalScalar::Int(large)),
        ])
        .unwrap();
        let compact = GraphIntegerExpression::prepare_scalar(&[
            GraphIntegerOp::ScalarColumn(0),
            GraphIntegerOp::InParameter(members),
        ])
        .unwrap();
        assert_eq!(compact.stack_entries, 1);
        let (column, literals) = compact.scalar_membership_literals().unwrap();
        assert_eq!(column, 0);
        assert_eq!(literals.count(), 3);
        let legacy = GraphIntegerExpression::prepare_scalar(&[
            GraphIntegerOp::ScalarColumn(0),
            Literal(Some(large)),
            Literal(None),
            Literal(Some(large)),
            GraphIntegerOp::InList { members: 3 },
        ])
        .unwrap();
        for (probe, expected) in [
            (CanonicalScalar::Int(large), CanonicalScalar::Bool(true)),
            (
                CanonicalScalar::Float(fgdb_types::CanonicalF64::new(large as f64)),
                CanonicalScalar::Null,
            ),
            (CanonicalScalar::Null, CanonicalScalar::Null),
        ] {
            let row = [GraphValue::Scalar(probe)];
            let mut work = 0usize;
            let result = compact
                .evaluate_scalar_with_control(&row, &mut |event| {
                    work += usize::from(event == GlaExecutionEvent::Work);
                    Ok::<_, ()>(())
                })
                .unwrap();
            assert_eq!(result, expected);
            assert_eq!(
                result,
                legacy
                    .evaluate_scalar_with_control(&row, &mut |_| Ok::<_, ()>(()))
                    .unwrap()
            );
            assert!(work >= 5);
            let mut seen = 0usize;
            assert!(matches!(
                compact.evaluate_scalar_with_control(&row, &mut |event| {
                    seen += usize::from(event == GlaExecutionEvent::Work);
                    if seen == work { Err(()) } else { Ok(()) }
                }),
                Err(GraphIntegerEvaluationError::Control(()))
            ));
        }
        let nested = crate::GqlListParameter::new(vec![GraphValue::List(Box::new([]))]).unwrap();
        assert!(
            GraphIntegerExpression::prepare_scalar(&[
                GraphIntegerOp::ScalarColumn(0),
                GraphIntegerOp::InParameter(nested),
            ])
            .is_err()
        );
    }

    #[test]
    fn list_scalar_copies_preserve_values_events_and_every_refusal_prefix() {
        use GlaExecutionEvent::{ScratchEntry, Work};

        let spelling = "é".repeat(65);
        let scalar = CanonicalScalar::ucs_basic_text(&spelling).unwrap();
        let empty = GraphValue::List(Box::new([]));
        let list = ExpressionCell::Composite(Cow::Borrowed(&empty));
        let member = ExpressionCell::Scalar(Cow::Borrowed(&scalar));
        let expected = GraphValue::List(Box::new([GraphValue::Scalar(scalar.clone())]));
        // One member, three 64-byte payload quanta, then the list shell.
        // These compatibility controls do not measure allocator placement;
        // the borrowed-to-owned source order establishes that boundary.
        let expected_events = [
            ScratchEntry,
            Work,
            ScratchEntry,
            Work,
            ScratchEntry,
            Work,
            ScratchEntry,
            ScratchEntry,
        ];
        for prepend in [false, true] {
            let (left, right) = if prepend {
                (&member, &list)
            } else {
                (&list, &member)
            };
            let mut events = Vec::new();
            let result = list_plus(left, right, 42, &mut |event| {
                events.push(event);
                Ok::<_, usize>(())
            })
            .unwrap();
            let ExpressionCell::Composite(value) = result else {
                panic!("a list/scalar sum returns a list");
            };
            assert_eq!(value.as_ref(), &expected);
            assert_eq!(events.as_slice(), &expected_events);
            for stop in 1..=expected_events.len() {
                let mut seen = Vec::new();
                let result = list_plus(left, right, 42, &mut |event| {
                    seen.push(event);
                    if seen.len() == stop {
                        Err(stop)
                    } else {
                        Ok(())
                    }
                });
                assert!(matches!(
                    result,
                    Err(GraphIntegerEvaluationError::Control(at)) if at == stop
                ));
                assert_eq!(seen.as_slice(), &expected_events[..stop]);
                assert_eq!(scalar_text(&scalar).unwrap(), Some(spelling.as_str()));
                assert_eq!(empty, GraphValue::List(Box::new([])));
            }
            let replay = list_plus(left, right, 42, &mut |_| Ok::<_, usize>(())).unwrap();
            let ExpressionCell::Composite(value) = replay else {
                panic!("a completed replay returns the full list");
            };
            assert_eq!(value.as_ref(), &expected);
        }
    }

    #[test]
    fn list_scalar_null_and_conversion_errors_keep_their_original_precedence() {
        let empty = GraphValue::List(Box::new([]));
        let list = ExpressionCell::Composite(Cow::Borrowed(&empty));
        for member in [
            ExpressionCell::Count(u64::MAX),
            ExpressionCell::Integer(i128::MAX),
        ] {
            for prepend in [false, true] {
                let (left, right) = if prepend {
                    (&member, &list)
                } else {
                    (&list, &member)
                };
                let mut events = 0;
                let result = list_plus(left, right, 42, &mut |_| {
                    events += 1;
                    Err::<(), _>(())
                });
                assert!(matches!(
                    result,
                    Err(GraphIntegerEvaluationError::Value(GraphIntegerError {
                        instruction: 42,
                        kind: GraphIntegerErrorKind::Overflow,
                    }))
                ));
                assert_eq!(events, 0);
            }
        }
        let null = ExpressionCell::Scalar(Cow::Owned(CanonicalScalar::Null));
        for (left, right) in [(&null, &list), (&list, &null)] {
            let mut events = 0;
            let result = list_plus(left, right, 42, &mut |_| {
                events += 1;
                Ok::<_, usize>(())
            })
            .unwrap();
            assert!(result.is_null());
            assert_eq!(events, 0);
        }
    }

    fn evaluate(
        ops: &[GraphIntegerOp],
        values: &[GraphValue],
    ) -> Result<Option<i64>, GraphIntegerError> {
        GraphIntegerExpression::prepare(ops)
            .unwrap()
            .evaluate_with_control(values, &mut |_| Ok::<_, ()>(()))
            .map_err(|error| match error {
                GraphIntegerEvaluationError::Value(error) => error,
                GraphIntegerEvaluationError::Control(()) => unreachable!("infallible test control"),
            })
    }

    #[test]
    fn template_transcripts_preserve_expression_meaning() {
        fn transcript(ops: &[GraphIntegerOp]) -> Vec<u8> {
            let mut bytes = Vec::new();
            for op in ops {
                op.append_template_transcript(&mut bytes);
            }
            bytes
        }
        let addition = [
            Literal(Some(8)),
            Literal(Some(2)),
            Binary(GraphIntegerBinary::Add),
        ];
        let subtraction = [
            Literal(Some(8)),
            Literal(Some(2)),
            Binary(GraphIntegerBinary::Subtract),
        ];
        assert_eq!(evaluate(&addition, &[]), Ok(Some(10)));
        assert_eq!(evaluate(&subtraction, &[]), Ok(Some(6)));
        assert_eq!(transcript(&addition), transcript(&addition.clone()));
        assert_ne!(transcript(&addition), transcript(&subtraction));
        assert_ne!(
            transcript(&[Literal(None)]),
            transcript(&[Literal(Some(0))])
        );
        assert_ne!(transcript(&[Column(0)]), transcript(&[Column(1)]));
        assert_ne!(transcript(&[GraphIntegerOp::Case]), transcript(&[Coalesce]));
        assert_ne!(
            transcript(&[GraphIntegerOp::InList { members: 1 }]),
            transcript(&[GraphIntegerOp::InList { members: 2 }]),
        );
    }

    #[test]
    fn arithmetic_matches_wide_integer_oracle_without_host_overflow() {
        let values = [
            i64::MIN,
            i64::MIN + 1,
            -4_000_000_000,
            -7,
            -1,
            0,
            1,
            7,
            4_000_000_000,
            i64::MAX - 1,
            i64::MAX,
        ];
        for left in values {
            for right in values {
                for op in [
                    GraphIntegerBinary::Add,
                    GraphIntegerBinary::Subtract,
                    GraphIntegerBinary::Multiply,
                    GraphIntegerBinary::Divide,
                    GraphIntegerBinary::Remainder,
                    GraphIntegerBinary::NullIf,
                ] {
                    let expected = if op == GraphIntegerBinary::NullIf {
                        Ok((left != right).then_some(left))
                    } else if right == 0
                        && matches!(
                            op,
                            GraphIntegerBinary::Divide | GraphIntegerBinary::Remainder
                        )
                    {
                        Err(GraphIntegerErrorKind::DivisionByZero)
                    } else {
                        let (a, b) = (i128::from(left), i128::from(right));
                        let result = match op {
                            GraphIntegerBinary::Add => a + b,
                            GraphIntegerBinary::Subtract => a - b,
                            GraphIntegerBinary::Multiply => a * b,
                            GraphIntegerBinary::Divide => a / b,
                            GraphIntegerBinary::Remainder => a % b,
                            GraphIntegerBinary::NullIf => unreachable!(),
                        };
                        i64::try_from(result)
                            .map(Some)
                            .map_err(|_| GraphIntegerErrorKind::Overflow)
                    };
                    assert_eq!(
                        apply_binary(op, Some(left), Some(right)),
                        expected,
                        "{op:?}, {left}, {right}"
                    );
                    assert_eq!(
                        evaluate(
                            &[Literal(Some(left)), Literal(Some(right)), Binary(op)],
                            &[]
                        )
                        .map_err(|e| e.kind),
                        expected
                    );
                }
            }
        }
    }

    #[test]
    fn coalesce_skips_only_its_own_fallback_and_nested_jump_targets_are_exact() {
        let bad = [
            Literal(Some(1)),
            Literal(Some(0)),
            Binary(GraphIntegerBinary::Divide),
        ];
        let mut ops = vec![Literal(Some(9))];
        ops.extend(bad);
        ops.push(Coalesce);
        assert_eq!(evaluate(&ops, &[]), Ok(Some(9)));
        ops[0] = Literal(None);
        assert_eq!(
            evaluate(&ops, &[]).unwrap_err().kind,
            GraphIntegerErrorKind::DivisionByZero
        );
        let ops = [
            Literal(None),
            Literal(None),
            Literal(Some(8)),
            Coalesce,
            Coalesce,
            Literal(Some(3)),
            Binary(GraphIntegerBinary::Subtract),
        ];
        assert_eq!(evaluate(&ops, &[]), Ok(Some(5)));
        let ops = [
            Literal(Some(8)),
            Column(usize::MAX),
            Coalesce,
            Literal(None),
            Literal(Some(2)),
            Coalesce,
            Binary(GraphIntegerBinary::Multiply),
        ];
        assert_eq!(evaluate(&ops, &[]), Ok(Some(16)));
        assert_eq!(
            evaluate(
                &[
                    Literal(None),
                    Literal(Some(0)),
                    Binary(GraphIntegerBinary::Divide)
                ],
                &[]
            ),
            Ok(None)
        );
        assert_eq!(
            evaluate(
                &[
                    Literal(None),
                    Literal(Some(5)),
                    Binary(GraphIntegerBinary::NullIf)
                ],
                &[]
            ),
            Ok(None)
        );
        assert_eq!(
            evaluate(
                &[
                    Literal(Some(5)),
                    Literal(None),
                    Binary(GraphIntegerBinary::NullIf)
                ],
                &[]
            ),
            Ok(Some(5))
        );
    }

    #[test]
    fn invalid_programs_and_noninteger_rows_are_typed_refusals() {
        assert_eq!(
            GraphIntegerExpression::prepare(&[]),
            Err(GraphIntegerBuildError::Empty)
        );
        for ops in [
            vec![Unary(GraphIntegerUnary::Negate)],
            vec![Literal(None), Coalesce],
        ] {
            assert!(matches!(
                GraphIntegerExpression::prepare(&ops),
                Err(GraphIntegerBuildError::MissingOperand { .. })
            ));
        }
        assert!(matches!(
            GraphIntegerExpression::prepare(&[Literal(None), Literal(None)]),
            Err(GraphIntegerBuildError::ExtraOperands { remaining: 2 })
        ));
        assert_eq!(
            evaluate(&[Column(0)], &[]).unwrap_err().kind,
            GraphIntegerErrorKind::MissingColumn
        );
        assert_eq!(
            evaluate(
                &[Column(0)],
                &[GraphValue::Scalar(CanonicalScalar::Bool(true))]
            )
            .unwrap_err()
            .kind,
            GraphIntegerErrorKind::NonInteger
        );
        for op in [GraphIntegerUnary::Negate, GraphIntegerUnary::Abs] {
            assert_eq!(
                evaluate(&[Literal(Some(i64::MIN)), Unary(op)], &[])
                    .unwrap_err()
                    .kind,
                GraphIntegerErrorKind::Overflow
            );
        }
        let mut ops = vec![Literal(Some(3))];
        ops.extend(std::iter::repeat_n(
            Unary(GraphIntegerUnary::Plus),
            MAX_GRAPH_INTEGER_INSTRUCTIONS - 1,
        ));
        assert_eq!(evaluate(&ops, &[]), Ok(Some(3)));
        ops.push(Unary(GraphIntegerUnary::Plus));
        assert!(matches!(
            GraphIntegerExpression::prepare(&ops),
            Err(GraphIntegerBuildError::TooManyInstructions { .. })
        ));
    }

    #[test]
    fn every_frame_and_instruction_checkpoint_refuses_without_reusing_state() {
        let ops = [
            Column(0),
            Literal(Some(2)),
            Coalesce,
            Literal(Some(3)),
            Binary(GraphIntegerBinary::Multiply),
            Literal(Some(-4)),
            Unary(GraphIntegerUnary::Abs),
            Binary(GraphIntegerBinary::Add),
        ];
        let expression = GraphIntegerExpression::prepare(&ops).unwrap();
        let values = [GraphValue::Scalar(CanonicalScalar::Null)];
        let mut count = 0;
        assert_eq!(
            expression
                .evaluate_with_control(&values, &mut |_| {
                    count += 1;
                    Ok::<_, usize>(())
                })
                .unwrap(),
            Some(10)
        );
        for stop in 1..=count {
            let mut seen = 0;
            assert!(
                matches!(expression.evaluate_with_control(&values, &mut |_| {
                seen += 1; if seen == stop { Err(stop) } else { Ok(()) }
            }), Err(GraphIntegerEvaluationError::Control(at)) if at == stop)
            );
            assert_eq!(seen, stop);
        }
        assert_eq!(evaluate(&ops, &values), Ok(Some(10)));
        let frozen = expression.canonical_bytes();
        assert_eq!(
            GraphIntegerExpression::prepare(&ops)
                .unwrap()
                .canonical_bytes(),
            frozen
        );
        assert!(
            !format!(
                "{:?}",
                GraphIntegerExpression::prepare(&[Literal(Some(123456789))]).unwrap()
            )
            .contains("123456789")
        );
    }

    #[test]
    fn decimal_to_string_and_integer_never_round_through_binary64() {
        use fgdb_types::CanonicalDecimal;

        let decimal = |coefficient| {
            GraphIntegerOp::Scalar(
                ScalarPredicate::new(
                    CanonicalScalar::Decimal(
                        CanonicalDecimal::from_coefficient(coefficient).unwrap(),
                    ),
                    IntegerComparison::Equal,
                )
                .unwrap(),
            )
        };
        let evaluate_scalar = |ops: &[GraphIntegerOp]| {
            GraphIntegerExpression::prepare_scalar(ops)
                .unwrap()
                .evaluate_scalar_with_control(&[], &mut |_| Ok::<_, ()>(()))
                .unwrap()
        };

        let unit = 10_i128.pow(fgdb_types::STRICT_PORTABLE_DECIMAL_SCALE);
        let beyond_binary64 = 9_007_199_254_740_993_i128 * unit + 1;
        assert_eq!(
            evaluate_scalar(&[decimal(beyond_binary64), GraphIntegerOp::ToText]),
            CanonicalScalar::ucs_basic_text("9007199254740993.000000000000000001").unwrap()
        );
        assert_eq!(
            evaluate_scalar(&[decimal(beyond_binary64), GraphIntegerOp::ToInteger]),
            CanonicalScalar::Int(9_007_199_254_740_993)
        );

        for (coefficient, expected) in [
            (unit - 1, 0),
            (-(unit - 1), 0),
            (7 * unit + unit / 2, 7),
            (-(7 * unit + unit / 2), -7),
        ] {
            assert_eq!(
                evaluate_scalar(&[decimal(coefficient), GraphIntegerOp::ToInteger]),
                CanonicalScalar::Int(expected)
            );
        }

        let expression =
            GraphIntegerExpression::prepare_scalar(&[decimal(-1), GraphIntegerOp::ToText]).unwrap();
        let mut events = 0;
        assert_eq!(
            expression
                .evaluate_scalar_with_control(&[], &mut |_| {
                    events += 1;
                    Ok::<_, usize>(())
                })
                .unwrap(),
            CanonicalScalar::ucs_basic_text("-0.000000000000000001").unwrap()
        );
        for stop in 1..=events {
            let mut seen = 0;
            let result = expression.evaluate_scalar_with_control(&[], &mut |_| {
                seen += 1;
                if seen == stop { Err(stop) } else { Ok(()) }
            });
            assert!(matches!(result, Err(GraphIntegerEvaluationError::Control(at)) if at == stop));
            assert_eq!(seen, stop);
        }
    }
}
