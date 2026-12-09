//! Borrowed post-group expressions and governed projected ranking.
mod async_output;
mod incremental;

use super::*;
use crate::integer_expression::ExpressionCell;
use crate::{GraphIntegerError, GraphIntegerErrorKind, GraphIntegerEvaluationError, GraphSetValue};
use std::borrow::Cow;

type QueryError<E, C> = GqlQueryError<GraphAggregateError<E>, C>;

pub(super) enum OutputValue<'a> {
    Borrowed(Cell<'a>),
    Owned(GraphAggregateValue),
}

/// Group columns keep their exact aggregate domains. Only local element and
/// accumulator cells are owned; entering a list scope never copies the group
/// or narrows its count, wide integer sum or exact average into a graph scalar.
struct ExpressionInput<'s, 'r, F, E> {
    columns: F,
    width: usize,
    locals: Vec<GraphAggregateValue>,
    read: &'s mut crate::set_ops::ElementRead<'r, E>,
}

// Both physical effect modes keep the same exact column and local domains.
// Synchronous callers still erase their source/control types before entering
// the shared expression body, avoiding a copy of it for every query host.
struct ExpressionState<'s, F, R: ?Sized> {
    columns: F,
    width: usize,
    locals: Vec<GraphAggregateValue>,
    read: &'s mut R,
}

fn result_cell(value: &GraphAggregateValue) -> Cell<'_> {
    match value {
        GraphAggregateValue::Count(value) => Cell::Count(*value),
        GraphAggregateValue::Integer(value) => Cell::Integer(*value),
        GraphAggregateValue::Average(value) => Cell::Average {
            sum: value.numerator(),
            count: value.denominator(),
        },
        GraphAggregateValue::Value(value) => Cell::Value(value_ref(value)),
    }
}

pub(super) fn value_ref(value: &GraphValue) -> ValueRef<'_> {
    match value {
        GraphValue::Scalar(value) => ValueRef::Scalar(value),
        GraphValue::Vertex(value) => ValueRef::Vertex(*value),
        GraphValue::Edge(value) => ValueRef::Edge(*value),
        GraphValue::Path(value) => ValueRef::Path(value),
        GraphValue::Vertices(value) => ValueRef::Vertices(value),
        GraphValue::Edges(value) => ValueRef::Edges(value),
        GraphValue::List(value) => ValueRef::List(value),
        GraphValue::Map { keys, values } => ValueRef::Map { keys, values },
    }
}

/// A comparison with at least one native aggregate number never turns that
/// number into an ordinary graph scalar. Counts and sums can exceed i64, and
/// an exact average can distinguish values that share a binary64 rounding.
/// Graph-only comparisons keep their separate recursive value semantics.
fn compare_native<E>(
    comparison: IntegerComparison,
    left: Cell<'_>,
    right: Cell<'_>,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<Option<bool>, E> {
    control(GlaExecutionEvent::Work)?;
    for cell in [left, right] {
        for _ in 0..cell.payload_units() {
            control(GlaExecutionEvent::Work)?;
        }
    }
    if left.is_null() || right.is_null() {
        return Ok(None);
    }
    if let Some(order) = left.numeric_comparison(right) {
        return Ok(Some(match comparison {
            IntegerComparison::Equal => order.is_eq(),
            IntegerComparison::NotEqual => order.is_ne(),
            IntegerComparison::Less => order.is_lt(),
            IntegerComparison::LessOrEqual => order.is_le(),
            IntegerComparison::Greater => order.is_gt(),
            IntegerComparison::GreaterOrEqual => order.is_ge(),
        }));
    }
    Ok(if left.not_a_number() || right.not_a_number() {
        comparison.across_domains()
    } else {
        // Decimal and a different numeric domain retain UNKNOWN until their
        // scalar comparison contract supplies an exact common domain.
        None
    })
}

fn compare_values<E>(
    comparison: IntegerComparison,
    left: &GraphAggregateValue,
    right: &GraphAggregateValue,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<Option<bool>, E> {
    match (left, right) {
        (GraphAggregateValue::Value(left), GraphAggregateValue::Value(right)) => {
            if comparison == IntegerComparison::Equal {
                crate::set_ops::evaluate_equality(left, right, control)
            } else {
                crate::set_ops::evaluate_order(comparison, left, right, control)
            }
        }
        _ => compare_native(comparison, result_cell(left), result_cell(right), control),
    }
}

/// Ordinary graph lists lend their values to recursive equality. Stored and
/// compact element lists lend cells instead, without copying the collection.
pub(super) enum MembershipMember<'a> {
    Value(&'a GraphValue),
    Borrowed(ValueRef<'a>),
}
impl MembershipMember<'_> {
    pub(super) fn cell(&self) -> Cell<'_> {
        Cell::Value(match self {
            Self::Value(value) => value_ref(value),
            Self::Borrowed(value) => *value,
        })
    }
}

/// The shared membership traversal keeps UNKNOWN until an exact match and
/// visits every admitted member after a match. Equality owns each member's
/// work checkpoint and comparison policy: HAVING retains its established
/// domains, while value expressions retain recursive graph-value equality.
pub(super) fn membership<'a, E, C, F>(
    list: Cell<'a>,
    column: usize,
    control: &mut F,
    mut equal: impl FnMut(MembershipMember<'a>, &mut F) -> Result<Option<bool>, QueryError<E, C>>,
) -> Result<Option<bool>, QueryError<E, C>>
where
    F: FnMut(GlaExecutionEvent) -> Result<(), QueryError<E, C>>,
{
    let mut truth = Some(false);
    let mut visit = |member| -> Result<(), QueryError<E, C>> {
        match equal(member, control)? {
            Some(true) => truth = Some(true),
            None if truth != Some(true) => truth = None,
            _ => {}
        }
        Ok(())
    };
    match list {
        cell if cell.is_null() => return Ok(None),
        Cell::Value(ValueRef::List(members)) => {
            for member in members {
                visit(MembershipMember::Value(member))?;
            }
        }
        Cell::Value(ValueRef::Vertices(members)) => {
            for member in members {
                visit(MembershipMember::Borrowed(ValueRef::Vertex(*member)))?;
            }
        }
        Cell::Value(ValueRef::Edges(members)) => {
            for member in members {
                visit(MembershipMember::Borrowed(ValueRef::Edge(*member)))?;
            }
        }
        Cell::Value(ValueRef::Stored(fgdb_types::CanonicalPropertyValue::List(members))) => {
            for member in members.values() {
                let member = match member {
                    fgdb_types::CanonicalPropertyValue::Scalar(value) => ValueRef::Scalar(value),
                    value => ValueRef::Stored(value),
                };
                visit(MembershipMember::Borrowed(member))?;
            }
        }
        _ => return Err(failure(column, GraphIntegerErrorKind::IncompatibleOperands)),
    }
    Ok(truth)
}

impl<'a> OutputValue<'a> {
    pub(super) fn cell(&self) -> Cell<'_> {
        match self {
            Self::Borrowed(value) => *value,
            Self::Owned(GraphAggregateValue::Count(value)) => Cell::Count(*value),
            Self::Owned(GraphAggregateValue::Integer(value)) => Cell::Integer(*value),
            Self::Owned(GraphAggregateValue::Average(value)) => Cell::Average {
                sum: value.numerator(),
                count: value.denominator(),
            },
            Self::Owned(GraphAggregateValue::Value(value)) => Cell::Value(value_ref(value)),
        }
    }

    fn into_owned<E>(
        self,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<GraphAggregateValue, E> {
        match self {
            Self::Owned(value) => Ok(value),
            Self::Borrowed(value) => {
                control(GlaExecutionEvent::ScratchEntry)?;
                Ok(match value {
                    Cell::Count(value) => GraphAggregateValue::Count(value),
                    Cell::Integer(value) => GraphAggregateValue::Integer(value),
                    Cell::Average { sum, count } => GraphAggregateValue::Average(
                        GraphExactAverage::new(sum, count).expect("nonnull average"),
                    ),
                    Cell::Float(value) => GraphAggregateValue::Value(GraphValue::Scalar(
                        CanonicalScalar::Float(value),
                    )),
                    Cell::Value(value) => GraphAggregateValue::Value(value.copy_owned(control)?),
                })
            }
        }
    }
}

fn failure<E, C>(column: usize, kind: GraphIntegerErrorKind) -> QueryError<E, C> {
    GqlQueryError::Source(GraphAggregateError::OutputExpression {
        column,
        error: GraphIntegerError {
            instruction: 0,
            kind,
        },
    })
}

fn load_cell(cell: Cell<'_>) -> Result<ExpressionCell<'_>, GraphIntegerErrorKind> {
    Ok(match cell {
        Cell::Count(value) => ExpressionCell::Count(value),
        Cell::Integer(value) => ExpressionCell::Integer(value),
        Cell::Average { sum, count } => {
            ExpressionCell::Average(GraphExactAverage::new(sum, count).expect("nonnull average"))
        }
        Cell::Float(value) => ExpressionCell::Scalar(Cow::Owned(CanonicalScalar::Float(value))),
        Cell::Value(ValueRef::Scalar(value)) => ExpressionCell::Scalar(Cow::Borrowed(value)),
        Cell::Value(_) => return Err(GraphIntegerErrorKind::NonScalar),
    })
}

/// The identity of a grouped vertex or edge for id()/elementId() (fgdb-j687q).
fn load_element(cell: Cell<'_>) -> Result<Option<u128>, GraphIntegerErrorKind> {
    match cell {
        Cell::Value(ValueRef::Vertex(vertex)) => Ok(Some(vertex.0)),
        Cell::Value(ValueRef::Edge(edge)) => Ok(Some(edge.0)),
        cell if cell.is_null() => Ok(None),
        _ => Err(GraphIntegerErrorKind::IncompatibleOperands),
    }
}

fn input_cell<'g, 'a: 'g>(
    group: Group<'g, 'a>,
    input: usize,
) -> Result<Cell<'g>, GraphIntegerErrorKind> {
    if input < group.key.len() {
        Ok(Cell::Value(group.key[input]))
    } else {
        group
            .state
            .get(input - group.key.len())
            .map(Cell::from_state)
            .ok_or(GraphIntegerErrorKind::MissingColumn)
    }
}

pub(super) fn element_truth<E, C>(
    cell: Cell<'_>,
    column: usize,
) -> Result<Option<bool>, QueryError<E, C>> {
    match cell {
        cell if cell.is_null() => Ok(None),
        Cell::Value(ValueRef::Scalar(CanonicalScalar::Bool(value))) => Ok(Some(*value)),
        _ => Err(failure(column, GraphIntegerErrorKind::NonBoolean)),
    }
}

use crate::set_ops::projection::{Relay, Stop};

/// The evaluator's own failures carry no caller type. A caller's failure is a
/// `Stop`: `Interrupted` for its control, `Source(Source)` for an element read.
type Erased = QueryError<Stop, Stop>;
type Control<'c> = &'c mut dyn FnMut(GlaExecutionEvent) -> Result<(), Erased>;
type Columns<'c, 'g> = &'c dyn Fn(usize) -> Result<Cell<'g>, GraphIntegerErrorKind>;
type AsyncColumns<'c, 'g> = &'c (dyn Fn(usize) -> Result<Cell<'g>, GraphIntegerErrorKind> + Sync);

/// One governed result expression. The evaluator below is type-erased, so one
/// copy serves every source and control type. Monomorphized per caller it was
/// the largest function in the engine (229 copies, about 18 MB of a release
/// CLI) and it pushed the fgdb lib test image past the link limit (fgdb-chkpq).
/// The caller's own error comes back exactly as its control or reader raised it.
fn governed_expression<'g, E, C>(
    value: &'g GraphSetValue,
    input: &mut ExpressionInput<
        '_,
        '_,
        impl Fn(usize) -> Result<Cell<'g>, GraphIntegerErrorKind>,
        E,
    >,
    column: usize,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), QueryError<E, C>>,
) -> Result<OutputValue<'g>, QueryError<E, C>> {
    let (mut controlled, failed) = (None, core::cell::Cell::new(None));
    let mut relay = Relay {
        read: &mut *input.read,
        failed: &failed,
    };
    let mut erased = ExpressionState {
        columns: &input.columns as Columns<'_, 'g>,
        width: input.width,
        locals: core::mem::take(&mut input.locals),
        read: &mut relay as &mut crate::set_ops::ElementRead<'_, Stop>,
    };
    let mut stop = |event| {
        control(event).map_err(|error| {
            controlled = Some(error);
            GqlQueryError::Interrupted(Stop)
        })
    };
    let result = synchronous::expression(
        value,
        &mut erased,
        column,
        &mut (&mut stop as Control<'_>),
        &|_| Ok(()),
    );
    input.locals = erased.locals;
    result.map_err(|error| match error {
        GqlQueryError::Interrupted(Stop) => {
            controlled.expect("an erased control stop holds the caller's error")
        }
        GqlQueryError::Source(error) => GqlQueryError::Source(error.map_source(|Stop| {
            failed
                .take()
                .expect("an erased read stop holds the caller's error")
        })),
        GqlQueryError::Rows(error) => GqlQueryError::Rows(error),
        GqlQueryError::Evaluator(error) => GqlQueryError::Evaluator(error),
        GqlQueryError::IdentifiedEdgesRequired => GqlQueryError::IdentifiedEdgesRequired,
        GqlQueryError::Data(error) => GqlQueryError::Data(error),
    })
}

trait SynchronousElements {
    fn property(
        &mut self,
        element: ElementId,
        key: PropertyKeyId,
    ) -> Option<Result<Option<CanonicalPropertyValue>, Erased>>;

    fn metadata(
        &mut self,
        element: ElementId,
        kind: crate::GraphElementMetadata,
        catalog: &crate::ReverseSymbolCatalog,
        control: &mut dyn FnMut(GlaExecutionEvent) -> Result<(), Erased>,
    ) -> Option<Result<Option<GraphValue>, Erased>>;
}

impl SynchronousElements for crate::set_ops::ElementRead<'_, Stop> {
    fn property(
        &mut self,
        element: ElementId,
        key: PropertyKeyId,
    ) -> Option<Result<Option<CanonicalPropertyValue>, Erased>> {
        crate::set_ops::projection::ElementReader::property(self, element, key).map(|result| {
            result.map_err(|error| GqlQueryError::Source(GraphAggregateError::Source(error)))
        })
    }

    fn metadata(
        &mut self,
        element: ElementId,
        kind: crate::GraphElementMetadata,
        catalog: &crate::ReverseSymbolCatalog,
        mut control: &mut dyn FnMut(GlaExecutionEvent) -> Result<(), Erased>,
    ) -> Option<Result<Option<GraphValue>, Erased>> {
        crate::set_ops::projection::read_metadata(
            &mut crate::set_ops::projection::MappedElements {
                read: self,
                error: |error| GqlQueryError::Source(GraphAggregateError::Source(error)),
            },
            element,
            kind,
            catalog,
            &mut control,
        )
    }
}

trait AsynchronousElements: crate::spill_set::AsyncSpillElementSource<Error = Erased> {}
impl<R: crate::spill_set::AsyncSpillElementSource<Error = Erased> + ?Sized> AsynchronousElements
    for R
{
}

type BoxedExpressionFuture<'a, T> = std::pin::Pin<Box<dyn Future<Output = T> + Send + 'a>>;

// Charge each recursive future before boxing it. Tuple order retires the
// suspended frame before releasing its independent physical reservation.
fn reserve_expression_future<'a, F, M, G>(
    future: F,
    reserve: &M,
) -> Result<(BoxedExpressionFuture<'a, F::Output>, G), Erased>
where
    F: Future + Send + 'a,
    M: Fn(usize) -> Result<G, Erased>,
{
    let guard = reserve(core::mem::size_of::<F>())?;
    Ok((Box::pin(future), guard))
}

macro_rules! expression {
    (synchronous, $value:expr, $input:expr, $column:expr, $control:expr, $reserve:expr) => {
        expression($value, $input, $column, $control, $reserve)
    };
    (asynchronous, $value:expr, $input:expr, $column:expr, $control:expr, $reserve:expr) => {{
        match reserve_expression_future(
            expression($value, $input, $column, $control, $reserve),
            $reserve,
        ) {
            Ok(mut frame) => {
                let result = frame.0.as_mut().await;
                drop(frame);
                result
            }
            Err(error) => Err(error),
        }
    }};
}

macro_rules! expression_block {
    (synchronous, $body:block) => {
        (|| $body)()
    };
    (asynchronous, $body:block) => {
        async { $body }.await
    };
}

macro_rules! expression_property {
    (synchronous, $read:expr, $element:expr, $key:expr, $column:expr, $control:expr) => {
        SynchronousElements::property($read, $element, $key)
    };
    (asynchronous, $read:expr, $element:expr, $key:expr, $column:expr, $control:expr) => {
        async_output::property($read, $element, $key, $column, $control).await
    };
}

macro_rules! expression_metadata {
    (synchronous, $read:expr, $element:expr, $kind:expr, $catalog:expr, $control:expr) => {
        SynchronousElements::metadata($read, $element, $kind, $catalog, $control)
    };
    (asynchronous, $read:expr, $element:expr, $kind:expr, $catalog:expr, $control:expr) => {
        $read
            .element_metadata_with_control($element, $kind, $catalog, $control)
            .await
    };
}

macro_rules! expression_entry {
    (synchronous) => {};
    (asynchronous) => {
        pub(super) fn expression<'g, R, C, M, G>(
            value: &'g GraphSetValue,
            input: &mut ExpressionState<'_, AsyncColumns<'_, 'g>, R>,
            column: usize,
            control: &mut C,
            reserve: &M,
        ) -> impl Future<Output = Result<OutputValue<'g>, Erased>> + Send
        where
            R: AsynchronousElements + ?Sized,
            C: FnMut(GlaExecutionEvent) -> Result<(), Erased> + Send,
            M: Fn(usize) -> Result<G, Erased> + Sync,
            G: Send,
        {
            expression_inner(value, input, column, control, reserve)
        }
    };
}

// One body fixes operand order, lazy effects, exact numbers, scope restoration
// and allocation events. Only recursive scheduling and source effects differ.
macro_rules! expression_evaluator {
    ($mode:ident, [$($asyncness:tt)*], $reader:ident, $columns:ident,
     [$($send:tt)*], [$($sync:tt)*], $entry:ident) => {
mod $mode {
use super::*;
expression_entry!($mode);

pub(super) $($asyncness)* fn $entry<'g, R, C, M, G>(
    value: &'g GraphSetValue,
    input: &mut ExpressionState<'_, $columns<'_, 'g>, R>,
    column: usize,
    control: &mut C,
    reserve: &M,
) -> Result<OutputValue<'g>, Erased>
where
    R: $reader + ?Sized,
    C: FnMut(GlaExecutionEvent) -> Result<(), Erased> $($send)*,
    M: Fn(usize) -> Result<G, Erased> $($sync)*,
    G: Sized $($send)*,
{
    // The same checked expression program reads batch or maintained cells.
    // Preparation bounds the recursive expression depth and number of nodes.
    control(GlaExecutionEvent::Work)?;
    Ok(match value {
        GraphSetValue::Column(at) => {
            OutputValue::Borrowed((input.columns)(*at).map_err(|kind| failure(column, kind))?)
        }
        GraphSetValue::Literal(value) => {
            OutputValue::Borrowed(Cell::Value(ValueRef::Scalar(value.value())))
        }
        GraphSetValue::TypedNull(_) => {
            control(GlaExecutionEvent::ScratchEntry)?;
            OutputValue::Owned(GraphAggregateValue::Value(GraphValue::Scalar(
                CanonicalScalar::Null,
            )))
        }
        GraphSetValue::Value(value) => OutputValue::Borrowed(Cell::Value(value_ref(value))),
        GraphSetValue::Integer(expression) => {
            if !input.locals.is_empty() {
                // The scalar VM addresses locals after the frozen group row.
                // Copy a borrowed scalar result before leaving this scope;
                // exact aggregate numbers remain in their original domains.
                let load = |at| {
                    if at < input.width {
                        (input.columns)(at)
                    } else {
                        input
                            .locals
                            .get(at - input.width)
                            .map(result_cell)
                            .ok_or(GraphIntegerErrorKind::MissingColumn)
                    }
                };
                let value = expression
                    .evaluate_loaded_with_control(
                        input.width + input.locals.len(),
                        |at| load(at).and_then(load_cell),
                        |at| load(at).and_then(load_element),
                        control,
                    )
                    .map_err(|error| match error {
                        GraphIntegerEvaluationError::Control(error) => error,
                        GraphIntegerEvaluationError::Value(error) => {
                            GqlQueryError::Source(GraphAggregateError::OutputExpression {
                                column,
                                error,
                            })
                        }
                    })?;
                let value = match value {
                    ExpressionCell::Scalar(Cow::Borrowed(value)) => {
                        OutputValue::Borrowed(Cell::Value(ValueRef::Scalar(value)))
                            .into_owned(control)?
                    }
                    ExpressionCell::Scalar(Cow::Owned(value)) => {
                        control(GlaExecutionEvent::ScratchEntry)?;
                        GraphAggregateValue::Value(GraphValue::Scalar(value))
                    }
                    ExpressionCell::Count(value) => GraphAggregateValue::Count(value),
                    ExpressionCell::Integer(value) => GraphAggregateValue::Integer(value),
                    ExpressionCell::Average(value) => GraphAggregateValue::Average(value),
                    // load_cell admits no List, so no `+` here produces one.
                    ExpressionCell::Composite(_) => unreachable!("aggregate outputs load scalars"),
                };
                return Ok(OutputValue::Owned(value));
            }
            let value = expression
                // Outside an element scope, Local cannot alias a group column.
                .evaluate_loaded_with_control(
                    0,
                    |at| (input.columns)(at).and_then(load_cell),
                    |at| (input.columns)(at).and_then(load_element),
                    control,
                )
                .map_err(|error| match error {
                    GraphIntegerEvaluationError::Control(error) => error,
                    GraphIntegerEvaluationError::Value(error) => {
                        GqlQueryError::Source(GraphAggregateError::OutputExpression {
                            column,
                            error,
                        })
                    }
                })?;
            match value {
                ExpressionCell::Scalar(Cow::Borrowed(value)) => {
                    OutputValue::Borrowed(Cell::Value(ValueRef::Scalar(value)))
                }
                ExpressionCell::Scalar(Cow::Owned(value)) => {
                    control(GlaExecutionEvent::ScratchEntry)?;
                    OutputValue::Owned(GraphAggregateValue::Value(GraphValue::Scalar(value)))
                }
                ExpressionCell::Count(value) => OutputValue::Borrowed(Cell::Count(value)),
                ExpressionCell::Integer(value) => OutputValue::Borrowed(Cell::Integer(value)),
                ExpressionCell::Average(value) => OutputValue::Borrowed(Cell::Average {
                    sum: value.numerator(),
                    count: value.denominator(),
                }),
                ExpressionCell::Composite(_) => unreachable!("aggregate outputs load scalars"),
            }
        }
        GraphSetValue::List(values) => {
            control(GlaExecutionEvent::ScratchEntry)?;
            let mut list = Vec::new();
            for value in values {
                let value = expression!($mode, value, input, column, control, reserve)?.into_owned(control)?;
                let value = graph_value(value, column)?;
                control(GlaExecutionEvent::ScratchEntry)?;
                list.push(value);
            }
            let value = GraphValue::List(list.into_boxed_slice());
            if !value.validate_bounds() {
                return Err(failure(column, GraphIntegerErrorKind::Overflow));
            }
            OutputValue::Owned(GraphAggregateValue::Value(value))
        }
        GraphSetValue::Size(list) => {
            let list = expression!($mode, list, input, column, control, reserve)?;
            let value = match list.cell() {
                cell if cell.is_null() => CanonicalScalar::Null,
                Cell::Value(ValueRef::List(values)) => CanonicalScalar::Int(
                    i64::try_from(values.len())
                        .map_err(|_| failure(column, GraphIntegerErrorKind::Overflow))?,
                ),
                // openCypher size() of text is its character count
                // (fgdb-xakp1), charged as CHAR_LENGTH charges it.
                Cell::Value(ValueRef::Scalar(CanonicalScalar::Text(text))) => {
                    let text = text.as_str();
                    for _ in 0..text
                        .len()
                        .div_ceil(crate::algebra::GRAPH_VALUE_PAYLOAD_UNIT_BYTES)
                    {
                        control(GlaExecutionEvent::Work)?;
                    }
                    CanonicalScalar::Int(
                        i64::try_from(text.chars().count())
                            .map_err(|_| failure(column, GraphIntegerErrorKind::Overflow))?,
                    )
                }
                _ => return Err(failure(column, GraphIntegerErrorKind::IncompatibleOperands)),
            };
            control(GlaExecutionEvent::ScratchEntry)?;
            OutputValue::Owned(GraphAggregateValue::Value(GraphValue::Scalar(value)))
        }
        // Three-valued membership with the row evaluator's law (fgdb-gql
        // set_ops): both operands execute once, a NULL list is UNKNOWN, and
        // any other non-list is an expression error.
        GraphSetValue::In { value, list } => {
            let value = expression!($mode, value, input, column, control, reserve)?.into_owned(control)?;
            let list = expression!($mode, list, input, column, control, reserve)?;
            let truth = membership(list.cell(), column, control, |member, control| {
                match &value {
                    GraphAggregateValue::Value(value) => {
                        let member = match member {
                            MembershipMember::Value(value) => Cow::Borrowed(value),
                            MembershipMember::Borrowed(value) => Cow::Owned(value.copy_owned(control)?),
                        };
                        crate::set_ops::evaluate_equality(value, &member, control)
                    }
                    _ => compare_native(
                        IntegerComparison::Equal,
                        result_cell(&value),
                        member.cell(),
                        control,
                    ),
                }
            })?;
            control(GlaExecutionEvent::ScratchEntry)?;
            OutputValue::Owned(GraphAggregateValue::Value(GraphValue::Scalar(
                truth.map_or(CanonicalScalar::Null, CanonicalScalar::Bool),
            )))
        }
        // Temporal constructors with the row evaluator's law (fgdb-txbg9).
        GraphSetValue::Temporal {
            function,
            argument,
            zones,
        } => {
            let argument = expression!($mode, argument, input, column, control, reserve)?.into_owned(control)?;
            let argument = graph_value(argument, column)?;
            let value = crate::set_ops::construct_temporal(*function, &argument, zones.as_ref())
                .map_err(|kind| failure(column, kind))?;
            control(GlaExecutionEvent::ScratchEntry)?;
            OutputValue::Owned(GraphAggregateValue::Value(GraphValue::Scalar(value)))
        }
        // A composite CASE with the row evaluator's law (fgdb-13l85): the
        // first TRUE condition selects, and no later arm executes.
        GraphSetValue::Case { arms, otherwise } => {
            let mut selected = otherwise.as_deref();
            for (condition, value) in arms {
                let truth = match expression!($mode, condition, input, column, control, reserve)?.cell() {
                    cell if cell.is_null() => false,
                    Cell::Value(ValueRef::Scalar(CanonicalScalar::Bool(truth))) => *truth,
                    _ => return Err(failure(column, GraphIntegerErrorKind::NonBoolean)),
                };
                if truth {
                    selected = Some(value);
                    break;
                }
            }
            match selected {
                Some(value) => expression!($mode, value, input, column, control, reserve)?,
                None => {
                    control(GlaExecutionEvent::ScratchEntry)?;
                    OutputValue::Owned(GraphAggregateValue::Value(GraphValue::Scalar(
                        CanonicalScalar::Null,
                    )))
                }
            }
        }
        // Selection does not materialize an aggregate as an ordinary scalar:
        // keep exact averages, wide sums and counts, just as CASE does.
        GraphSetValue::Function {
            function: crate::GraphValueFunction::Coalesce,
            argument,
        } => {
            let arguments = match argument.as_ref() {
                GraphSetValue::List(arguments) => arguments.as_slice(),
                single => core::slice::from_ref(single),
            };
            let mut first = None;
            for argument in arguments {
                let value = expression!($mode, argument, input, column, control, reserve)?.into_owned(control)?;
                if !result_cell(&value).is_null() {
                    first = Some(value);
                    break;
                }
            }
            if first.is_none() {
                control(GlaExecutionEvent::ScratchEntry)?;
            }
            OutputValue::Owned(
                first.unwrap_or(GraphAggregateValue::Value(GraphValue::Scalar(
                    CanonicalScalar::Null,
                ))),
            )
        }
        // reverse() and split() with the row evaluator's law (fgdb-13l85).
        GraphSetValue::Function { function, argument } => {
            let argument = expression!($mode, argument, input, column, control, reserve)?.into_owned(control)?;
            let argument = graph_value(argument, column)?;
            let value = crate::set_ops::value_function(*function, &argument, column, control)
                .map_err(|error| match error {
                    crate::set_ops::ProjectionFailure::Control(error) => error,
                    crate::set_ops::ProjectionFailure::Arithmetic { column, error } => {
                        GqlQueryError::Source(GraphAggregateError::OutputExpression {
                            column,
                            error,
                        })
                    }
                })?;
            OutputValue::Owned(GraphAggregateValue::Value(value))
        }
        // Three-valued equality with the row evaluator's law (fgdb-9cawv).
        GraphSetValue::Equal { left, right } => {
            let left = expression!($mode, left, input, column, control, reserve)?.into_owned(control)?;
            let right = expression!($mode, right, input, column, control, reserve)?.into_owned(control)?;
            let truth = compare_values(IntegerComparison::Equal, &left, &right, control)?;
            control(GlaExecutionEvent::ScratchEntry)?;
            OutputValue::Owned(GraphAggregateValue::Value(GraphValue::Scalar(
                truth.map_or(CanonicalScalar::Null, CanonicalScalar::Bool),
            )))
        }
        // Composite values retain the row evaluator's ordering law. Native
        // numbers keep their exact domain when a conditional or local routes
        // the comparison through the value language.
        GraphSetValue::Ordered {
            comparison,
            left,
            right,
        } => {
            let left = expression!($mode, left, input, column, control, reserve)?.into_owned(control)?;
            let right = expression!($mode, right, input, column, control, reserve)?.into_owned(control)?;
            let truth = compare_values(*comparison, &left, &right, control)?;
            control(GlaExecutionEvent::ScratchEntry)?;
            OutputValue::Owned(GraphAggregateValue::Value(GraphValue::Scalar(
                truth.map_or(CanonicalScalar::Null, CanonicalScalar::Bool),
            )))
        }
        // An element entry inside a scalar expression over an aggregate
        // (`[x IN COLLECT(n) | x.p * 10]`) reads x.p through a let slot
        // (fgdb-694ga). As in the row evaluator, every value reads the
        // enclosing scope; the body then reads them as the innermost locals,
        // the last value nearest.
        GraphSetValue::Let { values, body } => {
            let depth = input.locals.len();
            let mut computed = Vec::with_capacity(values.len());
            for value in values {
                computed.push(expression!($mode, value, input, column, control, reserve)?.into_owned(control)?);
            }
            // Charge every slot before pushing any, so a refused charge
            // leaves the outer scope as it was.
            for _ in &computed {
                control(GlaExecutionEvent::ScratchEntry)?;
            }
            input.locals.extend(computed);
            let value = expression!($mode, body, input, column, control, reserve);
            // Restore the outer scope before propagating any failure.
            input.locals.truncate(depth);
            value?
        }
        // Aggregate outputs number no rows, so rand() has no key here: a
        // hand-built plan with it is a typed failure.
        GraphSetValue::Random { .. } => {
            return Err(failure(column, GraphIntegerErrorKind::IncompatibleOperands));
        }
        GraphSetValue::Local(offset) => {
            let cell = input
                .locals
                .len()
                .checked_sub(offset + 1)
                .and_then(|at| input.locals.get(at))
                .map(result_cell)
                .ok_or_else(|| failure(column, GraphIntegerErrorKind::MissingColumn))?;
            OutputValue::Owned(OutputValue::Borrowed(cell).into_owned(control)?)
        }
        GraphSetValue::Comprehension { list, filter, map } => {
            let list = expression!($mode, list, input, column, control, reserve)?;
            if list.cell().is_null() {
                return Ok(OutputValue::Borrowed(Cell::Value(ValueRef::Scalar(&NULL))));
            }
            let Cell::Value(ValueRef::List(members)) = list.cell() else {
                return Err(failure(column, GraphIntegerErrorKind::IncompatibleOperands));
            };
            control(GlaExecutionEvent::ScratchEntry)?;
            let mut kept = Vec::new();
            let depth = input.locals.len();
            for member in members {
                control(GlaExecutionEvent::Work)?;
                control(GlaExecutionEvent::ScratchEntry)?;
                input.locals.push(GraphAggregateValue::Value(
                    member.copy_with_control(control)?,
                ));
                let projected: Result<Option<GraphValue>, Erased> = expression_block!($mode, {
                    if let Some(filter) = filter {
                        let predicate = expression!($mode, filter, input, column, control, reserve)?;
                        if !element_truth(predicate.cell(), column)?.unwrap_or(false) {
                            return Ok(None);
                        }
                    }
                    let value = match map {
                        Some(map) => {
                            let value =
                                expression!($mode, map, input, column, control, reserve)?.into_owned(control)?;
                            graph_value(value, column)?
                        }
                        None => member.copy_with_control(control)?,
                    };
                    Ok(Some(value))
                });
                // Restore the outer scope before propagating any failure.
                input.locals.truncate(depth);
                if let Some(value) = projected? {
                    control(GlaExecutionEvent::ScratchEntry)?;
                    kept.push(value);
                }
            }
            let value = GraphValue::List(kept.into_boxed_slice());
            if !value.validate_bounds() {
                return Err(failure(column, GraphIntegerErrorKind::Overflow));
            }
            OutputValue::Owned(GraphAggregateValue::Value(value))
        }
        GraphSetValue::Quantifier {
            kind,
            list,
            predicate,
        } => {
            let list = expression!($mode, list, input, column, control, reserve)?;
            if list.cell().is_null() {
                return Ok(OutputValue::Borrowed(Cell::Value(ValueRef::Scalar(&NULL))));
            }
            let Cell::Value(ValueRef::List(members)) = list.cell() else {
                return Err(failure(column, GraphIntegerErrorKind::IncompatibleOperands));
            };
            control(GlaExecutionEvent::ScratchEntry)?;
            let mut results = Vec::new();
            let depth = input.locals.len();
            for member in members {
                control(GlaExecutionEvent::Work)?;
                control(GlaExecutionEvent::ScratchEntry)?;
                input.locals.push(GraphAggregateValue::Value(
                    member.copy_with_control(control)?,
                ));
                let predicate = expression!($mode, predicate, input, column, control, reserve)
                    .and_then(|value| element_truth(value.cell(), column));
                input.locals.truncate(depth);
                let predicate = predicate?;
                control(GlaExecutionEvent::ScratchEntry)?;
                results.push(predicate);
            }
            OutputValue::Owned(GraphAggregateValue::Value(GraphValue::Scalar(
                kind.combine(results)
                    .map_or(CanonicalScalar::Null, CanonicalScalar::Bool),
            )))
        }
        GraphSetValue::Reduce { init, list, expr } => {
            let mut accumulator = expression!($mode, init, input, column, control, reserve)?.into_owned(control)?;
            let list = expression!($mode, list, input, column, control, reserve)?;
            if list.cell().is_null() {
                return Ok(OutputValue::Borrowed(Cell::Value(ValueRef::Scalar(&NULL))));
            }
            let Cell::Value(ValueRef::List(members)) = list.cell() else {
                return Err(failure(column, GraphIntegerErrorKind::IncompatibleOperands));
            };
            let depth = input.locals.len();
            for member in members {
                control(GlaExecutionEvent::Work)?;
                let member = member.copy_with_control(control)?;
                control(GlaExecutionEvent::ScratchEntry)?;
                control(GlaExecutionEvent::ScratchEntry)?;
                input.locals.push(accumulator);
                input.locals.push(GraphAggregateValue::Value(member));
                let reduced = expression!($mode, expr, input, column, control, reserve)
                    .and_then(|value| value.into_owned(control));
                input.locals.truncate(depth);
                accumulator = reduced?;
            }
            OutputValue::Owned(accumulator)
        }
        // Map values over aggregate cells (fgdb-2jw3z), with the row
        // evaluator's laws: keys sorted at preparation, NULL for a NULL map or
        // an absent key, and a typed error for a non-map.
        GraphSetValue::MapLiteral {
            keys,
            values,
            guard,
        } => {
            if let Some(guard) = guard
                && expression!($mode, guard, input, column, control, reserve)?.cell().is_null()
            {
                return Ok(OutputValue::Borrowed(Cell::Value(ValueRef::Scalar(&NULL))));
            }
            control(GlaExecutionEvent::ScratchEntry)?;
            let mut entries = Vec::new();
            for value in values {
                let value = expression!($mode, value, input, column, control, reserve)?.into_owned(control)?;
                control(GlaExecutionEvent::ScratchEntry)?;
                entries.push(graph_value(value, column)?);
            }
            for key in keys {
                for _ in 0..=key
                    .len()
                    .div_ceil(crate::algebra::GRAPH_VALUE_PAYLOAD_UNIT_BYTES)
                {
                    control(GlaExecutionEvent::ScratchEntry)?;
                }
            }
            let value = GraphValue::Map {
                keys: keys.clone(),
                values: entries.into_boxed_slice(),
            };
            if !value.validate_bounds() {
                return Err(failure(column, GraphIntegerErrorKind::Overflow));
            }
            OutputValue::Owned(GraphAggregateValue::Value(value))
        }
        GraphSetValue::MapOverlay { base, keys, values } => {
            let base = expression!($mode, base, input, column, control, reserve)?;
            match base.cell() {
                cell if cell.is_null() => {
                    return Ok(OutputValue::Borrowed(Cell::Value(ValueRef::Scalar(&NULL))));
                }
                Cell::Value(ValueRef::Map { .. }) => {}
                _ => return Err(failure(column, GraphIntegerErrorKind::NonMap)),
            }
            let base = graph_value(base.into_owned(control)?, column)?;
            let mut entries = Vec::new();
            for value in values {
                let value = expression!($mode, value, input, column, control, reserve)?.into_owned(control)?;
                control(GlaExecutionEvent::ScratchEntry)?;
                entries.push(graph_value(value, column)?);
            }
            let value = crate::set_ops::overlay_map(&base, keys, entries, column, control)
                .map_err(|error| match error {
                    crate::set_ops::ProjectionFailure::Control(error) => error,
                    crate::set_ops::ProjectionFailure::Arithmetic { column, error } => {
                        GqlQueryError::Source(GraphAggregateError::OutputExpression {
                            column,
                            error,
                        })
                    }
                })?;
            OutputValue::Owned(GraphAggregateValue::Value(value))
        }
        GraphSetValue::MapGet { map, key, property } => {
            let map = expression!($mode, map, input, column, control, reserve)?;
            match map.cell() {
                cell if cell.is_null() => {
                    OutputValue::Borrowed(Cell::Value(ValueRef::Scalar(&NULL)))
                }
                Cell::Value(element @ (ValueRef::Vertex(_) | ValueRef::Edge(_))) => {
                    let element = match element {
                        ValueRef::Vertex(vertex) => ElementId::Vertex(vertex),
                        ValueRef::Edge(edge) => ElementId::Edge(edge),
                        _ => unreachable!("element arm"),
                    };
                    let value = match property {
                        crate::GraphElementKey::Unbound => None,
                        crate::GraphElementKey::Missing => Some(Ok(None)),
                        crate::GraphElementKey::Property(key) => {
                            control(GlaExecutionEvent::Work)?;
                            expression_property!($mode, input.read, element, *key, column, control)
                        }
                    }
                    .ok_or_else(|| failure(column, GraphIntegerErrorKind::IncompatibleOperands))??;
                    control(GlaExecutionEvent::ScratchEntry)?;
                    match value {
                        Some(fgdb_types::CanonicalPropertyValue::Scalar(value)) => {
                            for _ in 0..ValueRef::Scalar(&value).payload_units() {
                                control(GlaExecutionEvent::ScratchEntry)?;
                            }
                            // The pinned reader transfers this scalar's ownership;
                            // keeping it does not clone a whole element or group.
                            OutputValue::Owned(GraphAggregateValue::Value(GraphValue::Scalar(
                                value,
                            )))
                        }
                        // A stored List or Map (fgdb-k3nub) is admitted node by
                        // node and returned as itself, never as NULL.
                        Some(stored) => OutputValue::Owned(GraphAggregateValue::Value(
                            GraphValue::admit_property_value(&stored, control)?,
                        )),
                        None => OutputValue::Owned(GraphAggregateValue::Value(GraphValue::Scalar(
                            CanonicalScalar::Null,
                        ))),
                    }
                }
                Cell::Value(ValueRef::Map { keys, values }) => {
                    match keys.binary_search_by(|probe| probe.as_bytes().cmp(key.as_bytes())) {
                        Ok(at) => OutputValue::Owned(GraphAggregateValue::Value(
                            values[at].copy_with_control(control)?,
                        )),
                        Err(_) => OutputValue::Borrowed(Cell::Value(ValueRef::Scalar(&NULL))),
                    }
                }
                // A temporal value's fields (fgdb-txbg9), as in row projections.
                Cell::Value(ValueRef::Scalar(scalar)) => {
                    let field = crate::set_ops::temporal_field(scalar, key)
                        .ok_or_else(|| {
                            failure(column, GraphIntegerErrorKind::IncompatibleOperands)
                        })?
                        .map_err(|kind| failure(column, kind))?;
                    for _ in 0..crate::set_ops::temporal_field_scratch_entries(&field) {
                        control(GlaExecutionEvent::ScratchEntry)?;
                    }
                    OutputValue::Owned(GraphAggregateValue::Value(GraphValue::Scalar(field)))
                }
                _ => return Err(failure(column, GraphIntegerErrorKind::IncompatibleOperands)),
            }
        }
        GraphSetValue::ElementMetadata {
            kind,
            value,
            catalog,
        } => {
            let value = expression!($mode, value, input, column, control, reserve)?;
            if value.cell().is_null() {
                OutputValue::Borrowed(Cell::Value(ValueRef::Scalar(&NULL)))
            } else if *kind == crate::GraphElementMetadata::Properties
                && matches!(value.cell(), Cell::Value(ValueRef::Map { .. }))
            {
                OutputValue::Owned(value.into_owned(control)?)
            } else if *kind == crate::GraphElementMetadata::Keys
                && let Cell::Value(ValueRef::Map { keys, .. }) = value.cell()
            {
                let texts = crate::set_ops::map_keys(keys, control).map_err(|error| {
                    error
                        .unwrap_or_else(|| failure(column, GraphIntegerErrorKind::TextConstruction))
                })?;
                OutputValue::Owned(GraphAggregateValue::Value(GraphValue::List(texts)))
            } else {
                let element = match (kind, value.cell()) {
                    (
                        crate::GraphElementMetadata::Labels
                        | crate::GraphElementMetadata::Properties
                        | crate::GraphElementMetadata::Keys,
                        Cell::Value(ValueRef::Vertex(id)),
                    ) => ElementId::Vertex(id),
                    (
                        crate::GraphElementMetadata::Type
                        | crate::GraphElementMetadata::Properties
                        | crate::GraphElementMetadata::Keys
                        | crate::GraphElementMetadata::StartNode
                        | crate::GraphElementMetadata::EndNode,
                        Cell::Value(ValueRef::Edge(id)),
                    ) => ElementId::Edge(id),
                    _ => return Err(failure(column, GraphIntegerErrorKind::IncompatibleOperands)),
                };
                let empty_catalog;
                let catalog = match catalog.as_deref() {
                    Some(catalog) => catalog,
                    None if matches!(
                        kind,
                        crate::GraphElementMetadata::StartNode
                            | crate::GraphElementMetadata::EndNode
                    ) =>
                    {
                        empty_catalog = crate::ReverseSymbolCatalog::default();
                        &empty_catalog
                    }
                    None => {
                        return Err(failure(column, GraphIntegerErrorKind::IncompatibleOperands));
                    }
                };
                control(GlaExecutionEvent::Work)?;
                let result = expression_metadata!($mode,
                    input.read,
                    element,
                    *kind,
                    catalog,
                    control
                )
                .ok_or_else(|| failure(column, GraphIntegerErrorKind::IncompatibleOperands))??;
                match result {
                    Some(value) => {
                        if !crate::set_ops::projection::metadata_value_valid(*kind, &value) {
                            return Err(failure(column, GraphIntegerErrorKind::StoredValueBounds));
                        }
                        OutputValue::Owned(GraphAggregateValue::Value(value))
                    }
                    None => OutputValue::Borrowed(Cell::Value(ValueRef::Scalar(&NULL))),
                }
            }
        }
        GraphSetValue::Keys(map) => {
            let map = expression!($mode, map, input, column, control, reserve)?;
            match map.cell() {
                cell if cell.is_null() => {
                    OutputValue::Borrowed(Cell::Value(ValueRef::Scalar(&NULL)))
                }
                Cell::Value(ValueRef::Map { keys, .. }) => {
                    let texts = crate::set_ops::map_keys(keys, control).map_err(|error| {
                        error.unwrap_or_else(|| {
                            failure(column, GraphIntegerErrorKind::TextConstruction)
                        })
                    })?;
                    OutputValue::Owned(GraphAggregateValue::Value(GraphValue::List(texts)))
                }
                _ => return Err(failure(column, GraphIntegerErrorKind::IncompatibleOperands)),
            }
        }
        // The row evaluator's slice and range laws (set_ops slice_bounds and
        // range_values), over the aggregate cells.
        GraphSetValue::Slice { list, from, to } => {
            let list = expression!($mode, list, input, column, control, reserve)?;
            let mut bounds = [None, None];
            let mut null = list.cell().is_null();
            for (slot, bound) in bounds.iter_mut().zip([from, to]) {
                if let Some(bound) = bound {
                    let bound = expression!($mode, bound, input, column, control, reserve)?;
                    let cell = bound.cell();
                    if cell.is_null() {
                        null = true;
                    } else {
                        *slot =
                            Some(cell.integer().ok_or_else(|| {
                                failure(column, GraphIntegerErrorKind::NonInteger)
                            })?);
                    }
                }
            }
            if null {
                OutputValue::Borrowed(Cell::Value(ValueRef::Scalar(&NULL)))
            } else {
                let Cell::Value(ValueRef::List(values)) = list.cell() else {
                    return Err(failure(column, GraphIntegerErrorKind::IncompatibleOperands));
                };
                let mut kept = Vec::new();
                for value in
                    &values[crate::set_ops::slice_bounds(values.len(), bounds[0], bounds[1])]
                {
                    control(GlaExecutionEvent::ScratchEntry)?;
                    kept.push(value.copy_with_control(control)?);
                }
                OutputValue::Owned(GraphAggregateValue::Value(GraphValue::List(
                    kept.into_boxed_slice(),
                )))
            }
        }
        GraphSetValue::Range { start, end, step } => {
            let mut parts = [None, None, Some(1_i128)];
            let mut null = false;
            for (slot, part) in parts
                .iter_mut()
                .zip([Some(start), Some(end), step.as_ref()])
            {
                let Some(part) = part else {
                    continue;
                };
                let part = expression!($mode, part, input, column, control, reserve)?;
                let cell = part.cell();
                if cell.is_null() {
                    null = true;
                } else {
                    *slot = Some(
                        cell.integer()
                            .ok_or_else(|| failure(column, GraphIntegerErrorKind::NonInteger))?,
                    );
                }
            }
            let narrow = |value: Option<i128>| {
                value
                    .map(i64::try_from)
                    .transpose()
                    .map_err(|_| failure(column, GraphIntegerErrorKind::Overflow))
            };
            match (
                null,
                narrow(parts[0])?,
                narrow(parts[1])?,
                narrow(parts[2])?,
            ) {
                (false, Some(start), Some(end), Some(step)) => {
                    let members = crate::set_ops::range_values(start, end, step, control).map_err(
                        |error| match error {
                            GraphIntegerEvaluationError::Control(error) => error,
                            GraphIntegerEvaluationError::Value(error) => {
                                failure(column, error.kind)
                            }
                        },
                    )?;
                    OutputValue::Owned(GraphAggregateValue::Value(GraphValue::List(
                        members.into_boxed_slice(),
                    )))
                }
                _ => OutputValue::Borrowed(Cell::Value(ValueRef::Scalar(&NULL))),
            }
        }
        GraphSetValue::Index { list, index } => {
            let list = expression!($mode, list, input, column, control, reserve)?;
            let index = expression!($mode, index, input, column, control, reserve)?;
            let list_cell = list.cell();
            let index = index.cell();
            if list_cell.is_null() || index.is_null() {
                OutputValue::Borrowed(Cell::Value(ValueRef::Scalar(&NULL)))
            } else if let Cell::Value(ValueRef::Map { keys, values }) = list_cell {
                // Dynamic map access, as in the row evaluator.
                let Cell::Value(ValueRef::Scalar(CanonicalScalar::Text(key))) = index else {
                    return Err(failure(column, GraphIntegerErrorKind::IncompatibleOperands));
                };
                let key = key.as_str().as_bytes();
                match keys.binary_search_by(|probe| probe.as_bytes().cmp(key)) {
                    Ok(at) => OutputValue::Owned(GraphAggregateValue::Value(
                        values[at].copy_with_control(control)?,
                    )),
                    Err(_) => OutputValue::Borrowed(Cell::Value(ValueRef::Scalar(&NULL))),
                }
            } else {
                // A compact vertex or edge list (`nodes(p)`, collected
                // `relationships(p)`) indexes as the list of its elements.
                let len = match list_cell {
                    Cell::Value(ValueRef::List(values)) => values.len(),
                    Cell::Value(ValueRef::Vertices(values)) => values.len(),
                    Cell::Value(ValueRef::Edges(values)) => values.len(),
                    _ => return Err(failure(column, GraphIntegerErrorKind::IncompatibleOperands)),
                };
                let index = index
                    .integer()
                    .ok_or_else(|| failure(column, GraphIntegerErrorKind::NonInteger))?;
                let at = if index < 0 {
                    (len as i128).checked_add(index)
                } else {
                    Some(index)
                };
                match at
                    .and_then(|at| usize::try_from(at).ok())
                    .filter(|&at| at < len)
                {
                    Some(at) => OutputValue::Owned(GraphAggregateValue::Value(match list_cell {
                        Cell::Value(ValueRef::Vertices(values)) => {
                            GraphValue::Vertex(values[at]).copy_with_control(control)?
                        }
                        Cell::Value(ValueRef::Edges(values)) => {
                            GraphValue::Edge(values[at]).copy_with_control(control)?
                        }
                        Cell::Value(ValueRef::List(values)) => {
                            values[at].copy_with_control(control)?
                        }
                        _ => {
                            return Err(failure(
                                column,
                                GraphIntegerErrorKind::IncompatibleOperands,
                            ));
                        }
                    })),
                    None => OutputValue::Borrowed(Cell::Value(ValueRef::Scalar(&NULL))),
                }
            }
        }
    })
}

}
    };
}

expression_evaluator!(
    synchronous,
    [],
    SynchronousElements,
    Columns,
    [],
    [],
    expression
);
expression_evaluator!(asynchronous, [async], AsynchronousElements, AsyncColumns, [+ Send], [+ Sync], expression_inner);

/// Evaluate a pure HAVING alias through the same governed result-expression
/// kernel as RETURN. Its cells keep exact aggregate domains; no result tuple
/// or graph source is materialized. Admission rejects element-property reads.
pub(super) fn having_value<'g, E, C>(
    value: &'g GraphSetValue,
    columns: impl Fn(usize) -> Result<Cell<'g>, GraphIntegerErrorKind>,
    width: usize,
    column: usize,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), QueryError<E, C>>,
) -> Result<OutputValue<'g>, QueryError<E, C>> {
    let mut input = ExpressionInput {
        columns,
        width,
        locals: Vec::new(),
        read: &mut crate::set_ops::no_element_reads,
    };
    governed_expression(value, &mut input, column, control)
}

/// Resolve a HAVING operand's referenced aliases through the ordinary result
/// evaluator, then read those exact cells with the same evaluator. Each cell
/// is governed before it is retained. Neither stage narrows a count, sum or
/// average to an ordinary graph scalar, and neither can read graph storage.
pub(super) fn having_resolved_value<'g, E, C>(
    inputs: &'g [GraphSetValue],
    value: &'g GraphSetValue,
    columns: impl Fn(usize) -> Result<Cell<'g>, GraphIntegerErrorKind>,
    width: usize,
    column: usize,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), QueryError<E, C>>,
) -> Result<OutputValue<'g>, QueryError<E, C>> {
    let mut input = ExpressionInput {
        columns,
        width,
        locals: Vec::new(),
        read: &mut crate::set_ops::no_element_reads,
    };
    let mut resolved = Vec::new();
    for value in inputs {
        control(GlaExecutionEvent::ScratchEntry)?;
        resolved.push(governed_expression(value, &mut input, column, control)?);
    }
    let mut input = ExpressionInput {
        columns: |at| {
            resolved
                .get(at)
                .map(OutputValue::cell)
                .ok_or(GraphIntegerErrorKind::MissingColumn)
        },
        width: resolved.len(),
        locals: Vec::new(),
        read: &mut crate::set_ops::no_element_reads,
    };
    // A result borrowing one resolved alias must outlive this temporary row.
    Ok(OutputValue::Owned(
        governed_expression(value, &mut input, column, control)?.into_owned(control)?,
    ))
}

/// An aggregate output as an ordinary graph value. Never truncate an
/// aggregate into an i64. A graph value has no exact rational: an average
/// is openCypher's Float, rounded once (fgdb-y255t, option C).
fn graph_value<E, C>(
    value: GraphAggregateValue,
    column: usize,
) -> Result<GraphValue, QueryError<E, C>> {
    let int = |value: i128| {
        i64::try_from(value)
            .map(|value| GraphValue::Scalar(CanonicalScalar::Int(value)))
            .map_err(|_| failure(column, GraphIntegerErrorKind::Overflow))
    };
    match value {
        GraphAggregateValue::Value(value) => Ok(value),
        GraphAggregateValue::Count(value) => int(i128::from(value)),
        GraphAggregateValue::Integer(value) => int(value),
        GraphAggregateValue::Average(value) => {
            Ok(GraphValue::Scalar(CanonicalScalar::Float(value.binary64())))
        }
    }
}

struct ProjectedGroup<'g, 'a> {
    group: Group<'g, 'a>,
    values: Vec<OutputValue<'g>>,
    rank: Vec<GraphAggregateValue>,
}

impl PreparedGraphAggregate {
    fn computed_order_values<'g, E, C>(
        &'g self,
        columns: impl Fn(usize) -> Result<Cell<'g>, GraphIntegerErrorKind>,
        width: usize,
        read: &mut crate::set_ops::ElementRead<'_, E>,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), QueryError<E, C>>,
    ) -> Result<Vec<GraphAggregateValue>, QueryError<E, C>> {
        let mut values = Vec::new();
        let mut input = ExpressionInput {
            columns,
            width,
            locals: Vec::new(),
            read,
        };
        for (column, value) in self.computed_ordering.iter().enumerate() {
            control(GlaExecutionEvent::ScratchEntry)?;
            // Own rank cells before retaining them beside their visible input.
            // No self-referential row and no repeated comparator evaluation.
            values.push(
                governed_expression(value, &mut input, column, control)?.into_owned(control)?,
            );
        }
        Ok(values)
    }

    /// Construct an untransformed COUNT/SUM/AVG result from a delta maintainer.
    /// Keys use the evaluation grouping order and retain their typed domains.
    /// This validates shape and result domains, not the maintained arithmetic.
    /// Callers admit their owned payloads before construction; no copy occurs.
    pub fn incremental_row(
        &self,
        keys: Vec<GraphValue>,
        values: Vec<GraphAggregateValue>,
    ) -> Option<GraphAggregateRow> {
        if !self.supports_incremental_maintenance()
            || keys.len() != self.keys.len()
            || values.len() != self.aggregates.len()
        {
            return None;
        }
        for (key, column) in keys.iter().zip(&self.keys) {
            let valid = match self.input.value_columns().get(*column)? {
                crate::algebra::ValueProjection::Property { .. } => {
                    matches!(key, GraphValue::Scalar(_))
                }
                crate::algebra::ValueProjection::Vertex { .. } => {
                    matches!(key, GraphValue::Vertex(_)) || key.is_null()
                }
                _ => false,
            };
            if !valid || !key.validate_bounds() {
                return None;
            }
        }
        for (aggregate, value) in self.aggregates.iter().zip(&values) {
            let valid = match aggregate.function {
                GraphAggregateFunction::CountRows | GraphAggregateFunction::Count => {
                    matches!(value, GraphAggregateValue::Count(_))
                }
                GraphAggregateFunction::SumInt => {
                    matches!(value, GraphAggregateValue::Integer(_)) || value.is_null()
                }
                GraphAggregateFunction::AverageInt => {
                    matches!(value, GraphAggregateValue::Average(_)) || value.is_null()
                }
                _ => false,
            };
            if !valid {
                return None;
            }
        }
        Some(GraphAggregateRow {
            keys: keys.into_boxed_slice(),
            values: values.into_boxed_slice(),
        })
    }

    fn compare_projected<E>(
        &self,
        left: &ProjectedGroup<'_, '_>,
        right: &ProjectedGroup<'_, '_>,
        distinct: bool,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<Ordering, E> {
        if distinct {
            for (a, b) in left.values.iter().zip(&right.values) {
                let result = compare_cell(
                    a.cell(),
                    b.cell(),
                    false,
                    GraphNullPlacement::First,
                    false,
                    control,
                )?;
                if result != Ordering::Equal {
                    return Ok(result);
                }
            }
        }
        // These cells were evaluated once for every qualified group before
        // selection. Reuse the exact result cells, not a scalar conversion or
        // a second execution of their expressions inside the comparator.
        for order in &self.projected_ordering {
            let (left, right) = if self.has_computed_ordering() {
                (
                    result_cell(&left.rank[order.column]),
                    result_cell(&right.rank[order.column]),
                )
            } else {
                (
                    left.values[order.column].cell(),
                    right.values[order.column].cell(),
                )
            };
            let result = compare_cell(
                left,
                right,
                order.descending,
                if order.nulls_first {
                    GraphNullPlacement::First
                } else {
                    GraphNullPlacement::Last
                },
                true,
                control,
            )?;
            if result != Ordering::Equal {
                return Ok(result);
            }
        }
        for order in &self.ordering {
            let result = compare_cell(
                left.group.cell(order.column),
                right.group.cell(order.column),
                order.descending,
                order.nulls,
                true,
                control,
            )?;
            if result != Ordering::Equal {
                return Ok(result);
            }
        }
        // Hidden evaluation keys, not the possibly noninjective output, remain
        // the canonical final tiebreak and DISTINCT representative selector.
        for (a, b) in left.group.key.iter().zip(right.group.key) {
            control(GlaExecutionEvent::Work)?;
            for _ in 0..a.payload_units().max(b.payload_units()) {
                control(GlaExecutionEvent::Work)?;
            }
            let result = a.cmp(b);
            if result != Ordering::Equal {
                return Ok(result);
            }
        }
        Ok(left.group.key.len().cmp(&right.group.key.len()))
    }

    fn projected_equal<E>(
        &self,
        left: &ProjectedGroup<'_, '_>,
        right: &ProjectedGroup<'_, '_>,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<bool, E> {
        for (a, b) in left.values.iter().zip(&right.values) {
            if compare_cell(
                a.cell(),
                b.cell(),
                false,
                GraphNullPlacement::First,
                false,
                control,
            )? != Ordering::Equal
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn sift_projected<E>(
        &self,
        heap: &mut [ProjectedGroup<'_, '_>],
        mut root: usize,
        end: usize,
        distinct: bool,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<(), E> {
        while root < end / 2 {
            let mut child = 2 * root + 1;
            if child + 1 < end
                && self.compare_projected(&heap[child], &heap[child + 1], distinct, control)?
                    == Ordering::Less
            {
                child += 1;
            }
            if self.compare_projected(&heap[root], &heap[child], distinct, control)?
                != Ordering::Less
            {
                break;
            }
            control(GlaExecutionEvent::Work)?;
            heap.swap(root, child);
            root = child;
        }
        Ok(())
    }

    fn sort_projected<E>(
        &self,
        rows: &mut [ProjectedGroup<'_, '_>],
        distinct: bool,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<(), E> {
        let len = rows.len();
        for root in (0..len / 2).rev() {
            self.sift_projected(rows, root, len, distinct, control)?;
        }
        for end in (1..len).rev() {
            control(GlaExecutionEvent::Work)?;
            rows.swap(0, end);
            self.sift_projected(rows, 0, end, distinct, control)?;
        }
        Ok(())
    }

    pub(super) fn finish_projected_groups<'g, 'a: 'g, E, C>(
        &'g self,
        groups: &'g BTreeMap<Vec<ValueRef<'a>>, Vec<Accumulator<'a>>>,
        projection: &'g [crate::GraphSetProjection],
        read: &mut crate::set_ops::ElementRead<'_, E>,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), QueryError<E, C>>,
    ) -> Result<Vec<GraphAggregateRow>, QueryError<E, C>> {
        let mut control: &mut dyn FnMut(GlaExecutionEvent) -> Result<(), QueryError<E, C>> =
            control;
        let control = &mut control;
        let mut rows = Vec::new();
        // Complete every surviving group's expressions before selection, even
        // for an impossible page. No result-row charge or hidden payload copy.
        for (key, state) in groups {
            control(GlaExecutionEvent::Work)?;
            let group = Group { key, state };
            if !self.keep(group, control)? {
                continue;
            }
            control(GlaExecutionEvent::ScratchEntry)?;
            let mut values = Vec::new();
            let mut input = ExpressionInput {
                columns: |at| input_cell(group, at),
                width: group.key.len() + group.state.len(),
                locals: Vec::new(),
                read,
            };
            for (column, value) in projection.iter().enumerate() {
                control(GlaExecutionEvent::ScratchEntry)?;
                values.push(governed_expression(
                    value.value(),
                    &mut input,
                    column,
                    control,
                )?);
            }
            let group_width = group.key.len() + group.state.len();
            let rank = self.computed_order_values(
                |at| {
                    if at < group_width {
                        input_cell(group, at)
                    } else {
                        values
                            .get(at - group_width)
                            .map(OutputValue::cell)
                            .ok_or(GraphIntegerErrorKind::MissingColumn)
                    }
                },
                group_width + values.len(),
                input.read,
                control,
            )?;
            control(GlaExecutionEvent::ScratchEntry)?;
            rows.push(ProjectedGroup {
                group,
                values,
                rank,
            });
        }
        if self.output_distinct {
            self.sort_projected(&mut rows, true, control)?;
            let mut unique = 0;
            for read in 0..rows.len() {
                if unique == 0 || !self.projected_equal(&rows[unique - 1], &rows[read], control)? {
                    if unique != read {
                        control(GlaExecutionEvent::Work)?;
                        rows.swap(unique, read);
                    }
                    unique += 1;
                }
            }
            rows.truncate(unique);
        }
        if self.output_distinct || !self.ordering.is_empty() || !self.projected_ordering.is_empty()
        {
            self.sort_projected(&mut rows, false, control)?;
        }
        let offset = usize::try_from(self.offset).unwrap_or(usize::MAX);
        let count = self
            .count
            .and_then(|count| usize::try_from(count).ok())
            .unwrap_or(usize::MAX);
        let mut output = Vec::new();
        for row in rows.into_iter().skip(offset).take(count) {
            control(GlaExecutionEvent::ResultRow)?;
            control(GlaExecutionEvent::ScratchEntry)?;
            let mut values = Vec::new();
            for value in row.values {
                control(GlaExecutionEvent::ScratchEntry)?;
                values.push(value.into_owned(control)?);
            }
            output.push(GraphAggregateRow {
                keys: Box::new([]),
                values: values.into_boxed_slice(),
            });
        }
        Ok(output)
    }
}

fn compare_cell<E>(
    a: Cell<'_>,
    b: Cell<'_>,
    descending: bool,
    nulls: GraphNullPlacement,
    orderability: bool,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<Ordering, E> {
    control(GlaExecutionEvent::Work)?;
    let result = match (a.is_null(), b.is_null()) {
        (true, true) => Ordering::Equal,
        (true, false) => {
            if nulls == GraphNullPlacement::First {
                Ordering::Less
            } else {
                Ordering::Greater
            }
        }
        (false, true) => {
            if nulls == GraphNullPlacement::First {
                Ordering::Greater
            } else {
                Ordering::Less
            }
        }
        (false, false) => {
            for _ in 0..a.payload_units().max(b.payload_units()) {
                control(GlaExecutionEvent::Work)?;
            }
            let result = if orderability {
                a.compare_orderability(b)
            } else {
                a.compare(b)
            };
            if descending { result.reverse() } else { result }
        }
    };
    Ok(result)
}

#[cfg(test)]
mod incremental_row_tests {
    use super::*;
    use crate::algebra::{GraphColumn, GraphPatternBuilder};
    use fgdb_delta_types::PropertyKeyId;
    use fgdb_types::VId;

    fn shape(keys: &[usize], count: Option<u64>) -> PreparedGraphAggregate {
        let mut input = GraphPatternBuilder::new();
        input.vertex("n").unwrap();
        let input = input
            .prepare_values(
                &[
                    GraphColumn::property("group", "n", PropertyKeyId(1)),
                    GraphColumn::property("score", "n", PropertyKeyId(2)),
                ],
                0,
                None,
            )
            .unwrap()
            .with_duplicates();
        PreparedGraphAggregate::prepare(
            input,
            keys,
            &[
                GraphAggregate::count_rows("rows"),
                GraphAggregate::sum_int("sum", 1),
                GraphAggregate::average_int("average", 1),
            ],
            0,
            count,
        )
        .unwrap()
    }
    fn values() -> Vec<GraphAggregateValue> {
        vec![
            GraphAggregateValue::Count(2),
            GraphAggregateValue::Integer(3),
            GraphAggregateValue::Average(GraphExactAverage::new(3, 2).unwrap()),
        ]
    }

    #[test]
    fn maintained_rows_preserve_key_and_exact_result_domains() {
        let query = shape(&[0], None);
        let key = GraphValue::Scalar(CanonicalScalar::ucs_basic_text("group").unwrap());
        let row = query.incremental_row(vec![key.clone()], values()).unwrap();
        assert_eq!(row.keys(), &[key]);
        assert_eq!(row.values(), values());
        assert!(query.incremental_row(Vec::new(), values()).is_none());
        assert!(
            query
                .incremental_row(vec![GraphValue::Vertex(VId(1))], values())
                .is_none()
        );
        let null = GraphValue::Scalar(CanonicalScalar::Null);
        let mut wrong = values();
        wrong[0] = GraphAggregateValue::Integer(2);
        assert!(query.incremental_row(vec![null.clone()], wrong).is_none());
        let mut wrong = values();
        wrong[2] = GraphAggregateValue::Integer(1);
        assert!(query.incremental_row(vec![null.clone()], wrong).is_none());
        assert!(
            query
                .incremental_row(vec![null], vec![GraphAggregateValue::Count(1)])
                .is_none()
        );
    }

    #[test]
    fn value_case_compares_and_returns_wide_aggregate_cells_exactly() {
        let source = shape(&[], None);
        let cells = vec![
            GraphAggregateValue::Count(u64::MAX),
            GraphAggregateValue::Integer(2 * i128::from(i64::MAX)),
            GraphAggregateValue::Average(GraphExactAverage::new(9_007_199_254_740_993, 1).unwrap()),
        ];
        let row = source.incremental_row(Vec::new(), cells.clone()).unwrap();
        let scalar = |value| GraphSetValue::Value(GraphValue::Scalar(value));
        let equal = |left, right| GraphSetValue::Equal {
            left: Box::new(left),
            right: Box::new(right),
        };
        let mut projection = (0..3)
            .map(|column| {
                crate::GraphSetProjection::new(
                    format!("selected_{column}"),
                    GraphSetValue::Case {
                        arms: vec![(
                            equal(GraphSetValue::Column(column), GraphSetValue::Column(column)),
                            GraphSetValue::Column(column),
                        )],
                        otherwise: Some(Box::new(scalar(CanonicalScalar::Null))),
                    },
                )
            })
            .collect::<Vec<_>>();
        for (name, left, right) in [
            (
                "unequal_wide",
                GraphSetValue::Column(0),
                GraphSetValue::Column(1),
            ),
            (
                "rounded_average",
                GraphSetValue::Column(2),
                scalar(CanonicalScalar::Int(9_007_199_254_740_992)),
            ),
            (
                "exact_average",
                GraphSetValue::Column(2),
                scalar(CanonicalScalar::Int(9_007_199_254_740_993)),
            ),
            (
                "null",
                GraphSetValue::Column(0),
                scalar(CanonicalScalar::Null),
            ),
            (
                "other_domain",
                GraphSetValue::Column(1),
                scalar(CanonicalScalar::Bool(true)),
            ),
        ] {
            projection.push(crate::GraphSetProjection::new(name, equal(left, right)));
        }
        let query = source.with_output_projection(projection).unwrap();
        let output = query
            .project_incremental_output(&row, &mut |_| Ok::<(), ()>(()))
            .unwrap()
            .unwrap();
        assert_eq!(&output.values()[..3], cells.as_slice());
        let comparisons = output.values()[3..]
            .iter()
            .map(|value| value.as_value().unwrap().as_scalar().unwrap().clone())
            .collect::<Vec<_>>();
        assert_eq!(
            comparisons,
            [
                CanonicalScalar::Bool(false),
                CanonicalScalar::Bool(false),
                CanonicalScalar::Bool(true),
                CanonicalScalar::Null,
                CanonicalScalar::Bool(false),
            ]
        );
    }

    #[test]
    fn native_membership_and_order_preserve_counts_wide_sums_and_exact_averages() {
        let source = shape(&[], None);
        let row = source
            .incremental_row(
                Vec::new(),
                vec![
                    GraphAggregateValue::Count(u64::MAX),
                    GraphAggregateValue::Integer(2 * i128::from(i64::MAX)),
                    GraphAggregateValue::Average(
                        GraphExactAverage::new(9_007_199_254_740_993, 1).unwrap(),
                    ),
                ],
            )
            .unwrap();
        let scalar = |value| GraphValue::Scalar(value);
        let int = |value| scalar(CanonicalScalar::Int(value));
        let float = |value| scalar(CanonicalScalar::Float(fgdb_types::CanonicalF64::new(value)));
        let member = |column, members: Vec<GraphValue>| GraphSetValue::In {
            value: Box::new(GraphSetValue::Column(column)),
            list: Box::new(GraphSetValue::Value(GraphValue::List(
                members.into_boxed_slice(),
            ))),
        };
        let ordered = |comparison, left, right| GraphSetValue::Ordered {
            comparison,
            left: Box::new(left),
            right: Box::new(right),
        };
        let value = |value| GraphSetValue::Value(value);
        let null = || scalar(CanonicalScalar::Null);
        let cases = [
            (member(0, vec![]), Some(false)),
            (member(0, vec![int(i64::MAX)]), Some(false)),
            (
                member(0, vec![float(18_446_744_073_709_551_616.0)]),
                Some(false),
            ),
            (
                member(1, vec![float(18_446_744_073_709_551_616.0)]),
                Some(false),
            ),
            (member(2, vec![int(9_007_199_254_740_992)]), Some(false)),
            (member(2, vec![int(9_007_199_254_740_993)]), Some(true)),
            (
                member(2, vec![null(), int(9_007_199_254_740_993)]),
                Some(true),
            ),
            (
                member(2, vec![int(9_007_199_254_740_993), null()]),
                Some(true),
            ),
            (member(2, vec![null(), int(9_007_199_254_740_992)]), None),
            (
                member(0, vec![scalar(CanonicalScalar::Bool(true))]),
                Some(false),
            ),
            (member(0, vec![GraphValue::Vertex(VId(1))]), Some(false)),
            (
                GraphSetValue::In {
                    value: Box::new(GraphSetValue::Column(0)),
                    list: Box::new(value(null())),
                },
                None,
            ),
            (
                ordered(
                    IntegerComparison::Greater,
                    GraphSetValue::Column(0),
                    GraphSetValue::Column(1),
                ),
                Some(true),
            ),
            (
                ordered(
                    IntegerComparison::Less,
                    GraphSetValue::Column(1),
                    value(float(18_446_744_073_709_551_616.0)),
                ),
                Some(true),
            ),
            (
                ordered(
                    IntegerComparison::Greater,
                    GraphSetValue::Column(2),
                    value(int(9_007_199_254_740_992)),
                ),
                Some(true),
            ),
            (
                ordered(
                    IntegerComparison::LessOrEqual,
                    value(int(9_007_199_254_740_993)),
                    GraphSetValue::Column(2),
                ),
                Some(true),
            ),
            (
                ordered(
                    IntegerComparison::GreaterOrEqual,
                    GraphSetValue::Column(0),
                    value(scalar(CanonicalScalar::Bool(false))),
                ),
                None,
            ),
            (
                ordered(
                    IntegerComparison::Less,
                    value(null()),
                    GraphSetValue::Column(1),
                ),
                None,
            ),
        ];
        for (predicate, expected) in cases {
            let query = source
                .clone()
                .with_output_projection(vec![crate::GraphSetProjection::new("v", predicate)])
                .unwrap();
            let result = query
                .project_incremental_output(&row, &mut |_| Ok::<_, ()>(()))
                .unwrap()
                .unwrap();
            assert_eq!(
                result.values()[0].as_value().unwrap().as_scalar(),
                Some(&expected.map_or(CanonicalScalar::Null, CanonicalScalar::Bool)),
            );
        }
    }

    #[test]
    fn native_membership_keeps_every_checkpoint_after_a_match() {
        let source = shape(&[], None);
        let row = source.incremental_row(Vec::new(), values()).unwrap();
        let predicate = GraphSetValue::In {
            value: Box::new(GraphSetValue::Column(2)),
            list: Box::new(GraphSetValue::Value(GraphValue::List(
                vec![
                    GraphValue::Scalar(CanonicalScalar::Float(fgdb_types::CanonicalF64::new(1.5))),
                    GraphValue::Scalar(CanonicalScalar::Null),
                    GraphValue::Scalar(CanonicalScalar::Int(1)),
                    GraphValue::Scalar(CanonicalScalar::ucs_basic_text("late member").unwrap()),
                ]
                .into_boxed_slice(),
            ))),
        };
        let query = source
            .with_output_projection(vec![crate::GraphSetProjection::new("v", predicate)])
            .unwrap();
        let mut checkpoints = 0;
        let result = query
            .project_incremental_output(&row, &mut |_| {
                checkpoints += 1;
                Ok::<_, usize>(())
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            result.values()[0].as_value().unwrap().as_scalar(),
            Some(&CanonicalScalar::Bool(true)),
        );
        for stop in 1..=checkpoints {
            let mut visited = 0;
            let failure = query.project_incremental_output(&row, &mut |_| {
                visited += 1;
                if visited == stop { Err(stop) } else { Ok(()) }
            });
            assert!(matches!(failure, Err(GqlQueryError::Interrupted(at)) if at == stop));
            assert_eq!(visited, stop);
        }
    }

    #[test]
    fn membership_accepts_compact_and_stored_lists_without_changing_recursive_equality() {
        let integers = vec![GraphValue::Scalar(CanonicalScalar::Int(1))].into_boxed_slice();
        let stored = fgdb_types::CanonicalPropertyValue::List(
            fgdb_types::CanonicalList::try_new(vec![
                fgdb_types::CanonicalPropertyValue::List(
                    fgdb_types::CanonicalList::try_new(vec![CanonicalScalar::Int(1).into()])
                        .unwrap(),
                ),
                CanonicalScalar::Null.into(),
            ])
            .unwrap(),
        );
        let vertices = [VId(1), VId(2)];
        let edges = [EId(1), EId(2)];
        let predicate = GraphSetValue::In {
            value: Box::new(GraphSetValue::Column(0)),
            list: Box::new(GraphSetValue::Column(1)),
        };
        for (value, list, truth) in [
            (
                Cell::Value(ValueRef::Vertex(VId(1))),
                Cell::Value(ValueRef::Vertices(&vertices)),
                Some(true),
            ),
            (
                Cell::Value(ValueRef::Edge(EId(2))),
                Cell::Value(ValueRef::Edges(&edges)),
                Some(true),
            ),
            (
                Cell::Value(ValueRef::Vertex(VId(1))),
                Cell::Value(ValueRef::Edges(&edges)),
                Some(false),
            ),
            (
                Cell::Count(1),
                Cell::Value(ValueRef::Vertices(&vertices)),
                Some(false),
            ),
            (
                Cell::Value(ValueRef::List(&integers)),
                Cell::Value(ValueRef::Stored(&stored)),
                Some(true),
            ),
        ] {
            let cells = [value, list];
            let result = having_value(&predicate, |column| Ok(cells[column]), 2, 0, &mut |_| {
                Ok::<_, QueryError<(), ()>>(())
            })
            .unwrap();
            assert_eq!(element_truth::<(), ()>(result.cell(), 0).unwrap(), truth);
        }
    }

    #[test]
    fn empty_global_and_all_null_group_rows_remain_distinct_from_transformed_output() {
        let null = GraphAggregateValue::Value(GraphValue::Scalar(CanonicalScalar::Null));
        let global = shape(&[], None)
            .incremental_row(
                Vec::new(),
                vec![GraphAggregateValue::Count(0), null.clone(), null.clone()],
            )
            .unwrap();
        assert!(global.keys().is_empty());
        assert_eq!(global.get(0).unwrap().as_count(), Some(0));
        let query = shape(&[0], None);
        let key = GraphValue::Scalar(CanonicalScalar::Null);
        let grouped = query
            .incremental_row(
                vec![key.clone()],
                vec![GraphAggregateValue::Count(2), null.clone(), null],
            )
            .unwrap();
        assert_eq!(grouped.keys(), std::slice::from_ref(&key));
        assert_eq!(grouped.get(0).unwrap().as_count(), Some(2));
        assert!(
            shape(&[0], Some(1))
                .incremental_row(vec![key], values())
                .is_none()
        );
    }
}
