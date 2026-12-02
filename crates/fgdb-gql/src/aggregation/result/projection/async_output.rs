//! Awaited effects for the shared exact aggregate expression evaluator.
//! No expression is replayed and no element operand is prefetched. Source
//! reservations outlive property copies; recursive frames have independent
//! physical guards that retire on completion or pending-future drop.

use super::*;
use crate::spill_set::AsyncSpillElementSource;
use std::borrow::Borrow;
use std::sync::Mutex;

pub(super) async fn property<R, C>(
    read: &mut R,
    element: ElementId,
    key: PropertyKeyId,
    column: usize,
    control: &mut C,
) -> Option<Result<Option<CanonicalPropertyValue>, Erased>>
where
    R: AsynchronousElements + ?Sized,
    C: FnMut(GlaExecutionEvent) -> Result<(), Erased> + Send,
{
    let result = read
        .element_property_with_control(element, key, control)
        .await?;
    Some(match result {
        Err(error) => Err(error),
        Ok(None) => Ok(None),
        Ok(Some(property)) => {
            // Keep the authenticated source owner while admitting the copy.
            // The expression body then owns the same canonical value as its
            // synchronous counterpart, without narrowing aggregate numbers.
            let value: &CanonicalPropertyValue = property.borrow();
            (|| {
                let heap = value
                    .owned_heap_bytes_controlled(&mut || control(GlaExecutionEvent::Work))?
                    .ok_or_else(|| failure(column, GraphIntegerErrorKind::Overflow))?;
                let bytes = core::mem::size_of::<CanonicalPropertyValue>()
                    .checked_add(heap)
                    .ok_or_else(|| failure(column, GraphIntegerErrorKind::Overflow))?;
                for _ in 0..bytes.div_ceil(GRAPH_VALUE_PAYLOAD_UNIT_BYTES) {
                    control(GlaExecutionEvent::ScratchEntry)?;
                }
                Ok(Some(value.clone()))
            })()
        }
    })
}

fn keep<E>(failed: &Mutex<Option<E>>, error: E) -> Erased {
    *failed.lock().unwrap_or_else(|error| error.into_inner()) = Some(error);
    GqlQueryError::Interrupted(Stop)
}

fn restore<E>(failed: &Mutex<Option<E>>) -> E {
    failed
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .take()
        .expect("an erased asynchronous effect retains its original error")
}

struct Elements<'a, S: ?Sized, E> {
    source: &'a mut S,
    failed: &'a Mutex<Option<E>>,
}

impl<S, E> AsyncSpillElementSource for Elements<'_, S, E>
where
    S: AsyncSpillElementSource<Error = E> + ?Sized,
    E: Send,
{
    type Error = Erased;
    type Property = S::Property;

    async fn element_property(
        &mut self,
        _element: ElementId,
        _key: PropertyKeyId,
    ) -> Option<Result<Option<Self::Property>, Erased>> {
        None
    }

    async fn element_property_with_control(
        &mut self,
        element: ElementId,
        key: PropertyKeyId,
        control: &mut (impl FnMut(GlaExecutionEvent) -> Result<(), Erased> + Send),
    ) -> Option<Result<Option<Self::Property>, Erased>> {
        let failed = self.failed;
        self.source
            .element_property_with_control(element, key, &mut |event| {
                control(event).map_err(|_| restore(failed))
            })
            .await
            .map(|result| result.map_err(|error| keep(failed, error)))
    }

    async fn element_metadata_with_control(
        &mut self,
        element: ElementId,
        kind: crate::GraphElementMetadata,
        catalog: &crate::ReverseSymbolCatalog,
        control: &mut (impl FnMut(GlaExecutionEvent) -> Result<(), Erased> + Send),
    ) -> Option<Result<Option<GraphValue>, Erased>> {
        let failed = self.failed;
        self.source
            .element_metadata_with_control(element, kind, catalog, &mut |event| {
                control(event).map_err(|_| restore(failed))
            })
            .await
            .map(|result| result.map_err(|error| keep(failed, error)))
    }
}

async fn evaluate<'g, S, C, M, G>(
    value: &'g GraphSetValue,
    input: &mut ExpressionState<'_, AsyncColumns<'_, 'g>, S>,
    column: usize,
    control: &mut C,
    reserve: &M,
) -> Result<GraphAggregateValue, Erased>
where
    S: AsynchronousElements,
    C: FnMut(GlaExecutionEvent) -> Result<(), Erased> + Send,
    M: Fn(usize) -> Result<G, Erased> + Sync,
    G: Send,
{
    let mut frame = reserve_expression_future(
        asynchronous::expression(value, input, column, control, reserve),
        reserve,
    )?;
    let result = frame.0.as_mut().await;
    drop(frame);
    result?.into_owned(control)
}

impl PreparedGraphAggregate {
    async fn project_exact_async<S, C, M, G>(
        &self,
        row: &GraphAggregateRow,
        read: &mut S,
        control: &mut C,
        reserve: &M,
    ) -> Result<(GraphAggregateRow, Option<GraphAggregateRow>), Erased>
    where
        S: AsynchronousElements,
        C: FnMut(GlaExecutionEvent) -> Result<(), Erased> + Send,
        M: Fn(usize) -> Result<G, Erased> + Sync,
        G: Send,
    {
        let columns = |at: usize| {
            if at < row.keys.len() {
                Ok(Cell::Value(value_ref(&row.keys[at])))
            } else {
                row.values
                    .get(at - row.keys.len())
                    .map(result_cell)
                    .ok_or(GraphIntegerErrorKind::MissingColumn)
            }
        };
        let mut input = ExpressionState {
            columns: &columns as AsyncColumns<'_, '_>,
            width: row.keys.len() + row.values.len(),
            locals: Vec::new(),
            read: &mut *read,
        };
        control(GlaExecutionEvent::ScratchEntry)?;
        let mut keys = Vec::new();
        let mut values = Vec::new();
        if let Some(projection) = &self.output_projection {
            for (column, output) in projection.iter().enumerate() {
                control(GlaExecutionEvent::ScratchEntry)?;
                values.push(evaluate(output.value(), &mut input, column, control, reserve).await?);
            }
        } else {
            if let Some(projection) = &self.key_output {
                for &column in &projection.columns {
                    control(GlaExecutionEvent::Work)?;
                    keys.push(row.keys[column].copy_with_control(control)?);
                }
            } else {
                for key in &row.keys {
                    control(GlaExecutionEvent::Work)?;
                    keys.push(key.copy_with_control(control)?);
                }
            }
            for value in &row.values[..self.output_aggregates] {
                control(GlaExecutionEvent::Work)?;
                values.push(OutputValue::Borrowed(result_cell(value)).into_owned(control)?);
            }
        }
        control(GlaExecutionEvent::Work)?;
        let projected = GraphAggregateRow {
            keys: keys.into_boxed_slice(),
            values: values.into_boxed_slice(),
        };
        drop(input);
        let rank = if self.computed_ordering.is_empty() {
            None
        } else {
            let width = row.keys.len() + row.values.len();
            let columns = |at: usize| {
                if at < row.keys.len() {
                    Ok(Cell::Value(value_ref(&row.keys[at])))
                } else if at < width {
                    Ok(result_cell(&row.values[at - row.keys.len()]))
                } else {
                    projected
                        .values
                        .get(at - width)
                        .map(result_cell)
                        .ok_or(GraphIntegerErrorKind::MissingColumn)
                }
            };
            let mut input = ExpressionState {
                columns: &columns as AsyncColumns<'_, '_>,
                width: width + projected.values.len(),
                locals: Vec::new(),
                read,
            };
            let mut values = Vec::new();
            for (column, value) in self.computed_ordering.iter().enumerate() {
                control(GlaExecutionEvent::ScratchEntry)?;
                values.push(evaluate(value, &mut input, column, control, reserve).await?);
            }
            Some(GraphAggregateRow {
                keys: Box::new([]),
                values: values.into_boxed_slice(),
            })
        };
        Ok((projected, rank))
    }

    pub(crate) async fn project_complete_output_with_async_elements<S, E, C, M, G>(
        &self,
        row: &GraphAggregateRow,
        source: &mut S,
        control: &mut (impl FnMut(GlaExecutionEvent) -> Result<(), QueryError<E, C>> + Send),
        reserve: &M,
    ) -> Result<(GraphAggregateRow, Option<GraphAggregateRow>), QueryError<E, C>>
    where
        S: AsyncSpillElementSource<Error = QueryError<E, C>>,
        E: Send,
        C: Send,
        M: Fn(usize) -> Result<G, QueryError<E, C>> + Sync,
        G: Send,
    {
        let failed = Mutex::new(None);
        let result = self
            .project_exact_async(
                row,
                &mut Elements {
                    source,
                    failed: &failed,
                },
                &mut |event| control(event).map_err(|error| keep(&failed, error)),
                &|bytes| reserve(bytes).map_err(|error| keep(&failed, error)),
            )
            .await;
        if let Some(error) = failed
            .into_inner()
            .unwrap_or_else(|error| error.into_inner())
        {
            return Err(error);
        }
        result.map_err(|error| match error {
            GqlQueryError::Interrupted(Stop) => unreachable!("erased stop retains its failure"),
            GqlQueryError::Source(error) => GqlQueryError::Source(
                error.map_source(|Stop| unreachable!("erased source retains its failure")),
            ),
            GqlQueryError::Rows(error) => GqlQueryError::Rows(error),
            GqlQueryError::Evaluator(error) => GqlQueryError::Evaluator(error),
            GqlQueryError::IdentifiedEdgesRequired => GqlQueryError::IdentifiedEdgesRequired,
            GqlQueryError::Data(error) => GqlQueryError::Data(error),
        })
    }
}
