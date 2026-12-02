//! Awaited completed-group effects over the cold session's affine source.
//! Source and frame reservations remain live across suspension; every reached
//! operand uses the original cut, capability and cumulative native counters.

use super::*;
use crate::NativeAggregateSpoolError;
use fgdb_gql::GraphAggregateRow;
use fgdb_gql::spill_aggregate::SpillAggregateDefinition;

pub(super) type OutputError = GqlQueryError<
    fgdb_gql::GraphAggregateError<fgdb_gql::scan_stream::ScanError<crate::ReadError>>,
    NativeAggregateSpoolError,
>;

fn source_error(error: NativeSpoolError) -> OutputError {
    GqlQueryError::Interrupted(match error {
        NativeSpoolError::Aggregate(error) => *error,
        error => NativeAggregateSpoolError::Spool(error),
    })
}

fn control_error(error: OutputError) -> NativeSpoolError {
    let error = match error {
        GqlQueryError::Interrupted(error) => return error.into(),
        GqlQueryError::Source(error) => GqlQueryError::Source(error),
        GqlQueryError::Rows(error) => GqlQueryError::Rows(error),
        GqlQueryError::Evaluator(error) => GqlQueryError::Evaluator(error),
        GqlQueryError::IdentifiedEdgesRequired => GqlQueryError::IdentifiedEdgesRequired,
        GqlQueryError::Data(error) => GqlQueryError::Data(error),
    };
    NativeAggregateSpoolError::Execute(Box::new(error)).into()
}

struct OutputElements<'a, S>(&'a mut S);

impl<S: AsyncSpillElementSource<Error = NativeSpoolError>> AsyncSpillElementSource
    for OutputElements<'_, S>
{
    type Error = OutputError;
    type Property = S::Property;

    async fn element_property(
        &mut self,
        _element: ElementId,
        _key: PropertyKeyId,
    ) -> Option<core::result::Result<Option<Self::Property>, OutputError>> {
        None
    }

    async fn element_property_with_control(
        &mut self,
        element: ElementId,
        key: PropertyKeyId,
        control: &mut (impl FnMut(GlaExecutionEvent) -> core::result::Result<(), OutputError> + Send),
    ) -> Option<core::result::Result<Option<Self::Property>, OutputError>> {
        self.0
            .element_property_with_control(element, key, &mut |event| {
                control(event).map_err(control_error)
            })
            .await
            .map(|result| result.map_err(source_error))
    }

    async fn element_metadata_with_control(
        &mut self,
        element: ElementId,
        kind: fgdb_gql::GraphElementMetadata,
        catalog: &fgdb_gql::ReverseSymbolCatalog,
        control: &mut (impl FnMut(GlaExecutionEvent) -> core::result::Result<(), OutputError> + Send),
    ) -> Option<core::result::Result<Option<fgdb_gql::algebra::GraphValue>, OutputError>> {
        self.0
            .element_metadata_with_control(element, kind, catalog, &mut |event| {
                control(event).map_err(control_error)
            })
            .await
            .map(|result| result.map_err(source_error))
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn project<V: Vfs + Clone, C: FnMut() -> u64 + Send>(
    host: &mut Host<'_, V, C>,
    definition: &SpillAggregateDefinition,
    row: GraphAggregateRow,
    policy: GqlQueryPolicy,
    records: &mut u64,
    pool: &MemoryPool,
    cx: &QueryCx,
    control: &mut (
             dyn FnMut(GlaExecutionEvent) -> core::result::Result<(), NativeAggregateSpoolError>
                 + Send
         ),
) -> core::result::Result<(GraphAggregateRow, Option<GraphAggregateRow>), OutputError> {
    host.check_snapshot(host.at).map_err(source_error)?;
    host.checkpoint().map_err(source_error)?;
    if definition.output_requires_complete_element_metadata() {
        return Err(GqlQueryError::Interrupted(
            NativeAggregateSpoolError::Unsupported,
        ));
    }
    let execution = host.execution.clone();
    // The lexical reader retires before its checkout parks the backend. A
    // pending drop therefore cannot return a live borrowed source to the slot.
    let mut checkout = elements::Checkout::new(host.returned.clone()).map_err(source_error)?;
    let mut source = elements::Elements::new(
        checkout.view(),
        host.points.take(),
        host.cx,
        host.at,
        execution.clone(),
        policy.rows,
        *records,
    )
    .map_err(source_error)?;
    let result = definition
        .project_output_with_rank_with_async_elements(
            row,
            &mut OutputElements(&mut source),
            &mut |event| {
                execution
                    .borrow_mut()
                    .checkpoint()
                    .map_err(authorized)
                    .map_err(source_error)?;
                let event = match event {
                    fgdb_gql::stream::VertexScanEvent::Work => GlaExecutionEvent::Work,
                    fgdb_gql::stream::VertexScanEvent::ScratchEntry => {
                        GlaExecutionEvent::ScratchEntry
                    }
                };
                control(event).map_err(GqlQueryError::Interrupted)
            },
            &|bytes| {
                pool.reserve(cx, bytes)
                    .map_err(SpillError::Memory)
                    .map_err(NativeAggregateSpoolError::from)
                    .map_err(GqlQueryError::Interrupted)
            },
        )
        .await;
    let (state, used) = source.into_state();
    host.points = Some(state);
    *records = used;
    result
}
