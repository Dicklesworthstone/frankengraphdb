//! Exact terminal aggregates over the same scoped external relation owner.
//! Complete groups retain their wide numeric cells and collection payloads;
//! only final delivered groups consume the signed result-row allowance.

use super::*;
use crate::query::view::spool_terminal_aggregate_with_host;
use crate::{NativeAggregateSpoolCursor, NativeAggregateSpoolError, NativeAggregateSpoolRow};
use fgdb_gql::spill_aggregate::{AsyncSpillAggregatePlan, SpillAggregateDefinition};
use fgdb_gql::{
    GraphAggregateRow, GraphAggregateTextSlot, GraphElementMetadataError, GraphElementReader,
};
use std::cell::RefCell;

pub(super) type OutputError = GqlQueryError<
    fgdb_gql::GraphAggregateError<fgdb_gql::scan_stream::ScanError<crate::ReadError>>,
    NativeAggregateSpoolError,
>;

fn output_source_error(error: NativeSpoolError) -> OutputError {
    // The scoped reader's existing error channel also carries its callback's
    // exact native refusal. Unwrap that transport rather than fabricating a
    // cancellation or changing a memory/budget error into a source failure.
    GqlQueryError::Interrupted(match error {
        NativeSpoolError::Aggregate(error) => *error,
        error => NativeAggregateSpoolError::Spool(error),
    })
}

struct OutputElements<'a, 's, 'q, C, F> {
    source: &'a RefCell<ScopedElements<'s, 'q, C>>,
    control: &'a RefCell<F>,
}

impl<C, F> GraphElementReader<OutputError> for OutputElements<'_, '_, '_, C, F>
where
    C: FnMut() -> u64,
    F: FnMut(GlaExecutionEvent) -> core::result::Result<(), NativeAggregateSpoolError>,
{
    fn element_property(
        &mut self,
        element: ElementId,
        key: PropertyKeyId,
    ) -> core::result::Result<Option<CanonicalPropertyValue>, OutputError> {
        let mut control =
            |event| (self.control.borrow_mut())(event).map_err(NativeSpoolError::from);
        let value = self
            .source
            .borrow_mut()
            .read(element, key, &mut control)
            .map_err(output_source_error)?;
        let Some(value) = value else {
            return Ok(None);
        };
        let heap = value
            .owned_heap_bytes_controlled(&mut || control(GlaExecutionEvent::Work))
            .map_err(output_source_error)?
            .ok_or_else(|| output_source_error(SpillError::SizeOverflow.into()))?;
        let bytes = std::mem::size_of::<CanonicalPropertyValue>()
            .checked_add(heap)
            .ok_or_else(|| output_source_error(SpillError::SizeOverflow.into()))?;
        // The original output frame's reservation owns this selected-property
        // copy until encoding completes. Unrelated properties stay borrowed.
        for _ in 0..bytes.div_ceil(fgdb_gql::algebra::GRAPH_VALUE_PAYLOAD_UNIT_BYTES) {
            control(GlaExecutionEvent::ScratchEntry).map_err(output_source_error)?;
        }
        Ok(Some(value.clone()))
    }

    fn element_metadata(
        &mut self,
        element: ElementId,
        kind: fgdb_gql::GraphElementMetadata,
        catalog: &fgdb_gql::ReverseSymbolCatalog,
        control: &mut dyn FnMut(GlaExecutionEvent) -> core::result::Result<(), ()>,
    ) -> Option<core::result::Result<Option<GraphValue>, GraphElementMetadataError<OutputError>>>
    {
        let mut interrupted = false;
        let result = self
            .source
            .borrow_mut()
            .metadata(element, kind, catalog, &mut |event| {
                control(event).map_err(|()| {
                    // The evaluator owns the original control refusal. This
                    // private sentinel only unwinds the synchronous reader;
                    // it must never escape as a storage or cursor error.
                    interrupted = true;
                    NativeSpoolError::IncompleteCursor
                })
            });
        Some(match result {
            Ok(value) => Ok(value),
            Err(_) if interrupted => Err(GraphElementMetadataError::Interrupted),
            Err(error) => Err(GraphElementMetadataError::Source(output_source_error(
                error,
            ))),
        })
    }
}

/// Reuse the input owner's exact-cut masked reads after the relation is
/// complete. Every effect remains lazy and every group is evaluated before
/// DISTINCT, ranking and the final page, including LIMIT zero.
pub(super) fn project_output<C: FnMut() -> u64 + Send>(
    host: &mut ScopedOrderHost<'_, C>,
    definition: &SpillAggregateDefinition,
    row: GraphAggregateRow,
    policy: GqlQueryPolicy,
    records: &mut u64,
    control: &mut dyn FnMut(
        GlaExecutionEvent,
    ) -> core::result::Result<(), NativeAggregateSpoolError>,
) -> core::result::Result<(GraphAggregateRow, Option<GraphAggregateRow>), OutputError> {
    host.check_snapshot(host.at).map_err(output_source_error)?;
    host.checkpoint().map_err(output_source_error)?;
    let source = RefCell::new(ScopedElements {
        view: &host.view,
        cx: host.cx,
        at: host.at,
        execution: host.execution.clone(),
        budget: policy.rows,
        records: *records,
    });
    let execution = host.execution.clone();
    let control = RefCell::new(|event| {
        execution
            .borrow_mut()
            .checkpoint()
            .map_err(authorized)
            .map_err(NativeAggregateSpoolError::from)?;
        control(event)
    });
    let result = {
        let mut elements = OutputElements {
            source: &source,
            control: &control,
        };
        definition.project_output_with_rank_with_elements(row, &mut elements, &mut |event| {
            let event = match event {
                fgdb_gql::stream::VertexScanEvent::Work => GlaExecutionEvent::Work,
                fgdb_gql::stream::VertexScanEvent::ScratchEntry => GlaExecutionEvent::ScratchEntry,
            };
            (control.borrow_mut())(event).map_err(GqlQueryError::Interrupted)
        })
    };
    *records = source.into_inner().records;
    result
}

pub(in super::super) struct BoundAggregateOrder {
    pub(in super::super) input: AsyncSpillSetPlan,
    pub(in super::super) definition: SpillAggregateDefinition,
    pub(in super::super) columns: Vec<String>,
    pub(in super::super) slots: Vec<GraphAggregateTextSlot>,
    pub(in super::super) at: CommitSeq,
}

fn compile_graph_input(
    definition: &fgdb_gql::PreparedGraphAggregate,
    cold_source: bool,
) -> core::result::Result<
    AsyncSpillAggregatePlan,
    fgdb_gql::spill_aggregate::SpillAggregateBuildError,
> {
    if cold_source {
        return AsyncSpillAggregatePlan::compile_with_cold_element_metadata(definition);
    }
    let input = definition.input_pattern();
    // The complete relation preserves source occurrences before reduction.
    if definition.input_relation().is_some() || has_walk(input) {
        AsyncSpillAggregatePlan::compile_with_bounded_walks(definition).or_else(|_| {
            AsyncSpillAggregatePlan::compile_with_repeated_procedures_and_bounded_walks(definition)
        })
    } else {
        AsyncSpillAggregatePlan::compile_complete_relation(definition)
    }
}

fn compile_relation_input(
    definition: &fgdb_gql::PreparedGraphSetAggregate,
    cold_source: bool,
) -> core::result::Result<
    AsyncSpillAggregatePlan,
    fgdb_gql::spill_aggregate::SpillAggregateBuildError,
> {
    if cold_source {
        AsyncSpillAggregatePlan::compile_relation_with_cold_element_metadata(definition)
    } else {
        AsyncSpillAggregatePlan::compile_relation_with_bounded_walks(definition).or_else(|_| {
            AsyncSpillAggregatePlan::compile_relation_with_repeated_procedures_and_bounded_walks(
                definition,
            )
        })
    }
}

pub(in super::super) fn bind_aggregate_definition(
    prepared: &PreparedNativeRead,
    params: &GqlParameters,
    default: CommitSeq,
    cold_source: bool,
) -> core::result::Result<BoundAggregateOrder, QueryError> {
    let unsupported = || QueryError::StreamingUnsupported {
        facade: prepared.facade_class(),
    };
    let (plan, columns, slots, at) = match prepared {
        PreparedNativeRead::Aggregate(template) => {
            let definition = template
                .bind_parameters(params)
                .map_err(QueryError::PatternText)?;
            (
                compile_graph_input(&definition, cold_source),
                template.columns(),
                template.output_slots(),
                default,
            )
        }
        PreparedNativeRead::PipelineAggregate(template) => {
            let definition = template
                .bind_relation_parameters(params)
                .map_err(QueryError::PipelineText)?;
            (
                compile_relation_input(&definition, cold_source),
                template.columns(),
                template.output_slots(),
                default,
            )
        }
        PreparedNativeRead::TemporalAggregate(template) => {
            let selected = template
                .bind_source_parameters(params)
                .map_err(QueryError::TemporalText)?;
            let plan = match selected.aggregate() {
                fgdb_gql::TemporalAggregatePlan::Graph(definition) => {
                    compile_graph_input(definition, cold_source)
                }
                fgdb_gql::TemporalAggregatePlan::Relation(definition) => {
                    compile_relation_input(definition, cold_source)
                }
            };
            (
                plan,
                template.columns(),
                template.output_slots(),
                selected.as_of(),
            )
        }
        _ => return Err(unsupported()),
    };
    let AsyncSpillAggregatePlan::Relation { input, definition } =
        plan.map_err(|_| unsupported())?
    else {
        return Err(unsupported());
    };
    if !crate::query::aggregate_stream::valid_layout(
        columns,
        slots,
        definition.key_columns(),
        definition.aggregate_columns(),
    ) {
        return Err(unsupported());
    }
    Ok(BoundAggregateOrder {
        input: *input,
        definition,
        columns: columns.to_vec(),
        slots: slots.to_vec(),
        at,
    })
}

fn bind_aggregate_order(
    prepared: &PreparedNativeRead,
    params: &GqlParameters,
    default: CommitSeq,
) -> core::result::Result<BoundAggregateOrder, QueryError> {
    let bound = bind_aggregate_definition(prepared, params, default, false)?;
    admit_external_sources(&bound.input)?;
    Ok(bound)
}

struct OpenedAggregateOrder<'q, C> {
    bound: BoundAggregateOrder,
    view: EmbeddedReadView,
    policy: GqlQueryPolicy,
    execution: Shared<'q, C>,
    guard: PinGuard<'q>,
}

impl<R: GraphSymbolResolver, C: FnMut() -> u64 + Send> AuthorizedReadSession<'_, R, C> {
    fn open_aggregate_ordered<'q>(
        &'q mut self,
        cx: &'q QueryCx,
        prepared: &AuthorizedPreparedRead,
        params: &GqlParameters,
        limits: AuthorizedSortLimits,
    ) -> Result<OpenedAggregateOrder<'q, C>> {
        let state = self.state.as_mut().ok_or_else(|| {
            authorized(QueryError::Authorization(
                AuthorizationError::ExecutionStopped,
            ))
        })?;
        let State {
            view,
            capability,
            branch,
            policy,
            clock,
            last_now_ms,
            ..
        } = state;
        let mut guard = PinGuard {
            pin: view,
            returned: None,
            armed: true,
        };
        let result = open(
            guard.pin.as_ref().ok_or_else(|| {
                authorized(QueryError::Authorization(
                    AuthorizationError::ExecutionStopped,
                ))
            })?,
            capability,
            clock,
            last_now_ms,
            cx,
            branch,
            &self.owner,
            prepared,
            params,
            *policy,
            bind_aggregate_order,
            |bound, view, _, execution, policy| {
                execution.borrow_mut().reserve_work(limits.max_sort_work)?;
                view.snapshot
                    .check_frontier(bound.at)
                    .map_err(QueryError::Read)?;
                execution.borrow_mut().checkpoint()?;
                Ok((bound, view.clone(), policy, execution))
            },
        );
        match result {
            Ok((bound, view, policy, execution)) => {
                guard.armed = false;
                Ok(OpenedAggregateOrder {
                    bound,
                    view,
                    policy,
                    execution,
                    guard,
                })
            }
            Err(error) => {
                guard.armed = terminal_error(&error);
                Err(authorized(error))
            }
        }
    }
}

impl<'a, R, C, A, B, D> AuthorizedOrderedReadSession<'a, R, C, A, B, D>
where
    R: GraphSymbolResolver,
    C: FnMut() -> u64 + Send,
    A: AsyncRead + AsyncWrite + AsyncSeek + Unpin + Send,
    B: AsyncRead + AsyncWrite + AsyncSeek + Unpin + Send,
    D: AsyncRead + AsyncWrite + AsyncSeek + Unpin + Send,
{
    /// Execute a terminal COUNT/SUM/AVG/MIN/MAX/COLLECT through bounded
    /// external grouping and the query's own HAVING, DISTINCT, order and page.
    /// Native graph and complete relational inputs use this session's masked
    /// sources, exact historical cut and one cumulative execution permit.
    /// Input occurrences use the host's private max_input_rows allowance;
    /// signed rows are charged only when a final group is delivered.
    ///
    /// Counts remain u64, integer sums i128 and averages exact rationals.
    /// Collections keep native occurrence order and duplicates, with separate
    /// per-value memory/row admission. Every reached input and completed-group
    /// expression finishes before delivery, including under final LIMIT zero.
    /// No ordinary-row conversion narrows a wide sum or rounded average.
    ///
    /// Binding, ownership, source-profile and historical admission precede any
    /// scratch access. The unpolled future reads no graph candidates or files.
    /// Every poll and final delivery retains the ordinary live authority and
    /// cancellation checks. A refused selected path never falls back to an
    /// eager query. Reached terminal element-property and metadata lookups
    /// retain the same masked source, cut and cumulative allowances as input
    /// stages; hidden fields and labels never gain a privileged reader.
    /// The underlying immutable graph remains resident, as for ordered rows.
    pub fn execute_ordered_aggregate<'q>(
        &'q mut self,
        cx: &'q QueryCx,
        prepared: &AuthorizedPreparedRead,
        params: &GqlParameters,
    ) -> Result<AuthorizedAggregateOrderExecution<'q, B>> {
        let Self {
            session,
            scratch,
            destination,
            auxiliary,
            limits,
        } = self;
        let limits = *limits;
        let opened = session.open_aggregate_ordered(cx, prepared, params, limits)?;
        let columns = opened.bound.columns.clone();
        let at = opened.bound.at;
        let future = Box::pin(async move {
            let OpenedAggregateOrder {
                bound,
                view,
                policy,
                execution,
                mut guard,
            } = opened;
            let future = async {
                let mut host = ScopedOrderHost {
                    view,
                    cx,
                    at,
                    execution: execution.clone(),
                };
                spool_terminal_aggregate_with_host(
                    &bound.input,
                    &bound.definition,
                    &bound.columns,
                    &bound.slots,
                    at,
                    &mut host,
                    cx,
                    policy,
                    scratch,
                    destination,
                    auxiliary,
                    limits.external(),
                    None,
                )
                .await
                .map_err(NativeSpoolError::from)
                .map_err(stage_error)
            };
            let (spool, _) =
                checked_future(&mut guard, || execution.borrow_mut().checkpoint(), future).await?;
            guard.armed = true;
            let admitted = (|| {
                let bytes =
                    u64::try_from(spool.encoded_len()).map_err(|_| SpillError::SizeOverflow)?;
                execution
                    .borrow_mut()
                    .reserve_work(bytes)
                    .map_err(authorized)?;
                execution.borrow_mut().checkpoint().map_err(authorized)
            })();
            if let Err(error) = admitted {
                guard.armed = terminal_spool(&error);
                return Err(error);
            }
            guard.armed = false;
            let columns = spool.columns().to_vec();
            let slots = spool.output_slots().to_vec();
            let keys = spool.key_columns().to_vec();
            let aggregates = spool.aggregate_columns().to_vec();
            let reader = spool.reader(destination, None);
            let control: LiveControl<'q> = Box::new(move |action| {
                let mut execution = execution.borrow_mut();
                match action {
                    Control::Checkpoint => execution.checkpoint(),
                    Control::Deliver(rows) => execution.deliver(rows),
                }
            });
            Ok(AuthorizedAggregateSpoolCursor {
                reader: Some(reader),
                control: Some(control),
                graph_output: None,
                guard: Some(guard),
                cx,
                columns,
                slots,
                keys,
                aggregates,
                at,
                state: ScanState::Open,
                rows_admitted: false,
            })
        });
        Ok(AuthorizedAggregateOrderExecution {
            future,
            columns,
            at,
        })
    }
}

/// One admitted external aggregate, with public schema before first demand.
/// Keep this exact future while a host services cancellation or flow control.
/// Dropping it never completes pending work or exposes a private scratch run.
pub struct AuthorizedAggregateOrderExecution<'q, F, Backend = EmbeddedReadView> {
    pub(in super::super) future:
        crate::SendFuture<'q, Result<AuthorizedAggregateSpoolCursor<'q, F, Backend>>>,
    pub(in super::super) columns: Vec<String>,
    pub(in super::super) at: CommitSeq,
}

impl<F, Backend> core::fmt::Debug for AuthorizedAggregateOrderExecution<'_, F, Backend> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AuthorizedAggregateOrderExecution([REDACTED])")
    }
}

impl<F, Backend> AuthorizedAggregateOrderExecution<'_, F, Backend> {
    pub fn columns(&self) -> &[String] {
        &self.columns
    }

    pub fn snapshot_seq(&self) -> CommitSeq {
        self.at
    }
}

impl<'q, F, Backend> Future for AuthorizedAggregateOrderExecution<'q, F, Backend> {
    type Output = Result<AuthorizedAggregateSpoolCursor<'q, F, Backend>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut().future.as_mut().poll(cx)
    }
}

/// Capability-checked exact aggregate rows from a completed private spool.
/// RETURN slots refer to keys()/values() on each row without cloning repeated
/// output values. Each returned row owns its decoded memory reservation.
/// Scratch handles, source counters and a reusable permit never escape.
pub struct AuthorizedAggregateSpoolCursor<'q, F, Backend = EmbeddedReadView> {
    pub(in super::super) reader: Option<NativeAggregateSpoolCursor<'q, F>>,
    pub(in super::super) control: Option<LiveControl<'q>>,
    pub(in super::super) graph_output: Option<super::super::buffered::OutputAccess<'q>>,
    pub(in super::super) guard: Option<PinGuard<'q, Backend>>,
    pub(in super::super) cx: &'q QueryCx,
    pub(in super::super) columns: Vec<String>,
    pub(in super::super) slots: Vec<GraphAggregateTextSlot>,
    pub(in super::super) keys: Vec<String>,
    pub(in super::super) aggregates: Vec<String>,
    pub(in super::super) at: CommitSeq,
    pub(in super::super) state: ScanState,
    pub(in super::super) rows_admitted: bool,
}

impl<F, Backend> core::fmt::Debug for AuthorizedAggregateSpoolCursor<'_, F, Backend> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthorizedAggregateSpoolCursor")
            .field("state", &self.state)
            .field("authority_rows_and_scratch", &"[REDACTED]")
            .finish()
    }
}

impl<F, Backend> AuthorizedAggregateSpoolCursor<'_, F, Backend> {
    pub fn columns(&self) -> &[String] {
        &self.columns
    }

    pub fn output_slots(&self) -> &[GraphAggregateTextSlot] {
        &self.slots
    }

    pub fn key_columns(&self) -> &[String] {
        &self.keys
    }

    pub fn aggregate_columns(&self) -> &[String] {
        &self.aggregates
    }

    pub fn snapshot_seq(&self) -> CommitSeq {
        self.at
    }

    pub fn state(&self) -> ScanState {
        self.state
    }

    /// Reserve the complete remaining aggregate answer under this cursor's
    /// original live permit. This uses the finalized output row count after
    /// ordering and paging, never the input population or intermediate groups.
    /// Repeating admission does not debit rows twice. Subsequent pulls keep all
    /// fresh delivery checks, and any admission refusal permanently fuses the
    /// cursor without exposing either its count or a result prefix.
    pub fn admit_remaining_rows(&mut self) -> Result<()> {
        if self.state != ScanState::Open {
            return Err(NativeSpoolError::IncompleteCursor);
        }
        self.state = ScanState::Failed;
        let rows = if self.rows_admitted {
            Ok(0)
        } else {
            usize::try_from(
                self.reader
                    .as_ref()
                    .expect("open aggregate cursor owns its reader")
                    .remaining_rows(),
            )
            .map_err(|_| NativeSpoolError::from(SpillError::SizeOverflow))
        };
        let guard = self
            .guard
            .as_mut()
            .expect("open aggregate cursor guards its pin");
        guard.armed = true;
        let outcome = rows.and_then(|rows| {
            self.control
                .as_mut()
                .expect("open aggregate cursor owns its permit")(Control::Deliver(rows))
            .map_err(authorized)
        });
        match outcome {
            Ok(()) => {
                guard.armed = false;
                self.rows_admitted = true;
                self.state = ScanState::Open;
                Ok(())
            }
            Err(error) => {
                guard.armed = terminal_spool(&error);
                self.reader.take();
                self.control.take();
                self.graph_output.take();
                self.guard.take();
                Err(error)
            }
        }
    }

    pub fn close(&mut self) {
        if self.state == ScanState::Open {
            self.state = ScanState::Closed;
            if let Some(guard) = &mut self.guard {
                guard.armed = false;
            }
        }
        self.reader.take();
        self.control.take();
        self.graph_output.take();
        self.guard.take();
    }
}

impl<F: AsyncRead + AsyncWrite + AsyncSeek + Unpin, Backend>
    AuthorizedAggregateSpoolCursor<'_, F, Backend>
{
    /// Decode one exact aggregate row under the retained permit. Pending drop,
    /// source/decode failure and delivery refusal permanently fuse this cursor.
    /// A final authority check precedes exposing the independently charged row.
    pub async fn next_row(&mut self) -> Result<Option<NativeAggregateSpoolRow>> {
        if self.state != ScanState::Open {
            return Ok(None);
        }
        self.state = ScanState::Failed;
        let mut reader = self
            .reader
            .take()
            .expect("open aggregate cursor owns its reader");
        let mut control = self
            .control
            .take()
            .expect("open aggregate cursor owns its permit");
        let guard = self
            .guard
            .as_mut()
            .expect("open aggregate cursor guards its pin");
        let outcome = checked_future(guard, || control(Control::Checkpoint), async {
            reader
                .next_row(self.cx)
                .await
                .map_err(NativeSpoolError::from)
        })
        .await;
        let outcome = match outcome {
            Ok(row) => {
                guard.armed = true;
                control(Control::Deliver(usize::from(
                    row.is_some() && !self.rows_admitted,
                )))
                .map(|()| row)
                .map_err(authorized)
            }
            Err(error) => Err(error),
        };
        match outcome {
            Ok(row) => {
                guard.armed = false;
                if row.is_none() || reader.state() == ScanState::Exhausted {
                    self.state = ScanState::Exhausted;
                    if self.graph_output.is_some() {
                        self.control = Some(control);
                    } else {
                        self.guard.take();
                    }
                } else {
                    self.state = ScanState::Open;
                    self.reader = Some(reader);
                    self.control = Some(control);
                }
                Ok(row)
            }
            Err(error) => {
                guard.armed = terminal_spool(&error);
                self.graph_output.take();
                self.guard.take();
                Err(error)
            }
        }
    }
}
