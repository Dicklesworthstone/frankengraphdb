//! Computed rows over the existing asynchronous variable-length walk kernel.
//! A full-path ordering proof admits one bounded DFS atom. The shared VM reads
//! only its retained root and route; copied values own an independent charge.

use super::*;
use crate::algebra::GraphValue;
use crate::scan_stream::ScanError;
use crate::{GraphSetRowPull, PreparedGraphSet};
use fgdb_delta_types::ElementId;
use std::cell::RefCell;

type ProjectionResult<T, E, C> = Result<T, GqlQueryError<ScanError<E>, C>>;

/// A computed projection whose complete native input is already ordered by
/// its unique full path. Ascending root VId, then (EId, VId) steps, with each
/// prefix before its extensions, is both canonical and language path order.
/// The compiler proves that the final ALL projection preserves this order,
/// including an explicit ascending path key removed privately after paging.
///
/// Native predicates, projected fields and every outer VM operand contribute
/// to finite edge/endpoint property unions before source authorization.
/// Current-binding element columns and aliases whose origins are completely
/// proved may read those fields. Native path/vertex/edge collections cannot
/// supply field receivers. Retained single-edge captures expose their stored
/// endpoints. Unproved origins, catalog metadata, additional atoms, OPTIONAL,
/// shortest breadth searches and unproved order refuse. Lists, maps
/// and lazy expressions keep their ordinary VM semantics without collecting
/// all matching paths.
#[derive(Clone)]
pub struct AsyncGraphWalkProjectionPlan {
    input: AsyncGraphWalkPlan,
    pull: GraphSetRowPull,
    properties: EdgeScanPropertySelection,
}

impl AsyncGraphWalkProjectionPlan {
    pub fn compile(query: &PreparedGraphSet) -> Result<Self, EdgeScanBuildError> {
        let refused = || EdgeScanBuildError { operator: 0 };
        let pull = query.walk_row_pull().ok_or_else(refused)?;
        let input = AsyncGraphWalkPlan::compile_path_ordered(pull.pattern().plan())?;
        let mut properties = input.selected_property_demand().ok_or_else(refused)?;
        let projected = pull.edge_projection_properties().ok_or_else(refused)?;
        for &key in projected.edge.keys() {
            properties.edge.insert(key).map_err(|_| refused())?;
        }
        for &key in projected.endpoints.keys() {
            properties.endpoints.insert(key).map_err(|_| refused())?;
        }
        Ok(Self {
            input,
            pull,
            properties,
        })
    }

    /// Complete demand before authorization. Endpoint fields also apply to
    /// the independently admitted root, including zero-hop paths and isolates.
    /// Neither selection grants access beyond the host's same-cut permit.
    #[must_use]
    pub fn selected_property_demand(&self) -> EdgeScanPropertySelection {
        self.properties
    }

    pub fn relation(&self) -> EdgeRelation {
        self.input.relation()
    }
}

impl core::fmt::Debug for AsyncGraphWalkProjectionPlan {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AsyncGraphWalkProjectionPlan([REDACTED])")
    }
}

/// Fused computed-row execution over the native DFS cursor and its cumulative
/// meter. Only selected final rows spend ResultRows. Successful EOF evaluates
/// every matching occurrence, including a skipped prefix and LIMIT-zero suffix.
///
/// The VM borrows the current frame before traversal can pop a record. Every
/// copied payload grows the independent output guard and remains charged after
/// the source is dropped. A pending pull owns the source and frame; dropping
/// it releases both and makes the partially consumed cursor inert.
pub struct AsyncGraphWalkProjectionCursor<S: AsyncGraphWalkSource, F> {
    input: AsyncGraphWalkCursor<S, F>,
    pull: GraphSetRowPull,
    ordinal: u64,
}

impl<S: AsyncGraphWalkSource, F> AsyncGraphWalkProjectionCursor<S, F> {
    pub fn new(
        source: S,
        plan: AsyncGraphWalkProjectionPlan,
        policy: GqlQueryPolicy,
        checkpoint: F,
    ) -> Self {
        Self {
            input: AsyncGraphWalkCursor::new(source, plan.input, policy, checkpoint),
            pull: plan.pull,
            ordinal: 0,
        }
    }

    pub fn snapshot_seq(&self) -> CommitSeq {
        self.input.snapshot_seq()
    }
    pub fn state(&self) -> EdgeScanState {
        self.input.state()
    }
    pub fn row_stats(&self) -> GqlExecutionStats {
        self.input.row_stats()
    }
    pub fn evaluator_stats(&self) -> GlaExecutionStats {
        self.input.evaluator_stats()
    }
    pub fn close(&mut self) {
        self.input.close();
    }

    #[allow(clippy::should_implement_trait)]
    pub fn next<C>(
        &mut self,
    ) -> impl core::future::Future<
        Output = Option<ProjectionResult<AsyncGraphWalkOutput<S::OutputGuard>, S::Error, C>>,
    > + Send
    where
        F: FnMut() -> Result<(), C> + Send,
        C: Send,
    {
        self.next_inner::<C>()
    }

    async fn next_inner<C>(
        &mut self,
    ) -> Option<ProjectionResult<AsyncGraphWalkOutput<S::OutputGuard>, S::Error, C>>
    where
        F: FnMut() -> Result<(), C> + Send,
        C: Send,
    {
        if self.input.state != EdgeScanState::Open {
            return None;
        }
        self.input.state = EdgeScanState::Failed;
        let mut source = self.input.source.take().expect("open cursor owns source");
        // Records drop before their owner on exhaustion, error or cancellation.
        let mut frame = self.input.frame.take();
        match self.advance::<C>(&mut source, &mut frame).await {
            Ok(Some(output)) => {
                self.input.source = Some(source);
                self.input.frame = frame;
                self.input.state = EdgeScanState::Open;
                Some(Ok(output))
            }
            Ok(None) => {
                self.input.state = EdgeScanState::Exhausted;
                None
            }
            Err(error) => Some(Err(error)),
        }
    }

    async fn advance<C>(
        &mut self,
        source: &mut S,
        frame: &mut Option<Frame<S::RootRecord, S::Record, S::TraversalGuard>>,
    ) -> ProjectionResult<Option<AsyncGraphWalkOutput<S::OutputGuard>>, S::Error, C>
    where
        F: FnMut() -> Result<(), C> + Send,
        C: Send,
    {
        loop {
            let Some(output) = self
                .input
                .advance::<false, C>(source, frame)
                .await
                .map_err(lift)?
            else {
                return Ok(None);
            };
            let ordinal = self.ordinal;
            let next_ordinal = ordinal.checked_add(1).ok_or_else(|| {
                GqlQueryError::Source(ScanError::Edge(EdgeScanError::CounterExhausted))
            })?;
            let next_result = if self.pull.selects_row(ordinal) {
                Some(
                    self.input
                        .meter
                        .increment(
                            GqlBudgetDimension::ResultRows,
                            self.input.meter.rows.result_rows,
                        )
                        .map_err(lift)?,
                )
            } else {
                None
            };
            let (row, mut guard) = output.into_parts();
            let projected = {
                let frame = frame.as_ref().expect("a yielded walk owns its route");
                let local = FrameSource::<_, _, S::Error> {
                    root: &frame.root,
                    start: frame.start,
                    records: &frame.records,
                    steps: &frame.steps,
                    seq: self.input.seq,
                    error: core::marker::PhantomData,
                };
                // The VM and field reader run synchronously. No RefCell borrow
                // or record loan crosses an await or the next native advance.
                let owners = RefCell::new((&mut self.input.meter, &mut guard));
                let charge = |event: GlaExecutionEvent| -> ProjectionResult<(), S::Error, C> {
                    let event = match event {
                        GlaExecutionEvent::ResultRow => GlaExecutionEvent::Work,
                        event => event,
                    };
                    let mut owners = owners.borrow_mut();
                    owners.0.event(event).map_err(lift)?;
                    source.join_output_event(owners.1, event).map_err(|error| {
                        GqlQueryError::Source(ScanError::Edge(EdgeScanError::Source(error)))
                    })
                };
                self.pull.project_with_elements(
                    &row,
                    ordinal,
                    &mut |event| charge(event),
                    &mut crate::with_element_metadata(
                        |element, key| {
                            let properties = match element {
                                ElementId::Edge(eid) => {
                                    flatten_read(local.edge(eid, &mut |event| charge(event)))?
                                        .ok_or_else(|| {
                                            GqlQueryError::Source(ScanError::Edge(
                                                EdgeScanError::BoundEdgeUnavailable,
                                            ))
                                        })?
                                        .properties
                                }
                                ElementId::Vertex(vid) => {
                                    flatten_read(local.vertex(vid, &mut |event| charge(event)))?
                                        .ok_or_else(|| {
                                            GqlQueryError::Source(ScanError::Edge(
                                                EdgeScanError::DanglingEndpoint,
                                            ))
                                        })?
                                        .properties
                                }
                            };
                            for (field, value) in properties {
                                charge(GlaExecutionEvent::Work)?;
                                if *field == key {
                                    // Reserve before copying; conversion into a
                                    // VM value receives its own ordinary events.
                                    GraphValue::charge_property_value(value, &mut |event| {
                                        charge(event)
                                    })?;
                                    return Ok(Some(value.clone()));
                                }
                            }
                            Ok(None)
                        },
                        |element, kind, _catalog, control| {
                            endpoint_metadata::<S::Error, C>(
                                element,
                                kind,
                                control,
                                |eid, control| local.edge(eid, &mut |event| control(event)),
                            )
                        },
                    ),
                    |column, error| {
                        GqlQueryError::Source(ScanError::Projection {
                            row: ordinal,
                            column,
                            error,
                        })
                    },
                )?
            };
            self.ordinal = next_ordinal;
            if let Some(next) = next_result {
                self.input
                    .meter
                    .event(GlaExecutionEvent::ResultRow)
                    .map_err(lift)?;
                source
                    .join_output_event(&mut guard, GlaExecutionEvent::ResultRow)
                    .map_err(|error| {
                        GqlQueryError::Source(ScanError::Edge(EdgeScanError::Source(error)))
                    })?;
                self.input.meter.rows.result_rows = next;
                return Ok(Some(AsyncGraphWalkOutput {
                    row: projected,
                    guard,
                }));
            }
            // A skipped occurrence and all its copies drop before the next
            // advance can resume or pop the currently retained route.
        }
    }
}

impl<S: AsyncGraphWalkSource, F> core::fmt::Debug for AsyncGraphWalkProjectionCursor<S, F> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AsyncGraphWalkProjectionCursor")
            .field("input", &self.input)
            .field("definition", &"[REDACTED]")
            .finish()
    }
}

fn lift<E, C>(error: GqlQueryError<EdgeScanError<E>, C>) -> GqlQueryError<ScanError<E>, C> {
    error.map_source(ScanError::Edge)
}

fn flatten_read<T, E, C>(
    result: Result<T, EdgeScanSourceError<E, GqlQueryError<ScanError<E>, C>>>,
) -> ProjectionResult<T, E, C> {
    result.map_err(|error| match error {
        EdgeScanSourceError::Source(error) => {
            GqlQueryError::Source(ScanError::Edge(EdgeScanError::Source(error)))
        }
        EdgeScanSourceError::Control(error) => error,
    })
}
