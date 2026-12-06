//! Private masked source for the canonical native asynchronous operators.
//! Raw topology/history work is host-physical admission. A candidate enters
//! native and signed visible budgets only after same-cut capability masking.

use super::*;
use crate::buffered_read::BufferedVertexSeeds;
use fgdb_delta_types::LabelId;
use fgdb_gql::GqlBudgetDimension;
use fgdb_gql::algebra::{GRAPH_VALUE_PAYLOAD_UNIT_BYTES, GlaDirection, GraphValue};
use fgdb_gql::edge_stream::{
    AsyncEdgeCandidate, AsyncEdgeJoinSource, AsyncEdgeScanEvent, AsyncEdgeScanRecord,
    AsyncEdgeScanSource, AsyncGraphWalkSource, EdgeExpansionSourceError, EdgeScanSourceError,
};
use fgdb_gql::spill_set::{AsyncSpillSetSourcePlan, SpillSetRowError, SpillSetRows};
use fgdb_gql::stream::{
    AsyncVertexCandidate, AsyncVertexScanEvent, AsyncVertexScanRecord, AsyncVertexScanSource,
};
use fgdb_strata::store::{BufferedScanError, BufferedVertexProperties, BufferedVertexScanState};
use fgdb_strata::tiered::edge_scan::{
    BufferedEdgeDirection, BufferedEdgeJoinScanState, BufferedEdgePropertiesEndpoints,
    BufferedEdgeScanState, BufferedEdgeTopologyEndpoints,
};
use fgdb_strata::tiered::memory::MemoryError;
use fgdb_types::EId;

// A source rebuilds its position after every pull. Keep the scan states
// inline; boxing would add an unmetered allocation to each pull.
#[allow(clippy::large_enum_variant)]
pub(super) enum VertexPosition {
    Scan(BufferedVertexScanState),
    Points(BufferedEdgeScanState),
}

#[allow(clippy::large_enum_variant)]
pub(super) enum EdgePosition {
    Scan(BufferedEdgeScanState),
    Selected(BufferedEdgeJoinScanState),
}

pub(super) struct Source<'q, V: Vfs, C, P> {
    // Detached merge allocations drop before the backend returns to its owner.
    position: Option<P>,
    seeds: Option<BufferedVertexSeeds>,
    seed_direction: Option<BufferedEdgeDirection>,
    backend: Option<AuthorizedBufferedReadSource<V>>,
    returned: Returned<V>,
    cx: &'q QueryCx,
    execution: Shared<'q, C>,
    pool: MemoryPool,
    keys: PropertySelection,
    endpoint_keys: PropertySelection,
}

impl<'q, V: Vfs + Clone, C, P> Source<'q, V, C, P> {
    pub(super) fn new(
        backend: AuthorizedBufferedReadSource<V>,
        returned: Returned<V>,
        position: Option<P>,
        keys: PropertySelection,
        endpoint_keys: PropertySelection,
        cx: &'q QueryCx,
        execution: Shared<'q, C>,
    ) -> Self {
        let pool = backend.view.memory_pool().clone();
        Self {
            position,
            seeds: None,
            seed_direction: None,
            backend: Some(backend),
            returned,
            cx,
            execution,
            pool,
            keys,
            endpoint_keys,
        }
    }

    pub(super) fn with_seeds(
        mut self,
        seeds: Option<BufferedVertexSeeds>,
        direction: Option<GlaDirection>,
    ) -> Self {
        self.seed_direction = seeds
            .as_ref()
            .and(direction)
            .map(|direction| match direction {
                GlaDirection::Forward => BufferedEdgeDirection::Outgoing,
                GlaDirection::Reverse => BufferedEdgeDirection::Incoming,
                GlaDirection::Undirected => BufferedEdgeDirection::Undirected,
            });
        self.seeds = seeds;
        self
    }
}

impl<V: Vfs, C, P> Drop for Source<'_, V, C, P> {
    fn drop(&mut self) {
        self.position.take();
        self.seeds.take();
        if let Some(backend) = self.backend.take() {
            let previous = {
                let mut returned = self
                    .returned
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                returned.replace(backend)
            };
            // There is exactly one source. Do not run any backend destructor
            // while holding even this uncontended, callback-free return lock.
            debug_assert!(previous.is_none());
            drop(previous);
        }
    }
}

/// One compiler-proved Values program over the same pinned source owner.
/// Its native row kernels retain ordinary expression, filter and page errors;
/// the source is held only for affine return, never queried or replaced.
pub(super) struct ValuesCursor<'q, V: Vfs + Clone, C: FnMut() -> u64 + Send> {
    plan: Option<AsyncSpillSetPlan>,
    source: Source<'q, V, C, ()>,
    policy: GqlQueryPolicy,
    rows: GqlExecutionStats,
    evaluator: GlaExecutionStats,
    state: VertexScanState,
}

impl<'q, V: Vfs + Clone, C: FnMut() -> u64 + Send> ValuesCursor<'q, V, C> {
    pub(super) fn new(
        source: Source<'q, V, C, ()>,
        plan: AsyncSpillSetPlan,
        policy: GqlQueryPolicy,
    ) -> Self {
        debug_assert!(plan.is_singleton_projection());
        Self {
            plan: Some(plan),
            source,
            policy,
            rows: GqlExecutionStats::default(),
            evaluator: GlaExecutionStats::default(),
            state: VertexScanState::Open,
        }
    }

    pub(super) fn row_stats(&self) -> GqlExecutionStats {
        self.rows
    }

    pub(super) fn snapshot_seq(&self) -> CommitSeq {
        self.source
            .backend
            .as_ref()
            .expect("source owns backend")
            .at
    }

    pub(super) fn evaluator_stats(&self) -> GlaExecutionStats {
        self.evaluator
    }

    pub(super) fn state(&self) -> VertexScanState {
        self.state
    }

    pub(super) fn next(
        &mut self,
    ) -> Option<Result<AuthorizedBufferedQueryRow, AuthorizedBufferedError>> {
        if self.state != VertexScanState::Open {
            return None;
        }
        self.state = VertexScanState::Failed;
        let result = self.advance();
        if result.is_ok() {
            self.state = VertexScanState::Exhausted;
        }
        result.transpose()
    }

    fn advance(&mut self) -> Result<Option<AuthorizedBufferedQueryRow>, AuthorizedBufferedError> {
        let plan = self.plan.take().expect("open Values cursor owns its plan");
        let AsyncSpillSetSourcePlan::Values(values) = plan.source() else {
            return Err(QueryError::StreamingUnsupported {
                facade: crate::NativeReadClass::Set,
            }
            .into());
        };
        // The grant covers native row allocations and its Arc/Mutex wrapper
        // before either exists. Each canonical ScratchEntry grows it before
        // the VM copies a container cell or a bounded payload unit.
        let mut memory = self
            .source
            .pool
            .reserve(self.source.cx, 1024)
            .map_err(BufferedReadError::Memory)?;
        let mut event = |event| -> Result<(), AuthorizedBufferedError> {
            self.source.execution.borrow_mut().checkpoint()?;
            self.evaluator
                .charge_event(self.policy.evaluator, event)
                .map_err(|error| QueryError::Set(GqlQueryError::Evaluator(error)))?;
            if event == GlaExecutionEvent::ScratchEntry {
                let bytes = 8 * size_of::<GraphValue>().max(GRAPH_VALUE_PAYLOAD_UNIT_BYTES);
                memory
                    .grow(self.source.cx, bytes)
                    .map_err(BufferedReadError::Memory)?;
            }
            Ok(())
        };
        let mut row = single_value_row(
            values.start(&mut event).map_err(value_row_error)?,
            &mut event,
        )?;
        for stage in plan.stages() {
            let Some(input) = row.take() else { break };
            let output = stage.start(input, 0, &mut event).map_err(value_row_error)?;
            row = single_value_row(output, &mut event)?;
            // Sorting and DISTINCT cannot change at most one occurrence.
            // Apply the original page only AFTER all reached expressions;
            // LIMIT 0 and SKIP never suppress a native arithmetic error.
            event(GlaExecutionEvent::Work)?;
            if stage.offset() != 0 || stage.count() == Some(0) {
                row = None;
            }
        }
        let Some(row) = row else { return Ok(None) };
        self.policy
            .rows
            .check(GqlBudgetDimension::ResultRows, 1)
            .map_err(|error| QueryError::Set(GqlQueryError::Rows(error)))?;
        event(GlaExecutionEvent::Work)?;
        self.rows.result_rows = 1;
        let copy = self
            .source
            .pool
            .reserve(self.source.cx, 0)
            .map_err(BufferedReadError::Memory)?;
        Ok(Some(BufferedQueryRow::from_parts((
            row,
            OutputGuard {
                _copy: copy,
                _evaluation: Arc::new(Mutex::new(memory)),
            },
        ))))
    }
}

fn value_row_error(error: SpillSetRowError<AuthorizedBufferedError>) -> AuthorizedBufferedError {
    match error {
        SpillSetRowError::Control(error) => error,
        SpillSetRowError::Native(error) => QueryError::Set(GqlQueryError::Source(
            error.map_source(|never| match never {}),
        ))
        .into(),
    }
}

fn single_value_row(
    rows: SpillSetRows,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), AuthorizedBufferedError>,
) -> Result<Option<GraphValueRow>, AuthorizedBufferedError> {
    let Some((row, remaining)) = rows.next_with_control(control).map_err(value_row_error)? else {
        return Ok(None);
    };
    if remaining
        .next_with_control(control)
        .map_err(value_row_error)?
        .is_some()
    {
        return Err(QueryError::StreamingUnsupported {
            facade: crate::NativeReadClass::Set,
        }
        .into());
    }
    Ok(Some(row))
}

enum Control<C> {
    Query(QueryError),
    Native(C),
}

fn vertex_control<C>(
    error: BufferedScanError<Control<C>>,
) -> VertexScanSourceError<AuthorizedBufferedError, C> {
    match error {
        BufferedScanError::Read(error) => VertexScanSourceError::Source(error.into()),
        BufferedScanError::Control(Control::Query(error)) => {
            VertexScanSourceError::Source(error.into())
        }
        BufferedScanError::Control(Control::Native(error)) => VertexScanSourceError::Control(error),
    }
}
fn edge_control<C>(
    error: BufferedScanError<Control<C>>,
) -> EdgeScanSourceError<AuthorizedBufferedError, C> {
    match error {
        BufferedScanError::Read(error) => EdgeScanSourceError::Source(error.into()),
        BufferedScanError::Control(Control::Query(error)) => {
            EdgeScanSourceError::Source(error.into())
        }
        BufferedScanError::Control(Control::Native(error)) => EdgeScanSourceError::Control(error),
    }
}

/// Opaque affine accounting retained by AuthorizedBufferedQueryRow. The
/// record's evaluator grows the same reservation before allocating operands
/// and projected payloads; its last output owner refunds it.
pub struct OutputGuard {
    _copy: MemoryCharge,
    _evaluation: Arc<Mutex<MemoryCharge>>,
}

impl core::fmt::Debug for OutputGuard {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AuthorizedBufferedOutputGuard([REDACTED])")
    }
}

impl OutputGuard {
    pub(super) fn into_parts(self) -> (MemoryCharge, Arc<Mutex<MemoryCharge>>) {
        (self._copy, self._evaluation)
    }
}

pub(super) struct VertexRecord {
    labels: Vec<LabelId>,
    fields: BufferedVertexProperties,
    scratch: Arc<Mutex<MemoryCharge>>,
}
impl AsyncVertexScanRecord for VertexRecord {
    fn as_row(&self) -> VertexScanRow<'_> {
        VertexScanRow {
            labels: &self.labels,
            properties: self.fields.properties(),
        }
    }
}

pub(super) struct EdgeRecord {
    source_labels: Vec<LabelId>,
    target_labels: Vec<LabelId>,
    fields: BufferedEdgePropertiesEndpoints,
    scratch: Arc<Mutex<MemoryCharge>>,
}
impl AsyncEdgeScanRecord for EdgeRecord {
    fn edge(&self) -> EdgeScanRow<'_> {
        let edge = self.fields.edge();
        EdgeScanRow {
            source: edge.entry().src,
            target: edge.entry().dst,
            relation: edge.entry().relation,
            properties: edge.properties(),
        }
    }
    fn vertex(&self, vid: VId) -> Option<VertexScanRow<'_>> {
        let edge = self.fields.edge().entry();
        let (labels, properties) = if vid == edge.src {
            (&self.source_labels, self.fields.source_properties())
        } else if vid == edge.dst {
            (&self.target_labels, self.fields.target_properties())
        } else {
            return None;
        };
        Some(VertexScanRow { labels, properties })
    }
}

fn labels<C: FnMut() -> u64>(
    original: &[LabelId],
    cx: &QueryCx,
    execution: &Shared<'_, C>,
    charge: &mut MemoryCharge,
) -> Result<Vec<LabelId>, AuthorizedBufferedError> {
    let count = {
        let live = execution.borrow();
        original
            .iter()
            .filter(|label| live.permit.predicates().allows_label(**label))
            .count()
    };
    let bytes = count
        .checked_mul(size_of::<LabelId>())
        .ok_or(BufferedReadError::SizeOverflow)?;
    charge.grow(cx, bytes).map_err(BufferedReadError::Memory)?;
    let mut result = Vec::new();
    result.try_reserve_exact(count).map_err(|_| {
        BufferedReadError::Memory(MemoryError::AllocationFailed { requested: bytes })
    })?;
    if result
        .capacity()
        .checked_mul(size_of::<LabelId>())
        .is_none_or(|capacity| capacity > bytes)
    {
        return Err(BufferedReadError::SizeOverflow.into());
    }
    let live = execution.borrow();
    result.extend(
        original
            .iter()
            .copied()
            .filter(|label| live.permit.predicates().allows_label(*label)),
    );
    Ok(result)
}

fn scratch(cx: &QueryCx, charge: &Arc<Mutex<MemoryCharge>>) -> Result<(), AuthorizedBufferedError> {
    let bytes = 8 * size_of::<GraphValue>().max(GRAPH_VALUE_PAYLOAD_UNIT_BYTES);
    charge
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .grow(cx, bytes)
        .map_err(BufferedReadError::Memory)?;
    Ok(())
}

impl<V: Vfs + Clone, Clock: FnMut() -> u64 + Send> AsyncVertexScanSource
    for Source<'_, V, Clock, VertexPosition>
{
    type Error = AuthorizedBufferedError;
    type Record = VertexRecord;
    type OutputGuard = OutputGuard;

    fn snapshot_seq(&self) -> CommitSeq {
        self.backend.as_ref().expect("source owns backend").at
    }

    async fn next_candidate<C: Send>(
        &mut self,
        control: &mut (impl FnMut(AsyncVertexScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<AsyncVertexCandidate<VertexRecord>>, VertexScanSourceError<Self::Error, C>>
    {
        loop {
            let Some(state) = self.position.take() else {
                return Ok(None);
            };
            let backend = self.backend.as_mut().expect("source owns backend");
            let execution = &self.execution;
            let mut admit = |vid, original: &[LabelId]| {
                {
                    let mut live = execution.borrow_mut();
                    live.poll_fresh().map_err(Control::Query)?;
                    if !live.permit.predicates().allows_vertex(original) {
                        return Ok(false);
                    }
                    live.root_node(vid).map_err(Control::Query)?;
                }
                control(AsyncVertexScanEvent::Candidate(vid)).map_err(Control::Native)?;
                Ok(true)
            };
            let result = match state {
                VertexPosition::Scan(state) => {
                    let mut scan = backend
                        .view
                        .partition_mut()
                        .resume_vertex_scan(self.cx, state)
                        .map_err(|error| VertexScanSourceError::Source(error.into()))?;
                    let result = self
                        .cx
                        .with_restriction_async(scan.next_admitted_properties_candidate_with(
                            self.cx,
                            self.keys,
                            &mut admit,
                            &mut |_| {
                                execution
                                    .borrow_mut()
                                    .reserve_work(0)
                                    .map_err(Control::Query)
                            },
                        ))
                        .erase_send()
                        .await;
                    self.position = Some(VertexPosition::Scan(scan.into_state()));
                    result
                }
                VertexPosition::Points(state) => {
                    let Some(vid) = self.seeds.as_mut().and_then(BufferedVertexSeeds::next) else {
                        return Ok(None);
                    };
                    let mut scan = backend
                        .view
                        .partition_mut()
                        .resume_edge_scan(self.cx, state)
                        .map_err(|error| VertexScanSourceError::Source(error.into()))?;
                    let result = self
                        .cx
                        .with_restriction_async(scan.vertex_admitted_properties_candidate_with(
                            self.cx,
                            vid,
                            self.keys,
                            &mut admit,
                            &mut |_| {
                                execution
                                    .borrow_mut()
                                    .reserve_work(0)
                                    .map_err(Control::Query)
                            },
                        ))
                        .erase_send()
                        .await;
                    self.position = Some(VertexPosition::Points(scan.into_state()));
                    result
                }
            };
            let Some(candidate) = result.map_err(vertex_control)? else {
                return Ok(None);
            };
            let Some(fields) = candidate.row else {
                continue;
            };
            let mut charge = self
                .pool
                .reserve(self.cx, 0)
                .map_err(BufferedReadError::Memory)
                .map_err(|error| VertexScanSourceError::Source(error.into()))?;
            let labels = labels(fields.labels(), self.cx, execution, &mut charge)
                .map_err(VertexScanSourceError::Source)?;
            return Ok(Some(AsyncVertexCandidate {
                vid: candidate.vid,
                record: Some(VertexRecord {
                    labels,
                    fields,
                    scratch: Arc::new(Mutex::new(charge)),
                }),
            }));
        }
    }

    fn evaluation_event(
        &self,
        record: &VertexRecord,
        event: VertexScanEvent,
    ) -> Result<(), Self::Error> {
        if event == VertexScanEvent::ScratchEntry {
            scratch(self.cx, &record.scratch)?;
        }
        Ok(())
    }

    fn reserve_output<C>(
        &self,
        record: &VertexRecord,
        columns: usize,
        control: &mut impl FnMut(VertexScanEvent) -> Result<(), C>,
    ) -> Result<OutputGuard, VertexScanSourceError<Self::Error, C>> {
        // Native controls precede every payload measurement, while the shared
        // signed checkpoint remains the sole logical work owner.
        let mut bytes = 1024usize;
        for (_, value) in record.fields.properties() {
            control(VertexScanEvent::Work).map_err(VertexScanSourceError::Control)?;
            let payload = value.canonical_encoded_len().map_err(|_| {
                VertexScanSourceError::Source(BufferedReadError::SizeOverflow.into())
            })?;
            bytes = payload
                .checked_mul(4)
                .and_then(|n| n.checked_add(256))
                .and_then(|n| bytes.checked_add(n))
                .ok_or_else(|| {
                    VertexScanSourceError::Source(BufferedReadError::SizeOverflow.into())
                })?;
        }
        let bytes = bytes
            .checked_mul(columns.max(1))
            .ok_or_else(|| VertexScanSourceError::Source(BufferedReadError::SizeOverflow.into()))?;
        control(VertexScanEvent::Work).map_err(VertexScanSourceError::Control)?;
        let copy = self
            .pool
            .reserve(self.cx, bytes)
            .map_err(BufferedReadError::Memory)
            .map_err(|error| VertexScanSourceError::Source(error.into()))?;
        Ok(OutputGuard {
            _copy: copy,
            _evaluation: record.scratch.clone(),
        })
    }
}

// Root and child edges pass the same relation and BOTH endpoint checks before
// any visible candidate/node debit or selected property decoding.
fn admit_edge<C, Clock: FnMut() -> u64>(
    execution: &Shared<'_, Clock>,
    relation: EdgeRelation,
    row: &BufferedEdgeTopologyEndpoints,
    control: &mut impl FnMut(AsyncEdgeScanEvent) -> Result<(), C>,
) -> Result<bool, Control<C>> {
    let edge = row.edge().entry();
    {
        let mut live = execution.borrow_mut();
        live.poll_fresh().map_err(Control::Query)?;
        let scope = live.permit.predicates();
        // Set and Any may use a broader physical route. Nonmembers never
        // become logical candidates, even when otherwise visible.
        if !relation.matches(edge.relation)
            || !scope.allows_relation(edge.relation)
            || !scope.allows_vertex(row.source_vertex().labels())
            || !scope.allows_vertex(row.target_vertex().labels())
        {
            return Ok(false);
        }
        // This edge source owns fresh endpoint records. A previous vertex
        // leaf in the same external execution may leave pull_root behind,
        // but its record is no longer borrowed and grants no node credit.
        live.node().map_err(Control::Query)?;
        if edge.dst != edge.src {
            live.node().map_err(Control::Query)?;
        }
    }
    control(AsyncEdgeScanEvent::Candidate(edge.eid)).map_err(Control::Native)?;
    Ok(true)
}

impl<V: Vfs + Clone, Clock: FnMut() -> u64 + Send, P> Source<'_, V, Clock, P> {
    fn retain_vertex(
        &self,
        fields: BufferedVertexProperties,
    ) -> Result<VertexRecord, AuthorizedBufferedError> {
        let mut charge = self
            .pool
            .reserve(self.cx, 0)
            .map_err(BufferedReadError::Memory)?;
        let labels = labels(fields.labels(), self.cx, &self.execution, &mut charge)?;
        Ok(VertexRecord {
            labels,
            fields,
            scratch: Arc::new(Mutex::new(charge)),
        })
    }

    fn retain_edge(
        &self,
        fields: BufferedEdgePropertiesEndpoints,
    ) -> Result<EdgeRecord, AuthorizedBufferedError> {
        let mut charge = self
            .pool
            .reserve(self.cx, 0)
            .map_err(BufferedReadError::Memory)?;
        let source_labels = labels(
            fields.source_vertex().labels(),
            self.cx,
            &self.execution,
            &mut charge,
        )?;
        let target_labels = if fields.edge().entry().src == fields.edge().entry().dst {
            Vec::new()
        } else {
            labels(
                fields.target_vertex().labels(),
                self.cx,
                &self.execution,
                &mut charge,
            )?
        };
        Ok(EdgeRecord {
            source_labels,
            target_labels,
            fields,
            scratch: Arc::new(Mutex::new(charge)),
        })
    }
}

impl<V: Vfs + Clone, Clock: FnMut() -> u64 + Send> AsyncEdgeScanSource
    for Source<'_, V, Clock, EdgePosition>
{
    type Error = AuthorizedBufferedError;
    type Record = EdgeRecord;
    type OutputGuard = OutputGuard;

    fn snapshot_seq(&self) -> CommitSeq {
        self.backend.as_ref().expect("source owns backend").at
    }

    async fn next_candidate<C: Send>(
        &mut self,
        relation: EdgeRelation,
        control: &mut (impl FnMut(AsyncEdgeScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<AsyncEdgeCandidate<EdgeRecord>>, EdgeScanSourceError<Self::Error, C>> {
        if excludes_all_relations(relation, self.execution.borrow().permit.predicates()) {
            return Ok(None);
        }
        loop {
            let Some(state) = self.position.take() else {
                return Ok(None);
            };
            let backend = self.backend.as_mut().expect("source owns backend");
            let execution = &self.execution;
            let mut admit =
                |row: &BufferedEdgeTopologyEndpoints| admit_edge(execution, relation, row, control);
            let mut observe = |_| {
                execution
                    .borrow_mut()
                    .reserve_work(0)
                    .map_err(Control::Query)
            };
            let result = match state {
                EdgePosition::Scan(state) => {
                    let mut scan = backend
                        .view
                        .partition_mut()
                        .resume_edge_scan(self.cx, state)
                        .map_err(|error| EdgeScanSourceError::Source(error.into()))?;
                    let result = self
                        .cx
                        .with_restriction_async(
                            scan.next_admitted_properties_and_endpoint_properties(
                                self.cx,
                                relation.one(),
                                self.keys,
                                self.endpoint_keys,
                                &mut admit,
                                &mut observe,
                            ),
                        )
                        .erase_send()
                        .await;
                    self.position = Some(EdgePosition::Scan(scan.into_state()));
                    result
                }
                EdgePosition::Selected(state) => {
                    let mut scan = backend
                        .view
                        .partition_mut()
                        .resume_edge_join_scan(self.cx, state)
                        .map_err(|error| EdgeScanSourceError::Source(error.into()))?;
                    if let Some(direction) = self.seed_direction.take() {
                        let seeds = self.seeds.take().expect("selected roots own seeds");
                        self.cx
                            .with_restriction_async(scan.select_root_vertices_with(
                                self.cx,
                                seeds.as_slice(),
                                direction,
                                &mut observe,
                            ))
                            .erase_send()
                            .await
                            .map_err(edge_control)?;
                        drop(seeds);
                    }
                    let result = self
                        .cx
                        .with_restriction_async(
                            scan.next_admitted_properties_and_endpoint_properties(
                                self.cx,
                                relation.one(),
                                self.keys,
                                self.endpoint_keys,
                                &mut admit,
                                &mut observe,
                            ),
                        )
                        .erase_send()
                        .await;
                    self.position = Some(EdgePosition::Selected(scan.into_state()));
                    result
                }
            };
            let Some(candidate) = result.map_err(edge_control)? else {
                return Ok(None);
            };
            let Some(fields) = candidate.row else {
                continue;
            };
            return Ok(Some(AsyncEdgeCandidate {
                eid: candidate.eid,
                record: Some(
                    self.retain_edge(fields)
                        .map_err(EdgeScanSourceError::Source)?,
                ),
            }));
        }
    }

    fn evaluation_event(
        &self,
        record: &EdgeRecord,
        event: GlaExecutionEvent,
    ) -> Result<(), Self::Error> {
        if event == GlaExecutionEvent::ScratchEntry {
            scratch(self.cx, &record.scratch)?;
        }
        Ok(())
    }

    fn reserve_output<C>(
        &self,
        record: &EdgeRecord,
        columns: usize,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<OutputGuard, EdgeScanSourceError<Self::Error, C>> {
        let mut bytes = 1024usize;
        let edge = record.fields.edge();
        let target_properties = if edge.entry().src == edge.entry().dst {
            &[][..]
        } else {
            record.fields.target_properties()
        };
        for (_, value) in edge
            .properties()
            .iter()
            .chain(record.fields.source_properties())
            .chain(target_properties)
        {
            control(GlaExecutionEvent::Work).map_err(EdgeScanSourceError::Control)?;
            let payload = value
                .canonical_encoded_len()
                .map_err(|_| EdgeScanSourceError::Source(BufferedReadError::SizeOverflow.into()))?;
            bytes = payload
                .checked_mul(4)
                .and_then(|n| n.checked_add(256))
                .and_then(|n| bytes.checked_add(n))
                .ok_or_else(|| {
                    EdgeScanSourceError::Source(BufferedReadError::SizeOverflow.into())
                })?;
        }
        let bytes = bytes
            .checked_mul(columns.max(1))
            .ok_or_else(|| EdgeScanSourceError::Source(BufferedReadError::SizeOverflow.into()))?;
        control(GlaExecutionEvent::Work).map_err(EdgeScanSourceError::Control)?;
        let copy = self
            .pool
            .reserve(self.cx, bytes)
            .map_err(BufferedReadError::Memory)
            .map_err(|error| EdgeScanSourceError::Source(error.into()))?;
        Ok(OutputGuard {
            _copy: copy,
            _evaluation: record.scratch.clone(),
        })
    }
}

// Join roots use the same admission as single-edge scans. The detached join
// state additionally retains its independently positioned incidence owner, so
// the final root candidate can still expand after the root reaches EOF.
impl<V: Vfs + Clone, Clock: FnMut() -> u64 + Send> AsyncEdgeScanSource
    for Source<'_, V, Clock, BufferedEdgeJoinScanState>
{
    type Error = AuthorizedBufferedError;
    type Record = EdgeRecord;
    type OutputGuard = OutputGuard;

    fn snapshot_seq(&self) -> CommitSeq {
        self.backend.as_ref().expect("source owns backend").at
    }

    async fn next_candidate<C: Send>(
        &mut self,
        relation: EdgeRelation,
        control: &mut (impl FnMut(AsyncEdgeScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<AsyncEdgeCandidate<EdgeRecord>>, EdgeScanSourceError<Self::Error, C>> {
        if excludes_all_relations(relation, self.execution.borrow().permit.predicates()) {
            return Ok(None);
        }
        loop {
            let Some(state) = self.position.take() else {
                return Ok(None);
            };
            let backend = self.backend.as_mut().expect("source owns backend");
            let mut scan = backend
                .view
                .partition_mut()
                .resume_edge_join_scan(self.cx, state)
                .map_err(|error| EdgeScanSourceError::Source(error.into()))?;
            let execution = &self.execution;
            let mut admit =
                |row: &BufferedEdgeTopologyEndpoints| admit_edge(execution, relation, row, control);
            let mut observe = |_| {
                execution
                    .borrow_mut()
                    .reserve_work(0)
                    .map_err(Control::Query)
            };
            if let Some(direction) = self.seed_direction.take() {
                let seeds = self.seeds.take().expect("selected roots own seeds");
                self.cx
                    .with_restriction_async(scan.select_root_vertices_with(
                        self.cx,
                        seeds.as_slice(),
                        direction,
                        &mut observe,
                    ))
                    .erase_send()
                    .await
                    .map_err(edge_control)?;
                drop(seeds);
            }
            let result = self
                .cx
                .with_restriction_async(scan.next_admitted_properties_and_endpoint_properties(
                    self.cx,
                    relation.one(),
                    self.keys,
                    self.endpoint_keys,
                    &mut admit,
                    &mut observe,
                ))
                .erase_send()
                .await;
            self.position = Some(scan.into_state());
            let Some(candidate) = result.map_err(edge_control)? else {
                return Ok(None);
            };
            let Some(fields) = candidate.row else {
                continue;
            };
            return Ok(Some(AsyncEdgeCandidate {
                eid: candidate.eid,
                record: Some(
                    self.retain_edge(fields)
                        .map_err(EdgeScanSourceError::Source)?,
                ),
            }));
        }
    }

    fn evaluation_event(
        &self,
        record: &EdgeRecord,
        event: GlaExecutionEvent,
    ) -> Result<(), Self::Error> {
        if event == GlaExecutionEvent::ScratchEntry {
            scratch(self.cx, &record.scratch)?;
        }
        Ok(())
    }

    fn reserve_output<C>(
        &self,
        record: &EdgeRecord,
        columns: usize,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<OutputGuard, EdgeScanSourceError<Self::Error, C>> {
        let mut guard = self.reserve_join_output(std::slice::from_ref(record), columns, control)?;
        // This inherited single-record route observes evaluation_event on
        // that record, including a later computed projection. Its output must
        // retain the same growing charge; real joins keep their independent
        // join_output_event owner returned by reserve_join_output unchanged.
        guard._evaluation = record.scratch.clone();
        Ok(guard)
    }
}

impl<V: Vfs + Clone, Clock: FnMut() -> u64 + Send> AsyncEdgeJoinSource
    for Source<'_, V, Clock, BufferedEdgeJoinScanState>
{
    type TraversalGuard = MemoryCharge;

    async fn next_incident_candidate<C: Send>(
        &mut self,
        endpoint: VId,
        relation: EdgeRelation,
        direction: GlaDirection,
        mut after: Option<EId>,
        control: &mut (impl FnMut(AsyncEdgeScanEvent) -> Result<(), C> + Send),
    ) -> Result<
        Option<AsyncEdgeCandidate<EdgeRecord>>,
        EdgeExpansionSourceError<AuthorizedBufferedError, C>,
    > {
        // A denied child selector needs no index or endpoint observation.
        // Every endpoint supplied by the native join came from an admitted
        // outer record; each child still rechecks both endpoints at this cut.
        if excludes_all_relations(relation, self.execution.borrow().permit.predicates()) {
            return Ok(None);
        }
        let direction = match direction {
            GlaDirection::Forward => BufferedEdgeDirection::Outgoing,
            GlaDirection::Reverse => BufferedEdgeDirection::Incoming,
            GlaDirection::Undirected => BufferedEdgeDirection::Undirected,
        };
        loop {
            let Some(state) = self.position.take() else {
                return Ok(None);
            };
            let backend = self.backend.as_mut().expect("source owns backend");
            let mut scan = backend
                .view
                .partition_mut()
                .resume_edge_join_scan(self.cx, state)
                .map_err(|error| {
                    EdgeExpansionSourceError::Read(EdgeScanSourceError::Source(error.into()))
                })?;
            let execution = &self.execution;
            let mut admit =
                |row: &BufferedEdgeTopologyEndpoints| admit_edge(execution, relation, row, control);
            let mut observe = |_| {
                execution
                    .borrow_mut()
                    .reserve_work(0)
                    .map_err(Control::Query)
            };
            let result = self
                .cx
                .with_restriction_async(
                    scan.next_incident_admitted_properties_and_endpoint_properties(
                        self.cx,
                        endpoint,
                        relation.one(),
                        direction,
                        after,
                        self.keys,
                        self.endpoint_keys,
                        &mut admit,
                        &mut observe,
                    ),
                )
                .erase_send()
                .await;
            self.position = Some(scan.into_state());
            let Some(candidate) = result
                .map_err(edge_control)
                .map_err(EdgeExpansionSourceError::Read)?
            else {
                return Ok(None);
            };
            // Hidden or retired candidates advance only this private physical
            // successor. They emit no native event, debit no visible allowance
            // and cannot multiply the outer binding.
            after = Some(candidate.eid);
            let Some(fields) = candidate.row else {
                continue;
            };
            let record = self
                .retain_edge(fields)
                .map_err(EdgeScanSourceError::Source)
                .map_err(EdgeExpansionSourceError::Read)?;
            return Ok(Some(AsyncEdgeCandidate {
                eid: candidate.eid,
                record: Some(record),
            }));
        }
    }

    fn reserve_traversal<C>(
        &self,
        hops: usize,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<MemoryCharge, EdgeScanSourceError<AuthorizedBufferedError, C>> {
        control(GlaExecutionEvent::ScratchEntry).map_err(EdgeScanSourceError::Control)?;
        // One source record per active hop plus native binding/choice/position
        // vectors and their headers. Payload and directory owners stay separate.
        let bytes = size_of::<EdgeRecord>()
            .checked_add(512)
            .and_then(|slot| slot.checked_mul(hops.saturating_add(1)))
            .and_then(|bytes| bytes.checked_add(2048))
            .ok_or_else(|| EdgeScanSourceError::Source(BufferedReadError::SizeOverflow.into()))?;
        self.pool
            .reserve(self.cx, bytes)
            .map_err(BufferedReadError::Memory)
            .map_err(|error| EdgeScanSourceError::Source(error.into()))
    }

    fn reserve_join_output<C>(
        &self,
        records: &[EdgeRecord],
        columns: usize,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<OutputGuard, EdgeScanSourceError<AuthorizedBufferedError, C>> {
        // Every retained hop can contribute selected fields to every output
        // column. Sum their payloads before projection, then keep an independent
        // owner: a popped traversal record cannot refund a delivered value.
        let mut bytes = 1024usize;
        for record in records {
            control(GlaExecutionEvent::Work).map_err(EdgeScanSourceError::Control)?;
            bytes = bytes.checked_add(1024).ok_or_else(|| {
                EdgeScanSourceError::Source(BufferedReadError::SizeOverflow.into())
            })?;
            let edge = record.fields.edge();
            let target = if edge.entry().src == edge.entry().dst {
                &[][..]
            } else {
                record.fields.target_properties()
            };
            for (_, value) in edge
                .properties()
                .iter()
                .chain(record.fields.source_properties())
                .chain(target)
            {
                control(GlaExecutionEvent::Work).map_err(EdgeScanSourceError::Control)?;
                let payload = value.canonical_encoded_len().map_err(|_| {
                    EdgeScanSourceError::Source(BufferedReadError::SizeOverflow.into())
                })?;
                bytes = payload
                    .checked_mul(4)
                    .and_then(|payload| payload.checked_add(256))
                    .and_then(|payload| bytes.checked_add(payload))
                    .ok_or_else(|| {
                        EdgeScanSourceError::Source(BufferedReadError::SizeOverflow.into())
                    })?;
            }
        }
        let bytes = bytes
            .checked_mul(columns.max(1))
            .ok_or_else(|| EdgeScanSourceError::Source(BufferedReadError::SizeOverflow.into()))?;
        control(GlaExecutionEvent::ScratchEntry).map_err(EdgeScanSourceError::Control)?;
        let copy = self
            .pool
            .reserve(self.cx, bytes)
            .map_err(BufferedReadError::Memory)
            .map_err(|error| EdgeScanSourceError::Source(error.into()))?;
        let evaluation = self
            .pool
            .reserve(self.cx, 0)
            .map_err(BufferedReadError::Memory)
            .map_err(|error| EdgeScanSourceError::Source(error.into()))?;
        Ok(OutputGuard {
            _copy: copy,
            _evaluation: Arc::new(Mutex::new(evaluation)),
        })
    }

    fn join_output_event(
        &self,
        guard: &mut OutputGuard,
        event: GlaExecutionEvent,
    ) -> Result<(), AuthorizedBufferedError> {
        if event == GlaExecutionEvent::ScratchEntry {
            scratch(self.cx, &guard._evaluation)?;
        }
        Ok(())
    }
}

impl<V: Vfs + Clone, Clock: FnMut() -> u64 + Send> AsyncGraphWalkSource
    for Source<'_, V, Clock, BufferedEdgeJoinScanState>
{
    type RootRecord = VertexRecord;

    async fn next_root_candidate<C: Send>(
        &mut self,
        control: &mut (impl FnMut(AsyncVertexScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<AsyncVertexCandidate<VertexRecord>>, EdgeScanSourceError<Self::Error, C>>
    {
        loop {
            let Some(state) = self.position.take() else {
                return Ok(None);
            };
            let backend = self.backend.as_mut().expect("source owns backend");
            let mut scan = backend
                .view
                .partition_mut()
                .resume_edge_join_scan(self.cx, state)
                .map_err(|error| EdgeScanSourceError::Source(error.into()))?;
            let execution = &self.execution;
            let mut admit = |vid, original: &[LabelId]| {
                {
                    let mut live = execution.borrow_mut();
                    live.poll_fresh().map_err(Control::Query)?;
                    if !live.permit.predicates().allows_vertex(original) {
                        return Ok(false);
                    }
                    live.root_node(vid).map_err(Control::Query)?;
                }
                control(AsyncVertexScanEvent::Candidate(vid)).map_err(Control::Native)?;
                Ok(true)
            };
            let mut observe = |_| {
                execution
                    .borrow_mut()
                    .reserve_work(0)
                    .map_err(Control::Query)
            };
            let result = if let Some(seeds) = &mut self.seeds {
                let Some(vid) = seeds.next() else {
                    return Ok(None);
                };
                self.cx
                    .with_restriction_async(scan.vertex_admitted_properties_candidate_with(
                        self.cx,
                        vid,
                        self.endpoint_keys,
                        &mut admit,
                        &mut observe,
                    ))
                    .erase_send()
                    .await
            } else {
                self.cx
                    .with_restriction_async(scan.next_admitted_vertex_properties_candidate_with(
                        self.cx,
                        self.endpoint_keys,
                        &mut admit,
                        &mut observe,
                    ))
                    .erase_send()
                    .await
            };
            self.position = Some(scan.into_state());
            let Some(candidate) = result.map_err(edge_control)? else {
                return Ok(None);
            };
            let Some(fields) = candidate.row else {
                continue;
            };
            return Ok(Some(AsyncVertexCandidate {
                vid: candidate.vid,
                record: Some(
                    self.retain_vertex(fields)
                        .map_err(EdgeScanSourceError::Source)?,
                ),
            }));
        }
    }

    fn root_evaluation_event(
        &self,
        root: &VertexRecord,
        event: GlaExecutionEvent,
    ) -> Result<(), Self::Error> {
        if event == GlaExecutionEvent::ScratchEntry {
            scratch(self.cx, &root.scratch)?;
        }
        Ok(())
    }

    fn reserve_walk_output<C>(
        &self,
        root: &VertexRecord,
        records: &[EdgeRecord],
        columns: usize,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<OutputGuard, EdgeScanSourceError<Self::Error, C>> {
        // Output bytes have an independent owner: probe witnesses and active
        // routes can drop, and shortest-path scratch can reset, without
        // refunding any returned value. Include the root even for zero hops.
        let mut guard = self.reserve_join_output(records, columns, control)?;
        let mut bytes = 1024usize;
        for (_, value) in root.fields.properties() {
            control(GlaExecutionEvent::Work).map_err(EdgeScanSourceError::Control)?;
            let payload = value
                .canonical_encoded_len()
                .map_err(|_| EdgeScanSourceError::Source(BufferedReadError::SizeOverflow.into()))?;
            bytes = payload
                .checked_mul(4)
                .and_then(|payload| payload.checked_add(256))
                .and_then(|payload| bytes.checked_add(payload))
                .ok_or_else(|| {
                    EdgeScanSourceError::Source(BufferedReadError::SizeOverflow.into())
                })?;
        }
        let bytes = bytes
            .checked_mul(columns.max(1))
            .ok_or_else(|| EdgeScanSourceError::Source(BufferedReadError::SizeOverflow.into()))?;
        control(GlaExecutionEvent::ScratchEntry).map_err(EdgeScanSourceError::Control)?;
        guard
            ._copy
            .grow(self.cx, bytes)
            .map_err(BufferedReadError::Memory)
            .map_err(|error| EdgeScanSourceError::Source(error.into()))?;
        Ok(guard)
    }

    fn reserve_shortest_state<C>(
        &self,
        bytes: usize,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<MemoryCharge, EdgeScanSourceError<Self::Error, C>> {
        control(GlaExecutionEvent::ScratchEntry).map_err(EdgeScanSourceError::Control)?;
        self.pool
            .reserve(self.cx, bytes)
            .map_err(BufferedReadError::Memory)
            .map_err(|error| EdgeScanSourceError::Source(error.into()))
    }

    fn reserve_shortest_output<C>(
        &self,
        root: &VertexRecord,
        records: &[EdgeRecord],
        hops: usize,
        columns: usize,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<OutputGuard, EdgeScanSourceError<Self::Error, C>> {
        let mut guard = self.reserve_walk_output(root, records, columns, control)?;
        // The shortest driver retains just the final incoming record. Its
        // complete path/edge/node-list backing therefore needs a separate
        // bound, including repeats across projected and hidden sort cells.
        let bytes = hops
            .checked_mul(size_of::<GraphValue>().max(size_of::<(EId, VId)>()))
            .and_then(|bytes| bytes.checked_mul(8))
            .and_then(|bytes| bytes.checked_mul(columns.max(1)))
            .ok_or_else(|| EdgeScanSourceError::Source(BufferedReadError::SizeOverflow.into()))?;
        control(GlaExecutionEvent::ScratchEntry).map_err(EdgeScanSourceError::Control)?;
        guard
            ._copy
            .grow(self.cx, bytes)
            .map_err(BufferedReadError::Memory)
            .map_err(|error| EdgeScanSourceError::Source(error.into()))?;
        Ok(guard)
    }

    fn release_shortest_temporaries(&self, root: &VertexRecord, records: &[EdgeRecord]) {
        // Labels share the evaluator's root/edge charge and remain live.
        // Source payloads and output copies have separate reservations.
        let release = |charge: &Arc<Mutex<MemoryCharge>>, labels: usize| {
            let mut charge = charge.lock().unwrap_or_else(|error| error.into_inner());
            let retained = labels * size_of::<LabelId>();
            let temporary = charge.bytes().saturating_sub(retained);
            drop(charge.split_off(temporary));
        };
        release(&root.scratch, root.labels.capacity());
        for record in records {
            release(
                &record.scratch,
                record.source_labels.capacity() + record.target_labels.capacity(),
            );
        }
    }
}

// Preserve cold source failures without extending or laundering QueryError's
// resident storage sum; all native structural/budget failures use its owners.
fn edge_failure(
    error: EdgeScanError<AuthorizedBufferedError>,
) -> Result<EdgeScanError<QueryError>, AuthorizedBufferedError> {
    Ok(match error {
        EdgeScanError::Source(error) => return Err(error),
        EdgeScanError::Plan(error) => EdgeScanError::Plan(error),
        EdgeScanError::NonIncreasingIdentity => EdgeScanError::NonIncreasingIdentity,
        EdgeScanError::InvalidCandidateAdmission => EdgeScanError::InvalidCandidateAdmission,
        EdgeScanError::DanglingEndpoint => EdgeScanError::DanglingEndpoint,
        EdgeScanError::CounterExhausted => EdgeScanError::CounterExhausted,
        EdgeScanError::ExpansionUnavailable => EdgeScanError::ExpansionUnavailable,
        EdgeScanError::BoundEdgeUnavailable => EdgeScanError::BoundEdgeUnavailable,
    })
}

pub(super) fn vertex_error(
    error: GqlQueryError<VertexScanError<AuthorizedBufferedError>, QueryError>,
) -> AuthorizedBufferedError {
    let error = match error {
        GqlQueryError::Interrupted(error) => return error.into(),
        GqlQueryError::Source(VertexScanError::Source(error)) => return error,
        GqlQueryError::Source(VertexScanError::Plan(error)) => {
            GqlQueryError::Source(VertexScanError::Plan(error))
        }
        GqlQueryError::Source(VertexScanError::NonIncreasingIdentity) => {
            GqlQueryError::Source(VertexScanError::NonIncreasingIdentity)
        }
        GqlQueryError::Source(VertexScanError::InvalidCandidateAdmission) => {
            GqlQueryError::Source(VertexScanError::InvalidCandidateAdmission)
        }
        GqlQueryError::Source(VertexScanError::CounterExhausted) => {
            GqlQueryError::Source(VertexScanError::CounterExhausted)
        }
        GqlQueryError::Source(VertexScanError::Probe(error)) => match edge_failure(error) {
            Ok(error) => GqlQueryError::Source(VertexScanError::Probe(error)),
            Err(error) => return error,
        },
        GqlQueryError::Rows(error) => GqlQueryError::Rows(error),
        GqlQueryError::Evaluator(error) => GqlQueryError::Evaluator(error),
        GqlQueryError::IdentifiedEdgesRequired => GqlQueryError::IdentifiedEdgesRequired,
        GqlQueryError::Data(error) => GqlQueryError::Data(error),
    };
    scan_error(error).into()
}

pub(super) fn projection_error(
    error: GqlQueryError<fgdb_gql::scan_stream::ScanError<AuthorizedBufferedError>, QueryError>,
) -> AuthorizedBufferedError {
    use fgdb_gql::scan_stream::ScanError;
    match error {
        GqlQueryError::Source(ScanError::Vertex(error)) => {
            vertex_error(GqlQueryError::Source(error))
        }
        GqlQueryError::Source(ScanError::Edge(error)) => edge_error(GqlQueryError::Source(error)),
        GqlQueryError::Source(ScanError::Projection { row, column, error }) => {
            QueryError::Set(GqlQueryError::Source(GraphSetExecutionError::Projection {
                row: usize::try_from(row).unwrap_or(usize::MAX),
                column,
                error,
            }))
            .into()
        }
        GqlQueryError::Interrupted(error) => error.into(),
        GqlQueryError::Rows(error) => vertex_error(GqlQueryError::Rows(error)),
        GqlQueryError::Evaluator(error) => vertex_error(GqlQueryError::Evaluator(error)),
        GqlQueryError::IdentifiedEdgesRequired => {
            vertex_error(GqlQueryError::IdentifiedEdgesRequired)
        }
        GqlQueryError::Data(error) => vertex_error(GqlQueryError::Data(error)),
    }
}

pub(super) fn edge_error(
    error: GqlQueryError<EdgeScanError<AuthorizedBufferedError>, QueryError>,
) -> AuthorizedBufferedError {
    let error = match error {
        GqlQueryError::Interrupted(error) => return error.into(),
        GqlQueryError::Source(error) => match edge_failure(error) {
            Ok(error) => GqlQueryError::Source(error),
            Err(error) => return error,
        },
        GqlQueryError::Rows(error) => GqlQueryError::Rows(error),
        GqlQueryError::Evaluator(error) => GqlQueryError::Evaluator(error),
        GqlQueryError::IdentifiedEdgesRequired => GqlQueryError::IdentifiedEdgesRequired,
        GqlQueryError::Data(error) => GqlQueryError::Data(error),
    };
    super::super::aggregate::edge::row_error(error).into()
}
