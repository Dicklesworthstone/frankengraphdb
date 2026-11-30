//! Awaitable, occurrence-preserving paths for a blocking consumer.
//!
//! Occurrence modes retain one route and its admitted records. An open-ended
//! route needs a repetition rule that terminates on the finite source, and
//! grows its admitted backing only as new depths are reached. ANY
//! SHORTEST instead retains a canonical breadth frontier, preserving real path
//! IDs and terminating by endpoint settlement even without an upper hop bound.
//! ALL SHORTEST shares reachable layers and lazily enumerates every tied route,
//! retaining real edge identities without a frontier entry per path. Endpoint
//! settlement also terminates this search without an upper hop bound.
//! Complete rows enter the ordinary external sort before DISTINCT or paging.

use super::*;
use crate::GraphWalkBounds;
use crate::algebra::{EdgeRelation, GraphWalkSearch, IntegerComparison, WalkEdgePredicate};
use crate::stream::{AsyncVertexCandidate, AsyncVertexScanEvent, AsyncVertexScanRecord};

mod projection;
pub use projection::{AsyncGraphWalkProjectionCursor, AsyncGraphWalkProjectionPlan};
mod shortest;

type AsyncRootCandidateResult<Record, Error, Control> =
    Result<Option<AsyncVertexCandidate<Record>>, EdgeScanSourceError<Error, Control>>;

/// One immutable vertex-root and indexed-incidence source. Root candidates
/// obey the same exactly-once admission and strict identity ordering as
/// AsyncVertexScanSource. Incidences obey AsyncEdgeJoinSource, independently of
/// the root position, at the same cut and with the same visibility policy.
/// This interface grants no authority and never authorizes an eager fallback.
pub trait AsyncGraphWalkSource: AsyncEdgeJoinSource {
    type RootRecord: AsyncVertexScanRecord + Send;

    fn next_root_candidate<C: Send>(
        &mut self,
        control: &mut (impl FnMut(AsyncVertexScanEvent) -> Result<(), C> + Send),
    ) -> impl core::future::Future<
        Output = AsyncRootCandidateResult<Self::RootRecord, Self::Error, C>,
    > + Send;

    /// Admit root-local evaluator temporaries, including a zero-hop capture,
    /// before allocation. Other path temporaries use the last active edge's
    /// existing evaluation_event seam and cannot outlive that record.
    fn root_evaluation_event(
        &self,
        root: &Self::RootRecord,
        event: GlaExecutionEvent,
    ) -> Result<(), Self::Error>;

    /// Admit every copied output cell before native projection, including root
    /// properties, repeated fields and the complete path/edge/node-list frame.
    /// The guard must survive all source records. Empty records means a real
    /// zero-hop path, not an absent root. Explicit () guards claim no byte cap.
    fn reserve_walk_output<C>(
        &self,
        root: &Self::RootRecord,
        records: &[Self::Record],
        columns: usize,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Self::OutputGuard, EdgeScanSourceError<Self::Error, C>>;

    /// Admit retained breadth-first state before allocating its path, map or
    /// vector backing. Each guard follows its entry across frontier moves and
    /// survives every await. ANY owns canonical prefixes; ALL owns shared
    /// reachable layers and one reusable path-enumeration stack.
    fn reserve_shortest_state<C>(
        &self,
        bytes: usize,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Self::TraversalGuard, EdgeScanSourceError<Self::Error, C>>;

    /// Admit a selected shortest result independently of its frontier. Only
    /// the final incoming record is retained, so the complete path's identity
    /// payload must be reserved explicitly as well as root/endpoint fields.
    fn reserve_shortest_output<C>(
        &self,
        root: &Self::RootRecord,
        records: &[Self::Record],
        hops: usize,
        columns: usize,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Self::OutputGuard, EdgeScanSourceError<Self::Error, C>>;

    /// Release evaluator temporaries after a shared shortest-path projection
    /// has returned. Its local captures and expression values have been dropped;
    /// any returned row owns an independent OutputGuard. Retain the root and
    /// edge payload reservations, and never reset cumulative logical budgets.
    /// This lets ALL reuse a DAG record without retaining every past output's
    /// conservative temporary charge until the whole layer graph is dropped.
    fn release_shortest_temporaries(&self, root: &Self::RootRecord, records: &[Self::Record]);
}

/// A single variable-length atom rooted at an admitted vertex scan.
/// WALK, TRAIL, ACYCLIC and SIMPLE retain their native occurrence semantics.
/// Zero hops include isolates; terminal endpoint filters never prune transit.
/// Scalar edge property maps filter every traversed hop before route selection.
/// Captures expose real full-width identities, never reconstructed edge IDs.
///
/// This is a private input contract for a blocking consumer. Its general
/// projection makes no canonical-order claim about DFS output. The returned
/// ScanSortTail must be applied once after complete intake, even for LIMIT
/// zero. The separate computed projection compiler proves a narrower full-path
/// ordering before allowing direct streaming. ANY SHORTEST keeps
/// one canonical prefix per endpoint/depth; DIFFERENT EDGES is admitted there
/// only with a zero lower bound, when every shortest path is vertex-simple.
/// ANY SHORTEST may omit its upper bound: before the lower bound only one
/// canonical prefix per depth/endpoint survives, and afterward each complete
/// layer settles its endpoints before expansion. Finite snapshot input thus
/// exhausts the frontier; resource exhaustion remains an error, never a page.
/// ALL SHORTEST retains shared reachable layers and enumerates tied routes
/// lazily, preserving parallel-edge identity and multiplicity. It may also
/// omit its upper bound: after the finite minimum, each nonempty layer settles
/// new endpoints. Its DIFFERENT EDGES restriction is the same as ANY's: only a
/// zero lower bound proves it redundant. TRAIL, ACYCLIC, SIMPLE and an ALL atom
/// under DIFFERENT EDGES may also omit their upper bound: their path-local
/// repetition rule terminates traversal without a graph census or a hop cap.
/// Their route backing grows under admission before any new depth is retained.
/// An unbounded repeatable WALK, further atoms, OPTIONAL/probes and
/// collection-valued edge predicates refuse during preparation, before any
/// source or budget is observed.
#[derive(Clone)]
pub struct AsyncGraphWalkPlan {
    relation: EdgeRelation,
    direction: GlaDirection,
    bounds: GraphWalkBounds,
    search: GraphWalkSearch,
    different_edges: bool,
    edge_predicates: Arc<[WalkEdgePredicate]>,
    prefix: Arc<[GlaOperator]>,
    suffix: Arc<[GlaOperator]>,
    projection: Arc<GlaOperator>,
    columns: usize,
}

impl AsyncGraphWalkPlan {
    pub fn compile_sort_input(
        plan: &GlaPlan<GraphValueRow>,
    ) -> Result<(Self, crate::scan_stream::ScanSortTail), EdgeScanBuildError> {
        let tail = crate::scan_stream::ScanSortTail::compile(plan)
            .map_err(|operator| EdgeScanBuildError { operator })?;
        let ops = plan.operators();
        if !matches!(ops.first(), Some(GlaOperator::ScanVertices)) {
            return Err(EdgeScanBuildError { operator: 0 });
        }
        let mut at = 1;
        while let Some(op) = ops.get(at) {
            if matches!(op, GlaOperator::VarLengthExpand { .. }) {
                break;
            }
            if !predicate_valid(op, 1, false) {
                return Err(EdgeScanBuildError { operator: at });
            }
            at += 1;
        }
        let Some(GlaOperator::VarLengthExpand {
            source,
            relation,
            direction,
            bounds,
            search,
            edge_predicates,
        }) = ops.get(at)
        else {
            return Err(EdgeScanBuildError { operator: at });
        };
        if source.ordinal() != 0
            // Native collection comparison can raise StoredValueBounds even
            // for an edge unreachable from the selected roots: its incidence
            // filtering precedes root selection. Scalar operands cannot raise
            // that data error, so their reached-candidate evaluation is safe.
            || edge_predicates
                .iter()
                .any(|predicate| predicate.value.as_scalar().is_none())
            || !matches!(
                search,
                GraphWalkSearch::All
                    | GraphWalkSearch::Trail
                    | GraphWalkSearch::Acyclic
                    | GraphWalkSearch::Simple
                    | GraphWalkSearch::AnyShortest
                    | GraphWalkSearch::AllShortest
            )
        {
            return Err(EdgeScanBuildError { operator: at });
        }
        let expansion = at;
        let single_edge = bounds.minimum() == 1 && bounds.maximum() == 1;
        let mut captures = 0;
        let mut different_edges = false;
        at += 1;
        loop {
            let bad = || EdgeScanBuildError { operator: at };
            let Some(op) = ops.get(at) else {
                return Err(bad());
            };
            match op {
                GlaOperator::CapturePath {
                    capture,
                    start,
                    segments,
                } if *capture as usize == captures
                    && captures < crate::algebra::MAX_PATTERN_IDENTITIES
                    && start.ordinal() == 0
                    && matches!(segments.as_slice(), [segment] if segment.ordinal() == 1) =>
                {
                    captures += 1;
                }
                GlaOperator::DifferentEdges { segments } if matches!(segments.as_slice(), [segment] if segment.ordinal() == 1) =>
                {
                    different_edges = true;
                }
                GlaOperator::SelectPathLength { capture, .. }
                | GlaOperator::SelectPathNull { capture, .. }
                    if (*capture as usize) < captures => {}
                GlaOperator::ProjectValues { columns } => {
                    for column in columns {
                        let valid = match column {
                            ValueProjection::Vertex { slot }
                            | ValueProjection::Property { slot, .. } => slot.ordinal() < 2,
                            ValueProjection::EdgeProperty { capture, .. } => {
                                single_edge && (*capture as usize) < captures
                            }
                            ValueProjection::Path { capture, function } => {
                                (*capture as usize) < captures
                                    && match function {
                                        GraphPathFunction::Value
                                        | GraphPathFunction::Length
                                        | GraphPathFunction::Nodes
                                        | GraphPathFunction::Edges => true,
                                        GraphPathFunction::Edge => single_edge,
                                        _ => false,
                                    }
                            }
                            _ => false,
                        };
                        if !valid {
                            return Err(bad());
                        }
                    }
                    break;
                }
                op if predicate_valid(op, 2, single_edge && captures > 0) => {
                    // Boolean edge operands use capture ordinals, not vertex
                    // slots. A multi-edge path is never treated as one edge.
                    if let GlaOperator::SelectBoolean { expression } = op {
                        let mut valid = true;
                        let _ = expression.remap_elements(
                            |slot| slot,
                            |capture| {
                                valid &= (capture as usize) < captures;
                                capture
                            },
                        );
                        if !valid {
                            return Err(bad());
                        }
                    }
                }
                _ => return Err(bad()),
            }
            at += 1;
        }
        let projection = at;
        let match_mode = if different_edges {
            crate::algebra::GraphMatchMode::DifferentEdges
        } else {
            crate::algebra::GraphMatchMode::RepeatableElements
        };
        if !bounds.is_bounded() && !search.ends_unbounded(match_mode) {
            return Err(EdgeScanBuildError {
                operator: expansion,
            });
        }
        // With a positive lower bound, a shortest WALK may repeat an edge.
        // Coalescing those histories would lose the shortest valid TRAIL.
        if matches!(
            search,
            GraphWalkSearch::AnyShortest | GraphWalkSearch::AllShortest
        ) && different_edges
            && bounds.minimum() != 0
        {
            return Err(EdgeScanBuildError {
                operator: expansion,
            });
        }
        at += 1;
        if matches!(ops.get(at), Some(GlaOperator::Distinct)) {
            at += 1;
        }
        if !matches!(
            ops.get(at),
            Some(GlaOperator::OrderByValues | GlaOperator::OrderByValueColumns { .. })
        ) || !matches!(ops.get(at + 1), Some(GlaOperator::Limit { .. }))
            || at + 2 != ops.len()
        {
            return Err(EdgeScanBuildError { operator: at });
        }
        Ok((
            Self {
                relation: *relation,
                direction: *direction,
                bounds: *bounds,
                search: *search,
                different_edges,
                edge_predicates: Arc::from(edge_predicates.as_slice()),
                prefix: Arc::from(&ops[1..expansion]),
                suffix: Arc::from(&ops[expansion + 1..projection]),
                projection: Arc::new(ops[projection].clone()),
                columns: tail.evaluation_width(),
            },
            tail,
        ))
    }

    /// Prove that the complete native projection is already in canonical
    /// order. A path compares its root VId, then its (EId, VId) steps, with a
    /// prefix before every extension. The DFS cursor admits strictly ordered
    /// roots and incidences and offers a route before visiting its children.
    /// Its first full-path column is therefore unique and strictly increasing,
    /// even with parallel edges, reverse incidences and zero-hop isolates.
    ///
    /// Every capture admitted above describes this entire single atom.
    /// Filters preserve the order, and DISTINCT cannot remove a unique path.
    /// Shortest modes use breadth layers and cannot claim this DFS proof.
    pub(crate) fn compile_path_ordered(
        plan: &GlaPlan<GraphValueRow>,
    ) -> Result<Self, EdgeScanBuildError> {
        let (input, tail) = Self::compile_sort_input(plan)?;
        let refused = || EdgeScanBuildError { operator: 0 };
        if !input.bounds.is_bounded()
            || !matches!(
                input.search,
                GraphWalkSearch::All
                    | GraphWalkSearch::Trail
                    | GraphWalkSearch::Acyclic
                    | GraphWalkSearch::Simple
            )
            || tail.visible_width() != tail.evaluation_width()
            || tail.has_explicit_order()
            || tail.offset() != 0
            || tail.count().is_some()
            || !matches!(
                input.projection.as_ref(),
                GlaOperator::ProjectValues { columns }
                    if matches!(
                        columns.first(),
                        Some(ValueProjection::Path {
                            function: GraphPathFunction::Value,
                            ..
                        })
                    )
            )
        {
            return Err(refused());
        }
        Ok(input)
    }

    pub fn relation(&self) -> EdgeRelation {
        self.relation
    }
    pub fn maximum_hops(&self) -> usize {
        self.bounds.maximum() as usize
    }

    /// Prove bounded property selections for the complete route evaluator.
    /// Root and endpoint predicates, every traversed edge's property map,
    /// projected fields and private ordering cells all participate. Path
    /// captures and repetition/length predicates consume identities only.
    ///
    /// The endpoint selection also applies to the independently admitted root,
    /// including zero-hop routes and isolates. These fields convey no read
    /// authority: a source must intersect both selections with its capability
    /// and admit each same-cut topology before loading any selected values.
    /// An unproved instruction or either key-set overflow returns `None`.
    #[must_use]
    pub fn selected_property_demand(&self) -> Option<EdgeScanPropertySelection> {
        let mut selected = EdgeScanPropertySelection {
            edge: PropertySelection::EMPTY,
            endpoints: PropertySelection::EMPTY,
        };
        for predicate in self.edge_predicates.iter() {
            selected.edge.insert(predicate.key).ok()?;
        }
        for instruction in self.prefix.iter().chain(self.suffix.iter()) {
            match instruction {
                GlaOperator::DifferentEdges { .. }
                | GlaOperator::SelectPathLength { .. }
                | GlaOperator::SelectPathNull { .. } => {}
                instruction => selected.include_instruction(instruction)?,
            }
        }
        let GlaOperator::ProjectValues { columns } = self.projection.as_ref() else {
            return None;
        };
        for column in columns {
            selected.include_projection(column)?;
        }
        Some(selected)
    }
}

fn predicate_valid(op: &GlaOperator, width: u32, edge_capture: bool) -> bool {
    match op {
        GlaOperator::Select { slot, .. } => slot.ordinal() < width,
        GlaOperator::VertexIdentity { left, right, .. }
        | GlaOperator::CompareProperties { left, right, .. } => {
            left.ordinal() < width && right.ordinal() < width
        }
        GlaOperator::SelectBoolean { expression } => {
            let mut vertices_valid = true;
            let mut edges_valid = true;
            let _ = expression.remap_elements(
                |slot| {
                    vertices_valid &= slot.ordinal() < width;
                    slot
                },
                |capture| {
                    edges_valid &= edge_capture;
                    capture
                },
            );
            vertices_valid && edges_valid
        }
        _ => false,
    }
}

impl core::fmt::Debug for AsyncGraphWalkPlan {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AsyncGraphWalkPlan([REDACTED])")
    }
}

pub struct AsyncGraphWalkOutput<Guard> {
    row: GraphValueRow,
    guard: Guard,
}
impl<Guard> AsyncGraphWalkOutput<Guard> {
    pub fn row(&self) -> &GraphValueRow {
        &self.row
    }
    pub fn into_parts(self) -> (GraphValueRow, Guard) {
        (self.row, self.guard)
    }
}
impl<Guard> AsRef<GraphValueRow> for AsyncGraphWalkOutput<Guard> {
    fn as_ref(&self) -> &GraphValueRow {
        &self.row
    }
}
impl<Guard> core::ops::Deref for AsyncGraphWalkOutput<Guard> {
    type Target = GraphValueRow;
    fn deref(&self) -> &Self::Target {
        &self.row
    }
}
impl<Guard> core::fmt::Debug for AsyncGraphWalkOutput<Guard> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AsyncGraphWalkOutput([REDACTED])")
    }
}

struct Position {
    vertex: VId,
    after: Option<EId>,
    offered: bool,
}

struct Frame<Root, Record, Guard> {
    root: Root,
    start: VId,
    hop_capacity: usize,
    records: Vec<Record>,
    steps: Vec<(EId, VId)>,
    positions: Vec<Position>,
    // Root, records and all vectors drop before their backing reservation.
    _guard: Guard,
}

fn grow_frame<S: AsyncGraphWalkSource, F: FnMut() -> Result<(), C>, C>(
    source: &S,
    frame: &mut Frame<S::RootRecord, S::Record, S::TraversalGuard>,
    meter: &mut Meter<F>,
) -> ScanResult<(), S::Error, C> {
    let overflow = || GqlQueryError::Source(EdgeScanError::CounterExhausted);
    let hops = frame
        .hop_capacity
        .checked_mul(2)
        .map(|hops| hops.max(1))
        .ok_or_else(overflow)?;
    let positions = hops.checked_add(1).ok_or_else(overflow)?;
    let slots = hops
        .checked_mul(4)
        .and_then(|slots| slots.checked_add(1))
        .ok_or_else(overflow)?;
    // The old vectors and their guard stay live while replacements allocate
    // and move their records. Reserve the complete new backing, not merely
    // its size delta, before any allocation. No source payload is cloned.
    let guard = flatten(source.reserve_traversal(positions, &mut |event| meter.event(event)))?;
    for _ in 0..slots {
        meter.event(GlaExecutionEvent::ScratchEntry)?;
    }
    for _ in 0..frame.records.len() {
        meter.event(GlaExecutionEvent::Work)?;
    }
    for _ in 0..frame.steps.len() {
        meter.event(GlaExecutionEvent::Work)?;
    }
    for _ in 0..frame.positions.len() {
        meter.event(GlaExecutionEvent::Work)?;
    }
    let mut records = Vec::with_capacity(hops);
    let mut steps = Vec::with_capacity(hops);
    let mut positions = Vec::with_capacity(positions);
    records.append(&mut frame.records);
    steps.append(&mut frame.steps);
    positions.append(&mut frame.positions);
    frame.records = records;
    frame.steps = steps;
    frame.positions = positions;
    frame.hop_capacity = hops;
    // All old allocations have been released; only now refund their guard.
    frame._guard = guard;
    Ok(())
}
impl<Root, Record, Guard> Frame<Root, Record, Guard> {
    fn pop(&mut self) {
        self.positions.pop();
        self.records.pop();
        self.steps.pop();
    }
}

/// Awaitable path occurrences, never a complete ordered query result.
/// Source, evaluator, candidates and emitted input occurrences share one
/// cumulative policy. Occurrence modes retain one root and the current route's
/// edge records. A finite upper bound pre-admits its backing; open-ended modes
/// grow it only at a reached depth under their terminating repetition rule.
/// ANY SHORTEST retains two breadth layers with at most one
/// incoming record per endpoint in each layer. ALL SHORTEST retains shared
/// reachable layers and one traversal stack, not every tied route.
/// One candidate may coexist while it is checked or rejected. Source payloads,
/// traversal state and output guards have independent host-owned admissions.
///
/// A polled pending pull owns the entire source and route. Cancellation, error,
/// close or drop releases them without draining; subsequent pulls are inert.
/// Earlier occurrences do not prove success: the blocking owner requires EOF.
pub struct AsyncGraphWalkCursor<S: AsyncGraphWalkSource, F> {
    source: Option<S>,
    frame: Option<Frame<S::RootRecord, S::Record, S::TraversalGuard>>,
    shortest: Option<shortest::Breadth<S::RootRecord, S::Record, S::TraversalGuard>>,
    all_shortest: Option<shortest::AllBreadth<S::RootRecord, S::Record, S::TraversalGuard>>,
    plan: AsyncGraphWalkPlan,
    meter: Meter<F>,
    seq: CommitSeq,
    last_root: Option<VId>,
    state: EdgeScanState,
}

impl<S: AsyncGraphWalkSource, F> AsyncGraphWalkCursor<S, F> {
    pub fn new(source: S, plan: AsyncGraphWalkPlan, policy: GqlQueryPolicy, checkpoint: F) -> Self {
        Self {
            seq: source.snapshot_seq(),
            source: Some(source),
            frame: None,
            shortest: None,
            all_shortest: None,
            plan,
            meter: Meter {
                checkpoint,
                policy,
                rows: GqlExecutionStats {
                    snapshot_records: 0,
                    result_rows: 0,
                },
                evaluator: GlaExecutionStats::default(),
            },
            last_root: None,
            state: EdgeScanState::Open,
        }
    }
    pub fn snapshot_seq(&self) -> CommitSeq {
        self.seq
    }
    pub fn state(&self) -> EdgeScanState {
        self.state
    }
    pub fn row_stats(&self) -> GqlExecutionStats {
        self.meter.rows
    }
    pub fn evaluator_stats(&self) -> GlaExecutionStats {
        self.meter.evaluator
    }
    pub fn close(&mut self) {
        if self.state == EdgeScanState::Open {
            self.state = EdgeScanState::Closed;
        }
        self.frame = None;
        self.shortest = None;
        self.all_shortest = None;
        self.source = None;
    }

    pub async fn next<C>(
        &mut self,
    ) -> Option<ScanResult<AsyncGraphWalkOutput<S::OutputGuard>, S::Error, C>>
    where
        F: FnMut() -> Result<(), C> + Send,
        C: Send,
    {
        if self.state != EdgeScanState::Open {
            return None;
        }
        self.state = EdgeScanState::Failed;
        let mut source = self.source.take().expect("open cursor owns source");
        let mut frame = self.frame.take();
        let mut shortest = self.shortest.take();
        let mut all_shortest = self.all_shortest.take();
        let result = match self.plan.search {
            GraphWalkSearch::AnyShortest => self.advance_shortest(&mut source, &mut shortest).await,
            GraphWalkSearch::AllShortest => {
                self.advance_all_shortest(&mut source, &mut all_shortest)
                    .await
            }
            _ => self.advance::<true, C>(&mut source, &mut frame).await,
        };
        match result {
            Ok(Some(output)) => {
                self.source = Some(source);
                self.frame = frame;
                self.shortest = shortest;
                self.all_shortest = all_shortest;
                self.state = EdgeScanState::Open;
                Some(Ok(output))
            }
            Ok(None) => {
                self.state = EdgeScanState::Exhausted;
                None
            }
            Err(error) => Some(Err(error)),
        }
    }

    async fn advance<const EMIT: bool, C>(
        &mut self,
        source: &mut S,
        frame: &mut Option<Frame<S::RootRecord, S::Record, S::TraversalGuard>>,
    ) -> ScanResult<Option<AsyncGraphWalkOutput<S::OutputGuard>>, S::Error, C>
    where
        F: FnMut() -> Result<(), C> + Send,
        C: Send,
    {
        let meter = &mut self.meter;
        loop {
            meter.event(GlaExecutionEvent::Work)?;
            if frame.is_none() {
                let mut admitted = None;
                let candidate = flatten(
                    source
                        .next_root_candidate(&mut |event| {
                            admit_root(meter, &mut self.last_root, &mut admitted, event)
                        })
                        .await,
                )?;
                if candidate.as_ref().map(|row| row.vid) != admitted {
                    return Err(GqlQueryError::Source(
                        EdgeScanError::InvalidCandidateAdmission,
                    ));
                }
                let Some(candidate) = candidate else {
                    return Ok(None);
                };
                let Some(root) = candidate.record else {
                    continue;
                };
                let start = candidate.vid;
                let local = FrameSource::<_, S::Record, S::Error> {
                    root: &root,
                    start,
                    records: &[],
                    steps: &[],
                    seq: self.seq,
                    error: core::marker::PhantomData,
                };
                let mut keep = true;
                for op in self.plan.prefix.iter() {
                    let mut control = |event| {
                        meter.event(event)?;
                        source
                            .root_evaluation_event(&root, event)
                            .map_err(|error| GqlQueryError::Source(EdgeScanError::Source(error)))
                    };
                    control(GlaExecutionEvent::Work)?;
                    if !join::accepts(op, &[Some(start)], &[], &local, &mut control)? {
                        keep = false;
                        break;
                    }
                }
                if !keep || self.plan.bounds.minimum() > self.plan.bounds.maximum() {
                    continue;
                }
                let hops = if self.plan.bounds.is_bounded() {
                    self.plan.maximum_hops()
                } else {
                    0
                };
                let guard =
                    flatten(source.reserve_traversal(hops + 1, &mut |event| meter.event(event)))?;
                // Bounded paths pre-admit their complete vector backing.
                // Open-ended paths start with only the root position and
                // replace these vectors under admission as depths are reached.
                for _ in 0..hops * 4 + 1 {
                    meter.event(GlaExecutionEvent::ScratchEntry)?;
                }
                let mut positions = Vec::with_capacity(hops + 1);
                positions.push(Position {
                    vertex: start,
                    after: None,
                    offered: false,
                });
                *frame = Some(Frame {
                    root,
                    start,
                    hop_capacity: hops,
                    records: Vec::with_capacity(hops),
                    steps: Vec::with_capacity(hops),
                    positions,
                    _guard: guard,
                });
            }
            let active = frame.as_mut().expect("admitted root");
            let depth = active.steps.len();
            let position = active.positions.last_mut().expect("active route");
            let endpoint = position.vertex;
            if !position.offered {
                position.offered = true;
                if depth >= self.plan.bounds.minimum() as usize {
                    let local = FrameSource::<_, _, S::Error> {
                        root: &active.root,
                        start: active.start,
                        records: &active.records,
                        steps: &active.steps,
                        seq: self.seq,
                        error: core::marker::PhantomData,
                    };
                    let ids = [Some(active.start), Some(endpoint)];
                    let mut paths = Vec::new();
                    let mut keep = true;
                    {
                        let mut control = |event| observe(source, active, meter, event);
                        for op in self.plan.suffix.iter() {
                            control(GlaExecutionEvent::Work)?;
                            match op {
                                GlaOperator::CapturePath { .. } => {
                                    control(GlaExecutionEvent::ScratchEntry)?;
                                    for _ in &active.steps {
                                        control(GlaExecutionEvent::ScratchEntry)?;
                                        control(GlaExecutionEvent::ScratchEntry)?;
                                    }
                                    let mut steps = Vec::with_capacity(active.steps.len());
                                    steps.extend_from_slice(&active.steps);
                                    paths.push(Some(GraphPath::new(
                                        active.start,
                                        steps.into_boxed_slice(),
                                    )));
                                }
                                // The single atom's EId law participates in
                                // traversal, just as native identified expansion.
                                GlaOperator::DifferentEdges { .. } => {}
                                GlaOperator::SelectPathLength {
                                    capture,
                                    comparison,
                                    value,
                                } => {
                                    if !paths[*capture as usize].as_ref().is_some_and(|path| {
                                        comparison.accepts(path.len() as i64, *value)
                                    }) {
                                        keep = false;
                                        break;
                                    }
                                }
                                GlaOperator::SelectPathNull {
                                    capture, is_null, ..
                                } => {
                                    if paths[*capture as usize].is_none() != *is_null {
                                        keep = false;
                                        break;
                                    }
                                }
                                op => {
                                    if !join::accepts(op, &ids, &paths, &local, &mut control)? {
                                        keep = false;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    if keep {
                        let count = if EMIT {
                            Some(meter.increment(
                                GqlBudgetDimension::ResultRows,
                                meter.rows.result_rows,
                            )?)
                        } else {
                            None
                        };
                        let guard = flatten(source.reserve_walk_output(
                            &active.root,
                            &active.records,
                            self.plan.columns,
                            &mut |event| meter.event(event),
                        ))?;
                        let row = join::project(
                            &self.plan.projection,
                            &ids,
                            &paths,
                            &local,
                            &mut |event| observe(source, active, meter, event),
                        )?;
                        if let Some(count) = count {
                            meter.event(GlaExecutionEvent::ResultRow)?;
                            meter.rows.result_rows = count;
                        } else {
                            // A computed consumer evaluates this private row
                            // before spending the final ResultRows budget.
                            meter.event(GlaExecutionEvent::Work)?;
                        }
                        return Ok(Some(AsyncGraphWalkOutput { row, guard }));
                    }
                    // A rejected endpoint may still lead to an accepted
                    // longer path. Do not pop or prune this route here.
                }
            }
            if (self.plan.bounds.is_bounded() && depth == self.plan.maximum_hops())
                || (self.plan.search == GraphWalkSearch::Simple
                    && depth > 0
                    && endpoint == active.start)
            {
                active.pop();
                if active.positions.is_empty() {
                    *frame = None;
                }
                continue;
            }
            let mut after = active.positions.last().expect("active route").after;
            let mut admitted = None;
            let next = source
                .next_incident_candidate(
                    endpoint,
                    self.plan.relation,
                    self.plan.direction,
                    after,
                    &mut |event| admit_edge(meter, &mut after, &mut admitted, event),
                )
                .await;
            let candidate = match next {
                Ok(candidate) => candidate,
                Err(EdgeExpansionSourceError::Read(error)) => flatten(Err(error))?,
                Err(EdgeExpansionSourceError::Unavailable) => {
                    return Err(GqlQueryError::Source(EdgeScanError::ExpansionUnavailable));
                }
            };
            if candidate.as_ref().map(|row| row.eid) != admitted {
                return Err(GqlQueryError::Source(
                    EdgeScanError::InvalidCandidateAdmission,
                ));
            }
            active.positions.last_mut().expect("active route").after = after;
            let Some(candidate) = candidate else {
                active.pop();
                if active.positions.is_empty() {
                    *frame = None;
                }
                continue;
            };
            let Some(record) = candidate.record else {
                continue;
            };
            let Some(target) = accepted_target(&self.plan, source, &record, endpoint, meter)?
            else {
                continue;
            };
            let mut keep = true;
            if self.plan.different_edges || self.plan.search == GraphWalkSearch::Trail {
                for &(eid, _) in &active.steps {
                    meter.event(GlaExecutionEvent::Work)?;
                    if eid == candidate.eid {
                        keep = false;
                        break;
                    }
                }
            }
            if keep
                && matches!(
                    self.plan.search,
                    GraphWalkSearch::Acyclic | GraphWalkSearch::Simple
                )
            {
                for prior in &active.positions {
                    meter.event(GlaExecutionEvent::Work)?;
                    if prior.vertex == target {
                        keep =
                            self.plan.search == GraphWalkSearch::Simple && target == active.start;
                        break;
                    }
                }
            }
            if !keep {
                continue;
            }
            if active.steps.len() == active.hop_capacity {
                grow_frame(source, active, meter)?;
            }
            for _ in 0..3 {
                meter.event(GlaExecutionEvent::ScratchEntry)?;
            }
            active.steps.push((candidate.eid, target));
            active.records.push(record);
            active.positions.push(Position {
                vertex: target,
                after: None,
                offered: false,
            });
        }
    }
}

// Both depth-first occurrences and breadth-first shortest prefixes use the
// same admitted candidate semantics. Endpoint predicates are deliberately not
// part of this seam: a rejected result remains a valid transit vertex.
fn accepted_target<S: AsyncGraphWalkSource, F: FnMut() -> Result<(), C>, C>(
    plan: &AsyncGraphWalkPlan,
    source: &S,
    record: &S::Record,
    endpoint: VId,
    meter: &mut Meter<F>,
) -> ScanResult<Option<VId>, S::Error, C> {
    meter.event(GlaExecutionEvent::Work)?;
    let edge = record.edge();
    if !plan.relation.matches(edge.relation) {
        return Ok(None);
    }
    let target = match plan.direction {
        GlaDirection::Forward if edge.source == endpoint => edge.target,
        GlaDirection::Reverse if edge.target == endpoint => edge.source,
        GlaDirection::Undirected if edge.source == endpoint => edge.target,
        GlaDirection::Undirected if edge.target == endpoint => edge.source,
        _ => return Ok(None),
    };
    for vertex in [endpoint, target] {
        meter.event(GlaExecutionEvent::Work)?;
        if record.vertex(vertex).is_none() {
            return Err(GqlQueryError::Source(EdgeScanError::DanglingEndpoint));
        }
    }
    // Continuation already advanced before this scalar per-hop filter. A
    // rejected edge cannot be retried and never becomes a retained prefix.
    for predicate in plan.edge_predicates.iter() {
        let mut control = |event| {
            meter.event(event)?;
            source
                .evaluation_event(record, event)
                .map_err(|error| GqlQueryError::Source(EdgeScanError::Source(error)))
        };
        control(GlaExecutionEvent::Work)?;
        let actual = seek(
            edge.properties,
            &predicate.key,
            |entry| entry.0,
            &mut control,
        )?
        .map(|(_, value)| value);
        if let Some(actual) = actual {
            crate::algebra_exec::charge_stored_payload(actual, &mut control)?;
        }
        crate::algebra_exec::charge_stored_payload(&predicate.value, &mut control)?;
        if !IntegerComparison::Equal.accepts_property_pair(
            actual,
            Some(&predicate.value),
            &mut control,
        )? {
            return Ok(None);
        }
    }
    Ok(Some(target))
}

fn observe<S: AsyncGraphWalkSource, F: FnMut() -> Result<(), C>, C>(
    source: &S,
    frame: &Frame<S::RootRecord, S::Record, S::TraversalGuard>,
    meter: &mut Meter<F>,
    event: GlaExecutionEvent,
) -> ScanResult<(), S::Error, C> {
    meter.event(event)?;
    let result = match frame.records.last() {
        Some(record) => source.evaluation_event(record, event),
        None => source.root_evaluation_event(&frame.root, event),
    };
    result.map_err(|error| GqlQueryError::Source(EdgeScanError::Source(error)))
}

fn admit_root<F: FnMut() -> Result<(), C>, E, C>(
    meter: &mut Meter<F>,
    after: &mut Option<VId>,
    admitted: &mut Option<VId>,
    event: AsyncVertexScanEvent,
) -> ScanResult<(), E, C> {
    match event {
        AsyncVertexScanEvent::Work => meter.event(GlaExecutionEvent::Work),
        AsyncVertexScanEvent::ScratchEntry => meter.event(GlaExecutionEvent::ScratchEntry),
        AsyncVertexScanEvent::Candidate(vid) => {
            meter.event(GlaExecutionEvent::Work)?;
            if admitted.is_some() {
                return Err(GqlQueryError::Source(
                    EdgeScanError::InvalidCandidateAdmission,
                ));
            }
            if after.is_some_and(|prior| vid <= prior) {
                return Err(GqlQueryError::Source(EdgeScanError::NonIncreasingIdentity));
            }
            meter.rows.snapshot_records = meter.increment(
                GqlBudgetDimension::SnapshotRecords,
                meter.rows.snapshot_records,
            )?;
            *after = Some(vid);
            *admitted = Some(vid);
            Ok(())
        }
    }
}

fn admit_edge<F: FnMut() -> Result<(), C>, E, C>(
    meter: &mut Meter<F>,
    after: &mut Option<EId>,
    admitted: &mut Option<EId>,
    event: AsyncEdgeScanEvent,
) -> ScanResult<(), E, C> {
    match event {
        AsyncEdgeScanEvent::Work => meter.event(GlaExecutionEvent::Work),
        AsyncEdgeScanEvent::ScratchEntry => meter.event(GlaExecutionEvent::ScratchEntry),
        AsyncEdgeScanEvent::Candidate(eid) => {
            meter.event(GlaExecutionEvent::Work)?;
            if admitted.is_some() {
                return Err(GqlQueryError::Source(
                    EdgeScanError::InvalidCandidateAdmission,
                ));
            }
            if after.is_some_and(|prior| eid <= prior) {
                return Err(GqlQueryError::Source(EdgeScanError::NonIncreasingIdentity));
            }
            meter.rows.snapshot_records = meter.increment(
                GqlBudgetDimension::SnapshotRecords,
                meter.rows.snapshot_records,
            )?;
            *after = Some(eid);
            *admitted = Some(eid);
            Ok(())
        }
    }
}

struct FrameSource<'a, Root, Record, Error> {
    root: &'a Root,
    start: VId,
    records: &'a [Record],
    steps: &'a [(EId, VId)],
    seq: CommitSeq,
    error: core::marker::PhantomData<Error>,
}
impl<Root: AsyncVertexScanRecord, Record: AsyncEdgeScanRecord, Error> EdgeScanSource
    for FrameSource<'_, Root, Record, Error>
{
    type Error = Error;
    fn snapshot_seq(&self) -> CommitSeq {
        self.seq
    }
    fn next_edge<C>(
        &mut self,
        _: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<EId>, EdgeScanSourceError<Error, C>> {
        unreachable!("active path records are never a graph scan")
    }
    fn edge<'a, C>(
        &'a self,
        eid: EId,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<EdgeScanRow<'a>>, EdgeScanSourceError<Error, C>> {
        for (step, record) in self.steps.iter().zip(self.records) {
            control(GlaExecutionEvent::Work).map_err(EdgeScanSourceError::Control)?;
            if step.0 == eid {
                return Ok(Some(record.edge()));
            }
        }
        Ok(None)
    }
    fn vertex<'a, C>(
        &'a self,
        vid: VId,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<VertexScanRow<'a>>, EdgeScanSourceError<Error, C>> {
        control(GlaExecutionEvent::Work).map_err(EdgeScanSourceError::Control)?;
        if vid == self.start {
            return Ok(Some(self.root.as_row()));
        }
        for record in self.records.iter().rev() {
            control(GlaExecutionEvent::Work).map_err(EdgeScanSourceError::Control)?;
            let edge = record.edge();
            if vid == edge.source || vid == edge.target {
                return Ok(record.vertex(vid));
            }
        }
        Ok(None)
    }
}

impl<S: AsyncGraphWalkSource, F> core::fmt::Debug for AsyncGraphWalkCursor<S, F> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AsyncGraphWalkCursor")
            .field("snapshot", &self.seq)
            .field("state", &self.state)
            .field("rows", &self.meter.rows)
            .field("evaluator", &self.meter.evaluator)
            .field("source_and_plan", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests;
