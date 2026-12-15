//! Awaitable intake for the SAME compiled probe and candidate predicate kernel.
//! Only the active local binding owns records. A first TRUE witness finishes;
//! anti joins complement successful exhaustion, never a source/control error.

use super::super::asynchronous::{admit, check_admission};
use super::*;
use crate::edge_stream::AsyncGraphWalkSource;
use crate::stream::AsyncVertexScanRecord;

/// A loan of the already admitted outer binding. The mutable record loan
/// makes the future Send without requiring its guarded payload to be Sync.
/// Local incidence records remain separately owned by the probe itself.
pub(super) trait Outer<S: AsyncEdgeJoinSource>:
    EdgeScanSource<Error = S::Error> + Send
{
    fn observe(&self, source: &S, event: GlaExecutionEvent) -> Result<(), S::Error>;
}

// One definition-bounded traversal, shared by short-circuit probes, complete
// collections and resumable OPTIONAL output. Records drop before the guard.
struct WitnessState<R, G> {
    ids: Vec<Option<VId>>,
    positions: Vec<Position>,
    records: Vec<Option<R>>,
    walks: BTreeMap<usize, walk::Endpoints>,
    depth: usize,
    resume: bool,
    exhausted: bool,
    _guard: G,
}

struct OptionalFrame<R, G> {
    // Captures drop before the source records and traversal reservations that
    // admitted their payloads, including on a cancelled pending child pull.
    paths: Vec<Option<GraphPath>>,
    witnesses: WitnessState<R, G>,
    found: bool,
    finished: bool,
}

pub(in crate::edge_stream::join) struct OptionalState<R, G> {
    frames: Vec<OptionalFrame<R, G>>,
    outer_paths: Vec<Option<GraphPath>>,
    finished: bool,
    // Fixed frame headers are admitted before allocating the stack. Each
    // witness separately reserves its binding vectors and source payloads.
    _guard: G,
}

impl<R, G> Drop for OptionalState<R, G> {
    fn drop(&mut self) {
        // Descendants may retain copies admitted through an ancestor record.
        // Release the entire dependency stack from its deepest witness first,
        // before any parent source payload or fixed stack charge is refunded.
        while let Some(frame) = self.frames.pop() {
            drop(frame);
        }
    }
}

impl Optional {
    pub(in crate::edge_stream::join) fn start_async<S, F, C>(
        &self,
        bindings: &[Option<VId>],
        outer_paths: Vec<Option<GraphPath>>,
        source: &S,
        meter: &mut Meter<F>,
    ) -> ScanResult<OptionalState<S::Record, S::TraversalGuard>, S::Error, C>
    where
        S: AsyncEdgeJoinSource,
        F: FnMut() -> Result<(), C>,
    {
        debug_assert_eq!(outer_paths.len(), self.outer_captures);
        let guard =
            flatten(source.reserve_traversal(self.stages.len(), &mut |event| meter.event(event)))?;
        for _ in &self.stages {
            meter.event(GlaExecutionEvent::ScratchEntry)?;
        }
        let mut frames = Vec::with_capacity(self.stages.len());
        frames.push(OptionalFrame {
            witnesses: self.stages[0].probe.start_async(bindings, source, meter)?,
            paths: Vec::new(),
            found: false,
            finished: false,
        });
        Ok(OptionalState {
            frames,
            outer_paths,
            finished: false,
            _guard: guard,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::edge_stream::join) async fn next_async<S, F, C, const EMIT: bool>(
        &self,
        state: &mut OptionalState<S::Record, S::TraversalGuard>,
        outer: &Traversal,
        outer_records: &mut [S::Record],
        source: &mut S,
        meter: &mut Meter<F>,
        seq: CommitSeq,
        columns: usize,
    ) -> ScanResult<
        Option<super::super::asynchronous::AsyncEdgeJoinOutput<S::OutputGuard>>,
        S::Error,
        C,
    >
    where
        S: AsyncEdgeJoinSource,
        F: FnMut() -> Result<(), C> + Send,
        C: Send,
    {
        if state.finished {
            return Ok(None);
        }
        loop {
            meter.event(GlaExecutionEvent::Work)?;
            let Some(depth) = state.frames.len().checked_sub(1) else {
                state.finished = true;
                return Ok(None);
            };
            let stage = &self.stages[depth];
            let complete = {
                let (parents, current) = state.frames.split_at_mut(depth);
                let frame = &mut current[0];
                if frame.finished {
                    false
                } else {
                    // Captured payloads die before their source records can be
                    // replaced by a sibling. The fixed vector's storage belongs
                    // to this frame's traversal reservation.
                    frame.paths.clear();
                    let mut loan = OptionalOuter::<S> {
                        frames: parents,
                        records: &mut *outer_records,
                        choices: &outer.choices,
                        seq,
                    };
                    match stage
                        .probe
                        .next_witness_async(&mut frame.witnesses, &mut loan, source, meter)
                        .await?
                    {
                        Some(paths) => {
                            // Success belongs to THIS stage. A later required
                            // MATCH may reject every suffix without causing
                            // this successful optional to invent a NULL row.
                            frame.found = true;
                            frame.paths = paths;
                            true
                        }
                        None => {
                            frame.finished = true;
                            if stage.nullable && !frame.found {
                                // Only complete successful exhaustion proves
                                // absence. Preserve every prior nullable frame,
                                // then extend this stage's slots exactly once.
                                debug_assert_eq!(
                                    frame.witnesses.ids.len(),
                                    stage.probe.outer_width
                                );
                                for _ in &stage.probe.steps {
                                    meter.event(GlaExecutionEvent::Work)?;
                                    frame.witnesses.ids.push(None);
                                }
                                for _ in 0..stage.captures {
                                    meter.event(GlaExecutionEvent::ScratchEntry)?;
                                }
                                frame.paths.resize_with(stage.captures, || None);
                                true
                            } else {
                                false
                            }
                        }
                    }
                }
            };
            if !complete {
                state.frames.pop();
                continue;
            }
            if depth + 1 < self.stages.len() {
                let parent = state.frames.last().expect("completed scope");
                let witnesses = self.stages[depth + 1].probe.start_async(
                    &parent.witnesses.ids,
                    source,
                    meter,
                )?;
                state.frames.push(OptionalFrame {
                    witnesses,
                    paths: Vec::new(),
                    found: false,
                    finished: false,
                });
                continue;
            }
            let count = if EMIT {
                Some(meter.increment(GqlBudgetDimension::ResultRows, meter.rows.result_rows)?)
            } else {
                None
            };
            // Every admitted record in the active scope stack remains alive
            // until the complete final row has its own output reservation.
            let mut guard =
                flatten(source.reserve_join_output(&[], columns, &mut |event| meter.event(event)))?;
            let mut control = |event| {
                meter.event(event)?;
                source
                    .join_output_event(&mut guard, event)
                    .map_err(|error| GqlQueryError::Source(EdgeScanError::Source(error)))
            };
            control(GlaExecutionEvent::ScratchEntry)?;
            for _ in 0..self.captures {
                control(GlaExecutionEvent::ScratchEntry)?;
            }
            let mut paths = Vec::with_capacity(self.captures);
            for path in state
                .outer_paths
                .iter()
                .chain(state.frames.iter().flat_map(|frame| frame.paths.iter()))
            {
                control(GlaExecutionEvent::Work)?;
                if let Some(path) = path {
                    for _ in path.steps() {
                        control(GlaExecutionEvent::ScratchEntry)?;
                        control(GlaExecutionEvent::ScratchEntry)?;
                    }
                }
                paths.push(path.clone());
            }
            debug_assert_eq!(paths.len(), self.captures);
            let loan = OptionalOuter::<S> {
                frames: &mut state.frames,
                records: &mut *outer_records,
                choices: &outer.choices,
                seq,
            };
            let bindings = &loan.frames.last().expect("completed scope").witnesses.ids;
            let row =
                project_collected(&self.projection, bindings, &paths, &[], &loan, &mut control)?;
            if let Some(count) = count {
                meter.event(GlaExecutionEvent::ResultRow)?;
                meter.rows.result_rows = count;
            } else {
                meter.event(GlaExecutionEvent::Work)?;
            }
            return Ok(Some(super::super::asynchronous::AsyncEdgeJoinOutput {
                row,
                guard,
            }));
        }
    }
}

impl Probe {
    pub(in crate::edge_stream::join) async fn accepts_async<S, F, C>(
        &self,
        outer: &Traversal,
        outer_records: &mut [S::Record],
        source: &mut S,
        meter: &mut Meter<F>,
        seq: CommitSeq,
    ) -> ScanResult<bool, S::Error, C>
    where
        S: AsyncEdgeJoinSource,
        F: FnMut() -> Result<(), C> + Send,
        C: Send,
    {
        let frame = EdgeOuter::<S> {
            records: outer_records,
            choices: &outer.choices,
            seq,
        };
        self.accepts_async_outer(&outer.bindings, frame, source, meter)
            .await
    }

    pub(crate) async fn accepts_vertex_async<S, F, C>(
        &self,
        vid: VId,
        root: &mut S::RootRecord,
        source: &mut S,
        meter: &mut Meter<F>,
        seq: CommitSeq,
    ) -> ScanResult<bool, S::Error, C>
    where
        S: AsyncGraphWalkSource,
        F: FnMut() -> Result<(), C> + Send,
        C: Send,
    {
        let frame = VertexOuter::<S> { vid, root, seq };
        self.accepts_async_outer(&[Some(vid)], frame, source, meter)
            .await
    }

    async fn accepts_async_outer<S, O, F, C>(
        &self,
        bindings: &[Option<VId>],
        mut outer: O,
        source: &mut S,
        meter: &mut Meter<F>,
    ) -> ScanResult<bool, S::Error, C>
    where
        S: AsyncEdgeJoinSource,
        O: Outer<S>,
        F: FnMut() -> Result<(), C> + Send,
        C: Send,
    {
        let found = self
            .visit_witnesses_async(bindings, &mut outer, source, meter, &mut |_, _, _, _, _| {
                Ok(true)
            })
            .await?;
        Ok(found != self.anti)
    }

    // One awaitable witness driver serves both existential short-circuiting
    // and collection exhaustion. The visitor runs while the chosen records
    // and native captures are still alive; it never performs source intake.
    async fn visit_witnesses_async<S, O, F, C, Visit>(
        &self,
        bindings: &[Option<VId>],
        outer: &mut O,
        source: &mut S,
        meter: &mut Meter<F>,
        visit: &mut Visit,
    ) -> ScanResult<bool, S::Error, C>
    where
        S: AsyncEdgeJoinSource,
        O: Outer<S>,
        F: FnMut() -> Result<(), C> + Send,
        C: Send,
        Visit: FnMut(
                &[Option<VId>],
                &[Option<GraphPath>],
                &S,
                &O,
                &mut Meter<F>,
            ) -> ScanResult<bool, S::Error, C>
            + Send,
    {
        let mut state = self.start_async(bindings, source, meter)?;
        while let Some(paths) = self
            .next_witness_async(&mut state, outer, source, meter)
            .await?
        {
            if visit(&state.ids, &paths, source, outer, meter)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn start_async<S, F, C>(
        &self,
        bindings: &[Option<VId>],
        source: &S,
        meter: &mut Meter<F>,
    ) -> ScanResult<WitnessState<S::Record, S::TraversalGuard>, S::Error, C>
    where
        S: AsyncEdgeJoinSource,
        F: FnMut() -> Result<(), C>,
    {
        debug_assert_eq!(bindings.len(), self.outer_width);
        // Admission precedes vectors and payloads. This guard covers fixed
        // slots; every awaited record brings its own source payload guard.
        // Declare the guard first so local records/vectors drop before refund.
        let guard = flatten(
            source.reserve_traversal(self.outer_width + self.steps.len() - 1, &mut |event| {
                meter.event(event)
            }),
        )?;
        for _ in 0..self.outer_width + 4 * self.steps.len() {
            meter.event(GlaExecutionEvent::ScratchEntry)?;
        }
        let mut ids = Vec::with_capacity(self.outer_width + self.steps.len());
        for id in bindings {
            meter.event(GlaExecutionEvent::Work)?;
            ids.push(*id);
        }
        let positions: Vec<_> = self
            .steps
            .iter()
            .map(|step| Position::new(step.binding))
            .collect();
        let records: Vec<Option<S::Record>> = (0..self.steps.len()).map(|_| None).collect();
        Ok(WitnessState {
            ids,
            positions,
            records,
            walks: BTreeMap::new(),
            depth: 0,
            resume: false,
            exhausted: false,
            _guard: guard,
        })
    }

    async fn next_witness_async<S, O, F, C>(
        &self,
        state: &mut WitnessState<S::Record, S::TraversalGuard>,
        outer: &mut O,
        source: &mut S,
        meter: &mut Meter<F>,
    ) -> ScanResult<Option<Vec<Option<GraphPath>>>, S::Error, C>
    where
        S: AsyncEdgeJoinSource,
        O: Outer<S>,
        F: FnMut() -> Result<(), C> + Send,
        C: Send,
    {
        if state.exhausted {
            return Ok(None);
        }
        if state.resume {
            state.depth -= 1;
            state.ids.pop();
            state.resume = false;
        }
        let WitnessState {
            ids,
            positions,
            records,
            walks,
            depth,
            resume,
            exhausted,
            ..
        } = state;
        loop {
            meter.event(GlaExecutionEvent::Work)?;
            // Retrying this binding drops its previous candidate, not any
            // accepted ancestor. Never keep a sibling's fields through descent.
            records[*depth] = None;
            let step = &self.steps[*depth];
            let candidate = match step.binding {
                Binding::Copy {
                    source: from,
                    nullable,
                } => {
                    if matches!(positions[*depth], Position::Copy(true)) {
                        None
                    } else {
                        positions[*depth] = Position::Copy(true);
                        let value = ids[from];
                        if value.is_none() && !nullable {
                            None
                        } else {
                            Some(value)
                        }
                    }
                }
                Binding::Expand(expansion) => {
                    if let Some(from) = ids[expansion.source] {
                        let Position::Edge(mut after) = positions[*depth] else {
                            unreachable!("compiled fixed expansion position");
                        };
                        let mut admitted = None;
                        let result = source
                            .next_incident_candidate(
                                from,
                                expansion.relation,
                                expansion.direction,
                                after,
                                &mut |event| admit(meter, &mut after, &mut admitted, event),
                            )
                            .await;
                        let candidate = match result {
                            Ok(candidate) => candidate,
                            Err(EdgeExpansionSourceError::Read(error)) => flatten(Err(error))?,
                            Err(EdgeExpansionSourceError::Unavailable) => {
                                return Err(GqlQueryError::Source(
                                    EdgeScanError::ExpansionUnavailable,
                                ));
                            }
                        };
                        check_admission(&candidate, admitted)?;
                        positions[*depth] = Position::Edge(after);
                        if let Some(candidate) = candidate {
                            // Invisible identities still advance and consume
                            // candidate admission. They are not NULL witnesses.
                            let Some(record) = candidate.record else {
                                continue;
                            };
                            meter.event(GlaExecutionEvent::Work)?;
                            let edge = record.edge();
                            if !expansion.relation.matches(edge.relation) {
                                continue;
                            }
                            let to = match expansion.direction {
                                GlaDirection::Forward if edge.source == from => edge.target,
                                GlaDirection::Reverse if edge.target == from => edge.source,
                                GlaDirection::Undirected if edge.source == from => edge.target,
                                GlaDirection::Undirected if edge.target == from => edge.source,
                                _ => continue,
                            };
                            for vid in [from, to] {
                                meter.event(GlaExecutionEvent::Work)?;
                                if record.vertex(vid).is_none() {
                                    return Err(GqlQueryError::Source(
                                        EdgeScanError::DanglingEndpoint,
                                    ));
                                }
                            }
                            records[*depth] = Some(record);
                            Some(Some(to))
                        } else {
                            None
                        }
                    } else {
                        None // A NULL capture cannot seed a positive edge match.
                    }
                }
                Binding::Walk {
                    expansion,
                    bounds,
                    search,
                } => match ids[expansion.source] {
                    None => None, // An identity path cannot manufacture a NULL seed.
                    Some(from) => {
                        if let std::collections::btree_map::Entry::Vacant(slot) =
                            walks.entry(*depth)
                        {
                            // Validate even an identity path without opening
                            // an index. Existing local/outer records are the
                            // only authority for this correlated seed.
                            {
                                let loan = Records {
                                    outer: &*outer,
                                    records,
                                    positions,
                                };
                                vertex(&loan, from, &mut |event| meter.event(event))?;
                            }
                            let walk = walk::Endpoints::from_admitted_start(
                                from,
                                bounds,
                                search,
                                &mut |event| walk::async_event(source, &*outer, meter, event),
                            )?;
                            walk::async_event(
                                source,
                                &*outer,
                                meter,
                                GlaExecutionEvent::ScratchEntry,
                            )?;
                            slot.insert(walk);
                        }
                        let candidate = walks
                            .get_mut(depth)
                            .expect("initialized path support")
                            .next_async(expansion, source, meter, outer)
                            .await?;
                        candidate.map(|(vertex, record)| {
                            records[*depth] = record;
                            Some(vertex)
                        })
                    }
                },
                // Physical admission rejects independent scans before source
                // construction; do not reinterpret a missing owner as EOF.
                Binding::Scan => {
                    return Err(GqlQueryError::Source(EdgeScanError::ExpansionUnavailable));
                }
            };
            let Some(candidate) = candidate else {
                walks.remove(depth);
                if *depth == 0 {
                    *exhausted = true;
                    return Ok(None);
                }
                *depth -= 1;
                ids.pop();
                continue;
            };
            ids.push(candidate);
            let passed = {
                let loan = Records {
                    outer: &*outer,
                    records,
                    positions,
                };
                self.test_candidate(
                    &step.predicates,
                    ids,
                    positions,
                    None,
                    &loan,
                    &mut |event| {
                        meter.event(event)?;
                        // Candidate-local temporaries die before backtracking.
                        // Charge the deepest retained local record when possible,
                        // rather than accumulating every sibling's charge on the
                        // outer row. A copy-only prefix still has an outer owner.
                        let observed = match records.iter().rev().flatten().next() {
                            Some(owner) => source.evaluation_event(owner, event),
                            None => outer.observe(source, event),
                        };
                        observed
                            .map_err(|error| GqlQueryError::Source(EdgeScanError::Source(error)))
                    },
                )?
            };
            let Some(paths) = passed else {
                ids.pop();
                continue;
            };
            *depth += 1;
            if *depth == self.steps.len() {
                // The former first-witness loop performed this same checkpoint
                // before returning. A collection resumes only after its complete
                // occurrence has been copied under the outer owner's charge.
                meter.event(GlaExecutionEvent::Work)?;
                *resume = true;
                return Ok(Some(paths));
            } else {
                positions[*depth] = Position::new(self.steps[*depth].binding);
                walks.remove(depth); // Each new local prefix owns fresh history.
            }
        }
    }
}

impl Collection {
    pub(in crate::edge_stream::join) async fn evaluate_async<S, F, C>(
        &self,
        outer: &Traversal,
        outer_records: &mut [S::Record],
        source: &mut S,
        meter: &mut Meter<F>,
        seq: CommitSeq,
    ) -> ScanResult<crate::algebra::GraphValue, S::Error, C>
    where
        S: AsyncEdgeJoinSource,
        F: FnMut() -> Result<(), C> + Send,
        C: Send,
    {
        let frame = EdgeOuter::<S> {
            records: outer_records,
            choices: &outer.choices,
            seq,
        };
        self.evaluate_async_outer(&outer.bindings, frame, source, meter)
            .await
    }

    /// The same complete witness driver under one admitted real vertex. All
    /// retained cells belong to this root until their output copy has its own
    /// reservation; child backtracking cannot refund the accumulated list.
    pub(crate) async fn evaluate_vertex_async<S, F, C>(
        &self,
        vid: VId,
        root: &mut S::RootRecord,
        source: &mut S,
        meter: &mut Meter<F>,
        seq: CommitSeq,
    ) -> ScanResult<crate::algebra::GraphValue, S::Error, C>
    where
        S: AsyncGraphWalkSource,
        F: FnMut() -> Result<(), C> + Send,
        C: Send,
    {
        let frame = VertexOuter::<S> { vid, root, seq };
        self.evaluate_async_outer(&[Some(vid)], frame, source, meter)
            .await
    }

    async fn evaluate_async_outer<S, O, F, C>(
        &self,
        bindings: &[Option<VId>],
        mut outer: O,
        source: &mut S,
        meter: &mut Meter<F>,
    ) -> ScanResult<crate::algebra::GraphValue, S::Error, C>
    where
        S: AsyncEdgeJoinSource,
        O: Outer<S>,
        F: FnMut() -> Result<(), C> + Send,
        C: Send,
    {
        use crate::algebra::GraphValue;
        use crate::algebra_exec::collect_witness_element;

        let mut values = Vec::new();
        let nodes = self.tuple.as_ref().map_or(1, |columns| columns.len() + 1);
        self.probe
            .visit_witnesses_async(
                bindings,
                &mut outer,
                source,
                meter,
                &mut |bindings, paths, source, owner, meter| {
                    // The eager CollectEnd and synchronous collection use the
                    // same value bound and element copier. Retained cells belong
                    // to the outer record, which survives every child backtrack
                    // and await, not to a transient candidate's reservation.
                    if values.len() >= (GraphValue::MAX_LIST_NODES - 1) / nodes {
                        return Err(crate::GraphIntegerError {
                            instruction: 0,
                            kind: crate::GraphIntegerErrorKind::CollectionBounds,
                        }
                        .into());
                    }
                    let mut control = |event| {
                        meter.event(event)?;
                        owner
                            .observe(source, event)
                            .map_err(|error| GqlQueryError::Source(EdgeScanError::Source(error)))
                    };
                    control(GlaExecutionEvent::ScratchEntry)?;
                    let value = if let Some(columns) = &self.tuple {
                        let mut fields = Vec::new();
                        for column in columns {
                            control(GlaExecutionEvent::Work)?;
                            control(GlaExecutionEvent::ScratchEntry)?;
                            fields.push(collect_witness_element(
                                Some(column),
                                bindings,
                                paths,
                                &mut control,
                            )?);
                        }
                        GraphValue::List(fields.into_boxed_slice())
                    } else {
                        collect_witness_element(self.value.as_ref(), bindings, paths, &mut control)?
                    };
                    values.push(value);
                    Ok(false)
                },
            )
            .await?;
        meter.event(GlaExecutionEvent::ScratchEntry)?;
        outer
            .observe(source, GlaExecutionEvent::ScratchEntry)
            .map_err(|error| GqlQueryError::Source(EdgeScanError::Source(error)))?;
        Ok(GraphValue::List(values.into_boxed_slice()))
    }
}

// Loan only records already admitted by the real async source, at one cut.
// It performs no I/O and has no incidence/index implementation. This is the
// probe analogue of FrameSource, not a second graph snapshot or evaluator.
struct Records<'a, O, R> {
    outer: &'a O,
    records: &'a [Option<R>],
    positions: &'a [Position],
}
impl<O: EdgeScanSource, R: AsyncEdgeScanRecord> EdgeScanSource for Records<'_, O, R> {
    type Error = O::Error;
    fn snapshot_seq(&self) -> CommitSeq {
        self.outer.snapshot_seq()
    }
    fn next_edge<C>(
        &mut self,
        _control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<EId>, EdgeScanSourceError<Self::Error, C>> {
        unreachable!("admitted probe records are not a graph source")
    }
    fn edge<'a, C>(
        &'a self,
        eid: EId,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<EdgeScanRow<'a>>, EdgeScanSourceError<Self::Error, C>> {
        for (position, record) in self.positions.iter().zip(self.records) {
            control(GlaExecutionEvent::Work).map_err(EdgeScanSourceError::Control)?;
            if matches!(position, Position::Edge(Some(current)) if *current == eid)
                && let Some(record) = record
            {
                return Ok(Some(record.edge()));
            }
        }
        self.outer.edge(eid, control)
    }
    fn vertex<'a, C>(
        &'a self,
        vid: VId,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<VertexScanRow<'a>>, EdgeScanSourceError<Self::Error, C>> {
        for record in self.records {
            control(GlaExecutionEvent::Work).map_err(EdgeScanSourceError::Control)?;
            if let Some(record) = record {
                let edge = record.edge();
                if vid == edge.source || vid == edge.target {
                    return Ok(record.vertex(vid));
                }
            }
        }
        self.outer.vertex(vid, control)
    }
}

// The visible records of earlier completed scopes, borrowed across a child's
// await. A mutable loan keeps the future Send without requiring guarded source
// payloads to be Sync. This view never scans or loads another graph record.
struct OptionalOuter<'a, S: AsyncEdgeJoinSource> {
    frames: &'a mut [OptionalFrame<S::Record, S::TraversalGuard>],
    records: &'a mut [S::Record],
    choices: &'a [Choice],
    seq: CommitSeq,
}

impl<S: AsyncEdgeJoinSource> Outer<S> for OptionalOuter<'_, S> {
    fn observe(&self, source: &S, event: GlaExecutionEvent) -> Result<(), S::Error> {
        let record = self
            .frames
            .iter()
            .rev()
            .flat_map(|frame| frame.witnesses.records.iter().rev())
            .flatten()
            .next()
            .unwrap_or_else(|| self.records.last().expect("outer record"));
        source.evaluation_event(record, event)
    }
}

impl<S: AsyncEdgeJoinSource> EdgeScanSource for OptionalOuter<'_, S> {
    type Error = S::Error;

    fn snapshot_seq(&self) -> CommitSeq {
        self.seq
    }

    fn next_edge<C>(
        &mut self,
        _control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<EId>, EdgeScanSourceError<Self::Error, C>> {
        unreachable!("completed nullable scopes are not a graph source")
    }

    fn edge<'a, C>(
        &'a self,
        eid: EId,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<EdgeScanRow<'a>>, EdgeScanSourceError<Self::Error, C>> {
        for frame in self.frames.iter().rev() {
            for (position, record) in frame
                .witnesses
                .positions
                .iter()
                .zip(&frame.witnesses.records)
            {
                control(GlaExecutionEvent::Work).map_err(EdgeScanSourceError::Control)?;
                if matches!(position, Position::Edge(Some(current)) if *current == eid)
                    && let Some(record) = record
                {
                    return Ok(Some(record.edge()));
                }
            }
        }
        for (choice, record) in self.choices.iter().zip(self.records.iter()) {
            control(GlaExecutionEvent::Work).map_err(EdgeScanSourceError::Control)?;
            if choice.eid == eid {
                return Ok(Some(record.edge()));
            }
        }
        Ok(None)
    }

    fn vertex<'a, C>(
        &'a self,
        vid: VId,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<VertexScanRow<'a>>, EdgeScanSourceError<Self::Error, C>> {
        for frame in self.frames.iter().rev() {
            for record in &frame.witnesses.records {
                control(GlaExecutionEvent::Work).map_err(EdgeScanSourceError::Control)?;
                if let Some(record) = record {
                    let edge = record.edge();
                    if vid == edge.source || vid == edge.target {
                        return Ok(record.vertex(vid));
                    }
                }
            }
        }
        for record in self.records.iter() {
            control(GlaExecutionEvent::Work).map_err(EdgeScanSourceError::Control)?;
            let edge = record.edge();
            if vid == edge.source || vid == edge.target {
                return Ok(record.vertex(vid));
            }
        }
        Ok(None)
    }
}

struct EdgeOuter<'a, S: AsyncEdgeJoinSource> {
    records: &'a mut [S::Record],
    choices: &'a [Choice],
    seq: CommitSeq,
}

impl<S: AsyncEdgeJoinSource> Outer<S> for EdgeOuter<'_, S> {
    fn observe(&self, source: &S, event: GlaExecutionEvent) -> Result<(), S::Error> {
        source.evaluation_event(self.records.last().expect("outer record"), event)
    }
}

impl<S: AsyncEdgeJoinSource> EdgeScanSource for EdgeOuter<'_, S> {
    type Error = S::Error;

    fn snapshot_seq(&self) -> CommitSeq {
        self.seq
    }

    fn next_edge<C>(
        &mut self,
        _control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<EId>, EdgeScanSourceError<Self::Error, C>> {
        unreachable!("an outer binding is never a graph scan")
    }

    fn edge<'a, C>(
        &'a self,
        eid: EId,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<EdgeScanRow<'a>>, EdgeScanSourceError<Self::Error, C>> {
        for (choice, record) in self.choices.iter().zip(self.records.iter()) {
            control(GlaExecutionEvent::Work).map_err(EdgeScanSourceError::Control)?;
            if choice.eid == eid {
                return Ok(Some(record.edge()));
            }
        }
        Ok(None)
    }

    fn vertex<'a, C>(
        &'a self,
        vid: VId,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<VertexScanRow<'a>>, EdgeScanSourceError<Self::Error, C>> {
        for record in self.records.iter() {
            control(GlaExecutionEvent::Work).map_err(EdgeScanSourceError::Control)?;
            let edge = record.edge();
            if vid == edge.source || vid == edge.target {
                return Ok(record.vertex(vid));
            }
        }
        Ok(None)
    }
}

struct VertexOuter<'a, S: AsyncGraphWalkSource> {
    vid: VId,
    root: &'a mut S::RootRecord,
    seq: CommitSeq,
}

impl<S: AsyncGraphWalkSource> Outer<S> for VertexOuter<'_, S> {
    fn observe(&self, source: &S, event: GlaExecutionEvent) -> Result<(), S::Error> {
        source.root_evaluation_event(self.root, event)
    }
}

impl<S: AsyncGraphWalkSource> EdgeScanSource for VertexOuter<'_, S> {
    type Error = S::Error;

    fn snapshot_seq(&self) -> CommitSeq {
        self.seq
    }

    fn next_edge<C>(
        &mut self,
        _control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<EId>, EdgeScanSourceError<Self::Error, C>> {
        unreachable!("an outer vertex is never a graph scan")
    }

    fn edge<'a, C>(
        &'a self,
        _eid: EId,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<EdgeScanRow<'a>>, EdgeScanSourceError<Self::Error, C>> {
        control(GlaExecutionEvent::Work).map_err(EdgeScanSourceError::Control)?;
        Ok(None)
    }

    fn vertex<'a, C>(
        &'a self,
        vid: VId,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<VertexScanRow<'a>>, EdgeScanSourceError<Self::Error, C>> {
        control(GlaExecutionEvent::Work).map_err(EdgeScanSourceError::Control)?;
        Ok((vid == self.vid).then(|| self.root.as_row()))
    }
}

#[cfg(test)]
mod tests;
