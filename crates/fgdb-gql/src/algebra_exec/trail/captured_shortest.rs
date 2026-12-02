//! Lazy layered path capture over the executor's sorted identified index.
//!
//! Reachability is shared by (depth, vertex), not by path occurrence. Once an
//! output layer is selected, backward viability removes dead prefixes. A
//! depth-first walk of that layered graph then emits the real
//! edge/vertex identities in the same hop-first, lexicographic order as the
//! eager path cursor. Only ALL SHORTEST settles endpoints across depths.
//! ACYCLIC/SIMPLE use WALK reachability as an overapproximation, then check
//! the actual path's membership before descent. Their histories never coalesce.
//! Parallel edges and duplicate occurrences are not merged.
//! DIFFERENT EDGES adds actual EId history and earlier clause segments to
//! descent checks. Restricted shortest searches settle only completed valid
//! histories; shared WALK layers remain an overapproximation of reachability.
//! Counted selectors retain per-endpoint occurrence or distinct-length counts,
//! without collecting an output bag. A group retains every tie at its depth.
//! This is bounded query scratch, not a storage or spill implementation.
//!
//! A single-winner or first-group search without an upper hop bound still ends.
//! Cutting a closed sub-walk out of an admitted walk after its first
//! `minimum` hops leaves a shorter admitted walk to the same endpoint, and a
//! repetition-restricted one stays valid: it uses a subset of the edges. So
//! no shortest walk revisits a vertex after its first `max(minimum, 1)` hops,
//! and none is longer than `max(minimum, 1) + |R| - 1` hops, R being the
//! vertices any layer reaches. That is the implicit upper bound.
//! ALL SHORTEST without DIFFERENT EDGES settles each vertex once, so its
//! layers of unsettled vertices run out before that bound. DIFFERENT EDGES
//! keeps WALK layers and stops at the first layer that settles no new
//! endpoint, which is exact when the minimum is at most one: a shortest valid
//! walk's last-but-one vertex is exactly one hop closer, or else replacing
//! that prefix by its shortest valid walk is shorter. The one exception is a
//! closed walk back to the source over its first edge reversed, so the stop
//! also needs the source settled, or, with no edge of an earlier atom
//! forbidden, a depth past twice the source's eccentricity plus one: any
//! closed trail implies one through a single non-tree edge of a BFS tree.
//!
//! For the first k occurrences or length groups, let n be the number of
//! reachable vertices. A walk of length at least minimum + k*n contains k
//! disjoint blocks of n edges after its minimum-length prefix. Each block
//! visits n+1 vertex positions and contains a nonempty closed subwalk.
//! Deleting these cycles one at a time gives k distinct shorter lengths to
//! the same endpoint, all still at least minimum. Deletions retain a subset
//! of the original identities and preserve TRAIL, ACYCLIC and SIMPLE.
//! Thus neither counted selector can admit an occurrence at that depth.

use super::{EId, GlaExecutionEvent, GraphPath, GraphWalkBounds, VId};
use std::collections::{BTreeMap, BTreeSet};

struct Frame {
    vertex: VId,
    next: usize,
}

struct Selection {
    depth: u32,
    count: u32,
}

pub(super) type CaptureMode = super::GraphWalkSearch;

pub(crate) struct CapturedPathCursor<'a> {
    adjacency: Option<&'a dyn crate::IdentifiedNeighbors>,
    source: VId,
    bounds: GraphWalkBounds,
    mode: CaptureMode,
    depth: u32,
    layers: Vec<BTreeSet<VId>>,
    settled: BTreeMap<VId, Selection>,
    different_edges: Option<Vec<EId>>,
    // Reverse order: viable[k] can reach this output layer in exactly k hops.
    viable: Vec<BTreeSet<VId>>,
    frames: Vec<Frame>,
    steps: Vec<(EId, VId)>,
    started: bool,
    emitted_layer: bool,
    done: bool,
    /// Unbounded shortest and all counted searches track every reachable
    /// vertex. A counted search can end once reachability is closed and every
    /// endpoint has filled its quota (after consuming all current-group ties).
    reached: BTreeSet<VId>,
    reached_closed: bool,
    saturated: usize,
    eccentricity: u32,
    settled_new: bool,
}

impl<'a> CapturedPathCursor<'a> {
    /// The enclosing identified-index builder sorts by (EId, VId) with its
    /// ordinary fallible controls. Borrow that index; do not copy graph rows.
    pub(super) fn new<E>(
        source: VId,
        bounds: GraphWalkBounds,
        mode: CaptureMode,
        adjacency: Option<&'a dyn crate::IdentifiedNeighbors>,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<Self, E> {
        control(GlaExecutionEvent::Work)?;
        control(GlaExecutionEvent::ScratchEntry)?;
        control(GlaExecutionEvent::ScratchEntry)?;
        let mut reached = BTreeSet::new();
        if Self::unbounded_shortest(bounds, mode) || matches!(mode, CaptureMode::Shortest(_)) {
            control(GlaExecutionEvent::ScratchEntry)?;
            reached.insert(source);
        }
        Ok(Self {
            adjacency,
            source,
            bounds,
            mode,
            depth: 0,
            layers: vec![BTreeSet::from([source])],
            settled: BTreeMap::new(),
            different_edges: mode.forbids_repeated_edges().then(Vec::new),
            viable: Vec::new(),
            frames: Vec::new(),
            steps: Vec::new(),
            started: false,
            emitted_layer: false,
            done: false,
            reached,
            reached_closed: false,
            saturated: 0,
            eccentricity: 0,
            settled_new: false,
        })
    }

    fn unbounded_shortest(bounds: GraphWalkBounds, mode: CaptureMode) -> bool {
        !bounds.is_bounded() && mode.is_shortest()
    }

    /// Whether an unbounded DIFFERENT EDGES shortest search that just
    /// finished an output layer can settle no later endpoint (module note).
    fn settled_every_endpoint(&self) -> bool {
        if matches!(self.mode, CaptureMode::Shortest(_)) {
            return self.reached_closed && self.saturated == self.reached.len();
        }
        let Some(forbidden) = &self.different_edges else {
            return false;
        };
        Self::unbounded_shortest(self.bounds, self.mode)
            && self.bounds.minimum() <= 1
            && self.depth >= 1
            && !self.settled_new
            && (self.settled.contains_key(&self.source)
                || (forbidden.is_empty()
                    && u64::from(self.depth) > 2 * u64::from(self.eccentricity) + 1))
    }

    pub(super) fn with_different_edges(mut self, forbidden: Vec<EId>) -> Self {
        self.different_edges = Some(forbidden);
        self
    }

    pub(super) fn next_with_control<E>(
        &mut self,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<Option<GraphPath>, E> {
        let result = self.next_controlled(control);
        if result.is_err() {
            self.finish();
        }
        result
    }

    fn finish(&mut self) {
        self.done = true;
        self.adjacency = None;
        self.layers = Vec::new();
        self.settled.clear();
        self.different_edges = None;
        self.viable = Vec::new();
        self.frames = Vec::new();
        self.steps = Vec::new();
        self.reached = BTreeSet::new();
        self.saturated = 0;
    }

    fn next_controlled<E>(
        &mut self,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<Option<GraphPath>, E> {
        loop {
            if self.done {
                return Ok(None);
            }
            if matches!(self.mode, CaptureMode::Shortest(selection) if !selection.groups())
                && self.settled_every_endpoint()
            {
                // Occurrence quotas may finish in the middle of a large tie
                // group. Groups must still enumerate their remaining ties.
                self.finish();
                return Ok(None);
            }
            if let Some(path) = self.next_path(control)? {
                return Ok(Some(path));
            }
            if self.started {
                // A repetition-restricted path at a later depth would have
                // a valid prefix at this depth. Once an admissible layer is
                // empty, WALK's reachability overapproximation cannot justify
                // searching more layers of impossible histories.
                if self.depth >= self.bounds.minimum()
                    && !self.emitted_layer
                    && (self.different_edges.is_some() || self.mode.forbids_repeated_vertices())
                {
                    self.finish();
                    return Ok(None);
                }
                // Do not build a later layer before the caller has consumed
                // this one. LIMIT/cancellation can stop without that work.
                if self.settled_every_endpoint() || !self.advance_layer(control)? {
                    self.finish();
                    return Ok(None);
                }
            } else {
                self.started = true;
            }
            if self.depth >= self.bounds.minimum() {
                self.emitted_layer = false;
                self.settled_new = false;
                self.prepare_output(control)?;
            }
        }
    }

    fn advance_layer<E>(
        &mut self,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<bool, E> {
        control(GlaExecutionEvent::Work)?;
        if self.depth == self.bounds.maximum() {
            return Ok(false);
        }
        let unbounded = Self::unbounded_shortest(self.bounds, self.mode);
        if unbounded {
            // Before reachability closes, each depth discovers at least one
            // new vertex. Neither ceiling cuts off that discovery frontier.
            let vertices = self.reached.len() as u64;
            let first_excluded = match self.mode {
                CaptureMode::Shortest(selection) => u64::from(self.bounds.minimum())
                    .saturating_add(vertices.saturating_mul(u64::from(selection.count()))),
                _ => u64::from(self.bounds.minimum().max(1)).saturating_add(vertices),
            };
            if u64::from(self.depth) + 1 >= first_excluded {
                return Ok(false);
            }
        }
        let mut next = BTreeSet::new();
        for &vertex in self.layers.last().expect("an active cursor has a layer") {
            control(GlaExecutionEvent::Work)?;
            if let Some(neighbors) = self.adjacency.and_then(|map| map.neighbors(&vertex)) {
                for &(_, destination) in neighbors {
                    control(GlaExecutionEvent::Work)?;
                    if (self.mode == CaptureMode::AllShortest
                        && self.different_edges.is_none()
                        && self.settled.contains_key(&destination))
                        || next.contains(&destination)
                    {
                        continue;
                    }
                    control(GlaExecutionEvent::ScratchEntry)?;
                    next.insert(destination);
                }
            }
        }
        if next.is_empty() {
            return Ok(false);
        }
        if unbounded || matches!(self.mode, CaptureMode::Shortest(_)) {
            let mut added = false;
            for &vertex in &next {
                control(GlaExecutionEvent::Work)?;
                if !self.reached.contains(&vertex) {
                    control(GlaExecutionEvent::ScratchEntry)?;
                    self.reached.insert(vertex);
                    self.eccentricity = self.depth + 1;
                    added = true;
                }
            }
            // If no vertex is first reached at this depth, every outgoing
            // edge of every reached vertex has already been visited at an
            // earlier depth. Later WALK layers cannot discover a new endpoint.
            self.reached_closed |= !added;
        }
        control(GlaExecutionEvent::ScratchEntry)?;
        self.layers.push(next);
        self.depth += 1;
        Ok(true)
    }

    fn prepare_output<E>(
        &mut self,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<(), E> {
        // Only admissible depths settle an endpoint. A visit below the lower
        // bound must not suppress a later qualifying walk through a cycle.
        if self.mode == CaptureMode::AllShortest && self.different_edges.is_none() {
            for &vertex in self.layers.last().expect("an active cursor has a layer") {
                control(GlaExecutionEvent::Work)?;
                control(GlaExecutionEvent::ScratchEntry)?;
                self.settled.insert(
                    vertex,
                    Selection {
                        depth: self.depth,
                        count: 1,
                    },
                );
            }
        }
        self.viable = Vec::new();
        self.frames = Vec::new();
        self.steps = Vec::new();
        for layer in self.layers.iter().rev() {
            control(GlaExecutionEvent::Work)?;
            let mut live = BTreeSet::new();
            for &vertex in layer {
                control(GlaExecutionEvent::Work)?;
                let mut reaches = self.viable.is_empty();
                if let Some(suffix) = self.viable.last()
                    && let Some(neighbors) = self.adjacency.and_then(|map| map.neighbors(&vertex))
                {
                    for &(_, destination) in neighbors {
                        control(GlaExecutionEvent::Work)?;
                        if suffix.contains(&destination) {
                            reaches = true;
                            break;
                        }
                    }
                }
                if reaches {
                    control(GlaExecutionEvent::ScratchEntry)?;
                    live.insert(vertex);
                }
            }
            control(GlaExecutionEvent::ScratchEntry)?;
            self.viable.push(live);
        }
        if self
            .viable
            .last()
            .is_none_or(|root| !root.contains(&self.source))
        {
            return Ok(());
        }
        // Reserve a single reusable traversal stack and step buffer. Tied
        // occurrences reuse these entries instead of retaining a path bag.
        let depth = self.depth as usize;
        for _ in 0..depth + 1 {
            control(GlaExecutionEvent::ScratchEntry)?;
        }
        for _ in 0..depth {
            control(GlaExecutionEvent::ScratchEntry)?;
        }
        self.frames = Vec::with_capacity(depth + 1);
        self.steps = Vec::with_capacity(depth);
        self.frames.push(Frame {
            vertex: self.source,
            next: 0,
        });
        Ok(())
    }

    fn pop_frame(&mut self) {
        let _ = self.frames.pop();
        let _ = self.steps.pop();
    }

    fn accepts_step<E>(
        &self,
        edge: EId,
        destination: VId,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<bool, E> {
        if let Some(forbidden) = &self.different_edges {
            for &previous in forbidden {
                control(GlaExecutionEvent::Work)?;
                if edge == previous {
                    return Ok(false);
                }
            }
            for &(previous, _) in &self.steps {
                control(GlaExecutionEvent::Work)?;
                if edge == previous {
                    return Ok(false);
                }
            }
        }
        if !self.mode.forbids_repeated_vertices() {
            return Ok(true);
        }
        control(GlaExecutionEvent::Work)?;
        if destination == self.source {
            // A SIMPLE closing return may only be this layer's last step;
            // it never becomes a transit prefix, even below the lower bound.
            return Ok(
                self.mode.permits_closing_return() && self.steps.len() + 1 == self.depth as usize
            );
        }
        for &(_, vertex) in &self.steps {
            control(GlaExecutionEvent::Work)?;
            if vertex == destination {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn next_path<E>(
        &mut self,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<Option<GraphPath>, E> {
        while !self.frames.is_empty() {
            // Every delivery, candidate edge and backtrack is interruptible.
            control(GlaExecutionEvent::Work)?;
            let at = self.frames.len() - 1;
            if at == self.depth as usize {
                // A valid prefix can still lead to a newly reachable endpoint,
                // even if this endpoint was already selected at an earlier
                // depth. Do not confuse suppressed output with no valid path.
                self.emitted_layer = true;
                if let CaptureMode::Shortest(selection) = self.mode {
                    control(GlaExecutionEvent::Work)?;
                    let endpoint = self.frames[at].vertex;
                    if let Some(previous) = self.settled.get_mut(&endpoint) {
                        // A selected length group keeps every tie, even after
                        // its group count reaches the requested quota.
                        if !(selection.groups() && previous.depth == self.depth) {
                            if previous.count == selection.count() {
                                self.pop_frame();
                                continue;
                            }
                            previous.count += 1;
                            previous.depth = self.depth;
                            if previous.count == selection.count() {
                                self.saturated += 1;
                            }
                        }
                    } else {
                        control(GlaExecutionEvent::ScratchEntry)?;
                        // Counted selectors have count > 1, so this endpoint
                        // cannot be saturated by its first admitted occurrence.
                        self.settled.insert(
                            endpoint,
                            Selection {
                                depth: self.depth,
                                count: 1,
                            },
                        );
                    }
                } else if self.mode.is_shortest()
                    && (self.different_edges.is_some() || self.mode.forbids_repeated_vertices())
                {
                    control(GlaExecutionEvent::Work)?;
                    let endpoint = self.frames[at].vertex;
                    if let Some(previous) = self.settled.get(&endpoint) {
                        if previous.depth < self.depth || self.mode.selects_one() {
                            self.pop_frame();
                            continue;
                        }
                    } else {
                        control(GlaExecutionEvent::ScratchEntry)?;
                        self.settled.insert(
                            endpoint,
                            Selection {
                                depth: self.depth,
                                count: 1,
                            },
                        );
                        self.settled_new = true;
                    }
                }
                for _ in &self.steps {
                    control(GlaExecutionEvent::Work)?;
                    control(GlaExecutionEvent::ScratchEntry)?;
                }
                let path = GraphPath::new(self.source, self.steps.clone().into_boxed_slice());
                self.pop_frame();
                return Ok(Some(path));
            }
            let frame = &mut self.frames[at];
            let step = self
                .adjacency
                .and_then(|map| map.neighbors(&frame.vertex))
                .and_then(|neighbors| neighbors.get(frame.next))
                .copied();
            let Some(step) = step else {
                self.pop_frame();
                continue;
            };
            frame.next += 1;
            let remaining = self.depth as usize - at - 1;
            if self.viable[remaining].contains(&step.1)
                && self.accepts_step(step.0, step.1, control)?
            {
                self.frames.push(Frame {
                    vertex: step.1,
                    next: 0,
                });
                self.steps.push(step);
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{GraphWalkSearch, IdentifiedExpansion};
    use super::*;
    use crate::algebra::GraphWalkRepetition;

    /// The fixtures' ordered map; the cursors read it through the trait.
    type Adjacency = BTreeMap<VId, Vec<(EId, VId)>>;

    const MODES: [CaptureMode; 10] = [
        CaptureMode::All,
        CaptureMode::AllShortest,
        CaptureMode::Acyclic,
        CaptureMode::Simple,
        CaptureMode::AllShortestTrail,
        CaptureMode::AnyShortestTrail,
        CaptureMode::AllShortestAcyclic,
        CaptureMode::AnyShortestAcyclic,
        CaptureMode::AllShortestSimple,
        CaptureMode::AnyShortestSimple,
    ];

    fn collect<E>(
        source: VId,
        bounds: GraphWalkBounds,
        mode: CaptureMode,
        adjacency: Option<&Adjacency>,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<Vec<GraphPath>, E> {
        let adjacency = adjacency.map(|map| map as &dyn crate::IdentifiedNeighbors);
        let mut cursor = CapturedPathCursor::new(source, bounds, mode, adjacency, control)?;
        let mut output = Vec::new();
        while let Some(path) = cursor.next_with_control(control)? {
            output.push(path);
        }
        Ok(output)
    }

    // Enumerate every bounded WALK, without sharing, settlement or pruning.
    // Then independently filter complete paths by mode and select minima.
    fn oracle(
        source: VId,
        bounds: GraphWalkBounds,
        mode: CaptureMode,
        adjacency: &Adjacency,
    ) -> Vec<GraphPath> {
        let mut todo = vec![GraphPath::new(source, Box::new([]))];
        let mut paths = Vec::new();
        let mut first = BTreeMap::<VId, usize>::new();
        while let Some(path) = todo.pop() {
            let endpoint = path.steps().last().map_or(source, |step| step.1);
            if path.len() < bounds.maximum() as usize {
                for &step in adjacency.get(&endpoint).into_iter().flatten() {
                    let mut steps = path.steps().to_vec();
                    steps.push(step);
                    todo.push(GraphPath::new(source, steps.into_boxed_slice()));
                }
            }
            if path.len() < bounds.minimum() as usize {
                continue;
            }
            if matches!(
                mode,
                CaptureMode::AllShortestTrail | CaptureMode::AnyShortestTrail
            ) {
                let edges = path
                    .steps()
                    .iter()
                    .map(|step| step.0)
                    .collect::<BTreeSet<_>>();
                if edges.len() != path.len() {
                    continue;
                }
            }
            if matches!(
                mode,
                CaptureMode::Acyclic
                    | CaptureMode::Simple
                    | CaptureMode::AllShortestAcyclic
                    | CaptureMode::AnyShortestAcyclic
                    | CaptureMode::AllShortestSimple
                    | CaptureMode::AnyShortestSimple
            ) {
                let mut vertices = path.vertices().collect::<Vec<_>>();
                if matches!(
                    mode,
                    CaptureMode::Simple
                        | CaptureMode::AllShortestSimple
                        | CaptureMode::AnyShortestSimple
                ) && !path.is_empty()
                    && endpoint == source
                {
                    let _ = vertices.pop();
                }
                let unique = vertices.iter().copied().collect::<BTreeSet<_>>();
                if unique.len() != vertices.len() {
                    continue;
                }
            }
            first
                .entry(endpoint)
                .and_modify(|depth| *depth = (*depth).min(path.len()))
                .or_insert(path.len());
            paths.push(path);
        }
        if matches!(
            mode,
            CaptureMode::AllShortest
                | CaptureMode::AllShortestTrail
                | CaptureMode::AnyShortestTrail
                | CaptureMode::AllShortestAcyclic
                | CaptureMode::AnyShortestAcyclic
                | CaptureMode::AllShortestSimple
                | CaptureMode::AnyShortestSimple
        ) {
            paths.retain(|path| {
                let endpoint = path.steps().last().map_or(source, |step| step.1);
                first.get(&endpoint) == Some(&path.len())
            });
        }
        paths.sort_by(|left, right| left.len().cmp(&right.len()).then_with(|| left.cmp(right)));
        if matches!(
            mode,
            CaptureMode::AnyShortestTrail
                | CaptureMode::AnyShortestAcyclic
                | CaptureMode::AnyShortestSimple
        ) {
            let mut emitted = BTreeSet::new();
            paths.retain(|path| emitted.insert(path.steps().last().map_or(source, |step| step.1)));
        }
        paths
    }

    fn counted_search(count: u32, groups: bool, repetition: GraphWalkRepetition) -> CaptureMode {
        if groups {
            GraphWalkSearch::shortest_groups(count, repetition)
        } else {
            GraphWalkSearch::shortest_paths(count, repetition)
        }
        .unwrap()
    }

    /// Enumerate all bounded walks, filter complete histories, group their
    /// indices by endpoint, then take k indices or k distinct lengths. This
    /// has no shared reachability, quota settlement or production mode tests.
    fn counted_oracle(
        source: VId,
        bounds: GraphWalkBounds,
        count: u32,
        groups: bool,
        repetition: GraphWalkRepetition,
        forbidden: Option<&[EId]>,
        adjacency: &Adjacency,
    ) -> Vec<GraphPath> {
        let mut paths = oracle(source, bounds, CaptureMode::All, adjacency);
        paths.retain(|path| {
            let edges = path.edges().collect::<Vec<_>>();
            if (repetition == GraphWalkRepetition::Trail || forbidden.is_some())
                && edges.iter().collect::<BTreeSet<_>>().len() != edges.len()
            {
                return false;
            }
            if forbidden.is_some_and(|prior| edges.iter().any(|edge| prior.contains(edge))) {
                return false;
            }
            let mut vertices = path.vertices().collect::<Vec<_>>();
            match repetition {
                GraphWalkRepetition::Walk | GraphWalkRepetition::Trail => true,
                GraphWalkRepetition::Acyclic | GraphWalkRepetition::Simple => {
                    if repetition == GraphWalkRepetition::Simple
                        && vertices.len() > 1
                        && vertices.first() == vertices.last()
                    {
                        let _ = vertices.pop();
                    }
                    vertices.iter().collect::<BTreeSet<_>>().len() == vertices.len()
                }
            }
        });
        let mut endpoints = BTreeMap::<VId, Vec<usize>>::new();
        for (index, path) in paths.iter().enumerate() {
            let endpoint = path.steps().last().map_or(source, |step| step.1);
            endpoints.entry(endpoint).or_default().push(index);
        }
        let mut selected = BTreeSet::new();
        for indices in endpoints.values() {
            if groups {
                let lengths = indices
                    .iter()
                    .map(|&index| paths[index].len())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .take(count as usize)
                    .collect::<BTreeSet<_>>();
                selected.extend(
                    indices
                        .iter()
                        .copied()
                        .filter(|&index| lengths.contains(&paths[index].len())),
                );
            } else {
                selected.extend(indices.iter().copied().take(count as usize));
            }
        }
        paths
            .into_iter()
            .enumerate()
            .filter_map(|(index, path)| selected.contains(&index).then_some(path))
            .collect()
    }

    #[test]
    fn counted_selectors_match_unpruned_walks_on_every_three_vertex_graph() {
        for mask in 0..512_u32 {
            let mut adjacency = Adjacency::new();
            for source in 0..3_u128 {
                for target in 0..3_u128 {
                    let bit = source * 3 + target;
                    if mask & (1 << bit) != 0 {
                        let neighbors = adjacency.entry(VId(source)).or_default();
                        neighbors.push((EId(2 * bit), VId(target)));
                        if source == target {
                            neighbors.push((EId(2 * bit + 1), VId(target)));
                        }
                    }
                }
            }
            for source in (0..4).map(VId) {
                for minimum in 0..=3 {
                    let bounds = GraphWalkBounds::new(minimum, 3).unwrap();
                    for repetition in [
                        GraphWalkRepetition::Walk,
                        GraphWalkRepetition::Trail,
                        GraphWalkRepetition::Acyclic,
                        GraphWalkRepetition::Simple,
                    ] {
                        for groups in [false, true] {
                            for count in [1, 2, 3] {
                                let search = counted_search(count, groups, repetition);
                                let mut cursor = IdentifiedExpansion::new(
                                    source,
                                    bounds,
                                    search,
                                    Some(&adjacency),
                                    true,
                                    &mut |_| Ok::<_, ()>(()),
                                )
                                .unwrap();
                                let mut actual = Vec::new();
                                while let Some((_, path)) =
                                    cursor.next_with_control(&mut |_| Ok::<_, ()>(())).unwrap()
                                {
                                    actual.push(path.unwrap());
                                }
                                assert_eq!(
                                    actual,
                                    counted_oracle(
                                        source, bounds, count, groups, repetition, None, &adjacency
                                    ),
                                    "mask={mask}, source={source:?}, minimum={minimum}, search={search:?}",
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn counted_selectors_apply_prior_edges_and_undirected_identity_before_ranking() {
        let edges = [(10, 0, 0), (11, 0, 1), (12, 0, 1), (13, 1, 2), (14, 2, 0)];
        for mask in 0..32 {
            for undirected in [false, true] {
                let mut adjacency = Adjacency::new();
                for (at, &(edge, source, target)) in edges.iter().enumerate() {
                    if mask & (1 << at) != 0 {
                        adjacency
                            .entry(VId(source))
                            .or_default()
                            .push((EId(edge), VId(target)));
                        if undirected && source != target {
                            adjacency
                                .entry(VId(target))
                                .or_default()
                                .push((EId(edge), VId(source)));
                        }
                    }
                }
                for neighbors in adjacency.values_mut() {
                    neighbors.sort();
                }
                for source in [VId(0), VId(1), VId(3)] {
                    for minimum in [0, 2] {
                        let bounds = GraphWalkBounds::new(minimum, 3).unwrap();
                        for repetition in [
                            GraphWalkRepetition::Walk,
                            GraphWalkRepetition::Trail,
                            GraphWalkRepetition::Acyclic,
                            GraphWalkRepetition::Simple,
                        ] {
                            for groups in [false, true] {
                                for count in [2, u32::MAX] {
                                    for forbidden in [vec![], vec![EId(11)]] {
                                        let search = counted_search(count, groups, repetition);
                                        let mut cursor = IdentifiedExpansion::new_different_edges(
                                            source,
                                            bounds,
                                            search,
                                            Some(&adjacency),
                                            forbidden.clone(),
                                            &mut |_| Ok::<_, ()>(()),
                                        )
                                        .unwrap();
                                        let mut actual = Vec::new();
                                        while let Some((_, path)) = cursor
                                            .next_with_control(&mut |_| Ok::<_, ()>(()))
                                            .unwrap()
                                        {
                                            actual.push(path.unwrap());
                                        }
                                        assert_eq!(
                                            actual,
                                            counted_oracle(
                                                source,
                                                bounds,
                                                count,
                                                groups,
                                                repetition,
                                                Some(&forbidden),
                                                &adjacency
                                            ),
                                            "mask={mask}, undirected={undirected}, source={source:?}, minimum={minimum}, search={search:?}, forbidden={forbidden:?}",
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn occurrence_quotas_stop_inside_a_large_tie_group_and_groups_keep_every_tie() {
        let adjacency = Adjacency::from([(VId(1), vec![(EId(1), VId(1)), (EId(2), VId(1))])]);
        let mut events = 0;
        let actual = collect(
            VId(1),
            GraphWalkBounds::new(crate::MAX_GRAPH_WALK_HOPS, crate::MAX_GRAPH_WALK_HOPS).unwrap(),
            counted_search(2, false, GraphWalkRepetition::Walk),
            Some(&adjacency),
            &mut |_| {
                events += 1;
                if events > 50_000 {
                    Err("enumerated a completed quota")
                } else {
                    Ok(())
                }
            },
        )
        .unwrap();
        assert_eq!(actual.len(), 2);
        assert!(actual[0].edges().all(|edge| edge == EId(1)));
        assert_eq!(actual[1].steps().last(), Some(&(EId(2), VId(1))));

        let mut events = 0;
        let groups = collect(
            VId(1),
            GraphWalkBounds::new(1, crate::MAX_GRAPH_WALK_HOPS).unwrap(),
            counted_search(2, true, GraphWalkRepetition::Walk),
            Some(&adjacency),
            &mut |_| {
                events += 1;
                if events > 500 {
                    Err("searched beyond completed groups")
                } else {
                    Ok(())
                }
            },
        )
        .unwrap();
        assert_eq!(
            groups.iter().map(GraphPath::len).collect::<Vec<_>>(),
            [1, 1, 2, 2, 2, 2]
        );
    }

    #[test]
    fn all_capture_modes_match_every_unpruned_three_vertex_graph() {
        for mask in 0..512_u32 {
            let mut adjacency = Adjacency::new();
            for source in 0..3_u128 {
                for destination in 0..3_u128 {
                    let bit = source * 3 + destination;
                    if mask & (1 << bit) != 0 {
                        let neighbors = adjacency.entry(VId(source)).or_default();
                        neighbors.push((EId(2 * bit), VId(destination)));
                        if source == destination {
                            neighbors.push((EId(2 * bit + 1), VId(destination)));
                        }
                    }
                }
            }
            for mode in MODES {
                for source in 0..4_u128 {
                    for maximum in 0..=3 {
                        for minimum in 0..=maximum {
                            let bounds = GraphWalkBounds::new(minimum, maximum).unwrap();
                            let actual =
                                collect(VId(source), bounds, mode, Some(&adjacency), &mut |_| {
                                    Ok::<_, ()>(())
                                })
                                .unwrap();
                            assert_eq!(
                                actual,
                                oracle(VId(source), bounds, mode, &adjacency),
                                "mask={mask}, source={source}, bounds={bounds:?}, mode={mode:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn different_edges_selectors_match_complete_walk_filtering_with_prior_segments() {
        let edges = [(10, 0, 0), (11, 0, 1), (12, 0, 1), (13, 1, 2), (14, 2, 0)];
        for mask in 0..32 {
            for undirected in [false, true] {
                let mut adjacency = Adjacency::new();
                for (at, &(edge, source, target)) in edges.iter().enumerate() {
                    if mask & (1 << at) == 0 {
                        continue;
                    }
                    adjacency
                        .entry(VId(source))
                        .or_default()
                        .push((EId(edge), VId(target)));
                    if undirected && source != target {
                        adjacency
                            .entry(VId(target))
                            .or_default()
                            .push((EId(edge), VId(source)));
                    }
                }
                for neighbors in adjacency.values_mut() {
                    neighbors.sort();
                }
                for source in [VId(0), VId(1), VId(3)] {
                    for minimum in [0, 2] {
                        let bounds = GraphWalkBounds::new(minimum, 3).unwrap();
                        for search in [
                            GraphWalkSearch::All,
                            GraphWalkSearch::Trail,
                            GraphWalkSearch::AllShortest,
                            GraphWalkSearch::AnyShortest,
                            GraphWalkSearch::Acyclic,
                            GraphWalkSearch::Simple,
                            GraphWalkSearch::AllShortestTrail,
                            GraphWalkSearch::AnyShortestTrail,
                            GraphWalkSearch::AllShortestAcyclic,
                            GraphWalkSearch::AnyShortestAcyclic,
                            GraphWalkSearch::AllShortestSimple,
                            GraphWalkSearch::AnyShortestSimple,
                        ] {
                            for forbidden in [vec![], vec![EId(11)]] {
                                // Start with every complete bounded WALK. Vertex
                                // restrictions, EId uniqueness and minima are
                                // applied independently of production descent.
                                let mode = match search {
                                    GraphWalkSearch::Acyclic
                                    | GraphWalkSearch::AllShortestAcyclic
                                    | GraphWalkSearch::AnyShortestAcyclic => CaptureMode::Acyclic,
                                    GraphWalkSearch::Simple
                                    | GraphWalkSearch::AllShortestSimple
                                    | GraphWalkSearch::AnyShortestSimple => CaptureMode::Simple,
                                    _ => CaptureMode::All,
                                };
                                let mut expected = oracle(source, bounds, mode, &adjacency);
                                expected.retain(|path| {
                                    let edges = path.edges().collect::<Vec<_>>();
                                    edges.iter().copied().collect::<BTreeSet<_>>().len()
                                        == edges.len()
                                        && edges.iter().all(|edge| !forbidden.contains(edge))
                                });
                                if matches!(
                                    search,
                                    GraphWalkSearch::AllShortest
                                        | GraphWalkSearch::AnyShortest
                                        | GraphWalkSearch::AllShortestTrail
                                        | GraphWalkSearch::AnyShortestTrail
                                        | GraphWalkSearch::AllShortestAcyclic
                                        | GraphWalkSearch::AnyShortestAcyclic
                                        | GraphWalkSearch::AllShortestSimple
                                        | GraphWalkSearch::AnyShortestSimple
                                ) {
                                    let mut first = BTreeMap::new();
                                    expected.retain(|path| {
                                        let endpoint =
                                            path.steps().last().map_or(source, |step| step.1);
                                        if let Some(&depth) = first.get(&endpoint) {
                                            matches!(
                                                search,
                                                GraphWalkSearch::AllShortest
                                                    | GraphWalkSearch::AllShortestTrail
                                                    | GraphWalkSearch::AllShortestAcyclic
                                                    | GraphWalkSearch::AllShortestSimple
                                            ) && depth == path.len()
                                        } else {
                                            first.insert(endpoint, path.len());
                                            true
                                        }
                                    });
                                }
                                let mut cursor = IdentifiedExpansion::new_different_edges(
                                    source,
                                    bounds,
                                    search,
                                    Some(&adjacency),
                                    forbidden.clone(),
                                    &mut |_| Ok::<_, ()>(()),
                                )
                                .unwrap();
                                let mut actual = Vec::new();
                                while let Some((_, path)) =
                                    cursor.next_with_control(&mut |_| Ok::<_, ()>(())).unwrap()
                                {
                                    actual.push(path.expect(
                                        "different-edge segments retain actual identities",
                                    ));
                                }
                                actual.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
                                assert_eq!(
                                    actual, expected,
                                    "mask={mask}, undirected={undirected}, source={source:?}, minimum={minimum}, search={search:?}, forbidden={forbidden:?}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn restricted_shortest_refusals_drop_prior_edges_and_all_history() {
        let adjacency = Adjacency::from([
            (VId(1), vec![(EId(1), VId(2)), (EId(2), VId(3))]),
            (VId(2), vec![(EId(1), VId(1)), (EId(3), VId(3))]),
            (VId(3), vec![(EId(2), VId(1)), (EId(3), VId(2))]),
        ]);
        for mode in [
            CaptureMode::AllShortest,
            CaptureMode::AnyShortest,
            CaptureMode::AllShortestTrail,
            CaptureMode::AnyShortestTrail,
            CaptureMode::AllShortestAcyclic,
            CaptureMode::AnyShortestAcyclic,
            CaptureMode::AllShortestSimple,
            CaptureMode::AnyShortestSimple,
            counted_search(2, false, GraphWalkRepetition::Walk),
            counted_search(2, true, GraphWalkRepetition::Walk),
            counted_search(2, false, GraphWalkRepetition::Simple),
            counted_search(2, true, GraphWalkRepetition::Simple),
        ] {
            let bounds = GraphWalkBounds::new(2, 4).unwrap();
            let mut total = 0;
            let mut cursor =
                CapturedPathCursor::new(VId(1), bounds, mode, Some(&adjacency), &mut |_| {
                    Ok::<_, usize>(())
                })
                .unwrap()
                .with_different_edges(vec![EId(9)]);
            while cursor
                .next_with_control(&mut |_| {
                    total += 1;
                    Ok::<_, usize>(())
                })
                .unwrap()
                .is_some()
            {}
            for stop in 1..=total {
                let mut cursor =
                    CapturedPathCursor::new(VId(1), bounds, mode, Some(&adjacency), &mut |_| {
                        Ok::<_, usize>(())
                    })
                    .unwrap()
                    .with_different_edges(vec![EId(9)]);
                let mut at = 0;
                let mut control = |_| {
                    at += 1;
                    if at == stop { Err(stop) } else { Ok(()) }
                };
                loop {
                    match cursor.next_with_control(&mut control) {
                        Ok(Some(_)) => {}
                        Ok(None) => panic!("missed refusal {stop}"),
                        Err(value) => {
                            assert_eq!(value, stop);
                            break;
                        }
                    }
                }
                assert_eq!(at, stop);
                assert!(cursor.done && cursor.different_edges.is_none());
                assert!(
                    cursor.layers.is_empty()
                        && cursor.steps.is_empty()
                        && cursor.settled.is_empty()
                );
                assert_eq!(
                    cursor.next_with_control(&mut |_| Err::<(), _>(usize::MAX)),
                    Ok(None)
                );
            }
        }
    }

    #[test]
    fn maximum_depth_parallel_cycles_deliver_without_materializing_ties() {
        let adjacency =
            Adjacency::from([(VId(7), (0..8).map(|edge| (EId(edge), VId(7))).collect())]);
        let bounds =
            GraphWalkBounds::new(crate::MAX_GRAPH_WALK_HOPS, crate::MAX_GRAPH_WALK_HOPS).unwrap();
        for mode in [CaptureMode::All, CaptureMode::AllShortest] {
            let mut events = 0;
            let mut control = |_| {
                events += 1;
                if events > 50_000 {
                    Err("materialized tied routes")
                } else {
                    Ok(())
                }
            };
            let mut cursor =
                CapturedPathCursor::new(VId(7), bounds, mode, Some(&adjacency), &mut control)
                    .unwrap();
            let first = cursor.next_with_control(&mut control).unwrap().unwrap();
            let second = cursor.next_with_control(&mut control).unwrap().unwrap();
            assert_eq!(first.len(), crate::MAX_GRAPH_WALK_HOPS as usize);
            assert!(first.edges().all(|edge| edge == EId(0)));
            assert_eq!(second.steps().last(), Some(&(EId(1), VId(7))));
            assert_eq!(
                &first.steps()[..first.len() - 1],
                &second.steps()[..second.len() - 1]
            );
            assert!(first < second);
            // Logical retained entries, not an allocator-specific byte bound:
            // Vec::with_capacity is permitted to reserve more than requested.
            assert!(cursor.frames.len() <= crate::MAX_GRAPH_WALK_HOPS as usize + 1);
            assert!(cursor.steps.len() <= crate::MAX_GRAPH_WALK_HOPS as usize);
            assert_eq!(cursor.layers.len(), crate::MAX_GRAPH_WALK_HOPS as usize + 1);
        }
    }

    #[test]
    fn production_dispatch_streams_the_first_of_a_trillion_captured_paths() {
        let mut adjacency = Adjacency::new();
        for depth in 0..40_u128 {
            adjacency.insert(
                VId(depth),
                vec![
                    (EId(2 * depth), VId(depth + 1)),
                    (EId(2 * depth + 1), VId(depth + 1)),
                ],
            );
        }
        for search in [
            GraphWalkSearch::All,
            GraphWalkSearch::AllShortest,
            GraphWalkSearch::Acyclic,
            GraphWalkSearch::Simple,
        ] {
            let mut events = 0;
            let mut control = |_| {
                events += 1;
                if events > 50_000 {
                    Err("eager captured-path layer")
                } else {
                    Ok(())
                }
            };
            let mut cursor = IdentifiedExpansion::new(
                VId(0),
                GraphWalkBounds::new(40, 40).unwrap(),
                search,
                Some(&adjacency),
                true,
                &mut control,
            )
            .unwrap();
            let (endpoint, first) = cursor.next_with_control(&mut control).unwrap().unwrap();
            let (second_endpoint, second) =
                cursor.next_with_control(&mut control).unwrap().unwrap();
            let first = first.expect("capture survives production dispatch");
            let second = second.expect("capture survives production dispatch");
            assert_eq!(endpoint, VId(40));
            assert_eq!(second_endpoint, endpoint);
            assert_eq!(first.len(), 40);
            assert!(first.edges().all(|edge| edge.0 % 2 == 0));
            assert_eq!(&first.steps()[..39], &second.steps()[..39]);
            assert_eq!(first.steps()[39], (EId(78), VId(40)));
            assert_eq!(second.steps()[39], (EId(79), VId(40)));
        }
    }

    #[test]
    fn duplicate_occurrences_and_edge_identity_order_survive_layer_sharing() {
        let adjacency = Adjacency::from([
            (
                VId(1),
                vec![(EId(2), VId(3)), (EId(2), VId(3)), (EId(9), VId(2))],
            ),
            (VId(2), vec![(EId(1), VId(4))]),
            (VId(3), vec![(EId(8), VId(4))]),
        ]);
        let bounds = GraphWalkBounds::new(2, 3).unwrap();
        for mode in MODES {
            let actual = collect(VId(1), bounds, mode, Some(&adjacency), &mut |_| {
                Ok::<_, ()>(())
            })
            .unwrap();
            assert_eq!(actual, oracle(VId(1), bounds, mode, &adjacency));
            assert_eq!(actual[0].edges().collect::<Vec<_>>(), vec![EId(2), EId(8)]);
            if matches!(
                mode,
                CaptureMode::AnyShortestTrail
                    | CaptureMode::AnyShortestAcyclic
                    | CaptureMode::AnyShortestSimple
            ) {
                assert_eq!(actual.len(), 1);
            } else {
                assert_eq!(actual.len(), 3);
                assert_eq!(actual[0], actual[1]);
                assert_eq!(actual[2].edges().collect::<Vec<_>>(), vec![EId(9), EId(1)]);
            }
        }
    }

    #[test]
    fn zero_hops_never_build_or_consult_a_later_layer() {
        let adjacency = Adjacency::from([(VId(5), vec![(EId(1), VId(6)); 10_000])]);
        for mode in MODES {
            let mut cursor = CapturedPathCursor::new(
                VId(5),
                GraphWalkBounds::new(0, 10).unwrap(),
                mode,
                Some(&adjacency),
                &mut |_| Ok::<_, ()>(()),
            )
            .unwrap();
            let mut work = 0;
            let path = cursor
                .next_with_control(&mut |_| {
                    work += 1;
                    if work > 20 {
                        Err("read future adjacency before output")
                    } else {
                        Ok(())
                    }
                })
                .unwrap()
                .unwrap();
            assert!(path.is_empty());
            assert_eq!(path.start(), VId(5));
            assert_eq!(cursor.layers.len(), 1);
            assert_eq!(
                collect(
                    VId(5),
                    GraphWalkBounds::new(0, 0).unwrap(),
                    mode,
                    None,
                    &mut |_| { Ok::<_, ()>(()) }
                )
                .unwrap(),
                vec![path]
            );
            assert!(
                collect(
                    VId(5),
                    GraphWalkBounds::new(1, 1).unwrap(),
                    mode,
                    None,
                    &mut |_| { Ok::<_, ()>(()) }
                )
                .unwrap()
                .is_empty()
            );
        }
    }

    #[test]
    fn impossible_restricted_prefixes_stop_without_searching_the_remaining_hop_bound() {
        let adjacency = Adjacency::from([(VId(1), vec![(EId(1), VId(1)), (EId(2), VId(2))])]);
        for mode in [CaptureMode::Acyclic, CaptureMode::Simple] {
            let mut work = 0;
            let paths = collect(
                VId(1),
                GraphWalkBounds::new(0, crate::MAX_GRAPH_WALK_HOPS).unwrap(),
                mode,
                Some(&adjacency),
                &mut |_| {
                    work += 1;
                    if work > 200 { Err(()) } else { Ok(()) }
                },
            )
            .unwrap();
            assert_eq!(paths.len(), if mode == CaptureMode::Simple { 3 } else { 2 });
            assert!(paths.iter().all(|path| path.len() <= 1));
        }
    }

    #[test]
    fn every_refusal_is_terminal_and_releases_all_retained_search_state() {
        let adjacency = Adjacency::from([
            (VId(1), vec![(EId(1), VId(1)), (EId(2), VId(2))]),
            (VId(2), vec![(EId(3), VId(1)), (EId(4), VId(3))]),
        ]);
        for mode in MODES.into_iter().chain([
            counted_search(2, false, GraphWalkRepetition::Walk),
            counted_search(2, true, GraphWalkRepetition::Walk),
            counted_search(2, false, GraphWalkRepetition::Trail),
            counted_search(2, true, GraphWalkRepetition::Trail),
            counted_search(2, false, GraphWalkRepetition::Acyclic),
            counted_search(2, true, GraphWalkRepetition::Acyclic),
            counted_search(2, false, GraphWalkRepetition::Simple),
            counted_search(2, true, GraphWalkRepetition::Simple),
        ]) {
            for minimum in [0, 1, 3] {
                let bounds = GraphWalkBounds::new(minimum, 4).unwrap();
                let mut total = 0;
                collect(VId(1), bounds, mode, Some(&adjacency), &mut |_| {
                    total += 1;
                    Ok::<_, usize>(())
                })
                .unwrap();
                for stop in 1..=total {
                    let mut seen = 0;
                    let mut control = |_| {
                        seen += 1;
                        if seen == stop { Err(stop) } else { Ok(()) }
                    };
                    let mut cursor = match CapturedPathCursor::new(
                        VId(1),
                        bounds,
                        mode,
                        Some(&adjacency),
                        &mut control,
                    ) {
                        Err(error) => {
                            assert_eq!(error, stop);
                            continue;
                        }
                        Ok(cursor) => cursor,
                    };
                    loop {
                        match cursor.next_with_control(&mut control) {
                            Ok(Some(_)) => {}
                            Ok(None) => panic!("missed refusal {stop}"),
                            Err(error) => {
                                assert_eq!(error, stop);
                                break;
                            }
                        }
                    }
                    assert_eq!(seen, stop);
                    assert!(cursor.done);
                    assert!(cursor.adjacency.is_none());
                    assert!(cursor.settled.is_empty());
                    assert!(cursor.reached.is_empty());
                    assert_eq!(cursor.saturated, 0);
                    assert_eq!(cursor.layers.capacity(), 0);
                    assert_eq!(cursor.viable.capacity(), 0);
                    assert_eq!(cursor.frames.capacity(), 0);
                    assert_eq!(cursor.steps.capacity(), 0);
                    assert_eq!(
                        cursor.next_with_control(&mut |_| Err::<(), _>(usize::MAX)),
                        Ok(None)
                    );
                }
            }
        }
    }

    /// Every trail (no EId twice, none forbidden) from `source` of at least
    /// `minimum` hops, enumerated without layers, settlement or a hop bound
    /// (a trail has at most one hop per edge), sorted, then reduced to each
    /// endpoint's shortest: all of them for ALL, the first for ANY.
    fn trail_oracle(
        source: VId,
        minimum: usize,
        all: bool,
        forbidden: &[EId],
        adjacency: &Adjacency,
    ) -> Vec<GraphPath> {
        let mut todo = vec![GraphPath::new(source, Box::new([]))];
        let mut trails = Vec::new();
        while let Some(path) = todo.pop() {
            let endpoint = path.steps().last().map_or(source, |step| step.1);
            for &step in adjacency.get(&endpoint).into_iter().flatten() {
                if !forbidden.contains(&step.0) && path.edges().all(|edge| edge != step.0) {
                    let mut steps = path.steps().to_vec();
                    steps.push(step);
                    todo.push(GraphPath::new(source, steps.into_boxed_slice()));
                }
            }
            if path.len() >= minimum {
                trails.push(path);
            }
        }
        trails.sort_by(|left, right| left.len().cmp(&right.len()).then_with(|| left.cmp(right)));
        let mut first = BTreeMap::new();
        trails.retain(|path| {
            let endpoint = path.steps().last().map_or(source, |step| step.1);
            match first.get(&endpoint) {
                Some(&length) => all && length == path.len(),
                None => {
                    first.insert(endpoint, path.len());
                    true
                }
            }
        });
        trails
    }

    /// The vertices a breadth-first search from `source` reaches, itself
    /// included.
    fn reachable(source: VId, adjacency: &Adjacency) -> BTreeSet<VId> {
        let mut reached = BTreeSet::from([source]);
        let mut frontier = vec![source];
        while let Some(vertex) = frontier.pop() {
            for &(_, next) in adjacency.get(&vertex).into_iter().flatten() {
                if reached.insert(next) {
                    frontier.push(next);
                }
            }
        }
        reached
    }

    /// fgdb-20foe: ALL and ANY SHORTEST without an upper hop bound return
    /// exactly what an independent enumeration of every trail (DIFFERENT
    /// EDGES) or of every walk past the implicit bound (WALK) selects, and
    /// what the same cursor returns under that explicit bound. Each also
    /// stops within `max(minimum, 1) + |R| - 1` hops. The fixtures hold a
    /// four-cycle, whose source comes back only at four hops after no new
    /// endpoint at three, a chord, a self-loop and a parallel edge.
    #[test]
    fn unbounded_shortest_selectors_return_what_every_trail_and_walk_decides() {
        let edges = [
            (10, 0, 1),
            (11, 1, 2),
            (12, 2, 3),
            (13, 3, 0),
            (14, 0, 0),
            (15, 1, 2),
            (16, 0, 2),
        ];
        let mut compared = 0;
        for mask in 0..128 {
            for undirected in [false, true] {
                let mut adjacency = Adjacency::new();
                for (at, &(edge, source, target)) in edges.iter().enumerate() {
                    if mask & (1 << at) == 0 {
                        continue;
                    }
                    adjacency
                        .entry(VId(source))
                        .or_default()
                        .push((EId(edge), VId(target)));
                    if undirected && source != target {
                        adjacency
                            .entry(VId(target))
                            .or_default()
                            .push((EId(edge), VId(source)));
                    }
                }
                for neighbors in adjacency.values_mut() {
                    neighbors.sort();
                }
                for source in [VId(0), VId(1), VId(3), VId(4)] {
                    let reached = reachable(source, &adjacency).len();
                    for minimum in [0, 1, 2] {
                        let open = GraphWalkBounds::unbounded(minimum).unwrap();
                        let implicit = minimum.max(1) + reached as u32 - 1;
                        let past = GraphWalkBounds::new(minimum, implicit).unwrap();
                        let run = |bounds, mode, forbidden: Option<Vec<EId>>| {
                            let neighbors = &adjacency as &dyn crate::IdentifiedNeighbors;
                            let mut cursor = CapturedPathCursor::new(
                                source,
                                bounds,
                                mode,
                                Some(neighbors),
                                &mut |_| Ok::<_, ()>(()),
                            )
                            .unwrap();
                            if let Some(forbidden) = forbidden {
                                cursor = cursor.with_different_edges(forbidden);
                            }
                            let mut paths = Vec::new();
                            while let Some(path) =
                                cursor.next_with_control(&mut |_| Ok::<_, ()>(())).unwrap()
                            {
                                paths.push(path);
                            }
                            paths.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
                            (paths, cursor.depth)
                        };
                        let label = format!(
                            "mask={mask}, undirected={undirected}, source={source:?}, \
                             minimum={minimum}"
                        );
                        for (mode, all) in [
                            (CaptureMode::AllShortest, true),
                            (CaptureMode::AnyShortest, false),
                        ] {
                            for forbidden in [vec![], vec![EId(11)]] {
                                let expected = trail_oracle(
                                    source,
                                    minimum as usize,
                                    all,
                                    &forbidden,
                                    &adjacency,
                                );
                                let (actual, depth) = run(open, mode, Some(forbidden.clone()));
                                assert_eq!(actual, expected, "{label}, {mode:?}, {forbidden:?}");
                                assert_eq!(
                                    run(past, mode, Some(forbidden.clone())).0,
                                    expected,
                                    "{label}, {mode:?}, {forbidden:?}"
                                );
                                assert!(depth <= implicit, "{label}, {mode:?}: depth {depth}");
                                compared += 1;
                            }
                        }
                        // WALK settles each vertex once: its layers of new
                        // vertices run out before the implicit bound.
                        let expected = oracle(source, past, CaptureMode::AllShortest, &adjacency);
                        let (actual, depth) = run(open, CaptureMode::AllShortest, None);
                        assert_eq!(actual, expected, "{label}, WALK");
                        assert!(depth <= implicit, "{label}, WALK: depth {depth}");
                        compared += 1;
                        for mode in [
                            CaptureMode::AllShortestTrail,
                            CaptureMode::AnyShortestTrail,
                            CaptureMode::AllShortestAcyclic,
                            CaptureMode::AnyShortestAcyclic,
                            CaptureMode::AllShortestSimple,
                            CaptureMode::AnyShortestSimple,
                        ] {
                            let expected = oracle(source, past, mode, &adjacency);
                            let (actual, depth) = run(open, mode, None);
                            assert_eq!(actual, expected, "{label}, {mode:?}");
                            assert_eq!(run(past, mode, None).0, expected, "{label}, {mode:?}");
                            assert!(depth <= implicit, "{label}, {mode:?}: depth {depth}");
                            compared += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(compared, 128 * 2 * 4 * 3 * 11);
    }

    /// An unbounded DIFFERENT EDGES shortest search stops at the first
    /// layer that settles no new endpoint once the source is settled, so it
    /// does the work of the bound that reaches that layer, not the work of
    /// every longer trail. Over the complete graph on five vertices every
    /// endpoint is one hop away and the source three; its 10 edges admit
    /// trails up to an Eulerian circuit.
    #[test]
    fn an_unbounded_different_edges_search_stops_at_its_last_new_endpoint() {
        let mut adjacency = Adjacency::new();
        let mut edge = 0;
        for left in 0..5_u128 {
            for right in left + 1..5 {
                edge += 1;
                adjacency
                    .entry(VId(left))
                    .or_default()
                    .push((EId(edge), VId(right)));
                adjacency
                    .entry(VId(right))
                    .or_default()
                    .push((EId(edge), VId(left)));
            }
        }
        for neighbors in adjacency.values_mut() {
            neighbors.sort();
        }
        let work = |bounds, mode| {
            let mut events = 0_u64;
            let neighbors = &adjacency as &dyn crate::IdentifiedNeighbors;
            let mut control = |_| {
                events += 1;
                Ok::<_, ()>(())
            };
            let mut cursor =
                CapturedPathCursor::new(VId(0), bounds, mode, Some(neighbors), &mut control)
                    .unwrap()
                    .with_different_edges(Vec::new());
            let mut endpoints = BTreeMap::new();
            while let Some(path) = cursor.next_with_control(&mut control).unwrap() {
                let endpoint = path.steps().last().map_or(VId(0), |step| step.1);
                *endpoints.entry((endpoint, path.len())).or_insert(0) += 1;
            }
            (endpoints, events)
        };
        for mode in [CaptureMode::AllShortest, CaptureMode::AnyShortest] {
            let (open, open_work) = work(GraphWalkBounds::unbounded(1).unwrap(), mode);
            let (near, near_work) = work(GraphWalkBounds::new(1, 4).unwrap(), mode);
            let (_, far_work) = work(GraphWalkBounds::new(1, 10).unwrap(), mode);
            assert_eq!(open, near, "{mode:?}");
            assert_eq!(open.keys().map(|&(_, length)| length).max(), Some(3));
            assert!(
                open_work < 2 * near_work,
                "{mode:?}: {open_work} {near_work}"
            );
            assert!(
                far_work > 10 * near_work,
                "{mode:?}: {far_work} {near_work}"
            );
        }
    }
}
