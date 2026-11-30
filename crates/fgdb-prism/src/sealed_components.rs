//! Connectivity without incoming rows or a decoded adjacency cache.
//! WCC uses union-by-size; SCC retains one resumable cursor per active DFS
//! frame that can still read a physical incidence. Exhausted ancestors keep
//! compact logical-EOF tokens, while cursor backing follows the maximum live
//! row count in fixed-size slabs. Both publish the minimum snapshot-local ordinal of each component,
//! which the CALL boundary maps back to the full stable VId.
//! WCC over fully admitted adjacency stops reading once unions prove the
//! entire population connected. Unknown providers are scanned completely so
//! an omitted row cannot conceal invalid ordinals or source failures. For
//! admitted symmetric CC, the degree directory proves zero-degree vertices
//! isolated, so only its nonzero-degree population must be joined. Remaining
//! immutable edges cannot change that partition; no inverse graph or sample
//! is needed to omit their compressed scans.
//! Symmetric rows also admit one growing seed component: an edge whose two
//! endpoint rows are both omitted already lies inside that component. Scan the
//! highest-degree seed first, so a late hub is not left for its leaves to join.

use super::{
    ComplexityWitness, Cursor, ExecutionError, KernelOutput, KernelValues, Result, ResultAdmission,
    Rows, SealedRow, add, admit, mul, reserve,
};
use crate::sealed::SealedNeighborEnd;
use fgdb_strata::tiered::sealed::{SealedScanBudget, SealedScanStep};
use std::mem::size_of;

// Both scheduling modes retain this exact frame, so workspace admission uses
// the concrete compressed cursor layout rather than a second approximation.
pub(super) struct Frame<C> {
    pub(super) vertex: usize,
    pub(super) row: C,
}

const FRAME_SLAB: usize = 64;

fn strong_arrays(n: usize) -> Result<usize> {
    // Discovery indices, lowlinks, component stack, labels and on-stack flags.
    mul(n, 4 * size_of::<usize>() + size_of::<bool>())
}

pub(super) fn frame_minimum<C>(n: usize) -> Result<usize> {
    let directory = mul(n.div_ceil(FRAME_SLAB), size_of::<Vec<Frame<C>>>())?;
    let first = mul(n.min(FRAME_SLAB), size_of::<Frame<C>>())?;
    let slabs = add(directory, first)?;
    Ok(n.checked_mul(size_of::<Frame<C>>())
        .map_or(slabs, |flat| flat.min(slabs)))
}

pub(super) fn workspace(n: usize, strong: bool) -> Result<usize> {
    if strong {
        // Admit the base arrays and the cheapest viable frame backing. Deeper
        // traversal admits each additional slab before allocating it.
        add(strong_arrays(n)?, frame_minimum::<SealedRow<'_>>(n)?)
    } else {
        mul(n, 2 * size_of::<usize>()) // parents and sizes/minimum scratch
    }
}

/// Reserve once, counting actual capacity before it can be retained or used.
/// None of these buffers grows implicitly, so successful runs have no hidden
/// reallocation peak beyond the sum of their retained backing allocations.
pub(super) fn reserved<T>(length: usize, workspace: &mut usize, limit: usize) -> Result<Vec<T>> {
    admit(
        "kernel workspace bytes",
        add(*workspace, mul(length, size_of::<T>())?)?,
        limit,
    )?;
    let values = reserve(length)?;
    let actual = add(*workspace, mul(values.capacity(), size_of::<T>())?)?;
    admit("kernel workspace bytes", actual, limit)?;
    *workspace = actual;
    Ok(values)
}

enum FrameBacking<C> {
    Flat(Vec<Frame<C>>),
    Slabs(Vec<Vec<Frame<C>>>),
}

/// A resumable DFS stack whose cursor backing follows observed depth. The
/// fixed directory is admitted before use; empty slabs stay allocated for
/// later roots, avoiding allocation churn while preserving the high-water
/// accounting. A contiguous fallback preserves the old full-depth admission
/// when the small slab directory would be the only reason to exceed a limit.
pub(super) struct FrameStack<C> {
    backing: FrameBacking<C>,
    len: usize,
    nodes: usize,
    workspace: usize,
    limit: usize,
}

impl<C> FrameStack<C> {
    pub(super) fn new(n: usize, mut workspace: usize, limit: usize) -> Result<Self> {
        let directory = mul(n.div_ceil(FRAME_SLAB), size_of::<Vec<Frame<C>>>())?;
        let first = add(directory, mul(n.min(FRAME_SLAB), size_of::<Frame<C>>())?)?;
        let flat = n
            .checked_mul(size_of::<Frame<C>>())
            .and_then(|bytes| workspace.checked_add(bytes));
        let use_flat = flat.is_some_and(|bytes| {
            bytes - workspace <= first
                || (bytes <= limit && bytes.checked_add(directory).is_none_or(|full| full > limit))
        });
        let backing = if use_flat {
            FrameBacking::Flat(reserved(n, &mut workspace, limit)?)
        } else {
            // The first slab is included in the initial admission, but is
            // allocated only on the first push, after cancellation checks.
            admit("kernel workspace bytes", add(workspace, first)?, limit)?;
            FrameBacking::Slabs(reserved(n.div_ceil(FRAME_SLAB), &mut workspace, limit)?)
        };
        Ok(Self {
            backing,
            len: 0,
            nodes: n,
            workspace,
            limit,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn workspace(&self) -> usize {
        self.workspace
    }

    pub(super) fn algorithm(&self) -> &'static str {
        match &self.backing {
            FrameBacking::Flat(_) => "strongly_connected_components_iterative_tarjan_cursor_flat",
            FrameBacking::Slabs(_) => {
                "strongly_connected_components_iterative_tarjan_cursor_slabs64"
            }
        }
    }

    pub(super) fn last(&self) -> Option<&Frame<C>> {
        let index = self.len.checked_sub(1)?;
        match &self.backing {
            FrameBacking::Flat(frames) => frames.last(),
            FrameBacking::Slabs(slabs) => slabs.get(index / FRAME_SLAB)?.last(),
        }
    }

    pub(super) fn last_mut(&mut self) -> Option<&mut Frame<C>> {
        let index = self.len.checked_sub(1)?;
        match &mut self.backing {
            FrameBacking::Flat(frames) => frames.last_mut(),
            FrameBacking::Slabs(slabs) => slabs.get_mut(index / FRAME_SLAB)?.last_mut(),
        }
    }

    pub(super) fn push(&mut self, frame: Frame<C>) -> Result<()> {
        if self.len >= self.nodes {
            return Err(ExecutionError::InvalidUpstreamResult.into());
        }
        match &mut self.backing {
            FrameBacking::Flat(frames) => frames.push(frame),
            FrameBacking::Slabs(slabs) => {
                let block = self.len / FRAME_SLAB;
                if block == slabs.len() {
                    let slab = reserved(
                        FRAME_SLAB.min(self.nodes - self.len),
                        &mut self.workspace,
                        self.limit,
                    )?;
                    // The directory already has capacity for every possible
                    // block, and each slab already has room for this frame.
                    slabs.push(slab);
                }
                slabs[block].push(frame);
            }
        }
        self.len += 1;
        Ok(())
    }

    pub(super) fn pop(&mut self) -> Option<Frame<C>> {
        let index = self.len.checked_sub(1)?;
        let frame = match &mut self.backing {
            FrameBacking::Flat(frames) => frames.pop(),
            FrameBacking::Slabs(slabs) => slabs.get_mut(index / FRAME_SLAB)?.pop(),
        }?;
        self.len = index;
        Some(frame)
    }
}

/// Borrow either a still-live row or the exact final logical EOF obligation.
/// The latter exists only after the physical row has already reported EOF;
/// it never suppresses a deferred source read or moves one ahead of a child.
pub(super) enum DfsRow<'a, C> {
    Live(&'a mut C),
    End(&'a mut SealedNeighborEnd),
}

enum DfsBacking<C> {
    Plain(FrameStack<C>),
    Compact {
        rows: FrameStack<C>,
        ancestors: FrameStack<Option<SealedNeighborEnd>>,
    },
}

/// Keep small ancestor entries separately from rows that still own compressed
/// decoder state. Both stores reuse the same checked slab allocator. Their
/// limits are narrowed against one another before every possible growth, so
/// the sum of actual retained capacities, including both slab directories,
/// remains inside the original workspace allowance.
///
/// Unknown cursors retain the original backing. Small graphs and allowances
/// that fit the old complete stack but not the compact stack's full-depth
/// overhead also retain it; compaction is not permission to weaken admission.
pub(super) struct DfsStack<C> {
    backing: DfsBacking<C>,
    base: usize,
    limit: usize,
}

impl<C: Cursor> DfsStack<C> {
    pub(super) fn new(n: usize, base: usize, limit: usize) -> Result<Self> {
        let available = limit.checked_sub(base);
        let minimum = frame_minimum::<C>(n)
            .ok()
            .zip(frame_minimum::<Option<SealedNeighborEnd>>(n).ok())
            .and_then(|(rows, ancestors)| rows.checked_add(ancestors));
        let plain_full = n.checked_mul(size_of::<Frame<C>>());
        let compact_full = plain_full.and_then(|rows| {
            n.checked_mul(size_of::<Frame<Option<SealedNeighborEnd>>>())
                .and_then(|ancestors| rows.checked_add(ancestors))
                .and_then(|bytes| {
                    n.div_ceil(FRAME_SLAB)
                        .checked_mul(2 * size_of::<Vec<Frame<C>>>())
                        .and_then(|directory| bytes.checked_add(directory))
                })
        });
        let compact = C::COMPACT_END
            && n > FRAME_SLAB
            && available.zip(minimum).is_some_and(|(room, minimum)| {
                minimum <= room
                    && !(plain_full.is_some_and(|bytes| bytes <= room)
                        && compact_full.is_none_or(|bytes| bytes > room))
            });
        let backing = if compact {
            let room = available.ok_or(ExecutionError::SizeOverflow)?;
            let row_minimum = frame_minimum::<C>(n)?;
            let ancestor_minimum = frame_minimum::<Option<SealedNeighborEnd>>(n)?;
            let rows = FrameStack::new(n, 0, room - ancestor_minimum)?;
            let ancestors = FrameStack::new(n, 0, room - row_minimum.max(rows.workspace()))?;
            DfsBacking::Compact { rows, ancestors }
        } else {
            DfsBacking::Plain(FrameStack::new(n, base, limit)?)
        };
        Ok(Self {
            backing,
            base,
            limit,
        })
    }

    pub(super) fn len(&self) -> usize {
        match &self.backing {
            DfsBacking::Plain(frames) => frames.len(),
            DfsBacking::Compact { ancestors, .. } => ancestors.len(),
        }
    }

    pub(super) fn workspace(&self) -> usize {
        match &self.backing {
            DfsBacking::Plain(frames) => frames.workspace(),
            DfsBacking::Compact { rows, ancestors } => {
                // Every allocation was admitted beside the other store.
                self.base + rows.workspace() + ancestors.workspace()
            }
        }
    }

    pub(super) fn algorithm(&self) -> &'static str {
        match &self.backing {
            DfsBacking::Plain(frames) => frames.algorithm(),
            DfsBacking::Compact { .. } => {
                "strongly_connected_components_iterative_tarjan_compact_ends_v1"
            }
        }
    }

    pub(super) fn last_vertex(&self) -> Option<usize> {
        match &self.backing {
            DfsBacking::Plain(frames) => frames.last().map(|frame| frame.vertex),
            DfsBacking::Compact { ancestors, .. } => ancestors.last().map(|frame| frame.vertex),
        }
    }

    pub(super) fn last_row(&mut self) -> Option<DfsRow<'_, C>> {
        match &mut self.backing {
            DfsBacking::Plain(frames) => {
                frames.last_mut().map(|frame| DfsRow::Live(&mut frame.row))
            }
            DfsBacking::Compact { rows, ancestors } => {
                let ancestor = ancestors.last_mut()?;
                match &mut ancestor.row {
                    Some(end) => Some(DfsRow::End(end)),
                    None => {
                        let frame = rows.last_mut()?;
                        debug_assert_eq!(frame.vertex, ancestor.vertex);
                        Some(DfsRow::Live(&mut frame.row))
                    }
                }
            }
        }
    }

    pub(super) fn next(
        &mut self,
        checkpoint: &mut impl FnMut() -> Result<()>,
    ) -> Result<Option<(usize, f64)>> {
        match self
            .last_row()
            .ok_or(ExecutionError::InvalidUpstreamResult)?
        {
            DfsRow::Live(row) => row.next(),
            DfsRow::End(end) => {
                // Synchronous pulls cannot leave a scheduling suspension.
                // The live guard still runs at the original final EOF point.
                match end.next_budgeted(&SealedScanBudget::new(usize::MAX), |_| checkpoint())? {
                    SealedScanStep::End => Ok(None),
                    SealedScanStep::Item(_) | SealedScanStep::Yield => {
                        Err(ExecutionError::InvalidUpstreamResult.into())
                    }
                }
            }
        }
    }

    pub(super) fn push(&mut self, frame: Frame<C>) -> Result<()> {
        match &mut self.backing {
            DfsBacking::Plain(frames) => frames.push(frame),
            DfsBacking::Compact { rows, ancestors } => {
                if ancestors.len() >= ancestors.nodes {
                    return Err(ExecutionError::InvalidUpstreamResult.into());
                }
                let vertex = frame.vertex;
                rows.limit = self.limit - self.base - ancestors.workspace();
                rows.push(frame)?;
                ancestors.limit = self.limit - self.base - rows.workspace();
                if let Err(error) = ancestors.push(Frame { vertex, row: None }) {
                    rows.pop();
                    return Err(error);
                }
                Ok(())
            }
        }
    }

    /// Call only after a successful row pull. This moves no source work and
    /// allocates nothing: a proved tail replaces its exhausted live row.
    pub(super) fn compact_last(&mut self) {
        if let DfsBacking::Compact { rows, ancestors } = &mut self.backing
            && let Some(ancestor) = ancestors.last_mut()
            && ancestor.row.is_none()
            && let Some(end) = rows.last().and_then(|frame| frame.row.drained_end())
        {
            let frame = rows.pop().expect("the live row supplied its EOF token");
            debug_assert_eq!(frame.vertex, ancestor.vertex);
            ancestor.row = Some(end);
        }
    }

    pub(super) fn pop(&mut self) -> Option<usize> {
        match &mut self.backing {
            DfsBacking::Plain(frames) => frames.pop().map(|frame| frame.vertex),
            DfsBacking::Compact { rows, ancestors } => {
                let frame = ancestors.pop()?;
                if frame.row.is_none() {
                    let row = rows.pop()?;
                    debug_assert_eq!(row.vertex, frame.vertex);
                }
                Some(frame.vertex)
            }
        }
    }
}

pub(super) fn work(n: usize, edges: usize, pass: usize, strong: bool) -> Result<usize> {
    let vertex_work = mul(n, 12)?;
    if strong {
        add(pass, vertex_work)
    } else {
        // Union-by-size bounds tree height by log2(n), even before path
        // halving. Include two finds per edge and a final find per vertex.
        let height = (usize::BITS - n.leading_zeros()) as usize;
        let finds = mul(add(n, mul(edges, 2)?)?, add(height, 1)?)?;
        add(pass, add(vertex_work, finds)?)
    }
}

fn root(
    parents: &mut [usize],
    mut vertex: usize,
    checkpoint: &mut impl FnMut() -> Result<()>,
) -> Result<usize> {
    while parents[vertex] != vertex {
        checkpoint()?;
        parents[vertex] = parents[parents[vertex]];
        vertex = parents[vertex];
    }
    Ok(vertex)
}

/// A sufficient, constant-time membership proof for one growing component.
/// Indirect descendants may still be scanned; no extra find, bitmap or sample
/// is needed. Root changes follow the same union-by-size decisions as parents.
#[derive(Default)]
pub(super) struct WeakSeed {
    pub(super) vertex: usize,
    degree: usize,
    representative: usize,
}

impl WeakSeed {
    pub(super) fn consider(&mut self, vertex: usize, degree: usize) {
        // Initialization visits canonical ordinals, so ties keep the minimum.
        if degree > self.degree {
            self.vertex = vertex;
            self.degree = degree;
            self.representative = vertex;
        }
    }

    pub(super) fn contains(&self, parents: &[usize], vertex: usize) -> bool {
        parents[vertex] == self.representative
    }

    pub(super) fn joined(&mut self, parent: usize, child: usize) {
        if self.representative == child {
            self.representative = parent;
        }
    }
}

pub(super) fn weak(
    graph: &impl Rows,
    admission: &ResultAdmission,
    checkpoint: &mut impl FnMut() -> Result<()>,
) -> Result<KernelOutput> {
    checkpoint()?;
    let n = graph.node_count();
    admission.rows(n)?;
    let mut parents = reserve(n)?;
    let mut sizes = reserve(n)?;
    let admitted = graph.has_validated_adjacency();
    let symmetric = admitted && graph.is_undirected();
    let mut remaining = if symmetric { 0 } else { n };
    let mut seed = WeakSeed::default();
    for vertex in 0..n {
        checkpoint()?;
        if symmetric {
            let degree = graph
                .degree(vertex)
                .ok_or(ExecutionError::InvalidUpstreamResult)?;
            if degree != 0 {
                remaining = add(remaining, 1)?;
            }
            seed.consider(vertex, degree);
        }
        parents.push(vertex);
        sizes.push(1usize);
    }
    let mut witness = ComplexityWitness {
        algorithm: "weakly_connected_components_union_find_seed_component_v3".to_owned(),
        complexity_claim:
            "O(|V| log(1+H) + (H+|V|) log(1+|V|)) compressed row visits and bounded union-find"
                .to_owned(),
        nodes_touched: 0,
        edges_scanned: 0,
        queue_peak: 0,
    };
    // Remaining counts eligible components: each successful union joins two,
    // so no union can take this count below one. Symmetric
    // zero-degree vertices cannot be endpoints; directed WCC includes ALL n.
    let first = (symmetric && n != 0).then_some(seed.vertex);
    let sources = first
        .into_iter()
        .chain((0..n).filter(move |&vertex| Some(vertex) != first));
    for source in sources {
        // Finish the current row before omitting later row opens entirely.
        if admitted && remaining <= 1 {
            break;
        }
        checkpoint()?;
        // Every omitted source belongs to the same monotonically growing
        // component. An edge between distinct final components cannot have
        // BOTH endpoints omitted: the other endpoint's symmetric row is read.
        // Directed WCC has no such reverse-incidence guarantee.
        if symmetric && Some(source) != first && seed.contains(&parents, source) {
            continue;
        }
        witness.nodes_touched = add(witness.nodes_touched, 1)?;
        let mut row = graph.open(source)?;
        while let Some((target, _)) = row.next()? {
            checkpoint()?;
            if target >= n {
                return Err(ExecutionError::InvalidUpstreamResult.into());
            }
            witness.edges_scanned = add(witness.edges_scanned, 1)?;
            let mut a = root(&mut parents, source, checkpoint)?;
            let mut b = root(&mut parents, target, checkpoint)?;
            if a == b {
                continue;
            }
            if sizes[a] < sizes[b] || (sizes[a] == sizes[b] && a > b) {
                std::mem::swap(&mut a, &mut b);
            }
            sizes[a] = add(sizes[a], sizes[b])?;
            parents[b] = a;
            seed.joined(a, b);
            remaining = remaining
                .checked_sub(1)
                .ok_or(ExecutionError::InvalidUpstreamResult)?;
        }
    }
    // First flatten ALL parents while they still form a forest. Reuse sizes
    // for minima only after union is complete; replacing roots with minima
    // before flattening would corrupt the forest for later finds.
    for vertex in 0..n {
        checkpoint()?;
        let representative = root(&mut parents, vertex, checkpoint)?;
        parents[vertex] = representative;
    }
    for size in &mut sizes {
        checkpoint()?;
        *size = usize::MAX;
    }
    for (vertex, &representative) in parents.iter().enumerate() {
        checkpoint()?;
        sizes[representative] = sizes[representative].min(vertex);
    }
    for representative in &mut parents {
        checkpoint()?;
        *representative = sizes[*representative];
    }
    checkpoint()?;
    Ok(KernelOutput {
        values: KernelValues::Components(parents),
        row_count: n,
        witness,
    })
}

pub(super) fn strong<G: Rows>(
    graph: &G,
    admission: &ResultAdmission,
    max_workspace: usize,
    checkpoint: &mut impl FnMut() -> Result<()>,
) -> Result<(KernelOutput, usize)> {
    checkpoint()?;
    let n = graph.node_count();
    admission.rows(n)?;
    let mut workspace = 0;
    let mut indices = reserved(n, &mut workspace, max_workspace)?;
    let mut lowlinks = reserved(n, &mut workspace, max_workspace)?;
    let mut on_stack = reserved(n, &mut workspace, max_workspace)?;
    let mut labels = reserved(n, &mut workspace, max_workspace)?;
    let mut members = reserved(n, &mut workspace, max_workspace)?;
    let mut frames: DfsStack<G::Cursor<'_>> = DfsStack::new(n, workspace, max_workspace)?;
    for _ in 0..n {
        checkpoint()?;
        indices.push(usize::MAX);
        lowlinks.push(usize::MAX);
        on_stack.push(false);
        labels.push(usize::MAX);
    }
    let mut next_index = 0usize;
    let mut witness = ComplexityWitness {
        algorithm: frames.algorithm().to_owned(),
        complexity_claim: "O(|V| * (1+log(1+H)) + H log(1+|V|)) compressed row visits".to_owned(),
        // queue_peak records active resumable DFS frames, not a BFS queue.
        nodes_touched: 0,
        edges_scanned: 0,
        queue_peak: 0,
    };
    for seed in 0..n {
        checkpoint()?;
        if indices[seed] != usize::MAX {
            continue;
        }
        let row = graph.open(seed)?;
        indices[seed] = next_index;
        lowlinks[seed] = next_index;
        next_index = add(next_index, 1)?;
        on_stack[seed] = true;
        members.push(seed);
        frames.push(Frame { vertex: seed, row })?;
        witness.nodes_touched = add(witness.nodes_touched, 1)?;
        witness.queue_peak = witness.queue_peak.max(frames.len());
        while let Some(source) = frames.last_vertex() {
            checkpoint()?;
            let next = frames.next(checkpoint)?;
            frames.compact_last();
            match next {
                Some((target, _)) => {
                    checkpoint()?;
                    let index = *indices
                        .get(target)
                        .ok_or(ExecutionError::InvalidUpstreamResult)?;
                    witness.edges_scanned = add(witness.edges_scanned, 1)?;
                    if index == usize::MAX {
                        let row = graph.open(target)?;
                        indices[target] = next_index;
                        lowlinks[target] = next_index;
                        next_index = add(next_index, 1)?;
                        on_stack[target] = true;
                        members.push(target);
                        frames.push(Frame {
                            vertex: target,
                            row,
                        })?;
                        witness.nodes_touched = add(witness.nodes_touched, 1)?;
                        witness.queue_peak = witness.queue_peak.max(frames.len());
                    } else if on_stack[target] {
                        lowlinks[source] = lowlinks[source].min(index);
                    }
                }
                None => {
                    frames.pop();
                    if lowlinks[source] == indices[source] {
                        // This component is a contiguous suffix. Scan it twice
                        // to find the minimum and assign labels, with no extra
                        // member vector and no uncheckpointed reverse search.
                        let mut start = members.len();
                        let mut minimum = source;
                        loop {
                            checkpoint()?;
                            start = start
                                .checked_sub(1)
                                .ok_or(ExecutionError::InvalidUpstreamResult)?;
                            let member = members[start];
                            minimum = minimum.min(member);
                            if member == source {
                                break;
                            }
                        }
                        for &member in &members[start..] {
                            checkpoint()?;
                            labels[member] = minimum;
                            on_stack[member] = false;
                        }
                        members.truncate(start);
                    }
                    if let Some(parent) = frames.last_vertex() {
                        lowlinks[parent] = lowlinks[parent].min(lowlinks[source]);
                    }
                }
            }
        }
    }
    for &label in &labels {
        checkpoint()?;
        if label == usize::MAX {
            return Err(ExecutionError::InvalidUpstreamResult.into());
        }
    }
    checkpoint()?;
    Ok((
        KernelOutput {
            values: KernelValues::Components(labels),
            row_count: n,
            witness,
        },
        frames.workspace(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    #[derive(Default)]
    struct DfsTrace {
        events: RefCell<Vec<(u8, usize)>>,
        failure: Cell<Option<usize>>,
    }

    impl DfsTrace {
        fn event(&self, kind: u8, source: usize) -> Result<()> {
            let mut events = self.events.borrow_mut();
            events.push((kind, source));
            if self.failure.get() == Some(events.len()) {
                Err(super::super::Error::Source(
                    crate::SealedProjectionError::UnknownOrdinal(events.len()),
                ))
            } else {
                Ok(())
            }
        }

        fn checkpoint(&self) -> Result<()> {
            self.event(0, usize::MAX)
        }

        fn reset(&self, failure: Option<usize>) {
            self.events.borrow_mut().clear();
            self.failure.set(failure);
        }
    }

    struct DrainedRows<const COMPACT: bool> {
        rows: Vec<Vec<usize>>,
        trace: DfsTrace,
    }

    struct DrainedRow<'a, const COMPACT: bool> {
        source: usize,
        row: std::slice::Iter<'a, usize>,
        trace: &'a DfsTrace,
        raw_finished: bool,
        finished: bool,
        // Represent the sizeable physical decoder that a real compressed
        // cursor retains, independently of the compact stack's own layout.
        _decoder: [u8; 384],
    }

    impl<const COMPACT: bool> Cursor for DrainedRow<'_, COMPACT> {
        const COMPACT_END: bool = COMPACT;

        fn drained_end(&self) -> Option<SealedNeighborEnd> {
            (self.raw_finished && !self.finished).then_some(SealedNeighborEnd::pending_for_test())
        }

        fn next(&mut self) -> Result<Option<(usize, f64)>> {
            if self.finished {
                return Ok(None);
            }
            self.trace.checkpoint()?;
            if let Some(&target) = self.row.next() {
                self.trace.event(1, self.source)?;
                if self.row.len() == 0 {
                    // A complete reduced neighbor requires physical EOF
                    // before it can escape. The later logical EOF pull is a
                    // separate live checkpoint, just as in the real cursor.
                    self.trace.event(2, self.source)?;
                    self.raw_finished = true;
                }
                Ok(Some((target, 1.0)))
            } else {
                if !self.raw_finished {
                    self.trace.event(2, self.source)?;
                    self.raw_finished = true;
                }
                self.finished = true;
                Ok(None)
            }
        }
    }

    impl<const COMPACT: bool> Rows for DrainedRows<COMPACT> {
        type Cursor<'a> = DrainedRow<'a, COMPACT>;

        fn node_count(&self) -> usize {
            self.rows.len()
        }

        fn degree(&self, source: usize) -> Option<usize> {
            self.rows.get(source).map(Vec::len)
        }

        fn open(&self, source: usize) -> Result<Self::Cursor<'_>> {
            self.trace.event(3, source)?;
            Ok(DrainedRow {
                source,
                row: self.rows[source].iter(),
                trace: &self.trace,
                raw_finished: false,
                finished: false,
                _decoder: [0; 384],
            })
        }
    }

    fn drained_chain<const COMPACT: bool>(n: usize, cycle: bool) -> DrainedRows<COMPACT> {
        DrainedRows {
            rows: (0..n)
                .map(|source| {
                    if source + 1 < n {
                        vec![source + 1]
                    } else if cycle && n != 0 {
                        vec![0]
                    } else {
                        vec![]
                    }
                })
                .collect(),
            trace: DfsTrace::default(),
        }
    }

    #[test]
    fn compact_scc_preserves_the_entire_dfs_trace_and_reuses_one_live_cursor_slab() {
        let n = 257;
        for cycle in [false, true] {
            let plain = drained_chain::<false>(n, cycle);
            let compact = drained_chain::<true>(n, cycle);
            let (expected, old_peak) =
                strong(&plain, &strong_admission(n), usize::MAX, &mut || {
                    plain.trace.checkpoint()
                })
                .unwrap();
            let (actual, peak) = strong(&compact, &strong_admission(n), usize::MAX, &mut || {
                compact.trace.checkpoint()
            })
            .unwrap();
            assert_eq!(*compact.trace.events.borrow(), *plain.trace.events.borrow());
            let KernelValues::Components(expected) = expected.values else {
                panic!("components")
            };
            let KernelValues::Components(actual_labels) = actual.values else {
                panic!("components")
            };
            assert_eq!(actual_labels, expected);
            assert_eq!(actual_labels, strong_reference(&compact.rows));
            assert_eq!(actual.witness.queue_peak, n);
            assert!(actual.witness.algorithm.ends_with("_compact_ends_v1"));
            assert!(peak * 2 < old_peak, "compact={peak}, old={old_peak}");

            // The allowance is an upper bound, not a promise to use one
            // backing layout. A tighter cap may select flat ancestor storage
            // and save its slab directory, so peak - 1 may validly succeed.
            for limit in [peak, peak - 1] {
                compact.trace.reset(None);
                match strong(&compact, &strong_admission(n), limit, &mut || {
                    compact.trace.checkpoint()
                }) {
                    Ok((bounded, bounded_peak)) => {
                        assert!(bounded_peak <= limit);
                        let KernelValues::Components(labels) = bounded.values else {
                            panic!("components")
                        };
                        assert_eq!(labels, expected);
                        assert_eq!(bounded.witness.queue_peak, n);
                        assert_eq!(*compact.trace.events.borrow(), *plain.trace.events.borrow());
                    }
                    Err(super::super::Error::Execution(ExecutionError::LimitExceeded {
                        resource: "kernel workspace bytes",
                        ..
                    })) if limit < peak => {}
                    Err(error) => panic!("unexpected bounded-stack refusal: {error:?}"),
                }
            }
            compact.trace.reset(None);
            // These four usize arrays and one Boolean array are mandatory
            // under every stack layout. Refuse before any source row opens.
            let array_minimum = n * (4 * size_of::<usize>() + size_of::<bool>());
            assert!(matches!(
                strong(
                    &compact,
                    &strong_admission(n),
                    array_minimum - 1,
                    &mut || compact.trace.checkpoint()
                ),
                Err(super::super::Error::Execution(
                    ExecutionError::LimitExceeded {
                        resource: "kernel workspace bytes",
                        ..
                    }
                ))
            ));
            assert!(
                compact
                    .trace
                    .events
                    .borrow()
                    .iter()
                    .all(|&(kind, _)| kind != 3)
            );
        }
    }

    #[test]
    fn compact_scc_keeps_live_branch_rows_and_every_source_or_checkpoint_refusal() {
        let n = 65;
        let mut plain = drained_chain::<false>(n, true);
        // The first row retains unread work across a deep child. Other rows
        // mix already visited neighbors with the last new child, so both live
        // and compact ancestors must resume in the original DFS order.
        plain.rows[0].push(n - 1);
        for source in (4..n - 1).step_by(7) {
            plain.rows[source].insert(0, source - 3);
        }
        let compact = DrainedRows::<true> {
            rows: plain.rows.clone(),
            trace: DfsTrace::default(),
        };
        let (expected, _) = strong(&plain, &strong_admission(n), usize::MAX, &mut || {
            plain.trace.checkpoint()
        })
        .unwrap();
        let (actual, _) = strong(&compact, &strong_admission(n), usize::MAX, &mut || {
            compact.trace.checkpoint()
        })
        .unwrap();
        assert_eq!(*compact.trace.events.borrow(), *plain.trace.events.borrow());
        let KernelValues::Components(expected) = expected.values else {
            panic!("components")
        };
        let KernelValues::Components(actual) = actual.values else {
            panic!("components")
        };
        assert_eq!(actual, expected);
        assert_eq!(actual, strong_reference(&compact.rows));
        let checkpoints = compact.trace.events.borrow().len();
        for failure in 1..=checkpoints {
            plain.trace.reset(Some(failure));
            compact.trace.reset(Some(failure));
            for result in [
                strong(&plain, &strong_admission(n), usize::MAX, &mut || {
                    plain.trace.checkpoint()
                }),
                strong(&compact, &strong_admission(n), usize::MAX, &mut || {
                    compact.trace.checkpoint()
                }),
            ] {
                assert!(matches!(
                    result,
                    Err(super::super::Error::Source(
                        crate::SealedProjectionError::UnknownOrdinal(at)
                    )) if at == failure
                ));
            }
            assert_eq!(*compact.trace.events.borrow(), *plain.trace.events.borrow());
        }
        compact.trace.reset(None);
        let (reused, _) = strong(&compact, &strong_admission(n), usize::MAX, &mut || {
            compact.trace.checkpoint()
        })
        .unwrap();
        let KernelValues::Components(reused) = reused.values else {
            panic!("components")
        };
        assert_eq!(reused, expected);
    }

    struct CountedRows {
        rows: Vec<Vec<usize>>,
        symmetric: bool,
        admitted: bool,
        opened: Cell<usize>,
        visited: Cell<usize>,
    }
    struct CountedRow<'a> {
        row: std::slice::Iter<'a, usize>,
        visited: &'a Cell<usize>,
    }
    impl Cursor for CountedRow<'_> {
        fn next(&mut self) -> Result<Option<(usize, f64)>> {
            Ok(self.row.next().map(|&neighbor| {
                self.visited.set(self.visited.get() + 1);
                (neighbor, -1.0)
            }))
        }
    }
    impl Rows for CountedRows {
        type Cursor<'a> = CountedRow<'a>;
        fn node_count(&self) -> usize {
            self.rows.len()
        }
        fn degree(&self, source: usize) -> Option<usize> {
            self.rows.get(source).map(Vec::len)
        }
        fn has_validated_adjacency(&self) -> bool {
            self.admitted
        }
        fn is_undirected(&self) -> bool {
            self.symmetric
        }
        fn open(&self, source: usize) -> Result<CountedRow<'_>> {
            self.opened.set(self.opened.get() + 1);
            Ok(CountedRow {
                row: self
                    .rows
                    .get(source)
                    .ok_or(ExecutionError::InvalidUpstreamResult)?
                    .iter(),
                visited: &self.visited,
            })
        }
    }
    fn counted(rows: Vec<Vec<usize>>, symmetric: bool) -> CountedRows {
        // The test provider earns the same omission preconditions as the
        // production constructor instead of treating directedness as proof.
        for (source, row) in rows.iter().enumerate() {
            for &target in row {
                assert!(target < rows.len());
                if symmetric {
                    assert_eq!(
                        row.iter().filter(|&&vertex| vertex == target).count(),
                        rows[target]
                            .iter()
                            .filter(|&&vertex| vertex == source)
                            .count()
                    );
                }
            }
        }
        CountedRows {
            rows,
            symmetric,
            admitted: true,
            opened: Cell::new(0),
            visited: Cell::new(0),
        }
    }
    fn execute(graph: &CountedRows) -> KernelOutput {
        let admission = ResultAdmission {
            row_bytes: 0,
            column_bytes: 0,
            max_rows: graph.node_count(),
            max_bytes: 0,
            delivery: super::super::Delivery::Collected,
        };
        let output = weak(graph, &admission, &mut || Ok(())).unwrap();
        assert_eq!(output.witness.nodes_touched, graph.opened.get());
        assert_eq!(output.witness.edges_scanned, graph.visited.get());
        output
    }

    #[test]
    fn complete_undirected_population_skips_remaining_rows_but_keeps_isolates() {
        let (n, active) = (129, 65);
        let rows: Vec<_> = (0..n)
            .map(|source| {
                if source < active {
                    (0..active).filter(|&target| target != source).collect()
                } else {
                    Vec::new()
                }
            })
            .collect();
        for symmetric in [false, true] {
            let graph = counted(rows.clone(), symmetric);
            let output = execute(&graph);
            let KernelValues::Components(labels) = output.values else {
                panic!("components")
            };
            let expected: Vec<_> = (0..n)
                .map(|vertex| if vertex < active { 0 } else { vertex })
                .collect();
            assert_eq!(labels, expected);
            if symmetric {
                assert_eq!(graph.opened.get(), 1);
                assert_eq!(graph.visited.get(), active - 1);
            } else {
                // Outdegree zero does not prove a directed vertex isolated.
                assert_eq!(graph.opened.get(), n);
                assert_eq!(graph.visited.get(), active * (active - 1));
            }
        }
    }

    #[test]
    fn directed_sinks_and_late_incoming_bridges_remain_in_completion_population() {
        let n = 65;
        let mut forward = vec![Vec::new(); n];
        forward[0] = (1..n).collect();
        let mut reversed = vec![Vec::new(); n];
        for row in &mut reversed[1..] {
            row.push(0);
        }
        for (rows, opened) in [(forward, 1), (reversed, n)] {
            let graph = counted(rows, false);
            let output = execute(&graph);
            let KernelValues::Components(labels) = output.values else {
                panic!("components")
            };
            assert_eq!(labels, vec![0; n]);
            assert_eq!(graph.opened.get(), opened);
            assert_eq!(graph.visited.get(), n - 1);
        }
    }

    #[test]
    fn seed_component_skips_only_proven_rows_in_disconnected_and_loop_populations() {
        let n = 65;
        let rows: Vec<_> = (0..n)
            .map(|source| {
                if source == n - 1 {
                    vec![source]
                } else {
                    (0..n - 1)
                        .filter(|&target| source / 32 == target / 32 && source != target)
                        .collect()
                }
            })
            .collect();
        let graph = counted(rows, true);
        let output = execute(&graph);
        let KernelValues::Components(labels) = output.values else {
            panic!("components")
        };
        assert_eq!(
            labels,
            (0..n)
                .map(|vertex| if vertex < 32 {
                    0
                } else if vertex < 64 {
                    32
                } else {
                    64
                })
                .collect::<Vec<_>>()
        );
        // The seed clique needs only its first row. Every row in the other
        // clique and the loop-only component remains outside the seed proof.
        assert_eq!(graph.opened.get(), 1 + 32 + 1);
        assert_eq!(graph.visited.get(), 31 + 32 * 31 + 1);
        for (rows, labels) in [
            (vec![], vec![]),
            (vec![vec![]], vec![0]),
            (vec![vec![0]], vec![0]),
        ] {
            for symmetric in [false, true] {
                let graph = counted(rows.clone(), symmetric);
                let output = execute(&graph);
                let KernelValues::Components(actual) = output.values else {
                    panic!("components")
                };
                assert_eq!(actual, labels);
                assert_eq!(graph.opened.get(), 0);
                assert_eq!(graph.visited.get(), 0);
            }
        }
    }

    fn reference(rows: &[Vec<usize>]) -> Vec<usize> {
        let mut labels = vec![usize::MAX; rows.len()];
        for source in 0..rows.len() {
            if labels[source] != usize::MAX {
                continue;
            }
            labels[source] = source;
            let mut queue = std::collections::VecDeque::from([source]);
            while let Some(vertex) = queue.pop_front() {
                for &target in &rows[vertex] {
                    if labels[target] == usize::MAX {
                        labels[target] = source;
                        queue.push_back(target);
                    }
                }
            }
        }
        labels
    }

    #[test]
    fn every_five_vertex_undirected_topology_matches_independent_reachability() {
        let n = 5;
        let pairs: Vec<_> = (0..n)
            .flat_map(|left| (left + 1..n).map(move |right| (left, right)))
            .collect();
        for mask in 0usize..1 << pairs.len() {
            for loops in [false, true] {
                let mut rows = vec![Vec::new(); n];
                for (bit, &(left, right)) in pairs.iter().enumerate() {
                    if mask & (1 << bit) != 0 {
                        rows[left].push(right);
                        rows[right].push(left);
                    }
                }
                if loops {
                    for (vertex, row) in rows.iter_mut().enumerate() {
                        row.push(vertex);
                    }
                }
                for row in &mut rows {
                    row.sort_unstable();
                }
                let expected = reference(&rows);
                for duplicates in [false, true] {
                    let expanded: Vec<Vec<usize>> = rows
                        .iter()
                        .map(|row| {
                            row.iter()
                                .flat_map(|&target| {
                                    std::iter::repeat_n(target, if duplicates { 2 } else { 1 })
                                })
                                .collect()
                        })
                        .collect();
                    for order in ["ascending", "reversed", "rotated"] {
                        let mut ordered = expanded.clone();
                        for (source, row) in ordered.iter_mut().enumerate() {
                            if order == "reversed" {
                                row.reverse();
                            } else if order == "rotated" && !row.is_empty() {
                                let shift = (source + 1) % row.len();
                                row.rotate_left(shift);
                            }
                        }
                        assert_eq!(reference(&ordered), expected);
                        let arcs: usize = ordered.iter().map(Vec::len).sum();
                        for admitted in [false, true] {
                            let mut graph = counted(ordered.clone(), true);
                            graph.admitted = admitted;
                            let KernelValues::Components(actual) = execute(&graph).values else {
                                panic!("components")
                            };
                            assert_eq!(
                                actual, expected,
                                "mask={mask}, loops={loops}, duplicates={duplicates}, order={order}, admitted={admitted}"
                            );
                            assert!(graph.opened.get() <= n);
                            assert!(graph.visited.get() <= arcs);
                            if !admitted {
                                assert_eq!(graph.opened.get(), n);
                                assert_eq!(graph.visited.get(), arcs);
                            }
                            // Bounded receipts for isolates/disconnected rows
                            // and a highest-ordinal hub. Every mask is asserted;
                            // only these three representatives print full labels.
                            if matches!(mask, 0 | 1 | 840) {
                                let opened = graph.opened.get();
                                let visited = graph.visited.get();
                                println!(
                                    r#"{{"check":"component_partition_model","source_kind":"immutable_library_rows","source_root":null,"seed":null,"case_id":{mask},"vertices":{n},"symmetric":true,"loops":{loops},"duplicate_incidences":{duplicates},"row_order":"{order}","admitted":{admitted},"expected":{expected:?},"actual":{actual:?},"ops":{{"opened_rows":{opened},"visited_incidences":{visited},"available_incidences":{arcs}}},"fault":null,"terminal":"ok"}}"#
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn unadmitted_rows_cannot_hide_invalid_targets_after_connectivity_is_proven() {
        for rows in [
            vec![vec![usize::MAX]],
            vec![vec![1, 2], vec![], vec![usize::MAX]],
        ] {
            for symmetric in [false, true] {
                let graph = CountedRows {
                    rows: rows.clone(),
                    symmetric,
                    admitted: false,
                    opened: Cell::new(0),
                    visited: Cell::new(0),
                };
                let admission = ResultAdmission {
                    row_bytes: 0,
                    column_bytes: 0,
                    max_rows: graph.node_count(),
                    max_bytes: 0,
                    delivery: super::super::Delivery::Collected,
                };
                assert!(matches!(
                    weak(&graph, &admission, &mut || Ok(())),
                    Err(super::super::FnxSealedExecutionError::Execution(
                        ExecutionError::InvalidUpstreamResult
                    ))
                ));
                assert_eq!(graph.opened.get(), rows.len());
            }
        }
    }

    #[test]
    fn unadmitted_symmetric_hint_does_not_hide_a_one_way_bridge() {
        let graph = CountedRows {
            rows: vec![vec![1], vec![2], vec![], vec![]],
            symmetric: true,
            admitted: false,
            opened: Cell::new(0),
            visited: Cell::new(0),
        };
        let KernelValues::Components(labels) = execute(&graph).values else {
            panic!("components")
        };
        assert_eq!(labels, vec![0, 0, 0, 3]);
        assert_eq!(graph.opened.get(), 4);
        assert_eq!(graph.visited.get(), 2);
    }

    #[test]
    fn maximum_degree_seed_avoids_leaf_scans_for_early_and_late_stars() {
        let n = 1_025;
        for center in [0, n / 2, n - 1] {
            let mut rows = vec![Vec::new(); n];
            for leaf in 0..n {
                if leaf != center {
                    rows[center].push(leaf);
                    rows[leaf].push(center);
                }
            }
            for admitted in [false, true] {
                let mut graph = counted(rows.clone(), true);
                graph.admitted = admitted;
                let KernelValues::Components(actual) = execute(&graph).values else {
                    panic!("components")
                };
                assert_eq!(actual, vec![0; n]);
                if admitted {
                    assert_eq!(graph.opened.get(), 1, "center={center}");
                    assert_eq!(graph.visited.get(), n - 1, "center={center}");
                } else {
                    assert_eq!(graph.opened.get(), n, "center={center}");
                    assert_eq!(graph.visited.get(), 2 * (n - 1), "center={center}");
                }
            }
        }
    }

    fn strong_admission(n: usize) -> ResultAdmission {
        ResultAdmission {
            row_bytes: 0,
            column_bytes: 0,
            max_rows: n,
            max_bytes: 0,
            delivery: super::super::Delivery::Collected,
        }
    }

    // A separate reachability closure establishes mutual reachability without
    // using discovery indices, lowlinks or Tarjan stack membership.
    fn strong_reference(rows: &[Vec<usize>]) -> Vec<usize> {
        let n = rows.len();
        let mut reach = vec![vec![false; n]; n];
        for (source, reachable) in reach.iter_mut().enumerate() {
            reachable[source] = true;
            let mut queue = std::collections::VecDeque::from([source]);
            while let Some(vertex) = queue.pop_front() {
                for &target in &rows[vertex] {
                    if !reachable[target] {
                        reachable[target] = true;
                        queue.push_back(target);
                    }
                }
            }
        }
        (0..n)
            .map(|vertex| {
                (0..n)
                    .find(|&other| reach[vertex][other] && reach[other][vertex])
                    .unwrap()
            })
            .collect()
    }

    #[test]
    fn scc_slab_boundaries_match_independent_mutual_reachability() {
        for n in [0, 1, 2, 63, 64, 65, 127, 128, 129, 257] {
            for shape in ["isolates", "pairs", "path", "cycle", "bridged_cycles"] {
                let mut rows = vec![Vec::new(); n];
                for (source, row) in rows.iter_mut().enumerate() {
                    match shape {
                        "pairs" if (source ^ 1) < n => row.push(source ^ 1),
                        "path" | "cycle" if source + 1 < n => row.push(source + 1),
                        "cycle" => row.push(0),
                        "bridged_cycles" => {
                            row.push(source - source % 3);
                            if source + 1 < n {
                                row.push(source + 1);
                            }
                        }
                        _ => {}
                    }
                }
                // Reversal changes DFS depth and ordering, but not the SCCs.
                let mut reversed = vec![Vec::new(); n];
                for (source, row) in rows.iter().enumerate() {
                    for &target in row {
                        reversed[target].push(source);
                    }
                }
                let expected = strong_reference(&rows);
                for rows in [rows, reversed] {
                    let graph = counted(rows, false);
                    let (output, peak) =
                        strong(&graph, &strong_admission(n), usize::MAX, &mut || Ok(())).unwrap();
                    let KernelValues::Components(actual) = output.values else {
                        panic!("components")
                    };
                    assert_eq!(actual, expected, "n={n}, shape={shape}");
                    assert_eq!(output.witness.nodes_touched, n);
                    assert_eq!(graph.opened.get(), n, "SCC still opens every source row");
                    assert_eq!(output.witness.edges_scanned, graph.visited.get());
                    let frames = size_of::<Frame<CountedRow<'_>>>();
                    let directory =
                        n.div_ceil(FRAME_SLAB) * size_of::<Vec<Frame<CountedRow<'_>>>>();
                    let slots = output.witness.queue_peak.div_ceil(FRAME_SLAB) * FRAME_SLAB;
                    let backing = if output.witness.algorithm.ends_with("_slabs64") {
                        directory + slots.min(n) * frames
                    } else {
                        n * frames
                    };
                    assert_eq!(peak, strong_arrays(n).unwrap() + backing);
                }
            }
        }
    }

    #[test]
    fn shallow_scc_fits_a_budget_below_full_cursor_reservation() {
        let n = 4_097;
        for pairs in [false, true] {
            let rows: Vec<Vec<_>> = (0..n)
                .map(|source| {
                    if pairs && (source ^ 1) < n {
                        vec![source ^ 1]
                    } else {
                        vec![]
                    }
                })
                .collect();
            let graph = counted(rows, false);
            let minimum = strong_arrays(n).unwrap() + frame_minimum::<CountedRow<'_>>(n).unwrap();
            let old = strong_arrays(n).unwrap() + n * size_of::<Frame<CountedRow<'_>>>();
            assert!(minimum < old);
            let (output, peak) =
                strong(&graph, &strong_admission(n), minimum, &mut || Ok(())).unwrap();
            assert_eq!(peak, minimum);
            assert_eq!(output.witness.queue_peak, if pairs { 2 } else { 1 });
            let KernelValues::Components(labels) = output.values else {
                panic!("components")
            };
            assert_eq!(
                labels,
                (0..n)
                    .map(|vertex| if pairs { vertex - vertex % 2 } else { vertex })
                    .collect::<Vec<_>>()
            );
            graph.opened.set(0);
            assert!(matches!(
                strong(&graph, &strong_admission(n), minimum - 1, &mut || Ok(())),
                Err(super::super::FnxSealedExecutionError::Execution(
                    ExecutionError::LimitExceeded {
                        resource: "kernel workspace bytes",
                        ..
                    }
                ))
            ));
            assert_eq!(
                graph.opened.get(),
                0,
                "initial workspace refusal precedes row opens"
            );
        }
    }

    #[test]
    fn frame_slabs_reuse_backing_across_roots_and_round_depth_only() {
        let n = 1_025;
        let base = 117;
        let mut frames = FrameStack::<usize>::new(n, base, usize::MAX).unwrap();
        assert!(frames.algorithm().ends_with("_slabs64"));
        let directory = n.div_ceil(FRAME_SLAB) * size_of::<Vec<Frame<usize>>>();
        assert_eq!(frames.workspace(), base + directory);
        let mut high_water = 0;
        for depth in [1, 63, 64, 65, 2, 127, 128, 129, 1, n] {
            for vertex in 0..depth {
                frames
                    .push(Frame {
                        vertex,
                        row: vertex,
                    })
                    .unwrap();
                assert_eq!(frames.len(), vertex + 1);
                assert_eq!(frames.last_mut().unwrap().row, vertex);
            }
            high_water = high_water.max(depth);
            let slots = (high_water.div_ceil(FRAME_SLAB) * FRAME_SLAB).min(n);
            let peak = base + directory + slots * size_of::<Frame<usize>>();
            assert_eq!(frames.workspace(), peak);
            for vertex in (0..depth).rev() {
                assert_eq!(frames.last().unwrap().vertex, vertex);
                assert_eq!(frames.pop().unwrap().row, vertex);
            }
            assert!(frames.pop().is_none());
            assert!(frames.last_mut().is_none());
            assert_eq!(
                frames.workspace(),
                peak,
                "empty slabs are reused at later roots"
            );
        }
    }

    #[test]
    fn full_depth_flat_fallback_preserves_old_budget_and_slab_growth_refuses_exactly() {
        let n = 129;
        let base = 41;
        let width = size_of::<Frame<[u8; 512]>>();
        let old = base + n * width;
        let mut flat = FrameStack::new(n, base, old).unwrap();
        assert!(flat.algorithm().ends_with("_flat"));
        for vertex in 0..n {
            flat.push(Frame {
                vertex,
                row: [0u8; 512],
            })
            .unwrap();
        }
        assert_eq!(flat.workspace(), old);
        assert_eq!(flat.len(), n);
        assert!(
            flat.push(Frame {
                vertex: n,
                row: [0u8; 512]
            })
            .is_err()
        );
        assert_eq!(flat.len(), n);
        let mut slabs = FrameStack::new(n, base, old - 1).unwrap();
        assert!(slabs.algorithm().ends_with("_slabs64"));
        for vertex in 0..128 {
            slabs
                .push(Frame {
                    vertex,
                    row: [0u8; 512],
                })
                .unwrap();
        }
        let peak = slabs.workspace();
        assert!(matches!(
            slabs.push(Frame {
                vertex: 128,
                row: [0u8; 512]
            }),
            Err(super::super::FnxSealedExecutionError::Execution(
                ExecutionError::LimitExceeded {
                    resource: "kernel workspace bytes",
                    ..
                }
            ))
        ));
        assert_eq!(slabs.len(), 128);
        assert_eq!(slabs.last().unwrap().vertex, 127);
        assert_eq!(
            slabs.workspace(),
            peak,
            "refusal cannot retain an unadmitted slab"
        );
        for vertex in (0..128).rev() {
            assert_eq!(slabs.pop().unwrap().vertex, vertex);
        }
        // A shallower subsequent root still fits the existing backing.
        slabs
            .push(Frame {
                vertex: 0,
                row: [0u8; 512],
            })
            .unwrap();
        assert_eq!(slabs.workspace(), peak);
    }

    #[test]
    fn slab_scc_preserves_every_checkpoint_refusal_across_deep_resumptions() {
        let n = 129;
        let rows: Vec<_> = (0..n)
            .map(|vertex| vec![(vertex + 1) % n, vertex])
            .collect();
        let mut count = 0;
        let (output, _) = strong(
            &counted(rows.clone(), false),
            &strong_admission(n),
            usize::MAX,
            &mut || {
                count += 1;
                Ok(())
            },
        )
        .unwrap();
        assert!(output.witness.algorithm.ends_with("_slabs64"));
        assert_eq!(output.witness.queue_peak, n);
        for stop in 1..=count {
            let mut seen = 0;
            let result = strong(
                &counted(rows.clone(), false),
                &strong_admission(n),
                usize::MAX,
                &mut || {
                    seen += 1;
                    if seen == stop {
                        Err(ExecutionError::InvalidUpstreamResult.into())
                    } else {
                        Ok(())
                    }
                },
            );
            assert!(result.is_err(), "stop={stop}");
            assert_eq!(seen, stop, "no checkpoint after refusal");
        }
    }

    #[test]
    fn slab_scc_stops_at_every_row_open_pull_and_eof_failure() {
        struct FaultRows<'a> {
            graph: &'a CountedRows,
            calls: Cell<usize>,
            stop: usize,
        }
        struct FaultRow<'a> {
            row: CountedRow<'a>,
            calls: &'a Cell<usize>,
            stop: usize,
        }
        fn event(calls: &Cell<usize>, stop: usize) -> Result<()> {
            calls.set(calls.get() + 1);
            if calls.get() == stop {
                Err(ExecutionError::InvalidUpstreamResult.into())
            } else {
                Ok(())
            }
        }
        impl Cursor for FaultRow<'_> {
            fn next(&mut self) -> Result<Option<(usize, f64)>> {
                event(self.calls, self.stop)?;
                self.row.next()
            }
        }
        impl Rows for FaultRows<'_> {
            type Cursor<'a>
                = FaultRow<'a>
            where
                Self: 'a;
            fn node_count(&self) -> usize {
                self.graph.node_count()
            }
            fn degree(&self, source: usize) -> Option<usize> {
                self.graph.degree(source)
            }
            fn open(&self, source: usize) -> Result<FaultRow<'_>> {
                event(&self.calls, self.stop)?;
                Ok(FaultRow {
                    row: self.graph.open(source)?,
                    calls: &self.calls,
                    stop: self.stop,
                })
            }
        }
        let n = 129;
        let rows: Vec<_> = (0..n)
            .map(|vertex| vec![(vertex + 1) % n, vertex])
            .collect();
        let graph = counted(rows, false);
        let source = FaultRows {
            graph: &graph,
            calls: Cell::new(0),
            stop: usize::MAX,
        };
        let (output, _) =
            strong(&source, &strong_admission(n), usize::MAX, &mut || Ok(())).unwrap();
        assert!(output.witness.algorithm.ends_with("_slabs64"));
        let operations = source.calls.get();
        assert_eq!(operations, 4 * n, "one open, two edges and EOF per row");
        for stop in 1..=operations {
            let source = FaultRows {
                graph: &graph,
                calls: Cell::new(0),
                stop,
            };
            let result = strong(&source, &strong_admission(n), usize::MAX, &mut || Ok(()));
            assert!(matches!(
                result,
                Err(super::super::FnxSealedExecutionError::Execution(
                    ExecutionError::InvalidUpstreamResult
                ))
            ));
            assert_eq!(
                source.calls.get(),
                stop,
                "no source access after a failed open/pull"
            );
        }
    }

    #[test]
    fn seed_scan_and_omitted_rows_keep_every_live_cancellation_boundary() {
        let n = 10;
        let rows: Vec<Vec<_>> = (0..n)
            .map(|source| {
                (0..n)
                    .filter(|&target| source / 5 == target / 5 && source != target)
                    .collect()
            })
            .collect();
        let admission = ResultAdmission {
            row_bytes: 0,
            column_bytes: 0,
            max_rows: n,
            max_bytes: 0,
            delivery: super::super::Delivery::Collected,
        };
        let mut calls = 0;
        weak(&counted(rows.clone(), true), &admission, &mut || {
            calls += 1;
            Ok(())
        })
        .unwrap();
        for stop in 1..=calls {
            let mut observed = 0;
            let result = weak(&counted(rows.clone(), true), &admission, &mut || {
                observed += 1;
                if observed == stop {
                    Err(ExecutionError::InvalidUpstreamResult.into())
                } else {
                    Ok(())
                }
            });
            assert!(result.is_err(), "stop={stop}");
            assert_eq!(observed, stop, "no callback after the refusing boundary");
        }
    }
}
