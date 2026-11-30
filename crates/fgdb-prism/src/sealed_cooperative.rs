//! Cooperative ranks, centralities, core, distances, connectivity and communities.
//!
//! One fuel counter covers raw incidence decoding (including invisible history,
//! excluded endpoints and parallel reductions), scalar passes and result rows.
//! Exhaustion awaits the host's scheduler yield before replenishing that counter.
//! No task/thread is spawned, no row is reopened to resume it, and partial state
//! stays owned by the future. Dropping the future drops all of that state.
//!
//! The quantum bounds counted steps, not instructions or elapsed time. Individual
//! allocations, compressed lookups, bounded alias strings and the fixed kernel
//! source transcript remain indivisible. A kernel's temporary reverse projection
//! uses the existing cooperative constructor, with yields at both boundaries so
//! its separate quantum cannot accumulate with a kernel quantum. Host sealing
//! and initial projection preparation remain the caller's responsibility.

use super::{
    ComplexityWitness, DegreeCentrality, Delivery, DirectedDegree, EncodedRows, Error,
    ExecutionError, Finished, FnxAlgorithm, FnxCallSpec, FnxExecutionLimits, FnxMemoryLimits,
    FnxResult, FnxRowCursor, HopDistance, KernelOutput, KernelValues, PageRankOptions, QueryCx,
    Result, ResultAdmission, SealedGraphView, SealedNeighborCursor, add, admit, checkpoint,
    execution_pass_work, finish_encoded, mul, require_loop_free_degree, reserve,
};
use crate::execute::shallow_bfs;
use crate::sealed_control::{Control, Guard};
use crate::shortest_path::{Entry, IndexedHeap};
use crate::{DijkstraOptions, Directedness, FoundationAlgorithm, SealedProjectionError};
use fgdb_strata::tiered::sealed::{SealedScanBudget, SealedScanStep};
use std::cell::RefCell;
use std::future::Future;
use std::mem::size_of;
use std::num::NonZeroUsize;

pub(super) struct Cooperate<'cx, Yield, G: Guard> {
    pub(super) cx: &'cx Control<'cx, G>,
    fuel: SealedScanBudget,
    quantum: NonZeroUsize,
    yield_now: Yield,
}

impl<Yield, YieldFuture, G: Guard> Cooperate<'_, Yield, G>
where
    Yield: FnMut() -> YieldFuture,
    YieldFuture: Future<Output = ()>,
{
    async fn pause(&mut self) -> Result<()> {
        checkpoint(self.cx)?;
        (self.yield_now)().await;
        // The query can be cancelled or its live permission can expire while
        // the future is suspended. Neither the runtime nor guard is replaced.
        // Check BEFORE making another unit of fuel available to source work.
        checkpoint(self.cx)?;
        self.fuel = SealedScanBudget::new(self.quantum.get());
        Ok(())
    }

    pub(super) async fn tick(&mut self) -> Result<()> {
        checkpoint(self.cx)?;
        if !self.fuel.spend() {
            self.pause().await?;
            debug_assert!(self.fuel.remaining() > 0);
            self.fuel.spend();
        }
        Ok(())
    }

    pub(super) async fn next(
        &mut self,
        row: &mut SealedNeighborCursor<'_>,
    ) -> Result<Option<(usize, f64)>> {
        loop {
            match row.next_budgeted_controlled(self.cx, &mut self.fuel)? {
                SealedScanStep::Item(value) => return Ok(Some(value)),
                SealedScanStep::End => return Ok(None),
                SealedScanStep::Yield => self.pause().await?,
            }
        }
    }

    /// A compact ancestor owes the same final logical EOF check as the live
    /// cursor whose physical rows were already drained. In particular, zero
    /// fuel still yields, and the resumed check remains a Scheduling event.
    pub(super) async fn next_dfs_row(
        &mut self,
        row: super::components::DfsRow<'_, super::SealedRow<'_, G>>,
    ) -> Result<Option<(usize, f64)>> {
        match row {
            super::components::DfsRow::Live(row) => self.next(&mut row.row).await,
            super::components::DfsRow::End(end) => loop {
                match end.next_budgeted(&self.fuel, |event| self.cx.checkpoint_event(event))? {
                    SealedScanStep::End => return Ok(None),
                    SealedScanStep::Yield => self.pause().await?,
                    SealedScanStep::Item(_) => {
                        return Err(ExecutionError::InvalidUpstreamResult.into());
                    }
                }
            },
        }
    }

    pub(super) async fn reverse_projection<'graph>(
        &mut self,
        graph: &'graph SealedGraphView,
        max_workspace_bytes: usize,
    ) -> Result<crate::sealed::SealedOppositeFace<'graph>> {
        // Construction and its incoming index have their own bounded fuel.
        // Separate both boundaries with an actual host scheduling opportunity.
        self.pause().await?;
        let reverse = graph
            .reverse_projection_cooperative_controlled(
                self.cx,
                max_workspace_bytes,
                self.quantum,
                &mut self.yield_now,
            )
            .await?;
        self.pause().await?;
        Ok(reverse)
    }

    async fn offer(&mut self, heap: &mut IndexedHeap, node: usize, cost: f64) -> Result<()> {
        self.tick().await?;
        let mut repair = heap.offer_steps::<Error>(node, cost)?;
        loop {
            self.tick().await?;
            if repair.step().is_some() {
                return Ok(());
            }
        }
    }

    async fn pop(&mut self, heap: &mut IndexedHeap) -> Result<Option<Entry>> {
        self.tick().await?;
        let mut repair = heap.pop_steps();
        loop {
            self.tick().await?;
            if let Some(entry) = repair.step() {
                return Ok(entry);
            }
        }
    }
}

impl FnxCallSpec {
    /// Whether this registered call has an explicitly cooperative compressed
    /// kernel. An unsupported request must not silently run synchronously.
    pub fn supports_cooperative_sealed_execution(&self) -> bool {
        matches!(
            self.algorithm(),
            FnxAlgorithm::PageRank(_)
                | FnxAlgorithm::SingleSourceShortestPathLength { .. }
                | FnxAlgorithm::ShortestPathLength { .. }
                | FnxAlgorithm::SingleSourceDijkstraPathLength(_)
                | FnxAlgorithm::DijkstraPathLength { .. }
                | FnxAlgorithm::ConnectedComponents
                | FnxAlgorithm::WeaklyConnectedComponents
                | FnxAlgorithm::StronglyConnectedComponents
                | FnxAlgorithm::Cdlp { .. }
                | FnxAlgorithm::Triangles
                | FnxAlgorithm::ClusteringCoefficient
                | FnxAlgorithm::DirectedClusteringCoefficient
                | FnxAlgorithm::InDegreeCentrality
                | FnxAlgorithm::OutDegreeCentrality
                | FnxAlgorithm::HitsCentrality
                | FnxAlgorithm::LabelPropagationCommunities
                | FnxAlgorithm::LouvainCommunities(_)
                | FnxAlgorithm::KatzCentrality(_)
                | FnxAlgorithm::ArticulationPoints
                | FnxAlgorithm::Bridges
                | FnxAlgorithm::MinimumSpanningTree
                | FnxAlgorithm::SingleSourceBellmanFordPathLength { .. }
                | FnxAlgorithm::TopologicalSort
                | FnxAlgorithm::IsDirectedAcyclicGraph
                | FnxAlgorithm::Foundation(
                    FoundationAlgorithm::DegreeCentrality
                        | FoundationAlgorithm::ClosenessCentrality
                        | FoundationAlgorithm::HarmonicCentrality
                        | FoundationAlgorithm::BetweennessCentrality
                        | FoundationAlgorithm::CoreNumber
                        | FoundationAlgorithm::EigenvectorCentrality
                        | FoundationAlgorithm::LoadCentrality
                        | FoundationAlgorithm::AverageNeighborDegree
                )
        )
    }

    /// Execute an already admitted projection with a shared scheduling quantum.
    /// The trusted host supplies its runtime yield primitive (for example the
    /// pinned asupersync `runtime::yield_now::yield_now` function). Returning an
    /// immediately ready future is legal, but opts OUT of scheduler fairness.
    /// This callback grants no storage, authorization, task or clock authority.
    ///
    /// The quantum does not alter scalar evaluation order, rows, result digests
    /// or certificates. It is scheduling fuel, separate from execution admission.
    /// Certificates identify the cooperative kernel rather than its synchronous
    /// counterpart. No result prefix escapes on cancellation, failure or drop.
    /// Allocation and fixed/lookup costs are not a hard wall-clock bound.
    pub async fn execute_sealed_cooperative<Yield, YieldFuture>(
        &self,
        cx: &QueryCx,
        graph: &SealedGraphView,
        limits: FnxExecutionLimits,
        memory: FnxMemoryLimits,
        quantum: NonZeroUsize,
        yield_now: Yield,
    ) -> Result<FnxResult>
    where
        Yield: FnMut() -> YieldFuture,
        YieldFuture: Future<Output = ()>,
    {
        self.execute_sealed_cooperative_delivery(
            cx,
            graph,
            limits,
            memory,
            quantum,
            yield_now,
            &|| Ok(()),
            Delivery::Collected,
        )
        .await?
        .collected()
    }

    /// Cooperatively execute under an additional live guard. The guard spans
    /// raw history, scalar work and result encoding, and is checked before AND
    /// after each suspension. No RefCell borrow or ambient restriction guard
    /// crosses an await. QueryCx cancellation always precedes caller policy.
    ///
    /// The guard is execution-local: neither it nor a permit enters the graph.
    /// A typed Guard cause is retained; no result prefix escapes on refusal.
    /// This is not a capability verifier. A trusted host must admit and keep
    /// private the frozen graph and retain its live allowance for this call.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_sealed_cooperative_with_checkpoint<Yield, YieldFuture>(
        &self,
        cx: &QueryCx,
        graph: &SealedGraphView,
        limits: FnxExecutionLimits,
        memory: FnxMemoryLimits,
        quantum: NonZeroUsize,
        yield_now: Yield,
        guard: impl FnMut() -> std::result::Result<(), SealedProjectionError>,
    ) -> Result<FnxResult>
    where
        Yield: FnMut() -> YieldFuture,
        YieldFuture: Future<Output = ()>,
    {
        let guard = RefCell::new(guard);
        let invoke = || (guard.borrow_mut())();
        self.execute_sealed_cooperative_delivery(
            cx,
            graph,
            limits,
            memory,
            quantum,
            yield_now,
            &invoke,
            Delivery::Collected,
        )
        .await?
        .collected()
    }

    /// Complete cooperative compressed execution and canonical certification
    /// without retaining a table of result rows. Kernel value arrays and the
    /// original immutable projection stay owned by the returned cursor.
    /// Logical row/byte limits and every kernel scheduling step are unchanged.
    pub async fn execute_sealed_cooperative_rows<Yield, YieldFuture>(
        &self,
        cx: &QueryCx,
        graph: &SealedGraphView,
        limits: FnxExecutionLimits,
        memory: FnxMemoryLimits,
        quantum: NonZeroUsize,
        yield_now: Yield,
    ) -> Result<FnxRowCursor>
    where
        Yield: FnMut() -> YieldFuture,
        YieldFuture: Future<Output = ()>,
    {
        self.execute_sealed_cooperative_delivery(
            cx,
            graph,
            limits,
            memory,
            quantum,
            yield_now,
            &|| Ok(()),
            Delivery::Retained,
        )
        .await?
        .retained()
    }

    /// Retain completed values under an execution-local live guard. Every
    /// suspension is fenced exactly as in the collected cooperative path.
    /// The cursor retains no guard or permission; its consumer must check live
    /// control and budget the additional pass through examined vertex ordinals.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_sealed_cooperative_rows_with_checkpoint<Yield, YieldFuture>(
        &self,
        cx: &QueryCx,
        graph: &SealedGraphView,
        limits: FnxExecutionLimits,
        memory: FnxMemoryLimits,
        quantum: NonZeroUsize,
        yield_now: Yield,
        guard: impl FnMut() -> std::result::Result<(), SealedProjectionError>,
    ) -> Result<FnxRowCursor>
    where
        Yield: FnMut() -> YieldFuture,
        YieldFuture: Future<Output = ()>,
    {
        let guard = RefCell::new(guard);
        let invoke = || (guard.borrow_mut())();
        self.execute_sealed_cooperative_delivery(
            cx,
            graph,
            limits,
            memory,
            quantum,
            yield_now,
            &invoke,
            Delivery::Retained,
        )
        .await?
        .retained()
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_sealed_cooperative_delivery<Yield, YieldFuture>(
        &self,
        cx: &QueryCx,
        graph: &SealedGraphView,
        limits: FnxExecutionLimits,
        memory: FnxMemoryLimits,
        quantum: NonZeroUsize,
        mut yield_now: Yield,
        guard: &impl Guard,
        delivery: Delivery,
    ) -> Result<Finished>
    where
        Yield: FnMut() -> YieldFuture,
        YieldFuture: Future<Output = ()>,
    {
        // Install the existing role restriction for EACH poll, never across an
        // await via a synchronous guard or by recovering a wider ambient Cx.
        cx.with_restriction_async(async {
            let execution = Control::new(cx, guard);
            let cx = &execution;
            checkpoint(cx)?;
            if !self.supports_cooperative_sealed_execution() {
                return Err(Error::UnsupportedCooperativeAlgorithm(self.algorithm()));
            }
            self.validate_sealed_projection(graph.spec().directedness)?;
            if matches!(self.algorithm(), FnxAlgorithm::ShortestPathLength { .. }) {
                let mut control = Cooperate {
                    cx,
                    fuel: SealedScanBudget::new(quantum.get()),
                    quantum,
                    yield_now,
                };
                return super::target_bfs::execute_cooperative(
                    self,
                    graph,
                    limits,
                    memory,
                    delivery,
                    &mut control,
                )
                .await;
            }
            if matches!(
                self.algorithm(),
                FnxAlgorithm::ArticulationPoints | FnxAlgorithm::Bridges
            ) {
                let mut control = Cooperate {
                    cx,
                    fuel: SealedScanBudget::new(quantum.get()),
                    quantum,
                    yield_now,
                };
                return super::cuts::execute_cooperative(
                    self,
                    graph,
                    limits,
                    memory,
                    delivery,
                    &mut control,
                )
                .await;
            }
            if matches!(
                self.algorithm(),
                FnxAlgorithm::TopologicalSort | FnxAlgorithm::IsDirectedAcyclicGraph
            ) {
                let mut control = Cooperate {
                    cx,
                    fuel: SealedScanBudget::new(quantum.get()),
                    quantum,
                    yield_now,
                };
                return super::dag::execute_cooperative(
                    self,
                    graph,
                    limits,
                    memory,
                    delivery,
                    &mut control,
                )
                .await;
            }
            if matches!(self.algorithm(), FnxAlgorithm::MinimumSpanningTree) {
                let mut control = Cooperate {
                    cx,
                    fuel: SealedScanBudget::new(quantum.get()),
                    quantum,
                    yield_now,
                };
                return super::spanning_tree::execute_cooperative(
                    self,
                    graph,
                    limits,
                    memory,
                    delivery,
                    &mut control,
                )
                .await;
            }
            if matches!(
                self.algorithm(),
                FnxAlgorithm::SingleSourceBellmanFordPathLength { .. }
            ) {
                let mut control = Cooperate {
                    cx,
                    fuel: SealedScanBudget::new(quantum.get()),
                    quantum,
                    yield_now,
                };
                return super::bellman_ford::execute_cooperative(
                    self,
                    graph,
                    limits,
                    memory,
                    delivery,
                    &mut control,
                )
                .await;
            }
            if matches!(self.algorithm(), FnxAlgorithm::KatzCentrality(_)) {
                let mut control = Cooperate {
                    cx,
                    fuel: SealedScanBudget::new(quantum.get()),
                    quantum,
                    yield_now,
                };
                return super::katz::execute_cooperative(
                    self,
                    graph,
                    limits,
                    memory,
                    delivery,
                    &mut control,
                )
                .await;
            }
            if matches!(self.algorithm(), FnxAlgorithm::HitsCentrality) {
                let mut control = Cooperate {
                    cx,
                    fuel: SealedScanBudget::new(quantum.get()),
                    quantum,
                    yield_now,
                };
                return super::hits::execute_cooperative(
                    self,
                    graph,
                    limits,
                    memory,
                    delivery,
                    &mut control,
                )
                .await;
            }
            if matches!(self.algorithm(), FnxAlgorithm::LabelPropagationCommunities) {
                let mut control = Cooperate {
                    cx,
                    fuel: SealedScanBudget::new(quantum.get()),
                    quantum,
                    yield_now,
                };
                return super::label_propagation::execute_cooperative(
                    self,
                    graph,
                    limits,
                    memory,
                    delivery,
                    &mut control,
                )
                .await;
            }
            if matches!(self.algorithm(), FnxAlgorithm::LouvainCommunities(_)) {
                let mut control = Cooperate {
                    cx,
                    fuel: SealedScanBudget::new(quantum.get()),
                    quantum,
                    yield_now,
                };
                return super::louvain::execute_cooperative(
                    self,
                    graph,
                    limits,
                    memory,
                    delivery,
                    &mut control,
                )
                .await;
            }
            if matches!(self.algorithm(), FnxAlgorithm::Cdlp { .. }) {
                let mut control = Cooperate {
                    cx,
                    fuel: SealedScanBudget::new(quantum.get()),
                    quantum,
                    yield_now,
                };
                return super::cdlp::execute_cooperative(
                    self,
                    graph,
                    limits,
                    memory,
                    delivery,
                    &mut control,
                )
                .await;
            }
            if matches!(
                self.algorithm(),
                FnxAlgorithm::DirectedClusteringCoefficient
            ) {
                let mut control = Cooperate {
                    cx,
                    fuel: SealedScanBudget::new(quantum.get()),
                    quantum,
                    yield_now,
                };
                return super::directed_clustering::execute_cooperative(
                    self,
                    graph,
                    limits,
                    memory,
                    delivery,
                    &mut control,
                )
                .await;
            }
            if matches!(
                self.algorithm(),
                FnxAlgorithm::Triangles | FnxAlgorithm::ClusteringCoefficient
            ) {
                let mut control = Cooperate {
                    cx,
                    fuel: SealedScanBudget::new(quantum.get()),
                    quantum,
                    yield_now,
                };
                return super::clustering::execute_cooperative(
                    self,
                    graph,
                    limits,
                    memory,
                    delivery,
                    &mut control,
                )
                .await;
            }
            if matches!(
                self.algorithm(),
                FnxAlgorithm::Foundation(FoundationAlgorithm::CoreNumber)
            ) {
                let mut control = Cooperate {
                    cx,
                    fuel: SealedScanBudget::new(quantum.get()),
                    quantum,
                    yield_now,
                };
                return super::core_number::execute_cooperative(
                    self,
                    graph,
                    limits,
                    memory,
                    delivery,
                    &mut control,
                )
                .await;
            }
            if matches!(
                self.algorithm(),
                FnxAlgorithm::Foundation(FoundationAlgorithm::EigenvectorCentrality)
            ) {
                let mut control = Cooperate {
                    cx,
                    fuel: SealedScanBudget::new(quantum.get()),
                    quantum,
                    yield_now,
                };
                return super::eigenvector::execute_cooperative(
                    self,
                    graph,
                    limits,
                    memory,
                    delivery,
                    &mut control,
                )
                .await;
            }
            if matches!(
                self.algorithm(),
                FnxAlgorithm::Foundation(
                    FoundationAlgorithm::ClosenessCentrality
                        | FoundationAlgorithm::HarmonicCentrality
                )
            ) {
                let mut control = Cooperate {
                    cx,
                    fuel: SealedScanBudget::new(quantum.get()),
                    quantum,
                    yield_now,
                };
                return super::distance::execute_cooperative(
                    self,
                    graph,
                    limits,
                    memory,
                    delivery,
                    &mut control,
                )
                .await;
            }
            if matches!(
                self.algorithm(),
                FnxAlgorithm::Foundation(FoundationAlgorithm::BetweennessCentrality)
            ) {
                let mut control = Cooperate {
                    cx,
                    fuel: SealedScanBudget::new(quantum.get()),
                    quantum,
                    yield_now,
                };
                return super::betweenness_cooperative::execute_cooperative(
                    self,
                    graph,
                    limits,
                    memory,
                    delivery,
                    &mut control,
                )
                .await;
            }
            if matches!(
                self.algorithm(),
                FnxAlgorithm::Foundation(FoundationAlgorithm::LoadCentrality)
            ) {
                let mut control = Cooperate {
                    cx,
                    fuel: SealedScanBudget::new(quantum.get()),
                    quantum,
                    yield_now,
                };
                return super::load::execute_cooperative(
                    self,
                    graph,
                    limits,
                    memory,
                    delivery,
                    &mut control,
                )
                .await;
            }
            let n = graph.node_count();
            let admission = ResultAdmission::for_delivery(self, limits, memory, delivery)?;
            if super::directional_bfs::eligible(self, graph, limits, memory, &admission) {
                // Borrow the host's yield callback until optional scratch is
                // admitted. A capacity fallback can still use the ordinary
                // queue driver and the same callback without restarting work.
                let mut control = Cooperate {
                    cx,
                    fuel: SealedScanBudget::new(quantum.get()),
                    quantum,
                    yield_now: &mut yield_now,
                };
                if let Some(result) = super::directional_bfs::execute_cooperative(
                    self,
                    graph,
                    limits,
                    memory,
                    delivery,
                    &mut control,
                )
                .await?
                {
                    return Ok(result);
                }
            }
            let pass = execution_pass_work(self, graph)?;
            let (kernel, estimated_work, mut workspace, source) = match self.algorithm() {
                FnxAlgorithm::Foundation(FoundationAlgorithm::AverageNeighborDegree) => {
                    admission.rows(n)?;
                    (
                        "fgdb-prism/sealed-average-neighbor-degree-cooperative-v1",
                        pass,
                        mul(n, size_of::<f64>())?,
                        None,
                    )
                }
                FnxAlgorithm::InDegreeCentrality | FnxAlgorithm::OutDegreeCentrality => {
                    admission.rows(n)?;
                    let incoming = matches!(self.algorithm(), FnxAlgorithm::InDegreeCentrality);
                    let directory = incoming && graph.incoming_degrees().is_some();
                    (
                        if directory {
                            "fgdb-prism/sealed-in-degree-directory-cooperative-v2"
                        } else if incoming {
                            "fgdb-prism/sealed-in-degree-cooperative-v1"
                        } else {
                            "fgdb-prism/sealed-out-degree-directory-cooperative-v1"
                        },
                        pass,
                        mul(
                            n,
                            size_of::<f64>()
                                + if incoming && !directory {
                                    size_of::<usize>()
                                } else {
                                    0
                                },
                        )?,
                        None,
                    )
                }
                FnxAlgorithm::Foundation(FoundationAlgorithm::DegreeCentrality) => {
                    admission.rows(n)?;
                    let directed = graph.spec().directedness != Directedness::Undirected;
                    let directory = graph.incoming_degrees().is_some();
                    (
                        if !directed {
                            "fgdb-prism/sealed-degree-directory-cooperative-v1"
                        } else if directory {
                            "fgdb-prism/sealed-total-degree-directory-cooperative-v1"
                        } else {
                            "fgdb-prism/sealed-total-degree-cooperative-v1"
                        },
                        pass,
                        mul(
                            n,
                            size_of::<f64>()
                                + if directed && !directory {
                                    size_of::<usize>()
                                } else {
                                    0
                                },
                        )?,
                        None,
                    )
                }
                FnxAlgorithm::PageRank(options) => {
                    admit("iterations", options.max_iter(), limits.max_iterations)?;
                    admission.rows(n)?;
                    let source = options
                        .source()
                        .map(|source| {
                            graph
                                .vertex_ordinal(source)
                                .ok_or(ExecutionError::UnknownSource(source))
                        })
                        .transpose()?;
                    (
                        "fgdb-prism/sealed-pagerank-nonempty-rows-cooperative-v3",
                        mul(pass, add(options.max_iter(), 1)?)?,
                        super::PageRankNormalization::select(
                            n,
                            options.weighted(),
                            graph.has_unit_weights(),
                        )
                        .workspace(n)?,
                        source,
                    )
                }
                FnxAlgorithm::SingleSourceShortestPathLength { source, cutoff } => {
                    let ordinal = graph
                        .vertex_ordinal(source)
                        .ok_or(ExecutionError::UnknownSource(source))?;
                    admission.rows(1)?;
                    if shallow_bfs::eligible(cutoff) {
                        let (work, workspace) = super::shallow_bfs_plan(
                            graph,
                            ordinal,
                            cutoff,
                            self.outputs().len(),
                            &admission,
                        )?;
                        (
                            "fgdb-prism/sealed-bfs-shallow-sparse-cooperative-v1",
                            work,
                            workspace,
                            Some(ordinal),
                        )
                    } else {
                        (
                            "fgdb-prism/sealed-bfs-complete-population-cooperative-v2",
                            pass,
                            mul(n, size_of::<usize>() + size_of::<Option<HopDistance>>())?,
                            Some(ordinal),
                        )
                    }
                }
                FnxAlgorithm::SingleSourceDijkstraPathLength(options)
                | FnxAlgorithm::DijkstraPathLength { options, .. } => {
                    let ordinal = graph
                        .vertex_ordinal(options.source())
                        .ok_or(ExecutionError::UnknownSource(options.source()))?;
                    let targeted =
                        if let FnxAlgorithm::DijkstraPathLength { target, .. } = self.algorithm() {
                            graph
                                .vertex_ordinal(target)
                                .ok_or(ExecutionError::UnknownTarget(target))?;
                            true
                        } else {
                            false
                        };
                    admission.rows(usize::from(!targeted))?;
                    let unit = super::shortest_path::uses_unit_fifo(n, graph.has_unit_weights());
                    (
                        match (unit, targeted) {
                            (true, false) => "fgdb-prism/sealed-dijkstra-unit-fifo-cooperative-v2",
                            (false, false) => {
                                "fgdb-prism/sealed-dijkstra-indexed-heap-cooperative-v2"
                            }
                            (true, true) => {
                                "fgdb-prism/sealed-dijkstra-target-unit-fifo-cooperative-v1"
                            }
                            (false, true) => {
                                "fgdb-prism/sealed-dijkstra-target-indexed-heap-cooperative-v1"
                            }
                        },
                        super::shortest_path::work(n, graph.adjacency_entry_count(), pass, unit)?,
                        super::shortest_path::workspace(n, unit)?,
                        Some(ordinal),
                    )
                }
                algorithm @ (FnxAlgorithm::ConnectedComponents
                | FnxAlgorithm::WeaklyConnectedComponents
                | FnxAlgorithm::StronglyConnectedComponents) => {
                    admission.rows(n)?;
                    let strong = matches!(algorithm, FnxAlgorithm::StronglyConnectedComponents);
                    (
                        if strong {
                            "fgdb-prism/sealed-tarjan-depth-workspace-cooperative-v2"
                        } else {
                            "fgdb-prism/sealed-union-find-seed-component-cooperative-v3"
                        },
                        super::components::work(n, graph.adjacency_entry_count(), pass, strong)?,
                        super::components::workspace(n, strong)?,
                        None,
                    )
                }
                other => return Err(Error::UnsupportedCooperativeAlgorithm(other)),
            };
            admit("estimated work", estimated_work, limits.max_estimated_work)?;
            admit(
                "kernel workspace bytes",
                workspace,
                memory.max_kernel_workspace_bytes,
            )?;
            if matches!(
                self.algorithm(),
                FnxAlgorithm::Foundation(
                    FoundationAlgorithm::DegreeCentrality
                        | FoundationAlgorithm::AverageNeighborDegree
                )
            ) {
                if graph.spec().directedness == Directedness::Undirected {
                    require_loop_free_degree(graph.edge_count(), graph.adjacency_entry_count())?;
                } else if graph.has_self_loops() {
                    return Err(ExecutionError::SelfLoopRefused.into());
                }
            }
            let mut control = Cooperate {
                cx,
                fuel: SealedScanBudget::new(quantum.get()),
                quantum,
                yield_now,
            };
            let output = match self.algorithm() {
                FnxAlgorithm::Foundation(FoundationAlgorithm::AverageNeighborDegree) => {
                    average_neighbor_degree(graph, &mut control).await?
                }
                FnxAlgorithm::InDegreeCentrality | FnxAlgorithm::OutDegreeCentrality => {
                    directed_degree_centrality(
                        graph,
                        if matches!(self.algorithm(), FnxAlgorithm::InDegreeCentrality) {
                            DirectedDegree::Incoming
                        } else {
                            DirectedDegree::Outgoing
                        },
                        &mut control,
                    )
                    .await?
                }
                FnxAlgorithm::Foundation(FoundationAlgorithm::DegreeCentrality) => {
                    if graph.spec().directedness == Directedness::Undirected {
                        degree_centrality(graph, &mut control).await?
                    } else {
                        directed_degree_centrality(graph, DirectedDegree::Total, &mut control)
                            .await?
                    }
                }
                FnxAlgorithm::PageRank(options) => {
                    pagerank(graph, options, source, &mut control).await?
                }
                FnxAlgorithm::SingleSourceShortestPathLength { cutoff, .. } => {
                    let source = source.ok_or(ExecutionError::InvalidUpstreamResult)?;
                    if shallow_bfs::eligible(cutoff) {
                        let (output, actual) = shallow_bfs(
                            graph,
                            source,
                            cutoff,
                            &admission,
                            memory.max_kernel_workspace_bytes,
                            &mut control,
                        )
                        .await?;
                        workspace = actual;
                        output
                    } else {
                        bfs(graph, source, cutoff, &admission, &mut control).await?
                    }
                }
                FnxAlgorithm::SingleSourceDijkstraPathLength(options) => {
                    dijkstra(
                        graph,
                        source.ok_or(ExecutionError::InvalidUpstreamResult)?,
                        options,
                        None,
                        &admission,
                        &mut control,
                    )
                    .await?
                }
                FnxAlgorithm::DijkstraPathLength { options, target } => {
                    dijkstra(
                        graph,
                        source.ok_or(ExecutionError::InvalidUpstreamResult)?,
                        options,
                        Some(
                            graph
                                .vertex_ordinal(target)
                                .ok_or(ExecutionError::UnknownTarget(target))?,
                        ),
                        &admission,
                        &mut control,
                    )
                    .await?
                }
                FnxAlgorithm::ConnectedComponents | FnxAlgorithm::WeaklyConnectedComponents => {
                    weak(graph, &mut control).await?
                }
                FnxAlgorithm::StronglyConnectedComponents => {
                    let (output, actual_workspace) =
                        strong(graph, memory.max_kernel_workspace_bytes, &mut control).await?;
                    workspace = actual_workspace;
                    output
                }
                other => return Err(Error::UnsupportedCooperativeAlgorithm(other)),
            };
            control.tick().await?;
            let mut encoded = EncodedRows::new(self, output.row_count, &admission)?;
            for index in 0..output.values.scan_len(n) {
                control.tick().await?;
                encoded.push(self, graph, &output.values, index, &mut || checkpoint(cx))?;
            }
            control.tick().await?;
            finish_encoded(
                self,
                graph,
                encoded,
                output.values,
                output.witness,
                kernel,
                estimated_work,
                workspace,
                &mut || checkpoint(cx),
            )
        })
        .await
    }
}

async fn degree_centrality<Yield, YieldFuture>(
    graph: &SealedGraphView,
    control: &mut Cooperate<'_, Yield, impl Guard>,
) -> Result<KernelOutput>
where
    Yield: FnMut() -> YieldFuture,
    YieldFuture: Future<Output = ()>,
{
    control.tick().await?;
    let mut output = DegreeCentrality::new(graph.node_count())?;
    for source in 0..graph.node_count() {
        control.tick().await?;
        output.push(graph.degree(source))?;
    }
    control.tick().await?;
    output.finish()
}

async fn average_neighbor_degree<Yield, YieldFuture>(
    graph: &SealedGraphView,
    control: &mut Cooperate<'_, Yield, impl Guard>,
) -> Result<KernelOutput>
where
    Yield: FnMut() -> YieldFuture,
    YieldFuture: Future<Output = ()>,
{
    control.tick().await?;
    let mut output = DegreeCentrality::new(graph.node_count())?;
    let mut arcs = 0;
    for source in 0..graph.node_count() {
        control.tick().await?;
        let mut row = graph.neighbor_cursor_controlled(control.cx, source, None)?;
        let mut total = 0;
        let mut degree = 0;
        while let Some((target, _)) = control.next(&mut row).await? {
            control.tick().await?;
            if target == source {
                return Err(ExecutionError::SelfLoopRefused.into());
            }
            total = add(
                total,
                graph
                    .degree(target)
                    .ok_or(ExecutionError::InvalidUpstreamResult)?,
            )?;
            degree = add(degree, 1)?;
        }
        if Some(degree) != graph.degree(source) {
            return Err(ExecutionError::InvalidUpstreamResult.into());
        }
        output.push_average_neighbor_degree(total, degree)?;
        arcs = add(arcs, degree)?;
    }
    control.tick().await?;
    output.finish_average_neighbor_degree(arcs)
}

async fn directed_degree_centrality<Yield, YieldFuture>(
    graph: &SealedGraphView,
    direction: DirectedDegree,
    control: &mut Cooperate<'_, Yield, impl Guard>,
) -> Result<KernelOutput>
where
    Yield: FnMut() -> YieldFuture,
    YieldFuture: Future<Output = ()>,
{
    control.tick().await?;
    let n = graph.node_count();
    let directory = direction
        .needs_incoming()
        .then(|| graph.incoming_degrees())
        .flatten();
    let scan = direction.needs_incoming() && directory.is_none();
    let mut counts = reserve(if scan { n } else { 0 })?;
    let mut edges = 0usize;
    if scan {
        for _ in 0..n {
            control.tick().await?;
            counts.push(0usize);
        }
        for source in 0..n {
            control.tick().await?;
            let mut row = graph.neighbor_cursor_controlled(control.cx, source, None)?;
            while let Some((target, _)) = control.next(&mut row).await? {
                control.tick().await?;
                if direction == DirectedDegree::Total && target == source {
                    return Err(ExecutionError::SelfLoopRefused.into());
                }
                let count = counts
                    .get_mut(target)
                    .ok_or(ExecutionError::InvalidUpstreamResult)?;
                *count = add(*count, 1)?;
                edges = add(edges, 1)?;
            }
        }
    }
    let mut output = DegreeCentrality::new(n)?;
    for vertex in 0..n {
        control.tick().await?;
        if direction == DirectedDegree::Total {
            output.push_total(
                graph.degree(vertex),
                directory.unwrap_or(&counts).get(vertex).copied(),
            )?;
        } else {
            output.push_directed(if direction == DirectedDegree::Incoming {
                directory.unwrap_or(&counts).get(vertex).copied()
            } else {
                graph.degree(vertex)
            })?;
        }
    }
    control.tick().await?;
    output.finish_directed(direction, edges, scan)
}

// The heap and its exclusively borrowed repair both belong to this future.
// A guard/source error or dropping during a sift discards them together; no
// partially repaired queue, finalized prefix or partial row reaches the host.
async fn dijkstra<Yield, YieldFuture>(
    graph: &SealedGraphView,
    source: usize,
    options: DijkstraOptions,
    destination: Option<usize>,
    admission: &ResultAdmission,
    control: &mut Cooperate<'_, Yield, impl Guard>,
) -> Result<KernelOutput>
where
    Yield: FnMut() -> YieldFuture,
    YieldFuture: Future<Output = ()>,
{
    let n = graph.node_count();
    if source >= n || destination.is_some_and(|target| target >= n) {
        return Err(ExecutionError::InvalidUpstreamResult.into());
    }
    admission.rows(usize::from(destination.is_none()))?;
    let unit = super::shortest_path::uses_unit_fifo(n, graph.has_unit_weights());
    // Complete immutable admission can prove every reduced weight compatible.
    // Otherwise a cutoff or unreachable component must not hide a negative
    // weight: retain the full validation and its bounded raw cursor fuel.
    if !graph.has_nonnegative_weights() {
        for vertex in 0..n {
            control.tick().await?;
            let mut row = graph.neighbor_cursor_controlled(control.cx, vertex, None)?;
            while let Some((target, weight)) = control.next(&mut row).await? {
                control.tick().await?;
                if target >= n {
                    return Err(ExecutionError::InvalidUpstreamResult.into());
                }
                if !weight.is_finite() {
                    return Err(ExecutionError::InvalidNumericResult.into());
                }
                if weight < 0.0 {
                    return Err(ExecutionError::NegativeWeight.into());
                }
                if unit && weight != 1.0 {
                    return Err(ExecutionError::InvalidUpstreamResult.into());
                }
            }
        }
    }
    if unit {
        return dijkstra_unit_fifo(
            graph,
            source,
            options.cutoff(),
            destination,
            admission,
            control,
        )
        .await;
    }
    control.tick().await?;
    let mut distances = reserve(n)?;
    let mut overflowed = reserve(n)?;
    let mut initialization = IndexedHeap::initialize::<Error>(n, options.comparison())?;
    loop {
        control.tick().await?;
        if initialization.step() {
            break;
        }
    }
    let mut heap = initialization
        .finish()
        .ok_or(ExecutionError::InvalidUpstreamResult)?;
    for _ in 0..n {
        control.tick().await?;
        distances.push(None);
        overflowed.push(false);
    }
    control.offer(&mut heap, source, 0.0).await?;
    let mut discovered = 1usize;
    let mut witness = ComplexityWitness {
        algorithm: "single_source_dijkstra_compressed_indexed_heap".to_owned(),
        complexity_claim: "O(|V| log(1+H) + H log(1+|V|) + (|V|+|E|) log(1+|V|)) compressed row visits and queue work".to_owned(),
        nodes_touched: 0,
        edges_scanned: 0,
        queue_peak: 1,
    };
    loop {
        control.tick().await?;
        let Some(Entry { node, cost, .. }) = control.pop(&mut heap).await? else {
            break;
        };
        if node >= n || distances[node].is_some() || !cost.is_finite() || cost < 0.0 {
            return Err(ExecutionError::InvalidUpstreamResult.into());
        }
        distances[node] = Some(cost);
        witness.nodes_touched = add(witness.nodes_touched, 1)?;
        if destination == Some(node) {
            admission.rows(1)?;
            break;
        }
        let mut row = graph.neighbor_cursor_controlled(control.cx, node, None)?;
        while let Some((target, weight)) = control.next(&mut row).await? {
            control.tick().await?;
            witness.edges_scanned = add(witness.edges_scanned, 1)?;
            if !weight.is_finite() {
                return Err(ExecutionError::InvalidNumericResult.into());
            }
            if weight < 0.0 {
                return Err(ExecutionError::NegativeWeight.into());
            }
            if target >= n {
                return Err(ExecutionError::InvalidUpstreamResult.into());
            }
            if distances[target].is_some() {
                continue;
            }
            let candidate = cost + weight;
            if !candidate.is_finite() {
                if options.cutoff().is_none() {
                    overflowed[target] = true;
                }
                continue;
            }
            // Inclusive cost bound: a vertex exactly at the cutoff can still
            // reach new vertices through zero-weight edges and cycles.
            if options.cutoff().is_some_and(|limit| candidate > limit) {
                continue;
            }
            if !heap
                .contains(target)
                .ok_or(ExecutionError::InvalidUpstreamResult)?
            {
                let requested = add(discovered, 1)?;
                if destination.is_none() {
                    admission.rows(requested)?;
                }
                discovered = requested;
            }
            control.offer(&mut heap, target, candidate).await?;
            witness.queue_peak = witness.queue_peak.max(heap.len());
        }
    }
    let settled_target = destination.is_some_and(|target| distances[target].is_some());
    if !settled_target {
        for vertex in 0..n {
            control.tick().await?;
            if overflowed[vertex] && distances[vertex].is_none() {
                return Err(ExecutionError::InvalidNumericResult.into());
            }
        }
    }
    if !settled_target && witness.nodes_touched != discovered {
        return Err(ExecutionError::InvalidUpstreamResult.into());
    }
    if let Some(target) = destination {
        witness.algorithm = "dijkstra_target_compressed_indexed_heap".to_owned();
        let distance = distances[target];
        return Ok(KernelOutput {
            values: KernelValues::TargetDistance { target, distance },
            row_count: usize::from(distance.is_some()),
            witness,
        });
    }
    Ok(KernelOutput {
        values: KernelValues::WeightedDistances(distances),
        row_count: discovered,
        witness,
    })
}

// The same FIFO state owns both scheduling modes. Only the driver controls
// suspension: every scalar step and raw cursor pull shares the existing fuel.
async fn dijkstra_unit_fifo<Yield, YieldFuture>(
    graph: &SealedGraphView,
    source: usize,
    cutoff: Option<f64>,
    destination: Option<usize>,
    admission: &ResultAdmission,
    control: &mut Cooperate<'_, Yield, impl Guard>,
) -> Result<KernelOutput>
where
    Yield: FnMut() -> YieldFuture,
    YieldFuture: Future<Output = ()>,
{
    control.tick().await?;
    let mut traversal = match destination {
        None => super::shortest_path::UnitTraversal::new(graph.node_count())?,
        Some(_) => {
            super::shortest_path::UnitTraversal::new_selected(graph.node_count(), destination)?
        }
    };
    loop {
        control.tick().await?;
        if traversal.initialize_step() {
            break;
        }
    }
    control.tick().await?;
    traversal.start(source)?;
    loop {
        control.tick().await?;
        let Some((node, cost)) = traversal.pop()? else {
            break;
        };
        if traversal.is_target(node) {
            admission.rows(1)?;
            break;
        }
        let mut row = graph.neighbor_cursor_controlled(control.cx, node, None)?;
        while let Some((target, weight)) = control.next(&mut row).await? {
            control.tick().await?;
            traversal.visit(target, weight, cost, cutoff, admission)?;
        }
    }
    traversal.finish()
}

// Keep union-by-size, ordinal tie breaks, path halving and canonical minimum
// labels identical to the synchronous kernel. A find is NOT an atomic step:
// every parent-link advance shares the raw-scan/scalar scheduling allowance.
async fn root<Yield, YieldFuture>(
    parents: &mut [usize],
    mut vertex: usize,
    control: &mut Cooperate<'_, Yield, impl Guard>,
) -> Result<usize>
where
    Yield: FnMut() -> YieldFuture,
    YieldFuture: Future<Output = ()>,
{
    while parents[vertex] != vertex {
        control.tick().await?;
        parents[vertex] = parents[parents[vertex]];
        vertex = parents[vertex];
    }
    Ok(vertex)
}

async fn weak<Yield, YieldFuture>(
    graph: &SealedGraphView,
    control: &mut Cooperate<'_, Yield, impl Guard>,
) -> Result<KernelOutput>
where
    Yield: FnMut() -> YieldFuture,
    YieldFuture: Future<Output = ()>,
{
    let n = graph.node_count();
    let mut parents = reserve(n)?;
    let mut sizes = reserve(n)?;
    let symmetric = graph.spec().directedness == crate::Directedness::Undirected;
    let mut remaining = if symmetric { 0 } else { n };
    let mut seed = super::components::WeakSeed::default();
    for vertex in 0..n {
        control.tick().await?;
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
    // A successful union joins two eligible components, decrementing this
    // count once. Test only between rows, preserving the synchronous prefix.
    let first = (symmetric && n != 0).then_some(seed.vertex);
    let sources = first
        .into_iter()
        .chain((0..n).filter(move |&vertex| Some(vertex) != first));
    for source in sources {
        if remaining <= 1 {
            break;
        }
        control.tick().await?;
        // Omitted rows still spend fuel. The same sufficient membership proof
        // and symmetric-incidence law govern the synchronous kernel.
        if symmetric && Some(source) != first && seed.contains(&parents, source) {
            continue;
        }
        witness.nodes_touched = add(witness.nodes_touched, 1)?;
        let mut row = graph.neighbor_cursor_controlled(control.cx, source, None)?;
        while let Some((target, _)) = control.next(&mut row).await? {
            control.tick().await?;
            if target >= n {
                return Err(ExecutionError::InvalidUpstreamResult.into());
            }
            witness.edges_scanned = add(witness.edges_scanned, 1)?;
            let mut a = root(&mut parents, source, control).await?;
            let mut b = root(&mut parents, target, control).await?;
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
    // Do not replace representatives with canonical minima until the ENTIRE
    // forest has been flattened. Each of these passes cooperates even when
    // there are no edges, or when every vertex belongs to one component.
    for vertex in 0..n {
        control.tick().await?;
        let representative = root(&mut parents, vertex, control).await?;
        parents[vertex] = representative;
    }
    for size in &mut sizes {
        control.tick().await?;
        *size = usize::MAX;
    }
    for (vertex, &representative) in parents.iter().enumerate() {
        control.tick().await?;
        sizes[representative] = sizes[representative].min(vertex);
    }
    for representative in &mut parents {
        control.tick().await?;
        *representative = sizes[*representative];
    }
    control.tick().await?;
    Ok(KernelOutput {
        values: KernelValues::Components(parents),
        row_count: n,
        witness,
    })
}

// Iterative Tarjan retains the exact synchronous frame/cursor type. Each
// suspended frame keeps its raw history and parallel-edge reduction positions;
// an ancestor's row is never reopened when a child finishes. SCC membership
// discovery and both canonical-label passes share the same scheduling fuel.
async fn strong<Yield, YieldFuture>(
    graph: &SealedGraphView,
    max_workspace: usize,
    control: &mut Cooperate<'_, Yield, impl Guard>,
) -> Result<(KernelOutput, usize)>
where
    Yield: FnMut() -> YieldFuture,
    YieldFuture: Future<Output = ()>,
{
    use super::SealedRow;
    use super::components::{DfsStack, Frame, reserved};

    let n = graph.node_count();
    let mut workspace = 0;
    let mut indices = reserved(n, &mut workspace, max_workspace)?;
    let mut lowlinks = reserved(n, &mut workspace, max_workspace)?;
    let mut on_stack = reserved(n, &mut workspace, max_workspace)?;
    let mut labels = reserved(n, &mut workspace, max_workspace)?;
    let mut members = reserved(n, &mut workspace, max_workspace)?;
    let mut frames: DfsStack<SealedRow<'_, _>> = DfsStack::new(n, workspace, max_workspace)?;
    for _ in 0..n {
        control.tick().await?;
        indices.push(usize::MAX);
        lowlinks.push(usize::MAX);
        on_stack.push(false);
        labels.push(usize::MAX);
    }
    let mut next_index = 0usize;
    let mut witness = ComplexityWitness {
        algorithm: frames.algorithm().to_owned(),
        complexity_claim: "O(|V| * (1+log(1+H)) + H log(1+|V|)) compressed row visits".to_owned(),
        nodes_touched: 0,
        edges_scanned: 0,
        queue_peak: 0,
    };
    for seed in 0..n {
        control.tick().await?;
        if indices[seed] != usize::MAX {
            continue;
        }
        let row = SealedRow {
            cx: control.cx,
            row: graph.neighbor_cursor_controlled(control.cx, seed, None)?,
        };
        indices[seed] = next_index;
        lowlinks[seed] = next_index;
        next_index = add(next_index, 1)?;
        on_stack[seed] = true;
        members.push(seed);
        frames.push(Frame { vertex: seed, row })?;
        witness.nodes_touched = add(witness.nodes_touched, 1)?;
        witness.queue_peak = witness.queue_peak.max(frames.len());
        while let Some(source) = frames.last_vertex() {
            control.tick().await?;
            let next = control
                .next_dfs_row(
                    frames
                        .last_row()
                        .ok_or(ExecutionError::InvalidUpstreamResult)?,
                )
                .await?;
            frames.compact_last();
            match next {
                Some((target, _)) => {
                    control.tick().await?;
                    let index = *indices
                        .get(target)
                        .ok_or(ExecutionError::InvalidUpstreamResult)?;
                    witness.edges_scanned = add(witness.edges_scanned, 1)?;
                    if index == usize::MAX {
                        let row = SealedRow {
                            cx: control.cx,
                            row: graph.neighbor_cursor_controlled(control.cx, target, None)?,
                        };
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
                        let mut start = members.len();
                        let mut minimum = source;
                        loop {
                            control.tick().await?;
                            start = start
                                .checked_sub(1)
                                .ok_or(ExecutionError::InvalidUpstreamResult)?;
                            let member = members[start];
                            minimum = minimum.min(member);
                            if member == source {
                                break;
                            }
                        }
                        // A single SCC can contain the entire graph. Never
                        // hide these walks in one unbounded "component step".
                        for &member in &members[start..] {
                            control.tick().await?;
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
        control.tick().await?;
        if label == usize::MAX {
            return Err(ExecutionError::InvalidUpstreamResult.into());
        }
    }
    control.tick().await?;
    Ok((
        KernelOutput {
            values: KernelValues::Components(labels),
            row_count: n,
            witness,
        },
        frames.workspace(),
    ))
}

async fn shallow_bfs<Yield, YieldFuture>(
    graph: &SealedGraphView,
    source: usize,
    cutoff: Option<usize>,
    admission: &ResultAdmission,
    workspace_limit: usize,
    control: &mut Cooperate<'_, Yield, impl Guard>,
) -> Result<(KernelOutput, usize)>
where
    Yield: FnMut() -> YieldFuture,
    YieldFuture: Future<Output = ()>,
{
    admission.rows(1)?;
    control.tick().await?;
    let n = graph.node_count();
    let degree = if cutoff == Some(0) {
        0
    } else {
        graph
            .degree(source)
            .ok_or(ExecutionError::InvalidUpstreamResult)?
    };
    let maximum = shallow_bfs::capacity(n, degree, admission.backing_rows())?;
    let mut state = shallow_bfs::Search::new(n, source, maximum, workspace_limit)?;
    let mut witness = super::shallow_bfs_witness();
    if cutoff != Some(0) {
        control.tick().await?;
        let mut row = graph.neighbor_cursor_controlled(control.cx, source, None)?;
        while let Some((neighbor, _)) = control.next(&mut row).await? {
            control.tick().await?;
            witness.edges_scanned = add(witness.edges_scanned, 1)?;
            state.visit(neighbor, &mut |rows| admission.rows(rows))?;
        }
    }
    // Raw history, excluded endpoints and a final fallible EOF all consume
    // the same cooperative fuel as ordinary scans. No result escapes early.
    control.tick().await?;
    let row_count = state.row_count();
    let workspace = state.workspace_bytes();
    Ok((
        KernelOutput {
            values: KernelValues::ShallowDistances(state.finish()),
            row_count,
            witness,
        },
        workspace,
    ))
}

async fn bfs<Yield, YieldFuture>(
    graph: &SealedGraphView,
    source: usize,
    cutoff: Option<usize>,
    admission: &ResultAdmission,
    control: &mut Cooperate<'_, Yield, impl Guard>,
) -> Result<KernelOutput>
where
    Yield: FnMut() -> YieldFuture,
    YieldFuture: Future<Output = ()>,
{
    let n = graph.node_count();
    let mut distances = reserve(n)?;
    let mut queue = reserve(n)?;
    for _ in 0..n {
        control.tick().await?;
        distances.push(None);
    }
    *distances
        .get_mut(source)
        .ok_or(ExecutionError::InvalidUpstreamResult)? = Some(HopDistance::ZERO);
    queue.push(source);
    let mut head = 0usize;
    let mut witness = ComplexityWitness {
        algorithm: "single_source_shortest_path_length_bfs".to_owned(),
        complexity_claim: "O(|V| log(1+H) + H log(1+|V|)) compressed row visits".to_owned(),
        nodes_touched: 0,
        edges_scanned: 0,
        queue_peak: 1,
    };
    while head < queue.len() {
        control.tick().await?;
        // The immutable projection admitted all adjacency before this call.
        // Every discovered vertex already has its final BFS distance. Keep
        // this boundary after the current row's EOF, with a live fuel/guard
        // check before omitting the remaining row opens.
        if queue.len() == n {
            break;
        }
        let vertex = queue[head];
        head += 1;
        witness.nodes_touched = add(witness.nodes_touched, 1)?;
        let depth = distances[vertex].ok_or(ExecutionError::InvalidUpstreamResult)?;
        if cutoff.is_some_and(|limit| depth.hops() >= limit) {
            continue;
        }
        let next_depth = depth.checked_next().ok_or(ExecutionError::SizeOverflow)?;
        let mut row = graph.neighbor_cursor_controlled(control.cx, vertex, None)?;
        while let Some((neighbor, _)) = control.next(&mut row).await? {
            control.tick().await?;
            witness.edges_scanned = add(witness.edges_scanned, 1)?;
            let distance = distances
                .get_mut(neighbor)
                .ok_or(ExecutionError::InvalidUpstreamResult)?;
            if distance.is_none() {
                admission.rows(add(queue.len(), 1)?)?;
                *distance = Some(next_depth);
                queue.push(neighbor);
                witness.queue_peak = witness.queue_peak.max(queue.len() - head);
            }
        }
    }
    Ok(KernelOutput {
        values: KernelValues::Distances(distances),
        row_count: queue.len(),
        witness,
    })
}

async fn pagerank<Yield, YieldFuture>(
    graph: &SealedGraphView,
    options: PageRankOptions,
    source: Option<usize>,
    control: &mut Cooperate<'_, Yield, impl Guard>,
) -> Result<KernelOutput>
where
    Yield: FnMut() -> YieldFuture,
    YieldFuture: Future<Output = ()>,
{
    let n = graph.node_count();
    if source.is_some_and(|source| source >= n) || source.is_some() != options.source().is_some() {
        return Err(ExecutionError::InvalidUpstreamResult.into());
    }
    let mut witness = ComplexityWitness {
        algorithm: options.witness_algorithm().to_owned(),
        complexity_claim: "O(k * (|V| log(1+H) + H log(1+|V|))) compressed row visits".to_owned(),
        nodes_touched: 0,
        edges_scanned: 0,
        queue_peak: 0,
    };
    if n == 0 {
        return Ok(KernelOutput {
            values: KernelValues::Scores(Vec::new()),
            row_count: 0,
            witness,
        });
    }
    let normalization =
        super::PageRankNormalization::select(n, options.weighted(), graph.has_unit_weights());
    let mut sums = normalization.reserve_sums(n)?;
    let mut ranks = reserve(n)?;
    let mut next = reserve(n)?;
    let population = n as f64;
    for source in 0..n {
        control.tick().await?;
        if normalization == super::PageRankNormalization::WeightedSums {
            let mut sum = 0.0;
            // Projection admission already proved that degree-zero rows
            // contain no selected weights, even if raw history is nonempty.
            if graph.degree(source) != Some(0) {
                let mut row = graph.neighbor_cursor_controlled(control.cx, source, None)?;
                while let Some((_, weight)) = control.next(&mut row).await? {
                    control.tick().await?;
                    if weight < 0.0 {
                        return Err(ExecutionError::NegativeWeight.into());
                    }
                    sum += weight;
                    if !sum.is_finite() {
                        return Err(ExecutionError::NonFiniteWeightSum.into());
                    }
                }
            }
            sums.push(sum);
        } else {
            graph
                .degree(source)
                .ok_or(ExecutionError::InvalidUpstreamResult)?;
        }
        ranks.push(1.0 / population);
        next.push(0.0);
    }
    for iteration in 0..options.max_iter() {
        control.tick().await?;
        let mut dangling_mass = 0.0;
        for source in 0..n {
            control.tick().await?;
            if normalization.sum(&sums, source, || graph.degree(source))? == 0.0 {
                dangling_mass += ranks[source];
            }
        }
        let initial = crate::execute::PageRankRestart::new(
            source,
            options.alpha(),
            population,
            dangling_mass,
        );
        for (target, value) in next.iter_mut().enumerate() {
            control.tick().await?;
            *value = initial.at(target);
        }
        for source in 0..n {
            control.tick().await?;
            let push = options.alpha() * ranks[source];
            let sum = normalization.sum(&sums, source, || graph.degree(source))?;
            // The live vertex tick survives omission. Zero-weight nonempty
            // rows retain their ordered contributions and final EOF.
            if graph.degree(source) == Some(0) {
                continue;
            }
            let mut row = graph.neighbor_cursor_controlled(control.cx, source, None)?;
            while let Some((target, weight)) = control.next(&mut row).await? {
                control.tick().await?;
                // Preserve the synchronous/fnx scalar order across EVERY pause:
                // divide before multiply, ascending targets and ordered sums.
                let share = if options.weighted() {
                    if sum > 0.0 { weight / sum } else { weight }
                } else if sum > 0.0 {
                    1.0 / sum
                } else {
                    0.0
                };
                let value = next
                    .get_mut(target)
                    .ok_or(ExecutionError::InvalidUpstreamResult)?;
                *value += push * share;
                witness.edges_scanned = add(witness.edges_scanned, 1)?;
            }
        }
        let mut delta = 0.0;
        for index in 0..n {
            control.tick().await?;
            if !next[index].is_finite() || next[index] < 0.0 {
                return Err(ExecutionError::InvalidNumericResult.into());
            }
            delta += (next[index] - ranks[index]).abs();
        }
        std::mem::swap(&mut ranks, &mut next);
        witness.nodes_touched = add(witness.nodes_touched, n)?;
        if options.iteration_complete(iteration + 1, delta, population) {
            return Ok(KernelOutput {
                values: KernelValues::Scores(ranks),
                row_count: n,
                witness,
            });
        }
    }
    Err(ExecutionError::NotConverged {
        max_iterations: options.max_iter(),
        witness,
    }
    .into())
}
