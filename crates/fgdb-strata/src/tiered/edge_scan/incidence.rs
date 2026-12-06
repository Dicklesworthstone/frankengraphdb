//! Independent cold incidence positions over one admitted partition. Shared
//! authenticated descriptor routing excludes unrelated payloads before reads.
//! The existing EId merge selects history winners and property locators.

use super::*;
use crate::store::{
    BufferedScanEvent, BufferedVertexCandidate, BufferedVertexProperties, BufferedVertexScanState,
};
use fgdb_types::VId;

mod stream;
pub use stream::BufferedEdgeIncidenceScan;

mod selected_roots;

/// Stored incidence direction, independent of a query language's operator IR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BufferedEdgeDirection {
    Outgoing,
    Incoming,
    Undirected,
}

impl BufferedEdgeDirection {
    fn matches(self, entry: &AdjacencyEntry, endpoint: VId) -> bool {
        match self {
            Self::Outgoing => entry.src == endpoint,
            Self::Incoming => entry.dst == endpoint,
            Self::Undirected => entry.src == endpoint || entry.dst == endpoint,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Incidence {
    pub(super) endpoint: VId,
    pub(super) relation: Option<RelationId>,
    pub(super) direction: BufferedEdgeDirection,
    pub(super) after: Option<EId>,
}
impl Incidence {
    pub(super) fn matches(self, entry: &AdjacencyEntry) -> bool {
        self.relation.is_none_or(|r| r == entry.relation)
            && self.direction.matches(entry, self.endpoint)
    }
}

struct Driver<'source, V: Vfs> {
    root: BufferedEdgeScan<'source, V>,
    vertices: Option<BufferedVertexScanState>,
    // One independently demanded relation beside a possible root run. A
    // cached None records successful ineligibility, never a failed load.
    // The pinned root/cut/profile cannot change while this driver borrows it.
    native_incident: Option<(RelationId, Option<published::RunCursor>)>,
}

// At most one retained successor stream. `next` is the EXACT request that may
// reuse its heads, including the last returned historical identity. A repeat,
// backwards seek or different incidence starts anew; no traversal-depth or
// caller identity is guessed. None state records proven EOF without retaining
// a decoded block or heap. This is not a neighborhood/result cache.
struct Continuation {
    next: Incidence,
    state: Option<State>,
}

/// One root stream plus independently positioned indexed incidence requests.
/// Ordinary incidence requests seek the partition's authenticated descriptor
/// directory. They do not scan graph payloads to construct query-local routing.
/// Outgoing keys are exact; incoming ranges can admit unrelated rows within a
/// selected block, which the ordinary incidence predicate then rejects.
/// All histories in a routed block remain authoritative until native resolution.
///
/// Routing is shared resident descriptor metadata, bounded and charged during
/// authenticated partition admission, with no per-edge routing entries. Query
/// seeks and payload reads share one cumulative source allowance. This is not
/// a durable index or an optimal I/O bound: broad incoming ranges can select
/// many blocks, and each successor can refault its routed bounded blocks.
/// The ordinary routed source keeps no full edge directory or neighborhood
/// payload bag. Under the opt-in complete-run profile, same-relation requests
/// reuse a typed root's charged endpoint/EId locators. Other typed requests can
/// admit one independent relation image, post-seal suffix and locator, reused
/// across outer roots.
/// Switching the incident relation releases that source before its replacement
/// is admitted. Both sources share the pool and cumulative work allowance;
/// independent root positions and stored edge orientation remain unchanged.
///
/// Root exhaustion does not disable nested reads: the final root edge may still
/// have children. Close/error/drop of a POLLED pending call drops the complete
/// driver and root heads, and makes all later calls inert.
/// Returned edge/endpoints own their charges independently. This is owner-level
/// storage access, not a Warden grant or cross-process retention lease.
pub struct BufferedEdgeJoinScan<'source, V: Vfs> {
    owner: std::sync::Arc<()>,
    driver: Option<Driver<'source, V>>,
    continuation: Option<Continuation>,
    as_of: CommitSeq,
    work: usize,
}

/// An affine join position detached from its exclusive partition borrow.
///
/// Root, child continuation, optional native run and cumulative physical work
/// remain one owner. Root exhaustion still permits children of the final root;
/// a closed or failed driver remains terminal when reattached. This is not a
/// durable resume token and cannot be moved to a different admitted source.
pub struct BufferedEdgeJoinScanState {
    owner: std::sync::Arc<()>,
    driver: Option<DetachedDriver>,
    continuation: Option<Continuation>,
    as_of: CommitSeq,
    work: usize,
}

struct DetachedDriver {
    root: BufferedEdgeScanState,
    vertices: Option<BufferedVertexScanState>,
    native_incident: Option<(RelationId, Option<published::RunCursor>)>,
}

impl BufferedEdgeJoinScanState {
    pub const fn snapshot_seq(&self) -> CommitSeq {
        self.as_of
    }

    pub const fn work_used(&self) -> usize {
        self.work
    }

    pub fn is_closed(&self) -> bool {
        self.driver.is_none()
    }
}

impl core::fmt::Debug for BufferedEdgeJoinScanState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BufferedEdgeJoinScanState")
            .field("snapshot", &self.as_of)
            .field("closed", &self.is_closed())
            .field("work", &self.work)
            .field("source", &"[REDACTED]")
            .finish()
    }
}

impl<V: Vfs> BufferedPartition<V> {
    /// Reattach the complete joined source to the same admitted partition and
    /// profile. Ownership is checked even for a terminal position. No routing,
    /// prefix replay or fresh work allowance is introduced by reattachment.
    pub fn resume_edge_join_scan(
        &mut self,
        cx: &QueryCx,
        state: BufferedEdgeJoinScanState,
    ) -> Result<BufferedEdgeJoinScan<'_, V>, BufferedReadError> {
        if !std::sync::Arc::ptr_eq(self.scan_owner(), &state.owner) {
            return Err(invalid_load());
        }
        cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
        let driver = match state.driver {
            Some(driver) => Some(Driver {
                root: self.resume_edge_scan(cx, driver.root)?,
                vertices: driver.vertices,
                native_incident: driver.native_incident,
            }),
            None => None,
        };
        Ok(BufferedEdgeJoinScan {
            owner: state.owner,
            driver,
            continuation: state.continuation,
            as_of: state.as_of,
            work: state.work,
        })
    }
}

impl<'source, V: Vfs> BufferedEdgeScan<'source, V> {
    /// Add independently positioned cold incidence access without reading or
    /// allocating routing metadata. An unpolled query still does no source I/O.
    /// A live source preserves its current root position and cumulative work.
    /// A source closed, failed or exhausted before conversion stays terminal.
    /// After conversion, ordinary root exhaustion still permits children of
    /// the final root.
    pub fn into_join_scan(self) -> BufferedEdgeJoinScan<'source, V> {
        let active = self.state.is_some();
        BufferedEdgeJoinScan {
            owner: self.partition.scan_owner().clone(),
            as_of: self.as_of,
            work: self.work.used,
            continuation: None,
            driver: active.then_some(Driver {
                root: self,
                vertices: None,
                native_incident: None,
            }),
        }
    }
}

impl<V: Vfs> core::fmt::Debug for BufferedEdgeJoinScan<'_, V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BufferedEdgeJoinScan")
            .field("snapshot", &self.as_of)
            .field("closed", &self.is_closed())
            .field("work", &self.work_used())
            .field("source", &"[REDACTED]")
            .finish()
    }
}

impl<V: Vfs> BufferedEdgeJoinScan<'_, V> {
    /// Release the partition borrow while retaining every independent position
    /// and reservation. The source remains bound to its exact admitted owner.
    pub fn into_state(self) -> BufferedEdgeJoinScanState {
        let work = self.work_used();
        BufferedEdgeJoinScanState {
            owner: self.owner,
            driver: self.driver.map(|driver| DetachedDriver {
                root: driver.root.into_state(),
                vertices: driver.vertices,
                native_incident: driver.native_incident,
            }),
            continuation: self.continuation,
            as_of: self.as_of,
            work,
        }
    }

    pub const fn snapshot_seq(&self) -> CommitSeq {
        self.as_of
    }
    pub fn work_used(&self) -> usize {
        self.driver.as_ref().map_or(self.work, |d| d.root.work.used)
    }
    pub fn is_closed(&self) -> bool {
        self.driver.is_none()
    }
    pub fn close(&mut self) {
        self.work = self.work_used();
        self.continuation = None;
        self.driver = None;
    }

    /// Resolve an explicitly selected vertex at this driver's retained cut.
    /// Candidate admission precedes history lookup and every source operation
    /// shares the ordinary cumulative work limit. No vertex or edge root heap
    /// is constructed. The caller owns candidate ordering and deduplication;
    /// this is a point read, not a new root-scan position.
    ///
    /// An absent or retired identity still returns its admitted candidate with
    /// no row. Error or dropping a polled pending read closes the whole driver,
    /// as with ordinary root and incidence pulls. No partial read can resume.
    pub async fn vertex_candidate_with<C: Send>(
        &mut self,
        cx: &QueryCx,
        vid: VId,
        observe: &mut (impl FnMut(BufferedScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedVertexCandidate>, BufferedScanError<C>> {
        let Some(mut driver) = self.driver.take() else {
            return Ok(None);
        };
        self.continuation = None;
        cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
        observe(BufferedScanEvent::Identity(vid)).map_err(BufferedScanError::Control)?;
        let used = &mut self.work;
        let result = driver
            .root
            .partition
            .edge_scan_vertex(cx, vid, self.as_of, &mut driver.root.work, &mut |event| {
                debug_assert_eq!(event, BufferedEdgeScanEvent::Work);
                observe(BufferedScanEvent::Work)?;
                *used = used.saturating_add(1);
                Ok(())
            })
            .await;
        self.work = driver.root.work.used;
        if result.is_ok() {
            self.driver = Some(driver);
        }
        result.map(|row| Some(BufferedVertexCandidate { vid, row }))
    }

    /// Resolve only a selected vertex's identity, lifetime and labels. The
    /// candidate, shared work meter and terminal lifecycle match the complete
    /// seeded read; property payloads are not requested.
    pub async fn vertex_topology_candidate_with<C: Send>(
        &mut self,
        cx: &QueryCx,
        vid: VId,
        observe: &mut (impl FnMut(BufferedScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedVertexCandidate<BufferedVertexTopology>>, BufferedScanError<C>> {
        let Some(mut driver) = self.driver.take() else {
            return Ok(None);
        };
        self.continuation = None;
        cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
        observe(BufferedScanEvent::Identity(vid)).map_err(BufferedScanError::Control)?;
        let used = &mut self.work;
        let result = driver
            .root
            .partition
            .edge_scan_vertex_topology(cx, vid, self.as_of, &mut driver.root.work, &mut |event| {
                debug_assert_eq!(event, BufferedEdgeScanEvent::Work);
                observe(BufferedScanEvent::Work)?;
                *used = used.saturating_add(1);
                Ok(())
            })
            .await;
        self.work = driver.root.work.used;
        if result.is_ok() {
            self.driver = Some(driver);
        }
        result.map(|row| Some(BufferedVertexCandidate { vid, row }))
    }

    /// Resolve selected keys only after this vertex's visible history
    /// winner is known. The returned partial owner retains the same-cut labels
    /// and distinguishes an absent key from a stored NULL. Every history and
    /// materialization event shares this driver's cumulative source allowance.
    pub async fn vertex_properties_candidate_with<C: Send>(
        &mut self,
        cx: &QueryCx,
        vid: VId,
        keys: PropertySelection,
        observe: &mut (impl FnMut(BufferedScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedVertexCandidate<BufferedVertexProperties>>, BufferedScanError<C>>
    {
        let Some(mut driver) = self.driver.take() else {
            return Ok(None);
        };
        self.continuation = None;
        cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
        observe(BufferedScanEvent::Identity(vid)).map_err(BufferedScanError::Control)?;
        let used = &mut self.work;
        let result = driver
            .root
            .partition
            .edge_scan_vertex_properties(
                cx,
                vid,
                keys,
                self.as_of,
                &mut driver.root.work,
                &mut |event| {
                    debug_assert_eq!(event, BufferedEdgeScanEvent::Work);
                    observe(BufferedScanEvent::Work)?;
                    *used = used.saturating_add(1);
                    Ok(())
                },
            )
            .await;
        self.work = driver.root.work.used;
        if result.is_ok() {
            self.driver = Some(driver);
        }
        result.map(|row| Some(BufferedVertexCandidate { vid, row }))
    }

    /// Resolve a selected vertex through topology-first admission before
    /// decoding its requested fields. The root and incidence positions retain
    /// the same cut and cumulative physical allowance. Hidden or absent roots
    /// return no row; failure or a dropped polled read closes the whole driver.
    pub async fn vertex_admitted_properties_candidate_with<C: Send>(
        &mut self,
        cx: &QueryCx,
        vid: VId,
        keys: PropertySelection,
        admit: &mut (impl FnMut(VId, &[fgdb_delta_types::LabelId]) -> Result<bool, C> + Send),
        observe: &mut (impl FnMut(BufferedScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedVertexCandidate<BufferedVertexProperties>>, BufferedScanError<C>>
    {
        let Some(mut driver) = self.driver.take() else {
            return Ok(None);
        };
        self.continuation = None;
        let used = &mut self.work;
        let result = driver
            .root
            .vertex_admitted_properties_candidate_with(cx, vid, keys, admit, &mut |event| {
                debug_assert_eq!(event, BufferedEdgeScanEvent::Work);
                observe(BufferedScanEvent::Work)?;
                *used = used.saturating_add(1);
                Ok(())
            })
            .await;
        self.work = driver.root.work.used;
        if result.is_ok() {
            self.driver = Some(driver);
        }
        result
    }

    /// The next canonical vertex identity at this source's exact cut, including
    /// isolates and invisible historical candidates. The ordinary vertex merge
    /// owns its strict successor position, independently of edge root and
    /// incident positions. Its heap and bounded active patch are admitted only
    /// on the first vertex pull, so edge-only joins allocate no vertex state.
    ///
    /// Vertex and edge reads share one cumulative source-work allowance and one
    /// admitted partition. The partition is loaned to the existing vertex
    /// cursor for this pull; its owned merge state is retained without copying
    /// records or restarting the patch scan. A new vertex root releases the
    /// preceding incidence continuation. Vertex exhaustion still permits
    /// incident reads for the final root. Any error or dropped polled future
    /// releases all source state and makes every later method inert.
    pub async fn next_vertex_candidate<C: Send>(
        &mut self,
        cx: &QueryCx,
        observe: &mut (impl FnMut(BufferedScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedVertexCandidate>, BufferedScanError<C>> {
        let Some(mut driver) = self.driver.take() else {
            return Ok(None);
        };
        self.continuation = None;
        let mut scan = driver.root.partition.vertex_scan_from_state(
            cx,
            self.as_of,
            driver.vertices.take(),
            driver.root.work.used,
            driver.root.work.limit,
        )?;
        let used = &mut self.work;
        let result = scan
            .next_candidate_with(cx, &mut |event| {
                observe(event)?;
                if event == BufferedScanEvent::Work {
                    *used = used.saturating_add(1);
                }
                Ok(())
            })
            .await;
        self.work = scan.work_used();
        let state = scan.into_state();
        driver.root.work.used = self.work;
        if result.is_ok() {
            driver.vertices = Some(state);
            self.driver = Some(driver);
        }
        result
    }

    /// Advance the independent vertex root through topology-first admission,
    /// then materialize only selected fields of the same historical winner.
    /// Denied or retired roots advance their private position with no payload.
    /// Vertex and incidence reads share this driver's cumulative work limit;
    /// detaching, reattaching and moving to another root never reset it.
    /// Error or dropping a polled pending pull closes every source position.
    pub async fn next_admitted_vertex_properties_candidate_with<C: Send>(
        &mut self,
        cx: &QueryCx,
        keys: PropertySelection,
        admit: &mut (impl FnMut(VId, &[fgdb_delta_types::LabelId]) -> Result<bool, C> + Send),
        observe: &mut (impl FnMut(BufferedScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedVertexCandidate<BufferedVertexProperties>>, BufferedScanError<C>>
    {
        let Some(mut driver) = self.driver.take() else {
            return Ok(None);
        };
        self.continuation = None;
        let mut scan = driver.root.partition.vertex_scan_from_state(
            cx,
            self.as_of,
            driver.vertices.take(),
            driver.root.work.used,
            driver.root.work.limit,
        )?;
        let used = &mut self.work;
        let result = scan
            .next_admitted_properties_candidate_with(cx, keys, admit, &mut |event| {
                observe(event)?;
                if event == BufferedScanEvent::Work {
                    *used = used.saturating_add(1);
                }
                Ok(())
            })
            .await;
        self.work = scan.work_used();
        let state = scan.into_state();
        driver.root.work.used = self.work;
        if result.is_ok() {
            driver.vertices = Some(state);
            self.driver = Some(driver);
        }
        result
    }

    pub async fn next_with_endpoints<C: Send>(
        &mut self,
        cx: &QueryCx,
        relation: Option<RelationId>,
        observe: &mut (impl FnMut(BufferedEdgeScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedEdgeCandidate<BufferedEdgeEndpoints>>, BufferedScanError<C>> {
        let Some(mut driver) = self.driver.take() else {
            return Ok(None);
        };
        // A new root no longer needs its preceding child continuation. Drop
        // the charged child workspace before the root faults another block.
        self.continuation = None;
        let used = &mut self.work;
        let result = driver
            .root
            .next_with_endpoints(cx, relation, &mut |event| {
                observe(event)?;
                if event == BufferedEdgeScanEvent::Work {
                    *used = used.saturating_add(1);
                }
                Ok(())
            })
            .await;
        self.work = driver.root.work.used;
        if result.is_ok() {
            self.driver = Some(driver);
        }
        result
    }

    /// Root counterpart of next_with_endpoints retaining topology and endpoint
    /// labels only. Nested reads keep their independent complete-record demand;
    /// projecting this root does not weaken any incident or vertex reader.
    pub async fn next_topology_with_endpoints<C: Send>(
        &mut self,
        cx: &QueryCx,
        relation: Option<RelationId>,
        observe: &mut (impl FnMut(BufferedEdgeScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedEdgeCandidate<BufferedEdgeTopologyEndpoints>>, BufferedScanError<C>>
    {
        let Some(mut driver) = self.driver.take() else {
            return Ok(None);
        };
        self.continuation = None;
        let used = &mut self.work;
        let result = driver
            .root
            .next_topology_with_endpoints(cx, relation, &mut |event| {
                observe(event)?;
                if event == BufferedEdgeScanEvent::Work {
                    *used = used.saturating_add(1);
                }
                Ok(())
            })
            .await;
        self.work = driver.root.work.used;
        if result.is_ok() {
            self.driver = Some(driver);
        }
        result
    }

    /// Root counterpart of next_properties_candidate_with with same-cut
    /// endpoint topology. Independent incidence and vertex reads keep their
    /// complete-record demand and share the same cumulative work allowance.
    /// Error or a dropped polled future closes the whole driver.
    pub async fn next_properties_with_endpoints<C: Send>(
        &mut self,
        cx: &QueryCx,
        relation: Option<RelationId>,
        keys: PropertySelection,
        observe: &mut (impl FnMut(BufferedEdgeScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedEdgeCandidate<BufferedEdgePropertiesEndpoints>>, BufferedScanError<C>>
    {
        let Some(mut driver) = self.driver.take() else {
            return Ok(None);
        };
        self.continuation = None;
        let used = &mut self.work;
        let result = driver
            .root
            .next_properties_with_endpoints(cx, relation, keys, &mut |event| {
                observe(event)?;
                if event == BufferedEdgeScanEvent::Work {
                    *used = used.saturating_add(1);
                }
                Ok(())
            })
            .await;
        self.work = driver.root.work.used;
        if result.is_ok() {
            self.driver = Some(driver);
        }
        result
    }

    /// Admit a root's topology before loading selected edge and endpoint
    /// fields. Exhausting the root does not close its independent incidence
    /// source, including when this returns the final root candidate.
    pub async fn next_admitted_properties_and_endpoint_properties<C: Send>(
        &mut self,
        cx: &QueryCx,
        relation: Option<RelationId>,
        keys: PropertySelection,
        endpoint_keys: PropertySelection,
        admit: &mut (impl FnMut(&BufferedEdgeTopologyEndpoints) -> Result<bool, C> + Send),
        observe: &mut (impl FnMut(BufferedEdgeScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedEdgeCandidate<BufferedEdgePropertiesEndpoints>>, BufferedScanError<C>>
    {
        let Some(mut driver) = self.driver.take() else {
            return Ok(None);
        };
        self.continuation = None;
        let used = &mut self.work;
        let result = driver
            .root
            .next_admitted_properties_and_endpoint_properties(
                cx,
                relation,
                keys,
                endpoint_keys,
                admit,
                &mut |event| {
                    observe(event)?;
                    if event == BufferedEdgeScanEvent::Work {
                        *used = used.saturating_add(1);
                    }
                    Ok(())
                },
            )
            .await;
        self.work = driver.root.work.used;
        if result.is_ok() {
            self.driver = Some(driver);
        }
        result
    }

    /// Select an independent historical successor and authorize its relation
    /// and both endpoint topologies before any selected value is decoded.
    /// A denied or invisible identity still returns its EId with no row, so a
    /// caller can advance without charging visible-candidate work.
    ///
    /// Root position and cumulative physical work are shared with ordinary
    /// joined reads. The same exact-request continuation retains routed merge
    /// heads across successors, while native complete-run admission keeps its
    /// existing contract. Errors and dropped polled pulls close both positions.
    #[allow(clippy::too_many_arguments)]
    pub async fn next_incident_admitted_properties_and_endpoint_properties<C: Send>(
        &mut self,
        cx: &QueryCx,
        endpoint: VId,
        relation: Option<RelationId>,
        direction: BufferedEdgeDirection,
        after: Option<EId>,
        keys: PropertySelection,
        endpoint_keys: PropertySelection,
        admit: &mut (impl FnMut(&BufferedEdgeTopologyEndpoints) -> Result<bool, C> + Send),
        observe: &mut (impl FnMut(BufferedEdgeScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedEdgeCandidate<BufferedEdgePropertiesEndpoints>>, BufferedScanError<C>>
    {
        let Some(mut driver) = self.driver.take() else {
            return Ok(None);
        };
        let mut continuation = self.continuation.take();
        let request = Incidence {
            endpoint,
            relation,
            direction,
            after,
        };
        let used = &mut self.work;
        let result = driver
            .continue_incident_admitted(
                cx,
                request,
                &mut continuation,
                keys,
                endpoint_keys,
                admit,
                &mut |event| {
                    observe(event)?;
                    if event == BufferedEdgeScanEvent::Work {
                        *used = used.saturating_add(1);
                    }
                    Ok(())
                },
            )
            .await;
        self.work = driver.root.work.used;
        if result.is_ok() {
            self.continuation = continuation;
            self.driver = Some(driver);
        }
        result
    }

    /// The first historical incident EId strictly greater than `after`.
    /// Positions belong to the caller's traversal prefix, never to the root.
    /// Emit Identity exactly once before resolving the winning history, even
    /// if it is invisible at the selected cut. EOF emits no identity. Discovery
    /// reads bounded block keys after routing or admits the selected complete
    /// relation run, under the same work meter. It never reports a run's global
    /// minimum as an incident identity for an unrelated endpoint.
    pub async fn next_incident_with_endpoints<C: Send>(
        &mut self,
        cx: &QueryCx,
        endpoint: VId,
        relation: Option<RelationId>,
        direction: BufferedEdgeDirection,
        after: Option<EId>,
        observe: &mut (impl FnMut(BufferedEdgeScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedEdgeCandidate<BufferedEdgeEndpoints>>, BufferedScanError<C>> {
        let Some(mut driver) = self.driver.take() else {
            return Ok(None);
        };
        self.continuation = None;
        let request = Incidence {
            endpoint,
            relation,
            direction,
            after,
        };
        let used = &mut self.work;
        let result = driver
            .incident(cx, request, &mut |event| {
                observe(event)?;
                if event == BufferedEdgeScanEvent::Work {
                    *used = used.saturating_add(1);
                }
                Ok(())
            })
            .await;
        self.work = driver.root.work.used;
        if result.is_ok() {
            self.driver = Some(driver);
        }
        result
    }

    /// The same exclusive historical successor contract as
    /// `next_incident_with_endpoints`, retaining one continuation between pulls.
    /// Reuse occurs only for the same endpoint/relation/direction and `after`
    /// equal to the last returned candidate's EId (including invisible ones).
    /// Repeated, skipped, backwards or interleaved positions are valid requests:
    /// they release the old continuation before seeding another bounded merge.
    /// Root pulls and the independent successor method also release it.
    ///
    /// Only matching histories enter the retained permutation. Original row
    /// positions remain property locators, and every version of a matching
    /// identity participates in the ordinary same-cut winner selection. An
    /// exhausted continuation retains only its request, not heap or payload.
    /// Even repeated EOF checks observe the cumulative work/cancellation limit.
    ///
    /// At most one additional routed heap and bounded decoded block, or one
    /// complete run image with its suffix and locator, remain charged beside
    /// the root. The run locator can serve different endpoints without rebuilding
    /// its directory.
    /// A deep join may still reseed after switching incidences; this is not a
    /// per-depth cache, persistent index or optimal I/O guarantee. Errors never
    /// retry through the independent path. All state is taken before awaiting,
    /// so a dropped polled future fuses the entire source just like other pulls.
    pub async fn next_incident_retained_with_endpoints<C: Send>(
        &mut self,
        cx: &QueryCx,
        endpoint: VId,
        relation: Option<RelationId>,
        direction: BufferedEdgeDirection,
        after: Option<EId>,
        observe: &mut (impl FnMut(BufferedEdgeScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedEdgeCandidate<BufferedEdgeEndpoints>>, BufferedScanError<C>> {
        let Some(mut driver) = self.driver.take() else {
            return Ok(None);
        };
        // Both ownership roots leave self before the first possible suspension.
        let mut continuation = self.continuation.take();
        let request = Incidence {
            endpoint,
            relation,
            direction,
            after,
        };
        let used = &mut self.work;
        let result = driver
            .continue_incident(cx, request, &mut continuation, &mut |event| {
                observe(event)?;
                if event == BufferedEdgeScanEvent::Work {
                    *used = used.saturating_add(1);
                }
                Ok(())
            })
            .await;
        self.work = driver.root.work.used;
        if result.is_ok() {
            self.continuation = continuation;
            self.driver = Some(driver);
        }
        result
    }
}

impl<V: Vfs> Driver<'_, V> {
    fn may_select_native_incident(&self, relation: Option<RelationId>) -> bool {
        let Some(relation) = relation else {
            return false;
        };
        self.root.has_published_relation(Some(relation))
            || self
                .native_incident
                .as_ref()
                .is_none_or(|(selected, run)| *selected != relation || run.is_some())
    }

    // Discovery may read one admitted image before an incident identity is
    // known, just as ordinary routed preparation reads block keys first.
    // Only the matching endpoint successor emits Identity. Never admit the
    // run's unrelated global minimum as a child of this traversal prefix.
    async fn published_incident<C: Send>(
        &mut self,
        cx: &QueryCx,
        request: Incidence,
        properties: EdgePropertyAccess,
        observe: &mut (impl FnMut(BufferedEdgeScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<Option<BufferedEdgeCandidate>>, BufferedScanError<C>> {
        if self.root.has_published_relation(request.relation) {
            self.native_incident = None;
            return self
                .root
                .published_incident(cx, request, properties, observe)
                .await;
        }
        let Some(relation) = request.relation else {
            self.native_incident = None;
            return Ok(None);
        };
        if self
            .native_incident
            .as_ref()
            .is_none_or(|(selected, _)| *selected != relation)
        {
            // Refund the preceding source before admitting its replacement.
            self.native_incident = None;
            let run = published::load_incident_run(
                self.root.partition,
                &mut self.root.work,
                cx,
                self.root.as_of,
                relation,
                observe,
            )
            .await?;
            self.native_incident = Some((relation, run));
        }
        let Some((_, Some(run))) = self.native_incident.as_ref() else {
            return Ok(None);
        };
        published::incident_candidate(
            self.root.partition,
            &mut self.root.work,
            run,
            cx,
            self.root.as_of,
            request,
            properties,
            observe,
        )
        .await
        .map(Some)
    }

    async fn continue_incident<C: Send>(
        &mut self,
        cx: &QueryCx,
        request: Incidence,
        continuation: &mut Option<Continuation>,
        observe: &mut (impl FnMut(BufferedEdgeScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedEdgeCandidate<BufferedEdgeEndpoints>>, BufferedScanError<C>> {
        self.root.work.step(cx, observe)?;
        if self.may_select_native_incident(request.relation) {
            // A changed source drops its preceding Tier-D child workspace
            // before admitting a native image or reserving its selected row.
            *continuation = None;
        }
        if let Some(candidate) = self
            .published_incident(cx, request, EdgePropertyAccess::Read, observe)
            .await?
        {
            return match candidate {
                Some(candidate) => self
                    .root
                    .resolve_endpoints(cx, candidate, request.relation, observe)
                    .await
                    .map(Some),
                None => Ok(None),
            };
        }
        if continuation
            .as_ref()
            .is_none_or(|saved| saved.next != request)
        {
            // Do not retain an obsolete decoded block while allocating its
            // replacement, and never attach partial heads to a continuation.
            *continuation = None;
            let state = self
                .prepare_incident(cx, request, true, EdgePropertyAccess::Read, observe)
                .await?;
            *continuation = Some(Continuation {
                next: request,
                state: Some(state),
            });
        }
        let saved = continuation.as_mut().expect("complete continuation");
        let Some(state) = saved.state.as_mut() else {
            return Ok(None);
        };
        let candidate = self
            .root
            .advance(state, cx, EdgePropertyAccess::Read, observe)
            .await?;
        let exhausted = state.heads.is_empty();
        let result = match candidate {
            Some(candidate) => Some(
                self.root
                    .resolve_endpoints(cx, candidate, request.relation, observe)
                    .await?,
            ),
            None => None,
        };
        if let Some(candidate) = &result {
            saved.next.after = Some(candidate.eid);
        }
        if exhausted {
            saved.state = None;
        }
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    async fn continue_incident_admitted<C: Send>(
        &mut self,
        cx: &QueryCx,
        request: Incidence,
        continuation: &mut Option<Continuation>,
        keys: PropertySelection,
        endpoint_keys: PropertySelection,
        admit: &mut (impl FnMut(&BufferedEdgeTopologyEndpoints) -> Result<bool, C> + Send),
        observe: &mut (impl FnMut(BufferedEdgeScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedEdgeCandidate<BufferedEdgePropertiesEndpoints>>, BufferedScanError<C>>
    {
        self.root.work.step(cx, observe)?;
        if self.may_select_native_incident(request.relation) {
            *continuation = None;
        }
        if let Some(candidate) = self
            .published_incident(cx, request, EdgePropertyAccess::Skip, observe)
            .await?
        {
            let Some(candidate) = candidate else {
                return Ok(None);
            };
            // A root run and an independently selected relation use the same
            // canonical selected-row reader. Detach the root state temporarily
            // so its run can be borrowed while the shared work meter advances.
            let selected_root = self.root.has_published_relation(request.relation);
            let root_state = self.root.state.take();
            let run = if selected_root {
                root_state.as_ref().and_then(|state| state.run.as_ref())
            } else {
                self.native_incident
                    .as_ref()
                    .and_then(|(_, run)| run.as_ref())
            }
            .ok_or_else(invalid_load)?;
            let result = self
                .root
                .admit_selected_candidate(
                    cx,
                    candidate,
                    request.relation,
                    keys,
                    endpoint_keys,
                    Some(NativePropertySource::Incidence(run)),
                    None,
                    admit,
                    observe,
                )
                .await;
            self.root.state = root_state;
            return result.map(Some);
        }
        if continuation
            .as_ref()
            .is_none_or(|saved| saved.next != request)
        {
            *continuation = None;
            let state = self
                .prepare_incident(cx, request, true, EdgePropertyAccess::Skip, observe)
                .await?;
            *continuation = Some(Continuation {
                next: request,
                state: Some(state),
            });
        }
        let saved = continuation.as_mut().expect("complete continuation");
        let Some(state) = saved.state.as_mut() else {
            return Ok(None);
        };
        let candidate = self
            .root
            .advance_with_location(state, cx, EdgePropertyAccess::Skip, observe)
            .await?;
        let exhausted = !state.has_more();
        let result = match candidate {
            Some((candidate, location)) => Some(
                self.root
                    .admit_selected_candidate(
                        cx,
                        candidate,
                        request.relation,
                        keys,
                        endpoint_keys,
                        None,
                        location,
                        admit,
                        observe,
                    )
                    .await?,
            ),
            None => None,
        };
        if let Some(candidate) = &result {
            saved.next.after = Some(candidate.eid);
        }
        if exhausted {
            saved.state = None;
        }
        Ok(result)
    }

    async fn incident<C: Send>(
        &mut self,
        cx: &QueryCx,
        request: Incidence,
        observe: &mut (impl FnMut(BufferedEdgeScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedEdgeCandidate<BufferedEdgeEndpoints>>, BufferedScanError<C>> {
        if let Some(candidate) = self
            .published_incident(cx, request, EdgePropertyAccess::Read, observe)
            .await?
        {
            return match candidate {
                Some(candidate) => self
                    .root
                    .resolve_endpoints(cx, candidate, request.relation, observe)
                    .await
                    .map(Some),
                None => Ok(None),
            };
        }
        let mut state = self
            .prepare_incident(cx, request, false, EdgePropertyAccess::Read, observe)
            .await?;
        // The admission validator fixes each EId's endpoints and relation.
        // Therefore routing includes EVERY version/restatement of this EId;
        // native advance sees the same creation/publication order as root scan.
        let candidate = self
            .root
            .advance(&mut state, cx, EdgePropertyAccess::Read, observe)
            .await?;
        drop(state);
        match candidate {
            Some(candidate) => self
                .root
                .resolve_endpoints(cx, candidate, request.relation, observe)
                .await
                .map(Some),
            None => Ok(None),
        }
    }

    async fn prepare_incident<C: Send>(
        &mut self,
        cx: &QueryCx,
        request: Incidence,
        retained: bool,
        _properties: EdgePropertyAccess,
        observe: &mut (impl FnMut(BufferedEdgeScanEvent) -> Result<(), C> + Send),
    ) -> Result<State, BufferedScanError<C>> {
        self.root.work.step(cx, observe)?;
        let mut blocks = self.root.partition.edge_scan_incidence_blocks(
            request.endpoint,
            request.relation,
            request.direction,
        );
        // Only routed blocks receive heads; grow their capacity under a charge
        // before heap insertion. Root heads and their position stay unchanged.
        let mut state = State {
            run: None,
            publication: None,
            heads: Vec::new(),
            orders: Vec::new(),
            order_bytes: 0,
            retain_orders: retained,
            active: None,
            initialized: true,
            incidence: retained.then_some(request),
            _head_charge: Some(
                self.root
                    .partition
                    .reserve_scan_bytes(cx, 1024 + size_of_val(&blocks))?,
            ),
        };
        loop {
            let block = self.root.partition.edge_scan_next_incidence_block(
                &mut blocks,
                cx,
                &mut self.root.work,
                observe,
            )?;
            let Some(block) = block else {
                break;
            };
            // Routing discovers historical identities, not their values. A
            // candidate must be admitted by advance before a property sidecar
            // can fault, allocate or report corruption. The complete-record
            // path upgrades this topology image after that admission, keeping
            // the same original row positions and retained permutation.
            self.root
                .load(
                    &mut state,
                    cx,
                    block,
                    None,
                    EdgePropertyAccess::Skip,
                    observe,
                )
                .await?;
            let active = state.active.as_ref().ok_or_else(invalid_load)?;
            let mut ordinal = 0;
            if let Some(after) = request.after {
                let mut end = active.order.len();
                while ordinal < end {
                    self.root.work.step(cx, observe)?;
                    let middle = ordinal + (end - ordinal) / 2;
                    if active.order[middle].0 <= after {
                        ordinal = middle + 1;
                    } else {
                        end = middle;
                    }
                }
            }
            let mut head = None;
            for (at, &(eid, created, original)) in active.order.iter().enumerate().skip(ordinal) {
                self.root.work.step(cx, observe)?;
                let entry = active.image.0.get(original).ok_or_else(invalid_load)?;
                if request.matches(entry) {
                    head = Some(Reverse(Head {
                        eid,
                        created,
                        block,
                        ordinal: at,
                        slot: state.orders.len(),
                    }));
                    break;
                }
            }
            if let Some(head) = head {
                let charge = state
                    ._head_charge
                    .as_mut()
                    .expect("incidence heap reservation precedes every head");
                charge.grow(cx, 512).map_err(BufferedReadError::Memory)?;
                state.heads.try_reserve(1).map_err(|_| {
                    BufferedReadError::Memory(MemoryError::AllocationFailed {
                        requested: charge.bytes(),
                    })
                })?;
                if state.retain_orders {
                    state.orders.try_reserve(1).map_err(|_| {
                        BufferedReadError::Memory(MemoryError::AllocationFailed {
                            requested: charge.bytes(),
                        })
                    })?;
                    state.orders.push(None);
                }
                state.check_retained_bytes()?;
                heap_push(&mut state.heads, head, &mut || {
                    self.root.work.step(cx, observe)
                })?;
                // Routing may produce a block with no matching row. Only a
                // real reserved head can later retain its displaced order.
                let active = state.active.as_mut().ok_or_else(invalid_load)?;
                active.slot = state.retain_orders.then_some(head.0.slot);
                active.has_head = true;
            }
        }
        Ok(state)
    }
}

#[cfg(test)]
mod tests;
