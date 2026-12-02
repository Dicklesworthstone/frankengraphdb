//! Staged selected-field points sharing an existing cold source owner. A
//! point never advances or seeds the edge root; detaching the cursor retains
//! its cut, source identity, cumulative work and terminal lifecycle.

use super::*;
use crate::store::{BufferedVertexCandidate, BufferedVertexProperties};
use fgdb_delta_types::LabelId;
use fgdb_types::VId;

/// Complete property metadata for one authorized element at the scan's cut.
/// Keys own only actual non-NULL key identities; they never masquerade as
/// value-bearing property rows. Both arms retain their physical source grant.
pub enum BufferedPropertyMetadata {
    Values(BufferedValue<crate::edge_props::EdgePropertyRow>),
    Keys(BufferedValue<Vec<PropertyKeyId>>),
}

impl core::fmt::Debug for BufferedPropertyMetadata {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Values(_) => "BufferedPropertyMetadata::Values([REDACTED])",
            Self::Keys(_) => "BufferedPropertyMetadata::Keys([REDACTED])",
        })
    }
}

impl<V: Vfs> BufferedEdgeScan<'_, V> {
    /// Enumerate a visible vertex's effective stored fields after topology
    /// admission. Filtering happens before each value decoder. A key-only
    /// request observes only key identity and the already-admitted NULL tag.
    /// Neither mode enumerates catalog keys or reads superseded values.
    #[allow(clippy::too_many_arguments)]
    pub async fn vertex_admitted_metadata_candidate_with<C: Send>(
        &mut self,
        cx: &QueryCx,
        vid: VId,
        keys_only: bool,
        admit: &mut (impl FnMut(VId, &[LabelId]) -> Result<bool, C> + Send),
        visible: &mut (impl FnMut(PropertyKeyId) -> bool + Send),
        observe: &mut (impl FnMut(BufferedEdgeScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedVertexCandidate<BufferedPropertyMetadata>>, BufferedScanError<C>>
    {
        let Some(state) = self.state.take() else {
            return Ok(None);
        };
        let topology = self
            .partition
            .edge_scan_vertex_topology(cx, vid, self.as_of, &mut self.work, observe)
            .await?;
        let row = if let Some(topology) = topology {
            let admitted = admit(vid, topology.labels()).map_err(BufferedScanError::Control)?;
            cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
            drop(topology);
            if admitted {
                Some(if keys_only {
                    BufferedPropertyMetadata::Keys(
                        self.partition
                            .edge_scan_vertex_property_keys(
                                cx,
                                vid,
                                self.as_of,
                                visible,
                                &mut self.work,
                                observe,
                            )
                            .await?
                            .ok_or_else(invalid_load)?,
                    )
                } else {
                    BufferedPropertyMetadata::Values(
                        self.partition
                            .edge_scan_vertex_filtered_properties(
                                cx,
                                vid,
                                self.as_of,
                                visible,
                                &mut self.work,
                                observe,
                            )
                            .await?
                            .ok_or_else(invalid_load)?,
                    )
                })
            } else {
                None
            }
        } else {
            None
        };
        self.state = Some(state);
        Ok(Some(BufferedVertexCandidate { vid, row }))
    }

    /// Enumerate one edge's actual winning property row only after the edge
    /// relation and both same-cut endpoints pass admission. The sidecar uses
    /// the statement's original ordinal, never its merge/sort position.
    #[allow(clippy::too_many_arguments)]
    pub async fn edge_admitted_metadata_candidate_with<C: Send>(
        &mut self,
        cx: &QueryCx,
        eid: EId,
        keys_only: bool,
        admit: &mut (impl FnMut(&BufferedEdgeTopologyEndpoints) -> Result<bool, C> + Send),
        visible: &mut (impl FnMut(PropertyKeyId) -> bool + Send),
        observe: &mut (impl FnMut(BufferedEdgeScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedEdgeCandidate<BufferedPropertyMetadata>>, BufferedScanError<C>> {
        let Some(state) = self.state.take() else {
            return Ok(None);
        };
        let selected = self
            .partition
            .edge_scan_point_topology(cx, eid, self.as_of, &mut self.work, observe)
            .await?;
        let row = if let Some((edge, block, original)) = selected {
            let expected = edge.entry;
            let (source, target) = self
                .resolve_topology_vertices(cx, &expected, observe)
                .await?;
            let topology = BufferedEdgeTopologyEndpoints {
                edge: BufferedEdgeTopology(edge),
                source,
                target,
            };
            let admitted = admit(&topology).map_err(BufferedScanError::Control)?;
            cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
            drop(topology);
            if admitted {
                Some(if keys_only {
                    BufferedPropertyMetadata::Keys(
                        self.partition
                            .edge_scan_property_keys(
                                cx,
                                block,
                                original,
                                expected,
                                visible,
                                &mut self.work,
                                observe,
                            )
                            .await?,
                    )
                } else {
                    BufferedPropertyMetadata::Values(
                        self.partition
                            .edge_scan_filtered_properties(
                                cx,
                                block,
                                original,
                                expected,
                                visible,
                                &mut self.work,
                                observe,
                            )
                            .await?,
                    )
                })
            } else {
                None
            }
        } else {
            None
        };
        self.state = Some(state);
        Ok(Some(BufferedEdgeCandidate { eid, row }))
    }

    /// Resolve an arbitrary vertex at this source's exact cut, admit its
    /// topology, then materialize only the selected keys. A carried identity
    /// is not evidence of visibility. A denied or absent vertex returns no
    /// row without decoding its property values.
    ///
    /// Points share this cursor's cumulative physical allowance and do not
    /// construct a root heap. Failure or dropping a polled pending read closes
    /// the complete cursor. Detaching/resuming preserves that state and budget.
    pub async fn vertex_admitted_properties_candidate_with<C: Send>(
        &mut self,
        cx: &QueryCx,
        vid: VId,
        keys: PropertySelection,
        admit: &mut (impl FnMut(VId, &[LabelId]) -> Result<bool, C> + Send),
        observe: &mut (impl FnMut(BufferedEdgeScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedVertexCandidate<BufferedVertexProperties>>, BufferedScanError<C>>
    {
        let Some(state) = self.state.take() else {
            return Ok(None);
        };
        let topology = self
            .partition
            .edge_scan_vertex_topology(cx, vid, self.as_of, &mut self.work, observe)
            .await?;
        let row = if let Some(topology) = topology {
            let admitted = admit(vid, topology.labels()).map_err(BufferedScanError::Control)?;
            cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
            if admitted {
                // Both lookups use the same immutable publication and cut.
                // The canonical resolver still selects the winner before its
                // requested values; a newer absent key cannot fall back.
                drop(topology);
                Some(
                    self.partition
                        .edge_scan_vertex_properties(
                            cx,
                            vid,
                            keys,
                            self.as_of,
                            &mut self.work,
                            observe,
                        )
                        .await?
                        .ok_or_else(invalid_load)?,
                )
            } else {
                None
            }
        } else {
            None
        };
        self.state = Some(state);
        Ok(Some(BufferedVertexCandidate { vid, row }))
    }

    /// Resolve an arbitrary edge's authoritative topology and both same-cut
    /// endpoint topologies before the caller admits any selected property.
    /// The requested EId is sought through the admitted interval directory,
    /// never by constructing a complete edge table or scanning a root prefix.
    ///
    /// Visibility callbacks precede all sidecar reads. A selected value uses
    /// the winning statement's original stored ordinal. Points share root work
    /// and retain the same close/error/pending-drop contract as vertex points.
    pub async fn edge_admitted_properties_candidate_with<C: Send>(
        &mut self,
        cx: &QueryCx,
        eid: EId,
        keys: PropertySelection,
        admit: &mut (impl FnMut(&BufferedEdgeTopologyEndpoints) -> Result<bool, C> + Send),
        observe: &mut (impl FnMut(BufferedEdgeScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedEdgeCandidate<BufferedEdgePropertiesEndpoints>>, BufferedScanError<C>>
    {
        let Some(state) = self.state.take() else {
            return Ok(None);
        };
        let selected = self
            .partition
            .edge_scan_point_topology(cx, eid, self.as_of, &mut self.work, observe)
            .await?;
        let row = if let Some((edge, block, original)) = selected {
            let expected = edge.entry;
            let (source, target) = self
                .resolve_topology_vertices(cx, &expected, observe)
                .await?;
            let topology = BufferedEdgeTopologyEndpoints {
                edge: BufferedEdgeTopology(edge),
                source,
                target,
            };
            let admitted = admit(&topology).map_err(BufferedScanError::Control)?;
            cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
            if admitted {
                let BufferedEdgeTopologyEndpoints {
                    edge,
                    source,
                    target,
                } = topology;
                let edge = if keys.is_empty() {
                    edge.0
                } else {
                    drop(edge);
                    self.partition
                        .edge_scan_selected_row(
                            cx,
                            block,
                            original,
                            expected,
                            keys,
                            &mut self.work,
                            observe,
                        )
                        .await?
                };
                Some(BufferedEdgePropertiesEndpoints {
                    edge: BufferedEdgeProperties(edge),
                    source,
                    target,
                    source_properties: None,
                    target_properties: None,
                })
            } else {
                None
            }
        } else {
            None
        };
        self.state = Some(state);
        Ok(Some(BufferedEdgeCandidate { eid, row }))
    }
}
