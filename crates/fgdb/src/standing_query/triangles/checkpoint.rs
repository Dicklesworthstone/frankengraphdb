//! Direct triangle checkpoints and private, cumulatively admitted catch-up.
//!
//! The saved topology reconstructs the existing exact kernel and verifies its
//! weighted triples. Chronicle authenticates both boundary anchors before any
//! registration is installed. Restoration avoids base Strata scans; it still
//! admits and reconstructs the saved arrangement.

use super::*;
use crate::{DeltaReplayError, DerivedCheckpointError};
use fgdb_delta_types::zset::triangles::checkpoint::{self as codec, TriangleCheckpointError};

impl State {
    fn encode_checkpoint(
        &self,
        cx: &QueryCx,
        max_bytes: usize,
    ) -> Result<(CommitSeq, Vec<u8>), DerivedCheckpointError> {
        if self.input.frontier() != self.frontier {
            return Err(DerivedCheckpointError::Standing(
                StandingQueryError::Maintenance(StandingQueryFailure::InvalidDelta),
            ));
        }
        cx.checkpoint()
            .map_err(DerivedCheckpointError::Interrupted)?;
        cx.with_restriction(|| {
            let mut checkpoint = || {
                cx.checkpoint()
                    .map_err(|_| StandingQueryFailure::Interrupted)
            };
            let mut meter = Meter {
                policy: self.policy,
                stats: StandingQueryStats::default(),
                checkpoint: &mut checkpoint,
            };
            let bytes = codec::encode(&self.input, &self.rows, max_bytes, &mut |event| {
                meter.charge(event)
            })
            .map_err(|error| match error {
                TriangleCheckpointError::Control(error) => DerivedCheckpointError::Standing(
                    StandingQueryError::Delivery(zset_error(error)),
                ),
                TriangleCheckpointError::Malformed(_) => DerivedCheckpointError::Standing(
                    StandingQueryError::Maintenance(StandingQueryFailure::InvalidDelta),
                ),
                TriangleCheckpointError::ByteLimit { required, limit } => {
                    DerivedCheckpointError::Extent(
                        fgdb_strata::store::ecs_extent::ExtentError::PlaintextTooLarge {
                            limit: limit as u64,
                            observed: required as u64,
                        },
                    )
                }
                TriangleCheckpointError::SizeOverflow => DerivedCheckpointError::Extent(
                    fgdb_strata::store::ecs_extent::ExtentError::PlaintextTooLarge {
                        limit: max_bytes as u64,
                        observed: u64::MAX,
                    },
                ),
                TriangleCheckpointError::AllocationFailed { requested } => {
                    DerivedCheckpointError::Io(std::io::Error::other(format!(
                        "allocator refused {requested} triangle checkpoint bytes"
                    )))
                }
            })?;
            Ok((self.frontier, bytes))
        })
    }

    fn decode_checkpoint(
        cx: &QueryCx,
        bytes: &[u8],
        watermark: CommitSeq,
        definition: (Option<RelationId>, TriangleQuantifier),
        policy: GqlQueryPolicy,
        boundary: &fgdb_delta_types::LocalDeltaBatchIndex,
    ) -> Result<Option<Self>, StandingQueryError> {
        cx.checkpoint().map_err(StandingQueryError::Interrupted)?;
        cx.with_restriction(|| {
            let mut checkpoint = || {
                cx.checkpoint()
                    .map_err(|_| StandingQueryFailure::Interrupted)
            };
            let mut meter = Meter {
                policy,
                stats: StandingQueryStats::default(),
                checkpoint: &mut checkpoint,
            };
            let decoded = match codec::decode(
                bytes,
                crate::GRAPH,
                crate::BRANCH,
                definition.0,
                definition.1,
                LIMBS,
                &mut |event| meter.charge(event),
            ) {
                Ok(decoded) => decoded,
                Err(TriangleCheckpointError::Control(error)) => {
                    return Err(StandingQueryError::Maintenance(zset_error(error)));
                }
                Err(_) => return Ok(None),
            };
            let codec::DecodedTriangles { mut input, rows } = decoded;
            if input.frontier() != watermark || boundary.frontier() != watermark {
                return Ok(None);
            }
            // The keyed outer container binds the sequence and chain. The
            // embedded input must independently match the exact marker/template.
            match input.prepare_next(boundary, LIMBS, &mut |event| meter.charge(event)) {
                Ok(None) => {}
                Ok(Some(_)) => return Ok(None),
                Err(error) => match input_error(error) {
                    StandingQueryFailure::InvalidDelta => return Ok(None),
                    error => return Err(StandingQueryError::Maintenance(error)),
                },
            }
            result_bound(input.total(), policy).map_err(StandingQueryError::Maintenance)?;
            (meter.checkpoint)().map_err(StandingQueryError::Maintenance)?;
            Ok(Some(Self {
                input,
                rows,
                policy,
                frontier: watermark,
                stats: meter.stats,
                failure: None,
            }))
        })
    }

    fn charge_checkpoint_pull(&mut self, cx: &QueryCx) -> Result<(), StandingQueryError> {
        let mut checkpoint = || {
            cx.checkpoint()
                .map_err(|_| StandingQueryFailure::Interrupted)
        };
        let mut meter = Meter {
            policy: self.policy,
            stats: self.stats,
            checkpoint: &mut checkpoint,
        };
        meter
            .charge(ZSetEvent::Work)
            .map_err(StandingQueryError::Maintenance)?;
        self.stats = meter.stats;
        Ok(())
    }

    fn apply_checkpoint_successor(
        &mut self,
        commit: &CommitCx,
        query: &QueryCx,
        batch: &LogicalDeltaBatch,
        topology: Option<&CommittedSchemaCompatibility<'_>>,
    ) -> Result<bool, StandingQueryError> {
        query
            .checkpoint()
            .map_err(StandingQueryError::Interrupted)?;
        query.with_restriction(|| {
            let mut checkpoint = || {
                query
                    .checkpoint()
                    .map_err(|_| StandingQueryFailure::Interrupted)
            };
            let mut meter = Meter {
                policy: self.policy,
                stats: self.stats,
                checkpoint: &mut checkpoint,
            };
            // Only authenticated catalog lineage can admit a compatible tick.
            let result = self.maintain(commit, batch, topology, &mut meter);
            // A strict schema refusal may trigger an authenticated retry. Its
            // input/kernel guards roll back; its resource debits do not.
            self.stats = meter.stats;
            match result {
                Ok(()) => {
                    self.frontier = batch.commit_seq();
                    Ok(true)
                }
                Err(StandingQueryFailure::InvalidDelta) => Ok(false),
                Err(error) => Err(StandingQueryError::Maintenance(error)),
            }
        })
    }

    fn verify_checkpoint_boundary(
        &mut self,
        cx: &QueryCx,
        boundary: &fgdb_delta_types::LocalDeltaBatchIndex,
    ) -> Result<bool, StandingQueryError> {
        cx.checkpoint().map_err(StandingQueryError::Interrupted)?;
        if self.frontier != self.input.frontier() || self.frontier != boundary.frontier() {
            return Ok(false);
        }
        cx.with_restriction(|| {
            let mut checkpoint = || {
                cx.checkpoint()
                    .map_err(|_| StandingQueryFailure::Interrupted)
            };
            let mut meter = Meter {
                policy: self.policy,
                stats: self.stats,
                checkpoint: &mut checkpoint,
            };
            let result = match self
                .input
                .prepare_next(boundary, LIMBS, &mut |event| meter.charge(event))
            {
                Ok(None) => Ok(true),
                Ok(Some(_)) => Ok(false),
                Err(error) => match input_error(error) {
                    StandingQueryFailure::InvalidDelta => Ok(false),
                    error => Err(StandingQueryError::Maintenance(error)),
                },
            };
            self.stats = meter.stats;
            result
        })
    }
}

impl<V: Vfs + Clone> Database<V> {
    pub(crate) fn export_standing_triangles_checkpoint(
        &self,
        cx: &QueryCx,
        handle: &StandingQueryHandle,
        max_bytes: usize,
    ) -> Result<(CommitSeq, Vec<u8>), DerivedCheckpointError> {
        let query = self
            .admitted_standing_query(cx, handle)
            .map_err(DerivedCheckpointError::Standing)?;
        // A scoped projection owns a different visible clock and definition.
        // A trusted direct checkpoint cannot stand in for that authorization.
        if self.containing_capability_scope(handle.index).is_some() {
            return Err(DerivedCheckpointError::Standing(
                StandingQueryError::Unsupported,
            ));
        }
        let StandingQuery::Triangles(state) = query else {
            return Err(DerivedCheckpointError::Standing(
                StandingQueryError::Unsupported,
            ));
        };
        state.encode_checkpoint(cx, max_bytes)
    }

    pub(crate) async fn catch_up_or_none_standing_triangles(
        &mut self,
        commit: &CommitCx,
        query: &QueryCx,
        bytes: &[u8],
        watermark: CommitSeq,
        definition: (Option<RelationId>, TriangleQuantifier),
        policy: GqlQueryPolicy,
    ) -> Result<Option<(State, u64)>, DerivedCheckpointError> {
        query
            .checkpoint()
            .map_err(DerivedCheckpointError::Interrupted)?;
        let target = self.frontier().map_err(DerivedCheckpointError::Read)?;
        let mut cursor = self.delta_replay(watermark, target)?;
        let boundary = crate::empty_delta_window_at(commit, &self.coordinator, watermark)
            .map_err(DeltaReplayError::from)?;
        let Some(mut state) =
            State::decode_checkpoint(query, bytes, watermark, definition, policy, &boundary)
                .map_err(DerivedCheckpointError::Standing)?
        else {
            return Ok(None);
        };
        while !cursor.is_exhausted() {
            state
                .charge_checkpoint_pull(query)
                .map_err(DerivedCheckpointError::Standing)?;
            let batch = self.next_delta_replay(commit, &mut cursor).await?.ok_or(
                DeltaReplayError::Gap {
                    expected: state.frontier.checked_successor().map_err(|_| {
                        DerivedCheckpointError::Standing(StandingQueryError::Maintenance(
                            StandingQueryFailure::Arithmetic,
                        ))
                    })?,
                },
            )?;
            let topology = self.snapshot.schema.topology_compatibility(commit, &batch);
            if !state
                .apply_checkpoint_successor(commit, query, &batch, topology.as_ref())
                .map_err(DerivedCheckpointError::Standing)?
            {
                if self.snapshot.schema.has_topology_lineage() {
                    return Ok(None);
                }
                self.authenticate_checkpoint_topology(commit, query, policy, &mut state.stats)
                    .await?;
                let topology = self.snapshot.schema.topology_compatibility(commit, &batch);
                if !state
                    .apply_checkpoint_successor(commit, query, &batch, topology.as_ref())
                    .map_err(DerivedCheckpointError::Standing)?
                {
                    return Ok(None);
                }
            }
        }
        let boundary = crate::empty_delta_window_at(commit, &self.coordinator, target)
            .map_err(DeltaReplayError::from)?;
        if !state
            .verify_checkpoint_boundary(query, &boundary)
            .map_err(DerivedCheckpointError::Standing)?
        {
            return Ok(None);
        }
        Ok(Some((state, target.0 - watermark.0)))
    }

    pub(crate) fn install_restored_standing_triangles(
        &mut self,
        cx: &QueryCx,
        state: State,
    ) -> Result<StandingQueryHandle, StandingQueryError> {
        cx.checkpoint().map_err(StandingQueryError::Interrupted)?;
        if self.active_registration_scope.is_some() {
            return Err(StandingQueryError::Unsupported);
        }
        if self.frontier().map_err(StandingQueryError::Read)? != state.frontier {
            return Err(StandingQueryError::Maintenance(
                StandingQueryFailure::InvalidDelta,
            ));
        }
        Ok(self.store_standing_query(StandingQuery::Triangles(Box::new(state))))
    }
}
