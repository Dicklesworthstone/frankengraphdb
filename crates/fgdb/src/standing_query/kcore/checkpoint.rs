//! Direct k-core checkpoint binding and private, cumulative catch-up.
//!
//! Saved numbers are verified by reconstructing the existing kernel from the
//! authenticated topology. Restoration avoids a base Strata scan; it does not
//! claim O(delta) total work. Only direct single-relation state is
//! accepted here, with no implicit capability or row-source reconstruction.

use super::*;
use crate::{DeltaReplayError, DerivedCheckpointError};
use fgdb_delta_types::zset::components::kcore::checkpoint::{self as codec, CoreCheckpointError};

impl State {
    fn checkpoint_definition(&self) -> Result<RelationId, StandingQueryError> {
        if !matches!(self.input, Input::Committed(_))
            || self.selected.is_some()
            || self.relational.is_some()
        {
            return Err(StandingQueryError::Unsupported);
        }
        self.relation.ok_or(StandingQueryError::Unsupported)
    }

    fn encode_checkpoint(
        &self,
        cx: &QueryCx,
        max_bytes: usize,
    ) -> Result<(CommitSeq, Vec<u8>), DerivedCheckpointError> {
        let relation = self
            .checkpoint_definition()
            .map_err(DerivedCheckpointError::Standing)?;
        let Input::Committed(input) = &self.input else {
            return Err(DerivedCheckpointError::Standing(
                StandingQueryError::Unsupported,
            ));
        };
        if input.frontier() != self.frontier {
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
            let bytes = codec::encode_projected(
                input,
                relation,
                self.projection(),
                &self.rows,
                max_bytes,
                &mut |event| meter.charge(event),
            )
            .map_err(|error| match error {
                CoreCheckpointError::Control(error) => DerivedCheckpointError::Standing(
                    StandingQueryError::Delivery(zset_error(error)),
                ),
                CoreCheckpointError::Malformed(_) => DerivedCheckpointError::Standing(
                    StandingQueryError::Maintenance(StandingQueryFailure::InvalidDelta),
                ),
                CoreCheckpointError::ByteLimit { required, limit } => {
                    DerivedCheckpointError::Extent(
                        fgdb_strata::store::ecs_extent::ExtentError::PlaintextTooLarge {
                            limit: limit as u64,
                            observed: required as u64,
                        },
                    )
                }
                CoreCheckpointError::SizeOverflow => DerivedCheckpointError::Extent(
                    fgdb_strata::store::ecs_extent::ExtentError::PlaintextTooLarge {
                        limit: max_bytes as u64,
                        observed: u64::MAX,
                    },
                ),
                CoreCheckpointError::AllocationFailed { requested } => {
                    DerivedCheckpointError::Io(std::io::Error::other(format!(
                        "allocator refused {requested} core-number checkpoint bytes"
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
        definition: (RelationId, CoreProjection),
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
            let (relation, projection) = definition;
            let decoded = match codec::decode_projected(
                bytes,
                crate::GRAPH,
                crate::BRANCH,
                relation,
                projection,
                LIMBS,
                &mut |event| meter.charge(event),
            ) {
                Ok(decoded) => decoded,
                Err(CoreCheckpointError::Control(error)) => {
                    return Err(StandingQueryError::Maintenance(zset_error(error)));
                }
                Err(_) => return Ok(None),
            };
            let codec::DecodedCoreNumbers {
                mut input,
                vertices,
                edges,
                numbers,
            } = decoded;
            if input.frontier() != watermark || boundary.frontier() != watermark {
                return Ok(None);
            }
            // Verify the embedded marker AND template even at an unchanged
            // head. The outer container's sequence alone is insufficient.
            match input.prepare_next(boundary, LIMBS, &mut |event| meter.charge(event)) {
                Ok(None) => {}
                Ok(Some(_)) => return Ok(None),
                Err(error) => match components::input_error(error) {
                    StandingQueryFailure::InvalidDelta => return Ok(None),
                    error => return Err(StandingQueryError::Maintenance(error)),
                },
            }
            components::result_bound(numbers.len(), policy)
                .map_err(StandingQueryError::Maintenance)?;
            let mut cores = IncrementalCoreNumbers::with_projection(projection);
            let pending =
                match cores.prepare(&vertices, &edges, LIMBS, &mut |event| meter.charge(event)) {
                    Ok(pending) => pending,
                    Err(error) => match core_error(error) {
                        StandingQueryFailure::InvalidDelta => return Ok(None),
                        error => return Err(StandingQueryError::Maintenance(error)),
                    },
                };
            meter.stats.affected_vertices = u64::try_from(pending.affected_vertices())
                .map_err(|_| StandingQueryError::Maintenance(StandingQueryFailure::Arithmetic))?;
            let rows = pending.commit();
            if rows.len() != numbers.len() {
                return Ok(None);
            }
            for (actual, recorded) in rows.iter().zip(numbers.iter()) {
                meter
                    .charge(ZSetEvent::Work)
                    .map_err(StandingQueryError::Maintenance)?;
                if actual != recorded {
                    return Ok(None);
                }
            }
            (meter.checkpoint)().map_err(StandingQueryError::Maintenance)?;
            Ok(Some(Self {
                input: Input::Committed(input),
                cores,
                rows,
                // Like the direct registration API, restoration exposes the
                // typed (VId, u64) sink and installs no native query circuit.
                relational: None,
                relation: Some(relation),
                selected: None,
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
            let result = self.maintain(commit, batch, topology, &mut meter);
            // A strict schema refusal may trigger an authenticated retry. Its
            // input/kernel guards roll back; its resource debits do not.
            self.stats = meter.stats;
            match result {
                Ok(()) => {
                    self.frontier = batch.commit_seq();
                    Ok(true)
                }
                // Incompatible cached topology or unsupported schema changes
                // force an authoritative rebuild. Replay authentication/read
                // errors propagate separately from optional catalog evidence.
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
        let Input::Committed(input) = &mut self.input else {
            return Ok(false);
        };
        if self.frontier != input.frontier() || self.frontier != boundary.frontier() {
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
            let result = match input.prepare_next(boundary, LIMBS, &mut |event| meter.charge(event))
            {
                Ok(None) => Ok(true),
                Ok(Some(_)) => Ok(false),
                Err(error) => match components::input_error(error) {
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
    pub(crate) fn export_standing_core_numbers_checkpoint(
        &self,
        cx: &QueryCx,
        handle: &StandingQueryHandle,
        max_bytes: usize,
    ) -> Result<(CommitSeq, Vec<u8>), DerivedCheckpointError> {
        let query = self
            .admitted_standing_query(cx, handle)
            .map_err(DerivedCheckpointError::Standing)?;
        // A protected projection has a separate visible clock and source
        // definition. A trusted direct checkpoint cannot substitute for it.
        if self.containing_capability_scope(handle.index).is_some() {
            return Err(DerivedCheckpointError::Standing(
                StandingQueryError::Unsupported,
            ));
        }
        let StandingQuery::CoreNumbers(state) = query else {
            return Err(DerivedCheckpointError::Standing(
                StandingQueryError::Unsupported,
            ));
        };
        state.encode_checkpoint(cx, max_bytes)
    }

    pub(crate) async fn catch_up_or_none_standing_core_numbers(
        &mut self,
        commit: &CommitCx,
        query: &QueryCx,
        bytes: &[u8],
        watermark: CommitSeq,
        definition: (RelationId, CoreProjection),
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
                    expected: CommitSeq(state.frontier.0 + 1),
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

    pub(crate) fn install_restored_standing_core_numbers(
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
        Ok(self.store_standing_query(StandingQuery::CoreNumbers(Box::new(state))))
    }
}
