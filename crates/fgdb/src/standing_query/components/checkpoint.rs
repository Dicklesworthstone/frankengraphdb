//! Direct component checkpoint binding and private, cumulative catch-up.
//!
//! Checkpoints retain topology, not merely representative labels. Restoration
//! rebuilds the existing weak/strong kernel from those authenticated bytes and
//! verifies the saved membership before reading the committed suffix. It avoids
//! a base Strata scan; it is not an O(delta) total-work claim.

use super::*;
use crate::{DeltaReplayError, DerivedCheckpointError};
use fgdb_delta_types::zset::components::checkpoint::{
    self as codec, ComponentCheckpointError, ComponentCheckpointKind,
};

impl State {
    fn checkpoint_definition(
        &self,
    ) -> Result<(RelationId, ComponentCheckpointKind), StandingQueryError> {
        if !matches!(self.input, Input::Graph(_)) {
            return Err(StandingQueryError::Unsupported);
        }
        match self.relation {
            ComponentRelation::Weak(relation) => Ok((relation, ComponentCheckpointKind::Weak)),
            ComponentRelation::Strong(relation) => Ok((relation, ComponentCheckpointKind::Strong)),
            // All-relation and row/capability-derived circuits have different
            // definitions and ownership. This API persists neither implicitly.
            _ => Err(StandingQueryError::Unsupported),
        }
    }

    fn encode_checkpoint(
        &self,
        cx: &QueryCx,
        max_bytes: usize,
    ) -> Result<(CommitSeq, Vec<u8>), DerivedCheckpointError> {
        let (relation, kind) = self
            .checkpoint_definition()
            .map_err(DerivedCheckpointError::Standing)?;
        let Input::Graph(input) = &self.input else {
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
            let bytes = codec::encode(input, relation, kind, &self.rows, max_bytes, &mut |event| {
                meter.charge(event)
            })
            .map_err(|error| match error {
                ComponentCheckpointError::Control(error) => DerivedCheckpointError::Standing(
                    StandingQueryError::Delivery(zset_error(error)),
                ),
                ComponentCheckpointError::Malformed(_) => DerivedCheckpointError::Standing(
                    StandingQueryError::Maintenance(StandingQueryFailure::InvalidDelta),
                ),
                ComponentCheckpointError::ByteLimit { required, limit } => {
                    DerivedCheckpointError::Extent(
                        fgdb_strata::store::ecs_extent::ExtentError::PlaintextTooLarge {
                            limit: limit as u64,
                            observed: required as u64,
                        },
                    )
                }
                ComponentCheckpointError::SizeOverflow => DerivedCheckpointError::Extent(
                    fgdb_strata::store::ecs_extent::ExtentError::PlaintextTooLarge {
                        limit: max_bytes as u64,
                        observed: u64::MAX,
                    },
                ),
                ComponentCheckpointError::AllocationFailed { requested } => {
                    DerivedCheckpointError::Io(std::io::Error::other(format!(
                        "allocator refused {requested} component checkpoint bytes"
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
        definition: ComponentRelation,
        policy: GqlQueryPolicy,
        boundary: &fgdb_delta_types::LocalDeltaBatchIndex,
    ) -> Result<Option<Self>, StandingQueryError> {
        let (relation, kind) = match definition {
            ComponentRelation::Weak(relation) => (relation, ComponentCheckpointKind::Weak),
            ComponentRelation::Strong(relation) => (relation, ComponentCheckpointKind::Strong),
            _ => return Err(StandingQueryError::Unsupported),
        };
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
                relation,
                kind,
                LIMBS,
                &mut |event| meter.charge(event),
            ) {
                Ok(decoded) => decoded,
                Err(ComponentCheckpointError::Control(error)) => {
                    return Err(StandingQueryError::Maintenance(zset_error(error)));
                }
                Err(_) => return Ok(None),
            };
            let codec::DecodedComponents {
                mut input,
                vertices,
                edges,
                membership,
            } = decoded;
            if input.frontier() != watermark || boundary.frontier() != watermark {
                return Ok(None);
            }
            // Even an unchanged-head restore verifies the exact stored marker
            // AND template digest, not only the outer sequence/chain hash.
            match input.prepare_next(boundary, LIMBS, &mut |event| meter.charge(event)) {
                Ok(None) => {}
                Ok(Some(_)) => return Ok(None),
                Err(error) => match input_error(error) {
                    StandingQueryFailure::InvalidDelta => return Ok(None),
                    error => return Err(StandingQueryError::Maintenance(error)),
                },
            }
            result_bound(membership.len(), policy).map_err(StandingQueryError::Maintenance)?;
            let mut components = definition.empty_kernel();
            let rows = match components.apply(&vertices, &edges, None, &mut meter) {
                Ok(rows) => rows,
                Err(StandingQueryFailure::InvalidDelta) => return Ok(None),
                Err(error) => return Err(StandingQueryError::Maintenance(error)),
            };
            if rows.len() != membership.len() {
                return Ok(None);
            }
            for (actual, recorded) in rows.iter().zip(membership.iter()) {
                meter
                    .charge(ZSetEvent::Work)
                    .map_err(StandingQueryError::Maintenance)?;
                if actual != recorded {
                    return Ok(None);
                }
            }
            let relational = rows::State::from_membership(&rows, &mut meter)
                .map_err(StandingQueryError::Maintenance)?;
            (meter.checkpoint)().map_err(StandingQueryError::Maintenance)?;
            Ok(Some(Self {
                input: Input::Graph(input),
                components,
                rows,
                relational,
                relation: definition,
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
            match self.maintain(commit, batch, &mut meter) {
                Ok(()) => {
                    self.frontier = batch.commit_seq();
                    self.stats = meter.stats;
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
        let Input::Graph(input) = &mut self.input else {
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
    pub(crate) fn export_standing_components_checkpoint(
        &self,
        cx: &QueryCx,
        handle: &StandingQueryHandle,
        max_bytes: usize,
    ) -> Result<(CommitSeq, Vec<u8>), DerivedCheckpointError> {
        let StandingQuery::Components(state) = self
            .admitted_standing_query(cx, handle)
            .map_err(DerivedCheckpointError::Standing)?
        else {
            return Err(DerivedCheckpointError::Standing(
                StandingQueryError::Unsupported,
            ));
        };
        state.encode_checkpoint(cx, max_bytes)
    }

    pub(crate) async fn catch_up_or_none_standing_components(
        &mut self,
        commit: &CommitCx,
        query: &QueryCx,
        bytes: &[u8],
        watermark: CommitSeq,
        selection: (RelationId, bool),
        policy: GqlQueryPolicy,
    ) -> Result<Option<(State, u64)>, DerivedCheckpointError> {
        let (relation, strong) = selection;
        query
            .checkpoint()
            .map_err(DerivedCheckpointError::Interrupted)?;
        let target = self.frontier().map_err(DerivedCheckpointError::Read)?;
        let mut cursor = self.delta_replay(watermark, target)?;
        let boundary = crate::empty_delta_window_at(commit, &self.coordinator, watermark)
            .map_err(DeltaReplayError::from)?;
        let definition = if strong {
            ComponentRelation::Strong(relation)
        } else {
            ComponentRelation::Weak(relation)
        };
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
            if !state
                .apply_checkpoint_successor(commit, query, &batch)
                .map_err(DerivedCheckpointError::Standing)?
            {
                return Ok(None);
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
        // A new registration has a baseline, not a consumer-visible delta
        // corresponding only to whichever replay tick happened to be last.
        state.relational.reset_delta();
        Ok(Some((state, target.0 - watermark.0)))
    }

    pub(crate) fn install_restored_standing_components(
        &mut self,
        cx: &QueryCx,
        state: State,
    ) -> Result<StandingQueryHandle, StandingQueryError> {
        self.store_standing_components(cx, state)
    }
}
