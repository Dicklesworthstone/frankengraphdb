//! Exact maintained unweighted distance rows over a selected topology parent.
//!
//! The native graph compiler owns label/relation selection and capability
//! masking. Its complete two-Vertex bag supplies counted lifetimes (including
//! isolates) and edge witnesses. This adapter changes only arc orientation and
//! native row representation; the delta kernel owns all path maintenance.

use super::*;
use components::relation::{Definition, project_rows};
use fgdb_delta_types::zset::shortest_paths::{IncrementalShortestPaths, ShortestPathError};
use fgdb_delta_types::{LimbLimit, ZWeight};
use fgdb_gql::algebra::GraphValue;
use fgdb_prism::Directedness;
use fgdb_types::CanonicalScalar;

const LIMBS: LimbLimit = LimbLimit::new(4);

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Profile {
    pub(super) source: VId,
    pub(super) cutoff: Option<u64>,
    pub(super) direction: Directedness,
}

pub(crate) struct State {
    pub(super) selected: Definition,
    pub(super) profile: Profile,
    paths: IncrementalShortestPaths<VId>,
    columns: [String; 2],
    rows: ZSet<GraphValueRow>,
    last_delta: Option<ZSet<GraphValueRow>>,
    pub(super) policy: GqlQueryPolicy,
    pub(super) frontier: CommitSeq,
    pub(super) stats: StandingQueryStats,
    pub(super) failure: Option<StandingQueryFailure>,
}

fn path_error(error: ShortestPathError<StandingQueryFailure>) -> StandingQueryFailure {
    match error {
        ShortestPathError::Delta(error) => zset_error(error),
        ShortestPathError::MissingSource => StandingQueryFailure::UnknownAnalyticSource,
        ShortestPathError::DistanceOverflow => StandingQueryFailure::Arithmetic,
        ShortestPathError::NegativeVertexMultiplicity
        | ShortestPathError::NegativeEdgeMultiplicity
        | ShortestPathError::MissingEndpoint => StandingQueryFailure::InvalidDelta,
    }
}

fn projected_edges(
    input: &ZSet<(VId, VId)>,
    direction: Directedness,
    meter: &mut Meter<'_>,
) -> Result<ZSet<(VId, VId)>, StandingQueryFailure> {
    let mut edges = ZSet::new();
    for (&(left, right), count) in input.iter() {
        meter.charge(ZSetEvent::Work)?;
        // Synthetic lifetime pairs and actual loops have no effect on a
        // shortest distance, whether the projection keeps or drops loops.
        if left == right {
            continue;
        }
        let edge = if direction == Directedness::Reversed {
            (right, left)
        } else {
            (left, right)
        };
        let weight = count
            .checked_clone(LIMBS)
            .map_err(|_| StandingQueryFailure::Arithmetic)?;
        edges
            .accumulate(edge, weight, LIMBS, &mut |event| meter.charge(event))
            .map_err(zset_error)?;
        if direction == Directedness::Undirected {
            let weight = count
                .checked_clone(LIMBS)
                .map_err(|_| StandingQueryFailure::Arithmetic)?;
            edges
                .accumulate((right, left), weight, LIMBS, &mut |event| {
                    meter.charge(event)
                })
                .map_err(zset_error)?;
        }
    }
    Ok(edges)
}

impl State {
    pub(super) fn columns(&self) -> &[String] {
        &self.columns
    }

    pub(super) fn rows(&self) -> &ZSet<GraphValueRow> {
        &self.rows
    }

    pub(super) fn delta(&self) -> Option<&ZSet<GraphValueRow>> {
        self.last_delta.as_ref()
    }

    fn apply(
        &mut self,
        delta: &ZSet<GraphValueRow>,
        meter: &mut Meter<'_>,
    ) -> Result<(), StandingQueryFailure> {
        let projection = project_rows(delta, self.selected, meter)?;
        let edges = projected_edges(&projection.edges, self.profile.direction, meter)?;
        let pending = self
            .paths
            .prepare(&projection.vertices, &edges, LIMBS, &mut |event| {
                meter.charge(event)
            })
            .map_err(path_error)?;
        components::result_bound(pending.row_count(), meter.policy)?;
        meter.stats.affected_vertices = u64::try_from(pending.affected_vertices())
            .map_err(|_| StandingQueryFailure::WorkBudget)?;
        let mut output = ZSet::new();
        for (&(vertex, distance), weight) in pending.delta().iter() {
            meter.charge(ZSetEvent::Work)?;
            let distance = i64::try_from(distance).map_err(|_| StandingQueryFailure::Arithmetic)?;
            meter.units(ZSetEvent::ScratchEntry, 3)?;
            let row = GraphValueRow::from_owned_values(vec![
                GraphValue::Vertex(vertex),
                GraphValue::Scalar(CanonicalScalar::Int(distance)),
            ]);
            if weight != &ZWeight::ONE && weight.to_i128() != Some(-1) {
                return Err(StandingQueryFailure::InvalidDelta);
            }
            let old = self.rows.weight(&row);
            if (weight == &ZWeight::ONE && old.is_some())
                || (weight != &ZWeight::ONE && old != Some(&ZWeight::ONE))
            {
                return Err(StandingQueryFailure::InvalidDelta);
            }
            let weight = weight
                .checked_clone(LIMBS)
                .map_err(|_| StandingQueryFailure::Arithmetic)?;
            output
                .accumulate(row, weight, LIMBS, &mut |event| meter.charge(event))
                .map_err(zset_error)?;
        }
        let sink = self
            .rows
            .prepare_update(&output, LIMBS, &mut |event| meter.charge(event))
            .map_err(zset_error)?;
        (meter.checkpoint)()?;
        // The kernel and row sink share one acceptance boundary. No callback,
        // arithmetic or recoverable operation separates these publications.
        let _ = pending.commit();
        sink.commit();
        self.last_delta = Some(output);
        Ok(())
    }

    pub(super) fn maintain(
        &mut self,
        batch: &LogicalDeltaBatch,
        sources: &[StandingQuery],
        meter: &mut Meter<'_>,
    ) -> Result<(), StandingQueryFailure> {
        meter.charge(ZSetEvent::Work)?;
        let at = batch.commit_seq();
        if self.frontier.checked_successor().ok() != Some(at)
            || batch.frontier() != at
            || batch.commit_marker_identity().commit_seq != at
        {
            return Err(StandingQueryFailure::InvalidDelta);
        }
        let parent = sets::input_at(sources, self.selected.input, at)?;
        if !self.selected.matches_schema(parent) {
            return Err(StandingQueryFailure::DependencyUnavailable);
        }
        let delta = sets::delta(parent).ok_or(StandingQueryFailure::DependencyUnavailable)?;
        meter.stats.delta_rows =
            u64::try_from(delta.len()).map_err(|_| StandingQueryFailure::WorkBudget)?;
        self.apply(delta, meter)
    }
}

impl<V: Vfs + Clone> Database<V> {
    pub(super) fn prepare_standing_shortest_paths(
        &self,
        cx: &QueryCx,
        definition: Definition,
        profile: Profile,
        policy: GqlQueryPolicy,
    ) -> Result<State, StandingQueryError> {
        cx.checkpoint().map_err(StandingQueryError::Interrupted)?;
        self.ensure_readable().map_err(StandingQueryError::Read)?;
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
            let mut prepare = || {
                meter.charge(ZSetEvent::Work)?;
                let parent = sets::input_at(
                    &self.standing_queries,
                    definition.input,
                    self.registration_frontier(),
                )?;
                if !definition.matches_schema(parent) {
                    return Err(StandingQueryFailure::DependencyUnavailable);
                }
                let rows = sets::rows(parent).ok_or(StandingQueryFailure::DependencyUnavailable)?;
                if meter
                    .policy
                    .rows
                    .max_snapshot_records()
                    .is_some_and(|limit| rows.len() as u128 > u128::from(limit))
                {
                    return Err(StandingQueryFailure::SnapshotBudget);
                }
                meter.units(ZSetEvent::ScratchEntry, 8)?;
                let mut state = State {
                    selected: definition,
                    profile,
                    paths: IncrementalShortestPaths::new(profile.source, profile.cutoff),
                    columns: ["vertex".into(), "distance".into()],
                    rows: ZSet::new(),
                    last_delta: None,
                    policy,
                    frontier: self.registration_frontier(),
                    stats: StandingQueryStats::default(),
                    failure: None,
                };
                state.apply(rows, &mut meter)?;
                state.last_delta = None;
                state.stats = meter.stats;
                Ok(state)
            };
            prepare().map_err(StandingQueryError::Maintenance)
        })
    }
}
