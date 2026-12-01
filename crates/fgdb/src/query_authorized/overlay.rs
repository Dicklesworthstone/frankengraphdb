//! Mask canonical native transaction rows before they enter the common GLA.
//! This module does not apply mutations, interpret intentions or build history.

use super::relational::seeded;
use super::{
    AdmissionUsage, Database, Fault, GlaOutput, Governed, GqlQueryError, GqlQueryPolicy,
    GraphPatternFactorExecution, PlannerPredicates, PreparedGraphPattern,
    PreparedGraphPatternFactors, QueryCx, QueryError, ReadError, Tables, Vfs,
    execute_factor_tables, execute_tables, keyed_writes,
};
use crate::write_txn::overlay_scan::{BoundOverlayCandidates, OverlayRows};
use fgdb_gql::{
    GqlQueryExecution, GraphAggregateError, GraphAggregateRow, GraphElementReader,
    PreparedGraphAggregate,
};

impl<V: Vfs + Clone> seeded::Source for OverlayRows<'_, V> {
    fn vertex<C>(
        &self,
        vid: fgdb_types::VId,
        scan: &mut C,
    ) -> Result<Option<&crate::VertexRow>, Fault>
    where
        C: FnMut(super::SourceEvent) -> Result<(), Fault>,
    {
        self.seeded_vertex(vid, scan)
    }

    fn property_candidates<C>(
        &self,
        key: fgdb_delta_types::PropertyKeyId,
        values: &[fgdb_types::CanonicalScalar],
        scan: &mut C,
        visit: impl FnMut(fgdb_types::VId, &fgdb_types::CanonicalScalar, &mut C) -> Result<(), Fault>,
    ) -> Result<(), Fault>
    where
        C: FnMut(super::SourceEvent) -> Result<(), Fault>,
    {
        self.visit_seeded_property_candidates(key, values, scan, visit)
    }

    fn incidence<'a, C>(
        &'a self,
        near: fgdb_types::VId,
        relation: &fgdb_gql::algebra::EdgeRelation,
        direction: fgdb_gql::algebra::GlaDirection,
        scan: &mut C,
        mut visit: impl FnMut(super::Edge<'a>, &mut C) -> Result<(), Fault>,
    ) -> Result<(), Fault>
    where
        C: FnMut(super::SourceEvent) -> Result<(), Fault>,
    {
        self.visit_seeded_incidence(
            near,
            relation,
            direction,
            scan,
            |identity, properties, scan| visit((identity, properties), scan),
        )
        .ok_or(GqlQueryError::IdentifiedEdgesRequired)?
    }
}

impl<V: Vfs + Clone> Database<V> {
    /// Internal only: the owner borrows the native transaction and its database
    /// at the pinned basis and owns only changed rows. That source retains
    /// the native read dependencies and resolves its canonical prepared net
    /// effects, including deletes and ensure aliases, BEFORE scope admission.
    /// The trusted caller already verified ReadWrite rights and owns the one
    /// write permit backing these controls. No graph rows are returned here.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn select_for_authorized_overlay<Row: GlaOutput>(
        &self,
        cx: &QueryCx,
        overlay: &OverlayRows<'_, V>,
        pattern: &PreparedGraphPattern<Row>,
        scope: &PlannerPredicates,
        policy: GqlQueryPolicy,
        node: impl FnMut() -> Result<(), QueryError>,
        poll: impl FnMut() -> Result<(), QueryError>,
        checkpoint: impl FnMut() -> Result<(), QueryError>,
    ) -> Governed<Row> {
        self.select_for_authorized_overlay_with_seeds(
            cx, overlay, pattern, None, scope, policy, node, poll, checkpoint,
        )
    }

    /// A relational root restriction shares the ordinary scoped table and
    /// signed-node admission. The write adapter checks definition eligibility
    /// before entering; no alternate evaluator or capability is introduced.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn select_for_authorized_overlay_with_seeds<Row: GlaOutput>(
        &self,
        cx: &QueryCx,
        overlay: &OverlayRows<'_, V>,
        pattern: &PreparedGraphPattern<Row>,
        seeds: Option<fgdb_gql::GraphSeeds<'_>>,
        scope: &PlannerPredicates,
        policy: GqlQueryPolicy,
        mut node: impl FnMut() -> Result<(), QueryError>,
        mut poll: impl FnMut() -> Result<(), QueryError>,
        mut checkpoint: impl FnMut() -> Result<(), QueryError>,
    ) -> Governed<Row> {
        checkpoint().map_err(GqlQueryError::Interrupted)?;
        self.ensure_readable().map_err(GqlQueryError::Source)?;
        cx.with_restriction(|| {
            let mut usage = AdmissionUsage::default();
            if let Some(seeds) = seeds
                && (!scope.sees_all_incidence() || !scope.sees_all_fields())
                && let Some(steps) = seeded::closure_steps(pattern.plan(), seeds, scope)
            {
                let (tables, observation) = {
                    let mut scan = |_| poll().map_err(GqlQueryError::Interrupted);
                    let mut control = |event| {
                        checkpoint().map_err(GqlQueryError::Interrupted)?;
                        usage.observe::<ReadError, QueryError>(policy, event)
                    };
                    let observation =
                        overlay.begin_seeded_observation(pattern.plan(), seeds, &mut control)?;
                    let mut tables = seeded::admit_tables(
                        overlay,
                        seeds,
                        &steps,
                        scope,
                        &mut || node().map_err(GqlQueryError::Interrupted),
                        &mut scan,
                        &mut control,
                    )?;
                    tables.metadata(pattern.plan(), scope, &mut control)?;
                    (tables, observation)
                };
                let result =
                    execute_tables(tables, pattern, scope, policy, usage, &mut checkpoint)?;
                overlay.accept_seeded_observation(observation);
                return Ok(result);
            }
            let (tables, bound) = admit_overlay_tables(
                overlay,
                pattern,
                seeds,
                scope,
                policy,
                &mut usage,
                &mut node,
                &mut poll,
                &mut checkpoint,
            )?;
            let result = execute_tables(tables, pattern, scope, policy, usage, &mut checkpoint)?;
            if let Some(bound) = bound {
                overlay.accept_bound_observations(&bound);
            }
            Ok(result)
        })
    }

    /// Evaluate both endpoint factors over one original, masked overlay
    /// admission. The original plan owns every witness and metadata demand;
    /// neither factor opens another source or bills the signed node quota again.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn select_factors_for_authorized_overlay(
        &self,
        cx: &QueryCx,
        overlay: &OverlayRows<'_, V>,
        request: &PreparedGraphPatternFactors<'_>,
        scope: &PlannerPredicates,
        policy: GqlQueryPolicy,
        mut node: impl FnMut() -> Result<(), QueryError>,
        mut poll: impl FnMut() -> Result<(), QueryError>,
        mut checkpoint: impl FnMut() -> Result<(), QueryError>,
    ) -> Result<GraphPatternFactorExecution, Fault> {
        checkpoint().map_err(GqlQueryError::Interrupted)?;
        self.ensure_readable().map_err(GqlQueryError::Source)?;
        cx.with_restriction(|| {
            let mut usage = AdmissionUsage::default();
            let (tables, bound) = admit_overlay_tables(
                overlay,
                request.original(),
                None,
                scope,
                policy,
                &mut usage,
                &mut node,
                &mut poll,
                &mut checkpoint,
            )?;
            let result =
                execute_factor_tables(tables, request, scope, policy, usage, &mut checkpoint)?;
            if let Some(bound) = bound {
                overlay.accept_bound_observations(&bound);
            }
            Ok(result)
        })
    }

    /// Run the original graph aggregate over the ordinary masked tables. Plain
    /// COLLECT consumes the native binding visitor's occurrence order; captured
    /// paths and computed inputs retain the aggregate's own materialization
    /// semantics. A sorted standalone pattern result cannot substitute for it.
    /// The caller admits a graph-only definition and supplies element reads
    /// backed by the same transaction, scope and live write permit.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn aggregate_for_authorized_overlay<E: From<ReadError>>(
        &self,
        cx: &QueryCx,
        overlay: &OverlayRows<'_, V>,
        aggregate: &PreparedGraphAggregate,
        scope: &PlannerPredicates,
        policy: GqlQueryPolicy,
        elements: impl GraphElementReader<E>,
        mut node: impl FnMut() -> Result<(), QueryError>,
        mut poll: impl FnMut() -> Result<(), QueryError>,
        mut checkpoint: impl FnMut() -> Result<(), QueryError>,
    ) -> Result<
        GqlQueryExecution<GraphAggregateRow>,
        GqlQueryError<GraphAggregateError<E>, QueryError>,
    > {
        checkpoint().map_err(GqlQueryError::Interrupted)?;
        self.ensure_readable()
            .map_err(|error| GqlQueryError::Source(GraphAggregateError::Source(E::from(error))))?;
        cx.with_restriction(|| {
            let mut usage = AdmissionUsage::default();
            let (tables, bound) = admit_overlay_tables(
                overlay,
                aggregate.input_pattern(),
                None,
                scope,
                policy,
                &mut usage,
                &mut node,
                &mut poll,
                &mut checkpoint,
            )
            .map_err(|error| {
                error.map_source(|error| GraphAggregateError::Source(E::from(error)))
            })?;
            let result = aggregate.execute_governed_with_element_maps_and_reads(
                tables.records,
                tables.vertices.iter().map(|&(vid, _)| vid),
                tables.edges.iter().map(|(edge, _)| *edge),
                |vid, required| Ok(tables.matches(vid, required, scope)),
                |vid, key| Ok(tables.property(vid, key, scope)),
                |eid, key| Ok(tables.edge_property(eid, key, scope)),
                |vid| Ok(tables.labels.get(&vid).map(Vec::as_slice)),
                |eid| Ok(tables.types.get(&eid)),
                |vid| Ok(tables.property_maps.vertices.get(&vid)),
                |eid| Ok(tables.property_maps.edges.get(&eid)),
                elements,
                usage.remaining(policy),
                &mut checkpoint,
            );
            let result = usage.finish(policy, result)?;
            if let Some(bound) = bound {
                overlay.accept_bound_observations(&bound);
            }
            Ok(result)
        })
    }
}

/// The exact ordinary admission body, shared by ordinary and factor execution.
/// Returned references cannot outlive the canonical sparse overlay owner.
#[allow(clippy::too_many_arguments)]
fn admit_overlay_tables<'a, V: Vfs + Clone, Row: GlaOutput>(
    overlay: &'a OverlayRows<'_, V>,
    pattern: &PreparedGraphPattern<Row>,
    seeds: Option<fgdb_gql::GraphSeeds<'_>>,
    scope: &PlannerPredicates,
    policy: GqlQueryPolicy,
    usage: &mut AdmissionUsage,
    node: &mut impl FnMut() -> Result<(), QueryError>,
    poll: &mut impl FnMut() -> Result<(), QueryError>,
    checkpoint: &mut impl FnMut() -> Result<(), QueryError>,
) -> Result<(Tables<'a>, Option<BoundOverlayCandidates>), Fault> {
    let mut tables = Tables::new();
    let mut control = |event| {
        checkpoint().map_err(GqlQueryError::Interrupted)?;
        usage.observe::<ReadError, QueryError>(policy, event)
    };
    // Physical traversal and sparse shadowing only poll. The same native
    // indexed closure as the owner path is usable when the scope hides
    // nothing. Before staging, the keyed-write proof also admits scoped total
    // equality selections without giving up the overlay's read witnesses.
    // Other scoped or unsupported plans retain complete masked admission.
    // Every retained winner still crosses the ordinary signed/native charge
    // boundary, and all statements continue sharing one permit and allowance.
    let mut scan = |_| poll().map_err(GqlQueryError::Interrupted);
    let bound = match seeds {
        Some(seeds) => overlay.seeded_candidates(pattern.plan(), seeds, scope, &mut scan)?,
        None => {
            let keyed = if keyed_writes::supports(pattern.plan(), scope) {
                overlay.unstaged_bound_candidates(pattern.plan(), &mut scan)?
            } else {
                None
            };
            match keyed {
                Some(bound) => Some(bound),
                None => overlay.bound_candidates(pattern.plan(), scope, &mut scan)?,
            }
        }
    };
    let mut admit_vertex = |row: &'a crate::VertexRow, _: &mut _| {
        tables
            .admit_vertex(
                row,
                scope,
                &mut || node().map_err(GqlQueryError::Interrupted),
                &mut control,
            )
            .map(drop)
    };
    match &bound {
        Some(bound) => overlay.visit_bound_vertices(bound, &mut scan, &mut admit_vertex)?,
        None => overlay.visit_vertices(
            pattern.plan().vertex_scan_domain(),
            &mut scan,
            &mut admit_vertex,
        )?,
    }
    if pattern.plan().reads_edges() {
        let mut admit_edge = |edge: &'a fgdb_strata::AdjacencyEntry,
                              properties: &'a [(
            fgdb_delta_types::PropertyKeyId,
            fgdb_types::CanonicalPropertyValue,
        )],
                              _: &mut _| {
            tables
                .admit_edge(
                    ((edge.eid, edge.src, edge.relation, edge.dst), properties),
                    scope,
                    &mut control,
                )
                .map(drop)
        };
        match &bound {
            Some(bound) => overlay.visit_bound_edges(bound, &mut scan, &mut admit_edge),
            None => {
                let relations = pattern.plan().edge_relations();
                overlay.visit_edges(relations.as_ref(), &mut scan, &mut admit_edge)
            }
        }
        .ok_or(GqlQueryError::IdentifiedEdgesRequired)??;
    }
    tables.seal();
    tables.metadata(pattern.plan(), scope, &mut control)?;
    Ok((tables, bound))
}

#[cfg(test)]
#[path = "overlay_tests.rs"]
mod tests;
