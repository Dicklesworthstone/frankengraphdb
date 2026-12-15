//! A conservative pre-admission footprint for the native maintained compiler.
//! This counts its private nodes, not query result rows. The compiler remains
//! the sole admission authority; this pass never reads a graph or registers a
//! handle. Extra terminal-window reservations are intentionally conservative.

use super::*;
use fgdb_gql::PreparedGraphSet;

#[derive(Clone, Copy)]
struct Footprint {
    nodes: u64,
    source_width: u64,
}

impl Footprint {
    fn append(self, count: u64) -> Result<Self, StandingQueryError> {
        Ok(Self {
            nodes: self
                .nodes
                .checked_add(count)
                .ok_or(StandingQueryError::Unsupported)?,
            source_width: self.source_width,
        })
    }

    fn combine(self, other: Self, count: u64) -> Result<Self, StandingQueryError> {
        Self {
            nodes: self
                .nodes
                .checked_add(other.nodes)
                .ok_or(StandingQueryError::Unsupported)?,
            source_width: self.source_width.max(other.source_width),
        }
        .append(count)
    }
}

fn aggregate_width(definition: &fgdb_gql::PreparedGraphAggregate) -> u64 {
    super::super::aggregate::subscription_input_width(definition)
        .and_then(|width| u64::try_from(width).ok())
        .unwrap_or(fgdb_gql::algebra::MAX_PATTERN_BINDINGS as u64)
}

fn aggregate_footprint(
    cx: &QueryCx,
    definition: &fgdb_gql::PreparedGraphAggregate,
    scoped: bool,
) -> Result<Footprint, StandingQueryError> {
    if let Some(input) = definition.input_relation() {
        return circuit(cx, input, scoped)?.append(1);
    }
    if let Some(definition) = definition.incremental_group_relation() {
        return circuit(cx, definition.input(), scoped)?.append(1);
    }
    Ok(Footprint {
        nodes: 1,
        source_width: aggregate_width(definition),
    })
}

fn closure_footprint(
    cx: &QueryCx,
    definition: &fgdb_gql::algebra::IncrementalClosureDefinition,
    scoped: bool,
) -> Result<Footprint, StandingQueryError> {
    let mut footprint = circuit(cx, definition.input(), scoped)?.append(2)?;
    for source in definition.endpoint_sources().iter().flatten() {
        footprint = footprint.combine(circuit(cx, source, scoped)?, 1)?;
    }
    Ok(footprint)
}

fn bounded_walk_footprint(
    cx: &QueryCx,
    definition: &fgdb_gql::algebra::IncrementalBoundedWalkDefinition,
    scoped: bool,
) -> Result<Footprint, StandingQueryError> {
    // Hop layers share the same incidence owner. Count it once, alongside
    // the optional zero-hop lifetimes and each post-traversal endpoint join.
    let mut footprint = Footprint {
        nodes: definition.derived_nodes(),
        source_width: 0,
    };
    for source in [definition.edges(), definition.lifetimes()]
        .into_iter()
        .flatten()
    {
        footprint = footprint.combine(circuit(cx, source, scoped)?, 0)?;
    }
    for source in definition.endpoint_sources().iter().flatten() {
        footprint = footprint.combine(circuit(cx, source, scoped)?, 1)?;
    }
    Ok(footprint)
}

fn pattern_width(
    pattern: &fgdb_gql::algebra::PreparedGraphPattern<fgdb_gql::algebra::GraphValueRow>,
) -> u64 {
    pattern.incremental_row_source_definition().as_ref().map_or(
        fgdb_gql::algebra::MAX_PATTERN_BINDINGS as u64,
        aggregate_width,
    )
}

fn union_body_footprint(
    cx: &QueryCx,
    body: &fgdb_gql::MaintainedUnionBody<'_>,
    scoped: bool,
) -> Result<Footprint, StandingQueryError> {
    cx.checkpoint().map_err(StandingQueryError::Interrupted)?;
    match body {
        fgdb_gql::MaintainedUnionBody::Arm(arm) => {
            let stages = arm
                .body
                .len()
                .checked_add(2)
                .and_then(|count| u64::try_from(count).ok())
                .ok_or(StandingQueryError::Unsupported)?;
            // Source, DISTINCT arguments from the shared outer owner, source
            // join and every ordered row stage. The common outer is counted
            // once by the complete invocation, never once per UNION arm.
            circuit(cx, arm.right.as_ref(), scoped)?.append(stages)
        }
        fgdb_gql::MaintainedUnionBody::Aggregate(plan) => {
            aggregate_body_footprint(cx, plan, scoped)
        }
        fgdb_gql::MaintainedUnionBody::Union { left, right, .. } => {
            union_body_footprint(cx, left, scoped)?
                .combine(union_body_footprint(cx, right, scoped)?, 1)
        }
    }
}

fn aggregate_body_footprint(
    cx: &QueryCx,
    plan: &fgdb_gql::MaintainedFilteredAggregate<'_>,
    scoped: bool,
) -> Result<Footprint, StandingQueryError> {
    // Match compile_aggregate_body: DISTINCT arguments, argument/RHS join,
    // Group, key-only invocation projection and empty-summary completion,
    // plus the ordered body/summary stages and optional seed/window owners.
    // The enclosing CALL owns outer normalization and final restoration.
    let stages = plan
        .body
        .len()
        .checked_add(plan.summary.len())
        .and_then(|count| count.checked_add(usize::from(plan.window.is_some())))
        .and_then(|count| count.checked_add(usize::from(plan.body_window.is_some())))
        .and_then(|count| count.checked_add(2 * usize::from(plan.empty_seed.is_some())))
        .and_then(|count| count.checked_add(5))
        .and_then(|count| u64::try_from(count).ok())
        .ok_or(StandingQueryError::Unsupported)?;
    circuit(cx, plan.right.as_ref(), scoped)?.append(stages)
}

fn circuit(
    cx: &QueryCx,
    query: &PreparedGraphSet,
    scoped: bool,
) -> Result<Footprint, StandingQueryError> {
    cx.checkpoint().map_err(StandingQueryError::Interrupted)?;
    // Match Staging::compile's dispatch order. A complete source-free subtree
    // is folded into one immutable node, even if its syntax contains joins.
    if query.operand_count() == 0 {
        return Ok(Footprint {
            nodes: 1,
            source_width: 0,
        });
    }
    if let Some((input, _, _, _)) = query.incremental_ordered_window() {
        return circuit(cx, &input, scoped)?.append(1);
    }
    if let Some((input, _)) = query
        .incremental_window()
        .map_err(StandingQueryError::WindowSchema)?
    {
        return circuit(cx, &input, scoped)?.append(1);
    }
    if let Some(pattern) = query.incremental_pattern() {
        if let Some(definition) = pattern.incremental_closure_definition() {
            return closure_footprint(cx, &definition, scoped);
        }
        if let Some(definition) = pattern.incremental_bounded_walk_definition() {
            return bounded_walk_footprint(cx, &definition, scoped);
        }
        return Ok(Footprint {
            nodes: 1,
            source_width: pattern_width(pattern),
        });
    }
    if let Some((source, _)) = set::analytic_procedure(query, scoped, &mut || {
        cx.checkpoint().map_err(StandingQueryError::Interrupted)
    })? {
        if let set::AnalyticSource::Degree {
            vertices,
            edges,
            profile,
        } = source
        {
            return circuit(cx, &vertices, scoped)?
                .combine(circuit(cx, &edges, scoped)?, profile.derived_nodes());
        }
        if let set::AnalyticSource::Acyclic {
            vertices,
            edges,
            keep_self_loops,
        } = source
        {
            // Shared vertices/edges, two endpoint Semi joins, lifetime
            // projection/union, SCC and its nontrivial-member selection,
            // DISTINCT false witness, true singleton, Anti join, result
            // union and YIELD. Retaining real loops adds their selection
            // and a witness union, never another graph source.
            return circuit(cx, &vertices, scoped)?.combine(
                circuit(cx, &edges, scoped)?,
                11 + 2 * u64::from(keep_self_loops),
            );
        }
        if let set::AnalyticSource::SelectedComponents { input, .. }
        | set::AnalyticSource::SelectedCoreNumbers { input, .. }
        | set::AnalyticSource::SelectedTriangleCounts { input, .. }
        | set::AnalyticSource::ShortestPaths { input, .. } = source
        {
            let topology = match input {
                set::AnalyticTopology::Pattern(input) => circuit(cx, &input, scoped)?,
                set::AnalyticTopology::Union { vertices, edges } => {
                    // The vertex subtree is shared by both endpoint Semi
                    // joins and the isolate projection, never compiled three
                    // times. Count both subtrees and all four private owners.
                    circuit(cx, &vertices, scoped)?.combine(circuit(cx, &edges, scoped)?, 4)?
                }
            };
            return topology.append(2);
        }
        // One topology/analytics owner plus its exact YIELD projection.
        // The source binding has the two endpoint identity columns; outer
        // projection, grouping and rank owners are counted by their branches.
        return Ok(Footprint {
            nodes: 2,
            source_width: 2,
        });
    }
    if let Some(definition) = query.incremental_group() {
        // The exact reducer and checked row sink share ONE registry node and
        // its meter. Count the complete child, not only its first graph leaf.
        return circuit(cx, definition.input(), scoped)?.append(1);
    }
    if let Some(plan) = query.incremental_apply_union_with_control(&mut |_| {
        cx.checkpoint().map_err(StandingQueryError::Interrupted)
    })? {
        let stages = plan
            .output
            .len()
            .checked_add(2)
            .and_then(|count| u64::try_from(count).ok())
            .ok_or(StandingQueryError::Unsupported)?;
        // One common outer normalization and one restoration join enclose
        // all arms. Their private set operators retain invocation keys until
        // after duplicate suppression and OPTIONAL empty-result completion.
        return circuit(cx, plan.left, scoped)?
            .combine(union_body_footprint(cx, &plan.body, scoped)?, stages);
    }
    if let Some(plan) = query.incremental_apply_count_with_control(&mut |_| {
        cx.checkpoint().map_err(StandingQueryError::Interrupted)
    })? {
        // The group's complete active-input definition is descriptive here:
        // the compiler shares the two already-compiled sources, then adds
        // Semi, Group, Left join and the recipe's output projections.
        let stages = u64::try_from(plan.output.len())
            .ok()
            .and_then(|count| count.checked_add(3))
            .ok_or(StandingQueryError::Unsupported)?;
        return circuit(cx, plan.left, scoped)?.combine(circuit(cx, plan.right, scoped)?, stages);
    }
    if let Some(plan) = query.incremental_collected_count_with_control(&mut |_| {
        cx.checkpoint().map_err(StandingQueryError::Interrupted)
    })? {
        let stages = u64::try_from(plan.output.len())
            .ok()
            .and_then(|count| count.checked_add(3))
            .ok_or(StandingQueryError::Unsupported)?;
        return circuit(cx, &plan.left, scoped)?.combine(circuit(cx, &plan.right, scoped)?, stages);
    }
    if let Some(plan) = query.incremental_filtered_aggregate_with_control(&mut |_| {
        cx.checkpoint().map_err(StandingQueryError::Interrupted)
    })? {
        // The same body footprint serves aggregate UNION arms. A standalone
        // CALL adds its own outer keys, restoration and public projections.
        let stages = plan
            .output
            .len()
            .checked_add(2)
            .and_then(|count| u64::try_from(count).ok())
            .ok_or(StandingQueryError::Unsupported)?;
        return circuit(cx, plan.left, scoped)?
            .combine(aggregate_body_footprint(cx, &plan, scoped)?, stages);
    }
    if let Some(plan) = query.incremental_apply_window_with_control(&mut |_| {
        cx.checkpoint().map_err(StandingQueryError::Interrupted)
    })? {
        // The keyed invocation circuit adds one partitioned window before its
        // restoration join. Count precisely the nodes Staging::compile owns.
        let plan = plan.invocation;
        let stages = plan
            .body
            .len()
            .checked_add(plan.output.len())
            .and_then(|count| count.checked_add(5))
            .and_then(|count| u64::try_from(count).ok())
            .ok_or(StandingQueryError::Unsupported)?;
        return circuit(cx, plan.left, scoped)?
            .combine(circuit(cx, plan.right.as_ref(), scoped)?, stages);
    }
    if let Some(plan) = query.incremental_apply_distinct_with_control(&mut |_| {
        cx.checkpoint().map_err(StandingQueryError::Interrupted)
    })? {
        // Outer normalization and DISTINCT arguments share one source. The
        // argument join, body projections, restoration join and public
        // projections are the same nodes admitted by Staging::compile.
        let stages = plan
            .body
            .len()
            .checked_add(plan.output.len())
            .and_then(|count| count.checked_add(4))
            .and_then(|count| u64::try_from(count).ok())
            .ok_or(StandingQueryError::Unsupported)?;
        return circuit(cx, plan.left, scoped)?
            .combine(circuit(cx, plan.right.as_ref(), scoped)?, stages);
    }
    if let Some(plan) = query.incremental_apply_exists_with_control(&mut |_| {
        cx.checkpoint().map_err(StandingQueryError::Interrupted)
    })? {
        // Shared children, complementary Semi/Anti joins, two witness
        // projections, UNION ALL, and one public-schema restoration.
        return circuit(cx, plan.left, scoped)?.combine(circuit(cx, plan.right, scoped)?, 6);
    }
    if let Some(plan) = query.incremental_apply_join_with_control(&mut |_| {
        cx.checkpoint().map_err(StandingQueryError::Interrupted)
    })? {
        // Count exactly the same optional witness, join and projection stages
        // as Staging::compile. Admission never substitutes the body's first
        // graph leaf or omits a dependency because an outer input is empty.
        let stages = u64::try_from(plan.output.len())
            .ok()
            .and_then(|count| count.checked_add(1))
            .and_then(|count| count.checked_add(u64::from(plan.right_projection.is_some())))
            .ok_or(StandingQueryError::Unsupported)?;
        return circuit(cx, plan.left, scoped)?.combine(circuit(cx, plan.right, scoped)?, stages);
    }
    if let Some(input) = query.incremental_scope() {
        return circuit(cx, input, scoped);
    }
    if let Some((input, _, _)) = query.incremental_projection() {
        let captured = query.incremental_captured_unwind_projection(&mut |_| {
            cx.checkpoint().map_err(StandingQueryError::Interrupted)
        })?;
        let input = captured.as_ref().map_or(input, |(child, _)| child);
        return circuit(cx, input, scoped)?.append(1);
    }
    if let Some((left, right, _, _)) = query.incremental_selected_join_with_control(&mut |_| {
        cx.checkpoint().map_err(StandingQueryError::Interrupted)
    })? {
        // A selected join restores its public schema with a second node.
        return circuit(cx, left, scoped)?.combine(circuit(cx, right, scoped)?, 2);
    }
    if let Some((input, _)) = query.incremental_filter() {
        return circuit(cx, input, scoped)?.append(1);
    }
    if let Some((input, _, _)) = query.incremental_unwind() {
        return circuit(cx, input, scoped)?.append(1);
    }
    if let Some((left, right, _)) = query.incremental_join() {
        return circuit(cx, left, scoped)?.combine(circuit(cx, right, scoped)?, 1);
    }
    if let Some((left, right)) = query.incremental_cross_join() {
        return circuit(cx, left, scoped)?.combine(circuit(cx, right, scoped)?, 1);
    }
    if let Some((_, _, left, right)) = query.incremental_binary() {
        return circuit(cx, left, scoped)?.combine(circuit(cx, right, scoped)?, 1);
    }
    Err(StandingQueryError::Unsupported)
}

impl PreparedNativeRead {
    /// Return an upper bound on private maintained nodes and the largest
    /// admitted source binding width (zero for a source-free definition). Binding and this compiler-shaped
    /// prepass run before any source scan or registry mutation. The bound is
    /// for one registration or one maintenance tick, not a lifetime allowance.
    ///
    /// Every accepted set compiler branch is counted, including its private
    /// selected-join projection and an optional terminal rank-restoring node.
    /// Unsupported descendants refuse even beneath a zero selected limit.
    pub fn subscription_footprint(
        &self,
        cx: &QueryCx,
        params: &GqlParameters,
    ) -> Result<(u64, u64), StandingQueryError> {
        self.subscription_footprint_inner(cx, params, false)
    }

    /// The same pre-admission footprint for a capability-projected circuit.
    /// Restricted scopes own one extra projection node. Analytics use its
    /// ordinary masked vertex/edge sources and selected-topology maintainers,
    /// so every private source, semijoin and YIELD node is included before
    /// registration. No graph access or capability authority is granted here.
    pub fn subscription_footprint_authorized(
        &self,
        cx: &QueryCx,
        params: &GqlParameters,
        scope: &fgdb_warden::PlannerPredicates,
    ) -> Result<(u64, u64), StandingQueryError> {
        self.subscription_footprint_inner(cx, params, !scope.is_unrestricted_graph())
    }

    fn subscription_footprint_inner(
        &self,
        cx: &QueryCx,
        params: &GqlParameters,
        scoped: bool,
    ) -> Result<(u64, u64), StandingQueryError> {
        cx.checkpoint().map_err(StandingQueryError::Interrupted)?;
        let footprint = match self {
            Self::Set(prepared) => {
                let bound = prepared
                    .bind_parameters(params)
                    .map_err(|error| prepare_error(QueryError::SetText(error)))?;
                if bound.operand_count() != 0
                    && bound.incremental_result_order().is_none()
                    && !bound.incremental_window_sequence_compatible()
                {
                    return Err(StandingQueryError::Unsupported);
                }
                let footprint = circuit(cx, &bound, scoped)?;
                // compile_root may append a final window after the recursive
                // compiler. Reserving it even when unnecessary cannot exceed
                // the caller's total grant.
                if footprint.source_width != 0 {
                    footprint.append(1)?
                } else {
                    footprint
                }
            }
            Self::Pattern(prepared) => {
                let bound = prepared
                    .bind_parameters(params)
                    .map_err(|error| prepare_error(QueryError::PatternText(error)))?;
                if let Some(definition) = bound.incremental_closure_definition() {
                    closure_footprint(cx, &definition, scoped)?
                } else if let Some(definition) = bound.incremental_bounded_walk_definition() {
                    bounded_walk_footprint(cx, &definition, scoped)?
                } else {
                    Footprint {
                        nodes: 1,
                        source_width: pattern_width(&bound),
                    }
                }
            }
            Self::Aggregate(prepared) => {
                let bound = prepared
                    .bind_parameters(params)
                    .map_err(|error| prepare_error(QueryError::PatternText(error)))?;
                aggregate_footprint(cx, &bound, scoped)?
            }
            Self::PipelineAggregate(prepared) => {
                if prepared.requires_relational_input() {
                    // Zero or several graph sources bind through the
                    // set-aggregate lane, as reads do (query_view.rs). The
                    // single-source binder refuses them RequiresSingleGraphSource.
                    let definition = prepared
                        .bind_relation_parameters(params)
                        .map_err(|error| prepare_error(QueryError::PipelineText(error)))?;
                    circuit(cx, definition.input(), scoped)?.append(1)?
                } else {
                    let bound = prepared
                        .bind_parameters(params)
                        .map_err(|error| prepare_error(QueryError::PipelineText(error)))?;
                    aggregate_footprint(cx, &bound, scoped)?
                }
            }
            _ => {
                return Err(StandingQueryError::NativeClassUnsupported {
                    facade: self.facade_class(),
                });
            }
        };
        let footprint = footprint.append(u64::from(scoped))?;
        Ok((footprint.nodes, footprint.source_width))
    }
}
