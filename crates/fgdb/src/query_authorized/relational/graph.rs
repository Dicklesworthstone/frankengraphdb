//! Ordinary/computed native aggregate definitions use the same scoped source
//! as relational aggregates, without rebuilding or weakening their definitions.

use super::*;
use fgdb_gql::PreparedGraphAggregate;
use fgdb_gql::algebra::ValueProjection;

#[path = "graph/count.rs"]
mod count;

// Group-output evaluation may fail inside an element read before the engine
// settles its pending work run. Restore the original control error at either
// checkpoint seam, without charging or polling after the failed read, while
// retaining the native visitor's existing batched-work behavior.
struct ElementCheckpoint<'a, K, C> {
    checkpoint: K,
    failure: &'a RefCell<Option<C>>,
}

impl<K: GovernedCheckpoint<C>, C> GovernedCheckpoint<C> for ElementCheckpoint<'_, K, C> {
    const RUNS: bool = K::RUNS;

    fn unit(&mut self) -> Result<(), C> {
        if let Some(error) = self.failure.borrow_mut().take() {
            return Err(error);
        }
        self.checkpoint.unit()
    }

    fn units(&mut self, units: u64) -> Result<(), C> {
        if let Some(error) = self.failure.borrow_mut().take() {
            return Err(error);
        }
        self.checkpoint.units(units)
    }
}

pub(super) fn graph_at<Clock: FnMut() -> u64>(
    snapshot: &Arc<Snapshot>,
    at: CommitSeq,
    query: &PreparedGraphAggregate,
    scope: &PlannerPredicates,
    execution: &RefCell<Execution<'_, '_, Clock>>,
    policy: GqlQueryPolicy,
) -> Result<Vec<GraphAggregateRow>, QueryError> {
    graph_execution_at(snapshot, at, query, scope, execution, policy)
        .map(|result| result.value)
        .map_err(aggregate_gql_error)
}

pub(super) fn graph_execution_at<Clock: FnMut() -> u64>(
    snapshot: &Arc<Snapshot>,
    at: CommitSeq,
    query: &PreparedGraphAggregate,
    scope: &PlannerPredicates,
    execution: &RefCell<Execution<'_, '_, Clock>>,
    policy: GqlQueryPolicy,
) -> Result<
    fgdb_gql::GqlQueryExecution<GraphAggregateRow>,
    GqlQueryError<GraphAggregateError<GqlError>, QueryError>,
> {
    let element_failure = RefCell::new(None);
    // Plain, uncaptured aggregate inputs consume binding VISIT order, not the
    // sorted projected bag of a standalone pattern. COLLECT (including its
    // first-occurrence DISTINCT form) exposes that distinction. Computed and
    // relational inputs deliberately retain their own completed-row semantics.
    // Identified-edge plans materialize unless the visitor answers them exactly
    // from topology, as the owner path routes them (fgdb-xtsw3).
    let result = if visits_bindings(query)
        || query.count_metadata_source().is_some()
        || (at == snapshot.frontier
            && scope.sees_all_incidence()
            && scope.sees_all_fields()
            && (query.counts_edge_identities_and_orientations()
                || (snapshot.exact_counts.has_relation_counts()
                    && query.can_count_relation_alternation())))
    {
        visit_at(
            snapshot,
            at,
            query,
            scope,
            execution,
            &element_failure,
            policy,
        )
    } else {
        materialize_at(
            snapshot,
            at,
            query,
            scope,
            execution,
            &element_failure,
            policy,
        )
    };
    match element_failure.into_inner() {
        Some(error) => Err(GqlQueryError::Interrupted(error)),
        None => result,
    }
}

fn visits_bindings(query: &PreparedGraphAggregate) -> bool {
    query.input_relation().is_none()
        && query.input_projection().is_none()
        && (!query.input_pattern().plan().requires_identified_edges()
            || query.answers_identified_edges_from_topology())
        && query.input_pattern().value_columns().iter().all(|column| {
            matches!(
                column,
                ValueProjection::Vertex { .. } | ValueProjection::Property { .. }
            )
        })
}

fn materialize_at<Clock: FnMut() -> u64>(
    snapshot: &Arc<Snapshot>,
    at: CommitSeq,
    query: &PreparedGraphAggregate,
    scope: &PlannerPredicates,
    execution: &RefCell<Execution<'_, '_, Clock>>,
    element_failure: &RefCell<Option<QueryError>>,
    policy: GqlQueryPolicy,
) -> Result<
    fgdb_gql::GqlQueryExecution<GraphAggregateRow>,
    GqlQueryError<GraphAggregateError<GqlError>, QueryError>,
> {
    query.execute_with_element_source_governed(
        policy,
        fgdb_gql::with_element_metadata(
            fgdb_gql::WithElementReads {
                source: |pattern: &PreparedGraphPattern<GraphValueRow>, remaining| {
                    pattern_at(snapshot, at, pattern, scope, execution, remaining)
                        .map_err(|error| error.map_source(GqlError::Read))
                },
                elements: |element, key| {
                    scoped_element_property(
                        snapshot,
                        at,
                        scope,
                        execution,
                        element_failure,
                        element,
                        key,
                    )
                },
            },
            |element, kind, catalog, control| {
                scoped_element_metadata(
                    snapshot,
                    at,
                    scope,
                    execution,
                    element_failure,
                    element,
                    kind,
                    catalog,
                    control,
                )
            },
        ),
        || {
            if let Some(error) = element_failure.borrow_mut().take() {
                return Err(error);
            }
            execution.borrow_mut().checkpoint()
        },
    )
}

// Reuse the SAME source admission and masking as pattern_at, then the ordinary
// native aggregate visitor. No projected input rows, second matcher or custom
// collection ordering is introduced. Source and group phases share one policy.
fn visit_at<Clock: FnMut() -> u64>(
    snapshot: &Arc<Snapshot>,
    at: CommitSeq,
    query: &PreparedGraphAggregate,
    scope: &PlannerPredicates,
    execution: &RefCell<Execution<'_, '_, Clock>>,
    element_failure: &RefCell<Option<QueryError>>,
    policy: GqlQueryPolicy,
) -> Result<
    fgdb_gql::GqlQueryExecution<GraphAggregateRow>,
    GqlQueryError<GraphAggregateError<GqlError>, QueryError>,
> {
    // Admission and evaluation are one phase: their signed work is charged
    // in runs.
    work_runs(execution, GqlQueryError::Interrupted, || {
        let mut usage = AdmissionUsage::default();
        // Reuse the owner's exact metadata only at this snapshot's frontier,
        // with no hidden incidence or fields. The full vertex population still
        // spends signed node allowance; unknown metadata keeps scan admission.
        let metadata = if at == snapshot.frontier
            && scope.sees_all_incidence()
            && scope.sees_all_fields()
        {
            let mut vertices = None;
            let count = query
                .prepare_count_metadata_with_universal_labels(|source| {
                    snapshot
                        .exact_counts
                        .lookup_with_vertices(source, &mut |event| {
                            execution
                                .borrow_mut()
                                .checkpoint()
                                .map_err(GqlQueryError::Interrupted)?;
                            usage.observe::<ReadError, QueryError>(policy, event)
                        })
                        .map(|counts| {
                            counts.map(|(population, matching)| {
                                vertices = Some(population);
                                matching
                            })
                        })
                })
                .map_err(|error| {
                    error.map_source(|error| GraphAggregateError::Source(GqlError::Read(error)))
                })?;
            if let Some(count) = count {
                execution
                    .borrow_mut()
                    .nodes(vertices.expect("a successful metadata input read its live population"))
                    .map_err(GqlQueryError::Interrupted)?;
                Some((usage.snapshot_records(), count))
            } else {
                None
            }
        } else {
            None
        };
        // A filterless COUNT folds the canonical admission directly into
        // cardinalities. An unrestricted cached core still replays its exact
        // transcript; a cold or scoped source admits the same winners without
        // an edge table. A core without a bounded count summary keeps the
        // ordinary cached visitor rather than rescanning its history.
        let metadata_records = usage.snapshot_records();
        let mut publication = None;
        let count_summary = if metadata.is_some() {
            metadata
        } else if let Some(source) = query.count_summary_source() {
            count::probe(
                snapshot,
                at,
                source,
                query.input_pattern().plan(),
                scope,
                &mut || {
                    execution
                        .borrow_mut()
                        .poll()
                        .map_err(GqlQueryError::Interrupted)
                },
            )
            .map_err(|error| {
                error.map_source(|error| GraphAggregateError::Source(GqlError::Read(error)))
            })?;
            let core = if scope.sees_all_incidence() && scope.sees_all_fields() {
                snapshot.read_caches.admitted.lookup_controlled(
                    snapshot,
                    AdmissionKey {
                        at,
                        edges: query.input_pattern().plan().reads_edges(),
                    },
                    &mut || {
                        execution
                            .borrow_mut()
                            .poll()
                            .map_err(GqlQueryError::Interrupted)
                    },
                )?
            } else {
                None
            };
            let mut node = || {
                execution
                    .borrow_mut()
                    .node()
                    .map_err(GqlQueryError::Interrupted)
            };
            let mut poll = || {
                execution
                    .borrow_mut()
                    .poll()
                    .map_err(GqlQueryError::Interrupted)
            };
            let mut control = |event| {
                execution
                    .borrow_mut()
                    .checkpoint()
                    .map_err(GqlQueryError::Interrupted)?;
                usage.observe::<ReadError, QueryError>(policy, event)
            };
            let counts = if let Some(core) = core {
                if let Some((examined, matching)) = core.count_source(source) {
                    core.replay(&mut node, &mut poll, &mut control)
                        .map_err(|error| {
                            error.map_source(|error| {
                                GraphAggregateError::Source(GqlError::Read(error))
                            })
                        })?;
                    Some(count::Input {
                        records: core.records,
                        examined,
                        matching,
                        publication: if at == snapshot.frontier
                            && scope.sees_all_incidence()
                            && scope.sees_all_fields()
                        {
                            count::collect_core(
                                snapshot,
                                &core,
                                matches!(source, fgdb_gql::GraphCountSource::Relation(_)),
                                &mut control,
                            )
                            .map_err(|error| {
                                error.map_source(|error| {
                                    GraphAggregateError::Source(GqlError::Read(error))
                                })
                            })?
                        } else {
                            None
                        },
                    })
                } else {
                    None
                }
            } else {
                Some(
                    count::admit(
                        snapshot,
                        at,
                        source,
                        scope,
                        &mut node,
                        &mut poll,
                        &mut control,
                    )
                    .map_err(|error| {
                        error.map_source(|error| GraphAggregateError::Source(GqlError::Read(error)))
                    })?,
                )
            };
            counts.map(|counts| {
                publication = counts.publication;
                let count = query
                    .prepare_count_summary(source, counts.examined, counts.matching)
                    .expect("the checked source counts only its admitted live occurrences");
                (counts.records + metadata_records, count)
            })
        } else {
            None
        };
        if let Some((records, count)) = count_summary {
            let result = count.execute_governed_with_element_reads(
                records,
                fgdb_gql::with_element_metadata(
                    |element, key| {
                        scoped_element_property(
                            snapshot,
                            at,
                            scope,
                            execution,
                            element_failure,
                            element,
                            key,
                        )
                    },
                    |element, kind, catalog, control| {
                        scoped_element_metadata(
                            snapshot,
                            at,
                            scope,
                            execution,
                            element_failure,
                            element,
                            kind,
                            catalog,
                            control,
                        )
                    },
                ),
                usage.remaining(policy),
                ElementCheckpoint {
                    checkpoint: WorkCheckpoint(execution),
                    failure: element_failure,
                },
            );
            if let Some(error) = element_failure.borrow_mut().take() {
                return Err(GqlQueryError::Interrupted(error));
            }
            let result = usage.finish(policy, result);
            if result.is_ok()
                && let Some(counts) = publication
            {
                execution.borrow_mut().pending_counts = Some((Arc::clone(snapshot), counts));
            }
            return result;
        }
        if !visits_bindings(query) {
            // A COUNT of a captured edge can use exact metadata, but its
            // scoped, historical or cold fallback still needs real EIds and
            // the original materialized source. Never feed its capture a
            // topology-only triple visitor or widen a scoped population.
            return usage.run_after_probe(policy, |remaining| {
                materialize_at(
                    snapshot,
                    at,
                    query,
                    scope,
                    execution,
                    element_failure,
                    remaining,
                )
            });
        }
        // A graph aggregate reads its edges as triples alone.
        let mut tables = Tables::admit(
            snapshot,
            query.input_pattern().plan(),
            at,
            true,
            scope,
            || {
                execution
                    .borrow_mut()
                    .node()
                    .map_err(GqlQueryError::Interrupted)
            },
            &mut || {
                execution
                    .borrow_mut()
                    .poll()
                    .map_err(GqlQueryError::Interrupted)
            },
            &mut |event| {
                execution
                    .borrow_mut()
                    .checkpoint()
                    .map_err(GqlQueryError::Interrupted)?;
                usage.observe::<ReadError, QueryError>(policy, event)
            },
        )
        .map_err(|error| {
            error.map_source(|error| GraphAggregateError::Source(GqlError::Read(error)))
        })?;
        // Failed universal-label proofs are real metadata reads. Their record
        // charges remain in this query when the original source is selected.
        tables.records += metadata_records;
        let remaining = usage.remaining(policy);
        let checkpoint = ElementCheckpoint {
            checkpoint: WorkCheckpoint(execution),
            failure: element_failure,
        };
        let elements = fgdb_gql::with_element_metadata(
            |element, key| {
                scoped_element_property(
                    snapshot,
                    at,
                    scope,
                    execution,
                    element_failure,
                    element,
                    key,
                )
            },
            |element, kind, catalog, control| {
                scoped_element_metadata(
                    snapshot,
                    at,
                    scope,
                    execution,
                    element_failure,
                    element,
                    kind,
                    catalog,
                    control,
                )
            },
        );
        // A vertex-only aggregate tests and reads the vertex its scan has just
        // yielded: `scan` remembers it, so neither finds it again (count_vertices
        // 1.9-2.3x). An edge-reading one keeps the plain lookups. Its endpoint
        // tests run in the evaluator's hottest loop, and the remembering
        // closures measured 5-13% slower there.
        // Each source of triples gets its own call, so the evaluator's
        // hottest loop reads one plain iterator (a chained one cost a
        // compact-core count 6-15%).
        let result = match tables.positioned_graph() {
            // Edges by position: the evaluator keeps per-vertex state in
            // arrays. Every reader is a pure table lookup.
            Some(graph) => query.execute_governed_positioned_with_element_reads(
                tables.records,
                &graph,
                |vid, required| Ok(tables.matches(vid, required, scope)),
                |at, required| Ok(tables.matches_at(at, required, scope)),
                |vid, key| Ok(tables.property(vid, key, scope)),
                elements,
                remaining,
                checkpoint,
            ),
            None => {
                tables.settle_unpositioned(snapshot);
                let tables = &tables;
                let owned_edges = || {
                    tables
                        .edges
                        .iter()
                        .map(|&((_, from, relation, to), _)| (from, relation, to))
                };
                if let Some(inline) = tables.inline_triples() {
                    query.execute_governed_with_element_reads(
                        tables.records,
                        tables.vertices.iter().map(|&(vid, _)| vid),
                        inline
                            .iter()
                            .map(|&(_, from, relation, to)| (from, relation, to)),
                        |vid, required| Ok(tables.matches(vid, required, scope)),
                        |vid, key| Ok(tables.property(vid, key, scope)),
                        elements,
                        remaining,
                        checkpoint,
                    )
                } else if query.input_pattern().plan().reads_edges() {
                    query.execute_governed_with_element_reads(
                        tables.records,
                        tables.vertices.iter().map(|&(vid, _)| vid),
                        owned_edges(),
                        |vid, required| Ok(tables.matches(vid, required, scope)),
                        |vid, key| Ok(tables.property(vid, key, scope)),
                        elements,
                        remaining,
                        checkpoint,
                    )
                } else {
                    let last = std::cell::Cell::new(None);
                    query.execute_governed_with_element_reads(
                        tables.records,
                        tables.scan(&last),
                        owned_edges(),
                        |vid, required| Ok(tables.matches_after(&last, vid, required, scope)),
                        |vid, key| Ok(tables.property_after(&last, vid, key, scope)),
                        elements,
                        remaining,
                        checkpoint,
                    )
                }
            }
        };
        if let Some(error) = element_failure.borrow_mut().take() {
            return Err(GqlQueryError::Interrupted(error));
        }
        usage.finish(policy, result)
    })
}

impl<V: Vfs + Clone> Database<V> {
    /// Execute a complete native aggregate on the capability-visible graph.
    /// Plain, computed and relational definitions retain all source expressions,
    /// grouping, argument DISTINCT, HAVING, hidden outputs, ordering and pages.
    /// Labels, properties and every transit vertex are scoped BEFORE matching
    /// and aggregation. No raw source is substituted for a complete row pipeline.
    ///
    /// One current permit covers all graph inputs, source/aggregate work and
    /// final delivery. Only selected group rows spend signed delivery rows.
    /// Returned counts, integer sums, fractions, paths and lists are unchanged
    /// native values; masked properties are absent/NULL, not post-filtered data.
    ///
    /// Like execute_graph_pattern_authorized, this requires host-owned issuer,
    /// branch mapping and clock. It does not secure privileged Database APIs or
    /// establish physical side-channel isolation. Plain uncaptured definitions
    /// feed the native binding visitor without a projected input bag. Computed,
    /// relational and captured inputs retain their existing materialized path.
    /// Filterless counts fold admitted rows without a statement edge table;
    /// edge counts retain only the visible vertices needed to admit endpoints.
    /// Other source tables and aggregate state still reside in memory.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_graph_aggregate_authorized(
        &self,
        cx: &QueryCx,
        authority: &Authority,
        token: &CapabilityToken,
        branch: &str,
        query: &PreparedGraphAggregate,
        policy: GqlQueryPolicy,
        clock: impl FnMut() -> u64,
    ) -> Result<Vec<GraphAggregateRow>, QueryError> {
        authorized(
            self,
            cx,
            authority,
            token,
            branch,
            None,
            clock,
            |snapshot, at, scope, execution| {
                graph_at(snapshot, at, query, scope, execution, policy)
            },
        )
    }

    /// Apply current authorization to this aggregate at one exact historical
    /// cut. Authentication precedes the frontier check. Resolve historical
    /// winners before scoping, never revive an earlier permitted version, and
    /// recheck credential validity even for empty input or an empty group page.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_graph_aggregate_authorized_at(
        &self,
        cx: &QueryCx,
        authority: &Authority,
        token: &CapabilityToken,
        branch: &str,
        query: &PreparedGraphAggregate,
        as_of: CommitSeq,
        policy: GqlQueryPolicy,
        clock: impl FnMut() -> u64,
    ) -> Result<Vec<GraphAggregateRow>, QueryError> {
        authorized(
            self,
            cx,
            authority,
            token,
            branch,
            Some(as_of),
            clock,
            |snapshot, at, scope, execution| {
                graph_at(snapshot, at, query, scope, execution, policy)
            },
        )
    }
}

#[cfg(test)]
#[path = "graph/visitor_tests.rs"]
mod visitor_tests;
