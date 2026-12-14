//! Registered analytics over the cold session's capability-induced graph.
//! The default capability-induced projection is bounded DECODED_CACHE.
//! An explicit host profile can select compressed cursors only after proving
//! complete incidence and field visibility. Both paths retain the same live
//! permit, fixed publication, source admission and final external row owner.

use super::super::super::ordered::procedure as shared;
use super::*;
use crate::GqlError;
use crate::gql_exec::{AdmissionUsage, source::SourceEvent};
use crate::query::ProcedureRows;
use crate::query::authorized::analytics;
use crate::query::prism::{push_staged, source_admit};
use fgdb_delta_types::LabelId;
use fgdb_gql::algebra::{GRAPH_VALUE_PAYLOAD_UNIT_BYTES, GraphValue};
use fgdb_gql::spill_set::SpillSetProcedurePlan;
use fgdb_gql::{GqlBudgetDimension, GqlExecutionBudget, GqlQueryExecution};
use fgdb_prism::{
    FnxReadError, FnxReadOptions, FnxSourceLimits, FnxValue, ParallelEdgePolicy,
    ProjectionBuildError, ProjectionEdge, ProjectionError, SelfLoopPolicy, SnapshotBinding,
    SnapshotGraphView, SortedVertexLookup,
};
use fgdb_strata::store::BufferedScanError;
use fgdb_strata::tiered::edge_scan::BufferedEdgeTopologyEndpoints;

type InputError = FnxReadError<crate::ReadError, QueryError>;

#[path = "procedure/sealed.rs"]
mod sealed;

enum Projected {
    Decoded(SnapshotGraphView),
    Sealed(fgdb_prism::SealedGraphView, fgdb_prism::FnxMemoryLimits),
}

pub(super) fn admit(source: &SpillSetProcedurePlan) -> bool {
    // The cold host's argument evaluator owns the same complete Elements
    // reader as relational projections: property maps, keys, labels and edge
    // topology stay at this session's cut and capability. Its argument charge
    // and record usage remain live through graph projection and kernel opening.
    // Only inspect the registered call here; reached arguments (including lazy
    // metadata children) execute once per invocation in execute below.
    shared::admit(source)
}

fn input_error(error: InputError) -> NativeSpoolError {
    shared::procedure_error(crate::query::procedure_failure(error))
}

fn read_error(error: BufferedReadError) -> NativeSpoolError {
    NativeSpoolError::BufferedRead(Box::new(error))
}

fn scan_error(error: BufferedScanError<NativeSpoolError>) -> NativeSpoolError {
    match error {
        BufferedScanError::Read(error) => read_error(error),
        BufferedScanError::Control(error) => error,
    }
}

/// Visible source admission follows the resident analytics order: per-label
/// work, one signed node, then the record and its staging scratch event. Raw
/// history is polled separately and cannot spend a signed visible allowance.
struct SourceMeter<'a, 'q, C> {
    execution: &'a Shared<'q, C>,
    usage: &'a mut AdmissionUsage,
    policy: GqlQueryPolicy,
    limits: FnxSourceLimits,
    work: u64,
    scratch: u64,
}

impl<C: FnMut() -> u64> SourceMeter<'_, '_, C> {
    fn work(&mut self) -> Result<()> {
        self.execution
            .borrow_mut()
            .checkpoint()
            .map_err(authorized)?;
        self.usage
            .observe::<GqlError, QueryError>(self.policy, SourceEvent::Work)
            .map_err(shared::procedure_error)?;
        self.work = self
            .work
            .checked_add(1)
            .ok_or_else(|| input_error(InputError::SizeOverflow))?;
        source_admit(
            "work units",
            u128::from(self.work),
            u128::from(self.limits.max_work_units),
        )
        .map_err(input_error)
    }

    fn record(&mut self) -> Result<()> {
        self.usage
            .observe::<GqlError, QueryError>(self.policy, SourceEvent::SnapshotRecord)
            .map_err(shared::procedure_error)?;
        self.usage
            .observe::<GqlError, QueryError>(self.policy, SourceEvent::ScratchEntry)
            .map_err(shared::procedure_error)?;
        self.scratch = self
            .scratch
            .checked_add(1)
            .ok_or_else(|| input_error(InputError::SizeOverflow))?;
        source_admit(
            "scratch entries",
            u128::from(self.scratch),
            u128::from(self.limits.max_scratch_entries),
        )
        .map_err(input_error)
    }

    // Builder checkpoints are caller/signed work, outside the source visitor's
    // work ceiling, exactly as in the resident projection builder.
    fn builder_checkpoint(&mut self) -> Result<()> {
        self.execution
            .borrow_mut()
            .checkpoint()
            .map_err(authorized)?;
        self.usage
            .observe::<GqlError, QueryError>(self.policy, SourceEvent::Work)
            .map_err(shared::procedure_error)
    }
}

async fn select_vertices<V: Vfs + Clone, C: FnMut() -> u64 + Send>(
    view: &mut BufferedReadView<V>,
    cx: &QueryCx,
    at: CommitSeq,
    options: FnxReadOptions,
    scope: &PlannerPredicates,
    meter: &mut SourceMeter<'_, '_, C>,
    staged_bytes: &mut usize,
) -> Result<Vec<VId>> {
    let execution = meter.execution;
    let mut vertices = Vec::new();
    {
        let mut scan = view
            .partition_mut()
            .vertex_scan(cx, at)
            .map_err(read_error)?;
        loop {
            let mut admit = |_: VId, original: &[LabelId]| {
                execution.borrow_mut().poll_fresh().map_err(authorized)?;
                if !scope.allows_vertex(original) {
                    return Ok(false);
                }
                meter.work()?;
                for &label in original {
                    if scope.allows_label(label) {
                        meter.work()?;
                    }
                }
                execution.borrow_mut().node().map_err(authorized)?;
                meter.record()?;
                Ok(!options
                    .selection
                    .vertex_labels
                    .members()
                    .is_some_and(|labels| {
                        !labels.iter().any(|label| {
                            scope.allows_label(*label) && original.binary_search(label).is_ok()
                        })
                    }))
            };
            let mut observe = |_| execution.borrow_mut().poll_fresh().map_err(authorized);
            let Some(candidate) = scan
                .next_admitted_properties_candidate_with(
                    cx,
                    PropertySelection::EMPTY,
                    &mut admit,
                    &mut observe,
                )
                .await
                .map_err(scan_error)?
            else {
                break;
            };
            if candidate.row.is_none() {
                continue;
            }
            push_staged(
                &mut vertices,
                candidate.vid,
                "vertices",
                options.projection_limits.max_vertices,
                staged_bytes,
                options.source_limits.max_staging_bytes,
            )
            .map_err(input_error)?;
        }
    }
    Ok(vertices)
}

#[allow(clippy::too_many_arguments)]
async fn project<V: Vfs + Clone, C: FnMut() -> u64 + Send>(
    view: &mut BufferedReadView<V>,
    cx: &QueryCx,
    at: CommitSeq,
    options: FnxReadOptions,
    scope: &PlannerPredicates,
    execution: &Shared<'_, C>,
    usage: &mut AdmissionUsage,
    policy: GqlQueryPolicy,
) -> Result<SnapshotGraphView> {
    execution.borrow_mut().poll_fresh().map_err(authorized)?;
    let binding = SnapshotBinding {
        root: view.partition_root().0,
        as_of: at,
    };
    let mut meter = SourceMeter {
        execution,
        usage,
        policy,
        limits: options.source_limits,
        work: 0,
        scratch: 0,
    };
    let mut staged_bytes = 0;
    let vertices =
        select_vertices(view, cx, at, options, scope, &mut meter, &mut staged_bytes).await?;
    let selected = SortedVertexLookup::from_sorted(&vertices);
    let mut edges = Vec::new();
    let property = options
        .selection
        .weight
        .property_key()
        .filter(|&key| scope.allows_property(key))
        .filter(|_| options.projection.parallel_edges != ParallelEdgePolicy::CollapseUnit);
    let keys = property.map_or(PropertySelection::EMPTY, PropertySelection::one);
    {
        let mut scan = match options.selection.relations.single() {
            Some(relation) => view.partition_mut().edge_scan_relation(cx, at, relation),
            None => view.partition_mut().edge_scan(cx, at),
        }
        .map_err(read_error)?;
        loop {
            let mut admit = |row: &BufferedEdgeTopologyEndpoints| {
                execution.borrow_mut().poll_fresh().map_err(authorized)?;
                let entry = row.edge().entry();
                // The first pass admitted each selected identity at this exact
                // cut. Endpoint rereads grant no second signed node credit or
                // charge; membership is proved before every weight decode.
                if !scope.allows_relation(entry.relation)
                    || !options.selection.relations.contains(entry.relation)
                    || !selected.contains(entry.src)
                    || !selected.contains(entry.dst)
                {
                    return Ok(false);
                }
                meter.work()?;
                meter.record()?;
                if entry.src == entry.dst {
                    match options.projection.self_loops {
                        SelfLoopPolicy::Drop => return Ok(false),
                        SelfLoopPolicy::Reject => {
                            return Err(input_error(InputError::Projection(
                                ProjectionError::SelfLoop(entry.eid),
                            )));
                        }
                        SelfLoopPolicy::Keep => {}
                    }
                }
                Ok(true)
            };
            let mut observe = |_| execution.borrow_mut().poll_fresh().map_err(authorized);
            let Some(candidate) = scan
                .next_admitted_properties_with_endpoints(
                    cx,
                    options.selection.relations.single(),
                    keys,
                    &mut admit,
                    &mut observe,
                )
                .await
                .map_err(scan_error)?
            else {
                break;
            };
            let Some(row) = candidate.row else {
                continue;
            };
            let edge = row.edge();
            let entry = edge.entry();
            let weight = if options.projection.parallel_edges == ParallelEdgePolicy::CollapseUnit {
                1.0
            } else {
                options
                    .selection
                    .weight
                    .resolve(property.and_then(|key| edge.value(key)))
                    .map_err(|reason| {
                        input_error(InputError::Weight {
                            edge: entry.eid,
                            reason,
                        })
                    })?
            };
            push_staged(
                &mut edges,
                ProjectionEdge {
                    eid: entry.eid,
                    source: entry.src,
                    target: entry.dst,
                    weight,
                },
                "input edges",
                options.projection_limits.max_input_edges,
                &mut staged_bytes,
                options.source_limits.max_staging_bytes,
            )
            .map_err(input_error)?;
        }
    }
    execution.borrow_mut().poll_fresh().map_err(authorized)?;
    SnapshotGraphView::build_owned_with_checkpoint(
        binding,
        vertices,
        edges,
        options.projection,
        options.projection_limits,
        || meter.builder_checkpoint(),
    )
    .map_err(|error| match error {
        ProjectionBuildError::Cancelled(error) => error,
        ProjectionBuildError::Projection(error) => input_error(InputError::Projection(error)),
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn execute<'q, V, C, F>(
    host: &mut Host<'q, V, C>,
    source: &SpillSetProcedurePlan,
    frame: Option<&GraphValueRow>,
    snapshot: CommitSeq,
    cx: &QueryCx,
    policy: GqlQueryPolicy,
    destination: &mut SpillFile<F>,
    limits: ExternalOrderLimits,
) -> Result<(NativeResultSpool, u64)>
where
    V: Vfs + Clone,
    C: FnMut() -> u64 + Send,
    F: AsyncRead + AsyncWrite + AsyncSeek + Unpin + Send,
{
    let pool = destination.memory_pool().clone();
    let execution = host.execution.clone();
    let mut usage = AdmissionUsage::default();
    let mut argument_charge = shared::reserve_values::<GraphValue>(
        &pool,
        cx,
        source.argument_count(),
        size_of::<Vec<GraphValue>>(),
    )?;
    let mut control = |event| {
        let event = match event {
            GlaExecutionEvent::Work => SourceEvent::Work,
            GlaExecutionEvent::ScratchEntry => SourceEvent::ScratchEntry,
            GlaExecutionEvent::ResultRow => return Err(NativeSpoolError::IncompleteCursor),
        };
        execution.borrow_mut().checkpoint().map_err(authorized)?;
        usage
            .observe::<GqlError, QueryError>(policy, event)
            .map_err(shared::procedure_error)?;
        if event == SourceEvent::ScratchEntry {
            argument_charge
                .grow(
                    cx,
                    8 * size_of::<GraphValue>().max(GRAPH_VALUE_PAYLOAD_UNIT_BYTES),
                )
                .map_err(SpillError::Memory)?;
        }
        Ok(())
    };
    let (arguments, argument_records) = if source.arguments_may_read_elements() {
        let mut checkout = elements::Checkout::new(host.returned.clone())?;
        let mut elements = elements::Elements::new(
            checkout.view(),
            host.points.take(),
            host.cx,
            snapshot,
            execution.clone(),
            policy.rows,
            0,
        )?;
        let arguments = source
            .evaluate_arguments_with_async_elements(frame, &mut control, &mut elements, &|bytes| {
                pool.reserve(cx, bytes)
                    .map_err(|error| NativeSpoolError::Spill(SpillError::Memory(error)))
            })
            .await
            .map_err(shared::argument_error)?;
        let (state, records) = elements.into_state();
        host.points = Some(state);
        (arguments, records)
    } else {
        (
            source
                .evaluate_arguments(frame, &mut control)
                .map_err(shared::argument_error)?,
            0,
        )
    };
    if !usage.absorbs(policy, argument_records, 0, 0) {
        return Err(NativeSpoolError::IncompleteCursor);
    }
    usage.absorb(argument_records, 0, 0);
    let mut remaining = usage.remaining(policy);
    if let Some(records) = policy.rows.max_snapshot_records() {
        remaining.rows = GqlExecutionBudget::new(
            records
                .checked_sub(argument_records)
                .ok_or(NativeSpoolError::IncompleteCursor)?,
            policy.rows.max_result_rows().unwrap_or(u64::MAX),
        );
    }
    let spec =
        crate::query::bind_procedure(source.call(), &arguments).map_err(shared::procedure_error)?;
    let options = crate::query::procedure_options(&spec, snapshot, remaining);
    analytics::preflight(&spec, options.projection.directedness).map_err(input_error)?;
    let scope = execution.borrow().permit.predicates().clone();
    let charge = shared::reserve_values::<FnxValue>(
        &pool,
        cx,
        source.columns().len(),
        size_of::<ProcedureRows>(),
    )?;
    let graph = {
        let mut checkout = elements::Checkout::new(host.returned.clone())?;
        if let Some(limits) = checkout
            .sealed_analytics()
            .filter(|_| sealed::eligible(&scope, &spec, options))
        {
            let graph = cx
                .with_restriction_async(sealed::project(
                    checkout.view(),
                    cx,
                    snapshot,
                    &spec,
                    options,
                    &scope,
                    &execution,
                    &mut usage,
                    policy,
                    limits,
                ))
                .await?;
            Projected::Sealed(graph, limits.memory)
        } else {
            Projected::Decoded(
                cx.with_restriction_async(project(
                    checkout.view(),
                    cx,
                    snapshot,
                    options,
                    &scope,
                    &execution,
                    &mut usage,
                    policy,
                ))
                .await?,
            )
        }
    };
    let (cursor, rows, evaluator) = cx.with_restriction(|| {
        execution.with_local(|local| {
            let observer = analytics::UsageObserver {
                usage: &mut usage,
                policy,
            };
            let cursor = match &graph {
                Projected::Decoded(graph) => analytics::execute_projected_rows(
                    graph, &spec, options, &scope, local, observer,
                ),
                Projected::Sealed(graph, memory) => analytics::execute_sealed_projected_rows(
                    graph, &spec, options, *memory, local, observer,
                ),
            }
            .map_err(input_error)?;
            let count = u64::try_from(cursor.remaining()).map_err(|_| SpillError::SizeOverflow)?;
            policy
                .rows
                .check(GqlBudgetDimension::ResultRows, count)
                .map_err(|error| shared::procedure_error(GqlQueryError::Rows(error)))?;
            let pulls = cursor.certificate().vertices.max(cursor.remaining());
            let cursor = ProcedureRows::new(cursor).map_err(shared::procedure_error)?;
            analytics::reserve_cursor_pull(
                pulls,
                local,
                analytics::UsageObserver {
                    usage: &mut usage,
                    policy,
                },
            )
            .map_err(input_error)?;
            let stats = usage
                .finish::<GqlError, QueryError, ()>(
                    policy,
                    Ok(GqlQueryExecution::<()> {
                        rows: GqlExecutionStats {
                            snapshot_records: usage.snapshot_records(),
                            result_rows: count,
                        },
                        evaluator: GlaExecutionStats::default(),
                        value: Vec::new(),
                    }),
                )
                .map_err(shared::procedure_error)?;
            Ok::<_, NativeSpoolError>((cursor, stats.rows, stats.evaluator))
        })
    })?;
    drop(graph);
    drop(arguments);
    drop(argument_charge);
    shared::spool_completed(
        source,
        cursor,
        rows,
        evaluator,
        snapshot,
        cx,
        execution,
        charge,
        destination,
        limits,
    )
    .await
}
