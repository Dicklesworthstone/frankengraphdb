//! Database-owned maintained standing queries and durable subscriptions.
//!
//! Native GQL, recursive topology and analytics share one owner registry,
//! commit hook, admission meter, failure fence and explicit rebuild lifecycle.
//! Direct `register_standing*` registrations are session-local; crash-safe
//! durable standing-query subscriptions with BLAKE3-authenticated dual-slot
//! checkpoints and fail-closed resume live in [`durable`].

mod aggregate;
mod capability;
mod closure;
mod components;
mod constant;
pub mod durable;
pub use durable::{
    ContinuityRefusalReason, DurableAckReceipt, DurableBackpressureStatus, DurableResumeToken,
    DurableRetentionPolicy, DurableSubscription, DurableSubscriptionConfig,
    DurableSubscriptionError, ReplacementBaselineRequired,
};
mod filter;
mod group;
mod joins;
mod kcore;
mod native;
pub use native::{
    NativeSubscription, NativeSubscriptionSetup, StandingNativeCursor, StandingNativeDeltaCursor,
    SubscribeError, SubscriptionBatch, SubscriptionError, SubscriptionReceipt,
};
mod output;
mod projection;
mod recursive;
mod reduction;
mod replay;
pub use replay::{StandingReplayBatch, StandingReplayWindow};
mod sets;
mod shortest_paths;
mod triangle_counts;
mod triangles;
mod window;
// Reuse the concurrently introduced row-output file as one registry sink.
#[path = "standing_query/output/values.rs"]
mod row;
mod sink;

#[cfg(test)]
#[path = "standing_query/typed_group_tests.rs"]
mod typed_group_tests;

use crate::{Database, ReadError};
use asupersync::fs::Vfs;
use fgdb_delta_types::zset::committed::CommittedSchemaCompatibility;
use fgdb_delta_types::{LogicalDeltaBatch, RelationId, ZSet, ZSetError, ZSetEvent};
use fgdb_gql::algebra::{GraphValueRow, PreparedGraphPattern};
use fgdb_gql::{GqlQueryPolicy, GraphAggregateRow, PreparedGraphAggregate};
use fgdb_types::{CommitCx, CommitSeq, QueryCx, VId};
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct StandingQueryHandle {
    owner: Arc<()>,
    index: usize,
    // Presentation only. The bound definition and all maintenance state still
    // have their sole owner in the ordinary registry entry.
    native: Option<Arc<native::Layout>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StandingQueryStats {
    pub delta_rows: u64,
    /// Component/core-number views report vertices in the rederived region.
    /// Distance views report invalidated, rediscovered or improved vertices.
    pub affected_vertices: u64,
    /// Distinct retained/new edge identities examined for a one-hop tick.
    /// Parallel edges count separately; a self-loop counts once.
    /// Recursive/triangle views report work/scratch and delta_rows only;
    /// their affected_vertices/affected_edges counters remain zero.
    ///
    /// A relational circuit node (set, join, projection, filter, reduction,
    /// window, group, replay) reads no graph. Both affected counters are then
    /// the sum over its distinct graph sources that maintained the same tick,
    /// each counted once however many paths reach it.
    pub affected_edges: u64,
    pub work_units: u64,
    pub scratch_entries: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StandingQueryFailure {
    WorkBudget,
    ScratchBudget,
    SnapshotBudget,
    ResultBudget,
    Interrupted,
    Arithmetic,
    NonIntegerSum,
    NonIntegerHaving,
    /// A numeric aggregate saw a noninteger, nonnull completed input cell.
    NonIntegerAggregate {
        column: usize,
    },
    /// An input view did not publish the same complete successor. Never
    /// interpret an unavailable input or a new baseline as an empty delta.
    DependencyUnavailable,
    /// The required source is absent from an analytic's selected, authorized
    /// vertex population. Matches one-shot Prism's unknown-source failure;
    /// never substitute an empty result or disclose a hidden source identity.
    UnknownAnalyticSource,
    /// Computed input column and value-independent scalar failure. A source
    /// binding identity or payload is never included in the diagnostic.
    InputExpression {
        column: usize,
        error: fgdb_gql::GraphIntegerError,
    },
    /// Post-HAVING output expression failure; no partial result is published.
    OutputExpression {
        column: usize,
        error: fgdb_gql::GraphIntegerError,
    },
    /// A WHERE scalar raised a data exception (division by zero, overflow).
    /// A one-shot read of the same definition raises it too, so maintenance
    /// never filters the binding instead.
    PredicateExpression(fgdb_gql::GraphIntegerError),
    InvalidDelta,
}

impl From<fgdb_gql::GraphIntegerError> for StandingQueryFailure {
    fn from(error: fgdb_gql::GraphIntegerError) -> Self {
        Self::PredicateExpression(error)
    }
}

#[derive(Debug)]
pub enum StandingQueryError {
    ForeignHandle,
    UnknownHandle,
    Unsupported,
    SetSchema(fgdb_gql::GraphSetBuildError),
    JoinSchema(fgdb_gql::row_join::RowJoinBuildError),
    /// A checked join definition belongs to a different complete input schema.
    JoinInputSchema {
        side: usize,
    },
    ProjectionSchema(fgdb_gql::row_projection::RowProjectionBuildError),
    FilterSchema(fgdb_gql::row_filter::RowFilterBuildError),
    ReductionSchema(fgdb_gql::row_aggregate::RowAggregateBuildError),
    WindowSchema(fgdb_gql::row_window::RowWindowBuildError),
    GroupSchema(fgdb_gql::row_aggregate::definition::operator::GroupBuildError),
    NativePrepare(Box<crate::QueryError>),
    NativeClassUnsupported {
        facade: crate::NativeReadClass,
    },
    /// Reading a healthy maintained result exceeded the caller's delivery
    /// allowance. This does not fence the maintained view or change its policy.
    Delivery(StandingQueryFailure),
    /// There is no retained one-tick change from this consumer frontier.
    /// The view may be healthy: a gap or rebuild requires a fresh baseline.
    DeltaUnavailable {
        from: CommitSeq,
        frontier: CommitSeq,
    },
    /// Only the latest accepted tick is retained. The requested previous
    /// frontier is not its predecessor; take a new snapshot instead of
    /// integrating a partial history. This never fences the maintained view.
    DeltaGap {
        after: CommitSeq,
        frontier: CommitSeq,
    },
    /// The requested cut is outside a bounded replay sink's complete history.
    /// No suffix is delivered as though it were the missing prefix.
    ReplayGap {
        after: CommitSeq,
        retained_after: CommitSeq,
        frontier: CommitSeq,
    },
    InvalidReplayLimits,
    Unavailable {
        frontier: CommitSeq,
        reason: StandingQueryFailure,
    },
    Read(ReadError),
    Interrupted(Box<asupersync::error::Error>),
    Maintenance(StandingQueryFailure),
}
impl core::fmt::Display for StandingQueryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ForeignHandle => f.write_str("standing query belongs to another opened database"),
            Self::UnknownHandle => f.write_str("unknown standing query"),
            Self::Unsupported => {
                f.write_str("standing query kind or definition is unsupported by this operation")
            }
            Self::SetSchema(error) => error.fmt(f),
            Self::JoinSchema(error) => error.fmt(f),
            Self::JoinInputSchema { side } => {
                write!(
                    f,
                    "standing join input {side} does not match its bound schema"
                )
            }
            Self::ProjectionSchema(error) => error.fmt(f),
            Self::FilterSchema(error) => error.fmt(f),
            Self::ReductionSchema(error) => error.fmt(f),
            Self::WindowSchema(error) => error.fmt(f),
            Self::GroupSchema(error) => error.fmt(f),
            Self::NativePrepare(error) => error.fmt(f),
            Self::NativeClassUnsupported { facade } => {
                write!(
                    f,
                    "native {facade:?} has no supported standing-query registration"
                )
            }
            Self::Delivery(reason) => write!(f, "standing result delivery refused: {reason:?}"),
            Self::DeltaUnavailable { from, frontier } => write!(
                f,
                "standing delta from {from:?} to {frontier:?} is unavailable; refresh the baseline"
            ),
            Self::DeltaGap { after, frontier } => write!(
                f,
                "standing delta after {after:?} cannot reach {frontier:?} in one retained tick"
            ),
            Self::ReplayGap {
                after,
                retained_after,
                frontier,
            } => write!(
                f,
                "replay cut {after:?} is outside retained cuts {retained_after:?}..={frontier:?}"
            ),
            Self::InvalidReplayLimits => {
                f.write_str("replay requires nonzero tick and payload limits")
            }
            Self::Unavailable { frontier, reason } => write!(
                f,
                "standing query unavailable after {frontier:?}: {reason:?}"
            ),
            Self::Read(error) => error.fmt(f),
            Self::Interrupted(error) => error.fmt(f),
            Self::Maintenance(reason) => {
                write!(f, "standing query initialization refused: {reason:?}")
            }
        }
    }
}
impl core::error::Error for StandingQueryError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::NativePrepare(error) => Some(error.as_ref()),
            Self::SetSchema(error) => Some(error),
            Self::ProjectionSchema(error) => Some(error),
            Self::FilterSchema(error) => Some(error),
            Self::ReductionSchema(error) => Some(error),
            Self::WindowSchema(error) => Some(error),
            Self::GroupSchema(error) => Some(error),
            Self::JoinSchema(error) => Some(error),
            Self::Read(error) => Some(error),
            Self::Interrupted(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

/// Borrowed rows from one healthy, current maintained result. Existing GQL
/// callers retain GraphAggregateRow as the default. Recursive topology views
/// carry native (VId, VId) pairs; identities are never narrowed to scalars.
#[derive(Debug)]
pub struct StandingQueryView<'a, Row: Ord = GraphAggregateRow> {
    rows: &'a ZSet<Row>,
    ordered: Option<&'a [Arc<Row>]>,
    frontier: CommitSeq,
    stats: &'a StandingQueryStats,
}
impl<Row: Ord> StandingQueryView<'_, Row> {
    pub fn frontier(&self) -> CommitSeq {
        self.frontier
    }
    /// The final selected result bag, including the output window when present.
    /// ALL collisions have positive multiplicities; DISTINCT has weight one
    /// per selected class. Z-set key order is NOT the query's ORDER BY.
    pub fn rows(&self) -> &ZSet<Row> {
        self.rows
    }
    /// Query-order occurrences for ordinary row queries, and for aggregate
    /// definitions with ORDER BY, OFFSET or LIMIT.
    /// Includes duplicate ALL occurrences. Some(empty) is a valid empty page;
    /// None means this view has no ranked result stage (including reachability).
    /// Iteration borrows the same published generation as rows() and frontier().
    pub fn ordered_rows(
        &self,
    ) -> Option<impl DoubleEndedIterator<Item = &Row> + ExactSizeIterator + '_> {
        self.ordered.map(|rows| rows.iter().map(Arc::as_ref))
    }
    pub fn last_maintenance(&self) -> &StandingQueryStats {
        self.stats
    }
}

pub(crate) enum StandingQuery {
    /// An explicitly released PRIVATE registration slot. No handle escaped
    /// its owner. Keep later indices stable; release trims a vacant suffix.
    Released,
    /// Pre-expansion capability quotient (`Pi_C`) governing a contiguous slice
    /// of private downstream circuit nodes (`FG-INV-20`).
    CapabilityScope(Box<capability::State>),
    Aggregate(Box<aggregate::StandingQuery>),
    /// The same complete-group producer with a prepared downstream result stage.
    ProjectedAggregate {
        source: Box<aggregate::StandingQuery>,
        output: Box<output::State>,
    },
    /// Complete projected tuples with their counts, not user-visible aggregates.
    Rows {
        source: Box<aggregate::StandingQuery>,
        output: Box<row::State>,
    },
    Reachability(Box<recursive::State>),
    /// Recursive endpoint closure of a complete maintained row relation.
    Closure(Box<closure::State>),
    Triangles(Box<triangles::State>),
    TriangleCounts(Box<triangle_counts::State>),
    Components(Box<components::State>),
    CoreNumbers(Box<kcore::State>),
    ShortestPaths(Box<shortest_paths::State>),
    /// Dependencies name only earlier registry entries, so the append order
    /// is a topological order without a second scheduler or recursive walk.
    Set(Box<sets::State>),
    Join(Box<joins::State>),
    Projection(Box<projection::State>),
    Filter(Box<filter::State>),
    Reduction(Box<reduction::State>),
    Window(Box<window::State>),
    /// Complete selected row input, then native groups and the shared output sink.
    Group(Box<group::State>),
    /// An immutable source-free relation, evaluated once at registration/rebuild.
    Constant(Box<constant::State>),
    /// Derived final-output delivery history, not another result evaluator.
    Replay(Box<replay::State>),
}

impl StandingQuery {
    /// The earlier registry entries a relational node reads. Graph engines
    /// read the commit delta itself and return None.
    fn relational_inputs(&self) -> Option<Vec<usize>> {
        match self {
            Self::Set(query) => Some(query.inputs.to_vec()),
            Self::Join(query) => Some(query.inputs.to_vec()),
            Self::Projection(query) => Some(vec![query.input]),
            Self::Filter(query) => Some(vec![query.input]),
            Self::Reduction(query) => Some(vec![query.input]),
            Self::Window(query) => Some(vec![query.input]),
            Self::Group(query) => Some(vec![query.input]),
            Self::Replay(query) => Some(vec![query.source.index]),
            _ => None,
        }
    }

    fn maintained(&self) -> Option<(CommitSeq, &StandingQueryStats)> {
        Some(match self {
            Self::Released => return None,
            Self::CapabilityScope(scope) => (scope.visible_frontier, &scope.stats),
            Self::Aggregate(query)
            | Self::ProjectedAggregate { source: query, .. }
            | Self::Rows { source: query, .. } => (query.frontier, &query.stats),
            Self::Reachability(query) => (query.frontier, &query.stats),
            Self::Closure(query) => (query.frontier, &query.stats),
            Self::Triangles(query) => (query.frontier, &query.stats),
            Self::TriangleCounts(query) => (query.frontier, &query.stats),
            Self::Components(query) => (query.frontier, &query.stats),
            Self::CoreNumbers(query) => (query.frontier, &query.stats),
            Self::ShortestPaths(query) => (query.frontier, &query.stats),
            Self::Set(query) => (query.frontier, &query.stats),
            Self::Join(query) => (query.frontier, &query.stats),
            Self::Projection(query) => (query.frontier, &query.stats),
            Self::Filter(query) => (query.frontier, &query.stats),
            Self::Reduction(query) => (query.frontier, &query.stats),
            Self::Window(query) => (query.frontier, &query.stats),
            Self::Group(query) => (query.frontier, &query.stats),
            Self::Constant(query) => (query.frontier, &query.stats),
            Self::Replay(query) => (query.frontier, &query.stats),
        })
    }

    fn status(&self) -> (GqlQueryPolicy, CommitSeq, Option<StandingQueryFailure>) {
        match self {
            Self::Released => (
                GqlQueryPolicy::new(0, 0, 0, 0),
                CommitSeq::ORIGIN,
                Some(StandingQueryFailure::DependencyUnavailable),
            ),
            Self::CapabilityScope(scope) => (scope.policy, scope.visible_frontier, scope.failure),
            Self::Aggregate(query)
            | Self::ProjectedAggregate { source: query, .. }
            | Self::Rows { source: query, .. } => (query.policy, query.frontier, query.failure),
            Self::Reachability(query) => (query.policy, query.frontier, query.failure),
            Self::Closure(query) => (query.policy, query.frontier, query.failure),
            Self::Triangles(query) => (query.policy, query.frontier, query.failure),
            Self::TriangleCounts(query) => (query.policy, query.frontier, query.failure),
            Self::Components(query) => (query.policy, query.frontier, query.failure),
            Self::CoreNumbers(query) => (query.policy, query.frontier, query.failure),
            Self::ShortestPaths(query) => (query.policy, query.frontier, query.failure),
            Self::Set(query) => (query.policy, query.frontier, query.failure),
            Self::Join(query) => (query.policy, query.frontier, query.failure),
            Self::Projection(query) => (query.policy, query.frontier, query.failure),
            Self::Filter(query) => (query.policy, query.frontier, query.failure),
            Self::Reduction(query) => (query.policy, query.frontier, query.failure),
            Self::Window(query) => (query.policy, query.frontier, query.failure),
            Self::Group(query) => (query.policy, query.frontier, query.failure),
            Self::Constant(query) => (query.policy, query.frontier, query.failure),
            Self::Replay(query) => (query.policy, query.frontier, query.failure),
        }
    }

    fn record(
        &mut self,
        at: CommitSeq,
        result: Result<(), StandingQueryFailure>,
        stats: StandingQueryStats,
    ) {
        let (frontier, failure, observed) = match self {
            Self::Released => return,
            Self::CapabilityScope(scope) => (
                &mut scope.physical_frontier,
                &mut scope.failure,
                &mut scope.stats,
            ),
            Self::Aggregate(query)
            | Self::ProjectedAggregate { source: query, .. }
            | Self::Rows { source: query, .. } => {
                (&mut query.frontier, &mut query.failure, &mut query.stats)
            }
            Self::Reachability(query) => {
                (&mut query.frontier, &mut query.failure, &mut query.stats)
            }
            Self::Closure(query) => (&mut query.frontier, &mut query.failure, &mut query.stats),
            Self::Triangles(query) => (&mut query.frontier, &mut query.failure, &mut query.stats),
            Self::TriangleCounts(query) => {
                (&mut query.frontier, &mut query.failure, &mut query.stats)
            }
            Self::Components(query) => (&mut query.frontier, &mut query.failure, &mut query.stats),
            Self::CoreNumbers(query) => (&mut query.frontier, &mut query.failure, &mut query.stats),
            Self::ShortestPaths(query) => {
                (&mut query.frontier, &mut query.failure, &mut query.stats)
            }
            Self::Set(query) => (&mut query.frontier, &mut query.failure, &mut query.stats),
            Self::Join(query) => (&mut query.frontier, &mut query.failure, &mut query.stats),
            Self::Projection(query) => (&mut query.frontier, &mut query.failure, &mut query.stats),
            Self::Filter(query) => (&mut query.frontier, &mut query.failure, &mut query.stats),
            Self::Reduction(query) => (&mut query.frontier, &mut query.failure, &mut query.stats),
            Self::Window(query) => (&mut query.frontier, &mut query.failure, &mut query.stats),
            Self::Group(query) => (&mut query.frontier, &mut query.failure, &mut query.stats),
            Self::Constant(query) => (&mut query.frontier, &mut query.failure, &mut query.stats),
            Self::Replay(query) => (&mut query.frontier, &mut query.failure, &mut query.stats),
        };
        match result {
            Ok(()) => *frontier = at,
            Err(reason) => *failure = Some(reason),
        }
        *observed = stats;
    }
}

struct Meter<'a> {
    policy: GqlQueryPolicy,
    stats: StandingQueryStats,
    checkpoint: &'a mut dyn FnMut() -> Result<(), StandingQueryFailure>,
}
impl Meter<'_> {
    fn charge(&mut self, event: ZSetEvent) -> Result<(), StandingQueryFailure> {
        (self.checkpoint)()?;
        let (counter, limit, error) = match event {
            ZSetEvent::Work => (
                &mut self.stats.work_units,
                self.policy.evaluator.max_work_units,
                StandingQueryFailure::WorkBudget,
            ),
            ZSetEvent::ScratchEntry => (
                &mut self.stats.scratch_entries,
                self.policy.evaluator.max_scratch_entries,
                StandingQueryFailure::ScratchBudget,
            ),
        };
        *counter = counter.checked_add(1).ok_or(error)?;
        if *counter > limit {
            return Err(error);
        }
        Ok(())
    }
    fn units(&mut self, event: ZSetEvent, units: usize) -> Result<(), StandingQueryFailure> {
        for _ in 0..units {
            self.charge(event)?;
        }
        Ok(())
    }
}
fn zset_error(error: ZSetError<StandingQueryFailure>) -> StandingQueryFailure {
    match error {
        ZSetError::Control(error) | ZSetError::Callback(error) => error,
        _ => StandingQueryFailure::Arithmetic,
    }
}
impl<V: Vfs + Clone> Database<V> {
    /// Register a session-local native aggregate over the current snapshot.
    /// Source expressions, grouping and HAVING remain upstream of final key/
    /// aggregate projection, scalar output expressions, DISTINCT and ranking.
    /// ORDER BY uses exact cells, independent NULL placement and complete-key
    /// tiebreaks. OFFSET/LIMIT apply to final occurrences AFTER DISTINCT.
    ///
    /// Candidates outside a page remain available for deletion/refill. Result
    /// limits count selected occurrences; work/scratch govern initialization
    /// and maintenance of candidates, including output errors outside the page.
    /// A finite page walks its ranked prefix, not the graph. Large offsets cost
    /// that prefix; unbounded ranking materializes the complete ordered result.
    /// Use ordered_rows() for query order and rows() for its selected Z-set bag.
    ///
    /// Eligible numeric and collection definitions use the same complete-row
    /// circuit as native text registration, chosen from the definition before
    /// reading data. SUM/AVG retain exact mixed integer/binary64 support and
    /// retract back to integer/rational results when the last float disappears.
    /// COLLECT retains its separately proved occurrence order. Count/extremum-
    /// only definitions keep the direct source engine; no runtime error retries
    /// through a different engine or treats an unsupported source as empty.
    ///
    /// A relational or normalized definition owns the COMPLETE maintained input
    /// circuit, not only its first graph leaf. Its final row allowance applies
    /// to group outputs; each private node retains source/work/scratch limits.
    /// These are per-node logical budgets, not a combined byte-memory ceiling.
    /// Maintenance stats describe the selected result owner. standing_query_delta
    /// exposes its accepted final-output change; rebuild repairs the whole owned
    /// circuit, including a failed private source, without changing the handle.
    pub fn register_standing_query(
        &mut self,
        cx: &QueryCx,
        definition: PreparedGraphAggregate,
        policy: GqlQueryPolicy,
    ) -> Result<StandingQueryHandle, StandingQueryError> {
        cx.checkpoint().map_err(StandingQueryError::Interrupted)?;
        self.ensure_readable().map_err(StandingQueryError::Read)?;
        if definition.input_relation().is_some() {
            let definition = fgdb_gql::PreparedGraphSetAggregate::from_relation(definition)
                .ok_or(StandingQueryError::Unsupported)?;
            return self.register_standing_relation_aggregate(cx, &definition, policy);
        }
        if let Some(relation) = definition.incremental_group_relation() {
            // Reuse the ordinary all-or-nothing registry transaction. Keeping
            // its owned-circuit handle is essential for whole-circuit rebuild;
            // publishing just the group node would orphan its private sources.
            return self.register_standing_relation_aggregate(cx, &relation, policy);
        }
        let query = self.prepare_registered_aggregate(cx, definition, policy)?;
        Ok(self.store_standing_query(query))
    }

    fn prepare_registered_aggregate(
        &self,
        cx: &QueryCx,
        definition: PreparedGraphAggregate,
        policy: GqlQueryPolicy,
    ) -> Result<StandingQuery, StandingQueryError> {
        cx.checkpoint().map_err(StandingQueryError::Interrupted)?;
        if definition.has_incremental_output_transform() {
            let producer = definition
                .incremental_source_definition()
                .ok_or(StandingQueryError::Unsupported)?;
            let mut output = output::State::new(definition);
            let source =
                self.prepare_standing_query_with_output(cx, producer, policy, Some(&mut output))?;
            Ok(StandingQuery::ProjectedAggregate {
                source: Box::new(source),
                output: Box::new(output),
            })
        } else {
            let query = self.prepare_standing_query(cx, definition, policy)?;
            Ok(StandingQuery::Aggregate(Box::new(query)))
        }
    }

    /// Maintain an ordinary scalar/vertex MATCH result, without requiring the
    /// application to write an aggregate query. Reuses the existing vertex,
    /// fixed-hop and single correlated OPTIONAL/EXISTS/NOT EXISTS maintainers.
    /// ALL retains duplicate occurrences; DISTINCT remains present until the
    /// last supporting occurrence disappears. Original row ordering, NULL
    /// placement and OFFSET/LIMIT apply after this multiplicity decision.
    ///
    /// The counted source and selected bag/sequence publish atomically on each
    /// durable commit. Only initialization/rebuild scans the graph. Retained
    /// tuple counts let OFFSET skip duplicates arithmetically; finite pages
    /// visit their tuple prefix plus changed tuples, then expand selected rows.
    /// Result quotas count selected occurrences, not private support. Work and
    /// scratch are cumulative across source and output, not byte-memory limits.
    ///
    /// The current carrier supports up to 64 scalar/vertex columns and checked
    /// u64 multiplicities per tuple. Unsupported source operators, hidden output
    /// carriers, paths/collections and overflow refuse explicitly. Registration
    /// remains session-local; this is not a durable subscription or delivery API.
    pub fn register_standing_rows(
        &mut self,
        cx: &QueryCx,
        definition: PreparedGraphPattern<GraphValueRow>,
        policy: GqlQueryPolicy,
    ) -> Result<StandingQueryHandle, StandingQueryError> {
        let query = self.prepare_registered_rows(cx, definition, policy)?;
        Ok(self.store_standing_query(query))
    }

    fn prepare_registered_rows(
        &self,
        cx: &QueryCx,
        definition: PreparedGraphPattern<GraphValueRow>,
        policy: GqlQueryPolicy,
    ) -> Result<StandingQuery, StandingQueryError> {
        self.prepare_registered_rows_with_delivery(cx, definition, policy, false)
    }

    fn prepare_registered_rows_with_delivery(
        &self,
        cx: &QueryCx,
        definition: PreparedGraphPattern<GraphValueRow>,
        policy: GqlQueryPolicy,
        group_input: bool,
    ) -> Result<StandingQuery, StandingQueryError> {
        cx.checkpoint().map_err(StandingQueryError::Interrupted)?;
        self.ensure_readable().map_err(StandingQueryError::Read)?;
        let producer = definition
            .incremental_row_source_definition()
            .ok_or(StandingQueryError::Unsupported)?;
        let mut output = if group_input {
            row::State::new_group_input(definition)
        } else {
            row::State::new(definition)
        }
        .ok_or(StandingQueryError::Unsupported)?;
        let source =
            self.prepare_standing_query_with_output(cx, producer, policy, Some(&mut output))?;
        Ok(StandingQuery::Rows {
            source: Box::new(source),
            output: Box::new(output),
        })
    }

    /// Register directed, one-or-more-hop reachability for one relation.
    /// Each native (source, destination) pair has weight one. Parallel edges
    /// retain independent lifetimes; self pairs require a nonempty cycle.
    /// Labels, properties, valid time and path length do not filter this view.
    /// This is an explicit topology API, not a new GQL grammar or a substitute
    /// for bounded WALK/path multiplicity semantics.
    ///
    /// Initialization derives topology from the current authenticated snapshot,
    /// not by replaying historical deltas or historical closures. Physical edge
    /// records (including versions/tombstones) count toward max_snapshot_records;
    /// borrowed source reads, bootstrap and result materialization share one
    /// work/scratch allowance. The result limit bounds the CURRENT closure.
    /// A retired window remains usable when it preserves the exact boundary
    /// identity; a missing/foreign anchor refuses. No historical delta rows are
    /// consumed at initialization (delta_rows is zero). Ordinary maintenance
    /// consumes only the newly committed batch.
    ///
    /// The database owns catch-up: after each successful write the view is
    /// current or explicitly unavailable. No caller polling, second commit log,
    /// durable registration, delivery acknowledgement or spill is introduced.
    /// The retained closure can require quadratic space.
    pub fn register_standing_reachability(
        &mut self,
        cx: &QueryCx,
        relation: RelationId,
        policy: GqlQueryPolicy,
    ) -> Result<StandingQueryHandle, StandingQueryError> {
        let query = self.prepare_standing_reachability(cx, relation, policy)?;
        Ok(self.store_standing_query(StandingQuery::Reachability(Box::new(query))))
    }

    /// Lazily authenticate numeric catalog lineage only after a strict
    /// checkpoint successor needs compatibility evidence. Normal same-epoch
    /// tails and unchanged-head restores never enter this origin replay.
    ///
    /// This is O(retained history), not O(delta). It scans no base graph and
    /// installs no historical catalog or delta window. Every pull, observed
    /// row and compact transition entry spends the restore's existing meter.
    fn authenticate_checkpoint_topology<'a>(
        &'a mut self,
        commit: &'a CommitCx,
        query: &'a QueryCx,
        policy: GqlQueryPolicy,
        stats: &'a mut StandingQueryStats,
    ) -> crate::SendFuture<'a, Result<(), crate::DerivedCheckpointError>> {
        Box::pin(async move {
            use crate::{DeltaReplayError, DerivedCheckpointError};

            if self.snapshot.schema.has_topology_lineage() {
                return Ok(());
            }
            let head = self.frontier().map_err(DerivedCheckpointError::Read)?;
            let mut cursor = self.delta_replay(CommitSeq::ORIGIN, head)?;
            let mut audit = crate::schema_catalog::TopologyLineageAudit::new();
            while !cursor.is_exhausted() {
                // Charge before I/O, even if the capsule contains no selected
                // topology. No callback or meter is held across suspension.
                query.with_restriction(|| {
                    let mut checkpoint = || {
                        query
                            .checkpoint()
                            .map_err(|_| StandingQueryFailure::Interrupted)
                    };
                    let mut meter = Meter {
                        policy,
                        stats: *stats,
                        checkpoint: &mut checkpoint,
                    };
                    let result = meter.charge(ZSetEvent::Work);
                    *stats = meter.stats;
                    result
                        .map_err(StandingQueryError::Maintenance)
                        .map_err(DerivedCheckpointError::Standing)
                })?;
                let expected = CommitSeq(cursor.position().0 + 1);
                let batch = self
                    .next_delta_replay(commit, &mut cursor)
                    .await?
                    .ok_or(DeltaReplayError::Gap { expected })?;
                query.with_restriction(|| {
                    let mut checkpoint = || {
                        query
                            .checkpoint()
                            .map_err(|_| StandingQueryFailure::Interrupted)
                    };
                    let mut meter = Meter {
                        policy,
                        stats: *stats,
                        checkpoint: &mut checkpoint,
                    };
                    let result = (|| {
                        recursive::observe_batch(&batch, &mut meter)?;
                        for coordinate in batch.coordinate_entries() {
                            if coordinate.schema_transition.is_some() {
                                // Private audit generation and retained compact
                                // transition evidence are separate entries.
                                meter.charge(ZSetEvent::ScratchEntry)?;
                                meter.charge(ZSetEvent::ScratchEntry)?;
                            }
                        }
                        Ok(())
                    })();
                    *stats = meter.stats;
                    result
                        .map_err(StandingQueryError::Maintenance)
                        .map_err(DerivedCheckpointError::Standing)
                })?;
                audit
                    .apply_batch(
                        commit,
                        query,
                        &self.store,
                        &batch,
                        crate::schema_catalog::marker_at(
                            self.coordinator.chain(),
                            CommitSeq(batch.commit_seq().0 - 1),
                        ),
                    )
                    .await
                    .map_err(DeltaReplayError::from)?;
                query
                    .checkpoint()
                    .map_err(DerivedCheckpointError::Interrupted)?;
            }
            query
                .checkpoint()
                .map_err(DerivedCheckpointError::Interrupted)?;
            audit
                .finish(&self.snapshot.schema, head)
                .map_err(DeltaReplayError::from)?;
            Ok(())
        })
    }

    pub(crate) fn export_standing_reachability_checkpoint(
        &self,
        cx: &QueryCx,
        handle: &StandingQueryHandle,
        max_bytes: usize,
    ) -> Result<(RelationId, CommitSeq, Vec<u8>), crate::DerivedCheckpointError> {
        let StandingQuery::Reachability(query) = self
            .admitted_standing_query(cx, handle)
            .map_err(crate::DerivedCheckpointError::Standing)?
        else {
            return Err(crate::DerivedCheckpointError::Standing(
                StandingQueryError::Unsupported,
            ));
        };
        query.encode_checkpoint_bytes(cx, max_bytes)
    }

    pub(crate) async fn catch_up_or_none_standing_reachability(
        &mut self,
        commit_cx: &CommitCx,
        query_cx: &QueryCx,
        bytes: &[u8],
        watermark_seq: CommitSeq,
        relation: RelationId,
        policy: GqlQueryPolicy,
    ) -> Result<Option<(recursive::State, u64)>, crate::DerivedCheckpointError> {
        use crate::{DeltaReplayError, DerivedCheckpointError};
        query_cx
            .checkpoint()
            .map_err(DerivedCheckpointError::Interrupted)?;
        let target_head = self.frontier().map_err(DerivedCheckpointError::Read)?;
        let mut cursor = self.delta_replay(watermark_seq, target_head)?;
        // The arrangement contains its own marker AND template anchor. Check
        // it against the already authenticated Chronicle marker without
        // reading a capsule or installing another delta history window.
        let boundary = crate::empty_delta_window_at(commit_cx, &self.coordinator, watermark_seq)
            .map_err(DeltaReplayError::from)?;
        let Some(mut state) = recursive::State::decode_checkpoint(
            query_cx,
            bytes,
            watermark_seq,
            relation,
            policy,
            &boundary,
        )
        .map_err(DerivedCheckpointError::Standing)?
        else {
            return Ok(None);
        };
        while !cursor.is_exhausted() {
            // One cumulative work allowance admits every capsule pull, even
            // for a tick whose selected relation has no changes. Keep this
            // temporary callback/meter out of the suspension state.
            {
                let mut checkpoint = || {
                    query_cx
                        .checkpoint()
                        .map_err(|_| StandingQueryFailure::Interrupted)
                };
                let mut meter = Meter {
                    policy,
                    stats: state.stats,
                    checkpoint: &mut checkpoint,
                };
                meter
                    .charge(ZSetEvent::Work)
                    .map_err(StandingQueryError::Maintenance)
                    .map_err(DerivedCheckpointError::Standing)?;
                state.stats = meter.stats;
            }
            let batch = self
                .next_delta_replay(commit_cx, &mut cursor)
                .await?
                .ok_or(DeltaReplayError::Gap {
                    expected: CommitSeq(state.frontier.0 + 1),
                })?;
            query_cx
                .checkpoint()
                .map_err(DerivedCheckpointError::Interrupted)?;
            let topology = self
                .snapshot
                .schema
                .topology_compatibility(commit_cx, &batch);
            if !state
                .apply_checkpoint_successor(commit_cx, query_cx, &batch, topology.as_ref())
                .map_err(DerivedCheckpointError::Standing)?
            {
                if self.snapshot.schema.has_topology_lineage() {
                    return Ok(None);
                }
                self.authenticate_checkpoint_topology(
                    commit_cx,
                    query_cx,
                    policy,
                    &mut state.stats,
                )
                .await?;
                let topology = self
                    .snapshot
                    .schema
                    .topology_compatibility(commit_cx, &batch);
                if !state
                    .apply_checkpoint_successor(commit_cx, query_cx, &batch, topology.as_ref())
                    .map_err(DerivedCheckpointError::Standing)?
                {
                    return Ok(None);
                }
            }
        }
        let boundary = crate::empty_delta_window_at(commit_cx, &self.coordinator, target_head)
            .map_err(DeltaReplayError::from)?;
        if !state
            .verify_checkpoint_boundary(query_cx, &boundary)
            .map_err(DerivedCheckpointError::Standing)?
        {
            return Ok(None);
        }
        Ok(Some((state, target_head.0 - watermark_seq.0)))
    }

    pub(crate) fn install_restored_standing_reachability(
        &mut self,
        state: recursive::State,
    ) -> StandingQueryHandle {
        self.store_standing_query(StandingQuery::Reachability(Box::new(state)))
    }

    fn store_standing_query(&mut self, query: StandingQuery) -> StandingQueryHandle {
        let index = self.standing_queries.len();
        self.standing_queries.push(query);
        StandingQueryHandle {
            owner: Arc::clone(&self.handle_owner),
            index,
            native: None,
        }
    }

    pub(in crate::standing_query) fn containing_capability_scope(
        &self,
        index: usize,
    ) -> Option<(usize, &capability::State)> {
        self.standing_queries[..index.min(self.standing_queries.len())]
            .iter()
            .enumerate()
            .rev()
            .find_map(|(scope_idx, node)| match node {
                StandingQuery::CapabilityScope(scope) if index < scope.members_end => {
                    Some((scope_idx, scope.as_ref()))
                }
                _ => None,
            })
    }

    pub(in crate::standing_query) fn registration_frontier(&self) -> CommitSeq {
        if let Some(scope_idx) = self.active_registration_scope
            && let Some(StandingQuery::CapabilityScope(scope)) =
                self.standing_queries.get(scope_idx)
        {
            scope.visible_frontier
        } else {
            self.snapshot.frontier
        }
    }

    pub(in crate::standing_query) fn expected_node_frontier(&self, index: usize) -> CommitSeq {
        if let Some((_, scope)) = self.containing_capability_scope(index) {
            scope.visible_frontier
        } else if let Some(StandingQuery::CapabilityScope(scope)) = self.standing_queries.get(index)
        {
            scope.visible_frontier
        } else {
            self.snapshot.frontier
        }
    }

    pub(in crate::standing_query) fn physical_frontier_for_node(&self, index: usize) -> CommitSeq {
        if let Some((_, scope)) = self.containing_capability_scope(index) {
            scope.physical_frontier
        } else if let Some(StandingQuery::CapabilityScope(scope)) = self.standing_queries.get(index)
        {
            scope.physical_frontier
        } else {
            self.snapshot.frontier
        }
    }

    /// Repair any kind of maintained result without changing its handle or
    /// definition. Both aggregate and recursive views rebuild from the same
    /// authoritative current snapshot, including after delta retirement. Preparation
    /// is private: any read, cancellation, budget or arithmetic refusal leaves
    /// the old rows, frontier, policy and failure untouched. Successful repair
    /// replaces all state together and resumes ordinary commit maintenance.
    /// An already durable write is never rolled back by a maintenance failure.
    /// Set/join compositions rebuild from their current healthy operand views;
    /// repair unavailable dependencies first, then rebuild their dependents.
    pub fn rebuild_standing_query(
        &mut self,
        cx: &QueryCx,
        handle: &StandingQueryHandle,
        policy: GqlQueryPolicy,
    ) -> Result<CommitSeq, StandingQueryError> {
        cx.checkpoint().map_err(StandingQueryError::Interrupted)?;
        if !Arc::ptr_eq(&self.handle_owner, &handle.owner) {
            return Err(StandingQueryError::ForeignHandle);
        }
        self.ensure_readable().map_err(StandingQueryError::Read)?;
        struct ScopeRebuildGuard<'a, V: Vfs + Clone> {
            database: &'a mut Database<V>,
            backup: Option<(usize, StandingQuery)>,
            committed: bool,
        }
        impl<V: Vfs + Clone> Drop for ScopeRebuildGuard<'_, V> {
            fn drop(&mut self) {
                self.database.active_registration_scope = None;
                if !self.committed
                    && let Some((scope_idx, previous)) = self.backup.take()
                {
                    self.database.standing_queries[scope_idx] = previous;
                }
            }
        }
        let rebuild_scope =
            if let Some((scope_idx, scope)) = self.containing_capability_scope(handle.index) {
                // Rebuild the capability quotient only when rebuilding the root
                // circuit or a direct single-node view, not on Replay alone (which
                // establishes a fresh replay history over the current healthy source).
                let is_replay = matches!(
                    self.standing_queries.get(handle.index),
                    Some(StandingQuery::Replay(_))
                );
                if is_replay {
                    None
                } else {
                    let mut checkpoint = || {
                        cx.checkpoint()
                            .map_err(|_| StandingQueryFailure::Interrupted)
                    };
                    let old_visible_frontier = scope.visible_frontier;
                    let members_end = scope.members_end;
                    let predicates = scope.scope.clone();
                    let mut rebuilt =
                        capability::State::build(self, predicates, policy, &mut checkpoint)?;
                    rebuilt.visible_frontier = rebuilt.visible_frontier.max(old_visible_frontier);
                    rebuilt.members_end = members_end;
                    Some((scope_idx, StandingQuery::CapabilityScope(Box::new(rebuilt))))
                }
            } else {
                None
            };
        let mut scope_guard = ScopeRebuildGuard {
            backup: None,
            committed: false,
            database: self,
        };
        if let Some((scope_idx, replacement_scope)) = rebuild_scope {
            let previous = std::mem::replace(
                &mut scope_guard.database.standing_queries[scope_idx],
                replacement_scope,
            );
            scope_guard.backup = Some((scope_idx, previous));
            scope_guard.database.active_registration_scope = Some(scope_idx);
        }
        if let Some(
            layout @ (native::Layout::Circuit { first, .. }
            | native::Layout::GroupCircuit { first, .. }),
        ) = handle.native.as_deref()
        {
            let frontier = native::set::rebuild(
                scope_guard.database,
                cx,
                *first,
                handle.index,
                layout
                    .private_inputs()
                    .ok_or(StandingQueryError::Unsupported)?,
                policy,
            )?;
            scope_guard.committed = true;
            return Ok(frontier);
        }
        let current = scope_guard
            .database
            .standing_queries
            .get(handle.index)
            .ok_or(StandingQueryError::UnknownHandle)?;
        let replacement = match current {
            StandingQuery::Released | StandingQuery::CapabilityScope(_) => {
                return Err(StandingQueryError::UnknownHandle);
            }
            StandingQuery::Replay(query) => {
                StandingQuery::Replay(Box::new(scope_guard.database.prepare_standing_replay(
                    cx,
                    &query.source,
                    query.limits,
                    policy,
                )?))
            }
            StandingQuery::Constant(query) => {
                StandingQuery::Constant(Box::new(scope_guard.database.prepare_standing_constant(
                    cx,
                    query.definition.clone(),
                    policy,
                )?))
            }
            StandingQuery::Aggregate(query) => scope_guard.database.prepare_registered_aggregate(
                cx,
                query.definition.clone(),
                policy,
            )?,
            StandingQuery::ProjectedAggregate { output, .. } => scope_guard
                .database
                .prepare_registered_aggregate(cx, output.definition().clone(), policy)?,
            StandingQuery::Rows { output, .. } => {
                scope_guard.database.prepare_registered_rows_with_delivery(
                    cx,
                    output.definition().clone(),
                    policy,
                    output.is_private_bag(),
                )?
            }
            StandingQuery::Reachability(query) => StandingQuery::Reachability(Box::new(
                scope_guard
                    .database
                    .prepare_standing_reachability(cx, query.relation(), policy)?,
            )),
            StandingQuery::Closure(query) => {
                StandingQuery::Closure(Box::new(scope_guard.database.prepare_standing_closure(
                    cx,
                    query.input,
                    query.endpoints,
                    policy,
                    handle.index,
                )?))
            }
            StandingQuery::Triangles(query) => StandingQuery::Triangles(Box::new(
                scope_guard.database.prepare_standing_triangles(
                    cx,
                    query.relation(),
                    query.quantifier(),
                    policy,
                )?,
            )),
            StandingQuery::TriangleCounts(query) => {
                let state = if let Some(definition) = query.selected {
                    scope_guard
                        .database
                        .prepare_standing_selected_triangle_counts(
                            cx,
                            definition,
                            query.output(),
                            policy,
                        )?
                } else {
                    scope_guard.database.prepare_standing_triangle_counts(
                        cx,
                        query.relation,
                        query.output(),
                        policy,
                    )?
                };
                StandingQuery::TriangleCounts(Box::new(state))
            }
            StandingQuery::Components(query) => StandingQuery::Components(Box::new(
                scope_guard
                    .database
                    .prepare_standing_components(cx, query.relation, policy)?,
            )),
            StandingQuery::CoreNumbers(query) => {
                let state = if let Some(definition) = query.selected {
                    scope_guard
                        .database
                        .prepare_standing_selected_core_numbers(
                            cx,
                            definition,
                            policy,
                            query.projection(),
                            query.has_value_rows(),
                        )?
                } else {
                    scope_guard.database.prepare_standing_core_numbers(
                        cx,
                        query.relation,
                        policy,
                        query.projection(),
                        query.has_value_rows(),
                    )?
                };
                StandingQuery::CoreNumbers(Box::new(state))
            }
            StandingQuery::ShortestPaths(query) => StandingQuery::ShortestPaths(Box::new(
                scope_guard.database.prepare_standing_shortest_paths(
                    cx,
                    query.selected,
                    query.profile,
                    policy,
                )?,
            )),
            StandingQuery::Set(query) => {
                StandingQuery::Set(Box::new(scope_guard.database.prepare_standing_set(
                    cx,
                    query.inputs,
                    query.operation(),
                    policy,
                    handle.index,
                )?))
            }
            StandingQuery::Join(query) => {
                StandingQuery::Join(Box::new(scope_guard.database.prepare_standing_join_spec(
                    cx,
                    query.inputs,
                    query.spec(),
                    policy,
                    handle.index,
                )?))
            }
            StandingQuery::Projection(query) => StandingQuery::Projection(Box::new(
                scope_guard.database.prepare_standing_projection(
                    cx,
                    query.input,
                    query.spec().clone(),
                    policy,
                    handle.index,
                )?,
            )),
            StandingQuery::Filter(query) => {
                StandingQuery::Filter(Box::new(scope_guard.database.prepare_standing_filter(
                    cx,
                    query.input,
                    query.spec().clone(),
                    policy,
                    handle.index,
                )?))
            }
            StandingQuery::Reduction(query) => StandingQuery::Reduction(Box::new(
                scope_guard.database.prepare_standing_reduction(
                    cx,
                    query.input,
                    query.spec().key_columns(),
                    query.spec().value_column(),
                    policy,
                    handle.index,
                )?,
            )),
            StandingQuery::Window(query) => {
                StandingQuery::Window(Box::new(scope_guard.database.prepare_standing_window(
                    cx,
                    query.input,
                    query.spec().clone(),
                    policy,
                    handle.index,
                )?))
            }
            StandingQuery::Group(query) => {
                StandingQuery::Group(Box::new(scope_guard.database.prepare_standing_group(
                    cx,
                    query.input,
                    query.definition().clone(),
                    policy,
                    handle.index,
                )?))
            }
        };
        let frontier = replacement.status().1;
        // No source mutation, await or fallible work between preparation and swap.
        scope_guard.database.standing_queries[handle.index] = replacement;
        scope_guard.committed = true;
        Ok(frontier)
    }

    fn admitted_standing_query(
        &self,
        cx: &QueryCx,
        handle: &StandingQueryHandle,
    ) -> Result<&StandingQuery, StandingQueryError> {
        cx.checkpoint().map_err(StandingQueryError::Interrupted)?;
        if !Arc::ptr_eq(&self.handle_owner, &handle.owner) {
            return Err(StandingQueryError::ForeignHandle);
        }
        self.ensure_readable().map_err(StandingQueryError::Read)?;
        let query = self
            .standing_queries
            .get(handle.index)
            .ok_or(StandingQueryError::UnknownHandle)?;
        if matches!(
            query,
            StandingQuery::Released | StandingQuery::CapabilityScope(_)
        ) {
            return Err(StandingQueryError::UnknownHandle);
        }
        if let Some((_, scope)) = self.containing_capability_scope(handle.index) {
            if let Some(reason) = scope.failure {
                return Err(StandingQueryError::Unavailable {
                    frontier: scope.visible_frontier,
                    reason,
                });
            }
            if scope.physical_frontier != self.snapshot.frontier {
                return Err(StandingQueryError::Unavailable {
                    frontier: scope.visible_frontier,
                    reason: StandingQueryFailure::InvalidDelta,
                });
            }
        }
        let expected_frontier = self.expected_node_frontier(handle.index);
        let (_, frontier, failure) = query.status();
        if let Some(reason) = failure {
            return Err(StandingQueryError::Unavailable { frontier, reason });
        }
        if frontier != expected_frontier {
            return Err(StandingQueryError::Unavailable {
                frontier,
                reason: StandingQueryFailure::InvalidDelta,
            });
        }
        Ok(query)
    }

    /// Borrow the latest maintenance statistics of every node owned by this
    /// handle, in dependency order with the result owner last. A direct view
    /// has one node; a native circuit includes its private sources and stages.
    /// Separately registered dependencies keep their own handles and policies.
    ///
    /// Work and scratch limits apply independently to each node. Their maxima
    /// give the observed per-node requirements of this maintenance operation;
    /// result-owner statistics alone cannot establish a whole-circuit bound.
    /// Snapshot/result quotas and future ticks require their own admission.
    /// Owner, database health, cancellation and freshness checks precede access.
    pub fn standing_query_node_stats<'a>(
        &'a self,
        cx: &QueryCx,
        handle: &StandingQueryHandle,
    ) -> Result<impl DoubleEndedIterator<Item = &'a StandingQueryStats>, StandingQueryError> {
        self.admitted_standing_query(cx, handle)?;
        let first = match handle.native.as_deref() {
            Some(
                native::Layout::Circuit { first, .. } | native::Layout::GroupCircuit { first, .. },
            ) => *first,
            _ => handle.index,
        };
        let nodes = self
            .standing_queries
            .get(first..=handle.index)
            .ok_or(StandingQueryError::UnknownHandle)?;
        for (offset, node) in nodes.iter().enumerate() {
            cx.checkpoint().map_err(StandingQueryError::Interrupted)?;
            let (_, frontier, failure) = node.status();
            if let Some(reason) = failure {
                return Err(StandingQueryError::Unavailable { frontier, reason });
            }
            let expected_frontier = self.expected_node_frontier(first + offset);
            if frontier != expected_frontier || node.maintained().is_none() {
                return Err(StandingQueryError::Unavailable {
                    frontier,
                    reason: StandingQueryFailure::InvalidDelta,
                });
            }
        }
        Ok(nodes
            .iter()
            .filter_map(|node| node.maintained().map(|(_, stats)| stats)))
    }

    /// Read a native aggregate result. Its bag and optional ordered page share
    /// one publication frontier. A reachability handle refuses rather than
    /// masquerading as aggregate cells or panicking on the wrong row kind.
    pub fn standing_query<'a>(
        &'a self,
        cx: &QueryCx,
        handle: &StandingQueryHandle,
    ) -> Result<StandingQueryView<'a>, StandingQueryError> {
        let (rows, ordered, frontier, stats) = match self.admitted_standing_query(cx, handle)? {
            StandingQuery::Aggregate(query) => (&query.rows, None, query.frontier, &query.stats),
            StandingQuery::ProjectedAggregate { source, output } => (
                &output.rows,
                output.ordered_rows(),
                source.frontier,
                &source.stats,
            ),
            StandingQuery::Group(query) => (
                query.rows(),
                query.ordered_rows(),
                query.frontier,
                &query.stats,
            ),
            StandingQuery::Reachability(_)
            | StandingQuery::Closure(_)
            | StandingQuery::Rows { .. }
            | StandingQuery::Constant(_)
            | StandingQuery::Triangles(_)
            | StandingQuery::TriangleCounts(_)
            | StandingQuery::Components(_)
            | StandingQuery::CoreNumbers(_)
            | StandingQuery::ShortestPaths(_)
            | StandingQuery::Set(_)
            | StandingQuery::Join(_)
            | StandingQuery::Projection(_)
            | StandingQuery::Filter(_)
            | StandingQuery::Reduction(_)
            | StandingQuery::Replay(_)
            | StandingQuery::CapabilityScope(_)
            | StandingQuery::Released
            | StandingQuery::Window(_) => return Err(StandingQueryError::Unsupported),
        };
        Ok(StandingQueryView {
            rows,
            ordered,
            frontier,
            stats,
        })
    }

    /// Borrow ordinary MATCH or constant value rows at the published frontier.
    /// ordered_rows() is always Some, including empty and canonical-order
    /// results. Wrong-kind and foreign handles never expose private carriers.
    pub fn standing_rows<'a>(
        &'a self,
        cx: &QueryCx,
        handle: &StandingQueryHandle,
    ) -> Result<StandingQueryView<'a, GraphValueRow>, StandingQueryError> {
        let (rows, ordered, frontier, stats) = match self.admitted_standing_query(cx, handle)? {
            StandingQuery::Rows { source, output } => (
                &output.rows,
                output.ordered.as_slice(),
                source.frontier,
                &source.stats,
            ),
            StandingQuery::Constant(query) => (
                &query.rows,
                query.ordered.as_slice(),
                query.frontier,
                &query.stats,
            ),
            _ => return Err(StandingQueryError::Unsupported),
        };
        Ok(StandingQueryView {
            rows,
            ordered: Some(ordered),
            frontier,
            stats,
        })
    }

    /// Borrow the current recursive pair set, with the same owner, health,
    /// cancellation and failure checks as ordinary standing-query reads.
    pub fn standing_reachability<'a>(
        &'a self,
        cx: &QueryCx,
        handle: &StandingQueryHandle,
    ) -> Result<StandingQueryView<'a, (VId, VId)>, StandingQueryError> {
        let StandingQuery::Reachability(query) = self.admitted_standing_query(cx, handle)? else {
            return Err(StandingQueryError::Unsupported);
        };
        Ok(StandingQueryView {
            rows: &query.rows,
            ordered: None,
            frontier: query.frontier,
            stats: &query.stats,
        })
    }
}

/// One publication lifecycle. A failed derived view never rejects a durable
/// database commit or prevents independently admitted sibling views advancing.
pub(crate) fn publish(
    queries: &mut [StandingQuery],
    cx: &CommitCx,
    schema: &crate::schema_catalog::SchemaState,
    batch: &LogicalDeltaBatch,
) {
    publish_range(queries, 0..queries.len(), cx, schema, batch);
}

/// Publish one committed batch into a contiguous slice of standing-query nodes
/// while preserving absolute dependency indices into `queries`.
pub(in crate::standing_query) fn publish_range(
    queries: &mut [StandingQuery],
    range: std::ops::Range<usize>,
    cx: &CommitCx,
    schema: &crate::schema_catalog::SchemaState,
    batch: &LogicalDeltaBatch,
) {
    let topology = schema.topology_compatibility(cx, batch);
    let end_limit = range.end.min(queries.len());
    let mut active_scope: Option<(usize, usize)> = None;
    let mut index = range.start.min(end_limit);
    while index < end_limit {
        if let Some((scope_idx, members_end)) = active_scope
            && index >= members_end
        {
            if let Some(StandingQuery::CapabilityScope(scope)) = queries.get_mut(scope_idx) {
                scope.current_delta = None;
            }
            active_scope = None;
        }
        // Every dependency precedes its consumer. Borrow already published
        // operands and one exclusive consumer; no cursor can skip a tick.
        let (prior, remaining) = queries.split_at_mut(index);
        let query = &mut remaining[0];
        if matches!(query, StandingQuery::Released) {
            index += 1;
            continue;
        }
        if let StandingQuery::CapabilityScope(scope) = query {
            let members_end = scope.members_end.min(end_limit);
            if scope.failure.is_some() {
                index = members_end.max(index + 1);
                continue;
            }
            let mut checkpoint = || {
                cx.checkpoint()
                    .map_err(|_| StandingQueryFailure::Interrupted)
            };
            let result = scope.maintain(batch, schema, &mut checkpoint);
            let stats = scope.stats;
            let has_delta = result.is_ok() && scope.current_delta.is_some();
            query.record(batch.commit_seq(), result, stats);
            if has_delta {
                active_scope = Some((index, members_end));
                index += 1;
            } else {
                index = members_end.max(index + 1);
            }
            continue;
        }
        let (policy, _, failure) = query.status();
        if failure.is_some() {
            index += 1;
            continue;
        }
        let effective_batch = if let Some((scope_idx, _)) = active_scope {
            match prior.get(scope_idx) {
                Some(StandingQuery::CapabilityScope(scope)) => match &scope.current_delta {
                    Some(projected) => projected,
                    None => {
                        index += 1;
                        continue;
                    }
                },
                _ => batch,
            }
        } else {
            batch
        };
        let topology = topology
            .as_ref()
            .filter(|proof| proof.matches_batch(effective_batch));
        let mut checkpoint = || {
            cx.checkpoint()
                .map_err(|_| StandingQueryFailure::Interrupted)
        };
        let mut meter = Meter {
            policy,
            stats: StandingQueryStats::default(),
            checkpoint: &mut checkpoint,
        };
        let result = match query {
            StandingQuery::Released | StandingQuery::CapabilityScope(_) => {
                index += 1;
                continue;
            }
            StandingQuery::Aggregate(query) => {
                query.maintain(effective_batch, Some(schema), &mut meter)
            }
            StandingQuery::ProjectedAggregate { source, output } => source.maintain_with_output(
                effective_batch,
                Some(schema),
                &mut meter,
                Some(output.as_mut()),
            ),
            StandingQuery::Rows { source, output } => source.maintain_with_output(
                effective_batch,
                Some(schema),
                &mut meter,
                Some(output.as_mut()),
            ),
            StandingQuery::Reachability(query) => {
                query.maintain(cx, effective_batch, topology, &mut meter)
            }
            StandingQuery::Closure(query) => query.maintain(effective_batch, prior, &mut meter),
            StandingQuery::Triangles(query) => {
                query.maintain(cx, effective_batch, topology, &mut meter)
            }
            StandingQuery::TriangleCounts(query) => {
                query.maintain_with_sources(cx, effective_batch, topology, prior, &mut meter)
            }
            StandingQuery::Components(query) => {
                query.maintain_with_sources(cx, effective_batch, topology, prior, &mut meter)
            }
            StandingQuery::CoreNumbers(query) => {
                query.maintain_with_sources(cx, effective_batch, topology, prior, &mut meter)
            }
            StandingQuery::ShortestPaths(query) => {
                query.maintain(effective_batch, prior, &mut meter)
            }
            StandingQuery::Set(query) => query.maintain(effective_batch, prior, &mut meter),
            StandingQuery::Join(query) => query.maintain(effective_batch, prior, &mut meter),
            StandingQuery::Projection(query) => query.maintain(effective_batch, prior, &mut meter),
            StandingQuery::Filter(query) => query.maintain(effective_batch, prior, &mut meter),
            StandingQuery::Reduction(query) => query.maintain(effective_batch, prior, &mut meter),
            StandingQuery::Window(query) => query.maintain(effective_batch, prior, &mut meter),
            StandingQuery::Group(query) => query.maintain(effective_batch, prior, &mut meter),
            StandingQuery::Constant(query) => query.maintain(effective_batch, &mut meter),
            StandingQuery::Replay(query) => {
                query.maintain(effective_batch, batch.commit_seq(), prior, &mut meter)
            }
        };
        // A relational node reads no graph: its affected identities are the
        // ones its graph sources re-derived in this tick.
        if result.is_ok()
            && let Some(inputs) = query.relational_inputs()
        {
            let (vertices, edges) = source_affected(prior, inputs, effective_batch.commit_seq());
            meter.stats.affected_vertices = vertices;
            meter.stats.affected_edges = edges;
        }
        query.record(effective_batch.commit_seq(), result, meter.stats);
        index += 1;
    }
    if let Some((scope_idx, _)) = active_scope
        && let Some(StandingQuery::CapabilityScope(scope)) = queries.get_mut(scope_idx)
    {
        scope.current_delta = None;
    }
}

/// The affected counters of the distinct graph sources under `inputs` that
/// maintained tick `at`. Every input names an earlier entry, so the walk ends.
fn source_affected(queries: &[StandingQuery], inputs: Vec<usize>, at: CommitSeq) -> (u64, u64) {
    let mut pending = inputs;
    let mut seen = std::collections::BTreeSet::new();
    let (mut vertices, mut edges) = (0_u64, 0_u64);
    while let Some(index) = pending.pop() {
        let Some(query) = queries.get(index).filter(|_| seen.insert(index)) else {
            continue;
        };
        if let Some(inputs) = query.relational_inputs() {
            pending.extend(inputs);
        } else if let Some((frontier, stats)) = query.maintained()
            && frontier == at
        {
            vertices = vertices.saturating_add(stats.affected_vertices);
            edges = edges.saturating_add(stats.affected_edges);
        }
    }
    (vertices, edges)
}
