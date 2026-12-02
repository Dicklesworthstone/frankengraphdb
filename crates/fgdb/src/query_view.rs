//! Native reads over an already-authenticated immutable embedded generation.
//!
//! After admission, only the view supplies data and the default sequence. The
//! live writer is not borrowed while results are evaluated or pulled, even if
//! it advances, compacts, is fenced or drops.
//! This is not a durable snapshot lease or a new authorization boundary.

use super::{
    Cancel, PreparedNativeRead, QueryError, QueryResult, aggregates, explain_prefix,
    explain_result, values,
};
use crate::{Database, EmbeddedReadView, ReadError};
use asupersync::fs::Vfs;
use fgdb_gql::algebra::{GlaOperator, GraphValueRow, PreparedGraphPattern};
use fgdb_gql::edge_stream::EdgeScanSource;
use fgdb_gql::scan_stream::ScanCursor;
use fgdb_gql::stream::{VertexScanError, VertexScanSource};
use fgdb_gql::{GqlParameters, GqlQueryError, GqlQueryPolicy, GraphSymbolResolver};
use fgdb_types::{CommitSeq, QueryCx};

#[path = "query_branch.rs"]
mod branch;
#[path = "query_spool.rs"]
mod spool;
pub(crate) use spool::{
    ExternalOrderHost, ExternalOrderLimits, execute_relation, spool_terminal_aggregate_with_host,
};
pub use spool::{
    NativeAggregateSpool, NativeAggregateSpoolCursor, NativeAggregateSpoolDifference,
    NativeAggregateSpoolError, NativeAggregateSpoolRow, NativeResultSpool, NativeSpoolCursor,
    NativeSpoolDifference, NativeSpoolError, PreparedBufferedAggregate, PreparedBufferedOrder,
    PreparedBufferedSealedAggregate, PreparedBufferedSealedOrder,
};
pub(crate) use spool::{SpoolInput, SpoolRow, ordered_input, ordered_stages, spool_input};

impl<'a> crate::NativePullSource<'a> {
    pub(super) fn resolve(
        self,
        prepared: &PreparedNativeRead,
    ) -> Result<(&'a EmbeddedReadView, CommitSeq), QueryError> {
        match self {
            Self::View(view) => Ok((view, view.frontier())),
            Self::Revision(revision) => {
                prepared.check_branch_revision_read()?;
                Ok((&revision.view, revision.marker().commit_seq))
            }
        }
    }
}

impl EmbeddedReadView {
    /// Set an explicit host calendar authority for future statement bindings
    /// on this retained view. Its graph generation remains pinned.
    pub fn set_statement_clock(&mut self, clock: Option<super::StatementClock>) {
        self.statement_clock = clock;
    }

    pub(crate) fn capture_statement_parameters<'p>(
        &self,
        cx: &QueryCx,
        text: &str,
        params: &'p GqlParameters,
    ) -> Result<std::borrow::Cow<'p, GqlParameters>, QueryError> {
        self.statement_clock.as_ref().map_or_else(
            || Ok(std::borrow::Cow::Borrowed(params)),
            |clock| {
                clock
                    .capture_parameters(cx, text, params)
                    .map_err(QueryError::StatementTime)
            },
        )
    }

    pub(crate) fn capture_authorized_statement_parameters<'p>(
        &self,
        cx: &QueryCx,
        text: &str,
        params: &'p GqlParameters,
    ) -> Result<std::borrow::Cow<'p, GqlParameters>, QueryError> {
        super::capture_authorized_statement_parameters(
            self.statement_clock.as_ref(),
            cx,
            fgdb_gql::statement_time_required(text),
            params,
        )
        .map_err(QueryError::StatementTime)
    }

    /// Execute a native read at this view's immutable frontier. The same native
    /// classification, parameter binding, GLA engines, lossless result columns
    /// and governed policy used by the database remain authoritative.
    ///
    /// Obtain the view with `Database::read_session` or `pinned_read_view` and
    /// reuse it across statements while the writer publishes later generations.
    /// Temporal statements select history no later than this view's frontier;
    /// a future selector is refused, never clamped or served from the writer.
    /// Write statements refuse through native read preparation. This method
    /// cannot stage, commit, finish a transaction or acquire another generation.
    /// `EXPLAIN [(CERTIFICATE)]` answers as it does on the database, with the
    /// certificate bound to this view's frontier.
    pub fn query(
        &self,
        cx: &QueryCx,
        text: &str,
        params: &GqlParameters,
        resolver: impl GraphSymbolResolver,
        policy: GqlQueryPolicy,
    ) -> Result<QueryResult, QueryError> {
        self.query_with_snapshot(cx, text, params, resolver, policy)
            .map(|(result, _)| result)
    }

    /// Execute a read and return its actual snapshot alongside its rows.
    /// Temporal reads report the bound AS OF cut, not this view's frontier.
    /// The same bound plan supplies execution and metadata: no second parse,
    /// parameter binding, graph read or certificate construction is performed.
    /// A refusal returns neither rows nor successful snapshot metadata.
    /// EXPLAIN remains a template listing at the view's frontier, not execution
    /// of the explained statement. This adds no history lease or authority.
    pub fn query_with_snapshot(
        &self,
        cx: &QueryCx,
        text: &str,
        params: &GqlParameters,
        resolver: impl GraphSymbolResolver,
        policy: GqlQueryPolicy,
    ) -> Result<(QueryResult, CommitSeq), QueryError> {
        // A record field keying a pattern is the constant it holds (fgdb-8srlm).
        let lowered = fgdb_gql::GqlMapArgumentText::lower_fields(text, params);
        let (text, params) = lowered
            .as_ref()
            .map_or((text, params), |(lowered, derived)| {
                (lowered.text(), derived)
            });
        if let Some(explain) = explain_prefix(text) {
            let (statement, certificate, prefix) = explain?;
            let (listing, certificate) = self
                .explain(statement, params, resolver, certificate)
                .map_err(|error| {
                    error.original_text(prefix, lowered.as_ref().map(|(text, _)| text))
                })?;
            return explain_result(listing, certificate).map(|result| (result, self.frontier()));
        }
        PreparedNativeRead::prepare(text, params, resolver)
            .map_err(|error| error.original_text(0, lowered.as_ref().map(|(text, _)| text)))?
            .execute_in_view_with_snapshot(self, cx, params, policy)
    }
}

impl PreparedNativeRead {
    /// Bind a reusable native template against one retained embedded view.
    /// The template pins no data: the supplied view owns the exact generation.
    /// Rebinding changes argument values, not classification or symbol mapping.
    /// Every operand of compound/pipeline reads uses the same view and policy;
    /// budget, cancellation and source errors keep their native typed variants.
    pub fn execute_in_view(
        &self,
        view: &EmbeddedReadView,
        cx: &QueryCx,
        params: &GqlParameters,
        policy: GqlQueryPolicy,
    ) -> Result<QueryResult, QueryError> {
        self.execute_in_view_at_seq(view, cx, params, policy, view.frontier())
    }

    /// As execute_in_view, retaining the successful execution's selected cut.
    /// The immutable view supplies the default; a temporal plan supplies its
    /// own cut after binding. Native execution validates retained history and
    /// budgets before the pair is returned, including for empty results.
    pub fn execute_in_view_with_snapshot(
        &self,
        view: &EmbeddedReadView,
        cx: &QueryCx,
        params: &GqlParameters,
        policy: GqlQueryPolicy,
    ) -> Result<(QueryResult, CommitSeq), QueryError> {
        self.execute_in_view_with_snapshot_at_seq(view, cx, params, policy, view.frontier())
    }

    // Shared by native snapshot entrypoints. Only non-temporal plans use the
    // supplied default; temporal plans bind and validate their own exact cut.
    pub(super) fn execute_in_view_at_seq(
        &self,
        view: &EmbeddedReadView,
        cx: &QueryCx,
        params: &GqlParameters,
        policy: GqlQueryPolicy,
        as_of: CommitSeq,
    ) -> Result<QueryResult, QueryError> {
        self.execute_in_view_with_snapshot_at_seq(view, cx, params, policy, as_of)
            .map(|(result, _)| result)
    }

    fn execute_in_view_with_snapshot_at_seq(
        &self,
        view: &EmbeddedReadView,
        cx: &QueryCx,
        params: &GqlParameters,
        policy: GqlQueryPolicy,
        as_of: CommitSeq,
    ) -> Result<(QueryResult, CommitSeq), QueryError> {
        let captured = view.capture_statement_parameters(cx, self.statement(), params)?;
        let params = captured.as_ref();
        let mut snapshot_seq = as_of;
        let result = match self {
            Self::Pattern(prepared) => {
                let query = prepared
                    .bind_parameters(params)
                    .map_err(QueryError::PatternText)?;
                let result = view
                    .execute_graph_pattern_governed_at(cx, &query, as_of, policy)
                    .map_err(QueryError::Pattern)?;
                values(query.columns().to_vec(), result.value)
            }
            Self::Aggregate(prepared) => {
                let query = prepared
                    .bind_parameters(params)
                    .map_err(QueryError::PatternText)?;
                let result = view
                    .execute_graph_aggregate_governed_at(cx, &query, as_of, policy)
                    .map_err(QueryError::Aggregate)?;
                aggregates(
                    prepared.columns().to_vec(),
                    prepared.output_slots(),
                    result.value,
                )
            }
            Self::PipelineAggregate(prepared) => {
                // Select from the admitted definition, never from source data
                // or a failed execution. Existing single-source counters and
                // source-error nesting stay on their original adapter.
                let result = if prepared.requires_relational_input() {
                    let query = prepared
                        .bind_relation_parameters(params)
                        .map_err(QueryError::PipelineText)?;
                    view.execute_graph_set_aggregate_governed_at(cx, &query, as_of, policy)
                        .map_err(QueryError::Aggregate)?
                } else {
                    let query = prepared
                        .bind_parameters(params)
                        .map_err(QueryError::PipelineText)?;
                    view.execute_graph_aggregate_governed_at(cx, &query, as_of, policy)
                        .map_err(QueryError::Aggregate)?
                };
                aggregates(
                    prepared.columns().to_vec(),
                    prepared.output_slots(),
                    result.value,
                )
            }
            Self::Set(prepared) => {
                let query = prepared
                    .bind_parameters(params)
                    .map_err(QueryError::SetText)?;
                let result = view
                    .execute_graph_set_governed_at(cx, &query, as_of, policy)
                    .map_err(QueryError::Set)?;
                values(prepared.columns().to_vec(), result.value)
            }
            Self::TemporalPattern(prepared) => {
                let query = prepared
                    .bind_parameters(params)
                    .map_err(QueryError::TemporalText)?;
                snapshot_seq = query.as_of();
                let result = view
                    .execute_graph_pattern_governed_at(cx, query.pattern(), snapshot_seq, policy)
                    .map_err(QueryError::Pattern)?;
                values(query.pattern().columns().to_vec(), result.value)
            }
            Self::TemporalAggregate(prepared) => {
                let query = prepared
                    .bind_source_parameters(params)
                    .map_err(QueryError::TemporalText)?;
                snapshot_seq = query.as_of();
                let result = match query.aggregate() {
                    fgdb_gql::TemporalAggregatePlan::Graph(aggregate) => view
                        .execute_graph_aggregate_governed_at(cx, aggregate, snapshot_seq, policy),
                    fgdb_gql::TemporalAggregatePlan::Relation(aggregate) => view
                        .execute_graph_set_aggregate_governed_at(
                            cx,
                            aggregate,
                            snapshot_seq,
                            policy,
                        ),
                }
                .map_err(QueryError::Aggregate)?;
                aggregates(
                    prepared.columns().to_vec(),
                    prepared.output_slots(),
                    result.value,
                )
            }
            Self::TemporalSet(prepared) => {
                let query = prepared
                    .bind_parameters(params)
                    .map_err(QueryError::TemporalSetText)?;
                snapshot_seq = query.as_of();
                let result = view
                    .execute_graph_set_governed_at(cx, query.query(), snapshot_seq, policy)
                    .map_err(QueryError::Set)?;
                values(prepared.columns().to_vec(), result.value)
            }
        };
        Ok((result, snapshot_seq))
    }
}

impl PreparedNativeRead {
    /// Open a native pull query over a newly pinned database generation.
    /// Returns column names and the existing operator cursor, not an iterator
    /// over an eagerly collected result. The cursor borrows only `cx`: the
    /// database, template and argument map may change or drop after opening.
    ///
    /// Admit a single-vertex scan with a leading vertex identity, or a one-edge
    /// scan with leading edge/source identities. The existing physical compiler
    /// checks predicates, projections, canonical order and SKIP/LIMIT. The first
    /// GLA operator selects the lane before source execution; runtime errors do
    /// not trigger another lane. Unpaged Set projections retain the complete
    /// scan identity prefix. Their computed values and admitted single-hop
    /// collections run under the source cursor's original meter and pinned
    /// element readers, before the completed row is counted or published.
    /// Temporal patterns and admitted Sets use their exact bound cut.
    /// Unsupported classes/operators refuse rather than falling back to eager
    /// execution. The source generation is in memory; this does not add spill.
    ///
    /// Rows are native `GraphValueRow`s. Inspect `row.values()` using the
    /// returned columns. Pull/close/state/statistics are the canonical cursor's
    /// APIs. A late error is delivered once and ends the stream; earlier rows
    /// remain delivered. Pausing or taking another page cannot reset a budget.
    #[allow(clippy::type_complexity)]
    pub fn stream<'q, V: Vfs + Clone>(
        &self,
        database: &Database<V>,
        cx: &'q QueryCx,
        params: &GqlParameters,
        policy: GqlQueryPolicy,
    ) -> Result<
        (
            Vec<String>,
            ScanCursor<
                impl VertexScanSource<Error = ReadError> + 'q + use<'q, V>,
                impl FnMut() -> Result<(), Cancel> + 'q + use<'q, V>,
                impl EdgeScanSource<Error = ReadError> + 'q + use<'q, V>,
                impl FnMut() -> Result<(), Cancel> + 'q + use<'q, V>,
            >,
        ),
        QueryError,
    > {
        // A fenced writer cannot mint a new read generation, including when
        // the requested query is empty or its output allowance is zero.
        let view = database.read_session().map_err(|error| {
            QueryError::Stream(GqlQueryError::Source(VertexScanError::Source(error)))
        })?;
        self.stream_in_view(&view, cx, params, policy)
    }

    /// Open a native pull query without reacquiring the writer's generation.
    /// Opening clones only the view handle and compiles the existing GLA scan
    /// specialization. It examines no candidate history and produces no row.
    /// Close/drop releases the cursor's pin without draining unread candidates.
    /// The caller's original view is unaffected by exhaustion, close or error.
    #[allow(clippy::type_complexity)]
    pub fn stream_in_view<'q>(
        &self,
        view: &EmbeddedReadView,
        cx: &'q QueryCx,
        params: &GqlParameters,
        policy: GqlQueryPolicy,
    ) -> Result<
        (
            Vec<String>,
            ScanCursor<
                impl VertexScanSource<Error = ReadError> + 'q + use<'q>,
                impl FnMut() -> Result<(), Cancel> + 'q + use<'q>,
                impl EdgeScanSource<Error = ReadError> + 'q + use<'q>,
                impl FnMut() -> Result<(), Cancel> + 'q + use<'q>,
            >,
        ),
        QueryError,
    > {
        self.stream_from(crate::NativePullSource::View(view), cx, params, policy)
    }

    /// Open the row cursor on an immutable generation or a recorded branch
    /// revision. A revision fixes every source at its authenticated sequence;
    /// nested time selectors and procedures refuse before cursor construction.
    #[allow(clippy::type_complexity)]
    pub fn stream_from<'q>(
        &self,
        source: crate::NativePullSource<'_>,
        cx: &'q QueryCx,
        params: &GqlParameters,
        policy: GqlQueryPolicy,
    ) -> Result<
        (
            Vec<String>,
            ScanCursor<
                impl VertexScanSource<Error = ReadError> + 'q + use<'q>,
                impl FnMut() -> Result<(), Cancel> + 'q + use<'q>,
                impl EdgeScanSource<Error = ReadError> + 'q + use<'q>,
                impl FnMut() -> Result<(), Cancel> + 'q + use<'q>,
            >,
        ),
        QueryError,
    > {
        let (view, default_seq) = source.resolve(self)?;
        let captured = view.capture_statement_parameters(cx, self.statement(), params)?;
        let params = captured.as_ref();
        let (pull, columns, as_of) = match self {
            Self::Pattern(prepared) => {
                let query = prepared
                    .bind_parameters(params)
                    .map_err(QueryError::PatternText)?;
                return open_pattern_stream(view, cx, &query, default_seq, policy);
            }
            Self::TemporalPattern(prepared) => {
                let query = prepared
                    .bind_parameters(params)
                    .map_err(QueryError::TemporalText)?;
                return open_pattern_stream(view, cx, query.pattern(), query.as_of(), policy);
            }
            Self::Set(prepared) => {
                let query = prepared
                    .bind_parameters(params)
                    .map_err(QueryError::SetText)?;
                let pull = query
                    .row_pull()
                    .or_else(|| query.vertex_graph_row_pull())
                    .or_else(|| query.edge_row_pull())
                    .ok_or(QueryError::StreamingUnsupported {
                        facade: self.facade_class(),
                    })?;
                (pull, query.columns().to_vec(), default_seq)
            }
            Self::TemporalSet(prepared) => {
                let query = prepared
                    .bind_parameters(params)
                    .map_err(QueryError::TemporalSetText)?;
                let pull = query
                    .query()
                    .row_pull()
                    .or_else(|| query.query().vertex_graph_row_pull())
                    .or_else(|| query.query().edge_row_pull())
                    .ok_or(QueryError::StreamingUnsupported {
                        facade: self.facade_class(),
                    })?;
                (pull, query.query().columns().to_vec(), query.as_of())
            }
            _ => {
                return Err(QueryError::StreamingUnsupported {
                    facade: self.facade_class(),
                });
            }
        };
        let (_, cursor) = open_pattern_stream(view, cx, pull.pattern(), as_of, policy)?;
        let cursor = match cursor {
            ScanCursor::Vertex(cursor) => ScanCursor::ProjectedVertex(Box::new((*cursor, pull))),
            ScanCursor::Edge(cursor) => ScanCursor::ProjectedEdge(Box::new((*cursor, pull))),
            _ => {
                return Err(QueryError::StreamingUnsupported {
                    facade: self.facade_class(),
                });
            }
        };
        Ok((columns, cursor))
    }
}

// Structural, deterministic dispatch, not a probe-and-fallback planner. Each
// existing host opener owns exact-frontier admission, full physical validation
// and its QueryCx source. Even LIMIT 0 cannot mask an unsupported edge shape.
#[allow(clippy::type_complexity)]
fn open_pattern_stream<'q>(
    view: &EmbeddedReadView,
    cx: &'q QueryCx,
    query: &PreparedGraphPattern<GraphValueRow>,
    as_of: CommitSeq,
    policy: GqlQueryPolicy,
) -> Result<
    (
        Vec<String>,
        ScanCursor<
            impl VertexScanSource<Error = ReadError> + 'q + use<'q>,
            impl FnMut() -> Result<(), Cancel> + 'q + use<'q>,
            impl EdgeScanSource<Error = ReadError> + 'q + use<'q>,
            impl FnMut() -> Result<(), Cancel> + 'q + use<'q>,
        >,
    ),
    QueryError,
> {
    let cursor = if matches!(
        query.plan().operators().first(),
        Some(GlaOperator::ScanEdges { .. })
    ) {
        ScanCursor::Edge(Box::new(
            view.stream_graph_edges_governed_at(cx, query, as_of, policy)
                .map_err(QueryError::EdgeStream)?,
        ))
    } else {
        ScanCursor::Vertex(Box::new(
            view.stream_graph_values_governed_at(cx, query, as_of, policy)
                .map_err(QueryError::Stream)?,
        ))
    };
    Ok((query.columns().to_vec(), cursor))
}
