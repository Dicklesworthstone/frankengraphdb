//! Text entrypoints over the existing governed engines. Name resolution remains
//! caller supplied; this module neither invents a catalog nor grants authority.

use crate::{Database, GqlError, WriteTxn, WriteTxnError};
use asupersync::fs::Vfs;
use fgdb_delta_types::{ElementId, RelationId};
use fgdb_gql::algebra::GraphValueRow;
use fgdb_gql::*;
use fgdb_types::{CommitCx, EmbeddedTxnCompletion, QueryCx, TxnCx};

type Cancel = Box<asupersync::error::Error>;
type StatementTimeSource = dyn Fn(&QueryCx) -> Option<fgdb_types::CanonicalTimestamp> + Send + Sync;

/// A trusted host's calendar clock. It is sampled at statement binding, never
/// by an expression evaluator. The returned timestamp includes the host's
/// chosen offset or pinned timezone; the engine does not infer a calendar from
/// the runtime's process-relative timer or read the ambient wall clock.
#[derive(Clone)]
pub struct StatementClock {
    source: std::sync::Arc<StatementTimeSource>,
}

impl StatementClock {
    /// Install an explicit calendar-time authority. Returning `None` refuses
    /// the statement; it never falls back to an ambient clock.
    pub fn new(
        source: impl Fn(&QueryCx) -> Option<fgdb_types::CanonicalTimestamp> + Send + Sync + 'static,
    ) -> Self {
        Self {
            source: std::sync::Arc::new(source),
        }
    }

    /// Capture one instant for all current-time constructors in a statement.
    /// Explicitly supplied context is retained, which also lets replay avoid
    /// sampling. Statements with no current-time constructor borrow their
    /// arguments unchanged and spend no clock observation.
    pub fn capture_parameters<'p>(
        &self,
        cx: &QueryCx,
        text: &str,
        params: &'p GqlParameters,
    ) -> Result<std::borrow::Cow<'p, GqlParameters>, StatementTimeError> {
        self.capture_if_required(cx, fgdb_gql::statement_time_required(text), params)
    }

    /// Bind a fresh observation to an already prepared template without
    /// reparsing its statement or retaining a preparation-time value.
    pub fn capture_for_template<'p>(
        &self,
        cx: &QueryCx,
        schema: &[GqlParameterSpec],
        params: &'p GqlParameters,
    ) -> Result<std::borrow::Cow<'p, GqlParameters>, StatementTimeError> {
        self.capture_if_required(
            cx,
            schema.iter().any(GqlParameterSpec::is_statement_time),
            params,
        )
    }

    fn capture_if_required<'p>(
        &self,
        cx: &QueryCx,
        required: bool,
        params: &'p GqlParameters,
    ) -> Result<std::borrow::Cow<'p, GqlParameters>, StatementTimeError> {
        if params.statement_time().is_some() || !required {
            return Ok(std::borrow::Cow::Borrowed(params));
        }
        cx.checkpoint().map_err(StatementTimeError::Cancelled)?;
        let instant = (self.source)(cx);
        // The host callback can itself encounter cancellation. No bound value
        // or graph observation escapes after that boundary.
        cx.checkpoint().map_err(StatementTimeError::Cancelled)?;
        let instant = instant.ok_or(StatementTimeError::Unavailable)?;
        params
            .clone()
            .with_statement_time(instant)
            .map(std::borrow::Cow::Owned)
            .map_err(StatementTimeError::Parameter)
    }
}

impl core::fmt::Debug for StatementClock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("StatementClock([HOST AUTHORITY])")
    }
}

/// A host calendar observation was unavailable, cancelled, or could not fit
/// the same bounded argument transcript that carries ordinary parameters.
#[derive(Debug)]
pub enum StatementTimeError {
    Unavailable,
    Cancelled(Cancel),
    Parameter(GqlParameterError),
}

impl core::fmt::Display for StatementTimeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unavailable => f.write_str("statement calendar-time authority is unavailable"),
            Self::Cancelled(error) => error.fmt(f),
            Self::Parameter(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for StatementTimeError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Unavailable => None,
            Self::Cancelled(error) => Some(error.as_ref()),
            Self::Parameter(error) => Some(error),
        }
    }
}

/// Narrowed sessions accept parameter data, not a replacement calendar
/// authority. Discard request-provided context before consulting the trusted
/// host clock. Replay uses the privileged owner path and its recorded context.
pub(crate) fn capture_authorized_statement_parameters<'p>(
    clock: Option<&StatementClock>,
    cx: &QueryCx,
    required: bool,
    params: &'p GqlParameters,
) -> Result<std::borrow::Cow<'p, GqlParameters>, StatementTimeError> {
    if params.statement_time().is_none() {
        return clock.map_or_else(
            || Ok(std::borrow::Cow::Borrowed(params)),
            |clock| clock.capture_if_required(cx, required, params),
        );
    }
    let mut ordinary = params.clone();
    ordinary.clear_statement_time();
    if let Some(clock) = clock {
        ordinary = clock
            .capture_if_required(cx, required, &ordinary)?
            .into_owned();
    }
    Ok(std::borrow::Cow::Owned(ordinary))
}

#[path = "query_aggregate_stream.rs"]
mod aggregate_stream;
#[path = "query_authorized.rs"]
pub(crate) mod authorized;
#[path = "query_beacon.rs"]
mod beacon;
#[path = "query_catalog.rs"]
mod catalog;
#[path = "query_diff.rs"]
mod diff;
#[path = "query_explain.rs"]
mod explain;
#[path = "query_prism.rs"]
mod prism;
#[path = "query_read_cache.rs"]
mod read_cache;
#[path = "query_view.rs"]
mod view;
pub use crate::gql_cert::NativeResultCertificate;
pub use aggregate_stream::NativeAggregateCursor;
pub use authorized::{
    AuthorizedAggregateCursor, AuthorizedAggregateOrderExecution, AuthorizedAggregateSpoolCursor,
    AuthorizedAsyncAggregateCursor, AuthorizedAsyncRowCursor, AuthorizedBeaconIndex,
    AuthorizedBufferedError, AuthorizedBufferedGraphOutput, AuthorizedBufferedOutputGuard,
    AuthorizedBufferedQueryRow, AuthorizedBufferedReadSource, AuthorizedBufferedReadStatement,
    AuthorizedBufferedReadTransaction, AuthorizedBufferedRowCursor, AuthorizedDifferenceCursor,
    AuthorizedDifferenceExecution, AuthorizedOrderExecution, AuthorizedOrderedReadSession,
    AuthorizedPreparedFnxCall, AuthorizedPreparedRead, AuthorizedReadOutput, AuthorizedReadSession,
    AuthorizedReadTransaction, AuthorizedRowCursor, AuthorizedSealedReadSession,
    AuthorizedSendAggregateCursor, AuthorizedSendRowCursor, AuthorizedSortLimits,
    AuthorizedSpoolCursor,
};
pub(crate) use beacon::procedure::{
    EndpointFilter, HybridSearch, is_hybrid, privileged as hybrid_procedure,
    privileged_with_registry as hybrid_procedure_with_registry, refuse as hybrid_refusal,
};
pub use beacon::procedure::{HYBRID_SEARCH_OUTPUTS, HybridCallError};
pub(crate) use beacon::{BeaconQueryIndexes, BeaconRegistry};
pub use beacon::{
    MAX_MAINTAINED_BEACON_INDEXES, MaintainedBeaconError, MaintainedBeaconFailure,
    MaintainedBeaconIndex, MaintainedBeaconStatus, PinnedIndex, RefreshReport, ResidentIndex,
    ResidentIndexError,
};
pub(crate) use catalog::{
    catalog_procedure, is_catalog, privileged as catalog_procedure_privileged,
};
pub use explain::{ExplainRow, NativeExplainCertificate, PreparedNativeRead, ReplayRefusal};
use explain::{explain_prefix, explain_result};
pub(crate) use prism::{
    BufferedProjectionCache, BufferedSealedCache, CooperativeSealedBuild, ImmediateSealedBuild,
    PROJECTION_CACHE_BYTES, ProcedureRowSink, ProcedureRows, ProjectionRequest,
    RetainedSealedProjection, SEALED_CACHE_BYTES, SealedBuild, SealedProjectionRequest,
    SealedProjectionSource, SealedSourceUsage, bind_procedure, charge_sealed_usage, fnx_procedure,
    fnx_procedure_rows, procedure_failure, procedure_options, push_staged as push_prism_staged,
    sealed_usage_count, source_control as prism_source_control,
};
pub use prism::{ProcedureError, SealedProjectionOpenError, SealedQueryError, SealedReadView};
pub(crate) use read_cache::ReadCaches;
pub use read_cache::{ReadCacheLimits, ReadCacheStatus, ReadCacheUsage};
pub use view::{
    NativeAggregateSpool, NativeAggregateSpoolCursor, NativeAggregateSpoolDifference,
    NativeAggregateSpoolError, NativeAggregateSpoolRow, NativeResultSpool, NativeSpoolCursor,
    NativeSpoolDifference, NativeSpoolError, PreparedBufferedAggregate, PreparedBufferedOrder,
    PreparedBufferedSealedAggregate, PreparedBufferedSealedOrder,
};

/// Lossless cells: identity/scalar values, counts, wide integer sums and exact
/// averages retain their native domains instead of narrowing to scalar Int.
pub type QueryValue = GraphAggregateValue;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueryResult {
    /// Read results or explicit write RETURN rows. Transaction-local write rows
    /// are not a durability acknowledgment; the caller must still finish.
    Rows {
        columns: Vec<String>,
        rows: Vec<Vec<QueryValue>>,
    },
    /// None means staged in the caller's still-open transaction, not committed.
    Write {
        receipt: GraphWriteProgramReceipt,
        completion: Option<EmbeddedTxnCompletion>,
    },
}

/// Original engine errors remain inspectable, including budget and source
/// refusal. Unsupported includes structural parser diagnostics, never values.
#[derive(Debug)]
pub enum QueryError {
    StatementTime(StatementTimeError),
    /// Signature, scope, expiry, retirement, or signed-budget refusal.
    Authorization(fgdb_warden::Error),
    /// A native read could not admit its database generation or revision.
    Read(crate::ReadError),
    Unsupported {
        diagnostics: Vec<String>,
    },
    /// The furthest-progressing native parser, retaining its original error.
    Refused {
        facade: crate::NativeReadClass,
        source: Box<QueryError>,
    },
    PatternText(GraphPatternTextError),
    SetText(GraphSetTextError),
    PipelineText(GraphPipelineAggregateTextError),
    TemporalText(GraphTemporalTextError),
    TemporalSetText(GraphTemporalSetTextError),
    Pattern(GqlQueryError<GqlError, Cancel>),
    Aggregate(GqlQueryError<GraphAggregateError<GqlError>, Cancel>),
    Set(GqlQueryError<GraphSetExecutionError<GqlError>, Cancel>),
    /// Opening a pull query failed in the existing governed scan compiler or
    /// source. Later pull errors remain the cursor's native typed errors.
    Stream(GqlQueryError<fgdb_gql::stream::VertexScanError<crate::ReadError>, Cancel>),
    /// Identified-edge stream preparation/source refusal retains its own typed
    /// error. A failed edge plan is never retried as a vertex or eager query.
    EdgeStream(GqlQueryError<fgdb_gql::edge_stream::EdgeScanError<crate::ReadError>, Cancel>),
    /// Native aggregate preparation cannot discard unsupported operators.
    AggregateStreamPlan(fgdb_gql::stream::aggregate::VertexAggregateBuildError),
    /// Source/frontier/context refusal while opening a vertex aggregate.
    /// Late failures preserve the cause inside the cursor's ScanError sum.
    AggregateStream(fgdb_gql::stream::aggregate::VertexAggregateError<crate::ReadError, Cancel>),
    /// Fixed-edge aggregate compilation failed before source access.
    EdgeAggregateStreamPlan(fgdb_gql::edge_stream::aggregate::EdgeAggregateBuildError),
    /// The selected edge aggregate source/frontier/context refused opening.
    EdgeAggregateStream(
        fgdb_gql::edge_stream::aggregate::EdgeAggregateError<crate::ReadError, Cancel>,
    ),
    /// This native class has no pull specialization. Never collect an eager
    /// result and misrepresent its iterator as a streaming execution.
    StreamingUnsupported {
        facade: crate::NativeReadClass,
    },
    /// Ownership or lifecycle refused before transaction-read preparation.
    Transaction(Box<WriteTxnError>),
    TransactionPattern(Box<GqlQueryError<WriteTxnError, Cancel>>),
    TransactionAggregate(Box<GqlQueryError<GraphAggregateError<WriteTxnError>, Cancel>>),
    TransactionSet(Box<GqlQueryError<GraphSetExecutionError<WriteTxnError>, Cancel>>),
}
impl QueryError {
    /// Parser positions refer to the text passed to preparation. Restore the
    /// EXPLAIN prefix first, then any host map-field substitutions in that text.
    fn original_text(mut self, prefix: usize, lowered: Option<&GqlMapArgumentText>) -> Self {
        if prefix == 0 && lowered.is_none() {
            return self;
        }
        let mut source = &mut self;
        while let Self::Refused { source: inner, .. } = source {
            source = inner;
        }
        let offset = match source {
            Self::PatternText(e) => &mut e.offset,
            Self::SetText(e) => &mut e.offset,
            Self::PipelineText(e) => &mut e.offset,
            Self::TemporalText(e) => &mut e.offset,
            Self::TemporalSetText(e) => &mut e.offset,
            _ => return self,
        };
        let generated = prefix + *offset;
        *offset = lowered.map_or(generated, |text| text.original_offset(generated));
        self
    }
}

impl core::fmt::Display for QueryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::StatementTime(error) => error.fmt(f),
            Self::Authorization(error) => error.fmt(f),
            Self::Read(error) => error.fmt(f),
            Self::Unsupported { diagnostics } => {
                write!(f, "unsupported query construct: {}", diagnostics.join("; "))
            }
            // The furthest-progressing parser's own refusal: its byte and
            // reason, which need not be an unsupported construct.
            Self::Refused { source, .. } => source.fmt(f),
            Self::PatternText(e) => e.fmt(f),
            Self::SetText(e) => e.fmt(f),
            Self::PipelineText(e) => e.fmt(f),
            Self::TemporalText(e) => e.fmt(f),
            Self::TemporalSetText(e) => e.fmt(f),
            Self::Pattern(e) => e.fmt(f),
            Self::Aggregate(e) => e.fmt(f),
            Self::Set(e) => e.fmt(f),
            Self::Stream(e) => e.fmt(f),
            Self::EdgeStream(e) => e.fmt(f),
            Self::AggregateStreamPlan(e) => e.fmt(f),
            Self::AggregateStream(e) => e.fmt(f),
            Self::EdgeAggregateStreamPlan(e) => e.fmt(f),
            Self::EdgeAggregateStream(e) => e.fmt(f),
            Self::StreamingUnsupported { facade } => {
                write!(f, "native {facade:?} read has no supported pull execution")
            }
            Self::Transaction(e) => e.fmt(f),
            Self::TransactionPattern(e) => e.fmt(f),
            Self::TransactionAggregate(e) => e.fmt(f),
            Self::TransactionSet(e) => e.fmt(f),
        }
    }
}
impl core::error::Error for QueryError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::StatementTime(error) => Some(error),
            Self::Authorization(error) => Some(error),
            Self::Read(error) => Some(error),
            Self::Refused { source, .. } => Some(source.as_ref()),
            Self::Stream(error) => Some(error),
            Self::EdgeStream(error) => Some(error),
            Self::AggregateStreamPlan(error) => Some(error),
            Self::AggregateStream(error) => Some(error),
            Self::EdgeAggregateStreamPlan(error) => Some(error),
            Self::EdgeAggregateStream(error) => Some(error),
            Self::Transaction(error) => Some(error.as_ref()),
            Self::TransactionPattern(error) => Some(error.as_ref()),
            Self::TransactionAggregate(error) => Some(error.as_ref()),
            Self::TransactionSet(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub enum QueryWriteError<A> {
    StatementTime(StatementTimeError),
    Prepare(GraphWriteScriptError),
    /// A recognized UNWIND mutation failed whole-input admission/binding.
    UnwindBinding(fgdb_gql::unwind_write::GraphUnwindWriteError),
    Execute(GraphWriteScriptExecutionError<WriteTxnError, A, Cancel>),
    /// CREATE/INSERT RETURN is a single native query, not a no-result script.
    InsertText(GraphInsertTextError),
    Insert(GqlQueryError<GraphInsertQueryError<WriteTxnError, A>, Cancel>),
    /// MATCH-selected SET/REMOVE/DETACH DELETE RETURN retains the mutation
    /// query's preparation and execution errors, never a script fallback.
    MutationText(GraphMutationTextError),
    Mutation(GqlQueryError<GraphMutationQueryError<WriteTxnError>, Cancel>),
    /// Vertex MERGE RETURN includes the selected branch, trailing actions and
    /// post-clause result. Completion errors retain their original meaning.
    VertexUpsertText(GraphVertexUpsertTextError),
    VertexUpsert(GqlQueryError<GraphVertexUpsertError<WriteTxnError, A>, Cancel>),
    /// Relationship MERGE RETURN: one row per selected row and resolved edge,
    /// read from the staged graph (fgdb-at06q).
    EdgeMergeText(GraphEdgeMergeTextError),
    EdgeMerge(GqlQueryError<GraphEdgeMergeQueryError<WriteTxnError, A>, Cancel>),
    /// Relationship ON/SET RETURN preserves every input occurrence and parallel
    /// match, retaining native action, result and completion errors.
    EdgeUpsertText(GraphEdgeUpsertTextError),
    EdgeUpsert(GqlQueryError<GraphEdgeUpsertQueryError<WriteTxnError, A>, Cancel>),
    /// A chained write (fgdb-cpny9): the failing step's own family error.
    ChainText(GraphWriteChainTextError),
    Chain(GqlQueryError<GraphWriteChainError<WriteTxnError, A>, Cancel>),
}
impl<A: core::fmt::Display> core::fmt::Display for QueryWriteError<A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::StatementTime(error) => error.fmt(f),
            Self::Prepare(e) => e.fmt(f),
            Self::UnwindBinding(e) => e.fmt(f),
            Self::Execute(e) => e.fmt(f),
            Self::InsertText(e) => e.fmt(f),
            Self::Insert(e) => e.fmt(f),
            Self::MutationText(e) => e.fmt(f),
            Self::Mutation(e) => e.fmt(f),
            Self::VertexUpsertText(e) => e.fmt(f),
            Self::VertexUpsert(e) => e.fmt(f),
            Self::EdgeMergeText(e) => e.fmt(f),
            Self::EdgeMerge(e) => e.fmt(f),
            Self::EdgeUpsertText(e) => e.fmt(f),
            Self::EdgeUpsert(e) => e.fmt(f),
            Self::ChainText(e) => e.fmt(f),
            Self::Chain(e) => e.fmt(f),
        }
    }
}
impl<A: core::error::Error + 'static> core::error::Error for QueryWriteError<A> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::StatementTime(error) => Some(error),
            Self::Prepare(error) => Some(error),
            Self::UnwindBinding(error) => Some(error),
            Self::Execute(error) => Some(error),
            Self::InsertText(error) => Some(error),
            Self::Insert(error) => Some(error),
            Self::MutationText(error) => Some(error),
            Self::Mutation(error) => Some(error),
            Self::VertexUpsertText(error) => Some(error),
            Self::VertexUpsert(error) => Some(error),
            Self::EdgeMergeText(error) => Some(error),
            Self::EdgeMerge(error) => Some(error),
            Self::EdgeUpsertText(error) => Some(error),
            Self::EdgeUpsert(error) => Some(error),
            Self::ChainText(error) => Some(error),
            Self::Chain(error) => Some(error),
        }
    }
}
impl<A> From<NativeGraphWriteBindError> for QueryWriteError<A> {
    fn from(error: NativeGraphWriteBindError) -> Self {
        match error {
            NativeGraphWriteBindError::ScriptPreparation(error) => Self::Prepare(error),
            NativeGraphWriteBindError::ScriptBinding(error) => {
                Self::Execute(GraphWriteScriptExecutionError::Binding(error))
            }
            NativeGraphWriteBindError::Unwind(error) => Self::UnwindBinding(error),
        }
    }
}

impl<A> QueryWriteError<A> {
    /// A statement-text error of a lowered statement, at the caller's bytes.
    /// Execution errors name no statement byte and stay as they are.
    fn restored(mut self, lowered: Option<&GqlMapArgumentText>) -> Self {
        let Some(lowered) = lowered else {
            return self;
        };
        match &mut self {
            Self::Prepare(error)
            | Self::Execute(GraphWriteScriptExecutionError::Binding(error)) => {
                lowered.restore(error)
            }
            Self::InsertText(error) => lowered.restore(error),
            Self::MutationText(error) => lowered.restore(error),
            Self::VertexUpsertText(error) => lowered.restore(error),
            Self::EdgeMergeText(error) => lowered.restore(error),
            Self::EdgeUpsertText(error) => lowered.restore(error),
            Self::ChainText(error) => lowered.restore(error),
            _ => {}
        }
        self
    }
}

/// A write's map arguments standing for property maps (`SET n += $props`),
/// spliced as the literal maps of their keys (fgdb-0s2pq). A bounded UNWIND
/// mutation keeps its own row-map lowering, as BoundNativeGraphWrite does.
fn map_arguments(
    text: &str,
    params: &GqlParameters,
) -> Option<(GqlMapArgumentText, GqlParameters)> {
    if matches!(
        fgdb_gql::unwind_write::GraphUnwindWriteText::requires_computed_map_input(text),
        Ok(true)
    ) {
        // Computed MATCH maps keep the native relation's complete input bag,
        // including heterogeneous keys and simultaneous duplicate targets.
        return GqlMapArgumentText::lower_fields(text, params);
    }
    if matches!(
        fgdb_gql::unwind_write::GraphUnwindWriteText::parse_if_supported(text),
        Ok(Some(_))
    ) {
        // The existing scalar batch compiler can retain its one-staging
        // proof for uniform root-row maps. The shared map lowerer proves the
        // key set and lexical sites; native parsing proves the flat profile.
        // Collection-valued, heterogeneous, empty or dynamic inputs keep the
        // complete map under the native row-relation owner.
        let scalar_rows = params.parameter_types().all(|(name, kind)| {
            if kind != GqlParameterType::List {
                return true;
            }
            matches!(params.get(name), Some(fgdb_gql::GqlParameterValue::List(rows))
                if !rows.values().is_empty() && rows.values().iter().all(|row| {
                    matches!(row, fgdb_gql::algebra::GraphValue::Map { values, .. }
                        if values.iter().all(|value| matches!(value, fgdb_gql::algebra::GraphValue::Scalar(_))))
                }))
        });
        if scalar_rows
            && let Some((lowered, arguments)) = GqlMapArgumentText::lower(text, params)
            && matches!(
                fgdb_gql::unwind_write::GraphUnwindWriteText::parse_if_supported(lowered.text()),
                Ok(Some(_))
            )
        {
            return Some((lowered, arguments));
        }
        return None;
    }
    GqlMapArgumentText::lower(text, params)
}

// Both public write entrypoints must bind the same native query. The parser,
// not a text rewrite, owns statement framing, scopes and parameter occurrence
// tables. Scalar and collection arguments may appear only in RETURN. Keep
// their declared kinds, while numeric and pagination roles retain inference.
fn write_return_declarations(params: &GqlParameters) -> Vec<(&str, GqlParameterType)> {
    params
        .parameter_types()
        .filter(|(_, kind)| {
            matches!(
                kind,
                GqlParameterType::Scalar(_) | GqlParameterType::List | GqlParameterType::Map
            )
        })
        .collect()
}

fn prepare_insert_return(
    text: &str,
    params: &GqlParameters,
    resolver: impl GraphSymbolResolver,
    relation: RelationId,
) -> Result<PreparedGraphInsertQuery, GraphInsertTextError> {
    let declarations = write_return_declarations(params);
    PreparedGraphInsertQueryText::prepare_with_parameter_types(
        text,
        relation,
        &declarations,
        resolver,
    )?
    .bind_parameters(params)
}

/// `CREATE ... WITH ... CREATE ... [RETURN ...]` (fgdb-cpny9): every step is
/// prepared and bound before any executes.
fn prepare_write_chain(
    text: &str,
    params: &GqlParameters,
    resolver: impl GraphSymbolResolver,
    relation: RelationId,
) -> Result<PreparedGraphWriteChain, GraphWriteChainTextError> {
    let declarations = write_return_declarations(params);
    PreparedGraphWriteChainText::prepare_statement_with_parameter_types(
        text,
        relation,
        &declarations,
        resolver,
    )?
    .bind_parameters(params)
}

fn prepare_mutation_return(
    text: &str,
    params: &GqlParameters,
    resolver: impl GraphSymbolResolver,
    relation: RelationId,
) -> Result<PreparedGraphMutationQuery, GraphMutationTextError> {
    let declarations = write_return_declarations(params);
    PreparedGraphMutationQueryText::prepare_with_parameter_types(
        text,
        relation,
        &declarations,
        resolver,
    )?
    .bind_parameters(params)
}

fn prepare_vertex_upsert_return(
    text: &str,
    params: &GqlParameters,
    resolver: impl GraphSymbolResolver,
    relation: RelationId,
) -> Result<PreparedGraphVertexUpsertQuery, GraphVertexUpsertTextError> {
    let declarations = write_return_declarations(params);
    PreparedGraphVertexUpsertQueryText::prepare_with_parameter_types(
        text,
        relation,
        &declarations,
        resolver,
    )?
    .bind_parameters(params)
}

fn prepare_edge_merge_return(
    text: &str,
    params: &GqlParameters,
    resolver: impl GraphSymbolResolver,
    relation: RelationId,
) -> Result<PreparedGraphEdgeMergeQuery, GraphEdgeMergeTextError> {
    let declarations = write_return_declarations(params);
    PreparedGraphEdgeMergeQueryText::prepare_with_parameter_types(
        text,
        relation,
        &declarations,
        resolver,
    )?
    .bind_parameters(params)
}

fn prepare_edge_upsert_return(
    text: &str,
    params: &GqlParameters,
    resolver: impl GraphSymbolResolver,
    relation: RelationId,
) -> Result<PreparedGraphEdgeUpsertQuery, GraphEdgeUpsertTextError> {
    let declarations = write_return_declarations(params);
    PreparedGraphEdgeUpsertQueryText::prepare_with_parameter_types(
        text,
        relation,
        &declarations,
        resolver,
    )?
    .bind_parameters(params)
}

pub(crate) fn values(columns: Vec<String>, rows: Vec<GraphValueRow>) -> QueryResult {
    QueryResult::Rows {
        columns,
        rows: rows
            .into_iter()
            .map(|row| {
                row.values()
                    .iter()
                    .cloned()
                    .map(GraphAggregateValue::Value)
                    .collect()
            })
            .collect(),
    }
}
pub(crate) fn aggregates(
    columns: Vec<String>,
    slots: &[GraphAggregateTextSlot],
    rows: Vec<GraphAggregateRow>,
) -> QueryResult {
    QueryResult::Rows {
        columns,
        rows: rows
            .into_iter()
            .map(|row| {
                slots
                    .iter()
                    .map(|slot| match *slot {
                        GraphAggregateTextSlot::GroupKey(i) => {
                            GraphAggregateValue::Value(row.keys()[i].clone())
                        }
                        GraphAggregateTextSlot::Aggregate(i) => row.values()[i].clone(),
                    })
                    .collect()
            })
            .collect(),
    }
}

impl<V: Vfs + Clone> Database<V> {
    /// Supply or withdraw the host's calendar-time capability. A fresh handle
    /// has none: embedded users can instead pass a captured instant with
    /// `GqlParameters::with_statement_time`. Pinned views keep the authority
    /// present when they were issued; templates retain no captured value.
    pub fn set_statement_clock(&mut self, clock: Option<StatementClock>) {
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

    /// Execute a read using the native parsers as the classification authority.
    /// More specific grammars precede their general forms. A successful prepare
    /// commits the classification: binding/execution failures never try another
    /// engine. Resolution (including misses) is frozen across grammar probes.
    pub fn query(
        &self,
        cx: &QueryCx,
        text: &str,
        params: &GqlParameters,
        resolver: impl GraphSymbolResolver,
        budget: GqlQueryPolicy,
    ) -> Result<QueryResult, QueryError> {
        // A record field keying a pattern is the constant it holds (fgdb-8srlm).
        let lowered = GqlMapArgumentText::lower_fields(text, params);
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
            return explain_result(listing, certificate);
        }
        PreparedNativeRead::prepare(text, params, resolver)
            .map_err(|error| error.original_text(0, lowered.as_ref().map(|(text, _)| text)))?
            .execute(self, cx, params, budget)
    }

    /// Prepare a supported native aggregate without collecting its input rows.
    /// Grouped vertex reads expose keys and aggregates through output_slots().
    /// Reuse PreparedNativeRead::stream_aggregate for repeated parameter binding.
    /// Unsupported physical shapes refuse; execution never retries eagerly.
    pub fn query_aggregate_stream<'q>(
        &self,
        cx: &'q QueryCx,
        text: &str,
        params: &GqlParameters,
        resolver: impl GraphSymbolResolver,
        policy: GqlQueryPolicy,
    ) -> Result<NativeAggregateCursor<'q>, QueryError> {
        let lowered = GqlMapArgumentText::lower_fields(text, params);
        let (text, params) = lowered
            .as_ref()
            .map_or((text, params), |(lowered, derived)| {
                (lowered.text(), derived)
            });
        PreparedNativeRead::prepare(text, params, resolver)?
            .stream_aggregate(self, cx, params, policy)
    }

    /// Autocommit counterpart. Purpose contexts, relation coordinate and identity
    /// allocator remain explicit, exactly as in the existing native script API.
    /// Ordinary scripts and expanded UNWIND batches share one work budget.
    /// CREATE/INSERT, MATCH-selected mutation, vertex MERGE and relationship
    /// MERGE RETURN produce Rows only after native transaction finish succeeds. Writes without RETURN
    /// retain their Write receipt. Statement-specific native classifiers own
    /// dispatch; comments, literals and names are never substring-scanned here.
    /// A RETURN failure is never retried as a script or as a read. Multi-statement RETURN
    /// scripts are refused rather than executing a prefix and dropping rows.
    /// One bounded UNWIND MERGE/MATCH mutation binds every map row before the
    /// ordinary atomic executor starts. Its rows share the whole program budget
    /// and its errors retain input-record coordinates; no per-row commit occurs.
    /// Relationship ON/SET RETURN preserves every MATCH occurrence and parallel
    /// match, using one atomic bulk executor and the original allocator row IDs.
    /// Vertex MERGE RETURN/WITH processes every matching target, or creates
    /// one vertex when absent. Explicit unique typed entrypoints stay unique.
    #[allow(clippy::too_many_arguments)]
    // Returns once per statement/script and wraps the script execution error,
    // whose record location plus program error is deliberate (write_scripts).
    #[allow(clippy::result_large_err)]
    pub async fn query_write<A>(
        &mut self,
        txcx: &TxnCx,
        cx: &QueryCx,
        commit_cx: &CommitCx,
        text: &str,
        params: &GqlParameters,
        resolver: impl GraphSymbolResolver,
        relation: RelationId,
        budget: GraphWriteProgramPolicy,
        allocate: impl FnMut(GraphWriteIdentityRequest) -> Result<ElementId, A>,
    ) -> Result<QueryResult, QueryWriteError<A>> {
        let captured = self
            .statement_clock
            .as_ref()
            .map_or_else(
                || Ok(std::borrow::Cow::Borrowed(params)),
                |clock| clock.capture_parameters(cx, text, params),
            )
            .map_err(QueryWriteError::StatementTime)?;
        let params = captured.as_ref();
        let lowered = map_arguments(text, params);
        let (text, params) = lowered
            .as_ref()
            .map_or((text, params), |(lowered, derived)| {
                (lowered.text(), derived)
            });
        let lowered = lowered.as_ref().map(|(lowered, _)| lowered);
        // A computed whole-map write names its argument maps' keys even
        // through a function resolver, whichever compiler takes it.
        let resolver = fgdb_gql::ArgumentCatalog::new(resolver, text, params);
        self.query_write_text(
            txcx, cx, commit_cx, text, params, resolver, relation, budget, allocate,
        )
        .await
        .map_err(|error| error.restored(lowered))
    }

    /// `query_write` over a statement whose map arguments are spliced.
    #[allow(clippy::too_many_arguments, clippy::result_large_err)]
    async fn query_write_text<A>(
        &mut self,
        txcx: &TxnCx,
        cx: &QueryCx,
        commit_cx: &CommitCx,
        text: &str,
        params: &GqlParameters,
        resolver: impl GraphSymbolResolver,
        relation: RelationId,
        budget: GraphWriteProgramPolicy,
        mut allocate: impl FnMut(GraphWriteIdentityRequest) -> Result<ElementId, A>,
    ) -> Result<QueryResult, QueryWriteError<A>> {
        // A chain claims its text before CREATE RETURN, whose classifier
        // would otherwise see the final RETURN of a multi-write statement.
        if PreparedGraphWriteChainText::is_chain(text).map_err(QueryWriteError::InsertText)?
            || fgdb_gql::unwind_write::GraphUnwindWriteText::has_empty_input(
                text,
                params,
                fgdb_gql::PreparedGraphWriteScript::MAX_BATCH_STATEMENTS,
            )
            .map_err(QueryWriteError::UnwindBinding)?
        {
            let chain = prepare_write_chain(text, params, resolver, relation)
                .map_err(QueryWriteError::ChainText)?;
            let columns = chain.columns().to_vec();
            let (_, rows, receipt, completion) = self
                .execute_graph_write_chain_autocommit_governed(
                    txcx,
                    cx,
                    commit_cx,
                    &chain,
                    budget.insertion_policy(),
                    |request| {
                        allocate(GraphWriteIdentityRequest {
                            statement: 0,
                            request,
                        })
                    },
                )
                .await
                .map_err(QueryWriteError::Chain)?;
            return Ok(if chain.returns_rows() {
                values(columns, rows.value)
            } else {
                QueryResult::Write {
                    receipt,
                    completion: Some(completion),
                }
            });
        }
        if PreparedGraphInsertQueryText::has_return_clause(text)
            .map_err(QueryWriteError::InsertText)?
        {
            let query = prepare_insert_return(text, params, resolver, relation)
                .map_err(QueryWriteError::InsertText)?;
            let columns = query.columns().to_vec();
            let (_, rows, _) = self
                .execute_graph_insert_query_autocommit_governed(
                    txcx,
                    cx,
                    commit_cx,
                    &query,
                    budget.insertion_policy(),
                    |request| {
                        allocate(GraphWriteIdentityRequest {
                            statement: 0,
                            request,
                        })
                    },
                )
                .await
                .map_err(QueryWriteError::Insert)?;
            return Ok(values(columns, rows.value));
        }
        if PreparedGraphMutationQueryText::has_return_clause(text)
            .map_err(QueryWriteError::MutationText)?
        {
            let query = prepare_mutation_return(text, params, resolver, relation)
                .map_err(QueryWriteError::MutationText)?;
            let columns = query.columns().to_vec();
            let (_, rows, _) = self
                .execute_graph_mutation_query_autocommit_governed(
                    txcx,
                    cx,
                    commit_cx,
                    &query,
                    budget.mutations,
                )
                .await
                .map_err(QueryWriteError::Mutation)?;
            return Ok(values(columns, rows.value));
        }
        if PreparedGraphVertexUpsertQueryText::has_return_clause(text)
            .map_err(QueryWriteError::VertexUpsertText)?
        {
            let query = prepare_vertex_upsert_return(text, params, resolver, relation)
                .map_err(QueryWriteError::VertexUpsertText)?;
            let columns = query.columns().to_vec();
            let (_, rows, _) = self
                .execute_graph_vertex_upserts_query_autocommit_governed(
                    txcx,
                    cx,
                    commit_cx,
                    &query,
                    budget.vertex_upsert_policy(),
                    |request| {
                        allocate(GraphWriteIdentityRequest {
                            statement: 0,
                            request,
                        })
                    },
                )
                .await
                .map_err(QueryWriteError::VertexUpsert)?;
            return Ok(values(columns, rows.value));
        }
        if PreparedGraphEdgeUpsertQueryText::has_return_clause(text)
            .map_err(QueryWriteError::EdgeUpsertText)?
        {
            let query = prepare_edge_upsert_return(text, params, resolver, relation)
                .map_err(QueryWriteError::EdgeUpsertText)?;
            let columns = query.columns().to_vec();
            let (_, rows, _) = self
                .execute_graph_edge_upserts_query_autocommit_governed(
                    txcx,
                    cx,
                    commit_cx,
                    &query,
                    budget.edge_upsert_policy(),
                    |request| {
                        allocate(GraphWriteIdentityRequest {
                            statement: 0,
                            request,
                        })
                    },
                )
                .await
                .map_err(QueryWriteError::EdgeUpsert)?;
            return Ok(values(columns, rows.value));
        }
        if PreparedGraphEdgeMergeQueryText::has_return_clause(text)
            .map_err(QueryWriteError::EdgeMergeText)?
        {
            let query = prepare_edge_merge_return(text, params, resolver, relation)
                .map_err(QueryWriteError::EdgeMergeText)?;
            let columns = query.columns().to_vec();
            let (_, rows, _) = self
                .execute_graph_edge_merge_query_autocommit_governed(
                    txcx,
                    cx,
                    commit_cx,
                    &query,
                    budget.edge_merge_policy(),
                    |request| {
                        allocate(GraphWriteIdentityRequest {
                            statement: 0,
                            request,
                        })
                    },
                )
                .await
                .map_err(QueryWriteError::EdgeMerge)?;
            return Ok(values(columns, rows.value));
        }
        // The resolver itself, not a closure over it: the write's temporal
        // constructors need its pinned tzdb (fgdb-txbg9).
        let bound = BoundNativeGraphWrite::bind_with_resolver(text, params, relation, resolver)
            .map_err(QueryWriteError::from)?;
        let (receipt, completion) = self
            .execute_graph_write_program_returning_autocommit_governed(
                txcx,
                cx,
                commit_cx,
                bound.program(),
                budget,
                allocate,
            )
            .await
            .map_err(|error| QueryWriteError::Execute(bound.execution_error(error)))?;
        Ok(QueryResult::Write {
            receipt,
            completion: Some(completion),
        })
    }
}

impl WriteTxn {
    /// Stage a native statement/script atomically inside this transaction.
    /// The caller alone decides when to finish the outer transaction. Explicit
    /// CREATE/INSERT, MATCH-selected mutation, vertex MERGE and relationship
    /// MERGE RETURN produce transaction-local Rows, not a durability
    /// acknowledgment. Native query
    /// engines admit the complete result before accepting the statement;
    /// errors preserve earlier staged effects and their read dependencies.
    /// Result pagination never limits effects or hides a failing expression.
    /// Relationship ON/SET RETURN processes the complete occurrence bag before
    /// projection or WITH; a late failure restores the prior staged prefix.
    /// Returning vertex MERGE uses the same all-target semantics as the
    /// autocommit API; output limits never choose which targets are updated.
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::result_large_err)] // once-per-statement report, as above
    pub fn query_write<V: Vfs + Clone, A>(
        &mut self,
        database: &mut Database<V>,
        cx: &QueryCx,
        text: &str,
        params: &GqlParameters,
        resolver: impl GraphSymbolResolver,
        relation: RelationId,
        budget: GraphWriteProgramPolicy,
        allocate: impl FnMut(GraphWriteIdentityRequest) -> Result<ElementId, A>,
    ) -> Result<QueryResult, QueryWriteError<A>> {
        let captured = database
            .statement_clock
            .as_ref()
            .map_or_else(
                || Ok(std::borrow::Cow::Borrowed(params)),
                |clock| clock.capture_parameters(cx, text, params),
            )
            .map_err(QueryWriteError::StatementTime)?;
        let params = captured.as_ref();
        let lowered = map_arguments(text, params);
        let (text, params) = lowered
            .as_ref()
            .map_or((text, params), |(lowered, derived)| {
                (lowered.text(), derived)
            });
        let lowered = lowered.as_ref().map(|(lowered, _)| lowered);
        // As Database::query_write: argument map keys name computed maps.
        let resolver = fgdb_gql::ArgumentCatalog::new(resolver, text, params);
        self.query_write_text(
            database, cx, text, params, resolver, relation, budget, allocate,
        )
        .map_err(|error| error.restored(lowered))
    }

    /// `query_write` over a statement whose map arguments are spliced.
    #[allow(clippy::too_many_arguments, clippy::result_large_err)]
    fn query_write_text<V: Vfs + Clone, A>(
        &mut self,
        database: &mut Database<V>,
        cx: &QueryCx,
        text: &str,
        params: &GqlParameters,
        resolver: impl GraphSymbolResolver,
        relation: RelationId,
        budget: GraphWriteProgramPolicy,
        mut allocate: impl FnMut(GraphWriteIdentityRequest) -> Result<ElementId, A>,
    ) -> Result<QueryResult, QueryWriteError<A>> {
        if PreparedGraphWriteChainText::is_chain(text).map_err(QueryWriteError::InsertText)?
            || fgdb_gql::unwind_write::GraphUnwindWriteText::has_empty_input(
                text,
                params,
                fgdb_gql::PreparedGraphWriteScript::MAX_BATCH_STATEMENTS,
            )
            .map_err(QueryWriteError::UnwindBinding)?
        {
            let chain = prepare_write_chain(text, params, resolver, relation)
                .map_err(QueryWriteError::ChainText)?;
            let columns = chain.columns().to_vec();
            let (_, rows, receipt) = self
                .execute_graph_write_chain_governed(
                    database,
                    cx,
                    &chain,
                    budget.insertion_policy(),
                    |request| {
                        allocate(GraphWriteIdentityRequest {
                            statement: 0,
                            request,
                        })
                    },
                )
                .map_err(QueryWriteError::Chain)?;
            return Ok(if chain.returns_rows() {
                values(columns, rows.value)
            } else {
                QueryResult::Write {
                    receipt,
                    completion: None,
                }
            });
        }
        if PreparedGraphInsertQueryText::has_return_clause(text)
            .map_err(QueryWriteError::InsertText)?
        {
            let query = prepare_insert_return(text, params, resolver, relation)
                .map_err(QueryWriteError::InsertText)?;
            let columns = query.columns().to_vec();
            let (_, rows) = self
                .execute_graph_insert_query_governed(
                    database,
                    cx,
                    &query,
                    budget.insertion_policy(),
                    |request| {
                        allocate(GraphWriteIdentityRequest {
                            statement: 0,
                            request,
                        })
                    },
                )
                .map_err(QueryWriteError::Insert)?;
            return Ok(values(columns, rows.value));
        }
        if PreparedGraphMutationQueryText::has_return_clause(text)
            .map_err(QueryWriteError::MutationText)?
        {
            let query = prepare_mutation_return(text, params, resolver, relation)
                .map_err(QueryWriteError::MutationText)?;
            let columns = query.columns().to_vec();
            let (_, rows) = self
                .execute_graph_mutation_query_governed(database, cx, &query, budget.mutations)
                .map_err(QueryWriteError::Mutation)?;
            return Ok(values(columns, rows.value));
        }
        if PreparedGraphVertexUpsertQueryText::has_return_clause(text)
            .map_err(QueryWriteError::VertexUpsertText)?
        {
            let query = prepare_vertex_upsert_return(text, params, resolver, relation)
                .map_err(QueryWriteError::VertexUpsertText)?;
            let columns = query.columns().to_vec();
            let (_, rows) = self
                .execute_graph_vertex_upserts_query_governed(
                    database,
                    cx,
                    &query,
                    budget.vertex_upsert_policy(),
                    |request| {
                        allocate(GraphWriteIdentityRequest {
                            statement: 0,
                            request,
                        })
                    },
                )
                .map_err(QueryWriteError::VertexUpsert)?;
            return Ok(values(columns, rows.value));
        }
        if PreparedGraphEdgeUpsertQueryText::has_return_clause(text)
            .map_err(QueryWriteError::EdgeUpsertText)?
        {
            let query = prepare_edge_upsert_return(text, params, resolver, relation)
                .map_err(QueryWriteError::EdgeUpsertText)?;
            let columns = query.columns().to_vec();
            let (_, rows) = self
                .execute_graph_edge_upserts_query_governed(
                    database,
                    cx,
                    &query,
                    budget.edge_upsert_policy(),
                    |request| {
                        allocate(GraphWriteIdentityRequest {
                            statement: 0,
                            request,
                        })
                    },
                )
                .map_err(QueryWriteError::EdgeUpsert)?;
            return Ok(values(columns, rows.value));
        }
        if PreparedGraphEdgeMergeQueryText::has_return_clause(text)
            .map_err(QueryWriteError::EdgeMergeText)?
        {
            let query = prepare_edge_merge_return(text, params, resolver, relation)
                .map_err(QueryWriteError::EdgeMergeText)?;
            let columns = query.columns().to_vec();
            let (_, rows) = self
                .execute_graph_edge_merge_query_governed(
                    database,
                    cx,
                    &query,
                    budget.edge_merge_policy(),
                    |request| {
                        allocate(GraphWriteIdentityRequest {
                            statement: 0,
                            request,
                        })
                    },
                )
                .map_err(QueryWriteError::EdgeMerge)?;
            return Ok(values(columns, rows.value));
        }
        // The resolver itself, not a closure over it: the write's temporal
        // constructors need its pinned tzdb (fgdb-txbg9).
        let bound = BoundNativeGraphWrite::bind_with_resolver(text, params, relation, resolver)
            .map_err(QueryWriteError::from)?;
        let receipt = self
            .execute_graph_write_program_returning_governed(
                database,
                cx,
                bound.program(),
                budget,
                allocate,
            )
            .map_err(|error| QueryWriteError::Execute(bound.execution_error(error)))?;
        Ok(QueryResult::Write {
            receipt,
            completion: None,
        })
    }
}

#[cfg(test)]
mod write_return_tests {
    use super::*;
    use crate::{DatabaseKeys, MemVfs, WriteBatch};
    use asupersync::lab::run_async_under_lab;
    use fgdb_delta_types::{LabelId, PropertyKeyId};
    use fgdb_gql::algebra::GraphValue;
    use fgdb_gql::insertion::GraphInsertRequest;
    use fgdb_types::context::SimulationCheckpointProbe;
    use fgdb_types::{CanonicalScalar, DatabaseSecurityNamespaceId, EId, PurposeContexts, VId};
    use std::sync::Arc;
    // Atomics, not Cell: the counters live inside lab futures, which must be Send.
    use std::sync::atomic::{AtomicU64, Ordering};

    const R: RelationId = RelationId(1);
    const P: PropertyKeyId = PropertyKeyId(1);

    fn keys() -> DatabaseKeys {
        DatabaseKeys::new(
            [0x74; 32],
            DatabaseSecurityNamespaceId([0x75; 32]),
            [0x76; 32],
        )
    }

    fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        match (kind, name) {
            (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(R)),
            (GraphSymbolKind::Label, "Copy") => Some(GraphSymbol::Label(LabelId(1))),
            (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(P)),
            _ => None,
        }
    }

    fn policy(rows: u64, vertices: u64, edges: u64) -> GraphWriteProgramPolicy {
        GraphWriteProgramPolicy::new(
            GqlQueryPolicy::new(1_000, rows, 5_000_000, 2_000_000),
            1_000,
            vertices,
            edges,
        )
    }

    fn int(value: i64) -> GraphValue {
        GraphValue::Scalar(CanonicalScalar::Int(value))
    }

    fn rows(result: QueryResult, expected_columns: &[&str]) -> Vec<Vec<GraphValue>> {
        let QueryResult::Rows { columns, rows } = result else {
            panic!("an explicit RETURN must not be replaced by a write receipt")
        };
        assert_eq!(
            columns,
            expected_columns
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>()
        );
        rows.into_iter()
            .map(|row| {
                row.into_iter()
                    .map(|value| match value {
                        GraphAggregateValue::Value(value) => value,
                        _ => panic!("CREATE RETURN preserves native graph values"),
                    })
                    .collect()
            })
            .collect()
    }

    fn allocate(request: GraphWriteIdentityRequest) -> Result<ElementId, ()> {
        assert_eq!(request.statement, 0);
        Ok(match request.request {
            GraphInsertRequest::Vertex { row, vertex } => {
                ElementId::Vertex(VId(100 + row as u128 * 10 + vertex as u128))
            }
            GraphInsertRequest::Edge { row, edge } => {
                ElementId::Edge(EId(1_000 + row as u128 * 10 + edge as u128))
            }
        })
    }

    #[test]
    fn uniform_scalar_merge_maps_reach_the_existing_batch_owner() {
        let text = "UNWIND $rows AS row MERGE (n:Copy {p:row.p}) SET n += row";
        assert!(PreparedGraphWriteChainText::is_chain(text).unwrap());
        let object = |value| GraphValue::map(vec![("p".into(), value)]).unwrap();
        for (values, freezes) in [(vec![1, 2], true), (vec![1, 1], false)] {
            let arguments = GqlParameters::new()
                .with_list(
                    "rows",
                    values.into_iter().map(|value| object(int(value))).collect(),
                )
                .unwrap();
            let (lowered, arguments) = map_arguments(text, &arguments).unwrap();
            assert!(!PreparedGraphWriteChainText::is_chain(lowered.text()).unwrap());
            let batch = fgdb_gql::unwind_write::GraphUnwindWriteText::parse(lowered.text())
                .unwrap()
                .bind(&arguments, R, symbols)
                .unwrap();
            assert_eq!(batch.program().freezes_vertex_upsert_input(), freezes);
        }
        for values in [
            vec![],
            vec![object(int(1)), GraphValue::map(vec![]).unwrap()],
            vec![object(GraphValue::List(vec![int(1)].into_boxed_slice()))],
        ] {
            let arguments = GqlParameters::new().with_list("rows", values).unwrap();
            assert!(map_arguments(text, &arguments).is_none());
        }
        let arguments = GqlParameters::new()
            .with_list("rows", vec![object(int(1)), object(int(2))])
            .unwrap();
        for text in [
            "UNWIND $rows AS row WITH row AS patch \
             MERGE (n:Copy {p:patch.p}) SET n += patch",
            "UNWIND $rows AS row MATCH (n:Copy {p:row.p}) SET n += row",
        ] {
            assert!(map_arguments(text, &arguments).is_none(), "{text}");
        }
    }

    #[test]
    fn public_write_return_preserves_identified_match_edges_and_durable_results() {
        let ((), report) = run_async_under_lab(0xc8e7_0011, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let commit = contexts.commit();
            let cx = contexts.query();
            let txcx = contexts.txn();
            let vfs = MemVfs::new().unwrap();
            let path = vfs.database_dir();
            let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
                .await
                .unwrap();
            let mut seed = WriteBatch::new(R);
            seed.create_vertex(VId(1), vec![], vec![(P, CanonicalScalar::Int(3))]);
            seed.create_vertex(VId(2), vec![], vec![]);
            seed.add_edge(EId(10), VId(1), VId(2), vec![(P, CanonicalScalar::Int(7))]);
            seed.add_edge(EId(11), VId(1), VId(2), vec![(P, CanonicalScalar::Int(9))]);
            db.write(&commit, seed).await.unwrap();
            let before = db.frontier().unwrap();
            let result = db
                .query_write(
                    &txcx,
                    &cx,
                    &commit,
                    "MATCH (a)-[r:R]->(b)
                     CREATE (copy:Copy {p:r.p+a.p}),(a)-[e:R {p:r.p}]->(copy)
                     RETURN a,r,copy,e,r.p AS original,copy.p AS copied ORDER BY original",
                    &GqlParameters::new(),
                    symbols,
                    R,
                    policy(2, 2, 2),
                    allocate,
                )
                .await
                .unwrap();
            assert_eq!(
                rows(result, &["a", "r", "copy", "e", "original", "copied"]),
                vec![
                    vec![
                        GraphValue::Vertex(VId(1)),
                        GraphValue::Edge(EId(10)),
                        GraphValue::Vertex(VId(100)),
                        GraphValue::Edge(EId(1_000)),
                        int(7),
                        int(10),
                    ],
                    vec![
                        GraphValue::Vertex(VId(1)),
                        GraphValue::Edge(EId(11)),
                        GraphValue::Vertex(VId(110)),
                        GraphValue::Edge(EId(1_010)),
                        int(9),
                        int(12),
                    ],
                ]
            );
            assert_eq!(db.frontier().unwrap().0, before.0 + 1);
            db.compact(&commit).await.unwrap();
            drop(db);
            let db = Database::open_with_vfs(&commit, vfs, &path, keys())
                .await
                .unwrap();
            assert_eq!(db.frontier().unwrap().0, before.0 + 1);
            assert_eq!(db.vertices().unwrap().len(), 4);
            assert_eq!(db.edges().unwrap().len(), 4);
            for (vertex, edge, value) in [(100, 1_000, 10), (110, 1_010, 12)] {
                assert_eq!(
                    db.vertex(VId(vertex)).unwrap().unwrap().props,
                    vec![(P, CanonicalScalar::Int(value).into())]
                );
                let edge = db.edge(EId(edge)).unwrap().unwrap();
                assert_eq!((edge.entry.src, edge.entry.dst), (VId(1), VId(vertex)));
                assert_eq!(
                    edge.props,
                    vec![(P, CanonicalScalar::Int(value - 3).into())]
                );
            }
            assert_eq!(txcx.outstanding_obligations(), 0);
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn public_transaction_return_reads_staged_sources_and_keeps_prefix_after_failure() {
        let ((), report) = run_async_under_lab(0xc8e7_0012, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let commit = contexts.commit();
            let cx = contexts.query();
            let txcx = contexts.txn();
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let before = db.frontier().unwrap();
            let mut transaction = db.begin(&txcx).unwrap();
            let mut prefix = WriteBatch::new(R);
            prefix.create_vertex(VId(1), vec![], vec![(P, CanonicalScalar::Int(2))]);
            prefix.create_vertex(VId(2), vec![], vec![(P, CanonicalScalar::Int(0))]);
            transaction.write(&mut db, prefix).unwrap();
            let digest = transaction.staged_effect_digest().unwrap();
            let next = AtomicU64::new(100);
            let mut allocate = |request: GraphWriteIdentityRequest| -> Result<ElementId, ()> {
                assert_eq!(request.statement, 0);
                assert!(matches!(request.request, GraphInsertRequest::Vertex { .. }));
                let vertex = u128::from(next.fetch_add(1, Ordering::Relaxed));
                Ok(ElementId::Vertex(VId(vertex)))
            };
            let result = transaction.query_write(
                &mut db,
                &cx,
                "MATCH (n) CREATE (copy {p:n.p}) RETURN 10/copy.p AS quotient",
                &GqlParameters::new(),
                symbols,
                R,
                policy(2, 2, 0),
                &mut allocate,
            );
            assert!(matches!(
                result,
                Err(QueryWriteError::Insert(GqlQueryError::Source(
                    GraphInsertQueryError::Returning(_)
                )))
            ));
            assert_eq!(
                next.load(Ordering::Relaxed),
                102,
                "issued identities are not rolled back"
            );
            assert_eq!(transaction.staged_effect_digest().unwrap(), digest);
            assert_eq!(transaction.vertices(&db).unwrap().len(), 2);
            assert!(transaction.vertex(&db, VId(100)).unwrap().is_none());
            assert!(transaction.vertex(&db, VId(101)).unwrap().is_none());
            assert!(db.vertices().unwrap().is_empty());
            assert_eq!(db.frontier().unwrap(), before);
            let arguments = GqlParameters::new()
                .with_int64("step", 3)
                .unwrap()
                .with_list("tail", vec![int(7)])
                .unwrap();
            let result = transaction
                .query_write(
                    &mut db,
                    &cx,
                    "MATCH (n) WHERE n.p > 0 CREATE (copy {p:n.p+$step})
                     RETURN n,copy,copy.p AS p,$tail AS tail ORDER BY n",
                    &arguments,
                    symbols,
                    R,
                    policy(1, 1, 0),
                    &mut allocate,
                )
                .unwrap();
            assert_eq!(
                rows(result, &["n", "copy", "p", "tail"]),
                vec![vec![
                    GraphValue::Vertex(VId(1)),
                    GraphValue::Vertex(VId(102)),
                    int(5),
                    GraphValue::List(vec![int(7)].into_boxed_slice()),
                ]]
            );
            assert!(db.vertex(VId(102)).unwrap().is_none());
            transaction.finish(&mut db, &commit).await.unwrap();
            assert_eq!(db.frontier().unwrap().0, before.0 + 1);
            assert_eq!(db.vertices().unwrap().len(), 3);
            assert!(db.vertex(VId(100)).unwrap().is_none());
            assert!(db.vertex(VId(101)).unwrap().is_none());
            assert_eq!(
                db.vertex(VId(102)).unwrap().unwrap().props,
                vec![(P, CanonicalScalar::Int(5).into())]
            );
            assert_eq!(txcx.outstanding_obligations(), 0);
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn public_return_refusals_budgets_and_cancellation_never_publish_a_prefix() {
        let ((), report) = run_async_under_lab(0xc8e7_0013, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let commit = contexts.commit();
            let cx = contexts.query();
            let txcx = contexts.txn();
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let before = db.frontier().unwrap();
            for (text, chain) in [
                ("CREATE (n:Copy) RETURN n; CREATE (m)", false),
                ("CREATE (n:Copy); CREATE (m) RETURN m", false),
                // CREATE ... SET ... RETURN is a chain step since 29157210
                // (fgdb-cpny9), and a write may follow the SET since
                // fgdb-k7d0q; the last step's unknown RETURN variable refuses.
                (
                    "MATCH (n) CREATE (copy:Copy) SET copy.p=1 CREATE (x) RETURN copy, nope",
                    true,
                ),
            ] {
                let looked_up = std::sync::Mutex::new(Vec::new());
                let result = db
                    .query_write(
                        &txcx,
                        &cx,
                        &commit,
                        text,
                        &GqlParameters::new(),
                        |kind, name: &str| {
                            looked_up.lock().unwrap().push(name.to_owned());
                            symbols(kind, name)
                        },
                        R,
                        policy(2, 2, 0),
                        |_| -> Result<ElementId, ()> { panic!("refused text cannot allocate") },
                    )
                    .await;
                let looked_up = looked_up.into_inner().unwrap();
                if chain {
                    assert!(
                        matches!(result, Err(QueryWriteError::ChainText(_))),
                        "{text}"
                    );
                    // A chain prepares step by step, so the label and the
                    // SET step's property key are looked up before the last
                    // step's RETURN is refused (measured: `Copy`, then `p`
                    // twice). A lookup is a pure catalog read; nothing is
                    // written.
                    assert_eq!(
                        looked_up,
                        ["Copy", "p", "p"],
                        "lookups that precede the refusal: {text}"
                    );
                } else {
                    assert!(
                        matches!(result, Err(QueryWriteError::InsertText(_))),
                        "{text}"
                    );
                    assert_eq!(
                        looked_up,
                        Vec::<String>::new(),
                        "refusal precedes catalog calls: {text}"
                    );
                }
                assert_eq!(db.frontier().unwrap(), before);
                assert_eq!(txcx.outstanding_obligations(), 0);
            }
            let result = db
                .query_write(
                    &txcx,
                    &cx,
                    &commit,
                    "UNWIND [2,1] AS x CREATE (n:Copy {p:x}) RETURN n",
                    &GqlParameters::new(),
                    symbols,
                    R,
                    policy(1, 2, 0),
                    allocate,
                )
                .await;
            assert!(matches!(
                result,
                Err(QueryWriteError::Insert(GqlQueryError::Rows(_)))
            ));
            assert!(db.vertices().unwrap().is_empty());
            assert_eq!(db.frontier().unwrap(), before);
            assert_eq!(txcx.outstanding_obligations(), 0);
            let cancelled =
                cx.with_checkpoint_probe(Arc::new(SimulationCheckpointProbe::new(Some(1))));
            let result = db
                .query_write(
                    &txcx,
                    &cancelled,
                    &commit,
                    "CREATE (n:Copy) RETURN n",
                    &GqlParameters::new(),
                    symbols,
                    R,
                    policy(1, 1, 0),
                    |_| -> Result<ElementId, ()> { panic!("cancelled query cannot allocate") },
                )
                .await;
            assert!(matches!(
                result,
                Err(QueryWriteError::Insert(GqlQueryError::Interrupted(_)))
            ));
            assert!(db.vertices().unwrap().is_empty());
            assert_eq!(db.frontier().unwrap(), before);
            assert_eq!(txcx.outstanding_obligations(), 0);
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn public_relationship_upsert_return_keeps_parameters_branches_and_rollback() {
        let ((), report) = run_async_under_lab(0xe6e0_0004, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let commit = contexts.commit();
            let cx = contexts.query();
            let txcx = contexts.txn();
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let q = PropertyKeyId(2);
            let symbols = |kind, name: &str| match (kind, name) {
                (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(R)),
                (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(P)),
                (GraphSymbolKind::Property, "q") => Some(GraphSymbol::Property(q)),
                _ => None,
            };
            let mut seed = WriteBatch::new(R);
            seed.create_vertex(VId(1), vec![], vec![(P, CanonicalScalar::Int(1))]);
            seed.create_vertex(VId(2), vec![], vec![(P, CanonicalScalar::Int(2))]);
            db.write(&commit, seed).await.unwrap();
            let text = "MATCH (a),(b) WHERE a.p=1 AND b.p=2 \
                        MERGE (a)-[r:R {q:$key}]-(b) \
                        ON CREATE SET r.p=$initial ON MATCH SET r.p=r.p+1 \
                        SET r.p=r.p+1 RETURN r,r.q AS key,r.p AS counter";
            let arguments = GqlParameters::new()
                .with_int64("key", 42)
                .unwrap()
                .with_int64("initial", 4)
                .unwrap();
            let next = AtomicU64::new(100);
            let mut allocate = |request: GraphWriteIdentityRequest| -> Result<ElementId, ()> {
                assert_eq!(request.statement, 0);
                assert!(matches!(
                    request.request,
                    GraphInsertRequest::Edge { row: 0, edge: 0 }
                ));
                Ok(ElementId::Edge(EId(u128::from(
                    next.fetch_add(1, Ordering::Relaxed),
                ))))
            };
            let result = db
                .query_write(
                    &txcx,
                    &cx,
                    &commit,
                    text,
                    &arguments,
                    &symbols,
                    R,
                    policy(1, 0, 1),
                    &mut allocate,
                )
                .await
                .unwrap();
            assert_eq!(
                rows(result, &["r", "key", "counter"]),
                vec![vec![GraphValue::Edge(EId(100)), int(42), int(5)]]
            );
            let before = db.frontier().unwrap();
            let mut transaction = db.begin(&txcx).unwrap();
            let result = transaction
                .query_write(
                    &mut db,
                    &cx,
                    text,
                    &arguments,
                    &symbols,
                    R,
                    policy(1, 0, 0),
                    &mut allocate,
                )
                .unwrap();
            assert_eq!(
                rows(result, &["r", "key", "counter"]),
                vec![vec![GraphValue::Edge(EId(100)), int(42), int(7)]]
            );
            assert_eq!(next.load(Ordering::Relaxed), 101);
            let digest = transaction.staged_effect_digest().unwrap();
            let result = transaction.query_write(
                &mut db,
                &cx,
                "MATCH (a),(b) WHERE a.p=1 AND b.p=2 \
                 MERGE (a)-[r:R {q:99}]->(b) ON CREATE SET r.p=0 \
                 RETURN 10/r.p AS bad LIMIT 0",
                &GqlParameters::new(),
                &symbols,
                R,
                policy(1, 0, 1),
                &mut allocate,
            );
            assert!(matches!(
                result,
                Err(QueryWriteError::EdgeUpsert(GqlQueryError::Source(
                    GraphEdgeUpsertQueryError::Returning(_)
                )))
            ));
            assert_eq!(transaction.staged_effect_digest().unwrap(), digest);
            assert_eq!(transaction.edges(&db).unwrap().len(), 1);
            assert_eq!(next.load(Ordering::Relaxed), 102);
            assert_eq!(db.frontier().unwrap(), before);
            transaction.finish(&mut db, &commit).await.unwrap();
            assert_eq!(db.frontier().unwrap().0, before.0 + 1);
            assert_eq!(
                db.edge(EId(100)).unwrap().unwrap().props,
                vec![
                    (P, CanonicalScalar::Int(7).into()),
                    (q, CanonicalScalar::Int(42).into())
                ]
            );
            assert!(db.edge(EId(101)).unwrap().is_none());
            assert_eq!(txcx.outstanding_obligations(), 0);
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn public_bulk_upsert_preserves_allocator_rows_with_tail_and_statement_rollback() {
        let ((), report) = run_async_under_lab(0xe6e1_0010, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let commit = contexts.commit();
            let cx = contexts.query();
            let txcx = contexts.txn();
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(R);
            for id in 1..=3 {
                seed.create_vertex(VId(id), vec![], vec![(P, CanonicalScalar::Int(id as i64))]);
            }
            db.write(&commit, seed).await.unwrap();
            let before = db.frontier().unwrap();
            let calls = AtomicU64::new(0);
            let args = GqlParameters::new().with_int64("initial", 7).unwrap();
            let result = db
                .query_write(
                    &txcx,
                    &cx,
                    &commit,
                    "MATCH (a),(b) WHERE a.p=1 AND b.p>1 MERGE (a)-[r:R]->(b) \
                 ON CREATE SET r.p=$initial RETURN r,r.p AS p ORDER BY r",
                    &args,
                    symbols,
                    R,
                    policy(2, 0, 2),
                    |request| -> Result<ElementId, ()> {
                        assert_eq!(request.statement, 0);
                        let GraphInsertRequest::Edge { row, edge: 0 } = request.request else {
                            panic!("bulk upsert allocates only its missing relationships")
                        };
                        assert_eq!(row as u64, calls.fetch_add(1, Ordering::Relaxed));
                        Ok(ElementId::Edge(EId(500 + row as u128)))
                    },
                )
                .await
                .unwrap();
            assert_eq!(calls.load(Ordering::Relaxed), 2);
            assert_eq!(
                rows(result, &["r", "p"]),
                vec![
                    vec![GraphValue::Edge(EId(500)), int(7)],
                    vec![GraphValue::Edge(EId(501)), int(7)],
                ]
            );
            assert_eq!(db.frontier().unwrap().0, before.0 + 1);
            let before = db.frontier().unwrap();
            let mut transaction = db.begin(&txcx).unwrap();
            let result = transaction
                .query_write(
                    &mut db,
                    &cx,
                    "MATCH (a),(b) WHERE a.p=1 AND b.p>1 MERGE (a)-[r:R]->(b) \
                 ON MATCH SET r.p=r.p+1 WITH r.p AS p RETURN count(*) AS n,sum(p) AS total",
                    &GqlParameters::new(),
                    symbols,
                    R,
                    policy(1, 0, 0),
                    |_| -> Result<ElementId, ()> {
                        panic!("matched relationships do not allocate")
                    },
                )
                .unwrap();
            assert_eq!(rows(result, &["n", "total"]), vec![vec![int(2), int(16)]]);
            let digest = transaction.staged_effect_digest().unwrap();
            let result = transaction.query_write(
                &mut db,
                &cx,
                "MATCH (a),(b) WHERE a.p=1 AND b.p>1 MERGE (a)-[r:R]->(b) \
                 ON MATCH SET r.p=0 RETURN 10/r.p AS bad LIMIT 0",
                &GqlParameters::new(),
                symbols,
                R,
                policy(0, 0, 0),
                |_| -> Result<ElementId, ()> { panic!("matched relationships do not allocate") },
            );
            assert!(matches!(
                result,
                Err(QueryWriteError::EdgeUpsert(GqlQueryError::Source(
                    GraphEdgeUpsertQueryError::Returning(_)
                )))
            ));
            assert_eq!(transaction.staged_effect_digest().unwrap(), digest);
            assert_eq!(
                db.edge(EId(500)).unwrap().unwrap().props,
                vec![(P, CanonicalScalar::Int(7).into())]
            );
            assert_eq!(db.frontier().unwrap(), before);
            transaction.finish(&mut db, &commit).await.unwrap();
            assert_eq!(db.frontier().unwrap().0, before.0 + 1);
            for edge in [EId(500), EId(501)] {
                assert_eq!(
                    db.edge(edge).unwrap().unwrap().props,
                    vec![(P, CanonicalScalar::Int(8).into())]
                );
            }
            assert_eq!(txcx.outstanding_obligations(), 0);
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }
}
