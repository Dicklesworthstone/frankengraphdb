//! CLI demand and transport over the public extent-buffered query source.
//! Native preparation and physical admission happen before opening storage;
//! each returned row keeps its resident guard until its output is flushed.

use super::{Failure, Options, emit, execution_failure, set_decimal, stream};
use asupersync::fs::Vfs;
use fgdb::{
    BufferedHistoryCounts, BufferedOpenError, BufferedProjectionCursor, BufferedProjectionError,
    BufferedProjectionRow, BufferedQueryCursor, BufferedQueryError, BufferedQueryRow,
    BufferedReadLimits, BufferedReadView, MemoryPool, PreparedNativeRead,
};
use fgdb_gql::algebra::{GlaOperator, GraphValueRow, PreparedGraphPattern};
use fgdb_gql::edge_stream::{
    AsyncEdgeJoinCursor, AsyncEdgeJoinOutput, AsyncEdgeJoinPlan, AsyncEdgeJoinProjectionPlan,
    AsyncEdgeJoinSource, AsyncEdgeProjectionPlan, AsyncEdgeScanCursor, AsyncEdgeScanOutput,
    AsyncEdgeScanPlan, AsyncEdgeScanSource, AsyncGraphWalkProjectionPlan, AsyncGraphWalkSource,
    EdgeScanError,
};
use fgdb_gql::stream::{
    AsyncVertexProbeCursor, AsyncVertexProbePlan, AsyncVertexProjectionPlan, AsyncVertexScanOutput,
    AsyncVertexScanPlan, VertexScanError,
};
use fgdb_gql::{GqlQueryError, GqlQueryPolicy, PreparedGraphSet};
use fgdb_strata::tiered::sealed::SealedLimits;
use fgdb_types::{CommitSeq, QueryCx};
use std::future::Future;
use std::io::Write;
use std::pin::Pin;

const DEFAULT_MEMORY: u64 = 64 * 1024 * 1024;
const DEFAULT_SOURCE: u64 = 1024 * 1024 * 1024;

#[derive(Default)]
pub(super) struct BufferedOptions {
    enabled: bool,
    memory: Option<u64>,
    source: Option<u64>,
    history_bytes: Option<usize>,
    native_rows: Option<u64>,
    native_incidences: Option<u64>,
    native_image: Option<u64>,
    native_properties: Option<u64>,
}

impl BufferedOptions {
    pub(super) const FLAGS: [&str; 7] = [
        "--buffer-memory-bytes",
        "--buffer-source-bytes",
        "--buffer-history-bytes",
        "--native-run-max-rows",
        "--native-run-max-incidences",
        "--native-run-image-bytes",
        "--native-run-property-bytes",
    ];

    pub(super) fn enable(&mut self) -> Result<(), Failure> {
        if self.enabled {
            return Err(Failure::usage("--buffered must be supplied only once"));
        }
        self.enabled = true;
        Ok(())
    }

    pub(super) fn enabled(&self) -> bool {
        self.enabled
    }

    pub(super) fn set(&mut self, flag: &str, raw: &str) -> Result<(), Failure> {
        let value = match flag {
            "--buffer-memory-bytes" => &mut self.memory,
            "--buffer-source-bytes" => &mut self.source,
            "--buffer-history-bytes" => {
                if self.history_bytes.is_some() {
                    return Err(Failure::usage(
                        "--buffer-history-bytes must be supplied only once",
                    ));
                }
                let bytes = super::decimal_usize(flag, raw)?;
                if (1..32).contains(&bytes) {
                    return Err(Failure::usage(
                        "--buffer-history-bytes requires zero or at least 32 bytes",
                    ));
                }
                self.history_bytes = Some(bytes);
                return Ok(());
            }
            "--native-run-max-rows" => &mut self.native_rows,
            "--native-run-max-incidences" => &mut self.native_incidences,
            "--native-run-image-bytes" => &mut self.native_image,
            "--native-run-property-bytes" => &mut self.native_properties,
            _ => return Err(Failure::usage("unknown buffered-read limit")),
        };
        set_decimal(value, flag, raw)
    }

    pub(super) fn history_counts(&self) -> BufferedHistoryCounts {
        self.history_bytes.map_or(
            BufferedHistoryCounts::Automatic,
            BufferedHistoryCounts::from,
        )
    }

    pub(super) fn validate(&self) -> Result<(), Failure> {
        if !self.enabled
            && (self.memory.is_some() || self.source.is_some() || self.history_bytes.is_some())
        {
            return Err(Failure::usage("buffer limits require --buffered"));
        }
        self.native_run_limits()?;
        Ok(())
    }

    /// The profile has no implicit limits. Validate platform and decoder
    /// arithmetic before any storage opens, without testing pool fit or
    /// loading a source: those admissions belong to actual cursor demand.
    pub(super) fn native_run_limits(&self) -> Result<Option<SealedLimits>, Failure> {
        let values = (
            self.native_rows,
            self.native_incidences,
            self.native_image,
            self.native_properties,
        );
        if values == (None, None, None, None) {
            return Ok(None);
        }
        if !self.enabled {
            return Err(Failure::usage("native run limits require --buffered"));
        }
        let (Some(rows), Some(incidences), Some(image), Some(properties)) = values else {
            return Err(Failure::usage(
                "native run limits require all four of --native-run-max-rows, \
                 --native-run-max-incidences, --native-run-image-bytes and \
                 --native-run-property-bytes",
            ));
        };
        let size = |value, name| {
            usize::try_from(value).map_err(|_| {
                Failure::usage(format!("{name} exceeds this platform's byte/count range"))
            })
        };
        let limits = SealedLimits {
            max_rows: size(rows, "--native-run-max-rows")?,
            max_incidences: size(incidences, "--native-run-max-incidences")?,
            max_image_bytes: size(image, "--native-run-image-bytes")?,
            max_property_bytes: size(properties, "--native-run-property-bytes")?,
        };
        BufferedReadLimits::validate_native_run_limits(limits)
            .map_err(|error| Failure::usage(format!("invalid native run limits: {error}")))?;
        Ok(Some(limits))
    }

    pub(super) fn admission(
        &self,
        policy: GqlQueryPolicy,
    ) -> Result<(MemoryPool, BufferedReadLimits), Failure> {
        let size = |value, name| {
            usize::try_from(value).map_err(|_| {
                Failure::usage(format!("{name} exceeds this platform's byte/work range"))
            })
        };
        let memory = size(
            self.memory.unwrap_or(DEFAULT_MEMORY),
            "--buffer-memory-bytes",
        )?;
        let root = if self.memory.is_some_and(|bytes| bytes > DEFAULT_MEMORY) {
            // This is a cumulative transfer limit. The decoder separately
            // reserves the authenticated frame, columns and transient growth.
            memory / 2
        } else {
            BufferedReadLimits::root_bytes_for_pool(memory)
        };
        let source = size(
            self.source.unwrap_or(DEFAULT_SOURCE),
            "--buffer-source-bytes",
        )?;
        let work = size(policy.evaluator.max_work_units, "--max-work-units")?;
        Ok((
            MemoryPool::new(memory, 0).map_err(Failure::open)?,
            BufferedReadLimits {
                max_root_bytes: root,
                max_source_bytes: source,
                // Every reference consumes more than one encoded byte. These
                // explicit count bounds precede V4 root-segment flattening.
                max_blocks: root,
                max_vertex_patches: root,
                max_work: work,
                buffer: fgdb::BufferLimits {
                    max_frames: 32,
                    max_ghost_entries: 64,
                    max_extent_bytes: 16 * 1024,
                },
            },
        ))
    }
}

pub(super) struct Prepared {
    as_of: Option<CommitSeq>,
    source: StreamSource,
}

enum StreamSource {
    Vertex(PreparedGraphPattern<GraphValueRow>),
    VertexProbe(PreparedGraphPattern<GraphValueRow>),
    Edge(PreparedGraphPattern<GraphValueRow>),
    EdgeJoin(PreparedGraphPattern<GraphValueRow>),
    Projection(PreparedGraphSet),
}

impl StreamSource {
    fn columns(&self) -> &[String] {
        match self {
            Self::Vertex(pattern)
            | Self::VertexProbe(pattern)
            | Self::Edge(pattern)
            | Self::EdgeJoin(pattern) => pattern.columns(),
            Self::Projection(query) => query.columns(),
        }
    }
}

pub(super) enum PreparedQuery {
    Streaming(Box<Prepared>),
    Spilling(super::spill::PreparedBuffered),
}

pub(super) fn prepare_query(options: &Options) -> Result<PreparedQuery, Failure> {
    if options.spill.enabled() {
        super::spill::prepare_buffered(options).map(PreparedQuery::Spilling)
    } else {
        prepare(options).map(Box::new).map(PreparedQuery::Streaming)
    }
}

pub(super) fn prepare(options: &Options) -> Result<Prepared, Failure> {
    let lowered = fgdb_gql::GqlMapArgumentText::lower_fields(&options.text, &options.params);
    let (text, params) = lowered.as_ref().map_or(
        (options.text.as_str(), &options.params),
        |(lowered, derived)| (lowered.text(), derived),
    );
    let native = PreparedNativeRead::prepare(text, params, options).map_err(execution_failure)?;
    if options.at_revision.is_some() {
        native
            .check_branch_revision_read()
            .map_err(execution_failure)?;
    }
    let (pattern, as_of) = match native {
        PreparedNativeRead::Pattern(template) => (
            template
                .bind_parameters(params)
                .map_err(execution_failure)?,
            options.at_revision.map(|marker| marker.commit_seq),
        ),
        PreparedNativeRead::TemporalPattern(template) => {
            let bound = template
                .bind_parameters(params)
                .map_err(execution_failure)?;
            (bound.pattern().clone(), Some(bound.as_of()))
        }
        PreparedNativeRead::Set(template) => {
            let query = template
                .bind_parameters(params)
                .map_err(execution_failure)?;
            return prepare_projection(query, options.at_revision.map(|marker| marker.commit_seq));
        }
        PreparedNativeRead::TemporalSet(template) => {
            let bound = template
                .bind_parameters(params)
                .map_err(execution_failure)?;
            return prepare_projection(bound.query().clone(), Some(bound.as_of()));
        }
        _ => {
            return Err(Failure::query(
                "this buffered stream requires a supported native graph pattern or source-ordered computed projection; use --spill-dir for supported aggregate and set queries",
            ));
        }
    };
    // Validate the whole physical definition before opening storage. Source
    // errors after this point are terminal, including for anti-joins.
    let plan = pattern.plan();
    let source = if matches!(
        plan.operators().first(),
        Some(GlaOperator::ScanEdges { .. })
    ) {
        if plan.operators().iter().any(|op| {
            matches!(
                op,
                GlaOperator::Expand { .. }
                    | GlaOperator::Probe { .. }
                    | GlaOperator::Collect { .. }
            )
        }) {
            AsyncEdgeJoinPlan::compile(plan).map_err(execution_failure)?;
            StreamSource::EdgeJoin(pattern)
        } else {
            AsyncEdgeScanPlan::compile(plan).map_err(execution_failure)?;
            StreamSource::Edge(pattern)
        }
    } else if plan
        .operators()
        .iter()
        .any(|op| matches!(op, GlaOperator::Probe { .. }))
    {
        AsyncVertexProbePlan::compile(plan).map_err(execution_failure)?;
        StreamSource::VertexProbe(pattern)
    } else {
        AsyncVertexScanPlan::compile(plan).map_err(execution_failure)?;
        StreamSource::Vertex(pattern)
    };
    Ok(Prepared { as_of, source })
}

fn prepare_projection(
    query: PreparedGraphSet,
    as_of: Option<CommitSeq>,
) -> Result<Prepared, Failure> {
    // Prove the complete definition, including private keys and the property
    // demand of every lazy branch, before opening or faulting any cold source.
    if let Err(error) = AsyncVertexProjectionPlan::compile(&query)
        && AsyncEdgeProjectionPlan::compile(&query).is_err()
        && AsyncEdgeJoinProjectionPlan::compile(&query).is_err()
    {
        AsyncGraphWalkProjectionPlan::compile(&query).map_err(|_| execution_failure(error))?;
    }
    Ok(Prepared {
        as_of,
        source: StreamSource::Projection(query),
    })
}

pub(super) fn open_failure(error: BufferedOpenError) -> Failure {
    match error {
        BufferedOpenError::Open(error) => super::open_failure(error),
        error => Failure::open(error),
    }
}

pub(super) async fn run<V: Vfs + Clone>(
    view: &mut BufferedReadView<V>,
    cx: &QueryCx,
    options: &Options,
    prepared: &Prepared,
    robot: bool,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let seq = prepared.as_of.unwrap_or(view.frontier());
    let columns = prepared.source.columns();
    let policy = options.budget.policy();
    let checkpoint = || cx.checkpoint().map_err(Failure::query);
    match &prepared.source {
        StreamSource::Vertex(pattern) => {
            let mut cursor = view
                .stream_graph_values_governed_at(cx, pattern, seq, policy)
                .map_err(execution_failure)?;
            deliver(columns, seq.0, &mut cursor, robot, out, checkpoint).await
        }
        StreamSource::VertexProbe(pattern) => {
            let mut cursor = view
                .stream_graph_probes_governed_at(cx, pattern, seq, policy)
                .map_err(execution_failure)?;
            deliver(columns, seq.0, &mut cursor, robot, out, checkpoint).await
        }
        StreamSource::Edge(pattern) => {
            let mut cursor = view
                .stream_graph_edges_governed_at(cx, pattern, seq, policy)
                .map_err(execution_failure)?;
            deliver(columns, seq.0, &mut cursor, robot, out, checkpoint).await
        }
        StreamSource::EdgeJoin(pattern) => {
            let mut cursor = view
                .stream_graph_edge_joins_governed_at(cx, pattern, seq, policy)
                .map_err(execution_failure)?;
            deliver(columns, seq.0, &mut cursor, robot, out, checkpoint).await
        }
        StreamSource::Projection(query) => {
            let mut cursor = view
                .stream_graph_projection_governed_at(cx, query, seq, policy)
                .map_err(execution_failure)?;
            deliver(columns, seq.0, &mut cursor, robot, out, checkpoint).await
        }
    }
}

pub(super) async fn run_query<V: Vfs + Clone>(
    view: &mut BufferedReadView<V>,
    cx: &QueryCx,
    options: &Options,
    prepared: &PreparedQuery,
    resolver: Option<&(dyn fgdb_types::CanonicalScalarResolver + Send + Sync)>,
    robot: bool,
    out: &mut impl Write,
) -> Result<(), Failure> {
    match prepared {
        PreparedQuery::Streaming(prepared) => run(view, cx, options, prepared, robot, out).await,
        PreparedQuery::Spilling(prepared) => {
            super::spill::run_buffered(view, cx, options, prepared, resolver, robot, out).await
        }
    }
}

type Pulled<'a, Row, E> = Pin<Box<dyn Future<Output = Option<Result<Row, E>>> + Send + 'a>>;
type Cancel = Box<asupersync::error::Error>;

// One pull from the selected native async cursor. The pull is boxed as
// `dyn Future + Send` so a caller's Send proof stops here. An `AsyncFnMut`
// seam returns a lifetime-generic future that rustc cannot prove Send
// ("higher-ranked lifetime error") once a lab root holds the delivery loop.
trait NativeRows {
    type Row: AsRef<GraphValueRow>;
    type Error: std::error::Error + 'static;
    fn pull(&mut self) -> Pulled<'_, Self::Row, Self::Error>;
}

impl<V: Vfs + Clone> NativeRows for BufferedQueryCursor<'_, '_, V> {
    type Row = BufferedQueryRow<GraphValueRow>;
    type Error = BufferedQueryError;
    fn pull(&mut self) -> Pulled<'_, Self::Row, Self::Error> {
        Box::pin(self.next())
    }
}

impl<V: Vfs + Clone> NativeRows for BufferedProjectionCursor<'_, '_, V> {
    type Row = BufferedProjectionRow;
    type Error = BufferedProjectionError;
    fn pull(&mut self) -> Pulled<'_, Self::Row, Self::Error> {
        Box::pin(self.next())
    }
}

impl<S, F> NativeRows for AsyncEdgeScanCursor<S, F>
where
    S: AsyncEdgeScanSource,
    S::Error: std::error::Error + 'static,
    F: FnMut() -> Result<(), Cancel> + Send,
{
    type Row = AsyncEdgeScanOutput<S::OutputGuard>;
    type Error = GqlQueryError<EdgeScanError<S::Error>, Cancel>;
    fn pull(&mut self) -> Pulled<'_, Self::Row, Self::Error> {
        Box::pin(self.next())
    }
}

impl<S, F> NativeRows for AsyncVertexProbeCursor<S, F, GraphValueRow>
where
    S: AsyncGraphWalkSource,
    S::Error: std::error::Error + 'static,
    F: FnMut() -> Result<(), Cancel> + Send,
{
    type Row = AsyncVertexScanOutput<GraphValueRow, S::OutputGuard>;
    type Error = GqlQueryError<VertexScanError<S::Error>, Cancel>;
    fn pull(&mut self) -> Pulled<'_, Self::Row, Self::Error> {
        Box::pin(self.next())
    }
}

impl<S, F> NativeRows for AsyncEdgeJoinCursor<S, F>
where
    S: AsyncEdgeJoinSource,
    S::Error: std::error::Error + 'static,
    F: FnMut() -> Result<(), Cancel> + Send,
{
    type Row = AsyncEdgeJoinOutput<S::OutputGuard>;
    type Error = GqlQueryError<EdgeScanError<S::Error>, Cancel>;
    fn pull(&mut self) -> Pulled<'_, Self::Row, Self::Error> {
        Box::pin(self.next())
    }
}

// This is a delivery seam, not a new graph source. Each loop makes exactly
// one pull from the selected native async cursor. AsRef borrows the value from
// its owner; the owner and its MemoryCharge live through encoding and flush.
async fn deliver(
    columns: &[String],
    seq: u64,
    rows: &mut impl NativeRows,
    robot: bool,
    out: &mut impl Write,
    mut checkpoint: impl FnMut() -> Result<(), Failure>,
) -> Result<(), Failure> {
    let mut sent = 0u64;
    let result = async {
        checkpoint()?;
        emit(out, &stream::header_line(columns, seq, robot))?;
        out.flush().map_err(Failure::io)?;
        loop {
            checkpoint()?;
            let Some(row) = rows.pull().await else { break };
            let row = row.map_err(execution_failure)?;
            if row.as_ref().values().len() != columns.len() {
                return Err(Failure::query(
                    "stream row width does not match native columns",
                ));
            }
            let count = sent
                .checked_add(1)
                .ok_or_else(|| Failure::query("stream delivery counter overflow"))?;
            let line = stream::row_line(row.as_ref(), robot, &mut checkpoint)?;
            checkpoint()?;
            emit(out, &line)?;
            out.flush().map_err(Failure::io)?;
            sent = count;
            drop(row);
        }
        checkpoint()?;
        emit(out, &stream::summary_line(seq, sent, robot))?;
        out.flush().map_err(Failure::io)
    }
    .await;
    result.map_err(|error| stream::incomplete(error, sent))
}

#[cfg(test)]
mod tests;
