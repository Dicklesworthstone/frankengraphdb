//! One statement through a capability-authorized session: the execution
//! path every surface (FGP, HTTP and Bolt) shares, so adapters differ only in
//! framing, never in authority, statement classes or error classes.

pub(crate) mod buffered;
mod conditional;
mod difference;
mod edge_upsert_output;
pub(crate) use edge_upsert_output::{
    collect as graph_output_rows, collect_aggregate as graph_output_aggregate,
    collect_query as graph_output_read, metadata_checked as graph_output_value_checked,
};
pub(crate) mod ordered;
mod prepared;
mod read_batch;
mod subscription;
pub(crate) mod transaction;
pub(crate) use conditional::{
    authorize_write, current_write_head, write_if_current, write_if_current_framed, write_if_head,
    write_if_head_framed,
};
pub(crate) use difference::{DifferenceAnswer, read_difference, read_prepared_difference};
pub(crate) use prepared::{
    PreparedDefinition, PreparedRead, prepare_statement, read_prepared_session_for,
    run_prepared_batch, run_prepared_framed,
};
#[cfg(test)]
pub(crate) use prepared::{prepare_read, read_prepared, read_prepared_session, run_prepared};
pub(crate) use read_batch::{
    ReadBatchAnswer, read_batch, read_prepared_batch, read_statement_batch,
};
pub use subscription::{DurableDelivery, ServedDurableError, ServedDurableSubscription};
pub(crate) use subscription::{
    acknowledge_durable, backpressure_durable, poll, poll_durable, reset_durable, resume_durable,
    subscribe, subscribe_durable,
};
pub(crate) use transaction::{NativeReadTransaction, NativeWriteTransaction};

use crate::recovery::{Generation, Unavailable};
use crate::{Served, TRUNK, convert, unix_millis};
use asupersync::Cx;
use fgdb::{QueryError, QueryResult};
use fgdb_gql::{
    GqlMapArgumentText, GqlQueryError, GqlTextOffsets, PreparedGraphEdgeMergeQuery,
    PreparedGraphEdgeMergeQueryText, PreparedGraphEdgeUpsertQuery,
    PreparedGraphEdgeUpsertQueryText, PreparedGraphInsertQuery, PreparedGraphInsertQueryText,
    PreparedGraphMutationQuery, PreparedGraphMutationQueryText, PreparedGraphVertexUpsertQuery,
    PreparedGraphVertexUpsertQueryText, PreparedGraphWriteChain, PreparedGraphWriteChainText,
};
use fgdb_protocol::body::{BranchHead, ErrorCode, Execute, ExecuteBatch, Outcome, WireValue};
use fgdb_types::{EmbeddedTxnCompletion, PurposeContexts};
use fgdb_warden::CapabilityToken;

pub(crate) fn budget_flag(message: &str) -> Option<&'static str> {
    if message.contains("GQL SnapshotRecords budget exceeded:") {
        Some("--max-snapshot-records")
    } else if message.contains("GQL ResultRows budget exceeded:") {
        Some("--max-result-rows")
    } else if message.contains("GLA WorkUnits limit exceeded:") {
        Some("--max-work-units")
    } else if message.contains("GLA ScratchEntries limit exceeded:") {
        Some("--max-scratch-entries")
    } else {
        None
    }
}

/// A refusal of one statement, reported on its child stream.
pub(crate) struct Refusal {
    pub(crate) code: ErrorCode,
    pub(crate) message: String,
}

impl Refusal {
    pub(crate) fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        let mut message = message.into();
        if code == ErrorCode::Budget
            && !message.contains(" (raise with ")
            && let Some(flag) = budget_flag(&message)
        {
            message.push_str(" (raise with ");
            message.push_str(flag);
            message.push(')');
        }
        Self { code, message }
    }
}

impl From<Unavailable> for Refusal {
    fn from(error: Unavailable) -> Self {
        Self::new(error.code(), error.message())
    }
}

/// A complete, already-decided statement answer.
pub(crate) struct Answer<R = Vec<Vec<WireValue>>> {
    pub(crate) columns: Vec<String>,
    pub(crate) rows: R,
    pub(crate) outcome: Outcome,
    pub(crate) generation: Generation,
    /// What a write created, from the exact stats of its program or of its
    /// RETURN family (chains included, which run there with or without a
    /// RETURN); Bolt reports it as `stats` (fgdb-xwmqs). Reads leave it zero.
    pub(crate) created: Created,
    /// Cold results keep their copy allowance and source slot until delivery
    /// completes, is cancelled, or the transport is dropped.
    pub(crate) retained: Option<buffered::BufferedOutput>,
}

/// The vertices and relationships a write program created.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Created {
    pub(crate) vertices: u64,
    pub(crate) edges: u64,
}

/// A statement's type-erased future: one `Send` proof here keeps every
/// connection future shallow enough for the compiler's recursion limit.
pub(crate) type Execution<'a, R = Vec<Vec<WireValue>>> =
    core::pin::Pin<Box<dyn core::future::Future<Output = Result<Answer<R>, Refusal>> + Send + 'a>>;

/// Run a read statement on a read-only authorized session.
pub(crate) fn read<'a>(
    cx: &'a Cx,
    db: &'a Served,
    token: &'a CapabilityToken,
    statement: &'a Execute,
) -> Execution<'a> {
    Box::pin(read_inner(cx, db, token, statement))
}

/// Run a write statement as one autocommit program on an authorized session.
pub(crate) fn write<'a>(
    cx: &'a Cx,
    db: &'a Served,
    token: &'a CapabilityToken,
    statement: &'a Execute,
) -> Execution<'a> {
    Box::pin(write_inner(cx, db, token, statement, None, None))
}

/// Admit every RETURN schema and row against the negotiated FGP frame budget
/// while the native write still owns its private rollback workspace.
pub(crate) fn write_framed<'a>(
    cx: &'a Cx,
    db: &'a Served,
    token: &'a CapabilityToken,
    statement: &'a Execute,
    frame_budget: usize,
) -> Execution<'a> {
    Box::pin(write_inner(
        cx,
        db,
        token,
        statement,
        None,
        Some(frame_budget),
    ))
}

/// Consume one deferred no-RETURN request in its original recovery generation.
/// Its local bookmark is a lower bound, not a historical write snapshot.
/// This does not turn the queued request into a durable prepared transaction.
pub(crate) fn write_no_return_at<'a>(
    cx: &'a Cx,
    db: &'a Served,
    token: &'a CapabilityToken,
    statement: &'a Execute,
    generation: &'a Generation,
    minimum_seq: fgdb_types::CommitSeq,
) -> Execution<'a> {
    Box::pin(write_inner(
        cx,
        db,
        token,
        statement,
        Some((generation, minimum_seq)),
        None,
    ))
}

/// One finite parameter batch through the same native authorized program as
/// embedded ingestion. The request can select no identity or raw write batch.
pub(crate) fn write_batch<'a>(
    cx: &'a Cx,
    db: &'a Served,
    token: &'a CapabilityToken,
    statement: &'a ExecuteBatch,
) -> Execution<'a> {
    write_batch_with_head(cx, db, token, statement, None)
}

/// A read-only authorized session over one served database: it cannot
/// express a write, pins one generation, and outlives the read lock.
pub(crate) struct ReadSession<'a> {
    native: fgdb::AuthorizedReadSession<'a, crate::Symbols, fn() -> u64>,
    generation: Generation,
    symbols: crate::Symbols,
}

/// A native source position, never a collected result. Each nonblocking poll
/// enters the retained recovery generation; no generation guard or writer
/// lock remains held while an aggregate yields or the client withholds credit.
pub(crate) struct ReadCursor<'q> {
    native: ReadSource<'q>,
    generation: Generation,
}

enum ReadSource<'q> {
    Rows(fgdb::AuthorizedAsyncRowCursor<'q>),
    Aggregate(fgdb::AuthorizedAsyncAggregateCursor<'q>),
    Buffered(fgdb::AuthorizedBufferedRowCursor<'q, asupersync::fs::UnixVfs, fn() -> u64>),
}

impl ReadCursor<'_> {
    #[cfg(test)]
    pub(crate) fn is_aggregate(&self) -> bool {
        matches!(self.native, ReadSource::Aggregate(_))
    }

    pub(crate) fn columns(&self) -> &[String] {
        match &self.native {
            ReadSource::Rows(cursor) => cursor.columns(),
            ReadSource::Aggregate(cursor) => cursor.columns(),
            ReadSource::Buffered(cursor) => cursor.columns(),
        }
    }
    pub(crate) fn snapshot_seq(&self) -> u64 {
        match &self.native {
            ReadSource::Rows(cursor) => cursor.snapshot_seq().0,
            ReadSource::Aggregate(cursor) => cursor.snapshot_seq().0,
            ReadSource::Buffered(cursor) => cursor.snapshot_seq().0,
        }
    }
    pub(crate) fn exhausted(&self) -> bool {
        let state = match &self.native {
            ReadSource::Rows(cursor) => cursor.state(),
            ReadSource::Aggregate(cursor) => cursor.state(),
            ReadSource::Buffered(cursor) => cursor.state(),
        };
        state == fgdb_gql::stream::VertexScanState::Exhausted
    }

    pub(crate) async fn next(&mut self) -> Result<Option<Vec<WireValue>>, Refusal> {
        let generation = self.generation.clone();
        ordered::in_generation(&generation, async {
            match &mut self.native {
                ReadSource::Rows(cursor) => cursor
                    .next_row()
                    .await
                    .map(|row| row.map(|row| row.values().iter().map(convert::graph).collect()))
                    .map_err(query_refusal),
                ReadSource::Aggregate(cursor) => cursor
                    .next_row()
                    .await
                    .map(|row| {
                        row.map(|row| {
                            // The native compiler validates these RETURN ordinals before
                            // opening a source. Preserve exact aggregate domains and
                            // repeated keys without a lossy row-value intermediate.
                            cursor
                                .output_slots()
                                .iter()
                                .map(|slot| match *slot {
                                    fgdb_gql::GraphAggregateTextSlot::GroupKey(at) => {
                                        convert::graph(&row.keys()[at])
                                    }
                                    fgdb_gql::GraphAggregateTextSlot::Aggregate(at) => {
                                        convert::cell(&row.values()[at])
                                    }
                                })
                                .collect()
                        })
                    })
                    .map_err(query_refusal),
                ReadSource::Buffered(cursor) => cursor
                    .next()
                    .await
                    .transpose()
                    .map(|row| row.map(|row| row.values().iter().map(convert::graph).collect()))
                    .map_err(buffered::refusal),
            }
        })
        .await
    }
}

pub(crate) enum SessionError {
    Query(QueryError),
    Unavailable(Unavailable),
}

impl From<QueryError> for SessionError {
    fn from(error: QueryError) -> Self {
        Self::Query(error)
    }
}

impl ReadSession<'_> {
    pub(crate) fn generation(&self) -> Generation {
        self.generation.clone()
    }

    pub(crate) fn symbols(&self) -> &crate::Symbols {
        &self.symbols
    }

    #[cfg(test)]
    pub(crate) fn query(
        &mut self,
        cx: &fgdb_types::QueryCx,
        text: &str,
        parameters: &fgdb_gql::GqlParameters,
    ) -> Result<QueryResult, SessionError> {
        self.query_with_snapshot(cx, text, parameters)
            .map(|(result, _)| result)
    }

    pub(crate) fn query_with_snapshot(
        &mut self,
        cx: &fgdb_types::QueryCx,
        text: &str,
        parameters: &fgdb_gql::GqlParameters,
    ) -> Result<(QueryResult, fgdb_types::CommitSeq), SessionError> {
        let _operation = self.generation.enter().map_err(SessionError::Unavailable)?;
        let result = self.native.query_with_snapshot(cx, text, parameters);
        // A concurrently fenced write invalidates this source result even
        // when its immutable snapshot remains readable in the engine.
        self.generation.check().map_err(SessionError::Unavailable)?;
        result.map_err(SessionError::Query)
    }

    /// Convert and hydrate a complete read while its one native execution
    /// permit is live. The adapter must not publish callback output until the
    /// final authority and source-generation checks both succeed.
    pub(crate) fn query_with_graph_output<T>(
        &mut self,
        cx: &fgdb_types::QueryCx,
        text: &str,
        parameters: &fgdb_gql::GqlParameters,
        output: impl FnOnce(
            QueryResult,
            &mut dyn FnMut(u64) -> Result<(), QueryError>,
            &mut dyn fgdb::AuthorizedReadOutput,
        ) -> Result<T, Refusal>,
    ) -> Result<(T, fgdb_types::CommitSeq), Refusal> {
        let generation = self.generation.clone();
        let _operation = generation.enter().map_err(Refusal::from)?;
        let result =
            self.native
                .query_with_graph_output(cx, text, parameters, output, query_refusal);
        generation.check().map_err(Refusal::from)?;
        result
    }

    pub(crate) fn prepare(
        &mut self,
        cx: &fgdb_types::QueryCx,
        text: &str,
        parameters: &fgdb_gql::GqlParameters,
    ) -> Result<fgdb::AuthorizedPreparedRead, Refusal> {
        let generation = self.generation.clone();
        let _operation = generation.enter().map_err(Refusal::from)?;
        let prepared = self.native.prepare(cx, text, parameters);
        generation.check().map_err(Refusal::from)?;
        prepared.map_err(query_refusal)
    }

    #[cfg(test)]
    pub(crate) fn stream<'q>(
        &'q mut self,
        cx: &'q fgdb_types::QueryCx,
        text: &str,
        parameters: &fgdb_gql::GqlParameters,
    ) -> Result<ReadCursor<'q>, Refusal> {
        let prepared = self.prepare(cx, text, parameters)?;
        self.stream_prepared(cx, &prepared, parameters)
    }

    pub(crate) fn stream_prepared<'q>(
        &'q mut self,
        cx: &'q fgdb_types::QueryCx,
        prepared: &fgdb::AuthorizedPreparedRead,
        parameters: &fgdb_gql::GqlParameters,
    ) -> Result<ReadCursor<'q>, Refusal> {
        let generation = self.generation.clone();
        let _operation = generation.enter().map_err(Refusal::from)?;
        // Classification selects exactly one existing physical compiler. A
        // refused aggregate profile never falls back to eager materialization.
        let cursor = match prepared.facade_class() {
            fgdb::NativeReadClass::Aggregate
            | fgdb::NativeReadClass::TemporalAggregate
            | fgdb::NativeReadClass::PipelineAggregate => self
                .native
                .stream_aggregate_async(cx, prepared, parameters)
                .map(ReadSource::Aggregate),
            _ => self
                .native
                .stream_async(cx, prepared, parameters)
                .map(ReadSource::Rows),
        };
        generation.check().map_err(Refusal::from)?;
        Ok(ReadCursor {
            native: cursor.map_err(query_refusal)?,
            generation,
        })
    }
}

/// Open a read session for `token` and report the generation it pinned.
#[cfg(test)]
pub(crate) async fn read_session<'a>(
    cx: &Cx,
    db: &'a Served,
    token: &CapabilityToken,
) -> Result<(ReadSession<'a>, fgdb_types::CommitSeq), Refusal> {
    read_session_for(cx, db, token, &[]).await
}

/// Select one resolver for the exact snapshots used by this request. A batch
/// or difference cannot share one reverse catalog across incompatible cuts.
pub(crate) async fn read_session_for<'a>(
    cx: &Cx,
    db: &'a Served,
    token: &CapabilityToken,
    statements: &[(&str, &fgdb_gql::GqlParameters)],
) -> Result<(ReadSession<'a>, fgdb_types::CommitSeq), Refusal> {
    read_session_selected(cx, db, token, statements, &[]).await
}

pub(super) async fn read_session_at<'a>(
    cx: &Cx,
    db: &'a Served,
    token: &CapabilityToken,
    cuts: &[Option<fgdb_types::CommitSeq>],
) -> Result<(ReadSession<'a>, fgdb_types::CommitSeq), Refusal> {
    read_session_selected(cx, db, token, &[], cuts).await
}

async fn read_session_selected<'a>(
    cx: &Cx,
    db: &'a Served,
    token: &CapabilityToken,
    statements: &[(&str, &fgdb_gql::GqlParameters)],
    explicit_cuts: &[Option<fgdb_types::CommitSeq>],
) -> Result<(ReadSession<'a>, fgdb_types::CommitSeq), Refusal> {
    let _operation = db.db.enter().map_err(Refusal::from)?;
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let query = crate::query_cx(&contexts);
    let now = unix_millis();
    let capability = db
        .authority
        .verify_at(token, TRUNK, now)
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    let mut admission = capability
        .begin_read_at(TRUNK, now)
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    let admitted_generation = db.db.generation().map_err(Refusal::from)?;
    let mut cuts = explicit_cuts.to_vec();
    for (text, parameters) in statements {
        admission
            .charge_work_at(
                unix_millis(),
                (text.len() as u64).saturating_add(parameters.canonical_byte_len() as u64),
            )
            .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
        query
            .checkpoint()
            .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
        let cut = query.with_restriction(|| statement_catalog_cut(text, parameters));
        admission
            .checkpoint_at(unix_millis())
            .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
        query
            .checkpoint()
            .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
        admitted_generation.check().map_err(Refusal::from)?;
        cuts.push(cut?);
    }
    let (view, generation) = db.db.read_view(cx).await.map_err(Refusal::from)?;
    // The view owns both graph and frontier; publication can advance without
    // changing either half of this session's answer.
    let frontier = view.frontier();
    let symbols = symbols_at(&view, &db.symbols, &cuts);
    admission
        .checkpoint_at(unix_millis())
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    query
        .checkpoint()
        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
    generation.check().map_err(Refusal::from)?;
    let symbols = symbols?;
    let session = view
        .authorized_read_session(
            &query,
            &db.authority,
            token,
            TRUNK,
            symbols.clone(),
            db.query_policy,
            unix_millis as fn() -> u64,
        )
        .map_err(query_refusal)?;
    generation.check().map_err(Refusal::from)?;
    Ok((
        ReadSession {
            native: session,
            generation,
            symbols,
        },
        frontier,
    ))
}

pub(super) fn statement_catalog_cut(
    text: &str,
    parameters: &fgdb_gql::GqlParameters,
) -> Result<Option<fgdb_types::CommitSeq>, Refusal> {
    let lowered = GqlMapArgumentText::lower_fields(text, parameters);
    let (text, parameters) = lowered
        .as_ref()
        .map_or((text, parameters), |(lowered, parameters)| {
            (lowered.text(), parameters)
        });
    let selector = fgdb_gql::PreparedGraphBranchText::prepare(text)
        .map_err(|error| Refusal::new(ErrorCode::Statement, error.to_string()))?;
    let selected = selector
        .bind_parameters(parameters)
        .map_err(|error| Refusal::new(ErrorCode::Statement, error.to_string()))?;
    if selected.branch().is_some_and(|branch| branch != TRUNK) {
        return Err(Refusal::new(
            ErrorCode::PermissionDenied,
            "the statement names a different branch",
        ));
    }
    fgdb_gql::bind_graph_snapshot_selector(selected.statement(), selected.parameters())
        .map_err(|error| Refusal::new(ErrorCode::Statement, error.to_string()))
}

pub(super) fn same_symbols(left: &crate::Symbols, right: &crate::Symbols) -> bool {
    let left = left.borrowed_reverse_catalog();
    let right = right.borrowed_reverse_catalog();
    std::ptr::eq(left, right) || left == right
}

pub(super) fn symbols_at(
    view: &fgdb::EmbeddedReadView,
    declarations: &crate::Symbols,
    cuts: &[Option<fgdb_types::CommitSeq>],
) -> Result<crate::Symbols, Refusal> {
    let at = |cut| {
        if cut == view.frontier() {
            Ok(std::borrow::Cow::Borrowed(view.symbol_catalog()))
        } else {
            view.symbol_catalog_at(cut)
                .map(std::borrow::Cow::Owned)
                .map_err(|error| match error {
                    fgdb::SymbolCatalogError::Read(error) => query_refusal(QueryError::Read(error)),
                    error => Refusal::new(ErrorCode::Execution, error.to_string()),
                })
        }
    };
    let first = cuts.first().copied().flatten().unwrap_or(view.frontier());
    let catalog = at(first)?;
    let selected = declarations.with_catalog(&catalog).map_err(|_| {
        Refusal::new(
            ErrorCode::Conflict,
            "configured symbol bindings conflict with the selected catalog",
        )
    })?;
    for cut in cuts.iter().skip(1) {
        let cut = cut.unwrap_or(view.frontier());
        if cut == first {
            continue;
        }
        let other = at(cut)?;
        let other = declarations.with_catalog(&other).map_err(|_| {
            Refusal::new(
                ErrorCode::Conflict,
                "configured symbol bindings conflict with the selected catalog",
            )
        })?;
        if !same_symbols(&selected, &other) {
            return Err(Refusal::new(
                ErrorCode::Statement,
                "this request spans snapshots with different symbol catalogs; query each snapshot separately",
            ));
        }
    }
    Ok(selected)
}

async fn read_inner(
    cx: &Cx,
    db: &Served,
    token: &CapabilityToken,
    statement: &Execute,
) -> Result<Answer, Refusal> {
    authorize_read(db, token)?;
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let query = crate::query_cx(&contexts);
    let parameters = db
        .parameters(&statement.parameters)
        .map_err(|error| Refusal::new(ErrorCode::Statement, error.to_string()))?;
    if db.db.fixed_buffered().is_some() {
        return buffered::collect(cx, db, token, None, &statement.statement, &parameters).await;
    }
    let (mut session, _) =
        read_session_for(cx, db, token, &[(&statement.statement, &parameters)]).await?;
    match session.query_with_snapshot(&query, &statement.statement, &parameters) {
        Ok((QueryResult::Rows { columns, rows }, snapshot)) => Ok(Answer {
            columns,
            rows: rows
                .iter()
                .map(|row| row.iter().map(convert::cell).collect())
                .collect(),
            outcome: Outcome::Rows { seq: snapshot.0 },
            generation: session.generation(),
            created: Created::default(),
            retained: None,
        }),
        Ok((QueryResult::Write { .. }, _)) => Err(Refusal::new(
            ErrorCode::Statement,
            "a write statement cannot execute as a read",
        )),
        Err(error) => Err(query_refusal(error)),
    }
}

/// Engine identities are not masked, so no capability may observe them through
/// id()/elementId() (fgdb-j687q, owner ruling 2026-09-30). The authorized
/// sessions refuse too; this covers the server's own RETURNING and
/// subscription parsers, which run before any session sees the text.
pub(crate) fn refuse_element_identity(text: &str) -> Result<(), Refusal> {
    if fgdb_gql::reads_element_identity(text) {
        return Err(Refusal::new(
            ErrorCode::PermissionDenied,
            "id() and elementId() are not available under a capability",
        ));
    }
    Ok(())
}

/// Authenticate read rights before snapshot metadata or catalog discovery.
/// The native owner repeats admission and retains the live signed allowance.
pub(crate) fn authorize_read(db: &Served, token: &CapabilityToken) -> Result<(), Refusal> {
    let now = unix_millis();
    db.authority
        .verify_at(token, TRUNK, now)
        .and_then(|capability| capability.into_read_at(TRUNK, now).map(|_| ()))
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))
}

/// Start a movable allowance so binding and native publication cannot each
/// receive the token's full work ceiling.
fn write_permit<'a>(
    db: &'a Served,
    token: &CapabilityToken,
) -> Result<fgdb_warden::ExecutionPermit<'a, fgdb_warden::WriteAccess>, Refusal> {
    let now = unix_millis();
    db.authority
        .verify_at(token, TRUNK, now)
        .and_then(|capability| capability.into_write_at(TRUNK, now))
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))
}

/// Price the caller's complete canonical transcript before map expansion,
/// statement-time capture or value binding. Unused arguments still cost bytes.
pub(crate) fn admit_write_parameters(
    permit: &mut fgdb_warden::ExecutionPermit<'_, fgdb_warden::WriteAccess>,
    parameters: &fgdb_gql::GqlParameters,
) -> Result<(), Refusal> {
    let bytes = u64::try_from(parameters.canonical_byte_len())
        .map_err(|_| Refusal::new(ErrorCode::Budget, "write argument input is too large"))?;
    permit
        .charge_work_at(unix_millis(), bytes)
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))
}

/// Bound native owners have no original argument transcript to charge again.
/// Attenuation carries the successful binding debit into their live allowance.
pub(crate) fn write_execution_token(
    permit: &fgdb_warden::ExecutionPermit<'_, fgdb_warden::WriteAccess>,
    token: &CapabilityToken,
) -> Result<CapabilityToken, Refusal> {
    let remaining = permit.predicates().limits().max_work - permit.usage().work;
    token
        .attenuate(fgdb_warden::Restriction::MaxWork(remaining))
        .map_err(|error| {
            let code = if matches!(error, fgdb_warden::Error::TooLarge) {
                ErrorCode::Budget
            } else {
                warden_code(error)
            };
            Refusal::new(code, error.to_string())
        })
}

/// Pin current names after write admission without retaining a data lock.
/// A bound definition must compare these names again under its writer guard.
pub(crate) async fn write_catalog(
    cx: &Cx,
    db: &Served,
    token: &CapabilityToken,
) -> Result<(crate::Symbols, Generation), Refusal> {
    authorize_write(db, token)?;
    let (view, generation) = db.db.read_view(cx).await.map_err(Refusal::from)?;
    authorize_write(db, token)?;
    let symbols = symbols_at(&view, &db.symbols, &[]);
    authorize_write(db, token)?;
    cx.checkpoint()
        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
    generation.check().map_err(Refusal::from)?;
    Ok((symbols?, generation))
}

/// Resolve the catalog that shares the native writer's exact publication.
/// Cached definitions may run only while their complete name mapping agrees.
pub(crate) fn write_symbols(
    db: &Served,
    token: &CapabilityToken,
    guard: &crate::recovery::WriteGuard<'_>,
    expected: Option<&crate::Symbols>,
) -> Result<crate::Symbols, Refusal> {
    authorize_write(db, token)?;
    let symbols = guard
        .symbol_catalog()
        .map_err(|error| query_refusal(QueryError::Read(error)))
        .and_then(|catalog| {
            db.symbols.with_catalog(catalog).map_err(|_| {
                Refusal::new(
                    ErrorCode::Conflict,
                    "configured symbol bindings conflict with the selected catalog",
                )
            })
        });
    authorize_write(db, token)?;
    guard.generation().check().map_err(Refusal::from)?;
    let symbols = symbols?;
    if expected.is_some_and(|expected| !same_symbols(expected, &symbols)) {
        return Err(Refusal::new(
            ErrorCode::Conflict,
            "the symbol catalog changed after write preparation; prepare the statement again",
        ));
    }
    Ok(symbols)
}

async fn write_inner(
    cx: &Cx,
    db: &Served,
    token: &CapabilityToken,
    statement: &Execute,
    deferred: Option<(&Generation, fgdb_types::CommitSeq)>,
    frame_budget: Option<usize>,
) -> Result<Answer, Refusal> {
    let mut permit = write_permit(db, token)?;
    let _operation = match deferred {
        Some((generation, _)) => generation.enter(),
        None => db.db.enter(),
    }
    .map_err(Refusal::from)?;
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let query = crate::query_cx(&contexts);
    query
        .checkpoint()
        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
    permit
        .charge_work_at(unix_millis(), statement.statement.len() as u64)
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    refuse_element_identity(&statement.statement)?;
    let parameters = query.with_restriction(|| {
        db.parameters(&statement.parameters)
            .map_err(|error| Refusal::new(ErrorCode::Statement, error.to_string()))
    });
    permit
        .checkpoint_at(unix_millis())
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    query
        .checkpoint()
        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
    if let Some((generation, _)) = deferred {
        generation.check().map_err(Refusal::from)?;
    }
    let parameters = parameters?;
    admit_write_parameters(&mut permit, &parameters)?;
    let (symbols, published_generation) = write_catalog(cx, db, token).await?;
    let returning = query.with_restriction(|| {
        ReturningTemplate::prepare(db, &symbols, &statement.statement, &parameters)
    });
    let returning = returning.and_then(|template| {
        template
            .map(|template| template.bind_current(&query, db, &parameters))
            .transpose()
    });
    permit
        .checkpoint_at(unix_millis())
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    query
        .checkpoint()
        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
    if let Some((generation, _)) = deferred {
        generation.check().map_err(Refusal::from)?;
    }
    published_generation.check().map_err(Refusal::from)?;
    if let Some(returning) = returning? {
        let execution_token = write_execution_token(&permit, token)?;
        if deferred.is_none() {
            return write_returning(cx, db, &symbols, &execution_token, returning, frame_budget)
                .await;
        }
        // Bolt retains a no-RETURN definition at RUN and executes it only at
        // PULL/DISCARD. Chains use the same checked owner as projected writes,
        // even when their only rows are private WITH input. Keep the original
        // recovery generation/bookmark fence and refuse actual RETURN here.
        if !matches!(&returning, Returning::Chain(chain) if !chain.returns_rows()) {
            return Err(Refusal::new(
                ErrorCode::Statement,
                "a deferred write cannot return rows",
            ));
        }
        return write_returning_checked(
            cx,
            db,
            &symbols,
            &execution_token,
            returning,
            deferred,
            |_, rows, _, _| Ok(rows),
        )
        .await;
    }
    // The stats owner receives these unchanged original parameters and text,
    // and reserves this same input price on its retained execution permit.
    let guard = db.db.write(cx).await.map_err(Refusal::from)?;
    if let Some((generation, minimum_seq)) = deferred {
        // Another writer may have fenced the slot while this request waited
        // for the lock. Check again before binding, allocating or mutating.
        generation.check().map_err(Refusal::from)?;
        let frontier = guard
            .frontier()
            .map_err(|error| Refusal::new(ErrorCode::Execution, error.to_string()))?;
        if frontier < minimum_seq {
            return Err(Refusal::new(
                ErrorCode::Busy,
                "the local bookmark has not been reached; no write was executed",
            ));
        }
    }
    write_stats_in_guard(cx, db, token, &statement.statement, &parameters, guard).await
}

/// Complete an ordinary stats-only program while retaining its admitted
/// exclusive writer. Conditional requests check their frontier before binding
/// and arrive here with the same guard, without a check/use lock gap.
async fn write_stats_in_guard(
    cx: &Cx,
    db: &Served,
    token: &CapabilityToken,
    statement: &str,
    parameters: &fgdb_gql::GqlParameters,
    mut guard: crate::recovery::WriteGuard<'_>,
) -> Result<Answer, Refusal> {
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let (txn, commit, query) = (
        contexts.txn(),
        contexts.commit(),
        crate::query_cx(&contexts),
    );
    let generation = guard.generation();
    let symbols = write_symbols(db, token, &guard, None)?;
    let mut session = guard
        .authorized_write_session(
            &txn,
            &commit,
            &db.authority,
            token,
            TRUNK,
            symbols,
            db.write_relation,
            db.write_policy,
            db.max_statements,
            unix_millis,
        )
        .map_err(|error| write_refusal(&error))?;
    // This path delivers only completion metadata, never identity receipts.
    // Requesting query() would charge a signed row for each affected identity
    // before discarding those receipts below, refusing useful max_rows=0
    // ingestion grants. Keep RETURN on its separately admitted result path.
    let (stats, completion) = session
        .query_stats(&query, statement, parameters)
        .await
        .map_err(|error| write_refusal(&error))?;
    let statements = stats.completed_statements as u64;
    drop(session);
    drop(guard);
    let outcome = match completion {
        EmbeddedTxnCompletion::WriteCommitted { commit_seq } => {
            // Wake subscriptions only after the write lock is released, so
            // their polls observe the published generation.
            db.commits.committed();
            Outcome::WriteCommitted {
                seq: commit_seq.0,
                statements,
            }
        }
        EmbeddedTxnCompletion::ReadClosed { snapshot_seq, .. } => Outcome::ReadClosed {
            seq: snapshot_seq.0,
            statements,
        },
    };
    Ok(Answer {
        columns: Vec::new(),
        rows: Vec::new(),
        outcome,
        generation,
        created: Created {
            vertices: stats.created_vertices,
            edges: stats.created_edges,
        },
        retained: None,
    })
}

/// Optional exact-head admission and the complete ingestion share one writer guard.
pub(crate) fn write_batch_with_head<'a>(
    cx: &'a Cx,
    db: &'a Served,
    token: &'a CapabilityToken,
    statement: &'a ExecuteBatch,
    expected_head: Option<BranchHead>,
) -> Execution<'a> {
    Box::pin(write_batch_inner(cx, db, token, statement, expected_head))
}

async fn write_batch_inner(
    cx: &Cx,
    db: &Served,
    token: &CapabilityToken,
    statement: &ExecuteBatch,
    expected_head: Option<BranchHead>,
) -> Result<Answer, Refusal> {
    authorize_write(db, token)?;
    let _operation = db.db.enter().map_err(Refusal::from)?;
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let (txn, commit, query) = (
        contexts.txn(),
        contexts.commit(),
        crate::query_cx(&contexts),
    );
    let mut guard = db.db.write(cx).await.map_err(Refusal::from)?;
    if let Some(head) = expected_head {
        authorize_write(db, token)?;
        conditional::check_write_head(&guard, head)?;
    }
    let generation = guard.generation();
    let symbols = write_symbols(db, token, &guard, None)?;
    let mut session = guard
        .authorized_write_session(
            &txn,
            &commit,
            &db.authority,
            token,
            TRUNK,
            symbols,
            db.write_relation,
            db.write_policy,
            db.max_statements,
            unix_millis,
        )
        .map_err(|error| write_refusal(&error))?;
    // Authenticate Write rights before inspecting argument values. The wire
    // codec bounds this finite request; native preparation, all bindings and
    // graph execution then share ONE signed permit inside query_batch_stats.
    let parameters = statement
        .argument_sets
        .iter()
        .enumerate()
        .map(|(record, arguments)| {
            query
                .checkpoint()
                .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
            db.parameters(arguments).map_err(|error| {
                Refusal::new(
                    ErrorCode::Statement,
                    format!("argument set {record}: {error}"),
                )
            })
        })
        .collect::<Result<Vec<_>, Refusal>>()?;
    let (stats, completion) = session
        .query_batch_stats(&query, &statement.statement, &parameters)
        .await
        .map_err(|error| write_refusal(&error))?;
    let statements = stats.completed_statements as u64;
    drop(session);
    drop(guard);
    let outcome = match completion {
        EmbeddedTxnCompletion::WriteCommitted { commit_seq } => {
            db.commits.committed();
            Outcome::WriteCommitted {
                seq: commit_seq.0,
                statements,
            }
        }
        EmbeddedTxnCompletion::ReadClosed { snapshot_seq, .. } => Outcome::ReadClosed {
            seq: snapshot_seq.0,
            statements,
        },
    };
    Ok(Answer {
        columns: Vec::new(),
        rows: Vec::new(),
        outcome,
        generation,
        created: Created {
            vertices: stats.created_vertices,
            edges: stats.created_edges,
        },
        retained: None,
    })
}
/// Prepared write projections share the same capability and native completion
/// boundary as their effects. Their collectors own RETURN semantics.
pub(crate) enum Returning {
    Chain(Box<PreparedGraphWriteChain>),
    Insert(Box<PreparedGraphInsertQuery>),
    Mutation(Box<PreparedGraphMutationQuery>),
    Merge(Box<PreparedGraphVertexUpsertQuery>),
    EdgeMerge(Box<PreparedGraphEdgeMergeQuery>),
    EdgeUpsert(Box<PreparedGraphEdgeUpsertQuery>),
}

/// Immutable parser/catalog bindings. Representative values never survive
/// preparation; each execution constructs one fresh native write definition.
/// A map argument standing for a property map (`SET n += $props`) is spliced
/// as the literal map of its keys (fgdb-0s2pq); the splice keeps no value,
/// and each execution derives its own arguments with those keys.
pub(crate) struct ReturningTemplate {
    kind: ReturningKind,
    lowered: Option<GqlMapArgumentText>,
    symbols: crate::Symbols,
}

enum ReturningKind {
    Chain(Box<PreparedGraphWriteChainText>),
    Insert(Box<PreparedGraphInsertQueryText>),
    Mutation(Box<PreparedGraphMutationQueryText>),
    Merge(Box<PreparedGraphVertexUpsertQueryText>),
    EdgeMerge(Box<PreparedGraphEdgeMergeQueryText>),
    EdgeUpsert(Box<PreparedGraphEdgeUpsertQueryText>),
}

fn returning_template_refusal(error: &dyn core::fmt::Display) -> Refusal {
    Refusal::new(ErrorCode::Statement, format!("statement: {error}"))
}

/// A statement error of a lowered statement, at the caller's bytes.
fn restored_refusal<E>(lowered: Option<&GqlMapArgumentText>, mut error: E) -> Refusal
where
    E: GqlTextOffsets + core::fmt::Display,
{
    if let Some(lowered) = lowered {
        lowered.restore(&mut error);
    }
    returning_template_refusal(&error)
}

impl ReturningTemplate {
    pub(crate) fn prepare(
        db: &Served,
        symbols: &crate::Symbols,
        text: &str,
        parameters: &fgdb_gql::GqlParameters,
    ) -> Result<Option<Self>, Refusal> {
        refuse_element_identity(text)?;
        let lowered = GqlMapArgumentText::lower(text, parameters);
        let (text, parameters) = lowered
            .as_ref()
            .map_or((text, parameters), |(lowered, derived)| {
                (lowered.text(), derived)
            });
        let recipe = lowered.as_ref().map(|(lowered, _)| lowered);
        let declarations: Vec<_> = parameters.parameter_types().collect();
        // Whole-chain classification wins over any single-write prefix.
        let kind = if PreparedGraphWriteChainText::is_chain(text)
            .map_err(|e| restored_refusal(recipe, e))?
        {
            PreparedGraphWriteChainText::prepare_with_parameter_types(
                text,
                db.write_relation,
                &declarations,
                symbols.clone(),
            )
            .map(|template| ReturningKind::Chain(Box::new(template)))
            .map_err(|e| restored_refusal(recipe, e))?
        } else if PreparedGraphInsertQueryText::has_return_clause(text)
            .map_err(|e| restored_refusal(recipe, e))?
        {
            PreparedGraphInsertQueryText::prepare_with_parameter_types(
                text,
                db.write_relation,
                &declarations,
                symbols.clone(),
            )
            .map(|template| ReturningKind::Insert(Box::new(template)))
            .map_err(|e| restored_refusal(recipe, e))?
        } else if PreparedGraphMutationQueryText::has_return_clause(text)
            .map_err(|e| restored_refusal(recipe, e))?
        {
            PreparedGraphMutationQueryText::prepare_with_parameter_types(
                text,
                db.write_relation,
                &declarations,
                symbols.clone(),
            )
            .map(|template| ReturningKind::Mutation(Box::new(template)))
            .map_err(|e| restored_refusal(recipe, e))?
        } else if PreparedGraphVertexUpsertQueryText::has_return_clause(text)
            .map_err(|e| restored_refusal(recipe, e))?
        {
            PreparedGraphVertexUpsertQueryText::prepare_with_parameter_types(
                text,
                db.write_relation,
                &declarations,
                symbols.clone(),
            )
            .map(|template| ReturningKind::Merge(Box::new(template)))
            .map_err(|e| restored_refusal(recipe, e))?
        // An ON/SET upsert binding error is terminal, never a plain-MERGE retry.
        } else if PreparedGraphEdgeUpsertQueryText::has_return_clause(text)
            .map_err(|e| restored_refusal(recipe, e))?
        {
            PreparedGraphEdgeUpsertQueryText::prepare_with_parameter_types(
                text,
                db.write_relation,
                &declarations,
                symbols.clone(),
            )
            .map(|template| ReturningKind::EdgeUpsert(Box::new(template)))
            .map_err(|e| restored_refusal(recipe, e))?
        } else if PreparedGraphEdgeMergeQueryText::has_return_clause(text)
            .map_err(|e| restored_refusal(recipe, e))?
        {
            PreparedGraphEdgeMergeQueryText::prepare_with_parameter_types(
                text,
                db.write_relation,
                &declarations,
                symbols.clone(),
            )
            .map(|template| ReturningKind::EdgeMerge(Box::new(template)))
            .map_err(|e| restored_refusal(recipe, e))?
        } else {
            return Ok(None);
        };
        Ok(Some(Self {
            kind,
            lowered: lowered.map(|(lowered, _)| lowered),
            symbols: symbols.clone(),
        }))
    }

    pub(crate) fn returns_rows(&self) -> bool {
        match &self.kind {
            ReturningKind::Chain(template) => template.returns_rows(),
            _ => true,
        }
    }

    fn parameter_schema(&self) -> std::borrow::Cow<'_, [fgdb_gql::GqlParameterSpec]> {
        use std::borrow::Cow;
        match &self.kind {
            ReturningKind::Chain(template) => Cow::Owned(template.parameter_schema()),
            ReturningKind::Insert(template) => Cow::Borrowed(template.parameter_schema()),
            ReturningKind::Mutation(template) => Cow::Borrowed(template.parameter_schema()),
            ReturningKind::Merge(template) => Cow::Borrowed(template.parameter_schema()),
            ReturningKind::EdgeMerge(template) => Cow::Borrowed(template.parameter_schema()),
            ReturningKind::EdgeUpsert(template) => Cow::Borrowed(template.parameter_schema()),
        }
    }

    /// Called only after the transport has acquired Write authority. The
    /// observation occurs outside the restricted compiler, and the bound
    /// definition retains it through every input row and native retry.
    pub(crate) fn bind_current(
        &self,
        cx: &fgdb_types::QueryCx,
        db: &Served,
        parameters: &fgdb_gql::GqlParameters,
    ) -> Result<Returning, Refusal> {
        let parameters = db
            .statement_clock
            .capture_for_template(cx, &self.parameter_schema(), parameters)
            .map_err(statement_time_refusal)?;
        cx.with_restriction(|| self.bind(&parameters))
    }

    /// PREPARE checks the representative domains without observing a clock or
    /// retaining any operand. The epoch only inhabits the implicit timestamp
    /// slot for this discarded validation binding.
    fn validate_parameters(
        &self,
        parameters: &fgdb_gql::GqlParameters,
    ) -> Result<Returning, Refusal> {
        let parameters = if self
            .parameter_schema()
            .iter()
            .any(fgdb_gql::GqlParameterSpec::is_statement_time)
        {
            std::borrow::Cow::Owned(
                parameters
                    .clone()
                    .with_statement_time(
                        fgdb_types::CanonicalTimestamp::offset_only(0, 0)
                            .expect("the Unix epoch is a canonical timestamp"),
                    )
                    .map_err(|error| returning_template_refusal(&error))?,
            )
        } else {
            std::borrow::Cow::Borrowed(parameters)
        };
        self.bind(&parameters)
    }

    pub(crate) fn bind(&self, parameters: &fgdb_gql::GqlParameters) -> Result<Returning, Refusal> {
        let recipe = self.lowered.as_ref();
        let derived;
        let parameters = match recipe {
            Some(recipe) => {
                derived = recipe
                    .arguments(parameters)
                    .map_err(|e| returning_template_refusal(&e))?;
                &derived
            }
            None => parameters,
        };
        match &self.kind {
            ReturningKind::Chain(template) => template
                .bind_parameters(parameters)
                .map(|query| Returning::Chain(Box::new(query)))
                .map_err(|e| restored_refusal(recipe, e)),
            ReturningKind::Insert(template) => template
                .bind_parameters(parameters)
                .map(|query| Returning::Insert(Box::new(query)))
                .map_err(|e| restored_refusal(recipe, e)),
            ReturningKind::Mutation(template) => template
                .bind_parameters(parameters)
                .map(|query| Returning::Mutation(Box::new(query)))
                .map_err(|e| restored_refusal(recipe, e)),
            ReturningKind::Merge(template) => template
                .bind_parameters(parameters)
                .map(|query| Returning::Merge(Box::new(query)))
                .map_err(|e| restored_refusal(recipe, e)),
            ReturningKind::EdgeMerge(template) => template
                .bind_parameters(parameters)
                .map(|query| Returning::EdgeMerge(Box::new(query)))
                .map_err(|e| restored_refusal(recipe, e)),
            ReturningKind::EdgeUpsert(template) => template
                .bind_parameters(parameters)
                .map(|query| Returning::EdgeUpsert(Box::new(query)))
                .map_err(|e| restored_refusal(recipe, e)),
        }
    }
}

impl Returning {
    #[cfg(test)]
    pub(crate) fn prepare(
        db: &Served,
        text: &str,
        parameters: &fgdb_gql::GqlParameters,
    ) -> Result<Option<Self>, Refusal> {
        ReturningTemplate::prepare(db, &db.symbols, text, parameters)?
            .map(|template| template.bind(parameters))
            .transpose()
    }

    pub(crate) fn columns(&self) -> &[String] {
        match self {
            Self::Chain(chain) => chain.columns(),
            Self::Insert(query) => query.columns(),
            Self::Mutation(query) => query.columns(),
            Self::Merge(query) => query.columns(),
            Self::EdgeMerge(query) => query.columns(),
            Self::EdgeUpsert(query) => query.columns(),
        }
    }
}

/// Compute projected rows before the sole authorized commit. No RETURN source
/// lookup, query evaluation or new authorization happens after publication.
async fn write_returning(
    cx: &Cx,
    db: &Served,
    symbols: &crate::Symbols,
    token: &CapabilityToken,
    prepared: Returning,
    frame_budget: Option<usize>,
) -> Result<Answer, Refusal> {
    write_returning_admitted(
        cx,
        db,
        symbols,
        token,
        prepared,
        None,
        frame_budget,
        |_, rows, _, _| Ok(rows),
    )
    .await
}

/// A surface owns its final representation BEFORE the native commit, not a
/// fallible conversion after publication. Shared wire admission still checks
/// every native cell first; the surface's additional work uses the SAME live
/// signed permit. A rejected representation aborts all staged effects.
///
/// A deferred definition retains no transaction, read pin or operation permit.
/// Its original generation and bookmark floor are checked again under the
/// write lock before allocating identities or executing the native program.
/// Successful output is returned only after the native completion; an unknown
/// outcome is propagated unchanged and this owner never retries.
pub(crate) async fn write_returning_checked<R: Send>(
    cx: &Cx,
    db: &Served,
    symbols: &crate::Symbols,
    token: &CapabilityToken,
    prepared: Returning,
    deferred: Option<(&Generation, fgdb_types::CommitSeq)>,
    collect: impl FnMut(
        &[String],
        Vec<Vec<WireValue>>,
        &mut dyn FnMut(u64) -> Result<(), fgdb::WriteTxnError>,
        &mut dyn fgdb::AuthorizedWriteOutput,
    ) -> Result<R, Refusal>
    + Send,
) -> Result<Answer<R>, Refusal> {
    write_returning_admitted(cx, db, symbols, token, prepared, deferred, None, collect).await
}

/// The shared checked owner for surface-specific collection and FGP frame
/// admission. A framed caller only narrows output representability; it cannot
/// change the statement's authority, generation, effects or completion owner.
#[allow(clippy::too_many_arguments)]
async fn write_returning_admitted<R: Send>(
    cx: &Cx,
    db: &Served,
    symbols: &crate::Symbols,
    token: &CapabilityToken,
    prepared: Returning,
    deferred: Option<(&Generation, fgdb_types::CommitSeq)>,
    frame_budget: Option<usize>,
    collect: impl FnMut(
        &[String],
        Vec<Vec<WireValue>>,
        &mut dyn FnMut(u64) -> Result<(), fgdb::WriteTxnError>,
        &mut dyn fgdb::AuthorizedWriteOutput,
    ) -> Result<R, Refusal>
    + Send,
) -> Result<Answer<R>, Refusal> {
    let _operation = match deferred {
        Some((generation, _)) => generation.enter(),
        None => db.db.enter(),
    }
    .map_err(Refusal::from)?;
    let guard = db.db.write(cx).await.map_err(Refusal::from)?;
    if let Some((generation, minimum_seq)) = deferred {
        generation.check().map_err(Refusal::from)?;
        let frontier = guard
            .frontier()
            .map_err(|error| Refusal::new(ErrorCode::Execution, error.to_string()))?;
        if frontier < minimum_seq {
            return Err(Refusal::new(
                ErrorCode::Busy,
                "the local bookmark has not been reached; no write was executed",
            ));
        }
    }
    write_returning_in_guard(
        cx,
        db,
        symbols,
        token,
        prepared,
        guard,
        frame_budget,
        collect,
    )
    .await
}

/// Preserve native RETURN admission and completion under an already-owned
/// writer. The caller establishes any frontier condition before reaching this
/// collector; all result conversion still happens before the native commit.
#[allow(clippy::too_many_arguments)]
async fn write_returning_in_guard<R: Send>(
    cx: &Cx,
    db: &Served,
    symbols: &crate::Symbols,
    token: &CapabilityToken,
    prepared: Returning,
    mut guard: crate::recovery::WriteGuard<'_>,
    frame_budget: Option<usize>,
    mut collect: impl FnMut(
        &[String],
        Vec<Vec<WireValue>>,
        &mut dyn FnMut(u64) -> Result<(), fgdb::WriteTxnError>,
        &mut dyn fgdb::AuthorizedWriteOutput,
    ) -> Result<R, Refusal>
    + Send,
) -> Result<Answer<R>, Refusal> {
    write_symbols(db, token, &guard, Some(symbols))?;
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let (txn, commit, query) = (
        contexts.txn(),
        contexts.commit(),
        crate::query_cx(&contexts),
    );
    let columns = prepared.columns().to_vec();
    let generation = guard.generation();
    // RETURN changes delivered rows, never the host's write authority. Derive
    // each native policy from the SAME configured program policy as rowless
    // writes. Reconstructing defaults here bypasses custom creation/effect
    // ceilings (including zero), and a read policy can be looser than a write
    // policy. Final signed row admission stays with the authorized collectors.
    let policy = db.write_policy;
    let mut admitted_rows = None;
    let mut output_refusal = None;
    let mut output = |rows: &[fgdb_gql::algebra::GraphValueRow],
                      work: &mut dyn FnMut(u64) -> Result<(), fgdb::WriteTxnError>,
                      metadata: &mut dyn fgdb::AuthorizedWriteOutput| {
        let rows =
            edge_upsert_output::collect_with_frame_budget(&columns, rows, work, frame_budget)?;
        collect(&columns, rows, work, metadata)
    };
    let result = match &prepared {
        Returning::Chain(prepared) => guard
            .execute_graph_write_chain_authorized_checked(
                &txn,
                &query,
                &commit,
                &db.authority,
                token,
                TRUNK,
                prepared,
                policy.insertion_policy(),
                unix_millis,
                |rows, work, metadata| match output(rows, work, metadata) {
                    Ok(rows) => {
                        admitted_rows = Some(rows);
                        Ok(())
                    }
                    Err(error) => {
                        output_refusal = Some(error);
                        Err(fgdb::WriteTxnError::AuthorizedMutationRefused)
                    }
                },
            )
            .await
            .map(|(stats, rows, completion)| {
                let created = Created {
                    vertices: stats.created_vertices,
                    edges: stats.created_edges,
                };
                (rows, completion, created)
            })
            .map_err(returning_refusal),
        Returning::Insert(prepared) => guard
            .execute_graph_insert_query_authorized_checked(
                &txn,
                &query,
                &commit,
                &db.authority,
                token,
                TRUNK,
                prepared,
                policy.insertion_policy(),
                unix_millis,
                |rows, work, metadata| match output(rows, work, metadata) {
                    Ok(rows) => {
                        admitted_rows = Some(rows);
                        Ok(())
                    }
                    Err(error) => {
                        // Retain the exact output/meter error. Returning
                        // Err here prevents native completion altogether;
                        // it never substitutes a refusal for Unknown.
                        output_refusal = Some(error);
                        Err(fgdb::WriteTxnError::AuthorizedMutationRefused)
                    }
                },
            )
            .await
            .map(|(stats, rows, completion)| {
                let created = Created {
                    vertices: stats.created_vertices,
                    edges: stats.created_edges,
                };
                (rows, completion, created)
            })
            .map_err(returning_refusal),
        Returning::Mutation(prepared) => guard
            .execute_graph_mutation_query_authorized_checked(
                &txn,
                &query,
                &commit,
                &db.authority,
                token,
                TRUNK,
                prepared,
                policy.mutations,
                unix_millis,
                |rows, work, metadata| match output(rows, work, metadata) {
                    Ok(rows) => {
                        admitted_rows = Some(rows);
                        Ok(())
                    }
                    Err(error) => {
                        // Retain the exact output/meter error. Returning
                        // Err here prevents native completion altogether;
                        // it never substitutes a refusal for Unknown.
                        output_refusal = Some(error);
                        Err(fgdb::WriteTxnError::AuthorizedMutationRefused)
                    }
                },
            )
            .await
            // SET, REMOVE and DELETE create nothing.
            .map(|(_, rows, completion)| (rows, completion, Created::default()))
            .map_err(returning_refusal),
        Returning::Merge(prepared) => guard
            .execute_graph_vertex_upserts_query_authorized_checked(
                &txn,
                &query,
                &commit,
                &db.authority,
                token,
                TRUNK,
                prepared,
                policy.vertex_upsert_policy(),
                unix_millis,
                |rows, work, metadata| match output(rows, work, metadata) {
                    Ok(rows) => {
                        admitted_rows = Some(rows);
                        Ok(())
                    }
                    Err(error) => {
                        // Retain the exact output/meter error. Returning
                        // Err here prevents native completion altogether;
                        // it never substitutes a refusal for Unknown.
                        output_refusal = Some(error);
                        Err(fgdb::WriteTxnError::AuthorizedMutationRefused)
                    }
                },
            )
            .await
            .map(|(stats, rows, completion)| {
                let created = Created {
                    vertices: stats.merge.created_vertices,
                    edges: 0,
                };
                (rows, completion, created)
            })
            .map_err(returning_refusal),
        Returning::EdgeUpsert(prepared) => guard
            .execute_graph_edge_upserts_query_authorized_checked(
                &txn,
                &query,
                &commit,
                &db.authority,
                token,
                TRUNK,
                prepared,
                policy.edge_upsert_policy(),
                unix_millis,
                |rows, work, metadata| match output(rows, work, metadata) {
                    Ok(rows) => {
                        admitted_rows = Some(rows);
                        Ok(())
                    }
                    Err(error) => {
                        // Retain the exact output/meter error. Returning
                        // Err here prevents native completion altogether;
                        // it never substitutes a refusal for Unknown.
                        output_refusal = Some(error);
                        Err(fgdb::WriteTxnError::AuthorizedMutationRefused)
                    }
                },
            )
            .await
            .map(|(stats, rows, completion)| {
                let created = Created {
                    vertices: 0,
                    edges: stats.created_edges,
                };
                (rows, completion, created)
            })
            .map_err(returning_refusal),
        Returning::EdgeMerge(prepared) => guard
            .execute_graph_edge_merge_query_authorized_checked(
                &txn,
                &query,
                &commit,
                &db.authority,
                token,
                TRUNK,
                prepared,
                policy.edge_merge_policy(),
                unix_millis,
                |rows, work, metadata| match output(rows, work, metadata) {
                    Ok(rows) => {
                        admitted_rows = Some(rows);
                        Ok(())
                    }
                    Err(error) => {
                        output_refusal = Some(error);
                        Err(fgdb::WriteTxnError::AuthorizedMutationRefused)
                    }
                },
            )
            .await
            .map(|(stats, rows, completion)| {
                let created = Created {
                    vertices: 0,
                    edges: stats.created_edges,
                };
                (rows, completion, created)
            })
            .map_err(returning_refusal),
    };
    drop(guard);
    let (_execution, completion, created) =
        result.map_err(|error| output_refusal.unwrap_or(error))?;
    // Every write-RETURN family is converted and body-admitted while its
    // rollback workspace is still private. A successful checked call must
    // therefore have installed the exact rows before native completion.
    let rows = admitted_rows.expect("checked write output admission ran before completion");
    let outcome = match completion {
        EmbeddedTxnCompletion::WriteCommitted { commit_seq } => {
            db.commits.committed();
            Outcome::WriteCommitted {
                seq: commit_seq.0,
                statements: 1,
            }
        }
        EmbeddedTxnCompletion::ReadClosed { snapshot_seq, .. } => Outcome::ReadClosed {
            seq: snapshot_seq.0,
            statements: 1,
        },
    };
    Ok(Answer {
        columns,
        rows,
        outcome,
        generation,
        created,
        retained: None,
    })
}

fn returning_refusal<E, C>(error: GqlQueryError<E, C>) -> Refusal
where
    E: core::error::Error + 'static,
    C: core::error::Error + 'static,
{
    if gql_budget(&error) {
        Refusal::new(ErrorCode::Budget, error.to_string())
    } else {
        write_refusal(&error)
    }
}

fn warden_code(error: fgdb_warden::Error) -> ErrorCode {
    match error {
        fgdb_warden::Error::LimitExceeded(_) => ErrorCode::Budget,
        _ => ErrorCode::PermissionDenied,
    }
}

fn statement_time_code(error: &fgdb::StatementTimeError) -> ErrorCode {
    match error {
        fgdb::StatementTimeError::Cancelled(_) => ErrorCode::Cancelled,
        fgdb::StatementTimeError::Unavailable => ErrorCode::Execution,
        fgdb::StatementTimeError::Parameter(_) => ErrorCode::Statement,
    }
}

fn statement_time_refusal(error: fgdb::StatementTimeError) -> Refusal {
    Refusal::new(statement_time_code(&error), error.to_string())
}

fn gql_budget<E, C>(error: &GqlQueryError<E, C>) -> bool {
    matches!(error, GqlQueryError::Rows(_) | GqlQueryError::Evaluator(_))
}

/// A CALL whose name, arguments or YIELD list its procedure refused is a
/// statement error; a refusal while it ran (projection, index, kernel) is not.
fn procedure_statement<C>(
    error: &GqlQueryError<fgdb_gql::GraphSetExecutionError<fgdb::GqlError>, C>,
) -> bool {
    let GqlQueryError::Source(fgdb_gql::GraphSetExecutionError::Source(fgdb::GqlError::Procedure(
        procedure,
    ))) = error
    else {
        return false;
    };
    match procedure {
        fgdb::ProcedureError::Search(search) => !matches!(search, fgdb::HybridCallError::Index(_)),
        other => other.is_statement_refusal(),
    }
}

pub(crate) fn query_refusal(error: impl Into<SessionError>) -> Refusal {
    let error = match error.into() {
        SessionError::Query(error) => error,
        SessionError::Unavailable(error) => return error.into(),
    };
    let code = match &error {
        QueryError::Authorization(error) => warden_code(*error),
        QueryError::StatementTime(error) => statement_time_code(error),
        QueryError::Read(_) => ErrorCode::Execution,
        QueryError::Pattern(e) if gql_budget(e) => ErrorCode::Budget,
        QueryError::Aggregate(e) if gql_budget(e) => ErrorCode::Budget,
        QueryError::Set(e) if gql_budget(e) => ErrorCode::Budget,
        QueryError::Stream(e) if gql_budget(e) => ErrorCode::Budget,
        QueryError::EdgeStream(e) if gql_budget(e) => ErrorCode::Budget,
        QueryError::AggregateStream(e) if gql_budget(e) => ErrorCode::Budget,
        QueryError::EdgeAggregateStream(e) if gql_budget(e) => ErrorCode::Budget,
        QueryError::Pattern(GqlQueryError::Interrupted(_))
        | QueryError::Aggregate(GqlQueryError::Interrupted(_))
        | QueryError::Set(GqlQueryError::Interrupted(_))
        | QueryError::Stream(GqlQueryError::Interrupted(_))
        | QueryError::EdgeStream(GqlQueryError::Interrupted(_))
        | QueryError::AggregateStream(GqlQueryError::Interrupted(_))
        | QueryError::EdgeAggregateStream(GqlQueryError::Interrupted(_)) => ErrorCode::Cancelled,
        QueryError::Stream(GqlQueryError::Source(fgdb_gql::stream::VertexScanError::Plan(_)))
        | QueryError::EdgeStream(GqlQueryError::Source(
            fgdb_gql::edge_stream::EdgeScanError::Plan(_),
        )) => ErrorCode::Statement,
        QueryError::Stream(_)
        | QueryError::EdgeStream(_)
        | QueryError::AggregateStream(_)
        | QueryError::EdgeAggregateStream(_) => ErrorCode::Execution,
        QueryError::Set(e) if procedure_statement(e) => ErrorCode::Statement,
        QueryError::Pattern(_) | QueryError::Aggregate(_) | QueryError::Set(_) => {
            ErrorCode::Execution
        }
        _ => ErrorCode::Statement,
    };
    Refusal::new(code, error.to_string())
}

/// Classify a write failure by walking its typed cause chain. Nothing here
/// turns an unknown commit outcome into a refusal: that class is preserved.
pub(crate) fn write_refusal(error: &(dyn core::error::Error + 'static)) -> Refusal {
    use fgdb_gql::insertion::{GraphInsertError, GraphInsertLimitDimension};
    let mut code = ErrorCode::Statement;
    let mut source = Some(error);
    while let Some(current) = source {
        if let Some(clock) = current.downcast_ref::<fgdb::StatementTimeError>() {
            code = statement_time_code(clock);
            break;
        }
        // Native chain insertions consume the remaining cumulative creation
        // allowance directly. Their typed collector limit is a budget refusal
        // even when no GraphWriteProgram::CreationBudget wrapper exists.
        if matches!(
            current.downcast_ref::<GraphInsertError<fgdb::WriteTxnError, fgdb::WriteTxnError>>(),
            Some(GraphInsertError::Limit {
                dimension: GraphInsertLimitDimension::Vertices | GraphInsertLimitDimension::Edges,
                ..
            })
        ) {
            code = ErrorCode::Budget;
            break;
        }
        if matches!(
            current.downcast_ref::<fgdb_gql::GraphWriteProgramError<
                fgdb::WriteTxnError,
                fgdb::WriteTxnError,
                fgdb::WriteTxnError,
            >>(),
            Some(fgdb_gql::GraphWriteProgramError::CreationBudget { .. })
        ) || matches!(
            current.downcast_ref::<fgdb_gql::GraphMutationProgramError<
                fgdb::WriteTxnError,
                fgdb::WriteTxnError,
            >>(),
            Some(fgdb_gql::GraphMutationProgramError::Budget { .. })
        ) {
            code = ErrorCode::Budget;
            break;
        }
        if matches!(
            current.downcast_ref::<fgdb_gql::GraphWriteScriptBatchError>(),
            Some(fgdb_gql::GraphWriteScriptBatchError::TooManyStatements { .. })
        ) || current
            .downcast_ref::<fgdb_gql::GqlBudgetExceeded>()
            .is_some()
            || current
                .downcast_ref::<fgdb_gql::GlaLimitExceeded>()
                .is_some()
        {
            code = ErrorCode::Budget;
            break;
        }
        if current
            .downcast_ref::<fgdb_gql::GraphIntegerError>()
            .is_some()
        {
            code = ErrorCode::Execution;
            break;
        }
        if let Some(warden) = current.downcast_ref::<fgdb_warden::Error>() {
            code = warden_code(*warden);
            break;
        }
        if let Some(write) = current.downcast_ref::<fgdb::WriteError>() {
            code = match write {
                fgdb::WriteError::FirstCommitterWins { .. } => ErrorCode::Conflict,
                fgdb::WriteError::CommitOutcomeUnknown { .. }
                | fgdb::WriteError::HandleCommitOutcomeUnknown { .. }
                | fgdb::WriteError::CommittedNeedsRecovery { .. }
                | fgdb::WriteError::RecoveryRequired(_) => ErrorCode::OutcomeUnknown,
                _ => ErrorCode::Execution,
            };
            break;
        }
        if let Some(txn) = current.downcast_ref::<fgdb::WriteTxnError>() {
            match txn {
                fgdb::WriteTxnError::Interrupted(_) => {
                    code = ErrorCode::Cancelled;
                    break;
                }
                fgdb::WriteTxnError::Authorization(warden) => {
                    code = warden_code(*warden);
                    break;
                }
                fgdb::WriteTxnError::OutputLimit(_) => {
                    code = ErrorCode::Budget;
                    break;
                }
                fgdb::WriteTxnError::AuthorizedChainStepUnsupported { .. } => {
                    code = ErrorCode::Statement;
                    break;
                }
                fgdb::WriteTxnError::AuthorizedMutationRefused
                | fgdb::WriteTxnError::AuthorizedClientIdentity => {
                    code = ErrorCode::PermissionDenied;
                    break;
                }
                _ => code = ErrorCode::Execution,
            }
        }
        source = current.source();
    }
    Refusal::new(code, error.to_string())
}

/// The names visible in one published durable catalog plus the operator's
/// explicit bindings. Each namespace is filtered by the token's scope before
/// names are copied (FG-INV-20). Read rights are required, as for any statement;
/// recovery and schema publication cannot leave this view at startup's catalog.
pub(crate) struct Schema {
    pub(crate) labels: Vec<String>,
    pub(crate) relations: Vec<String>,
    pub(crate) properties: Vec<String>,
}

pub(crate) async fn schema(
    cx: &Cx,
    db: &Served,
    token: &CapabilityToken,
) -> Result<Schema, Refusal> {
    let _operation = db.db.enter().map_err(Refusal::from)?;
    let now = unix_millis();
    let capability = db
        .authority
        .verify_at(token, TRUNK, now)
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    let mut permit = capability
        .begin_read_at(TRUNK, now)
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    let (view, generation) = db.db.read_view(cx).await.map_err(Refusal::from)?;
    // Acquiring the published view can wait for an in-flight writer. Neither
    // expired authority nor a fenced generation may inspect its catalog.
    permit
        .checkpoint_at(unix_millis())
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    cx.checkpoint()
        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
    generation.check().map_err(Refusal::from)?;
    let symbols = symbols_at(&view, &db.symbols, &[]);
    permit
        .checkpoint_at(unix_millis())
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    generation.check().map_err(Refusal::from)?;
    let symbols = symbols?;
    let scope = capability.predicates();
    let visible = |names: &mut dyn Iterator<Item = (&str, u64)>, allows: &dyn Fn(u64) -> bool| {
        names
            .filter(|&(_, id)| allows(id))
            .map(|(name, _)| name.to_owned())
            .collect::<Vec<_>>()
    };
    let schema = Schema {
        labels: visible(&mut symbols.labels(), &|id| {
            scope.allows_label(fgdb_delta_types::LabelId(id))
        }),
        relations: visible(&mut symbols.relations(), &|id| {
            scope.allows_relation(fgdb_delta_types::RelationId(id))
        }),
        properties: visible(&mut symbols.properties(), &|id| {
            scope.allows_property(fgdb_delta_types::PropertyKeyId(id))
        }),
    };
    permit
        .checkpoint_at(unix_millis())
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    cx.checkpoint()
        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
    generation.check().map_err(Refusal::from)?;
    Ok(schema)
}

#[cfg(test)]
mod all_target_merge_tests;

#[cfg(test)]
mod occurrence_upsert_tests;

#[cfg(test)]
mod returning_admission_tests;

#[cfg(test)]
pub(crate) mod statement_time_tests;

#[cfg(test)]
mod budget_hint_tests {
    use super::*;
    use fgdb_gql::{GlaLimitDimension, GlaLimitExceeded, GqlBudgetDimension, GqlBudgetExceeded};

    #[test]
    fn budget_refusals_append_matching_fgdbd_serve_flag_without_touching_warden_caveats() {
        let cases = [
            (
                GqlBudgetExceeded {
                    dimension: GqlBudgetDimension::SnapshotRecords,
                    limit: 100,
                    observed: 101,
                }
                .to_string(),
                "--max-snapshot-records",
            ),
            (
                GqlBudgetExceeded {
                    dimension: GqlBudgetDimension::ResultRows,
                    limit: 50,
                    observed: 51,
                }
                .to_string(),
                "--max-result-rows",
            ),
            (
                GlaLimitExceeded {
                    dimension: GlaLimitDimension::WorkUnits,
                    limit: 1_000,
                    observed: 1_001,
                }
                .to_string(),
                "--max-work-units",
            ),
            (
                GlaLimitExceeded {
                    dimension: GlaLimitDimension::ScratchEntries,
                    limit: 500,
                    observed: 501,
                }
                .to_string(),
                "--max-scratch-entries",
            ),
        ];
        for (raw, flag) in cases {
            let refusal = Refusal::new(ErrorCode::Budget, raw.clone());
            assert_eq!(refusal.code, ErrorCode::Budget);
            assert!(
                refusal.message.ends_with(&format!(" (raise with {flag})")),
                "expected {flag} hint in {:?}",
                refusal.message
            );
            let idempotent = Refusal::new(ErrorCode::Budget, refusal.message.clone());
            assert_eq!(idempotent.message, refusal.message);
        }

        let write_snap = write_refusal(&GqlBudgetExceeded {
            dimension: GqlBudgetDimension::SnapshotRecords,
            limit: 10,
            observed: 11,
        });
        assert_eq!(write_snap.code, ErrorCode::Budget);
        assert!(write_snap.message.contains("--max-snapshot-records"));

        let write_work = write_refusal(&GlaLimitExceeded {
            dimension: GlaLimitDimension::WorkUnits,
            limit: 10,
            observed: 11,
        });
        assert_eq!(write_work.code, ErrorCode::Budget);
        assert!(write_work.message.contains("--max-work-units"));

        let warden = Refusal::new(
            ErrorCode::Budget,
            fgdb_warden::Error::LimitExceeded(fgdb_warden::LimitDimension::Work).to_string(),
        );
        assert!(!warden.message.contains("--max-"));
    }
}
