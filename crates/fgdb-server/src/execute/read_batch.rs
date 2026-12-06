//! Atomic parameterized and heterogeneous reads over one authorized, pinned
//! native session. Every result retains its selected historical cut. Neither
//! argument adaptation nor response adaptation can expose a successful prefix.

use super::*;
use asupersync::fs::UnixVfs;
use core::future::Future;
use core::pin::Pin;
use fgdb_gql::GqlParameters;
use fgdb_types::{CommitSeq, QueryCx};

pub(crate) struct ReadBatchResult {
    pub(crate) columns: Vec<String>,
    pub(crate) rows: Vec<Vec<WireValue>>,
    pub(crate) seq: u64,
}

pub(crate) struct ReadBatchAnswer {
    pub(crate) results: Vec<ReadBatchResult>,
    pub(crate) generation: Generation,
    // The complete result retires before its cold-memory reservations. The
    // transport keeps these reservations through its final physical flush.
    pub(crate) retained: Vec<buffered::BufferedOutput>,
}

#[derive(Clone, Copy)]
enum ReadBatchInput<'a> {
    Parameterized(&'a ExecuteBatch),
    Statements(&'a [Execute]),
    Prepared(&'a PreparedRead, &'a [Vec<(String, WireValue)>]),
}

type ReadBatchStatement<'a> = (&'a str, &'a [(String, WireValue)]);

impl<'a> ReadBatchInput<'a> {
    fn len(self) -> usize {
        match self {
            Self::Parameterized(batch) => batch.argument_sets.len(),
            Self::Statements(statements) => statements.len(),
            Self::Prepared(_, arguments) => arguments.len(),
        }
    }

    fn unit(self) -> &'static str {
        match self {
            Self::Parameterized(_) | Self::Prepared(_, _) => "argument sets",
            Self::Statements(_) => "statements",
        }
    }

    fn statement(self, index: usize) -> Result<ReadBatchStatement<'a>, Refusal> {
        match self {
            Self::Parameterized(batch) => Ok((&batch.statement, &batch.argument_sets[index])),
            Self::Prepared(prepared, arguments) => {
                Ok((prepared.selector.source(), &arguments[index]))
            }
            Self::Statements(statements) => {
                let statement = &statements[index];
                if statement.mode != fgdb_protocol::body::ExecuteMode::Read {
                    return Err(Refusal::new(
                        ErrorCode::Statement,
                        "a read batch accepts only read statements",
                    ));
                }
                Ok((&statement.statement, &statement.parameters))
            }
        }
    }
}

pub(crate) fn read_batch<'a>(
    cx: &'a Cx,
    db: &'a Served,
    token: &'a CapabilityToken,
    statement: &'a ExecuteBatch,
) -> Pin<Box<dyn Future<Output = Result<ReadBatchAnswer, Refusal>> + Send + 'a>> {
    Box::pin(read_batch_inner(
        cx,
        db,
        token,
        ReadBatchInput::Parameterized(statement),
    ))
}

/// Distinct statements share the same native batch owner and cumulative permit
/// as repeated parameter sets. This never loops over independent read sessions.
pub(crate) fn read_statement_batch<'a>(
    cx: &'a Cx,
    db: &'a Served,
    token: &'a CapabilityToken,
    statements: &'a [Execute],
) -> Pin<Box<dyn Future<Output = Result<ReadBatchAnswer, Refusal>> + Send + 'a>> {
    Box::pin(read_batch_inner(
        cx,
        db,
        token,
        ReadBatchInput::Statements(statements),
    ))
}

/// Attach the connection's immutable read template exactly once, then let the
/// native prepared-batch owner admit all bindings and execute them on one pin.
/// No raw-text preparation or independent per-record session is substituted.
pub(crate) fn read_prepared_batch<'a>(
    cx: &'a Cx,
    db: &'a Served,
    token: &'a CapabilityToken,
    prepared: &'a PreparedRead,
    arguments: &'a [Vec<(String, WireValue)>],
) -> Pin<Box<dyn Future<Output = Result<ReadBatchAnswer, Refusal>> + Send + 'a>> {
    Box::pin(read_batch_inner(
        cx,
        db,
        token,
        ReadBatchInput::Prepared(prepared, arguments),
    ))
}

async fn read_batch_inner(
    cx: &Cx,
    db: &Served,
    token: &CapabilityToken,
    input: ReadBatchInput<'_>,
) -> Result<ReadBatchAnswer, Refusal> {
    // This unspent admission permit checks live authority during adaptation.
    // The native session below owns the single cumulative execution budget.
    let now = unix_millis();
    let capability = db
        .authority
        .verify_at(token, TRUNK, now)
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    let mut admission = capability
        .begin_read_at(TRUNK, now)
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    let generation = db.db.generation().map_err(Refusal::from)?;
    if let ReadBatchInput::Prepared(prepared, _) = input {
        prepared.generation.check().map_err(Refusal::from)?;
    }
    let maximum = fgdb::AuthorizedReadSession::<crate::Symbols, fn() -> u64>::MAX_BATCH_STATEMENTS;
    let count = input.len();
    if !(1..=maximum).contains(&count) {
        return Err(Refusal::new(
            ErrorCode::Statement,
            format!(
                "a read batch requires between 1 and {maximum} {}",
                input.unit()
            ),
        ));
    }
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let query = crate::query_cx(&contexts);
    let mut parameters = Vec::with_capacity(count);
    for index in 0..count {
        query
            .checkpoint()
            .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
        admission
            .checkpoint_at(unix_millis())
            .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
        generation.check().map_err(Refusal::from)?;
        let (text, arguments) = input.statement(index)?;
        parameters.push((
            text,
            db.parameters(arguments)
                .map_err(|error| Refusal::new(ErrorCode::Statement, error.to_string()))?,
        ));
    }
    if let Some(fixed) = db.db.fixed_buffered() {
        // A cold transaction binds one catalog and one snapshot. Admit all
        // selectors before opening it; a mixed-cut batch cannot emit a prefix
        // or silently resolve names against a different historical catalog.
        let mut selected = None;
        for (text, parameters) in &parameters {
            let text_bytes = match input {
                ReadBatchInput::Prepared(_, _) => 0,
                _ => text.len(),
            };
            let input_bytes = text_bytes
                .checked_add(parameters.canonical_byte_len())
                .and_then(|bytes| u64::try_from(bytes).ok())
                .ok_or_else(batch_budget)?;
            admission
                .charge_work_at(unix_millis(), input_bytes)
                .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
            let cut = query.with_restriction(|| match input {
                ReadBatchInput::Prepared(prepared, _) => prepared.catalog_cut(parameters),
                _ => statement_catalog_cut(text, parameters),
            });
            admission
                .checkpoint_at(unix_millis())
                .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
            query
                .checkpoint()
                .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
            generation.check().map_err(Refusal::from)?;
            let cut = cut?.unwrap_or(fixed.publication.frontier());
            if selected.is_some_and(|selected| selected != cut) {
                return Err(Refusal::new(
                    ErrorCode::Statement,
                    "a cold read batch requires one selected snapshot; query different cuts separately",
                ));
            }
            selected = Some(cut);
        }
        return read_buffered_batch(
            cx,
            db,
            token,
            input,
            &parameters,
            generation,
            selected.ok_or_else(batch_budget)?,
        )
        .await;
    }
    let results = match input {
        ReadBatchInput::Prepared(prepared, _) => {
            let cuts = parameters
                .iter()
                .map(|(_, parameters)| {
                    admission
                        .charge_work_at(unix_millis(), parameters.canonical_byte_len() as u64)
                        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
                    query
                        .checkpoint()
                        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
                    let cut = query.with_restriction(|| prepared.catalog_cut(parameters));
                    admission
                        .checkpoint_at(unix_millis())
                        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
                    query
                        .checkpoint()
                        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
                    generation.check().map_err(Refusal::from)?;
                    prepared.generation.check().map_err(Refusal::from)?;
                    cut
                })
                .collect::<Result<Vec<_>, _>>()?;
            let (mut session, template) = ordered::in_generation(
                &prepared.generation,
                prepared::read_prepared_session_at(cx, db, token, prepared, &cuts),
            )
            .await?;
            let _operation = prepared.generation.enter().map_err(Refusal::from)?;
            let statements = parameters
                .iter()
                .map(|(_, parameters)| (&template, parameters))
                .collect::<Vec<_>>();
            session
                .native
                .execute_batch_with_snapshots(&query, &statements)
        }
        ReadBatchInput::Parameterized(_) | ReadBatchInput::Statements(_) => {
            let statements = parameters
                .iter()
                .map(|(text, parameters)| (*text, parameters))
                .collect::<Vec<_>>();
            let (mut session, _) =
                ordered::in_generation(&generation, read_session_for(cx, db, token, &statements))
                    .await?;
            let _operation = generation.enter().map_err(Refusal::from)?;
            session
                .native
                .query_batch_with_snapshots(&query, &statements)
        }
    };
    generation.check().map_err(Refusal::from)?;
    let results = results.map_err(query_refusal)?;
    let mut converted = Vec::with_capacity(results.len());
    for (result, snapshot) in results {
        let QueryResult::Rows { columns, rows } = result else {
            return Err(Refusal::new(
                ErrorCode::Statement,
                "a write statement cannot execute as a read",
            ));
        };
        let mut wire_rows = Vec::with_capacity(rows.len());
        for row in rows {
            query
                .checkpoint()
                .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
            admission
                .checkpoint_at(unix_millis())
                .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
            generation.check().map_err(Refusal::from)?;
            wire_rows.push(row.iter().map(convert::cell).collect());
        }
        converted.push(ReadBatchResult {
            columns,
            rows: wire_rows,
            seq: snapshot.0,
        });
    }
    admission
        .checkpoint_at(unix_millis())
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    query
        .checkpoint()
        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
    generation.check().map_err(Refusal::from)?;
    Ok(ReadBatchAnswer {
        results: converted,
        generation,
        retained: Vec::new(),
    })
}

struct BatchCollector;

impl buffered::GraphCollector for BatchCollector {
    type Output = (Vec<String>, Vec<Vec<WireValue>>);

    fn collect<'out, 'native: 'out>(
        self,
        query: &'out QueryCx,
        generation: &'out Generation,
        columns: Vec<String>,
        rows: Vec<Vec<WireValue>>,
        copies: &'out mut buffered::CopyAllowance,
        native: &'out mut fgdb::AuthorizedBufferedGraphOutput<'native, UnixVfs>,
    ) -> Result<buffered::GraphCollection<'out, Self::Output>, Refusal>
    where
        Self: 'out,
    {
        let pool = copies.memory_pool();
        buffered::GraphCollection::new(query, &pool, async move {
            native
                .reserve_output_work(1)
                .map_err(ordered::spool_refusal)?;
            // Row and column admission already covers wire ownership and
            // encoding. Admit the batch's result/retention vector entries
            // while the original statement permit is still live.
            copies.reserve(query, 4096)?;
            generation.check().map_err(Refusal::from)?;
            Ok((columns, rows))
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn read_buffered_batch(
    cx: &Cx,
    db: &Served,
    token: &CapabilityToken,
    input: ReadBatchInput<'_>,
    parameters: &[(&str, GqlParameters)],
    generation: Generation,
    selected: CommitSeq,
) -> Result<ReadBatchAnswer, Refusal> {
    let prepared = match input {
        ReadBatchInput::Prepared(prepared, _) => Some(prepared),
        _ => None,
    };
    let mut owner = buffered::BufferedReadTransaction::begin_at(
        cx,
        db,
        token,
        generation.clone(),
        selected,
        prepared,
    )?
    .await?;
    let mut answer = ReadBatchAnswer {
        results: Vec::new(),
        generation,
        retained: Vec::new(),
    };
    for (text, parameters) in parameters {
        answer.generation.check().map_err(Refusal::from)?;
        let lease = match answer.retained.last_mut() {
            Some(previous) => Some(previous.take_execution_lease().ok_or_else(|| {
                Refusal::new(
                    ErrorCode::Execution,
                    "the cold batch execution slot is missing",
                )
            })?),
            None => None,
        };
        let result = match prepared {
            Some(prepared) => {
                prepared.generation.check().map_err(Refusal::from)?;
                owner
                    .collect_prepared_batch(cx, db, parameters, lease, BatchCollector)?
                    .await?
            }
            None => {
                owner
                    .collect_batch(cx, db, text, parameters, lease, BatchCollector)?
                    .await?
            }
        };
        answer
            .results
            .try_reserve_exact(1)
            .map_err(|_| batch_budget())?;
        answer
            .retained
            .try_reserve_exact(1)
            .map_err(|_| batch_budget())?;
        let (columns, rows) = result.output;
        answer.results.push(ReadBatchResult {
            columns,
            rows,
            seq: result.seq,
        });
        answer.retained.push(result.retained);
    }
    owner.close(cx)?;
    answer.generation.check().map_err(Refusal::from)?;
    Ok(answer)
}

fn batch_budget() -> Refusal {
    Refusal::new(
        ErrorCode::Budget,
        "the cold read batch exceeds its output budget",
    )
}
