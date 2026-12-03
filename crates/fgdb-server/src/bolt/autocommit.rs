//! Deferred autocommit writes over Bolt's existing capability boundary.
//!
//! RUN retains one bounded request, never a transaction or database lock.
//! PULL and DISCARD consume it before awaiting the native atomic writer;
//! RESET, GOODBYE and disconnect before consumption abandon it without effects.
//! A lost terminal response is not evidence of rollback and is not replayed.

use super::*;
use crate::execute::{Returning, ReturningTemplate};
use fgdb_gql::{BoundNativeGraphWrite, GraphSymbol, PreparedGraphWriteChainText};
use fgdb_protocol::body::{Body, Execute, ExecuteMode, Outcome};
use fgdb_warden::{PlannerPredicates, Rights};

mod graph_return;

#[cfg(test)]
mod tests;

/// The request owns values, not interpolated source or client-chosen identities.
/// There is deliberately no Clone or payload-bearing Debug implementation.
pub(super) struct DeferredWrite {
    request: WriteRequest,
    minimum_seq: CommitSeq,
}

enum WriteRequest {
    Program(Execute),
    Returning {
        definition: Returning,
        symbols: crate::Symbols,
        // RUN's definition/binding debit narrows the execution allowance.
        // The native owner still checks live authority at consumption.
        token: CapabilityToken,
    },
}

pub(super) enum PendingWrite {
    Deferred(DeferredWrite),
    // Rows were admitted before the native commit. Partial delivery retains
    // this exact summary and can never re-enter the deferred execution path.
    Completed(Map),
}

// Bound the additional owned Bolt representation, including container
// capacities. This is a retained-result limit, not a process RSS claim.
const MAX_RETURN_BYTES: usize = 64 * 1024 * 1024;

fn output_budget() -> Refusal {
    Refusal::new(ErrorCode::Budget, "Bolt result exceeds the output limit")
}

fn output_work(
    work: &mut dyn FnMut(u64) -> Result<(), Refusal>,
    units: u64,
) -> Result<(), Refusal> {
    work(units)
}

fn output_bytes(total: &mut usize, bytes: usize) -> Result<(), Refusal> {
    *total = total
        .checked_add(bytes)
        .filter(|total| *total <= MAX_RETURN_BYTES)
        .ok_or_else(output_budget)?;
    Ok(())
}

fn output_slots<T>(total: &mut usize, count: usize) -> Result<(), Refusal> {
    output_bytes(
        total,
        count
            .checked_mul(std::mem::size_of::<T>())
            .ok_or_else(output_budget)?,
    )
}

/// Reserve a non-graph cell's conversion work before copying its payload.
/// Collections and graph values have their own governed encoder below.
fn admit_scalar_value(
    value: &WireValue,
    depth: usize,
    total: &mut usize,
    work: &mut dyn FnMut(u64) -> Result<(), Refusal>,
) -> Result<(), Refusal> {
    if depth > fgdb_bolt::packstream::MAX_DEPTH {
        return Err(output_budget());
    }
    let bytes = match value {
        WireValue::List(_)
        | WireValue::Map(_)
        | WireValue::Vertex(_)
        | WireValue::Edge(_)
        | WireValue::Vertices(_)
        | WireValue::Edges(_)
        | WireValue::Path { .. } => {
            return Err(Refusal::new(
                ErrorCode::Execution,
                "composite output reached scalar conversion",
            ));
        }
        WireValue::Text(text) | WireValue::Decimal(text) => {
            output_bytes(total, text.capacity())?;
            text.len()
        }
        WireValue::Date(text) | WireValue::LocalTime(text) => {
            output_slots::<Value>(total, 1)?;
            text.len()
        }
        WireValue::Time(text) | WireValue::LocalDateTime(text) => {
            output_slots::<Value>(total, 2)?;
            text.len()
        }
        WireValue::Duration(text) => {
            output_slots::<Value>(total, 4)?;
            text.len()
        }
        WireValue::Bytes(bytes) => {
            output_bytes(total, bytes.capacity())?;
            bytes.len()
        }
        WireValue::Timestamp(timestamp) => {
            output_slots::<Value>(total, 3)?;
            if let Some(zone) = &timestamp.zone {
                output_bytes(total, zone.identifier.capacity())?;
                zone.identifier.len()
            } else {
                0
            }
        }
        WireValue::Count(value) => {
            if i64::try_from(*value).is_err() {
                output_bytes(total, 20)?;
            }
            0
        }
        WireValue::WideInt(value) => {
            if i64::try_from(*value).is_err() {
                output_bytes(total, 40)?;
            }
            0
        }
        WireValue::Null
        | WireValue::Bool(_)
        | WireValue::Int(_)
        | WireValue::Float(_)
        | WireValue::Average { .. } => 0,
    };
    output_work(work, bytes.div_ceil(64) as u64)
}

/// Inline value slots belong to their enclosing container. Count all owned
/// payload capacities, including the structures temporal conversion produces.
fn retained_value(
    value: &Value,
    depth: usize,
    total: &mut usize,
    work: &mut dyn FnMut(u64) -> Result<(), Refusal>,
) -> Result<(), Refusal> {
    output_work(work, 1)?;
    if depth > fgdb_bolt::packstream::MAX_DEPTH {
        return Err(output_budget());
    }
    match value {
        Value::Null | Value::Bool(_) | Value::Int(_) | Value::Float(_) => Ok(()),
        Value::Bytes(bytes) => output_bytes(total, bytes.capacity()),
        Value::String(text) => output_bytes(total, text.capacity()),
        Value::List(values) | Value::Struct { fields: values, .. } => {
            output_slots::<Value>(total, values.capacity())?;
            for value in values {
                retained_value(value, depth + 1, total, work)?;
            }
            Ok(())
        }
        Value::Map(entries) => {
            output_slots::<(String, Value)>(total, entries.capacity())?;
            for (key, value) in entries {
                output_bytes(total, key.capacity())?;
                retained_value(value, depth + 1, total, work)?;
            }
            Ok(())
        }
    }
}

/// Convert the complete result while the native rollback workspace and signed
/// permit are live. Even PULL 1 or DISCARD must admit every later row first.
pub(super) fn collect_returning(
    rows: Vec<Vec<WireValue>>,
    max_frame_len: usize,
    work: &mut dyn FnMut(u64) -> Result<(), fgdb::WriteTxnError>,
    metadata: &mut dyn fgdb::AuthorizedWriteOutput,
    catalog: &fgdb_gql::ReverseSymbolCatalog,
) -> Result<VecDeque<Vec<Value>>, Refusal> {
    collect_write(rows, max_frame_len, work, metadata, catalog).map(|(rows, _)| rows)
}

/// Explicit write transactions retain the same measured representation while
/// their native checked-output callback still owns authority and rollback.
pub(super) fn collect_write(
    rows: Vec<Vec<WireValue>>,
    max_frame_len: usize,
    work: &mut dyn FnMut(u64) -> Result<(), fgdb::WriteTxnError>,
    metadata: &mut dyn fgdb::AuthorizedWriteOutput,
    catalog: &fgdb_gql::ReverseSymbolCatalog,
) -> Result<(VecDeque<Vec<Value>>, usize), Refusal> {
    collect_graph_output(
        rows,
        max_frame_len,
        &mut |units| work(units).map_err(|error| crate::execute::write_refusal(&error)),
        &mut |element, kind, catalog| {
            metadata
                .metadata(element, kind, catalog)
                .map_err(|error| crate::execute::write_refusal(&error))
        },
        catalog,
    )
}

/// Read-only explicit transactions hydrate with the very same representation
/// code, while their native owner retains its original read permit and pin.
pub(super) fn collect_read(
    rows: Vec<Vec<WireValue>>,
    max_frame_len: usize,
    work: &mut dyn FnMut(u64) -> Result<(), QueryError>,
    metadata: &mut dyn fgdb::AuthorizedReadOutput,
    catalog: &fgdb_gql::ReverseSymbolCatalog,
) -> Result<(VecDeque<Vec<Value>>, usize), Refusal> {
    collect_graph_output(
        rows,
        max_frame_len,
        &mut |units| work(units).map_err(query_refusal),
        &mut |element, kind, catalog| {
            metadata
                .metadata(element, kind, catalog)
                .map_err(query_refusal)
        },
        catalog,
    )
}

fn cold_graph_output() -> Refusal {
    Refusal::new(
        ErrorCode::Statement,
        "cold Bolt results require scalar projections; graph-valued cells are not supported",
    )
}

/// Borrow the entire collected result before allocating the Bolt copy. A
/// graph identity, including one nested in a collection, cannot be hydrated
/// through a different resident snapshot or exposed as an incomplete value.
fn admit_buffered_cell(
    cell: &WireValue,
    depth: usize,
    bytes: &mut usize,
    control: &mut dyn FnMut(u64) -> Result<(), Refusal>,
) -> Result<(), Refusal> {
    output_work(control, 1)?;
    if depth > fgdb_bolt::packstream::MAX_DEPTH {
        return Err(output_budget());
    }
    match cell {
        WireValue::Vertex(_)
        | WireValue::Edge(_)
        | WireValue::Vertices(_)
        | WireValue::Edges(_)
        | WireValue::Path { .. } => Err(cold_graph_output()),
        WireValue::List(items) => {
            output_slots::<Value>(bytes, items.len())?;
            for item in items {
                admit_buffered_cell(item, depth + 1, bytes, control)?;
            }
            Ok(())
        }
        WireValue::Map(entries) => {
            output_slots::<(String, Value)>(bytes, entries.len())?;
            for (key, item) in entries {
                output_work(control, key.len().div_ceil(64) as u64 + 1)?;
                output_bytes(bytes, key.capacity())?;
                admit_buffered_cell(item, depth + 1, bytes, control)?;
            }
            Ok(())
        }
        scalar => admit_scalar_value(scalar, depth, bytes, control),
    }
}

fn buffered_copy_bytes(
    columns: &[String],
    rows: &[Vec<WireValue>],
    database: &str,
    control: &mut dyn FnMut(u64) -> Result<(), Refusal>,
) -> Result<usize, Refusal> {
    output_work(control, 1)?;
    // Fixed response structures, column names, database/bookmark metadata,
    // and the complete deque are included before any conversion allocation.
    let mut bytes = 4096;
    output_bytes(
        &mut bytes,
        database.len().checked_mul(4).ok_or_else(output_budget)?,
    )?;
    output_slots::<Value>(&mut bytes, columns.len())?;
    for column in columns {
        output_work(control, column.len().div_ceil(64) as u64 + 1)?;
        output_bytes(&mut bytes, column.capacity())?;
    }
    output_slots::<Vec<Value>>(&mut bytes, rows.len())?;
    for row in rows {
        output_work(control, 1)?;
        output_slots::<Value>(&mut bytes, row.len())?;
        for cell in row {
            admit_buffered_cell(cell, 2, &mut bytes, control)?;
        }
    }
    // The owned values, temporary preflight encoding, and queued transport
    // bytes may overlap. The original wire tree retains its separate charge.
    bytes.checked_mul(3).ok_or_else(output_budget)
}

fn collect_graph_output(
    rows: Vec<Vec<WireValue>>,
    max_frame_len: usize,
    work: &mut dyn FnMut(u64) -> Result<(), Refusal>,
    metadata: &mut graph_return::Metadata<'_>,
    catalog: &fgdb_gql::ReverseSymbolCatalog,
) -> Result<(VecDeque<Vec<Value>>, usize), Refusal> {
    output_work(work, 1)?;
    let mut reserved = 0;
    output_slots::<Vec<Value>>(&mut reserved, rows.len())?;
    let mut output = VecDeque::with_capacity(rows.len());
    let mut retained = 0;
    output_slots::<Vec<Value>>(&mut retained, output.capacity())?;
    for row in rows {
        output_work(work, 1)?;
        let mut reserved = retained;
        output_slots::<Value>(&mut reserved, row.len())?;
        let mut encoder = graph_return::ReturnEncoder::new(work, metadata, catalog);
        let mut cells = Vec::with_capacity(row.len());
        for cell in row {
            // The record and field list occupy depths 0 and 1. Metadata is
            // read from the authorized native source before any rows escape.
            cells.push(encoder.cell(cell, 2, &mut reserved)?);
        }
        let before = retained;
        output_slots::<Value>(&mut retained, cells.capacity())?;
        for cell in &cells {
            retained_value(cell, 2, &mut retained, work)?;
        }
        // Owned slots/payloads bound this row's encoding size, including the
        // record and list headers. Reserve codec work before its allocation.
        let bound = retained - before + 7;
        output_work(work, bound.div_ceil(64) as u64)?;
        let row = Value::List(cells);
        let mut encoded = Vec::new();
        fgdb_bolt::packstream::encode(&row, &mut encoded);
        if encoded
            .len()
            .checked_add(2)
            .is_none_or(|bytes| bytes > max_frame_len)
        {
            return Err(output_budget());
        }
        let Value::List(cells) = row else {
            unreachable!("constructed list")
        };
        output.push_back(cells);
    }
    Ok((output, retained))
}

/// Admit RUN's complete SUCCESS frame before the read owner can finish its
/// checked output. Columns are moved from the already-admitted native schema;
/// no second copy of their payloads is needed for this preflight.
pub(super) fn admit_read_metadata(
    metadata: Map,
    max_frame_len: usize,
    work: &mut dyn FnMut(u64) -> Result<(), QueryError>,
) -> Result<Map, Refusal> {
    admit_metadata(metadata, max_frame_len, &mut |units| {
        work(units).map_err(query_refusal)
    })
    .map(|(metadata, _)| metadata)
}

/// The write owner's summaries use the same complete-frame preflight. Return
/// their actual owned capacity so cursor admission need not rescan it later.
pub(super) fn admit_write_metadata(
    metadata: Map,
    max_frame_len: usize,
    work: &mut dyn FnMut(u64) -> Result<(), fgdb::WriteTxnError>,
) -> Result<(Map, usize), Refusal> {
    admit_metadata(metadata, max_frame_len, &mut |units| {
        work(units).map_err(|error| crate::execute::write_refusal(&error))
    })
}

fn admit_metadata(
    metadata: Map,
    max_frame_len: usize,
    work: &mut dyn FnMut(u64) -> Result<(), Refusal>,
) -> Result<(Map, usize), Refusal> {
    let value = Value::Map(metadata);
    let mut retained = 0;
    retained_value(&value, 1, &mut retained, work)?;
    output_work(work, retained.div_ceil(64) as u64 + 1)?;
    let mut encoded = Vec::new();
    fgdb_bolt::packstream::encode(&value, &mut encoded);
    if encoded
        .len()
        .checked_add(2) // SUCCESS's structure header and tag.
        .is_none_or(|bytes| bytes > max_frame_len)
    {
        return Err(output_budget());
    }
    let Value::Map(metadata) = value else {
        unreachable!("constructed map")
    };
    Ok((metadata, retained))
}

/// Validate metadata whose meaning matters to a write before retaining it.
/// A local bookmark is a lower bound, checked under the native write lock.
/// Foreign bookmarks, impersonation and unsupported timeouts never silently
/// turn into a write with weaker semantics.
fn write_options(extra: &Map, database: &str) -> Result<CommitSeq, Failure> {
    let options = causal::options(extra, database)?;
    if options.mode == causal::AccessMode::Read {
        return Err(read_only());
    }
    Ok(options.minimum_seq)
}

/// The old keyword detector is only a hint, never execution authority. A
/// valid native read wins even when an alias, label or comment spells CREATE.
/// Branch selectors use the same native owner as normal read preparation.
fn is_native_read(symbols: &crate::Symbols, text: &str, parameters: &GqlParameters) -> bool {
    let Ok(selector) = PreparedGraphBranchText::prepare(text) else {
        return false;
    };
    let Ok(selected) = selector.bind_parameters(parameters) else {
        return false;
    };
    PreparedNativeRead::prepare(selected.statement(), selected.parameters(), symbols.clone())
        .is_ok()
}

/// Admission probes native definitions, not expanded rows. The resolver
/// exposes no catalog name outside the signed scopes. The complete native
/// binder runs again at consumption, under its cooperative execution budget.
fn is_native_write(
    db: &Served,
    symbols: &crate::Symbols,
    text: &str,
    parameters: &GqlParameters,
    scope: &PlannerPredicates,
) -> bool {
    let resolve = |kind, name: &str| {
        symbols.resolve(kind, name).filter(|symbol| match symbol {
            GraphSymbol::Label(label) => scope.allows_label(*label),
            GraphSymbol::Relation(relation) => scope.allows_relation(*relation),
            GraphSymbol::Property(property) => scope.allows_property(*property),
        })
    };
    if PreparedGraphWriteChainText::is_chain(text).unwrap_or(false) {
        // Preparing the definition does not expand parameter rows or allocate
        // identities. PULL/DISCARD later binds the retained definition.
        // Execution uses one signed permit and the queued generation fence.
        // Map arguments splice as the executor's ReturningTemplate splices
        // them (fgdb-0s2pq), so both classify the same statement.
        let lowered = fgdb_gql::GqlMapArgumentText::lower(text, parameters);
        let (text, parameters) = lowered
            .as_ref()
            .map_or((text, parameters), |(lowered, derived)| {
                (lowered.text(), derived)
            });
        let declarations: Vec<_> = parameters.parameter_types().collect();
        return PreparedGraphWriteChainText::prepare_with_parameter_types(
            text,
            db.write_relation,
            &declarations,
            resolve,
        )
        .is_ok_and(|chain| !chain.returns_rows());
    }
    BoundNativeGraphWrite::probe_definition(text, parameters, db.write_relation, resolve).is_ok()
}

impl<'s> Connection<'s> {
    /// Fixed cold mounts use the ordinary native collector and its host
    /// Source/Ordered policy. Conversion checks live control without creating
    /// a second execution permit or consulting another graph/catalog owner.
    #[inline(never)]
    pub(super) fn run_buffered_read<'open>(
        &'open mut self,
        cx: &'open Cx,
        text: &'open str,
        parameters: &'open GqlParameters,
        extra: &'open Map,
        selected: (&'open str, &'s Served),
        schema_metadata: bool,
    ) -> Pin<Box<dyn core::future::Future<Output = Result<Map, Failure>> + Send + 'open>>
    where
        's: 'open,
    {
        // Keep native source admission and external execution out of the
        // connection dispatcher's poll frame, including on resident hosts.
        Box::pin(self.run_buffered_read_inner(
            cx,
            text,
            parameters,
            extra,
            selected,
            schema_metadata,
        ))
    }

    async fn run_buffered_read_inner(
        &mut self,
        cx: &Cx,
        text: &str,
        parameters: &GqlParameters,
        extra: &Map,
        selected: (&str, &'s Served),
        schema_metadata: bool,
    ) -> Result<Map, Failure> {
        let (name, db) = selected;
        self.output_database = Some(db);
        let token = self.authentication.token().expect("authenticated");
        let generation = crate::execute::ordered::ordered_generation(db, token)
            .map_err(Failure::from_refusal)?;
        self.output_generation = Some(generation.clone());
        let minimum = causal::options(extra, name)?.minimum_seq;
        let fixed = db
            .db
            .fixed_buffered()
            .ok_or_else(|| Failure::invalid("cold Bolt reads require a fixed publication"))?;
        // A bookmark constrains this immutable publication's admission.
        // Explicit historical selectors may still choose an older cut;
        // their result bookmark comes from the native Answer below.
        causal::require_frontier(fixed.publication.frontier(), minimum)?;
        generation
            .check()
            .map_err(|error| Failure::from_refusal(error.into()))?;
        let mut answer = crate::execute::buffered::collect(cx, db, token, None, text, parameters)
            .await
            .map_err(|error| {
                if error.code == ErrorCode::Statement && looks_like_write(text) {
                    read_only()
                } else {
                    Failure::from_refusal(error)
                }
            })?;
        let seq = match &answer.outcome {
            Outcome::Rows { seq } => *seq,
            _ => return Err(Failure::invalid("a cold read produced a non-row result")),
        };
        // Answer drops its payload fields before its retained charge. Keep
        // that ordering intact on every borrowed-preflight/refusal path;
        // converted values declared below also retire before this owner.
        let generation = answer.generation.clone();
        self.output_generation = Some(generation.clone());
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        let query = crate::query_cx(&contexts);
        let verified = db
            .authority
            .verify_at(token, crate::TRUNK, crate::unix_millis())
            .map_err(|error| {
                Failure::from_refusal(query_refusal(QueryError::Authorization(error)))
            })?;
        let mut control = |_: u64| {
            query
                .checkpoint()
                .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
            generation.check().map_err(Refusal::from)?;
            db.authority
                .recheck_at(&verified, crate::TRUNK, crate::unix_millis())
                .map_err(|error| query_refusal(QueryError::Authorization(error)))
        };
        let bytes = buffered_copy_bytes(&answer.columns, &answer.rows, name, &mut control)
            .map_err(Failure::from_refusal)?;
        answer
            .retained
            .as_mut()
            .ok_or_else(|| Failure::invalid("a cold read did not retain its output allowance"))?
            .charge_copy(&query, bytes)
            .map_err(Failure::from_refusal)?;
        let max_frame_len = self.server.limits.max_frame_len as usize;
        let (rows, _) = collect_graph_output(
            std::mem::take(&mut answer.rows),
            max_frame_len,
            &mut control,
            &mut |_, _, _| Err(cold_graph_output()),
            &fgdb_gql::ReverseSymbolCatalog::default(),
        )
        .map_err(Failure::from_refusal)?;
        let (metadata, _) = admit_metadata(
            vec![
                (
                    "fields".to_owned(),
                    Value::List(
                        std::mem::take(&mut answer.columns)
                            .into_iter()
                            .map(Value::String)
                            .collect(),
                    ),
                ),
                ("t_first".to_owned(), Value::Int(0)),
            ],
            max_frame_len,
            &mut control,
        )
        .map_err(Failure::from_refusal)?;
        control(0).map_err(Failure::from_refusal)?;
        let qid = self.buffer_result(
            cx,
            Pending {
                rows,
                database: name.to_owned(),
                db,
                seq: (!schema_metadata).then_some(CommitSeq(seq)),
                generation,
                write: None,
            },
        )?;
        debug_assert!(qid.is_none(), "cold autocommit has no transaction cursor");
        self.buffered_output = answer.retained.take();
        Ok(metadata)
    }

    /// Catalog discovery pins only the published generation. No graph traversal,
    /// identity allocation or transaction opening occurs here.
    /// RETURN binds its immutable native definition to obtain the output schema;
    /// its preparation debit follows it into the checked execution owner. Only
    /// PULL/DISCARD evaluates the statement or publishes its admitted effects.
    pub(super) async fn queue_autocommit_write(
        &mut self,
        cx: &Cx,
        query: &str,
        wire: Vec<(String, WireValue)>,
        parameters: &GqlParameters,
        extra: &Map,
        selected: (&str, &'s Served),
    ) -> Result<Option<Map>, Failure> {
        if self.transaction.is_some() || !looks_like_write(query) {
            return Ok(None);
        }
        let (name, db) = selected;
        self.output_database = Some(db);
        let token = self.authentication.token().expect("authenticated");
        db.authority
            .verify_at(token, crate::TRUNK, crate::unix_millis())
            .map_err(|error| Failure::from_refusal(crate::execute::write_refusal(&error)))?;
        let (view, generation) = db
            .db
            .read_view(cx)
            .await
            .map_err(|error| Failure::from_refusal(error.into()))?;
        self.output_generation = Some(generation.clone());
        // Waiting for publication cannot extend this credential's lifetime.
        let capability = db
            .authority
            .verify_at(token, crate::TRUNK, crate::unix_millis())
            .map_err(|error| Failure::from_refusal(crate::execute::write_refusal(&error)))?;
        let symbols =
            crate::execute::symbols_at(&view, &db.symbols, &[]).map_err(Failure::from_refusal)?;
        generation
            .check()
            .map_err(|error| Failure::from_refusal(error.into()))?;
        if is_native_read(&symbols, query, parameters) {
            return Ok(None);
        }
        let program = is_native_write(db, &symbols, query, parameters, capability.predicates());
        let minimum_seq = write_options(extra, name)?;
        if !matches!(
            capability.predicates().rights(),
            Rights::Write | Rights::ReadWrite
        ) {
            return Err(read_only());
        }
        // The ordinary body encoder enforces its complete size/name/value
        // contract even though Bolt does not put this request on an FGP wire.
        let statement = Execute {
            mode: ExecuteMode::Write,
            statement: query.to_owned(),
            parameters: wire,
        };
        statement
            .encode()
            .map_err(|error| Failure::invalid(error.to_string()))?;
        let (request, columns) = if program {
            (WriteRequest::Program(statement), Vec::new())
        } else {
            let contexts = PurposeContexts::narrow_runtime_root(cx);
            let query_cx = crate::query_cx(&contexts);
            let now = crate::unix_millis();
            let mut permit = capability
                .begin_write_at(crate::TRUNK, now)
                .map_err(|error| Failure::from_refusal(crate::execute::write_refusal(&error)))?;
            permit
                .charge_work_at(now, query.len() as u64 + parameters.len() as u64 + 1)
                .map_err(|error| Failure::from_refusal(crate::execute::write_refusal(&error)))?;
            query_cx
                .checkpoint()
                .map_err(|_| Failure::invalid("Bolt write preparation cancelled"))?;
            crate::execute::admit_write_parameters(&mut permit, parameters)
                .map_err(Failure::from_refusal)?;
            let template = query_cx.with_restriction(|| {
                ReturningTemplate::prepare(db, &symbols, query, parameters)
                    .map(|template| template.filter(ReturningTemplate::returns_rows))
            });
            let definition = template.and_then(|template| {
                template
                    .map(|template| template.bind_current(&query_cx, db, parameters))
                    .transpose()
            });
            permit
                .checkpoint_at(crate::unix_millis())
                .map_err(|error| Failure::from_refusal(crate::execute::write_refusal(&error)))?;
            query_cx
                .checkpoint()
                .map_err(|_| Failure::invalid("Bolt write preparation cancelled"))?;
            let Some(definition) = definition.map_err(Failure::from_refusal)? else {
                return Ok(None);
            };
            if db.max_statements == 0 {
                return Err(Failure::new(
                    "Neo.ClientError.Statement.ExecutionFailed",
                    "the host write statement limit is zero",
                ));
            }
            let token = crate::execute::write_execution_token(&permit, token)
                .map_err(Failure::from_refusal)?;
            let columns = definition.columns().to_vec();
            (
                WriteRequest::Returning {
                    definition,
                    symbols,
                    token,
                },
                columns,
            )
        };
        generation
            .check()
            .map_err(|error| Failure::from_refusal(error.into()))?;
        self.output_generation = Some(generation.clone());
        self.pending = Some(Pending {
            rows: VecDeque::new(),
            database: name.to_owned(),
            db,
            seq: None,
            generation,
            write: Some(PendingWrite::Deferred(DeferredWrite {
                request,
                minimum_seq,
            })),
        });
        Ok(Some(vec![
            (
                "fields".to_owned(),
                Value::List(columns.into_iter().map(Value::String).collect()),
            ),
            ("t_first".to_owned(), Value::Int(0)),
        ]))
    }

    /// The owner is removed before the first await: an error, cancellation or
    /// lost response cannot leave a request that a second PULL can execute.
    pub(super) async fn finish_autocommit_write(&mut self, cx: &Cx) -> Result<(), Failure> {
        let mut pending = self.pending.take().expect("pending write checked by PULL");
        let Some(PendingWrite::Deferred(deferred)) = pending.write.take() else {
            return Err(Failure::invalid("write was already consumed"));
        };
        self.output_database = Some(pending.db);
        self.output_generation = Some(pending.generation.clone());
        let max_frame_len = self.server.limits.max_frame_len as usize;
        let answer = match deferred.request {
            WriteRequest::Program(statement) => {
                let answer = crate::execute::write_no_return_at(
                    cx,
                    pending.db,
                    self.authentication.token().expect("authenticated"),
                    &statement,
                    &pending.generation,
                    deferred.minimum_seq,
                )
                .await
                .map_err(Failure::from_refusal)?;
                crate::execute::Answer {
                    columns: answer.columns,
                    rows: VecDeque::new(),
                    outcome: answer.outcome,
                    generation: answer.generation,
                    created: answer.created,
                    retained: answer.retained,
                }
            }
            WriteRequest::Returning {
                definition,
                symbols,
                token,
            } => {
                let output_symbols = symbols.clone();
                let execution: crate::execute::Execution<'_, VecDeque<Vec<Value>>> =
                    Box::pin(crate::execute::write_returning_checked(
                        cx,
                        pending.db,
                        &symbols,
                        &token,
                        definition,
                        Some((&pending.generation, deferred.minimum_seq)),
                        move |_, rows, work, metadata| {
                            collect_returning(
                                rows,
                                max_frame_len,
                                work,
                                metadata,
                                output_symbols.borrowed_reverse_catalog(),
                            )
                        },
                    ));
                execution.await.map_err(Failure::from_refusal)?
            }
        };
        self.output_generation = Some(answer.generation.clone());
        let committed = matches!(answer.outcome, Outcome::WriteCommitted { .. });
        let (seq, statements) = match answer.outcome {
            Outcome::WriteCommitted { seq, statements }
            | Outcome::ReadClosed { seq, statements } => (CommitSeq(seq), statements),
            _ => {
                // Never translate an unexpected post-execution answer into a
                // retryable refusal or suggest that a commit rolled back.
                return Err(Failure::new(
                    "Neo.DatabaseError.Statement.ExecutionFailed",
                    "unexpected native write completion; do not replay automatically",
                ));
            }
        };
        let unrepresentable = || {
            Failure::new(
                "Neo.DatabaseError.Statement.ExecutionFailed",
                "write completion cannot be represented; do not replay automatically",
            )
        };
        let statements = i64::try_from(statements).map_err(|_| unrepresentable())?;
        // Native counters and the completion outcome own this summary.
        let mut stats = vec![("contains-updates".to_owned(), Value::Bool(committed))];
        for (key, count) in [
            ("nodes-created", answer.created.vertices),
            ("relationships-created", answer.created.edges),
        ] {
            if count != 0 {
                let count = i64::try_from(count).map_err(|_| unrepresentable())?;
                stats.push((key.to_owned(), Value::Int(count)));
            }
        }
        let summary = vec![
            ("type".to_owned(), Value::string("w")),
            ("t_last".to_owned(), Value::Int(0)),
            ("db".to_owned(), Value::string(pending.database.clone())),
            (
                "bookmark".to_owned(),
                Value::string(bookmark(&pending.database, seq)),
            ),
            ("stats".to_owned(), Value::Map(stats)),
            ("fgdb_statements".to_owned(), Value::Int(statements)),
        ];
        pending.rows = answer.rows;
        pending.seq = Some(seq);
        pending.generation = answer.generation;
        pending.write = Some(PendingWrite::Completed(summary));
        self.pending = Some(pending);
        Ok(())
    }
}
