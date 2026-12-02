//! Connection-owned native templates over the existing authorized executor.
//! Preparation retains syntax/catalog bindings, never arguments or a snapshot.

use super::*;
use fgdb::{PreparedNativeRead, PreparedNativeWriteScript};
use fgdb_gql::unwind_write::{GraphUnwindInputAdmission, GraphUnwindWriteText};
use fgdb_gql::{GqlParameters, PreparedGraphBranchText, PreparedGraphWriteScript};
use fgdb_protocol::body::{Prepare, PrepareMode, PreparedExecutionMode};
use std::sync::Arc;

mod unwind;

#[derive(Clone)]
pub(crate) struct PreparedRead {
    pub(super) selector: Arc<PreparedGraphBranchText>,
    pub(super) native: Arc<PreparedNativeRead>,
    pub(super) lowered: Option<Arc<fgdb_gql::GqlMapArgumentText>>,
    pub(super) symbols: crate::Symbols,
    pub(crate) generation: Generation,
    pub(crate) source_bytes: usize,
}

impl PreparedRead {
    pub(crate) fn statement(&self) -> &str {
        self.selector.source()
    }

    pub(crate) fn catalog_cut(
        &self,
        parameters: &GqlParameters,
    ) -> Result<Option<fgdb_types::CommitSeq>, Refusal> {
        let derived = self
            .lowered
            .as_ref()
            .map(|lowered| lowered.arguments(parameters))
            .transpose()
            .map_err(|error| Refusal::new(ErrorCode::Statement, error.to_string()))?;
        let parameters = derived.as_ref().unwrap_or(parameters);
        let selected = self
            .selector
            .bind_parameters(parameters)
            .map_err(branch_error)?;
        authorized_branch(&selected)?;
        // The native template already owns the parsed selector. Rebinding a
        // prepared handle must not lex its source again on every execution.
        match self.native.facade_class() {
            fgdb::NativeReadClass::TemporalPattern
            | fgdb::NativeReadClass::TemporalSet
            | fgdb::NativeReadClass::TemporalAggregate => self
                .native
                .bound_snapshot_seq(selected.parameters(), fgdb_types::CommitSeq::ORIGIN)
                .map(Some)
                .map_err(query_refusal),
            _ => Ok(None),
        }
    }
}

pub(crate) enum PreparedWrite {
    Script(PreparedScript),
    /// A chain without RETURN keeps the Write wire class while reusing the
    /// existing row-action template and authorized chain execution owner.
    Chain(PreparedReturning),
}

pub(crate) struct PreparedScript {
    /// The native preparation owner retains the checked script and its
    /// value-free map recipe together, after admitting the original request.
    native: PreparedNativeWriteScript,
    generation: Generation,
    source_bytes: usize,
    symbols: crate::Symbols,
}

impl PreparedWrite {
    fn generation(&self) -> &Generation {
        match self {
            Self::Script(prepared) => &prepared.generation,
            Self::Chain(prepared) => &prepared.generation,
        }
    }

    fn source_bytes(&self) -> usize {
        match self {
            Self::Script(prepared) => prepared.source_bytes,
            Self::Chain(prepared) => prepared.source_bytes,
        }
    }
}

pub(crate) struct PreparedReturning {
    template: ReturningTemplate,
    generation: Generation,
    source_bytes: usize,
    // Only a source-only single vertex MERGE retains this full scalar-batch
    // contract. Native chains and frozen MATCH batches keep their own owners.
    unwind: Option<GraphUnwindWriteText>,
}

/// The compiler determines a handle's class once. Client delivery modes can
/// select a compatible executor, but can never promote a read into a write.
pub(crate) enum PreparedDefinition {
    Read(PreparedRead),
    Write(PreparedWrite),
    WriteReturning(PreparedReturning),
}

impl PreparedDefinition {
    pub(crate) fn generation(&self) -> &Generation {
        match self {
            Self::Read(definition) => &definition.generation,
            Self::Write(definition) => definition.generation(),
            Self::WriteReturning(definition) => &definition.generation,
        }
    }

    pub(crate) fn source_bytes(&self) -> usize {
        match self {
            Self::Read(definition) => definition.source_bytes,
            Self::Write(definition) => definition.source_bytes(),
            Self::WriteReturning(definition) => definition.source_bytes,
        }
    }

    pub(crate) fn read(&self) -> Option<&PreparedRead> {
        match self {
            Self::Read(definition) => Some(definition),
            Self::Write(_) | Self::WriteReturning(_) => None,
        }
    }
}

impl From<PreparedRead> for PreparedDefinition {
    fn from(value: PreparedRead) -> Self {
        Self::Read(value)
    }
}

pub(crate) async fn prepare_statement(
    cx: &Cx,
    db: &Served,
    token: &CapabilityToken,
    request: &Prepare,
) -> Result<PreparedDefinition, Refusal> {
    match request.mode {
        PrepareMode::Read => prepare_read(cx, db, token, request)
            .await
            .map(PreparedDefinition::Read),
        PrepareMode::Write => prepare_write(cx, db, token, request)
            .await
            .map(PreparedDefinition::Write),
        PrepareMode::WriteReturning => prepare_row_write(cx, db, token, request, true, None)
            .await
            .map(PreparedDefinition::WriteReturning),
    }
}

fn branch_error(error: fgdb_gql::GraphBranchTextError) -> Refusal {
    Refusal::new(ErrorCode::Statement, error.to_string())
}

fn authorized_branch(selected: &fgdb_gql::BoundGraphBranchText<'_>) -> Result<(), Refusal> {
    if selected.branch().is_some_and(|branch| branch != TRUNK) {
        Err(Refusal::new(
            ErrorCode::PermissionDenied,
            "the prepared statement names a different branch",
        ))
    } else {
        Ok(())
    }
}

/// One template owner for normal PREPARE and text reads selecting another
/// admitted physical backend. The caller admits original source/arguments and
/// checks live controls around this synchronous compiler/catalog callback.
pub(super) fn prepare_read_with_symbols(
    generation: Generation,
    text: &str,
    parameters: &GqlParameters,
    symbols_for: impl FnOnce(&str, &GqlParameters) -> Result<crate::Symbols, Refusal>,
) -> Result<PreparedRead, Refusal> {
    let lowered = fgdb_gql::GqlMapArgumentText::lower_fields(text, parameters);
    let (statement, parameters) = lowered
        .as_ref()
        .map_or((text, parameters), |(lowered, derived)| {
            (lowered.text(), derived)
        });
    let selector = PreparedGraphBranchText::prepare(statement).map_err(branch_error)?;
    let selected = selector.bind_parameters(parameters).map_err(branch_error)?;
    authorized_branch(&selected)?;
    refuse_element_identity(selected.statement())?;
    let symbols = symbols_for(selected.statement(), selected.parameters())?;
    let native =
        PreparedNativeRead::prepare(selected.statement(), selected.parameters(), symbols.clone())
            .map_err(query_refusal)?;
    Ok(PreparedRead {
        selector: Arc::new(selector),
        native: Arc::new(native),
        lowered: lowered.map(|(lowered, _)| Arc::new(lowered)),
        symbols,
        generation,
        source_bytes: text.len(),
    })
}

pub(crate) async fn prepare_read(
    cx: &Cx,
    db: &Served,
    token: &CapabilityToken,
    request: &Prepare,
) -> Result<PreparedRead, Refusal> {
    if request.mode != PrepareMode::Read {
        return Err(mode_refusal());
    }
    let _operation = db.db.enter().map_err(Refusal::from)?;
    let now = unix_millis();
    let capability = db
        .authority
        .verify_at(token, TRUNK, now)
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    let mut permit = capability
        .begin_read_at(TRUNK, now)
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    // Syntax is bounded by both the wire profile and the signed work ceiling.
    // No resolver, selector parser or parameter binding precedes this permit.
    permit
        .charge_work_at(now, request.statement.len() as u64)
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let query = crate::query_cx(&contexts);
    query
        .checkpoint()
        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
    enum CatalogSource<'a> {
        Fixed(&'a crate::buffered::FixedBuffered),
        Resident(fgdb::EmbeddedReadView),
    }
    let (catalog, generation) = match db.db.fixed_buffered() {
        Some(fixed) => (
            CatalogSource::Fixed(fixed),
            db.db.generation().map_err(Refusal::from)?,
        ),
        None => {
            let (view, generation) = db.db.read_view(cx).await.map_err(Refusal::from)?;
            (CatalogSource::Resident(view), generation)
        }
    };
    let parameters = query.with_restriction(|| {
        db.parameters(&request.parameters)
            .map_err(|error| Refusal::new(ErrorCode::Statement, error.to_string()))
    });
    permit
        .checkpoint_at(unix_millis())
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    query
        .checkpoint()
        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
    generation.check().map_err(Refusal::from)?;
    // Reserve the original argument transcript before lowering or binding. A
    // failed reservation returns its exact cause, as statement admission does;
    // malformed wire values still pass through the final validity checks.
    if let Ok(parameters) = &parameters {
        let bytes = u64::try_from(parameters.canonical_byte_len())
            .map_err(|_| Refusal::new(ErrorCode::Budget, "prepared argument input is too large"))?;
        permit
            .charge_work_at(unix_millis(), bytes)
            .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    }
    let definition = query.with_restriction(|| {
        let parameters = parameters?;
        prepare_read_with_symbols(
            generation.clone(),
            &request.statement,
            &parameters,
            |statement, parameters| {
                let cut = statement_catalog_cut(statement, parameters)?;
                match &catalog {
                    CatalogSource::Fixed(fixed) => {
                        let selected = cut.unwrap_or(fixed.publication.frontier());
                        super::buffered::buffered_symbols(
                            db,
                            fixed.catalog.symbol_catalog_at(selected),
                        )
                    }
                    CatalogSource::Resident(view) => symbols_at(view, &db.symbols, &[cut]),
                }
            },
        )
    });
    // A late invalidation wins even over a syntax error. No template is
    // installed after expiry, retirement, cancellation or generation fencing.
    permit
        .checkpoint_at(unix_millis())
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    query
        .checkpoint()
        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
    generation.check().map_err(Refusal::from)?;
    definition
}

/// Convert one wire transcript, recheck live controls, then reserve its original
/// canonical bytes before deriving map fields or capturing statement time.
fn write_arguments(
    db: &Served,
    query: &fgdb_types::QueryCx,
    permit: &mut fgdb_warden::ExecutionPermit<'_, fgdb_warden::WriteAccess>,
    generation: &Generation,
    parameters: &[(String, WireValue)],
) -> Result<GqlParameters, Refusal> {
    query
        .checkpoint()
        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
    let converted = query.with_restriction(|| {
        db.parameters(parameters)
            .map_err(|error| Refusal::new(ErrorCode::Statement, error.to_string()))
    });
    permit
        .checkpoint_at(unix_millis())
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    query
        .checkpoint()
        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
    generation.check().map_err(Refusal::from)?;
    let converted = converted?;
    admit_write_parameters(permit, &converted)?;
    Ok(converted)
}

async fn prepare_write(
    cx: &Cx,
    db: &Served,
    token: &CapabilityToken,
    request: &Prepare,
) -> Result<PreparedWrite, Refusal> {
    let generation = db.db.generation().map_err(Refusal::from)?;
    let _operation = generation.enter().map_err(Refusal::from)?;
    let now = unix_millis();
    let capability = db
        .authority
        .verify_at(token, TRUNK, now)
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    let mut permit = capability
        .begin_write_at(TRUNK, now)
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    // Reserve the definition's byte price before converting or inspecting it.
    // This is a preflight check of the same price the selected native owner
    // still bills in full; it does not grant an extra allowance or credit.
    permit
        .charge_work_at(now, request.statement.len() as u64)
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let query = crate::query_cx(&contexts);
    query
        .checkpoint()
        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
    let parameters = write_arguments(db, &query, &mut permit, &generation, &request.parameters)?;
    // Map arguments standing for property maps splice with the representative
    // arguments' keys; the template keeps the keys, never the values.
    let lowered = fgdb_gql::GqlMapArgumentText::lower(&request.statement, &parameters);
    let statement = lowered
        .as_ref()
        .map_or(request.statement.as_str(), |(lowered, _)| lowered.text());
    // Use the same lowered framing as ReturningTemplate. A map argument can
    // become a literal map, which must keep its established script owner.
    // Cover expanded bytes before the framing probe; no second byte bill is
    // added to the selected owner's existing complete preparation charge.
    permit
        .charge_work_at(
            unix_millis(),
            statement.len().saturating_sub(request.statement.len()) as u64,
        )
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    let chain = query.with_restriction(|| {
        PreparedGraphWriteChainText::is_chain(statement)
            .map_err(|error| restored_refusal(lowered.as_ref().map(|(lowered, _)| lowered), error))
    });
    permit
        .checkpoint_at(unix_millis())
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    query
        .checkpoint()
        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
    generation.check().map_err(Refusal::from)?;
    let chain = chain?;
    let unwind = if chain {
        None
    } else {
        // The native classifier stays first: nested literal sources and
        // whole-map writes must never inherit the narrower batch grammar.
        unwind::Control::new(&query, &mut permit, &generation).candidate(&request.statement)?
    };
    if chain || unwind.is_some() {
        return prepare_row_write(cx, db, token, request, false, unwind)
            .await
            .map(PreparedWrite::Chain);
    }
    // Definition admission needs only the authenticated namespace. Pin the
    // published view briefly instead of queuing behind a writer's commit I/O.
    // Neither this view nor representative operands enter the cached script.
    let (view, published_generation) = db.db.read_view(cx).await.map_err(Refusal::from)?;
    generation.check().map_err(Refusal::from)?;
    published_generation.check().map_err(Refusal::from)?;
    authorize_write(db, token)?;
    let symbols = symbols_at(&view, &db.symbols, &[])?;
    // The native owner must see the originals: its one live permit covers
    // lowering, catalog resolution and representative binding cumulatively.
    // The routing probe above supplies no authority or prepaid input credit.
    let native = view.prepare_graph_write_script_authorized(
        &query,
        &contexts.commit(),
        &db.authority,
        token,
        TRUNK,
        &request.statement,
        &parameters,
        symbols.clone(),
        db.write_relation,
        db.max_statements,
        unix_millis,
    );
    generation.check().map_err(Refusal::from)?;
    Ok(PreparedWrite::Script(PreparedScript {
        native: native.map_err(|error| write_refusal(&error))?,
        generation,
        source_bytes: request.statement.len(),
        symbols,
    }))
}

async fn prepare_row_write(
    cx: &Cx,
    db: &Served,
    token: &CapabilityToken,
    request: &Prepare,
    returns_rows: bool,
    unwind: Option<GraphUnwindWriteText>,
) -> Result<PreparedReturning, Refusal> {
    let generation = db.db.generation().map_err(Refusal::from)?;
    let _operation = generation.enter().map_err(Refusal::from)?;
    let now = unix_millis();
    let capability = db
        .authority
        .verify_at(token, TRUNK, now)
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    let mut permit = capability
        .begin_write_at(TRUNK, now)
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    // Admit bounded definition work before parameter conversion, parsing or
    // catalog resolution. Preparation retains no workspace or live permit.
    permit
        .charge_work_at(
            now,
            request.statement.len() as u64 + request.parameters.len() as u64 + 1,
        )
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let query = crate::query_cx(&contexts);
    query
        .checkpoint()
        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
    let parameters = write_arguments(db, &query, &mut permit, &generation, &request.parameters)?;
    if unwind.is_some() {
        unwind::Control::new(&query, &mut permit, &generation).require_read()?;
    }
    let (symbols, published_generation) = write_catalog(cx, db, token).await?;
    let definition = if let Some(source) = &unwind {
        // Controlled source work can stop the permit. Preserve its first
        // refusal immediately instead of polling the stopped permit below.
        Ok(
            unwind::Control::new(&query, &mut permit, &generation).prepare(
                db,
                &symbols,
                source,
                &parameters,
            )?,
        )
    } else {
        query.with_restriction(|| {
            let template =
                ReturningTemplate::prepare(db, &symbols, &request.statement, &parameters)?
                    .filter(|template| template.returns_rows() == returns_rows)
                    .ok_or_else(mode_refusal)?;
            // Validate representative types/constant expressions, then discard
            // their values. They can never become an execution's implicit defaults.
            template.validate_parameters(&parameters)?;
            Ok::<_, Refusal>(template)
        })
    };
    permit
        .checkpoint_at(unix_millis())
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    query
        .checkpoint()
        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
    generation.check().map_err(Refusal::from)?;
    published_generation.check().map_err(Refusal::from)?;
    Ok(PreparedReturning {
        template: definition?,
        generation,
        source_bytes: request.statement.len(),
        unwind,
    })
}

fn mode_refusal() -> Refusal {
    Refusal::new(
        ErrorCode::Statement,
        "prepared statement class does not permit the requested execution mode",
    )
}

pub(crate) fn run_prepared<'a>(
    cx: &'a Cx,
    db: &'a Served,
    token: &'a CapabilityToken,
    definition: &'a PreparedDefinition,
    mode: PreparedExecutionMode,
    parameters: &'a [(String, WireValue)],
) -> Execution<'a> {
    match (definition, mode) {
        (PreparedDefinition::Read(prepared), PreparedExecutionMode::Buffered) => {
            read_prepared(cx, db, token, prepared, parameters)
        }
        (
            PreparedDefinition::Write(PreparedWrite::Script(prepared)),
            PreparedExecutionMode::Write,
        ) => Box::pin(write_prepared_inner(
            cx,
            db,
            token,
            prepared,
            PreparedParameters::Single(parameters),
        )),
        (
            PreparedDefinition::Write(PreparedWrite::Chain(prepared)),
            PreparedExecutionMode::Write,
        )
        | (PreparedDefinition::WriteReturning(prepared), PreparedExecutionMode::WriteReturning) => {
            Box::pin(write_returning_prepared(
                cx, db, token, prepared, parameters, None,
            ))
        }
        _ => Box::pin(async { Err(mode_refusal()) }),
    }
}

/// Apply the connection's negotiated output limit to the same immutable
/// template and fresh authorized write owner. Read and stats-only script
/// classes retain their original executor; no handle can change its class.
pub(crate) fn run_prepared_framed<'a>(
    cx: &'a Cx,
    db: &'a Served,
    token: &'a CapabilityToken,
    definition: &'a PreparedDefinition,
    mode: PreparedExecutionMode,
    parameters: &'a [(String, WireValue)],
    frame_budget: usize,
) -> Execution<'a> {
    match (definition, mode) {
        (
            PreparedDefinition::Write(PreparedWrite::Chain(prepared)),
            PreparedExecutionMode::Write,
        )
        | (PreparedDefinition::WriteReturning(prepared), PreparedExecutionMode::WriteReturning) => {
            Box::pin(write_returning_prepared(
                cx,
                db,
                token,
                prepared,
                parameters,
                Some(frame_budget),
            ))
        }
        _ => run_prepared(cx, db, token, definition, mode, parameters),
    }
}

/// Execute every binding against one frozen write template and one permit.
/// The native executor binds the entire batch before staging any mutations.
pub(crate) fn run_prepared_batch<'a>(
    cx: &'a Cx,
    db: &'a Served,
    token: &'a CapabilityToken,
    definition: &'a PreparedDefinition,
    argument_sets: &'a [Vec<(String, WireValue)>],
) -> Execution<'a> {
    match definition {
        PreparedDefinition::Write(PreparedWrite::Script(prepared)) => {
            Box::pin(write_prepared_inner(
                cx,
                db,
                token,
                prepared,
                PreparedParameters::Batch(argument_sets),
            ))
        }
        PreparedDefinition::Write(PreparedWrite::Chain(prepared)) => Box::pin(
            write_chain_prepared_batch(cx, db, token, prepared, argument_sets),
        ),
        PreparedDefinition::Read(_) | PreparedDefinition::WriteReturning(_) => {
            Box::pin(async { Err(mode_refusal()) })
        }
    }
}

/// Bind every record before graph access, then pass the ordered definitions to
/// the native batch owner. Local rows belong to one chain; staged graph effects
/// and every native or signed allowance belong to the whole batch.
async fn write_chain_prepared_batch(
    cx: &Cx,
    db: &Served,
    token: &CapabilityToken,
    prepared: &PreparedReturning,
    argument_sets: &[Vec<(String, WireValue)>],
) -> Result<Answer, Refusal> {
    let _operation = prepared.generation.enter().map_err(Refusal::from)?;
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let query = crate::query_cx(&contexts);
    let (chains, execution_token) = {
        let now = unix_millis();
        let capability = db
            .authority
            .verify_at(token, TRUNK, now)
            .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
        let mut permit = capability
            .begin_write_at(TRUNK, now)
            .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
        if argument_sets.is_empty() {
            return Err(write_refusal(&fgdb_gql::GraphWriteScriptBatchError::Empty));
        }
        let max_statements = db
            .max_statements
            .min(PreparedGraphWriteScript::MAX_BATCH_STATEMENTS);
        if argument_sets.len() > max_statements {
            return Err(write_refusal(
                &fgdb_gql::GraphWriteScriptBatchError::TooManyStatements {
                    limit: max_statements,
                    observed: argument_sets.len() as u128,
                },
            ));
        }
        // Reserve the complete native-chain slot bill before allocating its
        // vector. Each record's existing binding charges remain distinct.
        query
            .checkpoint()
            .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
        permit
            .charge_work_at(unix_millis(), argument_sets.len() as u64)
            .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
        let mut admitted = Vec::new();
        admitted.try_reserve(argument_sets.len()).map_err(|_| {
            Refusal::new(
                ErrorCode::Budget,
                "native chain argument capacity could not be reserved",
            )
        })?;
        for (index, parameters) in argument_sets.iter().enumerate() {
            permit
                .charge_work_at(unix_millis(), parameters.len() as u64 + 1)
                .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
            admitted.push(
                write_arguments(db, &query, &mut permit, &prepared.generation, parameters).map_err(
                    |error| {
                        Refusal::new(
                            error.code,
                            format!("argument set {index}: {}", error.message),
                        )
                    },
                )?,
            );
        }
        // A later record's byte refusal wins before the first record can
        // lower fields, capture a calendar value or report a binding error.
        let mut chains = Vec::new();
        chains.try_reserve(admitted.len()).map_err(|_| {
            Refusal::new(
                ErrorCode::Budget,
                "native chain batch capacity could not be reserved",
            )
        })?;
        let mut source_total = GraphUnwindInputAdmission::default();
        for (index, parameters) in admitted.iter().enumerate() {
            query
                .checkpoint()
                .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
            permit
                .checkpoint_at(unix_millis())
                .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
            prepared.generation.check().map_err(Refusal::from)?;
            if let Some(source) = &prepared.unwind {
                let mut control = unwind::Control::new(&query, &mut permit, &prepared.generation);
                let admission =
                    control
                        .admit(source, parameters, max_statements)
                        .map_err(|error| {
                            Refusal::new(
                                error.code,
                                format!("argument set {index}: {}", error.message),
                            )
                        })?;
                control
                    .accumulate(&mut source_total, admission, max_statements)
                    .map_err(|error| {
                        Refusal::new(
                            error.code,
                            format!("argument set {index}: {}", error.message),
                        )
                    })?;
            }
            let bound = prepared.template.bind_current(&query, db, parameters);
            // Expiry or generation fencing wins over a binding error as it
            // does for one prepared chain. Representative values are never
            // reused as defaults for a missing argument in a later record.
            permit
                .checkpoint_at(unix_millis())
                .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
            query
                .checkpoint()
                .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
            prepared.generation.check().map_err(Refusal::from)?;
            let bound = bound.map_err(|error| {
                Refusal::new(
                    error.code,
                    format!("argument set {index}: {}", error.message),
                )
            })?;
            let bound = match &prepared.unwind {
                Some(source) => unwind::check_bound(source, bound)?,
                None => bound,
            };
            let Returning::Chain(chain) = bound else {
                return Err(mode_refusal());
            };
            chains.push(*chain);
        }
        let execution_token = write_execution_token(&permit, token)?;
        (chains, execution_token)
    };
    let mut guard = db.db.write(cx).await.map_err(Refusal::from)?;
    prepared.generation.check().map_err(Refusal::from)?;
    write_symbols(db, token, &guard, Some(&prepared.template.symbols))?;
    let generation = guard.generation();
    let mut output_refusal = None;
    let result = guard
        .execute_graph_write_chain_batch_authorized_checked(
            &contexts.txn(),
            &query,
            &contexts.commit(),
            &db.authority,
            &execution_token,
            TRUNK,
            &chains,
            prepared.source_bytes,
            db.max_statements,
            db.write_policy,
            unix_millis,
            |_, _| match prepared.generation.check() {
                Ok(()) => Ok(()),
                Err(error) => {
                    output_refusal = Some(Refusal::from(error));
                    Err(fgdb::WriteTxnError::AuthorizedMutationRefused)
                }
            },
        )
        .await;
    drop(guard);
    let (stats, completion) = result.map_err(|error| {
        output_refusal.unwrap_or_else(|| {
            let message = error.to_string();
            match *error {
                fgdb_gql::GraphWriteScriptExecutionError::Chain(error) => returning_refusal(error),
                fgdb_gql::GraphWriteScriptExecutionError::BatchChain { source, .. } => {
                    let refusal = returning_refusal(source);
                    Refusal::new(refusal.code, message)
                }
                other => write_refusal(&other),
            }
        })
    })?;
    let statements = stats.completed_statements as u64;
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

async fn write_returning_prepared(
    cx: &Cx,
    db: &Served,
    token: &CapabilityToken,
    prepared: &PreparedReturning,
    parameters: &[(String, WireValue)],
    frame_budget: Option<usize>,
) -> Result<Answer, Refusal> {
    let _operation = prepared.generation.enter().map_err(Refusal::from)?;
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let query = crate::query_cx(&contexts);
    let (bound, execution_token) = {
        let now = unix_millis();
        let capability = db
            .authority
            .verify_at(token, TRUNK, now)
            .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
        let mut permit = capability
            .begin_write_at(TRUNK, now)
            .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
        permit
            .charge_work_at(now, parameters.len() as u64 + 1)
            .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
        query
            .checkpoint()
            .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
        let parameters = write_arguments(db, &query, &mut permit, &prepared.generation, parameters)?;
        if let Some(source) = &prepared.unwind {
            unwind::Control::new(&query, &mut permit, &prepared.generation).admit(
                source,
                &parameters,
                db.max_statements,
            )?;
        }
        let bound = prepared.template.bind_current(&query, db, &parameters);
        permit
            .checkpoint_at(unix_millis())
            .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
        query
            .checkpoint()
            .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
        prepared.generation.check().map_err(Refusal::from)?;
        let bound = match &prepared.unwind {
            Some(source) => unwind::check_bound(source, bound?)?,
            None => bound?,
        };
        // Carry the definition debit into the native owner's signed ceiling.
        // Appending a restriction can only narrow this verified capability.
        let execution_token = write_execution_token(&permit, token)?;
        (bound, execution_token)
    };
    // Reuse the existing checked native owner: effect selection, RETURN,
    // final wire admission and publication share its cumulative allowance.
    // The original generation is checked again after waiting for the writer.
    // No conversion, new authority check or retry follows native completion.
    write_returning_admitted(
        cx,
        db,
        &prepared.template.symbols,
        &execution_token,
        bound,
        Some((&prepared.generation, fgdb_types::CommitSeq(0))),
        frame_budget,
        |_, rows, _, _| Ok(rows),
    )
    .await
}

enum PreparedParameters<'a> {
    Single(&'a [(String, WireValue)]),
    Batch(&'a [Vec<(String, WireValue)>]),
}

enum NativeParameters {
    Single(GqlParameters),
    Batch(Vec<GqlParameters>),
}

enum BoundParameters {
    Single(fgdb_gql::PreparedGraphWriteProgram),
    Batch(fgdb_gql::BoundGraphWriteScriptBatch),
}

async fn write_prepared_inner(
    cx: &Cx,
    db: &Served,
    token: &CapabilityToken,
    prepared: &PreparedScript,
    parameters: PreparedParameters<'_>,
) -> Result<Answer, Refusal> {
    let _operation = prepared.generation.enter().map_err(Refusal::from)?;
    let script = prepared.native.script();
    let mut permit = write_permit(db, token)?;
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let query = crate::query_cx(&contexts);
    // Preserve the direct native script owner's immutable preflight before
    // looking at values, even for an empty or otherwise malformed batch.
    if script.requires_read() && !permit.predicates().rights().can_read() {
        return Err(Refusal::new(
            ErrorCode::PermissionDenied,
            fgdb_warden::Error::PermissionDenied.to_string(),
        ));
    }
    for statement in script.statements() {
        query
            .checkpoint()
            .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
        permit
            .checkpoint_at(unix_millis())
            .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
        if matches!(
            statement,
            fgdb_gql::GraphWriteTemplateStatement::EdgeMerge(_)
                | fgdb_gql::GraphWriteTemplateStatement::EdgeUpsert(_)
        ) && !permit.predicates().allows_relation(statement.relation())
        {
            return Err(Refusal::new(
                ErrorCode::PermissionDenied,
                fgdb_warden::Error::ScopeDenied.to_string(),
            ));
        }
    }
    // Admit every original record before any map lowering or clock capture.
    // The expanded statement bound also precedes the converted vector.
    let parameters = match parameters {
        PreparedParameters::Single(parameters) => NativeParameters::Single(write_arguments(
            db,
            &query,
            &mut permit,
            &prepared.generation,
            parameters,
        )?),
        PreparedParameters::Batch(argument_sets) => {
            if argument_sets.is_empty() {
                return Err(write_refusal(&fgdb_gql::GraphWriteScriptBatchError::Empty));
            }
            let expanded = argument_sets.len() as u128 * script.statements().len() as u128;
            let limit = db
                .max_statements
                .min(PreparedGraphWriteScript::MAX_BATCH_STATEMENTS);
            if expanded > limit as u128 {
                return Err(write_refusal(
                    &fgdb_gql::GraphWriteScriptBatchError::TooManyStatements {
                        limit,
                        observed: expanded,
                    },
                ));
            }
            permit
                .charge_work_at(unix_millis(), expanded as u64)
                .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
            let mut converted = Vec::new();
            converted.try_reserve(argument_sets.len()).map_err(|_| {
                Refusal::new(
                    ErrorCode::Budget,
                    "write argument capacity could not be reserved",
                )
            })?;
            for (index, parameters) in argument_sets.iter().enumerate() {
                converted.push(
                    write_arguments(db, &query, &mut permit, &prepared.generation, parameters)
                        .map_err(|error| {
                            Refusal::new(
                                error.code,
                                format!("argument set {index}: {}", error.message),
                            )
                        })?,
                );
            }
            NativeParameters::Batch(converted)
        }
    };
    let lowered = prepared.native.map_arguments();
    let derive = |parameters: GqlParameters| {
        let parameters = match lowered {
            Some(lowered) => query.with_restriction(|| {
                lowered
                    .arguments(&parameters)
                    .map_err(|error| Refusal::new(ErrorCode::Statement, error.to_string()))
            })?,
            None => parameters,
        };
        db.statement_clock
            .capture_for_template(&query, script.parameter_schema(), &parameters)
            .map(std::borrow::Cow::into_owned)
            .map_err(statement_time_refusal)
    };
    // Bind under the same allowance that admitted the original transcript.
    // The native bound owners then execute without repricing derived fields.
    let bound = match parameters {
        NativeParameters::Single(parameters) => {
            permit
                .charge_work_at(unix_millis(), script.statements().len() as u64)
                .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
            let parameters = derive(parameters)?;
            let program = query.with_restriction(|| script.bind_parameters(&parameters));
            query
                .checkpoint()
                .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
            permit
                .charge_work_at(unix_millis(), 1)
                .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
            prepared.generation.check().map_err(Refusal::from)?;
            BoundParameters::Single(program.map_err(|error| restored_refusal(lowered, error))?)
        }
        NativeParameters::Batch(argument_sets) => {
            let mut derived = Vec::new();
            derived.try_reserve(argument_sets.len()).map_err(|_| {
                Refusal::new(
                    ErrorCode::Budget,
                    "write argument capacity could not be reserved",
                )
            })?;
            for (index, parameters) in argument_sets.into_iter().enumerate() {
                query
                    .checkpoint()
                    .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
                permit
                    .checkpoint_at(unix_millis())
                    .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
                prepared.generation.check().map_err(Refusal::from)?;
                derived.push(derive(parameters).map_err(|error| {
                    Refusal::new(
                        error.code,
                        format!("argument set {index}: {}", error.message),
                    )
                })?);
            }
            let mut before_allocation = true;
            let batch = query.with_restriction(|| {
                script.bind_parameter_sets_controlled(&derived, db.max_statements, |at| {
                    query
                        .checkpoint()
                        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
                    if at.is_none() && before_allocation {
                        before_allocation = false;
                        // The complete expanded bill was reserved before
                        // conversion. This boundary only rechecks validity.
                        permit.checkpoint_at(unix_millis())
                    } else {
                        permit.charge_work_at(unix_millis(), 1)
                    }
                    .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
                    prepared.generation.check().map_err(Refusal::from)
                })
            });
            let batch = match batch {
                Ok(batch) => batch,
                Err(fgdb_gql::GraphWriteScriptBatchBindError::Interrupted { source, .. }) => {
                    return Err(source);
                }
                Err(fgdb_gql::GraphWriteScriptBatchBindError::Binding(mut error)) => {
                    permit
                        .checkpoint_at(unix_millis())
                        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
                    query
                        .checkpoint()
                        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
                    prepared.generation.check().map_err(Refusal::from)?;
                    if let (
                        Some(lowered),
                        fgdb_gql::GraphWriteScriptBatchError::Arguments { source, .. },
                    ) = (lowered, &mut error)
                    {
                        lowered.restore(source);
                    }
                    return Err(write_refusal(&error));
                }
            };
            BoundParameters::Batch(batch)
        }
    };
    let execution_token = write_execution_token(&permit, token)?;
    let mut guard = db.db.write(cx).await.map_err(Refusal::from)?;
    // Waiting for a writer cannot revive metadata from an old generation.
    // Bound values carry no authority and have allocated no graph identities.
    prepared.generation.check().map_err(Refusal::from)?;
    write_symbols(db, token, &guard, Some(&prepared.symbols))?;
    let generation = guard.generation();
    let (stats, completion) = match bound {
        BoundParameters::Single(program) => guard
            .execute_graph_write_program_authorized(
                &contexts.txn(),
                &query,
                &contexts.commit(),
                &db.authority,
                &execution_token,
                TRUNK,
                &program,
                db.write_policy,
                unix_millis,
            )
            .await
            .map_err(|error| write_refusal(&error))?,
        BoundParameters::Batch(batch) => guard
            .execute_bound_graph_write_script_batch_authorized(
                &contexts.txn(),
                &query,
                &contexts.commit(),
                &db.authority,
                &execution_token,
                TRUNK,
                &batch,
                db.write_policy,
                unix_millis,
            )
            .await
            .map_err(|error| write_refusal(&error))?,
    };
    drop(guard);
    let statements = stats.completed_statements as u64;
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
        created: super::Created {
            vertices: stats.created_vertices,
            edges: stats.created_edges,
        },
        retained: None,
    })
}

/// Reuse trusted catalog bindings in a fresh, capability-governed session.
/// Only immutable templates are retained by the connection; every execution
/// gets its own snapshot, owner identity and cumulative native read allowance.
#[cfg(test)]
pub(crate) async fn read_prepared_session<'a>(
    cx: &Cx,
    db: &'a Served,
    token: &CapabilityToken,
    prepared: &PreparedRead,
) -> Result<(ReadSession<'a>, fgdb::AuthorizedPreparedRead), Refusal> {
    read_prepared_session_at(cx, db, token, prepared, &[]).await
}

pub(crate) async fn read_prepared_session_for<'a>(
    cx: &Cx,
    db: &'a Served,
    token: &CapabilityToken,
    prepared: &PreparedRead,
    parameters: &GqlParameters,
) -> Result<(ReadSession<'a>, fgdb::AuthorizedPreparedRead), Refusal> {
    let now = unix_millis();
    let capability = db
        .authority
        .verify_at(token, TRUNK, now)
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    let mut admission = capability
        .begin_read_at(TRUNK, now)
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    admission
        .charge_work_at(unix_millis(), parameters.canonical_byte_len() as u64)
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let query = crate::query_cx(&contexts);
    query
        .checkpoint()
        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
    prepared.generation.check().map_err(Refusal::from)?;
    let cut = query.with_restriction(|| prepared.catalog_cut(parameters));
    admission
        .checkpoint_at(unix_millis())
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    query
        .checkpoint()
        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
    prepared.generation.check().map_err(Refusal::from)?;
    read_prepared_session_at(cx, db, token, prepared, &[cut?]).await
}

pub(super) async fn read_prepared_session_at<'a>(
    cx: &Cx,
    db: &'a Served,
    token: &CapabilityToken,
    prepared: &PreparedRead,
    cuts: &[Option<fgdb_types::CommitSeq>],
) -> Result<(ReadSession<'a>, fgdb::AuthorizedPreparedRead), Refusal> {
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
    let _operation = prepared.generation.enter().map_err(Refusal::from)?;
    let (view, generation) = db.db.read_view(cx).await.map_err(Refusal::from)?;
    prepared.generation.check().map_err(Refusal::from)?;
    let symbols = symbols_at(&view, &db.symbols, cuts);
    admission
        .checkpoint_at(unix_millis())
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    query
        .checkpoint()
        .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
    prepared.generation.check().map_err(Refusal::from)?;
    let symbols = symbols?;
    if !same_symbols(&prepared.symbols, &symbols) {
        return Err(Refusal::new(
            ErrorCode::Conflict,
            "the prepared statement's symbol catalog changed; prepare it again at the selected snapshot",
        ));
    }
    let admitted = view.authorized_prepared_read_session(
        &query,
        &db.authority,
        token,
        TRUNK,
        symbols.clone(),
        db.query_policy,
        unix_millis as fn() -> u64,
        Arc::clone(&prepared.selector),
        Arc::clone(&prepared.native),
        prepared.lowered.clone(),
    );
    prepared.generation.check().map_err(Refusal::from)?;
    let (native, template) = admitted.map_err(query_refusal)?;
    Ok((
        ReadSession {
            native,
            generation,
            symbols,
        },
        template,
    ))
}

pub(crate) fn read_prepared<'a>(
    cx: &'a Cx,
    db: &'a Served,
    token: &'a CapabilityToken,
    prepared: &'a PreparedRead,
    parameters: &'a [(String, WireValue)],
) -> Execution<'a> {
    Box::pin(read_prepared_inner(cx, db, token, prepared, parameters))
}

async fn read_prepared_inner(
    cx: &Cx,
    db: &Served,
    token: &CapabilityToken,
    prepared: &PreparedRead,
    parameters: &[(String, WireValue)],
) -> Result<Answer, Refusal> {
    let now = unix_millis();
    let capability = db
        .authority
        .verify_at(token, TRUNK, now)
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    capability
        .begin_read_at(TRUNK, now)
        .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
    prepared.generation.check().map_err(Refusal::from)?;
    let parameters: GqlParameters = db.parameters(parameters)
        .map_err(|error| Refusal::new(ErrorCode::Statement, error.to_string()))?;
    if db.db.fixed_buffered().is_some() {
        return super::buffered::collect(
            cx,
            db,
            token,
            Some(prepared),
            prepared.statement(),
            &parameters,
        )
        .await;
    }
    let _operation = prepared.generation.enter().map_err(Refusal::from)?;
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let (mut session, template) =
        read_prepared_session_for(cx, db, token, prepared, &parameters).await?;
    let query = crate::query_cx(&contexts);
    let result = session
        .native
        .execute_with_snapshot(&query, &template, &parameters);
    prepared.generation.check().map_err(Refusal::from)?;
    let (result, snapshot) = result.map_err(query_refusal)?;
    match result {
        QueryResult::Rows { columns, rows } => Ok(Answer {
            columns,
            rows: rows
                .iter()
                .map(|row| row.iter().map(convert::cell).collect())
                .collect(),
            outcome: Outcome::Rows { seq: snapshot.0 },
            generation: prepared.generation.clone(),
            created: super::Created::default(),
            retained: None,
        }),
        QueryResult::Write { .. } => Err(Refusal::new(
            ErrorCode::Statement,
            "a prepared read cannot execute a write",
        )),
    }
}
