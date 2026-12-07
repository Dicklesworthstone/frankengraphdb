//! One explicit native write owner shared with the FGP transport.
//! Statements retain the canonical workspace and the original signed permit.
//! No database lock survives a request, and every error or cancelled operation
//! discards the whole unpublished prefix. Only commit may publish effects.

use super::{
    Answer, Created, Refusal, authorize_write, edge_upsert_output, write_refusal,
};
use crate::recovery::Generation;
use crate::{Served, Symbols, TRUNK, unix_millis};
use asupersync::Cx;
use fgdb::AuthorizedWriteTransaction;
use fgdb_gql::{
    GqlMapArgumentText, GqlParameters, GqlTextOffsets, GraphAggregateTextSlot, GraphSymbol,
    GraphSymbolKind, GraphSymbolResolver, PreparedGraphAggregateText,
    PreparedGraphPipelineAggregateText, PreparedGraphSetAggregate, PreparedGraphSetText,
    PreparedGraphTransactionControl, PreparedGraphWriteChainText, ReverseSymbolCatalog,
};
use fgdb_protocol::body::{Body, BranchHead, ErrorCode, Execute, ExecuteMode, Outcome};
use fgdb_types::{CommitSeq, EmbeddedTxnCompletion, PurposeContexts};
use fgdb_warden::CapabilityToken;
use std::cell::{Cell, RefCell};

mod read;
pub(crate) use read::NativeReadTransaction;

/// The native owner selected by the caller's operation ceiling. Adapters use
/// this same dispatch; selecting read-only never constructs a write workspace.
pub(crate) enum NativeTransaction<'server> {
    Read(NativeReadTransaction<'server>),
    Write(NativeWriteTransaction<'server>),
}

impl NativeTransaction<'_> {
    pub(crate) fn generation(&self) -> Generation {
        match self {
            Self::Read(owner) => owner.generation(),
            Self::Write(owner) => owner.generation(),
        }
    }

    pub(crate) fn basis(&self) -> CommitSeq {
        match self {
            Self::Read(owner) => owner.basis(),
            Self::Write(owner) => owner.basis(),
        }
    }

    pub(crate) async fn execute_framed(
        &mut self,
        cx: &Cx,
        request: &Execute,
        frame_budget: usize,
    ) -> Result<Answer, Refusal> {
        match self {
            Self::Read(owner) => owner.execute_framed(cx, request, frame_budget),
            Self::Write(owner) => owner.execute_framed(cx, request, frame_budget).await,
        }
    }

    pub(crate) async fn commit(self, cx: &Cx) -> Result<Answer, Refusal> {
        match self {
            Self::Read(owner) => owner.commit(cx),
            Self::Write(owner) => owner.commit(cx).await,
        }
    }

    pub(crate) fn rollback(self) {
        match self {
            Self::Read(owner) => owner.rollback(),
            Self::Write(owner) => owner.rollback(),
        }
    }
}

type WriteOwner<'s> = AuthorizedWriteTransaction<'s, fn() -> u64>;

/// Connection-scoped ownership of the existing native transaction. This does
/// not add a durable transaction lease, reattachment, or outcome lookup.
pub(crate) struct NativeWriteTransaction<'s> {
    db: &'s Served,
    token: CapabilityToken,
    expected_head: Option<BranchHead>,
    owner: Option<Box<WriteOwner<'s>>>,
    generation: Generation,
    basis: CommitSeq,
    symbols: Symbols,
}

impl<'s> NativeWriteTransaction<'s> {
    #[cfg(test)]
    pub(crate) async fn begin(
        cx: &Cx,
        db: &'s Served,
        token: &CapabilityToken,
    ) -> Result<Self, Refusal> {
        Self::begin_with_head(cx, db, token, None).await
    }

    pub(crate) async fn begin_with_head(
        cx: &Cx,
        db: &'s Served,
        token: &CapabilityToken,
        expected_head: Option<BranchHead>,
    ) -> Result<Self, Refusal> {
        authorize_write(db, token)?;
        let generation = db.db.generation().map_err(Refusal::from)?;
        let _operation = generation.enter().map_err(Refusal::from)?;
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        let mut guard = db.db.write(cx).await.map_err(Refusal::from)?;
        generation.check().map_err(Refusal::from)?;
        authorize_write(db, token)?;
        if let Some(head) = expected_head {
            super::conditional::check_write_head(&guard, head)?;
        }
        let owner = guard
            .begin_authorized_write(
                &contexts.txn(),
                &contexts.commit(),
                &db.authority,
                token,
                TRUNK,
                db.write_policy.insertion_policy(),
                db.max_statements,
                unix_millis as fn() -> u64,
            )
            .map_err(|error| write_refusal(&error))?;
        let basis = owner.basis();
        let symbols = super::write_symbols(db, token, &guard, None)?;
        generation.check().map_err(Refusal::from)?;
        drop(guard);
        Ok(Self {
            db,
            token: token.clone(),
            expected_head,
            owner: Some(Box::new(owner)),
            generation,
            basis,
            symbols,
        })
    }

    pub(crate) fn generation(&self) -> Generation {
        self.generation.clone()
    }

    pub(crate) const fn basis(&self) -> CommitSeq {
        self.basis
    }

    /// Internal Rows metadata names only the pinned basis. FGP must use its
    /// explicit provisional result class, never an autocommit terminal, when
    /// delivering this answer. The negotiated row/schema budget excludes the
    /// ordinary chunk overhead and is independent of current flow credit.
    pub(crate) async fn execute_framed(
        &mut self,
        cx: &Cx,
        request: &Execute,
        frame_budget: usize,
    ) -> Result<Answer, Refusal> {
        // Take before every fallible operation and before the first await.
        // Failed conversion, preparation, output admission or cancellation
        // cannot leave an earlier successful prefix available for COMMIT.
        let mut owner = self.owner.take().ok_or_else(finished)?;
        authorize_write(self.db, &self.token)?;
        let generation = self.generation.clone();
        let _operation = generation.enter().map_err(Refusal::from)?;
        if !matches!(request.mode, ExecuteMode::Read | ExecuteMode::Write) {
            return Err(Refusal::new(
                ErrorCode::Statement,
                "explicit transactions support buffered Read or Write statements",
            ));
        }
        super::refuse_element_identity(&request.statement)?;
        request
            .encode()
            .map_err(|error| Refusal::new(ErrorCode::Statement, error.to_string()))?;
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        let query = crate::query_cx(&contexts);
        query
            .checkpoint()
            .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
        let parameters = query.with_restriction(|| {
            self.db.parameters(&request.parameters)
                .map_err(|error| Refusal::new(ErrorCode::Statement, error.to_string()))
        })?;
        let mut guard = self.db.db.write(cx).await.map_err(Refusal::from)?;
        generation.check().map_err(Refusal::from)?;
        authorize_write(self.db, &self.token)?;
        let mut preparation_refusal = None;
        let statement = owner
            .prepare_statement(
                &guard,
                &query,
                &request.statement,
                &parameters,
                |parameters, scope, work| match prepare_transaction_statement(
                    self.db,
                    &self.symbols,
                    &request.statement,
                    parameters,
                    scope,
                    work,
                ) {
                    Ok(statement) => Ok(statement),
                    Err(error) => {
                        preparation_refusal = Some(error);
                        Err(fgdb::WriteTxnError::AuthorizedMutationRefused)
                    }
                },
            )
            .map_err(|error| {
                if matches!(&error, fgdb::WriteTxnError::AuthorizedMutationRefused)
                    && let Some(refusal) = preparation_refusal
                {
                    return refusal;
                }
                write_refusal(&error)
            })?;
        if request.mode == ExecuteMode::Read && statement.requires_write() {
            return Err(Refusal::new(
                ErrorCode::PermissionDenied,
                "a Read request cannot execute a write in an explicit transaction",
            ));
        }
        let columns = statement.columns().to_vec();
        let before = owner.statistics().ok_or_else(finished)?;
        let mut admitted = None;
        let mut output_refusal = None;
        let mut collect = |result| match result {
            Ok(rows) => {
                admitted = Some(rows);
                Ok(())
            }
            Err(error) => {
                output_refusal = Some(error);
                Err(fgdb::WriteTxnError::AuthorizedMutationRefused)
            }
        };
        let result = match &statement {
            TransactionStatement::Read(statement) => owner
                .read(&mut guard, &query, statement, |rows, work, _| {
                    collect(edge_upsert_output::collect_with_frame_budget(
                        &columns,
                        rows,
                        work,
                        Some(frame_budget),
                    ))
                })
                .map(|_| ()),
            TransactionStatement::Aggregate {
                statement, slots, ..
            } => owner
                .read_aggregate(&mut guard, &query, statement, |rows, work, _| {
                    collect(edge_upsert_output::collect_aggregate_with_frame_budget(
                        &columns,
                        slots,
                        rows,
                        work,
                        Some(frame_budget),
                    ))
                })
                .map(|_| ()),
            TransactionStatement::NativeAggregate {
                statement, slots, ..
            } => owner
                .read_graph_aggregate(&mut guard, &query, statement, |rows, work, _| {
                    collect(edge_upsert_output::collect_aggregate_with_frame_budget(
                        &columns,
                        slots,
                        rows,
                        work,
                        Some(frame_budget),
                    ))
                })
                .map(|_| ()),
            TransactionStatement::Control(control) => {
                owner.control(&mut guard, &query, control, |rows, work, _| {
                    collect(edge_upsert_output::collect_with_frame_budget(
                        &columns,
                        rows,
                        work,
                        Some(frame_budget),
                    ))
                })
            }
            TransactionStatement::Write(statement) => owner
                .stage_chain(&mut guard, &query, statement, |rows, work, _| {
                    collect(edge_upsert_output::collect_with_frame_budget(
                        &columns,
                        rows,
                        work,
                        Some(frame_budget),
                    ))
                })
                .map(|_| ()),
        };
        drop(guard);
        result.map_err(|error| output_refusal.unwrap_or_else(|| write_refusal(&error)))?;
        generation.check().map_err(Refusal::from)?;
        let after = owner.statistics().ok_or_else(finished)?;
        let created = Created {
            vertices: after.created_vertices - before.created_vertices,
            edges: after.created_edges - before.created_edges,
        };
        let rows = admitted.expect("native transaction output admission ran");
        self.owner = Some(owner);
        Ok(Answer {
            columns,
            rows,
            outcome: Outcome::Rows { seq: self.basis.0 },
            generation,
            created,
            retained: None,
        })
    }

    /// Consume ownership before publication. A dropped/failed completion
    /// cannot be replayed through this handle, including an unknown outcome.
    pub(crate) async fn commit(mut self, cx: &Cx) -> Result<Answer, Refusal> {
        let owner = self.owner.take().ok_or_else(finished)?;
        let stats = owner.statistics().ok_or_else(finished)?;
        authorize_write(self.db, &self.token)?;
        let generation = self.generation.clone();
        let _operation = generation.enter().map_err(Refusal::from)?;
        let mut guard = self.db.db.write(cx).await.map_err(Refusal::from)?;
        generation.check().map_err(Refusal::from)?;
        authorize_write(self.db, &self.token)?;
        // BEGIN released the writer while the private workspace was idle.
        // An intervening disjoint commit must also invalidate this full-branch
        // precondition, even for a read-only/no-effect completion.
        if let Some(head) = self.expected_head {
            super::conditional::check_write_head(&guard, head)?;
        }
        let completion = (*owner)
            .commit(&mut guard)
            .await
            .map_err(|error| write_refusal(&error))?;
        drop(guard);
        let statements = stats.completed_statements as u64;
        let outcome = match completion {
            EmbeddedTxnCompletion::WriteCommitted { commit_seq } => {
                self.db.commits.committed();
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
        // There is deliberately no post-commit retryable generation check.
        // The transport's existing guard fences physical output if recovery
        // starts after the native completion has decided the write outcome.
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

    pub(crate) fn rollback(mut self) {
        if let Some(owner) = self.owner.take() {
            (*owner).rollback();
        }
    }
}

fn finished() -> Refusal {
    Refusal::new(
        ErrorCode::Statement,
        "the explicit transaction is no longer active",
    )
}

pub(crate) enum TransactionStatement {
    Read(Box<fgdb_gql::PreparedGraphSet>),
    Aggregate {
        statement: Box<PreparedGraphSetAggregate>,
        columns: Vec<String>,
        slots: Vec<GraphAggregateTextSlot>,
    },
    NativeAggregate {
        statement: Box<fgdb_gql::PreparedGraphAggregate>,
        columns: Vec<String>,
        slots: Vec<GraphAggregateTextSlot>,
    },
    Write(Box<fgdb_gql::PreparedGraphWriteChain>),
    Control(PreparedGraphTransactionControl),
}

impl TransactionStatement {
    pub(crate) fn requires_write(&self) -> bool {
        matches!(self, Self::Write(_) | Self::Control(_))
    }

    pub(crate) fn columns(&self) -> &[String] {
        match self {
            Self::Read(statement) => statement.columns(),
            Self::Aggregate { columns, .. } | Self::NativeAggregate { columns, .. } => columns,
            Self::Write(statement) => statement.columns(),
            Self::Control(_) => &[],
        }
    }
}

fn transaction_statement_error<E: GqlTextOffsets + core::fmt::Display>(
    lowered: Option<&GqlMapArgumentText>,
    mut error: E,
) -> Refusal {
    if let Some(lowered) = lowered {
        lowered.restore(&mut error);
    }
    Refusal::new(ErrorCode::Statement, error.to_string())
}

/// The native owner's meter latches its first refusal. Resolver methods have
/// an Option return contract, so no failed lookup may continue observing the
/// catalog or turn the original control refusal into a syntax diagnostic.
/// Reverse names are copied only after admission and retain the signed scope.
pub(crate) struct TransactionCatalog<'a> {
    symbols: &'a crate::Symbols,
    scope: &'a fgdb_warden::PlannerPredicates,
    work: RefCell<&'a mut dyn FnMut(u64) -> Result<(), fgdb::WriteTxnError>>,
    failed: Cell<bool>,
    denied: Cell<bool>,
}

impl<'a> TransactionCatalog<'a> {
    pub(crate) fn new(
        symbols: &'a crate::Symbols,
        scope: &'a fgdb_warden::PlannerPredicates,
        work: &'a mut dyn FnMut(u64) -> Result<(), fgdb::WriteTxnError>,
    ) -> Self {
        Self {
            symbols,
            scope,
            work: RefCell::new(work),
            failed: Cell::new(false),
            denied: Cell::new(false),
        }
    }

    fn charge(&self, units: u64) -> Result<(), fgdb::WriteTxnError> {
        if self.failed.get() {
            return Err(fgdb::WriteTxnError::AuthorizedMutationRefused);
        }
        let result = (self.work.borrow_mut())(units);
        if result.is_err() {
            self.failed.set(true);
        }
        result
    }

    pub(crate) fn check(&self) -> Result<(), Refusal> {
        self.charge(0).map_err(|error| write_refusal(&error))?;
        if self.denied.get() {
            return Err(write_refusal(&fgdb::WriteTxnError::Authorization(
                fgdb_warden::Error::ScopeDenied,
            )));
        }
        Ok(())
    }

    fn admits(&self, symbol: GraphSymbol) -> bool {
        match symbol {
            GraphSymbol::Label(id) => self.scope.allows_label(id),
            GraphSymbol::Relation(id) => self.scope.allows_relation(id),
            GraphSymbol::Property(id) => self.scope.allows_property(id),
        }
    }

    fn copy_name(&self, name: &str) -> Option<String> {
        self.charge((name.len().div_ceil(64) as u64).saturating_add(1))
            .ok()?;
        Some(name.to_owned())
    }
}

impl GraphSymbolResolver for &TransactionCatalog<'_> {
    fn resolve_symbol(&mut self, kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        if self.denied.get() || self.failed.get() {
            return None;
        }
        self.charge((name.len().div_ceil(64) as u64).saturating_add(1))
            .ok()?;
        let symbol = self.symbols.resolve(kind, name);
        self.charge(0).ok()?;
        if symbol.is_some_and(|symbol| !self.admits(symbol)) {
            self.denied.set(true);
            return None;
        }
        symbol
    }

    fn time_zones(&self) -> Option<fgdb_gql::GqlTimeZones> {
        self.symbols.time_zones()
    }

    fn reverse_catalog(&self) -> Option<ReverseSymbolCatalog> {
        if self.denied.get() || self.failed.get() {
            return None;
        }
        self.charge(1).ok()?;
        let source = self.symbols.borrowed_reverse_catalog();
        let mut catalog = ReverseSymbolCatalog::new();
        for (id, name) in &source.labels {
            // Hidden catalog growth must not change the signed work bill.
            // Poll live controls during traversal; charge only visible copies.
            self.charge(0).ok()?;
            if self.scope.allows_label(*id) {
                catalog.labels.insert(*id, self.copy_name(name)?);
            }
        }
        for (id, name) in &source.relations {
            self.charge(0).ok()?;
            if self.scope.allows_relation(*id) {
                catalog.relations.insert(*id, self.copy_name(name)?);
            }
        }
        for (id, name) in &source.properties {
            self.charge(0).ok()?;
            if self.scope.allows_property(*id) {
                catalog.properties.insert(*id, self.copy_name(name)?);
            }
        }
        Some(catalog)
    }

    fn reverse_label(&self, id: fgdb_delta_types::LabelId) -> Option<String> {
        if self.denied.get() || self.failed.get() || !self.scope.allows_label(id) {
            return None;
        }
        self.charge(1).ok()?;
        let name = self.symbols.borrowed_reverse_catalog().labels.get(&id)?;
        self.copy_name(name)
    }

    fn reverse_relation(&self, id: fgdb_delta_types::RelationId) -> Option<String> {
        if self.denied.get() || self.failed.get() || !self.scope.allows_relation(id) {
            return None;
        }
        self.charge(1).ok()?;
        let name = self.symbols.borrowed_reverse_catalog().relations.get(&id)?;
        self.copy_name(name)
    }
}

/// Native read preparation wins over keyword hints: an alias or literal
/// spelling CREATE cannot turn a read into a write. Every compiler and binding
/// spends the retained owner allowance. Parameters already carry that owner's
/// trusted once-per-statement clock; no adapter clock is captured again.
pub(crate) fn prepare_transaction_statement(
    db: &Served,
    symbols: &Symbols,
    text: &str,
    parameters: &GqlParameters,
    scope: &fgdb_warden::PlannerPredicates,
    work: &mut dyn FnMut(u64) -> Result<(), fgdb::WriteTxnError>,
) -> Result<TransactionStatement, Refusal> {
    let catalog = TransactionCatalog::new(symbols, scope, work);
    let charge = |units| catalog.charge(units).map_err(|error| write_refusal(&error));
    charge(1)?;
    if let Some(control) = PreparedGraphTransactionControl::prepare(text)
        .map_err(|error| transaction_statement_error(None, error))?
    {
        if parameters.parameter_types().next().is_some() {
            return Err(Refusal::new(
                ErrorCode::Statement,
                "savepoint controls do not accept parameters",
            ));
        }
        catalog.check()?;
        return Ok(TransactionStatement::Control(control));
    }
    let lowered_read = GqlMapArgumentText::lower_fields(text, parameters);
    let (read_text, read_parameters) = lowered_read
        .as_ref()
        .map_or((text, parameters), |(lowered, derived)| {
            (lowered.text(), derived)
        });
    let recipe = lowered_read.as_ref().map(|(lowered, _)| lowered);
    let mut declarations = Vec::new();
    for declaration in read_parameters.parameter_types() {
        charge(1)?;
        declarations.push(declaration);
    }
    charge(read_text.len().saturating_sub(text.len()) as u64)?;
    let read = PreparedGraphSetText::prepare_with_parameter_types_and_resolver(
        read_text,
        &declarations,
        &mut &catalog,
    );
    catalog.check()?;
    let read_error = match read {
        Ok(template) => {
            charge(1)?;
            return template
                .bind_parameters(read_parameters)
                .map(|statement| TransactionStatement::Read(Box::new(statement)))
                .map_err(|error| transaction_statement_error(recipe, error));
        }
        Err(error) => error,
    };
    let mut offset = read_error.offset;
    let mut read_error = transaction_statement_error(recipe, read_error);
    charge(1)?;
    let aggregate = PreparedGraphPipelineAggregateText::prepare_with_parameter_types_and_resolver(
        read_text,
        &declarations,
        &catalog,
    );
    catalog.check()?;
    match aggregate {
        Ok(template) => {
            charge(1)?;
            let statement = template
                .bind_relation_parameters(read_parameters)
                .map_err(|error| transaction_statement_error(recipe, error))?;
            return Ok(TransactionStatement::Aggregate {
                statement: Box::new(statement),
                columns: template.columns().to_vec(),
                slots: template.output_slots().to_vec(),
            });
        }
        Err(error) if error.offset > offset => {
            offset = error.offset;
            read_error = transaction_statement_error(recipe, error);
        }
        Err(_) => {}
    }
    charge(1)?;
    let aggregate = PreparedGraphAggregateText::prepare_with_parameter_types_and_resolver(
        read_text,
        &declarations,
        &catalog,
    );
    catalog.check()?;
    match aggregate {
        Ok(template) => {
            charge(1)?;
            let statement = template
                .bind_parameters(read_parameters)
                .map_err(|error| transaction_statement_error(recipe, error))?;
            let columns = template.columns().to_vec();
            let slots = template.output_slots().to_vec();
            // Preserve the established relational owner when its complete
            // input proof succeeds. Otherwise retain the exact native visitor;
            // sorting projected arguments would change COLLECT's result.
            return Ok(
                match PreparedGraphSetAggregate::try_from_complete_input(statement) {
                    Ok(statement) => TransactionStatement::Aggregate {
                        statement: Box::new(statement),
                        columns,
                        slots,
                    },
                    Err(statement) => TransactionStatement::NativeAggregate {
                        statement: Box::new(statement),
                        columns,
                        slots,
                    },
                },
            );
        }
        Err(error) if error.offset > offset => {
            read_error = transaction_statement_error(recipe, error);
        }
        Err(_) => {}
    }
    if !looks_like_write(text) {
        return Err(read_error);
    }
    charge(1)?;
    let lowered = GqlMapArgumentText::lower(text, parameters);
    let (text, parameters) = lowered
        .as_ref()
        .map_or((text, parameters), |(lowered, derived)| {
            (lowered.text(), derived)
        });
    let recipe = lowered.as_ref().map(|(lowered, _)| lowered);
    let mut declarations = Vec::new();
    for declaration in parameters.parameter_types() {
        charge(1)?;
        declarations.push(declaration);
    }
    let template = PreparedGraphWriteChainText::prepare_statement_with_parameter_types(
        text,
        db.write_relation,
        &declarations,
        &catalog,
    );
    catalog.check()?;
    let template = template.map_err(|error| transaction_statement_error(recipe, error))?;
    charge(1)?;
    template
        .bind_parameters(parameters)
        .map(|statement| TransactionStatement::Write(Box::new(statement)))
        .map_err(|error| transaction_statement_error(recipe, error))
}

/// A dispatch hint and refusal selector, never execution authority. Both
/// valid native reads and native write definitions are checked before queuing;
/// only a native authorized owner can execute a mutation under authority.
pub(crate) fn looks_like_write(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            quote @ (b'\'' | b'"' | b'`') => {
                at += 1;
                while at < bytes.len() && bytes[at] != quote {
                    at += if bytes[at] == b'\\' { 2 } else { 1 };
                }
                at += 1;
            }
            b'/' if bytes.get(at + 1) == Some(&b'*') => {
                at += 2;
                let mut depth = 1_usize;
                while at < bytes.len() && depth != 0 {
                    if bytes[at] == b'/' && bytes.get(at + 1) == Some(&b'*') {
                        depth += 1;
                        at += 2;
                    } else if bytes[at] == b'*' && bytes.get(at + 1) == Some(&b'/') {
                        depth -= 1;
                        at += 2;
                    } else {
                        at += 1;
                    }
                }
            }
            b'/' if bytes.get(at + 1) == Some(&b'/') => {
                while at < bytes.len() && bytes[at] != b'\n' {
                    at += 1;
                }
            }
            byte if byte.is_ascii_alphabetic() => {
                let start = at;
                while at < bytes.len() && (bytes[at].is_ascii_alphanumeric() || bytes[at] == b'_') {
                    at += 1;
                }
                let word = &text[start..at];
                let after_dot = start > 0 && bytes[start - 1] == b'.';
                if !after_dot
                    && [
                        "CREATE", "MERGE", "SET", "DELETE", "DETACH", "REMOVE", "INSERT", "FOREACH",
                    ]
                    .iter()
                    .any(|keyword| word.eq_ignore_ascii_case(keyword))
                {
                    return true;
                }
            }
            _ => at += 1,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::tests::served;
    use asupersync::lab::run_async_under_lab;
    use fgdb_protocol::body::WireValue;

    fn accepted<T>(result: Result<T, Refusal>) -> T {
        result.unwrap_or_else(|error| panic!("{}: {}", error.code.name(), error.message))
    }

    fn request(mode: ExecuteMode, statement: &str) -> Execute {
        Execute {
            mode,
            statement: statement.to_owned(),
            parameters: Vec::new(),
        }
    }

    async fn state(cx: &Cx, db: &Served) -> (CommitSeq, usize) {
        let guard = db.db.read(cx).await.unwrap();
        (guard.frontier().unwrap(), guard.vertices().unwrap().len())
    }

    #[test]
    fn exact_head_guards_begin_and_final_publish_including_disjoint_writes() {
        let ((), report) = run_async_under_lab(0x2026_2231, |cx| async move {
            let (server, token, _) = served(&cx, "exact-head-transaction-commit").await;
            let db = &server.databases["test"];
            let mut first = accepted(
                NativeWriteTransaction::begin_with_head(&cx, db, &token, Some(BranchHead::Empty))
                    .await,
            );
            let mut loser = accepted(
                NativeWriteTransaction::begin_with_head(&cx, db, &token, Some(BranchHead::Empty))
                    .await,
            );
            let mut no_effect = accepted(
                NativeWriteTransaction::begin_with_head(&cx, db, &token, Some(BranchHead::Empty))
                    .await,
            );
            let reads = request(ExecuteMode::Read, "MATCH (n) RETURN 1 AS value");
            accepted(no_effect.execute_framed(&cx, &reads, 4096).await);
            let create = request(ExecuteMode::Write, "CREATE (n) RETURN 7 AS value");
            for _ in 0..2 {
                let staged = accepted(loser.execute_framed(&cx, &create, 4096).await);
                assert_eq!(staged.rows, [vec![WireValue::Int(7)]]);
            }
            accepted(first.execute_framed(&cx, &create, 4096).await);
            accepted(first.commit(&cx).await);
            assert_eq!(
                loser.commit(&cx).await.err().unwrap().code,
                ErrorCode::Conflict
            );
            assert_eq!(
                no_effect.commit(&cx).await.err().unwrap().code,
                ErrorCode::Conflict
            );
            assert_eq!(state(&cx, db).await, (CommitSeq(1), 1));
            let (head, _) = accepted(super::super::current_write_head(&cx, db, &token).await);
            let BranchHead::Recorded {
                seq,
                mut chain_hash,
            } = head
            else {
                panic!("missing head")
            };
            chain_hash[15] ^= 1;
            let wrong = BranchHead::Recorded { seq, chain_hash };
            assert_eq!(
                NativeWriteTransaction::begin_with_head(&cx, db, &token, Some(wrong))
                    .await
                    .err()
                    .unwrap()
                    .code,
                ErrorCode::Conflict
            );
            let mut success = accepted(
                NativeWriteTransaction::begin_with_head(&cx, db, &token, Some(head)).await,
            );
            accepted(success.execute_framed(&cx, &create, 4096).await);
            accepted(success.execute_framed(&cx, &create, 4096).await);
            let committed = accepted(success.commit(&cx).await);
            assert_eq!(
                committed.outcome,
                Outcome::WriteCommitted {
                    seq: 2,
                    statements: 2
                }
            );
            assert_eq!(state(&cx, db).await, (CommitSeq(2), 3));
            server.join_database_workers(&cx).await;
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn native_read_owner_keeps_the_begin_catalog_after_registration() {
        use fgdb_delta_types::PropertyKeyId;
        use fgdb_delta_types::catalog::{CatalogSymbol, SymbolCatalog};

        let ((), report) = run_async_under_lab(0x7a8c_0032, |cx| async move {
            let (server, token, _) = served(&cx, "explicit-read-catalog-pin").await;
            let db = &server.databases["test"];
            let mut pinned = accepted(NativeReadTransaction::begin(&cx, db, &token).await);
            assert_eq!(pinned.basis(), CommitSeq(0));
            let contexts = PurposeContexts::narrow_runtime_root(&cx);
            let mut catalog = SymbolCatalog::default();
            catalog
                .bind("score", CatalogSymbol::Property(PropertyKeyId(11)))
                .unwrap();
            db.db
                .write(&cx)
                .await
                .unwrap()
                .register_symbols(&contexts.commit(), &catalog)
                .await
                .unwrap();
            let statement = request(ExecuteMode::Read, "CALL db.propertyKeys()");
            let old = accepted(pinned.execute_framed(&cx, &statement, 4096));
            assert!(
                old.rows.is_empty(),
                "names registered after BEGIN are not visible"
            );
            assert_eq!(old.outcome, Outcome::Rows { seq: 0 });
            accepted(pinned.commit(&cx));

            let mut current = accepted(NativeReadTransaction::begin(&cx, db, &token).await);
            let rows = accepted(current.execute_framed(&cx, &statement, 4096));
            assert_eq!(rows.rows, [vec![WireValue::Text("score".to_owned())]]);
            assert_eq!(rows.outcome, Outcome::Rows { seq: 1 });
            accepted(current.commit(&cx));
            server.join_database_workers(&cx).await;
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn native_owner_retains_provisional_reads_and_publishes_only_at_commit() {
        let ((), report) = run_async_under_lab(0xf67a_0001, |cx| async move {
            let (server, token, _) = served(&cx, "fgp-transaction-shared-owner").await;
            let db = &server.databases["test"];
            let before = state(&cx, db).await;
            let mut transaction = accepted(NativeWriteTransaction::begin(&cx, db, &token).await);
            assert_eq!(transaction.basis(), before.0);
            let created = accepted(
                transaction
                    .execute_framed(
                        &cx,
                        &request(ExecuteMode::Write, "CREATE (n) RETURN 7 AS value"),
                        4096,
                    )
                    .await,
            );
            assert_eq!(created.columns, ["value"]);
            assert_eq!(created.rows, [vec![WireValue::Int(7)]]);
            assert_eq!(created.created.vertices, 1);
            assert_eq!(created.outcome, Outcome::Rows { seq: before.0.0 });
            assert_eq!(state(&cx, db).await, before);

            let own_rows = accepted(
                transaction
                    .execute_framed(
                        &cx,
                        &request(ExecuteMode::Read, "MATCH (n) RETURN 9 AS value"),
                        4096,
                    )
                    .await,
            );
            assert_eq!(own_rows.rows, [vec![WireValue::Int(9)]]);
            let aggregate = accepted(
                transaction
                    .execute_framed(
                        &cx,
                        &request(ExecuteMode::Read, "MATCH (n) RETURN count(*) AS total"),
                        4096,
                    )
                    .await,
            );
            assert_eq!(aggregate.rows, [vec![WireValue::Count(1)]]);
            assert_eq!(state(&cx, db).await, before);
            accepted(
                transaction
                    .execute_framed(&cx, &request(ExecuteMode::Write, "CREATE (n)"), 4096)
                    .await,
            );
            let completed = accepted(transaction.commit(&cx).await);
            assert_eq!(
                completed.outcome,
                Outcome::WriteCommitted {
                    seq: before.0.0 + 1,
                    statements: 4,
                }
            );
            assert!(completed.columns.is_empty());
            assert!(completed.rows.is_empty());
            assert_eq!(completed.created.vertices, 2);
            assert_eq!(state(&cx, db).await, (CommitSeq(before.0.0 + 1), 2));
            server.join_database_workers(&cx).await;
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn native_owner_rolls_back_on_mode_input_and_output_refusals() {
        let ((), report) = run_async_under_lab(0xf67a_0002, |cx| async move {
            let (server, token, _) = served(&cx, "fgp-transaction-refusals").await;
            let db = &server.databases["test"];
            let before = state(&cx, db).await;
            let mut malformed = request(ExecuteMode::Read, "MATCH (n) RETURN n");
            malformed.parameters = vec![(
                "map".to_owned(),
                WireValue::Map(vec![
                    ("z".to_owned(), WireValue::Int(1)),
                    ("a".to_owned(), WireValue::Int(2)),
                ]),
            )];
            for (refused, frame_budget, expected) in [
                (
                    request(ExecuteMode::Read, "CREATE (n)"),
                    4096,
                    ErrorCode::PermissionDenied,
                ),
                (
                    request(ExecuteMode::ReadStream, "MATCH (n) RETURN n"),
                    4096,
                    ErrorCode::Statement,
                ),
                (malformed, 4096, ErrorCode::Statement),
                (
                    request(ExecuteMode::Read, "MATCH (n) RETURN n"),
                    1,
                    ErrorCode::Budget,
                ),
                (
                    request(ExecuteMode::Read, "MATCH (n) RETURN count(*) AS total"),
                    1,
                    ErrorCode::Budget,
                ),
                (
                    request(ExecuteMode::Write, "CREATE (n) RETURN 1 AS value"),
                    1,
                    ErrorCode::Budget,
                ),
            ] {
                let mut transaction =
                    accepted(NativeWriteTransaction::begin(&cx, db, &token).await);
                accepted(
                    transaction
                        .execute_framed(&cx, &request(ExecuteMode::Write, "CREATE (n)"), 4096)
                        .await,
                );
                let refusal = transaction
                    .execute_framed(&cx, &refused, frame_budget)
                    .await
                    .err()
                    .expect("second statement must refuse");
                assert_eq!(refusal.code, expected, "{}", refusal.message);
                assert!(transaction.commit(&cx).await.is_err());
                assert_eq!(state(&cx, db).await, before, "no prefix may publish");
            }
            server.join_database_workers(&cx).await;
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn native_owner_rollback_drop_and_read_close_never_publish() {
        let ((), report) = run_async_under_lab(0xf67a_0003, |cx| async move {
            let (server, token, _) = served(&cx, "fgp-transaction-rollback").await;
            let db = &server.databases["test"];
            let before = state(&cx, db).await;
            for explicit in [false, true] {
                let mut transaction =
                    accepted(NativeWriteTransaction::begin(&cx, db, &token).await);
                accepted(
                    transaction
                        .execute_framed(&cx, &request(ExecuteMode::Write, "CREATE (n)"), 4096)
                        .await,
                );
                if explicit {
                    transaction.rollback();
                } else {
                    drop(transaction);
                }
                assert_eq!(state(&cx, db).await, before);
            }
            let mut transaction = accepted(NativeWriteTransaction::begin(&cx, db, &token).await);
            let answer = accepted(
                transaction
                    .execute_framed(
                        &cx,
                        &request(ExecuteMode::Read, "MATCH (n) RETURN count(*) AS total"),
                        4096,
                    )
                    .await,
            );
            assert_eq!(answer.rows, [vec![WireValue::Count(0)]]);
            let closed = accepted(transaction.commit(&cx).await);
            assert_eq!(
                closed.outcome,
                Outcome::ReadClosed {
                    seq: before.0.0,
                    statements: 1
                }
            );
            assert_eq!(state(&cx, db).await, before);
            server.join_database_workers(&cx).await;
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn native_owner_keeps_its_begin_snapshot_without_replaying_staged_work() {
        let ((), report) = run_async_under_lab(0xf67a_0004, |cx| async move {
            let (server, token, _) = served(&cx, "fgp-transaction-stale-frontier").await;
            let db = &server.databases["test"];
            let mut transaction = accepted(NativeWriteTransaction::begin(&cx, db, &token).await);
            assert_eq!(transaction.basis(), CommitSeq(0));
            let created = accepted(
                transaction
                    .execute_framed(&cx, &request(ExecuteMode::Write, "CREATE (n)"), 4096)
                    .await,
            );
            assert_eq!(created.created.vertices, 1);
            let read = request(ExecuteMode::Read, "MATCH (n) RETURN n");
            let original = accepted(transaction.execute_framed(&cx, &read, 4096).await);
            assert_eq!(original.rows.len(), 1);
            assert_eq!(original.outcome, Outcome::Rows { seq: 0 });

            let concurrent = request(ExecuteMode::Write, "CREATE (n)");
            accepted(super::super::write(&cx, db, &token, &concurrent).await);
            let committed = state(&cx, db).await;
            assert_eq!(committed, (CommitSeq(1), 1));
            let resumed = accepted(transaction.execute_framed(&cx, &read, 4096).await);
            assert_eq!(resumed.columns, original.columns);
            assert_eq!(
                resumed.rows, original.rows,
                "retain the same private identity"
            );
            assert_eq!(resumed.outcome, Outcome::Rows { seq: 0 });
            assert_eq!(resumed.created.vertices, 0);
            assert_eq!(transaction.basis(), CommitSeq(0));
            let stats = transaction.owner.as_ref().unwrap().statistics().unwrap();
            assert_eq!(stats.completed_statements, 3);
            assert_eq!(stats.created_vertices, 1);
            assert_eq!(state(&cx, db).await, committed);

            // Resuming does not refresh the snapshot or erase its scan witness.
            // The concurrent insertion overlaps MATCH's complete vertex domain,
            // so the unchanged strict commit validator still rejects publication.
            let error = transaction.commit(&cx).await.err().expect("scan conflict");
            assert_eq!(error.code, ErrorCode::Conflict);
            assert_eq!(state(&cx, db).await, committed);
            server.join_database_workers(&cx).await;
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn native_owner_commits_disjoint_continuations_once_at_the_original_basis() {
        let ((), report) = run_async_under_lab(0xf67a_0005, |cx| async move {
            let (server, token, _) = served(&cx, "fgp-transaction-disjoint-frontier").await;
            let db = &server.databases["test"];
            let mut transaction = accepted(NativeWriteTransaction::begin(&cx, db, &token).await);
            let first = accepted(
                transaction
                    .execute_framed(
                        &cx,
                        &request(ExecuteMode::Write, "CREATE (n) RETURN 7 AS value"),
                        4096,
                    )
                    .await,
            );
            assert_eq!(first.rows, [vec![WireValue::Int(7)]]);
            assert_eq!(first.created.vertices, 1);
            assert_eq!(first.outcome, Outcome::Rows { seq: 0 });
            accepted(
                super::super::write(&cx, db, &token, &request(ExecuteMode::Write, "CREATE (n)"))
                    .await,
            );
            assert_eq!(state(&cx, db).await, (CommitSeq(1), 1));

            let read = accepted(
                transaction
                    .execute_framed(&cx, &request(ExecuteMode::Read, "RETURN 11 AS value"), 4096)
                    .await,
            );
            assert_eq!(read.rows, [vec![WireValue::Int(11)]]);
            assert_eq!(read.outcome, Outcome::Rows { seq: 0 });
            assert_eq!(read.created.vertices, 0);
            let second = accepted(
                transaction
                    .execute_framed(
                        &cx,
                        &request(ExecuteMode::Write, "CREATE (n) RETURN 8 AS value"),
                        4096,
                    )
                    .await,
            );
            assert_eq!(second.rows, [vec![WireValue::Int(8)]]);
            assert_eq!(second.created.vertices, 1);
            assert_eq!(second.outcome, Outcome::Rows { seq: 0 });
            assert_eq!(transaction.basis(), CommitSeq(0));
            let stats = transaction.owner.as_ref().unwrap().statistics().unwrap();
            assert_eq!(stats.completed_statements, 3);
            assert_eq!(stats.created_vertices, 2);
            assert_eq!(state(&cx, db).await, (CommitSeq(1), 1));

            let completed = accepted(transaction.commit(&cx).await);
            assert_eq!(
                completed.outcome,
                Outcome::WriteCommitted {
                    seq: 2,
                    statements: 3,
                }
            );
            assert_eq!(completed.created.vertices, 2);
            assert_eq!(state(&cx, db).await, (CommitSeq(2), 3));
            server.join_database_workers(&cx).await;
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }
}
