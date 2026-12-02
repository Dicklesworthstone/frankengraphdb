//! The remote prepared owner retains the complete parameter-only source
//! contract and re-admits every binding under its existing live allowance.

use super::*;
use fgdb_gql::unwind_write::{GraphUnwindBindError, GraphUnwindBindEvent, GraphUnwindWriteError};
use fgdb_gql::{GqlParameterType, GraphSymbol, GraphSymbolKind, GraphSymbolResolver};
use fgdb_types::{CanonicalScalarKind, QueryCx};
use fgdb_warden::{ExecutionPermit, WriteAccess};

pub(super) struct Control<'a, 'permit> {
    query: &'a QueryCx,
    permit: &'a mut ExecutionPermit<'permit, WriteAccess>,
    generation: &'a Generation,
}

impl<'a, 'permit> Control<'a, 'permit> {
    pub(super) fn new(
        query: &'a QueryCx,
        permit: &'a mut ExecutionPermit<'permit, WriteAccess>,
        generation: &'a Generation,
    ) -> Self {
        Self {
            query,
            permit,
            generation,
        }
    }

    fn checkpoint(&mut self) -> Result<(), Refusal> {
        self.query
            .checkpoint()
            .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
        self.permit
            .checkpoint_at(unix_millis())
            .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
        self.generation.check().map_err(Refusal::from)
    }

    fn work(&mut self, units: u64) -> Result<(), Refusal> {
        self.query
            .checkpoint()
            .map_err(|error| Refusal::new(ErrorCode::Cancelled, error.to_string()))?;
        self.permit
            .charge_work_at(unix_millis(), units)
            .map_err(|error| Refusal::new(warden_code(error), error.to_string()))?;
        self.generation.check().map_err(Refusal::from)
    }

    fn event(&mut self, event: GraphUnwindBindEvent<'_>) -> Result<(), Refusal> {
        match event {
            GraphUnwindBindEvent::Work(units) => self.work(units),
            GraphUnwindBindEvent::Definition(_) => self.checkpoint(),
        }
    }

    pub(super) fn require_read(&mut self) -> Result<(), Refusal> {
        self.checkpoint()?;
        if self.permit.predicates().rights().can_read() {
            Ok(())
        } else {
            Err(Refusal::new(
                ErrorCode::PermissionDenied,
                fgdb_warden::Error::PermissionDenied.to_string(),
            ))
        }
    }

    /// Called only after the ordinary native-chain classifier has declined.
    pub(super) fn candidate(
        &mut self,
        text: &str,
    ) -> Result<Option<GraphUnwindWriteText>, Refusal> {
        self.checkpoint()?;
        let source = self
            .query
            .with_restriction(|| GraphUnwindWriteText::parse_if_supported(text));
        self.checkpoint()?;
        Ok(source
            .map_err(|error| refusal(&error))?
            .filter(|source| source.prepared_merge_profile().is_some()))
    }

    fn declarations<'p>(
        &mut self,
        source: &GraphUnwindWriteText,
        parameters: &'p GqlParameters,
    ) -> Result<Vec<(&'p str, GqlParameterType)>, Refusal> {
        let mut declarations = Vec::new();
        for (name, mut kind) in parameters.parameter_types() {
            self.work(1)?;
            if kind == GqlParameterType::Scalar(CanonicalScalarKind::Null) {
                let mut structural = None;
                for role in source.source_parameters() {
                    self.work(1)?;
                    if role.name == name {
                        if structural.is_some_and(|prior| prior != role.parameter_type) {
                            return Err(refusal(&GraphUnwindWriteError::SourceParameter));
                        }
                        structural = Some(role.parameter_type);
                    }
                }
                if let Some(structural) = structural {
                    kind = structural;
                }
            }
            if matches!(
                kind,
                GqlParameterType::Scalar(_) | GqlParameterType::List | GqlParameterType::Map
            ) {
                declarations.push((name, kind));
            }
        }
        Ok(declarations)
    }

    pub(super) fn prepare(
        &mut self,
        db: &Served,
        symbols: &crate::Symbols,
        source: &GraphUnwindWriteText,
        parameters: &GqlParameters,
    ) -> Result<ReturningTemplate, Refusal> {
        self.require_read()?;
        statement_limit(db.max_statements)?;
        // Admit the original source before deriving fields or compiling with
        // representative operands. An empty source still reaches the complete
        // scoped compiler and native operation-shape check below.
        self.admit(source, parameters, db.max_statements)?;
        let text = source.text();
        refuse_element_identity(text)?;
        let lowered = GqlMapArgumentText::lower_fields(text, parameters);
        self.checkpoint()?;
        let (text, derived) = lowered
            .as_ref()
            .map_or((text, parameters), |(recipe, derived)| {
                (recipe.text(), derived)
            });
        let declarations = self.declarations(source, derived)?;
        let mut failure = None;
        let query = self.query;
        let template = query.with_restriction(|| {
            PreparedGraphWriteChainText::prepare_statement_with_parameter_types(
                text,
                db.write_relation,
                &declarations,
                Catalog {
                    symbols: symbols.clone(),
                    control: self,
                    failure: &mut failure,
                },
            )
        });
        if let Some(error) = failure {
            return Err(error);
        }
        self.checkpoint()?;
        let template = template
            .map_err(|error| restored_refusal(lowered.as_ref().map(|(recipe, _)| recipe), error))?;
        let template = ReturningTemplate {
            kind: ReturningKind::Chain(Box::new(template)),
            lowered: lowered.map(|(recipe, _)| recipe),
            symbols: symbols.clone(),
        };
        if template.returns_rows() {
            return Err(mode_refusal());
        }
        self.work(1)?;
        let bound = query.with_restriction(|| template.validate_parameters(parameters));
        self.checkpoint()?;
        check_bound(source, bound?)?;
        Ok(template)
    }

    fn result<T>(
        &mut self,
        result: Result<T, GraphUnwindBindError<Refusal>>,
    ) -> Result<T, Refusal> {
        match result {
            Ok(value) => Ok(value),
            Err(GraphUnwindBindError::Binding(error)) => {
                self.checkpoint()?;
                Err(refusal(&error))
            }
            // The permit may already be stopped. Never overwrite its first
            // cancellation, expiry or budget refusal with another checkpoint.
            Err(GraphUnwindBindError::Interrupted(error)) => Err(error),
        }
    }

    pub(super) fn admit(
        &mut self,
        source: &GraphUnwindWriteText,
        parameters: &GqlParameters,
        limit: usize,
    ) -> Result<GraphUnwindInputAdmission, Refusal> {
        self.require_read()?;
        statement_limit(limit)?;
        let query = self.query;
        let result = query.with_restriction(|| {
            source.admit_input_controlled(parameters, limit, |event| self.event(event))
        });
        self.result(result)
    }

    pub(super) fn accumulate(
        &mut self,
        total: &mut GraphUnwindInputAdmission,
        next: GraphUnwindInputAdmission,
        limit: usize,
    ) -> Result<(), Refusal> {
        let result = total.accumulate_controlled(next, limit, |event| self.event(event));
        self.result(result)
    }
}

fn statement_limit(limit: usize) -> Result<(), Refusal> {
    if limit == 0 {
        Err(write_refusal(
            &fgdb_gql::GraphWriteScriptBatchError::TooManyStatements { limit, observed: 1 },
        ))
    } else {
        Ok(())
    }
}

pub(super) fn check_bound(
    source: &GraphUnwindWriteText,
    bound: Returning,
) -> Result<Returning, Refusal> {
    match bound {
        Returning::Chain(chain) => source
            .prepared_merge_profile()
            .and_then(|profile| (*chain).into_prepared_unwind_merge(profile))
            .map(|chain| Returning::Chain(Box::new(chain)))
            .ok_or_else(mode_refusal),
        _ => Err(mode_refusal()),
    }
}

fn refusal(error: &GraphUnwindWriteError) -> Refusal {
    if matches!(
        error,
        GraphUnwindWriteError::TooManyRows { .. }
            | GraphUnwindWriteError::ExpandedParametersTooLarge { .. }
    ) {
        Refusal::new(ErrorCode::Budget, error.to_string())
    } else {
        write_refusal(error)
    }
}

/// PREPARE must authorize a complete definition even when no representative
/// row can visit its fields. Preserve all resolver services while latching the
/// first live or scope refusal before the compiler can replace it with syntax.
struct Catalog<'a, 'control, 'permit> {
    symbols: crate::Symbols,
    control: &'a mut Control<'control, 'permit>,
    failure: &'a mut Option<Refusal>,
}

impl GraphSymbolResolver for Catalog<'_, '_, '_> {
    fn resolve_symbol(&mut self, kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        if self.failure.is_some() {
            return None;
        }
        if let Err(error) = self.control.work(1) {
            *self.failure = Some(error);
            return None;
        }
        let symbol = self.symbols.resolve_symbol(kind, name)?;
        let scope = self.control.permit.predicates();
        let visible = match symbol {
            GraphSymbol::Label(id) => scope.allows_label(id),
            GraphSymbol::Relation(id) => scope.allows_relation(id),
            GraphSymbol::Property(id) => scope.allows_property(id),
        };
        if visible {
            Some(symbol)
        } else {
            *self.failure = Some(Refusal::new(
                ErrorCode::PermissionDenied,
                fgdb_warden::Error::ScopeDenied.to_string(),
            ));
            None
        }
    }

    fn time_zones(&self) -> Option<fgdb_gql::GqlTimeZones> {
        self.symbols.time_zones()
    }

    fn reverse_catalog(&self) -> Option<fgdb_gql::ReverseSymbolCatalog> {
        self.symbols.reverse_catalog()
    }

    fn reverse_label(&self, id: fgdb_delta_types::LabelId) -> Option<String> {
        self.symbols.reverse_label(id)
    }

    fn reverse_relation(&self, id: fgdb_delta_types::RelationId) -> Option<String> {
        self.symbols.reverse_relation(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::tests::served_with_config;
    use asupersync::lab::run_async_under_lab;
    use fgdb_protocol::body::{Prepare, PrepareMode, PreparedExecutionMode};
    use fgdb_types::CommitSeq;

    fn accepted<T>(result: Result<T, Refusal>) -> T {
        result.unwrap_or_else(|error| panic!("{}: {}", error.code.name(), error.message))
    }

    fn parameters(rows: usize, payload_bytes: usize) -> Vec<(String, WireValue)> {
        vec![
            (
                "payload".into(),
                WireValue::Bytes(vec![0x61; payload_bytes]),
            ),
            (
                "rows".into(),
                WireValue::List((0..rows).map(|row| WireValue::Int(row as i64)).collect()),
            ),
        ]
    }

    #[test]
    fn prepared_source_transcripts_and_live_work_are_cumulative_before_graph_access() {
        let ((), report) = run_async_under_lab(0xa102_0101, |root| async move {
            let (server, token, _) =
                served_with_config(&root, "prepared-unwind-transcripts", |config| {
                    config.max_statements = 1_000;
                    config
                        .symbols
                        .bind(GraphSymbolKind::Property, "name", 1)
                        .unwrap();
                    config
                        .symbols
                        .bind(GraphSymbolKind::Property, "age", 2)
                        .unwrap();
                })
                .await;
            let db = &server.databases["test"];
            let prepared = accepted(
                prepare_statement(
                    &root,
                    db,
                    &token,
                    &Prepare {
                        mode: PrepareMode::Write,
                        statement: "UNWIND $rows AS row MERGE (n {age:row}) SET n.name=$payload"
                            .into(),
                        parameters: parameters(0, 1),
                    },
                )
                .await,
            );
            // The original wire values fit comfortably; the repeated native
            // scalar transcripts alone exceed their fixed four-MiB ceiling.
            let error = run_prepared(
                &root,
                db,
                &token,
                &prepared,
                PreparedExecutionMode::Write,
                &parameters(900, 5_000),
            )
            .await
            .err()
            .expect("one source must retain the expanded transcript ceiling");
            assert_eq!(error.code, ErrorCode::Budget);
            assert!(
                error.message.contains("expanded argument transcripts"),
                "{}",
                error.message
            );
            let error = run_prepared_batch(
                &root,
                db,
                &token,
                &prepared,
                &[parameters(500, 5_000), parameters(500, 5_000)],
            )
            .await
            .err()
            .expect("individually bounded transcripts share one batch ceiling");
            assert_eq!(error.code, ErrorCode::Budget);
            assert!(
                error.message.contains("argument set 1"),
                "{}",
                error.message
            );
            assert!(
                error.message.contains("expanded argument transcripts"),
                "{}",
                error.message
            );

            let limited = token
                .attenuate(fgdb_warden::Restriction::MaxWork(4_096))
                .unwrap();
            let error = run_prepared(
                &root,
                db,
                &limited,
                &prepared,
                PreparedExecutionMode::Write,
                &parameters(50, 500),
            )
            .await
            .err()
            .expect("source expansion spends the same live signed work allowance");
            assert_eq!(error.code, ErrorCode::Budget);
            assert_eq!(error.message, "Warden execution budget exceeded");
            {
                let database = db.db.read(&root).await.unwrap();
                assert_eq!(database.frontier().unwrap(), CommitSeq(0));
                assert!(database.vertices().unwrap().is_empty());
            }
            let answer = accepted(
                run_prepared(
                    &root,
                    db,
                    &token,
                    &prepared,
                    PreparedExecutionMode::Write,
                    &parameters(2, 2),
                )
                .await,
            );
            assert_eq!(
                answer.outcome,
                Outcome::WriteCommitted {
                    seq: 1,
                    statements: 1
                }
            );
            assert!(answer.rows.is_empty());
            assert_eq!(
                db.db.read(&root).await.unwrap().vertices().unwrap().len(),
                2
            );
            server.join_database_workers(&root).await;
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }
}
