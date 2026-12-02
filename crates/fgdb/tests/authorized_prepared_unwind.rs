//! Reusable bounded UNWIND vertex and relationship MERGE through the capability session.
//! Preparation retains a definition, while every new argument set must pass
//! complete source admission before any graph access or identity allocation.

use asupersync::lab::run_async_under_lab;
use asupersync::security::key::AuthKey;
use fgdb::{Database, DatabaseKeys, IdentityPermutation, MemVfs, WriteTxnError};
use fgdb_delta_types::{ElementId, LabelId, PropertyKeyId, RelationId, SchemaEpoch};
use fgdb_gql::algebra::GraphValue;
use fgdb_gql::insertion::GraphInsertRequest;
use fgdb_gql::unwind_write::{GraphUnwindRowError, GraphUnwindWriteError};
use fgdb_gql::{
    GqlParameterType, GqlParameters, GqlQueryPolicy, GraphSymbol, GraphSymbolKind,
    GraphWriteProgramPolicy, GraphWriteScriptBatchError, GraphWriteScriptExecutionError,
};
use fgdb_types::context::SimulationCheckpointProbe;
use fgdb_types::{
    CanonicalScalar, CommitSeq, DatabaseSecurityNamespaceId, EmbeddedTxnCompletion,
    PurposeContexts, QueryCx, VId,
};
use fgdb_warden::{Authority, Error, Grant, LimitDimension, QueryLimits, Rights, Scope};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

type Fault = GraphWriteScriptExecutionError<WriteTxnError, WriteTxnError, WriteTxnError>;
const R: RelationId = RelationId(1);
const L: LabelId = LabelId(1);
const P: PropertyKeyId = PropertyKeyId(1);
const Q: PropertyKeyId = PropertyKeyId(2);
const SECRET: PropertyKeyId = PropertyKeyId(3);
const NS: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([0xd2; 32]);
const NOW: u64 = 100;
const BRANCH: &str = "host-branch";
const COUNTER: &str = "UNWIND $rows AS row MERGE (n:Visible {p:row.p}) \
    ON CREATE SET n.q=0 SET n.q=n.q+row.q";

fn keys() -> DatabaseKeys {
    DatabaseKeys::new([0xd1; 32], NS, [0xd3; 32])
}

fn engine_vertex(counter: u64) -> VId {
    VId(u128::from(
        IdentityPermutation::vertices(&keys())
            .permute(counter)
            .unwrap(),
    ))
}

fn authority() -> Authority {
    Authority::new(AuthKey::from_seed(10221), NS, "graph", SchemaEpoch(1), 1).unwrap()
}

fn grant() -> Grant {
    Grant {
        branch: BRANCH.into(),
        labels: Scope::only([L]),
        relations: Scope::only([R]),
        properties: Scope::only([P, Q]),
        rights: Rights::ReadWrite,
        limits: QueryLimits {
            max_nodes: 100_000,
            max_work: 10_000_000,
            max_rows: 1_000,
        },
        expires_at_ms: 10_000,
    }
}

fn policy() -> GraphWriteProgramPolicy {
    GraphWriteProgramPolicy::new(
        GqlQueryPolicy::new(100_000, 100_000, 10_000_000, 1_000_000),
        1_000,
        1_000,
        1_000,
    )
}

fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Label, "Visible") => Some(GraphSymbol::Label(L)),
        (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(R)),
        (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(P)),
        (GraphSymbolKind::Property, "q") => Some(GraphSymbol::Property(Q)),
        (GraphSymbolKind::Property, "secret") => Some(GraphSymbol::Property(SECRET)),
        _ => None,
    }
}

fn row(p: i64, q: CanonicalScalar) -> GraphValue {
    GraphValue::map(vec![
        ("p".into(), GraphValue::Scalar(CanonicalScalar::Int(p))),
        ("q".into(), GraphValue::Scalar(q)),
    ])
    .unwrap()
}

fn rows(values: &[(i64, i64)]) -> GqlParameters {
    GqlParameters::new()
        .with_list(
            "rows",
            values
                .iter()
                .map(|&(p, q)| row(p, CanonicalScalar::Int(q)))
                .collect(),
        )
        .unwrap()
}

fn null_rows() -> GqlParameters {
    GqlParameters::new()
        .with_scalar("rows", CanonicalScalar::Null)
        .unwrap()
}

fn cause<'a, T: core::error::Error + 'static>(
    error: &'a (dyn core::error::Error + 'static),
) -> Option<&'a T> {
    let mut source = Some(error);
    while let Some(error) = source {
        if let Some(error) = error.downcast_ref::<T>() {
            return Some(error);
        }
        source = error.source();
    }
    None
}

fn authorization(error: &Fault) -> Option<Error> {
    match cause::<WriteTxnError>(error) {
        Some(WriteTxnError::Authorization(error)) => Some(*error),
        _ => None,
    }
}

fn assert_row_limit(error: &Fault, limit: usize, observed: usize) {
    let unwind = matches!(
        cause::<GraphUnwindWriteError>(error),
        Some(GraphUnwindWriteError::TooManyRows { limit: actual, observed: count })
            if *actual == limit && *count == observed
    );
    let batch = matches!(
        cause::<GraphWriteScriptBatchError>(error),
        Some(GraphWriteScriptBatchError::TooManyStatements { limit: actual, observed: count })
            if *actual == limit && *count == observed as u128
    );
    assert!(unwind || batch, "wrong native row refusal: {error:?}");
}

fn assert_pristine(db: &mut Database<MemVfs>, query: &QueryCx, before: CommitSeq) {
    assert_eq!(db.frontier().unwrap(), before);
    assert!(db.vertices().unwrap().is_empty());
    assert!(db.edges().unwrap().is_empty());
    assert_eq!(
        db.allocate_identity(query, GraphInsertRequest::Vertex { row: 0, vertex: 0 })
            .unwrap(),
        ElementId::Vertex(engine_vertex(1)),
        "source admission must finish before any engine identity is allocated"
    );
}

fn lab<F>(seed: u64, body: impl FnOnce(PurposeContexts) -> F + Send + 'static)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let ((), report) = run_async_under_lab(seed, |root| async move {
        body(PurposeContexts::narrow_runtime_root(&root)).await
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn empty_and_null_templates_rebind_sequential_merges_without_catalog_reentry() {
    lab(0xad01, |contexts| async move {
        let (commit, query, txn) = (contexts.commit(), contexts.query(), contexts.txn());
        let issuer = authority();
        let token = issuer.issue_at(&grant(), NOW).unwrap();
        for sample in [rows(&[]), null_rows()] {
            let vfs = MemVfs::new().unwrap();
            let path = vfs.database_dir();
            let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
                .await
                .unwrap();
            let before = db.frontier().unwrap();
            let pinned = db.read_session().unwrap();
            let catalog_open = AtomicBool::new(true);
            let calls = AtomicUsize::new(0);
            let mut session = db
                .authorized_write_session(
                    &txn,
                    &commit,
                    &issuer,
                    &token,
                    BRANCH,
                    |kind, name: &str| {
                        assert!(catalog_open.load(Ordering::Relaxed));
                        calls.fetch_add(1, Ordering::Relaxed);
                        symbols(kind, name)
                    },
                    R,
                    policy(),
                    3,
                    || NOW,
                )
                .unwrap();
            let prepared = session.prepare(&query, COUNTER, &sample).unwrap();
            assert_eq!(prepared.parameter_schema().len(), 1);
            assert_eq!(prepared.parameter_schema()[0].name, "rows");
            assert_eq!(
                prepared.parameter_schema()[0].parameter_type,
                GqlParameterType::List
            );
            let resolved = calls.load(Ordering::Relaxed);
            assert!(
                resolved > 0,
                "empty input must still compile its complete body"
            );
            catalog_open.store(false, Ordering::Relaxed);
            for empty in [rows(&[]), null_rows()] {
                let (stats, completion) = session
                    .execute_stats(&query, &prepared, &empty)
                    .await
                    .unwrap();
                assert_eq!(stats.created_vertices, 0);
                assert_eq!(stats.mutation_effects, 0);
                assert_eq!(
                    completion,
                    EmbeddedTxnCompletion::ReadClosed {
                        snapshot_seq: before,
                        validated_through: before,
                    }
                );
            }
            let arguments = rows(&[(1, 2), (2, 4), (1, 3)]);
            let original = arguments.canonical_bytes();
            let (receipt, completion) = session
                .execute(&query, &prepared, &arguments)
                .await
                .unwrap();
            assert_eq!(receipt.stats().created_vertices, 2);
            assert_eq!(receipt.stats().mutation_effects, 5);
            assert!(
                receipt.steps().is_empty(),
                "native row identities stay private"
            );
            assert_eq!(
                completion,
                EmbeddedTxnCompletion::WriteCommitted {
                    commit_seq: CommitSeq(before.0 + 1),
                }
            );
            session
                .execute_stats(&query, &prepared, &rows(&[(1, 7)]))
                .await
                .unwrap();
            assert_eq!(arguments.canonical_bytes(), original);
            assert_eq!(calls.load(Ordering::Relaxed), resolved);
            assert!(!session.is_closed());
            drop(session);
            assert!(pinned.vertices().unwrap().is_empty());
            assert_eq!(db.frontier().unwrap(), CommitSeq(before.0 + 2));
            for (counter, p, q) in [(1, 1, 12), (2, 2, 4)] {
                assert_eq!(
                    db.vertex(engine_vertex(counter)).unwrap().unwrap().props,
                    vec![
                        (P, CanonicalScalar::Int(p).into()),
                        (Q, CanonicalScalar::Int(q).into()),
                    ]
                );
            }
            let expected = db.vertices().unwrap();
            db.compact(&commit).await.unwrap();
            drop(db);
            let reopened = Database::open_with_vfs(&commit, vfs, &path, keys())
                .await
                .unwrap();
            assert_eq!(reopened.vertices().unwrap(), expected);
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn null_document_and_independent_list_sources_retain_structural_types() {
    lab(0xad02, |contexts| async move {
        let (commit, query, txn) = (contexts.commit(), contexts.query(), contexts.txn());
        let issuer = authority();
        let token = issuer.issue_at(&grant(), NOW).unwrap();
        for document in [false, true] {
            let text = if document {
                "UNWIND $payload.records AS row MERGE (n:Visible {p:row.p}) SET n.q=row.q"
            } else {
                "UNWIND $rows AS row UNWIND $steps AS step \
                 MERGE (n:Visible {p:row.p}) ON CREATE SET n.q=0 SET n.q=n.q+step"
            };
            let (sample, arguments) = if document {
                (
                    GqlParameters::new()
                        .with_scalar("payload", CanonicalScalar::Null)
                        .unwrap(),
                    GqlParameters::new()
                        .with_map(
                            "payload",
                            vec![(
                                "records".into(),
                                GraphValue::List(vec![row(7, CanonicalScalar::Int(9))].into()),
                            )],
                        )
                        .unwrap(),
                )
            } else {
                (
                    rows(&[])
                        .with_scalar("steps", CanonicalScalar::Null)
                        .unwrap(),
                    rows(&[(7, 0)])
                        .with_list(
                            "steps",
                            vec![
                                GraphValue::Scalar(CanonicalScalar::Int(4)),
                                GraphValue::Scalar(CanonicalScalar::Int(5)),
                            ],
                        )
                        .unwrap(),
                )
            };
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut session = db
                .authorized_write_session(
                    &txn,
                    &commit,
                    &issuer,
                    &token,
                    BRANCH,
                    symbols,
                    R,
                    policy(),
                    2,
                    || NOW,
                )
                .unwrap();
            let prepared = session.prepare(&query, text, &sample).unwrap();
            let source = prepared
                .parameter_schema()
                .iter()
                .find(|spec| spec.name == if document { "payload" } else { "steps" })
                .unwrap();
            assert_eq!(
                source.parameter_type,
                if document {
                    GqlParameterType::Map
                } else {
                    GqlParameterType::List
                }
            );
            session
                .execute_stats(&query, &prepared, &sample)
                .await
                .unwrap();
            session
                .execute_stats(&query, &prepared, &arguments)
                .await
                .unwrap();
            drop(session);
            assert_eq!(db.vertices().unwrap().len(), 1);
            assert_eq!(
                db.vertex(engine_vertex(1)).unwrap().unwrap().props,
                vec![
                    (P, CanonicalScalar::Int(7).into()),
                    (Q, CanonicalScalar::Int(9).into()),
                ]
            );
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn every_prepared_and_text_batch_binding_keeps_the_expanded_statement_ceiling() {
    lab(0xad03, |contexts| async move {
        let (commit, query, txn) = (contexts.commit(), contexts.query(), contexts.txn());
        let issuer = authority();
        let token = issuer.issue_at(&grant(), NOW).unwrap();
        for mode in 0..5 {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let before = db.frontier().unwrap();
            let limit = if mode < 2 { 1 } else { 3 };
            let mut session = db
                .authorized_write_session(
                    &txn,
                    &commit,
                    &issuer,
                    &token,
                    BRANCH,
                    symbols,
                    R,
                    policy(),
                    limit,
                    || NOW,
                )
                .unwrap();
            let arguments = [rows(&[(1, 1), (2, 2)]), rows(&[(3, 3), (4, 4)])];
            let error = if mode == 0 {
                session.prepare(&query, COUNTER, &arguments[0]).unwrap_err()
            } else {
                let prepared = session.prepare(&query, COUNTER, &rows(&[])).unwrap();
                match mode {
                    1 => session
                        .execute_stats(&query, &prepared, &arguments[0])
                        .await
                        .unwrap_err(),
                    2 => session
                        .execute_batch_stats(&query, &prepared, &arguments)
                        .await
                        .unwrap_err(),
                    3 => session
                        .bind_batch(&query, &prepared, &arguments)
                        .unwrap_err(),
                    _ => session
                        .query_batch_stats(&query, COUNTER, &arguments)
                        .await
                        .unwrap_err(),
                }
            };
            assert_row_limit(&error, limit, if mode < 2 { 2 } else { 4 });
            assert!(session.is_closed());
            drop(session);
            assert_pristine(&mut db, &query, before);
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn empty_final_products_cannot_hide_oversized_prefixes_or_invalid_independent_sources() {
    lab(0xad04, |contexts| async move {
        let (commit, query, txn) = (contexts.commit(), contexts.query(), contexts.txn());
        let issuer = authority();
        let token = issuer.issue_at(&grant(), NOW).unwrap();
        for independent in [false, true] {
            let text = if independent {
                "UNWIND $rows AS row UNWIND $extra AS item MERGE (n:Visible {p:row.p})"
            } else {
                "UNWIND $roots AS root UNWIND root.items AS item \
                 UNWIND item.children AS row MERGE (n:Visible {p:row.p})"
            };
            let (sample, arguments) = if independent {
                (
                    rows(&[]).with_list("extra", Vec::new()).unwrap(),
                    rows(&[]).with_int64("extra", 7).unwrap(),
                )
            } else {
                let item = GraphValue::map(vec![(
                    "children".into(),
                    GraphValue::List(Vec::new().into()),
                )])
                .unwrap();
                let root = GraphValue::map(vec![(
                    "items".into(),
                    GraphValue::List(vec![item.clone(), item].into()),
                )])
                .unwrap();
                (
                    GqlParameters::new().with_list("roots", Vec::new()).unwrap(),
                    GqlParameters::new()
                        .with_list("roots", vec![root.clone(), root])
                        .unwrap(),
                )
            };
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let before = db.frontier().unwrap();
            let mut session = db
                .authorized_write_session(
                    &txn,
                    &commit,
                    &issuer,
                    &token,
                    BRANCH,
                    symbols,
                    R,
                    policy(),
                    3,
                    || NOW,
                )
                .unwrap();
            let prepared = session.prepare(&query, text, &sample).unwrap();
            let error = session
                .execute_stats(&query, &prepared, &arguments)
                .await
                .unwrap_err();
            if independent {
                assert!(
                    matches!(
                        cause::<GraphUnwindWriteError>(&error),
                        Some(GraphUnwindWriteError::Expansion {
                            clause: 1,
                            kind: GraphUnwindRowError::ExpectedListField,
                            ..
                        })
                    ),
                    "an empty root must not conceal an invalid independent source: {error:?}"
                );
            } else {
                assert_row_limit(&error, 3, 4);
            }
            assert!(session.is_closed());
            drop(session);
            assert_pristine(&mut db, &query, before);
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn a_bad_final_argument_set_keeps_native_field_coordinates_and_no_allocated_prefix() {
    lab(0xad05, |contexts| async move {
        let (commit, query, txn) = (contexts.commit(), contexts.query(), contexts.txn());
        let issuer = authority();
        let token = issuer.issue_at(&grant(), NOW).unwrap();
        let text = format!("/* café 雪 */ {COUNTER}");
        let offset = text.find("row.q").unwrap();
        let bad = GqlParameters::new()
            .with_list(
                "rows",
                vec![
                    row(2, CanonicalScalar::Int(4)),
                    row(3, CanonicalScalar::Bool(true)),
                ],
            )
            .unwrap();
        let arguments = [rows(&[(1, 1)]), bad];
        let original: Vec<_> = arguments
            .iter()
            .map(GqlParameters::canonical_bytes)
            .collect();
        for mode in 0..4 {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let before = db.frontier().unwrap();
            let mut session = db
                .authorized_write_session(
                    &txn,
                    &commit,
                    &issuer,
                    &token,
                    BRANCH,
                    symbols,
                    R,
                    policy(),
                    4,
                    || NOW,
                )
                .unwrap();
            let prepared = session.prepare(&query, &text, &rows(&[])).unwrap();
            let error = match mode {
                0 => session
                    .execute_stats(&query, &prepared, &arguments[1])
                    .await
                    .unwrap_err(),
                1 => session
                    .execute_batch_stats(&query, &prepared, &arguments)
                    .await
                    .unwrap_err(),
                2 => session
                    .bind_batch(&query, &prepared, &arguments)
                    .unwrap_err(),
                _ => session
                    .query_batch_stats(&query, &text, &arguments)
                    .await
                    .unwrap_err(),
            };
            assert!(
                matches!(
                    cause::<GraphUnwindWriteError>(&error),
                    Some(GraphUnwindWriteError::Row {
                        row: 1,
                        offset: actual,
                        kind: GraphUnwindRowError::IncompatibleFieldTypes,
                    }) if *actual == offset
                ),
                "mode {mode} lost the original row/UTF-8 byte coordinate: {error:?}"
            );
            assert!(session.is_closed());
            drop(session);
            assert_pristine(&mut db, &query, before);
            assert_eq!(txn.outstanding_obligations(), 0);
        }
        assert_eq!(
            arguments
                .iter()
                .map(GqlParameters::canonical_bytes)
                .collect::<Vec<_>>(),
            original
        );
    });
}

#[test]
fn zero_rows_still_require_read_write_authority_and_complete_definition_admission() {
    lab(0xad06, |contexts| async move {
        let (commit, query, txn) = (contexts.commit(), contexts.query(), contexts.txn());
        let issuer = authority();
        for mode in 0..5 {
            let mut scope = grant();
            if mode == 0 {
                scope.rights = Rights::Write;
            }
            let token = issuer.issue_at(&scope, NOW).unwrap();
            let text = match mode {
                1 => "UNWIND $rows AS row MERGE (n:Visible {secret:row.p})",
                2 => "UNWIND $rows AS row MERGE (n:Missing {p:row.p})",
                3 => "UNWIND $rows AS row MERGE (n:Visible {p:row.p}) SET n.q=missing",
                _ => COUNTER,
            };
            let calls = AtomicUsize::new(0);
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let before = db.frontier().unwrap();
            let mut session = db
                .authorized_write_session(
                    &txn,
                    &commit,
                    &issuer,
                    &token,
                    BRANCH,
                    |kind, name: &str| {
                        calls.fetch_add(1, Ordering::Relaxed);
                        symbols(kind, name)
                    },
                    R,
                    policy(),
                    if mode == 4 { 0 } else { 4 },
                    || NOW,
                )
                .unwrap();
            let error = session.prepare(&query, text, &rows(&[])).unwrap_err();
            match mode {
                0 => {
                    assert_eq!(authorization(&error), Some(Error::PermissionDenied));
                    assert_eq!(calls.load(Ordering::Relaxed), 0);
                }
                1 => assert_eq!(authorization(&error), Some(Error::ScopeDenied)),
                4 => assert_row_limit(&error, 0, 1),
                _ => assert!(authorization(&error).is_none(), "{error:?}"),
            }
            assert!(session.is_closed());
            drop(session);
            assert_pristine(&mut db, &query, before);
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn bound_and_prepared_batches_keep_one_overlay_and_allow_stats_with_zero_result_rows() {
    lab(0xad07, |contexts| async move {
        let (commit, query, txn) = (contexts.commit(), contexts.query(), contexts.txn());
        let issuer = authority();
        let mut scope = grant();
        scope.limits.max_rows = 0;
        let token = issuer.issue_at(&scope, NOW).unwrap();
        for mode in 0..3 {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let before = db.frontier().unwrap();
            let catalog_open = AtomicBool::new(true);
            let mut session = db
                .authorized_write_session(
                    &txn,
                    &commit,
                    &issuer,
                    &token,
                    BRANCH,
                    |kind, name: &str| {
                        assert!(catalog_open.load(Ordering::Relaxed));
                        symbols(kind, name)
                    },
                    R,
                    policy(),
                    3,
                    || NOW,
                )
                .unwrap();
            let mut arguments = [rows(&[(1, 2)]), rows(&[(1, 3), (2, 7)])];
            let (stats, completion) = if mode == 0 {
                session
                    .query_batch_stats(&query, COUNTER, &arguments)
                    .await
                    .unwrap()
            } else {
                let prepared = session.prepare(&query, COUNTER, &rows(&[])).unwrap();
                catalog_open.store(false, Ordering::Relaxed);
                if mode == 1 {
                    session
                        .execute_batch_stats(&query, &prepared, &arguments)
                        .await
                        .unwrap()
                } else {
                    let bound = session.bind_batch(&query, &prepared, &arguments).unwrap();
                    assert_eq!(bound.argument_sets(), 2);
                    let location = bound.location(1).unwrap();
                    assert_eq!(location.argument_set, 1);
                    assert_eq!(location.statement, 0);
                    assert_eq!(location.span, 0..COUNTER.len());
                    assert!(bound.location(2).is_none());
                    // Retaining a bound batch owns its validated input values.
                    arguments[0] = rows(&[(99, 99)]);
                    let (receipt, completion) =
                        session.execute_bound_batch(&query, &bound).await.unwrap();
                    assert!(receipt.steps().is_empty());
                    assert!(bound.record_receipts(&receipt, 0).is_none());
                    let (_, again) = session
                        .execute_bound_batch_stats(&query, &bound)
                        .await
                        .unwrap();
                    assert_eq!(
                        again,
                        EmbeddedTxnCompletion::WriteCommitted {
                            commit_seq: CommitSeq(before.0 + 2)
                        }
                    );
                    (receipt.stats(), completion)
                }
            };
            assert_eq!(stats.created_vertices, 2);
            assert_eq!(stats.mutation_effects, 5);
            assert_eq!(stats.selection.result_rows, 0);
            assert_eq!(
                completion,
                EmbeddedTxnCompletion::WriteCommitted {
                    commit_seq: CommitSeq(before.0 + 1)
                }
            );
            assert!(!session.is_closed());
            drop(session);
            let repetitions = if mode == 2 { 2 } else { 1 };
            assert_eq!(db.frontier().unwrap(), CommitSeq(before.0 + repetitions));
            assert_eq!(db.vertices().unwrap().len(), 2);
            for (counter, p, q) in [(1, 1, 5), (2, 2, 7)] {
                assert_eq!(
                    db.vertex(engine_vertex(counter)).unwrap().unwrap().props,
                    vec![
                        (P, CanonicalScalar::Int(p).into()),
                        (Q, CanonicalScalar::Int(q * repetitions as i64).into()),
                    ]
                );
            }
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn full_source_binding_spends_live_work_and_observes_cancellation_and_expiry() {
    lab(0xad08, |contexts| async move {
        let (commit, query, txn) = (contexts.commit(), contexts.query(), contexts.txn());
        let issuer = authority();
        let arguments = [rows(&(0..256).map(|p| (p, 1)).collect::<Vec<_>>())];
        for mode in 0..3 {
            let mut scope = grant();
            if mode == 0 {
                // Original input fits. Complete row/field admission cannot
                // finish within the remaining allowance, even without a graph.
                scope.limits.max_work = arguments[0].canonical_byte_len() as u64 + 32;
            }
            let token = issuer.issue_at(&scope, NOW).unwrap();
            let armed = AtomicBool::new(false);
            let ticks = AtomicUsize::new(0);
            let probe = Arc::new(SimulationCheckpointProbe::new((mode == 1).then_some(100)));
            let interrupted = query.with_checkpoint_probe(Arc::clone(&probe));
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let before = db.frontier().unwrap();
            let mut session = db
                .authorized_write_session(
                    &txn,
                    &commit,
                    &issuer,
                    &token,
                    BRANCH,
                    symbols,
                    R,
                    policy(),
                    256,
                    || {
                        if mode == 2
                            && armed.load(Ordering::Relaxed)
                            && ticks.fetch_add(1, Ordering::Relaxed) >= 32
                        {
                            scope.expires_at_ms
                        } else {
                            NOW
                        }
                    },
                )
                .unwrap();
            let prepared = session.prepare(&query, COUNTER, &rows(&[])).unwrap();
            armed.store(true, Ordering::Relaxed);
            let error = session
                .bind_batch(&interrupted, &prepared, &arguments)
                .unwrap_err();
            match mode {
                0 => assert_eq!(
                    authorization(&error),
                    Some(Error::LimitExceeded(LimitDimension::Work))
                ),
                1 => {
                    assert!(matches!(
                        cause::<WriteTxnError>(&error),
                        Some(WriteTxnError::Interrupted(_))
                    ));
                    assert_eq!(
                        probe.calls(),
                        100,
                        "the original interruption must be preserved"
                    );
                }
                _ => assert_eq!(authorization(&error), Some(Error::Expired)),
            }
            assert!(
                cause::<GraphUnwindWriteError>(&error).is_none(),
                "control failure became a row diagnostic"
            );
            assert!(session.is_closed());
            drop(session);
            assert_pristine(&mut db, &query, before);
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

const RELATIONSHIP_COUNTER: &str = "UNWIND $rows AS row MATCH (a:Visible {p:row.p}), (b:Visible {p:row.q}) \
     MERGE (a)-[r:R]->(b) ON CREATE SET r.p=0, r.q=1 ON MATCH SET r.q=2 \
     SET r.p=100*r.p+row.weight";

fn relationship_rows(weights: &[i64]) -> GqlParameters {
    GqlParameters::new()
        .with_list(
            "rows",
            weights
                .iter()
                .map(|&weight| {
                    GraphValue::map(vec![
                        ("p".into(), GraphValue::Scalar(CanonicalScalar::Int(1))),
                        ("q".into(), GraphValue::Scalar(CanonicalScalar::Int(2))),
                        (
                            "weight".into(),
                            GraphValue::Scalar(CanonicalScalar::Int(weight)),
                        ),
                    ])
                    .unwrap()
                })
                .collect(),
        )
        .unwrap()
}

#[test]
fn prepared_relationship_occurrences_match_direct_writes_and_parallel_edge_actions() {
    lab(0xad0a, |contexts| async move {
        let (commit, query, txn) = (contexts.commit(), contexts.query(), contexts.txn());
        let issuer = authority();
        let token = issuer.issue_at(&grant(), NOW).unwrap();
        for parallel in [false, true] {
            let mut baseline = None;
            for mode in 0..3 {
                let mut db = Database::open_memory(&commit, keys()).await.unwrap();
                {
                    let mut seed = db
                        .authorized_write_session(
                            &txn,
                            &commit,
                            &issuer,
                            &token,
                            BRANCH,
                            symbols,
                            R,
                            policy(),
                            8,
                            || NOW,
                        )
                        .unwrap();
                    seed.query_stats(&query, COUNTER, &rows(&[(1, 0), (2, 0)]))
                        .await
                        .unwrap();
                    if parallel {
                        seed.query_stats(
                            &query,
                            "MATCH (a:Visible {p:1}), (b:Visible {p:2}) \
                             CREATE (a)-[:R {p:7}]->(b), (a)-[:R {p:7}]->(b)",
                            &GqlParameters::new(),
                        )
                        .await
                        .unwrap();
                    }
                }
                let before = db.frontier().unwrap();
                let pinned = db.read_session().unwrap();
                let catalog_open = AtomicBool::new(true);
                let mut session = db
                    .authorized_write_session(
                        &txn,
                        &commit,
                        &issuer,
                        &token,
                        BRANCH,
                        |kind, name: &str| {
                            assert!(catalog_open.load(Ordering::Relaxed));
                            symbols(kind, name)
                        },
                        R,
                        policy(),
                        3,
                        || NOW,
                    )
                    .unwrap();
                let prepared = if mode == 0 {
                    None
                } else {
                    let sample = if mode == 1 {
                        relationship_rows(&[])
                    } else {
                        null_rows()
                    };
                    Some(
                        session
                            .prepare(&query, RELATIONSHIP_COUNTER, &sample)
                            .unwrap(),
                    )
                };
                if let Some(prepared) = &prepared {
                    catalog_open.store(false, Ordering::Relaxed);
                    for empty in [relationship_rows(&[]), null_rows()] {
                        let (stats, completion) = session
                            .execute_stats(&query, prepared, &empty)
                            .await
                            .unwrap();
                        assert_eq!(stats.created_edges, 0);
                        assert_eq!(stats.mutation_effects, 0);
                        assert_eq!(
                            completion,
                            EmbeddedTxnCompletion::ReadClosed {
                                snapshot_seq: before,
                                validated_through: before,
                            }
                        );
                    }
                }
                let arguments = relationship_rows(&[30, 10, 20]);
                let original = arguments.canonical_bytes();
                let (stats, completion) = match &prepared {
                    Some(prepared) => session.execute_stats(&query, prepared, &arguments).await,
                    None => {
                        session
                            .query_stats(&query, RELATIONSHIP_COUNTER, &arguments)
                            .await
                    }
                }
                .unwrap();
                assert_eq!(stats.created_vertices, 0);
                assert_eq!(stats.created_edges, if parallel { 0 } else { 1 });
                assert_eq!(
                    completion,
                    EmbeddedTxnCompletion::WriteCommitted {
                        commit_seq: CommitSeq(before.0 + 1),
                    }
                );
                let later = relationship_rows(&[9]);
                match &prepared {
                    Some(prepared) => session.execute_stats(&query, prepared, &later).await,
                    None => {
                        session
                            .query_stats(&query, RELATIONSHIP_COUNTER, &later)
                            .await
                    }
                }
                .unwrap();
                assert_eq!(arguments.canonical_bytes(), original);
                drop(session);
                let expected = if parallel { 730_102_009 } else { 30_102_009 };
                let edges = db.edges().unwrap();
                assert_eq!(edges.len(), if parallel { 2 } else { 1 });
                for edge in &edges {
                    assert_eq!(
                        edge.props,
                        vec![
                            (P, CanonicalScalar::Int(expected).into()),
                            (Q, CanonicalScalar::Int(2).into()),
                        ],
                        "each occurrence keeps source order and sees the previous edge action"
                    );
                }
                assert_eq!(pinned.edges().unwrap().len(), if parallel { 2 } else { 0 });
                if parallel {
                    assert!(
                        pinned.edges().unwrap().iter().all(|edge| {
                            edge.props == vec![(P, CanonicalScalar::Int(7).into())]
                        })
                    );
                }
                let observed = (db.vertices().unwrap(), edges, stats.mutation_effects);
                if let Some(baseline) = &baseline {
                    assert_eq!(&observed, baseline, "mode {mode}, parallel {parallel}");
                } else {
                    baseline = Some(observed);
                }
                assert_eq!(txn.outstanding_obligations(), 0);
            }
        }
    });
}

#[test]
fn plain_prepared_relationship_merges_preserve_mixed_pair_identity_order() {
    lab(0xad0c, |contexts| async move {
        let (commit, query, txn) = (contexts.commit(), contexts.query(), contexts.txn());
        let issuer = authority();
        let token = issuer.issue_at(&grant(), NOW).unwrap();
        for directed in [true, false] {
            let mut baseline = None;
            for prepared in [false, true] {
                let mut db = Database::open_memory(&commit, keys()).await.unwrap();
                let text = format!(
                    "UNWIND $rows AS row MATCH (a:Visible {{p:row.p}}), \
                     (b:Visible {{p:row.q}}) MERGE (a)-[r:R]{}(b)",
                    if directed { "->" } else { "-" }
                );
                {
                    let mut session = db
                        .authorized_write_session(
                            &txn,
                            &commit,
                            &issuer,
                            &token,
                            BRANCH,
                            symbols,
                            R,
                            policy(),
                            4,
                            || NOW,
                        )
                        .unwrap();
                    session
                        .query_stats(&query, COUNTER, &rows(&[(1, 0), (2, 0)]))
                        .await
                        .unwrap();
                    // This deliberately mixes distinct pairs with duplicates;
                    // the direct scalar writer must keep occurrence order.
                    let input = rows(&[(2, 1), (1, 2), (2, 1), (1, 1)]);
                    let (stats, _) = if prepared {
                        let handle = session.prepare(&query, &text, &null_rows()).unwrap();
                        session
                            .execute_stats(&query, &handle, &input)
                            .await
                            .unwrap()
                    } else {
                        session.query_stats(&query, &text, &input).await.unwrap()
                    };
                    assert_eq!(stats.created_edges, if directed { 3 } else { 2 });
                    assert_eq!(stats.mutation_effects, 0);
                }
                let first = fgdb_types::EId(u128::from(
                    IdentityPermutation::edges(&keys()).permute(1).unwrap(),
                ));
                let edge = db.edge(first).unwrap().unwrap();
                assert_eq!(
                    (edge.entry.src, edge.entry.dst),
                    (engine_vertex(2), engine_vertex(1))
                );
                let observed = db.edges().unwrap();
                if let Some(baseline) = &baseline {
                    assert_eq!(
                        &observed, baseline,
                        "native normalization must retain exact identities and orientations"
                    );
                } else {
                    baseline = Some(observed);
                }
                assert_eq!(txn.outstanding_obligations(), 0);
            }
        }
    });
}

#[test]
fn prepared_relationships_reject_late_input_and_cumulative_rows_before_identity_allocation() {
    lab(0xad0b, |contexts| async move {
        let (commit, query, txn) = (contexts.commit(), contexts.query(), contexts.txn());
        let issuer = authority();
        let token = issuer.issue_at(&grant(), NOW).unwrap();
        for malformed in [false, true] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            {
                let mut seed = db
                    .authorized_write_session(
                        &txn,
                        &commit,
                        &issuer,
                        &token,
                        BRANCH,
                        symbols,
                        R,
                        policy(),
                        3,
                        || NOW,
                    )
                    .unwrap();
                seed.query_stats(&query, COUNTER, &rows(&[(1, 0), (2, 0)]))
                    .await
                    .unwrap();
            }
            let before = db.frontier().unwrap();
            let vertices = db.vertices().unwrap();
            let mut session = db
                .authorized_write_session(
                    &txn,
                    &commit,
                    &issuer,
                    &token,
                    BRANCH,
                    symbols,
                    R,
                    policy(),
                    3,
                    || NOW,
                )
                .unwrap();
            let prepared = session
                .prepare(&query, RELATIONSHIP_COUNTER, &relationship_rows(&[]))
                .unwrap();
            let arguments = if malformed {
                vec![
                    relationship_rows(&[30]),
                    GqlParameters::new()
                        .with_list(
                            "rows",
                            vec![
                                GraphValue::map(vec![
                                    ("p".into(), GraphValue::Scalar(CanonicalScalar::Int(1))),
                                    ("q".into(), GraphValue::Scalar(CanonicalScalar::Int(2))),
                                    (
                                        "weight".into(),
                                        GraphValue::Scalar(CanonicalScalar::Int(10)),
                                    ),
                                ])
                                .unwrap(),
                                GraphValue::map(vec![
                                    ("p".into(), GraphValue::Scalar(CanonicalScalar::Int(1))),
                                    ("q".into(), GraphValue::Scalar(CanonicalScalar::Int(2))),
                                    (
                                        "weight".into(),
                                        GraphValue::Scalar(CanonicalScalar::Bool(true)),
                                    ),
                                ])
                                .unwrap(),
                            ],
                        )
                        .unwrap(),
                ]
            } else {
                vec![relationship_rows(&[30, 10]), relationship_rows(&[20, 9])]
            };
            let error = session
                .execute_batch_stats(&query, &prepared, &arguments)
                .await
                .unwrap_err();
            if malformed {
                assert!(
                    matches!(
                        cause::<GraphUnwindWriteError>(&error),
                        Some(GraphUnwindWriteError::Row {
                            row: 1,
                            kind: GraphUnwindRowError::IncompatibleFieldTypes,
                            ..
                        })
                    ),
                    "{error:?}"
                );
            } else {
                assert_row_limit(&error, 3, 4);
            }
            assert!(session.is_closed());
            drop(session);
            assert_eq!(db.frontier().unwrap(), before);
            assert_eq!(db.vertices().unwrap(), vertices);
            assert!(db.edges().unwrap().is_empty());
            let expected = fgdb_types::EId(u128::from(
                IdentityPermutation::edges(&keys()).permute(1).unwrap(),
            ));
            assert_eq!(
                db.allocate_identity(&query, GraphInsertRequest::Edge { row: 0, edge: 0 })
                    .unwrap(),
                ElementId::Edge(expected),
                "all argument sets must bind before the first relationship identity is allocated"
            );
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn prepared_merge_does_not_enable_flat_match_feedback_deletion_or_multiple_statements() {
    lab(0xad09, |contexts| async move {
        let (commit, query, txn) = (contexts.commit(), contexts.query(), contexts.txn());
        let issuer = authority();
        let token = issuer.issue_at(&grant(), NOW).unwrap();
        for text in [
            "UNWIND $rows AS row MATCH (n:Visible {p:row.p}) SET n.p=row.q",
            "UNWIND $rows AS row MATCH (n:Visible {p:row.p}) DETACH DELETE n",
            "UNWIND $rows AS row MATCH (a:Visible {p:row.p})-[:R]->(b) \
             MERGE (a)-[r:R]->(b) ON MATCH SET r.q=row.q",
            "UNWIND $rows AS row MATCH (a:Visible {p:row.p}),(b:Visible {p:row.q}) \
             MERGE (a)-[r:R]->(b) SET a.q=row.q",
            "UNWIND $rows AS row MERGE (n:Visible {p:row.p}); CREATE (:Visible {p:99})",
        ] {
            for arguments in [rows(&[]), rows(&[(1, 2), (1, 3)])] {
                let mut db = Database::open_memory(&commit, keys()).await.unwrap();
                let before = db.frontier().unwrap();
                let mut session = db
                    .authorized_write_session(
                        &txn,
                        &commit,
                        &issuer,
                        &token,
                        BRANCH,
                        symbols,
                        R,
                        policy(),
                        8,
                        || NOW,
                    )
                    .unwrap();
                assert!(session.prepare(&query, text, &arguments).is_err(), "{text}");
                assert!(session.is_closed());
                drop(session);
                assert_pristine(&mut db, &query, before);
                assert_eq!(txn.outstanding_obligations(), 0);
            }
        }
    });
}
