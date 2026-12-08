//! Explicit native ownership shares one masked overlay, allowance and commit.
//! Statements may release the database borrow without publishing their prefix.

#![recursion_limit = "256"]

use asupersync::security::key::AuthKey;
use asupersync::{Budget, runtime::RuntimeBuilder};
use fgdb::{Database, DatabaseKeys, WriteBatch, WriteTxnError};
use fgdb_delta_types::{ElementId, LabelId, PropertyKeyId, RelationId, SchemaEpoch};
use fgdb_gql::algebra::GraphValue;
use fgdb_gql::insertion::GraphInsertPolicy;
use fgdb_gql::{
    GqlParameters, GqlQueryPolicy, GraphElementMetadata, GraphSymbol, GraphSymbolKind,
    PreparedGraphSet, PreparedGraphText, PreparedGraphTransactionControl, PreparedGraphWriteChain,
    PreparedGraphWriteChainText, ReverseSymbolCatalog,
};
use fgdb_types::{
    CanonicalScalar, CommitCx, DatabaseSecurityNamespaceId, EmbeddedTxnCompletion, PurposeContexts,
    QueryCx, TxnCx, VId,
};
use fgdb_warden::{Authority, Error, Grant, QueryLimits, Rights, Scope};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const NS: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([0x71; 32]);
const R: RelationId = RelationId(1);
const L: LabelId = LabelId(1);
const HIDDEN: LabelId = LabelId(2);
const P: PropertyKeyId = PropertyKeyId(1);
const SECRET: PropertyKeyId = PropertyKeyId(2);
const NOW: u64 = 100;

fn run(test: impl AsyncFnOnce(&CommitCx, &QueryCx, &TxnCx)) {
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(test(&contexts.commit(), &contexts.query(), &contexts.txn()));
}

fn keys() -> DatabaseKeys {
    DatabaseKeys::new([0x70; 32], NS, [0x72; 32])
}

fn authority() -> Authority {
    Authority::new(AuthKey::from_seed(0x711), NS, "graph", SchemaEpoch(1), 1).unwrap()
}

fn grant(rights: Rights) -> Grant {
    Grant {
        branch: "main".into(),
        labels: Scope::only([L]),
        relations: Scope::only([R]),
        properties: Scope::only([P]),
        rights,
        limits: QueryLimits {
            max_nodes: 100_000,
            max_work: 1_000_000,
            max_rows: 100,
        },
        expires_at_ms: 1000,
    }
}

fn policy() -> GraphInsertPolicy {
    GraphInsertPolicy::new(
        GqlQueryPolicy::new(100_000, 100, 1_000_000, 100_000),
        100,
        100,
    )
    .with_mutation_limit(100)
}

fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Label, "Visible") => Some(GraphSymbol::Label(L)),
        (GraphSymbolKind::Label, "Hidden") => Some(GraphSymbol::Label(HIDDEN)),
        (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(R)),
        (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(P)),
        (GraphSymbolKind::Property, "secret") => Some(GraphSymbol::Property(SECRET)),
        _ => None,
    }
}

fn chain(text: &str) -> PreparedGraphWriteChain {
    PreparedGraphWriteChainText::prepare_statement(text, R, symbols)
        .unwrap()
        .bind_parameters(&GqlParameters::new())
        .unwrap()
}

fn read(text: &str) -> PreparedGraphSet {
    PreparedGraphText::prepare(text, symbols)
        .unwrap()
        .bind_parameters(&GqlParameters::new())
        .unwrap()
        .into()
}

fn integer(value: i64) -> GraphValue {
    GraphValue::Scalar(CanonicalScalar::Int(value))
}

fn names() -> ReverseSymbolCatalog {
    let mut names = ReverseSymbolCatalog::new();
    names.insert_label(L, "Visible");
    names.insert_property(P, "p");
    names.insert_relation(R, "R");
    names
}

struct Catalog;

impl fgdb_gql::GraphSymbolResolver for Catalog {
    fn resolve_symbol(&mut self, kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        symbols(kind, name)
    }

    fn reverse_catalog(&self) -> Option<ReverseSymbolCatalog> {
        let mut catalog = names();
        catalog.insert_label(HIDDEN, "Hidden");
        catalog.insert_property(SECRET, "secret");
        Some(catalog)
    }
}

fn aggregate(text: &str) -> fgdb_gql::PreparedGraphSetAggregate {
    let params = GqlParameters::new();
    match fgdb::PreparedNativeRead::prepare(text, &params, Catalog).unwrap() {
        fgdb::PreparedNativeRead::Aggregate(query) => {
            fgdb_gql::PreparedGraphSetAggregate::from_complete_input(
                query.bind_parameters(&params).unwrap(),
            )
            .unwrap()
        }
        fgdb::PreparedNativeRead::PipelineAggregate(query) if query.requires_relational_input() => {
            query.bind_relation_parameters(&params).unwrap()
        }
        fgdb::PreparedNativeRead::PipelineAggregate(query) => {
            fgdb_gql::PreparedGraphSetAggregate::from_complete_input(
                query.bind_parameters(&params).unwrap(),
            )
            .unwrap()
        }
        _ => panic!("an exact aggregate definition"),
    }
}

const GRAPH_COLLECTION: &str = "MATCH (a:Visible {p:0})-[:R]->(b)-[:R]->(c) \
    RETURN collect(c.p) AS values,collect(DISTINCT c.p) AS unique,collect(c) AS nodes";

fn graph_aggregate(text: &str) -> fgdb_gql::PreparedGraphAggregate {
    fgdb_gql::PreparedGraphAggregateText::prepare_with_parameter_types_and_resolver(
        text,
        &[],
        Catalog,
    )
    .unwrap()
    .bind_parameters(&GqlParameters::new())
    .unwrap()
}

fn graph_collection(text: &str) -> fgdb_gql::PreparedGraphAggregate {
    let prepared = graph_aggregate(text);
    assert!(prepared.input_relation().is_none());
    assert!(
        fgdb_gql::PreparedGraphSetAggregate::from_complete_input(prepared.clone()).is_none(),
        "this law must exercise the graph aggregate which cannot be reordered as a relation",
    );
    prepared
}

fn graph_collection_seed(complete: bool) -> WriteBatch {
    let mut seed = WriteBatch::new(R);
    for (id, value) in [(1, 0), (2, 1), (3, 30), (4, 10), (5, 999)] {
        seed.create_vertex(
            VId(id),
            if id == 5 {
                vec![HIDDEN]
            } else if id == 3 {
                vec![L, HIDDEN]
            } else {
                vec![L]
            },
            vec![
                (P, CanonicalScalar::Int(value)),
                (SECRET, CanonicalScalar::Int(9999)),
            ],
        );
    }
    seed.add_edge(fgdb_types::EId(10), VId(1), VId(2), vec![]);
    if complete {
        for (eid, target) in [(11, 3), (12, 3), (13, 4), (14, 5)] {
            seed.add_edge(
                fgdb_types::EId(eid),
                VId(2),
                VId(target),
                vec![(P, CanonicalScalar::Int(eid as i64))],
            );
        }
    }
    seed
}

fn collected(row: &fgdb_gql::GraphAggregateRow, column: usize) -> &[GraphValue] {
    let Some(GraphValue::List(values)) = row.values()[column].as_value() else {
        panic!("a native aggregate collection")
    };
    values.as_ref()
}

fn check_graph_collection(rows: &[fgdb_gql::GraphAggregateRow], values: &[i64], unique: &[i64]) {
    assert_eq!(rows.len(), 1);
    assert_eq!(
        collected(&rows[0], 0),
        values.iter().copied().map(integer).collect::<Vec<_>>(),
    );
    assert_eq!(
        collected(&rows[0], 1),
        unique.iter().copied().map(integer).collect::<Vec<_>>(),
    );
}

fn has_error(
    error: &(dyn core::error::Error + 'static),
    predicate: impl Fn(&WriteTxnError) -> bool,
) -> bool {
    let mut cause = Some(error);
    while let Some(error) = cause {
        if let Some(error) = error.downcast_ref::<WriteTxnError>() {
            return predicate(error);
        }
        cause = error.source();
    }
    false
}

#[test]
fn ordinary_statements_and_reads_share_unpublished_effects_and_one_commit() {
    run(async |commit, query, txn| {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
        let before = db.frontier().unwrap();
        let mut owner = {
            let begin_context = commit.clone();
            db.begin_authorized_write(
                txn,
                &begin_context,
                &issuer,
                &token,
                "main",
                policy(),
                10,
                || NOW,
            )
            .unwrap()
        };
        assert_eq!(owner.basis(), before);
        assert_eq!(txn.outstanding_obligations(), 1);
        owner
            .stage_chain(
                &mut db,
                query,
                &chain("CREATE (n:Visible {p:1})"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        assert!(db.vertices().unwrap().is_empty());
        assert_eq!(db.frontier().unwrap(), before);
        let set = owner
            .stage_chain(
                &mut db,
                query,
                &chain("MATCH (n:Visible) SET n.p=2 RETURN n.p AS p"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        assert_eq!(set.value[0].values(), &[integer(2)]);
        owner
            .stage_chain(
                &mut db,
                query,
                &chain("MERGE (n:Visible {p:2}) ON MATCH SET n.p=3 RETURN n"),
                |rows, _, output| {
                    let [GraphValue::Vertex(vertex)] = rows[0].values() else {
                        panic!("vertex result")
                    };
                    assert_eq!(
                        output.metadata(
                            ElementId::Vertex(*vertex),
                            GraphElementMetadata::Properties,
                            &names(),
                        )?,
                        Some(GraphValue::map(vec![("p".into(), integer(3))]).unwrap())
                    );
                    Ok(())
                },
            )
            .unwrap();
        let result = owner
            .read(
                &mut db,
                query,
                &read("MATCH (n:Visible) RETURN n.p AS p"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        assert_eq!(result.value.len(), 1);
        assert_eq!(result.value[0].values(), &[integer(3)]);
        let statistics = owner.statistics().unwrap();
        assert_eq!(statistics.completed_statements, 4);
        assert_eq!(statistics.created_vertices, 1);
        assert_eq!(statistics.selection.result_rows, 3);
        assert!(statistics.mutation_effects >= 2);
        assert!(db.vertices().unwrap().is_empty());
        assert!(matches!(owner.commit(&mut db).await.unwrap(),
            EmbeddedTxnCompletion::WriteCommitted { commit_seq } if commit_seq.0 == before.0 + 1));
        assert_eq!(db.vertices().unwrap().len(), 1);
        assert_eq!(
            db.vertices().unwrap()[0].props,
            vec![(P, CanonicalScalar::Int(3).into())]
        );
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[test]
fn empty_write_statements_keep_write_completion_through_reads_and_reopen() {
    run(async |commit, query, txn| {
        for text in [
            "MATCH (n:Visible) SET n.p=2",
            "MATCH (n:Visible) SET n.p=2 RETURN n.p AS p",
            "UNWIND [] AS p CREATE (n:Visible {p:p})",
        ] {
            let vfs = fgdb::MemVfs::new().unwrap();
            let path = vfs.database_dir();
            let mut db = Database::create_with_vfs(commit, vfs.clone(), &path, keys())
                .await
                .unwrap();
            let issuer = authority();
            let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
            let before = db.frontier().unwrap();
            let mut owner = db
                .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
                .unwrap();
            let result = owner
                .stage_chain(&mut db, query, &chain(text), |rows, _, _| {
                    assert!(rows.is_empty());
                    Ok(())
                })
                .unwrap();
            assert!(result.value.is_empty());
            assert_eq!(db.frontier().unwrap(), before);
            let result = owner
                .read(
                    &mut db,
                    query,
                    &read("MATCH (n:Visible) RETURN n"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            assert!(result.value.is_empty());
            let stats = owner.statistics().unwrap();
            assert_eq!(stats.completed_statements, 2);
            assert_eq!(stats.created_vertices, 0);
            assert_eq!(stats.created_edges, 0);
            assert_eq!(stats.mutation_effects, 0);
            let completed = owner.commit(&mut db).await.unwrap();
            let EmbeddedTxnCompletion::WriteCommitted { commit_seq } = completed else {
                panic!("write classification was lost for {text}: {completed:?}");
            };
            assert_eq!(commit_seq.0, before.0 + 1);
            assert!(db.vertices().unwrap().is_empty());
            assert_eq!(txn.outstanding_obligations(), 0);
            let decision = db
                .commit_authorization_decision_digest(commit_seq)
                .unwrap()
                .unwrap();
            assert_ne!(decision, fgdb_crypto::Digest([0; 32]));
            drop(db);
            let reopened = Database::open_with_vfs(commit, vfs, &path, keys())
                .await
                .unwrap();
            assert_eq!(reopened.frontier().unwrap(), commit_seq);
            assert!(reopened.vertices().unwrap().is_empty());
            assert_eq!(
                reopened
                    .commit_authorization_decision_digest(commit_seq)
                    .unwrap(),
                Some(decision)
            );
        }
    });
}

#[test]
fn empty_write_classification_survives_later_effects_but_never_rollback() {
    run(async |commit, query, txn| {
        for finish in 0..4 {
            let mut db = Database::open_memory(commit, keys()).await.unwrap();
            let issuer = authority();
            let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
            let before = db.frontier().unwrap();
            let mut owner = db
                .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
                .unwrap();
            owner
                .stage_chain(
                    &mut db,
                    query,
                    &chain("MATCH (n:Visible) SET n.p=2"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            if finish == 0 {
                owner
                    .stage_chain(
                        &mut db,
                        query,
                        &chain("CREATE (n:Visible {p:3}) RETURN n.p AS p"),
                        |_, _, _| Ok(()),
                    )
                    .unwrap();
                assert_eq!(owner.statistics().unwrap().created_vertices, 1);
                assert!(matches!(
                    owner.commit(&mut db).await.unwrap(),
                    EmbeddedTxnCompletion::WriteCommitted { commit_seq }
                        if commit_seq.0 == before.0 + 1
                ));
                assert_eq!(db.vertices().unwrap().len(), 1);
                assert_eq!(
                    db.vertices().unwrap()[0].props,
                    vec![(P, CanonicalScalar::Int(3).into())]
                );
            } else {
                match finish {
                    1 => owner.rollback(),
                    2 => drop(owner),
                    _ => {
                        let error = owner.stage_chain(
                            &mut db,
                            query,
                            &chain("MATCH (n:Visible) SET n.p=4 RETURN n.p AS p"),
                            |_, _, _| Err(WriteTxnError::AuthorizedMutationRefused),
                        );
                        assert!(error.is_err());
                        assert!(!owner.is_active());
                        assert!(matches!(
                            owner.commit(&mut db).await,
                            Err(WriteTxnError::Finished)
                        ));
                    }
                }
                assert_eq!(db.frontier().unwrap(), before);
                assert!(db.vertices().unwrap().is_empty());
            }
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn empty_write_completion_still_validates_the_absent_selection() {
    run(async |commit, query, txn| {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
        let mut owner = db
            .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
            .unwrap();
        owner
            .stage_chain(
                &mut db,
                query,
                &chain("MATCH (n:Visible {p:7}) SET n.p=2"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        let mut concurrent = WriteBatch::new(R);
        concurrent.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(7))]);
        let committed = db.write(commit, concurrent).await.unwrap();
        assert!(matches!(
            owner.commit(&mut db).await,
            Err(WriteTxnError::Write(
                fgdb::WriteError::FirstCommitterWins { .. }
            ))
        ));
        assert_eq!(db.frontier().unwrap(), committed);
        assert_eq!(
            db.vertices().unwrap()[0].props,
            vec![(P, CanonicalScalar::Int(7).into())]
        );
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[test]
fn rollback_drop_and_delete_release_the_whole_prefix() {
    run(async |commit, query, txn| {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let issuer = authority();
        // Native vertex deletion must see all incidence and fields, including
        // when its target was created earlier in this explicit transaction.
        let mut scope = grant(Rights::ReadWrite);
        scope.labels = Scope::All;
        scope.relations = Scope::All;
        scope.properties = Scope::All;
        let token = issuer.issue_at(&scope, NOW).unwrap();
        let before = db.frontier().unwrap();
        for explicit in [false, true] {
            let mut owner = db
                .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
                .unwrap();
            owner
                .stage_chain(
                    &mut db,
                    query,
                    &chain("CREATE (n:Visible {p:1})"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            owner
                .stage_chain(
                    &mut db,
                    query,
                    &chain("MATCH (n:Visible) DELETE n"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            let result = owner
                .read(
                    &mut db,
                    query,
                    &read("MATCH (n:Visible) RETURN n"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            assert!(result.value.is_empty());
            if explicit {
                owner.rollback();
            } else {
                drop(owner);
            }
            assert!(db.vertices().unwrap().is_empty());
            assert_eq!(db.frontier().unwrap(), before);
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn overlay_reads_mask_hidden_records_and_fields_and_require_read_rights() {
    run(async |commit, query, txn| {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(R);
        seed.create_vertex(
            VId(1),
            vec![L],
            vec![
                (P, CanonicalScalar::Int(7)),
                (SECRET, CanonicalScalar::Int(91)),
            ],
        );
        seed.create_vertex(VId(2), vec![HIDDEN], vec![(P, CanonicalScalar::Int(92))]);
        db.write(commit, seed).await.unwrap();
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
        let mut owner = db
            .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
            .unwrap();
        owner
            .stage_chain(
                &mut db,
                query,
                &chain("MATCH (n:Visible) SET n.p=8"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        let result = owner
            .read(
                &mut db,
                query,
                &read("MATCH (n) RETURN n"),
                |rows, _, output| {
                    assert_eq!(rows.len(), 1);
                    assert_eq!(
                        output.metadata(
                            ElementId::Vertex(VId(1)),
                            GraphElementMetadata::Properties,
                            &names(),
                        )?,
                        Some(GraphValue::map(vec![("p".into(), integer(8))]).unwrap())
                    );
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(result.value[0].values(), &[GraphValue::Vertex(VId(1))]);
        owner.commit(&mut db).await.unwrap();
        let visible = db
            .vertices()
            .unwrap()
            .into_iter()
            .find(|v| v.vid == VId(1))
            .unwrap();
        assert_eq!(
            visible.props,
            vec![
                (P, CanonicalScalar::Int(8).into()),
                (SECRET, CanonicalScalar::Int(91).into())
            ]
        );

        for returning in [false, true] {
            let token = issuer.issue_at(&grant(Rights::Write), NOW).unwrap();
            let before = (db.frontier().unwrap(), db.vertices().unwrap());
            let mut owner = db
                .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
                .unwrap();
            owner
                .stage_chain(
                    &mut db,
                    query,
                    &chain("CREATE (n:Visible {p:4})"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            let mut reached = false;
            let error = if returning {
                owner
                    .stage_chain(
                        &mut db,
                        query,
                        &chain("CREATE (n:Visible {p:5}) RETURN n"),
                        |_, _, _| {
                            reached = true;
                            Ok(())
                        },
                    )
                    .unwrap_err()
            } else {
                owner
                    .read(
                        &mut db,
                        query,
                        &read("MATCH (n:Visible) RETURN n"),
                        |_, _, _| {
                            reached = true;
                            Ok(())
                        },
                    )
                    .unwrap_err()
            };
            assert!(!reached);
            assert!(has_error(&error, |e| matches!(
                e,
                WriteTxnError::Authorization(Error::PermissionDenied)
            )));
            assert!(!owner.is_active());
            assert!(matches!(
                owner.commit(&mut db).await,
                Err(WriteTxnError::Finished)
            ));
            assert_eq!((db.frontier().unwrap(), db.vertices().unwrap()), before);
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn native_rows_signed_rows_statements_and_creations_are_cumulative() {
    run(async |commit, query, txn| {
        for dimension in 0..4 {
            let mut db = Database::open_memory(commit, keys()).await.unwrap();
            let issuer = authority();
            let mut grant = grant(Rights::ReadWrite);
            let mut allowance = policy();
            let max_statements = if dimension == 2 { 1 } else { 10 };
            if dimension == 0 {
                allowance.query = GqlQueryPolicy::new(100_000, 1, 1_000_000, 100_000);
            }
            if dimension == 1 {
                grant.limits.max_rows = 1;
            }
            if dimension == 3 {
                allowance.max_vertices = 1;
            }
            let token = issuer.issue_at(&grant, NOW).unwrap();
            let before = db.frontier().unwrap();
            let mut owner = db
                .begin_authorized_write(
                    txn,
                    commit,
                    &issuer,
                    &token,
                    "main",
                    allowance,
                    max_statements,
                    || NOW,
                )
                .unwrap();
            owner
                .stage_chain(
                    &mut db,
                    query,
                    &chain("CREATE (n:Visible {p:1}) RETURN n"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            let refused = if dimension == 3 {
                owner
                    .stage_chain(
                        &mut db,
                        query,
                        &chain("CREATE (n:Visible {p:2})"),
                        |_, _, _| Ok(()),
                    )
                    .is_err()
            } else {
                owner
                    .read(
                        &mut db,
                        query,
                        &read("MATCH (n:Visible) RETURN n"),
                        |_, _, _| Ok(()),
                    )
                    .is_err()
            };
            assert!(refused, "dimension {dimension}");
            assert!(!owner.is_active());
            assert!(matches!(
                owner.commit(&mut db).await,
                Err(WriteTxnError::Finished)
            ));
            assert!(db.vertices().unwrap().is_empty());
            assert_eq!(db.frontier().unwrap(), before);
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn native_evaluator_and_mutation_limits_accumulate_across_statements() {
    run(async |commit, query, txn| {
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let mut measured = db
            .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
            .unwrap();
        measured
            .stage_chain(
                &mut db,
                query,
                &chain("CREATE (n:Visible {p:7})"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        measured
            .read(
                &mut db,
                query,
                &read("MATCH (n:Visible) RETURN n.p AS p"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        let costs = measured.statistics().unwrap().evaluator;
        measured.rollback();
        assert!(costs.work_units > 1 && costs.scratch_entries > 1);
        for scratch in [false, true] {
            let mut db = Database::open_memory(commit, keys()).await.unwrap();
            let mut allowance = policy();
            allowance.query = GqlQueryPolicy::new(
                100_000,
                100,
                costs.work_units - u64::from(!scratch),
                costs.scratch_entries - u64::from(scratch),
            );
            let mut owner = db
                .begin_authorized_write(txn, commit, &issuer, &token, "main", allowance, 10, || NOW)
                .unwrap();
            owner
                .stage_chain(
                    &mut db,
                    query,
                    &chain("CREATE (n:Visible {p:7})"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            assert!(
                owner
                    .read(
                        &mut db,
                        query,
                        &read("MATCH (n:Visible) RETURN n.p AS p"),
                        |_, _, _| Ok(())
                    )
                    .is_err()
            );
            assert!(!owner.is_active());
            assert!(db.vertices().unwrap().is_empty());
            assert_eq!(txn.outstanding_obligations(), 0);
        }
        let mut owner = db
            .begin_authorized_write(
                txn,
                commit,
                &issuer,
                &token,
                "main",
                policy().with_mutation_limit(1),
                10,
                || NOW,
            )
            .unwrap();
        owner
            .stage_chain(
                &mut db,
                query,
                &chain("CREATE (n:Visible {p:1})"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        owner
            .stage_chain(
                &mut db,
                query,
                &chain("MATCH (n:Visible) SET n.p=2"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        assert!(
            owner
                .stage_chain(
                    &mut db,
                    query,
                    &chain("MATCH (n:Visible) SET n.p=3"),
                    |_, _, _| Ok(())
                )
                .is_err()
        );
        assert!(!owner.is_active());
        assert!(db.vertices().unwrap().is_empty());
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[test]
fn signed_work_does_not_restart_at_statement_boundaries() {
    run(async |commit, query, txn| {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
        let mut owner = db
            .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
            .unwrap();
        for _ in 0..2 {
            owner
                .stage_chain(
                    &mut db,
                    query,
                    &chain("CREATE (n:Visible {p:1})"),
                    |_, work, _| work(400_000),
                )
                .unwrap();
        }
        assert!(
            owner
                .stage_chain(
                    &mut db,
                    query,
                    &chain("CREATE (n:Visible {p:2})"),
                    |_, work, _| work(400_000)
                )
                .is_err()
        );
        assert!(!owner.is_active());
        assert!(db.vertices().unwrap().is_empty());
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[test]
fn output_errors_swallowed_meter_failures_and_unwinds_restore_the_live_database() {
    run(async |commit, query, txn| {
        for advanced in [false, true] {
            for failure in 0..4 {
                let mut db = Database::open_memory(commit, keys()).await.unwrap();
                let issuer = authority();
                let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
                let mut owner = db
                    .begin_authorized_write(
                        txn,
                        commit,
                        &issuer,
                        &token,
                        "main",
                        policy(),
                        10,
                        || NOW,
                    )
                    .unwrap();
                owner
                    .stage_chain(
                        &mut db,
                        query,
                        &chain("CREATE (n:Visible {p:1})"),
                        |_, _, _| Ok(()),
                    )
                    .unwrap();
                if advanced {
                    let mut winner = WriteBatch::new(R);
                    winner.create_vertex(VId(999), vec![L], vec![(P, CanonicalScalar::Int(99))]);
                    db.write(commit, winner).await.unwrap();
                }
                let live = db.frontier().unwrap();
                let published = db.vertices().unwrap();
                let mut reached = false;
                let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    owner.stage_chain(
                        &mut db,
                        query,
                        &chain("MATCH (n:Visible) SET n.p=2 RETURN n"),
                        |rows, work, output| {
                            reached = true;
                            assert_eq!(rows.len(), 1, "only the private original-basis row");
                            match failure {
                                0 => return Err(WriteTxnError::AuthorizedMutationRefused),
                                1 => {
                                    assert!(work(u64::MAX).is_err());
                                }
                                2 => {
                                    let [GraphValue::Vertex(vertex)] = rows[0].values() else {
                                        panic!("vertex result")
                                    };
                                    assert!(
                                        output
                                            .metadata(
                                                ElementId::Vertex(*vertex),
                                                GraphElementMetadata::Properties,
                                                &ReverseSymbolCatalog::new()
                                            )
                                            .is_err()
                                    );
                                }
                                _ => panic!("host output failed"),
                            }
                            Ok(())
                        },
                    )
                }));
                assert!(reached, "historical staging reached output admission");
                if failure == 3 {
                    assert!(attempt.is_err());
                } else {
                    assert!(attempt.unwrap().is_err());
                }
                assert!(!owner.is_active());
                assert!(matches!(
                    owner.commit(&mut db).await,
                    Err(WriteTxnError::Finished)
                ));
                assert_eq!(db.vertices().unwrap(), published);
                assert_eq!(db.frontier().unwrap(), live);
                assert_eq!(txn.outstanding_obligations(), 0);
            }
        }
    });
}

#[test]
fn foreign_handle_refuses_before_continuing_the_prefix() {
    run(async |commit, query, txn| {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let mut other = Database::open_memory(commit, keys()).await.unwrap();
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
        let mut owner = db
            .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
            .unwrap();
        owner
            .stage_chain(
                &mut db,
                query,
                &chain("CREATE (n:Visible {p:1})"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        let mut reached = false;
        let error = owner
            .read(
                &mut other,
                query,
                &read("MATCH (n:Visible) RETURN n"),
                |_, _, _| {
                    reached = true;
                    Ok(())
                },
            )
            .unwrap_err();
        assert!(!reached);
        assert!(has_error(&error, |e| matches!(
            e,
            WriteTxnError::WrongDatabase
        )));
        assert!(!owner.is_active());
        assert!(other.vertices().unwrap().is_empty());
        assert!(db.vertices().unwrap().is_empty());
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[test]
fn disjoint_commits_preserve_original_reads_staged_effects_and_savepoints() {
    run(async |commit, query, txn| {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(R);
        seed.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(7))]);
        seed.create_vertex(VId(2), vec![HIDDEN], vec![(P, CanonicalScalar::Int(90))]);
        db.write(commit, seed).await.unwrap();
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
        let mut owner = db
            .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 20, || NOW)
            .unwrap();
        let basis = owner.basis();

        let mut concurrent = WriteBatch::new(R);
        concurrent.set_vertex_property(VId(2), P, Some(CanonicalScalar::Int(91)));
        let advanced = db.write(commit, concurrent).await.unwrap();
        assert!(advanced > basis);
        // The first statement has no prepared effects. It must still select
        // the original basis and retain a finite label-domain read witness.
        let selected = owner
            .read(
                &mut db,
                query,
                &read("MATCH (n:Visible) RETURN n.p AS p"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        assert_eq!(selected.value.len(), 1);
        assert_eq!(selected.value[0].values(), &[integer(7)]);
        owner
            .stage_chain(
                &mut db,
                query,
                &chain("MATCH (n:Visible) SET n.p=8"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        owner
            .control(
                &mut db,
                query,
                &savepoint_control("SAVEPOINT kept"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        owner
            .stage_chain(
                &mut db,
                query,
                &chain("CREATE (:Visible {p:12})"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        let count_and_sum = aggregate("MATCH (n:Visible) RETURN count(*) AS c, sum(n.p) AS s");
        let with_private = owner
            .read_aggregate(&mut db, query, &count_and_sum, |_, _, _| Ok(()))
            .unwrap();
        assert_eq!(with_private.value.len(), 1);
        assert_eq!(with_private.value[0].values()[0].as_count(), Some(2));
        assert_eq!(with_private.value[0].values()[1].as_integer(), Some(20));

        // A second disjoint commit must survive temporary historical staging
        // and a rollback of our younger effect.
        let mut concurrent = WriteBatch::new(R);
        concurrent.set_vertex_property(VId(2), P, Some(CanonicalScalar::Int(92)));
        let advanced = db.write(commit, concurrent).await.unwrap();
        let published = db.vertices().unwrap();
        owner
            .control(
                &mut db,
                query,
                &savepoint_control("ROLLBACK TO kept"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        let restored = owner
            .read_aggregate(&mut db, query, &count_and_sum, |_, _, _| Ok(()))
            .unwrap();
        assert_eq!(restored.value.len(), 1);
        assert_eq!(restored.value[0].values()[0].as_count(), Some(1));
        assert_eq!(restored.value[0].values()[1].as_integer(), Some(8));
        let changed = owner
            .stage_chain(
                &mut db,
                query,
                &chain("MATCH (n:Visible) SET n.p=9 RETURN n.p AS p"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        assert_eq!(changed.value.len(), 1);
        assert_eq!(changed.value[0].values(), &[integer(9)]);
        assert_eq!(owner.basis(), basis);
        assert_eq!(db.frontier().unwrap(), advanced);
        assert_eq!(db.vertices().unwrap(), published);
        assert_eq!(owner.statistics().unwrap().completed_statements, 8);
        assert!(matches!(
            owner.commit(&mut db).await.unwrap(),
            EmbeddedTxnCompletion::WriteCommitted { commit_seq }
                if commit_seq.0 == advanced.0 + 1
        ));
        let vertices = db.vertices().unwrap();
        assert_eq!(vertices.len(), 2, "the rolled-back creation stayed private");
        for expected in [9, 92] {
            assert!(vertices.iter().any(|vertex| {
                vertex
                    .props
                    .contains(&(P, CanonicalScalar::Int(expected).into()))
            }));
        }
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[test]
fn a_conflicting_advance_returns_original_values_before_native_commit_refuses() {
    run(async |commit, query, txn| {
        for write_after_read in [false, true] {
            let mut db = Database::open_memory(commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(R);
            seed.create_vertex(
                VId(1),
                vec![L],
                vec![
                    (P, CanonicalScalar::Int(7)),
                    (SECRET, CanonicalScalar::Int(90)),
                ],
            );
            db.write(commit, seed).await.unwrap();
            let issuer = authority();
            let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
            let mut owner = db
                .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
                .unwrap();
            let basis = owner.basis();
            let mut concurrent = WriteBatch::new(R);
            concurrent.set_vertex_property(VId(1), P, Some(CanonicalScalar::Int(8)));
            let advanced = db.write(commit, concurrent).await.unwrap();
            let published = db.vertices().unwrap();
            let selected = owner
                .read(
                    &mut db,
                    query,
                    &read("MATCH (n:Visible) RETURN n, n.p AS p"),
                    |rows, _, output| {
                        assert_eq!(rows.len(), 1);
                        assert_eq!(
                            output.metadata(
                                ElementId::Vertex(VId(1)),
                                GraphElementMetadata::Properties,
                                &names(),
                            )?,
                            Some(GraphValue::map(vec![("p".into(), integer(7))]).unwrap())
                        );
                        Ok(())
                    },
                )
                .unwrap();
            assert_eq!(
                selected.value[0].values(),
                &[GraphValue::Vertex(VId(1)), integer(7)]
            );
            if write_after_read {
                owner
                    .stage_chain(
                        &mut db,
                        query,
                        &chain("CREATE (:Visible {p:500})"),
                        |_, _, _| Ok(()),
                    )
                    .unwrap();
            }
            assert_eq!(owner.basis(), basis);
            assert_eq!(db.frontier().unwrap(), advanced);
            assert_eq!(db.vertices().unwrap(), published);
            assert!(matches!(
                owner.commit(&mut db).await.unwrap_err(),
                WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins {
                    law: "FG-LAW-FCW-READ-01",
                    ..
                })
            ));
            assert_eq!(db.frontier().unwrap(), advanced);
            assert_eq!(db.vertices().unwrap(), published);
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn negative_reads_after_advance_survive_savepoint_rollback_and_reject_phantoms() {
    run(async |commit, query, txn| {
        for source in 0..3 {
            let mut db = Database::open_memory(commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(R);
            seed.create_vertex(VId(99), vec![HIDDEN], vec![(P, CanonicalScalar::Int(90))]);
            if source == 2 {
                seed.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(1))]);
                seed.create_vertex(VId(2), vec![L], vec![(P, CanonicalScalar::Int(2))]);
            }
            db.write(commit, seed).await.unwrap();
            let issuer = authority();
            let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
            let mut owner = db
                .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
                .unwrap();
            let basis = owner.basis();
            let mut unrelated = WriteBatch::new(R);
            unrelated.set_vertex_property(VId(99), P, Some(CanonicalScalar::Int(91)));
            db.write(commit, unrelated).await.unwrap();
            // The matching row or edge already exists at the live frontier
            // before the first observation, but not at the retained basis.
            let mut phantom = WriteBatch::new(R);
            if source == 2 {
                phantom.add_edge(fgdb_types::EId(10), VId(1), VId(2), vec![]);
            } else {
                phantom.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(1))]);
            }
            let advanced = db.write(commit, phantom).await.unwrap();
            let published = db.vertices().unwrap();
            let edges = db.edges().unwrap();
            owner
                .control(
                    &mut db,
                    query,
                    &savepoint_control("SAVEPOINT before"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            if source == 1 {
                let selected = owner
                    .read_aggregate(
                        &mut db,
                        query,
                        &aggregate("MATCH (n:Visible) RETURN count(*) AS c"),
                        |_, _, _| Ok(()),
                    )
                    .unwrap();
                assert_eq!(selected.value.len(), 1);
                assert_eq!(selected.value[0].values()[0].as_count(), Some(0));
            } else {
                let statement = if source == 0 {
                    "MATCH (n:Visible) RETURN n.p AS p"
                } else {
                    "MATCH (a:Visible)-[:R]->(b:Visible) RETURN a, b"
                };
                let selected = owner
                    .read(&mut db, query, &read(statement), |_, _, _| Ok(()))
                    .unwrap();
                assert!(selected.value.is_empty());
            }
            owner
                .stage_chain(
                    &mut db,
                    query,
                    &chain("CREATE (:Visible {p:500})"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            owner
                .control(
                    &mut db,
                    query,
                    &savepoint_control("ROLLBACK TO before"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            assert_eq!(owner.basis(), basis);
            // No reread is allowed to replace a witness discarded by rollback.
            assert!(matches!(
                owner.commit(&mut db).await.unwrap_err(),
                WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins {
                    law: "FG-LAW-FCW-READ-01",
                    ..
                })
            ));
            assert_eq!(db.frontier().unwrap(), advanced);
            assert_eq!(db.vertices().unwrap(), published);
            assert_eq!(db.edges().unwrap(), edges);
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn historical_create_and_merge_skip_vertex_and_edge_ids_occupied_after_begin() {
    run(async |commit, query, txn| {
        for merge in [false, true] {
            let mut db = Database::open_memory(commit, keys()).await.unwrap();
            let mut reference = Database::open_memory(commit, keys()).await.unwrap();
            let issuer = authority();
            let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
            let create = chain("CREATE (a:Visible {p:1})-[r:R]->(b:Visible {p:2}) RETURN a, r, b");
            // Equal keys and initial state reveal the next engine reservations
            // without guessing or exposing the private allocator.
            let mut reference_owner = reference
                .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
                .unwrap();
            let reserved = reference_owner
                .stage_chain(&mut reference, query, &create, |_, _, _| Ok(()))
                .unwrap();
            let [
                GraphValue::Vertex(first),
                GraphValue::Edge(edge),
                GraphValue::Vertex(second),
            ] = reserved.value[0].values()
            else {
                panic!("created graph identities")
            };
            let (first, edge, second) = (*first, *edge, *second);
            reference_owner.rollback();
            assert_eq!(txn.outstanding_obligations(), 0);

            let mut owner = db
                .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
                .unwrap();
            let basis = owner.basis();
            let mut winner = WriteBatch::new(R);
            winner.create_vertex(first, vec![L], vec![(P, CanonicalScalar::Int(90))]);
            winner.create_vertex(second, vec![L], vec![(P, CanonicalScalar::Int(91))]);
            winner.add_edge(edge, first, second, vec![]);
            let advanced = db.write(commit, winner).await.unwrap();
            let published_vertices = db.vertices().unwrap();
            let published_edges = db.edges().unwrap();
            let statement = if merge {
                chain(
                    "MERGE (a:Visible {p:1}) WITH a \
                     MERGE (b:Visible {p:2}) WITH a,b \
                     MERGE (a)-[r:R]->(b) RETURN a,r,b",
                )
            } else {
                create
            };
            let created = owner
                .stage_chain(&mut db, query, &statement, |_, _, _| Ok(()))
                .unwrap();
            assert_eq!(created.value.len(), 1);
            let [
                GraphValue::Vertex(new_first),
                GraphValue::Edge(new_edge),
                GraphValue::Vertex(new_second),
            ] = created.value[0].values()
            else {
                panic!("new graph identities")
            };
            assert!(![first, second].contains(new_first));
            assert!(![first, second].contains(new_second));
            assert_ne!(new_first, new_second);
            assert_ne!(*new_edge, edge);
            assert_eq!(owner.basis(), basis);
            assert_eq!(db.frontier().unwrap(), advanced);
            assert_eq!(db.vertices().unwrap(), published_vertices);
            assert_eq!(db.edges().unwrap(), published_edges);
            if merge {
                // MERGE's negative selection may conflict at commit. This
                // case isolates live-ID admission and private prefix rollback.
                owner.rollback();
                assert_eq!(db.frontier().unwrap(), advanced);
                assert_eq!(db.vertices().unwrap(), published_vertices);
                assert_eq!(db.edges().unwrap(), published_edges);
            } else {
                assert!(matches!(
                    owner.commit(&mut db).await.unwrap(),
                    EmbeddedTxnCompletion::WriteCommitted { commit_seq }
                        if commit_seq.0 == advanced.0 + 1
                ));
                let vertices = db.vertices().unwrap();
                let edges = db.edges().unwrap();
                assert_eq!(vertices.len(), 4);
                assert_eq!(edges.len(), 2);
                assert!(published_vertices.iter().all(|row| vertices.contains(row)));
                assert!(published_edges.iter().all(|row| edges.contains(row)));
            }
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn reads_before_the_first_write_remain_dependencies_at_commit() {
    run(async |commit, query, txn| {
        for unrestricted in [false, true] {
            for write_after_read in [false, true] {
                let mut db = Database::open_memory(commit, keys()).await.unwrap();
                let mut seed = WriteBatch::new(R);
                seed.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(7))]);
                seed.create_vertex(VId(2), vec![HIDDEN], vec![(P, CanonicalScalar::Int(90))]);
                db.write(commit, seed).await.unwrap();
                let issuer = authority();
                let mut scope = grant(Rights::ReadWrite);
                if unrestricted {
                    scope.labels = Scope::All;
                    scope.relations = Scope::All;
                    scope.properties = Scope::All;
                }
                let token = issuer.issue_at(&scope, NOW).unwrap();
                let mut owner = db
                    .begin_authorized_write(
                        txn,
                        commit,
                        &issuer,
                        &token,
                        "main",
                        policy(),
                        10,
                        || NOW,
                    )
                    .unwrap();
                // No prepared effects exist when this ordinary pattern reads
                // the source. Output admission deliberately reads no metadata.
                let selected = owner
                    .read(
                        &mut db,
                        query,
                        &read("MATCH (n:Visible) RETURN n.p AS p"),
                        |_, _, _| Ok(()),
                    )
                    .unwrap();
                assert_eq!(selected.value.len(), 1);
                assert_eq!(selected.value[0].values(), &[integer(7)]);
                if write_after_read {
                    owner
                        .stage_chain(
                            &mut db,
                            query,
                            &chain("CREATE (:Visible {p:500})"),
                            |_, _, _| Ok(()),
                        )
                        .unwrap();
                }
                let mut concurrent = WriteBatch::new(R);
                concurrent.set_vertex_property(VId(1), P, Some(CanonicalScalar::Int(8)));
                let advanced = db.write(commit, concurrent).await.unwrap();
                let published = db.vertices().unwrap();
                // Validate the observation directly at native completion.
                let error = owner.commit(&mut db).await.unwrap_err();
                assert!(matches!(
                    error,
                    WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins {
                        law: "FG-LAW-FCW-READ-01",
                        ..
                    })
                ));
                assert_eq!(db.frontier().unwrap(), advanced);
                assert_eq!(db.vertices().unwrap(), published);
                assert_eq!(published.len(), 2, "no private CREATE was published");
                assert_eq!(txn.outstanding_obligations(), 0);
            }
        }
    });
}

#[test]
fn first_reads_retain_empty_label_and_relationship_observations() {
    run(async |commit, query, txn| {
        for source in 0..3 {
            let mut db = Database::open_memory(commit, keys()).await.unwrap();
            if source == 2 {
                let mut seed = WriteBatch::new(R);
                seed.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(1))]);
                seed.create_vertex(VId(2), vec![L], vec![(P, CanonicalScalar::Int(2))]);
                db.write(commit, seed).await.unwrap();
            }
            let issuer = authority();
            let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
            let mut owner = db
                .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
                .unwrap();
            if source == 1 {
                let selected = owner
                    .read_aggregate(
                        &mut db,
                        query,
                        &aggregate("MATCH (n:Visible) RETURN count(*) AS c"),
                        |_, _, _| Ok(()),
                    )
                    .unwrap();
                assert_eq!(selected.value.len(), 1);
                assert_eq!(selected.value[0].values()[0].as_count(), Some(0));
            } else {
                let statement = if source == 0 {
                    "MATCH (n:Visible) RETURN n.p AS p"
                } else {
                    "MATCH (a:Visible)-[:R]->(b:Visible) RETURN a, b"
                };
                let selected = owner
                    .read(&mut db, query, &read(statement), |_, _, _| Ok(()))
                    .unwrap();
                assert!(selected.value.is_empty());
            }
            let mut concurrent = WriteBatch::new(R);
            if source == 2 {
                concurrent.add_edge(fgdb_types::EId(10), VId(1), VId(2), vec![]);
            } else {
                concurrent.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(1))]);
            }
            let advanced = db.write(commit, concurrent).await.unwrap();
            let error = owner.commit(&mut db).await.unwrap_err();
            assert!(matches!(
                error,
                WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins {
                    law: "FG-LAW-FCW-READ-01",
                    ..
                })
            ));
            assert_eq!(db.frontier().unwrap(), advanced);
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn first_relationship_merge_keeps_endpoint_factor_membership_witnesses() {
    run(async |commit, query, txn| {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(R);
        seed.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(1))]);
        seed.create_vertex(VId(2), vec![L], vec![(P, CanonicalScalar::Int(2))]);
        db.write(commit, seed).await.unwrap();
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
        let mut owner = db
            .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
            .unwrap();
        owner
            .stage_chain(
                &mut db,
                query,
                &chain("MATCH (a:Visible {p:1}), (b:Visible {p:2}) MERGE (a)-[:R]->(b)"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        assert_eq!(owner.statistics().unwrap().created_edges, 1);
        // This new candidate changes the original endpoint relation without
        // touching either selected endpoint or the private relationship ID.
        let mut concurrent = WriteBatch::new(R);
        concurrent.create_vertex(VId(3), vec![L], vec![(P, CanonicalScalar::Int(2))]);
        let advanced = db.write(commit, concurrent).await.unwrap();
        let error = owner.commit(&mut db).await.unwrap_err();
        assert!(matches!(
            error,
            WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins {
                law: "FG-LAW-FCW-READ-01",
                ..
            })
        ));
        assert_eq!(db.frontier().unwrap(), advanced);
        let mut check = db
            .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
            .unwrap();
        let rows = check
            .read(
                &mut db,
                query,
                &read("MATCH (a:Visible)-[:R]->(b:Visible) RETURN a, b"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        assert!(rows.value.is_empty(), "the refused MERGE published no edge");
        check.rollback();
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[test]
fn an_unrelated_change_does_not_turn_first_read_validation_into_a_global_fence() {
    run(async |commit, query, txn| {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(R);
        seed.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(7))]);
        seed.create_vertex(VId(2), vec![HIDDEN], vec![(P, CanonicalScalar::Int(90))]);
        db.write(commit, seed).await.unwrap();
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
        let mut owner = db
            .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
            .unwrap();
        let basis = owner.basis();
        let selected = owner
            .read(
                &mut db,
                query,
                &read("MATCH (n:Visible) RETURN n.p AS p"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        assert_eq!(selected.value.len(), 1);
        assert_eq!(selected.value[0].values(), &[integer(7)]);
        // The query's explicit label domain excludes this vertex regardless
        // of capability masking; this is a domain-disjoint validation control.
        let mut concurrent = WriteBatch::new(R);
        concurrent.set_vertex_property(VId(2), P, Some(CanonicalScalar::Int(91)));
        let advanced = db.write(commit, concurrent).await.unwrap();
        assert_eq!(
            owner.commit(&mut db).await.unwrap(),
            EmbeddedTxnCompletion::ReadClosed {
                snapshot_seq: basis,
                validated_through: advanced,
            }
        );
        assert_eq!(db.frontier().unwrap(), advanced);
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[test]
fn retirement_and_expiry_between_calls_cannot_publish_an_earlier_prefix() {
    run(async |commit, query, txn| {
        for retire in [false, true] {
            let mut db = Database::open_memory(commit, keys()).await.unwrap();
            let issuer = authority();
            let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
            let now = Arc::new(AtomicU64::new(NOW));
            let clock = Arc::clone(&now);
            let before = db.frontier().unwrap();
            let mut owner = db
                .begin_authorized_write(
                    txn,
                    commit,
                    &issuer,
                    &token,
                    "main",
                    policy(),
                    10,
                    move || clock.load(Ordering::Relaxed),
                )
                .unwrap();
            owner
                .stage_chain(
                    &mut db,
                    query,
                    &chain("CREATE (n:Visible {p:1})"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            if retire {
                issuer.retire();
            } else {
                now.store(1000, Ordering::Relaxed);
            }
            let error = owner.commit(&mut db).await.unwrap_err();
            assert!(matches!(error, WriteTxnError::Authorization(_)));
            assert!(db.vertices().unwrap().is_empty());
            assert_eq!(db.frontier().unwrap(), before);
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn completion_work_threshold_ignores_hidden_intervening_rows_and_labels() {
    async fn admits(
        commit: &CommitCx,
        query: &QueryCx,
        txn: &TxnCx,
        writing: bool,
        hidden_rows: u64,
        max_work: u64,
    ) -> Option<u64> {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(R);
        seed.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(7))]);
        db.write(commit, seed).await.unwrap();
        let issuer = authority();
        let mut scope = grant(Rights::ReadWrite);
        scope.limits.max_work = max_work;
        let token = issuer.issue_at(&scope, NOW).unwrap();
        let budget = |error: &WriteTxnError| {
            matches!(
                error,
                WriteTxnError::Authorization(Error::LimitExceeded(
                    fgdb_warden::LimitDimension::Work
                ))
            )
        };
        let clock_calls = AtomicU64::new(0);
        let mut owner = match db.begin_authorized_write(
            txn,
            commit,
            &issuer,
            &token,
            "main",
            policy(),
            10,
            || {
                clock_calls.fetch_add(1, Ordering::Relaxed);
                NOW
            },
        ) {
            Ok(owner) => owner,
            Err(error) => {
                assert!(budget(&error), "unexpected admission error: {error:?}");
                assert_eq!(txn.outstanding_obligations(), 0);
                return None;
            }
        };
        let basis = owner.basis();
        let selected = if writing {
            owner.stage_chain(
                &mut db,
                query,
                &chain("MATCH (n:Visible) SET n.p=8 RETURN n.p AS p"),
                |_, _, _| Ok(()),
            )
        } else {
            owner.read(
                &mut db,
                query,
                &read("MATCH (n:Visible) RETURN n.p AS p"),
                |_, _, _| Ok(()),
            )
        };
        match selected {
            Ok(selected) => {
                assert_eq!(selected.value.len(), 1);
                assert_eq!(
                    selected.value[0].values(),
                    &[integer(if writing { 8 } else { 7 })]
                );
            }
            Err(error) => {
                assert!(
                    has_error(&error, budget),
                    "unexpected statement error: {error:?}"
                );
                drop(owner);
                assert_eq!(db.frontier().unwrap(), basis);
                assert_eq!(txn.outstanding_obligations(), 0);
                return None;
            }
        }
        // Each world has the same visible state and two intervening commits.
        // Only the private row/label cardinality differs; there is no visible
        // conflict, and no later statement can rebill a changed source scan.
        for batch in 0..2_u64 {
            let mut hidden = WriteBatch::new(R);
            for offset in 0..hidden_rows {
                hidden.create_vertex(
                    VId(u128::from(1000 + batch * 64 + offset)),
                    (2..2 + hidden_rows).map(LabelId).collect(),
                    vec![],
                );
            }
            db.write(commit, hidden).await.unwrap();
        }
        let frontier = db.frontier().unwrap();
        let published = db.vertices().unwrap();
        let result = owner.commit(&mut db).await;
        assert_eq!(txn.outstanding_obligations(), 0);
        match result {
            Ok(completion) => {
                if writing {
                    assert_eq!(completion.commit_seq().unwrap().0, frontier.0 + 1);
                    assert_eq!(
                        db.vertex(VId(1)).unwrap().unwrap().props,
                        vec![(P, CanonicalScalar::Int(8).into())]
                    );
                } else {
                    assert_eq!(
                        completion,
                        EmbeddedTxnCompletion::ReadClosed {
                            snapshot_seq: basis,
                            validated_through: frontier,
                        }
                    );
                    assert_eq!(db.vertices().unwrap(), published);
                }
                Some(clock_calls.load(Ordering::Relaxed))
            }
            Err(error) => {
                assert!(budget(&error), "unexpected completion error: {error:?}");
                assert_eq!(db.frontier().unwrap(), frontier);
                assert_eq!(
                    db.vertices().unwrap(),
                    published,
                    "the private prefix must abort"
                );
                None
            }
        }
    }

    run(async |commit, query, txn| {
        for writing in [false, true] {
            let mut low = 0;
            let mut high = 1_000_000;
            assert!(admits(commit, query, txn, writing, 1, high).await.is_some());
            while low < high {
                let middle = low + (high - low) / 2;
                if admits(commit, query, txn, writing, 1, middle)
                    .await
                    .is_some()
                {
                    high = middle;
                } else {
                    low = middle + 1;
                }
            }
            assert!(
                low > 0,
                "ordinary input and own-footprint work remain charged"
            );
            let clock_calls = admits(commit, query, txn, writing, 1, low).await.unwrap();
            for hidden_rows in [1, 16, 64] {
                assert_eq!(
                    admits(commit, query, txn, writing, hidden_rows, low).await,
                    Some(clock_calls),
                    "hidden cardinality cannot change signed work or clock sampling"
                );
                assert!(
                    admits(commit, query, txn, writing, hidden_rows, low - 1)
                        .await
                        .is_none()
                );
            }
        }
    });
}

#[test]
fn completion_rechecks_authority_after_private_validation_before_conflict_disclosure() {
    use fgdb_types::context::SimulationCheckpointProbe;
    run(async |commit, query, txn| {
        for conflict in [false, true] {
            for retire in [false, true] {
                let mut db = Database::open_memory(commit, keys()).await.unwrap();
                let mut seed = WriteBatch::new(R);
                seed.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(7))]);
                db.write(commit, seed).await.unwrap();
                let issuer = authority();
                let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
                let probe = Arc::new(SimulationCheckpointProbe::new(None));
                let checked = commit.with_checkpoint_probe(Arc::clone(&probe));
                let invalidate_after = AtomicU64::new(u64::MAX);
                let mut owner = db
                    .begin_authorized_write(
                        txn,
                        &checked,
                        &issuer,
                        &token,
                        "main",
                        policy(),
                        10,
                        || {
                            if probe.calls() as u64 > invalidate_after.load(Ordering::Relaxed) {
                                if retire {
                                    issuer.retire();
                                } else {
                                    return 1000;
                                }
                            }
                            NOW
                        },
                    )
                    .unwrap();
                owner
                    .read(
                        &mut db,
                        query,
                        &read("MATCH (n:Visible) RETURN n.p AS p"),
                        |_, _, _| Ok(()),
                    )
                    .unwrap();
                let mut concurrent = WriteBatch::new(R);
                for id in 100..116 {
                    concurrent.create_vertex(VId(id), vec![HIDDEN], vec![]);
                }
                if conflict {
                    concurrent.set_vertex_property(VId(1), P, Some(CanonicalScalar::Int(8)));
                }
                db.write(commit, concurrent).await.unwrap();
                let frontier = db.frontier().unwrap();
                let published = db.vertices().unwrap();
                // A read-only footprint adds no scalable logical work. Let the
                // two entry checks pass, then change authority only after host
                // validation has polled. No clock is needed inside that loop.
                invalidate_after.store(probe.calls() as u64 + 2, Ordering::Relaxed);
                let error = owner.commit(&mut db).await.unwrap_err();
                assert!(
                    matches!(
                        (&error, retire),
                        (WriteTxnError::Authorization(Error::AuthorityRetired), true)
                            | (WriteTxnError::Authorization(Error::Expired), false)
                    ),
                    "authority must precede clean acceptance and conflict disclosure: {error:?}"
                );
                assert_eq!(db.frontier().unwrap(), frontier);
                assert_eq!(db.vertices().unwrap(), published);
                assert_eq!(txn.outstanding_obligations(), 0);
            }
        }
    });
}

#[test]
fn retirement_and_expiry_during_output_admission_abort_before_returning_rows() {
    run(async |commit, query, txn| {
        for writing in [false, true] {
            for retire in [false, true] {
                let mut db = Database::open_memory(commit, keys()).await.unwrap();
                let issuer = authority();
                let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
                let now = Arc::new(AtomicU64::new(NOW));
                let clock = Arc::clone(&now);
                let before = db.frontier().unwrap();
                let mut owner = db
                    .begin_authorized_write(
                        txn,
                        commit,
                        &issuer,
                        &token,
                        "main",
                        policy(),
                        10,
                        move || clock.load(Ordering::Relaxed),
                    )
                    .unwrap();
                owner
                    .stage_chain(
                        &mut db,
                        query,
                        &chain("CREATE (n:Visible {p:1})"),
                        |_, _, _| Ok(()),
                    )
                    .unwrap();
                let mut admitted = false;
                let admit =
                    |rows: &[fgdb_gql::algebra::GraphValueRow],
                     _: &mut dyn FnMut(u64) -> Result<(), WriteTxnError>,
                     output: &mut dyn fgdb::AuthorizedWriteOutput| {
                        let [GraphValue::Vertex(vertex)] = rows[0].values() else {
                            panic!("vertex result")
                        };
                        assert_eq!(
                            output.metadata(
                                ElementId::Vertex(*vertex),
                                GraphElementMetadata::Properties,
                                &names(),
                            )?,
                            Some(
                                GraphValue::map(vec![(
                                    "p".into(),
                                    integer(if writing { 2 } else { 1 }),
                                )])
                                .unwrap()
                            )
                        );
                        admitted = true;
                        // Hydration succeeded, but authority ceased to be
                        // live before this successful host callback returned.
                        if retire {
                            issuer.retire();
                        } else {
                            now.store(1000, Ordering::Relaxed);
                        }
                        Ok(())
                    };
                let error = if writing {
                    owner.stage_chain(
                        &mut db,
                        query,
                        &chain("MATCH (n:Visible) SET n.p=2 RETURN n"),
                        admit,
                    )
                } else {
                    owner.read(&mut db, query, &read("MATCH (n:Visible) RETURN n"), admit)
                }
                .unwrap_err();
                assert!(admitted);
                assert!(has_error(&error, |error| match error {
                    WriteTxnError::Authorization(Error::AuthorityRetired) => retire,
                    WriteTxnError::Authorization(Error::Expired) => !retire,
                    _ => false,
                }));
                assert!(!owner.is_active());
                assert!(owner.statistics().is_none());
                assert!(matches!(
                    owner.commit(&mut db).await,
                    Err(WriteTxnError::Finished)
                ));
                assert!(db.vertices().unwrap().is_empty());
                assert_eq!(db.frontier().unwrap(), before);
                assert_eq!(txn.outstanding_obligations(), 0);
            }
        }
    });
}

#[test]
fn completion_retains_visible_conflicts_and_cancellation_inside_hidden_history() {
    use fgdb_types::context::SimulationCheckpointProbe;

    async fn attempt(
        commit: &CommitCx,
        query: &QueryCx,
        txn: &TxnCx,
        hidden_rows: u128,
        stop: Option<usize>,
        conflict: bool,
    ) -> (usize, usize) {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(R);
        seed.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(7))]);
        db.write(commit, seed).await.unwrap();
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
        let probe = Arc::new(SimulationCheckpointProbe::new(stop));
        let checked = commit.with_checkpoint_probe(Arc::clone(&probe));
        let mut owner = db
            .begin_authorized_write(txn, &checked, &issuer, &token, "main", policy(), 10, || NOW)
            .unwrap();
        owner
            .read(
                &mut db,
                query,
                &read("MATCH (n:Visible) RETURN n.p AS p"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        if conflict {
            owner
                .stage_chain(
                    &mut db,
                    query,
                    &chain("CREATE (:Visible {p:99})"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
        }
        let mut concurrent = WriteBatch::new(R);
        for id in 100..100 + hidden_rows {
            concurrent.create_vertex(VId(id), vec![HIDDEN], vec![]);
        }
        if conflict {
            concurrent.set_vertex_property(VId(1), P, Some(CanonicalScalar::Int(8)));
        }
        db.write(commit, concurrent).await.unwrap();
        let frontier = db.frontier().unwrap();
        let published = db.vertices().unwrap();
        let before = probe.calls();
        let result = owner.commit(&mut db).await;
        if stop.is_some() {
            assert!(matches!(result, Err(WriteTxnError::Interrupted(_))));
        } else if conflict {
            assert!(matches!(
                result,
                Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins {
                    law: "FG-LAW-FCW-READ-01",
                    ..
                }))
            ));
        } else {
            assert!(matches!(
                result.unwrap(),
                EmbeddedTxnCompletion::ReadClosed { .. }
            ));
        }
        assert_eq!(db.frontier().unwrap(), frontier);
        assert_eq!(
            db.vertices().unwrap(),
            published,
            "no private prefix may escape"
        );
        assert_eq!(txn.outstanding_obligations(), 0);
        (before, probe.calls())
    }

    run(async |commit, query, txn| {
        let small = attempt(commit, query, txn, 1, None, false).await;
        let large = attempt(commit, query, txn, 64, None, false).await;
        assert_eq!(small.0, large.0, "identical visible setup");
        assert!(
            large.1 > small.1 + 8,
            "private row traversal must keep polling"
        );
        // This checkpoint is later than the complete small-history run, yet
        // inside the large run's private traversal, before its fixed terminal
        // checks. An interrupted poll cannot become a successful read close.
        let interrupted = attempt(commit, query, txn, 64, Some(small.1 + 1), false).await;
        assert_eq!(interrupted.0, small.0);
        attempt(commit, query, txn, 64, None, true).await;
    });
}

#[test]
fn cancellation_after_output_admission_aborts_reads_writes_and_the_retained_prefix() {
    use fgdb_types::context::SimulationCheckpointProbe;
    run(async |commit, query, txn| {
        for writing in [false, true] {
            let mut output_checkpoint = None;
            for interrupt in [false, true] {
                let mut db = Database::open_memory(commit, keys()).await.unwrap();
                let issuer = authority();
                let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
                let before = db.frontier().unwrap();
                let mut owner = db
                    .begin_authorized_write(
                        txn,
                        commit,
                        &issuer,
                        &token,
                        "main",
                        policy(),
                        10,
                        || NOW,
                    )
                    .unwrap();
                owner
                    .stage_chain(
                        &mut db,
                        query,
                        &chain("CREATE (n:Visible {p:1})"),
                        |_, _, _| Ok(()),
                    )
                    .unwrap();
                let stop = if interrupt {
                    Some(output_checkpoint.expect("the successful run observes hydration") + 1)
                } else {
                    None
                };
                let probe = Arc::new(SimulationCheckpointProbe::new(stop));
                let query = query.with_checkpoint_probe(Arc::clone(&probe));
                let mut admitted = false;
                let mut calls_at_output = 0;
                let admit =
                    |rows: &[fgdb_gql::algebra::GraphValueRow],
                     _: &mut dyn FnMut(u64) -> Result<(), WriteTxnError>,
                     output: &mut dyn fgdb::AuthorizedWriteOutput| {
                        let [GraphValue::Vertex(vertex)] = rows[0].values() else {
                            panic!("vertex result")
                        };
                        assert!(
                            output
                                .metadata(
                                    ElementId::Vertex(*vertex),
                                    GraphElementMetadata::Properties,
                                    &names(),
                                )?
                                .is_some()
                        );
                        admitted = true;
                        calls_at_output = probe.calls();
                        Ok(())
                    };
                let result = if writing {
                    owner.stage_chain(
                        &mut db,
                        &query,
                        &chain("MATCH (n:Visible) SET n.p=2 RETURN n"),
                        admit,
                    )
                } else {
                    owner.read(&mut db, &query, &read("MATCH (n:Visible) RETURN n"), admit)
                };
                assert!(admitted, "interruption must follow successful hydration");
                if interrupt {
                    assert_eq!(Some(calls_at_output), output_checkpoint);
                    let error = result.unwrap_err();
                    assert!(has_error(&error, |error| matches!(
                        error,
                        WriteTxnError::Interrupted(_)
                    )));
                    assert!(!owner.is_active());
                    assert!(owner.statistics().is_none());
                    assert!(matches!(
                        owner.commit(&mut db).await,
                        Err(WriteTxnError::Finished)
                    ));
                } else {
                    assert_eq!(result.unwrap().value.len(), 1);
                    assert!(
                        probe.calls() > calls_at_output,
                        "output admission must be followed by a live cancellation check"
                    );
                    output_checkpoint = Some(calls_at_output);
                    owner.rollback();
                }
                assert!(db.vertices().unwrap().is_empty());
                assert_eq!(db.frontier().unwrap(), before);
                assert_eq!(txn.outstanding_obligations(), 0);
            }
        }
    });
}

#[test]
fn cancellation_of_a_later_statement_aborts_the_entire_owner() {
    use fgdb_types::context::SimulationCheckpointProbe;
    run(async |commit, query, txn| {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
        let mut owner = db
            .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
            .unwrap();
        owner
            .stage_chain(
                &mut db,
                query,
                &chain("CREATE (n:Visible {p:1})"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        let interrupted =
            query.with_checkpoint_probe(Arc::new(SimulationCheckpointProbe::new(Some(1))));
        let mut reached = false;
        let error = owner
            .read(
                &mut db,
                &interrupted,
                &read("MATCH (n:Visible) RETURN n"),
                |_, _, _| {
                    reached = true;
                    Ok(())
                },
            )
            .unwrap_err();
        assert!(has_error(&error, |e| matches!(
            e,
            WriteTxnError::Interrupted(_)
        )));
        assert!(!reached);
        assert!(!owner.is_active());
        assert!(matches!(
            owner.commit(&mut db).await,
            Err(WriteTxnError::Finished)
        ));
        assert!(db.vertices().unwrap().is_empty());
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[test]
fn preparation_uses_fresh_host_time_and_the_original_scope_without_publishing() {
    run(async |commit, query, txn| {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let calls = Arc::new(AtomicU64::new(0));
        let observed = Arc::clone(&calls);
        db.set_statement_clock(Some(fgdb::StatementClock::new(move |_| {
            let next = observed.fetch_add(1, Ordering::SeqCst) + 1;
            Some(
                fgdb_types::CanonicalTimestamp::offset_only(i128::from(next) * 1_000_000, 0)
                    .unwrap(),
            )
        })));
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
        let before = db.frontier().unwrap();
        let mut owner = db
            .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
            .unwrap();
        let text = "CREATE (n:Visible {p:datetime().epochMillis})";
        let untrusted = GqlParameters::new()
            .with_statement_time(
                fgdb_types::CanonicalTimestamp::offset_only(99_000_000, 0).unwrap(),
            )
            .unwrap();
        for expected in [1, 2] {
            let prepared = owner
                .prepare_statement(&db, query, text, &untrusted, |params, scope, work| {
                    assert!(scope.allows_label(L));
                    assert!(!scope.allows_label(HIDDEN));
                    assert!(scope.allows_property(P));
                    assert!(!scope.allows_property(SECRET));
                    assert_eq!(
                        params.statement_time(),
                        Some(
                            &fgdb_types::CanonicalTimestamp::offset_only(expected * 1_000_000, 0)
                                .unwrap(),
                        )
                    );
                    let declarations: Vec<_> = params.parameter_types().collect();
                    work(1)?;
                    let template =
                        PreparedGraphWriteChainText::prepare_statement_with_parameter_types(
                            text,
                            R,
                            &declarations,
                            |kind, name: &str| {
                                work(1).ok()?;
                                symbols(kind, name).filter(|symbol| match symbol {
                                    GraphSymbol::Label(id) => scope.allows_label(*id),
                                    GraphSymbol::Relation(id) => scope.allows_relation(*id),
                                    GraphSymbol::Property(id) => scope.allows_property(*id),
                                })
                            },
                        )
                        .map_err(|_| WriteTxnError::AuthorizedMutationRefused)?;
                    work(1)?;
                    template
                        .bind_parameters(params)
                        .map_err(|_| WriteTxnError::AuthorizedMutationRefused)
                })
                .unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), expected as u64);
            assert_eq!(db.frontier().unwrap(), before);
            owner
                .stage_chain(&mut db, query, &prepared, |_, _, _| Ok(()))
                .unwrap();
        }
        assert_eq!(owner.statistics().unwrap().completed_statements, 2);
        assert!(db.vertices().unwrap().is_empty());
        owner.commit(&mut db).await.unwrap();
        let mut values: Vec<_> = db
            .vertices()
            .unwrap()
            .into_iter()
            .map(|row| row.props)
            .collect();
        values.sort();
        assert_eq!(
            values,
            vec![
                vec![(P, CanonicalScalar::Int(1).into())],
                vec![(P, CanonicalScalar::Int(2).into())],
            ]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[test]
fn original_text_and_compiler_work_share_the_transaction_allowance() {
    run(async |commit, query, txn| {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
        let before = db.frontier().unwrap();
        let mut owner = db
            .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
            .unwrap();
        owner
            .stage_chain(
                &mut db,
                query,
                &chain("CREATE (n:Visible {p:1})"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        // Original ingress bytes are reserved before any parser or catalog
        // callback, even when most bytes are an ignorable comment.
        // Two prepares cost just over 950,000 of the signed 1,000,000 work
        // units. The third text alone then exceeds what remains.
        let text = format!("/*{}*/ RETURN 1", "x".repeat(60_000));
        for _ in 0..2 {
            owner
                .prepare_statement(&db, query, &text, &GqlParameters::new(), |_, _, work| {
                    work(415_000)
                })
                .unwrap();
        }
        let mut reached = false;
        let refused =
            owner.prepare_statement(&db, query, &text, &GqlParameters::new(), |_, _, _| {
                reached = true;
                Ok(())
            });
        assert!(matches!(
            refused,
            Err(WriteTxnError::Authorization(Error::LimitExceeded(
                fgdb_warden::LimitDimension::Work
            )))
        ));
        assert!(!reached);
        assert!(!owner.is_active());
        assert!(matches!(
            owner.commit(&mut db).await,
            Err(WriteTxnError::Finished)
        ));
        assert!(db.vertices().unwrap().is_empty());
        assert_eq!(db.frontier().unwrap(), before);
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[test]
fn preparation_errors_swallowed_meters_and_unwinds_abort_the_prefix() {
    run(async |commit, query, txn| {
        for fault in 0..5 {
            let mut db = Database::open_memory(commit, keys()).await.unwrap();
            let issuer = authority();
            let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
            let before = db.frontier().unwrap();
            let mut owner = db
                .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
                .unwrap();
            owner
                .stage_chain(
                    &mut db,
                    query,
                    &chain("CREATE (n:Visible {p:1})"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                owner.prepare_statement(
                    &db,
                    query,
                    "RETURN 1",
                    &GqlParameters::new(),
                    |_, _, work| {
                        match fault {
                            0 => return Err(WriteTxnError::AuthorizedMutationRefused),
                            1 => {
                                assert!(work(u64::MAX).is_err());
                            }
                            2 => assert!(issuer.retire()),
                            3 => {
                                assert!(work(u64::MAX).is_err());
                                return Err(WriteTxnError::AuthorizedMutationRefused);
                            }
                            _ => panic!("compiler callback failed"),
                        }
                        Ok(())
                    },
                )
            }));
            if fault == 4 {
                assert!(result.is_err());
            } else {
                let error = result.unwrap().unwrap_err();
                if matches!(fault, 1 | 3) {
                    assert!(matches!(
                        error,
                        WriteTxnError::Authorization(fgdb_warden::Error::LimitExceeded(
                            fgdb_warden::LimitDimension::Work
                        ))
                    ));
                }
            }
            assert!(!owner.is_active());
            assert!(matches!(
                owner.commit(&mut db).await,
                Err(WriteTxnError::Finished)
            ));
            assert!(db.vertices().unwrap().is_empty());
            assert_eq!(db.frontier().unwrap(), before);
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn preparation_refuses_zero_statements_forbidden_identity_and_foreign_handles_before_callbacks() {
    run(async |commit, query, txn| {
        let oversized = format!("/*{}*/ RETURN 1", "x".repeat(300_000));
        for fault in 0..4 {
            let mut db = Database::open_memory(commit, keys()).await.unwrap();
            let foreign = Database::open_memory(commit, keys()).await.unwrap();
            let issuer = authority();
            let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
            let mut owner = db
                .begin_authorized_write(
                    txn,
                    commit,
                    &issuer,
                    &token,
                    "main",
                    policy(),
                    if fault == 0 { 0 } else { 10 },
                    || NOW,
                )
                .unwrap();
            let text = match fault {
                1 => "MATCH (n) RETURN elementId(n)",
                3 => &oversized,
                _ => "RETURN 1",
            };
            let database = if fault == 2 { &foreign } else { &db };
            let mut reached = false;
            let error = owner
                .prepare_statement(database, query, text, &GqlParameters::new(), |_, _, _| {
                    reached = true;
                    Ok(())
                })
                .unwrap_err();
            assert!(!reached);
            assert!(match fault {
                0 => matches!(error, WriteTxnError::StatementLimit { limit: 0 }),
                1 | 3 => matches!(error, WriteTxnError::Authorization(Error::ScopeDenied)),
                _ => matches!(error, WriteTxnError::WrongDatabase),
            });
            assert!(!owner.is_active());
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn exact_aggregate_reads_include_staged_rows_without_narrowing_wide_sums_or_means() {
    run(async |commit, query, txn| {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
        let before = db.frontier().unwrap();
        let mut owner = db
            .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
            .unwrap();
        let count = aggregate("MATCH (n:Visible) RETURN count(*) AS c");
        let empty = owner
            .read_aggregate(&mut db, query, &count, |_, _, _| Ok(()))
            .unwrap();
        assert_eq!(empty.value.len(), 1);
        assert_eq!(empty.value[0].values()[0].as_count(), Some(0));
        owner.stage_chain(&mut db, query,
            &chain("CREATE (:Visible {p:1}), (:Visible {p:2}), (:Visible {p:9223372036854775807}), (:Visible {p:9223372036854775807})"),
            |_, _, _| Ok(())).unwrap();
        let exact =
            aggregate("MATCH (n:Visible) RETURN count(*) AS c, sum(n.p) AS s, avg(n.p) AS a");
        let result = owner
            .read_aggregate(&mut db, query, &exact, |rows, _, _| {
                assert_eq!(rows.len(), 1);
                Ok(())
            })
            .unwrap();
        let cells = result.value[0].values();
        let sum = i128::from(i64::MAX) * 2 + 3;
        assert_eq!(cells[0].as_count(), Some(4));
        assert_eq!(cells[1].as_integer(), Some(sum));
        let average = cells[2].as_average().unwrap();
        assert_eq!((average.numerator(), average.denominator()), (sum, 4));
        assert_eq!(owner.statistics().unwrap().completed_statements, 3);
        assert_eq!(owner.statistics().unwrap().selection.result_rows, 2);
        assert!(db.vertices().unwrap().is_empty());
        assert_eq!(db.frontier().unwrap(), before);
        owner.commit(&mut db).await.unwrap();
        assert_eq!(db.vertices().unwrap().len(), 4);
        assert_eq!(db.frontier().unwrap().0, before.0 + 1);
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[test]
fn aggregate_sources_preserve_masking_pipeline_filters_and_exact_staged_hydration() {
    run(async |commit, query, txn| {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(R);
        seed.create_vertex(VId(99), vec![HIDDEN], vec![(P, CanonicalScalar::Int(900))]);
        db.write(commit, seed).await.unwrap();
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
        let mut owner = db
            .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
            .unwrap();
        owner
            .stage_chain(
                &mut db,
                query,
                &chain("CREATE (:Visible {p:1}), (:Visible {p:2}), (:Visible {p:3})"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        let query_plan = aggregate(
            "MATCH (n) WITH n.p AS p WHERE p >= 2 RETURN count(*) AS c, sum(p) AS s, avg(p) AS a",
        );
        let result = owner
            .read_aggregate(&mut db, query, &query_plan, |_, _, _| Ok(()))
            .unwrap();
        assert_eq!(result.value.len(), 1);
        assert_eq!(result.value[0].values()[0].as_count(), Some(2));
        assert_eq!(result.value[0].values()[1].as_integer(), Some(5));
        let mean = result.value[0].values()[2].as_average().unwrap();
        assert_eq!((mean.numerator(), mean.denominator()), (5, 2));
        let collect = aggregate("MATCH (n) RETURN collect(n) AS nodes");
        owner
            .read_aggregate(&mut db, query, &collect, |rows, _, output| {
                let Some(GraphValue::List(nodes)) = rows[0].values()[0].as_value() else {
                    panic!("the native collection domain")
                };
                assert_eq!(nodes.len(), 3);
                let mut properties = Vec::new();
                for node in nodes.iter() {
                    let GraphValue::Vertex(vertex) = node else {
                        panic!("a collected vertex")
                    };
                    properties.push(
                        output
                            .metadata(
                                ElementId::Vertex(*vertex),
                                GraphElementMetadata::Properties,
                                &names(),
                            )?
                            .unwrap(),
                    );
                }
                properties.sort();
                assert_eq!(
                    properties,
                    [1, 2, 3]
                        .map(|value| GraphValue::map(vec![("p".into(), integer(value))]).unwrap())
                );
                Ok(())
            })
            .unwrap();
        owner.rollback();
        assert_eq!(db.vertices().unwrap().len(), 1);
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[test]
fn aggregate_output_refusals_and_cumulative_row_limits_abort_the_entire_prefix() {
    run(async |commit, query, txn| {
        for refusal in 0..3 {
            let mut db = Database::open_memory(commit, keys()).await.unwrap();
            let issuer = authority();
            let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
            let mut allowance = policy();
            if refusal == 0 {
                allowance.query = GqlQueryPolicy::new(100_000, 1, 1_000_000, 100_000);
            }
            let mut owner = db
                .begin_authorized_write(txn, commit, &issuer, &token, "main", allowance, 10, || NOW)
                .unwrap();
            owner
                .stage_chain(
                    &mut db,
                    query,
                    &chain("CREATE (:Visible {p:1})"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            let count = aggregate("MATCH (n:Visible) RETURN count(*) AS c");
            owner
                .read_aggregate(&mut db, query, &count, |_, _, _| Ok(()))
                .unwrap();
            let failed = owner.read_aggregate(&mut db, query, &count, |_, work, _| {
                match refusal {
                    1 => return Err(WriteTxnError::AuthorizedMutationRefused),
                    2 => {
                        assert!(work(u64::MAX).is_err());
                    }
                    _ => panic!("the second group must not pass cumulative row admission"),
                }
                Ok(())
            });
            assert!(failed.is_err());
            assert!(!owner.is_active());
            assert!(matches!(
                owner.commit(&mut db).await,
                Err(WriteTxnError::Finished)
            ));
            assert!(db.vertices().unwrap().is_empty());
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn aggregate_output_rechecks_authority_and_cancellation_before_returning_rows() {
    use fgdb_types::context::SimulationCheckpointProbe;
    run(async |commit, query, txn| {
        let mut output_checkpoint = None;
        for fault in 0..4 {
            let mut db = Database::open_memory(commit, keys()).await.unwrap();
            let issuer = authority();
            let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
            let now = Arc::new(AtomicU64::new(NOW));
            let clock = Arc::clone(&now);
            let before = db.frontier().unwrap();
            let mut owner = db
                .begin_authorized_write(
                    txn,
                    commit,
                    &issuer,
                    &token,
                    "main",
                    policy(),
                    10,
                    move || clock.load(Ordering::Relaxed),
                )
                .unwrap();
            owner
                .stage_chain(
                    &mut db,
                    query,
                    &chain("CREATE (:Visible {p:1})"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            let stop =
                (fault == 3).then(|| output_checkpoint.expect("the baseline observes output") + 1);
            let probe = Arc::new(SimulationCheckpointProbe::new(stop));
            let query = query.with_checkpoint_probe(Arc::clone(&probe));
            let mut observed = None;
            let result = owner.read_aggregate(
                &mut db,
                &query,
                &aggregate("MATCH (n:Visible) RETURN count(*) AS c"),
                |rows, _, _| {
                    assert_eq!(rows[0].values()[0].as_count(), Some(1));
                    observed = Some(probe.calls());
                    match fault {
                        1 => assert!(issuer.retire()),
                        2 => now.store(1000, Ordering::Relaxed),
                        _ => {}
                    }
                    Ok(())
                },
            );
            assert!(observed.is_some(), "the aggregate reached output admission");
            if fault == 0 {
                result.unwrap();
                output_checkpoint = observed;
                assert!(probe.calls() > observed.unwrap());
                owner.rollback();
            } else {
                let error = result.unwrap_err();
                assert!(has_error(&error, |error| match error {
                    WriteTxnError::Authorization(Error::AuthorityRetired) => fault == 1,
                    WriteTxnError::Authorization(Error::Expired) => fault == 2,
                    WriteTxnError::Interrupted(_) => fault == 3,
                    _ => false,
                }));
                if fault == 3 {
                    assert_eq!(observed, output_checkpoint);
                }
                assert!(!owner.is_active());
                assert!(matches!(
                    owner.commit(&mut db).await,
                    Err(WriteTxnError::Finished)
                ));
            }
            assert!(db.vertices().unwrap().is_empty());
            assert_eq!(db.frontier().unwrap(), before);
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn direct_graph_collections_preserve_plan_order_parallel_paths_and_masked_staged_values() {
    run(async |commit, query, txn| {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let before = db.write(commit, graph_collection_seed(true)).await.unwrap();
        let vertices = db.vertices().unwrap();
        let edges = db.edges().unwrap();
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
        let mut owner = db
            .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 20, || NOW)
            .unwrap();
        let collection = graph_collection(GRAPH_COLLECTION);
        assert!(
            collection
                .input_pattern()
                .plan()
                .requires_identified_edges()
        );
        assert!(!collection.answers_identified_edges_from_topology());
        let selected = owner
            .read_graph_aggregate(&mut db, query, &collection, |_, _, _| Ok(()))
            .unwrap();
        // Default DIFFERENT EDGES materializes complete canonical rows before
        // COLLECT visits them, preserving both parallel-edge occurrences.
        check_graph_collection(&selected.value, &[10, 30, 30], &[10, 30]);
        assert_eq!(
            collected(&selected.value[0], 2),
            [
                GraphValue::Vertex(VId(4)),
                GraphValue::Vertex(VId(3)),
                GraphValue::Vertex(VId(3)),
            ],
        );
        let repeatable = graph_collection(
            "MATCH REPEATABLE ELEMENTS (a:Visible {p:0})-[:R]->(b)-[:R]->(c) \
             RETURN collect(c.p) AS values,collect(DISTINCT c.p) AS unique,collect(c) AS nodes",
        );
        assert!(
            !repeatable
                .input_pattern()
                .plan()
                .requires_identified_edges()
        );
        let selected = owner
            .read_graph_aggregate(&mut db, query, &repeatable, |_, _, _| Ok(()))
            .unwrap();
        // Without edge identity constraints the binding visitor keeps native
        // traversal order, which differs from sorting projected properties.
        check_graph_collection(&selected.value, &[30, 30, 10], &[30, 10]);
        assert_eq!(
            collected(&selected.value[0], 2),
            [
                GraphValue::Vertex(VId(3)),
                GraphValue::Vertex(VId(3)),
                GraphValue::Vertex(VId(4)),
            ],
        );
        let paths = graph_collection(
            "MATCH route=(a:Visible {p:0})-[:R]->(b)-[:R]->(c) RETURN collect(route) AS routes",
        );
        assert!(paths.input_pattern().plan().requires_identified_edges());
        let path = |last, target| {
            GraphValue::Path(fgdb_gql::algebra::GraphPath::new(
                VId(1),
                Box::new([
                    (fgdb_types::EId(10), VId(2)),
                    (fgdb_types::EId(last), VId(target)),
                ]),
            ))
        };
        let selected = owner
            .read_graph_aggregate(&mut db, query, &paths, |_, _, _| Ok(()))
            .unwrap();
        assert_eq!(
            collected(&selected.value[0], 0),
            [path(11, 3), path(12, 3), path(13, 4)],
        );

        owner
            .stage_chain(
                &mut db,
                query,
                &chain("MATCH (n:Visible {p:10}) SET n.p=20"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        let mut complete_names = names();
        complete_names.insert_label(HIDDEN, "Hidden");
        complete_names.insert_property(SECRET, "secret");
        owner
            .read_graph_aggregate(&mut db, query, &collection, |rows, _, output| {
                check_graph_collection(rows, &[20, 30, 30], &[20, 30]);
                for (node, value) in collected(&rows[0], 2).iter().zip([20, 30, 30]) {
                    let GraphValue::Vertex(vertex) = node else {
                        panic!("a collected endpoint")
                    };
                    assert_eq!(
                        output.metadata(
                            ElementId::Vertex(*vertex),
                            GraphElementMetadata::Properties,
                            &complete_names,
                        )?,
                        Some(GraphValue::map(vec![("p".into(), integer(value))]).unwrap()),
                    );
                    assert_eq!(
                        output.metadata(
                            ElementId::Vertex(*vertex),
                            GraphElementMetadata::Labels,
                            &complete_names,
                        )?,
                        Some(GraphValue::List(
                            vec![GraphValue::Scalar(
                                CanonicalScalar::ucs_basic_text("Visible").unwrap(),
                            )]
                            .into(),
                        )),
                    );
                }
                Ok(())
            })
            .unwrap();
        owner
            .stage_chain(
                &mut db,
                query,
                &chain("MATCH (b)-[r:R]->(c) WHERE r.p=12 DELETE r"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        let selected = owner
            .read_graph_aggregate(&mut db, query, &collection, |_, _, _| Ok(()))
            .unwrap();
        check_graph_collection(&selected.value, &[20, 30], &[20, 30]);
        assert_eq!(
            collected(&selected.value[0], 2),
            [GraphValue::Vertex(VId(4)), GraphValue::Vertex(VId(3))],
        );
        let selected = owner
            .read_graph_aggregate(&mut db, query, &paths, |_, _, _| Ok(()))
            .unwrap();
        assert_eq!(collected(&selected.value[0], 0), [path(11, 3), path(13, 4)]);
        assert_eq!(db.frontier().unwrap(), before);
        assert_eq!(db.vertices().unwrap(), vertices);
        assert_eq!(db.edges().unwrap(), edges);
        assert!(matches!(
            owner.commit(&mut db).await.unwrap(),
            EmbeddedTxnCompletion::WriteCommitted { commit_seq } if commit_seq.0 == before.0 + 1,
        ));
        assert_eq!(db.edges().unwrap().len(), edges.len() - 1);
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[test]
fn direct_graph_aggregate_empty_and_zero_page_reads_retain_phantoms_before_any_write() {
    run(async |commit, query, txn| {
        for advance_before_read in [false, true] {
            for zero_page in [false, true] {
                for write_after_read in [false, true] {
                    let mut db = Database::open_memory(commit, keys()).await.unwrap();
                    db.write(commit, graph_collection_seed(false))
                        .await
                        .unwrap();
                    let issuer = authority();
                    let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
                    let mut owner = db
                        .begin_authorized_write(
                            txn,
                            commit,
                            &issuer,
                            &token,
                            "main",
                            policy(),
                            10,
                            || NOW,
                        )
                        .unwrap();
                    let mut phantom = WriteBatch::new(R);
                    phantom.add_edge(fgdb_types::EId(90), VId(2), VId(3), vec![]);
                    if advance_before_read {
                        db.write(commit, phantom.clone()).await.unwrap();
                    }
                    let text = if zero_page {
                        format!("{GRAPH_COLLECTION} LIMIT 0")
                    } else {
                        GRAPH_COLLECTION.into()
                    };
                    let result = owner
                        .read_graph_aggregate(
                            &mut db,
                            query,
                            &graph_collection(&text),
                            |_, _, _| Ok(()),
                        )
                        .unwrap();
                    if zero_page {
                        assert!(result.value.is_empty());
                    } else {
                        check_graph_collection(&result.value, &[], &[]);
                    }
                    assert!(result.rows.snapshot_records > 0);
                    if write_after_read {
                        owner
                            .stage_chain(
                                &mut db,
                                query,
                                &chain("CREATE (:Visible {p:700})"),
                                |_, _, _| Ok(()),
                            )
                            .unwrap();
                    }
                    if !advance_before_read {
                        db.write(commit, phantom).await.unwrap();
                    }
                    let frontier = db.frontier().unwrap();
                    let vertices = db.vertices().unwrap();
                    let edges = db.edges().unwrap();
                    assert!(matches!(
                        owner.commit(&mut db).await.unwrap_err(),
                        WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins {
                            law: "FG-LAW-FCW-READ-01",
                            ..
                        }),
                    ));
                    assert_eq!(db.frontier().unwrap(), frontier);
                    assert_eq!(db.vertices().unwrap(), vertices);
                    assert_eq!(db.edges().unwrap(), edges);
                    assert_eq!(vertices.len(), 5, "the private CREATE cannot escape");
                    assert_eq!(txn.outstanding_obligations(), 0);
                }
            }
        }
    });
}

#[test]
fn direct_graph_aggregates_keep_the_original_basis_after_a_conflicting_advance() {
    run(async |commit, query, txn| {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let basis = db.write(commit, graph_collection_seed(true)).await.unwrap();
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
        let mut owner = db
            .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
            .unwrap();
        let mut concurrent = WriteBatch::new(R);
        concurrent.set_vertex_property(VId(3), P, Some(CanonicalScalar::Int(31)));
        let frontier = db.write(commit, concurrent).await.unwrap();
        let published = db.vertices().unwrap();
        let collection = graph_collection(GRAPH_COLLECTION);
        let result = owner
            .read_graph_aggregate(&mut db, query, &collection, |_, _, _| Ok(()))
            .unwrap();
        check_graph_collection(&result.value, &[10, 30, 30], &[10, 30]);
        owner
            .stage_chain(
                &mut db,
                query,
                &chain("MATCH (n:Visible {p:10}) SET n.p=20"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        let result = owner
            .read_graph_aggregate(&mut db, query, &collection, |_, _, _| Ok(()))
            .unwrap();
        check_graph_collection(&result.value, &[20, 30, 30], &[20, 30]);
        assert_eq!(owner.basis(), basis);
        assert_eq!(db.vertices().unwrap(), published);
        assert!(matches!(
            owner.commit(&mut db).await.unwrap_err(),
            WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins {
                law: "FG-LAW-FCW-READ-01",
                ..
            }),
        ));
        assert_eq!(db.frontier().unwrap(), frontier);
        assert_eq!(db.vertices().unwrap(), published);
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[test]
fn direct_graph_aggregate_source_work_scratch_and_rows_share_the_transaction_allowance() {
    run(async |commit, query, txn| {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let frontier = db.write(commit, graph_collection_seed(true)).await.unwrap();
        let published = db.vertices().unwrap();
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
        let collection = graph_collection(GRAPH_COLLECTION);
        let update = chain("MATCH (n:Visible {p:10}) SET n.p=20");
        let mut baseline = db
            .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
            .unwrap();
        baseline
            .stage_chain(&mut db, query, &update, |_, _, _| Ok(()))
            .unwrap();
        let first = baseline
            .read_graph_aggregate(&mut db, query, &collection, |_, _, _| Ok(()))
            .unwrap();
        let second = baseline
            .read_graph_aggregate(&mut db, query, &collection, |_, _, _| Ok(()))
            .unwrap();
        assert!(second.rows.snapshot_records > first.rows.snapshot_records);
        assert!(second.evaluator.work_units > first.evaluator.work_units);
        assert!(second.evaluator.scratch_entries > first.evaluator.scratch_entries);
        baseline.rollback();

        // Reuse measured deterministic native costs, including the preceding
        // staged write. A full allowance succeeds exactly; the first accepted
        // prefix's ceiling cannot be issued afresh for the following read.
        for dimension in 0..5 {
            for full in [false, true] {
                let mut allowance = policy();
                let mut signed = grant(Rights::ReadWrite);
                let boundary = if full { &second } else { &first };
                let mut source = 100_000;
                let mut rows = 100;
                let mut work = 1_000_000;
                let mut scratch = 100_000;
                match dimension {
                    0 => source = boundary.rows.snapshot_records,
                    1 => work = boundary.evaluator.work_units,
                    2 => scratch = boundary.evaluator.scratch_entries,
                    3 => rows = if full { 2 } else { 1 },
                    4 => signed.limits.max_rows = if full { 2 } else { 1 },
                    _ => unreachable!(),
                }
                allowance.query = GqlQueryPolicy::new(source, rows, work, scratch);
                let token = issuer.issue_at(&signed, NOW).unwrap();
                let mut owner = db
                    .begin_authorized_write(
                        txn,
                        commit,
                        &issuer,
                        &token,
                        "main",
                        allowance,
                        10,
                        || NOW,
                    )
                    .unwrap();
                owner
                    .stage_chain(&mut db, query, &update, |_, _, _| Ok(()))
                    .unwrap();
                let accepted = owner
                    .read_graph_aggregate(&mut db, query, &collection, |_, _, _| Ok(()))
                    .unwrap();
                check_graph_collection(&accepted.value, &[20, 30, 30], &[20, 30]);
                let mut output_reached = false;
                let result = owner.read_graph_aggregate(&mut db, query, &collection, |_, _, _| {
                    output_reached = true;
                    Ok(())
                });
                if full {
                    let result = result.unwrap();
                    check_graph_collection(&result.value, &[20, 30, 30], &[20, 30]);
                    assert!(output_reached);
                    assert_eq!(owner.statistics().unwrap().selection.result_rows, 2);
                    owner.rollback();
                } else {
                    let error = result.unwrap_err();
                    assert!(!output_reached);
                    match (&error, dimension) {
                        (fgdb_gql::GqlQueryError::Rows(exceeded), 0) => assert_eq!(
                            exceeded.dimension,
                            fgdb_gql::GqlBudgetDimension::SnapshotRecords,
                        ),
                        (fgdb_gql::GqlQueryError::Evaluator(exceeded), 1) => {
                            assert_eq!(exceeded.dimension, fgdb_gql::GlaLimitDimension::WorkUnits,)
                        }
                        (fgdb_gql::GqlQueryError::Evaluator(exceeded), 2) => assert_eq!(
                            exceeded.dimension,
                            fgdb_gql::GlaLimitDimension::ScratchEntries,
                        ),
                        (fgdb_gql::GqlQueryError::Rows(exceeded), 3) => {
                            assert_eq!(exceeded.dimension, fgdb_gql::GqlBudgetDimension::ResultRows,)
                        }
                        (_, 4) => assert!(has_error(&error, |error| matches!(
                            error,
                            WriteTxnError::Authorization(Error::LimitExceeded(
                                fgdb_warden::LimitDimension::Rows,
                            )),
                        ))),
                        _ => {
                            panic!("wrong cumulative refusal for dimension {dimension}: {error:?}")
                        }
                    }
                    assert!(!owner.is_active());
                    assert!(matches!(
                        owner.commit(&mut db).await,
                        Err(WriteTxnError::Finished),
                    ));
                }
                assert_eq!(db.frontier().unwrap(), frontier);
                assert_eq!(db.vertices().unwrap(), published);
                assert_eq!(txn.outstanding_obligations(), 0);
            }
        }
    });
}

#[test]
fn direct_graph_aggregate_live_and_output_failures_abort_the_complete_staged_prefix() {
    use fgdb_types::context::SimulationCheckpointProbe;
    run(async |commit, query, txn| {
        let mut output_checkpoint = None;
        for fault in 0..8 {
            let mut db = Database::open_memory(commit, keys()).await.unwrap();
            let frontier = db.write(commit, graph_collection_seed(true)).await.unwrap();
            let published = db.vertices().unwrap();
            let issuer = authority();
            let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
            let now = Arc::new(AtomicU64::new(NOW));
            let clock = Arc::clone(&now);
            let mut owner = db
                .begin_authorized_write(
                    txn,
                    commit,
                    &issuer,
                    &token,
                    "main",
                    policy(),
                    10,
                    move || clock.load(Ordering::Relaxed),
                )
                .unwrap();
            owner
                .stage_chain(
                    &mut db,
                    query,
                    &chain("MATCH (n:Visible {p:10}) SET n.p=20"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            let stop = match fault {
                5 => Some(1),
                6 => Some(output_checkpoint.expect("the baseline observes output") / 2),
                7 => Some(output_checkpoint.expect("the baseline observes output") + 1),
                _ => None,
            };
            let probe = Arc::new(SimulationCheckpointProbe::new(stop));
            let governed = query.with_checkpoint_probe(Arc::clone(&probe));
            let mut observed = None;
            let result = owner.read_graph_aggregate(
                &mut db,
                &governed,
                &graph_collection(GRAPH_COLLECTION),
                |rows, work, _| {
                    check_graph_collection(rows, &[20, 30, 30], &[20, 30]);
                    observed = Some(probe.calls());
                    match fault {
                        1 => return Err(WriteTxnError::AuthorizedMutationRefused),
                        2 => assert!(work(u64::MAX).is_err()),
                        3 => now.store(1000, Ordering::Relaxed),
                        4 => assert!(issuer.retire()),
                        _ => {}
                    }
                    Ok(())
                },
            );
            if fault == 0 {
                result.unwrap();
                assert!(observed.unwrap() > 2);
                output_checkpoint = observed;
                assert!(probe.calls() > observed.unwrap());
                owner.rollback();
            } else {
                let error = result.unwrap_err();
                if fault == 2 {
                    // The output meter latches a swallowed refusal; a host
                    // callback cannot reactivate the native workspace.
                    assert!(has_error(&error, |error| matches!(
                        error,
                        WriteTxnError::AuthorizedMutationRefused,
                    )));
                } else {
                    assert!(has_error(&error, |error| match error {
                        WriteTxnError::AuthorizedMutationRefused => fault == 1,
                        WriteTxnError::Authorization(Error::Expired) => fault == 3,
                        WriteTxnError::Authorization(Error::AuthorityRetired) => fault == 4,
                        WriteTxnError::Interrupted(_) => fault >= 5,
                        _ => false,
                    }));
                }
                if matches!(fault, 5 | 6) {
                    assert!(observed.is_none());
                } else {
                    assert_eq!(observed, output_checkpoint);
                }
                assert!(!owner.is_active());
                assert!(matches!(
                    owner.commit(&mut db).await,
                    Err(WriteTxnError::Finished),
                ));
            }
            assert_eq!(db.frontier().unwrap(), frontier);
            assert_eq!(db.vertices().unwrap(), published);
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn direct_graph_aggregate_authorization_and_source_ownership_precede_empty_data() {
    run(async |commit, query, txn| {
        for refused in 0..3 {
            let mut db = Database::open_memory(commit, keys()).await.unwrap();
            let frontier = db
                .write(commit, graph_collection_seed(false))
                .await
                .unwrap();
            let published = db.vertices().unwrap();
            let issuer = authority();
            let rights = if refused == 0 {
                Rights::Write
            } else {
                Rights::ReadWrite
            };
            let token = issuer.issue_at(&grant(rights), NOW).unwrap();
            let mut allowance = policy();
            allowance.query = GqlQueryPolicy::new(0, 100, 1_000_000, 100_000);
            let mut owner = db
                .begin_authorized_write(txn, commit, &issuer, &token, "main", allowance, 10, || NOW)
                .unwrap();
            let statement = match refused {
                0 => graph_collection(GRAPH_COLLECTION),
                1 => graph_collection(
                    "MATCH (a:Visible {p:0})-[:R]->(b)-[:R]->(c) RETURN collect(c.secret) AS hidden",
                ),
                2 => fgdb_gql::PreparedGraphAggregate::prepare_relation(
                    read("MATCH (n:Visible) RETURN n.p AS p"),
                    &[],
                    &[fgdb_gql::GraphAggregate::count_rows("count")],
                    0,
                    None,
                )
                .unwrap(),
                _ => unreachable!(),
            };
            let error = owner
                .read_graph_aggregate(&mut db, query, &statement, |_, _, _| {
                    panic!("an unadmitted definition cannot issue output")
                })
                .unwrap_err();
            assert!(
                !matches!(error, fgdb_gql::GqlQueryError::Rows(_)),
                "definition refusal must precede the zero source allowance: {error:?}",
            );
            if refused < 2 {
                assert!(has_error(&error, |error| matches!(
                    error,
                    WriteTxnError::Authorization(Error::PermissionDenied) if refused == 0,
                ) || matches!(
                    error,
                    WriteTxnError::Authorization(Error::ScopeDenied) if refused == 1,
                )));
            } else {
                assert!(has_error(&error, |error| matches!(
                    error,
                    WriteTxnError::UnsupportedAtomicMutation,
                )));
            }
            assert!(!owner.is_active());
            assert!(matches!(
                owner.commit(&mut db).await,
                Err(WriteTxnError::Finished),
            ));
            assert_eq!(db.frontier().unwrap(), frontier);
            assert_eq!(db.vertices().unwrap(), published);
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn catalog_calls_use_the_same_scope_in_explicit_rows_and_aggregate_sources() {
    run(async |commit, query, txn| {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
        let mut owner = db
            .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
            .unwrap();
        let statement = fgdb_gql::PreparedGraphSetText::prepare_with_parameter_types_and_resolver(
            "CALL db.labels()",
            &[],
            &mut Catalog,
        )
        .unwrap()
        .bind_parameters(&GqlParameters::new())
        .unwrap();
        let rows = owner
            .read(&mut db, query, &statement, |_, _, _| Ok(()))
            .unwrap();
        assert_eq!(rows.value.len(), 1);
        assert_eq!(
            rows.value[0].values(),
            &[GraphValue::Scalar(
                CanonicalScalar::ucs_basic_text("Visible").unwrap()
            )]
        );
        assert_eq!(rows.rows.snapshot_records, 0);
        let count = aggregate("CALL db.labels() YIELD label RETURN count(*) AS c");
        let result = owner
            .read_aggregate(&mut db, query, &count, |_, _, _| Ok(()))
            .unwrap();
        assert_eq!(result.value[0].values()[0].as_count(), Some(1));
        owner.rollback();
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[test]
fn canonical_parameter_bytes_accumulate_and_refusal_aborts_the_unpublished_prefix() {
    run(async |commit, query, txn| {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let clock_calls = Arc::new(AtomicU64::new(0));
        let observed = Arc::clone(&clock_calls);
        db.set_statement_clock(Some(fgdb::StatementClock::new(move |_| {
            observed.fetch_add(1, Ordering::SeqCst);
            Some(fgdb_types::CanonicalTimestamp::offset_only(1_000_000, 0).unwrap())
        })));
        let issuer = authority();
        let mut scope = grant(Rights::ReadWrite);
        scope.limits.max_work = 6000;
        let token = issuer.issue_at(&scope, NOW).unwrap();
        let before = db.frontier().unwrap();
        let mut owner = db
            .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
            .unwrap();
        owner
            .stage_chain(
                &mut db,
                query,
                &chain("CREATE (n:Visible {p:1})"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        let text = "CREATE (n:Visible {p:datetime().epochMillis})";
        let parameters = GqlParameters::new()
            .with_text("unused", &"雪".repeat(1000))
            .unwrap();
        // One original transcript fits after staging; two do not. No native
        // operation reads the unused value, so only ingress can impose this bill.
        owner
            .prepare_statement(&db, query, text, &parameters, |params, _, work| {
                assert!(params.statement_time().is_some());
                work(1)
            })
            .unwrap();
        assert_eq!(clock_calls.load(Ordering::SeqCst), 1);
        let mut reached = false;
        let error = owner
            .prepare_statement(&db, query, text, &parameters, |_, _, _| {
                reached = true;
                Ok(())
            })
            .unwrap_err();
        assert!(matches!(
            error,
            WriteTxnError::Authorization(Error::LimitExceeded(fgdb_warden::LimitDimension::Work))
        ));
        assert!(!reached);
        assert_eq!(
            clock_calls.load(Ordering::SeqCst),
            1,
            "input admission precedes the second host clock capture"
        );
        assert!(!owner.is_active());
        assert!(matches!(
            owner.commit(&mut db).await,
            Err(WriteTxnError::Finished)
        ));
        assert!(db.vertices().unwrap().is_empty());
        assert_eq!(db.frontier().unwrap(), before);
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

fn savepoint_control(text: &str) -> PreparedGraphTransactionControl {
    PreparedGraphTransactionControl::prepare(text)
        .unwrap()
        .unwrap()
}

#[test]
fn savepoints_restore_deleted_metadata_nested_prefixes_and_one_atomic_commit() {
    run(async |commit, query, txn| {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let issuer = authority();
        let stage_deletion = |db: &mut Database<fgdb::MemVfs>, scope: &Grant| {
            let token = issuer.issue_at(scope, NOW).unwrap();
            let mut owner = db
                .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 20, || NOW)
                .unwrap();
            owner
                .stage_chain(
                    db,
                    query,
                    &chain("CREATE (a:Visible {p:1})-[:R]->(b:Visible {p:2})"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            owner
                .control(
                    db,
                    query,
                    &savepoint_control("SAVEPOINT kept"),
                    |rows, _, _| {
                        assert!(rows.is_empty());
                        Ok(())
                    },
                )
                .unwrap();
            let result = owner.stage_chain(
                db,
                query,
                &chain("MATCH (n:Visible {p:1}) DETACH DELETE n"),
                |_, _, _| Ok(()),
            );
            (owner, result)
        };
        let mut scope = grant(Rights::ReadWrite);
        let (refused, result) = stage_deletion(&mut db, &scope);
        assert!(has_error(&result.unwrap_err(), |error| matches!(
            error,
            WriteTxnError::Authorization(Error::ScopeDenied)
        )));
        assert!(matches!(
            refused.commit(&mut db).await,
            Err(WriteTxnError::Finished)
        ));
        assert_eq!(db.frontier().unwrap().0, 0);
        assert!(db.vertices().unwrap().is_empty());
        assert!(db.edges().unwrap().is_empty());
        assert_eq!(txn.outstanding_obligations(), 0);

        scope.labels = Scope::All;
        scope.relations = Scope::All;
        scope.properties = Scope::All;
        let (mut owner, result) = stage_deletion(&mut db, &scope);
        result.unwrap();
        let remaining = owner
            .read(
                &mut db,
                query,
                &read("MATCH (n:Visible) RETURN n.p AS p"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        let [survivor] = remaining.value.as_slice() else {
            panic!("only the second provisional vertex should survive DETACH DELETE")
        };
        assert_eq!(survivor.values(), &[integer(2)]);
        assert!(
            owner
                .read(
                    &mut db,
                    query,
                    &read("MATCH (a:Visible)-[:R]->(b:Visible) RETURN a, b"),
                    |_, _, _| Ok(())
                )
                .unwrap()
                .value
                .is_empty()
        );
        owner
            .control(
                &mut db,
                query,
                &savepoint_control("SAVEPOINT younger"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        owner
            .stage_chain(
                &mut db,
                query,
                &chain("CREATE (:Visible {p:3})"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        owner
            .control(
                &mut db,
                query,
                &savepoint_control("ROLLBACK TO kept"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        owner
            .read(
                &mut db,
                query,
                &read("MATCH (n:Visible) RETURN n ORDER BY n.p"),
                |rows, _, output| {
                    assert_eq!(rows.len(), 2);
                    for (row, expected) in rows.iter().zip([1, 2]) {
                        let [GraphValue::Vertex(vertex)] = row.values() else {
                            panic!("vertex result")
                        };
                        assert_eq!(
                            output.metadata(
                                ElementId::Vertex(*vertex),
                                GraphElementMetadata::Properties,
                                &names()
                            )?,
                            Some(GraphValue::map(vec![("p".into(), integer(expected))]).unwrap())
                        );
                    }
                    Ok(())
                },
            )
            .unwrap();
        // Releasing a shadowing name reveals the older saved prefix.
        owner
            .control(
                &mut db,
                query,
                &savepoint_control("SAVEPOINT kept"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        owner
            .stage_chain(
                &mut db,
                query,
                &chain("MATCH (n:Visible {p:1}) SET n.p=10"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        owner
            .control(
                &mut db,
                query,
                &savepoint_control("RELEASE kept"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        owner
            .control(
                &mut db,
                query,
                &savepoint_control("ROLLBACK TO kept"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        owner
            .stage_chain(
                &mut db,
                query,
                &chain("MATCH (n:Visible {p:1}) SET n.p=9"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        assert!(db.vertices().unwrap().is_empty());
        assert!(matches!(owner.commit(&mut db).await.unwrap(),
            EmbeddedTxnCompletion::WriteCommitted { commit_seq } if commit_seq.0 == 1));
        let vertices = db.vertices().unwrap();
        assert_eq!(vertices.len(), 2);
        for expected in [2, 9] {
            assert!(vertices.iter().any(|vertex| {
                vertex
                    .props
                    .contains(&(P, CanonicalScalar::Int(expected).into()))
            }));
        }
        assert_eq!(db.edges().unwrap().len(), 1);
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[test]
fn savepoint_controls_preserve_successful_write_classification_and_consumed_limits() {
    run(async |commit, query, txn| {
        for written in [false, true] {
            let mut db = Database::open_memory(commit, keys()).await.unwrap();
            let issuer = authority();
            let token = issuer.issue_at(&grant(Rights::Write), NOW).unwrap();
            let mut owner = db
                .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
                .unwrap();
            owner
                .control(
                    &mut db,
                    query,
                    &savepoint_control("SAVEPOINT empty"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            if written {
                owner
                    .stage_chain(
                        &mut db,
                        query,
                        &chain("CREATE (:Visible {p:1})"),
                        |_, _, _| Ok(()),
                    )
                    .unwrap();
            }
            owner
                .control(
                    &mut db,
                    query,
                    &savepoint_control("ROLLBACK TO empty"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            owner
                .control(
                    &mut db,
                    query,
                    &savepoint_control("RELEASE empty"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            let completion = owner.commit(&mut db).await.unwrap();
            assert_eq!(
                matches!(completion, EmbeddedTxnCompletion::WriteCommitted { .. }),
                written
            );
            assert_eq!(db.frontier().unwrap().0, u64::from(written));
            assert!(db.vertices().unwrap().is_empty());
            assert_eq!(txn.outstanding_obligations(), 0);
        }
        for statement_limit in [3, 10] {
            let mut db = Database::open_memory(commit, keys()).await.unwrap();
            let issuer = authority();
            let token = issuer.issue_at(&grant(Rights::Write), NOW).unwrap();
            let bounded = GraphInsertPolicy::new(policy().query, 1, 100).with_mutation_limit(100);
            let mut owner = db
                .begin_authorized_write(
                    txn,
                    commit,
                    &issuer,
                    &token,
                    "main",
                    bounded,
                    statement_limit,
                    || NOW,
                )
                .unwrap();
            owner
                .control(
                    &mut db,
                    query,
                    &savepoint_control("SAVEPOINT empty"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            owner
                .stage_chain(
                    &mut db,
                    query,
                    &chain("CREATE (:Visible {p:1})"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            let used = owner.statistics().unwrap();
            owner
                .control(
                    &mut db,
                    query,
                    &savepoint_control("ROLLBACK TO empty"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            let restored = owner.statistics().unwrap();
            assert_eq!(restored.created_vertices, 1);
            assert_eq!(restored.completed_statements, 3);
            assert!(restored.evaluator.work_units > used.evaluator.work_units);
            assert!(restored.evaluator.scratch_entries >= used.evaluator.scratch_entries);
            assert!(
                owner
                    .stage_chain(
                        &mut db,
                        query,
                        &chain("CREATE (:Visible {p:2})"),
                        |_, _, _| Ok(())
                    )
                    .is_err()
            );
            assert!(!owner.is_active());
            assert!(db.vertices().unwrap().is_empty());
            assert_eq!(db.frontier().unwrap().0, 0);
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn savepoint_controls_abort_unknown_names_and_late_authority_failures() {
    run(async |commit, query, txn| {
        for failure in 0..4 {
            let mut db = Database::open_memory(commit, keys()).await.unwrap();
            let issuer = authority();
            let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
            let now = AtomicU64::new(NOW);
            let mut owner = db
                .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || {
                    now.load(Ordering::Relaxed)
                })
                .unwrap();
            owner
                .stage_chain(
                    &mut db,
                    query,
                    &chain("CREATE (:Visible {p:1})"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            let control = savepoint_control(if failure == 0 {
                "ROLLBACK TO absent"
            } else {
                "SAVEPOINT kept"
            });
            let mut admitted = false;
            let error = owner
                .control(&mut db, query, &control, |_, work, _| {
                    admitted = true;
                    match failure {
                        1 => now.store(1001, Ordering::Relaxed),
                        2 => assert!(issuer.retire()),
                        3 => {
                            let _ = work(u64::MAX);
                        }
                        _ => {}
                    }
                    Ok(())
                })
                .unwrap_err();
            assert_eq!(admitted, failure != 0);
            assert!(has_error(&error, |error| match failure {
                0 => matches!(error, WriteTxnError::UnknownSavepoint),
                1 | 2 => matches!(error, WriteTxnError::Authorization(_)),
                _ => matches!(error, WriteTxnError::AuthorizedMutationRefused),
            }));
            assert!(!owner.is_active());
            assert!(db.vertices().unwrap().is_empty());
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn savepoint_rollback_keeps_read_witnesses_until_native_commit_validation() {
    run(async |commit, query, txn| {
        let mut db = Database::open_memory(commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(R);
        seed.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(7))]);
        db.write(commit, seed).await.unwrap();
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite), NOW).unwrap();
        let mut owner = db
            .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
            .unwrap();
        owner
            .control(
                &mut db,
                query,
                &savepoint_control("SAVEPOINT before"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        owner
            .read(
                &mut db,
                query,
                &read("MATCH (n:Visible) RETURN n.p AS p"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        owner
            .stage_chain(
                &mut db,
                query,
                &chain("MATCH (n:Visible {p:7}) SET n.p=7"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        owner
            .control(
                &mut db,
                query,
                &savepoint_control("ROLLBACK TO before"),
                |_, _, _| Ok(()),
            )
            .unwrap();
        let mut winner = WriteBatch::new(R);
        winner.set_vertex_property(VId(1), P, Some(CanonicalScalar::Int(8)));
        let frontier = db.write(commit, winner).await.unwrap();
        // No reread may replace a lost witness in the restored empty overlay.
        assert!(matches!(
            owner.commit(&mut db).await.unwrap_err(),
            WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins {
                law: "FG-LAW-FCW-READ-01",
                ..
            })
        ));
        assert_eq!(db.frontier().unwrap(), frontier);
        assert_eq!(
            db.vertices().unwrap()[0].props,
            vec![(P, CanonicalScalar::Int(8).into())]
        );
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[test]
fn savepoint_controls_check_cancellation_after_empty_output_admission() {
    use fgdb_types::context::SimulationCheckpointProbe;
    run(async |commit, query, txn| {
        let mut output_checkpoint = None;
        for interrupt in [false, true] {
            let mut db = Database::open_memory(commit, keys()).await.unwrap();
            let issuer = authority();
            let token = issuer.issue_at(&grant(Rights::Write), NOW).unwrap();
            let mut owner = db
                .begin_authorized_write(txn, commit, &issuer, &token, "main", policy(), 10, || NOW)
                .unwrap();
            owner
                .stage_chain(
                    &mut db,
                    query,
                    &chain("CREATE (:Visible {p:1})"),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            let stop = if interrupt {
                Some(output_checkpoint.unwrap() + 1)
            } else {
                None
            };
            let probe = Arc::new(SimulationCheckpointProbe::new(stop));
            let checked = query.with_checkpoint_probe(Arc::clone(&probe));
            let mut admitted = false;
            let result = owner.control(
                &mut db,
                &checked,
                &savepoint_control("SAVEPOINT kept"),
                |rows, _, _| {
                    assert!(rows.is_empty());
                    admitted = true;
                    if !interrupt {
                        output_checkpoint = Some(probe.calls());
                    }
                    Ok(())
                },
            );
            assert!(admitted);
            if interrupt {
                assert!(has_error(&result.unwrap_err(), |error| matches!(
                    error,
                    WriteTxnError::Interrupted(_)
                )));
                assert!(!owner.is_active());
                assert!(matches!(
                    owner.commit(&mut db).await,
                    Err(WriteTxnError::Finished)
                ));
            } else {
                result.unwrap();
                assert!(probe.calls() > output_checkpoint.unwrap());
                owner.rollback();
            }
            assert!(db.vertices().unwrap().is_empty());
            assert_eq!(db.frontier().unwrap().0, 0);
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}
