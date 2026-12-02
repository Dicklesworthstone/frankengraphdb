//! The production Bolt state machine and real Chronicle-backed server fixture.
//! WireIo only captures transport bytes; it never replaces the database engine.

use super::*;
use crate::recovery::tests::{WireIo, fail_after_marker, served, settled, vertex};
use asupersync::lab::run_async_under_lab;
use fgdb::CrashPoint;
use fgdb_warden::{Grant, QueryLimits, Scope};
use std::future::Future;
use std::task::{Context, Waker};

fn connection(server: &Server, token: CapabilityToken) -> Connection<'_> {
    Connection {
        server,
        version: Version::V5_0,
        manifest: false,
        authentication: Authentication::Authorized(token),
        failed: false,
        pending: None,
        transaction: None,
        output_database: None,
        output_generation: None,
        id: 0xb017,
    }
}

fn io() -> Io {
    let (stream, _) = WireIo::new([], false);
    Io {
        stream: Box::new(stream),
        local: None,
        dechunker: Dechunker::new(4096),
        out: Vec::new(),
        failed: false,
    }
}

fn extra() -> Map {
    vec![("db".into(), Value::string("test"))]
}

#[test]
fn write_metadata_admission_checks_exact_frames_capacity_and_signed_work() {
    fn metadata() -> Map {
        let mut name = String::with_capacity(128);
        name.push_str("output");
        let mut fields = Vec::with_capacity(4);
        fields.push(Value::String(name));
        let mut key = String::with_capacity(64);
        key.push_str("fields");
        let mut map = Vec::with_capacity(8);
        map.push((key, Value::List(fields)));
        map
    }
    let mut encoded = Vec::new();
    fgdb_bolt::packstream::encode(
        &Value::Struct {
            tag: 0x70,
            fields: vec![Value::Map(metadata())],
        },
        &mut encoded,
    );
    let mut used = 0;
    let mut calls = 0;
    let (admitted, capacity) = admit_write_metadata(metadata(), encoded.len(), &mut |units| {
        used += units;
        calls += 1;
        Ok(())
    })
    .unwrap_or_else(|error| panic!("{}", error.message));
    assert_eq!(admitted, metadata());
    assert_eq!(
        capacity,
        8 * std::mem::size_of::<(String, Value)>() + 64 + 4 * std::mem::size_of::<Value>() + 128,
    );
    assert!(used > 1 && calls > 1);
    let error = admit_write_metadata(metadata(), encoded.len() - 1, &mut |_| Ok(()))
        .expect_err("the SUCCESS structure header is part of the limit");
    assert_eq!(error.code, ErrorCode::Budget);
    for fail_at in 1..=calls {
        let mut call = 0;
        let error = admit_write_metadata(metadata(), encoded.len(), &mut |_| {
            call += 1;
            if call == fail_at {
                Err(fgdb::WriteTxnError::Authorization(
                    fgdb_warden::Error::LimitExceeded(fgdb_warden::LimitDimension::Work),
                ))
            } else {
                Ok(())
            }
        })
        .expect_err("no partial metadata escapes a meter refusal");
        assert_eq!(error.code, ErrorCode::Budget);
        assert_eq!(call, fail_at);
    }

    let keys = fgdb::DatabaseKeys::new(
        [1; 32],
        fgdb_types::DatabaseSecurityNamespaceId([2; 32]),
        [3; 32],
    );
    for late_stop in [false, true] {
        let authority = crate::issuer(
            asupersync::security::key::AuthKey::from_seed(0xb017_e00c),
            &keys,
            1,
        )
        .unwrap();
        let token = authority
            .issue_at(
                &Grant {
                    branch: crate::TRUNK.into(),
                    labels: Scope::All,
                    relations: Scope::All,
                    properties: Scope::All,
                    rights: Rights::Write,
                    limits: QueryLimits {
                        max_nodes: 0,
                        max_rows: 0,
                        max_work: 2 * used - 1,
                    },
                    expires_at_ms: 100,
                },
                1,
            )
            .unwrap();
        let mut permit = authority
            .verify_at(&token, crate::TRUNK, 1)
            .unwrap()
            .into_write_at(crate::TRUNK, 1)
            .unwrap();
        admit_write_metadata(metadata(), encoded.len(), &mut |units| {
            permit
                .charge_work_at(1, units)
                .map_err(fgdb::WriteTxnError::Authorization)
        })
        .unwrap_or_else(|error| panic!("{}", error.message));
        let mut call = 0;
        let error = admit_write_metadata(metadata(), encoded.len(), &mut |units| {
            call += 1;
            if late_stop && call == 2 {
                authority.retire();
            }
            permit
                .charge_work_at(1, units)
                .map_err(fgdb::WriteTxnError::Authorization)
        })
        .expect_err("the original signed allowance and live authority still govern metadata");
        assert_eq!(
            error.code,
            if late_stop {
                ErrorCode::PermissionDenied
            } else {
                ErrorCode::Budget
            },
        );
        assert!(permit.checkpoint_at(1).is_err());
    }
}

async fn frontier(cx: &Cx, db: &Served) -> CommitSeq {
    db.db.read(cx).await.unwrap().frontier().unwrap()
}

#[test]
fn deferred_writes_pin_durable_names_and_reject_catalog_drift_before_publication() {
    use fgdb_delta_types::catalog::{CatalogSymbol, SymbolCatalog};
    use fgdb_delta_types::{LabelId, PropertyKeyId};

    let ((), report) = run_async_under_lab(0x7a8c_b017, |root| async move {
        let (server, token, _) = served(&root, "bolt-deferred-catalog").await;
        let db = &server.databases["test"];
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let mut catalog = SymbolCatalog::default();
        catalog
            .bind_all([
                ("Person", CatalogSymbol::Label(LabelId(7))),
                ("score", CatalogSymbol::Property(PropertyKeyId(11))),
            ])
            .unwrap();
        db.db
            .write(&root)
            .await
            .unwrap()
            .register_symbols(&contexts.commit(), &catalog)
            .await
            .unwrap();
        let mut client = connection(&server, token.clone());
        let text = "CREATE (n:Person {score:5}) RETURN n";
        client.run(&root, text, &vec![], &extra()).await.unwrap();
        assert_eq!(frontier(&root, db).await, CommitSeq(1));
        catalog
            .bind("future", CatalogSymbol::Property(PropertyKeyId(12)))
            .unwrap();
        db.db
            .write(&root)
            .await
            .unwrap()
            .register_symbols(&contexts.commit(), &catalog)
            .await
            .unwrap();
        let refusal = client
            .finish_autocommit_write(&root)
            .await
            .expect_err("RUN's retained catalog must still agree at PULL");
        assert!(refusal.message.contains("symbol catalog changed"));
        assert!(
            client.pending.is_none(),
            "a refused write cannot be replayed"
        );
        assert_eq!(frontier(&root, db).await, CommitSeq(2));
        assert!(
            db.db
                .read(&root)
                .await
                .unwrap()
                .vertices()
                .unwrap()
                .is_empty()
        );

        let mut client = connection(&server, token);
        client.run(&root, text, &vec![], &extra()).await.unwrap();
        client.finish_autocommit_write(&root).await.unwrap();
        let pending = client.pending.as_ref().unwrap();
        assert_eq!(pending.seq, Some(CommitSeq(3)));
        assert_eq!(pending.rows.len(), 1);
        let Value::Struct { fields, .. } = &pending.rows[0][0] else {
            panic!("RETURN must hydrate the native graph value");
        };
        assert_eq!(fields[1], Value::List(vec![Value::string("Person")]));
        assert_eq!(
            fields[2],
            Value::Map(vec![("score".to_owned(), Value::Int(5))])
        );
        let expected = pending.rows.clone();
        let mut wire = io();
        let complete = client.pull(&root, &mut wire, -1, false).await.unwrap();
        assert_eq!(
            get(&complete, "bookmark").and_then(Value::as_str),
            Some("fgdb:test:3")
        );
        client
            .run(&root, "MATCH (n:Person) RETURN n", &vec![], &extra())
            .await
            .unwrap();
        assert_eq!(client.pending.as_ref().unwrap().rows, expected);
        client.pull(&root, &mut wire, -1, false).await.unwrap();
        server.join_database_workers(&root).await;
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn statement_time_bolt_defers_effects_keeps_bound_return_and_hydrates_the_selected_cut() {
    let ((), report) = run_async_under_lab(0xc10c_b017, |root| async move {
        let (mut server, token, _) = served(&root, "statement-clock-bolt").await;
        let (clock, calls) = crate::execute::statement_time_tests::counted_clock();
        crate::execute::statement_time_tests::install_clock(&root, &mut server, clock).await;
        std::sync::Arc::get_mut(server.databases.get_mut("test").unwrap())
            .unwrap()
            .symbols
            .bind(fgdb_gql::GraphSymbolKind::Property, "stamp", 1)
            .unwrap();
        let db = &server.databases["test"];
        let mut client = connection(&server, token.clone());
        let timestamp = |observation: i64| structure::date_time(1_609_459_200 + observation, 0, 0);
        client
            .run(
                &root,
                "CREATE (n {stamp:datetime()}) RETURN n.stamp AS stored, datetime() AS repeated",
                &vec![],
                &extra(),
            )
            .await
            .unwrap();
        assert_eq!(frontier(&root, db).await, CommitSeq(0));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        crate::execute::read(
            &root,
            db,
            &token,
            &Execute {
                mode: ExecuteMode::Read,
                statement: "RETURN datetime() AS unrelated".into(),
                parameters: vec![],
            },
        )
        .await
        .unwrap_or_else(|error| panic!("{}", error.message));
        client.finish_autocommit_write(&root).await.unwrap();
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(
            client.pending.as_ref().unwrap().rows,
            VecDeque::from([vec![timestamp(0); 2]])
        );
        let mut wire = io();
        client.pull(&root, &mut wire, -1, false).await.unwrap();
        client
            .run(&root, "MATCH (n) SET n.stamp=datetime()", &vec![], &extra())
            .await
            .unwrap();
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        client.pull(&root, &mut wire, -1, true).await.unwrap();
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 3);
        assert_eq!(frontier(&root, db).await, CommitSeq(2));
        client
            .run(
                &root,
                "MATCH (n) FOR SYSTEM_TIME AS OF SEQ 1 RETURN n, datetime() AS observed",
                &vec![],
                &extra(),
            )
            .await
            .unwrap();
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 4);
        let row = &client.pending.as_ref().unwrap().rows[0];
        assert_eq!(row[1], timestamp(3));
        let Value::Struct { fields, .. } = &row[0] else {
            panic!("expected a hydrated node");
        };
        let Value::Map(properties) = &fields[2] else {
            panic!("expected the node's property map");
        };
        assert_eq!(get(properties, "stamp"), Some(&timestamp(0)));
        assert_eq!(client.pending.as_ref().unwrap().seq, Some(CommitSeq(1)));
        let done = client.pull(&root, &mut wire, -1, false).await.unwrap();
        assert_eq!(
            get(&done, "bookmark").and_then(Value::as_str),
            Some("fgdb:test:1")
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 4);
        server.join_database_workers(&root).await;
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn write_options_preserve_local_causal_bookmarks_and_reject_weaker_semantics() {
    assert_eq!(write_options(&vec![], "social").unwrap(), CommitSeq(0));
    let options = vec![
        ("mode".into(), Value::string("w")),
        (
            "bookmarks".into(),
            Value::List(vec![
                Value::string("fgdb:social:3"),
                Value::string("fgdb:social:1"),
                Value::string("fgdb:social:3"),
            ]),
        ),
    ];
    assert_eq!(write_options(&options, "social").unwrap(), CommitSeq(3));
    assert_eq!(
        write_options(
            &vec![(
                "bookmarks".into(),
                Value::List(vec![Value::string("fgdb:a:b:7")]),
            )],
            "a:b",
        )
        .unwrap(),
        CommitSeq(7),
    );
    assert_eq!(
        write_options(&vec![("mode".into(), Value::string("r"))], "social")
            .unwrap_err()
            .code,
        "Neo.ClientError.Statement.AccessMode",
    );
    for value in [Value::Null, Value::Bool(true), Value::string("read")] {
        assert!(write_options(&vec![("mode".into(), value)], "social").is_err());
    }
    for (name, value) in [
        ("tx_timeout", Value::Int(0)),
        ("tx_timeout", Value::Int(1000)),
        ("imp_user", Value::string("another-user")),
    ] {
        assert!(write_options(&vec![(name.into(), value)], "social").is_err());
    }
}

#[test]
fn malformed_foreign_and_overflowing_bookmarks_are_not_ignored() {
    for bookmark in [
        "neo4j:bookmark:v1:tx7",
        "fgdb:other:7",
        "fgdb:social:",
        "fgdb:social:-1",
        "fgdb:social:+1",
        "fgdb:social:01",
        "fgdb:social:18446744073709551616",
        "fgdb:social:1junk",
    ] {
        let options = vec![(
            "bookmarks".into(),
            Value::List(vec![Value::string(bookmark)]),
        )];
        assert!(write_options(&options, "social").is_err(), "{bookmark}");
    }
    for value in [
        Value::string("fgdb:social:1"),
        Value::List(vec![Value::Int(1)]),
    ] {
        assert!(write_options(&vec![("bookmarks".into(), value)], "social").is_err());
    }
}

#[test]
fn pending_writes_are_consumed_once_and_committed_rows_survive_real_recovery() {
    let ((), report) = run_async_under_lab(0xb017_0001, |root| async move {
        let (server, token, _) = served(&root, "bolt-write-consume-once").await;
        let db = &server.databases["test"];
        let mut client = connection(&server, token);
        let fields = client
            .run(&root, "CREATE (n)", &vec![], &extra())
            .await
            .unwrap();
        assert_eq!(get(&fields, "fields"), Some(&Value::List(vec![])));
        assert!(client.pending.as_ref().unwrap().write.is_some());
        assert_eq!(frontier(&root, db).await, CommitSeq(0));
        let mut wire = io();
        let done = client.pull(&root, &mut wire, -1, false).await.unwrap();
        assert_eq!(get(&done, "type").and_then(Value::as_str), Some("w"));
        assert_eq!(
            get(&done, "bookmark").and_then(Value::as_str),
            Some("fgdb:test:1"),
        );
        assert!(client.pending.is_none());
        assert_eq!(frontier(&root, db).await, CommitSeq(1));
        assert!(client.pull(&root, &mut wire, -1, false).await.is_err());
        assert_eq!(frontier(&root, db).await, CommitSeq(1));
        fail_after_marker(&root, db, 41).await;
        assert!(matches!(
            settled(db).await,
            crate::DatabaseStatus::Ready { generation: 2 }
        ));
        let guard = db.db.read(&root).await.unwrap();
        assert_eq!(guard.frontier().unwrap(), CommitSeq(2));
        assert_eq!(guard.vertices_at(CommitSeq(2)).unwrap().len(), 2);
        drop(guard);
        server.join_database_workers(&root).await;
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn creation_chains_defer_both_rowless_and_returning_writes() {
    let ((), report) = run_async_under_lab(0xb017_0011, |root| async move {
        let (server, token, _) = served(&root, "bolt-creation-chain").await;
        let db = &server.databases["test"];
        let mut client = connection(&server, token);
        let mut wire = io();
        for (discard, before) in [(false, 0), (true, 1)] {
            let fields = client
                .run(&root, "CREATE (a) WITH a CREATE (b)", &vec![], &extra())
                .await
                .unwrap();
            assert_eq!(get(&fields, "fields"), Some(&Value::List(vec![])));
            assert!(client.pending.as_ref().unwrap().write.is_some());
            assert_eq!(frontier(&root, db).await, CommitSeq(before));
            let done = client.pull(&root, &mut wire, -1, discard).await.unwrap();
            assert_eq!(get(&done, "type").and_then(Value::as_str), Some("w"));
            assert_eq!(
                get(&done, "bookmark").and_then(Value::as_str),
                Some(format!("fgdb:test:{}", before + 1).as_str()),
            );
            assert_eq!(frontier(&root, db).await, CommitSeq(before + 1));
            assert!(client.pending.is_none());
            assert!(client.pull(&root, &mut wire, -1, false).await.is_err());
            assert_eq!(
                db.db.read(&root).await.unwrap().vertices().unwrap().len(),
                ((before + 1) * 2) as usize,
            );
        }
        let fields = client
            .run(
                &root,
                "CREATE (a) WITH a CREATE (b) RETURN 1 AS value",
                &vec![],
                &extra(),
            )
            .await
            .unwrap();
        assert_eq!(
            get(&fields, "fields"),
            Some(&Value::List(vec![Value::string("value")])),
        );
        assert_eq!(frontier(&root, db).await, CommitSeq(2));
        let done = client.pull(&root, &mut wire, -1, false).await.unwrap();
        assert_eq!(get(&done, "type").and_then(Value::as_str), Some("w"));
        assert_eq!(
            get(&done, "bookmark").and_then(Value::as_str),
            Some("fgdb:test:3"),
        );
        assert_eq!(frontier(&root, db).await, CommitSeq(3));
        assert_eq!(
            db.db.read(&root).await.unwrap().vertices().unwrap().len(),
            6
        );
        server.join_database_workers(&root).await;
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn pending_write_is_not_replayed_after_database_reopen() {
    let ((), report) = run_async_under_lab(0xb017_0002, |root| async move {
        for (name, statement) in [
            ("bolt-write-stale-queue", "CREATE (n)"),
            ("bolt-return-stale-queue", "CREATE (n) RETURN 1 AS value"),
        ] {
            let (server, token, _) = served(&root, name).await;
            let db = &server.databases["test"];
            let mut client = connection(&server, token);
            client
                .run(&root, statement, &vec![], &extra())
                .await
                .unwrap();
            // An idle queue retains no operation permit that could delay recovery.
            fail_after_marker(&root, db, 42).await;
            assert!(matches!(
                settled(db).await,
                crate::DatabaseStatus::Ready { generation: 2 }
            ));
            let mut wire = io();
            client
                .handle(&root, &mut wire, Request::Pull { n: -1, qid: -1 })
                .await;
            assert!(client.failed);
            assert!(client.pending.is_none());
            assert_eq!(frontier(&root, db).await, CommitSeq(1));
            let guard = db.db.read(&root).await.unwrap();
            assert_eq!(guard.vertices_at(CommitSeq(1)).unwrap().len(), 1);
            drop(guard);
            server.join_database_workers(&root).await;
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn recovery_while_a_pull_waits_for_the_write_lock_cannot_move_it_to_the_new_generation() {
    let ((), report) = run_async_under_lab(0xb017_0003, |root| async move {
        for (name, statement) in [
            ("bolt-write-waiting-generation", "CREATE (n)"),
            (
                "bolt-return-waiting-generation",
                "CREATE (n) RETURN 1 AS value",
            ),
        ] {
            let (server, token, _) = served(&root, name).await;
            let db = &server.databases["test"];
            let mut client = connection(&server, token);
            client
                .run(&root, statement, &vec![], &extra())
                .await
                .unwrap();
            let mut held = db.db.write(&root).await.unwrap();
            let mut wire = io();
            let mut pull = Box::pin(client.pull(&root, &mut wire, -1, false));
            assert!(
                pull.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            let prepared = held.prepare_atomic_writes(vec![vertex(43)]).unwrap();
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            assert!(
                held.commit_prepared_with_crash(
                    &contexts.commit(),
                    prepared,
                    Some(CrashPoint::AfterMarkerBeforeD2),
                )
                .await
                .is_err()
            );
            drop(held);
            assert_eq!(
                pull.await.unwrap_err().code,
                "Neo.TransientError.General.DatabaseUnavailable",
            );
            assert!(client.pending.is_none());
            assert!(matches!(
                settled(db).await,
                crate::DatabaseStatus::Ready { generation: 2 }
            ));
            assert_eq!(frontier(&root, db).await, CommitSeq(1));
            server.join_database_workers(&root).await;
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn retired_authority_and_zero_work_budget_refuse_without_a_write() {
    let ((), report) = run_async_under_lab(0xb017_0004, |root| async move {
        for retire in [false, true] {
            let name = if retire {
                "bolt-write-retired"
            } else {
                "bolt-write-zero-work"
            };
            let (server, token, _) = served(&root, name).await;
            let db = &server.databases["test"];
            let token = if retire {
                token
            } else {
                db.authority
                    .issue_at(
                        &Grant {
                            branch: crate::TRUNK.into(),
                            labels: Scope::All,
                            relations: Scope::All,
                            properties: Scope::All,
                            rights: Rights::Write,
                            limits: QueryLimits {
                                max_nodes: 100,
                                max_work: 0,
                                max_rows: 0,
                            },
                            expires_at_ms: u64::MAX / 2,
                        },
                        crate::unix_millis(),
                    )
                    .unwrap()
            };
            let mut client = connection(&server, token);
            client
                .run(&root, "CREATE (n)", &vec![], &extra())
                .await
                .unwrap();
            if retire {
                db.authority.retire();
            }
            let mut wire = io();
            client
                .handle(&root, &mut wire, Request::Pull { n: -1, qid: -1 })
                .await;
            assert!(client.failed);
            assert!(client.pending.is_none());
            assert_eq!(frontier(&root, db).await, CommitSeq(0));
            server.join_database_workers(&root).await;
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn future_bookmarks_and_invalid_pull_identifiers_never_execute_the_queue() {
    let ((), report) = run_async_under_lab(0xb017_0005, |root| async move {
        let (server, token, _) = served(&root, "bolt-write-invalid-consume").await;
        let db = &server.databases["test"];
        let mut client = connection(&server, token.clone());
        let mut options = extra();
        options.push((
            "bookmarks".into(),
            Value::List(vec![Value::string("fgdb:test:1")]),
        ));
        client
            .run(&root, "CREATE (n)", &vec![], &options)
            .await
            .unwrap();
        let mut wire = io();
        assert_eq!(
            client
                .pull(&root, &mut wire, -1, false)
                .await
                .unwrap_err()
                .code,
            "Neo.TransientError.General.DatabaseUnavailable",
        );
        assert_eq!(frontier(&root, db).await, CommitSeq(0));
        for request in [
            Request::Pull { n: 0, qid: -1 },
            Request::Pull { n: -2, qid: -1 },
            Request::Pull { n: -1, qid: 5 },
            Request::Discard { n: -1, qid: 5 },
        ] {
            let mut client = connection(&server, token.clone());
            client
                .run(&root, "CREATE (n)", &vec![], &extra())
                .await
                .unwrap();
            client.handle(&root, &mut wire, request).await;
            assert!(client.failed);
            assert!(client.pending.is_none());
            assert_eq!(frontier(&root, db).await, CommitSeq(0));
        }
        server.join_database_workers(&root).await;
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn write_hint_does_not_let_quotes_inside_block_comments_hide_a_mutation() {
    assert!(looks_like_write("/* a ' quote */ CREATE (n)"));
    assert!(looks_like_write(
        "/* outer /* nested */ comment */ MATCH (n) DELETE n"
    ));
    assert!(!looks_like_write("/* CREATE (n) */ RETURN 1"));
    assert!(!looks_like_write("RETURN '/* CREATE (n) */' AS text"));
}

#[test]
fn returning_temporal_parameters_keep_their_bolt_structures() {
    let ((), report) = run_async_under_lab(0xb017_0012, |root| async move {
        let (server, token, _) = served(&root, "bolt-return-temporal").await;
        let db = &server.databases["test"];
        let mut client = connection(&server, token);
        let values = vec![
            structure::date(-719_692),
            structure::time(78_032_142_000_000, 3_600),
            structure::local_date_time(-1, 999_999_999),
            structure::duration(12, -2, -2, 1_000_000),
        ];
        let arguments = ["day", "clock", "local", "span"]
            .into_iter()
            .zip(values.iter().cloned())
            .map(|(name, value)| (name.to_owned(), value))
            .collect();
        let fields = client
            .run(
                &root,
                "CREATE (n) RETURN $day AS day,$clock AS clock,$local AS local,$span AS span",
                &arguments,
                &extra(),
            )
            .await
            .unwrap();
        assert_eq!(
            get(&fields, "fields"),
            Some(&Value::List(
                ["day", "clock", "local", "span"]
                    .map(Value::string)
                    .to_vec()
            )),
        );
        assert_eq!(frontier(&root, db).await, CommitSeq(0));
        let mut wire = io();
        let done = client.pull(&root, &mut wire, 1, false).await.unwrap();
        assert_eq!(get(&done, "type").and_then(Value::as_str), Some("w"));
        assert_eq!(frontier(&root, db).await, CommitSeq(1));
        let mut decoder = Dechunker::new(4096);
        decoder.push(&wire.out);
        let record = decoder.next_message().unwrap().unwrap();
        assert_eq!(
            fgdb_bolt::packstream::decode(&record).unwrap(),
            Value::Struct {
                tag: 0x71,
                fields: vec![Value::List(values)]
            },
        );
        assert!(decoder.next_message().unwrap().is_none());
        assert!(client.pending.is_none());
        server.join_database_workers(&root).await;
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn a_later_oversized_return_row_refuses_before_the_write_or_first_record() {
    let ((), report) = run_async_under_lab(0xb017_0013, |root| async move {
        let (mut server, token, _) = served(&root, "bolt-return-frame-limit").await;
        server.limits.max_frame_len = 128;
        let db = &server.databases["test"];
        let mut client = connection(&server, token);
        for discard in [false, true] {
            client
                .run(
                    &root,
                    "UNWIND [1,2] AS x CREATE (n) RETURN range(1,x*100) AS values",
                    &vec![],
                    &extra(),
                )
                .await
                .unwrap();
            let mut wire = io();
            let error = client.pull(&root, &mut wire, 1, discard).await.unwrap_err();
            assert_eq!(error.code, "Neo.ClientError.Statement.ExecutionFailed");
            assert!(
                wire.out.is_empty(),
                "no admitted row can escape a later refusal"
            );
            assert!(client.pending.is_none());
            assert_eq!(frontier(&root, db).await, CommitSeq(0));
            assert!(
                db.db
                    .read(&root)
                    .await
                    .unwrap()
                    .vertices()
                    .unwrap()
                    .is_empty()
            );
            assert!(client.pull(&root, &mut wire, -1, false).await.is_err());
        }
        server.join_database_workers(&root).await;
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn deferred_return_keeps_preparation_debits_row_limits_and_live_authority() {
    let ((), report) = run_async_under_lab(0xb017_0014, |root| async move {
        let statement = "CREATE (n) RETURN 1 AS value";
        for (name, restriction, retire) in [
            (
                "bolt-return-binding-budget",
                fgdb_warden::Restriction::MaxWork(
                    statement.len() as u64
                        + fgdb_gql::GqlParameters::new().canonical_byte_len() as u64
                        + 1,
                ),
                false,
            ),
            (
                "bolt-return-row-limit",
                fgdb_warden::Restriction::MaxRows(0),
                false,
            ),
            (
                "bolt-return-retired",
                fgdb_warden::Restriction::MaxRows(10),
                true,
            ),
        ] {
            let (server, token, _) = served(&root, name).await;
            let db = &server.databases["test"];
            let mut client = connection(&server, token.attenuate(restriction).unwrap());
            client
                .run(&root, statement, &vec![], &extra())
                .await
                .unwrap();
            if retire {
                db.authority.retire();
            }
            let mut wire = io();
            assert!(client.pull(&root, &mut wire, 1, false).await.is_err());
            assert!(wire.out.is_empty());
            assert!(client.pending.is_none());
            assert_eq!(frontier(&root, db).await, CommitSeq(0));
            server.join_database_workers(&root).await;
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn deferred_return_admits_original_argument_bytes_before_clock_or_pending_owner() {
    let ((), report) = run_async_under_lab(0xb017_0015, |root| async move {
        let (mut server, token, _) = served(&root, "bolt-return-original-input").await;
        let (clock, calls) = crate::execute::statement_time_tests::counted_clock();
        crate::execute::statement_time_tests::install_clock(&root, &mut server, clock).await;
        let db = &server.databases["test"];
        let limited = token
            .attenuate(fgdb_warden::Restriction::MaxWork(1024))
            .unwrap();
        let mut client = connection(&server, limited);
        let arguments = vec![("unused".into(), Value::string("雪".repeat(2048)))];
        assert!(
            client
                .run(
                    &root,
                    "CREATE (n) RETURN datetime() AS value",
                    &arguments,
                    &extra(),
                )
                .await
                .is_err()
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(client.pending.is_none());
        assert_eq!(frontier(&root, db).await, CommitSeq(0));
        assert!(
            db.db
                .read(&root)
                .await
                .unwrap()
                .vertices()
                .unwrap()
                .is_empty()
        );
        server.join_database_workers(&root).await;
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
