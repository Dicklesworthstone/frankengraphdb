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
        buffered_output: None,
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

async fn fixed_cold_database(
    cx: &Cx,
    name: &str,
    policy: crate::BufferedDefaultRead,
) -> (Server, Server, CapabilityToken) {
    fixed_cold_database_with_slots(cx, name, policy, 1).await
}

async fn fixed_cold_database_with_slots(
    cx: &Cx,
    name: &str,
    policy: crate::BufferedDefaultRead,
    slots: usize,
) -> (Server, Server, CapabilityToken) {
    use asupersync::security::key::AuthKey;
    use fgdb_delta_types::catalog::{CatalogSymbol, SymbolCatalog};
    use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId};
    use fgdb_types::{CanonicalScalar, DatabaseSecurityNamespaceId};

    let (writer, _, path) = served(cx, name).await;
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    {
        let mut database = writer.databases["test"].db.write(cx).await.unwrap();
        let mut catalog = SymbolCatalog::default();
        catalog
            .bind_all([
                ("Person", CatalogSymbol::Label(LabelId(1))),
                ("Hidden", CatalogSymbol::Label(LabelId(2))),
                ("R", CatalogSymbol::Relation(RelationId(1))),
                ("S", CatalogSymbol::Relation(RelationId(2))),
                ("score", CatalogSymbol::Property(PropertyKeyId(1))),
                ("secret", CatalogSymbol::Property(PropertyKeyId(2))),
            ])
            .unwrap();
        assert_eq!(
            database
                .register_symbols(&contexts.commit(), &catalog)
                .await
                .unwrap(),
            CommitSeq(1),
        );
        let mut graph = fgdb::WriteBatch::new(RelationId(1));
        for (id, label, score) in [(1, 1, 2), (2, 1, 7), (3, 2, 1000)] {
            let labels = if id == 1 {
                vec![LabelId(1), LabelId(2)]
            } else {
                vec![LabelId(label)]
            };
            graph.create_vertex(
                VId(id),
                labels,
                vec![
                    (PropertyKeyId(1), CanonicalScalar::Int(score)),
                    (PropertyKeyId(2), CanonicalScalar::Int(999)),
                ],
            );
        }
        for (id, target, score) in [(101, 2, 5), (102, 3, 1000)] {
            graph.add_edge(
                fgdb_types::EId(id),
                VId(1),
                VId(target),
                vec![
                    (PropertyKeyId(1), CanonicalScalar::Int(score)),
                    (PropertyKeyId(2), CanonicalScalar::Int(999)),
                ],
            );
        }
        assert_eq!(
            database.write(&contexts.commit(), graph).await.unwrap(),
            CommitSeq(2)
        );
        let mut update = fgdb::WriteBatch::new(RelationId(2));
        update.set_vertex_property(VId(1), PropertyKeyId(1), Some(CanonicalScalar::Int(9)));
        update.set_edge_property(
            fgdb_types::EId(101),
            PropertyKeyId(1),
            Some(CanonicalScalar::Int(11)),
        );
        update.add_edge(
            fgdb_types::EId(103),
            VId(1),
            VId(2),
            vec![(PropertyKeyId(1), CanonicalScalar::Int(2000))],
        );
        assert_eq!(
            database.write(&contexts.commit(), update).await.unwrap(),
            CommitSeq(3)
        );
    }
    let directory = path.join("cold-bolt-scratch");
    asupersync::fs::create_dir(&directory).await.unwrap();
    let mut order = crate::OrderedReadConfig::new(&directory);
    order.max_concurrent = slots;
    order.memory_bytes = 64 * 1024;
    order.sort.run_rows = 2;
    order.sort.group_capacity = 2;
    order.sort.max_partitions = 32;
    order.sort.page_bytes = 31;
    order.sort.max_row_bytes = 4096;
    order.sort.max_input_rows = 100;
    order.sort.max_sort_work = 1_000_000;
    let keys = fgdb::DatabaseKeys::new(
        [0x91; 32],
        DatabaseSecurityNamespaceId([0x92; 32]),
        [0x93; 32],
    );
    let mut config = crate::DatabaseConfig::new("test", keys, AuthKey::from_seed(791));
    let mut buffered = crate::BufferedReadConfig::new(64 * 1024 * 1024);
    buffered.default_reads = policy;
    buffered.max_concurrent = slots;
    config.buffered_reads = Some(buffered);
    config.buffered_read_only = true;
    // Source policy must remain Source even with trusted scratch available.
    config.ordered_reads = Some(order);
    let mut server = Server::new(cx, crate::ServerLimits::default()).unwrap();
    server.open_database(cx, &path, config).await.unwrap();
    let mut grant = Grant::read_only(
        crate::TRUNK,
        u64::MAX / 2,
        QueryLimits {
            max_nodes: 1000,
            max_rows: 100,
            max_work: 20_000_000,
        },
    );
    grant.labels = Scope::only([LabelId(1)]);
    grant.relations = Scope::only([RelationId(1)]);
    grant.properties = Scope::only([PropertyKeyId(1)]);
    let token = server.databases["test"]
        .authority
        .issue_at(&grant, crate::unix_millis())
        .unwrap();
    (server, writer, token)
}

fn cold_options(minimum: u64) -> Map {
    vec![
        ("db".into(), Value::string("test")),
        ("mode".into(), Value::string("r")),
        (
            "bookmarks".into(),
            Value::List(vec![Value::string(format!("fgdb:test:{minimum}"))]),
        ),
    ]
}

fn cold_node(id: u128, score: i64) -> Value {
    Value::Struct {
        tag: 0x4e,
        fields: vec![
            Value::Int(i64::try_from(id).unwrap()),
            Value::List(vec![Value::string("Person")]),
            Value::Map(vec![("score".into(), Value::Int(score))]),
            Value::String(id.to_string()),
        ],
    }
}

fn cold_relationship(score: i64, unbound: bool) -> Value {
    let properties = Value::Map(vec![("score".into(), Value::Int(score))]);
    if unbound {
        Value::Struct {
            tag: 0x72,
            fields: vec![
                Value::Int(101),
                Value::string("R"),
                properties,
                Value::string("101"),
            ],
        }
    } else {
        Value::Struct {
            tag: 0x52,
            fields: vec![
                Value::Int(101),
                Value::Int(1),
                Value::Int(2),
                Value::string("R"),
                properties,
                Value::string("101"),
                Value::string("1"),
                Value::string("2"),
            ],
        }
    }
}

fn cold_path(nodes: Vec<Value>, score: i64, indices: &[i64]) -> Value {
    Value::Struct {
        tag: 0x50,
        fields: vec![
            Value::List(nodes),
            Value::List(vec![cold_relationship(score, true)]),
            Value::List(indices.iter().copied().map(Value::Int).collect()),
        ],
    }
}

async fn finish_cold_read(cx: &Cx, client: &mut Connection<'_>) -> Map {
    let mut wire = io();
    let metadata = client.pull(cx, &mut wire, -1, false).await.unwrap();
    wire.respond(&Response::Success(metadata.clone()));
    client.flush(cx, &mut wire).await.unwrap();
    assert!(client.pending.is_none());
    assert!(client.buffered_output.is_none());
    assert_eq!(
        wire.out.capacity(),
        0,
        "cold transport capacity retires before its charge"
    );
    metadata
}

#[test]
fn fixed_cold_bolt_reads_keep_host_policy_masking_history_and_causal_floor() {
    use crate::BufferedDefaultRead::{Ordered, Source};
    use fgdb_delta_types::{PropertyKeyId, RelationId};
    use fgdb_types::CanonicalScalar;

    let ((), report) = run_async_under_lab(0xb017_c01d, |root| async move {
        for (policy, name) in [(Source, "bolt-cold-source"), (Ordered, "bolt-cold-ordered")] {
            let (server, writer, token) = fixed_cold_database(&root, name, policy).await;
            let db = &server.databases["test"];
            let pool = db.buffered_reads.as_ref().unwrap().pool();
            let baseline = pool.used();
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let mut advance = fgdb::WriteBatch::new(RelationId(1));
            advance.set_vertex_property(VId(1), PropertyKeyId(1), Some(CanonicalScalar::Int(700)));
            assert_eq!(
                writer.databases["test"]
                    .db
                    .write(&root)
                    .await
                    .unwrap()
                    .write(&contexts.commit(), advance)
                    .await
                    .unwrap(),
                CommitSeq(4),
            );
            let mut client = connection(&server, token.clone());
            let query = "MATCH (n:Person) RETURN n.score AS score,n.secret AS hidden ORDER BY n";
            let metadata = client
                .run(&root, query, &vec![], &cold_options(3))
                .await
                .unwrap();
            assert_eq!(
                get(&metadata, "fields"),
                Some(&Value::List(vec![
                    Value::string("score"),
                    Value::string("hidden"),
                ])),
            );
            let pending = client.pending.as_ref().unwrap();
            assert_eq!(pending.seq, Some(CommitSeq(3)));
            let mut rows: Vec<_> = pending.rows.iter().cloned().collect();
            rows.sort_by_key(|row| match row[0] {
                Value::Int(value) => value,
                _ => panic!("score"),
            });
            assert_eq!(
                rows,
                [
                    vec![Value::Int(7), Value::Null],
                    vec![Value::Int(9), Value::Null],
                ]
            );
            let summary = finish_cold_read(&root, &mut client).await;
            assert_eq!(
                get(&summary, "bookmark").and_then(Value::as_str),
                Some("fgdb:test:3")
            );
            assert_eq!(pool.used(), baseline);

            let historical = "MATCH (n:Person) FOR SYSTEM_TIME AS OF SEQ $cut RETURN n.score AS score ORDER BY n";
            client
                .run(
                    &root,
                    historical,
                    &vec![("cut".into(), Value::Int(2))],
                    &cold_options(3),
                )
                .await
                .unwrap();
            let mut values: Vec<_> = client
                .pending
                .as_ref()
                .unwrap()
                .rows
                .iter()
                .map(|row| match row[0] {
                    Value::Int(value) => value,
                    _ => panic!("score"),
                })
                .collect();
            values.sort_unstable();
            assert_eq!(values, [2, 7]);
            let summary = finish_cold_read(&root, &mut client).await;
            assert_eq!(
                get(&summary, "bookmark").and_then(Value::as_str),
                Some("fgdb:test:2")
            );

            // A newer live writer cannot satisfy the fixed publication's
            // bookmark. This refusal precedes parsing or physical admission.
            let error = client
                .run(&root, "invalid syntax", &vec![], &cold_options(4))
                .await
                .unwrap_err();
            assert_eq!(error.code, "Neo.TransientError.General.DatabaseUnavailable");
            assert!(client.output_generation.is_some());
            assert!(client.pending.is_none());
            assert_eq!(pool.used(), baseline);

            let aggregate = "MATCH (n:Person) RETURN count(*) AS total,sum(n.score) AS sum,avg(n.score) AS average";
            let answer = client
                .run(&root, aggregate, &vec![], &cold_options(3))
                .await;
            if policy == Ordered {
                answer.unwrap();
                assert_eq!(
                    client.pending.as_ref().unwrap().rows,
                    VecDeque::from([vec![Value::Int(2), Value::Int(16), Value::Float(8.0),]])
                );
                finish_cold_read(&root, &mut client).await;
                client
                    .run(
                        &root,
                        "MATCH (n:Person) RETURN n.score AS score ORDER BY score DESC",
                        &vec![],
                        &cold_options(3),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    client.pending.as_ref().unwrap().rows,
                    VecDeque::from([vec![Value::Int(9)], vec![Value::Int(7)]])
                );
                finish_cold_read(&root, &mut client).await;
                client
                    .run(
                        &root,
                        "MATCH (n:Person) RETURN collect(n) AS nodes",
                        &vec![],
                        &cold_options(3),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    client.pending.as_ref().unwrap().rows,
                    VecDeque::from([vec![Value::List(vec![cold_node(1, 9), cold_node(2, 7)])]])
                );
                finish_cold_read(&root, &mut client).await;
            } else {
                assert_eq!(
                    answer.unwrap_err().code,
                    "Neo.ClientError.Statement.SyntaxError"
                );
                assert!(client.pending.is_none());
            }
            for (statement, nested) in [
                ("MATCH (n:Person) RETURN n", false),
                ("MATCH (n:Person) RETURN [n] AS nodes ORDER BY n", true),
            ] {
                client
                    .run(&root, statement, &vec![], &cold_options(3))
                    .await
                    .unwrap();
                assert_eq!(
                    client.pending.as_ref().unwrap().rows,
                    VecDeque::from([cold_node(1, 9), cold_node(2, 7)].map(|node| {
                        vec![if nested {
                            Value::List(vec![node])
                        } else {
                            node
                        }]
                    })),
                );
                finish_cold_read(&root, &mut client).await;
                assert_eq!(pool.used(), baseline);
            }
            client
                .run(
                    &root,
                    "MATCH (n:Person) FOR SYSTEM_TIME AS OF SEQ $cut RETURN n",
                    &vec![("cut".into(), Value::Int(2))],
                    &cold_options(3),
                )
                .await
                .unwrap();
            assert_eq!(
                client.pending.as_ref().unwrap().rows,
                VecDeque::from([vec![cold_node(1, 2)], vec![cold_node(2, 7)]])
            );
            let summary = finish_cold_read(&root, &mut client).await;
            assert_eq!(
                get(&summary, "bookmark").and_then(Value::as_str),
                Some("fgdb:test:2")
            );
            client
                .run(&root, query, &vec![], &cold_options(3))
                .await
                .unwrap();
            finish_cold_read(&root, &mut client).await;
            client.begin(&root, &cold_options(3)).await.unwrap();
            let closed = client.commit_transaction(&root).await.unwrap();
            assert_eq!(
                get(&closed, "bookmark").and_then(Value::as_str),
                Some("fgdb:test:3")
            );
            assert!(client.transaction.is_none());
            assert_eq!(pool.used(), baseline);
            server.finish_shutdown(&root).await;
            writer.finish_shutdown(&root).await;
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_bolt_graph_metadata_keeps_the_selected_cut_scope_and_physical_endpoints() {
    use crate::BufferedDefaultRead::{Ordered, Source};
    use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId};
    use fgdb_types::{CanonicalScalar, EId};

    let ((), report) = run_async_under_lab(0xb017_c020, |root| async move {
        for (policy, name) in [
            (Source, "bolt-cold-graph-source"),
            (Ordered, "bolt-cold-graph-ordered"),
        ] {
            let (server, writer, token) = fixed_cold_database(&root, name, policy).await;
            let db = &server.databases["test"];
            let pool = db.buffered_reads.as_ref().unwrap().pool();
            let baseline = pool.used();
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let mut advance = fgdb::WriteBatch::new(RelationId(1));
            advance.set_vertex_property(VId(1), PropertyKeyId(1), Some(CanonicalScalar::Int(700)));
            advance.set_vertex_label(VId(1), LabelId(1), false);
            advance.set_edge_property(EId(101), PropertyKeyId(1), Some(CanonicalScalar::Int(701)));
            assert_eq!(
                writer.databases["test"]
                    .db
                    .write(&root)
                    .await
                    .unwrap()
                    .write(&contexts.commit(), advance)
                    .await
                    .unwrap(),
                CommitSeq(4),
            );
            let mut client = connection(&server, token);
            for (cut, score, edge_score) in [(3, 9, 11), (2, 2, 5)] {
                let parameters = vec![("cut".into(), Value::Int(cut))];
                client
                    .run(
                        &root,
                        "MATCH (a)-[r:R]->(b) FOR SYSTEM_TIME AS OF SEQ $cut \
                     RETURN r,a,b,{again:[a,r,b],empty:[]} AS nested",
                        &parameters,
                        &cold_options(3),
                    )
                    .await
                    .unwrap();
                let a = cold_node(1, score);
                let b = cold_node(2, 7);
                let relationship = cold_relationship(edge_score, false);
                assert_eq!(
                    client.pending.as_ref().unwrap().seq,
                    Some(CommitSeq(cut as u64))
                );
                assert_eq!(
                    client.pending.as_ref().unwrap().rows,
                    VecDeque::from([vec![
                        relationship.clone(),
                        a.clone(),
                        b.clone(),
                        Value::Map(vec![
                            (
                                "again".into(),
                                Value::List(vec![a.clone(), relationship.clone(), b.clone()])
                            ),
                            ("empty".into(), Value::List(vec![])),
                        ]),
                    ]]),
                    "hidden labels, properties and endpoints must never enter graph metadata",
                );
                let summary = finish_cold_read(&root, &mut client).await;
                assert_eq!(
                    get(&summary, "bookmark"),
                    Some(&Value::string(format!("fgdb:test:{cut}")))
                );
                assert_eq!(pool.used(), baseline);

                // Both traversal orientations retain the edge's stored 1 -> 2
                // endpoints. Neither the hidden endpoint nor hidden S edge is
                // eligible, even when the query selects every relation type.
                client
                    .run(
                        &root,
                        "MATCH (a)-[r]-(b) FOR SYSTEM_TIME AS OF SEQ $cut RETURN r,a,b",
                        &parameters,
                        &cold_options(3),
                    )
                    .await
                    .unwrap();
                let rows = &client.pending.as_ref().unwrap().rows;
                assert_eq!(rows.len(), 2);
                assert!(rows.contains(&vec![relationship.clone(), a.clone(), b.clone()]));
                assert!(rows.contains(&vec![relationship, b.clone(), a.clone()]));
                finish_cold_read(&root, &mut client).await;

                // Source's bounded walk cursor proves path-value order; the
                // same query also exercises the external Ordered collector.
                for (pattern, nodes, indices) in [
                    ("-[:R*1..1]->", vec![a.clone(), b.clone()], [1, 1]),
                    ("<-[:R*1..1]-", vec![b.clone(), a.clone()], [-1, 1]),
                ] {
                    let text = format!(
                        "MATCH p=(a){pattern}(b) FOR SYSTEM_TIME AS OF SEQ $cut \
                         RETURN p AS route ORDER BY route"
                    );
                    client
                        .run(&root, &text, &parameters, &cold_options(3))
                        .await
                        .unwrap();
                    assert_eq!(
                        client.pending.as_ref().unwrap().rows,
                        VecDeque::from([vec![cold_path(nodes, edge_score, &indices)]]),
                    );
                    finish_cold_read(&root, &mut client).await;
                    assert_eq!(pool.used(), baseline);
                }
            }
            if policy == Ordered {
                client
                    .run(
                        &root,
                        "MATCH REPEATABLE ELEMENTS p = WALK (a)-[:R*2..2]-(b) \
                     RETURN p AS route ORDER BY route",
                        &vec![],
                        &cold_options(3),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    client.pending.as_ref().unwrap().rows,
                    VecDeque::from([
                        vec![cold_path(
                            vec![cold_node(1, 9), cold_node(2, 7)],
                            11,
                            &[1, 1, -1, 0]
                        )],
                        vec![cold_path(
                            vec![cold_node(2, 7), cold_node(1, 9)],
                            11,
                            &[-1, 1, 1, 0]
                        )],
                    ]),
                    "repeated path identities use one node/edge entry and signed traversal indices",
                );
                finish_cold_read(&root, &mut client).await;
            }
            assert_eq!(pool.used(), baseline);
            server.finish_shutdown(&root).await;
            writer.finish_shutdown(&root).await;
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_bolt_graph_output_spends_the_original_signed_nodes_and_work() {
    use crate::BufferedDefaultRead::{Ordered, Source};
    use fgdb_warden::Restriction;

    let ((), report) = run_async_under_lab(0xb017_c021, |root| async move {
        for (policy, name) in [
            (Source, "bolt-cold-budget-source"),
            (Ordered, "bolt-cold-budget-ordered"),
        ] {
            let (server, writer, token) = fixed_cold_database(&root, name, policy).await;
            let db = &server.databases["test"];
            let buffered = db.buffered_reads.as_ref().unwrap();
            let pool = buffered.pool();
            let baseline = pool.used();
            let statement = "MATCH (n:Person) RETURN n";
            let parameters = GqlParameters::new();
            let nodes = token.attenuate(Restriction::MaxNodes(4)).unwrap();
            let prefix =
                crate::execute::buffered::collect(&root, db, &nodes, None, statement, &parameters)
                    .await
                    .unwrap_or_else(|error| panic!("{}", error.message));
            assert_eq!(
                prefix.rows,
                vec![vec![WireValue::Vertex(1)], vec![WireValue::Vertex(2)]]
            );
            drop(prefix);
            assert_eq!(pool.used(), baseline);

            // The scan spends two nodes. Labels + properties spend two more
            // for the first result, so the second result's metadata refuses.
            // A fresh four-node hydration permit would incorrectly succeed.
            let mut client = connection(&server, nodes);
            let error = client
                .run(&root, statement, &vec![], &cold_options(3))
                .await
                .unwrap_err();
            assert_eq!(error.code, "Neo.ClientError.Statement.ExecutionFailed");
            assert!(
                error.message.contains("Warden execution budget exceeded"),
                "{}",
                error.message
            );
            assert!(
                client.pending.is_none(),
                "a hydrated prefix is never published"
            );
            assert!(client.buffered_output.is_none());
            assert_eq!(pool.used(), baseline);
            drop(
                buffered
                    .admit()
                    .unwrap_or_else(|error| panic!("{}", error.message)),
            );

            // The same connection remains usable after refusal, under its
            // original limited token, for a result requiring no graph metadata.
            client
                .run(
                    &root,
                    "MATCH (n:Person) RETURN 1 AS value ORDER BY n",
                    &vec![],
                    &cold_options(3),
                )
                .await
                .unwrap();
            assert_eq!(
                client.pending.as_ref().unwrap().rows,
                VecDeque::from([vec![Value::Int(1)], vec![Value::Int(1)]])
            );
            finish_cold_read(&root, &mut client).await;

            // Find the complete native identity-read budget without copying
            // the implementation's work formula into this regression. Its
            // exact successful budget cannot also fund Bolt output work.
            let (mut refused, mut admitted) = (0, 20_000_000);
            while admitted - refused > 1 {
                let middle = refused + (admitted - refused) / 2;
                let limited = token.attenuate(Restriction::MaxWork(middle)).unwrap();
                match crate::execute::buffered::collect(
                    &root,
                    db,
                    &limited,
                    None,
                    statement,
                    &parameters,
                )
                .await
                {
                    Ok(answer) => {
                        assert_eq!(answer.rows.len(), 2);
                        drop(answer);
                        admitted = middle;
                    }
                    Err(error) => {
                        assert_eq!(error.code, ErrorCode::Budget, "{}", error.message);
                        refused = middle;
                    }
                }
                assert_eq!(pool.used(), baseline);
            }
            let limited = token.attenuate(Restriction::MaxWork(admitted)).unwrap();
            let prefix = crate::execute::buffered::collect(
                &root,
                db,
                &limited,
                None,
                statement,
                &parameters,
            )
            .await
            .unwrap_or_else(|error| panic!("{}", error.message));
            assert_eq!(prefix.rows.len(), 2);
            drop(prefix);
            let mut client = connection(&server, limited);
            let error = client
                .run(&root, statement, &vec![], &cold_options(3))
                .await
                .unwrap_err();
            assert_eq!(error.code, "Neo.ClientError.Statement.ExecutionFailed");
            assert!(client.pending.is_none());
            assert!(client.buffered_output.is_none());
            assert_eq!(pool.used(), baseline);

            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let query = crate::query_cx(&contexts);
            drop(
                buffered
                    .admit()
                    .unwrap_or_else(|error| panic!("{}", error.message)),
            );
            drop(
                db.ordered_reads
                    .as_ref()
                    .unwrap()
                    .files(&root, &query)
                    .await
                    .unwrap_or_else(|error| panic!("{}", error.message)),
            );
            let mut retry = connection(&server, token);
            retry
                .run(&root, statement, &vec![], &cold_options(3))
                .await
                .unwrap();
            assert_eq!(
                retry.pending.as_ref().unwrap().rows,
                VecDeque::from([vec![cold_node(1, 9)], vec![cold_node(2, 7)]])
            );
            finish_cold_read(&root, &mut retry).await;
            assert_eq!(pool.used(), baseline);
            server.finish_shutdown(&root).await;
            writer.finish_shutdown(&root).await;
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_bolt_result_retains_both_slots_until_final_physical_flush() {
    let ((), report) = run_async_under_lab(0xb017_c01e, |root| async move {
        let (server, writer, token) = fixed_cold_database(
            &root,
            "bolt-cold-output-owner",
            crate::BufferedDefaultRead::Ordered,
        )
        .await;
        let db = &server.databases["test"];
        let buffered = db.buffered_reads.as_ref().unwrap();
        let ordered = db.ordered_reads.as_ref().unwrap();
        let pool = buffered.pool();
        let baseline = pool.used();
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let query = crate::query_cx(&contexts);
        let statement = "MATCH (n:Person) RETURN n ORDER BY n";
        let mut client = connection(&server, token.clone());
        client
            .run(&root, statement, &vec![], &cold_options(3))
            .await
            .unwrap();
        assert_eq!(
            client.pending.as_ref().unwrap().rows,
            VecDeque::from([vec![cold_node(1, 9)], vec![cold_node(2, 7)]])
        );
        assert!(pool.used() > baseline);
        assert!(buffered.admit().is_err());
        assert!(ordered.files(&root, &query).await.is_err());
        let mut first = io();
        let metadata = client.pull(&root, &mut first, 1, false).await.unwrap();
        assert_eq!(get(&metadata, "has_more"), Some(&Value::Bool(true)));
        first.respond(&Response::Success(metadata));
        client.flush(&root, &mut first).await.unwrap();
        assert!(client.pending.is_some());
        assert!(client.buffered_output.is_some());
        assert!(buffered.admit().is_err());
        assert!(ordered.files(&root, &query).await.is_err());

        let (stream, state) = WireIo::new([], true);
        // Keep the same transport buffer across partial/final PULL. Only
        // the sink's next flush behavior changes for this lifecycle probe.
        let mut last = first;
        last.stream = Box::new(stream);
        let metadata = client.pull(&root, &mut last, -1, false).await.unwrap();
        last.respond(&Response::Success(metadata));
        assert!(client.pending.is_none());
        assert!(client.buffered_output.is_some());
        let mut flush = Box::pin(client.flush(&root, &mut last));
        assert!(
            flush
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert!(
            !state.bytes().is_empty(),
            "all writes precede the pending flush"
        );
        assert!(buffered.admit().is_err());
        assert!(ordered.files(&root, &query).await.is_err());
        flush.await.unwrap();
        assert!(client.buffered_output.is_none());
        assert_eq!(last.out.capacity(), 0);
        assert_eq!(pool.used(), baseline);
        drop(
            buffered
                .admit()
                .unwrap_or_else(|error| panic!("{}", error.message)),
        );
        drop(
            ordered
                .files(&root, &query)
                .await
                .unwrap_or_else(|error| panic!("{}", error.message)),
        );

        // The extra adapter copy uses this same pool, and a one-byte-short
        // refusal preserves the original charge and both native slots.
        let mut answer = crate::execute::buffered::collect(
            &root,
            db,
            &token,
            None,
            statement,
            &GqlParameters::new(),
        )
        .await
        .unwrap_or_else(|error| panic!("{}", error.message));
        let bytes = buffered_copy_bytes(&answer.columns, &answer.rows, "test", &mut |_| Ok(()))
            .unwrap_or_else(|error| panic!("{}", error.message));
        assert!(pool.available() >= bytes);
        let pressure = pool.reserve(&query, pool.available() - bytes + 1).unwrap();
        let before = pool.used();
        let error = answer
            .retained
            .as_mut()
            .unwrap()
            .charge_copy(&query, bytes)
            .expect_err("one byte below the complete copy cannot allocate it");
        assert_eq!(error.code, ErrorCode::Budget);
        assert_eq!(pool.used(), before);
        assert!(buffered.admit().is_err());
        assert!(ordered.files(&root, &query).await.is_err());
        drop(pressure);
        answer
            .retained
            .as_mut()
            .unwrap()
            .charge_copy(&query, bytes)
            .unwrap_or_else(|error| panic!("{}", error.message));
        drop(answer);
        assert_eq!(pool.used(), baseline);

        // RESET and disconnect abandon a result without requiring PULL.
        client
            .run(&root, statement, &vec![], &cold_options(3))
            .await
            .unwrap();
        client
            .buffered_output
            .as_mut()
            .unwrap()
            .charge_copy(&query, 8192)
            .unwrap_or_else(|error| panic!("{}", error.message));
        last.out.reserve(8192);
        assert!(!client.handle(&root, &mut last, Request::Reset).await);
        assert!(
            last.out.capacity() < 8192,
            "RESET cannot retain the old charged capacity"
        );
        assert!(client.pending.is_none());
        assert!(client.buffered_output.is_none());
        assert_eq!(pool.used(), baseline);
        client
            .run(&root, statement, &vec![], &cold_options(3))
            .await
            .unwrap();
        drop(client);
        assert_eq!(pool.used(), baseline);
        server.finish_shutdown(&root).await;
        writer.finish_shutdown(&root).await;
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_bolt_scalar_preflight_keeps_domains_nested_values_and_atomic_refusals() {
    let cells = vec![
        WireValue::Count(u64::MAX),
        WireValue::WideInt(i128::MIN),
        WireValue::Average {
            numerator: 3,
            denominator: 2,
        },
        WireValue::List(vec![WireValue::Int(7), WireValue::Null]),
        WireValue::Map(vec![("date".into(), WireValue::Date("1970-01-02".into()))]),
    ];
    let rows = vec![cells];
    let columns = ["count", "integer", "average", "items", "map"].map(str::to_owned);
    let bytes = buffered_copy_bytes(&columns, &rows, "test", &mut |_| Ok(()))
        .unwrap_or_else(|error| panic!("{}", error.message));
    let (actual, retained) = collect_graph_output(
        rows,
        4096,
        &mut |_| Ok(()),
        &mut |_, _, _| panic!("scalar output must not request graph metadata"),
        &fgdb_gql::ReverseSymbolCatalog::default(),
    )
    .unwrap_or_else(|error| panic!("{}", error.message));
    assert!(bytes > retained);
    assert_eq!(
        actual,
        VecDeque::from([vec![
            Value::string("18446744073709551615"),
            Value::string("-170141183460469231731687303715884105728"),
            Value::Float(1.5),
            Value::List(vec![Value::Int(7), Value::Null]),
            Value::Map(vec![(
                "date".into(),
                Value::Struct {
                    tag: 0x44,
                    fields: vec![Value::Int(1)],
                },
            )]),
        ]])
    );
    for graph in [
        WireValue::Vertex(1),
        WireValue::Edge(2),
        WireValue::Vertices(vec![1]),
        WireValue::Edges(vec![2]),
        WireValue::Path {
            start: 1,
            steps: vec![(2, 3)],
        },
    ] {
        let rows = vec![
            vec![WireValue::Int(7)],
            vec![WireValue::Map(vec![(
                "nested".into(),
                WireValue::List(vec![graph]),
            )])],
        ];
        let bytes = buffered_copy_bytes(&["value".into()], &rows, "test", &mut |_| Ok(()))
            .unwrap_or_else(|error| panic!("{}", error.message));
        assert!(
            bytes > 4096,
            "the graph representation is admitted before hydration"
        );
        let mut reads = 0;
        let refusal = collect_graph_output(
            rows,
            4096,
            &mut |_| Ok(()),
            &mut |_, _, _| {
                reads += 1;
                Ok(None)
            },
            &fgdb_gql::ReverseSymbolCatalog::default(),
        )
        .expect_err("a missing later graph value must discard the converted scalar prefix");
        assert_eq!(refusal.code, ErrorCode::Execution);
        assert_eq!(reads, 1, "the first unavailable metadata stops conversion");
    }
    let empty_graph_lists = vec![vec![WireValue::Vertices(vec![]), WireValue::Edges(vec![])]];
    buffered_copy_bytes(
        &["nodes".into(), "edges".into()],
        &empty_graph_lists,
        "test",
        &mut |_| Ok(()),
    )
    .unwrap_or_else(|error| panic!("{}", error.message));
    let (empty, _) = collect_graph_output(
        empty_graph_lists,
        4096,
        &mut |_| Ok(()),
        &mut |_, _, _| panic!("empty identity lists do not read metadata"),
        &fgdb_gql::ReverseSymbolCatalog::default(),
    )
    .unwrap_or_else(|error| panic!("{}", error.message));
    assert_eq!(
        empty,
        VecDeque::from([vec![Value::List(vec![]), Value::List(vec![])]])
    );
    let mut nested = WireValue::Int(1);
    for _ in 0..fgdb_bolt::packstream::MAX_DEPTH {
        nested = WireValue::List(vec![nested]);
    }
    let refusal = buffered_copy_bytes(&["value".into()], &[vec![nested]], "test", &mut |_| Ok(()))
        .expect_err("the RECORD and field-list depths count towards the ceiling");
    assert_eq!(refusal.code, ErrorCode::Budget);
    let refusal = buffered_copy_bytes(&[], &[], "test", &mut |_| {
        Err(Refusal::new(ErrorCode::Cancelled, "cancelled"))
    })
    .expect_err("control failure wins before result allocation");
    assert_eq!(refusal.code, ErrorCode::Cancelled);
}

fn cold_messages(wire: &Io) -> Vec<Value> {
    let mut decoder = Dechunker::new(1 << 20);
    decoder.push(&wire.out);
    let mut messages = Vec::new();
    while let Some(message) = decoder.next_message().unwrap() {
        messages.push(fgdb_bolt::packstream::decode(&message).unwrap());
    }
    messages
}

fn cold_records(wire: &Io) -> Vec<Vec<Value>> {
    cold_messages(wire)
        .into_iter()
        .filter_map(|message| match message {
            Value::Struct {
                tag: 0x71,
                mut fields,
            } => {
                assert_eq!(fields.len(), 1);
                match fields.pop().unwrap() {
                    Value::List(row) => Some(row),
                    _ => panic!("RECORD must contain its field list"),
                }
            }
            _ => None,
        })
        .collect()
}

async fn cold_transaction_run(
    cx: &Cx,
    client: &mut Connection<'_>,
    wire: &mut Io,
    statement: &str,
) -> i64 {
    let metadata = client.run(cx, statement, &vec![], &vec![]).await.unwrap();
    let Some(Value::Int(qid)) = get(&metadata, "qid") else {
        panic!("explicit RUN must name its cursor: {metadata:?}");
    };
    let qid = *qid;
    wire.respond(&Response::Success(metadata));
    client.flush(cx, wire).await.unwrap();
    assert_eq!(wire.out.capacity(), 0);
    qid
}

async fn cold_transaction_pull(
    cx: &Cx,
    client: &mut Connection<'_>,
    wire: &mut Io,
    qid: i64,
    n: i64,
    discard: bool,
) -> (Vec<Vec<Value>>, Map) {
    let metadata = client
        .pull_selected(cx, wire, n, qid, discard)
        .await
        .unwrap();
    assert!(get(&metadata, "bookmark").is_none());
    let rows = cold_records(wire);
    wire.respond(&Response::Success(metadata.clone()));
    client.flush(cx, wire).await.unwrap();
    assert_eq!(wire.out.capacity(), 0);
    (rows, metadata)
}

#[test]
fn cold_bolt_transactions_pin_graph_metadata_and_multiplex_result_owners() {
    use crate::BufferedDefaultRead::{Ordered, Source};
    use fgdb_delta_types::{PropertyKeyId, RelationId};
    use fgdb_types::CanonicalScalar;

    let ((), report) = run_async_under_lab(0xb017_c030, |root| async move {
        for (policy, name) in [
            (Source, "bolt-cold-transaction-source"),
            (Ordered, "bolt-cold-transaction-ordered"),
        ] {
            let (server, writer, token) =
                fixed_cold_database_with_slots(&root, name, policy, 2).await;
            let db = &server.databases["test"];
            let buffered = db.buffered_reads.as_ref().unwrap();
            let ordered = db.ordered_reads.as_ref().unwrap();
            let pool = buffered.pool();
            let baseline = pool.used();
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let query = crate::query_cx(&contexts);
            let mut client = connection(&server, token);
            let mut wire = io();
            let opened = client.begin(&root, &cold_options(3)).await.unwrap();
            wire.respond(&Response::Success(opened));
            client.flush(&root, &mut wire).await.unwrap();
            assert_eq!(client.transaction.as_ref().unwrap().seq, CommitSeq(3));

            let mut update = fgdb::WriteBatch::new(RelationId(1));
            update.set_vertex_property(VId(1), PropertyKeyId(1), Some(CanonicalScalar::Int(90)));
            update.set_edge_property(
                fgdb_types::EId(101),
                PropertyKeyId(1),
                Some(CanonicalScalar::Int(110)),
            );
            assert_eq!(
                writer.databases["test"]
                    .db
                    .write(&root)
                    .await
                    .unwrap()
                    .write(&contexts.commit(), update)
                    .await
                    .unwrap(),
                CommitSeq(4)
            );

            assert_eq!(
                cold_transaction_run(&root, &mut client, &mut wire, "MATCH (n:Person) RETURN n")
                    .await,
                0
            );
            assert_eq!(
                cold_transaction_run(
                    &root,
                    &mut client,
                    &mut wire,
                    "MATCH (a)-[r:R]->(b) RETURN r,a,b",
                )
                .await,
                1
            );
            let charged = pool.used();
            assert!(charged > baseline);
            assert!(buffered.admit().is_err(), "both result slots remain owned");
            if policy == Ordered {
                assert!(ordered.files(&root, &query).await.is_err());
            }
            let (rows, partial) =
                cold_transaction_pull(&root, &mut client, &mut wire, 0, 1, false).await;
            assert_eq!(rows, vec![vec![cold_node(1, 9)]]);
            assert_eq!(get(&partial, "has_more"), Some(&Value::Bool(true)));
            assert_eq!(pool.used(), charged, "partial queues retain their capacity");
            assert!(buffered.admit().is_err());

            // Exhaust the newest result while its final socket flush stalls.
            let (stream, state) = WireIo::new([], true);
            wire.stream = Box::new(stream);
            let metadata = client
                .pull_selected(&root, &mut wire, -1, -1, false)
                .await
                .unwrap();
            assert_eq!(
                cold_records(&wire),
                vec![vec![
                    cold_relationship(11, false),
                    cold_node(1, 9),
                    cold_node(2, 7)
                ]]
            );
            wire.respond(&Response::Success(metadata));
            assert!(client.buffered_output.is_some());
            let mut flush = Box::pin(client.flush(&root, &mut wire));
            assert!(
                flush
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            assert!(!state.bytes().is_empty());
            assert_eq!(pool.used(), charged);
            assert!(buffered.admit().is_err());
            if policy == Ordered {
                assert!(ordered.files(&root, &query).await.is_err());
            }
            flush.await.unwrap();
            assert_eq!(wire.out.capacity(), 0);
            assert!(client.buffered_output.is_none());
            assert!(pool.used() < charged);
            let available = buffered
                .admit()
                .unwrap_or_else(|error| panic!("{}", error.message));
            assert!(
                buffered.admit().is_err(),
                "the older cursor still owns one slot"
            );
            drop(available);
            assert!(
                client
                    .pull_selected(&root, &mut wire, -1, -1, false)
                    .await
                    .is_err(),
                "consuming qid 1 must not make -1 alias the older qid 0"
            );
            let (rows, done) =
                cold_transaction_pull(&root, &mut client, &mut wire, 0, -1, false).await;
            assert_eq!(rows, vec![vec![cold_node(2, 7)]]);
            assert!(get(&done, "has_more").is_none());

            // Explicit historical syntax is legal only at this same BEGIN cut.
            assert_eq!(
                cold_transaction_run(
                    &root,
                    &mut client,
                    &mut wire,
                    "MATCH (n:Person) FOR SYSTEM_TIME AS OF SEQ 3 RETURN n.score AS score ORDER BY n",
                )
                .await,
                2
            );
            let (rows, _) =
                cold_transaction_pull(&root, &mut client, &mut wire, 2, -1, false).await;
            assert_eq!(rows, vec![vec![Value::Int(9)], vec![Value::Int(7)]]);
            if policy == Ordered {
                assert_eq!(
                    cold_transaction_run(
                        &root,
                        &mut client,
                        &mut wire,
                        "MATCH (n:Person) RETURN collect(n) AS nodes",
                    )
                    .await,
                    3
                );
                let (rows, _) =
                    cold_transaction_pull(&root, &mut client, &mut wire, 3, -1, false).await;
                assert_eq!(
                    rows,
                    vec![vec![Value::List(vec![cold_node(1, 9), cold_node(2, 7)])]]
                );
            }
            let closed = client.commit_transaction(&root).await.unwrap();
            assert_eq!(
                get(&closed, "bookmark").and_then(Value::as_str),
                Some("fgdb:test:3")
            );
            assert!(client.transaction.is_none());
            assert_eq!(pool.used(), baseline);
            server.finish_shutdown(&root).await;
            writer.finish_shutdown(&root).await;
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_bolt_transactions_keep_nodes_cumulative_through_graph_hydration_and_failed_run() {
    use crate::BufferedDefaultRead::{Ordered, Source};
    use fgdb_warden::Restriction;

    let ((), report) = run_async_under_lab(0xb017_c031, |root| async move {
        for (policy, name) in [
            (Source, "bolt-cold-transaction-nodes-source"),
            (Ordered, "bolt-cold-transaction-nodes-ordered"),
        ] {
            let (server, writer, token) =
                fixed_cold_database_with_slots(&root, name, policy, 2).await;
            let db = &server.databases["test"];
            let pool = db.buffered_reads.as_ref().unwrap().pool();
            let baseline = pool.used();
            let limited = token.attenuate(Restriction::MaxNodes(7)).unwrap();
            let mut client = connection(&server, limited);
            let mut wire = io();
            client.begin(&root, &cold_options(3)).await.unwrap();
            let scalar = "MATCH (n:Person) RETURN n.score AS score ORDER BY n";
            assert_eq!(
                cold_transaction_run(&root, &mut client, &mut wire, scalar).await,
                0
            );
            let (rows, partial) =
                cold_transaction_pull(&root, &mut client, &mut wire, 0, 1, false).await;
            assert_eq!(rows, vec![vec![Value::Int(9)]]);
            assert_eq!(get(&partial, "has_more"), Some(&Value::Bool(true)));
            assert_eq!(
                cold_transaction_run(&root, &mut client, &mut wire, scalar).await,
                1
            );
            cold_transaction_pull(&root, &mut client, &mut wire, 1, -1, true).await;

            // Two scans spent four nodes. The next scan spends two more;
            // labels for its first node use the seventh. Properties must
            // refuse under that SAME permit, before any graph row escapes.
            assert!(
                !client
                    .handle(
                        &root,
                        &mut wire,
                        Request::Run {
                            query: "MATCH (n:Person) RETURN n".into(),
                            parameters: vec![],
                            extra: vec![],
                        }
                    )
                    .await
            );
            let messages = cold_messages(&wire);
            let [Value::Struct { tag: 0x7f, fields }] = messages.as_slice() else {
                panic!("expected an atomic budget FAILURE: {messages:?}");
            };
            let [Value::Map(error)] = fields.as_slice() else {
                panic!("invalid FAILURE");
            };
            assert!(
                get(error, "message")
                    .and_then(Value::as_str)
                    .unwrap()
                    .contains("Warden execution budget exceeded")
            );
            assert!(cold_records(&wire).is_empty());
            assert!(client.failed);
            assert!(client.pending.is_none());
            assert!(
                client.transaction.is_none(),
                "a failed RUN also retires the older cursor"
            );
            assert!(client.buffered_output.is_none());
            assert_eq!(pool.used(), baseline);
            client.flush(&root, &mut wire).await.unwrap();

            assert!(!client.handle(&root, &mut wire, Request::Reset).await);
            client.flush(&root, &mut wire).await.unwrap();
            client.begin(&root, &cold_options(3)).await.unwrap();
            assert_eq!(
                cold_transaction_run(&root, &mut client, &mut wire, "MATCH (n:Person) RETURN n")
                    .await,
                0
            );
            let (rows, _) =
                cold_transaction_pull(&root, &mut client, &mut wire, 0, -1, false).await;
            assert_eq!(rows, vec![vec![cold_node(1, 9)], vec![cold_node(2, 7)]]);
            client.commit_transaction(&root).await.unwrap();
            assert_eq!(pool.used(), baseline);
            server.finish_shutdown(&root).await;
            writer.finish_shutdown(&root).await;
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_bolt_transactions_never_mint_a_new_work_allowance_for_the_next_statement() {
    use crate::BufferedDefaultRead::{Ordered, Source};
    use fgdb_warden::Restriction;

    let ((), report) = run_async_under_lab(0xb017_c032, |root| async move {
        for (policy, name) in [
            (Source, "bolt-cold-transaction-work-source"),
            (Ordered, "bolt-cold-transaction-work-ordered"),
        ] {
            let (server, writer, token) = fixed_cold_database(&root, name, policy).await;
            let db = &server.databases["test"];
            let pool = db.buffered_reads.as_ref().unwrap().pool();
            let baseline = pool.used();
            let statement = "MATCH (n:Person) RETURN n.score AS score ORDER BY n";
            // Find the real checked adapter's minimum successful allowance;
            // preparation, query, metadata and conversion all participate.
            let (mut refused, mut admitted) = (0, 20_000_000);
            while admitted - refused > 1 {
                let middle = refused + (admitted - refused) / 2;
                let limited = token.attenuate(Restriction::MaxWork(middle)).unwrap();
                let mut trial = connection(&server, limited);
                let result = match trial.begin(&root, &cold_options(3)).await {
                    Ok(_) => trial.run(&root, statement, &vec![], &vec![]).await,
                    Err(error) => Err(error),
                };
                match &result {
                    Ok(_) => admitted = middle,
                    Err(error) => {
                        assert_eq!(
                            error.code, "Neo.ClientError.Statement.ExecutionFailed",
                            "{}",
                            error.message
                        );
                        refused = middle;
                    }
                }
                drop(result);
                drop(trial);
                assert_eq!(pool.used(), baseline);
            }
            let limited = token.attenuate(Restriction::MaxWork(admitted)).unwrap();
            let mut client = connection(&server, limited);
            let mut wire = io();
            client.begin(&root, &cold_options(3)).await.unwrap();
            assert_eq!(
                cold_transaction_run(&root, &mut client, &mut wire, statement).await,
                0
            );
            cold_transaction_pull(&root, &mut client, &mut wire, 0, -1, true).await;
            let error = client
                .run(&root, statement, &vec![], &vec![])
                .await
                .unwrap_err();
            assert_eq!(
                error.code, "Neo.ClientError.Statement.ExecutionFailed",
                "{}",
                error.message
            );
            assert!(client.transaction.is_none());
            assert!(client.pending.is_none());
            assert_eq!(pool.used(), baseline);

            let mut retry = connection(&server, token);
            retry.begin(&root, &cold_options(3)).await.unwrap();
            for qid in 0..2 {
                assert_eq!(
                    cold_transaction_run(&root, &mut retry, &mut wire, statement).await,
                    qid
                );
                cold_transaction_pull(&root, &mut retry, &mut wire, qid, -1, true).await;
            }
            retry.commit_transaction(&root).await.unwrap();
            assert_eq!(pool.used(), baseline);
            server.finish_shutdown(&root).await;
            writer.finish_shutdown(&root).await;
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_bolt_transaction_reset_retires_a_cancelled_final_flush_before_its_guards() {
    use crate::BufferedDefaultRead::{Ordered, Source};

    let ((), report) = run_async_under_lab(0xb017_c033, |root| async move {
        for (policy, name) in [
            (Source, "bolt-cold-transaction-reset-source"),
            (Ordered, "bolt-cold-transaction-reset-ordered"),
        ] {
            let (server, writer, token) = fixed_cold_database(&root, name, policy).await;
            let db = &server.databases["test"];
            let buffered = db.buffered_reads.as_ref().unwrap();
            let ordered = db.ordered_reads.as_ref().unwrap();
            let pool = buffered.pool();
            let baseline = pool.used();
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let query = crate::query_cx(&contexts);
            let mut client = connection(&server, token.clone());
            let mut wire = io();
            client.begin(&root, &cold_options(3)).await.unwrap();
            cold_transaction_run(&root, &mut client, &mut wire, "MATCH (n:Person) RETURN n").await;
            cold_transaction_pull(&root, &mut client, &mut wire, 0, 1, false).await;
            assert!(buffered.admit().is_err());

            let (stream, state) = WireIo::new([], true);
            wire.stream = Box::new(stream);
            let metadata = client
                .pull_selected(&root, &mut wire, -1, 0, false)
                .await
                .unwrap();
            wire.respond(&Response::Success(metadata));
            let charged = pool.used();
            let mut flush = Box::pin(client.flush(&root, &mut wire));
            assert!(
                flush
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            assert!(!state.bytes().is_empty());
            drop(flush);
            assert!(client.pending.is_none());
            assert!(client.buffered_output.is_some());
            assert!(wire.out.capacity() > 0);
            assert_eq!(pool.used(), charged);
            assert!(buffered.admit().is_err());
            if policy == Ordered {
                assert!(ordered.files(&root, &query).await.is_err());
            }

            assert!(!client.handle(&root, &mut wire, Request::Reset).await);
            assert!(client.transaction.is_none());
            assert!(client.buffered_output.is_none());
            assert_eq!(pool.used(), baseline);
            assert!(client.flush(&root, &mut wire).await.is_err());
            assert!(
                wire.failed,
                "a cancelled physical flush permanently closes its stream"
            );
            drop(
                buffered
                    .admit()
                    .unwrap_or_else(|error| panic!("{}", error.message)),
            );
            drop(
                ordered
                    .files(&root, &query)
                    .await
                    .unwrap_or_else(|error| panic!("{}", error.message)),
            );

            // The damaged stream cannot be replayed. Reconnect to reuse the
            // released slot, then disconnect with a live partial cursor.
            drop(client);
            let mut client = connection(&server, token);
            let mut wire = io();
            client.begin(&root, &cold_options(3)).await.unwrap();
            cold_transaction_run(&root, &mut client, &mut wire, "MATCH (n:Person) RETURN n").await;
            cold_transaction_pull(&root, &mut client, &mut wire, 0, 1, false).await;
            assert_eq!(wire.out.capacity(), 0);
            drop(client);
            assert_eq!(pool.used(), baseline);
            server.finish_shutdown(&root).await;
            writer.finish_shutdown(&root).await;
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_bolt_transactions_refuse_cut_changes_writes_and_retired_authority() {
    use crate::BufferedDefaultRead::{Ordered, Source};

    let ((), report) = run_async_under_lab(0xb017_c034, |root| async move {
        for (policy, name) in [
            (Source, "bolt-cold-transaction-refusals-source"),
            (Ordered, "bolt-cold-transaction-refusals-ordered"),
        ] {
            let (server, writer, token) = fixed_cold_database(&root, name, policy).await;
            let db = &server.databases["test"];
            let pool = db.buffered_reads.as_ref().unwrap().pool();
            let baseline = pool.used();
            let mut client = connection(&server, token.clone());
            let mut wire = io();
            let error = client.begin(&root, &cold_options(4)).await.unwrap_err();
            assert_eq!(error.code, "Neo.TransientError.General.DatabaseUnavailable");
            assert!(client.transaction.is_none());
            assert_eq!(pool.used(), baseline);

            for statement in [
                "MATCH (n:Person) FOR SYSTEM_TIME AS OF SEQ 2 RETURN n",
                "CREATE (n:Person)",
            ] {
                client.begin(&root, &cold_options(3)).await.unwrap();
                assert!(
                    client
                        .run(&root, statement, &vec![], &vec![])
                        .await
                        .is_err()
                );
                assert!(client.transaction.is_none());
                assert!(client.pending.is_none());
                assert_eq!(pool.used(), baseline);
            }

            client.begin(&root, &cold_options(3)).await.unwrap();
            cold_transaction_run(&root, &mut client, &mut wire, "MATCH (n:Person) RETURN n").await;
            cold_transaction_pull(&root, &mut client, &mut wire, 0, 1, false).await;
            let error = client
                .run(
                    &root,
                    "MATCH (n:Person) RETURN n",
                    &vec![],
                    &cold_options(4),
                )
                .await
                .unwrap_err();
            assert!(
                error
                    .message
                    .contains("newer than the fixed transaction snapshot")
            );
            assert!(client.transaction.is_none());
            assert!(client.pending.is_none());
            assert_eq!(pool.used(), baseline);

            // Open an idle owner while the sole execution slot is available.
            // Both owners must recheck the original authority after it retires.
            let mut idle = connection(&server, token);
            idle.begin(&root, &cold_options(3)).await.unwrap();
            client.begin(&root, &cold_options(3)).await.unwrap();
            cold_transaction_run(&root, &mut client, &mut wire, "MATCH (n:Person) RETURN n").await;
            assert!(db.buffered_reads.as_ref().unwrap().admit().is_err());
            db.authority.retire();
            let error = client
                .run(&root, "MATCH (n:Person) RETURN n", &vec![], &vec![])
                .await
                .unwrap_err();
            assert_eq!(error.code, "Neo.ClientError.Security.Forbidden");
            assert!(error.message.contains("authority retired"));
            assert!(client.transaction.is_none());
            assert!(client.pending.is_none());
            let error = idle.commit_transaction(&root).await.unwrap_err();
            assert_eq!(error.code, "Neo.ClientError.Security.Forbidden");
            assert!(error.message.contains("authority retired"));
            assert!(idle.transaction.is_none());
            assert_eq!(pool.used(), baseline);
            server.finish_shutdown(&root).await;
            writer.finish_shutdown(&root).await;
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
