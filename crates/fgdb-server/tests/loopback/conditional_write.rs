//! Exact-frontier writes over FGP and HTTP use one native autocommit owner.
use super::*;

async fn connected(cx: &Cx, address: SocketAddr, scope: &Grant) -> Client {
    let mut client = Client::connect(cx, address, token(scope)).await.unwrap();
    client.select(cx, "social").await.unwrap();
    client
}

#[test]
fn conditional_writes_refuse_stale_clients_and_preserve_returning_and_no_effects() {
    run(async |cx| {
        let (address, shutdown, mut task) = start(cx, "conditional-write-fgp").await;
        let mut winner = connected(cx, address, &grant(Rights::ReadWrite)).await;
        let mut loser = connected(cx, address, &grant(Rights::ReadWrite)).await;
        let seeded = winner
            .execute_write_if_current(cx, 0, "CREATE (:Person {age:1})", vec![])
            .await
            .unwrap();
        assert_eq!(
            seeded.outcome,
            Outcome::WriteCommitted {
                seq: 1,
                statements: 1
            }
        );
        for client in [&mut winner, &mut loser] {
            let observed = client
                .execute(
                    cx,
                    ExecuteMode::Read,
                    "MATCH (n:Person) RETURN n.age AS age",
                    vec![],
                )
                .await
                .unwrap();
            assert_eq!(observed.outcome, Outcome::Rows { seq: 1 });
            assert_eq!(observed.rows, [vec![WireValue::Int(1)]]);
        }
        let answer = winner
            .execute_write_if_current(cx, 1, "MATCH (n:Person) SET n.age=2", vec![])
            .await
            .unwrap();
        assert_eq!(
            answer.outcome,
            Outcome::WriteCommitted {
                seq: 2,
                statements: 1
            }
        );
        for query in [
            "MATCH (n:Person) SET n.age=3 RETURN n.age AS age",
            "MATCH (n:Person) WHERE n.age=99 SET n.age=3",
            "CREATE (n:Person) RETURN 7 AS value",
        ] {
            let error = loser
                .execute_write_if_current(cx, 1, query, vec![])
                .await
                .unwrap_err();
            match error {
                ClientError::Server { code, message } => {
                    assert_eq!(code, ErrorCode::Conflict);
                    assert_eq!(
                        message,
                        "the expected frontier is no longer current; no write was executed"
                    );
                }
                other => panic!("expected conditional conflict, got {other}"),
            }
        }
        let observed = loser
            .execute(
                cx,
                ExecuteMode::Read,
                "MATCH (n:Person) RETURN n.age AS age",
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(observed.rows, [vec![WireValue::Int(2)]]);
        assert_eq!(observed.outcome, Outcome::Rows { seq: 2 });
        let no_effect = loser
            .execute_write_if_current(cx, 2, "MATCH (n:Person) WHERE n.age=99 SET n.age=3", vec![])
            .await
            .unwrap();
        assert_eq!(
            no_effect.outcome,
            Outcome::ReadClosed {
                seq: 2,
                statements: 1
            }
        );
        let returned = loser
            .execute_write_if_current(
                cx,
                2,
                "CREATE (n:Person {age:$age}) RETURN n.age AS age",
                vec![("age".into(), WireValue::Int(9))],
            )
            .await
            .unwrap();
        assert_eq!(returned.columns, ["age"]);
        assert_eq!(returned.rows, [vec![WireValue::Int(9)]]);
        assert_eq!(
            returned.outcome,
            Outcome::WriteCommitted {
                seq: 3,
                statements: 1
            }
        );

        let mut read_only = connected(cx, address, &grant(Rights::Read)).await;
        assert_eq!(
            server_code(
                read_only
                    .execute_write_if_current(
                        cx,
                        0,
                        "invalid syntax",
                        vec![("bad".into(), WireValue::Vertex(7))],
                    )
                    .await
                    .unwrap_err()
            ),
            ErrorCode::PermissionDenied
        );
        let mut write_only = connected(cx, address, &grant(Rights::Write)).await;
        assert_eq!(
            server_code(
                write_only
                    .execute_write_if_current(cx, 3, "MATCH (n:Person) SET n.age=100", vec![])
                    .await
                    .unwrap_err()
            ),
            ErrorCode::PermissionDenied,
            "MATCH reads require read authority even when the result has no rows"
        );
        let mut restricted = grant(Rights::ReadWrite);
        restricted.properties = Scope::only([PropertyKeyId(1)]);
        let mut scoped = connected(cx, address, &restricted).await;
        assert_eq!(
            server_code(
                scoped
                    .execute_write_if_current(cx, 3, "MATCH (n:Person) SET n.age=100", vec![],)
                    .await
                    .unwrap_err()
            ),
            ErrorCode::PermissionDenied
        );
        let mut stats_grant = grant(Rights::ReadWrite);
        stats_grant.limits.max_rows = 0;
        let mut stats = connected(cx, address, &stats_grant).await;
        let answer = stats
            .execute_write_if_current(cx, 3, "MATCH (n:Person) SET n.age=4", vec![])
            .await
            .unwrap();
        assert!(answer.rows.is_empty());
        assert_eq!(
            answer.outcome,
            Outcome::WriteCommitted {
                seq: 4,
                statements: 1
            }
        );
        let observed = winner
            .execute(
                cx,
                ExecuteMode::Read,
                "MATCH (n:Person) RETURN n.age AS age",
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(
            observed.rows,
            [vec![WireValue::Int(4)], vec![WireValue::Int(4)]]
        );
        assert_eq!(observed.outcome, Outcome::Rows { seq: 4 });
        stats.close(cx).await.unwrap();
        scoped.close(cx).await.unwrap();
        read_only.close(cx).await.unwrap();
        loser.close(cx).await.unwrap();
        winner.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
    });
}

#[test]
fn http_conditional_writes_parse_exact_sequences_and_authorize_before_body() {
    run(async |cx| {
        let server = Arc::new(served(cx, "conditional-write-http").await);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let shutdown = server.shutdown();
        let mut task = cx
            .spawn(move |child| async move {
                server
                    .serve_http(&child, listener, vec!["127.0.0.1".into()])
                    .await
                    .unwrap();
            })
            .unwrap();
        let owner = token(&grant(Rights::ReadWrite));
        let reader = token(&grant(Rights::Read));
        let host = "127.0.0.1";
        let path = "/v1/databases/social/write-if-current";
        let (status, body) = http(address, "POST", path, host, Some(&owner),
            r#"{"statement":"CREATE (:Person {age:$age})","parameters":{"age":1},"expected_seq":"0"}"#,
        ).await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("\"seq\":1"), "{body}");
        assert!(body.contains("\"committed\":true"), "{body}");
        let (status, body) = http(
            address,
            "POST",
            path,
            host,
            Some(&owner),
            r#"{"statement":"MATCH (n:Person) SET n.age=2 RETURN n.age AS age","expected_seq":1}"#,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert!(
            body.contains(r#""rows":[[{"type":"int","value":"2"}]]"#),
            "{body}"
        );
        assert!(body.contains("\"seq\":2"), "{body}");

        for statement in [
            "MATCH (n:Person) SET n.age=3",
            "MATCH (n:Person) WHERE n.age=99 SET n.age=3",
            "CREATE (n:Person) RETURN 7 AS value",
        ] {
            let body = format!(
                r#"{{"statement":{},"expected_seq":"1"}}"#,
                fgdb_protocol::json::quote(statement)
            );
            let (status, response) = http(address, "POST", path, host, Some(&owner), &body).await;
            assert_eq!(status, 409, "{response}");
            assert!(response.contains("\"conflict\""), "{response}");
            assert!(!response.contains("\"seq\""), "{response}");
        }
        let (status, body) = http(
            address,
            "POST",
            path,
            host,
            Some(&owner),
            r#"{"statement":"MATCH (n:Person) WHERE n.age=99 SET n.age=3","expected_seq":"2"}"#,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("\"seq\":2"), "{body}");
        assert!(body.contains("\"committed\":false"), "{body}");
        let (status, body) = http(
            address,
            "POST",
            "/v1/databases/social/query",
            host,
            Some(&reader),
            r#"{"statement":"MATCH (n:Person) RETURN n.age AS age"}"#,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert!(
            body.contains(r#""rows":[[{"type":"int","value":"2"}]]"#),
            "{body}"
        );

        for body in [
            r#"{"statement":"CREATE (n)","expected_seq":"18446744073709551616"}"#,
            r#"{"statement":"CREATE (n)","expected_seq":1.0}"#,
            r#"{"statement":"CREATE (n)","expected_seq":"-1"}"#,
            r#"{"statement":"CREATE (n)"}"#,
            r#"{"statement":"CREATE (n)","expected_seq":"2","stream":true}"#,
        ] {
            let (status, response) = http(address, "POST", path, host, Some(&owner), body).await;
            assert_eq!(status, 400, "{response}");
            assert!(response.contains("\"protocol\""), "{response}");
        }
        for expected in ["18446744073709551615", "\"18446744073709551615\""] {
            let body = format!(r#"{{"statement":"CREATE (n)","expected_seq":{expected}}}"#);
            let (status, response) = http(address, "POST", path, host, Some(&owner), &body).await;
            assert_eq!(status, 409, "{response}");
            assert!(response.contains("\"conflict\""), "{response}");
        }
        let (status, body) = http(address, "POST", path, host, Some(&reader), "invalid json").await;
        assert_eq!(status, 403, "{body}");
        assert!(body.contains("\"permission_denied\""), "{body}");
        let (status, body) = http(address, "GET", path, host, Some(&owner), "").await;
        assert_eq!(status, 405, "{body}");
        shutdown.trigger();
        task.join(cx).await.unwrap();
    });
}

#[test]
fn http_branch_heads_match_fgp_and_guard_exact_durable_revisions() {
    use fgdb_protocol::body::BranchHead;

    run(async |cx| {
        let name = "conditional-head-http";
        let server = Arc::new(served(cx, name).await);
        let shutdown = server.shutdown();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let http_server = Arc::clone(&server);
        let mut http_task = cx
            .spawn(move |child| async move {
                http_server
                    .serve_http(&child, listener, vec!["127.0.0.1".into()])
                    .await
                    .unwrap();
            })
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fgp_address = listener.local_addr().unwrap();
        let fgp_server = Arc::clone(&server);
        let mut fgp_task = cx
            .spawn(move |child| async move {
                fgp_server.serve(&child, listener).await.unwrap();
            })
            .unwrap();
        let mut native = connected(cx, fgp_address, &grant(Rights::ReadWrite)).await;
        let owner = token(&grant(Rights::ReadWrite));
        let reader = token(&grant(Rights::Read));
        let host = "127.0.0.1";
        let head_path = "/v1/databases/social/branch-head";
        let write_path = "/v1/databases/social/write-if-head";
        let (status, body) = http(address, "GET", head_path, host, Some(&owner), "").await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body, r#"{"v":1,"head":null}"#);
        assert_eq!(
            native.current_branch_head(cx).await.unwrap(),
            BranchHead::Empty
        );
        let (status, body) = http(address, "POST", write_path, host, Some(&owner),
            r#"{"expected_head":null,"statement":"CREATE (n:Person {age:$age}) RETURN n.age AS age","parameters":{"age":1}}"#,
        ).await;
        assert_eq!(status, 200, "{body}");
        assert!(
            body.contains(r#""rows":[[{"type":"int","value":"1"}]]"#),
            "{body}"
        );
        let BranchHead::Recorded { seq, chain_hash } =
            native.current_branch_head(cx).await.unwrap()
        else {
            panic!("successful write must publish a recorded head");
        };
        assert_eq!(seq.get(), 1);
        let head = format!(
            r#"{{"seq":"{seq}","chain_hash":"{}"}}"#,
            fgdb_protocol::json::hex(&chain_hash)
        );
        let (status, body) = http(address, "GET", head_path, host, Some(&owner), "").await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body, format!(r#"{{"v":1,"head":{head}}}"#));
        // A matching sequence alone must not admit a different chain. The
        // comparison also precedes query binding and exposes no current head.
        let mut wrong_hash = chain_hash;
        wrong_hash[31] ^= 1;
        for expected in [
            "null".to_owned(),
            format!(
                r#"{{"seq":1,"chain_hash":"{}"}}"#,
                fgdb_protocol::json::hex(&wrong_hash)
            ),
        ] {
            let request =
                format!(r#"{{"expected_head":{expected},"statement":"invalid query syntax"}}"#);
            let (status, body) =
                http(address, "POST", write_path, host, Some(&owner), &request).await;
            assert_eq!(status, 409, "{body}");
            assert!(body.contains(r#""code":"conflict""#), "{body}");
            assert!(!body.contains("chain_hash"), "{body}");
        }
        let request = format!(
            r#"{{"expected_head":{head},"statement":"MATCH (n:Person) SET n.age=$age RETURN n.age AS age","parameters":{{"age":2}}}}"#
        );
        let (status, body) = http(address, "POST", write_path, host, Some(&owner), &request).await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains(r#""seq":2"#), "{body}");
        assert!(
            body.contains(r#""rows":[[{"type":"int","value":"2"}]]"#),
            "{body}"
        );
        let (status, body) = http(address, "POST", write_path, host, Some(&owner), &request).await;
        assert_eq!(status, 409, "{body}");
        let final_head = native.current_branch_head(cx).await.unwrap();
        let BranchHead::Recorded { seq, chain_hash } = final_head else {
            panic!("recorded history became empty")
        };
        assert_eq!(seq.get(), 2);
        let final_json = format!(
            r#"{{"seq":"{seq}","chain_hash":"{}"}}"#,
            fgdb_protocol::json::hex(&chain_hash)
        );
        let request = format!(
            r#"{{"expected_head":{final_json},"statement":"MATCH (n:Person) WHERE n.age=99 SET n.age=3"}}"#
        );
        let (status, body) = http(address, "POST", write_path, host, Some(&owner), &request).await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains(r#""committed":false"#), "{body}");
        assert_eq!(native.current_branch_head(cx).await.unwrap(), final_head);

        // Whole-branch hashes cannot be exposed through a restricted view.
        let mut scoped = grant(Rights::ReadWrite);
        scoped.properties = Scope::only([PropertyKeyId(2)]);
        let restricted = token(&scoped);
        for credential in [&reader, &restricted] {
            let (status, body) = http(address, "GET", head_path, host, Some(credential), "").await;
            assert_eq!(status, 403, "{body}");
            assert!(!body.contains("chain_hash"), "{body}");
        }
        let (status, body) = http(
            address,
            "POST",
            write_path,
            host,
            Some(&reader),
            "invalid json",
        )
        .await;
        assert_eq!(status, 403, "{body}");
        for expected in [
            "{}",
            r#"{"seq":"0","chain_hash":"00"}"#,
            r#"{"seq":-1,"chain_hash":"00"}"#,
            r#"{"seq":1.0,"chain_hash":"00"}"#,
            r#"{"seq":"18446744073709551616","chain_hash":"00"}"#,
            r#"{"seq":"2","chain_hash":"00"}"#,
            r#"{"seq":"2"}"#,
            "false",
        ] {
            let request =
                format!(r#"{{"expected_head":{expected},"statement":"CREATE (:Person)"}}"#);
            let (status, body) =
                http(address, "POST", write_path, host, Some(&owner), &request).await;
            assert_eq!(status, 400, "{body}");
        }
        for request in [
            r#"{"statement":"CREATE (:Person)"}"#.to_owned(),
            format!(
                r#"{{"expected_head":{final_json},"expected_seq":2,"statement":"CREATE (:Person)"}}"#
            ),
            format!(
                r#"{{"expected_head":{{"seq":"2","chain_hash":"{}","extra":true}},"statement":"CREATE (:Person)"}}"#,
                fgdb_protocol::json::hex(&chain_hash)
            ),
            format!(
                r#"{{"expected_head":{{"seq":"2","chain_hash":"{}"}},"statement":"CREATE (:Person)"}}"#,
                "z".repeat(64)
            ),
        ] {
            let (status, body) =
                http(address, "POST", write_path, host, Some(&owner), &request).await;
            assert_eq!(status, 400, "{body}");
        }
        for sequence in ["18446744073709551615", "\"18446744073709551615\""] {
            let request = format!(
                r#"{{"expected_head":{{"seq":{sequence},"chain_hash":"{}"}},"statement":"CREATE (:Person)"}}"#,
                fgdb_protocol::json::hex(&chain_hash)
            );
            let (status, body) =
                http(address, "POST", write_path, host, Some(&owner), &request).await;
            assert_eq!(
                status, 409,
                "full-width sequence must parse exactly: {body}"
            );
        }
        for (method, path) in [("POST", head_path), ("GET", write_path)] {
            let (status, body) = http(address, method, path, host, Some(&owner), "").await;
            assert_eq!(status, 405, "{body}");
        }
        let observed = native
            .execute(
                cx,
                ExecuteMode::Read,
                "MATCH (n:Person) RETURN n.age AS age",
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(observed.rows, [vec![WireValue::Int(2)]]);
        assert_eq!(observed.outcome, Outcome::Rows { seq: 2 });
        native.close(cx).await.unwrap();
        shutdown.trigger();
        http_task.join(cx).await.unwrap();
        fgp_task.join(cx).await.unwrap();
        drop(server);
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        let reopened = Database::open(&contexts.commit(), scratch(name), keys())
            .await
            .unwrap();
        let marker = reopened.branch_head().unwrap().unwrap();
        assert_eq!(marker.commit_seq.0, seq.get());
        assert_eq!(marker.marker_oid.0, chain_hash);
    });
}

#[test]
fn fgp_conditional_hybrid_writes_search_staged_values_and_roll_back_as_one_statement() {
    run(async |cx| {
        let (address, shutdown, mut task) = start(cx, "conditional-staged-hybrid").await;
        let mut owner = connected(cx, address, &grant(Rights::ReadWrite)).await;
        let seeded = owner
            .execute(
                cx,
                ExecuteMode::Write,
                "CREATE (:Company {name:'needle',age:'hidden malformed vector'})",
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(
            seeded.outcome,
            Outcome::WriteCommitted {
                seq: 1,
                statements: 1
            }
        );

        let mut permitted = grant(Rights::ReadWrite);
        permitted.labels = Scope::only([LabelId(1)]);
        let mut client = connected(cx, address, &permitted).await;
        let statement = "CREATE (fresh:Person {name:'needle',age:7}) WITH fresh \
            CALL hybrid.search(text => 'needle', text_property => 'name', \
                vector => [7.0], vector_properties => ['age'], candidates => 1, k => 1) \
            YIELD node SET node.age = node.age + 1 RETURN node.name AS name, node.age AS age";
        let written = client
            .execute_write_if_current(cx, 1, statement, vec![])
            .await
            .unwrap();
        assert_eq!(written.columns, ["name", "age"]);
        assert_eq!(written.rows, [vec![text("needle"), WireValue::Int(8)]]);
        assert_eq!(
            written.outcome,
            Outcome::WriteCommitted {
                seq: 2,
                statements: 1
            }
        );

        // The selected hit is the newly staged zero-valued vertex. The final
        // expression therefore fails only after the search has consumed the
        // transaction overlay; neither that vertex nor any result may publish.
        let failing = "CREATE (fresh:Person {name:'rollback',age:0}) WITH fresh \
            CALL hybrid.search(vector => [0.0], vector_properties => ['age'], \
                candidates => 1, k => 1) \
            YIELD node RETURN 1 / node.age AS invalid";
        let error = client
            .execute_write_if_current(cx, 2, failing, vec![])
            .await
            .unwrap_err();
        assert!(matches!(
            server_code(error),
            ErrorCode::Statement | ErrorCode::Execution
        ));
        let observed = client
            .execute(
                cx,
                ExecuteMode::Read,
                "MATCH (n:Person) RETURN n.name AS name, n.age AS age",
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(observed.rows, [vec![text("needle"), WireValue::Int(8)]]);
        assert_eq!(observed.outcome, Outcome::Rows { seq: 2 });

        // A stale conditional retry is rejected before executing the entire
        // create/search/update chain, so it cannot create a second document.
        assert_eq!(
            server_code(
                client
                    .execute_write_if_current(cx, 1, statement, vec![])
                    .await
                    .unwrap_err()
            ),
            ErrorCode::Conflict
        );
        let count = owner
            .execute(
                cx,
                ExecuteMode::Read,
                "MATCH (n:Person) RETURN count(*) AS people",
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(count.rows, [vec![WireValue::Count(1)]]);
        assert_eq!(count.outcome, Outcome::Rows { seq: 2 });
        client.close(cx).await.unwrap();
        owner.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
    });
}

#[test]
fn fgp_demand_graph_writes_follow_staged_edges_and_rebind_prepared_values() {
    run(async |cx| {
        let (address, shutdown, mut task) = start(cx, "conditional-demand-graph").await;
        let mut owner = connected(cx, address, &grant(Rights::ReadWrite)).await;
        let seeded = owner
            .execute(
                cx,
                ExecuteMode::Write,
                "CREATE (root:Person {name:'root',age:10}), \
                    (middle:Person {name:'middle',age:20}), \
                    (leaf:Person {name:'leaf',age:30}), \
                    (hidden:Company {name:'hidden',age:'not a number'}), \
                    (root)-[:KNOWS]->(hidden), (hidden)-[:KNOWS]->(leaf), \
                    (root)-[:WORKS_AT]->(leaf)",
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(
            seeded.outcome,
            Outcome::WriteCommitted {
                seq: 1,
                statements: 1
            }
        );
        let mut permitted = grant(Rights::ReadWrite);
        permitted.labels = Scope::only([LabelId(1)]);
        permitted.relations = Scope::only([RelationId(1)]);
        let mut client = connected(cx, address, &permitted).await;

        // Neither visible edge exists at the pinned frontier. Search must
        // traverse the canonical staged replacements and mask both the hidden
        // bridge and the forbidden direct shortcut before computing hops.
        let statement = "MATCH (root:Person {name:'root'}), \
                (middle:Person {name:'middle'}), (leaf:Person {name:'leaf'}) \
            CREATE (root)-[:KNOWS]->(middle), (middle)-[:KNOWS]->(leaf) WITH root \
            CALL hybrid.search(seeds => [root], max_hops => 2, \
                graph_access => 'demand', graph_candidates => 2, k => 2) \
            YIELD node,graph_hops SET node.age=node.age+1 \
            RETURN node.name AS name,node.age AS age,graph_hops ORDER BY name";
        let written = client
            .execute_write_if_current(cx, 1, statement, vec![])
            .await
            .unwrap();
        assert_eq!(written.columns, ["name", "age", "graph_hops"]);
        assert_eq!(
            written.rows,
            [
                vec![text("leaf"), WireValue::Int(31), WireValue::Int(2)],
                vec![text("middle"), WireValue::Int(21), WireValue::Int(1)],
            ]
        );
        assert_eq!(
            written.outcome,
            Outcome::WriteCommitted {
                seq: 2,
                statements: 1
            }
        );

        let arguments = |name: &str, age| {
            vec![
                ("name".into(), text(name)),
                ("age".into(), WireValue::Int(age)),
            ]
        };
        let prepared = client
            .prepare_write_returning(
                cx,
                "MATCH (root:Person {name:'root'}) \
                CREATE (fresh:Person {name:$name,age:$age}), (root)-[:KNOWS]->(fresh) \
                WITH root,fresh CALL hybrid.search(seeds => [root], max_hops => 1, \
                    graph_access => 'demand', eligible => [fresh], graph_candidates => 1, k => 1) \
                YIELD node,graph_hops SET node.age=node.age+1 \
                RETURN node.name AS name,node.age AS age,graph_hops",
                arguments("representative only", 999),
            )
            .await
            .unwrap();
        for (seq, name, age) in [(3, "first", 40), (4, "second", 50)] {
            let result = client
                .execute_prepared_write_returning(cx, prepared, arguments(name, age))
                .await
                .unwrap();
            assert_eq!(
                result.rows,
                [vec![text(name), WireValue::Int(age + 1), WireValue::Int(1)]]
            );
            assert_eq!(
                result.outcome,
                Outcome::WriteCommitted { seq, statements: 1 }
            );
        }

        // The eligible identity is private to this attempt. A late scalar
        // failure must discard the new vertex and edge together; a stale
        // frontier must reject the whole chain before it can stage anything.
        let failing = "MATCH (root:Person {name:'root'}) \
            CREATE (fresh:Person {name:'rolled back',age:0}), (root)-[:KNOWS]->(fresh) \
            WITH root,fresh CALL hybrid.search(seeds => [root], max_hops => 1, \
                graph_access => 'demand', eligible => [fresh], graph_candidates => 1, k => 1) \
            YIELD node RETURN 1/node.age AS invalid";
        assert!(matches!(
            server_code(
                client
                    .execute_write_if_current(cx, 4, failing, vec![])
                    .await
                    .unwrap_err()
            ),
            ErrorCode::Statement | ErrorCode::Execution
        ));
        assert_eq!(
            server_code(
                client
                    .execute_write_if_current(cx, 1, statement, vec![])
                    .await
                    .unwrap_err()
            ),
            ErrorCode::Conflict
        );
        let observed = client
            .execute(
                cx,
                ExecuteMode::Read,
                "MATCH (n:Person) RETURN n.name AS name,n.age AS age ORDER BY name",
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(
            observed.rows,
            [
                vec![text("first"), WireValue::Int(41)],
                vec![text("leaf"), WireValue::Int(31)],
                vec![text("middle"), WireValue::Int(21)],
                vec![text("root"), WireValue::Int(10)],
                vec![text("second"), WireValue::Int(51)],
            ]
        );
        assert_eq!(observed.outcome, Outcome::Rows { seq: 4 });
        client.release_prepared(cx, prepared).await.unwrap();
        client.close(cx).await.unwrap();
        owner.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
    });
}

#[test]
fn fgp_indexed_hybrid_writes_fuse_staged_properties_and_topology() {
    run(async |cx| {
        let (address, shutdown, mut task) = start(cx, "conditional-indexed-hybrid").await;
        let mut owner = connected(cx, address, &grant(Rights::ReadWrite)).await;
        let seeded = owner
            .execute(
                cx,
                ExecuteMode::Write,
                "CREATE (root:Person {name:'root',age:0}), \
                    (target:Person {name:'obsolete',age:99}), \
                    (:Person {name:'side',age:10}), \
                    (hidden:Company {name:'needle',age:'malformed vector'}), \
                    (root)-[:KNOWS]->(hidden), (hidden)-[:KNOWS]->(target), \
                    (root)-[:WORKS_AT]->(target)",
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(
            seeded.outcome,
            Outcome::WriteCommitted {
                seq: 1,
                statements: 1
            }
        );
        let mut permitted = grant(Rights::ReadWrite);
        permitted.labels = Scope::only([LabelId(1)]);
        permitted.relations = Scope::only([RelationId(1)]);
        let mut client = connected(cx, address, &permitted).await;

        // All three lanes must read the same effective staged graph. Neither
        // the matching text/vector values nor this permitted edge exist at
        // the statement's pinned frontier.
        let statement = "MATCH (root:Person {name:'root'}), \
                (target:Person {name:'obsolete'}) \
            SET target.name='needle',target.age=7 WITH root,target \
            CREATE (root)-[:KNOWS]->(target) WITH root,target \
            CALL hybrid.search(text => 'needle', text_property => 'name', \
                vector => [7.0], vector_properties => ['age'], seeds => [root], \
                max_hops => 1, graph_access => 'indexed', eligible => [target], \
                candidates => 1, graph_candidates => 1, k => 1) \
            YIELD node,text_rank,vector_rank,graph_rank,graph_hops \
            SET node.age=node.age+1 \
            RETURN node.name AS name,node.age AS age,text_rank,vector_rank,graph_rank,graph_hops";
        let result = client
            .execute_write_if_current(cx, 1, statement, vec![])
            .await
            .unwrap();
        assert_eq!(
            result.columns,
            [
                "name",
                "age",
                "text_rank",
                "vector_rank",
                "graph_rank",
                "graph_hops"
            ]
        );
        assert_eq!(
            result.rows,
            [vec![
                text("needle"),
                WireValue::Int(8),
                WireValue::Int(1),
                WireValue::Int(1),
                WireValue::Int(1),
                WireValue::Int(1),
            ]]
        );
        assert_eq!(
            result.outcome,
            Outcome::WriteCommitted {
                seq: 2,
                statements: 1
            }
        );

        let failing = "MATCH (root:Person {name:'root'}),(target:Person {name:'needle'}) \
            SET target.name='rollback',target.age=0 WITH root,target \
            CALL hybrid.search(text => 'rollback', text_property => 'name', \
                vector => [0.0], vector_properties => ['age'], seeds => [root], \
                max_hops => 1, graph_access => 'indexed', eligible => [target], \
                candidates => 1, graph_candidates => 1, k => 1) \
            YIELD node RETURN 1/node.age AS invalid LIMIT 0";
        assert!(matches!(
            server_code(
                client
                    .execute_write_if_current(cx, 2, failing, vec![])
                    .await
                    .unwrap_err()
            ),
            ErrorCode::Statement | ErrorCode::Execution
        ));
        let observed = client
            .execute(
                cx,
                ExecuteMode::Read,
                "MATCH (n:Person) RETURN n.name AS name,n.age AS age ORDER BY name",
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(
            observed.rows,
            [
                vec![text("needle"), WireValue::Int(8)],
                vec![text("root"), WireValue::Int(0)],
                vec![text("side"), WireValue::Int(10)],
            ]
        );
        assert_eq!(observed.outcome, Outcome::Rows { seq: 2 });
        client.close(cx).await.unwrap();
        owner.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
    });
}
