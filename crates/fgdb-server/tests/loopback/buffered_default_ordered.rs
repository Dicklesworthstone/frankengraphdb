//! Ordinary clients can opt into the native cold external-query profile.
use super::*;
use fgdb_server::BufferedDefaultRead;

fn ordered_default() -> fgdb_server::BufferedReadConfig {
    let mut config = buffered_config();
    config.default_reads = BufferedDefaultRead::Ordered;
    config
}

async fn seeded(cx: &Cx, name: &str) -> (PathBuf, Database) {
    let (path, mut writer) = create_buffered_database(cx, name).await;
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let mut batch = fgdb::WriteBatch::new(RelationId(1));
    for (id, label, age) in [(1, 1, 0), (2, 1, 1), (3, 1, 2), (4, 1, 4), (5, 2, 999)] {
        batch.create_vertex(
            VId(id),
            vec![LabelId(label)],
            vec![
                (
                    PropertyKeyId(1),
                    CanonicalScalar::ucs_basic_text("secret").unwrap(),
                ),
                (PropertyKeyId(2), CanonicalScalar::Int(age)),
            ],
        );
    }
    assert_eq!(
        writer.write(&contexts.commit(), batch).await.unwrap(),
        CommitSeq(2)
    );
    (path, writer)
}

#[test]
fn default_ordered_reads_keep_exact_aggregates_composition_and_prepared_cuts() {
    run(async |cx| {
        let (path, mut writer) = seeded(cx, "buffered-default-ordered-results").await;
        let (addr, shutdown, mut task, directory) =
            start_buffered_at(cx, &path, true, ordered_default(), true, 1).await;
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        let mut advance = fgdb::WriteBatch::new(RelationId(1));
        advance.set_vertex_property(VId(4), PropertyKeyId(2), Some(CanonicalScalar::Int(400)));
        assert_eq!(
            writer.write(&contexts.commit(), advance).await.unwrap(),
            CommitSeq(3)
        );
        let mut reader = Client::connect(cx, addr, token(&reader_grant()))
            .await
            .unwrap();
        assert_eq!(reader.select(cx, "social").await.unwrap().frontier, 2);

        let page = "MATCH (n:Person) RETURN n.age AS age,n.name AS hidden \
            ORDER BY n.name DESC,age DESC SKIP 1 LIMIT 2";
        let summary = "MATCH (n:Person) RETURN count(*) AS rows,sum(n.age) AS total,\
            avg(n.age) AS average,count(n.name) AS hidden";
        let grouped = "MATCH (n:Person) RETURN count(*) AS rows,n.age AS age,\
            sum(n.age) AS total,n.age AS again GROUP BY n.age ORDER BY age DESC";
        let carried = "MATCH (n:Person) WITH n AS item \
            RETURN [item][0].age AS age,[item][0].name AS hidden ORDER BY age DESC";
        let collected = "UNWIND [3,1,3,2] AS value RETURN count(*) AS rows,\
            collect(value) AS items,collect(DISTINCT value) AS unique_items";
        let cases = [
            (
                page,
                vec![
                    vec![WireValue::Int(2), WireValue::Null],
                    vec![WireValue::Int(1), WireValue::Null],
                ],
            ),
            (
                summary,
                vec![vec![
                    WireValue::Count(4),
                    WireValue::WideInt(7),
                    WireValue::Average {
                        numerator: 7,
                        denominator: 4,
                    },
                    WireValue::Count(0),
                ]],
            ),
            (
                grouped,
                [4, 2, 1, 0]
                    .map(|age| {
                        vec![
                            WireValue::Count(1),
                            WireValue::Int(age),
                            WireValue::WideInt(i128::from(age)),
                            WireValue::Int(age),
                        ]
                    })
                    .to_vec(),
            ),
            (
                carried,
                [4, 2, 1, 0]
                    .map(|age| vec![WireValue::Int(age), WireValue::Null])
                    .to_vec(),
            ),
            (
                collected,
                vec![vec![
                    WireValue::Count(4),
                    WireValue::List([3, 1, 3, 2].map(WireValue::Int).to_vec()),
                    WireValue::List([3, 1, 2].map(WireValue::Int).to_vec()),
                ]],
            ),
        ];
        for (statement, expected) in cases {
            let ordinary = reader
                .execute(cx, ExecuteMode::Read, statement, vec![])
                .await
                .unwrap();
            assert_eq!(ordinary.rows, expected, "{statement}");
            assert_eq!(ordinary.outcome, Outcome::Rows { seq: 2 });
            assert_eq!(
                ordinary,
                reader
                    .execute(cx, ExecuteMode::ReadOrdered, statement, vec![])
                    .await
                    .unwrap(),
                "ordinary output must preserve the native ordered schema and exact cell domains",
            );
            super::super::ordered_stream::empty_scratch(&directory).await;
        }

        let historical = "MATCH (n:Person) FOR SYSTEM_TIME AS OF SEQ $cut \
            RETURN n.age AS age ORDER BY age DESC LIMIT 2";
        let aggregate = "MATCH (n:Person) FOR SYSTEM_TIME AS OF SEQ $cut \
            RETURN count(*) AS total";
        let args = |cut| vec![("cut".into(), WireValue::Count(cut))];
        let page_handle = reader.prepare_read(cx, historical, args(2)).await.unwrap();
        let aggregate_handle = reader.prepare_read(cx, aggregate, args(2)).await.unwrap();
        for cut in [2, 1, 2] {
            let result = reader
                .execute_prepared(cx, page_handle, args(cut))
                .await
                .unwrap();
            let expected = if cut == 1 {
                vec![]
            } else {
                vec![vec![WireValue::Int(4)], vec![WireValue::Int(2)]]
            };
            assert_eq!(result.columns, ["age"]);
            assert_eq!(result.rows, expected);
            assert_eq!(result.outcome, Outcome::Rows { seq: cut });
            let aggregate = reader
                .execute_prepared(cx, aggregate_handle, args(cut))
                .await
                .unwrap();
            assert_eq!(aggregate.columns, ["total"]);
            assert_eq!(
                aggregate.rows,
                [vec![WireValue::Count(if cut == 1 { 0 } else { 4 })]]
            );
            assert_eq!(aggregate.outcome, Outcome::Rows { seq: cut });
        }
        reader.release_prepared(cx, page_handle).await.unwrap();
        reader.release_prepared(cx, aggregate_handle).await.unwrap();

        // Explicit source requests retain their own admission and costs.
        assert_eq!(
            server_code(
                reader
                    .execute(cx, ExecuteMode::ReadStream, summary, vec![])
                    .await
                    .unwrap_err()
            ),
            ErrorCode::Statement,
        );
        let source = reader
            .execute(
                cx,
                ExecuteMode::ReadStream,
                "MATCH (n:Person) RETURN n.age AS age,n.name AS hidden ORDER BY n",
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(ages(&source.rows), [0, 1, 2, 4]);
        reader.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
        super::super::ordered_stream::empty_scratch(&directory).await;
    });
}

#[test]
fn default_ordered_refusals_are_atomic_and_cancellation_returns_query_slots() {
    run(async |cx| {
        let (path, writer) = seeded(cx, "buffered-default-ordered-refusals").await;
        drop(writer);
        let (addr, shutdown, mut task, directory) =
            start_buffered_at(cx, &path, true, ordered_default(), true, 1).await;
        let statement = "MATCH (n:Person) RETURN n.age AS age ORDER BY age DESC";
        let mut reader = Client::connect(cx, addr, token(&reader_grant()))
            .await
            .unwrap();
        reader.select(cx, "social").await.unwrap();
        for (max_nodes, max_work, max_rows) in [
            (1000, 100_000_000, 2),
            (0, 100_000_000, 100),
            (1000, 999_999, 100),
        ] {
            let mut scope = reader_grant();
            scope.limits = QueryLimits {
                max_nodes,
                max_work,
                max_rows,
            };
            let mut limited = Client::connect(cx, addr, token(&scope)).await.unwrap();
            limited.select(cx, "social").await.unwrap();
            let mut schemas = 0;
            let mut rows = 0;
            let error = limited
                .execute_streaming(
                    cx,
                    ExecuteMode::Read,
                    statement,
                    vec![],
                    |_| {
                        schemas += 1;
                        Ok(())
                    },
                    |_| {
                        rows += 1;
                        Ok(())
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(server_code(error), ErrorCode::Budget);
            assert_eq!(
                (schemas, rows),
                (0, 0),
                "collection must not emit a refused prefix"
            );
            limited.ping(cx, 903).await.unwrap();
            if max_rows == 2 {
                let handle = limited.prepare_read(cx, statement, vec![]).await.unwrap();
                assert_eq!(
                    server_code(
                        limited
                            .execute_prepared(cx, handle, vec![])
                            .await
                            .unwrap_err()
                    ),
                    ErrorCode::Budget,
                );
                limited.release_prepared(cx, handle).await.unwrap();
            }
            limited.close(cx).await.unwrap();
            assert_eq!(
                reader
                    .execute(cx, ExecuteMode::Read, statement, vec![])
                    .await
                    .unwrap()
                    .rows
                    .len(),
                4,
            );
            super::super::ordered_stream::empty_scratch(&directory).await;
        }
        // A path spanning a variable and fixed segment is prepared natively
        // but remains outside the physical cold walk profile, even at LIMIT 0.
        let unsupported = "MATCH p = (a)-[:KNOWS*1..2]->(b)-[:KNOWS]->(c) \
            RETURN p LIMIT 0";
        assert_eq!(
            server_code(
                reader
                    .execute(cx, ExecuteMode::Read, unsupported, vec![])
                    .await
                    .unwrap_err()
            ),
            ErrorCode::Statement,
        );
        let mut delivered = 0;
        let error = reader
            .execute_streaming(
                cx,
                ExecuteMode::Read,
                statement,
                vec![],
                |_| Ok(()),
                |_| {
                    delivered += 1;
                    Err(ClientError::Protocol("cancel collected cold order"))
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ClientError::Protocol("cancel collected cold order")
        ));
        assert_eq!(delivered, 1);
        reader.ping(cx, 904).await.unwrap();
        assert_eq!(
            reader
                .execute(cx, ExecuteMode::Read, statement, vec![])
                .await
                .unwrap()
                .rows,
            [4, 2, 1, 0].map(|age| vec![WireValue::Int(age)]),
        );
        reader.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
        super::super::ordered_stream::empty_scratch(&directory).await;
    });
}

#[test]
fn scratch_without_default_opt_in_keeps_source_work_costs_and_admission() {
    run(async |cx| {
        let (path, writer) = seeded(cx, "buffered-default-source-compatibility").await;
        drop(writer);
        let (addr, shutdown, mut task, directory) =
            start_buffered_at(cx, &path, true, buffered_config(), true, 1).await;
        let mut scope = reader_grant();
        scope.limits.max_work = 100_000;
        let mut reader = Client::connect(cx, addr, token(&scope)).await.unwrap();
        reader.select(cx, "social").await.unwrap();
        let statement = "MATCH (n:Person) RETURN n.age AS age,n.name AS hidden ORDER BY n";
        let result = reader
            .execute(cx, ExecuteMode::Read, statement, vec![])
            .await
            .unwrap();
        assert_eq!(ages(&result.rows), [0, 1, 2, 4]);
        assert_eq!(
            server_code(
                reader
                    .execute(cx, ExecuteMode::ReadOrdered, statement, vec![])
                    .await
                    .unwrap_err()
            ),
            ErrorCode::Budget,
            "only explicit ordered execution prepays the million-unit sort allowance",
        );
        assert_eq!(
            server_code(
                reader
                    .execute(
                        cx,
                        ExecuteMode::Read,
                        "MATCH (n:Person) RETURN count(*) AS total",
                        vec![],
                    )
                    .await
                    .unwrap_err()
            ),
            ErrorCode::Statement,
        );
        reader.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
        super::super::ordered_stream::empty_scratch(&directory).await;
    });
}

#[test]
fn ordered_default_configuration_requires_fixed_cold_and_scratch_before_io() {
    run(async |cx| {
        let missing = scratch("buffered-default-ordered-missing-database");
        for (fixed, scratch_enabled) in [(false, false), (false, true), (true, false)] {
            let mut server = Server::new(cx, ServerLimits::default()).unwrap();
            let mut config = DatabaseConfig::new("social", keys(), issuer_key());
            config.buffered_reads = Some(ordered_default());
            config.buffered_read_only = fixed;
            if scratch_enabled {
                config.ordered_reads = Some(fgdb_server::OrderedReadConfig::new(
                    missing.join("missing-scratch"),
                ));
            }
            assert!(matches!(
                server.open_database(cx, &missing, config).await,
                Err(fgdb_server::ServerError::InvalidBufferedDefaultRead),
            ));
        }
    });
}

#[test]
fn http_default_ordered_queries_keep_fixed_history_and_release_both_slots_after_flush() {
    run(async |cx| {
        use asupersync::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (path, mut writer) = seeded(cx, "buffered-default-ordered-http").await;
        let directory = path.join("query-scratch");
        asupersync::fs::create_dir(&directory).await.unwrap();
        let mut order = fgdb_server::OrderedReadConfig::new(&directory);
        order.max_concurrent = 1;
        order.sort.run_rows = 2;
        order.sort.max_sort_work = 1_000_000;
        let mut config = DatabaseConfig::new("social", keys(), issuer_key());
        config.buffered_read_only = true;
        config.buffered_reads = Some(ordered_default());
        config.ordered_reads = Some(order);
        let mut server = Server::new(cx, ServerLimits::default()).unwrap();
        server.open_database(cx, &path, config).await.unwrap();
        let server = Arc::new(server);
        let shutdown = server.shutdown();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut task = cx
            .spawn(move |child| async move {
                server
                    .serve_http(&child, listener, vec!["127.0.0.1".into()])
                    .await
                    .unwrap();
            })
            .unwrap();
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        let mut advance = fgdb::WriteBatch::new(RelationId(1));
        advance.set_vertex_property(VId(4), PropertyKeyId(2), Some(CanonicalScalar::Int(400)));
        assert_eq!(
            writer.write(&contexts.commit(), advance).await.unwrap(),
            CommitSeq(3)
        );

        let bearer = token(&reader_grant());
        let body = r#"{"statement":"MATCH (n:Person) RETURN count(*) AS rows,sum(n.age) AS total,avg(n.age) AS average,count(n.name) AS hidden"}"#;
        let expected = format!(
            r#"{{"v":1,"columns":["rows","total","average","hidden"],"rows":[[{},{},{},{}]],"seq":2}}"#,
            fgdb_protocol::json::cell(&WireValue::Count(4)),
            fgdb_protocol::json::cell(&WireValue::WideInt(7)),
            fgdb_protocol::json::cell(&WireValue::Average {
                numerator: 7,
                denominator: 4
            }),
            fgdb_protocol::json::cell(&WireValue::Count(0)),
        );
        let mut idle = asupersync::net::TcpStream::connect(addr).await.unwrap();
        let hex: String = bearer.iter().map(|byte| format!("{byte:02x}")).collect();
        let request = format!(
            "POST /v1/databases/social/query HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {hex}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len(),
        );
        idle.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        let body_start = loop {
            let mut chunk = [0u8; 4096];
            let count = idle.read(&mut chunk).await.unwrap();
            assert_ne!(count, 0, "connection closed before the complete response");
            response.extend_from_slice(&chunk[..count]);
            if let Some(at) = response.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                let head = std::str::from_utf8(&response[..at]).unwrap();
                assert!(head.starts_with("HTTP/1.1 200"));
                let length = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .expect("buffered response has a content length");
                if response.len() >= at + 4 + length {
                    assert_eq!(response.len(), at + 4 + length);
                    break at + 4;
                }
            }
        };
        assert_eq!(
            std::str::from_utf8(&response[body_start..]).unwrap(),
            expected
        );

        // Neither completed-result admission may survive on an idle socket.
        // Each host has exactly one slot, and this request uses a new socket.
        let (status, answer) = http(
            addr,
            "POST",
            "/v1/databases/social/query",
            "127.0.0.1",
            Some(&bearer),
            body,
        )
        .await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(answer, expected);
        let (status, answer) = http(
            addr, "POST", "/v1/databases/social/query", "127.0.0.1", Some(&bearer),
            r#"{"statement":"MATCH (n:Person) FOR SYSTEM_TIME AS OF SEQ $cut RETURN n.age AS age ORDER BY age DESC","parameters":{"cut":{"$uint64":"1"}}}"#,
        ).await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(answer, r#"{"v":1,"columns":["age"],"rows":[],"seq":1}"#);

        let mut limited = reader_grant();
        limited.limits.max_rows = 0;
        let (status, answer) = http(
            addr,
            "POST",
            "/v1/databases/social/query",
            "127.0.0.1",
            Some(&token(&limited)),
            body,
        )
        .await;
        assert_eq!(status, 429, "{answer}");
        assert!(
            !answer.contains("\"rows\""),
            "no successful aggregate prefix may escape"
        );
        let (status, answer) = http(
            addr, "POST", "/v1/databases/social/query", "127.0.0.1", Some(&bearer),
            r#"{"statement":"MATCH (n:Person) RETURN n.age AS age ORDER BY age DESC SKIP 1 LIMIT 2"}"#,
        ).await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(
            answer,
            format!(
                r#"{{"v":1,"columns":["age"],"rows":[[{}],[{}]],"seq":2}}"#,
                fgdb_protocol::json::cell(&WireValue::Int(2)),
                fgdb_protocol::json::cell(&WireValue::Int(1)),
            )
        );
        drop(idle);
        shutdown.trigger();
        task.join(cx).await.unwrap();
        super::super::ordered_stream::empty_scratch(&directory).await;
    });
}
