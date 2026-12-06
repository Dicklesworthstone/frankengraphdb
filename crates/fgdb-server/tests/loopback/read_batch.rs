//! HTTP and FGP batches retain exact historical cuts, one signed budget and
//! complete admission over the same native read session as individual queries.

use super::*;
use fgdb_protocol::body::Execute;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

async fn cold_batch_database(cx: &Cx, name: &str) -> (PathBuf, Database) {
    let (path, mut database) = buffered_stream::create_buffered_database(cx, name).await;
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let mut seed = fgdb::WriteBatch::new(RelationId(1));
    for (id, label, name, age) in [(1, 1, "Ann", 10), (2, 1, "Bob", 20), (3, 2, "Hidden", 999)] {
        seed.create_vertex(
            VId(id),
            vec![LabelId(label)],
            vec![
                (
                    PropertyKeyId(1),
                    CanonicalScalar::ucs_basic_text(name).unwrap(),
                ),
                (PropertyKeyId(2), CanonicalScalar::Int(age)),
            ],
        );
    }
    assert_eq!(
        database.write(&contexts.commit(), seed).await.unwrap(),
        CommitSeq(2)
    );
    let mut advance = fgdb::WriteBatch::new(RelationId(1));
    advance.set_vertex_property(VId(1), PropertyKeyId(2), Some(CanonicalScalar::Int(30)));
    assert_eq!(
        database.write(&contexts.commit(), advance).await.unwrap(),
        CommitSeq(3)
    );
    (path, database)
}

#[test]
fn cold_read_batches_keep_one_snapshot_one_slot_and_all_prepared_arguments() {
    run(async |cx| {
        for ordered in [false, true] {
            let name = format!("cold-read-batches-{ordered}");
            let (path, mut writer) = cold_batch_database(cx, &name).await;
            let mut config = buffered_stream::buffered_config();
            if ordered {
                config.default_reads = fgdb_server::BufferedDefaultRead::Ordered;
            }
            let (addr, shutdown, mut task, scratch) =
                buffered_stream::start_buffered_at(cx, &path, ordered, config, true, 1).await;
            let contexts = PurposeContexts::narrow_runtime_root(cx);
            let mut advance = fgdb::WriteBatch::new(RelationId(1));
            advance.set_vertex_property(VId(1), PropertyKeyId(2), Some(CanonicalScalar::Int(300)));
            assert_eq!(
                writer.write(&contexts.commit(), advance).await.unwrap(),
                CommitSeq(4)
            );
            let mut reader = Client::connect(cx, addr, token(&buffered_stream::reader_grant()))
                .await
                .unwrap();
            reader.select(cx, "social").await.unwrap();
            let current = "MATCH (n:Person) RETURN n.age AS age,n.name AS hidden ORDER BY n";
            let expected = vec![
                vec![WireValue::Int(30), WireValue::Null],
                vec![WireValue::Int(20), WireValue::Null],
            ];
            let answer = reader
                .execute_read_batch(cx, current, vec![vec![], vec![]])
                .await
                .unwrap();
            assert_eq!((answer.end.results, answer.end.rows), (2, 4));
            for result in &answer.results {
                assert_eq!(result.seq, 3);
                assert_eq!(result.columns, ["age", "hidden"]);
                assert_eq!(result.rows, expected);
            }
            let heterogeneous = reader
                .execute_read_statements(
                    cx,
                    vec![
                        Execute {
                            mode: ExecuteMode::Read,
                            statement: current.into(),
                            parameters: vec![],
                        },
                        Execute {
                            mode: ExecuteMode::Read,
                            statement: "RETURN $value AS value".into(),
                            parameters: vec![("value".into(), WireValue::Int(7))],
                        },
                    ],
                )
                .await
                .unwrap();
            assert_eq!(heterogeneous.results[0], answer.results[0]);
            assert_eq!(heterogeneous.results[1].columns, ["value"]);
            assert_eq!(heterogeneous.results[1].rows, vec![vec![WireValue::Int(7)]]);
            assert_eq!(heterogeneous.results[1].seq, 3);

            let historical = "MATCH (n:Person) FOR SYSTEM_TIME AS OF SEQ $cut RETURN n.age AS age,n.name AS hidden ORDER BY n";
            let arguments = |cut| vec![("cut".into(), WireValue::Count(cut))];
            let prepared = reader
                .prepare_read(cx, historical, arguments(3))
                .await
                .unwrap();
            for (cut, age) in [(2, 10), (3, 30), (2, 10)] {
                let ordinary = reader
                    .execute_read_batch(cx, historical, vec![arguments(cut); 2])
                    .await
                    .unwrap();
                let prepared = reader
                    .execute_prepared_read_batch(cx, prepared, vec![arguments(cut); 2])
                    .await
                    .unwrap();
                assert_eq!(ordinary, prepared);
                for result in &ordinary.results {
                    assert_eq!(result.seq, cut);
                    assert_eq!(
                        result.rows,
                        vec![
                            vec![WireValue::Int(age), WireValue::Null],
                            vec![WireValue::Int(20), WireValue::Null],
                        ]
                    );
                }
            }
            let mixed = vec![arguments(2), arguments(3)];
            assert_eq!(
                server_code(
                    refuse_prepared_batch_without_prefix(cx, &mut reader, prepared, mixed.clone())
                        .await
                ),
                ErrorCode::Statement
            );
            assert_eq!(
                server_code(
                    reader
                        .execute_read_batch(cx, historical, mixed)
                        .await
                        .unwrap_err()
                ),
                ErrorCode::Statement
            );
            reader.release_prepared(cx, prepared).await.unwrap();

            // The stored map-field recipe must bind each new value instead
            // of retaining the representative parameter from preparation.
            let mapped =
                "MATCH (n:Person) WHERE n.age >= $filter.minimum RETURN n.age AS age ORDER BY n";
            let minimum = |value| {
                vec![(
                    "filter".into(),
                    WireValue::Map(vec![("minimum".into(), WireValue::Int(value))]),
                )]
            };
            let template = reader
                .prepare_read(cx, mapped, minimum(1000))
                .await
                .unwrap();
            let rebound = reader
                .execute_prepared_read_batch(cx, template, vec![minimum(25), minimum(0)])
                .await
                .unwrap();
            assert_eq!(rebound.results[0].rows, vec![vec![WireValue::Int(30)]]);
            assert_eq!(
                rebound.results[1].rows,
                vec![vec![WireValue::Int(30)], vec![WireValue::Int(20)]]
            );
            assert!(rebound.results.iter().all(|result| result.seq == 3));
            reader.release_prepared(cx, template).await.unwrap();

            // Preparing a long template pays for its text once. Repeated
            // execution admits only each original binding, not the unchanged
            // template text again for every result.
            let mut limited_scope = buffered_stream::reader_grant();
            limited_scope.limits.max_work = 32_768;
            let mut limited = Client::connect(cx, addr, token(&limited_scope))
                .await
                .unwrap();
            limited.select(cx, "social").await.unwrap();
            let long = format!("RETURN{}$value AS value", " ".repeat(1024));
            let handle = limited
                .prepare_read(cx, &long, vec![("value".into(), WireValue::Int(0))])
                .await
                .unwrap();
            let arguments = (0..32)
                .map(|value| vec![("value".into(), WireValue::Int(value))])
                .collect();
            let rebound = limited
                .execute_prepared_read_batch(cx, handle, arguments)
                .await
                .unwrap();
            assert_eq!((rebound.end.results, rebound.end.rows), (32, 32));
            for (value, result) in rebound.results.iter().enumerate() {
                assert_eq!(result.seq, 3);
                assert_eq!(result.rows, vec![vec![WireValue::Int(value as i64)]]);
            }
            limited.release_prepared(cx, handle).await.unwrap();
            limited.close(cx).await.unwrap();

            // All 32 completed results retain memory, but successive
            // statements reuse the single configured execution slot.
            let boundary = reader
                .execute_read_batch(cx, "RETURN 9 AS value", vec![vec![]; 32])
                .await
                .unwrap();
            assert_eq!((boundary.end.results, boundary.end.rows), (32, 32));
            assert!(
                boundary
                    .results
                    .iter()
                    .all(|result| result.seq == 3 && result.rows == vec![vec![WireValue::Int(9)]])
            );
            let next = reader
                .execute(cx, ExecuteMode::Read, current, vec![])
                .await
                .unwrap();
            assert_eq!(next.rows, expected);
            assert_eq!(next.outcome, Outcome::Rows { seq: 3 });
            reader.close(cx).await.unwrap();
            shutdown.trigger();
            task.join(cx).await.unwrap();
            if ordered {
                ordered_stream::empty_scratch(&scratch).await;
            }
        }
    });
}

#[test]
fn cold_read_batch_refusals_and_cancellation_return_slots_without_a_prefix() {
    run(async |cx| {
        let (path, _writer) = cold_batch_database(cx, "cold-batch-refusals").await;
        let (addr, shutdown, mut task, _) = buffered_stream::start_buffered_at(
            cx,
            &path,
            false,
            buffered_stream::buffered_config(),
            true,
            1,
        )
        .await;
        let statement = "MATCH (n:Person) RETURN n.age AS age ORDER BY n";
        for dimension in ["rows", "nodes"] {
            let mut permitted = buffered_stream::reader_grant();
            if dimension == "rows" {
                permitted.limits.max_rows = 3;
            } else {
                permitted.limits.max_nodes = 3;
            }
            let mut reader = Client::connect(cx, addr, token(&permitted)).await.unwrap();
            reader.select(cx, "social").await.unwrap();
            let seen = std::sync::atomic::AtomicUsize::new(0);
            let failure = reader
                .execute_read_batch_streaming(
                    cx,
                    statement,
                    vec![vec![], vec![]],
                    |_, _, _| {
                        seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        Ok(())
                    },
                    |_, _| {
                        seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        Ok(())
                    },
                    |_, _, _| {
                        seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        Ok(())
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(server_code(failure), ErrorCode::Budget, "{dimension}");
            assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 0);
            let one = reader
                .execute_read_batch(cx, statement, vec![vec![]])
                .await
                .unwrap();
            assert_eq!(one.end.rows, 2);
            reader.close(cx).await.unwrap();
        }
        let mut reader = Client::connect(cx, addr, token(&buffered_stream::reader_grant()))
            .await
            .unwrap();
        reader.select(cx, "social").await.unwrap();
        let prepared = reader
            .prepare_read(
                cx,
                "RETURN 12/$divisor AS value",
                vec![("divisor".into(), WireValue::Int(3))],
            )
            .await
            .unwrap();
        let failure = refuse_prepared_batch_without_prefix(
            cx,
            &mut reader,
            prepared,
            vec![
                vec![("divisor".into(), WireValue::Int(3))],
                vec![("divisor".into(), WireValue::Int(0))],
            ],
        )
        .await;
        assert!(matches!(failure, ClientError::Server { .. }));
        reader.release_prepared(cx, prepared).await.unwrap();
        let cancelled = reader
            .execute_read_batch_streaming(
                cx,
                statement,
                vec![vec![], vec![]],
                |_, _, _| Err(ClientError::Protocol("cold batch sink stopped")),
                |_, _| Ok(()),
                |_, _, _| Ok(()),
            )
            .await;
        assert!(matches!(
            cancelled,
            Err(ClientError::Protocol("cold batch sink stopped"))
        ));
        let next = reader
            .execute_read_batch(cx, statement, vec![vec![]])
            .await
            .unwrap();
        assert_eq!(next.end.rows, 2);
        reader.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
    });
}

#[test]
fn cold_http_batches_keep_complete_output_and_release_the_slot_on_keepalive_flush() {
    run(async |cx| {
        let (path, _writer) = cold_batch_database(cx, "cold-batch-http").await;
        let mut server = Server::new(cx, ServerLimits::default()).unwrap();
        let mut config = DatabaseConfig::new("social", keys(), issuer_key());
        config.buffered_reads = Some(buffered_stream::buffered_config());
        config.buffered_read_only = true;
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
        let bearer = token(&buffered_stream::reader_grant());
        let endpoint = "/v1/databases/social/query-batch";
        let body = r#"{"statements":[{"statement":"MATCH (n:Person) RETURN n.age AS age,n.name AS hidden ORDER BY n"},{"statement":"RETURN $value AS value","parameters":{"value":7}}]}"#;
        let expected = concat!(
            r#"{"v":1,"results":[{"columns":["age","hidden"],"rows":[[{"type":"int","value":"30"},{"type":"null"}],[{"type":"int","value":"20"},{"type":"null"}]],"seq":3},"#,
            r#"{"columns":["value"],"rows":[[{"type":"int","value":"7"}]],"seq":3}]}"#,
        );
        // A flushed keepalive response must return the sole execution slot
        // while its socket remains open and idle.
        let mut idle = asupersync::net::TcpStream::connect(addr).await.unwrap();
        let hex = fgdb_protocol::json::hex(&bearer);
        let request = format!(
            "POST {endpoint} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {hex}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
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
                assert!(head.starts_with("HTTP/1.1 200"), "{head}");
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
        let (status, answer) = http(addr, "POST", endpoint, "127.0.0.1", Some(&bearer), body).await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(answer, expected);

        let historical = r#"{"statement":"MATCH (n:Person) FOR SYSTEM_TIME AS OF SEQ $cut RETURN n.age AS age ORDER BY n","argument_sets":[{"cut":{"$uint64":"2"}},{"cut":{"$uint64":"2"}}]}"#;
        let (status, answer) = http(
            addr,
            "POST",
            endpoint,
            "127.0.0.1",
            Some(&bearer),
            historical,
        )
        .await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(answer.matches(r#""seq":2"#).count(), 2);
        assert_eq!(answer.matches(r#""value":"10""#).count(), 2);
        let mut limited = buffered_stream::reader_grant();
        limited.limits.max_rows = 2;
        let (status, answer) = http(
            addr,
            "POST",
            endpoint,
            "127.0.0.1",
            Some(&token(&limited)),
            body,
        )
        .await;
        assert_eq!(status, 422, "{answer}");
        assert!(!answer.contains("\"results\""), "{answer}");
        for invalid in [
            r#"{"statements":[{"statement":"RETURN 1 AS ok"},{"statement":"RETURN $missing AS bad"}]}"#,
            r#"{"statements":[{"statement":"RETURN 1 AS ok"},{"statement":"CREATE (:Person)"}]}"#,
        ] {
            let (status, answer) =
                http(addr, "POST", endpoint, "127.0.0.1", Some(&bearer), invalid).await;
            assert_ne!(status, 200, "{answer}");
            assert!(!answer.contains("\"results\""), "{answer}");
        }
        drop(idle);
        shutdown.trigger();
        task.join(cx).await.unwrap();
    });
}

#[test]
fn fgp_consistent_read_batches_preserve_masking_history_and_cumulative_limits() {
    run(async |cx| {
        let (addr, shutdown, mut task) = start(cx, "consistent-read-batch-fgp").await;
        let mut writer = Client::connect(cx, addr, token(&grant(Rights::ReadWrite)))
            .await
            .unwrap();
        writer.select(cx, "social").await.unwrap();
        for statement in [
            "CREATE (:Person {name:'Ann',age:10}), (:Person {name:'Bob',age:20}), (:Company {name:'Hidden',age:999})",
            "MATCH (n:Person {name:'Ann'}) SET n.age=30",
        ] {
            writer
                .execute(cx, ExecuteMode::Write, statement, vec![])
                .await
                .unwrap();
        }
        let mut permitted = grant(Rights::Read);
        permitted.labels = Scope::only([LabelId(1)]);
        permitted.limits.max_rows = 4;
        permitted.limits.max_nodes = 4;
        let statement = "MATCH (n) FOR SYSTEM_TIME AS OF SEQ $cut RETURN n.name AS name,n.age AS age ORDER BY name";
        let arguments = || {
            [1, 2]
                .into_iter()
                .map(|cut| vec![("cut".into(), WireValue::Count(cut))])
                .collect()
        };
        let mut reader = Client::connect(cx, addr, token(&permitted)).await.unwrap();
        reader.select(cx, "social").await.unwrap();
        let answer = reader
            .execute_read_batch(cx, statement, arguments())
            .await
            .unwrap();
        assert_eq!((answer.end.results, answer.end.rows), (2, 4));
        assert_eq!(answer.results.len(), 2);
        for (result, seq, age) in [(&answer.results[0], 1, 10), (&answer.results[1], 2, 30)] {
            assert_eq!(result.seq, seq);
            assert_eq!(result.columns, ["name", "age"]);
            assert_eq!(
                result.rows,
                vec![
                    vec![text("Ann"), WireValue::Int(age)],
                    vec![text("Bob"), WireValue::Int(20)],
                ]
            );
        }
        let current = reader
            .execute_read_batch(
                cx,
                "MATCH (n) RETURN n.age AS age ORDER BY age",
                vec![vec![], vec![]],
            )
            .await
            .unwrap();
        assert_eq!(current.results[0], current.results[1]);
        assert_eq!(current.results[0].seq, 2);
        for dimension in ["rows", "nodes"] {
            let mut limited = permitted.clone();
            if dimension == "rows" {
                limited.limits.max_rows = 3;
            } else {
                limited.limits.max_nodes = 3;
            }
            let mut client = Client::connect(cx, addr, token(&limited)).await.unwrap();
            client.select(cx, "social").await.unwrap();
            let seen = std::sync::atomic::AtomicUsize::new(0);
            let failure = client
                .execute_read_batch_streaming(
                    cx,
                    statement,
                    arguments(),
                    |_, _, _| {
                        seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        Ok(())
                    },
                    |_, _| {
                        seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        Ok(())
                    },
                    |_, _, _| {
                        seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        Ok(())
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(server_code(failure), ErrorCode::Budget, "{dimension}");
            assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 0);
            // Each read fits by itself; the failed batch does not poison the
            // connection or manufacture a fresh allowance for every result.
            let one = client
                .execute_read_batch(
                    cx,
                    statement,
                    vec![vec![("cut".into(), WireValue::Count(2))]],
                )
                .await
                .unwrap();
            assert_eq!(one.end.rows, 2);
            client.close(cx).await.unwrap();
        }
        for count in [32, 33] {
            let result = writer
                .execute_read_batch(cx, "RETURN 1 AS value", vec![vec![]; count])
                .await;
            if count == 32 {
                let result = result.unwrap();
                assert_eq!((result.end.results, result.end.rows), (32, 32));
                assert!(result.results.iter().all(|result| result.seq == 2));
            } else {
                assert_eq!(server_code(result.unwrap_err()), ErrorCode::Statement);
            }
        }
        reader.close(cx).await.unwrap();
        writer.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
    });
}

#[test]
fn fgp_late_native_and_wire_refusals_release_no_batch_prefix_or_write_effects() {
    run(async |cx| {
        let (addr, shutdown, mut task) = start(cx, "consistent-read-batch-refusals").await;
        let mut client = Client::connect(cx, addr, token(&grant(Rights::ReadWrite)))
            .await
            .unwrap();
        client.select(cx, "social").await.unwrap();
        for (statement, arguments) in [
            (
                "RETURN 12/$divisor AS value",
                vec![
                    vec![("divisor".into(), WireValue::Int(3))],
                    vec![("divisor".into(), WireValue::Int(0))],
                ],
            ),
            (
                "RETURN $value AS value",
                vec![vec![("value".into(), WireValue::Int(7))], vec![]],
            ),
            ("CREATE (:Person)", vec![vec![]]),
            // The request fits the negotiated frame. Only the later result
            // contains an oversized single cell; the first result must not
            // escape before the complete batch's wire preflight rejects it.
            (
                "RETURN range(1,$end) AS values",
                vec![
                    vec![("end".into(), WireValue::Int(1))],
                    vec![("end".into(), WireValue::Int(2000))],
                ],
            ),
        ] {
            let seen = std::sync::atomic::AtomicUsize::new(0);
            let result = client
                .execute_read_batch_streaming(
                    cx,
                    statement,
                    arguments,
                    |_, _, _| {
                        seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        Ok(())
                    },
                    |_, _| {
                        seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        Ok(())
                    },
                    |_, _, _| {
                        seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        Ok(())
                    },
                )
                .await;
            assert!(
                matches!(result, Err(ClientError::Server { .. })),
                "{statement}: {result:?}"
            );
            if statement == "RETURN range(1,$end) AS values" {
                let Err(ClientError::Server { code, message }) = &result else {
                    unreachable!()
                };
                assert_eq!(*code, ErrorCode::Execution);
                assert!(message.contains("negotiated frame limit"), "{message}");
            }
            assert_eq!(
                seen.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "{statement}"
            );
            let unchanged = client
                .execute(cx, ExecuteMode::Read, "MATCH (n) RETURN n", vec![])
                .await
                .unwrap();
            assert!(unchanged.rows.is_empty());
            assert_eq!(unchanged.outcome, Outcome::Rows { seq: 0 });
        }
        client.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
    });
}

#[test]
fn fgp_consistent_read_batch_callback_cancellation_drains_and_reuses_the_connection() {
    run(async |cx| {
        let (addr, shutdown, mut task) = start(cx, "consistent-read-batch-cancellation").await;
        let mut client = Client::connect(cx, addr, token(&grant(Rights::Read)))
            .await
            .unwrap();
        client.select(cx, "social").await.unwrap();
        for stage in 0..3 {
            let result = client
                .execute_read_batch_streaming(
                    cx,
                    "UNWIND range(1,20) AS value RETURN value",
                    vec![vec![], vec![]],
                    |_, _, _| {
                        if stage == 0 {
                            Err(ClientError::Protocol("sink stopped"))
                        } else {
                            Ok(())
                        }
                    },
                    |_, _| {
                        if stage == 1 {
                            Err(ClientError::Protocol("sink stopped"))
                        } else {
                            Ok(())
                        }
                    },
                    |_, _, _| Err(ClientError::Protocol("sink stopped")),
                )
                .await;
            assert!(matches!(result, Err(ClientError::Protocol("sink stopped"))));
            let next = client
                .execute_read_batch(cx, "RETURN 7 AS value", vec![vec![]])
                .await
                .unwrap();
            assert_eq!((next.end.results, next.end.rows), (1, 1));
            assert_eq!(next.results[0].rows, vec![vec![WireValue::Int(7)]]);
        }
        client.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
    });
}

#[test]
fn heterogeneous_http_batches_share_one_budget_and_keep_independent_schemas() {
    run(async |cx| {
        let server = Arc::new(served(cx, "heterogeneous-read-batch-http").await);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = server.shutdown();
        let mut task = cx
            .spawn(move |child| async move {
                server
                    .serve_http(&child, listener, vec!["127.0.0.1".into()])
                    .await
                    .unwrap();
            })
            .unwrap();
        let host = "127.0.0.1";
        let path = "/v1/databases/social/query-batch";
        let writer = token(&grant(Rights::ReadWrite));
        for statement in [
            r#"{"statement":"CREATE (:Person {name:'Ann',age:10}), (:Person {name:'Bob',age:21}), (:Company {name:'Hidden',age:999})"}"#,
            r#"{"statement":"MATCH (n:Person {name:'Ann'}) SET n.age=30"}"#,
        ] {
            let (status, body) = http(
                addr,
                "POST",
                "/v1/databases/social/write",
                host,
                Some(&writer),
                statement,
            )
            .await;
            assert_eq!(status, 200, "{body}");
        }
        let mut permitted = grant(Rights::Read);
        permitted.labels = Scope::only([LabelId(1)]);
        permitted.limits.max_rows = 4;
        permitted.limits.max_nodes = 4;
        let reader = token(&permitted);
        let request = r#"{"statements":[
            {"statement":"MATCH (n) FOR SYSTEM_TIME AS OF SEQ $cut RETURN n.name AS name,n.age AS age ORDER BY name","parameters":{"cut":{"$uint64":"1"}}},
            {"statement":"MATCH (n) RETURN count(*) AS n,sum(n.age) AS total,avg(n.age) AS mean"},
            {"statement":"RETURN $payload AS data","parameters":{"payload":{"items":[1,"x",null]}}}
        ]}"#;
        let (status, body) = http(addr, "POST", path, host, Some(&reader), request).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(
            body,
            concat!(
                r#"{"v":1,"results":["#,
                r#"{"columns":["name","age"],"rows":[[{"type":"text","value":"Ann"},{"type":"int","value":"10"}],[{"type":"text","value":"Bob"},{"type":"int","value":"21"}]],"seq":1},"#,
                r#"{"columns":["n","total","mean"],"rows":[[{"type":"count","value":"2"},{"type":"wideint","value":"51"},{"type":"average","value":"51/2"}]],"seq":2},"#,
                r#"{"columns":["data"],"rows":[[{"type":"map","value":{"items":{"type":"list","value":[{"type":"int","value":"1"},{"type":"text","value":"x"},{"type":"null"}]}}}]],"seq":2}]}"#,
            )
        );
        for dimension in ["rows", "nodes"] {
            let mut limited = permitted.clone();
            if dimension == "rows" {
                limited.limits.max_rows = 3;
            } else {
                limited.limits.max_nodes = 3;
            }
            let credential = token(&limited);
            let (status, body) = http(addr, "POST", path, host, Some(&credential), request).await;
            assert_eq!(status, 422, "{dimension}: {body}");
            assert!(!body.contains("\"results\""), "{body}");
        }
        for failing in ["RETURN $missing AS absent", "CREATE (:Person)"] {
            let body = format!(
                r#"{{"statements":[{{"statement":"RETURN 'prefix' AS marker"}},{{"statement":{}}}]}}"#,
                fgdb_protocol::json::quote(failing),
            );
            let (status, body) = http(addr, "POST", path, host, Some(&writer), &body).await;
            assert_ne!(status, 200, "{body}");
            assert!(!body.contains("\"results\""), "{body}");
            assert!(!body.contains("prefix"), "{body}");
        }
        for body in [
            r#"{"statements":[]}"#,
            r#"{"statements":["RETURN 1"]}"#,
            r#"{"statements":[{"statement":"RETURN 1","mode":"write"}]}"#,
            r#"{"statements":[{"statement":"RETURN 1"}],"statement":"RETURN 2","argument_sets":[{}]}"#,
            r#"{"statements":null,"statement":"RETURN 2","argument_sets":[{}]}"#,
        ] {
            let (status, body) = http(addr, "POST", path, host, Some(&reader), body).await;
            assert_eq!(status, 400, "{body}");
            assert!(!body.contains("\"results\""), "{body}");
        }
        for count in [32, 33] {
            let statements = vec![r#"{"statement":"RETURN 1 AS one"}"#; count].join(",");
            let body = format!(r#"{{"statements":[{statements}]}}"#);
            let (status, body) = http(addr, "POST", path, host, Some(&writer), &body).await;
            assert_eq!(status, if count == 32 { 200 } else { 400 }, "{body}");
            if count == 32 {
                assert_eq!(body.matches("\"seq\":2").count(), count, "{body}");
            }
        }
        let (status, body) = http(
            addr,
            "POST",
            "/v1/databases/social/query",
            host,
            Some(&writer),
            r#"{"statement":"MATCH (n) RETURN count(*) AS n"}"#,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("\"value\":\"3\""), "{body}");
        assert!(body.ends_with("\"seq\":2}"), "{body}");
        shutdown.trigger();
        task.join(cx).await.unwrap();
    });
}

#[test]
fn http_read_batches_share_authority_and_preserve_each_selected_cut() {
    run(async |cx| {
        let server = Arc::new(served(cx, "read-batch-http").await);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = server.shutdown();
        let mut task = cx
            .spawn(move |child| async move {
                server
                    .serve_http(&child, listener, vec!["127.0.0.1".into()])
                    .await
                    .unwrap();
            })
            .unwrap();
        let host = "127.0.0.1";
        let path = "/v1/databases/social/query-batch";
        let writer = token(&grant(Rights::ReadWrite));
        for statement in [
            r#"{"statement":"CREATE (:Person {name:'Ann',age:10}), (:Person {name:'Bob',age:20}), (:Company {name:'Hidden',age:999})"}"#,
            r#"{"statement":"MATCH (n:Person {name:'Ann'}) SET n.age=30"}"#,
        ] {
            let (status, body) = http(
                addr,
                "POST",
                "/v1/databases/social/write",
                host,
                Some(&writer),
                statement,
            )
            .await;
            assert_eq!(status, 200, "{body}");
        }
        let mut permitted = grant(Rights::Read);
        permitted.labels = Scope::only([LabelId(1)]);
        permitted.limits.max_rows = 4;
        permitted.limits.max_nodes = 4;
        let reader = token(&permitted);
        let request = r#"{"statement":"MATCH (n) FOR SYSTEM_TIME AS OF SEQ $cut RETURN n.name AS name,n.age AS age ORDER BY name","argument_sets":[{"cut":{"$uint64":"1"}},{"cut":{"$uint64":"2"}}]}"#;
        let (status, body) = http(addr, "POST", path, host, Some(&reader), request).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(
            body,
            r#"{"v":1,"results":[{"columns":["name","age"],"rows":[[{"type":"text","value":"Ann"},{"type":"int","value":"10"}],[{"type":"text","value":"Bob"},{"type":"int","value":"20"}]],"seq":1},{"columns":["name","age"],"rows":[[{"type":"text","value":"Ann"},{"type":"int","value":"30"}],[{"type":"text","value":"Bob"},{"type":"int","value":"20"}]],"seq":2}]}"#
        );

        // Each query fits alone. A batch must use one signed allowance,
        // rather than minting a fresh permit per argument set.
        for dimension in ["rows", "nodes"] {
            let mut limited = permitted.clone();
            if dimension == "rows" {
                limited.limits.max_rows = 3;
            } else {
                limited.limits.max_nodes = 3;
            }
            let credential = token(&limited);
            let (status, body) = http(addr, "POST", path, host, Some(&credential), request).await;
            assert_eq!(status, 422, "{dimension}: {body}");
            assert!(body.contains("\"budget\""), "{body}");
            assert!(!body.contains("\"results\""), "{body}");
            for cut in [1, 2] {
                let one = format!(
                    r#"{{"statement":"MATCH (n) FOR SYSTEM_TIME AS OF SEQ $cut RETURN n.name AS name,n.age AS age ORDER BY name","argument_sets":[{{"cut":{{"$uint64":"{cut}"}}}}]}}"#
                );
                let (status, body) = http(addr, "POST", path, host, Some(&credential), &one).await;
                assert_eq!(status, 200, "{dimension}, cut {cut}: {body}");
            }
        }

        // A late expression failure, a missing operand or a write cannot
        // expose the earlier result or advance the database.
        for request in [
            r#"{"statement":"RETURN 12/$divisor AS value","argument_sets":[{"divisor":3},{"divisor":0}]}"#,
            r#"{"statement":"RETURN $value AS value","argument_sets":[{"value":7},{}]}"#,
            r#"{"statement":"CREATE (:Person)","argument_sets":[{}]}"#,
            r#"{"statement":"RETURN 1 AS value","argument_sets":[]}"#,
            r#"{"statement":"RETURN 1 AS value","argument_sets":[{},null]}"#,
            r#"{"statement":"RETURN 1 AS value","argument_sets":[{}],"parameters":{}}"#,
        ] {
            let (status, body) = http(addr, "POST", path, host, Some(&writer), request).await;
            assert_ne!(status, 200, "{body}");
            assert!(body.contains("\"error\""), "{body}");
            assert!(!body.contains("\"results\""), "{body}");
        }
        let oversized = format!(
            r#"{{"statement":"RETURN 1 AS value","argument_sets":[{}]}}"#,
            vec!["{}"; 33].join(",")
        );
        let (status, body) = http(addr, "POST", path, host, Some(&writer), &oversized).await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("32"), "{body}");
        assert!(!body.contains("\"results\""), "{body}");

        // Rights are checked before syntax, including an otherwise malformed
        // body. A write capability cannot acquire read access through batching.
        let write_only = token(&grant(Rights::Write));
        let (status, body) = http(addr, "POST", path, host, Some(&write_only), "not JSON").await;
        assert_eq!(status, 403, "{body}");
        let (status, _) = http(addr, "GET", path, host, Some(&reader), "").await;
        assert_eq!(status, 405);
        let (status, _) = http(addr, "POST", path, host, None, request).await;
        assert_eq!(status, 401);
        let (status, _) = http(
            addr,
            "POST",
            "/v1/databases/missing/query-batch",
            host,
            Some(&reader),
            request,
        )
        .await;
        assert_eq!(status, 404);

        let (status, body) = http(
            addr,
            "POST",
            "/v1/databases/social/query",
            host,
            Some(&writer),
            r#"{"statement":"MATCH (n) RETURN count(*) AS n"}"#,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("\"value\":\"3\""), "{body}");
        assert!(body.ends_with("\"seq\":2}"), "{body}");
        shutdown.trigger();
        task.join(cx).await.unwrap();
    });
}

async fn refuse_prepared_batch_without_prefix(
    cx: &Cx,
    client: &mut Client,
    handle: fgdb_protocol::body::PreparedHandle,
    arguments: Vec<Vec<(String, WireValue)>>,
) -> ClientError {
    let seen = std::sync::atomic::AtomicUsize::new(0);
    let failure = client
        .execute_prepared_read_batch_streaming(
            cx,
            handle,
            arguments,
            |_, _, _| {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            },
            |_, _| {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            },
            |_, _, _| {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            },
        )
        .await
        .unwrap_err();
    assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 0);
    failure
}

#[test]
fn prepared_read_batches_rebind_masked_current_and_historical_inputs_on_one_pin() {
    run(async |cx| {
        let (addr, shutdown, mut task) = start(cx, "prepared-read-batch-values").await;
        let mut writer = Client::connect(cx, addr, token(&grant(Rights::ReadWrite)))
            .await
            .unwrap();
        writer.select(cx, "social").await.unwrap();
        writer
            .execute(
                cx,
                ExecuteMode::Write,
                "CREATE (:Person {name:'Ann',age:10}), (:Person {name:'Bob',age:20}), (:Company {name:'Hidden',age:999})",
                vec![],
            )
            .await
            .unwrap();
        let mut permitted = grant(Rights::Read);
        permitted.labels = Scope::only([LabelId(1)]);
        permitted.limits.max_rows = 4;
        permitted.limits.max_nodes = 4;
        let mut reader = Client::connect(cx, addr, token(&permitted)).await.unwrap();
        reader.select(cx, "social").await.unwrap();
        let current = reader
            .prepare_read(
                cx,
                "MATCH (n) WHERE n.age >= $minimum RETURN n.age AS age ORDER BY age",
                vec![("minimum".into(), WireValue::Int(1000))],
            )
            .await
            .unwrap();
        let arguments = || {
            [0, 20]
                .into_iter()
                .map(|minimum| vec![("minimum".into(), WireValue::Int(minimum))])
                .collect()
        };
        let first = reader
            .execute_prepared_read_batch(cx, current, arguments())
            .await
            .unwrap();
        assert_eq!((first.end.results, first.end.rows), (2, 3));
        assert!(first.results.iter().all(|result| result.seq == 1));
        assert_eq!(
            first.results[0].rows,
            vec![vec![WireValue::Int(10)], vec![WireValue::Int(20)]]
        );
        assert_eq!(first.results[1].rows, vec![vec![WireValue::Int(20)]]);
        writer
            .execute(
                cx,
                ExecuteMode::Write,
                "MATCH (n:Person {name:'Ann'}) SET n.age=30",
                vec![],
            )
            .await
            .unwrap();
        let next = reader
            .execute_prepared_read_batch(cx, current, arguments())
            .await
            .unwrap();
        assert!(next.results.iter().all(|result| result.seq == 2));
        for result in &next.results {
            assert_eq!(result.columns, ["age"]);
            assert_eq!(
                result.rows,
                vec![vec![WireValue::Int(20)], vec![WireValue::Int(30)]]
            );
        }
        let historical = reader
            .prepare_read(
                cx,
                "MATCH (n) FOR SYSTEM_TIME AS OF SEQ $cut RETURN n.age AS age ORDER BY age",
                vec![("cut".into(), WireValue::Count(2))],
            )
            .await
            .unwrap();
        let answer = reader
            .execute_prepared_read_batch(
                cx,
                historical,
                vec![
                    vec![("cut".into(), WireValue::Count(1))],
                    vec![("cut".into(), WireValue::Count(2))],
                ],
            )
            .await
            .unwrap();
        assert_eq!(answer.results[0].seq, 1);
        assert_eq!(answer.results[0].rows, first.results[0].rows);
        assert_eq!(answer.results[1].seq, 2);
        assert_eq!(answer.results[1].rows, next.results[0].rows);
        reader.release_prepared(cx, current).await.unwrap();
        reader.release_prepared(cx, historical).await.unwrap();
        reader.close(cx).await.unwrap();
        writer.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
    });
}

#[test]
fn prepared_read_batches_share_signed_rows_nodes_and_work_without_a_successful_prefix() {
    run(async |cx| {
        let (addr, shutdown, mut task) = start(cx, "prepared-read-batch-limits").await;
        let mut writer = Client::connect(cx, addr, token(&grant(Rights::ReadWrite)))
            .await
            .unwrap();
        writer.select(cx, "social").await.unwrap();
        writer
            .execute(
                cx,
                ExecuteMode::Write,
                "CREATE (:Person {age:10}), (:Person {age:20})",
                vec![],
            )
            .await
            .unwrap();
        for dimension in ["rows", "nodes", "work"] {
            let mut scope = grant(Rights::Read);
            let (statement, parameter, count) = match dimension {
                "rows" => {
                    scope.limits.max_rows = 3;
                    ("MATCH (n) RETURN n.age AS age", vec![], 2)
                }
                "nodes" => {
                    scope.limits.max_nodes = 3;
                    ("MATCH (n) RETURN n.age AS age", vec![], 2)
                }
                _ => {
                    scope.limits.max_work = 256;
                    (
                        "RETURN $value AS value",
                        vec![("value".into(), WireValue::Int(7))],
                        32,
                    )
                }
            };
            let mut reader = Client::connect(cx, addr, token(&scope)).await.unwrap();
            reader.select(cx, "social").await.unwrap();
            let handle = reader
                .prepare_read(cx, statement, parameter.clone())
                .await
                .unwrap();
            let failure = refuse_prepared_batch_without_prefix(
                cx,
                &mut reader,
                handle,
                vec![parameter.clone(); count],
            )
            .await;
            assert_eq!(server_code(failure), ErrorCode::Budget, "{dimension}");
            let one = reader
                .execute_prepared_read_batch(cx, handle, vec![parameter])
                .await
                .unwrap();
            assert_eq!(one.end.results, 1);
            assert_eq!(one.end.rows, if dimension == "work" { 1 } else { 2 });
            reader.close(cx).await.unwrap();
        }
        writer.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
    });
}

#[test]
fn prepared_read_batches_refuse_late_binding_execution_and_frame_errors_atomically() {
    run(async |cx| {
        let (addr, shutdown, mut task) = start(cx, "prepared-read-batch-errors").await;
        let mut client = Client::connect(cx, addr, token(&grant(Rights::ReadWrite)))
            .await
            .unwrap();
        client.select(cx, "social").await.unwrap();
        for (statement, representative, arguments) in [
            (
                "RETURN 12/$divisor AS value",
                vec![("divisor".into(), WireValue::Int(3))],
                vec![
                    vec![("divisor".into(), WireValue::Int(3))],
                    vec![("divisor".into(), WireValue::Int(0))],
                ],
            ),
            (
                "RETURN $value AS value",
                vec![("value".into(), WireValue::Int(7))],
                vec![vec![("value".into(), WireValue::Int(7))], vec![]],
            ),
            (
                "RETURN range(1,$end) AS values",
                vec![("end".into(), WireValue::Int(1))],
                vec![
                    vec![("end".into(), WireValue::Int(1))],
                    vec![("end".into(), WireValue::Int(2000))],
                ],
            ),
        ] {
            let handle = client
                .prepare_read(cx, statement, representative.clone())
                .await
                .unwrap();
            let failure =
                refuse_prepared_batch_without_prefix(cx, &mut client, handle, arguments).await;
            if statement.contains("range") {
                let ClientError::Server { code, message } = failure else {
                    panic!("expected a wire refusal");
                };
                assert_eq!(code, ErrorCode::Execution);
                assert!(message.contains("negotiated frame limit"));
            } else {
                assert!(matches!(failure, ClientError::Server { .. }));
            }
            let answer = client
                .execute_prepared_read_batch(cx, handle, vec![representative])
                .await
                .unwrap();
            assert_eq!((answer.end.results, answer.end.rows), (1, 1));
            client.release_prepared(cx, handle).await.unwrap();
        }
        let write = client
            .prepare_write(cx, "CREATE (:Person)", vec![])
            .await
            .unwrap();
        assert_eq!(
            server_code(
                refuse_prepared_batch_without_prefix(cx, &mut client, write, vec![vec![]]).await
            ),
            ErrorCode::Statement
        );
        let unchanged = client
            .execute(cx, ExecuteMode::Read, "MATCH (n) RETURN n", vec![])
            .await
            .unwrap();
        assert!(unchanged.rows.is_empty());
        assert_eq!(unchanged.outcome, Outcome::Rows { seq: 0 });
        client.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
    });
}

#[test]
fn prepared_read_batches_keep_connection_authority_and_template_lifetime_fences() {
    run(async |cx| {
        let (addr, shutdown, mut task) = start(cx, "prepared-read-batch-handles").await;
        let credential = token(&grant(Rights::Read));
        let mut client = Client::connect(cx, addr, credential.clone()).await.unwrap();
        client.select(cx, "social").await.unwrap();
        let handle = client
            .prepare_read(cx, "RETURN 7 AS value", vec![])
            .await
            .unwrap();
        let mut foreign = Client::connect(cx, addr, credential.clone()).await.unwrap();
        foreign.select(cx, "social").await.unwrap();
        assert_eq!(
            server_code(
                refuse_prepared_batch_without_prefix(cx, &mut foreign, handle, vec![vec![]]).await
            ),
            ErrorCode::Statement
        );
        let mut write_only = Client::connect(cx, addr, token(&grant(Rights::Write)))
            .await
            .unwrap();
        write_only.select(cx, "social").await.unwrap();
        assert_eq!(
            server_code(
                refuse_prepared_batch_without_prefix(cx, &mut write_only, handle, vec![vec![]])
                    .await
            ),
            ErrorCode::PermissionDenied
        );
        let boundary = client
            .execute_prepared_read_batch(cx, handle, vec![vec![]; 32])
            .await
            .unwrap();
        assert_eq!((boundary.end.results, boundary.end.rows), (32, 32));
        client.refresh_authority(cx, credential).await.unwrap();
        assert_eq!(
            server_code(
                refuse_prepared_batch_without_prefix(cx, &mut client, handle, vec![vec![]]).await
            ),
            ErrorCode::Statement
        );
        let handle = client
            .prepare_read(cx, "RETURN 7 AS value", vec![])
            .await
            .unwrap();
        client.release_prepared(cx, handle).await.unwrap();
        assert_eq!(
            server_code(
                refuse_prepared_batch_without_prefix(cx, &mut client, handle, vec![vec![]]).await
            ),
            ErrorCode::Statement
        );
        client.close(cx).await.unwrap();
        foreign.close(cx).await.unwrap();
        write_only.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
    });
}

#[test]
fn prepared_read_batch_callback_cancellation_drains_and_reuses_the_original_template() {
    run(async |cx| {
        let (addr, shutdown, mut task) = start(cx, "prepared-read-batch-cancel").await;
        let mut client = Client::connect(cx, addr, token(&grant(Rights::Read)))
            .await
            .unwrap();
        client.select(cx, "social").await.unwrap();
        let handle = client
            .prepare_read(cx, "UNWIND range(1,20) AS value RETURN value", vec![])
            .await
            .unwrap();
        for stage in 0..3 {
            let result = client
                .execute_prepared_read_batch_streaming(
                    cx,
                    handle,
                    vec![vec![], vec![]],
                    |_, _, _| {
                        if stage == 0 {
                            Err(ClientError::Protocol("sink stopped"))
                        } else {
                            Ok(())
                        }
                    },
                    |_, _| {
                        if stage == 1 {
                            Err(ClientError::Protocol("sink stopped"))
                        } else {
                            Ok(())
                        }
                    },
                    |_, _, _| Err(ClientError::Protocol("sink stopped")),
                )
                .await;
            assert!(matches!(result, Err(ClientError::Protocol("sink stopped"))));
            let next = client
                .execute_prepared_read_batch(cx, handle, vec![vec![]])
                .await
                .unwrap();
            assert_eq!((next.end.results, next.end.rows), (1, 20));
            assert_eq!(next.results[0].rows.first(), Some(&vec![WireValue::Int(1)]));
            assert_eq!(next.results[0].rows.last(), Some(&vec![WireValue::Int(20)]));
        }
        client.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
    });
}
