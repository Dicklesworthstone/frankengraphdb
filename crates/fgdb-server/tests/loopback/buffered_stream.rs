//! Public FGP source and ordered reads over the configured cold backend.
use super::*;
use fgdb_delta_types::catalog::{CatalogSymbol, SymbolCatalog};
use fgdb_strata::store::RootReadLimits;
use fgdb_strata::tiered::sealed::SealedLimits;
use fgdb_types::{CanonicalScalar, CommitSeq, EId, VId};

#[path = "buffered_edge_projection.rs"]
mod buffered_edge_projection;

#[path = "buffered_join_projection.rs"]
mod buffered_join_projection;

#[path = "buffered_fnx.rs"]
mod buffered_fnx;

async fn start_buffered(
    cx: &Cx,
    name: &str,
) -> (
    SocketAddr,
    fgdb_server::Shutdown,
    asupersync::runtime::TaskHandle<()>,
) {
    let (addr, shutdown, task, _) = start_buffered_configured(cx, name, false).await;
    (addr, shutdown, task)
}

async fn start_buffered_configured(
    cx: &Cx,
    name: &str,
    ordered: bool,
) -> (
    SocketAddr,
    fgdb_server::Shutdown,
    asupersync::runtime::TaskHandle<()>,
    PathBuf,
) {
    let (path, database) = create_buffered_database(cx, name).await;
    drop(database);
    start_buffered_at(cx, &path, ordered, buffered_config(), false, 2).await
}

fn buffered_config() -> fgdb_server::BufferedReadConfig {
    let mut config = fgdb_server::BufferedReadConfig::new(64 * 1024 * 1024);
    config.max_concurrent = 1;
    config
}

async fn create_buffered_database(cx: &Cx, name: &str) -> (PathBuf, Database) {
    let path = scratch(name);
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let mut database = Database::create(&contexts.commit(), &path, keys())
        .await
        .unwrap();
    let mut catalog = SymbolCatalog::default();
    catalog
        .bind_all([
            ("Person", CatalogSymbol::Label(LabelId(1))),
            ("Company", CatalogSymbol::Label(LabelId(2))),
            ("KNOWS", CatalogSymbol::Relation(RelationId(1))),
            ("WORKS_AT", CatalogSymbol::Relation(RelationId(2))),
            ("LIKES", CatalogSymbol::Relation(RelationId(3))),
            ("name", CatalogSymbol::Property(PropertyKeyId(1))),
            ("age", CatalogSymbol::Property(PropertyKeyId(2))),
        ])
        .unwrap();
    assert_eq!(
        database
            .register_symbols(&contexts.commit(), &catalog)
            .await
            .unwrap()
            .0,
        1
    );
    (path, database)
}

async fn start_buffered_at(
    cx: &Cx,
    path: &std::path::Path,
    ordered: bool,
    buffered: fgdb_server::BufferedReadConfig,
    read_only: bool,
    initial_window_rows: u64,
) -> (
    SocketAddr,
    fgdb_server::Shutdown,
    asupersync::runtime::TaskHandle<()>,
    PathBuf,
) {
    let limits = ServerLimits {
        max_frame_len: 4096,
        initial_window_bytes: 8192,
        initial_window_rows,
        max_window_bytes: 1 << 20,
        max_window_rows: 1 << 10,
        max_connections: 8,
    };
    let mut server = Server::new(cx, limits).unwrap();
    let mut config = DatabaseConfig::new("social", keys(), issuer_key());
    // Exact durable redeclarations are accepted. No request injects a resolver.
    config.symbols = symbols();
    config.buffered_reads = Some(buffered);
    config.buffered_read_only = read_only;
    let directory = path.join("query-scratch");
    if ordered {
        if let Err(error) = asupersync::fs::create_dir(&directory).await {
            assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists, "{error}");
        }
        let mut order = fgdb_server::OrderedReadConfig::new(&directory);
        order.memory_bytes = 64 * 1024;
        order.sort.group_capacity = 2;
        order.sort.max_partitions = 32;
        order.sort.run_rows = 2;
        order.sort.page_bytes = 31;
        order.sort.max_row_bytes = 4096;
        order.sort.max_sort_work = 1_000_000;
        order.sort.max_input_rows = 100;
        config.ordered_reads = Some(order);
    }
    server.open_database(cx, path, config).await.unwrap();
    let server = Arc::new(server);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = server.shutdown();
    let handle = cx
        .spawn(move |child| async move {
            server.serve(&child, listener).await.unwrap();
        })
        .unwrap();
    (addr, shutdown, handle, directory)
}

async fn seed_people(cx: &Cx, owner: &mut Client) {
    let outcome = owner
        .execute_batch(
            cx,
            "CREATE (:Person {name:$name,age:$age})",
            (0..12)
                .map(|age| {
                    vec![
                        ("name".into(), text(&format!("person-{age}"))),
                        ("age".into(), WireValue::Int(age)),
                    ]
                })
                .collect(),
        )
        .await
        .unwrap();
    assert!(matches!(outcome, Outcome::WriteCommitted { seq: 2, .. }));
}

fn reader_grant() -> Grant {
    let mut scope = grant(Rights::Read);
    scope.labels = Scope::only([LabelId(1)]);
    scope.relations = Scope::only([RelationId(1)]);
    scope.properties = Scope::only([PropertyKeyId(2)]);
    scope
}

fn ages(rows: &[Vec<WireValue>]) -> Vec<i64> {
    let mut ages: Vec<_> = rows
        .iter()
        .map(|row| {
            assert_eq!(row.len(), 2);
            assert_eq!(row[1], WireValue::Null);
            match row[0] {
                WireValue::Int(age) => age,
                ref other => panic!("unexpected age: {other:?}"),
            }
        })
        .collect();
    ages.sort_unstable();
    ages
}

#[test]
fn buffered_wire_reads_select_authenticated_runs_with_post_seal_history() {
    run(async |cx| {
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        let commit = contexts.commit();
        let (path, mut database) = create_buffered_database(cx, "buffered-native-runs").await;
        let relation = RelationId(1);
        let weight = PropertyKeyId(2);
        let left = VId(1);
        let right = VId(2);
        let hidden = VId(3);
        let mut seed = fgdb::WriteBatch::new(relation);
        seed.create_vertex(
            left,
            vec![LabelId(1)],
            vec![(weight, CanonicalScalar::Int(10))],
        );
        seed.create_vertex(
            right,
            vec![LabelId(1)],
            vec![(weight, CanonicalScalar::Int(20))],
        );
        seed.create_vertex(
            hidden,
            vec![LabelId(2)],
            vec![(weight, CanonicalScalar::Int(999))],
        );
        for (id, to, age) in [(1, right, 3), (2, right, 4), (3, hidden, 999)] {
            seed.add_edge(
                EId(id),
                left,
                to,
                vec![
                    (
                        PropertyKeyId(1),
                        CanonicalScalar::ucs_basic_text("private").unwrap(),
                    ),
                    (weight, CanonicalScalar::Int(age)),
                ],
            );
        }
        assert_eq!(database.write(&commit, seed).await.unwrap(), CommitSeq(2));
        let limits = SealedLimits {
            max_rows: 32,
            max_incidences: 128,
            max_image_bytes: 65_536,
            max_property_bytes: 4096,
        };
        database
            .seal_relation(
                &commit,
                &contexts.query(),
                relation,
                CommitSeq(0),
                limits,
                RootReadLimits::default(),
            )
            .await
            .unwrap();
        let mut suffix = fgdb::WriteBatch::new(relation);
        suffix.delete_edge(EId(1));
        suffix.set_edge_property(EId(2), weight, Some(CanonicalScalar::Int(7)));
        suffix.add_edge(EId(4), left, right, vec![(weight, CanonicalScalar::Int(6))]);
        assert_eq!(database.write(&commit, suffix).await.unwrap(), CommitSeq(3));
        drop(database);
        let narrow = SealedLimits {
            max_incidences: 0,
            ..limits
        };

        for profile in [None, Some(limits), Some(narrow)] {
            let mut buffered = buffered_config();
            buffered.native_run_limits = profile;
            let (addr, shutdown, mut task, _) =
                start_buffered_at(cx, &path, true, buffered, false, 2).await;
            let mut reader = Client::connect(cx, addr, token(&reader_grant()))
                .await
                .unwrap();
            reader.select(cx, "social").await.unwrap();
            let current =
                "MATCH (a)-[r:KNOWS]->(b) RETURN r.age AS age, r.name AS hidden ORDER BY r";
            let result = reader
                .execute(cx, ExecuteMode::ReadStream, current, vec![])
                .await;
            if profile == Some(narrow) {
                assert_eq!(server_code(result.unwrap_err()), ErrorCode::Budget);
                let vertices = reader
                    .execute(
                        cx,
                        ExecuteMode::ReadStream,
                        "MATCH (n:Person) RETURN n.age AS age, n.name AS hidden ORDER BY n",
                        vec![],
                    )
                    .await
                    .unwrap();
                assert_eq!(ages(&vertices.rows), [10, 20]);
            } else {
                let current = result.unwrap();
                assert_eq!(ages(&current.rows), [6, 7]);
                assert_eq!(current.outcome, Outcome::Rows { seq: 3 });
                let historical = "MATCH (a)-[r:KNOWS]->(b) FOR SYSTEM_TIME AS OF SEQ $cut \
                    RETURN r.age AS age, r.name AS hidden ORDER BY age DESC";
                let args = vec![("cut".into(), WireValue::Count(2))];
                let prepared = reader
                    .prepare_read(cx, historical, args.clone())
                    .await
                    .unwrap();
                let mut rows = Vec::new();
                let outcome = reader
                    .execute_prepared_streaming(
                        cx,
                        PreparedReadMode::OrderedStream,
                        prepared,
                        args,
                        |columns| {
                            assert_eq!(columns, ["age", "hidden"]);
                            Ok(())
                        },
                        |row| {
                            rows.push(row);
                            Ok(())
                        },
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    rows,
                    [
                        vec![WireValue::Int(4), WireValue::Null],
                        vec![WireValue::Int(3), WireValue::Null],
                    ]
                );
                assert_eq!(outcome, Outcome::Rows { seq: 2 });
                reader.release_prepared(cx, prepared).await.unwrap();
            }
            reader.close(cx).await.unwrap();
            shutdown.trigger();
            task.join(cx).await.unwrap();
        }
    });
}

#[test]
fn live_root_admission_respects_signed_scopes_and_avoids_revalidating_history_per_read() {
    run(async |cx| {
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        let (path, mut database) = create_buffered_database(cx, "buffered-live-admission").await;
        let age = PropertyKeyId(2);
        let mut seed = fgdb::WriteBatch::new(RelationId(1));
        for (id, label, value) in [(1, 1, 10), (2, 1, 20), (3, 2, 999)] {
            seed.create_vertex(
                VId(id),
                vec![LabelId(label)],
                vec![(age, CanonicalScalar::Int(value))],
            );
        }
        for (id, to, value) in [(1, 2, 3), (2, 3, 999)] {
            seed.add_edge(
                EId(id),
                VId(1),
                VId(to),
                vec![
                    (
                        PropertyKeyId(1),
                        CanonicalScalar::ucs_basic_text("private").unwrap(),
                    ),
                    (age, CanonicalScalar::Int(value)),
                ],
            );
        }
        assert_eq!(
            database.write(&contexts.commit(), seed).await.unwrap(),
            CommitSeq(2)
        );
        drop(database);
        let query = "MATCH (a)-[r:KNOWS]->(b) RETURN r.age AS age, r.name AS hidden ORDER BY r";
        let historical = "MATCH (a)-[r:KNOWS]->(b) FOR SYSTEM_TIME AS OF SEQ 2 \
            RETURN r.age AS age, r.name AS hidden ORDER BY age DESC";

        for reuse in [false, true] {
            let mut buffered = buffered_config();
            buffered.limits.max_source_bytes = 1;
            buffered.reuse_live_admission = reuse;
            let (addr, shutdown, mut task, _) =
                start_buffered_at(cx, &path, true, buffered, false, 2).await;
            let mut reader = Client::connect(cx, addr, token(&reader_grant()))
                .await
                .unwrap();
            reader.select(cx, "social").await.unwrap();
            let eager = reader
                .execute(cx, ExecuteMode::Read, query, vec![])
                .await
                .unwrap();
            assert_eq!(ages(&eager.rows), [3]);
            let streamed = reader
                .execute(cx, ExecuteMode::ReadStream, query, vec![])
                .await;
            if reuse {
                assert_eq!(streamed.unwrap(), eager);
                let mut owner = Client::connect(cx, addr, token(&grant(Rights::ReadWrite)))
                    .await
                    .unwrap();
                owner.select(cx, "social").await.unwrap();
                owner
                    .execute(
                        cx,
                        ExecuteMode::Write,
                        "MATCH (a:Person)-[r:KNOWS]->(b:Person) SET r.age = 7",
                        vec![],
                    )
                    .await
                    .unwrap();
                let current = reader
                    .execute(cx, ExecuteMode::ReadStream, query, vec![])
                    .await
                    .unwrap();
                assert_eq!(ages(&current.rows), [7]);
                assert_eq!(current.outcome, Outcome::Rows { seq: 3 });
                let earlier = reader
                    .execute(cx, ExecuteMode::ReadOrdered, historical, vec![])
                    .await
                    .unwrap();
                assert_eq!(ages(&earlier.rows), [3]);
                assert_eq!(earlier.outcome, Outcome::Rows { seq: 2 });
                owner.close(cx).await.unwrap();
            } else {
                assert_eq!(server_code(streamed.unwrap_err()), ErrorCode::Budget);
                let ordered = reader
                    .execute(cx, ExecuteMode::ReadOrdered, historical, vec![])
                    .await;
                assert_eq!(server_code(ordered.unwrap_err()), ErrorCode::Budget);
            }
            reader.close(cx).await.unwrap();
            shutdown.trigger();
            task.join(cx).await.unwrap();
        }
    });
}

async fn seed_endpoint_edges(cx: &Cx, owner: &mut Client) {
    let result = owner
        .execute(
            cx,
            ExecuteMode::Write,
            "CREATE (a:Person {age:4,name:'left'}), (b:Person {age:9,name:'right'}), \
             (c:Person {name:'missing'}), (h:Company {age:999,name:'hidden'}), \
             (a)-[:KNOWS {age:1}]->(b), (a)-[:KNOWS {age:2}]->(b), \
             (b)-[:KNOWS {age:3}]->(a), (a)-[:KNOWS {age:4}]->(a), \
             (a)-[:KNOWS {age:5}]->(c), (a)-[:WORKS_AT {age:999}]->(b), \
             (a)-[:KNOWS {age:999}]->(h), (h)-[:KNOWS {age:999}]->(a)",
            vec![],
        )
        .await
        .unwrap();
    assert!(matches!(
        result.outcome,
        Outcome::WriteCommitted { seq: 2, .. }
    ));
}

#[test]
fn buffered_endpoint_fields_keep_orientation_scopes_and_prepared_history() {
    run(async |cx| {
        let (addr, shutdown, mut task, directory) =
            start_buffered_configured(cx, "buffered-endpoint-fields", true).await;
        let mut owner = Client::connect(cx, addr, token(&grant(Rights::ReadWrite)))
            .await
            .unwrap();
        owner.select(cx, "social").await.unwrap();
        seed_endpoint_edges(cx, &mut owner).await;
        let mut scope = reader_grant();
        // Four visible non-self edges charge two endpoints each; the self
        // edge charges once. Denied relations and endpoints charge nothing.
        scope.limits.max_nodes = 9;
        let mut reader = Client::connect(cx, addr, token(&scope)).await.unwrap();
        reader.select(cx, "social").await.unwrap();
        // Resident evaluation has its own accounting route. Its oracle keeps
        // the same scopes without imposing the cold source's candidate bound.
        let mut oracle_scope = scope.clone();
        oracle_scope.limits.max_nodes = 100;
        let mut oracle = Client::connect(cx, addr, token(&oracle_scope))
            .await
            .unwrap();
        oracle.select(cx, "social").await.unwrap();

        // This exact statement used to be refused for its endpoint field.
        let original = reader
            .execute(
                cx,
                ExecuteMode::ReadStream,
                "MATCH (a)-[r:KNOWS]->(b) RETURN r.age,b.name ORDER BY r",
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(ages(&original.rows), [1, 2, 3, 4, 5]);
        assert_eq!(original.outcome, Outcome::Rows { seq: 2 });

        for (pattern, incoming) in [("(a)-[r:KNOWS]->(b)", false), ("(a)<-[r:KNOWS]-(b)", true)] {
            let statement = format!(
                "MATCH {pattern} RETURN r.age AS weight,a.age AS from_age,b.age AS to_age,\
                 a.name AS from_hidden,b.name AS to_hidden ORDER BY r"
            );
            let resident = oracle
                .execute(cx, ExecuteMode::Read, &statement, vec![])
                .await
                .unwrap();
            for mode in [ExecuteMode::ReadStream, ExecuteMode::ReadOrdered] {
                let mut result = reader.execute(cx, mode, &statement, vec![]).await.unwrap();
                assert_eq!(result, resident, "{mode:?}: {pattern}");
                assert_eq!(
                    result.columns,
                    ["weight", "from_age", "to_age", "from_hidden", "to_hidden"]
                );
                result.rows.sort_by_key(|row| match row[0] {
                    WireValue::Int(weight) => weight,
                    _ => panic!("edge weight must be an integer"),
                });
                let expected = [
                    (1, Some(4), Some(9)),
                    (2, Some(4), Some(9)),
                    (3, Some(9), Some(4)),
                    (4, Some(4), Some(4)),
                    (5, Some(4), None),
                ]
                .map(|(weight, mut from, mut to)| {
                    if incoming {
                        core::mem::swap(&mut from, &mut to);
                    }
                    vec![
                        WireValue::Int(weight),
                        from.map_or(WireValue::Null, WireValue::Int),
                        to.map_or(WireValue::Null, WireValue::Int),
                        WireValue::Null,
                        WireValue::Null,
                    ]
                });
                assert_eq!(result.rows, expected, "{mode:?}: {pattern}");
                assert_eq!(result.outcome, Outcome::Rows { seq: 2 });
            }
        }
        oracle.close(cx).await.unwrap();
        for mode in [ExecuteMode::ReadStream, ExecuteMode::ReadOrdered] {
            let masked_predicate = reader
                .execute(
                    cx,
                    mode,
                    "MATCH (a)-[r:KNOWS]->(b) WHERE b.name = 'right' \
                 RETURN r.age,a.age,b.age ORDER BY r",
                    vec![],
                )
                .await
                .unwrap();
            assert!(masked_predicate.rows.is_empty());
            assert_eq!(masked_predicate.outcome, Outcome::Rows { seq: 2 });
        }

        let summary = "MATCH (a)-[r:KNOWS]->(b) RETURN count(*) AS rows,\
            sum(a.age) AS sources,sum(b.age) AS targets,avg(b.age) AS average,\
            count(b.age) AS present,count(b.name) AS hidden";
        let initial_summary = reader
            .execute(cx, ExecuteMode::ReadOrdered, summary, vec![])
            .await
            .unwrap();
        assert_eq!(
            initial_summary.rows,
            [vec![
                WireValue::Count(5),
                WireValue::WideInt(25),
                WireValue::WideInt(26),
                WireValue::Average {
                    numerator: 13,
                    denominator: 2
                },
                WireValue::Count(4),
                WireValue::Count(0)
            ]]
        );
        assert_eq!(initial_summary.outcome, Outcome::Rows { seq: 2 });

        let source = "MATCH (a)-[r:KNOWS]->(b) FOR SYSTEM_TIME AS OF SEQ $cut \
            WHERE a.age < b.age AND b.age >= $minimum AND r.age = 2 \
            RETURN r.age AS weight,a.age AS from_age,b.age AS to_age,\
            a.name AS from_hidden,b.name AS to_hidden ORDER BY r LIMIT $take";
        let ordered = "MATCH (a)-[r:KNOWS]->(b) FOR SYSTEM_TIME AS OF SEQ $cut \
            WHERE a.age < b.age AND b.age >= $minimum \
            RETURN r.age AS weight,a.age AS from_age,b.age AS to_age,\
            a.name AS from_hidden,b.name AS to_hidden ORDER BY weight DESC LIMIT $take";
        let historical_summary = "MATCH (a)-[r:KNOWS]->(b) FOR SYSTEM_TIME AS OF SEQ $cut \
            RETURN count(*) AS rows,sum(a.age) AS sources,sum(b.age) AS targets,\
            avg(b.age) AS average,count(b.age) AS present,count(b.name) AS hidden";
        let args = |cut, minimum, take| {
            vec![
                ("cut".into(), WireValue::Count(cut)),
                ("minimum".into(), WireValue::Int(minimum)),
                ("take".into(), WireValue::Count(take)),
            ]
        };
        let source_handle = reader
            .prepare_read(cx, source, args(2, 9, 1))
            .await
            .unwrap();
        let ordered_handle = reader
            .prepare_read(cx, ordered, args(2, 9, 2))
            .await
            .unwrap();
        let summary_handle = reader
            .prepare_read(
                cx,
                historical_summary,
                vec![("cut".into(), WireValue::Count(2))],
            )
            .await
            .unwrap();
        owner
            .execute(
                cx,
                ExecuteMode::Write,
                "MATCH (n:Person) WHERE n.age IS NOT NULL SET n.age = n.age + 100",
                vec![],
            )
            .await
            .unwrap();
        for (cut, shift) in [(2, 0_i64), (3, 100), (2, 0)] {
            for (mode, handle, weights) in [
                (PreparedReadMode::SourceStream, source_handle, vec![2]),
                (PreparedReadMode::OrderedStream, ordered_handle, vec![2, 1]),
            ] {
                let mut rows = Vec::new();
                let outcome = reader
                    .execute_prepared_streaming(
                        cx,
                        mode,
                        handle,
                        args(cut, 9 + shift, weights.len() as u64),
                        |columns| {
                            assert_eq!(
                                columns,
                                ["weight", "from_age", "to_age", "from_hidden", "to_hidden"]
                            );
                            Ok(())
                        },
                        |row| {
                            rows.push(row);
                            Ok(())
                        },
                    )
                    .await
                    .unwrap();
                let expected = weights
                    .into_iter()
                    .map(|weight| {
                        vec![
                            WireValue::Int(weight),
                            WireValue::Int(4 + shift),
                            WireValue::Int(9 + shift),
                            WireValue::Null,
                            WireValue::Null,
                        ]
                    })
                    .collect::<Vec<_>>();
                assert_eq!(rows, expected, "{mode:?}, cut {cut}");
                assert_eq!(outcome, Outcome::Rows { seq: cut });
            }
            let mut rows = Vec::new();
            let outcome = reader
                .execute_prepared_streaming(
                    cx,
                    PreparedReadMode::OrderedStream,
                    summary_handle,
                    vec![("cut".into(), WireValue::Count(cut))],
                    |columns| {
                        assert_eq!(
                            columns,
                            ["rows", "sources", "targets", "average", "present", "hidden"]
                        );
                        Ok(())
                    },
                    |row| {
                        rows.push(row);
                        Ok(())
                    },
                )
                .await
                .unwrap();
            let shift = i128::from(shift);
            assert_eq!(
                rows,
                [vec![
                    WireValue::Count(5),
                    WireValue::WideInt(25 + 5 * shift),
                    WireValue::WideInt(26 + 4 * shift),
                    WireValue::Average {
                        numerator: 13 + 2 * shift,
                        denominator: 2
                    },
                    WireValue::Count(4),
                    WireValue::Count(0)
                ]]
            );
            assert_eq!(outcome, Outcome::Rows { seq: cut });
        }
        for handle in [source_handle, ordered_handle, summary_handle] {
            reader.release_prepared(cx, handle).await.unwrap();
        }
        reader.close(cx).await.unwrap();

        scope.properties = Scope::only([]);
        let mut topology = Client::connect(cx, addr, token(&scope)).await.unwrap();
        topology.select(cx, "social").await.unwrap();
        for mode in [ExecuteMode::ReadStream, ExecuteMode::ReadOrdered] {
            let result = topology
                .execute(
                    cx,
                    mode,
                    "MATCH (a)-[r:KNOWS]->(b) RETURN r.age,a.age,b.age ORDER BY r",
                    vec![],
                )
                .await
                .unwrap();
            assert_eq!(result.rows, vec![vec![WireValue::Null; 3]; 5]);
            assert_eq!(result.outcome, Outcome::Rows { seq: 3 });
        }
        topology.close(cx).await.unwrap();
        owner.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
        super::ordered_stream::empty_scratch(&directory).await;
    });
}

#[test]
fn buffered_endpoint_fields_release_owners_after_node_row_and_cancel_stops() {
    run(async |cx| {
        let (addr, shutdown, mut task, directory) =
            start_buffered_configured(cx, "buffered-endpoint-lifetimes", true).await;
        let mut owner = Client::connect(cx, addr, token(&grant(Rights::ReadWrite)))
            .await
            .unwrap();
        owner.select(cx, "social").await.unwrap();
        seed_endpoint_edges(cx, &mut owner).await;
        let statement = "MATCH (a)-[r:KNOWS]->(b) RETURN r.age AS weight,\
            a.age AS from_age,b.age AS to_age,b.name AS hidden ORDER BY r";
        let mut scope = reader_grant();
        scope.limits.max_nodes = 8;
        let mut reader = Client::connect(cx, addr, token(&scope)).await.unwrap();
        reader.select(cx, "social").await.unwrap();
        for (mode, expected_prefix) in [(ExecuteMode::ReadStream, 4), (ExecuteMode::ReadOrdered, 0)]
        {
            let mut rows = Vec::new();
            let error = reader
                .execute_streaming(
                    cx,
                    mode,
                    statement,
                    vec![],
                    |_| Ok(()),
                    |row| {
                        rows.push(row);
                        Ok(())
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(server_code(error), ErrorCode::Budget, "{mode:?}");
            assert_eq!(rows.len(), expected_prefix, "{mode:?}");
            reader.ping(cx, 640).await.unwrap();
            super::ordered_stream::empty_scratch(&directory).await;
            let reused = reader
                .execute(
                    cx,
                    mode,
                    "MATCH (n:Person) WHERE n.age = 4 RETURN n.age AS age ORDER BY n LIMIT 1",
                    vec![],
                )
                .await
                .unwrap();
            assert_eq!(reused.rows, [vec![WireValue::Int(4)]]);
            assert_eq!(reused.outcome, Outcome::Rows { seq: 2 });
        }
        reader.close(cx).await.unwrap();

        scope.limits.max_nodes = 9;
        scope.limits.max_rows = 2;
        let mut reader = Client::connect(cx, addr, token(&scope)).await.unwrap();
        reader.select(cx, "social").await.unwrap();
        let args = |take| vec![("take".into(), WireValue::Count(take))];
        let handle = reader
            .prepare_read(cx, &format!("{statement} LIMIT $take"), args(5))
            .await
            .unwrap();
        for mode in [
            PreparedReadMode::SourceStream,
            PreparedReadMode::OrderedStream,
        ] {
            let mut callbacks = 0;
            let error = reader
                .execute_prepared_streaming(
                    cx,
                    mode,
                    handle,
                    args(5),
                    |_| Ok(()),
                    |row| {
                        callbacks += 1;
                        assert_eq!(row.len(), 4);
                        assert_eq!(row[3], WireValue::Null);
                        Err(ClientError::Protocol("cancel buffered endpoint fields"))
                    },
                )
                .await
                .unwrap_err();
            assert!(matches!(
                error,
                ClientError::Protocol("cancel buffered endpoint fields")
            ));
            assert_eq!(callbacks, 1);
            reader.ping(cx, 641).await.unwrap();
            super::ordered_stream::empty_scratch(&directory).await;

            let mut prefix = Vec::new();
            let error = reader
                .execute_prepared_streaming(
                    cx,
                    mode,
                    handle,
                    args(5),
                    |_| Ok(()),
                    |row| {
                        prefix.push(row);
                        Ok(())
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(server_code(error), ErrorCode::Budget);
            assert_eq!(prefix.len(), 2);
            reader.ping(cx, 642).await.unwrap();
            super::ordered_stream::empty_scratch(&directory).await;
            let mut reused = Vec::new();
            let outcome = reader
                .execute_prepared_streaming(
                    cx,
                    mode,
                    handle,
                    args(2),
                    |_| Ok(()),
                    |row| {
                        reused.push(row);
                        Ok(())
                    },
                )
                .await
                .unwrap();
            assert_eq!(reused, prefix);
            assert_eq!(outcome, Outcome::Rows { seq: 2 });
        }
        reader.release_prepared(cx, handle).await.unwrap();
        reader.close(cx).await.unwrap();
        owner.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
        super::ordered_stream::empty_scratch(&directory).await;
    });
}

#[test]
fn buffered_text_and_prepared_streams_preserve_masking_history_and_typed_edges() {
    run(async |cx| {
        let (addr, shutdown, mut task) = start_buffered(cx, "buffered-wire-history").await;
        let mut owner = Client::connect(cx, addr, token(&grant(Rights::ReadWrite)))
            .await
            .unwrap();
        owner.select(cx, "social").await.unwrap();
        seed_people(cx, &mut owner).await;
        owner
            .execute(
                cx,
                ExecuteMode::Write,
                "CREATE (a:Person {age:7,name:'left'}), (b:Person {age:8,name:'right'}), \
             (h:Company {age:999,name:'hidden'}), \
             (a)-[:KNOWS {age:3,name:'private-left'}]->(b), \
             (a)-[:KNOWS {age:4,name:'private-right'}]->(b), \
             (a)-[:WORKS_AT {age:999}]->(b), (a)-[:KNOWS {age:999}]->(h)",
                vec![],
            )
            .await
            .unwrap();
        let mut scope = reader_grant();
        scope.limits.max_nodes = 14;
        let mut reader = Client::connect(cx, addr, token(&scope)).await.unwrap();
        reader.select(cx, "social").await.unwrap();
        let query = "MATCH (n) RETURN n.age AS age, n.name AS hidden ORDER BY n";
        let visible = reader
            .execute(cx, ExecuteMode::ReadStream, query, vec![])
            .await
            .unwrap();
        assert_eq!(visible.columns, ["age", "hidden"]);
        assert_eq!(
            ages(&visible.rows),
            [0, 1, 2, 3, 4, 5, 6, 7, 7, 8, 8, 9, 10, 11]
        );
        assert_eq!(visible.outcome, Outcome::Rows { seq: 3 });
        let edges = reader
            .execute(
                cx,
                ExecuteMode::ReadStream,
                "MATCH (a)-[r:KNOWS]->(b) RETURN r.age AS weight, r.name AS hidden ORDER BY r",
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(edges.columns, ["weight", "hidden"]);
        assert_eq!(ages(&edges.rows), [3, 4]);
        assert_eq!(edges.outcome, Outcome::Rows { seq: 3 });

        let statement = "MATCH (n:Person) FOR SYSTEM_TIME AS OF SEQ $cut \
            WHERE n.age >= $minimum RETURN n.age AS age, n.name AS hidden ORDER BY n";
        let args = |cut, minimum| {
            vec![
                ("cut".into(), WireValue::Count(cut)),
                ("minimum".into(), WireValue::Int(minimum)),
            ]
        };
        let handle = reader
            .prepare_read(cx, statement, args(3, 9))
            .await
            .unwrap();
        owner
            .execute(
                cx,
                ExecuteMode::Write,
                "MATCH (n:Person) SET n.age = n.age + 100",
                vec![],
            )
            .await
            .unwrap();
        for (cut, minimum, expected) in [
            (3, 9, vec![9, 10, 11]),
            (4, 109, vec![109, 110, 111]),
            (3, 9, vec![9, 10, 11]),
        ] {
            let mut columns = Vec::new();
            let mut rows = Vec::new();
            let outcome = reader
                .execute_prepared_streaming(
                    cx,
                    PreparedReadMode::SourceStream,
                    handle,
                    args(cut, minimum),
                    |names| {
                        columns = names.to_vec();
                        Ok(())
                    },
                    |row| {
                        rows.push(row);
                        Ok(())
                    },
                )
                .await
                .unwrap();
            assert_eq!(columns, ["age", "hidden"]);
            assert_eq!(ages(&rows), expected);
            assert_eq!(outcome, Outcome::Rows { seq: cut });
        }
        reader.release_prepared(cx, handle).await.unwrap();
        reader.close(cx).await.unwrap();
        owner.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
    });
}

#[test]
fn buffered_any_and_finite_relation_streams_keep_scopes_and_prepared_history() {
    run(async |cx| {
        let (addr, shutdown, mut task) = start_buffered(cx, "buffered-wire-relations").await;
        let mut owner = Client::connect(cx, addr, token(&grant(Rights::ReadWrite)))
            .await
            .unwrap();
        owner.select(cx, "social").await.unwrap();
        owner
            .execute(
                cx,
                ExecuteMode::Write,
                "CREATE (a:Person {age:1}), (b:Person {age:2}), (h:Company {age:999}), \
             (a)-[:KNOWS {age:3,name:'hidden-3'}]->(b), \
             (a)-[:KNOWS {age:4,name:'hidden-4'}]->(b), \
             (a)-[:KNOWS {age:5,name:'hidden-5'}]->(a), \
             (b)-[:LIKES {age:7,name:'hidden-7'}]->(a), \
             (a)-[:WORKS_AT {age:999}]->(b), (a)-[:LIKES {age:999}]->(h)",
                vec![],
            )
            .await
            .unwrap();
        let mut scope = reader_grant();
        scope.relations = Scope::only([RelationId(1), RelationId(3)]);
        scope.limits.max_nodes = 7;
        let mut reader = Client::connect(cx, addr, token(&scope)).await.unwrap();
        reader.select(cx, "social").await.unwrap();
        let any = "MATCH (a)-[r]->(b) RETURN r.age AS weight,r.name AS hidden ORDER BY r";
        let rows = reader
            .execute(cx, ExecuteMode::ReadStream, any, vec![])
            .await
            .unwrap();
        assert_eq!(rows.columns, ["weight", "hidden"]);
        assert_eq!(ages(&rows.rows), [3, 4, 5, 7]);
        assert_eq!(rows.outcome, Outcome::Rows { seq: 2 });
        let finite = "MATCH (a)-[r:KNOWS|WORKS_AT]->(b) \
            FOR SYSTEM_TIME AS OF SEQ $cut RETURN r.age AS weight,r.name AS hidden ORDER BY r";
        let args = |cut| vec![("cut".into(), WireValue::Count(cut))];
        let prepared = reader.prepare_read(cx, finite, args(2)).await.unwrap();
        owner
            .execute(
                cx,
                ExecuteMode::Write,
                "MATCH (a)-[r:KNOWS]->(b) SET r.age = r.age + 10",
                vec![],
            )
            .await
            .unwrap();
        for (cut, expected) in [
            (2, vec![3, 4, 5]),
            (3, vec![13, 14, 15]),
            (2, vec![3, 4, 5]),
        ] {
            let mut rows = Vec::new();
            let outcome = reader
                .execute_prepared_streaming(
                    cx,
                    PreparedReadMode::SourceStream,
                    prepared,
                    args(cut),
                    |columns| {
                        assert_eq!(columns, ["weight", "hidden"]);
                        Ok(())
                    },
                    |row| {
                        rows.push(row);
                        Ok(())
                    },
                )
                .await
                .unwrap();
            assert_eq!(ages(&rows), expected);
            assert_eq!(outcome, Outcome::Rows { seq: cut });
        }
        reader.release_prepared(cx, prepared).await.unwrap();
        reader.close(cx).await.unwrap();

        scope.relations = Scope::only([RelationId(3)]);
        scope.limits.max_nodes = 0;
        let mut denied = Client::connect(cx, addr, token(&scope)).await.unwrap();
        denied.select(cx, "social").await.unwrap();
        assert!(
            denied
                .execute(
                    cx,
                    ExecuteMode::ReadStream,
                    "MATCH (a)-[r:KNOWS|WORKS_AT]->(b) RETURN r.age ORDER BY r",
                    vec![],
                )
                .await
                .unwrap()
                .rows
                .is_empty()
        );
        assert_eq!(
            server_code(
                denied
                    .execute(cx, ExecuteMode::ReadStream, any, vec![])
                    .await
                    .unwrap_err()
            ),
            ErrorCode::Budget
        );
        denied.ping(cx, 613).await.unwrap();
        denied.close(cx).await.unwrap();
        owner.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
    });
}

#[test]
fn buffered_credit_cancellation_budget_and_refusal_release_the_only_source_slot() {
    run(async |cx| {
        let (addr, shutdown, mut task) = start_buffered(cx, "buffered-wire-cancel").await;
        let mut owner = Client::connect(cx, addr, token(&grant(Rights::ReadWrite)))
            .await
            .unwrap();
        owner.select(cx, "social").await.unwrap();
        seed_people(cx, &mut owner).await;
        let statement = "MATCH (n:Person) RETURN n.age AS age ORDER BY n";
        let mut scope = reader_grant();
        scope.limits.max_nodes = 2;
        let mut reader = Client::connect(cx, addr, token(&scope)).await.unwrap();
        reader.select(cx, "social").await.unwrap();
        let mut delivered = 0;
        let error = reader
            .execute_streaming(
                cx,
                ExecuteMode::ReadStream,
                statement,
                vec![],
                |_| Ok(()),
                |_| {
                    delivered += 1;
                    Err(ClientError::Protocol("cancel buffered source"))
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ClientError::Protocol("cancel buffered source")
        ));
        assert_eq!(delivered, 1);
        reader.ping(cx, 610).await.unwrap();
        assert_eq!(
            reader
                .execute(
                    cx,
                    ExecuteMode::ReadStream,
                    "MATCH (n:Person) RETURN n.age AS age ORDER BY n LIMIT 1",
                    vec![],
                )
                .await
                .unwrap()
                .rows
                .len(),
            1
        );
        reader.close(cx).await.unwrap();

        scope.limits.max_nodes = 100;
        scope.limits.max_rows = 2;
        let mut reader = Client::connect(cx, addr, token(&scope)).await.unwrap();
        reader.select(cx, "social").await.unwrap();
        let mut prefix = Vec::new();
        let error = reader
            .execute_streaming(
                cx,
                ExecuteMode::ReadStream,
                statement,
                vec![],
                |_| Ok(()),
                |row| {
                    prefix.push(row);
                    Ok(())
                },
            )
            .await
            .unwrap_err();
        assert_eq!(server_code(error), ErrorCode::Budget);
        assert_eq!(prefix.len(), 2);
        reader.ping(cx, 611).await.unwrap();
        assert_eq!(
            reader
                .execute(
                    cx,
                    ExecuteMode::ReadStream,
                    "MATCH (n:Person) RETURN n.age AS age ORDER BY n LIMIT 1",
                    vec![],
                )
                .await
                .unwrap()
                .rows
                .len(),
            1
        );
        reader.close(cx).await.unwrap();

        scope.limits.max_nodes = 0;
        let mut reader = Client::connect(cx, addr, token(&scope)).await.unwrap();
        reader.select(cx, "social").await.unwrap();
        // A denied relation opens no candidate scan, and unsupported shape
        // admission wins before the signed zero-node candidate budget.
        assert!(
            reader
                .execute(
                    cx,
                    ExecuteMode::ReadStream,
                    "MATCH (a)-[r:WORKS_AT]->(b) RETURN r.age AS age ORDER BY r",
                    vec![],
                )
                .await
                .unwrap()
                .rows
                .is_empty()
        );
        for unsupported in [
            "MATCH (n:Person) RETURN count(*) AS n",
            // Without an explicit identity order the scalar-only result
            // needs a blocking order. The configured source does not sort.
            "MATCH (n:Person) RETURN n.age AS age LIMIT 1",
            // Selected endpoint fields do not admit full property maps or
            // hidden carried graph reads, even with no requested rows.
            "MATCH (a)-[r:KNOWS]->(b) RETURN r,properties(b) AS fields ORDER BY r LIMIT 0",
            "MATCH (a)-[r:KNOWS]->(b) WITH r,b AS item \
             RETURN r,properties([item][0]) AS fields ORDER BY r LIMIT 0",
        ] {
            assert_eq!(
                server_code(
                    reader
                        .execute(cx, ExecuteMode::ReadStream, unsupported, vec![])
                        .await
                        .unwrap_err()
                ),
                ErrorCode::Statement,
                "{unsupported}"
            );
        }
        assert_eq!(
            server_code(
                reader
                    .execute(cx, ExecuteMode::ReadStream, statement, vec![],)
                    .await
                    .unwrap_err()
            ),
            ErrorCode::Budget
        );
        reader.ping(cx, 612).await.unwrap();
        reader.close(cx).await.unwrap();

        let mut writer = Client::connect(cx, addr, token(&grant(Rights::Write)))
            .await
            .unwrap();
        writer.select(cx, "social").await.unwrap();
        assert_eq!(
            server_code(
                writer
                    .execute(
                        cx,
                        ExecuteMode::ReadStream,
                        "MATCH (n) RETURN count(*)",
                        vec![],
                    )
                    .await
                    .unwrap_err()
            ),
            ErrorCode::PermissionDenied
        );
        writer.close(cx).await.unwrap();
        owner.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
    });
}

#[test]
fn buffered_ordered_rows_groups_and_prepared_history_keep_scoped_exact_results() {
    run(async |cx| {
        let (addr, shutdown, mut task, directory) =
            start_buffered_configured(cx, "buffered-ordered-results", true).await;
        let mut owner = Client::connect(cx, addr, token(&grant(Rights::ReadWrite)))
            .await
            .unwrap();
        owner.select(cx, "social").await.unwrap();
        seed_people(cx, &mut owner).await;
        owner
            .execute(
                cx,
                ExecuteMode::Write,
                "CREATE (a:Person {age:7,name:'left'}), (b:Person {age:8,name:'right'}), \
                 (h:Company {age:999,name:'hidden'}), \
                 (a)-[:KNOWS {age:3,name:'hidden-3'}]->(b), \
                 (a)-[:KNOWS {age:4,name:'hidden-4'}]->(b), \
                 (a)-[:KNOWS {age:5,name:'hidden-5'}]->(a), \
                 (b)-[:LIKES {age:6,name:'hidden-6'}]->(a), \
                 (a)-[:WORKS_AT {age:999}]->(b), (a)-[:LIKES {age:999}]->(h)",
                vec![],
            )
            .await
            .unwrap();
        let mut scope = reader_grant();
        scope.relations = Scope::only([RelationId(1), RelationId(3)]);
        scope.limits.max_nodes = 14;
        scope.limits.max_rows = 4;
        let mut reader = Client::connect(cx, addr, token(&scope)).await.unwrap();
        reader.select(cx, "social").await.unwrap();

        // Four delivered rows cross the two-row credit window, while fourteen
        // visible inputs cross seven spill runs. Hidden labels cannot spend
        // the exact node allowance, and hidden names cannot order the page.
        let page = reader
            .execute(
                cx,
                ExecuteMode::ReadOrdered,
                "MATCH (n) RETURN n.age AS age,n.name AS hidden \
                 ORDER BY n.name DESC,age DESC SKIP 2 LIMIT 4",
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(page.columns, ["age", "hidden"]);
        assert_eq!(
            page.rows,
            [9, 8, 8, 7].map(|age| vec![WireValue::Int(age), WireValue::Null])
        );
        assert_eq!(page.outcome, Outcome::Rows { seq: 3 });
        let grouped = reader
            .execute(
                cx,
                ExecuteMode::ReadOrdered,
                "MATCH (n) RETURN n.age AS age,count(*) AS rows GROUP BY n.age \
                 ORDER BY rows DESC,age ASC SKIP 1 LIMIT 3",
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(grouped.columns, ["age", "rows"]);
        assert_eq!(
            grouped.rows,
            [
                vec![WireValue::Int(8), WireValue::Count(2)],
                vec![WireValue::Int(0), WireValue::Count(1)],
                vec![WireValue::Int(1), WireValue::Count(1)],
            ]
        );
        assert_eq!(grouped.outcome, Outcome::Rows { seq: 3 });
        let summary = reader
            .execute(
                cx,
                ExecuteMode::ReadOrdered,
                "MATCH (n) RETURN count(*) AS rows,sum(n.age) AS total, \
                 avg(n.age) AS average,count(n.name) AS hidden",
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(summary.columns, ["rows", "total", "average", "hidden"]);
        assert_eq!(
            summary.rows,
            [vec![
                WireValue::Count(14),
                WireValue::WideInt(81),
                WireValue::Average {
                    numerator: 81,
                    denominator: 14,
                },
                WireValue::Count(0),
            ]]
        );
        assert_eq!(summary.outcome, Outcome::Rows { seq: 3 });
        let collected = reader
            .execute(
                cx,
                ExecuteMode::ReadOrdered,
                "UNWIND [3,1,3,2] AS value RETURN count(*) AS rows, \
                 collect(value) AS items,collect(DISTINCT value) AS unique_items",
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(
            collected.rows,
            [vec![
                WireValue::Count(4),
                WireValue::List([3, 1, 3, 2].map(WireValue::Int).to_vec()),
                WireValue::List([3, 1, 2].map(WireValue::Int).to_vec()),
            ]]
        );
        for (pattern, expected) in [
            ("(a)-[r]->(b)", vec![6, 5, 4, 3]),
            ("(a)-[r:KNOWS|WORKS_AT]->(b)", vec![5, 4, 3]),
        ] {
            let edges = reader
                .execute(
                    cx,
                    ExecuteMode::ReadOrdered,
                    &format!(
                        "MATCH {pattern} RETURN r.age AS age,r.name AS hidden ORDER BY age DESC"
                    ),
                    vec![],
                )
                .await
                .unwrap();
            assert_eq!(
                edges.rows,
                expected
                    .into_iter()
                    .map(|age| vec![WireValue::Int(age), WireValue::Null])
                    .collect::<Vec<_>>()
            );
            assert_eq!(edges.outcome, Outcome::Rows { seq: 3 });
        }

        // Topology needs no property authority. The exact per-edge allowance
        // proves both the finite selector and capability mask precede charging.
        for (pattern, nodes, expected) in [
            ("(a)-[r]->(b)", 7, 4),
            ("(a)-[r:KNOWS|WORKS_AT]->(b)", 5, 3),
        ] {
            let mut topology_scope = scope.clone();
            topology_scope.properties = Scope::only([]);
            topology_scope.limits.max_nodes = nodes;
            topology_scope.limits.max_rows = 1;
            let mut topology = Client::connect(cx, addr, token(&topology_scope))
                .await
                .unwrap();
            topology.select(cx, "social").await.unwrap();
            let result = topology
                .execute(
                    cx,
                    ExecuteMode::ReadOrdered,
                    &format!("MATCH {pattern} RETURN count(*) AS rows"),
                    vec![],
                )
                .await
                .unwrap();
            assert_eq!(result.rows, [vec![WireValue::Count(expected)]]);
            assert_eq!(result.outcome, Outcome::Rows { seq: 3 });
            topology.close(cx).await.unwrap();
        }

        let historical = "MATCH (n:Person) FOR SYSTEM_TIME AS OF SEQ $cut \
            WHERE n.age >= $minimum RETURN n.age AS age,n.name AS hidden \
            ORDER BY age DESC LIMIT $take";
        let arguments = |cut, minimum| {
            vec![
                ("cut".into(), WireValue::Count(cut)),
                ("minimum".into(), WireValue::Int(minimum)),
                ("take".into(), WireValue::Count(4)),
            ]
        };
        let handle = reader
            .prepare_read(cx, historical, arguments(3, 7))
            .await
            .unwrap();
        let historical_summary = "MATCH (n:Person) FOR SYSTEM_TIME AS OF SEQ $cut \
            RETURN count(*) AS rows,sum(n.age) AS total,avg(n.age) AS average";
        let summary_handle = reader
            .prepare_read(
                cx,
                historical_summary,
                vec![("cut".into(), WireValue::Count(3))],
            )
            .await
            .unwrap();
        owner
            .execute(
                cx,
                ExecuteMode::Write,
                "MATCH (n:Person) SET n.age = n.age + 100",
                vec![],
            )
            .await
            .unwrap();
        for (cut, minimum, total, expected) in [
            (3, 7, 81, [11, 10, 9, 8]),
            (4, 107, 1481, [111, 110, 109, 108]),
            (3, 7, 81, [11, 10, 9, 8]),
        ] {
            let mut columns = Vec::new();
            let mut rows = Vec::new();
            let outcome = reader
                .execute_prepared_streaming(
                    cx,
                    PreparedReadMode::OrderedStream,
                    handle,
                    arguments(cut, minimum),
                    |names| {
                        columns = names.to_vec();
                        Ok(())
                    },
                    |row| {
                        rows.push(row);
                        Ok(())
                    },
                )
                .await
                .unwrap();
            assert_eq!(columns, ["age", "hidden"]);
            assert_eq!(
                rows,
                expected.map(|age| vec![WireValue::Int(age), WireValue::Null])
            );
            assert_eq!(outcome, Outcome::Rows { seq: cut });
            let mut columns = Vec::new();
            let mut rows = Vec::new();
            let outcome = reader
                .execute_prepared_streaming(
                    cx,
                    PreparedReadMode::OrderedStream,
                    summary_handle,
                    vec![("cut".into(), WireValue::Count(cut))],
                    |names| {
                        columns = names.to_vec();
                        Ok(())
                    },
                    |row| {
                        rows.push(row);
                        Ok(())
                    },
                )
                .await
                .unwrap();
            assert_eq!(columns, ["rows", "total", "average"]);
            assert_eq!(
                rows,
                [vec![
                    WireValue::Count(14),
                    WireValue::WideInt(total),
                    WireValue::Average {
                        numerator: total,
                        denominator: 14,
                    },
                ]]
            );
            assert_eq!(outcome, Outcome::Rows { seq: cut });
        }
        reader.release_prepared(cx, handle).await.unwrap();
        reader.release_prepared(cx, summary_handle).await.unwrap();
        reader.close(cx).await.unwrap();
        owner.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
        super::ordered_stream::empty_scratch(&directory).await;
    });
}

#[test]
fn buffered_ordered_credit_cancel_and_refusal_release_cold_and_scratch_owners() {
    run(async |cx| {
        let (addr, shutdown, mut task, directory) =
            start_buffered_configured(cx, "buffered-ordered-lifetimes", true).await;
        let mut owner = Client::connect(cx, addr, token(&grant(Rights::ReadWrite)))
            .await
            .unwrap();
        owner.select(cx, "social").await.unwrap();
        seed_people(cx, &mut owner).await;
        let mut scope = reader_grant();
        scope.limits.max_nodes = 12;
        scope.limits.max_rows = 2;
        let mut reader = Client::connect(cx, addr, token(&scope)).await.unwrap();
        reader.select(cx, "social").await.unwrap();
        let statement = "MATCH (n:Person) RETURN n.age AS age ORDER BY age DESC";
        let mut rows = Vec::new();
        let error = reader
            .execute_streaming(
                cx,
                ExecuteMode::ReadOrdered,
                statement,
                vec![],
                |_| Ok(()),
                |row| {
                    rows.push(row);
                    Ok(())
                },
            )
            .await
            .unwrap_err();
        assert_eq!(server_code(error), ErrorCode::Budget);
        assert_eq!(rows, [vec![WireValue::Int(11)], vec![WireValue::Int(10)]]);
        reader.ping(cx, 630).await.unwrap();
        super::ordered_stream::empty_scratch(&directory).await;
        assert_eq!(
            reader
                .execute(
                    cx,
                    ExecuteMode::ReadOrdered,
                    &format!("{statement} LIMIT 2"),
                    vec![],
                )
                .await
                .unwrap()
                .rows,
            rows
        );

        let mut callbacks = 0;
        let error = reader
            .execute_streaming(
                cx,
                ExecuteMode::ReadOrdered,
                statement,
                vec![],
                |_| Err(ClientError::Protocol("cancel cold ordered schema")),
                |_| {
                    callbacks += 1;
                    Ok(())
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ClientError::Protocol("cancel cold ordered schema")
        ));
        assert_eq!(callbacks, 0);
        reader.ping(cx, 631).await.unwrap();
        super::ordered_stream::empty_scratch(&directory).await;

        let prepared = format!("{statement} LIMIT $take");
        let handle = reader
            .prepare_read(cx, &prepared, vec![("take".into(), WireValue::Count(6))])
            .await
            .unwrap();
        let error = reader
            .execute_prepared_streaming(
                cx,
                PreparedReadMode::OrderedStream,
                handle,
                vec![("take".into(), WireValue::Count(6))],
                |_| Ok(()),
                |row| {
                    callbacks += 1;
                    assert_eq!(row, vec![WireValue::Int(11)]);
                    Err(ClientError::Protocol("cancel cold ordered row"))
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ClientError::Protocol("cancel cold ordered row")
        ));
        assert_eq!(callbacks, 1);
        reader.ping(cx, 632).await.unwrap();
        super::ordered_stream::empty_scratch(&directory).await;
        let mut rebound = Vec::new();
        assert_eq!(
            reader
                .execute_prepared_streaming(
                    cx,
                    PreparedReadMode::OrderedStream,
                    handle,
                    vec![("take".into(), WireValue::Count(2))],
                    |_| Ok(()),
                    |row| {
                        rebound.push(row);
                        Ok(())
                    },
                )
                .await
                .unwrap(),
            Outcome::Rows { seq: 2 }
        );
        assert_eq!(rebound, rows);
        reader.release_prepared(cx, handle).await.unwrap();

        // The ordinary resident path accepts these statements. Cold ordering
        // must preserve recursive native admission even with no final rows,
        // rather than silently switching to a resident execution owner.
        let carried =
            "MATCH (n:Person) WITH n AS item RETURN properties([item][0]) AS fields LIMIT 0";
        // The resident WITH retains twelve bindings and reads their properties.
        // Its input work still counts beneath LIMIT 0.
        let limited = reader.execute(cx, ExecuteMode::Read, carried, vec![]).await;
        assert_eq!(server_code(limited.unwrap_err()), ErrorCode::Budget);
        let mut resident_scope = scope.clone();
        resident_scope.limits.max_nodes = 24;
        let mut resident = Client::connect(cx, addr, token(&resident_scope))
            .await
            .unwrap();
        resident.select(cx, "social").await.unwrap();
        // Fixed-hop cold joins now use the native incidence source. Preserve
        // the former refusal scenario as a successful empty-page regression.
        let joined = "MATCH (a)-[r:KNOWS]->(b)-[s:KNOWS]->(c) RETURN a,r,b,s,c LIMIT 0";
        let joined_resident = reader
            .execute(cx, ExecuteMode::Read, joined, vec![])
            .await
            .unwrap();
        let joined_buffered = reader
            .execute(cx, ExecuteMode::ReadOrdered, joined, vec![])
            .await
            .unwrap();
        assert_eq!(joined_buffered, joined_resident);
        assert_eq!(joined_buffered.outcome, Outcome::Rows { seq: 2 });
        assert!(joined_buffered.rows.is_empty());
        super::ordered_stream::empty_scratch(&directory).await;

        for unsupported in [
            "MATCH (n:Person) RETURN n,properties(n) AS fields LIMIT 0",
            carried,
        ] {
            let allowed = if unsupported == carried {
                &mut resident
            } else {
                &mut reader
            };
            let answer = allowed
                .execute(cx, ExecuteMode::Read, unsupported, vec![])
                .await
                .unwrap();
            assert_eq!(answer.outcome, Outcome::Rows { seq: 2 }, "{unsupported}");
            assert!(answer.rows.is_empty(), "resident statement: {unsupported}");
            let mut schemas = 0;
            let mut delivered = 0;
            let error = reader
                .execute_streaming(
                    cx,
                    ExecuteMode::ReadOrdered,
                    unsupported,
                    vec![],
                    |_| {
                        schemas += 1;
                        Ok(())
                    },
                    |_| {
                        delivered += 1;
                        Ok(())
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(server_code(error), ErrorCode::Statement, "{unsupported}");
            assert_eq!((schemas, delivered), (0, 0), "{unsupported}");
            reader.ping(cx, 633).await.unwrap();
            super::ordered_stream::empty_scratch(&directory).await;
        }
        resident.close(cx).await.unwrap();
        assert_eq!(
            reader
                .execute(
                    cx,
                    ExecuteMode::ReadOrdered,
                    &format!("{statement} LIMIT 2"),
                    vec![],
                )
                .await
                .unwrap()
                .rows,
            rows
        );
        reader.close(cx).await.unwrap();
        owner.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
        super::ordered_stream::empty_scratch(&directory).await;
    });
}

#[test]
fn buffered_ordered_carried_properties_reauthorize_and_keep_missing_historical_fields() {
    run(async |cx| {
        let (addr, shutdown, mut task, directory) =
            start_buffered_configured(cx, "buffered-carried-properties", true).await;
        let mut owner = Client::connect(cx, addr, token(&grant(Rights::ReadWrite)))
            .await
            .unwrap();
        owner.select(cx, "social").await.unwrap();
        owner
            .execute(
                cx,
                ExecuteMode::Write,
                "CREATE (a:Person {age:10,name:'left'}), (b:Person {age:20,name:'right'}), \
                 (h:Company {age:999,name:'hidden'}), \
                 (a)-[:KNOWS {age:3,name:'private-3'}]->(b), \
                 (a)-[:KNOWS {age:4,name:'private-4'}]->(a), \
                 (b)-[:LIKES {age:6,name:'private-6'}]->(a), \
                 (a)-[:WORKS_AT {age:999}]->(b), (a)-[:KNOWS {age:999}]->(h)",
                vec![],
            )
            .await
            .unwrap();

        // Nesting the carried identity forces a reached stage lookup rather
        // than a selected field on the original vertex scan. Each visible
        // lookup spends a fresh node; denied keys spend none.
        let vertices = "MATCH (n:Person) WITH n AS item \
            RETURN [item][0].age AS age,[item][0].name AS hidden ORDER BY age DESC";
        for (nodes, properties, expected) in [
            (
                4,
                Scope::only([PropertyKeyId(2)]),
                Some(vec![
                    vec![WireValue::Int(20), WireValue::Null],
                    vec![WireValue::Int(10), WireValue::Null],
                ]),
            ),
            (3, Scope::only([PropertyKeyId(2)]), None),
            (2, Scope::only([]), Some(vec![vec![WireValue::Null; 2]; 2])),
        ] {
            let mut scope = reader_grant();
            scope.properties = properties;
            scope.limits.max_nodes = nodes;
            scope.limits.max_rows = 2;
            let mut reader = Client::connect(cx, addr, token(&scope)).await.unwrap();
            reader.select(cx, "social").await.unwrap();
            let result = reader
                .execute(cx, ExecuteMode::ReadOrdered, vertices, vec![])
                .await;
            match expected {
                Some(expected) => {
                    let result = result.unwrap();
                    assert_eq!(result.columns, ["age", "hidden"]);
                    assert_eq!(result.rows, expected);
                    assert_eq!(result.outcome, Outcome::Rows { seq: 2 });
                }
                None => assert_eq!(server_code(result.unwrap_err()), ErrorCode::Budget),
            }
            reader.ping(cx, 710).await.unwrap();
            reader.close(cx).await.unwrap();
        }

        let projection = "WITH r AS item,a AS left_node,b AS right_node \
            RETURN [item][0].age AS edge_age,[left_node][0].age AS source_age, \
            [right_node][0].age AS target_age,[item][0].name AS hidden \
            ORDER BY edge_age DESC NULLS LAST";
        let edges = format!("MATCH (a)-[r]->(b) {projection}");
        let expected_edges = |rows: [[Option<i64>; 3]; 3]| {
            rows.into_iter()
                .map(|row| {
                    let mut values: Vec<_> = row
                        .into_iter()
                        .map(|value| value.map_or(WireValue::Null, WireValue::Int))
                        .collect();
                    values.push(WireValue::Null);
                    values
                })
                .collect::<Vec<_>>()
        };
        let initial = expected_edges([
            [Some(6), Some(20), Some(10)],
            [Some(4), Some(10), Some(10)],
            [Some(3), Some(10), Some(20)],
        ]);
        let mut scope = reader_grant();
        scope.relations = Scope::only([RelationId(1), RelationId(3)]);
        scope.limits.max_rows = 3;
        // The root spends five endpoints, the three edge points spend five
        // more, and the two vertex points per row spend six. The self-loop
        // shares its endpoint only within each edge admission. Reached vertex
        // operands remain distinct reads even when both name that endpoint.
        for (nodes, properties, expected) in [
            (16, Scope::only([PropertyKeyId(2)]), Some(initial.clone())),
            (15, Scope::only([PropertyKeyId(2)]), None),
            (5, Scope::only([]), Some(vec![vec![WireValue::Null; 4]; 3])),
        ] {
            let mut selected = scope.clone();
            selected.limits.max_nodes = nodes;
            selected.properties = properties;
            let mut reader = Client::connect(cx, addr, token(&selected)).await.unwrap();
            reader.select(cx, "social").await.unwrap();
            let result = reader
                .execute(cx, ExecuteMode::ReadOrdered, &edges, vec![])
                .await;
            match expected {
                Some(expected) => {
                    let result = result.unwrap();
                    assert_eq!(
                        result.columns,
                        ["edge_age", "source_age", "target_age", "hidden"]
                    );
                    assert_eq!(result.rows, expected);
                    assert_eq!(result.outcome, Outcome::Rows { seq: 2 });
                }
                None => assert_eq!(server_code(result.unwrap_err()), ErrorCode::Budget),
            }
            reader.ping(cx, 711).await.unwrap();
            reader.close(cx).await.unwrap();
        }

        scope.limits.max_nodes = 16;
        let mut reader = Client::connect(cx, addr, token(&scope)).await.unwrap();
        reader.select(cx, "social").await.unwrap();
        let historical = format!("MATCH (a)-[r]->(b) FOR SYSTEM_TIME AS OF SEQ $cut {projection}");
        let arguments = |cut| vec![("cut".into(), WireValue::Count(cut))];
        let handle = reader
            .prepare_read(cx, &historical, arguments(2))
            .await
            .unwrap();
        for statement in [
            "MATCH (n:Person) SET n.age = n.age + 100",
            "MATCH (a)-[r:KNOWS]->(b) SET r.age = r.age + 10",
            "MATCH (a)-[r:KNOWS]->(b) WHERE r.age = 13 REMOVE r.age",
            "MATCH (n:Person) WHERE n.age = 110 REMOVE n.age",
        ] {
            owner
                .execute(cx, ExecuteMode::Write, statement, vec![])
                .await
                .unwrap();
        }
        // Missing fields belong to the winning vertex/edge version. Neither
        // source may revive an older value after REMOVE, and rebinding the
        // same prepared handle to the old cut must still reproduce that cut.
        for (cut, expected) in [
            (2, initial.clone()),
            (
                4,
                expected_edges([
                    [Some(14), Some(110), Some(110)],
                    [Some(13), Some(110), Some(120)],
                    [Some(6), Some(120), Some(110)],
                ]),
            ),
            (
                5,
                expected_edges([
                    [Some(14), Some(110), Some(110)],
                    [Some(6), Some(120), Some(110)],
                    [None, Some(110), Some(120)],
                ]),
            ),
            (
                6,
                expected_edges([
                    [Some(14), None, None],
                    [Some(6), Some(120), None],
                    [None, None, Some(120)],
                ]),
            ),
            (2, initial),
        ] {
            let mut columns = Vec::new();
            let mut rows = Vec::new();
            let outcome = reader
                .execute_prepared_streaming(
                    cx,
                    PreparedReadMode::OrderedStream,
                    handle,
                    arguments(cut),
                    |names| {
                        columns = names.to_vec();
                        Ok(())
                    },
                    |row| {
                        rows.push(row);
                        Ok(())
                    },
                )
                .await
                .unwrap();
            assert_eq!(columns, ["edge_age", "source_age", "target_age", "hidden"]);
            assert_eq!(rows, expected);
            assert_eq!(outcome, Outcome::Rows { seq: cut });
        }
        reader.release_prepared(cx, handle).await.unwrap();
        reader.close(cx).await.unwrap();
        owner.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
        super::ordered_stream::empty_scratch(&directory).await;
    });
}

#[test]
fn buffered_read_only_uses_one_publication_for_default_and_streaming_reads() {
    run(async |cx| {
        let (path, mut writer) = create_buffered_database(cx, "buffered-fixed-publication").await;
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        let commit = contexts.commit();
        let mut seed = fgdb::WriteBatch::new(RelationId(1));
        seed.create_vertex(
            VId(1),
            vec![LabelId(1)],
            vec![
                (
                    PropertyKeyId(1),
                    CanonicalScalar::ucs_basic_text("masked").unwrap(),
                ),
                (PropertyKeyId(2), CanonicalScalar::Int(7)),
            ],
        );
        assert_eq!(writer.write(&commit, seed).await.unwrap(), CommitSeq(2));
        let (addr, shutdown, mut task, directory) =
            start_buffered_at(cx, &path, true, buffered_config(), true, 2).await;

        // A separate writer can advance without changing the served checkpoint.
        let mut advance = fgdb::WriteBatch::new(RelationId(1));
        advance.set_vertex_property(VId(1), PropertyKeyId(2), Some(CanonicalScalar::Int(70)));
        assert_eq!(writer.write(&commit, advance).await.unwrap(), CommitSeq(3));
        let mut reader = Client::connect(cx, addr, token(&reader_grant()))
            .await
            .unwrap();
        assert_eq!(reader.select(cx, "social").await.unwrap().frontier, 2);
        let current = "MATCH (n:Person) RETURN n.age AS age, n.name AS hidden ORDER BY n";
        let result = reader
            .execute(cx, ExecuteMode::ReadStream, current, vec![])
            .await
            .unwrap();
        assert_eq!(result.outcome, Outcome::Rows { seq: 2 });
        assert_eq!(ages(&result.rows), [7]);

        let result = reader
            .execute(cx, ExecuteMode::Read, current, vec![])
            .await
            .unwrap();
        assert_eq!(result.outcome, Outcome::Rows { seq: 2 });
        assert_eq!(ages(&result.rows), [7]);

        let collected = "MATCH (n:Person) FOR SYSTEM_TIME AS OF SEQ $cut \
            RETURN n.age AS age, n.name AS hidden ORDER BY n";
        let args = || vec![("cut".into(), WireValue::Count(2))];
        let handle = reader.prepare_read(cx, collected, args()).await.unwrap();
        let result = reader.execute_prepared(cx, handle, args()).await.unwrap();
        assert_eq!(result.outcome, Outcome::Rows { seq: 2 });
        assert_eq!(ages(&result.rows), [7]);
        let empty = reader
            .execute_prepared(cx, handle, vec![("cut".into(), WireValue::Count(1))])
            .await
            .unwrap();
        assert_eq!(empty.outcome, Outcome::Rows { seq: 1 });
        assert!(empty.rows.is_empty());
        reader.release_prepared(cx, handle).await.unwrap();

        let historical = "MATCH (n:Person) FOR SYSTEM_TIME AS OF SEQ $cut \
            RETURN n.age AS age, n.name AS hidden ORDER BY age";
        let args = || vec![("cut".into(), WireValue::Count(2))];
        let handle = reader.prepare_read(cx, historical, args()).await.unwrap();
        let mut rows = Vec::new();
        let outcome = reader
            .execute_prepared_streaming(
                cx,
                PreparedReadMode::OrderedStream,
                handle,
                args(),
                |_| Ok(()),
                |row| {
                    rows.push(row);
                    Ok(())
                },
            )
            .await
            .unwrap();
        assert_eq!(outcome, Outcome::Rows { seq: 2 });
        assert_eq!(ages(&rows), [7]);
        reader.release_prepared(cx, handle).await.unwrap();
        reader.close(cx).await.unwrap();

        let mut owner = Client::connect(cx, addr, token(&grant(Rights::ReadWrite)))
            .await
            .unwrap();
        owner.select(cx, "social").await.unwrap();
        let assert_read_only = |error| {
            assert!(matches!(
                error,
                ClientError::Server { code: ErrorCode::Statement, message }
                    if message == "this database serves only buffered FGP reads"
            ));
        };
        assert_read_only(owner.begin_transaction(cx).await.unwrap_err());
        assert_read_only(owner.begin_read_transaction(cx).await.unwrap_err());
        assert_read_only(
            owner
                .execute(cx, ExecuteMode::Write, "CREATE (:Person)", vec![])
                .await
                .unwrap_err(),
        );
        assert_eq!(
            server_code(
                owner
                    .execute(
                        cx,
                        ExecuteMode::Read,
                        "MATCH (n:Person) RETURN count(*) AS total",
                        vec![],
                    )
                    .await
                    .unwrap_err()
            ),
            ErrorCode::Statement
        );
        owner.close(cx).await.unwrap();
        assert_eq!(writer.frontier().unwrap(), CommitSeq(3));
        shutdown.trigger();
        task.join(cx).await.unwrap();
        super::ordered_stream::empty_scratch(&directory).await;
    });
}

#[test]
fn buffered_default_reads_refuse_without_rows_and_release_after_cancel() {
    run(async |cx| {
        let (path, mut writer) = create_buffered_database(cx, "buffered-default-limits").await;
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        let mut seed = fgdb::WriteBatch::new(RelationId(1));
        for age in 0..4 {
            seed.create_vertex(
                VId(age as u128 + 1),
                vec![LabelId(1)],
                vec![
                    (
                        PropertyKeyId(1),
                        CanonicalScalar::ucs_basic_text("hidden").unwrap(),
                    ),
                    (PropertyKeyId(2), CanonicalScalar::Int(age)),
                ],
            );
        }
        assert_eq!(
            writer.write(&contexts.commit(), seed).await.unwrap(),
            CommitSeq(2)
        );
        let (addr, shutdown, mut task, _) =
            start_buffered_at(cx, &path, false, buffered_config(), true, 1).await;
        let statement = "MATCH (n:Person) RETURN n.age AS age, n.name AS hidden ORDER BY n";
        for (max_nodes, max_work, max_rows) in [
            (1_000_000, 100_000_000, 2),
            (0, 100_000_000, 100),
            (1_000_000, 1, 100),
        ] {
            let mut scope = reader_grant();
            scope.limits = QueryLimits {
                max_nodes,
                max_work,
                max_rows,
            };
            let mut reader = Client::connect(cx, addr, token(&scope)).await.unwrap();
            reader.select(cx, "social").await.unwrap();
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
                        Ok(())
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(server_code(error), ErrorCode::Budget);
            assert_eq!(delivered, 0);
            reader.ping(cx, 644).await.unwrap();
            if max_rows == 2 {
                let handle = reader.prepare_read(cx, statement, vec![]).await.unwrap();
                let error = reader
                    .execute_prepared(cx, handle, vec![])
                    .await
                    .unwrap_err();
                assert_eq!(server_code(error), ErrorCode::Budget);
                reader.release_prepared(cx, handle).await.unwrap();
            }
            reader.close(cx).await.unwrap();
        }

        let mut reader = Client::connect(cx, addr, token(&reader_grant()))
            .await
            .unwrap();
        reader.select(cx, "social").await.unwrap();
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
                    Err(ClientError::Protocol("cancel collected buffered rows"))
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ClientError::Protocol("cancel collected buffered rows")
        ));
        assert_eq!(delivered, 1);
        reader.ping(cx, 645).await.unwrap();
        let result = reader
            .execute(cx, ExecuteMode::Read, statement, vec![])
            .await
            .unwrap();
        assert_eq!(ages(&result.rows), [0, 1, 2, 3]);
        assert_eq!(result.outcome, Outcome::Rows { seq: 2 });
        reader.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
    });
}

#[test]
fn buffered_http_reads_pin_history_mask_rows_and_retire_idle_output() {
    run(async |cx| {
        use asupersync::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (path, mut writer) = create_buffered_database(cx, "buffered-http-default").await;
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        let mut seed = fgdb::WriteBatch::new(RelationId(1));
        for (id, label, age) in [(1, 1, 7), (2, 1, 8), (3, 2, 99)] {
            seed.create_vertex(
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
            writer.write(&contexts.commit(), seed).await.unwrap(),
            CommitSeq(2)
        );
        let mut server = Server::new(cx, ServerLimits::default()).unwrap();
        let mut config = DatabaseConfig::new("social", keys(), issuer_key());
        config.buffered_reads = Some(buffered_config());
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

        let mut advance = fgdb::WriteBatch::new(RelationId(1));
        advance.set_vertex_property(VId(1), PropertyKeyId(2), Some(CanonicalScalar::Int(70)));
        assert_eq!(
            writer.write(&contexts.commit(), advance).await.unwrap(),
            CommitSeq(3)
        );
        let bearer = token(&reader_grant());
        let body = r#"{"statement":"MATCH (n) RETURN n.age AS age, n.name AS hidden ORDER BY n"}"#;
        let expected = format!(
            r#"{{"v":1,"columns":["age","hidden"],"rows":[[{},{}],[{},{}]],"seq":2}}"#,
            fgdb_protocol::json::cell(&WireValue::Int(7)),
            fgdb_protocol::json::cell(&WireValue::Null),
            fgdb_protocol::json::cell(&WireValue::Int(8)),
            fgdb_protocol::json::cell(&WireValue::Null),
        );

        // Leave a completed connection idle. Its finished response must not
        // monopolize the sole cold slot or the retained result-copy charge.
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
            r#"{"statement":"MATCH (n) FOR SYSTEM_TIME AS OF SEQ $cut RETURN n.age AS age ORDER BY n","parameters":{"cut":{"$uint64":"1"}}}"#,
        ).await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(answer, r#"{"v":1,"columns":["age"],"rows":[],"seq":1}"#);

        let mut limited = reader_grant();
        limited.limits.max_rows = 1;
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
        assert!(!answer.contains("\"rows\""));
        let (status, answer) = http(
            addr,
            "POST",
            "/v1/databases/social/query",
            "127.0.0.1",
            Some(&bearer),
            r#"{"statement":"MATCH (n) RETURN count(*) AS total"}"#,
        )
        .await;
        assert_eq!(status, 400, "{answer}");
        let (status, answer) = http(
            addr,
            "POST",
            "/v1/databases/social/query",
            "127.0.0.1",
            Some(&token(&grant(Rights::Write))),
            r#"{"statement":"not a valid read statement"}"#,
        )
        .await;
        assert_eq!(status, 403, "{answer}");
        drop(idle);
        shutdown.trigger();
        task.join(cx).await.unwrap();
    });
}

#[test]
fn buffered_server_configuration_rejects_process_local_symbol_overlays() {
    run(async |cx| {
        let path = scratch("buffered-symbol-overlay");
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        drop(
            Database::create(&contexts.commit(), &path, keys())
                .await
                .unwrap(),
        );
        let mut server = Server::new(cx, ServerLimits::default()).unwrap();
        let mut config = DatabaseConfig::new("social", keys(), issuer_key());
        config.symbols = symbols();
        config.buffered_reads = Some(fgdb_server::BufferedReadConfig::new(64 * 1024 * 1024));
        assert!(matches!(
            server.open_database(cx, &path, config).await,
            Err(fgdb_server::ServerError::BufferedSymbols)
        ));
    });
}

#[test]
fn buffered_probes_optional_and_walks_keep_scoped_rows_and_prepared_history() {
    run(async |cx| {
        let (addr, shutdown, mut task, directory) =
            start_buffered_configured(cx, "buffered-probes-optional-walks", true).await;
        let mut owner = Client::connect(cx, addr, token(&grant(Rights::ReadWrite)))
            .await
            .unwrap();
        owner.select(cx, "social").await.unwrap();
        seed_endpoint_edges(cx, &mut owner).await;
        let scope = reader_grant();
        let mut reader = Client::connect(cx, addr, token(&scope)).await.unwrap();
        reader.select(cx, "social").await.unwrap();
        let mut oracle = Client::connect(cx, addr, token(&scope)).await.unwrap();
        oracle.select(cx, "social").await.unwrap();

        // Only the age-4 root reaches the age-9 endpoint. The root without
        // an age has no visible outgoing edge. Neither a denied relation
        // nor an edge incident to the Company vertex can witness a probe.
        for (statement, expected) in [
            (
                "MATCH (n:Person) WHERE EXISTS { MATCH (n)-[r:KNOWS]->(m) \
                 WHERE r.age <= 2 AND m.age = 9 AND m.name IS NULL } \
                 RETURN n.age AS age,n.name AS hidden ORDER BY n",
                vec![vec![WireValue::Int(4), WireValue::Null]],
            ),
            (
                "MATCH (n:Person) WHERE NOT EXISTS { MATCH (n)-[:KNOWS]->(m) } \
                 RETURN n.age AS age,n.name AS hidden ORDER BY n",
                vec![vec![WireValue::Null, WireValue::Null]],
            ),
            (
                "MATCH (n:Person) WHERE EXISTS { \
                 MATCH (n)-[r:KNOWS|WORKS_AT]->(m) WHERE r.age = 999 } \
                 RETURN n.age AS age,n.name AS hidden ORDER BY n",
                vec![],
            ),
        ] {
            let resident = oracle
                .execute(cx, ExecuteMode::Read, statement, vec![])
                .await
                .unwrap();
            assert_eq!(resident.rows, expected, "{statement}");
            for mode in [ExecuteMode::ReadStream, ExecuteMode::ReadOrdered] {
                let result = reader.execute(cx, mode, statement, vec![]).await.unwrap();
                assert_eq!(result.columns, ["age", "hidden"]);
                assert_eq!(result.rows, expected, "{mode:?}: {statement}");
                assert_eq!(result, resident, "{mode:?}: {statement}");
                assert_eq!(result.outcome, Outcome::Rows { seq: 2 });
                super::ordered_stream::empty_scratch(&directory).await;
            }
        }

        // Both parallel a->b roots find b->a; each remaining root gets one
        // null-extended row. The optional endpoint's stored name is masked.
        let optional = "MATCH (a)-[r:KNOWS]->(b) \
            OPTIONAL MATCH (b)-[s:KNOWS]->(c) WHERE s.age = 3 AND c.name IS NULL \
            RETURN r.age AS first,s.age AS second,c.age AS finish,c.name AS hidden \
            ORDER BY first";
        let optional_rows = vec![
            vec![
                WireValue::Int(1),
                WireValue::Int(3),
                WireValue::Int(4),
                WireValue::Null,
            ],
            vec![
                WireValue::Int(2),
                WireValue::Int(3),
                WireValue::Int(4),
                WireValue::Null,
            ],
            vec![
                WireValue::Int(3),
                WireValue::Null,
                WireValue::Null,
                WireValue::Null,
            ],
            vec![
                WireValue::Int(4),
                WireValue::Null,
                WireValue::Null,
                WireValue::Null,
            ],
            vec![
                WireValue::Int(5),
                WireValue::Null,
                WireValue::Null,
                WireValue::Null,
            ],
        ];
        let result = reader
            .execute(cx, ExecuteMode::ReadOrdered, optional, vec![])
            .await
            .unwrap();
        assert_eq!(result.columns, ["first", "second", "finish", "hidden"]);
        assert_eq!(result.rows, optional_rows);
        assert_eq!(result.outcome, Outcome::Rows { seq: 2 });
        assert_eq!(
            result,
            oracle
                .execute(cx, ExecuteMode::Read, optional, vec![])
                .await
                .unwrap()
        );
        super::ordered_stream::empty_scratch(&directory).await;

        // There are two one-hop a->b trails and two two-hop trails through
        // a's self-loop. Projecting equal values must retain all four rows.
        let historical = "MATCH p = TRAIL (a:Person)-[:KNOWS*1..2]->(b) \
            FOR SYSTEM_TIME AS OF SEQ $cut WHERE a.age = $start AND b.age = $finish \
            RETURN length(p) AS hops,a.age AS start,b.age AS finish,b.name AS hidden \
            ORDER BY hops,start,finish";
        let arguments = |cut, shift| {
            vec![
                ("cut".into(), WireValue::Count(cut)),
                ("start".into(), WireValue::Int(4 + shift)),
                ("finish".into(), WireValue::Int(9 + shift)),
            ]
        };
        let handle = reader
            .prepare_read(cx, historical, arguments(2, 0))
            .await
            .unwrap();
        let updated = owner
            .execute(
                cx,
                ExecuteMode::Write,
                "MATCH (n:Person) WHERE n.age IS NOT NULL SET n.age = n.age + 100",
                vec![],
            )
            .await
            .unwrap();
        assert!(matches!(
            updated.outcome,
            Outcome::WriteCommitted { seq: 3, .. }
        ));
        for (cut, shift) in [(2, 0), (3, 100), (2, 0)] {
            let expected = [1, 1, 2, 2]
                .map(|hops| {
                    vec![
                        WireValue::Int(hops),
                        WireValue::Int(4 + shift),
                        WireValue::Int(9 + shift),
                        WireValue::Null,
                    ]
                })
                .to_vec();
            let resident = oracle
                .execute(cx, ExecuteMode::Read, historical, arguments(cut, shift))
                .await
                .unwrap();
            assert_eq!(resident.rows, expected, "cut {cut}");
            let text_result = reader
                .execute(
                    cx,
                    ExecuteMode::ReadOrdered,
                    historical,
                    arguments(cut, shift),
                )
                .await
                .unwrap();
            assert_eq!(text_result, resident, "cut {cut}");
            let mut rows = Vec::new();
            let outcome = reader
                .execute_prepared_streaming(
                    cx,
                    PreparedReadMode::OrderedStream,
                    handle,
                    arguments(cut, shift),
                    |columns| {
                        assert_eq!(columns, ["hops", "start", "finish", "hidden"]);
                        Ok(())
                    },
                    |row| {
                        rows.push(row);
                        Ok(())
                    },
                )
                .await
                .unwrap();
            assert_eq!(rows, expected, "prepared cut {cut}");
            assert_eq!(outcome, Outcome::Rows { seq: cut });
            super::ordered_stream::empty_scratch(&directory).await;
        }
        reader.release_prepared(cx, handle).await.unwrap();

        // Walks inside probes remain outside selected-field admission.
        // LIMIT 0 cannot bypass that proof or emit a schema before refusal.
        let unsupported = "MATCH (n:Person) WHERE EXISTS { \
            MATCH (n)-[:KNOWS*1..2]->(m) } RETURN n.age ORDER BY n LIMIT 0";
        let mut schemas = 0;
        let mut delivered = 0;
        let error = reader
            .execute_streaming(
                cx,
                ExecuteMode::ReadOrdered,
                unsupported,
                vec![],
                |_| {
                    schemas += 1;
                    Ok(())
                },
                |_| {
                    delivered += 1;
                    Ok(())
                },
            )
            .await
            .unwrap_err();
        assert_eq!(server_code(error), ErrorCode::Statement);
        assert_eq!((schemas, delivered), (0, 0));
        reader.ping(cx, 816).await.unwrap();
        assert_eq!(
            reader
                .execute(cx, ExecuteMode::ReadOrdered, historical, arguments(2, 0))
                .await
                .unwrap()
                .rows
                .len(),
            4,
            "refusal must return the only cold-source slot"
        );
        reader.close(cx).await.unwrap();
        oracle.close(cx).await.unwrap();
        owner.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
        super::ordered_stream::empty_scratch(&directory).await;
    });
}

#[test]
fn buffered_fixed_hop_joins_keep_scoped_rows_aggregates_and_prepared_history() {
    run(async |cx| {
        let (addr, shutdown, mut task, directory) =
            start_buffered_configured(cx, "buffered-fixed-hop-joins", true).await;
        let mut owner = Client::connect(cx, addr, token(&grant(Rights::ReadWrite)))
            .await
            .unwrap();
        owner.select(cx, "social").await.unwrap();
        seed_endpoint_edges(cx, &mut owner).await;
        let scope = reader_grant();
        let mut reader = Client::connect(cx, addr, token(&scope)).await.unwrap();
        reader.select(cx, "social").await.unwrap();
        let mut oracle = Client::connect(cx, addr, token(&scope)).await.unwrap();
        oracle.select(cx, "social").await.unwrap();

        for pattern in [
            "(a)-[r:KNOWS]->(b)-[s:KNOWS]->(c)",
            "(a)<-[r:KNOWS]-(b)<-[s:KNOWS]-(c)",
            "(a)-[r:KNOWS]-(b)-[s:KNOWS]-(c)",
            "(a)-[r:KNOWS|WORKS_AT]->(b)-[s]->(c)",
        ] {
            let statement = format!(
                "MATCH {pattern} RETURN r,a,s,r.age AS first,s.age AS second,\
                 a.age AS start,b.age AS middle,c.age AS finish,c.name AS hidden ORDER BY r,a,s"
            );
            let resident = oracle
                .execute(cx, ExecuteMode::Read, &statement, vec![])
                .await
                .unwrap();
            assert!(!resident.rows.is_empty(), "{pattern}");
            assert!(
                resident
                    .rows
                    .iter()
                    .all(|row| row.last() == Some(&WireValue::Null)),
                "masked metadata cannot cross either hop"
            );
            for mode in [ExecuteMode::ReadStream, ExecuteMode::ReadOrdered] {
                let result = reader.execute(cx, mode, &statement, vec![]).await.unwrap();
                assert_eq!(result, resident, "{mode:?}: {pattern}");
                assert_eq!(result.outcome, Outcome::Rows { seq: 2 });
                super::ordered_stream::empty_scratch(&directory).await;
            }
        }

        // Nine distinct-edge two-hop occurrences: the two parallel a->b
        // edges remain distinct, and the self-loop cannot reuse itself.
        let summary = "MATCH (a)-[r:KNOWS]->(b)-[s:KNOWS]->(c) \
            RETURN count(*) AS paths,sum(s.age) AS weights,count(c.name) AS hidden";
        let aggregate = reader
            .execute(cx, ExecuteMode::ReadOrdered, summary, vec![])
            .await
            .unwrap();
        assert_eq!(
            aggregate.rows,
            [vec![
                WireValue::Count(9),
                WireValue::WideInt(26),
                WireValue::Count(0),
            ]]
        );
        assert_eq!(
            aggregate,
            oracle
                .execute(cx, ExecuteMode::Read, summary, vec![])
                .await
                .unwrap()
        );

        let historical = "MATCH (a)-[r:KNOWS]->(b)-[s:KNOWS]->(c) \
            FOR SYSTEM_TIME AS OF SEQ $cut WHERE r.age = $first \
            RETURN r,a,s,r.age AS first,s.age AS second,a.age AS start,\
            c.age AS finish,c.name AS hidden ORDER BY r,a,s LIMIT $take";
        let arguments = |cut| {
            vec![
                ("cut".into(), WireValue::Count(cut)),
                ("first".into(), WireValue::Int(1)),
                ("take".into(), WireValue::Count(1)),
            ]
        };
        let handle = reader
            .prepare_read(cx, historical, arguments(2))
            .await
            .unwrap();
        owner
            .execute(
                cx,
                ExecuteMode::Write,
                "MATCH (n:Person) WHERE n.age IS NOT NULL SET n.age = n.age + 100",
                vec![],
            )
            .await
            .unwrap();
        for (cut, shift) in [(2, 0), (3, 100), (2, 0)] {
            let expected = oracle
                .execute(cx, ExecuteMode::Read, historical, arguments(cut))
                .await
                .unwrap();
            assert_eq!(expected.rows.len(), 1);
            assert_eq!(
                &expected.rows[0][3..],
                &[
                    WireValue::Int(1),
                    WireValue::Int(3),
                    WireValue::Int(4 + shift),
                    WireValue::Int(4 + shift),
                    WireValue::Null,
                ]
            );
            for mode in [
                PreparedReadMode::SourceStream,
                PreparedReadMode::OrderedStream,
            ] {
                let mut rows = Vec::new();
                let outcome = reader
                    .execute_prepared_streaming(
                        cx,
                        mode,
                        handle,
                        arguments(cut),
                        |columns| {
                            assert_eq!(columns, expected.columns);
                            Ok(())
                        },
                        |row| {
                            rows.push(row);
                            Ok(())
                        },
                    )
                    .await
                    .unwrap();
                assert_eq!(rows, expected.rows, "{mode:?}, cut {cut}");
                assert_eq!(outcome, Outcome::Rows { seq: cut });
                super::ordered_stream::empty_scratch(&directory).await;
            }
        }
        reader.release_prepared(cx, handle).await.unwrap();

        // Two endpoints admit the root edge, but cannot admit its child.
        // A failed nested read must return the only cold-source slot.
        let mut limited_scope = scope;
        limited_scope.limits.max_nodes = 2;
        let mut limited = Client::connect(cx, addr, token(&limited_scope))
            .await
            .unwrap();
        limited.select(cx, "social").await.unwrap();
        let statement = "MATCH (a)-[r:KNOWS]->(b)-[s:KNOWS]->(c) \
            RETURN r,a,s ORDER BY r,a,s LIMIT 1";
        for mode in [ExecuteMode::ReadStream, ExecuteMode::ReadOrdered] {
            let mut delivered = 0;
            let error = limited
                .execute_streaming(
                    cx,
                    mode,
                    statement,
                    vec![],
                    |_| Ok(()),
                    |_| {
                        delivered += 1;
                        Ok(())
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(server_code(error), ErrorCode::Budget);
            assert_eq!(delivered, 0);
            limited.ping(cx, 815).await.unwrap();
            super::ordered_stream::empty_scratch(&directory).await;
            assert_eq!(
                reader
                    .execute(cx, mode, statement, vec![])
                    .await
                    .unwrap()
                    .rows
                    .len(),
                1
            );
        }
        limited.close(cx).await.unwrap();
        reader.close(cx).await.unwrap();
        oracle.close(cx).await.unwrap();
        owner.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
        super::ordered_stream::empty_scratch(&directory).await;
    });
}
