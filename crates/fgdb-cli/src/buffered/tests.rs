use super::*;

#[path = "tests/computed.rs"]
mod computed;
#[path = "tests/computed_edge.rs"]
mod computed_edge;
#[path = "tests/computed_join.rs"]
mod computed_join;
use asupersync::lab::run_async_under_lab;
use fgdb::{Database, DatabaseKeys, EmbeddedReadView, MemVfs, WriteBatch};
use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId};
use fgdb_gql::algebra::GraphValue;
use fgdb_strata::tiered::memory::MemoryCharge;
use fgdb_types::{
    CanonicalScalar, CommitCx, DatabaseSecurityNamespaceId, EId, PurposeContexts, VId,
};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

fn okay<T>(result: Result<T, Failure>) -> T {
    result.unwrap_or_else(|error| panic!("{}: {}", error.class, error.message))
}

fn keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0x81; 32],
        DatabaseSecurityNamespaceId([0x82; 32]),
        [0x83; 32],
    )
}

#[test]
fn buffered_root_admission_scales_with_the_requested_pool() {
    let policy = options(&["MATCH (n) RETURN n"]).budget.policy();
    for (memory, expected_root) in [
        (Some(8 * 1024 * 1024), 128 * 1024),
        (None, 1024 * 1024),
        (Some(DEFAULT_MEMORY), 1024 * 1024),
        (Some(DEFAULT_MEMORY + 1), DEFAULT_MEMORY as usize / 2),
        (Some(256 * 1024 * 1024 - 1), 128 * 1024 * 1024 - 1),
        (Some(256 * 1024 * 1024), 128 * 1024 * 1024),
    ] {
        let buffered = BufferedOptions {
            memory,
            ..Default::default()
        };
        let (pool, limits) = okay(buffered.admission(policy));
        assert_eq!(limits.max_root_bytes, expected_root);
        assert!(limits.metadata_bytes().unwrap() < pool.limit());
        assert_eq!(limits.max_source_bytes, DEFAULT_SOURCE as usize);
    }
}

fn options(extra: &[&str]) -> Options {
    let mut args = [
        "--db",
        "unused",
        "--key-file",
        "unused",
        "--label",
        "L=1",
        "--relation",
        "R=1",
        "--property",
        "p=1",
        "--property",
        "missing=2",
        "--property",
        "rank=3",
        "--buffered",
        "--buffer-memory-bytes",
        "8388608",
    ]
    .map(str::to_owned)
    .to_vec();
    args.extend(extra.iter().map(|value| (*value).to_owned()));
    okay(crate::parse(&args, "query"))
}

async fn fixture(cx: &CommitCx) -> (MemVfs, EmbeddedReadView) {
    let vfs = MemVfs::new().unwrap();
    let mut db = Database::create_with_vfs(cx, vfs.clone(), vfs.database_dir(), keys())
        .await
        .unwrap();
    let mut batch = WriteBatch::new(RelationId(1));
    for vid in 1..=3 {
        batch.create_vertex(
            VId(vid),
            vec![LabelId(1)],
            vec![
                (PropertyKeyId(1), CanonicalScalar::Int(vid as i64)),
                (PropertyKeyId(3), CanonicalScalar::Int(vid as i64)),
            ],
        );
    }
    for (eid, source, target, value) in [(1, 1, 2, 7), (2, 1, 2, 8), (3, 2, 2, 9)] {
        batch.add_edge(
            EId(eid),
            VId(source),
            VId(target),
            vec![(PropertyKeyId(1), CanonicalScalar::Int(value))],
        );
    }
    assert_eq!(db.write(cx, batch).await.unwrap(), CommitSeq(1));
    let mut change = WriteBatch::new(RelationId(1));
    change.set_vertex_property(VId(1), PropertyKeyId(1), Some(CanonicalScalar::Int(11)));
    change.set_edge_property(EId(1), PropertyKeyId(1), Some(CanonicalScalar::Int(17)));
    assert_eq!(db.write(cx, change).await.unwrap(), CommitSeq(2));
    (vfs, db.read_session().unwrap())
}

fn rows(bytes: &[u8]) -> Vec<&str> {
    std::str::from_utf8(bytes)
        .unwrap()
        .lines()
        .filter(|line| line.contains(r#""event":"row""#))
        .collect()
}

#[test]
fn buffered_vertex_edge_and_temporal_cli_delivery_matches_native_rows() {
    let ((), report) = run_async_under_lab(0x636c_7501, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let (vfs, resident) = fixture(&commit).await;
        for (text, seq, count) in [
            ("MATCH (n:L) RETURN n,n.p,n.missing,n.p AS again", 2, 3),
            (
                "MATCH (n:L) WHERE n.p > 2 RETURN DISTINCT n,n.p SKIP 1 LIMIT 1",
                2,
                1,
            ),
            ("MATCH (n) FOR SYSTEM_TIME AS OF SEQ 1 RETURN n,n.p", 1, 3),
            ("MATCH (n) FOR SYSTEM_TIME AS OF SEQ 0 RETURN n,n.p", 0, 0),
            ("MATCH (a)-[r:R]->(b) RETURN r,a,b,r.p,a.p", 2, 3),
            ("MATCH (a)<-[r:R]-(b) RETURN r,a,b,r.p", 2, 3),
            ("MATCH p=(a)-[r:R]-(b) RETURN r,a,b,p,r.p", 2, 5),
            (
                "MATCH (a)-[r:R]->(b) FOR SYSTEM_TIME AS OF SEQ 1 RETURN r,a,b,r.p",
                1,
                3,
            ),
            (
                "MATCH (a) WHERE EXISTS { MATCH (a)-[:R]->(b) } RETURN a,a.p",
                2,
                2,
            ),
            (
                "MATCH (a)-[r:R]->(b) WHERE EXISTS { MATCH (b) WHERE b.p>=2 } RETURN r",
                2,
                3,
            ),
            (
                "MATCH (a) WHERE NOT EXISTS { MATCH (a)-[:R]->(b) } RETURN a,a.p",
                2,
                1,
            ),
            (
                "MATCH (a)-[r:R]->(b)-[s:R]->(c) FOR SYSTEM_TIME AS OF SEQ 1 RETURN r,a,s,r.p",
                1,
                2,
            ),
        ] {
            let mut options = options(&[text]);
            let prepared = okay(prepare(&options));
            if matches!(
                &prepared.source,
                StreamSource::VertexProbe(_) | StreamSource::EdgeJoin(_)
            ) {
                options.buffered.memory = Some(32 * 1024 * 1024);
            }
            let (pool, limits) = okay(options.buffered.admission(options.budget.policy()));
            let mut view = Database::open_buffered_read_view_with_vfs(
                &commit,
                vfs.clone(),
                vfs.database_dir(),
                keys(),
                pool.clone(),
                limits,
            )
            .await
            .unwrap();
            let eager = resident
                .query(
                    &cx,
                    text,
                    &options.params,
                    &options,
                    options.budget.policy(),
                )
                .unwrap();
            let mut expected = Vec::new();
            okay(crate::render(eager, seq, "rows", true, &mut expected));
            let mut output = Vec::new();
            okay(run(&mut view, &cx, &options, &prepared, true, &mut output).await);
            assert_eq!(rows(&output), rows(&expected), "{text}");
            assert_eq!(rows(&output).len(), count, "{text}");
            let output = std::str::from_utf8(&output).unwrap();
            assert!(output.starts_with(&format!(
                r#"{{"v":1,"event":"columns","stream":true,"seq":{seq},"#
            )));
            assert!(output.ends_with(&format!(
                "{}\n",
                stream::summary_line(seq, count as u64, true)
            )));
            drop(view);
            assert_eq!(pool.used(), 0);
        }
        let mut options = options(&["MATCH (n) WHERE n.p > $floor RETURN n,n.p"]);
        options.params = fgdb_gql::GqlParameters::new()
            .with_int64("floor", 10)
            .unwrap();
        let prepared = okay(prepare(&options));
        let (pool, limits) = okay(options.buffered.admission(options.budget.policy()));
        let mut view = Database::open_buffered_read_view_with_vfs(
            &commit,
            vfs.clone(),
            vfs.database_dir(),
            keys(),
            pool.clone(),
            limits,
        )
        .await
        .unwrap();
        let mut output = Vec::new();
        okay(run(&mut view, &cx, &options, &prepared, false, &mut output).await);
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("vertex 1\t11"));
        drop(view);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn unsupported_definitions_and_open_budgets_refuse_before_delivery_while_late_errors_do_not_complete()
 {
    let ((), report) = run_async_under_lab(0x636c_7502, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        for text in [
            "MATCH (n) RETURN n.p LIMIT 0",
            "MATCH (n) RETURN n ORDER BY n DESC LIMIT 0",
            "MATCH (a)-[r:R]->(b) RETURN r ORDER BY r DESC LIMIT 0",
            "MATCH (n) WHERE NOT EXISTS { MATCH (m) } RETURN n LIMIT 0",
            "MATCH (a)-[r:R]->(b)-[:R]->(c) RETURN r,a,c LIMIT 0",
            "MATCH (n) RETURN count(*) LIMIT 0",
        ] {
            let options = options(&[text]);
            assert!(prepare(&options).is_err(), "{text}");
        }
        let (vfs, _resident) = fixture(&commit).await;
        for mode in 0..3 {
            let mut options = options(&["MATCH (n) RETURN n"]);
            match mode {
                0 => options.buffered.memory = Some(0),
                1 => options.buffered.source = Some(0),
                _ => options.budget.work = Some(0),
            }
            let (pool, limits) = okay(options.buffered.admission(options.budget.policy()));
            let opened = Database::open_buffered_read_view_with_vfs(
                &commit,
                vfs.clone(),
                vfs.database_dir(),
                keys(),
                pool.clone(),
                limits,
            )
            .await;
            let error = match opened {
                Err(error) => open_failure(error),
                Ok(_) => panic!("mode {mode} should refuse"),
            };
            assert_eq!(error.class, "open");
            assert_eq!(pool.used(), 0);
        }
        for (text, row_limit) in [
            ("MATCH (n) RETURN n,n.p", Some(1)),
            (
                "MATCH (a) WHERE EXISTS { MATCH (a)-[:R]->(b) } RETURN a",
                Some(1),
            ),
            ("MATCH (a)-[r:R]->(b)-[s:R]->(c) RETURN r,a,s", Some(1)),
            ("MATCH (n) WHERE 10/(n.p-2)>0 RETURN n,n.p", None),
        ] {
            let mut options = options(&[text]);
            let prepared = okay(prepare(&options));
            if matches!(
                &prepared.source,
                StreamSource::VertexProbe(_) | StreamSource::EdgeJoin(_)
            ) {
                options.buffered.memory = Some(32 * 1024 * 1024);
            }
            options.budget.rows = row_limit;
            let (pool, limits) = okay(options.buffered.admission(options.budget.policy()));
            let mut view = Database::open_buffered_read_view_with_vfs(
                &commit,
                vfs.clone(),
                vfs.database_dir(),
                keys(),
                pool.clone(),
                limits,
            )
            .await
            .unwrap();
            let mut output = Vec::new();
            let error = run(&mut view, &cx, &options, &prepared, true, &mut output)
                .await
                .expect_err("late refusal");
            assert_eq!(error.class, "query");
            assert!(
                error
                    .message
                    .starts_with("stream incomplete after 1 fully flushed row(s)")
            );
            assert_eq!(rows(&output).len(), 1);
            assert!(
                !std::str::from_utf8(&output)
                    .unwrap()
                    .contains(r#""event":"result""#)
            );
            drop(view);
            assert_eq!(pool.used(), 0);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn buffered_flags_are_query_only_unique_and_do_not_change_ordinary_streaming() {
    let base = ["--db", "unused", "--key-file", "unused"];
    for (command, extra) in [
        (
            "query",
            vec!["--buffered", "--buffered", "MATCH (n) RETURN n"],
        ),
        (
            "query",
            vec!["--buffer-memory-bytes", "1", "MATCH (n) RETURN n"],
        ),
        (
            "query",
            vec!["--buffer-source-bytes", "1", "MATCH (n) RETURN n"],
        ),
        (
            "query",
            vec!["--buffered", "--stream", "MATCH (n) RETURN n"],
        ),
        (
            "query",
            vec!["--buffered", "--certify-to", "unused", "MATCH (n) RETURN n"],
        ),
        // `--buffered` with a standalone CALL fnx is buffered analytics
        // (a78471f6); spilling is still not part of that profile.
        (
            "query",
            vec![
                "--buffered",
                "--spill-dir",
                "unused",
                "CALL fnx.pagerank() YIELD vertex,score",
            ],
        ),
        ("write", vec!["--buffered", "CREATE (n)"]),
        ("create", vec!["--buffered"]),
        (
            "query",
            vec![
                "--buffered",
                "--buffer-memory-bytes",
                "1",
                "--buffer-memory-bytes",
                "2",
                "MATCH (n) RETURN n",
            ],
        ),
    ] {
        let args = base
            .into_iter()
            .chain(extra)
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert!(crate::parse(&args, command).is_err());
    }
    for flags in [
        vec!["--buffer-history-bytes", "32"],
        vec!["--buffered", "--buffer-history-bytes", "1"],
        vec!["--buffered", "--buffer-history-bytes", "31"],
        vec![
            "--buffered",
            "--buffer-history-bytes",
            "0",
            "--buffer-history-bytes",
            "32",
        ],
    ] {
        let args = base
            .into_iter()
            .chain(flags)
            .chain(["MATCH (n) RETURN n"])
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert!(crate::parse(&args, "query").is_err());
    }
    let default_args = base
        .into_iter()
        .chain(["--buffered", "MATCH (n) RETURN n"])
        .map(str::to_owned)
        .collect::<Vec<_>>();
    assert_eq!(
        okay(crate::parse(&default_args, "query"))
            .buffered
            .history_counts(),
        BufferedHistoryCounts::Automatic
    );
    for (value, bytes) in [("0", 0usize), ("32", 32), ("97", 97)] {
        let args = base
            .into_iter()
            .chain([
                "--buffered",
                "--buffer-history-bytes",
                value,
                "MATCH (n) RETURN n",
            ])
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert_eq!(
            okay(crate::parse(&args, "query")).buffered.history_counts(),
            BufferedHistoryCounts::from(bytes)
        );
    }
    for flag in BufferedOptions::FLAGS {
        for value in ["", "-1", "+1", "1.5", " 1", "18446744073709551616"] {
            let args = base
                .into_iter()
                .chain(["--buffered", flag, value, "MATCH (n) RETURN n"])
                .map(str::to_owned)
                .collect::<Vec<_>>();
            assert!(crate::parse(&args, "query").is_err());
        }
    }
    let args = base
        .into_iter()
        .chain(["--stream", "MATCH (n) RETURN n"])
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let options = okay(crate::parse(&args, "query"));
    assert!(options.stream);
    assert!(!options.buffered.enabled());
    for flags in [
        ["--buffered", "--spill-dir", "unused"],
        ["--spill-dir", "unused", "--buffered"],
    ] {
        let args = base
            .into_iter()
            .chain(flags)
            .chain(["MATCH (n) RETURN n ORDER BY n DESC LIMIT 0"])
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let options = okay(crate::parse(&args, "query"));
        assert!(options.buffered.enabled());
        assert!(options.spill.enabled());
        assert!(matches!(
            okay(prepare_query(&options)),
            PreparedQuery::Spilling(_)
        ));
    }
}

fn spill_parent() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "fgdb-cli-buffered-spill-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&path).unwrap();
    path
}

fn spill_options(parent: &Path, text: &str) -> Options {
    options(&[
        "--spill-dir",
        parent.to_str().unwrap(),
        "--spill-memory-bytes",
        "524288",
        text,
    ])
}

fn no_scratch(parent: &Path) {
    assert_eq!(std::fs::read_dir(parent).unwrap().count(), 0);
}

#[test]
fn map_fields_keep_buffered_and_spilled_reads_equal_to_literal_patterns() {
    let ((), report) = run_async_under_lab(0x636c_7531, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let (vfs, resident) = fixture(&commit).await;
        let directory = spill_parent();
        for (text, literal, key, seq, count, streaming) in [
            (
                "MATCH (n:L {p:$payload.key.value}) RETURN n.p AS p",
                "MATCH (n:L {p:11}) RETURN n.p AS p",
                11,
                2,
                1,
                false,
            ),
            (
                "MATCH (n:L {p:$payload.key.value}) FOR SYSTEM_TIME AS OF SEQ 1 RETURN n.p AS p",
                "MATCH (n:L {p:1}) FOR SYSTEM_TIME AS OF SEQ 1 RETURN n.p AS p",
                1,
                1,
                1,
                false,
            ),
            (
                "MATCH (a)-[r:R {p:$payload.key.value}]->(b) RETURN r.p AS p",
                "MATCH (a)-[r:R {p:17}]->(b) RETURN r.p AS p",
                17,
                2,
                1,
                false,
            ),
            (
                "MATCH (n:L {p:$payload.absent}) RETURN n.p AS p",
                "MATCH (n:L {p:null}) RETURN n.p AS p",
                11,
                2,
                0,
                false,
            ),
            // Plain buffered streams require the leading identity (README
            // query --buffered). Retain every original property-only spill
            // positive above and exercise the supported source profile too.
            (
                "MATCH (n:L {p:$payload.key.value}) RETURN n,n.p AS p",
                "MATCH (n:L {p:11}) RETURN n,n.p AS p",
                11,
                2,
                1,
                true,
            ),
            (
                "MATCH (n:L {p:$payload.key.value}) FOR SYSTEM_TIME AS OF SEQ 1 RETURN n,n.p AS p",
                "MATCH (n:L {p:1}) FOR SYSTEM_TIME AS OF SEQ 1 RETURN n,n.p AS p",
                1,
                1,
                1,
                true,
            ),
            (
                "MATCH (a)-[r:R {p:$payload.key.value}]->(b) RETURN r,r.p AS p",
                "MATCH (a)-[r:R {p:17}]->(b) RETURN r,r.p AS p",
                17,
                2,
                1,
                true,
            ),
            (
                "MATCH (n:L {p:$payload.absent}) RETURN n,n.p AS p",
                "MATCH (n:L {p:null}) RETURN n,n.p AS p",
                11,
                2,
                0,
                true,
            ),
            (
                "MATCH (n:L {p:$payload.key.value}) RETURN n.p+$payload.offset AS p ORDER BY p",
                "MATCH (n:L {p:11}) RETURN n.p+10 AS p ORDER BY p",
                11,
                2,
                1,
                false,
            ),
            (
                "MATCH (n:L {p:$payload.key.value}) RETURN count(*) AS n,sum(n.p) AS total",
                "MATCH (n:L {p:11}) RETURN count(*) AS n,sum(n.p) AS total",
                11,
                2,
                1,
                false,
            ),
        ] {
            for spilling in [false, true] {
                let mut options = if spilling {
                    spill_options(&directory, text)
                } else {
                    options(&[text])
                };
                options.params = fgdb_gql::GqlParameters::new()
                    .with_map(
                        "payload",
                        vec![
                            (
                                "key".into(),
                                GraphValue::map(vec![(
                                    "value".into(),
                                    GraphValue::Scalar(CanonicalScalar::Int(key)),
                                )])
                                .unwrap(),
                            ),
                            (
                                "offset".into(),
                                GraphValue::Scalar(CanonicalScalar::Int(10)),
                            ),
                        ],
                    )
                    .unwrap();
                let original = options.params.canonical_bytes();
                if !spilling && !streaming {
                    let error = prepare_query(&options)
                        .err()
                        .expect("nonidentity projections need the explicit spill profile");
                    assert_eq!(error.code, 3, "{text}: {}", error.message);
                    assert_eq!(error.class, "query", "{text}: {}", error.message);
                    assert_eq!(options.params.canonical_bytes(), original);
                    no_scratch(&directory);
                    continue;
                }
                let prepared = okay(prepare_query(&options));
                let expected = resident
                    .query(
                        &cx,
                        literal,
                        &fgdb_gql::GqlParameters::new(),
                        &options,
                        options.budget.policy(),
                    )
                    .unwrap();
                let mut expected_bytes = Vec::new();
                okay(crate::render(
                    expected,
                    seq,
                    "rows",
                    true,
                    &mut expected_bytes,
                ));
                assert_eq!(rows(&expected_bytes).len(), count);
                let (pool, limits) = okay(options.buffered.admission(options.budget.policy()));
                let mut view = Database::open_buffered_read_view_with_vfs(
                    &commit,
                    vfs.clone(),
                    vfs.database_dir(),
                    keys(),
                    pool.clone(),
                    limits,
                )
                .await
                .unwrap();
                let mut output = Vec::new();
                okay(run_query(&mut view, &cx, &options, &prepared, None, true, &mut output).await);
                assert_eq!(
                    rows(&output),
                    rows(&expected_bytes),
                    "{text}; spilling={spilling}"
                );
                assert!(
                    std::str::from_utf8(&output)
                        .unwrap()
                        .contains(&format!(r#""stream":true,"seq":{seq}"#))
                );
                drop(view);
                assert_eq!(pool.used(), 0);
                if spilling {
                    let mut resident_spill = Vec::new();
                    okay(
                        crate::spill::run(
                            &resident,
                            &cx,
                            &options,
                            None,
                            true,
                            &mut resident_spill,
                        )
                        .await,
                    );
                    assert_eq!(
                        rows(&resident_spill),
                        rows(&expected_bytes),
                        "resident spill: {text}"
                    );
                }
                assert_eq!(options.params.canonical_bytes(), original);
                no_scratch(&directory);
            }
        }
        // MATCH's property-map operand is still syntax, not a map parameter.
        let mut refused = options(&["MATCH (n $payload) RETURN n"]);
        refused.params = fgdb_gql::GqlParameters::new()
            .with_map(
                "payload",
                vec![("p".into(), GraphValue::Scalar(CanonicalScalar::Int(11)))],
            )
            .unwrap();
        assert!(prepare_query(&refused).is_err());
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn buffered_external_queries_preserve_native_projection_distinct_grouping_and_history() {
    let ((), report) = run_async_under_lab(0x636c_7510, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let (vfs, resident) = fixture(&commit).await;
        let directory = spill_parent();
        for (text, seq) in [
            (
                "MATCH (n) RETURN n.p AS value ORDER BY n.rank DESC SKIP 1 LIMIT 2",
                2,
            ),
            ("MATCH (n) WHERE n.p%2=1 RETURN n.p AS value", 2),
            ("MATCH (n) RETURN n.p%2 AS value ORDER BY value DESC", 2),
            (
                "MATCH (n) RETURN {bucket:n.p%2,nested:[n.p,null]} AS value ORDER BY value DESC",
                2,
            ),
            (
                "MATCH (n) WITH n.p AS x WHERE x%2=1 RETURN [x,x+1] AS value ORDER BY value DESC LIMIT 1",
                2,
            ),
            (
                "MATCH (n) WITH n.p AS x ORDER BY x DESC SKIP 1 LIMIT 2 RETURN 10-x AS value ORDER BY value DESC LIMIT 1",
                2,
            ),
            (
                "MATCH (n) WITH DISTINCT n.p%2 AS bucket ORDER BY bucket DESC SKIP 1 LIMIT 1 RETURN bucket+10 AS value",
                2,
            ),
            (
                "MATCH (n) WITH n.p AS p UNWIND [p,NULL,p] AS item RETURN p,item ORDER BY p,item",
                2,
            ),
            (
                "MATCH (n) WITH n.p AS p UNWIND [[],NULL,[p,p+1]] AS items UNWIND items AS item RETURN item ORDER BY item DESC",
                2,
            ),
            (
                "MATCH (n) FOR SYSTEM_TIME AS OF SEQ 1 WITH [{owner:n.p,items:[n.p,n.p+10]}] AS records UNWIND records AS record UNWIND record.items AS item RETURN record.owner AS owner,item ORDER BY owner,item",
                1,
            ),
            (
                "MATCH (n) WITH n.p AS p ORDER BY p DESC LIMIT 2 UNWIND [p,p-1,p] AS item WITH DISTINCT item ORDER BY item SKIP 1 LIMIT 2 RETURN item+100 AS value ORDER BY value",
                2,
            ),
            (
                "MATCH (n) WITH NULL AS items UNWIND items AS item RETURN item",
                2,
            ),
            (
                "MATCH (n) WITH [] AS items UNWIND items AS item RETURN item",
                2,
            ),
            (
                "MATCH (n) WITH n.p AS p UNWIND [p,p,NULL] AS item RETURN COUNT(*) AS rows,SUM(item) AS total",
                2,
            ),
            (
                "MATCH (n) WITH n.p AS p UNWIND [p,p,NULL] AS item RETURN COUNT(DISTINCT item) AS rows,SUM(DISTINCT item) AS total",
                2,
            ),
            (
                "MATCH (n) WITH [] AS items UNWIND items AS item RETURN COUNT(*) AS rows,SUM(item) AS total",
                2,
            ),
            (
                "MATCH (a)-[r:R]->(b) WITH r.p AS p UNWIND [p,p] AS item RETURN item ORDER BY item",
                2,
            ),
            (
                "MATCH (n) WITH n.p AS p UNWIND [p,p] AS item RETURN item LIMIT 0",
                2,
            ),
            (
                "MATCH (n) WITH n.p AS value ORDER BY value DESC LIMIT 2 RETURN COUNT(*) AS rows,SUM(value) AS total",
                2,
            ),
            (
                "MATCH (n) WITH DISTINCT n.p%2 AS bucket ORDER BY bucket DESC SKIP 1 LIMIT 1 RETURN COUNT(*) AS rows,SUM(bucket) AS total",
                2,
            ),
            (
                "MATCH (n) WITH n.p AS value WHERE value>1 WITH value%2 AS bucket,value+1 AS amount RETURN bucket,COUNT(*) AS rows,SUM(amount) AS total GROUP BY bucket HAVING total>=3 ORDER BY total DESC",
                2,
            ),
            (
                "MATCH (a)-[r:R]-(b) WITH a.p AS owner,r.p AS value ORDER BY value DESC LIMIT 4 RETURN owner,COUNT(*) AS rows,SUM(value) AS total GROUP BY owner ORDER BY total DESC",
                2,
            ),
            (
                "MATCH (n) WITH n.p AS value WHERE value<0 RETURN COUNT(*) AS rows,SUM(value) AS total",
                2,
            ),
            (
                "MATCH (n) WITH n.p AS value RETURN COUNT(*) AS rows LIMIT 0",
                2,
            ),
            (
                "MATCH (n) RETURN [x IN [n.p,2,3] WHERE x>1 | x*2] AS value ORDER BY value",
                2,
            ),
            (
                "MATCH (n) FOR SYSTEM_TIME AS OF SEQ 1 WITH n.p AS x ORDER BY x DESC LIMIT 2 RETURN {value:x*2} AS result ORDER BY result",
                1,
            ),
            (
                "MATCH (a)-[r:R]-(b) FOR SYSTEM_TIME AS OF SEQ 1 WITH a.p AS source,r.p+b.p AS total ORDER BY total DESC SKIP 1 LIMIT 3 RETURN {source:source,values:[total,null]} AS result ORDER BY result DESC LIMIT 1",
                1,
            ),
            (
                "MATCH (n) FOR SYSTEM_TIME AS OF SEQ 0 RETURN {value:n.p} AS result",
                0,
            ),
            ("MATCH (n) RETURN n.p*2 AS value LIMIT 0", 2),
            (
                "MATCH (n) RETURN [n.p%2,sum(n.p)] AS value GROUP BY n.p ORDER BY sum(n.p) DESC",
                2,
            ),
            (
                "MATCH (n) RETURN {bucket:n.p%2,nested:[sum(n.p),null]} AS value GROUP BY n.p ORDER BY sum(n.p) DESC",
                2,
            ),
            (
                "MATCH (n) RETURN DISTINCT {bucket:count(*)} AS value GROUP BY n.p ORDER BY sum(n.p) DESC",
                2,
            ),
            (
                "MATCH (a)-[r:R]-(b) RETURN {bucket:a.p%2,total:sum(r.p+b.p)} AS value GROUP BY a.p ORDER BY sum(r.p+b.p) DESC",
                2,
            ),
            (
                "MATCH (n) RETURN DISTINCT n.p AS value ORDER BY value DESC",
                2,
            ),
            (
                "MATCH (n) FOR SYSTEM_TIME AS OF SEQ 1 RETURN n.p AS value ORDER BY value DESC",
                1,
            ),
            (
                "MATCH (a)-[r:R]->(b) RETURN r.p AS value ORDER BY b.p DESC,r.p DESC",
                2,
            ),
            (
                "MATCH (a)-[r:R]-(b) RETURN DISTINCT a.p AS value ORDER BY value",
                2,
            ),
            (
                "MATCH (a)<-[r:R]-(b) FOR SYSTEM_TIME AS OF SEQ 1 RETURN r.p AS value ORDER BY value DESC",
                1,
            ),
            (
                "MATCH (n) RETURN count(*) AS count,sum(n.p) AS total,avg(n.p) AS mean",
                2,
            ),
            (
                "MATCH (a)-[r:R]-(b) FOR SYSTEM_TIME AS OF SEQ 1 RETURN count(DISTINCT a.p) AS count,sum(DISTINCT r.p) AS total,avg(DISTINCT r.p) AS mean,count(*) AS occurrences",
                1,
            ),
            (
                "MATCH (n) RETURN n.p%2 AS bucket,sum(n.p*2) AS total GROUP BY n.p%2 HAVING total>0 ORDER BY total DESC",
                2,
            ),
            (
                "MATCH (n) RETURN {bucket:n.p%2,total:sum(n.p)*2} AS value GROUP BY n.p ORDER BY sum(n.p) DESC",
                2,
            ),
            (
                "MATCH (n) RETURN DISTINCT count(*) AS count GROUP BY n.p ORDER BY sum(n.p) DESC",
                2,
            ),
            (
                "MATCH (a)-[r:R]-(b) RETURN a.p%2 AS bucket,count(*) AS count,sum(r.p+b.p) AS total GROUP BY a.p%2 ORDER BY total DESC",
                2,
            ),
            (
                "MATCH (a)-[r:R]->(b) FOR SYSTEM_TIME AS OF SEQ 1 RETURN count(*) AS count,sum(r.p) AS total",
                1,
            ),
            (
                "MATCH (n) FOR SYSTEM_TIME AS OF SEQ 0 RETURN count(*) AS count,sum(n.p) AS total",
                0,
            ),
            (
                "MATCH (n) FOR SYSTEM_TIME AS OF SEQ 1 WITH n.p%2 AS bucket,COUNT(*) AS c,SUM(n.p) AS total WHERE c>1 UNWIND [total,c] AS value RETURN value ORDER BY value DESC",
                1,
            ),
            (
                "MATCH (n) WITH n.p%2 AS bucket,SUM(n.p) AS total RETURN MAX(total) AS largest",
                2,
            ),
            (
                "MATCH (n) WITH n.p AS value,COUNT(*) AS copies RETURN value ORDER BY value DESC LIMIT 0",
                2,
            ),
            (
                "UNWIND [11,2,11,NULL] AS wanted MATCH (n {p:wanted}) RETURN wanted,n",
                2,
            ),
            (
                "UNWIND [1,3,1] AS wanted MATCH (n {p:wanted}) FOR SYSTEM_TIME AS OF SEQ 1 RETURN wanted,n",
                1,
            ),
            (
                "UNWIND [2,2] AS factor MATCH (a)-[r:R]->(b) WITH factor*r.p AS value RETURN value ORDER BY value",
                2,
            ),
            (
                "UNWIND [2,2,3] AS wanted MATCH (n {p:wanted}) WITH n.p AS matched RETURN COUNT(*) AS rows,SUM(matched) AS total",
                2,
            ),
            (
                "UNWIND [2,2,3] AS wanted MATCH (n {p:wanted}) WITH n.p AS value,COUNT(*) AS copies WHERE copies>1 UNWIND [value,copies] AS result RETURN result ORDER BY result",
                2,
            ),
            (
                "UNWIND [1,2] AS item MATCH (n) RETURN item+n.p AS result LIMIT 0",
                2,
            ),
            ("UNWIND [] AS item MATCH (n) RETURN item,n LIMIT 0", 2),
            ("MATCH (n) RETURN DISTINCT n.p AS value LIMIT 0", 2),
            // A plain WITH between UNWIND and the correlated MATCH keeps the
            // native correlation (a61ef1dc), so it spills like the form above.
            (
                "UNWIND [11,2,11,NULL] AS wanted WITH wanted MATCH (n {p:wanted}) RETURN wanted,n",
                2,
            ),
            (
                "UNWIND [1,2] AS item WITH item MATCH (n {p:item}) RETURN item,n LIMIT 0",
                2,
            ),
            // COLLECT over a complete relational row spills (b9ddb0b0).
            (
                "MATCH (n) WITH n.p AS value RETURN collect(value) LIMIT 0",
                2,
            ),
            (
                "MATCH (n) WITH n.p AS value ORDER BY value RETURN collect(value) AS values",
                2,
            ),
        ] {
            let mut options = spill_options(&directory, text);
            let prepared = okay(prepare_query(&options));
            let eager = resident
                .query(
                    &cx,
                    text,
                    &options.params,
                    &options,
                    options.budget.policy(),
                )
                .unwrap();
            let mut expected = Vec::new();
            okay(crate::render(eager, seq, "rows", true, &mut expected));
            // Intermediate occurrences spend their own quota, even when the
            // final allowance is zero or smaller than the matched input.
            options.budget.rows = Some(rows(&expected).len() as u64);
            let (pool, limits) = okay(options.buffered.admission(options.budget.policy()));
            let mut view = Database::open_buffered_read_view_with_vfs(
                &commit,
                vfs.clone(),
                vfs.database_dir(),
                keys(),
                pool.clone(),
                limits,
            )
            .await
            .unwrap();
            let mut output = Vec::new();
            okay(run_query(&mut view, &cx, &options, &prepared, None, true, &mut output).await);
            assert_eq!(rows(&output), rows(&expected), "{text}");
            let output = std::str::from_utf8(&output).unwrap();
            assert!(output.starts_with(&format!(
                r#"{{"v":1,"event":"columns","stream":true,"seq":{seq},"#
            )));
            assert!(output.contains(r#""event":"result""#));
            if seq != 0 {
                assert!(view.buffer_stats().bypasses > 0, "{text}");
            }
            no_scratch(&directory);
            drop(view);
            assert_eq!(pool.used(), 0, "{text}");
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn buffered_external_values_preserve_native_rows_and_complete_group_output_contracts() {
    let ((), report) = run_async_under_lab(0xc01d_4204, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let (vfs, resident) = fixture(&commit).await;
        let directory = spill_parent();
        for (text, seq) in [
            ("RETURN 42 AS answer", 2),
            ("UNWIND [3,1,3,NULL] AS item RETURN item ORDER BY item", 2),
            (
                "WITH 2 AS x UNWIND [x,x+1,x] AS item RETURN item ORDER BY item",
                2,
            ),
            (
                "UNWIND [{items:[1,2]},{items:[]},{items:NULL}] AS record UNWIND record.items AS item RETURN item ORDER BY item",
                2,
            ),
            (
                "UNWIND [3,1,3] AS item WITH DISTINCT item ORDER BY item DESC LIMIT 1 RETURN item+10 AS value",
                2,
            ),
            ("RETURN COUNT(*) AS rows,SUM(7) AS total", 2),
            (
                "UNWIND NULL AS item RETURN COUNT(*) AS rows,SUM(item) AS total",
                2,
            ),
            (
                "UNWIND [] AS item RETURN item,COUNT(*) AS rows GROUP BY item",
                2,
            ),
            (
                "UNWIND [{category:'a',amount:5},{category:'b',amount:7},{category:'a',amount:3}] AS row RETURN row.category AS category, sum(row.amount) AS total ORDER BY total DESC",
                2,
            ),
            (
                "UNWIND [4,1,3,4,NULL] AS x WITH x WHERE x IS NOT NULL RETURN x%2 AS bucket,COUNT(*) AS rows,SUM(x) AS total GROUP BY x%2 HAVING total>3 ORDER BY total DESC SKIP 1 LIMIT 1",
                2,
            ),
            (
                "UNWIND [4,1,3,4] AS x RETURN DISTINCT COUNT(*) AS rows GROUP BY x%2 ORDER BY rows DESC",
                2,
            ),
            (
                "UNWIND [4,1,3,4,NULL] AS x RETURN COUNT(DISTINCT x) AS rows,SUM(DISTINCT x) AS total",
                2,
            ),
            (
                "UNWIND [1,1,2,3,3] AS x WITH x,COUNT(*) AS c WITH c,COUNT(*) AS groups WITH SUM(groups) AS total RETURN total",
                2,
            ),
            (
                "UNWIND [3,1,3,NULL] AS x WITH SUM(DISTINCT x) AS total,COUNT(DISTINCT x) AS c RETURN {total:total,count:c} AS summary",
                2,
            ),
            (
                "UNWIND [1,1,2,3,3] AS x WITH x,COUNT(*) AS c WHERE c>1 RETURN SUM(c) AS total,MIN(c) AS least",
                2,
            ),
            (
                "UNWIND [] AS x WITH COUNT(*) AS c,SUM(x) AS total RETURN c,total",
                2,
            ),
            (
                "UNWIND [7] AS item FOR SYSTEM_TIME AS OF SEQ 1 RETURN item",
                1,
            ),
            ("RETURN 42 AS answer LIMIT 0", 2),
            ("RETURN COUNT(*) AS rows LIMIT 0", 2),
            // A collected list unwound again is a values relation, no
            // longer a refused descendant.
            (
                "UNWIND [1,2] AS x WITH COLLECT(x) AS xs UNWIND xs AS x RETURN x LIMIT 0",
                2,
            ),
            (
                "UNWIND [2,1,2] AS x WITH COLLECT(x) AS xs UNWIND xs AS x RETURN x ORDER BY x",
                2,
            ),
            ("UNWIND [1,2] AS item RETURN collect(item) LIMIT 0", 2),
            ("UNWIND [3,1,2] AS item RETURN collect(item) AS items", 2),
        ] {
            let mut options = spill_options(&directory, text);
            options.budget.records = Some(0);
            let prepared = okay(prepare_query(&options));
            let eager = resident
                .query(
                    &cx,
                    text,
                    &options.params,
                    &options,
                    options.budget.policy(),
                )
                .unwrap_or_else(|error| panic!("{text}: {error:?}"));
            let mut expected = Vec::new();
            okay(crate::render(eager, seq, "rows", true, &mut expected));
            options.budget.rows = Some(rows(&expected).len() as u64);
            let (pool, limits) = okay(options.buffered.admission(options.budget.policy()));
            let mut view = Database::open_buffered_read_view_with_vfs(
                &commit,
                vfs.clone(),
                vfs.database_dir(),
                keys(),
                pool.clone(),
                limits,
            )
            .await
            .unwrap();
            let buffer = view.buffer_stats();
            let mut output = Vec::new();
            okay(run_query(&mut view, &cx, &options, &prepared, None, true, &mut output).await);
            assert_eq!(rows(&output), rows(&expected), "{text}");
            let output = std::str::from_utf8(&output).unwrap();
            assert!(
                output.starts_with(&format!(
                    r#"{{"v":1,"event":"columns","stream":true,"seq":{seq},"#
                )),
                "{text}: {output}"
            );
            assert!(output.contains(r#""event":"result""#));
            assert_eq!(
                view.buffer_stats(),
                buffer,
                "{text}: no graph page is loaded"
            );
            no_scratch(&directory);
            drop(view);
            assert_eq!(pool.used(), 0, "{text}");
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn buffered_external_binary_sets_match_native_frames_and_remove_all_scratch() {
    let ((), report) = run_async_under_lab(0xc01d_4304, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let (vfs, resident) = fixture(&commit).await;
        let directory = spill_parent();
        let mut cases = Vec::new();
        for (operation, count) in [
            ("UNION ALL", 8),
            ("UNION DISTINCT", 4),
            ("INTERSECT ALL", 2),
            ("INTERSECT DISTINCT", 2),
            ("EXCEPT ALL", 3),
            ("EXCEPT DISTINCT", 1),
        ] {
            cases.push((format!(
                "(UNWIND [2,NULL,1,2,NULL] AS value RETURN value) {operation} (UNWIND [3,NULL,2] AS value RETURN value)"
            ), 2, 0, count));
        }
        for (text, cut, records, count) in [
            (
                "MATCH (n) FOR SYSTEM_TIME AS OF SEQ 1 RETURN n.p AS value UNION ALL MATCH (a)-[r:R]->(b) RETURN r.p AS value ORDER BY value DESC LIMIT 2",
                1,
                6,
                2,
            ),
            (
                "MATCH (n) RETURN {value:n.p} AS value UNION ALL UNWIND [{value:2},{value:2}] AS value RETURN value",
                2,
                3,
                5,
            ),
            (
                "((UNWIND [1,2,2] AS value RETURN value) EXCEPT ALL (UNWIND [2] AS value RETURN value)) UNION ALL (UNWIND [3] AS value RETURN value) ORDER BY value DESC SKIP 1 LIMIT 2",
                2,
                0,
                2,
            ),
            (
                "RETURN 1 AS a,2 AS b UNION DISTINCT RETURN 2 AS b,1 AS a",
                2,
                0,
                1,
            ),
            (
                "RETURN 1 AS value UNION ALL RETURN 2 AS value LIMIT 0",
                2,
                0,
                0,
            ),
            (
                "UNWIND [1,1,2] AS x WITH x,COUNT(*) AS c RETURN x,c UNION ALL (UNWIND [1,3,3] AS x WITH x,COUNT(*) AS c RETURN c,x) ORDER BY x,c",
                2,
                0,
                4,
            ),
            (
                "(UNWIND [11,2,11] AS wanted MATCH (n {p:wanted}) RETURN wanted AS value) EXCEPT ALL RETURN 11 AS value",
                2,
                3,
                2,
            ),
            (
                "(UNWIND [2,2,3] AS wanted MATCH (n {p:wanted}) WITH n.p AS value,COUNT(*) AS copies RETURN value,copies) UNION ALL (UNWIND [11] AS wanted MATCH (n {p:wanted}) WITH n.p AS value,COUNT(*) AS copies RETURN copies,value) ORDER BY value",
                2,
                6,
                3,
            ),
        ] {
            cases.push((text.to_owned(), cut, records, count));
        }
        for (text, cut, records, count) in cases {
            let mut options = spill_options(&directory, &text);
            // Resident graph scans use their existing broader record census;
            // the bounded source must charge only its actual cursor records.
            let eager = resident
                .query(
                    &cx,
                    &text,
                    &options.params,
                    &options,
                    options.budget.policy(),
                )
                .unwrap_or_else(|error| panic!("{text}: {error:?}"));
            let mut expected = Vec::new();
            okay(crate::render(eager, cut, "rows", true, &mut expected));
            assert_eq!(rows(&expected).len(), count, "{text}");
            options.budget.records = Some(records);
            options.budget.rows = Some(count as u64);
            let prepared = okay(prepare_query(&options));
            let (pool, limits) = okay(options.buffered.admission(options.budget.policy()));
            let mut view = Database::open_buffered_read_view_with_vfs(
                &commit,
                vfs.clone(),
                vfs.database_dir(),
                keys(),
                pool.clone(),
                limits,
            )
            .await
            .unwrap();
            let before = view.buffer_stats();
            let mut output = Vec::new();
            okay(run_query(&mut view, &cx, &options, &prepared, None, true, &mut output).await);
            assert_eq!(rows(&output), rows(&expected), "{text}");
            let output = std::str::from_utf8(&output).unwrap();
            assert!(
                output.starts_with(&format!(
                    r#"{{"v":1,"event":"columns","stream":true,"seq":{cut},"#
                )),
                "{text}: {output}"
            );
            assert!(output.contains(r#""event":"result""#), "{text}");
            if records == 0 {
                assert_eq!(view.buffer_stats(), before, "{text}");
            }
            no_scratch(&directory);
            drop(view);
            assert_eq!(pool.used(), 0, "{text}");
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn buffered_external_admission_limits_and_late_expressions_never_publish_partial_results() {
    let ((), report) = run_async_under_lab(0x636c_7511, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let directory = spill_parent();
        // Unsupported relational descendants remain visible through an outer
        // computed projection and LIMIT zero, before database/scratch opening.
        for text in [
            "MATCH (n),(m) RETURN n.p+m.p AS value LIMIT 0",
            "MATCH (n) RETURN {value:n.p} AS value UNION ALL MATCH (m),(z) RETURN {value:m.p} AS value LIMIT 0",
        ] {
            let options = spill_options(&directory, text);
            let native = PreparedNativeRead::prepare(text, &options.params, &options).unwrap();
            assert!(matches!(native, PreparedNativeRead::Set(_)), "{text}");
            assert!(prepare_query(&options).is_err(), "{text}");
            no_scratch(&directory);
        }
        // Preserve the formerly refused profiles as preparation positives:
        // graph EXISTS, direct COLLECT and ALL SHORTEST use native spill owners.
        for text in [
            "MATCH (n) WHERE EXISTS { MATCH (n)-[:R]->(m) } RETURN n.p LIMIT 0",
            "MATCH (n) RETURN collect(n.p) LIMIT 0",
            "MATCH p = ALL SHORTEST (a)-[:R*1..3]->(b) RETURN p LIMIT 0",
        ] {
            assert!(
                prepare_query(&spill_options(&directory, text)).is_ok(),
                "{text}"
            );
            no_scratch(&directory);
        }
        let text = "MATCH (a)-[r:R]->(b)-[:R*1..2]->(c) RETURN r.p LIMIT 0";
        assert!(
            prepare_query(&spill_options(&directory, text)).is_err(),
            "{text}"
        );
        no_scratch(&directory);
        let (vfs, _resident) = fixture(&commit).await;
        for (text, limit) in [
            (
                "MATCH (n) RETURN n.p AS value ORDER BY value",
                Some(("--max-spill-rows", "1")),
            ),
            (
                "MATCH (n) RETURN n.p AS value ORDER BY value",
                Some(("--max-sort-work", "0")),
            ),
            (
                "MATCH (n) RETURN n.p AS value ORDER BY value",
                Some(("--spill-disk-bytes", "128")),
            ),
            (
                "MATCH (n) RETURN n.p AS value ORDER BY value",
                Some(("--max-result-rows", "1")),
            ),
            (
                "MATCH (n) WHERE 10/(n.p-2)>0 RETURN n.p AS value LIMIT 0",
                None,
            ),
            ("MATCH (n) RETURN 10/(n.p-2) AS value LIMIT 0", None),
            (
                "MATCH (n) WITH 10/(n.p-2) AS value RETURN [value,value+1] AS result LIMIT 0",
                None,
            ),
            (
                "MATCH (n) FOR SYSTEM_TIME AS OF SEQ 1 WITH 12/(3-n.p) AS value RETURN 1/(value-6) AS result LIMIT 0",
                None,
            ),
            (
                "MATCH (n) WITH n.p AS value RETURN {value:value*2} AS result",
                Some(("--max-result-rows", "1")),
            ),
            (
                "MATCH (n) WITH n.p AS value ORDER BY value DESC LIMIT 1 RETURN COUNT(*) AS rows",
                Some(("--max-spill-rows", "1")),
            ),
            (
                "MATCH (n) WITH n.p AS value WITH 10/(value-2) AS unused RETURN COUNT(*) AS rows LIMIT 0",
                None,
            ),
            (
                "MATCH (n) WITH n.p AS p UNWIND [[p],2] AS items UNWIND items AS item RETURN 1/(p-p) AS value LIMIT 0",
                None,
            ),
            (
                "MATCH (n) WITH n.p AS p UNWIND [p,10/(p-2)] AS item RETURN item LIMIT 0",
                None,
            ),
            (
                "MATCH (n) WITH n.p AS p UNWIND [[p],2] AS items UNWIND items AS item RETURN COUNT(*) AS rows LIMIT 0",
                None,
            ),
            (
                "MATCH (n) WITH n.p AS p UNWIND [p,p,p] AS item RETURN item LIMIT 0",
                Some(("--max-spill-rows", "8")),
            ),
            (
                "MATCH (n) WITH n.p AS p UNWIND [p,p,p] AS item RETURN COUNT(*) AS rows",
                Some(("--max-spill-rows", "8")),
            ),
            ("UNWIND [1,0] AS item RETURN 1/item AS value LIMIT 0", None),
            (
                "UNWIND [1,0] AS item RETURN SUM(1/item) AS total LIMIT 0",
                None,
            ),
            ("RETURN SUM(1/0) AS total LIMIT 0", None),
            ("RETURN 1 AS value LIMIT 0", Some(("--max-spill-rows", "0"))),
            (
                "UNWIND [] AS item RETURN COUNT(*) AS rows",
                Some(("--max-spill-rows", "0")),
            ),
            (
                "UNWIND [1,2,3] AS item RETURN COUNT(*) AS rows",
                Some(("--max-spill-rows", "2")),
            ),
            ("RETURN 1 AS value LIMIT 0", Some(("--max-sort-work", "0"))),
            (
                "UNWIND [7] AS item FOR SYSTEM_TIME AS OF SEQ 3 RETURN item LIMIT 0",
                None,
            ),
            (
                "(UNWIND [] AS value RETURN value+0 AS value) INTERSECT ALL (UNWIND [1,0] AS n RETURN 1/n AS value) LIMIT 0",
                None,
            ),
            (
                "(RETURN 1 AS value) EXCEPT DISTINCT (UNWIND [[1],2] AS items UNWIND items AS item RETURN item+0 AS value) LIMIT 0",
                None,
            ),
            (
                "(UNWIND [1,2] AS value RETURN value) INTERSECT ALL (UNWIND [3,4] AS value RETURN value) LIMIT 0",
                Some(("--max-spill-rows", "3")),
            ),
            (
                "UNWIND [9223372036854775807,1] AS x WITH SUM(x) AS total RETURN total LIMIT 0",
                None,
            ),
            (
                "UNWIND [1,'bad'] AS x WITH SUM(x) AS total RETURN total LIMIT 0",
                None,
            ),
            (
                "UNWIND [1,0] AS x WITH SUM(1/x) AS total RETURN total LIMIT 0",
                None,
            ),
            (
                "UNWIND [1,2,3] AS x WITH COUNT(*) AS c RETURN c LIMIT 0",
                Some(("--max-spill-rows", "2")),
            ),
            (
                "(UNWIND [1,2] AS x WITH x,COUNT(*) AS c RETURN x) INTERSECT ALL (UNWIND [3,4] AS x WITH x,COUNT(*) AS c RETURN x) LIMIT 0",
                Some(("--max-spill-rows", "3")),
            ),
            (
                "(UNWIND [] AS x RETURN x+0 AS value) INTERSECT ALL (UNWIND [9223372036854775807,1] AS x WITH SUM(x) AS total RETURN total AS value) LIMIT 0",
                None,
            ),
            (
                "UNWIND [[1],2] AS items UNWIND items AS item MATCH (n) WHERE 10/(n.p-2)>0 RETURN item,n LIMIT 0",
                None,
            ),
            (
                "UNWIND [] AS item MATCH (n) WHERE 10/(n.p-2)>0 RETURN item,n LIMIT 0",
                None,
            ),
            (
                "UNWIND [] AS item MATCH (n) RETURN item,n LIMIT 0",
                Some(("--max-snapshot-records", "0")),
            ),
            // The MATCH is correlated per UNWIND row since a61ef1dc, so the
            // occurrences are the 3 inputs plus their 3 matches (6), not the
            // 9-row cross product. 5 refuses only because the matches are
            // charged beyond the inputs.
            (
                "UNWIND [2,3,11] AS wanted MATCH (n {p:wanted}) RETURN n LIMIT 0",
                Some(("--max-spill-rows", "5")),
            ),
            (
                "UNWIND [1,2] AS item MATCH (n) RETURN item+n.p AS value ORDER BY value",
                Some(("--max-result-rows", "1")),
            ),
            (
                "MATCH (n) WITH n.p AS value RETURN SUM(10/(value-2)) AS total LIMIT 0",
                None,
            ),
            ("MATCH (n) RETURN sum(10/(n.p-2)) AS value LIMIT 0", None),
            (
                "MATCH (n) RETURN 10/(sum(n.p)-2) AS value GROUP BY n.p LIMIT 0",
                None,
            ),
            (
                "MATCH (a)-[r:R]->(b) WHERE 10/(r.p-8)>0 RETURN r.p AS value LIMIT 1",
                None,
            ),
        ] {
            let mut options = spill_options(&directory, text);
            if let Some((flag, value)) = limit {
                if flag == "--max-result-rows" {
                    options.budget.rows = Some(1);
                } else if flag == "--max-snapshot-records" {
                    options.budget.records = Some(value.parse().unwrap());
                } else {
                    okay(options.spill.set(flag, value));
                }
            }
            let prepared = okay(prepare_query(&options));
            let (pool, limits) = okay(options.buffered.admission(options.budget.policy()));
            let mut view = Database::open_buffered_read_view_with_vfs(
                &commit,
                vfs.clone(),
                vfs.database_dir(),
                keys(),
                pool.clone(),
                limits,
            )
            .await
            .unwrap();
            let mut output = Vec::new();
            let error = run_query(&mut view, &cx, &options, &prepared, None, true, &mut output)
                .await
                .err()
                .unwrap_or_else(|| panic!("{text} must refuse"));
            assert_eq!(error.class, "query", "{text}");
            assert!(output.is_empty(), "{text}");
            no_scratch(&directory);
            drop(view);
            assert_eq!(pool.used(), 0, "{text}");
        }
        // SUM over a list-valued column never reaches execution: the numeric
        // aggregate type check refuses it while preparing (since 2ffacf17).
        let text = "MATCH (n) WITH [n.p] AS value RETURN SUM(value) AS total LIMIT 0";
        let error = prepare_query(&spill_options(&directory, text))
            .err()
            .ok_or_else(|| format!("{text} must refuse while preparing"))
            .unwrap();
        assert_eq!(error.class, "query", "{text}");
        no_scratch(&directory);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn buffered_external_output_failure_retires_all_files_without_a_success_record() {
    struct BrokenOutput {
        bytes: Vec<u8>,
        flushes: usize,
        fail_at: usize,
    }
    impl Write for BrokenOutput {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            if self.flushes == self.fail_at {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "receiver closed"))
            } else {
                Ok(())
            }
        }
    }
    let ((), report) = run_async_under_lab(0x636c_7512, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let (vfs, _resident) = fixture(&commit).await;
        let directory = spill_parent();
        for text in [
            "MATCH (n) RETURN n.p AS value ORDER BY value DESC",
            "MATCH (n) RETURN sum(n.p) AS total GROUP BY n.p ORDER BY total DESC",
            "MATCH (n) WITH n.p AS value RETURN {value:value*2} AS result ORDER BY result DESC",
            "MATCH (n) WITH n.p AS value RETURN value,COUNT(*) AS rows GROUP BY value ORDER BY value DESC",
            "MATCH (n) WITH n.p AS value,COUNT(*) AS copies RETURN value,copies ORDER BY value DESC",
            "UNWIND [3,2,3] AS wanted MATCH (n {p:wanted}) RETURN wanted,n ORDER BY wanted DESC",
        ] {
            let options = spill_options(&directory, text);
            let prepared = okay(prepare_query(&options));
            for fail_at in [1, 2, 3] {
                let (pool, limits) = okay(options.buffered.admission(options.budget.policy()));
                let mut view = Database::open_buffered_read_view_with_vfs(
                    &commit,
                    vfs.clone(),
                    vfs.database_dir(),
                    keys(),
                    pool.clone(),
                    limits,
                )
                .await
                .unwrap();
                let mut output = BrokenOutput {
                    bytes: Vec::new(),
                    flushes: 0,
                    fail_at,
                };
                let error = run_query(&mut view, &cx, &options, &prepared, None, true, &mut output)
                    .await
                    .expect_err("output failure");
                assert_eq!(error.class, "io");
                assert_eq!(output.flushes, fail_at);
                assert!(
                    !std::str::from_utf8(&output.bytes)
                        .unwrap()
                        .contains(r#""event":"result""#)
                );
                assert!(view.buffer_stats().bypasses > 0);
                no_scratch(&directory);
                drop(view);
                assert_eq!(pool.used(), 0);
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn buffered_cli_reads_vertex_payloads_larger_than_its_graph_memory_cap() {
    const COUNT: usize = 320;
    const PAYLOAD: usize = 14_000;
    const MEMORY: u64 = 4 * 1024 * 1024;
    let ((), report) = run_async_under_lab(0x636c_7504, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let vfs = MemVfs::new().unwrap();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        let mut batch = WriteBatch::new(RelationId(1));
        for index in 1..=COUNT {
            let mut payload = vec![0x47; PAYLOAD];
            payload[..8].copy_from_slice(&(index as u64).to_le_bytes());
            batch.create_vertex(
                VId(index as u128),
                vec![],
                vec![(PropertyKeyId(1), CanonicalScalar::bytes(payload).unwrap())],
            );
        }
        assert_eq!(db.write(&commit, batch).await.unwrap(), CommitSeq(1));
        drop(db);
        assert!(
            COUNT * PAYLOAD > MEMORY as usize,
            "unique committed payload bytes exceed the graph pool"
        );
        let mut options = options(&["MATCH (n) RETURN n"]);
        options.buffered.memory = Some(MEMORY);
        let prepared = okay(prepare(&options));
        let (pool, limits) = okay(options.buffered.admission(options.budget.policy()));
        let mut view = Database::open_buffered_read_view_with_vfs(
            &commit,
            vfs.clone(),
            vfs.database_dir(),
            keys(),
            pool.clone(),
            limits,
        )
        .await
        .unwrap();
        let mut output = Vec::new();
        okay(run(&mut view, &cx, &options, &prepared, true, &mut output).await);
        let actual = rows(&output);
        assert_eq!(actual.len(), COUNT);
        for (index, line) in actual.into_iter().enumerate() {
            let cell = okay(crate::value_cell(&GraphValue::Vertex(VId(
                index as u128 + 1
            ))));
            assert_eq!(line, format!(r#"{{"v":1,"event":"row","cells":[{cell}]}}"#));
        }
        assert!(
            view.buffer_stats().bypasses >= COUNT as u64,
            "delivery used the extent source"
        );
        drop(view);
        assert_eq!(pool.used(), 0);
        // Reuse the same committed source with an external property order.
        // Source payload alone exceeds both simultaneously admitted pools.
        const SPILL_MEMORY: u64 = 262_144;
        assert!(COUNT * PAYLOAD > (MEMORY + SPILL_MEMORY) as usize);
        let directory = spill_parent();
        let mut options = self::options(&[
            "--spill-dir",
            directory.to_str().unwrap(),
            "--spill-memory-bytes",
            "262144",
            "MATCH (n) RETURN n.p AS payload ORDER BY payload DESC",
        ]);
        options.buffered.memory = Some(MEMORY);
        options.budget.work = Some(1_000_000_000);
        let prepared = okay(prepare_query(&options));
        let (pool, limits) = okay(options.buffered.admission(options.budget.policy()));
        let mut view = Database::open_buffered_read_view_with_vfs(
            &commit,
            vfs.clone(),
            vfs.database_dir(),
            keys(),
            pool.clone(),
            limits,
        )
        .await
        .unwrap();
        let mut output = Vec::new();
        okay(run_query(&mut view, &cx, &options, &prepared, None, true, &mut output).await);
        let mut payloads = (1..=COUNT)
            .map(|index| {
                let mut payload = vec![0x47; PAYLOAD];
                payload[..8].copy_from_slice(&(index as u64).to_le_bytes());
                payload
            })
            .collect::<Vec<_>>();
        // Bytes use lexicographic content order. This oracle sorts source byte
        // strings, independently of the external row codec and comparator.
        payloads.sort_by(|left, right| right.cmp(left));
        let actual = rows(&output);
        assert_eq!(actual.len(), COUNT);
        for (row, payload) in actual.into_iter().zip(payloads) {
            let cell = okay(crate::value_cell(&GraphValue::Scalar(
                CanonicalScalar::bytes(payload).unwrap(),
            )));
            assert_eq!(row, format!(r#"{{"v":1,"event":"row","cells":[{cell}]}}"#));
        }
        assert!(view.buffer_stats().bypasses >= COUNT as u64);
        assert!(output.len() > (MEMORY + SPILL_MEMORY) as usize);
        no_scratch(&directory);
        drop(view);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

struct GuardedRow {
    row: GraphValueRow,
    _charge: MemoryCharge,
}
impl AsRef<GraphValueRow> for GuardedRow {
    fn as_ref(&self) -> &GraphValueRow {
        &self.row
    }
}

// Two admitted rows, then exhaustion. Each pull first checks that the previous
// row's admission was released, so a guard held past its flush fails here.
struct GuardedRows<'a> {
    cx: &'a QueryCx,
    pool: MemoryPool,
    pulls: Arc<AtomicUsize>,
}
impl NativeRows for GuardedRows<'_> {
    type Row = GuardedRow;
    type Error = io::Error;
    fn pull(&mut self) -> Pulled<'_, GuardedRow, io::Error> {
        Box::pin(async move {
            let at = self.pulls.fetch_add(1, Ordering::SeqCst);
            if at == 2 {
                return None;
            }
            assert_eq!(
                self.pool.used(),
                0,
                "previous row released before next demand"
            );
            let charge = self.pool.reserve(self.cx, 1024).unwrap();
            Some(Ok(GuardedRow {
                row: GraphValueRow::from_owned_values(vec![GraphValue::Vertex(
                    VId(at as u128 + 1),
                )]),
                _charge: charge,
            }))
        })
    }
}

struct GuardedOutput {
    bytes: Vec<u8>,
    pool: MemoryPool,
    flushes: usize,
    fail_at: Option<usize>,
}
impl Write for GuardedOutput {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.flushes += 1;
        let text = std::str::from_utf8(&self.bytes).unwrap();
        let row = text.lines().last().unwrap().contains(r#""event":"row""#);
        assert_eq!(
            self.pool.used(),
            if row { 1024 } else { 0 },
            "row guard must survive flush"
        );
        if self.fail_at == Some(self.flushes) {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "receiver closed"))
        } else {
            Ok(())
        }
    }
}

#[test]
fn async_delivery_retains_row_admission_until_flush_and_stops_on_broken_output() {
    let ((), report) = run_async_under_lab(0x636c_7503, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        for fail_at in [Some(1), Some(2), Some(3), None] {
            let pool = MemoryPool::new(1024, 0).unwrap();
            let pulls = Arc::new(AtomicUsize::new(0));
            let mut output = GuardedOutput {
                bytes: Vec::new(),
                pool: pool.clone(),
                flushes: 0,
                fail_at,
            };
            let mut rows = GuardedRows {
                cx: &cx,
                pool: pool.clone(),
                pulls: pulls.clone(),
            };
            let result = deliver(
                &["n".to_owned()],
                2,
                &mut rows,
                true,
                &mut output,
                || Ok(()),
            )
            .await;
            assert_eq!(result.is_err(), fail_at.is_some());
            assert_eq!(pulls.load(Ordering::SeqCst), fail_at.map_or(3, |at| at - 1));
            assert_eq!(pool.used(), 0);
            if fail_at.is_some() {
                assert!(
                    !std::str::from_utf8(&output.bytes)
                        .unwrap()
                        .contains(r#""event":"result""#)
                );
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn buffered_external_fixed_hop_joins_reach_cli_delivery_and_retire_scratch() {
    let ((), report) = run_async_under_lab(0xc01d_3101, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let (vfs, resident) = fixture(&commit).await;
        let directory = spill_parent();
        for (text, seq) in [
            (
                "MATCH (a)-[r:R]->(b)-[s:R]->(c) RETURN r.p AS value ORDER BY value DESC SKIP 1 LIMIT 2",
                2,
            ),
            (
                "MATCH (a)-[r:R]-(b)-[s:R]-(c) FOR SYSTEM_TIME AS OF SEQ 1 RETURN DISTINCT c.p AS value ORDER BY value DESC",
                1,
            ),
            (
                "MATCH (a)-[r:R]->(b)-[s:R]->(c) FOR SYSTEM_TIME AS OF SEQ 1 WITH r.p+s.p AS value ORDER BY value DESC SKIP 1 LIMIT 2 RETURN {value:value,twice:value*2} AS result ORDER BY result",
                1,
            ),
            (
                "MATCH (a)-[r:R]->(b)-[s:R]->(c) RETURN r.p AS value LIMIT 0",
                2,
            ),
            (
                "MATCH (a)-[r:R]->(b)-[s:R]->(c) WITH r.p+s.p AS value ORDER BY value DESC SKIP 1 LIMIT 2 RETURN COUNT(*) AS rows,SUM(value) AS total",
                2,
            ),
            (
                "MATCH (a)-[r:R]->(b)-[s:R]->(c) WITH DISTINCT r.p%2 AS bucket RETURN bucket,COUNT(*) AS rows,SUM(bucket+1) AS total GROUP BY bucket ORDER BY total DESC",
                2,
            ),
        ] {
            let mut options = spill_options(&directory, text);
            // This profile retains two cold edge/endpoints records, not the
            // single-edge working set used by the existing eight-MiB tests.
            options.buffered.memory = Some(32 * 1024 * 1024);
            let prepared = okay(prepare_query(&options));
            let eager = resident
                .query(
                    &cx,
                    text,
                    &options.params,
                    &options,
                    options.budget.policy(),
                )
                .unwrap();
            let mut expected = Vec::new();
            okay(crate::render(eager, seq, "rows", true, &mut expected));
            options.budget.rows = Some(rows(&expected).len() as u64);
            let (pool, limits) = okay(options.buffered.admission(options.budget.policy()));
            let mut view = Database::open_buffered_read_view_with_vfs(
                &commit,
                vfs.clone(),
                vfs.database_dir(),
                keys(),
                pool.clone(),
                limits,
            )
            .await
            .unwrap();
            let mut output = Vec::new();
            okay(run_query(&mut view, &cx, &options, &prepared, None, true, &mut output).await);
            assert_eq!(rows(&output), rows(&expected), "{text}");
            assert!(
                std::str::from_utf8(&output)
                    .unwrap()
                    .contains(r#""event":"result""#)
            );
            assert!(
                view.buffer_stats().bypasses > 0,
                "even final LIMIT zero completes input"
            );
            no_scratch(&directory);
            drop(view);
            assert_eq!(pool.used(), 0);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
