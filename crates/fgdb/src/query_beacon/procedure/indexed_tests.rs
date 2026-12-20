//! Native hybrid CALL uses one seed-directed source, including graph-only
//! and capability-scoped execution. Whole-graph work is a negative control.

use super::*;
use crate::{Database, DatabaseKeys, MemVfs, QueryError, QueryResult, QueryValue, WriteBatch};
use asupersync::lab::run_async_under_lab;
use asupersync::security::key::AuthKey;
use fgdb_beacon::WorkBudget;
use fgdb_delta_types::SchemaEpoch;
use fgdb_gql::{GqlParameters, GraphSymbol, GraphSymbolKind};
use fgdb_types::{CommitCx, DatabaseSecurityNamespaceId, EId, PurposeContexts};
use fgdb_warden::{Authority, Grant, QueryLimits, Scope};

const NS: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([0x74; 32]);
const TEXT: PropertyKeyId = PropertyKeyId(1);
const X: PropertyKeyId = PropertyKeyId(2);
const R: RelationId = RelationId(1);

fn policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(100_000, 100, 10_000_000, 1_000_000)
}

async fn fixture(cx: &CommitCx, disconnected: usize, hidden: bool) -> Database<MemVfs> {
    let mut db = Database::open_memory(cx, DatabaseKeys::new([0x73; 32], NS, [0x75; 32]))
        .await
        .unwrap();
    let mut batch = WriteBatch::new(R);
    for id in [1, 2, 3, 9] {
        batch.create_vertex(
            VId(id),
            vec![LabelId(1)],
            vec![
                (TEXT, CanonicalScalar::ucs_basic_text("graph").unwrap()),
                (X, CanonicalScalar::Int(id as i64)),
            ],
        );
    }
    batch.add_edge(EId(1), VId(1), VId(2), vec![]);
    batch.add_edge(EId(2), VId(2), VId(3), vec![]);
    for id in 0..disconnected {
        batch.add_edge(EId(100 + id as u128), VId(9), VId(9), vec![]);
    }
    if hidden {
        batch.create_vertex(
            VId(90),
            vec![LabelId(99)],
            vec![
                (
                    TEXT,
                    CanonicalScalar::ucs_basic_text("graph graph").unwrap(),
                ),
                (X, CanonicalScalar::Int(0)),
            ],
        );
        batch.add_edge(EId(90), VId(1), VId(90), vec![]);
        batch.add_edge(EId(91), VId(90), VId(3), vec![]);
    }
    db.write(cx, batch).await.unwrap();
    if hidden {
        let mut shortcut = WriteBatch::new(RelationId(99));
        shortcut.add_edge(EId(92), VId(1), VId(3), vec![]);
        db.write(cx, shortcut).await.unwrap();
    }
    db
}

/// Construct the bound execution value directly for source-work controls;
/// public text/parameter binding and Warden delivery are exercised below.
fn search(vector: bool, text: bool) -> HybridSearch<'static> {
    let mut options = Options::text(TEXT);
    options.vertex_label = Some(LabelId(1));
    options.projection.vector = vec![X];
    options.index.vector = Some(HnswConfig::new(1, DistanceMetric::SquaredEuclidean));
    let profile = if vector || text {
        ExactRrfProfile::new(60, u16::from(vector), u16::from(text)).unwrap()
    } else {
        GraphHybridQuery::graph_only(1, 1, 100, 60)
            .unwrap()
            .retrieval
            .profile
    };
    HybridSearch {
        options,
        text: "graph".into(),
        text_mode: TextMatch::Any,
        boolean_text: None,
        vector: vec![0.0],
        vector_mode: VectorSearch::Exact,
        k: 1,
        candidates: 1,
        profile,
        seeds: vec![VId(1)],
        relation: None,
        direction: ExpansionDirection::Outgoing,
        max_hops: 2,
        include_seeds: false,
        graph_candidates: 1,
        graph_weight: 100,
        outputs: vec![0, 7, 2, 3],
        graph_access: GraphAccess::Indexed,
    }
}

fn execute(
    search: &HybridSearch<'_>,
    db: &Database<MemVfs>,
    eligible: Option<&[GraphValue]>,
    work: &RefCell<impl WorkControl>,
) -> Result<(Vec<GraphHybridHit>, u64), BeaconError> {
    search.execute_filtered(
        eligible,
        policy(),
        &db.snapshot,
        db.frontier().unwrap(),
        work,
        None,
        Scan::Metered,
        |_| Ok(true),
        |_| true,
        |_| true,
        |_| true,
    )
}

#[test]
fn native_stage_ignores_disconnected_incidence_for_all_modality_combinations() {
    let ((), report) = run_async_under_lab(0xbeac_3701, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let sparse = fixture(&c.commit(), 0, false).await;
        let dense = fixture(&c.commit(), 1024, false).await;
        let eligible = [GraphValue::Vertex(VId(3))];
        for (vector, text) in [(false, false), (false, true), (true, false), (true, true)] {
            let search = search(vector, text);
            let work = RefCell::new(WorkBudget::new(1_000_000));
            let (expected, scratch) = execute(&search, &sparse, Some(&eligible), &work).unwrap();
            let spent = 1_000_000 - work.into_inner().remaining();
            assert_eq!(scratch, 1);
            assert_eq!(expected.len(), 1);
            let hit = &expected[0];
            assert_eq!(hit.id, VId(3));
            assert_eq!(hit.graph_hops, Some(2));
            assert_eq!(hit.graph_rank.map(|rank| rank.get()), Some(1));
            assert_eq!(hit.vector_rank.map(|rank| rank.get()), vector.then_some(1));
            assert_eq!(hit.text_rank.map(|rank| rank.get()), text.then_some(1));
            // The exact allowance from the sparse source also admits the
            // graph containing 1024 unreachable edges. No elapsed-time claim.
            let work = RefCell::new(WorkBudget::new(spent));
            assert_eq!(
                execute(&search, &dense, Some(&eligible), &work).unwrap().0,
                expected
            );
            assert_eq!(work.into_inner().remaining(), 0);
            let short = RefCell::new(WorkBudget::new(spent - 1));
            assert!(matches!(
                execute(&search, &dense, Some(&eligible), &short),
                Err(BeaconError::WorkBudgetExceeded)
            ));
            // Mutation control: selecting the old whole-graph execution body
            // must not fit that same allowance, even though its answer agrees.
            let work = RefCell::new(WorkBudget::new(spent));
            let control = crate::query::beacon::graph::evaluate_filtered(
                &dense.snapshot,
                dense.frontier().unwrap(),
                &search.options,
                search.query(),
                search.expansion(),
                &work,
                Scan::Metered,
                |_| Ok(true),
                |_| true,
                |_| true,
                |_| true,
                || Ok(()),
                |id| id == VId(3),
            );
            assert!(matches!(control, Err(BeaconError::WorkBudgetExceeded)));
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Property, "body") => Some(GraphSymbol::Property(TEXT)),
        (GraphSymbolKind::Property, "x") => Some(GraphSymbol::Property(X)),
        _ => None,
    }
}

fn statement(modalities: &str) -> String {
    format!(
        "CALL hybrid.search({modalities} seeds => [1], max_hops => 2, \
        eligible => $eligible, k => 1, candidates => 1, graph_candidates => 1, \
        graph_weight => 100) YIELD node, graph_hops, vector_rank, text_rank \
        RETURN node.x AS x, graph_hops, vector_rank, text_rank"
    )
}

fn params(ids: &[i64]) -> GqlParameters {
    GqlParameters::new()
        .with_list(
            "eligible",
            ids.iter()
                .map(|id| GraphValue::Scalar(CanonicalScalar::Int(*id)))
                .collect(),
        )
        .unwrap()
}

fn rows(result: QueryResult) -> Vec<Vec<QueryValue>> {
    match result {
        QueryResult::Rows { rows, .. } => rows,
        _ => panic!("hybrid read returned a write"),
    }
}

fn expected(vector: bool, text: bool) -> Vec<Vec<QueryValue>> {
    vec![
        vec![Some(3), Some(2), vector.then_some(1), text.then_some(1)]
            .into_iter()
            .map(|v| {
                QueryValue::Value(GraphValue::Scalar(
                    v.map_or(CanonicalScalar::Null, CanonicalScalar::Int),
                ))
            })
            .collect(),
    ]
}

#[test]
fn query_and_authorized_prepared_calls_share_filtered_indexed_semantics() {
    let ((), report) = run_async_under_lab(0xbeac_3702, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let clean = fixture(&c.commit(), 16, false).await;
        let full = fixture(&c.commit(), 16, true).await;
        let authority = Authority::new(
            AuthKey::from_seed(3702),
            NS,
            "native-hybrid",
            SchemaEpoch(0),
            1,
        )
        .unwrap();
        let mut grant = Grant::read_only(
            "main",
            1000,
            QueryLimits {
                max_nodes: 1000,
                max_work: 10_000_000,
                max_rows: 10,
            },
        );
        grant.labels = Scope::only([LabelId(1)]);
        grant.relations = Scope::only([R]);
        grant.properties = Scope::only([TEXT, X]);
        let token = authority.issue_at(&grant, 100).unwrap();
        let mut session = full
            .authorized_read_session(
                &c.query(),
                &authority,
                &token,
                "main",
                symbols,
                policy(),
                || 100,
            )
            .unwrap();
        for (modalities, vector, text) in [
            ("", false, false),
            ("text => 'graph', text_property => 'body',", false, true),
            ("vector => [0], vector_properties => ['x'],", true, false),
            (
                "text => 'graph', text_property => 'body', vector => [0], vector_properties => ['x'],",
                true,
                true,
            ),
        ] {
            let statement = statement(modalities);
            assert_eq!(
                rows(
                    clean
                        .query(&c.query(), &statement, &params(&[3]), symbols, policy())
                        .unwrap()
                ),
                expected(vector, text)
            );
            let prepared = session
                .prepare(&c.query(), &statement, &params(&[3]))
                .unwrap();
            assert_eq!(
                rows(
                    session
                        .execute(&c.query(), &prepared, &params(&[90, 3, 3]))
                        .unwrap()
                ),
                expected(vector, text)
            );
            assert!(
                rows(
                    session
                        .execute(&c.query(), &prepared, &params(&[]))
                        .unwrap()
                )
                .is_empty()
            );
            assert!(
                session
                    .execute(&c.query(), &prepared, &params(&[-1]))
                    .is_err()
            );
            assert_eq!(
                rows(
                    session
                        .execute(&c.query(), &prepared, &params(&[3]))
                        .unwrap()
                ),
                expected(vector, text)
            );
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn authorized_native_pin_keeps_historical_edges_but_checks_live_expiry() {
    let ((), report) = run_async_under_lab(0xbeac_3703, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let mut db = fixture(&c.commit(), 0, false).await;
        let authority = Authority::new(
            AuthKey::from_seed(3703),
            NS,
            "native-hybrid",
            SchemaEpoch(0),
            1,
        )
        .unwrap();
        let mut grant = Grant::read_only(
            "main",
            1000,
            QueryLimits {
                max_nodes: 1000,
                max_work: 10_000_000,
                max_rows: 10,
            },
        );
        grant.labels = Scope::only([LabelId(1)]);
        grant.relations = Scope::only([R]);
        grant.properties = Scope::only([TEXT, X]);
        let token = authority.issue_at(&grant, 100).unwrap();
        let now = std::sync::atomic::AtomicU64::new(100);
        let mut session = db
            .authorized_read_session(
                &c.query(),
                &authority,
                &token,
                "main",
                symbols,
                policy(),
                || now.load(std::sync::atomic::Ordering::Relaxed),
            )
            .unwrap();
        let text = statement("");
        let parameters = params(&[3]);
        let prepared = session.prepare(&c.query(), &text, &parameters).unwrap();
        let mut changes = WriteBatch::new(R);
        changes.delete_edge(EId(2));
        changes.set_vertex_property(VId(3), X, Some(CanonicalScalar::Int(33)));
        db.write(&c.commit(), changes).await.unwrap();
        db.compact(&c.commit()).await.unwrap();
        assert!(
            rows(
                db.query(&c.query(), &text, &parameters, symbols, policy())
                    .unwrap()
            )
            .is_empty()
        );
        drop(db);
        assert_eq!(
            rows(session.execute(&c.query(), &prepared, &parameters).unwrap()),
            expected(false, false)
        );
        now.store(1001, std::sync::atomic::Ordering::Relaxed);
        assert!(matches!(
            session.execute(&c.query(), &prepared, &parameters),
            Err(crate::QueryError::Authorization(
                fgdb_warden::Error::Expired
            ))
        ));
        assert!(session.is_closed());
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn every_native_indexed_checkpoint_can_cancel_even_when_filter_rejects_all() {
    struct Cut {
        calls: usize,
        stop: usize,
    }
    impl WorkControl for Cut {
        fn charge(&mut self, _: usize) -> Result<(), BeaconError> {
            if self.calls == self.stop {
                return Err(BeaconError::Cancelled);
            }
            self.calls += 1;
            if self.calls == self.stop {
                Err(BeaconError::Cancelled)
            } else {
                Ok(())
            }
        }
    }
    let ((), report) = run_async_under_lab(0xbeac_3704, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let db = fixture(&c.commit(), 0, false).await;
        let selected = [GraphValue::Vertex(VId(3))];
        for modalities in [(false, false), (true, true)] {
            let search = search(modalities.0, modalities.1);
            for eligible in [&[][..], &selected[..]] {
                let work = RefCell::new(Cut {
                    calls: 0,
                    stop: usize::MAX,
                });
                let rows = execute(&search, &db, Some(eligible), &work).unwrap().0;
                assert_eq!(rows.len(), usize::from(!eligible.is_empty()));
                let calls = work.into_inner().calls;
                for stop in 1..=calls {
                    let work = RefCell::new(Cut { calls: 0, stop });
                    assert!(
                        matches!(
                            execute(&search, &db, Some(eligible), &work),
                            Err(BeaconError::Cancelled)
                        ),
                        "cut {stop}"
                    );
                    assert_eq!(work.into_inner().calls, stop);
                }
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

fn cold_view(db: &Database<MemVfs>) -> crate::EmbeddedReadView {
    crate::EmbeddedReadView {
        snapshot: std::sync::Arc::clone(&db.snapshot),
        namespace: db.keys.namespace,
        beacon_indexes: Default::default(),
        statement_clock: db.statement_clock.clone(),
        read_meter: std::sync::Arc::clone(&db.read_meter),
    }
}

#[test]
fn current_text_call_reuses_registered_corpus_with_measured_probe_allowance() {
    let ((), report) = run_async_under_lab(0xbeac_3710, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let mut db =
            Database::open_memory(&c.commit(), DatabaseKeys::new([0x73; 32], NS, [0x75; 32]))
                .await
                .unwrap();
        let mut batch = WriteBatch::new(R);
        for id in 0..512 {
            batch.create_vertex(
                VId(id as u128),
                vec![LabelId(1)],
                vec![
                    (
                        TEXT,
                        CanonicalScalar::ucs_basic_text(if id == 0 {
                            "needle background"
                        } else {
                            "background"
                        })
                        .unwrap(),
                    ),
                    (X, CanonicalScalar::Int(id as i64)),
                ],
            );
        }
        db.write(&c.commit(), batch).await.unwrap();
        let statement = "CALL hybrid.search(text => 'needle', text_property => 'body', \
            candidates => 1, k => 1) YIELD node, score, text_rank, text_score \
            RETURN node.x AS x, score, text_rank, text_score";
        let params = GqlParameters::new();
        let crate::PreparedNativeRead::Set(prepared) =
            crate::PreparedNativeRead::prepare(statement, &params, symbols).unwrap()
        else {
            panic!("hybrid CALL must prepare as a relational source");
        };
        let bound = prepared.bind_parameters(&params).unwrap();
        let cold = db
            .execute_graph_set_governed(&c.query(), &bound, policy())
            .unwrap();
        assert_eq!(cold.value.len(), 1);
        // The unregistered CALL admits the 512-vertex corpus it builds over;
        // the implied MATCH (node) reads only the one returned vertex, by
        // point lookup (fgdb-2acff), not a second scan of all 512.
        assert_eq!(cold.rows.snapshot_records, 513);
        let expected = rows(
            db.query(&c.query(), statement, &params, symbols, policy())
                .unwrap(),
        );
        let cold_source = cold_view(&db);
        db.register_beacon_index(
            &c.query(),
            &Options::text(TEXT),
            fgdb_beacon::read::ReadPolicy::default(),
        )
        .unwrap();
        let warm = db
            .execute_graph_set_governed(&c.query(), &bound, policy())
            .unwrap();
        assert_eq!(warm.value, cold.value);
        // The registered index admits no corpus record. The one record is the
        // k = 1 returned vertex whose node.x the RETURN reads: no vertex
        // corpus is revisited (acceptance: O(candidates + k), not O(N)).
        assert_eq!(
            warm.rows.snapshot_records, 1,
            "no vertex corpus is revisited"
        );
        assert!(warm.evaluator.work_units < cold.evaluator.work_units);
        let mut tight = policy();
        tight.evaluator.max_work_units = warm.evaluator.work_units;
        for _ in 0..2 {
            let repeated = db
                .execute_graph_set_governed(&c.query(), &bound, tight)
                .unwrap();
            assert_eq!(repeated.value, warm.value);
            assert_eq!(repeated.evaluator.work_units, warm.evaluator.work_units);
            assert_eq!(
                rows(
                    db.query(&c.query(), statement, &params, symbols, tight)
                        .unwrap()
                ),
                expected
            );
        }
        // Retain the independent source before registration. A newly
        // acquired read view shares the same immutable query-only pins.
        assert!(
            cold_source
                .execute_graph_set_governed(&c.query(), &bound, tight)
                .is_err()
        );
        assert_eq!(
            db.read_session()
                .unwrap()
                .execute_graph_set_governed(&c.query(), &bound, tight)
                .unwrap(),
            warm,
        );
        assert_eq!(c.outstanding_obligations(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn identity_seeded_call_root_reads_only_the_returned_vertices() {
    // fgdb-2acff: the implied MATCH (node) of `YIELD node ... RETURN node.x`
    // admits each returned vertex by point lookup instead of scanning all.
    let ((), report) = run_async_under_lab(0xbeac_2acf, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let mut db =
            Database::open_memory(&c.commit(), DatabaseKeys::new([0x73; 32], NS, [0x75; 32]))
                .await
                .unwrap();
        let mut batch = WriteBatch::new(R);
        for id in 0..64_i64 {
            let text = if matches!(id, 5 | 17 | 40) {
                "needle background"
            } else {
                "background"
            };
            batch.create_vertex(
                VId(id as u128),
                vec![LabelId(1)],
                vec![
                    (TEXT, CanonicalScalar::ucs_basic_text(text).unwrap()),
                    (X, CanonicalScalar::Int(id * 10)),
                ],
            );
        }
        db.write(&c.commit(), batch).await.unwrap();
        db.register_beacon_index(
            &c.query(),
            &Options::text(TEXT),
            fgdb_beacon::read::ReadPolicy::default(),
        )
        .unwrap();
        let params = GqlParameters::new();
        let statement = "CALL hybrid.search(text => 'needle', text_property => 'body', \
            candidates => 3, k => 3) YIELD node RETURN node.x AS x";
        let crate::PreparedNativeRead::Set(prepared) =
            crate::PreparedNativeRead::prepare(statement, &params, symbols).unwrap()
        else {
            panic!("hybrid CALL must prepare as a relational source");
        };
        let bound = prepared.bind_parameters(&params).unwrap();
        let result = db
            .execute_graph_set_governed(&c.query(), &bound, policy())
            .unwrap();
        let mut found: Vec<i64> = result
            .value
            .iter()
            .map(|row| match &row.values()[0] {
                GraphValue::Scalar(CanonicalScalar::Int(x)) => *x,
                _ => panic!("node.x is an integer"),
            })
            .collect();
        found.sort_unstable();
        assert_eq!(found, [50, 170, 400]);
        // The three hits, nothing of the other 61 vertices.
        assert_eq!(result.rows.snapshot_records, 3);
        // A two-record allowance cannot admit three hits: the seeded root
        // still charges each record it reads.
        let mut tight = policy();
        tight.rows = fgdb_gql::GqlExecutionBudget::new(2, 100);
        assert!(
            db.execute_graph_set_governed(&c.query(), &bound, tight)
                .is_err()
        );
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn identity_seeded_call_root_expands_only_from_the_returned_vertices() {
    // fgdb-2acff: `YIELD node MATCH (node)-[:R]->(m)` walks from the hits'
    // closure instead of admitting every vertex and edge.
    let ((), report) = run_async_under_lab(0xbeac_2ad0, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let mut db =
            Database::open_memory(&c.commit(), DatabaseKeys::new([0x73; 32], NS, [0x75; 32]))
                .await
                .unwrap();
        let mut batch = WriteBatch::new(R);
        for id in 0..64_i64 {
            let text = if matches!(id, 5 | 17) {
                "needle background"
            } else {
                "background"
            };
            batch.create_vertex(
                VId(id as u128),
                vec![LabelId(1)],
                vec![
                    (TEXT, CanonicalScalar::ucs_basic_text(text).unwrap()),
                    (X, CanonicalScalar::Int(id * 10)),
                ],
            );
        }
        // A chain 0 -> 1 -> ... -> 63: each hit has exactly one R successor.
        for id in 0..63_u128 {
            batch.add_edge(EId(id), VId(id), VId(id + 1), vec![]);
        }
        db.write(&c.commit(), batch).await.unwrap();
        db.register_beacon_index(
            &c.query(),
            &Options::text(TEXT),
            fgdb_beacon::read::ReadPolicy::default(),
        )
        .unwrap();
        let params = GqlParameters::new();
        let statement = "CALL hybrid.search(text => 'needle', text_property => 'body', \
            candidates => 2, k => 2) YIELD node MATCH (node)-[:R]->(m) RETURN m.x AS x";
        let crate::PreparedNativeRead::Set(prepared) =
            crate::PreparedNativeRead::prepare(statement, &params, maintained_graph_symbols)
                .unwrap()
        else {
            panic!("hybrid CALL must prepare as a relational source");
        };
        let bound = prepared.bind_parameters(&params).unwrap();
        let result = db
            .execute_graph_set_governed(&c.query(), &bound, policy())
            .unwrap();
        let mut found: Vec<i64> = result
            .value
            .iter()
            .map(|row| match &row.values()[0] {
                GraphValue::Scalar(CanonicalScalar::Int(x)) => *x,
                _ => panic!("m.x is an integer"),
            })
            .collect();
        found.sort_unstable();
        assert_eq!(found, [60, 180]);
        // The one-hop pattern is edge-rooted: the seeds' adjacency admits
        // the two R edges leaving the hits, and their endpoint rows hydrate
        // without a record, as for a predicate-bound edge root. The scan
        // admitted all 63 edges.
        assert_eq!(result.rows.snapshot_records, 2);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

fn unseeded_aggregate(
    db: &Database<MemVfs>,
    cx: &QueryCx,
    query: &fgdb_gql::PreparedGraphSetAggregate,
    as_of: CommitSeq,
    allowance: GqlQueryPolicy,
) -> Result<
    GqlQueryExecution<fgdb_gql::GraphAggregateRow>,
    GqlQueryError<fgdb_gql::GraphAggregateError<GqlError>, Cancel>,
> {
    // Keep the actual incumbent host live in this invocation: the same CALL,
    // index, snapshot and aggregate, with the ordinary full pattern reader.
    cx.with_restriction(|| {
        query.execute_governed_with_elements(
            allowance,
            |pattern, remaining| {
                db.execute_graph_pattern_governed_at(cx, pattern, as_of, remaining)
            },
            |call, arguments, remaining| {
                assert!(crate::query::is_hybrid(call));
                crate::query::hybrid_procedure_with_registry(
                    &db.snapshot,
                    Some(db.maintained_beacon.query_indexes()),
                    as_of,
                    call,
                    arguments,
                    remaining,
                    cx,
                )
            },
            |element, key| crate::gql_exec::element_property_at(db, element, key, as_of),
            || cx.checkpoint(),
        )
    })
}

#[test]
fn terminal_call_aggregates_preserve_bags_order_and_pages_without_a_corpus_rescan() {
    let ((), report) = run_async_under_lab(0xbeac_2ad1, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let mut db =
            Database::open_memory(&c.commit(), DatabaseKeys::new([0x73; 32], NS, [0x75; 32]))
                .await
                .unwrap();
        let mut batch = WriteBatch::new(R);
        for id in 0..64_i64 {
            batch.create_vertex(
                VId(id as u128),
                vec![LabelId(1)],
                vec![
                    (
                        TEXT,
                        CanonicalScalar::ucs_basic_text(if matches!(id, 5 | 17 | 40) {
                            "needle background"
                        } else {
                            "background"
                        })
                        .unwrap(),
                    ),
                    (X, CanonicalScalar::Int(id * 10)),
                ],
            );
        }
        db.write(&c.commit(), batch).await.unwrap();
        db.register_beacon_index(
            &c.query(),
            &Options::text(TEXT),
            fgdb_beacon::read::ReadPolicy::default(),
        )
        .unwrap();
        let basis = db.frontier().unwrap();
        let pinned = db.read_session().unwrap();
        let parameters = GqlParameters::new();
        let prefix = "CALL hybrid.search(text => 'needle', text_property => 'body', \
            candidates => 3, k => 3) YIELD node ";
        for (suffix, graph_input) in [
            ("MATCH (node) RETURN COUNT(*) AS n", true),
            ("RETURN COUNT(node.x) AS n", true),
            ("RETURN SUM(node.x) AS total, COLLECT(node.x) AS xs", true),
            (
                "UNWIND [1, 1] AS duplicate RETURN COUNT(node.x) AS n, COLLECT(node.x) AS xs",
                true,
            ),
            (
                "WITH node.x AS x WHERE x > 50 RETURN COUNT(*) AS n, COLLECT(x) AS xs",
                true,
            ),
            (
                "WITH node.x AS x ORDER BY x DESC SKIP 1 LIMIT 1 RETURN COUNT(*) AS n, SUM(x) AS total",
                true,
            ),
            ("RETURN node.x AS x, COUNT(*) AS n ORDER BY x", true),
            ("RETURN COUNT(node.x) AS n LIMIT 0", true),
            ("UNWIND [1, 1] AS duplicate RETURN COUNT(*) AS n", false),
        ] {
            let statement = format!("{prefix}{suffix}");
            let crate::PreparedNativeRead::PipelineAggregate(prepared) =
                crate::PreparedNativeRead::prepare(&statement, &parameters, symbols).unwrap()
            else {
                panic!("CALL aggregate must retain its relational input: {statement}");
            };
            let bound = prepared.bind_relation_parameters(&parameters).unwrap();
            // A terminal node.x demand implies MATCH (node), including after
            // the leading UNWIND. COUNT(*) over the duplicate bag has no
            // element demand and keeps the genuine singleton source.
            assert_eq!(prepared.graph_source_count(), usize::from(graph_input));
            let incumbent = unseeded_aggregate(&db, &c.query(), &bound, basis, policy()).unwrap();
            let actual = db
                .execute_graph_set_aggregate_governed(&c.query(), &bound, policy())
                .unwrap();
            assert_eq!(actual.value, incumbent.value, "{statement}");
            if suffix.starts_with("UNWIND") {
                assert_eq!(actual.value[0].values()[0].as_count(), Some(6));
            }
            assert_eq!(actual.rows.result_rows, incumbent.rows.result_rows);
            assert_eq!(
                incumbent.rows.snapshot_records,
                if graph_input { 64 } else { 0 },
                "{statement}"
            );
            assert_eq!(
                actual.rows.snapshot_records,
                if graph_input { 3 } else { 0 },
                "{statement}"
            );
            if graph_input {
                assert!(actual.evaluator.work_units < incumbent.evaluator.work_units);
            } else {
                assert_eq!(actual, incumbent, "no graph-source speedup is claimed");
            }
            let mut exact = policy();
            exact.rows = fgdb_gql::GqlExecutionBudget::new(if graph_input { 3 } else { 0 }, 100);
            exact.evaluator = fgdb_gql::GlaExecutionLimits::new(
                actual.evaluator.work_units,
                actual.evaluator.scratch_entries,
            );
            assert_eq!(
                db.execute_graph_set_aggregate_governed(&c.query(), &bound, exact)
                    .unwrap(),
                actual,
            );
            assert_eq!(
                pinned
                    .execute_graph_set_aggregate_governed(&c.query(), &bound, exact)
                    .unwrap(),
                actual,
            );
            if graph_input {
                assert!(unseeded_aggregate(&db, &c.query(), &bound, basis, exact).is_err());
            } else {
                assert_eq!(
                    unseeded_aggregate(&db, &c.query(), &bound, basis, exact).unwrap(),
                    actual
                );
            }
            exact.rows = if graph_input {
                fgdb_gql::GqlExecutionBudget::new(2, 100)
            } else {
                // A source-free result still owns its final row allowance.
                fgdb_gql::GqlExecutionBudget::new(0, 0)
            };
            assert!(
                db.execute_graph_set_aggregate_governed(&c.query(), &bound, exact)
                    .is_err(),
                "even LIMIT 0 must admit all three source records: {statement}",
            );
        }

        let statement = format!("{prefix}RETURN SUM(node.x) AS total");
        let crate::PreparedNativeRead::PipelineAggregate(prepared) =
            crate::PreparedNativeRead::prepare(&statement, &parameters, symbols).unwrap()
        else {
            panic!("CALL aggregate must retain its relational input");
        };
        let bound = prepared.bind_relation_parameters(&parameters).unwrap();
        let before = db
            .execute_graph_set_aggregate_governed(&c.query(), &bound, policy())
            .unwrap();
        assert_eq!(before.value[0].values()[0].as_integer(), Some(620));
        let mut edit = WriteBatch::new(R);
        edit.set_vertex_property(VId(5), X, Some(CanonicalScalar::Int(5_000)));
        db.write(&c.commit(), edit).await.unwrap();
        assert_eq!(
            pinned
                .execute_graph_set_aggregate_governed(&c.query(), &bound, policy())
                .unwrap(),
            before,
        );
        assert_eq!(
            db.execute_graph_set_aggregate_governed_at(&c.query(), &bound, basis, policy())
                .unwrap()
                .value,
            before.value,
        );
        let current = db
            .execute_graph_set_aggregate_governed(&c.query(), &bound, policy())
            .unwrap();
        assert_eq!(current.value[0].values()[0].as_integer(), Some(5_570));
        assert_eq!(
            current.value,
            unseeded_aggregate(&db, &c.query(), &bound, db.frontier().unwrap(), policy())
                .unwrap()
                .value,
        );
        let empty = "CALL hybrid.search(text => 'absent', text_property => 'body', \
            candidates => 3, k => 3) YIELD node RETURN COUNT(node.x) AS n";
        let crate::PreparedNativeRead::PipelineAggregate(prepared) =
            crate::PreparedNativeRead::prepare(empty, &parameters, symbols).unwrap()
        else {
            panic!("empty CALL aggregate must retain its relational input");
        };
        let bound = prepared.bind_relation_parameters(&parameters).unwrap();
        let mut no_records = policy();
        no_records.rows = fgdb_gql::GqlExecutionBudget::new(0, 1);
        let empty = db
            .execute_graph_set_aggregate_governed(&c.query(), &bound, no_records)
            .unwrap();
        assert_eq!(empty.rows.snapshot_records, 0);
        assert_eq!(empty.value[0].values()[0].as_count(), Some(0));
        assert!(
            unseeded_aggregate(&db, &c.query(), &bound, db.frontier().unwrap(), no_records)
                .is_err()
        );
        assert_eq!(c.outstanding_obligations(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn registered_full_corpus_cannot_change_authorized_scores_or_unmask_properties() {
    let ((), report) = run_async_under_lab(0xbeac_3711, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let mut clean = fixture(&c.commit(), 0, false).await;
        let mut full = fixture(&c.commit(), 0, true).await;
        let mut definition = Options::text(TEXT);
        definition.projection.vector = vec![X];
        definition.index.vector = Some(HnswConfig::new(1, DistanceMetric::SquaredEuclidean));
        // No label selector: the maintained corpus includes the hidden row.
        // These are the same projections requested by the calls below.
        full.register_beacon_index(
            &c.query(),
            &definition,
            fgdb_beacon::read::ReadPolicy::default(),
        )
        .unwrap();
        let authority = Authority::new(
            AuthKey::from_seed(3711),
            NS,
            "maintained-hybrid",
            SchemaEpoch(0),
            1,
        )
        .unwrap();
        let mut grant = Grant::read_only(
            "main",
            1000,
            QueryLimits {
                max_nodes: 1000,
                max_work: 10_000_000,
                max_rows: 10,
            },
        );
        grant.labels = Scope::only([LabelId(1)]);
        grant.relations = Scope::only([R]);
        grant.properties = Scope::only([TEXT, X]);
        let token = authority.issue_at(&grant, 100).unwrap();
        let mut session = full
            .authorized_read_session(
                &c.query(),
                &authority,
                &token,
                "main",
                symbols,
                policy(),
                || 100,
            )
            .unwrap();
        let call = |modalities: &str| {
            format!(
                "CALL hybrid.search({modalities} eligible => $eligible, candidates => 1, k => 1) \
             YIELD node, score, vector_rank, text_rank, vector_distance, text_score \
             RETURN node.x AS x, score, vector_rank, text_rank, vector_distance, text_score"
            )
        };
        for (modalities, has_text) in [
            ("text => 'graph', text_property => 'body',", true),
            ("vector => [0], vector_properties => ['x'],", false),
            (
                "text => 'graph', text_property => 'body', vector => [0], vector_properties => ['x'],",
                true,
            ),
        ] {
            let statement = call(modalities);
            let expected = rows(
                clean
                    .query(&c.query(), &statement, &params(&[3]), symbols, policy())
                    .unwrap(),
            );
            assert_eq!(expected.len(), 1);
            let prepared = session
                .prepare(&c.query(), &statement, &params(&[90, 3]))
                .unwrap();
            assert_eq!(
                rows(
                    session
                        .execute(&c.query(), &prepared, &params(&[90, 3]))
                        .unwrap()
                ),
                expected
            );
            if has_text {
                // A post-filtered global corpus has different BM25 statistics
                // despite selecting the same visible endpoint. This mutation
                // control makes the authorization comparison non-vacuous.
                assert_ne!(
                    rows(
                        full.query(&c.query(), &statement, &params(&[3]), symbols, policy(),)
                            .unwrap()
                    ),
                    expected
                );
            }
        }
        drop(session);

        let mut remove = WriteBatch::new(R);
        for id in [1, 2, 3, 9] {
            remove.set_vertex_property(VId(id), TEXT, None);
        }
        clean.write(&c.commit(), remove).await.unwrap();
        grant.properties = Scope::only([X]);
        let token = authority.issue_at(&grant, 100).unwrap();
        let mut session = full
            .authorized_read_session(
                &c.query(),
                &authority,
                &token,
                "main",
                symbols,
                policy(),
                || 100,
            )
            .unwrap();
        let statement = call(
            "text => 'graph', text_property => 'body', vector => [0], vector_properties => ['x'],",
        );
        let expected = rows(
            clean
                .query(&c.query(), &statement, &params(&[3]), symbols, policy())
                .unwrap(),
        );
        let prepared = session
            .prepare(&c.query(), &statement, &params(&[90, 3]))
            .unwrap();
        assert_eq!(
            rows(
                session
                    .execute(&c.query(), &prepared, &params(&[90, 3]))
                    .unwrap()
            ),
            expected,
            "the maintained text lane cannot supply a masked property"
        );
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

fn maintained_graph_symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Label, "Doc") => Some(GraphSymbol::Label(LabelId(1))),
        (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(R)),
        _ => symbols(kind, name),
    }
}

const MAINTAINED_GRAPH_CALL: &str = "CALL hybrid.search(text => 'graph', text_property => 'body', \
     vector => [0], vector_properties => ['x'], label => 'Doc', \
     seeds => [1], relation => 'R', max_hops => 2, eligible => $eligible, \
     candidates => 1, graph_candidates => 1, graph_weight => 100, k => 1) \
     YIELD node, score, vector_rank, text_rank, graph_rank, graph_hops, vector_distance, text_score \
     RETURN node.x AS x, score, vector_rank, text_rank, graph_rank, graph_hops, vector_distance, text_score";

#[test]
fn authorized_graph_calls_reuse_lanes_but_retain_graph_admission_and_masking() {
    let ((), report) = run_async_under_lab(0xbeac_3714, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let query = c.query();
        let mut db =
            Database::open_memory(&c.commit(), DatabaseKeys::new([0x73; 32], NS, [0x75; 32]))
                .await
                .unwrap();
        let mut batch = WriteBatch::new(R);
        for id in 1..=128_i64 {
            batch.create_vertex(
                VId(id as u128),
                vec![LabelId(if id == 128 { 99 } else { 1 })],
                vec![
                    (
                        TEXT,
                        CanonicalScalar::ucs_basic_text(if id == 128 {
                            "graph graph secret"
                        } else {
                            "graph"
                        })
                        .unwrap(),
                    ),
                    (X, CanonicalScalar::Int(id)),
                ],
            );
        }
        batch.add_edge(EId(1), VId(1), VId(2), vec![]);
        batch.add_edge(EId(2), VId(2), VId(3), vec![]);
        db.write(&c.commit(), batch).await.unwrap();
        let mut definition = Options::text(TEXT);
        definition.projection.vector = vec![X];
        definition.index.vector = Some(HnswConfig::new(1, DistanceMetric::SquaredEuclidean));
        let handle = db
            .register_beacon_index(
                &query,
                &definition,
                fgdb_beacon::read::ReadPolicy::default(),
            )
            .unwrap();
        let retained_cold = cold_view(&db);
        let retained_warm = db.read_session().unwrap();
        let authority = Authority::new(
            AuthKey::from_seed(3714),
            NS,
            "maintained-graph-call",
            SchemaEpoch(0),
            1,
        )
        .unwrap();
        let mut grant = Grant::read_only(
            "main",
            1000,
            QueryLimits {
                max_nodes: 1000,
                max_work: 10_000_000,
                max_rows: 10,
            },
        );
        grant.labels = Scope::All;
        grant.relations = Scope::All;
        grant.properties = Scope::All;
        let parameters = params(&[3]);
        let call = |modalities: &str| {
            format!(
                "CALL hybrid.search({modalities} seeds => [1], max_hops => 2, \
                 eligible => $eligible, k => 1, candidates => 1, graph_candidates => 1, \
                 graph_weight => 100) \
                 YIELD node, graph_hops, vector_rank, text_rank, score, text_score \
                 RETURN node.x AS x, graph_hops, vector_rank, text_rank, score, text_score"
            )
        };
        let run = |view: &crate::EmbeddedReadView, grant: &Grant, text: &str| {
            // Deterministic live-clock checkpoints, not elapsed time or a
            // benchmark's operation-count/performance metric.
            let samples = Cell::new(0_usize);
            let token = authority.issue_at(grant, 100).unwrap();
            let mut session = view.authorized_read_session(
                &query,
                &authority,
                &token,
                "main",
                symbols,
                policy(),
                || {
                    samples.set(samples.get() + 1);
                    100
                },
            )?;
            let prepared = session.prepare(&query, text, &parameters)?;
            let result = session.execute(&query, &prepared, &parameters)?;
            Ok::<_, QueryError>((rows(result), samples.get()))
        };
        for hops in [2_i64, 1] {
            let cold = cold_view(&db);
            let warm = db.read_session().unwrap();
            // Preserve the original default-Demand positive case as well as
            // the explicit Indexed control below; neither profile may lose
            // the requested endpoint when the current topology changes.
            let default_demand = call("");
            let (default_cold, _) = run(&cold, &grant, &default_demand).unwrap();
            let (default_warm, _) = run(&warm, &grant, &default_demand).unwrap();
            assert_eq!(default_warm, default_cold);
            let mut default_prefix = expected(false, false);
            default_prefix[0][1] =
                QueryValue::Value(GraphValue::Scalar(CanonicalScalar::Int(hops)));
            assert_eq!(
                default_warm
                    .iter()
                    .map(|row| row[..4].to_vec())
                    .collect::<Vec<_>>(),
                default_prefix,
                "default Demand: current hops={hops}, statement={default_demand}",
            );
            for (modalities, vector, text) in [
                // Mixed retrieval retains its real indexed default. Graph-
                // only defaults to Demand, so select Indexed explicitly when
                // checking this profile's complete-population admission.
                ("graph_access => 'indexed',", false, false),
                ("text => 'graph', text_property => 'body',", false, true),
                ("vector => [0], vector_properties => ['x'],", true, false),
                (
                    "text => 'graph', text_property => 'body', vector => [0], vector_properties => ['x'],",
                    true,
                    true,
                ),
            ] {
                let statement = call(modalities);
                let (incumbent, cold_samples) = run(&cold, &grant, &statement).unwrap();
                let (actual, warm_samples) = run(&warm, &grant, &statement).unwrap();
                assert_eq!(actual, incumbent, "complete scores and ranks: {statement}");
                let mut prefix = expected(vector, text);
                prefix[0][1] = QueryValue::Value(GraphValue::Scalar(CanonicalScalar::Int(hops)));
                assert_eq!(
                    actual
                        .iter()
                        .map(|row| row[..4].to_vec())
                        .collect::<Vec<_>>(),
                    prefix,
                    "current hops={hops}, statement={statement}",
                );
                if vector || text {
                    assert!(
                        warm_samples < cold_samples,
                        "maintained lanes must avoid rebuilding: warm checkpoints={warm_samples}, cold={cold_samples}"
                    );
                } else {
                    assert_eq!(
                        warm_samples, cold_samples,
                        "graph-only execution has no index to reuse"
                    );
                }
                for mask_property in [false, true] {
                    let mut restricted = grant.clone();
                    if mask_property {
                        restricted.properties = Scope::only([X]);
                    } else {
                        restricted.labels = Scope::only([LabelId(1)]);
                    }
                    assert_eq!(
                        run(&warm, &restricted, &statement).unwrap(),
                        run(&cold, &restricted, &statement).unwrap(),
                        "masked execution must not inspect the global registry",
                    );
                }
                let mut short = grant.clone();
                short.limits.max_nodes = 127;
                assert!(run(&cold, &short, &statement).is_err());
                assert!(
                    run(&warm, &short, &statement).is_err(),
                    "registration does not bypass the complete graph population",
                );
            }
            if hops == 2 {
                let mut shortcut = WriteBatch::new(R);
                shortcut.add_edge(EId(3), VId(1), VId(3), vec![]);
                db.write(&c.commit(), shortcut).await.unwrap();
                let status = db.beacon_index_status(&query, &handle).unwrap();
                assert_eq!(status.source_sequence, db.frontier().unwrap());
                assert_eq!(status.last_refresh.touched_vertices, 0);
                assert!(status.failure.is_none());
            }
        }
        let statement = call(
            "text => 'graph', text_property => 'body', vector => [0], vector_properties => ['x'],",
        );
        let (historical, _) = run(&retained_warm, &grant, &statement).unwrap();
        assert_eq!(
            historical,
            run(&retained_cold, &grant, &statement).unwrap().0
        );
        assert_eq!(
            historical[0][1],
            QueryValue::Value(GraphValue::Scalar(CanonicalScalar::Int(2))),
        );
        assert_eq!(c.outstanding_obligations(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn maintained_indexed_graph_and_call_keep_exact_cut_and_expansion_semantics() {
    let ((), report) = run_async_under_lab(0xbeac_3712, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        for retain_graph in [false, true] {
            let mut db = fixture(&c.commit(), 8, false).await;
            let mut other = WriteBatch::new(RelationId(99));
            other.add_edge(EId(60), VId(1), VId(9), vec![]);
            db.write(&c.commit(), other).await.unwrap();
            let definition = search(true, true).options;
            if retain_graph {
                db.register_beacon_graph_index(
                    &c.query(),
                    &definition,
                    fgdb_beacon::read::ReadPolicy::default(),
                )
                .unwrap();
            } else {
                db.register_beacon_index(
                    &c.query(),
                    &definition,
                    fgdb_beacon::read::ReadPolicy::default(),
                )
                .unwrap();
            }
            let parameters = params(&[3]);
            let prepared = crate::PreparedNativeRead::prepare(
                MAINTAINED_GRAPH_CALL,
                &parameters,
                maintained_graph_symbols,
            )
            .unwrap();
            let compare = |db: &Database<MemVfs>| {
                let view = cold_view(db);
                for (vector, text) in [(false, false), (true, false), (false, true), (true, true)] {
                    for (direction, relation, hops) in [
                        (ExpansionDirection::Outgoing, Some(R), 2),
                        (ExpansionDirection::Undirected, None, 1),
                        (ExpansionDirection::Incoming, Some(R), 2),
                    ] {
                        let mut request = search(vector, text);
                        request.direction = direction;
                        request.relation = relation;
                        request.max_hops = hops;
                        let expected = view
                            .beacon_search_graph_indexed_filtered(
                                &c.query(),
                                &request.options,
                                request.query(),
                                request.expansion(),
                                |id| id == VId(3) || id == VId(9),
                            )
                            .unwrap();
                        assert_eq!(
                            db.beacon_search_graph_indexed_filtered(
                                &c.query(),
                                &request.options,
                                request.query(),
                                request.expansion(),
                                |id| id == VId(3) || id == VId(9),
                            )
                            .unwrap(),
                            expected,
                            "vector={vector}, text={text}, direction={direction:?}, relation={relation:?}",
                        );
                    }
                }
                assert_eq!(
                    rows(
                        db.query(
                            &c.query(),
                            MAINTAINED_GRAPH_CALL,
                            &parameters,
                            maintained_graph_symbols,
                            policy(),
                        )
                        .unwrap()
                    ),
                    rows(
                        prepared
                            .execute_in_view(&view, &c.query(), &parameters, policy())
                            .unwrap()
                    )
                );
            };
            compare(&db);
            let old = db.read_session().unwrap();
            let mut request = search(true, true);
            request.relation = Some(R);
            let historical = old
                .beacon_search_graph_indexed_filtered(
                    &c.query(),
                    &request.options,
                    request.query(),
                    request.expansion(),
                    |id| id == VId(3),
                )
                .unwrap();
            assert_eq!(historical.len(), 1);
            assert_eq!(historical[0].graph_hops, Some(2));

            let mut changes = WriteBatch::new(R);
            changes.delete_edge(EId(2));
            changes.add_edge(EId(50), VId(1), VId(3), vec![]);
            changes.set_vertex_property(VId(3), X, Some(CanonicalScalar::Int(30)));
            changes.set_vertex_property(
                VId(3),
                TEXT,
                Some(CanonicalScalar::ucs_basic_text("graph storage").unwrap()),
            );
            changes.set_vertex_label(VId(2), LabelId(1), false);
            db.write(&c.commit(), changes).await.unwrap();
            compare(&db);
            let mut historical_options = request.options.clone();
            historical_options.as_of = Some(old.frontier());
            assert_eq!(
                db.beacon_search_graph_indexed_filtered(
                    &c.query(),
                    &historical_options,
                    request.query(),
                    request.expansion(),
                    |id| id == VId(3),
                )
                .unwrap(),
                historical,
                "current maintained lanes must never join historical graph edges",
            );

            let mut changes = WriteBatch::new(R);
            changes.delete_vertex(VId(3));
            changes.add_edge(EId(51), VId(1), VId(9), vec![]);
            db.write(&c.commit(), changes).await.unwrap();
            compare(&db);
            db.compact(&c.commit()).await.unwrap();
            compare(&db);
        }
        assert_eq!(c.outstanding_obligations(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn maintained_indexed_graph_keeps_source_quotas_work_and_live_refusal() {
    use fgdb_beacon::read::ReadError as SearchError;
    use fgdb_types::context::SimulationCheckpointProbe;
    use std::sync::Arc;

    let ((), report) = run_async_under_lab(0xbeac_3713, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let mut db = fixture(&c.commit(), 0, false).await;
        let parameters = params(&[3]);
        let crate::PreparedNativeRead::Set(prepared) = crate::PreparedNativeRead::prepare(
            MAINTAINED_GRAPH_CALL,
            &parameters,
            maintained_graph_symbols,
        )
        .unwrap() else {
            panic!("hybrid CALL must prepare as a relational source");
        };
        let bound = prepared.bind_parameters(&parameters).unwrap();
        let cold = db
            .execute_graph_set_governed(&c.query(), &bound, policy())
            .unwrap();
        assert_eq!(cold.value.len(), 1);
        let cold_source = cold_view(&db);
        let request = search(true, true);
        db.register_beacon_index(
            &c.query(),
            &request.options,
            fgdb_beacon::read::ReadPolicy::default(),
        )
        .unwrap();
        let warm = db
            .execute_graph_set_governed(&c.query(), &bound, policy())
            .unwrap();
        assert_eq!(warm.value, cold.value);
        assert_eq!(
            warm.rows, cold.rows,
            "the selected directory still admits every source vertex"
        );
        assert!(warm.evaluator.work_units < cold.evaluator.work_units);
        let mut tight = policy();
        tight.evaluator.max_work_units = warm.evaluator.work_units;
        assert_eq!(
            db.execute_graph_set_governed(&c.query(), &bound, tight)
                .unwrap()
                .value,
            warm.value,
        );
        assert!(
            cold_source
                .execute_graph_set_governed(&c.query(), &bound, tight)
                .is_err()
        );
        assert_eq!(
            db.read_session()
                .unwrap()
                .execute_graph_set_governed(&c.query(), &bound, tight)
                .unwrap()
                .value,
            warm.value,
        );

        let view = cold_source;
        for case in 0..6 {
            let mut options = request.options.clone();
            let mut expansion = request.expansion();
            match case {
                0 => options.policy.max_staging_rows = 0,
                1 => expansion.limits.max_vertices = 3,
                2 => expansion.limits.max_visited_vertices = 1,
                3 => expansion.limits.max_input_edges = 0,
                4 => expansion.limits.max_seed_ids = 0,
                5 => expansion.limits.max_source_scratch = 0,
                _ => unreachable!(),
            }
            let expected = view
                .beacon_search_graph_indexed_filtered(
                    &c.query(),
                    &options,
                    request.query(),
                    expansion,
                    |_| false,
                )
                .unwrap_err();
            let actual = db
                .beacon_search_graph_indexed_filtered(
                    &c.query(),
                    &options,
                    request.query(),
                    expansion,
                    |_| false,
                )
                .unwrap_err();
            assert_eq!(
                format!("{actual:?}"),
                format!("{expected:?}"),
                "source quota {case}"
            );
        }

        let cx = c.query();
        let probe = Arc::new(SimulationCheckpointProbe::new(None));
        let measured = cx.with_checkpoint_probe(Arc::clone(&probe));
        let expected = db
            .beacon_search_graph_indexed_filtered(
                &measured,
                &request.options,
                request.query(),
                request.expansion(),
                |id| id == VId(3),
            )
            .unwrap();
        assert_eq!(expected.len(), 1);
        let calls = probe.calls();
        for stop in 1..=calls {
            let probe = Arc::new(SimulationCheckpointProbe::new(Some(stop)));
            let interrupted = cx.with_checkpoint_probe(Arc::clone(&probe));
            assert!(
                matches!(
                    db.beacon_search_graph_indexed_filtered(
                        &interrupted,
                        &request.options,
                        request.query(),
                        request.expansion(),
                        |id| id == VId(3),
                    ),
                    Err(SearchError::Interrupted(_))
                ),
                "graph checkpoint {stop}"
            );
            assert_eq!(probe.calls(), stop);
        }
        assert_eq!(
            db.beacon_search_graph_indexed_filtered(
                &cx,
                &request.options,
                request.query(),
                request.expansion(),
                |id| id == VId(3),
            )
            .unwrap(),
            expected,
        );
        assert_eq!(c.outstanding_obligations(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn scalar_identity_correlations_seed_resident_matches_and_preserve_capability_refusal() {
    let ((), report) = run_async_under_lab(0xbeac_372a, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let mut db = fixture(&c.commit(), 0, true).await;
        let mut filler = WriteBatch::new(R);
        for id in 200..400_u128 {
            filler.create_vertex(
                VId(id),
                vec![LabelId(1)],
                vec![(X, CanonicalScalar::Int(id as i64))],
            );
        }
        db.write(&c.commit(), filler).await.unwrap();

        let ids_param = GqlParameters::new()
            .with_list(
                "ids",
                vec![
                    fgdb_gql::algebra::GraphValue::Scalar(CanonicalScalar::Int(3)),
                    fgdb_gql::algebra::GraphValue::Scalar(CanonicalScalar::Int(1)),
                    fgdb_gql::algebra::GraphValue::Scalar(CanonicalScalar::Int(3)),
                    fgdb_gql::algebra::GraphValue::Scalar(CanonicalScalar::Int(-1)),
                    fgdb_gql::algebra::GraphValue::Scalar(CanonicalScalar::Null),
                    fgdb_gql::algebra::GraphValue::Scalar(CanonicalScalar::Int(999)),
                    fgdb_gql::algebra::GraphValue::Scalar(CanonicalScalar::Float(
                        fgdb_types::CanonicalF64::new(2.0),
                    )),
                    fgdb_gql::algebra::GraphValue::Scalar(CanonicalScalar::Float(
                        fgdb_types::CanonicalF64::new(2.5),
                    )),
                ],
            )
            .unwrap();
        let eids_param = GqlParameters::new()
            .with_list(
                "eids",
                vec![
                    fgdb_gql::algebra::GraphValue::Scalar(
                        CanonicalScalar::ucs_basic_text("3").unwrap(),
                    ),
                    fgdb_gql::algebra::GraphValue::Scalar(
                        CanonicalScalar::ucs_basic_text("1").unwrap(),
                    ),
                    fgdb_gql::algebra::GraphValue::Scalar(
                        CanonicalScalar::ucs_basic_text("3").unwrap(),
                    ),
                    fgdb_gql::algebra::GraphValue::Scalar(
                        CanonicalScalar::ucs_basic_text("03").unwrap(),
                    ),
                    fgdb_gql::algebra::GraphValue::Scalar(CanonicalScalar::Null),
                    fgdb_gql::algebra::GraphValue::Scalar(CanonicalScalar::Int(2)),
                    fgdb_gql::algebra::GraphValue::Scalar(
                        CanonicalScalar::ucs_basic_text("2").unwrap(),
                    ),
                ],
            )
            .unwrap();

        // Tight max_vertices budget: only 4 distinct valid seeds (1, 2, 3, 999) may
        // be probed from the 205-vertex snapshot; an unseeded full scan fails max_vertices.
        let seeded_policy = GqlQueryPolicy::new(8, 100, 100_000, 100_000);
        // The direct cross consumes UNWIND occurrences in order. WITH opens
        // a row join whose projection uses canonical row order.
        let cross_order = [3, 1, 3, 2];
        let join_order = [1, 2, 3, 3];

        let row_ints = |result: QueryResult| -> Vec<i64> {
            let QueryResult::Rows { rows, .. } = result else {
                panic!("expected read rows: {result:?}");
            };
            rows.iter()
                .map(|row| match &row[0] {
                    QueryValue::Value(GraphValue::Scalar(CanonicalScalar::Int(v))) => *v,
                    other => panic!("unexpected cell {other:?}"),
                })
                .collect()
        };

        for (query_text, expected) in [
            (
                "UNWIND $ids AS id MATCH (n) WHERE id(n) = id RETURN n.x AS x",
                cross_order,
            ),
            (
                "UNWIND $ids AS id MATCH (n) WHERE id = id(n) RETURN n.x AS x",
                cross_order,
            ),
            (
                "UNWIND $ids AS id WITH id MATCH (n) WHERE id(n) = id RETURN n.x AS x",
                join_order,
            ),
            (
                "UNWIND $ids AS id WITH id MATCH (n) WHERE id = id(n) RETURN n.x AS x",
                join_order,
            ),
        ] {
            let result = db
                .query(&c.query(), query_text, &ids_param, symbols, seeded_policy)
                .unwrap();
            assert_eq!(row_ints(result), expected, "{query_text}");
        }

        for (query_text, expected) in [
            (
                "UNWIND $eids AS eid MATCH (n) WHERE elementId(n) = eid RETURN n.x AS x",
                cross_order,
            ),
            (
                "UNWIND $eids AS eid MATCH (n) WHERE eid = elementId(n) RETURN n.x AS x",
                cross_order,
            ),
            (
                "UNWIND $eids AS eid WITH eid MATCH (n) WHERE elementId(n) = eid RETURN n.x AS x",
                join_order,
            ),
        ] {
            let result = db
                .query(&c.query(), query_text, &eids_param, symbols, seeded_policy)
                .unwrap();
            assert_eq!(row_ints(result), expected, "{query_text}");
        }

        // Unseeded compound OR falls back to row filter cleanly under a generous vertex budget,
        // and fails the tight 8-vertex budget as negative control proving seeding happened above.
        let unseeded_or =
            "UNWIND $ids AS id MATCH (n) WHERE id(n) = id OR n.x = 999999 RETURN n.x AS x";
        assert!(
            db.query(&c.query(), unseeded_or, &ids_param, symbols, seeded_policy)
                .is_err()
        );
        let full_res = db
            .query(&c.query(), unseeded_or, &ids_param, symbols, policy())
            .unwrap();
        assert_eq!(row_ints(full_res), cross_order);

        // Capability-masked read session refuses both id(n) = id and elementId(n) = eid (FG-INV-20).
        let authority = Authority::new(
            AuthKey::from_seed(3729),
            NS,
            "id-corr-mask",
            SchemaEpoch(0),
            1,
        )
        .unwrap();
        let mut grant = Grant::read_only(
            "main",
            1000,
            QueryLimits {
                max_nodes: 1000,
                max_work: 10_000_000,
                max_rows: 100,
            },
        );
        grant.labels = Scope::only([LabelId(1)]);
        grant.relations = Scope::only([R]);
        grant.properties = Scope::only([TEXT, X]);
        let token = authority.issue_at(&grant, 100).unwrap();
        let mut session = db
            .authorized_read_session(
                &c.query(),
                &authority,
                &token,
                "main",
                symbols,
                policy(),
                || 100,
            )
            .unwrap();
        for forbidden in [
            (
                "UNWIND $ids AS id MATCH (n) WHERE id(n) = id RETURN n.x AS x",
                &ids_param,
            ),
            (
                "UNWIND $eids AS eid MATCH (n) WHERE elementId(n) = eid RETURN n.x AS x",
                &eids_param,
            ),
        ] {
            assert!(
                session
                    .prepare(&c.query(), forbidden.0, forbidden.1)
                    .is_err(),
                "capability-scoped session must refuse identity correlation: {}",
                forbidden.0
            );
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
