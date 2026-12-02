//! `CALL hybrid.search(...)` inside a native GQL read. The oracle is the
//! library's own `beacon_search_graph` over an explicitly spelled projection
//! and query, so every lane combination must return exactly its hits, ranks
//! and fused scores, in its order. Composition, refusals and the capability
//! path (hidden vertices change nothing) follow.

use asupersync::security::key::AuthKey;
use asupersync::{Budget, runtime::RuntimeBuilder};
use fgdb::{
    Database, DatabaseKeys, GqlError, HybridCallError, MemVfs, ProcedureError, QueryError,
    QueryResult, QueryValue, WriteBatch,
};
use fgdb_beacon::expansion::{ExpansionDirection, ExpansionLimits, ExpansionSpec};
use fgdb_beacon::read::{Projection, ReadOptions, ReadPolicy, VectorEncoding};
use fgdb_beacon::{
    BooleanTextQuery, DistanceMetric, ExactHybridQuery, ExactRrfProfile, GraphHybridHit,
    GraphHybridQuery, HnswConfig, IndexConfig, TextMatch, VectorSearch,
};
use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId, SchemaEpoch};
use fgdb_gql::algebra::GraphValue;
use fgdb_gql::{
    GqlParameters, GqlQueryError, GqlQueryPolicy, GraphSetExecutionError, GraphSymbol,
    GraphSymbolKind,
};
use fgdb_types::context::SimulationCheckpointProbe;
use fgdb_types::{
    CanonicalF64, CanonicalScalar, DatabaseSecurityNamespaceId, EId, PurposeContexts, QueryCx, VId,
};
use fgdb_warden::{Authority, Grant, QueryLimits, Scope};
use std::sync::Arc;

const NS: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([0x4b; 32]);
const CITES: RelationId = RelationId(1);
const SHORTCUT: RelationId = RelationId(2);
const DOC: LabelId = LabelId(1);
const SECRET: LabelId = LabelId(2);
const TITLE: PropertyKeyId = PropertyKeyId(1);
const BODY: PropertyKeyId = PropertyKeyId(2);
const E0: PropertyKeyId = PropertyKeyId(3);
const E1: PropertyKeyId = PropertyKeyId(4);
const EMB: PropertyKeyId = PropertyKeyId(5);

fn keys() -> DatabaseKeys {
    DatabaseKeys::new([0x4a; 32], NS, [0x4c; 32])
}

fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Relation, "CITES") => Some(GraphSymbol::Relation(CITES)),
        (GraphSymbolKind::Label, "Doc") => Some(GraphSymbol::Label(DOC)),
        (GraphSymbolKind::Property, "title") => Some(GraphSymbol::Property(TITLE)),
        (GraphSymbolKind::Property, "body") => Some(GraphSymbol::Property(BODY)),
        (GraphSymbolKind::Property, "e0") => Some(GraphSymbol::Property(E0)),
        (GraphSymbolKind::Property, "e1") => Some(GraphSymbol::Property(E1)),
        (GraphSymbolKind::Property, "emb") => Some(GraphSymbol::Property(EMB)),
        _ => None,
    }
}

fn policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(1_000_000, 100_000, 100_000_000, 10_000_000)
}

fn text(value: &str) -> CanonicalScalar {
    CanonicalScalar::ucs_basic_text(value).unwrap()
}

fn float(value: f64) -> CanonicalScalar {
    CanonicalScalar::Float(CanonicalF64::new(value))
}

/// An embedding as one property: little-endian f32 bytes.
fn packed(values: &[f32]) -> CanonicalScalar {
    CanonicalScalar::bytes(values.iter().flat_map(|v| v.to_le_bytes()).collect()).unwrap()
}

/// Six documents citing in a chain 1->2->3->4->5, with exact-f32 embeddings.
/// `hidden` adds a Secret vertex that would win every lane and bridge 1 to 5.
fn corpus(hidden: bool) -> Vec<WriteBatch> {
    let mut batch = WriteBatch::new(CITES);
    let docs: [(u128, &str, &str, f64, f64); 6] = [
        (1, "Ada", "analytical engine programs", 1.0, 0.0),
        (
            2,
            "Babbage",
            "difference engine and analytical engine",
            0.75,
            0.25,
        ),
        (
            3,
            "Turing",
            "computable numbers universal machine",
            0.0,
            1.0,
        ),
        (4, "Lovelace", "notes on the analytical engine", 0.5, 0.5),
        (
            5,
            "Hopper",
            "compilers for the engine of commerce",
            0.25,
            0.75,
        ),
        (
            6,
            "Shannon",
            "a mathematical theory of communication",
            0.125,
            0.875,
        ),
    ];
    for (id, title, body, e0, e1) in docs {
        batch.create_vertex(
            VId(id),
            vec![DOC],
            vec![
                (TITLE, text(title)),
                (BODY, text(body)),
                (E0, float(e0)),
                (E1, float(e1)),
                (EMB, packed(&[e0 as f32, e1 as f32])),
            ],
        );
    }
    for edge in 1..=4_u128 {
        batch.add_edge(EId(edge), VId(edge), VId(edge + 1), vec![]);
    }
    let mut batches = Vec::new();
    if hidden {
        batch.create_vertex(
            VId(90),
            vec![SECRET],
            vec![
                (TITLE, text("Secret")),
                (BODY, text("engine engine analytical engine")),
                (E0, float(1.0)),
                (E1, float(0.0)),
            ],
        );
        batch.add_edge(EId(90), VId(1), VId(90), vec![]);
        batch.add_edge(EId(91), VId(90), VId(5), vec![]);
        batches.push(batch);
        let mut shortcut = WriteBatch::new(SHORTCUT);
        shortcut.add_edge(EId(92), VId(1), VId(6), vec![]);
        batches.push(shortcut);
    } else {
        batches.push(batch);
    }
    batches
}

async fn open(commit: &fgdb_types::CommitCx, hidden: bool) -> Database<MemVfs> {
    let mut db = Database::<MemVfs>::open_memory(commit, keys())
        .await
        .unwrap();
    for batch in corpus(hidden) {
        db.write(commit, batch).await.unwrap();
    }
    db
}

fn run<T>(test: impl AsyncFnOnce(&fgdb_types::CommitCx, &QueryCx) -> T) -> T {
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    let commit = contexts.commit();
    let cx = contexts.query();
    runtime.block_on(test(&commit, &cx))
}

fn run_transaction<T>(
    test: impl AsyncFnOnce(&fgdb_types::CommitCx, &QueryCx, &fgdb_types::TxnCx) -> T,
) -> T {
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(test(&contexts.commit(), &contexts.query(), &contexts.txn()))
}

fn rows(result: QueryResult) -> (Vec<String>, Vec<Vec<GraphValue>>) {
    let QueryResult::Rows { columns, rows } = result else {
        return (vec!["<not a row result>".to_owned()], Vec::new());
    };
    let rows = rows
        .into_iter()
        .map(|row| {
            row.into_iter()
                .map(|cell| match cell {
                    QueryValue::Value(value) => Some(value),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()
                .expect("every cell is a plain value")
        })
        .collect();
    (columns, rows)
}

/// A native read without ORDER BY returns its rows in canonical order, not
/// the procedure's: put them in vertex order so two answers compare as sets
/// of exact rows. Rank order itself is checked through ORDER BY score.
fn ordered(
    (columns, mut rows): (Vec<String>, Vec<Vec<GraphValue>>),
) -> (Vec<String>, Vec<Vec<GraphValue>>) {
    let vertex = |row: &Vec<GraphValue>| match row.first() {
        Some(GraphValue::Vertex(id)) => id.0,
        _ => u128::MAX,
    };
    rows.sort_by_key(vertex);
    (columns, rows)
}

/// The oracle's hits as the YIELD node, score, vector_rank, text_rank,
/// graph_rank, graph_hops rows the procedure must produce.
fn expected(hits: Vec<GraphHybridHit>) -> Vec<Vec<GraphValue>> {
    let null = GraphValue::Scalar(CanonicalScalar::Null);
    let int = |value: Option<u32>| {
        value.map_or(null.clone(), |value| {
            GraphValue::Scalar(CanonicalScalar::Int(i64::from(value)))
        })
    };
    hits.into_iter()
        .map(|hit| {
            vec![
                GraphValue::Vertex(hit.id),
                GraphValue::Scalar(CanonicalScalar::Decimal(hit.decimal_score)),
                int(hit.vector_rank.map(|rank| rank.get())),
                int(hit.text_rank.map(|rank| rank.get())),
                int(hit.graph_rank.map(|rank| rank.get())),
                int(hit.graph_hops),
            ]
        })
        .collect()
}

const OUTPUTS: &str = "YIELD node, score, vector_rank, text_rank, graph_rank, graph_hops \
     RETURN node, score, vector_rank, text_rank, graph_rank, graph_hops";

fn options(text: bool, vector: bool) -> ReadOptions<PropertyKeyId, LabelId> {
    ReadOptions {
        as_of: None,
        vertex_label: None,
        projection: Projection {
            text: text.then_some(BODY),
            vector: if vector { vec![E0, E1] } else { Vec::new() },
            encoding: VectorEncoding::Coordinates,
        },
        index: IndexConfig {
            vector: vector.then(|| HnswConfig::new(2, DistanceMetric::Cosine)),
            ..IndexConfig::default()
        },
        policy: ReadPolicy::default(),
    }
}

fn query<'a>(
    text: &'a str,
    vector: &'a [f32],
    k: usize,
    candidates: u32,
    graph_candidates: u32,
) -> GraphHybridQuery<'a> {
    let weight = |enabled: bool| u16::from(enabled);
    GraphHybridQuery {
        retrieval: ExactHybridQuery {
            vector,
            text,
            boolean_text: None,
            k,
            vector_candidates: if vector.is_empty() { 0 } else { candidates },
            text_candidates: if text.is_empty() { 0 } else { candidates },
            vector_mode: VectorSearch::Exact,
            text_mode: TextMatch::Any,
            profile: ExactRrfProfile::new(60, weight(!vector.is_empty()), weight(!text.is_empty()))
                .unwrap(),
        },
        graph_candidates,
        graph_weight: weight(graph_candidates != 0),
    }
}

#[test]
fn every_lane_combination_equals_the_library_search() {
    run_transaction(async |commit, cx, txcx| {
        let mut db = open(commit, false).await;
        let txn = db.begin(txcx).unwrap();
        let embedding = [0.5_f32, 0.5];
        let parameters = GqlParameters::new()
            .with_list(
                "q",
                embedding
                    .iter()
                    .map(|x| GraphValue::Scalar(float(f64::from(*x))))
                    .collect(),
            )
            .unwrap();
        let none = ExpansionSpec {
            seeds: &[],
            relation: Some(CITES),
            direction: ExpansionDirection::Outgoing,
            max_hops: 0,
            include_seeds: false,
            limits: ExpansionLimits::default(),
        };
        let seeds = [VId(1)];
        let chain = ExpansionSpec {
            seeds: &seeds,
            max_hops: 2,
            ..none
        };
        let cases = [
            (
                "text => 'analytical engine', text_property => 'body', k => 3",
                options(true, false),
                query("analytical engine", &[], 3, 3, 0),
                none,
            ),
            (
                "vector => $q, vector_properties => ['e0', 'e1'], metric => 'cosine', k => 3",
                options(false, true),
                query("", &embedding, 3, 3, 0),
                none,
            ),
            (
                "text => 'engine', text_property => 'body', vector => $q, \
                 vector_properties => ['e0', 'e1'], metric => 'cosine', candidates => 4, \
                 k => 5, fusion => 'RRF'",
                options(true, true),
                query("engine", &embedding, 5, 4, 0),
                none,
            ),
            (
                "text => 'analytical', text_property => 'body', seeds => [1], \
                 relation => 'CITES', max_hops => 2, k => 4",
                options(true, false),
                query("analytical", &[], 4, 4, 4),
                chain,
            ),
        ];
        for (arguments, options, oracle, expansion) in cases {
            let hits = db
                .beacon_search_graph(cx, &options, oracle, expansion)
                .unwrap();
            assert!(hits.len() >= 3, "{arguments}: a thin oracle proves little");
            let best: Vec<GraphValue> = hits.iter().map(|hit| GraphValue::Vertex(hit.id)).collect();
            let want_ranked = expected(hits);
            let want = ordered((Vec::new(), want_ranked.clone())).1;
            let parameters = if arguments.contains("$q") {
                parameters.clone()
            } else {
                GqlParameters::new()
            };
            let text = format!("CALL hybrid.search({arguments}) {OUTPUTS}");
            let (columns, raw) = rows(db.query(cx, &text, &parameters, symbols, policy()).unwrap());
            assert_eq!(raw, want_ranked, "rank order without ORDER BY: {arguments}");
            let (columns, actual) = ordered((columns, raw));
            assert_eq!(
                columns,
                [
                    "node",
                    "score",
                    "vector_rank",
                    "text_rank",
                    "graph_rank",
                    "graph_hops"
                ]
            );
            assert_eq!(actual, want, "{arguments}");
            let (_, txn_raw) = rows(
                txn.query(&db, cx, &text, &parameters, symbols, policy())
                    .unwrap(),
            );
            assert_eq!(
                txn_raw, want_ranked,
                "transaction rank order without ORDER BY: {arguments}"
            );
            let (_, actual) = ordered((Vec::new(), txn_raw));
            assert_eq!(actual, want, "transaction {arguments}");
            // Ordered by the fused score, the rows come best first, ties by
            // ascending vertex: the oracle's own order.
            let ranked = format!(
                "CALL hybrid.search({arguments}) YIELD node, score \
                 RETURN node, score ORDER BY score DESC, node"
            );
            let (_, ranked) = rows(
                db.query(cx, &ranked, &parameters, symbols, policy())
                    .unwrap(),
            );
            let order: Vec<GraphValue> = ranked.into_iter().map(|row| row[0].clone()).collect();
            assert_eq!(order, best, "{arguments}");
        }
        txn.abort();
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
}

/// An embedding stored as ONE packed f32 byte property searches exactly like
/// the same coordinates stored one property each: same hits, ranks, scores.
#[test]
fn a_packed_embedding_property_equals_its_per_coordinate_form() {
    run(async |commit, cx| {
        let db = open(commit, false).await;
        let parameters = GqlParameters::new()
            .with_list(
                "q",
                vec![
                    GraphValue::Scalar(float(0.5)),
                    GraphValue::Scalar(float(0.5)),
                ],
            )
            .unwrap();
        let search = |vector: &str| {
            format!(
                "CALL hybrid.search(text => 'engine', text_property => 'body', vector => $q, \
                 {vector}, metric => 'cosine', candidates => 4, k => 5) {OUTPUTS}"
            )
        };
        let coordinates = ordered(rows(
            db.query(
                cx,
                &search("vector_properties => ['e0', 'e1']"),
                &parameters,
                symbols,
                policy(),
            )
            .unwrap(),
        ));
        let packed = ordered(rows(
            db.query(
                cx,
                &search("vector_property => 'emb'"),
                &parameters,
                symbols,
                policy(),
            )
            .unwrap(),
        ));
        assert_eq!(coordinates.1.len(), 5);
        assert_eq!(packed, coordinates);
        // The two forms are alternatives, and a packed property must hold
        // exactly 4 * dimensions bytes.
        let both = db.query(
            cx,
            &search("vector_properties => ['e0', 'e1'], vector_property => 'emb'"),
            &parameters,
            symbols,
            policy(),
        );
        assert!(matches!(
            search_error(both.unwrap_err()),
            Ok(HybridCallError::Combination(_))
        ));
        let three = GqlParameters::new()
            .with_list(
                "q",
                vec![
                    GraphValue::Scalar(float(0.5)),
                    GraphValue::Scalar(float(0.5)),
                    GraphValue::Scalar(float(0.5)),
                ],
            )
            .unwrap();
        let wrong = db.query(
            cx,
            &search("vector_property => 'emb'"),
            &three,
            symbols,
            policy(),
        );
        assert!(matches!(
            search_error(wrong.unwrap_err()),
            Ok(HybridCallError::Index(_))
        ));
    });
}

/// The README's GraphRAG shape: retrieval, then the statement reads the hit
/// vertices' properties and orders and cuts by the fused score.
#[test]
fn retrieval_composes_with_property_reads_ordering_and_limits() {
    run(async |commit, cx| {
        let db = open(commit, false).await;
        let oracle = db
            .beacon_search_graph(
                cx,
                &options(true, false),
                query("analytical engine", &[], 4, 4, 0),
                ExpansionSpec {
                    seeds: &[],
                    relation: None,
                    direction: ExpansionDirection::Outgoing,
                    max_hops: 0,
                    include_seeds: false,
                    limits: ExpansionLimits::default(),
                },
            )
            .unwrap();
        let titles = [
            "", "Ada", "Babbage", "Turing", "Lovelace", "Hopper", "Shannon",
        ];
        let want: Vec<Vec<GraphValue>> = oracle[..2]
            .iter()
            .map(|hit| {
                vec![
                    GraphValue::Scalar(text(titles[hit.id.0 as usize])),
                    GraphValue::Scalar(CanonicalScalar::Decimal(hit.decimal_score)),
                ]
            })
            .collect();
        let (columns, actual) = rows(
            db.query(
                cx,
                "CALL hybrid.search(text => 'analytical engine', text_property => 'body', \
                 k => 4) YIELD node, score RETURN node.title AS title, score \
                 ORDER BY score DESC LIMIT 2",
                &GqlParameters::new(),
                symbols,
                policy(),
            )
            .unwrap(),
        );
        assert_eq!(columns, ["title", "score"]);
        assert_eq!(actual, want);
        // Without an explicit ORDER BY, the procedure's rank order still
        // survives implied vertex property reads and LIMIT (fgdb-euy8y).
        let (unranked_cols, unranked) = rows(
            db.query(
                cx,
                "CALL hybrid.search(text => 'analytical engine', text_property => 'body', \
                 k => 4) YIELD node, score RETURN node.title AS title, score LIMIT 2",
                &GqlParameters::new(),
                symbols,
                policy(),
            )
            .unwrap(),
        );
        assert_eq!(unranked_cols, ["title", "score"]);
        assert_eq!(unranked, want);
    });
}

/// openCypher's standalone CALL: with no RETURN the read returns exactly the
/// yielded columns, the same rows as an explicit `RETURN` of them.
#[test]
fn a_standalone_call_returns_its_yielded_columns() {
    run(async |commit, cx| {
        let db = open(commit, false).await;
        let query = |text: &str| {
            ordered(rows(
                db.query(cx, text, &GqlParameters::new(), symbols, policy())
                    .unwrap(),
            ))
        };
        let call = "CALL hybrid.search(text => 'engine', text_property => 'body', k => 3) \
                    YIELD node, score AS fused";
        let standalone = query(call);
        assert_eq!(standalone.0, ["node", "fused"]);
        assert_eq!(standalone.1.len(), 3);
        assert_eq!(standalone, query(&format!("{call} RETURN node, fused")));
        let prism = "CALL fnx.pagerank() YIELD node, score";
        assert_eq!(query(prism), query(&format!("{prism} RETURN node, score")));
    });
}

fn search_error(error: QueryError) -> Result<HybridCallError, QueryError> {
    match error {
        QueryError::Set(GqlQueryError::Source(GraphSetExecutionError::Source(
            GqlError::Procedure(ProcedureError::Search(error)),
        ))) => Ok(error),
        other => Err(other),
    }
}

#[test]
fn malformed_calls_refuse_with_typed_reasons() {
    run(async |commit, cx| {
        let db = open(commit, false).await;
        let query = |text: &str| db.query(cx, text, &GqlParameters::new(), symbols, policy());
        let refusal = |text: &str| search_error(query(text).unwrap_err()).unwrap();
        assert!(matches!(
            refusal("CALL hybrid.search('engine') YIELD node RETURN node"),
            HybridCallError::Positional
        ));
        assert!(matches!(
            refusal("CALL hybrid.find(text => 'engine') YIELD node RETURN node"),
            HybridCallError::UnknownProcedure(name) if name == "find"
        ));
        assert!(matches!(
            refusal("CALL hybrid.search(text => 'engine', text_property => 'body', top => 3) YIELD node RETURN node"),
            HybridCallError::UnknownArgument(name) if name == "top"
        ));
        assert!(matches!(
            refusal("CALL hybrid.search(text => 'engine') YIELD node RETURN node"),
            HybridCallError::Combination(_)
        ));
        assert!(matches!(
            refusal(
                "CALL hybrid.search(text => 'engine', text_property => 'body', max_hops => 2) YIELD node RETURN node"
            ),
            HybridCallError::Combination(_)
        ));
        assert!(matches!(
            refusal(
                "CALL hybrid.search(text => 'engine', text_property => 'body', k => 0) YIELD node RETURN node"
            ),
            HybridCallError::Argument { name: "k", .. }
        ));
        assert!(matches!(
            refusal("CALL hybrid.search(text => 'engine', text_property => 'body') YIELD rank RETURN rank"),
            HybridCallError::Yield(name) if name == "rank"
        ));
        assert!(matches!(
            refusal(
                "CALL hybrid.search(text => 'engine', text_property => 'body') YIELD score MATCH (score) RETURN score"
            ),
            HybridCallError::NotVertex(name) if name == "score"
        ));
        // A schema name resolves at prepare time: an unbound one never
        // reaches execution, and a value cannot stand in for a name.
        assert!(
            query(
                "CALL hybrid.search(text => 'x', text_property => 'nope') YIELD node RETURN node"
            )
            .is_err()
        );
        assert!(
            query("CALL hybrid.search(text => 'x', text_property => 2) YIELD node RETURN node")
                .is_err()
        );
        // Prism binds its registered parameter names since b5919753: a named
        // alpha is the positional one, and an unknown name is still a typed
        // Bind refusal.
        assert_eq!(
            query("CALL fnx.pagerank(alpha => 0.85) YIELD node, score RETURN node, score").unwrap(),
            query("CALL fnx.pagerank(0.85) YIELD node, score RETURN node, score").unwrap()
        );
        let prism = query("CALL fnx.pagerank(beta => 0.85) YIELD node, score RETURN node, score")
            .unwrap_err();
        assert!(
            matches!(
                prism,
                QueryError::Set(GqlQueryError::Source(GraphSetExecutionError::Source(
                    GqlError::Procedure(ProcedureError::Bind(_))
                )))
            ),
            "{prism:?}"
        );
    });
}

/// Under a capability that sees only Doc vertices and CITES edges, the hidden
/// Secret vertex (the best text and vector match, and a bridge to Hopper) and
/// the forbidden shortcut change nothing: the answer equals the database that
/// never held them.
#[test]
fn a_capability_search_equals_the_physically_restricted_corpus() {
    run(async |commit, cx| {
        let full = open(commit, true).await;
        let clean = open(commit, false).await;
        let authority =
            Authority::new(AuthKey::from_seed(4401), NS, "main", SchemaEpoch(0), 1).unwrap();
        let mut grant = Grant::read_only(
            "main",
            1000,
            QueryLimits {
                max_nodes: 1000,
                max_work: 100_000_000,
                max_rows: 100,
            },
        );
        grant.labels = Scope::only([DOC]);
        grant.relations = Scope::only([CITES]);
        grant.properties = Scope::only([TITLE, BODY, E0, E1]);
        let token = authority.issue_at(&grant, 100).unwrap();
        let parameters = GqlParameters::new()
            .with_list(
                "q",
                vec![
                    GraphValue::Scalar(float(1.0)),
                    GraphValue::Scalar(float(0.0)),
                ],
            )
            .unwrap();
        let text = format!(
            "CALL hybrid.search(text => 'analytical engine', text_property => 'body', \
             vector => $q, vector_properties => ['e0', 'e1'], seeds => [1], \
             direction => 'both', max_hops => 4, k => 6) {OUTPUTS}"
        );
        let scoped = ordered(rows(
            full.query_authorized(
                cx,
                &authority,
                &token,
                "main",
                &text,
                &parameters,
                symbols,
                policy(),
                || 100,
            )
            .unwrap(),
        ));
        let restricted = ordered(rows(
            clean
                .query(cx, &text, &parameters, symbols, policy())
                .unwrap(),
        ));
        assert_eq!(scoped, restricted);
        let unscoped = ordered(rows(
            full.query(cx, &text, &parameters, symbols, policy())
                .unwrap(),
        ));
        assert_ne!(
            unscoped, restricted,
            "the hidden vertex must change an unscoped search, not be an inert fixture"
        );
        assert_eq!(scoped.1.len(), 6, "every lane contributes under the grant");
        assert!(
            scoped
                .1
                .iter()
                .all(|row| row[0] != GraphValue::Vertex(VId(90)))
        );
    });
}

/// The native transaction host must use the same staged corpus and topology
/// as the library search, and later MATCH/WITH stages must read its properties.
#[test]
fn transaction_hybrid_calls_read_staged_corpus_topology_and_properties() {
    run_transaction(async |commit, cx, txcx| {
        let mut db = open(commit, false).await;
        let frontier = db.frontier().unwrap();
        let mut txn = db.begin(txcx).unwrap();
        let mut change = WriteBatch::new(CITES);
        change.delete_vertex(VId(3)); // cascades 2->3 and 3->4
        change.set_vertex_label(VId(5), DOC, false);
        change.set_vertex_property(VId(6), TITLE, Some(text("Updated Shannon")));
        change.set_vertex_property(VId(6), BODY, Some(text("engine engine")));
        change.set_vertex_property(VId(6), E0, Some(float(0.5)));
        change.set_vertex_property(VId(6), E1, Some(float(0.5)));
        change.set_vertex_property(VId(6), EMB, Some(packed(&[0.5, 0.5])));
        change.create_vertex(
            VId(7),
            vec![DOC],
            vec![
                (TITLE, text("New")),
                (BODY, text("analytical engine engine")),
                (E0, float(0.5)),
                (E1, float(0.5)),
                (EMB, packed(&[0.5, 0.5])),
            ],
        );
        let mut shortcut = WriteBatch::new(SHORTCUT);
        shortcut.add_edge(EId(70), VId(1), VId(6), vec![]);
        shortcut.add_edge(EId(71), VId(6), VId(7), vec![]);
        txn.write_ordered(&mut db, vec![change, shortcut]).unwrap();
        let digest = txn.staged_effect_digest().unwrap();
        let embedding = [0.5_f32, 0.5];
        let parameters = GqlParameters::new()
            .with_list(
                "q",
                embedding
                    .iter()
                    .map(|value| GraphValue::Scalar(float(f64::from(*value))))
                    .collect(),
            )
            .unwrap();
        let mut opts = options(true, true);
        opts.vertex_label = Some(DOC);
        let hits = txn
            .beacon_search_graph(
                &db,
                cx,
                &opts,
                query("engine", &embedding, 10, 10, 10),
                ExpansionSpec {
                    seeds: &[VId(1)],
                    relation: None,
                    direction: ExpansionDirection::Outgoing,
                    max_hops: 2,
                    include_seeds: false,
                    limits: ExpansionLimits::default(),
                },
            )
            .unwrap();
        let mut hops: Vec<_> = hits
            .iter()
            .filter_map(|hit| hit.graph_hops.map(|hops| (hit.id, hops)))
            .collect();
        hops.sort();
        assert_eq!(hops, [(VId(2), 1), (VId(6), 1), (VId(7), 2)]);
        let want = ordered((Vec::new(), expected(hits))).1;
        assert_eq!(
            want.iter().map(|row| row[0].clone()).collect::<Vec<_>>(),
            [1, 2, 4, 6, 7].map(|id| GraphValue::Vertex(VId(id))),
        );
        let call = |vector: &str| {
            format!(
                "CALL hybrid.search(text => 'engine', text_property => 'body', vector => $q, \
                 {vector}, metric => 'cosine', label => 'Doc', seeds => [1], \
                 max_hops => 2, candidates => 10, k => 10)"
            )
        };
        let coordinates = call("vector_properties => ['e0', 'e1']");
        let read = format!("{coordinates} {OUTPUTS}");
        let answer = txn
            .query(&db, cx, &read, &parameters, symbols, policy())
            .unwrap();
        assert_eq!(ordered(rows(answer.clone())).1, want);
        assert_eq!(
            ordered(rows(
                txn.query(
                    &db,
                    cx,
                    &format!("{} {OUTPUTS}", call("vector_property => 'emb'")),
                    &parameters,
                    symbols,
                    policy(),
                )
                .unwrap(),
            )),
            ordered(rows(answer.clone())),
        );
        let composed = format!(
            "{coordinates} YIELD node, score, graph_hops MATCH (node:Doc) \
             WITH node, node.title AS title, score, graph_hops \
             RETURN node, title, score, graph_hops ORDER BY node"
        );
        let want_properties: Vec<_> = want
            .iter()
            .zip(["Ada", "Babbage", "Lovelace", "Updated Shannon", "New"])
            .map(|(row, title)| {
                vec![
                    row[0].clone(),
                    GraphValue::Scalar(text(title)),
                    row[1].clone(),
                    row[5].clone(),
                ]
            })
            .collect();
        assert_eq!(
            rows(
                txn.query(&db, cx, &composed, &parameters, symbols, policy())
                    .unwrap()
            )
            .1,
            want_properties,
        );
        assert_eq!(db.frontier().unwrap(), frontier);
        assert_eq!(txn.staged_effect_digest().unwrap(), digest);
        assert!(matches!(
            txn.finish(&mut db, commit).await.unwrap(),
            fgdb_types::EmbeddedTxnCompletion::WriteCommitted { .. },
        ));
        assert_eq!(
            db.query(cx, &read, &parameters, symbols, policy()).unwrap(),
            answer,
        );
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
}

/// Neither LIMIT 0 nor a projection failure followed by savepoint rollback
/// may erase the table observations that ranking and traversal already made.
#[test]
fn transaction_hybrid_calls_retain_hidden_and_failed_read_dependencies() {
    run_transaction(async |commit, cx, txcx| {
        let params = GqlParameters::new();
        let mut db = open(commit, false).await;
        let mut txn = db.begin(txcx).unwrap();
        let hidden = "CALL hybrid.search(text => 'quasar', text_property => 'body', \
                      seeds => [1], max_hops => 3, k => 10) \
                      YIELD node RETURN node LIMIT 0";
        assert!(
            rows(
                txn.query(&db, cx, hidden, &params, symbols, policy())
                    .unwrap()
            )
            .1
            .is_empty()
        );
        let mut winner = WriteBatch::new(SHORTCUT);
        winner.add_edge(EId(70), VId(1), VId(6), vec![]);
        db.write(commit, winner).await.unwrap();
        let frontier = db.frontier().unwrap();
        assert!(matches!(
            txn.finish(&mut db, commit).await,
            Err(fgdb::WriteTxnError::Write(
                fgdb::WriteError::FirstCommitterWins { .. }
            )),
        ));
        assert_eq!(db.frontier().unwrap(), frontier);

        let mut db = open(commit, false).await;
        let mut txn = db.begin(txcx).unwrap();
        txn.savepoint(&db, "before_bad_embedding").unwrap();
        let mut bad = WriteBatch::new(CITES);
        bad.set_vertex_property(
            VId(6),
            EMB,
            Some(CanonicalScalar::bytes(vec![1, 2, 3]).unwrap()),
        );
        txn.write(&mut db, bad).unwrap();
        let error = txn
            .query(
                &db,
                cx,
                "CALL hybrid.search(vector => [0.5, 0.5], vector_property => 'emb', \
                 label => 'Doc', k => 10) YIELD node RETURN node",
                &params,
                symbols,
                policy(),
            )
            .unwrap_err();
        assert!(matches!(
            error,
            QueryError::TransactionSet(ref error) if matches!(error.as_ref(),
                GqlQueryError::Source(GraphSetExecutionError::Source(
                    fgdb::WriteTxnError::Gql(GqlError::Procedure(ProcedureError::Search(
                        HybridCallError::Index(fgdb_beacon::BeaconError::InvalidQuery(
                            "packed vector byte length is not 4 * dimensions"
                        ))
                    )))
                )))
        ));
        txn.rollback_to_savepoint(&db, "before_bad_embedding")
            .unwrap();
        // No second search: only the failed CALL observed this label's
        // absent future members. Rolling back the bad write must retain it.
        let mut winner = WriteBatch::new(CITES);
        winner.create_vertex(VId(99), vec![DOC], vec![(EMB, packed(&[0.5, 0.5]))]);
        db.write(commit, winner).await.unwrap();
        let frontier = db.frontier().unwrap();
        assert!(matches!(
            txn.finish(&mut db, commit).await,
            Err(fgdb::WriteTxnError::Write(
                fgdb::WriteError::FirstCommitterWins { .. }
            )),
        ));
        assert_eq!(db.frontier().unwrap(), frontier);
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
}

#[test]
fn transaction_hybrid_calls_share_allowances_and_preserve_interruption() {
    run_transaction(async |commit, cx, txcx| {
        let mut db = open(commit, false).await;
        let frontier = db.frontier().unwrap();
        let params = GqlParameters::new();
        let txn = db.begin(txcx).unwrap();
        // The text lane has no matches; the graph lane supplies nodes 2,3,4.
        let call = "CALL hybrid.search(text => 'quasar', text_property => 'body', \
                    seeds => [1], max_hops => 3, k => 10) YIELD node";
        let text = format!("{call} RETURN node");
        let prepare = |text: &str| {
            fgdb_gql::PreparedGraphSetText::prepare(text, symbols)
                .unwrap()
                .bind_parameters(&params)
                .unwrap()
        };
        let single = prepare(&text);
        // Read witnesses allocate only on their first observation. Warm
        // them before comparing exact per-execution work/scratch boundaries.
        let warm = txn
            .execute_graph_set_governed(&db, cx, &single, policy())
            .unwrap();
        assert_eq!(warm.rows.snapshot_records, 10); // six vertices + four edges
        assert_eq!(warm.value.len(), 3);
        let combined = prepare(&format!("{text} UNION ALL {text}"));
        let result = txn
            .execute_graph_set_governed(&db, cx, &combined, policy())
            .unwrap();
        assert_eq!(result.rows.snapshot_records, 20);
        assert_eq!(result.value.len(), 6);
        let exact = GqlQueryPolicy::new(
            result.rows.snapshot_records,
            result.rows.result_rows,
            result.evaluator.work_units,
            result.evaluator.scratch_entries,
        );
        assert_eq!(
            txn.execute_graph_set_governed(&db, cx, &combined, exact)
                .unwrap(),
            result,
        );
        let short_records = GqlQueryPolicy::new(19, 100, 100_000_000, 10_000_000);
        assert!(matches!(
            txn.execute_graph_set_governed(&db, cx, &combined, short_records),
            Err(GqlQueryError::Rows(error))
                if error.dimension == fgdb_gql::GqlBudgetDimension::SnapshotRecords,
        ));
        for work in [false, true] {
            let mut short = exact;
            if work {
                short.evaluator.max_work_units -= 1;
            } else {
                short.evaluator.max_scratch_entries -= 1;
            }
            assert!(
                txn.execute_graph_set_governed(&db, cx, &combined, short)
                    .is_err(),
                "every source, lane and conversion must spend the shared allowance",
            );
        }
        // Three private CALL hit rows must fit a one-row aggregate result.
        assert_eq!(
            txn.query(
                &db,
                cx,
                &format!("{call} RETURN COUNT(*) AS c"),
                &params,
                symbols,
                GqlQueryPolicy::new(1_000_000, 1, 100_000_000, 10_000_000),
            )
            .unwrap(),
            QueryResult::Rows {
                columns: vec!["c".to_owned()],
                rows: vec![vec![QueryValue::Count(3)]],
            },
        );
        let digest = txn.staged_effect_digest().unwrap();
        let probe = Arc::new(SimulationCheckpointProbe::new(None));
        let expected = txn
            .execute_graph_set_governed(
                &db,
                &cx.with_checkpoint_probe(probe.clone()),
                &single,
                policy(),
            )
            .unwrap();
        let calls = probe.calls();
        assert!(calls > 20);
        for stop in [1, calls / 2, calls] {
            let probe = Arc::new(SimulationCheckpointProbe::new(Some(stop)));
            let result = txn.execute_graph_set_governed(
                &db,
                &cx.with_checkpoint_probe(probe.clone()),
                &single,
                policy(),
            );
            assert!(
                matches!(result, Err(GqlQueryError::Interrupted(_))),
                "stop={stop}: {result:?}",
            );
            assert_eq!(probe.calls(), stop, "continued after interruption");
        }
        assert_eq!(
            txn.execute_graph_set_governed(&db, cx, &single, policy())
                .unwrap(),
            expected,
        );
        assert_eq!(db.frontier().unwrap(), frontier);
        assert_eq!(txn.staged_effect_digest().unwrap(), digest);
        txn.abort();
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
}

/// Eligibility applies before each lane's candidate limit. Node 5 loses the
/// unrestricted top-one searches, and graph traversal reaches it only through
/// three ineligible intermediate vertices.
#[test]
fn transaction_eligible_precedes_lane_limits_and_preserves_transit_and_corpus() {
    run_transaction(async |commit, cx, txcx| {
        let mut db = open(commit, false).await;
        let txn = db.begin(txcx).unwrap();
        let params = GqlParameters::new();
        let cases = [
            (
                "text => 'engine', text_property => 'body'",
                [None, Some(1), None, None],
            ),
            (
                "vector => [1.0, 0.0], vector_properties => ['e0', 'e1']",
                [Some(1), None, None, None],
            ),
            (
                "vector => [1.0, 0.0], vector_property => 'emb'",
                [Some(1), None, None, None],
            ),
            (
                "text => 'quasar', text_property => 'body', seeds => [1], \
                 relation => 'CITES', max_hops => 4, graph_candidates => 1",
                [None, None, Some(1), Some(4)],
            ),
            (
                "text => 'engine', text_property => 'body', vector => [1.0, 0.0], \
                 vector_properties => ['e0', 'e1'], seeds => [1], relation => 'CITES', \
                 max_hops => 4, graph_candidates => 1",
                [Some(1), Some(1), Some(1), Some(4)],
            ),
        ];
        for (arguments, ranks_and_hops) in cases {
            let unrestricted =
                format!("CALL hybrid.search({arguments}, candidates => 1, k => 1) {OUTPUTS}");
            let control = rows(
                txn.query(&db, cx, &unrestricted, &params, symbols, policy())
                    .unwrap(),
            );
            assert_eq!(control.1.len(), 1, "{arguments}");
            assert_ne!(control.1[0][0], GraphValue::Vertex(VId(5)), "{arguments}");
            let filtered = format!(
                "CALL hybrid.search({arguments}, eligible => [5], candidates => 1, k => 1) \
                 {OUTPUTS}"
            );
            let actual = rows(
                txn.query(&db, cx, &filtered, &params, symbols, policy())
                    .unwrap(),
            );
            assert_eq!(actual.1.len(), 1, "{arguments}");
            assert_eq!(actual.1[0][0], GraphValue::Vertex(VId(5)), "{arguments}");
            let expected = ranks_and_hops.map(|value| {
                GraphValue::Scalar(value.map_or(CanonicalScalar::Null, CanonicalScalar::Int))
            });
            assert_eq!(actual.1[0][2..], expected, "{arguments}");
            assert_eq!(
                actual,
                rows(db.query(cx, &filtered, &params, symbols, policy()).unwrap()),
                "immutable and transaction hosts disagree: {arguments}",
            );
        }
        // Ranks change after eligibility, but the raw BM25 score must still
        // use all six documents. Compare to an unrestricted, untruncated read.
        let corpus = rows(
            txn.query(
                &db,
                cx,
                "CALL hybrid.search(text => 'engine', text_property => 'body', \
                 candidates => 6, k => 6) YIELD node, text_score RETURN node, text_score",
                &params,
                symbols,
                policy(),
            )
            .unwrap(),
        );
        let wanted = corpus
            .1
            .iter()
            .find(|row| row[0] == GraphValue::Vertex(VId(5)))
            .unwrap();
        let selected = rows(
            txn.query(
                &db,
                cx,
                "CALL hybrid.search(text => 'engine', text_property => 'body', \
                 eligible => [5], candidates => 1, k => 1) \
                 YIELD node, text_score RETURN node, text_score",
                &params,
                symbols,
                policy(),
            )
            .unwrap(),
        );
        assert_eq!(selected.1, std::slice::from_ref(wanted));
        txn.abort();
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
}

#[test]
fn transaction_eligible_reads_staged_changes_and_matches_the_committed_result() {
    run_transaction(async |commit, cx, txcx| {
        let mut db = open(commit, false).await;
        let frontier = db.frontier().unwrap();
        let params = GqlParameters::new();
        let statement = "CALL hybrid.search(text => 'engine', text_property => 'body', \
                         vector => [1.0, 0.0], vector_properties => ['e0', 'e1'], \
                         eligible => [5, 6, 7], label => 'Doc', seeds => [1], \
                         relation => 'CITES', max_hops => 2, candidates => 10, k => 3) \
                         YIELD node, score, graph_hops \
                         RETURN node, node.title AS title, score, graph_hops ORDER BY node";
        let before = db.query(cx, statement, &params, symbols, policy()).unwrap();
        let mut txn = db.begin(txcx).unwrap();
        let mut change = WriteBatch::new(CITES);
        change.delete_vertex(VId(5));
        change.set_vertex_property(VId(6), TITLE, Some(text("Updated Shannon")));
        change.set_vertex_property(VId(6), BODY, Some(text("engine engine")));
        change.set_vertex_property(VId(6), E0, Some(float(1.0)));
        change.set_vertex_property(VId(6), E1, Some(float(0.0)));
        change.create_vertex(
            VId(7),
            vec![DOC],
            vec![
                (TITLE, text("New eligible document")),
                (BODY, text("analytical engine")),
                (E0, float(0.75)),
                (E1, float(0.25)),
            ],
        );
        change.add_edge(EId(70), VId(1), VId(6), vec![]);
        change.add_edge(EId(71), VId(6), VId(7), vec![]);
        txn.write(&mut db, change).unwrap();
        let digest = txn.staged_effect_digest().unwrap();
        let answer = txn
            .query(&db, cx, statement, &params, symbols, policy())
            .unwrap();
        let actual = rows(answer.clone()).1;
        assert_eq!(
            actual.iter().map(|row| row[0].clone()).collect::<Vec<_>>(),
            [GraphValue::Vertex(VId(6)), GraphValue::Vertex(VId(7))],
        );
        assert_eq!(actual[0][1], GraphValue::Scalar(text("Updated Shannon")));
        assert_eq!(
            actual[1][1],
            GraphValue::Scalar(text("New eligible document"))
        );
        assert_eq!(actual[0][3], GraphValue::Scalar(CanonicalScalar::Int(1)));
        assert_eq!(actual[1][3], GraphValue::Scalar(CanonicalScalar::Int(2)));
        assert_ne!(answer, before);
        assert_eq!(
            db.query(cx, statement, &params, symbols, policy()).unwrap(),
            before
        );
        assert_eq!(db.frontier().unwrap(), frontier);
        assert_eq!(txn.staged_effect_digest().unwrap(), digest);
        assert!(matches!(
            txn.finish(&mut db, commit).await.unwrap(),
            fgdb_types::EmbeddedTxnCompletion::WriteCommitted { .. },
        ));
        assert_eq!(
            db.query(cx, statement, &params, symbols, policy()).unwrap(),
            answer
        );
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
}

#[test]
fn transaction_eligible_distinguishes_omission_empty_duplicates_and_bad_ids() {
    run_transaction(async |commit, cx, txcx| {
        let mut db = open(commit, false).await;
        let mut wide = WriteBatch::new(CITES);
        wide.create_vertex(
            VId(u128::MAX),
            vec![DOC],
            vec![(E0, float(0.25)), (E1, float(0.75))],
        );
        db.write(commit, wide).await.unwrap();
        let frontier = db.frontier().unwrap();
        let txn = db.begin(txcx).unwrap();
        let digest = txn.staged_effect_digest().unwrap();
        let params = GqlParameters::new();
        let read = |extra: &str, params: &GqlParameters| {
            txn.query(
                &db,
                cx,
                &format!(
                    "CALL hybrid.search(vector => [1.0, 0.0], \
                     vector_properties => ['e0', 'e1'], candidates => 1, k => 1{extra}) \
                     YIELD node RETURN node"
                ),
                params,
                symbols,
                policy(),
            )
        };
        let unrestricted = read("", &params).unwrap();
        assert_eq!(read(", eligible => NULL", &params).unwrap(), unrestricted);
        assert!(
            rows(read(", eligible => []", &params).unwrap())
                .1
                .is_empty()
        );
        let selected = read(", eligible => [5]", &params).unwrap();
        assert_eq!(rows(selected.clone()).1, [vec![GraphValue::Vertex(VId(5))]]);
        assert_eq!(read(", eligible => [5, 5, 5]", &params).unwrap(), selected);
        let typed = GqlParameters::new()
            .with_list(
                "allowed",
                vec![
                    GraphValue::Vertex(VId(5)),
                    GraphValue::Scalar(CanonicalScalar::Int(5)),
                ],
            )
            .unwrap();
        assert_eq!(read(", eligible => $allowed", &typed).unwrap(), selected);
        let wide = GqlParameters::new()
            .with_list("allowed", vec![GraphValue::Vertex(VId(u128::MAX))])
            .unwrap();
        assert_eq!(
            rows(read(", eligible => $allowed", &wide).unwrap()).1,
            [vec![GraphValue::Vertex(VId(u128::MAX))]],
        );
        for invalid in ["TRUE", "[NULL]", "[-1]", "['5']", "[1.0]"] {
            let error = read(&format!(", eligible => {invalid}"), &params).unwrap_err();
            assert!(
                matches!(
                    error,
                    QueryError::TransactionSet(ref error) if matches!(error.as_ref(),
                        GqlQueryError::Source(GraphSetExecutionError::Source(
                            fgdb::WriteTxnError::Gql(GqlError::Procedure(ProcedureError::Search(
                                HybridCallError::Argument { name: "eligible", .. }
                                | HybridCallError::Index(fgdb_beacon::BeaconError::InvalidQuery(_))
                            )))
                        ))
                    )
                ),
                "{invalid}: {error:?}"
            );
        }
        assert_eq!(read(", eligible => [5]", &params).unwrap(), selected);
        assert_eq!(db.frontier().unwrap(), frontier);
        assert_eq!(txn.staged_effect_digest().unwrap(), digest);
        txn.abort();
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
}

/// Excluded documents still determine BM25 statistics; excluded intermediate
/// vertices and edges still determine reachability. Both remain dependencies
/// even when the caller rolls back the savepoint that surrounded the search.
#[test]
fn transaction_eligible_keeps_pinned_excluded_reads_and_savepoint_conflicts() {
    run_transaction(async |commit, cx, txcx| {
        for change_edge in [false, true] {
            let mut db = open(commit, false).await;
            let mut txn = db.begin(txcx).unwrap();
            txn.savepoint(&db, "before_eligible_search").unwrap();
            let params = GqlParameters::new();
            let statement = "CALL hybrid.search(text => 'engine', text_property => 'body', \
                             seeds => [1], relation => 'CITES', max_hops => 4, \
                             eligible => [5], candidates => 1, graph_candidates => 1, k => 1) \
                             YIELD node, text_score, graph_hops RETURN node, text_score, graph_hops";
            let pinned = txn
                .query(&db, cx, statement, &params, symbols, policy())
                .unwrap();
            assert_eq!(rows(pinned.clone()).1[0][0], GraphValue::Vertex(VId(5)));
            let mut winner = WriteBatch::new(CITES);
            if change_edge {
                winner.delete_edge(EId(2)); // ineligible 2 -> ineligible 3
            } else {
                // An excluded nonmatching document joins the term's corpus.
                winner.set_vertex_property(VId(6), BODY, Some(text("engine engine")));
            }
            db.write(commit, winner).await.unwrap();
            let frontier = db.frontier().unwrap();
            let live = db.query(cx, statement, &params, symbols, policy()).unwrap();
            assert_ne!(live, pinned, "the excluded change must affect the control");
            assert_eq!(
                txn.query(&db, cx, statement, &params, symbols, policy())
                    .unwrap(),
                pinned,
                "the open transaction must keep its original corpus and topology",
            );
            txn.rollback_to_savepoint(&db, "before_eligible_search")
                .unwrap();
            // There is deliberately no read after rollback to restore a
            // witness accidentally discarded with the savepoint's writes.
            assert!(matches!(
                txn.finish(&mut db, commit).await,
                Err(fgdb::WriteTxnError::Write(
                    fgdb::WriteError::FirstCommitterWins { .. }
                )),
            ));
            assert_eq!(db.frontier().unwrap(), frontier);
            assert_eq!(txcx.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn transaction_eligible_shares_budgets_and_never_publishes_a_refused_prefix() {
    run_transaction(async |commit, cx, txcx| {
        let mut db = open(commit, false).await;
        let frontier = db.frontier().unwrap();
        let mut txn = db.begin(txcx).unwrap();
        let mut prefix = WriteBatch::new(CITES);
        prefix.set_vertex_property(VId(6), TITLE, Some(text("Uncommitted title")));
        txn.write(&mut db, prefix).unwrap();
        let digest = txn.staged_effect_digest().unwrap();
        let statement = "CALL hybrid.search(text => 'engine', text_property => 'body', \
                         vector => [1.0, 0.0], vector_properties => ['e0', 'e1'], \
                         seeds => [1], max_hops => 4, eligible => [5, 6], \
                         candidates => 2, graph_candidates => 2, k => 2) YIELD node RETURN node";
        let plan = fgdb_gql::PreparedGraphSetText::prepare(
            &format!("{statement} UNION ALL {statement}"),
            symbols,
        )
        .unwrap()
        .bind_parameters(&GqlParameters::new())
        .unwrap();
        // Warm the existing read-set witnesses before measuring the same
        // execution's exact shared boundaries across both filtered calls.
        txn.execute_graph_set_governed(&db, cx, &plan, policy())
            .unwrap();
        let expected = txn
            .execute_graph_set_governed(&db, cx, &plan, policy())
            .unwrap();
        assert_eq!(expected.value.len(), 4);
        let exact = GqlQueryPolicy::new(
            expected.rows.snapshot_records,
            expected.rows.result_rows,
            expected.evaluator.work_units,
            expected.evaluator.scratch_entries,
        );
        assert_eq!(
            txn.execute_graph_set_governed(&db, cx, &plan, exact)
                .unwrap(),
            expected
        );
        for work in [false, true] {
            let mut short = exact;
            if work {
                short.evaluator.max_work_units -= 1;
            } else {
                short.evaluator.max_scratch_entries -= 1;
            }
            assert!(
                txn.execute_graph_set_governed(&db, cx, &plan, short)
                    .is_err()
            );
            assert_eq!(db.frontier().unwrap(), frontier);
            assert_eq!(txn.staged_effect_digest().unwrap(), digest);
        }
        let probe = Arc::new(SimulationCheckpointProbe::new(None));
        assert_eq!(
            txn.execute_graph_set_governed(
                &db,
                &cx.with_checkpoint_probe(probe.clone()),
                &plan,
                policy(),
            )
            .unwrap(),
            expected,
        );
        let checkpoints = probe.calls();
        assert!(checkpoints > 20);
        for stop in [1, checkpoints / 2, checkpoints] {
            let probe = Arc::new(SimulationCheckpointProbe::new(Some(stop)));
            let result = txn.execute_graph_set_governed(
                &db,
                &cx.with_checkpoint_probe(probe.clone()),
                &plan,
                policy(),
            );
            assert!(
                matches!(result, Err(GqlQueryError::Interrupted(_))),
                "{result:?}"
            );
            assert_eq!(probe.calls(), stop, "continued after cancellation");
            assert_eq!(db.frontier().unwrap(), frontier);
            assert_eq!(txn.staged_effect_digest().unwrap(), digest);
        }
        assert_eq!(
            txn.execute_graph_set_governed(&db, cx, &plan, policy())
                .unwrap(),
            expected
        );
        txn.abort();
        assert_eq!(db.frontier().unwrap(), frontier);
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
}

/// A privileged maintained corpus must never supply a scoped query's BM25
/// statistics, candidate ranks or observable read allowance.
#[test]
fn registered_privileged_search_indexes_do_not_change_authorized_retrieval() {
    run(async |commit, cx| {
        let mut full = open(commit, true).await;
        let clean = open(commit, false).await;
        full.register_beacon_index(cx, &options(true, false), ReadPolicy::default())
            .unwrap();
        let authority =
            Authority::new(AuthKey::from_seed(4402), NS, "main", SchemaEpoch(0), 1).unwrap();
        let mut grant = Grant::read_only(
            "main",
            1000,
            QueryLimits {
                max_nodes: 1000,
                max_work: 100_000_000,
                max_rows: 100,
            },
        );
        grant.labels = Scope::only([DOC]);
        grant.properties = Scope::only([BODY]);
        let token = authority.issue_at(&grant, 100).unwrap();
        let statement = "CALL hybrid.search(text => 'analytical engine', text_property => 'body', \
             candidates => 6, k => 6) YIELD node, score, text_rank, text_score \
             RETURN node, score, text_rank, text_score";
        let params = GqlParameters::new();
        let expected = clean
            .query(cx, statement, &params, symbols, policy())
            .unwrap();
        let unscoped = full
            .query(cx, statement, &params, symbols, policy())
            .unwrap();
        assert_ne!(
            unscoped, expected,
            "hidden corpus must be a live oracle mutation"
        );
        let scoped = full
            .query_authorized(
                cx,
                &authority,
                &token,
                "main",
                statement,
                &params,
                symbols,
                policy(),
                || 100,
            )
            .unwrap();
        assert_eq!(scoped, expected);
        let mut update = WriteBatch::new(CITES);
        update.set_vertex_property(
            VId(90),
            BODY,
            Some(text("analytical engine ".repeat(20).as_str())),
        );
        full.write(commit, update).await.unwrap();
        assert_eq!(
            full.query_authorized(
                cx,
                &authority,
                &token,
                "main",
                statement,
                &params,
                symbols,
                policy(),
                || 100,
            )
            .unwrap(),
            expected,
            "a maintained tick over hidden data cannot alter scoped scores or ranks"
        );
    });
}

#[test]
fn token_prefix_modes_bind_all_or_any_prefix_and_enforce_the_expansion_bound() {
    run(async |commit, cx| {
        let db = open(commit, false).await;
        let statement = "CALL hybrid.search(text => 'eng comp', text_property => 'body', \
            text_match => $mode, max_expansions => $cap, k => 10) YIELD node \
            MATCH (node:Doc) RETURN node ORDER BY node";
        let parameters = |mode: &str, cap| {
            GqlParameters::new()
                .with_text("mode", mode).unwrap()
                .with_int64("cap", cap).unwrap()
        };
        for (mode, expected) in [("prefix", vec![1, 2, 3, 4, 5]), ("prefix-all", vec![5])] {
            let (_, result) = rows(db.query(cx, statement, &parameters(mode, 8), symbols, policy()).unwrap());
            assert_eq!(
                result,
                expected.into_iter().map(|id| vec![GraphValue::Vertex(VId(id))]).collect::<Vec<_>>(),
            );
            let refused = db.query(cx, statement, &parameters(mode, 1), symbols, policy()).unwrap_err();
            assert!(matches!(search_error(refused), Ok(HybridCallError::Index(_))));
        }
    });
}

const BOOLEAN_CALL: &str = "CALL hybrid.search(text_required => $required, \
    text_optional => $optional, text_excluded => $excluded, \
    text_minimum_optional => $minimum, text_property => 'body', \
    candidates => 10, k => 10) YIELD node, score, text_rank, text_score \
    MATCH (node:Doc) RETURN node, node.title ORDER BY node";

fn boolean_parameters(
    required: &str,
    optional: &str,
    excluded: &str,
    minimum: i64,
) -> GqlParameters {
    GqlParameters::new()
        .with_text("required", required)
        .unwrap()
        .with_text("optional", optional)
        .unwrap()
        .with_text("excluded", excluded)
        .unwrap()
        .with_int64("minimum", minimum)
        .unwrap()
}

#[test]
fn boolean_retrieval_composes_with_native_parameters_and_property_reads() {
    run(async |commit, cx| {
        let db = open(commit, false).await;
        for (required, optional, excluded, minimum, expected_ids) in [
            (
                "engine",
                "analytical compilers",
                "difference",
                1,
                vec![1, 4, 5],
            ),
            ("", "analytical compilers", "difference", 0, vec![1, 4, 5]),
            ("engine", "analytical compilers", "difference", 2, vec![]),
            ("engine", "", "engine", 0, vec![]),
            ("", "", "difference", 0, vec![]),
            (
                "ENGINE engine",
                "ANALYTICAL analytical",
                "difference",
                1,
                vec![1, 4],
            ),
        ] {
            let parameters = boolean_parameters(required, optional, excluded, minimum);
            let (columns, result) = rows(
                db.query(cx, BOOLEAN_CALL, &parameters, symbols, policy())
                    .unwrap(),
            );
            assert_eq!(columns.len(), 2);
            assert_eq!(
                result.iter().map(|row| row[0].clone()).collect::<Vec<_>>(),
                expected_ids
                    .iter()
                    .map(|id| GraphValue::Vertex(VId(*id)))
                    .collect::<Vec<_>>(),
            );
            for (row, id) in result.iter().zip(expected_ids) {
                let title = match id {
                    1 => "Ada",
                    4 => "Lovelace",
                    5 => "Hopper",
                    _ => unreachable!("literal expected membership"),
                };
                assert_eq!(row[1], GraphValue::Scalar(text(title)));
            }
        }
    });
}

#[test]
fn boolean_call_arguments_refuse_before_limit_and_keep_clause_values_private() {
    run(async |commit, cx| {
        let db = open(commit, false).await;
        let private = "non_public_search_value_b5c9";
        let parameters = GqlParameters::new().with_text("private", private).unwrap();
        for (arguments, expected_argument) in [
            (
                "text_required => 7, text_optional => $private, text_property => 'body'",
                Some("text_required"),
            ),
            (
                "text_required => $private, text_optional => true, text_property => 'body'",
                Some("text_optional"),
            ),
            (
                "text_required => $private, text_excluded => [$private], text_property => 'body'",
                Some("text_excluded"),
            ),
            (
                "text_required => $private, text_minimum_optional => -1, text_property => 'body'",
                Some("text_minimum_optional"),
            ),
            (
                "text_required => $private, text_minimum_optional => 1.5, text_property => 'body'",
                Some("text_minimum_optional"),
            ),
            (
                "text_required => $private, text_minimum_optional => $private, text_property => 'body'",
                Some("text_minimum_optional"),
            ),
            ("text_required => $private", None),
            (
                "text => $private, text_minimum_optional => 1, text_property => 'body'",
                None,
            ),
            (
                "text_required => $private, text => $private, text_property => 'body'",
                None,
            ),
            (
                "text_required => $private, text_match => 'any', text_property => 'body'",
                None,
            ),
            (
                "text_required => $private, max_expansions => 1, text_property => 'body'",
                None,
            ),
        ] {
            for tail in ["", " LIMIT 0"] {
                let statement =
                    format!("CALL hybrid.search({arguments}) YIELD node RETURN node{tail}");
                let error = db
                    .query(cx, &statement, &parameters, symbols, policy())
                    .unwrap_err();
                assert!(
                    !format!("{error:?} {error}").contains(private),
                    "refusal diagnostics must not echo parameter values",
                );
                let refusal = search_error(error).unwrap();
                match (expected_argument, refusal) {
                    (Some(expected), HybridCallError::Argument { name, .. }) => {
                        assert_eq!(name, expected);
                    }
                    (None, HybridCallError::Combination(_)) => {}
                    (expected, actual) => {
                        panic!("unexpected Boolean binding refusal for {expected:?}: {actual:?}");
                    }
                }
            }
        }
    });
}

#[test]
fn null_boolean_arguments_preserve_the_existing_absent_argument_contract() {
    run(async |commit, cx| {
        let db = open(commit, false).await;
        let absent = GqlParameters::new().with_null("absent").unwrap();
        let outputs = "YIELD node, score, text_rank, text_score \
                       RETURN node, score, text_rank, text_score";
        for (ordinary, with_absent) in [
            (
                "text_required => 'engine', text_property => 'body'",
                "text_required => 'engine', text_property => 'body', \
                 text_optional => $absent, text_excluded => $absent, \
                 text_minimum_optional => $absent, text => $absent, \
                 text_match => $absent, max_expansions => $absent",
            ),
            (
                "text => 'engine', text_property => 'body'",
                "text => 'engine', text_property => 'body', \
                 text_required => $absent, text_optional => $absent, \
                 text_excluded => $absent, text_minimum_optional => $absent",
            ),
            (
                "vector => [1.0, 0.0], vector_properties => ['e0', 'e1']",
                "vector => [1.0, 0.0], vector_properties => ['e0', 'e1'], \
                 text_required => $absent, text_optional => $absent, \
                 text_excluded => $absent, text_minimum_optional => $absent",
            ),
        ] {
            let expected = db
                .query(
                    cx,
                    &format!("CALL hybrid.search({ordinary}) {outputs}"),
                    &GqlParameters::new(),
                    symbols,
                    policy(),
                )
                .unwrap();
            assert_eq!(
                db.query(
                    cx,
                    &format!("CALL hybrid.search({with_absent}) {outputs}"),
                    &absent,
                    symbols,
                    policy(),
                )
                .unwrap(),
                expected,
            );
        }
    });
}

#[test]
fn boolean_text_fuses_with_vector_and_graph_without_filtering_their_support() {
    run(async |commit, cx| {
        let db = open(commit, false).await;
        let embedding = [1.0, 0.0];
        let mut request = query("", &embedding, 6, 6, 6);
        request.retrieval.boolean_text = Some(BooleanTextQuery {
            required: "engine",
            optional: "analytical compilers",
            excluded: "difference",
            minimum_optional: 1,
        });
        request.retrieval.text_candidates = 6;
        request.retrieval.profile = ExactRrfProfile::new(60, 1, 1).unwrap();
        let oracle = db
            .beacon_search_graph(
                cx,
                &options(true, true),
                request,
                ExpansionSpec {
                    seeds: &[VId(1)],
                    relation: Some(CITES),
                    direction: ExpansionDirection::Outgoing,
                    max_hops: 2,
                    include_seeds: false,
                    limits: ExpansionLimits::default(),
                },
            )
            .unwrap();
        let expected = ordered((Vec::new(), expected(oracle))).1;
        assert_eq!(expected.len(), 6);
        for (row, id) in expected.iter().zip(1..=6_u128) {
            assert_eq!(row[0], GraphValue::Vertex(VId(id)));
            let is_null =
                |cell: &GraphValue| matches!(cell, GraphValue::Scalar(CanonicalScalar::Null));
            assert!(!is_null(&row[2]), "every vertex has vector support");
            assert_eq!(!is_null(&row[3]), matches!(id, 1 | 4 | 5));
            assert_eq!(!is_null(&row[4]), matches!(id, 2 | 3));
        }
        let parameters = boolean_parameters("engine", "analytical compilers", "difference", 1);
        for access in ["indexed", "materialized"] {
            let statement = format!(
                "CALL hybrid.search(text_required => $required, text_optional => $optional, \
                 text_excluded => $excluded, text_minimum_optional => $minimum, \
                 text_property => 'body', vector => [1.0, 0.0], \
                 vector_properties => ['e0', 'e1'], vector_encoding => 'coordinates', \
                 metric => 'cosine', seeds => [1], relation => 'CITES', max_hops => 2, \
                 graph_access => '{access}', candidates => 6, graph_candidates => 6, k => 6) \
                 {OUTPUTS}"
            );
            assert_eq!(
                ordered(rows(
                    db.query(cx, &statement, &parameters, symbols, policy())
                        .unwrap()
                ))
                .1,
                expected,
                "Boolean text must use the ordinary three-lane rank owner under {access}",
            );
        }
    });
}

#[test]
fn boolean_calls_use_the_transaction_overlay_through_savepoint_and_commit() {
    run_transaction(async |commit, cx, txcx| {
        let mut db = open(commit, false).await;
        let parameters = boolean_parameters("engine", "analytical compilers", "difference", 1);
        let original = db
            .query(cx, BOOLEAN_CALL, &parameters, symbols, policy())
            .unwrap();
        let frontier = db.frontier().unwrap();
        let mut txn = db.begin(txcx).unwrap();
        txn.savepoint(&db, "before_boolean_changes").unwrap();
        let mut update = WriteBatch::new(CITES);
        update.set_vertex_property(VId(1), BODY, Some(text("engine analytical difference")));
        update.set_vertex_property(VId(3), BODY, Some(text("engine analytical")));
        txn.write(&mut db, update.clone()).unwrap();
        let digest = txn.staged_effect_digest().unwrap();
        let staged = txn
            .query(&db, cx, BOOLEAN_CALL, &parameters, symbols, policy())
            .unwrap();
        assert_eq!(
            rows(staged.clone()).1,
            [(3, "Turing"), (4, "Lovelace"), (5, "Hopper")].map(|(id, title)| vec![
                GraphValue::Vertex(VId(id)),
                GraphValue::Scalar(text(title))
            ]),
        );
        assert_eq!(db.frontier().unwrap(), frontier);
        assert_eq!(txn.staged_effect_digest().unwrap(), digest);
        assert_eq!(
            db.query(cx, BOOLEAN_CALL, &parameters, symbols, policy())
                .unwrap(),
            original
        );
        txn.rollback_to_savepoint(&db, "before_boolean_changes")
            .unwrap();
        assert_eq!(
            txn.query(&db, cx, BOOLEAN_CALL, &parameters, symbols, policy())
                .unwrap(),
            original,
        );
        txn.write(&mut db, update).unwrap();
        assert!(matches!(
            txn.finish(&mut db, commit).await.unwrap(),
            fgdb_types::EmbeddedTxnCompletion::WriteCommitted { .. },
        ));
        assert_eq!(
            db.query(cx, BOOLEAN_CALL, &parameters, symbols, policy())
                .unwrap(),
            staged
        );
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
}

#[test]
fn boolean_calls_cannot_reuse_hidden_text_statistics_from_a_maintained_index() {
    run(async |commit, cx| {
        let mut full = open(commit, true).await;
        let clean = open(commit, false).await;
        full.register_beacon_index(cx, &options(true, false), ReadPolicy::default())
            .unwrap();
        let authority =
            Authority::new(AuthKey::from_seed(4403), NS, "main", SchemaEpoch(0), 1).unwrap();
        let mut grant = Grant::read_only(
            "main",
            1000,
            QueryLimits {
                max_nodes: 1000,
                max_work: 100_000_000,
                max_rows: 100,
            },
        );
        grant.labels = Scope::only([DOC]);
        grant.properties = Scope::only([BODY]);
        let token = authority.issue_at(&grant, 100).unwrap();
        let statement = "CALL hybrid.search(text_required => 'engine', \
            text_optional => 'analytical compilers', text_excluded => 'difference', \
            text_minimum_optional => 1, text_property => 'body', candidates => 6, k => 6) \
            YIELD node, score, text_rank, text_score RETURN node, score, text_rank, text_score";
        let parameters = GqlParameters::new();
        let expected = clean
            .query(cx, statement, &parameters, symbols, policy())
            .unwrap();
        assert_eq!(
            ordered(rows(expected.clone()))
                .1
                .iter()
                .map(|row| row[0].clone())
                .collect::<Vec<_>>(),
            [1, 4, 5].map(|id| GraphValue::Vertex(VId(id)))
        );
        assert_ne!(
            full.query(cx, statement, &parameters, symbols, policy())
                .unwrap(),
            expected,
            "the secret document must actually affect unrestricted membership and scoring"
        );
        for mutate_hidden in [false, true] {
            if mutate_hidden {
                let mut update = WriteBatch::new(CITES);
                update.set_vertex_property(
                    VId(90),
                    BODY,
                    Some(text("engine analytical ".repeat(20).as_str())),
                );
                full.write(commit, update).await.unwrap();
            }
            assert_eq!(
                full.query_authorized(
                    cx,
                    &authority,
                    &token,
                    "main",
                    statement,
                    &parameters,
                    symbols,
                    policy(),
                    || 100
                )
                .unwrap(),
                expected,
                "hidden changes cannot influence Boolean candidates, BM25 scores or RRF ranks",
            );
        }
    });
}
