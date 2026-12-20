//! Integration tests for [`fgdb::Database::read_meter`] and
//! [`fgdb::EmbeddedReadView::read_meter`] (issue #5).
//!
//! Proves:
//! 1. Two snapshots with no intervening reads are equal and have zero delta.
//! 2. Every public read entry point on [`Database`] and [`EmbeddedReadView`]
//!    increments its corresponding counter(s) accurately without cross-polluting
//!    unrelated counters.
//! 3. Pinned read views (`pinned_read_view` / `read_session` / `downgrade` ->
//!    `upgrade`) share their parent database's meter.
//! 4. Authorization refusals, `EXPLAIN` calls, and pre-observation errors
//!    perform zero substrate reads (`after == before`).
//! 5. Bounded point lookups do not trigger full-book vertex or edge scans.

#![forbid(unsafe_code)]

use asupersync::lab::run_async_under_lab;
use asupersync::security::key::AuthKey;
use fgdb::{
    Database, DatabaseKeys, GqlError, MemVfs, PreparedNativeRead, QueryError, QueryResult,
    ReadCounts, ReadError, RelationBind, ReplayRefusal, WriteBatch,
};
use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId, SchemaEpoch};
use fgdb_gql::algebra::{GlaDirection, GraphValueRow, PreparedGraphPattern};
use fgdb_gql::{
    GqlParameters, GqlQueryPolicy, GraphAggregate, GraphSetOperation, GraphSetQuantifier,
    GraphSymbol, GraphSymbolKind, GraphWalkBounds, PreparedGraphAggregate, PreparedGraphSet,
    PreparedGraphSetAggregate, PreparedGraphText,
};
use fgdb_types::{
    CanonicalScalar, CommitCx, CommitSeq, DatabaseSecurityNamespaceId, EId, PurposeContexts, VId,
};
use fgdb_warden::{Authority, Error as AuthError, Grant, QueryLimits, Rights, Scope};

const NS: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([0x51; 32]);
const OTHER_NS: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([0x52; 32]);
const BRANCH: &str = "main";
const R1: RelationId = RelationId(1);
const R2: RelationId = RelationId(2);

fn keys() -> DatabaseKeys {
    DatabaseKeys::new([0x41; 32], NS, [0x61; 32])
}

fn authority(seed: u64, namespace: DatabaseSecurityNamespaceId) -> Authority {
    Authority::new(
        AuthKey::from_seed(seed),
        namespace,
        "accounting-graph",
        SchemaEpoch(0),
        1,
    )
    .expect("authority")
}

fn read_grant() -> Grant {
    let mut grant = Grant::read_only(
        BRANCH,
        1000,
        QueryLimits {
            max_nodes: 1000,
            max_work: 1_000_000,
            max_rows: 1000,
        },
    );
    grant.labels = Scope::only([LabelId(1)]);
    grant.relations = Scope::only([R1]);
    grant.properties = Scope::only([PropertyKeyId(1)]);
    grant
}

fn policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(1000, 1000, 1_000_000, 1_000_000)
}

fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Label, "L") => Some(GraphSymbol::Label(LabelId(1))),
        (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(R1)),
        (GraphSymbolKind::Relation, "S") => Some(GraphSymbol::Relation(R2)),
        (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(PropertyKeyId(1))),
        _ => None,
    }
}

fn pattern(text: &str) -> PreparedGraphPattern<GraphValueRow> {
    PreparedGraphText::prepare(text, symbols)
        .expect("prepare pattern")
        .bind_parameters(&GqlParameters::new())
        .expect("bind pattern")
        .with_duplicates()
}

fn relation_bind() -> RelationBind {
    RelationBind::new().with_relation("R", R1)
}

fn row_count(result: &QueryResult) -> usize {
    match result {
        QueryResult::Rows { rows, .. } => rows.len(),
        other => panic!("expected QueryResult::Rows, got {other:?}"),
    }
}

async fn seeded_db(cx: &CommitCx) -> (Database<MemVfs>, CommitSeq) {
    let mut db = Database::open_memory(cx, keys())
        .await
        .expect("open memory");

    let mut b1 = WriteBatch::new(R1);
    b1.create_vertex(
        VId(1),
        vec![LabelId(1)],
        vec![
            (PropertyKeyId(1), CanonicalScalar::Int(10)),
            (PropertyKeyId(2), CanonicalScalar::Int(100)),
        ],
    );
    b1.create_vertex(
        VId(2),
        vec![LabelId(1)],
        vec![(PropertyKeyId(1), CanonicalScalar::Int(20))],
    );
    b1.create_vertex(VId(3), vec![LabelId(1)], vec![]);
    b1.add_edge(
        EId(10),
        VId(1),
        VId(2),
        vec![(PropertyKeyId(1), CanonicalScalar::Int(7))],
    );
    b1.add_edge(EId(11), VId(2), VId(3), vec![]);
    let first_seq = db.write(cx, b1).await.expect("write batch 1");

    let mut b2 = WriteBatch::new(R2);
    b2.add_edge(
        EId(20),
        VId(1),
        VId(3),
        vec![
            (PropertyKeyId(1), CanonicalScalar::Int(9)),
            (PropertyKeyId(2), CanonicalScalar::Int(99)),
        ],
    );
    db.write(cx, b2).await.expect("write batch 2");

    (db, first_seq)
}

#[test]
fn snapshot_equality_with_no_reads_between_snapshots() {
    let ((), report) = run_async_under_lab(0x5001, |root| async move {
        let ctx = PurposeContexts::narrow_runtime_root(&root);
        let (db, _) = seeded_db(&ctx.commit()).await;

        let a = db.read_meter();
        let b = db.read_meter();
        assert_eq!(a, b);
        assert_eq!(a, ReadCounts::default());
        assert!(a.is_zero());
        assert!((b - a).is_zero());
        assert_eq!((b - a).total_reads(), 0);
        assert_eq!((b - a).total_rows(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn every_database_read_entry_point_increments_its_counter() {
    let ((), report) = run_async_under_lab(0x5002, |root| async move {
        let ctx = PurposeContexts::narrow_runtime_root(&root);
        let commit_cx = ctx.commit();
        let query_cx = ctx.query();
        let (db, seq1) = seeded_db(&commit_cx).await;
        let frontier = db.frontier().expect("frontier");

        // 1. vertex & vertex_at (existing with 2 props, and absent with 0 props)
        let before = db.read_meter();
        assert!(db.vertex(VId(1)).expect("vertex 1").is_some());
        assert!(
            db.vertex_at(VId(999), seq1)
                .expect("absent vertex")
                .is_none()
        );
        let d = db.read_meter() - before;
        assert_eq!(d.vertex_reads, 2);
        assert_eq!(d.property_reads, 2);
        assert_eq!(d.total_reads(), 2);

        // 2. vertices & vertices_at (3 vertices, total 3 property entries each call)
        let before = db.read_meter();
        assert_eq!(db.vertices().expect("vertices").len(), 3);
        assert_eq!(db.vertices_at(seq1).expect("vertices_at").len(), 3);
        let d = db.read_meter() - before;
        assert_eq!(d.vertices_scans, 2);
        assert_eq!(d.vertices_rows, 6);
        assert_eq!(d.property_reads, 6);
        assert_eq!(d.total_reads(), 2);

        // 3. edge & edge_at
        let before = db.read_meter();
        assert!(db.edge(EId(20)).expect("edge 20").is_some());
        assert!(
            db.edge_at(EId(10), seq1)
                .expect("edge 10 at seq1")
                .is_some()
        );
        assert!(
            db.edge_at(EId(20), seq1)
                .expect("edge 20 at seq1")
                .is_none()
        );
        let d = db.read_meter() - before;
        assert_eq!(d.edge_reads, 3);
        assert_eq!(d.property_reads, 3); // 2 props on EId(20) + 1 prop on EId(10)
        assert_eq!(d.total_reads(), 3);

        // 4. edges, edges_at, edges_by_relation_at
        let before = db.read_meter();
        assert_eq!(db.edges().expect("edges").len(), 3);
        assert_eq!(db.edges_at(seq1).expect("edges_at").len(), 2);
        assert_eq!(
            db.edges_by_relation_at(R2, frontier)
                .expect("edges_by_relation_at")
                .edges
                .len(),
            1
        );
        let d = db.read_meter() - before;
        assert_eq!(d.edges_scans, 3);
        assert_eq!(d.edges_rows, 6); // 3 + 2 + 1
        assert_eq!(d.property_reads, 6); // (1+0+2) + (1+0) + (2)
        assert_eq!(d.total_reads(), 3);

        // 5. neighbours, neighbours_at, in_neighbours, in_neighbours_at
        let before = db.read_meter();
        assert_eq!(db.neighbours(VId(1), R1).expect("neighbours"), vec![VId(2)]);
        assert_eq!(
            db.neighbours_at(VId(2), R1, seq1).expect("neighbours_at"),
            vec![VId(3)]
        );
        assert_eq!(
            db.in_neighbours(VId(3), R2).expect("in_neighbours"),
            vec![VId(1)]
        );
        assert_eq!(
            db.in_neighbours_at(VId(2), R1, seq1)
                .expect("in_neighbours_at"),
            vec![VId(1)]
        );
        let d = db.read_meter() - before;
        assert_eq!(d.neighbour_reads, 4);
        assert_eq!(d.neighbour_rows, 4);
        assert_eq!(d.total_reads(), 4);

        // 6. delta_since (empty after frontier, then full history from ORIGIN)
        let before = db.read_meter();
        let empty_batches: Vec<_> = db.delta_since(frontier).expect("delta empty").collect();
        assert!(empty_batches.is_empty());
        let d = db.read_meter() - before;
        assert_eq!(d.delta_since_calls, 1);
        assert_eq!(d.delta_since_batches, 0);
        assert_eq!(d.delta_since_rows, 0);

        let before = db.read_meter();
        let all_batches: Vec<_> = db
            .delta_since(CommitSeq::ORIGIN)
            .expect("delta all")
            .collect();
        let expected_batches = all_batches.len() as u64;
        let expected_rows: u64 = all_batches
            .iter()
            .flat_map(|batch| batch.coordinate_entries())
            .map(|entry| entry.rows.len() as u64)
            .sum();
        assert!(expected_batches >= 2);
        assert!(expected_rows > 0);
        let d = db.read_meter() - before;
        assert_eq!(d.delta_since_calls, 1);
        assert_eq!(d.delta_since_batches, expected_batches);
        assert_eq!(d.delta_since_rows, expected_rows);
        assert_eq!(d.total_reads(), 1);

        // 7. Pinned & prepared GQL entry points (must NOT cross-pollute vertex_reads / edges_scans)
        let bind = relation_bind();
        let src = "MATCH (a)-[:R]->(b) RETURN b";
        let plan = db.prepare_gql_plan(src, &bind).expect("prepare gql plan");
        let before = db.read_meter();
        let r1 = db.execute_gql(src, &bind).expect("execute_gql");
        let r2 = db.execute_gql_at(src, &bind, seq1).expect("execute_gql_at");
        let (r3, _) = db
            .execute_gql_certified(src, &bind)
            .expect("execute_gql_certified");
        let (r4, _) = db
            .execute_gql_certified_at(src, &bind, seq1)
            .expect("execute_gql_certified_at");
        let r5 = db
            .execute_prepared_gql(&plan)
            .expect("execute_prepared_gql");
        let r6 = db
            .execute_prepared_gql_at(&plan, seq1)
            .expect("execute_prepared_gql_at");
        assert_eq!(r1.len(), 2);
        let total_gql_rows =
            (r1.len() + r2.len() + r3.len() + r4.len() + r5.len() + r6.len()) as u64;
        let d = db.read_meter() - before;
        assert_eq!(d.gql_reads, 6);
        assert_eq!(d.gql_rows, total_gql_rows);
        assert_eq!(d.vertex_reads, 0);
        assert_eq!(d.vertices_scans, 0);
        assert_eq!(d.edge_reads, 0);
        assert_eq!(d.edges_scans, 0);
        assert_eq!(d.total_reads(), 6);

        // 8. Native GQL: query, execute_certified, replay, query_aggregate_stream
        let params = GqlParameters::new();
        let before = db.read_meter();
        let qr = db
            .query(
                &query_cx,
                "MATCH (n:L) RETURN n.p AS p",
                &params,
                symbols,
                policy(),
            )
            .expect("native query");
        assert_eq!(row_count(&qr), 3);
        let d = db.read_meter() - before;
        assert_eq!(d.native_gql_reads, 1);
        assert_eq!(d.native_gql_rows, 3);
        assert_eq!(d.certified_reads, 0);
        assert_eq!(d.replay_reads, 0);

        let before = db.read_meter();
        let (cert_rows, cert) = db
            .execute_certified(
                &query_cx,
                "MATCH (n:L) RETURN n.p AS p",
                &params,
                symbols,
                policy(),
            )
            .expect("execute_certified");
        assert_eq!(row_count(&cert_rows), 3);
        let d = db.read_meter() - before;
        assert_eq!(d.certified_reads, 1);
        assert_eq!(d.certified_rows, 3);
        assert_eq!(d.native_gql_reads, 1);

        let before = db.read_meter();
        let replayed = db
            .replay(&query_cx, &cert, &params, symbols, policy())
            .expect("replay");
        assert_eq!(row_count(&replayed), 3);
        let d = db.read_meter() - before;
        assert_eq!(d.replay_reads, 1);
        assert_eq!(d.replay_rows, 3);
        assert_eq!(d.native_gql_reads, 1);

        // Streaming aggregate cursor: opening reads zero; pulling increments reads & rows.
        let before = db.read_meter();
        let mut cursor = db
            .query_aggregate_stream(
                &query_cx,
                "MATCH (n:L) RETURN COUNT(n) AS c",
                &params,
                symbols,
                policy(),
            )
            .expect("query_aggregate_stream");
        assert_eq!(db.read_meter(), before, "opening cursor must read zero");
        let streamed_rows: Vec<_> = cursor
            .by_ref()
            .collect::<Result<Vec<_>, _>>()
            .expect("stream");
        assert_eq!(streamed_rows.len(), 1);
        let d = db.read_meter() - before;
        assert_eq!(d.native_gql_reads, 1);
        assert_eq!(d.native_gql_rows, 1);

        // 9. Governed pattern / aggregate / set / set-aggregate / shortest-walk entry points
        let pat = pattern("MATCH (n:L) RETURN n.p AS p");
        let before = db.read_meter();
        let pat_exec = db
            .execute_graph_pattern_governed(&query_cx, &pat, policy())
            .expect("governed pattern");
        assert_eq!(pat_exec.value.len(), 3);
        let d = db.read_meter() - before;
        assert_eq!(d.native_gql_reads, 1);
        assert_eq!(d.native_gql_rows, 3);

        let agg = PreparedGraphAggregate::prepare(
            pat.clone(),
            &[],
            &[GraphAggregate::count_rows("c")],
            0,
            None,
        )
        .expect("prepared aggregate");
        let before = db.read_meter();
        let agg_exec = db
            .execute_graph_aggregate_governed(&query_cx, &agg, policy())
            .expect("governed aggregate");
        assert_eq!(agg_exec.value.len(), 1);
        let d = db.read_meter() - before;
        assert_eq!(d.native_gql_reads, 1);
        assert_eq!(d.native_gql_rows, 1);

        let set_q = PreparedGraphSet::from(pat.clone())
            .combine(
                GraphSetOperation::Union,
                GraphSetQuantifier::Distinct,
                PreparedGraphSet::from(pat.clone()),
            )
            .expect("prepared set");
        let before = db.read_meter();
        let set_exec = db
            .execute_graph_set_governed(&query_cx, &set_q, policy())
            .expect("governed set");
        assert_eq!(set_exec.value.len(), 3);
        let d = db.read_meter() - before;
        assert_eq!(d.native_gql_reads, 1);
        assert_eq!(d.native_gql_rows, 3);

        let set_agg = PreparedGraphSetAggregate::prepare(
            set_q,
            &[],
            &[GraphAggregate::count_rows("c")],
            0,
            None,
        )
        .expect("prepared set aggregate");
        let before = db.read_meter();
        let set_agg_exec = db
            .execute_graph_set_aggregate_governed(&query_cx, &set_agg, policy())
            .expect("governed set aggregate");
        assert_eq!(set_agg_exec.value.len(), 1);
        let d = db.read_meter() - before;
        assert_eq!(d.native_gql_reads, 1);
        assert_eq!(d.native_gql_rows, 1);

        let before = db.read_meter();
        let walk_exec = db
            .execute_all_shortest_walk_governed(
                &query_cx,
                VId(1),
                R1,
                GlaDirection::Forward,
                GraphWalkBounds::new(1, 2).expect("walk bounds"),
                policy(),
            )
            .expect("all shortest walk");
        assert_eq!(walk_exec.value.len(), 2);
        let d = db.read_meter() - before;
        assert_eq!(d.native_gql_reads, 1);
        assert_eq!(d.native_gql_rows, 2);

        // 10. Authorized entry points (pattern, query_authorized, PreparedNativeRead::execute_authorized, AuthorizedReadSession)
        let auth = authority(11, NS);
        let token = auth.issue_at(&read_grant(), 10).expect("issue token");

        let before = db.read_meter();
        let auth_pat = db
            .execute_graph_pattern_authorized(
                &query_cx,
                &auth,
                &token,
                BRANCH,
                &pat,
                policy(),
                || 10,
            )
            .expect("authorized pattern");
        assert_eq!(auth_pat.len(), 3);
        let d = db.read_meter() - before;
        assert_eq!(d.native_gql_reads, 1);
        assert_eq!(d.native_gql_rows, 3);

        let before = db.read_meter();
        let auth_q = db
            .query_authorized(
                &query_cx,
                &auth,
                &token,
                BRANCH,
                "MATCH (n:L) RETURN n.p AS p",
                &params,
                symbols,
                policy(),
                || 10,
            )
            .expect("query_authorized");
        assert_eq!(row_count(&auth_q), 3);
        let d = db.read_meter() - before;
        assert_eq!(d.native_gql_reads, 1);
        assert_eq!(d.native_gql_rows, 3);

        let prepared_native =
            PreparedNativeRead::prepare("MATCH (n:L) RETURN n.p AS p", &params, symbols)
                .expect("prepare native");
        let before = db.read_meter();
        let auth_prep = prepared_native
            .execute_authorized(
                &db,
                &query_cx,
                &auth,
                &token,
                BRANCH,
                &params,
                policy(),
                || 10,
            )
            .expect("execute_authorized");
        assert_eq!(row_count(&auth_prep), 3);
        let d = db.read_meter() - before;
        assert_eq!(d.native_gql_reads, 1);
        assert_eq!(d.native_gql_rows, 3);

        let before = db.read_meter();
        let mut session = db
            .authorized_read_session(&query_cx, &auth, &token, BRANCH, symbols, policy(), || 10)
            .expect("authorized_read_session");
        assert_eq!(db.read_meter(), before, "session open reads zero");
        let s_prep = session
            .prepare(&query_cx, "MATCH (n:L) RETURN n.p AS p", &params)
            .expect("session prepare");
        assert_eq!(db.read_meter(), before, "session prepare reads zero");
        let s_res1 = session
            .query(&query_cx, "MATCH (n:L) RETURN n.p AS p", &params)
            .expect("session query");
        let s_res2 = session
            .execute(&query_cx, &s_prep, &params)
            .expect("session execute");
        assert_eq!(row_count(&s_res1), 3);
        assert_eq!(row_count(&s_res2), 3);
        let d = db.read_meter() - before;
        assert_eq!(d.native_gql_reads, 2);
        assert_eq!(d.native_gql_rows, 6);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn pinned_read_view_and_weak_upgrade_share_parent_meter() {
    let ((), report) = run_async_under_lab(0x5003, |root| async move {
        let ctx = PurposeContexts::narrow_runtime_root(&root);
        let commit_cx = ctx.commit();
        let query_cx = ctx.query();
        let (db, _) = seeded_db(&commit_cx).await;

        let view = db.pinned_read_view().expect("pinned_read_view");
        let upgraded = view.downgrade().upgrade().expect("weak upgrade");
        assert_eq!(view.read_meter(), db.read_meter());
        assert_eq!(upgraded.read_meter(), db.read_meter());

        let before = db.read_meter();
        assert!(view.vertex(VId(1)).expect("view vertex").is_some());
        assert_eq!(upgraded.vertices().expect("upgraded vertices").len(), 3);
        assert!(view.edge(EId(10)).expect("view edge").is_some());
        assert_eq!(upgraded.edges().expect("upgraded edges").len(), 3);
        assert_eq!(
            view.edges_by_relation_at(R1, view.frontier())
                .expect("view rel edges")
                .edges
                .len(),
            2
        );
        assert_eq!(
            view.neighbours(VId(1), R1).expect("view neighbours").len(),
            1
        );
        assert_eq!(
            upgraded
                .in_neighbours(VId(2), R1)
                .expect("upgraded in_neighbours")
                .len(),
            1
        );
        let batches: Vec<_> = view
            .delta_since(CommitSeq::ORIGIN)
            .expect("view delta_since")
            .collect();
        assert!(!batches.is_empty());

        let bind = relation_bind();
        let gql_rows = view
            .execute_gql("MATCH (a)-[:R]->(b) RETURN b", &bind)
            .expect("view execute_gql");
        assert_eq!(gql_rows.len(), 2);

        let q_rows = upgraded
            .query(
                &query_cx,
                "MATCH (n:L) RETURN n.p AS p",
                &GqlParameters::new(),
                symbols,
                policy(),
            )
            .expect("view query");
        assert_eq!(row_count(&q_rows), 3);

        // Both view handles and parent Database report the exact same cumulative counts.
        assert_eq!(view.read_meter(), db.read_meter());
        assert_eq!(upgraded.read_meter(), db.read_meter());

        let d = db.read_meter() - before;
        assert_eq!(d.vertex_reads, 1);
        assert_eq!(d.vertices_scans, 1);
        assert_eq!(d.vertices_rows, 3);
        assert_eq!(d.edge_reads, 1);
        assert_eq!(d.edges_scans, 2);
        assert_eq!(d.edges_rows, 5);
        assert_eq!(d.neighbour_reads, 2);
        assert_eq!(d.neighbour_rows, 2);
        assert_eq!(d.delta_since_calls, 1);
        assert_eq!(d.delta_since_batches, batches.len() as u64);
        assert_eq!(d.gql_reads, 1);
        assert_eq!(d.gql_rows, 2);
        assert_eq!(d.native_gql_reads, 1);
        assert_eq!(d.native_gql_rows, 3);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn authorization_refusals_explain_and_pre_observation_errors_increment_zero() {
    let ((), report) = run_async_under_lab(0x5004, |root| async move {
        let ctx = PurposeContexts::narrow_runtime_root(&root);
        let commit_cx = ctx.commit();
        let query_cx = ctx.query();
        let (db, _) = seeded_db(&commit_cx).await;
        let frontier = db.frontier().expect("frontier");
        let future = CommitSeq(frontier.0 + 10);
        let params = GqlParameters::new();

        // Capture a valid certificate first so we can exercise a replay refusal below.
        let (_, cert) = db
            .execute_certified(
                &query_cx,
                "MATCH (n:L) WHERE n.p = $v RETURN n.p AS p",
                &GqlParameters::new().with_int64("v", 10).expect("param"),
                symbols,
                policy(),
            )
            .expect("cert");

        let auth = authority(21, NS);
        let valid_token = auth.issue_at(&read_grant(), 10).expect("valid token");
        let wrong_ns_auth = authority(22, OTHER_NS);
        let wrong_ns_token = wrong_ns_auth.issue_at(&read_grant(), 10).expect("wrong ns");

        let retired_auth = authority(23, NS);
        let retired_token = retired_auth.issue_at(&read_grant(), 10).expect("retired");
        retired_auth.retire();

        let mut no_read_grant = read_grant();
        no_read_grant.rights = Rights::Write;
        let no_read_token = auth.issue_at(&no_read_grant, 10).expect("write-only token");

        let pat = pattern("MATCH (n:L) RETURN n.p AS p");
        let bind = relation_bind();

        // Snapshot baseline: EVERYTHING below must perform ZERO substrate reads.
        let before = db.read_meter();

        // 1. Expired token
        assert!(matches!(
            db.query_authorized(
                &query_cx,
                &auth,
                &valid_token,
                BRANCH,
                "MATCH (n:L) RETURN n.p AS p",
                &params,
                symbols,
                policy(),
                || 1000, // == expires_at
            ),
            Err(QueryError::Authorization(AuthError::Expired))
        ));

        // 2. Wrong branch
        assert!(matches!(
            db.execute_graph_pattern_authorized(
                &query_cx,
                &auth,
                &valid_token,
                "other-branch",
                &pat,
                policy(),
                || 10,
            ),
            Err(QueryError::Authorization(AuthError::ScopeDenied))
        ));

        // 3. Wrong authority namespace
        assert!(matches!(
            db.query_authorized(
                &query_cx,
                &wrong_ns_auth,
                &wrong_ns_token,
                BRANCH,
                "MATCH (n:L) RETURN n.p AS p",
                &params,
                symbols,
                policy(),
                || 10,
            ),
            Err(QueryError::Authorization(AuthError::WrongAuthority))
        ));

        // 4. Retired signing key
        assert!(matches!(
            db.query_authorized(
                &query_cx,
                &retired_auth,
                &retired_token,
                BRANCH,
                "MATCH (n:L) RETURN n.p AS p",
                &params,
                symbols,
                policy(),
                || 10,
            ),
            Err(QueryError::Authorization(AuthError::AuthorityRetired))
        ));

        // 5. Missing READ rights
        assert!(matches!(
            db.query_authorized(
                &query_cx,
                &auth,
                &no_read_token,
                BRANCH,
                "MATCH (n:L) RETURN n.p AS p",
                &params,
                symbols,
                policy(),
                || 10,
            ),
            Err(QueryError::Authorization(AuthError::PermissionDenied))
        ));

        // 6. AT BRANCH mismatch inside query_authorized
        assert!(matches!(
            db.query_authorized(
                &query_cx,
                &auth,
                &valid_token,
                BRANCH,
                "AT BRANCH 'other' MATCH (n:L) RETURN n.p AS p",
                &params,
                symbols,
                policy(),
                || 10,
            ),
            Err(QueryError::Authorization(AuthError::ScopeDenied))
        ));

        // 7. EXPLAIN across Database::explain, Database::query, query_authorized, and AuthorizedReadSession
        db.explain("MATCH (n:L) RETURN n.p AS p", &params, symbols, true)
            .expect("explain");
        db.query(
            &query_cx,
            "EXPLAIN MATCH (n:L) RETURN n.p AS p",
            &params,
            symbols,
            policy(),
        )
        .expect("query EXPLAIN");
        db.query_authorized(
            &query_cx,
            &auth,
            &valid_token,
            BRANCH,
            "EXPLAIN MATCH (n:L) RETURN n.p AS p",
            &params,
            symbols,
            policy(),
            || 10,
        )
        .expect("query_authorized EXPLAIN");
        let mut session = db
            .authorized_read_session(
                &query_cx,
                &auth,
                &valid_token,
                BRANCH,
                symbols,
                policy(),
                || 10,
            )
            .expect("session");
        session
            .query(&query_cx, "EXPLAIN MATCH (n:L) RETURN n.p AS p", &params)
            .expect("session EXPLAIN");

        // 8. BeyondFrontier pre-observation errors across all *_at and delta_since entry points
        assert!(matches!(
            db.vertex_at(VId(1), future),
            Err(ReadError::BeyondFrontier { .. })
        ));
        assert!(matches!(
            db.vertices_at(future),
            Err(ReadError::BeyondFrontier { .. })
        ));
        assert!(matches!(
            db.edge_at(EId(10), future),
            Err(ReadError::BeyondFrontier { .. })
        ));
        assert!(matches!(
            db.edges_at(future),
            Err(ReadError::BeyondFrontier { .. })
        ));
        assert!(matches!(
            db.edges_by_relation_at(R1, future),
            Err(ReadError::BeyondFrontier { .. })
        ));
        assert!(matches!(
            db.neighbours_at(VId(1), R1, future),
            Err(ReadError::BeyondFrontier { .. })
        ));
        assert!(matches!(
            db.in_neighbours_at(VId(2), R1, future),
            Err(ReadError::BeyondFrontier { .. })
        ));
        assert!(matches!(
            db.delta_since(future),
            Err(ReadError::BeyondFrontier { .. })
        ));

        // 9. Pinned GQL parse/bind failures
        assert!(matches!(
            db.execute_gql("NOT VALID GQL", &bind),
            Err(GqlError::Parse(_))
        ));
        assert!(matches!(
            db.execute_gql("MATCH (a)-[:UNKNOWN]->(b) RETURN b", &bind),
            Err(GqlError::Bind(_))
        ));

        // 10. Replay refusal before observation (mismatched parameter value)
        assert_eq!(
            db.replay(
                &query_cx,
                &cert,
                &GqlParameters::new().with_int64("v", 999).expect("param"),
                symbols,
                policy(),
            ),
            Err(ReplayRefusal::ParameterValuesMismatch)
        );

        let after = db.read_meter();
        assert_eq!(
            after,
            before,
            "refusals, EXPLAIN, and pre-observation errors must cause zero meter delta: {:?}",
            after - before
        );
        assert!((after - before).is_zero());
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn bounded_point_reads_do_not_trigger_full_vertex_or_edge_scans() {
    let ((), report) = run_async_under_lab(0x5005, |root| async move {
        let ctx = PurposeContexts::narrow_runtime_root(&root);
        let (db, _) = seeded_db(&ctx.commit()).await;

        let before = db.read_meter();
        let v1 = db.vertex(VId(1)).expect("v1").expect("present");
        let v2 = db.vertex(VId(2)).expect("v2").expect("present");
        assert_eq!(v1.vid, VId(1));
        assert_eq!(v2.vid, VId(2));

        let delta = db.read_meter() - before;
        assert_eq!(delta.vertex_reads, 2);
        assert_eq!(delta.property_reads, 3);
        assert_eq!(delta.vertices_scans, 0);
        assert_eq!(delta.vertices_rows, 0);
        assert_eq!(delta.edges_scans, 0);
        assert_eq!(delta.edges_rows, 0);
        assert_eq!(delta.total_reads(), 2);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
