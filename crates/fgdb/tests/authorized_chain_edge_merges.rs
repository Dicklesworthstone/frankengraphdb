//! Native vertex and relationship MERGE chains share scope, work and one completion.
use asupersync::lab::run_async_under_lab;
use asupersync::security::key::AuthKey;
use fgdb::{Database, DatabaseKeys, MemVfs, WriteBatch, WriteTxnError};
use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId, SchemaEpoch};
use fgdb_gql::algebra::{GraphValue, GraphValueRow};
use fgdb_gql::insertion::{GraphInsertPolicy, GraphInsertStats};
use fgdb_gql::{
    GqlParameters, GqlQueryPolicy, GraphSymbol, GraphSymbolKind, PreparedGraphWriteChain,
    PreparedGraphWriteChainText,
};
use fgdb_types::{
    CanonicalF64, CanonicalPropertyValue, CanonicalScalar, CommitCx, DatabaseSecurityNamespaceId,
    EId, EmbeddedTxnCompletion, PurposeContexts, QueryCx, TxnCx, VId,
};
use fgdb_warden::{Authority, Error, Grant, QueryLimits, Restriction, Rights, Scope};

const NS: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([0x61; 32]);
const R: RelationId = RelationId(1);
const S: RelationId = RelationId(2);
const L: LabelId = LabelId(1);
const HIDDEN: LabelId = LabelId(2);
const P: PropertyKeyId = PropertyKeyId(1);
const SECRET: PropertyKeyId = PropertyKeyId(2);
const Q: PropertyKeyId = PropertyKeyId(3);
const NOW: u64 = 100;

fn keys() -> DatabaseKeys {
    DatabaseKeys::new([0x60; 32], NS, [0x62; 32])
}

fn authority() -> Authority {
    Authority::new(AuthKey::from_seed(9167), NS, "graph", SchemaEpoch(1), 1).unwrap()
}

fn grant(rights: Rights, max_rows: u64) -> Grant {
    Grant {
        branch: "main".into(),
        labels: Scope::only([L]),
        relations: Scope::only([R, S]),
        properties: Scope::only([P, Q]),
        rights,
        limits: QueryLimits {
            max_nodes: 100_000,
            max_work: 1_000_000,
            max_rows,
        },
        expires_at_ms: 10_000,
    }
}

fn policy(rows: u64) -> GraphInsertPolicy {
    GraphInsertPolicy::new(
        GqlQueryPolicy::new(10_000, rows, 1_000_000, 100_000),
        100,
        100,
    )
}

fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Label, "Visible") => Some(GraphSymbol::Label(L)),
        (GraphSymbolKind::Label, "Hidden") => Some(GraphSymbol::Label(HIDDEN)),
        (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(R)),
        (GraphSymbolKind::Relation, "S") => Some(GraphSymbol::Relation(S)),
        (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(P)),
        (GraphSymbolKind::Property, "secret") => Some(GraphSymbol::Property(SECRET)),
        (GraphSymbolKind::Property, "q") => Some(GraphSymbol::Property(Q)),
        _ => None,
    }
}

fn chain(text: &str) -> PreparedGraphWriteChain {
    chain_with(text, &GqlParameters::new())
}

fn chain_with(text: &str, parameters: &GqlParameters) -> PreparedGraphWriteChain {
    assert!(
        PreparedGraphWriteChainText::is_chain(text).unwrap(),
        "{text}"
    );
    let template = PreparedGraphWriteChainText::prepare(text, R, symbols).expect(text);
    let result = template.bind_parameters(parameters).expect(text);
    assert_eq!(template.returns_rows(), result.returns_rows());
    result
}

/// A host resolver that names every property, as a database's does: a
/// copied map (`r = a`) resolves its entries' names through it.
#[derive(Clone, Copy)]
struct Catalog;
impl fgdb_gql::GraphSymbolResolver for Catalog {
    fn resolve_symbol(&mut self, kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        symbols(kind, name)
    }
    fn reverse_catalog(&self) -> Option<fgdb_gql::ReverseSymbolCatalog> {
        let mut catalog = fgdb_gql::ReverseSymbolCatalog::new();
        catalog.insert_label(L, "Visible");
        catalog.insert_label(HIDDEN, "Hidden");
        catalog.insert_relation(R, "R");
        catalog.insert_relation(S, "S");
        for (key, name) in [(P, "p"), (SECRET, "secret"), (Q, "q")] {
            catalog.insert_property(key, name);
        }
        Some(catalog)
    }
}

fn chain_named(text: &str) -> PreparedGraphWriteChain {
    assert!(
        PreparedGraphWriteChainText::is_chain(text).unwrap(),
        "{text}"
    );
    PreparedGraphWriteChainText::prepare(text, R, Catalog)
        .expect(text)
        .bind_parameters(&GqlParameters::new())
        .expect(text)
}

fn authorization(error: &(dyn core::error::Error + 'static)) -> Option<Error> {
    let mut cause = Some(error);
    while let Some(error) = cause {
        if let Some(WriteTxnError::Authorization(error)) = error.downcast_ref::<WriteTxnError>() {
            return Some(*error);
        }
        cause = error.source();
    }
    None
}

fn lab<T, F>(seed: u64, body: impl FnOnce(PurposeContexts) -> F + Send + 'static) -> T
where
    T: Send + 'static,
    F: std::future::Future<Output = T> + Send + 'static,
{
    let (result, report) = run_async_under_lab(seed, |root| async move {
        body(PurposeContexts::narrow_runtime_root(&root)).await
    });
    assert!(report.lab_test_passed(), "{report:?}");
    result
}

fn int(value: i64) -> GraphValue {
    GraphValue::Scalar(CanonicalScalar::Int(value))
}

fn assert_oversized_vertex_refusal(error: fgdb::WriteError) {
    let fgdb::WriteError::VertexStorageAdmission { vid, source } = error else {
        panic!("expected whole-vertex storage admission refusal: {error:?}");
    };
    assert_eq!(vid, VId(1));
    assert!(
        matches!(*source, fgdb_strata::vertex::VertexPatchError::RowExceedsStorageLimit { bytes, limit: 16_384 } if bytes > 16_384)
    );
}

async fn whole_pattern_merge(
    contexts: &PurposeContexts,
    db: &mut Database<MemVfs>,
    authorized: bool,
    program: &PreparedGraphWriteChain,
    allowance: GraphInsertPolicy,
) -> Result<(GraphInsertStats, Vec<GraphValueRow>), String> {
    let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
    let result = if authorized {
        let issuer = authority();
        let token = issuer
            .issue_at(&grant(Rights::ReadWrite, 100_000), NOW)
            .unwrap();
        db.execute_graph_write_chain_authorized(
            &txn,
            &query,
            &commit,
            &issuer,
            &token,
            "main",
            program,
            allowance,
            || NOW,
        )
        .await
        .map(|(stats, rows, _)| (stats, rows.value))
        .map_err(|error| format!("{error:?}"))
    } else {
        let mut transaction = db.begin(&txn).unwrap();
        match transaction.execute_graph_write_chain_engine_governed(db, &query, program, allowance)
        {
            Ok((stats, rows, _)) => {
                transaction.finish(db, &commit).await.unwrap();
                Ok((stats, rows.value))
            }
            Err(error) => Err(format!("{error:?}")),
        }
    };
    assert_eq!(txn.outstanding_obligations(), 0);
    result
}

#[test]
fn relationship_map_replacement_freezes_clauses_and_preserves_hidden_fields() {
    lab(0xc4a1_3715, |contexts| async move {
        let commit = contexts.commit();
        for authorized in [false, true] {
            let vfs = MemVfs::new().unwrap();
            let path = vfs.database_dir();
            let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
                .await
                .unwrap();
            let mut seed = WriteBatch::new(R);
            seed.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(1))]);
            seed.create_vertex(VId(2), vec![L], vec![(P, CanonicalScalar::Int(2))]);
            seed.add_edge(
                EId(100),
                VId(1),
                VId(2),
                vec![
                    (P, CanonicalScalar::Int(5)),
                    (SECRET, CanonicalScalar::Int(99)),
                    (Q, CanonicalScalar::Int(8)),
                ],
            );
            db.write(&commit, seed).await.unwrap();
            let vertices = db.vertices().unwrap();
            let statement = chain(
                "MATCH (a:Visible {p:1}), (b:Visible {p:2}) \
                 MERGE (a)-[r:R]->(b) \
                 ON MATCH SET r = {q:r.p}, r.p = r.q \
                 SET r = {p:r.q+1} RETURN r.p, r.q",
            );
            let (stats, rows) = whole_pattern_merge(
                &contexts,
                &mut db,
                authorized,
                &statement,
                policy(1).with_mutation_limit(if authorized { 4 } else { 5 }),
            )
            .await
            .unwrap();
            assert_eq!((stats.created_vertices, stats.created_edges), (0, 0));
            assert_eq!(
                rows[0].values(),
                &[int(6), GraphValue::Scalar(CanonicalScalar::Null)]
            );
            let expected = if authorized {
                vec![
                    (P, CanonicalScalar::Int(6).into()),
                    (SECRET, CanonicalScalar::Int(99).into()),
                ]
            } else {
                vec![(P, CanonicalScalar::Int(6).into())]
            };
            assert_eq!(db.edges().unwrap()[0].props, expected);
            assert_eq!(db.vertices().unwrap(), vertices);

            // An empty replacement visits the target even when it has no
            // visible properties. Both executions return the selected edge.
            let empty = chain(
                "MATCH (a:Visible {p:1}), (b:Visible {p:2}) \
                 MERGE (a)-[r:R]->(b) ON MATCH SET r = {} RETURN r.p",
            );
            for effects in [1, 0] {
                let (stats, rows) = whole_pattern_merge(
                    &contexts,
                    &mut db,
                    authorized,
                    &empty,
                    policy(1).with_mutation_limit(effects),
                )
                .await
                .unwrap();
                assert!(stats.evaluator.work_units > 0);
                assert_eq!(rows.len(), 1);
                assert_eq!(
                    rows[0].values(),
                    &[GraphValue::Scalar(CanonicalScalar::Null)]
                );
            }
            assert_eq!(
                db.edges().unwrap()[0].props,
                if authorized {
                    vec![(SECRET, CanonicalScalar::Int(99).into())]
                } else {
                    vec![]
                }
            );

            // ON CREATE uses the same current-key semantics, including the
            // original pattern fields that the map replaces.
            let create = chain(
                "MATCH (a:Visible {p:1}), (b:Visible {p:2}) \
                 MERGE (a)-[r:S {p:11}]->(b) ON CREATE SET r = {q:r.p+1} RETURN r.q",
            );
            let (stats, rows) = whole_pattern_merge(
                &contexts,
                &mut db,
                authorized,
                &create,
                policy(1).with_mutation_limit(2),
            )
            .await
            .unwrap();
            assert_eq!(stats.created_edges, 1);
            assert_eq!(rows[0].values(), &[int(12)]);
            let created = db
                .edges()
                .unwrap()
                .into_iter()
                .find(|edge| edge.entry.relation == S)
                .unwrap();
            assert_eq!(created.props, [(Q, CanonicalScalar::Int(12).into())]);
            let expected = (db.vertices().unwrap(), db.edges().unwrap());
            drop(db);
            let reopened = Database::open_with_vfs(&commit, vfs, &path, keys())
                .await
                .unwrap();
            assert_eq!(
                (reopened.vertices().unwrap(), reopened.edges().unwrap()),
                expected
            );
        }
    });
}

/// `ON CREATE SET r = a` and `ON MATCH SET r = b` copy a node's property
/// map onto the relationship (TCK Merge6 [6], Merge7 [4]); `r += m` merges a
/// computed map (fgdb-at06q). An authorized copy reads only the fields the
/// capability sees and never clears a hidden relationship field; every
/// actual write spends the effect allowance, and an exhausted one writes
/// nothing.
#[test]
fn vertex_merge_copies_property_maps_with_exact_effects_and_scoped_replacement() {
    lab(0xc4a1_3720, |contexts| async move {
        let commit = contexts.commit();
        let null = GraphValue::Scalar(CanonicalScalar::Null);
        for authorized in [false, true] {
            for mode in ["create", "replace", "merge"] {
                let vfs = MemVfs::new().unwrap();
                let path = vfs.database_dir();
                let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
                    .await
                    .unwrap();
                let mut seed = WriteBatch::new(R);
                seed.create_vertex(
                    VId(1),
                    vec![L],
                    vec![
                        (P, CanonicalScalar::Int(1)),
                        (SECRET, CanonicalScalar::Int(99)),
                    ],
                );
                seed.create_vertex(
                    VId(2),
                    vec![L],
                    vec![
                        (P, CanonicalScalar::Int(2)),
                        (SECRET, CanonicalScalar::Int(42)),
                        (Q, CanonicalScalar::Int(8)),
                    ],
                );
                db.write(&commit, seed).await.unwrap();
                let before = db.vertices().unwrap();
                let actions = match mode {
                    "create" => "MERGE (n:Visible {p:3}) ON CREATE SET n = a",
                    "replace" => "MERGE (n:Visible {p:2}) ON MATCH SET n = a",
                    _ => "MERGE (n:Visible {p:2}) ON MATCH SET n += properties(a)",
                };
                let program = chain_named(&format!(
                    "MATCH (a:Visible {{p:1}}) {actions} RETURN n, n.p, n.q"
                ));
                let copies = if authorized { 1 } else { 2 };
                let effects = copies + u64::from(mode == "replace");
                let refusal = whole_pattern_merge(
                    &contexts,
                    &mut db,
                    authorized,
                    &program,
                    policy(1).with_mutation_limit(effects - 1),
                )
                .await
                .unwrap_err();
                assert!(refusal.contains("EffectLimit"), "{refusal}");
                assert_eq!(db.vertices().unwrap(), before);
                let (stats, rows) = whole_pattern_merge(
                    &contexts,
                    &mut db,
                    authorized,
                    &program,
                    policy(1).with_mutation_limit(effects),
                )
                .await
                .unwrap();
                assert_eq!(stats.created_vertices, u64::from(mode == "create"));
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].values()[1], int(1));
                assert_eq!(
                    rows[0].values()[2],
                    if mode == "merge" {
                        int(8)
                    } else {
                        null.clone()
                    }
                );
                let GraphValue::Vertex(vertex) = rows[0].values()[0] else {
                    panic!("MERGE must return its vertex");
                };
                let mut expected = vec![(P, CanonicalScalar::Int(1).into())];
                if !authorized || mode != "create" {
                    expected.push((
                        SECRET,
                        CanonicalScalar::Int(if authorized { 42 } else { 99 }).into(),
                    ));
                }
                if mode == "merge" {
                    expected.push((Q, CanonicalScalar::Int(8).into()));
                }
                let stored = db
                    .vertices()
                    .unwrap()
                    .into_iter()
                    .find(|row| row.vid == vertex)
                    .unwrap();
                assert_eq!(stored.props, expected, "{mode}, authorized={authorized}");
                assert_eq!(stored.labels, vec![L]);
                assert_eq!(
                    db.vertices()
                        .unwrap()
                        .into_iter()
                        .find(|row| row.vid == VId(1))
                        .unwrap(),
                    before[0]
                );
                let expected = db.vertices().unwrap();
                drop(db);
                let reopened = Database::open_with_vfs(&commit, vfs, &path, keys())
                    .await
                    .unwrap();
                assert_eq!(reopened.vertices().unwrap(), expected);
            }
        }
    });
}

#[test]
fn vertex_copied_maps_keep_the_input_cut_across_aliases_and_parallel_matches() {
    lab(0xc4a1_3721, |contexts| async move {
        let commit = contexts.commit();
        for authorized in [false, true] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(R);
            for (vertex, p, q) in [(VId(1), 1, 10), (VId(2), 2, 20)] {
                seed.create_vertex(
                    vertex,
                    vec![L],
                    vec![(P, CanonicalScalar::Int(p)), (Q, CanonicalScalar::Int(q))],
                );
            }
            db.write(&commit, seed).await.unwrap();
            let before = db.vertices().unwrap();
            let program = chain_named(
                "MATCH (a:Visible) WITH a ORDER BY a.p MERGE (n:Visible) \
                 ON MATCH SET n = a RETURN n.p, n.q",
            );
            let refused = whole_pattern_merge(
                &contexts,
                &mut db,
                authorized,
                &program,
                policy(4).with_mutation_limit(7),
            )
            .await
            .unwrap_err();
            assert!(refused.contains("EffectLimit"), "{refused}");
            assert_eq!(db.vertices().unwrap(), before);
            let (stats, rows) = whole_pattern_merge(
                &contexts,
                &mut db,
                authorized,
                &program,
                policy(4).with_mutation_limit(8),
            )
            .await
            .unwrap();
            assert_eq!(stats.created_vertices, 0);
            assert_eq!(rows.len(), 4);
            for row in rows {
                // The first occurrence overwrites both a identities. The
                // second still copies a2's original p=2, q=20 input map.
                assert_eq!(row.values(), &[int(2), int(20)]);
            }
            for row in db.vertices().unwrap() {
                assert_eq!(
                    row.props,
                    vec![
                        (P, CanonicalScalar::Int(2).into()),
                        (Q, CanonicalScalar::Int(20).into())
                    ]
                );
            }
        }
    });
}

#[test]
fn vertex_row_maps_preserve_lists_nulls_and_atomic_late_refusals() {
    lab(0xc4a1_3722, |contexts| async move {
        let commit = contexts.commit();
        for authorized in [false, true] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(R);
            seed.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(1))]);
            seed.create_vertex(
                VId(2),
                vec![L],
                vec![(P, CanonicalScalar::Int(2)), (Q, CanonicalScalar::Int(8))],
            );
            db.write(&commit, seed).await.unwrap();
            let before = db.vertices().unwrap();
            for maps in [
                "[{p:2,q:7},42]",
                "[{p:2,q:7},{p:2,q:{p:8}}]",
                "[{p:2,q:7},{unknown:8}]",
            ] {
                let program = chain_named(&format!(
                    "UNWIND {maps} AS m MERGE (n:Visible {{p:2}}) ON MATCH SET n += m RETURN n.p"
                ));
                let refused =
                    whole_pattern_merge(&contexts, &mut db, authorized, &program, policy(2))
                        .await
                        .unwrap_err();
                assert!(refused.contains("PropertyMap"), "{refused}");
                assert_eq!(db.vertices().unwrap(), before);
            }
            // A map carried through WITH is bound to the host catalog once,
            // then its bounded list payload uses ordinary property storage.
            let list = chain_named(
                "MATCH (a:Visible {p:1}) WITH a, {p:2,q:[7,8]} AS m \
                 MERGE (n:Visible {p:2}) ON MATCH SET n = m RETURN n.p, n.q",
            );
            let (_, rows) = whole_pattern_merge(
                &contexts,
                &mut db,
                authorized,
                &list,
                policy(1).with_mutation_limit(2),
            )
            .await
            .unwrap();
            assert_eq!(
                rows[0].values(),
                &[int(2), GraphValue::List(vec![int(7), int(8)].into())]
            );
            let unset = chain_named(
                "MATCH (a:Visible {p:1}) WITH a, {q:null} AS m \
                 MERGE (n:Visible {p:2}) ON MATCH SET n += m RETURN n.p, n.q",
            );
            let (_, rows) = whole_pattern_merge(
                &contexts,
                &mut db,
                authorized,
                &unset,
                policy(1).with_mutation_limit(1),
            )
            .await
            .unwrap();
            assert_eq!(
                rows[0].values(),
                &[int(2), GraphValue::Scalar(CanonicalScalar::Null)]
            );
            let empty = chain_named(
                "MATCH (a:Visible {p:1}) WITH a, {} AS m \
                 MERGE (n:Visible {p:2}) ON MATCH SET n += m RETURN n.p",
            );
            let (_, rows) = whole_pattern_merge(
                &contexts,
                &mut db,
                authorized,
                &empty,
                policy(1).with_mutation_limit(0),
            )
            .await
            .unwrap();
            assert_eq!(rows[0].values(), &[int(2)]);
        }
    });
}

#[test]
fn creating_vertex_chain_copies_the_preceding_vertices_properties() {
    lab(0xc4a1_3723, |contexts| async move {
        let commit = contexts.commit();
        for authorized in [false, true] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let program = chain_named(
                "MERGE (a:Visible {p:1,q:7}) MERGE (n:Visible {p:2}) ON CREATE SET n = a",
            );
            let (stats, rows) = whole_pattern_merge(
                &contexts,
                &mut db,
                authorized,
                &program,
                policy(0).with_mutation_limit(2),
            )
            .await
            .unwrap();
            assert_eq!(stats.created_vertices, 2);
            assert!(rows.is_empty());
            for row in db.vertices().unwrap() {
                assert_eq!(
                    row.props,
                    vec![
                        (P, CanonicalScalar::Int(1).into()),
                        (Q, CanonicalScalar::Int(7).into())
                    ]
                );
            }
        }
    });
}

#[test]
fn public_parameter_ingestion_copies_vertex_maps_without_return() {
    lab(0xc4a1_3724, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let text = "UNWIND $rows AS row MERGE (n:Visible {p:row.p}) \
                    ON CREATE SET n = row ON MATCH SET n += row";
        assert!(PreparedGraphWriteChainText::is_chain(text).unwrap());
        let parameters = GqlParameters::new()
            .with_list(
                "rows",
                vec![
                    GraphValue::map(vec![
                        ("p".into(), int(1)),
                        ("q".into(), GraphValue::List(Box::new([int(7)]))),
                    ])
                    .unwrap(),
                    GraphValue::map(vec![
                        ("p".into(), int(1)),
                        ("q".into(), GraphValue::List(Box::new([int(8), int(9)]))),
                    ])
                    .unwrap(),
                ],
            )
            .unwrap();
        // The public dispatcher and explicit binder must agree on the same
        // parameter-fed chain, including its no-RETURN form.
        let bound = PreparedGraphWriteChainText::prepare(text, R, Catalog)
            .unwrap()
            .bind_parameters(&parameters)
            .unwrap();
        assert!(!bound.returns_rows());
        let budget = fgdb_gql::GraphWriteProgramPolicy::new(
            GqlQueryPolicy::new(10_000, 0, 1_000_000, 100_000),
            100,
            100,
            100,
        );
        for authorized in [false, true] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            if authorized {
                let issuer = authority();
                let token = issuer
                    .issue_at(&grant(Rights::ReadWrite, 100_000), NOW)
                    .unwrap();
                db.query_write_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    text,
                    &parameters,
                    Catalog,
                    R,
                    budget,
                    || NOW,
                )
                .await
                .unwrap();
            } else {
                db.query_write_engine(&txn, &query, &commit, text, &parameters, Catalog, R, budget)
                    .await
                    .unwrap();
            }
            let vertices = db.vertices().unwrap();
            assert_eq!(vertices.len(), 1);
            assert_eq!(
                vertices[0].props,
                vec![
                    (P, CanonicalScalar::Int(1).into()),
                    (
                        Q,
                        CanonicalPropertyValue::List(
                            fgdb_types::CanonicalList::try_new(vec![
                                CanonicalScalar::Int(8).into(),
                                CanonicalScalar::Int(9).into()
                            ])
                            .unwrap()
                        )
                    ),
                ]
            );
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn relationship_merge_copies_node_property_maps() {
    lab(0xc4a1_3718, |contexts| async move {
        let commit = contexts.commit();
        let null = GraphValue::Scalar(CanonicalScalar::Null);
        for authorized in [false, true] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(R);
            seed.create_vertex(
                VId(1),
                vec![L],
                vec![
                    (P, CanonicalScalar::Int(1)),
                    (SECRET, CanonicalScalar::Int(99)),
                    (Q, CanonicalScalar::Int(7)),
                ],
            );
            seed.create_vertex(VId(2), vec![L], vec![(P, CanonicalScalar::Int(2))]);
            db.write(&commit, seed).await.unwrap();
            let mut matched = WriteBatch::new(S);
            matched.add_edge(
                EId(100),
                VId(1),
                VId(2),
                vec![
                    (P, CanonicalScalar::Int(5)),
                    (SECRET, CanonicalScalar::Int(42)),
                    (Q, CanonicalScalar::Int(8)),
                ],
            );
            db.write(&commit, matched).await.unwrap();
            let vertices = db.vertices().unwrap();
            let props = |db: &Database<MemVfs>, relation| {
                db.edges()
                    .unwrap()
                    .into_iter()
                    .find(|edge| edge.entry.relation == relation)
                    .map(|edge| edge.props)
            };
            // The owner copies a's three fields, the capability two. The
            // statements never name `secret`: a capability that hides it
            // refuses a statement naming it, while the copy itself takes its
            // names from the host catalog.
            let copies = if authorized { 2 } else { 3 };

            let create = chain_named(
                "MATCH (a:Visible {p:1}), (b:Visible {p:2}) MERGE (a)-[r:R]->(b) \
                 ON CREATE SET r = a RETURN r.p, r.q",
            );
            let refused = whole_pattern_merge(
                &contexts,
                &mut db,
                authorized,
                &create,
                policy(1).with_mutation_limit(copies - 1),
            )
            .await
            .unwrap_err();
            assert!(refused.contains("ActionLimit"), "{refused}");
            assert_eq!(props(&db, R), None);
            let (stats, rows) = whole_pattern_merge(
                &contexts,
                &mut db,
                authorized,
                &create,
                policy(1).with_mutation_limit(copies),
            )
            .await
            .unwrap();
            assert_eq!(stats.created_edges, 1);
            assert_eq!(rows[0].values(), &[int(1), int(7)]);
            let mut expected = vec![(P, CanonicalScalar::Int(1).into())];
            if !authorized {
                expected.push((SECRET, CanonicalScalar::Int(99).into()));
            }
            expected.push((Q, CanonicalScalar::Int(7).into()));
            assert_eq!(props(&db, R), Some(expected));

            // Replacing removes every visible field b lacks, and keeps a
            // field the capability cannot see.
            let replace = chain_named(
                "MATCH (a:Visible {p:1}), (b:Visible {p:2}) MERGE (a)-[r:S]->(b) \
                 ON MATCH SET r = b RETURN r.p, r.q",
            );
            let (stats, rows) = whole_pattern_merge(
                &contexts,
                &mut db,
                authorized,
                &replace,
                policy(1).with_mutation_limit(copies),
            )
            .await
            .unwrap();
            assert_eq!(stats.created_edges, 0);
            assert_eq!(rows[0].values(), &[int(2), null.clone()]);
            let mut expected = vec![(P, CanonicalScalar::Int(2).into())];
            if authorized {
                expected.push((SECRET, CanonicalScalar::Int(42).into()));
            }
            assert_eq!(props(&db, S), Some(expected));

            // A merged map keeps the relationship's other fields.
            let merge = chain_named(
                "MATCH (a:Visible {p:1}), (b:Visible {p:2}) MERGE (a)-[r:S]->(b) \
                 ON MATCH SET r += properties(a) RETURN r.p, r.q",
            );
            let (_, rows) = whole_pattern_merge(
                &contexts,
                &mut db,
                authorized,
                &merge,
                policy(1).with_mutation_limit(copies),
            )
            .await
            .unwrap();
            assert_eq!(rows[0].values(), &[int(1), int(7)]);
            let secret = if authorized { 42 } else { 99 };
            assert_eq!(
                props(&db, S),
                Some(vec![
                    (P, CanonicalScalar::Int(1).into()),
                    (SECRET, CanonicalScalar::Int(secret).into()),
                    (Q, CanonicalScalar::Int(7).into()),
                ])
            );
            assert_eq!(db.vertices().unwrap(), vertices);
        }
    });
}

#[test]
fn relationship_map_replacement_counts_parallel_removals_and_rolls_back_late_errors() {
    lab(0xc4a1_3716, |contexts| async move {
        let commit = contexts.commit();
        for authorized in [false, true] {
            for limit in [3, 4] {
                let mut db = Database::open_memory(&commit, keys()).await.unwrap();
                let mut seed = WriteBatch::new(R);
                seed.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(1))]);
                seed.create_vertex(VId(2), vec![L], vec![(P, CanonicalScalar::Int(2))]);
                for edge in [100, 101] {
                    seed.add_edge(
                        EId(edge),
                        VId(1),
                        VId(2),
                        vec![(P, CanonicalScalar::Int(5)), (Q, CanonicalScalar::Int(8))],
                    );
                }
                db.write(&commit, seed).await.unwrap();
                let before = (
                    db.frontier().unwrap(),
                    db.vertices().unwrap(),
                    db.edges().unwrap(),
                );
                let replace = chain(
                    "MATCH (a:Visible {p:1}), (b:Visible {p:2}) \
                     MERGE (a)-[r:R]->(b) ON MATCH SET r = {} RETURN r",
                );
                let result = whole_pattern_merge(
                    &contexts,
                    &mut db,
                    authorized,
                    &replace,
                    policy(2).with_mutation_limit(limit),
                )
                .await;
                if limit == 4 {
                    let (_, rows) = result.unwrap();
                    assert_eq!(rows.len(), 2);
                    assert!(db.edges().unwrap().iter().all(|edge| edge.props.is_empty()));
                } else {
                    let error = result.unwrap_err();
                    assert!(error.contains("ActionLimit"), "{error}");
                    assert_eq!(
                        (
                            db.frontier().unwrap(),
                            db.vertices().unwrap(),
                            db.edges().unwrap()
                        ),
                        before
                    );
                }
            }
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let before = (
                db.frontier().unwrap(),
                db.vertices().unwrap(),
                db.edges().unwrap(),
            );
            for statement in [
                // A later occurrence fails after the first creates its edge
                // and replaces the pattern map.
                "UNWIND [1,2] AS x MERGE (a:Visible {p:1}) MERGE (b:Visible {p:2}) \
                 MERGE (a)-[r:R]->(b) ON CREATE SET r = {p:7} \
                 ON MATCH SET r = {q:r.p/(2-x)}",
                // A RETURN failure must undo the replacement and creations.
                "MERGE (a:Visible {p:1}) MERGE (b:Visible {p:2}) \
                 MERGE (a)-[r:R {p:7}]->(b) ON CREATE SET r = {} RETURN 1/0",
            ] {
                let error = whole_pattern_merge(
                    &contexts,
                    &mut db,
                    authorized,
                    &chain(statement),
                    policy(10),
                )
                .await
                .unwrap_err();
                assert!(error.contains("DivisionByZero"), "{statement}: {error}");
                assert_eq!(
                    (
                        db.frontier().unwrap(),
                        db.vertices().unwrap(),
                        db.edges().unwrap()
                    ),
                    before
                );
            }
        }
    });
}

#[test]
fn relationship_map_replacement_protects_absent_keys_and_hides_private_work() {
    lab(0xc4a1_3717, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 1), NOW).unwrap();
        let replace = chain(
            "MATCH (a:Visible {p:1}), (b:Visible {p:2}) \
             MERGE (a)-[r:R]->(b) ON MATCH SET r = {} RETURN r.p",
        );
        let mut visible_usage = None;
        for hidden in [false, true] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(R);
            seed.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(1))]);
            seed.create_vertex(VId(2), vec![L], vec![(P, CanonicalScalar::Int(2))]);
            let mut props = vec![(P, CanonicalScalar::Int(5))];
            if hidden {
                props.push((SECRET, CanonicalScalar::bytes(vec![0x5a; 4096]).unwrap()));
                for id in 3..35 {
                    seed.create_vertex(VId(id), vec![HIDDEN], vec![]);
                    seed.add_edge(EId(id), VId(1), VId(id), vec![]);
                }
            }
            seed.add_edge(EId(100), VId(1), VId(2), props);
            db.write(&commit, seed).await.unwrap();
            if hidden {
                for value in 0..8 {
                    let mut edit = WriteBatch::new(R);
                    edit.set_edge_property(EId(100), SECRET, Some(CanonicalScalar::Int(value)));
                    db.write(&commit, edit).await.unwrap();
                }
            }
            // A typed clear cannot smuggle an explicit hidden write into a
            // replacement. Refusal occurs before publishing either action.
            let before = (db.frontier().unwrap(), db.edges().unwrap());
            let denied = chain(
                "MATCH (a:Visible {p:1}), (b:Visible {p:2}) \
                 MERGE (a)-[r:R]->(b) ON MATCH SET r = {secret:1}",
            );
            let error = db
                .execute_graph_write_chain_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &denied,
                    policy(1),
                    || NOW,
                )
                .await
                .unwrap_err();
            assert_eq!(authorization(&error), Some(Error::ScopeDenied));
            assert_eq!((db.frontier().unwrap(), db.edges().unwrap()), before);
            let (stats, rows, _) = db
                .execute_graph_write_chain_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &replace,
                    policy(1).with_mutation_limit(1),
                    || NOW,
                )
                .await
                .unwrap();
            assert_eq!(
                rows.value[0].values(),
                &[GraphValue::Scalar(CanonicalScalar::Null)]
            );
            if let Some(expected) = visible_usage {
                assert_eq!(
                    (stats.selection, stats.evaluator),
                    expected,
                    "hidden edge fields, history and endpoints cannot change visible work"
                );
            } else {
                visible_usage = Some((stats.selection, stats.evaluator));
            }
            assert_eq!(
                db.edge(EId(100)).unwrap().unwrap().props,
                if hidden {
                    vec![(SECRET, CanonicalScalar::Int(7).into())]
                } else {
                    vec![]
                }
            );
        }

        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(R);
        seed.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(1))]);
        seed.create_vertex(VId(2), vec![L], vec![(P, CanonicalScalar::Int(2))]);
        seed.add_edge(EId(100), VId(1), VId(2), vec![]);
        db.write(&commit, seed).await.unwrap();
        let mut stale = db.begin(&txn).unwrap();
        let nonempty = chain(
            "MATCH (a:Visible {p:1}), (b:Visible {p:2}) \
             MERGE (a)-[r:R]->(b) ON MATCH SET r = {p:7}",
        );
        stale
            .execute_graph_write_chain_engine_governed(
                &mut db,
                &query,
                &nonempty,
                policy(0).with_mutation_limit(1),
            )
            .unwrap();
        let mut winner = WriteBatch::new(R);
        winner.set_edge_property(EId(100), Q, Some(CanonicalScalar::Int(9)));
        db.write(&commit, winner).await.unwrap();
        let before = (db.frontier().unwrap(), db.edges().unwrap());
        let result = stale.commit(&mut db, &commit).await;
        assert!(
            matches!(
                result,
                Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins {
                    law: "FG-LAW-FCW-READ-01",
                    ..
                }))
            ),
            "{result:?}"
        );
        assert_eq!((db.frontier().unwrap(), db.edges().unwrap()), before);
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[test]
fn whole_pattern_merge_creates_missing_endpoints_without_reusing_partial_matches() {
    lab(0xc4a1_3810, |contexts| async move {
        let commit = contexts.commit();
        for authorized in [false, true] {
            for (text, created, reverse, same) in [
                (
                    "MATCH (a:Visible {p:1}) MERGE (a)-[r:R {q:7}]->(b:Visible {p:2}) RETURN a,b,r",
                    1,
                    false,
                    false,
                ),
                (
                    "MERGE (a:Visible {p:1})-[r:R {q:7}]->(b:Visible {p:2}) RETURN a,b,r",
                    2,
                    false,
                    false,
                ),
                (
                    "MERGE (a:Visible {p:1})<-[r:R {q:7}]-(b:Visible {p:2}) RETURN a,b,r",
                    2,
                    true,
                    false,
                ),
                (
                    "MERGE (a:Visible {p:1})-[r:R {q:7}]-(b:Visible {p:2}) RETURN a,b,r",
                    2,
                    false,
                    false,
                ),
                (
                    "MERGE (a:Visible {p:1})-[r:R {q:7}]->(a) RETURN a,a AS b,r",
                    1,
                    false,
                    true,
                ),
            ] {
                let mut db = Database::open_memory(&commit, keys()).await.unwrap();
                let mut seed = WriteBatch::new(S);
                for id in 1..=2 {
                    seed.create_vertex(
                        VId(id as u128),
                        vec![L],
                        vec![(P, CanonicalScalar::Int(id))],
                    );
                }
                db.write(&commit, seed).await.unwrap();
                let program = chain(text);
                let (stats, rows) =
                    whole_pattern_merge(&contexts, &mut db, authorized, &program, policy(10))
                        .await
                        .unwrap_or_else(|error| panic!("{text}: {error}"));
                assert_eq!(
                    (stats.created_vertices, stats.created_edges),
                    (created, 1),
                    "{text}"
                );
                assert_eq!(rows.len(), 1, "{text}");
                let [
                    GraphValue::Vertex(a),
                    GraphValue::Vertex(b),
                    GraphValue::Edge(r),
                ] = rows[0].values()
                else {
                    panic!("expected both resolved endpoints and relationship: {text}");
                };
                let (a, b, r) = (*a, *b, *r);
                if text.starts_with("MATCH") {
                    assert_eq!(a, VId(1));
                } else {
                    assert_ne!(
                        a,
                        VId(1),
                        "a matching isolated node is not a complete pattern"
                    );
                    assert_ne!(a, VId(2));
                }
                assert_ne!(
                    b,
                    VId(2),
                    "the isolated matching destination must survive unused"
                );
                assert_eq!(a == b, same, "{text}");
                let edge = db
                    .edges()
                    .unwrap()
                    .into_iter()
                    .find(|edge| edge.entry.eid == r)
                    .unwrap();
                assert_eq!(
                    (edge.entry.src, edge.entry.dst),
                    if reverse { (b, a) } else { (a, b) }
                );
                assert_eq!(edge.props, [(Q, CanonicalScalar::Int(7).into())]);
                assert_eq!(db.vertices().unwrap().len(), 2 + created as usize);
                assert_eq!(
                    db.vertex(VId(1)).unwrap().unwrap().props,
                    [(P, CanonicalScalar::Int(1).into())]
                );
                assert_eq!(
                    db.vertex(VId(2)).unwrap().unwrap().props,
                    [(P, CanonicalScalar::Int(2).into())]
                );
                let before = (
                    db.frontier().unwrap(),
                    db.vertices().unwrap(),
                    db.edges().unwrap(),
                );
                let mut matched_only = policy(10);
                matched_only.max_vertices = 0;
                matched_only.max_edges = 0;
                let (again, repeated) =
                    whole_pattern_merge(&contexts, &mut db, authorized, &program, matched_only)
                        .await
                        .unwrap_or_else(|error| panic!("repeat {text}: {error}"));
                assert_eq!((again.created_vertices, again.created_edges), (0, 0));
                assert_eq!(repeated, rows);
                assert_eq!(
                    (
                        db.frontier().unwrap(),
                        db.vertices().unwrap(),
                        db.edges().unwrap()
                    ),
                    before
                );
            }
        }
    });
}

#[test]
fn whole_pattern_merge_redeclares_a_dropped_name_without_reviving_its_identity() {
    lab(0xc4a1_3818, |contexts| async move {
        let commit = contexts.commit();
        for authorized in [false, true] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(R);
            seed.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(2))]);
            db.write(&commit, seed).await.unwrap();
            let before = db.frontier().unwrap();
            let program = chain(
                "CREATE (old:Visible {p:3}) WITH old.p AS p \
                 MATCH (b:Visible {p:2}) MERGE (old:Visible {p:4})-[:R]->(b) RETURN old,b",
            );
            let (stats, rows) =
                whole_pattern_merge(&contexts, &mut db, authorized, &program, policy(10))
                    .await
                    .unwrap();
            assert_eq!((stats.created_vertices, stats.created_edges), (2, 1));
            assert_eq!(rows.len(), 1);
            let [GraphValue::Vertex(new), GraphValue::Vertex(b)] = rows[0].values() else {
                panic!("the redeclared endpoint and retained MATCH endpoint are explicit");
            };
            assert_eq!(*b, VId(1));
            let vertices = db.vertices().unwrap();
            assert_eq!(vertices.len(), 3);
            let discarded = vertices
                .iter()
                .find(|v| v.props == [(P, CanonicalScalar::Int(3).into())])
                .unwrap();
            assert_ne!(*new, discarded.vid);
            assert_eq!(
                db.vertex(*new).unwrap().unwrap().props,
                [(P, CanonicalScalar::Int(4).into())]
            );
            let edges = db.edges().unwrap();
            assert_eq!(edges.len(), 1);
            assert_eq!((edges[0].entry.src, edges[0].entry.dst), (*new, *b));
            assert_eq!(db.frontier().unwrap().0, before.0 + 1);
        }
    });
}

#[test]
fn whole_pattern_merge_anonymous_endpoints_stay_distinct_and_private_across_steps() {
    lab(0xc4a1_3817, |contexts| async move {
        let commit = contexts.commit();
        for authorized in [false, true] {
            for (text, expected_columns, vertices) in [
                (
                    "MERGE (a:Visible {p:1})-[:R]->(:Visible {p:2}) \
                     MERGE (a)-[:S]->(:Visible {p:3}) RETURN a",
                    vec!["a"],
                    3,
                ),
                (
                    "MERGE (a:Visible {p:1})-[:R]->(:Visible {p:2}) \
                     MERGE (a)-[:S]->(:Visible {p:3}) \
                     CREATE (c:Visible {p:4}) RETURN *",
                    vec!["a", "c"],
                    4,
                ),
            ] {
                let mut db = Database::open_memory(&commit, keys()).await.unwrap();
                let program = chain(text);
                assert_eq!(program.columns(), expected_columns, "{text}");
                let (stats, rows) =
                    whole_pattern_merge(&contexts, &mut db, authorized, &program, policy(10))
                        .await
                        .unwrap_or_else(|error| panic!("{text}: {error}"));
                assert_eq!((stats.created_vertices, stats.created_edges), (vertices, 2));
                assert_eq!(rows.len(), 1, "{text}");
                assert_eq!(rows[0].values().len(), expected_columns.len());
                let GraphValue::Vertex(a) = rows[0].values()[0] else {
                    panic!("the named source is the first public result");
                };
                let edges = db.edges().unwrap();
                let r = edges.iter().find(|edge| edge.entry.relation == R).unwrap();
                let s = edges.iter().find(|edge| edge.entry.relation == S).unwrap();
                assert_eq!((r.entry.src, s.entry.src), (a, a));
                assert_ne!(r.entry.dst, s.entry.dst);
                assert_ne!(r.entry.dst, a);
                assert_ne!(s.entry.dst, a);
                for (id, value) in [(a, 1), (r.entry.dst, 2), (s.entry.dst, 3)] {
                    assert_eq!(
                        db.vertex(id).unwrap().unwrap().props,
                        [(P, CanonicalScalar::Int(value).into())]
                    );
                }
                assert_eq!(db.vertices().unwrap().len(), vertices as usize);
                if expected_columns.len() == 2 {
                    let GraphValue::Vertex(c) = rows[0].values()[1] else {
                        panic!("only the named CREATE vertex follows the named MERGE source");
                    };
                    assert_eq!(
                        db.vertex(c).unwrap().unwrap().props,
                        [(P, CanonicalScalar::Int(4).into())]
                    );
                }
            }
        }
    });
}

#[test]
fn whole_pattern_merge_reuses_prior_occurrences_and_runs_new_endpoint_actions() {
    lab(0xc4a1_3811, |contexts| async move {
        let commit = contexts.commit();
        for authorized in [false, true] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(S);
            seed.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(1))]);
            db.write(&commit, seed).await.unwrap();
            let program = chain(
                "MATCH (a:Visible {p:1}) UNWIND [1,1] AS occurrence \
                 MERGE (a)-[r:R {p:7}]->(b:Visible {p:2}) \
                 ON CREATE SET b.q=10,r.q=1 \
                 ON MATCH SET b.q=b.q+1,r.q=b.q SET r.q=r.q+1 \
                 RETURN b.p AS key,b.q AS vertex_value,r.q AS edge_value",
            );
            let (stats, rows) = whole_pattern_merge(
                &contexts,
                &mut db,
                authorized,
                &program,
                policy(10).with_mutation_limit(10),
            )
            .await
            .unwrap();
            assert_eq!((stats.created_vertices, stats.created_edges), (1, 1));
            assert_eq!(db.vertices().unwrap().len(), 2);
            assert_eq!(db.edges().unwrap().len(), 1);
            // First occurrence creates q=10 and edge q=1, then SET makes 2.
            // Second matches that full pattern: its simultaneous ON MATCH
            // reads old b.q=10 for both assignments, then SET makes edge q=11.
            assert_eq!(
                rows,
                vec![GraphValueRow::from_owned_values(vec![int(2), int(11), int(11)]); 2]
            );

            let program = chain(
                "MATCH (a:Visible {p:1}) WITH a UNWIND [{p:3,q:9},{p:3,q:8}] AS row \
                 MERGE (a)-[r:S]->(b:Visible {p:row.p}) \
                 ON CREATE SET b.q=row.q ON MATCH SET b.q=row.q RETURN b.p AS key,b.q AS value",
            );
            let (stats, rows) =
                whole_pattern_merge(&contexts, &mut db, authorized, &program, policy(10))
                    .await
                    .unwrap();
            assert_eq!((stats.created_vertices, stats.created_edges), (1, 1));
            assert_eq!(
                rows,
                vec![GraphValueRow::from_owned_values(vec![int(3), int(8)]); 2]
            );
        }
    });
}

#[test]
fn whole_pattern_merge_keeps_parallel_matches_and_live_binding_provenance() {
    lab(0xc4a1_3812, |contexts| async move {
        let commit = contexts.commit();
        for authorized in [false, true] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(R);
            seed.create_vertex(
                VId(1),
                vec![L],
                vec![(P, CanonicalScalar::Int(1)), (Q, CanonicalScalar::Int(3))],
            );
            seed.create_vertex(VId(2), vec![L], vec![(P, CanonicalScalar::Int(2))]);
            for (edge, q) in [(10, 10), (11, 20)] {
                seed.add_edge(
                    EId(edge),
                    VId(1),
                    VId(2),
                    vec![(Q, CanonicalScalar::Int(q))],
                );
            }
            seed.add_edge(EId(12), VId(1), VId(1), vec![]);
            db.write(&commit, seed).await.unwrap();
            let program = chain(
                "MATCH (a:Visible {p:1}) UNWIND [0,0] AS occurrence \
                 MERGE (a)-[r:R]->(b:Visible {p:2}) ON MATCH SET r.q=r.q+1 \
                 RETURN b,r,r.q AS value ORDER BY r",
            );
            let mut bounded = policy(10).with_mutation_limit(10);
            bounded.max_vertices = 0;
            bounded.max_edges = 0;
            let (stats, rows) =
                whole_pattern_merge(&contexts, &mut db, authorized, &program, bounded)
                    .await
                    .unwrap();
            assert_eq!((stats.created_vertices, stats.created_edges), (0, 0));
            assert_eq!(
                rows,
                [(10, 12), (10, 12), (11, 22), (11, 22)]
                    .map(|(edge, q)| {
                        GraphValueRow::from_owned_values(vec![
                            GraphValue::Vertex(VId(2)),
                            GraphValue::Edge(EId(edge)),
                            int(q),
                        ])
                    })
                    .to_vec()
            );

            // Newly bound b and carried a name the SAME physical vertex.
            // Provenance chooses the cut: b sees earlier occurrences, while
            // a remains the frozen input. Identity-based dispatch is wrong.
            let program = chain(
                "MATCH (a:Visible {p:1}) WITH a UNWIND [0,0] AS occurrence \
                 MERGE (a)-[r:R]->(b:Visible {p:1}) \
                 ON MATCH SET b.q=b.q+1,r.q=a.q RETURN b.q AS live,r.q AS frozen",
            );
            let (stats, rows) =
                whole_pattern_merge(&contexts, &mut db, authorized, &program, bounded)
                    .await
                    .unwrap();
            assert_eq!((stats.created_vertices, stats.created_edges), (0, 0));
            assert_eq!(
                rows,
                vec![GraphValueRow::from_owned_values(vec![int(5), int(3)]); 2]
            );
        }
    });
}

#[test]
fn whole_pattern_merge_reads_only_reached_new_endpoint_action_operands() {
    lab(0xc4a1_3816, |contexts| async move {
        let commit = contexts.commit();
        let program = chain(
            "MATCH (a:Visible {p:1}) UNWIND [0,0] AS occurrence \
             MERGE (a)-[r:R]->(b:Visible {p:1}) \
             ON MATCH SET b.q=CASE WHEN occurrence=0 THEN b.q+1 ELSE size(b.secret) END",
        );
        for authorized in [false, true] {
            let mut baseline = None;
            for size in [8, 8_192, 16_384] {
                let mut db = Database::open_memory(&commit, keys()).await.unwrap();
                let mut seed = WriteBatch::new(R);
                seed.create_vertex(
                    VId(1),
                    vec![L],
                    vec![
                        (P, CanonicalScalar::Int(1)),
                        (SECRET, CanonicalScalar::bytes(vec![0x57; size]).unwrap()),
                        (Q, CanonicalScalar::Int(3)),
                    ],
                );
                seed.add_edge(EId(1), VId(1), VId(1), vec![]);
                let before = db.frontier().unwrap();
                let seeded = db.write(&commit, seed).await;
                if size == 16_384 {
                    // The original payload alone fills the object budget;
                    // its vertex envelope cannot fit. Retain that input as
                    // a fail-closed storage control, and compare lazy work
                    // on the large valid row above instead.
                    assert_oversized_vertex_refusal(seeded.unwrap_err());
                    assert_eq!(db.frontier().unwrap(), before);
                    assert!(db.vertices().unwrap().is_empty());
                    assert!(db.edges().unwrap().is_empty());
                    continue;
                }
                seeded.unwrap();
                let (stats, rows) = whole_pattern_merge(
                    &contexts,
                    &mut db,
                    authorized,
                    &program,
                    policy(0).with_mutation_limit(2),
                )
                .await
                .unwrap();
                assert!(rows.is_empty());
                assert_eq!((stats.created_vertices, stats.created_edges), (0, 0));
                assert_eq!(
                    db.vertex(VId(1))
                        .unwrap()
                        .unwrap()
                        .props
                        .iter()
                        .find(|(key, _)| *key == Q)
                        .map(|(_, value)| value.clone()),
                    Some(CanonicalScalar::Int(5).into())
                );
                if let Some(expected) = baseline {
                    assert_eq!(
                        stats, expected,
                        "an unselected CASE operand cannot read or copy its payload"
                    );
                } else {
                    baseline = Some(stats);
                }
            }
        }
    });
}

#[test]
fn whole_pattern_merge_rolls_back_created_endpoints_on_late_value_or_limit_refusal() {
    lab(0xc4a1_3813, |contexts| async move {
        let commit = contexts.commit();
        for authorized in [false, true] {
            for (text, vertices, edges) in [
                (
                    "MATCH (a:Visible {p:1}) UNWIND [{p:2},{p:null}] AS row MERGE (a)-[:R]->(b:Visible {p:row.p})",
                    100,
                    100,
                ),
                (
                    "MATCH (a:Visible {p:1}) UNWIND [{p:2},{p:{nested:3}}] AS row MERGE (a)-[:R]->(b:Visible {p:row.p})",
                    100,
                    100,
                ),
                (
                    "MATCH (a:Visible {p:1}) UNWIND [1,2] AS x MERGE (a)-[:R]->(b:Visible {p:x+1}) ON CREATE SET b.q=7/(2-x)",
                    100,
                    100,
                ),
                (
                    "MATCH (a:Visible {p:1}) UNWIND [2,3] AS x MERGE (a)-[:R]->(b:Visible {p:x})",
                    1,
                    100,
                ),
                (
                    "MATCH (a:Visible {p:1}) UNWIND [2,3] AS x MERGE (a)-[:R]->(b:Visible {p:x})",
                    100,
                    1,
                ),
                (
                    "MATCH (a:Visible {p:1}) WITH a,[a,7] AS targets UNWIND targets AS target \
                     MERGE (target)-[:R]->(b:Visible {p:2})",
                    100,
                    100,
                ),
            ] {
                let mut db = Database::open_memory(&commit, keys()).await.unwrap();
                let mut seed = WriteBatch::new(S);
                seed.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(1))]);
                db.write(&commit, seed).await.unwrap();
                let before = (
                    db.frontier().unwrap(),
                    db.vertices().unwrap(),
                    db.edges().unwrap(),
                );
                let mut allowance = policy(10);
                allowance.max_vertices = vertices;
                allowance.max_edges = edges;
                assert!(
                    whole_pattern_merge(&contexts, &mut db, authorized, &chain(text), allowance)
                        .await
                        .is_err(),
                    "{text}"
                );
                assert_eq!(
                    (
                        db.frontier().unwrap(),
                        db.vertices().unwrap(),
                        db.edges().unwrap()
                    ),
                    before,
                    "{text}"
                );
            }
        }
    });
}

#[test]
fn whole_pattern_merge_accounts_for_new_vertices_and_shared_native_allowances() {
    async fn attempt(
        contexts: &PurposeContexts,
        authorized: bool,
        allowance: GraphInsertPolicy,
    ) -> Option<GraphInsertStats> {
        let commit = contexts.commit();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(S);
        seed.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(1))]);
        db.write(&commit, seed).await.unwrap();
        let before = (
            db.frontier().unwrap(),
            db.vertices().unwrap(),
            db.edges().unwrap(),
        );
        let program = chain(
            "MATCH (a:Visible {p:1}) UNWIND [2,3] AS value \
             MERGE (a)-[r:R]->(b:Visible {p:value}) ON CREATE SET b.q=value+10,r.q=value",
        );
        match whole_pattern_merge(contexts, &mut db, authorized, &program, allowance).await {
            Ok((stats, rows)) => {
                assert!(rows.is_empty());
                assert_eq!((stats.created_vertices, stats.created_edges), (2, 2));
                assert_eq!(db.vertices().unwrap().len(), 3);
                assert_eq!(db.edges().unwrap().len(), 2);
                Some(stats)
            }
            Err(_) => {
                assert_eq!(
                    (
                        db.frontier().unwrap(),
                        db.vertices().unwrap(),
                        db.edges().unwrap()
                    ),
                    before
                );
                None
            }
        }
    }
    lab(0xc4a1_3815, |contexts| async move {
        for authorized in [false, true] {
            let allowance = policy(0).with_mutation_limit(4);
            let measured = attempt(&contexts, authorized, allowance).await.unwrap();
            let mut exact = allowance;
            exact.max_vertices = 2;
            exact.max_edges = 2;
            exact.query.evaluator.max_work_units = measured.evaluator.work_units;
            exact.query.evaluator.max_scratch_entries = measured.evaluator.scratch_entries;
            assert_eq!(attempt(&contexts, authorized, exact).await, Some(measured));
            for dimension in 0..5 {
                let mut short = exact;
                match dimension {
                    0 => short.max_vertices -= 1,
                    1 => short.max_edges -= 1,
                    2 => short.max_mutation_effects -= 1,
                    3 => short.query.evaluator.max_work_units -= 1,
                    4 => short.query.evaluator.max_scratch_entries -= 1,
                    _ => unreachable!(),
                }
                assert!(
                    attempt(&contexts, authorized, short).await.is_none(),
                    "dimension {dimension}"
                );
            }
        }
    });
}

#[test]
fn whole_pattern_merge_authorization_hides_candidates_and_refuses_denied_creation() {
    lab(0xc4a1_3814, |contexts| async move {
        let commit = contexts.commit();
        let program = chain(
            "MATCH (a:Visible {p:1}) MERGE (a)-[r:R]->(b:Visible {p:2}) \
             ON CREATE SET b.q=7 RETURN b.p AS key,b.q AS value",
        );
        let mut baseline = None;
        for hidden in [false, true] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(R);
            seed.create_vertex(VId(1), vec![L], vec![(P, CanonicalScalar::Int(1))]);
            if hidden {
                for id in 2..=5 {
                    seed.create_vertex(VId(id), vec![HIDDEN], vec![(P, CanonicalScalar::Int(2))]);
                    seed.add_edge(EId(id), VId(1), VId(id), vec![]);
                }
            }
            db.write(&commit, seed).await.unwrap();
            let result = whole_pattern_merge(&contexts, &mut db, true, &program, policy(10))
                .await
                .unwrap();
            assert_eq!((result.0.created_vertices, result.0.created_edges), (1, 1));
            assert_eq!(
                result.1,
                vec![GraphValueRow::from_owned_values(vec![int(2), int(7)])]
            );
            if let Some(expected) = &baseline {
                assert_eq!(
                    &result, expected,
                    "hidden endpoint candidates cannot change visible rows or charged work"
                );
            } else {
                baseline = Some(result);
            }
            for text in [
                "CREATE (marker:Visible) MERGE (a:Visible {p:10})-[:R]->(b:Hidden {p:11})",
                "CREATE (marker:Visible) MERGE (a:Visible {p:10})-[:R]->(b:Visible {secret:11})",
                "CREATE (marker:Visible) MERGE (a:Visible {p:10})-[:R]->(b:Visible {p:11}) ON CREATE SET b.secret=9",
            ] {
                let before = (
                    db.frontier().unwrap(),
                    db.vertices().unwrap(),
                    db.edges().unwrap(),
                );
                let error = whole_pattern_merge(&contexts, &mut db, true, &chain(text), policy(10))
                    .await
                    .unwrap_err();
                assert!(error.contains("ScopeDenied"), "{text}: {error}");
                assert_eq!(
                    (
                        db.frontier().unwrap(),
                        db.vertices().unwrap(),
                        db.edges().unwrap()
                    ),
                    before,
                    "{text}"
                );
            }
        }
    });
}

#[test]
fn named_relationship_path_read_tails_keep_actions_masking_and_reopen() {
    lab(0xc4a1_3920, |contexts| async move {
        let commit = contexts.commit();
        let text = "MATCH (a:Visible {p:1}),(b:Visible {p:2}) MERGE route=(a)<-[r:R]-(b) \
                    ON CREATE SET r.q=7 ON MATCH SET r.q=r.q+1 \
                    WITH route AS saved UNWIND relationships(saved) AS edge \
                    RETURN saved,edge.q AS value,edge.secret AS masked,length(saved) AS hops";
        let program = chain(text);
        for authorized in [false, true] {
            for existing in [false, true] {
                let mut absent = None;
                for hidden in [false, true] {
                    let vfs = MemVfs::new().unwrap();
                    let path = vfs.database_dir();
                    let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
                        .await
                        .unwrap();
                    let mut seed = WriteBatch::new(R);
                    for id in 1..=2 {
                        seed.create_vertex(
                            VId(id as u128),
                            vec![L],
                            vec![(P, CanonicalScalar::Int(id))],
                        );
                    }
                    if existing {
                        let mut properties = Vec::new();
                        if hidden {
                            properties.push((SECRET, CanonicalScalar::Int(42)));
                        }
                        properties.push((Q, CanonicalScalar::Int(7)));
                        seed.add_edge(EId(71), VId(2), VId(1), properties);
                    }
                    db.write(&commit, seed).await.unwrap();
                    let before = db.frontier().unwrap();
                    let (stats, rows) = whole_pattern_merge(
                        &contexts,
                        &mut db,
                        authorized,
                        &program,
                        policy(1).with_mutation_limit(2),
                    )
                    .await
                    .unwrap();
                    assert_eq!(
                        (stats.created_vertices, stats.created_edges),
                        (0, u64::from(!existing))
                    );
                    assert_eq!(db.frontier().unwrap().0, before.0 + 1);
                    let edges = db.edges().unwrap();
                    assert_eq!(edges.len(), 1);
                    let edge = &edges[0];
                    let expected = 7 + i64::from(existing);
                    assert_eq!(
                        rows,
                        vec![GraphValueRow::from_owned_values(vec![
                            GraphValue::Path(fgdb_gql::algebra::GraphPath::new(
                                VId(1),
                                vec![(edge.entry.eid, VId(2))].into(),
                            )),
                            int(expected),
                            if existing && hidden && !authorized {
                                int(42)
                            } else {
                                GraphValue::Scalar(CanonicalScalar::Null)
                            },
                            int(1),
                        ])]
                    );
                    assert_eq!(
                        edge.props
                            .iter()
                            .find(|(key, _)| *key == Q)
                            .map(|(_, value)| value),
                        Some(&CanonicalPropertyValue::Scalar(CanonicalScalar::Int(
                            expected
                        )))
                    );
                    if authorized {
                        if let Some(expected) = &absent {
                            assert_eq!(
                                &(stats, rows.clone()),
                                expected,
                                "hidden fields cannot change output or charged work"
                            );
                        } else {
                            absent = Some((stats, rows));
                        }
                    }
                    let durable = (db.frontier().unwrap(), db.vertices().unwrap(), edges);
                    drop(db);
                    let reopened = Database::open_with_vfs(&commit, vfs, &path, keys())
                        .await
                        .unwrap();
                    assert_eq!(
                        (
                            reopened.frontier().unwrap(),
                            reopened.vertices().unwrap(),
                            reopened.edges().unwrap()
                        ),
                        durable
                    );
                }
            }
        }
    });
}

#[test]
fn relationship_merge_final_tails_keep_null_occurrences_and_private_aggregate_inputs() {
    lab(0xc4a1_3921, |contexts| async move {
        let commit = contexts.commit();
        for authorized in [false, true] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let prefix = "MERGE (a:Visible {p:1})-[r:R]->(b:Visible {p:2}) \
                ON CREATE SET r.q=7 ON MATCH SET r.q=r.q+1 \
                WITH r AS saved UNWIND [saved,null,saved] AS edge ";
            let program = chain(&format!(
                "{prefix} RETURN edge.q AS value ORDER BY value ASC"
            ));
            let (stats, rows) =
                whole_pattern_merge(&contexts, &mut db, authorized, &program, policy(3))
                    .await
                    .unwrap();
            assert_eq!((stats.created_vertices, stats.created_edges), (2, 1));
            assert_eq!(
                rows,
                vec![
                    GraphValueRow::from_owned_values(vec![int(7)]),
                    GraphValueRow::from_owned_values(vec![int(7)]),
                    GraphValueRow::from_owned_values(vec![GraphValue::Scalar(
                        CanonicalScalar::Null
                    )]),
                ]
            );
            let program = chain(&format!(
                "{prefix} RETURN count(edge) AS copies,sum(edge.q) AS total"
            ));
            let (stats, rows) =
                whole_pattern_merge(&contexts, &mut db, authorized, &program, policy(1))
                    .await
                    .unwrap();
            assert_eq!((stats.created_vertices, stats.created_edges), (0, 0));
            assert_eq!(
                rows,
                vec![GraphValueRow::from_owned_values(vec![int(2), int(16)])]
            );
            assert_eq!(db.vertices().unwrap().len(), 2);
            assert_eq!(db.edges().unwrap().len(), 1);
        }
    });
}

#[test]
fn relationship_merge_final_tail_refusals_rollback_every_write_and_keep_exact_limits() {
    async fn attempt(
        contexts: &PurposeContexts,
        authorized: bool,
        tail: &str,
        allowance: GraphInsertPolicy,
    ) -> Result<GraphInsertStats, String> {
        let commit = contexts.commit();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let before = db.frontier().unwrap();
        let program = chain(&format!(
            "CREATE (marker:Visible {{p:99}}) \
             MERGE (a:Visible {{p:1}})-[r:R]->(b:Visible {{p:2}}) ON CREATE SET r.q=7 \
             WITH r AS saved UNWIND [saved,saved] AS edge {tail}"
        ));
        match whole_pattern_merge(contexts, &mut db, authorized, &program, allowance).await {
            Ok((stats, rows)) => {
                assert_eq!((stats.created_vertices, stats.created_edges), (3, 1));
                assert_eq!(
                    rows,
                    vec![GraphValueRow::from_owned_values(vec![int(7)]); 2]
                );
                assert_eq!(db.frontier().unwrap().0, before.0 + 1);
                Ok(stats)
            }
            Err(error) => {
                assert_eq!(db.frontier().unwrap(), before, "{error}");
                assert!(db.vertices().unwrap().is_empty(), "{error}");
                assert!(db.edges().unwrap().is_empty(), "{error}");
                Err(error)
            }
        }
    }
    lab(0xc4a1_3922, |contexts| async move {
        for authorized in [false, true] {
            let tail = "RETURN edge.q AS value";
            let allowance = policy(2);
            let measured = attempt(&contexts, authorized, tail, allowance)
                .await
                .unwrap();
            let mut exact = allowance;
            exact.query.evaluator.max_work_units = measured.evaluator.work_units;
            exact.query.evaluator.max_scratch_entries = measured.evaluator.scratch_entries;
            assert_eq!(
                attempt(&contexts, authorized, tail, exact).await.unwrap(),
                measured
            );
            for dimension in 0..3 {
                let mut short = exact;
                match dimension {
                    0 => {
                        short.query.rows = fgdb_gql::GqlExecutionBudget::new(
                            short.query.rows.max_snapshot_records().unwrap(),
                            short.query.rows.max_result_rows().unwrap() - 1,
                        );
                    }
                    1 => short.query.evaluator.max_work_units -= 1,
                    2 => short.query.evaluator.max_scratch_entries -= 1,
                    _ => unreachable!(),
                }
                assert!(
                    attempt(&contexts, authorized, tail, short).await.is_err(),
                    "dimension {dimension}"
                );
            }
            let error = attempt(
                &contexts,
                authorized,
                "WITH edge UNWIND [1,0] AS divisor RETURN edge.q/divisor AS value LIMIT 0",
                policy(0),
            )
            .await
            .unwrap_err();
            assert!(error.contains("DivisionByZero"), "{error}");
        }
    });
}

#[test]
fn implicit_named_merge_path_rows_feed_the_next_write_in_both_hosts() {
    lab(0xc4a1_3191, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 1), NOW).unwrap();
        let program = chain(
            "MATCH (a:Visible {p:1}),(b:Visible {p:2}) MERGE route=(a)-[:R]->(b) \
             CREATE (marker:Visible {p:length(route)}) RETURN route,marker.p AS hops",
        );
        for authorized in [false, true] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(R);
            for id in 1..=2 {
                seed.create_vertex(
                    VId(id as u128),
                    vec![L],
                    vec![(P, CanonicalScalar::Int(id))],
                );
            }
            db.write(&commit, seed).await.unwrap();
            let before = db.frontier().unwrap();
            let (stats, result) = if authorized {
                let (stats, result, _) = db
                    .execute_graph_write_chain_authorized(
                        &txn,
                        &query,
                        &commit,
                        &issuer,
                        &token,
                        "main",
                        &program,
                        policy(1),
                        || NOW,
                    )
                    .await
                    .unwrap();
                (stats, result)
            } else {
                let mut transaction = db.begin(&txn).unwrap();
                let (stats, result, _) = transaction
                    .execute_graph_write_chain_engine_governed(&mut db, &query, &program, policy(1))
                    .unwrap();
                transaction.finish(&mut db, &commit).await.unwrap();
                (stats, result)
            };
            assert_eq!((stats.created_vertices, stats.created_edges), (1, 1));
            let edges = db.edges().unwrap();
            assert_eq!(edges.len(), 1);
            assert_eq!(result.value.len(), 1);
            assert_eq!(
                result.value[0].values(),
                [
                    GraphValue::Path(fgdb_gql::algebra::GraphPath::new(
                        VId(1),
                        Box::new([(edges[0].entry.eid, VId(2))])
                    )),
                    int(1),
                ],
            );
            assert_eq!(db.frontier().unwrap().0, before.0 + 1);
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

/// Runs `text` once in one host over a fresh `(1 {p:1, secret:7})`,
/// `(2 {p:2})` graph: the statement's rows, or its authorization refusal.
async fn carried_merge(
    commit: &CommitCx,
    txn: &TxnCx,
    query: &QueryCx,
    authorized: bool,
    text: &str,
) -> (
    Database<MemVfs>,
    Result<(GraphInsertStats, Vec<GraphValueRow>), Option<Error>>,
) {
    let mut db = Database::open_memory(commit, keys()).await.unwrap();
    let mut seed = WriteBatch::new(R);
    seed.create_vertex(
        VId(1),
        vec![L],
        vec![
            (P, CanonicalScalar::Int(1)),
            (SECRET, CanonicalScalar::Int(7)),
        ],
    );
    seed.create_vertex(VId(2), vec![L], vec![(P, CanonicalScalar::Int(2))]);
    db.write(commit, seed).await.unwrap();
    let program = chain(text);
    let result = if authorized {
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 1), NOW).unwrap();
        db.execute_graph_write_chain_authorized(
            txn,
            query,
            commit,
            &issuer,
            &token,
            "main",
            &program,
            policy(1),
            || NOW,
        )
        .await
        .map(|(stats, result, _)| (stats, result.value))
        .map_err(|error| authorization(&error))
    } else {
        let mut transaction = db.begin(txn).unwrap();
        let (stats, result, _) = transaction
            .execute_graph_write_chain_engine_governed(&mut db, query, &program, policy(1))
            .unwrap_or_else(|error| panic!("{text}: {error:?}"));
        transaction.finish(&mut db, commit).await.unwrap();
        Ok((stats, result.value))
    };
    assert_eq!(txn.outstanding_obligations(), 0, "{text}");
    (db, result)
}

/// A relationship MERGE input reads a carried vertex it does not rematch
/// (`a.p` of a vertex the statement created or merged) through the host's
/// element reader, with or without ON actions, in both hosts (fgdb-v1rbj).
/// The authorized reader keeps the explicit refusal for a field the grant
/// hides; the unauthorized host reads the same field.
#[test]
fn relationship_merge_inputs_read_carried_vertices_in_both_hosts() {
    lab(0xc4a1_3192, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        for authorized in [false, true] {
            for (text, row, weight) in [
                (
                    "CREATE (a:Visible {p:5}) WITH a MATCH (b:Visible {p:2}) \
                     MERGE (a)<-[r:R]-(b) RETURN a.p AS source,b.p AS target",
                    [int(5), int(2)],
                    None,
                ),
                (
                    "CREATE (a:Visible {p:5}) WITH a MATCH (b:Visible {p:2}) \
                     MERGE (a)<-[r:R]-(b) ON CREATE SET r.q=a.p+b.p \
                     RETURN a.p AS source,r.q AS weight",
                    [int(5), int(7)],
                    Some(7),
                ),
            ] {
                let (db, result) = carried_merge(&commit, &txn, &query, authorized, text).await;
                let (stats, rows) =
                    result.unwrap_or_else(|error| panic!("{authorized} {text}: {error:?}"));
                assert_eq!(
                    (stats.created_vertices, stats.created_edges),
                    (1, 1),
                    "{text}"
                );
                assert_eq!(rows.len(), 1, "{text}");
                assert_eq!(rows[0].values(), row, "{authorized} {text}");
                let created = db
                    .vertices()
                    .unwrap()
                    .into_iter()
                    .find(|vertex| vertex.vid != VId(1) && vertex.vid != VId(2))
                    .unwrap()
                    .vid;
                let edges = db.edges().unwrap();
                assert_eq!(edges.len(), 1, "{text}");
                assert_eq!(
                    (
                        edges[0].entry.src,
                        edges[0].entry.relation,
                        edges[0].entry.dst
                    ),
                    (VId(2), R, created),
                    "{text}"
                );
                let expected: Vec<(PropertyKeyId, CanonicalPropertyValue)> = weight
                    .into_iter()
                    .map(|q| (Q, CanonicalPropertyValue::from(CanonicalScalar::Int(q))))
                    .collect();
                assert_eq!(edges[0].props, expected, "{authorized} {text}");
            }
            let text = "MERGE (a:Visible {p:1}) WITH a MATCH (b:Visible {p:2}) \
                        MERGE (a)-[r:R]->(b) ON CREATE SET r.q=a.secret RETURN r.q AS weight";
            let (db, result) = carried_merge(&commit, &txn, &query, authorized, text).await;
            if authorized {
                assert_eq!(result.err(), Some(Some(Error::ScopeDenied)), "{text}");
                assert!(db.edges().unwrap().is_empty(), "{text}");
                assert_eq!(db.vertices().unwrap().len(), 2, "{text}");
            } else {
                let (stats, rows) = result.unwrap();
                assert_eq!((stats.created_vertices, stats.created_edges), (0, 1));
                assert_eq!(rows.len(), 1, "{text}");
                assert_eq!(rows[0].values(), [int(7)], "{text}");
                let edges = db.edges().unwrap();
                assert_eq!(edges.len(), 1, "{text}");
                assert_eq!(
                    edges[0].props,
                    [(Q, CanonicalPropertyValue::from(CanonicalScalar::Int(7)))]
                );
            }
        }
    });
}

#[test]
fn relationship_action_imports_bind_weights_retry_without_creation_and_reopen() {
    lab(0xc4a1_3114, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 0), NOW).unwrap();
        let vfs = MemVfs::new().unwrap();
        let path = vfs.database_dir();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
            .await
            .unwrap();
        let initial = db.frontier().unwrap();
        assert_eq!(initial.0, 0);
        assert!(db.vertices().unwrap().is_empty());
        assert!(db.edges().unwrap().is_empty());
        let parameters = GqlParameters::new()
            .with_list(
                "rows",
                [(1, 2, 5), (2, 3, 7), (3, 3, -2)]
                    .into_iter()
                    .map(|(source, target, weight)| {
                        GraphValue::map(vec![
                            ("s".into(), int(source)),
                            ("d".into(), int(target)),
                            ("w".into(), int(weight)),
                        ])
                        .unwrap()
                    })
                    .collect(),
            )
            .unwrap();
        let original = parameters.canonical_bytes();
        let program = chain_with(
            "UNWIND $rows AS row MERGE (a:Visible {p:row.s}) \
             MERGE (b:Visible {p:row.d}) MERGE (a)-[e:R]->(b) \
             ON CREATE SET e.p=row.w ON MATCH SET e.p=row.w",
            &parameters,
        );
        for attempt in 0..2 {
            let before = db.frontier().unwrap();
            let graph_before = (db.vertices().unwrap(), db.edges().unwrap());
            let mut bounded = policy(0).with_mutation_limit(3);
            if attempt == 1 {
                bounded.max_vertices = 0;
                bounded.max_edges = 0;
            }
            let (stats, result, completion) = db
                .execute_graph_write_chain_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &program,
                    bounded,
                    || NOW,
                )
                .await
                .unwrap();
            assert_eq!(
                (stats.created_vertices, stats.created_edges),
                if attempt == 0 { (3, 3) } else { (0, 0) }
            );
            assert!(result.value.is_empty());
            assert_eq!(result.rows.result_rows, 0);
            let frontier = db.frontier().unwrap();
            assert_eq!(frontier.0, before.0 + 1);
            // Explicit SET intents remain a committed write even when their
            // values normalize to no change (transaction_completion's no-op law).
            assert_eq!(
                completion,
                EmbeddedTxnCompletion::WriteCommitted {
                    commit_seq: frontier,
                }
            );
            assert_eq!(db.delta_since(before).unwrap().count(), 1);
            if attempt == 1 {
                assert_eq!(
                    (db.vertices().unwrap(), db.edges().unwrap()),
                    graph_before,
                    "retry preserves every identity and property"
                );
            }
        }
        assert_eq!(db.frontier().unwrap().0, initial.0 + 2);
        let vertices = db.vertices().unwrap();
        let edges = db.edges().unwrap();
        let identity = |id| {
            vertices.iter().find(|row| row.vid == id).unwrap().props[0]
                .1
                .clone()
        };
        let mut weighted: Vec<_> = edges
            .iter()
            .map(|edge| {
                assert_eq!(edge.props.len(), 1);
                assert_eq!(edge.props[0].0, P);
                (
                    identity(edge.entry.src),
                    identity(edge.entry.dst),
                    edge.props[0].1.clone(),
                )
            })
            .collect();
        weighted.sort();
        let value = |n| CanonicalPropertyValue::Scalar(CanonicalScalar::Int(n));
        assert_eq!(
            weighted,
            vec![
                (value(1), value(2), value(5)),
                (value(2), value(3), value(7)),
                (value(3), value(3), value(-2)),
            ]
        );
        assert_eq!(parameters.canonical_bytes(), original);
        let frontier = db.frontier().unwrap();
        assert_eq!(txn.outstanding_obligations(), 0);
        drop(db);
        let db = Database::open_with_vfs(&commit, vfs, &path, keys())
            .await
            .unwrap();
        assert_eq!(db.frontier().unwrap(), frontier);
        assert_eq!(db.vertices().unwrap(), vertices);
        assert_eq!(db.edges().unwrap(), edges);
    });
}

#[test]
fn relationship_actions_visit_each_parallel_match_per_occurrence_before_final_return() {
    lab(0xc4a1_3115, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 4), NOW).unwrap();
        let program = chain(
            "UNWIND [1,2] AS delta MERGE (a:Visible {p:1}) MERGE (b:Visible {p:2}) \
             MERGE (a)-[e:S]->(b) ON CREATE SET e.secret=99 \
             ON MATCH SET e.p=e.p+delta SET e.q=e.p \
             RETURN e AS edge,e.p AS weight,e.q AS after ORDER BY edge",
        );
        for limit in [8, 7] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(S);
            for id in 1..=2 {
                seed.create_vertex(
                    VId(id as u128),
                    vec![L],
                    vec![(P, CanonicalScalar::Int(id))],
                );
            }
            for (id, weight) in [(21, 10), (22, 20)] {
                seed.add_edge(
                    EId(id),
                    VId(1),
                    VId(2),
                    vec![(P, CanonicalScalar::Int(weight))],
                );
            }
            db.write(&commit, seed).await.unwrap();
            let before = (
                db.frontier().unwrap(),
                db.vertices().unwrap(),
                db.edges().unwrap(),
            );
            let mut bounded = policy(4).with_mutation_limit(limit);
            bounded.max_vertices = 0;
            bounded.max_edges = 0;
            let result = db
                .execute_graph_write_chain_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &program,
                    bounded,
                    || NOW,
                )
                .await;
            if limit == 8 {
                let (stats, result, _) = result.unwrap();
                assert_eq!((stats.created_vertices, stats.created_edges), (0, 0));
                assert_eq!(result.rows.result_rows, 4);
                assert_eq!(
                    result
                        .value
                        .iter()
                        .map(GraphValueRow::values)
                        .collect::<Vec<_>>(),
                    vec![
                        &[GraphValue::Edge(EId(21)), int(13), int(13)][..],
                        &[GraphValue::Edge(EId(21)), int(13), int(13)][..],
                        &[GraphValue::Edge(EId(22)), int(23), int(23)][..],
                        &[GraphValue::Edge(EId(22)), int(23), int(23)][..],
                    ],
                    "RETURN reads the final overlay for every retained occurrence"
                );
                assert_eq!(db.frontier().unwrap().0, before.0.0 + 1);
                assert_eq!(db.edges().unwrap().len(), 2);
            } else {
                let error = result.unwrap_err();
                assert!(format!("{error:?}").contains("EffectLimit"), "{error:?}");
                assert_eq!(
                    (
                        db.frontier().unwrap(),
                        db.vertices().unwrap(),
                        db.edges().unwrap()
                    ),
                    before
                );
            }
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn empty_relationship_merges_admit_trailing_targets_in_every_chain_position() {
    lab(0xc4a1_3120, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 0), NOW).unwrap();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let before = db.frontier().unwrap();
        let allowance = GraphInsertPolicy::new(policy(0).query, 0, 0).with_mutation_limit(0);
        for input in ["[]", "NULL"] {
            // The final, projecting and continuing owners all use the same
            // declaration admission, including writes to a carried endpoint.
            for suffix in ["", " RETURN r.p", " MERGE (c:Visible {p:3})"] {
                for (actions, denied) in [
                    ("SET r.secret=1/0", true),
                    ("SET a.secret=1/0", true),
                    (
                        "ON CREATE SET r.secret=1/0 ON MATCH SET r.secret=1/0 SET r.q=1/0",
                        false,
                    ),
                ] {
                    let text = format!(
                        "UNWIND {input} AS ignored MERGE (a:Visible {{p:1}}) \
                         MERGE (b:Visible {{p:2}}) MERGE (a)-[r:R]->(b) {actions}{suffix}"
                    );
                    let result = db
                        .execute_graph_write_chain_authorized(
                            &txn,
                            &query,
                            &commit,
                            &issuer,
                            &token,
                            "main",
                            &chain(&text),
                            allowance,
                            || NOW,
                        )
                        .await;
                    if denied {
                        let error = result.unwrap_err();
                        assert_eq!(
                            authorization(&error),
                            Some(Error::ScopeDenied),
                            "{text}: {error:?}"
                        );
                    } else {
                        let (stats, rows, completion) =
                            result.unwrap_or_else(|error| panic!("{text}: {error:?}"));
                        assert_eq!((stats.created_vertices, stats.created_edges), (0, 0));
                        assert!(rows.value.is_empty(), "{text}");
                        assert!(matches!(
                            completion,
                            EmbeddedTxnCompletion::ReadClosed { .. }
                        ));
                    }
                    assert_eq!(db.frontier().unwrap(), before, "{text}");
                    assert!(db.vertices().unwrap().is_empty(), "{text}");
                    assert!(db.edges().unwrap().is_empty(), "{text}");
                    assert_eq!(txn.outstanding_obligations(), 0);
                }
            }
        }
    });
}

#[test]
fn relationship_actions_mask_hidden_rhs_and_admit_only_selected_branch_writes() {
    lab(0xc4a1_3116, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 2), NOW).unwrap();
        let mut absent = None;
        for hidden in [false, true] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(S);
            for id in 1..=2 {
                seed.create_vertex(
                    VId(id as u128),
                    vec![L],
                    vec![(P, CanonicalScalar::Int(id))],
                );
            }
            let mut properties = vec![(P, CanonicalScalar::Int(7))];
            if hidden {
                properties.push((SECRET, CanonicalScalar::Int(99)));
            }
            properties.push((Q, CanonicalScalar::Int(9)));
            seed.add_edge(EId(21), VId(1), VId(2), properties);
            db.write(&commit, seed).await.unwrap();
            let program = chain(
                "UNWIND [1,2] AS x MERGE (a:Visible {p:1}) MERGE (b:Visible {p:2}) \
                 MERGE (a)-[e:S]->(b) ON CREATE SET e.secret=0 \
                 ON MATCH SET e.q=e.secret RETURN e.q AS q",
            );
            let (stats, result, _) = db
                .execute_graph_write_chain_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &program,
                    policy(2).with_mutation_limit(2),
                    || NOW,
                )
                .await
                .unwrap();
            assert_eq!((stats.created_vertices, stats.created_edges), (0, 0));
            assert_eq!(result.value.len(), 2);
            for row in &result.value {
                assert_eq!(row.values(), &[GraphValue::Scalar(CanonicalScalar::Null)]);
            }
            let edges = db.edges().unwrap();
            assert_eq!(edges.len(), 1);
            assert_eq!(
                edges[0]
                    .props
                    .iter()
                    .find(|(key, _)| *key == Q)
                    .map(|(_, value)| value),
                None,
                "masked NULL removes the old allowed property"
            );
            assert_eq!(edges[0].props.iter().any(|(key, _)| *key == SECRET), hidden);
            let observed = (stats, result.value);
            if let Some(expected) = &absent {
                assert_eq!(
                    &observed, expected,
                    "hidden and absent RHS have identical visible work"
                );
            } else {
                absent = Some(observed);
            }
            let before = (db.frontier().unwrap(), db.vertices().unwrap(), edges);
            for tail in [
                "MERGE (a)-[e:S]->(b) ON MATCH SET e.secret=99",
                "MERGE (a)-[e:R]->(b) ON CREATE SET e.secret=99",
                "MERGE (a)-[e:S]->(b) SET e.secret=99",
            ] {
                let program = chain(&format!(
                    "CREATE (marker:Visible {{p:99}}) MERGE (a:Visible {{p:1}}) \
                     MERGE (b:Visible {{p:2}}) {tail}"
                ));
                let error = db
                    .execute_graph_write_chain_authorized(
                        &txn,
                        &query,
                        &commit,
                        &issuer,
                        &token,
                        "main",
                        &program,
                        policy(0),
                        || NOW,
                    )
                    .await
                    .unwrap_err();
                assert_eq!(
                    authorization(&error),
                    Some(Error::ScopeDenied),
                    "{tail}: {error:?}"
                );
                assert_eq!(
                    (
                        db.frontier().unwrap(),
                        db.vertices().unwrap(),
                        db.edges().unwrap()
                    ),
                    before
                );
                assert_eq!(txn.outstanding_obligations(), 0);
            }
        }
    });
}

#[test]
fn vertex_and_relationship_actions_share_one_effect_cap_and_rollback_late_errors() {
    lab(0xc4a1_3117, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 0), NOW).unwrap();
        let program = chain(
            "UNWIND [1,2] AS x MERGE (a:Visible {p:1}) \
             ON CREATE SET a.q=1 ON MATCH SET a.q=a.q+1 \
             MERGE (b:Visible {p:2}) MERGE (a)-[e:R]->(b) \
             ON CREATE SET e.p=1 ON MATCH SET e.p=e.p+1",
        );
        for limit in [4, 3] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let before = db.frontier().unwrap();
            let result = db
                .execute_graph_write_chain_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &program,
                    policy(0).with_mutation_limit(limit),
                    || NOW,
                )
                .await;
            if limit == 4 {
                let (stats, result, _) = result.unwrap();
                assert_eq!((stats.created_vertices, stats.created_edges), (2, 1));
                assert!(result.value.is_empty());
                assert_eq!(result.rows.result_rows, 0);
                assert_eq!(
                    db.edges().unwrap()[0].props,
                    vec![(P, CanonicalScalar::Int(2).into())]
                );
                assert_eq!(db.frontier().unwrap().0, before.0 + 1);
            } else {
                let error = result.unwrap_err();
                assert!(format!("{error:?}").contains("EffectLimit"), "{error:?}");
                assert_eq!(db.frontier().unwrap(), before);
                assert!(db.vertices().unwrap().is_empty());
                assert!(db.edges().unwrap().is_empty());
            }
            assert_eq!(txn.outstanding_obligations(), 0);
        }
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let before = db.frontier().unwrap();
        let program = chain(
            "UNWIND [1,2] AS x CREATE (marker:Visible {p:x}) \
             MERGE (a:Visible {p:1}) MERGE (b:Visible {p:2}) MERGE (a)-[e:R]->(b) \
             ON CREATE SET e.p=7 ON MATCH SET e.p=7/(2-x)",
        );
        let error = db
            .execute_graph_write_chain_authorized(
                &txn,
                &query,
                &commit,
                &issuer,
                &token,
                "main",
                &program,
                policy(0),
                || NOW,
            )
            .await
            .unwrap_err();
        assert!(format!("{error:?}").contains("DivisionByZero"), "{error:?}");
        assert_eq!(db.frontier().unwrap(), before);
        assert!(db.vertices().unwrap().is_empty());
        assert!(db.edges().unwrap().is_empty());
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[test]
fn relationship_actions_write_carried_endpoints_only_within_scope() {
    // fgdb-at06q: an assignment to a carried endpoint passes the same
    // property scope as a relationship assignment. A denied key refuses the
    // whole statement; an allowed one commits with the creation.
    lab(0xc4a1_3117, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 10), NOW).unwrap();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(S);
        for id in 1..=2 {
            seed.create_vertex(
                VId(id as u128),
                vec![L],
                vec![(P, CanonicalScalar::Int(id))],
            );
        }
        db.write(&commit, seed).await.unwrap();
        let before = (
            db.frontier().unwrap(),
            db.vertices().unwrap(),
            db.edges().unwrap(),
        );
        for denied in [
            "MATCH (a:Visible {p:1}), (b:Visible {p:2}) MERGE (a)-[:R]->(b) \
             ON CREATE SET b.secret=1",
            "MATCH (a:Visible {p:1}), (b:Visible {p:2}) MERGE (a)-[r:R]->(b) \
             ON CREATE SET r.q=1, a.secret=1",
        ] {
            let error = db
                .execute_graph_write_chain_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &chain(denied),
                    policy(10).with_mutation_limit(10),
                    || NOW,
                )
                .await
                .unwrap_err();
            assert_eq!(
                authorization(&error),
                Some(Error::ScopeDenied),
                "{denied}: {error:?}"
            );
            assert_eq!(
                (
                    db.frontier().unwrap(),
                    db.vertices().unwrap(),
                    db.edges().unwrap()
                ),
                before
            );
        }
        // Created, then matched: each run takes only its own branch.
        let allowed = chain(
            "MATCH (a:Visible {p:1}), (b:Visible {p:2}) MERGE (a)-[:R]->(b) \
             ON CREATE SET b.q=a.p+10 ON MATCH SET a.q=b.p",
        );
        for created in [true, false] {
            let (stats, _, _) = db
                .execute_graph_write_chain_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &allowed,
                    policy(10).with_mutation_limit(10),
                    || NOW,
                )
                .await
                .unwrap();
            assert_eq!(stats.created_edges, u64::from(created));
        }
        assert_eq!(db.edges().unwrap().len(), 1);
        let props = |id: u128| db.vertex(VId(id)).unwrap().unwrap().props;
        assert_eq!(
            props(1),
            [
                (P, CanonicalScalar::Int(1).into()),
                (Q, CanonicalScalar::Int(2).into())
            ]
        );
        assert_eq!(
            props(2),
            [
                (P, CanonicalScalar::Int(2).into()),
                (Q, CanonicalScalar::Int(11).into())
            ]
        );
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

/// fgdb-r37yy: head/last, list access and UNWIND preserve the vertex identity
/// even though the row's static type is open. Both hosts use the same native
/// action evaluator and keep simultaneous ON-clause before-images.
#[test]
fn relationship_actions_write_computed_endpoints_in_both_hosts() {
    lab(0xc4a1_3711, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 10), NOW).unwrap();
        for authorized in [false, true] {
            for endpoints in [
                "WITH ns[0] AS a, ns[1] AS b",
                "WITH head(ns) AS a, last(ns) AS b",
                "UNWIND ns AS a WITH a, a AS b",
            ] {
                let self_loops = endpoints.starts_with("UNWIND");
                let program = chain(&format!(
                    "MATCH (n:Visible) WITH n ORDER BY n.p WITH collect(n) AS ns {endpoints} \
                     MERGE (a)-[r:R]->(b) \
                     ON CREATE SET a.q=b.p+10 ON MATCH SET b.q=a.q+1"
                ));
                let mut db = Database::open_memory(&commit, keys()).await.unwrap();
                let mut seed = WriteBatch::new(S);
                for id in 1..=2 {
                    seed.create_vertex(
                        VId(id as u128),
                        vec![L],
                        vec![(P, CanonicalScalar::Int(id))],
                    );
                }
                db.write(&commit, seed).await.unwrap();
                for created in [true, false] {
                    let before = db.frontier().unwrap();
                    let stats = if authorized {
                        db.execute_graph_write_chain_authorized(
                            &txn,
                            &query,
                            &commit,
                            &issuer,
                            &token,
                            "main",
                            &program,
                            policy(10).with_mutation_limit(10),
                            || NOW,
                        )
                        .await
                        .unwrap()
                        .0
                    } else {
                        let mut transaction = db.begin(&txn).unwrap();
                        let (stats, _, _) = transaction
                            .execute_graph_write_chain_engine_governed(
                                &mut db,
                                &query,
                                &program,
                                policy(10).with_mutation_limit(10),
                            )
                            .unwrap();
                        transaction.finish(&mut db, &commit).await.unwrap();
                        stats
                    };
                    let expected_edges = if self_loops { 2 } else { 1 };
                    assert_eq!(stats.created_vertices, 0);
                    assert_eq!(
                        stats.created_edges,
                        if created { expected_edges } else { 0 }
                    );
                    assert_eq!(db.frontier().unwrap().0, before.0 + 1);
                    assert_eq!(db.edges().unwrap().len() as u64, expected_edges);
                    let property = |id| {
                        db.vertex(VId(id))
                            .unwrap()
                            .unwrap()
                            .props
                            .into_iter()
                            .find(|(key, _)| *key == Q)
                            .map(|(_, value)| value)
                    };
                    if self_loops {
                        assert_eq!(
                            property(1),
                            Some(CanonicalScalar::Int(if created { 11 } else { 12 }).into())
                        );
                        assert_eq!(
                            property(2),
                            Some(CanonicalScalar::Int(if created { 12 } else { 13 }).into())
                        );
                    } else {
                        assert_eq!(property(1), Some(CanonicalScalar::Int(12).into()));
                        assert_eq!(
                            property(2),
                            (!created).then(|| CanonicalScalar::Int(13).into())
                        );
                    }
                    assert_eq!(txn.outstanding_obligations(), 0);
                }
            }
        }
    });
}

#[test]
fn computed_endpoint_action_fields_keep_one_frozen_input_cut() {
    lab(0xc4a1_3714, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 10), NOW).unwrap();
        for authorized in [false, true] {
            let (entry, written) = if authorized { (1, 2) } else { (10, 11) };
            let program = chain(&format!(
                "MATCH (a:Visible {{p:{entry}}}),(b:Visible {{p:2}}) \
                 WITH a,b,[a,a] AS targets UNWIND targets AS target \
                 MERGE (a)-[r:R]->(b) \
                 ON CREATE SET target.p=target.p+1,target.q=target.p \
                 ON MATCH SET target.p=target.p+1,target.q=target.p"
            ));
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(S);
            for id in 1..=2 {
                seed.create_vertex(
                    VId(id as u128),
                    vec![L],
                    vec![(P, CanonicalScalar::Int(id))],
                );
            }
            db.write(&commit, seed).await.unwrap();
            let stats = if authorized {
                db.execute_graph_write_chain_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &program,
                    policy(10).with_mutation_limit(10),
                    || NOW,
                )
                .await
                .unwrap()
                .0
            } else {
                let mut transaction = db.begin(&txn).unwrap();
                // The input cut includes the caller's uncommitted prefix,
                // not just the database basis or this statement's effects.
                let mut prior = WriteBatch::new(S);
                prior.set_vertex_property(VId(1), P, Some(CanonicalScalar::Int(entry)));
                transaction.write(&mut db, prior).unwrap();
                let (stats, _, _) = transaction
                    .execute_graph_write_chain_engine_governed(
                        &mut db,
                        &query,
                        &program,
                        policy(10).with_mutation_limit(10),
                    )
                    .unwrap();
                transaction.finish(&mut db, &commit).await.unwrap();
                stats
            };
            assert_eq!(stats.created_edges, 1);
            assert_eq!(db.edges().unwrap().len(), 1);
            // Both input occurrences read the entry value. Reading the growing
            // overlay would add twice; reading within an assignment clause
            // would incorrectly make q follow that clause's new p.
            assert_eq!(
                db.vertex(VId(1)).unwrap().unwrap().props,
                [
                    (P, CanonicalScalar::Int(written).into()),
                    (Q, CanonicalScalar::Int(entry).into()),
                ]
            );
            assert_eq!(
                db.vertex(VId(2)).unwrap().unwrap().props,
                [(P, CanonicalScalar::Int(2).into())]
            );
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn open_relationship_action_targets_keep_null_noops_and_late_type_rollback() {
    lab(0xc4a1_3712, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 10), NOW).unwrap();
        for authorized in [false, true] {
            for last in ["null", "1", "{p:1}"] {
                let program = chain(&format!(
                    "MATCH (a:Visible {{p:1}}),(b:Visible {{p:2}}) \
                     WITH a,b,[a,{last}] AS targets UNWIND targets AS target \
                     MERGE (a)-[r:R]->(b) ON CREATE SET target.q=7 ON MATCH SET target.q=8"
                ));
                let mut db = Database::open_memory(&commit, keys()).await.unwrap();
                let mut seed = WriteBatch::new(S);
                for id in 1..=2 {
                    seed.create_vertex(
                        VId(id as u128),
                        vec![L],
                        vec![(P, CanonicalScalar::Int(id))],
                    );
                }
                db.write(&commit, seed).await.unwrap();
                let before = (
                    db.frontier().unwrap(),
                    db.vertices().unwrap(),
                    db.edges().unwrap(),
                );
                let result = if authorized {
                    db.execute_graph_write_chain_authorized(
                        &txn,
                        &query,
                        &commit,
                        &issuer,
                        &token,
                        "main",
                        &program,
                        policy(10).with_mutation_limit(10),
                        || NOW,
                    )
                    .await
                    .map(|_| ())
                    .map_err(|error| format!("{error:?}"))
                } else {
                    let mut transaction = db.begin(&txn).unwrap();
                    let result = transaction
                        .execute_graph_write_chain_engine_governed(
                            &mut db,
                            &query,
                            &program,
                            policy(10).with_mutation_limit(10),
                        )
                        .map(|_| ())
                        .map_err(|error| format!("{error:?}"));
                    // Even a refused statement leaves a usable transaction.
                    // Finishing it proves the statement guard, rather than an
                    // outer transaction abort, removed the earlier row's effects.
                    transaction.finish(&mut db, &commit).await.unwrap();
                    result
                };
                if last == "null" {
                    result.unwrap();
                    assert_eq!(db.edges().unwrap().len(), 1);
                    assert_eq!(db.frontier().unwrap().0, before.0.0 + 1);
                    assert!(
                        db.vertex(VId(1))
                            .unwrap()
                            .unwrap()
                            .props
                            .contains(&(Q, CanonicalScalar::Int(7).into()))
                    );
                    assert!(
                        db.vertex(VId(2))
                            .unwrap()
                            .unwrap()
                            .props
                            .iter()
                            .all(|(key, _)| *key != Q)
                    );
                } else {
                    let error = result.unwrap_err();
                    assert!(error.contains("InputSchema"), "{error}");
                    assert_eq!(
                        (
                            db.frontier().unwrap(),
                            db.vertices().unwrap(),
                            db.edges().unwrap()
                        ),
                        before
                    );
                }
                assert_eq!(txn.outstanding_obligations(), 0);
            }
        }
    });
}

#[test]
fn computed_endpoint_actions_keep_selected_branch_authority_and_rollback() {
    lab(0xc4a1_3713, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 10), NOW).unwrap();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(S);
        for id in 1..=2 {
            seed.create_vertex(
                VId(id as u128),
                vec![L],
                vec![(P, CanonicalScalar::Int(id))],
            );
        }
        db.write(&commit, seed).await.unwrap();
        let before = (
            db.frontier().unwrap(),
            db.vertices().unwrap(),
            db.edges().unwrap(),
        );
        for actions in [
            "ON CREATE SET a.secret=9",
            "ON CREATE SET a.q=1 ON MATCH SET b.secret=9",
        ] {
            let program = chain(&format!(
                "MATCH (n:Visible) WITH n ORDER BY n.p WITH collect(n) AS ns \
                 WITH head(ns) AS a,last(ns) AS b \
                 WITH a,b,[1,2] AS occurrences UNWIND occurrences AS occurrence \
                 MERGE (a)-[r:R]->(b) {actions}"
            ));
            let error = db
                .execute_graph_write_chain_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &program,
                    policy(10).with_mutation_limit(10),
                    || NOW,
                )
                .await
                .unwrap_err();
            assert_eq!(authorization(&error), Some(Error::ScopeDenied), "{error:?}");
            assert_eq!(
                (
                    db.frontier().unwrap(),
                    db.vertices().unwrap(),
                    db.edges().unwrap()
                ),
                before
            );
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn computed_endpoint_fields_share_native_and_signed_budgets_without_hidden_work() {
    async fn attempt(
        contexts: &PurposeContexts,
        issuer: &Authority,
        hidden: bool,
        payload: usize,
        budget: GraphInsertPolicy,
        signed_work: u64,
    ) -> Option<GraphInsertStats> {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(S);
        for id in 1..=2 {
            let mut properties = vec![
                (P, CanonicalScalar::Int(id)),
                (Q, CanonicalScalar::bytes(vec![0x37; payload]).unwrap()),
            ];
            if hidden {
                // This shares one indivisible vertex with the 8 KiB visible
                // payload. The original oversized pair is checked below.
                properties.push((SECRET, CanonicalScalar::bytes(vec![0x99; 4_096]).unwrap()));
            }
            seed.create_vertex(VId(id as u128), vec![L], properties);
        }
        if hidden {
            for id in 3..=8 {
                seed.create_vertex(
                    VId(id as u128),
                    vec![HIDDEN],
                    vec![(P, CanonicalScalar::Int(id))],
                );
                seed.add_edge(EId(id as u128), VId(1), VId(id as u128), vec![]);
            }
        }
        db.write(&commit, seed).await.unwrap();
        let before = (
            db.frontier().unwrap(),
            db.vertices().unwrap(),
            db.edges().unwrap(),
        );
        let token = issuer
            .issue_at(&grant(Rights::ReadWrite, 10), NOW)
            .unwrap()
            .attenuate(Restriction::MaxWork(signed_work))
            .unwrap();
        let program = chain(
            "MATCH (a:Visible {p:1}),(b:Visible {p:2}) \
             WITH a,b,[a,a] AS targets UNWIND targets AS target \
             MERGE (a)-[r:R]->(b) \
             ON CREATE SET target.q=coalesce(target.secret,target.q) \
             ON MATCH SET target.q=coalesce(target.secret,target.q)",
        );
        let result = db
            .execute_graph_write_chain_authorized(
                &txn,
                &query,
                &commit,
                issuer,
                &token,
                "main",
                &program,
                budget,
                || NOW,
            )
            .await;
        assert_eq!(txn.outstanding_obligations(), 0);
        match result {
            Ok((stats, rows, _)) => {
                assert!(rows.value.is_empty());
                assert_eq!((stats.created_vertices, stats.created_edges), (0, 1));
                assert_eq!(db.frontier().unwrap().0, before.0.0 + 1);
                assert_eq!(db.vertices().unwrap(), before.1);
                assert_eq!(db.edges().unwrap().len(), before.2.len() + 1);
                Some(stats)
            }
            Err(error) => {
                eprintln!(
                    "computed endpoint refusal (hidden={hidden}, payload={payload}): {error:?}"
                );
                assert_eq!(
                    (
                        db.frontier().unwrap(),
                        db.vertices().unwrap(),
                        db.edges().unwrap()
                    ),
                    before,
                    "a later field-read refusal must discard the first occurrence's relationship",
                );
                None
            }
        }
    }

    lab(0xc4a1_3715, |contexts| async move {
        // Preserve the original over-limit fixture as an exact storage
        // refusal, rather than relaxing the 16 KiB whole-object limit.
        let commit = contexts.commit();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let before = db.frontier().unwrap();
        let mut oversized = WriteBatch::new(S);
        for id in 1..=2 {
            oversized.create_vertex(
                VId(id),
                vec![L],
                vec![
                    (P, CanonicalScalar::Int(id as i64)),
                    (Q, CanonicalScalar::bytes(vec![0x37; 8_192]).unwrap()),
                    (SECRET, CanonicalScalar::bytes(vec![0x99; 16_384]).unwrap()),
                ],
            );
        }
        for id in 3..=8 {
            oversized.create_vertex(
                VId(id),
                vec![HIDDEN],
                vec![(P, CanonicalScalar::Int(id as i64))],
            );
            oversized.add_edge(EId(id), VId(1), VId(id), vec![]);
        }
        assert_oversized_vertex_refusal(db.write(&commit, oversized).await.unwrap_err());
        assert_eq!(db.frontier().unwrap(), before);
        assert!(db.vertices().unwrap().is_empty());
        assert!(db.edges().unwrap().is_empty());
        drop(db);
        let issuer = authority();
        let budget = policy(10).with_mutation_limit(10);
        let small = attempt(&contexts, &issuer, false, 8, budget, 1_000_000)
            .await
            .unwrap();
        let measured = attempt(&contexts, &issuer, false, 8_192, budget, 1_000_000)
            .await
            .unwrap();
        assert!(measured.evaluator.work_units > small.evaluator.work_units);
        assert!(measured.evaluator.scratch_entries > small.evaluator.scratch_entries);
        assert_eq!(
            attempt(&contexts, &issuer, true, 8_192, budget, 1_000_000)
                .await
                .unwrap(),
            measured,
            "hidden payload and physical probes cannot change native logical usage",
        );
        let mut exact = budget;
        exact.query.evaluator.max_work_units = measured.evaluator.work_units;
        exact.query.evaluator.max_scratch_entries = measured.evaluator.scratch_entries;
        for hidden in [false, true] {
            assert_eq!(
                attempt(&contexts, &issuer, hidden, 8_192, exact, 1_000_000).await,
                Some(measured)
            );
            for scratch in [false, true] {
                let mut short = exact;
                if scratch {
                    short.query.evaluator.max_scratch_entries -= 1;
                } else {
                    short.query.evaluator.max_work_units -= 1;
                }
                assert!(
                    attempt(&contexts, &issuer, hidden, 8_192, short, 1_000_000)
                        .await
                        .is_none()
                );
            }
        }
        // The scoped point reader and effects share the original signed work
        // permit. Find its exact boundary without fixing an internal event count.
        let (mut low, mut high) = (0, 1_000_000);
        while low < high {
            let middle = low + (high - low) / 2;
            if attempt(&contexts, &issuer, false, 8_192, exact, middle)
                .await
                .is_some()
            {
                high = middle;
            } else {
                low = middle + 1;
            }
        }
        assert!(low > 0);
        for hidden in [false, true] {
            assert_eq!(
                attempt(&contexts, &issuer, hidden, 8_192, exact, low).await,
                Some(measured)
            );
            assert!(
                attempt(&contexts, &issuer, hidden, 8_192, exact, low - 1)
                    .await
                    .is_none()
            );
        }
    });
}

#[test]
fn whole_pair_reduction_preserves_parallel_orientation_and_private_bag_rows() {
    lab(0xc4a1_3101, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 5), NOW).unwrap();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(R);
        for id in 1..=4 {
            seed.create_vertex(
                VId(id as u128),
                vec![L],
                vec![(P, CanonicalScalar::Int(id))],
            );
        }
        // Pair order differs from edge order, and one input pair occurs twice.
        for (edge, destination) in [(11, 4), (12, 2), (13, 3), (14, 2)] {
            seed.add_edge(EId(edge), VId(1), VId(destination), vec![]);
        }
        db.write(&commit, seed).await.unwrap();
        let forward = EId((1_u128 << 100) + 21);
        let reverse = EId((1_u128 << 100) + 22);
        let mut existing = WriteBatch::new(S);
        existing.add_edge(forward, VId(1), VId(3), vec![(P, CanonicalScalar::Int(7))]);
        existing.add_edge(reverse, VId(3), VId(1), vec![(P, CanonicalScalar::Int(7))]);
        db.write(&commit, existing).await.unwrap();
        let before = db.frontier().unwrap();
        let program = chain(
            "MATCH (a:Visible)-[:R]->(b:Visible) CREATE (marker:Visible {p:b.p}) \
             MERGE (a)-[s:S {p:7}]-(b) \
             RETURN b.p AS destination, s AS edge, startNode(s) AS source, endNode(s) AS target \
             ORDER BY destination, edge",
        );
        let mut bounded = policy(5);
        bounded.max_edges = 2;
        let (stats, result, completion) = db
            .execute_graph_write_chain_authorized(
                &txn,
                &query,
                &commit,
                &issuer,
                &token,
                "main",
                &program,
                bounded,
                || NOW,
            )
            .await
            .unwrap();
        assert_eq!((stats.created_vertices, stats.created_edges), (4, 2));
        assert_eq!(result.rows.result_rows, 5);
        let rows: Vec<_> = result.value.iter().map(GraphValueRow::values).collect();
        assert_eq!(
            rows.iter().map(|row| row[0].clone()).collect::<Vec<_>>(),
            vec![int(2), int(2), int(3), int(3), int(4)]
        );
        assert_eq!(rows[0][1], rows[1][1], "duplicate pairs share one creation");
        assert_eq!(
            rows[2],
            &[
                int(3),
                GraphValue::Edge(forward),
                GraphValue::Vertex(VId(1)),
                GraphValue::Vertex(VId(3))
            ]
        );
        assert_eq!(
            rows[3],
            &[
                int(3),
                GraphValue::Edge(reverse),
                GraphValue::Vertex(VId(3)),
                GraphValue::Vertex(VId(1))
            ]
        );
        assert_eq!(
            db.edges()
                .unwrap()
                .iter()
                .filter(|edge| edge.entry.relation == S)
                .count(),
            4
        );
        let frontier = db.frontier().unwrap();
        assert_eq!(frontier.0, before.0 + 1);
        assert_eq!(
            completion,
            EmbeddedTxnCompletion::WriteCommitted {
                commit_seq: frontier
            }
        );

        // Now MERGE is a private intermediate owner: each parallel match and
        // repeated source occurrence must reach the following CREATE.
        let program = chain(
            "MATCH (a:Visible)-[:R]->(b:Visible) MERGE (a)-[s:S {p:7}]-(b) \
             CREATE (copy:Visible {p:b.p}) RETURN copy.p AS destination ORDER BY destination",
        );
        bounded.max_edges = 0;
        let (stats, result, completion) = db
            .execute_graph_write_chain_authorized(
                &txn,
                &query,
                &commit,
                &issuer,
                &token,
                "main",
                &program,
                bounded,
                || NOW,
            )
            .await
            .unwrap();
        assert_eq!((stats.created_vertices, stats.created_edges), (5, 0));
        assert_eq!(
            result
                .value
                .iter()
                .map(|row| row.values()[0].clone())
                .collect::<Vec<_>>(),
            vec![int(2), int(2), int(3), int(3), int(4)]
        );
        assert_eq!(db.frontier().unwrap().0, frontier.0 + 1);
        assert_eq!(
            completion,
            EmbeddedTxnCompletion::WriteCommitted {
                commit_seq: db.frontier().unwrap(),
            }
        );
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[allow(clippy::too_many_arguments)]
async fn hidden_attempt(
    commit: &CommitCx,
    txn: &TxnCx,
    query: &QueryCx,
    issuer: &Authority,
    hidden: bool,
    returned: bool,
    native_work: u64,
    signed_work: u64,
) -> Option<(GraphInsertStats, Vec<GraphValueRow>)> {
    let mut db = Database::open_memory(commit, keys()).await.unwrap();
    let mut seed = WriteBatch::new(R);
    for id in 1..=2 {
        let mut properties = vec![(P, CanonicalScalar::Int(id))];
        if hidden {
            properties.push((SECRET, CanonicalScalar::Int(99)));
        }
        seed.create_vertex(VId(id as u128), vec![L], properties);
    }
    seed.add_edge(EId(11), VId(1), VId(2), vec![]);
    if hidden {
        seed.create_vertex(VId(3), vec![HIDDEN], vec![(P, CanonicalScalar::Int(3))]);
        seed.create_vertex(VId(4), vec![HIDDEN], vec![(P, CanonicalScalar::Int(4))]);
        seed.add_edge(EId(12), VId(1), VId(3), vec![]);
        seed.add_edge(EId(13), VId(4), VId(2), vec![]);
    }
    db.write(commit, seed).await.unwrap();
    let mut existing = WriteBatch::new(S);
    let mut properties = vec![(P, CanonicalScalar::Int(7))];
    if hidden {
        properties.push((SECRET, CanonicalScalar::Int(88)));
        existing.add_edge(EId(22), VId(3), VId(2), vec![(P, CanonicalScalar::Int(7))]);
    }
    existing.add_edge(EId(21), VId(1), VId(2), properties);
    db.write(commit, existing).await.unwrap();
    let before = (
        db.frontier().unwrap(),
        db.vertices().unwrap(),
        db.edges().unwrap(),
    );
    let rows = u64::from(returned);
    let token = issuer
        .issue_at(&grant(Rights::ReadWrite, rows), NOW)
        .unwrap()
        .attenuate(Restriction::MaxWork(signed_work))
        .unwrap();
    let program = chain(if returned {
        "MATCH (a:Visible)-[:R]->(b:Visible) CREATE (marker:Visible {p:a.p}) \
         MERGE (a)-[s:S {p:7}]->(b) RETURN s.p AS relationship, a.p AS source, b.p AS target"
    } else {
        "MATCH (a:Visible)-[:R]->(b:Visible) CREATE (marker:Visible {p:a.p}) \
         MERGE (a)-[s:S {p:7}]->(b)"
    });
    let mut bounded = policy(rows);
    bounded.query.evaluator.max_work_units = native_work;
    bounded.max_edges = 0;
    let result = db
        .execute_graph_write_chain_authorized(
            txn,
            query,
            commit,
            issuer,
            &token,
            "main",
            &program,
            bounded,
            || NOW,
        )
        .await;
    assert_eq!(txn.outstanding_obligations(), 0);
    match result {
        Ok((stats, result, completion)) => {
            assert_eq!((stats.created_vertices, stats.created_edges), (1, 0));
            assert_eq!(result.rows.result_rows, rows);
            assert_eq!(db.frontier().unwrap().0, before.0.0 + 1);
            assert_eq!(
                completion,
                EmbeddedTxnCompletion::WriteCommitted {
                    commit_seq: db.frontier().unwrap(),
                }
            );
            if returned {
                assert_eq!(result.value.len(), 1);
                assert_eq!(result.value[0].values(), &[int(7), int(1), int(2)]);
            } else {
                assert!(result.value.is_empty());
            }
            Some((stats, result.value))
        }
        Err(_) => {
            assert_eq!(
                (
                    db.frontier().unwrap(),
                    db.vertices().unwrap(),
                    db.edges().unwrap()
                ),
                before
            );
            None
        }
    }
}

#[test]
fn hidden_records_and_fields_do_not_change_merge_chain_work_or_admission() {
    lab(0xc4a1_3102, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        for returned in [false, true] {
            let visible = hidden_attempt(
                &commit, &txn, &query, &issuer, false, returned, 1_000_000, 1_000_000,
            )
            .await
            .unwrap();
            let masked = hidden_attempt(
                &commit, &txn, &query, &issuer, true, returned, 1_000_000, 1_000_000,
            )
            .await
            .unwrap();
            assert_eq!(
                visible, masked,
                "hidden physical data changed logical execution"
            );
            let native = visible.0.evaluator.work_units;
            assert!(native > 0);
            for hidden in [false, true] {
                assert!(
                    hidden_attempt(
                        &commit, &txn, &query, &issuer, hidden, returned, native, 1_000_000
                    )
                    .await
                    .is_some()
                );
                assert!(
                    hidden_attempt(
                        &commit,
                        &txn,
                        &query,
                        &issuer,
                        hidden,
                        returned,
                        native - 1,
                        1_000_000
                    )
                    .await
                    .is_none()
                );
            }
            // Find the real signed-work boundary rather than prescribing an
            // implementation-specific number. All failures also prove rollback.
            let (mut low, mut high) = (0, 1_000_000);
            while low < high {
                let middle = low + (high - low) / 2;
                if hidden_attempt(
                    &commit, &txn, &query, &issuer, false, returned, 1_000_000, middle,
                )
                .await
                .is_some()
                {
                    high = middle;
                } else {
                    low = middle + 1;
                }
            }
            assert!(low > 0);
            for hidden in [false, true] {
                assert!(
                    hidden_attempt(
                        &commit, &txn, &query, &issuer, hidden, returned, 1_000_000, low
                    )
                    .await
                    .is_some()
                );
                assert!(
                    hidden_attempt(
                        &commit,
                        &txn,
                        &query,
                        &issuer,
                        hidden,
                        returned,
                        1_000_000,
                        low - 1
                    )
                    .await
                    .is_none()
                );
            }
        }
    });
}

#[test]
fn merge_tail_limits_keep_effects_and_late_failures_restore_the_creation_prefix() {
    lab(0xc4a1_3103, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        for rows in [0, 1] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let token = issuer
                .issue_at(&grant(Rights::ReadWrite, rows), NOW)
                .unwrap();
            let program = chain(&format!(
                "UNWIND [1,2] AS x CREATE (a:Visible {{p:x}}), (b:Visible {{p:x+10}}) \
                 MERGE (a)-[e:R {{p:7}}]->(b) RETURN count(e) AS occurrences LIMIT {rows}"
            ));
            let (stats, result, _) = db
                .execute_graph_write_chain_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &program,
                    policy(rows),
                    || NOW,
                )
                .await
                .unwrap();
            assert_eq!((stats.created_vertices, stats.created_edges), (4, 2));
            assert_eq!(result.value.len() as u64, rows);
            assert_eq!(result.rows.result_rows, rows);
            if rows == 1 {
                assert_eq!(result.value[0].values(), &[int(2)]);
            }
            assert_eq!(
                (db.vertices().unwrap().len(), db.edges().unwrap().len()),
                (4, 2)
            );
        }
        for (tail, edges) in [
            ("RETURN count(e) AS occurrences", 0),
            ("RETURN 1 / (e.p - 7) AS invalid LIMIT 0", 100),
        ] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let before = db.frontier().unwrap();
            let rows = u64::from(!tail.ends_with("LIMIT 0"));
            let token = issuer
                .issue_at(&grant(Rights::ReadWrite, rows), NOW)
                .unwrap();
            let program = chain(&format!(
                "CREATE (a:Visible {{p:1}}), (b:Visible {{p:2}}) \
                 MERGE (a)-[e:R {{p:7}}]->(b) {tail}"
            ));
            let mut bounded = policy(rows);
            bounded.max_edges = edges;
            assert!(
                db.execute_graph_write_chain_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &program,
                    bounded,
                    || NOW,
                )
                .await
                .is_err()
            );
            assert_eq!(db.frontier().unwrap(), before);
            assert!(db.vertices().unwrap().is_empty());
            assert!(db.edges().unwrap().is_empty());
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn explicit_hidden_bindings_and_write_only_merge_refuse_the_entire_chain() {
    lab(0xc4a1_3104, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        for (tail, rights, expected) in [
            (
                "MERGE (a)-[e:R]->(b) RETURN e.secret",
                Rights::ReadWrite,
                Error::ScopeDenied,
            ),
            (
                "MERGE (a)-[e:R]->(b) RETURN a.secret",
                Rights::ReadWrite,
                Error::ScopeDenied,
            ),
            (
                "MERGE (a)-[:R {secret:7}]->(b)",
                Rights::ReadWrite,
                Error::ScopeDenied,
            ),
            // A hidden key whose value the row computes (fgdb-at06q).
            (
                "WITH a, b, 7 AS s MERGE (a)-[:R {secret: s}]->(b)",
                Rights::ReadWrite,
                Error::ScopeDenied,
            ),
            (
                "WITH a, b, 7 AS s MERGE (a)-[:R {p: s, secret: s + 1}]->(b)",
                Rights::ReadWrite,
                Error::ScopeDenied,
            ),
            (
                "MERGE (a)-[e:R]->(b) CREATE (c:Visible {p:e.secret})",
                Rights::ReadWrite,
                Error::ScopeDenied,
            ),
            (
                "MERGE (a)-[:R]->(b)",
                Rights::Write,
                Error::PermissionDenied,
            ),
        ] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let before = db.frontier().unwrap();
            let token = issuer.issue_at(&grant(rights, 10), NOW).unwrap();
            let program = chain(&format!("CREATE (a:Visible), (b:Visible) {tail}"));
            let error = db
                .execute_graph_write_chain_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &program,
                    policy(10),
                    || NOW,
                )
                .await
                .unwrap_err();
            assert_eq!(authorization(&error), Some(expected), "{tail}: {error:?}");
            assert_eq!(db.frontier().unwrap(), before);
            assert!(db.vertices().unwrap().is_empty());
            assert!(db.edges().unwrap().is_empty());
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn frozen_parameter_merges_preserve_exact_keys_and_reopen_one_idempotent_import() {
    lab(0xc4a1_3105, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 0), NOW).unwrap();
        let vfs = MemVfs::new().unwrap();
        let path = vfs.database_dir();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
            .await
            .unwrap();
        let before = db.frontier().unwrap();
        let large = 1_i64 << 53;
        let float = |value| GraphValue::Scalar(CanonicalScalar::Float(CanonicalF64::new(value)));
        let pairs = vec![
            (int(1), int(2)),
            (int(2), int(3)),
            (int(1), int(2)),
            (int(3), int(3)),
            (float(1.0), int(2)),
            (int(large + 1), int(0)),
            (float(large as f64), int(0)),
        ];
        let parameters = GqlParameters::new()
            .with_list(
                "rows",
                pairs
                    .into_iter()
                    .map(|(source, target)| {
                        GraphValue::map(vec![("s".into(), source), ("d".into(), target)]).unwrap()
                    })
                    .collect(),
            )
            .unwrap();
        let original = parameters.canonical_bytes();
        let statement = "UNWIND $rows AS row MERGE (a:Visible {p:row.s}) \
             MERGE (b:Visible {p:row.d}) MERGE (a)-[:R]->(b)";
        let program = chain_with(statement, &parameters);
        let (stats, result, completion) = db
            .execute_graph_write_chain_authorized(
                &txn,
                &query,
                &commit,
                &issuer,
                &token,
                "main",
                &program,
                policy(0),
                || NOW,
            )
            .await
            .unwrap();
        assert_eq!((stats.created_vertices, stats.created_edges), (6, 5));
        assert!(result.value.is_empty());
        assert_eq!(result.rows.result_rows, 0);
        let frontier = db.frontier().unwrap();
        assert_eq!(frontier.0, before.0 + 1);
        assert_eq!(
            completion,
            EmbeddedTxnCompletion::WriteCommitted {
                commit_seq: frontier
            }
        );
        let vertices = db.vertices().unwrap();
        let edges = db.edges().unwrap();
        let property = |vertex| {
            vertices.iter().find(|row| row.vid == vertex).unwrap().props[0]
                .1
                .clone()
        };
        let integer = |value| CanonicalPropertyValue::Scalar(CanonicalScalar::Int(value));
        let mut actual: Vec<_> = edges
            .iter()
            .map(|edge| (property(edge.entry.src), property(edge.entry.dst)))
            .collect();
        let mut expected = vec![
            (integer(1), integer(2)),
            (integer(2), integer(3)),
            (integer(3), integer(3)),
            (integer(large + 1), integer(0)),
            (
                CanonicalScalar::Float(CanonicalF64::new(large as f64)).into(),
                integer(0),
            ),
        ];
        actual.sort();
        expected.sort();
        assert_eq!(
            actual, expected,
            "rounded numeric buckets must not become equality"
        );
        let mut no_creation = policy(0);
        no_creation.max_vertices = 0;
        no_creation.max_edges = 0;
        let (stats, result, _) = db
            .execute_graph_write_chain_authorized(
                &txn,
                &query,
                &commit,
                &issuer,
                &token,
                "main",
                &program,
                no_creation,
                || NOW,
            )
            .await
            .unwrap();
        assert_eq!((stats.created_vertices, stats.created_edges), (0, 0));
        assert!(result.value.is_empty());
        let empty = chain_with(
            statement,
            &GqlParameters::new().with_list("rows", Vec::new()).unwrap(),
        );
        let (stats, result, _) = db
            .execute_graph_write_chain_authorized(
                &txn,
                &query,
                &commit,
                &issuer,
                &token,
                "main",
                &empty,
                no_creation,
                || NOW,
            )
            .await
            .unwrap();
        assert_eq!((stats.created_vertices, stats.created_edges), (0, 0));
        assert!(result.value.is_empty());
        assert_eq!(parameters.canonical_bytes(), original);
        assert_eq!(db.frontier().unwrap(), frontier);
        assert_eq!(db.vertices().unwrap(), vertices);
        assert_eq!(db.edges().unwrap(), edges);
        assert_eq!(txn.outstanding_obligations(), 0);
        drop(db);
        let db = Database::open_with_vfs(&commit, vfs, &path, keys())
            .await
            .unwrap();
        assert_eq!(db.frontier().unwrap(), frontier);
        assert_eq!(db.vertices().unwrap(), vertices);
        assert_eq!(db.edges().unwrap(), edges);
    });
}

#[test]
fn vertex_merge_bags_keep_all_visible_matches_before_final_paging() {
    lab(0xc4a1_3106, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        for (tail, public_rows) in [
            ("RETURN a ORDER BY a", 4),
            ("RETURN count(*) AS copies", 1),
            ("RETURN count(*) AS copies LIMIT 0", 0),
        ] {
            let token = issuer
                .issue_at(&grant(Rights::ReadWrite, public_rows), NOW)
                .unwrap();
            let program = chain(&format!(
                "UNWIND [7,7] AS x MERGE (a:Visible {{p:x}}) \
                 MERGE (b:Visible {{p:9}}) {tail}"
            ));
            let mut visible = None;
            for hidden in [false, true] {
                let mut db = Database::open_memory(&commit, keys()).await.unwrap();
                let mut seed = WriteBatch::new(R);
                for id in [1, 3] {
                    let mut properties = vec![(P, CanonicalScalar::Int(7))];
                    if hidden {
                        properties.push((SECRET, CanonicalScalar::Int(99)));
                    }
                    seed.create_vertex(VId(id), vec![L], properties);
                }
                if hidden {
                    seed.create_vertex(VId(2), vec![HIDDEN], vec![(P, CanonicalScalar::Int(7))]);
                }
                db.write(&commit, seed).await.unwrap();
                let before = db.frontier().unwrap();
                let (stats, result, _) = db
                    .execute_graph_write_chain_authorized(
                        &txn,
                        &query,
                        &commit,
                        &issuer,
                        &token,
                        "main",
                        &program,
                        policy(public_rows),
                        || NOW,
                    )
                    .await
                    .unwrap();
                assert_eq!((stats.created_vertices, stats.created_edges), (1, 0));
                assert_eq!(result.rows.result_rows, public_rows);
                assert_eq!(db.frontier().unwrap().0, before.0 + 1);
                if public_rows == 4 {
                    assert_eq!(
                        result
                            .value
                            .iter()
                            .map(GraphValueRow::values)
                            .collect::<Vec<_>>(),
                        vec![
                            &[GraphValue::Vertex(VId(1))][..],
                            &[GraphValue::Vertex(VId(1))][..],
                            &[GraphValue::Vertex(VId(3))][..],
                            &[GraphValue::Vertex(VId(3))][..],
                        ],
                    );
                } else if public_rows == 1 {
                    assert_eq!(result.value[0].values(), &[int(4)]);
                } else {
                    assert!(result.value.is_empty());
                }
                let observed = (stats, result.value);
                if let Some(expected) = &visible {
                    assert_eq!(
                        &observed, expected,
                        "hidden matches and fields cannot affect work"
                    );
                } else {
                    visible = Some(observed);
                }
                assert_eq!(txn.outstanding_obligations(), 0);
            }
        }
    });
}

#[test]
fn frozen_import_work_does_not_rescan_the_growing_creation_prefix() {
    lab(0xc4a1_3107, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 0), NOW).unwrap();
        for count in [64_i64, 128] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let input = GqlParameters::new()
                .with_list(
                    "rows",
                    (0..count * 2)
                        .map(|at| {
                            GraphValue::map(vec![
                                ("s".into(), int(at % count)),
                                ("d".into(), int((at + 1) % count)),
                            ])
                            .unwrap()
                        })
                        .collect(),
                )
                .unwrap();
            let program = chain_with(
                "UNWIND $rows AS row MERGE (a:Visible {p:row.s}) \
                 MERGE (b:Visible {p:row.d}) MERGE (a)-[:R]->(b)",
                &input,
            );
            // A sequential growing-overlay scan exceeds this linear record
            // allowance. The entry snapshot plus held creations stays within it.
            let bounded = GraphInsertPolicy::new(
                GqlQueryPolicy::new(16 * count as u64, 0, 1_000_000, 100_000),
                count as u64,
                count as u64,
            );
            let (stats, result, _) = db
                .execute_graph_write_chain_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &program,
                    bounded,
                    || NOW,
                )
                .await
                .unwrap();
            assert_eq!(
                (stats.created_vertices, stats.created_edges),
                (count as u64, count as u64)
            );
            assert!(stats.selection.snapshot_records <= 16 * count as u64);
            assert!(result.value.is_empty());
            assert_eq!(db.vertices().unwrap().len(), count as usize);
            assert_eq!(db.edges().unwrap().len(), count as usize);
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn frozen_on_create_changes_are_seen_by_later_merges_and_final_creation() {
    lab(0xc4a1_3108, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 0), NOW).unwrap();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let program = chain(
            "UNWIND [1,2] AS x MERGE (a:Visible {p:x}) ON CREATE SET a.q=7,a.p=x+1 \
             MERGE (b:Visible {p:x}) CREATE (a)-[:R]->(b)",
        );
        let (stats, result, _) = db
            .execute_graph_write_chain_authorized(
                &txn,
                &query,
                &commit,
                &issuer,
                &token,
                "main",
                &program,
                policy(0).with_mutation_limit(2),
                || NOW,
            )
            .await
            .unwrap();
        assert_eq!((stats.created_vertices, stats.created_edges), (2, 2));
        assert!(result.value.is_empty());
        let vertices = db.vertices().unwrap();
        let first = vertices
            .iter()
            .find(|vertex| {
                vertex.props
                    == vec![
                        (P, CanonicalScalar::Int(2).into()),
                        (Q, CanonicalScalar::Int(7).into()),
                    ]
            })
            .unwrap();
        let second = vertices
            .iter()
            .find(|vertex| vertex.props == vec![(P, CanonicalScalar::Int(1).into())])
            .unwrap();
        let mut pairs: Vec<_> = db
            .edges()
            .unwrap()
            .iter()
            .map(|edge| (edge.entry.src, edge.entry.dst))
            .collect();
        pairs.sort();
        let mut expected = vec![(first.vid, first.vid), (first.vid, second.vid)];
        expected.sort();
        assert_eq!(pairs, expected);
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[test]
fn duplicate_merge_actions_run_per_occurrence_with_clause_entry_rhs_values() {
    lab(0xc4a1_3109, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 3), NOW).unwrap();
        let program = chain(
            "UNWIND [1,1,1] AS x MERGE (a:Visible {p:x}) \
             ON CREATE SET a.q=0 ON MATCH SET a.q=a.q+1 SET a.q=a.q+10 \
             MERGE (b:Visible {p:2}) RETURN a.q AS q",
        );
        for limit in [6, 5] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let before = db.frontier().unwrap();
            let result = db
                .execute_graph_write_chain_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &program,
                    policy(3).with_mutation_limit(limit),
                    || NOW,
                )
                .await;
            if limit == 6 {
                let (stats, result, _) = result.unwrap();
                assert_eq!(stats.created_vertices, 2);
                assert_eq!(result.value.len(), 3);
                for row in result.value {
                    assert_eq!(row.values(), &[int(32)]);
                }
                assert_eq!(db.frontier().unwrap().0, before.0 + 1);
            } else {
                assert!(
                    result.is_err(),
                    "all six original actions share the statement cap"
                );
                assert_eq!(db.frontier().unwrap(), before);
                assert!(db.vertices().unwrap().is_empty());
            }
            assert_eq!(txn.outstanding_obligations(), 0);
        }
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(R);
        seed.create_vertex(
            VId(1),
            vec![L],
            vec![(P, CanonicalScalar::Int(1)), (Q, CanonicalScalar::Int(7))],
        );
        db.write(&commit, seed).await.unwrap();
        let program = chain(
            "CREATE (marker:Visible {p:99}) MERGE (a:Visible {p:1}) \
             ON MATCH SET a.p=a.q,a.q=a.p RETURN a.p AS p,a.q AS q",
        );
        let (_, result, _) = db
            .execute_graph_write_chain_authorized(
                &txn,
                &query,
                &commit,
                &issuer,
                &token,
                "main",
                &program,
                policy(1).with_mutation_limit(2),
                || NOW,
            )
            .await
            .unwrap();
        assert_eq!(
            result.value[0].values(),
            &[int(7), int(1)],
            "SET RHS reads precede the clause's writes"
        );
        assert_eq!(
            db.vertex(VId(1)).unwrap().unwrap().props,
            vec![
                (P, CanonicalScalar::Int(7).into()),
                (Q, CanonicalScalar::Int(1).into())
            ]
        );
        assert_eq!(txn.outstanding_obligations(), 0);
    });
}

#[test]
fn vertex_merge_scope_checks_cover_noop_actions_keys_and_carried_fields() {
    lab(0xc4a1_3110, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 10), NOW).unwrap();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(R);
        seed.create_vertex(
            VId(1),
            vec![L],
            vec![
                (P, CanonicalScalar::Int(1)),
                (SECRET, CanonicalScalar::Int(99)),
            ],
        );
        db.write(&commit, seed).await.unwrap();
        let before = (
            db.frontier().unwrap(),
            db.vertices().unwrap(),
            db.edges().unwrap(),
        );
        for text in [
            "CREATE (marker:Visible) MERGE (a:Visible {p:1}) ON MATCH SET a.secret=99",
            "CREATE (marker:Visible) MERGE (a:Visible {p:1}) ON MATCH SET a:Hidden",
            "CREATE (marker:Visible) MERGE (a:Visible {secret:99})",
            "CREATE (marker:Visible) MERGE (a:Hidden {p:1})",
            "CREATE (marker:Visible) MERGE (a:Visible {p:1}) RETURN a.secret",
            "MERGE (a:Visible {p:4}) ON CREATE SET a.secret=99 MERGE (b:Visible {p:5})",
            "MERGE (a:Visible {p:4}) ON CREATE SET a:Hidden MERGE (b:Visible {p:5})",
        ] {
            let error = db
                .execute_graph_write_chain_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &chain(text),
                    policy(10),
                    || NOW,
                )
                .await
                .unwrap_err();
            assert_eq!(
                authorization(&error),
                Some(Error::ScopeDenied),
                "{text}: {error:?}"
            );
            assert_eq!(
                (
                    db.frontier().unwrap(),
                    db.vertices().unwrap(),
                    db.edges().unwrap()
                ),
                before
            );
            assert_eq!(txn.outstanding_obligations(), 0);
        }
        // An unselected ON branch is not an intent. The same hidden field
        // that refuses above must not deny a branch that never executes.
        for (text, created) in [
            (
                "MERGE (a:Visible {p:1}) ON CREATE SET a.secret=0 \
                 MERGE (b:Visible {p:1}) RETURN count(*) AS copies",
                0,
            ),
            (
                "MERGE (a:Visible {p:4}) ON MATCH SET a.secret=0 \
                 MERGE (b:Visible {p:4}) RETURN count(*) AS copies",
                1,
            ),
        ] {
            let (stats, result, _) = db
                .execute_graph_write_chain_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &chain(text),
                    policy(1).with_mutation_limit(0),
                    || NOW,
                )
                .await
                .unwrap();
            assert_eq!(stats.created_vertices, created);
            assert_eq!(result.value[0].values(), &[int(1)]);
            assert_eq!(txn.outstanding_obligations(), 0);
        }
        assert_eq!(db.vertex(VId(1)).unwrap().unwrap(), before.1[0]);
    });
}

#[test]
fn vertex_merge_native_limits_and_late_expiry_or_output_refusal_abort_every_step() {
    lab(0xc4a1_3111, |contexts| async move {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 1), NOW).unwrap();
        let program = chain(
            "UNWIND [1,2] AS x MERGE (a:Visible {p:x}) \
             MERGE (b:Visible {p:x+10}) MERGE (a)-[e:R]->(b) RETURN count(e) AS copies",
        );
        let mut measured = None;
        for attempt in 0..6 {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let before = db.frontier().unwrap();
            let mut bounded = policy(1);
            if let Some((work, scratch)) = measured {
                bounded.query = GqlQueryPolicy::new(
                    10_000,
                    1,
                    work - u64::from(attempt == 2),
                    scratch - u64::from(attempt == 3),
                );
            }
            if attempt == 4 {
                bounded.max_vertices = 3;
            } else if attempt == 5 {
                bounded.max_edges = 1;
            }
            let result = db
                .execute_graph_write_chain_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &program,
                    bounded,
                    || NOW,
                )
                .await;
            if attempt < 2 {
                let (stats, result, _) = result.unwrap();
                assert_eq!((stats.created_vertices, stats.created_edges), (4, 2));
                assert_eq!(result.value[0].values(), &[int(2)]);
                let observed = (
                    result.evaluator.work_units,
                    result.evaluator.scratch_entries,
                );
                assert!(observed.0 > 0 && observed.1 > 0);
                if let Some(expected) = measured {
                    assert_eq!(observed, expected, "exact cumulative limits still succeed");
                }
                measured = Some(observed);
            } else {
                assert!(result.is_err(), "attempt {attempt} must refuse");
                assert_eq!(db.frontier().unwrap(), before);
                assert!(db.vertices().unwrap().is_empty());
                assert!(db.edges().unwrap().is_empty());
            }
            assert_eq!(txn.outstanding_obligations(), 0);
        }
        for expire in [false, true] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let before = db.frontier().unwrap();
            let now = Arc::new(AtomicU64::new(NOW));
            let admission_clock = Arc::clone(&now);
            let mut called = 0;
            let error = db
                .execute_graph_write_chain_authorized_checked(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &program,
                    policy(1),
                    || now.load(Ordering::Relaxed),
                    |rows, meter, _| {
                        called += 1;
                        assert_eq!(rows.len(), 1);
                        assert_eq!(rows[0].values(), &[int(2)]);
                        meter(1)?;
                        if expire {
                            admission_clock.store(10_000, Ordering::Relaxed);
                            Ok(())
                        } else {
                            Err(WriteTxnError::Authorization(Error::ScopeDenied))
                        }
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(called, 1, "the complete tentative result was reached");
            assert_eq!(
                authorization(&error),
                Some(if expire {
                    Error::Expired
                } else {
                    Error::ScopeDenied
                })
            );
            assert_eq!(db.frontier().unwrap(), before);
            assert!(db.vertices().unwrap().is_empty());
            assert!(db.edges().unwrap().is_empty());
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn hidden_merge_action_inputs_are_null_before_reading_and_do_not_change_work() {
    lab(0xc4a1_3112, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 1), NOW).unwrap();
        let program = chain(
            "CREATE (marker:Visible {p:2}) MERGE (a:Visible {p:1}) \
             ON MATCH SET a.q=a.secret MERGE (b:Visible {p:2}) RETURN a.q AS q",
        );
        let mut absent = None;
        for hidden in [false, true] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(R);
            let mut properties = vec![(P, CanonicalScalar::Int(1))];
            if hidden {
                properties.push((SECRET, CanonicalScalar::Int(99)));
            }
            properties.push((Q, CanonicalScalar::Int(7)));
            seed.create_vertex(VId(1), vec![L], properties);
            db.write(&commit, seed).await.unwrap();
            let before = db.frontier().unwrap();
            let (stats, result, _) = db
                .execute_graph_write_chain_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &program,
                    policy(1).with_mutation_limit(1),
                    || NOW,
                )
                .await
                .unwrap();
            assert_eq!((stats.created_vertices, stats.created_edges), (1, 0));
            assert_eq!(
                result.value[0].values(),
                &[GraphValue::Scalar(CanonicalScalar::Null)]
            );
            assert_eq!(db.frontier().unwrap().0, before.0 + 1);
            let stored = db.vertex(VId(1)).unwrap().unwrap();
            assert_eq!(
                stored
                    .props
                    .iter()
                    .find(|(key, _)| *key == Q)
                    .map(|(_, value)| value),
                None,
                "masked NULL removes the old allowed property"
            );
            assert_eq!(
                stored
                    .props
                    .iter()
                    .find(|(key, _)| *key == SECRET)
                    .map(|(_, value)| value),
                hidden.then_some(&CanonicalPropertyValue::Scalar(CanonicalScalar::Int(99))),
                "the hidden source field must remain unchanged",
            );
            let mut visible_graph: Vec<_> = db
                .vertices()
                .unwrap()
                .into_iter()
                .map(|vertex| {
                    let properties: Vec<_> = vertex
                        .props
                        .into_iter()
                        .filter(|(key, _)| *key != SECRET)
                        .collect();
                    (vertex.labels, properties)
                })
                .collect();
            visible_graph.sort();
            let observed = (stats, result.value, visible_graph);
            if let Some(expected) = &absent {
                assert_eq!(
                    &observed, expected,
                    "hidden and absent inputs have identical observable work and effects"
                );
            } else {
                absent = Some(observed);
            }
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn terminal_vertex_merge_rows_stay_private_with_and_without_frozen_execution() {
    lab(0xc4a1_3113, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 0), NOW).unwrap();
        for actions in ["", " ON MATCH SET a.secret=99"] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let before = db.frontier().unwrap();
            let program = chain(&format!(
                "UNWIND [1,2] AS x MERGE (a:Visible {{p:x}}){actions} \
                 MERGE (b:Visible {{p:x+10}})"
            ));
            assert!(!program.returns_rows());
            let mut admitted = 0;
            let (stats, result, completion) = db
                .execute_graph_write_chain_authorized_checked(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &program,
                    policy(0).with_mutation_limit(0),
                    || NOW,
                    |rows, meter, _| {
                        admitted += 1;
                        assert!(
                            rows.is_empty(),
                            "private continuation identities must not reach the host"
                        );
                        meter(1)
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                admitted, 1,
                "no-output statements still admit their empty representation"
            );
            assert_eq!((stats.created_vertices, stats.created_edges), (4, 0));
            assert_eq!(stats.selection.result_rows, 0);
            assert_eq!(result.rows.result_rows, 0);
            assert!(result.value.is_empty());
            assert_eq!(db.vertices().unwrap().len(), 4);
            assert_eq!(db.frontier().unwrap().0, before.0 + 1);
            assert_eq!(
                completion,
                EmbeddedTxnCompletion::WriteCommitted {
                    commit_seq: db.frontier().unwrap()
                }
            );
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn matched_relationship_merge_masks_hidden_inputs_and_refuses_denied_actions_atomically() {
    lab(0xc4a1_3119, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 2), NOW).unwrap();
        let program = chain(
            "CREATE (a:Visible {p:1}) WITH a UNWIND [10,20,30] AS k \
             MATCH (b {p:k}) MERGE (a)-[r:R]->(b) ON CREATE SET r.p=b.p \
             RETURN b.p AS target,r.p AS weight ORDER BY target",
        );
        let mut absent = None;
        for hidden in [false, true] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(S);
            for id in [10_u128, 20] {
                seed.create_vertex(VId(id), vec![L], vec![(P, CanonicalScalar::Int(id as i64))]);
            }
            if hidden {
                seed.create_vertex(VId(30), vec![HIDDEN], vec![(P, CanonicalScalar::Int(30))]);
            }
            db.write(&commit, seed).await.unwrap();
            let before = db.frontier().unwrap();
            let (stats, result, completion) = db
                .execute_graph_write_chain_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &program,
                    policy(2).with_mutation_limit(10),
                    || NOW,
                )
                .await
                .unwrap();
            assert_eq!((stats.created_vertices, stats.created_edges), (1, 2));
            assert_eq!(result.rows.result_rows, 2);
            assert_eq!(
                result
                    .value
                    .iter()
                    .map(GraphValueRow::values)
                    .collect::<Vec<_>>(),
                vec![&[int(10), int(10)][..], &[int(20), int(20)][..]]
            );
            assert_eq!(db.edges().unwrap().len(), 2);
            assert!(
                db.edges()
                    .unwrap()
                    .iter()
                    .all(|edge| edge.entry.dst != VId(30))
            );
            let frontier = db.frontier().unwrap();
            assert_eq!(frontier.0, before.0 + 1);
            assert_eq!(
                completion,
                EmbeddedTxnCompletion::WriteCommitted {
                    commit_seq: frontier
                }
            );
            let observed = (stats, result.rows, result.evaluator, result.value);
            if let Some(expected) = &absent {
                assert_eq!(
                    &observed, expected,
                    "hidden and absent MATCH inputs have identical visible answers and charged work"
                );
            } else {
                absent = Some(observed);
            }

            let before = (
                db.frontier().unwrap(),
                db.vertices().unwrap(),
                db.edges().unwrap(),
            );
            for action in ["r.secret=9", "b.secret=9"] {
                let denied = chain(&format!(
                    "CREATE (a:Visible {{p:100}}) WITH a MATCH (b:Visible {{p:10}}) \
                     MERGE (a)-[r:R]->(b) ON CREATE SET {action}"
                ));
                let error = db
                    .execute_graph_write_chain_authorized(
                        &txn,
                        &query,
                        &commit,
                        &issuer,
                        &token,
                        "main",
                        &denied,
                        policy(2).with_mutation_limit(10),
                        || NOW,
                    )
                    .await
                    .unwrap_err();
                assert_eq!(authorization(&error), Some(Error::ScopeDenied), "{error:?}");
                assert_eq!(
                    (
                        db.frontier().unwrap(),
                        db.vertices().unwrap(),
                        db.edges().unwrap()
                    ),
                    before
                );
                assert_eq!(txn.outstanding_obligations(), 0);
            }
        }
    });
}

#[test]
fn on_create_null_keeps_the_relationship_live_with_no_property_keys() {
    use fgdb::{QueryResult, QueryValue};
    use fgdb_gql::{GraphSymbolResolver, GraphWriteProgramPolicy, ReverseSymbolCatalog};

    #[derive(Clone, Copy)]
    struct TckNames;
    impl GraphSymbolResolver for TckNames {
        fn resolve_symbol(&mut self, kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
            match (kind, name) {
                (GraphSymbolKind::Label, "Visible") => Some(GraphSymbol::Label(L)),
                (GraphSymbolKind::Relation, "TYPE") => Some(GraphSymbol::Relation(R)),
                (GraphSymbolKind::Property, "name") => Some(GraphSymbol::Property(P)),
                (GraphSymbolKind::Property, "q") => Some(GraphSymbol::Property(Q)),
                (GraphSymbolKind::Property, "secret") => Some(GraphSymbol::Property(SECRET)),
                _ => None,
            }
        }
        fn reverse_catalog(&self) -> Option<ReverseSymbolCatalog> {
            let mut catalog = ReverseSymbolCatalog::new();
            catalog.insert_label(L, "Visible");
            catalog.insert_relation(R, "TYPE");
            for (key, name) in [(P, "name"), (Q, "q"), (SECRET, "secret")] {
                catalog.insert_property(key, name);
            }
            Some(catalog)
        }
    }

    // openCypher TCK 677cbafabb8c3c5eed458fd3b1ec0daec8d67d23,
    // Merge6 [4] and its neighboring non-NULL property control [3].
    // These original statements identify their two nodes by name, so the
    // native fixture's existing visible label does not affect their matches.
    lab(0xc4a1_3740, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 1), NOW).unwrap();
        let parameters = GqlParameters::new();
        let read_policy = GqlQueryPolicy::new(10_000, 1, 1_000_000, 100_000);
        let write_policy = GraphWriteProgramPolicy::new(read_policy, 100, 100, 100);
        let control = "MATCH ()-[r:TYPE]->() \
            RETURN [key IN keys(r) | key + '->' + r[key]] AS keyValue";
        for (statement, expected_value) in [
            (
                "MATCH (a {name: 'A'}), (b {name: 'B'}) \
                 MERGE (a)-[r:TYPE]->(b) ON CREATE SET r.name = null",
                None,
            ),
            (
                "MATCH (a {name: 'A'}), (b {name: 'B'}) \
                 MERGE (a)-[r:TYPE]->(b) ON CREATE SET r.name = 'foo'",
                Some("foo"),
            ),
        ] {
            let vfs = MemVfs::new().unwrap();
            let path = vfs.database_dir();
            let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
                .await
                .unwrap();
            let mut seed = WriteBatch::new(R);
            for (id, name) in [(1, "A"), (2, "B")] {
                seed.create_vertex(
                    VId(id),
                    vec![L],
                    vec![(P, CanonicalScalar::ucs_basic_text(name).unwrap())],
                );
            }
            db.write(&commit, seed).await.unwrap();
            let before = db.frontier().unwrap();
            let vertices = db.vertices().unwrap();
            let result = db
                .query_write_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    statement,
                    &parameters,
                    TckNames,
                    R,
                    write_policy,
                    || NOW,
                )
                .await
                .unwrap();
            let QueryResult::Write {
                receipt,
                completion: Some(completion),
            } = result
            else {
                panic!("expected one completed native statement: {result:?}");
            };
            assert_eq!(receipt.stats().completed_statements, 1);
            assert_eq!(receipt.stats().created_vertices, 0);
            assert_eq!(receipt.stats().created_edges, 1);
            let frontier = db.frontier().unwrap();
            assert_eq!(frontier.0, before.0 + 1);
            assert_eq!(
                completion,
                EmbeddedTxnCompletion::WriteCommitted {
                    commit_seq: frontier
                }
            );
            assert_eq!(db.vertices().unwrap(), vertices);
            let edges = db.edges().unwrap();
            assert_eq!(edges.len(), 1);
            assert_eq!((edges[0].entry.src, edges[0].entry.dst), (VId(1), VId(2)));
            assert_eq!(
                edges[0].props,
                expected_value
                    .map(|value| vec![(P, CanonicalScalar::ucs_basic_text(value).unwrap().into())])
                    .unwrap_or_default()
            );
            let key_value = expected_value
                .map(|_| {
                    vec![GraphValue::Scalar(
                        CanonicalScalar::ucs_basic_text("name->foo").unwrap(),
                    )]
                })
                .unwrap_or_default();
            let expected = QueryResult::Rows {
                columns: vec!["keyValue".into()],
                rows: vec![vec![QueryValue::Value(GraphValue::List(
                    key_value.into_boxed_slice(),
                ))]],
            };
            assert_eq!(
                db.query_authorized(
                    &query,
                    &issuer,
                    &token,
                    "main",
                    control,
                    &parameters,
                    TckNames,
                    read_policy,
                    || NOW,
                )
                .unwrap(),
                expected
            );
            // A forbidden selected property cannot publish a preceding CREATE.
            let denied = db
                .query_write_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    "CREATE (marker:Visible {q:9}) WITH marker \
                     MATCH (a {name: 'A'}), (b {name: 'B'}) \
                     MERGE (a)-[r:TYPE]->(b) ON MATCH SET r.secret=1",
                    &parameters,
                    TckNames,
                    R,
                    write_policy,
                    || NOW,
                )
                .await
                .unwrap_err();
            assert_eq!(
                authorization(&denied),
                Some(Error::ScopeDenied),
                "{denied:?}"
            );
            assert_eq!(db.frontier().unwrap(), frontier);
            assert_eq!(db.vertices().unwrap(), vertices);
            assert_eq!(db.edges().unwrap(), edges);
            drop(db);
            let reopened = Database::open_with_vfs(&commit, vfs, &path, keys())
                .await
                .unwrap();
            assert_eq!(reopened.frontier().unwrap(), frontier);
            assert_eq!(reopened.vertices().unwrap(), vertices);
            assert_eq!(reopened.edges().unwrap(), edges);
            assert_eq!(
                reopened
                    .query_authorized(
                        &query,
                        &issuer,
                        &token,
                        "main",
                        control,
                        &parameters,
                        TckNames,
                        read_policy,
                        || NOW,
                    )
                    .unwrap(),
                expected
            );
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn relationship_on_values_read_scoped_metadata_only_in_the_selected_branch() {
    lab(0xc4a1_3734, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 1), NOW).unwrap();
        for matched in [false, true] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(R);
            for (id, p, q, secret) in [(1, 1, 7, 99), (2, 2, 0, 88)] {
                seed.create_vertex(
                    VId(id),
                    vec![L],
                    vec![
                        (P, CanonicalScalar::Int(p)),
                        (Q, CanonicalScalar::Int(q)),
                        (SECRET, CanonicalScalar::Int(secret)),
                    ],
                );
            }
            if matched {
                seed.add_edge(
                    EId(99),
                    VId(1),
                    VId(2),
                    vec![
                        (P, CanonicalScalar::Int(-1)),
                        (Q, CanonicalScalar::Int(55)),
                        (SECRET, CanonicalScalar::Int(66)),
                    ],
                );
            }
            db.write(&commit, seed).await.unwrap();
            let before = db.frontier().unwrap();
            let source = db.vertex(VId(1)).unwrap();
            let selected = "r.p=properties(a).p,b.q=properties(a).q,r.q=properties(a).secret";
            let unselected = "r.secret=[properties(a).secret,1/(properties(a).p-properties(a).p)]";
            let (on_create, on_match) = if matched {
                (unselected, selected)
            } else {
                (selected, unselected)
            };
            let program = chain_named(&format!(
                "MATCH (a:Visible {{p:1}}),(b:Visible {{p:2}}) WITH a,b \
                 MERGE (a)-[r:R]->(b) ON CREATE SET {on_create} ON MATCH SET {on_match} \
                 RETURN r.p AS copied,r.q AS masked,b.q AS endpoint"
            ));
            let (stats, rows, completion) = db
                .execute_graph_write_chain_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &program,
                    policy(1).with_mutation_limit(3),
                    || NOW,
                )
                .await
                .unwrap_or_else(|error| panic!("matched={matched}: {error:?}"));
            assert_eq!(stats.created_edges, u64::from(!matched));
            assert_eq!(rows.value.len(), 1);
            assert_eq!(
                rows.value[0].values(),
                &[int(1), GraphValue::Scalar(CanonicalScalar::Null), int(7)]
            );
            let edges = db.edges().unwrap();
            assert_eq!(edges.len(), 1);
            let mut expected = vec![(P, CanonicalScalar::Int(1).into())];
            if matched {
                expected.push((SECRET, CanonicalScalar::Int(66).into()));
            }
            assert_eq!(edges[0].props, expected, "masked metadata removes r.q");
            assert_eq!(db.vertex(VId(1)).unwrap(), source);
            assert_eq!(
                db.vertex(VId(2)).unwrap().unwrap().props,
                vec![
                    (P, CanonicalScalar::Int(2).into()),
                    (SECRET, CanonicalScalar::Int(88).into()),
                    (Q, CanonicalScalar::Int(7).into()),
                ]
            );
            assert!(
                matches!(completion, EmbeddedTxnCompletion::WriteCommitted { commit_seq }
                if commit_seq.0 == before.0 + 1)
            );
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

#[test]
fn relationship_metadata_value_limits_and_late_errors_rollback_endpoint_effects() {
    lab(0xc4a1_3735, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 2), NOW).unwrap();
        let mut measured_work = None;
        for attempt in 0..4 {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(R);
            seed.create_vertex(
                VId(1),
                vec![L],
                vec![(P, CanonicalScalar::Int(1)), (Q, CanonicalScalar::Int(7))],
            );
            seed.create_vertex(
                VId(2),
                vec![L],
                vec![(P, CanonicalScalar::Int(2)), (Q, CanonicalScalar::Int(0))],
            );
            db.write(&commit, seed).await.unwrap();
            let before = (db.frontier().unwrap(), db.vertices().unwrap());
            // Both occurrences read the existing row-input cut. The first
            // creates an edge and mutates b; a refusal in the second must
            // roll back both effects, including the carried endpoint change.
            let divisor = if attempt == 3 { "2-x" } else { "3-x" };
            let program = chain_named(&format!(
                "MATCH (a:Visible {{p:1}}),(b:Visible {{p:2}}) WITH a,b UNWIND [1,2] AS x \
                 MERGE (a)-[r:R]->(b) \
                 ON CREATE SET r.p=properties(a).q,b.q=properties(a).p \
                 ON MATCH SET r.p=properties(a).q/({divisor}),b.q=properties(b).q+1 \
                 RETURN r.p AS copied,b.q AS endpoint"
            ));
            let mut bounded = GraphInsertPolicy::new(policy(2).query, 0, 1).with_mutation_limit(4);
            if attempt == 1 {
                bounded.query.evaluator.max_work_units = measured_work.unwrap() - 1;
            } else if attempt == 2 {
                bounded.max_mutation_effects = 3;
            }
            let result = db
                .execute_graph_write_chain_authorized(
                    &txn,
                    &query,
                    &commit,
                    &issuer,
                    &token,
                    "main",
                    &program,
                    bounded,
                    || NOW,
                )
                .await;
            if attempt == 0 {
                let (stats, rows, completion) = result.unwrap();
                assert_eq!((stats.created_vertices, stats.created_edges), (0, 1));
                assert_eq!(rows.value.len(), 2);
                for row in &rows.value {
                    assert_eq!(row.values(), &[int(7), int(1)]);
                }
                assert_eq!(
                    db.edges().unwrap()[0].props,
                    vec![(P, CanonicalScalar::Int(7).into())]
                );
                assert_eq!(
                    db.vertex(VId(2)).unwrap().unwrap().props,
                    vec![
                        (P, CanonicalScalar::Int(2).into()),
                        (Q, CanonicalScalar::Int(1).into())
                    ]
                );
                assert!(
                    matches!(completion, EmbeddedTxnCompletion::WriteCommitted { commit_seq }
                    if commit_seq.0 == before.0.0 + 1)
                );
                assert!(stats.evaluator.work_units > 0);
                measured_work = Some(stats.evaluator.work_units);
            } else {
                let error = result.unwrap_err();
                if attempt == 3 {
                    let mut cause: Option<&(dyn core::error::Error + 'static)> = Some(&error);
                    let mut arithmetic = None;
                    while let Some(error) = cause {
                        if let Some(error) = error.downcast_ref::<fgdb_gql::GraphIntegerError>() {
                            arithmetic = Some(error.kind);
                            break;
                        }
                        cause = error.source();
                    }
                    assert_eq!(
                        arithmetic,
                        Some(fgdb_gql::GraphIntegerErrorKind::DivisionByZero),
                        "{error:?}"
                    );
                }
                assert_eq!((db.frontier().unwrap(), db.vertices().unwrap()), before);
                assert!(db.edges().unwrap().is_empty());
            }
            assert_eq!(txn.outstanding_obligations(), 0);
        }
    });
}

fn returned_map(entries: Vec<(&str, GraphValue)>) -> GraphValue {
    GraphValue::map(
        entries
            .into_iter()
            .map(|(name, value)| (name.into(), value))
            .collect(),
    )
    .unwrap()
}

#[test]
fn vertex_merge_wildcard_maps_read_final_aliases_and_mask_hidden_fields() {
    lab(0xc4a1_3730, |contexts| async move {
        let commit = contexts.commit();
        for authorized in [false, true] {
            for replace in [false, true] {
                let mut db = Database::open_memory(&commit, keys()).await.unwrap();
                let mut seed = WriteBatch::new(R);
                seed.create_vertex(
                    VId(1),
                    vec![L],
                    vec![
                        (P, CanonicalScalar::Int(1)),
                        (SECRET, CanonicalScalar::Int(42)),
                        (Q, CanonicalScalar::Int(5)),
                    ],
                );
                db.write(&commit, seed).await.unwrap();
                let before = db.frontier().unwrap();
                let action = if replace {
                    "ON MATCH SET n = {p:1, q:value}"
                } else {
                    "ON MATCH SET n.q = value"
                };
                let program = chain_named(&format!(
                    "MATCH (a:Visible {{p:1}}) WITH a, null AS missing \
                     UNWIND [7,8] AS value MERGE (n:Visible {{p:1}}) {action} \
                     RETURN a{{.*}} AS carried, n{{.*, q:99, copied:a.q}} AS merged, \
                     a{{.p, .q, value}} AS selected, properties(a) AS props, \
                     keys(a) AS keys, missing{{.*}} AS absent"
                ));
                let (stats, rows) = whole_pattern_merge(
                    &contexts,
                    &mut db,
                    authorized,
                    &program,
                    policy(2).with_mutation_limit(100),
                )
                .await
                .unwrap();
                assert_eq!(stats.created_vertices, 0);
                assert_eq!(rows.len(), 2);
                let visible_secret = !authorized && !replace;
                let mut plain = vec![("p", int(1)), ("q", int(8))];
                let mut overridden = vec![("copied", int(8)), ("p", int(1)), ("q", int(99))];
                let mut names = vec!["p", "q"];
                if visible_secret {
                    plain.push(("secret", int(42)));
                    overridden.push(("secret", int(42)));
                    names.push("secret");
                }
                let plain = returned_map(plain);
                let overridden = returned_map(overridden);
                let names = GraphValue::List(
                    names
                        .into_iter()
                        .map(|name| {
                            GraphValue::Scalar(CanonicalScalar::ucs_basic_text(name).unwrap())
                        })
                        .collect::<Vec<_>>()
                        .into_boxed_slice(),
                );
                for (row, value) in rows.iter().zip([7, 8]) {
                    assert_eq!(
                        row.values(),
                        &[
                            plain.clone(),
                            overridden.clone(),
                            returned_map(vec![("p", int(1)), ("q", int(8)), ("value", int(value))]),
                            plain.clone(),
                            names.clone(),
                            GraphValue::Scalar(CanonicalScalar::Null),
                        ],
                        "authorized={authorized}, replace={replace}",
                    );
                }
                let mut expected = vec![(P, CanonicalScalar::Int(1).into())];
                if authorized || !replace {
                    expected.push((SECRET, CanonicalScalar::Int(42).into()));
                }
                expected.push((Q, CanonicalScalar::Int(8).into()));
                assert_eq!(db.vertices().unwrap()[0].props, expected);
                assert_eq!(db.frontier().unwrap().0, before.0 + 1);
            }
        }
    });
}

#[test]
fn vertex_merge_wildcard_with_maps_freeze_before_the_next_write() {
    lab(0xc4a1_3731, |contexts| async move {
        let commit = contexts.commit();
        let program = chain_named(
            "UNWIND [1,2] AS value MERGE (n:Visible {p:value}) \
             ON CREATE SET n.q=value+10 WITH n, n{.*} AS saved \
             MERGE (m:Visible {p:1}) SET m.q=99 \
             RETURN saved, n{.*} AS current, m{.*} AS merged",
        );
        for authorized in [false, true] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let (stats, rows) = whole_pattern_merge(
                &contexts,
                &mut db,
                authorized,
                &program,
                policy(2).with_mutation_limit(100),
            )
            .await
            .unwrap();
            assert_eq!(stats.created_vertices, 2);
            assert_eq!(rows.len(), 2);
            for (row, value) in rows.iter().zip([1, 2]) {
                assert_eq!(
                    row.values(),
                    &[
                        returned_map(vec![("p", int(value)), ("q", int(value + 10))]),
                        returned_map(vec![
                            ("p", int(value)),
                            ("q", int(if value == 1 { 99 } else { 12 })),
                        ]),
                        returned_map(vec![("p", int(1)), ("q", int(99))]),
                    ],
                    "authorized={authorized}",
                );
            }
        }
    });
}

#[test]
fn vertex_merge_wildcard_projection_failure_rolls_back_even_with_limit_zero() {
    lab(0xc4a1_3732, |contexts| async move {
        let commit = contexts.commit();
        for authorized in [false, true] {
            for page in ["", " LIMIT 0"] {
                let mut db = Database::open_memory(&commit, keys()).await.unwrap();
                let mut seed = WriteBatch::new(R);
                seed.create_vertex(
                    VId(1),
                    vec![L],
                    vec![(P, CanonicalScalar::Int(1)), (Q, CanonicalScalar::Int(5))],
                );
                db.write(&commit, seed).await.unwrap();
                let before = (db.frontier().unwrap(), db.vertices().unwrap());
                let program = chain_named(&format!(
                    "MATCH (a:Visible {{p:1}}) MERGE (n:Visible {{p:1}}) SET n.q=9 \
                     RETURN n{{.*, invalid:1/(a.q-9)}} AS value{page}"
                ));
                let error = whole_pattern_merge(
                    &contexts,
                    &mut db,
                    authorized,
                    &program,
                    policy(1).with_mutation_limit(100),
                )
                .await
                .unwrap_err();
                assert!(error.contains("DivisionByZero"), "{error}");
                assert_eq!(
                    (db.frontier().unwrap(), db.vertices().unwrap()),
                    before,
                    "authorized={authorized}, page={page}",
                );
            }
        }
    });
}

#[test]
fn target_list_frames_mask_fields_select_branches_and_rollback_every_refusal() {
    lab(0xc4a1_b101, |contexts| async move {
        let (commit, txn, query) = (contexts.commit(), contexts.txn(), contexts.query());
        let issuer = authority();
        let token = issuer.issue_at(&grant(Rights::ReadWrite, 2), NOW).unwrap();
        for relationship in [false, true] {
            let mut measured = None;
            for mode in 0..8 {
                let mut db = Database::open_memory(&commit, keys()).await.unwrap();
                let mut seed = WriteBatch::new(R);
                seed.create_vertex(
                    VId(1),
                    vec![L],
                    vec![
                        (P, CanonicalScalar::Int(1)),
                        (SECRET, CanonicalScalar::Int(99)),
                        (Q, CanonicalScalar::Int(5)),
                    ],
                );
                seed.create_vertex(VId(2), vec![L], vec![(P, CanonicalScalar::Int(2))]);
                if relationship {
                    seed.add_edge(
                        EId(99),
                        VId(1),
                        VId(2),
                        vec![
                            (P, CanonicalScalar::Int(7)),
                            (SECRET, CanonicalScalar::Int(66)),
                            (Q, CanonicalScalar::Int(5)),
                        ],
                    );
                }
                db.write(&commit, seed).await.unwrap();
                let before = (
                    db.frontier().unwrap(),
                    db.vertices().unwrap(),
                    db.edges().unwrap(),
                );
                let head = if relationship {
                    "MATCH (a:Visible {p:1}),(b:Visible {p:2}) WITH a,b \
                     UNWIND [1,2] AS x MERGE (a)-[n:R]->(b)"
                } else {
                    "UNWIND [1,2] AS x MERGE (n:Visible {p:1})"
                };
                let selected = match mode {
                    5 => "n.q=[n.p,n.secret,1/(2-x)]",
                    6 => "n.q=[n.p,CASE WHEN x=2 THEN {bad:n.p} ELSE x END]",
                    7 => "n.secret=[n.p,x]",
                    _ => "n.q=[n.p,n.secret,x]",
                };
                // The invalid and unauthorized CREATE branch is dormant:
                // only the matched branch may admit fields or evaluate RHS.
                let text = format!(
                    "{head} ON CREATE SET n.secret=[1/(n.p-n.p)] \
                     ON MATCH SET {selected}"
                );
                let program = chain(&text);
                let mut bounded = policy(2).with_mutation_limit(2);
                if matches!(mode, 1..=3) {
                    let (work, scratch) = measured.unwrap();
                    bounded.query.evaluator.max_work_units = work;
                    bounded.query.evaluator.max_scratch_entries = scratch;
                    if mode == 2 {
                        bounded.query.evaluator.max_work_units -= 1;
                    } else if mode == 3 {
                        bounded.query.evaluator.max_scratch_entries -= 1;
                    }
                } else if mode == 4 {
                    bounded.max_mutation_effects = 1;
                }
                let result = db
                    .execute_graph_write_chain_authorized(
                        &txn,
                        &query,
                        &commit,
                        &issuer,
                        &token,
                        "main",
                        &program,
                        bounded,
                        || NOW,
                    )
                    .await;
                if mode <= 1 {
                    let (stats, rows, completion) = result.unwrap_or_else(|error| {
                        panic!("relationship={relationship}, mode={mode}: {error:?}")
                    });
                    // Exact mutation_effects == 2 is sandwiched by with_mutation_limit(2)
                    // succeeding here and bounded.max_mutation_effects = 1 failing in mode == 4.
                    assert_eq!((stats.created_vertices, stats.created_edges), (0, 0));
                    assert_eq!(stats.selection.result_rows, 0);
                    assert!(rows.value.is_empty());
                    let usage = (stats.evaluator.work_units, stats.evaluator.scratch_entries);
                    assert!(usage.0 > 0 && usage.1 > 0);
                    if mode == 0 {
                        measured = Some(usage);
                    } else {
                        assert_eq!(Some(usage), measured);
                    }
                    let (p, secret, props) = if relationship {
                        (7, 66, db.edge(EId(99)).unwrap().unwrap().props)
                    } else {
                        (1, 99, db.vertex(VId(1)).unwrap().unwrap().props)
                    };
                    let masked = GraphValue::List(
                        vec![int(p), GraphValue::Scalar(CanonicalScalar::Null), int(2)].into(),
                    );
                    assert_eq!(
                        props,
                        vec![
                            (P, CanonicalScalar::Int(p).into()),
                            (SECRET, CanonicalScalar::Int(secret).into()),
                            (Q, masked.to_written_property().unwrap()),
                        ]
                    );
                    assert!(matches!(
                        completion, EmbeddedTxnCompletion::WriteCommitted { commit_seq }
                        if commit_seq.0 == before.0.0 + 1
                    ));
                } else {
                    let error = result.unwrap_err();
                    if mode == 5 {
                        let mut cause: Option<&(dyn core::error::Error + 'static)> = Some(&error);
                        let mut arithmetic = None;
                        while let Some(error) = cause {
                            if let Some(error) = error.downcast_ref::<fgdb_gql::GraphIntegerError>()
                            {
                                arithmetic = Some(error.kind);
                                break;
                            }
                            cause = error.source();
                        }
                        assert_eq!(
                            arithmetic,
                            Some(fgdb_gql::GraphIntegerErrorKind::DivisionByZero),
                            "{error:?}"
                        );
                    } else if mode == 7 {
                        assert!(authorization(&error).is_some(), "{error:?}");
                    }
                    assert_eq!(
                        (
                            db.frontier().unwrap(),
                            db.vertices().unwrap(),
                            db.edges().unwrap()
                        ),
                        before,
                        "relationship={relationship}, mode={mode}",
                    );
                }
                assert_eq!(txn.outstanding_obligations(), 0);
            }
        }
    });
}
