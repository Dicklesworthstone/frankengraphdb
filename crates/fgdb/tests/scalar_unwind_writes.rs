//! Scalar and matrix batches enter the real native write facade. Expected
//! stored effects are specified independently of the binder's generated text.
//! Every successful batch has one native completion, never one per item.

use asupersync::lab::run_async_under_lab;
use fgdb::{
    Database, DatabaseKeys, MemVfs, QueryResult, QueryValue, QueryWriteError, WriteBatch,
    WriteError, WriteTxnError,
};
use fgdb_delta_types::{ElementId, LabelId, PropertyKeyId, RelationId};
use fgdb_gql::algebra::GraphValue;
use fgdb_gql::insertion::GraphInsertRequest;
use fgdb_gql::unwind_write::{GraphUnwindRowError, GraphUnwindWriteError};
use fgdb_gql::{
    GqlParameters, GqlQueryError, GqlQueryPolicy, GraphMutationError, GraphMutationQueryError,
    GraphSymbol, GraphSymbolKind, GraphWriteChainError, GraphWriteIdentityRequest,
    GraphWriteProgramPolicy, GraphWriteScriptExecutionError,
};
use fgdb_types::{
    CanonicalScalar, CommitSeq, DatabaseSecurityNamespaceId, EId, EmbeddedTxnCompletion,
    PurposeContexts, VId,
};
use std::convert::Infallible;
use std::sync::atomic::{AtomicU64, Ordering};

const R: RelationId = RelationId(1);
const ENTITY: LabelId = LabelId(1);
const ID: PropertyKeyId = PropertyKeyId(1);
const P: PropertyKeyId = PropertyKeyId(2);
const NAME: PropertyKeyId = PropertyKeyId(3);
const UPSERT: &str = "UNWIND $rows AS x MERGE (n:Entity {id:x}) \
    ON CREATE SET n.p=1 ON MATCH SET n.p=n.p+1";

fn keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0x61; 32],
        DatabaseSecurityNamespaceId([0x62; 32]),
        [0x63; 32],
    )
}
fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(R)),
        (GraphSymbolKind::Label, "Entity") => Some(GraphSymbol::Label(ENTITY)),
        (GraphSymbolKind::Label, "Other") => Some(GraphSymbol::Label(LabelId(2))),
        (GraphSymbolKind::Property, "id") => Some(GraphSymbol::Property(ID)),
        (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(P)),
        (GraphSymbolKind::Property, "name") => Some(GraphSymbol::Property(NAME)),
        _ => None,
    }
}
fn policy(effects: u64, vertices: u64) -> GraphWriteProgramPolicy {
    GraphWriteProgramPolicy::new(
        GqlQueryPolicy::new(10_000, 10_000, 10_000_000, 10_000_000),
        effects,
        vertices,
        0,
    )
}
fn int(value: i64) -> GraphValue {
    GraphValue::Scalar(CanonicalScalar::Int(value))
}
fn null() -> GraphValue {
    GraphValue::Scalar(CanonicalScalar::Null)
}
fn text(value: &str) -> GraphValue {
    GraphValue::Scalar(CanonicalScalar::ucs_basic_text(value).unwrap())
}
fn list(values: Vec<GraphValue>) -> GraphValue {
    GraphValue::List(values.into_boxed_slice())
}
fn object(entries: Vec<(&str, GraphValue)>) -> GraphValue {
    GraphValue::map(
        entries
            .into_iter()
            .map(|(name, value)| (name.into(), value))
            .collect(),
    )
    .unwrap()
}
fn args(values: Vec<GraphValue>) -> GqlParameters {
    GqlParameters::new().with_list("rows", values).unwrap()
}
fn no_allocation(_: GraphWriteIdentityRequest) -> Result<ElementId, Infallible> {
    panic!("this MATCH mutation cannot allocate a graph identity")
}
fn staged(result: QueryResult, statements: usize) {
    let QueryResult::Write {
        receipt,
        completion,
    } = result
    else {
        panic!("no-RETURN write must keep its ordinary program receipt")
    };
    assert!(completion.is_none(), "staging is not durability");
    assert_eq!(receipt.stats().completed_statements, statements);
}

#[test]
fn row_membership_updates_select_each_matching_vertex_once_per_group() {
    let ((), report) = run_async_under_lab(0x7363_2b17, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(R);
        for id in 1..=3 {
            seed.create_vertex(
                VId(id),
                vec![ENTITY],
                vec![
                    (ID, CanonicalScalar::Int(id as i64)),
                    (P, CanonicalScalar::Int(0)),
                ],
            );
        }
        db.write(&commit, seed).await.unwrap();
        let input = args(vec![
            list(vec![int(1), int(1), int(2), null()]),
            list(vec![]),
            list(vec![int(2)]),
        ]);
        let mut txn = db.begin(&contexts.txn()).unwrap();
        txn.query_write(
            &mut db,
            &contexts.query(),
            "UNWIND $rows AS ids MATCH (n:Entity) WHERE n.id IN ids SET n.p=n.p+1",
            &input,
            symbols,
            R,
            policy(100, 0),
            no_allocation,
        )
        .unwrap();
        txn.finish(&mut db, &commit).await.unwrap();
        let vertices = db.vertices().unwrap();
        for (id, count) in [(1, 1), (2, 2), (3, 0)] {
            let vertex = vertices
                .iter()
                .find(|vertex| vertex.vid == VId(id))
                .unwrap();
            assert!(
                vertex
                    .props
                    .contains(&(P, CanonicalScalar::Int(count).into()))
            );
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn rekey_and_label_feedback_freeze_while_cascades_refuse_and_disjoint_updates_commit() {
    let ((), report) = run_async_under_lab(0x7363_6122, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let txcx = contexts.txn();
        let vfs = MemVfs::new().unwrap();
        let path = vfs.database_dir();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
            .await
            .unwrap();
        let mut seed = WriteBatch::new(R);
        for id in 1..=2 {
            seed.create_vertex(
                VId(id),
                vec![ENTITY],
                vec![
                    (ID, CanonicalScalar::Int(id as i64)),
                    (P, CanonicalScalar::Int(10)),
                ],
            );
        }
        seed.add_edge(EId(1), VId(1), VId(2), vec![]);
        seed.add_edge(EId(2), VId(2), VId(1), vec![]);
        db.write(&commit, seed).await.unwrap();
        let mut txn = db.begin(&txcx).unwrap();
        let mut prefix = WriteBatch::new(R);
        prefix.create_vertex(VId(99), vec![], vec![]);
        txn.write(&mut db, prefix).unwrap();
        txn.savepoint(&db, "entry").unwrap();
        let digest = txn.staged_effect_digest().unwrap();
        for replacements in [[2, 3], [2, 1]] {
            let input = args(vec![
                object(vec![("a", int(1)), ("b", int(replacements[0]))]),
                object(vec![("a", int(2)), ("b", int(replacements[1]))]),
            ]);
            for remove_label in [false, true] {
                let tail = if remove_label {
                    "MATCH (n:Entity {id:row.a}) REMOVE n:Entity"
                } else {
                    "MATCH (n:Entity {id:row.a}) SET n.id=row.b"
                };
                staged(
                    txn.query_write(
                        &mut db,
                        &cx,
                        &format!("UNWIND $rows AS row {tail}"),
                        &input,
                        symbols,
                        R,
                        policy(20, 0),
                        no_allocation,
                    )
                    .unwrap(),
                    2,
                );
                for (index, replacement) in replacements.into_iter().enumerate() {
                    let id = index as u128 + 1;
                    let vertex = txn.vertex(&db, VId(id)).unwrap().unwrap();
                    assert_eq!(
                        vertex.labels,
                        if remove_label { vec![] } else { vec![ENTITY] }
                    );
                    assert_eq!(
                        vertex.props,
                        [
                            (
                                ID,
                                CanonicalScalar::Int(if remove_label {
                                    id as i64
                                } else {
                                    replacement
                                })
                                .into()
                            ),
                            (P, CanonicalScalar::Int(10).into()),
                        ]
                    );
                }
                txn.rollback_to_savepoint(&db, "entry").unwrap();
                assert_eq!(txn.staged_effect_digest().unwrap(), digest);
            }
            for tail in [
                "MATCH (n:Entity {id:row.a})-[:R]->(m) DETACH DELETE n",
                "MATCH (n:Entity {id:row.a}), (anchor:Entity {id:1}) DETACH DELETE n",
            ] {
                let error = txn
                    .query_write(
                        &mut db,
                        &cx,
                        &format!("UNWIND $rows AS row {tail}"),
                        &input,
                        symbols,
                        R,
                        policy(20, 0),
                        no_allocation,
                    )
                    .unwrap_err();
                assert!(
                    matches!(
                        error,
                        QueryWriteError::UnwindBinding(GraphUnwindWriteError::RowFeedsLaterMatch {
                            statement: 0
                        })
                    ),
                    "{tail}: {error:?}"
                );
                assert_eq!(txn.staged_effect_digest().unwrap(), digest);
                assert_eq!(db.frontier().unwrap(), CommitSeq(1));
            }
        }
        for id in 1..=2 {
            let vertex = txn.vertex(&db, VId(id)).unwrap().unwrap();
            assert_eq!(vertex.labels, [ENTITY]);
            assert_eq!(
                vertex.props,
                [
                    (ID, CanonicalScalar::Int(id as i64).into()),
                    (P, CanonicalScalar::Int(10).into())
                ]
            );
        }
        assert_eq!(txn.edges(&db).unwrap().len(), 2);

        let input = args(vec![
            object(vec![("a", int(1)), ("b", int(20))]),
            object(vec![("a", int(2)), ("b", int(30))]),
        ]);
        staged(
            txn.query_write(
                &mut db,
                &cx,
                "UNWIND $rows AS row MATCH (n:Entity {id:row.a}) SET n.p=row.b",
                &input,
                symbols,
                R,
                policy(2, 0),
                no_allocation,
            )
            .unwrap(),
            2,
        );
        staged(
            txn.query_write(
                &mut db,
                &cx,
                "UNWIND $rows AS row MATCH (n:Entity {id:row.a}) SET n.id=row.b",
                &args(vec![object(vec![("a", int(1)), ("b", int(5))])]),
                symbols,
                R,
                policy(1, 0),
                no_allocation,
            )
            .unwrap(),
            1,
        );
        assert_eq!(
            txn.finish(&mut db, &commit).await.unwrap(),
            EmbeddedTxnCompletion::WriteCommitted {
                commit_seq: CommitSeq(2)
            }
        );
        drop(db);
        let db = Database::open_with_vfs(&commit, vfs, &path, keys())
            .await
            .unwrap();
        assert_eq!(db.frontier().unwrap(), CommitSeq(2));
        assert_eq!(db.vertices().unwrap().len(), 3);
        assert_eq!(db.edges().unwrap().len(), 2);
        for (id, key, value) in [(1, 5, 20), (2, 2, 30)] {
            assert_eq!(
                db.vertex(VId(id)).unwrap().unwrap().props,
                [
                    (ID, CanonicalScalar::Int(key).into()),
                    (P, CanonicalScalar::Int(value).into())
                ]
            );
        }
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn collection_rekeys_freeze_entry_matches_preserve_errors_and_survive_reopen() {
    let ((), report) =
        run_async_under_lab(0x7363_6141, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let (cx, commit, txcx) = (contexts.query(), contexts.commit(), contexts.txn());
            let vfs = MemVfs::new().unwrap();
            let path = vfs.database_dir();
            let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
                .await
                .unwrap();
            let mut seed = WriteBatch::new(R);
            for id in 1..=2 {
                seed.create_vertex(
                    VId(id),
                    vec![ENTITY],
                    vec![
                        (ID, CanonicalScalar::Int(id as i64)),
                        (P, CanonicalScalar::Int(0)),
                    ],
                );
            }
            for id in 1..=2 {
                seed.add_edge(
                    EId(id),
                    VId(id),
                    VId(3 - id),
                    vec![
                        (ID, CanonicalScalar::Int(id as i64)),
                        (P, CanonicalScalar::Int(0)),
                    ],
                );
            }
            db.write(&commit, seed).await.unwrap();
            let input = args(vec![
                object(vec![("a", int(1)), ("b", int(2))]),
                object(vec![("a", int(2)), ("b", int(1))]),
                object(vec![("a", int(1)), ("b", int(3))]),
            ]);
            let expected = |a, b| {
                list(vec![int(a + 10), int(b + 10)])
                    .to_property_value()
                    .unwrap()
            };
            let mut txn = db.begin(&txcx).unwrap();
            txn.savepoint(&db, "entry").unwrap();
            let entry = txn.staged_effect_digest().unwrap();
            let vertex_statement = "UNWIND $rows AS row MATCH (n:Entity {id:row.a}) \
            SET n.id=row.b, n.p=[x IN [row.a,row.b] | x + 10]";
            for (statement, vertices, edges) in [
                (vertex_statement, true, false),
                (
                    "UNWIND $rows AS row MATCH (a)-[e:R {id:row.a}]->(b) \
             SET e.id=row.b, e.p=[x IN [row.a,row.b] | x + 10]",
                    false,
                    true,
                ),
                (
                    "UNWIND $rows AS row MATCH (a:Entity {id:row.a})-[e:R]->(b) \
             SET a.id=row.b, e.p=[x IN [row.a,row.b] | x + 10]",
                    true,
                    true,
                ),
            ] {
                staged(
                    txn.query_write(
                        &mut db,
                        &cx,
                        statement,
                        &input,
                        symbols,
                        R,
                        policy(6, 0),
                        no_allocation,
                    )
                    .unwrap_or_else(|error| panic!("{statement}: {error:?}")),
                    3,
                );
                // The third row still addresses original id=1, not the element
                // that acquired that key in the second row. Last input wins only
                // on that original identity; the swapped pair never collapses.
                for (id, before, after) in [(1, 1, 3), (2, 2, 1)] {
                    let vertex = txn.vertex(&db, VId(id)).unwrap().unwrap();
                    assert_eq!(
                        vertex.props[0].1,
                        CanonicalScalar::Int(if vertices { after } else { before }).into()
                    );
                    if vertices && !edges {
                        assert_eq!(vertex.props[1].1, expected(before, after));
                    }
                    let edge = txn.edge(&db, EId(id)).unwrap().unwrap();
                    if edges {
                        assert_eq!(edge.props[1].1, expected(before, after));
                        assert_eq!(
                            edge.props[0].1,
                            CanonicalScalar::Int(if vertices { before } else { after }).into()
                        );
                    }
                }
                txn.rollback_to_savepoint(&db, "entry").unwrap();
                assert_eq!(txn.staged_effect_digest().unwrap(), entry);
            }

            let failed = args(vec![
                object(vec![("a", int(1)), ("b", int(2))]),
                object(vec![("a", int(2)), ("b", int(0))]),
            ]);
            assert!(txn.query_write(
            &mut db, &cx,
            "UNWIND $rows AS row MATCH (n:Entity {id:row.a}) SET n.id=row.b, n.p=[10 / row.b]",
            &failed, symbols, R, policy(4, 0), no_allocation,
        ).is_err());
            assert_eq!(
                txn.staged_effect_digest().unwrap(),
                entry,
                "a later collection expression failure stages nothing"
            );
            assert_eq!(db.frontier().unwrap(), CommitSeq(1));

            staged(
                txn.query_write(
                    &mut db,
                    &cx,
                    vertex_statement,
                    &input,
                    symbols,
                    R,
                    policy(6, 0),
                    no_allocation,
                )
                .unwrap(),
                3,
            );
            txn.finish(&mut db, &commit).await.unwrap();
            drop(db);
            let db = Database::open_with_vfs(&commit, vfs, &path, keys())
                .await
                .unwrap();
            for (id, before, after) in [(1, 1, 3), (2, 2, 1)] {
                assert_eq!(
                    db.vertex(VId(id)).unwrap().unwrap().props,
                    [
                        (ID, CanonicalScalar::Int(after).into()),
                        (P, expected(before, after)),
                    ]
                );
            }
            assert_eq!(db.frontier().unwrap(), CommitSeq(2));
            assert_eq!(txcx.outstanding_obligations(), 0);
        });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn relationship_rekey_batches_match_entry_edge_oracle_and_preserve_rollback_and_reopen() {
    let ((), report) = run_async_under_lab(0x7363_6131, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let txcx = contexts.txn();
        let vfs = MemVfs::new().unwrap();
        let path = vfs.database_dir();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
            .await
            .unwrap();
        let edge_ids = [EId(1), EId((1_u128 << 100) + 1), EId(3), EId(4)];
        let entry_keys = [1_i64, 1, 2, 3];
        let mut seed = WriteBatch::new(R);
        seed.create_vertex(VId(1), vec![ENTITY], vec![]);
        seed.create_vertex(VId(2), vec![ENTITY], vec![]);
        for (eid, key) in edge_ids[..3].iter().zip(entry_keys) {
            seed.add_edge(
                *eid,
                VId(1),
                if key == 2 { VId(1) } else { VId(2) },
                vec![
                    (ID, CanonicalScalar::Int(key)),
                    (P, CanonicalScalar::Int(0)),
                ],
            );
        }
        db.write(&commit, seed).await.unwrap();
        let mut txn = db.begin(&txcx).unwrap();
        let mut prefix = WriteBatch::new(R);
        prefix.add_edge(
            edge_ids[3],
            VId(2),
            VId(1),
            vec![(ID, CanonicalScalar::Int(3)), (P, CanonicalScalar::Int(0))],
        );
        txn.write(&mut db, prefix).unwrap();
        txn.savepoint(&db, "edge-entry").unwrap();
        let entry_digest = txn.staged_effect_digest().unwrap();
        let cases = [
            [(1, 2), (2, 1)], // swap, including parallel identities
            [(1, 2), (2, 3)], // earlier writes must not become later matches
            [(1, 2), (1, 9)], // a repeated input still matches the entry key
            [(2, 3), (3, 4)], // the staged edge belongs to the frozen entry
            [(9, 1), (1, 7)], // an empty first selection retains row coordinates
            [(3, 1), (1, 3)],
        ];
        for pattern in ["(a)-[e:R]->(b)", "(a)<-[e:R]-(b)", "(a)-[e:R]-(b)"] {
            let text = format!(
                "UNWIND $rows AS row MATCH {pattern} WHERE e.id=row.a \
                 SET e.id=row.b, e.p=row.b"
            );
            for rows in cases {
                let input = args(
                    rows.iter()
                        .map(|&(a, b)| object(vec![("a", int(a)), ("b", int(b))]))
                        .collect(),
                );
                let mut expected = entry_keys.map(|key| (key, 0_i64));
                let mut expected_steps = Vec::new();
                // Independent clause-at-a-time oracle: every input selects
                // from immutable raw edge keys, then updates in input order.
                for (a, b) in rows {
                    let mut touched = Vec::new();
                    for index in 0..edge_ids.len() {
                        if entry_keys[index] == a {
                            expected[index] = (b, b);
                            touched.push(edge_ids[index]);
                        }
                    }
                    touched.sort_unstable();
                    expected_steps.push(touched);
                }
                let result = txn
                    .query_write(
                        &mut db,
                        &cx,
                        &text,
                        &input,
                        symbols,
                        R,
                        policy(20, 0),
                        no_allocation,
                    )
                    .unwrap();
                let QueryResult::Write {
                    receipt,
                    completion,
                } = result
                else {
                    panic!("write receipt")
                };
                assert!(completion.is_none());
                assert_eq!(receipt.stats().completed_statements, rows.len());
                assert_eq!(receipt.stats().target_vertex_visits, 0);
                for (step, expected) in receipt.steps().iter().zip(expected_steps) {
                    let fgdb_gql::GraphWriteStepReceipt::Mutation { targets, edges } = step else {
                        panic!("mutation receipt")
                    };
                    assert!(targets.is_empty());
                    assert_eq!(*edges, expected, "{text}: {rows:?}");
                }
                for (eid, (key, value)) in edge_ids.into_iter().zip(expected) {
                    assert_eq!(
                        txn.edge(&db, eid).unwrap().unwrap().props,
                        vec![
                            (ID, CanonicalScalar::Int(key).into()),
                            (P, CanonicalScalar::Int(value).into()),
                        ],
                        "{text}: {rows:?}, {eid:?}"
                    );
                }
                txn.rollback_to_savepoint(&db, "edge-entry").unwrap();
                assert_eq!(txn.staged_effect_digest().unwrap(), entry_digest);
            }
        }
        // Graph-reading RHS feedback is refused until current-row RHS
        // evaluation is supported over the frozen selection identities.
        for tail in ["SET e.id=row.b, e.p=e.id+10", "SET e.id=e.id+row.b"] {
            let error = txn
                .query_write(
                    &mut db,
                    &cx,
                    &format!("UNWIND $rows AS row MATCH (a)-[e:R]->(b) WHERE e.id=row.a {tail}"),
                    &args(vec![
                        object(vec![("a", int(1)), ("b", int(3))]),
                        object(vec![("a", int(1)), ("b", int(2))]),
                    ]),
                    symbols,
                    R,
                    policy(20, 0),
                    no_allocation,
                )
                .unwrap_err();
            assert!(
                matches!(
                    error,
                    QueryWriteError::UnwindBinding(GraphUnwindWriteError::RowFeedsLaterMatch {
                        statement: 0
                    })
                ),
                "{error:?}"
            );
            assert_eq!(txn.staged_effect_digest().unwrap(), entry_digest);
        }
        // The first proposal uses four effects for two parallel identities;
        // the next row exceeds the shared allowance of five. No proposal or
        // receipt may escape the program workspace on that later failure.
        // Parameter-only arithmetic remains admissible and must preserve the
        // late division-by-zero error too; it is not evaluated during binding.
        for (tail, effects) in [
            ("SET e.id=row.b, e.p=row.b", 5),
            ("SET e.id=row.b, e.p=10/(row.b-2)", 20),
        ] {
            let error = txn
                .query_write(
                    &mut db,
                    &cx,
                    &format!("UNWIND $rows AS row MATCH (a)-[e:R]->(b) WHERE e.id=row.a {tail}"),
                    &args(vec![
                        object(vec![("a", int(1)), ("b", int(3))]),
                        object(vec![("a", int(2)), ("b", int(2))]),
                    ]),
                    symbols,
                    R,
                    policy(effects, 0),
                    no_allocation,
                )
                .unwrap_err();
            assert!(
                matches!(error, QueryWriteError::Execute(_)),
                "{tail}: {error:?}"
            );
            assert_eq!(txn.staged_effect_digest().unwrap(), entry_digest);
        }
        staged(
            txn.query_write(
                &mut db,
                &cx,
                "UNWIND $rows AS row MATCH (a)-[e:R]->(b) WHERE e.id=row.a SET e.id=row.b",
                &args(vec![
                    object(vec![("a", int(1)), ("b", int(2))]),
                    object(vec![("a", int(2)), ("b", int(1))]),
                ]),
                symbols,
                R,
                policy(20, 0),
                no_allocation,
            )
            .unwrap(),
            2,
        );
        // The staged view keeps each rekeyed edge's creation and stamps the
        // created one at the basis; the commit retires every updated version
        // and creates its successor at the commit sequence, so the committed
        // records are the staged ones restamped.
        let mut expected = txn.edges(&db).unwrap();
        let EmbeddedTxnCompletion::WriteCommitted { commit_seq } =
            txn.finish(&mut db, &commit).await.unwrap()
        else {
            panic!("a write completion");
        };
        assert_eq!(commit_seq, CommitSeq(2));
        // EId(4) created; EId(1), EId(2^100+1) and EId(3) rekeyed.
        assert_eq!(expected.len(), 4);
        for record in &mut expected {
            assert_eq!(record.entry.created_at, CommitSeq(1));
            record.entry.created_at = commit_seq;
        }
        assert_eq!(db.edges().unwrap(), expected);
        let seq = db.frontier().unwrap();
        db.compact(&commit).await.unwrap();
        drop(db);
        let reopened = Database::open_with_vfs(&commit, vfs, &path, keys())
            .await
            .unwrap();
        assert_eq!(reopened.frontier().unwrap(), seq);
        assert_eq!(reopened.edges().unwrap(), expected);
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn compound_and_edge_filtered_disjoint_batches_preserve_values_and_commit_together() {
    let ((), report) = run_async_under_lab(0x7363_6123, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let txcx = contexts.txn();
        let vfs = MemVfs::new().unwrap();
        let path = vfs.database_dir();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
            .await
            .unwrap();
        let mut seed = WriteBatch::new(R);
        for (id, p) in [(1, 10), (2, 0)] {
            seed.create_vertex(
                VId(id),
                vec![ENTITY],
                vec![
                    (ID, CanonicalScalar::Int(id as i64)),
                    (P, CanonicalScalar::Int(p)),
                ],
            );
        }
        for (id, source, destination, p) in [(1, 1, 2, 50), (2, 2, 1, 60)] {
            seed.add_edge(
                EId(id),
                VId(source),
                VId(destination),
                vec![
                    (ID, CanonicalScalar::Int(id as i64)),
                    (P, CanonicalScalar::Int(p)),
                ],
            );
        }
        db.write(&commit, seed).await.unwrap();
        let mut txn = db.begin(&txcx).unwrap();
        let mut prefix = WriteBatch::new(R);
        prefix.create_vertex(VId(99), vec![], vec![]);
        txn.write(&mut db, prefix).unwrap();

        for (tail, values) in [
            (
                "MATCH (n:Entity) WHERE n.id=row.id OR n.p=0 SET n.name='changed'",
                [(1, 0), (2, 0)],
            ),
            (
                "MATCH (n:Entity) WHERE abs(n.id)=row.id OR n.id=0 SET n.p=n.p+row.p",
                [(1, 2), (1, 3)],
            ),
            (
                "MATCH (a:Entity)-[e:R]->(b) WHERE e.id=row.id SET a.id=row.p",
                [(1, 11), (2, 12)],
            ),
            (
                "MATCH (a:Entity)-[e:R {id:row.id}]->(b) SET a.p=coalesce(a.p,0)+row.p",
                [(1, 100), (2, 200)],
            ),
            (
                "MATCH (a:Entity {id:row.id})-[e:R]->(b) SET e += {id:row.p}",
                [(11, 101), (12, 102)],
            ),
        ] {
            let input = args(
                values
                    .into_iter()
                    .map(|(id, p)| object(vec![("id", int(id)), ("p", int(p))]))
                    .collect(),
            );
            let frozen = input.canonical_bytes();
            staged(
                txn.query_write(
                    &mut db,
                    &cx,
                    &format!("UNWIND $rows AS row {tail}"),
                    &input,
                    symbols,
                    R,
                    policy(16, 0),
                    no_allocation,
                )
                .unwrap_or_else(|error| panic!("{tail}: {error:?}")),
                2,
            );
            assert_eq!(input.canonical_bytes(), frozen);
            assert_eq!(db.frontier().unwrap(), CommitSeq(1));
        }

        // Feedback on an edge key now freezes the whole input. All these
        // spellings produce 102/103, then rollback keeps the successful prefix.
        let digest = txn.staged_effect_digest().unwrap();
        txn.savepoint(&db, "edge-feedback").unwrap();
        let input = args(vec![
            object(vec![("id", int(101)), ("p", int(102))]),
            object(vec![("id", int(102)), ("p", int(103))]),
        ]);
        for tail in [
            "MATCH (a:Entity)-[e:R]->(b) WHERE e.id=row.id OR e.p=0 SET e.id=row.p",
            "MATCH (a:Entity)-[e:R {id:row.id}]->(b) SET e += {id:row.p}",
            "MATCH (a:Entity)-[e:R]->(b) WHERE abs(e.id)=row.id SET e.id=row.p",
        ] {
            staged(
                txn.query_write(
                    &mut db,
                    &cx,
                    &format!("UNWIND $rows AS row {tail}"),
                    &input,
                    symbols,
                    R,
                    policy(16, 0),
                    no_allocation,
                )
                .unwrap(),
                2,
            );
            for (id, key, p) in [(1, 102, 50), (2, 103, 60)] {
                assert_eq!(
                    txn.edge(&db, EId(id)).unwrap().unwrap().props,
                    [
                        (ID, CanonicalScalar::Int(key).into()),
                        (P, CanonicalScalar::Int(p).into()),
                    ]
                );
            }
            txn.rollback_to_savepoint(&db, "edge-feedback").unwrap();
            assert_eq!(txn.staged_effect_digest().unwrap(), digest);
            assert_eq!(db.frontier().unwrap(), CommitSeq(1));
        }
        assert_eq!(
            txn.finish(&mut db, &commit).await.unwrap(),
            EmbeddedTxnCompletion::WriteCommitted {
                commit_seq: CommitSeq(2)
            }
        );
        drop(db);
        let db = Database::open_with_vfs(&commit, vfs, &path, keys())
            .await
            .unwrap();
        assert_eq!(db.frontier().unwrap(), CommitSeq(2));
        assert_eq!(db.vertices().unwrap().len(), 3);
        assert!(db.vertex(VId(99)).unwrap().is_some());
        for (id, key, p) in [(1, 11, 115), (2, 12, 200)] {
            assert_eq!(
                db.vertex(VId(id)).unwrap().unwrap().props,
                [
                    (ID, CanonicalScalar::Int(key).into()),
                    (P, CanonicalScalar::Int(p).into()),
                    (
                        NAME,
                        CanonicalScalar::ucs_basic_text("changed").unwrap().into()
                    ),
                ]
            );
        }
        assert_eq!(db.edges().unwrap().len(), 2);
        for (id, key, p) in [(1, 101, 50), (2, 102, 60)] {
            assert_eq!(
                db.edge(EId(id)).unwrap().unwrap().props,
                [
                    (ID, CanonicalScalar::Int(key).into()),
                    (P, CanonicalScalar::Int(p).into()),
                ]
            );
        }
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn scalar_upserts_matrix_updates_and_correlated_tags_publish_one_durable_commit() {
    let ((), report) = run_async_under_lab(0x7363_6101, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let txcx = contexts.txn();
        let vfs = MemVfs::new().unwrap();
        let path = vfs.database_dir();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
            .await
            .unwrap();
        let mut txn = db.begin(&txcx).unwrap();
        let issued = AtomicU64::new(0);
        let input = args(vec![int(2), int(1), int(2)]);
        let frozen = input.canonical_bytes();
        staged(
            txn.query_write(
                &mut db,
                &cx,
                UPSERT,
                &input,
                symbols,
                R,
                policy(10, 2),
                |request| {
                    assert!(
                        request.statement < 2,
                        "the third record reuses the first vertex"
                    );
                    assert!(matches!(
                        request.request,
                        GraphInsertRequest::Vertex { row: 0, vertex: 0 }
                    ));
                    let offset = issued.fetch_add(1, Ordering::Relaxed);
                    Ok::<_, Infallible>(ElementId::Vertex(VId(u128::MAX - u128::from(offset))))
                },
            )
            .unwrap(),
            3,
        );
        assert_eq!(issued.load(Ordering::Relaxed), 2);
        assert_eq!(input.canonical_bytes(), frozen);
        assert_eq!(
            txn.vertex(&db, VId(u128::MAX)).unwrap().unwrap().props,
            vec![
                (ID, CanonicalScalar::Int(2).into()),
                (P, CanonicalScalar::Int(2).into())
            ]
        );
        assert_eq!(
            txn.vertex(&db, VId(u128::MAX - 1)).unwrap().unwrap().props,
            vec![
                (ID, CanonicalScalar::Int(1).into()),
                (P, CanonicalScalar::Int(1).into())
            ]
        );

        let matrix = args(vec![
            list(vec![int(1), int(1)]),
            list(vec![]),
            list(vec![int(2)]),
        ])
        .with_int64("step", 1)
        .unwrap();
        staged(
            txn.query_write(
                &mut db,
                &cx,
                "UNWIND $rows AS group UNWIND group AS x MATCH (n:Entity {id:x}) SET n.p=n.p+$step",
                &matrix,
                symbols,
                R,
                policy(3, 0),
                no_allocation,
            )
            .unwrap(),
            3,
        );
        let final_name = "second; 'quoted' $aa\nnext";
        let tags = args(vec![
            object(vec![
                ("id", int(1)),
                ("tags", list(vec![text("first"), text(final_name)])),
            ]),
            object(vec![
                ("id", int(2)),
                ("tags", list(vec![null(), text("two")])),
            ]),
        ]);
        staged(txn.query_write(&mut db, &cx,
            "UNWIND $rows AS row UNWIND row.tags AS tag MATCH (n:Entity {id:row.id}) SET n.name=tag",
            &tags, symbols, R, policy(4, 0), no_allocation).unwrap(), 4);
        assert!(
            db.vertices().unwrap().is_empty(),
            "no item publishes its own commit"
        );
        assert_eq!(db.frontier().unwrap(), CommitSeq(0));
        for (vertex, id, name) in [(u128::MAX, 2, "two"), (u128::MAX - 1, 1, final_name)] {
            assert_eq!(
                txn.vertex(&db, VId(vertex)).unwrap().unwrap().props,
                vec![
                    (ID, CanonicalScalar::Int(id).into()),
                    (P, CanonicalScalar::Int(3).into()),
                    (NAME, CanonicalScalar::ucs_basic_text(name).unwrap().into())
                ]
            );
        }
        assert!(matches!(
            txn.finish(&mut db, &commit).await.unwrap(),
            EmbeddedTxnCompletion::WriteCommitted {
                commit_seq: CommitSeq(1)
            }
        ));
        assert_eq!(db.delta_since(CommitSeq(0)).unwrap().count(), 1);
        assert_eq!(txcx.outstanding_obligations(), 0);
        db.compact(&commit).await.unwrap();
        drop(db);
        let db = Database::open_with_vfs(&commit, vfs, &path, keys())
            .await
            .unwrap();
        assert_eq!(db.frontier().unwrap(), CommitSeq(1));
        assert_eq!(db.vertices().unwrap().len(), 2);
        for (vertex, id, name) in [(u128::MAX, 2, "two"), (u128::MAX - 1, 1, final_name)] {
            assert_eq!(
                db.vertex(VId(vertex)).unwrap().unwrap().props,
                vec![
                    (ID, CanonicalScalar::Int(id).into()),
                    (P, CanonicalScalar::Int(3).into()),
                    (NAME, CanonicalScalar::ucs_basic_text(name).unwrap().into())
                ]
            );
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn a_late_scalar_execution_failure_restores_the_outer_prefix_and_original_record_location() {
    let ((), report) = run_async_under_lab(0x7363_6102, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let txcx = contexts.txn();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(R);
        seed.create_vertex(
            VId(1),
            vec![ENTITY],
            vec![(ID, CanonicalScalar::Int(1)), (P, CanonicalScalar::Int(10))],
        );
        db.write(&commit, seed).await.unwrap();
        let mut txn = db.begin(&txcx).unwrap();
        let mut prefix = WriteBatch::new(R);
        prefix.set_vertex_property(VId(1), P, Some(CanonicalScalar::Int(77)));
        txn.write(&mut db, prefix).unwrap();
        let digest = txn.staged_effect_digest().unwrap();
        let query = "UNWIND /* é */ $rows AS x MATCH (n:Entity {id:$target}) SET n.p=100/x;";
        let invalid = args(vec![int(2), int(0)]).with_int64("target", 1).unwrap();
        let error = txn
            .query_write(
                &mut db,
                &cx,
                query,
                &invalid,
                symbols,
                R,
                policy(2, 0),
                no_allocation,
            )
            .unwrap_err();
        let QueryWriteError::Execute(GraphWriteScriptExecutionError::BatchProgram {
            location: Some(location),
            ..
        }) = error
        else {
            panic!("wrong execution error: {error:?}")
        };
        assert_eq!(location.argument_set, 1);
        assert_eq!(location.statement, 0);
        assert_eq!(location.span, 0..query.find(';').unwrap());
        assert_eq!(txn.staged_effect_digest().unwrap(), digest);
        assert_eq!(
            txn.vertex(&db, VId(1)).unwrap().unwrap().props,
            vec![
                (ID, CanonicalScalar::Int(1).into()),
                (P, CanonicalScalar::Int(77).into())
            ]
        );
        assert_eq!(
            db.vertex(VId(1)).unwrap().unwrap().props,
            vec![
                (ID, CanonicalScalar::Int(1).into()),
                (P, CanonicalScalar::Int(10).into())
            ]
        );
        assert_eq!(db.frontier().unwrap(), CommitSeq(1));
        txn.finish(&mut db, &commit).await.unwrap();
        assert_eq!(db.frontier().unwrap(), CommitSeq(2));
        assert_eq!(txcx.outstanding_obligations(), 0);

        // The autocommit facade likewise cannot publish its successful first
        // item when the next item fails. Its private obligation is discharged.
        let error = db
            .query_write(
                &txcx,
                &cx,
                &commit,
                query,
                &invalid,
                symbols,
                R,
                policy(2, 0),
                no_allocation,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, QueryWriteError::Execute(GraphWriteScriptExecutionError::BatchProgram {
            location: Some(location), ..
        }) if location.argument_set == 1 && location.span == (0..query.find(';').unwrap()))
        );
        assert_eq!(db.frontier().unwrap(), CommitSeq(2));
        assert_eq!(
            db.vertex(VId(1)).unwrap().unwrap().props,
            vec![
                (ID, CanonicalScalar::Int(1).into()),
                (P, CanonicalScalar::Int(77).into())
            ]
        );
        assert_eq!(txcx.outstanding_obligations(), 0);
        let valid = args(vec![int(4), int(5)]).with_int64("target", 1).unwrap();
        let result = db
            .query_write(
                &txcx,
                &cx,
                &commit,
                query,
                &valid,
                symbols,
                R,
                policy(2, 0),
                no_allocation,
            )
            .await
            .unwrap();
        assert!(matches!(
            result,
            QueryResult::Write {
                completion: Some(EmbeddedTxnCompletion::WriteCommitted {
                    commit_seq: CommitSeq(3)
                }),
                ..
            }
        ));
        assert_eq!(
            db.vertex(VId(1)).unwrap().unwrap().props,
            vec![
                (ID, CanonicalScalar::Int(1).into()),
                (P, CanonicalScalar::Int(20).into())
            ]
        );
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

/// fgdb-0s2pq: chained writes over a parameter UNWIND, the bulk ingest idiom
/// `UNWIND $rows AS row MERGE (a {id: row.a}) MERGE (b {id: row.b}) MERGE
/// (a)-[:R]->(b)`, run as one chain over the parameter's rows; a single MERGE
/// stays the batch writer's. A rerun merges onto the same graph.
#[test]
fn a_parameter_unwind_heads_a_chain_of_merges() {
    let ((), report) = run_async_under_lab(0x7363_6104, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let txcx = contexts.txn();
        let vfs = MemVfs::new().unwrap();
        let path = vfs.database_dir();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
            .await
            .unwrap();
        let input = args(vec![
            object(vec![("a", int(1)), ("b", int(2))]),
            object(vec![("a", int(2)), ("b", int(3))]),
        ]);
        let issued = AtomicU64::new(0);
        for _ in 0..2 {
            let mut txn = db.begin(&txcx).unwrap();
            let result = txn
                .query_write(
                    &mut db,
                    &cx,
                    "UNWIND $rows AS row MERGE (a:Entity {id: row.a}) \
                     MERGE (b:Entity {id: row.b}) MERGE (a)-[:R]->(b)",
                    &input,
                    symbols,
                    R,
                    GraphWriteProgramPolicy::new(
                        GqlQueryPolicy::new(10_000, 10_000, 10_000_000, 10_000_000),
                        100,
                        10,
                        10,
                    ),
                    |request| {
                        let next = u128::from(issued.fetch_add(1, Ordering::Relaxed)) + 1;
                        Ok::<_, Infallible>(match request.request {
                            GraphInsertRequest::Vertex { .. } => ElementId::Vertex(VId(next)),
                            GraphInsertRequest::Edge { .. } => {
                                ElementId::Edge(fgdb_types::EId(next))
                            }
                        })
                    },
                )
                .unwrap();
            assert!(matches!(result, QueryResult::Write { .. }));
            txn.finish(&mut db, &commit).await.unwrap();
            // Ids 1, 2 and 3 once each, and the pairs 1->2 and 2->3.
            let vertices = db.vertices().unwrap();
            assert_eq!(vertices.len(), 3);
            assert_eq!(db.edges().unwrap().len(), 2);
            let ids: Vec<_> = vertices
                .iter()
                .flat_map(|vertex| vertex.props.iter())
                .filter(|(key, _)| *key == ID)
                .map(|(_, value)| value.clone())
                .collect();
            for id in 1..=3 {
                let id: fgdb_types::CanonicalPropertyValue = CanonicalScalar::Int(id).into();
                assert!(ids.contains(&id), "vertex id {id:?}");
            }
        }
        // Five identities: three vertices and two edges, none on the rerun.
        assert_eq!(issued.load(Ordering::Relaxed), 5);
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

/// fgdb-0s2pq: a bulk upsert that returns rows, `UNWIND $rows AS row MERGE
/// (n {id: row.id}) [ON CREATE SET ...] RETURN ...`. The batch writer has no
/// RETURN, so the chain runs it over the parameter's rows, as it runs the
/// literal-list spelling. Expected rows follow openCypher clause order: each
/// row merges in turn, so the second id-2 row matches the vertex the first
/// one created, and RETURN reads every row's vertex after the statement.
#[test]
fn a_parameter_unwind_merge_returns_its_rows() {
    let ((), report) = run_async_under_lab(0x7363_6105, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let txcx = contexts.txn();
        let vfs = MemVfs::new().unwrap();
        let path = vfs.database_dir();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
            .await
            .unwrap();
        let input = args(vec![
            object(vec![("id", int(1)), ("name", text("a"))]),
            object(vec![("id", int(2)), ("name", text("b"))]),
            object(vec![("id", int(2)), ("name", text("c"))]),
        ]);
        let issued = AtomicU64::new(0);
        let run = async |db: &mut Database<MemVfs>, statement: &str| {
            let mut txn = db.begin(&txcx).unwrap();
            let result = txn
                .query_write(
                    db,
                    &cx,
                    statement,
                    &input,
                    symbols,
                    R,
                    policy(100, 10),
                    |request| {
                        let next = u128::from(issued.fetch_add(1, Ordering::Relaxed)) + 1;
                        Ok::<_, Infallible>(match request.request {
                            GraphInsertRequest::Vertex { .. } => ElementId::Vertex(VId(next)),
                            GraphInsertRequest::Edge { .. } => ElementId::Edge(EId(next)),
                        })
                    },
                )
                .unwrap_or_else(|error| panic!("{statement}: {error:?}"));
            txn.finish(db, &commit).await.unwrap();
            let QueryResult::Rows { rows, .. } = result else {
                panic!("{statement}: a write RETURN returns rows")
            };
            rows.into_iter()
                .map(|row| {
                    row.into_iter()
                        .map(|cell| match cell {
                            QueryValue::Value(value) => value,
                            other => panic!("{statement}: {other:?}"),
                        })
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        };
        let created = run(
            &mut db,
            "UNWIND $rows AS row MERGE (n:Entity {id: row.id}) \
             ON CREATE SET n.name = row.name RETURN n.id AS id, n.name AS name",
        )
        .await;
        assert_eq!(
            created,
            [
                vec![int(1), text("a")],
                vec![int(2), text("b")],
                vec![int(2), text("b")],
            ]
        );
        assert_eq!(db.vertices().unwrap().len(), 2);
        assert_eq!(issued.load(Ordering::Relaxed), 2);
        // A rerun matches all three rows and creates nothing.
        let counted = run(
            &mut db,
            "UNWIND $rows AS row MERGE (n:Entity {id: row.id}) RETURN count(*) AS c",
        )
        .await;
        assert_eq!(counted, [vec![int(3)]]);
        assert_eq!(db.vertices().unwrap().len(), 2);
        assert_eq!(issued.load(Ordering::Relaxed), 2);
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

/// fgdb-0s2pq (TCK Unwind1 [6]): the ingest idiom that looks one vertex up
/// per row, merges another and links them, `UNWIND $rows AS row MATCH (y
/// {p: row.year}) MERGE (e {id: row.id}) MERGE (y)<-[:R]-(e) RETURN ...`.
/// The MATCH reads the UNWIND rows as a read does; the chain then merges per
/// row. Two rows name year 2000, so it gains two incoming edges, and a rerun
/// merges onto the same graph without a new identity.
#[test]
fn a_parameter_unwind_match_heads_a_chain_of_merges() {
    let ((), report) = run_async_under_lab(0x7363_6106, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let txcx = contexts.txn();
        let vfs = MemVfs::new().unwrap();
        let path = vfs.database_dir();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
            .await
            .unwrap();
        let rows = args(vec![
            object(vec![("year", int(2000)), ("id", int(1))]),
            object(vec![("year", int(2001)), ("id", int(2))]),
            object(vec![("year", int(2000)), ("id", int(3))]),
        ]);
        let issued = AtomicU64::new(0);
        let run = async |db: &mut Database<MemVfs>, statement: &str, input: &GqlParameters| {
            let mut txn = db.begin(&txcx).unwrap();
            let result = txn
                .query_write(
                    db,
                    &cx,
                    statement,
                    input,
                    symbols,
                    R,
                    GraphWriteProgramPolicy::new(
                        GqlQueryPolicy::new(10_000, 10_000, 10_000_000, 10_000_000),
                        100,
                        10,
                        10,
                    ),
                    |request| {
                        let next = u128::from(issued.fetch_add(1, Ordering::Relaxed)) + 1;
                        Ok::<_, Infallible>(match request.request {
                            GraphInsertRequest::Vertex { .. } => ElementId::Vertex(VId(next)),
                            GraphInsertRequest::Edge { .. } => ElementId::Edge(EId(next)),
                        })
                    },
                )
                .unwrap_or_else(|error| panic!("{statement}: {error:?}"));
            txn.finish(db, &commit).await.unwrap();
            result
        };
        let values = |result: QueryResult| {
            let QueryResult::Rows { rows, .. } = result else {
                panic!("expected rows")
            };
            rows.into_iter()
                .map(|row| {
                    row.into_iter()
                        .map(|cell| match cell {
                            QueryValue::Value(value) => value,
                            other => panic!("{other:?}"),
                        })
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        };
        run(
            &mut db,
            "CREATE (:Entity {p: 2000}), (:Entity {p: 2001})",
            &GqlParameters::new(),
        )
        .await;
        let text = "UNWIND $rows AS row MATCH (y:Entity {p: row.year}) \
                    MERGE (e:Entity {id: row.id}) MERGE (y)<-[:R]-(e) RETURN e.id AS x ORDER BY x";
        for _ in 0..2 {
            assert_eq!(
                values(run(&mut db, text, &rows).await),
                [vec![int(1)], vec![int(2)], vec![int(3)]]
            );
            // Two years, three events; e1 and e3 point at 2000, e2 at 2001.
            assert_eq!(db.vertices().unwrap().len(), 5);
            assert_eq!(db.edges().unwrap().len(), 3);
            assert_eq!(
                values(
                    db.query(
                        &cx,
                        "MATCH (e)-[:R]->(y) RETURN e.id AS event, y.p AS year ORDER BY event",
                        &GqlParameters::new(),
                        symbols,
                        GqlQueryPolicy::new(10_000, 10_000, 10_000_000, 10_000_000),
                    )
                    .unwrap()
                ),
                [
                    vec![int(1), int(2000)],
                    vec![int(2), int(2001)],
                    vec![int(3), int(2000)],
                ]
            );
        }
        // Two years, then three events and three edges; none on the rerun.
        assert_eq!(issued.load(Ordering::Relaxed), 8);
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

/// fgdb-0s2pq: an UNWIND-led MATCH mutation, `UNWIND $rows AS row MATCH (n
/// {id: row.id}) SET n.p = row.p RETURN ...`, and the RETURN-less form over a
/// literal list. The MATCH reads the UNWIND rows as a read does, the mutation
/// runs once over that relation as over a WITH row, and RETURN reads each
/// row's vertex after the write. A row whose id matches nothing has no row; a
/// vertex no row names keeps its value.
#[test]
fn an_unwind_match_mutation_reads_the_unwound_rows() {
    let ((), report) = run_async_under_lab(0x7363_6107, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let txcx = contexts.txn();
        let vfs = MemVfs::new().unwrap();
        let path = vfs.database_dir();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
            .await
            .unwrap();
        let issued = AtomicU64::new(0);
        let run = async |db: &mut Database<MemVfs>, statement: &str, input: &GqlParameters| {
            let mut txn = db.begin(&txcx).unwrap();
            let result = txn
                .query_write(
                    db,
                    &cx,
                    statement,
                    input,
                    symbols,
                    R,
                    policy(100, 10),
                    |request| {
                        let next = u128::from(issued.fetch_add(1, Ordering::Relaxed)) + 1;
                        Ok::<_, Infallible>(match request.request {
                            GraphInsertRequest::Vertex { .. } => ElementId::Vertex(VId(next)),
                            GraphInsertRequest::Edge { .. } => ElementId::Edge(EId(next)),
                        })
                    },
                )
                .unwrap_or_else(|error| panic!("{statement}: {error:?}"));
            txn.finish(db, &commit).await.unwrap();
            result
        };
        let values = |result: QueryResult| {
            let QueryResult::Rows { rows, .. } = result else {
                panic!("expected rows")
            };
            rows.into_iter()
                .map(|row| {
                    row.into_iter()
                        .map(|cell| match cell {
                            QueryValue::Value(value) => value,
                            other => panic!("{other:?}"),
                        })
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        };
        run(
            &mut db,
            "CREATE (:Entity {id: 1, p: 0}), (:Entity {id: 2, p: 0}), (:Entity {id: 3, p: 0})",
            &GqlParameters::new(),
        )
        .await;
        let input = args(vec![
            object(vec![("id", int(1)), ("p", int(10))]),
            object(vec![("id", int(3)), ("p", int(30))]),
            object(vec![("id", int(4)), ("p", int(40))]),
        ]);
        let returned = values(
            run(
                &mut db,
                "UNWIND $rows AS row MATCH (n:Entity {id: row.id}) SET n.p = row.p \
                 RETURN n.id AS id, n.p AS p",
                &input,
            )
            .await,
        );
        assert_eq!(returned.len(), 2, "{returned:?}");
        for expected in [vec![int(1), int(10)], vec![int(3), int(30)]] {
            assert!(returned.contains(&expected), "{returned:?}");
        }
        let QueryResult::Write { .. } = run(
            &mut db,
            "UNWIND [2] AS i MATCH (n:Entity {id: i}) SET n.p = i * 100",
            &GqlParameters::new(),
        )
        .await
        else {
            panic!("a RETURN-less write reports its program receipt")
        };
        assert_eq!(
            values(
                db.query(
                    &cx,
                    "MATCH (n:Entity) RETURN n.id AS id, n.p AS p ORDER BY id",
                    &GqlParameters::new(),
                    symbols,
                    GqlQueryPolicy::new(10_000, 10_000, 10_000_000, 10_000_000),
                )
                .unwrap()
            ),
            [
                vec![int(1), int(10)],
                vec![int(2), int(200)],
                vec![int(3), int(30)],
            ]
        );
        assert_eq!(issued.load(Ordering::Relaxed), 3);
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn keyed_edge_unwind_admits_only_endpoint_unions_and_pair_edges() {
    let ((), report) = run_async_under_lab(0x7363_6110, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let txcx = contexts.txn();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(R);
        for id in 1..=600_u128 {
            seed.create_vertex(
                VId(id),
                vec![ENTITY],
                vec![(ID, CanonicalScalar::Int(id as i64))],
            );
            if id > 1 {
                seed.add_edge(EId(id), VId(id - 1), VId(id), vec![]);
            }
        }
        db.write(&commit, seed).await.unwrap();
        let mut pairs = (100..110)
            .map(|id| object(vec![("a", int(id)), ("b", int(id + 100))]))
            .collect::<Vec<_>>();
        pairs.insert(1, pairs[0].clone());
        let values = args(pairs);
        let statement = "UNWIND $rows AS row \
            MATCH (a:Entity {id:row.a}), (b:Entity {id:row.b}) \
            MERGE (a)-[:R]->(b)";
        let bounded = GraphWriteProgramPolicy::new(
            GqlQueryPolicy::new(100, 100, 10_000_000, 10_000_000),
            20,
            0,
            20,
        );
        let issued = AtomicU64::new(10_000);
        let allocate = |request: GraphWriteIdentityRequest| {
            assert!(matches!(request.request, GraphInsertRequest::Edge { .. }));
            Ok::<_, Infallible>(ElementId::Edge(EId(u128::from(
                issued.fetch_add(1, Ordering::Relaxed),
            ))))
        };
        for pass in 0..2 {
            let result = db
                .query_write(
                    &txcx, &cx, &commit, statement, &values, symbols, R, bounded, allocate,
                )
                .await
                .unwrap();
            let QueryResult::Write {
                receipt,
                completion,
            } = result
            else {
                panic!("edge UNWIND keeps its ordinary native write receipt");
            };
            assert_eq!(receipt.stats().completed_statements, 11);
            assert_eq!(
                receipt.stats().created_edges,
                if pass == 0 { 10 } else { 0 }
            );
            assert_eq!(
                receipt.stats().selection.snapshot_records,
                if pass == 0 { 23 } else { 33 },
                "two indexed endpoints per row plus each existing pair edge"
            );
            if pass == 0 {
                assert!(matches!(
                    completion,
                    Some(EmbeddedTxnCompletion::WriteCommitted { .. })
                ));
            } else {
                assert!(matches!(
                    completion,
                    Some(EmbeddedTxnCompletion::ReadClosed { .. })
                ));
            }
            assert_eq!(issued.load(Ordering::Relaxed), 10_010);
        }
        let loaded = db
            .edges()
            .unwrap()
            .into_iter()
            .filter(|edge| edge.entry.eid.0 >= 10_000)
            .map(|edge| (edge.entry.src, edge.entry.dst))
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            loaded,
            (100..110_u128).map(|id| (VId(id), VId(id + 100))).collect()
        );
        assert_eq!(db.edges().unwrap().len(), 609);
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn malformed_scalar_matrix_and_overexpanded_sources_refuse_before_catalog_or_allocation() {
    let ((), report) = run_async_under_lab(0x7363_6103, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let direct = "UNWIND $rows AS x MATCH (n:Entity) SET n.p=x";
        let matrix = "UNWIND $rows AS m UNWIND m AS x MATCH (n:Entity) SET n.p=x";
        let product = "UNWIND $rows AS m UNWIND m AS x UNWIND m AS y \
            MATCH (n:Entity {id:x}) SET n.p=y";
        let cases = [
            (
                direct,
                args(vec![
                    int(1),
                    GraphValue::Scalar(CanonicalScalar::Bool(true)),
                ]),
            ),
            (direct, args(vec![int(1), object(vec![("p", int(2))])])),
            (matrix, args(vec![list(vec![int(1)]), int(2)])),
            (product, args(vec![list((0..257).map(int).collect())])),
        ];
        for (at, (query, input)) in cases.iter().enumerate() {
            let frozen = input.canonical_bytes();
            let error = db
                .query_write(
                    &contexts.txn(),
                    &cx,
                    &commit,
                    query,
                    input,
                    |_, _: &str| panic!("input admission must precede every catalog callback"),
                    R,
                    policy(100_000, 100_000),
                    no_allocation,
                )
                .await
                .unwrap_err();
            match (at, error) {
                (
                    0,
                    QueryWriteError::UnwindBinding(GraphUnwindWriteError::Row {
                        row: 1,
                        kind: GraphUnwindRowError::IncompatibleFieldTypes,
                        ..
                    }),
                ) => {}
                (
                    1,
                    QueryWriteError::UnwindBinding(GraphUnwindWriteError::Row {
                        row: 1,
                        kind: GraphUnwindRowError::ExpectedScalarField,
                        ..
                    }),
                ) => {}
                (
                    2,
                    QueryWriteError::UnwindBinding(GraphUnwindWriteError::Expansion {
                        row: 1,
                        clause: 1,
                        kind: GraphUnwindRowError::ExpectedListField,
                        ..
                    }),
                ) => {}
                (
                    3,
                    QueryWriteError::UnwindBinding(GraphUnwindWriteError::TooManyRows {
                        limit: 65_536,
                        observed: 65_537,
                    }),
                ) => {}
                (_, error) => panic!("wrong admission refusal: {error:?}"),
            }
            assert_eq!(input.canonical_bytes(), frozen);
            assert_eq!(db.frontier().unwrap(), CommitSeq(0));
            assert!(db.vertices().unwrap().is_empty());
            assert_eq!(contexts.txn().outstanding_obligations(), 0);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn scalar_batches_share_creation_and_effect_budgets_and_keep_issued_identities_consumed() {
    let ((), report) = run_async_under_lab(0x7363_6104, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let txcx = contexts.txn();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let issued = AtomicU64::new(100);
        let allocate = |_: GraphWriteIdentityRequest| {
            Ok::<_, Infallible>(ElementId::Vertex(VId(u128::from(
                issued.fetch_add(1, Ordering::Relaxed),
            ))))
        };
        let values = args(vec![int(1), int(2)]);
        let error = db
            .query_write(
                &txcx,
                &cx,
                &commit,
                UPSERT,
                &values,
                symbols,
                R,
                policy(10, 1),
                allocate,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, QueryWriteError::Execute(GraphWriteScriptExecutionError::BatchProgram {
            location: Some(location), ..
        }) if location.argument_set == 1)
        );
        assert!(
            issued.load(Ordering::Relaxed) > 100,
            "first item already issued an identity"
        );
        assert!(db.vertices().unwrap().is_empty());
        assert_eq!(db.frontier().unwrap(), CommitSeq(0));
        assert_eq!(txcx.outstanding_obligations(), 0);
        let first_available = issued.load(Ordering::Relaxed);
        let result = db
            .query_write(
                &txcx,
                &cx,
                &commit,
                UPSERT,
                &values,
                symbols,
                R,
                policy(2, 2),
                allocate,
            )
            .await
            .unwrap();
        assert!(matches!(
            result,
            QueryResult::Write {
                completion: Some(EmbeddedTxnCompletion::WriteCommitted {
                    commit_seq: CommitSeq(1)
                }),
                ..
            }
        ));
        let current = db.vertices().unwrap();
        assert_eq!(current.len(), 2);
        for id in 100..first_available {
            assert!(
                db.vertex(VId(u128::from(id))).unwrap().is_none(),
                "failed program identities stay unused"
            );
        }
        let query = "UNWIND $rows AS x MATCH (n:Entity {id:x}) SET n.p=n.p+1";
        let error = db
            .query_write(
                &txcx,
                &cx,
                &commit,
                query,
                &values,
                symbols,
                R,
                policy(1, 0),
                no_allocation,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, QueryWriteError::Execute(GraphWriteScriptExecutionError::BatchProgram {
            location: Some(location), ..
        }) if location.argument_set == 1)
        );
        assert_eq!(db.frontier().unwrap(), CommitSeq(1));
        let mut properties = db
            .vertices()
            .unwrap()
            .into_iter()
            .map(|row| row.props)
            .collect::<Vec<_>>();
        properties.sort();
        assert_eq!(
            properties,
            vec![
                vec![
                    (ID, CanonicalScalar::Int(1).into()),
                    (P, CanonicalScalar::Int(1).into())
                ],
                vec![
                    (ID, CanonicalScalar::Int(2).into()),
                    (P, CanonicalScalar::Int(1).into())
                ],
            ]
        );
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn large_shared_prefix_survives_nested_unwind_failure_refresh_and_savepoint_rollback() {
    let ((), report) = run_async_under_lab(0x7363_6120, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let query = contexts.query();
        let commit = contexts.commit();
        let txcx = contexts.txn();
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(R);
        for id in 1..=2 {
            seed.create_vertex(
                VId(id),
                vec![ENTITY],
                vec![
                    (ID, CanonicalScalar::Int(id as i64)),
                    (P, CanonicalScalar::Int(10)),
                ],
            );
        }
        db.write(&commit, seed).await.unwrap();

        let mut txn = db.begin(&txcx).unwrap();
        let mut prefix = WriteBatch::new(R);
        let payload = CanonicalScalar::ucs_basic_text(&"prefix payload ".repeat(64)).unwrap();
        for id in 1000..1512 {
            prefix.create_vertex(VId(id), vec![], vec![(NAME, payload.clone())]);
        }
        txn.write(&mut db, prefix).unwrap();
        txn.savepoint(&db, "kept").unwrap();
        txn.savepoint(&db, "same-prefix").unwrap();
        let mut unrelated = WriteBatch::new(R);
        unrelated.set_vertex_property(VId(2), P, Some(CanonicalScalar::Int(21)));
        db.write(&commit, unrelated).await.unwrap();
        let refreshed = txn.refresh_snapshot(&db, &txcx).unwrap();
        assert_eq!(refreshed, CommitSeq(2));
        let prefix_digest = txn.staged_effect_digest().unwrap();

        let issued = AtomicU64::new(0);
        staged(
            txn.query_write(
                &mut db,
                &query,
                UPSERT,
                &args(vec![int(1), int(4), int(4)]),
                symbols,
                R,
                policy(10, 1),
                |_| {
                    assert_eq!(issued.fetch_add(1, Ordering::Relaxed), 0);
                    Ok::<_, Infallible>(ElementId::Vertex(VId(9000)))
                },
            )
            .unwrap(),
            3,
        );
        assert_eq!(issued.load(Ordering::Relaxed), 1);
        assert_eq!(
            txn.vertex(&db, VId(9000)).unwrap().unwrap().props,
            vec![
                (ID, CanonicalScalar::Int(4).into()),
                (P, CanonicalScalar::Int(2).into())
            ]
        );
        let completed_digest = txn.staged_effect_digest().unwrap();
        let failure = txn
            .query_write(
                &mut db,
                &query,
                "UNWIND $rows AS x MATCH (n:Entity {id:1}) SET n.p=100/x",
                &args(vec![int(2), int(0)]),
                symbols,
                R,
                policy(2, 0),
                no_allocation,
            )
            .unwrap_err();
        assert!(matches!(
            failure,
            QueryWriteError::Execute(GraphWriteScriptExecutionError::BatchProgram {
                location: Some(location),
                ..
            }) if location.argument_set == 1
        ));
        assert_eq!(txn.staged_effect_digest().unwrap(), completed_digest);

        txn.rollback_to_savepoint(&db, "same-prefix").unwrap();
        assert_eq!(txn.basis(), refreshed);
        assert_eq!(txn.staged_effect_digest().unwrap(), prefix_digest);
        assert!(txn.vertex(&db, VId(9000)).unwrap().is_none());
        assert_eq!(
            txn.vertex(&db, VId(1)).unwrap().unwrap().props,
            vec![
                (ID, CanonicalScalar::Int(1).into()),
                (P, CanonicalScalar::Int(10).into())
            ]
        );
        assert_eq!(
            txn.vertex(&db, VId(1000)).unwrap().unwrap().props,
            vec![(NAME, payload.into())]
        );
        assert_eq!(
            txn.finish(&mut db, &commit).await.unwrap(),
            EmbeddedTxnCompletion::WriteCommitted {
                commit_seq: CommitSeq(3)
            }
        );
        assert_eq!(db.vertices().unwrap().len(), 514);
        assert!(db.vertex(VId(9000)).unwrap().is_none());
        assert_eq!(
            db.vertex(VId(2)).unwrap().unwrap().props,
            vec![
                (ID, CanonicalScalar::Int(2).into()),
                (P, CanonicalScalar::Int(21).into())
            ]
        );
        assert_eq!(db.delta_since(refreshed).unwrap().count(), 1);
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn failed_unwind_and_savepoint_rollback_retain_noop_preparation_conflicts() {
    let ((), report) = run_async_under_lab(0x7363_6121, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let query = contexts.query();
        let commit = contexts.commit();
        let txcx = contexts.txn();
        for change_observed_vertex in [false, true] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(R);
            for id in 1..=2 {
                seed.create_vertex(
                    VId(id),
                    vec![ENTITY],
                    vec![
                        (ID, CanonicalScalar::Int(id as i64)),
                        (P, CanonicalScalar::Int(10)),
                    ],
                );
            }
            db.write(&commit, seed).await.unwrap();
            let mut txn = db.begin(&txcx).unwrap();
            let mut prefix = WriteBatch::new(R);
            for id in 1000..1128 {
                prefix.create_vertex(VId(id), vec![], vec![]);
            }
            txn.write(&mut db, prefix).unwrap();
            txn.savepoint(&db, "kept").unwrap();
            let digest = txn.staged_effect_digest().unwrap();
            // The first row observes the before-image but normalizes to a no-op.
            // The second row refuses after the first preparation has succeeded.
            let failure = txn
                .query_write(
                    &mut db,
                    &query,
                    "UNWIND $rows AS x MATCH (n:Entity {id:1}) SET n.p=100/x",
                    &args(vec![int(10), int(0)]),
                    symbols,
                    R,
                    policy(2, 0),
                    no_allocation,
                )
                .unwrap_err();
            assert!(matches!(
                failure,
                QueryWriteError::Execute(GraphWriteScriptExecutionError::BatchProgram {
                    location: Some(location),
                    ..
                }) if location.argument_set == 1
            ));
            assert_eq!(txn.staged_effect_digest().unwrap(), digest);
            txn.rollback_to_savepoint(&db, "kept").unwrap();
            let mut winner = WriteBatch::new(R);
            winner.set_vertex_property(
                VId(if change_observed_vertex { 1 } else { 2 }),
                P,
                Some(CanonicalScalar::Int(11)),
            );
            db.write(&commit, winner).await.unwrap();
            // Do not read the transaction again before finishing: that could
            // accidentally repair an observation lost by either rollback.
            let completion = txn.finish(&mut db, &commit).await;
            if change_observed_vertex {
                assert!(matches!(
                    completion,
                    Err(WriteTxnError::Write(WriteError::FirstCommitterWins {
                        law: "FG-LAW-FCW-READ-01",
                        ..
                    }))
                ));
                assert!(db.vertex(VId(1000)).unwrap().is_none());
                assert_eq!(db.frontier().unwrap(), CommitSeq(2));
            } else {
                assert_eq!(
                    completion.unwrap(),
                    EmbeddedTxnCompletion::WriteCommitted {
                        commit_seq: CommitSeq(3)
                    }
                );
                assert_eq!(db.vertices().unwrap().len(), 130);
                assert_eq!(
                    db.vertex(VId(1)).unwrap().unwrap().props,
                    vec![
                        (ID, CanonicalScalar::Int(1).into()),
                        (P, CanonicalScalar::Int(10).into())
                    ]
                );
            }
            assert_eq!(txcx.outstanding_obligations(), 0);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

/// The edge-load idiom runs row by row (fgdb-0s2pq): each row's keyed MATCH
/// is an index lookup of its two endpoints, so over 600 vertices a batch of
/// pairs creates its relationships under a 100-record snapshot allowance that
/// one whole-table join of the vertices would exceed. Rows whose keys match
/// nothing create nothing, as in the native pipeline.
#[test]
fn a_keyed_edge_load_batch_reads_only_its_endpoints() {
    let ((), report) = run_async_under_lab(0x7363_6106, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let vfs = MemVfs::new().unwrap();
        let path = vfs.database_dir();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
            .await
            .unwrap();
        let issued = AtomicU64::new(0);
        let allocate = |request: GraphWriteIdentityRequest| {
            let next = u128::from(issued.fetch_add(1, Ordering::Relaxed)) + 1;
            Ok::<_, Infallible>(match request.request {
                GraphInsertRequest::Vertex { .. } => ElementId::Vertex(VId(next)),
                GraphInsertRequest::Edge { .. } => ElementId::Edge(fgdb_types::EId(next)),
            })
        };
        db.query_write(
            &contexts.txn(),
            &cx,
            &commit,
            "UNWIND range(1, 600) AS i CREATE (:Entity {id: i})",
            &GqlParameters::new(),
            symbols,
            R,
            policy(10_000, 1_000),
            allocate,
        )
        .await
        .unwrap();
        let narrow = GraphWriteProgramPolicy::new(
            GqlQueryPolicy::new(100, 10_000, 10_000_000, 10_000_000),
            100,
            0,
            10,
        );
        let pairs = args(vec![
            object(vec![("a", int(5)), ("b", int(77))]),
            object(vec![("a", int(77)), ("b", int(300))]),
            object(vec![("a", int(9_999)), ("b", int(5))]),
        ]);
        db.query_write(
            &contexts.txn(),
            &cx,
            &commit,
            "UNWIND $rows AS row MATCH (a:Entity {id: row.a}), (b:Entity {id: row.b}) \
             CREATE (a)-[:R]->(b)",
            &pairs,
            symbols,
            R,
            narrow,
            allocate,
        )
        .await
        .unwrap();
        let id_of = |vid: VId| -> fgdb_types::CanonicalPropertyValue {
            let vertex = db.vertex(vid).unwrap().unwrap();
            vertex
                .props
                .iter()
                .find(|(key, _)| *key == ID)
                .map(|(_, value)| value.clone())
                .unwrap()
        };
        let mut found: Vec<_> = db
            .edges()
            .unwrap()
            .into_iter()
            .map(|edge| (id_of(edge.entry.src), id_of(edge.entry.dst)))
            .collect();
        found.sort();
        let stored = |value: i64| -> fgdb_types::CanonicalPropertyValue {
            CanonicalScalar::Int(value).into()
        };
        assert_eq!(found, [(stored(5), stored(77)), (stored(77), stored(300))]);
        assert_eq!(contexts.txn().outstanding_obligations(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn a_distinct_key_upsert_batch_stages_once_and_keeps_the_sequential_answer() {
    // fgdb-2l3pt: distinct-key UNWIND upserts are evaluated against the entry
    // overlay and staged once. Before, each row re-admitted every earlier
    // row's creation, and the CLI's 100,000-record allowance refused a
    // 500-row batch at row 447.
    let ((), report) = run_async_under_lab(0x7363_2a3c, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let txcx = contexts.txn();
        let value = |vertex: &fgdb::VertexRow, key: PropertyKeyId| {
            vertex
                .props
                .iter()
                .find(|(actual, _)| *actual == key)
                .map(|(_, value)| value.clone())
        };
        let int_value = |value: i64| Some(CanonicalScalar::Int(value).into());
        // `SET n += row` writes the key with its own value and p, as
        // `SET n.p = row.p` does, and stays on the single staging. A plain
        // MERGE (no SET) stages once as well, writing no p.
        for (statement, sets_p) in [
            (
                "UNWIND $rows AS row MERGE (n:Entity {id: row.id}) SET n.p = row.p",
                true,
            ),
            (
                "UNWIND $rows AS row MERGE (n:Entity {id: row.id}) SET n += row",
                true,
            ),
            ("UNWIND $rows AS row MERGE (n:Entity {id: row.id})", false),
        ] {
            let mut records = Vec::new();
            for rows in [1000_i64, 2000, 4000] {
                let mut db = Database::open_memory(&commit, keys()).await.unwrap();
                // Every even id already exists, holding p = -1.
                let mut seed = WriteBatch::new(R);
                for id in (0..rows).step_by(2) {
                    seed.create_vertex(
                        VId(1_000_000 + id as u128),
                        vec![ENTITY],
                        vec![
                            (ID, CanonicalScalar::Int(id)),
                            (P, CanonicalScalar::Int(-1)),
                        ],
                    );
                }
                db.write(&commit, seed).await.unwrap();
                let input = args(
                    (0..rows)
                        .map(|id| object(vec![("id", int(id)), ("p", int(id * 10))]))
                        .collect(),
                );
                let issued = AtomicU64::new(0);
                let mut txn = db.begin(&txcx).unwrap();
                let result = txn
                    .query_write(
                        &mut db,
                        &cx,
                        statement,
                        &input,
                        symbols,
                        R,
                        GraphWriteProgramPolicy::new(
                            GqlQueryPolicy::new(100_000, 100_000, 10_000_000, 10_000_000),
                            3 * rows as u64,
                            rows as u64,
                            0,
                        ),
                        |request| {
                            let next = u128::from(issued.fetch_add(1, Ordering::Relaxed)) + 1;
                            Ok::<_, Infallible>(match request.request {
                                GraphInsertRequest::Vertex { .. } => ElementId::Vertex(VId(next)),
                                GraphInsertRequest::Edge { .. } => ElementId::Edge(EId(next)),
                            })
                        },
                    )
                    .unwrap_or_else(|error| panic!("{rows} rows: {error:?}"));
                let QueryResult::Write { receipt, .. } = result else {
                    panic!("a RETURN-less write returns its receipt")
                };
                assert_eq!(receipt.stats().completed_statements, rows as usize);
                assert_eq!(receipt.stats().created_vertices, rows as u64 / 2);
                assert_eq!(issued.load(Ordering::Relaxed), rows as u64 / 2);
                records.push(receipt.stats().selection.snapshot_records);
                txn.finish(&mut db, &commit).await.unwrap();
                // One vertex per id, holding the batch's value; seeded vertices
                // keep their identity.
                let vertices = db.vertices().unwrap();
                assert_eq!(vertices.len(), rows as usize);
                let mut ids = std::collections::BTreeSet::new();
                for vertex in &vertices {
                    let Some(fgdb_types::CanonicalPropertyValue::Scalar(CanonicalScalar::Int(id))) =
                        value(vertex, ID)
                    else {
                        panic!("every vertex has an integer id")
                    };
                    let expected = match (sets_p, id % 2 == 0) {
                        (true, _) => int_value(id * 10),
                        (false, true) => int_value(-1),
                        (false, false) => None,
                    };
                    assert_eq!(value(vertex, P), expected, "{statement}: id {id}");
                    if id % 2 == 0 {
                        assert_eq!(vertex.vid, VId(1_000_000 + id as u128));
                    }
                    assert!(ids.insert(id), "id {id} merged twice");
                }
            }
            // Each row admits the same bounded records whatever the batch size.
            assert_eq!(records[1], 2 * records[0], "{records:?}");
            assert_eq!(records[2], 4 * records[0], "{records:?}");
        }

        // A repeated key keeps the sequential program: the second row matches
        // the vertex the first created. Whole scalar maps must retain this
        // guard when they enter the existing scalar batch compiler.
        for statement in [
            "UNWIND $rows AS row MERGE (n:Entity {id: row.id}) SET n.p = row.p",
            "UNWIND $rows AS row MERGE (n:Entity {id: row.id}) SET n += row",
        ] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut txn = db.begin(&txcx).unwrap();
            let issued = AtomicU64::new(0);
            txn.query_write(
                &mut db,
                &cx,
                statement,
                &args(vec![
                    object(vec![("id", int(5)), ("p", int(1))]),
                    object(vec![("id", int(5)), ("p", int(2))]),
                ]),
                symbols,
                R,
                policy(100, 10),
                |request| {
                    let next = u128::from(issued.fetch_add(1, Ordering::Relaxed)) + 1;
                    Ok::<_, Infallible>(match request.request {
                        GraphInsertRequest::Vertex { .. } => ElementId::Vertex(VId(next)),
                        GraphInsertRequest::Edge { .. } => ElementId::Edge(EId(next)),
                    })
                },
            )
            .unwrap_or_else(|error| panic!("{statement}: {error:?}"));
            txn.finish(&mut db, &commit).await.unwrap();
            let vertices = db.vertices().unwrap();
            assert_eq!(vertices.len(), 1);
            assert_eq!(value(&vertices[0], P), int_value(2));
            assert_eq!(issued.load(Ordering::Relaxed), 1);
        }

        // So does a plain MERGE: the third row matches the first's vertex.
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut txn = db.begin(&txcx).unwrap();
        let issued = AtomicU64::new(0);
        txn.query_write(
            &mut db,
            &cx,
            "UNWIND $rows AS row MERGE (n:Entity {id: row.id})",
            &args(vec![
                object(vec![("id", int(5))]),
                object(vec![("id", int(6))]),
                object(vec![("id", int(5))]),
            ]),
            symbols,
            R,
            policy(100, 10),
            |request| {
                let next = u128::from(issued.fetch_add(1, Ordering::Relaxed)) + 1;
                Ok::<_, Infallible>(match request.request {
                    GraphInsertRequest::Vertex { .. } => ElementId::Vertex(VId(next)),
                    GraphInsertRequest::Edge { .. } => ElementId::Edge(EId(next)),
                })
            },
        )
        .unwrap();
        txn.finish(&mut db, &commit).await.unwrap();
        assert_eq!(db.vertices().unwrap().len(), 2);
        assert_eq!(issued.load(Ordering::Relaxed), 2);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn row_map_fallbacks_keep_heterogeneous_keys_collections_and_with_scope() {
    let ((), report) = run_async_under_lab(0x7363_2a40, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        for statement in [
            "UNWIND $rows AS row MERGE (n:Entity {id: row.id}) SET n += row",
            "UNWIND $rows AS row WITH row AS patch \
             MERGE (n:Entity {id: patch.id}) SET n += patch",
        ] {
            for (collection, heterogeneous) in [(false, true), (true, true), (true, false)] {
                let mut db = Database::open_memory(&commit, keys()).await.unwrap();
                let p = if collection {
                    list(vec![int(1), int(2)])
                } else {
                    int(7)
                };
                let second = if heterogeneous {
                    object(vec![("id", int(5)), ("name", text("later"))])
                } else {
                    // Distinct targets retain each row's typed list. The
                    // duplicate-target owner boundary is checked below.
                    object(vec![("id", int(6)), ("p", list(vec![int(3)]))])
                };
                let issued = AtomicU64::new(0);
                db.query_write(
                    &contexts.txn(),
                    &cx,
                    &commit,
                    statement,
                    &args(vec![object(vec![("id", int(5)), ("p", p)]), second]),
                    symbols,
                    R,
                    policy(100, 10),
                    |request| {
                        let next = u128::from(issued.fetch_add(1, Ordering::Relaxed)) + 1;
                        Ok::<_, Infallible>(match request.request {
                            GraphInsertRequest::Vertex { .. } => ElementId::Vertex(VId(next)),
                            GraphInsertRequest::Edge { .. } => ElementId::Edge(EId(next)),
                        })
                    },
                )
                .await
                .unwrap_or_else(|error| {
                    panic!("{statement}; collection={collection}; heterogeneous={heterogeneous}: {error:?}")
                });
                let vertices = db.vertices().unwrap();
                let count = if heterogeneous { 1 } else { 2 };
                assert_eq!(vertices.len(), count);
                assert_eq!(issued.load(Ordering::Relaxed), count as u64);
                let mut ids = std::collections::BTreeSet::new();
                for vertex in &vertices {
                    let Some((
                        _,
                        fgdb_types::CanonicalPropertyValue::Scalar(CanonicalScalar::Int(id)),
                    )) = vertex.props.iter().find(|(key, _)| *key == ID)
                    else {
                        panic!("every target retains its integer MERGE key")
                    };
                    assert!(ids.insert(*id));
                    assert_eq!(vertex.labels, vec![ENTITY]);
                    assert_eq!(vertex.props.len(), if heterogeneous { 3 } else { 2 });
                    for (key, value) in &vertex.props {
                        match *key {
                            ID => {}
                            NAME => assert_eq!(
                                *value,
                                CanonicalScalar::ucs_basic_text("later").unwrap().into()
                            ),
                            P if collection => {
                                let fgdb_types::CanonicalPropertyValue::List(values) = value else {
                                    panic!("each assigned list remains a typed list")
                                };
                                let expected = if *id == 5 {
                                    vec![
                                        CanonicalScalar::Int(1).into(),
                                        CanonicalScalar::Int(2).into(),
                                    ]
                                } else {
                                    vec![CanonicalScalar::Int(3).into()]
                                };
                                assert_eq!(values.values(), expected);
                            }
                            P => assert_eq!(*value, CanonicalScalar::Int(7).into()),
                            _ => panic!("an input row introduced an unexpected property"),
                        }
                    }
                }
                assert_eq!(
                    ids,
                    if heterogeneous {
                        std::collections::BTreeSet::from([5])
                    } else {
                        std::collections::BTreeSet::from([5, 6])
                    }
                );
            }
            // Keep the original duplicate lists in BOTH owner profiles.
            // Common MERGE SET runs per occurrence; an explicit WITH instead
            // hands the completed bag to one simultaneous native mutation.
            let simultaneous = if statement.contains("WITH row AS patch") {
                "UNWIND $rows AS row WITH row AS patch \
                 MERGE (n:Entity {id: patch.id}) WITH n,patch SET n += patch"
            } else {
                "UNWIND $rows AS row MERGE (n:Entity {id: row.id}) \
                 WITH n,row SET n += row"
            };
            let duplicates = args(vec![
                object(vec![("id", int(5)), ("p", list(vec![int(1), int(2)]))]),
                object(vec![("id", int(5)), ("p", list(vec![int(3)]))]),
            ]);
            let original = duplicates.canonical_bytes();
            for (statement, simultaneous) in [(statement, false), (simultaneous, true)] {
                let vfs = MemVfs::new().unwrap();
                let path = vfs.database_dir();
                let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
                    .await
                    .unwrap();
                let mut prefix = WriteBatch::new(R);
                prefix.create_vertex(
                    VId(99),
                    vec![LabelId(2)],
                    vec![(P, CanonicalScalar::Int(9))],
                );
                db.write(&commit, prefix).await.unwrap();
                let before = db.vertices().unwrap();
                let pinned = db.read_session().unwrap();
                let frontier = db.frontier().unwrap();
                let issued = AtomicU64::new(0);
                let result = db
                    .query_write(
                        &contexts.txn(),
                        &cx,
                        &commit,
                        statement,
                        &duplicates,
                        symbols,
                        R,
                        policy(100, 10),
                        |request| {
                            let next = u128::from(issued.fetch_add(1, Ordering::Relaxed)) + 1;
                            Ok::<_, Infallible>(match request.request {
                                GraphInsertRequest::Vertex { .. } => ElementId::Vertex(VId(next)),
                                GraphInsertRequest::Edge { .. } => ElementId::Edge(EId(next)),
                            })
                        },
                    )
                    .await;
                if simultaneous {
                    assert!(
                        matches!(
                            result,
                            Err(QueryWriteError::Chain(GqlQueryError::Source(
                                GraphWriteChainError::Mutation(GraphMutationQueryError::Mutation(
                                    GraphMutationError::ConflictingAssignment {
                                        first_row: 0,
                                        first_action: 0,
                                        row: 1,
                                        action: 0
                                    }
                                ))
                            )))
                        ),
                        "{statement}: {result:?}"
                    );
                    assert_eq!(db.frontier().unwrap(), frontier);
                    assert_eq!(db.vertices().unwrap(), before);
                } else {
                    result.unwrap_or_else(|error| panic!("{statement}: {error:?}"));
                    assert_eq!(db.frontier().unwrap(), CommitSeq(frontier.0 + 1));
                    assert_eq!(db.delta_since(frontier).unwrap().count(), 1);
                    assert_eq!(db.vertices().unwrap().len(), 2);
                    let merged = db.vertex(VId(1)).unwrap().unwrap();
                    assert_eq!(merged.labels, vec![ENTITY]);
                    assert_eq!(
                        merged.props,
                        vec![
                            (ID, CanonicalScalar::Int(5).into()),
                            (
                                P,
                                fgdb_types::CanonicalPropertyValue::List(
                                    fgdb_types::CanonicalList::try_new(vec![
                                        CanonicalScalar::Int(3).into(),
                                    ])
                                    .unwrap(),
                                ),
                            ),
                        ]
                    );
                    assert_eq!(db.vertex(VId(99)).unwrap().as_ref(), before.first());
                }
                assert_eq!(issued.load(Ordering::Relaxed), 1);
                assert_eq!(duplicates.canonical_bytes(), original);
                assert_eq!(pinned.vertices().unwrap(), before);
                assert_eq!(contexts.txn().outstanding_obligations(), 0);
                let expected = db.vertices().unwrap();
                let frontier = db.frontier().unwrap();
                drop(db);
                let reopened = Database::open_with_vfs(&commit, vfs, &path, keys())
                    .await
                    .unwrap();
                assert_eq!(reopened.frontier().unwrap(), frontier);
                assert_eq!(reopened.vertices().unwrap(), expected);
            }
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            db.query_write(
                &contexts.txn(),
                &cx,
                &commit,
                statement,
                &args(vec![]),
                symbols,
                R,
                policy(100, 10),
                no_allocation,
            )
            .await
            .unwrap();
            assert!(db.vertices().unwrap().is_empty());
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn a_constant_update_batch_stages_once_and_keeps_the_sequential_answer() {
    // fgdb-2l3pt: `MATCH ... SET n.p = row.p` writes a bound constant to a
    // field its MATCH does not read, so every row is evaluated against the
    // entry overlay and the batch is staged once. Before, each row re-walked
    // every earlier row's staged update, and the CLI's 10,000,000-unit work
    // allowance refused a 2000-row batch at row 1678.
    let ((), report) = run_async_under_lab(0x7363_2a3d, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let txcx = contexts.txn();
        let value = |vertex: &fgdb::VertexRow, key: PropertyKeyId| {
            vertex
                .props
                .iter()
                .find(|(actual, _)| *actual == key)
                .map(|(_, value)| value.clone())
        };
        let int_value = |value: i64| Some(CanonicalScalar::Int(value).into());
        let no_identity = |request: GraphWriteIdentityRequest| -> Result<ElementId, Infallible> {
            panic!(
                "an update requested an identity at statement {}",
                request.statement
            )
        };
        let update = "UNWIND $rows AS row MATCH (n:Entity {id: row.id}) SET n.p = row.p";
        let mut records = Vec::new();
        for rows in [1000_i64, 2000, 4000] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(R);
            for id in 0..rows {
                seed.create_vertex(
                    VId(1_000_000 + id as u128),
                    vec![ENTITY],
                    vec![
                        (ID, CanonicalScalar::Int(id)),
                        (P, CanonicalScalar::Int(-1)),
                    ],
                );
            }
            db.write(&commit, seed).await.unwrap();
            let input = args(
                (0..rows)
                    .map(|id| object(vec![("id", int(id)), ("p", int(id * 10))]))
                    .collect(),
            );
            let mut txn = db.begin(&txcx).unwrap();
            let result = txn
                .query_write(
                    &mut db,
                    &cx,
                    update,
                    &input,
                    symbols,
                    R,
                    GraphWriteProgramPolicy::new(
                        GqlQueryPolicy::new(100_000, 100_000, 10_000_000, 10_000_000),
                        rows as u64,
                        0,
                        0,
                    ),
                    no_identity,
                )
                .unwrap_or_else(|error| panic!("{rows} rows: {error:?}"));
            let QueryResult::Write { receipt, .. } = result else {
                panic!("a RETURN-less write returns its receipt")
            };
            assert_eq!(receipt.stats().completed_statements, rows as usize);
            assert_eq!(receipt.stats().mutation_effects, rows as u64);
            records.push(receipt.stats().selection.snapshot_records);
            txn.finish(&mut db, &commit).await.unwrap();
            let vertices = db.vertices().unwrap();
            assert_eq!(vertices.len(), rows as usize);
            for vertex in &vertices {
                let id = vertex.vid.0 as i64 - 1_000_000;
                assert_eq!(value(vertex, ID), int_value(id));
                assert_eq!(value(vertex, P), int_value(id * 10), "id {id}");
            }
        }
        // Each row reads the same bounded records whatever the batch size.
        assert_eq!(records[1], 2 * records[0], "{records:?}");
        assert_eq!(records[2], 4 * records[0], "{records:?}");

        // Repeated keys: the frozen constant update keeps the last write, and
        // a right-hand side reading the target stays sequential, so the
        // second row sees the first row's increment.
        for (text, expected) in [
            (update, 2),
            (
                "UNWIND $rows AS row MATCH (n:Entity {id: row.id}) SET n.p = n.p + row.p",
                3,
            ),
        ] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(R);
            seed.create_vertex(
                VId(7),
                vec![ENTITY],
                vec![(ID, CanonicalScalar::Int(5)), (P, CanonicalScalar::Int(0))],
            );
            db.write(&commit, seed).await.unwrap();
            let mut txn = db.begin(&txcx).unwrap();
            txn.query_write(
                &mut db,
                &cx,
                text,
                &args(vec![
                    object(vec![("id", int(5)), ("p", int(1))]),
                    object(vec![("id", int(5)), ("p", int(2))]),
                ]),
                symbols,
                R,
                policy(10, 0),
                no_identity,
            )
            .unwrap_or_else(|error| panic!("{text}: {error:?}"));
            txn.finish(&mut db, &commit).await.unwrap();
            let vertices = db.vertices().unwrap();
            assert_eq!(vertices.len(), 1);
            assert_eq!(value(&vertices[0], P), int_value(expected), "{text}");
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn nested_merge_map_patches_keep_fields_and_replacement_clears_omitted_keys() {
    let ((), report) = run_async_under_lab(0x7363_2b21, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        for operator in ["+=", "="] {
            for has_value in [false, true] {
                let mut db = Database::open_memory(&commit, keys()).await.unwrap();
                let old_name = CanonicalScalar::ucs_basic_text("old").unwrap();
                let mut seed = WriteBatch::new(R);
                seed.create_vertex(
                    VId(7),
                    vec![ENTITY],
                    vec![(ID, CanonicalScalar::Int(7)), (NAME, old_name.clone())],
                );
                db.write(&commit, seed).await.unwrap();

                let fields = if has_value {
                    vec![("display name", int(9))]
                } else {
                    vec![]
                };
                let entry = object(vec![("id", int(7)), ("props", object(fields))]);
                let input = args(vec![object(vec![("members", list(vec![entry]))])]);
                let statement = format!(
                    "UNWIND $rows AS g UNWIND g.members AS m \
                     MERGE (n:Entity {{id:m.id}}) ON MATCH SET n {operator} m.props"
                );
                db.query_write(
                    &contexts.txn(),
                    &contexts.query(),
                    &commit,
                    &statement,
                    &input,
                    |kind, name: &str| {
                        if kind == GraphSymbolKind::Property && name == "display name" {
                            Some(GraphSymbol::Property(P))
                        } else {
                            symbols(kind, name)
                        }
                    },
                    R,
                    policy(100, 0),
                    no_allocation,
                )
                .await
                .unwrap_or_else(|error| panic!("{statement}: {error:?}"));

                let mut expected: Vec<(PropertyKeyId, fgdb_types::CanonicalPropertyValue)> =
                    Vec::new();
                if operator == "+=" {
                    expected.push((ID, CanonicalScalar::Int(7).into()));
                }
                if has_value {
                    expected.push((P, CanonicalScalar::Int(9).into()));
                }
                if operator == "+=" {
                    expected.push((NAME, old_name.into()));
                }
                let vertex = db.vertex(VId(7)).unwrap().unwrap();
                assert_eq!(vertex.props, expected, "{operator} with value={has_value}");
                assert_eq!(vertex.labels, [ENTITY]);
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn a_row_map_assigned_with_plus_equals_writes_its_keys_and_keeps_other_fields() {
    // fgdb-0s2pq: the driver ingest idiom `SET n += row` writes each row's
    // map key by key, exactly as its per-key spelling does, and leaves every
    // field outside the map unchanged.
    let ((), report) = run_async_under_lab(0x7363_2a3e, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let txcx = contexts.txn();
        let records = vec![
            object(vec![("id", int(1)), ("p", int(10))]),
            object(vec![("id", int(2)), ("p", int(20))]),
        ];
        let input = args(records.clone());
        let groups = args(vec![list(vec![]), list(records)]);
        let mut outcomes = Vec::new();
        for (text, seeded, parameters) in [
            (
                "UNWIND $rows AS row MATCH (n:Entity {id: row.id}) SET n += row",
                2,
                &input,
            ),
            (
                "UNWIND $rows AS row MATCH (n:Entity {id: row.id}) SET n.id = row.id, n.p = row.p",
                2,
                &input,
            ),
            (
                "UNWIND $rows AS row MERGE (n:Entity {id: row.id}) SET n += row",
                1,
                &input,
            ),
            (
                "UNWIND $rows AS row MERGE (n:Entity {id: row.id}) SET n.id = row.id, n.p = row.p",
                1,
                &input,
            ),
            (
                "UNWIND $rows AS groupRows UNWIND groupRows AS row \
                 MERGE (n:Entity {id: row.id}) SET n += row",
                1,
                &groups,
            ),
        ] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(R);
            for id in 1..=seeded {
                seed.create_vertex(
                    VId(100 + id as u128),
                    vec![ENTITY],
                    vec![
                        (ID, CanonicalScalar::Int(id)),
                        (P, CanonicalScalar::Int(-1)),
                        (NAME, CanonicalScalar::ucs_basic_text("keep").unwrap()),
                    ],
                );
            }
            db.write(&commit, seed).await.unwrap();
            let issued = AtomicU64::new(0);
            let mut txn = db.begin(&txcx).unwrap();
            txn.query_write(
                &mut db,
                &cx,
                text,
                parameters,
                symbols,
                R,
                policy(100, 10),
                |request| {
                    let next = u128::from(issued.fetch_add(1, Ordering::Relaxed)) + 1;
                    Ok::<_, Infallible>(match request.request {
                        GraphInsertRequest::Vertex { .. } => ElementId::Vertex(VId(next)),
                        GraphInsertRequest::Edge { .. } => ElementId::Edge(EId(next)),
                    })
                },
            )
            .unwrap_or_else(|error| panic!("{text}: {error:?}"));
            txn.finish(&mut db, &commit).await.unwrap();
            outcomes.push(db.vertices().unwrap());
        }
        assert_eq!(outcomes[0], outcomes[1], "MATCH SET += row");
        assert_eq!(outcomes[2], outcomes[3], "MERGE SET += row");
        assert_eq!(outcomes[4], outcomes[3], "nested MERGE SET += row");
        let keep = Some(CanonicalScalar::ucs_basic_text("keep").unwrap().into());
        for (vertices, kept) in [(&outcomes[0], [true, true]), (&outcomes[2], [true, false])] {
            assert_eq!(vertices.len(), 2);
            for (index, id) in [1_i64, 2].into_iter().enumerate() {
                let vertex = vertices
                    .iter()
                    .find(|vertex| {
                        vertex.props.iter().any(|(key, value)| {
                            *key == ID && *value == CanonicalScalar::Int(id).into()
                        })
                    })
                    .unwrap_or_else(|| panic!("id {id}"));
                let field = |key: PropertyKeyId| {
                    vertex
                        .props
                        .iter()
                        .find(|(actual, _)| *actual == key)
                        .map(|(_, value)| value.clone())
                };
                assert_eq!(field(P), Some(CanonicalScalar::Int(id * 10).into()));
                assert_eq!(field(NAME), if kept[index] { keep.clone() } else { None });
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn a_distinct_endpoint_edge_merge_batch_stages_once_and_keeps_the_sequential_answer() {
    // fgdb-2l3pt: `MATCH (a {id: row.s}), (b {id: row.d}) MERGE (a)-[:R]->(b)`
    // with pairwise distinct (s, d) is evaluated against the entry overlay
    // and staged once. Before, each row re-walked every earlier row's staged
    // relationship, and the CLI's work allowance refused 4000 rows at 2196.
    let ((), report) = run_async_under_lab(0x7363_2a3f, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let txcx = contexts.txn();
        let merge = "UNWIND $rows AS row MATCH (a:Entity {id: row.s}), (b:Entity {id: row.d}) \
                     MERGE (a)-[:R]->(b)";
        fn allocate(
            issued: &AtomicU64,
        ) -> impl FnMut(GraphWriteIdentityRequest) -> Result<ElementId, Infallible> + '_ {
            move |request| {
                let next = u128::from(issued.fetch_add(1, Ordering::Relaxed)) + 1;
                Ok(match request.request {
                    GraphInsertRequest::Vertex { .. } => ElementId::Vertex(VId(next)),
                    GraphInsertRequest::Edge { .. } => ElementId::Edge(EId(next)),
                })
            }
        }
        let mut records = Vec::new();
        for rows in [1000_i64, 2000, 4000] {
            let target = |id: i64| (id * 7 + 1) % rows;
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(R);
            for id in 0..rows {
                seed.create_vertex(
                    VId(1_000_000 + id as u128),
                    vec![ENTITY],
                    vec![(ID, CanonicalScalar::Int(id))],
                );
            }
            // Every even row's relationship already exists.
            for id in (0..rows).step_by(2) {
                seed.add_edge(
                    EId(5_000_000 + id as u128),
                    VId(1_000_000 + id as u128),
                    VId(1_000_000 + target(id) as u128),
                    vec![],
                );
            }
            db.write(&commit, seed).await.unwrap();
            let input = args(
                (0..rows)
                    .map(|id| object(vec![("s", int(id)), ("d", int(target(id)))]))
                    .collect(),
            );
            let issued = AtomicU64::new(0);
            let mut txn = db.begin(&txcx).unwrap();
            let result = txn
                .query_write(
                    &mut db,
                    &cx,
                    merge,
                    &input,
                    symbols,
                    R,
                    GraphWriteProgramPolicy::new(
                        GqlQueryPolicy::new(100_000, 100_000, 10_000_000, 10_000_000),
                        0,
                        0,
                        rows as u64,
                    ),
                    allocate(&issued),
                )
                .unwrap_or_else(|error| panic!("{rows} rows: {error:?}"));
            let QueryResult::Write { receipt, .. } = result else {
                panic!("a RETURN-less write returns its receipt")
            };
            assert_eq!(receipt.stats().completed_statements, rows as usize);
            assert_eq!(receipt.stats().created_edges, rows as u64 / 2);
            assert_eq!(issued.load(Ordering::Relaxed), rows as u64 / 2);
            records.push(receipt.stats().selection.snapshot_records);
            txn.finish(&mut db, &commit).await.unwrap();
            // One relationship per row's pair, the seeded ones kept.
            let edges = db.edges().unwrap();
            assert_eq!(edges.len(), rows as usize);
            let mut pairs = std::collections::BTreeSet::new();
            for edge in &edges {
                assert!(pairs.insert((edge.entry.src, edge.entry.dst)), "{edge:?}");
            }
        }
        // Each row reads the same bounded records whatever the batch size.
        assert_eq!(records[1], 2 * records[0], "{records:?}");
        assert_eq!(records[2], 4 * records[0], "{records:?}");

        // A repeated pair keeps the sequential program: the second row
        // matches the relationship the first created.
        let mut db = Database::open_memory(&commit, keys()).await.unwrap();
        let mut seed = WriteBatch::new(R);
        for id in [1_i64, 2] {
            seed.create_vertex(
                VId(id as u128),
                vec![ENTITY],
                vec![(ID, CanonicalScalar::Int(id))],
            );
        }
        db.write(&commit, seed).await.unwrap();
        let issued = AtomicU64::new(0);
        let mut txn = db.begin(&txcx).unwrap();
        txn.query_write(
            &mut db,
            &cx,
            merge,
            &args(vec![
                object(vec![("s", int(1)), ("d", int(2))]),
                object(vec![("s", int(1)), ("d", int(2))]),
            ]),
            symbols,
            R,
            GraphWriteProgramPolicy::new(
                GqlQueryPolicy::new(1_000, 1_000, 1_000_000, 1_000_000),
                0,
                0,
                2,
            ),
            allocate(&issued),
        )
        .unwrap();
        txn.finish(&mut db, &commit).await.unwrap();
        assert_eq!(db.edges().unwrap().len(), 1);
        assert_eq!(issued.load(Ordering::Relaxed), 1);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn chained_unwind_merges_commit_linearly_and_merge_shared_endpoints_once() {
    // fgdb-0s2pq item 2: `UNWIND $rows AS row MERGE (a) MERGE (b) MERGE
    // (a)-[:R]->(b)`, the node-and-relationship ingest idiom, refused at
    // about 240 rows on a fresh database: every chain step's per-key MERGE
    // re-admitted each vertex staged so far (100,000 records near 2R^2).
    let ((), report) = run_async_under_lab(0x7363_2a40, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let txcx = contexts.txn();
        // The relationship clause merges each distinct pair once, or a final
        // CREATE adds one relationship per row; an ON CREATE clause assigns to
        // each vertex its MERGE created. The frozen chain holds all three.
        for (on_create, write) in [
            ("", "MERGE"),
            ("", "CREATE"),
            (" ON CREATE SET a.p = row.d", "MERGE"),
        ] {
            let statement = format!(
                "UNWIND $rows AS row MERGE (a:Entity {{id: row.s}}){on_create} \
                 MERGE (b:Entity {{id: row.d}}) {write} (a)-[:R]->(b)"
            );
            let mut records = Vec::new();
            for rows in [1000_i64, 2000, 4000] {
                // Half as many ids as rows, so endpoints repeat across rows and
                // each pair (s, d) repeats once the cycle wraps.
                let ids = rows / 2;
                let pairs: Vec<(i64, i64)> =
                    (0..rows).map(|i| (i % ids, (i * 7 + 1) % ids)).collect();
                let mut db = Database::open_memory(&commit, keys()).await.unwrap();
                let input = args(
                    pairs
                        .iter()
                        .map(|(s, d)| object(vec![("s", int(*s)), ("d", int(*d))]))
                        .collect(),
                );
                let issued = AtomicU64::new(0);
                let mut txn = db.begin(&txcx).unwrap();
                let result = txn
                    .query_write(
                        &mut db,
                        &cx,
                        &statement,
                        &input,
                        symbols,
                        R,
                        GraphWriteProgramPolicy::new(
                            GqlQueryPolicy::new(100_000, 100_000, 10_000_000, 10_000_000),
                            3 * rows as u64,
                            2 * rows as u64,
                            rows as u64,
                        ),
                        |request| {
                            let next = u128::from(issued.fetch_add(1, Ordering::Relaxed)) + 1;
                            Ok::<_, Infallible>(match request.request {
                                GraphInsertRequest::Vertex { .. } => ElementId::Vertex(VId(next)),
                                GraphInsertRequest::Edge { .. } => ElementId::Edge(EId(next)),
                            })
                        },
                    )
                    .unwrap_or_else(|error| panic!("{statement}, {rows} rows: {error:?}"));
                let QueryResult::Write { receipt, .. } = result else {
                    panic!("a RETURN-less write returns its receipt")
                };
                records.push(receipt.stats().selection.snapshot_records);
                txn.finish(&mut db, &commit).await.unwrap();
                // One vertex per id; one relationship per distinct pair, or per
                // row for CREATE.
                let distinct: std::collections::BTreeSet<(i64, i64)> =
                    pairs.iter().copied().collect();
                let edges = if write == "MERGE" {
                    distinct.len()
                } else {
                    pairs.len()
                };
                let vertices = db.vertices().unwrap();
                assert_eq!(vertices.len() as i64, ids, "{statement}, {rows} rows");
                assert_eq!(db.edges().unwrap().len(), edges, "{statement}, {rows} rows");
                assert_eq!(
                    issued.load(Ordering::Relaxed),
                    ids as u64 + edges as u64,
                    "{statement}, {rows} rows"
                );
            }
            // Linear, not quadratic, in the batch size.
            assert!(records[2] <= 5 * records[0], "{statement}: {records:?}");
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn a_frozen_merge_chain_writes_the_graph_of_one_statement_per_merge() {
    // fgdb-0s2pq: the frozen chain holds its creations until its last step.
    // Its graph must equal the unfrozen chain's, which applies each clause to
    // every row before the next: each clause run over all rows, clause by
    // clause, as ordinary statements. Covered: repeated keys and pairs,
    // committed vertices and edges, a vertex staged earlier in the same
    // transaction, a float key equal to an integer one, a self-loop, a MERGE
    // whose labels are a superset, and a final CREATE in place of the
    // relationship MERGE. Clause order is observable: rows
    // (6, 7.0) then (7, 6) create the integer 7 in the first clause, which
    // the second clause's 7.0 then finds.
    let ((), report) = run_async_under_lab(0x7363_2a41, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let txcx = contexts.txn();
        let float = |value: f64| {
            GraphValue::Scalar(CanonicalScalar::Float(fgdb_types::CanonicalF64::new(value)))
        };
        let scalar = |value: &GraphValue| value.as_scalar().unwrap().clone();
        let rows: Vec<(GraphValue, GraphValue)> = vec![
            (int(1), int(2)),
            (int(2), int(3)),
            (int(4), int(4)),
            (int(4), int(5)),
            (int(5), int(4)),
            (int(6), float(7.0)),
            (int(7), int(6)),
            (int(8), int(1)),
            (int(9), int(9)),
            (int(1), int(2)),
        ];
        // Committed: ids 1 and 2 joined by R, and id 8 with both labels;
        // staged earlier in the transaction: id 3.
        let seeded = |transaction: &mut fgdb::WriteTxn, db: &mut Database<MemVfs>| {
            let mut staged = WriteBatch::new(R);
            staged.create_vertex(
                VId(5_003),
                vec![ENTITY],
                vec![(ID, CanonicalScalar::Int(3))],
            );
            transaction.write(db, staged).unwrap();
        };
        let open = || async {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let mut seed = WriteBatch::new(R);
            seed.create_vertex(
                VId(5_001),
                vec![ENTITY],
                vec![(ID, CanonicalScalar::Int(1))],
            );
            seed.create_vertex(
                VId(5_002),
                vec![ENTITY],
                vec![(ID, CanonicalScalar::Int(2))],
            );
            seed.create_vertex(
                VId(5_008),
                vec![ENTITY, LabelId(2)],
                vec![(ID, CanonicalScalar::Int(8))],
            );
            seed.add_edge(EId(6_001), VId(5_001), VId(5_002), vec![]);
            db.write(&commit, seed).await.unwrap();
            db
        };
        // The graph by content: identities differ between the two runs.
        let content = |db: &Database<MemVfs>| {
            let vertices = db.vertices().unwrap();
            // Labels and the id's value, spelled out: scalar Debug output is
            // redacted, so it cannot tell two ids apart.
            let name = |vid: VId| {
                let vertex = vertices.iter().find(|vertex| vertex.vid == vid).unwrap();
                assert_eq!(vertex.props.len(), 1, "only id is ever written");
                let id = match &vertex.props[0] {
                    (key, fgdb_types::CanonicalPropertyValue::Scalar(CanonicalScalar::Int(id)))
                        if *key == ID =>
                    {
                        format!("int {id}")
                    }
                    (
                        key,
                        fgdb_types::CanonicalPropertyValue::Scalar(CanonicalScalar::Float(id)),
                    ) if *key == ID => {
                        format!("float {}", id.get())
                    }
                    _ => panic!("an id is an integer or a float"),
                };
                format!("{:?} {id}", vertex.labels)
            };
            let mut nodes: Vec<String> = vertices.iter().map(|vertex| name(vertex.vid)).collect();
            nodes.sort();
            let mut edges: Vec<(String, String)> = db
                .edges()
                .unwrap()
                .iter()
                .map(|edge| (name(edge.entry.src), name(edge.entry.dst)))
                .collect();
            edges.sort();
            (nodes, edges)
        };
        let issued = AtomicU64::new(0);
        let allocate = |request: GraphWriteIdentityRequest| {
            let next = u128::from(issued.fetch_add(1, Ordering::Relaxed)) + 1;
            Ok::<_, Infallible>(match request.request {
                GraphInsertRequest::Vertex { .. } => ElementId::Vertex(VId(next)),
                GraphInsertRequest::Edge { .. } => ElementId::Edge(EId(next)),
            })
        };
        let program = GraphWriteProgramPolicy::new(
            GqlQueryPolicy::new(100_000, 100_000, 10_000_000, 10_000_000),
            1_000,
            1_000,
            1_000,
        );
        // The relationship clause merges, or creates as a final CREATE.
        for (labels, write) in [
            (":Entity", "MERGE"),
            (":Entity:Other", "MERGE"),
            (":Entity", "CREATE"),
            (":Entity:Other", "CREATE"),
        ] {
            let chain = format!(
                "UNWIND $rows AS row MERGE (a{labels} {{id: row.s}}) \
                 MERGE (b:Entity {{id: row.d}}) {write} (a)-[:R]->(b)"
            );
            let mut frozen = open().await;
            let mut transaction = frozen.begin(&txcx).unwrap();
            seeded(&mut transaction, &mut frozen);
            let input = args(
                rows.iter()
                    .map(|(s, d)| object(vec![("s", s.clone()), ("d", d.clone())]))
                    .collect(),
            );
            transaction
                .query_write(
                    &mut frozen,
                    &cx,
                    &chain,
                    &input,
                    symbols,
                    R,
                    program,
                    allocate,
                )
                .unwrap_or_else(|error| panic!("{chain}: {error:?}"));
            transaction.finish(&mut frozen, &commit).await.unwrap();

            let mut reference = open().await;
            let mut transaction = reference.begin(&txcx).unwrap();
            seeded(&mut transaction, &mut reference);
            let statements = [
                format!("MERGE (a{labels} {{id: $s}})"),
                "MERGE (b:Entity {id: $d})".to_owned(),
                format!(
                    "MATCH (a{labels} {{id: $s}}), (b:Entity {{id: $d}}) {write} (a)-[:R]->(b)"
                ),
            ];
            for (clause, statement) in statements.iter().enumerate() {
                for (s, d) in &rows {
                    // Each statement binds only what it reads: a declared but
                    // unused parameter is refused.
                    let mut params = GqlParameters::new();
                    if clause != 1 {
                        params = params.with_scalar("s", scalar(s)).unwrap();
                    }
                    if clause != 0 {
                        params = params.with_scalar("d", scalar(d)).unwrap();
                    }
                    transaction
                        .query_write(
                            &mut reference,
                            &cx,
                            statement,
                            &params,
                            symbols,
                            R,
                            program,
                            allocate,
                        )
                        .unwrap_or_else(|error| panic!("{statement}: {error:?}"));
                }
            }
            transaction.finish(&mut reference, &commit).await.unwrap();
            assert_eq!(content(&frozen), content(&reference), "{chain}");
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn an_on_create_merge_chain_freezes_to_the_sequential_chains_graph() {
    // fgdb-0s2pq: a chain whose MERGEs carry only ON CREATE clauses freezes,
    // and its held vertices carry their assignments into later lookups. The
    // oracle is the same chain made ineligible by a no-op ON MATCH clause:
    // it runs the sequential chain and stores no different value. Covered: a
    // property assigned on creation, a key reassigned on creation (a later
    // lookup must find the new value and miss the old one), and a label
    // assigned on creation that a later MERGE selects by.
    let ((), report) = run_async_under_lab(0x7363_2a42, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let txcx = contexts.txn();
        let float = |value: f64| {
            GraphValue::Scalar(CanonicalScalar::Float(fgdb_types::CanonicalF64::new(value)))
        };
        let rows: Vec<(GraphValue, GraphValue)> = vec![
            (int(1), int(2)),
            (int(2), int(3)),
            (int(4), int(4)),
            (int(4), int(5)),
            (int(5), int(4)),
            (int(6), float(7.0)),
            (int(7), int(6)),
            (int(8), int(1)),
            (int(9), int(9)),
            (int(1), int(2)),
        ];
        let input = args(
            rows.iter()
                .map(|(s, d)| object(vec![("s", s.clone()), ("d", d.clone())]))
                .collect(),
        );
        // Every vertex by its labels and all of its properties; identities
        // differ between the runs.
        let content = |db: &Database<MemVfs>| {
            let vertices = db.vertices().unwrap();
            let name = |vid: VId| {
                let vertex = vertices.iter().find(|vertex| vertex.vid == vid).unwrap();
                let mut props: Vec<String> = vertex
                    .props
                    .iter()
                    .map(|(key, value)| match value {
                        fgdb_types::CanonicalPropertyValue::Scalar(CanonicalScalar::Int(v)) => {
                            format!("{key:?} int {v}")
                        }
                        fgdb_types::CanonicalPropertyValue::Scalar(CanonicalScalar::Float(v)) => {
                            format!("{key:?} float {}", v.get())
                        }
                        _ => panic!("only numbers are written"),
                    })
                    .collect();
                props.sort();
                let mut labels = vertex.labels.clone();
                labels.sort();
                format!("{labels:?} {props:?}")
            };
            let mut nodes: Vec<String> = vertices.iter().map(|vertex| name(vertex.vid)).collect();
            nodes.sort();
            let mut edges: Vec<(String, String)> = db
                .edges()
                .unwrap()
                .iter()
                .map(|edge| (name(edge.entry.src), name(edge.entry.dst)))
                .collect();
            edges.sort();
            (nodes, edges)
        };
        let issued = AtomicU64::new(0);
        let allocate = |request: GraphWriteIdentityRequest| {
            let next = u128::from(issued.fetch_add(1, Ordering::Relaxed)) + 1;
            Ok::<_, Infallible>(match request.request {
                GraphInsertRequest::Vertex { .. } => ElementId::Vertex(VId(next)),
                GraphInsertRequest::Edge { .. } => ElementId::Edge(EId(next)),
            })
        };
        let program = GraphWriteProgramPolicy::new(
            GqlQueryPolicy::new(100_000, 100_000, 10_000_000, 10_000_000),
            1_000,
            1_000,
            1_000,
        );
        for template in [
            "UNWIND $rows AS row MERGE (a:Entity {id: row.s}) ON CREATE SET a.p = row.d{forced} \
             MERGE (b:Entity {id: row.d}) MERGE (a)-[:R]->(b)",
            "UNWIND $rows AS row MERGE (a:Entity {id: row.s}) ON CREATE SET a.id = row.d{forced} \
             MERGE (b:Entity {id: row.s})",
            "UNWIND $rows AS row MERGE (a:Entity {id: row.s}) ON CREATE SET a:Other{forced} \
             MERGE (b:Entity:Other {id: row.d}) CREATE (a)-[:R]->(b)",
        ] {
            let mut graphs = Vec::new();
            for forced in ["", " ON MATCH SET a.id = a.id"] {
                let chain = template.replace("{forced}", forced);
                // Committed: ids 1 and 2 joined by R, and id 8 with both
                // labels; staged earlier in the transaction: id 3.
                let mut db = Database::open_memory(&commit, keys()).await.unwrap();
                let mut seed = WriteBatch::new(R);
                seed.create_vertex(
                    VId(5_001),
                    vec![ENTITY],
                    vec![(ID, CanonicalScalar::Int(1))],
                );
                seed.create_vertex(
                    VId(5_002),
                    vec![ENTITY],
                    vec![(ID, CanonicalScalar::Int(2))],
                );
                seed.create_vertex(
                    VId(5_008),
                    vec![ENTITY, LabelId(2)],
                    vec![(ID, CanonicalScalar::Int(8))],
                );
                seed.add_edge(EId(6_001), VId(5_001), VId(5_002), vec![]);
                db.write(&commit, seed).await.unwrap();
                let mut transaction = db.begin(&txcx).unwrap();
                let mut staged = WriteBatch::new(R);
                staged.create_vertex(
                    VId(5_003),
                    vec![ENTITY],
                    vec![(ID, CanonicalScalar::Int(3))],
                );
                transaction.write(&mut db, staged).unwrap();
                transaction
                    .query_write(&mut db, &cx, &chain, &input, symbols, R, program, allocate)
                    .unwrap_or_else(|error| panic!("{chain}: {error:?}"));
                transaction.finish(&mut db, &commit).await.unwrap();
                graphs.push(content(&db));
            }
            assert_eq!(graphs[0], graphs[1], "{template}");
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

/// fgdb-2l3pt: an UNWIND batch's work grows linearly with its rows. Each
/// row's statement used to re-walk every earlier row's staged effects, so
/// an R-row batch cost O(R^2) and about 2,600 MERGE+SET rows exhausted the
/// default 10M work units. Here each doubling of the rows may at most about
/// double every counter (2.25x); quadratic growth would quadruple them. The
/// 4,000-row batch runs under the CLI's default work budget.
#[test]
fn unwind_batch_work_grows_linearly_with_its_rows() {
    let ((), report) = run_async_under_lab(0x7363_6130, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let (cx, commit, txcx) = (contexts.query(), contexts.commit(), contexts.txn());
        let budget = || {
            GraphWriteProgramPolicy::new(
                GqlQueryPolicy::new(u64::MAX, u64::MAX, 10_000_000, u64::MAX),
                100_000,
                100_000,
                0,
            )
        };
        let mut counters = Vec::new();
        for rows in [1_000_i64, 2_000, 4_000] {
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            let input = args(
                (0..rows)
                    .map(|id| object(vec![("id", int(id)), ("p", int(2 * id))]))
                    .collect(),
            );
            let issued = AtomicU64::new(0);
            let result = db
                .query_write(
                    &txcx,
                    &cx,
                    &commit,
                    "UNWIND $rows AS row MERGE (n:Entity {id: row.id}) SET n.p = row.p",
                    &input,
                    symbols,
                    R,
                    budget(),
                    |_| {
                        let next = issued.fetch_add(1, Ordering::Relaxed);
                        Ok::<_, Infallible>(ElementId::Vertex(VId(u128::from(next) + 1)))
                    },
                )
                .await
                .unwrap();
            let QueryResult::Write { receipt, .. } = result else {
                panic!("a no-RETURN batch answers its write receipt")
            };
            let stats = receipt.stats();
            assert_eq!(stats.completed_statements, rows as usize);
            assert_eq!(stats.created_vertices, rows as u64);
            assert_eq!(db.vertices().unwrap().len(), rows as usize);
            // The re-walk charged work units; scratch tracks the staged
            // overlay. A MERGE keyed by an indexed property reads no
            // snapshot record here, so that counter stays out of the bound.
            counters.push([stats.evaluator.work_units, stats.evaluator.scratch_entries]);
        }
        for pair in counters.windows(2) {
            for (smaller, larger) in pair[0].iter().zip(pair[1]) {
                // Every counter grows with the rows, so the bound is not
                // satisfied by a counter that stays flat or at zero.
                assert!(larger > *smaller, "a counter must grow: {counters:?}");
                assert!(
                    u128::from(larger) * 100 <= u128::from(*smaller) * 225,
                    "doubling the rows must not more than double the work: {counters:?}"
                );
            }
        }
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
