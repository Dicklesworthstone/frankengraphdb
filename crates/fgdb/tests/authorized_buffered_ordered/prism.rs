//! Registered analytics use the same scoped cold source as relational leaves.

use super::*;
use fgdb::{QueryResult, QueryValue};
use fgdb_types::CanonicalF64;

const CORE: &str = "CALL fnx.core_number({relations:['R'],direction:'undirected',\
                   parallel:'collapse',self_loops:'drop'}) YIELD core,vertex AS node";
const WEIGHTED: &str = "CALL fnx.single_source_dijkstra_path_length(\
                       {relations:['R'],weight:'score',missing:'reject',\
                        direction:'directed',parallel:'min',self_loops:'drop'},\
                       1,NULL,true) YIELD vertex,distance";

fn float(value: f64) -> GraphValue {
    GraphValue::Scalar(CanonicalScalar::Float(CanonicalF64::new(value)))
}

fn native_rows(result: QueryResult) -> Vec<Vec<GraphValue>> {
    let QueryResult::Rows { rows, .. } = result else {
        panic!("a relational FnX read must return rows");
    };
    rows.into_iter()
        .map(|row| {
            row.into_iter()
                .map(|value| match value {
                    QueryValue::Value(value) => value,
                    other => panic!("unexpected aggregate cell in relational output: {other:?}"),
                })
                .collect()
        })
        .collect()
}

fn metadata_argument_query(source: &str, cutoff: &str, tail: &str) -> String {
    format!(
        "UNWIND $refs AS ref CALL (ref) {{ \
         CALL fnx.single_source_dijkstra_path_length(\
         {{relations:['R'],weight:'score',missing:'reject',\
         direction:'directed',parallel:'min',self_loops:'drop'}},\
         {source},{cutoff},true) YIELD vertex,distance RETURN vertex,distance }} {tail}"
    )
}

#[test]
fn cold_fnx_metadata_arguments_keep_their_cut_and_capability_induced_graph() {
    let ((), report) = run_async_under_lab(0xa8_0404, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let commit = c.commit();
        let cx = c.query();
        let authority = issuer();
        let token = authority.issue_at(&grant(100, 100), 100).unwrap();
        for hidden in [false, true] {
            let (vfs, db, old, current) = fixture(&commit, hidden).await;
            for at in [old, current, old] {
                let distance = if at == old { 7.0 } else { 9.0 };
                let all = || {
                    [(1, 0.0), (2, distance), (3, distance + 5.0)]
                        .map(|(id, cost)| vec![GraphValue::Vertex(VId(id)), float(cost)])
                        .to_vec()
                };
                let pool = memory();
                let (mut ordered, _) = session(
                    &commit,
                    &cx,
                    &vfs,
                    &pool,
                    &authority,
                    &token,
                    at,
                    || 100,
                    policy(100),
                )
                .await;
                for (reference, source, cutoff, expected) in [
                    (
                        GraphValue::Vertex(VId(1)),
                        "1",
                        "properties(ref).score",
                        if at == old {
                            all()[..1].to_vec()
                        } else {
                            all()
                        },
                    ),
                    (
                        // The private secret key must not change the source
                        // from vertex 1 to vertex 2.
                        GraphValue::Vertex(VId(1)),
                        "size(keys(ref))",
                        "NULL",
                        all(),
                    ),
                    (
                        GraphValue::Vertex(VId(1)),
                        "coalesce(properties(ref).secret,1)",
                        "NULL",
                        all(),
                    ),
                    (
                        GraphValue::Vertex(VId(1)),
                        "CASE WHEN labels(ref)=['L'] THEN 1 ELSE 5 END",
                        "NULL",
                        all(),
                    ),
                    (
                        GraphValue::Edge(EId(101)),
                        "CASE WHEN type(ref)='R' THEN startNode(ref) ELSE endNode(ref) END",
                        "NULL",
                        all(),
                    ),
                    (
                        GraphValue::Edge(EId(101)),
                        "endNode(ref)",
                        "NULL",
                        vec![
                            vec![GraphValue::Vertex(VId(2)), float(0.0)],
                            vec![GraphValue::Vertex(VId(3)), float(5.0)],
                        ],
                    ),
                    (
                        GraphValue::Edge(EId(101)),
                        "1",
                        "properties(ref).score",
                        if at == old {
                            all()[..2].to_vec()
                        } else {
                            all()
                        },
                    ),
                    (
                        GraphValue::Vertex(VId(10)),
                        "coalesce(properties(ref).score,1)",
                        "NULL",
                        all(),
                    ),
                    (
                        GraphValue::Edge(EId(201)),
                        "coalesce(startNode(ref),1)",
                        "NULL",
                        all(),
                    ),
                    (
                        GraphValue::Vertex(VId(99)),
                        "coalesce(size(keys(ref)),1)",
                        "NULL",
                        all(),
                    ),
                ] {
                    let args = GqlParameters::new()
                        .with_list("refs", vec![reference])
                        .unwrap();
                    let text = metadata_argument_query(
                        source,
                        cutoff,
                        "RETURN vertex,distance ORDER BY vertex",
                    );
                    let catalog = db.symbol_catalog_at(at).unwrap();
                    let query =
                        fgdb_gql::PreparedGraphSetText::prepare_with_parameter_types_and_resolver(
                            &text,
                            &[],
                            &mut CatalogSymbolResolver::new(&catalog),
                        )
                        .unwrap()
                        .bind_parameters(&args)
                        .unwrap();
                    let plan =
                        fgdb_gql::spill_set::AsyncSpillSetPlan::compile_with_cold_element_metadata(
                            &query,
                        )
                        .unwrap();
                    assert!(
                        plan.procedure_source()
                            .unwrap()
                            .arguments_may_read_element_metadata()
                    );
                    if at == current {
                        let mut resident = db
                            .authorized_read_session(
                                &cx,
                                &authority,
                                &token,
                                "main",
                                CatalogSymbolResolver::new(&catalog),
                                policy(100),
                                || 100,
                            )
                            .unwrap();
                        assert_eq!(
                            native_rows(resident.query(&cx, &text, &args).unwrap()),
                            expected,
                            "resident: {text}; hidden={hidden}"
                        );
                    }
                    let prepared = ordered.prepare(&cx, &text, &args).unwrap();
                    let execution = ordered.execute_ordered(&cx, &prepared, &args).unwrap();
                    assert_send(&execution);
                    let mut cursor = execution.await.unwrap();
                    assert_eq!(cursor.snapshot_seq(), at);
                    assert_eq!(
                        values(&mut cursor).await,
                        expected,
                        "cold: {text}; hidden={hidden}; at={at:?}"
                    );
                    drop(cursor);
                    assert!(!ordered.is_closed());
                }
                drop(ordered);
                assert_eq!(pool.used(), 0);
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_fnx_metadata_arguments_share_call_budgets_even_before_an_empty_page() {
    let ((), report) = run_async_under_lab(0xa8_0405, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let commit = c.commit();
        let cx = c.query();
        let authority = issuer();
        for hidden in [false, true] {
            let (vfs, _db, at, _) = fixture(&commit, hidden).await;
            for empty_page in [false, true] {
                let text = metadata_argument_query(
                    "size(keys(ref))",
                    "NULL",
                    if empty_page {
                        "RETURN vertex LIMIT 0"
                    } else {
                        "RETURN vertex ORDER BY vertex LIMIT 1"
                    },
                );
                // Each invocation spends one visible metadata read followed
                // by five kernel vertices and three edges: six signed nodes,
                // nine records, and thirteen projection source-work units.
                // The source-work ceiling receives the residual record budget
                // AFTER the reached argument, including previous invocations.
                for (calls, nodes, records, passes) in [
                    (1, 6, 14, true),
                    (1, 5, 64, false),
                    (1, 6, 13, false),
                    (2, 12, 23, true),
                    (2, 11, 64, false),
                    (2, 12, 22, false),
                ] {
                    let args = GqlParameters::new()
                        .with_list("refs", vec![GraphValue::Vertex(VId(1)); calls])
                        .unwrap();
                    let token = authority.issue_at(&grant(nodes, 1), 100).unwrap();
                    let pool = memory();
                    let (mut ordered, _) = session(
                        &commit,
                        &cx,
                        &vfs,
                        &pool,
                        &authority,
                        &token,
                        at,
                        || 100,
                        GqlQueryPolicy::new(records, 100, 1_000_000, 1_000_000),
                    )
                    .await;
                    let prepared = ordered.prepare(&cx, &text, &args).unwrap();
                    let result = ordered
                        .execute_ordered(&cx, &prepared, &args)
                        .unwrap()
                        .await;
                    if passes {
                        let mut cursor = result.unwrap();
                        assert_eq!(
                            values(&mut cursor).await,
                            if empty_page {
                                Vec::new()
                            } else {
                                vec![vec![GraphValue::Vertex(VId(1))]]
                            },
                            "{text}; calls={calls}; hidden={hidden}"
                        );
                    } else if nodes < 6 * calls as u64 {
                        assert!(matches!(result.unwrap_err(),
                            NativeSpoolError::Authorized(error) if matches!(*error,
                                QueryError::Authorization(Error::LimitExceeded(LimitDimension::Nodes))
                            )
                        ));
                    } else {
                        let NativeSpoolError::Authorized(error) = result.unwrap_err() else {
                            panic!("the argument must retain the source-work refusal");
                        };
                        let QueryError::Set(fgdb_gql::GqlQueryError::Source(
                            fgdb_gql::GraphSetExecutionError::Source(fgdb::GqlError::Procedure(
                                fgdb::ProcedureError::Read(error),
                            )),
                        )) = *error
                        else {
                            panic!("expected the original typed procedure source refusal");
                        };
                        assert!(matches!(
                            *error,
                            fgdb_prism::FnxReadError::SourceLimit {
                                resource: "work units",
                                limit: 12,
                                requested: 13,
                            }
                        ));
                    }
                    assert!(!ordered.is_closed());
                    drop(ordered);
                    assert_eq!(pool.used(), 0);
                }
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_fnx_metadata_arguments_remain_lazy_and_keep_reached_errors() {
    let ((), report) = run_async_under_lab(0xa8_0406, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let commit = c.commit();
        let cx = c.query();
        let (vfs, _db, at, _) = fixture(&commit, true).await;
        let authority = issuer();
        let refs = GqlParameters::new()
            .with_list("refs", vec![GraphValue::Vertex(VId(1))])
            .unwrap();
        for source in [
            "CASE WHEN true THEN 1 ELSE size(keys(ref)) END",
            "coalesce(1,properties(ref).score)",
        ] {
            // Exactly the procedure's five vertices and thirteen source-work
            // units fit. Evaluating the unused metadata branch would refuse.
            let token = authority.issue_at(&grant(5, 3), 100).unwrap();
            let pool = memory();
            let (mut ordered, _) = session(
                &commit,
                &cx,
                &vfs,
                &pool,
                &authority,
                &token,
                at,
                || 100,
                GqlQueryPolicy::new(13, 100, 1_000_000, 1_000_000),
            )
            .await;
            let text =
                metadata_argument_query(source, "NULL", "RETURN vertex,distance ORDER BY vertex");
            let prepared = ordered.prepare(&cx, &text, &refs).unwrap();
            let mut cursor = ordered
                .execute_ordered(&cx, &prepared, &refs)
                .unwrap()
                .await
                .unwrap();
            assert_eq!(
                values(&mut cursor).await,
                [(1, 0.0), (2, 7.0), (3, 12.0)]
                    .map(|(id, cost)| vec![GraphValue::Vertex(VId(id)), float(cost)])
                    .to_vec(),
                "{text}"
            );
            drop(cursor);
            drop(ordered);
            assert_eq!(pool.used(), 0);
        }

        for (active, source, cutoff, nodes) in [
            (false, "1/(size(keys(ref))-1)", "NULL", 0),
            (true, "1/(size(keys(ref))-1)", "NULL", 1),
            (true, "1/0", "size(keys(ref))", 0),
        ] {
            let token = authority.issue_at(&grant(nodes, 1), 100).unwrap();
            let pool = memory();
            let (mut ordered, _) = session(
                &commit,
                &cx,
                &vfs,
                &pool,
                &authority,
                &token,
                at,
                || 100,
                GqlQueryPolicy::new(nodes, 100, 1_000_000, 1_000_000),
            )
            .await;
            let args = if active {
                refs.clone()
            } else {
                GqlParameters::new().with_list("refs", Vec::new()).unwrap()
            };
            let text = metadata_argument_query(source, cutoff, "RETURN vertex LIMIT 0");
            let prepared = ordered.prepare(&cx, &text, &args).unwrap();
            vfs.reset();
            let result = ordered
                .execute_ordered(&cx, &prepared, &args)
                .unwrap()
                .await;
            if active {
                assert!(matches!(result.unwrap_err(),
                    NativeSpoolError::Authorized(error) if matches!(*error,
                        QueryError::Set(fgdb_gql::GqlQueryError::Source(
                            fgdb_gql::GraphSetExecutionError::Projection { error, .. }
                        )) if error.kind == fgdb_gql::GraphIntegerErrorKind::DivisionByZero
                    )
                ));
            } else {
                let mut cursor = result.unwrap();
                assert!(values(&mut cursor).await.is_empty());
            }
            if nodes == 0 {
                assert_eq!(vfs.reads.load(Ordering::SeqCst), 0, "{text}");
            }
            assert!(!ordered.is_closed());
            let retry_args = GqlParameters::new();
            let retry = ordered
                .prepare(&cx, "RETURN 7 AS value", &retry_args)
                .unwrap();
            let mut cursor = ordered
                .execute_ordered(&cx, &retry, &retry_args)
                .unwrap()
                .await
                .unwrap();
            assert_eq!(values(&mut cursor).await, vec![vec![scalar(7)]]);
            drop(cursor);
            drop(ordered);
            assert_eq!(pool.used(), 0);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_fnx_pending_metadata_arguments_retain_and_retire_the_affine_source() {
    let ((), report) = run_async_under_lab(0xa8_0407, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let commit = c.commit();
        let cx = c.query();
        let (vfs, _db, at, _) = fixture(&commit, true).await;
        let authority = issuer();
        let token = authority.issue_at(&grant(100, 100), 100).unwrap();
        let args = GqlParameters::new()
            .with_list("refs", vec![GraphValue::Vertex(VId(1))])
            .unwrap();
        let text = metadata_argument_query("1", "properties(ref).score", "RETURN vertex");
        for expire in [false, true] {
            let now = Arc::new(AtomicU64::new(100));
            let clock = Arc::clone(&now);
            let pool = memory();
            let (mut ordered, files) = session(
                &commit,
                &cx,
                &vfs,
                &pool,
                &authority,
                &token,
                at,
                move || clock.load(Ordering::SeqCst),
                policy(100),
            )
            .await;
            let prepared = ordered.prepare(&cx, &text, &args).unwrap();
            let baseline = pool.used();
            let before = observations(&files);
            vfs.reset();
            drop(ordered.execute_ordered(&cx, &prepared, &args).unwrap());
            assert!(!ordered.is_closed());
            assert_eq!(pool.used(), baseline);
            assert_eq!(observations(&files), before);
            assert_eq!(vfs.reads.load(Ordering::SeqCst), 0);

            // Supplied identities and their imported frame need no graph
            // access. The first blocked read is therefore the argument's
            // properties() request, before kernel graph construction.
            vfs.pause.store(true, Ordering::SeqCst);
            let mut pending = Box::pin(ordered.execute_ordered(&cx, &prepared, &args).unwrap());
            let mut polls = 0;
            poll_fn(|task| {
                polls += 1;
                assert!(polls <= 1024, "metadata argument must reach its cold read");
                assert!(pending.as_mut().poll(task).is_pending());
                if vfs.reads.load(Ordering::SeqCst) != 0 {
                    Poll::Ready(())
                } else {
                    task.waker().wake_by_ref();
                    Poll::Pending
                }
            })
            .await;
            assert!(
                pool.used() > baseline,
                "pending argument/source frames remain charged"
            );
            if expire {
                now.store(1001, Ordering::SeqCst);
                let error = poll_fn(|task| match pending.as_mut().poll(task) {
                    Poll::Ready(result) => Poll::Ready(result.unwrap_err()),
                    Poll::Pending => {
                        panic!("expired authority must interrupt the pending argument")
                    }
                })
                .await;
                assert!(matches!(error, NativeSpoolError::Authorized(error)
                    if matches!(*error, QueryError::Authorization(Error::Expired))));
            }
            drop(pending);
            assert!(ordered.is_closed());
            drop(ordered);
            assert_eq!(pool.used(), 0);
            vfs.pause.store(false, Ordering::SeqCst);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_fnx_repeated_calls_share_source_and_signed_node_budgets() {
    let ((), report) = run_async_under_lab(0xa8_0403, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let commit = c.commit();
        let cx = c.query();
        let authority = issuer();
        let args = GqlParameters::new();
        for hidden in [false, true] {
            let (vfs, _db, at, _) = fixture(&commit, hidden).await;
            // Five visible vertices each spend a source visit and one visible
            // label visit, followed by three physical R edges: 13 source-work
            // units and eight records. The native row allowance also caps
            // source work, while signed nodes count the five identities once.
            for (calls, nodes, records, passes) in [
                (1, 5, 13, true),
                (1, 4, 64, false),
                (1, 5, 12, false),
                (2, 10, 64, true),
                (2, 9, 64, false),
            ] {
                let token = authority.issue_at(&grant(nodes, 1), 100).unwrap();
                let pool = memory();
                let (mut ordered, _) = session(
                    &commit,
                    &cx,
                    &vfs,
                    &pool,
                    &authority,
                    &token,
                    at,
                    || 100,
                    GqlQueryPolicy::new(records, 100, 1_000_000, 1_000_000),
                )
                .await;
                let text = if calls == 1 {
                    format!("{CORE} RETURN node ORDER BY node LIMIT 1")
                } else {
                    format!(
                        "UNWIND [1,1] AS invocation CALL (invocation) {{ {CORE} RETURN node }} \
                         RETURN node ORDER BY node LIMIT 1"
                    )
                };
                let prepared = ordered.prepare(&cx, &text, &args).unwrap();
                let result = ordered
                    .execute_ordered(&cx, &prepared, &args)
                    .unwrap()
                    .await;
                if passes {
                    let mut cursor = result.unwrap();
                    assert_eq!(
                        values(&mut cursor).await,
                        vec![vec![GraphValue::Vertex(VId(1))]]
                    );
                } else if nodes < calls * 5 {
                    assert!(matches!(
                        result.err(),
                        Some(NativeSpoolError::Authorized(error))
                            if matches!(*error, QueryError::Authorization(
                                Error::LimitExceeded(LimitDimension::Nodes)
                            ))
                    ));
                } else {
                    let NativeSpoolError::Authorized(error) =
                        result.expect_err("a short source-work budget must refuse")
                    else {
                        panic!("source work must retain its native query error");
                    };
                    let QueryError::Set(fgdb_gql::GqlQueryError::Source(
                        fgdb_gql::GraphSetExecutionError::Source(fgdb::GqlError::Procedure(
                            fgdb::ProcedureError::Read(error),
                        )),
                    )) = *error
                    else {
                        panic!("source work must retain its typed procedure refusal");
                    };
                    assert!(matches!(
                        *error,
                        fgdb_prism::FnxReadError::SourceLimit {
                            resource: "work units",
                            limit: 12,
                            requested: 13,
                        }
                    ));
                }
                // Refusal never exposes a result cursor, and the same owner
                // can obtain a fresh per-execution permit for a later query.
                assert!(!ordered.is_closed());
                let retry = ordered.prepare(&cx, "RETURN 1 AS value", &args).unwrap();
                let mut cursor = ordered
                    .execute_ordered(&cx, &retry, &args)
                    .unwrap()
                    .await
                    .unwrap();
                assert_eq!(values(&mut cursor).await, vec![vec![scalar(1)]]);
                drop(cursor);
                drop(ordered);
                assert_eq!(pool.used(), 0);
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_fnx_preserves_history_isolates_and_relational_composition() {
    let ((), report) = run_async_under_lab(0xa8_0401, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let commit = c.commit();
        let cx = c.query();
        let authority = issuer();
        let token = authority.issue_at(&grant(10_000, 100), 100).unwrap();
        let args = GqlParameters::new();
        for hidden in [false, true] {
            let (vfs, db, old, current) = fixture(&commit, hidden).await;
            for (at, score, distance) in [(old, 3, 7.0), (current, 30, 9.0)] {
                let pool = memory();
                let (mut ordered, _) = session(
                    &commit,
                    &cx,
                    &vfs,
                    &pool,
                    &authority,
                    &token,
                    at,
                    || 100,
                    policy(100),
                )
                .await;
                let cases = [
                    (
                        format!(
                            "{CORE} RETURN core,node,node.score AS value,node.secret AS hidden \
                             ORDER BY core,node"
                        ),
                        [(4, 0, -1), (5, 0, 2), (1, 1, score), (2, 1, 1), (3, 1, 3)]
                            .map(|(id, core, value)| {
                                vec![
                                    scalar(core),
                                    GraphValue::Vertex(VId(id)),
                                    scalar(value),
                                    null(),
                                ]
                            })
                            .to_vec(),
                    ),
                    (
                        format!(
                            "{WEIGHTED} RETURN vertex,distance,vertex.secret AS hidden ORDER BY vertex"
                        ),
                        [(1, 0.0), (2, distance), (3, distance + 5.0)]
                            .map(|(id, distance)| {
                                vec![GraphValue::Vertex(VId(id)), float(distance), null()]
                            })
                            .to_vec(),
                    ),
                    (
                        format!(
                            "{CORE} WITH node,core WHERE core > 0 \
                             RETURN node,node.score AS value ORDER BY value DESC,node"
                        ),
                        [(1, score), (3, 3), (2, 1)]
                            .map(|(id, value)| vec![GraphValue::Vertex(VId(id)), scalar(value)])
                            .to_vec(),
                    ),
                    (
                        format!(
                            "{CORE} MATCH (node)-[edge:R]->(target) \
                             RETURN node,target,edge,node.score AS value,target.secret AS hidden \
                             ORDER BY edge"
                        ),
                        [(101, 1, 2, score), (102, 1, 2, score), (103, 2, 3, 1)]
                            .map(|(id, source, target, value)| {
                                vec![
                                    GraphValue::Vertex(VId(source)),
                                    GraphValue::Vertex(VId(target)),
                                    GraphValue::Edge(EId(id)),
                                    scalar(value),
                                    null(),
                                ]
                            })
                            .to_vec(),
                    ),
                ];
                for (text, expected) in cases {
                    if at == current {
                        let catalog = db.symbol_catalog_at(at).unwrap();
                        let mut resident = db
                            .authorized_read_session(
                                &cx,
                                &authority,
                                &token,
                                "main",
                                CatalogSymbolResolver::new(&catalog),
                                policy(100),
                                || 100,
                            )
                            .unwrap();
                        assert_eq!(
                            native_rows(resident.query(&cx, &text, &args).unwrap()),
                            expected,
                            "resident: {text}; hidden={hidden}",
                        );
                    }
                    let prepared = ordered.prepare(&cx, &text, &args).unwrap();
                    let execution = ordered.execute_ordered(&cx, &prepared, &args).unwrap();
                    assert_send(&execution);
                    let mut cursor = execution.await.unwrap();
                    assert_eq!(cursor.snapshot_seq(), at);
                    assert_eq!(
                        values(&mut cursor).await,
                        expected,
                        "cold: {text}; hidden={hidden}; at={at:?}",
                    );
                    drop(cursor);
                    assert!(!ordered.is_closed());
                }
                let prepared = ordered
                    .prepare(
                        &cx,
                        &format!(
                            "{CORE} RETURN count(*) AS population,sum(core) AS total,\
                             count(node.secret) AS hidden"
                        ),
                        &args,
                    )
                    .unwrap();
                let mut cursor = ordered
                    .execute_ordered_aggregate(&cx, &prepared, &args)
                    .unwrap()
                    .await
                    .unwrap();
                assert_eq!(
                    aggregates(&mut cursor).await,
                    vec![vec![
                        GraphAggregateValue::Count(5),
                        GraphAggregateValue::Integer(3),
                        GraphAggregateValue::Count(0),
                    ]]
                );
                drop(cursor);
                drop(ordered);
                assert_eq!(pool.used(), 0);
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_fnx_masks_labels_relations_and_weights_before_numeric_inspection() {
    let ((), report) = run_async_under_lab(0xa8_0402, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let commit = c.commit();
        let cx = c.query();
        let (vfs, mut db, _, _) = fixture(&commit, true).await;
        let mut private = WriteBatch::new(R);
        for id in 101..=103 {
            private.set_edge_property(EId(id), SECRET, Some(CanonicalScalar::Bool(true)));
        }
        for id in 10..18 {
            private.set_edge_property(EId(id), P, Some(CanonicalScalar::Bool(true)));
        }
        // A hidden target reached from a visible source must be excluded too.
        private.add_edge(
            EId(104),
            VId(3),
            VId(10),
            vec![(P, CanonicalScalar::Bool(true))],
        );
        db.write(&commit, private).await.unwrap();
        let mut denied_relation = WriteBatch::new(S);
        denied_relation.set_edge_property(EId(201), P, Some(CanonicalScalar::Bool(true)));
        let at = db.write(&commit, denied_relation).await.unwrap();
        let authority = issuer();
        let token = authority.issue_at(&grant(100, 100), 100).unwrap();
        let pool = memory();
        let args = GqlParameters::new();
        let (mut ordered, _) = session(
            &commit,
            &cx,
            &vfs,
            &pool,
            &authority,
            &token,
            at,
            || 100,
            policy(100),
        )
        .await;
        for (text, expected) in [
            (
                format!("{WEIGHTED} RETURN vertex,distance ORDER BY vertex"),
                [(1, 0.0), (2, 9.0), (3, 14.0)]
                    .map(|(id, distance)| vec![GraphValue::Vertex(VId(id)), float(distance)])
                    .to_vec(),
            ),
            (
                "CALL fnx.single_source_dijkstra_path_length(\
                 args=>[1,NULL,true],relation=>'R',weight=>'secret',missing=>'unit',\
                 direction=>'directed',parallel=>'min',self_loops=>'drop') \
                 YIELD vertex,distance RETURN vertex,distance ORDER BY vertex"
                    .to_owned(),
                [(1, 0.0), (2, 1.0), (3, 2.0)]
                    .map(|(id, distance)| vec![GraphValue::Vertex(VId(id)), float(distance)])
                    .to_vec(),
            ),
            (
                "CALL fnx.core_number({labels:['H'],relations:['R'],\
                 direction:'undirected',parallel:'collapse',self_loops:'drop'}) \
                 YIELD vertex,core RETURN vertex,core ORDER BY vertex"
                    .to_owned(),
                Vec::new(),
            ),
            (
                "CALL fnx.core_number({relations:['S'],direction:'undirected',\
                 parallel:'collapse',self_loops:'drop'}) \
                 YIELD vertex,core RETURN vertex,core ORDER BY vertex"
                    .to_owned(),
                (1..=5)
                    .map(|id| vec![GraphValue::Vertex(VId(id)), scalar(0)])
                    .collect(),
            ),
        ] {
            let catalog = db.symbol_catalog_at(at).unwrap();
            let mut resident = db
                .authorized_read_session(
                    &cx,
                    &authority,
                    &token,
                    "main",
                    CatalogSymbolResolver::new(&catalog),
                    policy(100),
                    || 100,
                )
                .unwrap();
            assert_eq!(
                native_rows(resident.query(&cx, &text, &args).unwrap()),
                expected,
                "{text}"
            );
            let prepared = ordered.prepare(&cx, &text, &args).unwrap();
            let mut cursor = ordered
                .execute_ordered(&cx, &prepared, &args)
                .unwrap()
                .await
                .unwrap();
            assert_eq!(values(&mut cursor).await, expected, "{text}");
            drop(cursor);
            assert!(!ordered.is_closed());
        }
        drop(ordered);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
