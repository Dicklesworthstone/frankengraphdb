//! Proved identity correlations narrow cold graph roots before native and
//! signed admission, while the original left bag keeps every occurrence.
use super::*;
use fgdb_gql::{GqlBudgetDimension, GqlQueryError};

fn vertex(id: u128) -> GraphValue {
    GraphValue::Vertex(VId(id))
}

fn edge(id: u128) -> GraphValue {
    GraphValue::Edge(EId(id))
}

fn bounded(records: u64) -> GqlQueryPolicy {
    GqlQueryPolicy::new(records, 100, 1_000_000, 1_000_000)
}

#[test]
fn cold_seeded_vertex_identities_preserve_bags_scope_and_historical_properties() {
    let ((), report) = run_async_under_lab(0xa8_0260, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let authority = issuer();
        let token = authority.issue_at(&grant(1, 2), 100).unwrap();
        for hidden in [false, true] {
            let (vfs, _db, old, current) = fixture(&commit, hidden).await;
            for (at, score) in [(old, 3), (current, 30), (old, 3)] {
                for (text, items, copies) in [
                    (
                        "UNWIND $items AS n MATCH (n:L) \
                         RETURN n,n.score AS score,n.secret AS hidden ORDER BY n",
                        vec![vertex(1), vertex(1)],
                        2,
                    ),
                    (
                        "UNWIND $items AS n MATCH (n:L) \
                         RETURN n,n.score AS score,n.secret AS hidden ORDER BY n",
                        // Sorted point order reaches the missing root first.
                        // An absent candidate must not exhaust the live source.
                        vec![vertex(0), vertex(1)],
                        1,
                    ),
                    (
                        "UNWIND $items AS wanted MATCH (n:L) WHERE id(n)=wanted \
                         RETURN n,n.score AS score,n.secret AS hidden ORDER BY n",
                        vec![scalar(1), scalar(1)],
                        2,
                    ),
                    (
                        "UNWIND $items AS wanted WITH wanted MATCH (n:L) \
                         WHERE wanted=elementId(n) \
                         RETURN n,n.score AS score,n.secret AS hidden ORDER BY n",
                        vec![
                            GraphValue::Scalar(CanonicalScalar::ucs_basic_text("1").unwrap()),
                            GraphValue::Scalar(CanonicalScalar::ucs_basic_text("1").unwrap()),
                        ],
                        2,
                    ),
                ] {
                    let args = GqlParameters::new().with_list("items", items).unwrap();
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
                        bounded(1),
                    )
                    .await;
                    let prepared = ordered.prepare(&cx, text, &args).unwrap();
                    let execution = ordered.execute_ordered(&cx, &prepared, &args).unwrap();
                    assert_send(&execution);
                    let mut cursor = execution.await.unwrap_or_else(|error| {
                        panic!("{text}; hidden={hidden}; at={at:?}: {error:?}")
                    });
                    assert_eq!(cursor.snapshot_seq(), at);
                    assert_eq!(
                        values(&mut cursor).await,
                        vec![vec![vertex(1), scalar(score), null()]; copies],
                        "{text}; hidden={hidden}; at={at:?}",
                    );
                    drop(cursor);
                    assert!(!ordered.is_closed());
                    // The native and signed limits remain real: an unbound
                    // MATCH cannot acquire a fresh allowance per source pull.
                    let empty = GqlParameters::new();
                    let unbound = ordered
                        .prepare(&cx, "MATCH (n:L) RETURN n ORDER BY n", &empty)
                        .unwrap();
                    assert!(
                        ordered
                            .execute_ordered(&cx, &unbound, &empty)
                            .unwrap()
                            .await
                            .is_err()
                    );
                    drop(ordered);
                    assert_eq!(pool.used(), 0);
                }
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_seeded_hidden_missing_and_nonvertex_roots_have_no_logical_debit() {
    let ((), report) = run_async_under_lab(0xa8_0261, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let authority = issuer();
        let token = authority.issue_at(&grant(0, 0), 100).unwrap();
        for hidden in [false, true] {
            let (vfs, _db, old, current) = fixture(&commit, hidden).await;
            for at in [old, current] {
                for items in [
                    vec![vertex(10), vertex(999)],
                    vec![null(), scalar(1)],
                    vec![],
                ] {
                    let args = GqlParameters::new().with_list("items", items).unwrap();
                    for text in [
                        "UNWIND $items AS n MATCH (n:L) RETURN n,n.score AS score ORDER BY n",
                        "UNWIND $items AS n MATCH (n:L)-[r:R]->(m:L) RETURN r ORDER BY r",
                        "UNWIND $items AS n MATCH (n:L)-[r:R]->(m:L)-[s:R]->(p:L) \
                         RETURN r,s ORDER BY r,s",
                        "UNWIND $items AS n MATCH (n:L)-[:R*0..2]->(m:L) RETURN m ORDER BY m",
                    ] {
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
                            bounded(0),
                        )
                        .await;
                        let prepared = ordered.prepare(&cx, text, &args).unwrap();
                        let mut cursor = ordered
                            .execute_ordered(&cx, &prepared, &args)
                            .unwrap()
                            .await
                            .unwrap_or_else(|error| panic!("{text}: {error:?}"));
                        assert!(values(&mut cursor).await.is_empty(), "{text}");
                        drop(cursor);
                        assert!(!ordered.is_closed());
                        drop(ordered);
                        assert_eq!(pool.used(), 0);
                    }
                }
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_seeded_edges_joins_and_walks_spend_only_reached_candidates() {
    let ((), report) = run_async_under_lab(0xa8_0262, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let authority = issuer();
        for hidden in [false, true] {
            let (vfs, _db, old, current) = fixture(&commit, hidden).await;
            for at in [old, current] {
                for (text, seed, records, nodes, expected) in [
                    (
                        "UNWIND $items AS a MATCH (a:L)-[r:R]->(b:L) \
                         RETURN r,b ORDER BY r",
                        1,
                        2,
                        4,
                        vec![vec![edge(101), vertex(2)], vec![edge(102), vertex(2)]],
                    ),
                    (
                        "UNWIND $items AS a MATCH (a:L)<-[r:R]-(b:L) \
                         RETURN r,b ORDER BY r",
                        2,
                        2,
                        4,
                        vec![vec![edge(101), vertex(1)], vec![edge(102), vertex(1)]],
                    ),
                    (
                        "UNWIND $items AS a MATCH (a:L)-[r:R]->(b:L)-[s:R]->(c:L) \
                         RETURN r,s,c ORDER BY r,s",
                        1,
                        4,
                        8,
                        vec![
                            vec![edge(101), edge(103), vertex(3)],
                            vec![edge(102), edge(103), vertex(3)],
                        ],
                    ),
                    (
                        "UNWIND $items AS a MATCH (a:L)-[:R*0..2]->(b:L) \
                         RETURN b ORDER BY b",
                        1,
                        5,
                        9,
                        vec![
                            vec![vertex(1)],
                            vec![vertex(2)],
                            vec![vertex(2)],
                            vec![vertex(3)],
                            vec![vertex(3)],
                        ],
                    ),
                ] {
                    let args = GqlParameters::new()
                        .with_list("items", vec![vertex(seed)])
                        .unwrap();
                    let token = authority.issue_at(&grant(nodes, 100), 100).unwrap();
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
                        bounded(records),
                    )
                    .await;
                    let prepared = ordered.prepare(&cx, text, &args).unwrap();
                    let mut cursor = ordered
                        .execute_ordered(&cx, &prepared, &args)
                        .unwrap()
                        .await
                        .unwrap_or_else(|error| panic!("{text}; hidden={hidden}: {error:?}"));
                    assert_eq!(values(&mut cursor).await, expected, "{text}");
                    drop(cursor);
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
fn cold_seeded_undirected_roots_deduplicate_edges_but_keep_orientations_and_self_loops() {
    let ((), report) = run_async_under_lab(0xa8_0263, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, mut db, _, _) = fixture(&commit, true).await;
        let mut extra = WriteBatch::new(R);
        extra.add_edge(EId(104), VId(2), VId(2), vec![]);
        extra.add_edge(EId(105), VId(4), VId(5), vec![]);
        let at = db.write(&commit, extra).await.unwrap();
        let authority = issuer();
        // Three non-loop edges and one self-loop are admitted exactly once.
        let token = authority.issue_at(&grant(7, 6), 100).unwrap();
        let args = GqlParameters::new()
            .with_list("items", vec![vertex(2), vertex(1)])
            .unwrap();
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
            bounded(4),
        )
        .await;
        let prepared = ordered
            .prepare(
                &cx,
                "UNWIND $items AS a MATCH (a:L)-[r:R]-(b:L) RETURN a,r,b ORDER BY r,a",
                &args,
            )
            .unwrap();
        let mut cursor = ordered
            .execute_ordered(&cx, &prepared, &args)
            .unwrap()
            .await
            .unwrap();
        assert_eq!(
            values(&mut cursor).await,
            vec![
                vec![vertex(1), edge(101), vertex(2)],
                vec![vertex(2), edge(101), vertex(1)],
                vec![vertex(1), edge(102), vertex(2)],
                vec![vertex(2), edge(102), vertex(1)],
                vec![vertex(2), edge(103), vertex(3)],
                vec![vertex(2), edge(104), vertex(2)],
            ],
        );
        drop(cursor);
        drop(ordered);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_seeded_call_bodies_keep_cumulative_limits_and_zero_output_cannot_hide_refusals() {
    let ((), report) = run_async_under_lab(0xa8_0264, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, _db, at, _) = fixture(&commit, true).await;
        let authority = issuer();
        let args = GqlParameters::new()
            .with_list("items", vec![vertex(1), vertex(1)])
            .unwrap();
        let text = "UNWIND $items AS wanted CALL (wanted) { \
                    MATCH (n:L) WHERE n=wanted RETURN n } RETURN n ORDER BY n";
        for (nodes, records, succeeds) in [(2, 2, true), (1, 2, false), (2, 1, false)] {
            for zero in [false, true] {
                let token = authority.issue_at(&grant(nodes, 2), 100).unwrap();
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
                    bounded(records),
                )
                .await;
                let text = format!("{text}{}", if zero { " LIMIT 0" } else { "" });
                let prepared = ordered.prepare(&cx, &text, &args).unwrap();
                let result = ordered
                    .execute_ordered(&cx, &prepared, &args)
                    .unwrap()
                    .await;
                if succeeds {
                    let mut cursor = result.unwrap();
                    assert_eq!(
                        values(&mut cursor).await,
                        if zero {
                            vec![]
                        } else {
                            vec![vec![vertex(1)]; 2]
                        },
                    );
                    drop(cursor);
                } else {
                    let error = result.unwrap_err();
                    if nodes == 1 {
                        assert!(matches!(error, NativeSpoolError::Authorized(error)
                            if matches!(*error, QueryError::Authorization(
                                Error::LimitExceeded(LimitDimension::Nodes)))));
                    } else {
                        assert!(matches!(error, NativeSpoolError::Authorized(error)
                            if matches!(*error,
                                QueryError::Stream(GqlQueryError::Rows(ref error))
                                | QueryError::Set(GqlQueryError::Rows(ref error))
                                if error.dimension == GqlBudgetDimension::SnapshotRecords
                                    && error.observed == 2 && error.limit == 1)));
                    }
                }
                assert!(!ordered.is_closed());
                let empty = GqlParameters::new();
                let recovery = ordered.prepare(&cx, "RETURN 9 AS value", &empty).unwrap();
                let mut cursor = ordered
                    .execute_ordered(&cx, &recovery, &empty)
                    .unwrap()
                    .await
                    .unwrap();
                assert_eq!(values(&mut cursor).await, vec![vec![scalar(9)]]);
                drop(cursor);
                drop(ordered);
                assert_eq!(pool.used(), 0);
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_seeded_pending_drop_releases_points_selected_edges_and_walk_roots() {
    let ((), report) = run_async_under_lab(0xa8_0265, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, _db, at, _) = fixture(&commit, true).await;
        let authority = issuer();
        let token = authority.issue_at(&grant(100, 100), 100).unwrap();
        let args = GqlParameters::new()
            .with_list("items", vec![vertex(2), vertex(1)])
            .unwrap();
        for text in [
            "UNWIND $items AS n MATCH (n:L) RETURN n,n.score AS score ORDER BY n",
            "UNWIND $items AS n MATCH (n:L)-[r:R]->(m:L) RETURN r ORDER BY r",
            "UNWIND $items AS n MATCH (n:L)-[r:R]->(m:L)-[s:R]->(p:L) \
             RETURN r,s ORDER BY r,s",
            "UNWIND $items AS n MATCH (n:L)-[:R*0..2]->(m:L) RETURN m ORDER BY m",
        ] {
            let pool = memory();
            let (mut ordered, files) = session(
                &commit,
                &cx,
                &vfs,
                &pool,
                &authority,
                &token,
                at,
                || 100,
                bounded(100),
            )
            .await;
            let prepared = ordered.prepare(&cx, text, &args).unwrap();
            let baseline = pool.used();
            let before = observations(&files);
            vfs.reset();
            let unpolled = ordered.execute_ordered(&cx, &prepared, &args).unwrap();
            assert_send(&unpolled);
            drop(unpolled);
            assert!(!ordered.is_closed());
            assert_eq!(pool.used(), baseline);
            assert_eq!(observations(&files), before);
            assert_eq!(vfs.reads.load(Ordering::SeqCst), 0);

            vfs.pause.store(true, Ordering::SeqCst);
            let mut pending = Box::pin(ordered.execute_ordered(&cx, &prepared, &args).unwrap());
            let mut polls = 0;
            poll_fn(|task| {
                polls += 1;
                assert!(
                    polls <= 1024,
                    "selected roots must reach a cold source read"
                );
                assert!(pending.as_mut().poll(task).is_pending());
                if vfs.reads.load(Ordering::SeqCst) != 0 {
                    Poll::Ready(())
                } else {
                    task.waker().wake_by_ref();
                    Poll::Pending
                }
            })
            .await;
            drop(pending);
            assert!(ordered.is_closed(), "{text}");
            drop(ordered);
            assert_eq!(pool.used(), 0, "{text}");
            vfs.pause.store(false, Ordering::SeqCst);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
