//! Successive nullable scopes keep their own witnesses, authority and cut.
use super::*;

type Edge = (u128, u128, u128, i64);

fn edges(current: bool) -> Vec<Edge> {
    if current {
        vec![(101, 1, 2, 17), (103, 2, 3, 5), (104, 3, 3, 11)]
    } else {
        vec![(101, 1, 2, 7), (102, 1, 2, 9), (103, 2, 3, 5)]
    }
}

fn nullable(matches: Vec<Edge>) -> Vec<Option<Edge>> {
    if matches.is_empty() {
        vec![None]
    } else {
        matches.into_iter().map(Some).collect()
    }
}

// Literal finite relation products. Each MATCH is a separate edge-uniqueness
// domain, so the same physical identity may witness two different clauses.
// Absence is extended once per incoming binding, including an already-null
// binding; a required continuation instead removes an absent binding.
fn expected(current: bool, shape: usize, threshold: i64) -> Vec<Vec<GraphValue>> {
    let edges = edges(current);
    let score = |id| match id {
        1 if current => 30,
        1 | 3 => 3,
        2 => 1,
        _ => unreachable!(),
    };
    let mut rows = Vec::new();
    for &(r, a, b, _) in &edges {
        let first = nullable(
            edges
                .iter()
                .copied()
                .filter(|&(_, from, _, value)| from == b && value >= threshold)
                .collect(),
        );
        for s in first {
            let endpoint = if shape == 0 { Some(a) } else { s.map(|e| e.2) };
            let witnesses: Vec<_> = edges
                .iter()
                .copied()
                .filter(|&(_, from, to, _)| {
                    if shape == 2 {
                        Some(from) == endpoint
                    } else {
                        Some(to) == endpoint
                    }
                })
                .collect();
            let second: Vec<_> = if shape == 2 {
                witnesses.into_iter().map(Some).collect()
            } else {
                nullable(witnesses)
            };
            for t in second {
                rows.push(vec![
                    GraphValue::Edge(EId(r)),
                    scalar(score(a)),
                    s.map_or_else(null, |edge| GraphValue::Edge(EId(edge.0))),
                    s.map_or_else(null, |edge| scalar(score(edge.2))),
                    t.map_or_else(null, |edge| GraphValue::Edge(EId(edge.0))),
                    t.map_or_else(null, |edge| {
                        scalar(score(if shape == 2 { edge.2 } else { edge.1 }))
                    }),
                    null(),
                    null(),
                ]);
            }
        }
    }
    rows.sort();
    rows
}

#[test]
fn successive_cold_scopes_keep_nulls_parallel_edges_loops_masks_and_history() {
    let ((), report) = run_async_under_lab(0xa8_0270, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let authority = issuer();
        let token = authority.issue_at(&grant(10_000, 100), 100).unwrap();
        let args = GqlParameters::new();
        for hidden in [false, true] {
            let (vfs, mut db, old, _) = fixture(&commit, hidden).await;
            let mut edit = WriteBatch::new(R);
            edit.delete_edge(EId(102));
            edit.add_edge(
                EId(104),
                VId(3),
                VId(3),
                vec![(P, CanonicalScalar::Int(11))],
            );
            let current = db.write(&commit, edit).await.unwrap();
            for (at, changed) in [(old, false), (current, true)] {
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
                for (shape, continuation) in [
                    (0, "OPTIONAL MATCH (a)<-[t:R|S]-(d) WHERE d.score > 0"),
                    (1, "OPTIONAL MATCH (c)<-[t:R|S]-(d) WHERE d.score > 0"),
                    (2, "MATCH (c)-[t:R|S]->(d) WHERE d.score > 0"),
                ] {
                    for threshold in [0, 10] {
                        let text = format!(
                            "MATCH (a)-[r:R]->(b) \
                             OPTIONAL MATCH (b)-[s:R]->(c) WHERE s.score >= {threshold} \
                             {continuation} RETURN r,a.score AS first,s,c.score AS middle,\
                             t,d.score AS last,s.secret AS hidden_first,t.secret AS hidden_last \
                             ORDER BY r,s,t",
                        );
                        let prepared = ordered.prepare(&cx, &text, &args).unwrap();
                        let mut cursor = ordered
                            .execute_ordered(&cx, &prepared, &args)
                            .unwrap()
                            .await
                            .unwrap_or_else(|error| panic!("{text}: {error:?}"));
                        assert_eq!(cursor.snapshot_seq(), at);
                        let mut actual = values(&mut cursor).await;
                        actual.sort();
                        assert_eq!(
                            actual,
                            expected(changed, shape, threshold),
                            "hidden={hidden}; cut={at:?}; {text}",
                        );
                        drop(cursor);
                        assert!(!ordered.is_closed());
                    }
                }
                drop(ordered);
                assert_eq!(pool.used(), 0);
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

const TWO_OPTIONALS: &str = "MATCH (a)-[r:R]->(b) \
    OPTIONAL MATCH (b)-[s:R]->(c) \
    OPTIONAL MATCH (a)<-[t:R|S]-(d) \
    RETURN r,s,t ORDER BY r,s,t";

#[test]
fn successive_cold_scopes_share_one_signed_source_allowance_and_restore_on_refusal() {
    let ((), report) = run_async_under_lab(0xa8_0271, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let authority = issuer();
        let args = GqlParameters::new();
        for hidden in [false, true] {
            let (vfs, _db, at, _) = fixture(&commit, hidden).await;
            for nodes in [13, 14] {
                // Six root endpoints, four in the first optional and four in
                // the second. Copying carried bindings spends no new credit.
                let token = authority.issue_at(&grant(nodes, 4), 100).unwrap();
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
                    policy(4),
                )
                .await;
                let prepared = ordered.prepare(&cx, TWO_OPTIONALS, &args).unwrap();
                {
                    let result = ordered
                        .execute_ordered(&cx, &prepared, &args)
                        .unwrap()
                        .await;
                    if nodes == 13 {
                        assert!(matches!(result, Err(NativeSpoolError::Authorized(error))
                            if matches!(*error, QueryError::Authorization(
                                Error::LimitExceeded(LimitDimension::Nodes)))));
                    } else {
                        let mut cursor = result.unwrap();
                        let mut actual = values(&mut cursor).await;
                        actual.sort();
                        let mut want: Vec<_> = expected(false, 0, 0)
                            .into_iter()
                            .map(|row| vec![row[0].clone(), row[2].clone(), row[4].clone()])
                            .collect();
                        want.sort();
                        assert_eq!(actual, want);
                    }
                }
                assert!(!ordered.is_closed());
                let retry = ordered
                    .prepare(&cx, "MATCH (a)-[r:R]->(b) RETURN r ORDER BY r", &args)
                    .unwrap();
                let mut cursor = ordered
                    .execute_ordered(&cx, &retry, &args)
                    .unwrap()
                    .await
                    .unwrap();
                assert_eq!(values(&mut cursor).await.len(), 3);
                drop(cursor);
                drop(ordered);
                assert_eq!(pool.used(), 0);
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn dropping_a_pending_successive_scope_spill_releases_every_live_frame() {
    let ((), report) = run_async_under_lab(0xa8_0272, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let authority = issuer();
        let token = authority.issue_at(&grant(100, 10), 100).unwrap();
        let args = GqlParameters::new();
        let (vfs, _db, at, _) = fixture(&commit, true).await;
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
            policy(10),
        )
        .await;
        let prepared = ordered.prepare(&cx, TWO_OPTIONALS, &args).unwrap();
        let before = observations(&files);
        let baseline = pool.used();
        vfs.reset();
        drop(ordered.execute_ordered(&cx, &prepared, &args).unwrap());
        assert_eq!(observations(&files), before);
        assert_eq!(vfs.reads.load(Ordering::SeqCst), 0);
        assert_eq!(pool.used(), baseline);
        assert!(!ordered.is_closed());

        for file in &files {
            file.0.lock().unwrap().pending_write = true;
        }
        let mut pending = Box::pin(ordered.execute_ordered(&cx, &prepared, &args).unwrap());
        poll_fn(|task| {
            assert!(pending.as_mut().poll(task).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_ne!(observations(&files), before);
        assert!(vfs.reads.load(Ordering::SeqCst) > 0);
        drop(pending);
        assert!(ordered.is_closed());
        assert_eq!(pool.used(), 0);
        assert!(matches!(
            ordered.prepare(&cx, "RETURN 1 AS value", &args),
            Err(QueryError::Authorization(Error::ExecutionStopped))
        ));
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
