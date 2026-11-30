//! Bounded path-ordered computations use the real cold root/incidence owner.

use super::*;

#[test]
fn computed_walks_match_historical_eager_paths_and_private_ordering_keys() {
    let ((), report) = run_async_under_lab(0x6275_6740, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, reference) = history(&commit).await;
        let pool = pool();
        let mut view = Database::open_buffered_read_view_with_vfs(
            &commit,
            vfs.clone(),
            vfs.database_dir(),
            keys(),
            pool.clone(),
            limits(),
        )
        .await
        .unwrap();
        for by in [7, 20] {
            let args = GqlParameters::new().with_int64("by", by).unwrap();
            for (index, text) in [
                "MATCH p=(a)-[:R*0..3]->(b) RETURN p AS route,length(p)+$by AS score,a.p+b.p AS endpoints ORDER BY route",
                "MATCH p=(a)<-[:R*0..3]-(b) RETURN p AS route,length(p)+$by AS score,a.p+b.p AS endpoints ORDER BY route",
                "MATCH p=(a)-[:R*0..3]-(b) RETURN p AS route,length(p)+$by AS score ORDER BY route",
                "MATCH p=(a)-[:R*0..3]->(b) RETURN {route:p,hops:length(p)+$by,first:a.p,last:b.p} AS document ORDER BY p SKIP 1 LIMIT 2",
                "MATCH p=(a)-[:R*0..3]->(b) RETURN $by AS repeated ORDER BY p",
                "MATCH p=(a)-[:R*0..3]->(b) RETURN p,length(p)+$by AS score LIMIT 0",
            ]
            .into_iter()
            .enumerate()
            {
                let prepared = projection(text, &args);
                for seq in 0..=3 {
                    let at = CommitSeq(seq);
                    let expected = reference
                        .execute_graph_set_governed_at(&cx, &prepared, at, query_policy())
                        .unwrap()
                        .value;
                    let mut cursor = view
                        .stream_graph_projection_governed_at(&cx, &prepared, at, query_policy())
                        .unwrap();
                    assert_eq!(cursor.snapshot_seq(), at);
                    let mut actual = Vec::new();
                    while let Some(row) = cursor.next().await {
                        actual.push(row.unwrap().as_ref().clone());
                    }
                    assert_eq!(actual, expected, "{text} at {seq}, by {by}");
                    if index == 0 {
                        // Four isolated zero-hop roots, four one-hop edges and
                        // three two-hop routes at cut 1. Removing vertex 3
                        // removes its root and both routes that end there.
                        assert_eq!(actual.len(), [0, 11, 8, 8][seq as usize]);
                    }
                    assert_eq!(cursor.row_stats().result_rows, actual.len() as u64);
                    assert_eq!(cursor.state(), VertexScanState::Exhausted);
                    assert!(cursor.next().await.is_none());
                }
            }
        }
        drop(view);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn computed_walks_reject_unproved_order_and_validate_the_unselected_suffix() {
    let ((), report) = run_async_under_lab(0x6275_6741, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, _) = history(&commit).await;
        let pool = pool();
        let mut view = Database::open_buffered_read_view_with_vfs(
            &commit,
            vfs.clone(),
            vfs.database_dir(),
            keys(),
            pool.clone(),
            limits(),
        )
        .await
        .unwrap();
        let args = GqlParameters::new();
        let baseline = pool.used();
        let before = view.buffer_stats();
        for text in [
            "MATCH p=(a)-[:R*0..3]->(b) RETURN p AS route,length(p)+1 AS score ORDER BY route DESC LIMIT 0",
            "MATCH p=(a)-[:R*0..3]->(b) RETURN p AS route,length(p)+1 AS score ORDER BY score,route LIMIT 0",
            "MATCH p=(a)-[:R*0..3]->(b) RETURN DISTINCT p,length(p)+1 AS score LIMIT 0",
            "MATCH p=ANY SHORTEST WALK (a)-[:R*0..3]->(b) RETURN p,length(p)+1 AS score LIMIT 0",
        ] {
            let prepared = projection(text, &args);
            assert!(
                view.stream_graph_projection_governed(&cx, &prepared, query_policy())
                    .is_err(),
                "{text}"
            );
            assert_eq!(view.buffer_stats(), before);
            assert_eq!(pool.used(), baseline);
        }

        for count in [0, 1] {
            let prepared = projection(
                &format!(
                    "MATCH p=(a)-[:R*0..3]->(b) RETURN p AS route,12/(length(p)-1) AS score ORDER BY route LIMIT {count}"
                ),
                &args,
            );
            let mut policy = query_policy();
            policy.rows = GqlExecutionBudget::new(1000, count);
            let mut cursor = view
                .stream_graph_projection_governed(&cx, &prepared, policy)
                .unwrap();
            if count == 1 {
                let row = cursor.next().await.unwrap().unwrap();
                assert_eq!(
                    row.values()[1],
                    GraphValue::Scalar(CanonicalScalar::Int(-12))
                );
            }
            assert!(matches!(
                cursor.next().await,
                Some(Err(GqlQueryError::Source(ScanError::Projection {
                    row: 1,
                    column: 1,
                    ..
                })))
            ));
            assert_eq!(cursor.row_stats().result_rows, count);
            assert_eq!(cursor.state(), VertexScanState::Failed);
            assert!(cursor.next().await.is_none());
        }

        let prepared = projection(
            "MATCH p=(a)-[:R*0..3]->(b) RETURN p,length(p)+1 AS score",
            &args,
        );
        let mut one = query_policy();
        one.rows = GqlExecutionBudget::new(1000, 1);
        let mut cursor = view
            .stream_graph_projection_governed(&cx, &prepared, one)
            .unwrap();
        drop(cursor.next().await.unwrap().unwrap());
        assert!(matches!(
            cursor.next().await,
            Some(Err(GqlQueryError::Rows(_)))
        ));
        assert_eq!(cursor.state(), VertexScanState::Failed);
        assert!(cursor.next().await.is_none());
        drop(cursor);

        let trace = Arc::new(SimulationCheckpointProbe::new(None));
        let controlled = cx.with_checkpoint_probe(Arc::clone(&trace));
        let cursor = view
            .stream_graph_projection_governed(&controlled, &prepared, query_policy())
            .unwrap();
        let opening = trace.calls();
        drop(cursor);
        let probe = Arc::new(SimulationCheckpointProbe::new(Some(opening + 1)));
        let controlled = cx.with_checkpoint_probe(Arc::clone(&probe));
        let mut cursor = view
            .stream_graph_projection_governed(&controlled, &prepared, query_policy())
            .unwrap();
        assert!(cursor.next().await.unwrap().is_err());
        assert_eq!(probe.calls(), opening + 1);
        assert_eq!(cursor.state(), VertexScanState::Failed);
        assert!(cursor.next().await.is_none());
        drop(cursor);
        let mut cursor = view
            .stream_graph_projection_governed(&cx, &prepared, query_policy())
            .unwrap();
        let mut count = 0;
        while let Some(row) = cursor.next().await {
            row.unwrap();
            count += 1;
        }
        assert_eq!(count, 8);
        assert_eq!(cursor.state(), VertexScanState::Exhausted);
        drop(cursor);
        drop(view);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn computed_walk_rows_keep_independent_vm_charges_after_cursor_and_view_drop() {
    let ((), report) = run_async_under_lab(0x6275_6742, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, _) = history(&commit).await;
        let pool = pool();
        let mut view = Database::open_buffered_read_view_with_vfs(
            &commit,
            vfs.clone(),
            vfs.database_dir(),
            keys(),
            pool.clone(),
            limits(),
        )
        .await
        .unwrap();
        let payload = CanonicalScalar::bytes(vec![0x77; 32 * 1024]).unwrap();
        let args = GqlParameters::new()
            .with_scalar("payload", payload.clone())
            .unwrap();
        let prepared = projection(
            "MATCH p=(a)-[:R*0..2]->(b) RETURN p AS route,[$payload,$payload] AS copies ORDER BY route LIMIT 2",
            &args,
        );
        let mut cursor = view
            .stream_graph_projection_governed(&cx, &prepared, query_policy())
            .unwrap();
        let first = cursor.next().await.unwrap().unwrap();
        let second = cursor.next().await.unwrap().unwrap();
        let expected = GraphValue::List(
            vec![
                GraphValue::Scalar(payload.clone()),
                GraphValue::Scalar(payload),
            ]
            .into_boxed_slice(),
        );
        assert_eq!(first.values()[1], expected);
        assert_eq!(second.values()[1], expected);
        cursor.close();
        drop(cursor);
        drop(view);
        let held = pool.used();
        assert!(held >= 128 * 1024);
        drop(first);
        assert!(pool.used() < held);
        assert!(pool.used() >= 64 * 1024);
        drop(second);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
