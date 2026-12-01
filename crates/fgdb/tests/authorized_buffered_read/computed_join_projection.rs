//! Independent output reservations over real cold fixed-hop and walk sources.

use super::*;

#[test]
fn computed_join_indirect_property_copies_retain_independent_output_memory() {
    let ((), report) = run_async_under_lab(0xa6_0332, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, mut db, _, _) = fixed_join_fixture(&commit, false).await;
        let payload = CanonicalScalar::bytes(vec![0x69; 4096]).unwrap();
        let mut edit = WriteBatch::new(R);
        for eid in [EId(101), EId(102), EId(105)] {
            edit.set_edge_property(eid, P, Some(payload.clone()));
        }
        let at = db.write(&commit, edit).await.unwrap();
        let pool = MemoryPool::new(64 * 1024 * 1024, 0).unwrap();
        let authority = issuer();
        let token = authority.issue_at(&grant(100), 100).unwrap();
        let mut reader = Database::open_buffered_publication_with_vfs(
            &commit,
            vfs.clone(),
            vfs.memory.database_dir(),
            keys(),
            pool.clone(),
            limits(),
        )
        .await
        .unwrap()
        .into_authorized_read_session(
            &commit,
            &cx,
            &authority,
            &token,
            "main",
            at,
            GqlQueryPolicy::new(1000, 10, 1_000_000, 1_000_000),
            || 100,
        )
        .await
        .unwrap();
        let args = GqlParameters::new();
        let text = format!(
            "MATCH (a)-[r:R]->(b)-[s:R]->(c) RETURN r,s,[item IN [{}] | item.score] AS copies LIMIT 2",
            vec!["r,s"; 32].join(",")
        );
        let prepared = reader.prepare(&cx, &text, &args).unwrap();
        let mut cursor = reader.stream(&cx, &prepared, &args).unwrap();
        let first = cursor.next().await.unwrap().unwrap();
        let second = cursor.next().await.unwrap().unwrap();
        for (row, child) in [(&first, EId(102)), (&second, EId(105))] {
            assert_eq!(
                row.values(),
                &[
                    GraphValue::Edge(EId(101)),
                    GraphValue::Edge(child),
                    GraphValue::List(
                        vec![GraphValue::Scalar(payload.clone()); 64].into_boxed_slice()
                    ),
                ]
            );
        }
        cursor.close();
        drop(cursor);
        drop(reader);
        let both = pool.used();
        assert!(both >= 128 * 4096);
        drop(first);
        assert!(pool.used() < both);
        assert!(pool.used() >= 64 * 4096);
        drop(second);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn computed_join_outputs_keep_copied_ancestor_and_child_payloads_after_backtracking() {
    let ((), report) = run_async_under_lab(0xa6_0330, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, mut db, _, _) = fixed_join_fixture(&commit, false).await;
        let payload = CanonicalScalar::bytes(vec![0x67; 4096]).unwrap();
        let mut edit = WriteBatch::new(R);
        for eid in [EId(101), EId(102), EId(105)] {
            edit.set_edge_property(eid, P, Some(payload.clone()));
        }
        let at = db.write(&commit, edit).await.unwrap();
        let pool = MemoryPool::new(64 * 1024 * 1024, 0).unwrap();
        let authority = issuer();
        let token = authority.issue_at(&grant(100), 100).unwrap();
        let mut reader = Database::open_buffered_publication_with_vfs(
            &commit,
            vfs.clone(),
            vfs.memory.database_dir(),
            keys(),
            pool.clone(),
            limits(),
        )
        .await
        .unwrap()
        .into_authorized_read_session(
            &commit,
            &cx,
            &authority,
            &token,
            "main",
            at,
            GqlQueryPolicy::new(1000, 10, 1_000_000, 1_000_000),
            || 100,
        )
        .await
        .unwrap();
        let args = GqlParameters::new();
        let text = format!(
            "MATCH (a)-[r:R]->(b)-[s:R]->(c) RETURN r,s,[{}] AS copies LIMIT 2",
            vec!["r.score,s.score"; 32].join(",")
        );
        let prepared = reader.prepare(&cx, &text, &args).unwrap();
        let mut cursor = reader.stream(&cx, &prepared, &args).unwrap();
        assert_eq!(cursor.columns(), &["r", "s", "copies"]);
        let first = cursor.next().await.unwrap().unwrap();
        // Advancing replaces the first child with its next indexed sibling.
        // The copied payload must remain owned by the already-delivered row.
        let second = cursor.next().await.unwrap().unwrap();
        for (row, child) in [(&first, EId(102)), (&second, EId(105))] {
            assert_eq!(
                row.values(),
                &[
                    GraphValue::Edge(EId(101)),
                    GraphValue::Edge(child),
                    GraphValue::List(
                        vec![GraphValue::Scalar(payload.clone()); 64].into_boxed_slice()
                    ),
                ]
            );
        }
        cursor.close();
        drop(cursor);
        drop(reader);
        // The native row has only two identities and two property columns.
        // Its raw copy bound cannot cover these 128 distinct payload copies.
        let both = pool.used();
        assert!(both >= 128 * 4096, "both outputs retain full VM admission");
        drop(first);
        assert!(pool.used() < both, "join outputs have independent owners");
        assert!(
            pool.used() >= 64 * 4096,
            "the second row keeps its own charge"
        );
        drop(second);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn computed_join_host_memory_refusal_releases_the_frame_and_permits_reuse() {
    let ((), report) = run_async_under_lab(0xa6_0331, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, _db, _, at) = fixed_join_fixture(&commit, false).await;
        let pool = memory();
        let authority = issuer();
        let token = authority.issue_at(&grant(100), 100).unwrap();
        let mut reader = Database::open_buffered_publication_with_vfs(
            &commit,
            vfs.clone(),
            vfs.memory.database_dir(),
            keys(),
            pool.clone(),
            limits(),
        )
        .await
        .unwrap()
        .into_authorized_read_session(
            &commit,
            &cx,
            &authority,
            &token,
            "main",
            at,
            GqlQueryPolicy::new(1000, 10, 1_000_000, 1_000_000),
            || 100,
        )
        .await
        .unwrap();
        let payload_bytes = 1280 * 1024;
        let bytes = GraphValue::Scalar(CanonicalScalar::bytes(vec![0x68; payload_bytes]).unwrap());
        let args = GqlParameters::new()
            .with_list("payload", vec![bytes.clone()])
            .unwrap();
        let payload = GraphValue::List(vec![bytes].into_boxed_slice());
        let prepared = reader
            .prepare(
                &cx,
                "MATCH (a)-[r:R]->(b)-[s:R]->(c) RETURN r,s,{first:$payload,second:$payload} AS copies LIMIT 1",
                &args,
            )
            .unwrap();
        let mut cursor = reader.stream(&cx, &prepared, &args).unwrap();
        let occupied = pool.reserve(&cx, pool.available() - 2304 * 1024).unwrap();
        let refusal = cursor
            .next()
            .await
            .unwrap()
            .expect_err("both bound copies must exceed the available host pool");
        assert!(
            matches!(
                refusal,
                AuthorizedBufferedError::Read(fgdb::BufferedReadError::Memory(_))
            ),
            "{refusal:?}"
        );
        assert_eq!(cursor.state(), VertexScanState::Failed);
        assert!(cursor.next().await.is_none());
        drop(cursor);
        drop(occupied);
        assert!(!reader.is_closed());
        let mut cursor = reader.stream(&cx, &prepared, &args).unwrap();
        let held = cursor.next().await.unwrap().unwrap();
        assert_eq!(
            held.values(),
            &[
                GraphValue::Edge(EId(101)),
                GraphValue::Edge(EId(102)),
                GraphValue::map(vec![
                    ("first".into(), payload.clone()),
                    ("second".into(), payload),
                ])
                .unwrap(),
            ]
        );
        cursor.close();
        drop(cursor);
        drop(reader);
        assert!(pool.used() >= 2 * payload_bytes);
        drop(held);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn computed_walks_keep_visible_zero_hop_roots_when_the_relation_is_denied() {
    let ((), report) = run_async_under_lab(0xa6_0340, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let authority = issuer();
        let mut scope = grant(100);
        scope.relations = Scope::only([S]);
        let token = authority.issue_at(&scope, 100).unwrap();
        for hidden in [false, true] {
            let (vfs, _db, _, at) = fixed_join_fixture(&commit, hidden).await;
            let pool = memory();
            let mut reader = Database::open_buffered_publication_with_vfs(
                &commit,
                vfs.clone(),
                vfs.memory.database_dir(),
                keys(),
                pool.clone(),
                limits(),
            )
            .await
            .unwrap()
            .into_authorized_read_session(
                &commit,
                &cx,
                &authority,
                &token,
                "main",
                at,
                GqlQueryPolicy::new(100, 10, 1_000_000, 1_000_000),
                || 100,
            )
            .await
            .unwrap();
            let rows = collect(
                &mut reader,
                &cx,
                "MATCH p=(a)-[:R*0..2]->(b) RETURN p AS route,length(p)+1 AS depth,a.secret+1 AS masked ORDER BY route",
            )
            .await;
            assert_eq!(rows.len(), 3);
            for row in &rows {
                assert_eq!(row.values()[1], GraphValue::Scalar(CanonicalScalar::Int(1)));
                assert_eq!(row.values()[2], GraphValue::Scalar(CanonicalScalar::Null));
            }
            assert!(
                collect(
                    &mut reader,
                    &cx,
                    "MATCH p=(a)-[:R*1..2]->(b) RETURN p,length(p)+1 AS depth",
                )
                .await
                .is_empty()
            );
            assert!(!reader.is_closed());
            drop(reader);
            assert_eq!(pool.used(), 0);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn computed_walk_outputs_keep_independent_reservations_after_session_drop() {
    let ((), report) = run_async_under_lab(0xa6_0341, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, _db, _, at) = fixed_join_fixture(&commit, false).await;
        let pool = memory();
        let authority = issuer();
        let token = authority.issue_at(&grant(100), 100).unwrap();
        let mut reader = Database::open_buffered_publication_with_vfs(
            &commit,
            vfs.clone(),
            vfs.memory.database_dir(),
            keys(),
            pool.clone(),
            limits(),
        )
        .await
        .unwrap()
        .into_authorized_read_session(
            &commit,
            &cx,
            &authority,
            &token,
            "main",
            at,
            GqlQueryPolicy::new(1000, 10, 1_000_000, 1_000_000),
            || 100,
        )
        .await
        .unwrap();
        let payload = CanonicalScalar::bytes(vec![0x78; 32 * 1024]).unwrap();
        let args = GqlParameters::new()
            .with_scalar("payload", payload.clone())
            .unwrap();
        let prepared = reader
            .prepare(
                &cx,
                "MATCH p=(a)-[:R*0..2]->(b) RETURN p AS route,[$payload,$payload] AS copies ORDER BY route LIMIT 2",
                &args,
            )
            .unwrap();
        let mut cursor = reader.stream(&cx, &prepared, &args).unwrap();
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
        drop(reader);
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

#[test]
fn computed_endpoint_aliases_keep_masked_fields_and_independent_payload_reservations() {
    let ((), report) = run_async_under_lab(0xa6_0333, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, mut db, _, _) = fixed_join_fixture(&commit, true).await;
        let payload = CanonicalScalar::bytes(vec![0x6b; 4096]).unwrap();
        let mut edit = WriteBatch::new(R);
        for vertex in [VId(1), VId(2), VId(3)] {
            edit.set_vertex_property(vertex, P, Some(payload.clone()));
        }
        let at = db.write(&commit, edit).await.unwrap();
        let pool = MemoryPool::new(64 * 1024 * 1024, 0).unwrap();
        let authority = issuer();
        let token = authority.issue_at(&grant(100), 100).unwrap();
        let mut reader = Database::open_buffered_publication_with_vfs(
            &commit,
            vfs.clone(),
            vfs.memory.database_dir(),
            keys(),
            pool.clone(),
            limits(),
        )
        .await
        .unwrap()
        .into_authorized_read_session(
            &commit,
            &cx,
            &authority,
            &token,
            "main",
            at,
            GqlQueryPolicy::new(1000, 10, 1_000_000, 1_000_000),
            || 100,
        )
        .await
        .unwrap();
        let args = GqlParameters::new();
        let text = format!(
            "MATCH (a)-[r:R]->(b)-[s:R]->(c) RETURN r,s,[node IN [{}] | node.score] AS copies,startNode(r).secret AS masked LIMIT 2",
            vec!["startNode(r),endNode(r),startNode(s),endNode(s)"; 16].join(",")
        );
        let prepared = reader.prepare(&cx, &text, &args).unwrap();
        let mut cursor = reader.stream(&cx, &prepared, &args).unwrap();
        let first = cursor.next().await.unwrap().unwrap();
        let second = cursor.next().await.unwrap().unwrap();
        for (row, child) in [(&first, EId(102)), (&second, EId(105))] {
            assert_eq!(
                row.values(),
                &[
                    GraphValue::Edge(EId(101)),
                    GraphValue::Edge(child),
                    GraphValue::List(
                        vec![GraphValue::Scalar(payload.clone()); 64].into_boxed_slice()
                    ),
                    GraphValue::Scalar(CanonicalScalar::Null),
                ]
            );
        }
        cursor.close();
        drop(cursor);
        drop(reader);
        let both = pool.used();
        assert!(both >= 128 * 4096);
        drop(first);
        assert!(pool.used() < both);
        assert!(pool.used() >= 64 * 4096);
        drop(second);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
