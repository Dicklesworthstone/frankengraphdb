//! Real host-pool obligations of the computed cold vertex profile.

use super::*;

#[test]
fn computed_cold_payloads_keep_their_growing_guard_after_source_and_session_drop() {
    let ((), report) = run_async_under_lab(0xa6_0310, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, mut db, _, _) = fixture(&commit, false).await;
        let payload = CanonicalScalar::bytes(vec![0x63; 4096]).unwrap();
        let mut edit = WriteBatch::new(R);
        edit.set_vertex_property(VId(1), P, Some(payload.clone()));
        let at = db.write(&commit, edit).await.unwrap();
        let pool = memory();
        let authority = issuer();
        let token = authority.issue_at(&grant(2), 100).unwrap();
        let mut reader = session(&commit, &cx, &vfs, &pool, &authority, &token, at, || 100).await;
        let args = GqlParameters::new();
        // The native input deduplicates n.score to one property column. More
        // output copies than its raw row reservation can cover require the
        // record's growing VM reservation to survive with the returned row.
        let text = format!(
            "MATCH (n) RETURN n, [{}] AS payload LIMIT 1",
            vec!["n.score"; 64].join(",")
        );
        let prepared = reader.prepare(&cx, &text, &args).unwrap();
        let mut cursor = reader.stream(&cx, &prepared, &args).unwrap();
        let held = cursor.next().await.unwrap().unwrap();
        assert_eq!(cursor.columns(), &["n", "payload"]);
        assert_eq!(
            cursor.state(),
            VertexScanState::Open,
            "the suffix is still unevaluated"
        );
        cursor.close();
        drop(cursor);
        assert!(!reader.is_closed());
        drop(reader);
        assert_eq!(
            held.values(),
            &[
                GraphValue::Vertex(VId(1)),
                GraphValue::List(vec![GraphValue::Scalar(payload); 64].into_boxed_slice()),
            ]
        );
        assert!(
            pool.used() >= 64 * 4096,
            "all independently owned payloads remain admitted after record and source drop"
        );
        drop(held);
        assert_eq!(
            pool.used(),
            0,
            "the final row refunds its copy and VM reservations"
        );
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn cold_computed_bound_payload_refuses_host_memory_and_can_be_reexecuted() {
    let ((), report) = run_async_under_lab(0xa6_0311, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, _db, _, at) = fixture(&commit, false).await;
        let pool = memory();
        let authority = issuer();
        let token = authority.issue_at(&grant(2), 100).unwrap();
        let mut reader = session(&commit, &cx, &vfs, &pool, &authority, &token, at, || 100).await;
        let payload_bytes = 1280 * 1024;
        let bytes = GraphValue::Scalar(CanonicalScalar::bytes(vec![0x64; payload_bytes]).unwrap());
        let args = GqlParameters::new()
            .with_list("payload", vec![bytes.clone()])
            .unwrap();
        let payload = GraphValue::List(vec![bytes].into_boxed_slice());
        let prepared = reader
            .prepare(
                &cx,
                "MATCH (n) RETURN n, {first:$payload,second:$payload} AS payload LIMIT 1",
                &args,
            )
            .unwrap();
        let mut cursor = reader.stream(&cx, &prepared, &args).unwrap();
        // Leave room for the format-bounded cold frame workspace. The two
        // 1.25 MiB copies exceed the remaining allowance during projection.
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
        assert!(
            !reader.is_closed(),
            "ordinary resource refusal preserves the session"
        );

        let mut cursor = reader.stream(&cx, &prepared, &args).unwrap();
        let held = cursor.next().await.unwrap().unwrap();
        assert_eq!(
            held.values(),
            &[
                GraphValue::Vertex(VId(1)),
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
