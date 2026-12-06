//! Native singleton programs keep the ordinary cold source owner and signed
//! permit without reading graph payloads or allocating external sort files.
use super::*;
use fgdb_gql::{
    GlaLimitDimension, GqlBudgetDimension, GqlQueryError, GraphIntegerErrorKind,
    GraphSetExecutionError,
};

fn integer(value: i64) -> GraphValue {
    GraphValue::Scalar(CanonicalScalar::Int(value))
}

fn row(values: Vec<GraphValue>) -> GraphValueRow {
    GraphValueRow::from_owned_values(values)
}

#[allow(clippy::too_many_arguments)]
async fn scalar_session<'a, C: FnMut() -> u64 + Send>(
    commit: &CommitCx,
    cx: &QueryCx,
    vfs: &GateVfs,
    pool: &MemoryPool,
    authority: &'a Authority,
    token: &CapabilityToken,
    at: CommitSeq,
    policy: GqlQueryPolicy,
    clock: C,
) -> AuthorizedReadSession<
    'a,
    impl GraphSymbolResolver + use<C>,
    C,
    AuthorizedBufferedReadSource<GateVfs>,
> {
    Database::open_buffered_publication_with_vfs(
        commit,
        vfs.clone(),
        vfs.memory.database_dir(),
        keys(),
        pool.clone(),
        limits(),
    )
    .await
    .unwrap()
    .into_authorized_read_session(commit, cx, authority, token, "main", at, policy, clock)
    .await
    .unwrap()
}

#[test]
fn source_free_scalars_keep_native_values_filters_pages_and_the_selected_cut() {
    let ((), report) = run_async_under_lab(0xa6_e001, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, _db, old, current) = fixture(&commit, true).await;
        let authority = issuer();
        let token = authority.issue_at(&grant(0), 100).unwrap();
        let object = GraphValue::map(vec![("answer".into(), integer(42))]).unwrap();
        let list = GraphValue::List(vec![integer(2), integer(2)].into_boxed_slice());
        let args = GqlParameters::new()
            .with_int64("value", 40)
            .unwrap()
            .with_map("object", vec![("answer".into(), integer(42))])
            .unwrap()
            .with_list("items", vec![integer(2), integer(2)])
            .unwrap();
        for at in [old, current, old] {
            let pool = memory();
            let mut reader = scalar_session(
                &commit,
                &cx,
                &vfs,
                &pool,
                &authority,
                &token,
                at,
                GqlQueryPolicy::new(0, 10, 100_000, 100_000),
                || 100,
            )
            .await;
            vfs.reset();
            vfs.refuse.store(true, Ordering::SeqCst);
            for (text, expected) in [
                ("RETURN $value + 2 AS answer", vec![row(vec![integer(42)])]),
                (
                    "RETURN $object AS object,$items AS items",
                    vec![row(vec![object.clone(), list.clone()])],
                ),
                (
                    "WITH $value AS v WHERE v=40 RETURN v+2 AS answer",
                    vec![row(vec![integer(42)])],
                ),
                ("WITH $value AS v WHERE false RETURN 1/0 AS answer", vec![]),
                (
                    "RETURN CASE WHEN true THEN 7 ELSE 1/0 END AS answer",
                    vec![row(vec![integer(7)])],
                ),
                (
                    "RETURN DISTINCT $value AS answer ORDER BY answer DESC SKIP 0 LIMIT 1",
                    vec![row(vec![integer(40)])],
                ),
                (
                    "RETURN $value AS answer ORDER BY $value+1",
                    vec![row(vec![integer(40)])],
                ),
                ("RETURN $value AS answer SKIP 1", vec![]),
                ("RETURN $value AS answer LIMIT 0", vec![]),
            ] {
                let prepared = reader.prepare(&cx, text, &args).unwrap();
                let mut cursor = reader.stream(&cx, &prepared, &args).unwrap();
                assert_eq!(cursor.snapshot_seq(), at);
                let mut actual = Vec::new();
                while let Some(result) = cursor.next().await {
                    actual.push(result.unwrap().as_ref().clone());
                }
                assert_eq!(actual, expected, "{text}");
                assert_eq!(cursor.state(), VertexScanState::Exhausted);
                assert!(cursor.next().await.is_none());
                drop(cursor);
                assert!(!reader.is_closed());
                assert_eq!(vfs.reads.load(Ordering::SeqCst), 0, "{text}");
            }
            // The entire profile is checked before evaluation, including
            // unchosen lazy element reads and stages that can multiply rows.
            let refs = GqlParameters::new()
                .with_list("refs", vec![GraphValue::Vertex(VId(1))])
                .unwrap();
            for text in [
                "RETURN $refs[0].score AS value",
                "RETURN CASE WHEN true THEN 1 ELSE $refs[0].score END AS value",
                "UNWIND [1,2] AS value RETURN value",
            ] {
                let prepared = reader.prepare(&cx, text, &refs).unwrap();
                assert!(matches!(
                    reader.stream(&cx, &prepared, &refs),
                    Err(AuthorizedBufferedError::Query(
                        QueryError::StreamingUnsupported { .. }
                    ))
                ));
                assert!(!reader.is_closed());
                assert_eq!(vfs.reads.load(Ordering::SeqCst), 0, "{text}");
            }
            vfs.refuse.store(false, Ordering::SeqCst);
            drop(reader);
            assert_eq!(pool.used(), 0);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn source_free_scalars_enforce_native_limits_and_evaluate_before_zero_output_pages() {
    let ((), report) = run_async_under_lab(0xa6_e002, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, _db, at, _) = fixture(&commit, true).await;
        let authority = issuer();
        let token = authority.issue_at(&grant(0), 100).unwrap();
        let args = GqlParameters::new();
        for (policy, dimension) in [
            (GqlQueryPolicy::new(0, 0, 100_000, 100_000), None),
            (
                GqlQueryPolicy::new(0, 1, 0, 100_000),
                Some(GlaLimitDimension::WorkUnits),
            ),
            (
                GqlQueryPolicy::new(0, 1, 100_000, 0),
                Some(GlaLimitDimension::ScratchEntries),
            ),
        ] {
            let pool = memory();
            let mut reader = scalar_session(
                &commit,
                &cx,
                &vfs,
                &pool,
                &authority,
                &token,
                at,
                policy,
                || 100,
            )
            .await;
            let prepared = reader.prepare(&cx, "RETURN 1 AS value", &args).unwrap();
            vfs.reset();
            vfs.refuse.store(true, Ordering::SeqCst);
            let mut cursor = reader.stream(&cx, &prepared, &args).unwrap();
            let error = cursor.next().await.unwrap().unwrap_err();
            match (dimension, error) {
                (
                    None,
                    AuthorizedBufferedError::Query(QueryError::Set(GqlQueryError::Rows(error))),
                ) => {
                    assert_eq!(error.dimension, GqlBudgetDimension::ResultRows);
                    assert_eq!((error.limit, error.observed), (0, 1));
                }
                (
                    Some(dimension),
                    AuthorizedBufferedError::Query(QueryError::Set(GqlQueryError::Evaluator(
                        error,
                    ))),
                ) => {
                    assert_eq!(error.dimension, dimension);
                    assert_eq!((error.limit, error.observed), (0, 1));
                }
                (_, error) => panic!("unexpected source-free refusal: {error:?}"),
            }
            assert_eq!(cursor.state(), VertexScanState::Failed);
            assert!(cursor.next().await.is_none());
            drop(cursor);
            assert!(!reader.is_closed());
            assert_eq!(vfs.reads.load(Ordering::SeqCst), 0);
            vfs.refuse.store(false, Ordering::SeqCst);
            drop(reader);
            assert_eq!(pool.used(), 0);
        }

        let pool = memory();
        let mut reader = scalar_session(
            &commit,
            &cx,
            &vfs,
            &pool,
            &authority,
            &token,
            at,
            GqlQueryPolicy::new(0, 1, 100_000, 100_000),
            || 100,
        )
        .await;
        vfs.reset();
        vfs.refuse.store(true, Ordering::SeqCst);
        for text in [
            "RETURN 1/0 AS value LIMIT 0",
            "RETURN 1/0 AS value SKIP 1",
            "RETURN 9 AS value ORDER BY 1/0 LIMIT 0",
        ] {
            let prepared = reader.prepare(&cx, text, &args).unwrap();
            let mut cursor = reader.stream(&cx, &prepared, &args).unwrap();
            let error = cursor.next().await.unwrap().unwrap_err();
            assert!(matches!(
                error,
                AuthorizedBufferedError::Query(QueryError::Set(GqlQueryError::Source(
                    GraphSetExecutionError::Projection { error, .. }
                ))) if error.kind == GraphIntegerErrorKind::DivisionByZero
            ));
            assert!(cursor.next().await.is_none());
            drop(cursor);
            assert!(!reader.is_closed());
            assert_eq!(
                collect(&mut reader, &cx, "RETURN 9 AS value").await,
                vec![row(vec![integer(9)])],
            );
        }
        assert_eq!(vfs.reads.load(Ordering::SeqCst), 0);
        vfs.refuse.store(false, Ordering::SeqCst);
        drop(reader);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn source_free_scalars_keep_unpolled_inertness_output_ownership_and_live_authority() {
    let ((), report) = run_async_under_lab(0xa6_e003, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, _db, at, _) = fixture(&commit, true).await;
        let authority = issuer();
        let token = authority.issue_at(&grant(0), 100).unwrap();
        let payload = "x".repeat(4096);
        let args = GqlParameters::new().with_text("payload", &payload).unwrap();
        let pool = memory();
        let mut reader = session(&commit, &cx, &vfs, &pool, &authority, &token, at, || 100).await;
        let prepared = reader
            .prepare(&cx, "RETURN $payload AS value", &args)
            .unwrap();
        let mut cursor = reader.stream(&cx, &prepared, &args).unwrap();
        let baseline = pool.used();
        vfs.reset();
        vfs.refuse.store(true, Ordering::SeqCst);
        drop(cursor.next());
        assert_eq!(cursor.state(), VertexScanState::Open);
        assert_eq!(pool.used(), baseline);
        assert_eq!(vfs.reads.load(Ordering::SeqCst), 0);
        let held = cursor.next().await.unwrap().unwrap();
        assert_eq!(held.values(), &[graph_output_text(&payload)]);
        assert!(cursor.next().await.is_none());
        drop(cursor);
        drop(reader);
        assert!(
            pool.used() >= payload.len(),
            "the delivered value owns its byte reservation"
        );
        assert_eq!(held.values(), &[graph_output_text(&payload)]);
        drop(held);
        assert_eq!(pool.used(), 0);
        vfs.refuse.store(false, Ordering::SeqCst);

        let now = Arc::new(AtomicUsize::new(100));
        let clock = now.clone();
        let mut reader = session(
            &commit,
            &cx,
            &vfs,
            &pool,
            &authority,
            &token,
            at,
            move || clock.load(Ordering::SeqCst) as u64,
        )
        .await;
        let empty = GqlParameters::new();
        let prepared = reader.prepare(&cx, "RETURN 1 AS value", &empty).unwrap();
        let mut cursor = reader.stream(&cx, &prepared, &empty).unwrap();
        now.store(1001, Ordering::SeqCst);
        vfs.reset();
        assert!(matches!(
            cursor.next().await.unwrap(),
            Err(AuthorizedBufferedError::Query(QueryError::Authorization(
                Error::Expired
            )))
        ));
        assert!(cursor.next().await.is_none());
        drop(cursor);
        assert!(reader.is_closed());
        drop(reader);
        assert_eq!(pool.used(), 0);
        assert_eq!(vfs.reads.load(Ordering::SeqCst), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn source_free_transaction_statements_share_the_original_signed_row_allowance() {
    let ((), report) = run_async_under_lab(0xa6_e004, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, _db, at, _) = fixture(&commit, true).await;
        let authority = issuer();
        let mut allowed = grant(0);
        allowed.limits.max_rows = 1;
        let token = authority.issue_at(&allowed, 100).unwrap();
        let pool = memory();
        let mut owner =
            cold_transaction(&commit, &cx, &vfs, &pool, &authority, &token, at, || 100).await;
        let args = GqlParameters::new().with_int64("value", 7).unwrap();
        vfs.reset();
        vfs.refuse.store(true, Ordering::SeqCst);
        assert_eq!(
            complete_cold_transaction_source(&mut owner, &cx, "RETURN $value AS value", &args, 0)
                .await,
            vec![row(vec![integer(7)])],
        );
        assert_eq!(owner.completed_statements(), 1);
        let mut statement = owner
            .statement(&cx, "RETURN $value + 1 AS value", &args)
            .unwrap();
        let mut cursor = statement.stream().unwrap();
        assert!(matches!(
            cursor.next().await.unwrap(),
            Err(AuthorizedBufferedError::Query(QueryError::Authorization(
                Error::LimitExceeded(LimitDimension::Rows)
            )))
        ));
        assert!(cursor.next().await.is_none());
        drop(cursor);
        assert!(statement.complete().is_err());
        assert_eq!(owner.completed_statements(), 1);
        assert!(!owner.is_active());
        assert_eq!(vfs.reads.load(Ordering::SeqCst), 0);
        vfs.refuse.store(false, Ordering::SeqCst);
        drop(owner);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
