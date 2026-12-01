//! Opt-in compressed analytics keep the cold session's exact authority/cut.

use super::*;
use fgdb::BufferedSealedAnalyticsLimits;
use fgdb_prism::{FnxExecutionError, FnxReadError};
use fgdb_strata::tiered::sealed::SealedLimits;
use fgdb_types::CanonicalF64;

const CORE: &str = "CALL fnx.core_number({relations:['R'],direction:'undirected',\
                   parallel:'collapse',self_loops:'drop'}) YIELD vertex,core";
const WEIGHTED: &str = "CALL fnx.single_source_dijkstra_path_length(\
                       {relations:['R'],weight:'score',missing:'reject',\
                        direction:'directed',parallel:'min',self_loops:'drop'},\
                       1,NULL,true) YIELD vertex,distance";

fn physical() -> BufferedSealedAnalyticsLimits {
    BufferedSealedAnalyticsLimits::new(
        4 * 1024 * 1024,
        1024 * 1024,
        100_000,
        SealedLimits {
            max_rows: 100_000,
            max_incidences: 100_000,
            max_image_bytes: 4 * 1024 * 1024,
            max_property_bytes: 1024 * 1024,
        },
    )
}

fn unrestricted(nodes: u64, rows: u64) -> Grant {
    Grant::read_only(
        "main",
        1000,
        QueryLimits {
            max_nodes: nodes,
            max_work: 10_000_000,
            max_rows: rows,
        },
    )
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
async fn sealed_session<'a, C: FnMut() -> u64 + Send>(
    commit: &CommitCx,
    cx: &QueryCx,
    vfs: &GateVfs,
    pool: &MemoryPool,
    authority: &'a Authority,
    token: &CapabilityToken,
    at: CommitSeq,
    clock: C,
    policy: GqlQueryPolicy,
    sealed: BufferedSealedAnalyticsLimits,
) -> (
    AuthorizedOrderedReadSession<
        'a,
        impl GraphSymbolResolver + use<C>,
        C,
        File,
        File,
        File,
        AuthorizedBufferedReadSource<GateVfs>,
    >,
    [File; 3],
) {
    let (scratch, a) = file(cx, pool).await;
    let (destination, b) = file(cx, pool).await;
    let (auxiliary, c) = file(cx, pool).await;
    let ordered = Database::open_buffered_publication_with_vfs(
        commit,
        vfs.clone(),
        vfs.memory.database_dir(),
        keys(),
        pool.clone(),
        cold_limits(),
    )
    .await
    .unwrap()
    .with_sealed_analytics(sealed)
    .into_authorized_ordered_read_session(
        commit,
        cx,
        authority,
        token,
        "main",
        at,
        policy,
        clock,
        scratch,
        destination,
        auxiliary,
        limits(),
    )
    .await
    .unwrap();
    (ordered, [a, b, c])
}

#[test]
fn compressed_cold_calls_preserve_multigraphs_isolates_history_and_composition() {
    let ((), report) = run_async_under_lab(0xa8_0501, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let commit = c.commit();
        let cx = c.query();
        let (vfs, mut db, old, _) = fixture(&commit, false).await;
        let mut changed = WriteBatch::new(R);
        // A triangle, its opposite orientation, a parallel pair from the
        // fixture, and a loop exercise the registered projection policies.
        for (id, from, to, weight) in [(104, 3, 1, 4), (105, 2, 2, 2), (106, 2, 1, 1)] {
            changed.add_edge(
                EId(id),
                VId(from),
                VId(to),
                vec![(P, CanonicalScalar::Int(weight))],
            );
        }
        let current = db.write(&commit, changed).await.unwrap();
        let authority = issuer();
        let token = authority.issue_at(&unrestricted(100, 100), 100).unwrap();
        let args = GqlParameters::new();
        for (at, core, distance) in [(old, 1, 7.0), (current, 2, 9.0)] {
            let pool = memory();
            let (mut ordered, _) = sealed_session(
                &commit,
                &cx,
                &vfs,
                &pool,
                &authority,
                &token,
                at,
                || 100,
                policy(100),
                physical(),
            )
            .await;
            let prepared = ordered
                .prepare(
                    &cx,
                    &format!("{CORE} RETURN vertex,core ORDER BY vertex"),
                    &args,
                )
                .unwrap();
            let execution = ordered.execute_ordered(&cx, &prepared, &args).unwrap();
            assert_send(&execution);
            let mut cursor = execution.await.unwrap();
            assert_eq!(cursor.snapshot_seq(), at);
            let expected: Vec<_> = (1..=5)
                .map(|id| {
                    vec![
                        GraphValue::Vertex(VId(id)),
                        scalar(if id <= 3 { core } else { 0 }),
                    ]
                })
                .collect();
            assert_eq!(values(&mut cursor).await, expected);
            drop(cursor);

            let prepared = ordered
                .prepare(
                    &cx,
                    &format!("{WEIGHTED} RETURN vertex,distance ORDER BY vertex"),
                    &args,
                )
                .unwrap();
            let mut cursor = ordered
                .execute_ordered(&cx, &prepared, &args)
                .unwrap()
                .await
                .unwrap();
            let expected = [(1, 0.0), (2, distance), (3, distance + 5.0)]
                .map(|(id, distance)| {
                    vec![
                        GraphValue::Vertex(VId(id)),
                        GraphValue::Scalar(CanonicalScalar::Float(CanonicalF64::new(distance))),
                    ]
                })
                .to_vec();
            assert_eq!(values(&mut cursor).await, expected);
            drop(cursor);

            let text = format!(
                "UNWIND [1,1] AS invocation CALL (invocation) {{ {CORE} RETURN vertex }} RETURN vertex ORDER BY vertex LIMIT 3"
            );
            let prepared = ordered.prepare(&cx, &text, &args).unwrap();
            let mut cursor = ordered
                .execute_ordered(&cx, &prepared, &args)
                .unwrap()
                .await
                .unwrap();
            assert_eq!(
                values(&mut cursor).await,
                vec![
                    vec![GraphValue::Vertex(VId(1))],
                    vec![GraphValue::Vertex(VId(1))],
                    vec![GraphValue::Vertex(VId(2))]
                ]
            );
            drop(cursor);

            let prepared = ordered
                .prepare(&cx, &format!("{CORE} RETURN sum(core) AS total"), &args)
                .unwrap();
            let mut cursor = ordered
                .execute_ordered_aggregate(&cx, &prepared, &args)
                .unwrap()
                .await
                .unwrap();
            let result = aggregates(&mut cursor).await;
            assert_eq!(result.len(), 1);
            assert_eq!(result[0][0].as_integer(), Some(i128::from(3 * core)));
            drop(cursor);
            drop(ordered);
            assert_eq!(pool.used(), 0);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn compressed_selection_is_opt_in_and_each_capability_mask_keeps_decoded_admission() {
    let ((), report) = run_async_under_lab(0xa8_0502, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let commit = c.commit();
        let cx = c.query();
        let (vfs, _db, _, at) = fixture(&commit, false).await;
        let authority = issuer();
        let args = GqlParameters::new();
        let text = format!("{CORE} RETURN vertex ORDER BY vertex LIMIT 1");
        for mask in 0..4 {
            let mut scope = unrestricted(100, 1);
            match mask {
                1 => scope.labels = Scope::only([L]),
                2 => scope.relations = Scope::only([R]),
                3 => scope.properties = Scope::only([P]),
                _ => {}
            }
            let token = authority.issue_at(&scope, 100).unwrap();
            let pool = memory();
            let mut denied = physical();
            denied.memory.max_kernel_workspace_bytes = 0;
            let (mut ordered, _) = sealed_session(
                &commit,
                &cx,
                &vfs,
                &pool,
                &authority,
                &token,
                at,
                || 100,
                policy(100),
                denied,
            )
            .await;
            let prepared = ordered.prepare(&cx, &text, &args).unwrap();
            let result = ordered
                .execute_ordered(&cx, &prepared, &args)
                .unwrap()
                .await;
            if mask == 0 {
                let NativeSpoolError::Authorized(error) = result.unwrap_err() else {
                    panic!("compressed memory refusal must keep its typed source");
                };
                let QueryError::Set(fgdb_gql::GqlQueryError::Source(
                    fgdb_gql::GraphSetExecutionError::Source(fgdb::GqlError::Procedure(
                        fgdb::ProcedureError::Read(error),
                    )),
                )) = *error
                else {
                    panic!("expected compressed kernel admission refusal");
                };
                assert!(matches!(
                    *error,
                    FnxReadError::Execution(FnxExecutionError::LimitExceeded {
                        resource: "kernel workspace bytes",
                        limit: 0,
                        ..
                    })
                ));
                assert!(!ordered.is_closed());
            } else {
                let mut cursor = result.unwrap();
                assert_eq!(
                    values(&mut cursor).await,
                    vec![vec![GraphValue::Vertex(VId(1))]]
                );
            }
            drop(ordered);
            assert_eq!(pool.used(), 0);
        }
        // Without the explicit host opt-in the same unrestricted request
        // still takes the existing decoded path.
        let token = authority.issue_at(&unrestricted(100, 1), 100).unwrap();
        let pool = memory();
        let (mut ordinary, _) = session(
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
        let prepared = ordinary.prepare(&cx, &text, &args).unwrap();
        let mut cursor = ordinary
            .execute_ordered(&cx, &prepared, &args)
            .unwrap()
            .await
            .unwrap();
        assert_eq!(
            values(&mut cursor).await,
            vec![vec![GraphValue::Vertex(VId(1))]]
        );
        drop(cursor);
        drop(ordinary);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn compressed_repeated_calls_retain_the_same_signed_node_and_final_row_allowances() {
    let ((), report) = run_async_under_lab(0xa8_0503, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let commit = c.commit();
        let cx = c.query();
        let (vfs, _db, _, at) = fixture(&commit, false).await;
        let authority = issuer();
        let args = GqlParameters::new();
        for (calls, nodes, passes) in [(1, 4, false), (1, 5, true), (2, 9, false), (2, 10, true)] {
            let token = authority.issue_at(&unrestricted(nodes, 1), 100).unwrap();
            let pool = memory();
            let (mut ordered, _) = sealed_session(
                &commit,
                &cx,
                &vfs,
                &pool,
                &authority,
                &token,
                at,
                || 100,
                policy(100),
                physical(),
            )
            .await;
            let text = if calls == 1 {
                format!("{CORE} RETURN vertex ORDER BY vertex LIMIT 1")
            } else {
                format!(
                    "UNWIND [1,1] AS invocation CALL (invocation) {{ {CORE} RETURN vertex }} RETURN vertex ORDER BY vertex LIMIT 1"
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
            } else {
                assert!(
                    matches!(result.err(), Some(NativeSpoolError::Authorized(error)) if matches!(*error, QueryError::Authorization(Error::LimitExceeded(LimitDimension::Nodes))))
                );
            }
            assert!(!ordered.is_closed());
            drop(ordered);
            assert_eq!(pool.used(), 0);
        }
        let token = authority.issue_at(&unrestricted(5, 1), 100).unwrap();
        let pool = memory();
        let (mut ordered, _) = sealed_session(
            &commit,
            &cx,
            &vfs,
            &pool,
            &authority,
            &token,
            at,
            || 100,
            policy(100),
            physical(),
        )
        .await;
        let prepared = ordered
            .prepare(&cx, &format!("{CORE} RETURN vertex ORDER BY vertex"), &args)
            .unwrap();
        let mut cursor = ordered
            .execute_ordered(&cx, &prepared, &args)
            .unwrap()
            .await
            .unwrap();
        assert!(cursor.next_row().await.unwrap().is_some());
        assert!(
            matches!(cursor.next_row().await, Err(NativeSpoolError::Authorized(error)) if matches!(*error, QueryError::Authorization(Error::LimitExceeded(LimitDimension::Rows))))
        );
        assert!(cursor.next_row().await.unwrap().is_none());
        drop(cursor);
        drop(ordered);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn compressed_source_and_image_limits_refuse_without_retrying_decoded_execution() {
    let ((), report) = run_async_under_lab(0xa8_0504, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let commit = c.commit();
        let cx = c.query();
        let (vfs, _db, _, at) = fixture(&commit, false).await;
        let authority = issuer();
        let token = authority.issue_at(&unrestricted(100, 1), 100).unwrap();
        let args = GqlParameters::new();
        for kind in 0..5 {
            let pool = memory();
            let mut limits = physical();
            let mut budget = policy(100);
            match kind {
                0 => limits.max_source_incidences = 0,
                1 => limits.sealing.max_image_bytes = 0,
                2 => limits.memory.max_result_bytes = 0,
                3 => budget = GqlQueryPolicy::new(14, 100, 1_000_000, 1_000_000),
                4 => budget.evaluator.max_scratch_entries = 1,
                _ => unreachable!(),
            }
            let (mut ordered, _) = sealed_session(
                &commit,
                &cx,
                &vfs,
                &pool,
                &authority,
                &token,
                at,
                || 100,
                budget,
                limits,
            )
            .await;
            let prepared = ordered
                .prepare(
                    &cx,
                    &format!("{CORE} RETURN vertex ORDER BY vertex LIMIT 1"),
                    &args,
                )
                .unwrap();
            assert!(
                ordered
                    .execute_ordered(&cx, &prepared, &args)
                    .unwrap()
                    .await
                    .is_err(),
                "limit {kind}"
            );
            assert!(!ordered.is_closed());
            drop(ordered);
            assert_eq!(pool.used(), 0);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn compressed_raw_history_admission_precedes_compaction_under_the_original_allowance() {
    let ((), report) = run_async_under_lab(0xa8_0506, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let commit = c.commit();
        let cx = c.query();
        let (vfs, mut db, _, _) = fixture(&commit, false).await;
        let mut replace = WriteBatch::new(R);
        replace.delete_edge(EId(103));
        replace.add_edge(EId(104), VId(2), VId(3), vec![(P, CanonicalScalar::Int(5))]);
        let at = db.write(&commit, replace).await.unwrap();
        let authority = issuer();
        let token = authority.issue_at(&unrestricted(5, 1), 100).unwrap();
        let args = GqlParameters::new();
        let text = format!("{CORE} RETURN vertex ORDER BY vertex LIMIT 1");
        // Five vertices with two visible labels each, then the three live R
        // edges: the decoded source needs exactly 18 source-work units. The
        // physical input also retains the old edge, its deletion and earlier
        // weight history; a derived image cannot erase their admission cost.
        let budget = GqlQueryPolicy::new(18, 100, 1_000_000, 1_000_000);
        let pool = memory();
        let (mut ordinary, _) = session(
            &commit,
            &cx,
            &vfs,
            &pool,
            &authority,
            &token,
            at,
            || 100,
            budget,
        )
        .await;
        let prepared = ordinary.prepare(&cx, &text, &args).unwrap();
        let mut cursor = ordinary
            .execute_ordered(&cx, &prepared, &args)
            .unwrap()
            .await
            .unwrap();
        assert_eq!(
            values(&mut cursor).await,
            vec![vec![GraphValue::Vertex(VId(1))]]
        );
        drop(cursor);
        drop(ordinary);
        assert_eq!(pool.used(), 0);

        let (mut compressed, _) = sealed_session(
            &commit,
            &cx,
            &vfs,
            &pool,
            &authority,
            &token,
            at,
            || 100,
            budget,
            physical(),
        )
        .await;
        let prepared = compressed.prepare(&cx, &text, &args).unwrap();
        let error = compressed
            .execute_ordered(&cx, &prepared, &args)
            .unwrap()
            .await
            .unwrap_err();
        let NativeSpoolError::Authorized(error) = error else {
            panic!("raw incidence admission must preserve its typed source error");
        };
        let QueryError::Set(fgdb_gql::GqlQueryError::Source(
            fgdb_gql::GraphSetExecutionError::Source(fgdb::GqlError::Procedure(
                fgdb::ProcedureError::Read(error),
            )),
        )) = *error
        else {
            panic!("expected the original compressed source-work refusal");
        };
        assert!(matches!(
            *error,
            FnxReadError::SourceLimit {
                resource: "work units",
                limit: 18,
                requested: 19
            }
        ));
        assert!(!compressed.is_closed());
        drop(compressed);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn compressed_pending_source_and_final_delivery_recheck_expiry_and_release_owners() {
    let ((), report) = run_async_under_lab(0xa8_0505, |root| async move {
        let c = PurposeContexts::narrow_runtime_root(&root);
        let commit = c.commit();
        let cx = c.query();
        let (vfs, _db, _, at) = fixture(&commit, false).await;
        let authority = issuer();
        let token = authority.issue_at(&unrestricted(100, 100), 100).unwrap();
        let args = GqlParameters::new();
        for before_kernel in [true, false] {
            let pool = memory();
            let now = Arc::new(AtomicU64::new(100));
            let sampled = Arc::clone(&now);
            let (mut ordered, files) = sealed_session(
                &commit,
                &cx,
                &vfs,
                &pool,
                &authority,
                &token,
                at,
                move || sampled.load(Ordering::SeqCst),
                policy(100),
                physical(),
            )
            .await;
            let prepared = ordered
                .prepare(&cx, &format!("{CORE} RETURN vertex ORDER BY vertex"), &args)
                .unwrap();
            if before_kernel {
                vfs.pause.store(true, Ordering::SeqCst);
                let mut pending = Box::pin(ordered.execute_ordered(&cx, &prepared, &args).unwrap());
                poll_fn(|task| {
                    assert!(pending.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                })
                .await;
                now.store(1001, Ordering::SeqCst);
                vfs.pause.store(false, Ordering::SeqCst);
                assert!(
                    matches!(pending.await, Err(NativeSpoolError::Authorized(error)) if matches!(*error, QueryError::Authorization(Error::Expired)))
                );
            } else {
                let mut cursor = ordered
                    .execute_ordered(&cx, &prepared, &args)
                    .unwrap()
                    .await
                    .unwrap();
                for file in &files {
                    file.0.lock().unwrap().expire_after_read = Some(Arc::clone(&now));
                }
                assert!(
                    matches!(cursor.next_row().await, Err(NativeSpoolError::Authorized(error)) if matches!(*error, QueryError::Authorization(Error::Expired)))
                );
                assert!(cursor.next_row().await.unwrap().is_none());
            }
            assert!(ordered.is_closed());
            assert_eq!(pool.used(), 0);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
