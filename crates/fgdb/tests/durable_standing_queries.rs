//! End-to-end acceptance tests for durable standing-query persistence and safe
//! resume across process loss (`Dicklesworthstone/frankengraphdb#7`).
//!
//! Exercises real on-disk `UnixVfs` databases across full drop/reopen cycles:
//! 1. Process-loss boundary matrix at all 4 boundaries:
//!    (a) before commit (including `CrashPoint::AfterD1`),
//!    (b) after commit before delivery (including `CrashPoint::AfterMarkerBeforeD2`),
//!    (c) after delivery before ack (delta + baseline + torn `.staging` file),
//!    (d) after durable acknowledgement (same frontier + subsequent commits +
//!    idempotent duplicate ack + monotone receipt enforcement),
//!    across patterns, aggregates, ranked windows, and capability-scoped (`Pi_C`)
//!    subscriptions, verified against independent full-query baselines.
//! 2. Fail-closed continuity refusals: stale/tampered tokens, compacted/retired
//!    history past retention floor, changed authorization scope/grants/policy
//!    epoch, changed query identity, schema epoch changes, and corrupted/torn
//!    checkpoint files, plus explicit replacement-baseline recovery.
//! 3. Throttled subscriber & bounded backpressure: bounded retained replay
//!    state, recoverable backpressure with zero lost events and zero false
//!    durable acknowledgements, and fail-closed reset when overrun past bounds.

use asupersync::Budget;
use asupersync::security::key::AuthKey;
use fgdb::{
    ContinuityRefusalReason, CrashPoint, Database, DatabaseKeys, DurableResumeToken,
    DurableRetentionPolicy, DurableSubscriptionConfig, DurableSubscriptionError, QueryResult,
    QueryValue, SubscriptionError, WriteBatch,
};
use fgdb_delta_types::catalog::{CatalogSymbol, SymbolCatalog};
use fgdb_delta_types::{LabelId, LimbLimit, PropertyKeyId, RelationId, SchemaEpoch, ZSet, ZWeight};
use fgdb_gql::{GqlParameters, GqlQueryPolicy, GraphSymbol, GraphSymbolKind};
use fgdb_types::{
    CanonicalScalar, CanonicalText, CommitSeq, DatabaseSecurityNamespaceId, PurposeContexts, VId,
};
use fgdb_warden::{Authority, Grant, QueryLimits, Restriction, Rights, Scope};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const LIMBS: LimbLimit = LimbLimit::new(4);

static DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_db_dir(label: &str) -> PathBuf {
    let seq = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "fgdb-audit7-{label}-{}-{seq}-{nanos}",
        std::process::id()
    ))
}

fn keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0x71; 32],
        DatabaseSecurityNamespaceId([0x72; 32]),
        [0x73; 32],
    )
}

fn policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(100_000, 100_000, 10_000_000, 10_000_000)
}

fn resolve(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Label, "Person") => Some(GraphSymbol::Label(LabelId(1))),
        (GraphSymbolKind::Label, "Secret") => Some(GraphSymbol::Label(LabelId(2))),
        (GraphSymbolKind::Relation, "KNOWS") => Some(GraphSymbol::Relation(RelationId(1))),
        (GraphSymbolKind::Property, "age") => Some(GraphSymbol::Property(PropertyKeyId(1))),
        (GraphSymbolKind::Property, "name") => Some(GraphSymbol::Property(PropertyKeyId(2))),
        _ => None,
    }
}

fn person_batch(entries: &[(u128, LabelId, i64, &str)]) -> WriteBatch {
    let mut batch = WriteBatch::new(RelationId(1));
    for &(vid, label, age, name) in entries {
        batch.create_vertex(
            VId(vid),
            vec![label],
            vec![
                (PropertyKeyId(1), CanonicalScalar::Int(age)),
                (
                    PropertyKeyId(2),
                    CanonicalScalar::Text(CanonicalText::new_ucs_basic(name).unwrap()),
                ),
            ],
        );
    }
    batch
}

fn full_query_bag(
    db: &Database,
    cx: &fgdb_types::QueryCx,
    query: &str,
    params: &GqlParameters,
) -> ZSet<Vec<QueryValue>> {
    let QueryResult::Rows { rows, .. } = db.query(cx, query, params, resolve, policy()).unwrap()
    else {
        panic!("expected row result from independent baseline query");
    };
    ZSet::from_updates(
        rows.into_iter().map(|row| (row, ZWeight::ONE)),
        LIMBS,
        &mut |_| Ok::<_, ()>(()),
    )
    .unwrap()
}

fn integrate(bag: &mut ZSet<Vec<QueryValue>>, delta: &ZSet<Vec<QueryValue>>) {
    bag.integrate(delta, LIMBS, &mut |_| Ok::<_, ()>(()))
        .unwrap();
}

fn clone_bag(bag: &ZSet<Vec<QueryValue>>) -> ZSet<Vec<QueryValue>> {
    bag.checked_clone(LIMBS, &mut |_| Ok::<_, ()>(())).unwrap()
}

fn run_async<F, Fut>(f: F)
where
    F: FnOnce(PurposeContexts) -> Fut,
    Fut: core::future::Future<Output = ()>,
{
    let runtime = fgdb::runtime_builder().build().expect("production runtime");
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(f(contexts));
}

fn write_config(sub_id: &str, retention: DurableRetentionPolicy) -> DurableSubscriptionConfig {
    DurableSubscriptionConfig::new(sub_id, policy(), policy()).with_retention(retention)
}

fn mint_scope(
    authority: &Authority,
    labels: Scope<LabelId>,
    relations: Scope<RelationId>,
    properties: Scope<PropertyKeyId>,
    rights: Rights,
    expires_at_ms: u64,
    extra: &[Restriction],
) -> fgdb_warden::PlannerPredicates {
    let grant = Grant {
        branch: "main".into(),
        labels,
        relations,
        properties,
        rights,
        limits: QueryLimits {
            max_nodes: 1_000_000,
            max_work: 100_000_000,
            max_rows: 1_000_000,
        },
        expires_at_ms,
    };
    let mut token = authority.issue_at(&grant, 1_000).unwrap();
    for restriction in extra {
        token = token.attenuate(restriction.clone()).unwrap();
    }
    authority
        .verify_at(&token, "main", 2_000)
        .unwrap()
        .predicates()
        .clone()
}

#[test]
fn process_loss_matrix_all_four_boundaries_match_independent_full_query() {
    run_async(|contexts| async move {
        let commit = contexts.commit();
        let query_cx = contexts.query();
        let dir = temp_db_dir("boundary-matrix");

        // Exercise three distinct standing-query shapes in lockstep:
        // 1. Parameterized row filter,
        // 2. Numeric aggregate (COUNT/SUM/AVG),
        // 3. DISTINCT + ranked window (ORDER BY ... LIMIT 2).
        let mut params = GqlParameters::new();
        params
            .insert("min_age", fgdb_gql::GqlParameterValue::Int64(20))
            .unwrap();

        let specs = [
            (
                "sub_rows",
                "SUBSCRIBE TO MATCH (p:Person) WHERE p.age >= $min_age RETURN p.name AS name, p.age AS age",
                "MATCH (p:Person) WHERE p.age >= $min_age RETURN p.name AS name, p.age AS age",
            ),
            (
                "sub_agg",
                "SUBSCRIBE TO MATCH (p:Person) WHERE p.age >= $min_age RETURN COUNT(*) AS c, SUM(p.age) AS total, AVG(p.age) AS avg",
                "MATCH (p:Person) WHERE p.age >= $min_age RETURN COUNT(*) AS c, SUM(p.age) AS total, AVG(p.age) AS avg",
            ),
            (
                "sub_ranked",
                "SUBSCRIBE TO MATCH (p:Person) WHERE p.age >= $min_age RETURN DISTINCT p.age AS age ORDER BY age DESC LIMIT 2",
                "MATCH (p:Person) WHERE p.age >= $min_age RETURN DISTINCT p.age AS age ORDER BY age DESC LIMIT 2",
            ),
        ];

        // Seed C1 on disk.
        let mut db = Database::create(&commit, &dir, keys()).await.unwrap();
        let c1 = db
            .write(
                &commit,
                person_batch(&[
                    (1, LabelId(1), 25, "Alice"),
                    (2, LabelId(1), 15, "Junior"),
                    (3, LabelId(1), 35, "Bob"),
                ]),
            )
            .await
            .unwrap();
        assert_eq!(c1, CommitSeq(1));

        // Register all 3 durable subscriptions, verify initial baseline against
        // independent full query, and test Boundary (c) on an UNACKED baseline first!
        let mut tokens: Vec<DurableResumeToken> = Vec::new();
        let mut bags: Vec<ZSet<Vec<QueryValue>>> = Vec::new();
        for &(sub_id, sub_stmt, read_stmt) in &specs {
            let (sub, baseline, initial_token) = db
                .subscribe_durable_native(
                    &commit,
                    &query_cx,
                    sub_stmt,
                    &params,
                    resolve,
                    None,
                    write_config(sub_id, DurableRetentionPolicy::default()),
                )
                .await
                .unwrap();
            assert!(baseline.is_snapshot());
            assert_eq!(baseline.frontier(), c1);
            assert_eq!(
                baseline.rows(),
                &full_query_bag(&db, &query_cx, read_stmt, &params)
            );
            assert_eq!(sub.acknowledged_frontier(), None);
            assert_eq!(initial_token.acknowledged_frontier(), None);
            tokens.push(initial_token);
            bags.push(ZSet::new());
            drop(sub);
        }

        // Crash AFTER baseline delivery, BEFORE baseline ACK -> reopen from disk!
        drop(db);
        let mut db = Database::open(&commit, &dir, keys()).await.unwrap();
        for (idx, &(sub_id, sub_stmt, read_stmt)) in specs.iter().enumerate() {
            let mut sub = db
                .resume_durable_native(
                    &commit,
                    &query_cx,
                    sub_stmt,
                    &params,
                    resolve,
                    None,
                    write_config(sub_id, DurableRetentionPolicy::default()),
                    &tokens[idx],
                )
                .await
                .unwrap();
            let redelivered = sub.poll(&db, &query_cx, policy()).unwrap().unwrap();
            assert!(
                redelivered.is_snapshot(),
                "unacked baseline must be redelivered"
            );
            assert_eq!(redelivered.frontier(), c1);
            assert_eq!(
                redelivered.rows(),
                &full_query_bag(&db, &query_cx, read_stmt, &params)
            );
            bags[idx] = clone_bag(redelivered.rows());

            let ack = sub
                .acknowledge_durable(&db, &commit, redelivered.receipt())
                .await
                .unwrap();
            assert!(!ack.duplicate);
            assert_eq!(ack.frontier, c1);
            assert_eq!(ack.physical_frontier, c1);
            // Idempotent duplicate ACK returns same token without rewriting disk.
            let dup = sub
                .acknowledge_durable(&db, &commit, redelivered.receipt())
                .await
                .unwrap();
            assert!(dup.duplicate);
            assert_eq!(dup.resume_token, ack.resume_token);
            assert_eq!(dup.checkpoint_generation, ack.checkpoint_generation);
            assert!(sub.poll(&db, &query_cx, policy()).unwrap().is_none());
            tokens[idx] = ack.resume_token;
        }

        // =====================================================================
        // BOUNDARY (a): Process loss BEFORE commit (AfterD1: capsule written, no marker)
        // =====================================================================
        let aborted = person_batch(&[(99, LabelId(1), 99, "Ghost")]);
        let crash_err = db
            .write_with_crash(&commit, aborted, Some(CrashPoint::AfterD1))
            .await
            .unwrap_err();
        assert!(matches!(crash_err, fgdb::WriteError::Commit(_)));
        drop(db);

        let mut db = Database::open(&commit, &dir, keys()).await.unwrap();
        assert_eq!(db.frontier().unwrap(), c1);
        for (idx, &(sub_id, sub_stmt, read_stmt)) in specs.iter().enumerate() {
            let mut sub = db
                .resume_durable_native(
                    &commit,
                    &query_cx,
                    sub_stmt,
                    &params,
                    resolve,
                    None,
                    write_config(sub_id, DurableRetentionPolicy::default()),
                    &tokens[idx],
                )
                .await
                .unwrap();
            assert!(
                sub.poll(&db, &query_cx, policy()).unwrap().is_none(),
                "before-commit loss must remain caught up at C1"
            );
            assert_eq!(
                bags[idx],
                full_query_bag(&db, &query_cx, read_stmt, &params)
            );
        }

        // =====================================================================
        // BOUNDARY (b): Process loss AFTER commit, BEFORE delivery
        // (using real Chronicle crash AfterMarkerBeforeD2 + authoritative reopen!)
        // =====================================================================
        let c2_batch = person_batch(&[(4, LabelId(1), 40, "Carol")]);
        let _ = db
            .write_with_crash(&commit, c2_batch, Some(CrashPoint::AfterMarkerBeforeD2))
            .await
            .unwrap_err();
        drop(db);

        let mut db = Database::open(&commit, &dir, keys()).await.unwrap();
        let c2 = db.frontier().unwrap();
        assert_eq!(c2, CommitSeq(2));
        for (idx, &(sub_id, sub_stmt, read_stmt)) in specs.iter().enumerate() {
            let mut sub = db
                .resume_durable_native(
                    &commit,
                    &query_cx,
                    sub_stmt,
                    &params,
                    resolve,
                    None,
                    write_config(sub_id, DurableRetentionPolicy::default()),
                    &tokens[idx],
                )
                .await
                .unwrap();
            let delta = sub.poll(&db, &query_cx, policy()).unwrap().unwrap();
            assert!(!delta.is_snapshot());
            assert_eq!(delta.from(), Some(c1));
            assert_eq!(delta.frontier(), c2);
            integrate(&mut bags[idx], delta.rows());
            assert_eq!(
                bags[idx],
                full_query_bag(&db, &query_cx, read_stmt, &params)
            );
            let ack = sub
                .acknowledge_durable(&db, &commit, delta.receipt())
                .await
                .unwrap();
            assert_eq!(ack.frontier, c2);
            assert!(sub.poll(&db, &query_cx, policy()).unwrap().is_none());
            tokens[idx] = ack.resume_token;
        }

        // =====================================================================
        // BOUNDARY (c): Process loss AFTER delivery, BEFORE acknowledgement
        // (PLUS torn `.staging` file left behind from an interrupted ACK write!)
        // =====================================================================
        let mut c3_batch = WriteBatch::new(RelationId(1));
        c3_batch.set_vertex_property(VId(1), PropertyKeyId(1), Some(CanonicalScalar::Int(50)));
        c3_batch.delete_vertex(VId(3));
        let c3 = db.write(&commit, c3_batch).await.unwrap();
        assert_eq!(c3, CommitSeq(3));

        for (idx, &(sub_id, sub_stmt, _)) in specs.iter().enumerate() {
            let mut sub = db
                .resume_durable_native(
                    &commit,
                    &query_cx,
                    sub_stmt,
                    &params,
                    resolve,
                    None,
                    write_config(sub_id, DurableRetentionPolicy::default()),
                    &tokens[idx],
                )
                .await
                .unwrap();
            let delivered_unacked = sub.poll(&db, &query_cx, policy()).unwrap().unwrap();
            assert!(!delivered_unacked.is_snapshot());
            assert_eq!(delivered_unacked.from(), Some(c2));
            assert_eq!(delivered_unacked.frontier(), c3);
            // Simulate a crash mid-staging write before rename by leaving a torn
            // `.staging` file in the subscription directory!
            let slots = db.durable_standing_query_slot_paths(sub_id).unwrap();
            let staging = slots[0].with_extension("staging");
            std::fs::write(&staging, b"FGDS\x01\x00TORN_STAGING_PARTIAL").unwrap();
            // Drop WITHOUT acknowledging -> zero false durable acknowledgement!
            drop(sub);
        }
        drop(db);

        // Reopen: torn `.staging` is ignored, durable ack is still C2, C3 is redelivered!
        let mut db = Database::open(&commit, &dir, keys()).await.unwrap();
        let mut prev_tokens = tokens.clone();
        for (idx, &(sub_id, sub_stmt, read_stmt)) in specs.iter().enumerate() {
            let mut sub = db
                .resume_durable_native(
                    &commit,
                    &query_cx,
                    sub_stmt,
                    &params,
                    resolve,
                    None,
                    write_config(sub_id, DurableRetentionPolicy::default()),
                    &tokens[idx],
                )
                .await
                .unwrap();
            let redelivered = sub.poll(&db, &query_cx, policy()).unwrap().unwrap();
            assert!(!redelivered.is_snapshot());
            assert_eq!(redelivered.from(), Some(c2));
            assert_eq!(redelivered.frontier(), c3);
            integrate(&mut bags[idx], redelivered.rows());
            assert_eq!(
                bags[idx],
                full_query_bag(&db, &query_cx, read_stmt, &params)
            );

            // Durably ACK C3 -> now we enter Boundary (d)!
            let ack = sub
                .acknowledge_durable(&db, &commit, redelivered.receipt())
                .await
                .unwrap();
            assert_eq!(ack.frontier, c3);
            assert!(!ack.duplicate);
            prev_tokens[idx] = tokens[idx].clone();
            tokens[idx] = ack.resume_token;
        }

        // =====================================================================
        // BOUNDARY (d): Process loss AFTER durable acknowledgement
        //   (d1) Reopen with no new commits -> caught up, NO redelivery of C3
        //   (d2) Commit C4 while disconnected -> reopen delivers ONLY C3 -> C4
        // =====================================================================
        drop(db);
        let mut db = Database::open(&commit, &dir, keys()).await.unwrap();
        for (idx, &(sub_id, sub_stmt, read_stmt)) in specs.iter().enumerate() {
            let mut sub = db
                .resume_durable_native(
                    &commit,
                    &query_cx,
                    sub_stmt,
                    &params,
                    resolve,
                    None,
                    write_config(sub_id, DurableRetentionPolicy::default()),
                    &tokens[idx],
                )
                .await
                .unwrap();
            assert!(
                sub.poll(&db, &query_cx, policy()).unwrap().is_none(),
                "after-ack reopen must NOT redeliver C3"
            );
            assert_eq!(
                bags[idx],
                full_query_bag(&db, &query_cx, read_stmt, &params)
            );
        }

        // Commit C4 and C5 while subscriptions are dropped/disconnected, then reopen!
        let c4 = db
            .write(&commit, person_batch(&[(5, LabelId(1), 60, "Dave")]))
            .await
            .unwrap();
        let mut c5_batch = WriteBatch::new(RelationId(1));
        c5_batch.set_vertex_property(VId(2), PropertyKeyId(1), Some(CanonicalScalar::Int(28)));
        let c5 = db.write(&commit, c5_batch).await.unwrap();
        drop(db);

        let mut db = Database::open(&commit, &dir, keys()).await.unwrap();
        for (idx, &(sub_id, sub_stmt, read_stmt)) in specs.iter().enumerate() {
            // Confirm superseded token from C2 fails closed with StaleResumeToken!
            let stale_err = db
                .resume_durable_native(
                    &commit,
                    &query_cx,
                    sub_stmt,
                    &params,
                    resolve,
                    None,
                    write_config(sub_id, DurableRetentionPolicy::default()),
                    &prev_tokens[idx],
                )
                .await
                .unwrap_err();
            assert!(matches!(
                stale_err.replacement_baseline_required().map(|r| &r.reason),
                Some(ContinuityRefusalReason::StaleResumeToken { .. })
            ));

            let mut sub = db
                .resume_durable_native(
                    &commit,
                    &query_cx,
                    sub_stmt,
                    &params,
                    resolve,
                    None,
                    write_config(sub_id, DurableRetentionPolicy::default()),
                    &tokens[idx],
                )
                .await
                .unwrap();

            let d4 = sub.poll(&db, &query_cx, policy()).unwrap().unwrap();
            assert_eq!((d4.from(), d4.frontier()), (Some(c3), c4));
            integrate(&mut bags[idx], d4.rows());
            let ack4 = sub
                .acknowledge_durable(&db, &commit, d4.receipt())
                .await
                .unwrap();

            let d5 = sub.poll(&db, &query_cx, policy()).unwrap().unwrap();
            assert_eq!((d5.from(), d5.frontier()), (Some(c4), c5));
            integrate(&mut bags[idx], d5.rows());
            let ack5 = sub
                .acknowledge_durable(&db, &commit, d5.receipt())
                .await
                .unwrap();

            // Monotone receipt check: re-acknowledging old d4 receipt after d5 fails!
            assert!(matches!(
                sub.acknowledge_durable(&db, &commit, d4.receipt()).await,
                Err(DurableSubscriptionError::Subscription(
                    SubscriptionError::InvalidReceipt
                ))
            ));
            assert_ne!(ack4.resume_token, ack5.resume_token);
            assert!(sub.poll(&db, &query_cx, policy()).unwrap().is_none());
            assert_eq!(
                bags[idx],
                full_query_bag(&db, &query_cx, read_stmt, &params)
            );
        }
    });
}

#[test]
fn capability_scoped_durable_subscription_preserves_pi_c_across_reopen_and_hidden_writes() {
    run_async(|contexts| async move {
        let commit = contexts.commit();
        let query_cx = contexts.query();
        let dir = temp_db_dir("scoped-pi-c");
        let authority = Authority::new(
            AuthKey::from_seed(4242),
            keys().namespace,
            "main",
            SchemaEpoch(0),
            1,
        )
        .unwrap();
        let scope = mint_scope(
            &authority,
            Scope::only([LabelId(1)]),
            Scope::only([RelationId(1)]),
            Scope::only([PropertyKeyId(1), PropertyKeyId(2)]),
            Rights::Read,
            100_000,
            &[],
        );

        let mut db = Database::create(&commit, &dir, keys()).await.unwrap();
        db.write(
            &commit,
            person_batch(&[
                (1, LabelId(1), 30, "VisibleA"),
                (2, LabelId(2), 99, "HiddenSecret"),
            ]),
        )
        .await
        .unwrap();

        let sub_stmt = "SUBSCRIBE TO MATCH (p:Person) RETURN p.name AS name, p.age AS age";
        let read_stmt = "MATCH (p:Person) RETURN p.name AS name, p.age AS age";
        let params = GqlParameters::new();
        let (mut sub, baseline, _) = db
            .subscribe_durable_native(
                &commit,
                &query_cx,
                sub_stmt,
                &params,
                resolve,
                Some(&scope),
                write_config("scoped_sub", DurableRetentionPolicy::default()),
            )
            .await
            .unwrap();
        assert_eq!(baseline.rows().len(), 1);
        let mut materialized = clone_bag(baseline.rows());
        let ack1 = sub
            .acknowledge_durable(&db, &commit, baseline.receipt())
            .await
            .unwrap();
        assert_eq!(ack1.physical_frontier, CommitSeq(1));

        // Interleave a HIDDEN commit (C2) and TWO VISIBLE commits (C3, C4)!
        db.write(&commit, person_batch(&[(3, LabelId(2), 77, "HiddenB")]))
            .await
            .unwrap();
        db.write(&commit, person_batch(&[(4, LabelId(1), 40, "VisibleB")]))
            .await
            .unwrap();
        db.write(&commit, person_batch(&[(5, LabelId(1), 50, "VisibleC")]))
            .await
            .unwrap();

        // Poll and ACK ONLY the first visible delta (C3), leaving C4 unpolled!
        let d_c3 = sub.poll(&db, &query_cx, policy()).unwrap().unwrap();
        assert_eq!(d_c3.physical_frontier(), CommitSeq(3));
        assert_eq!(d_c3.frontier(), CommitSeq(2));
        integrate(&mut materialized, d_c3.rows());
        let ack_c3 = sub
            .acknowledge_durable(&db, &commit, d_c3.receipt())
            .await
            .unwrap();
        assert_eq!(ack_c3.physical_frontier, CommitSeq(3));
        let token = ack_c3.resume_token;

        // Crash right after ACKing C3 while C4 is already committed on disk!
        drop(sub);
        drop(db);

        // Reopen with a freshly renewed token (different expires_at_ms, same scope!).
        let renewed_scope = mint_scope(
            &authority,
            Scope::only([LabelId(1)]),
            Scope::only([RelationId(1)]),
            Scope::only([PropertyKeyId(1), PropertyKeyId(2)]),
            Rights::Read,
            999_999,
            &[],
        );
        let mut db = Database::open(&commit, &dir, keys()).await.unwrap();
        // Add another hidden commit C5 before resuming.
        db.write(&commit, person_batch(&[(6, LabelId(2), 88, "HiddenC")]))
            .await
            .unwrap();

        let mut resumed = db
            .resume_durable_native(
                &commit,
                &query_cx,
                sub_stmt,
                &params,
                resolve,
                Some(&renewed_scope),
                write_config("scoped_sub", DurableRetentionPolicy::default()),
                &token,
            )
            .await
            .unwrap();

        // C4 must NOT be lost, and hidden C5 must emit ZERO visible ticks!
        let d_c4 = resumed.poll(&db, &query_cx, policy()).unwrap().unwrap();
        assert_eq!(d_c4.from(), Some(CommitSeq(2)));
        assert_eq!(d_c4.frontier(), CommitSeq(3));
        assert_eq!(d_c4.physical_frontier(), CommitSeq(4));
        integrate(&mut materialized, d_c4.rows());
        let ack_c4 = resumed
            .acknowledge_durable(&db, &commit, d_c4.receipt())
            .await
            .unwrap();
        assert_eq!(ack_c4.physical_frontier, CommitSeq(4));
        assert!(resumed.poll(&db, &query_cx, policy()).unwrap().is_none());

        // Compare against an independent full query!
        assert_eq!(
            materialized,
            full_query_bag(&db, &query_cx, read_stmt, &params)
        );
    });
}

#[test]
fn fail_closed_continuity_refusals_and_replacement_baseline_recovery() {
    run_async(|contexts| async move {
        let commit = contexts.commit();
        let query_cx = contexts.query();
        let dir = temp_db_dir("continuity-refusals");

        let authority = Authority::new(
            AuthKey::from_seed(7777),
            keys().namespace,
            "main",
            SchemaEpoch(0),
            1,
        )
        .unwrap();
        let scope_a = mint_scope(
            &authority,
            Scope::only([LabelId(1)]),
            Scope::All,
            Scope::All,
            Rights::Read,
            100_000,
            &[],
        );

        let mut db = Database::create(&commit, &dir, keys()).await.unwrap();
        db.write(&commit, person_batch(&[(1, LabelId(1), 30, "Ann")]))
            .await
            .unwrap();

        let sub_stmt = "SUBSCRIBE TO MATCH (p:Person) RETURN p.name AS name, p.age AS age";
        let params = GqlParameters::new();
        let retention = DurableRetentionPolicy::new(3, 100, 10_000, 1 << 20);
        let cfg = |commitment: [u8; 32]| {
            DurableSubscriptionConfig::new("refusal_sub", policy(), policy())
                .with_retention(retention)
                .with_authority_commitment(commitment)
        };
        let commit_epoch_1 = [0x11; 32];

        let (mut sub, base, initial_tok) = db
            .subscribe_durable_native(
                &commit,
                &query_cx,
                sub_stmt,
                &params,
                resolve,
                Some(&scope_a),
                cfg(commit_epoch_1),
            )
            .await
            .unwrap();
        let ack1 = sub
            .acknowledge_durable(&db, &commit, base.receipt())
            .await
            .unwrap();
        let tok1 = ack1.resume_token;
        drop(sub);

        // 1. Stale resume token (initial unacked token after C1 was acked) -> StaleResumeToken!
        let err = db
            .resume_durable_native(
                &commit,
                &query_cx,
                sub_stmt,
                &params,
                resolve,
                Some(&scope_a),
                cfg(commit_epoch_1),
                &initial_tok,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err.replacement_baseline_required().map(|r| &r.reason),
            Some(ContinuityRefusalReason::StaleResumeToken { .. })
        ));

        // 2. Tampered resume token (bit-flip in MAC and hex round-trip) -> InvalidResumeToken!
        let mut tampered_bytes = tok1.encode();
        let last = tampered_bytes.len() - 1;
        tampered_bytes[last] ^= 0x80;
        let tampered_tok = DurableResumeToken::decode(&tampered_bytes).unwrap();
        let err = db
            .resume_durable_native(
                &commit,
                &query_cx,
                sub_stmt,
                &params,
                resolve,
                Some(&scope_a),
                cfg(commit_epoch_1),
                &tampered_tok,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err.replacement_baseline_required().map(|r| &r.reason),
            Some(ContinuityRefusalReason::InvalidResumeToken)
        ));
        // Valid hex round-trip works.
        assert_eq!(DurableResumeToken::from_hex(&tok1.to_hex()).unwrap(), tok1);

        // 3. Changed authorization scope (different labels, denied property,
        //    different rights, or bumped policy_epoch / authority_commitment) -> AuthorizationChanged!
        let scope_narrowed = mint_scope(
            &authority,
            Scope::only([LabelId(1)]),
            Scope::All,
            Scope::All,
            Rights::Read,
            100_000,
            &[Restriction::DenyProperties([PropertyKeyId(1)].into())],
        );
        let scope_readwrite = mint_scope(
            &authority,
            Scope::only([LabelId(1)]),
            Scope::All,
            Scope::All,
            Rights::ReadWrite,
            100_000,
            &[],
        );
        for (bad_scope, bad_commit) in [
            (Some(&scope_narrowed), commit_epoch_1),
            (Some(&scope_readwrite), commit_epoch_1),
            (None, commit_epoch_1),
            (Some(&scope_a), [0x22; 32]),
        ] {
            let err = db
                .resume_durable_native(
                    &commit,
                    &query_cx,
                    sub_stmt,
                    &params,
                    resolve,
                    bad_scope,
                    cfg(bad_commit),
                    &tok1,
                )
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err.replacement_baseline_required().map(|r| &r.reason),
                    Some(ContinuityRefusalReason::AuthorizationChanged)
                ),
                "expected AuthorizationChanged, got {err:?}"
            );
        }

        // 4. Changed query identity -> QueryIdentityChanged!
        let err = db
            .resume_durable_native(
                &commit,
                &query_cx,
                "SUBSCRIBE TO MATCH (p:Person) RETURN p.name AS name",
                &params,
                resolve,
                Some(&scope_a),
                cfg(commit_epoch_1),
                &tok1,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err.replacement_baseline_required().map(|r| &r.reason),
            Some(ContinuityRefusalReason::QueryIdentityChanged)
        ));

        // 5. Schema epoch change -> SchemaEpochChanged!
        let mut catalog = SymbolCatalog::default();
        catalog
            .bind("Person", CatalogSymbol::Label(LabelId(1)))
            .unwrap();
        db.register_symbols(&commit, &catalog).await.unwrap();
        assert_eq!(db.schema_epoch().unwrap(), SchemaEpoch(1));
        drop(db);

        let mut db = Database::open(&commit, &dir, keys()).await.unwrap();
        let err = db
            .resume_durable_native(
                &commit,
                &query_cx,
                sub_stmt,
                &params,
                resolve,
                Some(&scope_a),
                cfg(commit_epoch_1),
                &tok1,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err.replacement_baseline_required().map(|r| &r.reason),
            Some(ContinuityRefusalReason::SchemaEpochChanged {
                expected: SchemaEpoch(0),
                observed: SchemaEpoch(1),
            })
        ));

        // Establish a fresh replacement baseline at SchemaEpoch(1) (gen 2).
        let (mut sub2, base2, _) = db
            .subscribe_durable_native(
                &commit,
                &query_cx,
                sub_stmt,
                &params,
                resolve,
                Some(&scope_a),
                cfg(commit_epoch_1),
            )
            .await
            .unwrap();
        assert_eq!(sub2.subscription_generation(), 2);
        let tok2 = sub2
            .acknowledge_durable(&db, &commit, base2.receipt())
            .await
            .unwrap()
            .resume_token;
        drop(sub2);

        // Old generation-1 token is now rejected as StaleResumeToken!
        let err = db
            .resume_durable_native(
                &commit,
                &query_cx,
                sub_stmt,
                &params,
                resolve,
                Some(&scope_a),
                cfg(commit_epoch_1),
                &tok1,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err.replacement_baseline_required().map(|r| &r.reason),
            Some(ContinuityRefusalReason::StaleResumeToken {
                token_subscription_generation: 1,
                current_subscription_generation: 2,
                ..
            })
        ));

        // 6. Compacted history past durable retention floor -> HistoryCompacted across reopen!
        let c3 = db
            .write(&commit, person_batch(&[(2, LabelId(1), 41, "Ben")]))
            .await
            .unwrap();
        let c4 = db
            .write(&commit, person_batch(&[(3, LabelId(1), 42, "Cy")]))
            .await
            .unwrap();
        assert_eq!(
            db.advance_standing_retention_floor(&commit, c4)
                .await
                .unwrap(),
            c4
        );
        drop(db);

        let mut db = Database::open(&commit, &dir, keys()).await.unwrap();
        assert_eq!(db.standing_retention_floor(&commit).await.unwrap(), c4);
        let err = db
            .resume_durable_native(
                &commit,
                &query_cx,
                sub_stmt,
                &params,
                resolve,
                Some(&scope_a),
                cfg(commit_epoch_1),
                &tok2,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err.replacement_baseline_required().map(|r| &r.reason),
            Some(ContinuityRefusalReason::HistoryCompacted {
                retention_floor,
                ..
            }) if *retention_floor == c4
        ));

        // 7. Exceeded bounded tick retention across disconnect -> RetentionLimitExceeded!
        let (mut sub3, base3, _) = db
            .subscribe_durable_native(
                &commit,
                &query_cx,
                sub_stmt,
                &params,
                resolve,
                Some(&scope_a),
                cfg(commit_epoch_1),
            )
            .await
            .unwrap();
        let tok3 = sub3
            .acknowledge_durable(&db, &commit, base3.receipt())
            .await
            .unwrap()
            .resume_token;
        drop(sub3);
        for i in 0..5u128 {
            db.write(
                &commit,
                person_batch(&[(10 + i, LabelId(1), 20 + i as i64, "Burst")]),
            )
            .await
            .unwrap();
        }
        let err = db
            .resume_durable_native(
                &commit,
                &query_cx,
                sub_stmt,
                &params,
                resolve,
                Some(&scope_a),
                cfg(commit_epoch_1),
                &tok3,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err.replacement_baseline_required().map(|r| &r.reason),
            Some(ContinuityRefusalReason::RetentionLimitExceeded { max_ticks: 3, .. })
        ));

        // 8. Corrupted / truncated published checkpoint slot files -> CorruptedCheckpoint!
        let (mut sub4, base4, _) = db
            .subscribe_durable_native(
                &commit,
                &query_cx,
                sub_stmt,
                &params,
                resolve,
                Some(&scope_a),
                cfg(commit_epoch_1),
            )
            .await
            .unwrap();
        let tok4 = sub4
            .acknowledge_durable(&db, &commit, base4.receipt())
            .await
            .unwrap()
            .resume_token;
        drop(sub4);

        let slots = db.durable_standing_query_slot_paths("refusal_sub").unwrap();
        // Flip one byte in slot_0 (bit-rot / tampering).
        let mut bytes = std::fs::read(&slots[0]).unwrap();
        bytes[20] ^= 0xff;
        std::fs::write(&slots[0], &bytes).unwrap();
        let err = db
            .resume_durable_native(
                &commit,
                &query_cx,
                sub_stmt,
                &params,
                resolve,
                Some(&scope_a),
                cfg(commit_epoch_1),
                &tok4,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err.replacement_baseline_required().map(|r| &r.reason),
            Some(ContinuityRefusalReason::CorruptedCheckpoint { .. })
        ));

        // Truncate slot_1 (torn published file).
        std::fs::write(&slots[1], b"FGDS\x01").unwrap();
        let err = db
            .resume_durable_native(
                &commit,
                &query_cx,
                sub_stmt,
                &params,
                resolve,
                Some(&scope_a),
                cfg(commit_epoch_1),
                &tok4,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err.replacement_baseline_required().map(|r| &r.reason),
            Some(ContinuityRefusalReason::CorruptedCheckpoint { .. })
        ));

        // Explicit replacement baseline heals both slots without deleting any files!
        let (mut healed, base5, _) = db
            .subscribe_durable_native(
                &commit,
                &query_cx,
                sub_stmt,
                &params,
                resolve,
                Some(&scope_a),
                cfg(commit_epoch_1),
            )
            .await
            .unwrap();
        assert!(healed.subscription_generation() >= 5);
        assert_eq!(
            base5.rows(),
            &full_query_bag(
                &db,
                &query_cx,
                "MATCH (p:Person) RETURN p.name AS name, p.age AS age",
                &params
            )
        );
        let tok5 = healed
            .acknowledge_durable(&db, &commit, base5.receipt())
            .await
            .unwrap()
            .resume_token;
        drop(healed);
        drop(db);

        // Reopen proves the healed checkpoint resumes cleanly, and pre-corruption
        // tok4 is still rejected as stale!
        let mut db = Database::open(&commit, &dir, keys()).await.unwrap();
        let err_old_tok4 = db
            .resume_durable_native(
                &commit,
                &query_cx,
                sub_stmt,
                &params,
                resolve,
                Some(&scope_a),
                cfg(commit_epoch_1),
                &tok4,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err_old_tok4
                .replacement_baseline_required()
                .map(|r| &r.reason),
            Some(ContinuityRefusalReason::StaleResumeToken { .. })
        ));
        let mut resumed_healed = db
            .resume_durable_native(
                &commit,
                &query_cx,
                sub_stmt,
                &params,
                resolve,
                Some(&scope_a),
                cfg(commit_epoch_1),
                &tok5,
            )
            .await
            .unwrap();
        assert!(
            resumed_healed
                .poll(&db, &query_cx, policy())
                .unwrap()
                .is_none()
        );
        let _ = c3;
    });
}

#[test]
fn throttled_subscriber_bounded_retention_recoverable_backpressure_and_eviction_reset() {
    run_async(|contexts| async move {
        let commit = contexts.commit();
        let query_cx = contexts.query();
        let dir = temp_db_dir("throttled-backpressure");

        let mut db = Database::create(&commit, &dir, keys()).await.unwrap();
        db.write(&commit, person_batch(&[(1, LabelId(1), 10, "Seed")]))
            .await
            .unwrap();

        let sub_stmt = "SUBSCRIBE TO MATCH (p:Person) RETURN p.name AS name, p.age AS age";
        let read_stmt = "MATCH (p:Person) RETURN p.name AS name, p.age AS age";
        let params = GqlParameters::new();
        let retention = DurableRetentionPolicy::new(4, 32, 16_384, 1 << 20);
        let cfg = || write_config("throttled_sub", retention);

        let (mut sub, baseline, _) = db
            .subscribe_durable_native(&commit, &query_cx, sub_stmt, &params, resolve, None, cfg())
            .await
            .unwrap();
        let mut materialized = clone_bag(baseline.rows());
        let mut last_token = sub
            .acknowledge_durable(&db, &commit, baseline.receipt())
            .await
            .unwrap()
            .resume_token;

        // Phase A: 4 waves x 3 updates = 12 updates while subscriber stays
        // throttled (holding a pending unacked frame during each wave).
        let mut next_vid = 2u128;
        let mut total_deltas_applied = 0usize;
        for wave in 0..4u128 {
            // Commit first update of the wave and poll it, then THROTTLE before ACK!
            let first_vid = next_vid;
            next_vid += 1;
            db.write(
                &commit,
                person_batch(&[(first_vid, LabelId(1), 20 + first_vid as i64, "Throttled")]),
            )
            .await
            .unwrap();

            let pending = sub.poll(&db, &query_cx, policy()).unwrap().unwrap();
            let pending_frontier = pending.frontier();

            // Commit 2 more updates while subscriber is throttled holding `pending`!
            for _ in 0..2 {
                let vid = next_vid;
                next_vid += 1;
                db.write(
                    &commit,
                    person_batch(&[(vid, LabelId(1), 20 + vid as i64, "Concurrent")]),
                )
                .await
                .unwrap();
            }

            // Verify bounded retained state and active backpressure!
            let bp = sub.backpressure_status(&db, &query_cx).unwrap();
            assert!(bp.pending_unacknowledged_frame);
            assert!(bp.backpressure_active);
            assert!(!bp.continuity_evicted);
            assert!(bp.retained_ticks <= retention.max_ticks);
            assert!(bp.retained_rows <= retention.max_rows);
            assert!(bp.retained_payload_units <= retention.max_payload_units);
            assert_eq!(bp.unacknowledged_ticks, 3);

            // Repeated poll while throttled returns the EXACT same Arc (zero advance).
            let same = sub.poll(&db, &query_cx, policy()).unwrap().unwrap();
            assert!(Arc::ptr_eq(&pending, &same));
            assert_eq!(same.frontier(), pending_frontier);

            // On wave 1, simulate a crash MID-THROTTLE (with 1 pending unacked
            // frame + 2 queued frames) to prove zero false durable ack & zero lost events!
            if wave == 1 {
                drop(sub);
                drop(db);
                db = Database::open(&commit, &dir, keys()).await.unwrap();
                sub = db
                    .resume_durable_native(
                        &commit,
                        &query_cx,
                        sub_stmt,
                        &params,
                        resolve,
                        None,
                        cfg(),
                        &last_token,
                    )
                    .await
                    .unwrap();
                // Drain all 3 commits from this wave with zero loss!
                for _ in 0..3 {
                    let frame = sub.poll(&db, &query_cx, policy()).unwrap().unwrap();
                    integrate(&mut materialized, frame.rows());
                    last_token = sub
                        .acknowledge_durable(&db, &commit, frame.receipt())
                        .await
                        .unwrap()
                        .resume_token;
                    total_deltas_applied += 1;
                }
            } else {
                // Unthrottle: apply & durably ACK pending, then drain the 2 queued frames!
                integrate(&mut materialized, pending.rows());
                last_token = sub
                    .acknowledge_durable(&db, &commit, pending.receipt())
                    .await
                    .unwrap()
                    .resume_token;
                total_deltas_applied += 1;

                for _ in 0..2 {
                    let frame = sub.poll(&db, &query_cx, policy()).unwrap().unwrap();
                    integrate(&mut materialized, frame.rows());
                    last_token = sub
                        .acknowledge_durable(&db, &commit, frame.receipt())
                        .await
                        .unwrap()
                        .resume_token;
                    total_deltas_applied += 1;
                }
            }
            assert!(sub.poll(&db, &query_cx, policy()).unwrap().is_none());
            assert_eq!(
                materialized,
                full_query_bag(&db, &query_cx, read_stmt, &params)
            );
        }
        assert_eq!(total_deltas_applied, 12);

        // Phase B: Stall subscriber PAST bounded retention (8 commits > max_ticks = 4).
        let stalled_ack = sub.acknowledged_frontier().unwrap();
        let pre_overrun_token = last_token.clone();
        for _ in 0..8 {
            let vid = next_vid;
            next_vid += 1;
            db.write(
                &commit,
                person_batch(&[(vid, LabelId(1), 20 + vid as i64, "Overrun")]),
            )
            .await
            .unwrap();
        }

        // Retained replay state remains STRICTLY bounded despite 8 unacked commits!
        let bp = sub.backpressure_status(&db, &query_cx).unwrap();
        assert!(bp.retained_ticks <= retention.max_ticks);
        assert!(bp.retained_rows <= retention.max_rows);
        assert!(bp.retained_payload_units <= retention.max_payload_units);
        assert!(bp.backpressure_active);
        assert!(bp.continuity_evicted);
        assert_eq!(bp.acknowledged_frontier, Some(stalled_ack));

        // Poll MUST fail closed with ReplacementBaselineRequired(RetentionLimitExceeded)!
        let poll_err = sub.poll(&db, &query_cx, policy()).unwrap_err();
        assert!(matches!(
            poll_err.replacement_baseline_required().map(|r| &r.reason),
            Some(ContinuityRefusalReason::RetentionLimitExceeded { max_ticks: 4, .. })
        ));
        assert_eq!(
            sub.acknowledged_frontier(),
            Some(stalled_ack),
            "eviction refusal must never falsely advance durable ack"
        );

        // Explicit reset establishes a replacement baseline and bumps generation!
        let (replacement, reset_token) = sub
            .reset_to_replacement_baseline(&mut db, &commit, &query_cx)
            .await
            .unwrap();
        assert!(replacement.is_snapshot());
        assert_eq!(sub.subscription_generation(), 2);
        assert_eq!(
            replacement.rows(),
            &full_query_bag(&db, &query_cx, read_stmt, &params)
        );
        materialized = clone_bag(replacement.rows());
        let ack_reset = sub
            .acknowledge_durable(&db, &commit, replacement.receipt())
            .await
            .unwrap();
        assert_ne!(ack_reset.resume_token, reset_token);

        // Follow-up live update streams incrementally again!
        let final_vid = next_vid;
        db.write(
            &commit,
            person_batch(&[(final_vid, LabelId(1), 99, "Recovered")]),
        )
        .await
        .unwrap();
        let next_delta = sub.poll(&db, &query_cx, policy()).unwrap().unwrap();
        assert!(!next_delta.is_snapshot());
        integrate(&mut materialized, next_delta.rows());
        let final_ack = sub
            .acknowledge_durable(&db, &commit, next_delta.receipt())
            .await
            .unwrap();
        assert_eq!(
            materialized,
            full_query_bag(&db, &query_cx, read_stmt, &params)
        );

        // Pre-overrun token from generation 1 is rejected as stale on reopen!
        drop(sub);
        drop(db);
        let mut db = Database::open(&commit, &dir, keys()).await.unwrap();
        let stale = db
            .resume_durable_native(
                &commit,
                &query_cx,
                sub_stmt,
                &params,
                resolve,
                None,
                cfg(),
                &pre_overrun_token,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            stale.replacement_baseline_required().map(|r| &r.reason),
            Some(ContinuityRefusalReason::StaleResumeToken {
                token_subscription_generation: 1,
                current_subscription_generation: 2,
                ..
            })
        ));
        let mut resumed = db
            .resume_durable_native(
                &commit,
                &query_cx,
                sub_stmt,
                &params,
                resolve,
                None,
                cfg(),
                &final_ack.resume_token,
            )
            .await
            .unwrap();
        assert!(resumed.poll(&db, &query_cx, policy()).unwrap().is_none());
    });
}
