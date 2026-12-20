#![forbid(unsafe_code)]
//! Executable core invariant checkers and seeded failing negative controls for
//! `FG-INV-16`, `FG-INV-17`, and `FG-INV-20` (FrankenOS audit issue #10).
//!
//! - `FG-INV-16`: graded obligation discharge, cancellation receipts, and
//!   region quiescence (`PurposeContexts` + `PurposeObligation` + `WriteTxn`),
//!   with negative control proving dropped/unresolved obligations are caught as
//!   explicit leaks rather than silently forgotten.
//! - `FG-INV-17`: capability-stripped deterministic rebase/merge ladder
//!   (`MergeEvalCx` + all 4 `WriteTxn` rebase rungs), with negative controls
//!   proving observation-conflicting rebases abort cleanly and nondeterministic
//!   outcome drift is rejected.
//! - `FG-INV-20`: authorization-before-observation, monotone attenuation,
//!   uniform non-revealing refusal, and strict noninterference of query rows
//!   and signed `MaxWork`/`MaxNodes`/`MaxRows` refusal thresholds.

use asupersync::cx::Cx;
use asupersync::lab::run_async_under_lab;
use asupersync::security::key::AuthKey;
use asupersync::types::{CancelKind, CancelReason};
use fgdb::{Database, DatabaseKeys, MemVfs, QueryError, WriteBatch, WriteTxnError};
use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId, SchemaEpoch};
use fgdb_gql::{
    GqlParameters, GqlQueryPolicy, GraphSymbol, GraphSymbolKind, PreparedGraphAggregateText,
    PreparedGraphText,
};
use fgdb_types::{
    CanonicalScalar, CommitCx, CommitSeq, DatabaseSecurityNamespaceId, EId, ObligationBoundary,
    ObligationId, ObligationResolution, ObligationStage, PurposeContexts, VId,
};
use fgdb_warden::{
    Authority, CapabilityToken, Error as WardenError, Grant, LimitDimension, QueryLimits,
    Restriction, Rights, Scope,
};
use std::num::NonZeroU64;
use std::panic::{AssertUnwindSafe, catch_unwind};

const REL: RelationId = RelationId(1);
const HIDDEN_REL: RelationId = RelationId(2);
const LABEL_A: LabelId = LabelId(1);
const LABEL_B: LabelId = LabelId(2);
const HIDDEN_LABEL: LabelId = LabelId(99);
const PROP_P: PropertyKeyId = PropertyKeyId(1);
const HIDDEN_PROP: PropertyKeyId = PropertyKeyId(2);
const NS: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([0x71; 32]);
const BRANCH: &str = "auth-branch";

fn db_keys() -> DatabaseKeys {
    DatabaseKeys::new([0x72; 32], NS, [0x73; 32])
}

fn oid(raw: u64) -> ObligationId {
    ObligationId::new(raw).expect("non-zero obligation id")
}

fn nz(raw: u64) -> NonZeroU64 {
    NonZeroU64::new(raw).expect("non-zero bytes")
}

fn gql_symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Label, "A") => Some(GraphSymbol::Label(LABEL_A)),
        (GraphSymbolKind::Label, "B") => Some(GraphSymbol::Label(LABEL_B)),
        (GraphSymbolKind::Label, "H") => Some(GraphSymbol::Label(HIDDEN_LABEL)),
        (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(REL)),
        (GraphSymbolKind::Relation, "S") => Some(GraphSymbol::Relation(HIDDEN_REL)),
        (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(PROP_P)),
        (GraphSymbolKind::Property, "hidden") => Some(GraphSymbol::Property(HIDDEN_PROP)),
        _ => None,
    }
}

fn query_policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(1000, 1000, 1_000_000, 1_000_000)
}

// ===========================================================================
// FG-INV-16 — Resource / Obligation Discharge, Quiescence & Bounded Liveness
// ===========================================================================

#[test]
fn fg_inv_16_core_checker() {
    let ((), report) = run_async_under_lab(0x1616_0001, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let txcx = contexts.txn();
        let qcx = contexts.query();
        assert_eq!(contexts.outstanding_obligations(), 0);

        // 1. Full happy-path obligation lifecycle: Acquisition -> Transfer -> Publication -> Cleanup -> Discharged.
        let ob1 = commit
            .reserve_prepared_bytes(oid(1), nz(4096))
            .expect("acquire prepared bytes");
        let ob2 = qcx.pin_snapshot(oid(2)).expect("pin snapshot");
        assert_eq!(contexts.outstanding_obligations(), 2);

        let receipt1 = ob1
            .transfer()
            .expect("transfer")
            .publish()
            .expect("publish")
            .cleanup()
            .expect("cleanup")
            .complete()
            .expect("complete");
        assert_eq!(receipt1.resolution(), ObligationResolution::Discharged);
        assert_eq!(contexts.outstanding_obligations(), 1);
        let stages1: Vec<ObligationStage> = receipt1.events().map(|e| e.stage()).collect();
        assert_eq!(
            stages1,
            vec![
                ObligationStage::Acquisition,
                ObligationStage::Transfer,
                ObligationStage::Publication,
                ObligationStage::Cleanup,
                ObligationStage::Resolution,
            ]
        );

        // 2. Deterministic explicit abort discharges cleanly with Aborted receipt.
        let receipt2 = ob2.abort();
        assert_eq!(receipt2.resolution(), ObligationResolution::Aborted);
        assert_eq!(contexts.outstanding_obligations(), 0);

        // 3. Real WriteTxn completion and abort leave zero outstanding obligations.
        let mut db = Database::open_memory(&commit, db_keys())
            .await
            .expect("open");
        let mut t_commit = db.begin(&txcx).expect("begin commit");
        assert_eq!(txcx.outstanding_obligations(), 1);
        let mut batch = WriteBatch::new(REL);
        batch.create_vertex(
            VId(1),
            vec![LABEL_A],
            vec![(PROP_P, CanonicalScalar::Int(1))],
        );
        t_commit.write(&mut db, batch).expect("stage");
        t_commit.finish(&mut db, &commit).await.expect("finish");
        assert_eq!(txcx.outstanding_obligations(), 0);

        let t_abort = db.begin(&txcx).expect("begin abort");
        assert_eq!(txcx.outstanding_obligations(), 1);
        t_abort.abort();
        assert_eq!(txcx.outstanding_obligations(), 0);
        assert_eq!(contexts.outstanding_obligations(), 0);
    });
    assert!(report.lab_test_passed(), "lab report failed: {report:?}");

    // 4. Cancellation mid-flight inside a child region transitions deterministically
    //    to an Aborted receipt with zero leaks and clean region quiescence.
    let ((), cancel_report) = run_async_under_lab(0x1616_0002, |root| async move {
        let mut handle = root
            .spawn(move |child| async move {
                let contexts = PurposeContexts::narrow_runtime_root(&child);
                let ob = contexts
                    .commit()
                    .publish_segment(oid(10))
                    .expect("acquire")
                    .transfer()
                    .expect("transfer");
                child.set_cancel_reason(
                    CancelReason::new(CancelKind::User).with_message("fg-inv-16 cancel"),
                );
                let err = match ob.publish() {
                    Ok(published) => {
                        let _ = published.abort();
                        None
                    }
                    Err(err) => Some(err),
                }
                .expect("cancelled context must abort obligation at publish boundary");
                assert_eq!(err.attempted_boundary(), ObligationBoundary::Publication);
                assert_eq!(err.receipt().resolution(), ObligationResolution::Aborted);
                assert_eq!(contexts.outstanding_obligations(), 0);
            })
            .expect("spawn child task under lab");
        assert_eq!(
            handle.join(&root).await,
            Ok(()),
            "child acknowledging cancellation and discharging obligation must join cleanly"
        );
    });
    assert!(
        cancel_report.lab_test_passed(),
        "cancelled lab report must still reach quiescence: {cancel_report:?}"
    );
}

#[test]
fn fg_inv_16_core_negative() {
    // Seeded defect: dropping an acquired `PurposeObligation` without calling `complete()` or
    // `abort()` MUST fail loudly (GradedObligation leak panic) and leave the tracker nonzero!
    let ((), _report) = run_async_under_lab(0x1616_0003, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let leaked = contexts
            .query()
            .pin_snapshot(oid(99))
            .expect("acquire obligation to leak");
        assert_eq!(contexts.outstanding_obligations(), 1);

        let caught = catch_unwind(AssertUnwindSafe(move || {
            drop(leaked);
        }));
        assert!(
            caught.is_err(),
            "dropping an unresolved obligation must trigger the leak detector"
        );
        // Because the obligation was dropped instead of discharged, live accounting stays nonzero!
        assert_eq!(
            contexts.outstanding_obligations(),
            1,
            "leaked obligation must remain visibly un-discharged in accounting"
        );
    });
}

// ===========================================================================
// FG-INV-17 — Deterministic Capability-Stripped Rebase / Merge Ladder
// ===========================================================================

async fn seed_rebase_db(commit: &CommitCx) -> Database<MemVfs> {
    let mut db = Database::open_memory(commit, db_keys())
        .await
        .expect("open");
    let mut b = WriteBatch::new(REL);
    for vid in 1..=5u128 {
        b.create_vertex(
            VId(vid),
            vec![LABEL_A],
            vec![(PROP_P, CanonicalScalar::Int(vid as i64))],
        );
    }
    b.add_edge(EId(1), VId(1), VId(2), vec![]);
    b.add_edge(EId(2), VId(2), VId(3), vec![]);
    db.write(commit, b).await.expect("seed rebase db");
    db
}

async fn run_all_four_rebase_rungs(root: &Cx) -> Vec<(u8, CommitSeq, usize, usize)> {
    let contexts = PurposeContexts::narrow_runtime_root(root);
    let commit = contexts.commit();
    let txcx = contexts.txn();
    let qcx = contexts.query();

    // First verify MergeEvalCx strips all ambient I/O, spawn, time, entropy, and remote capabilities.
    contexts.merge_eval().with_restriction(|| {
        let current = Cx::current().expect("merge_eval installs ambient context");
        let caps = current.capabilities();
        assert!(
            !caps.spawn && !caps.time && !caps.entropy && !caps.io && !caps.remote,
            "MergeEvalCx must strip every ambient effect capability"
        );
        assert!(current.io().is_none());
        assert!(current.timer_driver().is_none());
        assert!(current.remote().is_none());
    });

    let mut summary = Vec::new();
    for mode in 0..4u8 {
        let mut db = seed_rebase_db(&commit).await;
        let mut txn = db.begin(&txcx).expect("begin");
        let mut own = WriteBatch::new(REL);
        match mode {
            0 => {
                own.add_edge(EId(99), VId(1), VId(4), vec![]);
            }
            1 => {
                own.set_vertex_property(VId(1), PROP_P, Some(CanonicalScalar::Int(99)));
            }
            2 => {
                own.set_vertex_property(VId(1), PROP_P, Some(CanonicalScalar::Int(99)));
                own.create_vertex(VId(99), vec![LABEL_B], vec![]);
            }
            _ => {
                own.ensure_edge_by_triple(EId(99), VId(1), VId(4), vec![]);
            }
        }
        txn.write(&mut db, own).expect("stage own");

        // Concurrent non-conflicting winner commits ahead of our rebased transaction.
        let mut winner = WriteBatch::new(REL);
        if mode == 1 || mode == 2 {
            winner.set_vertex_label(VId(1), LABEL_A, false);
        } else {
            winner.add_edge(EId(77), VId(1), VId(4), vec![]);
        }
        db.write(&commit, winner).await.expect("winner commits");

        let completion = match mode {
            0 => txn.commit_append_only_rebased(&mut db, &commit, 1000).await,
            1 => {
                txn.commit_disjoint_fields_rebased(&mut db, &commit, 1000)
                    .await
            }
            2 => txn.commit_mixed_rebased(&mut db, &commit, 1000).await,
            _ => txn.commit_idempotent_rebased(&mut db, &commit, 1000).await,
        }
        .expect("non-conflicting rung rebase must commit cleanly");
        assert!(txn.state().is_terminal());
        assert_eq!(txcx.outstanding_obligations(), 0);
        let frontier = db.frontier().expect("frontier");
        assert_eq!(completion, frontier);
        let v_count = db.vertices().expect("verts").len();
        let e_count = db.neighbours(VId(1), REL).expect("nbrs").len();
        let _ = qcx;
        summary.push((mode, frontier, v_count, e_count));
    }
    summary
}

#[test]
fn fg_inv_17_core_checker() {
    // Run the entire 4-rung rebase ladder twice under identical lab seed and verify
    // bit-for-bit identical deterministic merge outcomes.
    let (run1, rep1) = run_async_under_lab(0x1717_0001, |root| async move {
        run_all_four_rebase_rungs(&root).await
    });
    assert!(rep1.lab_test_passed(), "run1 lab report failed: {rep1:?}");

    let (run2, rep2) = run_async_under_lab(0x1717_0001, |root| async move {
        run_all_four_rebase_rungs(&root).await
    });
    assert!(rep2.lab_test_passed(), "run2 lab report failed: {rep2:?}");

    assert_eq!(
        run1, run2,
        "deterministic capability-stripped merge ladder must produce identical outcomes"
    );
    assert_eq!(run1.len(), 4);
}

#[test]
fn fg_inv_17_core_negative() {
    let ((), report) = run_async_under_lab(0x1717_0002, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let txcx = contexts.txn();
        let qcx = contexts.query();

        // Seeded defect: across all 4 rebase rungs, a concurrent winner mutating the EXACT
        // aggregate observation domain that the rebased transaction read MUST abort cleanly
        // without advancing the frontier or leaking obligations.
        let agg_a =
            PreparedGraphAggregateText::prepare("MATCH (n:A) RETURN COUNT(*) AS c", gql_symbols)
                .expect("prep a")
                .bind_parameters(&GqlParameters::new())
                .expect("bind a");
        let agg_r = PreparedGraphAggregateText::prepare(
            "MATCH ()-[e:R]->() RETURN COUNT(*) AS c",
            gql_symbols,
        )
        .expect("prep r")
        .bind_parameters(&GqlParameters::new())
        .expect("bind r");

        for mode in 0..4u8 {
            let mut db = seed_rebase_db(&commit).await;
            let mut txn = db.begin(&txcx).expect("begin");
            let mut own = WriteBatch::new(REL);
            match mode {
                0 => {
                    own.add_edge(EId(99), VId(1), VId(4), vec![]);
                }
                1 => {
                    own.set_vertex_property(VId(1), PROP_P, Some(CanonicalScalar::Int(99)));
                }
                2 => {
                    own.set_vertex_property(VId(1), PROP_P, Some(CanonicalScalar::Int(99)));
                    own.create_vertex(VId(99), vec![LABEL_B], vec![]);
                }
                _ => {
                    own.ensure_edge_by_triple(EId(99), VId(1), VId(4), vec![]);
                }
            }
            txn.write(&mut db, own).expect("stage");

            let observed_query = if mode == 1 || mode == 2 {
                &agg_a
            } else {
                &agg_r
            };
            let _obs = txn
                .execute_graph_aggregate_governed(&db, &qcx, observed_query, query_policy())
                .expect("observe count");

            let mut winner = WriteBatch::new(REL);
            if mode == 1 || mode == 2 {
                winner.set_vertex_label(VId(1), LABEL_A, false);
            } else {
                winner.add_edge(EId(77), VId(1), VId(4), vec![]);
            }
            db.write(&commit, winner).await.expect("conflicting winner");
            let frontier_before = db.frontier().expect("frontier");

            let err = match mode {
                0 => txn.commit_append_only_rebased(&mut db, &commit, 1000).await,
                1 => {
                    txn.commit_disjoint_fields_rebased(&mut db, &commit, 1000)
                        .await
                }
                2 => txn.commit_mixed_rebased(&mut db, &commit, 1000).await,
                _ => txn.commit_idempotent_rebased(&mut db, &commit, 1000).await,
            }
            .expect_err("rebase violating observed count domain must be refused");
            assert!(
                matches!(
                    err,
                    WriteTxnError::AppendRebaseIneligible
                        | WriteTxnError::FieldRebaseIneligible
                        | WriteTxnError::MixedRebaseIneligible
                        | WriteTxnError::Write(_)
                ),
                "mode {mode} failed for unexpected error class: {err:?}"
            );
            assert_eq!(db.frontier().expect("frontier unchanged"), frontier_before);
            assert!(db.edge(EId(99)).expect("e99 absent").is_none());
            assert!(db.vertex(VId(99)).expect("v99 absent").is_none());
            assert_eq!(txcx.outstanding_obligations(), 0);
        }
    });
    assert!(report.lab_test_passed(), "lab report failed: {report:?}");
}

// ===========================================================================
// FG-INV-20 — Authorization Before Observation, Monotone Attenuation &
//             Noninterference
// ===========================================================================

fn warden_authority(seed: u64, ns: DatabaseSecurityNamespaceId) -> Authority {
    Authority::new(
        AuthKey::from_seed(seed),
        ns,
        "auth-graph",
        SchemaEpoch(0),
        1,
    )
    .expect("authority")
}

fn read_grant() -> Grant {
    let mut g = Grant::read_only(
        BRANCH,
        1000,
        QueryLimits {
            max_nodes: 1000,
            max_work: 1_000_000,
            max_rows: 1000,
        },
    );
    g.labels = Scope::only([LABEL_A]);
    g.relations = Scope::only([REL]);
    g.properties = Scope::only([PROP_P]);
    g
}

async fn build_noninterference_db(commit: &CommitCx, include_hidden: bool) -> Database<MemVfs> {
    let mut db = Database::open_memory(commit, db_keys())
        .await
        .expect("open");
    let mut batch = WriteBatch::new(REL);
    batch.create_vertex(
        VId(1),
        vec![LABEL_A],
        vec![(PROP_P, CanonicalScalar::Int(10))],
    );
    batch.create_vertex(
        VId(2),
        vec![LABEL_A],
        vec![(PROP_P, CanonicalScalar::Int(20))],
    );
    batch.add_edge(EId(1), VId(1), VId(2), vec![]);
    if include_hidden {
        for vid in 100..115u128 {
            batch.create_vertex(
                VId(vid),
                vec![HIDDEN_LABEL],
                vec![(HIDDEN_PROP, CanonicalScalar::Int(vid as i64))],
            );
        }
        batch.add_edge(EId(200), VId(1), VId(100), vec![]);
    }
    db.write(commit, batch).await.expect("seed");
    db
}

#[test]
fn fg_inv_20_core_checker() {
    let ((), report) = run_async_under_lab(0x2020_0001, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let qcx = contexts.query();

        let visible_only = build_noninterference_db(&commit, false).await;
        let with_hidden = build_noninterference_db(&commit, true).await;
        let issuer = warden_authority(0x2020, NS);
        let token = issuer.issue_at(&read_grant(), 100).expect("issue token");

        let queries = [
            "MATCH (n) RETURN n, n.p AS p",
            "MATCH (a)-[:R]->(b) RETURN a, b",
        ];
        for text in queries {
            let pat = PreparedGraphText::prepare(text, gql_symbols)
                .expect("prepare")
                .bind_parameters(&GqlParameters::new())
                .expect("bind")
                .with_duplicates();
            let run = |db: &Database<MemVfs>, tok: &CapabilityToken| {
                db.execute_graph_pattern_authorized(
                    &qcx,
                    &issuer,
                    tok,
                    BRANCH,
                    &pat,
                    query_policy(),
                    || 100,
                )
            };
            // Identical results between visible-only and with-hidden databases!
            assert_eq!(
                run(&visible_only, &token).expect("visible"),
                run(&with_hidden, &token).expect("with hidden"),
                "hidden data must not alter authorized query results for {text}"
            );

            // Identical exact refusal thresholds for MaxWork, MaxNodes, and MaxRows!
            type SignedLimitCase = (fn(u64) -> Restriction, LimitDimension);
            let limits: [SignedLimitCase; 3] = [
                (Restriction::MaxWork, LimitDimension::Work),
                (Restriction::MaxNodes, LimitDimension::Nodes),
                (Restriction::MaxRows, LimitDimension::Rows),
            ];
            for (limit_fn, dim) in limits {
                let threshold = |db: &Database<MemVfs>| {
                    let (mut lo, mut hi) = (0_u64, 100_000_u64);
                    while lo < hi {
                        let mid = lo + (hi - lo) / 2;
                        let att = token.attenuate(limit_fn(mid)).expect("attenuate");
                        match run(db, &att) {
                            Ok(_) => hi = mid,
                            Err(QueryError::Authorization(WardenError::LimitExceeded(actual)))
                                if actual == dim =>
                            {
                                lo = mid + 1;
                            }
                            Err(other) => {
                                assert_eq!(format!("{other:?}"), "", "unexpected auth error");
                            }
                        }
                    }
                    lo
                };
                assert_eq!(
                    threshold(&visible_only),
                    threshold(&with_hidden),
                    "hidden records must not shift {dim:?} refusal threshold for {text}"
                );
            }
        }
    });
    assert!(report.lab_test_passed(), "lab report failed: {report:?}");
}

#[test]
fn fg_inv_20_core_negative() {
    let ((), report) = run_async_under_lab(0x2020_0002, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let qcx = contexts.query();

        let db_visible = build_noninterference_db(&commit, false).await;
        let db_hidden = build_noninterference_db(&commit, true).await;
        let issuer = warden_authority(0x2020, NS);
        let token = issuer.issue_at(&read_grant(), 100).expect("issue");
        let pat = PreparedGraphText::prepare("MATCH (n) RETURN n", gql_symbols)
            .expect("prepare")
            .bind_parameters(&GqlParameters::new())
            .expect("bind")
            .with_duplicates();

        // Seeded defect 1: expired token refused BEFORE observation uniformly across both DBs.
        for db in [&db_visible, &db_hidden] {
            let expired = db.execute_graph_pattern_authorized(
                &qcx,
                &issuer,
                &token,
                BRANCH,
                &pat,
                query_policy(),
                || 1000, // at expiry boundary
            );
            assert!(
                matches!(
                    expired,
                    Err(QueryError::Authorization(WardenError::Expired))
                ),
                "expired token must fail before observation with Expired, got {expired:?}"
            );
        }

        // Seeded defect 2: wrong-branch token refused BEFORE observation uniformly.
        for db in [&db_visible, &db_hidden] {
            let wrong_branch = db.execute_graph_pattern_authorized(
                &qcx,
                &issuer,
                &token,
                "other-branch",
                &pat,
                query_policy(),
                || 100,
            );
            assert!(
                matches!(
                    wrong_branch,
                    Err(QueryError::Authorization(WardenError::ScopeDenied))
                ),
                "wrong branch must fail before observation with ScopeDenied, got {wrong_branch:?}"
            );
        }

        // Seeded defect 3: attempted privilege amplification to Admin or widening Scope::All fails!
        let amplified_admin = token
            .attenuate(Restriction::Rights(Rights::Admin))
            .expect("attenuate");
        let verified_admin = issuer
            .verify_at(&amplified_admin, BRANCH, 100)
            .expect("verify");
        assert!(matches!(
            verified_admin.check_admin_at(BRANCH, 100),
            Err(WardenError::PermissionDenied)
        ));
        let widened_labels = token
            .attenuate(Restriction::Labels(Scope::All))
            .expect("widen attempt");
        let verified_wide = issuer
            .verify_at(&widened_labels, BRANCH, 100)
            .expect("verify");
        assert!(
            !verified_wide.predicates().allows_vertex(&[HIDDEN_LABEL]),
            "attenuation must never widen label scope to hidden labels"
        );

        // Seeded defect 4: retired authority refuses pre-observation uniformly.
        issuer.retire();
        let retired = db_hidden.execute_graph_pattern_authorized(
            &qcx,
            &issuer,
            &token,
            BRANCH,
            &pat,
            query_policy(),
            || 100,
        );
        assert!(
            matches!(
                retired,
                Err(QueryError::Authorization(WardenError::AuthorityRetired))
            ),
            "retired authority must fail before observation with AuthorityRetired, got {retired:?}"
        );
    });
    assert!(report.lab_test_passed(), "lab report failed: {report:?}");
}
