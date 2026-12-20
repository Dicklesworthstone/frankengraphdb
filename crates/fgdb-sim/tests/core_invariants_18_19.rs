#![forbid(unsafe_code)]
//! Executable core invariant checkers and seeded failing negative controls for
//! `FG-INV-18` and `FG-INV-19` (FrankenOS audit issue #10).
//!
//! - `FG-INV-18`: authoritative base semantics vs independent `ReferenceDatabase`
//!   oracle, synchronous constraint enforcement before commit, and clean discard
//!   + rebuild of corrupt/rolled-back/stale derived checkpoints from Chronicle.
//! - `FG-INV-19`: replay manifest evidence-slot grading lattice (`Replayable`,
//!   `VerifiableIfArtifactsSupplied`, `StructuralReplay`) with attributable
//!   weakening and strict rejection of overclaimed byte identity.

use asupersync::fs::Vfs;
use asupersync::lab::run_async_under_lab;
use fgdb::{
    Database, DatabaseKeys, DerivedCheckpointOutcome, DerivedRebuildReason, MemVfs, WriteBatch,
};
use fgdb_delta_types::{
    CoordinateEntry, DeltaRow, LabelId, LogicalDeltaTemplate, PropertyKeyId, RelationId,
    SchemaEpoch, ZWeight,
};
use fgdb_gql::GqlQueryPolicy;
use fgdb_reference::ReferenceDatabase;
use fgdb_sim::artifact::{Replay, Scenario};
use fgdb_sim::completeness::{Recording, ReplayCompleteness, grade};
use fgdb_sim::vfs::{FaultPlan, Trigger};
use fgdb_types::{
    BranchId, CanonicalPropertyValue, CanonicalScalar, CommitSeq, DatabaseSecurityNamespaceId, EId,
    GraphId, LogicalCommandSeq, ObjectId, PurposeContexts, VId,
};
use std::path::PathBuf;

const GRAPH: GraphId = GraphId(1);
const MAIN: BranchId = BranchId(1);
const REL: RelationId = RelationId(1);
const LABEL: LabelId = LabelId(1);
const PROP: PropertyKeyId = PropertyKeyId(1);
const K_OID: [u8; 32] = [0x61; 32];
const NAMESPACE: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([0x62; 32]);
const DEK: [u8; 32] = [0x63; 32];
const SEMANTICS: ObjectId = ObjectId([0x64; 32]);

fn db_keys() -> DatabaseKeys {
    DatabaseKeys::new(K_OID, NAMESPACE, DEK)
}

fn int_val(v: i64) -> CanonicalPropertyValue {
    CanonicalScalar::Int(v).into()
}

fn rebuild_policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(100_000, 100_000, 10_000_000, 10_000_000)
}

fn scratch_dir(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("fgdb-core-inv-18-19-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create isolated scratch dir");
    dir
}

// ===========================================================================
// FG-INV-18 — Authoritative Base Semantics, Synchronous Constraints &
//             Discardable Derived State
// ===========================================================================

#[test]
fn fg_inv_18_core_checker() {
    let ((), report) = run_async_under_lab(0x1818_0001, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        let vfs = MemVfs::new().expect("memvfs");
        let dir = vfs.database_dir();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), &dir, db_keys())
            .await
            .expect("create db");

        // Build identical history on real Database and independent ReferenceDatabase oracle.
        let mut b1 = WriteBatch::new(REL);
        b1.create_vertex(VId(1), vec![LABEL], vec![(PROP, CanonicalScalar::Int(10))]);
        b1.create_vertex(VId(2), vec![LABEL], vec![(PROP, CanonicalScalar::Int(20))]);
        b1.create_vertex(VId(3), vec![LABEL], vec![(PROP, CanonicalScalar::Int(30))]);
        b1.add_edge(EId(10), VId(1), VId(2), vec![]);
        b1.add_edge(EId(11), VId(2), VId(3), vec![]);
        let s1 = db.write(&commit, b1).await.expect("write s1");
        assert_eq!(s1, CommitSeq(1));

        let mut oracle = ReferenceDatabase::new();
        let tpl1 = LogicalDeltaTemplate::build(
            SEMANTICS,
            [0x22; 32],
            vec![CoordinateEntry {
                graph: GRAPH,
                branch: MAIN,
                relation: REL,
                schema_epoch: SchemaEpoch(0),
                schema_transition: None,
                rows: vec![
                    DeltaRow::CreateVertex {
                        vid: VId(1),
                        birth_ordinal: 1,
                        labels: vec![LABEL],
                        props: vec![(PROP, int_val(10))],
                        valid_time: None,
                    },
                    DeltaRow::CreateVertex {
                        vid: VId(2),
                        birth_ordinal: 2,
                        labels: vec![LABEL],
                        props: vec![(PROP, int_val(20))],
                        valid_time: None,
                    },
                    DeltaRow::CreateVertex {
                        vid: VId(3),
                        birth_ordinal: 3,
                        labels: vec![LABEL],
                        props: vec![(PROP, int_val(30))],
                        valid_time: None,
                    },
                    DeltaRow::CreateEdge {
                        eid: EId(10),
                        birth_ordinal: 4,
                        src: VId(1),
                        relation: REL,
                        dst: VId(2),
                        canonical_key: None,
                        props: vec![],
                        valid_time: None,
                    },
                    DeltaRow::CreateEdge {
                        eid: EId(11),
                        birth_ordinal: 5,
                        src: VId(2),
                        relation: REL,
                        dst: VId(3),
                        canonical_key: None,
                        props: vec![],
                        valid_time: None,
                    },
                ],
            }],
        )
        .expect("oracle tpl");
        oracle
            .apply_template(&tpl1, CommitSeq(1), LogicalCommandSeq(10))
            .expect("oracle applies");

        // Compare live engine neighbours against independent oracle.
        let og = oracle.graph(GRAPH, MAIN).expect("oracle main");
        for vid in [VId(1), VId(2), VId(3)] {
            assert_eq!(
                db.neighbours(vid, REL).expect("db nbrs"),
                og.neighbours(vid, REL),
                "engine must agree with independent oracle for {vid:?}"
            );
        }

        // Persist a derived standing-reachability checkpoint, then corrupt it completely:
        // authoritative Chronicle base stream must discard the corrupt derived bytes and rebuild cleanly!
        let reach_h = db
            .register_standing_reachability(&query, REL, rebuild_policy())
            .expect("register reachability");
        db.save_standing_reachability_checkpoint(&commit, &query, &reach_h, "rel_reach")
            .await
            .expect("save derived checkpoint");
        let rel_path = db.standing_reachability_checkpoint_relative_path("rel_reach");
        drop(db);

        // Corrupt the derived artifact on disk.
        vfs.write(&dir.join(&rel_path), b"CORRUPT-DERIVED-BYTES")
            .await
            .expect("corrupt derived file");

        let mut reopened = Database::open_with_vfs(&commit, vfs, &dir, db_keys())
            .await
            .expect("reopen with corrupt derived checkpoint");
        let (rebuilt_h, outcome) = reopened
            .load_or_rebuild_standing_reachability_checkpoint(
                &commit,
                &query,
                "rel_reach",
                REL,
                rebuild_policy(),
            )
            .await
            .expect("corrupt derived state must rebuild from Chronicle");
        assert!(
            matches!(
                outcome,
                DerivedCheckpointOutcome::RebuiltFromChronicle { .. }
            ),
            "corrupt derived checkpoint must trigger rebuild from Chronicle, got {outcome:?}"
        );
        let rows = reopened
            .standing_reachability(&query, &rebuilt_h)
            .expect("read rebuilt reachability");
        assert_eq!(rows.rows().weight(&(VId(1), VId(3))), Some(&ZWeight::ONE));
        assert_eq!(rows.rows().weight(&(VId(1), VId(2))), Some(&ZWeight::ONE));
    });
    assert!(report.lab_test_passed(), "lab report failed: {report:?}");
}

#[test]
fn fg_inv_18_core_negative() {
    let ((), report) = run_async_under_lab(0x1818_0002, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();

        // Seeded defect 1: rolled-back / ahead-of-Chronicle derived checkpoint MUST NOT be trusted
        // and MUST rebuild with exact `AheadOfChronicleHead` reason so ghost edges never leak!
        let s1_vfs = MemVfs::new().expect("s1 vfs");
        let mut s1_db =
            Database::create_with_vfs(&commit, s1_vfs.clone(), s1_vfs.database_dir(), db_keys())
                .await
                .expect("s1 db");
        let mut seed = WriteBatch::new(REL);
        seed.create_vertex(VId(1), vec![LABEL], vec![]);
        seed.create_vertex(VId(2), vec![LABEL], vec![]);
        seed.add_edge(EId(10), VId(1), VId(2), vec![]);
        let s1 = s1_db.write(&commit, seed).await.expect("s1 write");
        assert_eq!(s1, CommitSeq(1));
        drop(s1_db);

        let s2_vfs = MemVfs::new().expect("s2 vfs");
        let mut s2_db =
            Database::create_with_vfs(&commit, s2_vfs.clone(), s2_vfs.database_dir(), db_keys())
                .await
                .expect("s2 db");
        let mut seed2 = WriteBatch::new(REL);
        seed2.create_vertex(VId(1), vec![LABEL], vec![]);
        seed2.create_vertex(VId(2), vec![LABEL], vec![]);
        seed2.add_edge(EId(10), VId(1), VId(2), vec![]);
        s2_db.write(&commit, seed2).await.expect("s2 write 1");
        let reach_h = s2_db
            .register_standing_reachability(&query, REL, rebuild_policy())
            .expect("reg");
        let mut ghost_batch = WriteBatch::new(REL);
        ghost_batch.create_vertex(VId(99), vec![LABEL], vec![]);
        ghost_batch.add_edge(EId(99), VId(2), VId(99), vec![]);
        let s2 = s2_db.write(&commit, ghost_batch).await.expect("s2 write 2");
        assert_eq!(s2, CommitSeq(2));
        s2_db
            .save_standing_reachability_checkpoint(&commit, &query, &reach_h, "rel_reach")
            .await
            .expect("save s2 checkpoint");
        let rel_path = s2_db.standing_reachability_checkpoint_relative_path("rel_reach");
        let s2_bytes = s2_vfs
            .read(&s2_vfs.database_dir().join(&rel_path))
            .await
            .expect("read s2 bytes");
        drop(s2_db);

        // Plant the authentic S2 derived checkpoint into the S1 database!
        let target = s1_vfs.database_dir().join(&rel_path);
        s1_vfs
            .create_dir_all(target.parent().expect("parent"))
            .await
            .expect("mkdir");
        s1_vfs.write(&target, &s2_bytes).await.expect("plant s2");

        let mut rolled_back =
            Database::open_with_vfs(&commit, s1_vfs.clone(), s1_vfs.database_dir(), db_keys())
                .await
                .expect("reopen s1");
        let (rebuilt, outcome) = rolled_back
            .load_or_rebuild_standing_reachability_checkpoint(
                &commit,
                &query,
                "rel_reach",
                REL,
                rebuild_policy(),
            )
            .await
            .expect("rebuilds safely");
        assert_eq!(
            outcome,
            DerivedCheckpointOutcome::RebuiltFromChronicle {
                reason: DerivedRebuildReason::AheadOfChronicleHead {
                    watermark_seq: s2,
                    head_seq: s1,
                },
            }
        );
        assert!(
            rolled_back
                .standing_reachability(&query, &rebuilt)
                .expect("read")
                .rows()
                .weight(&(VId(1), VId(99)))
                .is_none(),
            "ahead-of-head derived ghost edge must never leak into answers"
        );

        // Seeded defect 2: synchronous graph constraint refusal (edge targeting nonexistent vertex)
        // must fail before commit and leave frontier unchanged.
        let mut bad_edge = WriteBatch::new(REL);
        bad_edge.add_edge(EId(500), VId(1), VId(404), vec![]);
        assert!(
            rolled_back.write(&commit, bad_edge).await.is_err(),
            "edge to absent vertex VId(404) must be refused synchronously"
        );
        assert_eq!(rolled_back.frontier().expect("frontier"), s1);
    });
    assert!(report.lab_test_passed(), "lab report failed: {report:?}");
}

// ===========================================================================
// FG-INV-19 — Replay Manifest Evidence-Slot Grading & Attributable Weakening
// ===========================================================================

fn base_lying_replay() -> Replay {
    Replay {
        scenario: Scenario::DurableAppend,
        plan: FaultPlan {
            seed: 0x1919_0000_0000_0001,
            fsync_lie: Trigger::Always,
            ..FaultPlan::faultless()
        },
    }
}

#[test]
fn fg_inv_19_core_checker() {
    let dir = scratch_dir("fg-inv-19-checker");
    let replay_spec = base_lying_replay();
    let recorded_run = replay_spec.run(&dir);
    assert!(
        !recorded_run.events.is_empty(),
        "premise: recorded run must contain fault events"
    );

    // 1. Faithful replay with zero withheld artifact classes reaches top grade `Replayable`.
    let complete_recording =
        Recording::from_run(&recorded_run, Vec::new()).expect("seal complete recording");
    let faithful = replay_spec.run(&dir);
    let top_grade = grade(&complete_recording, &faithful);
    assert_eq!(top_grade, ReplayCompleteness::Replayable);
    assert!(top_grade.claims_byte_identity());

    // 2. Withheld artifact class downgrades deterministically and attributes the exact class.
    let withheld_recording = Recording::from_run(&recorded_run, vec!["crypto-entropy".to_string()])
        .expect("seal withheld recording");
    let downgraded = grade(&withheld_recording, &faithful);
    assert!(!downgraded.claims_byte_identity());
    assert_eq!(
        downgraded,
        ReplayCompleteness::VerifiableIfArtifactsSupplied {
            missing_classes: vec!["crypto-entropy".to_string()],
        }
    );

    // 3. Diverging fault plan downgrades to `StructuralReplay` naming non-empty classes.
    let diverging_spec = Replay {
        scenario: Scenario::DurableAppend,
        plan: FaultPlan {
            seed: 0x1919_0000_0000_0002,
            torn_write: Trigger::Always,
            ..FaultPlan::faultless()
        },
    };
    let diverging = diverging_spec.run(&dir);
    assert_ne!(recorded_run.events, diverging.events);
    let structural = grade(&complete_recording, &diverging);
    assert!(!structural.claims_byte_identity());
    assert!(matches!(
        structural,
        ReplayCompleteness::StructuralReplay { .. }
    ));
    if let ReplayCompleteness::StructuralReplay {
        reproduced_classes,
        omitted_classes,
    } = &structural
    {
        assert!(
            !reproduced_classes.is_empty() || !omitted_classes.is_empty(),
            "structural downgrade must attribute reproduced or omitted classes"
        );
    }
}

#[test]
fn fg_inv_19_core_negative() {
    let dir = scratch_dir("fg-inv-19-negative");
    let replay_spec = base_lying_replay();
    let recorded_run = replay_spec.run(&dir);

    // Seeded defect 1: identical fault trace under a DIFFERENT replay seed/identity MUST NOT
    // be awarded `Replayable` (prevents coarse event-only grading overclaim!).
    let complete_recording = Recording::from_run(&recorded_run, Vec::new()).expect("seal");
    let altered_identity = Replay {
        plan: FaultPlan {
            seed: replay_spec.plan.seed ^ 0x1,
            ..replay_spec.plan
        },
        ..replay_spec
    }
    .run(&dir);
    assert_eq!(recorded_run.events, altered_identity.events);
    let altered_grade = grade(&complete_recording, &altered_identity);
    assert!(
        !altered_grade.claims_byte_identity(),
        "different replay identity must never claim byte identity: {altered_grade:?}"
    );
    assert_ne!(altered_grade, ReplayCompleteness::Replayable);

    // Seeded defect 2: bundle with withheld evidence slots MUST fail a byte-identity claim
    // and attribute EVERY withheld class explicitly.
    let missing = vec![
        "crypto-entropy".to_string(),
        "external-clock-sample".to_string(),
    ];
    let redacted = Recording::from_run(&recorded_run, missing.clone()).expect("seal redacted");
    let replay_same = replay_spec.run(&dir);
    let redacted_grade = grade(&redacted, &replay_same);
    assert!(
        !redacted_grade.claims_byte_identity(),
        "redacted bundle must never overclaim byte identity"
    );
    assert_eq!(
        redacted_grade,
        ReplayCompleteness::VerifiableIfArtifactsSupplied {
            missing_classes: missing,
        }
    );
}
