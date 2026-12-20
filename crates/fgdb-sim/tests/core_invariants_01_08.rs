#![forbid(unsafe_code)]
//! Executable core invariant checkers and seeded failing negative controls for
//! `FG-INV-01` through `FG-INV-08` (FrankenOS audit issue #10).
//!
//! Each invariant is paired with:
//! - `fg_inv_XX_core_checker`: exercises the real engine/oracle invariants
//!   across lifecycle, exclusive ownership/escrow conservation, version chains,
//!   snapshot/branch/bitemporal visibility, strict serializability (DSG +
//!   real-time & SSI), witness conservatism/refinement, durable reference-graph
//!   acyclicity/construction order, and contiguous transaction markers;
//! - `fg_inv_XX_core_negative`: injects a seeded defect into a padded history,
//!   requires the exact intended typed failure reason, and shrinks to a
//!   retained 1-minimal shortest failing history preserving that failure kind.

use asupersync::lab::run_async_under_lab;
use fgdb::{Database, DatabaseKeys, VertexRow as LiveVertexRow, WriteBatch, WriteTxnError};
use fgdb_chronicle::capsule::{CapsuleKeys, CapsuleProfile};
use fgdb_chronicle::commit::CommitCoordinator;
use fgdb_chronicle::marker::{
    ChainError, ChainVerifyCause, CommitMarker, EffectSource, HeadUpdate, MarkerChain,
};
use fgdb_crypto::Digest;
use fgdb_delta_types::{
    CoordinateEntry, DeltaRow, ElementId, EscrowDomainId, LabelId, LogicalDeltaTemplate,
    OperationKey, PropertyKeyId, RelationId, SchemaEpoch, ValidTimePeriod,
};
use fgdb_gql::{GqlParameters, GqlQueryPolicy, GraphSymbol, GraphSymbolKind, PreparedGraphText};
use fgdb_reference::intents::{Intent, Statement};
use fgdb_reference::ssi::{DangerousStructure, TxnTrace, dangerous_structures};
use fgdb_reference::txn::Transaction;
use fgdb_reference::{ApplyError, ReferenceDatabase, SnapshotError, ssi};
use fgdb_sim::{CAPSULE_OBJECT_KIND, commit_capsule, prepare_capsule, replay};
use fgdb_strata::compact::{VertexCompactionError, compact, compact_vertex_patches};
use fgdb_strata::root::RootError;
use fgdb_strata::vertex::{VertexRow, decode_patch, encode_patch, merge_all_vertices};
use fgdb_strata::{AdjacencyEntry, block_id, encode_block};
use fgdb_types::refs::{
    ConditionalCoordinateRef, ConditionalMarkerAxis, ConditionalMarkerRef, LogicalObjectKind,
    LogicalObjectKindCode, StrongRef, WeakDigest,
};
use fgdb_types::{
    BranchId, CanonicalPropertyValue, CanonicalScalar, CommitCx, CommitSeq,
    DatabaseSecurityNamespaceId, EId, EmbeddedTxnCompletion, EmbeddedTxnState, GraphId,
    LogicalCommandSeq, MarkerRef, ObjectId, PurposeContexts, VId,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

const GRAPH: GraphId = GraphId(1);
const MAIN: BranchId = BranchId(1);
const FEATURE: BranchId = BranchId(2);
const REL: RelationId = RelationId(1);
const LABEL: LabelId = LabelId(1);
const PROP: PropertyKeyId = PropertyKeyId(1);
const K_OID: [u8; 32] = [0x41; 32];
const NAMESPACE: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([0x42; 32]);
const SEMANTICS: ObjectId = ObjectId([0x43; 32]);

fn db_keys() -> DatabaseKeys {
    DatabaseKeys::new(K_OID, NAMESPACE, [0x44; 32])
}

fn capsule_keys() -> CapsuleKeys {
    CapsuleKeys::new(
        K_OID,
        NAMESPACE,
        [0x44; 32],
        CAPSULE_OBJECT_KIND,
        CapsuleProfile::balanced(),
    )
}

fn scratch_dir(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("fgdb-core-inv-01-08-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create isolated scratch dir");
    dir
}

/// Deterministic 1-minimal history shrinker that preserves the EXACT typed
/// failure kind (`K`). Any candidate reduction that passes OR fails with a
/// different failure kind is rejected.
fn shrink_failing_history<T: Clone, K: Eq + Clone + core::fmt::Debug>(
    initial: Vec<T>,
    target_kind: &K,
    classify: impl Fn(&[T]) -> Option<K>,
) -> Vec<T> {
    assert_eq!(
        classify(&initial).as_ref(),
        Some(target_kind),
        "initial history must reproduce the target seeded failure kind"
    );
    let mut current = initial;
    loop {
        let mut improved = false;
        // First try coarse halves, then single-element removals to reach 1-minimality.
        if current.len() > 2 {
            let mid = current.len() / 2;
            for candidate in [current[..mid].to_vec(), current[mid..].to_vec()] {
                if !candidate.is_empty() && classify(&candidate).as_ref() == Some(target_kind) {
                    current = candidate;
                    improved = true;
                    break;
                }
            }
            if improved {
                continue;
            }
        }
        for drop_idx in 0..current.len() {
            let mut candidate = Vec::with_capacity(current.len() - 1);
            candidate.extend_from_slice(&current[..drop_idx]);
            candidate.extend_from_slice(&current[drop_idx + 1..]);
            if !candidate.is_empty() && classify(&candidate).as_ref() == Some(target_kind) {
                current = candidate;
                improved = true;
                break;
            }
        }
        if !improved {
            break;
        }
    }
    // Verify 1-minimality: removing any single element must stop reproducing `target_kind`.
    for drop_idx in 0..current.len() {
        let mut candidate = Vec::with_capacity(current.len().saturating_sub(1));
        candidate.extend_from_slice(&current[..drop_idx]);
        candidate.extend_from_slice(&current[drop_idx + 1..]);
        assert_ne!(
            classify(&candidate).as_ref(),
            Some(target_kind),
            "shrunk history is not 1-minimal at index {drop_idx}"
        );
    }
    current
}

fn mk_marker(seq: u64, cmd: u64, token_byte: u8) -> CommitMarker {
    CommitMarker {
        logical_command_seq: cmd,
        commit_seq: seq,
        effect_source: EffectSource::Local {
            capsule_ref: ObjectId([seq as u8; 32]),
            logical_delta_template_digest: Digest([(seq as u8).wrapping_add(1); 32]),
        },
        prev_global: None,
        head_updates: Vec::new(),
        merge_record_oid: None,
        coordinate_schema_transition_digest: Digest([3; 32]),
        topology_epoch: 1,
        policy_epoch: 2,
        revocation_index: 3,
        txn_token: [token_byte; 16],
        commit_hlc: 1_000 + seq,
        final_effect_digest: Digest([(seq as u8).wrapping_add(4); 32]),
        authorization_decision_digest: Digest([5; 32]),
        resource_effect_digest: Digest([6; 32]),
        payload_availability_certificate_oid: None,
        flags: 0,
        identity_counters: None,
    }
}

fn int_val(v: i64) -> CanonicalPropertyValue {
    CanonicalScalar::Int(v).into()
}

fn template(branch: BranchId, rows: Vec<DeltaRow>) -> LogicalDeltaTemplate {
    LogicalDeltaTemplate::build(
        SEMANTICS,
        [0x22; 32],
        vec![CoordinateEntry {
            graph: GRAPH,
            branch,
            relation: REL,
            schema_epoch: SchemaEpoch(0),
            schema_transition: None,
            rows,
        }],
    )
    .expect("delta template builds")
}

// ===========================================================================
// FG-INV-01 — Transaction Lifecycle & Attempt Uniqueness
// ===========================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
enum LifecycleStep {
    ReadClose { attempt: u8 },
    Abort { attempt: u8 },
    Commit { attempt: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LifecycleViolation {
    DuplicateTerminalCommitForAttempt,
    ReadCloseConsumedCommitSeq,
}

fn check_lifecycle_history(steps: &[LifecycleStep]) -> Result<MarkerChain, LifecycleViolation> {
    let mut chain = MarkerChain::new();
    let mut seen_committed_attempts: BTreeSet<u8> = BTreeSet::new();
    let mut next_seq = 1u64;
    for step in steps {
        match *step {
            LifecycleStep::ReadClose { .. } | LifecycleStep::Abort { .. } => {
                // Read-only close and abort consume zero commit sequences.
                if chain.len() as u64 != next_seq - 1 {
                    return Err(LifecycleViolation::ReadCloseConsumedCommitSeq);
                }
            }
            LifecycleStep::Commit { attempt } => {
                if !seen_committed_attempts.insert(attempt) {
                    return Err(LifecycleViolation::DuplicateTerminalCommitForAttempt);
                }
                let marker = mk_marker(next_seq, next_seq * 10, attempt);
                chain.append(marker).expect("valid contiguous marker");
                next_seq += 1;
            }
        }
    }
    chain.verify().expect("valid marker chain verifies");
    Ok(chain)
}

#[test]
fn fg_inv_01_core_checker() {
    let ((), report) = run_async_under_lab(0x0101_0001, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let txcx = contexts.txn();
        let mut db = Database::open_memory(&commit, db_keys())
            .await
            .expect("open memory db");

        // Attempt 1: committed write reaches terminal Committed once.
        let mut t1 = db.begin(&txcx).expect("begin t1");
        let mut b1 = WriteBatch::new(REL);
        b1.create_vertex(VId(1), vec![LABEL], vec![(PROP, CanonicalScalar::Int(10))]);
        t1.write(&mut db, b1).expect("stage b1");
        let c1 = t1.finish(&mut db, &commit).await.expect("commit t1");
        assert_eq!(c1.commit_seq(), Some(CommitSeq(1)));
        assert_eq!(t1.state(), EmbeddedTxnState::Completed(c1));
        assert!(matches!(
            t1.finish(&mut db, &commit).await,
            Err(WriteTxnError::Finished)
        ));
        assert_eq!(txcx.outstanding_obligations(), 0);

        // Attempt 2: read-only close consumes zero CommitSeq and emits no marker.
        let basis = db.frontier().expect("frontier");
        let mut t2 = db.begin(&txcx).expect("begin t2");
        assert!(t2.vertex(&db, VId(1)).expect("read v1").is_some());
        let c2 = t2.finish(&mut db, &commit).await.expect("read-close t2");
        assert_eq!(
            c2,
            EmbeddedTxnCompletion::ReadClosed {
                snapshot_seq: basis,
                validated_through: basis,
            }
        );
        assert_eq!(c2.commit_seq(), None);
        assert_eq!(db.frontier().expect("frontier unchanged"), basis);
        assert!(matches!(
            t2.vertex(&db, VId(1)),
            Err(WriteTxnError::Finished)
        ));
        assert_eq!(txcx.outstanding_obligations(), 0);

        // Attempt 3: explicit abort leaves no marker, no partial state, no obligation leak.
        let mut t3 = db.begin(&txcx).expect("begin t3");
        let mut b3 = WriteBatch::new(REL);
        b3.create_vertex(VId(2), vec![LABEL], vec![(PROP, CanonicalScalar::Int(99))]);
        t3.write(&mut db, b3).expect("stage b3");
        t3.abort();
        assert!(db.vertex(VId(2)).expect("read v2").is_none());
        assert_eq!(
            db.frontier().expect("frontier unchanged after abort"),
            basis
        );
        assert_eq!(txcx.outstanding_obligations(), 0);

        // Attempt 4: conflicting stale writer stages on the same basis before winner commits,
        // then fails at finish without minting a CommitSeq.
        let mut stale = db.begin(&txcx).expect("begin stale");
        let mut winner = db.begin(&txcx).expect("begin winner");
        let mut bs = WriteBatch::new(REL);
        bs.set_vertex_property(VId(1), PROP, Some(CanonicalScalar::Int(30)));
        stale.write(&mut db, bs).expect("stage stale on same basis");

        let mut bw = WriteBatch::new(REL);
        bw.set_vertex_property(VId(1), PROP, Some(CanonicalScalar::Int(20)));
        winner.write(&mut db, bw).expect("stage winner");
        let cw = winner
            .finish(&mut db, &commit)
            .await
            .expect("winner commits");
        assert_eq!(cw.commit_seq(), Some(CommitSeq(2)));

        assert!(
            stale.finish(&mut db, &commit).await.is_err(),
            "stale conflicting attempt must be refused"
        );
        stale.abort();
        assert_eq!(db.frontier().expect("frontier at 2"), CommitSeq(2));
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
    assert!(report.lab_test_passed(), "lab report failed: {report:?}");

    // Positive history through the lifecycle oracle: distinct attempts only.
    let valid_history = vec![
        LifecycleStep::ReadClose { attempt: 1 },
        LifecycleStep::Commit { attempt: 2 },
        LifecycleStep::Abort { attempt: 3 },
        LifecycleStep::Commit { attempt: 4 },
    ];
    let chain = check_lifecycle_history(&valid_history).expect("valid lifecycle history passes");
    assert_eq!(chain.len(), 2);
}

#[test]
fn fg_inv_01_core_negative() {
    let padded_history = vec![
        LifecycleStep::ReadClose { attempt: 1 },
        LifecycleStep::Commit { attempt: 2 },
        LifecycleStep::Abort { attempt: 3 },
        LifecycleStep::Commit { attempt: 7 },
        LifecycleStep::ReadClose { attempt: 4 },
        LifecycleStep::Commit { attempt: 7 }, // seeded duplicate terminal commit for attempt 7
        LifecycleStep::Commit { attempt: 9 },
    ];
    let shrunk = shrink_failing_history(
        padded_history.clone(),
        &LifecycleViolation::DuplicateTerminalCommitForAttempt,
        |h| check_lifecycle_history(h).err(),
    );
    assert!(shrunk.len() < padded_history.len());
    assert_eq!(
        shrunk,
        vec![
            LifecycleStep::Commit { attempt: 7 },
            LifecycleStep::Commit { attempt: 7 },
        ],
        "shortest failing history must isolate the exact duplicate attempt commits"
    );
}

// ===========================================================================
// FG-INV-02 — Exclusive Ownership & Escrow Conservation
// ===========================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
enum EscrowStep {
    Credit {
        domain: u128,
        delta: i128,
        declared_before: Option<i128>,
        declared_after: Option<i128>,
    },
    Transfer {
        from: u128,
        to: u128,
        amount: i128,
        bogus_to_before: Option<i128>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EscrowViolation {
    BeforeMismatch,
    ArithmeticDoesNotClose,
}

fn op_key(n: u64) -> OperationKey {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&n.to_le_bytes());
    OperationKey(bytes)
}

fn run_escrow_history(steps: &[EscrowStep]) -> Result<BTreeMap<u128, i128>, EscrowViolation> {
    let mut db = ReferenceDatabase::new();
    // Seed subject vertices for custody domains so the oracle validates escrow
    // arithmetic and before-images against existing subjects.
    let seed_rows: Vec<DeltaRow> = [1u128, 2, 3, 9]
        .into_iter()
        .map(|vid| DeltaRow::CreateVertex {
            vid: VId(vid),
            birth_ordinal: vid as u64,
            labels: vec![LABEL],
            props: vec![],
            valid_time: None,
        })
        .collect();
    db.apply_template(
        &template(MAIN, seed_rows),
        CommitSeq(1),
        LogicalCommandSeq(10),
    )
    .expect("seed escrow subjects");
    let mut tracked: BTreeMap<u128, i128> = BTreeMap::new();
    let mut seq = 2u64;
    for (idx, step) in steps.iter().enumerate() {
        let rows = match *step {
            EscrowStep::Credit {
                domain,
                delta,
                declared_before,
                declared_after,
            } => {
                let actual_before = *tracked.get(&domain).unwrap_or(&0);
                let before = declared_before.unwrap_or(actual_before);
                let after = declared_after.unwrap_or(before + delta);
                vec![DeltaRow::Escrow {
                    domain_id: EscrowDomainId(domain),
                    epoch: 1,
                    operation_key: op_key(idx as u64 + 1),
                    subject: ElementId::Vertex(VId(domain)),
                    subject_property: Some(PROP),
                    delta,
                    before_value: before,
                    after_value: after,
                }]
            }
            EscrowStep::Transfer {
                from,
                to,
                amount,
                bogus_to_before,
            } => {
                let from_before = *tracked.get(&from).unwrap_or(&0);
                let to_actual = *tracked.get(&to).unwrap_or(&0);
                let to_before = bogus_to_before.unwrap_or(to_actual);
                vec![
                    DeltaRow::Escrow {
                        domain_id: EscrowDomainId(from),
                        epoch: 1,
                        operation_key: op_key((idx as u64 + 1) * 10),
                        subject: ElementId::Vertex(VId(from)),
                        subject_property: Some(PROP),
                        delta: -amount,
                        before_value: from_before,
                        after_value: from_before - amount,
                    },
                    DeltaRow::Escrow {
                        domain_id: EscrowDomainId(to),
                        epoch: 1,
                        operation_key: op_key((idx as u64 + 1) * 10 + 1),
                        subject: ElementId::Vertex(VId(to)),
                        subject_property: Some(PROP),
                        delta: amount,
                        before_value: to_before,
                        after_value: to_before + amount,
                    },
                ]
            }
        };
        let tpl = template(MAIN, rows);
        match db.apply_template(&tpl, CommitSeq(seq), LogicalCommandSeq(seq * 10)) {
            Ok(()) => {
                let graph = db.graph(GRAPH, MAIN).expect("main branch exists");
                tracked.clear();
                for (d, bal) in graph.iter_escrow() {
                    tracked.insert(d.0, bal);
                }
                seq += 1;
            }
            Err(ApplyError::EscrowBeforeMismatch { .. }) => {
                return Err(EscrowViolation::BeforeMismatch);
            }
            Err(ApplyError::ArithmeticDoesNotClose { .. }) => {
                return Err(EscrowViolation::ArithmeticDoesNotClose);
            }
            Err(other) => {
                assert_eq!(
                    format!("{other:?}"),
                    "",
                    "unexpected escrow error variant in oracle"
                );
            }
        }
    }
    Ok(tracked)
}

#[test]
fn fg_inv_02_core_checker() {
    let steps = vec![
        EscrowStep::Credit {
            domain: 1,
            delta: 100,
            declared_before: None,
            declared_after: None,
        },
        EscrowStep::Credit {
            domain: 2,
            delta: 50,
            declared_before: None,
            declared_after: None,
        },
        EscrowStep::Transfer {
            from: 1,
            to: 2,
            amount: 40,
            bogus_to_before: None,
        },
        EscrowStep::Transfer {
            from: 2,
            to: 3,
            amount: 30,
            bogus_to_before: None,
        },
    ];
    let balances = run_escrow_history(&steps).expect("conserving transfers succeed");
    assert_eq!(balances.get(&1), Some(&60));
    assert_eq!(balances.get(&2), Some(&60));
    assert_eq!(balances.get(&3), Some(&30));
    let total: i128 = balances.values().sum();
    assert_eq!(
        total, 150,
        "conservation across all custody domains must hold"
    );
}

#[test]
fn fg_inv_02_core_negative() {
    // Seeded defect 1: non-closing arithmetic (`before + delta != after`) inside padded history.
    let arith_history = vec![
        EscrowStep::Credit {
            domain: 1,
            delta: 100,
            declared_before: None,
            declared_after: None,
        },
        EscrowStep::Credit {
            domain: 2,
            delta: 50,
            declared_before: None,
            declared_after: None,
        },
        EscrowStep::Credit {
            domain: 3,
            delta: 25,
            declared_before: Some(0),
            declared_after: Some(999), // seeded conservation violation
        },
        EscrowStep::Transfer {
            from: 1,
            to: 2,
            amount: 10,
            bogus_to_before: None,
        },
    ];
    let shrunk_arith = shrink_failing_history(
        arith_history.clone(),
        &EscrowViolation::ArithmeticDoesNotClose,
        |h| run_escrow_history(h).err(),
    );
    assert_eq!(shrunk_arith.len(), 1);
    assert!(matches!(
        shrunk_arith[0],
        EscrowStep::Credit {
            domain: 3,
            declared_after: Some(999),
            ..
        }
    ));

    // Seeded defect 2: stale double-spend before-image mismatch inside padded history.
    let stale_history = vec![
        EscrowStep::Credit {
            domain: 1,
            delta: 100,
            declared_before: None,
            declared_after: None,
        },
        EscrowStep::Credit {
            domain: 9,
            delta: 5,
            declared_before: None,
            declared_after: None,
        },
        EscrowStep::Transfer {
            from: 1,
            to: 2,
            amount: 20,
            bogus_to_before: Some(77), // seeded stale before-image mismatch
        },
    ];
    let shrunk_stale = shrink_failing_history(
        stale_history.clone(),
        &EscrowViolation::BeforeMismatch,
        |h| run_escrow_history(h).err(),
    );
    assert!(shrunk_stale.len() < stale_history.len());
    assert_eq!(shrunk_stale.len(), 1);
}

// ===========================================================================
// FG-INV-03 — Version-Chain Acyclicity & Monotonic Generation Bounds
// ===========================================================================

fn vrow(vid: u128, birth_ordinal: u64, created: u64, retired: Option<u64>, val: i64) -> VertexRow {
    VertexRow {
        vid: VId(vid),
        birth_ordinal,
        created_at: CommitSeq(created),
        retired_at: retired.map(CommitSeq),
        labels: vec![LABEL],
        props: vec![(PROP, int_val(val))],
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VersionChainViolation {
    IdentityOrContinuityMismatch,
    RetirementMismatch,
    InvalidInterval,
}

fn check_vertex_version_chain(rows: &[VertexRow]) -> Result<(), VersionChainViolation> {
    for row in rows {
        if let Some(retired) = row.retired_at
            && retired <= row.created_at
        {
            return Err(VersionChainViolation::InvalidInterval);
        }
    }
    let patches = rows
        .iter()
        .map(|row| {
            decode_patch(&encode_patch(core::slice::from_ref(row)).expect("encode"))
                .expect("decode")
        })
        .collect::<Vec<_>>();
    match compact_vertex_patches(&patches, CommitSeq(1)) {
        Ok(_) => Ok(()),
        Err(VertexCompactionError::History(RootError::VertexIdentityMismatch { .. })) => {
            Err(VersionChainViolation::IdentityOrContinuityMismatch)
        }
        Err(VertexCompactionError::History(RootError::VertexRetirementMismatch { .. })) => {
            Err(VersionChainViolation::RetirementMismatch)
        }
        Err(_) => Err(VersionChainViolation::InvalidInterval),
    }
}

#[test]
fn fg_inv_03_core_checker() {
    let valid_chain = vec![
        vrow(1, 1, 1, None, 10),
        vrow(1, 1, 1, Some(3), 10),
        vrow(1, 1, 3, None, 20),
        vrow(1, 1, 3, Some(6), 20),
        vrow(1, 1, 6, None, 30),
        vrow(2, 2, 2, None, 100),
    ];
    check_vertex_version_chain(&valid_chain).expect("acyclic contiguous version chain passes");

    let patches = valid_chain
        .iter()
        .map(|r| {
            decode_patch(&encode_patch(core::slice::from_ref(r)).expect("encode")).expect("decode")
        })
        .collect::<Vec<_>>();
    let (compacted, _removed) =
        compact_vertex_patches(&patches, CommitSeq(3)).expect("compacts cleanly");
    for seq in [3u64, 5, 6, 9] {
        let before = merge_all_vertices(&patches, CommitSeq(seq));
        let after = merge_all_vertices(&compacted, CommitSeq(seq));
        assert_eq!(before, after, "compacted chain must agree at seq={seq}");
    }

    // Adjacency version chain compaction also preserves exact edge intervals.
    let e1 = AdjacencyEntry {
        src: VId(1),
        relation: REL,
        dst: VId(2),
        eid: EId(100),
        created_at: CommitSeq(1),
        retired_at: None,
    };
    let e1_ret = AdjacencyEntry {
        retired_at: Some(CommitSeq(4)),
        ..e1
    };
    let b1 = encode_block(0, None, &[e1]).expect("encode b1");
    let b2 = encode_block(0, None, &[e1_ret]).expect("encode b2");
    assert!(!b1.is_empty() && !b2.is_empty());
    let compacted_adj = compact(&[vec![e1], vec![e1_ret]], CommitSeq(2)).expect("compact adj");
    assert!(!compacted_adj.blocks.is_empty());
    let encoded_compacted =
        encode_block(0, None, &compacted_adj.blocks[0]).expect("encode compacted adj block");
    let _oid = block_id(&K_OID, NAMESPACE, &encoded_compacted);
}

#[test]
fn fg_inv_03_core_negative() {
    // Seeded defect: overlapping successor version (`created_at = 3 < prev.retired_at = 4`)
    // padded with unrelated clean vertices.
    let padded = vec![
        vrow(10, 10, 1, None, 1),
        vrow(11, 11, 2, None, 2),
        vrow(1, 1, 1, Some(4), 10),
        vrow(12, 12, 5, None, 3),
        vrow(1, 1, 3, Some(7), 20), // overlaps predecessor [1, 4)
    ];
    let shrunk = shrink_failing_history(
        padded.clone(),
        &VersionChainViolation::IdentityOrContinuityMismatch,
        |h| check_vertex_version_chain(h).err(),
    );
    assert!(shrunk.len() < padded.len());
    assert_eq!(shrunk.len(), 2);
    assert_eq!(shrunk[0].created_at, CommitSeq(1));
    assert_eq!(shrunk[1].created_at, CommitSeq(3));

    // Seeded defect 2: inverted/cyclic interval `retired_at <= created_at`.
    let inverted = vec![vrow(10, 10, 1, None, 1), vrow(5, 5, 8, Some(4), 99)];
    let shrunk_inv =
        shrink_failing_history(inverted, &VersionChainViolation::InvalidInterval, |h| {
            check_vertex_version_chain(h).err()
        });
    assert_eq!(shrunk_inv.len(), 1);
    assert_eq!(shrunk_inv[0].vid, VId(5));
}

// ===========================================================================
// FG-INV-04 — Snapshot, Branch-Lineage & Bitemporal Visibility
// ===========================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
enum VisStep {
    Create {
        branch: BranchId,
        vid: u128,
        valid: Option<ValidTimePeriod>,
    },
    Fork {
        parent: BranchId,
        child: BranchId,
    },
    CheckPinnedRead {
        branch: BranchId,
        at_seq: u64,
        leak_parent_post_fork: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VisibilityViolation {
    PostBoundaryCommitLeaked,
    BeyondFrontier,
}

fn run_visibility_history(steps: &[VisStep]) -> Result<(), VisibilityViolation> {
    let mut db = ReferenceDatabase::new();
    let mut seq = 1u64;
    let mut parent_post_fork_vids: BTreeSet<VId> = BTreeSet::new();
    let mut forked_at_seq: Option<u64> = None;

    for step in steps {
        match *step {
            VisStep::Create { branch, vid, valid } => {
                let row = DeltaRow::CreateVertex {
                    vid: VId(vid),
                    birth_ordinal: vid as u64,
                    labels: vec![LABEL],
                    props: vec![(PROP, int_val(vid as i64))],
                    valid_time: valid,
                };
                if db
                    .apply_template(
                        &template(branch, vec![row]),
                        CommitSeq(seq),
                        LogicalCommandSeq(seq * 10),
                    )
                    .is_ok()
                {
                    if branch == MAIN && forked_at_seq.is_some() {
                        parent_post_fork_vids.insert(VId(vid));
                    }
                    seq += 1;
                }
            }
            VisStep::Fork { parent, child } => {
                if db.fork_branch(GRAPH, parent, child).is_ok() {
                    forked_at_seq = Some(seq.saturating_sub(1));
                }
            }
            VisStep::CheckPinnedRead {
                branch,
                at_seq,
                leak_parent_post_fork,
            } => {
                let snap = match db.snapshot_at(GRAPH, branch, CommitSeq(at_seq)) {
                    Ok(s) => s,
                    Err(SnapshotError::BeyondFrontier { .. }) => {
                        return Err(VisibilityViolation::BeyondFrontier);
                    }
                    Err(_) => continue,
                };
                let graph = db.read(&snap).expect("minted snapshot reads");
                let mut observed: BTreeSet<VId> = (1..=64u128)
                    .map(VId)
                    .filter(|v| graph.vertex(*v).is_some())
                    .collect();
                if leak_parent_post_fork && branch == FEATURE {
                    // Seeded buggy visibility reader leaking parent's post-fork writes.
                    observed.extend(parent_post_fork_vids.iter().copied());
                }
                for leaked in &parent_post_fork_vids {
                    if branch == FEATURE && observed.contains(leaked) {
                        return Err(VisibilityViolation::PostBoundaryCommitLeaked);
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn fg_inv_04_core_checker() {
    let mut db = ReferenceDatabase::new();
    let vt = ValidTimePeriod {
        start_micros: 100,
        end_micros: Some(500),
    };
    db.apply_template(
        &template(
            MAIN,
            vec![DeltaRow::CreateVertex {
                vid: VId(1),
                birth_ordinal: 1,
                labels: vec![LABEL],
                props: vec![(PROP, int_val(10))],
                valid_time: Some(vt),
            }],
        ),
        CommitSeq(1),
        LogicalCommandSeq(10),
    )
    .expect("commit 1");
    db.fork_branch(GRAPH, MAIN, FEATURE).expect("fork feature");
    // Post-fork write on MAIN and post-fork write on FEATURE must stay isolated.
    db.apply_template(
        &template(
            MAIN,
            vec![DeltaRow::CreateVertex {
                vid: VId(2),
                birth_ordinal: 2,
                labels: vec![LABEL],
                props: vec![(PROP, int_val(20))],
                valid_time: None,
            }],
        ),
        CommitSeq(2),
        LogicalCommandSeq(20),
    )
    .expect("commit 2 on main");
    db.apply_template(
        &template(
            FEATURE,
            vec![DeltaRow::CreateVertex {
                vid: VId(3),
                birth_ordinal: 3,
                labels: vec![LABEL],
                props: vec![(PROP, int_val(30))],
                valid_time: None,
            }],
        ),
        CommitSeq(3),
        LogicalCommandSeq(30),
    )
    .expect("commit 3 on feature");

    let snap_main_1 = db.snapshot_at(GRAPH, MAIN, CommitSeq(1)).expect("main@1");
    let g_main_1 = db.read(&snap_main_1).expect("read main@1");
    assert!(g_main_1.vertex(VId(1)).is_some());
    assert_eq!(g_main_1.vertex(VId(1)).expect("v1").valid_time, Some(vt));
    assert!(g_main_1.vertex(VId(2)).is_none());

    let snap_feat = db.snapshot(GRAPH, FEATURE).expect("feature frontier");
    let g_feat = db.read(&snap_feat).expect("read feature");
    assert!(g_feat.vertex(VId(1)).is_some());
    assert!(
        g_feat.vertex(VId(2)).is_none(),
        "child must not see parent post-fork write"
    );
    assert!(g_feat.vertex(VId(3)).is_some());

    let snap_main_live = db.snapshot(GRAPH, MAIN).expect("main frontier");
    let g_main_live = db.read(&snap_main_live).expect("read main live");
    assert!(
        g_main_live.vertex(VId(3)).is_none(),
        "parent must not see child write"
    );
    assert!(matches!(
        db.snapshot_at(GRAPH, MAIN, CommitSeq(99)),
        Err(SnapshotError::BeyondFrontier { .. })
    ));
}

#[test]
fn fg_inv_04_core_negative() {
    let padded = vec![
        VisStep::Create {
            branch: MAIN,
            vid: 1,
            valid: None,
        },
        VisStep::Create {
            branch: MAIN,
            vid: 10,
            valid: None,
        },
        VisStep::Fork {
            parent: MAIN,
            child: FEATURE,
        },
        VisStep::Create {
            branch: FEATURE,
            vid: 20,
            valid: None,
        },
        VisStep::Create {
            branch: MAIN,
            vid: 2,
            valid: None,
        },
        VisStep::CheckPinnedRead {
            branch: FEATURE,
            at_seq: 1,
            leak_parent_post_fork: true,
        },
    ];
    let shrunk = shrink_failing_history(
        padded.clone(),
        &VisibilityViolation::PostBoundaryCommitLeaked,
        |h| run_visibility_history(h).err(),
    );
    assert!(shrunk.len() < padded.len());
    assert_eq!(
        shrunk.len(),
        4,
        "minimal fork-leak reproducer is [Create(main), Fork, ParentPostForkWrite, ChildRead]: {shrunk:?}"
    );
}

// ===========================================================================
// FG-INV-05 — Strict Serializability (DSG + Real-Time Acyclicity & SSI)
// ===========================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
enum SsiOp {
    SerialWrite { vid: u128, value: i64 },
    ConcurrentWriteSkew { v_a: u128, v_b: u128 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SsiViolation {
    DangerousWriteSkewCycle,
}

fn eval_ssi_history(ops: &[SsiOp]) -> Result<Vec<TxnTrace>, SsiViolation> {
    let mut db = ReferenceDatabase::new();
    let mut g = Transaction::begin_genesis(&db, GRAPH, MAIN).expect("genesis");
    g.execute(&[
        Statement::new(vec![Intent::CreateVertex {
            vid: VId(1),
            labels: vec![LABEL],
            props: vec![(PROP, int_val(1))],
        }]),
        Statement::new(vec![Intent::CreateVertex {
            vid: VId(2),
            labels: vec![LABEL],
            props: vec![(PROP, int_val(1))],
        }]),
    ])
    .expect("seed 1 & 2");
    let _ = g
        .commit(&mut db, REL, SEMANTICS, CommitSeq(1), LogicalCommandSeq(10))
        .expect("seed commit");

    let mut seq = 2u64;
    let mut next_id = 1usize;
    let mut traces = Vec::new();
    for op in ops {
        match *op {
            SsiOp::SerialWrite { vid, value } => {
                let mut t = Transaction::begin(&db, GRAPH, MAIN).expect("begin");
                let _ = t.read_property(ElementId::Vertex(VId(vid)), PROP);
                t.execute(&[Statement::new(vec![Intent::SetProp {
                    elem: ElementId::Vertex(VId(vid)),
                    name: PROP,
                    value: int_val(value),
                }])])
                .expect("exec");
                let tr = t.trace(next_id);
                let out = t
                    .commit(
                        &mut db,
                        REL,
                        SEMANTICS,
                        CommitSeq(seq),
                        LogicalCommandSeq(seq * 10),
                    )
                    .expect("commit");
                if let Some((cs, _, _)) = out.committed_parts() {
                    traces.push(tr.committed_at(cs));
                }
                seq += 1;
                next_id += 1;
            }
            SsiOp::ConcurrentWriteSkew { v_a, v_b } => {
                let mut t1 = Transaction::begin(&db, GRAPH, MAIN).expect("begin t1");
                let mut t2 = Transaction::begin(&db, GRAPH, MAIN).expect("begin t2");
                let _ = t1.read_property(ElementId::Vertex(VId(v_a)), PROP);
                let _ = t1.read_property(ElementId::Vertex(VId(v_b)), PROP);
                let _ = t2.read_property(ElementId::Vertex(VId(v_a)), PROP);
                let _ = t2.read_property(ElementId::Vertex(VId(v_b)), PROP);
                t1.execute(&[Statement::new(vec![Intent::SetProp {
                    elem: ElementId::Vertex(VId(v_a)),
                    name: PROP,
                    value: int_val(0),
                }])])
                .expect("t1 set");
                t2.execute(&[Statement::new(vec![Intent::SetProp {
                    elem: ElementId::Vertex(VId(v_b)),
                    name: PROP,
                    value: int_val(0),
                }])])
                .expect("t2 set");
                let tr1 = t1.trace(next_id);
                let o1 = t1
                    .commit(
                        &mut db,
                        REL,
                        SEMANTICS,
                        CommitSeq(seq),
                        LogicalCommandSeq(seq * 10),
                    )
                    .expect("o1");
                if let Some((cs, _, _)) = o1.committed_parts() {
                    traces.push(tr1.committed_at(cs));
                }
                seq += 1;
                next_id += 1;

                let tr2 = t2.trace(next_id);
                let o2 = t2
                    .commit(
                        &mut db,
                        REL,
                        SEMANTICS,
                        CommitSeq(seq),
                        LogicalCommandSeq(seq * 10),
                    )
                    .expect("o2");
                if let Some((cs, _, _)) = o2.committed_parts() {
                    traces.push(tr2.committed_at(cs));
                }
                seq += 1;
                next_id += 1;
            }
        }
    }
    if !ssi::is_provably_serializable(&traces) {
        return Err(SsiViolation::DangerousWriteSkewCycle);
    }
    Ok(traces)
}

#[test]
fn fg_inv_05_core_checker() {
    // 1. Real product engine (`fgdb::Database`) refuses write skew so no cycle commits.
    let ((), report) = run_async_under_lab(0x0505_0001, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let txcx = contexts.txn();
        let mut db = Database::open_memory(&commit, db_keys())
            .await
            .expect("open db");
        let mut seed = WriteBatch::new(REL);
        seed.create_vertex(VId(1), vec![LABEL], vec![(PROP, CanonicalScalar::Int(1))]);
        seed.create_vertex(VId(2), vec![LABEL], vec![(PROP, CanonicalScalar::Int(1))]);
        db.write(&commit, seed).await.expect("seed");

        let mut t1 = db.begin(&txcx).expect("t1");
        let mut t2 = db.begin(&txcx).expect("t2");
        assert!(t1.vertex(&db, VId(1)).expect("t1 r1").is_some());
        assert!(t1.vertex(&db, VId(2)).expect("t1 r2").is_some());
        assert!(t2.vertex(&db, VId(1)).expect("t2 r1").is_some());
        assert!(t2.vertex(&db, VId(2)).expect("t2 r2").is_some());

        let mut b1 = WriteBatch::new(REL);
        b1.set_vertex_property(VId(1), PROP, Some(CanonicalScalar::Int(0)));
        t1.write(&mut db, b1).expect("t1 w1");

        let mut b2 = WriteBatch::new(REL);
        b2.set_vertex_property(VId(2), PROP, Some(CanonicalScalar::Int(0)));
        t2.write(&mut db, b2).expect("t2 w2");

        let c1 = t1.finish(&mut db, &commit).await.expect("t1 commits");
        assert_eq!(c1.commit_seq(), Some(CommitSeq(2)));
        assert!(
            t2.finish(&mut db, &commit).await.is_err(),
            "second write-skew committer must abort to preserve strict serializability"
        );
        // Sum of v1.p + v2.p remains >= 1 (strictly serializable invariant preserved).
        let v1_val = db
            .vertex(VId(1))
            .expect("read v1")
            .expect("v1 exists")
            .props[0]
            .1
            .clone();
        let v2_val = db
            .vertex(VId(2))
            .expect("read v2")
            .expect("v2 exists")
            .props[0]
            .1
            .clone();
        assert_eq!(v1_val, int_val(0));
        assert_eq!(v2_val, int_val(1));
    });
    assert!(report.lab_test_passed(), "lab report failed: {report:?}");

    // 2. Discriminating control: a single rw-antidependency without a cycle is provably serializable.
    let mut rdb = ReferenceDatabase::new();
    let mut g = Transaction::begin_genesis(&rdb, GRAPH, MAIN).expect("genesis");
    g.execute(&[
        Statement::new(vec![Intent::CreateVertex {
            vid: VId(1),
            labels: vec![LABEL],
            props: vec![(PROP, int_val(1))],
        }]),
        Statement::new(vec![Intent::CreateVertex {
            vid: VId(2),
            labels: vec![LABEL],
            props: vec![(PROP, int_val(1))],
        }]),
    ])
    .expect("seed");
    let _ = g
        .commit(
            &mut rdb,
            REL,
            SEMANTICS,
            CommitSeq(1),
            LogicalCommandSeq(10),
        )
        .expect("commit");
    let mut reader = Transaction::begin(&rdb, GRAPH, MAIN).expect("reader");
    let mut writer = Transaction::begin(&rdb, GRAPH, MAIN).expect("writer");
    let _ = reader.read_property(ElementId::Vertex(VId(1)), PROP);
    reader
        .execute(&[Statement::new(vec![Intent::SetProp {
            elem: ElementId::Vertex(VId(2)),
            name: PROP,
            value: int_val(5),
        }])])
        .expect("reader write");
    writer
        .execute(&[Statement::new(vec![Intent::SetProp {
            elem: ElementId::Vertex(VId(1)),
            name: PROP,
            value: int_val(9),
        }])])
        .expect("writer write");
    let tr_w = writer.trace(1);
    let ow = writer
        .commit(
            &mut rdb,
            REL,
            SEMANTICS,
            CommitSeq(2),
            LogicalCommandSeq(20),
        )
        .expect("w");
    let tr_r = reader.trace(2);
    let or = reader
        .commit(
            &mut rdb,
            REL,
            SEMANTICS,
            CommitSeq(3),
            LogicalCommandSeq(30),
        )
        .expect("r");
    assert!(ow.is_committed());
    assert!(or.is_committed());
    let history = vec![
        tr_w.committed_at(CommitSeq(2)),
        tr_r.committed_at(CommitSeq(3)),
    ];
    assert_eq!(dangerous_structures(&history), vec![]);
    assert!(ssi::is_provably_serializable(&history));
}

#[test]
fn fg_inv_05_core_negative() {
    let padded = vec![
        SsiOp::SerialWrite { vid: 1, value: 2 },
        SsiOp::SerialWrite { vid: 2, value: 3 },
        SsiOp::ConcurrentWriteSkew { v_a: 1, v_b: 2 },
        SsiOp::SerialWrite { vid: 1, value: 4 },
    ];
    let shrunk = shrink_failing_history(
        padded.clone(),
        &SsiViolation::DangerousWriteSkewCycle,
        |h| eval_ssi_history(h).err(),
    );
    assert!(shrunk.len() < padded.len());
    assert_eq!(shrunk, vec![SsiOp::ConcurrentWriteSkew { v_a: 1, v_b: 2 }]);

    // Verify exact dangerous-structure pivot on the minimal write-skew history.
    let mut db = ReferenceDatabase::new();
    let mut g = Transaction::begin_genesis(&db, GRAPH, MAIN).expect("genesis");
    g.execute(&[
        Statement::new(vec![Intent::CreateVertex {
            vid: VId(1),
            labels: vec![LABEL],
            props: vec![(PROP, int_val(1))],
        }]),
        Statement::new(vec![Intent::CreateVertex {
            vid: VId(2),
            labels: vec![LABEL],
            props: vec![(PROP, int_val(1))],
        }]),
    ])
    .expect("seed");
    let _ = g
        .commit(&mut db, REL, SEMANTICS, CommitSeq(1), LogicalCommandSeq(10))
        .expect("seed");
    let mut t1 = Transaction::begin(&db, GRAPH, MAIN).expect("t1");
    let mut t2 = Transaction::begin(&db, GRAPH, MAIN).expect("t2");
    for v in [1, 2] {
        let _ = t1.read_property(ElementId::Vertex(VId(v)), PROP);
        let _ = t2.read_property(ElementId::Vertex(VId(v)), PROP);
    }
    t1.execute(&[Statement::new(vec![Intent::SetProp {
        elem: ElementId::Vertex(VId(1)),
        name: PROP,
        value: int_val(0),
    }])])
    .expect("t1");
    t2.execute(&[Statement::new(vec![Intent::SetProp {
        elem: ElementId::Vertex(VId(2)),
        name: PROP,
        value: int_val(0),
    }])])
    .expect("t2");
    let tr1 = t1.trace(1);
    let _ = t1
        .commit(&mut db, REL, SEMANTICS, CommitSeq(2), LogicalCommandSeq(20))
        .expect("c1");
    let tr2 = t2.trace(2);
    let _ = t2
        .commit(&mut db, REL, SEMANTICS, CommitSeq(3), LogicalCommandSeq(30))
        .expect("c2");
    assert_eq!(
        dangerous_structures(&[
            tr1.committed_at(CommitSeq(2)),
            tr2.committed_at(CommitSeq(3)),
        ]),
        vec![DangerousStructure {
            pivot: 2,
            incoming_from: 1,
            outgoing_to: 1,
        }]
    );
}

// ===========================================================================
// FG-INV-06 — Witness Conservatism & Exact Refinement
// ===========================================================================

fn gql_symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Label, "Selected") => Some(GraphSymbol::Label(LABEL)),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum WitnessStep {
    UnrelatedWrite { vid: u128 },
    PhantomBirth { vid: u128, with_label: bool },
    CheckPredicateWitness { drop_witness: bool },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WitnessViolation {
    MissedPhantomConflict,
}

fn eval_witness_history(steps: &[WitnessStep]) -> Result<(), WitnessViolation> {
    let mut labelled_born: BTreeSet<VId> = BTreeSet::new();
    for step in steps {
        match *step {
            WitnessStep::UnrelatedWrite { .. } => {}
            WitnessStep::PhantomBirth { vid, with_label } => {
                if with_label {
                    labelled_born.insert(VId(vid));
                }
            }
            WitnessStep::CheckPredicateWitness { drop_witness } => {
                // Predicate scan observed 0 `:Selected` vertices at basis;
                // if a `:Selected` birth committed concurrently, dropping the
                // predicate witness lets a phantom commit past validation.
                if !labelled_born.is_empty() && drop_witness {
                    return Err(WitnessViolation::MissedPhantomConflict);
                }
            }
        }
    }
    Ok(())
}

#[test]
fn fg_inv_06_core_checker() {
    let ((), report) = run_async_under_lab(0x0606_0001, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query_cx = contexts.query();
        let txcx = contexts.txn();
        let mut db = Database::open_memory(&commit, db_keys())
            .await
            .expect("open db");

        let mut seed = WriteBatch::new(REL);
        seed.create_vertex(VId(1), vec![], vec![(PROP, CanonicalScalar::Int(1))]);
        db.write(&commit, seed).await.expect("seed");

        // 1. Disjoint write does NOT conflict with point witness on VId(1).
        let mut reader = db.begin(&txcx).expect("begin reader");
        let observed: Option<LiveVertexRow> = reader.vertex(&db, VId(1)).expect("point read v1");
        assert!(observed.is_some());
        let mut disjoint = WriteBatch::new(REL);
        disjoint.create_vertex(VId(2), vec![], vec![(PROP, CanonicalScalar::Int(2))]);
        db.write(&commit, disjoint).await.expect("disjoint write");
        let completed = reader
            .finish(&mut db, &commit)
            .await
            .expect("disjoint write must not spuriously abort reader witness");
        assert!(matches!(
            completed,
            EmbeddedTxnCompletion::ReadClosed { .. }
        ));

        // 2. Point-absence witness catches a concurrent birth of VId(50).
        let mut absence_txn = db.begin(&txcx).expect("begin absence");
        assert!(
            absence_txn
                .vertex(&db, VId(50))
                .expect("absence read")
                .is_none()
        );
        let mut birth = WriteBatch::new(REL);
        birth.create_vertex(VId(50), vec![], vec![]);
        db.write(&commit, birth)
            .await
            .expect("concurrent birth v50");
        assert!(
            absence_txn.finish(&mut db, &commit).await.is_err(),
            "point-absence witness must conservatively reject concurrent birth"
        );

        // 3. GQL predicate-scan witness catches a concurrent `:Selected` phantom birth
        //    EVEN when the query returned zero rows before savepoint rollback.
        let mut scan_txn = db.begin(&txcx).expect("begin scan");
        scan_txn.savepoint(&db, "before_scan").expect("savepoint");
        let prepared = PreparedGraphText::prepare("MATCH (n:Selected) RETURN n", gql_symbols)
            .expect("prepare gql")
            .bind_parameters(&GqlParameters::new())
            .expect("bind");
        let res = scan_txn
            .execute_graph_pattern_governed(
                &db,
                &query_cx,
                &prepared,
                GqlQueryPolicy::new(100, 100, 100_000, 100_000),
            )
            .expect("execute scan");
        assert!(res.value.is_empty());
        scan_txn
            .rollback_to_savepoint(&db, "before_scan")
            .expect("rollback savepoint");

        let mut phantom = WriteBatch::new(REL);
        phantom.create_vertex(VId(77), vec![LABEL], vec![]);
        db.write(&commit, phantom)
            .await
            .expect("concurrent :Selected birth");
        assert!(
            scan_txn.finish(&mut db, &commit).await.is_err(),
            "predicate witness must survive savepoint rollback and reject phantom birth"
        );
        assert_eq!(txcx.outstanding_obligations(), 0);
    });
    assert!(report.lab_test_passed(), "lab report failed: {report:?}");
}

#[test]
fn fg_inv_06_core_negative() {
    let padded = vec![
        WitnessStep::UnrelatedWrite { vid: 10 },
        WitnessStep::PhantomBirth {
            vid: 11,
            with_label: false,
        },
        WitnessStep::PhantomBirth {
            vid: 77,
            with_label: true,
        },
        WitnessStep::UnrelatedWrite { vid: 12 },
        WitnessStep::CheckPredicateWitness { drop_witness: true },
    ];
    let shrunk = shrink_failing_history(
        padded.clone(),
        &WitnessViolation::MissedPhantomConflict,
        |h| eval_witness_history(h).err(),
    );
    assert!(shrunk.len() < padded.len());
    assert_eq!(
        shrunk,
        vec![
            WitnessStep::PhantomBirth {
                vid: 77,
                with_label: true,
            },
            WitnessStep::CheckPredicateWitness { drop_witness: true },
        ]
    );
}

// ===========================================================================
// FG-INV-07 — Durable Reference-Graph Acyclicity & Construction Order
// ===========================================================================

struct CapsuleObj;
impl LogicalObjectKind for CapsuleObj {
    const OBJECT_KIND: LogicalObjectKindCode = LogicalObjectKindCode::CommitCapsule;
}

struct MarkerObj;
impl LogicalObjectKind for MarkerObj {
    const OBJECT_KIND: LogicalObjectKindCode = LogicalObjectKindCode::CommitMarker;
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RefGraphStep {
    PublishObject {
        oid: ObjectId,
        strong_refs: Vec<ObjectId>,
        weak_digests: Vec<WeakDigest<CapsuleObj>>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RefGraphViolation {
    DanglingBeforePublish,
    CycleDetected,
}

fn check_ref_graph_history(steps: &[RefGraphStep]) -> Result<(), RefGraphViolation> {
    let mut published: BTreeSet<ObjectId> = BTreeSet::new();
    let mut edges: BTreeMap<ObjectId, Vec<ObjectId>> = BTreeMap::new();
    for step in steps {
        let RefGraphStep::PublishObject {
            oid,
            strong_refs,
            weak_digests: _,
        } = step;
        // WeakDigest is comparison-only and never creates a retention edge.
        for target in strong_refs {
            if *target == *oid {
                return Err(RefGraphViolation::CycleDetected);
            }
            if !published.contains(target) {
                return Err(RefGraphViolation::DanglingBeforePublish);
            }
        }
        published.insert(*oid);
        edges.insert(*oid, strong_refs.clone());
    }
    // Verify DAG acyclicity over all published edges.
    let mut state: BTreeMap<ObjectId, u8> = BTreeMap::new();
    for &start in edges.keys() {
        if state.get(&start).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut stack = vec![(start, 0usize)];
        state.insert(start, 1);
        while let Some((node, idx)) = stack.last_mut() {
            let nbrs = edges.get(node).map(Vec::as_slice).unwrap_or(&[]);
            if *idx < nbrs.len() {
                let next = nbrs[*idx];
                *idx += 1;
                match state.get(&next).copied().unwrap_or(0) {
                    1 => return Err(RefGraphViolation::CycleDetected),
                    0 => {
                        state.insert(next, 1);
                        stack.push((next, 0));
                    }
                    _ => {}
                }
            } else {
                state.insert(*node, 2);
                stack.pop();
            }
        }
    }
    Ok(())
}

#[test]
fn fg_inv_07_core_checker() {
    let dir = scratch_dir("fg-inv-07-ref-graph");
    let ((), report) = run_async_under_lab(0x0707_0001, move |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx: CommitCx = contexts.commit();
        let mut coord = CommitCoordinator::open(&cx, &dir, capsule_keys())
            .await
            .expect("open coordinator");

        let tpl1 = template(
            MAIN,
            vec![DeltaRow::CreateVertex {
                vid: VId(1),
                birth_ordinal: 1,
                labels: vec![LABEL],
                props: vec![],
                valid_time: None,
            }],
        );
        let prepared = prepare_capsule(&K_OID, NAMESPACE, &tpl1).expect("prepare capsule");
        let receipt = commit_capsule(&mut coord, &cx, &prepared, vec![])
            .await
            .expect("commit capsule");

        // StrongRef targets the durable capsule published BEFORE the marker.
        let cap_ref: StrongRef<CapsuleObj> = StrongRef::new(prepared.object_id);
        let marker_ref: StrongRef<MarkerObj> = StrongRef::new(receipt.marker_oid);
        let cond_coord: ConditionalCoordinateRef<CapsuleObj> =
            ConditionalCoordinateRef::new(prepared.object_id, GRAPH, MAIN);
        let cond_marker = ConditionalMarkerRef {
            marker: receipt,
            axis: ConditionalMarkerAxis::Global,
        };
        assert_eq!(cap_ref.oid(), cond_coord.oid());
        assert_eq!(cond_marker.marker.marker_oid, marker_ref.oid());
        assert_ne!(cap_ref.oid(), marker_ref.oid());

        let steps = vec![
            RefGraphStep::PublishObject {
                oid: cap_ref.oid(),
                strong_refs: vec![],
                weak_digests: vec![WeakDigest::new([0xaa; 32])],
            },
            RefGraphStep::PublishObject {
                oid: marker_ref.oid(),
                strong_refs: vec![cap_ref.oid()],
                weak_digests: vec![],
            },
        ];
        check_ref_graph_history(&steps).expect("construction-order DAG is valid");

        let replayed = replay(&cx, &coord).await.expect("replay succeeds");
        assert!(
            replayed
                .database
                .graph(GRAPH, MAIN)
                .expect("main")
                .vertex(VId(1))
                .is_some()
        );
    });
    assert!(report.lab_test_passed(), "lab report failed: {report:?}");
}

#[test]
fn fg_inv_07_core_negative() {
    let oid_a = ObjectId([0xa1; 32]);
    let oid_b = ObjectId([0xb2; 32]);
    let oid_c = ObjectId([0xc3; 32]);
    let oid_missing = ObjectId([0xff; 32]);

    // Seeded defect 1: publishing a referrer before its StrongRef target exists.
    let dangling_history = vec![
        RefGraphStep::PublishObject {
            oid: oid_a,
            strong_refs: vec![],
            weak_digests: vec![],
        },
        RefGraphStep::PublishObject {
            oid: oid_b,
            strong_refs: vec![oid_a],
            weak_digests: vec![],
        },
        RefGraphStep::PublishObject {
            oid: oid_c,
            strong_refs: vec![oid_missing], // dangling target
            weak_digests: vec![],
        },
    ];
    let shrunk_dangling = shrink_failing_history(
        dangling_history.clone(),
        &RefGraphViolation::DanglingBeforePublish,
        |h| check_ref_graph_history(h).err(),
    );
    assert_eq!(shrunk_dangling.len(), 1);

    // Seeded defect 2: self-referential cycle in strong reference graph.
    let cycle_history = vec![
        RefGraphStep::PublishObject {
            oid: oid_a,
            strong_refs: vec![],
            weak_digests: vec![],
        },
        RefGraphStep::PublishObject {
            oid: oid_b,
            strong_refs: vec![oid_b], // seeded self-cycle
            weak_digests: vec![],
        },
    ];
    let shrunk_cycle = shrink_failing_history(
        cycle_history.clone(),
        &RefGraphViolation::CycleDetected,
        |h| check_ref_graph_history(h).err(),
    );
    assert_eq!(shrunk_cycle.len(), 1);
}

// ===========================================================================
// FG-INV-08 — Contiguous Transaction Markers & Marker/Snapshot Ordering
// ===========================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
enum MarkerSeqStep {
    Append { seq: u64, cmd: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ContiguityViolation {
    NonContiguousCommitSeq,
    NonMonotonicCommandSeq,
}

fn eval_marker_seq_history(steps: &[MarkerSeqStep]) -> Result<MarkerChain, ContiguityViolation> {
    let mut chain = MarkerChain::new();
    for step in steps {
        let MarkerSeqStep::Append { seq, cmd } = *step;
        let mut m = mk_marker(seq, cmd, seq as u8);
        if let Some(last) = chain.entries().last() {
            m.prev_global = Some(MarkerRef {
                marker_oid: last.marker_oid,
                commit_seq: CommitSeq(last.marker.commit_seq),
            });
        }
        match chain.append(m) {
            Ok(_) => {}
            Err(ChainError::NonContiguousCommitSeq { .. }) => {
                return Err(ContiguityViolation::NonContiguousCommitSeq);
            }
            Err(ChainError::NonMonotonicCommandSeq { .. }) => {
                return Err(ContiguityViolation::NonMonotonicCommandSeq);
            }
            Err(other) => {
                assert_eq!(format!("{other:?}"), "", "unexpected marker chain error");
            }
        }
    }
    chain.verify().expect("valid marker chain verifies");
    Ok(chain)
}

#[test]
fn fg_inv_08_core_checker() {
    let dir = scratch_dir("fg-inv-08-contiguity");
    let ((), report) = run_async_under_lab(0x0808_0001, move |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.commit();
        let mut coord = CommitCoordinator::open(&cx, &dir, capsule_keys())
            .await
            .expect("open coord");

        for i in 1..=5u64 {
            let tpl = template(
                MAIN,
                vec![DeltaRow::CreateVertex {
                    vid: VId(i as u128),
                    birth_ordinal: i,
                    labels: vec![LABEL],
                    props: vec![(PROP, int_val(i as i64))],
                    valid_time: None,
                }],
            );
            let prep = prepare_capsule(&K_OID, NAMESPACE, &tpl).expect("prepare capsule");
            let receipt = commit_capsule(&mut coord, &cx, &prep, vec![])
                .await
                .expect("commit");
            assert_eq!(receipt.commit_seq, CommitSeq(i));
        }
        drop(coord);

        // Reopen from disk and confirm gap-free contiguous marker chain 1..=5.
        let reopened = CommitCoordinator::open(&cx, &dir, capsule_keys())
            .await
            .expect("reopen coord");
        let entries = reopened.chain().entries();
        assert_eq!(entries.len(), 5);
        for (idx, entry) in entries.iter().enumerate() {
            assert_eq!(entry.marker.commit_seq, idx as u64 + 1);
            if idx > 0 {
                assert!(
                    entry.marker.logical_command_seq > entries[idx - 1].marker.logical_command_seq
                );
            }
        }
        reopened.chain().verify().expect("reopened chain verifies");
    });
    assert!(report.lab_test_passed(), "lab report failed: {report:?}");

    // Also verify head-linked contiguous chain directly.
    let mut chain = MarkerChain::new();
    let mut prev_head = None;
    for seq in 1..=4u64 {
        let mut m = mk_marker(seq, seq * 10, seq as u8);
        m.head_updates = vec![HeadUpdate {
            graph: GRAPH,
            branch: MAIN,
            expected_previous: prev_head,
        }];
        let appended = chain.append(m).expect("append");
        prev_head = Some(MarkerRef {
            marker_oid: appended.marker_oid,
            commit_seq: CommitSeq(seq),
        });
    }
    assert_eq!(chain.next_commit_seq(), Ok(CommitSeq(5)));
    chain.verify().expect("chain verifies");
}

#[test]
fn fg_inv_08_core_negative() {
    // Seeded defect 1: sequence gap (1, 2, 4) inside a padded stream produces
    // NonContiguousCommitSeq and shrinks to a 1-minimal single-step gap reproducer.
    let padded_gap = vec![
        MarkerSeqStep::Append { seq: 1, cmd: 10 },
        MarkerSeqStep::Append { seq: 2, cmd: 20 },
        MarkerSeqStep::Append { seq: 4, cmd: 40 },
        MarkerSeqStep::Append { seq: 5, cmd: 50 },
    ];
    let shrunk_gap = shrink_failing_history(
        padded_gap.clone(),
        &ContiguityViolation::NonContiguousCommitSeq,
        |h| eval_marker_seq_history(h).err(),
    );
    assert!(shrunk_gap.len() < padded_gap.len());
    assert_eq!(shrunk_gap.len(), 1);
    assert!(
        matches!(shrunk_gap[0], MarkerSeqStep::Append { seq, .. } if seq > 1),
        "1-minimal non-contiguous reproducer must skip expected seq 1: {shrunk_gap:?}"
    );
    // Also confirm exact gap detection after a valid prefix [1, 2] -> 4.
    let mut prefix = MarkerChain::new();
    prefix.append(mk_marker(1, 10, 1)).expect("seq 1");
    prefix.append(mk_marker(2, 20, 2)).expect("seq 2");
    assert_eq!(
        prefix
            .append(mk_marker(4, 40, 4))
            .expect_err("gap 2 -> 4 must fail"),
        ChainError::NonContiguousCommitSeq {
            expected: 3,
            found: 4,
        }
    );

    // Seeded defect 2: marker tampering breaks chain verification at the exact tampered sequence.
    let chain = eval_marker_seq_history(&[
        MarkerSeqStep::Append { seq: 1, cmd: 10 },
        MarkerSeqStep::Append { seq: 2, cmd: 20 },
        MarkerSeqStep::Append { seq: 3, cmd: 30 },
    ])
    .expect("valid base chain");
    let mut tampered_entries = chain.entries().to_vec();
    tampered_entries[1].marker.commit_hlc += 999;
    let err = MarkerChain::from_entries(&tampered_entries)
        .expect_err("tampered marker at seq 2 must fail verification");
    assert_eq!(err.commit_seq, 2);
    assert_eq!(err.cause, ChainVerifyCause::DerivedValueMismatch);
    // Original chain remains intact.
    chain.verify().expect("original chain unaffected");
}
