//! The crash-point matrix over the two-fsync commit protocol (plan §15).
//!
//! The protocol's whole claim is that a crash at ANY instant leaves the
//! database in a state recovery can name. This suite places a failure at each
//! named instant and asserts what survived — because "we fsync twice" is not a
//! durability argument, it is a description of two syscalls.
//!
//! ```text
//!   build capsule  ──▶  D1: capsule durable  ──▶  append marker  ──▶  D2: marker durable
//!        │                      │                       │                     │
//!   nothing written      orphan capsule,          orphan capsule,        COMMITTED
//!                        NOT committed            NOT committed
//! ```
//!
//! Two rules are under test throughout, and each has a way of being quietly
//! false:
//!
//!   * **The marker is the commit.** A capsule with no marker is bytes nobody
//!     referenced. The way this goes wrong is a recovery that treats capsule
//!     presence as evidence of a commit, so every crash test below checks the
//!     capsule is *present* AND *not committed* — a test that only checked
//!     "not committed" would pass against an implementation that never wrote
//!     the capsule at all.
//!   * **The torn-tail rule.** Missing bytes at the end of the log is a crash
//!     during D2; bytes that are present but wrong is damage. Discarding a
//!     torn tail is correct, discarding a *corrupt middle entry* would delete
//!     every commit after it while reporting success — so both directions are
//!     asserted, and the corruption cases deliberately sit in the middle of
//!     the log where a lenient reader would swallow them.
//!
//! Everything runs under asupersync's lab runtime with a real `CommitCx`: the
//! two barriers are exactly the instants a lab wants to control.

use asupersync::fs::UnixVfs;
use asupersync::lab::run_async_under_lab;
use fgdb_chronicle::capsule::{CapsuleKeys, CapsuleProfile};
use fgdb_chronicle::commit::{
    CAPSULE_DIR, COMMIT_LOG_NAME, CommitCoordinator, CommitError, CrashPoint, ENTRY_MAGIC,
    MAX_ENTRY_BODY,
};
use fgdb_chronicle::marker::{
    CHAIN_ORIGIN, ChainError, CommitMarker, EffectSource, GlobalPredecessorMismatch, HeadUpdate,
    IdentityCounterKind, IdentityCounters, MARKER_FLAG_IDENTITY_COUNTERS, MarkerChain,
};
use fgdb_crypto::Digest;
use fgdb_types::context::{CommitCx, PurposeContexts};
use fgdb_types::{BranchId, CommitSeq, GraphId, MarkerRef, ObjectId};
use std::path::{Path, PathBuf};

/// A per-test directory carrying the process id, so a neighbouring pane
/// running this same suite cannot observe or delete ours.
fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fgdb-commit-crash-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn digest(seed: u8) -> Digest {
    Digest([seed; 32])
}

/// The keys every coordinator in this file opens under. Fixed so a capsule's
/// identity is a function of its bytes alone across the whole suite.
fn keys() -> CapsuleKeys {
    CapsuleKeys::new(
        [0x5a; 32],
        fgdb_types::ids::DatabaseSecurityNamespaceId([0x77; 32]),
        [0x3c; 32],
        0x0274,
        CapsuleProfile::balanced(),
    )
}

/// The identity capsule `seq`'s bytes will have. Derived, not invented: the
/// coordinator computes the same value from the same bytes, so a test can no
/// longer assert against an identity the store would never produce.
fn capsule_oid(seq: u64) -> ObjectId {
    keys().identify(&capsule_bytes(seq))
}

fn capsule_bytes(seq: u64) -> Vec<u8> {
    format!("capsule for commit {seq}").into_bytes()
}

/// A marker for `commit_seq`, advancing one branch head against `previous`.
fn marker_for(seq: u64, capsule: ObjectId, chain: &MarkerChain) -> CommitMarker {
    CommitMarker {
        logical_command_seq: seq * 10,
        commit_seq: seq,
        effect_source: EffectSource::Local {
            capsule_ref: capsule,
            logical_delta_template_digest: digest(seq as u8 + 1),
        },
        prev_global: None,
        head_updates: vec![HeadUpdate {
            graph: GraphId(1),
            branch: BranchId(1),
            expected_previous: chain.head(GraphId(1), BranchId(1)),
        }],
        merge_record_oid: None,
        coordinate_schema_transition_digest: digest(3),
        topology_epoch: 1,
        policy_epoch: 2,
        revocation_index: 3,
        txn_token: [7u8; 16],
        commit_hlc: 1_000 + seq,
        final_effect_digest: digest(seq as u8 + 4),
        authorization_decision_digest: digest(5),
        resource_effect_digest: digest(6),
        payload_availability_certificate_oid: None,
        flags: 0,
        identity_counters: None,
    }
}

/// Commit `seq` cleanly, asserting it succeeded.
async fn commit_ok(coordinator: &mut CommitCoordinator, cx: &CommitCx, seq: u64) {
    let chain_snapshot = coordinator.chain().clone();
    coordinator
        .commit(cx, &capsule_bytes(seq), |allocated, oid| {
            assert_eq!(allocated, seq, "the coordinator allocates the sequence");
            assert_eq!(
                oid,
                capsule_oid(seq),
                "the derived identity is reproducible"
            );
            marker_for(allocated, oid, &chain_snapshot)
        })
        .await
        .expect("clean commit");
}

/// Sequence allocation has one live owner by mechanism, not by comment. The
/// second independent descriptor must contend even inside this process, and
/// dropping the owner must explicitly unlock before descriptor close. The
/// explicit step is what prevents a fork- or dup-inherited descriptor from
/// retaining a lease after the owning coordinator is gone; no pathname or
/// durable-state cleanup participates.
#[test]
fn only_one_live_coordinator_can_own_a_commit_stream() {
    under_lab(0x51_4c, |cx| async move {
        let cx = &cx;
        let dir = scratch_dir("single-live-owner");
        let owner = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("first owner opens");
        assert!(matches!(
            CommitCoordinator::open(cx, &dir, keys()).await,
            Err(CommitError::WriterAlreadyOpen)
        ));
        drop(owner);
        CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("dropping owner releases the lease");
    });
}

fn under_lab<T, Fut>(seed: u64, test: impl FnOnce(CommitCx) -> Fut + Send + 'static) -> T
where
    Fut: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let (output, report) = run_async_under_lab(seed, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        test(contexts.commit()).await
    });
    assert!(
        // lab_test_passed() covers ALL THREE channels — quiescence, the full
        // 24-oracle suite, and the mirrored invariant list (fresh-eyes I3).
        report.lab_test_passed(),
        "lab run failed (quiescence, oracle, or invariant channel): {report:?}"
    );
    output
}

fn log_bytes(dir: &Path) -> Vec<u8> {
    std::fs::read(dir.join(COMMIT_LOG_NAME)).unwrap_or_default()
}

async fn assert_prefix_summaries_match_history(cx: &CommitCx, dir: &Path, chain: &MarkerChain) {
    let frontier = chain.entries().last().map_or(CommitSeq::ORIGIN, |entry| {
        CommitSeq(entry.marker.commit_seq)
    });
    for requested in (0..=frontier.0 + 1).chain(std::iter::once(u64::MAX)) {
        let requested = CommitSeq(requested);
        let summary = CommitCoordinator::scan_committed_prefix(cx, &UnixVfs::new(), dir, requested)
            .await
            .expect("a summary validates the same complete prefix");
        assert_eq!(summary.frontier(), frontier);
        assert_eq!(summary.chain_value(), chain.chain_value());
        let expected = if requested == CommitSeq::ORIGIN {
            Some(fgdb_chronicle::marker::CHAIN_ORIGIN)
        } else {
            chain
                .entries()
                .iter()
                .find(|entry| entry.marker.commit_seq == requested.0)
                .map(|entry| entry.chain_hash)
        };
        assert_eq!(summary.checkpoint_commitment(requested), expected);
        let other = if requested == CommitSeq::ORIGIN {
            CommitSeq::FIRST
        } else {
            CommitSeq::ORIGIN
        };
        assert_eq!(
            summary.checkpoint_commitment(other),
            None,
            "a summary cannot stand in for unrequested history"
        );
    }
}

fn write_log(dir: &Path, bytes: &[u8]) {
    std::fs::write(dir.join(COMMIT_LOG_NAME), bytes).expect("rewrite log");
}

fn capsule_file_count(dir: &Path) -> usize {
    std::fs::read_dir(dir.join(CAPSULE_DIR))
        .expect("capsule dir")
        .count()
}

fn only_capsule_path(dir: &Path) -> PathBuf {
    let mut entries = std::fs::read_dir(dir.join(CAPSULE_DIR)).expect("capsule dir");
    let path = entries
        .next()
        .expect("one capsule")
        .expect("read capsule entry")
        .path();
    assert!(
        entries.next().is_none(),
        "the fixture must contain exactly one capsule"
    );
    path
}

// ---------------------------------------------------------------------------
// The canonical-bytes round trip. Recovery reads markers back from the log, so
// a marker that does not survive its own encoding is a commit that cannot be
// recovered — this is upstream of every law below.
// ---------------------------------------------------------------------------

/// A marker with EVERY optional field populated and several head updates: the
/// shape most likely to expose a field the encoder writes and the decoder
/// forgets, since a decoder that drops a trailing field still round-trips a
/// marker whose trailing fields are all defaults.
fn fully_populated_marker() -> CommitMarker {
    CommitMarker {
        logical_command_seq: 0x0123_4567_89ab_cdef,
        commit_seq: 42,
        effect_source: EffectSource::Local {
            capsule_ref: ObjectId([0x11; 32]),
            logical_delta_template_digest: Digest([0x22; 32]),
        },
        prev_global: Some(MarkerRef {
            marker_oid: ObjectId([0x33; 32]),
            commit_seq: CommitSeq(41),
        }),
        head_updates: vec![
            HeadUpdate {
                graph: GraphId(1),
                branch: BranchId(2),
                expected_previous: None,
            },
            HeadUpdate {
                graph: GraphId(1),
                branch: BranchId((1u128 << 96) | 3),
                expected_previous: Some(MarkerRef {
                    marker_oid: ObjectId([0x44; 32]),
                    commit_seq: CommitSeq(7),
                }),
            },
            HeadUpdate {
                graph: GraphId((1u128 << 100) | 2),
                branch: BranchId(1),
                expected_previous: None,
            },
        ],
        merge_record_oid: Some(ObjectId([0x55; 32])),
        coordinate_schema_transition_digest: Digest([0x66; 32]),
        topology_epoch: u64::MAX,
        policy_epoch: 0,
        revocation_index: 9_999,
        txn_token: [0x77; 16],
        commit_hlc: 0xfedc_ba98_7654_3210,
        final_effect_digest: Digest([0x88; 32]),
        authorization_decision_digest: Digest([0x99; 32]),
        resource_effect_digest: Digest([0xaa; 32]),
        payload_availability_certificate_oid: Some(ObjectId([0xbb; 32])),
        flags: u32::MAX,
        identity_counters: Some(IdentityCounters {
            vertex: 0x0102_0304_0506_0708,
            edge: u64::MAX,
        }),
    }
}

#[test]
fn a_marker_round_trips_through_its_canonical_bytes() {
    let marker = fully_populated_marker();
    let bytes = marker.canonical_bytes().expect("marker encodes");
    let decoded = fgdb_chronicle::marker::decode_canonical(&bytes).expect("decodes");
    assert_eq!(decoded, marker, "every field must survive the round trip");

    // And the decoded marker re-encodes identically — so the encoding is a
    // bijection on this input, not merely a function the decoder can undo.
    assert_eq!(decoded.canonical_bytes().expect("marker re-encodes"), bytes);
}

#[test]
fn a_truncated_marker_body_decodes_to_nothing_at_every_length() {
    let bytes = fully_populated_marker()
        .canonical_bytes()
        .expect("marker encodes");
    for length in 0..bytes.len() {
        assert!(
            fgdb_chronicle::marker::decode_canonical(&bytes[..length]).is_none(),
            "a {length}-byte prefix of a {}-byte marker must not decode",
            bytes.len()
        );
    }
}

#[test]
fn trailing_bytes_after_a_marker_are_refused() {
    let mut bytes = fully_populated_marker()
        .canonical_bytes()
        .expect("marker encodes");
    bytes.push(0x00);
    assert!(
        fgdb_chronicle::marker::decode_canonical(&bytes).is_none(),
        "a durable format must refuse bytes it does not understand rather than \
         silently ignore them"
    );
}

/// The identity counters are an additive-minor field (fgdb-hxgm1 channel 2).
/// A marker without them encodes exactly the pre-field layout, which ends at
/// `flags`. A marker with them differs only in bit 0 of `flags` plus the two
/// big-endian counters appended after it. So every marker written before the
/// field existed still decodes, with no counters.
#[test]
fn identity_counters_append_after_flags_and_a_marker_without_them_keeps_its_layout() {
    let counters = IdentityCounters {
        vertex: 0x0a0b_0c0d_0e0f_1011,
        edge: 7,
    };
    let mut without = fully_populated_marker();
    without.flags = 0xffff_fffe;
    without.identity_counters = None;
    let mut with = without.clone();
    with.flags = u32::MAX;
    with.identity_counters = Some(counters);

    let old = without
        .canonical_bytes()
        .expect("marker without counters encodes");
    let new = with
        .canonical_bytes()
        .expect("marker with counters encodes");
    let mut expected = old[..old.len() - 4].to_vec();
    expected.extend_from_slice(&u32::MAX.to_be_bytes());
    expected.extend_from_slice(&counters.vertex.to_be_bytes());
    expected.extend_from_slice(&counters.edge.to_be_bytes());
    assert_eq!(new, expected);
    assert_eq!(&old[old.len() - 4..], &0xffff_fffe_u32.to_be_bytes());

    let decoded = fgdb_chronicle::marker::decode_canonical(&old).expect("pre-field layout decodes");
    assert_eq!(decoded.identity_counters, None);
    assert_eq!(decoded, without);
    assert_eq!(
        fgdb_chronicle::marker::decode_canonical(&new).expect("decodes"),
        with
    );
}

/// Bit 0 of `flags` and the counters travel together. Either without the
/// other would encode a transcript that decodes to a different marker, so the
/// encoder refuses both, and so does every path that hashes a marker.
#[test]
fn identity_counters_and_their_flag_bit_must_agree() {
    let mut bit_without_counters = fully_populated_marker();
    bit_without_counters.identity_counters = None;
    assert_eq!(
        bit_without_counters.canonical_bytes(),
        Err(ChainError::IdentityCountersFlagMismatch)
    );
    let mut counters_without_bit = fully_populated_marker();
    counters_without_bit.flags &= !MARKER_FLAG_IDENTITY_COUNTERS;
    assert_eq!(
        counters_without_bit.canonical_bytes(),
        Err(ChainError::IdentityCountersFlagMismatch)
    );
    let chain = MarkerChain::new();
    counters_without_bit.commit_seq = 1;
    counters_without_bit.head_updates.clear();
    // A predecessor from the populated fixture is invalid at genesis, before
    // validation reaches the marker transcript.
    let predecessor = counters_without_bit
        .prev_global
        .expect("fixture predecessor");
    assert_eq!(
        chain
            .validate(&counters_without_bit)
            .map(|chained| chained.marker_oid),
        Err(ChainError::GlobalPredecessorMismatch(Box::new(
            GlobalPredecessorMismatch {
                expected: None,
                found: predecessor,
            }
        )))
    );
    let mut origin = counters_without_bit;
    origin.prev_global = None;
    assert_eq!(
        chain.validate(&origin).map(|chained| chained.marker_oid),
        Err(ChainError::IdentityCountersFlagMismatch)
    );
    origin.flags |= MARKER_FLAG_IDENTITY_COUNTERS;
    chain.validate(&origin).expect("matching counters and bit");
    origin.identity_counters = None;
    assert_eq!(
        chain.validate(&origin).map(|chained| chained.marker_oid),
        Err(ChainError::IdentityCountersFlagMismatch)
    );
}

// ---------------------------------------------------------------------------
// The clean path.
// ---------------------------------------------------------------------------

/// THE MILESTONE: commits outlive the process that made them. The coordinator
/// is dropped and rebound from the path alone, which is what a restart looks
/// like from the file's point of view.
#[test]
fn committed_markers_survive_a_restart() {
    let dir = scratch_dir("restart");
    under_lab(1, move |cx| async move {
        let cx = &cx;
        let mut coordinator = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("open");
        for seq in 1..=5 {
            commit_ok(&mut coordinator, cx, seq).await;
        }
        let head_before = coordinator
            .chain()
            .head(GraphId(1), BranchId(1))
            .expect("branch head");
        drop(coordinator);

        let reopened = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("reopen");
        assert_eq!(reopened.chain().len(), 5);
        assert_eq!(reopened.next_commit_seq(), Ok(CommitSeq(6)));
        assert_eq!(reopened.discarded_tail_bytes(), 0);
        assert_eq!(reopened.chain().verify(), Ok(()));
        assert_eq!(
            reopened.chain().head(GraphId(1), BranchId(1)),
            Some(head_before),
            "branch heads are rebuilt from the log, not stored separately"
        );
        for (index, entry) in reopened.chain().entries().iter().enumerate() {
            assert_eq!(entry.marker.commit_seq, index as u64 + 1);
            assert!(
                reopened
                    .capsule_exists(cx, capsule_oid(entry.marker.commit_seq))
                    .await,
                "a committed marker names a capsule that must be durable"
            );
        }
    });
}

#[test]
fn a_committed_capsule_is_never_an_orphan() {
    let dir = scratch_dir("no-orphans");
    under_lab(2, move |cx| async move {
        let cx = &cx;
        let mut coordinator = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("open");
        for seq in 1..=3 {
            commit_ok(&mut coordinator, cx, seq).await;
        }
        assert_eq!(
            coordinator.orphan_capsules(cx).await.expect("scan"),
            Vec::new(),
            "every capsule here is named by a committed marker"
        );
        assert_eq!(capsule_file_count(&dir), 3);
    });
}

#[test]
fn orphan_discovery_requires_a_canonical_regular_capsule_name() {
    let dir = scratch_dir("orphan-canonical-names");
    under_lab(0x0f10, move |cx| async move {
        let mut coordinator = CommitCoordinator::open(&cx, &dir, keys()).await.unwrap();
        commit_ok(&mut coordinator, &cx, 1).await;
        let chain = coordinator.chain().clone();
        let residue = coordinator
            .commit_with_crash(
                &cx,
                &capsule_bytes(2),
                |seq, oid| marker_for(seq, oid, &chain),
                Some(CrashPoint::AfterD1),
            )
            .await;
        assert!(residue.is_err());
        assert!(!coordinator.is_poisoned());
        let capsules = dir.join(CAPSULE_DIR);
        for stem in ["AB".repeat(32), format!("+0{}", "ab".repeat(31))] {
            std::fs::write(capsules.join(format!("{stem}.capsule")), b"other").unwrap();
        }
        let empty = capsules.join(format!("{}.capsule", "01".repeat(32)));
        std::fs::write(empty, []).unwrap();
        let subdir = capsules.join(format!("{}.capsule", "02".repeat(32)));
        std::fs::create_dir(subdir).unwrap();
        assert_eq!(
            coordinator.orphan_capsules(&cx).await.unwrap(),
            vec![capsule_oid(2)]
        );
    });
}

/// A failed acknowledgement is not proof that its capsule is unreferenced.
/// Both possible resolutions stay protected until an independent reopen has
/// admitted the actual log; known older orphans cannot justify a partial list.
#[test]
fn orphan_discovery_refuses_uncertain_markers_until_recovery_resolves_them() {
    let cases = [
        (CrashPoint::AfterMarkerBeforeD2, false),
        (CrashPoint::AfterMarkerBeforeD2, true),
        (CrashPoint::AfterMarkerFileSyncBeforeDirectorySync, false),
    ];
    for (index, (point, torn)) in cases.into_iter().enumerate() {
        let dir = scratch_dir(&format!("orphan-uncertain-{index}-{torn}"));
        under_lab(0x0f00 + index as u64, move |cx| async move {
            let cx = &cx;
            let mut coordinator = CommitCoordinator::open(cx, &dir, keys())
                .await
                .expect("open");
            commit_ok(&mut coordinator, cx, 1).await;

            // An unrelated D1 residue really is an orphan. Pre-marker
            // failure keeps this owner usable and its absence proof valid.
            let chain_snapshot = coordinator.chain().clone();
            let before_marker = coordinator
                .commit_with_crash(
                    cx,
                    &capsule_bytes(3),
                    |seq, oid| marker_for(seq, oid, &chain_snapshot),
                    Some(CrashPoint::AfterD1),
                )
                .await;
            assert!(before_marker.is_err());
            assert!(!coordinator.is_poisoned());
            assert_eq!(
                coordinator
                    .orphan_capsules(cx)
                    .await
                    .expect("pre-marker scan"),
                vec![capsule_oid(3)]
            );

            let interrupted = coordinator
                .commit_with_crash(
                    cx,
                    &capsule_bytes(2),
                    |seq, oid| marker_for(seq, oid, &chain_snapshot),
                    Some(point),
                )
                .await;
            assert!(interrupted.is_err(), "{point:?}");
            assert!(coordinator.is_poisoned());
            assert_eq!(coordinator.chain().len(), 1);
            assert_eq!(capsule_file_count(&dir), 3);
            let uncertain_log = log_bytes(&dir);
            assert!(matches!(
                coordinator.orphan_capsules(cx).await,
                Err(CommitError::Poisoned)
            ));
            assert_eq!(log_bytes(&dir), uncertain_log);
            assert_eq!(capsule_file_count(&dir), 3);
            assert!(coordinator.is_poisoned());
            drop(coordinator);

            if torn {
                CommitCoordinator::<UnixVfs>::tear_log_tail_for_test(&dir, 17)
                    .expect("model the lost marker suffix");
            }
            let mut recovered = CommitCoordinator::open(cx, &dir, keys())
                .await
                .expect("independent recovery");
            assert!(!recovered.is_poisoned());
            assert_eq!(recovered.chain().len(), if torn { 1 } else { 2 });
            assert_eq!(recovered.chain().verify(), Ok(()));
            let mut expected = vec![capsule_oid(3)];
            if torn {
                assert!(recovered.discarded_tail_bytes() > 0);
                expected.push(capsule_oid(2));
            } else {
                assert_eq!(recovered.discarded_tail_bytes(), 0);
                assert_eq!(
                    recovered
                        .read_capsule(cx, capsule_oid(2), &mut Vec::new())
                        .await
                        .expect("retained committed payload"),
                    capsule_bytes(2)
                );
            }
            expected.sort_by_key(|oid| oid.0);
            assert_eq!(
                recovered.orphan_capsules(cx).await.expect("resolved scan"),
                expected
            );
            if torn {
                commit_ok(&mut recovered, cx, 2).await;
            }
            assert_eq!(recovered.chain().len(), 2);
            assert_eq!(
                recovered.orphan_capsules(cx).await.expect("final scan"),
                vec![capsule_oid(3)],
                "only the genuinely unreferenced D1 residue remains"
            );
        });
    }
}

/// A content-addressed path is immutable even when its current bytes are
/// corrupt. Rewriting it in place is especially dangerous: an earlier durable
/// marker may already name that object, so a short rewrite or crash can destroy
/// a commit that completed before this coordinator existed.
#[test]
fn a_conflicting_existing_capsule_path_is_never_overwritten() {
    let dir = scratch_dir("capsule-path-conflict");
    under_lab(35, move |cx| async move {
        let cx = &cx;
        let plaintext = capsule_bytes(1);

        // Reach D1 once so the fixture obtains the exact path the coordinator
        // derives, but leave no marker. Then model pre-existing wrong bytes at
        // that path. The next commit must preserve them as evidence rather than
        // silently replacing them.
        let mut coordinator = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("open");
        let chain_snapshot = coordinator.chain().clone();
        let interrupted = coordinator
            .commit_with_crash(
                cx,
                &plaintext,
                |seq, oid| marker_for(seq, oid, &chain_snapshot),
                Some(CrashPoint::AfterD1),
            )
            .await;
        assert!(interrupted.is_err(), "the fixture stops before the marker");
        drop(coordinator);

        let path = only_capsule_path(&dir);
        let mut sentinel = std::fs::read(&path).expect("read valid container");
        assert!(!sentinel.is_empty(), "the encoded container is non-empty");
        let changed_at = sentinel.len() / 2;
        sentinel[changed_at] ^= 0x80;
        std::fs::write(&path, &sentinel).expect("seed same-length conflicting capsule bytes");

        let mut reopened = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("reopen");
        let chain_snapshot = reopened.chain().clone();
        let result = reopened
            .commit(cx, &plaintext, |seq, oid| {
                marker_for(seq, oid, &chain_snapshot)
            })
            .await;
        assert!(
            matches!(
                result,
                Err(CommitError::CapsulePathConflict { capsule_oid: found })
                    if found == capsule_oid(1)
            ),
            "a collision must be typed and name the derived identity; got {result:?}"
        );
        assert_eq!(
            std::fs::read(&path).expect("read preserved capsule"),
            sentinel,
            "the existing path is immutable even when its bytes are wrong"
        );
        assert!(!reopened.is_poisoned());
        assert_eq!(reopened.next_commit_seq(), Ok(CommitSeq(1)));
        assert_eq!(reopened.chain().len(), 0);
        assert!(log_bytes(&dir).is_empty(), "no marker may be written");
    });
}

/// An empty pathname is repairable only when publication failed before D1 and
/// no committed marker names it. If a referenced capsule is later truncated,
/// the same shape is corruption evidence, not a retry residue. The coordinator
/// must refuse to rewrite it even though the bytes and length are identical to
/// the one pre-D1 failure that exact retry is allowed to repair.
#[test]
fn an_empty_referenced_capsule_is_never_repaired_in_place() {
    let dir = scratch_dir("referenced-empty-capsule-conflict");
    under_lab(36, move |cx| async move {
        let cx = &cx;
        let plaintext = capsule_bytes(1);
        let mut coordinator = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("open");
        commit_ok(&mut coordinator, cx, 1).await;
        drop(coordinator);

        let path = only_capsule_path(&dir);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open committed capsule for fault injection")
            .set_len(0)
            .expect("model post-commit capsule truncation");
        let committed_log = log_bytes(&dir);

        let mut reopened = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("reopen from the intact marker log");
        let chain_snapshot = reopened.chain().clone();
        let result = reopened
            .commit(cx, &plaintext, |seq, oid| {
                marker_for(seq, oid, &chain_snapshot)
            })
            .await;
        assert!(
            matches!(
                result,
                Err(CommitError::CapsulePathConflict { capsule_oid: found })
                    if found == capsule_oid(1)
            ),
            "a referenced empty capsule must remain conflict evidence; got {result:?}"
        );
        assert_eq!(
            std::fs::metadata(&path).expect("inspect capsule").len(),
            0,
            "the coordinator must not repair a capsule named by durable history"
        );
        assert_eq!(
            log_bytes(&dir),
            committed_log,
            "no new marker may be appended"
        );
        assert_eq!(reopened.chain().len(), 1);
        assert_eq!(reopened.next_commit_seq(), Ok(CommitSeq(2)));
        assert!(!reopened.is_poisoned());
    });
}

/// Deterministic sealing makes legitimate deduplication ordinary: two commits
/// may name the same capsule bytes. No-replace publication must therefore
/// distinguish an identical existing object from a conflicting one rather than
/// turning every `AlreadyExists` into an error. Verification needs only read
/// authority over immutable capsule bytes; requiring write access would make a
/// legitimate dedup commit fail on scrub-hardened or read-only object media.
#[test]
fn identical_payloads_reuse_a_read_only_capsule_and_both_markers_survive_restart() {
    let dir = scratch_dir("capsule-dedup");
    under_lab(36, move |cx| async move {
        let cx = &cx;
        let plaintext = capsule_bytes(1);
        let expected_oid = capsule_oid(1);
        let mut coordinator = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("open");

        for expected_seq in 1..=2 {
            let chain_snapshot = coordinator.chain().clone();
            let marker_ref = coordinator
                .commit(cx, &plaintext, |seq, oid| {
                    assert_eq!(seq, expected_seq);
                    assert_eq!(oid, expected_oid);
                    marker_for(seq, oid, &chain_snapshot)
                })
                .await
                .expect("deduplicated commit");
            assert_eq!(marker_ref.commit_seq, CommitSeq(expected_seq));
            if expected_seq == 1 {
                let path = only_capsule_path(&dir);
                let mut permissions = std::fs::metadata(&path)
                    .expect("capsule metadata")
                    .permissions();
                permissions.set_readonly(true);
                std::fs::set_permissions(&path, permissions)
                    .expect("make immutable capsule read-only");
            }
        }

        assert_eq!(
            capsule_file_count(&dir),
            1,
            "identical deterministic containers share one immutable object"
        );
        assert!(
            std::fs::metadata(only_capsule_path(&dir))
                .expect("capsule metadata")
                .permissions()
                .readonly(),
            "deduplication must neither replace nor make the immutable capsule writable"
        );
        assert_eq!(
            coordinator
                .read_capsule(cx, expected_oid, &mut Vec::new())
                .await
                .expect("read shared capsule"),
            plaintext
        );
        drop(coordinator);

        let reopened = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("reopen");
        assert_eq!(reopened.chain().len(), 2);
        assert_eq!(reopened.chain().verify(), Ok(()));
        assert_eq!(capsule_file_count(&dir), 1);
        assert_eq!(
            reopened
                .read_capsule(cx, expected_oid, &mut Vec::new())
                .await
                .expect("recover shared capsule"),
            plaintext
        );
    });
}

// ---------------------------------------------------------------------------
// The crash matrix.
// ---------------------------------------------------------------------------

/// Crash at each instant, then reopen and assert what recovery sees.
///
/// The committed prefix must be exactly the commits that reached D2, and the
/// interrupted commit must leave the sequence available — a crash consumes no
/// sequence number, or history would have a hole at the crash point.
#[test]
fn a_crash_at_any_instant_recovers_the_committed_prefix() {
    let points = [
        CrashPoint::BeforeCapsule,
        CrashPoint::AfterCapsuleBeforeD1,
        CrashPoint::AfterCapsuleFileSyncBeforeDirectorySync,
        CrashPoint::AfterD1,
    ];
    for (index, point) in points.into_iter().enumerate() {
        let dir = scratch_dir(&format!("matrix-{index}"));
        under_lab(10 + index as u64, move |cx| async move {
            let cx = &cx;
            let mut coordinator = CommitCoordinator::open(cx, &dir, keys())
                .await
                .expect("open");
            commit_ok(&mut coordinator, cx, 1).await;
            commit_ok(&mut coordinator, cx, 2).await;

            let chain_snapshot = coordinator.chain().clone();
            let crashed = coordinator
                .commit_with_crash(
                    cx,
                    &capsule_bytes(3),
                    |seq, oid| marker_for(seq, oid, &chain_snapshot),
                    Some(point),
                )
                .await;
            assert!(crashed.is_err(), "{point:?} must not report success");

            // The process is gone; only the files speak now.
            drop(coordinator);
            let reopened = CommitCoordinator::open(cx, &dir, keys())
                .await
                .expect("reopen after crash");

            assert_eq!(
                reopened.chain().len(),
                2,
                "{point:?}: only the commits that reached D2 are committed"
            );
            assert_eq!(reopened.chain().verify(), Ok(()));
            assert_eq!(
                reopened.next_commit_seq(),
                Ok(CommitSeq(3)),
                "{point:?}: the interrupted commit consumed no sequence"
            );
            assert_eq!(
                reopened.discarded_tail_bytes(),
                0,
                "{point:?}: no marker was written, so there is no tail to discard"
            );

            // THE RULE, stated as an assertion: the capsule may be on disk and
            // is STILL not a commit. Checking presence as well as
            // non-commitment is what makes this a test of the rule rather than
            // a test that nothing happened.
            let capsule_written = point != CrashPoint::BeforeCapsule;
            assert_eq!(
                reopened.capsule_exists(cx, capsule_oid(3)).await,
                capsule_written,
                "{point:?}: capsule presence"
            );
            let orphans = reopened.orphan_capsules(cx).await.expect("scan");
            if capsule_written {
                assert_eq!(
                    orphans,
                    vec![capsule_oid(3)],
                    "{point:?}: the capsule is an orphan — bytes nobody referenced"
                );
            } else {
                assert!(orphans.is_empty(), "{point:?}: nothing was written");
            }
        });
    }
}

/// An inode sync cannot make either of the two namespace links on the first
/// capsule path durable. Model the loss arm without deleting the live fixture:
/// a second directory is the crash image and contains only the entries that
/// had crossed their parent-directory barriers at the named instant.
#[test]
fn capsule_namespace_loss_before_d1_recovers_as_no_commit() {
    let points = [
        CrashPoint::AfterCapsuleFileSyncBeforeDirectorySync,
        CrashPoint::AfterCapsuleDirectorySyncBeforeParentDirectorySync,
    ];
    for (index, point) in points.into_iter().enumerate() {
        let working_dir = scratch_dir(&format!("capsule-dirent-working-{index}"));
        let crash_image = scratch_dir(&format!("capsule-dirent-image-{index}"));
        under_lab(16 + index as u64, move |cx| async move {
            let cx = &cx;
            let mut coordinator = CommitCoordinator::open(cx, &working_dir, keys())
                .await
                .expect("open working database");
            let chain_snapshot = coordinator.chain().clone();
            let crashed = coordinator
                .commit_with_crash(
                    cx,
                    &capsule_bytes(1),
                    |seq, oid| marker_for(seq, oid, &chain_snapshot),
                    Some(point),
                )
                .await;
            assert!(crashed.is_err(), "{point:?} must interrupt D1");
            assert!(
                coordinator.capsule_exists(cx, capsule_oid(1)).await,
                "the inode exists in the working view before the simulated namespace loss"
            );
            drop(coordinator);

            // No capsule namespace entry had crossed every directory barrier,
            // so the crash image intentionally contains neither the capsule
            // file nor a marker log. Recovery must call that an empty stream.
            let recovered = CommitCoordinator::open(cx, &crash_image, keys())
                .await
                .expect("open crash image");
            assert!(recovered.chain().is_empty());
            assert!(!recovered.capsule_exists(cx, capsule_oid(1)).await);
            assert!(
                recovered
                    .orphan_capsules(cx)
                    .await
                    .expect("scan")
                    .is_empty()
            );
        });
    }
}

/// The first marker's inode may be durable while the `commits.log` name is
/// not. The D1 capsule remains an orphan in the loss arm; if the dirent
/// survives, ordinary recovery may accept the complete marker. Both outcomes
/// are safe, and neither is acknowledged before the directory barrier.
#[test]
fn first_marker_dirent_loss_never_creates_a_dangling_commit() {
    let working_dir = scratch_dir("marker-dirent-working");
    let crash_image = scratch_dir("marker-dirent-image");
    under_lab(19, move |cx| async move {
        let cx = &cx;
        let mut coordinator = CommitCoordinator::open(cx, &working_dir, keys())
            .await
            .expect("open working database");
        let chain_snapshot = coordinator.chain().clone();
        let crashed = coordinator
            .commit_with_crash(
                cx,
                &capsule_bytes(1),
                |seq, oid| marker_for(seq, oid, &chain_snapshot),
                Some(CrashPoint::AfterMarkerFileSyncBeforeDirectorySync),
            )
            .await;
        assert!(crashed.is_err());
        assert!(coordinator.is_poisoned());
        assert!(working_dir.join(COMMIT_LOG_NAME).is_file());
        drop(coordinator);

        // D1 completed before the marker write, so preserve exactly that
        // durable capsule in the loss-arm image while omitting commits.log.
        let crash_capsules = crash_image.join(CAPSULE_DIR);
        std::fs::create_dir_all(&crash_capsules).expect("crash-image capsule directory");
        let source_capsule = only_capsule_path(&working_dir);
        let destination_capsule = crash_capsules.join(
            source_capsule
                .file_name()
                .expect("content-addressed capsule filename"),
        );
        std::fs::copy(&source_capsule, &destination_capsule).expect("copy durable D1 capsule");

        let lost_log = CommitCoordinator::open(cx, &crash_image, keys())
            .await
            .expect("recover loss arm");
        assert!(lost_log.chain().is_empty());
        assert_eq!(lost_log.next_commit_seq(), Ok(CommitSeq(1)));
        assert_eq!(
            lost_log.orphan_capsules(cx).await.expect("scan loss arm"),
            vec![capsule_oid(1)]
        );

        let survived_log = CommitCoordinator::open(cx, &working_dir, keys())
            .await
            .expect("recover survival arm");
        assert_eq!(survived_log.chain().len(), 1);
        assert!(
            survived_log
                .orphan_capsules(cx)
                .await
                .expect("scan")
                .is_empty()
        );
    });
}

/// A crash between the marker write and D2 has TWO legal outcomes, because
/// un-fsynced bytes may or may not survive. Both must be safe, so both are
/// tested: this arm is the one where the tail was torn away.
#[test]
fn a_torn_tail_from_an_interrupted_d2_is_discarded() {
    let dir = scratch_dir("torn-tail");
    under_lab(20, move |cx| async move {
        let cx = &cx;
        let mut coordinator = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("open");
        commit_ok(&mut coordinator, cx, 1).await;
        commit_ok(&mut coordinator, cx, 2).await;
        let committed_len = log_bytes(&dir).len();

        let chain_snapshot = coordinator.chain().clone();
        let crashed = coordinator
            .commit_with_crash(
                cx,
                &capsule_bytes(3),
                |seq, oid| marker_for(seq, oid, &chain_snapshot),
                Some(CrashPoint::AfterMarkerBeforeD2),
            )
            .await;
        assert!(crashed.is_err());

        // The coordinator can no longer speak for the log: the entry may or
        // may not be durable, and only the file knows.
        assert!(
            coordinator.is_poisoned(),
            "an interrupted commit must not leave a coordinator that keeps \
             allocating sequences it may already have written"
        );
        let refused = coordinator
            .commit_with_crash(
                cx,
                &capsule_bytes(4),
                |seq, oid| marker_for(seq, oid, &chain_snapshot),
                None,
            )
            .await;
        assert!(
            matches!(refused, Err(CommitError::Poisoned)),
            "a poisoned coordinator must refuse, got {refused:?}"
        );
        drop(coordinator);

        // The crash tore the un-fsynced tail away, which is what a crash
        // before a barrier is entitled to do.
        let written = log_bytes(&dir).len();
        assert!(written > committed_len, "the marker bytes were written");
        CommitCoordinator::<UnixVfs>::tear_log_tail_for_test(
            &dir,
            (written - committed_len) as u64 - 4,
        )
        .expect("tear");

        let reopened = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("a torn tail is not an error");
        assert_eq!(
            reopened.chain().len(),
            2,
            "the interrupted commit is not a commit"
        );
        assert_eq!(
            reopened.next_commit_seq(),
            Ok(CommitSeq(3)),
            "its sequence is still free"
        );
        assert_eq!(reopened.chain().verify(), Ok(()));
        assert_eq!(
            reopened.discarded_tail_bytes(),
            4,
            "recovery reports what it dropped rather than swallowing it"
        );
        assert_eq!(
            reopened.orphan_capsules(cx).await.expect("scan"),
            vec![capsule_oid(3)],
            "the capsule survives as an orphan"
        );
    });
}

/// Recovery must remove the physical torn suffix, not merely ignore it in
/// memory. Otherwise O_APPEND places the next successful marker after those
/// stale bytes, and the following restart stops at the same torn prefix before
/// it ever reaches the newly acknowledged commit.
#[test]
fn a_commit_after_torn_tail_recovery_survives_restart() {
    let dir = scratch_dir("torn-tail-then-append");
    under_lab(25, move |cx| async move {
        let cx = &cx;
        let mut coordinator = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("open");
        commit_ok(&mut coordinator, cx, 1).await;
        commit_ok(&mut coordinator, cx, 2).await;
        let committed_len = log_bytes(&dir).len();

        let chain_snapshot = coordinator.chain().clone();
        let crashed = coordinator
            .commit_with_crash(
                cx,
                &capsule_bytes(3),
                |seq, oid| marker_for(seq, oid, &chain_snapshot),
                Some(CrashPoint::AfterMarkerBeforeD2),
            )
            .await;
        assert!(crashed.is_err());
        drop(coordinator);

        let written = log_bytes(&dir).len();
        assert!(
            written > committed_len,
            "the interrupted marker was written"
        );
        CommitCoordinator::<UnixVfs>::tear_log_tail_for_test(
            &dir,
            (written - committed_len) as u64 - 4,
        )
        .expect("tear");

        let mut recovered = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("recover torn tail");
        assert_eq!(recovered.discarded_tail_bytes(), 4);
        commit_ok(&mut recovered, cx, 3).await;
        drop(recovered);

        let reopened = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("reopen after replacement commit");
        let sequences: Vec<u64> = reopened
            .chain()
            .entries()
            .iter()
            .map(|entry| entry.marker.commit_seq)
            .collect();
        assert_eq!(
            sequences,
            vec![1, 2, 3],
            "the replacement commit must remain reachable after another restart"
        );
        assert_eq!(reopened.discarded_tail_bytes(), 0);
        assert_eq!(reopened.chain().verify(), Ok(()));
    });
}

/// The other arm: the un-fsynced entry happened to survive intact. It is a
/// complete, chain-consistent entry, so recovery accepts it — the window where
/// a commit may or may not have happened is real, and both resolutions are
/// consistent.
#[test]
fn an_intact_unsynced_entry_recovers_as_committed() {
    let dir = scratch_dir("intact-tail");
    under_lab(21, move |cx| async move {
        let cx = &cx;
        let mut coordinator = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("open");
        commit_ok(&mut coordinator, cx, 1).await;

        let chain_snapshot = coordinator.chain().clone();
        let _ = coordinator
            .commit_with_crash(
                cx,
                &capsule_bytes(2),
                |seq, oid| marker_for(seq, oid, &chain_snapshot),
                Some(CrashPoint::AfterMarkerBeforeD2),
            )
            .await;
        drop(coordinator);

        let reopened = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("reopen");
        assert_eq!(reopened.chain().len(), 2);
        assert_eq!(reopened.chain().verify(), Ok(()));
        assert_eq!(reopened.discarded_tail_bytes(), 0);
        assert!(
            reopened.orphan_capsules(cx).await.expect("scan").is_empty(),
            "the capsule is named by a recovered marker, so it is not an orphan"
        );
    });
}

/// Recovery must be able to make progress after a crash, not merely describe
/// one. The next commit lands at the sequence the crashed one abandoned.
#[test]
fn the_next_commit_after_a_crash_is_gap_free() {
    let dir = scratch_dir("gap-free");
    under_lab(22, move |cx| async move {
        let cx = &cx;
        let mut coordinator = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("open");
        commit_ok(&mut coordinator, cx, 1).await;

        let chain_snapshot = coordinator.chain().clone();
        let _ = coordinator
            .commit_with_crash(
                cx,
                &capsule_bytes(2),
                |seq, oid| marker_for(seq, oid, &chain_snapshot),
                Some(CrashPoint::AfterD1),
            )
            .await;
        drop(coordinator);

        let mut reopened = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("reopen");
        assert_eq!(reopened.next_commit_seq(), Ok(CommitSeq(2)));
        commit_ok(&mut reopened, cx, 2).await;
        commit_ok(&mut reopened, cx, 3).await;

        assert_eq!(reopened.chain().verify(), Ok(()));
        let sequences: Vec<u64> = reopened
            .chain()
            .entries()
            .iter()
            .map(|entry| entry.marker.commit_seq)
            .collect();
        assert_eq!(sequences, vec![1, 2, 3], "history has no hole at the crash");
    });
}

// ---------------------------------------------------------------------------
// Writer/reader symmetry. Anything the writer acknowledges must be inside the
// exact profile recovery accepts, and all cross-object references must agree
// before the first durable byte is written.
// ---------------------------------------------------------------------------

#[test]
fn a_marker_that_names_another_capsule_is_rejected_before_any_write() {
    let dir = scratch_dir("capsule-ref-mismatch");
    under_lab(26, move |cx| async move {
        let cx = &cx;
        let mut coordinator = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("open");
        let chain_snapshot = coordinator.chain().clone();
        let marker_capsule_ref = capsule_oid(99);
        let result = coordinator
            .commit(cx, &capsule_bytes(1), |seq, oid| {
                let mut marker = marker_for(seq, oid, &chain_snapshot);
                marker.effect_source = EffectSource::Local {
                    capsule_ref: marker_capsule_ref,
                    logical_delta_template_digest: digest(2),
                };
                marker
            })
            .await;
        assert!(
            matches!(
                result,
                Err(CommitError::CapsuleRefMismatch {
                    capsule_oid: found_capsule_oid,
                    marker_capsule_ref: found_marker_ref,
                }) if found_capsule_oid == capsule_oid(1)
                    && found_marker_ref == marker_capsule_ref
            ),
            "the mismatch must be typed and preserve both identities; got {result:?}"
        );
        assert!(!coordinator.is_poisoned());
        assert_eq!(coordinator.next_commit_seq(), Ok(CommitSeq(1)));
        assert_eq!(capsule_file_count(&dir), 0, "no capsule may be written");
        assert!(log_bytes(&dir).is_empty(), "no marker may be written");

        commit_ok(&mut coordinator, cx, 1).await;
        assert_eq!(
            coordinator.chain().len(),
            1,
            "a pre-write refusal must leave the coordinator usable"
        );
    });
}

#[test]
fn a_marker_above_the_recovery_bound_is_rejected_before_any_write() {
    let dir = scratch_dir("marker-too-large");
    under_lab(27, move |cx| async move {
        let cx = &cx;
        let mut coordinator = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("open");
        let chain_snapshot = coordinator.chain().clone();
        let result = coordinator
            .commit(cx, &capsule_bytes(1), |seq, oid| {
                let mut marker = marker_for(seq, oid, &chain_snapshot);
                marker.head_updates = (0..4_000)
                    .map(|branch| HeadUpdate {
                        graph: GraphId(7),
                        branch: BranchId(branch),
                        expected_previous: None,
                    })
                    .collect();
                marker
            })
            .await;
        assert!(
            matches!(
                result,
                Err(CommitError::MarkerTooLarge {
                    body_len,
                    max_body_len: MAX_ENTRY_BODY,
                }) if body_len > MAX_ENTRY_BODY
            ),
            "the writer must enforce recovery's framing limit; got {result:?}"
        );
        assert!(!coordinator.is_poisoned());
        assert_eq!(coordinator.next_commit_seq(), Ok(CommitSeq(1)));
        assert_eq!(capsule_file_count(&dir), 0, "no capsule may be written");
        assert!(log_bytes(&dir).is_empty(), "no marker may be written");

        commit_ok(&mut coordinator, cx, 1).await;
        drop(coordinator);
        let reopened = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("reopen after valid commit");
        assert_eq!(reopened.chain().len(), 1);
        assert_eq!(reopened.chain().verify(), Ok(()));
    });
}

/// Repeated crashes must not accumulate damage. Ten crash/reopen cycles
/// interleaved with real commits, verified at every step.
#[test]
fn repeated_crashes_leave_a_verifiable_chain() {
    let dir = scratch_dir("repeated");
    under_lab(23, move |cx| async move {
        let cx = &cx;
        let points = [
            CrashPoint::BeforeCapsule,
            CrashPoint::AfterCapsuleBeforeD1,
            CrashPoint::AfterD1,
        ];
        // Derived, not hard-coded: only a crash that got past the capsule
        // write leaves an orphan, and stating that as arithmetic over the
        // actual schedule keeps the expectation honest if the schedule changes.
        let mut expected_orphans = 0usize;
        for round in 0..10u64 {
            let mut coordinator = CommitCoordinator::open(cx, &dir, keys())
                .await
                .expect("open");
            let expected_seq = round + 1;
            assert_eq!(coordinator.next_commit_seq(), Ok(CommitSeq(expected_seq)));

            let point = points[(round % 3) as usize];
            if point != CrashPoint::BeforeCapsule {
                expected_orphans += 1;
            }
            let chain_snapshot = coordinator.chain().clone();
            // The marker names whatever the store derived, which is now the
            // only identity available — the override this used to carry became
            // a no-op once the coordinator started deriving the id itself.
            let _ = coordinator
                .commit_with_crash(
                    cx,
                    &capsule_bytes(1_000 + round),
                    |seq, oid| marker_for(seq, oid, &chain_snapshot),
                    Some(point),
                )
                .await;
            drop(coordinator);

            let mut reopened = CommitCoordinator::open(cx, &dir, keys())
                .await
                .expect("reopen");
            assert_eq!(reopened.next_commit_seq(), Ok(CommitSeq(expected_seq)));
            commit_ok(&mut reopened, cx, expected_seq).await;
            assert_eq!(reopened.chain().verify(), Ok(()));
        }

        let final_state = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("final open");
        assert_eq!(final_state.chain().len(), 10);
        assert_eq!(final_state.chain().verify(), Ok(()));
        assert_eq!(
            final_state.orphan_capsules(cx).await.expect("scan").len(),
            expected_orphans,
            "every crash past the capsule write leaves exactly one orphan, and \
             none of them is ever mistaken for a commit"
        );
        assert!(
            expected_orphans > 0,
            "a zero here would make the assertion above vacuous"
        );
    });
}

// ---------------------------------------------------------------------------
// Corruption fails closed. These are the mirror of the torn-tail rule, and
// each one is placed in the MIDDLE of the log — the position where a reader
// that treats every malformed entry as a tail silently discards durable
// commits and reports success.
// ---------------------------------------------------------------------------

async fn three_commit_log(dir: &Path, cx: &CommitCx) -> (Vec<u8>, usize) {
    let mut coordinator = CommitCoordinator::open(cx, dir, keys())
        .await
        .expect("open");
    commit_ok(&mut coordinator, cx, 1).await;
    let first_len = log_bytes(dir).len();
    commit_ok(&mut coordinator, cx, 2).await;
    commit_ok(&mut coordinator, cx, 3).await;
    (log_bytes(dir), first_len)
}

#[test]
fn a_corrupt_middle_entry_fails_closed_instead_of_truncating_history() {
    let dir = scratch_dir("corrupt-magic");
    under_lab(30, move |cx| async move {
        let cx = &cx;
        let (mut bytes, first_len) = three_commit_log(&dir, cx).await;
        // Destroy the second entry's magic.
        bytes[first_len] ^= 0xff;
        write_log(&dir, &bytes);

        let result = CommitCoordinator::open(cx, &dir, keys()).await;
        assert!(
            matches!(result, Err(CommitError::CorruptLogEntry { commit_seq: 2 })),
            "damage to a durable entry must fail closed and name the position, \
             not silently return a shorter history; got {result:?}"
        );
    });
}

#[test]
fn a_middle_entry_with_an_oversized_length_is_corruption_not_a_tail() {
    let dir = scratch_dir("corrupt-length");
    under_lab(31, move |cx| async move {
        let cx = &cx;
        let (mut bytes, first_len) = three_commit_log(&dir, cx).await;
        // A length field damaged to a huge value is the case that reads
        // exactly like truncation: the entry claims more bytes than the file
        // holds. The bound on entry size is what tells them apart.
        bytes[first_len + 4..first_len + 8].copy_from_slice(&0xffff_ffffu32.to_be_bytes());
        write_log(&dir, &bytes);

        let result = CommitCoordinator::open(cx, &dir, keys()).await;
        assert!(
            matches!(result, Err(CommitError::CorruptLogEntry { commit_seq: 2 })),
            "an over-large length must not be mistaken for a torn tail; got {result:?}"
        );
    });
}

#[test]
fn a_bounded_length_increase_on_the_final_durable_entry_fails_closed() {
    let dir = scratch_dir("bounded-final-length");
    under_lab(37, move |cx| async move {
        let cx = &cx;
        let mut coordinator = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("open");
        commit_ok(&mut coordinator, cx, 1).await;
        drop(coordinator);

        let mut bytes = log_bytes(&dir);
        let original_len = u32::from_be_bytes(bytes[4..8].try_into().expect("entry length field"));
        let added_bit = (0..u32::BITS)
            .find(|bit| {
                let mask = 1u32 << bit;
                original_len & mask == 0 && (original_len | mask) as usize <= MAX_ENTRY_BODY
            })
            .expect("fixture body has a bounded zero bit");
        let damaged_len = original_len | (1u32 << added_bit);
        assert!(
            damaged_len > original_len && (damaged_len as usize) <= MAX_ENTRY_BODY,
            "the causal mutation must increase exactly one bit while remaining in profile"
        );
        bytes[4..8].copy_from_slice(&damaged_len.to_be_bytes());
        write_log(&dir, &bytes);

        let result = CommitCoordinator::open(cx, &dir, keys()).await;
        assert!(
            matches!(result, Err(CommitError::CorruptLogEntry { commit_seq: 1 })),
            "a complete durable entry whose bounded length bit changed is corruption, \
             not an unfsynced torn tail; got {result:?}"
        );
        assert_eq!(
            log_bytes(&dir),
            bytes,
            "fail-closed recovery must not truncate the corruption evidence"
        );
    });
}

#[test]
fn incomplete_framing_must_be_a_possible_prefix_of_the_acknowledged_marker() {
    let dir = scratch_dir("incomplete-marker-framing");
    under_lab(0x4652_414d, move |cx| async move {
        let mut writer = CommitCoordinator::open(&cx, &dir, keys()).await.unwrap();
        commit_ok(&mut writer, &cx, 1).await;
        let start = log_bytes(&dir).len();
        commit_ok(&mut writer, &cx, 2).await;
        let expected_chain = writer.chain().clone();
        drop(writer);
        let committed = log_bytes(&dir);
        let body_len = u32::from_be_bytes(committed[start + 4..start + 8].try_into().unwrap());
        let body_end = start + 8 + body_len as usize;
        assert_eq!(body_end + 40, committed.len());
        assert_eq!(&committed[body_end - 4..body_end], &[0; 4]);

        // Enabling identity counters consumes the first 16 real chain-hash
        // bytes as two counters. With +1024, the decoded canonical length
        // contradicts the declaration. With +16, the length agrees but the
        // remaining 24 bytes contradict the hash at this exact chain cut.
        let mut cases = Vec::new();
        for extra in [16, 1024] {
            let mut damaged = committed.clone();
            damaged[start + 4..start + 8].copy_from_slice(&(body_len + extra).to_be_bytes());
            damaged[body_end - 1] |= 1;
            cases.push(damaged);
        }
        // Keep a partial frame, changing only its last present byte. Exercise
        // partial magic, hash, duplicate length and trailer magic separately.
        for cut in [start + 1, body_end + 1, body_end + 33, body_end + 39] {
            let mut damaged = committed[..cut].to_vec();
            damaged[cut - 1] ^= 1;
            cases.push(damaged);
        }
        for damaged in cases {
            write_log(&dir, &damaged);
            let history = CommitCoordinator::scan_committed_chain(&cx, &UnixVfs::new(), &dir).await;
            assert!(matches!(
                history,
                Err(CommitError::CorruptLogEntry { commit_seq: 2 })
            ));
            let prefix = CommitCoordinator::scan_committed_prefix(
                &cx,
                &UnixVfs::new(),
                &dir,
                CommitSeq::FIRST,
            )
            .await;
            assert!(matches!(
                prefix,
                Err(CommitError::CorruptLogEntry { commit_seq: 2 })
            ));
            let reopened = CommitCoordinator::open(&cx, &dir, keys()).await;
            assert!(matches!(
                reopened,
                Err(CommitError::CorruptLogEntry { commit_seq: 2 })
            ));
            assert_eq!(log_bytes(&dir), damaged);
        }
        // An interrupted append with the correct hash prefix at the second
        // cut is still discarded; the scanner must use the first marker's
        // chain value, not the origin, to distinguish the two cases.
        write_log(&dir, &committed[..body_end + 17]);
        let recovered = CommitCoordinator::open(&cx, &dir, keys()).await.unwrap();
        assert_eq!(recovered.chain().len(), 1);
        assert_eq!(log_bytes(&dir), committed[..start]);
        drop(recovered);
        write_log(&dir, &committed);
        let restored = CommitCoordinator::open(&cx, &dir, keys()).await.unwrap();
        assert_eq!(restored.chain().entries(), expected_chain.entries());
    });
}

#[test]
fn impossible_head_count_never_turns_an_acknowledged_marker_into_a_torn_tail() {
    let dir = scratch_dir("bounded-length-impossible-head-count");
    under_lab(0x4845_4144, move |cx| async move {
        let cx = &cx;
        let mut coordinator = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("open");
        commit_ok(&mut coordinator, cx, 1).await;
        let first_len = log_bytes(&dir).len();
        coordinator
            .commit(cx, &capsule_bytes(2), |allocated, capsule_ref| {
                assert_eq!(allocated, 2);
                CommitMarker {
                    logical_command_seq: 20,
                    commit_seq: allocated,
                    effect_source: EffectSource::Local {
                        capsule_ref,
                        logical_delta_template_digest: digest(0),
                    },
                    prev_global: None,
                    head_updates: Vec::new(),
                    merge_record_oid: None,
                    coordinate_schema_transition_digest: digest(0),
                    topology_epoch: 0,
                    policy_epoch: 0,
                    revocation_index: 0,
                    txn_token: [0; 16],
                    commit_hlc: 1_002,
                    final_effect_digest: digest(0),
                    authorization_decision_digest: digest(0),
                    resource_effect_digest: digest(0),
                    payload_availability_certificate_oid: None,
                    flags: 0,
                    identity_counters: None,
                }
                .with_identity_counters(IdentityCounters::default())
            })
            .await
            .expect("the marker must actually cross D2 and be acknowledged");
        let expected_chain = coordinator.chain().clone();
        drop(coordinator);

        let pristine = log_bytes(&dir);
        let body_start = first_len + 8;
        let body_len = u32::from_be_bytes(
            pristine[first_len + 4..body_start]
                .try_into()
                .expect("second entry body length"),
        );
        assert_eq!(body_len, 284, "identity-counter fixture layout");
        let head_count_at = body_start + 8 + 8 + 1 + 32 + 32 + 1;
        assert_eq!(
            &pristine[head_count_at..head_count_at + 4],
            &[0; 4],
            "the acknowledged marker has no head updates"
        );
        // Without the frame-size bound, the fixed suffix becomes six
        // synthetic 33-byte heads. The next head consumes the genuine chain
        // hash as its two identities and the duplicate length's first byte
        // as its absent-predecessor tag; the following head then hits EOF.
        // This requires no forged chain hash, trailer, or illegal tag.
        for offset in [118, 151, 184, 217, 250, 283, 316] {
            assert_eq!(pristine[body_start + offset], 0, "synthetic head tag");
        }
        let damaged_len = body_len | (1_u32 << 12);
        assert_eq!(body_len & (1_u32 << 12), 0);
        assert!((damaged_len as usize) <= MAX_ENTRY_BODY);
        assert!((damaged_len as usize) > pristine.len() - first_len);
        // 128 heads fit the global profile but not this declared frame;
        // 2048 heads cannot fit either. Each count changes just one bit.
        for damaged_count in [1_u32 << 7, 1_u32 << 11] {
            let mut damaged = pristine.clone();
            damaged[head_count_at..head_count_at + 4].copy_from_slice(&damaged_count.to_be_bytes());
            damaged[first_len + 4..body_start].copy_from_slice(&damaged_len.to_be_bytes());
            write_log(&dir, &damaged);

            let history = CommitCoordinator::scan_committed_chain(cx, &UnixVfs::new(), &dir).await;
            assert!(
                matches!(history, Err(CommitError::CorruptLogEntry { commit_seq: 2 })),
                "{damaged_count} heads cannot fit this frame; the scan must refuse: {history:?}"
            );
            let summary = CommitCoordinator::scan_committed_prefix(
                cx,
                &UnixVfs::new(),
                &dir,
                CommitSeq::FIRST,
            )
            .await;
            assert!(
                matches!(summary, Err(CommitError::CorruptLogEntry { commit_seq: 2 })),
                "an earlier requested cut cannot hide the corrupt suffix: {summary:?}"
            );
            assert_eq!(
                log_bytes(&dir),
                damaged,
                "read-only scans preserve all bytes"
            );

            let recovered = CommitCoordinator::open(cx, &dir, keys()).await;
            assert!(
                matches!(
                    recovered,
                    Err(CommitError::CorruptLogEntry { commit_seq: 2 })
                ),
                "writable recovery must not truncate the acknowledged marker: {recovered:?}"
            );
            assert_eq!(
                log_bytes(&dir),
                damaged,
                "refusal preserves the complete log"
            );
        }

        write_log(&dir, &pristine);
        let reopened = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("independently repaired bytes must reopen after the refusal");
        assert_eq!(reopened.chain().entries(), expected_chain.entries());
        assert_eq!(reopened.chain().verify(), Ok(()));
        assert_eq!(reopened.discarded_tail_bytes(), 0);
        assert_eq!(log_bytes(&dir), pristine);
    });
}

#[test]
fn illegal_marker_tags_under_a_bounded_length_increase_never_truncate_committed_history() {
    let dir = scratch_dir("bounded-length-illegal-tags");
    under_lab(0x5441_4753, move |cx| async move {
        let cx = &cx;
        let (pristine, first_len) = three_commit_log(&dir, cx).await;
        let second_body_len = u32::from_be_bytes(
            pristine[first_len + 4..first_len + 8]
                .try_into()
                .expect("second entry length"),
        ) as usize;
        let second_end = first_len + 8 + second_body_len + 32 + 8;
        assert!(second_end < pristine.len(), "the fixture has a successor");

        // The second canonical marker has one branch update with a previous
        // head, and absent global, merge and payload-availability references.
        // Name every discriminant independently of the decoder under test.
        let effect_tag = 8 + 8;
        let global_tag = effect_tag + 1 + 32 + 32;
        let head_previous_tag = global_tag + 1 + 4 + 16 + 16;
        let merge_tag = head_previous_tag + 1 + 32 + 8;
        let availability_tag = merge_tag + 1 + 32 + 8 + 8 + 8 + 16 + 8 + 32 + 32 + 32;
        let tags = [
            ("effect", effect_tag, 1),
            ("global predecessor", global_tag, 0),
            ("branch predecessor", head_previous_tag, 1),
            ("merge", merge_tag, 0),
            ("payload availability", availability_tag, 0),
        ];
        for with_successor in [false, true] {
            let end = if with_successor {
                pristine.len()
            } else {
                second_end
            };
            for (name, offset, original_tag) in tags {
                let mut damaged = pristine[..end].to_vec();
                let tag = first_len + 8 + offset;
                assert_eq!(damaged[tag], original_tag, "{name} fixture tag");
                damaged[tag] = 0x7f;
                damaged[first_len + 4..first_len + 8]
                    .copy_from_slice(&(MAX_ENTRY_BODY as u32).to_be_bytes());
                assert!(
                    damaged.len() - first_len < MAX_ENTRY_BODY,
                    "the corrupted declaration must run past captured EOF"
                );
                write_log(&dir, &damaged);

                let history =
                    CommitCoordinator::scan_committed_chain(cx, &UnixVfs::new(), &dir).await;
                assert!(
                    matches!(history, Err(CommitError::CorruptLogEntry { commit_seq: 2 })),
                    "{name}, successor={with_successor}: a read-only scan must refuse \
                     present corruption; got {history:?}"
                );
                let summary = CommitCoordinator::scan_committed_prefix(
                    cx,
                    &UnixVfs::new(),
                    &dir,
                    CommitSeq::FIRST,
                )
                .await;
                assert!(
                    matches!(summary, Err(CommitError::CorruptLogEntry { commit_seq: 2 })),
                    "{name}, successor={with_successor}: even an earlier requested cut \
                     must not hide the damaged suffix; got {summary:?}"
                );
                assert_eq!(
                    log_bytes(&dir),
                    damaged,
                    "read-only scans preserve evidence"
                );

                let recovered = CommitCoordinator::open(cx, &dir, keys()).await;
                assert!(
                    matches!(
                        recovered,
                        Err(CommitError::CorruptLogEntry { commit_seq: 2 })
                    ),
                    "{name}, successor={with_successor}: recovery must not treat an \
                     acknowledged marker as torn staging; got {recovered:?}"
                );
                assert_eq!(
                    log_bytes(&dir),
                    damaged,
                    "failed recovery preserves both the damaged marker and its successors"
                );
            }
        }
        // A refusal must release the writer lease, and no decoder failure may
        // contaminate a subsequent independently repaired open.
        write_log(&dir, &pristine);
        let recovered = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("the restored committed bytes remain recoverable");
        assert_eq!(recovered.chain().len(), 3);
        assert_eq!(recovered.chain().verify(), Ok(()));
    });
}

#[test]
fn a_corrupt_final_entry_trailer_length_fails_closed() {
    let dir = scratch_dir("corrupt-trailer-length");
    under_lab(38, move |cx| async move {
        let cx = &cx;
        let mut coordinator = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("open");
        commit_ok(&mut coordinator, cx, 1).await;
        drop(coordinator);

        let mut bytes = log_bytes(&dir);
        let trailer_length_offset = bytes.len() - 8;
        bytes[trailer_length_offset] ^= 0x01;
        write_log(&dir, &bytes);

        let result = CommitCoordinator::open(cx, &dir, keys()).await;
        assert!(
            matches!(result, Err(CommitError::CorruptLogEntry { commit_seq: 1 })),
            "the duplicated length is part of the durable frame contract; got {result:?}"
        );
        assert_eq!(
            log_bytes(&dir),
            bytes,
            "recovery must preserve the corrupt frame as evidence"
        );
    });
}

#[test]
fn a_corrupt_final_entry_trailer_magic_fails_closed() {
    let dir = scratch_dir("corrupt-trailer-magic");
    under_lab(39, move |cx| async move {
        let cx = &cx;
        let mut coordinator = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("open");
        commit_ok(&mut coordinator, cx, 1).await;
        drop(coordinator);

        let mut bytes = log_bytes(&dir);
        let final_byte = bytes.last_mut().expect("complete framed entry");
        *final_byte ^= 0x01;
        write_log(&dir, &bytes);

        let result = CommitCoordinator::open(cx, &dir, keys()).await;
        assert!(
            matches!(result, Err(CommitError::CorruptLogEntry { commit_seq: 1 })),
            "the end sentinel is part of the durable frame contract; got {result:?}"
        );
        assert_eq!(
            log_bytes(&dir),
            bytes,
            "recovery must preserve the corrupt frame as evidence"
        );
    });
}

#[test]
fn a_corrupt_marker_body_fails_closed() {
    let dir = scratch_dir("corrupt-body");
    under_lab(32, move |cx| async move {
        let cx = &cx;
        let (mut bytes, first_len) = three_commit_log(&dir, cx).await;
        // Flip the effect-source arm tag of the second entry to an unknown
        // value: the framing is intact, so only the body decoder can catch it.
        bytes[first_len + 8 + 16] = 0x7f;
        write_log(&dir, &bytes);

        let result = CommitCoordinator::open(cx, &dir, keys()).await;
        assert!(
            matches!(result, Err(CommitError::CorruptLogEntry { commit_seq: 2 })),
            "an unknown arm tag must be rejected, never skipped; got {result:?}"
        );
    });
}

#[test]
fn a_tampered_middle_entry_is_caught_by_the_chain_hash() {
    let dir = scratch_dir("tampered");
    under_lab(33, move |cx| async move {
        let cx = &cx;
        let (mut bytes, first_len) = three_commit_log(&dir, cx).await;
        // Change a field that still decodes — the commit_hlc — leaving a
        // perfectly well-formed entry whose stored chain hash no longer
        // matches. Framing checks cannot see this; the chain hash is the only
        // thing that can.
        let hlc_offset =
            first_len + 8 + 8 + 8 + 1 + 32 + 32 + 1 + 4 + 8 + 8 + 1 + 1 + 32 + 8 + 8 + 8 + 16;
        bytes[hlc_offset] ^= 0x01;
        write_log(&dir, &bytes);

        let result = CommitCoordinator::open(cx, &dir, keys()).await;
        assert!(
            matches!(result, Err(CommitError::ChainDiverged { commit_seq: 2 })),
            "a well-formed but tampered entry must be caught by the chain hash \
             and named by sequence; got {result:?}"
        );
    });
}

/// The truncation direction, swept: cutting the log at EVERY byte position
/// inside the final entry must recover the earlier commits and never error.
/// A single truncation point could pass by luck; the sweep cannot.
#[test]
fn truncation_anywhere_in_the_final_entry_recovers_the_prefix() {
    let dir = scratch_dir("truncation-sweep");
    under_lab(34, move |cx| async move {
        let cx = &cx;
        let (bytes, _) = three_commit_log(&dir, cx).await;
        let mut coordinator = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("open");
        let chain_snapshot = coordinator.chain().clone();
        let _ = coordinator
            .commit_with_crash(
                cx,
                &capsule_bytes(4),
                |seq, oid| marker_for(seq, oid, &chain_snapshot),
                Some(CrashPoint::AfterMarkerBeforeD2),
            )
            .await;
        drop(coordinator);
        let full = log_bytes(&dir);
        let committed_len = bytes.len();

        // Failures are collected rather than raised, so a sweep reports EVERY
        // truncation point that misbehaves. Which positions fail is the whole
        // diagnostic — "the first one" would hide whether the rule is broken
        // at one offset or at all of them.
        let mut failures: Vec<String> = Vec::new();
        for cut in committed_len..full.len() {
            write_log(&dir, &full[..cut]);
            // The compact selector must admit the same complete prefix at
            // every tear offset, without taking the writer's repair path.
            match CommitCoordinator::scan_committed_prefix(cx, &UnixVfs::new(), &dir, CommitSeq(2))
                .await
            {
                Ok(summary) => {
                    if summary.frontier() != CommitSeq(3)
                        || summary.chain_value() != chain_snapshot.chain_value()
                        || summary.checkpoint_commitment(CommitSeq(2))
                            != Some(chain_snapshot.entries()[1].chain_hash)
                    {
                        failures.push(format!(
                            "cut at {cut}: compact selection disagrees with the committed prefix"
                        ));
                    }
                }
                Err(error) => failures.push(format!(
                    "cut at {cut}: compact selection refused the torn suffix ({error})"
                )),
            }
            if log_bytes(&dir) != full[..cut] {
                failures.push(format!("cut at {cut}: compact selection changed the log"));
            }
            match CommitCoordinator::open(cx, &dir, keys()).await {
                Ok(reopened) => {
                    if reopened.chain().len() != 3 {
                        failures.push(format!(
                            "cut at {cut}: recovered {} committed entries, expected 3",
                            reopened.chain().len()
                        ));
                    }
                    if reopened.chain().verify() != Ok(()) {
                        failures.push(format!("cut at {cut}: recovered chain does not verify"));
                    }
                    if reopened.discarded_tail_bytes() != cut - committed_len {
                        failures.push(format!(
                            "cut at {cut}: reported {} discarded tail bytes, expected {}",
                            reopened.discarded_tail_bytes(),
                            cut - committed_len
                        ));
                    }
                }
                Err(error) => failures.push(format!("cut at {cut}: refused to open ({error})")),
            }
        }
        assert!(
            failures.is_empty(),
            "truncation inside the final entry must always recover the committed \
             prefix; {} of {} positions failed:\n{}",
            failures.len(),
            full.len() - committed_len,
            failures.join("\n")
        );
        assert!(
            full.len() > committed_len,
            "the sweep must cover at least one position, or it proves nothing"
        );
    });
}

// ---------------------------------------------------------------------------
// The steps-2–3 validation seam (fgdb-3bfs). Two claims are under test, each
// with a way of being quietly false:
//
//   * **The seam is consulted, with the real draft.** A trait the commit path
//     never calls — or calls with values other than the ones it publishes —
//     is a counterfeit parameter: deleting it would change nothing. The
//     recording validator below fails if the seam is skipped, double-called,
//     or handed a draft that differs from what became durable.
//   * **A rejection is free.** The abort must land before the first durable
//     byte: no capsule file, no log growth, no consumed sequence, no
//     poisoning. A rejection that left residue would turn "refused" into a
//     recovery problem.
// ---------------------------------------------------------------------------

/// Rejects every draft under a fixture law, counting consultations.
#[derive(Debug)]
struct RejectAll {
    consulted: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl fgdb_chronicle::validate::CommitValidator for RejectAll {
    fn validate(
        &mut self,
        _draft: &fgdb_chronicle::validate::CommitDraft<'_>,
    ) -> Result<(), fgdb_chronicle::validate::ValidationRejection> {
        self.consulted
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Err(fgdb_chronicle::validate::ValidationRejection {
            law: "fixture:always-reject",
            detail: "deterministic rejecting fixture".to_string(),
        })
    }
}

/// One approved draft as the seam observed it:
/// `(commit_seq, capsule_oid, capsule_plaintext, marker_commit_seq)`.
type SeenDraft = (u64, ObjectId, Vec<u8>, u64);

/// Records every draft it approves, so the test can compare what the seam saw
/// against what the commit published.
#[derive(Debug)]
struct RecordEveryDraft {
    seen: std::sync::Arc<std::sync::Mutex<Vec<SeenDraft>>>,
}

impl fgdb_chronicle::validate::CommitValidator for RecordEveryDraft {
    fn validate(
        &mut self,
        draft: &fgdb_chronicle::validate::CommitDraft<'_>,
    ) -> Result<(), fgdb_chronicle::validate::ValidationRejection> {
        self.seen.lock().expect("recorder lock").push((
            draft.commit_seq.0,
            draft.capsule_oid,
            draft.capsule_plaintext.to_vec(),
            draft.marker.commit_seq,
        ));
        Ok(())
    }
}

#[test]
fn a_rejected_draft_leaves_no_durable_trace_and_frees_its_sequence() {
    under_lab(0x3b_f5_01, |cx| async move {
        let cx = &cx;
        let dir = scratch_dir("validator-rejection-is-free");
        let mut coordinator = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("open fresh dir");
        // Commit 1 rides the default pass-through validator: the seam's
        // opening state must not get in the way of a clean commit.
        commit_ok(&mut coordinator, cx, 1).await;
        let log_len_before = std::fs::metadata(dir.join(COMMIT_LOG_NAME))
            .expect("committed log exists")
            .len();
        assert_eq!(capsule_file_count(&dir), 1);

        let consulted = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        coordinator.set_validator(Box::new(RejectAll {
            consulted: consulted.clone(),
        }));
        let chain_snapshot = coordinator.chain().clone();
        let outcome = coordinator
            .commit(cx, &capsule_bytes(2), |allocated, oid| {
                marker_for(allocated, oid, &chain_snapshot)
            })
            .await;
        assert!(
            matches!(
                &outcome,
                Err(CommitError::Rejected(rejection))
                    if rejection.law == "fixture:always-reject"
            ),
            "the verdict must surface as Rejected under the validator's law, got {outcome:?}"
        );
        assert_eq!(
            consulted.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "the seam is consulted exactly once per attempt"
        );

        // Nothing durable moved: same one capsule, same log bytes, the
        // sequence is still free, and the coordinator is still healthy.
        assert_eq!(capsule_file_count(&dir), 1, "no capsule was written");
        assert_eq!(
            std::fs::metadata(dir.join(COMMIT_LOG_NAME))
                .expect("log still exists")
                .len(),
            log_len_before,
            "no marker entry was appended"
        );
        assert!(
            !coordinator.is_poisoned(),
            "a rejection is not an interrupted commit"
        );
        assert_eq!(
            coordinator.next_commit_seq().expect("chain readable").0,
            2,
            "the rejected attempt did not consume its sequence"
        );

        // The same draft, resubmitted under pass-through, commits at the
        // sequence the rejection left free — the abort was invisible.
        coordinator.set_validator(Box::new(fgdb_chronicle::validate::PassThroughValidator));
        commit_ok(&mut coordinator, cx, 2).await;
        drop(coordinator);
        let reopened = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("reopen after rejection and retry");
        assert_eq!(reopened.chain().len(), 2, "both clean commits recovered");
        assert_eq!(reopened.chain().verify(), Ok(()));
    });
}

#[test]
fn the_seam_judges_the_exact_draft_the_commit_publishes() {
    under_lab(0x3b_f5_02, |cx| async move {
        let cx = &cx;
        let dir = scratch_dir("validator-sees-the-published-draft");
        let mut coordinator = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("open fresh dir");
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        coordinator.set_validator(Box::new(RecordEveryDraft { seen: seen.clone() }));
        commit_ok(&mut coordinator, cx, 1).await;
        commit_ok(&mut coordinator, cx, 2).await;

        let seen = seen.lock().expect("recorder lock");
        assert_eq!(
            seen.len(),
            2,
            "one consultation per commit, no more, no fewer"
        );
        for (expected_seq, (seq, oid, plaintext, marker_seq)) in (1u64..).zip(seen.iter()) {
            assert_eq!(
                *seq, expected_seq,
                "the draft carries the allocated sequence"
            );
            assert_eq!(
                *oid,
                capsule_oid(expected_seq),
                "the draft names the derived capsule identity, not a caller claim"
            );
            assert_eq!(
                plaintext,
                &capsule_bytes(expected_seq),
                "the draft carries the exact plaintext that became durable"
            );
            assert_eq!(
                *marker_seq, expected_seq,
                "the judged marker is the one the log entry framed"
            );
        }
    });
}

/// Real file writes with a one-shot short-write failure or suspension. These
/// exercise the production write_all and retry path, including dropping the
/// outer future after a prefix escaped; a prebuilt fixture alone cannot prove
/// those boundaries.
mod incomplete_capsule_tests {
    use super::*;
    use asupersync::fs::{Metadata, OpenOptions, Permissions, ReadDir, UnixVfsFile, Vfs, VfsFile};
    use asupersync::io::{AsyncRead, AsyncSeek, AsyncWrite, ReadBuf};
    use std::future::{Future, poll_fn};
    use std::io;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};

    #[derive(Default)]
    struct Injection {
        remaining: Option<usize>,
        park: bool,
        stopped: bool,
        capsule_opens: usize,
        replacement: Option<Vec<u8>>,
        replacement_on_open: Option<usize>,
        journal_replacement_after_open: Option<PathBuf>,
    }

    #[derive(Clone, Default)]
    struct InjectedVfs {
        inner: UnixVfs,
        injection: Arc<Mutex<Injection>>,
    }

    struct InjectedFile {
        inner: UnixVfsFile,
        capsule: bool,
        injection: Arc<Mutex<Injection>>,
    }

    macro_rules! delegate_async {
        ($($name:ident($($argument:ident: $kind:ty),*) -> $output:ty;)+) => {
            $(async fn $name(&self, $($argument: $kind),*) -> io::Result<$output> {
                self.inner.$name($($argument),*).await
            })+
        };
    }

    impl Vfs for InjectedVfs {
        type File = InjectedFile;

        async fn open(&self, path: &Path, options: &OpenOptions) -> io::Result<Self::File> {
            let capsule = path
                .extension()
                .is_some_and(|extension| extension == "capsule");
            let replacement = {
                let mut injection = self.injection.lock().expect("injection lock");
                if capsule {
                    injection.capsule_opens += 1;
                }
                if capsule && injection.capsule_opens == injection.replacement_on_open.unwrap_or(3)
                {
                    injection.replacement.take()
                } else {
                    None
                }
            };
            if let Some(bytes) = replacement {
                // Preserve the original inode and inject a different target
                // exactly between the read-only and writable opens.
                std::fs::rename(path, path.with_extension("preserved-prefix"))?;
                std::fs::write(path, bytes)?;
            }
            let inner = self.inner.open(path, options).await?;
            if path.file_name().is_some_and(|name| name == COMMIT_LOG_NAME) {
                let replacement = self
                    .injection
                    .lock()
                    .expect("injection lock")
                    .journal_replacement_after_open
                    .take();
                if let Some(replacement) = replacement {
                    // Keep the acquired descriptor on its original file.
                    std::fs::rename(replacement, path)?;
                }
            }
            Ok(InjectedFile {
                inner,
                capsule,
                injection: Arc::clone(&self.injection),
            })
        }

        delegate_async! {
            metadata(path: &Path) -> Metadata;
            symlink_metadata(path: &Path) -> Metadata;
            set_permissions(path: &Path, permissions: Permissions) -> ();
            create_dir(path: &Path) -> ();
            create_dir_all(path: &Path) -> ();
            remove_dir(path: &Path) -> ();
            remove_dir_all(path: &Path) -> ();
            read_dir(path: &Path) -> ReadDir;
            remove_file(path: &Path) -> ();
            rename(from: &Path, to: &Path) -> ();
            copy(from: &Path, to: &Path) -> u64;
            hard_link(original: &Path, link: &Path) -> ();
            canonicalize(path: &Path) -> PathBuf;
            read_link(path: &Path) -> PathBuf;
            read(path: &Path) -> Vec<u8>;
            read_to_string(path: &Path) -> String;
            write(path: &Path, contents: &[u8]) -> ();
        }
    }

    impl VfsFile for InjectedFile {
        delegate_async! {
            metadata() -> Metadata;
            sync_all() -> ();
            sync_data() -> ();
            set_len(size: u64) -> ();
            set_permissions(permissions: Permissions) -> ();
        }
    }

    impl AsyncRead for InjectedFile {
        fn poll_read(
            mut self: Pin<&mut Self>,
            task: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(task, buffer)
        }
    }

    impl AsyncSeek for InjectedFile {
        fn poll_seek(
            mut self: Pin<&mut Self>,
            task: &mut Context<'_>,
            position: io::SeekFrom,
        ) -> Poll<io::Result<u64>> {
            Pin::new(&mut self.inner).poll_seek(task, position)
        }
    }

    impl AsyncWrite for InjectedFile {
        fn poll_write(
            mut self: Pin<&mut Self>,
            task: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let limit = if self.capsule && !bytes.is_empty() {
                let mut injection = self.injection.lock().expect("injection lock");
                if injection.remaining == Some(0) {
                    injection.stopped = true;
                    return if injection.park {
                        Poll::Pending
                    } else {
                        Poll::Ready(Err(io::Error::from_raw_os_error(28)))
                    };
                }
                injection.remaining
            } else {
                None
            };
            let offered = limit.map_or(bytes.len(), |remaining| remaining.min(bytes.len()));
            let result = Pin::new(&mut self.inner).poll_write(task, &bytes[..offered]);
            if let (Some(_), Poll::Ready(Ok(written))) = (limit, &result) {
                let mut injection = self.injection.lock().expect("injection lock");
                *injection.remaining.as_mut().expect("fault still armed") -= *written;
            }
            result
        }

        fn poll_flush(mut self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(task)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(task)
        }
    }

    fn encoded(plaintext: &[u8]) -> Vec<u8> {
        fgdb_chronicle::capsule::encode_container(&keys().seal(plaintext).expect("seal fixture"))
    }

    async fn commit_payload<V: Vfs>(
        coordinator: &mut CommitCoordinator<V>,
        cx: &CommitCx,
        plaintext: &[u8],
    ) -> Result<MarkerRef, CommitError> {
        let previous = coordinator.chain().clone();
        coordinator
            .commit(cx, plaintext, |seq, oid| marker_for(seq, oid, &previous))
            .await
    }

    #[test]
    fn scrub_reopens_name_after_same_length_same_mtime_fork_replaces_the_journal() {
        let dir = scratch_dir("scrub-replaced-journal");
        let fork_dir = scratch_dir("scrub-replaced-fork");
        under_lab(0x51_6080, move |cx| async move {
            let vfs = InjectedVfs::default();
            let mut writer = CommitCoordinator::open_with_vfs(&cx, vfs.clone(), &dir, keys())
                .await
                .unwrap();
            let mut fork = CommitCoordinator::open(&cx, &fork_dir, keys())
                .await
                .unwrap();
            commit_payload(&mut writer, &cx, b"common").await.unwrap();
            commit_payload(&mut fork, &cx, b"common").await.unwrap();
            commit_payload(&mut writer, &cx, b"left").await.unwrap();
            commit_payload(&mut fork, &cx, b"right").await.unwrap();
            assert_ne!(writer.chain().chain_value(), fork.chain().chain_value());
            drop(fork);

            let path = dir.join(COMMIT_LOG_NAME);
            let replacement = fork_dir.join(COMMIT_LOG_NAME);
            let original = std::fs::metadata(&path).unwrap();
            let fork_bytes = std::fs::read(&replacement).unwrap();
            assert_eq!(fork_bytes.len() as u64, original.len());
            let mtime = original.modified().unwrap();
            std::fs::OpenOptions::new()
                .write(true)
                .open(&replacement)
                .unwrap()
                .set_modified(mtime)
                .unwrap();
            assert_eq!(
                std::fs::metadata(&replacement).unwrap().modified().unwrap(),
                mtime
            );
            vfs.injection.lock().unwrap().journal_replacement_after_open = Some(replacement);

            let result = writer.scrub_journal(&cx).await;
            assert!(
                matches!(result, Err(CommitError::ChainDiverged { commit_seq: 2 })),
                "{result:?}"
            );
            assert!(writer.is_poisoned());
            assert_eq!(std::fs::read(&path).unwrap(), fork_bytes);
        });
    }

    #[test]
    fn short_d1_writes_resume_exactly_both_before_and_after_restart() {
        for restart in [false, true] {
            for cut in [1, 7, 127] {
                let dir = scratch_dir(&format!("capsule-short-write-{restart}-{cut}"));
                under_lab(
                    0x51_6000 + cut as u64 + u64::from(restart),
                    move |cx| async move {
                        let plaintext = capsule_bytes(1);
                        let expected = encoded(&plaintext);
                        assert!(cut < expected.len());
                        let vfs = InjectedVfs::default();
                        let mut coordinator =
                            CommitCoordinator::open_with_vfs(&cx, vfs.clone(), &dir, keys())
                                .await
                                .expect("open");
                        vfs.injection.lock().expect("injection lock").remaining = Some(cut);
                        let failed = commit_payload(&mut coordinator, &cx, &plaintext).await;
                        assert!(matches!(failed, Err(CommitError::Io(_))), "{failed:?}");
                        assert!(vfs.injection.lock().expect("injection lock").stopped);
                        let path = only_capsule_path(&dir);
                        assert_eq!(
                            std::fs::read(&path).expect("partial bytes"),
                            expected[..cut]
                        );
                        assert!(!coordinator.is_poisoned());
                        assert!(log_bytes(&dir).is_empty());
                        vfs.injection.lock().expect("injection lock").remaining = None;
                        if restart {
                            drop(coordinator);
                            coordinator = CommitCoordinator::open_with_vfs(&cx, vfs, &dir, keys())
                                .await
                                .expect("restart on the uncommitted prefix");
                        }
                        assert_eq!(
                            commit_payload(&mut coordinator, &cx, &plaintext)
                                .await
                                .expect("exact retry completes its prefix")
                                .commit_seq,
                            CommitSeq(1)
                        );
                        assert_eq!(std::fs::read(&path).expect("completed bytes"), expected);
                        drop(coordinator);
                        let recovered = CommitCoordinator::open(&cx, &dir, keys())
                            .await
                            .expect("reopen");
                        assert_eq!(recovered.chain().len(), 1);
                        assert_eq!(
                            recovered
                                .read_capsule(&cx, capsule_oid(1), &mut Vec::new())
                                .await
                                .expect("durable capsule"),
                            plaintext
                        );
                    },
                );
            }
        }
    }

    #[test]
    fn dropping_d1_after_a_partial_write_leaves_an_exactly_resumable_prefix() {
        let dir = scratch_dir("capsule-cancelled-prefix");
        under_lab(0x51_6100, move |cx| async move {
            let plaintext = capsule_bytes(1);
            let expected = encoded(&plaintext);
            let vfs = InjectedVfs::default();
            let mut coordinator = CommitCoordinator::open_with_vfs(&cx, vfs.clone(), &dir, keys())
                .await
                .expect("open");
            // The initial write and its resumed suffix can both be dropped.
            // Each retry must retain every accepted byte and resume at the
            // newly verified end, without treating any prefix as a commit.
            for (accepted, total) in [(11, 11), (13, 24)] {
                {
                    let mut injection = vfs.injection.lock().expect("injection lock");
                    injection.remaining = Some(accepted);
                    injection.park = true;
                    injection.stopped = false;
                }
                let mut pending = Box::pin(commit_payload(&mut coordinator, &cx, &plaintext));
                poll_fn(|task| {
                    assert!(pending.as_mut().poll(task).is_pending(), "D1 must suspend");
                    if vfs.injection.lock().expect("injection lock").stopped {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
                drop(pending);
                assert_eq!(
                    std::fs::read(only_capsule_path(&dir)).expect("cancelled prefix"),
                    expected[..total]
                );
                assert!(!coordinator.is_poisoned());
                assert!(log_bytes(&dir).is_empty());
            }
            let path = only_capsule_path(&dir);
            drop(coordinator);
            let mut recovered = CommitCoordinator::open(&cx, &dir, keys())
                .await
                .expect("restart");
            assert_eq!(
                commit_payload(&mut recovered, &cx, &plaintext)
                    .await
                    .expect("retry cancelled write")
                    .commit_seq,
                CommitSeq(1)
            );
            assert_eq!(std::fs::read(&path).expect("completed capsule"), expected);
        });
    }

    #[test]
    fn a_changed_prefix_and_an_overlong_capsule_are_never_completed() {
        for overlong in [false, true] {
            let dir = scratch_dir(&format!("capsule-invalid-prefix-{overlong}"));
            under_lab(0x51_6200 + u64::from(overlong), move |cx| async move {
                let plaintext = capsule_bytes(1);
                let expected = encoded(&plaintext);
                let mut coordinator = CommitCoordinator::open(&cx, &dir, keys())
                    .await
                    .expect("open");
                let path = dir
                    .join(CAPSULE_DIR)
                    .join(format!("{}.capsule", hex_oid(capsule_oid(1))));
                let mut sentinel = if overlong {
                    expected
                } else {
                    expected[..17].to_vec()
                };
                if overlong {
                    sentinel.push(0xa5);
                } else {
                    sentinel[16] ^= 0x80;
                }
                std::fs::write(&path, &sentinel).expect("inject conflicting residue");
                assert!(matches!(
                    commit_payload(&mut coordinator, &cx, &plaintext).await,
                    Err(CommitError::CapsulePathConflict { .. })
                ));
                assert_eq!(std::fs::read(&path).expect("preserved bytes"), sentinel);
                assert!(log_bytes(&dir).is_empty());
                assert!(!coordinator.is_poisoned());
            });
        }
    }

    #[test]
    fn a_committed_nonempty_prefix_is_corruption_and_is_never_extended() {
        let dir = scratch_dir("referenced-nonempty-capsule-prefix");
        under_lab(0x51_6300, move |cx| async move {
            let plaintext = capsule_bytes(1);
            let expected = encoded(&plaintext);
            let mut coordinator = CommitCoordinator::open(&cx, &dir, keys())
                .await
                .expect("open");
            commit_payload(&mut coordinator, &cx, &plaintext)
                .await
                .expect("commit");
            drop(coordinator);
            let path = only_capsule_path(&dir);
            std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .expect("fault inode")
                .set_len(17)
                .expect("truncate committed capsule");
            let before_log = log_bytes(&dir);
            let mut recovered = CommitCoordinator::open(&cx, &dir, keys())
                .await
                .expect("reopen markers");
            assert!(matches!(
                commit_payload(&mut recovered, &cx, &plaintext).await,
                Err(CommitError::CapsulePathConflict { .. })
            ));
            assert_eq!(
                std::fs::read(&path).expect("preserved prefix"),
                expected[..17]
            );
            assert_eq!(log_bytes(&dir), before_log);
            assert_eq!(recovered.next_commit_seq(), Ok(CommitSeq(2)));
        });
    }

    fn hex_oid(oid: ObjectId) -> String {
        oid.0.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn a_replacement_between_inspection_and_writable_open_is_rechecked() {
        let dir = scratch_dir("capsule-prefix-replaced-before-repair");
        under_lab(0x51_6400, move |cx| async move {
            let plaintext = capsule_bytes(1);
            let expected = encoded(&plaintext);
            let vfs = InjectedVfs::default();
            let mut coordinator = CommitCoordinator::open_with_vfs(&cx, vfs.clone(), &dir, keys())
                .await
                .expect("open");
            let path = dir
                .join(CAPSULE_DIR)
                .join(format!("{}.capsule", hex_oid(capsule_oid(1))));
            std::fs::write(&path, &expected[..17]).expect("initial prefix");
            let mut sentinel = expected[..17].to_vec();
            sentinel[16] ^= 0x80;
            vfs.injection.lock().expect("injection lock").replacement = Some(sentinel.clone());
            assert!(matches!(
                commit_payload(&mut coordinator, &cx, &plaintext).await,
                Err(CommitError::CapsulePathConflict { .. })
            ));
            assert!(
                vfs.injection
                    .lock()
                    .expect("injection lock")
                    .replacement
                    .is_none(),
                "replacement must actually have occurred"
            );
            assert_eq!(std::fs::read(&path).expect("replacement bytes"), sentinel);
            assert_eq!(
                std::fs::read(path.with_extension("preserved-prefix")).expect("original inode"),
                expected[..17]
            );
            assert!(log_bytes(&dir).is_empty());
        });
    }

    #[cfg(unix)]
    #[test]
    fn a_hard_linked_incomplete_capsule_is_not_extended_through_an_alias() {
        let dir = scratch_dir("capsule-prefix-hard-link");
        under_lab(0x51_6500, move |cx| async move {
            let plaintext = capsule_bytes(1);
            let expected = encoded(&plaintext);
            let mut coordinator = CommitCoordinator::open(&cx, &dir, keys())
                .await
                .expect("open");
            let path = dir
                .join(CAPSULE_DIR)
                .join(format!("{}.capsule", hex_oid(capsule_oid(1))));
            let alias = dir.join("retained-inode");
            std::fs::write(&path, &expected[..17]).expect("initial prefix");
            std::fs::hard_link(&path, &alias).expect("inject a second link");
            assert!(matches!(
                commit_payload(&mut coordinator, &cx, &plaintext).await,
                Err(CommitError::CapsulePathConflict { .. })
            ));
            assert_eq!(
                std::fs::read(&path).expect("canonical prefix"),
                expected[..17]
            );
            assert_eq!(
                std::fs::read(&alias).expect("aliased prefix"),
                expected[..17]
            );
            assert!(log_bytes(&dir).is_empty());
        });
    }

    fn backup_template(bytes: &[u8]) -> Digest {
        let mut hasher = fgdb_crypto::Hasher::new();
        hasher.update(bytes);
        hasher.finalize()
    }

    async fn commit_archivable<V: Vfs>(
        coordinator: &mut CommitCoordinator<V>,
        cx: &CommitCx,
        payload: &[u8],
    ) -> MarkerRef {
        let previous = coordinator.chain().clone();
        coordinator
            .commit(cx, payload, |seq, oid| {
                let mut marker = marker_for(seq, oid, &previous);
                marker.effect_source = EffectSource::Local {
                    capsule_ref: oid,
                    logical_delta_template_digest: backup_template(payload),
                };
                marker
            })
            .await
            .expect("commit archivable history")
    }

    #[test]
    fn backup_destination_write_failure_preserves_the_live_source_and_allows_retry() {
        use fgdb_chronicle::commit::backup::HistoryBackupFailure;
        use fgdb_chronicle::commit::verify::HistoryVerificationError;
        use std::num::NonZeroU64;

        let source = scratch_dir("backup-destination-write-failure");
        under_lab(0xbac2, move |cx| async move {
            let vfs = InjectedVfs::default();
            let mut coordinator =
                CommitCoordinator::open_with_vfs(&cx, vfs.clone(), &source, keys())
                    .await
                    .unwrap();
            commit_archivable(&mut coordinator, &cx, &capsule_bytes(1)).await;
            let cut = (
                NonZeroU64::new(1).unwrap(),
                coordinator.chain().chain_value(),
            );
            let source_log = log_bytes(&source);
            let source_capsule = only_capsule_path(&source);
            let source_bytes = std::fs::read(&source_capsule).unwrap();
            let failed = source.with_extension("failed");
            vfs.injection.lock().unwrap().remaining = Some(11);
            let result = CommitCoordinator::backup_history_through_classified(
                &cx,
                &vfs,
                &source,
                &failed,
                &keys(),
                cut,
                backup_template,
            )
            .await;
            assert!(
                matches!(
                    &result,
                    Err(HistoryBackupFailure::Destination(
                        HistoryVerificationError::Marker(CommitError::Io(error))
                    )) if error.raw_os_error() == Some(28)
                ),
                "{result:?}"
            );
            assert!(vfs.injection.lock().unwrap().stopped);
            assert_eq!(
                std::fs::read(only_capsule_path(&failed)).unwrap(),
                source_bytes[..11]
            );
            assert!(!failed.join(COMMIT_LOG_NAME).exists());
            assert_eq!(log_bytes(&source), source_log);
            assert_eq!(std::fs::read(&source_capsule).unwrap(), source_bytes);
            assert_eq!(coordinator.chain().chain_value(), cut.1);
            assert!(!coordinator.is_poisoned());

            vfs.injection.lock().unwrap().remaining = None;
            assert_eq!(
                commit_archivable(&mut coordinator, &cx, &capsule_bytes(2))
                    .await
                    .commit_seq,
                CommitSeq(2)
            );
            let retry = source.with_extension("retry");
            let through = NonZeroU64::new(2).unwrap();
            let expected = coordinator.chain().chain_value();
            assert_eq!(
                CommitCoordinator::backup_history_through_classified(
                    &cx,
                    &vfs,
                    &source,
                    &retry,
                    &keys(),
                    (through, expected),
                    backup_template,
                )
                .await
                .unwrap(),
                expected
            );
            assert_eq!(
                CommitCoordinator::verify_history_through(
                    &cx,
                    &vfs,
                    &retry,
                    &keys(),
                    through,
                    backup_template,
                )
                .await
                .unwrap(),
                expected
            );
        });
    }

    #[test]
    fn dropping_a_partial_backup_write_leaves_the_source_usable_without_a_receipt() {
        use std::num::NonZeroU64;

        let source = scratch_dir("backup-dropped-destination-write");
        under_lab(0xbac3, move |cx| async move {
            let vfs = InjectedVfs::default();
            let mut coordinator =
                CommitCoordinator::open_with_vfs(&cx, vfs.clone(), &source, keys())
                    .await
                    .unwrap();
            commit_archivable(&mut coordinator, &cx, &capsule_bytes(1)).await;
            let cut = (
                NonZeroU64::new(1).unwrap(),
                coordinator.chain().chain_value(),
            );
            let source_log = log_bytes(&source);
            let source_capsule = only_capsule_path(&source);
            let source_bytes = std::fs::read(&source_capsule).unwrap();
            let destination = source.with_extension("interrupted");
            {
                let mut injection = vfs.injection.lock().unwrap();
                injection.remaining = Some(11);
                injection.park = true;
            }
            let capsule_keys = keys();
            let mut pending = Box::pin(CommitCoordinator::backup_history_through_classified(
                &cx,
                &vfs,
                &source,
                &destination,
                &capsule_keys,
                cut,
                backup_template,
            ));
            poll_fn(|task| {
                assert!(pending.as_mut().poll(task).is_pending());
                if vfs.injection.lock().unwrap().stopped {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            drop(pending);
            assert!(!destination.join(COMMIT_LOG_NAME).exists());
            assert_eq!(
                std::fs::read(only_capsule_path(&destination)).unwrap(),
                source_bytes[..11]
            );
            assert_eq!(log_bytes(&source), source_log);
            assert_eq!(std::fs::read(&source_capsule).unwrap(), source_bytes);
            assert!(!coordinator.is_poisoned());
            {
                let mut injection = vfs.injection.lock().unwrap();
                injection.remaining = None;
                injection.park = false;
            }
            assert_eq!(
                commit_archivable(&mut coordinator, &cx, &capsule_bytes(2))
                    .await
                    .commit_seq,
                CommitSeq(2)
            );
            let retry = source.with_extension("retry");
            let expected = coordinator.chain().chain_value();
            assert_eq!(
                CommitCoordinator::backup_history_through_classified(
                    &cx,
                    &vfs,
                    &source,
                    &retry,
                    &keys(),
                    (NonZeroU64::new(2).unwrap(), expected),
                    backup_template,
                )
                .await
                .unwrap(),
                expected
            );
        });
    }

    #[test]
    fn backup_source_capsule_damage_has_a_source_classification_and_no_public_journal() {
        use fgdb_chronicle::commit::backup::HistoryBackupFailure;
        use fgdb_chronicle::commit::verify::HistoryVerificationError;
        use std::num::NonZeroU64;

        let source = scratch_dir("backup-source-capsule-damage");
        under_lab(0xbac4, move |cx| async move {
            let mut coordinator = CommitCoordinator::open(&cx, &source, keys()).await.unwrap();
            commit_archivable(&mut coordinator, &cx, &capsule_bytes(1)).await;
            let source_log = log_bytes(&source);
            let hash = coordinator.chain().chain_value();
            let source_capsule = only_capsule_path(&source);
            std::fs::write(&source_capsule, b"unrecoverable source fixture").unwrap();
            let destination = source.with_extension("failed");
            let result = CommitCoordinator::backup_history_through_classified(
                &cx,
                &UnixVfs::new(),
                &source,
                &destination,
                &keys(),
                (NonZeroU64::new(1).unwrap(), hash),
                backup_template,
            )
            .await;
            assert!(
                matches!(
                    result,
                    Err(HistoryBackupFailure::Source(
                        HistoryVerificationError::Capsule {
                            commit_seq: CommitSeq(1),
                            ..
                        }
                    ))
                ),
                "{result:?}"
            );
            assert!(!destination.join(COMMIT_LOG_NAME).exists());
            assert_eq!(log_bytes(&source), source_log);
            assert_eq!(
                std::fs::read(source_capsule).unwrap(),
                b"unrecoverable source fixture"
            );
        });
    }

    #[test]
    fn backup_duplicate_destination_capsule_damage_is_never_a_source_failure() {
        use fgdb_chronicle::commit::backup::HistoryBackupFailure;
        use fgdb_chronicle::commit::verify::HistoryVerificationError;
        use std::num::NonZeroU64;

        let source = scratch_dir("backup-duplicate-destination-damage");
        under_lab(0xbac5, move |cx| async move {
            let mut coordinator = CommitCoordinator::open(&cx, &source, keys()).await.unwrap();
            let payload = capsule_bytes(1);
            commit_archivable(&mut coordinator, &cx, &payload).await;
            commit_archivable(&mut coordinator, &cx, &payload).await;
            let source_log = log_bytes(&source);
            let source_capsule = only_capsule_path(&source);
            let source_bytes = std::fs::read(&source_capsule).unwrap();
            let vfs = InjectedVfs::default();
            {
                let mut injection = vfs.injection.lock().unwrap();
                // First source read + destination create; second source read
                // + refused create; then the existing destination read.
                injection.replacement_on_open = Some(5);
                injection.replacement = Some(b"damaged destination duplicate".to_vec());
            }
            let destination = source.with_extension("failed");
            let result = CommitCoordinator::backup_history_through_classified(
                &cx,
                &vfs,
                &source,
                &destination,
                &keys(),
                (
                    NonZeroU64::new(2).unwrap(),
                    coordinator.chain().chain_value(),
                ),
                backup_template,
            )
            .await;
            assert!(
                matches!(
                    result,
                    Err(HistoryBackupFailure::Destination(
                        HistoryVerificationError::Capsule {
                            commit_seq: CommitSeq(2),
                            ..
                        }
                    ))
                ),
                "{result:?}"
            );
            assert!(vfs.injection.lock().unwrap().replacement.is_none());
            assert_eq!(
                std::fs::read(only_capsule_path(&destination)).unwrap(),
                b"damaged destination duplicate"
            );
            assert!(!destination.join(COMMIT_LOG_NAME).exists());
            assert_eq!(log_bytes(&source), source_log);
            assert_eq!(std::fs::read(source_capsule).unwrap(), source_bytes);
            assert!(!coordinator.is_poisoned());
            assert_eq!(
                commit_archivable(&mut coordinator, &cx, &capsule_bytes(2))
                    .await
                    .commit_seq,
                CommitSeq(3)
            );
        });
    }

    #[test]
    fn backup_independent_destination_readback_damage_is_not_a_source_failure() {
        use fgdb_chronicle::commit::backup::HistoryBackupFailure;
        use fgdb_chronicle::commit::verify::HistoryVerificationError;
        use std::num::NonZeroU64;

        let source = scratch_dir("backup-independent-destination-readback");
        under_lab(0xbac6, move |cx| async move {
            let mut coordinator = CommitCoordinator::open(&cx, &source, keys()).await.unwrap();
            commit_archivable(&mut coordinator, &cx, &capsule_bytes(1)).await;
            let source_log = log_bytes(&source);
            let source_capsule = only_capsule_path(&source);
            let source_bytes = std::fs::read(&source_capsule).unwrap();
            let vfs = InjectedVfs::default();
            {
                let mut injection = vfs.injection.lock().unwrap();
                // The copy reads its source and creates its destination.
                // The third open is the prepared archive's own readback.
                injection.replacement_on_open = Some(3);
                injection.replacement = Some(b"damaged independent archive readback".to_vec());
            }
            let destination = source.with_extension("failed");
            let result = CommitCoordinator::backup_history_through_classified(
                &cx,
                &vfs,
                &source,
                &destination,
                &keys(),
                (
                    NonZeroU64::new(1).unwrap(),
                    coordinator.chain().chain_value(),
                ),
                backup_template,
            )
            .await;
            assert!(
                matches!(
                    result,
                    Err(HistoryBackupFailure::Destination(
                        HistoryVerificationError::Capsule {
                            commit_seq: CommitSeq(1),
                            ..
                        }
                    ))
                ),
                "{result:?}"
            );
            assert!(vfs.injection.lock().unwrap().replacement.is_none());
            assert!(!destination.join(COMMIT_LOG_NAME).exists());
            assert_eq!(
                std::fs::read(only_capsule_path(&destination)).unwrap(),
                b"damaged independent archive readback"
            );
            assert_eq!(log_bytes(&source), source_log);
            assert_eq!(std::fs::read(source_capsule).unwrap(), source_bytes);
            assert!(!coordinator.is_poisoned());
            assert_eq!(
                commit_archivable(&mut coordinator, &cx, &capsule_bytes(2))
                    .await
                    .commit_seq,
                CommitSeq(2)
            );
        });
    }
}

/// A read-only observer scans the committed chain WITHOUT the writer lease and
/// without repairing anything (fgdb-xxxnb): beside a live coordinator, and
/// over a torn tail that is an append still in flight, it returns exactly the
/// complete entries and leaves every log byte in place. Only the next lease
/// holder repairs the tail, exactly as before.
#[test]
fn verify_history_authenticates_capsules_through_the_exact_cut_beside_a_writer() {
    use fgdb_chronicle::commit::verify::HistoryVerificationError as Failure;
    use std::num::NonZeroU64;

    fn template(bytes: &[u8]) -> Digest {
        let mut digest = fgdb_crypto::Hasher::new();
        digest.update(bytes);
        digest.finalize()
    }

    let dir = scratch_dir("verify-history-cut");
    under_lab(0x78_51, move |cx| async move {
        let cx = &cx;
        let vfs = UnixVfs::new();
        let keys = keys();
        let mut coordinator = CommitCoordinator::open(cx, &dir, keys.clone())
            .await
            .expect("open");
        let mut first_capsule = None;
        for seq in 1..=2 {
            let payload = capsule_bytes(seq);
            let value = template(&payload);
            let chain = coordinator.chain().clone();
            coordinator
                .commit(cx, &payload, |allocated, oid| {
                    let mut marker = marker_for(allocated, oid, &chain);
                    marker.effect_source = EffectSource::Local {
                        capsule_ref: oid,
                        logical_delta_template_digest: value,
                    };
                    marker
                })
                .await
                .expect("commit");
            if seq == 1 {
                first_capsule = Some(only_capsule_path(&dir));
            }
        }
        let verify = |cut| {
            CommitCoordinator::verify_history_through(
                cx,
                &vfs,
                &dir,
                &keys,
                NonZeroU64::new(cut).unwrap(),
                template,
            )
        };
        assert_eq!(verify(2).await.unwrap(), coordinator.chain().chain_value());
        assert!(matches!(
            verify(3).await,
            Err(Failure::Unreached {
                requested: CommitSeq(3),
                verified: CommitSeq(2),
            })
        ));

        let wrong_kind = CapsuleKeys::new(
            *keys.k_oid(),
            keys.namespace(),
            *keys.dek(),
            0x0275,
            CapsuleProfile::balanced(),
        );
        let rejected = CommitCoordinator::verify_history_through(
            cx,
            &vfs,
            &dir,
            &wrong_kind,
            NonZeroU64::MIN,
            template,
        )
        .await;
        assert!(matches!(
            rejected,
            Err(Failure::Capsule {
                commit_seq: CommitSeq(1),
                source: CommitError::Capsule(
                    fgdb_chronicle::capsule::CapsuleError::DescriptorMismatch(
                        fgdb_chronicle::identity::IdentityMismatch::ObjectKind {
                            expected: 0x0275,
                            actual: 0x0274
                        },
                    )
                ),
                ..
            })
        ));

        // Recovery of one damaged symbol suffices for verification. The
        // inspector leaves the damaged encoding exactly as it found it.
        let path = first_capsule.as_ref().unwrap();
        let mut damaged = std::fs::read(path).unwrap();
        // The V1 container ends with the last symbol record’s MAC, with no trailer.
        *damaged.last_mut().unwrap() ^= 1;
        std::fs::write(path, &damaged).unwrap();
        assert_eq!(verify(2).await.unwrap(), coordinator.chain().chain_value());
        assert_eq!(std::fs::read(path).unwrap(), damaged);

        // A valid capsule identity cannot satisfy a false template commitment.
        commit_ok(&mut coordinator, cx, 3).await;
        assert!(matches!(
            verify(3).await,
            Err(Failure::TemplateDigestMismatch {
                commit_seq: CommitSeq(3),
                ..
            })
        ));

        // Damage the third frame, then verify that the first two alone can
        // still be proved without truncating the source or opening a writer.
        let mut log = log_bytes(&dir);
        *log.last_mut().unwrap() ^= 0x80;
        write_log(&dir, &log);
        assert_eq!(
            verify(2).await.unwrap(),
            coordinator.chain().entries()[1].chain_hash
        );
        assert!(matches!(
            verify(3).await,
            Err(Failure::Marker(CommitError::CorruptLogEntry {
                commit_seq: 3,
            }))
        ));
        let path = first_capsule.unwrap();
        std::fs::write(&path, b"lost").unwrap();
        assert!(matches!(
            verify(2).await,
            Err(Failure::Capsule {
                commit_seq: CommitSeq(1),
                ..
            })
        ));
        // An acknowledged capsule was lost and an unrelated later frame is torn.
        // Resume using only the verified marker prefix and the selected payload.
        let marker = |index: usize| {
            let entry = &coordinator.chain().entries()[index];
            MarkerRef {
                commit_seq: CommitSeq(entry.marker.commit_seq),
                marker_oid: entry.marker_oid,
            }
        };
        let first = marker(0);
        let second = marker(1);
        let mut delivered = Vec::new();
        let hash = CommitCoordinator::visit_verified_history_range(
            cx, &vfs, &dir, &keys, (Some(first), second), template, |revision, bytes| {
                delivered.push((revision, bytes));
                Ok::<_, Failure>(())
            },
        ).await.unwrap();
        assert_eq!(hash.0, second.marker_oid.0);
        assert_eq!(delivered, [(second, capsule_bytes(2))]);
        for (after, end, success) in [
            (first, first, true),
            (second, first, false),
            (MarkerRef { marker_oid: ObjectId([0; 32]), ..first }, second, false),
            (first, MarkerRef { marker_oid: ObjectId([0; 32]), ..second }, false),
            (second, MarkerRef { marker_oid: ObjectId([0; 32]), ..second }, false),
        ] {
            let result = CommitCoordinator::visit_verified_history_range(
                cx, &vfs, &dir, &keys, (Some(after), end), template,
                |_, _| -> Result<(), Failure> { panic!("unexpected payload delivery") },
            ).await;
            assert_eq!(result.is_ok(), success);
        }
        assert_eq!(std::fs::read(path).unwrap(), b"lost");
        assert_eq!(log_bytes(&dir), log);
    });
}

#[test]
fn a_lease_free_scan_reads_committed_entries_and_never_repairs_a_torn_tail() {
    let dir = scratch_dir("lease-free-scan");
    under_lab(26, move |cx| async move {
        let cx = &cx;
        let mut coordinator = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("open");
        assert_prefix_summaries_match_history(cx, &dir, coordinator.chain()).await;
        commit_ok(&mut coordinator, cx, 1).await;
        commit_ok(&mut coordinator, cx, 2).await;
        let committed = log_bytes(&dir);
        // The live coordinator still holds the lease.
        let scanned = CommitCoordinator::scan_committed_chain(cx, &UnixVfs::new(), &dir)
            .await
            .expect("scan beside a live writer");
        assert_eq!(scanned.entries(), coordinator.chain().entries());
        assert_prefix_summaries_match_history(cx, &dir, &scanned).await;

        let chain_snapshot = coordinator.chain().clone();
        let crashed = coordinator
            .commit_with_crash(
                cx,
                &capsule_bytes(3),
                |seq, oid| marker_for(seq, oid, &chain_snapshot),
                Some(CrashPoint::AfterMarkerBeforeD2),
            )
            .await;
        assert!(crashed.is_err());
        let written = log_bytes(&dir).len();
        CommitCoordinator::<UnixVfs>::tear_log_tail_for_test(
            &dir,
            (written - committed.len()) as u64 - 4,
        )
        .expect("tear");
        let torn = log_bytes(&dir);
        assert_eq!(torn.len(), committed.len() + 4);

        let scanned = CommitCoordinator::scan_committed_chain(cx, &UnixVfs::new(), &dir)
            .await
            .expect("scan over a torn tail");
        let sequences: Vec<u64> = scanned
            .entries()
            .iter()
            .map(|entry| entry.marker.commit_seq)
            .collect();
        assert_eq!(sequences, vec![1, 2]);
        assert_prefix_summaries_match_history(cx, &dir, &scanned).await;
        assert_eq!(log_bytes(&dir), torn, "a read-only scan repairs nothing");

        drop(coordinator);
        let recovered = CommitCoordinator::open(cx, &dir, keys())
            .await
            .expect("the next lease holder repairs");
        assert_eq!(recovered.discarded_tail_bytes(), 4);
        assert_eq!(log_bytes(&dir), committed);
    });
}

#[test]
fn prefix_selection_refuses_complete_corruption_after_the_requested_checkpoint() {
    let dir = scratch_dir("prefix-summary-corrupt-suffix");
    under_lab(0x5052_4658, move |cx| async move {
        let (original, first_len) = three_commit_log(&dir, &cx).await;
        let second_body_len =
            u32::from_be_bytes(original[first_len + 4..first_len + 8].try_into().unwrap()) as usize;
        for damage in 0..5 {
            let mut bytes = original.clone();
            match damage {
                0 => bytes[first_len] ^= 0xff,
                1 => bytes[first_len + 4..first_len + 8].copy_from_slice(&u32::MAX.to_be_bytes()),
                2 => bytes[first_len + 8 + 16] = 0x7f,
                3 => bytes[first_len + 8 + second_body_len] ^= 1,
                4 => *bytes.last_mut().unwrap() ^= 1,
                _ => unreachable!(),
            }
            write_log(&dir, &bytes);
            let history_error = CommitCoordinator::scan_committed_chain(&cx, &UnixVfs::new(), &dir)
                .await
                .unwrap_err();
            let summary_error = CommitCoordinator::scan_committed_prefix(
                &cx,
                &UnixVfs::new(),
                &dir,
                CommitSeq::FIRST,
            )
            .await
            .unwrap_err();
            assert_eq!(history_error.to_string(), summary_error.to_string());
            assert!(
                match damage {
                    3 => matches!(summary_error, CommitError::ChainDiverged { commit_seq: 2 }),
                    4 => matches!(
                        summary_error,
                        CommitError::CorruptLogEntry { commit_seq: 3 }
                    ),
                    _ => matches!(
                        summary_error,
                        CommitError::CorruptLogEntry { commit_seq: 2 }
                    ),
                },
                "damage {damage}: {summary_error:?}"
            );
            assert_eq!(log_bytes(&dir), bytes, "read-only refusal repairs nothing");
        }
        write_log(&dir, &original);
        let history = CommitCoordinator::scan_committed_chain(&cx, &UnixVfs::new(), &dir)
            .await
            .unwrap();
        assert_prefix_summaries_match_history(&cx, &dir, &history).await;
    });
}

#[test]
fn identity_counter_regression_is_refused_before_d1_without_consuming_the_next_commit() {
    let dir = scratch_dir("identity-counter-refusal-before-d1");
    under_lab(0x4944_4431, move |cx| async move {
        let initial = IdentityCounters { vertex: 9, edge: 4 };
        let mut coordinator = CommitCoordinator::open(&cx, &dir, keys()).await.unwrap();
        let snapshot = coordinator.chain().clone();
        coordinator
            .commit(&cx, &capsule_bytes(1), |seq, oid| {
                marker_for(seq, oid, &snapshot).with_identity_counters(initial)
            })
            .await
            .unwrap();
        // A raw marker without counters cannot erase a committed floor.
        commit_ok(&mut coordinator, &cx, 2).await;
        let settled_bytes = log_bytes(&dir);
        let settled = coordinator.chain().clone();
        for (offered, kind, previous, found) in [
            (
                IdentityCounters { vertex: 8, edge: 8 },
                IdentityCounterKind::Vertex,
                9,
                8,
            ),
            (
                IdentityCounters {
                    vertex: 12,
                    edge: 3,
                },
                IdentityCounterKind::Edge,
                4,
                3,
            ),
        ] {
            let error = coordinator
                .commit(&cx, &capsule_bytes(3), |seq, oid| {
                    assert_eq!(seq, 3);
                    marker_for(seq, oid, &settled).with_identity_counters(offered)
                })
                .await
                .unwrap_err();
            assert!(matches!(
                error,
                CommitError::Chain(ChainError::IdentityCounterRegression {
                    kind: actual_kind,
                    previous: actual_previous,
                    found: actual_found,
                }) if (actual_kind, actual_previous, actual_found) == (kind, previous, found)
            ));
            assert_eq!(log_bytes(&dir), settled_bytes);
            assert_eq!(coordinator.chain().entries(), settled.entries());
            assert_eq!(coordinator.chain().identity_counters(), initial);
            assert_eq!(coordinator.chain().next_commit_seq(), Ok(CommitSeq(3)));
            assert!(!coordinator.capsule_exists(&cx, capsule_oid(3)).await);
            assert!(!coordinator.is_poisoned());
        }
        // A refused proposal does not spend either of its counters, including
        // the other kind that it offered to advance.
        let next = IdentityCounters { vertex: 9, edge: 5 };
        coordinator
            .commit(&cx, &capsule_bytes(3), |seq, oid| {
                marker_for(seq, oid, &settled).with_identity_counters(next)
            })
            .await
            .unwrap();
        commit_ok(&mut coordinator, &cx, 4).await;
        drop(coordinator);
        let recovered = CommitCoordinator::open(&cx, &dir, keys()).await.unwrap();
        assert_eq!(recovered.chain().identity_counters(), next);
        assert_eq!(recovered.chain().next_commit_seq(), Ok(CommitSeq(5)));
        assert_prefix_summaries_match_history(&cx, &dir, recovered.chain()).await;
    });
}

#[test]
fn identity_counter_regressions_in_hash_valid_logs_refuse_full_and_checkpoint_recovery() {
    let dir = scratch_dir("identity-counter-hash-valid-corruption");
    under_lab(0x4944_4348, move |cx| async move {
        let initial = IdentityCounters { vertex: 9, edge: 4 };
        let latest = IdentityCounters {
            vertex: 10,
            edge: 5,
        };
        let mut coordinator = CommitCoordinator::open(&cx, &dir, keys()).await.unwrap();
        for (at, counters) in [Some(initial), None, Some(latest), None]
            .into_iter()
            .enumerate()
        {
            let seq = at as u64 + 1;
            let snapshot = coordinator.chain().clone();
            coordinator
                .commit(&cx, &capsule_bytes(seq), |allocated, oid| {
                    assert_eq!(allocated, seq);
                    let marker = marker_for(allocated, oid, &snapshot);
                    match counters {
                        Some(value) => marker.with_identity_counters(value),
                        None => marker,
                    }
                })
                .await
                .unwrap();
        }
        let original = log_bytes(&dir);
        let entries = coordinator.chain().entries().to_vec();
        drop(coordinator);

        // Reframe an authenticated, complete log with one semantic defect.
        // Recompute every downstream hash and branch-head CAS so recovery
        // cannot reject the fixture merely for ordinary hash corruption.
        let encode_with_counters = |third_counters: IdentityCounters| {
            let mut bytes = Vec::new();
            let mut prior_hash = CHAIN_ORIGIN;
            let mut prior_head = None;
            for entry in &entries {
                let mut marker = entry.marker.clone();
                marker.head_updates[0].expected_previous = prior_head;
                if marker.commit_seq == 3 {
                    marker.identity_counters = Some(third_counters);
                }
                let body = marker.canonical_bytes().unwrap();
                let body_len = u32::try_from(body.len()).unwrap().to_be_bytes();
                let hash = marker.chain_hash(prior_hash).unwrap();
                bytes.extend_from_slice(&ENTRY_MAGIC);
                bytes.extend_from_slice(&body_len);
                bytes.extend_from_slice(&body);
                bytes.extend_from_slice(&hash.0);
                bytes.extend_from_slice(&body_len);
                bytes.extend_from_slice(b"FGE3");
                prior_hash = hash;
                prior_head = Some(MarkerRef {
                    marker_oid: ObjectId(hash.0),
                    commit_seq: CommitSeq(marker.commit_seq),
                });
            }
            bytes
        };
        assert_eq!(encode_with_counters(latest), original);
        for counters in [
            IdentityCounters { vertex: 8, edge: 5 },
            IdentityCounters {
                vertex: 10,
                edge: 3,
            },
        ] {
            let bytes = encode_with_counters(counters);
            write_log(&dir, &bytes);
            assert!(matches!(
                CommitCoordinator::scan_committed_chain(&cx, &UnixVfs::new(), &dir).await,
                Err(CommitError::CorruptLogEntry { commit_seq: 3 })
            ));
            assert!(
                matches!(
                    CommitCoordinator::scan_committed_prefix(
                        &cx,
                        &UnixVfs::new(),
                        &dir,
                        CommitSeq::FIRST
                    )
                    .await,
                    Err(CommitError::CorruptLogEntry { commit_seq: 3 })
                ),
                "an earlier checkpoint cannot excuse a corrupt committed suffix"
            );
            assert!(matches!(
                CommitCoordinator::open(&cx, &dir, keys()).await,
                Err(CommitError::CorruptLogEntry { commit_seq: 3 })
            ));
            assert_eq!(
                log_bytes(&dir),
                bytes,
                "complete corrupt markers are not a torn tail"
            );
        }
        write_log(&dir, &original);
        let recovered = CommitCoordinator::open(&cx, &dir, keys()).await.unwrap();
        assert_eq!(recovered.chain().identity_counters(), latest);
        assert_eq!(recovered.chain().entries(), entries);
        assert_prefix_summaries_match_history(&cx, &dir, recovered.chain()).await;
        assert_eq!(log_bytes(&dir), original);
    });
}

#[test]
fn supplied_predecessor_and_commit_hlc_refusals_happen_before_d1() {
    let dir = scratch_dir("marker-integrity-pre-d1");
    under_lab(0x4d49_4431, move |cx| async move {
        let mut coordinator = CommitCoordinator::open(&cx, &dir, keys()).await.unwrap();
        commit_ok(&mut coordinator, &cx, 1).await;
        commit_ok(&mut coordinator, &cx, 2).await;
        let settled = coordinator.chain().clone();
        let settled_bytes = log_bytes(&dir);
        let tail = &settled.entries()[1];
        let previous = MarkerRef {
            marker_oid: tail.marker_oid,
            commit_seq: CommitSeq(2),
        };
        let wrong_oid = MarkerRef {
            marker_oid: ObjectId([0xf3; 32]),
            ..previous
        };
        let wrong_seq = MarkerRef {
            commit_seq: CommitSeq(1),
            ..previous
        };
        for (prev_global, commit_hlc, expected) in [
            (
                Some(wrong_oid),
                1_003,
                ChainError::GlobalPredecessorMismatch(Box::new(GlobalPredecessorMismatch {
                    expected: Some(previous),
                    found: wrong_oid,
                })),
            ),
            (
                Some(wrong_seq),
                1_003,
                ChainError::GlobalPredecessorMismatch(Box::new(GlobalPredecessorMismatch {
                    expected: Some(previous),
                    found: wrong_seq,
                })),
            ),
            (
                Some(previous),
                1_002,
                ChainError::NonMonotonicCommitHlc {
                    previous: 1_002,
                    found: 1_002,
                },
            ),
            (
                None,
                0,
                ChainError::NonMonotonicCommitHlc {
                    previous: 1_002,
                    found: 0,
                },
            ),
        ] {
            let error = coordinator
                .commit(&cx, &capsule_bytes(3), |seq, oid| {
                    assert_eq!(seq, 3);
                    let mut marker =
                        marker_for(seq, oid, &settled).with_identity_counters(IdentityCounters {
                            vertex: 100,
                            edge: 100,
                        });
                    marker.prev_global = prev_global;
                    marker.commit_hlc = commit_hlc;
                    marker
                })
                .await
                .unwrap_err();
            assert!(matches!(error, CommitError::Chain(actual) if actual == expected));
            assert_eq!(log_bytes(&dir), settled_bytes);
            assert_eq!(coordinator.chain().entries(), settled.entries());
            assert_eq!(
                coordinator.chain().identity_counters(),
                IdentityCounters::default()
            );
            assert_eq!(
                coordinator.chain().head(GraphId(1), BranchId(1)),
                Some(previous)
            );
            assert_eq!(coordinator.next_commit_seq(), Ok(CommitSeq(3)));
            assert!(!coordinator.capsule_exists(&cx, capsule_oid(3)).await);
            assert_eq!(capsule_file_count(&dir), 2);
            assert!(!coordinator.is_poisoned());
        }
        coordinator
            .commit(&cx, &capsule_bytes(3), |seq, oid| {
                let mut marker = marker_for(seq, oid, &settled);
                marker.prev_global = Some(previous);
                marker
            })
            .await
            .unwrap();
        // The ordinary producer's absent predecessor is still lawful after a
        // supplied link, and both forms survive actual durable recovery.
        commit_ok(&mut coordinator, &cx, 4).await;
        let accepted = coordinator.chain().entries().to_vec();
        drop(coordinator);
        let recovered = CommitCoordinator::open(&cx, &dir, keys()).await.unwrap();
        assert_eq!(recovered.chain().entries(), accepted);
        assert_prefix_summaries_match_history(&cx, &dir, recovered.chain()).await;
    });
}

#[test]
fn commit_hlc_exhaustion_survives_reopen_and_refuses_before_d1() {
    let dir = scratch_dir("commit-hlc-exhaustion");
    under_lab(0x484c_4358, move |cx| async move {
        let mut coordinator = CommitCoordinator::open(&cx, &dir, keys()).await.unwrap();
        let empty = coordinator.chain().clone();
        coordinator
            .commit(&cx, &capsule_bytes(1), |seq, oid| {
                let mut marker = marker_for(seq, oid, &empty);
                marker.commit_hlc = u64::MAX;
                marker
            })
            .await
            .unwrap();
        let accepted = coordinator.chain().entries().to_vec();
        let settled_bytes = log_bytes(&dir);
        for _ in 0..2 {
            let snapshot = coordinator.chain().clone();
            let error = coordinator
                .commit(&cx, &capsule_bytes(2), |seq, oid| {
                    marker_for(seq, oid, &snapshot)
                })
                .await
                .unwrap_err();
            assert!(matches!(
                error,
                CommitError::Chain(ChainError::CommitHlcExhausted { frontier: u64::MAX })
            ));
            assert_eq!(coordinator.chain().entries(), accepted);
            assert_eq!(coordinator.next_commit_seq(), Ok(CommitSeq(2)));
            assert_eq!(log_bytes(&dir), settled_bytes);
            assert!(!coordinator.capsule_exists(&cx, capsule_oid(2)).await);
            assert!(!coordinator.is_poisoned());
            drop(coordinator);
            coordinator = CommitCoordinator::open(&cx, &dir, keys()).await.unwrap();
        }
        assert_eq!(coordinator.chain().entries(), accepted);
        assert_prefix_summaries_match_history(&cx, &dir, coordinator.chain()).await;
    });
}

#[test]
fn hash_valid_predecessor_and_clock_corruption_refuses_full_and_checkpoint_recovery() {
    let dir = scratch_dir("marker-integrity-rehashed-corruption");
    under_lab(0x4d49_4348, move |cx| async move {
        let mut coordinator = CommitCoordinator::open(&cx, &dir, keys()).await.unwrap();
        for seq in 1..=4 {
            let snapshot = coordinator.chain().clone();
            coordinator
                .commit(&cx, &capsule_bytes(seq), |allocated, oid| {
                    assert_eq!(allocated, seq);
                    let mut marker = marker_for(seq, oid, &snapshot);
                    if seq >= 3 {
                        marker.prev_global = snapshot.entries().last().map(|last| MarkerRef {
                            marker_oid: last.marker_oid,
                            commit_seq: CommitSeq(last.marker.commit_seq),
                        });
                    }
                    marker
                })
                .await
                .unwrap();
        }
        let original = log_bytes(&dir);
        let entries = coordinator.chain().entries().to_vec();
        drop(coordinator);
        let reference = |index: usize| MarkerRef {
            marker_oid: entries[index].marker_oid,
            commit_seq: CommitSeq(entries[index].marker.commit_seq),
        };

        // Rewrite every downstream hash, branch CAS and supplied predecessor.
        // Only the selected semantic defect remains: ordinary hash damage or
        // a stale dependent reference must not make these cases pass.
        let encode = |target: u64, predecessor: Option<MarkerRef>, hlc: Option<u64>| {
            let mut bytes = Vec::new();
            let mut prior_hash = CHAIN_ORIGIN;
            let mut prior = None;
            for entry in &entries {
                let mut marker = entry.marker.clone();
                marker.head_updates[0].expected_previous = prior;
                if marker.prev_global.is_some() {
                    marker.prev_global = prior;
                }
                if marker.commit_seq == target {
                    if let Some(predecessor) = predecessor {
                        marker.prev_global = Some(predecessor);
                    }
                    if let Some(hlc) = hlc {
                        marker.commit_hlc = hlc;
                    }
                }
                let body = marker.canonical_bytes().unwrap();
                let body_len = u32::try_from(body.len()).unwrap().to_be_bytes();
                let hash = marker.chain_hash(prior_hash).unwrap();
                bytes.extend_from_slice(&ENTRY_MAGIC);
                bytes.extend_from_slice(&body_len);
                bytes.extend_from_slice(&body);
                bytes.extend_from_slice(&hash.0);
                bytes.extend_from_slice(&body_len);
                bytes.extend_from_slice(b"FGE3");
                prior_hash = hash;
                prior = Some(MarkerRef {
                    marker_oid: ObjectId(hash.0),
                    commit_seq: CommitSeq(marker.commit_seq),
                });
            }
            bytes
        };
        assert_eq!(encode(0, None, None), original);
        for (target, refused_at, predecessor, hlc) in [
            (1, 1, Some(reference(0)), None),
            (
                3,
                3,
                Some(MarkerRef {
                    marker_oid: ObjectId([0xf4; 32]),
                    ..reference(1)
                }),
                None,
            ),
            (
                3,
                3,
                Some(MarkerRef {
                    commit_seq: CommitSeq(1),
                    ..reference(1)
                }),
                None,
            ),
            (3, 3, Some(reference(0)), None),
            (3, 3, Some(reference(2)), None),
            (3, 3, Some(reference(3)), None),
            (1, 1, None, Some(0)),
            (3, 3, None, Some(1_001)),
            (3, 3, None, Some(1_002)),
            // The second marker may consume the final instant. Its otherwise
            // valid successor then fails at 3, with all links rehashed above.
            (2, 3, None, Some(u64::MAX)),
        ] {
            let bytes = encode(target, predecessor, hlc);
            write_log(&dir, &bytes);
            assert!(matches!(
                CommitCoordinator::scan_committed_chain(&cx, &UnixVfs::new(), &dir).await,
                Err(CommitError::CorruptLogEntry { commit_seq }) if commit_seq == refused_at
            ));
            for requested in [CommitSeq::ORIGIN, CommitSeq::FIRST, CommitSeq(4)] {
                assert!(matches!(
                    CommitCoordinator::scan_committed_prefix(&cx, &UnixVfs::new(), &dir, requested).await,
                    Err(CommitError::CorruptLogEntry { commit_seq }) if commit_seq == refused_at
                ));
            }
            assert!(matches!(
                CommitCoordinator::open(&cx, &dir, keys()).await,
                Err(CommitError::CorruptLogEntry { commit_seq }) if commit_seq == refused_at
            ));
            assert_eq!(
                log_bytes(&dir),
                bytes,
                "complete corruption is never truncated as a tail"
            );
        }
        write_log(&dir, &original);
        let recovered = CommitCoordinator::open(&cx, &dir, keys()).await.unwrap();
        assert_eq!(recovered.chain().entries(), entries);
        assert_prefix_summaries_match_history(&cx, &dir, recovered.chain()).await;
        assert_eq!(log_bytes(&dir), original);
    });
}

#[test]
fn a_cancelled_read_only_scan_returns_no_checkpoint_or_history_and_writes_nothing() {
    let dir = scratch_dir("prefix-summary-cancelled");
    let ((), report) = run_async_under_lab(0x5052_4341, move |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let (bytes, _) = three_commit_log(&dir, &contexts.commit()).await;
        let mut child = root
            .spawn(move |child| async move {
                let contexts = PurposeContexts::narrow_runtime_root(&child);
                child.set_cancel_reason(asupersync::CancelReason::user("prefix scan cancelled"));
                let summary = CommitCoordinator::scan_committed_prefix(
                    &contexts.commit(),
                    &UnixVfs::new(),
                    &dir,
                    CommitSeq::FIRST,
                )
                .await;
                assert!(matches!(
                    summary,
                    Err(CommitError::Io(ref error)) if error.kind() == std::io::ErrorKind::Interrupted
                ));
                let history =
                    CommitCoordinator::scan_committed_chain(&contexts.commit(), &UnixVfs::new(), &dir)
                        .await;
                assert!(matches!(
                    history,
                    Err(CommitError::Io(ref error)) if error.kind() == std::io::ErrorKind::Interrupted
                ));
                assert_eq!(log_bytes(&dir), bytes);
            })
            .expect("spawn cancellable reader");
        assert_eq!(child.join(&root).await, Ok(()));
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn pinned_history_backup_publishes_only_the_verified_cut_and_never_overwrites() {
    use std::num::NonZeroU64;
    fn template(bytes: &[u8]) -> Digest {
        let mut hasher = fgdb_crypto::Hasher::new();
        hasher.update(bytes);
        hasher.finalize()
    }

    let parent = scratch_dir("pinned-history-backup");
    let source = parent.join("source");
    std::fs::create_dir(&source).unwrap();
    under_lab(0xbac1, move |cx| async move {
        let vfs = UnixVfs::new();
        let keys = keys();
        let mut coordinator = CommitCoordinator::open(&cx, &source, keys.clone())
            .await
            .unwrap();
        let mut cuts = Vec::new();
        for id in [1, 1, 3] {
            let payload = capsule_bytes(id);
            let chain = coordinator.chain().clone();
            coordinator
                .commit(&cx, &payload, |seq, oid| {
                    let mut marker = marker_for(seq, oid, &chain);
                    marker.effect_source = EffectSource::Local {
                        capsule_ref: oid,
                        logical_delta_template_digest: template(&payload),
                    };
                    marker
                })
                .await
                .unwrap();
            cuts.push((coordinator.chain().chain_value(), log_bytes(&source)));
        }
        let seq = NonZeroU64::new(2).unwrap();
        let archive = parent.join("archive");
        macro_rules! backup {
            ($dest:expr, $hash:expr) => {
                CommitCoordinator::backup_history_through(
                    &cx,
                    &vfs,
                    &source,
                    $dest,
                    &keys,
                    (seq, $hash),
                    template,
                )
            };
        }
        assert_eq!(backup!(&archive, cuts[1].0).await.unwrap(), cuts[1].0);
        assert_eq!(
            std::fs::read(archive.join(COMMIT_LOG_NAME)).unwrap(),
            cuts[1].1
        );
        assert_eq!(
            std::fs::read_dir(archive.join(CAPSULE_DIR))
                .unwrap()
                .count(),
            1
        );
        let failed = parent.join("wrong-cut");
        assert!(backup!(&failed, cuts[2].0).await.is_err());
        assert!(!failed.join(COMMIT_LOG_NAME).exists());
        assert!(backup!(&source.join("nested"), cuts[1].0).await.is_err());
        assert!(!source.join("nested").exists());
        assert!(backup!(&archive, cuts[2].0).await.is_err());
        assert_eq!(log_bytes(&source), cuts[2].1);
        #[cfg(unix)]
        {
            let linked = parent.join("linked-journal");
            std::fs::create_dir(&linked).unwrap();
            std::os::unix::fs::symlink(source.join(COMMIT_LOG_NAME), linked.join(COMMIT_LOG_NAME))
                .unwrap();
            let refused = parent.join("from-link");
            assert!(
                CommitCoordinator::backup_history_through(
                    &cx,
                    &vfs,
                    &linked,
                    &refused,
                    &keys,
                    (seq, cuts[1].0),
                    template
                )
                .await
                .is_err()
            );
            assert!(!refused.exists());
        }
        let name = only_capsule_path(&archive).file_name().unwrap().to_owned();
        std::fs::write(source.join(CAPSULE_DIR).join(name), b"unrecoverable").unwrap();
        let broken = parent.join("broken");
        assert!(backup!(&broken, cuts[1].0).await.is_err());
        assert!(!broken.join(COMMIT_LOG_NAME).exists());
        assert_eq!(
            CommitCoordinator::verify_history_through(&cx, &vfs, &archive, &keys, seq, template)
                .await
                .unwrap(),
            cuts[1].0
        );
    });
}
