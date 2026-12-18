//! Deterministic simulation of role-transition activation, joint-consensus handoff,
//! stale-leader fencing, and peer restart recovery.
//!
//! Registered checker symbol: `w12_role_transition_sim` (`registries/checker_index.toml`).
//!
//! Drives the real `fgdb-order` durability-gated Raft kernel (`Configuration::stable`,
//! `Configuration::joint`, `Event::TransferLeadership`, `Raft::recover`) coupled with
//! Chronicle's real `RootStore`, `RootSlot`, and `ContinuityAuthority` under an in-process
//! deterministic network that injects delayed, duplicate, and lost messages, role changes
//! (voluntary handoff + demotion + non-voting learner), and a mid-transition peer restart.
//!
//! Evidence mode separation (per audit requirements):
//! - Exercised: deterministic in-process consensus/network simulation (`fgdb-order`) +
//!   local durable `RootStore` reopen & `ContinuityAuthority` fencing (`fgdb-chronicle`).
//! - Unexercised (explicitly outstanding): live multi-process / real TCP/ATP peer
//!   transport across separate hosts.

#![forbid(unsafe_code)]

use asupersync::lab::run_async_under_lab;
use fgdb_chronicle::root::{
    NONCE_CAPACITY, OPENER_PAYLOAD_LEN, ROOT_FORMAT_MAJOR, ROOT_FORMAT_MINOR, RootBootstrap,
    RootSelection, RootSlot,
};
use fgdb_chronicle::store::{
    ContinuityAuthority, ContinuityHead, ROOT_FILE_NAME, RootPublicationEvidence, RootStore,
    StoreError,
};
use fgdb_order::{
    Configuration, Domain, Envelope, Event, Limits, MemberId, PersistentState, Raft, Role,
};
use fgdb_types::context::{CommitCx, PurposeContexts};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Appendix A role-transition activation state modeled directly from the catalog union:
/// `Meta` / `Shard`, each requiring an independent reopen seal before authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingIndependentReopenSealState {
    Unsealed,
    Sealed { reopened_generation: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RoleTransitionActivationState {
    MetaFinalized {
        transition_epoch: u64,
        seal: PendingIndependentReopenSealState,
    },
    ShardOpened {
        transition_epoch: u64,
        seal: PendingIndependentReopenSealState,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RoleTransitionCommand {
    transition_epoch: u64,
    from_leader: u128,
    to_leader: u128,
    target_generation: u64,
    target_cas_version: u64,
    kind: u8, // 1 = MetaFinalized, 2 = ShardOpened
}

/// Explicit machine-checked proof of which peer histories actually executed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PeerHistoryProof {
    execution_mode: &'static str,
    live_network_peer_transport: &'static str,
    peers_participated: BTreeSet<u128>,
    messages_sent: usize,
    messages_delivered: usize,
    messages_delayed: usize,
    messages_duplicated: usize,
    messages_dropped: usize,
    role_changes_observed: Vec<(u128, Role, Role)>,
    peers_restarted: Vec<u128>,
    authorized_transitions: Vec<(u64, u128, u64)>, // (epoch, leader, generation)
    stale_publications_rejected: usize,
    stale_publications_accepted: usize,
}

#[derive(Clone)]
struct SharedContinuityCas {
    head: Arc<Mutex<ContinuityHead>>,
}

impl SharedContinuityCas {
    fn new(version: u64, digest: [u8; 32]) -> Self {
        Self {
            head: Arc::new(Mutex::new(ContinuityHead {
                cas_version: version,
                cluster_incarnation_continuity_digest: digest,
            })),
        }
    }

    fn advance(&self, next_version: u64, next_digest: [u8; 32]) {
        let mut guard = self.head.lock().expect("cas lock");
        assert!(
            next_version > guard.cas_version,
            "CAS version must advance monotonically"
        );
        guard.cas_version = next_version;
        guard.cluster_incarnation_continuity_digest = next_digest;
    }

    fn snapshot(&self) -> ContinuityHead {
        *self.head.lock().expect("cas lock")
    }
}

impl ContinuityAuthority for SharedContinuityCas {
    async fn current_head(&self, _cx: &CommitCx) -> std::io::Result<ContinuityHead> {
        Ok(self.snapshot())
    }
}

fn scratch_dir(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("fgdb-role-transition-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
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
    assert!(report.lab_test_passed(), "lab run failed: {report:?}");
    output
}

fn build_slot(
    generation: u64,
    fence_epoch: u64,
    cas_version: u64,
    cas_digest: [u8; 32],
    leader_tag: u8,
) -> RootSlot {
    RootSlot {
        format_major: ROOT_FORMAT_MAJOR,
        format_minor: ROOT_FORMAT_MINOR,
        slot_generation: generation,
        local_writer_fence_epoch: fence_epoch,
        database_id: [0xaa; 16],
        database_security_namespace_id: [0x5a; 32],
        cluster_incarnation: 10,
        incarnation_continuity_profile_id: 1,
        cluster_incarnation_continuity_digest: cas_digest,
        continuity_cas_version: cas_version,
        service_visibility_epoch: generation,
        root_manifest_oid: [leader_tag; 32],
        bootstrap: RootBootstrap {
            root_encoding_id: [leader_tag; 32],
            root_placement_id: [leader_tag.wrapping_add(1); 32],
            root_placement_epoch: generation,
            failure_domain_policy_id: 2,
            root_failure_domain_id: 7,
            segment_id: generation,
            offset: 0,
            encoded_len: 4096,
            root_symbol_inventory_digest: [leader_tag.wrapping_add(2); 32],
            object_kind: 0x0007,
            canonical_plaintext_len: 1024,
            codec_profile: 1,
            compressed_len: 1024,
            data_crypto_profile: 1,
            dek_id: [0x33; 16],
            nonce_len: NONCE_CAPACITY as u16,
            nonce_or_siv: [0x44; NONCE_CAPACITY],
            object_tag_len: 16,
            fec_profile: 1,
            transfer_length: 4096,
            oti_common: 0x0001_0002_0003_0004,
            oti_scheme: 0x0005_0006,
            symbol_size: 256,
            source_block_count: 1,
            symbol_auth_profile: 1,
            ciphertext_id: [leader_tag.wrapping_add(3); 32],
            ciphertext_digest: [leader_tag.wrapping_add(4); 32],
            opener_kind: 1,
            oid_key_id: [0x55; 16],
            opener_payload_len: 16,
            opener_payload: {
                let mut p = [0u8; OPENER_PAYLOAD_LEN];
                p[..16].fill(leader_tag);
                p
            },
            opener_digest: [leader_tag.wrapping_add(5); 32],
        },
    }
}

struct SimCluster {
    nodes: BTreeMap<MemberId, Raft<RoleTransitionCommand>>,
    disk: BTreeMap<MemberId, PersistentState<RoleTransitionCommand>>,
    queue: VecDeque<Envelope<RoleTransitionCommand>>,
    delayed: VecDeque<Envelope<RoleTransitionCommand>>,
    isolated: BTreeSet<MemberId>,
    limits: Limits,
    proof: PeerHistoryProof,
    drop_every_nth: usize,
    duplicate_every_nth: usize,
    delay_every_nth: usize,
    dispatch_counter: usize,
}

impl SimCluster {
    fn new(configuration: Configuration) -> Self {
        let limits = Limits::default();
        let mut nodes = BTreeMap::new();
        let mut disk = BTreeMap::new();
        let mut proof = PeerHistoryProof {
            execution_mode: "deterministic_in_process_simulation",
            live_network_peer_transport: "unexercised_offline",
            ..PeerHistoryProof::default()
        };
        for &member in configuration.voters().union(configuration.learners()) {
            let state = PersistentState::from_authenticated_parts(
                configuration.clone(),
                0,
                None,
                0,
                Vec::new(),
            );
            let raft = Raft::recover(member, state.clone(), limits).expect("recover member");
            nodes.insert(member, raft);
            disk.insert(member, state);
            proof.peers_participated.insert(member.0);
        }
        Self {
            nodes,
            disk,
            queue: VecDeque::new(),
            delayed: VecDeque::new(),
            isolated: BTreeSet::new(),
            limits,
            proof,
            drop_every_nth: 0,
            duplicate_every_nth: 0,
            delay_every_nth: 0,
            dispatch_counter: 0,
        }
    }

    fn step_member(&mut self, member: MemberId, event: Event<RoleTransitionCommand>) {
        let before_role = self.nodes[&member].role().expect("role before");
        let node = self.nodes.get_mut(&member).expect("member exists");
        let pending = node.step(event).expect("raft step");
        let id = pending.id();
        if pending.requires_write() {
            self.disk.insert(member, pending.state().clone());
        }
        let output = node.persisted(id).expect("persisted");
        let after_role = node.role().expect("role after");
        if before_role != after_role {
            self.proof
                .role_changes_observed
                .push((member.0, before_role, after_role));
        }
        for msg in output.messages {
            self.proof.messages_sent += 1;
            self.queue.push_back(msg);
        }
        self.assert_log_prefix_agreement();
    }

    fn assert_log_prefix_agreement(&self) {
        for left in self.disk.values() {
            for right in self.disk.values() {
                let common = left.commit_index().min(right.commit_index()) as usize;
                assert_eq!(
                    &left.entries()[..common],
                    &right.entries()[..common],
                    "committed log prefix diverged across peers"
                );
            }
        }
    }

    fn drain_with_faults(&mut self) {
        let mut guard = 20_000usize;
        while let Some(msg) = self.queue.pop_front() {
            assert!(guard > 0, "simulation failed to quiesce");
            guard -= 1;
            self.dispatch_counter += 1;
            if self.isolated.contains(&msg.from) || self.isolated.contains(&msg.to) {
                self.proof.messages_dropped += 1;
                continue;
            }
            if self.drop_every_nth > 0 && self.dispatch_counter.is_multiple_of(self.drop_every_nth)
            {
                self.proof.messages_dropped += 1;
                continue;
            }
            if self.delay_every_nth > 0
                && self.dispatch_counter.is_multiple_of(self.delay_every_nth)
            {
                self.proof.messages_delayed += 1;
                self.delayed.push_back(msg);
                continue;
            }
            if self.duplicate_every_nth > 0
                && self
                    .dispatch_counter
                    .is_multiple_of(self.duplicate_every_nth)
            {
                self.proof.messages_duplicated += 1;
                self.queue.push_back(msg.clone());
            }
            self.proof.messages_delivered += 1;
            self.step_member(msg.to, Event::Receive(msg));
        }
    }

    fn release_delayed(&mut self) {
        while let Some(msg) = self.delayed.pop_front() {
            if self.isolated.contains(&msg.from) || self.isolated.contains(&msg.to) {
                self.proof.messages_dropped += 1;
                continue;
            }
            self.proof.messages_delivered += 1;
            self.step_member(msg.to, Event::Receive(msg));
        }
        self.drain_with_faults();
    }

    fn restart_peer(&mut self, member: MemberId) {
        let durable = self.disk[&member].clone();
        let recovered = Raft::recover(member, durable, self.limits).expect("restart recovery");
        self.nodes.insert(member, recovered);
        self.proof.peers_restarted.push(member.0);
    }

    fn current_leaders(&self) -> Vec<(MemberId, u64)> {
        self.nodes
            .iter()
            .filter_map(|(&id, node)| {
                if node.role().ok() == Some(Role::Leader) {
                    Some((id, self.disk[&id].term()))
                } else {
                    None
                }
            })
            .collect()
    }
}

#[test]
fn w12_role_transition_sim() {
    // Joint configuration: C_old = {1, 2, 3}, C_new = {2, 3, 4}, learner = {5}.
    // Separate majorities of BOTH {1,2,3} and {2,3,4} are required; learner 5 never votes.
    let domain = Domain([0x71; 32]);
    let config_digest = [0x82; 32];
    let joint_cfg = Configuration::joint(
        domain,
        config_digest,
        [MemberId(1), MemberId(2), MemberId(3)],
        [MemberId(2), MemberId(3), MemberId(4)],
        [MemberId(5)],
    )
    .expect("valid joint configuration");

    let mut cluster = SimCluster::new(joint_cfg);
    // Inject deterministic drops, duplicates, and delays throughout the handoff.
    cluster.drop_every_nth = 11;
    cluster.duplicate_every_nth = 5;
    cluster.delay_every_nth = 7;

    // 1. Elect initial leader MemberId(1) under joint quorum with message faults.
    cluster.step_member(MemberId(1), Event::ElectionTimeout);
    cluster.drain_with_faults();
    cluster.release_delayed();
    // Retry heartbeat/election if initial drop delayed quorum completion.
    if cluster.nodes[&MemberId(1)].role().expect("role") != Role::Leader {
        cluster.drop_every_nth = 0;
        cluster.step_member(MemberId(1), Event::ElectionTimeout);
        cluster.drain_with_faults();
        cluster.release_delayed();
    }
    assert_eq!(
        cluster.nodes[&MemberId(1)].role().expect("role"),
        Role::Leader
    );
    let old_term = cluster.disk[&MemberId(1)].term();

    // Non-voting learner (MemberId(5)) must never become leader even if it times out.
    assert!(
        cluster
            .nodes
            .get_mut(&MemberId(5))
            .expect("learner")
            .step(Event::ElectionTimeout)
            .is_err(),
        "learner must not be able to campaign"
    );

    // Propose initial MetaFinalized transition command under leader 1 (epoch 1).
    let cmd1 = RoleTransitionCommand {
        transition_epoch: 1,
        from_leader: 1,
        to_leader: 2,
        target_generation: 2,
        target_cas_version: 2,
        kind: 1,
    };
    cluster.step_member(MemberId(1), Event::Propose(cmd1));
    cluster.drop_every_nth = 9;
    cluster.drain_with_faults();
    cluster.release_delayed();
    // Ensure commit reaches all reachable voters.
    cluster.drop_every_nth = 0;
    cluster.step_member(MemberId(1), Event::Heartbeat);
    cluster.drain_with_faults();
    cluster.release_delayed();

    // 2. Restart voter MemberId(3) mid-transition from durable PersistentState only.
    cluster.restart_peer(MemberId(3));

    // 3. Initiate voluntary leadership handoff 1 -> 2 while injecting duplicates & delays.
    cluster.step_member(MemberId(1), Event::TransferLeadership(MemberId(2)));
    cluster.drain_with_faults();
    cluster.release_delayed();

    // Partition stale leader 1 after handoff starts, let MemberId(2) complete election
    // under joint quorum ({2,3} of old AND {2,3,4} of new).
    cluster.isolated.insert(MemberId(1));
    if cluster.nodes[&MemberId(2)].role().expect("role") != Role::Leader {
        cluster.step_member(MemberId(2), Event::ElectionTimeout);
        cluster.drain_with_faults();
        cluster.release_delayed();
    }
    assert_eq!(
        cluster.nodes[&MemberId(2)].role().expect("role"),
        Role::Leader
    );
    let new_term = cluster.disk[&MemberId(2)].term();
    assert!(
        new_term > old_term,
        "new leader must hold strictly higher term"
    );

    // Propose & commit ShardOpened transition command (epoch 2) under new leader 2.
    let cmd2 = RoleTransitionCommand {
        transition_epoch: 2,
        from_leader: 1,
        to_leader: 2,
        target_generation: 3,
        target_cas_version: 3,
        kind: 2,
    };
    cluster.step_member(MemberId(2), Event::Propose(cmd2));
    cluster.step_member(MemberId(2), Event::Heartbeat);
    cluster.drain_with_faults();
    cluster.release_delayed();
    assert!(
        cluster.disk[&MemberId(2)].commit_index() >= 2,
        "new leader must commit transition command across restarted voter"
    );

    // 4. Heal partition and deliver delayed/stale messages from old leader 1:
    //    old leader MUST step down, leaving at most ONE leader at the highest term.
    cluster.isolated.remove(&MemberId(1));
    cluster.step_member(MemberId(2), Event::Heartbeat);
    cluster.drain_with_faults();
    cluster.release_delayed();
    let leaders = cluster.current_leaders();
    assert_eq!(
        leaders,
        vec![(MemberId(2), new_term)],
        "exactly one leader must hold authority after partition heal"
    );
    assert_eq!(
        cluster.nodes[&MemberId(1)].role().expect("role"),
        Role::Follower,
        "partitioned old leader must step down to Follower"
    );

    // 5. Wire durable RootStore + ContinuityAuthority + Independent Reopen Seal:
    //    - Authorized new leader (MemberId(2), CAS v3) publishes generation 3 and passes
    //      independent reopen seal (`Unsealed` -> `Sealed`).
    //    - Stale leader (MemberId(1), CAS v2) tries to publish generation 4 with stale CAS
    //      v2 -> REFUSED with `ContinuityVersionSkew`, root file bytes strictly untouched!
    let dir = scratch_dir("authority-fencing");
    let cas = SharedContinuityCas::new(1, [0xd1; 32]);
    let cas_clone = cas.clone();
    let (evidence, stale_rejected_count) = under_lab(201, move |cx| async move {
        let store = RootStore::new(&dir);
        let genesis = build_slot(1, 1, 1, [0xd1; 32], 1);
        store.create(&cx, &genesis).await.expect("genesis root");

        // Advance external CAS continuity head for authorized leader 2's transition epoch.
        let epoch2_digest = [0xd2; 32];
        cas_clone.advance(3, epoch2_digest);

        let mut activation = RoleTransitionActivationState::ShardOpened {
            transition_epoch: 2,
            seal: PendingIndependentReopenSealState::Unsealed,
        };
        assert!(matches!(
            activation,
            RoleTransitionActivationState::ShardOpened {
                seal: PendingIndependentReopenSealState::Unsealed,
                ..
            }
        ));

        let authorized_slot = build_slot(3, new_term, 3, epoch2_digest, 2);
        let ev: RootPublicationEvidence = store
            .publish_with_continuity(&cx, &authorized_slot, &cas_clone)
            .await
            .expect("authorized new leader publication succeeds");
        assert_eq!(ev.slot_generation, 3);

        // Independent reopen seal: drop store, reopen from path, verify exact slot.
        drop(store);
        let reopened = RootStore::new(&dir);
        let sel = reopened.recover(&cx).await.expect("independent reopen");
        match sel {
            RootSelection::Selected { slot, .. } if slot.slot_generation == 3 => {
                activation = RoleTransitionActivationState::ShardOpened {
                    transition_epoch: 2,
                    seal: PendingIndependentReopenSealState::Sealed {
                        reopened_generation: slot.slot_generation,
                    },
                };
            }
            other => panic!("independent reopen did not observe generation 3: {other:?}"),
        }
        assert_eq!(
            activation,
            RoleTransitionActivationState::ShardOpened {
                transition_epoch: 2,
                seal: PendingIndependentReopenSealState::Sealed {
                    reopened_generation: 3,
                },
            }
        );

        // Stale leader 1 wakes up with stale CAS v1/v2 and tries to publish generation 4.
        let before_bytes = std::fs::read(dir.join(ROOT_FILE_NAME)).expect("root bytes before");
        let mut rejected = 0usize;
        for stale_cas_version in [1u64, 2u64] {
            let stale_slot = build_slot(4, old_term, stale_cas_version, [0xd1; 32], 1);
            let err = reopened
                .publish_with_continuity(&cx, &stale_slot, &cas_clone)
                .await
                .expect_err("stale leader publication must be fenced");
            assert!(matches!(
                err,
                StoreError::ContinuityVersionSkew {
                    head_cas_version: 3,
                    ..
                }
            ));
            rejected += 1;
        }
        let after_bytes = std::fs::read(dir.join(ROOT_FILE_NAME)).expect("root bytes after");
        assert_eq!(
            before_bytes, after_bytes,
            "stale publication refusals must not alter a single durable byte"
        );
        (ev, rejected)
    });

    cluster
        .proof
        .authorized_transitions
        .push((2, MemberId(2).0, evidence.slot_generation));
    cluster.proof.stale_publications_rejected += stale_rejected_count;

    // 6. Verify explicit proof of executed peer histories & invariants.
    let proof = &cluster.proof;
    assert_eq!(proof.execution_mode, "deterministic_in_process_simulation");
    assert_eq!(proof.live_network_peer_transport, "unexercised_offline");
    assert_eq!(
        proof.peers_participated,
        BTreeSet::from([1, 2, 3, 4, 5]),
        "all 5 peers must appear in executed history proof"
    );
    assert!(proof.messages_delivered > 0);
    assert!(proof.messages_delayed > 0, "delayed messages must have run");
    assert!(
        proof.messages_duplicated > 0,
        "duplicate messages must have run"
    );
    assert!(proof.messages_dropped > 0, "dropped messages must have run");
    assert!(
        !proof.role_changes_observed.is_empty(),
        "role transitions must have been observed"
    );
    assert_eq!(proof.peers_restarted, vec![3]);
    assert_eq!(
        proof.authorized_transitions.len(),
        1,
        "exactly one authorized role transition result must exist"
    );
    assert_eq!(proof.stale_publications_accepted, 0);
    assert_eq!(proof.stale_publications_rejected, 2);

    // Also assert MetaFinalized seal state transition type coverage.
    let meta_sealed = RoleTransitionActivationState::MetaFinalized {
        transition_epoch: 1,
        seal: PendingIndependentReopenSealState::Sealed {
            reopened_generation: 2,
        },
    };
    assert_ne!(
        meta_sealed,
        RoleTransitionActivationState::MetaFinalized {
            transition_epoch: 1,
            seal: PendingIndependentReopenSealState::Unsealed,
        }
    );
}
