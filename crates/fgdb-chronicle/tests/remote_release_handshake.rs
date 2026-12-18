//! Deterministic remote trust/retention release handshake simulation.
//!
//! Registered checker symbol: `w12_remote_release_handshake` (`registries/checker_index.toml`).
//!
//! Drives Chronicle's real payload-availability seeding gate (`ReplicaSeed`, `SeedPlan`,
//! `SeedAnchor`, `BondedPull`, `VerifiedObject`), real Ed25519 strict subgroup signatures
//! (`fgdb-crypto::ed25519`, `SIGNATURE_PROFILE_ED25519_STRICT`), and real dual-slot
//! `RootStore` + `ContinuityAuthority` fencing under a deterministic fault-injecting
//! handshake network with delayed, duplicate, and lost messages, changed signer roles/epochs,
//! and a restarted remote peer.
//!
//! Evidence mode separation (per audit requirements):
//! - Exercised: deterministic in-process handshake simulation + real Ed25519 cryptography +
//!   real RaptorQ/Chronicle `ReplicaSeed` availability closure + local durable `RootStore` reopen.
//! - Unexercised (explicitly outstanding): live cross-host network transport / external KMS.

#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

#[allow(dead_code)]
#[path = "support/bonded.rs"]
mod support;

use asupersync::lab::run_async_under_lab;
use fgdb_chronicle::root::{
    NONCE_CAPACITY, OPENER_PAYLOAD_LEN, ROOT_FORMAT_MAJOR, ROOT_FORMAT_MINOR, RootBootstrap,
    RootSelection, RootSlot,
};
use fgdb_chronicle::seed::{
    ReplicaSeed, SeedAnchor, SeedError, SeedLimits, SeedObjectSpec, SeedPlan,
};
use fgdb_chronicle::store::{
    ContinuityAuthority, ContinuityHead, ROOT_FILE_NAME, RootPublicationEvidence, RootStore,
    StoreError,
};
use fgdb_chronicle::transfer::{DonorId, PullLimits};
use fgdb_crypto::ed25519::{Ed25519SigningKey, Ed25519VerifyingKey};
use fgdb_crypto::signature::{SIGNATURE_PROFILE_ED25519_STRICT, verify_signature};
use fgdb_crypto::zeroize::Secret;
use fgdb_types::context::{CommitCx, PurposeContexts};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use support::{DEK, Fixture, KIND};

const HANDSHAKE_DOMAIN: &[u8] = b"fgdb:w12-remote-release:v1";

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReleaseProposal {
    release_id: u64,
    signer_epoch: u64,
    configuration_digest: [u8; 32],
    retention_floor_oid: [u8; 32],
    target_closure_digest: [u8; 32],
    target_root_generation: u64,
    target_cas_version: u64,
}

impl ReleaseProposal {
    fn transcript(&self, peer_id: u128) -> Vec<u8> {
        let mut buf = Vec::with_capacity(HANDSHAKE_DOMAIN.len() + 16 + 8 * 4 + 32 * 3);
        buf.extend_from_slice(HANDSHAKE_DOMAIN);
        buf.extend_from_slice(&peer_id.to_be_bytes());
        buf.extend_from_slice(&self.release_id.to_be_bytes());
        buf.extend_from_slice(&self.signer_epoch.to_be_bytes());
        buf.extend_from_slice(&self.configuration_digest);
        buf.extend_from_slice(&self.retention_floor_oid);
        buf.extend_from_slice(&self.target_closure_digest);
        buf.extend_from_slice(&self.target_root_generation.to_be_bytes());
        buf.extend_from_slice(&self.target_cas_version.to_be_bytes());
        buf
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReleaseAck {
    peer_id: u128,
    release_id: u64,
    signer_epoch: u64,
    configuration_digest: [u8; 32],
    signature: [u8; 64],
}

#[derive(Clone, Debug)]
enum WireMsg {
    Proposal {
        from: u128,
        to: u128,
        body: ReleaseProposal,
    },
    Ack {
        from: u128,
        to: u128,
        body: ReleaseAck,
    },
}

/// Durable peer state surviving crash/restart: remembers verified closure + signed acks.
#[derive(Clone, Default)]
struct PeerDurableLog {
    verified_release_ids: BTreeSet<u64>,
    signed_acks: BTreeMap<u64, ReleaseAck>,
}

struct RemotePeer {
    id: u128,
    active_signer_epoch: u64,
    authorized_role: bool,
    key_seed: [u8; 32],
    verifying_key: Ed25519VerifyingKey,
    durable: PeerDurableLog,
    availability_verified: bool,
}

impl RemotePeer {
    fn new(id: u128, signer_epoch: u64, authorized_role: bool, seed_byte: u8) -> Self {
        let key_seed = [seed_byte; 32];
        let sk = Ed25519SigningKey::from_seed(Secret::new(key_seed));
        let vk = sk.verifying_key();
        Self {
            id,
            active_signer_epoch: signer_epoch,
            authorized_role,
            key_seed,
            verifying_key: vk,
            durable: PeerDurableLog::default(),
            availability_verified: false,
        }
    }

    fn restart(&mut self) {
        // Volatile flag resets on restart, while `self.durable` preserves persisted verification
        // and idempotent signed acks for already-verified releases.
        self.availability_verified = false;
    }

    fn handle_proposal(&mut self, proposal: &ReleaseProposal) -> Option<ReleaseAck> {
        if let Some(existing) = self.durable.signed_acks.get(&proposal.release_id) {
            return Some(existing.clone());
        }
        if !self.authorized_role || !self.availability_verified {
            return None;
        }
        let sk = Ed25519SigningKey::from_seed(Secret::new(self.key_seed));
        let msg = proposal.transcript(self.id);
        let sig = sk.sign(&msg);
        let ack = ReleaseAck {
            peer_id: self.id,
            release_id: proposal.release_id,
            signer_epoch: self.active_signer_epoch,
            configuration_digest: proposal.configuration_digest,
            signature: sig,
        };
        self.durable
            .verified_release_ids
            .insert(proposal.release_id);
        self.durable
            .signed_acks
            .insert(proposal.release_id, ack.clone());
        Some(ack)
    }
}

/// Explicit machine-checked proof of executed remote-release handshake peer histories.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct HandshakeHistoryProof {
    execution_mode: &'static str,
    live_network_peer_transport: &'static str,
    peers_participated: BTreeSet<u128>,
    messages_delivered: usize,
    messages_delayed: usize,
    messages_duplicated: usize,
    messages_dropped: usize,
    peers_restarted: Vec<u128>,
    rejected_role_or_epoch_acks: usize,
    rejected_incomplete_availability: usize,
    authorized_releases: Vec<(u64, u64)>, // (release_id, root_generation)
    stale_publications_rejected: usize,
    stale_publications_accepted: usize,
}

#[derive(Clone)]
struct SharedCas(Arc<Mutex<ContinuityHead>>);

impl SharedCas {
    fn new(version: u64, digest: [u8; 32]) -> Self {
        Self(Arc::new(Mutex::new(ContinuityHead {
            cas_version: version,
            cluster_incarnation_continuity_digest: digest,
        })))
    }
    fn set(&self, version: u64, digest: [u8; 32]) {
        let mut g = self.0.lock().expect("cas lock");
        g.cas_version = version;
        g.cluster_incarnation_continuity_digest = digest;
    }
}

impl ContinuityAuthority for SharedCas {
    async fn current_head(&self, _cx: &CommitCx) -> std::io::Result<ContinuityHead> {
        Ok(*self.0.lock().expect("cas lock"))
    }
}

fn scratch_dir(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("fgdb-remote-release-{}-{tag}", std::process::id()));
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

fn root_slot(generation: u64, cas_version: u64, cas_digest: [u8; 32], tag: u8) -> RootSlot {
    RootSlot {
        format_major: ROOT_FORMAT_MAJOR,
        format_minor: ROOT_FORMAT_MINOR,
        slot_generation: generation,
        local_writer_fence_epoch: generation,
        database_id: [0xbb; 16],
        database_security_namespace_id: support::namespace().0,
        cluster_incarnation: 21,
        incarnation_continuity_profile_id: 1,
        cluster_incarnation_continuity_digest: cas_digest,
        continuity_cas_version: cas_version,
        service_visibility_epoch: generation,
        root_manifest_oid: [tag; 32],
        bootstrap: RootBootstrap {
            root_encoding_id: [tag; 32],
            root_placement_id: [tag.wrapping_add(1); 32],
            root_placement_epoch: generation,
            failure_domain_policy_id: 2,
            root_failure_domain_id: 7,
            segment_id: generation,
            offset: 0,
            encoded_len: 4096,
            root_symbol_inventory_digest: [tag.wrapping_add(2); 32],
            object_kind: 0x0007,
            canonical_plaintext_len: 4096,
            codec_profile: 1,
            compressed_len: 4096,
            data_crypto_profile: 1,
            dek_id: [0x19; 16],
            nonce_len: NONCE_CAPACITY as u16,
            nonce_or_siv: [0x29; NONCE_CAPACITY],
            object_tag_len: 16,
            fec_profile: 1,
            transfer_length: 4096,
            oti_common: 0x0001_0002_0003_0004,
            oti_scheme: 0x0005_0006,
            symbol_size: 256,
            source_block_count: 1,
            symbol_auth_profile: 1,
            ciphertext_id: [tag.wrapping_add(3); 32],
            ciphertext_digest: [tag.wrapping_add(4); 32],
            opener_kind: 1,
            oid_key_id: [0x39; 16],
            opener_payload_len: 16,
            opener_payload: {
                let mut p = [0u8; OPENER_PAYLOAD_LEN];
                p[..16].fill(tag);
                p
            },
            opener_digest: [tag.wrapping_add(5); 32],
        },
    }
}

fn seed_closure_for_peer(objects: &[Fixture], allow_all: bool) -> Result<ReplicaSeed, SeedError> {
    let anchor = SeedAnchor {
        namespace: support::namespace(),
        consensus_domain: [0x44; 32],
        configuration: [0x55; 32],
        snapshot_manifest: objects[0].encoding.object_id(),
        state_root: objects[1].encoding.object_id(),
        retention_floor: objects[2].encoding.object_id(),
        publication_root: objects[3].encoding.object_id(),
        publication_generation: 5,
        raft_index: 41,
        raft_term: 6,
        logical_command_seq: 30,
        commit_seq: 20,
    };
    let specs: Vec<SeedObjectSpec> = objects
        .iter()
        .map(|obj| SeedObjectSpec {
            object_id: obj.encoding.object_id(),
            object_kind: KIND,
            compressed_len: obj.plaintext.len() as u64,
        })
        .collect();
    let plan = SeedPlan::from_authenticated_inventory(anchor, specs, SeedLimits::default())?;
    let mut seed = ReplicaSeed::new(plan);

    let count = if allow_all {
        objects.len()
    } else {
        objects.len() - 1
    };
    for obj in objects.iter().take(count) {
        let mut pull = seed
            .begin_pull(
                &obj.encoding,
                obj.target(),
                &DEK,
                &[DonorId(10), DonorId(20)],
                PullLimits::default(),
            )
            .expect("begin pull");
        let reqs = pull.schedule(obj.sources).expect("schedule");
        for req in reqs {
            pull.accept(req.donor, &obj.records[req.esi as usize], &mut Vec::new())
                .expect("accept symbol");
        }
        let pub_id = pull
            .try_stage(&mut Vec::new())
            .expect("stage")
            .expect("verified object")
            .id();
        pull.object_published(pub_id).expect("object published");
    }

    // Attempting begin_install before all objects are published MUST fail with MissingObjects.
    if !allow_all {
        let err = seed
            .begin_install()
            .err()
            .expect("incomplete availability closure must refuse install");
        return Err(err);
    }
    Ok(seed)
}

#[test]
fn w12_remote_release_handshake() {
    let mut proof = HandshakeHistoryProof {
        execution_mode: "deterministic_in_process_simulation",
        live_network_peer_transport: "unexercised_offline",
        ..HandshakeHistoryProof::default()
    };

    // 1. Build real authenticated 4-object Chronicle availability closure.
    let objects: Vec<Fixture> = (71..75).map(Fixture::new).collect();
    let closure_digest = fgdb_crypto::hash(&objects[0].encoding.object_id().0).0;

    // Negative control: incomplete payload availability closure refuses before handshake ack!
    let incomplete_err = seed_closure_for_peer(&objects, false)
        .err()
        .expect("incomplete seed must fail");
    assert_eq!(incomplete_err, SeedError::MissingObjects { remaining: 1 });
    proof.rejected_incomplete_availability += 1;

    // Complete verified availability closure for quorum peers.
    let mut verified_seed = seed_closure_for_peer(&objects, true).expect("complete seed");

    // 2. Construct remote authority configuration:
    //    - Peers 1, 2, 3 are authorized voters at signer_epoch = 4 (quorum = 2).
    //    - Peer 4 is a revoked/demoted former voter still signing with stale signer_epoch = 3.
    let config_digest = [0x55; 32];
    let active_signer_epoch = 4u64;
    let mut peers: BTreeMap<u128, RemotePeer> = BTreeMap::new();
    for (id, epoch, authorized, seed_b) in [
        (1_u128, active_signer_epoch, true, 0x11_u8),
        (2_u128, active_signer_epoch, true, 0x22_u8),
        (3_u128, active_signer_epoch, true, 0x33_u8),
        (4_u128, 3_u64, false, 0x44_u8), // revoked role + stale signer epoch
    ] {
        let mut peer = RemotePeer::new(id, epoch, authorized, seed_b);
        peer.availability_verified = true;
        proof.peers_participated.insert(id);
        peers.insert(id, peer);
    }

    let authorized_keys: BTreeMap<u128, Ed25519VerifyingKey> = peers
        .iter()
        .filter(|(_, p)| p.authorized_role)
        .map(|(&id, p)| (id, p.verifying_key))
        .collect();

    let proposal = ReleaseProposal {
        release_id: 900,
        signer_epoch: active_signer_epoch,
        configuration_digest: config_digest,
        retention_floor_oid: objects[2].encoding.object_id().0,
        target_closure_digest: closure_digest,
        target_root_generation: 5,
        target_cas_version: 5,
    };

    // 3. Drive deterministic fault-injecting handshake queue:
    //    - Drop first proposal to peer 2 (lost message -> retransmit).
    //    - Duplicate proposal to peer 1 (duplicate delivery -> idempotent ack).
    //    - Delay ack from peer 3 until AFTER peer 2 restarts and quorum is reached.
    //    - Inject forged/stale ack from revoked peer 4 (changed role / stale epoch).
    let coordinator_id = 100_u128;
    proof.peers_participated.insert(coordinator_id);
    let mut wire: VecDeque<WireMsg> = VecDeque::new();
    let mut delayed: VecDeque<WireMsg> = VecDeque::new();

    // Enqueue initial proposals.
    for target in [1_u128, 2, 3] {
        wire.push_back(WireMsg::Proposal {
            from: coordinator_id,
            to: target,
            body: proposal.clone(),
        });
    }
    // Duplicate proposal to peer 1.
    wire.push_back(WireMsg::Proposal {
        from: coordinator_id,
        to: 1,
        body: proposal.clone(),
    });
    proof.messages_duplicated += 1;

    // Revoked peer 4 sends an unsolicited stale-epoch ack (tampered/revoked role).
    let stale_peer4_ack = {
        let p4 = &peers[&4];
        let sk = Ed25519SigningKey::from_seed(Secret::new(p4.key_seed));
        let mut bad_prop = proposal.clone();
        bad_prop.signer_epoch = 3;
        let sig = sk.sign(&bad_prop.transcript(4));
        ReleaseAck {
            peer_id: 4,
            release_id: proposal.release_id,
            signer_epoch: 3,
            configuration_digest: config_digest,
            signature: sig,
        }
    };
    wire.push_back(WireMsg::Ack {
        from: 4,
        to: coordinator_id,
        body: stale_peer4_ack,
    });

    // Also inject a tampered-signature ack claiming to be from authorized peer 1.
    let mut forged_peer1_ack = peers
        .get_mut(&1)
        .expect("peer 1")
        .handle_proposal(&proposal)
        .expect("peer 1 valid ack");
    forged_peer1_ack.signature[0] ^= 0x01;
    wire.push_back(WireMsg::Ack {
        from: 1,
        to: coordinator_id,
        body: forged_peer1_ack,
    });

    let mut dropped_peer2_once = false;
    let mut delayed_peer3_ack_once = false;
    let mut accepted_ack_peers: BTreeSet<u128> = BTreeSet::new();
    let mut release_authorized_count = 0usize;

    let mut process_wire = |wire: &mut VecDeque<WireMsg>,
                            delayed: &mut VecDeque<WireMsg>,
                            peers: &mut BTreeMap<u128, RemotePeer>,
                            proof: &mut HandshakeHistoryProof,
                            accepted_ack_peers: &mut BTreeSet<u128>,
                            release_authorized_count: &mut usize| {
        while let Some(msg) = wire.pop_front() {
            match msg {
                WireMsg::Proposal { from, to, body } => {
                    if to == 2 && !dropped_peer2_once {
                        dropped_peer2_once = true;
                        proof.messages_dropped += 1;
                        continue;
                    }
                    proof.messages_delivered += 1;
                    if let Some(ack) = peers.get_mut(&to).expect("peer").handle_proposal(&body) {
                        if to == 3 && !delayed_peer3_ack_once {
                            delayed_peer3_ack_once = true;
                            proof.messages_delayed += 1;
                            delayed.push_back(WireMsg::Ack {
                                from: to,
                                to: from,
                                body: ack,
                            });
                        } else {
                            wire.push_back(WireMsg::Ack {
                                from: to,
                                to: from,
                                body: ack,
                            });
                        }
                    }
                }
                WireMsg::Ack { from, to, body } => {
                    assert_eq!(from, body.peer_id);
                    assert_eq!(to, coordinator_id);
                    proof.messages_delivered += 1;
                    // Validate authorized membership, signer epoch, configuration digest,
                    // and strict Ed25519 signature.
                    let Some(vk) = authorized_keys.get(&body.peer_id) else {
                        proof.rejected_role_or_epoch_acks += 1;
                        continue;
                    };
                    if body.signer_epoch != proposal.signer_epoch
                        || body.configuration_digest != proposal.configuration_digest
                    {
                        proof.rejected_role_or_epoch_acks += 1;
                        continue;
                    }
                    let transcript = proposal.transcript(body.peer_id);
                    if verify_signature(
                        SIGNATURE_PROFILE_ED25519_STRICT,
                        &vk.to_bytes(),
                        &transcript,
                        &body.signature,
                    )
                    .is_err()
                    {
                        proof.rejected_role_or_epoch_acks += 1;
                        continue;
                    }
                    let newly_added = accepted_ack_peers.insert(body.peer_id);
                    if newly_added
                        && accepted_ack_peers.len() >= 2
                        && *release_authorized_count == 0
                    {
                        *release_authorized_count += 1;
                    }
                }
            }
        }
    };

    // Round 1: peer 2's proposal was dropped, peer 3's ack was delayed, peer 4 & forged ack
    // were rejected -> only peer 1 has acked (quorum NOT yet reached!).
    process_wire(
        &mut wire,
        &mut delayed,
        &mut peers,
        &mut proof,
        &mut accepted_ack_peers,
        &mut release_authorized_count,
    );
    assert_eq!(accepted_ack_peers, BTreeSet::from([1]));
    assert_eq!(
        release_authorized_count, 0,
        "single ack + revoked/forged acks must NOT authorize release"
    );

    // Round 2: Retransmit lost proposal to peer 2; peer 2 signs & persists ack, then CRASHES
    // and RESTARTS before receiving a duplicate retransmission!
    wire.push_back(WireMsg::Proposal {
        from: coordinator_id,
        to: 2,
        body: proposal.clone(),
    });
    process_wire(
        &mut wire,
        &mut delayed,
        &mut peers,
        &mut proof,
        &mut accepted_ack_peers,
        &mut release_authorized_count,
    );
    assert_eq!(accepted_ack_peers, BTreeSet::from([1, 2]));
    assert_eq!(release_authorized_count, 1);

    // Crash and restart peer 2, then send duplicate proposal + release delayed ack from peer 3.
    peers.get_mut(&2).expect("peer 2").restart();
    proof.peers_restarted.push(2);
    wire.push_back(WireMsg::Proposal {
        from: coordinator_id,
        to: 2,
        body: proposal.clone(),
    });
    proof.messages_duplicated += 1;
    while let Some(delayed_msg) = delayed.pop_front() {
        wire.push_back(delayed_msg);
    }
    process_wire(
        &mut wire,
        &mut delayed,
        &mut peers,
        &mut proof,
        &mut accepted_ack_peers,
        &mut release_authorized_count,
    );
    // All 3 authorized peers eventually acked, yet EXACTLY ONE release authorization occurred!
    assert_eq!(accepted_ack_peers, BTreeSet::from([1, 2, 3]));
    assert_eq!(
        release_authorized_count, 1,
        "restarted peer duplicate ack and delayed peer 3 ack must not double-authorize release"
    );

    // 4. Commit the single authorized retention-floor release through Chronicle's real
    //    `RootStore::publish_with_continuity` + `ReplicaSeed::finish_install`, and prove a
    //    stale coordinator cannot publish after CAS advances!
    let dir = scratch_dir("release-publish");
    let cas = SharedCas::new(1, [0xe1; 32]);
    let cas_c = cas.clone();
    let expected_root_oid = objects[3].encoding.object_id().0;
    let (pub_evidence, stale_rejected) = under_lab(301, move |cx| async move {
        let store = RootStore::new(&dir);
        let initial = root_slot(1, 1, [0xe1; 32], 1);
        store.create(&cx, &initial).await.expect("create initial");

        // Advance external continuity head to CAS v5 for this authorized release.
        let release_digest = [0xe5; 32];
        cas_c.set(5, release_digest);
        let mut release_slot = root_slot(5, 5, release_digest, 5);
        release_slot.root_manifest_oid = expected_root_oid;
        let ev: RootPublicationEvidence = store
            .publish_with_continuity(&cx, &release_slot, &cas_c)
            .await
            .expect("authorized release root publish");
        assert_eq!(ev.slot_generation, 5);
        assert_eq!(ev.root_manifest_oid, expected_root_oid);

        // Stale coordinator with old CAS v1 attempts to publish generation 6 -> REFUSED!
        let before = std::fs::read(dir.join(ROOT_FILE_NAME)).expect("before");
        let stale_slot = root_slot(6, 1, [0xe1; 32], 9);
        let err = store
            .publish_with_continuity(&cx, &stale_slot, &cas_c)
            .await
            .expect_err("stale coordinator release must be fenced");
        assert!(matches!(
            err,
            StoreError::ContinuityVersionSkew {
                head_cas_version: 5,
                slot_cas_version: 1,
            }
        ));
        let after = std::fs::read(dir.join(ROOT_FILE_NAME)).expect("after");
        assert_eq!(before, after, "refused stale release must not touch disk");

        // Reopen fresh store to verify persisted release root independently.
        drop(store);
        let reopened = RootStore::new(&dir);
        match reopened.recover(&cx).await.expect("reopen") {
            RootSelection::Selected { slot, .. } => {
                assert_eq!(slot.slot_generation, 5);
                assert_eq!(slot.root_manifest_oid, expected_root_oid);
            }
            other => panic!("unexpected selection after release reopen: {other:?}"),
        }
        (ev, 1usize)
    });

    // Finish ReplicaSeed installation using the real post-barrier RootPublicationEvidence.
    let install_id = verified_seed.begin_install().expect("begin install").id();
    let completion = verified_seed
        .finish_install(install_id, &pub_evidence)
        .expect("finish install with real post-barrier evidence");
    assert_eq!(completion.object_count(), 4);
    assert_eq!(completion.anchor().publication_generation, 5);

    proof
        .authorized_releases
        .push((proposal.release_id, pub_evidence.slot_generation));
    proof.stale_publications_rejected += stale_rejected;

    // 5. Assert complete peer history proof and strict no-stale-publication invariants.
    assert_eq!(proof.execution_mode, "deterministic_in_process_simulation");
    assert_eq!(proof.live_network_peer_transport, "unexercised_offline");
    assert_eq!(proof.peers_participated, BTreeSet::from([1, 2, 3, 4, 100]));
    assert!(proof.messages_delivered >= 7);
    assert_eq!(proof.messages_dropped, 1);
    assert_eq!(proof.messages_delayed, 1);
    assert_eq!(proof.messages_duplicated, 2);
    assert_eq!(proof.peers_restarted, vec![2]);
    assert_eq!(proof.rejected_role_or_epoch_acks, 2);
    assert_eq!(proof.rejected_incomplete_availability, 1);
    assert_eq!(proof.authorized_releases, vec![(900, 5)]);
    assert_eq!(proof.stale_publications_accepted, 0);
    assert_eq!(proof.stale_publications_rejected, 1);
}
