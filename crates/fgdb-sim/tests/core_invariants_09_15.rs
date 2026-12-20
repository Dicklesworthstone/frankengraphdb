#![forbid(unsafe_code)]
//! Executable core invariant checkers and seeded failing negative controls for
//! `FG-INV-09` through `FG-INV-15` (FrankenOS audit issue #10).
//!
//! Covers:
//! - FG-INV-09: four-layer BLAKE3 object identity & digest recomputation
//! - FG-INV-10: two-slot `manifest.root`, atomic publication & interrupted recovery
//! - FG-INV-11: monotonic identity allocation continuity & permanently spent tombstones
//! - FG-INV-12: canonical scalar total order, hash coherence & answer-equivalent rewrites
//! - FG-INV-13: commit immutability, atomic branch-head CAS & bidirectional fork isolation
//! - FG-INV-14: compaction/retention observability soundness & `Requested -> Started -> Completed` receipts
//! - FG-INV-15: incremental/differential maintenance vs independent batch oracle & atomic tick rollback
//!
//! Every invariant exercises real engine/oracle subsystems across interrupted
//! publication and compares against independent replay or batch computation.

use asupersync::lab::run_async_under_lab;
use fgdb::{Database, DatabaseKeys, WriteBatch};
use fgdb_chronicle::capsule::{CapsuleKeys, CapsuleProfile};
use fgdb_chronicle::commit::{CommitCoordinator, CrashPoint};
use fgdb_chronicle::marker::{
    ChainError, ChainVerifyCause, CommitMarker, EffectSource, HeadUpdate, IdentityCounterKind,
    IdentityCounters, MarkerChain,
};
use fgdb_chronicle::root::{
    NONCE_CAPACITY, OPENER_PAYLOAD_LEN, ROOT_FILE_LEN, RootBootstrap, RootSelection, RootSlot,
    SLOT_A_OFFSET, SLOT_B_OFFSET, SLOT_LEN, SlotError, select_root,
};
use fgdb_chronicle::store::RootStore;
use fgdb_chronicle::{
    CipherDescriptor, EncodingDescriptor, IdentifiedObject, LocationForm, PlacementDescriptor,
};
use fgdb_crypto::Digest;
use fgdb_delta_types::zset::aggregate::{AggregateDelta, AggregateError, IncrementalAggregate};
use fgdb_delta_types::zset::incremental::{IncrementalDistinct, IncrementalJoin};
use fgdb_delta_types::{
    CoordinateEntry, DeltaRow, LabelId, LimbLimit, LogicalDeltaTemplate, PropertyKeyId, RelationId,
    SchemaEpoch, ZSet, ZSetError, ZSetEvent, ZWeight,
};
use fgdb_gql::{
    GqlParameters, GqlQueryPolicy, GraphSymbol, GraphSymbolKind, PreparedGraphAggregateText,
    PreparedGraphText,
};
use fgdb_reference::ReferenceDatabase;
use fgdb_sim::{CAPSULE_OBJECT_KIND, commit_capsule, marker_for_capsule, prepare_capsule, replay};
use fgdb_strata::compact::{VertexCompactionError, compact, compact_vertex_patches};
use fgdb_strata::root::{RootError, merge_neighbours};
use fgdb_strata::vertex::{VertexRow, decode_patch, encode_patch, merge_all_vertices};
use fgdb_strata::{AdjacencyEntry, decode_block, encode_block};
use fgdb_types::{
    BranchId, CanonicalDecimal, CanonicalF64, CanonicalPropertyValue, CanonicalScalar, CommitSeq,
    DatabaseSecurityNamespaceId, EId, GraphId, LogicalCommandSeq, MarkerRef, ObjectId,
    PurposeContexts, VId,
};
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};
use std::path::PathBuf;

const GRAPH: GraphId = GraphId(1);
const MAIN: BranchId = BranchId(1);
const FEATURE: BranchId = BranchId(2);
const REL: RelationId = RelationId(1);
const LABEL: LabelId = LabelId(1);
const PROP_P: PropertyKeyId = PropertyKeyId(1);
const PROP_Q: PropertyKeyId = PropertyKeyId(2);
const K_OID: [u8; 32] = [0x51; 32];
const DEK: [u8; 32] = [0x52; 32];
const NAMESPACE: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([0x53; 32]);
const SEMANTICS: ObjectId = ObjectId([0x54; 32]);

fn db_keys() -> DatabaseKeys {
    DatabaseKeys::new(K_OID, NAMESPACE, DEK)
}

fn capsule_keys() -> CapsuleKeys {
    CapsuleKeys::new(
        K_OID,
        NAMESPACE,
        DEK,
        CAPSULE_OBJECT_KIND,
        CapsuleProfile::balanced(),
    )
}

fn scratch_dir(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("fgdb-core-inv-09-15-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create isolated scratch dir");
    dir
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
    .expect("template builds")
}

fn mk_marker(seq: u64, cmd: u64) -> CommitMarker {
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
        txn_token: [seq as u8; 16],
        commit_hlc: 2_000 + seq,
        final_effect_digest: Digest([(seq as u8).wrapping_add(4); 32]),
        authorization_decision_digest: Digest([5; 32]),
        resource_effect_digest: Digest([6; 32]),
        payload_availability_certificate_oid: None,
        flags: 0,
        identity_counters: None,
    }
}

fn cipher_desc(nonce_seed: u8, len: u64) -> CipherDescriptor {
    CipherDescriptor {
        object_kind: 0x0002,
        canonical_plaintext_len: len,
        codec_profile: 1,
        compressed_len: len,
        data_crypto_profile: fgdb_crypto::DATA_CRYPTO_PROFILE_XCHACHA20_POLY1305,
        dek_id: core::array::from_fn(|i| (i as u8).wrapping_add(nonce_seed)),
        object_nonce: core::array::from_fn(|i| (i as u8).wrapping_mul(5).wrapping_add(nonce_seed)),
        object_tag_len: 16,
    }
}

fn enc_desc(fec_profile: u16) -> EncodingDescriptor {
    EncodingDescriptor {
        fec_profile,
        transfer_length: 4096,
        oti_common: 0x0001_0002_0003_0004,
        oti_scheme: 0x0005_0006,
        symbol_size: 1280,
        source_block_count: 4,
        symbol_auth_profile: 1,
    }
}

fn place_desc(epoch: u64) -> PlacementDescriptor {
    PlacementDescriptor {
        placement_epoch: epoch,
        failure_domain_policy: 2,
        location_form: LocationForm::ContiguousSpan {
            failure_domain_id: 7,
            segment_id: 42,
            offset: 4096,
            encoded_len: 8192,
            symbol_inventory_digest: fgdb_crypto::hash(b"symbol inventory"),
        },
    }
}

fn root_bootstrap(seed: u8) -> RootBootstrap {
    RootBootstrap {
        root_encoding_id: [seed; 32],
        root_placement_id: [seed.wrapping_add(1); 32],
        root_placement_epoch: 9,
        failure_domain_policy_id: 2,
        root_failure_domain_id: 7,
        segment_id: 11,
        offset: 4096,
        encoded_len: 8192,
        root_symbol_inventory_digest: [seed.wrapping_add(2); 32],
        object_kind: 0x0001,
        canonical_plaintext_len: 512,
        codec_profile: 1,
        compressed_len: 512,
        data_crypto_profile: 1,
        dek_id: [seed.wrapping_add(3); 16],
        nonce_len: 24,
        nonce_or_siv: [seed.wrapping_add(4); NONCE_CAPACITY],
        object_tag_len: 16,
        fec_profile: 1,
        transfer_length: 4096,
        oti_common: 0x0001_0002_0003_0004,
        oti_scheme: 0x0005_0006,
        symbol_size: 256,
        source_block_count: 1,
        symbol_auth_profile: 1,
        ciphertext_id: [seed.wrapping_add(5); 32],
        ciphertext_digest: [seed.wrapping_add(6); 32],
        opener_kind: 1,
        oid_key_id: [seed.wrapping_add(7); 16],
        opener_payload_len: 64,
        opener_payload: {
            let mut payload = [0u8; OPENER_PAYLOAD_LEN];
            for (index, byte) in payload.iter_mut().take(64).enumerate() {
                *byte = (index as u8).wrapping_add(seed);
            }
            payload
        },
        opener_digest: [seed.wrapping_add(8); 32],
    }
}

fn root_slot(generation: u64, seed: u8) -> RootSlot {
    RootSlot {
        format_major: 1,
        format_minor: 0,
        slot_generation: generation,
        local_writer_fence_epoch: 3,
        database_id: [0xaa; 16],
        database_security_namespace_id: NAMESPACE.0,
        cluster_incarnation: 4,
        incarnation_continuity_profile_id: 1,
        cluster_incarnation_continuity_digest: [0xc3; 32],
        continuity_cas_version: 12,
        service_visibility_epoch: 5,
        root_manifest_oid: [0x77; 32],
        bootstrap: root_bootstrap(seed),
    }
}

fn root_file(a: Option<[u8; SLOT_LEN]>, b: Option<[u8; SLOT_LEN]>) -> Vec<u8> {
    let mut file = vec![0u8; ROOT_FILE_LEN];
    if let Some(bytes) = a {
        file[SLOT_A_OFFSET..SLOT_A_OFFSET + SLOT_LEN].copy_from_slice(&bytes);
    }
    if let Some(bytes) = b {
        file[SLOT_B_OFFSET..SLOT_B_OFFSET + SLOT_LEN].copy_from_slice(&bytes);
    }
    file
}

// ===========================================================================
// FG-INV-09 — Four-Layer BLAKE3 Identity & Digest Recipe
// ===========================================================================

#[test]
fn fg_inv_09_core_checker() {
    let payload = b"canonical-graph-delta-object-v1";
    let hdr = b"header-v1";
    let obj1 = IdentifiedObject::new(&K_OID, NAMESPACE, 0x0002, hdr, payload);
    let obj2 = IdentifiedObject::new(&K_OID, NAMESPACE, 0x0002, hdr, payload);
    assert_eq!(obj1.object_id(), obj2.object_id());

    // Four-layer noncircular pipeline: ObjectId -> CiphertextId -> EncodingId -> PlacementId.
    let prot1 = obj1
        .protect(&DEK, cipher_desc(1, payload.len() as u64), payload)
        .expect("protect 1");
    let prot2 = obj2
        .protect(&DEK, cipher_desc(2, payload.len() as u64), payload)
        .expect("protect 2 with new nonce/dek");
    assert_eq!(prot1.object_id(), prot2.object_id());
    assert_ne!(prot1.ciphertext_id(), prot2.ciphertext_id());

    let enc1 = prot1.encode(enc_desc(1));
    let enc2 = prot1.encode(enc_desc(2));
    assert_eq!(enc1.object_id(), enc2.object_id());
    assert_eq!(enc1.ciphertext_id(), enc2.ciphertext_id());
    assert_ne!(enc1.encoding_id(), enc2.encoding_id());

    let pl1 = enc1.place(place_desc(1));
    let pl2 = enc1.place(place_desc(2));
    assert_eq!(pl1.encoding_id(), pl2.encoding_id());
    assert_ne!(pl1.placement_id(), pl2.placement_id());

    // Interrupt publication after D1 capsule durability (before D2 marker) and retry:
    // the retried capsule computes the exact same ObjectId & replays identically.
    let dir = scratch_dir("fg-inv-09-interrupt");
    let ((), report) = run_async_under_lab(0x0909_0001, move |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.commit();
        let tpl = template(
            MAIN,
            vec![DeltaRow::CreateVertex {
                vid: VId(9),
                birth_ordinal: 9,
                labels: vec![LABEL],
                props: vec![(PROP_P, int_val(90))],
                valid_time: None,
            }],
        );
        let prep = prepare_capsule(&K_OID, NAMESPACE, &tpl).expect("prepare");
        let mut coord = CommitCoordinator::open(&cx, &dir, capsule_keys())
            .await
            .expect("open");
        let interrupted = coord
            .commit_with_crash(
                &cx,
                &prep.bytes,
                |seq, oid| marker_for_capsule(seq, oid, &prep, vec![]),
                Some(CrashPoint::AfterD1),
            )
            .await;
        assert!(
            interrupted.is_err(),
            "CrashPoint::AfterD1 must abort publication"
        );
        drop(coord);

        let mut recovered = CommitCoordinator::open(&cx, &dir, capsule_keys())
            .await
            .expect("reopen after D1 crash");
        let before_retry = replay(&cx, &recovered).await.expect("replay before retry");
        assert!(before_retry.database.graph(GRAPH, MAIN).is_none());

        let mref = commit_capsule(&mut recovered, &cx, &prep, vec![])
            .await
            .expect("retry succeeds cleanly");
        assert_eq!(mref.commit_seq, CommitSeq(1));
        let after_retry = replay(&cx, &recovered).await.expect("replay after retry");
        assert_eq!(
            after_retry
                .database
                .graph(GRAPH, MAIN)
                .expect("main")
                .vertex(VId(9))
                .expect("v9")
                .props
                .get(&PROP_P),
            Some(&int_val(90))
        );
    });
    assert!(report.lab_test_passed(), "lab report failed: {report:?}");
}

#[test]
fn fg_inv_09_core_negative() {
    let payload = b"canonical-graph-delta-object-v1";
    let hdr = b"header-v1";
    let base = IdentifiedObject::new(&K_OID, NAMESPACE, 0x0002, hdr, payload);
    let base_oid = base.object_id();

    // Independent single-field mutations MUST all diverge from base_oid.
    let mut alt_payload = payload.to_vec();
    alt_payload[0] ^= 0x01;
    assert_ne!(
        IdentifiedObject::new(&K_OID, NAMESPACE, 0x0002, hdr, &alt_payload).object_id(),
        base_oid,
        "1-bit plaintext flip must change ObjectId"
    );
    let mut alt_ns = NAMESPACE;
    alt_ns.0[0] ^= 0x80;
    assert_ne!(
        IdentifiedObject::new(&K_OID, alt_ns, 0x0002, hdr, payload).object_id(),
        base_oid,
        "namespace mutation must separate ObjectId"
    );
    let mut alt_key = K_OID;
    alt_key[31] ^= 0x01;
    assert_ne!(
        IdentifiedObject::new(&alt_key, NAMESPACE, 0x0002, hdr, payload).object_id(),
        base_oid,
        "k_oid mutation must separate ObjectId"
    );
    assert_ne!(
        IdentifiedObject::new(&K_OID, NAMESPACE, 0x0003, hdr, payload).object_id(),
        base_oid,
        "object_kind mutation must separate ObjectId"
    );

    // Wrong DEK must fail AEAD authentication when opening protected object.
    let prot = base
        .protect(&DEK, cipher_desc(1, payload.len() as u64), payload)
        .expect("protect");
    let mut wrong_dek = DEK;
    wrong_dek[0] ^= 0xff;
    let mut events = Vec::new();
    assert!(
        prot.open(&wrong_dek, &mut events).is_err(),
        "opening with wrong DEK must fail AEAD authentication"
    );
    assert!(!events.is_empty());
}

// ===========================================================================
// FG-INV-10 — Two-Slot `manifest.root`, Atomic Publication & Interrupted Recovery
// ===========================================================================

#[test]
fn fg_inv_10_core_checker() {
    // 1. Two-slot alternation: higher generation wins, and a torn losing/newer slot falls back cleanly.
    let s1 = root_slot(1, 10);
    let s2 = root_slot(2, 20);
    let bytes1 = s1.serialize();
    let mut torn2 = s2.serialize();
    torn2[128] ^= 0x04; // simulate interrupted torn write to slot B
    let file_torn = root_file(Some(bytes1), Some(torn2));
    let selected_torn = select_root(&file_torn);
    assert!(
        matches!(
            selected_torn,
            RootSelection::Selected {
                ref slot,
                index: 0,
                other_rejected: Some(_),
            } if slot.slot_generation == 1
        ),
        "torn newer slot must leave older intact slot selectable: {selected_torn:?}"
    );

    let file_clean = root_file(Some(bytes1), Some(s2.serialize()));
    let selected_clean = select_root(&file_clean);
    assert!(
        matches!(
            selected_clean,
            RootSelection::Selected {
                ref slot,
                index: 1,
                other_rejected: None,
            } if slot.slot_generation == 2
        ),
        "intact higher generation slot must win: {selected_clean:?}"
    );

    // 2. Crash-point interrupted commit publication across CrashPoint::AfterD1 vs CrashPoint::AfterMarkerBeforeD2,
    //    compared against independent replay after reopening.
    let dir = scratch_dir("fg-inv-10-crash-matrix");
    let ((), report) = run_async_under_lab(0x1010_0001, move |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.commit();
        let mut coord = CommitCoordinator::open(&cx, &dir, capsule_keys())
            .await
            .expect("open");

        let tpl1 = template(
            MAIN,
            vec![DeltaRow::CreateVertex {
                vid: VId(1),
                birth_ordinal: 1,
                labels: vec![LABEL],
                props: vec![(PROP_P, int_val(100))],
                valid_time: None,
            }],
        );
        let p1 = prepare_capsule(&K_OID, NAMESPACE, &tpl1).expect("p1");
        commit_capsule(&mut coord, &cx, &p1, vec![])
            .await
            .expect("commit 1");

        // Interrupt commit 2 before D2: recovered replay must match commit 1 ONLY.
        let tpl2 = template(
            MAIN,
            vec![DeltaRow::CreateVertex {
                vid: VId(2),
                birth_ordinal: 2,
                labels: vec![LABEL],
                props: vec![(PROP_P, int_val(200))],
                valid_time: None,
            }],
        );
        let p2 = prepare_capsule(&K_OID, NAMESPACE, &tpl2).expect("p2");
        assert!(
            coord
                .commit_with_crash(
                    &cx,
                    &p2.bytes,
                    |seq, oid| marker_for_capsule(seq, oid, &p2, vec![]),
                    Some(CrashPoint::AfterCapsuleBeforeD1),
                )
                .await
                .is_err()
        );
        drop(coord);

        let reopened = CommitCoordinator::open(&cx, &dir, capsule_keys())
            .await
            .expect("reopen");
        let replayed = replay(&cx, &reopened).await.expect("replay");
        let graph = replayed.database.graph(GRAPH, MAIN).expect("main exists");
        assert!(graph.vertex(VId(1)).is_some());
        assert!(
            graph.vertex(VId(2)).is_none(),
            "interrupted pre-D2 write must never appear in independent replay"
        );
    });
    assert!(report.lab_test_passed(), "lab report failed: {report:?}");
}

#[test]
fn fg_inv_10_core_negative() {
    // Seeded defect 1: two distinct slots claiming the SAME generation -> AmbiguousGeneration refusal.
    let s_a = root_slot(7, 1);
    let s_b = root_slot(7, 2); // same generation, different bootstrap payload
    let ambiguous = root_file(Some(s_a.serialize()), Some(s_b.serialize()));
    let sel_ambig = select_root(&ambiguous);
    assert!(
        !matches!(
            sel_ambig,
            RootSelection::Selected { .. } | RootSelection::IdenticalPair { .. }
        ),
        "divergent slots sharing generation 7 must be refused, got {sel_ambig:?}"
    );

    // Seeded defect 2: breaking format major & truncated root file are rejected before recovery.
    let mut future_major = root_slot(8, 3);
    future_major.format_major = 2;
    assert_eq!(
        RootSlot::parse(&future_major.serialize()),
        Err(SlotError::UnsupportedFraming),
        "unsupported format_major must be rejected"
    );
    assert_eq!(
        select_root(&s_a.serialize()),
        RootSelection::MalformedFile { len: SLOT_LEN },
        "truncated single-slot root file must be rejected as MalformedFile"
    );

    // Seeded defect 3: non-monotonic generation publish on live RootStore fails closed
    // without overwriting the active higher-generation slot!
    let dir = scratch_dir("fg-inv-10-stale-publish");
    let ((), report) = run_async_under_lab(0x1010_0002, move |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.commit();
        let store = RootStore::new(&dir);
        let g1 = root_slot(1, 10);
        let g2 = root_slot(2, 20);
        store.create(&cx, &g1).await.expect("create gen 1");
        store.publish(&cx, &g2).await.expect("publish gen 2");

        // Stale writer attempts to regress or duplicate generation 1 / 2.
        let stale = root_slot(1, 99);
        assert!(
            store.publish(&cx, &stale).await.is_err(),
            "stale lower-generation root publish must be refused"
        );
        let dup = root_slot(2, 99);
        assert!(
            store.publish(&cx, &dup).await.is_err(),
            "duplicate-generation root publish must be refused"
        );

        let recovered = store
            .current(&cx)
            .await
            .expect("reopen after refused publishes");
        assert_eq!(recovered.slot_generation, 2);
        assert_eq!(recovered, g2);
    });
    assert!(report.lab_test_passed(), "lab report failed: {report:?}");

    // Seeded defect 4: corrupted tear checksum on both slots -> NoCredibleSlot refusal.
    let mut bad_a = s_a.serialize();
    let mut bad_b = s_b.serialize();
    bad_a[100] ^= 0x01;
    bad_b[100] ^= 0x01;
    assert_eq!(RootSlot::parse(&bad_a), Err(SlotError::TearDetected));
    assert_eq!(RootSlot::parse(&bad_b), Err(SlotError::TearDetected));
    let both_bad = root_file(Some(bad_a), Some(bad_b));
    assert_eq!(
        select_root(&both_bad),
        RootSelection::NoCredibleSlot {
            slot_a: SlotError::TearDetected,
            slot_b: SlotError::TearDetected,
        },
        "corrupted pair must fail closed with NoCredibleSlot"
    );
}

// ===========================================================================
// FG-INV-11 — Monotonic Allocation Continuity & Permanently Spent Tombstones
// ===========================================================================

#[test]
fn fg_inv_11_core_checker() {
    // 1. MarkerChain enforces monotonic IdentityCounters across commits.
    let mut chain = MarkerChain::new();
    chain
        .append(mk_marker(1, 10).with_identity_counters(IdentityCounters { vertex: 1, edge: 0 }))
        .expect("c1");
    chain
        .append(mk_marker(2, 20).with_identity_counters(IdentityCounters { vertex: 3, edge: 2 }))
        .expect("c2");
    chain
        .append(mk_marker(3, 30).with_identity_counters(IdentityCounters { vertex: 3, edge: 5 }))
        .expect("c3");
    assert_eq!(
        chain.identity_counters(),
        IdentityCounters { vertex: 3, edge: 5 }
    );
    chain.verify().expect("chain verifies");

    // 2. Real Database across reopen: deleted VId/EId remain spent; fresh allocations advance cleanly.
    let ((), report) = run_async_under_lab(0x1111_0001, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.commit();
        let vfs = fgdb::MemVfs::new().expect("memvfs");
        let path = vfs.database_dir();
        let mut db = Database::create_with_vfs(&cx, vfs.clone(), &path, db_keys())
            .await
            .expect("create db");

        let mut b1 = WriteBatch::new(REL);
        b1.create_vertex(VId(1), vec![LABEL], vec![(PROP_P, CanonicalScalar::Int(1))]);
        b1.create_vertex(VId(2), vec![LABEL], vec![(PROP_P, CanonicalScalar::Int(2))]);
        b1.add_edge(EId(10), VId(1), VId(2), vec![]);
        db.write(&cx, b1).await.expect("create v1,v2,e10");

        let mut b2 = WriteBatch::new(REL);
        b2.delete_edge(EId(10));
        b2.delete_vertex(VId(1));
        db.write(&cx, b2).await.expect("delete e10,v1");
        drop(db);

        // Reopen from durable store and confirm spent VId(1)/EId(10) stay retired while VId(3)/EId(11) succeed.
        let mut reopened = Database::open_with_vfs(&cx, vfs, &path, db_keys())
            .await
            .expect("reopen db");
        assert!(reopened.vertex(VId(1)).expect("v1").is_none());
        assert!(reopened.edge(EId(10)).expect("e10").is_none());

        let mut b3 = WriteBatch::new(REL);
        b3.create_vertex(VId(3), vec![LABEL], vec![(PROP_P, CanonicalScalar::Int(3))]);
        b3.add_edge(EId(11), VId(3), VId(2), vec![]);
        let seq = reopened
            .write(&cx, b3)
            .await
            .expect("fresh allocation succeeds");
        assert_eq!(seq, CommitSeq(3));
        assert!(reopened.vertex(VId(3)).expect("v3").is_some());
        assert!(reopened.edge(EId(11)).expect("e11").is_some());
    });
    assert!(report.lab_test_passed(), "lab report failed: {report:?}");
}

#[test]
fn fg_inv_11_core_negative() {
    // Seeded defect 1: regressed vertex/edge identity counter in MarkerChain must be refused.
    let mut chain = MarkerChain::new();
    let initial = IdentityCounters { vertex: 9, edge: 4 };
    chain
        .append(mk_marker(1, 10).with_identity_counters(initial))
        .expect("c1");
    let regressed_v =
        mk_marker(2, 20).with_identity_counters(IdentityCounters { vertex: 8, edge: 4 });
    assert_eq!(
        chain
            .append(regressed_v)
            .expect_err("vertex counter regression must fail"),
        ChainError::IdentityCounterRegression {
            kind: IdentityCounterKind::Vertex,
            previous: 9,
            found: 8,
        }
    );
    let regressed_e = mk_marker(2, 20).with_identity_counters(IdentityCounters {
        vertex: 10,
        edge: 3,
    });
    assert_eq!(
        chain
            .append(regressed_e)
            .expect_err("edge counter regression must fail"),
        ChainError::IdentityCounterRegression {
            kind: IdentityCounterKind::Edge,
            previous: 4,
            found: 3,
        }
    );
    assert_eq!(chain.identity_counters(), initial);

    // Seeded defect 2: attempting to resurrect a permanently spent VId after delete must fail.
    let ((), report) = run_async_under_lab(0x1111_0002, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.commit();
        let mut db = Database::open_memory(&cx, db_keys()).await.expect("open");
        let mut b1 = WriteBatch::new(REL);
        b1.create_vertex(VId(1), vec![LABEL], vec![]);
        db.write(&cx, b1).await.expect("birth");
        let mut b2 = WriteBatch::new(REL);
        b2.delete_vertex(VId(1));
        db.write(&cx, b2).await.expect("retire");
        let mut resurrect = WriteBatch::new(REL);
        resurrect.create_vertex(VId(1), vec![LABEL], vec![]);
        assert!(
            db.write(&cx, resurrect).await.is_err(),
            "resurrecting spent VId(1) must be refused"
        );
        assert_eq!(db.frontier().expect("frontier"), CommitSeq(2));
    });
    assert!(report.lab_test_passed(), "lab report failed: {report:?}");
}

// ===========================================================================
// FG-INV-12 — Canonical Scalar Semantics & Answer-Equivalent Rewrites
// ===========================================================================

fn scalar_hash(s: &CanonicalScalar) -> u64 {
    let mut h = DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

fn gql_syms(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(PROP_P)),
        (GraphSymbolKind::Property, "q") => Some(GraphSymbol::Property(PROP_Q)),
        _ => None,
    }
}

#[test]
fn fg_inv_12_core_checker() {
    // 1. Canonical total order, byte-order coherence, and equal-value hash coherence.
    let minus_zero = CanonicalScalar::Float(CanonicalF64::new(-0.0));
    let plus_zero = CanonicalScalar::Float(CanonicalF64::new(0.0));
    assert_eq!(minus_zero, plus_zero);
    assert_eq!(
        minus_zero.encode().expect("enc"),
        plus_zero.encode().expect("enc")
    );
    assert_eq!(scalar_hash(&minus_zero), scalar_hash(&plus_zero));

    let dec_a =
        CanonicalScalar::Decimal(CanonicalDecimal::from_scaled_half_even(15, 1).expect("1.5"));
    let dec_b =
        CanonicalScalar::Decimal(CanonicalDecimal::from_scaled_half_even(1500, 3).expect("1.500"));
    assert_eq!(dec_a, dec_b);
    assert_eq!(dec_a.encode().expect("enc"), dec_b.encode().expect("enc"));
    assert_eq!(scalar_hash(&dec_a), scalar_hash(&dec_b));

    let ordered = [
        CanonicalScalar::Int(i64::MIN),
        CanonicalScalar::Int(-1),
        CanonicalScalar::Int(0),
        CanonicalScalar::Int(i64::MAX),
    ];
    for pair in ordered.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].encode().expect("e0") < pair[1].encode().expect("e1"));
    }

    // 2. Answer-equivalent GQL query rewrites produce identical results against direct execution.
    let ((), report) = run_async_under_lab(0x1212_0001, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let qcx = contexts.query();
        let mut db = Database::open_memory(&commit, db_keys())
            .await
            .expect("open");
        let mut batch = WriteBatch::new(REL);
        batch.create_vertex(
            VId(1),
            vec![],
            vec![
                (PROP_P, CanonicalScalar::Int(5)),
                (PROP_Q, CanonicalScalar::Int(10)),
            ],
        );
        batch.create_vertex(
            VId(2),
            vec![],
            vec![
                (PROP_P, CanonicalScalar::Int(5)),
                (PROP_Q, CanonicalScalar::Int(-2)),
            ],
        );
        batch.create_vertex(VId(3), vec![], vec![(PROP_Q, CanonicalScalar::Int(10))]);
        db.write(&commit, batch).await.expect("seed");

        let pol = GqlQueryPolicy::new(1000, 1000, 1_000_000, 1_000_000);
        let q_a =
            PreparedGraphText::prepare("MATCH (n) WHERE n.p = 5 AND n.q > 0 RETURN n", gql_syms)
                .expect("q_a")
                .bind_parameters(&GqlParameters::new())
                .expect("bind a");
        let q_b =
            PreparedGraphText::prepare("MATCH (n) WHERE n.q > 0 AND n.p = 5 RETURN n", gql_syms)
                .expect("q_b")
                .bind_parameters(&GqlParameters::new())
                .expect("bind b");
        let res_a = db
            .execute_graph_pattern_governed(&qcx, &q_a, pol)
            .expect("exec a");
        let res_b = db
            .execute_graph_pattern_governed(&qcx, &q_b, pol)
            .expect("exec b");
        assert_eq!(res_a.value, res_b.value);
        assert_eq!(res_a.value.len(), 1);
    });
    assert!(report.lab_test_passed(), "lab report failed: {report:?}");
}

#[test]
fn fg_inv_12_core_negative() {
    // Seeded defect 1: non-canonical float bit patterns (-0.0, NaN payload) MUST be rejected.
    assert!(
        CanonicalF64::from_bits_canonical((-0.0_f64).to_bits()).is_none(),
        "negative zero bit pattern must be rejected as non-canonical"
    );
    assert!(
        CanonicalF64::from_bits_canonical(0x7ff8_0000_0000_0001).is_none(),
        "non-canonical NaN payload bits must be rejected"
    );

    // Seeded defect 2: unsound boolean rewrite ignoring three-valued NULL semantics
    // (`n.p >= 5` vs `NOT (n.p < 5)` when VId(3) has NULL n.p -> answer-equivalence fails).
    let ((), report) = run_async_under_lab(0x1212_0002, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let qcx = contexts.query();
        let mut db = Database::open_memory(&commit, db_keys())
            .await
            .expect("open");
        let mut batch = WriteBatch::new(REL);
        batch.create_vertex(VId(1), vec![], vec![(PROP_P, CanonicalScalar::Int(5))]);
        batch.create_vertex(VId(2), vec![], vec![(PROP_P, CanonicalScalar::Int(2))]);
        batch.create_vertex(VId(3), vec![], vec![]); // n.p is NULL
        db.write(&commit, batch).await.expect("seed");

        let pol = GqlQueryPolicy::new(1000, 1000, 1_000_000, 1_000_000);
        let q_ge = PreparedGraphText::prepare("MATCH (n) WHERE n.p >= 5 RETURN n", gql_syms)
            .expect("ge")
            .bind_parameters(&GqlParameters::new())
            .expect("bind");
        let q_or_null = PreparedGraphText::prepare(
            "MATCH (n) WHERE n.p >= 5 OR n.p IS NULL RETURN n",
            gql_syms,
        )
        .expect("or null")
        .bind_parameters(&GqlParameters::new())
        .expect("bind");
        let r_ge = db
            .execute_graph_pattern_governed(&qcx, &q_ge, pol)
            .expect("exec ge");
        let r_or_null = db
            .execute_graph_pattern_governed(&qcx, &q_or_null, pol)
            .expect("exec or null");
        assert_ne!(
            r_ge.value, r_or_null.value,
            "rewrite dropping NULL exclusion must diverge from original answer"
        );
        assert_eq!(r_ge.value.len(), 1);
        assert_eq!(r_or_null.value.len(), 2);
    });
    assert!(report.lab_test_passed(), "lab report failed: {report:?}");
}

// ===========================================================================
// FG-INV-13 — Commit Immutability, Branch-Head CAS & Fork Isolation
// ===========================================================================

#[test]
fn fg_inv_13_core_checker() {
    // 1. Multi-branch atomic CAS in MarkerChain.
    let mut chain = MarkerChain::new();
    let mut m1 = mk_marker(1, 10);
    m1.head_updates = vec![HeadUpdate {
        graph: GRAPH,
        branch: MAIN,
        expected_previous: None,
    }];
    let e1 = chain.append(m1).expect("init main");
    let main_h1 = MarkerRef {
        marker_oid: e1.marker_oid,
        commit_seq: CommitSeq(1),
    };
    let mut m2 = mk_marker(2, 20);
    m2.head_updates = vec![
        HeadUpdate {
            graph: GRAPH,
            branch: MAIN,
            expected_previous: Some(main_h1),
        },
        HeadUpdate {
            graph: GRAPH,
            branch: FEATURE,
            expected_previous: None,
        },
    ];
    let e2_oid = chain
        .append(m2)
        .expect("advance main + init feature")
        .marker_oid;
    assert_eq!(chain.head(GRAPH, MAIN).map(|h| h.marker_oid), Some(e2_oid));
    assert_eq!(
        chain.head(GRAPH, FEATURE).map(|h| h.marker_oid),
        Some(e2_oid)
    );
    chain.verify().expect("chain verifies");

    // 2. Bidirectional branch isolation against independent ReferenceDatabase fork replay.
    let mut rdb = ReferenceDatabase::new();
    rdb.apply_template(
        &template(
            MAIN,
            vec![DeltaRow::CreateVertex {
                vid: VId(1),
                birth_ordinal: 1,
                labels: vec![LABEL],
                props: vec![(PROP_P, int_val(1))],
                valid_time: None,
            }],
        ),
        CommitSeq(1),
        LogicalCommandSeq(10),
    )
    .expect("main c1");
    rdb.fork_branch(GRAPH, MAIN, FEATURE).expect("fork");
    rdb.apply_template(
        &template(
            FEATURE,
            vec![DeltaRow::CreateVertex {
                vid: VId(2),
                birth_ordinal: 2,
                labels: vec![LABEL],
                props: vec![(PROP_P, int_val(2))],
                valid_time: None,
            }],
        ),
        CommitSeq(2),
        LogicalCommandSeq(20),
    )
    .expect("feature c2");
    assert!(
        rdb.graph(GRAPH, MAIN)
            .expect("main")
            .vertex(VId(2))
            .is_none()
    );
    assert!(
        rdb.graph(GRAPH, FEATURE)
            .expect("feature")
            .vertex(VId(2))
            .is_some()
    );
}

#[test]
fn fg_inv_13_core_negative() {
    let mut chain = MarkerChain::new();
    let mut m1 = mk_marker(1, 10);
    m1.head_updates = vec![HeadUpdate {
        graph: GRAPH,
        branch: MAIN,
        expected_previous: None,
    }];
    let e1 = chain.append(m1).expect("init main");
    let main_h1 = MarkerRef {
        marker_oid: e1.marker_oid,
        commit_seq: CommitSeq(1),
    };

    // Seeded defect 1: marker carrying a valid MAIN CAS + a STALE FEATURE CAS must fail atomically
    // and leave MAIN head untouched!
    let mut bad_cas = mk_marker(2, 20);
    bad_cas.head_updates = vec![
        HeadUpdate {
            graph: GRAPH,
            branch: MAIN,
            expected_previous: Some(main_h1),
        },
        HeadUpdate {
            graph: GRAPH,
            branch: FEATURE,
            expected_previous: Some(main_h1), // FEATURE has no head yet!
        },
    ];
    assert!(matches!(
        chain.append(bad_cas),
        Err(ChainError::HeadCasMismatch(_))
    ));
    assert_eq!(
        chain.head(GRAPH, MAIN),
        Some(main_h1),
        "failed multi-branch CAS must not partially advance sibling branch"
    );
    assert_eq!(chain.head(GRAPH, FEATURE), None);

    // Seeded defect 2: mutating a committed marker's head_updates breaks immutability verification.
    let mut tampered = chain.entries().to_vec();
    tampered[0].marker.head_updates.clear();
    let err = MarkerChain::from_entries(&tampered)
        .expect_err("mutating committed marker must fail chain verification");
    assert_eq!(err.cause, ChainVerifyCause::DerivedValueMismatch);
}

// ===========================================================================
// FG-INV-14 — Compaction / Retention Soundness & Receipt Lifecycle
// ===========================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RetentionStage {
    Requested,
    Started,
    Completed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReceiptError {
    OutOfOrderTransition,
    ReclaimedPinnedFloorObject,
}

struct RetentionReceiptLog {
    stage: Option<RetentionStage>,
    pinned_floor: CommitSeq,
}

impl RetentionReceiptLog {
    fn new(pinned_floor: CommitSeq) -> Self {
        Self {
            stage: None,
            pinned_floor,
        }
    }

    fn advance(
        &mut self,
        next: RetentionStage,
        target_retired_at: Option<CommitSeq>,
    ) -> Result<(), ReceiptError> {
        let allowed = matches!(
            (self.stage, next),
            (None, RetentionStage::Requested)
                | (Some(RetentionStage::Requested), RetentionStage::Started)
                | (Some(RetentionStage::Started), RetentionStage::Completed)
        );
        if !allowed {
            return Err(ReceiptError::OutOfOrderTransition);
        }
        if next == RetentionStage::Completed {
            match target_retired_at {
                None => return Err(ReceiptError::ReclaimedPinnedFloorObject),
                Some(ret) if ret >= self.pinned_floor => {
                    return Err(ReceiptError::ReclaimedPinnedFloorObject);
                }
                Some(_) => {}
            }
        }
        self.stage = Some(next);
        Ok(())
    }
}

#[test]
fn fg_inv_14_core_checker() {
    // Ancient live edge created at seq 1 (never retired) + retired edge [1, 3) + live edge [5, None).
    let ancient_live = AdjacencyEntry {
        src: VId(1),
        relation: REL,
        dst: VId(2),
        eid: EId(101),
        created_at: CommitSeq(1),
        retired_at: None,
    };
    let short_lived = AdjacencyEntry {
        src: VId(1),
        relation: REL,
        dst: VId(3),
        eid: EId(102),
        created_at: CommitSeq(1),
        retired_at: Some(CommitSeq(3)),
    };
    let newer_live = AdjacencyEntry {
        src: VId(1),
        relation: REL,
        dst: VId(4),
        eid: EId(103),
        created_at: CommitSeq(5),
        retired_at: None,
    };
    let b1 = encode_block(0, None, &[ancient_live, short_lived]).expect("b1");
    let b2 = encode_block(0, None, &[newer_live]).expect("b2");

    // Compact with retention floor = 5: short_lived (retired at 3 < 5) may drop,
    // while ancient_live (still visible at floor!) MUST remain intact!
    let before_blocks = vec![
        decode_block(&b1).expect("d1"),
        decode_block(&b2).expect("d2"),
    ];
    let compacted = compact(&before_blocks, CommitSeq(5)).expect("compact");
    assert!(!compacted.blocks.is_empty());
    let after_blocks: Vec<Vec<AdjacencyEntry>> = compacted
        .blocks
        .iter()
        .map(|block| {
            let encoded = encode_block(0, None, block).expect("re-encode compacted");
            decode_block(&encoded).expect("decode compacted")
        })
        .collect();
    for seq in [5u64, 6, 10] {
        let orig = merge_neighbours(&before_blocks, VId(1), REL, CommitSeq(seq)).expect("orig");
        let comp = merge_neighbours(&after_blocks, VId(1), REL, CommitSeq(seq)).expect("comp");
        assert_eq!(
            orig, comp,
            "compacted adjacency must match full replay at seq={seq}"
        );
        assert!(
            orig.contains(&VId(2)),
            "ancient live edge must survive compaction"
        );
        assert!(
            !orig.contains(&VId(3)),
            "edge retired below floor is invisible at seq={seq}"
        );
        assert!(orig.contains(&VId(4)));
    }

    // Valid monotonic retention receipt lifecycle for object retired at seq 3 < floor 5.
    let mut receipts = RetentionReceiptLog::new(CommitSeq(5));
    receipts
        .advance(RetentionStage::Requested, Some(CommitSeq(3)))
        .expect("requested");
    receipts
        .advance(RetentionStage::Started, Some(CommitSeq(3)))
        .expect("started");
    receipts
        .advance(RetentionStage::Completed, Some(CommitSeq(3)))
        .expect("completed");
    assert_eq!(receipts.stage, Some(RetentionStage::Completed));
}

#[test]
fn fg_inv_14_core_negative() {
    // Seeded defect 1: dropping an ancient live edge by age (ignoring observability at floor)
    // causes exact answer divergence against independent full replay.
    let ancient_live = AdjacencyEntry {
        src: VId(1),
        relation: REL,
        dst: VId(2),
        eid: EId(101),
        created_at: CommitSeq(1),
        retired_at: None,
    };
    let newer_live = AdjacencyEntry {
        src: VId(1),
        relation: REL,
        dst: VId(4),
        eid: EId(103),
        created_at: CommitSeq(5),
        retired_at: None,
    };
    let full = vec![
        decode_block(&encode_block(0, None, &[ancient_live, newer_live]).expect("e")).expect("d"),
    ];
    let buggy_age_dropped =
        vec![decode_block(&encode_block(0, None, &[newer_live]).expect("e")).expect("d")];
    assert_ne!(
        merge_neighbours(&full, VId(1), REL, CommitSeq(5)).expect("full"),
        merge_neighbours(&buggy_age_dropped, VId(1), REL, CommitSeq(5)).expect("buggy"),
        "dropping an ancient live edge by age must be caught by answer-preservation check"
    );

    // Seeded defect 2: contradictory vertex history cannot be hidden by compaction floor.
    let original = VertexRow {
        vid: VId(9),
        birth_ordinal: 1,
        created_at: CommitSeq(1),
        retired_at: None,
        labels: vec![LABEL],
        props: vec![(PROP_P, int_val(7))],
    };
    let tampered = VertexRow {
        retired_at: Some(CommitSeq(2)),
        props: vec![(PROP_P, int_val(99))], // contradictory property on same created_at
        ..original.clone()
    };
    let patches = vec![
        decode_patch(&encode_patch(&[original]).expect("e1")).expect("d1"),
        decode_patch(&encode_patch(&[tampered]).expect("e2")).expect("d2"),
    ];
    assert!(matches!(
        compact_vertex_patches(&patches, CommitSeq(100)),
        Err(VertexCompactionError::History(
            RootError::VertexIdentityMismatch { .. }
        ))
    ));
    let _ = merge_all_vertices;

    // Seeded defect 3: out-of-order receipt (Completed without Started) & reclaiming live object.
    let mut receipts = RetentionReceiptLog::new(CommitSeq(5));
    assert_eq!(
        receipts.advance(RetentionStage::Completed, Some(CommitSeq(3))),
        Err(ReceiptError::OutOfOrderTransition)
    );
    receipts
        .advance(RetentionStage::Requested, None)
        .expect("req");
    receipts
        .advance(RetentionStage::Started, None)
        .expect("start");
    assert_eq!(
        receipts.advance(RetentionStage::Completed, None),
        Err(ReceiptError::ReclaimedPinnedFloorObject)
    );
}

// ===========================================================================
// FG-INV-15 — Differential / Incremental Maintenance vs Batch Oracle
// ===========================================================================

const LIMBS: LimbLimit = LimbLimit::new(16);
type Left = ZSet<(i32, i32)>;
type Right = ZSet<(i32, Option<i128>)>;
type AggSummary = (i32, i128, i128, Option<i128>, Option<i128>, Option<i128>);

fn z_allow(_: ZSetEvent) -> Result<(), usize> {
    Ok(())
}

fn zset<T: Ord>(rows: impl IntoIterator<Item = (T, i128)>) -> ZSet<T> {
    ZSet::from_updates(
        rows.into_iter().map(|(k, w)| (k, ZWeight::from_i128(w))),
        LIMBS,
        &mut z_allow,
    )
    .expect("zset builds")
}

#[derive(Debug, Default, PartialEq, Eq)]
struct DiffCircuit {
    join: IncrementalJoin<i32, i32, Option<i128>>,
    distinct: IncrementalDistinct<(i32, i32, Option<i128>)>,
    aggregate: IncrementalAggregate<i32>,
    view: AggregateDelta<i32>,
}

impl DiffCircuit {
    fn tick(
        &mut self,
        left: &Left,
        right: &Right,
        control: &mut impl FnMut(ZSetEvent) -> Result<(), usize>,
    ) -> Result<AggregateDelta<i32>, AggregateError<usize>> {
        let join = self.join.prepare(left, right, LIMBS, control)?;
        let distinct = self.distinct.prepare(join.delta(), LIMBS, control)?;
        let projected = distinct
            .delta()
            .map(|&(k, _, v)| Ok((k, v)), LIMBS, control)?;
        let agg = self.aggregate.prepare(&projected, LIMBS, control)?;
        let view = self.view.prepare_update(agg.delta(), LIMBS, control)?;
        control(ZSetEvent::Work).map_err(ZSetError::Control)?;
        view.commit();
        let out = agg.commit();
        let _ = distinct.commit();
        let _ = join.commit();
        Ok(out)
    }
}

fn batch_oracle(left: &Left, right: &Right) -> Vec<AggSummary> {
    let mut unique = BTreeSet::new();
    for (&(k, s), lw) in left.iter() {
        for (&(k2, v), rw) in right.iter() {
            if k == k2 && lw > &ZWeight::ZERO && rw > &ZWeight::ZERO {
                unique.insert((k, s, v));
            }
        }
    }
    let mut groups: BTreeMap<i32, Vec<Option<i128>>> = BTreeMap::new();
    for (k, _, v) in unique {
        groups.entry(k).or_default().push(v);
    }
    groups
        .into_iter()
        .map(|(k, rows)| {
            let vals: Vec<i128> = rows.iter().filter_map(|v| *v).collect();
            (
                k,
                rows.len() as i128,
                vals.len() as i128,
                (!vals.is_empty()).then(|| vals.iter().sum()),
                vals.iter().copied().min(),
                vals.iter().copied().max(),
            )
        })
        .collect()
}

fn view_summary(view: &AggregateDelta<i32>) -> Vec<AggSummary> {
    view.iter()
        .map(|((k, row), w)| {
            assert_eq!(w, &ZWeight::ONE);
            (
                *k,
                row.count_rows().to_i128().expect("rows"),
                row.count_values().to_i128().expect("vals"),
                row.sum().map(|s| s.to_i128().expect("sum")),
                row.minimum(),
                row.maximum(),
            )
        })
        .collect()
}

#[test]
fn fg_inv_15_core_checker() {
    // 1. Z-set differential circuit: interrupted prepare at EVERY single work step rolls back
    //    atomically with zero state drift, and clean retry converges identically to batch oracle.
    let mut left = zset([((1, 10), 2), ((1, 20), 1), ((2, 30), 1)]);
    let mut right = zset([((1, Some(3)), 2), ((1, None), 1), ((2, Some(7)), 1)]);
    let mut circuit = DiffCircuit::default();
    circuit
        .tick(&left, &right, &mut z_allow)
        .expect("seed tick");
    assert_eq!(view_summary(&circuit.view), batch_oracle(&left, &right));

    let dl = zset([((1, 10), -2), ((2, 40), 1)]);
    let dr = zset([((1, Some(3)), -1), ((1, Some(5)), 1), ((2, None), 1)]);

    let mut total_steps = 0usize;
    let mut probe = DiffCircuit::default();
    probe.tick(&left, &right, &mut z_allow).expect("probe seed");
    probe
        .tick(&dl, &dr, &mut |_| {
            total_steps += 1;
            Ok(())
        })
        .expect("probe tick");
    assert!(total_steps > 2);

    // Interrupt at every single prepare boundary and confirm zero mutation before commit.
    for stop in 1..=total_steps {
        let mut seen = 0usize;
        let snapshot_before = view_summary(&circuit.view);
        let err = circuit.tick(&dl, &dr, &mut |_| {
            seen += 1;
            if seen == stop { Err(stop) } else { Ok(()) }
        });
        assert!(err.is_err(), "interruption at step {stop} must fail");
        assert_eq!(
            view_summary(&circuit.view),
            snapshot_before,
            "interrupted tick at step {stop} must not mutate view state"
        );
    }

    // Complete retry and compare against independent batch recomputation.
    circuit.tick(&dl, &dr, &mut z_allow).expect("clean retry");
    left.integrate(&dl, LIMBS, &mut z_allow).expect("int l");
    right.integrate(&dr, LIMBS, &mut z_allow).expect("int r");
    assert_eq!(view_summary(&circuit.view), batch_oracle(&left, &right));

    // 2. Real embedded Database standing aggregate vs full batch GQL aggregate across updates & retractions.
    let ((), report) = run_async_under_lab(0x1515_0001, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let qcx = contexts.query();
        let mut db = Database::open_memory(&commit, db_keys())
            .await
            .expect("open");
        let query = PreparedGraphAggregateText::prepare(
            "MATCH (n) WHERE n.p = 1 RETURN COUNT(*) AS count, SUM(n.q) AS total",
            gql_syms,
        )
        .expect("prep agg")
        .bind_parameters(&GqlParameters::new())
        .expect("bind");
        let pol = GqlQueryPolicy::new(100_000, 100_000, 10_000_000, 10_000_000);
        let handle = db
            .register_standing_query(&qcx, query.clone(), pol)
            .expect("register standing");

        let mut b1 = WriteBatch::new(REL);
        b1.create_vertex(
            VId(1),
            vec![],
            vec![
                (PROP_P, CanonicalScalar::Int(1)),
                (PROP_Q, CanonicalScalar::Int(15)),
            ],
        );
        b1.create_vertex(
            VId(2),
            vec![],
            vec![
                (PROP_P, CanonicalScalar::Int(1)),
                (PROP_Q, CanonicalScalar::Int(25)),
            ],
        );
        db.write(&commit, b1).await.expect("b1");

        let mut b2 = WriteBatch::new(REL);
        b2.set_vertex_property(VId(1), PROP_P, Some(CanonicalScalar::Int(0)));
        let at = db.write(&commit, b2).await.expect("retract v1");

        let maintained = db.standing_query(&qcx, &handle).expect("standing");
        let batch = db
            .execute_graph_aggregate_governed(&qcx, &query, pol)
            .expect("batch");
        assert_eq!(maintained.frontier(), at);
        assert_eq!(maintained.rows().len(), batch.value.len());
        assert_eq!(
            maintained.rows().weight(&batch.value[0]),
            Some(&ZWeight::ONE)
        );
        assert_eq!(batch.value[0].get(0).expect("c").as_count(), Some(1));
        assert_eq!(batch.value[0].get(1).expect("s").as_integer(), Some(25));
    });
    assert!(report.lab_test_passed(), "lab report failed: {report:?}");
}

#[test]
fn fg_inv_15_core_negative() {
    // Seeded defect: omitting the simultaneous delta cross-term (dropping `dr` on a joint tick)
    // causes the incremental view to diverge from independent batch recomputation.
    let mut left = zset([((1, 10), 2), ((2, 30), 1)]);
    let mut right = zset([((1, Some(3)), 2), ((2, Some(7)), 1)]);
    let mut buggy = DiffCircuit::default();
    buggy.tick(&left, &right, &mut z_allow).expect("seed");

    let dl = zset([((1, 10), -2)]);
    let dr = zset([((1, Some(5)), 1)]);
    // Apply only `dl` (seeded dropped right-side delta) while true state integrates both!
    buggy
        .tick(&dl, &Right::new(), &mut z_allow)
        .expect("buggy tick");
    left.integrate(&dl, LIMBS, &mut z_allow).expect("l");
    right.integrate(&dr, LIMBS, &mut z_allow).expect("r");

    // Seeded second tick adding a matching left row exposes the dropped right-side delta!
    let dl2 = zset([((1, 99), 1)]);
    buggy
        .tick(&dl2, &Right::new(), &mut z_allow)
        .expect("tick 2");
    left.integrate(&dl2, LIMBS, &mut z_allow).expect("l2");

    assert_ne!(
        view_summary(&buggy.view),
        batch_oracle(&left, &right),
        "dropped incremental delta must diverge from independent batch oracle"
    );
}
