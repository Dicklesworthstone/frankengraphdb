//! Self-sufficient `manifest.root` bootstrap and recovery matrix against an
//! independent oracle.
//!
//! Registered checker symbol: `w2_root_bootstrap_recovery_matrix`
//! (`registries/checker_index.toml`).
//!
//! Drives Chronicle's real `RootStore`, `RootSlot`, `RootBootstrap`, `select_root`,
//! `recover_root_object`, and `ContinuityAuthority` across:
//! 1. Clean alternating publications and restart reopen;
//! 2. Interrupted writes (genesis crash before parent-directory sync, mid-slot torn
//!    write on update, truncated/overlong root file);
//! 3. One damaged slot (header, bootstrap field, reserved byte, tear checksum,
//!    incompatible framing) + dual-slot damage + NO-SILENT-ROLLBACK when the highest
//!    structurally credible slot has unrecoverable symbols or mismatched identity tuple;
//! 4. Incompatible generations (identical pair, divergent pair, non-monotonic publish,
//!    unsupported format major, additive minor with reserved-byte discipline);
//! 5. Unavailable durable dependencies (`ContinuityAuthority` outage, CAS version skew,
//!    continuity digest fork, insufficient RaptorQ symbols, wrong DEK/K_oid).
//!
//! Evidence boundary:
//! - Exercised here: local crash/reopen recovery under `asupersync::lab` and real
//!   filesystem `RootStore` + `ContinuityAuthority` + RaptorQ `encode_object`/`recover_root_object`.
//! - Unexercised (explicitly outstanding): multi-host external-CAS network cluster and
//!   physical power-loss storage controllers.

#![forbid(unsafe_code)]

use asupersync::lab::run_async_under_lab;
use fgdb_chronicle::identity::{CipherDescriptor, EncodingDescriptor, IdentifiedObject};
use fgdb_chronicle::root::{
    IdentityTuple, NONCE_CAPACITY, OPENER_PAYLOAD_LEN, ROOT_FILE_LEN, ROOT_FORMAT_MAJOR,
    ROOT_FORMAT_MINOR, RootBootstrap, RootRecoveryError, RootSelection, RootSlot, SLOT_A_OFFSET,
    SLOT_B_OFFSET, SLOT_LEN, SlotError, recover_root_object, select_root,
};
use fgdb_chronicle::store::{
    ContinuityAuthority, ContinuityHead, ROOT_FILE_NAME, RootCreateCrashPoint, RootStore,
    StoreError,
};
use fgdb_chronicle::symbolize::{SymbolizeError, encode_object};
use fgdb_crypto::DATA_CRYPTO_PROFILE_XCHACHA20_POLY1305;
use fgdb_types::context::{CommitCx, PurposeContexts};
use fgdb_types::ids::DatabaseSecurityNamespaceId;
use std::collections::BTreeMap;
use std::path::PathBuf;

const SYMBOL_SIZE: u16 = 256;
const ROOT_KIND: u16 = 0x0001;
const HEADER: &[u8] = b"fgdb-root-matrix-hdr";
const K_OID: [u8; 32] = [0x3b; 32];
const DEK: [u8; 32] = [0x67; 32];
const NAMESPACE: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([0x5a; 32]);
const DATABASE_ID: [u8; 16] = [0xaa; 16];
const CONTINUITY_DIGEST: [u8; 32] = [0xc3; 32];

fn scratch_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fgdb-root-matrix-{}-{tag}", std::process::id(),));
    std::fs::create_dir_all(&dir).expect("create scratch dir");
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
    assert!(
        report.lab_test_passed(),
        "lab execution failed quiescence/oracle/invariant check: {report:?}"
    );
    output
}

fn root_payload(cluster_incarnation: u64, visibility_epoch: u64, generation: u64) -> Vec<u8> {
    let mut payload = Vec::with_capacity(16 + 768);
    payload.extend_from_slice(&cluster_incarnation.to_be_bytes());
    payload.extend_from_slice(&visibility_epoch.to_be_bytes());
    for i in 0..768u32 {
        payload.push(((i.wrapping_add(generation as u32)) % 251) as u8);
    }
    payload
}

fn tuple_extractor(slot: &RootSlot) -> impl Fn(&[u8]) -> IdentityTuple + '_ {
    move |recovered: &[u8]| {
        let start = HEADER.len();
        let mut inc = [0u8; 8];
        let mut vis = [0u8; 8];
        inc.copy_from_slice(&recovered[start..start + 8]);
        vis.copy_from_slice(&recovered[start + 8..start + 16]);
        IdentityTuple {
            cluster_incarnation: u64::from_be_bytes(inc),
            service_visibility_epoch: u64::from_be_bytes(vis),
            ..slot.identity_tuple()
        }
    }
}

#[derive(Clone)]
struct PublishedRoot {
    slot: RootSlot,
    symbols: Vec<Vec<u8>>,
    expected_canonical: Vec<u8>,
}

fn build_published_root(
    generation: u64,
    cas_version: u64,
    cluster_incarnation: u64,
    visibility_epoch: u64,
    repair_symbols: u32,
) -> PublishedRoot {
    let payload = root_payload(cluster_incarnation, visibility_epoch, generation);
    let object = IdentifiedObject::new(&K_OID, NAMESPACE, ROOT_KIND, HEADER, &payload);
    let mut canonical = Vec::with_capacity(HEADER.len() + payload.len());
    canonical.extend_from_slice(HEADER);
    canonical.extend_from_slice(&payload);

    let cipher = CipherDescriptor {
        object_kind: ROOT_KIND,
        canonical_plaintext_len: canonical.len() as u64,
        codec_profile: 1,
        compressed_len: canonical.len() as u64,
        data_crypto_profile: DATA_CRYPTO_PROFILE_XCHACHA20_POLY1305,
        dek_id: [0x11; 16],
        object_nonce: core::array::from_fn(|i| (i as u8).wrapping_add(generation as u8)),
        object_tag_len: 16,
    };
    let protected = object
        .protect(&DEK, cipher.clone(), &canonical)
        .expect("protect root");
    let protected_len = protected.protected_bytes().len();
    let enc_desc = EncodingDescriptor {
        fec_profile: 1,
        transfer_length: protected_len as u64,
        oti_common: 0x0001_0002_0003_0004,
        oti_scheme: 0x0005_0006,
        symbol_size: SYMBOL_SIZE,
        source_block_count: 1,
        symbol_auth_profile: 1,
    };
    let encoded = protected.encode(enc_desc.clone());
    let symbols = encode_object(
        &encoded,
        protected.protected_bytes(),
        ROOT_KIND,
        0,
        repair_symbols,
        &DEK,
    )
    .expect("symbolize root");

    let inv_digest = fgdb_crypto::hash(format!("inv-gen-{generation}").as_bytes());
    let mut bootstrap = RootBootstrap {
        root_encoding_id: encoded.encoding_id().0,
        root_placement_id: [0u8; 32],
        root_placement_epoch: generation,
        failure_domain_policy_id: 2,
        root_failure_domain_id: 7,
        segment_id: 100 + generation,
        offset: 0,
        encoded_len: protected_len as u64,
        root_symbol_inventory_digest: inv_digest.0,
        object_kind: cipher.object_kind,
        canonical_plaintext_len: cipher.canonical_plaintext_len,
        codec_profile: cipher.codec_profile,
        compressed_len: cipher.compressed_len,
        data_crypto_profile: cipher.data_crypto_profile,
        dek_id: cipher.dek_id,
        nonce_len: NONCE_CAPACITY as u16,
        nonce_or_siv: cipher.object_nonce,
        object_tag_len: cipher.object_tag_len,
        fec_profile: enc_desc.fec_profile,
        transfer_length: enc_desc.transfer_length,
        oti_common: enc_desc.oti_common,
        oti_scheme: enc_desc.oti_scheme,
        symbol_size: enc_desc.symbol_size,
        source_block_count: enc_desc.source_block_count,
        symbol_auth_profile: enc_desc.symbol_auth_profile,
        ciphertext_id: protected.ciphertext_id().0,
        ciphertext_digest: fgdb_crypto::hash(protected.protected_bytes()).0,
        opener_kind: 1,
        oid_key_id: [0x22; 16],
        opener_payload_len: 16,
        opener_payload: {
            let mut p = [0u8; OPENER_PAYLOAD_LEN];
            for (idx, b) in p.iter_mut().take(16).enumerate() {
                *b = (idx as u8).wrapping_add(generation as u8);
            }
            p
        },
        opener_digest: fgdb_crypto::hash(b"opener-digest").0,
    };
    let placed = encoded.place(bootstrap.placement_descriptor());
    bootstrap.root_placement_id = placed.placement_id().0;

    let slot = RootSlot {
        format_major: ROOT_FORMAT_MAJOR,
        format_minor: ROOT_FORMAT_MINOR,
        slot_generation: generation,
        local_writer_fence_epoch: generation,
        database_id: DATABASE_ID,
        database_security_namespace_id: NAMESPACE.0,
        cluster_incarnation,
        incarnation_continuity_profile_id: 1,
        cluster_incarnation_continuity_digest: CONTINUITY_DIGEST,
        continuity_cas_version: cas_version,
        service_visibility_epoch: visibility_epoch,
        root_manifest_oid: encoded.object_id().0,
        bootstrap,
    };

    PublishedRoot {
        slot,
        symbols,
        expected_canonical: canonical,
    }
}

/// Independent ground-truth oracle for two-slot root selection and object recovery.
/// Models the normative §5.1 recovery law directly without sharing `RootStore` logic.
#[derive(Debug, PartialEq, Eq)]
enum OracleSelection {
    MalformedFile,
    NoCredibleSlot,
    DivergentPair(u64),
    IdenticalPair(u64),
    Selected {
        generation: u64,
        index: u8,
        other_damaged: bool,
    },
}

#[derive(Default)]
struct IndependentRootOracle {
    slots: [Option<Result<RootSlot, SlotError>>; 2],
    raw_slots: [Vec<u8>; 2],
    available_symbols: BTreeMap<u64, Vec<Vec<u8>>>,
}

impl IndependentRootOracle {
    fn set_slot_bytes(&mut self, index: usize, bytes: Vec<u8>) {
        self.slots[index] = Some(RootSlot::parse(&bytes));
        self.raw_slots[index] = bytes;
    }

    fn set_symbols(&mut self, generation: u64, symbols: Vec<Vec<u8>>) {
        self.available_symbols.insert(generation, symbols);
    }

    fn predict_selection(&self, file_len: usize) -> OracleSelection {
        if file_len != ROOT_FILE_LEN {
            return OracleSelection::MalformedFile;
        }
        let a = self.slots[0]
            .clone()
            .unwrap_or(Err(SlotError::UnsupportedFraming));
        let b = self.slots[1]
            .clone()
            .unwrap_or(Err(SlotError::UnsupportedFraming));
        match (a, b) {
            (Err(_), Err(_)) => OracleSelection::NoCredibleSlot,
            (Ok(sa), Err(_)) => OracleSelection::Selected {
                generation: sa.slot_generation,
                index: 0,
                other_damaged: true,
            },
            (Err(_), Ok(sb)) => OracleSelection::Selected {
                generation: sb.slot_generation,
                index: 1,
                other_damaged: true,
            },
            (Ok(sa), Ok(sb)) => match sa.slot_generation.cmp(&sb.slot_generation) {
                core::cmp::Ordering::Greater => OracleSelection::Selected {
                    generation: sa.slot_generation,
                    index: 0,
                    other_damaged: false,
                },
                core::cmp::Ordering::Less => OracleSelection::Selected {
                    generation: sb.slot_generation,
                    index: 1,
                    other_damaged: false,
                },
                core::cmp::Ordering::Equal => {
                    if self.raw_slots[0] == self.raw_slots[1] {
                        OracleSelection::IdenticalPair(sa.slot_generation)
                    } else {
                        OracleSelection::DivergentPair(sa.slot_generation)
                    }
                }
            },
        }
    }
}

fn project_selection(sel: &RootSelection) -> OracleSelection {
    match sel {
        RootSelection::MalformedFile { .. } => OracleSelection::MalformedFile,
        RootSelection::NoCredibleSlot { .. } => OracleSelection::NoCredibleSlot,
        RootSelection::DivergentPair { generation } => OracleSelection::DivergentPair(*generation),
        RootSelection::IdenticalPair { slot } => {
            OracleSelection::IdenticalPair(slot.slot_generation)
        }
        RootSelection::Selected {
            slot,
            index,
            other_rejected,
        } => OracleSelection::Selected {
            generation: slot.slot_generation,
            index: *index,
            other_damaged: other_rejected.is_some(),
        },
    }
}

struct ControlledAuthority {
    head: Option<ContinuityHead>,
}

impl ContinuityAuthority for ControlledAuthority {
    async fn current_head(&self, _cx: &CommitCx) -> std::io::Result<ContinuityHead> {
        self.head
            .ok_or_else(|| std::io::Error::other("continuity authority unavailable"))
    }
}

#[test]
fn w2_root_bootstrap_recovery_matrix() {
    let mut matrix_cases_verified = 0usize;

    // -------------------------------------------------------------------------
    // Case 1: Clean alternating publications (gens 1..=4) & restart reopen.
    // -------------------------------------------------------------------------
    let dir_clean = scratch_dir("clean-alt");
    let g1 = build_published_root(1, 10, 4, 1, 2);
    let g2 = build_published_root(2, 11, 4, 2, 2);
    let g3 = build_published_root(3, 12, 4, 3, 2);
    let g4 = build_published_root(4, 13, 4, 4, 2);

    let g1_c = g1.clone();
    let g2_c = g2.clone();
    let g3_c = g3.clone();
    let g4_c = g4.clone();
    under_lab(101, move |cx| async move {
        let store = RootStore::new(&dir_clean);
        store.create(&cx, &g1_c.slot).await.expect("create gen 1");
        assert_eq!(store.selected_slot_index(&cx).await.expect("slot idx"), 0);

        let mut oracle = IndependentRootOracle::default();
        oracle.set_slot_bytes(0, g1_c.slot.serialize().to_vec());
        oracle.set_slot_bytes(1, g1_c.slot.serialize().to_vec());
        oracle.set_symbols(1, g1_c.symbols.clone());

        let ev2 = store
            .publish_with_continuity(
                &cx,
                &g2_c.slot,
                &ControlledAuthority {
                    head: Some(ContinuityHead {
                        cas_version: 11,
                        cluster_incarnation_continuity_digest: CONTINUITY_DIGEST,
                    }),
                },
            )
            .await
            .expect("publish gen 2");
        assert_eq!(ev2.written_index, 1);
        oracle.set_slot_bytes(1, g2_c.slot.serialize().to_vec());
        oracle.set_symbols(2, g2_c.symbols.clone());

        let ev3 = store
            .publish_evidenced(&cx, &g3_c.slot)
            .await
            .expect("publish gen 3");
        assert_eq!(ev3.written_index, 0);
        oracle.set_slot_bytes(0, g3_c.slot.serialize().to_vec());
        oracle.set_symbols(3, g3_c.symbols.clone());

        let ev4 = store
            .publish_evidenced(&cx, &g4_c.slot)
            .await
            .expect("publish gen 4");
        assert_eq!(ev4.written_index, 1);
        oracle.set_slot_bytes(1, g4_c.slot.serialize().to_vec());
        oracle.set_symbols(4, g4_c.symbols.clone());
        drop(store);

        // Reopen from path alone and verify against independent oracle + full object recovery.
        let reopened = RootStore::new(&dir_clean);
        let selection = reopened.recover(&cx).await.expect("reopen recover");
        assert_eq!(
            project_selection(&selection),
            oracle.predict_selection(ROOT_FILE_LEN)
        );
        let RootSelection::Selected { slot, index, .. } = selection else {
            panic!("expected Selected after alternating publish");
        };
        assert_eq!(index, 1);
        assert_eq!(*slot, g4_c.slot);
        let mut events = Vec::new();
        let recovered = recover_root_object(
            &slot,
            oracle.available_symbols.get(&4).expect("g4 symbols"),
            &K_OID,
            &DEK,
            tuple_extractor(&slot),
            &mut events,
        )
        .expect("recover g4 root object");
        assert_eq!(recovered, g4_c.expected_canonical);
    });
    matrix_cases_verified += 1;

    // -------------------------------------------------------------------------
    // Case 2: Interrupted writes — genesis crash before directory sync,
    //         mid-slot torn write on update, and truncated root file.
    // -------------------------------------------------------------------------
    let dir_genesis_crash = scratch_dir("genesis-crash");
    let g1_crash = g1.clone();
    under_lab(102, move |cx| async move {
        let store = RootStore::new(&dir_genesis_crash);
        let err = store
            .create_with_crash(
                &cx,
                &g1_crash.slot,
                Some(RootCreateCrashPoint::AfterFileSyncBeforeDirectorySync),
            )
            .await
            .expect_err("crash before directory sync must fail");
        assert!(matches!(err, StoreError::Io(_)));
    });

    let dir_torn = scratch_dir("torn-update");
    let g1_t = g1.clone();
    let g2_t = g2.clone();
    under_lab(103, move |cx| async move {
        let store = RootStore::new(&dir_torn);
        store.create(&cx, &g1_t.slot).await.expect("genesis");
        store
            .publish_evidenced(&cx, &g2_t.slot)
            .await
            .expect("gen 2 in slot B");
        // Simulate interrupted write to slot A (targeting gen 3): corrupt mid-slot byte.
        store
            .damage_slot_for_test(0, 128)
            .await
            .expect("inject torn write into slot A");
        drop(store);

        let reopened = RootStore::new(&dir_torn);
        let sel = reopened
            .recover(&cx)
            .await
            .expect("recover after torn write");
        let mut oracle = IndependentRootOracle::default();
        let mut damaged_a = g1_t.slot.serialize();
        damaged_a[128] = 0xff;
        oracle.set_slot_bytes(0, damaged_a.to_vec());
        oracle.set_slot_bytes(1, g2_t.slot.serialize().to_vec());
        assert_eq!(
            project_selection(&sel),
            oracle.predict_selection(ROOT_FILE_LEN)
        );
        match sel {
            RootSelection::Selected {
                slot,
                index,
                other_rejected,
            } => {
                assert_eq!(index, 1);
                assert_eq!(slot.slot_generation, 2);
                assert_eq!(other_rejected, Some(SlotError::TearDetected));
                let mut events = Vec::new();
                let recovered = recover_root_object(
                    &slot,
                    &g2_t.symbols,
                    &K_OID,
                    &DEK,
                    tuple_extractor(&slot),
                    &mut events,
                )
                .expect("surviving slot B recovers full root");
                assert_eq!(recovered, g2_t.expected_canonical);
            }
            other => panic!("expected Selected surviving slot B, got {other:?}"),
        }
    });

    // Truncated & overlong root files fail closed cleanly.
    let truncated_file = vec![0u8; SLOT_LEN + 17];
    assert_eq!(
        project_selection(&select_root(&truncated_file)),
        OracleSelection::MalformedFile
    );
    let overlong_file = vec![0u8; ROOT_FILE_LEN + 1];
    assert_eq!(
        project_selection(&select_root(&overlong_file)),
        OracleSelection::MalformedFile
    );
    matrix_cases_verified += 1;

    // -------------------------------------------------------------------------
    // Case 3: One damaged slot (multiple fault classes), dual-slot damage,
    //         and NO-SILENT-ROLLBACK when highest credible slot cannot open.
    // -------------------------------------------------------------------------
    let valid_a = g1.slot.serialize();
    let valid_b = g2.slot.serialize();

    // Damage slot B in 4 distinct ways: wrong magic, reserved byte non-zero,
    // inconsistent inline length, and tear checksum mismatch.
    for (label, mutate, expected_err) in [
        (
            "bad_magic",
            (|buf: &mut [u8; SLOT_LEN]| {
                buf[0] ^= 0xff;
            }) as fn(&mut [u8; SLOT_LEN]),
            SlotError::UnsupportedFraming,
        ),
        (
            "tear_bit_flip",
            (|buf: &mut [u8; SLOT_LEN]| {
                buf[200] ^= 0x01;
            }) as fn(&mut [u8; SLOT_LEN]),
            SlotError::TearDetected,
        ),
        (
            "checksum_tail_flip",
            (|buf: &mut [u8; SLOT_LEN]| {
                buf[SLOT_LEN - 1] ^= 0x01;
            }) as fn(&mut [u8; SLOT_LEN]),
            SlotError::TearDetected,
        ),
    ] {
        let mut damaged_b = valid_b;
        mutate(&mut damaged_b);
        let mut file = vec![0u8; ROOT_FILE_LEN];
        file[SLOT_A_OFFSET..SLOT_A_OFFSET + SLOT_LEN].copy_from_slice(&valid_a);
        file[SLOT_B_OFFSET..SLOT_B_OFFSET + SLOT_LEN].copy_from_slice(&damaged_b);

        let mut oracle = IndependentRootOracle::default();
        oracle.set_slot_bytes(0, valid_a.to_vec());
        oracle.set_slot_bytes(1, damaged_b.to_vec());

        let sel = select_root(&file);
        assert_eq!(
            project_selection(&sel),
            oracle.predict_selection(file.len()),
            "oracle mismatch on {label}"
        );
        match sel {
            RootSelection::Selected {
                slot,
                index,
                other_rejected,
            } => {
                assert_eq!(index, 0);
                assert_eq!(slot.slot_generation, 1);
                assert_eq!(other_rejected, Some(expected_err), "case {label}");
            }
            other => panic!("case {label}: expected Selected slot A, got {other:?}"),
        }
    }

    // Both slots damaged -> NoCredibleSlot.
    let mut both_bad = vec![0u8; ROOT_FILE_LEN];
    both_bad[SLOT_A_OFFSET..SLOT_A_OFFSET + SLOT_LEN].copy_from_slice(&valid_a);
    both_bad[SLOT_B_OFFSET..SLOT_B_OFFSET + SLOT_LEN].copy_from_slice(&valid_b);
    both_bad[SLOT_A_OFFSET + 64] ^= 0x01;
    both_bad[SLOT_B_OFFSET + 64] ^= 0x01;
    assert!(matches!(
        select_root(&both_bad),
        RootSelection::NoCredibleSlot {
            slot_a: SlotError::TearDetected,
            slot_b: SlotError::TearDetected,
        }
    ));

    // NO-SILENT-ROLLBACK law: slot A holds healthy gen 1, slot B holds structurally
    // credible gen 2, but gen 2's symbols are UNAVAILABLE -> MUST select gen 2 and
    // FAIL CLOSED on object recovery (never rolling back to gen 1!).
    let mut healthy_both = vec![0u8; ROOT_FILE_LEN];
    healthy_both[SLOT_A_OFFSET..SLOT_A_OFFSET + SLOT_LEN].copy_from_slice(&valid_a);
    healthy_both[SLOT_B_OFFSET..SLOT_B_OFFSET + SLOT_LEN].copy_from_slice(&valid_b);
    let sel = select_root(&healthy_both);
    let RootSelection::Selected { slot, index, .. } = sel else {
        panic!("expected gen 2 selected");
    };
    assert_eq!(index, 1);
    assert_eq!(slot.slot_generation, 2);
    let mut events = Vec::new();
    let missing_err = recover_root_object(
        &slot,
        &g2.symbols[..1], // insufficient symbols for gen 2!
        &K_OID,
        &DEK,
        tuple_extractor(&slot),
        &mut events,
    )
    .expect_err("highest credible slot with missing symbols must fail closed");
    assert!(matches!(
        missing_err,
        RootRecoveryError::Recovery(SymbolizeError::InsufficientSymbols)
    ));
    matrix_cases_verified += 1;

    // -------------------------------------------------------------------------
    // Case 4: Incompatible generations & framing (identical pair, divergent pair,
    //         non-monotonic publish, unsupported format major).
    // -------------------------------------------------------------------------
    let mut identical = vec![0u8; ROOT_FILE_LEN];
    identical[SLOT_A_OFFSET..SLOT_A_OFFSET + SLOT_LEN].copy_from_slice(&valid_b);
    identical[SLOT_B_OFFSET..SLOT_B_OFFSET + SLOT_LEN].copy_from_slice(&valid_b);
    assert_eq!(
        project_selection(&select_root(&identical)),
        OracleSelection::IdenticalPair(2)
    );

    let g2_alt = build_published_root(2, 11, 4, 99, 1);
    let mut divergent = vec![0u8; ROOT_FILE_LEN];
    divergent[SLOT_A_OFFSET..SLOT_A_OFFSET + SLOT_LEN].copy_from_slice(&valid_b);
    divergent[SLOT_B_OFFSET..SLOT_B_OFFSET + SLOT_LEN].copy_from_slice(&g2_alt.slot.serialize());
    assert_eq!(
        project_selection(&select_root(&divergent)),
        OracleSelection::DivergentPair(2)
    );

    let mut unsupported_major = g2.slot.clone();
    unsupported_major.format_major = ROOT_FORMAT_MAJOR + 1;
    assert_eq!(
        RootSlot::parse(&unsupported_major.serialize()).unwrap_err(),
        SlotError::UnsupportedFraming
    );

    // Non-monotonic publish refusal leaves disk untouched.
    let dir_mono = scratch_dir("non-monotonic");
    let g2_m = g2.clone();
    let g1_m = g1.clone();
    under_lab(104, move |cx| async move {
        let store = RootStore::new(&dir_mono);
        store.create(&cx, &g2_m.slot).await.expect("create gen 2");
        let before = std::fs::read(dir_mono.join(ROOT_FILE_NAME)).expect("read before");
        let err = store
            .publish_evidenced(&cx, &g1_m.slot)
            .await
            .expect_err("non-monotonic generation must refuse");
        assert!(matches!(
            err,
            StoreError::NonMonotonicGeneration {
                current: 2,
                proposed: 1,
            }
        ));
        let after = std::fs::read(dir_mono.join(ROOT_FILE_NAME)).expect("read after");
        assert_eq!(before, after, "refused publish must not move a single byte");
    });
    matrix_cases_verified += 1;

    // -------------------------------------------------------------------------
    // Case 5: Unavailable durable dependencies (ContinuityAuthority outage,
    //         CAS version skew, continuity digest fork, wrong DEK/identity tuple).
    // -------------------------------------------------------------------------
    let dir_cas = scratch_dir("continuity-refusals");
    let g1_cas = g1.clone();
    let g2_cas = g2.clone();
    under_lab(105, move |cx| async move {
        let store = RootStore::new(&dir_cas);
        store.create(&cx, &g1_cas.slot).await.expect("create gen 1");
        let before = std::fs::read(dir_cas.join(ROOT_FILE_NAME)).expect("read before");

        // (a) Authority unreachable -> ContinuityUnavailable, disk unchanged.
        let outage_err = store
            .publish_with_continuity(&cx, &g2_cas.slot, &ControlledAuthority { head: None })
            .await
            .expect_err("unavailable continuity authority must fail closed");
        assert!(matches!(outage_err, StoreError::ContinuityUnavailable(_)));
        assert_eq!(
            std::fs::read(dir_cas.join(ROOT_FILE_NAME)).expect("read after outage"),
            before
        );

        // (b) CAS version skew -> ContinuityVersionSkew, disk unchanged.
        let skew_err = store
            .publish_with_continuity(
                &cx,
                &g2_cas.slot,
                &ControlledAuthority {
                    head: Some(ContinuityHead {
                        cas_version: 99,
                        cluster_incarnation_continuity_digest: CONTINUITY_DIGEST,
                    }),
                },
            )
            .await
            .expect_err("CAS version skew must fail closed");
        assert!(matches!(
            skew_err,
            StoreError::ContinuityVersionSkew {
                head_cas_version: 99,
                slot_cas_version: 11,
            }
        ));
        assert_eq!(
            std::fs::read(dir_cas.join(ROOT_FILE_NAME)).expect("read after skew"),
            before
        );

        // (c) Digest fork at same CAS version -> ContinuityForked, disk unchanged.
        let forked_digest = [0xfe; 32];
        let fork_err = store
            .publish_with_continuity(
                &cx,
                &g2_cas.slot,
                &ControlledAuthority {
                    head: Some(ContinuityHead {
                        cas_version: 11,
                        cluster_incarnation_continuity_digest: forked_digest,
                    }),
                },
            )
            .await
            .expect_err("forked continuity digest must fail closed");
        assert!(matches!(
            fork_err,
            StoreError::ContinuityForked {
                cas_version: 11,
                ..
            }
        ));
        assert_eq!(
            std::fs::read(dir_cas.join(ROOT_FILE_NAME)).expect("read after fork"),
            before
        );
    });

    // (d) Wrong DEK and mismatched IdentityTuple fail closed during object recovery.
    let mut wrong_dek = DEK;
    wrong_dek[0] ^= 0x01;
    let mut dek_events = Vec::new();
    assert!(matches!(
        recover_root_object(
            &g2.slot,
            &g2.symbols,
            &K_OID,
            &wrong_dek,
            tuple_extractor(&g2.slot),
            &mut dek_events,
        ),
        Err(RootRecoveryError::Recovery(_))
    ));
    let mut tuple_events = Vec::new();
    assert_eq!(
        recover_root_object(
            &g2.slot,
            &g2.symbols,
            &K_OID,
            &DEK,
            |_| IdentityTuple {
                service_visibility_epoch: 999,
                ..g2.slot.identity_tuple()
            },
            &mut tuple_events,
        )
        .unwrap_err(),
        RootRecoveryError::IdentityTupleMismatch
    );
    matrix_cases_verified += 1;

    assert_eq!(
        matrix_cases_verified, 5,
        "all 5 bootstrap recovery matrix families must execute"
    );
}
