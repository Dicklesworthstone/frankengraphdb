//! Static BLAKE3 four-layer object-identity recomputation checker (`§5.1`).
//!
//! Registered checker symbol: `idr_blake3_identity_recompute` (`registries/checker_index.toml`).
//!
//! Pins the exact 32-byte V1 BLAKE3 digests for all four noncircular identity layers
//! (`ObjectId`, `CiphertextId`, `EncodingId`, `PlacementId`) plus the derived per-encoding
//! symbol-authentication key (`K_symbol`). Independently recomputes each digest directly
//! through `fgdb_crypto::Hasher` using the normative §5.1 domain strings, and verifies that
//! mutating a domain, namespace, key, single byte, encoding parameter, or placement parameter
//! independently produces the exact expected mismatch WITHOUT refreshing reference data.

#![forbid(unsafe_code)]

use fgdb_chronicle::identity::{
    CIPHERTEXT_IDENTITY_DOMAIN, CipherDescriptor, CryptoVerificationEvent, EncodedObject,
    EncodingDescriptor, IdentifiedObject, IdentityMismatch, LocationForm, PlacementDescriptor,
    VerificationFailureClass, VerificationOperation,
};
use fgdb_crypto::{
    DATA_CRYPTO_PROFILE_XCHACHA20_POLY1305, Digest, ENCODING_IDENTITY_DOMAIN, Hasher,
    LOGICAL_IDENTITY_DOMAIN, PLACEMENT_IDENTITY_DOMAIN, SYMBOL_AUTH_PROFILE_BLAKE3_128,
    symbol_auth_key,
};
use fgdb_types::{DatabaseSecurityNamespaceId, LogicalObjectKindCode, ObjectId};

const K_OID_V1: [u8; 32] = [
    0x07, 0x0a, 0x0d, 0x10, 0x13, 0x16, 0x19, 0x1c, 0x1f, 0x22, 0x25, 0x28, 0x2b, 0x2e, 0x31, 0x34,
    0x37, 0x3a, 0x3d, 0x40, 0x43, 0x46, 0x49, 0x4c, 0x4f, 0x52, 0x55, 0x58, 0x5b, 0x5e, 0x61, 0x64,
];

const DEK_V1: [u8; 32] = [
    0x01, 0x0c, 0x17, 0x22, 0x2d, 0x38, 0x43, 0x4e, 0x59, 0x64, 0x6f, 0x7a, 0x85, 0x90, 0x9b, 0xa6,
    0xb1, 0xbc, 0xc7, 0xd2, 0xdd, 0xe8, 0xf3, 0xfe, 0x09, 0x14, 0x1f, 0x2a, 0x35, 0x40, 0x4b, 0x56,
];

const NAMESPACE_V1: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([
    0x5a, 0x5b, 0x58, 0x59, 0x5e, 0x5f, 0x5c, 0x5d, 0x52, 0x53, 0x50, 0x51, 0x56, 0x57, 0x54, 0x55,
    0x4a, 0x4b, 0x48, 0x49, 0x4e, 0x4f, 0x4c, 0x4d, 0x42, 0x43, 0x40, 0x41, 0x46, 0x47, 0x44, 0x45,
]);

const HEADER_V1: &[u8] = b"fgdb-v1-identity-header";
const PAYLOAD_V1: &[u8] = b"fgdb-v1-canonical-logical-payload:0123456789abcdef";
const KIND_V1: u16 = LogicalObjectKindCode::CommitCapsule.code();

fn cipher_v1() -> CipherDescriptor {
    CipherDescriptor {
        object_kind: KIND_V1,
        canonical_plaintext_len: (HEADER_V1.len() + PAYLOAD_V1.len()) as u64,
        codec_profile: 1,
        compressed_len: (HEADER_V1.len() + PAYLOAD_V1.len()) as u64,
        data_crypto_profile: DATA_CRYPTO_PROFILE_XCHACHA20_POLY1305,
        dek_id: [0x21; 16],
        object_nonce: [0x42; 24],
        object_tag_len: 16,
    }
}

fn encoding_v1(transfer_length: u64) -> EncodingDescriptor {
    EncodingDescriptor {
        fec_profile: 1,
        transfer_length,
        oti_common: 0x0001_0002_0003_0004,
        oti_scheme: 0x0005_0006,
        symbol_size: 256,
        source_block_count: 1,
        symbol_auth_profile: SYMBOL_AUTH_PROFILE_BLAKE3_128,
    }
}

fn placement_v1(encoded_len: u64) -> PlacementDescriptor {
    PlacementDescriptor {
        placement_epoch: 7,
        failure_domain_policy: 2,
        location_form: LocationForm::ContiguousSpan {
            failure_domain_id: 3,
            segment_id: 19,
            offset: 4096,
            encoded_len,
            symbol_inventory_digest: Digest([0x99; 32]),
        },
    }
}

// Static V1 BLAKE3 reference digests (pinned immutable constants — never auto-refreshed).
const GOLDEN_OBJECT_ID_V1: [u8; 32] = [
    0x23, 0x80, 0xca, 0x2f, 0x3e, 0x22, 0xbf, 0xb8, 0xcc, 0x58, 0x88, 0x93, 0xba, 0x8f, 0x50, 0x1b,
    0xba, 0x50, 0x9a, 0xe8, 0xa5, 0xb8, 0x32, 0x7c, 0xb6, 0x13, 0xac, 0x37, 0x0c, 0x30, 0xaa, 0xe1,
];
const GOLDEN_CIPHERTEXT_ID_V1: [u8; 32] = [
    0xf9, 0xfe, 0x04, 0x01, 0x89, 0x2c, 0x72, 0xfd, 0x3b, 0xe8, 0x93, 0x5c, 0x56, 0xc5, 0xd2, 0xfb,
    0xec, 0x56, 0xce, 0x31, 0x34, 0xce, 0x37, 0xfd, 0xe5, 0x9f, 0x38, 0x2a, 0x6b, 0x0e, 0x08, 0xdf,
];
const GOLDEN_ENCODING_ID_V1: [u8; 32] = [
    0x55, 0x03, 0x12, 0x2a, 0x6e, 0x9e, 0xd0, 0x49, 0xaf, 0xe2, 0x13, 0x66, 0x51, 0x1e, 0x32, 0x83,
    0xd0, 0xdd, 0x7c, 0x18, 0x98, 0xb3, 0x9d, 0x82, 0x88, 0x25, 0x91, 0x11, 0x52, 0x14, 0x72, 0x09,
];
const GOLDEN_PLACEMENT_ID_V1: [u8; 32] = [
    0x24, 0xca, 0xe7, 0xf9, 0x0d, 0x1a, 0xa8, 0xc0, 0x7b, 0xe5, 0xec, 0xfa, 0x14, 0x07, 0x23, 0x21,
    0x5a, 0x20, 0xb6, 0x12, 0x15, 0xbf, 0x6a, 0x6d, 0x00, 0xa7, 0x6d, 0x7a, 0xd8, 0x99, 0xc2, 0xc4,
];
const GOLDEN_SYMBOL_AUTH_KEY_V1: [u8; 32] = [
    0xcc, 0xfe, 0xda, 0x2e, 0x58, 0x09, 0xc5, 0x58, 0x6a, 0x8d, 0xf4, 0xa0, 0x95, 0xd5, 0x26, 0x89,
    0xd2, 0x1e, 0x2d, 0xbe, 0x4b, 0x8d, 0xe1, 0xbd, 0x37, 0xe0, 0x7e, 0x3f, 0x41, 0xef, 0xde, 0x48,
];

fn manual_object_id(
    domain: &[u8],
    k_oid: &[u8; 32],
    namespace: &[u8; 32],
    object_kind: u16,
    header: &[u8],
    payload: &[u8],
) -> [u8; 32] {
    let mut h = Hasher::new_keyed(k_oid);
    h.update(domain);
    h.update(namespace);
    h.update(&object_kind.to_le_bytes());
    h.update(header);
    h.update(payload);
    h.finalize().0
}

fn manual_ciphertext_id(domain: &[u8], descriptor: &CipherDescriptor, sealed: &[u8]) -> [u8; 32] {
    let tag_start = sealed.len() - usize::from(descriptor.object_tag_len);
    let mut h = Hasher::new();
    h.update(domain);
    h.update(&descriptor.canonical_bytes());
    h.update(&sealed[..tag_start]);
    h.update(&sealed[tag_start..]);
    h.finalize().0
}

fn manual_encoding_id(
    domain: &[u8],
    ciphertext_id: [u8; 32],
    enc: &EncodingDescriptor,
) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(domain);
    h.update(&ciphertext_id);
    h.update(&enc.fec_profile.to_le_bytes());
    h.update(&enc.transfer_length.to_le_bytes());
    h.update(&enc.oti_common.to_le_bytes());
    h.update(&enc.oti_scheme.to_le_bytes());
    h.update(&enc.symbol_size.to_le_bytes());
    h.update(&enc.source_block_count.to_le_bytes());
    h.update(&enc.symbol_auth_profile.to_le_bytes());
    h.finalize().0
}

fn manual_placement_id(
    domain: &[u8],
    encoding_id: [u8; 32],
    place: &PlacementDescriptor,
) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(domain);
    h.update(&encoding_id);
    h.update(&place.placement_epoch.to_le_bytes());
    h.update(&place.failure_domain_policy.to_le_bytes());
    match place.location_form {
        LocationForm::ContiguousSpan {
            failure_domain_id,
            segment_id,
            offset,
            encoded_len,
            symbol_inventory_digest,
        } => {
            h.update(&[0x01]);
            h.update(&failure_domain_id.to_le_bytes());
            h.update(&segment_id.to_le_bytes());
            h.update(&offset.to_le_bytes());
            h.update(&encoded_len.to_le_bytes());
            h.update(&symbol_inventory_digest.0);
        }
        _ => unreachable!("V1 golden fixture uses ContiguousSpan"),
    }
    h.finalize().0
}

#[test]
fn idr_blake3_identity_recompute() {
    let mut canonical_compressed = Vec::with_capacity(HEADER_V1.len() + PAYLOAD_V1.len());
    canonical_compressed.extend_from_slice(HEADER_V1);
    canonical_compressed.extend_from_slice(PAYLOAD_V1);

    let identified = IdentifiedObject::new(&K_OID_V1, NAMESPACE_V1, KIND_V1, HEADER_V1, PAYLOAD_V1);
    let protected = identified
        .clone()
        .protect(&DEK_V1, cipher_v1(), &canonical_compressed)
        .expect("V1 protect");
    let transfer_len = protected.protected_bytes().len() as u64;
    let enc_desc = encoding_v1(transfer_len);
    let encoded = protected.encode(enc_desc.clone());
    let place_desc = placement_v1(transfer_len);
    let placed = encoded.place(place_desc.clone());
    let sym_key = symbol_auth_key(&DEK_V1, &encoded.encoding_id());

    // 1. Verify Chronicle pipeline matches independent manual BLAKE3 §5.1 transcripts.
    let exp_oid = manual_object_id(
        LOGICAL_IDENTITY_DOMAIN,
        &K_OID_V1,
        &NAMESPACE_V1.0,
        KIND_V1,
        HEADER_V1,
        PAYLOAD_V1,
    );
    let exp_cid = manual_ciphertext_id(
        CIPHERTEXT_IDENTITY_DOMAIN,
        protected.descriptor(),
        protected.protected_bytes(),
    );
    let exp_eid = manual_encoding_id(ENCODING_IDENTITY_DOMAIN, exp_cid, &enc_desc);
    let exp_pid = manual_placement_id(PLACEMENT_IDENTITY_DOMAIN, exp_eid, &place_desc);

    assert_eq!(identified.object_id().0, exp_oid);
    assert_eq!(protected.ciphertext_id().0, exp_cid);
    assert_eq!(encoded.encoding_id().0, exp_eid);
    assert_eq!(placed.placement_id().0, exp_pid);

    // 2. Verify every layer matches its static committed V1 golden digest.
    assert_eq!(
        identified.object_id().0,
        GOLDEN_OBJECT_ID_V1,
        "ObjectId drifted from static V1 golden"
    );
    assert_eq!(
        protected.ciphertext_id().0,
        GOLDEN_CIPHERTEXT_ID_V1,
        "CiphertextId drifted from static V1 golden: {:02x?}",
        protected.ciphertext_id().0
    );
    assert_eq!(
        encoded.encoding_id().0,
        GOLDEN_ENCODING_ID_V1,
        "EncodingId drifted from static V1 golden: {:02x?}",
        encoded.encoding_id().0
    );
    assert_eq!(
        placed.placement_id().0,
        GOLDEN_PLACEMENT_ID_V1,
        "PlacementId drifted from static V1 golden: {:02x?}",
        placed.placement_id().0
    );
    assert_eq!(
        sym_key, GOLDEN_SYMBOL_AUTH_KEY_V1,
        "K_symbol drifted from static V1 golden: {:02x?}",
        sym_key
    );

    // 3. Independent domain mutations must mismatch static goldens at every layer.
    assert_ne!(
        manual_object_id(
            b"fgdb:logical:v2",
            &K_OID_V1,
            &NAMESPACE_V1.0,
            KIND_V1,
            HEADER_V1,
            PAYLOAD_V1,
        ),
        GOLDEN_OBJECT_ID_V1,
        "logical domain change must move ObjectId"
    );
    let wrong_kind = IdentifiedObject::new(
        &K_OID_V1,
        NAMESPACE_V1,
        LogicalObjectKindCode::CommitMarker.code(),
        HEADER_V1,
        PAYLOAD_V1,
    );
    assert_ne!(
        wrong_kind.object_id().0,
        GOLDEN_OBJECT_ID_V1,
        "object_kind change must move ObjectId"
    );
    assert_ne!(
        manual_ciphertext_id(
            b"fgdb:ciphertext:v2",
            protected.descriptor(),
            protected.protected_bytes(),
        ),
        GOLDEN_CIPHERTEXT_ID_V1,
        "ciphertext domain change must move CiphertextId"
    );
    assert_ne!(
        manual_encoding_id(b"fgdb:encoding:v2", exp_cid, &enc_desc),
        GOLDEN_ENCODING_ID_V1,
        "encoding domain change must move EncodingId"
    );
    assert_ne!(
        manual_placement_id(b"fgdb:placement:v2", exp_eid, &place_desc),
        GOLDEN_PLACEMENT_ID_V1,
        "placement domain change must move PlacementId"
    );

    // 4. Independent namespace and K_oid mutations must move ObjectId & block dedup.
    let mut ns_mut = NAMESPACE_V1;
    ns_mut.0[0] ^= 0x01;
    let wrong_ns = IdentifiedObject::new(&K_OID_V1, ns_mut, KIND_V1, HEADER_V1, PAYLOAD_V1);
    assert_ne!(wrong_ns.object_id().0, GOLDEN_OBJECT_ID_V1);
    assert!(!identified.may_deduplicate_against(&wrong_ns));

    let mut key_mut = K_OID_V1;
    key_mut[31] ^= 0x80;
    let wrong_key = IdentifiedObject::new(&key_mut, NAMESPACE_V1, KIND_V1, HEADER_V1, PAYLOAD_V1);
    assert_ne!(wrong_key.object_id().0, GOLDEN_OBJECT_ID_V1);
    assert!(!identified.may_deduplicate_against(&wrong_key));

    // 5. Independent single-byte mutations in header, payload, and ciphertext.
    let mut header_mut = HEADER_V1.to_vec();
    header_mut[0] ^= 0x01;
    let wrong_header =
        IdentifiedObject::new(&K_OID_V1, NAMESPACE_V1, KIND_V1, &header_mut, PAYLOAD_V1);
    assert_ne!(wrong_header.object_id().0, GOLDEN_OBJECT_ID_V1);

    let mut payload_mut = PAYLOAD_V1.to_vec();
    let last_idx = payload_mut.len() - 1;
    payload_mut[last_idx] ^= 0x01;
    let wrong_payload =
        IdentifiedObject::new(&K_OID_V1, NAMESPACE_V1, KIND_V1, HEADER_V1, &payload_mut);
    assert_ne!(wrong_payload.object_id().0, GOLDEN_OBJECT_ID_V1);

    let mut bad_dek = DEK_V1;
    bad_dek[0] ^= 0x01;
    let mut events: Vec<CryptoVerificationEvent> = Vec::new();
    assert!(protected.open(&bad_dek, &mut events).is_err());
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].operation, VerificationOperation::ObjectOpen);
    assert_eq!(
        events[0].failure_class(),
        Some(VerificationFailureClass::Authentication)
    );

    // 6. Independent encoding mutation keeps ObjectId & CiphertextId invariant while
    //    moving EncodingId, PlacementId, and K_symbol, and fails descriptor recompute
    //    if paired with the golden EncodingId.
    let mut enc_mut = enc_desc;
    enc_mut.symbol_size = 512;
    let recoded = protected.encode(enc_mut.clone());
    assert_eq!(recoded.object_id().0, GOLDEN_OBJECT_ID_V1);
    assert_eq!(recoded.ciphertext_id().0, GOLDEN_CIPHERTEXT_ID_V1);
    assert_ne!(recoded.encoding_id().0, GOLDEN_ENCODING_ID_V1);
    assert_ne!(
        symbol_auth_key(&DEK_V1, &recoded.encoding_id()),
        GOLDEN_SYMBOL_AUTH_KEY_V1
    );
    let mut recode_events = Vec::new();
    let mismatch = EncodedObject::reconstruct(
        ObjectId(GOLDEN_OBJECT_ID_V1),
        cipher_v1(),
        Digest(GOLDEN_CIPHERTEXT_ID_V1),
        enc_mut,
        Digest(GOLDEN_ENCODING_ID_V1),
        &mut recode_events,
    );
    assert_eq!(mismatch.unwrap_err(), IdentityMismatch::EncodingId);

    // 7. Independent placement mutation keeps ObjectId, CiphertextId, and EncodingId
    //    invariant while moving PlacementId, and fails placement verification if paired
    //    with the golden PlacementId.
    let mut place_mut = place_desc;
    place_mut.placement_epoch += 1;
    let moved = encoded.place(place_mut.clone());
    assert_eq!(moved.object_id().0, GOLDEN_OBJECT_ID_V1);
    assert_eq!(moved.encoding_id().0, GOLDEN_ENCODING_ID_V1);
    assert_ne!(moved.placement_id().0, GOLDEN_PLACEMENT_ID_V1);
    let mut place_events = Vec::new();
    assert_eq!(
        encoded
            .verify_placement(
                &place_mut,
                Digest(GOLDEN_PLACEMENT_ID_V1),
                &mut place_events,
            )
            .unwrap_err(),
        IdentityMismatch::PlacementId
    );
}
