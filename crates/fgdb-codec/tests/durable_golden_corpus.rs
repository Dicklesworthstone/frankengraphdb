//! Versioned durable-format golden corpus replay and independent mutation checks.
//!
//! Registered checker symbol: `idr_golden_corpus_replay` (`registries/checker_index.toml`).
//!
//! Every golden vector below is a committed, static byte sequence for format version V1.
//! This harness NEVER recomputes or refreshes reference bytes at test time: any silent
//! change to wire framing, byte order, domain tagging, namespace binding, or codec
//! encoding causes an immediate mismatch against the pinned V1 bytes.

#![forbid(unsafe_code)]

use fgdb_codec::{bitpack, delta_varint, identity, varint};
use fgdb_types::{
    CanonicalBytes, CanonicalF64, CanonicalScalar, CommitSeq, DatabaseSecurityNamespaceId, EId,
    LogicalObjectKindCode, VId,
};

/// Corpus schema version tag bound into every namespaced envelope frame.
const GOLDEN_DOMAIN_V1: &[u8] = b"fgdb:durable-corpus:v1";
const GOLDEN_DOMAIN_V2: &[u8] = b"fgdb:durable-corpus:v2";

/// Pinned security namespace for versioned corpus frames.
const GOLDEN_NAMESPACE_V1: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([
    0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
]);

/// Deterministic codec tag inside the versioned corpus envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum GoldenEncodingTag {
    Varint = 0x01,
    DeltaVarint = 0x02,
    Bitpack = 0x03,
    OriginBirthKey = 0x04,
    CanonicalScalar = 0x05,
}

/// Build one canonical durable corpus frame:
/// `domain_len(u16 BE) || domain || namespace(32B) || object_kind(u16 LE) || encoding_tag(u8) || payload_len(u32 BE) || payload`.
fn build_corpus_frame(
    domain: &[u8],
    namespace: DatabaseSecurityNamespaceId,
    object_kind: LogicalObjectKindCode,
    encoding_tag: GoldenEncodingTag,
    payload: &[u8],
) -> Vec<u8> {
    let domain_len = u16::try_from(domain.len()).expect("domain fits u16");
    let payload_len = u32::try_from(payload.len()).expect("payload fits u32");
    let mut out = Vec::with_capacity(2 + domain.len() + 32 + 2 + 1 + 4 + payload.len());
    out.extend_from_slice(&domain_len.to_be_bytes());
    out.extend_from_slice(domain);
    out.extend_from_slice(&namespace.0);
    out.extend_from_slice(&object_kind.code().to_le_bytes());
    out.push(encoding_tag as u8);
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

// -----------------------------------------------------------------------------
// Static V1 Golden Vectors (immutable reference bytes — never auto-refreshed)
// -----------------------------------------------------------------------------

const GOLDEN_VARINT_VECTORS: &[(u64, &[u8])] = &[
    (0, &[0x00]),
    (1, &[0x01]),
    (127, &[0x7f]),
    (128, &[0x80, 0x01]),
    (16_383, &[0xff, 0x7f]),
    (16_384, &[0x80, 0x80, 0x01]),
    (
        u64::MAX,
        &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01],
    ),
];

const GOLDEN_DELTA_VARINT_VALUES: &[u64] = &[10, 10, 15, 143, 16_527];
const GOLDEN_DELTA_VARINT_BYTES: &[u8] = &[0x0a, 0x00, 0x05, 0x80, 0x01, 0x80, 0x80, 0x01];

const GOLDEN_BITPACK_8_VALUES: &[u64] = &[0x12, 0x34, 0x56, 0x78];
const GOLDEN_BITPACK_8_BYTES: &[u8] = &[0x12, 0x34, 0x56, 0x78];

const GOLDEN_BITPACK_4_FOR_BASE: u64 = 1_000_000;
const GOLDEN_BITPACK_4_FOR_VALUES: &[u64] = &[1_000_000, 1_000_001, 1_000_005, 1_000_015];
const GOLDEN_BITPACK_4_FOR_BYTES: &[u8] = &[0x10, 0xf5];

const GOLDEN_IDENTITY_PARTS_BE: [u8; 16] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0xab, 0xcd, 0xe1, 0x23, 0x45, 0x67, 0x89, 0xab,
];

const GOLDEN_ORIGIN_BIRTH_KEY_V1: [u8; identity::ORIGIN_BIRTH_ORDER_KEY_BYTES] = [
    // commit_seq = 0x0102_0304_0506_0708
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    // intent_ordinal = 0x1112_1314_1516_1718
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    // merge_ordinal = 0x2122_2324_2526_2728
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
    // VId = 0x3132_3334_3536_3738_393a_3b3c_3d3e_3f40
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40,
];

/// Pinned V1 golden canonical scalar bytes (`CanonicalScalar::encode`).
const GOLDEN_SCALAR_NULL: &[u8] = &[0x00];
const GOLDEN_SCALAR_BOOL_FALSE: &[u8] = &[0x01, 0x00];
const GOLDEN_SCALAR_BOOL_TRUE: &[u8] = &[0x01, 0x01];
const GOLDEN_SCALAR_INT_NEG_ONE: &[u8] = &[0x02, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
const GOLDEN_SCALAR_INT_ZERO: &[u8] = &[0x02, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
const GOLDEN_SCALAR_INT_42: &[u8] = &[0x02, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a];
const GOLDEN_SCALAR_FLOAT_ZERO: &[u8] = &[0x04, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

/// Pinned V1 namespaced delta-varint corpus frame (exact byte-for-byte golden).
const GOLDEN_DELTA_FRAME_V1: &[u8] = &[
    // domain_len = 22
    0x00, 0x16, // "fgdb:durable-corpus:v1"
    b'f', b'g', b'd', b'b', b':', b'd', b'u', b'r', b'a', b'b', b'l', b'e', b'-', b'c', b'o', b'r',
    b'p', b'u', b's', b':', b'v', b'1', // GOLDEN_NAMESPACE_V1
    0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
    // LogicalObjectKindCode::CommitCapsule = 0x000a LE
    0x0a, 0x00, // GoldenEncodingTag::DeltaVarint = 0x02
    0x02, // payload_len = 8 BE
    0x00, 0x00, 0x00, 0x08, // GOLDEN_DELTA_VARINT_BYTES
    0x0a, 0x00, 0x05, 0x80, 0x01, 0x80, 0x80, 0x01,
];

#[test]
fn idr_golden_corpus_replay() {
    // 1. Replay every pinned varint vector against static V1 bytes.
    for &(value, golden_bytes) in GOLDEN_VARINT_VECTORS {
        let encoded = varint::encode_u64(value);
        assert_eq!(
            encoded.as_bytes(),
            golden_bytes,
            "varint golden byte drift for {value}"
        );
        let decoded = varint::decode_u64(golden_bytes).expect("golden varint must decode");
        assert_eq!(decoded, value, "varint golden decode mismatch for {value}");
    }

    // 2. Replay pinned delta-varint vector.
    let delta_bytes = delta_varint::encode(GOLDEN_DELTA_VARINT_VALUES).expect("delta encode");
    assert_eq!(
        delta_bytes.as_slice(),
        GOLDEN_DELTA_VARINT_BYTES,
        "delta-varint golden byte drift"
    );
    let delta_decoded = delta_varint::decode(
        GOLDEN_DELTA_VARINT_BYTES,
        GOLDEN_DELTA_VARINT_VALUES.len(),
        delta_varint::EntryLimit::new(64),
    )
    .expect("golden delta-varint decode");
    assert_eq!(delta_decoded, GOLDEN_DELTA_VARINT_VALUES);

    // 3. Replay pinned bitpack & frame-of-reference vectors.
    let bp8 = bitpack::encode(GOLDEN_BITPACK_8_VALUES, 8).expect("bitpack-8 encode");
    assert_eq!(
        bp8.as_slice(),
        GOLDEN_BITPACK_8_BYTES,
        "bitpack-8 golden byte drift"
    );
    assert_eq!(
        bitpack::decode(GOLDEN_BITPACK_8_BYTES, GOLDEN_BITPACK_8_VALUES.len(), 8)
            .expect("bitpack-8 decode"),
        GOLDEN_BITPACK_8_VALUES
    );

    let bp4_for = bitpack::encode_for(GOLDEN_BITPACK_4_FOR_VALUES, GOLDEN_BITPACK_4_FOR_BASE, 4)
        .expect("bitpack-4 FOR encode");
    assert_eq!(
        bp4_for.as_slice(),
        GOLDEN_BITPACK_4_FOR_BYTES,
        "bitpack-4 FOR golden byte drift"
    );
    assert_eq!(
        bitpack::decode_for(
            GOLDEN_BITPACK_4_FOR_BYTES,
            GOLDEN_BITPACK_4_FOR_VALUES.len(),
            GOLDEN_BITPACK_4_FOR_BASE,
            4,
        )
        .expect("bitpack-4 FOR decode"),
        GOLDEN_BITPACK_4_FOR_VALUES
    );

    // 4. Replay pinned IdentityParts and OriginBirthOrder canonical BE keys.
    let parts =
        identity::IdentityParts::try_new(0x0102_0304_0506_0708, 0x000a_bcde, 0x0000_0123_4567_89ab)
            .expect("valid identity parts");
    assert_eq!(
        parts.canonical_be_key(),
        GOLDEN_IDENTITY_PARTS_BE,
        "IdentityParts golden BE key drift"
    );
    assert_eq!(
        identity::IdentityParts::unpack(u128::from_be_bytes(GOLDEN_IDENTITY_PARTS_BE)),
        parts
    );

    let birth_v = identity::OriginBirthOrder::new(
        CommitSeq(0x0102_0304_0506_0708),
        0x1112_1314_1516_1718,
        0x2122_2324_2526_2728,
        VId(0x3132_3334_3536_3738_393a_3b3c_3d3e_3f40),
    );
    assert_eq!(
        birth_v.canonical_be_key(),
        GOLDEN_ORIGIN_BIRTH_KEY_V1,
        "OriginBirthOrder<VId> golden key drift"
    );
    assert_eq!(
        identity::OriginBirthOrder::<VId>::try_from_canonical_be_key(&GOLDEN_ORIGIN_BIRTH_KEY_V1)
            .expect("golden OriginBirthOrder<VId> decode"),
        birth_v
    );
    let birth_e = identity::OriginBirthOrder::new(
        CommitSeq(0x0102_0304_0506_0708),
        0x1112_1314_1516_1718,
        0x2122_2324_2526_2728,
        EId(0x3132_3334_3536_3738_393a_3b3c_3d3e_3f40),
    );
    assert_eq!(
        identity::OriginBirthOrder::<EId>::try_from_canonical_be_key(&GOLDEN_ORIGIN_BIRTH_KEY_V1)
            .expect("golden OriginBirthOrder<EId> decode"),
        birth_e
    );

    // 5. Replay pinned CanonicalScalar golden bytes (including -0.0 -> +0.0 normalization).
    let scalar_cases: &[(CanonicalScalar, &[u8])] = &[
        (CanonicalScalar::Null, GOLDEN_SCALAR_NULL),
        (CanonicalScalar::Bool(false), GOLDEN_SCALAR_BOOL_FALSE),
        (CanonicalScalar::Bool(true), GOLDEN_SCALAR_BOOL_TRUE),
        (CanonicalScalar::Int(-1), GOLDEN_SCALAR_INT_NEG_ONE),
        (CanonicalScalar::Int(0), GOLDEN_SCALAR_INT_ZERO),
        (CanonicalScalar::Int(42), GOLDEN_SCALAR_INT_42),
        (
            CanonicalScalar::Float(CanonicalF64::new(-0.0)),
            GOLDEN_SCALAR_FLOAT_ZERO,
        ),
        (
            CanonicalScalar::Float(CanonicalF64::new(0.0)),
            GOLDEN_SCALAR_FLOAT_ZERO,
        ),
    ];
    for (scalar, golden_bytes) in scalar_cases {
        let encoded = scalar.encode().expect("scalar encode");
        assert_eq!(
            encoded.as_slice(),
            *golden_bytes,
            "CanonicalScalar golden byte drift for {scalar:?}"
        );
        let decoded = CanonicalScalar::decode(golden_bytes).expect("golden scalar decode");
        assert_eq!(&decoded, scalar);
    }

    // 6. Replay pinned namespaced durable corpus frame (and verify distinct encoding tags).
    let frame = build_corpus_frame(
        GOLDEN_DOMAIN_V1,
        GOLDEN_NAMESPACE_V1,
        LogicalObjectKindCode::CommitCapsule,
        GoldenEncodingTag::DeltaVarint,
        &delta_bytes,
    );
    assert_eq!(
        frame.as_slice(),
        GOLDEN_DELTA_FRAME_V1,
        "namespaced durable corpus frame drifted from static V1 golden"
    );
    for (tag, payload) in [
        (GoldenEncodingTag::Varint, GOLDEN_VARINT_VECTORS[3].1),
        (
            GoldenEncodingTag::OriginBirthKey,
            GOLDEN_ORIGIN_BIRTH_KEY_V1.as_slice(),
        ),
        (GoldenEncodingTag::CanonicalScalar, GOLDEN_SCALAR_INT_42),
    ] {
        let other = build_corpus_frame(
            GOLDEN_DOMAIN_V1,
            GOLDEN_NAMESPACE_V1,
            LogicalObjectKindCode::CommitCapsule,
            tag,
            payload,
        );
        assert_ne!(other.as_slice(), GOLDEN_DELTA_FRAME_V1);
    }

    // -------------------------------------------------------------------------
    // Independent negative controls (without refreshing reference data):
    // change domain, namespace, single byte, and encoding independently and
    // require the exact expected mismatch / refusal.
    // -------------------------------------------------------------------------

    // (a) Domain mutation: domain string V1 -> V2, and object_kind CommitCapsule -> CommitMarker.
    let wrong_domain_str = build_corpus_frame(
        GOLDEN_DOMAIN_V2,
        GOLDEN_NAMESPACE_V1,
        LogicalObjectKindCode::CommitCapsule,
        GoldenEncodingTag::DeltaVarint,
        &delta_bytes,
    );
    assert_ne!(
        wrong_domain_str.as_slice(),
        GOLDEN_DELTA_FRAME_V1,
        "domain string change must mismatch static V1 golden"
    );
    let wrong_domain_kind = build_corpus_frame(
        GOLDEN_DOMAIN_V1,
        GOLDEN_NAMESPACE_V1,
        LogicalObjectKindCode::CommitMarker,
        GoldenEncodingTag::DeltaVarint,
        &delta_bytes,
    );
    assert_ne!(
        wrong_domain_kind.as_slice(),
        GOLDEN_DELTA_FRAME_V1,
        "object kind domain change must mismatch static V1 golden"
    );

    // (b) Namespace mutation: flip 1 bit in DatabaseSecurityNamespaceId.
    let mut mutated_ns = GOLDEN_NAMESPACE_V1;
    mutated_ns.0[0] ^= 0x01;
    let wrong_namespace = build_corpus_frame(
        GOLDEN_DOMAIN_V1,
        mutated_ns,
        LogicalObjectKindCode::CommitCapsule,
        GoldenEncodingTag::DeltaVarint,
        &delta_bytes,
    );
    assert_ne!(
        wrong_namespace.as_slice(),
        GOLDEN_DELTA_FRAME_V1,
        "namespace bit flip must mismatch static V1 golden"
    );

    // (c) Byte mutation: flip 1 bit in every byte of delta-varint and origin-birth golden vectors.
    for byte_idx in 0..GOLDEN_DELTA_VARINT_BYTES.len() {
        let mut flipped = GOLDEN_DELTA_VARINT_BYTES.to_vec();
        flipped[byte_idx] ^= 0x01;
        assert_ne!(flipped.as_slice(), GOLDEN_DELTA_VARINT_BYTES);
        if let Ok(decoded) = delta_varint::decode(
            &flipped,
            GOLDEN_DELTA_VARINT_VALUES.len(),
            delta_varint::EntryLimit::new(64),
        ) {
            assert_ne!(
                decoded.as_slice(),
                GOLDEN_DELTA_VARINT_VALUES,
                "single-bit flip at byte {byte_idx} silently decoded to original values"
            );
        }
    }
    for byte_idx in 0..GOLDEN_ORIGIN_BIRTH_KEY_V1.len() {
        let mut flipped = GOLDEN_ORIGIN_BIRTH_KEY_V1;
        flipped[byte_idx] ^= 0x80;
        let decoded = identity::OriginBirthOrder::<VId>::try_from_canonical_be_key(&flipped)
            .expect("40-byte key decodes to distinct tuple");
        assert_ne!(
            decoded, birth_v,
            "bit flip at byte {byte_idx} failed to move OriginBirthOrder"
        );
    }

    // (d) Encoding mutation: switch encoding tag, non-minimal varint, wrong bitpack width,
    //     non-canonical float -0.0 raw bits, truncated payload, trailing byte.
    let wrong_encoding_tag = build_corpus_frame(
        GOLDEN_DOMAIN_V1,
        GOLDEN_NAMESPACE_V1,
        LogicalObjectKindCode::CommitCapsule,
        GoldenEncodingTag::Bitpack,
        &delta_bytes,
    );
    assert_ne!(
        wrong_encoding_tag.as_slice(),
        GOLDEN_DELTA_FRAME_V1,
        "encoding tag mutation must mismatch static V1 golden"
    );
    assert!(
        varint::decode_u64(&[0x80, 0x00]).is_err(),
        "non-minimal varint encoding of 0 must be rejected"
    );
    let bp8_as_4 = bitpack::decode(GOLDEN_BITPACK_8_BYTES, GOLDEN_BITPACK_8_VALUES.len(), 4);
    assert!(
        bp8_as_4.is_err(),
        "mismatched bitpack width must reject byte length mismatch"
    );
    // Raw -0.0 bit-flipped sign byte (0x7f, 0xff... instead of canonical +0.0 0x80, 0x00...)
    // must be rejected as non-canonical float encoding.
    let non_canonical_neg_zero = [0x04, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert!(
        CanonicalScalar::decode(&non_canonical_neg_zero).is_err(),
        "non-canonical negative zero float bits must be rejected"
    );
    assert!(
        CanonicalScalar::decode(&GOLDEN_SCALAR_INT_42[..GOLDEN_SCALAR_INT_42.len() - 1]).is_err(),
        "truncated CanonicalScalar must be rejected"
    );
    let mut trailing_scalar = GOLDEN_SCALAR_INT_42.to_vec();
    trailing_scalar.push(0x00);
    assert!(
        CanonicalScalar::decode(&trailing_scalar).is_err(),
        "CanonicalScalar with trailing byte must be rejected"
    );
    // Distinct CanonicalBytes payload differs deterministically from golden text/bytes.
    let bytes_scalar = CanonicalScalar::Bytes(CanonicalBytes::new(vec![0x00, 0xff]).expect("ok"));
    let bytes_encoded = bytes_scalar.encode().expect("bytes encode");
    assert_ne!(bytes_encoded.as_slice(), GOLDEN_SCALAR_INT_42);
    assert_eq!(
        CanonicalScalar::decode(&bytes_encoded).expect("bytes decode"),
        bytes_scalar
    );
}
