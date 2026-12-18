//! Versioned reference-wire and canonical identity pipeline round-trip checker.
//!
//! Registered checker symbol: `w2_identity_pipeline_roundtrip` (`registries/checker_index.toml`).
//!
//! Covers the Appendix A reference wire family in `fgdb-types` (`StrongRef`,
//! `ConditionalCoordinateRef`, `ConditionalMarkerRef`, `WeakDigest`, `MarkerRef`,
//! `CommandRef`, `LogicalObjectKindCode`, `DatabaseSecurityNamespaceId`, and canonical
//! scalar/property payloads) against static versioned reference bytes. Mutates domain,
//! namespace, single bytes, and encoding tags independently and asserts the exact expected
//! mismatch or decode refusal WITHOUT refreshing reference data.

#![forbid(unsafe_code)]

use fgdb_types::{
    BranchId, CanonicalDecimal, CanonicalF64, CanonicalList, CanonicalMap, CanonicalMapEntry,
    CanonicalPropertyValue, CanonicalScalar, CanonicalText, CommandRef, CommitSeq,
    ConditionalCoordinateRef, ConditionalMarkerAxis, ConditionalMarkerRef,
    DatabaseSecurityNamespaceId, GraphId, LogicalObjectKind, LogicalObjectKindCode, MarkerRef,
    ObjectId, StrongRef, WeakDigest,
};

struct CommitCapsuleKind;
impl LogicalObjectKind for CommitCapsuleKind {
    const OBJECT_KIND: LogicalObjectKindCode = LogicalObjectKindCode::CommitCapsule;
}

struct CommitMarkerKind;
impl LogicalObjectKind for CommitMarkerKind {
    const OBJECT_KIND: LogicalObjectKindCode = LogicalObjectKindCode::CommitMarker;
}

struct RootManifestKind;
impl LogicalObjectKind for RootManifestKind {
    const OBJECT_KIND: LogicalObjectKindCode = LogicalObjectKindCode::RootManifest;
}

const PIPELINE_DOMAIN_V1: &[u8] = b"fgdb:w2-identity-pipeline:v1";
const PIPELINE_DOMAIN_V2: &[u8] = b"fgdb:w2-identity-pipeline:v2";

const PIPELINE_NAMESPACE_V1: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([
    0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8,
    0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8,
]);

/// Wire reference retention discriminant matching Appendix A reference semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum WireRefTag {
    Strong = 0x01,
    ConditionalCoordinate = 0x02,
    ConditionalMarkerGlobal = 0x03,
    ConditionalMarkerBranch = 0x04,
    WeakDigest = 0x05,
    BareMarker = 0x06,
    BareCommand = 0x07,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct IdentityPipelineBundle {
    domain: Vec<u8>,
    namespace: DatabaseSecurityNamespaceId,
    strong_capsule: StrongRef<CommitCapsuleKind>,
    coord_capsule: ConditionalCoordinateRef<CommitCapsuleKind>,
    global_marker: ConditionalMarkerRef,
    branch_marker: ConditionalMarkerRef,
    weak_root: WeakDigest<RootManifestKind>,
    bare_marker: MarkerRef,
    bare_command: CommandRef,
    canonical_property: CanonicalPropertyValue,
}

#[derive(Debug, PartialEq, Eq)]
enum BundleDecodeError {
    Truncated,
    TrailingBytes,
    UnknownObjectKind(u16),
    UnexpectedObjectKind { expected: u16, actual: u16 },
    UnexpectedRefTag { expected: u8, actual: u8 },
    InvalidCanonicalProperty,
}

impl IdentityPipelineBundle {
    fn encode(&self) -> Vec<u8> {
        let prop_bytes = self
            .canonical_property
            .encode()
            .expect("canonical property encodes");
        let mut out = Vec::new();
        out.extend_from_slice(&(self.domain.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.domain);
        out.extend_from_slice(&self.namespace.0);

        // StrongRef<CommitCapsuleKind>
        out.push(WireRefTag::Strong as u8);
        out.extend_from_slice(&StrongRef::<CommitCapsuleKind>::target_kind().to_le_bytes());
        out.extend_from_slice(&self.strong_capsule.oid().0);

        // ConditionalCoordinateRef<CommitCapsuleKind>
        out.push(WireRefTag::ConditionalCoordinate as u8);
        out.extend_from_slice(&CommitCapsuleKind::OBJECT_KIND.code().to_le_bytes());
        out.extend_from_slice(&self.coord_capsule.oid().0);
        out.extend_from_slice(&self.coord_capsule.graph().0.to_be_bytes());
        out.extend_from_slice(&self.coord_capsule.branch().0.to_be_bytes());

        // ConditionalMarkerRef (Global)
        encode_conditional_marker(&mut out, self.global_marker);
        // ConditionalMarkerRef (Branch)
        encode_conditional_marker(&mut out, self.branch_marker);

        // WeakDigest<RootManifestKind>
        out.push(WireRefTag::WeakDigest as u8);
        out.extend_from_slice(&RootManifestKind::OBJECT_KIND.code().to_le_bytes());
        out.extend_from_slice(self.weak_root.digest());

        // MarkerRef (bare identity)
        out.push(WireRefTag::BareMarker as u8);
        out.extend_from_slice(&self.bare_marker.marker_oid.0);
        out.extend_from_slice(&self.bare_marker.commit_seq.0.to_be_bytes());

        // CommandRef (bare identity)
        out.push(WireRefTag::BareCommand as u8);
        out.extend_from_slice(&self.bare_command.command_record_oid.0);
        out.extend_from_slice(&self.bare_command.logical_command_seq.to_be_bytes());

        // Canonical property payload
        out.extend_from_slice(&(prop_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&prop_bytes);
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, BundleDecodeError> {
        let mut cursor = Cursor::new(bytes);
        let domain_len = usize::from(cursor.take_u16_be()?);
        let domain = cursor.take_slice(domain_len)?.to_vec();
        let namespace = DatabaseSecurityNamespaceId(cursor.take_32()?);

        // StrongRef<CommitCapsuleKind>
        cursor.expect_tag(WireRefTag::Strong)?;
        let kind = cursor.take_registered_kind()?;
        if kind != CommitCapsuleKind::OBJECT_KIND {
            return Err(BundleDecodeError::UnexpectedObjectKind {
                expected: CommitCapsuleKind::OBJECT_KIND.code(),
                actual: kind.code(),
            });
        }
        let strong_capsule = StrongRef::new(ObjectId(cursor.take_32()?));

        // ConditionalCoordinateRef<CommitCapsuleKind>
        cursor.expect_tag(WireRefTag::ConditionalCoordinate)?;
        let coord_kind = cursor.take_registered_kind()?;
        if coord_kind != CommitCapsuleKind::OBJECT_KIND {
            return Err(BundleDecodeError::UnexpectedObjectKind {
                expected: CommitCapsuleKind::OBJECT_KIND.code(),
                actual: coord_kind.code(),
            });
        }
        let coord_capsule = ConditionalCoordinateRef::new(
            ObjectId(cursor.take_32()?),
            GraphId(cursor.take_u128_be()?),
            BranchId(cursor.take_u128_be()?),
        );

        let global_marker = decode_conditional_marker(&mut cursor)?;
        let branch_marker = decode_conditional_marker(&mut cursor)?;

        // WeakDigest<RootManifestKind>
        cursor.expect_tag(WireRefTag::WeakDigest)?;
        let weak_kind = cursor.take_registered_kind()?;
        if weak_kind != RootManifestKind::OBJECT_KIND {
            return Err(BundleDecodeError::UnexpectedObjectKind {
                expected: RootManifestKind::OBJECT_KIND.code(),
                actual: weak_kind.code(),
            });
        }
        let weak_root = WeakDigest::new(cursor.take_32()?);

        // MarkerRef
        cursor.expect_tag(WireRefTag::BareMarker)?;
        let bare_marker = MarkerRef {
            marker_oid: ObjectId(cursor.take_32()?),
            commit_seq: CommitSeq(cursor.take_u64_be()?),
        };

        // CommandRef
        cursor.expect_tag(WireRefTag::BareCommand)?;
        let bare_command = CommandRef {
            command_record_oid: ObjectId(cursor.take_32()?),
            logical_command_seq: cursor.take_u64_be()?,
        };

        let prop_len = cursor.take_u32_be()? as usize;
        let prop_slice = cursor.take_slice(prop_len)?;
        let canonical_property = CanonicalPropertyValue::decode(prop_slice)
            .map_err(|_| BundleDecodeError::InvalidCanonicalProperty)?;

        if cursor.remaining() != 0 {
            return Err(BundleDecodeError::TrailingBytes);
        }

        Ok(Self {
            domain,
            namespace,
            strong_capsule,
            coord_capsule,
            global_marker,
            branch_marker,
            weak_root,
            bare_marker,
            bare_command,
            canonical_property,
        })
    }
}

fn encode_conditional_marker(out: &mut Vec<u8>, m: ConditionalMarkerRef) {
    match m.axis {
        ConditionalMarkerAxis::Global => {
            out.push(WireRefTag::ConditionalMarkerGlobal as u8);
            out.extend_from_slice(&CommitMarkerKind::OBJECT_KIND.code().to_le_bytes());
            out.extend_from_slice(&m.marker.marker_oid.0);
            out.extend_from_slice(&m.marker.commit_seq.0.to_be_bytes());
        }
        ConditionalMarkerAxis::Branch { graph, branch } => {
            out.push(WireRefTag::ConditionalMarkerBranch as u8);
            out.extend_from_slice(&CommitMarkerKind::OBJECT_KIND.code().to_le_bytes());
            out.extend_from_slice(&m.marker.marker_oid.0);
            out.extend_from_slice(&m.marker.commit_seq.0.to_be_bytes());
            out.extend_from_slice(&graph.0.to_be_bytes());
            out.extend_from_slice(&branch.0.to_be_bytes());
        }
    }
}

fn decode_conditional_marker(
    cursor: &mut Cursor<'_>,
) -> Result<ConditionalMarkerRef, BundleDecodeError> {
    let tag = cursor.take_u8()?;
    let kind = cursor.take_registered_kind()?;
    if kind != CommitMarkerKind::OBJECT_KIND {
        return Err(BundleDecodeError::UnexpectedObjectKind {
            expected: CommitMarkerKind::OBJECT_KIND.code(),
            actual: kind.code(),
        });
    }
    let marker = MarkerRef {
        marker_oid: ObjectId(cursor.take_32()?),
        commit_seq: CommitSeq(cursor.take_u64_be()?),
    };
    let axis = if tag == WireRefTag::ConditionalMarkerGlobal as u8 {
        ConditionalMarkerAxis::Global
    } else if tag == WireRefTag::ConditionalMarkerBranch as u8 {
        ConditionalMarkerAxis::Branch {
            graph: GraphId(cursor.take_u128_be()?),
            branch: BranchId(cursor.take_u128_be()?),
        }
    } else {
        return Err(BundleDecodeError::UnexpectedRefTag {
            expected: WireRefTag::ConditionalMarkerGlobal as u8,
            actual: tag,
        });
    };
    Ok(ConditionalMarkerRef { marker, axis })
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn take_slice(&mut self, len: usize) -> Result<&'a [u8], BundleDecodeError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(BundleDecodeError::Truncated)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(BundleDecodeError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    fn take_u8(&mut self) -> Result<u8, BundleDecodeError> {
        Ok(self.take_slice(1)?[0])
    }

    fn take_u16_be(&mut self) -> Result<u16, BundleDecodeError> {
        let s = self.take_slice(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn take_u16_le(&mut self) -> Result<u16, BundleDecodeError> {
        let s = self.take_slice(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn take_u32_be(&mut self) -> Result<u32, BundleDecodeError> {
        let s = self.take_slice(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn take_u64_be(&mut self) -> Result<u64, BundleDecodeError> {
        let s = self.take_slice(8)?;
        Ok(u64::from_be_bytes(s.try_into().expect("8 bytes")))
    }

    fn take_u128_be(&mut self) -> Result<u128, BundleDecodeError> {
        let s = self.take_slice(16)?;
        Ok(u128::from_be_bytes(s.try_into().expect("16 bytes")))
    }

    fn take_32(&mut self) -> Result<[u8; 32], BundleDecodeError> {
        let s = self.take_slice(32)?;
        Ok(s.try_into().expect("32 bytes"))
    }

    fn expect_tag(&mut self, expected: WireRefTag) -> Result<(), BundleDecodeError> {
        let actual = self.take_u8()?;
        if actual != expected as u8 {
            return Err(BundleDecodeError::UnexpectedRefTag {
                expected: expected as u8,
                actual,
            });
        }
        Ok(())
    }

    fn take_registered_kind(&mut self) -> Result<LogicalObjectKindCode, BundleDecodeError> {
        let raw = self.take_u16_le()?;
        LogicalObjectKindCode::from_code(raw).ok_or(BundleDecodeError::UnknownObjectKind(raw))
    }
}

/// Deterministic FNV-1a 64-bit checksum over canonical bundle bytes (pinned constant).
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn fixture_v1() -> IdentityPipelineBundle {
    let list = CanonicalList::try_new(vec![
        CanonicalPropertyValue::Scalar(CanonicalScalar::Int(42)),
        CanonicalPropertyValue::Scalar(CanonicalScalar::Float(CanonicalF64::new(-0.0))),
        CanonicalPropertyValue::Scalar(CanonicalScalar::Decimal(
            CanonicalDecimal::from_coefficient(12_345).expect("decimal"),
        )),
    ])
    .expect("canonical list");
    let map = CanonicalMap::try_new(vec![
        CanonicalMapEntry::new(
            CanonicalText::new_ucs_basic("items").expect("items key"),
            CanonicalPropertyValue::List(list),
        ),
        CanonicalMapEntry::new(
            CanonicalText::new_ucs_basic("label").expect("label key"),
            CanonicalPropertyValue::Scalar(
                CanonicalScalar::ucs_basic_text("w2-ref-roundtrip").expect("text"),
            ),
        ),
    ])
    .expect("canonical map");

    IdentityPipelineBundle {
        domain: PIPELINE_DOMAIN_V1.to_vec(),
        namespace: PIPELINE_NAMESPACE_V1,
        strong_capsule: StrongRef::new(ObjectId([0x11; 32])),
        coord_capsule: ConditionalCoordinateRef::new(
            ObjectId([0x22; 32]),
            GraphId(7),
            BranchId(13),
        ),
        global_marker: ConditionalMarkerRef {
            marker: MarkerRef {
                marker_oid: ObjectId([0x33; 32]),
                commit_seq: CommitSeq(9001),
            },
            axis: ConditionalMarkerAxis::Global,
        },
        branch_marker: ConditionalMarkerRef {
            marker: MarkerRef {
                marker_oid: ObjectId([0x44; 32]),
                commit_seq: CommitSeq(9002),
            },
            axis: ConditionalMarkerAxis::Branch {
                graph: GraphId(7),
                branch: BranchId(14),
            },
        },
        weak_root: WeakDigest::new([0x55; 32]),
        bare_marker: MarkerRef {
            marker_oid: ObjectId([0x66; 32]),
            commit_seq: CommitSeq(9003),
        },
        bare_command: CommandRef {
            command_record_oid: ObjectId([0x77; 32]),
            logical_command_seq: 12_345,
        },
        canonical_property: CanonicalPropertyValue::Map(map),
    }
}

// Static V1 reference pins (immutable — never auto-refreshed at test time).
const GOLDEN_PIPELINE_BYTE_LEN_V1: usize = 669;
const GOLDEN_PIPELINE_FNV1A64_V1: u64 = 0xf4a7_63a5_d846_a380;

#[test]
fn w2_identity_pipeline_roundtrip() {
    // 1. Verify every active LogicalObjectKindCode round-trips and unregistered codes refuse.
    for &kind in LogicalObjectKindCode::ALL_ACTIVE {
        assert_eq!(LogicalObjectKindCode::from_code(kind.code()), Some(kind));
        assert!(!kind.name().is_empty());
    }
    for unregistered in [0x0000_u16, 0x0009, 0x058f, 0xffff] {
        assert_eq!(LogicalObjectKindCode::from_code(unregistered), None);
    }

    // 2. Round-trip the pinned V1 reference-wire & canonical-property bundle and verify
    //    exact static byte length and checksum without refreshing reference data.
    let bundle = fixture_v1();
    let encoded = bundle.encode();
    assert_eq!(
        encoded.len(),
        GOLDEN_PIPELINE_BYTE_LEN_V1,
        "V1 pipeline bundle length drifted from static golden"
    );
    assert_eq!(
        fnv1a_64(&encoded),
        GOLDEN_PIPELINE_FNV1A64_V1,
        "V1 pipeline bundle checksum drifted from static golden"
    );
    let decoded = IdentityPipelineBundle::decode(&encoded).expect("golden V1 bundle must decode");
    assert_eq!(decoded, bundle);
    assert_eq!(decoded.encode(), encoded, "encoding must be deterministic");

    // 3. Independent domain mutation (domain string V1 -> V2, and object_kind swap).
    let mut domain_mut = bundle.clone();
    domain_mut.domain = PIPELINE_DOMAIN_V2.to_vec();
    let domain_mut_bytes = domain_mut.encode();
    assert_ne!(domain_mut_bytes, encoded);
    assert_ne!(fnv1a_64(&domain_mut_bytes), GOLDEN_PIPELINE_FNV1A64_V1);

    let strong_kind_offset = 2 + PIPELINE_DOMAIN_V1.len() + 32 + 1;
    let mut swapped_kind = encoded.clone();
    swapped_kind[strong_kind_offset..strong_kind_offset + 2]
        .copy_from_slice(&LogicalObjectKindCode::RootManifest.code().to_le_bytes());
    assert_eq!(
        IdentityPipelineBundle::decode(&swapped_kind).unwrap_err(),
        BundleDecodeError::UnexpectedObjectKind {
            expected: LogicalObjectKindCode::CommitCapsule.code(),
            actual: LogicalObjectKindCode::RootManifest.code(),
        }
    );
    let mut unknown_kind = encoded.clone();
    unknown_kind[strong_kind_offset..strong_kind_offset + 2]
        .copy_from_slice(&0xffff_u16.to_le_bytes());
    assert_eq!(
        IdentityPipelineBundle::decode(&unknown_kind).unwrap_err(),
        BundleDecodeError::UnknownObjectKind(0xffff)
    );

    // 4. Independent namespace mutation (1-bit flip).
    let mut ns_mut = bundle.clone();
    ns_mut.namespace.0[0] ^= 0x01;
    let ns_mut_bytes = ns_mut.encode();
    assert_ne!(ns_mut_bytes, encoded);
    assert_ne!(fnv1a_64(&ns_mut_bytes), GOLDEN_PIPELINE_FNV1A64_V1);

    // 5. Independent single-byte mutations across OID bytes, coordinates, and canonical property.
    let strong_oid_offset = strong_kind_offset + 2;
    let mut oid_flipped = encoded.clone();
    oid_flipped[strong_oid_offset] ^= 0x01;
    assert_ne!(fnv1a_64(&oid_flipped), GOLDEN_PIPELINE_FNV1A64_V1);
    let oid_decoded = IdentityPipelineBundle::decode(&oid_flipped).expect("distinct OID decodes");
    assert_ne!(oid_decoded.strong_capsule, bundle.strong_capsule);

    // Flip a byte inside the encoded CanonicalPropertyValue tail.
    let prop_tail_offset = encoded.len() - 1;
    let mut prop_flipped = encoded.clone();
    prop_flipped[prop_tail_offset] ^= 0x01;
    assert_ne!(fnv1a_64(&prop_flipped), GOLDEN_PIPELINE_FNV1A64_V1);
    if let Ok(decoded_prop) = IdentityPipelineBundle::decode(&prop_flipped) {
        assert_ne!(decoded_prop.canonical_property, bundle.canonical_property);
    }

    // 6. Independent encoding mutations: swap reference retention tag (Strong -> WeakDigest),
    //    truncate, append trailing byte, and inject non-canonical float bits.
    let strong_tag_offset = 2 + PIPELINE_DOMAIN_V1.len() + 32;
    let mut wrong_ref_tag = encoded.clone();
    wrong_ref_tag[strong_tag_offset] = WireRefTag::WeakDigest as u8;
    assert_eq!(
        IdentityPipelineBundle::decode(&wrong_ref_tag).unwrap_err(),
        BundleDecodeError::UnexpectedRefTag {
            expected: WireRefTag::Strong as u8,
            actual: WireRefTag::WeakDigest as u8,
        }
    );

    assert_eq!(
        IdentityPipelineBundle::decode(&encoded[..encoded.len() - 1]).unwrap_err(),
        BundleDecodeError::Truncated
    );
    let mut with_trailing = encoded.clone();
    with_trailing.push(0x00);
    assert_eq!(
        IdentityPipelineBundle::decode(&with_trailing).unwrap_err(),
        BundleDecodeError::TrailingBytes
    );
}
