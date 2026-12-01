use super::*;
use crate::zset::committed::EdgeInputError;
use crate::zset::triangles::committed::CommittedTrianglesError;
use crate::{
    CoordinateEntry, DeltaRow, LocalDeltaBatchIndex, LogicalDeltaBatch, LogicalDeltaTemplate,
};

const LIMBS: LimbLimit = LimbLimit::new(8);
const WIDE: u128 = 1_u128 << 100;

fn allow(_: ZSetEvent) -> Result<(), usize> {
    Ok(())
}

fn coordinate(relation: u64, rows: Vec<DeltaRow>) -> CoordinateEntry {
    CoordinateEntry {
        graph: GraphId(1),
        branch: BranchId(2),
        relation: RelationId(relation),
        schema_epoch: SchemaEpoch(0),
        schema_transition: None,
        rows,
    }
}

fn edge(id: u128, relation: u64, src: u128, dst: u128) -> DeltaRow {
    DeltaRow::CreateEdge {
        eid: EId(id),
        birth_ordinal: 1,
        src: VId(src),
        relation: RelationId(relation),
        dst: VId(dst),
        canonical_key: None,
        props: vec![],
        valid_time: None,
    }
}

fn deletion(id: u128) -> DeltaRow {
    DeltaRow::DeleteEdge {
        eid: EId(id),
        before_version: ObjectId([8; 32]),
    }
}

// These test-shaped batches witness algebra/codec binding. The database tests
// obtain both the boundary and the replay suffix from authenticated Chronicle.
fn batch(seq: u64, entries: Vec<CoordinateEntry>) -> LogicalDeltaBatch {
    let template = LogicalDeltaTemplate::build(ObjectId([1; 32]), [2; 32], entries).unwrap();
    let tag = u8::try_from(seq).unwrap();
    LogicalDeltaBatch::from_parts_for_test(
        template.coordinate_entries().to_vec(),
        [tag; 32],
        MarkerRef {
            marker_oid: ObjectId([tag; 32]),
            commit_seq: CommitSeq(seq),
        },
        CommitSeq(seq),
        CommitSeq(seq),
    )
}

fn fixture(
    relation: Option<RelationId>,
    quantifier: TriangleQuantifier,
) -> (
    CommittedTriangles<Option<RelationId>>,
    ZSet<Triple>,
    LocalDeltaBatchIndex,
) {
    let mut index = LocalDeltaBatchIndex::new();
    index
        .insert(batch(
            1,
            vec![
                coordinate(
                    7,
                    vec![
                        edge(1, 7, 1, WIDE),
                        edge(2, 7, WIDE, 1),
                        edge(3, 7, WIDE, 9),
                        edge(4, 7, 9, 1),
                        edge(WIDE + 1, 7, 1, 1),
                    ],
                ),
                coordinate(8, vec![edge(WIDE, 8, 1, 9)]),
            ],
        ))
        .unwrap();
    let mut input = CommittedTriangles::new(GraphId(1), BranchId(2), relation, quantifier);
    let rows = input
        .prepare_next(&index, LIMBS, &mut allow)
        .unwrap()
        .unwrap()
        .commit();
    (input, rows, index)
}

fn read(
    bytes: &[u8],
    relation: Option<RelationId>,
    quantifier: TriangleQuantifier,
) -> Result<DecodedTriangles, TriangleCheckpointError<usize>> {
    decode(
        bytes,
        GraphId(1),
        BranchId(2),
        relation,
        quantifier,
        LIMBS,
        &mut allow,
    )
}

#[test]
fn full_width_support_reconstructs_both_quantifiers_and_continues_deletions() {
    for relation in [Some(RelationId(7)), None] {
        for quantifier in [TriangleQuantifier::Distinct, TriangleQuantifier::All] {
            let (mut input, rows, mut index) = fixture(relation, quantifier);
            let expected = match (relation, quantifier) {
                (_, TriangleQuantifier::Distinct) => 1,
                (Some(_), TriangleQuantifier::All) => 2,
                (None, TriangleQuantifier::All) => 4,
            };
            assert_eq!(rows.len(), 1);
            assert_eq!(
                rows.weight(&(VId(1), VId(9), VId(WIDE))),
                Some(&ZWeight::from_i128(expected))
            );
            let bytes = encode(&input, &rows, usize::MAX, &mut allow).unwrap();
            assert_eq!(bytes.len(), BASE_BYTES + 72 + 2 * 16 + 6 * 56 + 64);
            let mut decoded = read(&bytes, relation, quantifier).unwrap();
            assert_eq!(decoded.input, input);
            assert_eq!(decoded.rows, rows);
            assert!(
                decoded
                    .input
                    .prepare_next(&index, LIMBS, &mut allow)
                    .unwrap()
                    .is_none()
            );
            // Opposite-direction support is independent. Removing one EId
            // preserves DISTINCT and halves ALL; the final support kills both.
            for (seq, eid) in [(2, 1), (3, 2)] {
                index
                    .insert(batch(seq, vec![coordinate(7, vec![deletion(eid)])]))
                    .unwrap();
                let ordinary = input
                    .prepare_next(&index, LIMBS, &mut allow)
                    .unwrap()
                    .unwrap()
                    .commit();
                let restored = decoded
                    .input
                    .prepare_next(&index, LIMBS, &mut allow)
                    .unwrap()
                    .unwrap()
                    .commit();
                assert_eq!(restored, ordinary);
                decoded
                    .rows
                    .integrate(&restored, LIMBS, &mut allow)
                    .unwrap();
                let count = if seq == 3 {
                    0
                } else if quantifier == TriangleQuantifier::Distinct {
                    1
                } else {
                    expected / 2
                };
                assert_eq!(decoded.input.total(), &ZWeight::from_i128(count));
                assert_eq!(decoded.rows, input.snapshot(LIMBS, &mut allow).unwrap());
            }
            // Unselected identities survived restoration and still validate a
            // later deletion even though they never contributed a selected row.
            index
                .insert(batch(4, vec![coordinate(8, vec![deletion(WIDE)])]))
                .unwrap();
            decoded
                .input
                .prepare_next(&index, LIMBS, &mut allow)
                .unwrap()
                .unwrap()
                .commit();
            assert_eq!(decoded.input.frontier(), CommitSeq(4));
        }
    }
}

#[test]
fn every_truncation_byte_ceiling_and_admission_cut_refuses_without_changing_source() {
    let relation = Some(RelationId(7));
    let quantifier = TriangleQuantifier::All;
    let (input, rows, _) = fixture(relation, quantifier);
    let mut encode_calls = 0;
    let bytes = encode(&input, &rows, usize::MAX, &mut |_| {
        encode_calls += 1;
        Ok::<_, usize>(())
    })
    .unwrap();
    for length in 0..bytes.len() {
        assert!(matches!(
            encode(&input, &rows, length, &mut allow),
            Err(TriangleCheckpointError::ByteLimit { .. })
        ));
        assert!(read(&bytes[..length], relation, quantifier).is_err());
    }
    assert_eq!(
        encode(&input, &rows, bytes.len(), &mut allow).unwrap(),
        bytes
    );
    for stop in 1..=encode_calls {
        let mut calls = 0;
        assert!(matches!(
            encode(&input, &rows, bytes.len(), &mut |_| {
                calls += 1;
                if calls == stop { Err(stop) } else { Ok(()) }
            }),
            Err(TriangleCheckpointError::Control(ZSetError::Control(_)))
        ));
    }
    let mut decode_calls = 0;
    decode(
        &bytes,
        GraphId(1),
        BranchId(2),
        relation,
        quantifier,
        LIMBS,
        &mut |_| {
            decode_calls += 1;
            Ok::<_, usize>(())
        },
    )
    .unwrap();
    for stop in 1..=decode_calls {
        let mut calls = 0;
        assert!(matches!(
            decode(
                &bytes,
                GraphId(1),
                BranchId(2),
                relation,
                quantifier,
                LIMBS,
                &mut |_| {
                    calls += 1;
                    if calls == stop { Err(stop) } else { Ok(()) }
                }
            ),
            Err(TriangleCheckpointError::Control(ZSetError::Control(_)))
        ));
    }
    assert_eq!(
        encode(&input, &rows, bytes.len(), &mut allow).unwrap(),
        bytes
    );
    let restored = read(&bytes, relation, quantifier).unwrap();
    assert_eq!(restored.input, input);
    assert_eq!(restored.rows, rows);
}

#[test]
fn malformed_or_forged_saved_answers_never_install_as_triangle_state() {
    let relation = Some(RelationId(7));
    let quantifier = TriangleQuantifier::All;
    let (input, rows, _) = fixture(relation, quantifier);
    let bytes = encode(&input, &rows, usize::MAX, &mut allow).unwrap();
    for offset in [0, 4, 6, 7, 8, 24, 40, 48, 49] {
        let mut bad = bytes.clone();
        bad[offset] = if offset == 49 { 0 } else { 0xff };
        assert!(read(&bad, relation, quantifier).is_err(), "offset {offset}");
    }
    // Epoch, edge, triple and magnitude counts are bounded by remaining bytes
    // before any allocation or attacker-controlled loop.
    for offset in [121, 161, bytes.len() - 72, bytes.len() - 16] {
        let mut bad = bytes.clone();
        bad[offset..offset + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(
            read(&bad, relation, quantifier).is_err(),
            "count offset {offset}"
        );
    }
    let mut bad = bytes.clone();
    bad.extend_from_slice(&[0]);
    assert!(read(&bad, relation, quantifier).is_err());
    let mut duplicate_epoch = bytes.clone();
    duplicate_epoch[145..153].copy_from_slice(&7_u64.to_le_bytes());
    assert!(read(&duplicate_epoch, relation, quantifier).is_err());
    let mut duplicate_edge = bytes.clone();
    duplicate_edge[225..241].copy_from_slice(&1_u128.to_le_bytes());
    assert!(read(&duplicate_edge, relation, quantifier).is_err());
    let mut missing_epoch = bytes.clone();
    missing_epoch[185..193].copy_from_slice(&99_u64.to_le_bytes());
    assert!(read(&missing_epoch, relation, quantifier).is_err());
    for weight in [0_u64, 1, 3] {
        let mut bad = bytes.clone();
        let at = bad.len() - 8;
        bad[at..].copy_from_slice(&weight.to_le_bytes());
        assert!(read(&bad, relation, quantifier).is_err(), "weight {weight}");
    }
    let mut repeated_vertex = bytes.clone();
    let at = repeated_vertex.len() - 48;
    repeated_vertex[at..at + 16].copy_from_slice(&1_u128.to_le_bytes());
    assert!(read(&repeated_vertex, relation, quantifier).is_err());
    let omitted = encode(&input, &ZSet::new(), usize::MAX, &mut allow).unwrap();
    assert!(matches!(
        read(&omitted, relation, quantifier),
        Err(TriangleCheckpointError::Malformed(
            "triangle support mismatch"
        ))
    ));
    let mut false_rows = ZSet::new();
    false_rows
        .accumulate(
            (VId(1), VId(9), VId(WIDE + 1)),
            ZWeight::from_i128(2),
            LIMBS,
            &mut allow,
        )
        .unwrap();
    let false_payload = encode(&input, &false_rows, usize::MAX, &mut allow).unwrap();
    assert!(matches!(
        read(&false_payload, relation, quantifier),
        Err(TriangleCheckpointError::Malformed(
            "triangle value mismatch"
        ))
    ));
}

#[test]
fn embedded_marker_and_template_are_preserved_for_owner_boundary_authentication() {
    let relation = Some(RelationId(7));
    let quantifier = TriangleQuantifier::Distinct;
    let (input, rows, index) = fixture(relation, quantifier);
    let bytes = encode(&input, &rows, usize::MAX, &mut allow).unwrap();
    for offset in [57, 89] {
        let mut changed = bytes.clone();
        changed[offset] ^= 0x80;
        let mut candidate = read(&changed, relation, quantifier).unwrap();
        assert_eq!(candidate.rows, rows);
        assert!(matches!(
            candidate.input.prepare_next(&index, LIMBS, &mut allow),
            Err(CommittedTrianglesError::Input(
                EdgeInputError::HistoryChanged { at: CommitSeq(1) }
            ))
        ));
    }
}

#[test]
fn origin_golden_binds_none_zero_relation_and_quantifier_even_without_results() {
    for relation in [None, Some(RelationId(0)), Some(RelationId(7))] {
        for quantifier in [TriangleQuantifier::Distinct, TriangleQuantifier::All] {
            let input = CommittedTriangles::new(GraphId(1), BranchId(2), relation, quantifier);
            let bytes = encode(&input, &ZSet::new(), BASE_BYTES, &mut allow).unwrap();
            let mut expected = b"FGTC\x01\x00".to_vec();
            expected.extend_from_slice(&[quantifier_tag(quantifier), u8::from(relation.is_some())]);
            expected.extend_from_slice(&1_u128.to_le_bytes());
            expected.extend_from_slice(&2_u128.to_le_bytes());
            expected.extend_from_slice(&relation.map_or(0, |r| r.0).to_le_bytes());
            expected.extend_from_slice(&[0; 25]);
            assert_eq!(bytes, expected);
            assert_eq!(read(&bytes, relation, quantifier).unwrap().input, input);
            for wrong_relation in [None, Some(RelationId(0)), Some(RelationId(7))] {
                if wrong_relation != relation {
                    assert!(read(&bytes, wrong_relation, quantifier).is_err());
                }
            }
            let wrong_quantifier = if quantifier == TriangleQuantifier::All {
                TriangleQuantifier::Distinct
            } else {
                TriangleQuantifier::All
            };
            assert!(read(&bytes, relation, wrong_quantifier).is_err());
        }
    }
    let mut origin = CommittedTriangles::new(
        GraphId(1),
        BranchId(2),
        Some(RelationId(7)),
        TriangleQuantifier::Distinct,
    );
    origin.input.epochs.insert(RelationId(7), SchemaEpoch(0));
    let bytes = encode(&origin, &ZSet::new(), BASE_BYTES + 16, &mut allow).unwrap();
    assert_eq!(
        read(&bytes, Some(RelationId(7)), TriangleQuantifier::Distinct)
            .unwrap()
            .input,
        origin
    );
}

#[test]
fn positive_weight_codec_preserves_promoted_values_and_checks_limb_admission() {
    // Physical fixtures cannot contain 2^127 EIds. Exercise the same weight
    // codec directly to establish that ALL serialization never narrows to i128.
    let huge = ZWeight::from_i128(i128::MAX)
        .checked_mul_i128(i128::MAX, LIMBS)
        .unwrap();
    assert!(huge.is_promoted());
    let mut bytes = Vec::new();
    append_weight(&mut bytes, &huge, &mut allow).unwrap();
    let mut cursor = Cursor { bytes: &bytes };
    assert_eq!(cursor.weight(LIMBS, &mut allow).unwrap(), huge);
    assert!(cursor.bytes.is_empty());
    let mut cursor = Cursor { bytes: &bytes };
    assert!(matches!(
        cursor.weight(LimbLimit::new(2), &mut allow),
        Err(TriangleCheckpointError::Control(ZSetError::Arithmetic(_)))
    ));
    let mut zero_high = bytes.clone();
    let at = zero_high.len() - 8;
    zero_high[at..].fill(0);
    assert!(matches!(
        Cursor { bytes: &zero_high }.weight(LIMBS, &mut allow),
        Err(TriangleCheckpointError::Malformed("noncanonical weight"))
    ));
    let mut required = usize::MAX;
    assert!(matches!(
        add_size::<usize>(&mut required, 1, 1, usize::MAX),
        Err(TriangleCheckpointError::SizeOverflow)
    ));
    let mut required = 0;
    assert!(matches!(
        add_size::<usize>(&mut required, usize::MAX, 2, usize::MAX),
        Err(TriangleCheckpointError::SizeOverflow)
    ));
}
