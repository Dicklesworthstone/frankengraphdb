//! FGKC v1 checkpoints for direct, single-relation core numbers.
//!
//! The optional authenticated owner supplies the coordinate, relation and
//! Chronicle boundary. Full EIds, every relation epoch and all live vertices
//! are retained, including parallel edges, unselected relations and isolates.
//! Decoding admits reconstruction material, not an authoritative core index:
//! the owner must rederive the kernel, compare every recorded number, and bind
//! the embedded marker/template anchor before installing any live state.

use std::collections::BTreeMap;

use super::CoreProjection;
use crate::zset::committed::{Anchor, CommittedEdgeInput};
use crate::zset::event;
use crate::{LimbLimit, RelationId, SchemaEpoch, ZSet, ZSetError, ZSetEvent, ZWeight};
use fgdb_types::{BranchId, CommitSeq, EId, GraphId, MarkerRef, ObjectId, VId};

const MAGIC: [u8; 4] = *b"FGKC";
const VERSION: u16 = 1;
const BASE_BYTES: usize = 73;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoreCheckpointError<E> {
    Control(ZSetError<E>),
    Malformed(&'static str),
    SizeOverflow,
    ByteLimit { required: usize, limit: usize },
    AllocationFailed { requested: usize },
}
impl<E> From<ZSetError<E>> for CoreCheckpointError<E> {
    fn from(error: ZSetError<E>) -> Self {
        Self::Control(error)
    }
}
impl<E: core::fmt::Display> core::fmt::Display for CoreCheckpointError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Control(error) => error.fmt(f),
            Self::Malformed(reason) => write!(f, "malformed core-number checkpoint: {reason}"),
            Self::SizeOverflow => f.write_str("core-number checkpoint size overflow"),
            Self::ByteLimit { required, limit } => write!(
                f,
                "core-number checkpoint requires {required} bytes, limit {limit}"
            ),
            Self::AllocationFailed { requested } => {
                write!(
                    f,
                    "allocator refused {requested} core-number checkpoint bytes"
                )
            }
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for CoreCheckpointError<E> {}

/// Private reconstruction material. The caller must independently verify the
/// core numbers against the topology and authenticate the committed anchor.
#[derive(Debug)]
pub struct DecodedCoreNumbers {
    pub input: CommittedEdgeInput,
    pub vertices: ZSet<VId>,
    pub edges: ZSet<(VId, VId)>,
    pub numbers: ZSet<(VId, u64)>,
}

/// Encode one complete direct undirected registration into a bounded byte
/// buffer. This format never aliases FGCC's vertex-valued component labels.
pub fn encode<E>(
    input: &CommittedEdgeInput,
    relation: RelationId,
    numbers: &ZSet<(VId, u64)>,
    max_bytes: usize,
    control: &mut impl FnMut(ZSetEvent) -> Result<(), E>,
) -> Result<Vec<u8>, CoreCheckpointError<E>> {
    encode_projected(
        input,
        relation,
        CoreProjection::Undirected,
        numbers,
        max_bytes,
        control,
    )
}

fn projection_tag(projection: CoreProjection) -> u8 {
    match projection {
        CoreProjection::Undirected => 0,
        CoreProjection::Directed => 1,
    }
}

fn maximum_core(projection: CoreProjection, vertices: usize) -> u128 {
    let neighbors = vertices.saturating_sub(1) as u128;
    match projection {
        CoreProjection::Undirected => neighbors,
        CoreProjection::Directed => 2 * neighbors,
    }
}

/// Encode the direct kernel's degree definition along with its topology.
pub fn encode_projected<E>(
    input: &CommittedEdgeInput,
    relation: RelationId,
    projection: CoreProjection,
    numbers: &ZSet<(VId, u64)>,
    max_bytes: usize,
    control: &mut impl FnMut(ZSetEvent) -> Result<(), E>,
) -> Result<Vec<u8>, CoreCheckpointError<E>> {
    event(control, ZSetEvent::Work)?;
    let mut required = BASE_BYTES + usize::from(input.anchor.is_some()) * 72;
    for (count, width) in [
        (input.epochs.len(), 16),
        (input.edges.len(), 56),
        (numbers.len(), 24),
    ] {
        required = count
            .checked_mul(width)
            .and_then(|size| required.checked_add(size))
            .ok_or(CoreCheckpointError::SizeOverflow)?;
    }
    if required > max_bytes {
        return Err(CoreCheckpointError::ByteLimit {
            required,
            limit: max_bytes,
        });
    }
    if input.anchor.is_none() && (!input.edges.is_empty() || !numbers.is_empty()) {
        return Err(CoreCheckpointError::Malformed("nonempty origin"));
    }
    let mut out = Vec::new();
    out.try_reserve_exact(required)
        .map_err(|_| CoreCheckpointError::AllocationFailed {
            requested: required,
        })?;
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&[projection_tag(projection), 0]);
    out.extend_from_slice(&input.graph.0.to_le_bytes());
    out.extend_from_slice(&input.branch.0.to_le_bytes());
    out.extend_from_slice(&relation.0.to_le_bytes());
    match input.anchor {
        None => out.push(0),
        Some(anchor) => {
            out.push(1);
            out.extend_from_slice(&anchor.marker.commit_seq.0.to_le_bytes());
            out.extend_from_slice(&anchor.marker.marker_oid.0);
            out.extend_from_slice(&anchor.template);
        }
    }
    out.extend_from_slice(&(input.epochs.len() as u64).to_le_bytes());
    for (relation, epoch) in &input.epochs {
        event(control, ZSetEvent::Work)?;
        out.extend_from_slice(&relation.0.to_le_bytes());
        out.extend_from_slice(&epoch.0.to_le_bytes());
    }
    out.extend_from_slice(&(input.edges.len() as u64).to_le_bytes());
    for (eid, (relation, src, dst)) in &input.edges {
        event(control, ZSetEvent::Work)?;
        out.extend_from_slice(&eid.0.to_le_bytes());
        out.extend_from_slice(&relation.0.to_le_bytes());
        out.extend_from_slice(&src.0.to_le_bytes());
        out.extend_from_slice(&dst.0.to_le_bytes());
    }
    out.extend_from_slice(&(numbers.len() as u64).to_le_bytes());
    let mut previous = None;
    for ((vertex, number), weight) in numbers.iter() {
        event(control, ZSetEvent::Work)?;
        if weight != &ZWeight::ONE
            || previous.is_some_and(|known| known >= *vertex)
            || u128::from(*number) > maximum_core(projection, numbers.len())
        {
            return Err(CoreCheckpointError::Malformed("invalid core rows"));
        }
        previous = Some(*vertex);
        out.extend_from_slice(&vertex.0.to_le_bytes());
        out.extend_from_slice(&number.to_le_bytes());
    }
    event(control, ZSetEvent::Work)?;
    debug_assert_eq!(out.len(), required);
    Ok(out)
}

struct Cursor<'a> {
    bytes: &'a [u8],
}
impl<'a> Cursor<'a> {
    fn take<E>(&mut self, count: usize) -> Result<&'a [u8], CoreCheckpointError<E>> {
        if count > self.bytes.len() {
            return Err(CoreCheckpointError::Malformed("truncated payload"));
        }
        let (head, tail) = self.bytes.split_at(count);
        self.bytes = tail;
        Ok(head)
    }
    fn array<const N: usize, E>(&mut self) -> Result<[u8; N], CoreCheckpointError<E>> {
        let mut bytes = [0; N];
        bytes.copy_from_slice(self.take(N)?);
        Ok(bytes)
    }
    fn u64<E>(&mut self) -> Result<u64, CoreCheckpointError<E>> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    fn u128<E>(&mut self) -> Result<u128, CoreCheckpointError<E>> {
        Ok(u128::from_le_bytes(self.array()?))
    }
    fn count<E>(&mut self, width: usize) -> Result<usize, CoreCheckpointError<E>> {
        let count = usize::try_from(self.u64()?)
            .map_err(|_| CoreCheckpointError::Malformed("count overflow"))?;
        if count > self.bytes.len() / width {
            return Err(CoreCheckpointError::Malformed("count exceeds payload"));
        }
        Ok(count)
    }
}

/// Decode under caller work/scratch admission. Corrupt optional bytes are
/// distinct from caller quota or cancellation refusals, which stay errors.
pub fn decode<E>(
    bytes: &[u8],
    graph: GraphId,
    branch: BranchId,
    relation: RelationId,
    limbs: LimbLimit,
    control: &mut impl FnMut(ZSetEvent) -> Result<(), E>,
) -> Result<DecodedCoreNumbers, CoreCheckpointError<E>> {
    decode_projected(
        bytes,
        graph,
        branch,
        relation,
        CoreProjection::Undirected,
        limbs,
        control,
    )
}

/// Require the caller's degree definition even for an empty graph or a
/// topology whose directed and undirected core numbers happen to coincide.
pub fn decode_projected<E>(
    bytes: &[u8],
    graph: GraphId,
    branch: BranchId,
    relation: RelationId,
    projection: CoreProjection,
    limbs: LimbLimit,
    control: &mut impl FnMut(ZSetEvent) -> Result<(), E>,
) -> Result<DecodedCoreNumbers, CoreCheckpointError<E>> {
    event(control, ZSetEvent::Work)?;
    let mut cursor = Cursor { bytes };
    if cursor.take(4)? != MAGIC
        || u16::from_le_bytes(cursor.array()?) != VERSION
        || cursor.take(2)? != [projection_tag(projection), 0]
        || GraphId(cursor.u128()?) != graph
        || BranchId(cursor.u128()?) != branch
        || RelationId(cursor.u64()?) != relation
    {
        return Err(CoreCheckpointError::Malformed(
            "header or definition mismatch",
        ));
    }
    let anchor = match cursor.take(1)? {
        [0] => None,
        [1] => {
            let commit_seq = CommitSeq(cursor.u64()?);
            if commit_seq == CommitSeq::ORIGIN {
                return Err(CoreCheckpointError::Malformed("origin anchor"));
            }
            Some(Anchor {
                marker: MarkerRef {
                    commit_seq,
                    marker_oid: ObjectId(cursor.array()?),
                },
                template: cursor.array()?,
            })
        }
        _ => return Err(CoreCheckpointError::Malformed("unknown anchor")),
    };
    let epoch_count = cursor.count(16)?;
    let mut epochs = BTreeMap::new();
    let mut previous = None;
    for _ in 0..epoch_count {
        event(control, ZSetEvent::Work)?;
        let key = RelationId(cursor.u64()?);
        let epoch = SchemaEpoch(cursor.u64()?);
        if previous.is_some_and(|known| known >= key) {
            return Err(CoreCheckpointError::Malformed("unordered epochs"));
        }
        previous = Some(key);
        event(control, ZSetEvent::ScratchEntry)?;
        epochs.insert(key, epoch);
    }
    let edge_count = cursor.count(56)?;
    if anchor.is_none() && edge_count != 0 {
        return Err(CoreCheckpointError::Malformed("origin edges"));
    }
    let mut input_edges = BTreeMap::new();
    let mut edges = ZSet::new();
    let mut previous = None;
    for _ in 0..edge_count {
        event(control, ZSetEvent::Work)?;
        let eid = EId(cursor.u128()?);
        let edge_relation = RelationId(cursor.u64()?);
        let src = VId(cursor.u128()?);
        let dst = VId(cursor.u128()?);
        if previous.is_some_and(|known| known >= eid) || !epochs.contains_key(&edge_relation) {
            return Err(CoreCheckpointError::Malformed("edge identity or epoch"));
        }
        previous = Some(eid);
        event(control, ZSetEvent::ScratchEntry)?;
        input_edges.insert(eid, (edge_relation, src, dst));
        if edge_relation == relation {
            edges.accumulate((src, dst), ZWeight::ONE, limbs, control)?;
        }
    }
    let vertex_count = cursor.count(24)?;
    if anchor.is_none() && vertex_count != 0 {
        return Err(CoreCheckpointError::Malformed("origin vertices"));
    }
    let mut vertices = ZSet::new();
    let mut numbers = ZSet::new();
    let mut previous = None;
    for _ in 0..vertex_count {
        event(control, ZSetEvent::Work)?;
        let vertex = VId(cursor.u128()?);
        let number = cursor.u64()?;
        if previous.is_some_and(|known| known >= vertex)
            || u128::from(number) > maximum_core(projection, vertex_count)
        {
            return Err(CoreCheckpointError::Malformed("invalid core rows"));
        }
        previous = Some(vertex);
        vertices.accumulate(vertex, ZWeight::ONE, limbs, control)?;
        numbers.accumulate((vertex, number), ZWeight::ONE, limbs, control)?;
    }
    if !cursor.bytes.is_empty() {
        return Err(CoreCheckpointError::Malformed("trailing bytes"));
    }
    for (_, src, dst) in input_edges.values() {
        event(control, ZSetEvent::Work)?;
        if vertices.weight(src).is_none() || vertices.weight(dst).is_none() {
            return Err(CoreCheckpointError::Malformed("missing edge endpoint"));
        }
    }
    event(control, ZSetEvent::Work)?;
    Ok(DecodedCoreNumbers {
        input: CommittedEdgeInput {
            graph,
            branch,
            anchor,
            edges: input_edges,
            epochs,
        },
        vertices,
        edges,
        numbers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zset::components::kcore::IncrementalCoreNumbers;

    const LIMBS: LimbLimit = LimbLimit::new(4);

    fn fixture() -> (CommittedEdgeInput, ZSet<(VId, u64)>) {
        let wide = 1_u128 << 100;
        let input = CommittedEdgeInput {
            graph: GraphId(1),
            branch: BranchId(2),
            anchor: Some(Anchor {
                marker: MarkerRef {
                    commit_seq: CommitSeq(3),
                    marker_oid: ObjectId([4; 32]),
                },
                template: [5; 32],
            }),
            edges: BTreeMap::from([
                (EId(1), (RelationId(7), VId(1), VId(wide))),
                (EId(2), (RelationId(7), VId(1), VId(wide))),
                (EId(3), (RelationId(7), VId(wide), VId(9))),
                (EId(4), (RelationId(7), VId(9), VId(1))),
                (EId(wide), (RelationId(8), VId(wide), VId(10))),
            ]),
            epochs: BTreeMap::from([
                (RelationId(7), SchemaEpoch(6)),
                (RelationId(8), SchemaEpoch(6)),
            ]),
        };
        let numbers = ZSet::from_updates(
            [(VId(1), 2), (VId(9), 2), (VId(10), 0), (VId(wide), 2)]
                .into_iter()
                .map(|pair| (pair, ZWeight::ONE)),
            LIMBS,
            &mut |_| Ok::<_, ()>(()),
        )
        .unwrap();
        (input, numbers)
    }

    fn decode_fixture(bytes: &[u8]) -> Result<DecodedCoreNumbers, CoreCheckpointError<()>> {
        decode(
            bytes,
            GraphId(1),
            BranchId(2),
            RelationId(7),
            LIMBS,
            &mut |_| Ok(()),
        )
    }

    #[test]
    fn exact_bytes_full_identities_and_every_shorter_buffer() {
        let (input, numbers) = fixture();
        let bytes = encode(&input, RelationId(7), &numbers, usize::MAX, &mut |_| {
            Ok::<_, ()>(())
        })
        .unwrap();
        assert_eq!(bytes.len(), BASE_BYTES + 72 + 2 * 16 + 5 * 56 + 4 * 24);
        assert_eq!(&bytes[..8], b"FGKC\x01\x00\x00\x00");
        for limit in 0..bytes.len() {
            assert!(matches!(
                encode(&input, RelationId(7), &numbers, limit, &mut |_| {
                    Ok::<_, ()>(())
                }),
                Err(CoreCheckpointError::ByteLimit { .. })
            ));
            assert!(decode_fixture(&bytes[..limit]).is_err());
        }
        let exact = encode(&input, RelationId(7), &numbers, bytes.len(), &mut |_| {
            Ok::<_, ()>(())
        })
        .unwrap();
        assert_eq!(exact, bytes);
        let decoded = decode_fixture(&bytes).unwrap();
        assert_eq!(decoded.input, input);
        assert_eq!(decoded.numbers, numbers);
        assert_eq!(decoded.vertices.len(), 4);
        assert_eq!(
            decoded.edges.weight(&(VId(1), VId(1_u128 << 100))),
            Some(&ZWeight::from_i128(2))
        );
        let mut kernel = IncrementalCoreNumbers::new();
        let rows = kernel
            .prepare(&decoded.vertices, &decoded.edges, LIMBS, &mut |_| {
                Ok::<_, ()>(())
            })
            .unwrap()
            .commit();
        assert_eq!(rows, numbers);
        // One of two parallel EIds is not the last support. Deleting the final
        // support breaks the triangle, while the unselected-relation isolate
        // remains a zero-core member.
        let removal = ZSet::from_updates(
            [((VId(1), VId(1_u128 << 100)), ZWeight::from_i128(-1))],
            LIMBS,
            &mut |_| Ok::<_, ()>(()),
        )
        .unwrap();
        for expected in [2, 1] {
            kernel
                .prepare(&ZSet::new(), &removal, LIMBS, &mut |_| Ok::<_, ()>(()))
                .unwrap()
                .commit();
            assert_eq!(kernel.core_number(&VId(1)), Some(expected));
            assert_eq!(kernel.core_number(&VId(10)), Some(0));
        }
    }

    #[test]
    fn directed_projection_binds_bytes_and_admits_two_arcs_per_neighbor() {
        let (mut input, _) = fixture();
        let a = VId(9);
        let b = VId(1_u128 << 100);
        input.edges = BTreeMap::from([
            (EId(1), (RelationId(7), a, b)),
            (EId(2), (RelationId(7), b, a)),
        ]);
        let mut control = |_| Ok::<_, ()>(());
        let numbers = ZSet::from_updates(
            [((a, 2), ZWeight::ONE), ((b, 2), ZWeight::ONE)],
            LIMBS,
            &mut control,
        )
        .unwrap();
        let bytes = encode_projected(
            &input,
            RelationId(7),
            CoreProjection::Directed,
            &numbers,
            usize::MAX,
            &mut control,
        )
        .unwrap();
        assert_eq!(&bytes[..8], b"FGKC\x01\x00\x01\x00");
        assert!(decode_fixture(&bytes).is_err());
        let decode = |bytes: &[u8]| {
            decode_projected(
                bytes,
                GraphId(1),
                BranchId(2),
                RelationId(7),
                CoreProjection::Directed,
                LIMBS,
                &mut |_| Ok::<_, ()>(()),
            )
        };
        let restored = decode(&bytes).unwrap();
        assert_eq!(restored.numbers, numbers);
        assert_eq!(restored.input, input);
        // These empty arrangements differ only by the recorded projection:
        // result values or degree bounds alone cannot distinguish them.
        let origin = CommittedEdgeInput::new(GraphId(1), BranchId(2));
        let undirected = encode(
            &origin,
            RelationId(7),
            &ZSet::new(),
            BASE_BYTES,
            &mut control,
        )
        .unwrap();
        assert!(decode(&undirected).is_err());
        let directed = encode_projected(
            &origin,
            RelationId(7),
            CoreProjection::Directed,
            &ZSet::new(),
            BASE_BYTES,
            &mut control,
        )
        .unwrap();
        assert!(decode_fixture(&directed).is_err());
        let mut invalid = bytes;
        let start = invalid.len() - 8;
        invalid[start..].copy_from_slice(&3u64.to_le_bytes());
        assert!(matches!(
            decode(&invalid),
            Err(CoreCheckpointError::Malformed("invalid core rows"))
        ));
    }

    #[test]
    fn every_control_refusal_leaves_the_encoded_source_unchanged() {
        let (input, numbers) = fixture();
        let mut count = 0;
        let bytes = encode(&input, RelationId(7), &numbers, usize::MAX, &mut |_| {
            count += 1;
            Ok::<_, usize>(())
        })
        .unwrap();
        for stop in 1..=count {
            let mut calls = 0;
            assert!(matches!(
                encode(&input, RelationId(7), &numbers, bytes.len(), &mut |_| {
                    calls += 1;
                    if calls == stop { Err(stop) } else { Ok(()) }
                }),
                Err(CoreCheckpointError::Control(_))
            ));
        }
        let mut count = 0;
        decode(
            &bytes,
            GraphId(1),
            BranchId(2),
            RelationId(7),
            LIMBS,
            &mut |_| {
                count += 1;
                Ok::<_, usize>(())
            },
        )
        .unwrap();
        for stop in 1..=count {
            let mut calls = 0;
            assert!(matches!(
                decode(
                    &bytes,
                    GraphId(1),
                    BranchId(2),
                    RelationId(7),
                    LIMBS,
                    &mut |_| {
                        calls += 1;
                        if calls == stop { Err(stop) } else { Ok(()) }
                    }
                ),
                Err(CoreCheckpointError::Control(_))
            ));
        }
        assert_eq!(
            encode(&input, RelationId(7), &numbers, bytes.len(), &mut |_| {
                Ok::<_, ()>(())
            })
            .unwrap(),
            bytes
        );
    }

    #[test]
    fn malformed_topology_and_definition_never_become_valid_core_state() {
        let (input, numbers) = fixture();
        let bytes = encode(&input, RelationId(7), &numbers, usize::MAX, &mut |_| {
            Ok::<_, ()>(())
        })
        .unwrap();
        // Header: wrong kind, version, directed profile, reserved byte,
        // coordinate, relation, anchor tag and a zero non-origin sequence.
        for offset in [0, 4, 6, 7, 8, 24, 40, 48, 49] {
            let mut damaged = bytes.clone();
            damaged[offset] = if offset == 49 { 0 } else { 0xff };
            assert!(decode_fixture(&damaged).is_err(), "offset {offset}");
        }
        for offset in [121, 161, 449] {
            let mut damaged = bytes.clone();
            damaged[offset..offset + 8].copy_from_slice(&u64::MAX.to_le_bytes());
            assert!(decode_fixture(&damaged).is_err(), "count at {offset}");
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(decode_fixture(&trailing).is_err());
        let mut duplicate_vertex = bytes.clone();
        duplicate_vertex[481..497].copy_from_slice(&1_u128.to_le_bytes());
        assert!(decode_fixture(&duplicate_vertex).is_err());
        let mut impossible_core = bytes.clone();
        impossible_core[473..481].copy_from_slice(&4_u64.to_le_bytes());
        assert!(decode_fixture(&impossible_core).is_err());
        let mut bad_endpoint = input;
        bad_endpoint.edges.get_mut(&EId(1_u128 << 100)).unwrap().2 = VId(999);
        let dangling = encode(
            &bad_endpoint,
            RelationId(7),
            &numbers,
            usize::MAX,
            &mut |_| Ok::<_, ()>(()),
        )
        .unwrap();
        assert!(matches!(
            decode_fixture(&dangling),
            Err(CoreCheckpointError::Malformed("missing edge endpoint"))
        ));
        let origin = CommittedEdgeInput::new(GraphId(1), BranchId(2));
        assert!(matches!(
            encode(&origin, RelationId(7), &numbers, usize::MAX, &mut |_| {
                Ok::<_, ()>(())
            }),
            Err(CoreCheckpointError::Malformed("nonempty origin"))
        ));
        let empty = encode(
            &origin,
            RelationId(7),
            &ZSet::new(),
            BASE_BYTES,
            &mut |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let mut expected = b"FGKC\x01\x00\x00\x00".to_vec();
        expected.extend_from_slice(&1_u128.to_le_bytes());
        expected.extend_from_slice(&2_u128.to_le_bytes());
        expected.extend_from_slice(&7_u64.to_le_bytes());
        expected.extend_from_slice(&[0; 25]);
        assert_eq!(empty, expected);
        assert_eq!(decode_fixture(&empty).unwrap().input, origin);

        // Snapshot bootstrap records the selected relation's schema epoch
        // even at an empty origin. That metadata is not a committed edge or
        // vertex and must survive a checkpoint before the first write.
        let mut origin_with_epoch = origin;
        origin_with_epoch
            .epochs
            .insert(RelationId(7), SchemaEpoch(0));
        let empty = encode(
            &origin_with_epoch,
            RelationId(7),
            &ZSet::new(),
            BASE_BYTES + 16,
            &mut |_| Ok::<_, ()>(()),
        )
        .unwrap();
        assert_eq!(decode_fixture(&empty).unwrap().input, origin_with_epoch);
    }
}
