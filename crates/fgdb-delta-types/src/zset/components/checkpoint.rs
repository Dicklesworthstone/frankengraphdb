//! Versioned FGCC v1 snapshots of direct committed component inputs.
//!
//! The authenticated outer owner supplies graph, branch, mode, relation and
//! Chronicle boundary. This codec is not an authority to import arbitrary
//! topology. It retains every EId and relation epoch, including unselected
//! relations, and every live vertex, including isolates. The native owner
//! reconstructs the existing component kernel and verifies the saved membership
//! before publishing a restored handle. All lengths are checked before maps
//! grow, and work/scratch callbacks precede each retained item.

use std::collections::BTreeMap;

use crate::zset::committed::{Anchor, CommittedEdgeInput};
use crate::zset::event;
use crate::{LimbLimit, RelationId, SchemaEpoch, ZSet, ZSetError, ZSetEvent, ZWeight};
use fgdb_types::{BranchId, CommitSeq, EId, GraphId, MarkerRef, ObjectId, VId};

const MAGIC: [u8; 4] = *b"FGCC";
const VERSION: u16 = 1;
const BASE_BYTES: usize = 73;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComponentCheckpointKind {
    Weak,
    Strong,
}
impl ComponentCheckpointKind {
    fn tag(self) -> u8 {
        match self {
            Self::Weak => 0,
            Self::Strong => 1,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ComponentCheckpointError<E> {
    Control(ZSetError<E>),
    Malformed(&'static str),
    SizeOverflow,
    ByteLimit { required: usize, limit: usize },
    AllocationFailed { requested: usize },
}
impl<E> From<ZSetError<E>> for ComponentCheckpointError<E> {
    fn from(error: ZSetError<E>) -> Self {
        Self::Control(error)
    }
}
impl<E: core::fmt::Display> core::fmt::Display for ComponentCheckpointError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Control(error) => error.fmt(f),
            Self::Malformed(reason) => write!(f, "malformed component checkpoint: {reason}"),
            Self::SizeOverflow => f.write_str("component checkpoint size overflow"),
            Self::ByteLimit { required, limit } => write!(
                f,
                "component checkpoint requires {required} bytes, limit {limit}"
            ),
            Self::AllocationFailed { requested } => {
                write!(
                    f,
                    "allocator refused {requested} component checkpoint bytes"
                )
            }
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for ComponentCheckpointError<E> {}

/// Private-to-the-caller reconstruction material, never a registered view.
/// The caller must independently reconstruct and verify membership and bind
/// input's marker/template anchor to its authenticated Chronicle boundary.
#[derive(Debug)]
pub struct DecodedComponents {
    pub input: CommittedEdgeInput,
    pub vertices: ZSet<VId>,
    pub edges: ZSet<(VId, VId)>,
    pub membership: ZSet<(VId, VId)>,
}

/// Encode a complete direct component snapshot into one bounded allocation.
/// All identities retain their full widths; stable keys are strictly ordered.
/// A single relation keeps the original FGCC v1 header. The all-relations
/// form sets byte 7 to one and encodes zero in the unused relation field.
pub fn encode<E>(
    input: &CommittedEdgeInput,
    relation: impl Into<Option<RelationId>>,
    kind: ComponentCheckpointKind,
    membership: &ZSet<(VId, VId)>,
    max_bytes: usize,
    control: &mut impl FnMut(ZSetEvent) -> Result<(), E>,
) -> Result<Vec<u8>, ComponentCheckpointError<E>> {
    let relation = relation.into();
    event(control, ZSetEvent::Work)?;
    let mut required = BASE_BYTES + usize::from(input.anchor.is_some()) * 72;
    for (count, width) in [
        (input.epochs.len(), 16),
        (input.edges.len(), 56),
        (membership.len(), 32),
    ] {
        required = count
            .checked_mul(width)
            .and_then(|size| required.checked_add(size))
            .ok_or(ComponentCheckpointError::SizeOverflow)?;
    }
    if required > max_bytes {
        return Err(ComponentCheckpointError::ByteLimit {
            required,
            limit: max_bytes,
        });
    }
    if input.anchor.is_none() && (!input.edges.is_empty() || !membership.is_empty()) {
        return Err(ComponentCheckpointError::Malformed("nonempty origin"));
    }
    let mut out = Vec::new();
    out.try_reserve_exact(required)
        .map_err(|_| ComponentCheckpointError::AllocationFailed {
            requested: required,
        })?;
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.push(kind.tag());
    out.push(u8::from(relation.is_none()));
    out.extend_from_slice(&input.graph.0.to_le_bytes());
    out.extend_from_slice(&input.branch.0.to_le_bytes());
    out.extend_from_slice(&relation.unwrap_or(RelationId(0)).0.to_le_bytes());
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
    out.extend_from_slice(&(membership.len() as u64).to_le_bytes());
    let mut previous = None;
    for ((vertex, representative), weight) in membership.iter() {
        event(control, ZSetEvent::Work)?;
        if weight != &ZWeight::ONE
            || previous.is_some_and(|known| known >= *vertex)
            || representative > vertex
        {
            return Err(ComponentCheckpointError::Malformed("invalid membership"));
        }
        previous = Some(*vertex);
        out.extend_from_slice(&vertex.0.to_le_bytes());
        out.extend_from_slice(&representative.0.to_le_bytes());
    }
    event(control, ZSetEvent::Work)?;
    debug_assert_eq!(out.len(), required);
    Ok(out)
}

struct Cursor<'a> {
    bytes: &'a [u8],
}
impl<'a> Cursor<'a> {
    fn take<E>(&mut self, count: usize) -> Result<&'a [u8], ComponentCheckpointError<E>> {
        if count > self.bytes.len() {
            return Err(ComponentCheckpointError::Malformed("truncated payload"));
        }
        let (head, tail) = self.bytes.split_at(count);
        self.bytes = tail;
        Ok(head)
    }
    fn array<const N: usize, E>(&mut self) -> Result<[u8; N], ComponentCheckpointError<E>> {
        let mut bytes = [0; N];
        bytes.copy_from_slice(self.take(N)?);
        Ok(bytes)
    }
    fn u64<E>(&mut self) -> Result<u64, ComponentCheckpointError<E>> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    fn u128<E>(&mut self) -> Result<u128, ComponentCheckpointError<E>> {
        Ok(u128::from_le_bytes(self.array()?))
    }
    fn count<E>(&mut self, width: usize) -> Result<usize, ComponentCheckpointError<E>> {
        let count = usize::try_from(self.u64()?)
            .map_err(|_| ComponentCheckpointError::Malformed("count overflow"))?;
        if count > self.bytes.len() / width {
            return Err(ComponentCheckpointError::Malformed("count exceeds payload"));
        }
        Ok(count)
    }
}

/// Decode bounded reconstruction material. No source history or live component
/// state changes. A malformed cache is distinct from a caller quota refusal.
pub fn decode<E>(
    bytes: &[u8],
    graph: GraphId,
    branch: BranchId,
    relation: impl Into<Option<RelationId>>,
    kind: ComponentCheckpointKind,
    limbs: LimbLimit,
    control: &mut impl FnMut(ZSetEvent) -> Result<(), E>,
) -> Result<DecodedComponents, ComponentCheckpointError<E>> {
    let relation = relation.into();
    event(control, ZSetEvent::Work)?;
    let mut cursor = Cursor { bytes };
    if cursor.take(4)? != MAGIC
        || u16::from_le_bytes(cursor.array()?) != VERSION
        || cursor.take(1)? != [kind.tag()]
        || cursor.take(1)? != [u8::from(relation.is_none())]
        || GraphId(cursor.u128()?) != graph
        || BranchId(cursor.u128()?) != branch
        || RelationId(cursor.u64()?) != relation.unwrap_or(RelationId(0))
    {
        return Err(ComponentCheckpointError::Malformed(
            "header or definition mismatch",
        ));
    }
    let anchor = match cursor.take(1)? {
        [0] => None,
        [1] => {
            let commit_seq = CommitSeq(cursor.u64()?);
            if commit_seq == CommitSeq::ORIGIN {
                return Err(ComponentCheckpointError::Malformed("origin anchor"));
            }
            Some(Anchor {
                marker: MarkerRef {
                    commit_seq,
                    marker_oid: ObjectId(cursor.array()?),
                },
                template: cursor.array()?,
            })
        }
        _ => return Err(ComponentCheckpointError::Malformed("unknown anchor")),
    };
    let epoch_count = cursor.count(16)?;
    let mut epochs = BTreeMap::new();
    let mut previous = None;
    for _ in 0..epoch_count {
        event(control, ZSetEvent::Work)?;
        let key = RelationId(cursor.u64()?);
        let epoch = SchemaEpoch(cursor.u64()?);
        if previous.is_some_and(|known| known >= key) {
            return Err(ComponentCheckpointError::Malformed("unordered epochs"));
        }
        previous = Some(key);
        event(control, ZSetEvent::ScratchEntry)?;
        epochs.insert(key, epoch);
    }
    let edge_count = cursor.count(56)?;
    if anchor.is_none() && edge_count != 0 {
        return Err(ComponentCheckpointError::Malformed("origin edges"));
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
            return Err(ComponentCheckpointError::Malformed(
                "edge identity or epoch",
            ));
        }
        previous = Some(eid);
        event(control, ZSetEvent::ScratchEntry)?;
        input_edges.insert(eid, (edge_relation, src, dst));
        if relation.is_none_or(|selected| edge_relation == selected) {
            edges.accumulate((src, dst), ZWeight::ONE, limbs, control)?;
        }
    }
    let vertex_count = cursor.count(32)?;
    if anchor.is_none() && vertex_count != 0 {
        return Err(ComponentCheckpointError::Malformed("origin vertices"));
    }
    let mut vertices = ZSet::new();
    let mut membership = ZSet::new();
    let mut previous = None;
    for _ in 0..vertex_count {
        event(control, ZSetEvent::Work)?;
        let vertex = VId(cursor.u128()?);
        let representative = VId(cursor.u128()?);
        if previous.is_some_and(|known| known >= vertex) || representative > vertex {
            return Err(ComponentCheckpointError::Malformed("unordered membership"));
        }
        previous = Some(vertex);
        vertices.accumulate(vertex, ZWeight::ONE, limbs, control)?;
        membership.accumulate((vertex, representative), ZWeight::ONE, limbs, control)?;
    }
    if !cursor.bytes.is_empty() {
        return Err(ComponentCheckpointError::Malformed("trailing bytes"));
    }
    for ((_, representative), _) in membership.iter() {
        event(control, ZSetEvent::Work)?;
        if vertices.weight(representative).is_none() {
            return Err(ComponentCheckpointError::Malformed(
                "missing representative",
            ));
        }
    }
    for (_, src, dst) in input_edges.values() {
        event(control, ZSetEvent::Work)?;
        if vertices.weight(src).is_none() || vertices.weight(dst).is_none() {
            return Err(ComponentCheckpointError::Malformed("missing edge endpoint"));
        }
    }
    event(control, ZSetEvent::Work)?;
    Ok(DecodedComponents {
        input: CommittedEdgeInput {
            graph,
            branch,
            anchor,
            edges: input_edges,
            epochs,
        },
        vertices,
        edges,
        membership,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (CommittedEdgeInput, ZSet<(VId, VId)>) {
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
                (EId(wide), (RelationId(8), VId(wide), VId(9))),
            ]),
            epochs: BTreeMap::from([
                (RelationId(7), SchemaEpoch(6)),
                (RelationId(8), SchemaEpoch(6)),
            ]),
        };
        let membership = ZSet::from_updates(
            [
                (VId(1), VId(1)),
                (VId(9), VId(9)),
                (VId(10), VId(10)),
                (VId(wide), VId(1)),
            ]
            .into_iter()
            .map(|pair| (pair, ZWeight::ONE)),
            LimbLimit::new(4),
            &mut |_| Ok::<_, ()>(()),
        )
        .unwrap();
        (input, membership)
    }

    #[test]
    fn all_relations_have_a_distinct_canonical_header_and_combine_parallel_support() {
        let (mut input, membership) = fixture();
        let wide = VId(1_u128 << 100);
        input.edges.insert(EId(2), (RelationId(0), VId(1), wide));
        input
            .edges
            .insert(EId(wide.0), (RelationId(8), wide, VId(1)));
        input.epochs.insert(RelationId(0), SchemaEpoch(6));
        let kind = ComponentCheckpointKind::Weak;
        let mut control = |_| Ok::<_, ()>(());
        let encode_scope = |scope: Option<RelationId>| {
            encode(&input, scope, kind, &membership, usize::MAX, &mut |_| {
                Ok::<_, ()>(())
            })
            .unwrap()
        };
        let decode_scope = |bytes: &[u8], scope: Option<RelationId>| {
            decode(
                bytes,
                GraphId(1),
                BranchId(2),
                scope,
                kind,
                LimbLimit::new(4),
                &mut |_| Ok::<_, ()>(()),
            )
        };
        let mut all = encode_scope(None);
        let zero = encode_scope(Some(RelationId(0)));
        assert_eq!(&all[..8], b"FGCC\x01\x00\x00\x01");
        assert_eq!(&zero[..8], b"FGCC\x01\x00\x00\x00");
        assert_eq!(&all[8..], &zero[8..]);
        assert!(decode_scope(&all, Some(RelationId(0))).is_err());
        assert!(decode_scope(&zero, None).is_err());
        let decoded = decode_scope(&all, None).unwrap();
        let expected = ZSet::from_updates(
            [
                ((VId(1), wide), ZWeight::ONE),
                ((VId(1), wide), ZWeight::ONE),
                ((wide, VId(1)), ZWeight::ONE),
            ],
            LimbLimit::new(4),
            &mut control,
        )
        .unwrap();
        assert_eq!(decoded.input, input);
        assert_eq!(decoded.edges, expected);
        all[40] = 1;
        assert!(
            decode_scope(&all, None).is_err(),
            "unused relation field must be zero"
        );
    }

    #[test]
    fn exact_bytes_full_identities_and_every_shorter_buffer() {
        let (input, membership) = fixture();
        let bytes = encode(
            &input,
            RelationId(7),
            ComponentCheckpointKind::Weak,
            &membership,
            usize::MAX,
            &mut |_| Ok::<_, ()>(()),
        )
        .unwrap();
        assert_eq!(bytes.len(), BASE_BYTES + 72 + 2 * 16 + 3 * 56 + 4 * 32);
        for limit in 0..bytes.len() {
            assert!(matches!(
                encode(
                    &input,
                    RelationId(7),
                    ComponentCheckpointKind::Weak,
                    &membership,
                    limit,
                    &mut |_| Ok::<_, ()>(())
                ),
                Err(ComponentCheckpointError::ByteLimit { .. })
            ));
            assert!(
                decode(
                    &bytes[..limit],
                    GraphId(1),
                    BranchId(2),
                    RelationId(7),
                    ComponentCheckpointKind::Weak,
                    LimbLimit::new(4),
                    &mut |_| Ok::<_, ()>(())
                )
                .is_err()
            );
        }
        let exact = encode(
            &input,
            RelationId(7),
            ComponentCheckpointKind::Weak,
            &membership,
            bytes.len(),
            &mut |_| Ok::<_, ()>(()),
        )
        .unwrap();
        assert_eq!(exact, bytes);
        assert!(exact.capacity() <= bytes.len());
        let decoded = decode(
            &bytes,
            GraphId(1),
            BranchId(2),
            RelationId(7),
            ComponentCheckpointKind::Weak,
            LimbLimit::new(4),
            &mut |_| Ok::<_, ()>(()),
        )
        .unwrap();
        assert_eq!(decoded.input, input);
        assert_eq!(decoded.membership, membership);
        assert_eq!(decoded.vertices.len(), 4);
        assert_eq!(
            decoded.edges.weight(&(VId(1), VId(1_u128 << 100))),
            Some(&ZWeight::from_i128(2))
        );
        assert!(
            decode(
                &bytes,
                GraphId(1),
                BranchId(2),
                RelationId(7),
                ComponentCheckpointKind::Strong,
                LimbLimit::new(4),
                &mut |_| Ok::<_, ()>(())
            )
            .is_err()
        );
        assert!(
            decode(
                &bytes,
                GraphId(1),
                BranchId(2),
                RelationId(8),
                ComponentCheckpointKind::Weak,
                LimbLimit::new(4),
                &mut |_| Ok::<_, ()>(())
            )
            .is_err()
        );
        let mut overflow = bytes.clone();
        let epochs = 49 + 72;
        overflow[epochs..epochs + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(
            decode(
                &overflow,
                GraphId(1),
                BranchId(2),
                RelationId(7),
                ComponentCheckpointKind::Weak,
                LimbLimit::new(4),
                &mut |_| Ok::<_, ()>(())
            )
            .is_err()
        );
    }

    #[test]
    fn every_encode_and_decode_callback_refuses_without_changing_the_source() {
        let (input, membership) = fixture();
        let mut count = 0;
        let bytes = encode(
            &input,
            RelationId(7),
            ComponentCheckpointKind::Weak,
            &membership,
            usize::MAX,
            &mut |_| {
                count += 1;
                Ok::<_, usize>(())
            },
        )
        .unwrap();
        for stop in 1..=count {
            let mut calls = 0;
            assert!(matches!(
                encode(
                    &input,
                    RelationId(7),
                    ComponentCheckpointKind::Weak,
                    &membership,
                    bytes.len(),
                    &mut |_| {
                        calls += 1;
                        if calls == stop { Err(stop) } else { Ok(()) }
                    }
                ),
                Err(ComponentCheckpointError::Control(_))
            ));
        }
        let mut count = 0;
        decode(
            &bytes,
            GraphId(1),
            BranchId(2),
            RelationId(7),
            ComponentCheckpointKind::Weak,
            LimbLimit::new(4),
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
                    ComponentCheckpointKind::Weak,
                    LimbLimit::new(4),
                    &mut |_| {
                        calls += 1;
                        if calls == stop { Err(stop) } else { Ok(()) }
                    }
                ),
                Err(ComponentCheckpointError::Control(_))
            ));
        }
        assert_eq!(
            encode(
                &input,
                RelationId(7),
                ComponentCheckpointKind::Weak,
                &membership,
                bytes.len(),
                &mut |_| Ok::<_, ()>(())
            )
            .unwrap(),
            bytes
        );
    }

    #[test]
    fn unselected_relation_endpoints_and_origin_membership_are_validated() {
        let (mut input, membership) = fixture();
        input.edges.get_mut(&EId(1_u128 << 100)).unwrap().2 = VId(999);
        let bytes = encode(
            &input,
            RelationId(7),
            ComponentCheckpointKind::Weak,
            &membership,
            usize::MAX,
            &mut |_| Ok::<_, ()>(()),
        )
        .unwrap();
        assert!(matches!(
            decode(
                &bytes,
                GraphId(1),
                BranchId(2),
                RelationId(7),
                ComponentCheckpointKind::Weak,
                LimbLimit::new(4),
                &mut |_| Ok::<_, ()>(())
            ),
            Err(ComponentCheckpointError::Malformed("missing edge endpoint"))
        ));
        let origin = CommittedEdgeInput::new(GraphId(1), BranchId(2));
        assert!(matches!(
            encode(
                &origin,
                RelationId(7),
                ComponentCheckpointKind::Weak,
                &membership,
                usize::MAX,
                &mut |_| Ok::<_, ()>(())
            ),
            Err(ComponentCheckpointError::Malformed("nonempty origin"))
        ));
        let empty = encode(
            &origin,
            RelationId(7),
            ComponentCheckpointKind::Weak,
            &ZSet::new(),
            BASE_BYTES,
            &mut |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let mut expected = b"FGCC\x01\x00\x00\x00".to_vec();
        expected.extend_from_slice(&1_u128.to_le_bytes());
        expected.extend_from_slice(&2_u128.to_le_bytes());
        expected.extend_from_slice(&7_u64.to_le_bytes());
        expected.extend_from_slice(&[0; 25]);
        assert_eq!(empty, expected);
    }
}
