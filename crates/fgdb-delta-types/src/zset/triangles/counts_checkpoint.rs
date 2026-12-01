//! FGVC v1 reconstruction material for native per-vertex triangles/clustering.
//!
//! The optional authenticated owner supplies the coordinate, relation selector,
//! output profile and Chronicle boundary. Complete edge identities and epochs
//! survive, including unselected relations needed by later deletion cascades.
//! Every live vertex has an integer counter row, including zero-count isolates.
//! These bytes grant no graph authority: the owner must authenticate the saved
//! marker AND template and reconstruct the existing triangle kernel and counter
//! sink, comparing every counter before installing or continuing the state.

use std::collections::BTreeMap;

use crate::zset::committed::{Anchor, CommittedEdgeInput};
use crate::zset::event;
use crate::{LimbLimit, RelationId, SchemaEpoch, ZSet, ZSetError, ZSetEvent, ZWeight};
use fgdb_types::{BranchId, CommitSeq, EId, GraphId, MarkerRef, ObjectId, VId};

const MAGIC: [u8; 4] = *b"FGVC";
const VERSION: u16 = 1;
const BASE_BYTES: usize = 73;
const COUNTER_BYTES: usize = 48;

/// Exact native counter state. Distinct degree excludes loops; physical
/// incidence counts every selected EId and both ends of a loop. Clustering
/// derives its binary64 result from these integers and stores no rounded score.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VertexTriangleCounts {
    pub triangles: u64,
    pub degree: u64,
    pub incidences: i128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TriangleCountsCheckpointError<E> {
    Control(ZSetError<E>),
    Malformed(&'static str),
    SizeOverflow,
    ByteLimit { required: usize, limit: usize },
    AllocationFailed { requested: usize },
}

impl<E> From<ZSetError<E>> for TriangleCountsCheckpointError<E> {
    fn from(error: ZSetError<E>) -> Self {
        Self::Control(error)
    }
}

impl<E: core::fmt::Display> core::fmt::Display for TriangleCountsCheckpointError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Control(error) => error.fmt(f),
            Self::Malformed(reason) => {
                write!(f, "malformed vertex-triangle checkpoint: {reason}")
            }
            Self::SizeOverflow => f.write_str("vertex-triangle checkpoint size overflow"),
            Self::ByteLimit { required, limit } => write!(
                f,
                "vertex-triangle checkpoint requires {required} bytes, limit {limit}"
            ),
            Self::AllocationFailed { requested } => write!(
                f,
                "allocator refused {requested} vertex-triangle checkpoint bytes"
            ),
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for TriangleCountsCheckpointError<E> {}

/// Private reconstruction material, not an admitted maintained result. The
/// caller must rederive and compare every counter against `vertices`/`edges`.
#[derive(Debug)]
pub struct DecodedTriangleCounts {
    pub input: CommittedEdgeInput,
    pub vertices: ZSet<VId>,
    pub edges: ZSet<(VId, VId)>,
    pub counts: BTreeMap<VId, VertexTriangleCounts>,
}

fn valid_counter(count: VertexTriangleCounts, vertices: usize) -> bool {
    let degree = u128::from(count.degree);
    degree < vertices as u128
        && count.incidences >= 0
        && count.incidences as u128 >= degree
        && u128::from(count.triangles) * 2 <= degree * degree.saturating_sub(1)
}

fn add_size<E>(
    required: &mut usize,
    count: usize,
    width: usize,
    limit: usize,
) -> Result<(), TriangleCountsCheckpointError<E>> {
    *required = count
        .checked_mul(width)
        .and_then(|size| required.checked_add(size))
        .ok_or(TriangleCountsCheckpointError::SizeOverflow)?;
    if *required > limit {
        return Err(TriangleCountsCheckpointError::ByteLimit {
            required: *required,
            limit,
        });
    }
    Ok(())
}

fn append_count<E>(
    out: &mut Vec<u8>,
    count: usize,
) -> Result<(), TriangleCountsCheckpointError<E>> {
    let count = u64::try_from(count).map_err(|_| TriangleCountsCheckpointError::SizeOverflow)?;
    out.extend_from_slice(&count.to_le_bytes());
    Ok(())
}

/// Encode a direct registration under explicit work/scratch and byte limits.
/// `clustering` binds the output definition even when the present graph makes
/// two definitions numerically indistinguishable. Scratch admits one unit per
/// eight output bytes before allocating the buffer. The input remains untouched
/// on every control, validation, size or allocation refusal.
pub fn encode<E>(
    input: &CommittedEdgeInput,
    relation: Option<RelationId>,
    clustering: bool,
    counts: &BTreeMap<VId, VertexTriangleCounts>,
    max_bytes: usize,
    control: &mut impl FnMut(ZSetEvent) -> Result<(), E>,
) -> Result<Vec<u8>, TriangleCountsCheckpointError<E>> {
    event(control, ZSetEvent::Work)?;
    if input.anchor.is_none()
        && (!input.edges.is_empty() || !input.epochs.is_empty() || !counts.is_empty())
    {
        return Err(TriangleCountsCheckpointError::Malformed("nonempty origin"));
    }
    if input
        .anchor
        .is_some_and(|anchor| anchor.marker.commit_seq == CommitSeq::ORIGIN)
    {
        return Err(TriangleCountsCheckpointError::Malformed("origin anchor"));
    }
    let mut required = 0;
    add_size(&mut required, 1, BASE_BYTES, max_bytes)?;
    add_size(
        &mut required,
        usize::from(input.anchor.is_some()),
        72,
        max_bytes,
    )?;
    for (count, width) in [
        (input.epochs.len(), 16),
        (input.edges.len(), 56),
        (counts.len(), COUNTER_BYTES),
    ] {
        add_size(&mut required, count, width, max_bytes)?;
    }
    for _ in 0..required.div_ceil(8) {
        event(control, ZSetEvent::ScratchEntry)?;
    }
    let mut out = Vec::new();
    out.try_reserve_exact(required).map_err(|_| {
        TriangleCountsCheckpointError::AllocationFailed {
            requested: required,
        }
    })?;
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&[u8::from(clustering), u8::from(relation.is_some())]);
    out.extend_from_slice(&input.graph.0.to_le_bytes());
    out.extend_from_slice(&input.branch.0.to_le_bytes());
    out.extend_from_slice(&relation.map_or(0, |relation| relation.0).to_le_bytes());
    match input.anchor {
        None => out.push(0),
        Some(anchor) => {
            out.push(1);
            out.extend_from_slice(&anchor.marker.commit_seq.0.to_le_bytes());
            out.extend_from_slice(&anchor.marker.marker_oid.0);
            out.extend_from_slice(&anchor.template);
        }
    }
    append_count(&mut out, input.epochs.len())?;
    for (relation, epoch) in &input.epochs {
        event(control, ZSetEvent::Work)?;
        out.extend_from_slice(&relation.0.to_le_bytes());
        out.extend_from_slice(&epoch.0.to_le_bytes());
    }
    append_count(&mut out, input.edges.len())?;
    for (eid, (edge_relation, source, target)) in &input.edges {
        event(control, ZSetEvent::Work)?;
        if !input.epochs.contains_key(edge_relation)
            || !counts.contains_key(source)
            || !counts.contains_key(target)
        {
            return Err(TriangleCountsCheckpointError::Malformed(
                "edge epoch or endpoint",
            ));
        }
        out.extend_from_slice(&eid.0.to_le_bytes());
        out.extend_from_slice(&edge_relation.0.to_le_bytes());
        out.extend_from_slice(&source.0.to_le_bytes());
        out.extend_from_slice(&target.0.to_le_bytes());
    }
    append_count(&mut out, counts.len())?;
    for (vertex, count) in counts {
        event(control, ZSetEvent::Work)?;
        if !valid_counter(*count, counts.len()) {
            return Err(TriangleCountsCheckpointError::Malformed("invalid counters"));
        }
        out.extend_from_slice(&vertex.0.to_le_bytes());
        out.extend_from_slice(&count.triangles.to_le_bytes());
        out.extend_from_slice(&count.degree.to_le_bytes());
        out.extend_from_slice(&count.incidences.to_le_bytes());
    }
    event(control, ZSetEvent::Work)?;
    debug_assert_eq!(out.len(), required);
    Ok(out)
}

struct Cursor<'a> {
    bytes: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take<E>(&mut self, count: usize) -> Result<&'a [u8], TriangleCountsCheckpointError<E>> {
        if count > self.bytes.len() {
            return Err(TriangleCountsCheckpointError::Malformed(
                "truncated payload",
            ));
        }
        let (head, tail) = self.bytes.split_at(count);
        self.bytes = tail;
        Ok(head)
    }

    fn array<const N: usize, E>(&mut self) -> Result<[u8; N], TriangleCountsCheckpointError<E>> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u64<E>(&mut self) -> Result<u64, TriangleCountsCheckpointError<E>> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn u128<E>(&mut self) -> Result<u128, TriangleCountsCheckpointError<E>> {
        Ok(u128::from_le_bytes(self.array()?))
    }

    fn count<E>(&mut self, width: usize) -> Result<usize, TriangleCountsCheckpointError<E>> {
        let count = usize::try_from(self.u64()?)
            .map_err(|_| TriangleCountsCheckpointError::Malformed("count overflow"))?;
        if count > self.bytes.len() / width {
            return Err(TriangleCountsCheckpointError::Malformed(
                "count exceeds payload",
            ));
        }
        Ok(count)
    }
}

/// Decode complete reconstruction material with canonical ordering, topology,
/// numeric and definition checks. Reconstruction and Chronicle verification
/// remain mandatory at the owner before any result is installed. Control and
/// limb refusals stay distinct from malformed optional checkpoint bytes.
#[allow(clippy::too_many_arguments)]
pub fn decode<E>(
    bytes: &[u8],
    graph: GraphId,
    branch: BranchId,
    relation: Option<RelationId>,
    clustering: bool,
    limbs: LimbLimit,
    control: &mut impl FnMut(ZSetEvent) -> Result<(), E>,
) -> Result<DecodedTriangleCounts, TriangleCountsCheckpointError<E>> {
    event(control, ZSetEvent::Work)?;
    let mut cursor = Cursor { bytes };
    if cursor.take(4)? != MAGIC
        || u16::from_le_bytes(cursor.array()?) != VERSION
        || cursor.take(2)? != [u8::from(clustering), u8::from(relation.is_some())]
        || GraphId(cursor.u128()?) != graph
        || BranchId(cursor.u128()?) != branch
        || cursor.u64()? != relation.map_or(0, |relation| relation.0)
    {
        return Err(TriangleCountsCheckpointError::Malformed(
            "header or definition mismatch",
        ));
    }
    let anchor = match cursor.take(1)? {
        [0] => None,
        [1] => {
            let commit_seq = CommitSeq(cursor.u64()?);
            if commit_seq == CommitSeq::ORIGIN {
                return Err(TriangleCountsCheckpointError::Malformed("origin anchor"));
            }
            Some(Anchor {
                marker: MarkerRef {
                    commit_seq,
                    marker_oid: ObjectId(cursor.array()?),
                },
                template: cursor.array()?,
            })
        }
        _ => return Err(TriangleCountsCheckpointError::Malformed("unknown anchor")),
    };
    let epoch_count = cursor.count(16)?;
    if anchor.is_none() && epoch_count != 0 {
        return Err(TriangleCountsCheckpointError::Malformed("origin epochs"));
    }
    let mut epochs = BTreeMap::new();
    let mut previous = None;
    for _ in 0..epoch_count {
        event(control, ZSetEvent::Work)?;
        let key = RelationId(cursor.u64()?);
        let epoch = SchemaEpoch(cursor.u64()?);
        if previous.is_some_and(|known| known >= key) {
            return Err(TriangleCountsCheckpointError::Malformed("unordered epochs"));
        }
        previous = Some(key);
        event(control, ZSetEvent::ScratchEntry)?;
        epochs.insert(key, epoch);
    }
    let edge_count = cursor.count(56)?;
    if anchor.is_none() && edge_count != 0 {
        return Err(TriangleCountsCheckpointError::Malformed("origin edges"));
    }
    let mut input_edges = BTreeMap::new();
    let mut edges = ZSet::new();
    let mut previous = None;
    for _ in 0..edge_count {
        event(control, ZSetEvent::Work)?;
        let eid = EId(cursor.u128()?);
        let edge_relation = RelationId(cursor.u64()?);
        let source = VId(cursor.u128()?);
        let target = VId(cursor.u128()?);
        if previous.is_some_and(|known| known >= eid) || !epochs.contains_key(&edge_relation) {
            return Err(TriangleCountsCheckpointError::Malformed(
                "edge identity or epoch",
            ));
        }
        previous = Some(eid);
        event(control, ZSetEvent::ScratchEntry)?;
        input_edges.insert(eid, (edge_relation, source, target));
        if relation.is_none_or(|selected| selected == edge_relation) {
            edges.accumulate((source, target), ZWeight::ONE, limbs, control)?;
        }
    }
    let vertex_count = cursor.count(COUNTER_BYTES)?;
    if anchor.is_none() && vertex_count != 0 {
        return Err(TriangleCountsCheckpointError::Malformed("origin vertices"));
    }
    let mut vertices = ZSet::new();
    let mut counts = BTreeMap::new();
    let mut previous = None;
    for _ in 0..vertex_count {
        event(control, ZSetEvent::Work)?;
        let vertex = VId(cursor.u128()?);
        let count = VertexTriangleCounts {
            triangles: cursor.u64()?,
            degree: cursor.u64()?,
            incidences: i128::from_le_bytes(cursor.array()?),
        };
        if previous.is_some_and(|known| known >= vertex) || !valid_counter(count, vertex_count) {
            return Err(TriangleCountsCheckpointError::Malformed(
                "invalid counter rows",
            ));
        }
        previous = Some(vertex);
        vertices.accumulate(vertex, ZWeight::ONE, limbs, control)?;
        event(control, ZSetEvent::ScratchEntry)?;
        counts.insert(vertex, count);
    }
    if !cursor.bytes.is_empty() {
        return Err(TriangleCountsCheckpointError::Malformed("trailing bytes"));
    }
    for (_, source, target) in input_edges.values() {
        event(control, ZSetEvent::Work)?;
        if !counts.contains_key(source) || !counts.contains_key(target) {
            return Err(TriangleCountsCheckpointError::Malformed(
                "missing edge endpoint",
            ));
        }
    }
    event(control, ZSetEvent::Work)?;
    Ok(DecodedTriangleCounts {
        input: CommittedEdgeInput {
            graph,
            branch,
            anchor,
            edges: input_edges,
            epochs,
        },
        vertices,
        edges,
        counts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const R: RelationId = RelationId(7);
    const S: RelationId = RelationId(8);
    const LIMBS: LimbLimit = LimbLimit::new(4);
    const ISOLATE: VId = VId(1_u128 << 100);

    fn fixture(
        relation: Option<RelationId>,
    ) -> (CommittedEdgeInput, BTreeMap<VId, VertexTriangleCounts>) {
        let input = CommittedEdgeInput {
            graph: GraphId(11),
            branch: BranchId(12),
            anchor: Some(Anchor {
                marker: MarkerRef {
                    commit_seq: CommitSeq(3),
                    marker_oid: ObjectId([13; 32]),
                },
                template: [14; 32],
            }),
            edges: BTreeMap::from([
                (EId(1), (R, VId(1), VId(2))),
                (EId(2), (R, VId(1), VId(2))),
                (EId(3), (R, VId(2), VId(1))),
                (EId(4), (R, VId(2), VId(3))),
                (EId(5), (R, VId(3), VId(1))),
                (EId(6), (R, VId(2), VId(2))),
                (EId(u128::MAX), (S, VId(3), VId(4))),
            ]),
            epochs: BTreeMap::from([(R, SchemaEpoch(5)), (S, SchemaEpoch(6))]),
        };
        // Independent explicit counts: the R triangle has three parallel/
        // opposite 1--2 witnesses, and the loop contributes two incidences.
        let rows = if relation == Some(S) {
            [(1, 0, 0, 0), (2, 0, 0, 0), (3, 0, 1, 1), (4, 0, 1, 1)]
        } else if relation.is_none() {
            [(1, 1, 2, 4), (2, 1, 2, 6), (3, 1, 3, 3), (4, 0, 1, 1)]
        } else {
            [(1, 1, 2, 4), (2, 1, 2, 6), (3, 1, 2, 2), (4, 0, 0, 0)]
        };
        let mut counts: BTreeMap<_, _> = rows
            .into_iter()
            .map(|(vertex, triangles, degree, incidences)| {
                (
                    VId(vertex),
                    VertexTriangleCounts {
                        triangles,
                        degree,
                        incidences,
                    },
                )
            })
            .collect();
        counts.insert(
            ISOLATE,
            VertexTriangleCounts {
                triangles: 0,
                degree: 0,
                incidences: 0,
            },
        );
        (input, counts)
    }

    fn encoded(relation: Option<RelationId>, clustering: bool) -> Vec<u8> {
        let (input, counts) = fixture(relation);
        encode(
            &input,
            relation,
            clustering,
            &counts,
            usize::MAX,
            &mut |_| Ok::<_, ()>(()),
        )
        .unwrap()
    }

    fn decoded(
        bytes: &[u8],
        relation: Option<RelationId>,
        clustering: bool,
    ) -> Result<DecodedTriangleCounts, TriangleCountsCheckpointError<()>> {
        decode(
            bytes,
            GraphId(11),
            BranchId(12),
            relation,
            clustering,
            LIMBS,
            &mut |_| Ok(()),
        )
    }

    #[test]
    fn both_outputs_and_relation_selectors_preserve_exact_lifetimes_and_cascade_input() {
        for relation in [Some(R), Some(S), None] {
            for clustering in [false, true] {
                let (input, counts) = fixture(relation);
                let bytes = encoded(relation, clustering);
                assert_eq!(
                    bytes.len(),
                    BASE_BYTES + 72 + 2 * 16 + 7 * 56 + 5 * COUNTER_BYTES
                );
                assert_eq!(&bytes[..6], b"FGVC\x01\x00");
                assert_eq!(bytes[6], u8::from(clustering));
                assert_eq!(bytes[7], u8::from(relation.is_some()));
                let restored = decoded(&bytes, relation, clustering).unwrap();
                assert_eq!(restored.input, input);
                assert_eq!(restored.counts, counts);
                assert_eq!(restored.vertices.len(), 5);
                assert_eq!(restored.vertices.weight(&ISOLATE), Some(&ZWeight::ONE));
                if relation != Some(S) {
                    assert_eq!(
                        restored.edges.weight(&(VId(1), VId(2))),
                        Some(&ZWeight::from_i128(2))
                    );
                    assert_eq!(
                        restored.edges.weight(&(VId(2), VId(1))),
                        Some(&ZWeight::ONE)
                    );
                    assert_eq!(
                        restored.edges.weight(&(VId(2), VId(2))),
                        Some(&ZWeight::ONE)
                    );
                }
                assert_eq!(
                    restored.edges.weight(&(VId(3), VId(4))).is_some(),
                    relation != Some(R)
                );
                assert_eq!(
                    encode(
                        &restored.input,
                        relation,
                        clustering,
                        &restored.counts,
                        bytes.len(),
                        &mut |_| Ok::<_, ()>(()),
                    )
                    .unwrap(),
                    bytes
                );
            }
        }
    }

    #[test]
    fn every_short_buffer_refuses_and_byte_ceilings_precede_output_allocation_admission() {
        let (input, counts) = fixture(Some(R));
        let bytes = encoded(Some(R), false);
        for limit in 0..bytes.len() {
            let mut scratch = 0;
            assert!(matches!(
                encode(&input, Some(R), false, &counts, limit, &mut |event| {
                    scratch += usize::from(event == ZSetEvent::ScratchEntry);
                    Ok::<_, ()>(())
                }),
                Err(TriangleCountsCheckpointError::ByteLimit { limit: actual, .. })
                    if actual == limit
            ));
            assert_eq!(scratch, 0, "byte ceiling precedes buffer scratch admission");
            assert!(decoded(&bytes[..limit], Some(R), false).is_err());
        }
        let mut scratch = 0;
        assert_eq!(
            encode(&input, Some(R), false, &counts, bytes.len(), &mut |event| {
                scratch += usize::from(event == ZSetEvent::ScratchEntry);
                Ok::<_, ()>(())
            })
            .unwrap(),
            bytes
        );
        assert_eq!(scratch, bytes.len().div_ceil(8));
        let mut required = usize::MAX - 1;
        assert!(matches!(
            add_size::<()>(&mut required, 1, 2, usize::MAX),
            Err(TriangleCountsCheckpointError::SizeOverflow)
        ));
        assert!(matches!(
            add_size::<()>(&mut 0, usize::MAX, 2, usize::MAX),
            Err(TriangleCountsCheckpointError::SizeOverflow)
        ));
    }

    #[test]
    fn cancellation_at_every_codec_event_is_preserved_without_changing_the_live_input() {
        let (input, counts) = fixture(None);
        let bytes = encoded(None, true);
        for decoding in [false, true] {
            let mut events = 0;
            let mut count = |_| {
                events += 1;
                Ok::<_, &'static str>(())
            };
            if decoding {
                decode(
                    &bytes,
                    GraphId(11),
                    BranchId(12),
                    None,
                    true,
                    LIMBS,
                    &mut count,
                )
                .unwrap();
            } else {
                encode(&input, None, true, &counts, bytes.len(), &mut count).unwrap();
            }
            assert!(events > 0);
            for stop in 1..=events {
                let mut seen = 0;
                let mut cancel = |_| {
                    seen += 1;
                    if seen == stop { Err("cancel") } else { Ok(()) }
                };
                let error = if decoding {
                    decode(
                        &bytes,
                        GraphId(11),
                        BranchId(12),
                        None,
                        true,
                        LIMBS,
                        &mut cancel,
                    )
                    .unwrap_err()
                } else {
                    encode(&input, None, true, &counts, bytes.len(), &mut cancel).unwrap_err()
                };
                assert_eq!(
                    error,
                    TriangleCountsCheckpointError::Control(ZSetError::Control("cancel"))
                );
                assert_eq!(seen, stop);
            }
        }
        assert_eq!(
            encode(
                &input,
                None,
                true,
                &counts,
                bytes.len(),
                &mut |_| Ok::<_, ()>(())
            )
            .unwrap(),
            bytes
        );
    }

    #[test]
    fn malformed_lengths_order_topology_and_counter_values_refuse() {
        let bytes = encoded(Some(R), false);
        let epochs = 129;
        let edge_count = epochs + 2 * 16;
        let edges = edge_count + 8;
        let vertex_count = edges + 7 * 56;
        let rows = vertex_count + 8;
        for case in 0..18 {
            let mut bad = bytes.clone();
            match case {
                0 => bad[0] ^= 1,
                1 => bad[4] = 2,
                2 => bad[6] = 2,
                3 => bad[7] = 0,
                4 => bad[48] = 2,
                5 => bad[49..57].fill(0),
                6 => bad[121..129].copy_from_slice(&u64::MAX.to_le_bytes()),
                7 => bad[epochs + 16..epochs + 24].copy_from_slice(&R.0.to_le_bytes()),
                8 => bad[edge_count..edge_count + 8].copy_from_slice(&u64::MAX.to_le_bytes()),
                9 => bad[edges + 56..edges + 72].copy_from_slice(&1_u128.to_le_bytes()),
                10 => bad[edges + 16..edges + 24].copy_from_slice(&99_u64.to_le_bytes()),
                11 => bad[edges + 24..edges + 40].copy_from_slice(&999_u128.to_le_bytes()),
                12 => bad[vertex_count..vertex_count + 8].copy_from_slice(&u64::MAX.to_le_bytes()),
                13 => bad[rows + COUNTER_BYTES..rows + COUNTER_BYTES + 16]
                    .copy_from_slice(&1_u128.to_le_bytes()),
                14 => bad[rows + 16..rows + 24].copy_from_slice(&2_u64.to_le_bytes()),
                15 => bad[rows + 24..rows + 32].copy_from_slice(&u64::MAX.to_le_bytes()),
                16 => bad[rows + 32..rows + 48].copy_from_slice(&(-1_i128).to_le_bytes()),
                _ => bad.push(0),
            }
            assert!(
                matches!(
                    decoded(&bad, Some(R), false),
                    Err(TriangleCountsCheckpointError::Malformed(_))
                ),
                "case {case}"
            );
        }
        for (graph, branch, relation, clustering) in [
            (GraphId(1), BranchId(12), Some(R), false),
            (GraphId(11), BranchId(1), Some(R), false),
            (GraphId(11), BranchId(12), Some(S), false),
            (GraphId(11), BranchId(12), None, false),
            (GraphId(11), BranchId(12), Some(R), true),
        ] {
            assert!(matches!(
                decode(
                    &bytes,
                    graph,
                    branch,
                    relation,
                    clustering,
                    LIMBS,
                    &mut |_| Ok::<_, ()>(())
                ),
                Err(TriangleCountsCheckpointError::Malformed(_))
            ));
        }
    }

    #[test]
    fn empty_origin_binds_the_definition_and_refuses_fabricated_lifetimes_or_epochs() {
        for relation in [Some(R), None] {
            for clustering in [false, true] {
                let mut input = CommittedEdgeInput::new(GraphId(11), BranchId(12));
                let mut counts = BTreeMap::new();
                let bytes = encode(
                    &input,
                    relation,
                    clustering,
                    &counts,
                    BASE_BYTES,
                    &mut |_| Ok::<_, ()>(()),
                )
                .unwrap();
                assert_eq!(bytes.len(), BASE_BYTES);
                let restored = decoded(&bytes, relation, clustering).unwrap();
                assert_eq!(restored.input, input);
                assert!(
                    restored.vertices.is_empty()
                        && restored.edges.is_empty()
                        && restored.counts.is_empty()
                );
                assert!(decoded(&bytes, relation, !clustering).is_err());
                assert!(
                    decoded(
                        &bytes,
                        if relation.is_some() { None } else { Some(R) },
                        clustering
                    )
                    .is_err()
                );
                counts.insert(
                    ISOLATE,
                    VertexTriangleCounts {
                        triangles: 0,
                        degree: 0,
                        incidences: 0,
                    },
                );
                assert!(matches!(
                    encode(
                        &input,
                        relation,
                        clustering,
                        &counts,
                        usize::MAX,
                        &mut |_| Ok::<_, ()>(())
                    ),
                    Err(TriangleCountsCheckpointError::Malformed("nonempty origin"))
                ));
                counts.clear();
                input.epochs.insert(R, SchemaEpoch(0));
                assert!(matches!(
                    encode(
                        &input,
                        relation,
                        clustering,
                        &counts,
                        usize::MAX,
                        &mut |_| Ok::<_, ()>(())
                    ),
                    Err(TriangleCountsCheckpointError::Malformed("nonempty origin"))
                ));
            }
        }
    }
}
