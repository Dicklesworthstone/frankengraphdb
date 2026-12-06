//! FGTC v1 checkpoints for committed undirected triangle arrangements.
//!
//! The payload binds graph, branch, the optional relation selector and
//! ALL/DISTINCT, retaining every EId and relation epoch required by later
//! cascades. Saved triples have canonical positive arbitrary-precision weights.
//! Decoding reconstructs the existing kernel from the saved topology and
//! compares every saved triple and multiplicity before returning private state.
//! The authenticated owner must still verify the marker AND template anchor
//! against Chronicle before installation or replay. This is derived state,
//! never independent authority for the graph.

use std::collections::BTreeMap;

use super::{CommittedTriangles, IncrementalTriangles, TriangleError, TriangleQuantifier};
use crate::zset::committed::{Anchor, CommittedEdgeInput};
use crate::zset::event;
use crate::{LimbLimit, RelationId, SchemaEpoch, ZSet, ZSetError, ZSetEvent, ZWeight};
use fgdb_types::{BranchId, CommitSeq, EId, GraphId, MarkerRef, ObjectId, VId};

const MAGIC: [u8; 4] = *b"FGTC";
const VERSION: u16 = 1;
const BASE_BYTES: usize = 73;
type Triple = (VId, VId, VId);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TriangleCheckpointError<E> {
    Control(ZSetError<E>),
    Malformed(&'static str),
    SizeOverflow,
    ByteLimit { required: usize, limit: usize },
    AllocationFailed { requested: usize },
}

impl<E> From<ZSetError<E>> for TriangleCheckpointError<E> {
    fn from(error: ZSetError<E>) -> Self {
        Self::Control(error)
    }
}

impl<E> From<TriangleError<E>> for TriangleCheckpointError<E> {
    fn from(error: TriangleError<E>) -> Self {
        match error {
            TriangleError::Delta(error) => Self::Control(error),
            TriangleError::NegativeMultiplicity => Self::Malformed("negative edge multiplicity"),
        }
    }
}

impl<E: core::fmt::Display> core::fmt::Display for TriangleCheckpointError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Control(error) => error.fmt(f),
            Self::Malformed(reason) => write!(f, "malformed triangle checkpoint: {reason}"),
            Self::SizeOverflow => f.write_str("triangle checkpoint size overflow"),
            Self::ByteLimit { required, limit } => write!(
                f,
                "triangle checkpoint requires at least {required} bytes, limit {limit}"
            ),
            Self::AllocationFailed { requested } => {
                write!(f, "allocator refused {requested} triangle checkpoint bytes")
            }
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for TriangleCheckpointError<E> {}

/// Reconstructed private arrangement. The caller must authenticate the
/// retained Chronicle anchor before publishing this state to any reader.
#[derive(Debug)]
pub struct DecodedTriangles {
    pub input: CommittedTriangles<Option<RelationId>>,
    pub rows: ZSet<Triple>,
}

fn quantifier_tag(quantifier: TriangleQuantifier) -> u8 {
    match quantifier {
        TriangleQuantifier::Distinct => 0,
        TriangleQuantifier::All => 1,
    }
}

fn add_size<E>(
    required: &mut usize,
    count: usize,
    width: usize,
    limit: usize,
) -> Result<(), TriangleCheckpointError<E>> {
    *required = count
        .checked_mul(width)
        .and_then(|size| required.checked_add(size))
        .ok_or(TriangleCheckpointError::SizeOverflow)?;
    if *required > limit {
        return Err(TriangleCheckpointError::ByteLimit {
            required: *required,
            limit,
        });
    }
    Ok(())
}

fn append_count<E>(out: &mut Vec<u8>, count: usize) -> Result<(), TriangleCheckpointError<E>> {
    let count = u64::try_from(count).map_err(|_| TriangleCheckpointError::SizeOverflow)?;
    out.extend_from_slice(&count.to_le_bytes());
    Ok(())
}

fn append_weight<E>(
    out: &mut Vec<u8>,
    weight: &ZWeight,
    control: &mut impl FnMut(ZSetEvent) -> Result<(), E>,
) -> Result<(), TriangleCheckpointError<E>> {
    append_count(out, weight.magnitude_limb_count())?;
    for index in 0..weight.magnitude_limb_count() {
        event(control, ZSetEvent::Work)?;
        out.extend_from_slice(&weight.magnitude_limb(index).to_le_bytes());
    }
    Ok(())
}

/// Encode under caller work/scratch and an explicit byte ceiling. Length and
/// admission precede the output allocation; scratch charges one entry for
/// every eight output bytes. No source arrangement is changed on refusal.
///
/// The live owner supplies its materialized sink. Decode independently checks
/// that this sink agrees with the retained topology; encoding never upgrades
/// an unauthenticated or inconsistent caller fixture into graph authority.
pub fn encode<E>(
    input: &CommittedTriangles<Option<RelationId>>,
    rows: &ZSet<Triple>,
    max_bytes: usize,
    control: &mut impl FnMut(ZSetEvent) -> Result<(), E>,
) -> Result<Vec<u8>, TriangleCheckpointError<E>> {
    event(control, ZSetEvent::Work)?;
    let source = &input.input;
    if source.anchor.is_none() && (!source.edges.is_empty() || !rows.is_empty()) {
        return Err(TriangleCheckpointError::Malformed("nonempty origin"));
    }
    let mut required = 0;
    add_size(&mut required, 1, BASE_BYTES, max_bytes)?;
    add_size(
        &mut required,
        usize::from(source.anchor.is_some()),
        72,
        max_bytes,
    )?;
    add_size(&mut required, source.epochs.len(), 16, max_bytes)?;
    add_size(&mut required, source.edges.len(), 56, max_bytes)?;
    for ((a, b, c), weight) in rows.iter() {
        event(control, ZSetEvent::Work)?;
        if !(a < b && b < c)
            || weight <= &ZWeight::ZERO
            || (input.quantifier() == TriangleQuantifier::Distinct && weight != &ZWeight::ONE)
        {
            return Err(TriangleCheckpointError::Malformed("invalid triangle rows"));
        }
        add_size(&mut required, 1, 56, max_bytes)?;
        add_size(&mut required, weight.magnitude_limb_count(), 8, max_bytes)?;
    }
    for _ in 0..required.div_ceil(8) {
        event(control, ZSetEvent::ScratchEntry)?;
    }
    let mut out = Vec::new();
    out.try_reserve_exact(required)
        .map_err(|_| TriangleCheckpointError::AllocationFailed {
            requested: required,
        })?;
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&[
        quantifier_tag(input.quantifier()),
        u8::from(input.relation.is_some()),
    ]);
    out.extend_from_slice(&source.graph.0.to_le_bytes());
    out.extend_from_slice(&source.branch.0.to_le_bytes());
    out.extend_from_slice(
        &input
            .relation
            .map_or(0, |relation| relation.0)
            .to_le_bytes(),
    );
    match source.anchor {
        None => out.push(0),
        Some(anchor) => {
            out.push(1);
            out.extend_from_slice(&anchor.marker.commit_seq.0.to_le_bytes());
            out.extend_from_slice(&anchor.marker.marker_oid.0);
            out.extend_from_slice(&anchor.template);
        }
    }
    append_count(&mut out, source.epochs.len())?;
    for (relation, epoch) in &source.epochs {
        event(control, ZSetEvent::Work)?;
        out.extend_from_slice(&relation.0.to_le_bytes());
        out.extend_from_slice(&epoch.0.to_le_bytes());
    }
    append_count(&mut out, source.edges.len())?;
    for (eid, (relation, src, dst)) in &source.edges {
        event(control, ZSetEvent::Work)?;
        out.extend_from_slice(&eid.0.to_le_bytes());
        out.extend_from_slice(&relation.0.to_le_bytes());
        out.extend_from_slice(&src.0.to_le_bytes());
        out.extend_from_slice(&dst.0.to_le_bytes());
    }
    append_count(&mut out, rows.len())?;
    for ((a, b, c), weight) in rows.iter() {
        event(control, ZSetEvent::Work)?;
        out.extend_from_slice(&a.0.to_le_bytes());
        out.extend_from_slice(&b.0.to_le_bytes());
        out.extend_from_slice(&c.0.to_le_bytes());
        append_weight(&mut out, weight, control)?;
    }
    event(control, ZSetEvent::Work)?;
    debug_assert_eq!(out.len(), required);
    Ok(out)
}

struct Cursor<'a> {
    bytes: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take<E>(&mut self, count: usize) -> Result<&'a [u8], TriangleCheckpointError<E>> {
        if count > self.bytes.len() {
            return Err(TriangleCheckpointError::Malformed("truncated payload"));
        }
        let (head, tail) = self.bytes.split_at(count);
        self.bytes = tail;
        Ok(head)
    }

    fn array<const N: usize, E>(&mut self) -> Result<[u8; N], TriangleCheckpointError<E>> {
        let mut bytes = [0; N];
        bytes.copy_from_slice(self.take(N)?);
        Ok(bytes)
    }

    fn u64<E>(&mut self) -> Result<u64, TriangleCheckpointError<E>> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn u128<E>(&mut self) -> Result<u128, TriangleCheckpointError<E>> {
        Ok(u128::from_le_bytes(self.array()?))
    }

    fn count<E>(&mut self, width: usize) -> Result<usize, TriangleCheckpointError<E>> {
        let count = usize::try_from(self.u64()?)
            .map_err(|_| TriangleCheckpointError::Malformed("count overflow"))?;
        if count > self.bytes.len() / width {
            return Err(TriangleCheckpointError::Malformed("count exceeds payload"));
        }
        Ok(count)
    }

    fn weight<E>(
        &mut self,
        limbs: LimbLimit,
        control: &mut impl FnMut(ZSetEvent) -> Result<(), E>,
    ) -> Result<ZWeight, TriangleCheckpointError<E>> {
        let count = self.count(8)?;
        if count == 0 {
            return Err(TriangleCheckpointError::Malformed("zero triangle weight"));
        }
        // count() proved the product fits the remaining slice and usize.
        let bytes = self.take(count * 8)?;
        if bytes[bytes.len() - 8..] == [0; 8] {
            return Err(TriangleCheckpointError::Malformed("noncanonical weight"));
        }
        let mut weight = ZWeight::ZERO;
        // take() returned exactly count * 8 bytes, so there is no remainder.
        let (words, _) = bytes.as_chunks::<8>();
        for word in words.iter().rev() {
            event(control, ZSetEvent::Work)?;
            event(control, ZSetEvent::ScratchEntry)?;
            weight = weight
                .checked_mul_i128(1_i128 << 64, limbs)
                .and_then(|value| {
                    value.checked_add(
                        &ZWeight::from_i128(i128::from(u64::from_le_bytes(*word))),
                        limbs,
                    )
                })
                .map_err(ZSetError::Arithmetic)?;
        }
        Ok(weight)
    }
}

/// Decode, reconstruct and compare under a single caller-owned admission
/// callback. Malformed optional bytes differ from caller quota/cancellation
/// errors, which must propagate rather than trigger a fresh rebuild allowance.
/// Isolated vertices need no retained triangle state: they cannot form a
/// triangle or change edge-identity lifetime/cascade validation.
pub fn decode<E>(
    bytes: &[u8],
    graph: GraphId,
    branch: BranchId,
    relation: Option<RelationId>,
    quantifier: TriangleQuantifier,
    limbs: LimbLimit,
    control: &mut impl FnMut(ZSetEvent) -> Result<(), E>,
) -> Result<DecodedTriangles, TriangleCheckpointError<E>> {
    event(control, ZSetEvent::Work)?;
    let mut cursor = Cursor { bytes };
    if cursor.take(4)? != MAGIC
        || u16::from_le_bytes(cursor.array()?) != VERSION
        || cursor.take(2)? != [quantifier_tag(quantifier), u8::from(relation.is_some())]
        || GraphId(cursor.u128()?) != graph
        || BranchId(cursor.u128()?) != branch
        || cursor.u64()? != relation.map_or(0, |value| value.0)
    {
        return Err(TriangleCheckpointError::Malformed(
            "header or definition mismatch",
        ));
    }
    let anchor = match cursor.take(1)? {
        [0] => None,
        [1] => {
            let commit_seq = CommitSeq(cursor.u64()?);
            if commit_seq == CommitSeq::ORIGIN {
                return Err(TriangleCheckpointError::Malformed("origin anchor"));
            }
            Some(Anchor {
                marker: MarkerRef {
                    commit_seq,
                    marker_oid: ObjectId(cursor.array()?),
                },
                template: cursor.array()?,
            })
        }
        _ => return Err(TriangleCheckpointError::Malformed("unknown anchor")),
    };
    let epoch_count = cursor.count(16)?;
    let mut epochs = BTreeMap::new();
    let mut previous = None;
    for _ in 0..epoch_count {
        event(control, ZSetEvent::Work)?;
        let key = RelationId(cursor.u64()?);
        let epoch = SchemaEpoch(cursor.u64()?);
        if previous.is_some_and(|known| known >= key) {
            return Err(TriangleCheckpointError::Malformed("unordered epochs"));
        }
        previous = Some(key);
        event(control, ZSetEvent::ScratchEntry)?;
        epochs.insert(key, epoch);
    }
    let edge_count = cursor.count(56)?;
    if anchor.is_none() && edge_count != 0 {
        return Err(TriangleCheckpointError::Malformed("origin edges"));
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
            return Err(TriangleCheckpointError::Malformed("edge identity or epoch"));
        }
        previous = Some(eid);
        event(control, ZSetEvent::ScratchEntry)?;
        input_edges.insert(eid, (edge_relation, src, dst));
        if relation.is_none_or(|selected| selected == edge_relation) {
            edges.accumulate((src, dst), ZWeight::ONE, limbs, control)?;
        }
    }
    let row_count = cursor.count(64)?;
    if anchor.is_none() && row_count != 0 {
        return Err(TriangleCheckpointError::Malformed("origin triangles"));
    }
    let mut saved = ZSet::new();
    let mut previous = None;
    for _ in 0..row_count {
        event(control, ZSetEvent::Work)?;
        let triple = (
            VId(cursor.u128()?),
            VId(cursor.u128()?),
            VId(cursor.u128()?),
        );
        if !(triple.0 < triple.1 && triple.1 < triple.2)
            || previous.is_some_and(|known| known >= triple)
        {
            return Err(TriangleCheckpointError::Malformed(
                "unordered triangle keys",
            ));
        }
        previous = Some(triple);
        let weight = cursor.weight(limbs, control)?;
        if quantifier == TriangleQuantifier::Distinct && weight != ZWeight::ONE {
            return Err(TriangleCheckpointError::Malformed(
                "distinct triangle weight",
            ));
        }
        saved.accumulate(triple, weight, limbs, control)?;
    }
    if !cursor.bytes.is_empty() {
        return Err(TriangleCheckpointError::Malformed("trailing bytes"));
    }
    // Never trust recorded answers, including an empty result that silently
    // omits a supported triangle. The final publication uses this reconstruction.
    let mut triangles = IncrementalTriangles::new(quantifier);
    let rows = triangles.prepare(&edges, limbs, control)?.commit();
    if rows.len() != saved.len() {
        return Err(TriangleCheckpointError::Malformed(
            "triangle support mismatch",
        ));
    }
    for (actual, recorded) in rows.iter().zip(saved.iter()) {
        event(control, ZSetEvent::Work)?;
        if actual != recorded {
            return Err(TriangleCheckpointError::Malformed(
                "triangle value mismatch",
            ));
        }
    }
    event(control, ZSetEvent::Work)?;
    Ok(DecodedTriangles {
        input: CommittedTriangles {
            input: CommittedEdgeInput {
                graph,
                branch,
                anchor,
                edges: input_edges,
                epochs,
            },
            relation,
            triangles,
        },
        rows,
    })
}

#[cfg(test)]
mod tests;
