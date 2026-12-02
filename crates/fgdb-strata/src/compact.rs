//! Compaction: fewer blocks, same answers.
//!
//! A partition accumulates immutable blocks, and later blocks may restate an old
//! edge version to retire it. Reads merge across all of them, so the cost of a
//! read grows with write history. Compaction is what stops that.
//!
//! A block requires strictly ascending UNIQUE `(src, relation, dst, eid)` keys.
//! Parallel EIds are freely packable, while cross-block statements of the SAME
//! immutable EId collapse by last-block-wins supersede. A different topology or
//! `created_at` for that EId is identity reuse and is refused, not packed as a
//! second version. Consolidation is separate from retention: only the supplied
//! floor licenses dropping an interval entirely.
//!
//! **THE FLOOR IS "NO READER CAN ASK BELOW THIS".** Every version whose life ended
//! at or before the floor is unobservable and may go. A version still live at the
//! floor must stay, however old its creation, because a reader AT the floor needs
//! it — dropping by age rather than by observability is the classic MVCC bug, and
//! it silently empties a graph whose edges were all created long ago.
//!
//! **WHAT IS DELIBERATELY ABSENT: the floor's PROVENANCE.** Deciding that no reader
//! can ask below a sequence is a snapshot-tracking question owned by the
//! transaction layer, and inventing a rule here would make that decision silently
//! and in the wrong place — the same reason the writer refuses to own sealing
//! policy. `compact` takes the floor as an argument and refuses to guess.

use crate::AdjacencyEntry;
use crate::edge_props::{
    BlockProps, EdgePropertyRow, MAX_PROPERTY_PATCH_ROWS, PROPERTY_PATCH_HEADER_BYTES,
    admitted_row_bytes,
};
use crate::root::{RootError, collapse_edge_history};
use fgdb_types::CommitSeq;
use std::borrow::Borrow;
use std::collections::BTreeMap;

fn edge_chunk_full(
    entries: usize,
    properties: usize,
    bytes: u64,
    row_bytes: u64,
    has_properties: bool,
    max_entries: usize,
    max_patch_rows: usize,
) -> bool {
    entries == max_entries
        || (has_properties && properties == max_patch_rows)
        || bytes
            .checked_add(row_bytes)
            .is_none_or(|total| total > crate::store::MAX_STORED_OBJECT_BYTES)
}

fn edge_key(
    entry: &AdjacencyEntry,
) -> (
    fgdb_types::VId,
    fgdb_delta_types::RelationId,
    fgdb_types::VId,
    fgdb_types::EId,
    CommitSeq,
) {
    (
        entry.src,
        entry.relation,
        entry.dst,
        entry.eid,
        entry.created_at,
    )
}

// Only borrowed first-row pointers and input positions survive the ordering
// pass. No property values or complete adjacency population are copied.
struct BlockOrder<'a>(&'a AdjacencyEntry, usize);

impl PartialEq for BlockOrder<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}
impl Eq for BlockOrder<'_> {}
impl PartialOrd for BlockOrder<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for BlockOrder<'_> {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        edge_key(self.0)
            .cmp(&edge_key(other.0))
            .then_with(|| self.1.cmp(&other.1))
    }
}

/// Recognize the zero-floor compactor's exact decoded block/patch layout in
/// an ALREADY ADMITTED partition. This is an optimization predicate, never a
/// replacement for root, identity, history, property or durability admission.
/// It grants no source receipt and creates no persistent consolidation flag.
///
/// Disjoint sorted ranges prove that no statement needs last-block-wins
/// collapse; the ordinary packer's shared capacity rules prove every boundary.
/// Publication-span order, with canonical chunk order as the tie breaker, must
/// already match the compactor. Unrecognized layouts take the ordinary path.
/// Scratch is two short-lived directories of borrowed row pointers/positions,
/// plus one property/vertex row's encoding. Allocation refusal declines the
/// optimization; input/control errors belong to the ordinary operation or caller.
pub fn is_consolidated_with_props<E>(
    blocks: &[impl AsRef<[AdjacencyEntry]>],
    block_props: &[Option<impl Borrow<BlockProps>>],
    patches: &[crate::vertex::VertexPatchRows],
    checkpoint: &mut impl FnMut() -> Result<(), E>,
) -> Result<bool, E> {
    checkpoint()?;
    if blocks.len() != block_props.len() {
        return Ok(false);
    }
    // Ordinary writes usually leave unmerged vertex patches. Check their
    // smaller directory first, before sorting any edge-block directory.
    if !crate::vertex::is_packed(patches, checkpoint)? {
        return Ok(false);
    }
    let mut order = Vec::new();
    if order.try_reserve_exact(blocks.len()).is_err() {
        return Ok(false);
    }
    let mut publication = None;
    for (at, block) in blocks.iter().enumerate() {
        checkpoint()?;
        let block = block.as_ref();
        let Some(first) = block.first() else {
            return Ok(false);
        };
        if block.len() > crate::MAX_BLOCK_ENTRIES as usize {
            return Ok(false);
        }
        let Some((lower, upper)) = crate::root::span_of(block) else {
            return Ok(false);
        };
        let key = (upper, lower, edge_key(first));
        if publication.is_some_and(|previous| previous >= key) {
            return Ok(false);
        }
        publication = Some(key);
        order.push(BlockOrder(first, at));
    }
    crate::tiered::edge_scan::sort(&mut order, checkpoint)?;
    let mut previous: Option<(&AdjacencyEntry, usize, usize, u64)> = None;
    for BlockOrder(first, at) in order {
        checkpoint()?;
        let block = blocks[at].as_ref();
        let props = block_props[at].as_ref().map(Borrow::borrow);
        if let Some(props) = props
            && (props.rows.is_empty()
                || props.locators.len() != block.len()
                || crate::edge_props::validate_locator_sequence(&props.locators).ok()
                    != Some(props.rows.len()))
        {
            return Ok(false);
        }
        let mut properties = 0;
        let mut bytes = PROPERTY_PATCH_HEADER_BYTES;
        for (position, entry) in block.iter().enumerate() {
            checkpoint()?;
            if crate::validate_entry(position, entry).is_err()
                || (entry.src, entry.relation) != (first.src, first.relation)
            {
                return Ok(false);
            }
            let row = props.and_then(|props| {
                usize::from(props.locators[position])
                    .checked_sub(1)
                    .map(|locator| &props.rows[locator])
            });
            // Hosted empty rows are noncanonical; None is the zero locator.
            let row_bytes = match row {
                Some(row) if row.is_empty() => return Ok(false),
                Some(row) => match admitted_row_bytes(row) {
                    Ok(bytes) => bytes,
                    Err(_) => return Ok(false),
                },
                None => 0,
            };
            if position == 0 {
                if let Some((last, count, property_count, property_bytes)) = previous {
                    if edge_key(last) >= edge_key(entry) {
                        return Ok(false);
                    }
                    if (last.src, last.relation) == (entry.src, entry.relation)
                        && !edge_chunk_full(
                            count,
                            property_count,
                            property_bytes,
                            row_bytes,
                            row.is_some(),
                            crate::MAX_BLOCK_ENTRIES as usize,
                            MAX_PROPERTY_PATCH_ROWS as usize,
                        )
                    {
                        return Ok(false);
                    }
                }
            } else if edge_key(&block[position - 1]) >= edge_key(entry)
                || edge_chunk_full(
                    position,
                    properties,
                    bytes,
                    row_bytes,
                    row.is_some(),
                    crate::MAX_BLOCK_ENTRIES as usize,
                    MAX_PROPERTY_PATCH_ROWS as usize,
                )
            {
                return Ok(false);
            }
            let Some(total) = bytes.checked_add(row_bytes) else {
                return Ok(false);
            };
            if total > crate::store::MAX_STORED_OBJECT_BYTES {
                return Ok(false);
            }
            bytes = total;
            properties += usize::from(row.is_some());
        }
        previous = Some((
            block.last().expect("nonempty block"),
            block.len(),
            properties,
            bytes,
        ));
    }
    checkpoint()?;
    Ok(true)
}

/// The result of compacting a partition's blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Compaction {
    /// The compacted blocks, ordered by nondecreasing upper sequence frontier —
    /// fewer than went in, unless nothing could be dropped.
    pub blocks: Vec<Vec<AdjacencyEntry>>,
    /// Each compacted block's hosted property column, parallel to `blocks` —
    /// the same shape [`crate::store::BlockStore::reopen`] answers. A retained
    /// entry keeps the row its winning statement carried; a block none of
    /// whose entries own a row hosts nothing.
    pub block_props: Vec<Option<BlockProps>>,
    /// How many entries were dropped as unobservable at or below the floor.
    ///
    /// **ONLY FLOOR DROPS**, and the distinction was a defect before a law caught
    /// it. The first version computed `seen - retained`, which also counted
    /// entries collapsed by SUPERSEDE — a version restated across two blocks, where
    /// nothing was retired and nothing became unobservable. A caller auditing
    /// retention with that number would be told the floor had reclaimed something
    /// it had not touched.
    pub dropped: usize,
    /// How many entries were collapsed because a later block restated the same
    /// version — the cross-block retirement case.
    ///
    /// Reported rather than folded into `dropped` because the two answer different
    /// questions: this one is "how much did consolidation save", `dropped` is "how
    /// much did the retention floor reclaim", and only the second is a statement
    /// about what a reader can no longer see.
    pub superseded: usize,
}

/// Compact `blocks` under a retention floor.
///
/// Returns blocks that answer IDENTICALLY to the input for every sequence at or
/// above `floor`, using as few blocks as the format allows.
///
/// Blocks are consumed in order and later statements of one edge version supersede
/// earlier ones exactly as [`crate::root::merge_neighbours`] does — compaction must
/// not invent a second precedence rule, or a compacted partition could answer
/// differently from the one it replaced.
///
/// Returns a typed [`RootError`] instead of emitting replacement blocks when an
/// input block is malformed, one EId has incompatible births, or a retirement is
/// reversed or retimed.
///
/// **THIS IS THE PROPERTYLESS FACE.** A partition whose blocks host property
/// patches must compact through [`compact_with_props`], or the replacement
/// blocks silently shed their rows — this face cannot see them to carry them.
pub fn compact(blocks: &[Vec<AdjacencyEntry>], floor: CommitSeq) -> Result<Compaction, RootError> {
    compact_with_props(blocks, &vec![None::<BlockProps>; blocks.len()], floor)
}

/// [`compact`], carrying each retained entry's property row into the
/// replacement blocks (fgdb-yqor).
///
/// `block_props` is the per-block column [`crate::store::BlockStore::reopen`]
/// answers, parallel to `blocks`. The winning statement's row travels with its
/// entry — a tombstone restated the row, so last-block-wins over props is the
/// same rule the read path applies — and packing cuts a block early when its
/// propertied entries would overflow one hosted patch, exactly as the writer's
/// seal does.
///
/// **THE ENCODING CALLER OWNS THE CHAIN RESTART** (V6, fgdb-4391): a repacked
/// generation's blocks link `None` at each family's first block, and when
/// packing splits one family into several blocks the caller must link each to
/// its predecessor in emission order, or root admission refuses the chain.
pub fn compact_with_props(
    blocks: &[impl AsRef<[AdjacencyEntry]>],
    block_props: &[Option<impl Borrow<BlockProps>>],
    floor: CommitSeq,
) -> Result<Compaction, RootError> {
    compact_with_limit(
        blocks,
        block_props,
        floor,
        usize::try_from(crate::MAX_BLOCK_ENTRIES).unwrap_or(usize::MAX),
        usize::try_from(MAX_PROPERTY_PATCH_ROWS).unwrap_or(usize::MAX),
    )
}

fn compact_with_limit(
    blocks: &[impl AsRef<[AdjacencyEntry]>],
    block_props: &[Option<impl Borrow<BlockProps>>],
    floor: CommitSeq,
    max_entries: usize,
    max_patch_rows: usize,
) -> Result<Compaction, RootError> {
    let retained = retain_with_props(blocks, block_props, floor)?;
    let (packed, packed_props) = pack_retained(retained.rows, max_entries, max_patch_rows)?;
    Ok(Compaction {
        blocks: packed,
        block_props: packed_props,
        dropped: retained.dropped,
        superseded: retained.superseded,
    })
}

struct RetainedRows {
    rows: Vec<(AdjacencyEntry, EdgePropertyRow)>,
    dropped: usize,
    superseded: usize,
}

fn retain_with_props(
    blocks: &[impl AsRef<[AdjacencyEntry]>],
    block_props: &[Option<impl Borrow<BlockProps>>],
    floor: CommitSeq,
) -> Result<RetainedRows, RootError> {
    if blocks.len() != block_props.len() {
        return Err(RootError::BlockPropsArity {
            blocks: blocks.len(),
            props: block_props.len(),
        });
    }

    // Use the exact validation and last-block-wins rule the read path uses. A
    // compactor must not turn allocator corruption into a new lawful-looking
    // root merely because the conflicting births occupy different blocks.
    if block_props.iter().all(Option::is_none) {
        let history = crate::root::admit_edge_history(blocks)?;
        let count = history.statement_count();
        let superseded = history.superseded();
        let mut rows = if floor.0 == 0 {
            Vec::with_capacity(count)
        } else {
            Vec::new()
        };
        history.visit_unordered(|entry| {
            if entry.retired_at.is_none_or(|r| r > floor) {
                rows.push((entry, Vec::new()));
            }
        });
        return Ok(RetainedRows {
            dropped: count - rows.len(),
            superseded,
            rows,
        });
    }
    let (entries, superseded) = collapse_edge_history(blocks)?;

    // The winning statement's row, by the same forward last-block-wins pass
    // the collapse applied to the entries themselves — shared with the
    // whole-graph scan so the two cannot drift apart.
    let mut winning_props = crate::root::WinningEdgeRows::new(blocks, block_props);

    // DROP BY OBSERVABILITY, NOT BY AGE. A version whose life ended at or before
    // the floor can never be seen again; one still live at the floor must stay
    // however old its creation is.
    let before_floor = entries.len();
    let retained: Vec<(AdjacencyEntry, EdgePropertyRow)> = entries
        .into_iter()
        .filter(|(_, entry)| entry.retired_at.is_none_or(|r| r.0 > floor.0))
        .map(|(key, entry)| {
            let row = winning_props.row(key);
            (entry, row)
        })
        .collect();
    let dropped = before_floor - retained.len();

    Ok(RetainedRows {
        rows: retained,
        dropped,
        superseded,
    })
}

/// The compactor's exact retained rows in descriptor/target order, without
/// packing them into temporary Tier-D blocks. Sealed-image construction needs
/// this order directly; packing, publication-ordering, flattening and sorting
/// those temporary blocks only to recover these same rows adds no authority.
///
/// History, last-copy property precedence, the retention floor and indivisible
/// property-row admission are shared with ordinary compaction. Only callers
/// that already proved a complete source may mint a sealed source receipt.
pub(crate) fn retained_rows_for_sealing(
    blocks: &[impl AsRef<[AdjacencyEntry]>],
    block_props: &[Option<impl Borrow<BlockProps>>],
    floor: CommitSeq,
) -> Result<Vec<(AdjacencyEntry, EdgePropertyRow)>, RootError> {
    let mut retained = retain_with_props(blocks, block_props, floor)?.rows;
    order_retained(&mut retained);
    // Match the packer's canonical validation order and error domain before
    // image admission. A large image allowance never admits an indivisible
    // property row that the ordinary durable compactor would reject.
    for (_, row) in &retained {
        admitted_row_bytes(row).map_err(RootError::PropertyPatch)?;
    }
    Ok(retained)
}

/// The same retention and descriptor order for property-free statements
/// consumed directly from a completed root walk's history validator. Only the
/// store's opaque sealing source calls this; ordinary compaction still proves
/// arbitrary input histories. No hosted row can be lost or acquire a different
/// winning copy here, and the empty property's storage charge is exactly zero.
pub(crate) fn retained_unhosted_statements_for_sealing(
    statements: Vec<Vec<AdjacencyEntry>>,
    floor: CommitSeq,
) -> Vec<(AdjacencyEntry, EdgePropertyRow)> {
    let mut retained: Vec<_> = statements
        .into_iter()
        .flatten()
        .filter(|entry| entry.retired_at.is_none_or(|retired| retired > floor))
        .map(|entry| (entry, Vec::new()))
        .collect();
    order_retained(&mut retained);
    retained
}

/// Vertex consolidation refused the source history or its replacement encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VertexCompactionError {
    History(RootError),
    Patch(crate::vertex::VertexPatchError),
}

impl core::fmt::Display for VertexCompactionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::History(error) => error.fmt(f),
            Self::Patch(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for VertexCompactionError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::History(error) => Some(error),
            Self::Patch(error) => Some(error),
        }
    }
}

impl From<RootError> for VertexCompactionError {
    fn from(error: RootError) -> Self {
        Self::History(error)
    }
}

impl From<crate::vertex::VertexPatchError> for VertexCompactionError {
    fn from(error: crate::vertex::VertexPatchError) -> Self {
        Self::Patch(error)
    }
}

/// Consolidate a vertex patch publication history: fewer patches, the same
/// answer at every sequence (fgdb-ge6a, the vertex half of [`compact`]).
///
/// Later patches restate a statement `(vid, created_at)` to add its
/// retirement, and the later statement wins only after the same immutable-birth,
/// retirement and contiguous-successor laws as root admission have accepted it.
/// Every source statement is validated before applying the floor: an invisible
/// or superseded contradiction cannot be rewritten into a valid history.
/// The immutable `VertexPatchRows` owner already proves each patch's row shape,
/// lifetimes, labels, property-key order and within-patch succession.
/// The result repacks in canonical `(vid, created_at)` order under both the
/// format's row ceiling and store byte admission. The caller owns the floor's
/// provenance, exactly as for edge compaction.
pub fn compact_vertex_patches(
    patches: &[crate::vertex::VertexPatchRows],
    floor: CommitSeq,
) -> Result<(Vec<crate::vertex::VertexPatchRows>, usize), VertexCompactionError> {
    // Borrow publication rows until restatements and the visibility floor
    // have selected the retained winners. Cloning large property payloads only
    // to replace or discard them needlessly amplifies maintenance work.
    let mut statements: BTreeMap<(fgdb_types::VId, CommitSeq), &crate::vertex::VertexRow> =
        BTreeMap::new();
    let mut seen = 0usize;
    for rows in patches {
        for row in rows {
            crate::root::admit_retained_vertex_statement(&mut statements, row, |row| *row)?;
            seen += 1;
        }
    }
    let retained: Vec<crate::vertex::VertexRow> = statements
        .into_values()
        .filter(|row| row.retired_at.is_none_or(|r| r.0 > floor.0))
        .cloned()
        .collect();
    let superseded = seen - retained.len();
    let mut packed = crate::vertex::pack_rows(retained)?;
    // A root's patch list is publication order, witnessed by nondecreasing
    // frontiers — canonical row packing does not preserve it, so sort by the
    // truthful span exactly as the block packer does.
    packed.sort_by_key(|rows| {
        crate::vertex::span_of_rows(rows)
            .map(|(first_seq, last_seq)| (last_seq, first_seq))
            .unwrap_or((CommitSeq(0), CommitSeq(0)))
    });
    Ok((packed, superseded))
}

type PackedBlocks = (Vec<Vec<AdjacencyEntry>>, Vec<Option<BlockProps>>);

fn pack_retained(
    mut retained: Vec<(AdjacencyEntry, EdgePropertyRow)>,
    max_entries: usize,
    max_patch_rows: usize,
) -> Result<PackedBlocks, RootError> {
    if retained.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    debug_assert!(max_entries > 0, "the durable block capacity is nonzero");
    debug_assert!(max_patch_rows > 0, "the hosted patch capacity is nonzero");

    order_retained(&mut retained);
    let mut packed: Vec<(Vec<AdjacencyEntry>, Option<BlockProps>)> = Vec::new();
    let mut descriptor = None;
    let mut chunk: Vec<(AdjacencyEntry, EdgePropertyRow)> = Vec::new();
    let mut propertied = 0usize;
    let mut patch_bytes = PROPERTY_PATCH_HEADER_BYTES;
    for pair in retained {
        let key = (pair.0.src, pair.0.relation);
        // V3's durable unit is per descriptor: spare capacity never licenses
        // mixing families. Keep property validation in the same canonical
        // order, before the entry/patch/byte-ceiling split as in the map path.
        let row_bytes = admitted_row_bytes(&pair.1).map_err(RootError::PropertyPatch)?;
        if !chunk.is_empty()
            && (descriptor != Some(key)
                || edge_chunk_full(
                    chunk.len(),
                    propertied,
                    patch_bytes,
                    row_bytes,
                    !pair.1.is_empty(),
                    max_entries,
                    max_patch_rows,
                ))
        {
            packed.push(seal_chunk(std::mem::take(&mut chunk)));
            propertied = 0;
            patch_bytes = PROPERTY_PATCH_HEADER_BYTES;
        }
        descriptor = Some(key);
        propertied += usize::from(!pair.1.is_empty());
        patch_bytes += row_bytes;
        chunk.push(pair);
    }
    if !chunk.is_empty() {
        packed.push(seal_chunk(chunk));
    }

    // A root's list is publication order, witnessed by nondecreasing `last_seq`.
    // Canonical key packing does not necessarily preserve publication order.
    // Supersede has already collapsed every duplicate statement above, so
    // reordering these blocks cannot change last-wins precedence. Sort by the
    // truthful span before a root is allowed to name the result; canonical chunk
    // order is the deterministic tie breaker because `sort_by_key` is stable.
    packed.sort_by_key(|(block, _)| {
        crate::root::span_of(block)
            .map(|(first_seq, last_seq)| (last_seq, first_seq))
            // `retained` was proven non-empty and the packer emits no empty
            // chunk, so the fallback is unreachable. Keeping the ordering total
            // avoids a production panic if that construction is ever refactored.
            .unwrap_or((CommitSeq(0), CommitSeq(0)))
    });
    Ok(packed.into_iter().unzip())
}

fn order_retained(retained: &mut [(AdjacencyEntry, EdgePropertyRow)]) {
    // Group the owned winners in place, then sort each descriptor's target run.
    // Building a map of per-descriptor vectors retained a second edge-sized
    // backing store alongside `retained`, plus one allocation per descriptor.
    // Separate descriptor and target comparisons keep both sorts narrow.
    // History collapse has already made (eid, created_at) unique, so each
    // target sort is total and these stages reproduce exactly the old order.
    retained.sort_unstable_by_key(|(entry, _)| (entry.src, entry.relation));
    let mut descriptor_start = 0;
    while descriptor_start < retained.len() {
        let descriptor = (
            retained[descriptor_start].0.src,
            retained[descriptor_start].0.relation,
        );
        let mut descriptor_end = descriptor_start + 1;
        while descriptor_end < retained.len()
            && (
                retained[descriptor_end].0.src,
                retained[descriptor_end].0.relation,
            ) == descriptor
        {
            descriptor_end += 1;
        }
        retained[descriptor_start..descriptor_end]
            .sort_unstable_by_key(|(entry, _)| (entry.dst, entry.eid, entry.created_at));
        descriptor_start = descriptor_end;
    }
}

/// One packed chunk becomes a block and, when any entry owns a row, the
/// hosted-patch column beside it — locators are 1-based in entry order, the
/// bijection [`crate::edge_props::validate_block_patch_consistency`] demands.
fn seal_chunk(
    chunk: Vec<(AdjacencyEntry, EdgePropertyRow)>,
) -> (Vec<AdjacencyEntry>, Option<BlockProps>) {
    let mut entries = Vec::with_capacity(chunk.len());
    let mut locators = Vec::with_capacity(chunk.len());
    let mut rows = Vec::new();
    for (entry, row) in chunk {
        if row.is_empty() {
            locators.push(0);
        } else {
            rows.push(row);
            locators.push(
                u8::try_from(rows.len()).expect("the packer cut at the hosted patch's row ceiling"),
            );
        }
        entries.push(entry);
    }
    let props = if rows.is_empty() {
        None
    } else {
        Some(BlockProps { locators, rows })
    };
    (entries, props)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgdb_delta_types::RelationId;
    use fgdb_types::{EId, VId};
    use std::collections::BTreeSet;

    /// The former descriptor-map packer, kept only as an independent ordering
    /// and chunk-boundary oracle and a paired measurement control.
    fn pack_by_descriptor_map(
        mut retained: Vec<(AdjacencyEntry, EdgePropertyRow)>,
        max_entries: usize,
        max_patch_rows: usize,
    ) -> Result<PackedBlocks, RootError> {
        let mut by_descriptor: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for pair in retained.drain(..) {
            by_descriptor
                .entry((pair.0.src, pair.0.relation))
                .or_default()
                .push(pair);
        }
        let mut packed = Vec::new();
        for pairs in by_descriptor.values_mut() {
            pairs.sort_by_key(|(entry, _)| (entry.dst, entry.eid, entry.created_at));
            let mut chunk = Vec::new();
            let mut propertied = 0usize;
            let mut patch_bytes = PROPERTY_PATCH_HEADER_BYTES;
            for pair in pairs.drain(..) {
                let row_bytes = admitted_row_bytes(&pair.1).map_err(RootError::PropertyPatch)?;
                if chunk.len() == max_entries
                    || (!pair.1.is_empty() && propertied == max_patch_rows)
                    || patch_bytes + row_bytes > crate::store::MAX_STORED_OBJECT_BYTES
                {
                    packed.push(seal_chunk(std::mem::take(&mut chunk)));
                    propertied = 0;
                    patch_bytes = PROPERTY_PATCH_HEADER_BYTES;
                }
                propertied += usize::from(!pair.1.is_empty());
                patch_bytes += row_bytes;
                chunk.push(pair);
            }
            if !chunk.is_empty() {
                packed.push(seal_chunk(chunk));
            }
        }
        packed.sort_by_key(|(block, _)| {
            crate::root::span_of(block)
                .map(|(first, last)| (last, first))
                .unwrap_or((CommitSeq(0), CommitSeq(0)))
        });
        Ok(packed.into_iter().unzip())
    }

    fn descriptor_fixture(
        count: usize,
        sources: usize,
        properties: bool,
    ) -> Vec<(AdjacencyEntry, EdgePropertyRow)> {
        use fgdb_delta_types::PropertyKeyId;
        use fgdb_types::CanonicalScalar;
        let mut retained: Vec<_> = (0..count)
            .map(|at| {
                let source = at % sources;
                let edge = AdjacencyEntry {
                    src: VId((1u128 << 127) | source as u128),
                    relation: RelationId(((at / sources) % 3 + 1) as u64),
                    dst: VId((1u128 << 100) | ((at * 53 + 17) % (count + 1)) as u128),
                    eid: EId((at as u128 + 1).wrapping_mul(0x9e3779b97f4a7c15_bf58476d1ce4e5b9)),
                    created_at: CommitSeq((at % 7 + 1) as u64),
                    retired_at: (at % 5 == 0).then_some(CommitSeq(12)),
                };
                let props = if properties && at % 3 != 0 {
                    vec![(PropertyKeyId(1), CanonicalScalar::Int(at as i64).into())]
                } else {
                    Vec::new()
                };
                (edge, props)
            })
            .collect();
        // The real caller passes collapsed statement order, not descriptor
        // order. Permuted full-width EIds prevent sorted-input special pleading.
        retained.sort_unstable_by_key(|(entry, _)| (entry.eid, entry.created_at));
        retained
    }

    fn canonical_vertices(count: usize, payload: usize) -> Vec<crate::vertex::VertexPatchRows> {
        use fgdb_delta_types::PropertyKeyId;
        use fgdb_types::CanonicalScalar;
        let rows = (0..count)
            .map(|at| crate::vertex::VertexRow {
                vid: VId((1_u128 << 127) | at as u128),
                birth_ordinal: at as u64,
                created_at: CommitSeq(1 + (at % 7) as u64),
                retired_at: (at % 5 == 0).then_some(CommitSeq(12)),
                labels: Vec::new(),
                props: if payload == 0 {
                    Vec::new()
                } else {
                    vec![(
                        PropertyKeyId(1),
                        CanonicalScalar::bytes(vec![at as u8; payload])
                            .unwrap()
                            .into(),
                    )]
                },
            })
            .collect();
        let mut patches = crate::vertex::pack_rows(rows).unwrap();
        patches.sort_by_key(|rows| {
            let (first, last) = crate::vertex::span_of_rows(rows).unwrap();
            (last, first)
        });
        patches
    }

    fn consolidated(
        blocks: &[Vec<AdjacencyEntry>],
        props: &[Option<BlockProps>],
        patches: &[crate::vertex::VertexPatchRows],
    ) -> bool {
        is_consolidated_with_props(blocks, props, patches, &mut || Ok::<(), ()>(())).unwrap()
    }

    #[test]
    fn consolidated_recognition_matches_real_packing_at_row_and_property_boundaries() {
        for count in [0, 1, 255, 256, 257, 1025] {
            for sources in [1, 7] {
                for properties in [false, true] {
                    let (blocks, props) = pack_retained(
                        descriptor_fixture(count, sources, properties),
                        crate::MAX_BLOCK_ENTRIES as usize,
                        MAX_PROPERTY_PATCH_ROWS as usize,
                    )
                    .unwrap();
                    let patches = canonical_vertices(count, 0);
                    assert!(consolidated(&blocks, &props, &patches));
                    let rebuilt = compact_with_props(&blocks, &props, CommitSeq::ORIGIN).unwrap();
                    assert_eq!(rebuilt.blocks, blocks);
                    assert_eq!(rebuilt.block_props, props);
                    assert_eq!(
                        compact_vertex_patches(&patches, CommitSeq::ORIGIN)
                            .unwrap()
                            .0,
                        patches
                    );
                }
            }
        }
        // Both byte ceilings split before their row ceilings. A semantic row
        // remains intact, and the detector uses exactly the packer's boundary.
        use fgdb_delta_types::PropertyKeyId;
        use fgdb_types::CanonicalScalar;
        let row = vec![(
            PropertyKeyId(1),
            CanonicalScalar::bytes(vec![5; 6000]).unwrap().into(),
        )];
        let retained = (1..=9).map(|id| (entry(id), row.clone())).collect();
        let (blocks, props) = pack_retained(retained, 256, 255).unwrap();
        assert!(blocks.len() > 1);
        let patches = canonical_vertices(9, 6000);
        assert!(patches.len() > 1);
        assert!(consolidated(&blocks, &props, &patches));
        let rebuilt = compact_with_props(&blocks, &props, CommitSeq::ORIGIN).unwrap();
        assert_eq!(rebuilt.blocks, blocks);
        assert_eq!(rebuilt.block_props, props);
    }

    #[test]
    fn consolidation_recognition_declines_restatements_fragmentation_and_bad_locators() {
        let (fragmented, props) =
            pack_retained((1..=5).map(|id| (entry(id), Vec::new())).collect(), 1, 255).unwrap();
        assert!(!consolidated(&fragmented, &props, &[]));
        assert_eq!(
            compact_with_props(&fragmented, &props, CommitSeq::ORIGIN)
                .unwrap()
                .blocks
                .len(),
            1
        );
        // Two full blocks whose ranges interleave still need repacking.
        let interleaved = vec![
            (1..=512).step_by(2).map(entry).collect(),
            (2..=512).step_by(2).map(entry).collect(),
        ];
        assert!(!consolidated(&interleaved, &[None, None], &[]));
        let restated = vec![vec![entry(1)], vec![version(1, 1, Some(4))]];
        assert!(!consolidated(&restated, &[None, None], &[]));
        assert_eq!(
            compact_with_props(&restated, &[None::<BlockProps>, None], CommitSeq::ORIGIN)
                .unwrap()
                .superseded,
            1
        );
        let patches = canonical_vertices(5, 0);
        let mut fragmented_patches: Vec<_> = patches[0]
            .iter()
            .flat_map(|row| crate::vertex::pack_rows(vec![row.clone()]).unwrap())
            .collect();
        // Use truthful publication spans, so this is legal fragmentation,
        // rather than merely an impossible root publication order.
        fragmented_patches.sort_by_key(|rows| {
            let (first, last) = crate::vertex::span_of_rows(rows).unwrap();
            (last, first)
        });
        assert!(!consolidated(&[], &[], &fragmented_patches));
        let mut duplicated = patches.clone();
        duplicated.extend(patches);
        assert!(!consolidated(&[], &[], &duplicated));
        let (blocks, props) = pack_retained(descriptor_fixture(20, 1, true), 256, 255).unwrap();
        let at = props.iter().position(Option::is_some).unwrap();
        let mut bad = props.clone();
        bad[at].as_mut().unwrap().locators.pop();
        assert!(!consolidated(&blocks, &bad, &[]));
        let mut bad = props.clone();
        bad[at].as_mut().unwrap().rows.push(Vec::new());
        assert!(!consolidated(&blocks, &bad, &[]));
        let mut bad = props;
        bad[at].as_mut().unwrap().locators.fill(0);
        bad[at].as_mut().unwrap().rows.clear();
        assert!(!consolidated(&blocks, &bad, &[]));
    }

    #[test]
    fn every_consolidation_recognition_checkpoint_can_refuse_without_changing_inputs() {
        let (blocks, props) = pack_retained(descriptor_fixture(37, 7, true), 256, 255).unwrap();
        let patches = canonical_vertices(19, 8);
        let original = (blocks.clone(), props.clone(), patches.clone());
        let mut calls = 0;
        assert!(
            is_consolidated_with_props(&blocks, &props, &patches, &mut || {
                calls += 1;
                Ok::<(), usize>(())
            })
            .unwrap()
        );
        for stop in 1..=calls {
            let mut reached = 0;
            let result = is_consolidated_with_props(&blocks, &props, &patches, &mut || {
                reached += 1;
                if reached == stop { Err(stop) } else { Ok(()) }
            });
            assert_eq!(result, Err(stop));
            assert_eq!(reached, stop);
            assert_eq!(
                (&blocks, &props, &patches),
                (&original.0, &original.1, &original.2)
            );
        }
        assert!(consolidated(&blocks, &props, &patches));
    }

    #[test]
    fn unhosted_compaction_matches_ordered_packing_and_retention_counters() {
        let blocks = vec![
            vec![entry(9), entry(12)],
            vec![entry(1), entry(3)],
            vec![version(3, 1, Some(4)), version(3, 4, None)],
            vec![version(12, 1, Some(6))],
        ];
        let absent = vec![None::<BlockProps>; blocks.len()];
        // Zero locators force the ordered property-carrying fold but yield
        // the same empty property rows. Compare complete replacement blocks,
        // their deterministic order and both independent retention counters.
        let empty: Vec<_> = blocks
            .iter()
            .map(|block| {
                Some(BlockProps {
                    locators: vec![0; block.len()],
                    rows: Vec::new(),
                })
            })
            .collect();
        for floor in 0..=7 {
            for limit in [1, 2, 256] {
                let cut = CommitSeq(floor);
                let actual = compact_with_limit(&blocks, &absent, cut, limit, 255).unwrap();
                assert_eq!(
                    actual,
                    compact_with_limit(&blocks, &empty, cut, limit, 255).unwrap()
                );
                assert_eq!(actual.superseded, 2);
                assert_eq!(
                    actual.dropped,
                    usize::from(floor >= 4) + usize::from(floor >= 6)
                );
            }
        }
    }

    #[test]
    fn retained_sealing_rows_preserve_compaction_history_and_property_errors() {
        use fgdb_delta_types::PropertyKeyId;
        use fgdb_types::CanonicalScalar;
        let first = entry(1);
        let mut conflict = first;
        conflict.dst = VId(2);
        let invalid = vec![
            (vec![vec![first]], vec![]),
            (vec![vec![first], vec![conflict]], vec![None, None]),
            (vec![vec![entry(2), first]], vec![None]),
            (
                vec![vec![first]],
                vec![Some(BlockProps {
                    locators: vec![1],
                    rows: vec![vec![
                        (PropertyKeyId(2), CanonicalScalar::Int(1).into()),
                        (PropertyKeyId(1), CanonicalScalar::Int(2).into()),
                    ]],
                })],
            ),
        ];
        for (blocks, properties) in invalid {
            let packed = compact_with_props(&blocks, &properties, CommitSeq(0));
            let direct = retained_rows_for_sealing(&blocks, &properties, CommitSeq(0));
            assert!(packed.is_err());
            assert!(direct.is_err());
            assert_eq!(packed.unwrap_err(), direct.unwrap_err());
        }
    }

    #[test]
    fn contiguous_packing_matches_descriptor_map_across_families_and_caps() {
        for count in [0, 1, 17, 257, 1025] {
            for sources in [1, 7, 257] {
                for properties in [false, true] {
                    let retained = descriptor_fixture(count, sources, properties);
                    for max_entries in [1, 3, 16, 256] {
                        for max_patch_rows in [1, 2, 255] {
                            let expected = pack_by_descriptor_map(
                                retained.clone(),
                                max_entries,
                                max_patch_rows,
                            );
                            let found =
                                pack_retained(retained.clone(), max_entries, max_patch_rows);
                            assert_eq!(
                                found, expected,
                                "n={count}, sources={sources}, properties={properties}, entries={max_entries}, patch_rows={max_patch_rows}"
                            );
                            let (blocks, props) = found.unwrap();
                            for (block, props) in blocks.iter().zip(&props) {
                                let descriptor = (block[0].src, block[0].relation);
                                assert!(
                                    block
                                        .iter()
                                        .all(|edge| (edge.src, edge.relation) == descriptor)
                                );
                                if let Some(props) = props {
                                    crate::encode_block_with_properties(
                                        0,
                                        None,
                                        block,
                                        fgdb_types::ids::ObjectId([0x5a; 32]),
                                        &props.locators,
                                        &props.rows,
                                    )
                                    .expect("canonical hosted block");
                                } else {
                                    crate::encode_block(0, None, block).expect("canonical block");
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn contiguous_packing_preserves_content_versions_and_property_refusals() {
        use fgdb_delta_types::PropertyKeyId;
        use fgdb_types::CanonicalScalar;
        let mut retained = descriptor_fixture(37, 5, true);
        let current = retained
            .iter()
            .position(|(edge, _)| edge.created_at.0 > 1)
            .unwrap();
        let mut previous = retained[current].clone();
        previous.0.created_at = CommitSeq(1);
        previous.0.retired_at = Some(retained[current].0.created_at);
        previous.1 = vec![(PropertyKeyId(2), CanonicalScalar::Int(-1).into())];
        retained.push(previous);
        for max_entries in [1, 3, 256] {
            assert_eq!(
                pack_retained(retained.clone(), max_entries, 2),
                pack_by_descriptor_map(retained.clone(), max_entries, 2),
            );
        }
        retained[7].1 = vec![
            (PropertyKeyId(2), CanonicalScalar::Int(1).into()),
            (PropertyKeyId(1), CanonicalScalar::Int(2).into()),
        ];
        let expected = pack_by_descriptor_map(retained.clone(), 3, 2);
        assert!(matches!(expected, Err(RootError::PropertyPatch(_))));
        assert_eq!(pack_retained(retained, 3, 2), expected);
    }

    #[test]
    fn contiguous_packing_preserves_patch_byte_boundaries_and_oversize_refusal() {
        use fgdb_delta_types::PropertyKeyId;
        use fgdb_types::CanonicalScalar;
        let payload = CanonicalScalar::bytes(vec![0xa5; 6000]).unwrap();
        let row: EdgePropertyRow = vec![(PropertyKeyId(1), payload.into())];
        let bytes = admitted_row_bytes(&row).unwrap();
        assert!(PROPERTY_PATCH_HEADER_BYTES + 2 * bytes <= crate::store::MAX_STORED_OBJECT_BYTES);
        assert!(PROPERTY_PATCH_HEADER_BYTES + 3 * bytes > crate::store::MAX_STORED_OBJECT_BYTES);
        let retained: Vec<_> = (0..8)
            .map(|at| {
                let mut edge = entry(at + 1);
                edge.src = VId((1u128 << 127) | (at / 4 + 1));
                (edge, row.clone())
            })
            .rev()
            .collect();
        let found = pack_retained(retained.clone(), 256, 255).unwrap();
        assert_eq!(
            found,
            pack_by_descriptor_map(retained.clone(), 256, 255).unwrap()
        );
        assert_eq!(
            found.0.iter().map(Vec::len).collect::<Vec<_>>(),
            [2, 2, 2, 2]
        );
        for props in found.1.iter().flatten() {
            let wire = crate::edge_props::encode_property_patch(&props.rows).unwrap();
            assert!(wire.len() as u64 <= crate::store::MAX_STORED_OBJECT_BYTES);
        }

        let mut oversized = retained;
        oversized[0].1 = vec![(
            PropertyKeyId(1),
            CanonicalScalar::bytes(vec![0; 20_000]).unwrap().into(),
        )];
        let expected = pack_by_descriptor_map(oversized.clone(), 256, 255);
        assert!(matches!(
            expected,
            Err(RootError::PropertyPatch(
                crate::edge_props::EdgePropertyPatchError::RowExceedsStorageLimit { .. }
            ))
        ));
        assert_eq!(pack_retained(oversized, 256, 255), expected);
    }

    #[test]
    #[ignore = "manual paired compaction packing measurement; no wall-clock threshold"]
    fn benchmark_contiguous_descriptor_packing() {
        use std::hint::black_box;
        use std::time::Instant;
        for count in [16_384usize, 131_072] {
            for sources in [1, count / 32, count] {
                for properties in [false, true] {
                    let retained = descriptor_fixture(count, sources, properties);
                    let mut samples = [Vec::new(), Vec::new()];
                    for trial in 0..9 {
                        let mut outputs = [None, None];
                        for which in [trial % 2, 1 - trial % 2] {
                            // Clone input before timing: both packers own and
                            // consume exactly the same admitted statement rows.
                            let input = retained.clone();
                            let start = Instant::now();
                            let result = black_box(
                                if which == 0 {
                                    pack_by_descriptor_map(input, 256, 255)
                                } else {
                                    pack_retained(input, 256, 255)
                                }
                                .unwrap(),
                            );
                            samples[which].push(start.elapsed().as_nanos());
                            outputs[which] = Some(result);
                        }
                        assert_eq!(outputs[0], outputs[1]);
                    }
                    eprintln!(
                        "descriptor_packing edges={count} sources={sources} properties={properties} trials=9 incumbent_ns={:?} candidate_ns={:?}",
                        samples[0], samples[1]
                    );
                    for sample in &mut samples {
                        sample.sort_unstable();
                    }
                    eprintln!(
                        "descriptor_packing edges={count} sources={sources} properties={properties} incumbent_median_ns={} candidate_median_ns={}",
                        samples[0][4], samples[1][4]
                    );
                }
            }
        }
    }

    #[test]
    fn borrowed_vertex_winners_preserve_all_retained_cuts_and_property_versions() {
        use crate::vertex::{VertexRow, encode_patch, merge_all_vertices, pack_rows};
        use fgdb_delta_types::{LabelId, PropertyKeyId};
        use fgdb_types::CanonicalScalar;
        let mut patches = Vec::new();
        let count = 67usize;
        for publication in 0..4 {
            let rows = (0..count)
                .map(|at| VertexRow {
                    vid: VId((1u128 << 127) | ((at as u128) << 64) | at as u128),
                    birth_ordinal: at as u64,
                    created_at: CommitSeq(if publication < 2 { 1 } else { 3 }),
                    retired_at: if publication == 1 {
                        Some(CommitSeq(3))
                    } else if publication == 3 && at % 2 == 0 {
                        Some(CommitSeq(6))
                    } else {
                        None
                    },
                    labels: vec![LabelId(1), LabelId(3)],
                    props: vec![(
                        PropertyKeyId(2),
                        CanonicalScalar::bytes(vec![if publication < 2 { 1 } else { 3 }; 127 + at])
                            .expect("bounded payload")
                            .into(),
                    )],
                })
                .collect();
            patches.extend(pack_rows(rows).expect("valid publication"));
        }
        let seen: usize = patches.iter().map(|rows| rows.len()).sum();
        for floor in [0, 1, 3, 6, 8] {
            let (packed, superseded) =
                compact_vertex_patches(&patches, CommitSeq(floor)).expect("valid history");
            let kept: usize = packed.iter().map(|rows| rows.len()).sum();
            assert_eq!(superseded, seen - kept);
            for cut in floor..=8 {
                assert_eq!(
                    merge_all_vertices(&patches, CommitSeq(cut)),
                    merge_all_vertices(&packed, CommitSeq(cut)),
                    "floor={floor} cut={cut}"
                );
            }
            for rows in &packed {
                assert!(
                    encode_patch(rows).expect("canonical patch").len() as u64
                        <= crate::store::MAX_STORED_OBJECT_BYTES
                );
            }
            let twice = compact_vertex_patches(&packed, CommitSeq(floor)).expect("fixed point");
            assert_eq!(twice.0, packed);
            assert_eq!(twice.1, 0);
        }
    }

    fn entry(dst: u128) -> AdjacencyEntry {
        version(dst, 1, None)
    }

    fn version(dst: u128, created: u64, retired: Option<u64>) -> AdjacencyEntry {
        AdjacencyEntry {
            src: VId(1),
            relation: RelationId(1),
            dst: VId(dst),
            eid: EId(dst),
            created_at: CommitSeq(created),
            retired_at: retired.map(CommitSeq),
        }
    }

    fn assert_packing_laws(blocks: &[Vec<AdjacencyEntry>], max_entries: usize) {
        let mut upper_frontiers = Vec::with_capacity(blocks.len());
        for block in blocks {
            assert!(
                block.len() <= max_entries,
                "a compacted block has {} entries, above {max_entries}",
                block.len()
            );
            let keys = block
                .iter()
                .map(|entry| (entry.src, entry.relation, entry.dst, entry.eid))
                .collect::<BTreeSet<_>>();
            assert_eq!(
                keys.len(),
                block.len(),
                "one compacted block contains two versions of a key"
            );
            crate::encode_block(0, None, block).expect("every compacted block remains encodable");
            upper_frontiers.push(
                crate::root::span_of(block)
                    .expect("the packer emits no empty blocks")
                    .1,
            );
        }
        assert!(
            upper_frontiers
                .windows(2)
                .all(|pair| pair[0].0 <= pair[1].0),
            "compacted publication frontiers regress: {upper_frontiers:?}"
        );
    }

    #[test]
    fn capacity_is_part_of_the_minimum_block_count() {
        let before = vec![(1..=5).map(entry).collect::<Vec<_>>()];

        let result = compact_with_limit(&before, &[None::<BlockProps>], CommitSeq(1), 2, 2)
            .expect("distinct edge identities compact");

        assert_eq!(
            result.blocks.len(),
            3,
            "five entries need three two-entry blocks"
        );
        assert_eq!(result.dropped, 0);
        assert_eq!(result.superseded, 0);
        assert!(
            result.block_props.iter().all(Option::is_none),
            "propertyless input packs propertyless blocks"
        );
        assert_packing_laws(&result.blocks, 2);
    }

    #[test]
    fn capacity_packing_is_a_fixed_point() {
        let before = vec![
            vec![
                version(2, 1, Some(8)),
                version(3, 1, None),
                version(4, 2, None),
            ],
            vec![version(5, 4, None), version(6, 4, None)],
            vec![version(7, 7, None), version(8, 7, None)],
        ];
        let no_props = vec![None::<BlockProps>; before.len()];

        let once = compact_with_limit(&before, &no_props, CommitSeq(1), 2, 2)
            .expect("distinct edge identities compact");

        assert_eq!(
            once.blocks.len(),
            4,
            "seven entries need four two-entry blocks"
        );
        assert_packing_laws(&once.blocks, 2);
        for as_of in 1..=9 {
            assert_eq!(
                crate::root::merge_neighbours(&before, VId(1), RelationId(1), CommitSeq(as_of),),
                crate::root::merge_neighbours(
                    &once.blocks,
                    VId(1),
                    RelationId(1),
                    CommitSeq(as_of),
                ),
                "capacity packing changed the answer at sequence {as_of}"
            );
        }

        let twice = compact_with_limit(&once.blocks, &once.block_props, CommitSeq(1), 2, 2)
            .expect("the compacted history remains valid");
        assert_eq!(
            twice.blocks, once.blocks,
            "capacity-aware compaction is not a fixed point"
        );
        assert_eq!(twice.dropped, 0);
        assert_eq!(twice.superseded, 0);
    }

    #[test]
    fn small_capacities_are_minimal_lawful_and_deterministic() {
        for cardinality in 1u64..=12 {
            let retained = (1..=cardinality)
                .map(|eid| {
                    (
                        version(u128::from(eid), (eid * 3) % 7 + 1, None),
                        Vec::new(),
                    )
                })
                .collect::<Vec<_>>();

            for max_entries in 1usize..=4 {
                let expected_blocks = retained.len().div_ceil(max_entries);
                let (packed, packed_props) =
                    pack_retained(retained.clone(), max_entries, max_entries).expect("fits");

                assert_eq!(
                    packed.len(),
                    expected_blocks,
                    "wrong minimum for {cardinality} identities at capacity {max_entries}"
                );
                assert_eq!(packed_props.len(), packed.len());
                assert_packing_laws(&packed, max_entries);
                assert_eq!(
                    pack_retained(retained.clone(), max_entries, max_entries),
                    Ok((packed, packed_props)),
                    "packing is not deterministic for {cardinality} identities at capacity \
                     {max_entries}"
                );
            }
        }
    }

    #[test]
    fn the_hosted_patch_row_ceiling_cuts_a_block_early() {
        use fgdb_delta_types::PropertyKeyId;
        use fgdb_types::{CanonicalPropertyValue, CanonicalScalar};
        let row = |seed: u64| {
            vec![(
                PropertyKeyId(seed),
                CanonicalPropertyValue::Scalar(CanonicalScalar::Int(seed as i64)),
            )]
        };

        // Five entries, three propertied, entry capacity 5, row ceiling 2: the
        // third propertied entry cannot join the first block's patch.
        let retained: Vec<(AdjacencyEntry, crate::edge_props::EdgePropertyRow)> = (1..=5u128)
            .map(|dst| {
                let props = if dst % 2 == 1 {
                    row(dst as u64)
                } else {
                    Vec::new()
                };
                (entry(dst), props)
            })
            .collect();
        let (packed, packed_props) = pack_retained(retained, 5, 2).expect("fits");

        assert_eq!(
            packed.len(),
            2,
            "the row ceiling, not entry capacity, forces the second block"
        );
        assert_packing_laws(&packed, 5);
        for (block, props) in packed.iter().zip(&packed_props) {
            let props = props
                .as_ref()
                .expect("every packed block here carries at least one propertied entry");
            assert_eq!(props.locators.len(), block.len());
            crate::edge_props::validate_block_patch_consistency(&props.locators, props.rows.len())
                .expect("the packed column satisfies the joint bijection law");
            assert!(props.rows.len() <= 2, "a chunk exceeded the row ceiling");
            // Every propertied entry still owns its exact row.
            for (index, entry) in block.iter().enumerate() {
                let expected = if entry.dst.0 % 2 == 1 {
                    row(entry.dst.0 as u64)
                } else {
                    Vec::new()
                };
                assert_eq!(props.props_of(index), expected);
            }
        }
    }

    /// 256 same-family propertied entries must pack into two blocks and
    /// each block must encode: a full 255-row locator column is lawful
    /// (fgdb-hc04).
    #[test]
    fn a_full_property_patch_column_packs_and_encodes() {
        use fgdb_delta_types::PropertyKeyId;
        use fgdb_types::CanonicalScalar;
        let count = usize::try_from(MAX_PROPERTY_PATCH_ROWS).expect("fits") + 1;
        let retained: Vec<(AdjacencyEntry, EdgePropertyRow)> = (1..=count as u128)
            .map(|dst| {
                (
                    entry(dst),
                    vec![(
                        PropertyKeyId(dst as u64),
                        CanonicalScalar::Int(dst as i64).into(),
                    )],
                )
            })
            .collect();
        let (packed, packed_props) = pack_retained(
            retained,
            usize::try_from(crate::MAX_BLOCK_ENTRIES).expect("fits"),
            usize::try_from(MAX_PROPERTY_PATCH_ROWS).expect("fits"),
        )
        .expect("fits");
        assert_eq!(
            packed.len(),
            2,
            "256 propertied entries split at the 255-row ceiling"
        );
        assert_eq!(packed_props.len(), 2);
        for (block, props) in packed.iter().zip(&packed_props) {
            let props = props
                .as_ref()
                .expect("every packed block here is propertied");
            crate::edge_props::validate_block_patch_consistency(&props.locators, props.rows.len())
                .expect("the packed column satisfies the joint bijection law");
            crate::encode_block_with_properties(
                0,
                None,
                block,
                fgdb_types::ids::ObjectId([0xab; 32]),
                &props.locators,
                &props.rows,
            )
            .expect("a packed chunk at the locator ceiling must encode");
        }
        let total: usize = packed.iter().map(Vec::len).sum();
        assert_eq!(total, count, "every retained edge survived the split");
    }
}
