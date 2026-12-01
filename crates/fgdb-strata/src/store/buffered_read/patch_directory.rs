//! Immutable interval routing over fully admitted vertex-patch fences.
//!
//! Disjoint patches in publication order are their own search index. Other
//! layouts use a balanced tree. A point read prunes subtrees whose ranges cannot
//! contain its key. Overlapping histories remain candidates, including patches
//! that only restate a retirement. Payload admission and decoding stay with the
//! ordinary reader, which resolves ties by publication order explicitly.

use super::{
    BufferedReadCx, BufferedReadError, MemoryCharge, MemoryError, MemoryPool, PatchDescriptor,
};
use fgdb_types::VId;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Range {
    first: VId,
    last: VId,
    patch: usize,
    // The maximum upper fence of the subtree rooted at this sorted midpoint.
    // Filled after sorting; subsequent operations never reorder the entries.
    maximum: VId,
}

pub(super) enum PatchDirectory {
    PublicationOrder { count: usize },
    Indexed(PatchIndex),
}

pub(super) struct PatchIndex {
    ranges: Vec<Range>,
    // Declaration order refunds only after the corresponding allocation drops.
    _charge: MemoryCharge,
}

impl PatchDirectory {
    pub(super) fn new(
        patches: &[PatchDescriptor],
        cx: &impl BufferedReadCx,
        pool: &MemoryPool,
        control: &mut impl FnMut() -> Result<(), BufferedReadError>,
    ) -> Result<Self, BufferedReadError> {
        // Bulk loaders commonly publish successive disjoint VID ranges. Prove
        // that order directly on the retained descriptors before reserving a
        // second index. An empty patch, overlap or inversion takes the tree.
        let mut previous = None;
        let mut ordered = true;
        for descriptor in patches {
            control()?;
            let Some(((first, _), last)) = descriptor.first.zip(descriptor.last) else {
                ordered = false;
                break;
            };
            if first > last || previous.is_some_and(|upper| upper >= first) {
                ordered = false;
                break;
            }
            previous = Some(last);
        }
        if ordered {
            return Ok(Self::PublicationOrder {
                count: patches.len(),
            });
        }
        let bytes = patches
            .len()
            .checked_mul(size_of::<Range>())
            .ok_or(BufferedReadError::SizeOverflow)?;
        let charge = pool.reserve(cx, bytes)?;
        let mut ranges = Vec::new();
        ranges
            .try_reserve_exact(patches.len())
            .map_err(|_| MemoryError::AllocationFailed { requested: bytes })?;
        if ranges
            .capacity()
            .checked_mul(size_of::<Range>())
            .is_none_or(|allocated| allocated > bytes)
        {
            return Err(BufferedReadError::SizeOverflow);
        }
        for (patch, descriptor) in patches.iter().enumerate() {
            control()?;
            if let Some(((first, _), last)) = descriptor.first.zip(descriptor.last) {
                ranges.push(Range {
                    first,
                    last,
                    patch,
                    maximum: last,
                });
            }
        }
        crate::tiered::edge_scan::sort(&mut ranges, control)?;
        augment(&mut ranges, control)?;
        Ok(Self::Indexed(PatchIndex {
            ranges,
            _charge: charge,
        }))
    }

    /// Mark publication ordinals whose inclusive VID range intersects no other
    /// patch. A sorted range overlaps an earlier one exactly when the greatest
    /// earlier upper fence reaches its start. Its next neighbour has the
    /// smallest start of all later ranges. Equal endpoints therefore overlap.
    pub(super) fn isolated_patches(
        &self,
        count: usize,
        cx: &impl BufferedReadCx,
        pool: &MemoryPool,
        control: &mut impl FnMut() -> Result<(), BufferedReadError>,
    ) -> Result<super::BufferedValue<Vec<bool>>, BufferedReadError> {
        let charge = pool.reserve(cx, count)?;
        let mut isolated = Vec::new();
        isolated
            .try_reserve_exact(count)
            .map_err(|_| MemoryError::AllocationFailed { requested: count })?;
        if isolated.capacity() > count {
            return Err(BufferedReadError::SizeOverflow);
        }
        match self {
            Self::PublicationOrder { .. } => {
                for _ in 0..count {
                    control()?;
                    isolated.push(true);
                }
            }
            Self::Indexed(index) => {
                isolated.resize(count, false);
                mark_isolated(&index.ranges, &mut isolated, control)?;
            }
        }
        Ok(super::BufferedValue::from_reserved(isolated, charge))
    }

    pub(super) fn candidates(&self, vid: VId) -> Candidates {
        let length = match self {
            Self::PublicationOrder { count } => *count,
            Self::Indexed(index) => index.ranges.len(),
        };
        Candidates::new(length, vid)
    }

    pub(super) fn next<E>(
        &self,
        patches: &[PatchDescriptor],
        cursor: &mut Candidates,
        control: &mut impl FnMut() -> Result<(), E>,
    ) -> Result<Option<usize>, E> {
        match self {
            Self::Indexed(index) => cursor.next(&index.ranges, control),
            Self::PublicationOrder { .. } => cursor.next_disjoint(patches, control),
        }
    }
}

fn mark_isolated<E>(
    ranges: &[Range],
    isolated: &mut [bool],
    control: &mut impl FnMut() -> Result<(), E>,
) -> Result<(), E> {
    super::visit_isolated_ranges(
        ranges.len(),
        |at| {
            let range = ranges[at];
            (range.patch, range.first, range.last)
        },
        control,
        |at, exclusive| isolated[at] = exclusive,
    )
}

// Midpoint recursion has at most usize::BITS levels, including a full usize
// address space. Sorting and augmentation both checkpoint before bounded work.
fn augment<E>(
    ranges: &mut [Range],
    control: &mut impl FnMut() -> Result<(), E>,
) -> Result<Option<VId>, E> {
    if ranges.is_empty() {
        return Ok(None);
    }
    control()?;
    let middle = ranges.len() / 2;
    let (left, rest) = ranges.split_at_mut(middle);
    let (root, right) = rest.split_first_mut().expect("nonempty midpoint");
    let mut maximum = root.last;
    if let Some(last) = augment(left, control)? {
        maximum = maximum.max(last);
    }
    if let Some(last) = augment(right, control)? {
        maximum = maximum.max(last);
    }
    root.maximum = maximum;
    Ok(Some(maximum))
}

// A traversal uses a fixed stack bounded by the balanced tree's height. It owns
// no vector of matching patches, so even all-overlapping histories add no query
// allocation. The usual bounded object workspace covers this small stack.
pub(super) struct Candidates {
    pending: [(usize, usize); usize::BITS as usize],
    depth: usize,
    vid: VId,
}

impl Candidates {
    fn new(length: usize, vid: VId) -> Self {
        let mut cursor = Self {
            pending: [(0, 0); usize::BITS as usize],
            depth: 0,
            vid,
        };
        cursor.push(0, length);
        cursor
    }

    fn push(&mut self, first: usize, end: usize) {
        if first < end {
            self.pending[self.depth] = (first, end);
            self.depth += 1;
        }
    }

    // No pending subtree means traversal is complete without inspecting any
    // additional node or spending another control event. A nonempty stack
    // makes no claim about whether its remaining ranges contain the identity.
    pub(super) fn is_exhausted(&self) -> bool {
        self.depth == 0
    }

    fn next_disjoint<E>(
        &mut self,
        patches: &[PatchDescriptor],
        control: &mut impl FnMut() -> Result<(), E>,
    ) -> Result<Option<usize>, E> {
        // There can be at most one match. Preserve the uninspected interval
        // in the cursor if the caller stops us before its next comparison.
        while self.depth != 0 {
            control()?;
            let (first, end) = self.pending[0];
            self.depth = 0;
            let middle = first + (end - first) / 2;
            let patch = &patches[middle];
            let ((lower, _), upper) = patch.first.zip(patch.last).expect("ordered nonempty patch");
            if self.vid < lower {
                self.push(first, middle);
            } else if self.vid > upper {
                self.push(middle + 1, end);
            } else {
                return Ok(Some(middle));
            }
        }
        Ok(None)
    }

    fn next<E>(
        &mut self,
        ranges: &[Range],
        control: &mut impl FnMut() -> Result<(), E>,
    ) -> Result<Option<usize>, E> {
        while self.depth != 0 {
            // One fixed-width node inspection, including pruning comparisons,
            // spends one work unit before inspecting its admitted metadata.
            control()?;
            self.depth -= 1;
            let (first, end) = self.pending[self.depth];
            let middle = first + (end - first) / 2;
            let node = ranges[middle];
            if ranges[first].first > self.vid || node.maximum < self.vid {
                continue;
            }
            if node.first <= self.vid {
                self.push(middle + 1, end);
            }
            self.push(first, middle);
            if node.first <= self.vid && self.vid <= node.last {
                return Ok(Some(node.patch));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests;
