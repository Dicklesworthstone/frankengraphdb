//! Borrowed scans of an already admitted immutable Snapshot generation.
//! These helpers do not validate raw blocks or bypass snapshot admission.

mod aggregation;
pub use aggregation::{SnapshotEdgeSource, SnapshotVertexSource};
pub(crate) mod exact_counts;
mod numeric;
mod vertex_scan;
use vertex_scan::{VertexHistoryScanCursor, VertexPatchScanCursor, VertexPostingScanCursor};

use crate::Snapshot;
use fgdb_delta_types::{PropertyKeyId, RelationId};
use fgdb_strata::AdjacencyEntry;
use fgdb_strata::vertex::{VertexPatchRows, VertexRow};
use fgdb_types::{CanonicalPropertyValue, CanonicalScalar, CommitSeq, EId, VId};
use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SourceEvent {
    Work,
    ScratchEntry,
    SnapshotRecord,
}

/// Bounded scalar roots copied from a completed external relation. Values
/// and their capacity drop before the byte reservations are released. The
/// original relation remains in its spool; these values only select candidate
/// postings and never replace the join's original equality predicate.
pub(crate) struct PropertySeedValues {
    pub(crate) values: Vec<CanonicalScalar>,
    pub(crate) _charge: fgdb_strata::tiered::memory::MemoryCharge,
    pub(crate) _extra: Option<fgdb_strata::tiered::memory::MemoryCharge>,
}
/// Admitted topology keeps edge identity so captured paths name real edges.
type IdentifiedEdge = (EId, VId, RelationId, VId);
type VertexCursor = Reverse<(VId, CommitSeq, usize, usize)>;
/// (property key, canonical scalar transcript) -> candidate vertex set.
type EqualityCandidates = IndexMap<(PropertyKeyId, std::sync::Arc<[u8]>), IndexMap<VId, ()>>;

/// Immutable AVL nodes: updating a generation copies only the search path.
/// Values stored here must themselves have cheap clones (coordinates or roots).
#[derive(Clone, Debug)]
pub(crate) struct IndexMap<K, V>(Option<std::sync::Arc<IndexNode<K, V>>>);

/// `height` and `len` are narrow so that a node keyed by a 16-byte identity
/// with a root-sized value, or by a statement coordinate, fits the 64-byte
/// allocation with its Arc counts rather than 80: four such nodes per edge
/// are most of what an adjacency index costs.
#[derive(Clone, Debug)]
struct IndexNode<K, V> {
    key: K,
    value: V,
    left: IndexMap<K, V>,
    right: IndexMap<K, V>,
    height: u8,
    len: u32,
}

impl<K: Ord + Clone, V: Clone> IndexMap<K, V> {
    fn new() -> Self {
        Self(None)
    }
    fn height(&self) -> u16 {
        self.0.as_ref().map_or(0, |n| u16::from(n.height))
    }
    pub(crate) fn len(&self) -> usize {
        self.0.as_ref().map_or(0, |n| n.len as usize)
    }
    fn node(key: K, value: V, left: Self, right: Self, work: &mut u64) -> Self {
        *work += 1;
        // An AVL tree of fewer than 2^32 nodes is under 47 levels high.
        let height = u8::try_from(1 + left.height().max(right.height())).expect("AVL height");
        let len = u32::try_from(1 + left.len() + right.len())
            .expect("an index tree holds fewer than 2^32 entries");
        Self(Some(std::sync::Arc::new(IndexNode {
            key,
            value,
            left,
            right,
            height,
            len,
        })))
    }
    fn balanced(key: K, value: V, mut left: Self, mut right: Self, work: &mut u64) -> Self {
        if left.height() > right.height() + 1 {
            let child = left.0.as_ref().expect("left-heavy tree");
            if child.right.height() > child.left.height() {
                let pivot = child.right.0.as_ref().expect("inner-heavy child");
                let lower = Self::node(
                    child.key.clone(),
                    child.value.clone(),
                    child.left.clone(),
                    pivot.left.clone(),
                    work,
                );
                left = Self::node(
                    pivot.key.clone(),
                    pivot.value.clone(),
                    lower,
                    pivot.right.clone(),
                    work,
                );
            }
            let pivot = left.0.as_ref().expect("left rotation pivot");
            let lower = Self::node(key, value, pivot.right.clone(), right, work);
            return Self::node(
                pivot.key.clone(),
                pivot.value.clone(),
                pivot.left.clone(),
                lower,
                work,
            );
        }
        if right.height() > left.height() + 1 {
            let child = right.0.as_ref().expect("right-heavy tree");
            if child.left.height() > child.right.height() {
                let pivot = child.left.0.as_ref().expect("inner-heavy child");
                let lower = Self::node(
                    child.key.clone(),
                    child.value.clone(),
                    pivot.right.clone(),
                    child.right.clone(),
                    work,
                );
                right = Self::node(
                    pivot.key.clone(),
                    pivot.value.clone(),
                    pivot.left.clone(),
                    lower,
                    work,
                );
            }
            let pivot = right.0.as_ref().expect("right rotation pivot");
            let lower = Self::node(key, value, left, pivot.left.clone(), work);
            return Self::node(
                pivot.key.clone(),
                pivot.value.clone(),
                lower,
                pivot.right.clone(),
                work,
            );
        }
        Self::node(key, value, left, right, work)
    }
    /// A height-balanced tree over `items`, which are sorted by key with no
    /// duplicates: one node per item, built bottom-up, no rebalancing. Sibling
    /// heights differ by at most one, so later path-copying inserts see the
    /// same AVL invariant they maintain.
    pub(crate) fn from_sorted(items: Vec<(K, V)>, work: &mut u64) -> Self {
        fn subtree<K: Ord + Clone, V: Clone>(
            items: &mut std::vec::IntoIter<(K, V)>,
            count: usize,
            work: &mut u64,
        ) -> IndexMap<K, V> {
            if count == 0 {
                return IndexMap::new();
            }
            let left = subtree(items, count / 2, work);
            let (key, value) = items.next().expect("count items remain");
            let right = subtree(items, count - count / 2 - 1, work);
            IndexMap::node(key, value, left, right, work)
        }
        debug_assert!(items.windows(2).all(|pair| pair[0].0 < pair[1].0));
        let count = items.len();
        subtree(&mut items.into_iter(), count, work)
    }

    pub(crate) fn get(&self, key: &K) -> Option<&V> {
        let mut cursor = self.0.as_deref();
        while let Some(node) = cursor {
            match key.cmp(&node.key) {
                std::cmp::Ordering::Less => cursor = node.left.0.as_deref(),
                std::cmp::Ordering::Greater => cursor = node.right.0.as_deref(),
                std::cmp::Ordering::Equal => return Some(&node.value),
            }
        }
        None
    }
    pub(crate) fn insert(&self, key: K, value: V, work: &mut u64) -> Self {
        *work += 1;
        let Some(node) = self.0.as_ref() else {
            return Self::node(key, value, Self::new(), Self::new(), work);
        };
        match key.cmp(&node.key) {
            std::cmp::Ordering::Less => Self::balanced(
                node.key.clone(),
                node.value.clone(),
                node.left.insert(key, value, work),
                node.right.clone(),
                work,
            ),
            std::cmp::Ordering::Greater => Self::balanced(
                node.key.clone(),
                node.value.clone(),
                node.left.clone(),
                node.right.insert(key, value, work),
                work,
            ),
            std::cmp::Ordering::Equal => {
                Self::node(key, value, node.left.clone(), node.right.clone(), work)
            }
        }
    }
    fn remove(&self, key: &K, work: &mut u64) -> Self {
        *work += 1;
        let Some(node) = self.0.as_ref() else {
            return self.clone();
        };
        match key.cmp(&node.key) {
            std::cmp::Ordering::Less => Self::balanced(
                node.key.clone(),
                node.value.clone(),
                node.left.remove(key, work),
                node.right.clone(),
                work,
            ),
            std::cmp::Ordering::Greater => Self::balanced(
                node.key.clone(),
                node.value.clone(),
                node.left.clone(),
                node.right.remove(key, work),
                work,
            ),
            std::cmp::Ordering::Equal => {
                if node.left.0.is_none() {
                    return node.right.clone();
                }
                if node.right.0.is_none() {
                    return node.left.clone();
                }
                let mut successor = node.right.0.as_deref().expect("nonempty right subtree");
                while let Some(next) = successor.left.0.as_deref() {
                    *work += 1;
                    successor = next;
                }
                Self::balanced(
                    successor.key.clone(),
                    successor.value.clone(),
                    node.left.clone(),
                    node.right.remove(&successor.key, work),
                    work,
                )
            }
        }
    }
    pub(crate) fn iter(&self) -> IndexIter<'_, K, V> {
        let mut iter = IndexIter { stack: Vec::new() };
        iter.descend(self.0.as_deref());
        iter
    }
    /// Seek once, then traverse only the requested ordered suffix.
    fn iter_from(&self, lower: &K, inclusive: bool) -> IndexIter<'_, K, V> {
        let mut iter = IndexIter { stack: Vec::new() };
        let mut cursor = self.0.as_deref();
        while let Some(node) = cursor {
            if node.key > *lower || (inclusive && node.key == *lower) {
                iter.stack.push(node);
                cursor = node.left.0.as_deref();
            } else {
                cursor = node.right.0.as_deref();
            }
        }
        iter
    }
}

#[derive(Clone)]
pub(crate) struct IndexIter<'a, K, V> {
    stack: Vec<&'a IndexNode<K, V>>,
}
impl<'a, K, V> IndexIter<'a, K, V> {
    fn descend(&mut self, mut node: Option<&'a IndexNode<K, V>>) {
        while let Some(next) = node {
            self.stack.push(next);
            node = next.left.0.as_deref();
        }
    }
}
impl<'a, K, V> Iterator for IndexIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        let node = self.stack.pop()?;
        self.descend(node.right.0.as_deref());
        Some((&node.key, &node.value))
    }
}

/// The set of `keys` as a unit-valued tree (sorted and deduplicated here).
fn unit_set<K: Ord + Clone>(mut keys: Vec<K>, work: &mut u64) -> IndexMap<K, ()> {
    keys.sort_unstable();
    keys.dedup();
    IndexMap::from_sorted(keys.into_iter().map(|key| (key, ())).collect(), work)
}

#[cfg(test)]
mod persistent_index_tests {
    use super::IndexMap;
    #[test]
    fn updates_preserve_pinned_predecessor_and_order() {
        let mut map = IndexMap::new();
        let mut work = 0;
        for key in 0..400 {
            map = map.insert(key, key * 2, &mut work);
        }
        let pinned = map.clone();
        work = 0;
        map = map.insert(401, 802, &mut work);
        map = map.remove(&199, &mut work);
        assert!(work < 100, "path copying charged {work} nodes");
        assert_eq!(pinned.get(&199), Some(&398));
        assert_eq!(pinned.get(&401), None);
        assert_eq!(map.get(&199), None);
        assert_eq!(map.get(&401), Some(&802));
        assert_eq!(
            map.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
            (0..400)
                .filter(|k| *k != 199)
                .chain([401])
                .collect::<Vec<_>>()
        );
        for key in (0..400).rev() {
            map = map.remove(&key, &mut work);
        }
        assert_eq!(map.iter().next(), Some((&401, &802)));
        assert_eq!(map.len(), 1);
        assert_eq!(pinned.len(), 400);
    }

    #[test]
    fn ordered_seek_respects_present_absent_and_exclusive_bounds() {
        let mut map = IndexMap::new();
        let mut work = 0;
        for key in [8, 2, 14, 0, 6, 10, 18, 4, 12, 16] {
            map = map.insert(key, (), &mut work);
        }
        for lower in -1..=20 {
            for inclusive in [false, true] {
                let expected: Vec<_> = (0..=18)
                    .step_by(2)
                    .filter(|key| *key > lower || (inclusive && *key == lower))
                    .collect();
                assert_eq!(
                    map.iter_from(&lower, inclusive)
                        .map(|(key, ())| *key)
                        .collect::<Vec<_>>(),
                    expected
                );
            }
        }
    }
}

/// Rebuildable, structurally shared coordinates into an admitted generation.
/// Publishing a suffix copies search paths, never a pinned predecessor's tree.
type History = IndexMap<(CommitSeq, usize, usize), ()>;
/// Each incident identity with its statement history: the same root
/// `histories` holds, so a visit reads it without a second tree descent per
/// incident edge (fgdb-61p1n follow-up; that descent was most of a bound
/// traversal). Every statement of an identity names the same endpoints, so
/// both faces are rewritten whenever its history grows.
type Incidence = IndexMap<EId, History>;

/// Only the ordered statement coordinates of an admitted generation. A writer
/// resolving a version chain needs neither endpoint incidence nor property
/// candidates. Cloning this root never clones the statements it names.
#[derive(Clone, Debug)]
pub(crate) struct StatementHistoryIndex<I>(IndexMap<I, History>);

impl<I: Ord + Clone> StatementHistoryIndex<I> {
    pub(crate) fn coordinates(
        &self,
        identity: I,
    ) -> impl Iterator<Item = (CommitSeq, usize, usize)> + '_ {
        self.0
            .get(&identity)
            .into_iter()
            .flat_map(|history| history.iter().map(|(coordinate, ())| *coordinate))
    }
}

impl StatementHistoryIndex<VId> {
    /// The vertex statement histories [`PropertyEqualityIndex::build`] gives
    /// `statement_histories`, without indexing any property value: a writer
    /// resolving a vertex's version chain needs only these coordinates.
    pub(crate) fn vertices(patches: &[VertexPatchRows]) -> Self {
        let mut statements = Vec::with_capacity(patches.iter().map(|rows| rows.len()).sum());
        for (patch, rows) in patches.iter().enumerate() {
            for (row_at, row) in rows.iter().enumerate() {
                statements.push((row.vid, row.created_at, patch, row_at));
            }
        }
        sort_by_leading_identity(&mut statements, |&(vid, ..)| vid.0);
        let mut work = 0;
        let histories = statements
            .chunk_by(|a, b| a.0 == b.0)
            .map(|group| {
                let versions = group.iter().map(|&(_, at, patch, row)| (at, patch, row));
                (group[0].0, unit_set(versions.collect(), &mut work))
            })
            .collect();
        Self(IndexMap::from_sorted(histories, &mut work))
    }
}

impl StatementHistoryIndex<EId> {
    pub(crate) fn edges(blocks: &[impl AsRef<[AdjacencyEntry]>]) -> Self {
        let statements = edge_statements(blocks);
        let mut work = 0;
        let histories = statements
            .chunk_by(|a, b| a.0 == b.0)
            .map(|group| (group[0].0, statement_history(group, &mut work)))
            .collect();
        Self(IndexMap::from_sorted(histories, &mut work))
    }
}

/// Every edge statement's `(identity, created_at, block, row)`, sorted, so
/// each identity's statements are one run in history order. One sort of one
/// vector replaces an ordered-map insert per statement, in the random key
/// order a keyed EId permutation gives: on a packed web-google (5.1M edges)
/// those inserts were about 40% of building the adjacency index.
fn edge_statements(blocks: &[impl AsRef<[AdjacencyEntry]>]) -> Vec<(EId, CommitSeq, usize, usize)> {
    let mut statements =
        Vec::with_capacity(blocks.iter().map(|entries| entries.as_ref().len()).sum());
    for (block, entries) in blocks.iter().enumerate() {
        for (row, entry) in entries.as_ref().iter().enumerate() {
            statements.push((entry.eid, entry.created_at, block, row));
        }
    }
    sort_by_leading_identity(&mut statements, |&(eid, ..)| eid.0);
    statements
}

/// [`edge_statements`] with each statement's endpoint that `end` picks, read
/// while its block is scanned in order: `(identity, created_at, block, row,
/// endpoint)`, 48 bytes like an unannotated statement. A generation's faces
/// once read every statement's entry back in identity order, a random read
/// per statement per face: about 1.8 s of a pokec server's first bound
/// query. The statements order as [`edge_statements`] does, whichever
/// endpoint they carry, since `(identity, created_at, block, row)` already
/// names one statement.
fn edge_statements_with_endpoint(
    blocks: &[impl AsRef<[AdjacencyEntry]>],
    end: fn(&AdjacencyEntry) -> VId,
) -> Vec<(EId, CommitSeq, u32, u32, VId)> {
    let mut statements =
        Vec::with_capacity(blocks.iter().map(|entries| entries.as_ref().len()).sum());
    for (block, entries) in blocks.iter().enumerate() {
        let block = u32::try_from(block).expect("a generation holds fewer than u32::MAX blocks");
        for (row, entry) in entries.as_ref().iter().enumerate() {
            let row = u32::try_from(row).expect("a block holds fewer than u32::MAX rows");
            statements.push((entry.eid, entry.created_at, block, row, end(entry)));
        }
    }
    sort_by_leading_identity(&mut statements, |&(eid, ..)| eid.0);
    statements
}

/// Sorts `items`, whose order starts with an identity, exactly as
/// `sort_unstable` does, by one bucket pass on the identity bits that vary
/// (fgdb_gql::id_sort). A generation's lazy adjacency build sorts every
/// statement and both faces' incidences this way: comparison-sorting them
/// was about 3.2 s of a pokec server's 8.4 s first bound query.
fn sort_by_leading_identity<T: Copy + Ord>(items: &mut Vec<T>, identity: impl Fn(&T) -> u128) {
    fgdb_gql::id_sort::sort_by_leading_identity(items, identity, <[T]>::sort_unstable);
}

/// The history of one identity's run from [`edge_statements`].
fn statement_history(group: &[(EId, CommitSeq, usize, usize)], work: &mut u64) -> History {
    unit_set(
        group
            .iter()
            .map(|&(_, created_at, block, row)| (created_at, block, row))
            .collect(),
        work,
    )
}

/// Contiguous runs of a relation in the admitted blocks of one generation.
/// The end row is exclusive. A relation lookup seeks directly to its first
/// run, including on a freshly reopened generation with no adjacency cache.
#[derive(Clone, Debug)]
pub(crate) struct RelationEdgeIndex {
    spans: IndexMap<(RelationId, usize, usize), usize>,
}

impl RelationEdgeIndex {
    fn added_spans(
        blocks: &[impl AsRef<[AdjacencyEntry]>],
        from: usize,
        mut visit: impl FnMut((RelationId, usize, usize), usize),
    ) {
        for (block, rows) in blocks.iter().enumerate().skip(from) {
            let mut start = 0;
            for run in rows.as_ref().chunk_by(|a, b| a.relation == b.relation) {
                let end = start + run.len();
                visit((run[0].relation, block, start), end);
                start = end;
            }
        }
    }

    pub(crate) fn build(blocks: &[impl AsRef<[AdjacencyEntry]>]) -> Self {
        let mut spans = Vec::new();
        Self::added_spans(blocks, 0, |key, end| spans.push((key, end)));
        spans.sort_unstable_by_key(|(key, _)| *key);
        let mut work = 0;
        Self {
            spans: IndexMap::from_sorted(spans, &mut work),
        }
    }

    pub(crate) fn extend(&self, blocks: &[impl AsRef<[AdjacencyEntry]>], from: usize) -> Self {
        let mut spans = self.spans.clone();
        let mut work = 0;
        Self::added_spans(blocks, from, |key, end| {
            spans = spans.insert(key, end, &mut work);
        });
        Self { spans }
    }

    pub(crate) fn read(
        &self,
        snapshot: &Snapshot,
        relation: RelationId,
        as_of: CommitSeq,
    ) -> crate::RelationEdgeRead {
        let mut winners = BTreeMap::new();
        let mut candidate_edges = 0;
        for (&(kind, block, start), &end) in self.spans.iter_from(&(relation, 0, 0), true) {
            if kind != relation {
                break;
            }
            let rows = &snapshot.blocks[block][start..end];
            candidate_edges += rows.len();
            for (offset, entry) in rows.iter().enumerate() {
                if entry.created_at <= as_of {
                    // A validated EId cannot change relation. Among its
                    // admitted versions the latest birth wins; a later block
                    // may restate that birth to retire it or bind its sidecar.
                    let position = (entry.created_at, block, start + offset);
                    let winner = winners.entry(entry.eid).or_insert(position);
                    *winner = (*winner).max(position);
                }
            }
        }
        let edges = winners
            .into_values()
            .filter(|&(_, block, row)| snapshot.blocks[block][row].visible_at(as_of))
            .map(|(_, block, row)| snapshot.edge_record_at_position(block, row))
            .collect();
        crate::RelationEdgeRead {
            edges,
            candidate_edges,
        }
    }
}

/// One base statement: `(created_at, block, row)`. A generation's blocks and
/// a block's rows both stay far below `u32::MAX` (root and block ceilings).
type FlatStatement = (CommitSeq, u32, u32);

/// The number of levels of the balanced tree [`IndexMap::from_sorted`] builds
/// over `len` items; a flat search descends the same nodes.
fn balanced_height(len: usize) -> usize {
    (usize::BITS - len.leading_zeros()) as usize
}

/// The midpoint [`IndexMap::from_sorted`] roots `low..high` at, so a search
/// over a sorted slice visits exactly the nodes a descent of that tree does.
fn balanced_middle(low: usize, high: usize) -> usize {
    low + (high - low) / 2
}

/// An identity's statements as a range of [`FlatIndex::statements`].
type StatementRange = (u32, u32);

/// One face of the flat base: each endpoint with the base identities incident
/// to it there, ascending, each beside its statement range. A visit reads an
/// endpoint's entries in sequence and each history with one access, as the
/// trees' incidence nodes carried their history (fgdb-61p1n).
#[derive(Debug, Default)]
struct FlatFace {
    vertices: Vec<VId>,
    starts: Vec<usize>,
    ids: Vec<EId>,
    ranges: Vec<StatementRange>,
}

impl FlatFace {
    fn build(mut incidences: Vec<(VId, EId, StatementRange)>) -> Self {
        // Every statement of an identity adds its endpoint: dedup them. An
        // identity has one range, so this dedups (endpoint, identity).
        sort_by_leading_identity(&mut incidences, |&(vid, ..)| vid.0);
        incidences.dedup();
        let mut face = Self::default();
        face.ids.reserve_exact(incidences.len());
        face.ranges.reserve_exact(incidences.len());
        for group in incidences.chunk_by(|a, b| a.0 == b.0) {
            face.vertices.push(group[0].0);
            face.starts.push(face.ids.len());
            for &(_, eid, range) in group {
                face.ids.push(eid);
                face.ranges.push(range);
            }
        }
        face.starts.push(face.ids.len());
        face
    }

    fn members_at(&self, at: usize) -> (&[EId], &[StatementRange]) {
        let (start, end) = (self.starts[at], self.starts[at + 1]);
        (&self.ids[start..end], &self.ranges[start..end])
    }

    fn members(&self, endpoint: VId) -> (&[EId], &[StatementRange]) {
        self.vertices
            .binary_search(&endpoint)
            .map_or((&[], &[]), |at| self.members_at(at))
    }
}

/// A built generation's adjacency as sorted arrays: every identity, its
/// statements in history order, and each endpoint's incident identities.
/// About 90 bytes per singly-stated edge (40 for its identity and statement,
/// 24 in each face), where the persistent trees took four 64-80 byte nodes
/// (fgdb-61p1n), and built without an allocation per node.
#[derive(Debug, Default)]
struct FlatIndex {
    ids: Vec<EId>,
    starts: Vec<usize>,
    statements: Vec<FlatStatement>,
    outgoing: FlatFace,
    incoming: FlatFace,
}

impl FlatIndex {
    fn history(&self, at: usize) -> &[FlatStatement] {
        &self.statements[self.starts[at]..self.starts[at + 1]]
    }

    fn statements_in(&self, (start, end): StatementRange) -> &[FlatStatement] {
        &self.statements[start as usize..end as usize]
    }

    fn position(&self, eid: EId) -> Option<usize> {
        self.ids.binary_search(&eid).ok()
    }
}

/// One identity's statements in history order, from the flat base or the
/// overlay; each resolves a cut by the same rule.
#[derive(Clone, Copy, Debug)]
enum HistoryRef<'a> {
    Flat(&'a [FlatStatement]),
    Tree(&'a History),
}

/// The root-edge stream's position in one immutable adjacency generation.
/// Flat identities advance by ordinal; the overlay keeps only an owned AVL
/// spine, so a source that owns its snapshot needs no self-borrow or ID bag.
/// Opening leaves the spine unallocated and visits no index node.
#[derive(Default)]
pub(crate) struct IdentityScanCursor {
    base_at: usize,
    overlay: Vec<Arc<IndexNode<EId, History>>>,
    pending: Option<Arc<IndexNode<EId, History>>>,
    initialized: bool,
    current: Option<(EId, ScannedHistory)>,
}

enum ScannedHistory {
    Flat(usize),
    Tree(History),
}

impl IdentityScanCursor {
    /// Advance the two already ordered sources, with the overlay winning an
    /// equal identity. A rejected control leaves the previous position and
    /// history hint intact: only the successfully prepared spine is committed.
    pub(crate) fn next<E>(
        &mut self,
        index: &AdjacencyIndex,
        control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
    ) -> Result<Option<EId>, E> {
        if !self.initialized {
            // Reserve once, lazily. All future spines fit the same immutable
            // tree's height; flat-only scans allocate nothing.
            let height = usize::from(index.histories.height());
            for _ in 0..height {
                control(SourceEvent::ScratchEntry)?;
            }
            let mut overlay = Vec::with_capacity(height);
            Self::descend(&mut overlay, index.histories.0.as_ref(), control)?;
            control(SourceEvent::Work)?;
            self.overlay = overlay;
            self.initialized = true;
        } else {
            let retained = self.overlay.len();
            let prepared = Self::descend(&mut self.overlay, self.pending.as_ref(), control)
                .and_then(|()| control(SourceEvent::Work));
            if let Err(error) = prepared {
                self.overlay.truncate(retained);
                return Err(error);
            }
            self.pending = None;
        }

        let base = index.base.ids.get(self.base_at).copied();
        if let Some(node) = self
            .overlay
            .pop_if(|overlay| base.is_none_or(|eid| overlay.key <= eid))
        {
            if base == Some(node.key) {
                self.base_at += 1;
            }
            self.pending = node.right.0.clone();
            self.current = Some((node.key, ScannedHistory::Tree(node.value.clone())));
            return Ok(Some(node.key));
        }
        if let Some(eid) = base {
            self.current = Some((eid, ScannedHistory::Flat(self.base_at)));
            self.base_at += 1;
        }
        Ok(base)
    }

    fn descend<E>(
        stack: &mut Vec<Arc<IndexNode<EId, History>>>,
        mut node: Option<&Arc<IndexNode<EId, History>>>,
        control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
    ) -> Result<(), E> {
        while let Some(current) = node {
            control(SourceEvent::Work)?;
            stack.push(Arc::clone(current));
            node = current.left.0.as_ref();
        }
        Ok(())
    }

    /// Reuse the identity lookup just performed by `next`; history visibility
    /// still resolves at the caller's cut. Arbitrary EIds use the ordinary
    /// lookup instead. The hint cannot outlive either its source or generation.
    fn history<'a>(&'a self, index: &'a AdjacencyIndex, eid: EId) -> Option<HistoryRef<'a>> {
        let (current, history) = self.current.as_ref()?;
        if *current != eid {
            return None;
        }
        Some(match history {
            ScannedHistory::Flat(at) => HistoryRef::Flat(index.base.history(*at)),
            ScannedHistory::Tree(history) => HistoryRef::Tree(history),
        })
    }
}

impl<'a> HistoryRef<'a> {
    fn len(self) -> usize {
        match self {
            Self::Flat(statements) => statements.len(),
            Self::Tree(history) => history.len(),
        }
    }

    /// Any statement can identify lifetime-constant fields in an admitted
    /// history, such as its relation. This is not a visibility decision.
    fn representative(self) -> Option<(usize, usize)> {
        match self {
            Self::Flat(statements) => statements
                .first()
                .map(|&(_, block, row)| (block as usize, row as usize)),
            Self::Tree(history) => history.0.as_ref().map(|node| (node.key.1, node.key.2)),
        }
    }

    /// The levels a charged resolution of this history may descend.
    #[cfg(test)]
    fn height(self) -> usize {
        match self {
            Self::Flat(statements) => balanced_height(statements.len()),
            Self::Tree(history) => usize::from(history.height()),
        }
    }

    /// The `(block, row)` of the latest statement created at or before
    /// `as_of`: among one cut's restatements the later block wins.
    fn latest(self, as_of: CommitSeq) -> Option<(usize, usize)> {
        match self {
            Self::Flat(statements) => statements
                .partition_point(|statement| statement.0 <= as_of)
                .checked_sub(1)
                .map(|at| (statements[at].1 as usize, statements[at].2 as usize)),
            Self::Tree(_) => {
                let Ok(winner) =
                    self.latest_charged(as_of, &mut || Ok::<(), core::convert::Infallible>(()));
                winner
            }
        }
    }

    /// [`Self::latest`], calling `charge` once per node a descent of this
    /// history's tree visits (a flat history descends its balanced tree's).
    fn latest_charged<E>(
        self,
        as_of: CommitSeq,
        charge: &mut impl FnMut() -> Result<(), E>,
    ) -> Result<Option<(usize, usize)>, E> {
        match self {
            Self::Flat(statements) => {
                let (mut low, mut high) = (0, statements.len());
                let mut winner = None;
                while low < high {
                    charge()?;
                    let middle = balanced_middle(low, high);
                    if statements[middle].0 <= as_of {
                        winner = Some(middle);
                        low = middle + 1;
                    } else {
                        high = middle;
                    }
                }
                Ok(winner.map(|at| (statements[at].1 as usize, statements[at].2 as usize)))
            }
            Self::Tree(history) => {
                let mut node = history.0.as_deref();
                let mut winner = None;
                while let Some(current) = node {
                    charge()?;
                    if current.key.0 <= as_of {
                        winner = Some((current.key.1, current.key.2));
                        node = current.right.0.as_deref();
                    } else {
                        node = current.left.0.as_deref();
                    }
                }
                Ok(winner)
            }
        }
    }

    fn coordinates(self) -> Vec<(CommitSeq, usize, usize)> {
        match self {
            Self::Flat(statements) => statements
                .iter()
                .map(|&(created_at, block, row)| (created_at, block as usize, row as usize))
                .collect(),
            Self::Tree(history) => history.iter().map(|(coordinate, ())| *coordinate).collect(),
        }
    }
}

/// The incident identities of one endpoint in one face, merged from the flat
/// base and the overlay in EId order. The overlay carries the complete
/// current history of every identity it holds, so it wins a tie.
struct FaceEntries<'a> {
    base: &'a FlatIndex,
    members: std::iter::Zip<std::slice::Iter<'a, EId>, std::slice::Iter<'a, StatementRange>>,
    /// The overlay holds nothing at this endpoint.
    base_only: bool,
    pending: Option<(EId, HistoryRef<'a>)>,
    overlay: std::iter::Peekable<IndexIter<'a, EId, History>>,
}

impl<'a> Iterator for FaceEntries<'a> {
    type Item = (EId, HistoryRef<'a>);
    fn next(&mut self) -> Option<Self::Item> {
        // An endpoint the overlay never touched, every endpoint of a
        // generation no commit extended: the base entries as they are.
        if self.base_only {
            return self
                .members
                .next()
                .map(|(&eid, &range)| (eid, HistoryRef::Flat(self.base.statements_in(range))));
        }
        if self.pending.is_none() {
            self.pending = self
                .members
                .next()
                .map(|(&eid, &range)| (eid, HistoryRef::Flat(self.base.statements_in(range))));
        }
        match (self.pending, self.overlay.peek()) {
            (Some((eid, history)), Some(&(&overlay, tree))) => {
                if overlay < eid {
                    self.overlay.next();
                    Some((overlay, HistoryRef::Tree(tree)))
                } else if overlay == eid {
                    self.overlay.next();
                    self.pending = None;
                    Some((overlay, HistoryRef::Tree(tree)))
                } else {
                    self.pending = None;
                    Some((eid, history))
                }
            }
            (Some(entry), None) => {
                self.pending = None;
                Some(entry)
            }
            (None, Some(_)) => self
                .overlay
                .next()
                .map(|(&eid, tree)| (eid, HistoryRef::Tree(tree))),
            (None, None) => None,
        }
    }
}

/// Which face of an endpoint: identities leaving it, or arriving at it.
#[derive(Clone, Copy)]
enum Face {
    Outgoing,
    Incoming,
}

/// Rebuildable coordinates into an admitted generation. [`Self::build`] lays
/// the whole generation out as a shared flat base. Statements published after
/// that go to a persistent overlay that copies search paths, never a pinned
/// predecessor's tree, and that holds the complete current history of each
/// identity it names, at every endpoint any of its statements named.
#[derive(Clone, Debug)]
pub(crate) struct AdjacencyIndex {
    base: std::sync::Arc<FlatIndex>,
    histories: IndexMap<EId, History>,
    outgoing: IndexMap<VId, Incidence>,
    incoming: IndexMap<VId, Incidence>,
    // Per endpoint, the number of identities present in both the base and
    // this generation's overlay. Only endpoints with actual overlap have an
    // entry. Pinned predecessors keep their original counts.
    shared_outgoing: IndexMap<VId, usize>,
    shared_incoming: IndexMap<VId, usize>,
    /// Every statement of each EId seen so far names one endpoint pair.
    /// Authenticated snapshots satisfy this. Raw index comparisons may
    /// exercise changed endpoints and must then refresh every affected face.
    fixed_endpoints: bool,
    /// Overlay identities the base does not hold.
    added: usize,
    work: u64,
}

impl AdjacencyIndex {
    /// Edge identities this generation has ever indexed, live or retired.
    pub(crate) fn edge_count(&self) -> usize {
        self.base.ids.len() + self.added
    }

    /// The incident identities of `endpoint` in `face`, base and overlay.
    fn face_entries(&self, face: Face, endpoint: VId) -> FaceEntries<'_> {
        let (base, overlay) = match face {
            Face::Outgoing => (&self.base.outgoing, &self.outgoing),
            Face::Incoming => (&self.base.incoming, &self.incoming),
        };
        let (ids, ranges) = base.members(endpoint);
        let overlay = overlay.get(&endpoint);
        FaceEntries {
            base: &self.base,
            members: ids.iter().zip(ranges),
            base_only: overlay.is_none(),
            pending: None,
            overlay: overlay
                .map_or(IndexIter { stack: Vec::new() }, IndexMap::iter)
                .peekable(),
        }
    }

    /// `endpoint`'s statement ranges in `face`'s base, in identity order,
    /// when the overlay holds nothing there: then they are the whole face.
    fn base_face(&self, face: Face, endpoint: VId) -> Option<&[StatementRange]> {
        let (base, overlay) = match face {
            Face::Outgoing => (&self.base.outgoing, &self.outgoing),
            Face::Incoming => (&self.base.incoming, &self.incoming),
        };
        overlay
            .get(&endpoint)
            .is_none()
            .then(|| base.members(endpoint).1)
    }

    /// How many identities `face` holds at `endpoint`.
    fn face_len(&self, face: Face, endpoint: VId) -> usize {
        let (base, overlay, shared) = match face {
            Face::Outgoing => (&self.base.outgoing, &self.outgoing, &self.shared_outgoing),
            Face::Incoming => (&self.base.incoming, &self.incoming, &self.shared_incoming),
        };
        let base_len = base.members(endpoint).0.len();
        let overlay_len = overlay.get(&endpoint).map_or(0, IndexMap::len);
        if base_len == 0 || overlay_len == 0 {
            return base_len + overlay_len;
        }
        base_len - shared.get(&endpoint).copied().unwrap_or(0) + overlay_len
    }

    /// Incidences (live or retired) of `endpoint` along `direction`: an upper
    /// bound on what a visit yields.
    pub(crate) fn degree(
        &self,
        endpoint: VId,
        direction: fgdb_gql::algebra::GlaDirection,
    ) -> usize {
        use fgdb_gql::algebra::GlaDirection;
        match direction {
            GlaDirection::Forward => self.face_len(Face::Outgoing, endpoint),
            GlaDirection::Reverse => self.face_len(Face::Incoming, endpoint),
            GlaDirection::Undirected => {
                self.face_len(Face::Outgoing, endpoint) + self.face_len(Face::Incoming, endpoint)
            }
        }
    }

    /// Cheap historical incidence upper bound for choosing a traversal side.
    /// Read only endpoint-directory lengths: base/overlay overlap and a self
    /// loop's two faces may be counted twice. This skips the exact count's
    /// overlap-directory lookup and never inspects edge payloads.
    pub(crate) fn degree_upper_bound(
        &self,
        endpoint: VId,
        direction: fgdb_gql::algebra::GlaDirection,
    ) -> usize {
        use fgdb_gql::algebra::GlaDirection;
        let count = |base: &FlatFace, overlay: &IndexMap<VId, Incidence>| {
            base.members(endpoint)
                .0
                .len()
                .saturating_add(overlay.get(&endpoint).map_or(0, IndexMap::len))
        };
        match direction {
            GlaDirection::Forward => count(&self.base.outgoing, &self.outgoing),
            GlaDirection::Reverse => count(&self.base.incoming, &self.incoming),
            GlaDirection::Undirected => count(&self.base.outgoing, &self.outgoing)
                .saturating_add(count(&self.base.incoming, &self.incoming)),
        }
    }

    /// `eid`'s current history, if this generation indexed it.
    fn history(&self, eid: EId) -> Option<HistoryRef<'_>> {
        if let Some(history) = self.histories.get(&eid) {
            return Some(HistoryRef::Tree(history));
        }
        self.base
            .position(eid)
            .map(|at| HistoryRef::Flat(self.base.history(at)))
    }

    /// [`Self::history`], calling `charge` once per node a descent visits: the
    /// overlay's, then the base's balanced tree's.
    fn history_charged<E>(
        &self,
        eid: EId,
        charge: &mut impl FnMut() -> Result<(), E>,
    ) -> Result<Option<HistoryRef<'_>>, E> {
        let mut node = self.histories.0.as_deref();
        while let Some(current) = node {
            charge()?;
            match eid.cmp(&current.key) {
                core::cmp::Ordering::Less => node = current.left.0.as_deref(),
                core::cmp::Ordering::Greater => node = current.right.0.as_deref(),
                core::cmp::Ordering::Equal => return Ok(Some(HistoryRef::Tree(&current.value))),
            }
        }
        let (mut low, mut high) = (0, self.base.ids.len());
        while low < high {
            charge()?;
            let middle = balanced_middle(low, high);
            match eid.cmp(&self.base.ids[middle]) {
                core::cmp::Ordering::Less => high = middle,
                core::cmp::Ordering::Greater => low = middle + 1,
                core::cmp::Ordering::Equal => {
                    return Ok(Some(HistoryRef::Flat(self.base.history(middle))));
                }
            }
        }
        Ok(None)
    }

    /// The least indexed identity above `after` (or the least of all),
    /// calling `charge` once per node a descent visits, as
    /// [`Self::history_charged`] does. Zero and `u128::MAX` are ordinary ids.
    /// Retained as the paired benchmark's incumbent successor walk.
    #[cfg(test)]
    pub(crate) fn next_identity<E>(
        &self,
        after: Option<EId>,
        charge: &mut impl FnMut() -> Result<(), E>,
    ) -> Result<Option<EId>, E> {
        let mut next = None;
        let mut node = self.histories.0.as_deref();
        while let Some(current) = node {
            charge()?;
            if after.is_none_or(|after| current.key > after) {
                next = Some(current.key);
                node = current.left.0.as_deref();
            } else {
                node = current.right.0.as_deref();
            }
        }
        let (mut low, mut high) = (0, self.base.ids.len());
        while low < high {
            charge()?;
            let middle = balanced_middle(low, high);
            let eid = self.base.ids[middle];
            if after.is_none_or(|after| eid > after) {
                next = Some(next.map_or(eid, |next: EId| next.min(eid)));
                high = middle;
            } else {
                low = middle + 1;
            }
        }
        Ok(next)
    }

    /// The levels a charged identity lookup may descend: the overlay's tree
    /// and the base's balanced one.
    pub(crate) fn identity_height(&self) -> usize {
        usize::from(self.histories.height()) + balanced_height(self.base.ids.len())
    }

    /// The levels a charged resolution of `eid`'s history may descend.
    #[cfg(test)]
    pub(crate) fn history_height(&self, eid: EId) -> usize {
        self.history(eid).map_or(0, HistoryRef::height)
    }

    /// Build a generation from scratch: one sorted statement vector, grouped
    /// in place into the flat base. The contents equal folding every row
    /// through `apply_added`.
    pub(crate) fn build(blocks: &[impl AsRef<[AdjacencyEntry]>]) -> Self {
        // Each face's endpoints are read while their blocks are scanned in
        // order, once per face, so no face reads a block again and only one
        // face's statements and incidences are held at a time.
        let statements = edge_statements_with_endpoint(blocks, |entry| entry.src);
        let mut base = FlatIndex::default();
        base.statements.reserve_exact(statements.len());
        let position = |at: usize| {
            u32::try_from(at).expect("a generation holds fewer than u32::MAX edge statements")
        };
        let mut outgoing = Vec::with_capacity(statements.len());
        for group in statements.chunk_by(|a, b| a.0 == b.0) {
            let (eid, start) = (group[0].0, base.statements.len());
            base.ids.push(eid);
            base.starts.push(start);
            // The statements sort each run by (created_at, block, row), and
            // one block names a statement once.
            for &(_, created_at, block, row, _) in group {
                base.statements.push((created_at, block, row));
            }
            let range = (position(start), position(base.statements.len()));
            outgoing.extend(group.iter().map(|&(.., src)| (src, eid, range)));
        }
        base.starts.push(base.statements.len());
        let work = statements.len() as u64;
        drop(statements);
        base.ids.shrink_to_fit();
        base.starts.shrink_to_fit();
        base.outgoing = FlatFace::build(outgoing);
        // The same statements in the same order, now with their targets.
        let statements = edge_statements_with_endpoint(blocks, |entry| entry.dst);
        let mut incoming = Vec::with_capacity(statements.len());
        for (at, &eid) in base.ids.iter().enumerate() {
            let (start, end) = (base.starts[at], base.starts[at + 1]);
            let range = (position(start), position(end));
            incoming.extend(
                statements[start..end]
                    .iter()
                    .map(|&(.., dst)| (dst, eid, range)),
            );
        }
        drop(statements);
        base.incoming = FlatFace::build(incoming);
        // Each face deduplicates (endpoint, EId), and every EId occurs on
        // both faces. Equal cardinalities therefore prove one pair per EId.
        let fixed_endpoints =
            base.outgoing.ids.len() == base.ids.len() && base.incoming.ids.len() == base.ids.len();
        Self {
            fixed_endpoints,
            base: std::sync::Arc::new(base),
            histories: IndexMap::new(),
            outgoing: IndexMap::new(),
            incoming: IndexMap::new(),
            shared_outgoing: IndexMap::new(),
            shared_incoming: IndexMap::new(),
            added: 0,
            work,
        }
    }

    /// The retained writer appends sealed objects in publication order.
    /// Compaction/open replace the writer and use `build` on their replacement
    /// generation. No predecessor tree is mutated, even with a pinned reader.
    pub(crate) fn extend(&self, blocks: &[impl AsRef<[AdjacencyEntry]>], carried: usize) -> Self {
        let mut next = self.clone();
        next.apply_added(blocks, carried);
        next
    }

    pub(crate) fn maintenance_work(&self) -> u64 {
        self.work
    }

    /// Every identity with its current history, ascending, base and overlay.
    fn identities(&self) -> Vec<(EId, HistoryRef<'_>)> {
        let mut identities: Vec<(EId, HistoryRef<'_>)> = self
            .base
            .ids
            .iter()
            .enumerate()
            .filter(|(_, eid)| self.histories.get(eid).is_none())
            .map(|(at, &eid)| (eid, HistoryRef::Flat(self.base.history(at))))
            .collect();
        identities.extend(
            self.histories
                .iter()
                .map(|(&eid, history)| (eid, HistoryRef::Tree(history))),
        );
        identities.sort_unstable_by_key(|&(eid, _)| eid);
        identities
    }

    /// Every endpoint `face` holds an identity at, ascending.
    fn face_vertices(&self, face: Face) -> Vec<VId> {
        let (base, overlay) = match face {
            Face::Outgoing => (&self.base.outgoing, &self.outgoing),
            Face::Incoming => (&self.base.incoming, &self.incoming),
        };
        let mut vertices = base.vertices.clone();
        vertices.extend(overlay.iter().map(|(&vertex, _)| vertex));
        vertices.sort_unstable();
        vertices.dedup();
        vertices
    }

    /// Both faces, each endpoint with its incident identities in order.
    fn faces(&self) -> [Vec<(VId, Vec<EId>)>; 2] {
        [Face::Outgoing, Face::Incoming].map(|face| {
            self.face_vertices(face)
                .into_iter()
                .map(|vertex| {
                    let ids = self
                        .face_entries(face, vertex)
                        .map(|(eid, _)| eid)
                        .collect();
                    (vertex, ids)
                })
                .collect()
        })
    }

    pub(crate) fn equivalent(&self, other: &Self) -> bool {
        let histories = |index: &Self| {
            index
                .identities()
                .into_iter()
                .map(|(eid, history)| (eid, history.coordinates()))
                .collect::<Vec<_>>()
        };
        histories(self) == histories(other)
            && self.faces() == other.faces()
            && self.faces_carry_histories()
            && other.faces_carry_histories()
    }

    /// Every incidence entry carries exactly its identity's current history.
    fn faces_carry_histories(&self) -> bool {
        [Face::Outgoing, Face::Incoming].iter().all(|&face| {
            self.face_vertices(face).into_iter().all(|vertex| {
                self.face_entries(face, vertex).all(|(eid, carried)| {
                    self.history(eid).is_some_and(|history| {
                        history.len() == carried.len()
                            && history.coordinates() == carried.coordinates()
                    })
                })
            })
        })
    }

    pub(crate) fn apply_added(
        &mut self,
        blocks: &[impl AsRef<[AdjacencyEntry]>],
        added_from: usize,
    ) -> u64 {
        self.work = 0;
        for (block, entries) in blocks.iter().enumerate().skip(added_from) {
            for (row, entry) in entries.as_ref().iter().enumerate() {
                self.work += 1;
                // The overlay holds an identity's whole history: the first
                // statement after the build carries the base's with it.
                let previous = match self.histories.get(&entry.eid) {
                    Some(history) => history.clone(),
                    None => match self.base.position(entry.eid) {
                        Some(at) => IndexMap::from_sorted(
                            self.base
                                .history(at)
                                .iter()
                                .map(|&(created_at, block, row)| {
                                    ((created_at, block as usize, row as usize), ())
                                })
                                .collect(),
                            &mut self.work,
                        ),
                        None => {
                            self.added += 1;
                            IndexMap::new()
                        }
                    },
                };
                let history = previous.insert((entry.created_at, block, row), (), &mut self.work);
                self.histories = self
                    .histories
                    .insert(entry.eid, history.clone(), &mut self.work);
                // If all prior statements agree, any one coordinate
                // witnesses this identity's old endpoints. Only a change
                // invalidates that invariant; retirement and restatement of
                // a fixed pair need no payload walk, regardless of age.
                if self.fixed_endpoints
                    && let Some(node) = previous.0.as_deref()
                {
                    let (_, prior_block, prior_row) = node.key;
                    let prior = &blocks[prior_block].as_ref()[prior_row];
                    self.fixed_endpoints = (prior.src, prior.dst) == (entry.src, entry.dst);
                }
                let (mut prior_sources, mut prior_targets) = (Vec::new(), Vec::new());
                let (sources, targets) = if self.fixed_endpoints {
                    (
                        std::slice::from_ref(&entry.src),
                        std::slice::from_ref(&entry.dst),
                    )
                } else {
                    prior_sources.push(entry.src);
                    prior_targets.push(entry.dst);
                    for (&(_, earlier_block, earlier_row), ()) in previous.iter() {
                        let earlier = &blocks[earlier_block].as_ref()[earlier_row];
                        prior_sources.push(earlier.src);
                        prior_targets.push(earlier.dst);
                    }
                    prior_sources.sort_unstable();
                    prior_sources.dedup();
                    prior_targets.sort_unstable();
                    prior_targets.dedup();
                    (prior_sources.as_slice(), prior_targets.as_slice())
                };
                for (face, base, shared, endpoints) in [
                    (
                        &mut self.outgoing,
                        &self.base.outgoing,
                        &mut self.shared_outgoing,
                        sources,
                    ),
                    (
                        &mut self.incoming,
                        &self.base.incoming,
                        &mut self.shared_incoming,
                        targets,
                    ),
                ] {
                    for &endpoint in endpoints {
                        let incidence = face.get(&endpoint).cloned().unwrap_or_else(IndexMap::new);
                        // Count overlap once, when this base posting first
                        // enters the overlay. Replacing its history preserves
                        // the cardinality of the merged incidence stream.
                        if previous.len() != 0
                            && incidence.get(&entry.eid).is_none()
                            && base.members(endpoint).0.binary_search(&entry.eid).is_ok()
                        {
                            let count = shared.get(&endpoint).copied().unwrap_or(0) + 1;
                            *shared = shared.insert(endpoint, count, &mut self.work);
                        }
                        let incidence =
                            incidence.insert(entry.eid, history.clone(), &mut self.work);
                        *face = face.insert(endpoint, incidence, &mut self.work);
                    }
                }
            }
        }
        self.work
    }

    /// The distinct live neighbours of `endpoint` over `relation` at `as_of`,
    /// ascending: destinations for `Forward`, sources for `Reverse`.
    ///
    /// Every block in an admitted generation already passed the whole-history
    /// validator at publication or reopen, so this resolves each incident
    /// identity by the same rule the merge applies (latest statement at or
    /// before `as_of`, later block wins) without re-collapsing the history:
    /// O(incident identities · log versions) instead of O(history).
    pub(crate) fn neighbours_at(
        &self,
        blocks: &[impl AsRef<[AdjacencyEntry]>],
        endpoint: VId,
        relation: RelationId,
        direction: fgdb_gql::algebra::GlaDirection,
        as_of: CommitSeq,
    ) -> Vec<VId> {
        use fgdb_gql::algebra::GlaDirection;
        let mut found = std::collections::BTreeSet::new();
        let mut control = |_: SourceEvent| Ok::<(), core::convert::Infallible>(());
        let Ok(()) = self.visit(
            blocks,
            endpoint,
            direction,
            as_of,
            &mut control,
            |entry, _, _, _| {
                if entry.relation == relation {
                    found.insert(match direction {
                        GlaDirection::Reverse => entry.src,
                        _ => entry.dst,
                    });
                }
                Ok(())
            },
        );
        found.into_iter().collect()
    }

    /// The `(block, row)` of `eid`'s statement visible at `as_of`, if any —
    /// the point-lookup face of the same resolution rule.
    pub(crate) fn statement_at(
        &self,
        blocks: &[impl AsRef<[AdjacencyEntry]>],
        eid: EId,
        as_of: CommitSeq,
    ) -> Option<(usize, usize)> {
        let (block, row) = self.history(eid)?.latest(as_of)?;
        blocks[block].as_ref()[row]
            .visible_at(as_of)
            .then_some((block, row))
    }

    /// Visit the surviving versions of every incident identity at `as_of`,
    /// merging both faces in EId order; self loops appear once.
    pub(crate) fn visit<'a, E, C>(
        &'a self,
        blocks: &'a [impl AsRef<[AdjacencyEntry]>],
        endpoint: VId,
        direction: fgdb_gql::algebra::GlaDirection,
        as_of: CommitSeq,
        control: &mut C,
        mut visit: impl FnMut(&'a AdjacencyEntry, usize, usize, &mut C) -> Result<(), E>,
    ) -> Result<(), E>
    where
        C: FnMut(SourceEvent) -> Result<(), E>,
    {
        use fgdb_gql::algebra::GlaDirection;
        control(SourceEvent::Work)?;
        // An identity's statement at `as_of`, when it is an incident edge
        // visible there.
        let judge = |history: HistoryRef<'a>| {
            history.latest(as_of).and_then(|(block, row)| {
                let entry = &blocks[block].as_ref()[row];
                let incident = match direction {
                    GlaDirection::Forward => entry.src == endpoint,
                    GlaDirection::Reverse => entry.dst == endpoint,
                    GlaDirection::Undirected => entry.src == endpoint || entry.dst == endpoint,
                };
                (incident && entry.visible_at(as_of)).then_some((entry, block, row))
            })
        };
        // Each identity's statement is read a chunk ahead: pure reads of
        // independent sealed rows, whose cache misses overlap, where one at a
        // time each waited on the last. The chunk then replays in order, one
        // Work per identity before its visit, as the walk always ran.
        const CHUNK: usize = 32;
        let mut ahead: [Option<(&'a AdjacencyEntry, usize, usize)>; CHUNK] = [None; CHUNK];
        // A directed visit of an endpoint the overlay never touched (every
        // endpoint of a generation no commit extended) reads its base ranges
        // as the slice they are: the same identities in the same order as the
        // merging iterator, whose calls were a tenth of an epinions two-hop.
        let face = match direction {
            GlaDirection::Forward => Some(Face::Outgoing),
            GlaDirection::Reverse => Some(Face::Incoming),
            GlaDirection::Undirected => None,
        };
        if let Some(ranges) = face.and_then(|face| self.base_face(face, endpoint)) {
            for ranges in ranges.chunks(CHUNK) {
                for (slot, &range) in ahead.iter_mut().zip(ranges) {
                    *slot = judge(HistoryRef::Flat(self.base.statements_in(range)));
                }
                for &step in &ahead[..ranges.len()] {
                    control(SourceEvent::Work)?;
                    if let Some((entry, block, row)) = step {
                        visit(entry, block, row, control)?;
                    }
                }
            }
            return Ok(());
        }
        let outgoing = || Some(self.face_entries(Face::Outgoing, endpoint).peekable());
        let incoming = || Some(self.face_entries(Face::Incoming, endpoint).peekable());
        let (mut left, mut right) = match direction {
            GlaDirection::Forward => (outgoing(), None),
            GlaDirection::Reverse => (incoming(), None),
            GlaDirection::Undirected => (outgoing(), incoming()),
        };
        loop {
            let mut taken = 0;
            while taken < CHUNK {
                // The lower identity of the two faces, with its history.
                let next = match (&mut left, &mut right) {
                    (Some(a), Some(b)) => match (a.peek(), b.peek()) {
                        (Some(&(x, hx)), Some(&(y, hy))) => {
                            Some(if x <= y { (x, hx) } else { (y, hy) })
                        }
                        (Some(&pair), None) | (None, Some(&pair)) => Some(pair),
                        (None, None) => None,
                    },
                    (Some(a), None) | (None, Some(a)) => a.peek().copied(),
                    (None, None) => None,
                };
                let Some((id, history)) = next else { break };
                if let Some(a) = left.as_mut()
                    && a.peek().is_some_and(|&(x, _)| x == id)
                {
                    a.next();
                }
                if let Some(b) = right.as_mut()
                    && b.peek().is_some_and(|&(x, _)| x == id)
                {
                    b.next();
                }
                ahead[taken] = judge(history);
                taken += 1;
            }
            for &step in &ahead[..taken] {
                control(SourceEvent::Work)?;
                if let Some((entry, block, row)) = step {
                    visit(entry, block, row, control)?;
                }
            }
            if taken < CHUNK {
                break;
            }
        }
        Ok(())
    }
}

/// Rebuildable equality candidates over one admitted generation, never an
/// authority beside its patches (FG-INV-18). Keys are (property key, canonical
/// scalar transcript) seen in ANY version of a vertex's history; candidates
/// are a sorted, deduped superset. The visible winner row at `as_of` is the
/// only authority — the caller re-checks the predicate against it.
#[derive(Clone, Debug)]
pub(crate) struct PropertyEqualityIndex {
    candidates: EqualityCandidates,
    histories: IndexMap<VId, History>,
    work: u64,
    flat: FlatRowCache,
}

/// Lookups a generation answers by descent before it flattens its history
/// index: at least this many, and one per 64 identities. Flattening pokec's
/// 1.6M identities took 18.6 ms, the cost of about 35k descents, so a
/// generation never spends much more on flattening than it already spent
/// descending (a commit makes a new generation), and a one-shot read never
/// flattens.
const FLAT_ROW_LOOKUPS: u32 = 4096;

/// A generation's history index, flattened for row lookups (fgdb-61p1n).
/// Resolving a row descends the identity tree (about 21 separately allocated
/// nodes on pokec) and then the version tree, charging one Work per node:
/// half of a resident pokec hub_degree. For each identity this keeps the
/// number of nodes both descents visit when the cut is at or after its latest
/// version, and that version's coordinates. Such a lookup is one hashed probe
/// and charges exactly the descents' Work. An absent identity, an earlier
/// cut or coordinates past u32 take the descents.
#[derive(Debug)]
struct FlatRows {
    /// The history index these describe. They answer only for that index.
    root: IndexMap<VId, History>,
    /// Ascending by identity.
    rows: Vec<(VId, FlatRow)>,
    positions: crate::query::authorized::positions::VertexPositions,
}

#[derive(Clone, Copy, Debug)]
struct FlatRow {
    /// The version tree's greatest key: the winner for any cut at or after it.
    latest: CommitSeq,
    patch: u32,
    row: u32,
    /// Nodes the identity descent visits, this identity's own included.
    path: u8,
    /// Nodes the version descent visits for a cut at or after `latest`: the
    /// version tree's right spine.
    spine: u8,
}

impl FlatRows {
    fn build(histories: &IndexMap<VId, History>) -> Option<Self> {
        let mut rows = Vec::with_capacity(histories.len());
        // In order, with each node's depth: an AVL tree under 2^32 nodes is
        // under 47 levels, so a depth fits a byte.
        let mut stack: Vec<(&IndexNode<VId, History>, u8)> = Vec::new();
        let mut node = histories.0.as_deref();
        let mut depth = 1_u8;
        loop {
            while let Some(current) = node {
                stack.push((current, depth));
                node = current.left.0.as_deref();
                depth = depth.checked_add(1)?;
            }
            let Some((current, path)) = stack.pop() else {
                break;
            };
            if let Some(row) = FlatRow::of(&current.value, path) {
                rows.push((current.key, row));
            }
            node = current.right.0.as_deref();
            depth = path.checked_add(1)?;
        }
        let positions = crate::query::authorized::positions::VertexPositions::build(&rows)?;
        Some(Self {
            root: histories.clone(),
            rows,
            positions,
        })
    }

    fn describes(&self, histories: &IndexMap<VId, History>) -> bool {
        match (&self.root.0, &histories.0) {
            (Some(built), Some(current)) => std::sync::Arc::ptr_eq(built, current),
            (None, None) => true,
            _ => false,
        }
    }
}

impl FlatRow {
    fn of(history: &History, path: u8) -> Option<Self> {
        let mut spine = 0_u8;
        let mut latest = None;
        let mut node = history.0.as_deref();
        while let Some(current) = node {
            spine = spine.checked_add(1)?;
            latest = Some(current.key);
            node = current.right.0.as_deref();
        }
        let (latest, patch, row) = latest?;
        Some(Self {
            latest,
            patch: u32::try_from(patch).ok()?,
            row: u32::try_from(row).ok()?,
            path,
            spine,
        })
    }
}

/// A generation's flattened rows, built once it has answered enough lookups.
/// A clone starts empty: an index is cloned to be changed.
#[derive(Debug, Default)]
struct FlatRowCache {
    lookups: std::sync::atomic::AtomicU32,
    rows: std::sync::OnceLock<Option<FlatRows>>,
}

impl Clone for FlatRowCache {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl PropertyEqualityIndex {
    /// Vertex identities this generation has ever indexed, live or retired.
    pub(crate) fn vertex_count(&self) -> usize {
        self.histories.len()
    }

    pub(crate) fn statement_histories(&self) -> StatementHistoryIndex<VId> {
        StatementHistoryIndex(self.histories.clone())
    }

    /// Build a generation from scratch bottom-up, with the same contents as
    /// folding every row through `apply_added`. Statements and property
    /// values are each one sorted vector, grouped in place, as the adjacency
    /// index's statements are: an ordered-map insert per row, and a shared
    /// key allocated per row only to be dropped when the key existed, were
    /// about a fifth of opening a compacted road-ny.
    pub(crate) fn build(patches: &[VertexPatchRows]) -> Self {
        let mut work = 0;
        let mut statements = Vec::with_capacity(patches.iter().map(|rows| rows.len()).sum());
        let mut values = Vec::new();
        for (patch, rows) in patches.iter().enumerate() {
            for (row_at, row) in rows.iter().enumerate() {
                work += 1;
                statements.push((row.vid, row.created_at, patch, row_at));
                for (key, value) in &row.props {
                    work += 1;
                    // A List or Map is indexed under its own canonical bytes
                    // (fgdb-k3nub): never skipped, and never equal to the
                    // scalar a lookup encodes.
                    if matches!(value, CanonicalPropertyValue::Scalar(CanonicalScalar::Null)) {
                        continue;
                    }
                    let Ok(encoded) = value.encode() else {
                        continue;
                    };
                    work += encoded.len() as u64;
                    values.push((*key, encoded, row.vid));
                }
            }
        }
        // `unit_set` charges only the set it builds, so grouping order leaves
        // every `work` count as the per-row maps gave it.
        sort_by_leading_identity(&mut statements, |&(vid, ..)| vid.0);
        let histories = statements
            .chunk_by(|a, b| a.0 == b.0)
            .map(|group| {
                let versions = group.iter().map(|&(_, at, patch, row)| (at, patch, row));
                (group[0].0, unit_set(versions.collect(), &mut work))
            })
            .collect();
        drop(statements);
        values.sort_unstable();
        let candidates = values
            .chunk_by_mut(|a, b| a.0 == b.0 && a.1 == b.1)
            .map(|group| {
                // Release the sorted buffer as its canonical key enters the
                // index. Keeping both copies until every group is built can
                // double the memory needed for distinct property encodings.
                let key = (
                    group[0].0,
                    std::sync::Arc::from(std::mem::take(&mut group[0].1)),
                );
                let vids = group.iter().map(|&(_, _, vid)| vid).collect();
                (key, unit_set(vids, &mut work))
            })
            .collect();
        Self {
            candidates: IndexMap::from_sorted(candidates, &mut work),
            histories: IndexMap::from_sorted(histories, &mut work),
            work,
            flat: FlatRowCache::default(),
        }
    }

    pub(crate) fn extend(&self, patches: &[VertexPatchRows], carried: usize) -> Self {
        let mut next = self.clone();
        next.apply_added(patches, carried);
        next
    }

    pub(crate) fn maintenance_work(&self) -> u64 {
        self.work
    }

    pub(crate) fn equivalent(&self, other: &Self) -> bool {
        self.histories.len() == other.histories.len()
            && self
                .histories
                .iter()
                .zip(other.histories.iter())
                .all(|((ak, av), (bk, bv))| {
                    ak == bk && av.len() == bv.len() && av.iter().eq(bv.iter())
                })
            && self.candidates.len() == other.candidates.len()
            && self
                .candidates
                .iter()
                .zip(other.candidates.iter())
                .all(|((ak, av), (bk, bv))| {
                    ak == bk && av.len() == bv.len() && av.iter().eq(bv.iter())
                })
    }

    pub(crate) fn apply_added(&mut self, patches: &[VertexPatchRows], added_from: usize) -> u64 {
        self.work = 0;
        self.flat = FlatRowCache::default();
        for (patch, rows) in patches.iter().enumerate().skip(added_from) {
            for (row_at, row) in rows.iter().enumerate() {
                self.work += 1;
                let history = self
                    .histories
                    .get(&row.vid)
                    .cloned()
                    .unwrap_or_else(IndexMap::new);
                let history = history.insert((row.created_at, patch, row_at), (), &mut self.work);
                self.histories = self.histories.insert(row.vid, history, &mut self.work);
                for (key, value) in &row.props {
                    self.work += 1;
                    if matches!(value, CanonicalPropertyValue::Scalar(CanonicalScalar::Null)) {
                        continue;
                    }
                    let Ok(encoded) = value.encode() else {
                        continue;
                    };
                    self.work += encoded.len() as u64;
                    let key = (*key, std::sync::Arc::from(encoded));
                    let candidates = self
                        .candidates
                        .get(&key)
                        .cloned()
                        .unwrap_or_else(IndexMap::new);
                    let candidates = candidates.insert(row.vid, (), &mut self.work);
                    self.candidates = self.candidates.insert(key, candidates, &mut self.work);
                }
            }
        }
        self.work
    }

    pub(crate) fn lookup(&self, key: PropertyKeyId, value: &CanonicalScalar) -> Candidates<'_> {
        let Ok(encoded) = value.encode() else {
            return Candidates(None);
        };
        Candidates(self.candidates.get(&(key, std::sync::Arc::from(encoded))))
    }

    /// Ordered bytes preserve storage order within a scalar kind. Numeric
    /// query predicates separately seek BOTH numeric domains; a type tag is
    /// not by itself a complete candidate bound for Int/Float comparisons.
    fn range_candidates<E>(
        &self,
        range: &PropertyRange,
        control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
    ) -> Result<std::collections::BTreeSet<VId>, E> {
        let mut ids = std::collections::BTreeSet::new();
        self.extend_range_candidates(range, &mut ids, control)?;
        Ok(ids)
    }

    /// Share one deduplicated candidate set across disjoint scalar domains.
    /// Charge work even for duplicate historical candidates: a long version
    /// history must not become uninterruptible merely because no new ID enters.
    fn extend_range_candidates<E>(
        &self,
        range: &PropertyRange,
        ids: &mut std::collections::BTreeSet<VId>,
        control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
    ) -> Result<(), E> {
        control(SourceEvent::Work)?;
        if range.empty {
            return Ok(());
        }
        let lower = (range.key, std::sync::Arc::from(range.lower.as_slice()));
        for ((key, encoded), candidates) in self.candidates.iter_from(&lower, range.lower_inclusive)
        {
            control(SourceEvent::Work)?;
            if *key != range.key
                || encoded.as_ref() > range.upper.as_slice()
                || (!range.upper_inclusive && encoded.as_ref() == range.upper.as_slice())
            {
                break;
            }
            for (vid, ()) in candidates.iter() {
                control(SourceEvent::Work)?;
                if !ids.contains(vid) {
                    control(SourceEvent::ScratchEntry)?;
                    ids.insert(*vid);
                }
            }
        }
        Ok(())
    }

    /// Lookups this generation answers by descent before it flattens.
    fn flat_threshold(&self) -> u32 {
        let per_identities = u32::try_from(self.histories.len() / 64).unwrap_or(u32::MAX);
        FLAT_ROW_LOOKUPS.max(per_identities)
    }

    /// This generation's flattened rows, once it has answered its threshold
    /// of lookups, and only while they describe its history index.
    fn flat_rows(&self) -> Option<&FlatRows> {
        let flat = match self.flat.rows.get() {
            Some(flat) => flat,
            None => {
                let seen = self
                    .flat
                    .lookups
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if seen < self.flat_threshold() {
                    return None;
                }
                self.flat
                    .rows
                    .get_or_init(|| FlatRows::build(&self.histories))
            }
        };
        flat.as_ref().filter(|flat| flat.describes(&self.histories))
    }

    /// Resolve a borrowed vertex row in O(log identities + log versions),
    /// charging every node on both search paths. Later patches win equal
    /// creation sequences exactly as in visit_vertices; a retirement winner
    /// never falls back to an older live row. Even an empty or absent lookup
    /// crosses the caller's control boundary before returning.
    fn visible_row<'a, E>(
        &self,
        patches: &'a [VertexPatchRows],
        vid: VId,
        as_of: CommitSeq,
        control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
    ) -> Result<Option<&'a VertexRow>, E> {
        self.visible_row_with_history(patches, vid, as_of, None, control)
    }

    /// A root stream may retain the exact history it just enumerated. The
    /// source owns the same immutable generation and checks the identity
    /// before supplying this hint; probes and indexed candidates still use
    /// the ordinary lookup. A sequential scan never builds a second row index.
    fn visible_row_with_history<'a, E>(
        &self,
        patches: &'a [VertexPatchRows],
        vid: VId,
        as_of: CommitSeq,
        history: Option<&History>,
        control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
    ) -> Result<Option<&'a VertexRow>, E> {
        control(SourceEvent::Work)?;
        if let Some(history) = history {
            return visible_history_row(patches, history, as_of, control);
        }
        if let Some(flat) = self.flat_rows()
            && let Some(at) = flat.positions.find(&flat.rows, vid)
            && flat.rows[at].1.latest <= as_of
        {
            let found = flat.rows[at].1;
            // The descents' charges: each identity node on the search path,
            // each version node on the right spine, then the row read.
            for _ in 0..u32::from(found.path) + u32::from(found.spine) {
                control(SourceEvent::Work)?;
            }
            control(SourceEvent::Work)?;
            let row = &patches[found.patch as usize][found.row as usize];
            return Ok(row.visible_at(as_of).then_some(row));
        }
        let mut node = self.histories.0.as_deref();
        let mut history = None;
        while let Some(current) = node {
            control(SourceEvent::Work)?;
            match vid.cmp(&current.key) {
                core::cmp::Ordering::Less => node = current.left.0.as_deref(),
                core::cmp::Ordering::Greater => node = current.right.0.as_deref(),
                core::cmp::Ordering::Equal => {
                    history = Some(&current.value);
                    break;
                }
            }
        }
        let Some(history) = history else {
            return Ok(None);
        };
        visible_history_row(patches, history, as_of, control)
    }
}

/// Both point lookups and root cursors resolve the same complete history.
/// In particular, a retirement restatement wins over an older live copy.
fn visible_history_row<'a, E>(
    patches: &'a [VertexPatchRows],
    history: &History,
    as_of: CommitSeq,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
) -> Result<Option<&'a VertexRow>, E> {
    let Some((patch, row)) =
        HistoryRef::Tree(history).latest_charged(as_of, &mut || control(SourceEvent::Work))?
    else {
        return Ok(None);
    };
    control(SourceEvent::Work)?;
    let row = &patches[patch][row];
    Ok(row.visible_at(as_of).then_some(row))
}

#[derive(Clone, Copy)]
pub(crate) struct Candidates<'a>(Option<&'a IndexMap<VId, ()>>);
impl Candidates<'_> {
    fn len(self) -> usize {
        self.0.map_or(0, IndexMap::len)
    }
    #[cfg(test)]
    fn to_vec(self) -> Vec<VId> {
        self.into_iter().copied().collect()
    }
}
impl<'a> IntoIterator for Candidates<'a> {
    type Item = &'a VId;
    type IntoIter = std::iter::Map<IndexIter<'a, VId, ()>, fn((&'a VId, &'a ())) -> &'a VId>;
    fn into_iter(self) -> Self::IntoIter {
        let iter = self
            .0
            .map_or(IndexIter { stack: Vec::new() }, IndexMap::iter);
        iter.map(|(vid, _)| vid)
    }
}

/// Intersection of constraints on one property and one canonical scalar kind.
struct PropertyRange {
    key: PropertyKeyId,
    lower: Vec<u8>,
    upper: Vec<u8>,
    lower_inclusive: bool,
    upper_inclusive: bool,
    tag: u8,
    empty: bool,
}

impl PropertyRange {
    fn new(key: PropertyKeyId, encoded: &[u8]) -> Self {
        let tag = encoded[0];
        Self {
            key,
            lower: vec![tag],
            upper: vec![tag + 1],
            lower_inclusive: true,
            upper_inclusive: false,
            tag,
            empty: false,
        }
    }

    fn constrain(&mut self, encoded: Vec<u8>, comparison: fgdb_gql::algebra::IntegerComparison) {
        use fgdb_gql::algebra::IntegerComparison as C;
        if encoded[0] != self.tag {
            self.empty = true;
            return;
        }
        let inclusive = matches!(comparison, C::Equal | C::LessOrEqual | C::GreaterOrEqual);
        if matches!(comparison, C::Equal | C::Greater | C::GreaterOrEqual) {
            match encoded.cmp(&self.lower) {
                std::cmp::Ordering::Greater => {
                    self.lower = encoded.clone();
                    self.lower_inclusive = inclusive;
                }
                std::cmp::Ordering::Equal => self.lower_inclusive &= inclusive,
                std::cmp::Ordering::Less => {}
            }
        }
        if matches!(comparison, C::Equal | C::Less | C::LessOrEqual) {
            match encoded.cmp(&self.upper) {
                std::cmp::Ordering::Less => {
                    self.upper = encoded;
                    self.upper_inclusive = inclusive;
                }
                std::cmp::Ordering::Equal => self.upper_inclusive &= inclusive,
                std::cmp::Ordering::Greater => {}
            }
        }
        self.empty |= self.lower > self.upper
            || (self.lower == self.upper && !(self.lower_inclusive && self.upper_inclusive));
    }
}

/// UCS_BASIC ordering is UTF-8 lexicographic order, hence scalar-value order.
/// Carry past maximal scalars and skip the surrogate gap. An exhausted prefix
/// has no text successor; the binding boundary is its exclusive upper bound.
fn prefix_successor(prefix: &str) -> Option<String> {
    for (at, scalar) in prefix.char_indices().rev() {
        if scalar == char::MAX {
            continue;
        }
        let next = if scalar == '\u{d7ff}' {
            '\u{e000}'
        } else {
            char::from_u32(u32::from(scalar) + 1).expect("nonmaximal nonsurrogate successor")
        };
        let mut successor = String::with_capacity(at + next.len_utf8());
        successor.push_str(&prefix[..at]);
        successor.push(next);
        return Some(successor);
    }
    None
}

fn prefix_range(key: PropertyKeyId, prefix: &str) -> Option<PropertyRange> {
    let lower = CanonicalScalar::ucs_basic_text(prefix)
        .ok()?
        .encode()
        .ok()?;
    let mut range = PropertyRange::new(key, &lower);
    // Restrict even the empty and all-maximal prefix to UCS_BASIC, not other
    // collations: STARTS WITH evaluates spelling, never a collation sort key.
    range.upper = vec![lower[0], lower[1] + 1];
    range.lower = lower;
    if let Some(successor) = prefix_successor(prefix) {
        range.upper = CanonicalScalar::ucs_basic_text(&successor)
            .ok()?
            .encode()
            .ok()?;
    }
    Some(range)
}

impl PropertyEqualityIndex {
    /// Prove a property's complete historical domain contains only scalars.
    /// Collection encodings are indexed too. Seek their type boundaries rather
    /// than walking values or histories; an old collection conservatively keeps
    /// the scan even when its current winner is scalar. This matters for scalar
    /// IN programs: loading an oversized stored List/Map raises before comparison.
    fn scalar_only<E>(
        &self,
        key: PropertyKeyId,
        control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
    ) -> Result<bool, E> {
        // Ask the canonical codec for its collection tags instead of duplicating
        // private wire-tag constants. The fixed byte alphabet is not a data scan.
        for tag in u8::MIN..=u8::MAX {
            if !CanonicalPropertyValue::is_collection_encoding(&[tag]) {
                continue;
            }
            let mut node = self.candidates.0.as_deref();
            let mut first = None;
            while let Some(current) = node {
                control(SourceEvent::Work)?;
                let order = current
                    .key
                    .0
                    .cmp(&key)
                    .then_with(|| current.key.1.as_ref().cmp(&[tag]));
                if order.is_lt() {
                    node = current.right.0.as_deref();
                } else {
                    first = Some(&current.key);
                    node = current.left.0.as_deref();
                }
            }
            if first.is_some_and(|(property, encoded)| {
                *property == key && encoded.first() == Some(&tag)
            }) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Refuse pruning if any historical property could raise NonText, or uses
    /// nonbinary ordering. Two ordered seeks inspect type/binding boundaries;
    /// no whole-property scan and no additional maintained index are needed.
    fn prefix_types_are_safe(&self, range: &PropertyRange) -> bool {
        let null = CanonicalScalar::Null.encode().expect("null encoding");
        let after_null = (range.key, std::sync::Arc::from(null));
        if let Some(((key, encoded), _)) = self.candidates.iter_from(&after_null, false).next()
            && *key == range.key
            && encoded.as_ref() < &range.lower[..2]
        {
            return false;
        }
        let after_binary = (
            range.key,
            std::sync::Arc::from(vec![range.lower[0], range.lower[1] + 1]),
        );
        !matches!(self.candidates.iter_from(&after_binary, true).next(), Some(((key, _), _)) if *key == range.key)
    }
}

/// Whether property-bound single-domain scans use the maintained index.
const PROPERTY_INDEX_SERVING: bool = true;

/// Independent positive vertex roots share one source table. Admit the union
/// of ALL roots' indexed domains, never just the first root's candidates.
/// Every original selection remains in the GLA plan, so a row admitted for a
/// different root cannot bind where that root's predicates reject it.
fn bound_independent_vertices<'a, E, Row>(
    snapshot: &'a Snapshot,
    logical: &fgdb_gql::algebra::GlaPlan<Row>,
    as_of: CommitSeq,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
) -> Result<Option<(Vec<&'a VertexRow>, u64)>, E> {
    use fgdb_gql::algebra::GlaOperator;
    let operators = logical.operators();
    let mut roots = 0;
    let mut body_end = 0;
    for operator in operators {
        match operator {
            GlaOperator::ScanVertices => roots += 1,
            GlaOperator::Select { slot, .. } if (slot.ordinal() as usize) < roots => {}
            GlaOperator::VertexIdentity { left, right, .. }
                if (left.ordinal() as usize) < roots && (right.ordinal() as usize) < roots => {}
            _ => break,
        }
        body_end += 1;
    }
    // No paging/filter can move across a new root, and no nested scope or
    // expansion may read a vertex outside these explicitly selected domains.
    if roots < 2
        || !operators[body_end..].iter().all(|operator| {
            matches!(
                operator,
                GlaOperator::Project { .. }
                    | GlaOperator::Distinct
                    | GlaOperator::OrderByVertexId
                    | GlaOperator::ProjectBindings { .. }
                    | GlaOperator::OrderByBindings
                    | GlaOperator::ProjectValues { .. }
                    | GlaOperator::OrderByValues
                    | GlaOperator::OrderByValueColumns { .. }
                    | GlaOperator::Limit { .. }
            )
        })
    {
        return Ok(None);
    }
    let predicates = |root| {
        operators[..body_end]
            .iter()
            .filter_map(move |operator| match operator {
                GlaOperator::Select { slot, predicates } if slot.ordinal() as usize == root => {
                    Some(predicates.as_slice())
                }
                _ => None,
            })
            .flatten()
    };
    // Shape recognition must finish before any index work. One unbounded
    // root requires the full shared domain, even if every other root is tiny.
    if !(0..roots).all(|root| predicates(root).any(numeric::can_bound)) {
        return Ok(None);
    }
    let mut union = BTreeMap::new();
    let mut records = 0;
    for root in 0..roots {
        let Some((rows, count)) =
            numeric::bound_rows(snapshot, || predicates(root), as_of, control)?
        else {
            return Ok(None);
        };
        records += count;
        for row in rows {
            control(SourceEvent::Work)?;
            if let std::collections::btree_map::Entry::Vacant(entry) = union.entry(row.vid) {
                control(SourceEvent::ScratchEntry)?;
                entry.insert(row);
            }
        }
    }
    let mut rows = Vec::new();
    for row in union.into_values() {
        control(SourceEvent::Work)?;
        control(SourceEvent::ScratchEntry)?;
        rows.push(row);
    }
    Ok(Some((rows, records)))
}

/// Serve equality, literal membership, or range predicates over one vertex domain.
/// The admitted rows also supply every nested scan and property lookup, so a
/// root predicate cannot prune that shared table when later operators introduce
/// other bindings. Such plans retain the complete scan source.
pub(crate) fn bound_vertices<'a, E, Row>(
    snapshot: &'a Snapshot,
    logical: &fgdb_gql::algebra::GlaPlan<Row>,
    as_of: CommitSeq,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
) -> Result<Option<(Vec<&'a VertexRow>, u64)>, E> {
    use fgdb_gql::algebra::{GlaOperator, IntegerComparison, VertexPredicate};
    if !matches!(logical.operators().first(), Some(GlaOperator::ScanVertices)) {
        return Ok(None);
    }
    if let Some(admitted) = bound_independent_vertices(snapshot, logical, as_of, control)? {
        return Ok(Some(admitted));
    }
    let prefix = &logical.operators()[1..];
    let mut membership_predicate = false;
    let mut prefix_predicate = false;
    if !prefix.iter().all(|op| match op {
        GlaOperator::Select { slot, .. } => slot.ordinal() == 0,
        GlaOperator::SelectBoolean { expression } => {
            if expression.literal_membership_conjunct().is_some() {
                membership_predicate = true;
                true
            } else if expression.starts_with_conjunct().is_some() {
                prefix_predicate = true;
                true
            } else {
                false
            }
        }
        GlaOperator::Project { .. }
        | GlaOperator::Distinct
        | GlaOperator::OrderByVertexId
        | GlaOperator::ProjectBindings { .. }
        | GlaOperator::OrderByBindings
        | GlaOperator::ProjectValues { .. }
        | GlaOperator::OrderByValues
        | GlaOperator::OrderByValueColumns { .. }
        | GlaOperator::Limit { .. } => true,
        _ => false,
    }) {
        return Ok(None);
    }
    // Prefix metadata permits stored-value comparisons beyond the narrower
    // membership proof. A separate prefix Boolean operator could therefore
    // raise on a row outside the IN union. Keep mixed operator plans on the
    // scan until those sibling comparisons have their own totality proof.
    if membership_predicate && prefix_predicate {
        return Ok(None);
    }
    // Every Boolean expression is eager. A nonselected conjunct must not lose
    // its stored-collection admission error merely because another conjunct
    // supplied a narrower posting. Prove each safe expression's source domain
    // before any access-path choice; all other shapes retain the scan.
    for operator in prefix {
        if let GlaOperator::SelectBoolean { expression } = operator {
            if let Some((key, _)) = expression.literal_membership_conjunct() {
                if !snapshot.property_index().scalar_only(key, control)? {
                    return Ok(None);
                }
            } else if let Some((key, text)) = expression.starts_with_conjunct() {
                let Some(range) = prefix_range(key, text) else {
                    return Ok(None);
                };
                if !snapshot.property_index().prefix_types_are_safe(&range) {
                    return Ok(None);
                }
            }
        }
    }
    // IN is a union of exact property postings, not a range spanning its
    // smallest and largest members. NULL cannot make IN true; numeric values
    // also seek their exact peer in the other canonical numeric domain.
    // Only leading predicates participate, so an access bound never moves a
    // later selection ahead of paging or a value-producing operator.
    if let Some((key, members)) = prefix
        .iter()
        .take_while(|operator| {
            matches!(
                operator,
                GlaOperator::Select { .. } | GlaOperator::SelectBoolean { .. }
            )
        })
        .find_map(|operator| match operator {
            GlaOperator::SelectBoolean { expression } => expression.literal_membership_conjunct(),
            _ => None,
        })
    {
        let mut candidates = std::collections::BTreeSet::new();
        for member in members {
            control(SourceEvent::Work)?;
            let peers = match member.as_ref() {
                CanonicalScalar::Null => continue,
                value @ (CanonicalScalar::Int(_) | CanonicalScalar::Float(_)) => {
                    numeric::equality_peers(value).map(|peer| peer.map(Cow::Owned))
                }
                value => [Some(Cow::Borrowed(value)), None],
            };
            for peer in peers.into_iter().flatten() {
                control(SourceEvent::Work)?;
                for vid in snapshot.property_index().lookup(key, peer.as_ref()) {
                    control(SourceEvent::Work)?;
                    if !candidates.contains(vid) {
                        control(SourceEvent::ScratchEntry)?;
                        candidates.insert(*vid);
                    }
                }
            }
        }
        let count = candidates.len() as u64;
        let mut rows = Vec::new();
        for vid in candidates {
            control(SourceEvent::Work)?;
            control(SourceEvent::SnapshotRecord)?;
            if let Some(row) =
                snapshot
                    .property_index()
                    .visible_row(&snapshot.patches, vid, as_of, control)?
            {
                // Historical postings are only candidates. Visibility picks
                // the winner; the unchanged GLA predicates recheck every
                // current property and label before producing a result.
                control(SourceEvent::ScratchEntry)?;
                rows.push(row);
            }
        }
        return Ok(Some((rows, count)));
    }
    if let Some((key, text)) = prefix.iter().find_map(|operator| match operator {
        GlaOperator::SelectBoolean { expression } => expression.starts_with_conjunct(),
        _ => None,
    }) {
        let Some(range) = prefix_range(key, text) else {
            return Ok(None);
        };
        if !snapshot.property_index().prefix_types_are_safe(&range) {
            return Ok(None);
        }
        let candidates = snapshot
            .property_index()
            .range_candidates(&range, control)?;
        let mut rows = Vec::new();
        for vid in &candidates {
            control(SourceEvent::Work)?;
            control(SourceEvent::SnapshotRecord)?;
            if let Some(row) =
                snapshot
                    .property_index()
                    .visible_row(&snapshot.patches, *vid, as_of, control)?
            {
                // Historical membership is only a candidate superset. Recheck
                // spelling on the visible row; retain all original GLA filters.
                if row.props.iter().any(|(property, value)| {
                    *property == key
                        && matches!(
                            value,
                            CanonicalPropertyValue::Scalar(CanonicalScalar::Text(value))
                                if value.as_str().starts_with(text)
                        )
                }) {
                    control(SourceEvent::ScratchEntry)?;
                    rows.push(row);
                }
            }
        }
        return Ok(Some((rows, candidates.len() as u64)));
    }
    // Canonical equality/range keys are type-separated. Numeric predicates
    // require both numeric domains before the visible row is rechecked.
    if let Some(admitted) = numeric::bound_vertices(snapshot, prefix, as_of, control)? {
        return Ok(Some(admitted));
    }
    let mut equality: Option<(PropertyKeyId, CanonicalScalar)> = None;
    let mut bound_predicates: &[VertexPredicate] = &[];
    for op in prefix {
        match op {
            GlaOperator::Select { slot, predicates } if slot.ordinal() == 0 => {
                let mut found = None;
                for predicate in predicates {
                    let (key, value) = match predicate {
                        VertexPredicate::IntegerProperty {
                            key,
                            comparison: IntegerComparison::Equal,
                            value,
                        } => (*key, CanonicalScalar::Int(*value)),
                        VertexPredicate::ScalarProperty { key, predicate }
                            if predicate.comparison() == IntegerComparison::Equal =>
                        {
                            // Equality on a non-integer canonical scalar. `=
                            // NULL` is never TRUE, so this conjunction admits
                            // no vertex: answer without a scan (fgdb-2npty).
                            // Every prefix Boolean was proven error-free
                            // above, so no skipped row could have raised.
                            match predicate.value() {
                                CanonicalScalar::Null => return Ok(Some((Vec::new(), 0))),
                                scalar => (*key, scalar.clone()),
                            }
                        }
                        _ => continue,
                    };
                    found = Some((key, value));
                    break;
                }
                if let Some((key, value)) = found {
                    equality = Some((key, value));
                    bound_predicates = predicates;
                    break;
                }
            }
            // Preserve equality preference. Other allowed output operators
            // need no equality extraction; the range fallback handles them.
            GlaOperator::Project { .. } | GlaOperator::Distinct | GlaOperator::OrderByVertexId => {}
            _ => break,
        }
    }
    let Some((key, value)) = equality else {
        return range_vertices(snapshot, prefix, as_of, control);
    };
    let mut rows = Vec::new();
    let candidates = snapshot.property_index().lookup(key, &value);
    for vid in candidates {
        control(SourceEvent::Work)?;
        // History candidates consume admission even when their visible row
        // has changed value or retired. Charge before resolving that history.
        control(SourceEvent::SnapshotRecord)?;
        // Resolve only this candidate's history, not every snapshot patch.
        // The visible row remains the authority for the complete predicate.
        if let Some(row) =
            snapshot
                .property_index()
                .visible_row(&snapshot.patches, *vid, as_of, control)?
            && bound_predicates
                .iter()
                .all(|predicate| predicate.matches(&row.labels, &row.props))
        {
            control(SourceEvent::ScratchEntry)?;
            rows.push(row);
        }
    }
    Ok(Some((rows, candidates.len() as u64)))
}

fn range_vertices<'a, E>(
    snapshot: &'a Snapshot,
    operators: &[fgdb_gql::algebra::GlaOperator],
    as_of: CommitSeq,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
) -> Result<Option<(Vec<&'a VertexRow>, u64)>, E> {
    use fgdb_gql::algebra::{GlaOperator, IntegerComparison, VertexPredicate};
    let predicates = || {
        operators
            .iter()
            .filter_map(|operator| match operator {
                GlaOperator::Select { predicates, .. } => Some(predicates.as_slice()),
                _ => None,
            })
            .flatten()
    };
    let mut range: Option<PropertyRange> = None;
    for predicate in predicates() {
        let (key, comparison, encoded) = match predicate {
            VertexPredicate::IntegerProperty {
                key,
                comparison,
                value,
            } => (
                *key,
                *comparison,
                CanonicalScalar::Int(*value)
                    .encode()
                    .expect("integer encoding"),
            ),
            VertexPredicate::ScalarProperty { key, predicate } => {
                if matches!(predicate.value(), CanonicalScalar::Null) {
                    continue;
                }
                (
                    *key,
                    predicate.comparison(),
                    predicate.canonical_value_bytes().to_vec(),
                )
            }
            _ => continue,
        };
        if comparison == IntegerComparison::NotEqual {
            continue;
        }
        let selected = range.get_or_insert_with(|| PropertyRange::new(key, &encoded));
        if selected.key == key {
            selected.constrain(encoded, comparison);
        }
    }
    let Some(range) = range else {
        return Ok(None);
    };
    let candidates = snapshot
        .property_index()
        .range_candidates(&range, control)?;
    let mut rows = Vec::new();
    for vid in &candidates {
        control(SourceEvent::Work)?;
        control(SourceEvent::SnapshotRecord)?;
        if let Some(row) =
            snapshot
                .property_index()
                .visible_row(&snapshot.patches, *vid, as_of, control)?
            && predicates().all(|predicate| predicate.matches(&row.labels, &row.props))
        {
            control(SourceEvent::ScratchEntry)?;
            rows.push(row);
        }
    }
    Ok(Some((rows, candidates.len() as u64)))
}

#[cfg(test)]
mod indexed_tests {
    use super::*;
    use fgdb_gql::algebra::GlaDirection;

    #[test]
    fn indexed_history_matches_scan_before_and_after_retirement() {
        for seed in [3_u128, 17, 91] {
            let mut blocks = Vec::new();
            for seq in 1..=6 {
                let mut block = Vec::new();
                for id in 1..=30 {
                    block.push(AdjacencyEntry {
                        src: VId((id * seed) % 7),
                        dst: VId((id * seed + id / 3) % 7),
                        relation: RelationId(1),
                        eid: EId(id),
                        created_at: CommitSeq(seq),
                        retired_at: (id % 4 == 0 && seq >= 4).then_some(CommitSeq(4)),
                    });
                }
                blocks.push(block);
            }
            let index = AdjacencyIndex::build(&blocks);
            let mut nonempty = false;
            let mut deleted = false;
            for at in 0..=7 {
                for endpoint in (0..7).map(VId) {
                    for direction in [
                        GlaDirection::Forward,
                        GlaDirection::Reverse,
                        GlaDirection::Undirected,
                    ] {
                        let mut expected = Vec::new();
                        visit_edges(
                            &blocks,
                            CommitSeq(at),
                            &mut |_| Ok::<_, ()>(()),
                            |entry, _| {
                                let incident = match direction {
                                    GlaDirection::Forward => entry.src == endpoint,
                                    GlaDirection::Reverse => entry.dst == endpoint,
                                    GlaDirection::Undirected => {
                                        entry.src == endpoint || entry.dst == endpoint
                                    }
                                };
                                if incident {
                                    expected.push(entry);
                                }
                                Ok(())
                            },
                        )
                        .unwrap();
                        let mut actual = Vec::new();
                        index
                            .visit(
                                &blocks,
                                endpoint,
                                direction,
                                CommitSeq(at),
                                &mut |_| Ok::<_, ()>(()),
                                |entry, _, _, _| {
                                    actual.push(entry);
                                    Ok(())
                                },
                            )
                            .unwrap();
                        assert_eq!(
                            actual, expected,
                            "seed={seed} at={at} endpoint={endpoint:?} direction={direction:?}"
                        );
                        nonempty |= !actual.is_empty();
                        if at >= 4 {
                            assert!(actual.iter().all(|entry| entry.eid.0 % 4 != 0));
                            deleted = true;
                        }
                    }
                }
            }
            assert!(nonempty && deleted);
        }
    }

    #[test]
    fn indexed_lookup_refuses_at_every_source_event() {
        let blocks = vec![vec![AdjacencyEntry {
            src: VId(1),
            dst: VId(2),
            relation: RelationId(1),
            eid: EId(1),
            created_at: CommitSeq(1),
            retired_at: None,
        }]];
        let index = AdjacencyIndex::build(&blocks);
        let run = |stop| {
            let mut seen = 0;
            let result = index.visit(
                &blocks,
                VId(1),
                GlaDirection::Forward,
                CommitSeq(1),
                &mut |_| {
                    seen += 1;
                    if seen == stop { Err(stop) } else { Ok(()) }
                },
                |_, _, _, control| {
                    control(SourceEvent::SnapshotRecord)?;
                    control(SourceEvent::ScratchEntry)
                },
            );
            (result, seen)
        };
        let (result, total) = run(usize::MAX);
        assert_eq!(result, Ok(()));
        assert!(total >= 4);
        for stop in 1..=total {
            assert_eq!(run(stop), (Err(stop), stop));
        }
    }

    /// Height, size and key order of every node, outer and inner: the
    /// invariants later path-copying inserts rely on.
    fn assert_avl<K: Ord + Clone + std::fmt::Debug, V: Clone>(
        map: &IndexMap<K, V>,
    ) -> (u16, usize) {
        let Some(node) = map.0.as_deref() else {
            return (0, 0);
        };
        let (left_height, left_len) = assert_avl(&node.left);
        let (right_height, right_len) = assert_avl(&node.right);
        assert!(
            left_height.abs_diff(right_height) <= 1,
            "unbalanced at {:?}",
            node.key
        );
        assert_eq!(u16::from(node.height), 1 + left_height.max(right_height));
        assert_eq!(node.len as usize, 1 + left_len + right_len);
        let keys: Vec<&K> = map.iter().map(|(key, _)| key).collect();
        assert!(
            keys.windows(2).all(|pair| pair[0] < pair[1]),
            "keys out of order"
        );
        (u16::from(node.height), node.len as usize)
    }

    /// Each node kind of the adjacency and property indexes fits a 64-byte
    /// allocation with its two Arc counts.
    #[test]
    fn index_nodes_fit_the_64_byte_class() {
        let arc = 2 * std::mem::size_of::<usize>();
        assert!(arc + std::mem::size_of::<IndexNode<EId, History>>() <= 64);
        assert!(arc + std::mem::size_of::<IndexNode<VId, Incidence>>() <= 64);
        assert!(arc + std::mem::size_of::<IndexNode<(CommitSeq, usize, usize), ()>>() <= 64);
        assert!(arc + std::mem::size_of::<IndexNode<VId, ()>>() <= 64);
    }

    fn assert_nested_avl<
        K: Ord + Clone + std::fmt::Debug,
        I: Ord + Clone + std::fmt::Debug,
        V: Clone,
    >(
        map: &IndexMap<K, IndexMap<I, V>>,
    ) {
        assert_avl(map);
        for (_, inner) in map.iter() {
            assert_avl(inner);
        }
    }

    /// A built generation is all flat base: identities, each history and
    /// each face's endpoints and members strictly ascending, ranges exact.
    fn assert_flat(index: &AdjacencyIndex) {
        assert_eq!(index.histories.len(), 0, "a build holds no overlay");
        assert_eq!(index.outgoing.len() + index.incoming.len(), 0);
        let base = &index.base;
        assert!(base.ids.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(base.starts.len(), base.ids.len() + 1);
        assert_eq!(base.starts.last().copied(), Some(base.statements.len()));
        for at in 0..base.ids.len() {
            let history = base.history(at);
            assert!(!history.is_empty());
            assert!(history.windows(2).all(|pair| pair[0] < pair[1]));
        }
        for face in [&base.outgoing, &base.incoming] {
            assert!(face.vertices.windows(2).all(|pair| pair[0] < pair[1]));
            assert_eq!(face.starts.len(), face.vertices.len() + 1);
            assert_eq!(face.starts.last().copied(), Some(face.ids.len()));
            assert_eq!(face.ids.len(), face.ranges.len());
            for at in 0..face.vertices.len() {
                let (ids, ranges) = face.members_at(at);
                assert!(!ids.is_empty());
                assert!(ids.windows(2).all(|pair| pair[0] < pair[1]));
                // Each member carries exactly its identity's history.
                for (&eid, &range) in ids.iter().zip(ranges) {
                    let position = base.position(eid).expect("a member is an identity");
                    assert_eq!(base.statements_in(range), base.history(position));
                }
            }
        }
    }

    /// A from-scratch build equals folding every block through the
    /// incremental path, its trees satisfy the AVL invariant, and extending a
    /// bulk-built generation equals building the whole history at once.
    #[test]
    fn bulk_builds_equal_the_incremental_fold_and_stay_avl() {
        for seed in [1_u64, 7, 29, 113] {
            let mut state = seed;
            let mut next = |bound: u64| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 33) % bound
            };
            let mut blocks = Vec::new();
            let mut patches = Vec::new();
            for seq in 1..=9_u64 {
                let mut block = Vec::new();
                for _ in 0..next(40) {
                    // Few identities, so restatements and shared endpoints recur.
                    let eid = next(25);
                    block.push(AdjacencyEntry {
                        src: VId(u128::from(next(12))),
                        dst: VId(u128::from(next(12))),
                        relation: RelationId(1 + next(2)),
                        eid: EId(u128::from(eid)),
                        created_at: CommitSeq(seq),
                        retired_at: (next(5) == 0).then_some(CommitSeq(seq)),
                    });
                }
                blocks.push(block);
                let mut rows = Vec::new();
                for vid in 0..next(15) {
                    let value = match next(4) {
                        0 => CanonicalScalar::Null,
                        _ => CanonicalScalar::Int(next(6) as i64),
                    };
                    rows.push(VertexRow {
                        vid: VId(u128::from(vid)),
                        birth_ordinal: vid,
                        created_at: CommitSeq(seq),
                        retired_at: None,
                        labels: vec![],
                        props: vec![(PropertyKeyId(1 + next(2)), value.into())],
                    });
                }
                let bytes = fgdb_strata::vertex::encode_patch(&rows).unwrap();
                patches.push(fgdb_strata::vertex::decode_patch(&bytes).unwrap());
            }

            let built = AdjacencyIndex::build(&blocks);
            let mut folded = AdjacencyIndex::build(&[] as &[Vec<AdjacencyEntry>]);
            for carried in 0..blocks.len() {
                folded = folded.extend(&blocks[..=carried], carried);
            }
            assert!(
                built.equivalent(&folded),
                "seed {seed}: adjacency build != fold"
            );
            assert_flat(&built);
            // A fold from empty is all overlay, as the persistent trees were.
            assert_eq!(folded.base.ids.len(), 0);
            assert_nested_avl(&folded.histories);
            assert_nested_avl(&folded.outgoing);
            assert_nested_avl(&folded.incoming);
            let last = blocks.len() - 1;
            let extended = AdjacencyIndex::build(&blocks[..last]).extend(&blocks, last);
            assert!(
                extended.equivalent(&built),
                "seed {seed}: extend of a bulk build"
            );
            assert_nested_avl(&extended.histories);
            assert_nested_avl(&extended.outgoing);
            assert_nested_avl(&extended.incoming);

            let built = PropertyEqualityIndex::build(&patches);
            let mut folded = PropertyEqualityIndex::build(&[]);
            for carried in 0..patches.len() {
                folded = folded.extend(&patches[..=carried], carried);
            }
            assert!(
                built.equivalent(&folded),
                "seed {seed}: property build != fold"
            );
            assert_nested_avl(&built.histories);
            assert_nested_avl(&built.candidates);
            let last = patches.len() - 1;
            let extended = PropertyEqualityIndex::build(&patches[..last]).extend(&patches, last);
            assert!(
                extended.equivalent(&built),
                "seed {seed}: extend of a bulk build"
            );
            assert_nested_avl(&extended.candidates);
            // A writer's value-free vertex histories are the index's.
            let vertices = StatementHistoryIndex::vertices(&patches);
            assert!(
                vertices.0.len() == built.histories.len()
                    && vertices
                        .0
                        .iter()
                        .zip(built.histories.iter())
                        .all(|((a, ah), (b, bh))| a == b && ah.iter().eq(bh.iter())),
                "seed {seed}: value-free vertex histories"
            );
            assert_nested_avl(&vertices.0);
        }
    }

    /// A generation large enough that its statements and both faces take the
    /// identity bucket sort (more than 4,096 of each), with identities as
    /// wide as a keyed permutation's, restatements, retirements and shared
    /// endpoints, builds exactly what folding its blocks one at a time
    /// builds: each face's endpoints, read per pass in block order, land on
    /// their own identity's statement range.
    #[test]
    fn large_bulk_builds_with_wide_identities_equal_the_incremental_fold() {
        let mut state = 0x0bad_5eed_0000_0001_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut wide = move || (u128::from(next()) << 64) | u128::from(next());
        let vertices: Vec<VId> = (0..900).map(|_| VId(wide())).collect();
        let edges: Vec<(EId, VId, VId, RelationId)> = (0..6_000)
            .map(|_| {
                let draw = wide();
                (
                    EId(wide()),
                    vertices[(draw % 900) as usize],
                    vertices[((draw >> 20) % 900) as usize],
                    RelationId(1 + ((draw >> 40) % 2) as u64),
                )
            })
            .collect();
        let mut blocks = Vec::new();
        for seq in 1..=4_u64 {
            let mut block = Vec::new();
            for &(eid, src, dst, relation) in &edges {
                let draw = wide();
                // Every edge first, then about a quarter restated per block.
                if seq == 1 || draw % 4 == 0 {
                    block.push(AdjacencyEntry {
                        src,
                        dst,
                        relation,
                        eid,
                        created_at: CommitSeq(seq),
                        retired_at: ((draw >> 8) % 9 == 0).then_some(CommitSeq(seq)),
                    });
                }
            }
            blocks.push(block);
        }
        let statements: usize = blocks.iter().map(Vec::len).sum();
        assert!(statements > 9_000, "{statements}");
        let built = AdjacencyIndex::build(&blocks);
        let mut folded = AdjacencyIndex::build(&[] as &[Vec<AdjacencyEntry>]);
        for carried in 0..blocks.len() {
            folded = folded.extend(&blocks[..=carried], carried);
        }
        assert!(built.equivalent(&folded), "large adjacency build != fold");
        assert_flat(&built);
        assert_eq!(built.base.ids.len(), 6_000);
        assert!(built.base.outgoing.ids.len() > 4_096 && built.base.incoming.ids.len() > 4_096);
    }

    #[test]
    fn fixed_endpoint_restatement_reads_at_most_one_prior_payload_block() {
        struct CountedBlock {
            entries: Vec<AdjacencyEntry>,
            reads: std::cell::Cell<usize>,
        }
        impl AsRef<[AdjacencyEntry]> for CountedBlock {
            fn as_ref(&self) -> &[AdjacencyEntry] {
                self.reads.set(self.reads.get() + 1);
                &self.entries
            }
        }

        let blocks: Vec<_> = (0..130)
            .map(|seq| CountedBlock {
                entries: vec![AdjacencyEntry {
                    src: VId(7),
                    dst: VId(11),
                    relation: RelationId(3),
                    eid: EId(u128::MAX),
                    created_at: CommitSeq(seq),
                    retired_at: None,
                }],
                reads: std::cell::Cell::new(0),
            })
            .collect();
        let base = AdjacencyIndex::build(&blocks[..128]);
        let mut index = base.clone();
        for added in 128..blocks.len() {
            for block in &blocks {
                block.reads.set(0);
            }
            index = index.extend(&blocks[..=added], added);
            let prior_reads: usize = blocks[..added].iter().map(|block| block.reads.get()).sum();
            assert!(
                prior_reads <= 1,
                "{prior_reads} old blocks for one restatement"
            );
            assert_eq!(
                index.statement_at(&blocks, EId(u128::MAX), CommitSeq(200)),
                Some((added, 0))
            );
        }
        assert_eq!(
            base.statement_at(&blocks, EId(u128::MAX), CommitSeq(200)),
            Some((127, 0))
        );
    }

    /// A visit reads each incident identity's history from its face entry. It
    /// must yield exactly what resolving every identity through the global
    /// `histories` map did, for every endpoint, direction and cut, in built
    /// and incrementally folded generations, including histories whose
    /// statements name different endpoints (which publication refuses).
    #[test]
    fn visits_through_carried_histories_equal_the_global_lookup() {
        fn global(
            index: &AdjacencyIndex,
            blocks: &[Vec<AdjacencyEntry>],
            endpoint: VId,
            direction: GlaDirection,
            as_of: CommitSeq,
        ) -> Vec<(EId, usize, usize)> {
            let keys = |face: Face| -> Vec<EId> {
                index
                    .face_entries(face, endpoint)
                    .map(|(eid, _)| eid)
                    .collect()
            };
            let mut ids = match direction {
                GlaDirection::Forward => keys(Face::Outgoing),
                GlaDirection::Reverse => keys(Face::Incoming),
                GlaDirection::Undirected => {
                    let mut both = keys(Face::Outgoing);
                    both.extend(keys(Face::Incoming));
                    both
                }
            };
            ids.sort_unstable();
            ids.dedup();
            ids.into_iter()
                .filter_map(|eid| {
                    // The identity's own history, not the one a face carries.
                    let (block, row) = index.history(eid)?.latest(as_of)?;
                    let entry = &blocks[block][row];
                    let incident = match direction {
                        GlaDirection::Forward => entry.src == endpoint,
                        GlaDirection::Reverse => entry.dst == endpoint,
                        GlaDirection::Undirected => entry.src == endpoint || entry.dst == endpoint,
                    };
                    (incident && entry.visible_at(as_of)).then_some((eid, block, row))
                })
                .collect()
        }
        let (mut visits, mut changed_endpoints, mut loose_hints) = (0, 0, 0);
        for seed in [3_u64, 11, 47, 101, 977] {
            let mut state = seed;
            let mut next = |bound: u64| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 33) % bound
            };
            let mut blocks: Vec<Vec<AdjacencyEntry>> = Vec::new();
            for seq in 1..=9_u64 {
                let mut block = Vec::new();
                for _ in 0..next(40) {
                    block.push(AdjacencyEntry {
                        src: VId(u128::from(next(8))),
                        dst: VId(u128::from(next(8))),
                        relation: RelationId(1),
                        eid: EId(u128::from(next(30))),
                        created_at: CommitSeq(seq),
                        retired_at: (next(4) == 0).then_some(CommitSeq(seq + next(3))),
                    });
                }
                blocks.push(block);
            }
            let built = AdjacencyIndex::build(&blocks);
            let mut folded = AdjacencyIndex::build(&[] as &[Vec<AdjacencyEntry>]);
            for carried in 0..blocks.len() {
                folded = folded.extend(&blocks[..=carried], carried);
            }
            assert!(built.faces_carry_histories() && folded.faces_carry_histories());
            // A flat base with later blocks in its overlay: identities the
            // overlay restates are in both, and the overlay's history wins.
            let mixed = AdjacencyIndex::build(&blocks[..5]).extend(&blocks, 5);
            assert!(!mixed.base.ids.is_empty() && mixed.histories.len() > 0);
            assert!(mixed.faces_carry_histories());
            for (_, history) in built.identities() {
                let mut ends: Vec<_> = history
                    .coordinates()
                    .into_iter()
                    .map(|(_, block, row)| (blocks[block][row].src, blocks[block][row].dst))
                    .collect();
                ends.dedup();
                changed_endpoints += usize::from(ends.len() > 1);
            }
            for index in [&built, &folded, &mixed] {
                for vid in 0..8 {
                    for direction in [
                        GlaDirection::Forward,
                        GlaDirection::Reverse,
                        GlaDirection::Undirected,
                    ] {
                        let endpoint = VId(vid);
                        let postings = |outgoing: bool| {
                            blocks
                                .iter()
                                .flatten()
                                .filter(|edge| {
                                    (if outgoing { edge.src } else { edge.dst }) == endpoint
                                })
                                .map(|edge| edge.eid)
                                .collect::<std::collections::BTreeSet<_>>()
                                .len()
                        };
                        let expected = match direction {
                            GlaDirection::Forward => postings(true),
                            GlaDirection::Reverse => postings(false),
                            GlaDirection::Undirected => postings(true) + postings(false),
                        };
                        let degree = index.degree(endpoint, direction);
                        assert_eq!(degree, expected);
                        let upper = index.degree_upper_bound(endpoint, direction);
                        assert!(upper >= degree);
                        assert!(upper <= degree.saturating_mul(2));
                        loose_hints += usize::from(upper > degree);
                        for as_of in 0..=11 {
                            let as_of = CommitSeq(as_of);
                            let mut seen = Vec::new();
                            let mut control = |_| Ok::<(), ()>(());
                            index
                                .visit(
                                    &blocks,
                                    endpoint,
                                    direction,
                                    as_of,
                                    &mut control,
                                    |entry, block, row, _| {
                                        seen.push((entry.eid, block, row));
                                        Ok(())
                                    },
                                )
                                .unwrap();
                            assert_eq!(
                                seen,
                                global(index, &blocks, endpoint, direction, as_of),
                                "seed {seed} vid {vid} {direction:?} at {as_of:?}"
                            );
                            visits += seen.len();
                        }
                    }
                }
            }
        }
        assert!(
            visits > 2_000 && changed_endpoints > 20 && loose_hints > 0,
            "{visits} {changed_endpoints} {loose_hints}"
        );
    }

    #[test]
    fn property_index_candidates_are_a_superset_of_visible_winners() {
        let row = |vid: u64, created: u64, retired: Option<u64>, value: i64| VertexRow {
            vid: VId(vid as u128),
            birth_ordinal: vid,
            created_at: CommitSeq(created),
            retired_at: retired.map(CommitSeq),
            labels: vec![fgdb_delta_types::LabelId(1)],
            props: vec![(PropertyKeyId(1), CanonicalScalar::Int(value).into())],
        };
        let patch = |rows: &[VertexRow]| {
            let bytes = fgdb_strata::vertex::encode_patch(rows).unwrap();
            fgdb_strata::vertex::decode_patch(&bytes).unwrap()
        };
        let patches = vec![
            // v1: value 7 at creation, changed to 8; v2 created with 7 later.
            patch(&[VertexRow {
                ..row(1, 1, None, 7)
            }]),
            patch(&[
                VertexRow {
                    retired_at: Some(CommitSeq(2)),
                    ..row(1, 1, None, 7)
                },
                row(1, 2, None, 8),
                row(2, 2, None, 7),
            ]),
            // v2 deleted at seq 3.
            patch(&[VertexRow {
                retired_at: Some(CommitSeq(3)),
                ..row(2, 2, None, 7)
            }]),
        ];
        let index = PropertyEqualityIndex::build(&patches);
        // Candidates cover every history carrier of the value; they are a
        // superset of the visible winners at any single cut.
        let candidates: Vec<VId> = index
            .lookup(PropertyKeyId(1), &CanonicalScalar::Int(7))
            .to_vec();
        assert_eq!(candidates, vec![VId(1), VId(2)]);
        let mut ever_nonempty = false;
        for at in 0..=4 {
            let visible = scan_vertices(&patches, CommitSeq(at), &mut |_| Ok::<_, ()>(()))
                .unwrap()
                .into_iter()
                .filter(|row| {
                    row.props.iter().any(|(key, value)| {
                        *key == PropertyKeyId(1) && *value == CanonicalScalar::Int(7).into()
                    })
                })
                .map(|row| row.vid)
                .collect::<Vec<_>>();
            // At every cut the re-checked winner set equals the scan answer.
            let mut winners = Vec::new();
            for vid in index.lookup(PropertyKeyId(1), &CanonicalScalar::Int(7)) {
                if let Some(row) = index
                    .visible_row(&patches, *vid, CommitSeq(at), &mut |_| Ok::<_, ()>(()))
                    .unwrap()
                    && row.props.iter().any(|(key, value)| {
                        *key == PropertyKeyId(1) && *value == CanonicalScalar::Int(7).into()
                    })
                {
                    winners.push(row.vid);
                }
            }
            assert_eq!(winners, visible, "at={at}: recheck must equal the scan");
            ever_nonempty |= !visible.is_empty();
        }
        assert!(ever_nonempty);
    }

    /// A flattened lookup answers and charges exactly as the two descents
    /// (fgdb-61p1n): every identity, absent ones included, at every cut
    /// around each version, over histories with retirements, superseding
    /// versions and equal-sequence copies in later patches, before and after
    /// an extension.
    #[test]
    fn flattened_row_lookups_answer_and_charge_as_the_descents() {
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut random = |bound: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % bound
        };
        let patch = |rows: &[VertexRow]| {
            let bytes = fgdb_strata::vertex::encode_patch(rows).unwrap();
            fgdb_strata::vertex::decode_patch(&bytes).unwrap()
        };
        // Patch p commits at sequence 3p + 1: creations, later versions and
        // retirement copies of up to 400 identities (0..400, multiples of 7
        // never written).
        let mut patches = Vec::new();
        let mut live: BTreeMap<u64, u64> = BTreeMap::new();
        for at in 0..12_u64 {
            let seq = 3 * at + 1;
            let mut rows = Vec::new();
            let mut touched = std::collections::BTreeSet::new();
            for _ in 0..random(120) + 1 {
                let vid = random(400);
                if vid % 7 == 0 || !touched.insert(vid) {
                    continue;
                }
                let row = |created: u64, retired: Option<u64>| VertexRow {
                    vid: VId(u128::from(vid)),
                    birth_ordinal: vid,
                    created_at: CommitSeq(created),
                    retired_at: retired.map(CommitSeq),
                    labels: vec![],
                    props: vec![],
                };
                match (live.get(&vid).copied(), random(3)) {
                    (None, _) => {
                        rows.push(row(seq, None));
                        live.insert(vid, seq);
                    }
                    // Retire the live version: a copy at its creation sequence.
                    (Some(created), 0) => {
                        rows.push(row(created, Some(seq)));
                        live.remove(&vid);
                    }
                    // Supersede it: retire the copy and create a new version.
                    (Some(created), _) => {
                        rows.push(row(created, Some(seq)));
                        rows.push(row(seq, None));
                        live.insert(vid, seq);
                    }
                }
            }
            rows.sort_by_key(|row| (row.vid, row.created_at));
            patches.push(patch(&rows));
        }
        let charged = |index: &PropertyEqualityIndex, patches: &[VertexPatchRows], vid, at| {
            let mut work = 0_u64;
            let row = index
                .visible_row(patches, VId(vid), CommitSeq(at), &mut |event| {
                    assert_eq!(event, SourceEvent::Work);
                    work += 1;
                    Ok::<_, ()>(())
                })
                .unwrap();
            (row.map(|row| row as *const VertexRow), work)
        };
        // Two indexes of one shape: one always descends, the other answers
        // from its rows.
        let compare = |patches: &[VertexPatchRows],
                       descending: &PropertyEqualityIndex,
                       flat: &PropertyEqualityIndex| {
            descending.flat.rows.set(None).unwrap();
            flat.flat
                .rows
                .set(FlatRows::build(&flat.histories))
                .unwrap();
            let rows = flat.flat_rows().expect("flattened");
            let mut fast = 0;
            for vid in 0..410_u64 {
                for at in 0..=3 * patches.len() as u64 + 2 {
                    let expected = charged(descending, patches, u128::from(vid), at);
                    let actual = charged(flat, patches, u128::from(vid), at);
                    assert_eq!(
                        (expected.0.is_some(), expected.1),
                        (actual.0.is_some(), actual.1),
                        "vid {vid} at {at}"
                    );
                    assert_eq!(expected.0, actual.0, "vid {vid} at {at}");
                    fast += usize::from(
                        rows.positions
                            .find(&rows.rows, VId(u128::from(vid)))
                            .is_some_and(|row| rows.rows[row].1.latest <= CommitSeq(at)),
                    );
                }
            }
            fast
        };
        let first = patches.len() / 2;
        let built = |patches| PropertyEqualityIndex::build(patches);
        let early = built(&patches[..first]);
        let fast_early = compare(&patches[..first], &early, &built(&patches[..first]));
        let all = built(&patches);
        let fast_all = compare(&patches, &all, &built(&patches));
        // An extension starts unflattened, and rows built for the index it
        // extended do not describe it.
        let extended = early.extend(&patches, first);
        assert!(extended.flat.rows.get().is_none());
        let stale = FlatRows::build(&early.histories).unwrap();
        assert!(stale.describes(&early.histories) && !stale.describes(&extended.histories));
        // Inserts shaped the extension's trees, so its descents charge for
        // that shape; flattened, it charges the same, and it answers as an
        // index built from every patch.
        let fast_extended = compare(&patches, &extended, &early.extend(&patches, first));
        assert!(
            fast_early > 1_000 && fast_all > 2_000 && fast_extended > 2_000,
            "{fast_early} {fast_all} {fast_extended}"
        );
        for vid in 0..410_u128 {
            for at in 0..=3 * patches.len() as u64 + 2 {
                assert_eq!(
                    charged(&extended, &patches, vid, at).0,
                    charged(&all, &patches, vid, at).0
                );
            }
        }
    }

    /// A generation answers FLAT_ROW_LOOKUPS lookups by descent, then
    /// flattens once and answers from its rows.
    #[test]
    fn a_generation_flattens_after_its_lookup_threshold() {
        let rows: Vec<VertexRow> = (0..64_u64)
            .map(|vid| VertexRow {
                vid: VId(u128::from(vid)),
                birth_ordinal: vid,
                created_at: CommitSeq(1),
                retired_at: None,
                labels: vec![],
                props: vec![],
            })
            .collect();
        let bytes = fgdb_strata::vertex::encode_patch(&rows).unwrap();
        let patches = vec![fgdb_strata::vertex::decode_patch(&bytes).unwrap()];
        let index = PropertyEqualityIndex::build(&patches);
        let look = |times: u32| {
            for at in 0..times {
                let vid = VId(u128::from(at % 64));
                let row = index
                    .visible_row(&patches, vid, CommitSeq(1), &mut |_| Ok::<_, ()>(()))
                    .unwrap();
                assert_eq!(row.map(|row| row.vid), Some(vid));
            }
        };
        look(FLAT_ROW_LOOKUPS);
        assert!(index.flat.rows.get().is_none());
        look(1);
        assert!(index.flat_rows().is_some_and(|flat| flat.rows.len() == 64));
    }
}

type BorrowedEdge<'a> = (
    IdentifiedEdge,
    &'a [(PropertyKeyId, CanonicalPropertyValue)],
);

pub(crate) fn edge_properties_at(
    props: &[Option<Arc<fgdb_strata::edge_props::BlockProps>>],
    block: usize,
    row: usize,
) -> &[(PropertyKeyId, CanonicalPropertyValue)] {
    let Some(Some(props)) = props.get(block) else {
        return &[];
    };
    let locator = props.locators[row];
    if locator == 0 {
        &[]
    } else {
        &props.rows[usize::from(locator) - 1]
    }
}

/// Borrow properties from the exact historical row selected for the edge.
pub(crate) fn visit_edges_with_properties<'a, E, C>(
    snapshot: &'a Snapshot,
    as_of: CommitSeq,
    control: &mut C,
    mut visit: impl FnMut(
        &'a AdjacencyEntry,
        &'a [(PropertyKeyId, CanonicalPropertyValue)],
        &mut C,
    ) -> Result<(), E>,
) -> Result<(), E>
where
    C: FnMut(SourceEvent) -> Result<(), E>,
{
    visit_edges_with_coordinates(snapshot, as_of, control, |entry, props, _, _, control| {
        visit(entry, props, control)
    })
}

/// Visit a requested relation from an already admitted snapshot. The
/// whole-history validator fixes an EId's relation for its entire lifetime,
/// including property successors and retirement restatements. Filtering that
/// immutable field before winner selection therefore keeps exactly the same
/// winners, properties and EId order as filtering the complete merge.
///
/// An already retained adjacency index supplies those winners in canonical
/// order without a temporary winner table or sort. Its flat base and persistent
/// overlay resolve the exact historical cut, charging each cursor/history step
/// and only the bounded overlay spine as scratch. An absent index keeps the raw
/// merge: this scan never triggers an unbudgeted, whole-generation index build.
/// That fallback charges every raw block and row; only selected identities
/// occupy winner scratch. Neither path validates or selectively admits storage.
pub(crate) fn visit_edges_in_relation_with_properties<'a, E, C>(
    snapshot: &'a Snapshot,
    as_of: CommitSeq,
    relation: Option<RelationId>,
    control: &mut C,
    mut visit: impl FnMut(
        &'a AdjacencyEntry,
        &'a [(PropertyKeyId, CanonicalPropertyValue)],
        &mut C,
    ) -> Result<(), E>,
) -> Result<(), E>
where
    C: FnMut(SourceEvent) -> Result<(), E>,
{
    let visit = |entry, block, row, control: &mut C| {
        visit(
            entry,
            edge_properties_at(&snapshot.block_props, block, row),
            control,
        )
    };
    if let Some(index) = snapshot.adjacency.get() {
        visit_indexed_edge_coordinates(index, &snapshot.blocks, as_of, relation, control, visit)
    } else {
        visit_edge_coordinates_in_relation(&snapshot.blocks, as_of, relation, control, visit)
    }
}

/// Borrow already indexed winners; the index and blocks must belong to the
/// same admitted immutable generation. The raw merge remains an independent
/// oracle and the fallback when no index has been retained. This path does
/// not replay the raw merge's obsolete allocation/work transcript: its source
/// allowance describes the cursor and history work actually performed.
fn visit_indexed_edge_coordinates<'a, E, C>(
    index: &AdjacencyIndex,
    blocks: &'a [impl AsRef<[AdjacencyEntry]>],
    as_of: CommitSeq,
    relation: Option<RelationId>,
    control: &mut C,
    mut visit: impl FnMut(&'a AdjacencyEntry, usize, usize, &mut C) -> Result<(), E>,
) -> Result<(), E>
where
    C: FnMut(SourceEvent) -> Result<(), E>,
{
    let mut cursor = IdentityScanCursor::default();
    while let Some(eid) = cursor.next(index, control)? {
        let history = cursor
            .history(index, eid)
            .expect("the cursor retains every delivered identity");
        if let Some(relation) = relation {
            let (block, row) = history
                .representative()
                .expect("an indexed identity has at least one statement");
            if blocks[block].as_ref()[row].relation != relation {
                continue;
            }
        }
        let coordinates = history.latest_charged(as_of, &mut || control(SourceEvent::Work))?;
        let Some((block, row)) = coordinates else {
            continue;
        };
        let entry = &blocks[block].as_ref()[row];
        if entry.visible_at(as_of) {
            visit(entry, block, row, control)?;
        }
    }
    Ok(())
}

/// As [`visit_edges_with_properties`], also naming each winner's block and
/// row, so its statement and properties can be read again in this same
/// snapshot without another merge ([`edge_properties_at`]).
pub(crate) fn visit_edges_with_coordinates<'a, E, C>(
    snapshot: &'a Snapshot,
    as_of: CommitSeq,
    control: &mut C,
    mut visit: impl FnMut(
        &'a AdjacencyEntry,
        &'a [(PropertyKeyId, CanonicalPropertyValue)],
        usize,
        usize,
        &mut C,
    ) -> Result<(), E>,
) -> Result<(), E>
where
    C: FnMut(SourceEvent) -> Result<(), E>,
{
    visit_edge_coordinates(
        &snapshot.blocks,
        as_of,
        control,
        |entry, block, row, control| {
            visit(
                entry,
                edge_properties_at(&snapshot.block_props, block, row),
                block,
                row,
                control,
            )
        },
    )
}

#[allow(dead_code)]
pub(crate) fn visit_edges<'a, E, C>(
    blocks: &'a [impl AsRef<[AdjacencyEntry]>],
    as_of: CommitSeq,
    control: &mut C,
    mut visit: impl FnMut(&'a AdjacencyEntry, &mut C) -> Result<(), E>,
) -> Result<(), E>
where
    C: FnMut(SourceEvent) -> Result<(), E>,
{
    visit_edge_coordinates(blocks, as_of, control, |entry, _, _, control| {
        visit(entry, control)
    })
}

fn visit_edge_coordinates<'a, E, C>(
    blocks: &'a [impl AsRef<[AdjacencyEntry]>],
    as_of: CommitSeq,
    control: &mut C,
    visit: impl FnMut(&'a AdjacencyEntry, usize, usize, &mut C) -> Result<(), E>,
) -> Result<(), E>
where
    C: FnMut(SourceEvent) -> Result<(), E>,
{
    visit_edge_coordinates_selected::<false, _, _>(blocks, as_of, RelationId(0), control, visit)
}

fn visit_edge_coordinates_in_relation<'a, E, C>(
    blocks: &'a [impl AsRef<[AdjacencyEntry]>],
    as_of: CommitSeq,
    relation: Option<RelationId>,
    control: &mut C,
    visit: impl FnMut(&'a AdjacencyEntry, usize, usize, &mut C) -> Result<(), E>,
) -> Result<(), E>
where
    C: FnMut(SourceEvent) -> Result<(), E>,
{
    match relation {
        Some(relation) => {
            visit_edge_coordinates_selected::<true, _, _>(blocks, as_of, relation, control, visit)
        }
        None => visit_edge_coordinates(blocks, as_of, control, visit),
    }
}

/// Select the hot loop once per scan. Whole-graph visitors retain the original
/// unfiltered loop, without checking an optional relation for every raw row.
fn visit_edge_coordinates_selected<'a, const SELECT_RELATION: bool, E, C>(
    blocks: &'a [impl AsRef<[AdjacencyEntry]>],
    as_of: CommitSeq,
    relation: RelationId,
    control: &mut C,
    mut visit: impl FnMut(&'a AdjacencyEntry, usize, usize, &mut C) -> Result<(), E>,
) -> Result<(), E>
where
    C: FnMut(SourceEvent) -> Result<(), E>,
{
    // One winner per EId in first-seen order, found through a hashed index and
    // sorted once for the visit: an ordered map descended and rebalanced a
    // tree for every history row of every statement (fgdb-61p1n). Every
    // control event keeps its place, so the scratch limit still gates each
    // new winner before it is retained.
    let mut winners: Vec<EdgeWinner<'a>> = Vec::new();
    let mut index = WinnerIndex::default();
    for (block_at, block) in blocks.iter().enumerate() {
        control(SourceEvent::Work)?;
        for (row_at, entry) in block.as_ref().iter().enumerate() {
            control(SourceEvent::Work)?;
            if entry.created_at > as_of || (SELECT_RELATION && relation != entry.relation) {
                continue;
            }
            match index.find(entry.eid, &winners) {
                Some(at) if winners[at].1.created_at > entry.created_at => {}
                Some(at) => winners[at] = (entry.eid, entry, block_at, row_at),
                None => {
                    control(SourceEvent::ScratchEntry)?;
                    index.insert(entry.eid, &winners);
                    winners.push((entry.eid, entry, block_at, row_at));
                }
            }
        }
    }
    drop(index);
    winners.sort_unstable_by_key(|&(eid, ..)| eid);
    for (_, entry, block, row) in winners {
        control(SourceEvent::Work)?;
        if entry.visible_at(as_of) {
            visit(entry, block, row, control)?;
        }
    }
    Ok(())
}

/// An EId's latest statement at the cut, with its block coordinates. The EId
/// is held inline so probes and the final sort never chase the entry.
type EdgeWinner<'a> = (EId, &'a AdjacencyEntry, usize, usize);

/// Open-addressed (linear probing) positions into a statement's edge winners.
///
/// The hash is a fixed mix, not seeded from ambient randomness, so the merge
/// stays deterministic. Engine-issued EIds are keyed-permutation values and
/// spread without help; an embedding host may also write EIds of its own
/// choosing, so both halves are mixed (a structured `(a, b)` identity must
/// not fold into a few buckets) and a probe run is bounded: an EId that
/// cannot be placed within `PROBE_LIMIT` slots goes to an ordered overflow.
/// The worst EId distribution therefore costs what the ordered map this
/// replaced did, never a quadratic scan.
#[derive(Default)]
struct WinnerIndex {
    /// `EMPTY` or a position in the winners; the length is zero or a power of
    /// two, at most three-quarters full. `EMPTY` is no position: a vector
    /// never holds `usize::MAX` winners.
    slots: Vec<usize>,
    /// Positions of the EIds whose probe run was full when they arrived. A
    /// slot never empties between rebuilds, so such an EId is never found,
    /// and never shadowed, within its run.
    overflow: BTreeMap<EId, usize>,
}

impl WinnerIndex {
    const EMPTY: usize = usize::MAX;
    const PROBE_LIMIT: usize = 32;

    fn bucket(eid: EId, slots: usize) -> usize {
        // A folded 64x64 multiply of the two halves, each offset by an odd
        // constant so a zero half does not zero the product.
        let low = (eid.0 as u64) ^ 0x9e37_79b9_7f4a_7c15;
        let high = ((eid.0 >> 64) as u64) ^ 0xc2b2_ae3d_27d4_eb4f;
        let product = u128::from(low) * u128::from(high);
        let mixed = (product as u64) ^ ((product >> 64) as u64);
        // `slots` is a power of two: keep the high bits.
        (mixed >> (64 - slots.trailing_zeros())) as usize
    }

    /// The position of `eid`'s winner, if it has one.
    fn find(&self, eid: EId, winners: &[EdgeWinner<'_>]) -> Option<usize> {
        if self.slots.is_empty() {
            return None;
        }
        let mask = self.slots.len() - 1;
        let mut at = Self::bucket(eid, self.slots.len());
        for _ in 0..Self::PROBE_LIMIT {
            match self.slots[at] {
                Self::EMPTY => return None,
                position if winners[position].0 == eid => return Some(position),
                _ => at = (at + 1) & mask,
            }
        }
        self.overflow.get(&eid).copied()
    }

    /// Record that `eid`, absent until now, is about to be pushed onto `winners`.
    fn insert(&mut self, eid: EId, winners: &[EdgeWinner<'_>]) {
        let position = winners.len();
        if (position + 1) * 4 > self.slots.len() * 3 {
            let grown = (self.slots.len() * 2).max(64);
            self.slots = vec![Self::EMPTY; grown];
            self.overflow.clear();
            for (at, &(known, ..)) in winners.iter().enumerate() {
                self.place(known, at);
            }
        }
        self.place(eid, position);
    }

    fn place(&mut self, eid: EId, position: usize) {
        let mask = self.slots.len() - 1;
        let mut at = Self::bucket(eid, self.slots.len());
        for _ in 0..Self::PROBE_LIMIT {
            if self.slots[at] == Self::EMPTY {
                self.slots[at] = position;
                return;
            }
            at = (at + 1) & mask;
        }
        self.overflow.insert(eid, position);
    }
}
fn scan_edges<'a, E>(
    blocks: &[impl AsRef<[AdjacencyEntry]>],
    props: &'a [Option<Arc<fgdb_strata::edge_props::BlockProps>>],
    as_of: CommitSeq,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
) -> Result<Vec<BorrowedEdge<'a>>, E> {
    let mut rows = Vec::new();
    visit_edge_coordinates(blocks, as_of, control, |entry, block, row, control| {
        control(SourceEvent::SnapshotRecord)?;
        control(SourceEvent::ScratchEntry)?;
        rows.push((
            (entry.eid, entry.src, entry.relation, entry.dst),
            edge_properties_at(props, block, row),
        ));
        Ok(())
    })?;
    Ok(rows)
}

/// Select visible vertices for an unrestricted projection, reusing an existing
/// history index from the SAME immutable generation as `patches`. No property
/// candidates or flattened row cache are built: only one governed AVL spine
/// and each identity's exact-cut history are visited. A checkpoint-only source
/// or an unindexed generation keeps the ordinary raw-patch merge. One patch
/// is already ordered and keeps that sequential scan even with a warm index.
///
/// Each path meters its actual work and scratch. Capability-authorized hosts
/// retain `visit_vertices` and its visibility-independent charge transcript.
pub(crate) fn visit_projection_vertices<'a, E, C>(
    patches: &'a [VertexPatchRows],
    index: Option<&PropertyEqualityIndex>,
    as_of: CommitSeq,
    control: &mut C,
    mut visit: impl FnMut(&'a VertexRow, &mut C) -> Result<(), E>,
) -> Result<(), E>
where
    C: FnMut(SourceEvent) -> Result<(), E>,
{
    let Some(index) = index.filter(|_| patches.len() > 1) else {
        return visit_vertices(patches, as_of, control, visit);
    };
    let mut cursor = VertexHistoryScanCursor::default();
    while let Some(vid) = cursor.next(&index.histories, control)? {
        let history = cursor
            .history(vid)
            .expect("the cursor retains its current identity's history");
        if let Some(row) = visible_history_row(patches, history, as_of, control)? {
            visit(row, control)?;
        }
    }
    Ok(())
}

/// One reusable heap cursor per nonempty patch; winning rows remain borrowed.
pub(crate) fn visit_vertices<'a, E, C>(
    patches: &'a [VertexPatchRows],
    as_of: CommitSeq,
    control: &mut C,
    mut visit: impl FnMut(&'a VertexRow, &mut C) -> Result<(), E>,
) -> Result<(), E>
where
    C: FnMut(SourceEvent) -> Result<(), E>,
{
    visit_vertex_coordinates(patches, as_of, control, |row, _, _, control| {
        visit(row, control)
    })
}

/// As [`visit_vertices`], also naming each winner's patch and row, so it can
/// be found again in this same patch list without another merge.
pub(crate) fn visit_vertex_coordinates<'a, E, C>(
    patches: &'a [VertexPatchRows],
    as_of: CommitSeq,
    control: &mut C,
    mut visit: impl FnMut(&'a VertexRow, usize, usize, &mut C) -> Result<(), E>,
) -> Result<(), E>
where
    C: FnMut(SourceEvent) -> Result<(), E>,
{
    let mut heap: BinaryHeap<VertexCursor> = BinaryHeap::new();
    for (patch_at, patch) in patches.iter().enumerate() {
        control(SourceEvent::Work)?;
        if let Some(row) = patch.first() {
            control(SourceEvent::ScratchEntry)?;
            heap.push(Reverse((row.vid, row.created_at, patch_at, 0)));
        }
    }
    let mut group = None;
    let mut winner: Option<(&VertexRow, usize, usize)> = None;
    while let Some(mut cursor) = heap.peek_mut() {
        let Reverse((vid, _, patch_at, row_at)) = *cursor;
        control(SourceEvent::Work)?;
        if group != Some(vid) {
            if let Some((row, patch, at)) = winner.take().filter(|(row, ..)| row.visible_at(as_of))
            {
                visit(row, patch, at, control)?;
            }
            group = Some(vid);
        }
        let patch = &patches[patch_at];
        let row = &patch[row_at];
        if row.created_at <= as_of {
            winner = Some((row, patch_at, row_at));
        }
        if let Some(next) = patch.get(row_at + 1) {
            // Advance this patch with one heap repair instead of pop plus push.
            *cursor = Reverse((next.vid, next.created_at, patch_at, row_at + 1));
        } else {
            std::collections::binary_heap::PeekMut::pop(cursor);
        }
    }
    if let Some((row, patch, at)) = winner.filter(|(row, ..)| row.visible_at(as_of)) {
        visit(row, patch, at, control)?;
    }
    Ok(())
}
pub(crate) fn scan_vertices<'a, E>(
    patches: &'a [VertexPatchRows],
    as_of: CommitSeq,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
) -> Result<Vec<&'a VertexRow>, E> {
    let mut rows = Vec::new();
    visit_vertices(patches, as_of, control, |row, control| {
        control(SourceEvent::SnapshotRecord)?;
        control(SourceEvent::ScratchEntry)?;
        rows.push(row);
        Ok(())
    })?;
    Ok(rows)
}

/// Resolve one row from the generation's maintained history index. Callers
/// own health/cut admission, logical record charges, and transaction witnesses;
/// this borrowed lookup meters only the physical searches it performs.
pub(crate) fn find_vertex<'a, E>(
    snapshot: &'a Snapshot,
    vid: VId,
    as_of: CommitSeq,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
) -> Result<Option<&'a VertexRow>, E> {
    snapshot
        .property_index()
        .visible_row(&snapshot.patches, vid, as_of, control)
}

pub(super) struct BorrowedTables<'a> {
    pub(super) vertices: Vec<&'a VertexRow>,
    pub(super) edges: Vec<BorrowedEdge<'a>>,
    pub(super) snapshot_records: u64,
}

/// A root-adjacency closure is complete only for a flat, fixed-hop plan.
/// Nested scopes may start from another component (including isolated
/// vertices), and a variable-length atom can consume more than one edge.
/// Counting only Expand in those plans would silently remove valid witnesses.
fn bound_edge_hops(operators: &[fgdb_gql::algebra::GlaOperator]) -> Option<usize> {
    use fgdb_gql::algebra::GlaOperator;
    let mut hops = 0;
    for operator in operators {
        match operator {
            GlaOperator::Expand { .. } => hops += 1,
            GlaOperator::ScanVertices
            | GlaOperator::ScanEdges { .. }
            | GlaOperator::VarLengthExpand { .. }
            | GlaOperator::Probe { .. }
            | GlaOperator::ProbeEnd { .. }
            | GlaOperator::Optional { .. }
            | GlaOperator::OptionalEnd { .. }
            | GlaOperator::Collect { .. }
            | GlaOperator::CollectEnd { .. } => return None,
            _ => {}
        }
    }
    Some(hops)
}

/// Prefer a seekable conjunct while the plan still binds only its initial
/// roots. Every candidate remains subject to the original algebra filters.
/// Label-only selections stay available as the ordinary fallback, but must not
/// hide an indexed predicate on the other endpoint (or a later root selection).
/// Do not cross expressions, probes, expansions or projection: those can fail
/// or change the meaning of a slot before a later predicate is evaluated.
fn initial_root_predicates(
    operators: &[fgdb_gql::algebra::GlaOperator],
    width: u32,
) -> Option<(u32, &[fgdb_gql::algebra::VertexPredicate])> {
    use fgdb_gql::algebra::{GlaOperator, IntegerComparison, VertexPredicate};
    let mut fallback = None;
    for operator in operators {
        let (slot, predicates) = match operator {
            GlaOperator::Select { slot, predicates } if slot.ordinal() < width => {
                (slot.ordinal(), predicates.as_slice())
            }
            GlaOperator::VertexIdentity { .. } | GlaOperator::DifferentEdges { .. } => continue,
            _ => break,
        };
        fallback.get_or_insert((slot, predicates));
        let indexed = predicates.iter().any(|predicate| match predicate {
            VertexPredicate::IntegerProperty { comparison, .. } => {
                *comparison != IntegerComparison::NotEqual
            }
            VertexPredicate::ScalarProperty { predicate, .. } => {
                let comparison = predicate.comparison();
                (comparison == IntegerComparison::Equal
                    && !matches!(predicate.value(), CanonicalScalar::Null))
                    || (comparison != IntegerComparison::NotEqual
                        && matches!(
                            predicate.value(),
                            CanonicalScalar::Int(_) | CanonicalScalar::Float(_)
                        ))
            }
            VertexPredicate::HasLabel(_) | VertexPredicate::PropertyNull { .. } => false,
        });
        if indexed {
            return Some((slot, predicates));
        }
    }
    fallback
}

/// Admit a conservative edge closure for a predicate-bound root. The algebra
/// still evaluates every predicate/join and owns multiplicity and ordering.
/// Unbound scans retain the original source and its accounting verbatim.
/// With `indexed_only`, a root the property index cannot seek returns `None`
/// instead of testing the predicate on every vertex: an unselective root
/// (a label alone) would walk the adjacency of most of the graph.
pub(crate) fn bound_edges<'a, E, Row>(
    snapshot: &'a Snapshot,
    logical: &fgdb_gql::algebra::GlaPlan<Row>,
    as_of: CommitSeq,
    indexed_only: bool,
    seeds: Option<&[VId]>,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
) -> Result<Option<Vec<BorrowedEdge<'a>>>, E> {
    use fgdb_gql::algebra::{GlaDirection, GlaOperator};
    let Some(GlaOperator::ScanEdges {
        relation,
        direction,
    }) = logical.operators().first()
    else {
        return Ok(None);
    };
    let prefix = &logical.operators()[1..];
    // A single edge has no later step: its root adjacency below is exact.
    let steps = bound_edge_steps(prefix, 2).filter(|steps| !steps.is_empty());
    let hops = bound_edge_hops(prefix);
    if steps.is_none() && hops.is_none() {
        return Ok(None);
    }
    // Seeds from a leading bag bind slot 0 by identity (fgdb-2acff), in place
    // of a root predicate's candidates.
    let (slot, predicates) = match seeds {
        Some(_) => (0, None),
        None => match initial_root_predicates(prefix, 2) {
            Some((slot, predicates)) => (slot, Some(predicates)),
            None => return Ok(None),
        },
    };
    let lookup_direction = if slot == 0 {
        *direction
    } else {
        match direction {
            GlaDirection::Forward => GlaDirection::Reverse,
            GlaDirection::Reverse => GlaDirection::Forward,
            GlaDirection::Undirected => GlaDirection::Undirected,
        }
    };
    let mut selected = BTreeMap::<EId, BorrowedEdge<'a>>::new();
    let mut frontier = std::collections::BTreeSet::new();
    let roots = match (seeds, predicates) {
        (Some(seeds), _) => seeds.to_vec(),
        (None, Some(predicates)) => {
            match root_candidates(snapshot, predicates, as_of, indexed_only, control)? {
                Some(roots) => roots,
                None => return Ok(None),
            }
        }
        (None, None) => return Ok(None),
    };
    let hops = match (steps, hops) {
        (Some(steps), _) => {
            let root = Some((relation, lookup_direction, usize::from(slot != 0)));
            return slot_closure(snapshot, as_of, root, roots, &steps, control)
                .map(|closure| closure.map(|(edges, _)| edges));
        }
        (None, Some(hops)) => hops,
        (None, None) => return Ok(None),
    };
    // A directed lookup reaches each edge from one endpoint only, and a visit
    // yields each incident identity once, so distinct roots reach each edge at
    // most once. With no hop to follow, nothing reads the frontier either: a
    // label root (every N vertex for (:N)-[r:E]->(:N)) made this an ordered
    // map insert per edge and two set probes per endpoint, ~45% of a pokec
    // count. The edges are sorted into the order the map gave.
    if hops == 0
        && lookup_direction != GlaDirection::Undirected
        && roots.windows(2).all(|pair| pair[0] < pair[1])
    {
        let mut edges = Vec::new();
        for root in roots {
            snapshot.adjacency_index().visit(
                &snapshot.blocks,
                root,
                lookup_direction,
                as_of,
                control,
                |entry, block, row, control| {
                    if relation.matches(entry.relation) {
                        control(SourceEvent::SnapshotRecord)?;
                        control(SourceEvent::ScratchEntry)?;
                        edges.push((
                            (entry.eid, entry.src, entry.relation, entry.dst),
                            edge_properties_at(&snapshot.block_props, block, row),
                        ));
                    }
                    Ok(())
                },
            )?;
        }
        edges.sort_unstable_by_key(|((eid, ..), _)| *eid);
        return Ok(Some(edges));
    }
    for root in roots {
        snapshot.adjacency_index().visit(
            &snapshot.blocks,
            root,
            lookup_direction,
            as_of,
            control,
            |entry, block, row, control| {
                if relation.matches(entry.relation) && !selected.contains_key(&entry.eid) {
                    control(SourceEvent::SnapshotRecord)?;
                    control(SourceEvent::ScratchEntry)?;
                    selected.insert(
                        entry.eid,
                        (
                            (entry.eid, entry.src, entry.relation, entry.dst),
                            edge_properties_at(&snapshot.block_props, block, row),
                        ),
                    );
                    for endpoint in [entry.src, entry.dst] {
                        if !frontier.contains(&endpoint) {
                            control(SourceEvent::ScratchEntry)?;
                            frontier.insert(endpoint);
                        }
                    }
                }
                Ok(())
            },
        )?;
    }
    // Fixed-hop plans consume at most one new adjacency per Expand. Using
    // both endpoints and both directions is a superset even for correlations
    // and cycle closures; no source-level join can discard a valid witness.
    let mut visited = std::collections::BTreeSet::new();
    for _ in 0..hops {
        let current = std::mem::take(&mut frontier);
        for endpoint in current {
            control(SourceEvent::Work)?;
            if visited.contains(&endpoint) {
                continue;
            }
            control(SourceEvent::ScratchEntry)?;
            visited.insert(endpoint);
            snapshot.adjacency_index().visit(
                &snapshot.blocks,
                endpoint,
                GlaDirection::Undirected,
                as_of,
                control,
                |entry, block, row, control| {
                    if let std::collections::btree_map::Entry::Vacant(slot) =
                        selected.entry(entry.eid)
                    {
                        control(SourceEvent::SnapshotRecord)?;
                        control(SourceEvent::ScratchEntry)?;
                        slot.insert((
                            (entry.eid, entry.src, entry.relation, entry.dst),
                            edge_properties_at(&snapshot.block_props, block, row),
                        ));
                        for endpoint in [entry.src, entry.dst] {
                            if !frontier.contains(&endpoint) {
                                control(SourceEvent::ScratchEntry)?;
                                frontier.insert(endpoint);
                            }
                        }
                    }
                    Ok(())
                },
            )?;
        }
    }
    Ok(Some(selected.into_values().collect()))
}

/// A bound closure's admitted edges and every vertex its slots can bind,
/// ascending and distinct (the order an ordered set iterates them).
type Closure<'a> = (Vec<BorrowedEdge<'a>>, Vec<VId>);

/// The VIds a bound root can take: served from the property index when one
/// root predicate can seek it, so a bound hub costs its candidates, not a
/// predicate test per vertex. Otherwise every visible vertex is tested, or,
/// with `indexed_only`, None leaves the caller's complete admission.
fn root_candidates<E>(
    snapshot: &Snapshot,
    predicates: &[fgdb_gql::algebra::VertexPredicate],
    as_of: CommitSeq,
    indexed_only: bool,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
) -> Result<Option<Vec<VId>>, E> {
    if let Some(roots) = indexed_roots(snapshot, predicates, as_of, control)? {
        return Ok(Some(roots));
    }
    if indexed_only {
        return Ok(None);
    }
    let mut roots = Vec::new();
    visit_vertices(&snapshot.patches, as_of, control, |row, control| {
        control(SourceEvent::Work)?;
        for predicate in predicates {
            for _ in 0..predicate.comparison_work_units() {
                control(SourceEvent::Work)?;
            }
        }
        if predicates
            .iter()
            .all(|p| p.matches(&row.labels, &row.props))
        {
            roots.push(row.vid);
        }
        Ok(())
    })?;
    Ok(Some(roots))
}

/// One step of a flat bound plan: the slot it extends, then the relation and
/// direction it follows from that slot's vertex. A quantified atom also
/// carries its hop bound (`None` for one Expand) and whether zero hops may
/// bind the endpoint to the source itself.
#[derive(Clone, Copy)]
pub(crate) struct BoundStep<'p> {
    pub(crate) source: usize,
    pub(crate) relation: &'p fgdb_gql::algebra::EdgeRelation,
    pub(crate) direction: fgdb_gql::algebra::GlaDirection,
    pub(crate) walk: Option<(bool, u32)>,
}

/// The steps after a plan's root that binds `width` slots (ScanEdges binds
/// two, ScanVertices one), when every slot is modeled: each Expand or
/// VarLengthExpand appends exactly one endpoint slot, and every other flat
/// operator here only filters, captures or projects the binding. Anything
/// that could bind a slot another way (or a step after a projection) returns
/// None, leaving the caller's superset or complete admission.
pub(crate) fn bound_edge_steps(
    operators: &[fgdb_gql::algebra::GlaOperator],
    width: usize,
) -> Option<Vec<BoundStep<'_>>> {
    use fgdb_gql::algebra::GlaOperator;
    let mut steps = Vec::new();
    let mut projected = false;
    for operator in operators {
        let (source, relation, direction, walk) = match operator {
            GlaOperator::Expand {
                source,
                relation,
                direction,
            } => (source, relation, direction, None),
            GlaOperator::VarLengthExpand {
                source,
                relation,
                direction,
                bounds,
                ..
            } => {
                let (minimum, maximum) = (bounds.minimum(), bounds.maximum());
                let walk = if minimum > maximum {
                    (false, 0)
                } else {
                    (minimum == 0, maximum)
                };
                (source, relation, direction, Some(walk))
            }
            GlaOperator::Empty
            | GlaOperator::Select { .. }
            | GlaOperator::VertexIdentity { .. }
            | GlaOperator::DifferentEdges { .. }
            | GlaOperator::CompareProperties { .. }
            | GlaOperator::SelectBoolean { .. }
            | GlaOperator::CapturePath { .. }
            | GlaOperator::SelectPathLength { .. }
            | GlaOperator::SelectPathNull { .. } => continue,
            GlaOperator::Project { .. }
            | GlaOperator::Distinct
            | GlaOperator::OrderByVertexId
            | GlaOperator::Limit { .. }
            | GlaOperator::ProjectBindings { .. }
            | GlaOperator::OrderByBindings
            | GlaOperator::ProjectValues { .. }
            | GlaOperator::OrderByValues
            | GlaOperator::OrderByValueColumns { .. } => {
                projected = true;
                continue;
            }
            _ => return None,
        };
        let source = usize::try_from(source.ordinal()).ok()?;
        if projected || source >= width + steps.len() {
            return None;
        }
        steps.push(BoundStep {
            source,
            relation,
            direction: *direction,
            walk,
        });
    }
    Some(steps)
}

/// The endpoint an adjacency entry reaches from `near` along `direction`.
fn far_endpoint(
    entry: &AdjacencyEntry,
    near: VId,
    direction: fgdb_gql::algebra::GlaDirection,
) -> VId {
    use fgdb_gql::algebra::GlaDirection;
    match direction {
        GlaDirection::Forward => entry.dst,
        GlaDirection::Reverse => entry.src,
        GlaDirection::Undirected if entry.src == near => entry.dst,
        GlaDirection::Undirected => entry.src,
    }
}

/// The hops a step can take: one for an Expand, its maximum for a walk.
fn step_hops(step: &BoundStep<'_>) -> u64 {
    step.walk.map_or(1, |(_, maximum)| u64::from(maximum))
}

/// Whether a closure that is about to visit `incidences` edges, with
/// `remaining` further hops after them, stays within `cap` admitted edges.
/// Later hops are projected at the caller's growth degree, so a reach that
/// would cover a large part of the graph stops at its frontier instead of
/// paying a per-vertex walk that a sequential scan beats. The projection
/// reads only incidence counts and is deterministic for one generation.
fn closure_fits(
    admitted: usize,
    incidences: usize,
    remaining: u64,
    growth: usize,
    cap: usize,
) -> bool {
    let mut total = admitted.saturating_add(incidences);
    if incidences == 0 || growth <= 1 {
        // No growth: every later level repeats this one (or nothing). An
        // unbounded walk has ~2^32 remaining hops; never iterate them.
        let later = usize::try_from(remaining).unwrap_or(usize::MAX);
        total = total.saturating_add(incidences.saturating_mul(later));
        return total <= cap;
    }
    // Growth of at least two saturates within 64 levels.
    let mut level = incidences;
    for _ in 0..remaining.min(64) {
        if total > cap {
            return false;
        }
        level = level.saturating_mul(growth);
        total = total.saturating_add(level);
    }
    total <= cap
}

#[cfg(test)]
mod closure_fits_tests {
    use super::closure_fits;

    #[test]
    fn unbounded_walks_project_without_iterating_their_hops() {
        let unbounded = u64::from(u32::MAX);
        // A frontier with no incidences admits nothing more, however far.
        assert!(closure_fits(10, 0, unbounded, 1, 100));
        assert!(closure_fits(10, 0, unbounded, 50, 100));
        // A linear chain repeats its frontier on every later hop.
        assert!(!closure_fits(0, 1, unbounded, 1, 100));
        assert!(closure_fits(0, 1, 99, 1, 100));
        assert!(!closure_fits(0, 1, 100, 1, 100));
        // Growth of two or more saturates long before 2^32 hops.
        assert!(!closure_fits(0, 1, unbounded, 2, usize::MAX - 1));
    }

    #[test]
    fn geometric_projection_counts_every_level() {
        // 3 + 6 + 12 = 21 within two later hops at growth 2.
        assert!(closure_fits(0, 3, 2, 2, 21));
        assert!(!closure_fits(0, 3, 2, 2, 20));
        assert!(closure_fits(5, 3, 0, 9, 8));
        assert!(!closure_fits(6, 3, 0, 9, 8));
    }
}

/// A per-slot edge closure for a bound root, with every vertex any slot can
/// bind. Each slot holds every vertex a binding can place there: the roots;
/// for an edge root, the far ends of root edges along the root relation and
/// direction; then for each Expand the far ends of its own relation and
/// direction from its source slot. A quantified step walks breadth-first to
/// its maximum along its relation and direction, admitting every edge it
/// leaves, and its slot holds every vertex reached (and the sources when zero
/// hops are allowed): every walk within the bound stays inside that walk.
/// Every binding's edge at a step leaves a vertex of that step's source slot,
/// so the closure contains it; a far end is recorded even when its edge was
/// already admitted from another vertex. Predicates, identities, path
/// restrictions and edge uniqueness only filter.
///
/// Before each level the projected closure (see [`closure_fits`]) must stay
/// within half the snapshot's edges, about where a sequential scan becomes
/// cheaper (fgdbd measurements: a closure costs 1.6-2.3x a scanned record),
/// or the closure must actually stay within a sixteenth of that: a walk the
/// projection overestimates still runs while what it admits is small, and a
/// large one stops after at most that much. Otherwise None leaves the caller's
/// complete admission. A citation graph's 13-hop reach from a 770-degree hub
/// projects past the whole graph but holds 1.3% of it (fgdb-61p1n).
fn slot_closure<'a, E>(
    snapshot: &'a Snapshot,
    as_of: CommitSeq,
    root: Option<(
        &fgdb_gql::algebra::EdgeRelation,
        fgdb_gql::algebra::GlaDirection,
        usize,
    )>,
    roots: Vec<VId>,
    steps: &[BoundStep<'_>],
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
) -> Result<Option<Closure<'a>>, E> {
    // Probed sets and maps, never iterated into an order: every frontier is
    // sorted before it is walked and the selected edges are sorted by EId
    // once, so visit order, admission order and every charge are those of
    // ordered sets.
    use fgdb_gql::id_hash::{IdMap, IdSet};
    let index = snapshot.adjacency_index();
    let edges = index.edge_count();
    let mean = (edges / snapshot.property_index().vertex_count().max(1)).max(1);
    let cap = (edges / 2).max(4096);
    let trial = (cap / 16).max(4096);
    let later = |from: usize| steps[from..].iter().map(step_hops).sum::<u64>();
    let probe = |frontier: &[VId],
                 direction: fgdb_gql::algebra::GlaDirection,
                 admitted: usize,
                 remaining: u64,
                 control: &mut dyn FnMut(SourceEvent) -> Result<(), E>|
     -> Result<Option<usize>, E> {
        let mut incidences = 0_usize;
        for &vertex in frontier {
            control(SourceEvent::Work)?;
            incidences = incidences.saturating_add(index.degree(vertex, direction));
        }
        // Later levels grow at most at this frontier's own mean degree, and
        // no faster than the snapshot's: a hub root projects at the snapshot
        // mean, and an unrelated dense component never inflates a sparse walk.
        let growth = (incidences / frontier.len().max(1)).clamp(1, mean);
        Ok((closure_fits(admitted, incidences, remaining, growth, cap)
            || admitted.saturating_add(incidences) <= trial)
            .then_some(incidences))
    };
    let width = if root.is_some() { 2 } else { 1 };
    // The admitted edges, each once, in admission order. The root lookup and
    // each step expand a vertex at most once, and a directed visit yields an
    // edge only from its own end. So when they all have one relation and one
    // direction, an edge is met again only from a vertex an earlier one
    // expanded, which admitted every matching edge of it then: such a visit
    // only records far ends. An undirected expansion, or expansions that
    // differ, can meet an edge again any other way, so those closures keep
    // the identities they admitted. Pushing instead of keeping every edge in
    // a map by identity was a sixth of a pokec three-hop reach, and the
    // identity set a fifth of a pokec two-hop (fgdb-61p1n).
    let mut selected: Vec<BorrowedEdge<'a>> = Vec::new();
    let mut expansions = root
        .map(|(relation, direction, _)| (relation, direction))
        .into_iter()
        .chain(steps.iter().map(|step| (step.relation, step.direction)));
    let uniform = expansions.next().is_none_or(|(relation, direction)| {
        direction != fgdb_gql::algebra::GlaDirection::Undirected
            && expansions.all(|other| other == (relation, direction))
    });
    let mut seen = (!uniform).then(IdSet::<EId>::default);
    // The vertices earlier expansions of a uniform closure expanded (a root
    // lookup's own roots included, should one repeat).
    let mut expanded_earlier =
        (uniform && (root.is_some() || steps.len() > 1)).then(IdSet::<VId>::default);
    let mut slots = vec![IdSet::<VId>::default(); width + steps.len()];
    // An edge an expansion meets is admitted unless it already was; then
    // its far end joins the expansion's slot, and then, for a walk, its
    // frontier. Each is one scratch entry when new, in that order.
    let select = |entry: &AdjacencyEntry,
                  block: usize,
                  row: usize,
                  selected: &mut Vec<BorrowedEdge<'a>>,
                  seen: &mut Option<IdSet<EId>>,
                  control: &mut dyn FnMut(SourceEvent) -> Result<(), E>|
     -> Result<(), E> {
        if seen.as_mut().is_none_or(|seen| seen.insert(entry.eid)) {
            // Its SnapshotRecord is charged when the closure commits.
            control(SourceEvent::ScratchEntry)?;
            selected.push((
                (entry.eid, entry.src, entry.relation, entry.dst),
                edge_properties_at(&snapshot.block_props, block, row),
            ));
        }
        Ok(())
    };
    // A walk keeps its slot and the vertices it expanded in one map of
    // marks, so each edge it crosses probes once, not once per set: half of
    // the probes that were a seventh of a pokec three-hop reach.
    const TARGET: u8 = 1;
    const EXPANDED: u8 = 2;
    // The roots were found (and are held) by the caller, uncharged there as
    // in the superset closure; this copy only lets a step expand from them.
    let root_slot = root.map_or(0, |(_, _, slot)| slot);
    slots[root_slot].extend(roots.iter().copied());
    if let Some((relation, lookup_direction, root_slot)) = root {
        if probe(&roots, lookup_direction, 0, later(0), control)?.is_none() {
            return Ok(None);
        }
        for root in roots {
            let target = &mut slots[1 - root_slot];
            let repeat = expanded_earlier
                .as_mut()
                .is_some_and(|earlier| !earlier.insert(root));
            index.visit(
                &snapshot.blocks,
                root,
                lookup_direction,
                as_of,
                control,
                |entry, block, row, control| {
                    if relation.matches(entry.relation) {
                        let far = far_endpoint(entry, root, lookup_direction);
                        if !repeat {
                            select(entry, block, row, &mut selected, &mut seen, control)?;
                        }
                        if target.insert(far) {
                            control(SourceEvent::ScratchEntry)?;
                        }
                    }
                    Ok(())
                },
            )?;
        }
    }
    for (at, step) in steps.iter().enumerate() {
        let mut near = slots[step.source].iter().copied().collect::<Vec<_>>();
        near.sort_unstable();
        let (zero, maximum) = step.walk.unwrap_or((false, 1));
        // An Expand's slot, or a walk's marks. A walk marks the vertices it
        // expanded too: one that returns to a vertex reuses the edges it
        // admitted when it first left it.
        let mut target = IdSet::default();
        let mut marks = IdMap::<VId, u8>::default();
        if step.walk.is_some() {
            for &vertex in &near {
                let mark = marks.entry(vertex).or_insert(0);
                control(SourceEvent::ScratchEntry)?;
                *mark |= EXPANDED;
                if zero && *mark & TARGET == 0 {
                    control(SourceEvent::ScratchEntry)?;
                    *mark |= TARGET;
                }
            }
        }
        let mut frontier = near;
        let mut depth = 0;
        while depth < maximum && !frontier.is_empty() {
            depth += 1;
            let remaining = u64::from(maximum - depth) + later(at + 1);
            let Some(incidences) = probe(
                &frontier,
                step.direction,
                selected.len(),
                remaining,
                control,
            )?
            else {
                return Ok(None);
            };
            // The level meets at most its frontier's incidences: room for
            // them up front, so neither the edges nor an Expand's endpoints
            // regrow as the level fills (a pokec two-hop's 410k).
            selected.reserve(incidences);
            if step.walk.is_none() {
                target.reserve(incidences);
            }
            let mut next = Vec::new();
            for vertex in frontier {
                control(SourceEvent::Work)?;
                // Every matching edge of a vertex an earlier step expanded
                // is already admitted.
                let repeat = expanded_earlier
                    .as_mut()
                    .is_some_and(|earlier| !earlier.insert(vertex));
                index.visit(
                    &snapshot.blocks,
                    vertex,
                    step.direction,
                    as_of,
                    control,
                    |entry, block, row, control| {
                        if step.relation.matches(entry.relation) {
                            let far = far_endpoint(entry, vertex, step.direction);
                            if !repeat {
                                select(entry, block, row, &mut selected, &mut seen, control)?;
                            }
                            if step.walk.is_none() {
                                if target.insert(far) {
                                    control(SourceEvent::ScratchEntry)?;
                                }
                            } else {
                                let mark = marks.entry(far).or_insert(0);
                                if *mark & TARGET == 0 {
                                    *mark |= TARGET;
                                    control(SourceEvent::ScratchEntry)?;
                                }
                                if *mark & EXPANDED == 0 {
                                    *mark |= EXPANDED;
                                    control(SourceEvent::ScratchEntry)?;
                                    next.push(far);
                                }
                            }
                        }
                        Ok(())
                    },
                )?;
            }
            frontier = next;
        }
        slots[width + at] = if step.walk.is_none() {
            target
        } else {
            marks
                .into_iter()
                .filter(|&(_, mark)| mark & TARGET != 0)
                .map(|(vertex, _)| vertex)
                .collect()
        };
    }
    // Records are charged once the closure commits, so a fallback after an
    // admitted level never counts records the tables do not hold: the budget
    // check and the reported snapshot_records agree. The walk's work and
    // scratch were real and stay charged.
    for _ in 0..selected.len() {
        control(SourceEvent::SnapshotRecord)?;
    }
    let mut reached: Vec<VId> = slots.into_iter().flatten().collect();
    fgdb_gql::id_sort::sort_by_leading_identity(&mut reached, |vid| vid.0, <[_]>::sort_unstable);
    reached.dedup();
    fgdb_gql::id_sort::sort_by_leading_identity(
        &mut selected,
        |((eid, ..), _)| eid.0,
        |edges| edges.sort_unstable_by_key(|((eid, ..), _)| *eid),
    );
    debug_assert!(
        selected.windows(2).all(|pair| pair[0].0.0 != pair[1].0.0),
        "a closure admitted an edge twice"
    );
    Ok(Some((selected, reached)))
}

/// The per-slot closure of a vertex-rooted flat plan (ScanVertices, root
/// predicates on slot 0 before any step, then Expand and VarLengthExpand
/// steps), with the vertices its slots can bind, so the caller hydrates only
/// those rows. A plan with no step, no root Select, or (with `indexed_only`)
/// an unseekable root returns None, leaving the caller's admission.
pub(crate) fn bound_vertex_closure<'a, E, Row>(
    snapshot: &'a Snapshot,
    logical: &fgdb_gql::algebra::GlaPlan<Row>,
    as_of: CommitSeq,
    indexed_only: bool,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
) -> Result<Option<Closure<'a>>, E> {
    use fgdb_gql::algebra::GlaOperator;
    let Some(GlaOperator::ScanVertices) = logical.operators().first() else {
        return Ok(None);
    };
    let prefix = &logical.operators()[1..];
    let Some(steps) = bound_edge_steps(prefix, 1).filter(|steps| !steps.is_empty()) else {
        return Ok(None);
    };
    let predicates = prefix
        .iter()
        .take_while(|op| {
            !matches!(
                op,
                GlaOperator::Expand { .. } | GlaOperator::VarLengthExpand { .. }
            )
        })
        .find_map(|op| match op {
            GlaOperator::Select { slot, predicates } if slot.ordinal() == 0 => Some(predicates),
            _ => None,
        });
    let Some(predicates) = predicates else {
        return Ok(None);
    };
    let Some(roots) = root_candidates(snapshot, predicates, as_of, indexed_only, control)? else {
        return Ok(None);
    };
    if let (&[source], Some(shortest)) = (roots.as_slice(), bound_shortest(prefix)) {
        let targets = root_candidates(snapshot, shortest.targets, as_of, true, control)?;
        if let Some(&[target]) = targets.as_deref()
            && source != target
        {
            return shortest_closure(snapshot, as_of, source, target, &shortest, control);
        }
    }
    slot_closure(snapshot, as_of, None, roots, &steps, control)
}

/// A vertex-rooted plan's one SHORTEST walk from the root (slot 0) to the
/// endpoint (slot 1) a Select names.
struct BoundShortest<'p> {
    relation: &'p fgdb_gql::algebra::EdgeRelation,
    direction: fgdb_gql::algebra::GlaDirection,
    maximum: u32,
    targets: &'p [fgdb_gql::algebra::VertexPredicate],
}

/// The plan's SHORTEST walk, when it is the only expansion: ANY or ALL
/// SHORTEST, directed, with a lower bound of at most one, and a Select on
/// its endpoint. The caller's bound_edge_steps has checked that every other
/// operator only filters, captures or projects.
fn bound_shortest(prefix: &[fgdb_gql::algebra::GlaOperator]) -> Option<BoundShortest<'_>> {
    use fgdb_gql::algebra::{GlaDirection, GlaOperator, GraphWalkSearch};
    let mut walks = prefix.iter().filter(|op| {
        matches!(
            op,
            GlaOperator::Expand { .. } | GlaOperator::VarLengthExpand { .. }
        )
    });
    let Some(GlaOperator::VarLengthExpand {
        source,
        relation,
        direction,
        bounds,
        search,
        edge_predicates,
    }) = walks.next()
    else {
        return None;
    };
    if walks.next().is_some()
        // The two-frontier source shortcut searches topology alone. A rejected
        // short edge cannot hide a longer qualifying path from the evaluator:
        // retain the ordinary bounded closure until this source also applies
        // every per-hop property predicate during its search.
        || !edge_predicates.is_empty()
        || source.ordinal() != 0
        || bounds.minimum() > 1
        || bounds.minimum() > bounds.maximum()
        || *direction == GlaDirection::Undirected
        || !matches!(
            search,
            GraphWalkSearch::AnyShortest | GraphWalkSearch::AllShortest
        )
    {
        return None;
    }
    let targets = prefix.iter().find_map(|op| match op {
        GlaOperator::Select { slot, predicates } if slot.ordinal() == 1 => Some(predicates),
        _ => None,
    })?;
    Some(BoundShortest {
        relation,
        direction: *direction,
        maximum: bounds.maximum(),
        targets,
    })
}

/// The closure of a SHORTEST walk between one bound source and one bound
/// target (fgdb-61p1n): breadth-first from both ends, a whole level at a
/// time on the side whose frontier has fewer incidences, until the levels
/// meet. A gauntlet target is the vertex farthest from its hub, so the
/// source's own closure held nearly everything the source reaches: a pokec
/// SHORTEST took 7.1 s, and takes 38 ms this way.
///
/// It admits every edge either search crossed: the out-edges of the forward
/// levels it expanded and the in-edges of the backward ones. Say the
/// searches first meet once the forward one has reached level a and the
/// backward one level b. Before that last level their reached sets were
/// disjoint, so no walk is shorter than a + b (a shorter one has a vertex
/// both had reached), and a + b is the shortest length. On a shortest walk
/// the vertex at position i is i hops from the source and a + b - i from
/// the target. So each of its first a edges leaves a vertex the forward
/// search expanded, and each later edge enters one the backward search
/// expanded: every shortest walk lies in the closure, and none shorter can,
/// since the closure holds only real edges. A SHORTEST over it finds the
/// same walks to the target, and ANY chooses the same one; the
/// bound_shortest_closure law compares both against the source's closure.
/// Other endpoints may get other walks, but the target's Select drops them.
/// When the searches cannot meet within the bound there is no walk, and the
/// closure holds the two endpoints only. A search that grows past the
/// closure cap leaves the caller's complete admission, as slot_closure does.
fn shortest_closure<'a, E>(
    snapshot: &'a Snapshot,
    as_of: CommitSeq,
    source: VId,
    target: VId,
    shortest: &BoundShortest<'_>,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
) -> Result<Option<Closure<'a>>, E> {
    use fgdb_gql::algebra::GlaDirection;
    use fgdb_gql::id_hash::IdSet;
    let backward = match shortest.direction {
        GlaDirection::Forward => GlaDirection::Reverse,
        GlaDirection::Reverse => GlaDirection::Forward,
        GlaDirection::Undirected => return Ok(None),
    };
    let index = snapshot.adjacency_index();
    let cap = (index.edge_count() / 2).max(4096);
    let mut selected: Vec<BorrowedEdge<'a>> = Vec::new();
    let mut seen = IdSet::<EId>::default();
    // [forward, backward]: each side's direction, reached vertices and
    // newest level.
    let directions = [shortest.direction, backward];
    let mut reached = [IdSet::<VId>::default(), IdSet::<VId>::default()];
    reached[0].insert(source);
    reached[1].insert(target);
    let mut frontiers = [vec![source], vec![target]];
    // Each frontier's incidences, which bound the edges its level can admit.
    let mut incidences = [0_usize; 2];
    let sum = |frontier: &[VId],
               direction: GlaDirection,
               control: &mut dyn FnMut(SourceEvent) -> Result<(), E>|
     -> Result<usize, E> {
        let mut total = 0_usize;
        for &vertex in frontier {
            control(SourceEvent::Work)?;
            total = total.saturating_add(index.degree(vertex, direction));
        }
        Ok(total)
    };
    for side in 0..2 {
        incidences[side] = sum(&frontiers[side], directions[side], control)?;
    }
    let mut depth = 0_u32;
    let met = loop {
        if frontiers[0].is_empty() || frontiers[1].is_empty() || depth >= shortest.maximum {
            break false;
        }
        let side = usize::from(incidences[1] < incidences[0]);
        if selected.len().saturating_add(incidences[side]) > cap {
            return Ok(None);
        }
        let mut frontier = std::mem::take(&mut frontiers[side]);
        frontier.sort_unstable();
        let mut next = Vec::new();
        for vertex in frontier {
            control(SourceEvent::Work)?;
            index.visit(
                &snapshot.blocks,
                vertex,
                directions[side],
                as_of,
                control,
                |entry, block, row, control| {
                    if shortest.relation.matches(entry.relation) {
                        if seen.insert(entry.eid) {
                            // Its SnapshotRecord is charged when the closure
                            // commits.
                            control(SourceEvent::ScratchEntry)?;
                            selected.push((
                                (entry.eid, entry.src, entry.relation, entry.dst),
                                edge_properties_at(&snapshot.block_props, block, row),
                            ));
                        }
                        let far = far_endpoint(entry, vertex, directions[side]);
                        if reached[side].insert(far) {
                            control(SourceEvent::ScratchEntry)?;
                            next.push(far);
                        }
                    }
                    Ok(())
                },
            )?;
        }
        depth += 1;
        let other = &reached[1 - side];
        if next.iter().any(|vertex| other.contains(vertex)) {
            break true;
        }
        incidences[side] = sum(&next, directions[side], control)?;
        frontiers[side] = next;
    };
    if !met {
        selected.clear();
    }
    // Records are charged once the closure commits, as in slot_closure.
    for _ in 0..selected.len() {
        control(SourceEvent::SnapshotRecord)?;
    }
    let mut vertices = std::collections::BTreeSet::from([source, target]);
    for &((_, src, _, dst), _) in &selected {
        vertices.insert(src);
        vertices.insert(dst);
    }
    fgdb_gql::id_sort::sort_by_leading_identity(
        &mut selected,
        |((eid, ..), _)| eid.0,
        |edges| edges.sort_unstable_by_key(|((eid, ..), _)| *eid),
    );
    Ok(Some((selected, vertices.into_iter().collect())))
}

/// The VIds of the visible vertices satisfying every root predicate, served
/// from the property index when one predicate can seek it: a numeric
/// comparison (both numeric kinds) or a non-null equality. None leaves the
/// caller's predicate scan over every vertex.
pub(crate) fn indexed_roots<E>(
    snapshot: &Snapshot,
    predicates: &[fgdb_gql::algebra::VertexPredicate],
    as_of: CommitSeq,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
) -> Result<Option<Vec<VId>>, E> {
    use fgdb_gql::algebra::{IntegerComparison, VertexPredicate};
    // A primitive conjunct comparing with NULL can never select a root,
    // including one whose property is absent or itself NULL. Callers retain
    // their normal membership witnesses and still evaluate the original plan.
    if predicates.iter().any(|predicate| {
        matches!(predicate, VertexPredicate::ScalarProperty { predicate, .. }
            if matches!(predicate.value(), CanonicalScalar::Null))
    }) {
        control(SourceEvent::Work)?;
        return Ok(Some(Vec::new()));
    }
    // A probed root is not an admitted record: the predicate scan this
    // replaces charged root selection as work only, and every candidate here
    // still charges work, so the budget governs the probe.
    let control = &mut |event| match event {
        SourceEvent::SnapshotRecord => Ok(()),
        other => control(other),
    };
    if let Some((rows, _)) = numeric::bound_rows(snapshot, || predicates.iter(), as_of, control)? {
        return Ok(Some(rows.into_iter().map(|row| row.vid).collect()));
    }
    let Some((key, value)) = predicates.iter().find_map(|predicate| match predicate {
        VertexPredicate::ScalarProperty { key, predicate }
            if predicate.comparison() == IntegerComparison::Equal
                && !matches!(predicate.value(), CanonicalScalar::Null) =>
        {
            Some((*key, predicate.value()))
        }
        _ => None,
    }) else {
        return Ok(None);
    };
    let mut roots = Vec::new();
    for vid in snapshot.property_index().lookup(key, value) {
        control(SourceEvent::Work)?;
        if let Some(row) =
            snapshot
                .property_index()
                .visible_row(&snapshot.patches, *vid, as_of, control)?
            && predicates
                .iter()
                .all(|predicate| predicate.matches(&row.labels, &row.props))
        {
            roots.push(row.vid);
        }
    }
    Ok(Some(roots))
}

/// For an edge-rooted plan whose row-reading slots are all endpoints of the
/// root edge (slots 0 and 1): the root relation and whether the source and
/// the destination of a root-relation edge fill such a slot. `None` when a
/// slot bound by an expansion reads its row, or the read slots cannot be
/// stated.
fn root_endpoint_roles<Row>(
    logical: &fgdb_gql::algebra::GlaPlan<Row>,
) -> Option<(fgdb_gql::algebra::EdgeRelation, bool, bool)> {
    use fgdb_gql::algebra::{GlaDirection, GlaOperator};
    let Some(GlaOperator::ScanEdges {
        relation,
        direction,
    }) = logical.operators().first()
    else {
        return None;
    };
    let slots = logical.vertex_value_slots()?;
    if slots.iter().any(|slot| *slot > 1) {
        return None;
    }
    let (first, second) = (slots.contains(&0), slots.contains(&1));
    let (source, destination) = match direction {
        GlaDirection::Forward => (first, second),
        GlaDirection::Reverse => (second, first),
        GlaDirection::Undirected => (first || second, first || second),
    };
    Some((*relation, source, destination))
}

/// The roots whose `key` property may equal one of `values` (fgdb-2npty):
/// the union of their exact property postings, a numeric value also seeking
/// its exact peer in the other canonical numeric domain, as IN membership
/// does. Historical postings are only candidates; admission at `as_of`
/// picks the visible rows and the join rechecks the equality, so this is a
/// superset of the roots that can join. Ascending and distinct.
pub(crate) fn property_seed_roots<E>(
    snapshot: &Snapshot,
    key: PropertyKeyId,
    values: &[CanonicalScalar],
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
) -> Result<Vec<VId>, E> {
    let mut roots = std::collections::BTreeSet::new();
    visit_property_seed_candidates(snapshot, key, values, control, |vid, _, control| {
        if !roots.contains(&vid) {
            control(SourceEvent::ScratchEntry)?;
            roots.insert(vid);
        }
        Ok(())
    })?;
    Ok(roots.into_iter().collect())
}

/// Visit the historical postings without retaining a candidate union. Scoped
/// sources use a poll-only physical control and admit each current winner
/// before retaining it, so hidden candidates and stale versions cannot change
/// their observable work or scratch allowance. `value` is the original query
/// operand, including when its exact numeric peer supplied the posting.
pub(crate) fn visit_property_seed_candidates<E, C>(
    snapshot: &Snapshot,
    key: PropertyKeyId,
    values: &[CanonicalScalar],
    control: &mut C,
    mut visit: impl FnMut(VId, &CanonicalScalar, &mut C) -> Result<(), E>,
) -> Result<(), E>
where
    C: FnMut(SourceEvent) -> Result<(), E>,
{
    for value in values {
        control(SourceEvent::Work)?;
        let peers = match value {
            CanonicalScalar::Null => continue,
            CanonicalScalar::Int(_) | CanonicalScalar::Float(_) => {
                numeric::equality_peers(value).map(|peer| peer.map(Cow::Owned))
            }
            value => [Some(Cow::Borrowed(value)), None],
        };
        for peer in peers.into_iter().flatten() {
            control(SourceEvent::Work)?;
            for vid in snapshot.property_index().lookup(key, peer.as_ref()) {
                control(SourceEvent::Work)?;
                visit(*vid, value, control)?;
            }
        }
    }
    Ok(())
}

/// A plan restricted to the slot-0 identities a leading bag carries
/// (fgdb-2acff). A vertex plan reading no edges admits each seed by one
/// point lookup charged as one record, as a bound closure charges each
/// reached vertex; a seed without a visible row adds no row. A vertex plan
/// whose other bindings are flat steps from the root admits the seeds'
/// per-slot closure, and an edge-rooted plan visits the seeds' adjacency
/// through bound_edges. Any other shape returns None before charging
/// anything, and the caller keeps the ordinary admission. The rows are the
/// complete plan's rows for those roots: every selection still runs.
pub(super) fn admit_seeded<'a, E, Row>(
    snapshot: &'a Snapshot,
    logical: &fgdb_gql::algebra::GlaPlan<Row>,
    as_of: CommitSeq,
    seeds: &[VId],
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
) -> Result<Option<BorrowedTables<'a>>, E> {
    use fgdb_gql::algebra::GlaOperator;
    if logical.scans_edges() {
        // An edge-rooted plan whose slot 0 the seeds bind visits only the
        // seeds' adjacency, as a predicate-bound root does in bound_edges.
        if !matches!(
            logical.operators().first(),
            Some(GlaOperator::ScanEdges { .. })
        ) {
            return Ok(None);
        }
        return admit_edge_rooted(snapshot, logical, as_of, Some(seeds), control).map(Some);
    }
    let Some((GlaOperator::ScanVertices, rest)) = logical.operators().split_first() else {
        return Ok(None);
    };
    if logical.reads_edges() {
        // Seeded roots followed by flat steps admit their per-slot closure,
        // exactly as an indexed root does in bound_vertex_closure, with the
        // same fallback when the walk would outgrow a scan.
        let Some(steps) = bound_edge_steps(rest, 1).filter(|steps| !steps.is_empty()) else {
            return Ok(None);
        };
        let Some((edges, reached)) =
            slot_closure(snapshot, as_of, None, seeds.to_vec(), &steps, control)?
        else {
            return Ok(None);
        };
        let mut vertices = Vec::new();
        for &vid in &reached {
            control(SourceEvent::SnapshotRecord)?;
            if let Some(row) = find_vertex(snapshot, vid, as_of, control)? {
                control(SourceEvent::ScratchEntry)?;
                vertices.push(row);
            }
        }
        return Ok(Some(BorrowedTables {
            snapshot_records: reached.len() as u64 + edges.len() as u64,
            vertices,
            edges,
        }));
    }
    if !rest.iter().all(|operator| match operator {
        GlaOperator::Select { slot, .. } => slot.ordinal() == 0,
        GlaOperator::Project { .. }
        | GlaOperator::ProjectValues { .. }
        | GlaOperator::Distinct
        | GlaOperator::OrderByVertexId
        | GlaOperator::OrderByValues
        | GlaOperator::OrderByValueColumns { .. }
        | GlaOperator::Limit { .. } => true,
        _ => false,
    }) {
        return Ok(None);
    }
    let mut vertices = Vec::new();
    for &vid in seeds {
        control(SourceEvent::SnapshotRecord)?;
        if let Some(row) = find_vertex(snapshot, vid, as_of, control)? {
            control(SourceEvent::ScratchEntry)?;
            vertices.push(row);
        }
    }
    Ok(Some(BorrowedTables {
        snapshot_records: seeds.len() as u64,
        vertices,
        edges: Vec::new(),
    }))
}

/// Source selection is shared by scalar and tuple plans. Output columns do
/// not change what snapshot generation or topology is admitted.
pub(super) fn admit<'a, E, Row>(
    snapshot: &'a Snapshot,
    logical: &fgdb_gql::algebra::GlaPlan<Row>,
    as_of: CommitSeq,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
) -> Result<BorrowedTables<'a>, E> {
    if !logical.scans_edges() && logical.reads_edges() {
        // A bound root followed by flat steps (a quantified reach from one
        // vertex, a vertex-first chain) admits its per-slot closure and only
        // the rows its slots can bind, not every vertex and edge.
        if let Some((edges, reached)) =
            bound_vertex_closure(snapshot, logical, as_of, false, control)?
        {
            // Each candidate row is an admitted vertex record, as in a scan.
            let mut vertices = Vec::new();
            for &vid in &reached {
                control(SourceEvent::SnapshotRecord)?;
                if let Some(row) = find_vertex(snapshot, vid, as_of, control)? {
                    control(SourceEvent::ScratchEntry)?;
                    vertices.push(row);
                }
            }
            return Ok(BorrowedTables {
                snapshot_records: reached.len() as u64 + edges.len() as u64,
                vertices,
                edges,
            });
        }
    }
    if !logical.scans_edges() {
        // Equality-bound vertex scans serve from the per-generation index;
        // every other node shape keeps the O(|V|) scan verbatim.
        let served = if PROPERTY_INDEX_SERVING {
            bound_vertices(snapshot, logical, as_of, control)?
        } else {
            None
        };
        let (vertices, vertex_records) = match served {
            Some(admitted) => admitted,
            None => {
                let vertices = scan_vertices(&snapshot.patches, as_of, control)?;
                let count = vertices.len() as u64;
                (vertices, count)
            }
        };
        // A node-root semijoin needs both base tables. Keep isolated outer
        // vertices, admit topology once, and charge every base record to the
        // same allowance. Probe execution never rereads either source table.
        let edges = if logical.reads_edges() {
            scan_edges(&snapshot.blocks, &snapshot.block_props, as_of, control)?
        } else {
            Vec::new()
        };
        return Ok(BorrowedTables {
            snapshot_records: vertex_records + edges.len() as u64,
            vertices,
            edges,
        });
    }
    admit_edge_rooted(snapshot, logical, as_of, None, control)
}

/// The admission of an edge-scanning plan: its bound or scanned edges, then
/// the vertex rows it reads. `seeds` bind slot 0 by identity (fgdb-2acff);
/// a shape bound_edges cannot serve from them scans every edge instead.
fn admit_edge_rooted<'a, E, Row>(
    snapshot: &'a Snapshot,
    logical: &fgdb_gql::algebra::GlaPlan<Row>,
    as_of: CommitSeq,
    seeds: Option<&[VId]>,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
) -> Result<BorrowedTables<'a>, E> {
    use fgdb_gql::algebra::GlaOperator;
    let edges = match bound_edges(snapshot, logical, as_of, false, seeds, control)? {
        Some(edges) => edges,
        None => scan_edges(&snapshot.blocks, &snapshot.block_props, as_of, control)?,
    };
    let mut vertices = Vec::new();
    let mut vertex_records = 0;
    // A nested vertex scan needs the full domain, including isolated vertices.
    // Endpoint hydration alone is insufficient even for identity-only output.
    if logical
        .operators()
        .iter()
        .any(|operator| matches!(operator, GlaOperator::ScanVertices))
    {
        vertices = scan_vertices(&snapshot.patches, as_of, control)?;
        vertex_records = vertices.len() as u64;
    } else if logical.needs_vertex_values() {
        // Projection-only properties need admitted rows even with no WHERE.
        // When every slot whose row is read is an endpoint of the root edge,
        // only those endpoints of root-relation edges are hydrated: a
        // one-hop count from a bound hub reads one row, not one per neighbour.
        let roles = root_endpoint_roles(logical);
        let mut candidates = std::collections::BTreeSet::new();
        for &((_, src, relation, dst), _) in &edges {
            control(SourceEvent::Work)?;
            let requested = logical.operators().iter().any(|operator| match operator {
                GlaOperator::ScanEdges {
                    relation: required, ..
                }
                | GlaOperator::Expand {
                    relation: required, ..
                }
                | GlaOperator::VarLengthExpand {
                    relation: required, ..
                } => required.matches(relation),
                _ => false,
            });
            if !requested {
                continue;
            }
            let wanted = match roles {
                Some((root, source_read, destination_read)) => {
                    if !root.matches(relation) {
                        continue;
                    }
                    [(src, source_read), (dst, destination_read)]
                }
                None => [(src, true), (dst, true)],
            };
            for (vid, read) in wanted {
                if read && !candidates.contains(&vid) {
                    control(SourceEvent::ScratchEntry)?;
                    candidates.insert(vid);
                }
            }
        }
        for vid in candidates {
            if let Some(row) = find_vertex(snapshot, vid, as_of, control)? {
                control(SourceEvent::ScratchEntry)?;
                vertices.push(row);
            }
        }
    }
    Ok(BorrowedTables {
        snapshot_records: vertex_records + edges.len() as u64,
        vertices,
        edges,
    })
}
impl BorrowedTables<'_> {
    pub(super) fn edge_property(
        &self,
        eid: EId,
        key: PropertyKeyId,
    ) -> Option<&CanonicalPropertyValue> {
        let at = self
            .edges
            .binary_search_by_key(&eid, |(edge, _)| edge.0)
            .ok()?;
        let props = self.edges[at].1;
        props
            .binary_search_by_key(&key, |(key, _)| *key)
            .ok()
            .map(|at| &props[at].1)
    }
    pub(super) fn property(&self, vid: VId, key: PropertyKeyId) -> Option<&CanonicalPropertyValue> {
        let row = self.vertices[self
            .vertices
            .binary_search_by_key(&vid, |row| row.vid)
            .ok()?];
        row.props
            .binary_search_by_key(&key, |(key, _)| *key)
            .ok()
            .map(|at| &row.props[at].1)
    }
    pub(super) fn matches(
        &self,
        vid: VId,
        predicates: &[fgdb_gql::algebra::VertexPredicate],
    ) -> bool {
        self.vertices
            .binary_search_by_key(&vid, |row| row.vid)
            .ok()
            .is_some_and(|at| {
                let row = self.vertices[at];
                predicates
                    .iter()
                    .all(|predicate| predicate.matches(&row.labels, &row.props))
            })
    }
}

/// Execute a bound `FOR SYSTEM_TIME AS OF SEQ ...` query through the same
/// historical snapshot admission path as the explicit `_at` API. The temporal
/// text layer selects only the sequence; it does not create another reader,
/// authorization boundary, budget meter or result contract.
impl<V: asupersync::fs::Vfs + Clone> crate::Database<V> {
    pub fn execute_temporal_graph_text_governed(
        &self,
        cx: &fgdb_types::QueryCx,
        query: &fgdb_gql::BoundTemporalGraphQuery,
        policy: fgdb_gql::GqlQueryPolicy,
    ) -> Result<
        fgdb_gql::GqlQueryExecution<fgdb_gql::algebra::GraphValueRow>,
        fgdb_gql::GqlQueryError<crate::GqlError, Box<asupersync::error::Error>>,
    > {
        self.execute_graph_pattern_governed_at(cx, query.pattern(), query.as_of(), policy)
    }
}

impl crate::EmbeddedReadView {
    pub fn execute_temporal_graph_text_governed(
        &self,
        cx: &fgdb_types::QueryCx,
        query: &fgdb_gql::BoundTemporalGraphQuery,
        policy: fgdb_gql::GqlQueryPolicy,
    ) -> Result<
        fgdb_gql::GqlQueryExecution<fgdb_gql::algebra::GraphValueRow>,
        fgdb_gql::GqlQueryError<crate::GqlError, Box<asupersync::error::Error>>,
    > {
        self.execute_graph_pattern_governed_at(cx, query.pattern(), query.as_of(), policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgdb_delta_types::{LabelId, PropertyKeyId};
    use fgdb_types::CanonicalScalar;

    #[test]
    fn nested_scans_and_scopes_never_use_a_root_only_edge_closure() {
        use fgdb_gql::algebra::{GlaDirection, GlaOperator};

        for operator in [
            GlaOperator::ScanVertices,
            GlaOperator::ScanEdges {
                relation: fgdb_gql::algebra::EdgeRelation::One(RelationId(2)),
                direction: GlaDirection::Forward,
            },
            GlaOperator::Probe {
                group: 1,
                end: 3,
                anti: false,
            },
            GlaOperator::Probe {
                group: 1,
                end: 3,
                anti: true,
            },
            GlaOperator::ProbeEnd { group: 1 },
            GlaOperator::Optional {
                group: 1,
                end: 3,
                slots: 2,
            },
            GlaOperator::OptionalEnd { group: 1 },
        ] {
            assert_eq!(bound_edge_hops(std::slice::from_ref(&operator)), None);
            assert_eq!(
                bound_edge_hops(&[
                    GlaOperator::Distinct,
                    operator,
                    GlaOperator::Limit {
                        offset: 0,
                        count: Some(1),
                    },
                ]),
                None
            );
        }
    }

    #[test]
    fn terminal_projection_operations_preserve_the_one_hop_fast_path() {
        use fgdb_gql::algebra::GlaOperator;

        assert_eq!(bound_edge_hops(&[]), Some(0));
        assert_eq!(
            bound_edge_hops(&[
                GlaOperator::Distinct,
                GlaOperator::OrderByVertexId,
                GlaOperator::Limit {
                    offset: 2,
                    count: Some(3),
                },
            ]),
            Some(0)
        );
    }

    fn row(id: u128, created: u64, retired: Option<u64>, value: i64) -> VertexRow {
        VertexRow {
            vid: VId(id),
            birth_ordinal: id as u64,
            created_at: CommitSeq(created),
            retired_at: retired.map(CommitSeq),
            labels: vec![LabelId(1)],
            props: vec![(PropertyKeyId(1), CanonicalScalar::Int(value).into())],
        }
    }
    fn patch(rows: &[VertexRow]) -> VertexPatchRows {
        let bytes = fgdb_strata::vertex::encode_patch(rows).unwrap();
        fgdb_strata::vertex::decode_patch(&bytes).unwrap()
    }
    #[test]
    fn borrowed_vertex_scan_and_lookup_match_the_independent_storage_merge() {
        let high = (1_u128 << 100) + 3;
        let patches = vec![
            patch(&[row(1, 1, None, 1), row(high, 1, None, 8)]),
            patch(&[row(1, 1, Some(2), 1), row(1, 2, None, 2)]),
            patch(&[row(1, 2, Some(4), 2), row(2, 3, None, 3)]),
            patch(&[row(high, 1, Some(5), 8)]),
        ];
        let index = PropertyEqualityIndex::build(&patches);
        for at in 0..=6 {
            let expected = fgdb_strata::vertex::merge_all_vertices(&patches, CommitSeq(at));
            let actual = scan_vertices(&patches, CommitSeq(at), &mut |_| Ok::<_, ()>(())).unwrap();
            assert_eq!(actual, expected.iter().collect::<Vec<_>>());
            for vid in [VId(1), VId(2), VId(99), VId(high)] {
                let actual = index
                    .visible_row(&patches, vid, CommitSeq(at), &mut |_| Ok::<_, ()>(()))
                    .unwrap();
                let expected = fgdb_strata::vertex::merge_vertex(&patches, vid, CommitSeq(at));
                assert_eq!(actual, expected.as_ref());
            }
            assert!(actual.iter().all(|found| {
                patches
                    .iter()
                    .any(|patch| patch.iter().any(|original| std::ptr::eq(*found, original)))
            }));
        }
    }

    #[test]
    fn vertex_point_lookup_skips_unrelated_history_and_refuses_at_every_search_step() {
        let mut patches = vec![patch(&[row(1, 1, None, 7), row(2, 1, None, 8)])];
        let initial = PropertyEqualityIndex::build(&patches);
        let mut early_work = 0;
        assert_eq!(
            initial
                .visible_row(&patches, VId(1), CommitSeq(1), &mut |event| {
                    assert_eq!(event, SourceEvent::Work);
                    early_work += 1;
                    Ok::<_, ()>(())
                })
                .unwrap(),
            Some(&patches[0][0])
        );
        // Only vertex 2 changes. Vertex 1's lookup must never walk these
        // patches, even though its requested sequence is beyond all of them.
        for seq in 2..=1_024 {
            patches.push(patch(&[
                row(2, seq - 1, Some(seq), seq as i64 + 6),
                row(2, seq, None, seq as i64 + 7),
            ]));
        }
        patches.push(patch(&[row(2, 1_024, Some(1_025), 1_031)]));
        let index = initial.extend(&patches, 1);
        let mut late_work = 0;
        let found = index
            .visible_row(&patches, VId(1), CommitSeq(1_025), &mut |event| {
                assert_eq!(event, SourceEvent::Work);
                late_work += 1;
                Ok::<_, ()>(())
            })
            .unwrap();
        assert_eq!(found, Some(&patches[0][0]));
        assert!(core::ptr::eq(found.unwrap(), &patches[0][0]));
        assert_eq!(late_work, early_work, "unrelated histories were inspected");
        assert!(late_work >= 3, "both search paths must be charged");

        for (vid, as_of) in [
            (VId(1), CommitSeq(1_025)),
            (VId(2), CommitSeq(511)),
            (VId(2), CommitSeq(1_025)),
            (VId(1), CommitSeq::ORIGIN),
            (VId(3), CommitSeq(1_025)),
        ] {
            let run = |stop| {
                let mut seen = 0;
                let result = index.visible_row(&patches, vid, as_of, &mut |event| {
                    assert_eq!(event, SourceEvent::Work);
                    seen += 1;
                    if seen == stop { Err(stop) } else { Ok(()) }
                });
                (result, seen)
            };
            let (result, total) = run(usize::MAX);
            let expected = fgdb_strata::vertex::merge_vertex(&patches, vid, as_of);
            assert_eq!(result.unwrap(), expected.as_ref(), "{vid:?} at {as_of:?}");
            assert!(
                total > 0,
                "a missing row still crosses the control boundary"
            );
            for stop in 1..=total {
                assert_eq!(run(stop), (Err(stop), stop));
            }
        }
        assert_eq!(
            PropertyEqualityIndex::build(&[]).visible_row(
                &[],
                VId(0),
                CommitSeq::ORIGIN,
                &mut |_| Err(7),
            ),
            Err(7)
        );
    }
    fn edge(id: u128, created: u64, retired: Option<u64>) -> AdjacencyEntry {
        AdjacencyEntry {
            src: VId(1),
            relation: RelationId(1),
            dst: VId(2),
            eid: EId(id),
            created_at: CommitSeq(created),
            retired_at: retired.map(CommitSeq),
        }
    }
    #[test]
    fn edge_candidates_preserve_parallel_ids_and_retirements_without_properties() {
        let blocks = vec![
            vec![edge(1, 1, None), edge(2, 1, None)],
            vec![edge(1, 1, Some(2)), edge(1, 2, None)],
            vec![edge(1, 2, Some(3))],
        ];
        let props = vec![None; blocks.len()];
        for at in 0..=4 {
            let expected =
                fgdb_strata::root::merge_all_edges_with_props(&blocks, &props, CommitSeq(at))
                    .unwrap()
                    .into_iter()
                    .map(|(entry, _)| (entry.eid, entry.src, entry.relation, entry.dst))
                    .collect::<Vec<_>>();
            let actual =
                scan_edges(&blocks, &props, CommitSeq(at), &mut |_| Ok::<_, ()>(())).unwrap();
            assert_eq!(
                actual.into_iter().map(|(edge, _)| edge).collect::<Vec<_>>(),
                expected
            );
        }
        let mut allocations = 0;
        scan_edges(&blocks, &props, CommitSeq(3), &mut |event| {
            allocations += usize::from(event == SourceEvent::ScratchEntry);
            Ok::<_, ()>(())
        })
        .unwrap();
        assert_eq!(
            allocations, 3,
            "two EId candidates plus one visible triple, not one per version"
        );
    }
    #[test]
    fn shared_edge_generations_keep_exact_historical_coordinates_and_property_borrows() {
        use fgdb_strata::edge_props::BlockProps;

        let old_value = CanonicalPropertyValue::from(
            CanonicalScalar::ucs_basic_text(&"carried".repeat(1024)).unwrap(),
        );
        let block: Arc<[AdjacencyEntry]> =
            vec![edge(1, 1, None), edge(2, 1, None), edge(3, 1, None)].into();
        let sidecar = Arc::new(BlockProps {
            locators: vec![1, 0, 2],
            rows: vec![
                vec![(PropertyKeyId(1), old_value.clone())],
                vec![(PropertyKeyId(1), CanonicalScalar::Int(30).into())],
            ],
        });
        let pinned_blocks = vec![Arc::clone(&block)];
        let pinned_props = vec![Some(Arc::clone(&sidecar))];
        let pinned_index = AdjacencyIndex::build(&pinned_blocks);
        let mut blocks = pinned_blocks.clone();
        let mut props = pinned_props.clone();
        blocks.push(vec![edge(1, 1, Some(3)), edge(1, 3, None)].into());
        props.push(Some(Arc::new(BlockProps {
            locators: vec![1, 2],
            rows: vec![
                vec![(PropertyKeyId(1), old_value.clone())],
                vec![(PropertyKeyId(1), CanonicalScalar::Int(13).into())],
            ],
        })));
        blocks.push(vec![edge(2, 1, Some(4))].into());
        props.push(None);
        blocks.push(vec![edge(4, 5, None)].into());
        props.push(Some(Arc::new(BlockProps {
            locators: vec![1],
            rows: vec![vec![(PropertyKeyId(1), CanonicalScalar::Int(40).into())]],
        })));
        let index = pinned_index.extend(&blocks, pinned_blocks.len());
        assert!(index.equivalent(&AdjacencyIndex::build(&blocks)));
        assert!(Arc::ptr_eq(&pinned_blocks[0], &blocks[0]));
        assert!(Arc::ptr_eq(
            pinned_props[0].as_ref().unwrap(),
            props[0].as_ref().unwrap()
        ));
        let block_owners = Arc::strong_count(&block);
        let sidecar_owners = Arc::strong_count(&sidecar);

        for at in 0..=6 {
            let cut = CommitSeq(at);
            let actual = scan_edges(&blocks, &props, cut, &mut |_| Ok::<_, ()>(())).unwrap();
            let mut expected = Vec::new();
            if at >= 1 {
                expected.push((
                    EId(1),
                    vec![(
                        PropertyKeyId(1),
                        if at < 3 {
                            old_value.clone()
                        } else {
                            CanonicalScalar::Int(13).into()
                        },
                    )],
                ));
                if at < 4 {
                    expected.push((EId(2), Vec::new()));
                }
                expected.push((
                    EId(3),
                    vec![(PropertyKeyId(1), CanonicalScalar::Int(30).into())],
                ));
            }
            if at >= 5 {
                expected.push((
                    EId(4),
                    vec![(PropertyKeyId(1), CanonicalScalar::Int(40).into())],
                ));
            }
            assert_eq!(
                actual
                    .iter()
                    .map(|(edge, properties)| (edge.0, *properties))
                    .collect::<Vec<_>>(),
                expected
                    .iter()
                    .map(|(eid, properties)| (*eid, properties.as_slice()))
                    .collect::<Vec<_>>(),
                "cut {at}"
            );
            for ((eid, _, _, _), properties) in &actual {
                let coordinate = index.statement_at(&blocks, *eid, cut).unwrap();
                assert_eq!(
                    index
                        .statement_at_controlled(&blocks, *eid, cut, &mut |_| Ok::<_, ()>(()))
                        .unwrap(),
                    Some(coordinate)
                );
                let (block, row) = coordinate;
                assert!(std::ptr::eq(
                    *properties,
                    edge_properties_at(&props, block, row)
                ));
            }
            let mut borrowed = Vec::new();
            index
                .visit(
                    &blocks,
                    VId(1),
                    fgdb_gql::algebra::GlaDirection::Forward,
                    cut,
                    &mut |_| Ok::<_, ()>(()),
                    |entry, block, row, _| {
                        assert!(std::ptr::eq(entry, &blocks[block][row]));
                        borrowed.push(entry.eid);
                        Ok(())
                    },
                )
                .unwrap();
            assert_eq!(
                borrowed,
                expected.iter().map(|(eid, _)| *eid).collect::<Vec<_>>()
            );
        }
        // Appending newer versions cannot mutate the retained generation or
        // move the old block's topology and property payloads.
        let pinned = scan_edges(&pinned_blocks, &pinned_props, CommitSeq(1), &mut |_| {
            Ok::<_, ()>(())
        })
        .unwrap();
        assert_eq!(pinned.len(), 3);
        assert_eq!(pinned[0].1, sidecar.rows[0].as_slice());
        assert_eq!(
            pinned_index.statement_at(&pinned_blocks, EId(1), CommitSeq(1)),
            Some((0, 0))
        );
        assert_eq!(
            pinned_index.statement_at(&pinned_blocks, EId(4), CommitSeq(1)),
            None
        );
        assert_eq!(Arc::strong_count(&block), block_owners);
        assert_eq!(Arc::strong_count(&sidecar), sidecar_owners);
    }

    #[test]
    fn every_scan_checkpoint_can_refuse_without_returning_partial_rows() {
        let patches = vec![patch(&[row(1, 1, None, 1), row(2, 1, None, 2)])];
        let blocks = vec![vec![edge(1, 1, None), edge(2, 1, None)]];
        for vertices in [false, true] {
            let run = |stop: usize| {
                let mut events = 0;
                let mut control = |_| {
                    events += 1;
                    if events == stop { Err(stop) } else { Ok(()) }
                };
                let result = if vertices {
                    scan_vertices(&patches, CommitSeq(1), &mut control).map(|rows| rows.len())
                } else {
                    scan_edges(&blocks, &[], CommitSeq(1), &mut control).map(|rows| rows.len())
                };
                (result, events)
            };
            let (success, total) = run(usize::MAX);
            assert_eq!(success, Ok(2));
            for stop in 1..=total {
                assert_eq!(run(stop), (Err(stop), stop));
            }
        }
    }
}

#[cfg(test)]
mod edge_merge_tests;

#[cfg(test)]
mod initial_root_predicate_tests {
    use super::initial_root_predicates;
    use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId};
    use fgdb_gql::algebra::GlaOperator;
    use fgdb_gql::{GqlParameters, GraphSymbol, GraphSymbolKind, PreparedGraphText};

    #[test]
    fn keyed_endpoint_selection_respects_error_and_projection_boundaries() {
        let prepared = PreparedGraphText::prepare(
            "MATCH (a:L)-[:R]->(b {n:256}) WHERE 1/0 > 0 RETURN a",
            |kind, name| match (kind, name) {
                (GraphSymbolKind::Label, "L") => Some(GraphSymbol::Label(LabelId(1))),
                (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(RelationId(1))),
                (GraphSymbolKind::Property, "n") => Some(GraphSymbol::Property(PropertyKeyId(1))),
                _ => None,
            },
        )
        .unwrap()
        .bind_parameters(&GqlParameters::new())
        .unwrap();
        let operators = prepared.plan().operators();
        let selections = operators
            .iter()
            .filter(|operator| matches!(operator, GlaOperator::Select { .. }))
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(selections.len(), 2);
        assert_eq!(initial_root_predicates(&selections, 2).unwrap().0, 1);
        assert_eq!(initial_root_predicates(&selections[..1], 2).unwrap().0, 0);

        let expression = operators
            .iter()
            .find(|operator| matches!(operator, GlaOperator::SelectBoolean { .. }))
            .unwrap()
            .clone();
        let projection = operators
            .iter()
            .find(|operator| matches!(operator, GlaOperator::ProjectValues { .. }))
            .unwrap()
            .clone();
        for barrier in [
            expression,
            projection,
            GlaOperator::Limit {
                offset: 1,
                count: Some(1),
            },
        ] {
            let prefix = [
                selections[0].clone(),
                barrier.clone(),
                selections[1].clone(),
            ];
            assert_eq!(initial_root_predicates(&prefix, 2).unwrap().0, 0);
            assert!(initial_root_predicates(&prefix[1..], 2).is_none());
        }
    }
}
