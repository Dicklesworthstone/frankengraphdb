//! An admitted immutable partition whose payloads fault through ExtentBuffer.
//!
//! Publication proves root history laws before sealing V6 descriptors.
//! A live opaque receipt for the exact admitted root permits metadata-only
//! source construction. Every cold open, including V6, still walks payloads
//! and proves history: a keyed root or raw slot publication is not admission.
//! Disjoint V6 patch ranges can prove vertex history within a single decoded
//! patch. A bounded same-root counting pass can also prove singleton edge and
//! vertex identities in overlapping ranges. Repeated or ambiguous identities
//! and legacy patch histories retain charged lifecycle metadata and birth
//! locators; restatements refault their authenticated birth patch for exact
//! payload comparison. Admission therefore need not retain metadata for every
//! singleton identity or retain the sum of vertex property bytes. A
//! metadata-heavy history may still refuse; this is not an unbounded external
//! history validator. No durable
//! permission to reclaim objects follows from this reader.

mod admission;
mod block_directory;
mod edge_admission;
mod edge_counts;
mod patch_directory;
mod scan_access;

pub(crate) use block_directory::RelationBlocks as BufferedRelationBlocks;
pub(crate) use scan_access::native_runs::{NativeRunRow, NativeRunSuffix};

use super::{BlockStore, ExtentError, RootReadEvent, StoreError};
use crate::edge_props::{BlockProps, EdgePropertyRow};
use crate::root::PartitionRoot;
use crate::root::descriptor::{BlockDescriptor, BlockSummary, PatchDescriptor, RootDescriptors};
use crate::tiered::buffer::{
    Admission, BufferError, BufferHandle, BufferLimits, BufferStats, ExtentBuffer, ExtentKey,
    PreparedExtent, extent_checksum,
};
use crate::tiered::memory::{MemoryCharge, MemoryError, MemoryPool};
use crate::tiered::sealed::{AdjRunError, SealedError};
use crate::vertex::{VertexPatchRows, VertexRow};
use crate::{AdjacencyEntry, PartitionRootVersion};
use asupersync::fs::Vfs;
use fgdb_delta_types::{PropertyKeyId, PropertySelection, RelationId};
use fgdb_types::{CanonicalPropertyValue, CommitCx, CommitSeq, EId, QueryCx, StorageReadCx, VId};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, VecDeque};
use std::sync::Arc;

// One stored payload is at most 16 KiB, with at most 256 rows. This allowance
// covers two encoded objects, their decoded vectors/scalars, row property
// ranges, temporary validation encodings, and a per-entry digest transcript. It is a
// conservative database charge, not allocator/RSS telemetry. Admission and each
// read reserve it BEFORE any payload allocation or I/O.
const OBJECT_WORKSPACE_BYTES: usize = super::MAX_STORED_OBJECT_BYTES as usize * 64 + 65_536;
const HISTORY_ENTRY_BYTES: usize = 512;
// Initial edge chain/index capacity and tree nodes must fit even when a
// root has only one statement.
const INITIAL_EDGE_HISTORY_BYTES: usize = 4096;

/// Memory policy for exact cold cross-object history admission.
/// Singleton counting and identity-range replay preserve the same history laws.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BufferedHistoryCounts {
    /// Use bounded singleton counting when the ordinary history may not fit.
    /// If an exact history map still fills, authenticate the complete root
    /// before replaying smaller full-identity ranges in publication order.
    /// Legacy roots synthesize routing descriptors from that complete walk.
    /// Every pass spends the original source-byte, work and memory budgets.
    /// A single identity, root metadata or required object images can still
    /// exceed the pool. In particular, birth-image refusals are not map growth.
    /// Use `Disabled` to retain one payload walk plus restatement refaults.
    #[default]
    Automatic,
    /// Use ordinary exact history admission without counting or range replay.
    Disabled,
    /// Use at most this many counter bytes, without automatic range replay.
    /// Nonzero allowances smaller than 32 bytes are rejected before storage access.
    Bytes(usize),
}

impl From<usize> for BufferedHistoryCounts {
    fn from(bytes: usize) -> Self {
        if bytes == 0 {
            Self::Disabled
        } else {
            Self::Bytes(bytes)
        }
    }
}

impl BufferedHistoryCounts {
    fn explicit_bytes(self) -> usize {
        match self {
            Self::Bytes(bytes) => bytes,
            Self::Automatic | Self::Disabled => 0,
        }
    }

    fn automatic_bytes(pool: &MemoryPool, rows: usize) -> usize {
        // Keep two format-bounded images and the first exact-history nodes
        // available beside the filter. The remaining allowance is shared with
        // collisions, genuine repeated histories and I/O reservations; it is
        // not permission to evict or reset another owner's charges.
        let headroom = OBJECT_WORKSPACE_BYTES * 2 + INITIAL_EDGE_HISTORY_BYTES;
        let allowance = pool.available().saturating_sub(headroom) / 4;
        // Four bytes per observed identity supplies four independent lanes
        // without reserving a large table for a small overlapping suffix.
        let bytes = allowance.min(rows.saturating_mul(4));
        if bytes < edge_counts::MIN_BYTES {
            0
        } else {
            bytes
        }
    }
}

/// Storage contexts with a cancellation checkpoint; no new effect is granted.
pub trait BufferedReadCx: StorageReadCx {
    fn buffered_checkpoint(&self) -> Result<(), Box<asupersync::error::Error>>;
}

impl BufferedReadCx for CommitCx {
    fn buffered_checkpoint(&self) -> Result<(), Box<asupersync::error::Error>> {
        self.checkpoint()
    }
}

impl BufferedReadCx for QueryCx {
    fn buffered_checkpoint(&self) -> Result<(), Box<asupersync::error::Error>> {
        self.checkpoint()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferedReadLimits {
    /// Combined root frame and root-segment encoded byte ceiling. Also bounds
    /// the manifest used by the native single-partition selector.
    pub max_root_bytes: usize,
    /// Encoded payload bytes inspected during initial admission, including
    /// birth-patch refaults needed to validate vertex restatements. As with
    /// RootReadLimits, at most one format-bounded object has been read when this
    /// source limit refuses; the resident reservation always precedes the read.
    pub max_source_bytes: usize,
    pub max_blocks: usize,
    pub max_vertex_patches: usize,
    /// Object/decoded-row visits and interval-directory construction/inspection,
    /// separately per open/read call.
    /// Scans also count head initialization/consumption and share this one
    /// cumulative ceiling across every pull, including edge endpoint reads.
    pub max_work: usize,
    pub buffer: BufferLimits,
}

impl BufferedReadLimits {
    pub(super) const ROOT_DECODE_MULTIPLIER: usize = 16;

    // A single window covers either an index or a leaf and its temporary
    // decoding vectors. Larger traversals charge the actual top frame and
    // its authenticated list sizes separately, before following children.
    const ROOT_WINDOW: usize = super::READ_OP_BYTES;

    fn use_sized_root(
        self,
        cx: &impl StorageReadCx,
        metadata: &mut MemoryCharge,
    ) -> Result<bool, BufferedReadError> {
        if self.max_root_bytes <= Self::ROOT_WINDOW {
            return Ok(false);
        }
        // Keep the original conservative decoder whenever it fits. This
        // matters for large flat legacy frames: their full encoded image,
        // membership and synthesized descriptors can all overlap. A refusal
        // to reserve that worst case leaves the existing charge untouched.
        let policy = self.metadata_policy_bytes()?;
        let worst = self
            .max_root_bytes
            .checked_mul(Self::ROOT_DECODE_MULTIPLIER)
            .and_then(|bytes| bytes.checked_add(policy));
        if let Some(additional) = worst.map(|bytes| bytes.saturating_sub(metadata.bytes())) {
            match metadata.grow(cx, additional) {
                Ok(()) => return Ok(false),
                Err(MemoryError::ResourceExhausted { .. }) => {}
                Err(other) => return Err(other.into()),
            }
        }
        Ok(true)
    }

    /// Encoded root budget for a host that gives root decoding one quarter
    /// of its read pool. Cache-policy bookkeeping is charged separately.
    #[must_use]
    pub const fn root_bytes_for_pool(memory_bytes: usize) -> usize {
        (memory_bytes / 4) / Self::ROOT_DECODE_MULTIPLIER
    }

    /// Cumulative transfer limit for a standalone buffered reader. Pools
    /// above the standard 64 MiB profile can traverse larger segmented roots.
    /// The decoder separately reserves their actual frames and columns.
    #[must_use]
    pub const fn standalone_root_bytes_for_pool(memory_bytes: usize) -> usize {
        if memory_bytes > 64 * 1024 * 1024 {
            memory_bytes / 2
        } else {
            Self::root_bytes_for_pool(memory_bytes)
        }
    }

    /// Validate an explicit native-run decoder profile before opening a source.
    /// This checks representable capacity only and performs no allocation or
    /// I/O. Run decoder admission remains lazy, when a query selects a run.
    /// The same calculation governs `BufferedPartition::set_native_run_limits`.
    pub fn validate_native_run_limits(
        limits: crate::tiered::sealed::SealedLimits,
    ) -> Result<(), BufferedReadError> {
        scan_access::native_runs::decode_capacity(limits).map(|_| ())
    }

    /// Initial charge for the manifest/root decoder and cache bookkeeping.
    /// If the full allowance would exceed the pool, traversals larger than
    /// one read window charge their actual top frame and declared membership
    /// before constructing the flattened lists.
    /// Unused opening charges are refunded after decoding.
    pub fn metadata_bytes(self) -> Result<usize, BufferedReadError> {
        let policy = self.metadata_policy_bytes()?;
        self.max_root_bytes
            .min(Self::ROOT_WINDOW)
            .checked_mul(Self::ROOT_DECODE_MULTIPLIER)
            .and_then(|bytes| bytes.checked_add(policy))
            .ok_or(BufferedReadError::SizeOverflow)
    }

    fn metadata_policy_bytes(self) -> Result<usize, BufferedReadError> {
        self.buffer
            .max_frames
            .checked_add(self.buffer.max_ghost_entries)
            .and_then(|entries| entries.checked_mul(512))
            .and_then(|bytes| bytes.checked_add(4096))
            .ok_or(BufferedReadError::SizeOverflow)
    }

    fn retained_metadata_bytes(
        self,
        root: &PartitionRoot,
        block_capacity: usize,
        patch_capacity: usize,
    ) -> Result<usize, BufferedReadError> {
        // All four element types contain only fixed-width fields. Account the
        // allocations' capacities, including any spare decoder capacity.
        let mut bytes = self.metadata_policy_bytes()?;
        for (capacity, width) in [
            (root.blocks.capacity(), size_of::<crate::root::BlockRef>()),
            (
                root.vertex_patches.capacity(),
                size_of::<crate::root::PatchRef>(),
            ),
            (block_capacity, size_of::<BlockDescriptor>()),
            (patch_capacity, size_of::<PatchDescriptor>()),
        ] {
            bytes = capacity
                .checked_mul(width)
                .and_then(|allocated| bytes.checked_add(allocated))
                .ok_or(BufferedReadError::SizeOverflow)?;
        }
        Ok(bytes)
    }

    fn retain_root_charge(
        self,
        metadata: &mut MemoryCharge,
        root: &PartitionRoot,
        block_capacity: usize,
        patch_capacity: usize,
    ) -> Result<(), BufferedReadError> {
        let retained = self.retained_metadata_bytes(root, block_capacity, patch_capacity)?;
        let excess =
            metadata
                .bytes()
                .checked_sub(retained)
                .ok_or(MemoryError::ResourceExhausted {
                    requested: retained,
                    available: metadata.bytes(),
                    limit: metadata.bytes(),
                })?;
        drop(
            metadata
                .split_off(excess)
                .ok_or(BufferedReadError::SizeOverflow)?,
        );
        Ok(())
    }
}

#[derive(Debug)]
pub enum BufferedReadError {
    Store(Box<StoreError>),
    Buffer(BufferError),
    Memory(MemoryError),
    Interrupted(Box<asupersync::error::Error>),
    Limit {
        resource: &'static str,
        requested: usize,
        limit: usize,
    },
    BeyondPublication {
        requested: CommitSeq,
        publication: CommitSeq,
    },
    /// The ordinary validator found incompatible rows for this identity. The
    /// buffered path returns no property-bearing conflict rows, whose admission
    /// reservations end when the failed open unwinds.
    VertexHistoryConflict {
        vid: VId,
    },
    /// A visible edge has no visible source or target at the same cut.
    DanglingEndpoint,
    SizeOverflow,
}

impl From<StoreError> for BufferedReadError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Extent(ExtentError::Memory(error)) => Self::Memory(error),
            StoreError::MalformedAdjRun(run) => match *run {
                AdjRunError::Sealed(SealedError::Interrupted(error)) => Self::Interrupted(error),
                _ => Self::Store(Box::new(StoreError::MalformedAdjRun(run))),
            },
            other => Self::Store(Box::new(other)),
        }
    }
}
impl From<BufferError> for BufferedReadError {
    fn from(error: BufferError) -> Self {
        match error {
            BufferError::Cancelled(error) => Self::Interrupted(error),
            other => Self::Buffer(other),
        }
    }
}
impl From<MemoryError> for BufferedReadError {
    fn from(error: MemoryError) -> Self {
        Self::Memory(error)
    }
}
impl core::fmt::Display for BufferedReadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Store(error) => error.fmt(f),
            Self::Buffer(error) => error.fmt(f),
            Self::Memory(error) => error.fmt(f),
            Self::Interrupted(_) => f.write_str("buffered read interrupted"),
            Self::Limit {
                resource,
                requested,
                limit,
            } => write!(
                f,
                "ResourceExhausted: {resource} needs {requested}, limit {limit}"
            ),
            Self::BeyondPublication {
                requested,
                publication,
            } => write!(
                f,
                "buffered read cut {} exceeds publication {}",
                requested.0, publication.0
            ),
            Self::VertexHistoryConflict { vid } => write!(
                f,
                "buffered root has incompatible vertex history for {vid:?}"
            ),
            Self::SizeOverflow => f.write_str("buffered read accounting overflow"),
            Self::DanglingEndpoint => f.write_str("buffered edge has a missing visible endpoint"),
        }
    }
}
impl std::error::Error for BufferedReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(error) => Some(error.as_ref()),
            Self::Buffer(error) => Some(error),
            Self::Memory(error) => Some(error),
            Self::Interrupted(error) => Some(error.as_ref()),
            Self::Limit { .. }
            | Self::BeyondPublication { .. }
            | Self::VertexHistoryConflict { .. }
            | Self::DanglingEndpoint
            | Self::SizeOverflow => None,
        }
    }
}

/// A returned value retains its own resident charge after the read ends.
/// Dropping the view does not refund a still-live answer's allocation.
#[derive(Debug)]
pub struct BufferedValue<T> {
    value: T,
    _charge: MemoryCharge,
}
impl<T> BufferedValue<T> {
    pub(crate) fn from_reserved(value: T, charge: MemoryCharge) -> Self {
        Self {
            value,
            _charge: charge,
        }
    }

    /// The conservative reservation retained by this value. This is database
    /// accounting, not allocator/RSS telemetry or permission to detach a clone.
    pub const fn charged_bytes(&self) -> usize {
        self._charge.bytes()
    }
}
impl<T> AsRef<T> for BufferedValue<T> {
    fn as_ref(&self) -> &T {
        &self.value
    }
}
impl<T> core::ops::Deref for BufferedValue<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.value
    }
}

impl BufferedValue<Vec<PropertyKeyId>> {
    /// Transfer the bounded decode grant to the actual key-vector owner.
    /// The vector remains charged while a caller names or copies its keys.
    pub(crate) fn retain_property_keys(mut self) -> Result<Self, BufferedReadError> {
        let bytes = self
            .value
            .capacity()
            .checked_mul(size_of::<PropertyKeyId>())
            .and_then(|bytes| bytes.checked_add(size_of::<Vec<PropertyKeyId>>()))
            .ok_or(BufferedReadError::SizeOverflow)?;
        let retained = self
            ._charge
            .split_off(bytes)
            .ok_or(BufferedReadError::SizeOverflow)?;
        self._charge = retained;
        Ok(self)
    }
}

impl BufferedValue<EdgePropertyRow> {
    pub(crate) fn retain_property_values<C>(
        mut self,
        control: &mut impl FnMut() -> Result<(), BufferedScanError<C>>,
    ) -> Result<Self, BufferedScanError<C>> {
        control()?;
        let mut bytes = self
            .value
            .capacity()
            .checked_mul(size_of::<(PropertyKeyId, CanonicalPropertyValue)>())
            .and_then(|bytes| bytes.checked_add(size_of::<EdgePropertyRow>()))
            .ok_or(BufferedReadError::SizeOverflow)?;
        for (_, value) in &self.value {
            let heap = value
                .owned_heap_bytes_controlled(control)?
                .ok_or(BufferedReadError::SizeOverflow)?;
            bytes = bytes
                .checked_add(heap)
                .ok_or(BufferedReadError::SizeOverflow)?;
        }
        control()?;
        let retained = self
            ._charge
            .split_off(bytes)
            .ok_or(BufferedReadError::SizeOverflow)?;
        self._charge = retained;
        Ok(self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BufferedEdge {
    pub entry: AdjacencyEntry,
    pub props: EdgePropertyRow,
}

/// One canonical identity encountered by a buffered scan. Invisible identities
/// still produce a candidate, so a query can account for its complete source
/// work without inferring that every visited identity was a visible record.
#[derive(Debug)]
pub struct BufferedVertexCandidate<T = BufferedValue<VertexRow>> {
    pub vid: VId,
    pub row: Option<T>,
}

/// Identity, lifetime and labels from an authenticated historical vertex.
/// Property payloads were not requested. This owner deliberately exposes no
/// complete VertexRow, so a skipped property cannot be mistaken for absence.
/// The patch's complete bytes were validated during initial root admission.
#[derive(Debug)]
pub struct BufferedVertexTopology(BufferedValue<VertexRow>);

impl BufferedVertexTopology {
    pub fn vid(&self) -> VId {
        self.0.vid
    }

    pub fn birth_ordinal(&self) -> u64 {
        self.0.birth_ordinal
    }

    pub fn created_at(&self) -> CommitSeq {
        self.0.created_at
    }

    pub fn retired_at(&self) -> Option<CommitSeq> {
        self.0.retired_at
    }

    pub fn labels(&self) -> &[fgdb_delta_types::LabelId] {
        &self.0.labels
    }

    /// The actual reservation held independently of the scan and its view.
    pub fn charged_bytes(&self) -> usize {
        self.0.charged_bytes()
    }
}

/// One authenticated historical vertex with only requested properties.
/// This partial owner cannot expose a complete VertexRow. Absent keys are
/// omitted; stored NULLs remain present values. The labels, lifetime and
/// selected values all belong to the same visible history winner.
#[derive(Debug)]
pub struct BufferedVertexProperties(BufferedValue<VertexRow>);

impl BufferedVertexProperties {
    pub fn vid(&self) -> VId {
        self.0.vid
    }

    pub fn birth_ordinal(&self) -> u64 {
        self.0.birth_ordinal
    }

    pub fn created_at(&self) -> CommitSeq {
        self.0.created_at
    }

    pub fn retired_at(&self) -> Option<CommitSeq> {
        self.0.retired_at
    }

    pub fn labels(&self) -> &[fgdb_delta_types::LabelId] {
        &self.0.labels
    }

    /// Borrow only requested keys that are present, rather than a complete map.
    pub fn properties(&self) -> &[(PropertyKeyId, CanonicalPropertyValue)] {
        &self.0.props
    }

    /// The actual reservation held independently of the scan and its view.
    pub fn charged_bytes(&self) -> usize {
        self.0.charged_bytes()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VertexPropertyAccess {
    Read,
    Skip,
}

impl VertexPropertyAccess {
    fn copy_row(self, row: &VertexRow) -> VertexRow {
        match self {
            Self::Read => row.clone(),
            Self::Skip => VertexRow {
                vid: row.vid,
                birth_ordinal: row.birth_ordinal,
                created_at: row.created_at,
                retired_at: row.retired_at,
                labels: row.labels.clone(),
                props: Vec::new(),
            },
        }
    }
}

// A locator only into this reader's immutable, authenticated generation.
// Full-value metadata selection retains no candidate labels or property values.
#[derive(Clone, Copy)]
struct VertexPointLocator {
    patch: usize,
    row: usize,
    vid: VId,
    birth_ordinal: u64,
    created_at: CommitSeq,
    retired_at: Option<CommitSeq>,
}

impl VertexPointLocator {
    fn matches(self, row: &VertexRow) -> bool {
        (
            self.vid,
            self.birth_ordinal,
            self.created_at,
            self.retired_at,
        ) == (row.vid, row.birth_ordinal, row.created_at, row.retired_at)
    }
}

enum VertexPointWinner {
    // Topology is already complete, or authenticated routing and row/span
    // bounds proved one possible version for the selected-identity decoder.
    Ready(VertexRow),
    Deferred(VertexPointLocator, Option<BufferHandle>),
}

#[derive(Clone, Copy)]
struct EdgePointWinner {
    entry: AdjacencyEntry,
    block: usize,
    original: usize,
    locator: u8,
}

#[derive(Clone, Copy)]
enum VertexPointAccess {
    Properties(Option<PropertySelection>),
    Topology,
}

#[derive(Clone, Copy)]
struct VertexPointRead {
    vid: VId,
    as_of: CommitSeq,
    access: VertexPointAccess,
    admission: Admission,
    // Complete metadata first selects the exact historical row, then applies
    // the caller's property mask. Even a unique row must not decode eagerly.
    defer_values: bool,
}

// Point and governed sources retain their own admission/work policies while
// sharing historical selection. In particular, a governed endpoint continues
// the caller's cumulative meter instead of starting another point-read limit.
enum PointReadEvent {
    Directory,
    Decode(usize),
    Row,
    Complete,
}

impl PointReadEvent {
    fn point(
        self,
        cx: &QueryCx,
        work: &mut usize,
        maximum: usize,
    ) -> Result<(), BufferedReadError> {
        match self {
            Self::Directory => {
                cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
                advance(work, 1, maximum)
            }
            Self::Decode(rows) => advance(work, rows, maximum),
            Self::Row => Ok(()),
            Self::Complete => cx.checkpoint().map_err(BufferedReadError::Interrupted),
        }
    }
}

/// One governed source boundary. Identity admission precedes that identity's
/// history reads; a single mutable callback can share a Send query meter with
/// the evaluator without shared interior borrows across an await.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BufferedScanEvent {
    Work,
    Identity(VId),
}

/// Keeps caller control failures distinct from storage/admission failures.
#[derive(Debug)]
pub enum BufferedScanError<C> {
    Read(BufferedReadError),
    Control(C),
}

impl<C> From<BufferedReadError> for BufferedScanError<C> {
    fn from(error: BufferedReadError) -> Self {
        Self::Read(error)
    }
}

impl<C: core::fmt::Display> core::fmt::Display for BufferedScanError<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Read(error) => error.fmt(f),
            Self::Control(error) => error.fmt(f),
        }
    }
}

impl<C: std::error::Error + 'static> std::error::Error for BufferedScanError<C> {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct VertexScanHead {
    vid: VId,
    created_at: CommitSeq,
    patch: usize,
    row: usize,
}

struct DecodedVertexPatch {
    patch: usize,
    properties: VertexPropertyAccess,
    rows: Vec<VertexRow>,
    frame: Option<VertexPropertyFrame>,
    has_next: bool,
}

struct VertexPropertyFrame {
    bytes: Vec<u8>,
    ranges: Vec<core::ops::Range<usize>>,
}

// Keep the merge's existing workspace reservation. Half is available for
// inactive topology images. The other half covers even a maximum-sized
// topology decode: at most two row vectors, one range per row, labels bounded
// by their encoded width (including vector growth), and the immutable byte
// copy. Full-value decoding uses the entire workspace with no inactive images.
const VERTEX_REVISIT_BYTES: usize = OBJECT_WORKSPACE_BYTES / 2;
const MAX_VERTEX_SCAN_IMAGES: usize = 16;
const _: () = assert!(
    VERTEX_REVISIT_BYTES
        + 4 * crate::vertex::MAX_PATCH_ROWS as usize * size_of::<VertexRow>()
        + 8 * super::MAX_STORED_OBJECT_BYTES as usize
        + 65_536
        <= OBJECT_WORKSPACE_BYTES
);

#[derive(Default)]
struct VertexScanImages {
    active: Option<DecodedVertexPatch>,
    inactive: VecDeque<(DecodedVertexPatch, usize)>,
    inactive_bytes: usize,
    charge: Option<MemoryCharge>,
}

impl VertexScanImages {
    fn clear_inactive(&mut self) {
        self.inactive = VecDeque::new();
        self.inactive_bytes = 0;
    }

    fn park(&mut self, slots: usize) {
        let Some(active) = self.active.take() else {
            return;
        };
        let Some(frame) = active.frame.as_ref() else {
            return;
        };
        // A heap head still names this image. A completed patch is a scan
        // bypass, even if it was just read to obtain a winner's properties.
        if !active.has_next || slots == 0 {
            return;
        }
        let bytes = frame.bytes.capacity()
            + frame.ranges.capacity() * size_of::<core::ops::Range<usize>>()
            + active.rows.capacity() * size_of::<VertexRow>()
            + active
                .rows
                .iter()
                .map(|row| row.labels.capacity() * size_of::<fgdb_delta_types::LabelId>())
                .sum::<usize>();
        if self.inactive.capacity() == 0
            && (self.inactive.try_reserve_exact(slots).is_err() || self.inactive.capacity() > slots)
        {
            self.clear_inactive();
            return;
        }
        let overhead = self.inactive.capacity() * size_of::<(DecodedVertexPatch, usize)>();
        if bytes > VERTEX_REVISIT_BYTES - overhead {
            return;
        }
        while self.inactive.len() >= slots
            || self.inactive_bytes + bytes + overhead > VERTEX_REVISIT_BYTES
        {
            let (_, released) = self
                .inactive
                .pop_front()
                .expect("a retained image to evict");
            self.inactive_bytes -= released;
        }
        self.inactive.push_back((active, bytes));
        self.inactive_bytes += bytes;
    }

    fn activate(&mut self, at: usize, slots: usize) -> bool {
        let Some(index) = self
            .inactive
            .iter()
            .position(|(image, _)| image.patch == at)
        else {
            return false;
        };
        let (image, bytes) = self.inactive.remove(index).expect("the located image");
        self.inactive_bytes -= bytes;
        self.park(slots);
        self.active = Some(image);
        true
    }
}

/// A canonical merge over an authenticated immutable patch generation.
///
/// Strictly disjoint VID ranges in authenticated publication order need only
/// one head; other layouts retain one small head per patch. Selected-property
/// scans may retain topology and authenticated bytes for up to sixteen live images in
/// the cursor's fixed decode workspace, with a separate transient extent pin.
/// They never construct the full vertex directory or retain all graph properties.
/// A changed winning patch may refault, but every patch has at most
/// `MAX_PATCH_ROWS` rows. For P patches and N stored row versions, the counted
/// topology history events are bounded by P + N * (MAX_PATCH_ROWS + 2).
/// Selected-property pulls admit the row and each inspected property entry.
/// A resident frame decodes only the selected row's recorded property range.
/// Heap maintenance takes O(N log P) comparisons. Scan misses bypass resident
/// cache admission.
/// Output rows retain their own reservations. A failed or dropped in-flight
/// pull makes the cursor terminal, so no consumed history prefix can resume.
pub struct BufferedVertexScan<'source, V: Vfs> {
    partition: &'source mut BufferedPartition<V>,
    as_of: CommitSeq,
    heads: BinaryHeap<Reverse<VertexScanHead>>,
    head_charge: Option<MemoryCharge>,
    // Present only when the admitted directory proves strictly ascending,
    // disjoint full-width VID ranges. No identity can cross a patch boundary.
    next_disjoint_patch: Option<usize>,
    images: VertexScanImages,
    initialized: bool,
    done: bool,
    work: usize,
    work_limit: usize,
}

/// The owned half of one vertex merge, temporarily detached from its exact
/// admitted partition so another cursor can borrow that partition. This state
/// retains the heap, live patch images and their affine charges. It is not a
/// serializable continuation: only its original admitted partition may resume
/// it, with the exact temporal cut and cumulative source allowance. Moving a
/// partition preserves this ownership; reopening the same root does not.
pub struct BufferedVertexScanState {
    owner: Arc<()>,
    root: PartitionRootVersion,
    as_of: CommitSeq,
    heads: BinaryHeap<Reverse<VertexScanHead>>,
    head_charge: Option<MemoryCharge>,
    // Present only when the admitted directory proves strictly ascending,
    // disjoint full-width VID ranges. No identity can cross a patch boundary.
    next_disjoint_patch: Option<usize>,
    images: VertexScanImages,
    initialized: bool,
    done: bool,
    work: usize,
    work_limit: usize,
}

/// An owned authenticated source generation. Only cached/active extent handles
/// pin bytes; this root descriptor never pins every graph payload in RAM.
pub struct BufferedPartition<V: Vfs> {
    scan_owner: Arc<()>,
    store: BlockStore<V>,
    root_id: PartitionRootVersion,
    // Encoded length authenticated under root_id, excluding child segments.
    root_frame_bytes: usize,
    root: PartitionRoot,
    blocks: Vec<BlockDescriptor>,
    patches: Vec<PatchDescriptor>,
    patch_directory: patch_directory::PatchDirectory,
    block_directory: block_directory::BlockDirectory,
    buffer: ExtentBuffer,
    limits: BufferedReadLimits,
    native_run_limits: Option<crate::tiered::sealed::SealedLimits>,
    _metadata: MemoryCharge,
}

fn limit(
    resource: &'static str,
    requested: usize,
    maximum: usize,
) -> Result<(), BufferedReadError> {
    if requested > maximum {
        Err(BufferedReadError::Limit {
            resource,
            requested,
            limit: maximum,
        })
    } else {
        Ok(())
    }
}

/// Visit ranges sorted by lower fence. Earlier ranges can intersect exactly
/// when their greatest high fence reaches this low fence. Only the next low
/// fence is needed to rule out every later range. Equality is an overlap.
fn visit_isolated_ranges<K: Ord + Copy, E>(
    count: usize,
    range: impl Fn(usize) -> (usize, K, K),
    control: &mut impl FnMut() -> Result<(), E>,
    mut visit: impl FnMut(usize, bool),
) -> Result<(), E> {
    let mut previous_maximum = None;
    for at in 0..count {
        control()?;
        let (object, first, last) = range(at);
        let isolated = previous_maximum.is_none_or(|upper| upper < first)
            && (at + 1 == count || last < range(at + 1).1);
        visit(object, isolated);
        previous_maximum = Some(previous_maximum.map_or(last, |upper: K| upper.max(last)));
    }
    Ok(())
}

fn advance(work: &mut usize, amount: usize, maximum: usize) -> Result<(), BufferedReadError> {
    let next = work
        .checked_add(amount)
        .ok_or(BufferedReadError::SizeOverflow)?;
    limit("buffered source work", next, maximum)?;
    *work = next;
    Ok(())
}

/// Every statement of one complete identity stays in one history partition.
/// Inclusive endpoints represent the entire u128 domain without a sentinel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HistoryRange {
    first: u128,
    last: u128,
}

impl HistoryRange {
    const FULL: Self = Self {
        first: 0,
        last: u128::MAX,
    };

    fn contains(self, identity: u128) -> bool {
        self.first <= identity && identity <= self.last
    }

    fn overlaps(self, first: u128, last: u128) -> bool {
        self.first <= last && first <= self.last
    }

    fn split(self) -> Option<(Self, Self)> {
        if self.first == self.last {
            return None;
        }
        let middle = self.first + (self.last - self.first) / 2;
        Some((
            Self {
                first: self.first,
                last: middle,
            },
            Self {
                first: middle + 1,
                last: self.last,
            },
        ))
    }
}

/// Depth-first bisection has at most 128 deferred siblings and one current
/// range. Charge the fixed stack before constructing it; no spill authority
/// or allocation proportional to the identity population is needed.
struct HistoryPartitions {
    pending: [HistoryRange; u128::BITS as usize + 1],
    length: usize,
    _charge: MemoryCharge,
}

impl HistoryPartitions {
    fn new(
        cx: &impl BufferedReadCx,
        pool: &MemoryPool,
        range: HistoryRange,
    ) -> Result<Self, BufferedReadError> {
        let charge = pool.reserve(cx, size_of::<Self>())?;
        Ok(Self {
            pending: [range; u128::BITS as usize + 1],
            length: 1,
            _charge: charge,
        })
    }

    fn next(&mut self) -> Option<HistoryRange> {
        self.length = self.length.checked_sub(1)?;
        Some(self.pending[self.length])
    }

    fn split(&mut self, range: HistoryRange) -> Result<bool, BufferedReadError> {
        let Some((left, right)) = range.split() else {
            return Ok(false);
        };
        let slots = self
            .pending
            .get_mut(self.length..self.length + 2)
            .ok_or(BufferedReadError::SizeOverflow)?;
        slots.copy_from_slice(&[right, left]);
        self.length += 2;
        Ok(true)
    }
}

/// Replaying a history partition meters descriptor inspections as well as
/// ordinary payload reads through one callback and one cumulative budget.
enum HistoryReadEvent {
    Inspect,
    Read(RootReadEvent),
}

struct PartitionedVertexHistory<'a> {
    root: &'a PartitionRoot,
    patches: &'a [PatchDescriptor],
    isolated: Option<&'a [bool]>,
    counts: Option<&'a edge_counts::IdentityCounts>,
    pool: &'a MemoryPool,
}

fn descriptor(id: fgdb_types::ids::ObjectId, bytes: &[u8]) -> Result<ExtentKey, BufferedReadError> {
    Ok(ExtentKey::new(id, 0, bytes.len(), extent_checksum(bytes))?)
}

/// The encoded owner belongs to the physical read. This additional charge
/// travels with the decoded top-level frame until its vectors drop.
pub(super) fn reserve_frame_decode(
    cx: &impl StorageReadCx,
    pool: Option<&MemoryPool>,
    length: usize,
) -> Result<Option<MemoryCharge>, StoreError> {
    pool.map(|pool| {
        let bytes = length
            .checked_mul(BufferedReadLimits::ROOT_DECODE_MULTIPLIER)
            .ok_or(MemoryError::SizeOverflow)?;
        pool.reserve(cx, bytes)
    })
    .transpose()
    .map_err(|error| StoreError::Extent(ExtentError::Memory(error)))
}

/// Charge one exact allocation per output column, or both generations when
/// a legacy or source-limited traversal must grow them geometrically.
/// Flattening one index also holds its decoded children, a flat list, and
/// the segment cache. Eight slots per leaf cover those three lists, their
/// geometric capacities, and the much smaller index lists and Vec headers
/// (each full index owns sixteen leaves). The top frame and one current
/// index/leaf decoder have independent reservations.
pub(super) fn reserve_root_columns(
    cx: &impl StorageReadCx,
    metadata: &mut MemoryCharge,
    blocks: usize,
    patches: usize,
    exact: bool,
) -> Result<(), StoreError> {
    let generations = if exact { 1 } else { 2 };
    let column = |count: usize, width: usize| count.checked_mul(width)?.checked_mul(generations);
    let leaves =
        blocks / crate::root_segment::SEGMENT_REFS + patches / crate::root_segment::SEGMENT_REFS;
    let result = column(
        blocks,
        size_of::<crate::root::BlockRef>() + size_of::<BlockDescriptor>(),
    )
    .and_then(|blocks| {
        blocks.checked_add(column(
            patches,
            size_of::<crate::root::PatchRef>() + size_of::<PatchDescriptor>(),
        )?)
    })
    .and_then(|columns| {
        columns.checked_add(leaves.checked_mul(8 * size_of::<crate::root_segment::SegmentRef>())?)
    })
    .ok_or(MemoryError::SizeOverflow)
    .and_then(|bytes| metadata.grow(cx, bytes));
    result.map_err(|error| StoreError::Extent(ExtentError::Memory(error)))
}

struct DecodedBufferedRoot {
    root_frame_bytes: usize,
    root: PartitionRoot,
    published: Option<RootDescriptors>,
    metadata: MemoryCharge,
}

/// Authenticated metadata for one bounded read. The original store, limits and
/// memory reservation travel with the selected root. Graph admission still
/// reads and verifies every payload in this publication.
pub struct BufferedRootSelection<V: Vfs> {
    store: BlockStore<V>,
    id: PartitionRootVersion,
    limits: BufferedReadLimits,
    decoded: DecodedBufferedRoot,
}

#[derive(Default)]
struct RootOpenOptions<'a> {
    proof: Option<BufferedAdmissionProof<'a>>,
    selected: Option<DecodedBufferedRoot>,
    history_counts: BufferedHistoryCounts,
}

impl<V: Vfs + Clone> BufferedRootSelection<V> {
    pub fn root(&self) -> &PartitionRoot {
        &self.decoded.root
    }

    /// The physical pool already retaining this selected root's metadata.
    /// Catalog and other publication-owned copies can reserve from the same
    /// budget before graph payload admission starts.
    pub fn memory_pool(&self) -> &MemoryPool {
        self.decoded.metadata.pool()
    }

    pub async fn into_partition(
        self,
        cx: &impl BufferedReadCx,
    ) -> Result<BufferedPartition<V>, BufferedReadError> {
        self.into_partition_with_history_policy(cx, BufferedHistoryCounts::Automatic)
            .await
    }

    /// Admit the selected root with bounded edge and vertex identity prepasses.
    /// See [`BlockStore::open_buffered_root_with_history_counts`].
    pub async fn into_partition_with_history_counts(
        self,
        cx: &impl BufferedReadCx,
        bytes: usize,
    ) -> Result<BufferedPartition<V>, BufferedReadError> {
        self.into_partition_with_history_policy(cx, bytes.into())
            .await
    }

    /// Admit the same selected root under an automatic or explicit counting
    /// policy. Root metadata and the counter table share the original pool.
    pub async fn into_partition_with_history_policy(
        self,
        cx: &impl BufferedReadCx,
        counts: BufferedHistoryCounts,
    ) -> Result<BufferedPartition<V>, BufferedReadError> {
        let pool = self.decoded.metadata.pool().clone();
        self.store
            .open_buffered_root_inner(
                cx,
                self.id,
                pool,
                self.limits,
                RootOpenOptions {
                    selected: Some(self.decoded),
                    history_counts: counts,
                    ..Default::default()
                },
            )
            .await
    }
}

enum BufferedAdmissionProof<'a> {
    Borrowed(&'a super::RootMemo),
    Captured(super::BufferedRootAdmission),
}

impl<V: Vfs + Clone> BlockStore<V> {
    /// Bounded counterpart of resolve_manifest for the native one-partition
    /// database. The caller reserves metadata before opening the store. The
    /// selected root retains the charge for its decoded metadata.
    /// An explicit Send bound keeps callers from having to expand the nested
    /// storage futures to prove that the resolver can run on a worker.
    pub fn resolve_manifest_bounded(
        &self,
        cx: &impl StorageReadCx,
        id: crate::manifest::ManifestVersion,
        limits: BufferedReadLimits,
        mut metadata: MemoryCharge,
    ) -> impl Future<
        Output = Result<
            Option<(crate::manifest::ManifestRecord, BufferedRootSelection<V>)>,
            BufferedReadError,
        >,
    > + Send {
        let requested = limits.metadata_bytes();
        async move {
            let requested = requested?;
            if metadata.bytes() < requested {
                return Err(MemoryError::ResourceExhausted {
                    requested,
                    available: metadata.bytes(),
                    limit: metadata.bytes(),
                }
                .into());
            }
            let store = self.clone().with_buffered_reads(metadata.pool().clone());
            let sized = limits.use_sized_root(cx, &mut metadata)?;
            let frame_pool = sized.then_some(metadata.pool());
            let (records, manifest_charge) = store
                .read_object_selected_owned(
                    cx,
                    super::StoredObjectKind::Manifest,
                    id.0,
                    (limits.max_root_bytes as u64).min(super::MANIFEST_HEADER_AND_RECORDS_CEILING),
                    |bytes| async move {
                        let charge = reserve_frame_decode(cx, frame_pool, bytes.len())?;
                        let records = crate::manifest::read_manifest(
                            self.k_oid.expose(),
                            self.namespace,
                            &bytes,
                            id,
                        )
                        .map_err(StoreError::MalformedManifest)?;
                        Ok((records, charge))
                    },
                    |_| true,
                    frame_pool,
                )
                .await?;
            limit("native manifest roots", records.len(), 1)?;
            let Some(record) = records.into_iter().next() else {
                return Ok(None);
            };
            drop(manifest_charge);
            let id = record.root;
            let mut decoded = store
                .decode_buffered_root(cx, id, limits, metadata, sized)
                .await?;
            let (block_capacity, patch_capacity) =
                decoded.published.as_ref().map_or((0, 0), |published| {
                    (published.blocks.capacity(), published.patches.capacity())
                });
            limits.retain_root_charge(
                &mut decoded.metadata,
                &decoded.root,
                block_capacity,
                patch_capacity,
            )?;
            Ok(Some((
                record,
                BufferedRootSelection {
                    store,
                    id,
                    limits,
                    decoded,
                },
            )))
        }
    }

    /// An arbitrary keyed root ID is not published-source authority. This
    /// entry point always proves complete payload/history admission, including
    /// V6 roots. Actual prior admission can be reused with
    /// open_buffered_root_with_receipts.
    pub async fn open_buffered_root(
        &self,
        cx: &impl BufferedReadCx,
        id: PartitionRootVersion,
        pool: MemoryPool,
        limits: BufferedReadLimits,
    ) -> Result<BufferedPartition<V>, BufferedReadError> {
        self.open_buffered_root_with_history_policy(
            cx,
            id,
            pool,
            limits,
            BufferedHistoryCounts::Automatic,
        )
        .await
    }

    /// Spend up to `bytes` of the same pool to count identity occurrences in
    /// overlapping V6 edge and vertex ranges before history admission.
    /// Each prepass authenticates its inputs against their immutable ObjectIds.
    /// Its payload bytes and rows count again toward the source and work limits.
    /// A proved singleton needs no history entry. Repeated IDs and ambiguous
    /// counts take the ordinary exact validation path. The edge filter is
    /// released before constructing a separate vertex filter, so their charges
    /// never overlap. Zero disables counting; nonzero allowances must be at
    /// least 32 bytes. The ordinary `open_buffered_root` selects an allowance
    /// automatically. Legacy roots use ordinary admission.
    pub async fn open_buffered_root_with_history_counts(
        &self,
        cx: &impl BufferedReadCx,
        id: PartitionRootVersion,
        pool: MemoryPool,
        limits: BufferedReadLimits,
        bytes: usize,
    ) -> Result<BufferedPartition<V>, BufferedReadError> {
        self.open_buffered_root_with_history_policy(cx, id, pool, limits, bytes.into())
            .await
    }

    /// Select an automatic or explicit history policy for a cold root.
    /// Automatic range replay handles exact maps that exceed the source pool;
    /// counting and replay never increase memory, work or source limits.
    pub async fn open_buffered_root_with_history_policy(
        &self,
        cx: &impl BufferedReadCx,
        id: PartitionRootVersion,
        pool: MemoryPool,
        limits: BufferedReadLimits,
        counts: BufferedHistoryCounts,
    ) -> Result<BufferedPartition<V>, BufferedReadError> {
        self.open_buffered_root_with_admission_policy(cx, id, None, pool, limits, counts)
            .await
    }

    /// Reuse the exact writer admission carried out of its publication
    /// guard. Only a matching descriptor-bearing root can use this proof.
    /// Root metadata and every accessed payload still authenticate normally.
    /// Fallback admission honors the same identity-counting allowance as
    /// [`Self::open_buffered_root_with_history_counts`].
    pub fn open_buffered_root_with_admission(
        &self,
        cx: &impl BufferedReadCx,
        id: PartitionRootVersion,
        admission: Option<super::BufferedRootAdmission>,
        pool: MemoryPool,
        limits: BufferedReadLimits,
        bytes: usize,
    ) -> impl Future<Output = Result<BufferedPartition<V>, BufferedReadError>> + Send {
        self.open_buffered_root_with_admission_policy(cx, id, admission, pool, limits, bytes.into())
    }

    /// Reuse a matching live admission, selecting the supplied history policy
    /// only if complete cold history validation is still required.
    pub fn open_buffered_root_with_admission_policy(
        &self,
        cx: &impl BufferedReadCx,
        id: PartitionRootVersion,
        admission: Option<super::BufferedRootAdmission>,
        pool: MemoryPool,
        limits: BufferedReadLimits,
        counts: BufferedHistoryCounts,
    ) -> impl Future<Output = Result<BufferedPartition<V>, BufferedReadError>> + Send {
        let options = RootOpenOptions {
            proof: admission.map(BufferedAdmissionProof::Captured),
            history_counts: counts,
            ..Default::default()
        };
        async move {
            self.clone()
                .with_buffered_reads(pool.clone())
                .open_buffered_root_inner(cx, id, pool, limits, options)
                .await
        }
    }

    /// Reuse a complete admission already earned by this live publish lineage.
    /// The opaque receipts bind the exact root, identity key, namespace,
    /// coordinate, frontier and complete membership. An absent or stale match
    /// takes the ordinary full payload/history admission path; possessing a
    /// keyed root or publishing a raw root slot never mints this evidence.
    ///
    /// Immutable payloads are still authenticated on each cache miss. V6
    /// descriptors must agree with the previously admitted bytes. This owner
    /// API grants no Warden permission and does not create writer receipts.
    pub async fn open_buffered_root_with_receipts(
        &self,
        cx: &impl BufferedReadCx,
        id: PartitionRootVersion,
        receipts: &super::PublishReceipts,
        pool: MemoryPool,
        limits: BufferedReadLimits,
    ) -> Result<BufferedPartition<V>, BufferedReadError> {
        self.clone()
            .with_buffered_reads(pool.clone())
            .open_buffered_root_inner(
                cx,
                id,
                pool,
                limits,
                RootOpenOptions {
                    proof: receipts
                        .root_memo
                        .as_ref()
                        .map(BufferedAdmissionProof::Borrowed),
                    ..Default::default()
                },
            )
            .await
    }

    async fn decode_buffered_root(
        &self,
        cx: &impl StorageReadCx,
        id: PartitionRootVersion,
        limits: BufferedReadLimits,
        mut metadata: MemoryCharge,
        sized: bool,
    ) -> Result<DecodedBufferedRoot, BufferedReadError> {
        let (root, mut segments, root_frame_bytes) = self
            .get_root_and_segments_limited(
                cx,
                id,
                limits.max_root_bytes,
                limits.max_blocks,
                limits.max_vertex_patches,
                sized.then_some(&mut metadata),
            )
            .await?;
        Ok(DecodedBufferedRoot {
            root_frame_bytes,
            root,
            published: segments.descriptors.take(),
            metadata,
        })
    }

    async fn count_overlapping_edges(
        &self,
        cx: &impl BufferedReadCx,
        root: &PartitionRoot,
        hints: &[block_directory::HistoryHint],
        pool: &MemoryPool,
        bytes: usize,
        observe: &mut impl FnMut(RootReadEvent) -> Result<(), BufferedReadError>,
    ) -> Result<Option<edge_counts::IdentityCounts>, BufferedReadError> {
        let mut counts = None;
        for (at, (reference, hint)) in root.blocks.iter().zip(hints).enumerate() {
            cx.buffered_checkpoint()
                .map_err(BufferedReadError::Interrupted)?;
            if hint.isolated {
                continue;
            }
            let counters = match &mut counts {
                Some(counters) => counters,
                None => counts.insert(edge_counts::IdentityCounts::new(cx, pool, bytes)?),
            };
            let _workspace = pool.reserve(cx, OBJECT_WORKSPACE_BYTES)?;
            observe(RootReadEvent::ObjectStart)?;
            let encoded = self
                .get_bytes(cx, crate::DeltaBlockVersion(reference.block_id))
                .await?;
            observe(RootReadEvent::SourceBytes(encoded.len()))?;
            let rows = crate::read_block(
                self.k_oid.expose(),
                self.namespace,
                &encoded,
                reference.block_id,
            )
            .map_err(|error| {
                StoreError::MalformedRoot(crate::root::RootError::Block { at, error })
            })?;
            observe(RootReadEvent::Incidences(rows.len()))?;
            for row in rows {
                counters.note(row.eid.0);
            }
        }
        Ok(counts)
    }

    async fn count_overlapping_vertices(
        &self,
        cx: &impl BufferedReadCx,
        root: &PartitionRoot,
        isolated: &[bool],
        pool: &MemoryPool,
        bytes: usize,
        observe: &mut impl FnMut(RootReadEvent) -> Result<(), BufferedReadError>,
    ) -> Result<Option<edge_counts::IdentityCounts>, BufferedReadError> {
        let mut counts = None;
        for (at, reference) in root.vertex_patches.iter().enumerate() {
            cx.buffered_checkpoint()
                .map_err(BufferedReadError::Interrupted)?;
            if isolated.get(at) == Some(&true) {
                continue;
            }
            let counters = match &mut counts {
                Some(counters) => counters,
                None => counts.insert(edge_counts::IdentityCounts::new(cx, pool, bytes)?),
            };
            let _workspace = pool.reserve(cx, OBJECT_WORKSPACE_BYTES)?;
            let (rows, _encoded) = self
                .resolve_root_patch_observed(cx, at, reference, observe)
                .await?;
            // Multiple versions of one VId must all retain the original
            // lifetime, birth-ordinal and restatement checks. Only an identity
            // appearing exactly once in this root can omit cross-patch state.
            for row in rows.iter() {
                counters.note(row.vid.0);
            }
        }
        Ok(counts)
    }

    /// A failed global map can be replaced by exact per-identity-range maps.
    /// This runs only after every vertex descriptor matched its authenticated
    /// payload. Descriptor pruning therefore cannot hide a conflicting version.
    async fn validate_partitioned_vertex_history(
        &self,
        cx: &impl BufferedReadCx,
        input: PartitionedVertexHistory<'_>,
        refusal: BufferedReadError,
        observe: &mut impl FnMut(HistoryReadEvent) -> Result<(), BufferedReadError>,
    ) -> Result<(), BufferedReadError> {
        let PartitionedVertexHistory {
            root,
            patches,
            isolated,
            counts,
            pool,
        } = input;
        if patches.len() != root.vertex_patches.len()
            || isolated.is_some_and(|values| values.len() != patches.len())
        {
            return Err(
                StoreError::MalformedRoot(crate::root::RootError::InvalidDescriptor).into(),
            );
        }
        let mut envelope: Option<HistoryRange> = None;
        for (at, patch) in patches.iter().enumerate() {
            observe(HistoryReadEvent::Inspect)?;
            if isolated.is_some_and(|values| values[at]) {
                continue;
            }
            if let Some(((first, _), last)) = patch.first.zip(patch.last) {
                envelope = Some(envelope.map_or(
                    HistoryRange {
                        first: first.0,
                        last: last.0,
                    },
                    |range| HistoryRange {
                        first: range.first.min(first.0),
                        last: range.last.max(last.0),
                    },
                ));
            }
        }
        let Some(range) = envelope else {
            return Err(refusal);
        };
        let mut partitions = HistoryPartitions::new(cx, pool, range)?;
        // The original whole-population pass already refused. Start with its
        // two children, avoiding a redundant reread of the same failing map.
        let initial = partitions.next().expect("one initial history range");
        if !partitions.split(initial)? {
            return Err(refusal);
        }
        while let Some(range) = partitions.next() {
            observe(HistoryReadEvent::Inspect)?;
            let mut history =
                admission::VertexAdmission::new(cx, self, root, pool.clone(), counts, range)?;
            let mut retry = None;
            for (at, (reference, patch)) in root.vertex_patches.iter().zip(patches).enumerate() {
                observe(HistoryReadEvent::Inspect)?;
                if isolated.is_some_and(|values| values[at])
                    || !patch
                        .first
                        .zip(patch.last)
                        .is_some_and(|((first, _), last)| range.overlaps(first.0, last.0))
                {
                    continue;
                }
                let _workspace = pool.reserve(cx, OBJECT_WORKSPACE_BYTES)?;
                let (rows, _encoded) = self
                    .resolve_root_patch_observed(cx, at, reference, &mut |event| {
                        observe(HistoryReadEvent::Read(event))
                    })
                    .await?;
                match history
                    .observe_patch(cx, at, &rows, &mut |event| {
                        observe(HistoryReadEvent::Read(event))
                    })
                    .await
                {
                    Ok(()) => {}
                    Err(error) if history.map_exhausted() && history.can_partition() => {
                        retry = Some(error);
                        break;
                    }
                    Err(error) => return Err(error),
                }
            }
            // Partial maps and their charges must disappear before either
            // child starts from the original publication order again.
            drop(history);
            if let Some(error) = retry
                && !partitions.split(range)?
            {
                return Err(error);
            }
        }
        Ok(())
    }

    async fn open_buffered_root_inner(
        &self,
        cx: &impl BufferedReadCx,
        id: PartitionRootVersion,
        pool: MemoryPool,
        limits: BufferedReadLimits,
        options: RootOpenOptions<'_>,
    ) -> Result<BufferedPartition<V>, BufferedReadError> {
        let RootOpenOptions {
            proof,
            selected,
            history_counts,
        } = options;
        let explicit_count_bytes = history_counts.explicit_bytes();
        if (1..edge_counts::MIN_BYTES).contains(&explicit_count_bytes) {
            return Err(BufferedReadError::Limit {
                resource: "edge history counter capacity",
                requested: edge_counts::MIN_BYTES,
                limit: explicit_count_bytes,
            });
        }
        cx.buffered_checkpoint()
            .map_err(BufferedReadError::Interrupted)?;
        let buffer = ExtentBuffer::new(pool.clone(), limits.buffer)?;
        // Bind the reservation first so it drops after the decoded metadata.
        let DecodedBufferedRoot {
            root_frame_bytes,
            mut metadata,
            root,
            published,
        } = match selected {
            Some(mut decoded) => {
                // Legacy roots synthesize descriptors during admission. Restore
                // the opening allowance before allocating those vectors.
                if decoded.published.is_none() {
                    let additional = limits
                        .retained_metadata_bytes(
                            &decoded.root,
                            decoded.root.blocks.len(),
                            decoded.root.vertex_patches.len(),
                        )?
                        .saturating_sub(decoded.metadata.bytes());
                    decoded.metadata.grow(cx, additional)?;
                }
                decoded
            }
            None => {
                let mut metadata = pool.reserve(cx, limits.metadata_bytes()?)?;
                let sized = limits.use_sized_root(cx, &mut metadata)?;
                self.decode_buffered_root(cx, id, limits, metadata, sized)
                    .await?
            }
        };
        let identity = self.root_identity_domain();
        let binding_matches = |binding: &super::RootBinding| {
            binding.identity == identity
                && binding.root == id
                && binding.graph == root.graph
                && binding.branch == root.branch
                && binding.published_at == root.published_at
        };
        let trusted = match proof {
            Some(BufferedAdmissionProof::Borrowed(memo))
                if memo.partition == root.partition
                    && memo.blocks == root.blocks
                    && memo.patches == root.vertex_patches
                    && memo.binding.as_ref().is_some_and(binding_matches) =>
            {
                Some(&memo.descriptors)
            }
            _ => None,
        };
        if trusted
            .zip(published.as_ref())
            .is_some_and(|(admitted, stored)| admitted != stored)
        {
            return Err(
                StoreError::MalformedRoot(crate::root::RootError::InvalidDescriptor).into(),
            );
        }
        // The verified root identity commits to its complete stored
        // descriptors, including those in authenticated metadata segments.
        // Legacy roots still need the complete walk to construct descriptors.
        let certified = trusted.is_some()
            || matches!(
                proof,
                Some(BufferedAdmissionProof::Captured(admission))
                    if published.is_some()
                        && admission.partition == root.partition
                        && admission.binding.verified_root == id
                        && binding_matches(&admission.binding)
            );
        let verify_published = published.is_some();
        let (mut blocks, mut patches) = match (published, trusted) {
            (Some(stored), _) => (stored.blocks, stored.patches),
            (None, Some(admitted)) => (admitted.blocks.clone(), admitted.patches.clone()),
            (None, None) => (
                Vec::with_capacity(root.blocks.len()),
                Vec::with_capacity(root.vertex_patches.len()),
            ),
        };
        // Retain one charged descriptor per reference. A cold V6 open compares
        // each entry with its payload. A legacy open fills the reserved slots.
        // Incoming and refaulted objects keep their independent reservations.
        limits.retain_root_charge(&mut metadata, &root, blocks.capacity(), patches.capacity())?;
        let mut work = 0;
        let mut early_blocks = None;
        let mut early_patches = None;
        if !certified {
            let mut descriptors_match = !verify_published
                || (blocks.len() == root.blocks.len()
                    && patches.len() == root.vertex_patches.len());
            let mut hints = None;
            if verify_published
                && blocks.len() == root.blocks.len()
                && (explicit_count_bytes != 0
                    || edge_admission::may_exhaust_edge_history(blocks.len(), &pool))
            {
                let mut control = || {
                    cx.buffered_checkpoint()
                        .map_err(BufferedReadError::Interrupted)?;
                    advance(&mut work, 1, limits.max_work)
                };
                let directory =
                    block_directory::BlockDirectory::new(&blocks, cx, &pool, &mut control)?;
                hints = Some(directory.history_hints(&blocks, cx, &pool, &mut control)?);
                early_blocks = Some(directory);
            }
            let mut edge_history = Some(edge_admission::EdgeAdmission::new(
                cx,
                &pool,
                !root.blocks.is_empty(),
            )?);
            let mut edge_history_refusal = None;
            let history_count_bytes = match (history_counts, hints.as_ref()) {
                (BufferedHistoryCounts::Automatic, Some(hints)) => {
                    let mut rows = 0usize;
                    let mut source = 0usize;
                    let mut planned_work = 0usize;
                    for (block, hint) in blocks.iter().zip(hints.iter()) {
                        cx.buffered_checkpoint()
                            .map_err(BufferedReadError::Interrupted)?;
                        advance(&mut work, 1, limits.max_work)?;
                        // The ordinary payload walk is mandatory regardless
                        // of whether a counter table is selected.
                        source = source.saturating_add(block.block.len());
                        planned_work = planned_work.saturating_add(1 + block.rows);
                        if let Some(properties) = block.properties {
                            source = source.saturating_add(properties.len());
                            planned_work = planned_work.saturating_add(1);
                        }
                        if !hint.isolated {
                            rows = rows.saturating_add(block.rows);
                            source = source.saturating_add(block.block.len());
                            planned_work = planned_work.saturating_add(1 + block.rows);
                        }
                    }
                    for patch in &patches {
                        cx.buffered_checkpoint()
                            .map_err(BufferedReadError::Interrupted)?;
                        advance(&mut work, 1, limits.max_work)?;
                        source = source.saturating_add(patch.extent.len());
                        planned_work = planned_work.saturating_add(1 + patch.rows);
                    }
                    // Leave the final patch-directory construction its
                    // existing bounded heap-sort allowance. Birth refaults
                    // still spend their actual bytes/work during validation.
                    let height = patches.len().checked_ilog2().unwrap_or(0) as usize;
                    planned_work =
                        planned_work.saturating_add(patches.len().saturating_mul(3 * height + 4));
                    if edge_admission::may_exhaust_routed_history(rows, &pool)
                        && source <= limits.max_source_bytes
                        && work.saturating_add(planned_work) <= limits.max_work
                    {
                        BufferedHistoryCounts::automatic_bytes(&pool, rows)
                    } else {
                        0
                    }
                }
                (BufferedHistoryCounts::Automatic | BufferedHistoryCounts::Disabled, _) => 0,
                (BufferedHistoryCounts::Bytes(bytes), _) => bytes,
            };
            let mut source_bytes = 0usize;
            let observe = |work: &mut usize, source_bytes: &mut usize, event| {
                cx.buffered_checkpoint()
                    .map_err(BufferedReadError::Interrupted)?;
                match event {
                    RootReadEvent::ObjectStart => {
                        limit(
                            "buffered source bytes",
                            source_bytes.saturating_add(1),
                            limits.max_source_bytes,
                        )?;
                        advance(work, 1, limits.max_work)
                    }
                    RootReadEvent::SourceBytes(bytes) => {
                        *source_bytes = source_bytes
                            .checked_add(bytes)
                            .ok_or(BufferedReadError::SizeOverflow)?;
                        limit(
                            "buffered source bytes",
                            *source_bytes,
                            limits.max_source_bytes,
                        )
                    }
                    RootReadEvent::Incidences(rows) | RootReadEvent::VertexVersions(rows) => {
                        advance(work, rows, limits.max_work)
                    }
                }
            };
            let counts = if history_count_bytes != 0
                && let Some(hints) = &hints
            {
                self.count_overlapping_edges(
                    cx,
                    &root,
                    hints,
                    &pool,
                    history_count_bytes,
                    &mut |event| observe(&mut work, &mut source_bytes, event),
                )
                .await?
            } else {
                None
            };
            for (at, reference) in root.blocks.iter().enumerate() {
                let _workspace = pool.reserve(cx, OBJECT_WORKSPACE_BYTES)?;
                observe(&mut work, &mut source_bytes, RootReadEvent::ObjectStart)?;
                // Keep decoding in this future: the ordinary open's optional
                // blocking-pool decode could outlive a dropped admission future
                // and thus outlive this affine workspace charge. For the same
                // reason no hosted patch is prefetched: admission reads it.
                let bytes = self
                    .get_bytes(cx, crate::DeltaBlockVersion(reference.block_id))
                    .await?;
                let decoded = crate::decode_block_with_properties(&bytes);
                let read = self
                    .admit_root_block(
                        cx,
                        at,
                        root.partition,
                        reference,
                        Ok(((bytes, decoded), None)),
                        &mut |event| observe(&mut work, &mut source_bytes, event),
                    )
                    .await?;
                let (entries, _, predecessor) = &read.resolved;
                let routed = hints.as_ref().and_then(|hints| hints.get(at)).map(|hint| {
                    edge_admission::RoutedFamily {
                        descriptors: &blocks,
                        expected: (hint.previous != at)
                            .then(|| root.blocks[hint.previous].block_id),
                        isolated: hint.isolated,
                        counts: counts.as_ref(),
                        range: None,
                    }
                });
                if let Some(history) = edge_history.as_mut() {
                    let result = history.observe_block(
                        cx,
                        at,
                        reference.block_id,
                        entries,
                        *predecessor,
                        routed,
                    );
                    match result {
                        Err(BufferedReadError::Memory(
                            error @ MemoryError::ResourceExhausted { .. },
                        )) if history_counts == BufferedHistoryCounts::Automatic
                            && (!verify_published || blocks.len() == root.blocks.len())
                            && history.map_exhausted() =>
                        {
                            edge_history_refusal = Some(error);
                            drop(edge_history.take());
                            if hints.is_none() && verify_published {
                                // A small initial row estimate can miss a long
                                // content-version chain. Build routing only now,
                                // after dropping its exhausted history. These
                                // hints remain provisional until every payload
                                // has matched its descriptor below.
                                let mut control = || {
                                    cx.buffered_checkpoint()
                                        .map_err(BufferedReadError::Interrupted)?;
                                    advance(&mut work, 1, limits.max_work)
                                };
                                let directory = block_directory::BlockDirectory::new(
                                    &blocks,
                                    cx,
                                    &pool,
                                    &mut control,
                                )?;
                                hints = Some(directory.history_hints(
                                    &blocks,
                                    cx,
                                    &pool,
                                    &mut control,
                                )?);
                                early_blocks = Some(directory);
                                let hint = hints
                                    .as_ref()
                                    .and_then(|hints| hints.get(at))
                                    .ok_or_else(|| {
                                        StoreError::MalformedRoot(
                                            crate::root::RootError::InvalidDescriptor,
                                        )
                                    })?;
                                if hint.isolated {
                                    // This block's ordinary map may have stopped
                                    // before its final row. Replay will skip an
                                    // isolated range, so complete its local law
                                    // now and charge this additional row visit.
                                    observe(
                                        &mut work,
                                        &mut source_bytes,
                                        RootReadEvent::Incidences(entries.len()),
                                    )?;
                                }
                                edge_admission::check_routed_block(
                                    cx,
                                    &pool,
                                    at,
                                    entries,
                                    *predecessor,
                                    &edge_admission::RoutedFamily {
                                        descriptors: &blocks,
                                        expected: (hint.previous != at)
                                            .then(|| root.blocks[hint.previous].block_id),
                                        isolated: hint.isolated,
                                        counts: counts.as_ref(),
                                        range: None,
                                    },
                                )?;
                            }
                        }
                        result => result?,
                    }
                } else if let Some(route) = &routed {
                    // A deferred map does not defer predecessor or isolated
                    // block history checks. Nothing may be hidden by a range
                    // until the complete initial payload walk has succeeded.
                    edge_admission::check_routed_block(
                        cx,
                        &pool,
                        at,
                        entries,
                        *predecessor,
                        route,
                    )?;
                }
                let actual = BlockDescriptor {
                    block: descriptor(reference.block_id, &read.bytes)?,
                    properties: read
                        .property_patch
                        .as_ref()
                        .map(|(id, bytes)| descriptor(*id, bytes))
                        .transpose()?,
                    summary: BlockSummary::from_entries(entries),
                    rows: entries.len(),
                };
                if verify_published {
                    descriptors_match &= blocks.get(at) == Some(&actual);
                } else {
                    blocks.push(actual);
                }
            }
            // Vertex history reads only vertex patches. Release the completed
            // edge validator, then its reservations, before this second walk.
            drop(edge_history);
            if let Some(original_refusal) = edge_history_refusal {
                if !descriptors_match {
                    return Err(StoreError::MalformedRoot(
                        crate::root::RootError::InvalidDescriptor,
                    )
                    .into());
                }
                if hints.is_none() {
                    // Legacy roots acquire descriptors only after every
                    // payload has authenticated. Never route from a prefix:
                    // a later block can overlap an earlier identity range.
                    let mut control = || {
                        cx.buffered_checkpoint()
                            .map_err(BufferedReadError::Interrupted)?;
                        advance(&mut work, 1, limits.max_work)
                    };
                    let directory =
                        block_directory::BlockDirectory::new(&blocks, cx, &pool, &mut control)?;
                    hints = Some(directory.history_hints(&blocks, cx, &pool, &mut control)?);
                    early_blocks = Some(directory);
                }
                let hints = hints.as_ref().ok_or_else(|| {
                    StoreError::MalformedRoot(crate::root::RootError::InvalidDescriptor)
                })?;
                if !verify_published {
                    // The exhausted ordinary map could not finish family
                    // predecessor or isolated-block checks. Complete them
                    // before any range replay is allowed to omit a block.
                    edge_admission::validate_synthesized_routing(
                        self,
                        cx,
                        edge_admission::PartitionedHistory {
                            root: &root,
                            descriptors: &blocks,
                            hints,
                            counts: counts.as_ref(),
                        },
                        &pool,
                        &mut |event| match event {
                            HistoryReadEvent::Inspect => {
                                cx.buffered_checkpoint()
                                    .map_err(BufferedReadError::Interrupted)?;
                                advance(&mut work, 1, limits.max_work)
                            }
                            HistoryReadEvent::Read(event) => {
                                observe(&mut work, &mut source_bytes, event)
                            }
                        },
                    )
                    .await?;
                }
                edge_admission::validate_partitioned(
                    self,
                    cx,
                    edge_admission::PartitionedHistory {
                        root: &root,
                        descriptors: &blocks,
                        hints,
                        counts: counts.as_ref(),
                    },
                    &pool,
                    original_refusal,
                    &mut |event| match event {
                        HistoryReadEvent::Inspect => {
                            cx.buffered_checkpoint()
                                .map_err(BufferedReadError::Interrupted)?;
                            advance(&mut work, 1, limits.max_work)
                        }
                        HistoryReadEvent::Read(event) => {
                            observe(&mut work, &mut source_bytes, event)
                        }
                    },
                )
                .await?;
            }
            drop(counts);
            drop(hints);
            // A root descriptor covers at most MAX_PATCH_ROWS. If even that
            // population fits beside a decoded object, keep the original
            // admission and avoid building a second index during the walk.
            let mut isolated = None;
            if verify_published
                && patches.len() == root.vertex_patches.len()
                && (explicit_count_bytes != 0
                    || admission::may_exhaust_vertex_history(patches.len(), &pool))
            {
                let mut control = || {
                    cx.buffered_checkpoint()
                        .map_err(BufferedReadError::Interrupted)?;
                    advance(&mut work, 1, limits.max_work)
                };
                let directory =
                    patch_directory::PatchDirectory::new(&patches, cx, &pool, &mut control)?;
                if let patch_directory::PatchDirectory::Indexed(index) = &directory {
                    isolated =
                        Some(index.isolated_patches(patches.len(), cx, &pool, &mut control)?);
                }
                early_patches = Some(directory);
            }
            let vertex_count_bytes = match (history_counts, isolated.as_ref()) {
                (BufferedHistoryCounts::Automatic, Some(isolated)) => {
                    let mut rows = 0usize;
                    let mut source = source_bytes;
                    let mut planned_work = 0usize;
                    for (patch, isolated) in patches.iter().zip(isolated.iter()) {
                        cx.buffered_checkpoint()
                            .map_err(BufferedReadError::Interrupted)?;
                        advance(&mut work, 1, limits.max_work)?;
                        source = source.saturating_add(patch.extent.len());
                        planned_work = planned_work.saturating_add(1 + patch.rows);
                        if !isolated {
                            rows = rows.saturating_add(patch.rows);
                            source = source.saturating_add(patch.extent.len());
                            planned_work = planned_work.saturating_add(1 + patch.rows);
                        }
                    }
                    if early_blocks.is_none() {
                        // Four heap-sorted routes, two augmented intervals and
                        // the initial fill still belong to the original open.
                        let height = blocks.len().checked_ilog2().unwrap_or(0) as usize;
                        planned_work = planned_work
                            .saturating_add(blocks.len().saturating_mul(12 * height + 16));
                    }
                    if admission::may_exhaust_overlapping_history(rows, &pool)
                        && source <= limits.max_source_bytes
                        && work.saturating_add(planned_work) <= limits.max_work
                    {
                        BufferedHistoryCounts::automatic_bytes(&pool, rows)
                    } else {
                        0
                    }
                }
                (BufferedHistoryCounts::Automatic | BufferedHistoryCounts::Disabled, _) => 0,
                (BufferedHistoryCounts::Bytes(bytes), _) => bytes,
            };
            let vertex_counts = if vertex_count_bytes != 0
                && let Some(isolated) = &isolated
            {
                self.count_overlapping_vertices(
                    cx,
                    &root,
                    isolated,
                    &pool,
                    vertex_count_bytes,
                    &mut |event| observe(&mut work, &mut source_bytes, event),
                )
                .await?
            } else {
                None
            };
            // A disjoint publication cannot restate a vertex across patches.
            // Each patch still has to decode and match its exact descriptor
            // before this root can be returned, including every local lifetime.
            let mut vertex_history = if matches!(
                early_patches,
                Some(patch_directory::PatchDirectory::PublicationOrder { .. })
            ) {
                None
            } else {
                Some(admission::VertexAdmission::new(
                    cx,
                    self,
                    &root,
                    pool.clone(),
                    vertex_counts.as_ref(),
                    HistoryRange::FULL,
                )?)
            };
            let mut vertex_replay = None;
            for (at, reference) in root.vertex_patches.iter().enumerate() {
                let _workspace = pool.reserve(cx, OBJECT_WORKSPACE_BYTES)?;
                let (rows, bytes) = self
                    .resolve_root_patch_observed(cx, at, reference, &mut |event| {
                        observe(&mut work, &mut source_bytes, event)
                    })
                    .await?;
                // The canonical decoder already proved ordering, birth ordinals
                // and contiguous lifetimes inside this patch. The disjointness
                // proof becomes authoritative only after *every* descriptor has
                // matched its decoded payload below.
                if let Some(history) = vertex_history.as_mut()
                    && !isolated
                        .as_ref()
                        .is_some_and(|fences| fences.get(at) == Some(&true))
                    && let Err(error) = history
                        .observe_patch(cx, at, &rows, &mut |event| {
                            observe(&mut work, &mut source_bytes, event)
                        })
                        .await
                {
                    if history_counts == BufferedHistoryCounts::Automatic
                        && (!verify_published || patches.len() == root.vertex_patches.len())
                        && history.map_exhausted()
                        && history.can_partition()
                    {
                        vertex_replay = Some(error);
                        // Complete payload and descriptor checks with the failed
                        // map released. Legacy roots synthesize descriptors here;
                        // V6 roots must match every published descriptor.
                        drop(vertex_history.take());
                    } else {
                        return Err(error);
                    }
                }
                let actual = PatchDescriptor {
                    extent: descriptor(reference.patch_id, &bytes)?,
                    first: rows.first().map(|row| (row.vid, row.created_at)),
                    last: rows.last().map(|row| row.vid),
                    rows: rows.len(),
                };
                if verify_published {
                    descriptors_match &= patches.get(at) == Some(&actual);
                } else {
                    patches.push(actual);
                }
            }
            drop(vertex_history);
            // Preserve the priority of a later source, quota or history error.
            if !descriptors_match {
                return Err(
                    StoreError::MalformedRoot(crate::root::RootError::InvalidDescriptor).into(),
                );
            }
            if let Some(refusal) = vertex_replay {
                self.validate_partitioned_vertex_history(
                    cx,
                    PartitionedVertexHistory {
                        root: &root,
                        patches: &patches,
                        isolated: isolated.as_ref().map(|fences| fences.as_slice()),
                        counts: vertex_counts.as_ref(),
                        pool: &pool,
                    },
                    refusal,
                    &mut |event| match event {
                        HistoryReadEvent::Inspect => {
                            cx.buffered_checkpoint()
                                .map_err(BufferedReadError::Interrupted)?;
                            advance(&mut work, 1, limits.max_work)
                        }
                        HistoryReadEvent::Read(event) => {
                            observe(&mut work, &mut source_bytes, event)
                        }
                    },
                )
                .await?;
            }
            drop(vertex_counts);
        } else {
            for _ in 0..blocks.len().saturating_add(patches.len()) {
                cx.buffered_checkpoint()
                    .map_err(BufferedReadError::Interrupted)?;
                advance(&mut work, 1, limits.max_work)?;
            }
        }
        let patch_directory = match early_patches {
            Some(directory) => directory,
            None => patch_directory::PatchDirectory::new(&patches, cx, &pool, &mut || {
                cx.buffered_checkpoint()
                    .map_err(BufferedReadError::Interrupted)?;
                advance(&mut work, 1, limits.max_work)
            })?,
        };
        // Publication (V6), or this open's complete legacy walk, authenticated
        // descriptor topology before these fences may exclude payloads.
        let block_directory = match early_blocks {
            Some(directory) => directory,
            None => block_directory::BlockDirectory::new(&blocks, cx, &pool, &mut || {
                cx.buffered_checkpoint()
                    .map_err(BufferedReadError::Interrupted)?;
                advance(&mut work, 1, limits.max_work)
            })?,
        };
        cx.buffered_checkpoint()
            .map_err(BufferedReadError::Interrupted)?;
        Ok(BufferedPartition {
            scan_owner: Arc::new(()),
            store: self.clone(),
            root_id: id,
            root_frame_bytes,
            root,
            blocks,
            patches,
            patch_directory,
            block_directory,
            buffer,
            limits,
            native_run_limits: None,
            _metadata: metadata,
        })
    }
}

impl<V: Vfs> BufferedPartition<V> {
    pub(crate) fn scan_owner(&self) -> &Arc<()> {
        &self.scan_owner
    }

    pub const fn root_id(&self) -> PartitionRootVersion {
        self.root_id
    }
    pub const fn root(&self) -> &PartitionRoot {
        &self.root
    }
    pub fn pool(&self) -> &MemoryPool {
        self.buffer.memory_pool()
    }
    pub const fn stats(&self) -> BufferStats {
        self.buffer.stats()
    }

    /// Opt into native typed-edge scans and join/probe incidence requests from
    /// durable relation runs plus their complete post-seal histories. The first
    /// demanded source admits a decode bound from authenticated run contents,
    /// retained suffix blocks and a compact identity locator through this
    /// reader's source pool.
    /// Enabling the mode prepares a charged sequence directory over admitted
    /// block metadata once. Its setup spends the source work limit; later
    /// suffix cursors skip entire pre-seal subtrees without revisiting them.
    /// Disabling the mode refunds that directory. A refused setup leaves the
    /// prior mode and detached-cursor ownership unchanged.
    /// No image is loaded by this setter or by constructing an unpolled cursor.
    /// A join driver retains at most one independent incident
    /// relation beside its root source, with both charged to the same pool.
    ///
    /// Only floor-zero runs with authenticated coverage through this pinned
    /// generation, directly or with the complete suffix, may replace its
    /// historical candidate domain. The incidence ceiling covers base versions
    /// plus raw suffix statements before suffix topology loading. Suffix
    /// properties stay in immutable storage: only the visible winning row's
    /// requested values are faulted, under the ordinary cache and output
    /// reservations. Complete initial root admission is still required.
    /// Pruned, untyped and selected-root scans keep their ordinary root source; typed incidents
    /// may still select an eligible run. Encoded extents admit frame scratch and
    /// authenticated-header-derived erasure decoder capacity through this same
    /// source pool, including when the selected object lives inside a pack.
    /// Repair tries indexed packs and loose copies; newly published repair
    /// packs require reopening, since their retained index metadata is not
    /// owned by this query's temporary extent reservation.
    /// A selected run or suffix corruption, cancellation or quota failure is
    /// terminal.
    pub fn set_native_run_limits(
        &mut self,
        cx: &impl BufferedReadCx,
        limits: Option<crate::tiered::sealed::SealedLimits>,
    ) -> Result<(), BufferedReadError> {
        cx.buffered_checkpoint()
            .map_err(BufferedReadError::Interrupted)?;
        if let Some(limits) = limits {
            BufferedReadLimits::validate_native_run_limits(limits)?;
            let pool = self.pool().clone();
            let maximum = self.limits.max_work;
            let mut work = 0;
            self.block_directory
                .prepare_sequences(&self.root.blocks, cx, &pool, &mut || {
                    cx.buffered_checkpoint()
                        .map_err(BufferedReadError::Interrupted)?;
                    advance(&mut work, 1, maximum)
                })?;
        }
        if self.native_run_limits != limits {
            // Detached positions retain decoder/pool admission from this
            // exact profile. A profile change cannot adopt their old charges.
            self.scan_owner = Arc::new(());
            self.native_run_limits = limits;
            if limits.is_none() {
                self.block_directory.clear_sequences();
            }
        }
        Ok(())
    }

    /// Open a lazy canonical vertex cursor at one fixed historical cut. Heap
    /// admission precedes allocation; source work starts on its first pull.
    /// The patch heads come from initial authenticated admission, so opening a
    /// cursor does not fault every payload merely to discover its first key.
    pub fn vertex_scan(
        &mut self,
        cx: &QueryCx,
        as_of: CommitSeq,
    ) -> Result<BufferedVertexScan<'_, V>, BufferedReadError> {
        self.begin(cx, as_of)?;
        // This is the directory's already authenticated full-width range
        // proof, not a guess from publication order or a runtime heuristic.
        let next_disjoint_patch = matches!(
            &self.patch_directory,
            patch_directory::PatchDirectory::PublicationOrder { .. }
        )
        .then_some(0);
        let head_capacity = if next_disjoint_patch.is_some() {
            self.patches.len().min(1)
        } else {
            self.patches.len()
        };
        let bytes = head_capacity
            .checked_mul(HISTORY_ENTRY_BYTES)
            .and_then(|bytes| bytes.checked_add(1024))
            .ok_or(BufferedReadError::SizeOverflow)?;
        let head_charge = self.buffer.reserve_scratch(cx, bytes)?;
        let mut heads = BinaryHeap::new();
        heads
            .try_reserve_exact(head_capacity)
            .map_err(|_| MemoryError::AllocationFailed { requested: bytes })?;
        let allocated = heads
            .capacity()
            .checked_mul(size_of::<Reverse<VertexScanHead>>())
            .ok_or(BufferedReadError::SizeOverflow)?;
        limit("buffered scan heap bytes", allocated, bytes)?;
        let work_limit = self.limits.max_work;
        Ok(BufferedVertexScan {
            partition: self,
            as_of,
            heads,
            head_charge: Some(head_charge),
            next_disjoint_patch,
            images: VertexScanImages::default(),
            initialized: false,
            done: false,
            work: 0,
            work_limit,
        })
    }

    /// Loan this same partition back to an existing vertex merge. The caller
    /// owns the cumulative source allowance shared with its other cursors; it
    /// may advance that allowance, but cannot reset previously charged work.
    /// A first loan uses the ordinary lazy constructor and its heap admission.
    pub(crate) fn vertex_scan_from_state(
        &mut self,
        cx: &QueryCx,
        as_of: CommitSeq,
        state: Option<BufferedVertexScanState>,
        work: usize,
        work_limit: usize,
    ) -> Result<BufferedVertexScan<'_, V>, BufferedReadError> {
        limit("buffered source work", work, work_limit)?;
        if work_limit > self.limits.max_work {
            return Err(BufferedReadError::Buffer(BufferError::InvalidLoad));
        }
        let Some(state) = state else {
            let mut scan = self.vertex_scan(cx, as_of)?;
            scan.work = work;
            scan.work_limit = work_limit;
            return Ok(scan);
        };
        self.begin(cx, as_of)?;
        if !Arc::ptr_eq(&state.owner, &self.scan_owner)
            || state.root != self.root_id
            || state.as_of != as_of
            || work < state.work
            || work_limit > state.work_limit
        {
            return Err(BufferedReadError::Buffer(BufferError::InvalidLoad));
        }
        Ok(BufferedVertexScan {
            partition: self,
            as_of,
            heads: state.heads,
            head_charge: state.head_charge,
            next_disjoint_patch: state.next_disjoint_patch,
            images: state.images,
            initialized: state.initialized,
            done: state.done,
            work,
            work_limit,
        })
    }

    /// Restore an affine merge position to the same admitted partition. A
    /// state from another open is refused even when both roots are identical:
    /// cached allocations, pool admission and decoder profiles are not
    /// transferable. This performs no I/O and cannot reset work or revive a
    /// closed/exhausted position.
    pub fn resume_vertex_scan(
        &mut self,
        cx: &QueryCx,
        state: BufferedVertexScanState,
    ) -> Result<BufferedVertexScan<'_, V>, BufferedReadError> {
        let as_of = state.as_of;
        let work = state.work;
        let work_limit = state.work_limit;
        self.vertex_scan_from_state(cx, as_of, Some(state), work, work_limit)
    }

    fn begin(&self, cx: &QueryCx, as_of: CommitSeq) -> Result<(), BufferedReadError> {
        cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
        if as_of.0 > self.root.published_at.0 {
            return Err(BufferedReadError::BeyondPublication {
                requested: as_of,
                publication: self.root.published_at,
            });
        }
        Ok(())
    }

    async fn pin(
        &mut self,
        cx: &QueryCx,
        kind: super::StoredObjectKind,
        key: ExtentKey,
        admission: Admission,
    ) -> Result<BufferHandle, BufferedReadError> {
        match self.buffer.prepare(cx, key, admission)? {
            PreparedExtent::Resident(handle) => Ok(handle),
            PreparedExtent::Load(mut pending) => {
                self.store
                    .read_object_exact_kind(
                        cx,
                        kind,
                        key.object(),
                        key.checksum(),
                        pending.as_mut(),
                    )
                    .await?;
                Ok(self.buffer.complete(cx, pending)?)
            }
        }
    }

    // Only checksum-verified bytes pinned from this admitted generation reach
    // this selector. Initial admission already proved full property codecs,
    // object identity, format profile and all cross-patch history laws.
    fn decode_scan_patch(
        &self,
        at: usize,
        bytes: &[u8],
        properties: VertexPropertyAccess,
        selected_vertex: Option<VId>,
    ) -> Result<VertexPatchRows, BufferedReadError> {
        let descriptor = self.patches[at];
        let reference = &self.root.vertex_patches[at];
        let rows = match (properties, selected_vertex) {
            (VertexPropertyAccess::Read, Some(vid)) => {
                let rows = crate::vertex::read_admitted_patch_for_vertex(
                    self.store.k_oid.expose(),
                    self.store.namespace,
                    bytes,
                    crate::vertex::VertexPatchVersion(reference.patch_id),
                    self.store.decode_resolver(),
                    vid,
                )
                .map_err(|error| {
                    StoreError::MalformedRoot(crate::root::RootError::Patch { at, error })
                })?;
                let actual = crate::vertex::span_of_rows(&rows);
                let declared = (reference.first_seq, reference.last_seq);
                if actual != Some(declared) {
                    return Err(StoreError::MalformedRoot(
                        crate::root::RootError::PatchRangeMismatch {
                            at,
                            declared,
                            actual: actual.unwrap_or((CommitSeq(0), CommitSeq(0))),
                        },
                    )
                    .into());
                }
                rows
            }
            (VertexPropertyAccess::Read, None) => crate::root::resolve_patch_ref(
                self.store.k_oid.expose(),
                self.store.namespace,
                at,
                reference,
                bytes,
                self.store.decode_resolver(),
            )
            .map_err(StoreError::MalformedRoot)?,
            (VertexPropertyAccess::Skip, _) => crate::vertex::decode_admitted_patch_topology(bytes)
                .map_err(StoreError::MalformedPatch)?,
        };
        if rows.len() != descriptor.rows
            || rows.first().map(|row| (row.vid, row.created_at)) != descriptor.first
            || rows.last().map(|row| row.vid) != descriptor.last
            || (properties == VertexPropertyAccess::Skip
                && crate::vertex::span_of_rows(&rows)
                    != Some((reference.first_seq, reference.last_seq)))
        {
            return Err(BufferError::InvalidLoad.into());
        }
        Ok(rows)
    }

    fn decode_vertex_scan_frame(
        &self,
        at: usize,
        bytes: &[u8],
    ) -> Result<DecodedVertexPatch, BufferedReadError> {
        let (rows, ranges) = crate::vertex::decode_admitted_patch_topology_with_ranges(bytes)
            .map_err(StoreError::MalformedPatch)?;
        let rows = self.validate_vertex_point_patch(at, rows)?;
        let mut frame_bytes = Vec::new();
        frame_bytes
            .try_reserve_exact(bytes.len())
            .map_err(|_| MemoryError::AllocationFailed {
                requested: bytes.len(),
            })?;
        limit(
            "buffered scan frame bytes",
            frame_bytes.capacity(),
            bytes.len(),
        )?;
        frame_bytes.extend_from_slice(bytes);
        Ok(DecodedVertexPatch {
            patch: at,
            properties: VertexPropertyAccess::Skip,
            rows: rows.into_iter().collect(),
            frame: Some(VertexPropertyFrame {
                bytes: frame_bytes,
                ranges,
            }),
            has_next: false,
        })
    }

    // Only the selected row may own values; every other row is topology.
    // The complete admitted extent is authenticated before reusing its span,
    // routing descriptor or positional row locator.
    fn decode_vertex_point_patch(
        &self,
        at: usize,
        bytes: &[u8],
        selected: Option<(usize, Option<PropertySelection>)>,
    ) -> Result<VertexPatchRows, BufferedReadError> {
        let reference = &self.root.vertex_patches[at];
        let rows = match selected {
            Some((row, key)) => crate::vertex::read_admitted_patch_for_row(
                self.store.k_oid.expose(),
                self.store.namespace,
                bytes,
                crate::vertex::VertexPatchVersion(reference.patch_id),
                self.store.decode_resolver(),
                row,
                key,
            ),
            None => crate::vertex::read_admitted_patch_topology(
                self.store.k_oid.expose(),
                self.store.namespace,
                bytes,
                crate::vertex::VertexPatchVersion(reference.patch_id),
            ),
        }
        .map_err(|error| StoreError::MalformedRoot(crate::root::RootError::Patch { at, error }))?;
        self.validate_vertex_point_patch(at, rows)
    }

    fn decode_unique_vertex_point_patch(
        &self,
        at: usize,
        bytes: &[u8],
        vid: VId,
        keys: Option<PropertySelection>,
    ) -> Result<VertexPatchRows, BufferedReadError> {
        let expected = crate::vertex::VertexPatchVersion(self.root.vertex_patches[at].patch_id);
        let rows = match keys {
            Some(keys) => crate::vertex::read_admitted_patch_for_vertex_properties(
                self.store.k_oid.expose(),
                self.store.namespace,
                bytes,
                expected,
                self.store.decode_resolver(),
                vid,
                keys,
            ),
            None => crate::vertex::read_admitted_patch_for_vertex(
                self.store.k_oid.expose(),
                self.store.namespace,
                bytes,
                expected,
                self.store.decode_resolver(),
                vid,
            ),
        }
        .map_err(|error| StoreError::MalformedRoot(crate::root::RootError::Patch { at, error }))?;
        self.validate_vertex_point_patch(at, rows)
    }

    fn validate_vertex_point_patch(
        &self,
        at: usize,
        rows: VertexPatchRows,
    ) -> Result<VertexPatchRows, BufferedReadError> {
        let descriptor = self.patches[at];
        let reference = &self.root.vertex_patches[at];
        let actual = crate::vertex::span_of_rows(&rows);
        let declared = (reference.first_seq, reference.last_seq);
        if actual != Some(declared) {
            return Err(
                StoreError::MalformedRoot(crate::root::RootError::PatchRangeMismatch {
                    at,
                    declared,
                    actual: actual.unwrap_or((CommitSeq(0), CommitSeq(0))),
                })
                .into(),
            );
        }
        if rows.len() != descriptor.rows
            || rows.first().map(|row| (row.vid, row.created_at)) != descriptor.first
            || rows.last().map(|row| row.vid) != descriptor.last
        {
            return Err(BufferError::InvalidLoad.into());
        }
        Ok(rows)
    }

    // Resolve the same directory candidates as an ordinary point read, but
    // postpone value decoding until the historical winner is known. Keep at
    // most the final visited extent pinned: the common single-patch/final-winner
    // case needs no second buffer lookup or read, and replacing it never needs
    // two concurrent extent leases. Earlier winners refault only after this
    // nonwinning lease has been dropped.
    async fn vertex_point_winner(
        &mut self,
        cx: &QueryCx,
        vid: VId,
        as_of: CommitSeq,
        key: Option<PropertyKeyId>,
        work: &mut usize,
    ) -> Result<Option<VertexPointWinner>, BufferedReadError> {
        let maximum = self.limits.max_work;
        self.vertex_point_winner_with(
            cx,
            VertexPointRead {
                vid,
                as_of,
                access: VertexPointAccess::Properties(key.map(PropertySelection::one)),
                admission: Admission::Normal,
                defer_values: false,
            },
            None,
            &mut |event| event.point(cx, work, maximum),
        )
        .await
    }

    async fn vertex_point_winner_with<C: From<BufferedReadError>>(
        &mut self,
        cx: &QueryCx,
        request: VertexPointRead,
        mut output_charge: Option<&mut Option<MemoryCharge>>,
        control: &mut (impl FnMut(PointReadEvent) -> Result<(), C> + Send),
    ) -> Result<Option<VertexPointWinner>, C> {
        let VertexPointRead {
            vid,
            as_of,
            access,
            admission,
            defer_values,
        } = request;
        let mut result: Option<VertexPointLocator> = None;
        let mut ready = None;
        let mut last: Option<(usize, BufferHandle)> = None;
        let mut candidates = self.patch_directory.candidates(vid);
        while let Some(at) =
            self.patch_directory
                .next(&self.patches, &mut candidates, &mut || {
                    control(PointReadEvent::Directory)
                })?
        {
            let descriptor = self.patches[at];
            if self.root.vertex_patches[at].first_seq > as_of || !descriptor.may_contain(vid) {
                continue;
            }
            let reference = self.root.vertex_patches[at];
            // Exhaustion inspects no additional node: no lookahead can reorder
            // a later work refusal ahead of this candidate's source checks.
            // A flat validated span contains only creations at one sequence;
            // strict (VId, created_at) order permits at most one row per VId.
            // One-row patches provide the same uniqueness directly.
            let unique = !defer_values
                && last.is_none()
                && candidates.is_exhausted()
                && (descriptor.rows == 1 || reference.first_seq == reference.last_seq);
            control(PointReadEvent::Decode(descriptor.rows))?;
            drop(last.take());
            let _workspace = self.reserve_scan_workspace(cx)?;
            let bytes = self
                .pin(
                    cx,
                    super::StoredObjectKind::VertexPatch,
                    descriptor.extent,
                    admission,
                )
                .await?;
            let rows = match (access, unique) {
                // Initial admission plus the current extent checksum already
                // authenticate this projection. Retain its one topology parse
                // and transfer the winning row without a second decode.
                (VertexPointAccess::Topology, _) => {
                    self.decode_scan_patch(at, bytes.as_ref(), VertexPropertyAccess::Skip, None)?
                }
                (VertexPointAccess::Properties(key), true) => {
                    // In a one-row non-flat span, the upper sequence is exactly
                    // that row's retirement. Still authenticate/check all framing,
                    // but never decode values for an already-retired winner.
                    let retired = descriptor.rows == 1
                        && reference.first_seq < reference.last_seq
                        && reference.last_seq <= as_of;
                    if retired {
                        self.decode_vertex_point_patch(at, bytes.as_ref(), None)?
                    } else {
                        self.decode_unique_vertex_point_patch(at, bytes.as_ref(), vid, key)?
                    }
                }
                (VertexPointAccess::Properties(_), false) => {
                    self.decode_vertex_point_patch(at, bytes.as_ref(), None)?
                }
            };
            for (row_at, row) in rows.into_iter().enumerate() {
                control(PointReadEvent::Row)?;
                if row.vid == vid
                    && row.created_at <= as_of
                    && result.is_none_or(|old| {
                        (old.created_at, old.patch, old.row) <= (row.created_at, at, row_at)
                    })
                {
                    // Plain points reserve their result before history work.
                    // Governed sources reserve only at the first winner, just
                    // as before: missing identities need no output workspace,
                    // and later history cannot outrun a memory refusal here.
                    if let Some(charge) = output_charge.as_deref_mut()
                        && charge.is_none()
                    {
                        *charge = Some(self.reserve_scan_workspace(cx)?);
                    }
                    result = Some(VertexPointLocator {
                        patch: at,
                        row: row_at,
                        vid: row.vid,
                        birth_ordinal: row.birth_ordinal,
                        created_at: row.created_at,
                        retired_at: row.retired_at,
                    });
                    if unique || matches!(access, VertexPointAccess::Topology) {
                        ready = Some(row);
                    }
                }
            }
            if unique {
                control(PointReadEvent::Complete)?;
                return Ok(ready
                    .filter(|row| row.visible_at(as_of))
                    .map(VertexPointWinner::Ready));
            }
            last = Some((at, bytes));
        }
        control(PointReadEvent::Complete)?;
        if matches!(access, VertexPointAccess::Topology) {
            return Ok(ready
                .filter(|row| row.visible_at(as_of))
                .map(VertexPointWinner::Ready));
        }
        Ok(result
            .filter(|row| row.retired_at.is_none_or(|retired| as_of < retired))
            .map(|winner| {
                let retained = last
                    .filter(|(at, _)| *at == winner.patch)
                    .map(|(_, bytes)| bytes);
                VertexPointWinner::Deferred(winner, retained)
            }))
    }

    async fn vertex_point_row(
        &mut self,
        cx: &QueryCx,
        winner: VertexPointLocator,
        retained: Option<BufferHandle>,
        key: Option<PropertyKeyId>,
        work: &mut usize,
    ) -> Result<VertexRow, BufferedReadError> {
        let maximum = self.limits.max_work;
        self.vertex_point_row_with(
            cx,
            VertexPointWinner::Deferred(winner, retained),
            key.map(PropertySelection::one),
            Admission::Normal,
            &mut |event| event.point(cx, work, maximum),
        )
        .await
    }

    async fn vertex_point_row_with<C: From<BufferedReadError>>(
        &mut self,
        cx: &QueryCx,
        winner: VertexPointWinner,
        keys: Option<PropertySelection>,
        admission: Admission,
        control: &mut (impl FnMut(PointReadEvent) -> Result<(), C> + Send),
    ) -> Result<VertexRow, C> {
        let (winner, retained) = match winner {
            VertexPointWinner::Ready(row) => return Ok(row),
            VertexPointWinner::Deferred(winner, retained) => (winner, retained),
        };
        let descriptor = self.patches[winner.patch];
        // Materialization reparses the complete bounded row framing, even
        // when its extent is still pinned. Admit that work before decoding.
        control(PointReadEvent::Decode(descriptor.rows))?;
        let _workspace = self.reserve_scan_workspace(cx)?;
        let bytes = match retained {
            Some(bytes) if bytes.key() == descriptor.extent => bytes,
            Some(_) => return Err(BufferedReadError::from(BufferError::InvalidLoad).into()),
            None => {
                self.pin(
                    cx,
                    super::StoredObjectKind::VertexPatch,
                    descriptor.extent,
                    admission,
                )
                .await?
            }
        };
        let rows =
            self.decode_vertex_point_patch(winner.patch, bytes.as_ref(), Some((winner.row, keys)))?;
        if rows.get(winner.row).is_none_or(|row| !winner.matches(row)) {
            return Err(BufferedReadError::from(BufferError::InvalidLoad).into());
        }
        // The unique decoder allocation transfers the selected row's payload;
        // neither an old version nor the winning value needs a clone.
        rows.into_iter()
            .nth(winner.row)
            .ok_or_else(|| BufferedReadError::from(BufferError::InvalidLoad).into())
    }

    /// Resolve one vertex through an admitted interval directory. Every patch
    /// that can restate its history remains a candidate; publication ordinal
    /// breaks equal-version ties independently of directory traversal order.
    /// Unrelated patch payloads do not enter the cache or decode workspace.
    pub async fn vertex_at(
        &mut self,
        cx: &QueryCx,
        vid: VId,
        as_of: CommitSeq,
    ) -> Result<Option<BufferedValue<VertexRow>>, BufferedReadError> {
        self.begin(cx, as_of)?;
        let result_charge = self.buffer.reserve_scratch(cx, OBJECT_WORKSPACE_BYTES)?;
        let mut work = 0;
        let Some(winner) = self
            .vertex_point_winner(cx, vid, as_of, None, &mut work)
            .await?
        else {
            return Ok(None);
        };
        let value = match winner {
            VertexPointWinner::Ready(row) => row,
            VertexPointWinner::Deferred(winner, retained) => {
                self.vertex_point_row(cx, winner, retained, None, &mut work)
                    .await?
            }
        };
        cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
        BufferedValue::from_reserved(value, result_charge)
            .retain_scan_vertex(&mut || {
                cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
                advance(&mut work, 1, self.limits.max_work)?;
                Ok::<(), BufferedScanError<core::convert::Infallible>>(())
            })
            .map(Some)
            .map_err(|error| match error {
                BufferedScanError::Read(error) => error,
                BufferedScanError::Control(never) => match never {},
            })
    }

    /// Resolve one property without materializing the selected vertex's other
    /// values. The complete admitted patch is still authenticated and checked;
    /// every candidate version participates in the ordinary historical winner
    /// rule before decoding a value, including a newer row that omits this key
    /// or retires the vertex. Superseded and future values stay unread.
    ///
    /// None means the vertex is not visible or the winning row has no such
    /// property. A stored NULL remains a present value. The returned scalar,
    /// List or Map owns its exact retained reservation independently of this
    /// reader; no partial vertex row escapes.
    pub async fn vertex_property_at(
        &mut self,
        cx: &QueryCx,
        vid: VId,
        key: PropertyKeyId,
        as_of: CommitSeq,
    ) -> Result<Option<BufferedValue<CanonicalPropertyValue>>, BufferedReadError> {
        self.begin(cx, as_of)?;
        let result_charge = self.buffer.reserve_scratch(cx, OBJECT_WORKSPACE_BYTES)?;
        let mut work = 0;
        let Some(winner) = self
            .vertex_point_winner(cx, vid, as_of, Some(key), &mut work)
            .await?
        else {
            return Ok(None);
        };
        let row = match winner {
            VertexPointWinner::Ready(row) => row,
            VertexPointWinner::Deferred(winner, retained) => {
                self.vertex_point_row(cx, winner, retained, Some(key), &mut work)
                    .await?
            }
        };
        cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
        row.props
            .into_iter()
            .find(|(candidate, _)| *candidate == key)
            .map(|(_, value)| {
                BufferedValue::from_reserved(value, result_charge).retain_scan_property(&mut || {
                    cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
                    advance(&mut work, 1, self.limits.max_work)?;
                    Ok::<(), BufferedScanError<core::convert::Infallible>>(())
                })
            })
            .transpose()
            .map_err(|error| match error {
                BufferedScanError::Read(error) => error,
                BufferedScanError::Control(never) => match never {},
            })
    }

    // Plain points and staged scoped points share this sole EId history
    // selection. Only authenticated topology/locators are decoded here;
    // payload access remains a separate operation after the visible winner.
    async fn edge_point_winner_with<C: From<BufferedReadError>>(
        &mut self,
        cx: &QueryCx,
        eid: EId,
        as_of: CommitSeq,
        admission: Admission,
        control: &mut (impl FnMut(PointReadEvent) -> Result<(), C> + Send),
    ) -> Result<Option<EdgePointWinner>, C> {
        let mut result: Option<EdgePointWinner> = None;
        let mut candidates = self.block_directory.edge_candidates(eid);
        while let Some(at) =
            self.block_directory
                .next_edge(&self.blocks, &mut candidates, &mut || {
                    control(PointReadEvent::Directory)
                })?
        {
            let descriptor = self.blocks[at];
            if self.root.blocks[at].first_seq.0 > as_of.0
                || descriptor
                    .summary
                    .is_none_or(|summary| !summary.may_contain_edge(eid))
            {
                continue;
            }
            control(PointReadEvent::Decode(descriptor.rows))?;
            let _workspace = self
                .buffer
                .reserve_scratch(cx, OBJECT_WORKSPACE_BYTES)
                .map_err(BufferedReadError::from)?;
            let (entries, locators) = self.block_keys(cx, at, admission).await?;
            for (original, entry) in entries.iter().enumerate() {
                control(PointReadEvent::Row)?;
                if entry.eid == eid
                    && entry.created_at.0 <= as_of.0
                    && result.is_none_or(|old| {
                        (old.entry.created_at, old.block) <= (entry.created_at, at)
                    })
                {
                    let locator = locators.as_ref().map_or(0, |locators| locators[original]);
                    result = Some(EdgePointWinner {
                        entry: *entry,
                        block: at,
                        original,
                        locator,
                    });
                }
            }
        }
        control(PointReadEvent::Complete)?;
        Ok(result.filter(|winner| winner.entry.visible_at(as_of)))
    }

    /// Seek admitted EId intervals across all possibly matching histories, then
    /// fault only the winning edge's property patch. EId bounds are independent
    /// of adjacency order; an absent or propertyless winner reads no sidecar.
    pub async fn edge_at(
        &mut self,
        cx: &QueryCx,
        eid: EId,
        as_of: CommitSeq,
    ) -> Result<Option<BufferedValue<BufferedEdge>>, BufferedReadError> {
        self.begin(cx, as_of)?;
        let result_charge = self.buffer.reserve_scratch(cx, OBJECT_WORKSPACE_BYTES)?;
        let mut work = 0;
        let maximum = self.limits.max_work;
        let Some(EdgePointWinner {
            entry,
            block,
            locator,
            ..
        }) = self
            .edge_point_winner_with(cx, eid, as_of, Admission::Normal, &mut |event| {
                event.point(cx, &mut work, maximum)
            })
            .await?
        else {
            return Ok(None);
        };
        let props = if locator == 0 {
            Vec::new()
        } else {
            advance(&mut work, 1, self.limits.max_work)?;
            let _workspace = self.buffer.reserve_scratch(cx, OBJECT_WORKSPACE_BYTES)?;
            self.block_property_row(cx, block, locator, None, Admission::Normal)
                .await?
        };
        cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
        BufferedValue::from_reserved(BufferedEdge { entry, props }, result_charge)
            .retain_scan_edge(&mut || {
                cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
                advance(&mut work, 1, self.limits.max_work)?;
                Ok::<(), BufferedScanError<core::convert::Infallible>>(())
            })
            .map(Some)
            .map_err(|error| match error {
                BufferedScanError::Read(error) => error,
                BufferedScanError::Control(never) => match never {},
            })
    }

    /// Resolve one property of the winning visible edge without decoding its
    /// other values. Complete root admission and authenticated topology still
    /// establish the exact historical winner and its positional sidecar row.
    /// A propertyless newer statement never falls back to an older sidecar.
    ///
    /// None means no visible edge or no requested key. An explicit NULL is a
    /// present value. The returned property's affine charge is independent of
    /// this reader; no partial edge or sidecar row is exposed.
    pub async fn edge_property_at(
        &mut self,
        cx: &QueryCx,
        eid: EId,
        key: PropertyKeyId,
        as_of: CommitSeq,
    ) -> Result<Option<BufferedValue<CanonicalPropertyValue>>, BufferedReadError> {
        self.begin(cx, as_of)?;
        let result_charge = self.buffer.reserve_scratch(cx, OBJECT_WORKSPACE_BYTES)?;
        let mut work = 0;
        let maximum = self.limits.max_work;
        let Some(EdgePointWinner { block, locator, .. }) = self
            .edge_point_winner_with(cx, eid, as_of, Admission::Normal, &mut |event| {
                event.point(cx, &mut work, maximum)
            })
            .await?
        else {
            return Ok(None);
        };
        let value = if locator == 0 {
            None
        } else {
            advance(&mut work, 1, self.limits.max_work)?;
            let _workspace = self.buffer.reserve_scratch(cx, OBJECT_WORKSPACE_BYTES)?;
            self.block_property_value(cx, block, locator, key, Admission::Normal)
                .await?
        };
        cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
        value
            .map(|value| {
                BufferedValue::from_reserved(value, result_charge).retain_scan_property(&mut || {
                    cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
                    advance(&mut work, 1, self.limits.max_work)?;
                    Ok::<(), BufferedScanError<core::convert::Infallible>>(())
                })
            })
            .transpose()
            .map_err(|error| match error {
                BufferedScanError::Read(error) => error,
                BufferedScanError::Control(never) => match never {},
            })
    }

    /// Bounded winning adjacency, in the canonical (src, relation, dst, eid)
    /// order. The cap bounds candidate identities, including later-retired
    /// ones: exceeding it refuses the whole read, never returns a prefix.
    /// The admitted source/relation/destination directory seeks possible
    /// blocks. Only topology is read; unrelated blocks and property sidecars
    /// are not needed to resolve this answer. Descriptor visits remain metered.
    pub async fn adjacency_at(
        &mut self,
        cx: &QueryCx,
        vertex: VId,
        relation: Option<RelationId>,
        incoming: bool,
        as_of: CommitSeq,
        max_entries: usize,
    ) -> Result<BufferedValue<Vec<AdjacencyEntry>>, BufferedReadError> {
        self.begin(cx, as_of)?;
        let bytes = max_entries
            .checked_mul(HISTORY_ENTRY_BYTES)
            .and_then(|n| n.checked_add(1024))
            .ok_or(BufferedReadError::SizeOverflow)?;
        let result_charge = self.buffer.reserve_scratch(cx, bytes)?;
        let mut candidates = BTreeMap::<EId, (AdjacencyEntry, usize)>::new();
        let mut work = 0;
        let direction = if incoming {
            crate::tiered::edge_scan::BufferedEdgeDirection::Incoming
        } else {
            crate::tiered::edge_scan::BufferedEdgeDirection::Outgoing
        };
        let mut blocks = self.block_directory.candidates(vertex, relation, direction);
        while let Some(at) = self
            .block_directory
            .next(&self.blocks, &mut blocks, &mut || {
                cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
                advance(&mut work, 1, self.limits.max_work)
            })?
        {
            let descriptor = self.blocks[at];
            if self.root.blocks[at].first_seq.0 > as_of.0
                || descriptor.summary.is_none_or(|summary| {
                    !summary.may_contain_adjacency(vertex, relation, incoming)
                })
            {
                continue;
            }
            advance(&mut work, descriptor.rows, self.limits.max_work)?;
            let _workspace = self.buffer.reserve_scratch(cx, OBJECT_WORKSPACE_BYTES)?;
            let (entries, _) = self.block_keys(cx, at, Admission::Normal).await?;
            for entry in entries {
                let endpoint = if incoming { entry.dst } else { entry.src };
                if endpoint != vertex
                    || relation.is_some_and(|wanted| wanted != entry.relation)
                    || entry.created_at.0 > as_of.0
                {
                    continue;
                }
                if !candidates.contains_key(&entry.eid) {
                    limit(
                        "buffered adjacency identities",
                        candidates.len().saturating_add(1),
                        max_entries,
                    )?;
                }
                if candidates
                    .get(&entry.eid)
                    .is_none_or(|(old, old_at)| (old.created_at, *old_at) <= (entry.created_at, at))
                {
                    candidates.insert(entry.eid, (entry, at));
                }
            }
        }
        let mut value: Vec<_> = candidates
            .into_values()
            .map(|(row, _)| row)
            .filter(|row| row.visible_at(as_of))
            .collect();
        value.sort_unstable_by_key(|row| (row.src, row.relation, row.dst, row.eid));
        cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
        Ok(BufferedValue {
            value,
            _charge: result_charge,
        })
    }
}

impl<V: Vfs> BufferedVertexScan<'_, V> {
    /// End this partition loan without restarting or copying the merge. The
    /// detached state owns all allocations and remains fused after exhaustion.
    pub fn into_state(self) -> BufferedVertexScanState {
        BufferedVertexScanState {
            owner: self.partition.scan_owner.clone(),
            root: self.partition.root_id,
            as_of: self.as_of,
            heads: self.heads,
            head_charge: self.head_charge,
            next_disjoint_patch: self.next_disjoint_patch,
            images: self.images,
            initialized: self.initialized,
            done: self.done,
            work: self.work,
            work_limit: self.work_limit,
        }
    }

    pub const fn snapshot_seq(&self) -> CommitSeq {
        self.as_of
    }

    /// Cumulative admitted source events, never reset by a successful pull.
    pub const fn work_used(&self) -> usize {
        self.work
    }

    fn has_more(&self) -> bool {
        !self.heads.is_empty()
            || self
                .next_disjoint_patch
                .is_some_and(|at| at < self.partition.patches.len())
    }

    fn finish(&mut self) {
        self.done = true;
        self.images = VertexScanImages::default();
        // Release the actual capacity before refunding its affine charge.
        self.heads = BinaryHeap::new();
        self.head_charge = None;
        self.next_disjoint_patch = None;
    }

    fn observe<C: Send>(
        &mut self,
        cx: &QueryCx,
        observe: &mut (impl FnMut(BufferedScanEvent) -> Result<(), C> + Send),
    ) -> Result<(), BufferedScanError<C>> {
        cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
        let next = self
            .work
            .checked_add(1)
            .ok_or(BufferedReadError::SizeOverflow)?;
        limit("buffered source work", next, self.work_limit)?;
        observe(BufferedScanEvent::Work).map_err(BufferedScanError::Control)?;
        self.work = next;
        // An admitted observer can request cancellation while returning Ok.
        // Stop at this same boundary, including the final retention callback.
        cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
        Ok(())
    }

    fn take_loaded_patch(
        &mut self,
        at: usize,
        properties: VertexPropertyAccess,
        retain_frame: bool,
    ) -> bool {
        let reusable = properties == VertexPropertyAccess::Skip;
        self.images.active.as_ref().is_some_and(|active| {
            active.patch == at
                && (!retain_frame || active.frame.is_some())
                && (reusable || active.properties == VertexPropertyAccess::Read)
        }) || (reusable && self.images.activate(at, self.revisit_slots()))
    }

    fn revisit_slots(&self) -> usize {
        self.partition
            .limits
            .buffer
            .max_frames
            .min(MAX_VERTEX_SCAN_IMAGES)
            - 1
    }

    async fn read_scan_patch(
        &mut self,
        cx: &QueryCx,
        at: usize,
        properties: VertexPropertyAccess,
        retain_frame: bool,
    ) -> Result<(), BufferedReadError> {
        let descriptor = self.partition.patches[at];
        if retain_frame {
            self.images.park(self.revisit_slots());
        } else {
            self.images.active = None;
            self.images.clear_inactive();
        }
        if self.images.charge.is_none() {
            self.images.charge = Some(
                self.partition
                    .buffer
                    .reserve_scratch(cx, OBJECT_WORKSPACE_BYTES)
                    .map_err(BufferedReadError::from)?,
            );
        }
        let bytes = self
            .partition
            .pin(
                cx,
                super::StoredObjectKind::VertexPatch,
                descriptor.extent,
                Admission::ScanBypass,
            )
            .await?;
        let value = if retain_frame {
            self.partition
                .decode_vertex_scan_frame(at, bytes.as_ref())?
        } else {
            let rows = self
                .partition
                .decode_scan_patch(at, bytes.as_ref(), properties, None)?;
            DecodedVertexPatch {
                patch: at,
                properties,
                rows: rows.into_iter().collect(),
                frame: None,
                has_next: false,
            }
        };
        drop(bytes);
        cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
        self.images.active = Some(value);
        Ok(())
    }

    async fn load_patch<C: Send>(
        &mut self,
        cx: &QueryCx,
        at: usize,
        properties: VertexPropertyAccess,
        retain_frame: bool,
        observe: &mut (impl FnMut(BufferedScanEvent) -> Result<(), C> + Send),
    ) -> Result<(), BufferedScanError<C>> {
        if !self.take_loaded_patch(at, properties, retain_frame) {
            // The authenticated descriptor already knows the complete row
            // count. Admit decode visits before I/O or allocation on a miss.
            self.observe(cx, observe)?;
            for _ in 0..self.partition.patches[at].rows {
                self.observe(cx, observe)?;
            }
            self.read_scan_patch(cx, at, properties, retain_frame)
                .await?;
        }
        Ok(())
    }

    // The merge has already proved the exact visible history winner. Reuse
    // the matching authenticated frame. Topology stays available for the heap,
    // and no other historical row's values are decoded.
    async fn materialize_properties<C: Send>(
        &mut self,
        cx: &QueryCx,
        winner: VertexPointLocator,
        keys: PropertySelection,
        output: &mut VertexRow,
        observe: &mut (impl FnMut(BufferedScanEvent) -> Result<(), C> + Send),
    ) -> Result<(), BufferedScanError<C>> {
        self.load_patch(cx, winner.patch, VertexPropertyAccess::Skip, true, observe)
            .await?;
        // A frame miss was charged above. Admit the row lookup before reading
        // the prefix of its validated property range.
        self.observe(cx, observe)?;
        let active = self
            .images
            .active
            .as_ref()
            .ok_or(BufferedReadError::Buffer(BufferError::InvalidLoad))?;
        if !active
            .rows
            .get(winner.row)
            .is_some_and(|row| winner.matches(row))
        {
            return Err(BufferedReadError::Buffer(BufferError::InvalidLoad).into());
        }
        let frame = active
            .frame
            .as_ref()
            .ok_or(BufferedReadError::Buffer(BufferError::InvalidLoad))?;
        let range = frame
            .ranges
            .get(winner.row)
            .cloned()
            .ok_or(BufferedReadError::Buffer(BufferError::InvalidLoad))?;
        let bytes = frame
            .bytes
            .get(range.clone())
            .ok_or(BufferedReadError::Buffer(BufferError::InvalidLoad))?;
        let malformed = |error| {
            BufferedReadError::from(StoreError::MalformedRoot(crate::root::RootError::Patch {
                at: winner.patch,
                error,
            }))
        };
        let entries = crate::vertex::admitted_row_property_entries(bytes).map_err(malformed)?;
        // Every stored property header is inspected, including unrequested
        // keys. The count already lives in the authenticated bytes.
        for _ in 0..entries {
            self.observe(cx, observe)?;
        }
        let bytes = self
            .images
            .active
            .as_ref()
            .and_then(|active| active.frame.as_ref())
            .and_then(|frame| frame.bytes.get(range))
            .ok_or(BufferedReadError::Buffer(BufferError::InvalidLoad))?;
        output.props = crate::vertex::decode_admitted_row_properties(
            bytes,
            winner.row,
            keys,
            self.partition.store.decode_resolver(),
        )
        .map_err(malformed)?;
        cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
        Ok(())
    }

    async fn next_candidate_inner<C: Send>(
        &mut self,
        cx: &QueryCx,
        access: VertexPointAccess,
        admit: &mut (impl FnMut(VId, &[fgdb_delta_types::LabelId]) -> Result<bool, C> + Send),
        observe: &mut (impl FnMut(BufferedScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedVertexCandidate>, BufferedScanError<C>> {
        let properties = match access {
            VertexPointAccess::Properties(None) => VertexPropertyAccess::Read,
            VertexPointAccess::Properties(Some(_)) | VertexPointAccess::Topology => {
                VertexPropertyAccess::Skip
            }
        };
        let retain_frame = matches!(access, VertexPointAccess::Properties(Some(_)));
        if let Some(at) = self.next_disjoint_patch {
            if self.heads.is_empty() && at < self.partition.patches.len() {
                // The directory proved every patch nonempty and strictly
                // beyond its predecessor's last VID. Seed only when the
                // preceding patch is exhausted, keeping the ordinary history
                // winner and property-locator logic below unchanged.
                self.observe(cx, observe)?;
                let (vid, created_at) = self.partition.patches[at]
                    .first
                    .ok_or(BufferedReadError::Buffer(BufferError::InvalidLoad))?;
                self.heads.push(Reverse(VertexScanHead {
                    vid,
                    created_at,
                    patch: at,
                    row: 0,
                }));
                self.next_disjoint_patch = Some(at + 1);
            }
        } else if !self.initialized {
            for at in 0..self.partition.patches.len() {
                self.observe(cx, observe)?;
                if let Some((vid, created_at)) = self.partition.patches[at].first {
                    self.heads.push(Reverse(VertexScanHead {
                        vid,
                        created_at,
                        patch: at,
                        row: 0,
                    }));
                }
            }
        }
        self.initialized = true;
        cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
        let Some(Reverse(first)) = self.heads.peek().copied() else {
            return Ok(None);
        };
        // Candidate-cardinality admission precedes all of its history loads,
        // including loads that would prove this identity invisible at the cut.
        observe(BufferedScanEvent::Identity(first.vid)).map_err(BufferedScanError::Control)?;
        let mut winning_row: Option<BufferedValue<VertexRow>> = None;
        let mut winning_locator = None;
        while let Some(Reverse(head)) = self.heads.peek().copied() {
            if head.vid != first.vid {
                break;
            }
            self.observe(cx, observe)?;
            self.load_patch(cx, head.patch, properties, retain_frame, observe)
                .await?;
            let active = self
                .images
                .active
                .as_mut()
                .ok_or_else(|| BufferedReadError::Buffer(BufferError::InvalidLoad))?;
            let row = active
                .rows
                .get(head.row)
                .ok_or_else(|| BufferedReadError::Buffer(BufferError::InvalidLoad))?;
            if row.vid != head.vid || row.created_at != head.created_at {
                return Err(BufferedReadError::Buffer(BufferError::InvalidLoad).into());
            }
            if row.created_at.0 <= self.as_of.0 {
                // Heap order visits creation versions and then publication
                // positions in ascending order. The final eligible statement
                // therefore incorporates every later retirement restatement.
                winning_locator = Some(VertexPointLocator {
                    patch: head.patch,
                    row: head.row,
                    vid: row.vid,
                    birth_ordinal: row.birth_ordinal,
                    created_at: row.created_at,
                    retired_at: row.retired_at,
                });
                match winning_row.as_mut() {
                    Some(winner) => winner.value = properties.copy_row(row),
                    None => {
                        let charge = self
                            .partition
                            .buffer
                            .reserve_scratch(cx, OBJECT_WORKSPACE_BYTES)
                            .map_err(BufferedReadError::from)?;
                        winning_row = Some(BufferedValue {
                            value: properties.copy_row(row),
                            _charge: charge,
                        });
                    }
                }
            }
            let next = active.rows.get(head.row + 1).map(|row| {
                Reverse(VertexScanHead {
                    vid: row.vid,
                    created_at: row.created_at,
                    patch: head.patch,
                    row: head.row + 1,
                })
            });
            active.has_next = next.is_some();
            self.heads.pop();
            if let Some(next) = next {
                self.heads.push(next);
            }
        }
        cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
        let mut winning_row = winning_row.filter(|row| row.visible_at(self.as_of));
        if let Some(row) = winning_row.as_ref()
            && !admit(row.vid, &row.labels).map_err(BufferedScanError::Control)?
        {
            winning_row = None;
        }
        cx.checkpoint().map_err(BufferedReadError::Interrupted)?;
        if let (Some(row), VertexPointAccess::Properties(Some(keys))) =
            (winning_row.as_mut(), access)
        {
            let winner =
                winning_locator.ok_or(BufferedReadError::Buffer(BufferError::InvalidLoad))?;
            self.materialize_properties(cx, winner, keys, &mut row.value, observe)
                .await?;
        }
        let row = winning_row
            .map(|row| row.retain_scan_vertex(&mut || self.observe(cx, observe)))
            .transpose()?;
        Ok(Some(BufferedVertexCandidate {
            vid: first.vid,
            row,
        }))
    }

    /// Yield the next identity, including an invisible identity with no row.
    /// The callback runs before each source work event and can share one query
    /// meter with the evaluator. Neither callback failure nor a failed source
    /// read returns a partial winning row. Identity runs exactly once before
    /// any history read or output allocation for the next identity.
    pub async fn next_candidate_with<C: Send>(
        &mut self,
        cx: &QueryCx,
        observe: &mut (impl FnMut(BufferedScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedVertexCandidate>, BufferedScanError<C>> {
        self.next_candidate_with_access(cx, VertexPointAccess::Properties(None), observe)
            .await
    }

    /// Read identities, lifetimes and labels without decoding vertex property
    /// values. Initial root admission still validates every property and each
    /// refault checks the exact admitted extent checksum. FGSV stores properties
    /// inline, so the same patch bytes are read; scalar/collection allocation
    /// and resolver work are skipped. Complete and topology pulls may alternate:
    /// a complete pull refaults a topology-only active patch when necessary.
    pub async fn next_topology_candidate_with<C: Send>(
        &mut self,
        cx: &QueryCx,
        observe: &mut (impl FnMut(BufferedScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedVertexCandidate<BufferedVertexTopology>>, BufferedScanError<C>> {
        self.next_candidate_with_access(cx, VertexPointAccess::Topology, observe)
            .await
            .map(|candidate| {
                candidate.map(|candidate| BufferedVertexCandidate {
                    vid: candidate.vid,
                    row: candidate.row.map(BufferedVertexTopology),
                })
            })
    }

    /// Resolve history from authenticated topology, then decode only selected keys
    /// from the selected visible row. Superseded, future and retired values are
    /// never materialized. FGSV's inline framing still requires the complete
    /// bounded winning patch bytes; every refault authenticates that extent.
    /// Missing keys and stored NULL remain distinct in the partial owner.
    /// Complete, topology and differently selected pulls may freely alternate.
    pub async fn next_properties_candidate_with<C: Send>(
        &mut self,
        cx: &QueryCx,
        keys: PropertySelection,
        observe: &mut (impl FnMut(BufferedScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedVertexCandidate<BufferedVertexProperties>>, BufferedScanError<C>>
    {
        let access = if keys.is_empty() {
            VertexPointAccess::Topology
        } else {
            VertexPointAccess::Properties(Some(keys))
        };
        self.next_candidate_with_access(cx, access, observe)
            .await
            .map(|candidate| {
                candidate.map(|candidate| BufferedVertexCandidate {
                    vid: candidate.vid,
                    row: candidate.row.map(BufferedVertexProperties),
                })
            })
    }

    async fn next_candidate_with_access<C: Send>(
        &mut self,
        cx: &QueryCx,
        access: VertexPointAccess,
        observe: &mut (impl FnMut(BufferedScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedVertexCandidate>, BufferedScanError<C>> {
        if self.done {
            self.finish();
            return Ok(None);
        }
        // Leave terminal set while the future can suspend. Dropping that
        // future must never restart after partially consuming one identity.
        self.done = true;
        let result = self
            .next_candidate_inner(cx, access, &mut |_, _| Ok(true), observe)
            .await;
        if matches!(result, Ok(Some(_))) && self.has_more() {
            self.done = false;
        } else {
            self.finish();
        }
        result
    }

    /// Resolve visible identity/labels before admitting property observation.
    /// A false decision suppresses this row before selected scalar values are
    /// decoded; it does not suppress immutable framing/checksum validation or
    /// physical topology work. The observer's raw Identity event is distinct
    /// from this post-mask admission boundary and need not be publicly charged.
    /// Any admission/control error or dropped pending pull fuses the cursor.
    pub async fn next_admitted_properties_candidate_with<C: Send>(
        &mut self,
        cx: &QueryCx,
        keys: PropertySelection,
        admit: &mut (impl FnMut(VId, &[fgdb_delta_types::LabelId]) -> Result<bool, C> + Send),
        observe: &mut (impl FnMut(BufferedScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<BufferedVertexCandidate<BufferedVertexProperties>>, BufferedScanError<C>>
    {
        if self.done {
            self.finish();
            return Ok(None);
        }
        self.done = true;
        let access = if keys.is_empty() {
            VertexPointAccess::Topology
        } else {
            VertexPointAccess::Properties(Some(keys))
        };
        let result = self.next_candidate_inner(cx, access, admit, observe).await;
        if matches!(result, Ok(Some(_))) && self.has_more() {
            self.done = false;
        } else {
            self.finish();
        }
        result.map(|candidate| {
            candidate.map(|candidate| BufferedVertexCandidate {
                vid: candidate.vid,
                row: candidate.row.map(BufferedVertexProperties),
            })
        })
    }

    /// Yield visible rows in ascending stable VId order.
    pub async fn next(
        &mut self,
        cx: &QueryCx,
    ) -> Result<Option<BufferedValue<VertexRow>>, BufferedReadError> {
        let mut observe = |_| Ok::<(), core::convert::Infallible>(());
        loop {
            match self.next_candidate_with(cx, &mut observe).await {
                Ok(Some(candidate)) => {
                    if let Some(row) = candidate.row {
                        return Ok(Some(row));
                    }
                }
                Ok(None) => return Ok(None),
                Err(BufferedScanError::Read(error)) => return Err(error),
                Err(BufferedScanError::Control(never)) => match never {},
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asupersync::lab::run_async_under_lab;
    use fgdb_delta_types::PropertyKeyId;
    use fgdb_types::{
        BranchId, CanonicalPropertyValue, CanonicalScalar, DatabaseSecurityNamespaceId, GraphId,
        PurposeContexts,
    };

    #[test]
    fn native_mode_setup_keeps_prior_configuration_on_refusal_and_refunds_on_disable() {
        let dir = std::env::temp_dir().join(format!("fgdb-native-mode-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (_, report) = run_async_under_lab(0xb0_18, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let commit = contexts.commit();
            let query = contexts.query();
            let store = BlockStore::open(
                &commit,
                &dir,
                [0x19; 32],
                DatabaseSecurityNamespaceId([0x1a; 32]),
            )
            .await
            .unwrap();
            let rows = [AdjacencyEntry {
                src: VId(1),
                relation: RelationId(1),
                dst: VId(2),
                eid: EId(1),
                created_at: CommitSeq(1),
                retired_at: None,
            }];
            let block = store
                .put(&commit, &crate::encode_block(0, None, &rows).unwrap())
                .await
                .unwrap();
            let id = store
                .put_root(
                    &commit,
                    &PartitionRoot {
                        graph: GraphId(1),
                        branch: BranchId(1),
                        partition: 0,
                        published_at: CommitSeq(1),
                        blocks: vec![crate::root::BlockRef {
                            block_id: block.0,
                            first_seq: CommitSeq(1),
                            last_seq: CommitSeq(1),
                        }],
                        vertex_patches: vec![],
                    },
                )
                .await
                .unwrap();
            let pool = MemoryPool::new(4 * 1024 * 1024, 0).unwrap();
            let limits = BufferedReadLimits {
                max_root_bytes: 4096,
                max_source_bytes: 4096,
                max_blocks: 1,
                max_vertex_patches: 0,
                max_work: 1000,
                buffer: BufferLimits {
                    max_frames: 1,
                    max_ghost_entries: 1,
                    max_extent_bytes: 4096,
                },
            };
            let mut view = store
                .open_buffered_root(&query, id, pool.clone(), limits)
                .await
                .unwrap();
            let original = Arc::clone(&view.scan_owner);
            let baseline = pool.used();
            let bytes = size_of::<usize>();
            let mode = crate::tiered::sealed::SealedLimits::default();
            let held = pool.reserve(&query, pool.available() - bytes + 1).unwrap();
            assert!(matches!(
                view.set_native_run_limits(&query, Some(mode)),
                Err(BufferedReadError::Memory(
                    MemoryError::ResourceExhausted { .. }
                ))
            ));
            assert!(view.native_run_limits.is_none());
            assert!(Arc::ptr_eq(&original, &view.scan_owner));
            drop(held);
            assert_eq!(pool.used(), baseline);

            // One setup checkpoint, one descriptor, one completion checkpoint.
            for work in 0..3 {
                view.limits.max_work = work;
                assert!(matches!(
                    view.set_native_run_limits(&query, Some(mode)),
                    Err(BufferedReadError::Limit {
                        resource: "buffered source work",
                        requested,
                        limit,
                    }) if requested == work + 1 && limit == work
                ));
                assert!(view.native_run_limits.is_none());
                assert!(Arc::ptr_eq(&original, &view.scan_owner));
                assert_eq!(pool.used(), baseline);
            }
            view.limits.max_work = 3;
            view.set_native_run_limits(&query, Some(mode)).unwrap();
            assert_eq!(view.native_run_limits, Some(mode));
            assert!(!Arc::ptr_eq(&original, &view.scan_owner));
            assert_eq!(pool.used(), baseline + bytes);
            let enabled = Arc::clone(&view.scan_owner);

            // An unchanged mode neither rebuilds metadata nor invalidates a
            // detached cursor, even with no remaining setup work allowance.
            view.limits.max_work = 0;
            view.set_native_run_limits(&query, Some(mode)).unwrap();
            assert!(Arc::ptr_eq(&enabled, &view.scan_owner));
            assert_eq!(pool.used(), baseline + bytes);
            let invalid = crate::tiered::sealed::SealedLimits {
                max_incidences: usize::MAX,
                ..mode
            };
            assert!(matches!(
                view.set_native_run_limits(&query, Some(invalid)),
                Err(BufferedReadError::SizeOverflow)
            ));
            assert_eq!(view.native_run_limits, Some(mode));
            assert!(Arc::ptr_eq(&enabled, &view.scan_owner));
            assert_eq!(pool.used(), baseline + bytes);

            root.set_cancel_requested(true);
            let cancelled = view.set_native_run_limits(&query, None);
            root.set_cancel_requested(false);
            assert!(matches!(cancelled, Err(BufferedReadError::Interrupted(_))));
            assert_eq!(view.native_run_limits, Some(mode));
            assert!(Arc::ptr_eq(&enabled, &view.scan_owner));
            assert_eq!(pool.used(), baseline + bytes);
            view.set_native_run_limits(&query, None).unwrap();
            assert!(view.native_run_limits.is_none());
            assert!(!Arc::ptr_eq(&enabled, &view.scan_owner));
            assert_eq!(pool.used(), baseline);

            view.limits.max_work = 3;
            view.set_native_run_limits(&query, Some(mode)).unwrap();
            assert_eq!(pool.used(), baseline + bytes);
            view.set_native_run_limits(&query, None).unwrap();
            assert_eq!(pool.used(), baseline);
            drop(view);
            assert_eq!(pool.used(), 0);
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn history_ranges_cover_full_width_boundaries_without_gaps() {
        let high = 1_u128 << 127;
        let (left, right) = HistoryRange::FULL.split().unwrap();
        assert_eq!(
            left,
            HistoryRange {
                first: 0,
                last: high - 1
            }
        );
        assert_eq!(
            right,
            HistoryRange {
                first: high,
                last: u128::MAX
            }
        );
        assert!(!left.overlaps(right.first, right.last));
        assert!(!right.overlaps(left.first, left.last));
        assert!(left.overlaps(left.last, left.last));
        assert!(right.overlaps(right.first, right.first));
        for identity in [0, 1, high - 1, high, high + 1, u128::MAX - 1, u128::MAX] {
            assert_ne!(left.contains(identity), right.contains(identity));
        }

        // Exhaust small closed domains at zero, across the high bit, and at
        // MAX. Every identity must belong to exactly one child, with no
        // additional identity admitted outside the original interval.
        for base in [0, high - 4, u128::MAX - 8] {
            for width in 0..=8_u128 {
                let range = HistoryRange {
                    first: base,
                    last: base + width,
                };
                let Some((left, right)) = range.split() else {
                    assert_eq!(width, 0);
                    assert!(range.contains(base));
                    continue;
                };
                assert!(width > 0);
                assert_eq!(left.first, range.first);
                assert_eq!(right.last, range.last);
                assert_eq!(left.last.checked_add(1), Some(right.first));
                assert!(!left.overlaps(right.first, right.last));
                for identity in range.first..=range.last {
                    assert_eq!(
                        usize::from(left.contains(identity))
                            + usize::from(right.contains(identity)),
                        1,
                        "identity {identity} in {range:?}"
                    );
                }
                for outside in [range.first.checked_sub(1), range.last.checked_add(1)]
                    .into_iter()
                    .flatten()
                {
                    assert!(!left.contains(outside) && !right.contains(outside));
                }
            }
        }
        assert!(HistoryRange { first: 0, last: 0 }.split().is_none());
        assert!(
            HistoryRange {
                first: u128::MAX,
                last: u128::MAX
            }
            .split()
            .is_none()
        );
    }

    #[test]
    fn history_partition_stack_covers_deep_splits_and_refunds_only_its_charge() {
        let ((), report) = run_async_under_lab(0xb0_31, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let query = contexts.query();
            let bytes = size_of::<HistoryPartitions>();

            let short = MemoryPool::new(bytes - 1, 0).unwrap();
            assert!(matches!(
                HistoryPartitions::new(&query, &short, HistoryRange::FULL),
                Err(BufferedReadError::Memory(MemoryError::ResourceExhausted {
                    requested,
                    available,
                    limit,
                })) if requested == bytes && available == bytes - 1 && limit == bytes - 1
            ));
            assert_eq!(short.used(), 0);

            let pool = MemoryPool::new(2 * bytes, 0).unwrap();
            let child = pool.child(bytes, 0).unwrap();
            let mut partitions =
                HistoryPartitions::new(&query, &child, HistoryRange::FULL).unwrap();
            assert_eq!(child.used(), bytes);
            assert_eq!(pool.used(), bytes);
            // A failed child reservation must refund the ancestor's tentative
            // acquisition without disturbing the first stack.
            assert!(matches!(
                HistoryPartitions::new(&query, &child, HistoryRange::FULL),
                Err(BufferedReadError::Memory(
                    MemoryError::ResourceExhausted { .. }
                ))
            ));
            assert_eq!(child.used(), bytes);
            assert_eq!(pool.used(), bytes);
            let unrelated = pool.reserve(&query, bytes).unwrap();

            // Repeatedly split the first range while deferring every sibling.
            // The final two singleton children require all 129 pending slots.
            let mut range = partitions.next().unwrap();
            let mut peak = 0;
            for _ in 0..u128::BITS {
                assert!(partitions.split(range).unwrap());
                peak = peak.max(partitions.length);
                range = partitions.next().unwrap();
            }
            assert_eq!(peak, 129);
            assert_eq!(range, HistoryRange { first: 0, last: 0 });
            assert!(!partitions.split(range).unwrap());

            let mut previous = 0_u128;
            let mut deferred = 0;
            while let Some(range) = partitions.next() {
                assert_eq!(range.first, previous.checked_add(1).unwrap());
                assert!(range.first <= range.last);
                previous = range.last;
                deferred += 1;
            }
            assert_eq!(deferred, 128);
            assert_eq!(previous, u128::MAX);
            assert!(partitions.next().is_none());
            assert_eq!(child.used(), bytes);
            assert_eq!(pool.used(), 2 * bytes);
            drop(partitions);
            assert_eq!(child.used(), 0);
            assert_eq!(pool.used(), bytes);
            drop(unrelated);
            assert_eq!(pool.used(), 0);
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn interleaved_vertex_images_reuse_only_their_own_scan_workspace() {
        let dir = std::env::temp_dir().join(format!("fgdb-vertex-revisit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (_, report) = run_async_under_lab(0xb0_22, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let commit = contexts.commit();
            let query = contexts.query();
            let store = BlockStore::open(
                &commit,
                &dir,
                [0x75; 32],
                DatabaseSecurityNamespaceId([0x76; 32]),
            )
            .await
            .unwrap();
            let key = PropertyKeyId(1);
            let keys = PropertySelection::one(key);
            let mut patches = Vec::new();
            for identities in [[1_u64, 3, 5], [2, 4, 6]] {
                let rows: Vec<_> = identities
                    .into_iter()
                    .map(|ordinal| VertexRow {
                        vid: VId(u128::from(ordinal)),
                        birth_ordinal: ordinal,
                        created_at: CommitSeq(1),
                        retired_at: None,
                        labels: vec![fgdb_delta_types::LabelId(1)],
                        props: (1..=if matches!(ordinal, 3 | 4) { 7 } else { 1 })
                            .map(|key| {
                                (
                                    PropertyKeyId(key),
                                    CanonicalScalar::Int(ordinal.cast_signed()).into(),
                                )
                            })
                            .collect(),
                    })
                    .collect();
                let payload = crate::vertex::encode_patch(&rows).unwrap();
                let patch = store.put_patch(&commit, &payload).await.unwrap();
                patches.push(crate::root::PatchRef {
                    patch_id: patch.0,
                    first_seq: CommitSeq(1),
                    last_seq: CommitSeq(1),
                });
            }
            let root_id = store
                .put_root(
                    &commit,
                    &PartitionRoot {
                        graph: GraphId(1),
                        branch: BranchId(1),
                        partition: 0,
                        published_at: CommitSeq(1),
                        blocks: vec![],
                        vertex_patches: patches,
                    },
                )
                .await
                .unwrap();

            let mut measurements = Vec::new();
            for slots in [1, 16] {
                let limits = BufferedReadLimits {
                    max_root_bytes: 32 * 1024,
                    max_source_bytes: 32 * 1024,
                    max_blocks: 0,
                    max_vertex_patches: 2,
                    max_work: 1024,
                    buffer: BufferLimits {
                        max_frames: slots,
                        max_ghost_entries: 0,
                        max_extent_bytes: 16 * 1024,
                    },
                };
                let pool = MemoryPool::new(3 << 20, 0).unwrap();
                let mut view = store
                    .open_buffered_root(&query, root_id, pool.clone(), limits)
                    .await
                    .unwrap();
                let baseline = pool.used();
                let before = view.stats();
                let mut scan = view.vertex_scan(&query, CommitSeq(1)).unwrap();
                let heap_bytes = pool.used() - baseline;
                let mut observe = |_| Ok::<_, &str>(());
                let mut dense_work = 0;
                for ordinal in 1..=6_u64 {
                    let start_work = scan.work_used();
                    let row = scan
                        .next_admitted_properties_candidate_with(
                            &query,
                            keys,
                            &mut |vid, _| Ok(vid != VId(4)),
                            &mut observe,
                        )
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(row.vid, VId(u128::from(ordinal)));
                    if ordinal == 4 {
                        assert!(row.row.is_none());
                    } else {
                        assert_eq!(
                            row.row.unwrap().properties(),
                            &[(key, CanonicalScalar::Int(ordinal.cast_signed()).into())]
                        );
                    }
                    if slots == 16 {
                        // All three rows reuse topology. The masked dense row
                        // incurs only its merge visit. The admitted dense row
                        // inspects six additional unrequested property headers.
                        let work = scan.work_used() - start_work;
                        match ordinal {
                            3 => dense_work = work,
                            4 => assert_eq!(work, 1),
                            5 => assert_eq!(dense_work, work + 6),
                            _ => {}
                        }
                    }
                    if ordinal < 6 {
                        assert_eq!(pool.used(), baseline + heap_bytes + OBJECT_WORKSPACE_BYTES);
                    }
                    if ordinal == 2 {
                        let state = scan.into_state();
                        scan = view.resume_vertex_scan(&query, state).unwrap();
                        assert_eq!(scan.images.inactive.len(), usize::from(slots == 16));
                    }
                }
                let work = scan.work_used();
                assert!(scan.next(&query).await.unwrap().is_none());
                drop(scan);
                let after = view.stats();
                assert_eq!(after.hits, before.hits);
                assert_eq!(view.buffer.resident_frames(), 0);
                assert_eq!(pool.used(), baseline);
                measurements.push((after.misses - before.misses, work));

                let mut scan = view.vertex_scan(&query, CommitSeq(1)).unwrap();
                for _ in 0..2 {
                    scan.next_properties_candidate_with(&query, keys, &mut observe)
                        .await
                        .unwrap()
                        .unwrap();
                }
                assert!(matches!(
                    scan.next_properties_candidate_with(&query, keys, &mut |_| Err("stop"))
                        .await,
                    Err(BufferedScanError::Control("stop"))
                ));
                drop(scan);
                assert_eq!(pool.used(), baseline);
                drop(view);
                assert_eq!(pool.used(), 0);
            }
            assert_eq!(measurements[0].0, 6);
            assert_eq!(measurements[1].0, 2);
            assert_eq!(measurements[0].1 - measurements[1].1, 4 * (1 + 3));
        });
        assert!(report.invariant_violations.is_empty(), "{report:?}");
    }

    #[test]
    fn retained_metadata_accounts_capacity_and_preserves_opening_peak() {
        let limits = BufferedReadLimits {
            max_root_bytes: 64 * 1024,
            max_source_bytes: 4 * 1024 * 1024,
            max_blocks: 32,
            max_vertex_patches: 32,
            max_work: 10_000,
            buffer: BufferLimits {
                max_frames: 1,
                max_ghost_entries: 2,
                max_extent_bytes: 16 * 1024,
            },
        };
        let root = PartitionRoot {
            graph: GraphId(1),
            branch: BranchId(1),
            partition: 0,
            published_at: CommitSeq(0),
            blocks: Vec::with_capacity(3),
            vertex_patches: Vec::with_capacity(7),
        };
        let policy = 3 * 512 + 4096;
        assert_eq!(limits.metadata_bytes().unwrap(), 16 * 64 * 1024 + policy);
        let expected = policy
            + root.blocks.capacity() * size_of::<crate::root::BlockRef>()
            + root.vertex_patches.capacity() * size_of::<crate::root::PatchRef>()
            + 11 * size_of::<BlockDescriptor>()
            + 13 * size_of::<PatchDescriptor>();
        assert_eq!(
            limits.retained_metadata_bytes(&root, 11, 13).unwrap(),
            expected
        );
        assert!(root.blocks.is_empty() && root.vertex_patches.is_empty());
        assert!(expected > policy, "spare capacity remains charged");
        let larger_ceiling = BufferedReadLimits {
            max_root_bytes: 128 * 1024,
            ..limits
        };
        assert_eq!(
            larger_ceiling.metadata_bytes().unwrap(),
            16 * 128 * 1024 + policy
        );
        assert_eq!(
            BufferedReadLimits {
                max_root_bytes: usize::MAX,
                ..limits
            }
            .metadata_bytes()
            .unwrap(),
            larger_ceiling.metadata_bytes().unwrap(),
            "large source ceilings share a single decoder window before the frame is authenticated"
        );
        assert_eq!(
            larger_ceiling
                .retained_metadata_bytes(&root, 11, 13)
                .unwrap(),
            expected,
            "a ceiling is not a retained allocation"
        );
        assert!(matches!(
            limits.retained_metadata_bytes(&root, usize::MAX, 0),
            Err(BufferedReadError::SizeOverflow)
        ));
    }

    #[test]
    fn reads_admit_complete_decode_and_property_work_before_their_cache_pins() {
        let dir = std::env::temp_dir().join(format!("fgdb-cold-work-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (_, report) = run_async_under_lab(0xb0_10, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let commit = contexts.commit();
            let query = contexts.query();
            let store = BlockStore::open(
                &commit,
                &dir,
                [0x17; 32],
                DatabaseSecurityNamespaceId([0x18; 32]),
            )
            .await
            .unwrap();
            let rows = vec![vec![(
                PropertyKeyId(1),
                CanonicalPropertyValue::Scalar(CanonicalScalar::Int(7)),
            )]];
            let patch = store
                .put_edge_property_patch(
                    &commit,
                    &crate::edge_props::encode_property_patch(&rows).unwrap(),
                )
                .await
                .unwrap();
            let entry = AdjacencyEntry {
                src: VId(1),
                relation: RelationId(1),
                dst: VId(2),
                eid: EId(1),
                created_at: CommitSeq(1),
                retired_at: None,
            };
            let block = store
                .put(
                    &commit,
                    &crate::encode_block_with_properties(0, None, &[entry], patch.0, &[1], &rows)
                        .unwrap(),
                )
                .await
                .unwrap();
            let id = store
                .put_root(
                    &commit,
                    &PartitionRoot {
                        graph: GraphId(1),
                        branch: BranchId(1),
                        partition: 0,
                        published_at: CommitSeq(1),
                        blocks: vec![crate::root::BlockRef {
                            block_id: block.0,
                            first_seq: CommitSeq(1),
                            last_seq: CommitSeq(1),
                        }],
                        vertex_patches: vec![],
                    },
                )
                .await
                .unwrap();
            // Place both authenticated payloads in a physical pack. Ordinary
            // readers can cache it whole; even the first buffered admission
            // must read the members individually.
            let block_bytes = std::fs::read(store.path(block.0)).unwrap();
            let patch_bytes = std::fs::read(store.path(patch.0)).unwrap();
            let packed =
                crate::store::pack::encode(&[(block.0, &block_bytes), (patch.0, &patch_bytes)]);
            std::fs::create_dir_all(store.packs.dir()).unwrap();
            let path = store.packs.dir().join(crate::store::pack::name(&packed));
            std::fs::write(&path, &packed).unwrap();
            store.packs.published(&commit, path, &packed).unwrap();
            let pool = MemoryPool::new(4 * 1024 * 1024, 0).unwrap();
            let limits = BufferedReadLimits {
                max_root_bytes: 4096,
                max_source_bytes: 4096,
                max_blocks: 1,
                max_vertex_patches: 0,
                // Three existing payload-admission events plus one descriptor
                // insertion and two interval augmentations. Read limits below
                // are still independently fixed at each original boundary.
                max_work: 6,
                buffer: BufferLimits {
                    max_frames: 1,
                    max_ghost_entries: 1,
                    max_extent_bytes: 4096,
                },
            };
            let mut view = store
                .open_buffered_root(&query, id, pool.clone(), limits)
                .await
                .unwrap();
            assert_eq!(store.packs.whole_reads(), 0);
            view.set_native_run_limits(&query, None).unwrap();
            assert_eq!(
                view._metadata.bytes(),
                limits
                    .retained_metadata_bytes(
                        &view.root,
                        view.blocks.capacity(),
                        view.patches.capacity(),
                    )
                    .unwrap()
            );
            assert!(view._metadata.bytes() < limits.metadata_bytes().unwrap());
            // Admission proves the whole source first. Lower only the private
            // read allowance to exercise each boundary independently of open.
            view.limits.max_work = 1;
            for adjacency in [false, true] {
                let refusal = if adjacency {
                    view.adjacency_at(&query, VId(1), None, false, CommitSeq(1), 1)
                        .await
                        .map(|_| ())
                } else {
                    view.edge_at(&query, EId(1), CommitSeq(1)).await.map(|_| ())
                };
                assert!(matches!(
                    refusal,
                    Err(BufferedReadError::Limit {
                        resource: "buffered source work",
                        requested: 2,
                        limit: 1,
                    })
                ));
                assert_eq!(
                    view.stats().misses,
                    0,
                    "decode work refuses before topology I/O"
                );
            }
            view.limits.max_work = 2;
            assert!(matches!(
                view.edge_at(&query, EId(1), CommitSeq(1)).await,
                Err(BufferedReadError::Limit {
                    resource: "buffered source work",
                    requested: 3,
                    limit: 2,
                })
            ));
            assert_eq!(view.stats().misses, 1, "property payload was never pinned");
            // Exact-source routing admits a binary-seek comparison and the
            // matching descriptor before its one topology row.
            view.limits.max_work = 3;
            let found = view
                .adjacency_at(&query, VId(1), None, false, CommitSeq(1), 1)
                .await
                .unwrap();
            assert_eq!(found.as_ref(), &vec![entry]);
            assert_eq!(
                view.stats().misses,
                1,
                "adjacency needs no property payload"
            );
            drop(found);
            // The point read's three payload events are followed by four
            // affine-retention events: owner, property vector, scalar heap,
            // and final reservation split. Every incomplete prefix refuses.
            const POINT_WORK: usize = 3 + 4;
            for allowance in 3..POINT_WORK {
                view.limits.max_work = allowance;
                assert!(matches!(
                    view.edge_at(&query, EId(1), CommitSeq(1)).await,
                    Err(BufferedReadError::Limit {
                        resource: "buffered source work",
                        requested,
                        limit,
                    }) if requested == allowance + 1 && limit == allowance
                ));
            }
            view.limits.max_work = POINT_WORK;
            let found = view
                .edge_at(&query, EId(1), CommitSeq(1))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(found.entry, entry);
            assert_eq!(found.props, rows[0]);
            drop(found);
            view.limits.max_work = 3;
            let found = view
                .adjacency_at(&query, VId(1), None, false, CommitSeq(1), 1)
                .await
                .unwrap();
            assert_eq!(found.as_ref(), &vec![entry]);
            drop(found);
            drop(view);
            assert_eq!(pool.used(), 0);
            assert_eq!(store.packs.whole_reads(), 0);
            assert_eq!(store.get_bytes(&query, block).await.unwrap(), block_bytes);
            assert_eq!(store.packs.whole_reads(), 1);
        });
        assert!(report.invariant_violations.is_empty(), "{report:?}");
    }

    #[test]
    fn selected_property_point_reads_preserve_history_admission_and_affine_ownership() {
        const VID: VId = VId((1_u128 << 80) + 101);
        let dir = std::env::temp_dir().join(format!(
            "fgdb-cold-selected-property-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (_, report) = run_async_under_lab(0xb0_15, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let commit = contexts.commit();
            let query = contexts.query();
            let store = BlockStore::open(
                &commit,
                &dir,
                [0x29; 32],
                DatabaseSecurityNamespaceId([0x30; 32]),
            )
            .await
            .unwrap();
            let birth = VertexRow {
                vid: VID,
                birth_ordinal: 1,
                created_at: CommitSeq(1),
                retired_at: None,
                labels: vec![fgdb_delta_types::LabelId(1)],
                props: vec![
                    (PropertyKeyId(1), CanonicalScalar::Int(7).into()),
                    (
                        PropertyKeyId(2),
                        CanonicalScalar::bytes(vec![0x71; 2048]).unwrap().into(),
                    ),
                ],
            };
            let mut retired_birth = birth.clone();
            retired_birth.retired_at = Some(CommitSeq(3));
            let mut successor = birth.clone();
            successor.created_at = CommitSeq(3);
            successor.props.remove(0);
            let mut retired_successor = successor.clone();
            retired_successor.retired_at = Some(CommitSeq(5));
            let nullable = VertexRow {
                vid: VId(u128::MAX),
                birth_ordinal: 2,
                created_at: CommitSeq(1),
                retired_at: None,
                labels: vec![],
                props: vec![(PropertyKeyId(1), CanonicalScalar::Null.into())],
            };
            let encoded: Vec<_> = [
                vec![birth, nullable],
                vec![retired_birth],
                vec![successor],
                vec![retired_successor],
            ]
            .iter()
            .map(|rows| {
                (
                    crate::vertex::encode_patch(rows).unwrap(),
                    crate::vertex::span_of_rows(rows).unwrap(),
                )
            })
            .collect();
            let mut patches = Vec::new();
            for (bytes, (first_seq, last_seq)) in &encoded {
                let patch = store.put_patch(&commit, bytes).await.unwrap();
                patches.push(crate::root::PatchRef {
                    patch_id: patch.0,
                    first_seq: *first_seq,
                    last_seq: *last_seq,
                });
            }
            let id = store
                .put_root(
                    &commit,
                    &PartitionRoot {
                        graph: GraphId(1),
                        branch: BranchId(1),
                        partition: 0,
                        published_at: CommitSeq(5),
                        blocks: vec![],
                        vertex_patches: patches,
                    },
                )
                .await
                .unwrap();
            let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
            let limits = BufferedReadLimits {
                max_root_bytes: 64 * 1024,
                max_source_bytes: 1024 * 1024,
                max_blocks: 0,
                max_vertex_patches: 4,
                max_work: 10_000,
                buffer: BufferLimits {
                    max_frames: 1,
                    max_ghost_entries: 1,
                    max_extent_bytes: 16 * 1024,
                },
            };
            let mut view = store
                .open_buffered_root(&query, id, pool.clone(), limits)
                .await
                .unwrap();

            // The selected decoder preserves the same declared span and
            // routing descriptor refusal, not just keyed payload identity.
            view.root.vertex_patches[0].first_seq = CommitSeq(2);
            let error = view
                .decode_vertex_point_patch(
                    0,
                    &encoded[0].0,
                    Some((0, Some(PropertySelection::one(PropertyKeyId(1))))),
                )
                .unwrap_err();
            assert!(matches!(
                error,
                BufferedReadError::Store(error)
                    if matches!(*error, StoreError::MalformedRoot(
                        crate::root::RootError::PatchRangeMismatch { at: 0, .. }
                    ))
            ));
            view.root.vertex_patches[0].first_seq = CommitSeq(1);
            view.patches[0].rows += 1;
            assert!(matches!(
                view.decode_vertex_point_patch(
                    0,
                    &encoded[0].0,
                    Some((0, Some(PropertySelection::one(PropertyKeyId(1)))))
                ),
                Err(BufferedReadError::Buffer(BufferError::InvalidLoad)),
            ));
            view.patches[0].rows -= 1;

            let before = (view.stats().hits, view.stats().misses, pool.used());
            view.limits.max_work = 0;
            assert!(matches!(
                view.vertex_property_at(&query, VID, PropertyKeyId(1), CommitSeq(1))
                    .await,
                Err(BufferedReadError::Limit {
                    resource: "buffered source work",
                    requested: 1,
                    limit: 0,
                }),
            ));
            assert_eq!(
                (view.stats().hits, view.stats().misses, pool.used()),
                before
            );
            view.limits.max_work = limits.max_work;

            for cut in [1, 3, 1, 4, 5, 0] {
                for vid in [VID, VId(u128::MAX), VId(42)] {
                    for key in [PropertyKeyId(1), PropertyKeyId(2), PropertyKeyId(99)] {
                        let full = view.vertex_at(&query, vid, CommitSeq(cut)).await.unwrap();
                        let expected = full.as_ref().and_then(|row| {
                            row.props
                                .iter()
                                .find(|(candidate, _)| *candidate == key)
                                .map(|(_, value)| value.clone())
                        });
                        let selected = view
                            .vertex_property_at(&query, vid, key, CommitSeq(cut))
                            .await
                            .unwrap();
                        assert_eq!(
                            selected.as_ref().map(|value| value.as_ref()),
                            expected.as_ref()
                        );
                        if vid == VID && cut == 1 && key == PropertyKeyId(1) {
                            assert!(
                                selected.as_ref().unwrap().charged_bytes() + 2048
                                    <= full.as_ref().unwrap().charged_bytes()
                            );
                        }
                    }
                }
            }
            // An affine continuation preserves the original pool, exact cut
            // and consumed prefix even when another open names the same root.
            let baseline = pool.used();
            let other_pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
            let mut other = store
                .open_buffered_root(&query, id, other_pool.clone(), limits)
                .await
                .unwrap();
            let state = view.vertex_scan(&query, CommitSeq(1)).unwrap().into_state();
            let other_before = other.stats();
            assert!(matches!(
                other.resume_vertex_scan(&query, state),
                Err(BufferedReadError::Buffer(BufferError::InvalidLoad)),
            ));
            assert_eq!(other.stats(), other_before);
            assert_eq!(pool.used(), baseline);
            drop(other);
            assert_eq!(other_pool.used(), 0);

            let mut scan = view.vertex_scan(&query, CommitSeq(1)).unwrap();
            assert_eq!(scan.next(&query).await.unwrap().unwrap().vid, VID);
            let used = scan.work_used();
            let state = scan.into_state();
            let mut scan = view.resume_vertex_scan(&query, state).unwrap();
            assert_eq!(scan.work_used(), used);
            assert_eq!(
                scan.next(&query).await.unwrap().unwrap().vid,
                VId(u128::MAX)
            );
            let state = scan.into_state();
            let mut scan = view.resume_vertex_scan(&query, state).unwrap();
            assert!(
                scan.next_candidate_with(&query, &mut |_| -> Result<(), ()> {
                    panic!("exhausted state cannot read again")
                },)
                    .await
                    .unwrap()
                    .is_none()
            );
            drop(scan);

            let selected = view
                .vertex_property_at(&query, VID, PropertyKeyId(1), CommitSeq(1))
                .await
                .unwrap()
                .unwrap();
            let charge = selected.charged_bytes();
            drop(view);
            assert_eq!(pool.used(), charge);
            assert_eq!(selected.as_ref(), &CanonicalScalar::Int(7).into());
            drop(selected);
            assert_eq!(pool.used(), 0);
        });
        assert!(report.invariant_violations.is_empty(), "{report:?}");
    }

    #[test]
    fn historical_vertex_points_decode_only_the_winner_and_reuse_its_lease() {
        use fgdb_types::{
            CanonicalTimestamp, CollationResolver, CollationResolverError, NonBinaryTextBinding,
            ObjectId, TzdbResolver,
        };
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct Resolver {
            available: AtomicBool,
            calls: AtomicUsize,
        }
        impl CollationResolver for Resolver {
            fn artifact_available(&self, _: &ObjectId) -> bool {
                false
            }
            fn canonical_sort_key_len(
                &self,
                _: &NonBinaryTextBinding,
                _: &str,
            ) -> Result<usize, CollationResolverError> {
                Err(CollationResolverError::new(1))
            }
            fn write_canonical_sort_key(
                &self,
                _: &NonBinaryTextBinding,
                _: &str,
                _: &mut [u8],
            ) -> Result<usize, CollationResolverError> {
                Err(CollationResolverError::new(1))
            }
            fn canonical_sort_key_matches(
                &self,
                _: &NonBinaryTextBinding,
                _: &str,
                _: &[u8],
            ) -> Result<bool, CollationResolverError> {
                Err(CollationResolverError::new(1))
            }
        }
        impl TzdbResolver for Resolver {
            fn contains_tzdb(&self, oid: &ObjectId) -> bool {
                self.calls.fetch_add(1, Ordering::Relaxed);
                self.available.load(Ordering::Relaxed) && *oid == ObjectId([9; 32])
            }
            fn canonical_utc_offset_seconds(
                &self,
                oid: &ObjectId,
                zone: &str,
                instant: i128,
            ) -> Option<i32> {
                self.calls.fetch_add(1, Ordering::Relaxed);
                (self.available.load(Ordering::Relaxed)
                    && *oid == ObjectId([9; 32])
                    && zone == "America/New_York"
                    && instant == 1_735_689_600_123_456_789)
                    .then_some(-18_000)
            }
        }

        let dir =
            std::env::temp_dir().join(format!("fgdb-cold-vertex-winner-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (_, report) = run_async_under_lab(0xb0_17, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let commit = contexts.commit();
            let query = contexts.query();
            let resolver = Arc::new(Resolver {
                available: AtomicBool::new(true),
                calls: AtomicUsize::new(0),
            });
            let store = BlockStore::open(
                &commit,
                &dir,
                [0x31; 32],
                DatabaseSecurityNamespaceId([0x32; 32]),
            )
            .await
            .unwrap()
            .with_scalar_resolver(resolver.clone());
            let birth = VertexRow {
                vid: VId(101),
                birth_ordinal: 1,
                created_at: CommitSeq(1),
                retired_at: None,
                labels: vec![],
                props: vec![
                    (
                        PropertyKeyId(1),
                        CanonicalScalar::Timestamp(
                            CanonicalTimestamp::zoned(
                                1_735_689_600_123_456_789,
                                -18_000,
                                "America/New_York",
                                ObjectId([9; 32]),
                                resolver.as_ref(),
                            )
                            .unwrap(),
                        )
                        .into(),
                    ),
                    (
                        PropertyKeyId(2),
                        CanonicalScalar::bytes(vec![0x77; 2048]).unwrap().into(),
                    ),
                ],
            };
            let retired_birth = VertexRow {
                retired_at: Some(CommitSeq(3)),
                ..birth.clone()
            };
            let successor = VertexRow {
                created_at: CommitSeq(3),
                props: vec![(PropertyKeyId(1), CanonicalScalar::Int(33).into())],
                ..birth.clone()
            };
            let retired_successor = VertexRow {
                retired_at: Some(CommitSeq(5)),
                ..successor.clone()
            };
            let absent = VertexRow {
                created_at: CommitSeq(5),
                props: vec![(PropertyKeyId(2), CanonicalScalar::Null.into())],
                ..birth.clone()
            };
            let retired_absent = VertexRow {
                retired_at: Some(CommitSeq(7)),
                ..absent.clone()
            };
            let birth_template = birth.clone();
            let encoded: Vec<_> = [
                vec![
                    retired_birth.clone(),
                    retired_successor.clone(),
                    retired_absent.clone(),
                ],
                vec![birth],
                vec![retired_birth, successor],
                vec![retired_successor.clone(), absent],
                vec![retired_absent],
            ]
            .iter()
            .map(|rows| {
                (
                    crate::vertex::encode_patch(rows).unwrap(),
                    crate::vertex::span_of_rows(rows).unwrap(),
                )
            })
            .collect();
            let mut patches = Vec::new();
            for (bytes, (first_seq, last_seq)) in &encoded {
                let id = store.put_patch(&commit, bytes).await.unwrap();
                patches.push(crate::root::PatchRef {
                    patch_id: id.0,
                    first_seq: *first_seq,
                    last_seq: *last_seq,
                });
            }
            let limits = BufferedReadLimits {
                max_root_bytes: 64 * 1024,
                max_source_bytes: 1024 * 1024,
                max_blocks: 0,
                max_vertex_patches: 4,
                max_work: 10_000,
                buffer: BufferLimits {
                    max_frames: 1,
                    max_ghost_entries: 1,
                    max_extent_bytes: 16 * 1024,
                },
            };
            let mut roots = Vec::new();
            for references in [patches[..1].to_vec(), patches[1..].to_vec()] {
                roots.push(
                    store
                        .put_root(
                            &commit,
                            &PartitionRoot {
                                graph: GraphId(1),
                                branch: BranchId(1),
                                partition: 0,
                                published_at: CommitSeq(7),
                                blocks: vec![],
                                vertex_patches: references,
                            },
                        )
                        .await
                        .unwrap(),
                );
            }
            for (layout, id) in roots.iter().copied().enumerate() {
                resolver.available.store(true, Ordering::Relaxed);
                let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
                let mut view = store
                    .open_buffered_root(&query, id, pool.clone(), limits)
                    .await
                    .unwrap();
                resolver.available.store(false, Ordering::Relaxed);
                resolver.calls.store(0, Ordering::Relaxed);

                // One admitted frame and the same two workspaces as before:
                // keeping a previous frame pinned would refuse the next one.
                let room = 2 * OBJECT_WORKSPACE_BYTES + 16 * 1024;
                let occupied = pool.reserve(&query, pool.available() - room).unwrap();
                let mut governed_work = 0;
                for cut in [3, 4, 5, 6, 7, 0] {
                    let before = view.stats();
                    let full = view
                        .vertex_at(&query, VId(101), CommitSeq(cut))
                        .await
                        .unwrap();
                    if cut == 3 || cut == 4 {
                        assert_eq!(full.as_deref(), Some(&retired_successor));
                    } else if cut == 5 || cut == 6 {
                        assert_eq!(full.as_ref().unwrap().created_at, CommitSeq(5));
                    } else {
                        assert!(full.is_none());
                    }
                    drop(full);
                    if layout == 0 && cut != 0 {
                        let after = view.stats();
                        assert_eq!(after.hits + after.misses, before.hits + before.misses + 1);
                    }
                    let selected = view
                        .vertex_property_at(&query, VId(101), PropertyKeyId(1), CommitSeq(cut))
                        .await
                        .unwrap();
                    assert_eq!(
                        selected.as_deref(),
                        (cut == 3 || cut == 4).then_some(&CanonicalScalar::Int(33).into()),
                    );
                    drop(selected);

                    // Seeded external MATCH and edge endpoints use this same
                    // governed access seam. They must avoid superseded values
                    // under the same one-frame/two-workspace headroom, too.
                    let before = view.stats();
                    let mut scan = view
                        .edge_scan(&query, CommitSeq(cut))
                        .unwrap()
                        .into_join_scan();
                    let mut events = Vec::new();
                    let candidate = scan
                        .vertex_candidate_with(&query, VId(101), &mut |event| {
                            events.push(event);
                            Ok::<_, ()>(())
                        })
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(events[0], BufferedScanEvent::Identity(VId(101)));
                    assert!(
                        events[1..]
                            .iter()
                            .all(|event| *event == BufferedScanEvent::Work)
                    );
                    assert_eq!(scan.work_used(), events.len() - 1);
                    if cut == 3 {
                        governed_work = scan.work_used();
                    }
                    assert_eq!(candidate.vid, VId(101));
                    if cut == 3 || cut == 4 {
                        assert_eq!(candidate.row.as_deref(), Some(&retired_successor));
                    } else if cut == 5 || cut == 6 {
                        assert_eq!(candidate.row.as_ref().unwrap().created_at, CommitSeq(5));
                    } else {
                        assert!(candidate.row.is_none());
                    }
                    drop(candidate);
                    drop(scan);
                    if layout == 0 && cut != 0 {
                        let after = view.stats();
                        assert_eq!(after.hits + after.misses, before.hits + before.misses + 1);
                    }

                    // Ordinary selected scans retain their merge heads while
                    // decoding only the visible winner's requested keys. Both
                    // source forms must fit the same two-workspace allowance,
                    // including when a newer version removes a prior value.
                    for keys in [
                        PropertySelection::EMPTY,
                        PropertySelection::one(PropertyKeyId(1)),
                        PropertySelection::one(PropertyKeyId(2)),
                        PropertySelection::try_from_slice(&[
                            PropertyKeyId(2),
                            PropertyKeyId(1),
                            PropertyKeyId(u64::MAX),
                        ])
                        .unwrap(),
                    ] {
                        let mut expected: Vec<(PropertyKeyId, CanonicalPropertyValue)> = match cut {
                            3 | 4 => vec![(PropertyKeyId(1), CanonicalScalar::Int(33).into())],
                            5 | 6 => vec![(PropertyKeyId(2), CanonicalScalar::Null.into())],
                            _ => Vec::new(),
                        };
                        expected.retain(|(key, _)| keys.contains(*key));
                        for seeded in [false, true] {
                            let before = view.stats();
                            let mut events = Vec::new();
                            let (candidate, work) = if seeded {
                                let mut scan = view
                                    .edge_scan(&query, CommitSeq(cut))
                                    .unwrap()
                                    .into_join_scan();
                                let candidate = scan
                                    .vertex_properties_candidate_with(
                                        &query,
                                        VId(101),
                                        keys,
                                        &mut |event| {
                                            events.push(event);
                                            Ok::<_, ()>(())
                                        },
                                    )
                                    .await
                                    .unwrap()
                                    .unwrap();
                                assert_eq!(events[0], BufferedScanEvent::Identity(VId(101)));
                                (candidate, scan.work_used())
                            } else {
                                let mut scan = view.vertex_scan(&query, CommitSeq(cut)).unwrap();
                                let candidate = scan
                                    .next_properties_candidate_with(&query, keys, &mut |event| {
                                        events.push(event);
                                        Ok::<_, ()>(())
                                    })
                                    .await
                                    .unwrap()
                                    .unwrap();
                                assert!(
                                    scan.next(&query).await.unwrap().is_none(),
                                    "one identity, regardless of stored version count",
                                );
                                (candidate, scan.work_used())
                            };
                            if layout == 0 && !seeded && cut != 0 {
                                let after = view.stats();
                                assert_eq!(
                                    after.hits + after.misses,
                                    before.hits + before.misses + 1
                                );
                            }
                            assert_eq!(candidate.vid, VId(101));
                            assert_eq!(
                                work,
                                events
                                    .iter()
                                    .filter(|event| **event == BufferedScanEvent::Work)
                                    .count(),
                            );
                            assert_eq!(
                                events
                                    .iter()
                                    .filter(|event| matches!(event, BufferedScanEvent::Identity(_)))
                                    .count(),
                                1,
                            );
                            if cut == 0 || cut == 7 {
                                assert!(candidate.row.is_none());
                            } else {
                                let row = candidate.row.unwrap();
                                assert_eq!(row.properties(), expected.as_slice());
                                assert_eq!(row.birth_ordinal(), 1);
                                assert!(row.labels().is_empty());
                                assert_eq!(
                                    row.created_at(),
                                    CommitSeq(if cut < 5 { 3 } else { 5 })
                                );
                                assert_eq!(
                                    row.retired_at(),
                                    Some(CommitSeq(if cut < 5 { 5 } else { 7 }))
                                );
                            }
                        }
                    }
                }
                // The selected historical vertex itself still carries an
                // unavailable timestamp in key 1. Key 2 and topology may read
                // that same winner without consulting its unrelated artifact.
                let mut scan = view.vertex_scan(&query, CommitSeq(1)).unwrap();
                let row = scan
                    .next_properties_candidate_with(
                        &query,
                        PropertySelection::one(PropertyKeyId(2)),
                        &mut |_| Ok::<_, ()>(()),
                    )
                    .await
                    .unwrap()
                    .unwrap()
                    .row
                    .unwrap();
                assert_eq!(row.properties(), &birth_template.props[1..]);
                drop(row);
                drop(scan);
                let mut scan = view
                    .edge_scan(&query, CommitSeq(1))
                    .unwrap()
                    .into_join_scan();
                let row = scan
                    .vertex_properties_candidate_with(
                        &query,
                        VId(101),
                        PropertySelection::one(PropertyKeyId(2)),
                        &mut |_| Ok::<_, ()>(()),
                    )
                    .await
                    .unwrap()
                    .unwrap()
                    .row
                    .unwrap();
                assert_eq!(row.properties(), &birth_template.props[1..]);
                drop(row);
                let topology = scan
                    .vertex_topology_candidate_with(&query, VId(101), &mut |_| Ok::<_, ()>(()))
                    .await
                    .unwrap()
                    .unwrap()
                    .row
                    .unwrap();
                assert_eq!(topology.created_at(), CommitSeq(1));
                drop(topology);
                drop(scan);
                assert_eq!(resolver.calls.load(Ordering::Relaxed), 0);
                // Even an explicitly demanded unavailable value is not
                // observed until the visible topology passes caller admission.
                for rejected in [false, true] {
                    let mut scan = view.vertex_scan(&query, CommitSeq(1)).unwrap();
                    let result = scan
                        .next_admitted_properties_candidate_with(
                            &query,
                            PropertySelection::one(PropertyKeyId(1)),
                            &mut |vid, labels| {
                                assert_eq!(vid, VId(101));
                                assert!(labels.is_empty());
                                if rejected { Err("quota") } else { Ok(false) }
                            },
                            &mut |_| Ok(()),
                        )
                        .await;
                    if rejected {
                        assert!(matches!(result, Err(BufferedScanError::Control("quota"))));
                    } else {
                        assert!(result.unwrap().unwrap().row.is_none());
                    }
                    assert_eq!(resolver.calls.load(Ordering::Relaxed), 0);
                    let used = scan.work_used();
                    let state = scan.into_state();
                    let mut scan = view.resume_vertex_scan(&query, state).unwrap();
                    assert_eq!(scan.work_used(), used);
                    assert!(
                        scan.next_admitted_properties_candidate_with(
                            &query,
                            PropertySelection::one(PropertyKeyId(1)),
                            &mut |_, _| -> Result<bool, &str> {
                                panic!("terminal admission cannot repeat")
                            },
                            &mut |_| panic!("terminal source cannot read"),
                        )
                        .await
                        .unwrap()
                        .is_none()
                    );
                }
                let mut scan = view.vertex_scan(&query, CommitSeq(1)).unwrap();
                assert!(matches!(
                    scan.next_admitted_properties_candidate_with(
                        &query,
                        PropertySelection::one(PropertyKeyId(1)),
                        &mut |_, _| Ok::<_, ()>(true),
                        &mut |_| Ok(()),
                    )
                    .await,
                    Err(BufferedScanError::Read(_)),
                ));
                assert!(resolver.calls.load(Ordering::Relaxed) > 0);
                drop(scan);
                assert!(
                    view.vertex_property_at(&query, VId(101), PropertyKeyId(1), CommitSeq(1))
                        .await
                        .is_err(),
                    "the selected historical timestamp must still consult the pinned resolver",
                );
                assert!(resolver.calls.load(Ordering::Relaxed) > 0);
                let mut scan = view
                    .edge_scan(&query, CommitSeq(1))
                    .unwrap()
                    .into_join_scan();
                assert!(matches!(
                    scan.vertex_candidate_with(&query, VId(101), &mut |_| Ok::<_, ()>(()))
                        .await,
                    Err(BufferedScanError::Read(_)),
                ));
                assert!(scan.is_closed());
                drop(scan);
                let mut scan = view.vertex_scan(&query, CommitSeq(1)).unwrap();
                assert!(matches!(
                    scan.next_properties_candidate_with(
                        &query,
                        PropertySelection::one(PropertyKeyId(1)),
                        &mut |_| Ok::<_, ()>(())
                    )
                    .await,
                    Err(BufferedScanError::Read(_)),
                ));
                assert!(
                    scan.next_properties_candidate_with(
                        &query,
                        PropertySelection::one(PropertyKeyId(2)),
                        &mut |_| -> Result<(), ()> { panic!("failed selected scan is terminal") }
                    )
                    .await
                    .unwrap()
                    .is_none(),
                );
                drop(scan);
                let mut scan = view
                    .edge_scan(&query, CommitSeq(1))
                    .unwrap()
                    .into_join_scan();
                assert!(matches!(
                    scan.vertex_properties_candidate_with(
                        &query,
                        VId(101),
                        PropertySelection::one(PropertyKeyId(1)),
                        &mut |_| Ok::<_, ()>(()),
                    )
                    .await,
                    Err(BufferedScanError::Read(_)),
                ));
                assert!(scan.is_closed());
                drop(scan);
                drop(occupied);

                if layout == 0 {
                    let charge = view
                        .buffer
                        .reserve_scratch(&query, OBJECT_WORKSPACE_BYTES)
                        .unwrap();
                    let mut work = 0;
                    let VertexPointWinner::Deferred(winner, retained) = view
                        .vertex_point_winner(&query, VId(101), CommitSeq(3), None, &mut work)
                        .await
                        .unwrap()
                        .unwrap()
                    else {
                        panic!("a multi-version patch requires exact winner selection")
                    };
                    assert!(retained.is_some());
                    let before = view.stats();
                    view.limits.max_work = work + view.patches[winner.patch].rows - 1;
                    assert!(matches!(
                        view.vertex_point_row(&query, winner, retained, None, &mut work)
                            .await,
                        Err(BufferedReadError::Limit {
                            resource: "buffered source work",
                            ..
                        }),
                    ));
                    assert_eq!(view.stats(), before);
                    view.limits.max_work = limits.max_work;

                    for wrong in [
                        VertexPointLocator { row: 3, ..winner },
                        VertexPointLocator {
                            birth_ordinal: 2,
                            ..winner
                        },
                    ] {
                        assert!(matches!(
                            view.vertex_point_row(&query, wrong, None, None, &mut 0)
                                .await,
                            Err(BufferedReadError::Buffer(BufferError::InvalidLoad)),
                        ));
                    }
                    let VertexPointWinner::Deferred(winner, retained) = view
                        .vertex_point_winner(&query, VId(101), CommitSeq(3), None, &mut 0)
                        .await
                        .unwrap()
                        .unwrap()
                    else {
                        panic!("a multi-version patch requires exact winner selection")
                    };
                    let before = view.stats();
                    root.set_cancel_requested(true);
                    assert!(
                        view.vertex_point_row(&query, winner, retained, None, &mut 0)
                            .await
                            .is_err(),
                    );
                    root.set_cancel_requested(false);
                    assert_eq!(view.stats(), before);
                    drop(charge);

                    // Cancellation at every governed work prefix, including
                    // the deferred parse and retained-value measurement, must
                    // close the public driver and release every in-flight owner.
                    let baseline = pool.used();
                    let mut healthy = view
                        .edge_scan(&query, CommitSeq(3))
                        .unwrap()
                        .into_join_scan();
                    let mut healthy_events = Vec::new();
                    let candidate = healthy
                        .vertex_candidate_with(&query, VId(101), &mut |event| {
                            healthy_events.push(event);
                            Ok::<_, ()>(())
                        })
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(candidate.row.as_deref(), Some(&retired_successor));
                    assert_eq!(healthy_events.len(), governed_work + 1);
                    assert_eq!(healthy_events[0], BufferedScanEvent::Identity(VId(101)));
                    assert!(
                        healthy_events[1..]
                            .iter()
                            .all(|event| *event == BufferedScanEvent::Work)
                    );
                    assert_eq!(healthy.work_used(), governed_work);
                    assert!(!healthy.is_closed());
                    drop(candidate);
                    drop(healthy);
                    assert_eq!(pool.used(), baseline);
                    // Include cancellation from the final retention callback:
                    // it must not release a completed value or a live driver.
                    for prefix in 0..=governed_work {
                        let mut scan = view
                            .edge_scan(&query, CommitSeq(3))
                            .unwrap()
                            .into_join_scan();
                        let mut observed = 0;
                        let mut events = Vec::new();
                        let result = scan
                            .vertex_candidate_with(&query, VId(101), &mut |event| {
                                events.push(event);
                                observed += usize::from(event == BufferedScanEvent::Work);
                                if observed == prefix {
                                    root.set_cancel_requested(true);
                                }
                                Ok::<_, ()>(())
                            })
                            .await;
                        root.set_cancel_requested(false);
                        assert!(matches!(
                            result,
                            Err(BufferedScanError::Read(BufferedReadError::Interrupted(_))),
                        ));
                        assert_eq!(observed, prefix);
                        assert_eq!(scan.work_used(), prefix);
                        assert_eq!(events, healthy_events[..=prefix]);
                        assert!(scan.is_closed());
                        drop(scan);
                        assert_eq!(pool.used(), baseline);
                    }

                    // The selected root uses one topology history merge and
                    // a deferred winning-row parse. Cancellation at every
                    // source callback, including final value retention, must
                    // refund both workspaces and make all later pulls inert.
                    let mut healthy_events = Vec::new();
                    let selected_work = {
                        let mut scan = view.vertex_scan(&query, CommitSeq(3)).unwrap();
                        let candidate = scan
                            .next_properties_candidate_with(
                                &query,
                                PropertySelection::one(PropertyKeyId(1)),
                                &mut |event| {
                                    healthy_events.push(event);
                                    Ok::<_, ()>(())
                                },
                            )
                            .await
                            .unwrap()
                            .unwrap();
                        assert_eq!(
                            candidate.row.unwrap().properties(),
                            &[(PropertyKeyId(1), CanonicalScalar::Int(33).into())],
                        );
                        scan.work_used()
                    };
                    assert_eq!(pool.used(), baseline);
                    for stop in 0..healthy_events.len() {
                        let mut scan = view.vertex_scan(&query, CommitSeq(3)).unwrap();
                        let mut observed = Vec::new();
                        let result = scan
                            .next_properties_candidate_with(
                                &query,
                                PropertySelection::one(PropertyKeyId(1)),
                                &mut |event| {
                                    observed.push(event);
                                    if observed.len() == stop + 1 {
                                        root.set_cancel_requested(true);
                                    }
                                    Ok::<_, ()>(())
                                },
                            )
                            .await;
                        root.set_cancel_requested(false);
                        assert!(matches!(
                            result,
                            Err(BufferedScanError::Read(BufferedReadError::Interrupted(_))),
                        ));
                        assert_eq!(observed, healthy_events[..=stop]);
                        assert_eq!(
                            scan.work_used(),
                            observed
                                .iter()
                                .filter(|event| **event == BufferedScanEvent::Work)
                                .count(),
                        );
                        assert!(scan.next(&query).await.unwrap().is_none());
                        drop(scan);
                        assert_eq!(pool.used(), baseline, "selected callback {stop}");
                    }
                    for exact in [false, true] {
                        view.limits.max_work = selected_work - usize::from(!exact);
                        let mut scan = view.vertex_scan(&query, CommitSeq(3)).unwrap();
                        let result = scan
                            .next_properties_candidate_with(
                                &query,
                                PropertySelection::one(PropertyKeyId(1)),
                                &mut |_| Ok::<_, ()>(()),
                            )
                            .await;
                        if exact {
                            assert!(result.unwrap().unwrap().row.is_some());
                            assert_eq!(scan.work_used(), selected_work);
                        } else {
                            assert!(matches!(
                                result,
                                Err(BufferedScanError::Read(BufferedReadError::Limit {
                                    resource: "buffered source work",
                                    ..
                                })),
                            ));
                            assert_eq!(scan.work_used(), selected_work - 1);
                            assert!(scan.next(&query).await.unwrap().is_none());
                        }
                        drop(scan);
                        assert_eq!(pool.used(), baseline);
                    }
                    view.limits.max_work = limits.max_work;
                }
                let retained = view
                    .vertex_property_at(&query, VId(101), PropertyKeyId(1), CommitSeq(3))
                    .await
                    .unwrap()
                    .unwrap();
                let charge = retained.charged_bytes();
                drop(view);
                assert_eq!(pool.used(), charge);
                assert_eq!(retained.as_ref(), &CanonicalScalar::Int(33).into());
                drop(retained);
                assert_eq!(pool.used(), 0);
            }

            // A later version in the very same candidate extent may need an
            // artifact that is no longer available. Earlier snapshots and a
            // retired root must not try to materialize that future value.
            resolver.available.store(true, Ordering::Relaxed);
            let past = VertexRow {
                created_at: CommitSeq(1),
                retired_at: Some(CommitSeq(3)),
                ..retired_successor.clone()
            };
            let future = VertexRow {
                created_at: CommitSeq(3),
                retired_at: Some(CommitSeq(5)),
                ..birth_template.clone()
            };
            let bytes = crate::vertex::encode_patch(&[past.clone(), future]).unwrap();
            let patch = store.put_patch(&commit, &bytes).await.unwrap();
            let id = store
                .put_root(
                    &commit,
                    &PartitionRoot {
                        graph: GraphId(1),
                        branch: BranchId(1),
                        partition: 0,
                        published_at: CommitSeq(7),
                        blocks: vec![],
                        vertex_patches: vec![crate::root::PatchRef {
                            patch_id: patch.0,
                            first_seq: CommitSeq(1),
                            last_seq: CommitSeq(5),
                        }],
                    },
                )
                .await
                .unwrap();
            let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
            let mut view = store
                .open_buffered_root(&query, id, pool.clone(), limits)
                .await
                .unwrap();
            resolver.available.store(false, Ordering::Relaxed);
            resolver.calls.store(0, Ordering::Relaxed);
            for (vid, cut) in [(VId(101), 1), (VId(101), 2), (VId(101), 5), (VId(102), 3)] {
                let mut scan = view
                    .edge_scan(&query, CommitSeq(cut))
                    .unwrap()
                    .into_join_scan();
                let candidate = scan
                    .vertex_candidate_with(&query, vid, &mut |_| Ok::<_, ()>(()))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(candidate.vid, vid);
                assert_eq!(candidate.row.as_deref(), (cut < 3).then_some(&past));
            }
            for cut in [0, 1, 2, 5, 7] {
                let mut scan = view.vertex_scan(&query, CommitSeq(cut)).unwrap();
                let candidate = scan
                    .next_properties_candidate_with(
                        &query,
                        PropertySelection::one(PropertyKeyId(1)),
                        &mut |_| Ok::<_, ()>(()),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(candidate.vid, VId(101));
                if cut == 1 || cut == 2 {
                    assert_eq!(candidate.row.unwrap().properties(), past.props.as_slice());
                } else {
                    assert!(candidate.row.is_none());
                }
            }
            assert_eq!(resolver.calls.load(Ordering::Relaxed), 0);
            let mut scan = view
                .edge_scan(&query, CommitSeq(3))
                .unwrap()
                .into_join_scan();
            assert!(matches!(
                scan.vertex_candidate_with(&query, VId(101), &mut |_| Ok::<_, ()>(()))
                    .await,
                Err(BufferedScanError::Read(_)),
            ));
            assert!(scan.is_closed());
            assert!(resolver.calls.load(Ordering::Relaxed) > 0);
            drop(scan);
            drop(view);
            assert_eq!(pool.used(), 0);

            // A first candidate whose traversal stack is already exhausted
            // can keep the original one-pass cost when admitted row/span
            // bounds prove uniqueness. No speculative lookahead is involved.
            let single = VertexRow {
                created_at: CommitSeq(1),
                retired_at: None,
                ..retired_successor
            };
            for rows in [
                vec![
                    VertexRow {
                        vid: VId(1),
                        birth_ordinal: 2,
                        ..birth_template.clone()
                    },
                    single.clone(),
                    VertexRow {
                        vid: VId(201),
                        birth_ordinal: 3,
                        ..birth_template
                    },
                ],
                vec![single.clone()],
                vec![VertexRow {
                    retired_at: Some(CommitSeq(5)),
                    ..single
                }],
            ] {
                resolver.available.store(true, Ordering::Relaxed);
                let bytes = crate::vertex::encode_patch(&rows).unwrap();
                let patch = store.put_patch(&commit, &bytes).await.unwrap();
                let (first_seq, last_seq) = crate::vertex::span_of_rows(&rows).unwrap();
                let id = store
                    .put_root(
                        &commit,
                        &PartitionRoot {
                            graph: GraphId(1),
                            branch: BranchId(1),
                            partition: 0,
                            published_at: CommitSeq(7),
                            blocks: vec![],
                            vertex_patches: vec![crate::root::PatchRef {
                                patch_id: patch.0,
                                first_seq,
                                last_seq,
                            }],
                        },
                    )
                    .await
                    .unwrap();
                let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
                let mut view = store
                    .open_buffered_root(&query, id, pool.clone(), limits)
                    .await
                    .unwrap();
                resolver.available.store(false, Ordering::Relaxed);
                resolver.calls.store(0, Ordering::Relaxed);
                for cut in [0, 1, 4, 5, 7] {
                    for key in [None, Some(PropertyKeyId(1)), Some(PropertyKeyId(99))] {
                        let output_charge = view
                            .buffer
                            .reserve_scratch(&query, OBJECT_WORKSPACE_BYTES)
                            .unwrap();
                        let before = view.stats();
                        let mut work = 0;
                        // Exactly the old lookup plus one decode, with no
                        // allowance for a second winning-patch framing pass.
                        view.limits.max_work = 1 + rows.len();
                        let selected = match view
                            .vertex_point_winner(&query, VId(101), CommitSeq(cut), key, &mut work)
                            .await
                            .unwrap()
                        {
                            Some(VertexPointWinner::Ready(row)) => Some(row),
                            None => None,
                            Some(VertexPointWinner::Deferred(_, _)) => {
                                panic!("unique patch decoded twice")
                            }
                        };
                        let legacy = match key {
                            Some(key) => crate::vertex::read_admitted_patch_for_vertex_properties(
                                store.k_oid.expose(),
                                store.namespace,
                                &bytes,
                                patch,
                                store.decode_resolver(),
                                VId(101),
                                PropertySelection::one(key),
                            ),
                            None => crate::vertex::read_admitted_patch_for_vertex(
                                store.k_oid.expose(),
                                store.namespace,
                                &bytes,
                                patch,
                                store.decode_resolver(),
                                VId(101),
                            ),
                        }
                        .unwrap();
                        assert_eq!(
                            selected,
                            legacy
                                .into_iter()
                                .find(|row| row.vid == VId(101) && row.visible_at(CommitSeq(cut))),
                        );
                        assert_eq!(work, if cut == 0 { 1 } else { 1 + rows.len() });
                        let after = view.stats();
                        assert_eq!(
                            after.hits + after.misses - before.hits - before.misses,
                            u64::from(cut != 0),
                        );
                        assert_eq!(resolver.calls.load(Ordering::Relaxed), 0);
                        drop(selected);
                        drop(output_charge);
                    }
                    let expected = rows
                        .iter()
                        .find(|row| row.vid == VId(101) && row.visible_at(CommitSeq(cut)));
                    // Governed single-span reads keep their original one-pass
                    // charge, including every physical row inspection. Exact
                    // allowance leaves no room for deferred materialization.
                    let exact = if cut == 0 {
                        2
                    } else {
                        3 + 2 * rows.len() + 4 * usize::from(expected.is_some())
                    };
                    view.limits.max_work = exact;
                    let before = view.stats();
                    let mut scan = view
                        .edge_scan(&query, CommitSeq(cut))
                        .unwrap()
                        .into_join_scan();
                    let candidate = scan
                        .vertex_candidate_with(&query, VId(101), &mut |_| Ok::<_, ()>(()))
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(candidate.row.as_deref(), expected);
                    assert_eq!(scan.work_used(), exact);
                    drop(candidate);
                    drop(scan);
                    let after = view.stats();
                    assert_eq!(
                        after.hits + after.misses - before.hits - before.misses,
                        u64::from(cut != 0),
                    );
                    assert_eq!(resolver.calls.load(Ordering::Relaxed), 0);
                }
                drop(view);
                assert_eq!(pool.used(), 0);
            }

            // Corruption in a superseded candidate still refuses. Admission
            // first checked its value and history; the point read must now
            // authenticate that complete losing extent before using a winner.
            resolver.available.store(true, Ordering::Relaxed);
            let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
            let mut view = store
                .open_buffered_root(&query, roots[1], pool.clone(), limits)
                .await
                .unwrap();
            let mut corrupt = encoded[1].0.clone();
            *corrupt.last_mut().unwrap() ^= 1;
            std::fs::write(store.path(patches[1].patch_id), corrupt).unwrap();
            assert!(
                view.vertex_property_at(&query, VId(101), PropertyKeyId(1), CommitSeq(3))
                    .await
                    .is_err(),
            );
            let mut scan = view
                .edge_scan(&query, CommitSeq(3))
                .unwrap()
                .into_join_scan();
            assert!(matches!(
                scan.vertex_candidate_with(&query, VId(101), &mut |_| Ok::<_, ()>(()))
                    .await,
                Err(BufferedScanError::Read(_)),
            ));
            assert!(scan.is_closed());
            drop(scan);
            let mut scan = view.vertex_scan(&query, CommitSeq(3)).unwrap();
            assert!(matches!(
                scan.next_properties_candidate_with(
                    &query,
                    PropertySelection::one(PropertyKeyId(1)),
                    &mut |_| Ok::<_, ()>(())
                )
                .await,
                Err(BufferedScanError::Read(_)),
            ));
            assert!(scan.next(&query).await.unwrap().is_none());
            drop(scan);
            let mut scan = view
                .edge_scan(&query, CommitSeq(3))
                .unwrap()
                .into_join_scan();
            assert!(matches!(
                scan.vertex_properties_candidate_with(
                    &query,
                    VId(101),
                    PropertySelection::one(PropertyKeyId(1)),
                    &mut |_| Ok::<_, ()>(()),
                )
                .await,
                Err(BufferedScanError::Read(_)),
            ));
            assert!(scan.is_closed());
            drop(scan);
            drop(view);
            assert_eq!(pool.used(), 0);
        });
        assert!(report.invariant_violations.is_empty(), "{report:?}");
    }

    #[test]
    fn selected_edge_property_preserves_locator_history_and_point_read_grants() {
        const EID: EId = EId(u128::MAX);
        let dir = std::env::temp_dir().join(format!(
            "fgdb-cold-selected-edge-property-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (_, report) = run_async_under_lab(0xb016, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let commit = contexts.commit();
            let query = contexts.query();
            let store = BlockStore::open(
                &commit,
                &dir,
                [0x31; 32],
                DatabaseSecurityNamespaceId([0x32; 32]),
            )
            .await
            .unwrap();
            let birth = AdjacencyEntry {
                src: VId(1),
                relation: RelationId(1),
                dst: VId(2),
                eid: EID,
                created_at: CommitSeq(1),
                retired_at: None,
            };
            let original = vec![
                (PropertyKeyId(1), CanonicalScalar::Int(7).into()),
                (
                    PropertyKeyId(2),
                    CanonicalScalar::bytes(vec![0x71; 2048]).unwrap().into(),
                ),
            ];
            let nullable = vec![(PropertyKeyId(1), CanonicalScalar::Null.into())];
            let gap = AdjacencyEntry {
                created_at: CommitSeq(3),
                ..birth
            };
            let later = AdjacencyEntry {
                created_at: CommitSeq(5),
                ..birth
            };
            let mut blocks = Vec::new();
            let mut predecessor = None;
            for (entry, props) in [
                (birth, original.clone()),
                (
                    AdjacencyEntry {
                        retired_at: Some(CommitSeq(3)),
                        ..birth
                    },
                    original,
                ),
                (gap, vec![]),
                (
                    AdjacencyEntry {
                        retired_at: Some(CommitSeq(5)),
                        ..gap
                    },
                    vec![],
                ),
                (later, nullable.clone()),
                (
                    AdjacencyEntry {
                        retired_at: Some(CommitSeq(7)),
                        ..later
                    },
                    nullable,
                ),
            ] {
                let bytes = if props.is_empty() {
                    crate::encode_block(0, predecessor, &[entry]).unwrap()
                } else {
                    let rows = vec![props];
                    let patch = store
                        .put_edge_property_patch(
                            &commit,
                            &crate::edge_props::encode_property_patch(&rows).unwrap(),
                        )
                        .await
                        .unwrap();
                    crate::encode_block_with_properties(
                        0,
                        predecessor,
                        &[entry],
                        patch.0,
                        &[1],
                        &rows,
                    )
                    .unwrap()
                };
                let block = store.put(&commit, &bytes).await.unwrap();
                predecessor = Some(block);
                blocks.push(crate::root::BlockRef {
                    block_id: block.0,
                    first_seq: entry.created_at,
                    last_seq: entry.retired_at.unwrap_or(entry.created_at),
                });
            }
            let id = store
                .put_root(
                    &commit,
                    &PartitionRoot {
                        graph: GraphId(1),
                        branch: BranchId(1),
                        partition: 0,
                        published_at: CommitSeq(7),
                        blocks,
                        vertex_patches: vec![],
                    },
                )
                .await
                .unwrap();
            let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
            let limits = BufferedReadLimits {
                max_root_bytes: 64 * 1024,
                max_source_bytes: 1024 * 1024,
                max_blocks: 6,
                max_vertex_patches: 0,
                max_work: 10_000,
                buffer: BufferLimits {
                    max_frames: 1,
                    max_ghost_entries: 1,
                    max_extent_bytes: 16 * 1024,
                },
            };
            let mut view = store
                .open_buffered_root(&query, id, pool.clone(), limits)
                .await
                .unwrap();
            let before = (view.stats().hits, view.stats().misses, pool.used());
            view.limits.max_work = 0;
            assert!(matches!(
                view.edge_property_at(&query, EID, PropertyKeyId(1), CommitSeq(1))
                    .await,
                Err(BufferedReadError::Limit {
                    resource: "buffered source work",
                    requested: 1,
                    limit: 0,
                })
            ));
            assert_eq!(
                (view.stats().hits, view.stats().misses, pool.used()),
                before
            );
            view.limits.max_work = limits.max_work;

            // A missing key in a real row is not a missing/invalid locator.
            // The helper receives the same prepaid workspace as a point read.
            {
                let _workspace = view
                    .buffer
                    .reserve_scratch(&query, OBJECT_WORKSPACE_BYTES)
                    .unwrap();
                for locator in [0, 2] {
                    assert!(matches!(
                        view.block_property_value(
                            &query,
                            0,
                            locator,
                            PropertyKeyId(1),
                            Admission::Normal,
                        )
                        .await,
                        Err(BufferedReadError::Buffer(BufferError::InvalidLoad)),
                    ));
                }
                assert!(
                    view.block_property_value(&query, 0, 1, PropertyKeyId(99), Admission::Normal,)
                        .await
                        .unwrap()
                        .is_none()
                );
            }
            for cut in [1, 3, 5, 7, 1, 0] {
                for eid in [EID, EId(42)] {
                    for key in [PropertyKeyId(1), PropertyKeyId(2), PropertyKeyId(99)] {
                        let full = view.edge_at(&query, eid, CommitSeq(cut)).await.unwrap();
                        let expected = full.as_ref().and_then(|row| {
                            row.props
                                .iter()
                                .find(|(candidate, _)| *candidate == key)
                                .map(|(_, value)| value.clone())
                        });
                        let selected = view
                            .edge_property_at(&query, eid, key, CommitSeq(cut))
                            .await
                            .unwrap();
                        assert_eq!(
                            selected.as_ref().map(|value| value.as_ref()),
                            expected.as_ref()
                        );
                        if eid == EID && cut == 1 && key == PropertyKeyId(1) {
                            assert!(
                                selected.as_ref().unwrap().charged_bytes() + 2048
                                    <= full.as_ref().unwrap().charged_bytes()
                            );
                        }
                    }
                }
            }
            let selected = view
                .edge_property_at(&query, EID, PropertyKeyId(1), CommitSeq(1))
                .await
                .unwrap()
                .unwrap();
            let charge = selected.charged_bytes();
            drop(view);
            assert_eq!(pool.used(), charge);
            assert_eq!(selected.as_ref(), &CanonicalScalar::Int(7).into());
            drop(selected);
            assert_eq!(pool.used(), 0);
        });
        assert!(report.invariant_violations.is_empty(), "{report:?}");
    }

    #[test]
    fn indexed_point_and_adjacency_reads_fit_a_sublinear_metadata_allowance() {
        const COUNT: usize = 256;
        let dir =
            std::env::temp_dir().join(format!("fgdb-cold-indexed-work-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (_, report) = run_async_under_lab(0xb0_14, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let commit = contexts.commit();
            let query = contexts.query();
            let store = BlockStore::open(
                &commit,
                &dir,
                [0x19; 32],
                DatabaseSecurityNamespaceId([0x20; 32]),
            )
            .await
            .unwrap();
            let entries: Vec<_> = (0..COUNT)
                .map(|at| AdjacencyEntry {
                    src: VId(at as u128 * 4),
                    relation: RelationId(1),
                    dst: VId(at as u128 * 4 + 1),
                    eid: EId(at as u128 * 4),
                    created_at: CommitSeq(if at + 1 == COUNT { 2 } else { 1 }),
                    retired_at: None,
                })
                .collect();
            let mut blocks = Vec::new();
            for entry in &entries {
                let block = store
                    .put(&commit, &crate::encode_block(0, None, &[*entry]).unwrap())
                    .await
                    .unwrap();
                blocks.push(crate::root::BlockRef {
                    block_id: block.0,
                    first_seq: entry.created_at,
                    last_seq: entry.created_at,
                });
            }
            let id = store
                .put_root(
                    &commit,
                    &PartitionRoot {
                        graph: GraphId(1),
                        branch: BranchId(1),
                        partition: 0,
                        published_at: CommitSeq(2),
                        blocks,
                        vertex_patches: vec![],
                    },
                )
                .await
                .unwrap();
            let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
            let limits = BufferedReadLimits {
                max_root_bytes: 64 * 1024,
                max_source_bytes: COUNT * 4096,
                max_blocks: COUNT,
                max_vertex_patches: 0,
                // Full object/row admission, four controlled heap sorts,
                // descriptor insertion and two interval augmentations.
                max_work: COUNT * (12 * COUNT.ilog2() as usize + 16),
                buffer: BufferLimits {
                    max_frames: 1,
                    max_ghost_entries: 1,
                    max_extent_bytes: 4096,
                },
            };
            let mut view = store
                .open_buffered_root(&query, id, pool.clone(), limits)
                .await
                .unwrap();
            // At most two tree nodes per level plus one decoded row are
            // needed here; full linear descriptor scans exceed this budget.
            view.limits.max_work = 64;
            let visits = |stats: BufferStats| stats.hits + stats.misses;
            for entry in [entries[0], entries[COUNT / 2], entries[COUNT - 2]] {
                let before = visits(view.stats());
                let found = view
                    .edge_at(&query, entry.eid, CommitSeq(1))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(found.entry, entry);
                assert!(found.props.is_empty());
                assert_eq!(visits(view.stats()) - before, 1);
                drop(found);
                for relation in [None, Some(RelationId(1))] {
                    for incoming in [false, true] {
                        let endpoint = if incoming { entry.dst } else { entry.src };
                        let before = visits(view.stats());
                        let found = view
                            .adjacency_at(&query, endpoint, relation, incoming, CommitSeq(1), 1)
                            .await
                            .unwrap();
                        assert_eq!(found.as_ref(), &vec![entry]);
                        assert_eq!(visits(view.stats()) - before, 1);
                    }
                }
            }
            let before = visits(view.stats());
            for eid in [EId(1), EId(u128::MAX), entries[COUNT - 1].eid] {
                assert!(
                    view.edge_at(&query, eid, CommitSeq(1))
                        .await
                        .unwrap()
                        .is_none()
                );
            }
            for (endpoint, relation, incoming) in [
                (VId(1), None, false),
                (VId(0), None, true),
                (VId(0), Some(RelationId(2)), false),
                (VId(1), Some(RelationId(2)), true),
            ] {
                let found = view
                    .adjacency_at(&query, endpoint, relation, incoming, CommitSeq(1), 1)
                    .await
                    .unwrap();
                assert!(found.is_empty());
            }
            assert_eq!(
                visits(view.stats()),
                before,
                "absent and future candidates do no I/O"
            );
            let future = view
                .edge_at(&query, entries[COUNT - 1].eid, CommitSeq(2))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(future.entry, entries[COUNT - 1]);
            assert_eq!(visits(view.stats()) - before, 1);
            drop(future);
            drop(view);
            assert_eq!(pool.used(), 0);
        });
        assert!(report.invariant_violations.is_empty(), "{report:?}");
    }
}
