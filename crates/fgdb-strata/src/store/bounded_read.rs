//! Input admission for authenticated root traversal, before graph collection.
//!
//! The ordinary and bounded paths share the same object, range, partition,
//! predecessor-chain and cross-object history checks. Quota refusal never mints
//! an admission token or returns a successfully validated prefix. Vertex history
//! still keeps the existing validator's per-version rows, but no second complete
//! collection of decoded vertex patches is retained by an adjacency consumer.

use super::{BlockProps, BlockStore, StoreError};
use asupersync::fs::Vfs;
use fgdb_types::{CommitSeq, QueryCx, StorageReadCx};

/// A V6 frame fixes the class and byte length of every index and leaf.
/// Only commit the final-sized columns if the whole declared shape can
/// actually fit the caller's remaining source limit. A truncated budget
/// keeps the incremental reader and its original point of refusal.
fn described_children_fit(blocks: usize, patches: usize, remaining: u64) -> bool {
    use crate::root_segment::{
        INDEX_BYTES, INDEX_REFS, SEGMENT_REFS, SegmentClass, described_segment_bytes,
    };
    [
        (blocks, SegmentClass::Blocks),
        (patches, SegmentClass::VertexPatches),
    ]
    .into_iter()
    .try_fold(0u64, |total, (rows, class)| {
        let leaves = (rows / SEGMENT_REFS) as u64;
        let indexes = leaves / INDEX_REFS as u64;
        total
            .checked_add(leaves.checked_mul(described_segment_bytes(class) as u64)?)?
            .checked_add(indexes.checked_mul(INDEX_BYTES as u64)?)
    })
    .is_some_and(|required| required <= remaining)
}

fn root_column<T>(capacity: usize) -> Result<Vec<T>, StoreError> {
    let mut column = Vec::new();
    column.try_reserve_exact(capacity).map_err(|error| {
        StoreError::Io(std::io::Error::new(std::io::ErrorKind::OutOfMemory, error))
    })?;
    if column.capacity() > capacity {
        return Err(StoreError::Extent(super::ExtentError::Memory(
            crate::tiered::memory::MemoryError::SizeOverflow,
        )));
    }
    Ok(column)
}

/// Append one authenticated segment. The frame supplies the eventual length,
/// but allocation starts only after a segment has been read. Geometric growth
/// stops at that length so a short final tail cannot double the retained pool
/// charge. Both membership and V6 descriptors use these same bounds.
fn extend_root_list<T>(
    list: &mut Vec<T>,
    rows: impl ExactSizeIterator<Item = T>,
    total: usize,
) -> Result<(), StoreError> {
    let needed = list.len() + rows.len();
    debug_assert!(needed <= total);
    if needed > list.capacity() {
        let capacity = needed.max(list.capacity().saturating_mul(2).min(total));
        list.try_reserve_exact(capacity - list.len())
            .map_err(|error| {
                StoreError::Io(std::io::Error::new(std::io::ErrorKind::OutOfMemory, error))
            })?;
    }
    list.extend(rows);
    Ok(())
}

/// Limits on the SOURCE of a root traversal, not on its compacted output.
/// Repeated references/versions are charged on every actual visit. Counts bound
/// the existing history validators as well as retained rows; they are not an
/// allocator-byte quota or an external-memory implementation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootReadLimits {
    /// Encoded root bytes, including every segment a V4 or V5 root names and
    /// every index segment a V5 root names. Enforced by the bounded file
    /// reader before each decode.
    pub max_root_bytes: usize,
    /// Sum of encoded block, hosted-property and vertex-patch bytes, excluding
    /// the separately bounded root. A single format-bounded object is in hand
    /// when charged, but is not decoded or retained after a byte refusal.
    pub max_source_bytes: usize,
    pub max_blocks: usize,
    pub max_vertex_patches: usize,
    /// Raw adjacency statements, including restatements and invisible history.
    pub max_incidences: usize,
    /// Raw vertex versions, including history outside the requested cut.
    pub max_vertex_versions: usize,
}

impl Default for RootReadLimits {
    fn default() -> Self {
        Self {
            max_root_bytes: crate::root::MAX_ROOT_READ_BYTES,
            max_source_bytes: 256 * 1024 * 1024,
            max_blocks: 1_000_000,
            max_vertex_patches: 1_000_000,
            max_incidences: 1_000_000,
            max_vertex_versions: 1_000_000,
        }
    }
}

#[derive(Debug)]
pub enum RootReadError {
    Store(Box<StoreError>),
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
    SizeOverflow,
    AllocationFailed,
}

impl From<StoreError> for RootReadError {
    fn from(error: StoreError) -> Self {
        Self::Store(Box::new(error))
    }
}

impl core::fmt::Display for RootReadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Store(error) => error.fmt(f),
            Self::Interrupted(_) => f.write_str("root source traversal interrupted"),
            Self::Limit {
                resource,
                requested,
                limit,
            } => write!(
                f,
                "ResourceExhausted: {resource} needs at least {requested}, limit {limit}"
            ),
            Self::BeyondPublication {
                requested,
                publication,
            } => write!(
                f,
                "root source cut {} exceeds publication {}",
                requested.0, publication.0
            ),
            Self::SizeOverflow => f.write_str("root source accounting overflow"),
            Self::AllocationFailed => f.write_str("root source collection allocation failed"),
        }
    }
}

impl std::error::Error for RootReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(error) => Some(error.as_ref()),
            Self::Interrupted(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

/// Only counts leave a verifier through this hook, never rows or authority.
/// Bytes are observed BEFORE their decoder; row counts BEFORE a history map
/// or retained collection can grow. An error stops the same verifier loop.
pub(super) enum RootReadEvent {
    /// Every lawful source object has at least one encoded byte. At an exact
    /// byte ceiling refuse before opening another object, not after its I/O.
    ObjectStart,
    SourceBytes(usize),
    Incidences(usize),
    VertexVersions(usize),
}

struct Admission {
    limits: RootReadLimits,
    bytes: usize,
    incidences: usize,
    vertex_versions: usize,
}

fn admit(resource: &'static str, requested: usize, limit: usize) -> Result<(), RootReadError> {
    if requested > limit {
        Err(RootReadError::Limit {
            resource,
            requested,
            limit,
        })
    } else {
        Ok(())
    }
}

impl Admission {
    fn new(
        limits: RootReadLimits,
        root: &crate::root::PartitionRoot,
    ) -> Result<Self, RootReadError> {
        // The root has already been structurally decoded/authenticated. These
        // ceilings apply before ANY referenced block or vertex patch is opened.
        admit("source blocks", root.blocks.len(), limits.max_blocks)?;
        admit(
            "source vertex patches",
            root.vertex_patches.len(),
            limits.max_vertex_patches,
        )?;
        Ok(Self {
            limits,
            bytes: 0,
            incidences: 0,
            vertex_versions: 0,
        })
    }

    fn observe(&mut self, event: RootReadEvent) -> Result<(), RootReadError> {
        let (counter, increment, maximum, resource) = match event {
            RootReadEvent::ObjectStart => {
                let minimum = self
                    .bytes
                    .checked_add(1)
                    .ok_or(RootReadError::SizeOverflow)?;
                return admit(
                    "source encoded bytes",
                    minimum,
                    self.limits.max_source_bytes,
                );
            }
            RootReadEvent::SourceBytes(bytes) => (
                &mut self.bytes,
                bytes,
                self.limits.max_source_bytes,
                "source encoded bytes",
            ),
            RootReadEvent::Incidences(rows) => (
                &mut self.incidences,
                rows,
                self.limits.max_incidences,
                "source incidences",
            ),
            RootReadEvent::VertexVersions(rows) => (
                &mut self.vertex_versions,
                rows,
                self.limits.max_vertex_versions,
                "source vertex versions",
            ),
        };
        let next = counter
            .checked_add(increment)
            .ok_or(RootReadError::SizeOverflow)?;
        admit(resource, next, maximum)?;
        *counter = next;
        Ok(())
    }
}

/// The same fully admitted adjacency returned by reopen, without retaining
/// vertex-patch payloads. This owned data is not an authorization/retention token.
pub type ReopenedAdjacency = (
    crate::root::PartitionRoot,
    Vec<Vec<crate::AdjacencyEntry>>,
    Vec<Option<BlockProps>>,
);

/// Root-authenticated post-seal Tier-D delta blocks (`last_seq > after_seq`)
/// for a single relation, minted only after full root and history admission.
/// An ordinary reopened tuple cannot be used to manufacture this receipt.
///
/// ```compile_fail,E0624
/// use fgdb_strata::{PartitionRootVersion, store::{PostSealBlocks, ReopenedAdjacency}};
/// use fgdb_delta_types::RelationId;
/// use fgdb_types::{CommitSeq, QueryCx};
/// fn forge(cx: &QueryCx, root: PartitionRootVersion, rows: &ReopenedAdjacency) {
///     let _ = PostSealBlocks::from_reopened_all(cx, root, rows, RelationId(1), CommitSeq(0));
/// }
/// ```
#[derive(Debug)]
pub struct PostSealBlocks {
    pub(crate) source_root: crate::PartitionRootVersion,
    pub(crate) publication: CommitSeq,
    pub(crate) relation: fgdb_delta_types::RelationId,
    pub(crate) after_seq: CommitSeq,
    pub(crate) blocks: Vec<Vec<crate::AdjacencyEntry>>,
    pub(crate) props: Vec<Option<BlockProps>>,
}

impl PostSealBlocks {
    // Only a completed store walk may mint this proof. ReopenedAdjacency is
    // public, mutable owned data, so accepting one through a public constructor
    // would let a caller relabel or replace authenticated history.
    fn from_reopened_all(
        cx: &QueryCx,
        source_root: crate::PartitionRootVersion,
        adjacency: &ReopenedAdjacency,
        relation: fgdb_delta_types::RelationId,
        after_seq: CommitSeq,
    ) -> Result<Self, RootReadError> {
        let (root, all_blocks, all_props) = adjacency;
        let mut blocks = Vec::new();
        let mut props = Vec::new();
        for (block, block_props) in all_blocks.iter().zip(all_props) {
            cx.checkpoint().map_err(RootReadError::Interrupted)?;
            if block
                .first()
                .is_some_and(|entry| entry.relation == relation)
                && crate::root::span_of(block).is_some_and(|(_, last_seq)| last_seq > after_seq)
            {
                blocks.push(block.clone());
                props.push(block_props.clone());
            }
        }
        cx.checkpoint().map_err(RootReadError::Interrupted)?;
        Ok(Self {
            source_root,
            publication: root.published_at,
            relation,
            after_seq,
            blocks,
            props,
        })
    }
}

/// Retention follows complete admission; even `None` verifies every edge
/// object, hosted property column, predecessor and historical identity.
#[derive(Clone, Copy)]
enum AdjacencyRetention {
    None,
    All,
    Relation(fgdb_delta_types::RelationId),
    RelationAfter {
        relation: fgdb_delta_types::RelationId,
        after_seq: CommitSeq,
    },
}

/// A completed bounded root walk's private sealing input. Only the walk below
/// constructs this owner. Its selected topology may already be the canonical
/// statements consumed from that walk's validator, but only when every selected
/// property column is absent. Public/composed reads always keep original blocks.
/// This derived state is not a durable source receipt or a public constructor.
pub(crate) struct ReopenedSealingAdjacency {
    adjacency: ReopenedAdjacency,
    unhosted_collapsed: bool,
}

impl ReopenedSealingAdjacency {
    pub(crate) fn into_retained(
        self,
        floor: CommitSeq,
    ) -> Result<
        (
            crate::root::PartitionRoot,
            Vec<(crate::AdjacencyEntry, crate::edge_props::EdgePropertyRow)>,
        ),
        crate::root::RootError,
    > {
        let (root, blocks, properties) = self.adjacency;
        let retained = if self.unhosted_collapsed {
            debug_assert!(properties.iter().all(Option::is_none));
            crate::compact::retained_unhosted_statements_for_sealing(blocks, floor)
        } else {
            crate::compact::retained_rows_for_sealing(&blocks, &properties, floor)?
        };
        Ok((root, retained))
    }
}

impl<V: Vfs> BlockStore<V> {
    /// Resolve a native single-partition manifest under the source's metadata
    /// byte and reference ceilings. Bytes are bounded before decoding, and
    /// segmented reference lists before loading or flattening their children.
    /// Ordinary opens use the same canonical decoders and identity checks;
    /// this entrypoint only narrows their admission bounds.
    pub async fn resolve_manifest_with_source_limits(
        &self,
        cx: &impl StorageReadCx,
        id: crate::manifest::ManifestVersion,
        limits: &RootReadLimits,
    ) -> Result<Vec<(crate::manifest::ManifestRecord, crate::root::PartitionRoot)>, StoreError>
    {
        let records = self
            .read_object_proven(
                cx,
                super::StoredObjectKind::Manifest,
                id.0,
                (limits.max_root_bytes as u64).min(super::MANIFEST_HEADER_AND_RECORDS_CEILING),
                |bytes| async move {
                    crate::manifest::read_manifest(self.k_oid.expose(), self.namespace, &bytes, id)
                        .map_err(StoreError::MalformedManifest)
                },
            )
            .await?;
        if records.len() > 1 {
            return Err(StoreError::RootReferenceLimit {
                resource: "native manifest roots",
                requested: records.len(),
                limit: 1,
            });
        }
        let mut resolved = Vec::with_capacity(records.len());
        for record in records {
            let (root, _, _) = self
                .get_root_and_segments_limited(
                    cx,
                    record.root,
                    limits.max_root_bytes,
                    limits.max_blocks,
                    limits.max_vertex_patches,
                    None,
                )
                .await?;
            resolved.push((record, root));
        }
        Ok(resolved)
    }

    /// Shared by ordinary root reads and source-budgeted traversal. A smaller
    /// caller limit cannot enlarge the format's canonical maximum.
    pub(super) async fn get_root_with_byte_limit(
        &self,
        cx: &impl StorageReadCx,
        id: crate::PartitionRootVersion,
        maximum: usize,
    ) -> Result<crate::root::PartitionRoot, StoreError> {
        self.get_root_and_segments(cx, id, maximum)
            .await
            .map(|(root, _)| root)
    }

    /// [`Self::get_root_with_byte_limit`], also returning the segment cache
    /// for the segments it read and proved. A V3 root names none, so its
    /// cache is empty.
    pub(super) async fn get_root_and_segments(
        &self,
        cx: &impl StorageReadCx,
        id: crate::PartitionRootVersion,
        maximum: usize,
    ) -> Result<(crate::root::PartitionRoot, crate::root::SegmentCache), StoreError> {
        self.get_root_and_segments_limited(cx, id, maximum, usize::MAX, usize::MAX, None)
            .await
            .map(|(root, segments, _)| (root, segments))
    }

    pub(super) async fn get_root_and_segments_limited(
        &self,
        cx: &impl StorageReadCx,
        id: crate::PartitionRootVersion,
        maximum: usize,
        max_blocks: usize,
        max_patches: usize,
        metadata: Option<&mut crate::tiered::memory::MemoryCharge>,
    ) -> Result<(crate::root::PartitionRoot, crate::root::SegmentCache, usize), StoreError> {
        let check = |resource, requested, limit| {
            if requested > limit {
                Err(StoreError::RootReferenceLimit {
                    resource,
                    requested,
                    limit,
                })
            } else {
                Ok(())
            }
        };
        // The references a segmented list declares: each full index segment
        // covers INDEX_REFS full segments, each of SEGMENT_REFS references.
        let declared = |index: usize, segments: usize, tail: usize| {
            (index * crate::root_segment::INDEX_REFS + segments) * crate::root_segment::SEGMENT_REFS
                + tail
        };
        let maximum = maximum.min(crate::root::MAX_ROOT_READ_BYTES) as u64;
        let pool = metadata.as_ref().map(|charge| charge.pool());
        let (size, decoded, _frame_charge) = self
            .read_object_selected_owned(
                cx,
                super::StoredObjectKind::Root,
                id.0,
                maximum.min(crate::root::MAX_ENCODED_ROOT_BYTES as u64),
                |bytes| async move {
                    let actual = crate::root::root_id(self.k_oid.expose(), self.namespace, &bytes);
                    if actual != id.0 {
                        return Err(StoreError::MalformedRoot(
                            crate::root::RootError::IdentityMismatch {
                                expected: id.0,
                                actual,
                            },
                        ));
                    }
                    let charge = super::buffered_read::reserve_frame_decode(cx, pool, bytes.len())?;
                    let decoded = crate::root::decode_root_frame(&bytes)
                        .map_err(StoreError::MalformedRoot)?;
                    self.note_root_run_presence(
                        id,
                        crate::root::runs::is_run_root_format(u16::from_be_bytes([
                            bytes[4], bytes[5],
                        ])),
                    );
                    Ok((bytes.len(), decoded, charge))
                },
                |_| true,
                pool,
            )
            .await?;
        // A segmented root's index segments and segments share the caller's
        // byte ceiling with the root itself.
        let mut remaining = maximum.saturating_sub(size as u64);
        let (decoded, tails) = match decoded {
            crate::root::RootFrame::V6(frame) => (
                crate::root::RootFrame::V5(frame.membership),
                Some(frame.descriptors),
            ),
            frame => (frame, None),
        };
        let (blocks, patches) = match &decoded {
            crate::root::RootFrame::V6(_) => unreachable!("V6 membership normalized to V5"),
            crate::root::RootFrame::V3(root) => (root.blocks.len(), root.vertex_patches.len()),
            crate::root::RootFrame::V4(frame) => (
                declared(0, frame.block_segments.len(), frame.tail_blocks.len()),
                declared(0, frame.patch_segments.len(), frame.tail_patches.len()),
            ),
            crate::root::RootFrame::V5(frame) => (
                declared(
                    frame.block_index.len(),
                    frame.block_segments.len(),
                    frame.tail_blocks.len(),
                ),
                declared(
                    frame.patch_index.len(),
                    frame.patch_segments.len(),
                    frame.tail_patches.len(),
                ),
            ),
        };
        check("root blocks", blocks, max_blocks)?;
        check("root vertex patches", patches, max_patches)?;
        let exact = metadata.is_some()
            && tails.is_some()
            && described_children_fit(blocks, patches, remaining);
        if let Some(metadata) = metadata {
            super::buffered_read::reserve_root_columns(cx, metadata, blocks, patches, exact)?;
        }
        let (frame, block_index, patch_index) = match decoded {
            crate::root::RootFrame::V6(_) => unreachable!("V6 membership normalized to V5"),
            crate::root::RootFrame::V3(root) => {
                return Ok((root, crate::root::SegmentCache::default(), size));
            }
            // Full segments and full index segments have fixed
            // cardinalities; refuse each list's declared total before
            // loading any of them or allocating the flattened lists.
            crate::root::RootFrame::V4(frame) => (frame, Vec::new(), Vec::new()),
            crate::root::RootFrame::V5(frame) => {
                // Each index segment is proven to be the one the frame
                // names before any segment it names is read.
                let coordinate = frame.coordinate();
                let mut children = [Vec::new(), Vec::new()];
                for ((class, named), list) in [
                    (
                        crate::root_segment::SegmentClass::Blocks,
                        &frame.block_index,
                    ),
                    (
                        crate::root_segment::SegmentClass::VertexPatches,
                        &frame.patch_index,
                    ),
                ]
                .into_iter()
                .zip(&mut children)
                {
                    for (at, reference) in named.iter().enumerate() {
                        let limit = remaining.min(crate::root_segment::INDEX_BYTES as u64);
                        let (size, index) = self
                            .read_object_proven(
                                cx,
                                super::StoredObjectKind::IndexSegment,
                                reference.segment_id,
                                limit,
                                |bytes| async move {
                                    let index = crate::root_segment::read_index(
                                        self.k_oid.expose(),
                                        self.namespace,
                                        &bytes,
                                        reference,
                                        at,
                                        coordinate,
                                        class,
                                    )
                                    .map_err(|error| {
                                        StoreError::MalformedRoot(crate::root::RootError::Segment(
                                            error,
                                        ))
                                    })?;
                                    Ok((bytes.len(), index))
                                },
                            )
                            .await?;
                        remaining = remaining.saturating_sub(size as u64);
                        list.push(index);
                    }
                }
                let (block_index, patch_index) =
                    (frame.block_index.clone(), frame.patch_index.clone());
                let [blocks, patches] = children;
                (frame.flatten(blocks, patches), block_index, patch_index)
            }
        };
        let mut segments = crate::root::SegmentCache::of_frame(&frame, block_index, patch_index);
        let coordinate = frame.coordinate();
        let block_count = declared(0, frame.block_segments.len(), frame.tail_blocks.len());
        let patch_count = declared(0, frame.patch_segments.len(), frame.tail_patches.len());
        let (block_slots, patch_slots) = if exact {
            (block_count, patch_count)
        } else {
            (0, 0)
        };
        let mut blocks = root_column(block_slots)?;
        let mut patches = root_column(patch_slots)?;
        let mut descriptors = crate::root::descriptor::RootDescriptors {
            blocks: root_column(block_slots)?,
            patches: root_column(patch_slots)?,
        };
        // Move the proved membership directly into its final publication-order
        // list. Only the current segment and the final columns coexist.
        for (class, named) in [
            (
                crate::root_segment::SegmentClass::Blocks,
                &frame.block_segments,
            ),
            (
                crate::root_segment::SegmentClass::VertexPatches,
                &frame.patch_segments,
            ),
        ] {
            for (at, reference) in named.iter().enumerate() {
                let limit = remaining.min(crate::root_segment::MAX_SEGMENT_BYTES as u64);
                let (size, (references, admitted)) = self
                    .read_object_proven(
                        cx,
                        super::StoredObjectKind::Segment,
                        reference.segment_id,
                        limit,
                        |bytes| async move {
                            let membership = crate::root_segment::read_bound_segment(
                                self.k_oid.expose(),
                                self.namespace,
                                &bytes,
                                reference,
                                at,
                                coordinate,
                                class,
                            )
                            .map_err(|error| {
                                StoreError::MalformedRoot(crate::root::RootError::Segment(error))
                            })?;
                            Ok((bytes.len(), membership))
                        },
                    )
                    .await?;
                remaining = remaining.saturating_sub(size as u64);
                match class {
                    crate::root_segment::SegmentClass::Blocks => {
                        extend_root_list(
                            &mut blocks,
                            references.into_iter().map(crate::root::BlockRef::from),
                            block_count,
                        )?;
                    }
                    crate::root_segment::SegmentClass::VertexPatches => {
                        extend_root_list(
                            &mut patches,
                            references.into_iter().map(crate::root::PatchRef::from),
                            patch_count,
                        )?;
                    }
                }
                if tails.is_some() {
                    // V6 requires V2 descriptors. A successfully decoded
                    // segment without them is an authenticated V1 segment.
                    let admitted = admitted.ok_or(StoreError::MalformedRoot(
                        crate::root::RootError::Segment(
                            crate::root_segment::SegmentError::UnsupportedFormat {
                                format: crate::root_segment::SEGMENT_FORMAT_V1,
                            },
                        ),
                    ))?;
                    extend_root_list(
                        &mut descriptors.blocks,
                        admitted.blocks.into_iter(),
                        block_count,
                    )?;
                    extend_root_list(
                        &mut descriptors.patches,
                        admitted.patches.into_iter(),
                        patch_count,
                    )?;
                }
            }
        }
        extend_root_list(&mut blocks, frame.tail_blocks.into_iter(), block_count)?;
        extend_root_list(&mut patches, frame.tail_patches.into_iter(), patch_count)?;
        let root = crate::root::PartitionRoot {
            graph: frame.graph,
            branch: frame.branch,
            partition: frame.partition,
            published_at: frame.published_at,
            blocks,
            vertex_patches: patches,
        };
        crate::root::validate_root(&root).map_err(StoreError::MalformedRoot)?;
        if let Some(tails) = tails {
            extend_root_list(
                &mut descriptors.blocks,
                tails.blocks.into_iter(),
                block_count,
            )?;
            extend_root_list(
                &mut descriptors.patches,
                tails.patches.into_iter(),
                patch_count,
            )?;
            if !descriptors.matches_suffix(&root.blocks, &root.vertex_patches, (0, 0)) {
                return Err(StoreError::MalformedRoot(
                    crate::root::RootError::InvalidDescriptor,
                ));
            }
            segments.attach_descriptors(descriptors);
        }
        Ok((root, segments, size))
    }

    /// Authenticate a whole root under explicit source ceilings, retaining only
    /// its adjacency. No snapshot range skips an unproved block/patch, and no
    /// property, range, predecessor or identity check is weakened.
    ///
    /// The requested cut is validated after the bounded root read but before
    /// payload I/O. Source byte admission precedes decoding. A row-count refusal
    /// can have decoded at most ONE format-bounded object beyond the admitted
    /// prefix, but never grows a history map/collection with those refused rows.
    /// The vertex validator still owns rows for distinct content versions until
    /// admission completes; `max_vertex_versions` bounds that population. Object
    /// decoders and history maps are not async streaming/spill implementations
    /// or fallible-allocation RSS guarantees.
    pub async fn reopen_adjacency_bounded(
        &self,
        cx: &QueryCx,
        id: crate::PartitionRootVersion,
        requested_cut: CommitSeq,
        limits: RootReadLimits,
    ) -> Result<ReopenedAdjacency, RootReadError> {
        self.reopen_selected_adjacency_bounded(
            cx,
            id,
            requested_cut,
            limits,
            AdjacencyRetention::All,
            false,
            false,
        )
        .await
        .map(|(source, _)| source.adjacency)
    }

    /// Prove the SAME complete source as `reopen_adjacency_bounded`, optionally
    /// retaining only one relation for the sealer. Selection follows admission
    /// of each block's properties, family, predecessor and cross-object history.
    /// Unselected source objects still consume the raw input budget.
    pub(crate) async fn reopen_sealing_adjacency_bounded(
        &self,
        cx: &QueryCx,
        id: crate::PartitionRootVersion,
        requested_cut: CommitSeq,
        limits: RootReadLimits,
        relation: Option<fgdb_delta_types::RelationId>,
    ) -> Result<ReopenedSealingAdjacency, RootReadError> {
        self.reopen_selected_adjacency_bounded(
            cx,
            id,
            requested_cut,
            limits,
            relation.map_or(AdjacencyRetention::All, AdjacencyRetention::Relation),
            false,
            true,
        )
        .await
        .map(|(source, _)| source)
    }

    /// Keep the admitted vertex history beside a selected relation so a
    /// read-only analytics opener can derive its vertex directory without a
    /// second root walk. This remains ordinary owned data, not an authority
    /// receipt; only the sealer inside this crate can mint the image anchor.
    pub(crate) async fn reopen_relation_with_vertices_bounded(
        &self,
        cx: &QueryCx,
        id: crate::PartitionRootVersion,
        requested_cut: CommitSeq,
        limits: RootReadLimits,
        relation: fgdb_delta_types::RelationId,
    ) -> Result<
        (
            ReopenedSealingAdjacency,
            Vec<crate::vertex::VertexPatchRows>,
        ),
        RootReadError,
    > {
        self.reopen_selected_adjacency_bounded(
            cx,
            id,
            requested_cut,
            limits,
            AdjacencyRetention::Relation(relation),
            true,
            true,
        )
        .await
    }

    /// Retain the complete admitted source for a composed read owner. Its
    /// ordinary pattern/property reads need every relation. A durable-run
    /// opener can reuse the authenticated vertex and property history without
    /// rebuilding compressed adjacency; an in-memory sealer can borrow its
    /// selected relation from this same walk. Returned rows remain ordinary
    /// data, not an authority receipt.
    pub async fn reopen_with_vertices_bounded(
        &self,
        cx: &QueryCx,
        id: crate::PartitionRootVersion,
        requested_cut: CommitSeq,
        limits: RootReadLimits,
    ) -> Result<(ReopenedAdjacency, Vec<crate::vertex::VertexPatchRows>), RootReadError> {
        self.reopen_selected_adjacency_bounded(
            cx,
            id,
            requested_cut,
            limits,
            AdjacencyRetention::All,
            true,
            false,
        )
        .await
        .map(|(source, patches)| (source.adjacency, patches))
    }

    /// Retain the complete admitted source and mint a post-seal receipt in
    /// the SAME authenticated walk. The receipt owns its selected blocks, so
    /// later mutation of the returned ordinary rows cannot alter its proof.
    /// Composed readers can therefore reuse all relations without another
    /// root walk or a public constructor accepting caller-supplied history.
    pub async fn reopen_with_vertices_and_post_seal_bounded(
        &self,
        cx: &QueryCx,
        id: crate::PartitionRootVersion,
        requested_cut: CommitSeq,
        limits: RootReadLimits,
        relation: fgdb_delta_types::RelationId,
        after_seq: CommitSeq,
    ) -> Result<
        (
            ReopenedAdjacency,
            Vec<crate::vertex::VertexPatchRows>,
            PostSealBlocks,
        ),
        RootReadError,
    > {
        let (adjacency, patches) = self
            .reopen_with_vertices_bounded(cx, id, requested_cut, limits)
            .await?;
        let post_seal = PostSealBlocks::from_reopened_all(cx, id, &adjacency, relation, after_seq)?;
        Ok((adjacency, patches, post_seal))
    }

    /// Authenticate the complete source while retaining only vertex history.
    /// Durable compressed adjacency already owns its edge representation, so
    /// a standalone analytics opener needs no second decoded adjacency copy.
    /// All edge objects, properties, predecessor chains and identity history
    /// still undergo the same observed admission and source-limit checks.
    pub async fn reopen_vertices_bounded(
        &self,
        cx: &QueryCx,
        id: crate::PartitionRootVersion,
        requested_cut: CommitSeq,
        limits: RootReadLimits,
    ) -> Result<Vec<crate::vertex::VertexPatchRows>, RootReadError> {
        self.reopen_selected_adjacency_bounded(
            cx,
            id,
            requested_cut,
            limits,
            AdjacencyRetention::None,
            true,
            false,
        )
        .await
        .map(|(_, patches)| patches)
    }

    /// Authenticate the complete source without retaining another decoded
    /// graph. An existing read owner may reuse a durable compressed run, but
    /// still owes the same raw-source limits, identity and history checks as
    /// a fresh seal. This shares the ordinary bounded traversal and retains
    /// neither adjacency nor vertex patches after their validation.
    pub async fn validate_source_bounded(
        &self,
        cx: &QueryCx,
        id: crate::PartitionRootVersion,
        requested_cut: CommitSeq,
        limits: RootReadLimits,
    ) -> Result<(), RootReadError> {
        self.reopen_selected_adjacency_bounded(
            cx,
            id,
            requested_cut,
            limits,
            AdjacencyRetention::None,
            false,
            false,
        )
        .await
        .map(|_| ())
    }

    /// Authenticate the complete source under `limits` while retaining ONLY
    /// post-seal Tier-D delta blocks (`last_seq > after_seq`) on `relation`.
    pub async fn reopen_post_seal_blocks_bounded(
        &self,
        cx: &QueryCx,
        id: crate::PartitionRootVersion,
        requested_cut: CommitSeq,
        limits: RootReadLimits,
        relation: fgdb_delta_types::RelationId,
        after_seq: CommitSeq,
    ) -> Result<PostSealBlocks, RootReadError> {
        let (source, _) = self
            .reopen_selected_adjacency_bounded(
                cx,
                id,
                requested_cut,
                limits,
                AdjacencyRetention::RelationAfter {
                    relation,
                    after_seq,
                },
                false,
                false,
            )
            .await?;
        let (root, blocks, props) = source.adjacency;
        Ok(PostSealBlocks {
            source_root: id,
            publication: root.published_at,
            relation,
            after_seq,
            blocks,
            props,
        })
    }

    /// Authenticate the complete source under `limits`, retaining vertex patches
    /// plus ONLY post-seal Tier-D delta blocks (`last_seq > after_seq`) on `relation`.
    pub async fn reopen_post_seal_blocks_with_vertices_bounded(
        &self,
        cx: &QueryCx,
        id: crate::PartitionRootVersion,
        requested_cut: CommitSeq,
        limits: RootReadLimits,
        relation: fgdb_delta_types::RelationId,
        after_seq: CommitSeq,
    ) -> Result<(PostSealBlocks, Vec<crate::vertex::VertexPatchRows>), RootReadError> {
        let (source, patches) = self
            .reopen_selected_adjacency_bounded(
                cx,
                id,
                requested_cut,
                limits,
                AdjacencyRetention::RelationAfter {
                    relation,
                    after_seq,
                },
                true,
                false,
            )
            .await?;
        let (root, blocks, props) = source.adjacency;
        Ok((
            PostSealBlocks {
                source_root: id,
                publication: root.published_at,
                relation,
                after_seq,
                blocks,
                props,
            },
            patches,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn reopen_selected_adjacency_bounded(
        &self,
        cx: &QueryCx,
        id: crate::PartitionRootVersion,
        requested_cut: CommitSeq,
        limits: RootReadLimits,
        retention: AdjacencyRetention,
        retain_vertices: bool,
        prepare_unhosted_sealing: bool,
    ) -> Result<
        (
            ReopenedSealingAdjacency,
            Vec<crate::vertex::VertexPatchRows>,
        ),
        RootReadError,
    > {
        cx.checkpoint().map_err(RootReadError::Interrupted)?;
        let root = self
            .get_root_with_byte_limit(cx, id, limits.max_root_bytes)
            .await?;
        cx.checkpoint().map_err(RootReadError::Interrupted)?;
        if requested_cut > root.published_at {
            return Err(RootReadError::BeyondPublication {
                requested: requested_cut,
                publication: root.published_at,
            });
        }
        let mut admission = Admission::new(limits, &root)?;
        let mut observe = |event| {
            cx.checkpoint().map_err(RootReadError::Interrupted)?;
            admission.observe(event)
        };
        // One read at a time: admission meters every object before its read
        // starts, so no read may run ahead of the budget that admits it.
        let mut walk = super::RootWalk::default();
        let mut resolved = self
            .inspect_root_blocks_observed(
                cx,
                &root,
                |_, _, read| {
                    // Admission has proved that every entry in the block is
                    // in this first entry's family. It also validated hosted
                    // properties and the whole-root EId/chain history before
                    // invoking this retention callback.
                    let keep = match retention {
                        AdjacencyRetention::None => false,
                        AdjacencyRetention::All => true,
                        AdjacencyRetention::Relation(relation) => read
                            .resolved
                            .0
                            .first()
                            .is_some_and(|entry| entry.relation == relation),
                        AdjacencyRetention::RelationAfter {
                            relation,
                            after_seq,
                        } => {
                            read.resolved
                                .0
                                .first()
                                .is_some_and(|entry| entry.relation == relation)
                                && crate::root::span_of(&read.resolved.0)
                                    .is_some_and(|(_, last_seq)| last_seq > after_seq)
                        }
                    };
                    keep.then(|| super::decoded_block(read))
                },
                &mut observe,
                1,
                &mut walk,
            )
            .await?;
        // Complete edge admission still includes every unselected object and
        // history. Reuse only the property-free selected case: in-place export
        // cannot disturb property precedence, allocate, refuse, or introduce a
        // new checkpoint before the vertex proof. Other cases drop the same
        // temporary state and retain the ordinary compactor.
        let unhosted_collapsed = prepare_unhosted_sealing
            && !matches!(
                retention,
                AdjacencyRetention::None | AdjacencyRetention::RelationAfter { .. }
            )
            && resolved.iter().all(|(_, properties)| properties.is_none());
        if unhosted_collapsed {
            let history = std::mem::take(&mut walk.history);
            drop(walk);
            history.into_selected_unhosted_buffers(
                match retention {
                    AdjacencyRetention::Relation(relation) => Some(relation),
                    AdjacencyRetention::All
                    | AdjacencyRetention::None
                    | AdjacencyRetention::RelationAfter { .. } => None,
                },
                resolved.iter_mut().map(|(entries, _)| entries),
            );
        } else {
            drop(walk);
        }
        // The full edge validator, its index, chain heads and unrelated chains
        // are now gone. Only the same selected source buffers survive: no new
        // all-root or selected-history allocation overlaps vertex admission.
        // Every caller validates the complete vertex history. A combined
        // analytics opener keeps the same immutable rows for its directory;
        // adjacency-only callers still retain no second patch collection.
        let mut vertex_history = crate::root::VertexHistoryValidator::default();
        let patches = self
            .inspect_root_patches_observed(
                cx,
                &root,
                |_, _, (rows, _)| retain_vertices.then_some(rows),
                &mut observe,
                1,
                |at, rows, _| vertex_history.observe_patch(at, rows),
            )
            .await?;
        let mut blocks = Vec::new();
        let mut properties = Vec::new();
        blocks
            .try_reserve_exact(resolved.len())
            .map_err(|_| RootReadError::AllocationFailed)?;
        properties
            .try_reserve_exact(resolved.len())
            .map_err(|_| RootReadError::AllocationFailed)?;
        for (entries, props) in resolved {
            cx.checkpoint().map_err(RootReadError::Interrupted)?;
            blocks.push(entries);
            properties.push(props);
        }
        cx.checkpoint().map_err(RootReadError::Interrupted)?;
        Ok((
            ReopenedSealingAdjacency {
                adjacency: (root, blocks, properties),
                unhosted_collapsed,
            },
            patches,
        ))
    }
}

#[cfg(test)]
mod tests;
