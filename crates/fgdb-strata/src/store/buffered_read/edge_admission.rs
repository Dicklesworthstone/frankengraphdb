//! Cross-block identity admission for a cold read-only open.
//!
//! One statement needs only its destination, lifetime and a shared family
//! coordinate. Changed content versions use the ordinary history validator.

use super::*;
use fgdb_types::ids::ObjectId;
use std::collections::btree_map::Entry;

// Nodes hold up to eleven keys and values and at least five after a split,
// apart from the root. Include internal pointers, alignment and spare slots.
// INITIAL_EDGE_HISTORY_BYTES covers root nodes and the first small allocations.
const SINGLETON_BYTES: usize = 192;

pub(super) fn may_exhaust_edge_history(blocks: usize, pool: &MemoryPool) -> bool {
    let rows = blocks.saturating_mul(crate::MAX_BLOCK_ENTRIES as usize);
    rows.saturating_mul(SINGLETON_BYTES)
        .saturating_add(blocks.saturating_mul(HISTORY_ENTRY_BYTES))
        > pool
            .available()
            .saturating_sub(OBJECT_WORKSPACE_BYTES + INITIAL_EDGE_HISTORY_BYTES)
}

/// Routed admission needs no family map. Use the actual overlapping row count
/// when deciding whether a counting pass is worth its additional I/O.
pub(super) fn may_exhaust_routed_history(rows: usize, pool: &MemoryPool) -> bool {
    rows.saturating_mul(SINGLETON_BYTES)
        > pool
            .available()
            .saturating_sub(OBJECT_WORKSPACE_BYTES + INITIAL_EDGE_HISTORY_BYTES)
}

/// Original descriptor ordinals identify both the birth family and the
/// preceding publication. Complete payload agreement gates every hint;
/// legacy roots synthesize the descriptors from their authenticated payloads.
pub(super) struct RoutedFamily<'a> {
    pub(super) descriptors: &'a [BlockDescriptor],
    pub(super) expected: Option<ObjectId>,
    pub(super) isolated: bool,
    pub(super) counts: Option<&'a super::edge_counts::IdentityCounts>,
    pub(super) range: Option<HistoryRange>,
}

fn check_predecessor(
    at: usize,
    predecessor: Option<crate::DeltaBlockVersion>,
    expected: Option<ObjectId>,
) -> Result<(), BufferedReadError> {
    let declared = predecessor.map(|link| link.0);
    if declared != expected {
        return Err(
            StoreError::MalformedRoot(crate::root::RootError::BlockChainMismatch {
                at,
                declared,
                expected,
            })
            .into(),
        );
    }
    Ok(())
}

/// These checks belong to the complete payload walk, even when exact history
/// admission has to wait for bounded identity partitions. An isolated block's
/// identities cannot occur elsewhere, but its internal history is still exact.
pub(super) fn check_routed_block(
    cx: &impl BufferedReadCx,
    pool: &MemoryPool,
    at: usize,
    entries: &[AdjacencyEntry],
    predecessor: Option<crate::DeltaBlockVersion>,
    route: &RoutedFamily<'_>,
) -> Result<(), BufferedReadError> {
    if entries.is_empty() {
        return Ok(());
    }
    check_predecessor(at, predecessor, route.expected)?;
    if route.isolated && !entries.windows(2).all(|pair| pair[0].eid < pair[1].eid) {
        let _local = pool.reserve(
            cx,
            INITIAL_EDGE_HISTORY_BYTES + entries.len() * HISTORY_ENTRY_BYTES,
        )?;
        crate::root::EdgeHistoryValidator::default()
            .observe_block(at, entries)
            .map_err(StoreError::MalformedRoot)?;
    }
    Ok(())
}

fn grow_history(
    cx: &impl BufferedReadCx,
    charge: &mut MemoryCharge,
    exhausted: &mut bool,
    bytes: usize,
) -> Result<(), BufferedReadError> {
    charge.grow(cx, bytes).map_err(|error| {
        *exhausted = matches!(error, MemoryError::ResourceExhausted { .. });
        error.into()
    })
}

struct Singleton {
    family: usize,
    dst: VId,
    created_at: CommitSeq,
    retired_at: Option<CommitSeq>,
}

struct FamilyHead {
    family: (VId, RelationId),
    block: ObjectId,
}

pub(super) struct EdgeAdmission {
    // None marks an identity transferred to the canonical validator.
    first: BTreeMap<EId, Option<Singleton>>,
    changed: crate::root::EdgeHistoryValidator,
    families: BTreeMap<(VId, RelationId), usize>,
    heads: Vec<FamilyHead>,
    map_exhausted: bool,
    first_identity: Option<EId>,
    multiple_identities: bool,
    charge: MemoryCharge,
}

impl EdgeAdmission {
    pub(super) fn new(
        cx: &impl BufferedReadCx,
        pool: &MemoryPool,
        has_blocks: bool,
    ) -> Result<Self, BufferedReadError> {
        Ok(Self {
            first: BTreeMap::new(),
            changed: Default::default(),
            families: BTreeMap::new(),
            heads: Vec::new(),
            map_exhausted: false,
            first_identity: None,
            multiple_identities: false,
            charge: pool.reserve(
                cx,
                if has_blocks {
                    INITIAL_EDGE_HISTORY_BYTES
                } else {
                    0
                },
            )?,
        })
    }

    pub(super) fn map_exhausted(&self) -> bool {
        self.map_exhausted
    }

    /// Once a single identity's selected prefix exceeds the admitted map,
    /// separating other identities cannot make that prefix fit.
    pub(super) fn can_split(&self) -> bool {
        self.multiple_identities
    }

    fn advance_family(
        &mut self,
        cx: &impl BufferedReadCx,
        at: usize,
        family: (VId, RelationId),
        block: ObjectId,
        predecessor: Option<crate::DeltaBlockVersion>,
    ) -> Result<usize, BufferedReadError> {
        let slot = self.families.entry(family);
        let expected = match &slot {
            Entry::Occupied(slot) => Some(self.heads[*slot.get()].block),
            Entry::Vacant(_) => None,
        };
        check_predecessor(at, predecessor, expected)?;
        match slot {
            Entry::Occupied(slot) => {
                let index = *slot.get();
                self.heads[index].block = block;
                Ok(index)
            }
            Entry::Vacant(slot) => {
                grow_history(
                    cx,
                    &mut self.charge,
                    &mut self.map_exhausted,
                    HISTORY_ENTRY_BYTES,
                )?;
                let index = self.heads.len();
                self.heads.push(FamilyHead { family, block });
                slot.insert(index);
                Ok(index)
            }
        }
    }

    /// The block decoder has checked each row and its strict canonical order.
    /// The predecessor and cross-block history checks still run in root order.
    pub(super) fn observe_block(
        &mut self,
        cx: &impl BufferedReadCx,
        at: usize,
        id: ObjectId,
        entries: &[AdjacencyEntry],
        predecessor: Option<crate::DeltaBlockVersion>,
        routed: Option<RoutedFamily<'_>>,
    ) -> Result<(), BufferedReadError> {
        let Some(head) = entries.first() else {
            return Ok(());
        };
        let family = if let Some(route) = &routed {
            check_routed_block(cx, self.charge.pool(), at, entries, predecessor, route)?;
            if route.isolated {
                return Ok(());
            }
            at
        } else {
            self.advance_family(cx, at, (head.src, head.relation), id, predecessor)?
        };
        // Pay for the whole format-bounded input before inserting its first
        // key. Refund repeated keys after the walk, keeping new births to one
        // pool acquisition per block.
        let counts = routed.as_ref().and_then(|route| route.counts);
        let range = routed.as_ref().and_then(|route| route.range);
        let selective = counts.is_some() || range.is_some();
        if !selective {
            grow_history(
                cx,
                &mut self.charge,
                &mut self.map_exhausted,
                entries.len() * SINGLETON_BYTES,
            )?;
        }
        let before = self.first.len();
        for row in entries {
            if range.is_some_and(|range| !range.contains(row.eid.0))
                || counts.is_some_and(|counts| !counts.needs_history(row.eid.0))
            {
                continue;
            }
            if let Some(first) = self.first_identity {
                self.multiple_identities |= first != row.eid;
            } else {
                self.first_identity = Some(row.eid);
            }
            match self.first.entry(row.eid) {
                Entry::Vacant(slot) => {
                    if selective {
                        grow_history(
                            cx,
                            &mut self.charge,
                            &mut self.map_exhausted,
                            SINGLETON_BYTES,
                        )?;
                    }
                    slot.insert(Some(Singleton {
                        family,
                        dst: row.dst,
                        created_at: row.created_at,
                        retired_at: row.retired_at,
                    }));
                }
                Entry::Occupied(mut slot) => {
                    if let Some(first) = slot.get_mut() {
                        let (src, relation) = match &routed {
                            Some(route) => {
                                let birth = route
                                    .descriptors
                                    .get(first.family)
                                    .and_then(|descriptor| descriptor.summary.as_ref())
                                    .ok_or_else(|| {
                                        StoreError::MalformedRoot(
                                            crate::root::RootError::InvalidDescriptor,
                                        )
                                    })?;
                                (birth.source, birth.relation)
                            }
                            None => self.heads[first.family].family,
                        };
                        let original = AdjacencyEntry {
                            eid: row.eid,
                            src,
                            relation,
                            dst: first.dst,
                            created_at: first.created_at,
                            retired_at: first.retired_at,
                        };
                        // A singleton may be repeated exactly or acquire its
                        // first retirement. Every other change goes through
                        // the full history law, including attempts to reopen
                        // a retired version or change a birth coordinate.
                        if original == *row
                            || (original.retired_at.is_none()
                                && (AdjacencyEntry {
                                    retired_at: row.retired_at,
                                    ..original
                                }) == *row)
                        {
                            first.retired_at = row.retired_at;
                            continue;
                        }
                        grow_history(
                            cx,
                            &mut self.charge,
                            &mut self.map_exhausted,
                            HISTORY_ENTRY_BYTES,
                        )?;
                        self.changed
                            .observe_block(at, std::slice::from_ref(&original))
                            .map_err(StoreError::MalformedRoot)?;
                        slot.insert(None);
                    }
                    let previous = self.changed.statement_count();
                    grow_history(
                        cx,
                        &mut self.charge,
                        &mut self.map_exhausted,
                        HISTORY_ENTRY_BYTES,
                    )?;
                    self.changed
                        .observe_block(at, std::slice::from_ref(row))
                        .map_err(StoreError::MalformedRoot)?;
                    if self.changed.statement_count() == previous {
                        drop(
                            self.charge
                                .split_off(HISTORY_ENTRY_BYTES)
                                .expect("reserved the incoming version"),
                        );
                    }
                }
            }
        }
        let unused = (entries.len() - (self.first.len() - before)) * SINGLETON_BYTES;
        if !selective && unused != 0 {
            drop(
                self.charge
                    .split_off(unused)
                    .expect("reserved the incoming keys"),
            );
        }
        Ok(())
    }
}

/// Only constructed after the complete initial edge walk has authenticated
/// every descriptor and payload. Before range replay can exclude an object,
/// predecessor and isolated-block checks must also be complete. Legacy roots
/// finish those checks with `validate_synthesized_routing` after map exhaustion.
pub(super) struct PartitionedHistory<'a> {
    pub(super) root: &'a PartitionRoot,
    pub(super) descriptors: &'a [BlockDescriptor],
    pub(super) hints: &'a [block_directory::HistoryHint],
    pub(super) counts: Option<&'a super::edge_counts::IdentityCounts>,
}

/// Complete the checks that a legacy root's exhausted map may have deferred.
/// Inspect every block, including isolated and empty blocks, before permitting
/// identity-range pruning. The original source/work counters govern this pass.
pub(super) async fn validate_synthesized_routing<V: Vfs + Clone>(
    store: &BlockStore<V>,
    cx: &impl BufferedReadCx,
    source: PartitionedHistory<'_>,
    pool: &MemoryPool,
    observe: &mut impl FnMut(HistoryReadEvent) -> Result<(), BufferedReadError>,
) -> Result<(), BufferedReadError> {
    let PartitionedHistory {
        root,
        descriptors,
        hints,
        counts,
    } = source;
    if descriptors.len() != root.blocks.len() || hints.len() != root.blocks.len() {
        return Err(StoreError::MalformedRoot(crate::root::RootError::InvalidDescriptor).into());
    }
    for (at, reference) in root.blocks.iter().enumerate() {
        cx.buffered_checkpoint()
            .map_err(BufferedReadError::Interrupted)?;
        observe(HistoryReadEvent::Inspect)?;
        let _workspace = pool.reserve(cx, OBJECT_WORKSPACE_BYTES)?;
        observe(HistoryReadEvent::Read(RootReadEvent::ObjectStart))?;
        let bytes = store
            .get_bytes(cx, crate::DeltaBlockVersion(reference.block_id))
            .await?;
        observe(HistoryReadEvent::Read(RootReadEvent::SourceBytes(
            bytes.len(),
        )))?;
        let entries = crate::read_block(
            store.k_oid.expose(),
            store.namespace,
            &bytes,
            reference.block_id,
        )
        .map_err(|error| StoreError::MalformedRoot(crate::root::RootError::Block { at, error }))?;
        observe(HistoryReadEvent::Read(RootReadEvent::Incidences(
            entries.len(),
        )))?;
        let hint = hints[at];
        check_routed_block(
            cx,
            pool,
            at,
            &entries,
            crate::header_predecessor(&bytes),
            &RoutedFamily {
                descriptors,
                expected: (hint.previous != at).then(|| root.blocks[hint.previous].block_id),
                isolated: hint.isolated,
                counts,
                range: None,
            },
        )?;
    }
    Ok(())
}

pub(super) async fn validate_partitioned<V: Vfs + Clone>(
    store: &BlockStore<V>,
    cx: &impl BufferedReadCx,
    source: PartitionedHistory<'_>,
    pool: &MemoryPool,
    original_refusal: MemoryError,
    observe: &mut impl FnMut(HistoryReadEvent) -> Result<(), BufferedReadError>,
) -> Result<(), BufferedReadError> {
    let PartitionedHistory {
        root,
        descriptors,
        hints,
        counts,
    } = source;
    if descriptors.len() != root.blocks.len() || hints.len() != root.blocks.len() {
        return Err(StoreError::MalformedRoot(crate::root::RootError::InvalidDescriptor).into());
    }
    let mut envelope: Option<HistoryRange> = None;
    for (descriptor, hint) in descriptors.iter().zip(hints) {
        cx.buffered_checkpoint()
            .map_err(BufferedReadError::Interrupted)?;
        observe(HistoryReadEvent::Inspect)?;
        if hint.isolated {
            continue;
        }
        if let Some(summary) = descriptor.summary {
            envelope = Some(match envelope {
                Some(range) => HistoryRange {
                    first: range.first.min(summary.first_edge.0.0),
                    last: range.last.max(summary.last_edge.0),
                },
                None => HistoryRange {
                    first: summary.first_edge.0.0,
                    last: summary.last_edge.0,
                },
            });
        }
    }
    let Some(envelope) = envelope else {
        return Ok(());
    };
    let mut partitions = HistoryPartitions::new(cx, pool, envelope)?;
    while let Some(range) = partitions.next() {
        cx.buffered_checkpoint()
            .map_err(BufferedReadError::Interrupted)?;
        observe(HistoryReadEvent::Inspect)?;
        let mut split = false;
        {
            let mut history = EdgeAdmission::new(cx, pool, true)?;
            for (at, reference) in root.blocks.iter().enumerate() {
                cx.buffered_checkpoint()
                    .map_err(BufferedReadError::Interrupted)?;
                observe(HistoryReadEvent::Inspect)?;
                let hint = hints[at];
                if hint.isolated
                    || !descriptors[at].summary.is_some_and(|summary| {
                        range.overlaps(summary.first_edge.0.0, summary.last_edge.0)
                    })
                {
                    continue;
                }
                let _workspace = pool.reserve(cx, OBJECT_WORKSPACE_BYTES)?;
                observe(HistoryReadEvent::Read(RootReadEvent::ObjectStart))?;
                let bytes = store
                    .get_bytes(cx, crate::DeltaBlockVersion(reference.block_id))
                    .await?;
                observe(HistoryReadEvent::Read(RootReadEvent::SourceBytes(
                    bytes.len(),
                )))?;
                let entries = crate::read_block(
                    store.k_oid.expose(),
                    store.namespace,
                    &bytes,
                    reference.block_id,
                )
                .map_err(|error| {
                    StoreError::MalformedRoot(crate::root::RootError::Block { at, error })
                })?;
                observe(HistoryReadEvent::Read(RootReadEvent::Incidences(
                    entries.len(),
                )))?;
                let result = history.observe_block(
                    cx,
                    at,
                    reference.block_id,
                    &entries,
                    crate::header_predecessor(&bytes),
                    Some(RoutedFamily {
                        descriptors,
                        expected: (hint.previous != at)
                            .then(|| root.blocks[hint.previous].block_id),
                        isolated: false,
                        counts,
                        range: Some(range),
                    }),
                );
                match result {
                    Err(BufferedReadError::Memory(MemoryError::ResourceExhausted { .. }))
                        if history.map_exhausted() =>
                    {
                        // This precise, per-row reservation covers only the
                        // selected identities. A lone identity's history cannot
                        // become smaller by subdividing its enclosing range.
                        if !history.can_split() {
                            return Err(original_refusal.into());
                        }
                        split = true;
                        break;
                    }
                    result => result?,
                }
            }
        }
        // Discard all partial history before queueing either half. Both replay
        // from the first root block, so no successfully visited prefix is lost.
        if split && !partitions.split(range)? {
            return Err(original_refusal.into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use asupersync::lab::run_async_under_lab;
    use fgdb_types::{BranchId, DatabaseSecurityNamespaceId, GraphId, PurposeContexts};

    #[test]
    fn counted_edges_preserve_topology_restatements_and_lifetime_checks() {
        let dir = std::env::temp_dir().join(format!("fgdb-counted-edges-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (_, report) = run_async_under_lab(0xb0_13, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let commit = contexts.commit();
            let query = contexts.query();
            let store = BlockStore::open(
                &commit,
                &dir,
                [0x27; 32],
                DatabaseSecurityNamespaceId([0x28; 32]),
            )
            .await
            .unwrap();
            let row = |created: u64, retired: Option<u64>| AdjacencyEntry {
                eid: EId(u128::MAX - 10),
                src: VId(3),
                relation: RelationId(5),
                dst: VId(7),
                created_at: CommitSeq(created),
                retired_at: retired.map(CommitSeq),
            };
            let cases = [
                ("exact restatement", vec![row(1, None), row(1, None)], true),
                (
                    "retirement restatement",
                    vec![row(1, None), row(1, Some(2))],
                    true,
                ),
                (
                    "contiguous replacement",
                    vec![row(1, Some(2)), row(2, None)],
                    true,
                ),
                ("prepend history", vec![row(2, None), row(1, Some(2))], true),
                (
                    "changed source",
                    vec![
                        row(1, None),
                        AdjacencyEntry {
                            src: VId(4),
                            ..row(1, None)
                        },
                    ],
                    false,
                ),
                (
                    "changed relation",
                    vec![
                        row(1, None),
                        AdjacencyEntry {
                            relation: RelationId(6),
                            ..row(1, None)
                        },
                    ],
                    false,
                ),
                (
                    "changed destination",
                    vec![
                        row(1, None),
                        AdjacencyEntry {
                            dst: VId(8),
                            ..row(1, None)
                        },
                    ],
                    false,
                ),
                (
                    "removed retirement",
                    vec![row(1, Some(2)), row(1, None)],
                    false,
                ),
                (
                    "moved retirement",
                    vec![row(1, Some(2)), row(1, Some(3))],
                    false,
                ),
                ("gap", vec![row(1, Some(2)), row(3, None)], false),
                ("overlap", vec![row(1, Some(3)), row(2, None)], false),
            ];
            for (name, versions, accepted) in cases {
                let mut blocks = Vec::new();
                let mut descriptors = Vec::new();
                let mut inputs = Vec::new();
                let mut heads = BTreeMap::new();
                for (at, version) in versions.iter().enumerate() {
                    let singleton = AdjacencyEntry {
                        eid: EId(at as u128 + 1),
                        dst: VId(1),
                        created_at: CommitSeq(1),
                        retired_at: None,
                        ..*version
                    };
                    let entries = vec![singleton, *version];
                    let family = (version.src, version.relation);
                    let previous = heads.get(&family).copied();
                    let bytes = crate::encode_block(0, previous, &entries).unwrap();
                    let block = store.put(&commit, &bytes).await.unwrap();
                    heads.insert(family, block);
                    descriptors
                        .push(BlockDescriptor::admitted(block.0, &bytes, &entries, None).unwrap());
                    blocks.push(crate::root::BlockRef {
                        block_id: block.0,
                        first_seq: CommitSeq(1),
                        last_seq: version.retired_at.unwrap_or(version.created_at),
                    });
                    inputs.push((entries, previous));
                }
                let root = PartitionRoot {
                    graph: GraphId(1),
                    branch: BranchId(1),
                    partition: 0,
                    published_at: CommitSeq(3),
                    blocks,
                    vertex_patches: Vec::new(),
                };
                let pool = MemoryPool::new(3 * 1024 * 1024, 0).unwrap();
                let directory =
                    block_directory::BlockDirectory::new(&descriptors, &query, &pool, &mut || {
                        Ok(())
                    })
                    .unwrap();
                let hints = directory
                    .history_hints(&descriptors, &query, &pool, &mut || Ok(()))
                    .unwrap();
                let counts = store
                    .count_overlapping_edges(&query, &root, &hints, &pool, 32 * 1024, &mut |_| {
                        Ok(())
                    })
                    .await
                    .unwrap()
                    .unwrap();
                assert!(counts.needs_history(versions[0].eid.0), "{name}");
                assert!(!counts.needs_history(1), "singleton in {name}");
                let mut history = EdgeAdmission::new(&query, &pool, true).unwrap();
                let mut result = Ok(());
                for (at, (entries, previous)) in inputs.iter().enumerate() {
                    let hint = hints[at];
                    result = history.observe_block(
                        &query,
                        at,
                        root.blocks[at].block_id,
                        entries,
                        *previous,
                        Some(RoutedFamily {
                            descriptors: &descriptors,
                            expected: (hint.previous != at)
                                .then(|| root.blocks[hint.previous].block_id),
                            isolated: hint.isolated,
                            counts: Some(&counts),
                            range: None,
                        }),
                    );
                    if result.is_err() {
                        break;
                    }
                }
                assert_eq!(result.is_ok(), accepted, "{name}: {result:?}");
                assert!(history.first.keys().all(|eid| *eid == versions[0].eid));
                drop(history);
                drop(counts);
                drop(hints);
                drop(directory);
                assert_eq!(pool.used(), 0, "{name}");
            }
        });
        assert!(report.invariant_violations.is_empty(), "{report:?}");
    }
}
