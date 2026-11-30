//! Exact vertex-history admission without retaining the property history.
//!
//! One ordered entry per repeated or ambiguous version binds the first
//! authenticated patch row to the latest admitted retirement. Ordinary
//! lifecycle checks use its scalars. A restatement refaults the original row
//! to compare labels and properties. Same-root counters may prove singleton
//! identities need no cross-patch history entry.

use super::*;

// The initial tree nodes and their unused slots must fit even for one entry;
// amortized per-version accounting alone would miss that minimum allocation.
const INITIAL_TREE_BYTES: usize = 4096;
// One (VId, CommitSeq) key and a fixed-size locator per version. The
// allowance also covers internal nodes and spare slots after a tree split.
const VERTEX_HISTORY_ENTRY_BYTES: usize = 256;

/// A conservative upper bound for the ordinary map. A positive result only
/// selects a cheaper history proof; every allocation is still admitted.
pub(super) fn may_exhaust_vertex_history(patches: usize, pool: &MemoryPool) -> bool {
    let rows = patches.saturating_mul(crate::vertex::MAX_PATCH_ROWS as usize);
    may_exhaust_overlapping_history(rows, pool)
}

pub(super) fn may_exhaust_overlapping_history(rows: usize, pool: &MemoryPool) -> bool {
    rows.saturating_mul(VERTEX_HISTORY_ENTRY_BYTES)
        > pool
            .available()
            .saturating_sub(OBJECT_WORKSPACE_BYTES + INITIAL_TREE_BYTES)
}

struct VertexStatement {
    patch: usize,
    row: usize,
    birth_ordinal: u64,
    retired_at: Option<CommitSeq>,
}

impl VertexStatement {
    fn lifecycle(&self, (vid, created_at): (VId, CommitSeq)) -> VertexRow {
        VertexRow {
            vid,
            birth_ordinal: self.birth_ordinal,
            created_at,
            retired_at: self.retired_at,
            labels: Vec::new(),
            props: Vec::new(),
        }
    }
}

pub(super) struct VertexAdmission<'a, V: Vfs> {
    statements: BTreeMap<(VId, CommitSeq), VertexStatement>,
    counts: Option<&'a super::edge_counts::IdentityCounts>,
    range: HistoryRange,
    map_exhausted: bool,
    identities: Option<(VId, VId)>,
    store: &'a BlockStore<V>,
    root: &'a PartitionRoot,
    pool: MemoryPool,
    // The statement map drops before its reservation.
    _metadata: MemoryCharge,
}

impl<'a, V: Vfs + Clone> VertexAdmission<'a, V> {
    pub(super) fn new(
        cx: &impl BufferedReadCx,
        store: &'a BlockStore<V>,
        root: &'a PartitionRoot,
        pool: MemoryPool,
        counts: Option<&'a super::edge_counts::IdentityCounts>,
        range: HistoryRange,
    ) -> Result<Self, BufferedReadError> {
        let metadata = pool.reserve(
            cx,
            if root.vertex_patches.is_empty() {
                0
            } else {
                INITIAL_TREE_BYTES
            },
        )?;
        Ok(Self {
            statements: BTreeMap::new(),
            counts,
            range,
            map_exhausted: false,
            identities: None,
            store,
            root,
            pool,
            _metadata: metadata,
        })
    }

    /// Only exact-history map growth can request a smaller identity range.
    /// An input/birth image, source read or interruption cannot borrow it.
    pub(super) fn map_exhausted(&self) -> bool {
        self.map_exhausted
    }

    pub(super) fn can_partition(&self) -> bool {
        self.identities.is_some_and(|(first, last)| first < last)
    }

    pub(super) async fn observe_patch(
        &mut self,
        cx: &impl BufferedReadCx,
        patch_at: usize,
        rows: &VertexPatchRows,
        observe: &mut impl FnMut(RootReadEvent) -> Result<(), BufferedReadError>,
    ) -> Result<(), BufferedReadError> {
        // Keep at most one refaulted birth patch alongside the caller's
        // admitted incoming patch. Adjacent restatements of the same patch
        // reuse this image; unrelated histories are never scanned.
        let mut birth_patch: Option<(usize, BufferedValue<VertexPatchRows>)> = None;
        for (row_at, row) in rows.iter().enumerate() {
            cx.buffered_checkpoint()
                .map_err(BufferedReadError::Interrupted)?;
            // Keep the original decoded row ordinal for authenticated birth
            // refaults; enumeration must precede every partition/filter skip.
            if !self.range.contains(row.vid.0) {
                continue;
            }
            // The same-root prepass counts whole identities, not versions.
            // A proved singleton has no restatement or adjacent lifetime to
            // compare. Every repeated identity and every filter collision
            // keeps the exact history law below. The ordinary patch decoder
            // and final descriptor comparison still authenticate this row.
            if self
                .counts
                .is_some_and(|counts| !counts.needs_history(row.vid.0))
            {
                continue;
            }
            self.identities = Some(self.identities.map_or((row.vid, row.vid), |(first, last)| {
                (first.min(row.vid), last.max(row.vid))
            }));
            let key = (row.vid, row.created_at);
            let incoming = VertexStatement {
                patch: patch_at,
                row: row_at,
                birth_ordinal: row.birth_ordinal,
                retired_at: row.retired_at,
            };
            let lifecycle_error = |error| match error {
                crate::root::RootError::VertexIdentityMismatch { vid, .. } => {
                    BufferedReadError::VertexHistoryConflict { vid }
                }
                error => StoreError::MalformedRoot(error).into(),
            };
            if let Some(existing) = self.statements.get_mut(&key) {
                let birth_at = existing.patch;
                if birth_patch
                    .as_ref()
                    .is_none_or(|(cached_at, _)| *cached_at != birth_at)
                {
                    // Drop the previous image before reserving its
                    // replacement: no third decoded object can accumulate.
                    drop(birth_patch.take());
                    let charge = self.pool.reserve(cx, OBJECT_WORKSPACE_BYTES)?;
                    let (image, bytes) = self
                        .store
                        .resolve_root_patch_observed(
                            cx,
                            birth_at,
                            &self.root.vertex_patches[birth_at],
                            observe,
                        )
                        .await?;
                    drop(bytes);
                    birth_patch = Some((birth_at, BufferedValue::from_reserved(image, charge)));
                }
                let original = birth_patch
                    .as_ref()
                    .and_then(|(_, image)| image.get(existing.row))
                    .filter(|original| (original.vid, original.created_at) == key)
                    .ok_or(BufferedReadError::Buffer(BufferError::InvalidLoad))?;
                if original.labels != row.labels || original.props != row.props {
                    return Err(BufferedReadError::VertexHistoryConflict { vid: row.vid });
                }
                crate::root::validate_vertex_restatement(
                    &existing.lifecycle(key),
                    &incoming.lifecycle(key),
                )
                .map_err(lifecycle_error)?;
                existing.retired_at = row.retired_at;
            } else {
                if let Err(error) = self._metadata.grow(cx, VERTEX_HISTORY_ENTRY_BYTES) {
                    self.map_exhausted = matches!(error, MemoryError::ResourceExhausted { .. });
                    return Err(error.into());
                }
                crate::root::validate_vertex_neighbors(
                    &self.statements,
                    &incoming.lifecycle(key),
                    |key, statement| statement.lifecycle(key),
                )
                .map_err(lifecycle_error)?;
                self.statements.insert(key, incoming);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asupersync::lab::run_async_under_lab;
    use fgdb_delta_types::{LabelId, PropertyKeyId};
    use fgdb_types::{
        BranchId, CanonicalPropertyValue, CanonicalScalar, DatabaseSecurityNamespaceId, GraphId,
        PurposeContexts,
    };

    #[test]
    fn birth_refault_admission_interruptions_and_corruption_refund_both_images() {
        let dir = std::env::temp_dir().join(format!("fgdb-birth-refault-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (_, report) = run_async_under_lab(0xb0_11, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let commit = contexts.commit();
            let query = contexts.query();
            let store = BlockStore::open(
                &commit,
                &dir,
                [0x23; 32],
                DatabaseSecurityNamespaceId([0x24; 32]),
            )
            .await
            .unwrap();
            let first = VertexRow {
                vid: VId(1),
                birth_ordinal: 7,
                created_at: CommitSeq(1),
                retired_at: None,
                labels: vec![LabelId(9)],
                props: vec![(
                    PropertyKeyId(11),
                    CanonicalPropertyValue::Scalar(
                        CanonicalScalar::bytes(vec![0x45; 14_000]).unwrap(),
                    ),
                )],
            };
            let first_bytes = crate::vertex::encode_patch(core::slice::from_ref(&first)).unwrap();
            let first_id = store.put_patch(&commit, &first_bytes).await.unwrap();
            let later = VertexRow {
                retired_at: Some(CommitSeq(2)),
                ..first
            };
            let later_id = store
                .put_patch(&commit, &crate::vertex::encode_patch(&[later]).unwrap())
                .await
                .unwrap();
            let root = PartitionRoot {
                graph: GraphId(1),
                branch: BranchId(1),
                partition: 0,
                published_at: CommitSeq(2),
                blocks: vec![],
                vertex_patches: vec![
                    crate::root::PatchRef {
                        patch_id: first_id.0,
                        first_seq: CommitSeq(1),
                        last_seq: CommitSeq(1),
                    },
                    crate::root::PatchRef {
                        patch_id: later_id.0,
                        first_seq: CommitSeq(1),
                        last_seq: CommitSeq(2),
                    },
                ],
            };

            let empty_root = PartitionRoot {
                vertex_patches: Vec::new(),
                ..root.clone()
            };
            let empty_pool = MemoryPool::new(0, 0).unwrap();
            let empty = VertexAdmission::new(
                &query,
                &store,
                &empty_root,
                empty_pool.clone(),
                None,
                HistoryRange::FULL,
            )
            .unwrap();
            assert_eq!(empty_pool.used(), 0);
            drop(empty);

            // Every event of either authenticated counting read can cancel.
            // The partial counter table and current decoded patch must both
            // release their reservations before a caller can retry.
            for fail_at in 0..6 {
                let pool = MemoryPool::new(3 * 1024 * 1024, 0).unwrap();
                let mut events = 0;
                let result = store
                    .count_overlapping_vertices(
                        &query,
                        &root,
                        &[false, false],
                        &pool,
                        32 * 1024,
                        &mut |_| {
                            let at = events;
                            events += 1;
                            if at == fail_at {
                                Err(BufferedReadError::Interrupted(Box::new(
                                    asupersync::error::Error::cancelled(
                                        &asupersync::types::CancelReason::user(
                                            "vertex-count interruption",
                                        ),
                                    ),
                                )))
                            } else {
                                Ok(())
                            }
                        },
                    )
                    .await;
                assert!(matches!(result, Err(BufferedReadError::Interrupted(_))));
                assert_eq!(events, fail_at + 1);
                assert_eq!(pool.used(), 0);
            }

            for fail_at in 0..3 {
                let pool = MemoryPool::new(3 * 1024 * 1024, 0).unwrap();
                let mut history = VertexAdmission::new(
                    &query,
                    &store,
                    &root,
                    pool.clone(),
                    None,
                    HistoryRange::FULL,
                )
                .unwrap();
                {
                    let _incoming = pool.reserve(&query, OBJECT_WORKSPACE_BYTES).unwrap();
                    let rows = store.get_patch(&query, first_id).await.unwrap();
                    history
                        .observe_patch(&query, 0, &rows, &mut |_| Ok(()))
                        .await
                        .unwrap();
                }
                assert_eq!(pool.used(), INITIAL_TREE_BYTES + VERTEX_HISTORY_ENTRY_BYTES);
                {
                    let _incoming = pool.reserve(&query, OBJECT_WORKSPACE_BYTES).unwrap();
                    let rows = store.get_patch(&query, later_id).await.unwrap();
                    let mut events = 0;
                    let mut stop = |_| {
                        let at = events;
                        events += 1;
                        if at == fail_at {
                            Err(BufferedReadError::Interrupted(Box::new(
                                asupersync::error::Error::cancelled(
                                    &asupersync::types::CancelReason::user(
                                        "birth-refault interruption",
                                    ),
                                ),
                            )))
                        } else {
                            Ok(())
                        }
                    };
                    assert!(matches!(
                        history.observe_patch(&query, 1, &rows, &mut stop).await,
                        Err(BufferedReadError::Interrupted(_))
                    ));
                    assert_eq!(events, fail_at + 1);
                    assert_eq!(
                        pool.used(),
                        OBJECT_WORKSPACE_BYTES + INITIAL_TREE_BYTES + VERTEX_HISTORY_ENTRY_BYTES
                    );
                }
                drop(history);
                assert_eq!(pool.used(), 0);
            }

            // An incoming image may fit while the exact-comparison image does
            // not. Refuse before issuing its first object-read event.
            let pool = MemoryPool::new(
                2 * OBJECT_WORKSPACE_BYTES + INITIAL_TREE_BYTES + VERTEX_HISTORY_ENTRY_BYTES - 1,
                0,
            )
            .unwrap();
            let mut history = VertexAdmission::new(
                &query,
                &store,
                &root,
                pool.clone(),
                None,
                HistoryRange::FULL,
            )
            .unwrap();
            {
                let _incoming = pool.reserve(&query, OBJECT_WORKSPACE_BYTES).unwrap();
                let rows = store.get_patch(&query, first_id).await.unwrap();
                history
                    .observe_patch(&query, 0, &rows, &mut |_| Ok(()))
                    .await
                    .unwrap();
            }
            {
                let _incoming = pool.reserve(&query, OBJECT_WORKSPACE_BYTES).unwrap();
                let rows = store.get_patch(&query, later_id).await.unwrap();
                let mut events = 0;
                assert!(matches!(
                    history
                        .observe_patch(&query, 1, &rows, &mut |_| {
                            events += 1;
                            Ok(())
                        })
                        .await,
                    Err(BufferedReadError::Memory(
                        MemoryError::ResourceExhausted { .. }
                    ))
                ));
                assert_eq!(events, 0);
                assert!(!history.map_exhausted(), "a birth image is not map growth");
            }
            drop(history);
            assert_eq!(pool.used(), 0);

            // Admission never trusts a birth locator after its object changes,
            // even though the first visit already authenticated those bytes.
            let pool = MemoryPool::new(3 * 1024 * 1024, 0).unwrap();
            let mut history = VertexAdmission::new(
                &query,
                &store,
                &root,
                pool.clone(),
                None,
                HistoryRange::FULL,
            )
            .unwrap();
            {
                let _incoming = pool.reserve(&query, OBJECT_WORKSPACE_BYTES).unwrap();
                let rows = store.get_patch(&query, first_id).await.unwrap();
                history
                    .observe_patch(&query, 0, &rows, &mut |_| Ok(()))
                    .await
                    .unwrap();
            }
            let mut corrupt = first_bytes;
            corrupt[100] ^= 1;
            std::fs::write(store.path(first_id.0), corrupt).unwrap();
            {
                let _incoming = pool.reserve(&query, OBJECT_WORKSPACE_BYTES).unwrap();
                let rows = store.get_patch(&query, later_id).await.unwrap();
                assert!(matches!(
                    history
                        .observe_patch(&query, 1, &rows, &mut |_| Ok(()))
                        .await,
                    Err(BufferedReadError::Store(_))
                ));
                assert_eq!(
                    pool.used(),
                    OBJECT_WORKSPACE_BYTES + INITIAL_TREE_BYTES + VERTEX_HISTORY_ENTRY_BYTES
                );
            }
            drop(history);
            assert_eq!(pool.used(), 0);
        });
        assert!(report.invariant_violations.is_empty(), "{report:?}");
    }

    #[test]
    fn counted_vertices_preserve_restatements_birth_identity_and_lifetime_checks() {
        let dir = std::env::temp_dir().join(format!("fgdb-counted-history-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (_, report) = run_async_under_lab(0xb0_12, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let commit = contexts.commit();
            let query = contexts.query();
            let store = BlockStore::open(
                &commit,
                &dir,
                [0x23; 32],
                DatabaseSecurityNamespaceId([0x24; 32]),
            )
            .await
            .unwrap();
            let row = |created: u64, retired: Option<u64>, value: i64| VertexRow {
                vid: VId(u128::MAX - 10),
                birth_ordinal: 7,
                created_at: CommitSeq(created),
                retired_at: retired.map(CommitSeq),
                labels: vec![LabelId(9)],
                props: vec![(PropertyKeyId(11), CanonicalScalar::Int(value).into())],
            };
            let cases = [
                (
                    "contiguous replacement",
                    vec![row(1, Some(2), 10), row(2, None, 20)],
                    true,
                ),
                (
                    "retirement restatement",
                    vec![row(1, None, 10), row(1, Some(2), 10)],
                    true,
                ),
                (
                    "prepend history",
                    vec![row(2, None, 20), row(1, Some(2), 10)],
                    true,
                ),
                (
                    "changed property",
                    vec![row(1, None, 10), row(1, None, 99)],
                    false,
                ),
                (
                    "changed labels",
                    vec![
                        row(1, None, 10),
                        VertexRow {
                            labels: vec![LabelId(10)],
                            ..row(1, None, 10)
                        },
                    ],
                    false,
                ),
                (
                    "changed birth",
                    vec![
                        row(1, Some(2), 10),
                        VertexRow {
                            birth_ordinal: 8,
                            ..row(2, None, 20)
                        },
                    ],
                    false,
                ),
                (
                    "removed retirement",
                    vec![row(1, Some(2), 10), row(1, None, 10)],
                    false,
                ),
                (
                    "moved retirement",
                    vec![row(1, Some(2), 10), row(1, Some(3), 10)],
                    false,
                ),
                ("gap", vec![row(1, Some(2), 10), row(3, None, 20)], false),
                (
                    "overlap",
                    vec![row(1, Some(3), 10), row(2, None, 20)],
                    false,
                ),
            ];
            for (name, rows, accepted) in cases {
                let mut patches = Vec::new();
                let mut descriptors = Vec::new();
                for (at, version) in rows.iter().enumerate() {
                    let singleton = VertexRow {
                        vid: VId(at as u128 + 1),
                        ..row(1, None, 0)
                    };
                    let bytes = crate::vertex::encode_patch(&[singleton, version.clone()]).unwrap();
                    let patch = store.put_patch(&commit, &bytes).await.unwrap();
                    patches.push(crate::root::PatchRef {
                        patch_id: patch.0,
                        first_seq: CommitSeq(1),
                        last_seq: version.retired_at.unwrap_or(version.created_at),
                    });
                    descriptors.push(PatchDescriptor {
                        extent: descriptor(patch.0, &bytes).unwrap(),
                        first: Some((VId(at as u128 + 1), CommitSeq(1))),
                        last: Some(version.vid),
                        rows: 2,
                    });
                }
                let root = PartitionRoot {
                    graph: GraphId(1),
                    branch: BranchId(1),
                    partition: 0,
                    published_at: CommitSeq(3),
                    blocks: Vec::new(),
                    vertex_patches: patches,
                };
                let pool = MemoryPool::new(3 * 1024 * 1024, 0).unwrap();
                let counts = store
                    .count_overlapping_vertices(
                        &query,
                        &root,
                        &[false, false],
                        &pool,
                        32 * 1024,
                        &mut |_| Ok(()),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                assert!(counts.needs_history(rows[0].vid.0), "{name}");
                assert!(!counts.needs_history(1), "singleton in {name}");
                let mut history = VertexAdmission::new(
                    &query,
                    &store,
                    &root,
                    pool.clone(),
                    Some(&counts),
                    HistoryRange::FULL,
                )
                .unwrap();
                let mut result = Ok(());
                for (at, patch) in root.vertex_patches.iter().enumerate() {
                    let _incoming = pool.reserve(&query, OBJECT_WORKSPACE_BYTES).unwrap();
                    let rows = store
                        .get_patch(&query, crate::vertex::VertexPatchVersion(patch.patch_id))
                        .await
                        .unwrap();
                    result = history
                        .observe_patch(&query, at, &rows, &mut |_| Ok(()))
                        .await;
                    if result.is_err() {
                        break;
                    }
                }
                assert_eq!(result.is_ok(), accepted, "{name}: {result:?}");
                assert!(
                    history
                        .statements
                        .keys()
                        .all(|(vid, _)| vid.0 == u128::MAX - 10)
                );
                drop(history);
                let retained = pool.used();
                let refusal = || {
                    BufferedReadError::Memory(MemoryError::ResourceExhausted {
                        requested: VERTEX_HISTORY_ENTRY_BYTES,
                        available: 0,
                        limit: 3 * 1024 * 1024,
                    })
                };
                // Replay the same adversarial histories through the bounded
                // path. The target lies above the split; both singleton rows
                // precede it physically. A filtered enumeration would refault
                // the wrong birth row and fail the valid restatement case.
                let mut events = 0usize;
                let mut inspections = 0usize;
                let mut work = 0usize;
                let replayed = store
                    .validate_partitioned_vertex_history(
                        &query,
                        PartitionedVertexHistory {
                            root: &root,
                            patches: &descriptors,
                            isolated: Some(&[false, false]),
                            counts: Some(&counts),
                            pool: &pool,
                        },
                        refusal(),
                        &mut |event| {
                            events += 1;
                            match event {
                                HistoryReadEvent::Inspect => {
                                    inspections += 1;
                                    advance(&mut work, 1, usize::MAX)
                                }
                                HistoryReadEvent::Read(RootReadEvent::ObjectStart) => {
                                    advance(&mut work, 1, usize::MAX)
                                }
                                HistoryReadEvent::Read(RootReadEvent::Incidences(rows))
                                | HistoryReadEvent::Read(RootReadEvent::VertexVersions(rows)) => {
                                    advance(&mut work, rows, usize::MAX)
                                }
                                HistoryReadEvent::Read(RootReadEvent::SourceBytes(_)) => Ok(()),
                            }
                        },
                    )
                    .await;
                assert_eq!(replayed.is_ok(), accepted, "{name}: {replayed:?}");
                assert!(inspections >= descriptors.len());
                assert_eq!(pool.used(), retained, "{name}");

                if name == "retirement restatement" {
                    // Stop at every replay callback, including descriptor
                    // inspection, second-partition reads and birth refaults.
                    // The separately owned count table must remain charged.
                    for fail_at in 0..events {
                        let mut visited = 0;
                        let interrupted = store
                            .validate_partitioned_vertex_history(
                                &query,
                                PartitionedVertexHistory {
                                    root: &root,
                                    patches: &descriptors,
                                    isolated: Some(&[false, false]),
                                    counts: Some(&counts),
                                    pool: &pool,
                                },
                                refusal(),
                                &mut |_| {
                                    let at = visited;
                                    visited += 1;
                                    if at == fail_at {
                                        Err(BufferedReadError::Interrupted(Box::new(
                                            asupersync::error::Error::cancelled(
                                                &asupersync::types::CancelReason::user(
                                                    "partitioned vertex interruption",
                                                ),
                                            ),
                                        )))
                                    } else {
                                        Ok(())
                                    }
                                },
                            )
                            .await;
                        assert!(matches!(
                            interrupted,
                            Err(BufferedReadError::Interrupted(_))
                        ));
                        assert_eq!(visited, fail_at + 1);
                        assert_eq!(pool.used(), retained, "event {fail_at}");
                    }

                    let cap = work - 1;
                    let mut used = 0;
                    let capped = store
                        .validate_partitioned_vertex_history(
                            &query,
                            PartitionedVertexHistory {
                                root: &root,
                                patches: &descriptors,
                                isolated: Some(&[false, false]),
                                counts: Some(&counts),
                                pool: &pool,
                            },
                            refusal(),
                            &mut |event| match event {
                                HistoryReadEvent::Inspect
                                | HistoryReadEvent::Read(RootReadEvent::ObjectStart) => {
                                    advance(&mut used, 1, cap)
                                }
                                HistoryReadEvent::Read(RootReadEvent::Incidences(rows))
                                | HistoryReadEvent::Read(RootReadEvent::VertexVersions(rows)) => {
                                    advance(&mut used, rows, cap)
                                }
                                HistoryReadEvent::Read(RootReadEvent::SourceBytes(_)) => Ok(()),
                            },
                        )
                        .await;
                    assert!(matches!(
                        capped,
                        Err(BufferedReadError::Limit {
                            resource: "buffered source work",
                            requested,
                            limit,
                        }) if requested > cap && limit == cap
                    ));
                    assert_eq!(pool.used(), retained);
                }
                drop(counts);
                assert_eq!(pool.used(), 0, "{name}");
            }
        });
        assert!(report.invariant_violations.is_empty(), "{report:?}");
    }
}
