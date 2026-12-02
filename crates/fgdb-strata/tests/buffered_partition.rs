//! A cold source consumes the same durable objects as reopen, with independently
//! specified point/adjacency answers and a one-frame eviction/refault boundary.
// Commit-pack reads nest the store's futures past the default recursion
// limit when a lab test proves them Send (see fgdb-strata's lib.rs).
#![recursion_limit = "256"]

use asupersync::lab::run_async_under_lab;
use fgdb_delta_types::{LabelId, PropertyKeyId, PropertySelection, RelationId};
use fgdb_strata::edge_props::encode_property_patch;
use fgdb_strata::root::{BlockRef, PartitionRoot, PatchRef};
use fgdb_strata::store::{
    BlockStore, BufferedHistoryCounts, BufferedReadError, BufferedReadLimits, BufferedScanError,
    BufferedScanEvent, StoreError,
};
use fgdb_strata::tiered::buffer::{BufferError, BufferLimits, BufferStats};
use fgdb_strata::tiered::memory::{MemoryError, MemoryPool};
use fgdb_strata::vertex::{VertexRow, encode_patch};
use fgdb_strata::{
    AdjacencyEntry, DeltaBlockVersion, PartitionRootVersion, encode_block,
    encode_block_with_properties,
};
use fgdb_types::{
    BranchId, CanonicalPropertyValue, CanonicalScalar, CommitCx, CommitSeq,
    DatabaseSecurityNamespaceId, EId, GraphId, PurposeContexts, VId,
};
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

const KEY: [u8; 32] = [0x31; 32];
const NS: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([0x52; 32]);
const REL: RelationId = RelationId(5);
static NEXT: AtomicU64 = AtomicU64::new(0);

fn run<Fut>(test: impl FnOnce(PurposeContexts, PathBuf) -> Fut + Send + 'static)
where
    Fut: Future<Output = ()> + Send,
{
    let dir = std::env::temp_dir().join(format!(
        "fgdb-cold-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&dir).unwrap();
    let (_, report) = run_async_under_lab(0xb0_0f, |root| async move {
        test(PurposeContexts::narrow_runtime_root(&root), dir).await;
    });
    assert!(report.invariant_violations.is_empty(), "{report:?}");
}

fn limits() -> BufferedReadLimits {
    BufferedReadLimits {
        // V6 additionally carries authenticated extent descriptors; this
        // accommodates the fixture's 32 block and 32 patch metadata records.
        max_root_bytes: 16 * 1024,
        max_source_bytes: 64 * 1024,
        max_blocks: 32,
        max_vertex_patches: 32,
        // Open also builds the charged descriptor directory, whose relation
        // index (b815c3102) is one more controlled heap sort over at most
        // max_blocks entries. Bound it as one, beside the old headroom: the
        // 23-block routed fixture's open needed 1025 under the bare 1024.
        max_work: 1024 + patch_directory_overhead(32).1,
        buffer: BufferLimits {
            max_frames: 1,
            max_ghost_entries: 2,
            max_extent_bytes: 16 * 1024,
        },
    }
}

// Directory construction has a different allowance from a later cursor's
// source work. Keep its retained reservation explicit in resident-cap laws.
fn patch_directory_overhead(patches: usize) -> (usize, usize) {
    // Each Range holds three VIds and a patch ordinal, including trailing
    // alignment padding. Admission reserves one full entry per patch.
    let (entry, _) = std::alloc::Layout::new::<[VId; 3]>()
        .extend(std::alloc::Layout::new::<usize>())
        .unwrap();
    let reserved_bytes = patches * entry.pad_to_align().size();
    // Fill and augment each visit at most P entries. Heapify plus extraction
    // invokes at most 3P/2 sifts, each with two controls per tree level;
    // extraction also spends at most P controls on swaps.
    let height = patches.checked_ilog2().unwrap_or(0) as usize;
    // An unordered input can first spend P controls checking its fences.
    let work = patches * (3 * height + 4);
    (reserved_bytes, work)
}

fn edge(eid: u128, src: u128, dst: u128, created: u64, retired: Option<u64>) -> AdjacencyEntry {
    AdjacencyEntry {
        eid: EId(eid),
        src: VId(src),
        relation: REL,
        dst: VId(dst),
        created_at: CommitSeq(created),
        retired_at: retired.map(CommitSeq),
    }
}

#[test]
fn cold_admission_compacts_distinct_edges_and_preserves_retirement() {
    run(|contexts, dir| async move {
        let commit = contexts.commit();
        let query = contexts.query();
        let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
        let limits = BufferedReadLimits {
            max_blocks: 48,
            max_source_bytes: 2 * 1024 * 1024,
            max_work: 50_000,
            ..limits()
        };
        let pool = MemoryPool::new(3 * 1024 * 1024, 0).unwrap();

        for repeated in [true, false] {
            let mut blocks = Vec::new();
            let mut previous = None;
            for block in 0..48 {
                let last = block == 47;
                let offset = if repeated { 0 } else { block * 128 };
                let entries: Vec<_> = (1..=128)
                    .map(|row| {
                        edge(
                            offset + row,
                            7,
                            11,
                            1,
                            (repeated && last && row == 1).then_some(2),
                        )
                    })
                    .collect();
                let bytes = encode_block(0, previous, &entries).unwrap();
                let version = store.put(&commit, &bytes).await.unwrap();
                blocks.push(BlockRef {
                    block_id: version.0,
                    first_seq: CommitSeq(1),
                    last_seq: CommitSeq(if repeated && last { 2 } else { 1 }),
                });
                previous = Some(version);
            }
            let root = store
                .put_root(
                    &commit,
                    &PartitionRoot {
                        graph: GraphId(1),
                        branch: BranchId(2),
                        partition: 0,
                        published_at: CommitSeq(2),
                        blocks,
                        vertex_patches: Vec::new(),
                    },
                )
                .await
                .unwrap();

            let opened = store
                .open_buffered_root(&query, root, pool.clone(), limits)
                .await;
            if repeated {
                let mut view = opened.expect("128 retained statements fit the cold pool");
                let former = view
                    .edge_at(&query, EId(1), CommitSeq(1))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(former.entry, edge(1, 7, 11, 1, Some(2)));
                drop(former);
                assert!(
                    view.edge_at(&query, EId(1), CommitSeq(2))
                        .await
                        .unwrap()
                        .is_none()
                );
                let live = view
                    .edge_at(&query, EId(128), CommitSeq(2))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(live.entry, edge(128, 7, 11, 1, None));
                drop(live);
                drop(view);
                // Replacing one family's predecessor across 48 blocks
                // retains just one head alongside the 128 distinct rows.
                let tight = MemoryPool::new(1_282_000, 0).unwrap();
                let view = store
                    .open_buffered_root(&query, root, tight.clone(), limits)
                    .await
                    .expect("repeated publications share their family-head slot");
                drop(view);
                assert_eq!(tight.used(), 0);
            } else {
                let mut view = opened.expect("6,144 distinct edge identities fit a 3 MiB pool");
                for eid in [1, 128, 129, 6144] {
                    let found = view
                        .edge_at(&query, EId(eid), CommitSeq(2))
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(found.entry, edge(eid, 7, 11, 1, None));
                }
                drop(view);
                let tight = MemoryPool::new(1_282_000, 0).unwrap();
                // The 48 nonoverlapping EId ranges retain no cross-block
                // singleton map, while their one family still checks every link.
                let view = store
                    .open_buffered_root(&query, root, tight.clone(), limits)
                    .await
                    .expect("disjoint EIds fit the same pool as repeated publications");
                drop(view);
                let below_workspace = MemoryPool::new(1_100_000, 0).unwrap();
                assert!(matches!(
                    store
                        .open_buffered_root(&query, root, below_workspace.clone(), limits)
                        .await,
                    Err(BufferedReadError::Memory(
                        MemoryError::ResourceExhausted { .. }
                    ))
                ));
                assert_eq!(below_workspace.used(), 0);
                assert_eq!(tight.used(), 0);
            }
            assert_eq!(pool.used(), 0);
        }
    });
}

fn vertex(created: u64, retired: Option<u64>, value: i64) -> VertexRow {
    VertexRow {
        vid: VId(1),
        birth_ordinal: 7,
        created_at: CommitSeq(created),
        retired_at: retired.map(CommitSeq),
        labels: vec![LabelId(9)],
        props: vec![(PropertyKeyId(11), CanonicalScalar::Int(value).into())],
    }
}

fn scan_vertex(vid: u128, created: u64, retired: Option<u64>, value: i64) -> VertexRow {
    VertexRow {
        vid: VId(vid),
        birth_ordinal: vid as u64,
        ..vertex(created, retired, value)
    }
}

#[test]
fn disjoint_vertex_patches_open_below_the_global_history_allowance() {
    run(|contexts, dir| async move {
        let commit = contexts.commit();
        let query = contexts.query();
        let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
        let mut patches = Vec::new();
        let mut source_bytes = 0;
        // Reverse publication order exercises interval sorting. Each patch
        // contains a two-version VID alongside independent singletons.
        for group in (0..48u128).rev() {
            let first = group * 256 + 1;
            let mut rows = vec![
                scan_vertex(first, 1, Some(2), 10),
                scan_vertex(first, 2, None, 20),
            ];
            rows.extend((1..192).map(|offset| scan_vertex(first + offset, 1, None, 30)));
            let bytes = encode_patch(&rows).unwrap();
            source_bytes += bytes.len();
            let version = store.put_patch(&commit, &bytes).await.unwrap();
            patches.push(PatchRef {
                patch_id: version.0,
                first_seq: CommitSeq(1),
                last_seq: CommitSeq(2),
            });
        }
        let version = store
            .put_root(
                &commit,
                &PartitionRoot {
                    graph: GraphId(1),
                    branch: BranchId(2),
                    partition: 0,
                    published_at: CommitSeq(2),
                    blocks: Vec::new(),
                    vertex_patches: patches,
                },
            )
            .await
            .unwrap();
        // The decoder needs 1,114,112 bytes. The 9,264 former map entries
        // alone needed another 2,371,584, above this complete pool.
        let pool = MemoryPool::new(3 * 1024 * 1024, 0).unwrap();
        let limits = BufferedReadLimits {
            max_vertex_patches: 48,
            max_source_bytes: source_bytes,
            max_work: 20_000,
            ..limits()
        };
        let mut view = store
            .open_buffered_root(&query, version, pool.clone(), limits)
            .await
            .unwrap();
        for group in [0, 23, 47] {
            let vid = group * 256 + 1;
            for (cut, expected) in [
                (1, scan_vertex(vid, 1, Some(2), 10)),
                (2, scan_vertex(vid, 2, None, 20)),
            ] {
                let row = view
                    .vertex_at(&query, VId(vid), CommitSeq(cut))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(row.as_ref(), &expected);
            }
        }
        drop(view);
        assert_eq!(pool.used(), 0);
        let short = BufferedReadLimits {
            max_source_bytes: source_bytes - 1,
            ..limits
        };
        assert!(matches!(
            store
                .open_buffered_root(&query, version, pool.clone(), short)
                .await,
            Err(BufferedReadError::Limit {
                resource: "buffered source bytes",
                ..
            })
        ));
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn publication_order_vertex_scan_streams_history_with_one_head_and_resumes() {
    const COUNT: usize = 256;
    run(|contexts, dir| async move {
        let commit = contexts.commit();
        let query = contexts.query();
        let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
        let mut patches = Vec::new();
        let mut source_bytes = 0;
        for ordinal in 1..=COUNT {
            // Every low half is identical. Only full-width VID comparison
            // proves the ordering used to consume these patches one at a time.
            let vid = (1_u128 << 127) | ((ordinal as u128) << 64) | 7;
            let rows = [
                VertexRow {
                    birth_ordinal: ordinal as u64,
                    ..scan_vertex(vid, 1, Some(2), ordinal as i64)
                },
                VertexRow {
                    birth_ordinal: ordinal as u64,
                    ..scan_vertex(vid, 2, None, 10_000 + ordinal as i64)
                },
            ];
            let bytes = encode_patch(&rows).unwrap();
            source_bytes += bytes.len();
            let patch = store.put_patch(&commit, &bytes).await.unwrap();
            patches.push(PatchRef {
                patch_id: patch.0,
                first_seq: CommitSeq(1),
                last_seq: CommitSeq(2),
            });
        }
        let root = store
            .put_root(
                &commit,
                &PartitionRoot {
                    graph: GraphId(1),
                    branch: BranchId(2),
                    partition: 0,
                    published_at: CommitSeq(2),
                    blocks: Vec::new(),
                    vertex_patches: patches,
                },
            )
            .await
            .unwrap();
        // Retained root descriptors plus two decode/output workspaces fit.
        // A head reservation for all 256 patches would exceed this scan cap.
        let pool = MemoryPool::new(2_350_000, 0).unwrap();
        let bounded = BufferedReadLimits {
            max_root_bytes: 64 * 1024,
            max_source_bytes: source_bytes,
            max_vertex_patches: COUNT,
            max_work: 100_000,
            ..limits()
        };
        let mut view = store
            .open_buffered_root(&query, root, pool.clone(), bounded)
            .await
            .unwrap();
        let baseline = pool.used();
        let mut complete_work = 0;
        for cut in [1, 2] {
            let mut scan = view.vertex_scan(&query, CommitSeq(cut)).unwrap();
            assert!(
                pool.used() - baseline <= 2048,
                "disjoint publication ranges must not retain a head per patch"
            );
            let mut previous_work = 0;
            for ordinal in 1..=COUNT {
                let row = scan.next(&query).await.unwrap().unwrap();
                let vid = (1_u128 << 127) | ((ordinal as u128) << 64) | 7;
                let expected = VertexRow {
                    birth_ordinal: ordinal as u64,
                    ..scan_vertex(
                        vid,
                        cut,
                        (cut == 1).then_some(2),
                        if cut == 1 {
                            ordinal as i64
                        } else {
                            10_000 + ordinal as i64
                        },
                    )
                };
                assert_eq!(row.as_ref(), &expected, "cut {cut}, row {ordinal}");
                drop(row);
                let work = scan.work_used();
                assert!(work > previous_work);
                // The current head is empty at every patch boundary. The
                // detached state must still remember the next admitted patch.
                let state = scan.into_state();
                scan = view.resume_vertex_scan(&query, state).unwrap();
                assert_eq!(scan.work_used(), work);
                previous_work = work;
            }
            assert!(scan.next(&query).await.unwrap().is_none());
            complete_work = scan.work_used();
            drop(scan);
            assert_eq!(pool.used(), baseline);
        }
        let mut before_birth = view.vertex_scan(&query, CommitSeq(0)).unwrap();
        assert!(before_birth.next(&query).await.unwrap().is_none());
        drop(before_birth);
        assert_eq!(pool.used(), baseline);

        // A shared query allowance remains cumulative across every detached
        // position, including the last output's affine retention callbacks.
        let allowance = complete_work - 1;
        let mut observed = 0usize;
        let mut observe = |event| {
            if event == BufferedScanEvent::Work {
                if observed == allowance {
                    return Err(allowance);
                }
                observed += 1;
            }
            Ok(())
        };
        let mut scan = view.vertex_scan(&query, CommitSeq(2)).unwrap();
        for ordinal in 1..=COUNT {
            let result = scan.next_candidate_with(&query, &mut observe).await;
            if ordinal == COUNT {
                assert!(matches!(
                    result,
                    Err(BufferedScanError::Control(at)) if at == allowance
                ));
                assert_eq!(scan.work_used(), allowance);
            } else {
                let candidate = result.unwrap().unwrap();
                let vid = (1_u128 << 127) | ((ordinal as u128) << 64) | 7;
                assert_eq!(candidate.vid, VId(vid));
                assert_eq!(
                    candidate.row.unwrap().props,
                    vec![(
                        PropertyKeyId(11),
                        CanonicalScalar::Int(10_000 + ordinal as i64).into()
                    )]
                );
            }
            let work = scan.work_used();
            let state = scan.into_state();
            scan = view.resume_vertex_scan(&query, state).unwrap();
            assert_eq!(scan.work_used(), work);
        }
        assert_eq!(observed, allowance);
        assert!(scan.next(&query).await.unwrap().is_none());
        drop(scan);
        assert_eq!(pool.used(), baseline);

        // The next range's checksum is still verified on refault. A late
        // damaged patch cannot return a candidate or revive after detachment.
        let path = store.path(view.root().vertex_patches[COUNT - 1].patch_id);
        let mut scan = view.vertex_scan(&query, CommitSeq(2)).unwrap();
        for _ in 1..COUNT {
            drop(scan.next(&query).await.unwrap().unwrap());
        }
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(path, bytes).unwrap();
        assert!(matches!(
            scan.next(&query).await,
            Err(BufferedReadError::Buffer(BufferError::ChecksumMismatch))
        ));
        let state = scan.into_state();
        let mut scan = view.resume_vertex_scan(&query, state).unwrap();
        assert!(scan.next(&query).await.unwrap().is_none());
        drop(scan);
        assert_eq!(pool.used(), baseline);
        drop(view);
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn publication_order_vertex_scan_keeps_selected_admission_and_unordered_fallback() {
    run(|contexts, dir| async move {
        let commit = contexts.commit();
        let query = contexts.query();
        let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
        let mut patches = Vec::new();
        for ordinal in 1..=3_u128 {
            let vid = (ordinal << 64) | 19;
            let rows = [
                VertexRow {
                    birth_ordinal: ordinal as u64,
                    ..scan_vertex(vid, 1, Some(2), ordinal as i64)
                },
                VertexRow {
                    birth_ordinal: ordinal as u64,
                    ..scan_vertex(vid, 2, None, 100 + ordinal as i64)
                },
            ];
            let patch = store
                .put_patch(&commit, &encode_patch(&rows).unwrap())
                .await
                .unwrap();
            patches.push(PatchRef {
                patch_id: patch.0,
                first_seq: CommitSeq(1),
                last_seq: CommitSeq(2),
            });
        }
        let pool = MemoryPool::new(4 * 1024 * 1024, 0).unwrap();
        for reverse in [false, true] {
            let mut references = patches.clone();
            if reverse {
                references.reverse();
            }
            let root = store
                .put_root(
                    &commit,
                    &PartitionRoot {
                        graph: GraphId(1),
                        branch: BranchId(2),
                        partition: 0,
                        published_at: CommitSeq(2),
                        blocks: Vec::new(),
                        vertex_patches: references,
                    },
                )
                .await
                .unwrap();
            let mut view = store
                .open_buffered_root(&query, root, pool.clone(), limits())
                .await
                .unwrap();
            let baseline = pool.used();
            let mut scan = view.vertex_scan(&query, CommitSeq(2)).unwrap();
            let mut admit = |vid, labels: &[LabelId]| {
                assert_eq!(labels, &[LabelId(9)]);
                Ok::<_, ()>(vid != VId((1_u128 << 64) | 19))
            };
            let mut observe = |_| Ok::<_, ()>(());
            for ordinal in 1..=3_u128 {
                let candidate = scan
                    .next_admitted_properties_candidate_with(
                        &query,
                        PropertySelection::one(PropertyKeyId(11)),
                        &mut admit,
                        &mut observe,
                    )
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(candidate.vid, VId((ordinal << 64) | 19));
                if ordinal == 1 {
                    assert!(candidate.row.is_none());
                } else {
                    let row = candidate.row.unwrap();
                    assert_eq!(row.created_at(), CommitSeq(2));
                    assert_eq!(
                        row.properties(),
                        &[(
                            PropertyKeyId(11),
                            CanonicalScalar::Int(100 + ordinal as i64).into()
                        )]
                    );
                }
                let state = scan.into_state();
                scan = view.resume_vertex_scan(&query, state).unwrap();
            }
            assert!(scan.next(&query).await.unwrap().is_none());
            drop(scan);
            assert_eq!(pool.used(), baseline);
            drop(view);
            assert_eq!(pool.used(), 0);
        }

        let empty = store
            .put_root(
                &commit,
                &PartitionRoot {
                    graph: GraphId(1),
                    branch: BranchId(2),
                    partition: 0,
                    published_at: CommitSeq(2),
                    blocks: Vec::new(),
                    vertex_patches: Vec::new(),
                },
            )
            .await
            .unwrap();
        let mut view = store
            .open_buffered_root(&query, empty, pool.clone(), limits())
            .await
            .unwrap();
        let baseline = pool.used();
        let mut scan = view.vertex_scan(&query, CommitSeq(2)).unwrap();
        assert!(scan.next(&query).await.unwrap().is_none());
        assert_eq!(scan.work_used(), 0);
        let state = scan.into_state();
        let mut scan = view.resume_vertex_scan(&query, state).unwrap();
        assert!(scan.next(&query).await.unwrap().is_none());
        drop(scan);
        assert_eq!(pool.used(), baseline);
        drop(view);
        assert_eq!(pool.used(), 0);
    });
}

async fn vertex_scan_fixture(
    contexts: &PurposeContexts,
    dir: &std::path::Path,
) -> (BlockStore, PartitionRootVersion) {
    let commit = contexts.commit();
    let store = BlockStore::open(&commit, dir, KEY, NS).await.unwrap();
    let mut patches = Vec::new();
    for (rows, first, last) in [
        (
            vec![
                scan_vertex(1, 1, None, 10),
                scan_vertex(3, 2, None, 30),
                scan_vertex(5, 4, None, 50),
            ],
            1,
            4,
        ),
        (
            vec![
                scan_vertex(1, 1, Some(3), 10),
                scan_vertex(1, 3, None, 11),
                scan_vertex(2, 2, None, 20),
                scan_vertex(3, 2, Some(4), 30),
            ],
            1,
            4,
        ),
        (
            vec![
                scan_vertex(1, 3, Some(5), 11),
                scan_vertex(1, 5, None, 12),
                scan_vertex(4, 5, None, 40),
            ],
            3,
            5,
        ),
    ] {
        let patch = store
            .put_patch(&commit, &encode_patch(&rows).unwrap())
            .await
            .unwrap();
        patches.push(PatchRef {
            patch_id: patch.0,
            first_seq: CommitSeq(first),
            last_seq: CommitSeq(last),
        });
    }
    let root = PartitionRoot {
        graph: GraphId(1),
        branch: BranchId(2),
        partition: 0,
        published_at: CommitSeq(5),
        blocks: vec![],
        vertex_patches: patches,
    };
    let id = store.put_root(&commit, &root).await.unwrap();
    (store, id)
}

async fn fixture(
    contexts: &PurposeContexts,
    dir: &std::path::Path,
) -> (BlockStore, PartitionRootVersion) {
    let cx = contexts.commit();
    let store = BlockStore::open(&cx, dir, KEY, NS).await.unwrap();
    let first = store
        .put(
            &cx,
            &encode_block(0, None, &[edge(1, 1, 2, 1, None)]).unwrap(),
        )
        .await
        .unwrap();
    let other = store
        .put(
            &cx,
            &encode_block(0, None, &[edge(2, 3, 2, 2, None)]).unwrap(),
        )
        .await
        .unwrap();
    let rows = vec![vec![(
        PropertyKeyId(11),
        CanonicalPropertyValue::Scalar(CanonicalScalar::Int(33)),
    )]];
    let properties = store
        .put_edge_property_patch(&cx, &encode_property_patch(&rows).unwrap())
        .await
        .unwrap();
    let last = store
        .put(
            &cx,
            &encode_block_with_properties(
                0,
                Some(first),
                &[edge(1, 1, 2, 1, Some(3)), edge(1, 1, 2, 3, None)],
                properties.0,
                &[0, 1],
                &rows,
            )
            .unwrap(),
        )
        .await
        .unwrap();
    let old = store
        .put_patch(&cx, &encode_patch(&[vertex(1, None, 10)]).unwrap())
        .await
        .unwrap();
    let new = store
        .put_patch(
            &cx,
            &encode_patch(&[vertex(1, Some(3), 10), vertex(3, None, 30)]).unwrap(),
        )
        .await
        .unwrap();
    let root = PartitionRoot {
        graph: GraphId(1),
        branch: BranchId(2),
        partition: 0,
        published_at: CommitSeq(3),
        blocks: vec![
            BlockRef {
                block_id: first.0,
                first_seq: CommitSeq(1),
                last_seq: CommitSeq(1),
            },
            BlockRef {
                block_id: other.0,
                first_seq: CommitSeq(2),
                last_seq: CommitSeq(2),
            },
            BlockRef {
                block_id: last.0,
                first_seq: CommitSeq(1),
                last_seq: CommitSeq(3),
            },
        ],
        vertex_patches: vec![
            PatchRef {
                patch_id: old.0,
                first_seq: CommitSeq(1),
                last_seq: CommitSeq(1),
            },
            PatchRef {
                patch_id: new.0,
                first_seq: CommitSeq(1),
                last_seq: CommitSeq(3),
            },
        ],
    };
    let id = store.put_root(&cx, &root).await.unwrap();
    (store, id)
}

async fn propertied_block(
    store: &BlockStore,
    cx: &CommitCx,
    predecessor: Option<DeltaBlockVersion>,
    entries: &[AdjacencyEntry],
    values: &[Option<i64>],
) -> DeltaBlockVersion {
    assert_eq!(entries.len(), values.len());
    let mut rows = Vec::new();
    let mut locators = Vec::new();
    for value in values {
        if let Some(value) = value {
            rows.push(vec![(
                PropertyKeyId(11),
                CanonicalPropertyValue::Scalar(CanonicalScalar::Int(*value)),
            )]);
            locators.push(u8::try_from(rows.len()).unwrap());
        } else {
            locators.push(0);
        }
    }
    let patch = store
        .put_edge_property_patch(cx, &encode_property_patch(&rows).unwrap())
        .await
        .unwrap();
    store
        .put(
            cx,
            &encode_block_with_properties(0, predecessor, entries, patch.0, &locators, &rows)
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn routed_fixture(
    contexts: &PurposeContexts,
    dir: &std::path::Path,
) -> (BlockStore, PartitionRootVersion) {
    let cx = contexts.commit();
    let store = BlockStore::open(&cx, dir, KEY, NS).await.unwrap();
    // Neither end of adjacency order supplies the EId interval: 20 is
    // interior, while the maximum 90 is the first physical entry.
    let first = propertied_block(
        &store,
        &cx,
        None,
        &[
            edge(90, 1, 2, 1, None),
            edge(20, 1, 3, 1, None),
            edge(80, 1, 5, 1, None),
        ],
        &[Some(900), None, Some(800)],
    )
    .await;
    let initial_vertex = store
        .put_patch(&cx, &encode_patch(&[vertex(1, None, 11)]).unwrap())
        .await
        .unwrap();
    let mut blocks = vec![BlockRef {
        block_id: first.0,
        first_seq: CommitSeq(1),
        last_seq: CommitSeq(1),
    }];
    let mut patches = vec![PatchRef {
        patch_id: initial_vertex.0,
        first_seq: CommitSeq(1),
        last_seq: CommitSeq(1),
    }];
    for index in 0..20 {
        let unrelated = propertied_block(
            &store,
            &cx,
            None,
            &[edge(1000 + index, 100 + index, 1000 + index, 1, None)],
            &[Some(index as i64)],
        )
        .await;
        blocks.push(BlockRef {
            block_id: unrelated.0,
            first_seq: CommitSeq(1),
            last_seq: CommitSeq(1),
        });
        let patch = store
            .put_patch(
                &cx,
                &encode_patch(&[scan_vertex(100 + index, 1, None, index as i64)]).unwrap(),
            )
            .await
            .unwrap();
        patches.push(PatchRef {
            patch_id: patch.0,
            first_seq: CommitSeq(1),
            last_seq: CommitSeq(1),
        });
    }
    let other_relation = propertied_block(
        &store,
        &cx,
        None,
        &[AdjacencyEntry {
            relation: RelationId(9),
            ..edge(4, 1, 2, 2, None)
        }],
        &[Some(40)],
    )
    .await;
    blocks.push(BlockRef {
        block_id: other_relation.0,
        first_seq: CommitSeq(2),
        last_seq: CommitSeq(2),
    });
    let successor = propertied_block(
        &store,
        &cx,
        Some(first),
        &[
            edge(90, 1, 2, 1, Some(3)),
            edge(90, 1, 2, 3, None),
            edge(91, 1, 2, 3, None),
            edge(20, 1, 3, 1, Some(3)),
        ],
        &[Some(900), Some(901), Some(910), None],
    )
    .await;
    blocks.push(BlockRef {
        block_id: successor.0,
        first_seq: CommitSeq(1),
        last_seq: CommitSeq(3),
    });
    let latest_vertex = store
        .put_patch(
            &cx,
            &encode_patch(&[vertex(1, Some(3), 11), vertex(3, None, 13)]).unwrap(),
        )
        .await
        .unwrap();
    patches.push(PatchRef {
        patch_id: latest_vertex.0,
        first_seq: CommitSeq(1),
        last_seq: CommitSeq(3),
    });
    let id = store
        .put_root(
            &cx,
            &PartitionRoot {
                graph: GraphId(1),
                branch: BranchId(2),
                partition: 0,
                published_at: CommitSeq(3),
                blocks,
                vertex_patches: patches,
            },
        )
        .await
        .unwrap();
    (store, id)
}

fn extent_visits(stats: BufferStats) -> u64 {
    stats.hits + stats.misses
}

#[test]
fn edge_point_and_adjacency_routes_keep_publication_winners_before_liveness() {
    run(|contexts, dir| async move {
        let commit = contexts.commit();
        let query = contexts.query();
        let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
        let first = propertied_block(
            &store,
            &commit,
            None,
            &[edge(10, 7, 10, 1, None), edge(50, 7, 50, 1, None)],
            &[Some(100), Some(500)],
        )
        .await;
        // Both interval families put this later publication at their root.
        // Retirement restatements tie on created_at, but retain this ordinal.
        let later = propertied_block(
            &store,
            &commit,
            Some(first),
            &[edge(50, 7, 50, 1, Some(3)), edge(90, 7, 90, 3, None)],
            &[Some(500), Some(900)],
        )
        .await;
        let id = store
            .put_root(
                &commit,
                &PartitionRoot {
                    graph: GraphId(1),
                    branch: BranchId(2),
                    partition: 0,
                    published_at: CommitSeq(3),
                    blocks: vec![
                        BlockRef {
                            block_id: first.0,
                            first_seq: CommitSeq(1),
                            last_seq: CommitSeq(1),
                        },
                        BlockRef {
                            block_id: later.0,
                            first_seq: CommitSeq(1),
                            last_seq: CommitSeq(3),
                        },
                    ],
                    vertex_patches: vec![],
                },
            )
            .await
            .unwrap();
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut view = store
            .open_buffered_root(&query, id, pool.clone(), limits())
            .await
            .unwrap();
        let before = extent_visits(view.stats());
        let old = view
            .edge_at(&query, EId(50), CommitSeq(1))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(old.entry, edge(50, 7, 50, 1, Some(3)));
        assert_eq!(
            old.props,
            vec![(PropertyKeyId(11), CanonicalScalar::Int(500).into())]
        );
        assert_eq!(extent_visits(view.stats()) - before, 3);
        drop(old);
        let before = extent_visits(view.stats());
        assert!(
            view.edge_at(&query, EId(50), CommitSeq(3))
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            extent_visits(view.stats()) - before,
            2,
            "retired winner has no sidecar read"
        );
        for relation in [None, Some(REL)] {
            for (cut, expected) in [
                (
                    1,
                    vec![edge(10, 7, 10, 1, None), edge(50, 7, 50, 1, Some(3))],
                ),
                (3, vec![edge(10, 7, 10, 1, None), edge(90, 7, 90, 3, None)]),
            ] {
                let before = extent_visits(view.stats());
                let found = view
                    .adjacency_at(&query, VId(7), relation, false, CommitSeq(cut), 3)
                    .await
                    .unwrap();
                assert_eq!(found.as_ref(), &expected);
                assert_eq!(extent_visits(view.stats()) - before, 2, "topology only");
            }
            for (cut, expected) in [(1, vec![edge(50, 7, 50, 1, Some(3))]), (3, vec![])] {
                let before = extent_visits(view.stats());
                let found = view
                    .adjacency_at(&query, VId(50), relation, true, CommitSeq(cut), 1)
                    .await
                    .unwrap();
                assert_eq!(found.as_ref(), &expected);
                assert_eq!(
                    extent_visits(view.stats()) - before,
                    2,
                    "complete historical candidates"
                );
            }
        }
        assert!(matches!(
            view.adjacency_at(&query, VId(7), None, false, CommitSeq(3), 2)
                .await,
            Err(BufferedReadError::Limit {
                resource: "buffered adjacency identities",
                requested: 3,
                limit: 2,
            })
        ));
        drop(view);
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn vertex_selected_properties_scan_matches_history_and_seeded_points() {
    run(|contexts, dir| async move {
        let (store, id) = vertex_scan_fixture(&contexts, &dir).await;
        let cx = contexts.query();
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut view = store
            .open_buffered_root(&cx, id, pool.clone(), limits())
            .await
            .unwrap();
        let baseline = pool.used();
        for cut in 0..=5 {
            let expected = {
                let mut scan = view.vertex_scan(&cx, CommitSeq(cut)).unwrap();
                let mut expected = Vec::new();
                while let Some(candidate) = scan
                    .next_candidate_with(&cx, &mut |_| Ok::<_, ()>(()))
                    .await
                    .unwrap()
                {
                    expected.push((candidate.vid, candidate.row.map(|row| (*row).clone())));
                }
                expected
            };
            for keys in [
                PropertySelection::EMPTY,
                PropertySelection::one(PropertyKeyId(11)),
                PropertySelection::one(PropertyKeyId(99)),
                PropertySelection::try_from_slice(&[
                    PropertyKeyId(u64::MAX),
                    PropertyKeyId(99),
                    PropertyKeyId(11),
                    PropertyKeyId(11),
                ])
                .unwrap(),
            ] {
                let selected: Vec<_> = expected
                    .iter()
                    .map(|(vid, row)| {
                        (
                            *vid,
                            row.as_ref().map(|row| {
                                (
                                    row.vid,
                                    row.birth_ordinal,
                                    row.created_at,
                                    row.retired_at,
                                    row.labels.clone(),
                                    row.props
                                        .iter()
                                        .filter(|(candidate, _)| keys.contains(*candidate))
                                        .cloned()
                                        .collect::<Vec<_>>(),
                                )
                            }),
                        )
                    })
                    .collect();
                let mut admitted = Vec::new();
                let actual = {
                    let mut scan = view.vertex_scan(&cx, CommitSeq(cut)).unwrap();
                    let mut actual = Vec::new();
                    while let Some(candidate) = scan
                        .next_properties_candidate_with(&cx, keys, &mut |event| {
                            if let BufferedScanEvent::Identity(vid) = event {
                                admitted.push(vid);
                            }
                            Ok::<_, ()>(())
                        })
                        .await
                        .unwrap()
                    {
                        actual.push((
                            candidate.vid,
                            candidate.row.map(|row| {
                                assert!(row.properties().len() <= keys.len());
                                (
                                    row.vid(),
                                    row.birth_ordinal(),
                                    row.created_at(),
                                    row.retired_at(),
                                    row.labels().to_vec(),
                                    row.properties().to_vec(),
                                )
                            }),
                        ));
                    }
                    actual
                };
                assert_eq!(actual, selected, "cut {cut}, keys {keys:?}");
                assert_eq!(
                    admitted,
                    selected.iter().map(|(vid, _)| *vid).collect::<Vec<_>>(),
                    "future and retired identities still admit one candidate",
                );
                let mut seeded = view
                    .edge_scan(&cx, CommitSeq(cut))
                    .unwrap()
                    .into_join_scan();
                for (vid, expected) in &selected {
                    let candidate = seeded
                        .vertex_properties_candidate_with(&cx, *vid, keys, &mut |_| Ok::<_, ()>(()))
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(candidate.vid, *vid);
                    let row = candidate.row.map(|row| {
                        (
                            row.vid(),
                            row.birth_ordinal(),
                            row.created_at(),
                            row.retired_at(),
                            row.labels().to_vec(),
                            row.properties().to_vec(),
                        )
                    });
                    assert_eq!(&row, expected);
                    let topology = seeded
                        .vertex_topology_candidate_with(&cx, *vid, &mut |_| Ok::<_, ()>(()))
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        topology.row.map(|row| (row.vid(), row.labels().to_vec())),
                        expected.as_ref().map(|row| (row.0, row.4.clone())),
                    );
                }
                let absent = seeded
                    .vertex_properties_candidate_with(&cx, VId(99), keys, &mut |_| Ok::<_, ()>(()))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(absent.vid, VId(99));
                assert!(absent.row.is_none());
                seeded.close();
                assert!(
                    seeded
                        .vertex_topology_candidate_with(&cx, VId(1), &mut |_| -> Result<(), ()> {
                            panic!("closed source must be inert")
                        })
                        .await
                        .unwrap()
                        .is_none(),
                );
                drop(seeded);
                assert_eq!(pool.used(), baseline);
            }
        }
        drop(view);
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn vertex_properties_topology_and_complete_pulls_keep_distinct_owners_and_reuse_heads() {
    run(|contexts, dir| async move {
        let commit = contexts.commit();
        let cx = contexts.query();
        let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
        let rows: Vec<_> = (1..=7)
            .map(|vid| VertexRow {
                labels: vec![LabelId(vid as u64)],
                props: vec![
                    (PropertyKeyId(11), CanonicalScalar::Int(vid as i64).into()),
                    (
                        PropertyKeyId(12),
                        CanonicalPropertyValue::List(
                            fgdb_types::CanonicalList::try_new(vec![
                                CanonicalScalar::bytes(vec![vid as u8; 600]).unwrap().into(),
                                CanonicalScalar::Int(vid as i64).into(),
                            ])
                            .unwrap(),
                        ),
                    ),
                    (PropertyKeyId(u64::MAX), CanonicalScalar::Null.into()),
                ],
                ..scan_vertex(vid, 1, None, 0)
            })
            .collect();
        let patch = store
            .put_patch(&commit, &encode_patch(&rows).unwrap())
            .await
            .unwrap();
        let id = store
            .put_root(
                &commit,
                &PartitionRoot {
                    graph: GraphId(1),
                    branch: BranchId(2),
                    partition: 0,
                    published_at: CommitSeq(1),
                    blocks: vec![],
                    vertex_patches: vec![PatchRef {
                        patch_id: patch.0,
                        first_seq: CommitSeq(1),
                        last_seq: CommitSeq(1),
                    }],
                },
            )
            .await
            .unwrap();
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut view = store
            .open_buffered_root(&cx, id, pool.clone(), limits())
            .await
            .unwrap();
        let before = view.stats().bypasses;
        let selected = PropertySelection::try_from_slice(&[
            PropertyKeyId(u64::MAX),
            PropertyKeyId(11),
            PropertyKeyId(11),
        ])
        .unwrap();
        let mut capacity = selected;
        for key in 100..114 {
            capacity.insert(PropertyKeyId(key)).unwrap();
        }
        assert_eq!(capacity.len(), PropertySelection::CAPACITY);
        let mut scan = view.vertex_scan(&cx, CommitSeq(1)).unwrap();
        let mut observe = |_| Ok::<_, ()>(());
        let unpolled = scan.next_properties_candidate_with(&cx, selected, &mut observe);
        drop(unpolled);
        let first = scan
            .next_properties_candidate_with(&cx, selected, &mut observe)
            .await
            .unwrap()
            .unwrap()
            .row
            .unwrap();
        let second = scan
            .next_properties_candidate_with(
                &cx,
                PropertySelection::one(PropertyKeyId(12)),
                &mut observe,
            )
            .await
            .unwrap()
            .unwrap()
            .row
            .unwrap();
        let third = scan
            .next_topology_candidate_with(&cx, &mut observe)
            .await
            .unwrap()
            .unwrap()
            .row
            .unwrap();
        let fourth = scan.next(&cx).await.unwrap().unwrap();
        let fifth = scan
            .next_properties_candidate_with(
                &cx,
                PropertySelection::one(PropertyKeyId(99)),
                &mut observe,
            )
            .await
            .unwrap()
            .unwrap()
            .row
            .unwrap();
        let sixth = scan
            .next_properties_candidate_with(
                &cx,
                PropertySelection::one(PropertyKeyId(u64::MAX)),
                &mut observe,
            )
            .await
            .unwrap()
            .unwrap()
            .row
            .unwrap();
        let seventh = scan
            .next_properties_candidate_with(&cx, capacity, &mut observe)
            .await
            .unwrap()
            .unwrap()
            .row
            .unwrap();
        assert!(scan.next(&cx).await.unwrap().is_none());
        assert_eq!(first.vid(), VId(1));
        assert_eq!(
            first.properties(),
            &[rows[0].props[0].clone(), rows[0].props[2].clone()]
        );
        assert_eq!(second.vid(), VId(2));
        assert_eq!(second.properties(), &rows[1].props[1..2]);
        assert_eq!(third.vid(), VId(3));
        assert_eq!(third.labels(), &[LabelId(3)]);
        assert_eq!(fourth.as_ref(), &rows[3]);
        assert_eq!(fifth.vid(), VId(5));
        assert!(fifth.properties().is_empty());
        assert_eq!(sixth.vid(), VId(6));
        assert_eq!(
            sixth.properties(),
            &[(PropertyKeyId(u64::MAX), CanonicalScalar::Null.into())]
        );
        assert_eq!(seventh.vid(), VId(7));
        assert_eq!(
            seventh.properties(),
            &[rows[6].props[0].clone(), rows[6].props[2].clone()]
        );
        assert!(first.charged_bytes() < fourth.charged_bytes());
        // The decoder may reserve up to min(selected keys, stored keys)
        // slots. Even the maximum key set omits the unrelated owned payload.
        assert!(first.charged_bytes() <= seventh.charged_bytes());
        assert!(seventh.charged_bytes() < fourth.charged_bytes());
        drop(scan);
        assert_eq!(
            view.stats().bypasses - before,
            3,
            "one initial read, one complete upgrade, and one refault when selected pulls resume",
        );
        drop(view);
        let retained = first.charged_bytes()
            + second.charged_bytes()
            + third.charged_bytes()
            + fourth.charged_bytes()
            + fifth.charged_bytes()
            + sixth.charged_bytes()
            + seventh.charged_bytes();
        assert_eq!(pool.used(), retained, "returned owners outlive the view");
        drop((first, second, third, fourth, fifth, sixth, seventh));
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn vertex_properties_refusal_at_every_candidate_and_work_boundary_fuses_and_refunds() {
    run(|contexts, dir| async move {
        let (store, id) = vertex_scan_fixture(&contexts, &dir).await;
        let cx = contexts.query();
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut view = store
            .open_buffered_root(&cx, id, pool.clone(), limits())
            .await
            .unwrap();
        let baseline = pool.used();
        let keys = PropertySelection::try_from_slice(&[PropertyKeyId(11), PropertyKeyId(u64::MAX)])
            .unwrap();
        let mut events = Vec::new();
        {
            let mut scan = view.vertex_scan(&cx, CommitSeq(5)).unwrap();
            while scan
                .next_properties_candidate_with(&cx, keys, &mut |event| {
                    events.push(event);
                    Ok::<_, ()>(())
                })
                .await
                .unwrap()
                .is_some()
            {}
        }
        for stop in 0..events.len() {
            let mut scan = view.vertex_scan(&cx, CommitSeq(5)).unwrap();
            let mut observed = Vec::new();
            loop {
                let result = scan
                    .next_properties_candidate_with(&cx, keys, &mut |event| {
                        if observed.len() == stop {
                            return Err(stop);
                        }
                        observed.push(event);
                        Ok(())
                    })
                    .await;
                match result {
                    Ok(Some(_)) => {}
                    Err(BufferedScanError::Control(at)) => {
                        assert_eq!(at, stop);
                        break;
                    }
                    other => panic!("expected refusal at {stop}, got {other:?}"),
                }
            }
            assert_eq!(observed, events[..stop]);
            assert_eq!(
                scan.work_used(),
                observed
                    .iter()
                    .filter(|event| **event == BufferedScanEvent::Work)
                    .count(),
            );
            assert!(
                scan.next_properties_candidate_with(
                    &cx,
                    PropertySelection::one(PropertyKeyId(99)),
                    &mut |_| -> Result<(), ()> { panic!("failed selected scan must be inert") }
                )
                .await
                .unwrap()
                .is_none(),
            );
            assert!(scan.next(&cx).await.unwrap().is_none());
            drop(scan);
            assert_eq!(pool.used(), baseline, "callback {stop}");
        }
        let before = view.stats();
        let mut seeded = view.edge_scan(&cx, CommitSeq(5)).unwrap().into_join_scan();
        assert!(matches!(
            seeded
                .vertex_properties_candidate_with(&cx, VId(1), keys, &mut |event| {
                    assert_eq!(event, BufferedScanEvent::Identity(VId(1)));
                    Err(7)
                })
                .await,
            Err(BufferedScanError::Control(7)),
        ));
        assert!(seeded.is_closed());
        assert_eq!(seeded.work_used(), 0);
        drop(seeded);
        assert_eq!(
            view.stats(),
            before,
            "seed refusal precedes any history I/O"
        );
        assert_eq!(pool.used(), baseline);
        drop(view);
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn cold_points_select_all_matching_histories_and_only_the_winning_property_patch() {
    run(|contexts, dir| async move {
        let (store, id) = routed_fixture(&contexts, &dir).await;
        let cx = contexts.query();
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut view = store
            .open_buffered_root(&cx, id, pool.clone(), limits())
            .await
            .unwrap();
        assert_eq!(extent_visits(view.stats()), 0);
        for (cut, expected) in [(1, vertex(1, Some(3), 11)), (3, vertex(3, None, 13))] {
            let before = extent_visits(view.stats());
            let row = view
                .vertex_at(&cx, VId(1), CommitSeq(cut))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.as_ref(), &expected);
            assert_eq!(
                extent_visits(view.stats()) - before,
                3,
                "both historical patches authenticate; the earlier-visited winner \
                 refaults after the final nonwinner lease drops",
            );
        }
        for (eid, cut, expected, props, visits) in [
            (
                90,
                1,
                Some(edge(90, 1, 2, 1, Some(3))),
                vec![(
                    PropertyKeyId(11),
                    CanonicalPropertyValue::Scalar(CanonicalScalar::Int(900)),
                )],
                3,
            ),
            (
                90,
                3,
                Some(edge(90, 1, 2, 3, None)),
                vec![(
                    PropertyKeyId(11),
                    CanonicalPropertyValue::Scalar(CanonicalScalar::Int(901)),
                )],
                3,
            ),
            (
                80,
                3,
                Some(edge(80, 1, 5, 1, None)),
                vec![(
                    PropertyKeyId(11),
                    CanonicalPropertyValue::Scalar(CanonicalScalar::Int(800)),
                )],
                3,
            ),
            (20, 1, Some(edge(20, 1, 3, 1, Some(3))), vec![], 2),
            (20, 3, None, vec![], 2),
            (85, 3, None, vec![], 2),
            (u128::MAX, 3, None, vec![], 0),
            (90, 0, None, vec![], 0),
        ] {
            let before = extent_visits(view.stats());
            let row = view.edge_at(&cx, EId(eid), CommitSeq(cut)).await.unwrap();
            assert_eq!(
                row.as_ref().map(|row| row.entry),
                expected,
                "edge {eid} at {cut}"
            );
            assert_eq!(
                row.as_ref().map_or(&[][..], |row| row.props.as_slice()),
                props
            );
            assert_eq!(
                extent_visits(view.stats()) - before,
                visits,
                "edge {eid} at {cut}"
            );
        }
        let before = extent_visits(view.stats());
        assert!(
            view.vertex_at(&cx, VId(u128::MAX), CommitSeq(3))
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(extent_visits(view.stats()), before);
        let held = view
            .edge_at(&cx, EId(90), CommitSeq(3))
            .await
            .unwrap()
            .unwrap();
        drop(view);
        assert!(pool.used() > 0);
        assert_eq!(
            held.props,
            vec![(
                PropertyKeyId(11),
                CanonicalPropertyValue::Scalar(CanonicalScalar::Int(901))
            )]
        );
        drop(held);
        assert_eq!(pool.used(), 0);

        // The directory visits the later publication first. A later
        // publication may restate only the old retirement, so the creation
        // sequence still selects the newer row from the final visited patch.
        // That winner reuses its lease: two extents, with no third refault.
        let old = vertex(1, Some(3), 11);
        let mut current = vertex(3, None, 13);
        current
            .props
            .push((PropertyKeyId(12), CanonicalScalar::Null.into()));
        let complete = store
            .put_patch(
                &contexts.commit(),
                &encode_patch(&[old.clone(), current.clone()]).unwrap(),
            )
            .await
            .unwrap();
        let restatement = store
            .put_patch(
                &contexts.commit(),
                &encode_patch(std::slice::from_ref(&old)).unwrap(),
            )
            .await
            .unwrap();
        let root = store
            .put_root(
                &contexts.commit(),
                &PartitionRoot {
                    graph: GraphId(1),
                    branch: BranchId(2),
                    partition: 0,
                    published_at: CommitSeq(3),
                    blocks: vec![],
                    vertex_patches: [complete, restatement]
                        .into_iter()
                        .map(|patch| PatchRef {
                            patch_id: patch.0,
                            first_seq: CommitSeq(1),
                            last_seq: CommitSeq(3),
                        })
                        .collect(),
                },
            )
            .await
            .unwrap();
        let mut paired = store
            .open_buffered_root(&cx, root, pool.clone(), limits())
            .await
            .unwrap();
        for (cut, expected, visits) in [
            (1, &old, 3),
            (3, &current, 2),
            (1, &old, 3),
            (3, &current, 2),
        ] {
            let before = extent_visits(paired.stats());
            let full = paired
                .vertex_at(&cx, VId(1), CommitSeq(cut))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(full.as_ref(), expected);
            assert_eq!(extent_visits(paired.stats()) - before, visits);
            drop(full);
            // Raw Strata objects can contain a physically stored NULL. This
            // differs from WriteBatch's NULL assignment/removal contract.
            let selected = paired
                .vertex_property_at(&cx, VId(1), PropertyKeyId(12), CommitSeq(cut))
                .await
                .unwrap();
            assert_eq!(
                selected.as_deref(),
                (cut == 3).then_some(&CanonicalPropertyValue::Scalar(CanonicalScalar::Null)),
            );
            drop(selected);
            assert!(
                paired
                    .vertex_property_at(&cx, VId(1), PropertyKeyId(13), CommitSeq(cut))
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            paired
                .vertex_at(&cx, VId(1), CommitSeq(0))
                .await
                .unwrap()
                .is_none()
        );
        let before = extent_visits(paired.stats());
        assert!(matches!(
            paired
                .vertex_property_at(&cx, VId(1), PropertyKeyId(12), CommitSeq(4))
                .await,
            Err(BufferedReadError::BeyondPublication {
                requested: CommitSeq(4),
                publication: CommitSeq(3),
            })
        ));
        assert_eq!(extent_visits(paired.stats()), before);
        drop(paired);
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn cold_edge_points_decode_only_the_selected_property_row_after_complete_admission() {
    use fgdb_types::{
        CanonicalList, CanonicalTimestamp, CollationResolver, CollationResolverError,
        NonBinaryTextBinding, ObjectId, TzdbResolver,
    };
    use std::sync::Arc;

    #[derive(Default)]
    struct Resolver(AtomicU64);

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
            self.0.fetch_add(1, Ordering::Relaxed);
            *oid == ObjectId([9; 32])
        }
        fn canonical_utc_offset_seconds(
            &self,
            oid: &ObjectId,
            zone: &str,
            instant: i128,
        ) -> Option<i32> {
            self.0.fetch_add(1, Ordering::Relaxed);
            (*oid == ObjectId([9; 32])
                && zone == "America/New_York"
                && instant == 1_735_689_600_123_456_789)
                .then_some(-18_000)
        }
    }

    run(|contexts, dir| async move {
        let commit = contexts.commit();
        let query = contexts.query();
        let resolver = Arc::new(Resolver::default());
        let store = BlockStore::open(&commit, &dir, KEY, NS)
            .await
            .unwrap()
            .with_scalar_resolver(resolver.clone());
        let timestamp = CanonicalScalar::Timestamp(
            CanonicalTimestamp::zoned(
                1_735_689_600_123_456_789,
                -18_000,
                "America/New_York",
                ObjectId([9; 32]),
                resolver.as_ref(),
            )
            .unwrap(),
        );
        let rows = vec![
            vec![(PropertyKeyId(3), timestamp.clone().into())],
            vec![(PropertyKeyId(u64::MAX), CanonicalScalar::Int(29).into())],
            vec![(
                PropertyKeyId(17),
                CanonicalPropertyValue::List(
                    CanonicalList::try_new(vec![timestamp.into()]).unwrap(),
                ),
            )],
        ];
        // Adjacency order and EId order differ, so the selected property row
        // must come from the winning block's locator rather than EId rank.
        let entries = [
            edge(u128::MAX, 7, 11, 1, None),
            edge(3, 7, 13, 1, None),
            edge(91, 7, 17, 1, None),
        ];
        let patch_bytes = encode_property_patch(&rows).unwrap();
        let patch = store
            .put_edge_property_patch(&commit, &patch_bytes)
            .await
            .unwrap();
        let block = store
            .put(
                &commit,
                &encode_block_with_properties(0, None, &entries, patch.0, &[1, 2, 3], &rows)
                    .unwrap(),
            )
            .await
            .unwrap();
        let root = PartitionRoot {
            graph: GraphId(1),
            branch: BranchId(2),
            partition: 0,
            published_at: CommitSeq(1),
            blocks: vec![BlockRef {
                block_id: block.0,
                first_seq: CommitSeq(1),
                last_seq: CommitSeq(1),
            }],
            vertex_patches: vec![],
        };
        let id = store.put_root(&commit, &root).await.unwrap();
        resolver.0.store(0, Ordering::Relaxed);
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut view = store
            .open_buffered_root(&query, id, pool.clone(), limits())
            .await
            .unwrap();
        let full_calls = resolver.0.load(Ordering::Relaxed);
        let admitted_bytes = pool.used();
        assert!(
            full_calls > 0,
            "initial admission still validates every artifact"
        );
        for selected in [1, 2, 0, 1] {
            resolver.0.store(0, Ordering::Relaxed);
            let before = extent_visits(view.stats());
            let found = view
                .edge_at(&query, entries[selected].eid, CommitSeq(1))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(found.entry, entries[selected]);
            assert_eq!(found.props, rows[selected]);
            assert_eq!(
                extent_visits(view.stats()) - before,
                2,
                "topology plus property extent"
            );
            let calls = resolver.0.load(Ordering::Relaxed);
            if selected == 1 {
                assert_eq!(
                    calls, 0,
                    "a scalar point must not decode other rows' values"
                );
            } else {
                assert!(
                    calls > 0 && calls < full_calls,
                    "only the selected artifact row is decoded"
                );
            }
        }
        // Evict the one-frame property extent, then corrupt an unselected
        // value. A later scalar-only point still authenticates the whole patch.
        drop(
            view.adjacency_at(&query, VId(7), Some(REL), false, CommitSeq(1), 3)
                .await
                .unwrap(),
        );
        let path = store.path(patch.0);
        let mut corrupted = patch_bytes;
        let last = corrupted.len() - 1;
        corrupted[last] ^= 1;
        std::fs::write(path, corrupted).unwrap();
        assert!(matches!(
            view.edge_at(&query, EId(3), CommitSeq(1)).await,
            Err(BufferedReadError::Buffer(BufferError::ChecksumMismatch))
        ));
        assert_eq!(
            pool.used(),
            admitted_bytes,
            "the old one-frame extent was evicted; failed load and result charges are refunded"
        );
        drop(view);
        assert_eq!(pool.used(), 0);
        assert!(
            store
                .open_buffered_root(&query, id, pool.clone(), limits())
                .await
                .is_err()
        );
        assert_eq!(
            pool.used(),
            0,
            "initial admission also refuses the corruption"
        );
    });
}

#[test]
fn cold_adjacency_routes_by_direction_and_relation_without_property_payloads() {
    run(|contexts, dir| async move {
        let (store, id) = routed_fixture(&contexts, &dir).await;
        let cx = contexts.query();
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut view = store
            .open_buffered_root(&cx, id, pool.clone(), limits())
            .await
            .unwrap();
        for (endpoint, relation, incoming, cut, expected, visits) in [
            (
                1,
                Some(REL),
                false,
                1,
                vec![
                    edge(90, 1, 2, 1, Some(3)),
                    edge(20, 1, 3, 1, Some(3)),
                    edge(80, 1, 5, 1, None),
                ],
                2,
            ),
            (
                1,
                Some(REL),
                false,
                3,
                vec![
                    edge(90, 1, 2, 3, None),
                    edge(91, 1, 2, 3, None),
                    edge(80, 1, 5, 1, None),
                ],
                2,
            ),
            (
                2,
                None,
                true,
                3,
                vec![
                    edge(90, 1, 2, 3, None),
                    edge(91, 1, 2, 3, None),
                    AdjacencyEntry {
                        relation: RelationId(9),
                        ..edge(4, 1, 2, 2, None)
                    },
                ],
                3,
            ),
            (
                1,
                Some(RelationId(9)),
                false,
                3,
                vec![AdjacencyEntry {
                    relation: RelationId(9),
                    ..edge(4, 1, 2, 2, None)
                }],
                1,
            ),
            // A destination interval can contain holes. Native matching still
            // decides membership after its conservative route has been read.
            (4, Some(REL), true, 3, vec![], 1),
            (u128::MAX, None, true, 3, vec![], 0),
            (1, Some(RelationId(99)), false, 3, vec![], 0),
            (1, None, false, 0, vec![], 0),
        ] {
            let before = extent_visits(view.stats());
            let found = view
                .adjacency_at(&cx, VId(endpoint), relation, incoming, CommitSeq(cut), 32)
                .await
                .unwrap();
            assert_eq!(found.as_ref(), &expected);
            assert_eq!(extent_visits(view.stats()) - before, visits);
        }
        // Retired identities count toward admission even though the final
        // page contains only three live rows at the selected cut.
        assert!(matches!(
            view.adjacency_at(&cx, VId(1), Some(REL), false, CommitSeq(3), 3)
                .await,
            Err(BufferedReadError::Limit {
                resource: "buffered adjacency identities",
                ..
            })
        ));
        drop(view);
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn pruned_payloads_remain_mandatory_at_open_and_authenticate_when_requested() {
    run(|contexts, dir| async move {
        let (store, id) = routed_fixture(&contexts, &dir).await;
        let cx = contexts.query();
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut view = store
            .open_buffered_root(&cx, id, pool.clone(), limits())
            .await
            .unwrap();
        for vertex_payload in [false, true] {
            let object = if vertex_payload {
                view.root().vertex_patches[1].patch_id
            } else {
                view.root().blocks[1].block_id
            };
            let path = store.path(object);
            let original = std::fs::read(&path).unwrap();
            let mut corrupt = original.clone();
            let last = corrupt.len() - 1;
            corrupt[last] ^= 1;
            std::fs::write(&path, corrupt).unwrap();
            // An admitted range excludes this unrelated payload. Neither
            // point lookup nor adjacency needs to refault its bytes.
            let before = extent_visits(view.stats());
            let found = view
                .edge_at(&cx, EId(90), CommitSeq(3))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                found.props,
                vec![(
                    PropertyKeyId(11),
                    CanonicalPropertyValue::Scalar(CanonicalScalar::Int(901))
                )]
            );
            assert_eq!(extent_visits(view.stats()) - before, 3);
            drop(found);
            let found = view
                .vertex_at(&cx, VId(1), CommitSeq(3))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(found.as_ref(), &vertex(3, None, 13));
            drop(found);
            let found = view
                .adjacency_at(&cx, VId(1), Some(REL), false, CommitSeq(3), 4)
                .await
                .unwrap();
            assert_eq!(
                found.as_ref(),
                &vec![
                    edge(90, 1, 2, 3, None),
                    edge(91, 1, 2, 3, None),
                    edge(80, 1, 5, 1, None)
                ]
            );
            drop(found);
            let requested = if vertex_payload {
                view.vertex_at(&cx, VId(100), CommitSeq(3))
                    .await
                    .map(|_| ())
            } else {
                view.edge_at(&cx, EId(1000), CommitSeq(3)).await.map(|_| ())
            };
            assert!(matches!(
                requested,
                Err(BufferedReadError::Buffer(BufferError::ChecksumMismatch))
            ));
            let before_open = pool.used();
            assert!(
                matches!(
                    store
                        .open_buffered_root(&cx, id, pool.clone(), limits())
                        .await,
                    Err(BufferedReadError::Store(_))
                ),
                "new admission must authenticate even an unrelated object"
            );
            assert_eq!(
                pool.used(),
                before_open,
                "failed admission refunds its entire reservation"
            );
            std::fs::write(&path, original).unwrap();
        }
        drop(view);
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn cold_topology_and_propertyless_points_do_not_refault_an_unneeded_property_patch() {
    run(|contexts, dir| async move {
        let (store, id) = routed_fixture(&contexts, &dir).await;
        let cx = contexts.query();
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut view = store
            .open_buffered_root(&cx, id, pool.clone(), limits())
            .await
            .unwrap();
        let block = view.root().blocks.last().unwrap().block_id;
        let bytes = std::fs::read(store.path(block)).unwrap();
        let (_, patch) = fgdb_strata::decode_block_with_properties(&bytes).unwrap();
        let patch = patch.unwrap().0;
        let path = store.path(patch);
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        let before = extent_visits(view.stats());
        let found = view
            .adjacency_at(&cx, VId(1), Some(REL), false, CommitSeq(3), 4)
            .await
            .unwrap();
        assert_eq!(
            found.as_ref(),
            &vec![
                edge(90, 1, 2, 3, None),
                edge(91, 1, 2, 3, None),
                edge(80, 1, 5, 1, None)
            ]
        );
        assert_eq!(extent_visits(view.stats()) - before, 2);
        drop(found);
        let found = view
            .edge_at(&cx, EId(20), CommitSeq(1))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.entry, edge(20, 1, 3, 1, Some(3)));
        assert!(found.props.is_empty());
        drop(found);
        assert!(
            view.edge_at(&cx, EId(20), CommitSeq(3))
                .await
                .unwrap()
                .is_none()
        );
        // E80's winning value is in the original block's patch, even though
        // the newer block's conservative EId interval also contains E80.
        let found = view
            .edge_at(&cx, EId(80), CommitSeq(3))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            found.props,
            vec![(
                PropertyKeyId(11),
                CanonicalPropertyValue::Scalar(CanonicalScalar::Int(800))
            )]
        );
        drop(found);
        for cut in [1, 3] {
            assert!(
                matches!(
                    view.edge_at(&cx, EId(90), CommitSeq(cut)).await,
                    Err(BufferedReadError::Buffer(BufferError::ChecksumMismatch))
                ),
                "a selected property is always authenticated, including a retired restatement"
            );
        }
        assert!(matches!(
            store
                .open_buffered_root(&cx, id, pool.clone(), limits())
                .await,
            Err(BufferedReadError::Store(_))
        ));
        drop(view);
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn cold_selective_reads_refuse_unfunded_decode_and_result_storage_before_io() {
    run(|contexts, dir| async move {
        let (store, id) = routed_fixture(&contexts, &dir).await;
        let cx = contexts.query();
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut view = store
            .open_buffered_root(&cx, id, pool.clone(), limits())
            .await
            .unwrap();
        // One point result fits, but retaining it while decoding its source
        // does not. A larger bounded adjacency answer also refuses up front.
        let held = pool.reserve(&cx, pool.available() - 1536 * 1024).unwrap();
        let baseline = pool.used();
        for kind in 0..3 {
            let refusal = match kind {
                0 => view.vertex_at(&cx, VId(1), CommitSeq(3)).await.map(|_| ()),
                1 => view.edge_at(&cx, EId(90), CommitSeq(3)).await.map(|_| ()),
                _ => view
                    .adjacency_at(&cx, VId(1), Some(REL), false, CommitSeq(3), 4096)
                    .await
                    .map(|_| ()),
            };
            assert!(matches!(
                refusal,
                Err(BufferedReadError::Buffer(BufferError::Memory(
                    MemoryError::ResourceExhausted { .. }
                )))
            ));
            assert_eq!(extent_visits(view.stats()), 0);
            assert_eq!(pool.used(), baseline);
        }
        drop(held);
        let found = view
            .edge_at(&cx, EId(90), CommitSeq(3))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.entry, edge(90, 1, 2, 3, None));
        assert_eq!(
            found.props,
            vec![(
                PropertyKeyId(11),
                CanonicalPropertyValue::Scalar(CanonicalScalar::Int(901))
            )]
        );
        drop(found);
        drop(view);
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn cold_history_points_and_reverse_adjacency_survive_one_frame_refaults() {
    run(|contexts, dir| async move {
        let (store, id) = fixture(&contexts, &dir).await;
        let cx = contexts.query();
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut view = store
            .open_buffered_root(&cx, id, pool.clone(), limits())
            .await
            .unwrap();
        assert_eq!(view.root_id(), id);
        assert_eq!(
            view.stats().misses,
            0,
            "admission did not retain payload frames"
        );
        let baseline = pool.used();
        for cut in [1, 3, 2, 3] {
            let row = view
                .vertex_at(&cx, VId(1), CommitSeq(cut))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                row.as_ref(),
                &vertex(
                    if cut < 3 { 1 } else { 3 },
                    if cut < 3 { Some(3) } else { None },
                    if cut < 3 { 10 } else { 30 }
                )
            );
            drop(row);
            let found = view
                .edge_at(&cx, EId(1), CommitSeq(cut))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                found.entry,
                edge(
                    1,
                    1,
                    2,
                    if cut < 3 { 1 } else { 3 },
                    if cut < 3 { Some(3) } else { None }
                )
            );
            assert_eq!(
                found.props,
                if cut < 3 {
                    vec![]
                } else {
                    vec![(
                        PropertyKeyId(11),
                        CanonicalPropertyValue::Scalar(CanonicalScalar::Int(33)),
                    )]
                }
            );
        }
        let found = view
            .adjacency_at(&cx, VId(2), None, true, CommitSeq(3), 2)
            .await
            .unwrap();
        assert_eq!(
            found.as_ref(),
            &vec![edge(1, 1, 2, 3, None), edge(2, 3, 2, 2, None)]
        );
        drop(found);
        assert!(view.stats().evictions > 0);
        assert!(view.stats().misses > 1);
        assert!(
            pool.used() < baseline + 128 * 1024,
            "only one small resident extent remains"
        );
        let held = view
            .vertex_at(&cx, VId(1), CommitSeq(3))
            .await
            .unwrap()
            .unwrap();
        drop(view);
        assert!(
            pool.used() > 0,
            "answer owns its charge independently of the view"
        );
        drop(held);
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn vertex_scan_merges_history_in_identity_order_and_reports_invisible_candidates() {
    run(|contexts, dir| async move {
        let (store, id) = vertex_scan_fixture(&contexts, &dir).await;
        let cx = contexts.query();
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut view = store
            .open_buffered_root(&cx, id, pool.clone(), limits())
            .await
            .unwrap();
        let baseline = pool.used();
        let expected = [
            vec![],
            vec![scan_vertex(1, 1, Some(3), 10)],
            vec![
                scan_vertex(1, 1, Some(3), 10),
                scan_vertex(2, 2, None, 20),
                scan_vertex(3, 2, Some(4), 30),
            ],
            vec![
                scan_vertex(1, 3, Some(5), 11),
                scan_vertex(2, 2, None, 20),
                scan_vertex(3, 2, Some(4), 30),
            ],
            vec![
                scan_vertex(1, 3, Some(5), 11),
                scan_vertex(2, 2, None, 20),
                scan_vertex(5, 4, None, 50),
            ],
            vec![
                scan_vertex(1, 5, None, 12),
                scan_vertex(2, 2, None, 20),
                scan_vertex(4, 5, None, 40),
                scan_vertex(5, 4, None, 50),
            ],
        ];
        for (cut, expected) in expected.into_iter().enumerate() {
            let mut scan = view.vertex_scan(&cx, CommitSeq(cut as u64)).unwrap();
            assert_eq!(scan.snapshot_seq(), CommitSeq(cut as u64));
            assert_eq!(scan.work_used(), 0, "construction does not visit history");
            let mut events = 0usize;
            let mut admitted = Vec::new();
            let mut observe = |event| {
                match event {
                    BufferedScanEvent::Work => events += 1,
                    BufferedScanEvent::Identity(vid) => admitted.push(vid),
                }
                Ok::<(), core::convert::Infallible>(())
            };
            let mut identities = Vec::new();
            let mut visible = Vec::new();
            while let Some(candidate) = scan.next_candidate_with(&cx, &mut observe).await.unwrap() {
                identities.push(candidate.vid);
                if let Some(row) = candidate.row {
                    visible.push(row.as_ref().clone());
                }
            }
            assert_eq!(identities, [VId(1), VId(2), VId(3), VId(4), VId(5)]);
            assert_eq!(admitted, identities, "exactly one admission per identity");
            assert_eq!(visible, expected, "historical cut {cut}");
            assert!(events > identities.len());
            assert_eq!(scan.work_used(), events);
            assert!(events <= 3 + 10 * (256 + 2));
            drop(scan);
            assert_eq!(
                pool.used(),
                baseline,
                "scan misses leave no resident frames"
            );
        }
        assert!(view.stats().bypasses > 0);
        assert_eq!(view.stats().evictions, 0);
        drop(view);
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn vertex_scan_is_lazy_and_does_not_rescan_every_patch_for_every_identity() {
    run(|contexts, dir| async move {
        let commit = contexts.commit();
        let cx = contexts.query();
        let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
        let mut patches = Vec::new();
        let count = 32usize;
        for index in 1..=count {
            let patch = store
                .put_patch(
                    &commit,
                    &encode_patch(&[scan_vertex(index as u128, 1, None, index as i64)]).unwrap(),
                )
                .await
                .unwrap();
            patches.push(PatchRef {
                patch_id: patch.0,
                first_seq: CommitSeq(1),
                last_seq: CommitSeq(1),
            });
        }
        let id = store
            .put_root(
                &commit,
                &PartitionRoot {
                    graph: GraphId(1),
                    branch: BranchId(2),
                    partition: 0,
                    published_at: CommitSeq(1),
                    blocks: vec![],
                    vertex_patches: patches,
                },
            )
            .await
            .unwrap();
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut bounded = limits();
        // Authenticate one object and row per patch, then build the directory.
        // Each cursor row needs four source events (head, history, decode
        // object, decode row) and four affine-retention events (owner,
        // property vector, scalar heap, final split). None may be skipped.
        let scan_work = count * (4 + 4);
        let (_, directory_work) = patch_directory_overhead(count);
        bounded.max_work = 2 * count + directory_work;
        let mut view = store
            .open_buffered_root(&cx, id, pool.clone(), bounded)
            .await
            .unwrap();
        let baseline = pool.used();
        drop(view.vertex_scan(&cx, CommitSeq(1)).unwrap());
        assert_eq!(view.stats().misses, 0);
        assert_eq!(pool.used(), baseline);
        let mut scan = view.vertex_scan(&cx, CommitSeq(1)).unwrap();
        let held = scan.next(&cx).await.unwrap().unwrap();
        assert_eq!(held.vid, VId(1));
        for index in 2..=count {
            let row = scan.next(&cx).await.unwrap().unwrap();
            assert_eq!(
                row.as_ref(),
                &scan_vertex(index as u128, 1, None, index as i64)
            );
        }
        assert!(scan.next(&cx).await.unwrap().is_none());
        assert_eq!(scan.work_used(), scan_work);
        drop(scan);
        assert_eq!(view.stats().misses, count as u64);
        assert_eq!(view.stats().bypasses, count as u64);
        drop(view);
        assert_eq!(pool.used(), held.charged_bytes());
        drop(held);
        assert_eq!(pool.used(), 0);

        let mut view = store
            .open_buffered_root(&cx, id, pool.clone(), bounded)
            .await
            .unwrap();
        let mut scan = view.vertex_scan(&cx, CommitSeq(1)).unwrap();
        // The hosted-query control applies a tighter cursor allowance without
        // lowering the already completed constructor's directory allowance.
        let scan_limit = scan_work - 1;
        let mut admitted_work = 0usize;
        let mut observe = |event| {
            if event == BufferedScanEvent::Work {
                let requested = admitted_work + 1;
                if requested > scan_limit {
                    return Err((requested, scan_limit));
                }
                admitted_work = requested;
            }
            Ok(())
        };
        for index in 1..count {
            let candidate = scan
                .next_candidate_with(&cx, &mut observe)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(candidate.vid, VId(index as u128));
            assert!(candidate.row.is_some());
        }
        assert!(matches!(
            scan.next_candidate_with(&cx, &mut observe).await,
            Err(BufferedScanError::Control((requested, limit)))
                if requested == scan_work && limit == scan_limit
        ));
        assert_eq!(admitted_work, scan_limit);
        assert_eq!(scan.work_used(), scan_limit);
        assert!(
            scan.next(&cx).await.unwrap().is_none(),
            "a work error fuses the cursor"
        );
        drop(scan);
        drop(view);
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn vertex_scan_control_failure_at_every_source_event_fuses_and_refunds() {
    run(|contexts, dir| async move {
        let (store, id) = vertex_scan_fixture(&contexts, &dir).await;
        let cx = contexts.query();
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut view = store
            .open_buffered_root(&cx, id, pool.clone(), limits())
            .await
            .unwrap();
        let baseline = pool.used();
        let total = {
            let mut scan = view.vertex_scan(&cx, CommitSeq(5)).unwrap();
            while scan.next(&cx).await.unwrap().is_some() {}
            scan.work_used()
        };
        for fail_at in 0..total {
            let mut scan = view.vertex_scan(&cx, CommitSeq(5)).unwrap();
            let mut observed = 0usize;
            let mut observe = |event| {
                if event == BufferedScanEvent::Work {
                    if observed == fail_at {
                        return Err(fail_at);
                    }
                    observed += 1;
                }
                Ok(())
            };
            loop {
                match scan.next_candidate_with(&cx, &mut observe).await {
                    Ok(Some(_)) => {}
                    Err(BufferedScanError::Control(at)) => {
                        assert_eq!(at, fail_at);
                        break;
                    }
                    other => panic!("expected control failure at {fail_at}, got {other:?}"),
                }
            }
            assert_eq!(scan.work_used(), fail_at);
            assert!(
                scan.next_candidate_with(&cx, &mut observe)
                    .await
                    .unwrap()
                    .is_none()
            );
            drop(scan);
            assert_eq!(pool.used(), baseline, "failed source event {fail_at}");
        }
        drop(view);
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn vertex_scan_heap_admission_and_corrupt_refault_never_expose_a_partial_winner() {
    run(|contexts, dir| async move {
        let (store, id) = vertex_scan_fixture(&contexts, &dir).await;
        let cx = contexts.query();
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut view = store
            .open_buffered_root(&cx, id, pool.clone(), limits())
            .await
            .unwrap();
        let baseline = pool.used();
        let held = pool.reserve(&cx, pool.available() - 100).unwrap();
        assert!(matches!(
            view.vertex_scan(&cx, CommitSeq(5)),
            Err(BufferedReadError::Buffer(BufferError::Memory(
                MemoryError::ResourceExhausted { .. }
            )))
        ));
        assert_eq!(view.stats().misses, 0);
        drop(held);
        assert_eq!(pool.used(), baseline);
        let mut scan = view.vertex_scan(&cx, CommitSeq(5)).unwrap();
        let mut observe = |event| match event {
            BufferedScanEvent::Work => Ok(()),
            BufferedScanEvent::Identity(vid) => {
                assert_eq!(vid, VId(1));
                Err(7u8)
            }
        };
        assert!(matches!(
            scan.next_candidate_with(&cx, &mut observe).await,
            Err(BufferedScanError::Control(7))
        ));
        assert_eq!(scan.work_used(), 3, "only authenticated heads were visited");
        assert!(scan.next(&cx).await.unwrap().is_none());
        drop(scan);
        assert_eq!(
            view.stats().misses,
            0,
            "identity admission precedes all payload reads"
        );
        assert_eq!(pool.used(), baseline);
        assert!(matches!(
            view.vertex_scan(&cx, CommitSeq(6)),
            Err(BufferedReadError::BeyondPublication { .. })
        ));
        let path = store.path(view.root().vertex_patches[1].patch_id);
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(path, bytes).unwrap();
        let mut scan = view.vertex_scan(&cx, CommitSeq(5)).unwrap();
        assert!(matches!(
            scan.next(&cx).await,
            Err(BufferedReadError::Buffer(BufferError::ChecksumMismatch))
        ));
        assert!(scan.next(&cx).await.unwrap().is_none());
        drop(scan);
        assert_eq!(
            pool.used(),
            baseline,
            "even the first patch's candidate was released"
        );
        drop(view);
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn admission_memory_history_and_result_limits_never_return_a_partial_source() {
    run(|contexts, dir| async move {
        let (store, id) = fixture(&contexts, &dir).await;
        let cx = contexts.query();
        let too_small = MemoryPool::new(1, 0).unwrap();
        assert!(matches!(
            store
                .open_buffered_root(&cx, id, too_small.clone(), limits())
                .await,
            Err(BufferedReadError::Memory(_))
        ));
        assert_eq!(too_small.used(), 0);
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut small = limits();
        small.max_blocks = 2;
        assert!(
            matches!(store.open_buffered_root(&cx, id, pool.clone(), small).await,
            Err(BufferedReadError::Store(error)) if matches!(*error, StoreError::RootReferenceLimit { .. }))
        );
        assert_eq!(pool.used(), 0);
        small = limits();
        small.max_source_bytes = 1;
        assert!(matches!(
            store.open_buffered_root(&cx, id, pool.clone(), small).await,
            Err(BufferedReadError::Limit { .. })
        ));
        assert_eq!(pool.used(), 0);
        small = limits();
        small.max_work = 1;
        assert!(matches!(
            store.open_buffered_root(&cx, id, pool.clone(), small).await,
            Err(BufferedReadError::Limit { .. })
        ));
        assert_eq!(pool.used(), 0);
        let mut view = store
            .open_buffered_root(&cx, id, pool.clone(), limits())
            .await
            .unwrap();
        assert!(matches!(
            view.adjacency_at(&cx, VId(2), None, true, CommitSeq(3), 1)
                .await,
            Err(BufferedReadError::Limit {
                resource: "buffered adjacency identities",
                ..
            })
        ));
        assert!(matches!(
            view.vertex_at(&cx, VId(1), CommitSeq(4)).await,
            Err(BufferedReadError::BeyondPublication { .. })
        ));
        assert!(
            view.edge_at(&cx, EId(99), CommitSeq(3))
                .await
                .unwrap()
                .is_none()
        );
        drop(view);
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn corrupt_cold_refault_is_rejected_and_refunds_the_pending_frame() {
    run(|contexts, dir| async move {
        let (store, id) = fixture(&contexts, &dir).await;
        let cx = contexts.query();
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut view = store
            .open_buffered_root(&cx, id, pool.clone(), limits())
            .await
            .unwrap();
        let block = view.root().blocks[0].block_id;
        // The corruption is fixture injection, never a database write path.
        let path = store.path(block);
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        let before = pool.used();
        assert!(matches!(
            view.edge_at(&cx, EId(1), CommitSeq(3)).await,
            Err(BufferedReadError::Buffer(BufferError::ChecksumMismatch))
        ));
        assert_eq!(pool.used(), before);
        drop(view);
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn propertied_durable_source_can_exceed_the_shared_resident_ceiling() {
    // Each property patch must fit the store's per-object ceiling (16 KiB):
    // a 15,000-byte payload encodes to a 16,911-byte patch the store refuses.
    // A 14,000-byte payload encodes to about 15,786 bytes, so 240 patches
    // (about 3.79 MB) still exceed the 3.5 MiB shared ceiling.
    const PAYLOAD: usize = 14_000;
    run(|contexts, dir| async move {
        let commit = contexts.commit();
        let query = contexts.query();
        let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
        let mut blocks = Vec::new();
        let mut source_bytes = 0usize;
        // Distinct payload identities prevent content-addressed deduplication
        // from making this merely a small object referenced many times.
        for index in 0..240u128 {
            let mut payload = vec![0x55; PAYLOAD];
            payload[..16].copy_from_slice(&index.to_le_bytes());
            let rows = vec![vec![(
                PropertyKeyId(11),
                CanonicalPropertyValue::Scalar(CanonicalScalar::bytes(payload).unwrap()),
            )]];
            let property_bytes = encode_property_patch(&rows).unwrap();
            let property = store
                .put_edge_property_patch(&commit, &property_bytes)
                .await
                .unwrap();
            let bytes = encode_block_with_properties(
                0,
                None,
                &[edge(index + 1, index + 1, 999, 1, None)],
                property.0,
                &[1],
                &rows,
            )
            .unwrap();
            source_bytes += property_bytes.len() + bytes.len();
            let block = store.put(&commit, &bytes).await.unwrap();
            blocks.push(BlockRef {
                block_id: block.0,
                first_seq: CommitSeq(1),
                last_seq: CommitSeq(1),
            });
        }
        let root = PartitionRoot {
            graph: GraphId(1),
            branch: BranchId(2),
            partition: 0,
            published_at: CommitSeq(1),
            blocks,
            vertex_patches: vec![],
        };
        let id = store.put_root(&commit, &root).await.unwrap();
        // The V6 root carries a 205-byte descriptor beside each 48-byte block
        // reference, so its 240 blocks need the 64 KiB root ceiling. Preserve
        // this 3.5 MiB source-pool witness below the durable payload size:
        // admission still reserves the full opening allowance, while later
        // propertied reads retain actual metadata plus their result and object
        // workspaces.
        let cap = 3 * 1024 * 1024 + 512 * 1024;
        assert!(source_bytes > cap);
        let pool = MemoryPool::new(cap, 0).unwrap();
        let mut bounded = limits();
        bounded.max_root_bytes = 64 * 1024;
        bounded.max_source_bytes = source_bytes;
        bounded.max_blocks = 240;
        // Work is not under test: open also builds the charged descriptor
        // directory (68bf6b14), measured at 11,778 units for 240 blocks.
        bounded.max_work = 240 * 64;
        let mut view = store
            .open_buffered_root(&query, id, pool.clone(), bounded)
            .await
            .unwrap();
        for eid in [1, 240, 1] {
            let found = view
                .edge_at(&query, EId(eid), CommitSeq(1))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(found.entry, edge(eid, eid, 999, 1, None));
            let mut expected = vec![0x55; PAYLOAD];
            expected[..16].copy_from_slice(&(eid - 1).to_le_bytes());
            assert_eq!(
                found.props,
                vec![(
                    PropertyKeyId(11),
                    CanonicalPropertyValue::Scalar(CanonicalScalar::bytes(expected).unwrap())
                )]
            );
            assert!(pool.used() <= cap);
        }
        assert!(view.stats().evictions > 0);
        drop(view);
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn a_keyed_root_cannot_bypass_cross_object_identity_history() {
    run(|contexts, dir| async move {
        let commit = contexts.commit();
        let query = contexts.query();
        let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
        let first = store
            .put(
                &commit,
                &encode_block(0, None, &[edge(9, 1, 2, 1, None)]).unwrap(),
            )
            .await
            .unwrap();
        let alias = store
            .put(
                &commit,
                &encode_block(0, None, &[edge(9, 3, 4, 1, None)]).unwrap(),
            )
            .await
            .unwrap();
        let old = store
            .put_patch(&commit, &encode_patch(&[vertex(1, None, 10)]).unwrap())
            .await
            .unwrap();
        let changed = store
            .put_patch(&commit, &encode_patch(&[vertex(1, None, 99)]).unwrap())
            .await
            .unwrap();
        for edge_conflict in [true, false] {
            let root = PartitionRoot {
                graph: GraphId(1),
                branch: BranchId(2),
                partition: 0,
                published_at: CommitSeq(1),
                blocks: if edge_conflict {
                    [first, alias]
                        .into_iter()
                        .map(|id| BlockRef {
                            block_id: id.0,
                            first_seq: CommitSeq(1),
                            last_seq: CommitSeq(1),
                        })
                        .collect()
                } else {
                    vec![]
                },
                vertex_patches: if edge_conflict {
                    vec![]
                } else {
                    [old, changed]
                        .into_iter()
                        .map(|id| PatchRef {
                            patch_id: id.0,
                            first_seq: CommitSeq(1),
                            last_seq: CommitSeq(1),
                        })
                        .collect()
                },
            };
            // Bypass publication in the fixture to prove open itself enforces
            // history. Both objects and the root have valid keyed identities.
            let bytes = fgdb_strata::root::encode_root(&root).unwrap();
            let id = fgdb_strata::root::root_id(&KEY, NS, &bytes);
            std::fs::write(store.path(id), bytes).unwrap();
            let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
            let result = store
                .open_buffered_root(&query, PartitionRootVersion(id), pool.clone(), limits())
                .await;
            let error = match result {
                Err(error) => error,
                Ok(_) => panic!("conflicting keyed history must refuse"),
            };
            if edge_conflict {
                assert!(matches!(&error, BufferedReadError::Store(error)
                    if matches!(**error, StoreError::MalformedRoot(fgdb_strata::root::RootError::EdgeIdentityMismatch { .. }))));
            } else {
                assert!(matches!(
                    &error,
                    BufferedReadError::VertexHistoryConflict { vid: VId(1) }
                ));
            }
            assert_eq!(pool.used(), 0);
            // The compact error can outlive the reader without holding graph
            // payloads whose reservations have already been refunded.
            drop(error);
        }
    });
}

#[test]
fn cold_edge_and_vertex_history_reuse_the_same_admission_budget() {
    run(|contexts, dir| async move {
        let commit = contexts.commit();
        let query = contexts.query();
        let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
        let at = CommitSeq(1);
        for interleaved in [false, true] {
            let mut root = PartitionRoot {
                graph: GraphId(1),
                branch: BranchId(2),
                partition: 0,
                published_at: at,
                blocks: Vec::new(),
                vertex_patches: Vec::new(),
            };
            for source in 0..4 {
                // Preserve the original contiguous populations, and interleave
                // the same number of distinct IDs to make every range overlap.
                let ids = (0..96).map(|offset| {
                    if interleaved {
                        4 * offset + source
                    } else {
                        96 * source + offset
                    }
                });
                let edges: Vec<_> = ids
                    .clone()
                    .map(|id| edge(id, source, id, 1, None))
                    .collect();
                let vertices: Vec<_> = ids.map(|id| scan_vertex(id, 1, None, 7)).collect();
                let block = store
                    .put(&commit, &encode_block(0, None, &edges).unwrap())
                    .await
                    .unwrap();
                let patch = store
                    .put_patch(&commit, &encode_patch(&vertices).unwrap())
                    .await
                    .unwrap();
                root.blocks.push(BlockRef {
                    block_id: block.0,
                    first_seq: at,
                    last_seq: at,
                });
                root.vertex_patches.push(PatchRef {
                    patch_id: patch.0,
                    first_seq: at,
                    last_seq: at,
                });
            }
            let id = store.put_root(&commit, &root).await.unwrap();
            let read = BufferedReadLimits {
                max_source_bytes: 256 * 1024,
                max_work: 16_384,
                ..limits()
            };
            // One object workspace and either 384-entry validation history fit.
            // Keeping the completed edge history throughout the vertex walk does
            // not. Only the overlapping populations need that global history.
            let pool = MemoryPool::new(1_400_000, 0).unwrap();
            let view = store
                .open_buffered_root(&query, id, pool.clone(), read)
                .await
                .unwrap();
            assert_eq!(view.root(), &root);
            drop(view);
            assert_eq!(pool.used(), 0);
            let small = MemoryPool::new(1_200_000, 0).unwrap();
            let opened = store
                .open_buffered_root_with_history_policy(
                    &query,
                    id,
                    small.clone(),
                    read,
                    BufferedHistoryCounts::Disabled,
                )
                .await;
            if interleaved {
                assert!(matches!(
                    opened,
                    Err(BufferedReadError::Memory(
                        MemoryError::ResourceExhausted { .. }
                    ))
                ));
            } else {
                let view = opened.expect("disjoint histories fit within the tighter pool");
                assert_eq!(view.root(), &root);
                drop(view);
            }
            assert_eq!(small.used(), 0);
            // Automatic can also handle the interleaved population by
            // replacing the failed global map with exact range replays.
            let view = store
                .open_buffered_root(&query, id, small.clone(), read)
                .await
                .unwrap();
            assert_eq!(view.root(), &root);
            drop(view);
            assert_eq!(small.used(), 0);

            // With only vertex patches, a single locator/lifecycle entry per
            // version fits between the old two-map bound and the object workspace.
            root.blocks.clear();
            let vertices = store.put_root(&commit, &root).await.unwrap();
            let pool = MemoryPool::new(1_270_000, 0).unwrap();
            let view = store
                .open_buffered_root(&query, vertices, pool.clone(), read)
                .await
                .unwrap();
            assert_eq!(view.root(), &root);
            drop(view);
            assert_eq!(pool.used(), 0);
            let small = MemoryPool::new(1_190_000, 0).unwrap();
            let opened = store
                .open_buffered_root_with_history_policy(
                    &query,
                    vertices,
                    small.clone(),
                    read,
                    BufferedHistoryCounts::Disabled,
                )
                .await;
            if interleaved {
                assert!(matches!(
                    opened,
                    Err(BufferedReadError::Memory(
                        MemoryError::ResourceExhausted { .. }
                    ))
                ));
            } else {
                let view = opened.expect("disjoint histories fit within the tighter pool");
                assert_eq!(view.root(), &root);
                drop(view);
            }
            assert_eq!(small.used(), 0);
            let view = store
                .open_buffered_root(&query, vertices, small.clone(), read)
                .await
                .unwrap();
            assert_eq!(view.root(), &root);
            drop(view);
            assert_eq!(small.used(), 0);

            if interleaved {
                // The first three overlapping patches already overflow this
                // pool. A forged final fence claims disjointness after that
                // failure. Authenticate every descriptor before any replay is
                // allowed to skip an identity range.
                let mut bytes = store.get_root_bytes(&commit, vertices).await.unwrap();
                const MEMBERSHIP: usize = 94 + 4 * 48;
                const PATCHES: usize = MEMBERSHIP + 32;
                const LAST: usize = PATCHES + 3 * 80;
                assert_eq!(bytes.len(), PATCHES + 4 * 80);
                bytes[LAST + 40..LAST + 56].copy_from_slice(&10_000u128.to_be_bytes());
                bytes[LAST + 64..LAST + 80].copy_from_slice(&10_000u128.to_be_bytes());
                let mut digest = fgdb_crypto::Hasher::new();
                digest.update(b"fgdb.strata.root-logical-digest.v6");
                digest.update(&bytes[MEMBERSHIP..PATCHES]);
                digest.update(&bytes[PATCHES..]);
                bytes[62..94].copy_from_slice(&digest.finalize().0);
                assert!(fgdb_strata::root::decode_root_frame(&bytes).is_ok());
                let forged = PartitionRootVersion(fgdb_strata::root::root_id(&KEY, NS, &bytes));
                std::fs::write(store.path(forged.0), bytes).unwrap();
                let error = store
                    .open_buffered_root(&query, forged, small.clone(), read)
                    .await
                    .err()
                    .expect("a late descriptor lie cannot authorize history replay");
                assert!(
                    matches!(&error, BufferedReadError::Store(error)
                    if matches!(**error, StoreError::MalformedRoot(
                        fgdb_strata::root::RootError::InvalidDescriptor
                    ))),
                    "{error:?}"
                );
                assert_eq!(small.used(), 0);
            }
        }
    });
}

#[test]
fn recomputed_v6_identity_cannot_turn_false_descriptors_into_admission() {
    run(|contexts, dir| async move {
        let commit = contexts.commit();
        let query = contexts.query();
        let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
        let block = store
            .put(
                &commit,
                &encode_block(0, None, &[edge(9, 1, 2, 1, None)]).unwrap(),
            )
            .await
            .unwrap();
        let patch = store
            .put_patch(
                &commit,
                &encode_patch(&[scan_vertex(1, 1, None, 10), scan_vertex(2, 1, None, 20)]).unwrap(),
            )
            .await
            .unwrap();
        let root = PartitionRoot {
            graph: GraphId(1),
            branch: BranchId(2),
            partition: 0,
            published_at: CommitSeq(1),
            blocks: vec![BlockRef {
                block_id: block.0,
                first_seq: CommitSeq(1),
                last_seq: CommitSeq(1),
            }],
            vertex_patches: vec![PatchRef {
                patch_id: patch.0,
                first_seq: CommitSeq(1),
                last_seq: CommitSeq(1),
            }],
        };
        let id = store.put_root(&commit, &root).await.unwrap();
        let genuine = store.get_root_bytes(&commit, id).await.unwrap();
        let admission = store.reopen_sealed(&commit, id).await.unwrap().admission;
        let receipts = fgdb_strata::store::PublishReceipts::for_published_root(admission);
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        drop(
            store
                .open_buffered_root(&query, id, pool.clone(), limits())
                .await
                .unwrap(),
        );
        assert_eq!(pool.used(), 0);

        // Exact V6 wire layout for one block and one patch: V5 membership,
        // its logical digest, then the fixed-width block and patch tails.
        const MEMBERSHIP: usize = 94 + 2 * 48;
        const BLOCK: usize = MEMBERSHIP + 32;
        const PATCH: usize = BLOCK + 205;
        assert_eq!(genuine.len(), PATCH + 80);
        type Corruption = fn(&mut Vec<u8>);
        let lies: [(&str, Corruption); 6] = [
            ("edge identity fence", |bytes| {
                bytes[BLOCK + 40..BLOCK + 56].copy_from_slice(&10u128.to_be_bytes());
                bytes[BLOCK + 64..BLOCK + 80].copy_from_slice(&10u128.to_be_bytes());
            }),
            ("edge row count", |bytes| {
                bytes[BLOCK + 36..BLOCK + 40].copy_from_slice(&2u32.to_be_bytes())
            }),
            ("edge checksum", |bytes| bytes[BLOCK + 4] ^= 1),
            ("vertex identity fence", |bytes| {
                bytes[PATCH + 40..PATCH + 56].copy_from_slice(&5u128.to_be_bytes());
                bytes[PATCH + 64..PATCH + 80].copy_from_slice(&5u128.to_be_bytes());
            }),
            ("vertex row count", |bytes| {
                bytes[PATCH + 36..PATCH + 40].copy_from_slice(&3u32.to_be_bytes())
            }),
            ("vertex checksum", |bytes| bytes[PATCH + 4] ^= 1),
        ];
        for (law, lie) in lies {
            let mut bytes = genuine.clone();
            lie(&mut bytes);
            let mut digest = fgdb_crypto::Hasher::new();
            digest.update(b"fgdb.strata.root-logical-digest.v6");
            digest.update(&bytes[MEMBERSHIP..BLOCK]);
            digest.update(&bytes[BLOCK..]);
            bytes[62..94].copy_from_slice(&digest.finalize().0);
            assert!(
                fgdb_strata::root::decode_root_frame(&bytes).is_ok(),
                "{law}: this is a well-formed, correctly digested false claim"
            );
            let forged = PartitionRootVersion(fgdb_strata::root::root_id(&KEY, NS, &bytes));
            std::fs::write(store.path(forged.0), bytes).unwrap();
            for reuse in [false, true] {
                let error = if reuse {
                    store
                        .open_buffered_root_with_receipts(
                            &query,
                            forged,
                            &receipts,
                            pool.clone(),
                            limits(),
                        )
                        .await
                        .err()
                } else {
                    store
                        .open_buffered_root(&query, forged, pool.clone(), limits())
                        .await
                        .err()
                }
                .expect("a key-valid descriptor lie must refuse");
                assert!(
                    matches!(&error, BufferedReadError::Store(error)
                    if matches!(**error, StoreError::MalformedRoot(fgdb_strata::root::RootError::InvalidDescriptor))),
                    "{law}, reuse={reuse}: {error:?}"
                );
                assert_eq!(
                    pool.used(),
                    0,
                    "{law}: failed admission releases all charges"
                );
            }
            assert!(
                matches!(
                    store.reopen_sealed(&commit, forged).await,
                    Err(StoreError::MalformedRoot(
                        fgdb_strata::root::RootError::InvalidDescriptor
                    ))
                ),
                "{law}: false persisted metadata cannot mint a RootAdmission receipt"
            );
        }
        assert!(
            store.reopen_sealed(&commit, id).await.is_ok(),
            "the genuine generation still earns complete admission"
        );
    });
}

#[test]
fn interval_point_and_endpoint_reads_preserve_publication_winners_and_future_fences() {
    run(|contexts, dir| async move {
        let commit = contexts.commit();
        let cx = contexts.query();
        let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
        let definitions = [
            vec![scan_vertex(50, 1, None, 10)],
            vec![
                scan_vertex(20, 1, None, 20),
                scan_vertex(50, 1, Some(3), 10),
                scan_vertex(70, 1, None, 70),
            ],
            vec![
                scan_vertex(0, 1, None, 0),
                scan_vertex(50, 3, None, 11),
                scan_vertex(100, 1, None, 100),
            ],
            vec![scan_vertex(50, 3, Some(5), 11)],
            vec![scan_vertex(50, 5, None, 12)],
            vec![
                scan_vertex(1, 6, None, 1),
                scan_vertex(50, 5, Some(6), 12),
                scan_vertex(u128::MAX, 6, None, 99),
            ],
            vec![scan_vertex(30, 7, None, 30), scan_vertex(60, 7, None, 60)],
        ];
        let mut patches = Vec::new();
        for rows in &definitions {
            let patch = store
                .put_patch(&commit, &encode_patch(rows).unwrap())
                .await
                .unwrap();
            patches.push(PatchRef {
                patch_id: patch.0,
                first_seq: rows.iter().map(|row| row.created_at).min().unwrap(),
                last_seq: rows
                    .iter()
                    .map(|row| row.retired_at.unwrap_or(row.created_at).max(row.created_at))
                    .max()
                    .unwrap(),
            });
        }
        let future_patch = patches.last().unwrap().patch_id;
        // A deliberately dangling late edge exercises the source's existing
        // typed endpoint failure, after the newest vertex statement retires.
        let edge_image = edge(99, 50, 50, 1, None);
        let block = store
            .put(&commit, &encode_block(0, None, &[edge_image]).unwrap())
            .await
            .unwrap();
        let id = store
            .put_root(
                &commit,
                &PartitionRoot {
                    graph: GraphId(1),
                    branch: BranchId(2),
                    partition: 0,
                    published_at: CommitSeq(7),
                    blocks: vec![BlockRef {
                        block_id: block.0,
                        first_seq: CommitSeq(1),
                        last_seq: CommitSeq(1),
                    }],
                    vertex_patches: patches,
                },
            )
            .await
            .unwrap();
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut view = store
            .open_buffered_root(&cx, id, pool.clone(), limits())
            .await
            .unwrap();
        for cut in 0..=7 {
            let expected = match cut {
                1 | 2 => Some(scan_vertex(50, 1, Some(3), 10)),
                3 | 4 => Some(scan_vertex(50, 3, Some(5), 11)),
                5 => Some(scan_vertex(50, 5, Some(6), 12)),
                _ => None,
            };
            let found = view.vertex_at(&cx, VId(50), CommitSeq(cut)).await.unwrap();
            assert_eq!(found.as_deref(), expected.as_ref(), "point cut {cut}");
            drop(found);
            assert!(
                view.vertex_at(&cx, VId(49), CommitSeq(cut))
                    .await
                    .unwrap()
                    .is_none(),
                "an interval hit is not a vertex: cut {cut}"
            );
            let extreme = view
                .vertex_at(&cx, VId(u128::MAX), CommitSeq(cut))
                .await
                .unwrap();
            assert_eq!(extreme.is_some(), cut >= 6);
            drop(extreme);
            if cut == 0 {
                continue;
            }
            let mut scan = view.edge_scan(&cx, CommitSeq(cut)).unwrap();
            let candidate = scan
                .next_with_endpoints(&cx, None, &mut |_| Ok::<_, ()>(()))
                .await;
            if let Some(expected) = expected {
                let endpoints = candidate.unwrap().unwrap().row.unwrap();
                assert_eq!(endpoints.source_vertex(), &expected, "endpoint cut {cut}");
                assert_eq!(endpoints.target_vertex(), &expected);
                drop(endpoints);
            } else {
                assert!(matches!(
                    candidate,
                    Err(BufferedScanError::Read(BufferedReadError::DanglingEndpoint))
                ));
            }
            assert!(
                scan.next_with_endpoints(&cx, None, &mut |_| Ok::<_, ()>(()))
                    .await
                    .unwrap()
                    .is_none()
            );
            drop(scan);
        }
        drop(view);
        assert_eq!(pool.used(), 0);
        // Start with no resident extents, then damage a future-only patch whose
        // conservative range includes V50 but whose rows do not contain it.
        let mut view = store
            .open_buffered_root(&cx, id, pool.clone(), limits())
            .await
            .unwrap();
        let path = store.path(future_patch);
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        let found = view
            .vertex_at(&cx, VId(50), CommitSeq(5))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&*found, &scan_vertex(50, 5, Some(6), 12));
        drop(found);
        assert!(matches!(
            view.vertex_at(&cx, VId(50), CommitSeq(7)).await,
            Err(BufferedReadError::Buffer(BufferError::ChecksumMismatch))
        ));
        let retained = pool.used();
        assert!(matches!(
            store
                .open_buffered_root(&cx, id, pool.clone(), limits())
                .await,
            Err(BufferedReadError::Store(_))
        ));
        assert_eq!(
            pool.used(),
            retained,
            "failed full admission refunds all state"
        );
        drop(view);
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn vertex_property_history_larger_than_the_resident_cap_opens_and_refaults() {
    const COUNT: usize = 240;
    const PAYLOAD: usize = 14_000;
    run(|contexts, dir| async move {
        let commit = contexts.commit();
        let query = contexts.query();
        let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
        let mut patches = Vec::new();
        let mut source_bytes = 0usize;
        for index in 1..=COUNT {
            let mut payload = vec![0x5a; PAYLOAD];
            payload[..8].copy_from_slice(&(index as u64).to_le_bytes());
            let row = VertexRow {
                props: vec![(
                    PropertyKeyId(11),
                    CanonicalScalar::bytes(payload).unwrap().into(),
                )],
                ..scan_vertex(index as u128, 1, None, 0)
            };
            let bytes = encode_patch(&[row]).unwrap();
            source_bytes += bytes.len();
            let patch = store.put_patch(&commit, &bytes).await.unwrap();
            patches.push(PatchRef {
                patch_id: patch.0,
                first_seq: CommitSeq(1),
                last_seq: CommitSeq(1),
            });
        }
        let id = store
            .put_root(
                &commit,
                &PartitionRoot {
                    graph: GraphId(1),
                    branch: BranchId(2),
                    partition: 0,
                    published_at: CommitSeq(1),
                    blocks: vec![],
                    vertex_patches: patches,
                },
            )
            .await
            .unwrap();
        let cap = 3 * 1024 * 1024;
        assert!(
            source_bytes > cap,
            "distinct durable payloads exceed the cap"
        );
        let pool = MemoryPool::new(cap, 0).unwrap();
        let mut bounded = limits();
        bounded.max_root_bytes = 32 * 1024;
        bounded.max_source_bytes = source_bytes;
        bounded.max_vertex_patches = COUNT;
        // The same per-call work ceiling also governs the full scan below.
        let (_, directory_work) = patch_directory_overhead(COUNT);
        bounded.max_work = 2 * COUNT + directory_work;
        let mut view = store
            .open_buffered_root(&query, id, pool.clone(), bounded)
            .await
            .unwrap();
        // The disjoint patch descriptors are the point index.
        let retained_floor = 512 * (bounded.buffer.max_frames + bounded.buffer.max_ghost_entries)
            + 4096
            + view.root().blocks.capacity() * size_of::<BlockRef>()
            + view.root().vertex_patches.capacity() * size_of::<PatchRef>();
        assert!(
            pool.used() >= retained_floor,
            "retained root and cache-policy metadata remains charged"
        );
        assert!(
            pool.used() < bounded.metadata_bytes().unwrap(),
            "temporary root decoding capacity is refunded after admission"
        );
        for index in [1, COUNT, 1] {
            let found = view
                .vertex_at(&query, VId(index as u128), CommitSeq(1))
                .await
                .unwrap()
                .unwrap();
            let mut payload = vec![0x5a; PAYLOAD];
            payload[..8].copy_from_slice(&(index as u64).to_le_bytes());
            assert_eq!(
                found.props,
                vec![(
                    PropertyKeyId(11),
                    CanonicalPropertyValue::Scalar(CanonicalScalar::bytes(payload).unwrap())
                )]
            );
            assert!(pool.used() <= cap);
        }
        assert!(view.stats().evictions > 0);
        let mut scan = view.vertex_scan(&query, CommitSeq(1)).unwrap();
        for index in 1..=COUNT {
            let found = scan.next(&query).await.unwrap().unwrap();
            assert_eq!(found.vid, VId(index as u128));
            let mut payload = vec![0x5a; PAYLOAD];
            payload[..8].copy_from_slice(&(index as u64).to_le_bytes());
            assert_eq!(
                found.props,
                vec![(
                    PropertyKeyId(11),
                    CanonicalPropertyValue::Scalar(CanonicalScalar::bytes(payload).unwrap())
                )]
            );
        }
        assert!(scan.next(&query).await.unwrap().is_none());
        drop(scan);
        drop(view);
        assert_eq!(pool.used(), 0);

        // One fence inspection, object start and decoded row per patch.
        // Asking for singleton counting on this disjoint root must still
        // finish at exactly this budget, after every payload was checked.
        let mut exact = bounded;
        exact.max_work = 3 * COUNT;
        drop(
            store
                .open_buffered_root_with_history_counts(&query, id, pool.clone(), exact, 32)
                .await
                .unwrap(),
        );
        exact.max_work -= 1;
        assert!(matches!(
            store.open_buffered_root_with_history_counts(&query, id, pool.clone(), exact, 32)
                .await,
            Err(BufferedReadError::Limit { resource: "buffered source work", requested, limit })
                if requested == 3 * COUNT && limit == exact.max_work
        ));
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn vertex_restatements_bound_residency_and_meter_every_authenticated_birth_refault() {
    const COUNT: usize = 240;
    run(|contexts, dir| async move {
        let commit = contexts.commit();
        let query = contexts.query();
        let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
        let mut patches = Vec::new();
        let mut source_bytes = 0usize;
        let mut birth_bytes = 0usize;
        for index in 0..COUNT {
            let birth = VertexRow {
                props: vec![(
                    PropertyKeyId(11),
                    CanonicalScalar::bytes(vec![0x6b; 14_000]).unwrap().into(),
                )],
                ..vertex(1, None, 0)
            };
            // Every patch has a distinct keyed identity, even though its
            // large first statement is an exact restatement of the birth.
            let bytes =
                encode_patch(&[birth, scan_vertex(index as u128 + 2, 1, None, index as i64)])
                    .unwrap();
            source_bytes += bytes.len();
            if index == 0 {
                birth_bytes = bytes.len();
            }
            let patch = store.put_patch(&commit, &bytes).await.unwrap();
            patches.push(PatchRef {
                patch_id: patch.0,
                first_seq: CommitSeq(1),
                last_seq: CommitSeq(1),
            });
        }
        let id = store
            .put_root(
                &commit,
                &PartitionRoot {
                    graph: GraphId(1),
                    branch: BranchId(2),
                    partition: 0,
                    published_at: CommitSeq(1),
                    blocks: vec![],
                    vertex_patches: patches,
                },
            )
            .await
            .unwrap();
        let cap = 3 * 1024 * 1024;
        assert!(source_bytes > cap);
        let pool = MemoryPool::new(cap, 0).unwrap();
        let mut bounded = limits();
        bounded.max_root_bytes = 32 * 1024;
        bounded.max_vertex_patches = COUNT;
        bounded.max_source_bytes = source_bytes + (COUNT - 1) * birth_bytes;
        // Each incoming patch and each refault has one object plus two rows.
        // Retain this exact authenticated-refault boundary independently of
        // the directory construction that follows successful admission.
        let admission_work = 3 * COUNT + 3 * (COUNT - 1);
        let (directory_bytes, directory_work) = patch_directory_overhead(COUNT);
        bounded.max_work = admission_work + directory_work;
        let mut view = store
            .open_buffered_root(&query, id, pool.clone(), bounded)
            .await
            .unwrap();
        let retained_floor = directory_bytes
            + 512 * (bounded.buffer.max_frames + bounded.buffer.max_ghost_entries)
            + 4096
            + view.root().blocks.capacity() * size_of::<BlockRef>()
            + view.root().vertex_patches.capacity() * size_of::<PatchRef>();
        assert!(
            pool.used() >= retained_floor,
            "retained root and cache-policy metadata remains charged"
        );
        assert!(
            pool.used() < bounded.metadata_bytes().unwrap() + directory_bytes,
            "temporary root decoding capacity is refunded after admission"
        );
        let found = view
            .vertex_at(&query, VId(1), CommitSeq(1))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            found.props,
            vec![(
                PropertyKeyId(11),
                CanonicalPropertyValue::Scalar(CanonicalScalar::bytes(vec![0x6b; 14_000]).unwrap())
            )]
        );
        drop(found);
        drop(view);
        assert_eq!(pool.used(), 0);

        let mut too_little = bounded;
        too_little.max_work = admission_work - 1;
        assert!(matches!(
            store.open_buffered_root(&query, id, pool.clone(), too_little).await,
            Err(BufferedReadError::Limit { resource: "buffered source work", requested, limit })
                if requested == admission_work && limit == admission_work - 1
        ));
        assert_eq!(pool.used(), 0);
        too_little = bounded;
        too_little.max_source_bytes -= 1;
        assert!(matches!(
            store.open_buffered_root(&query, id, pool.clone(), too_little).await,
            Err(BufferedReadError::Limit { resource: "buffered source bytes", requested, limit })
                if requested == bounded.max_source_bytes && limit == bounded.max_source_bytes - 1
        ));
        assert_eq!(pool.used(), 0);
        let starved = MemoryPool::new(2 * 1024 * 1024, 0).unwrap();
        assert!(matches!(
            store
                .open_buffered_root(&query, id, starved.clone(), bounded)
                .await,
            Err(BufferedReadError::Memory(
                MemoryError::ResourceExhausted { .. }
            ))
        ));
        assert_eq!(starved.used(), 0);
    });
}

#[test]
fn partitioned_vertex_open_keeps_repeated_full_width_histories_in_a_small_pool() {
    run(|contexts, dir| async move {
        use fgdb_types::context::SimulationCheckpointProbe;
        use std::sync::Arc;

        let commit = contexts.commit();
        let query = contexts.query();
        let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
        for (full_width, legacy) in [(false, false), (true, false), (false, true), (true, true)] {
            let identity = |ordinal: u128| {
                if full_width {
                    (1u128 << 127) | (ordinal << 72) | ordinal
                } else {
                    ordinal
                }
            };
            let mut patches = Vec::new();
            let mut source_bytes = 0usize;
            // Every identity has two versions, so no counting filter can omit
            // its exact history. Striding makes all patch fences overlap.
            // The low-ID case also prevents a full-domain prefix walk from
            // spending dozens of passes on empty high bits.
            for created in 1..=2u64 {
                for group in 0..64u128 {
                    let rows: Vec<_> = (0..128u128)
                        .map(|row| {
                            let ordinal = 1 + row * 64 + group;
                            scan_vertex(
                                identity(ordinal),
                                created,
                                (created == 1).then_some(2),
                                ordinal as i64 + if created == 1 { 0 } else { 100_000 },
                            )
                        })
                        .collect();
                    let bytes = encode_patch(&rows).unwrap();
                    source_bytes += bytes.len();
                    let patch = store.put_patch(&commit, &bytes).await.unwrap();
                    patches.push(PatchRef {
                        patch_id: patch.0,
                        first_seq: CommitSeq(created),
                        last_seq: CommitSeq(2),
                    });
                }
            }
            let partition = PartitionRoot {
                graph: GraphId(1),
                branch: BranchId(2),
                partition: 0,
                published_at: CommitSeq(2),
                blocks: Vec::new(),
                vertex_patches: patches,
            };
            let root = store.put_root(&commit, &partition).await.unwrap();
            let root = if legacy {
                let (id, bytes) = legacy_history_test_root(&partition);
                std::fs::write(store.path(id.0), bytes).unwrap();
                id
            } else {
                root
            };
            let bounded = BufferedReadLimits {
                max_root_bytes: 64 * 1024,
                max_vertex_patches: 128,
                max_source_bytes: 32 * source_bytes,
                max_work: 2_000_000,
                ..limits()
            };
            let pool = MemoryPool::new(3 * 1024 * 1024, 0).unwrap();
            // 16,384 exact version entries require 4 MiB by themselves.
            // Both single-pass policies must refuse this 3 MiB pool, even
            // with the same counter capacity selected by Automatic.
            for policy in [
                BufferedHistoryCounts::Disabled,
                BufferedHistoryCounts::Bytes(64 * 1024),
            ] {
                assert!(matches!(
                    store
                        .open_buffered_root_with_history_policy(
                            &query,
                            root,
                            pool.clone(),
                            bounded,
                            policy,
                        )
                        .await,
                    Err(BufferedReadError::Memory(
                        MemoryError::ResourceExhausted { .. }
                    ))
                ));
                assert_eq!(pool.used(), 0);
            }
            let roomy = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
            let mut oracle = store
                .open_buffered_root_with_history_policy(
                    &query,
                    root,
                    roomy.clone(),
                    bounded,
                    BufferedHistoryCounts::Disabled,
                )
                .await
                .unwrap();
            let probe = Arc::new(SimulationCheckpointProbe::new(None));
            let observed = query.with_checkpoint_probe(Arc::clone(&probe));
            let mut view = store
                .open_buffered_root(&observed, root, pool.clone(), bounded)
                .await
                .expect("repeated histories fit after exact identity-range replay");
            let checkpoints = probe.calls();
            for ordinal in [1, 2048, 4096, 4097, 8192] {
                for (cut, retired, value) in [
                    (1, Some(2), ordinal as i64),
                    (2, None, ordinal as i64 + 100_000),
                ] {
                    let vid = identity(ordinal);
                    let expected = scan_vertex(vid, cut, retired, value);
                    let actual = view
                        .vertex_at(&query, VId(vid), CommitSeq(cut))
                        .await
                        .unwrap()
                        .unwrap();
                    let canonical = oracle
                        .vertex_at(&query, VId(vid), CommitSeq(cut))
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(actual.as_ref(), &expected);
                    assert_eq!(canonical.as_ref(), &expected);
                }
            }
            drop(view);
            drop(oracle);
            assert_eq!(pool.used(), 0);
            assert_eq!(roomy.used(), 0);

            // Complete authentication and replays must consume the same
            // remaining budget rather than resetting it after a failed map.
            let short = BufferedReadLimits {
                max_source_bytes: 2 * source_bytes,
                ..bounded
            };
            assert!(matches!(
                store
                    .open_buffered_root(&query, root, pool.clone(), short)
                    .await,
                Err(BufferedReadError::Limit {
                    resource: "buffered source bytes",
                    requested,
                    limit,
                }) if requested > limit && limit == 2 * source_bytes
            ));
            assert_eq!(pool.used(), 0);
            if full_width {
                assert!(checkpoints > 2);
                for stop in [checkpoints / 2, checkpoints] {
                    let probe = Arc::new(SimulationCheckpointProbe::new(Some(stop)));
                    let interrupted = query.with_checkpoint_probe(Arc::clone(&probe));
                    assert!(
                        store
                            .open_buffered_root(&interrupted, root, pool.clone(), bounded)
                            .await
                            .is_err(),
                        "partitioned vertex open must stop at checkpoint {stop}"
                    );
                    assert_eq!(probe.calls(), stop);
                    assert_eq!(pool.used(), 0);
                }
                let retried = store
                    .open_buffered_root(&query, root, pool.clone(), bounded)
                    .await
                    .unwrap();
                drop(retried);
                assert_eq!(pool.used(), 0);
            }
            if legacy && full_width {
                let one_short = BufferedReadLimits {
                    max_source_bytes: source_bytes - 1,
                    ..bounded
                };
                assert!(matches!(
                    store.open_buffered_root(&query, root, pool.clone(), one_short).await,
                    Err(BufferedReadError::Limit {
                        resource: "buffered source bytes", requested, limit,
                    }) if requested == source_bytes && limit == source_bytes - 1
                ));
                assert_eq!(pool.used(), 0);

                // Every contradiction is published after the first exact map
                // has filled. A complete authentic legacy root must retain
                // the same content, birth and lifetime laws during replay.
                let original = scan_vertex(identity(1), 1, Some(2), 1);
                let mut birth = original.clone();
                birth.birth_ordinal += 1;
                let cases = [
                    (
                        "changed properties",
                        scan_vertex(identity(1), 1, Some(2), 99),
                        false,
                    ),
                    ("changed birth ordinal", birth, false),
                    (
                        "unretired predecessor",
                        scan_vertex(identity(1), 4, None, 200_001),
                        false,
                    ),
                    (
                        "removed retirement",
                        scan_vertex(identity(1), 1, None, 1),
                        true,
                    ),
                    (
                        "moved retirement",
                        scan_vertex(identity(1), 1, Some(4), 1),
                        true,
                    ),
                ];
                for (name, row, retirement) in cases {
                    let bytes = encode_patch(std::slice::from_ref(&row)).unwrap();
                    let patch = store.put_patch(&commit, &bytes).await.unwrap();
                    let mut bad = partition.clone();
                    bad.published_at = CommitSeq(4);
                    bad.vertex_patches.push(PatchRef {
                        patch_id: patch.0,
                        first_seq: row.created_at,
                        last_seq: row.retired_at.unwrap_or(row.created_at),
                    });
                    assert!(store.put_root(&commit, &bad).await.is_err(), "{name}");
                    let (id, bytes) = legacy_history_test_root(&bad);
                    std::fs::write(store.path(id.0), bytes).unwrap();
                    let error = store
                        .open_buffered_root(
                            &query,
                            id,
                            pool.clone(),
                            BufferedReadLimits {
                                max_vertex_patches: 129,
                                ..bounded
                            },
                        )
                        .await
                        .err()
                        .expect("late legacy contradiction must refuse");
                    let BufferedReadError::Store(error) = error else {
                        panic!("{name}: unexpected refusal {error:?}");
                    };
                    use fgdb_strata::root::RootError;
                    assert!(
                        matches!(
                            (retirement, error.as_ref()),
                            (
                                false,
                                StoreError::MalformedRoot(RootError::VertexIdentityMismatch { .. })
                            ) | (
                                true,
                                StoreError::MalformedRoot(
                                    RootError::VertexRetirementMismatch { .. }
                                )
                            )
                        ),
                        "{name}: {error:?}"
                    );
                    assert_eq!(pool.used(), 0);
                }
            }
        }
    });
}

#[test]
fn counted_vertex_open_keeps_full_width_histories_in_a_small_pool() {
    run(|contexts, dir| async move {
        let commit = contexts.commit();
        let query = contexts.query();
        let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
        let identity = |ordinal: u128| (ordinal << 64) | (ordinal ^ 0xa5);
        let mut patches = Vec::new();
        let mut source_bytes = 0;
        let mut first_bytes = 0;
        // Interleaving makes all descriptor ranges overlap although only one
        // full-width identity has more than one statement. Its original birth
        // is restated and replaced, so both historical answers must survive.
        for group in 0..=96 {
            let rows: Vec<_> = if group == 96 {
                vec![
                    scan_vertex(identity(1), 1, Some(2), 1),
                    scan_vertex(identity(1), 2, None, 99),
                ]
            } else {
                (0..128)
                    .map(|row| {
                        let ordinal = 1 + row * 96 + group;
                        scan_vertex(identity(ordinal), 1, None, ordinal as i64)
                    })
                    .collect()
            };
            let bytes = encode_patch(&rows).unwrap();
            source_bytes += bytes.len();
            if group == 0 {
                first_bytes = bytes.len();
            }
            let patch = store.put_patch(&commit, &bytes).await.unwrap();
            patches.push(PatchRef {
                patch_id: patch.0,
                first_seq: CommitSeq(1),
                last_seq: CommitSeq(if group == 96 { 2 } else { 1 }),
            });
        }
        let first = patches[0].patch_id;
        let replacement = patches[1].patch_id;
        let root = store
            .put_root(
                &commit,
                &PartitionRoot {
                    graph: GraphId(1),
                    branch: BranchId(2),
                    partition: 0,
                    published_at: CommitSeq(2),
                    blocks: Vec::new(),
                    vertex_patches: patches,
                },
            )
            .await
            .unwrap();
        let pool = MemoryPool::new(3 * 1024 * 1024, 0).unwrap();
        let bounded = BufferedReadLimits {
            max_vertex_patches: 97,
            max_root_bytes: 48 * 1024,
            max_source_bytes: 3 * source_bytes,
            max_work: 1_000_000,
            ..limits()
        };
        for bytes in [0, 32] {
            // Disabled counts retain every identity; a saturated table must
            // make exactly the same conservative choice under this pool.
            assert!(matches!(
                store
                    .open_buffered_root_with_history_counts(
                        &query,
                        root,
                        pool.clone(),
                        bounded,
                        bytes,
                    )
                    .await,
                Err(BufferedReadError::Memory(
                    MemoryError::ResourceExhausted { .. }
                ))
            ));
            assert_eq!(pool.used(), 0);
        }
        for automatic in [true, false] {
            let mut view = if automatic {
                store
                    .open_buffered_root(&query, root, pool.clone(), bounded)
                    .await
            } else {
                store
                    .open_buffered_root_with_history_counts(
                        &query,
                        root,
                        pool.clone(),
                        bounded,
                        64 * 1024,
                    )
                    .await
            }
            .unwrap();
            for (ordinal, cut, expected) in [
                (1, 1, scan_vertex(identity(1), 1, Some(2), 1)),
                (1, 2, scan_vertex(identity(1), 2, None, 99)),
                (12_288, 2, scan_vertex(identity(12_288), 1, None, 12_288)),
            ] {
                let row = view
                    .vertex_at(&query, VId(identity(ordinal)), CommitSeq(cut))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(row.as_ref(), &expected);
            }
            drop(view);
            assert_eq!(pool.used(), 0);
        }
        // Two complete passes plus the repeated birth's exact comparison
        // consume the original source budget; the filter grants no extra I/O.
        let short = BufferedReadLimits {
            max_source_bytes: 2 * source_bytes + first_bytes - 1,
            ..bounded
        };
        assert!(matches!(
            store
                .open_buffered_root_with_history_counts(
                    &query,
                    root,
                    pool.clone(),
                    short,
                    64 * 1024,
                )
                .await,
            Err(BufferedReadError::Limit {
                resource: "buffered source bytes",
                ..
            })
        ));
        assert_eq!(pool.used(), 0);
        let short = BufferedReadLimits {
            max_work: 1,
            ..bounded
        };
        assert!(matches!(
            store
                .open_buffered_root(&query, root, pool.clone(), short)
                .await,
            Err(BufferedReadError::Limit {
                resource: "buffered source work",
                ..
            })
        ));
        assert_eq!(pool.used(), 0);
        // A previously valid patch cannot be substituted during the prepass.
        // Its content must still authenticate against this root's exact ID.
        std::fs::copy(store.path(replacement), store.path(first)).unwrap();
        assert!(matches!(
            store
                .open_buffered_root_with_history_counts(
                    &query,
                    root,
                    pool.clone(),
                    bounded,
                    64 * 1024,
                )
                .await,
            Err(BufferedReadError::Store(_))
        ));
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn compact_vertex_admission_matches_the_canonical_publication_history_validator() {
    run(|contexts, dir| async move {
        let commit = contexts.commit();
        let query = contexts.query();
        let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
        // None is an accepted history; false is an identity conflict; true is
        // a retirement conflict. Each case has its own explicit expected law.
        let cases = [
            (
                "retire then replace",
                vec![
                    vertex(1, None, 10),
                    vertex(1, Some(2), 10),
                    vertex(2, None, 20),
                ],
                None,
            ),
            (
                "repeat retired version",
                vec![vertex(1, Some(2), 10), vertex(1, Some(2), 10)],
                None,
            ),
            (
                "prepend contiguous history",
                vec![vertex(3, None, 30), vertex(1, Some(3), 10)],
                None,
            ),
            (
                "changed property",
                vec![vertex(1, None, 10), vertex(1, None, 99)],
                Some(false),
            ),
            (
                "changed labels",
                vec![
                    vertex(1, None, 10),
                    VertexRow {
                        labels: vec![LabelId(10)],
                        ..vertex(1, None, 10)
                    },
                ],
                Some(false),
            ),
            (
                "changed birth ordinal",
                vec![
                    vertex(1, None, 10),
                    VertexRow {
                        birth_ordinal: 8,
                        ..vertex(1, None, 10)
                    },
                ],
                Some(false),
            ),
            (
                "retirement removed",
                vec![vertex(1, Some(2), 10), vertex(1, None, 10)],
                Some(true),
            ),
            (
                "retirement moved",
                vec![vertex(1, Some(2), 10), vertex(1, Some(3), 10)],
                Some(true),
            ),
            (
                "successor gap",
                vec![vertex(1, Some(2), 10), vertex(3, None, 30)],
                Some(false),
            ),
            (
                "successor overlap",
                vec![vertex(1, Some(3), 10), vertex(2, None, 20)],
                Some(false),
            ),
            (
                "changed successor birth",
                vec![
                    vertex(1, Some(2), 10),
                    VertexRow {
                        birth_ordinal: 8,
                        ..vertex(2, None, 20)
                    },
                ],
                Some(false),
            ),
            (
                "late retirement is not a valid prefix",
                vec![
                    vertex(1, None, 10),
                    vertex(2, None, 20),
                    vertex(1, Some(2), 10),
                ],
                Some(false),
            ),
            (
                "prepended gap",
                vec![vertex(3, None, 30), vertex(1, Some(2), 10)],
                Some(false),
            ),
        ];
        for (name, history, expected) in cases {
            let mut patches = Vec::new();
            for (index, row) in history.into_iter().enumerate() {
                let first_seq = row.created_at;
                // Keep root publication ranges monotone even when testing a
                // malicious retirement removal or a prepended old version.
                let bytes =
                    encode_patch(&[row, scan_vertex(index as u128 + 100, 10, None, 0)]).unwrap();
                let patch = store.put_patch(&commit, &bytes).await.unwrap();
                patches.push(PatchRef {
                    patch_id: patch.0,
                    first_seq,
                    last_seq: CommitSeq(10),
                });
            }
            let root = PartitionRoot {
                graph: GraphId(1),
                branch: BranchId(2),
                partition: 0,
                published_at: CommitSeq(10),
                blocks: vec![],
                vertex_patches: patches,
            };
            let bytes = fgdb_strata::root::encode_root(&root).unwrap();
            let id = fgdb_strata::root::root_id(&KEY, NS, &bytes);
            std::fs::write(store.path(id), bytes).unwrap();
            let id = PartitionRootVersion(id);
            let ordinary = store.admit_root(&query, id).await;
            assert_eq!(ordinary.is_ok(), expected.is_none(), "ordinary: {name}");
            let counted = store
                .reopen_counted(&query, id, |_| Ok::<(), StoreError>(()))
                .await;
            for (reader, result) in [
                ("reopen", store.reopen(&query, id).await),
                ("counted", counted),
            ] {
                if let Err(StoreError::MalformedRoot(owned)) = &ordinary {
                    assert!(
                        matches!(result, Err(StoreError::MalformedRoot(ref retained)) if retained == owned),
                        "{reader} history conflict: {name}"
                    );
                } else {
                    assert!(ordinary.is_ok() && result.is_ok(), "{reader}: {name}");
                }
            }
            let pool = MemoryPool::new(3 * 1024 * 1024, 0).unwrap();
            let compact = store
                .open_buffered_root(&query, id, pool.clone(), limits())
                .await;
            match expected {
                None => assert!(compact.is_ok(), "compact: {name}"),
                Some(false) => assert!(
                    matches!(
                        &compact,
                        Err(BufferedReadError::VertexHistoryConflict { vid: VId(1) })
                    ),
                    "compact: {name}"
                ),
                Some(true) => assert!(
                    matches!(&compact, Err(BufferedReadError::Store(error))
                    if matches!(**error, StoreError::MalformedRoot(fgdb_strata::root::RootError::VertexRetirementMismatch { vid: VId(1), .. }))),
                    "compact: {name}"
                ),
            }
            drop(compact);
            assert_eq!(pool.used(), 0, "{name}");
        }
    });
}

#[test]
fn vertex_topology_scan_matches_complete_history_at_every_retained_cut() {
    run(|contexts, dir| async move {
        let (store, id) = vertex_scan_fixture(&contexts, &dir).await;
        let cx = contexts.query();
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut view = store
            .open_buffered_root(&cx, id, pool.clone(), limits())
            .await
            .unwrap();
        let baseline = pool.used();
        for cut in 0..=5 {
            let expected = {
                let mut scan = view.vertex_scan(&cx, CommitSeq(cut)).unwrap();
                let mut expected = Vec::new();
                while let Some(candidate) = scan
                    .next_candidate_with(&cx, &mut |_| Ok::<_, ()>(()))
                    .await
                    .unwrap()
                {
                    expected.push((
                        candidate.vid,
                        candidate.row.map(|row| {
                            assert!(!row.props.is_empty());
                            (
                                row.vid,
                                row.birth_ordinal,
                                row.created_at,
                                row.retired_at,
                                row.labels.clone(),
                            )
                        }),
                    ));
                }
                expected
            };
            let mut scan = view.vertex_scan(&cx, CommitSeq(cut)).unwrap();
            let mut actual = Vec::new();
            let mut admitted = Vec::new();
            let mut observe = |event| {
                if let BufferedScanEvent::Identity(vid) = event {
                    admitted.push(vid);
                }
                Ok::<_, ()>(())
            };
            while let Some(candidate) = scan
                .next_topology_candidate_with(&cx, &mut observe)
                .await
                .unwrap()
            {
                actual.push((
                    candidate.vid,
                    candidate.row.map(|row| {
                        (
                            row.vid(),
                            row.birth_ordinal(),
                            row.created_at(),
                            row.retired_at(),
                            row.labels().to_vec(),
                        )
                    }),
                ));
            }
            assert_eq!(actual, expected, "historical cut {cut}");
            assert_eq!(
                admitted,
                actual.iter().map(|(vid, _)| *vid).collect::<Vec<_>>(),
                "invisible identities retain their source admission"
            );
            drop(scan);
            assert_eq!(pool.used(), baseline);
        }
        drop(view);
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn vertex_topology_and_complete_pulls_can_share_a_patch_without_losing_properties() {
    run(|contexts, dir| async move {
        let commit = contexts.commit();
        let cx = contexts.query();
        let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
        let make_rows = |repetitions| {
            (1..=4)
                .map(|vid| {
                    let mut row = scan_vertex(vid, 1, None, 0);
                    row.labels = vec![LabelId(vid as u64)];
                    row.props = vec![(
                        PropertyKeyId(11),
                        CanonicalPropertyValue::List(
                            fgdb_types::CanonicalList::try_new(vec![
                                CanonicalScalar::ucs_basic_text(&"payload".repeat(repetitions))
                                    .unwrap()
                                    .into(),
                                CanonicalScalar::Int(vid as i64).into(),
                            ])
                            .unwrap(),
                        ),
                    )];
                    row
                })
                .collect::<Vec<_>>()
        };
        // Keep the original over-capacity object as a refusal control. The
        // sharing law below needs four rows in ONE format-admitted patch;
        // splitting them would erase its Skip->Read->Skip reuse boundary.
        let oversized = encode_patch(&make_rows(300)).unwrap();
        assert!(matches!(
            store.put_patch(&commit, &oversized).await,
            Err(StoreError::ObjectTooLarge { limit: 16_384, observed })
                if observed == oversized.len() as u64
        ));
        let rows = make_rows(240);
        let patch = store
            .put_patch(&commit, &encode_patch(&rows).unwrap())
            .await
            .unwrap();
        let id = store
            .put_root(
                &commit,
                &PartitionRoot {
                    graph: GraphId(1),
                    branch: BranchId(2),
                    partition: 0,
                    published_at: CommitSeq(1),
                    blocks: vec![],
                    vertex_patches: vec![PatchRef {
                        patch_id: patch.0,
                        first_seq: CommitSeq(1),
                        last_seq: CommitSeq(1),
                    }],
                },
            )
            .await
            .unwrap();
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut view = store
            .open_buffered_root(&cx, id, pool.clone(), limits())
            .await
            .unwrap();
        let before = view.stats().bypasses;
        let mut scan = view.vertex_scan(&cx, CommitSeq(1)).unwrap();
        let first = scan
            .next_topology_candidate_with(&cx, &mut |_| Ok::<_, ()>(()))
            .await
            .unwrap()
            .unwrap()
            .row
            .unwrap();
        let second = scan.next(&cx).await.unwrap().unwrap();
        let third = scan
            .next_topology_candidate_with(&cx, &mut |_| Ok::<_, ()>(()))
            .await
            .unwrap()
            .unwrap()
            .row
            .unwrap();
        let fourth = scan.next(&cx).await.unwrap().unwrap();
        assert!(scan.next(&cx).await.unwrap().is_none());
        assert_eq!(first.vid(), VId(1));
        assert_eq!(first.labels(), &[LabelId(1)]);
        assert_eq!(second.as_ref(), &rows[1]);
        assert_eq!(third.vid(), VId(3));
        assert_eq!(third.labels(), &[LabelId(3)]);
        assert_eq!(fourth.as_ref(), &rows[3]);
        assert!(
            third.charged_bytes() < second.charged_bytes(),
            "reusing a full patch must not copy its unused properties"
        );
        assert_eq!(first.charged_bytes(), third.charged_bytes());
        drop(scan);
        assert_eq!(
            view.stats().bypasses - before,
            2,
            "Skip->Read refaults once; Read->Skip and the later Read reuse the full patch"
        );
        // Point selection shares the admitted patch but must retain every
        // requested property, even after another point omitted that row.
        // Reading in reverse order catches accidental reuse of a prior
        // identity's selectively decoded property vectors.
        for expected in rows.iter().rev() {
            let actual = view
                .vertex_at(&cx, expected.vid, CommitSeq(1))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(actual.as_ref(), expected);
        }
        drop(view);
        assert_eq!(
            pool.used(),
            first.charged_bytes()
                + second.charged_bytes()
                + third.charged_bytes()
                + fourth.charged_bytes(),
            "each returned row retains its own exact reservation"
        );
        drop((first, second, third, fourth));
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn vertex_topology_refusal_at_each_work_boundary_fuses_and_refunds() {
    run(|contexts, dir| async move {
        let (store, id) = vertex_scan_fixture(&contexts, &dir).await;
        let cx = contexts.query();
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut view = store
            .open_buffered_root(&cx, id, pool.clone(), limits())
            .await
            .unwrap();
        let baseline = pool.used();
        let total = {
            let mut scan = view.vertex_scan(&cx, CommitSeq(5)).unwrap();
            while scan
                .next_topology_candidate_with(&cx, &mut |_| Ok::<_, ()>(()))
                .await
                .unwrap()
                .is_some()
            {}
            scan.work_used()
        };
        for fail_at in 0..total {
            let mut scan = view.vertex_scan(&cx, CommitSeq(5)).unwrap();
            let mut observed = 0;
            let mut observe = |event| {
                if event == BufferedScanEvent::Work {
                    if observed == fail_at {
                        return Err(fail_at);
                    }
                    observed += 1;
                }
                Ok(())
            };
            loop {
                match scan.next_topology_candidate_with(&cx, &mut observe).await {
                    Ok(Some(_)) => {}
                    Err(BufferedScanError::Control(at)) => {
                        assert_eq!(at, fail_at);
                        break;
                    }
                    other => panic!("expected refusal at {fail_at}, got {other:?}"),
                }
            }
            assert_eq!(scan.work_used(), fail_at);
            assert!(scan.next(&cx).await.unwrap().is_none());
            assert!(
                scan.next_topology_candidate_with(&cx, &mut observe)
                    .await
                    .unwrap()
                    .is_none()
            );
            drop(scan);
            assert_eq!(pool.used(), baseline, "source event {fail_at}");
        }
        // Property bytes remain authenticated even though their values are
        // skipped after admission. Corrupt a property in a later restatement:
        // no already-visited historical winner may escape this failed pull.
        let path = store.path(view.root().vertex_patches[1].patch_id);
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(path, bytes).unwrap();
        let mut scan = view.vertex_scan(&cx, CommitSeq(5)).unwrap();
        assert!(matches!(
            scan.next_topology_candidate_with(&cx, &mut |_| Ok::<_, ()>(()))
                .await,
            Err(BufferedScanError::Read(BufferedReadError::Buffer(
                BufferError::ChecksumMismatch
            )))
        ));
        assert!(scan.next(&cx).await.unwrap().is_none());
        drop(scan);
        assert_eq!(pool.used(), baseline);
        drop(view);
        assert_eq!(pool.used(), 0);
    });
}

// These helpers construct deliberately untrusted V6 roots for cold admission.
// Payloads and each root frame remain key-valid; only the named cross-object
// history law (or the explicitly changed descriptor) is false.
fn edge_history_descriptor(bytes: &[u8], entries: &[AdjacencyEntry]) -> [u8; 205] {
    let mut descriptor = [0; 205];
    let first = entries
        .iter()
        .map(|row| (row.eid, row.created_at))
        .min()
        .unwrap();
    let last = entries.iter().map(|row| row.eid).max().unwrap();
    descriptor[..4].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
    descriptor[4..36].copy_from_slice(&fgdb_strata::tiered::buffer::extent_checksum(bytes));
    descriptor[36..40].copy_from_slice(&(entries.len() as u32).to_be_bytes());
    descriptor[40..56].copy_from_slice(&first.0.0.to_be_bytes());
    descriptor[56..64].copy_from_slice(&first.1.0.to_be_bytes());
    descriptor[64..80].copy_from_slice(&last.0.to_be_bytes());
    descriptor[80..96].copy_from_slice(&entries[0].src.0.to_be_bytes());
    descriptor[96..104].copy_from_slice(&entries[0].relation.0.to_be_bytes());
    descriptor[104..120].copy_from_slice(&entries[0].dst.0.to_be_bytes());
    descriptor[120..136].copy_from_slice(&entries.last().unwrap().dst.0.to_be_bytes());
    // The remaining 69 bytes declare no hosted property patch.
    descriptor
}

fn edge_history_test_root(
    root: &PartitionRoot,
    descriptors: &[u8],
) -> (PartitionRootVersion, Vec<u8>) {
    assert!(root.vertex_patches.is_empty());
    assert!(root.blocks.len() < fgdb_strata::root_segment::SEGMENT_REFS);
    assert_eq!(descriptors.len(), root.blocks.len() * 205);
    let encoded = fgdb_strata::root::encode_root_v5(
        root,
        &KEY,
        NS,
        &mut fgdb_strata::root::SegmentCache::default(),
    )
    .unwrap();
    assert!(encoded.new_segments.is_empty());
    assert!(encoded.new_index_segments.is_empty());
    let mut bytes = encoded.bytes;
    let membership: [u8; 32] = bytes[62..94].try_into().unwrap();
    bytes[4..6].copy_from_slice(&fgdb_strata::root::ROOT_FORMAT_V6.to_be_bytes());
    bytes.extend_from_slice(&membership);
    bytes.extend_from_slice(descriptors);
    let mut digest = fgdb_crypto::Hasher::new();
    digest.update(b"fgdb.strata.root-logical-digest.v6");
    digest.update(&membership);
    digest.update(descriptors);
    bytes[62..94].copy_from_slice(&digest.finalize().0);
    assert!(fgdb_strata::root::decode_root_frame(&bytes).is_ok());
    (
        PartitionRootVersion(fgdb_strata::root::root_id(&KEY, NS, &bytes)),
        bytes,
    )
}

fn legacy_history_test_root(root: &PartitionRoot) -> (PartitionRootVersion, Vec<u8>) {
    let bytes = fgdb_strata::root::encode_root(root).unwrap();
    (
        PartitionRootVersion(fgdb_strata::root::root_id(&KEY, NS, &bytes)),
        bytes,
    )
}

#[test]
fn partitioned_edge_histories_fit_and_retain_exact_laws_and_cumulative_limits() {
    run(|contexts, dir| async move {
        const COUNT: u128 = 12_288;
        for (spread, legacy) in [(false, false), (true, false), (false, true), (true, true)] {
            let dir = dir.join(format!(
                "{}-{}",
                if spread {
                    "opposite-halves"
                } else {
                    "shared-prefix"
                },
                if legacy { "legacy" } else { "v6" },
            ));
            std::fs::create_dir(&dir).unwrap();
            let commit = contexts.commit();
            let query = contexts.query();
            let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
            let identity = |ordinal: u128| {
                if spread {
                    // Every low half is identical. Adjacent ordinals alternate
                    // across the top bit, so partitioning must use all 128 bits.
                    ((ordinal & 1) << 127) | ((ordinal / 2) << 64) | 7
                } else {
                    // An actual descriptor envelope avoids dozens of empty
                    // bisections through the unused high identity space.
                    (0x1234_5678_90ab_cdefu128 << 64) | ordinal
                }
            };
            let mut blocks = Vec::new();
            let mut descriptors = Vec::new();
            let mut source_bytes = 0;
            let mut previous = None;
            for retired in [None, Some(3)] {
                for group in 0..96u128 {
                    let rows: Vec<_> = (0..128u128)
                        .map(|row| {
                            let ordinal = 1 + row * 96 + group;
                            edge(identity(ordinal), 3, ordinal, 1, retired)
                        })
                        .collect();
                    let bytes = encode_block(0, previous, &rows).unwrap();
                    source_bytes += bytes.len();
                    descriptors.extend_from_slice(&edge_history_descriptor(&bytes, &rows));
                    let block = store.put(&commit, &bytes).await.unwrap();
                    blocks.push(BlockRef {
                        block_id: block.0,
                        first_seq: CommitSeq(1),
                        last_seq: CommitSeq(retired.unwrap_or(1)),
                    });
                    previous = Some(block);
                }
            }
            let before_tail = previous;
            let tail_rows = [
                edge(identity(1), 3, 1, 3, None),
                edge(identity(COUNT), 3, COUNT, 3, None),
            ];
            let bytes = encode_block(0, previous, &tail_rows).unwrap();
            source_bytes += bytes.len();
            descriptors.extend_from_slice(&edge_history_descriptor(&bytes, &tail_rows));
            let tail = store.put(&commit, &bytes).await.unwrap();
            blocks.push(BlockRef {
                block_id: tail.0,
                first_seq: CommitSeq(3),
                last_seq: CommitSeq(3),
            });
            let root = PartitionRoot {
                graph: GraphId(1),
                branch: BranchId(2),
                partition: 0,
                published_at: CommitSeq(4),
                blocks,
                vertex_patches: Vec::new(),
            };
            let id = store.put_root(&commit, &root).await.unwrap();
            let genuine = store.get_root_bytes(&commit, id).await.unwrap();
            let (rebuilt, rebuilt_bytes) = edge_history_test_root(&root, &descriptors);
            assert_eq!(rebuilt, id);
            assert_eq!(rebuilt_bytes, genuine);
            let id = if legacy {
                let (id, bytes) = legacy_history_test_root(&root);
                std::fs::write(store.path(id.0), bytes).unwrap();
                id
            } else {
                id
            };
            let bounded = BufferedReadLimits {
                max_root_bytes: 64 * 1024,
                max_blocks: root.blocks.len(),
                max_source_bytes: 8 * source_bytes,
                max_work: 1_000_000,
                ..limits()
            };
            let pool = MemoryPool::new(3 * 1024 * 1024, 0).unwrap();
            for bytes in [0, 64 * 1024] {
                // Counting cannot remove any repeated identity. Explicit
                // policies retain their original single-map refusal.
                assert!(matches!(
                    store
                        .open_buffered_root_with_history_counts(
                            &query,
                            id,
                            pool.clone(),
                            bounded,
                            bytes,
                        )
                        .await,
                    Err(BufferedReadError::Memory(
                        MemoryError::ResourceExhausted { .. }
                    ))
                ));
                assert_eq!(pool.used(), 0);
            }
            let roomy = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
            let mut oracle = store
                .open_buffered_root_with_history_counts(&query, id, roomy.clone(), bounded, 0)
                .await
                .unwrap();
            let mut partitioned = store
                .open_buffered_root(&query, id, pool.clone(), bounded)
                .await
                .unwrap();
            for ordinal in [1, 4096, 8193, COUNT] {
                for cut in [1, 2, 3, 4] {
                    let expected = if cut < 3 {
                        Some(edge(identity(ordinal), 3, ordinal, 1, Some(3)))
                    } else if ordinal == 1 || ordinal == COUNT {
                        Some(edge(identity(ordinal), 3, ordinal, 3, None))
                    } else {
                        None
                    };
                    let actual = partitioned
                        .edge_at(&query, EId(identity(ordinal)), CommitSeq(cut))
                        .await
                        .unwrap()
                        .map(|row| row.entry);
                    let reference = oracle
                        .edge_at(&query, EId(identity(ordinal)), CommitSeq(cut))
                        .await
                        .unwrap()
                        .map(|row| row.entry);
                    assert_eq!(actual, expected, "spread={spread}, {ordinal}@{cut}");
                    assert_eq!(reference, expected);
                }
            }
            drop(partitioned);
            drop(oracle);
            assert_eq!(pool.used(), 0);
            assert_eq!(roomy.used(), 0);

            // The counting pass and complete original walk already spend this
            // allowance. A partition retry cannot reset the source meter.
            let short_source = BufferedReadLimits {
                max_source_bytes: 2 * source_bytes,
                ..bounded
            };
            assert!(matches!(
                store
                    .open_buffered_root(&query, id, pool.clone(), short_source)
                    .await,
                Err(BufferedReadError::Limit {
                    resource: "buffered source bytes",
                    ..
                })
            ));
            assert_eq!(pool.used(), 0);
            let short_work = BufferedReadLimits {
                max_work: 60_000,
                ..bounded
            };
            let control = store
                .open_buffered_root_with_history_counts(&query, id, roomy.clone(), short_work, 0)
                .await
                .unwrap();
            drop(control);
            assert_eq!(roomy.used(), 0);
            assert!(matches!(
                store
                    .open_buffered_root(&query, id, pool.clone(), short_work)
                    .await,
                Err(BufferedReadError::Limit {
                    resource: "buffered source work",
                    ..
                })
            ));
            assert_eq!(pool.used(), 0);

            if spread {
                use fgdb_types::context::SimulationCheckpointProbe;
                use std::sync::Arc;

                let probe = Arc::new(SimulationCheckpointProbe::new(None));
                let counted = query.with_checkpoint_probe(Arc::clone(&probe));
                drop(
                    store
                        .open_buffered_root(&counted, id, pool.clone(), bounded)
                        .await
                        .unwrap(),
                );
                let checkpoints = probe.calls();
                assert!(checkpoints > 4);
                for stop in [1, checkpoints / 2, checkpoints - 1, checkpoints] {
                    let probe = Arc::new(SimulationCheckpointProbe::new(Some(stop)));
                    let interrupted = query.with_checkpoint_probe(Arc::clone(&probe));
                    assert!(
                        store
                            .open_buffered_root(&interrupted, id, pool.clone(), bounded)
                            .await
                            .is_err(),
                        "partitioned admission must stop at checkpoint {stop}"
                    );
                    assert_eq!(probe.calls(), stop);
                    assert_eq!(pool.used(), 0);
                }
                drop(
                    store
                        .open_buffered_root(&query, id, pool.clone(), bounded)
                        .await
                        .unwrap(),
                );
                assert_eq!(pool.used(), 0);
            }

            // Each late contradiction lies beyond the exhausted first map.
            // Publication rejects it independently; a key-valid root envelope
            // must not allow the partitioned cold reader to miss it.
            let cases = [
                (
                    "changed source",
                    tail_rows.map(|row| AdjacencyEntry { src: VId(4), ..row }),
                    None,
                    0,
                ),
                (
                    "changed relation",
                    tail_rows.map(|row| AdjacencyEntry {
                        relation: RelationId(6),
                        ..row
                    }),
                    None,
                    0,
                ),
                (
                    "changed destination",
                    [edge(identity(1), 3, 2, 3, None), tail_rows[1]],
                    before_tail,
                    0,
                ),
                (
                    "gap",
                    [edge(identity(1), 3, 1, 4, None), tail_rows[1]],
                    before_tail,
                    0,
                ),
                (
                    "overlap",
                    [edge(identity(1), 3, 1, 2, None), tail_rows[1]],
                    before_tail,
                    0,
                ),
                (
                    "removed retirement",
                    [edge(identity(1), 3, 1, 1, None), tail_rows[1]],
                    before_tail,
                    1,
                ),
                (
                    "moved retirement",
                    [edge(identity(1), 3, 1, 1, Some(4)), tail_rows[1]],
                    before_tail,
                    1,
                ),
                ("late predecessor", tail_rows, None, 2),
            ];
            for (name, rows, predecessor, kind) in cases {
                let bytes = encode_block(0, predecessor, &rows).unwrap();
                let block = store.put(&commit, &bytes).await.unwrap();
                let mut bad = root.clone();
                *bad.blocks.last_mut().unwrap() = BlockRef {
                    block_id: block.0,
                    first_seq: rows.iter().map(|row| row.created_at).min().unwrap(),
                    last_seq: rows
                        .iter()
                        .map(|row| row.retired_at.unwrap_or(row.created_at))
                        .max()
                        .unwrap(),
                };
                assert!(store.put_root(&commit, &bad).await.is_err(), "{name}");
                let mut described = descriptors.clone();
                let at = (bad.blocks.len() - 1) * 205;
                described[at..at + 205].copy_from_slice(&edge_history_descriptor(&bytes, &rows));
                let (forged, bytes) = if legacy {
                    legacy_history_test_root(&bad)
                } else {
                    edge_history_test_root(&bad, &described)
                };
                std::fs::write(store.path(forged.0), bytes).unwrap();
                let error = store
                    .open_buffered_root(&query, forged, pool.clone(), bounded)
                    .await
                    .err()
                    .expect("late invalid history must refuse after deferring the map");
                let BufferedReadError::Store(error) = error else {
                    panic!("{name}: unexpected refusal {error:?}");
                };
                use fgdb_strata::root::RootError;
                assert!(
                    matches!(
                        (kind, error.as_ref()),
                        (
                            0,
                            StoreError::MalformedRoot(RootError::EdgeIdentityMismatch { .. })
                        ) | (
                            1,
                            StoreError::MalformedRoot(RootError::EdgeRetirementMismatch { .. })
                        ) | (
                            2,
                            StoreError::MalformedRoot(RootError::BlockChainMismatch { .. })
                        )
                    ),
                    "{name}: {error:?}"
                );
                assert_eq!(pool.used(), 0);
            }
            let mut lie = descriptors;
            let last = (root.blocks.len() - 1) * 205;
            lie[last + 40..last + 56].copy_from_slice(&0u128.to_be_bytes());
            lie[last + 64..last + 80].copy_from_slice(&0u128.to_be_bytes());
            let (forged, bytes) = edge_history_test_root(&root, &lie);
            std::fs::write(store.path(forged.0), bytes).unwrap();
            assert!(matches!(
                store.open_buffered_root(&query, forged, pool.clone(), bounded).await,
                Err(BufferedReadError::Store(error))
                    if matches!(*error, StoreError::MalformedRoot(
                        fgdb_strata::root::RootError::InvalidDescriptor))
            ));
            assert_eq!(pool.used(), 0);

            std::fs::copy(store.path(root.blocks[0].block_id), store.path(tail.0)).unwrap();
            assert!(matches!(
                store
                    .open_buffered_root(&query, id, pool.clone(), bounded)
                    .await,
                Err(BufferedReadError::Store(_))
            ));
            assert_eq!(pool.used(), 0);
        }
    });
}

#[test]
fn delayed_edge_hints_complete_the_overflowing_isolated_block() {
    for legacy in [false, true] {
        run(move |contexts, dir| async move {
            let commit = contexts.commit();
            let query = contexts.query();
            let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
            let mut blocks = Vec::new();
            let mut descriptors = Vec::new();
            let mut previous = None;
            let mut source = 0;
            for version in 1..=4 {
                let count = if version == 4 { 128 } else { 256 };
                let rows: Vec<_> = (1..=count)
                    .map(|id| {
                        let retired = match version {
                            1 | 2 => Some(version + 1),
                            3 if id <= 128 => Some(4),
                            _ => None,
                        };
                        edge(id, 3, id, version, retired)
                    })
                    .collect();
                let bytes = encode_block(0, previous, &rows).unwrap();
                source += bytes.len();
                descriptors.extend_from_slice(&edge_history_descriptor(&bytes, &rows));
                let block = store.put(&commit, &bytes).await.unwrap();
                blocks.push(BlockRef {
                    block_id: block.0,
                    first_seq: CommitSeq(version),
                    last_seq: CommitSeq(if version < 4 { version + 1 } else { 4 }),
                });
                previous = Some(block);
            }
            // The isolated block follows the versioned prefix at the same
            // publication frontier as its final block.
            let frontier = CommitSeq(4);
            let isolated: Vec<_> = (0..256)
                .map(|offset| edge(1000 + offset, 3, 1000 + offset, frontier.0, None))
                .collect();
            let bytes = encode_block(0, previous, &isolated).unwrap();
            source += bytes.len();
            descriptors.extend_from_slice(&edge_history_descriptor(&bytes, &isolated));
            let block = store.put(&commit, &bytes).await.unwrap();
            blocks.push(BlockRef {
                block_id: block.0,
                first_seq: frontier,
                last_seq: frontier,
            });
            let mut root = PartitionRoot {
                graph: GraphId(1),
                branch: BranchId(2),
                partition: 0,
                published_at: frontier,
                blocks,
                vertex_patches: Vec::new(),
            };
            let id = store.put_root(&commit, &root).await.unwrap();
            let id = if legacy {
                let (id, bytes) = legacy_history_test_root(&root);
                std::fs::write(store.path(id.0), bytes).unwrap();
                id
            } else {
                id
            };
            let bounded = BufferedReadLimits {
                max_source_bytes: 8 * source,
                max_work: 100_000,
                ..limits()
            };
            // Four versioned prefixes fit, but funding 256 new keys at once does
            // not. The coarse block-count estimate does not build hints up front.
            let pool = MemoryPool::new(1_670_000, 0).unwrap();
            assert!(matches!(
                store
                    .open_buffered_root_with_history_counts(&query, id, pool.clone(), bounded, 0,)
                    .await,
                Err(BufferedReadError::Memory(
                    MemoryError::ResourceExhausted { .. }
                ))
            ));
            drop(
                store
                    .open_buffered_root(&query, id, pool.clone(), bounded)
                    .await
                    .unwrap(),
            );
            assert_eq!(pool.used(), 0);

            let mut invalid = isolated;
            invalid.last_mut().unwrap().eid = EId(1000);
            let bytes = encode_block(0, previous, &invalid).unwrap();
            let block = store.put(&commit, &bytes).await.unwrap();
            root.blocks.last_mut().unwrap().block_id = block.0;
            assert!(store.put_root(&commit, &root).await.is_err());
            let at = (root.blocks.len() - 1) * 205;
            descriptors[at..at + 205].copy_from_slice(&edge_history_descriptor(&bytes, &invalid));
            let (forged, bytes) = if legacy {
                legacy_history_test_root(&root)
            } else {
                edge_history_test_root(&root, &descriptors)
            };
            std::fs::write(store.path(forged.0), bytes).unwrap();
            assert!(matches!(
                store.open_buffered_root(&query, forged, pool.clone(), bounded).await,
                Err(BufferedReadError::Store(error))
                    if matches!(*error, StoreError::MalformedRoot(
                        fgdb_strata::root::RootError::EdgeIdentityMismatch { .. }))
            ));
            assert_eq!(pool.used(), 0);
        });
    }
}

#[test]
fn a_single_edge_identity_that_exceeds_the_pool_keeps_the_original_refusal() {
    run(|contexts, dir| async move {
        let commit = contexts.commit();
        let query = contexts.query();
        let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
        let mut blocks = Vec::new();
        let mut previous = None;
        let mut source = 0;
        for version in 1..=160 {
            let retired = (version < 160).then_some(version + 1);
            let bytes =
                encode_block(0, previous, &[edge(u128::MAX, 3, 7, version, retired)]).unwrap();
            source += bytes.len();
            let block = store.put(&commit, &bytes).await.unwrap();
            blocks.push(BlockRef {
                block_id: block.0,
                first_seq: CommitSeq(version),
                last_seq: CommitSeq(retired.unwrap_or(version)),
            });
            previous = Some(block);
        }
        let root = store
            .put_root(
                &commit,
                &PartitionRoot {
                    graph: GraphId(1),
                    branch: BranchId(2),
                    partition: 0,
                    published_at: CommitSeq(160),
                    blocks,
                    vertex_patches: Vec::new(),
                },
            )
            .await
            .unwrap();
        let bounded = BufferedReadLimits {
            max_blocks: 160,
            max_root_bytes: 48 * 1024,
            max_source_bytes: 100 * source,
            max_work: 1_000_000,
            ..limits()
        };
        let pool = MemoryPool::new(1_250_000, 0).unwrap();
        let disabled = store
            .open_buffered_root_with_history_counts(&query, root, pool.clone(), bounded, 0)
            .await
            .err()
            .expect("the original exact history must exceed this pool");
        let BufferedReadError::Memory(original) = disabled else {
            panic!("unexpected original refusal: {disabled:?}");
        };
        assert!(matches!(original, MemoryError::ResourceExhausted { .. }));
        assert_eq!(pool.used(), 0);
        assert!(matches!(
            store.open_buffered_root(&query, root, pool.clone(), bounded).await,
            Err(BufferedReadError::Memory(actual)) if actual == original
        ));
        assert_eq!(pool.used(), 0);
    });
}

#[test]
fn counted_cold_open_admits_overlapping_ranges_and_rechecks_repeated_edge_history() {
    run(|contexts, dir| async move {
        for permuted in [false, true] {
            let dir = dir.join(if permuted { "permuted" } else { "sequential" });
            std::fs::create_dir(&dir).unwrap();
            let commit = contexts.commit();
            let cx = contexts.query();
            let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
            let identity = |ordinal: u128| {
                if permuted {
                    ordinal
                        .wrapping_mul(0x9e37_79b9_7f4a_7c15_d6e8_feb8_6659_fd93)
                        .rotate_left(41)
                } else {
                    ordinal
                }
            };
            let mut blocks = Vec::new();
            let mut bytes_read_once = 0;
            let mut previous = None;
            // Every EId interval intersects another, yet only edge 1 is repeated.
            // Its retirement still has to match the original content statement.
            for group in 0..=96 {
                let entries = if group == 96 {
                    vec![edge(identity(1), 3, 1, 1, Some(2))]
                } else {
                    (0..128)
                        .map(|row| {
                            let eid = 1 + row * 96 + group;
                            edge(identity(eid), 3, eid, 1, None)
                        })
                        .collect()
                };
                let bytes = encode_block(0, previous, &entries).unwrap();
                bytes_read_once += bytes.len();
                let block = store.put(&commit, &bytes).await.unwrap();
                blocks.push(BlockRef {
                    block_id: block.0,
                    first_seq: CommitSeq(1),
                    last_seq: CommitSeq(if group == 96 { 2 } else { 1 }),
                });
                previous = Some(block);
            }
            let first = blocks[0].block_id;
            let replacement = blocks[1].block_id;
            let root = store
                .put_root(
                    &commit,
                    &PartitionRoot {
                        graph: GraphId(1),
                        branch: BranchId(2),
                        partition: 0,
                        published_at: CommitSeq(2),
                        blocks,
                        vertex_patches: Vec::new(),
                    },
                )
                .await
                .unwrap();
            let pool = MemoryPool::new(3 * 1024 * 1024, 0).unwrap();
            let limits = BufferedReadLimits {
                max_blocks: 97,
                max_root_bytes: 48 * 1024,
                max_source_bytes: 2 * bytes_read_once,
                max_work: 1_000_000,
                ..limits()
            };
            assert!(matches!(
                store
                    .open_buffered_root_with_history_counts(&cx, root, pool.clone(), limits, 0)
                    .await,
                Err(BufferedReadError::Memory(
                    MemoryError::ResourceExhausted { .. }
                ))
            ));
            assert_eq!(pool.used(), 0);
            for policy in [
                BufferedHistoryCounts::Automatic,
                BufferedHistoryCounts::Bytes(32 * 1024),
                BufferedHistoryCounts::Bytes(48 * 1024),
            ] {
                let mut view = if policy == BufferedHistoryCounts::Automatic {
                    store
                        .open_buffered_root(&cx, root, pool.clone(), limits)
                        .await
                } else {
                    store
                        .open_buffered_root_with_history_policy(
                            &cx,
                            root,
                            pool.clone(),
                            limits,
                            policy,
                        )
                        .await
                }
                .unwrap();
                assert_eq!(
                    view.edge_at(&cx, EId(identity(1)), CommitSeq(1))
                        .await
                        .unwrap()
                        .unwrap()
                        .entry,
                    edge(identity(1), 3, 1, 1, Some(2))
                );
                assert!(
                    view.edge_at(&cx, EId(identity(1)), CommitSeq(2))
                        .await
                        .unwrap()
                        .is_none()
                );
                assert_eq!(
                    view.edge_at(&cx, EId(identity(12_288)), CommitSeq(2))
                        .await
                        .unwrap()
                        .unwrap()
                        .entry,
                    edge(identity(12_288), 3, 12_288, 1, None)
                );
                drop(view);
                assert_eq!(pool.used(), 0);
            }
            // A saturated table cannot exempt repeated or colliding IDs. The
            // original memory refusal survives until the exact validator fits.
            assert!(matches!(
                store
                    .open_buffered_root_with_history_counts(&cx, root, pool.clone(), limits, 32)
                    .await,
                Err(BufferedReadError::Memory(
                    MemoryError::ResourceExhausted { .. }
                ))
            ));
            let roomy = MemoryPool::new(5 * 1024 * 1024, 0).unwrap();
            let mut saturated = store
                .open_buffered_root_with_history_counts(&cx, root, roomy.clone(), limits, 32)
                .await
                .unwrap();
            assert_eq!(
                saturated
                    .edge_at(&cx, EId(identity(1)), CommitSeq(1))
                    .await
                    .unwrap()
                    .unwrap()
                    .entry,
                edge(identity(1), 3, 1, 1, Some(2))
            );
            drop(saturated);
            assert_eq!(roomy.used(), 0);
            // With enough memory, the ordinary cold-open API needs only the
            // original source pass. Automatic admission must not force its extra
            // I/O merely because descriptor intervals overlap.
            let single_pass = BufferedReadLimits {
                max_source_bytes: bytes_read_once,
                ..limits
            };
            let view = store
                .open_buffered_root(&cx, root, roomy.clone(), single_pass)
                .await
                .unwrap();
            drop(view);
            assert_eq!(roomy.used(), 0);
            if permuted {
                use fgdb_types::context::SimulationCheckpointProbe;
                use std::sync::Arc;

                let probe = Arc::new(SimulationCheckpointProbe::new(None));
                let counted_cx = cx.with_checkpoint_probe(Arc::clone(&probe));
                let view = store
                    .open_buffered_root(&counted_cx, root, pool.clone(), limits)
                    .await
                    .unwrap();
                drop(view);
                let checkpoints = probe.calls();
                assert!(checkpoints > 3);
                for stop in [1, checkpoints / 2, checkpoints] {
                    let probe = Arc::new(SimulationCheckpointProbe::new(Some(stop)));
                    let interrupted = cx.with_checkpoint_probe(Arc::clone(&probe));
                    assert!(
                        store
                            .open_buffered_root(&interrupted, root, pool.clone(), limits)
                            .await
                            .is_err(),
                        "counted open must stop at checkpoint {stop}"
                    );
                    assert_eq!(probe.calls(), stop);
                    assert_eq!(pool.used(), 0);
                }
                // Interruption releases the counter, histories and decoder
                // workspaces so the same pool can admit a fresh attempt.
                let view = store
                    .open_buffered_root(&cx, root, pool.clone(), limits)
                    .await
                    .unwrap();
                drop(view);
                assert_eq!(pool.used(), 0);
            }
            let short = BufferedReadLimits {
                max_source_bytes: limits.max_source_bytes - 1,
                ..limits
            };
            assert!(matches!(
                store
                    .open_buffered_root_with_history_counts(&cx, root, pool.clone(), short, 32768)
                    .await,
                Err(BufferedReadError::Limit {
                    resource: "buffered source bytes",
                    ..
                })
            ));
            assert_eq!(pool.used(), 0);
            assert!(matches!(
                store
                    .open_buffered_root(&cx, root, pool.clone(), short)
                    .await,
                Err(BufferedReadError::Limit {
                    resource: "buffered source bytes",
                    ..
                })
            ));
            assert_eq!(pool.used(), 0);
            let tiny = store
                .open_buffered_root_with_history_counts(&cx, root, pool.clone(), limits, 31)
                .await;
            assert!(matches!(
                tiny,
                Err(BufferedReadError::Limit {
                    requested: 32,
                    limit: 31,
                    ..
                })
            ));
            // Replace a counted file by another well-formed block: the prepass
            // must authenticate the expected ObjectId before trusting its IDs.
            std::fs::copy(store.path(replacement), store.path(first)).unwrap();
            assert!(matches!(
                store
                    .open_buffered_root_with_history_counts(&cx, root, pool.clone(), limits, 32768)
                    .await,
                Err(BufferedReadError::Store(_))
            ));
            assert_eq!(pool.used(), 0);
            assert!(matches!(
                store
                    .open_buffered_root(&cx, root, pool.clone(), limits)
                    .await,
                Err(BufferedReadError::Store(_))
            ));
            assert_eq!(pool.used(), 0);
        }
    });
}

#[test]
fn three_level_root_admits_in_a_small_pool_without_weakening_source_or_reference_limits() {
    run(|contexts, dir| async move {
        let commit = contexts.commit();
        let query = contexts.query();
        let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
        // One complete index, its sixteen leaves, then a tail restating the
        // very first edge. All three levels must agree with their keyed IDs.
        let count = fgdb_strata::root_segment::INDEX_REFS * fgdb_strata::root_segment::SEGMENT_REFS;
        let mut receipts = fgdb_strata::store::PublishReceipts::new();
        let mut batch = store
            .publication_batch(&commit, &mut receipts, None)
            .unwrap();
        let mut blocks = Vec::new();
        let mut source = 0;
        let mut first = None;
        for at in 0..=count {
            let retirement = at == count;
            let id = if retirement { 1 } else { at as u128 + 1 };
            let bytes = encode_block(
                0,
                if retirement { first } else { None },
                &[edge(id, id, id + 1, 1, retirement.then_some(2))],
            )
            .unwrap();
            source += bytes.len();
            let block = batch.put_verified(&commit, &bytes, None).await.unwrap();
            first.get_or_insert(block);
            blocks.push(BlockRef {
                block_id: block.0,
                first_seq: CommitSeq(1),
                last_seq: CommitSeq(if retirement { 2 } else { 1 }),
            });
        }
        // A full leaf of vertex descriptors has a different wire width.
        let mut patches = Vec::new();
        for vid in 1..=fgdb_strata::root_segment::SEGMENT_REFS {
            let bytes = encode_patch(&[VertexRow {
                vid: VId(vid as u128),
                birth_ordinal: vid as u64,
                created_at: CommitSeq(1),
                retired_at: None,
                labels: vec![],
                props: vec![],
            }])
            .unwrap();
            source += bytes.len();
            let patch = batch.put_patch_verified(&commit, &bytes).await.unwrap();
            patches.push(PatchRef {
                patch_id: patch.0,
                first_seq: CommitSeq(1),
                last_seq: CommitSeq(1),
            });
        }
        batch.finish(&commit).await.unwrap();
        let root = store
            .put_root_verified(
                &commit,
                &PartitionRoot {
                    graph: GraphId(1),
                    branch: BranchId(2),
                    partition: 0,
                    published_at: CommitSeq(2),
                    blocks,
                    vertex_patches: patches,
                },
                &mut receipts,
            )
            .await
            .unwrap();
        drop(receipts);
        drop(store);
        let store = BlockStore::open(&commit, &dir, KEY, NS).await.unwrap();
        // The typed output columns fit once but not twice in this pool.
        let pool = MemoryPool::new(4 * 1024 * 1024, 0).unwrap();
        let top = store.get_root_bytes(&commit, root).await.unwrap();
        let fgdb_strata::root::RootFrame::V6(frame) =
            fgdb_strata::root::decode_root_frame(&top).unwrap()
        else {
            panic!("expected a described root")
        };
        let index_ref = frame.membership.block_index[0];
        let index_path = store.path(index_ref.segment_id);
        let index = std::fs::read(&index_path).unwrap();
        let leaves = fgdb_strata::root_segment::read_index(
            &KEY,
            NS,
            &index,
            &index_ref,
            0,
            frame.membership.coordinate(),
            fgdb_strata::root_segment::SegmentClass::Blocks,
        )
        .unwrap();
        let metadata_size = top.len()
            + index.len()
            + leaves
                .iter()
                .chain(&frame.membership.patch_segments)
                .map(|leaf| {
                    std::fs::metadata(store.path(leaf.segment_id))
                        .unwrap()
                        .len() as usize
                })
                .sum::<usize>();
        let bounds = BufferedReadLimits {
            max_root_bytes: metadata_size,
            max_blocks: count + 1,
            max_vertex_patches: fgdb_strata::root_segment::SEGMENT_REFS,
            max_source_bytes: source,
            max_work: 2_000_000,
            ..limits()
        };
        let mut view = store
            .open_buffered_root(&query, root, pool.clone(), bounds)
            .await
            .unwrap();
        assert_eq!(view.root().blocks.len(), count + 1);
        assert_eq!(
            view.vertex_at(&query, VId(128), CommitSeq(2))
                .await
                .unwrap()
                .unwrap()
                .birth_ordinal,
            128
        );
        let legacy = PartitionRoot {
            graph: GraphId(1),
            branch: BranchId(2),
            partition: 0,
            published_at: CommitSeq(2),
            blocks: vec![view.root().blocks[0], view.root().blocks[count]],
            vertex_patches: Vec::new(),
        };
        assert_eq!(
            view.edge_at(&query, EId(1), CommitSeq(1))
                .await
                .unwrap()
                .unwrap()
                .entry
                .retired_at,
            Some(CommitSeq(2))
        );
        assert!(
            view.edge_at(&query, EId(1), CommitSeq(2))
                .await
                .unwrap()
                .is_none()
        );
        drop(view);
        assert_eq!(pool.used(), 0);
        // Give the source-limited incremental fallback enough column
        // workspace to reach its independent encoded-byte refusal.
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        for (case, refused) in [
            BufferedReadLimits {
                max_blocks: count,
                ..bounds
            },
            BufferedReadLimits {
                max_root_bytes: metadata_size - 1,
                ..bounds
            },
            BufferedReadLimits {
                max_source_bytes: source - 1,
                ..bounds
            },
        ]
        .into_iter()
        .enumerate()
        {
            let err = store
                .open_buffered_root(&query, root, pool.clone(), refused)
                .await
                .err()
                .unwrap();
            match (case, err) {
                (0, BufferedReadError::Store(error)) => assert!(matches!(*error,
                    StoreError::RootReferenceLimit { resource: "root blocks", requested, limit }
                    if requested == count + 1 && limit == count)),
                (1, BufferedReadError::Store(error)) => assert!(matches!(*error,
                    StoreError::ObjectTooLarge { limit, observed } if observed > limit)),
                (
                    2,
                    BufferedReadError::Limit {
                        resource: "buffered source bytes",
                        requested,
                        limit,
                    },
                ) => assert_eq!((requested, limit), (source, source - 1)),
                (_, other) => panic!("unexpected admission failure for case {case}: {other:?}"),
            }
            assert_eq!(pool.used(), 0);
        }
        // An old flat root has no stored descriptors. Selection releases
        // decode scratch before graph admission synthesizes its descriptors.
        let bytes = fgdb_strata::root::encode_root(&legacy).unwrap();
        let legacy_id = PartitionRootVersion(fgdb_strata::root::root_id(&KEY, NS, &bytes));
        std::fs::write(store.path(legacy_id.0), bytes).unwrap();
        let manifest = store
            .put_manifest(
                &commit,
                &[fgdb_strata::manifest::ManifestRecord {
                    graph: legacy.graph,
                    branch: legacy.branch,
                    partition: legacy.partition,
                    root: legacy_id,
                    published_chain_hash: fgdb_crypto::Digest([1; 32]),
                    schema: None,
                }],
            )
            .await
            .unwrap();
        let initial = pool
            .reserve(&query, bounds.metadata_bytes().unwrap())
            .unwrap();
        let (_, selected) = store
            .resolve_manifest_bounded(&query, manifest, bounds, initial)
            .await
            .unwrap()
            .unwrap();
        let mut old = selected.into_partition(&query).await.unwrap();
        assert_eq!(
            old.edge_at(&query, EId(1), CommitSeq(1))
                .await
                .unwrap()
                .unwrap()
                .entry
                .retired_at,
            Some(CommitSeq(2))
        );
        assert!(
            old.edge_at(&query, EId(1), CommitSeq(2))
                .await
                .unwrap()
                .is_none()
        );
        drop(old);
        assert_eq!(pool.used(), 0);
        // The bootstrap window alone cannot hold the decoded columns.
        let tight = MemoryPool::new(bounds.metadata_bytes().unwrap() + 64 * 1024, 0).unwrap();
        assert!(matches!(
            store
                .open_buffered_root(&query, root, tight.clone(), bounds)
                .await,
            Err(BufferedReadError::Memory(
                MemoryError::ResourceExhausted { .. }
            ))
        ));
        assert_eq!(tight.used(), 0);
        let mut damaged = index;
        *damaged.last_mut().unwrap() ^= 1;
        std::fs::write(index_path, damaged).unwrap();
        assert!(
            matches!(store.open_buffered_root(&query, root, pool.clone(), bounds).await,
            Err(BufferedReadError::Store(error)) if matches!(*error, StoreError::MalformedRoot(
                fgdb_strata::root::RootError::Segment(_))))
        );
        assert_eq!(pool.used(), 0);
    });
}
