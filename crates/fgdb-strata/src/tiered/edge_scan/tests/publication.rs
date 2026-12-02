use super::*;

const BLOCKS: usize = 512;

fn identity(block: usize, high: bool, count: usize) -> u128 {
    if high && block + 1 == count {
        u128::MAX
    } else {
        ((block as u128) << 96) | (7 + u128::from(high))
    }
}

fn publication_limits(count: usize) -> BufferedReadLimits {
    BufferedReadLimits {
        max_root_bytes: 256 * 1024,
        max_source_bytes: 16 * 1024 * 1024,
        max_blocks: count,
        max_work: 1_000_000,
        ..limits()
    }
}

async fn publication_fixture(
    contexts: &PurposeContexts,
    path: &Path,
    count: usize,
    invert_first_pair: bool,
) -> (BlockStore, PartitionRootVersion, PartitionRoot) {
    let cx = contexts.commit();
    let store = BlockStore::open(
        &cx,
        path,
        [0x37; 32],
        DatabaseSecurityNamespaceId([0x63; 32]),
    )
    .await
    .unwrap();
    let mut blocks = Vec::new();
    for block in 0..count {
        let relation = if block % 2 == 0 { R } else { S };
        let src = block as u128 + 1;
        let low = identity(block, false, count);
        let high = identity(block, true, count);
        // The adjacency order is the reverse of identity order. Each identity
        // has two versions, so a publication boundary must preserve both the
        // historical winner and the original property sidecar position.
        let entries = [
            entry(high, src, 1, relation, 1, Some(2)),
            entry(high, src, 1, relation, 2, None),
            entry(low, src, 2, relation, 1, Some(2)),
            entry(low, src, 2, relation, 2, None),
        ];
        let properties: Vec<_> = (1..=4)
            .map(|offset| {
                vec![(
                    P,
                    CanonicalPropertyValue::Scalar(CanonicalScalar::Int(
                        block as i64 * 10 + offset,
                    )),
                )]
            })
            .collect();
        let sidecar = store
            .put_edge_property_patch(&cx, &encode_property_patch(&properties).unwrap())
            .await
            .unwrap();
        let bytes =
            encode_block_with_properties(0, None, &entries, sidecar.0, &[1, 2, 3, 4], &properties)
                .unwrap();
        let stored = store.put(&cx, &bytes).await.unwrap();
        blocks.push(BlockRef {
            block_id: stored.0,
            first_seq: CommitSeq(1),
            last_seq: CommitSeq(2),
        });
    }
    if invert_first_pair {
        blocks.swap(0, 1);
    }
    let root = PartitionRoot {
        graph: GraphId(1),
        branch: BranchId(2),
        partition: 0,
        published_at: CommitSeq(2),
        blocks,
        vertex_patches: Vec::new(),
    };
    let id = store.put_root(&cx, &root).await.unwrap();
    (store, id, root)
}

#[test]
fn disjoint_publication_streams_full_width_histories_under_a_fixed_scan_allowance() {
    run(|contexts, path| async move {
        let (store, id, mut root) = publication_fixture(&contexts, &path, BLOCKS, false).await;
        let cx = contexts.query();
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut view = store
            .open_buffered_root(&cx, id, pool.clone(), publication_limits(BLOCKS))
            .await
            .unwrap();
        // Root descriptors remain resident. Constrain the additional scan
        // allowance independently: the fixed workspace and tiny retained
        // image fit, while a 512-head merge leaves too little decoder space.
        let held = pool
            .reserve(&cx, pool.available().checked_sub(1_200_000).unwrap())
            .unwrap();
        let before = pool.used();
        drop(view.edge_scan(&cx, CommitSeq(2)).unwrap());
        assert_eq!(pool.used(), before);

        for cut in 0..=2 {
            let mut scan = view.edge_scan(&cx, CommitSeq(cut)).unwrap();
            let mut work = 0;
            let mut admissions = Vec::new();
            for block in 0..BLOCKS {
                for high in [false, true] {
                    let eid = EId(identity(block, high, BLOCKS));
                    let candidate = scan
                        .next_candidate_with(&cx, &mut |event| {
                            match event {
                                BufferedEdgeScanEvent::Work => work += 1,
                                BufferedEdgeScanEvent::Identity(eid) => admissions.push(eid),
                            }
                            Ok::<_, ()>(())
                        })
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(candidate.eid, eid);
                    if cut == 0 {
                        assert!(candidate.row.is_none());
                    } else {
                        let row = candidate.row.unwrap();
                        let relation = if block % 2 == 0 { R } else { S };
                        assert_eq!(
                            row.entry,
                            entry(
                                eid.0,
                                block as u128 + 1,
                                if high { 1 } else { 2 },
                                relation,
                                cut,
                                (cut == 1).then_some(2),
                            )
                        );
                        let value = block as i64 * 10 + if high { 0 } else { 2 } + cut as i64;
                        assert_eq!(row.props, [(P, CanonicalScalar::Int(value).into())]);
                    }
                    if let Some(state) = scan.state.as_ref() {
                        assert!(state.publication.is_some());
                        assert!(!state.retain_orders);
                        assert!(state.heads.capacity() <= 1);
                        assert!(state._head_charge.as_ref().unwrap().bytes() <= 2048);
                        state.check_retained_bytes().unwrap();
                    }
                    // Resume both within and between blocks, including an
                    // empty heap with more publication ranges to consume.
                    let used = scan.work_used();
                    assert_eq!(used, work);
                    let position = scan.into_state();
                    assert_eq!(position.snapshot_seq(), CommitSeq(cut));
                    assert_eq!(position.work_used(), used);
                    scan = view.resume_edge_scan(&cx, position).unwrap();
                    assert_eq!(scan.work_used(), used);
                }
            }
            assert!(scan.is_finished());
            assert!(
                scan.next_candidate_with(&cx, &mut |_| -> Result<(), ()> {
                    panic!("finished scan must not revisit a publication")
                })
                .await
                .unwrap()
                .is_none()
            );
            let expected: Vec<_> = (0..BLOCKS)
                .flat_map(|block| [false, true].map(|high| EId(identity(block, high, BLOCKS))))
                .collect();
            assert_eq!(admissions, expected);
        }
        drop(held);
        drop(view);

        // The very same payloads require the ordinary merge when independent
        // publication ranges are inverted. Prove that this layout cannot run
        // under the allowance that just completed all three historical cuts.
        root.blocks.swap(0, 1);
        let inverted = store.put_root(&contexts.commit(), &root).await.unwrap();
        let mut view = store
            .open_buffered_root(&cx, inverted, pool.clone(), publication_limits(BLOCKS))
            .await
            .unwrap();
        let held = pool
            .reserve(&cx, pool.available().checked_sub(1_200_000).unwrap())
            .unwrap();
        let mut scan = view.edge_scan(&cx, CommitSeq(2)).unwrap();
        assert!(matches!(
            scan.next_candidate_with(&cx, &mut |_| Ok::<_, ()>(()))
                .await,
            Err(BufferedScanError::Read(BufferedReadError::Buffer(
                BufferError::Memory(MemoryError::ResourceExhausted { .. })
            )))
        ));
        assert!(scan.is_finished());
        drop(scan);
        drop(held);
    });
}

#[test]
fn relation_publication_proof_is_independent_of_unrelated_block_order() {
    run(|contexts, path| async move {
        let (store, id, _) = publication_fixture(&contexts, &path, 4, true).await;
        let cx = contexts.query();
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut view = store
            .open_buffered_root(&cx, id, pool, publication_limits(4))
            .await
            .unwrap();

        // Swapping the first two independent families invalidates the whole
        // root's publication proof, so the existing merge must still sort it.
        let mut scan = view.edge_scan(&cx, CommitSeq(2)).unwrap();
        let mut ids = Vec::new();
        while let Some(candidate) = scan
            .next_candidate_with(&cx, &mut |_| Ok::<_, ()>(()))
            .await
            .unwrap()
        {
            ids.push(candidate.eid);
            assert!(candidate.row.is_some());
            if let Some(state) = scan.state.as_ref() {
                assert!(state.publication.is_none());
            }
        }
        drop(scan);
        let expected: Vec<_> = (0..4)
            .flat_map(|block| [false, true].map(|high| EId(identity(block, high, 4))))
            .collect();
        assert_eq!(ids, expected);

        // R's own ranges are still disjoint and ordered. An unrelated S
        // family must neither disable its proof nor appear in its results.
        let mut scan = view.edge_scan_relation(&cx, CommitSeq(2), R).unwrap();
        let mut ids = Vec::new();
        while let Some(candidate) = scan
            .next_candidate_with(&cx, &mut |_| Ok::<_, ()>(()))
            .await
            .unwrap()
        {
            ids.push(candidate.eid);
            assert_eq!(candidate.row.unwrap().entry.relation, R);
            if let Some(state) = scan.state.as_ref() {
                assert!(state.publication.is_some());
                assert!(state.heads.capacity() <= 1);
            }
        }
        let expected: Vec<_> = [0, 2]
            .into_iter()
            .flat_map(|block| [false, true].map(|high| EId(identity(block, high, 4))))
            .collect();
        assert_eq!(ids, expected);
    });
}

#[test]
fn refusing_the_next_publication_after_resume_fuses_without_payload_access() {
    run(|contexts, path| async move {
        let (store, id, _) = publication_fixture(&contexts, &path, 3, false).await;
        let cx = contexts.query();
        let pool = MemoryPool::new(8 * 1024 * 1024, 0).unwrap();
        let mut view = store
            .open_buffered_root(&cx, id, pool, publication_limits(3))
            .await
            .unwrap();
        let mut scan = view.edge_scan(&cx, CommitSeq(2)).unwrap();
        for high in [false, true] {
            let candidate = scan
                .next_candidate_with(&cx, &mut |_| Ok::<_, ()>(()))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(candidate.eid, EId(identity(0, high, 3)));
        }
        assert!(scan.state.as_ref().unwrap().heads.is_empty());
        assert!(!scan.is_finished());
        let used = scan.work_used();
        let position = scan.into_state();
        let before = view.stats();
        let mut scan = view.resume_edge_scan(&cx, position).unwrap();
        assert_eq!(scan.work_used(), used);
        let mut calls = 0;
        assert!(matches!(
            scan.next_candidate_with(&cx, &mut |event| {
                assert_eq!(event, BufferedEdgeScanEvent::Work);
                calls += 1;
                Err::<(), _>("publication allowance exhausted")
            })
            .await,
            Err(BufferedScanError::Control(
                "publication allowance exhausted"
            ))
        ));
        assert_eq!(calls, 1);
        assert!(scan.is_finished());
        let position = scan.into_state();
        let after = view.stats();
        assert_eq!(after.hits + after.misses, before.hits + before.misses);
        let mut scan = view.resume_edge_scan(&cx, position).unwrap();
        assert!(
            scan.next_candidate_with(&cx, &mut |_| -> Result<(), ()> {
                panic!("a refused scan must stay terminal after resume")
            })
            .await
            .unwrap()
            .is_none()
        );
    });
}
