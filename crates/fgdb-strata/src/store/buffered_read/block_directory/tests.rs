use super::*;
use asupersync::lab::run_async_under_lab;
use fgdb_types::{CommitSeq, EId, PurposeContexts, ids::ObjectId};

type Bounds = (u128, u64, u128, u128);

struct Fixture {
    blocks: Vec<BlockDescriptor>,
    routes: Routes,
}

fn fixture(summaries: impl Iterator<Item = super::super::BlockSummary>) -> Fixture {
    let extent = crate::tiered::buffer::ExtentKey::new(ObjectId([7; 32]), 0, 1, [8; 32]).unwrap();
    let blocks: Vec<_> = summaries
        .map(|summary| BlockDescriptor {
            block: extent,
            properties: None,
            rows: 2,
            summary: Some(summary),
        })
        .collect();
    let order = RelationOrder::inspect(&blocks, &mut || Ok::<_, ()>(())).unwrap();
    let routes = Routes::build(&blocks, order, &mut || Ok(())).unwrap();
    Fixture { blocks, routes }
}

fn ordered(bounds: &[Bounds]) -> Fixture {
    let summaries =
        bounds.iter().map(
            |&(source, relation, first, last)| super::super::BlockSummary {
                first_edge: (EId(first), CommitSeq(1)),
                last_edge: EId(last),
                source: VId(source),
                relation: RelationId(relation),
                first_destination: VId(first),
                last_destination: VId(last),
            },
        );
    fixture(summaries)
}

fn lookup(
    f: &Fixture,
    endpoint: u128,
    relation: Option<u64>,
    direction: BufferedEdgeDirection,
) -> (Vec<usize>, usize) {
    let mut candidates = Candidates::new(
        f.routes.incoming.len(),
        VId(endpoint),
        relation.map(RelationId),
        direction,
    );
    let mut work = 0;
    let mut result = Vec::new();
    while let Some(block) = candidates
        .next(
            &f.blocks,
            &f.routes.outgoing,
            &f.routes.incoming,
            &mut || {
                work += 1;
                Ok::<_, ()>(())
            },
        )
        .unwrap()
    {
        result.push(block);
    }
    result.sort_unstable();
    (result, work)
}

fn oracle(
    bounds: &[Bounds],
    endpoint: u128,
    relation: Option<u64>,
    direction: BufferedEdgeDirection,
) -> Vec<usize> {
    bounds
        .iter()
        .enumerate()
        .filter_map(|(block, &(source, rel, first, last))| {
            let selected = relation.is_none_or(|r| r == rel)
                && match direction {
                    BufferedEdgeDirection::Outgoing => source == endpoint,
                    BufferedEdgeDirection::Incoming => first <= endpoint && endpoint <= last,
                    BufferedEdgeDirection::Undirected => {
                        source == endpoint || (first <= endpoint && endpoint <= last)
                    }
                };
            selected.then_some(block)
        })
        .collect()
}

#[test]
fn descriptor_candidates_equal_linear_oracle_with_overlaps_and_full_width_identities() {
    let mut bounds = vec![
        (0, 0, 0, 0),
        (u128::MAX, u64::MAX, 0, u128::MAX),
        (7, 1, 7, 7),
        (7, 1, 7, 7),
        (7, 2, 3, 19),
        (11, 1, 1, u128::MAX - 1),
        (12, 0, u128::MAX, u128::MAX),
    ];
    let mut seed = 0xb17c_a928_615bu128;
    for at in 0..256 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let source = seed;
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let first = seed;
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let last = seed;
        bounds.push(if at % 3 == 0 {
            (
                source % 31,
                at % 3,
                first.min(last) % 31,
                first.max(last) % 31 + 31,
            )
        } else {
            (source, at % 3, first.min(last), first.max(last))
        });
    }
    let f = ordered(&bounds);
    let mut endpoints = vec![0, 1, 7, 12, 31, u128::MAX];
    for &(source, _, first, last) in &bounds {
        for value in [source, first, last] {
            endpoints.extend([value.saturating_sub(1), value, value.saturating_add(1)]);
        }
    }
    for endpoint in endpoints {
        for relation in [None, Some(0), Some(1), Some(3), Some(u64::MAX)] {
            for direction in [
                BufferedEdgeDirection::Outgoing,
                BufferedEdgeDirection::Incoming,
                BufferedEdgeDirection::Undirected,
            ] {
                let (actual, _) = lookup(&f, endpoint, relation, direction);
                assert_eq!(
                    actual,
                    oracle(&bounds, endpoint, relation, direction),
                    "{endpoint} {relation:?} {direction:?}"
                );
                assert!(
                    actual.windows(2).all(|pair| pair[0] < pair[1]),
                    "no duplicate block"
                );
            }
        }
    }
    assert_eq!(
        lookup(&ordered(&[]), 0, None, BufferedEdgeDirection::Undirected),
        (vec![], 0)
    );
}

#[test]
fn disjoint_routing_is_logarithmic_and_wide_incoming_ranges_do_not_inflate_outgoing_seeks() {
    let count: usize = 4096;
    let bounds: Vec<_> = (0..count)
        .rev()
        .map(|at| {
            (
                at as u128 * 4,
                (at % 3) as u64,
                at as u128 * 4,
                at as u128 * 4 + 1,
            )
        })
        .collect();
    let f = ordered(&bounds);
    for endpoint in [0, 1, 2, 17, 1023, 4097, 16381, 16382, u128::MAX] {
        for direction in [
            BufferedEdgeDirection::Outgoing,
            BufferedEdgeDirection::Incoming,
        ] {
            let (actual, visits) = lookup(&f, endpoint, None, direction);
            assert_eq!(actual, oracle(&bounds, endpoint, None, direction));
            assert!(
                visits <= 2 * (count.ilog2() as usize + 1),
                "{endpoint}: {visits}"
            );
        }
    }
    let wide: Vec<_> = bounds
        .iter()
        .map(|&(source, relation, _, _)| (source, relation, 0, u128::MAX))
        .collect();
    let f = ordered(&wide);
    for endpoint in [0, 1, 1024, u128::MAX] {
        let (_, work) = lookup(&f, endpoint, None, BufferedEdgeDirection::Outgoing);
        // An outgoing seek is the lower-bound search (at most ilog2 + 1
        // steps), one unit per matching block and one terminal check of the
        // next descriptor: a matching endpoint costs ilog2 + 3, measured 15
        // at 4,096 blocks.
        assert!(work <= count.ilog2() as usize + 3);
    }
    let (actual, work) = lookup(&f, 7, None, BufferedEdgeDirection::Incoming);
    assert_eq!(actual, (0..count).collect::<Vec<_>>());
    assert_eq!(work, count);
    assert!(size_of::<Candidates>() <= 2048, "no allocated overlap bag");
}

#[test]
fn every_descriptor_seek_control_can_refuse_before_inspection() {
    let bounds = [
        (7, 1, 0, 100),
        (7, 2, 7, 7),
        (8, 1, 0, 9),
        (0, 1, 0, u128::MAX),
    ];
    let f = ordered(&bounds);
    for direction in [
        BufferedEdgeDirection::Outgoing,
        BufferedEdgeDirection::Incoming,
        BufferedEdgeDirection::Undirected,
    ] {
        for endpoint in [0, 7, 8, u128::MAX] {
            let (_, total) = lookup(&f, endpoint, None, direction);
            for stop in 1..=total {
                let mut cursor =
                    Candidates::new(f.routes.incoming.len(), VId(endpoint), None, direction);
                let mut calls = 0;
                loop {
                    match cursor.next(
                        &f.blocks,
                        &f.routes.outgoing,
                        &f.routes.incoming,
                        &mut || {
                            calls += 1;
                            if calls == stop { Err(stop) } else { Ok(()) }
                        },
                    ) {
                        Ok(Some(_)) => {}
                        Err(at) => {
                            assert_eq!((at, calls), (stop, stop));
                            break;
                        }
                        Ok(None) => panic!("refusal {stop} skipped"),
                    }
                }
            }
        }
    }
}

fn root_lookup(
    f: &Fixture,
    vertices: &[VId],
    relation: Option<u64>,
    direction: BufferedEdgeDirection,
) -> (Vec<usize>, usize) {
    let mut cursor = RootCandidates::new(
        f.routes.incoming.len(),
        vertices,
        relation.map(RelationId),
        direction,
    );
    let mut work = 0;
    let mut result = Vec::new();
    while let Some(block) = cursor
        .next(
            &f.blocks,
            &f.routes.outgoing,
            &f.routes.incoming,
            &mut || {
                work += 1;
                Ok::<_, ()>(())
            },
        )
        .unwrap()
    {
        result.push(block);
    }
    (result, work)
}

#[test]
fn complete_root_domains_equal_linear_oracle_without_duplicate_descriptors() {
    let mut bounds = vec![
        (0, 0, 0, 0),
        (u128::MAX, u64::MAX, 0, u128::MAX),
        (7, 1, 7, 7),
        (7, 1, 7, 7),
        (7, 2, 3, 19),
        (11, 1, 1, u128::MAX - 1),
        (12, 0, u128::MAX, u128::MAX),
    ];
    for at in 0..64u128 {
        bounds.push((at * 4, (at % 3) as u64, at % 31, at % 31 + 31));
    }
    let f = ordered(&bounds);
    let domain = [0, 1, 7, 12, 31, 63, u128::MAX - 1, u128::MAX];
    for mask in 0..1usize << domain.len() {
        let vertices: Vec<_> = domain
            .iter()
            .enumerate()
            .filter_map(|(bit, &vertex)| (mask & (1 << bit) != 0).then_some(VId(vertex)))
            .collect();
        for relation in [None, Some(0), Some(1), Some(3), Some(u64::MAX)] {
            for direction in [
                BufferedEdgeDirection::Outgoing,
                BufferedEdgeDirection::Incoming,
                BufferedEdgeDirection::Undirected,
            ] {
                let (mut actual, _) = root_lookup(&f, &vertices, relation, direction);
                actual.sort_unstable();
                let expected: Vec<_> = bounds
                    .iter()
                    .enumerate()
                    .filter_map(|(block, &(source, rel, first, last))| {
                        (relation.is_none_or(|r| r == rel)
                            && vertices.iter().any(|&VId(vertex)| match direction {
                                BufferedEdgeDirection::Outgoing => source == vertex,
                                BufferedEdgeDirection::Incoming => {
                                    first <= vertex && vertex <= last
                                }
                                BufferedEdgeDirection::Undirected => {
                                    source == vertex || (first <= vertex && vertex <= last)
                                }
                            }))
                        .then_some(block)
                    })
                    .collect();
                assert_eq!(actual, expected, "{vertices:?} {relation:?} {direction:?}");
                assert!(actual.windows(2).all(|pair| pair[0] < pair[1]));
            }
        }
    }
    for direction in [
        BufferedEdgeDirection::Outgoing,
        BufferedEdgeDirection::Incoming,
        BufferedEdgeDirection::Undirected,
    ] {
        assert_eq!(root_lookup(&f, &[], None, direction), (vec![], 0));
        assert!(
            root_lookup(&ordered(&[]), &[VId(0), VId(u128::MAX)], None, direction)
                .0
                .is_empty()
        );
    }
}

#[test]
fn sparse_domain_routing_is_logarithmic_and_overlapping_domains_share_one_tree_walk() {
    for count in [16usize, 1024, 65536] {
        let bounds: Vec<_> = (0..count)
            .rev()
            .map(|at| {
                (
                    at as u128 * 4 + 1,
                    7,
                    at as u128 * 4 + 2,
                    at as u128 * 4 + 3,
                )
            })
            .collect();
        let f = ordered(&bounds);
        for endpoint in [0, 1, 2, count as u128 * 2 + 1, u128::MAX] {
            for direction in [
                BufferedEdgeDirection::Outgoing,
                BufferedEdgeDirection::Incoming,
                BufferedEdgeDirection::Undirected,
            ] {
                let (mut actual, work) = root_lookup(&f, &[VId(endpoint)], None, direction);
                actual.sort_unstable();
                assert_eq!(actual, oracle(&bounds, endpoint, None, direction));
                // Includes BOTH the count and initialization passes. This is
                // a logarithmic metadata bound, separate from payload faults
                // and later edge/history candidate work.
                assert!(
                    work * 2 <= 24 * (count.ilog2() as usize + 2),
                    "count={count} endpoint={endpoint} direction={direction:?} work={work}"
                );
            }
        }
    }

    let bounds: Vec<_> = (0..64).map(|at| (1000 + at, 7, 0, u128::MAX)).collect();
    let f = ordered(&bounds);
    let vertices: Vec<_> = (0..256).map(VId).collect();
    let (mut actual, work) = root_lookup(&f, &vertices, Some(7), BufferedEdgeDirection::Incoming);
    actual.sort_unstable();
    assert_eq!(actual, (0..bounds.len()).collect::<Vec<_>>());
    assert!(
        work < bounds.len() * vertices.len(),
        "no per-seed replay of broad ranges"
    );
}

#[test]
fn every_domain_route_checkpoint_preserves_the_selected_prefix_on_refusal() {
    let bounds = [
        (0, 1, 0, u128::MAX),
        (7, 1, 0, 100),
        (7, 2, 7, 7),
        (8, 1, 0, 9),
        (11, 1, 1, u128::MAX - 1),
        (u128::MAX, 1, u128::MAX, u128::MAX),
    ];
    let f = ordered(&bounds);
    let vertices = [VId(0), VId(7), VId(8), VId(40), VId(u128::MAX)];
    for relation in [None, Some(1), Some(3)] {
        for direction in [
            BufferedEdgeDirection::Outgoing,
            BufferedEdgeDirection::Incoming,
            BufferedEdgeDirection::Undirected,
        ] {
            let (expected, total) = root_lookup(&f, &vertices, relation, direction);
            for stop in 1..=total {
                let mut cursor = RootCandidates::new(
                    f.routes.incoming.len(),
                    &vertices,
                    relation.map(RelationId),
                    direction,
                );
                let mut calls = 0;
                let mut prefix = Vec::new();
                loop {
                    match cursor.next(
                        &f.blocks,
                        &f.routes.outgoing,
                        &f.routes.incoming,
                        &mut || {
                            calls += 1;
                            if calls == stop { Err(stop) } else { Ok(()) }
                        },
                    ) {
                        Ok(Some(block)) => prefix.push(block),
                        Err(at) => {
                            assert_eq!((at, calls), (stop, stop));
                            assert!(expected.starts_with(&prefix));
                            break;
                        }
                        Ok(None) => panic!("domain route skipped refusal {stop}"),
                    }
                }
            }
        }
    }
}

fn ordered_edges(bounds: &[(u128, u128)]) -> Fixture {
    ordered(
        &bounds
            .iter()
            .map(|&(first, last)| (0, 0, first, last))
            .collect::<Vec<_>>(),
    )
}

fn edge_lookup(ranges: &Fixture, eid: u128) -> (Vec<usize>, usize) {
    let mut candidates = EdgeCandidates::new(ranges.routes.edges.len(), EId(eid));
    let mut work = 0;
    let mut result = Vec::new();
    while let Some(block) = candidates
        .next(&ranges.blocks, &ranges.routes.edges, &mut || {
            work += 1;
            Ok::<_, ()>(())
        })
        .unwrap()
    {
        result.push(block);
    }
    result.sort_unstable();
    (result, work)
}

#[test]
fn edge_intervals_equal_linear_oracle_with_overlaps_and_full_width_identities() {
    let mut bounds = vec![
        (0, 0),
        (u128::MAX, u128::MAX),
        (0, u128::MAX),
        (7, 7),
        (7, 7),
        (3, 19),
        (1, u128::MAX - 1),
    ];
    let mut seed = 0xed6e_a928_615bu128;
    for at in 0..256 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let first = seed;
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let last = seed;
        bounds.push(if at % 3 == 0 {
            (first.min(last) % 31, first.max(last) % 31 + 31)
        } else {
            (first.min(last), first.max(last))
        });
    }
    let ranges = ordered_edges(&bounds);
    let mut probes = vec![0, 1, 7, 31, u128::MAX];
    for &(first, last) in &bounds {
        for value in [first, last] {
            probes.extend([value.saturating_sub(1), value, value.saturating_add(1)]);
        }
    }
    for eid in probes {
        let expected: Vec<_> = bounds
            .iter()
            .enumerate()
            .filter_map(|(block, &(first, last))| (first <= eid && eid <= last).then_some(block))
            .collect();
        let (actual, _) = edge_lookup(&ranges, eid);
        assert_eq!(actual, expected, "{eid}");
        assert!(actual.windows(2).all(|pair| pair[0] < pair[1]));
    }
    assert_eq!(edge_lookup(&ordered_edges(&[]), u128::MAX), (vec![], 0));
}

#[test]
fn edge_interval_point_work_is_logarithmic_or_proportional_to_overlaps() {
    let count: usize = 4096;
    let bounds: Vec<_> = (0..count)
        .rev()
        .map(|at| (at as u128 * 4, at as u128 * 4 + 1))
        .collect();
    let ranges = ordered_edges(&bounds);
    for eid in [0, 1, 2, 17, 1023, 4097, 16381, 16382, u128::MAX] {
        let (actual, work) = edge_lookup(&ranges, eid);
        let expected: Vec<_> = bounds
            .iter()
            .enumerate()
            .filter_map(|(block, &(first, last))| (first <= eid && eid <= last).then_some(block))
            .collect();
        assert_eq!(actual, expected);
        assert!(work <= 2 * (count.ilog2() as usize + 1), "{eid}: {work}");
    }
    let wide = ordered_edges(&vec![(0, u128::MAX); count]);
    let (actual, work) = edge_lookup(&wide, 7);
    assert_eq!(actual, (0..count).collect::<Vec<_>>());
    assert_eq!(work, count);
    assert!(
        size_of::<EdgeCandidates>() <= 2048,
        "no allocated overlap bag"
    );
}

#[test]
fn every_edge_interval_control_can_refuse_before_inspection() {
    let ranges = ordered_edges(&[(7, 7), (0, 9), (0, u128::MAX), (3, 19)]);
    for eid in [0, 7, 8, 20, u128::MAX] {
        let (_, total) = edge_lookup(&ranges, eid);
        for stop in 1..=total {
            let mut cursor = EdgeCandidates::new(ranges.routes.edges.len(), EId(eid));
            let mut calls = 0;
            loop {
                match cursor.next(&ranges.blocks, &ranges.routes.edges, &mut || {
                    calls += 1;
                    if calls == stop { Err(stop) } else { Ok(()) }
                }) {
                    Ok(Some(_)) => {}
                    Err(at) => {
                        assert_eq!((at, calls), (stop, stop));
                        break;
                    }
                    Ok(None) => panic!("refusal {stop} skipped"),
                }
            }
        }
    }
}

fn ordered_relations(relations: &[u64]) -> Fixture {
    ordered(
        &relations
            .iter()
            .map(|&relation| (0, relation, 0, 0))
            .collect::<Vec<_>>(),
    )
}

fn relation_lookup(blocks: &Fixture, relation: u64) -> (Vec<usize>, usize, usize) {
    let mut seeks = 0;
    let mut cursor = RelationBlocks::new(
        &blocks.blocks,
        &blocks.routes.relations,
        RelationId(relation),
        &mut || {
            seeks += 1;
            Ok::<_, ()>(())
        },
    )
    .unwrap();
    let count = cursor.len();
    let mut visits = 0;
    let mut result = Vec::new();
    while let Some(block) = cursor
        .next(&blocks.routes.relations, &mut || {
            visits += 1;
            Ok::<_, ()>(())
        })
        .unwrap()
    {
        result.push(block);
    }
    assert_eq!((result.len(), cursor.len()), (count, 0));
    (result, seeks, visits)
}

#[test]
fn relation_ranges_preserve_publication_order_and_full_width_identities() {
    let mut relations = vec![u64::MAX, 7, 0, 7, 1, u64::MAX, 7, 0];
    let mut seed = 0xa17e_968b_3741u64;
    for at in 0..256 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        relations.push(if at % 3 == 0 { seed % 11 } else { seed });
    }
    let blocks = ordered_relations(&relations);
    let mut probes = vec![0, 1, 2, 7, 8, u64::MAX - 1, u64::MAX];
    for &relation in &relations {
        probes.extend([
            relation.saturating_sub(1),
            relation,
            relation.saturating_add(1),
        ]);
    }
    for relation in probes {
        let expected: Vec<_> = relations
            .iter()
            .enumerate()
            .filter_map(|(block, &candidate)| (candidate == relation).then_some(block))
            .collect();
        let (actual, _, visits) = relation_lookup(&blocks, relation);
        assert_eq!(actual, expected, "{relation}");
        assert_eq!(visits, expected.len());
        assert!(actual.windows(2).all(|pair| pair[0] < pair[1]));
    }
    for relation in [0, u64::MAX] {
        assert_eq!(
            relation_lookup(&ordered_relations(&[]), relation),
            (vec![], 0, 0)
        );
    }
}

#[test]
fn relation_seek_work_is_logarithmic_in_unrelated_history() {
    for unrelated in [0, 16, 4096] {
        let mut relations = vec![7, 7, 7];
        relations.extend((0..unrelated).map(|at| if at % 2 == 0 { 0 } else { u64::MAX }));
        let blocks = ordered_relations(&relations);
        for relation in [6, 7, 8, u64::MAX - 1] {
            let (actual, seeks, visits) = relation_lookup(&blocks, relation);
            let expected = if relation == 7 { vec![0, 1, 2] } else { vec![] };
            assert_eq!(actual, expected);
            assert_eq!(visits, expected.len());
            assert!(
                seeks <= 2 * (blocks.blocks.len().ilog2() as usize + 1),
                "{unrelated} unrelated blocks, relation {relation}: {seeks} seeks"
            );
        }
    }
    assert_eq!(size_of::<RelationBlocks>(), 2 * size_of::<usize>());
}

#[test]
fn every_relation_seek_and_selected_descriptor_can_refuse_before_consumption() {
    let blocks = ordered_relations(&[u64::MAX, 7, 0, 7, 1, u64::MAX, 7, 0]);
    for relation in [0, 1, 2, 7, 8, u64::MAX] {
        let (expected, seeks, _) = relation_lookup(&blocks, relation);
        for stop in 1..=seeks {
            let mut calls = 0;
            let error = RelationBlocks::new(
                &blocks.blocks,
                &blocks.routes.relations,
                RelationId(relation),
                &mut || {
                    calls += 1;
                    if calls == stop { Err(stop) } else { Ok(()) }
                },
            )
            .err()
            .expect("every seek comparison must observe refusal");
            assert_eq!((error, calls), (stop, stop));
        }
        let mut cursor = RelationBlocks::new(
            &blocks.blocks,
            &blocks.routes.relations,
            RelationId(relation),
            &mut || Ok::<_, ()>(()),
        )
        .unwrap();
        for block in expected {
            let remaining = cursor.len();
            let mut calls = 0;
            assert_eq!(
                cursor.next(&blocks.routes.relations, &mut || {
                    calls += 1;
                    Err("refused")
                }),
                Err("refused")
            );
            assert_eq!((cursor.len(), calls), (remaining, 1));
            assert_eq!(
                cursor.next(&blocks.routes.relations, &mut || Ok::<_, ()>(())),
                Ok(Some(block))
            );
        }
        assert_eq!(
            cursor.next(&blocks.routes.relations, &mut || Err("unused")),
            Ok(None)
        );
    }
}

#[test]
fn publication_ordered_directories_take_linear_metered_work() {
    let n = 1024;
    let bounds: Vec<_> = (0..n as u128).map(|v| (v, 7, v, v)).collect();
    let f = ordered(&bounds);
    let mut work = 0;
    let mut control = || {
        work += 1;
        Ok(())
    };
    let order = RelationOrder::inspect(&f.blocks, &mut control).unwrap();
    let routes = Routes::build(&f.blocks, order, &mut control).unwrap();
    // One descriptor and two interval maxima per block, plus four ordered
    // indexes with one comparison per adjacent pair.
    assert_eq!(work, 3 * n + 4 * (n - 1));
    assert!(routes.outgoing.iter().copied().eq(0..n));
    assert!(matches!(routes.relations, RelationOrdinals::Publication(len) if len == n));
}

#[test]
fn dense_relation_runs_fit_without_an_ordinal_array_and_gaps_keep_publication_offsets() {
    let (_, report) = run_async_under_lab(0xb0_14, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root).query();
        let labels: Vec<u64> = (0..1024)
            .map(|i| if i < 512 { 0 } else { u64::MAX })
            .collect();
        let mut blocks = ordered_relations(&labels).blocks;
        let dense_bytes = blocks.len() * (size_of::<usize>() + 2 * size_of::<Interval>());
        let dense = MemoryPool::new(dense_bytes, 0).unwrap();
        let indexed = MemoryPool::new(dense_bytes + blocks.len() * size_of::<usize>(), 0).unwrap();
        for stage in 0..3 {
            if stage == 1 {
                blocks[511].summary = None;
                blocks[511].rows = 0;
            } else if stage == 2 {
                // The order inversion is separated by the empty descriptor.
                blocks[510].summary.as_mut().unwrap().relation = RelationId(9);
                blocks[512].summary.as_mut().unwrap().relation = RelationId(1);
            }
            if stage != 0 {
                assert!(matches!(
                    BlockDirectory::new(&blocks, &cx, &dense, &mut || Ok(())),
                    Err(BufferedReadError::Memory(
                        MemoryError::ResourceExhausted { .. }
                    ))
                ));
                assert_eq!(dense.used(), 0);
            }
            let pool = if stage == 0 { &dense } else { &indexed };
            let directory = BlockDirectory::new(&blocks, &cx, pool, &mut || Ok(())).unwrap();
            assert_eq!(pool.used(), pool.limit());
            for relation in [
                RelationId(0),
                RelationId(1),
                RelationId(9),
                RelationId(u64::MAX),
            ] {
                let expected = blocks
                    .iter()
                    .enumerate()
                    .filter_map(|(at, d)| {
                        d.summary
                            .is_some_and(|s| s.relation == relation)
                            .then_some(at)
                    })
                    .collect::<Vec<_>>();
                let mut cursor = directory
                    .relation_blocks(&blocks, relation, &mut || Ok::<_, ()>(()))
                    .unwrap();
                assert_eq!(cursor.len(), expected.len());
                for at in expected {
                    assert_eq!(
                        directory.next_relation(&mut cursor, &mut || Err(())),
                        Err(())
                    );
                    assert_eq!(
                        directory.next_relation(&mut cursor, &mut || Ok::<_, ()>(())),
                        Ok(Some(at))
                    );
                }
                assert_eq!(
                    directory.next_relation(&mut cursor, &mut || Err(())),
                    Ok(None)
                );
            }
            drop(directory);
            assert_eq!(pool.used(), 0);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn routing_construction_is_charged_before_allocation_and_every_refusal_refunds() {
    let (_, report) = run_async_under_lab(0xb0_13, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let extent =
            crate::tiered::buffer::ExtentKey::new(ObjectId([7; 32]), 0, 1, [8; 32]).unwrap();
        let mut blocks: Vec<_> = (0..17)
            .rev()
            .map(|at| BlockDescriptor {
                block: extent,
                properties: None,
                rows: 2,
                summary: Some(super::super::BlockSummary {
                    first_edge: (EId(at), CommitSeq(1)),
                    last_edge: EId(at),
                    source: VId(at * 4),
                    relation: RelationId((at % 3) as u64),
                    first_destination: VId(at * 4),
                    last_destination: VId(at * 4 + 1),
                }),
            })
            .collect();
        blocks.push(BlockDescriptor {
            block: extent,
            properties: None,
            summary: None,
            rows: 0,
        });
        let bytes = blocks.len() * (2 * size_of::<usize>() + 2 * size_of::<Interval>());
        let short = MemoryPool::new(bytes - 1, 0).unwrap();
        let mut calls = 0;
        assert!(matches!(
            BlockDirectory::new(&blocks, &cx, &short, &mut || {
                calls += 1;
                Ok(())
            }),
            Err(BufferedReadError::Memory(
                MemoryError::ResourceExhausted { .. }
            ))
        ));
        assert_eq!((calls, short.used()), (1, 0));
        let pool = MemoryPool::new(bytes, 0).unwrap();
        calls = 0;
        let directory = BlockDirectory::new(&blocks, &cx, &pool, &mut || {
            calls += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(
            (
                directory.routes.outgoing.len(),
                directory.routes.incoming.len(),
                directory.routes.edges.len(),
                directory.routes.relations.len(),
            ),
            (17, 17, 17, 17)
        );
        assert_eq!(pool.used(), bytes);
        for relation in [
            RelationId(0),
            RelationId(1),
            RelationId(2),
            RelationId(u64::MAX),
        ] {
            let mut cursor = directory
                .relation_blocks(&blocks, relation, &mut || Ok::<_, ()>(()))
                .unwrap();
            let mut actual = Vec::new();
            while let Some(block) = directory
                .next_relation(&mut cursor, &mut || Ok::<_, ()>(()))
                .unwrap()
            {
                actual.push(block);
            }
            let expected: Vec<_> = blocks
                .iter()
                .enumerate()
                .filter_map(|(block, descriptor)| {
                    descriptor
                        .summary
                        .is_some_and(|summary| summary.relation == relation)
                        .then_some(block)
                })
                .collect();
            assert_eq!(actual, expected);
        }
        drop(directory);
        assert_eq!(pool.used(), 0);
        for stop in 1..=calls {
            let mut seen = 0;
            let failure = BlockDirectory::new(&blocks, &cx, &pool, &mut || {
                seen += 1;
                if seen == stop {
                    Err(BufferedReadError::Limit {
                        resource: "block directory test control",
                        requested: seen,
                        limit: stop - 1,
                    })
                } else {
                    Ok(())
                }
            });
            assert!(matches!(failure, Err(BufferedReadError::Limit { .. })));
            assert_eq!((seen, pool.used()), (stop, 0));
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn admission_hints_match_independent_family_predecessors_and_inclusive_edge_ranges() {
    let options = [
        (3, 1, 0, 1),
        (2, 1, 1, 2),
        (3, 2, 0, 3),
        (3, 1, 7, 9),
        (2, 2, u128::MAX, u128::MAX),
    ];
    for mut code in 0..options.len().pow(5) {
        let bounds = std::array::from_fn::<_, 5, _>(|_| {
            let item = options[code % options.len()];
            code /= options.len();
            item
        });
        let f = ordered(&bounds);
        let mut hints: Vec<_> = (0..bounds.len())
            .map(|previous| HistoryHint {
                previous,
                isolated: false,
            })
            .collect();
        f.routes
            .fill_history_hints(&f.blocks, &mut hints, &mut || Ok::<_, ()>(()))
            .unwrap();
        for (at, &(source, relation, first, last)) in bounds.iter().enumerate() {
            let prior = bounds[..at]
                .iter()
                .rposition(|&(s, r, _, _)| (s, r) == (source, relation))
                .unwrap_or(at);
            assert_eq!(hints[at].previous, prior, "{bounds:?}");
            assert_eq!(
                hints[at].isolated,
                bounds
                    .iter()
                    .enumerate()
                    .all(|(other, &(_, _, lo, hi))| other == at || hi < first || last < lo),
                "{bounds:?}"
            );
        }
    }
}

fn sequence_references(last_sequences: &[u64]) -> Vec<crate::root::BlockRef> {
    last_sequences
        .iter()
        .map(|&last| crate::root::BlockRef {
            block_id: ObjectId([7; 32]),
            first_seq: CommitSeq(0),
            last_seq: CommitSeq(last),
        })
        .collect()
}

#[test]
fn post_seal_routes_preserve_publication_order_across_nonmonotone_spans_and_refusals() {
    let (_, report) = run_async_under_lab(0xb0_15, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root).query();
        let labels = [7, 9, 7, 0, 9, 7, 7, u64::MAX, 0, 7, 9, 7, 7, 7, 9, 7, 0];
        let mut blocks = ordered_relations(&labels).blocks;
        // A gap retains its original root ordinal, but never enters a route.
        blocks[5].summary = None;
        blocks[5].rows = 0;
        let references = sequence_references(&[
            90,
            2,
            5,
            100,
            17,
            99,
            4,
            u64::MAX,
            1,
            90,
            100,
            1,
            18,
            5,
            4,
            17,
            90,
        ]);
        let pool = MemoryPool::new(1 << 20, 0).unwrap();
        let mut directory = BlockDirectory::new(&blocks, &cx, &pool, &mut || Ok(())).unwrap();
        directory
            .prepare_sequences(&references, &cx, &pool, &mut || Ok(()))
            .unwrap();
        for relation in [0, 7, 8, 9, u64::MAX] {
            for after in [0, 4, 5, 17, 90, 100, u64::MAX] {
                let expected: Vec<_> = blocks
                    .iter()
                    .zip(&references)
                    .enumerate()
                    .filter_map(|(at, (descriptor, reference))| {
                        (descriptor
                            .summary
                            .is_some_and(|s| s.relation == RelationId(relation))
                            && reference.last_seq > CommitSeq(after))
                        .then_some(at)
                    })
                    .collect();
                let selected = directory
                    .relation_suffix(&blocks, RelationId(relation), CommitSeq(after), &mut || {
                        Ok::<_, ()>(())
                    })
                    .unwrap();
                let mut suffix = selected;
                let mut actual = Vec::new();
                let mut visits = 0;
                while let Some(at) = directory
                    .next_suffix(&references, &mut suffix, &mut || {
                        visits += 1;
                        Ok::<_, ()>(())
                    })
                    .unwrap()
                {
                    actual.push(at);
                }
                assert_eq!(actual, expected, "relation={relation}, after={after}");
                assert_eq!(
                    directory.next_suffix(&references, &mut suffix, &mut || Err("unused")),
                    Ok(None)
                );

                // Refuse every possible visited node, then resume. A failed
                // control cannot consume the pending node or reorder winners.
                for stop in 1..=visits {
                    let mut suffix = selected;
                    let mut seen = 0;
                    let mut actual = Vec::new();
                    loop {
                        match directory.next_suffix(&references, &mut suffix, &mut || {
                            seen += 1;
                            if seen == stop { Err("pause") } else { Ok(()) }
                        }) {
                            Ok(Some(at)) => actual.push(at),
                            Err("pause") => break,
                            result => panic!("missed requested refusal: {result:?}"),
                        }
                    }
                    assert_eq!(seen, stop);
                    while let Some(at) = directory
                        .next_suffix(&references, &mut suffix, &mut || Ok::<_, ()>(()))
                        .unwrap()
                    {
                        actual.push(at);
                    }
                    assert_eq!(actual, expected, "refusal at node {stop}");
                }
            }
        }
        drop(directory);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn fixed_post_seal_suffix_prunes_growing_history_with_logarithmic_directory_work() {
    let (_, report) = run_async_under_lab(0xb0_16, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root).query();
        let mut measurements = Vec::new();
        for count in [64_usize, 1024, 16_384, 65_536] {
            let f = ordered_relations(&vec![7; count]);
            let mut last = vec![1; count];
            let selected = [1, count / 2, count - 2];
            for &at in &selected {
                last[at] = 2;
            }
            let references = sequence_references(&last);
            let pool = MemoryPool::new(count * size_of::<usize>(), 0).unwrap();
            let mut setup = 0;
            let sequences =
                SequenceDirectory::new(&f.routes.relations, &references, &cx, &pool, &mut || {
                    setup += 1;
                    Ok(())
                })
                .unwrap();
            assert_eq!(setup, count + 2);
            assert_eq!(pool.used(), count * size_of::<usize>());

            // Keep the previous full scan live in this same invocation.
            let mut linear_work = 0;
            let mut linear_control = || {
                linear_work += 1;
                Ok::<_, ()>(())
            };
            let mut linear = RelationBlocks::new(
                &f.blocks,
                &f.routes.relations,
                RelationId(7),
                &mut linear_control,
            )
            .unwrap();
            let mut expected = Vec::new();
            while let Some(at) = linear
                .next(&f.routes.relations, &mut linear_control)
                .unwrap()
            {
                if references[at].last_seq > CommitSeq(1) {
                    expected.push(at);
                }
            }

            let mut indexed_work = 0;
            let mut indexed_control = || {
                indexed_work += 1;
                Ok::<_, ()>(())
            };
            let range = RelationBlocks::new(
                &f.blocks,
                &f.routes.relations,
                RelationId(7),
                &mut indexed_control,
            )
            .unwrap();
            let mut suffix = RelationSuffix::new(count, range, CommitSeq(1));
            let mut actual = Vec::new();
            while let Some(at) = suffix
                .next(
                    &f.routes.relations,
                    &sequences,
                    &references,
                    &mut indexed_control,
                )
                .unwrap()
            {
                actual.push(at);
            }
            assert_eq!(actual, expected);
            assert_eq!(actual, selected);
            assert!(indexed_work < linear_work);
            assert!(indexed_work <= 16 * count.ilog2() as usize + 24);
            measurements.push((count, linear_work, indexed_work));
            drop(sequences);
            assert_eq!(pool.used(), 0);
        }
        eprintln!("native suffix routing (blocks, full visits, indexed visits): {measurements:?}");
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn sequence_directory_setup_is_exactly_charged_atomic_and_reusable() {
    let (_, report) = run_async_under_lab(0xb0_17, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root).query();
        let f = ordered_relations(&[7; 17]);
        let references = sequence_references(&(1..=17).collect::<Vec<_>>());
        let pool = MemoryPool::new(1 << 20, 0).unwrap();
        let mut directory = BlockDirectory::new(&f.blocks, &cx, &pool, &mut || Ok(())).unwrap();
        let baseline = pool.used();
        let bytes = f.blocks.len() * size_of::<usize>();
        let held = pool.reserve(&cx, pool.available() - bytes + 1).unwrap();
        assert!(matches!(
            directory.prepare_sequences(&references, &cx, &pool, &mut || Ok(())),
            Err(BufferedReadError::Memory(
                MemoryError::ResourceExhausted { .. }
            ))
        ));
        assert!(directory.sequences.is_none());
        drop(held);
        assert_eq!(pool.used(), baseline);
        for stop in 1..=references.len() + 2 {
            let mut seen = 0;
            assert!(matches!(
                directory.prepare_sequences(&references, &cx, &pool, &mut || {
                    seen += 1;
                    if seen == stop {
                        Err(BufferedReadError::Limit {
                            resource: "sequence directory setup",
                            requested: seen,
                            limit: stop - 1,
                        })
                    } else {
                        Ok(())
                    }
                }),
                Err(BufferedReadError::Limit { .. })
            ));
            assert_eq!(seen, stop);
            assert!(directory.sequences.is_none());
            assert_eq!(pool.used(), baseline);
        }
        directory
            .prepare_sequences(&references, &cx, &pool, &mut || Ok(()))
            .unwrap();
        let sequences = directory.sequences.as_ref().unwrap();
        assert_eq!(sequences.maxima.capacity() * size_of::<usize>(), bytes);
        assert_eq!(sequences._charge.bytes(), bytes);
        assert_eq!(pool.used(), baseline + bytes);
        directory
            .prepare_sequences(&references, &cx, &pool, &mut || {
                panic!("an existing directory needs no second setup")
            })
            .unwrap();
        assert_eq!(pool.used(), baseline + bytes);
        directory.clear_sequences();
        assert_eq!(pool.used(), baseline);
        directory
            .prepare_sequences(&references, &cx, &pool, &mut || Ok(()))
            .unwrap();
        assert_eq!(pool.used(), baseline + bytes);
        drop(directory);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
