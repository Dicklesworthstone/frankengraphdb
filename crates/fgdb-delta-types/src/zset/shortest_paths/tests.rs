use super::*;
use std::collections::VecDeque;

const LIMBS: LimbLimit = LimbLimit::new(4);

fn allow(_: ZSetEvent) -> Result<(), usize> {
    Ok(())
}

fn vertices(updates: &[(u32, i128)]) -> ZSet<u32> {
    ZSet::from_updates(
        updates.iter().map(|&(v, w)| (v, ZWeight::from_i128(w))),
        LIMBS,
        &mut allow,
    )
    .unwrap()
}

fn edges(updates: &[(u32, u32, i128)]) -> ZSet<(u32, u32)> {
    ZSet::from_updates(
        updates
            .iter()
            .map(|&(s, t, w)| ((s, t), ZWeight::from_i128(w))),
        LIMBS,
        &mut allow,
    )
    .unwrap()
}

fn all_vertices(n: u32) -> ZSet<u32> {
    vertices(&(0..n).map(|v| (v, 1)).collect::<Vec<_>>())
}

fn input(mask: u32) -> ZSet<(u32, u32)> {
    edges(
        &(0..9)
            .filter(|bit| mask & (1 << bit) != 0)
            .map(|bit| (bit / 3, bit % 3, 1))
            .collect::<Vec<_>>(),
    )
}

// Independent FIFO BFS over the complete input bag, with no retained distance
// levels, invalidation boundaries or arrangements from the incremental kernel.
fn oracle(input: &ZSet<(u32, u32)>, source: u32, cutoff: Option<u64>) -> ZSet<(u32, u64)> {
    let mut distances = BTreeMap::from([(source, 0_u64)]);
    let mut pending = VecDeque::from([source]);
    while let Some(vertex) = pending.pop_front() {
        let depth = distances[&vertex];
        if cutoff == Some(depth) {
            continue;
        }
        for (&(left, right), count) in input.iter() {
            assert!(count > &ZWeight::ZERO);
            if left == vertex && !distances.contains_key(&right) {
                distances.insert(right, depth + 1);
                pending.push_back(right);
            }
        }
    }
    ZSet::from_updates(
        distances.into_iter().map(|row| (row, ZWeight::ONE)),
        LIMBS,
        &mut allow,
    )
    .unwrap()
}

fn snapshot(operator: &IncrementalShortestPaths<u32>) -> ZSet<(u32, u64)> {
    ZSet::from_updates(
        operator.distances().map(|(&v, &d)| ((v, d), ZWeight::ONE)),
        LIMBS,
        &mut allow,
    )
    .unwrap()
}

fn boot(input: &ZSet<(u32, u32)>, cutoff: Option<u64>) -> IncrementalShortestPaths<u32> {
    let mut operator = IncrementalShortestPaths::new(0, cutoff);
    operator
        .prepare(&all_vertices(8), input, LIMBS, &mut allow)
        .unwrap()
        .commit();
    operator
}

#[test]
fn all_three_vertex_graphs_match_independent_bfs_across_mixed_support_changes() {
    for cutoff in [None, Some(0), Some(1), Some(2)] {
        for before in 0..512 {
            let initial = input(before);
            let expected_before = oracle(&initial, 0, cutoff);
            let flips = (0..9)
                .map(|a| 1 << a)
                .chain((0..9).flat_map(|a| (a + 1..9).map(move |b| (1 << a) | (1 << b))))
                .chain(std::iter::once(511));
            let mut operator = boot(&initial, cutoff);
            assert_eq!(snapshot(&operator), expected_before);
            for flip in flips {
                let after = input(before ^ flip);
                let update = after.minus(&initial, LIMBS, &mut allow).unwrap();
                let expected_after = oracle(&after, 0, cutoff);
                let expected_delta = expected_after
                    .minus(&expected_before, LIMBS, &mut allow)
                    .unwrap();
                let pending = operator
                    .prepare(&ZSet::new(), &update, LIMBS, &mut allow)
                    .unwrap();
                assert_eq!(pending.row_count(), expected_after.len());
                assert_eq!(
                    *pending.delta(),
                    expected_delta,
                    "before={before}, flip={flip}, cutoff={cutoff:?}"
                );
                pending.commit();
                assert_eq!(snapshot(&operator), expected_after);
                let inverse = update.negated(LIMBS, &mut allow).unwrap();
                operator
                    .prepare(&ZSet::new(), &inverse, LIMBS, &mut allow)
                    .unwrap()
                    .commit();
                assert_eq!(snapshot(&operator), expected_before);
            }
        }
    }
}

#[test]
fn deterministic_multigraph_ticks_match_bfs_with_longer_replacement_paths() {
    for cutoff in [None, Some(0), Some(1), Some(3), Some(7)] {
        let mut random = 0x79a0_47e1_u64;
        let mut counts = [[0_i128; 8]; 8];
        let mut integrated = ZSet::new();
        let mut operator = boot(&integrated, cutoff);
        for tick in 0..400 {
            let mut changes = Vec::new();
            for _ in 0..(tick % 7 + 1) {
                random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
                let source = ((random >> 24) % 8) as usize;
                let target = ((random >> 40) % 8) as usize;
                let change = if counts[source][target] > 0 && random & 1 == 0 {
                    -1
                } else {
                    1
                };
                counts[source][target] += change;
                changes.push((source as u32, target as u32, change));
            }
            let update = edges(&changes);
            integrated.integrate(&update, LIMBS, &mut allow).unwrap();
            let expected = oracle(&integrated, 0, cutoff);
            let delta = operator
                .prepare(&ZSet::new(), &update, LIMBS, &mut allow)
                .unwrap()
                .commit();
            assert!(
                delta
                    .iter()
                    .all(|(_, weight)| weight.to_i128().is_some_and(|w| w == -1 || w == 1))
            );
            assert_eq!(
                snapshot(&operator),
                expected,
                "tick={tick}, cutoff={cutoff:?}"
            );
        }
    }
}

#[test]
fn alternate_shortest_witnesses_parallel_arcs_cycles_and_cutoffs() {
    let initial = edges(&[
        (0, 1, 2),
        (0, 2, 1),
        (1, 3, 1),
        (2, 3, 1),
        (3, 4, 1),
        (4, 3, 1),
        (0, 5, 1),
        (5, 6, 1),
        (6, 7, 1),
        (7, 3, 1),
    ]);
    let mut operator = boot(&initial, None);
    for update in [edges(&[(0, 1, -1)]), edges(&[(0, 1, -1)])] {
        let pending = operator
            .prepare(&ZSet::new(), &update, LIMBS, &mut allow)
            .unwrap();
        assert_eq!(
            pending.affected_vertices(),
            usize::from(!pending.delta().is_empty())
        );
        pending.commit();
    }
    assert_eq!(operator.distance(&3), Some(2));
    operator
        .prepare(&ZSet::new(), &edges(&[(0, 2, -1)]), LIMBS, &mut allow)
        .unwrap()
        .commit();
    assert_eq!(operator.distance(&3), Some(4));
    assert_eq!(operator.distance(&4), Some(5));
    operator
        .prepare(&ZSet::new(), &edges(&[(7, 3, -1)]), LIMBS, &mut allow)
        .unwrap()
        .commit();
    assert_eq!(operator.distance(&3), None);
    assert_eq!(operator.distance(&4), None);
    assert_eq!(operator.distance(&0), Some(0));
}

#[test]
fn vertex_lifetimes_source_failure_and_endpoint_cascades_are_atomic() {
    let initial = edges(&[(0, 1, 1), (1, 2, 1)]);
    let mut operator = boot(&initial, None);
    let expected = boot(&initial, None);
    assert!(matches!(
        operator.prepare(
            &vertices(&[(0, -1)]),
            &edges(&[(0, 1, -1)]),
            LIMBS,
            &mut allow
        ),
        Err(ShortestPathError::MissingSource)
    ));
    assert_eq!(operator, expected);
    assert!(matches!(
        operator.prepare(&vertices(&[(1, -1)]), &ZSet::new(), LIMBS, &mut allow),
        Err(ShortestPathError::MissingEndpoint)
    ));
    assert_eq!(operator, expected);
    operator
        .prepare(
            &vertices(&[(1, -1)]),
            &edges(&[(0, 1, -1), (1, 2, -1)]),
            LIMBS,
            &mut allow,
        )
        .unwrap()
        .commit();
    assert_eq!(snapshot(&operator), oracle(&ZSet::new(), 0, None));
    operator
        .prepare(&vertices(&[(1, 2)]), &initial, LIMBS, &mut allow)
        .unwrap()
        .commit();
    assert_eq!(snapshot(&operator), oracle(&initial, 0, None));
    let pending = operator
        .prepare(&vertices(&[(1, -1)]), &ZSet::new(), LIMBS, &mut allow)
        .unwrap();
    assert!(pending.delta().is_empty());
    pending.commit();
    assert_eq!(operator.distance(&2), Some(2));
    let mut absent = IncrementalShortestPaths::new(99_u32, None);
    assert!(matches!(
        absent.prepare(&all_vertices(8), &initial, LIMBS, &mut allow),
        Err(ShortestPathError::MissingSource)
    ));
    assert_eq!(absent, IncrementalShortestPaths::new(99, None));
}

#[test]
fn every_control_refusal_and_dropped_guard_preserves_all_arrangements() {
    let initial = edges(&[(0, 1, 2), (1, 2, 1), (2, 3, 1), (3, 2, 1), (0, 4, 1)]);
    let update = edges(&[(0, 1, -2), (4, 2, 1), (3, 5, 1)]);
    let mut operator = boot(&initial, None);
    let expected = boot(&initial, None);
    let mut events = 0;
    let pending = operator
        .prepare(&ZSet::new(), &update, LIMBS, &mut |_| {
            events += 1;
            Ok::<_, usize>(())
        })
        .unwrap();
    drop(pending);
    assert_eq!(operator, expected);
    for refusal in 0..events {
        let mut at = 0;
        let result = operator.prepare(&ZSet::new(), &update, LIMBS, &mut |_| {
            let current = at;
            at += 1;
            if current == refusal {
                Err(refusal)
            } else {
                Ok(())
            }
        });
        assert!(
            matches!(result, Err(ShortestPathError::Delta(ZSetError::Control(value))) if value == refusal)
        );
        assert_eq!(operator, expected, "refusal={refusal}");
    }
    operator
        .prepare(&ZSet::new(), &update, LIMBS, &mut allow)
        .unwrap()
        .commit();
    let final_input = initial.plus(&update, LIMBS, &mut allow).unwrap();
    assert_eq!(snapshot(&operator), oracle(&final_input, 0, None));
}

#[test]
fn invalid_negative_counts_leave_state_retryable() {
    let initial = edges(&[(0, 1, 1)]);
    let mut operator = boot(&initial, None);
    let expected = boot(&initial, None);
    assert!(matches!(
        operator.prepare(&ZSet::new(), &edges(&[(0, 1, -2)]), LIMBS, &mut allow),
        Err(ShortestPathError::NegativeEdgeMultiplicity)
    ));
    assert_eq!(operator, expected);
    assert!(matches!(
        operator.prepare(&vertices(&[(1, -2)]), &ZSet::new(), LIMBS, &mut allow),
        Err(ShortestPathError::NegativeVertexMultiplicity)
    ));
    assert_eq!(operator, expected);
    assert!(matches!(
        operator.prepare(&ZSet::new(), &edges(&[(1, 99, 1)]), LIMBS, &mut allow),
        Err(ShortestPathError::MissingEndpoint)
    ));
    assert_eq!(operator, expected);
}

#[test]
fn changes_do_not_traverse_unaffected_reachable_or_disconnected_regions() {
    fn events(extra: bool) -> (usize, usize) {
        let mut input = vec![(0, 1, 2), (1, 2, 1), (0, 3, 1)];
        if extra {
            input.extend((4..4000).map(|v| (v, v + 1, 1)));
            input.push((0, 4, 1));
            input.extend((5000..9000).map(|v| (v, v + 1, 1)));
        }
        let mut operator = IncrementalShortestPaths::new(0_u32, None);
        operator
            .prepare(&all_vertices(9001), &edges(&input), LIMBS, &mut allow)
            .unwrap()
            .commit();
        let mut counts = Vec::new();
        for update in [edges(&[(0, 1, -1)]), edges(&[(0, 1, -1)])] {
            let mut events = 0;
            operator
                .prepare(&ZSet::new(), &update, LIMBS, &mut |_| {
                    events += 1;
                    Ok::<_, usize>(())
                })
                .unwrap()
                .commit();
            counts.push(events);
        }
        (counts[0], counts[1])
    }
    assert_eq!(events(false), events(true));
}
