use super::*;
use std::collections::{BTreeMap, VecDeque};

fn policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(100_000, 100_000, 10_000_000, 10_000_000)
}

fn topology(pairs: &[(u128, u128, i128)]) -> ZSet<GraphValueRow> {
    ZSet::from_updates(
        pairs.iter().map(|&(left, right, count)| {
            (
                GraphValueRow::from_owned_values(vec![
                    GraphValue::Vertex(VId(left)),
                    GraphValue::Vertex(VId(right)),
                ]),
                ZWeight::from_i128(count),
            )
        }),
        LIMBS,
        &mut |_| Ok::<_, ()>(()),
    )
    .unwrap()
}

fn initial() -> ZSet<GraphValueRow> {
    topology(&[
        (0, 0, 1),
        (1, 1, 1),
        (2, 2, 1),
        (3, 3, 1),
        (4, 4, 1),
        (u128::MAX, u128::MAX, 1),
        (0, 1, 2),
        (1, 2, 1),
        (2, 3, 1),
        (3, 1, 1),
        (4, 0, 1),
        (3, u128::MAX, 1),
    ])
}

fn boot(profile: Profile, rows: &ZSet<GraphValueRow>) -> State {
    let mut state = State {
        selected: Definition {
            input: 0,
            endpoints: [0, 1],
            width: 2,
        },
        profile,
        paths: IncrementalShortestPaths::new(profile.source, profile.cutoff),
        columns: ["vertex".into(), "distance".into()],
        rows: ZSet::new(),
        last_delta: None,
        policy: policy(),
        frontier: CommitSeq(1),
        stats: StandingQueryStats::default(),
        failure: None,
    };
    let mut checkpoint = || Ok(());
    let mut meter = Meter {
        policy: policy(),
        stats: StandingQueryStats::default(),
        checkpoint: &mut checkpoint,
    };
    state.apply(rows, &mut meter).unwrap();
    state.last_delta = None;
    state
}

fn oracle(topology: &ZSet<GraphValueRow>, profile: Profile) -> ZSet<GraphValueRow> {
    let mut neighbors = BTreeMap::<VId, Vec<VId>>::new();
    for (row, count) in topology.iter() {
        assert!(count > &ZWeight::ZERO);
        let [GraphValue::Vertex(left), GraphValue::Vertex(right)] = row.values() else {
            panic!("vertex pair");
        };
        if profile.direction != Directedness::Reversed {
            neighbors.entry(*left).or_default().push(*right);
        }
        if profile.direction != Directedness::Directed {
            neighbors.entry(*right).or_default().push(*left);
        }
    }
    let mut reached = BTreeMap::from([(profile.source, 0_u64)]);
    let mut queue = VecDeque::from([profile.source]);
    while let Some(vertex) = queue.pop_front() {
        let distance = reached[&vertex];
        if profile.cutoff == Some(distance) {
            continue;
        }
        for next in neighbors.get(&vertex).into_iter().flatten() {
            if !reached.contains_key(next) {
                reached.insert(*next, distance + 1);
                queue.push_back(*next);
            }
        }
    }
    ZSet::from_updates(
        reached.into_iter().map(|(vertex, distance)| {
            (
                GraphValueRow::from_owned_values(vec![
                    GraphValue::Vertex(vertex),
                    GraphValue::Scalar(CanonicalScalar::Int(i64::try_from(distance).unwrap())),
                ]),
                ZWeight::ONE,
            )
        }),
        LIMBS,
        &mut |_| Ok::<_, ()>(()),
    )
    .unwrap()
}

#[test]
fn selected_topology_directions_cutoffs_and_native_deltas_match_independent_bfs() {
    for direction in [
        Directedness::Directed,
        Directedness::Reversed,
        Directedness::Undirected,
    ] {
        for cutoff in [None, Some(0), Some(1), Some(3)] {
            let profile = Profile {
                source: VId(0),
                cutoff,
                direction,
            };
            let mut integrated = initial();
            let mut state = boot(profile, &integrated);
            assert_eq!(state.rows, oracle(&integrated, profile));
            let mut delivered = state
                .rows
                .checked_clone(LIMBS, &mut |_| Ok::<_, ()>(()))
                .unwrap();
            for update in [
                topology(&[(0, 1, -1)]),
                topology(&[(0, 1, -1)]),
                topology(&[(0, 2, 1)]),
                topology(&[(1, 2, -1)]),
                topology(&[(3, 3, -1), (2, 3, -1), (3, 1, -1), (3, u128::MAX, -1)]),
                topology(&[(3, 3, 1), (3, 0, 1), (3, u128::MAX, 1)]),
            ] {
                integrated
                    .integrate(&update, LIMBS, &mut |_| Ok::<_, ()>(()))
                    .unwrap();
                let mut checkpoint = || Ok(());
                let mut meter = Meter {
                    policy: policy(),
                    stats: StandingQueryStats::default(),
                    checkpoint: &mut checkpoint,
                };
                state.apply(&update, &mut meter).unwrap();
                delivered
                    .integrate(state.delta().unwrap(), LIMBS, &mut |_| Ok::<_, ()>(()))
                    .unwrap();
                assert_eq!(state.rows, oracle(&integrated, profile));
                assert_eq!(state.rows, delivered);
            }
        }
    }
}

#[test]
fn every_adapter_control_refusal_keeps_topology_distances_and_sink_unchanged() {
    let profile = Profile {
        source: VId(0),
        cutoff: None,
        direction: Directedness::Undirected,
    };
    let baseline = initial();
    let change = topology(&[(0, 1, -2), (0, 2, 1)]);
    let old = boot(profile, &baseline);
    let mut candidate = boot(profile, &baseline);
    let mut events = 0;
    let mut checkpoint = || {
        events += 1;
        Ok(())
    };
    let mut meter = Meter {
        policy: policy(),
        stats: StandingQueryStats::default(),
        checkpoint: &mut checkpoint,
    };
    candidate.apply(&change, &mut meter).unwrap();
    let accepted = candidate
        .rows
        .checked_clone(LIMBS, &mut |_| Ok::<_, ()>(()))
        .unwrap();
    for refusal in 0..events {
        let mut candidate = boot(profile, &baseline);
        let mut seen = 0;
        let mut checkpoint = || {
            let at = seen;
            seen += 1;
            if at == refusal {
                Err(StandingQueryFailure::Interrupted)
            } else {
                Ok(())
            }
        };
        let mut meter = Meter {
            policy: policy(),
            stats: StandingQueryStats::default(),
            checkpoint: &mut checkpoint,
        };
        assert_eq!(
            candidate.apply(&change, &mut meter),
            Err(StandingQueryFailure::Interrupted)
        );
        assert_eq!(candidate.paths, old.paths, "refusal={refusal}");
        assert_eq!(candidate.rows, old.rows, "refusal={refusal}");
        assert_eq!(candidate.last_delta, old.last_delta);
        assert_eq!(candidate.frontier, old.frontier);
    }
    let mut checkpoint = || Ok(());
    let mut meter = Meter {
        policy: policy(),
        stats: StandingQueryStats::default(),
        checkpoint: &mut checkpoint,
    };
    let mut retry = boot(profile, &baseline);
    retry.apply(&change, &mut meter).unwrap();
    assert_eq!(retry.rows, accepted);
}

#[test]
fn source_lifetime_and_result_quota_refusals_are_atomic_before_row_publication() {
    let profile = Profile {
        source: VId(0),
        cutoff: None,
        direction: Directedness::Directed,
    };
    let baseline = topology(&[(0, 0, 1), (1, 1, 1), (2, 2, 1), (0, 1, 1)]);
    let old = boot(profile, &baseline);
    let mut candidate = boot(profile, &baseline);
    let mut checkpoint = || Ok(());
    let mut meter = Meter {
        policy: GqlQueryPolicy::new(1000, 2, 1_000_000, 1_000_000),
        stats: StandingQueryStats::default(),
        checkpoint: &mut checkpoint,
    };
    assert_eq!(
        candidate.apply(&topology(&[(1, 2, 1)]), &mut meter),
        Err(StandingQueryFailure::ResultBudget)
    );
    assert_eq!(candidate.paths, old.paths);
    assert_eq!(candidate.rows, old.rows);
    let mut checkpoint = || Ok(());
    let mut meter = Meter {
        policy: policy(),
        stats: StandingQueryStats::default(),
        checkpoint: &mut checkpoint,
    };
    assert_eq!(
        candidate.apply(&topology(&[(0, 0, -1), (0, 1, -1)]), &mut meter),
        Err(StandingQueryFailure::UnknownAnalyticSource)
    );
    assert_eq!(candidate.paths, old.paths);
    assert_eq!(candidate.rows, old.rows);
    assert_eq!(candidate.last_delta, None);
    candidate
        .apply(&topology(&[(1, 2, 1)]), &mut meter)
        .unwrap();
    assert_eq!(candidate.rows.len(), 3);
}
