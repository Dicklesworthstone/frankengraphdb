//! Exact feasibility of all-different edge scopes with overlapping ID pools.
use super::{EId, GlaExecutionEvent, MAX_JOIN_RELATIONS, VId};

/// A system of distinct representatives applies independently to each clique.
/// Overlapping non-clique constraints must retain their pairwise semantics.
pub(super) fn disjoint_cliques(earlier: &[Vec<usize>]) -> Option<Vec<u128>> {
    const { assert!(MAX_JOIN_RELATIONS <= u128::BITS as usize) };
    let mut groups = Vec::new();
    let mut owner = [0_usize; MAX_JOIN_RELATIONS];
    for (atom, neighbors) in earlier.iter().enumerate() {
        let bit = 1_u128 << atom;
        if let Some(&first) = neighbors.first() {
            let group = owner[first];
            let mask = neighbors
                .iter()
                .fold(0_u128, |mask, &lo| mask | (1_u128 << lo));
            if groups[group] != mask {
                return None;
            }
            groups[group] |= bit;
            owner[atom] = group;
        } else {
            owner[atom] = groups.len();
            groups.push(bit);
        }
    }
    Some(groups)
}

pub(super) fn has_witness<E>(
    pools: &[&[(VId, VId, EId)]],
    groups: &[u128],
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<bool, E> {
    // Only assigned IDs need storage. Even a million parallel edges add
    // nothing to the matching workspace. Different scopes may reuse an ID.
    let mut chosen = [EId(0); MAX_JOIN_RELATIONS];
    for &group in groups {
        let mut matched = 0_u128;
        let mut remaining = group;
        while remaining != 0 {
            let atom = remaining.trailing_zeros() as usize;
            remaining &= remaining - 1;
            let mut visited = 0;
            if !augment(atom, pools, matched, &mut chosen, &mut visited, control)? {
                return Ok(false);
            }
            matched |= 1_u128 << atom;
        }
    }
    Ok(true)
}

/// Search the alternating graph from an unmatched atom. Reassignments along a
/// successful path are installed on unwind. A failed search changes no IDs.
fn augment<E>(
    atom: usize,
    pools: &[&[(VId, VId, EId)]],
    matched: u128,
    chosen: &mut [EId; MAX_JOIN_RELATIONS],
    visited: &mut u128,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<bool, E> {
    *visited |= 1_u128 << atom;
    for &(_, _, candidate) in pools[atom] {
        control(GlaExecutionEvent::Work)?;
        let mut owners = matched;
        let mut owner = None;
        while owners != 0 {
            control(GlaExecutionEvent::Work)?;
            let slot = owners.trailing_zeros() as usize;
            owners &= owners - 1;
            if chosen[slot] == candidate {
                owner = Some(slot);
                break;
            }
        }
        if let Some(slot) = owner
            && (*visited & (1_u128 << slot) != 0
                || !augment(slot, pools, matched, chosen, visited, control)?)
        {
            continue;
        }
        chosen[atom] = candidate;
        return Ok(true);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::convert::Infallible;

    fn rows(ids: &[u128]) -> Vec<(VId, VId, EId)> {
        ids.iter().map(|&id| (VId(1), VId(2), EId(id))).collect()
    }

    #[test]
    fn overlapping_scopes_do_not_imply_an_extra_inequality() {
        assert_eq!(disjoint_cliques(&[vec![], vec![0], vec![1]]), None);
        assert_eq!(disjoint_cliques(&[vec![], vec![], vec![0, 1]]), None);
        assert_eq!(
            disjoint_cliques(&[vec![], vec![], vec![0], vec![1]]),
            Some(vec![5, 10])
        );
    }

    #[test]
    fn overlapping_domains_match_an_independent_occurrence_oracle() {
        let domains: Vec<_> = (0_u8..8)
            .map(|mask| {
                let ids = (0..3)
                    .filter(|&id| mask & (1_u8 << id) != 0)
                    .collect::<Vec<_>>();
                rows(&ids)
            })
            .chain([rows(&[0, 0, u128::MAX])])
            .collect();
        for a in &domains {
            for b in &domains {
                for c in &domains {
                    let pools = [a.as_slice(), b.as_slice(), c.as_slice()];
                    for edges in [0_u8, 1, 2, 4, 7] {
                        let mut earlier = vec![vec![], vec![], vec![]];
                        for (bit, hi, lo) in [(1, 1, 0), (2, 2, 0), (4, 2, 1)] {
                            if edges & bit != 0 {
                                earlier[hi].push(lo);
                            }
                        }
                        let groups = disjoint_cliques(&earlier).unwrap();
                        let expected = a.iter().any(|x| {
                            b.iter().any(|y| {
                                c.iter().any(|z| {
                                    (edges & 1 == 0 || x.2 != y.2)
                                        && (edges & 2 == 0 || x.2 != z.2)
                                        && (edges & 4 == 0 || y.2 != z.2)
                                })
                            })
                        });
                        assert_eq!(
                            has_witness(&pools, &groups, &mut |_| Ok::<_, Infallible>(())),
                            Ok(expected)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn hall_deficiency_refuses_without_visiting_factorial_prefixes() {
        // Ten atoms compete for nine identities. A larger eleventh pool
        // makes the union of all candidates large enough, but cannot help.
        let small = rows(&(0..9).collect::<Vec<_>>());
        let larger = rows(&(0..20).collect::<Vec<_>>());
        let mut pools = vec![small.as_slice(); 10];
        pools.insert(1, larger.as_slice());
        let clique = [(1_u128 << pools.len()) - 1];
        let budget = |limit| {
            let mut work = 0;
            move |_| {
                work += 1;
                if work > limit { Err(()) } else { Ok(()) }
            }
        };
        assert_eq!(has_witness(&pools, &clique, &mut budget(4)), Err(()));
        assert_eq!(has_witness(&pools, &clique, &mut budget(50_000)), Ok(false));
    }
}
