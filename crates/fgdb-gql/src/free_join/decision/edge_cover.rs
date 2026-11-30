//! Exact fractional edge covers for bounded unary/binary join patterns.

/// Compute twice the AGM exponent. In the dual LP, each variable has a price
/// in [0, 1] and the prices at the two distinct endpoints of an atom sum to
/// at most 1. An isolated variable is supplied by a scan or a diagonal atom
/// and costs exactly 1. Complementing the prices turns the maximization into
/// |V| minus a minimum fractional vertex cover of the ordinary binary edges.
///
/// Duplicate each vertex into a left and a right copy, and add both orientations
/// of every binary edge. A fractional cover lifts to both copies at twice the
/// cost; averaging the two copies maps any cover back at half the cost. By
/// König's theorem the bipartite minimum cover equals a maximum matching.
/// Thus 2 * |V| - |matching| is exact, including on odd cycles.
///
/// Construction takes O(V + E) space and augmenting paths take O(V * (V + E))
/// time. The compiler bounds the variable and relation counts before this call.
pub(super) fn twice_fractional_cover(
    variable_count: usize,
    edges: impl Iterator<Item = (usize, usize)>,
) -> u32 {
    let mut neighbors = vec![Vec::new(); variable_count];
    for (u, v) in edges {
        // A repeated variable in one relation is a unary constraint, not two
        // independent endpoints whose prices would be added.
        if u != v {
            neighbors[u].push(v);
            neighbors[v].push(u);
        }
    }
    let mut matched_left = vec![None; variable_count];
    let mut seen_right = vec![false; variable_count];
    let mut matches = 0;
    for left in 0..variable_count {
        seen_right.fill(false);
        if augment(left, &neighbors, &mut matched_left, &mut seen_right) {
            matches += 1;
        }
    }
    2 * variable_count as u32 - matches
}

fn augment(
    left: usize,
    neighbors: &[Vec<usize>],
    matched_left: &mut [Option<usize>],
    seen_right: &mut [bool],
) -> bool {
    for &right in &neighbors[left] {
        if seen_right[right] {
            continue;
        }
        seen_right[right] = true;
        if matched_left[right]
            .is_none_or(|prior| augment(prior, neighbors, matched_left, seen_right))
        {
            matched_left[right] = Some(left);
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_independent_dual_lp_on_every_five_variable_graph() {
        let possible: Vec<_> = (0..5).flat_map(|v| (0..v).map(move |u| (u, v))).collect();
        for subset in 0..1 << possible.len() {
            let edges: Vec<_> = possible
                .iter()
                .copied()
                .enumerate()
                .filter_map(|(i, edge)| (subset & (1 << i) != 0).then_some(edge))
                .collect();
            // A dual optimum is half-integral. Enumerate all prices {0, 1/2, 1}.
            let expected = (0..3_u32.pow(5))
                .filter_map(|mut state| {
                    let prices: [u32; 5] = std::array::from_fn(|_| {
                        let price = state % 3;
                        state /= 3;
                        price
                    });
                    edges
                        .iter()
                        .all(|&(u, v)| prices[u] + prices[v] <= 2)
                        .then(|| prices.iter().sum::<u32>())
                })
                .max()
                .unwrap();
            assert_eq!(
                twice_fractional_cover(5, edges.into_iter()),
                expected,
                "subset {subset}"
            );
        }
    }

    #[test]
    fn wide_odd_cycle_diagonals_and_duplicates() {
        let cycle = (0..11).map(|u| (u, (u + 1) % 11));
        assert_eq!(twice_fractional_cover(11, cycle.clone()), 11);
        // Two more variables: one scanned, one covered by a diagonal.
        let repeated = cycle.clone().chain(cycle.rev()).chain([(11, 11), (0, 0)]);
        assert_eq!(twice_fractional_cover(13, repeated), 15);
    }
}
