//! Score a union of term postings in (document, lexical term) order.
//! Dense intersections use a linear pass; sparse unions advance a min-heap.
use super::{Bm25Config, CorpusStats, TextSegment, saturation};
use crate::ranking::{Ranked, retain_best};
use crate::{BeaconError, WorkControl};
use fgdb_types::VId;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, btree_map};
use std::iter::Peekable;
use std::sync::Arc;

pub(super) struct ScoringTerm<'a> {
    pub idf: f64,
    pub groups: &'a [usize],
    pub postings: Peekable<btree_map::Iter<'a, VId, Arc<Vec<u64>>>>,
}

/// A min-heap only pays off when per-document scans would inspect many
/// untouched term streams. Heap replacement may compare both children per
/// level. Keep narrow or dense posting sets on their existing linear kernel.
pub(super) fn prefer_heap(streams: usize, postings: u128, documents: usize) -> bool {
    streams >= 8
        && postings * ((2 * heap_work(streams)) as u128)
            < postings.min(documents as u128) * streams as u128
}

fn heap_work(size: usize) -> usize {
    1 + size.checked_ilog2().unwrap_or(0) as usize
}

impl TextSegment {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn score_sparse_union<'a>(
        &self,
        streams: impl ExactSizeIterator<Item = ScoringTerm<'a>>,
        required_groups: usize,
        config: &Bm25Config,
        corpus: &CorpusStats,
        limit: usize,
        eligible: &impl Fn(VId) -> bool,
        best: &mut BinaryHeap<Ranked>,
        work: &mut dyn WorkControl,
    ) -> Result<(), BeaconError> {
        let count = streams.len();
        work.reserve_scratch(count.saturating_mul(2))?;
        let mut terms = Vec::new();
        terms
            .try_reserve_exact(count)
            .map_err(|_| BeaconError::ResourceLimit {
                resource: "text posting streams",
                limit: count,
            })?;
        let mut heads = Vec::new();
        heads
            .try_reserve_exact(count)
            .map_err(|_| BeaconError::ResourceLimit {
                resource: "text posting frontier",
                limit: count,
            })?;
        for (slot, mut term) in streams.enumerate() {
            work.charge(1)?;
            if let Some(&(&id, _)) = term.postings.peek() {
                heads.push(Reverse((id, slot)));
            }
            terms.push(term);
        }
        work.charge(heads.len())?;
        let mut heads = BinaryHeap::from(heads);
        // A term can satisfy several fuzzy input groups. Stamp the document
        // that last covered each group so sparse candidates need no full reset.
        let mut covered = Vec::new();
        work.charge(required_groups)?;
        work.reserve_scratch(required_groups)?;
        covered
            .try_reserve_exact(required_groups)
            .map_err(|_| BeaconError::ResourceLimit {
                resource: "text group coverage",
                limit: required_groups,
            })?;
        covered.resize(required_groups, None);
        let average = corpus.total_length as f64 / corpus.documents as f64;
        while let Some(&Reverse((id, _))) = heads.peek() {
            work.charge(1)?;
            let visible = eligible(id);
            let length = *self
                .lengths
                .get(&id)
                .ok_or(BeaconError::Invariant("posting has no document length"))?;
            let norm = 1.0 - config.b + config.b * length as f64 / average;
            let mut score = 0.0;
            let mut matched = 0;
            while heads.peek().is_some_and(|Reverse((head, _))| *head == id) {
                work.charge(heap_work(heads.len()))?;
                let mut head = heads.peek_mut().expect("current document has a posting");
                let Reverse((head_id, slot)) = &mut *head;
                let term = &mut terms[*slot];
                let (_, positions) = term
                    .postings
                    .next()
                    .ok_or(BeaconError::Invariant("posting cursor disappeared"))?;
                if visible {
                    score += term.idf * saturation(config.k1, norm, positions.len() as f64);
                    if required_groups != 0 {
                        for &group in term.groups {
                            work.charge(1)?;
                            if covered[group] != Some(id) {
                                covered[group] = Some(id);
                                matched += 1;
                            }
                        }
                    }
                }
                if let Some(&(&next, _)) = term.postings.peek() {
                    *head_id = next;
                } else {
                    std::collections::binary_heap::PeekMut::pop(head);
                }
            }
            if visible && matched == required_groups {
                if !score.is_finite() {
                    return Err(BeaconError::Invariant("non-finite BM25 score"));
                }
                work.charge(heap_work(best.len()))?;
                retain_best(
                    best,
                    Ranked {
                        cost: -score,
                        id,
                        slot: 0,
                    },
                    limit,
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Bm25, BooleanTextQuery, EditDistance, TextMatch, WorkBudget};

    #[test]
    fn wide_sparse_unions_match_boolean_scores_with_a_sublinear_per_document_budget() {
        let terms: Vec<_> = (0..64).map(|i| format!("t{i:02}")).collect();
        let query = terms.join(" ");
        let mut build = WorkBudget::new(usize::MAX);
        let index = Bm25::build(
            Bm25Config::default(),
            (0..4096).map(|i| {
                let first = &terms[i % terms.len()];
                let text = if i % 13 == 0 {
                    format!("{first} {first} {}", terms[(i + 5) % terms.len()])
                } else {
                    first.clone()
                };
                (VId((1_u128 << 100) + i as u128), text)
            }),
            &mut build,
        )
        .unwrap();
        let eligible = |id: VId| id.0 % 7 != 0;
        let reference = index
            .search_boolean(
                BooleanTextQuery {
                    optional: &query,
                    ..Default::default()
                },
                97,
                eligible,
                &mut build,
            )
            .unwrap();
        // A single probe of each term per document already exceeds this
        // bound; ranking, analysis and all heap maintenance also fit inside it.
        let budget = 4096 * 32;
        for mode in [
            TextMatch::Any,
            TextMatch::Fuzzy {
                distance: EditDistance::Zero,
                require_all: false,
                max_expansions: terms.len(),
            },
        ] {
            let mut work = WorkBudget::new(budget);
            let actual = index.search(&query, 97, mode, eligible, &mut work).unwrap();
            assert_eq!(actual, reference);
            let spent = budget - work.remaining();
            assert!(matches!(
                index.search(&query, 97, mode, eligible, &mut WorkBudget::new(spent - 1)),
                Err(BeaconError::WorkBudgetExceeded)
            ));
        }
    }
}
