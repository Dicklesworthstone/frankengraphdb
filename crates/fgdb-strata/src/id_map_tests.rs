//! The hashed identity map answers exactly as an ordered map under every
//! operation sequence, including identities that all share one bucket.

use super::{IdKey, IdMap, IdSet};
use fgdb_types::{EId, VId};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// xorshift64*: deterministic, dependency-free.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

/// An identity whose halves never vary: every key lands in one bucket, so the
/// probe run fills and the overflow carries the rest.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct Colliding(u64);

impl IdKey for Colliding {
    fn halves(self) -> (u64, u64) {
        (7, 11)
    }
}

/// Apply `ops` random operations over `keys` distinct keys to both maps,
/// comparing every answer and, every so often, the whole contents.
fn agree<K: IdKey + std::fmt::Debug>(seed: u64, keys: &[K], ops: usize) {
    let mut rng = Rng(seed);
    let mut map = IdMap::new();
    let mut oracle = BTreeMap::new();
    for step in 0..ops {
        let key = keys[rng.below(keys.len() as u64) as usize];
        match rng.below(10) {
            0..=4 => {
                let value = rng.next();
                assert_eq!(
                    map.insert(key, value),
                    oracle.insert(key, value),
                    "step {step}"
                );
            }
            5..=7 => assert_eq!(map.remove(&key), oracle.remove(&key), "step {step}"),
            _ => {
                assert_eq!(map.get(&key), oracle.get(&key), "step {step}");
                assert_eq!(
                    map.contains_key(&key),
                    oracle.contains_key(&key),
                    "step {step}"
                );
            }
        }
        assert_eq!(map.len(), oracle.len(), "step {step}");
        if step % 257 == 0 {
            for probe in keys {
                assert_eq!(map.get(probe), oracle.get(probe), "step {step} {probe:?}");
            }
            let mut held: Vec<_> = map.iter().map(|(key, value)| (*key, *value)).collect();
            held.sort();
            assert_eq!(
                held,
                oracle.iter().map(|(k, v)| (*k, *v)).collect::<Vec<_>>()
            );
        }
    }
}

#[test]
fn an_identity_map_answers_as_an_ordered_map() {
    let mut rng = Rng(0x1_d3a9_0b5e);
    // Spread identities, as the keyed permutation issues them.
    let spread: Vec<EId> = (0..3_000).map(|_| EId(u128::from(rng.next()))).collect();
    agree(1, &spread, 60_000);
    // Structured identities a host might choose: both halves counting.
    let structured: Vec<VId> = (0..2_000u128).map(|n| VId((n << 64) | (n % 7))).collect();
    agree(2, &structured, 60_000);
    // Few keys, many removals and reinsertions: tombstones and rebuilds.
    let few: Vec<EId> = (1..=40u128).map(EId).collect();
    agree(3, &few, 30_000);
}

#[test]
fn identities_sharing_one_bucket_overflow_and_still_answer_exactly() {
    let colliding: Vec<Colliding> = (0..300).map(Colliding).collect();
    agree(4, &colliding, 40_000);
}

#[test]
fn equality_and_collection_ignore_insertion_order() {
    let forward: IdMap<EId, u32> = (0..500u32).map(|n| (EId(u128::from(n) * 977), n)).collect();
    let backward: IdMap<EId, u32> = (0..500u32)
        .rev()
        .map(|n| (EId(u128::from(n) * 977), n))
        .collect();
    assert_eq!(forward, backward);
    // A later pair replaces an earlier one with an equal key.
    let replaced: IdMap<EId, u32> = [(EId(1), 1), (EId(2), 2), (EId(1), 3)]
        .into_iter()
        .collect();
    assert_eq!(replaced.get(&EId(1)), Some(&3));
    assert_eq!(replaced.len(), 2);
    let set: IdSet<VId> = [VId(5), VId(9), VId(5)].into_iter().collect();
    let oracle: BTreeSet<VId> = [VId(5), VId(9)].into_iter().collect();
    assert_eq!(set.len(), oracle.len());
    assert!(set.contains(&VId(9)) && !set.contains(&VId(6)));
}

#[test]
fn known_unique_counts_preserve_the_ordinary_final_probe_layout() {
    fn capacities<T>(pages: &super::Pages<T>) -> Vec<usize> {
        pages.pages.iter().map(|page| page.0.capacity()).collect()
    }
    fn check<K: IdKey + std::fmt::Debug>(all_keys: &[K]) {
        let (keys, next) = all_keys.split_at(all_keys.len() - 9);
        let mut ordinary = IdMap::new();
        let mut reserved = IdMap::with_capacity(keys.len());
        let entry_base = reserved.entries.pages.as_ptr();
        let slot_base = reserved.slots.pages.as_ptr();
        let slots = reserved.slots.len();
        for (at, &key) in keys.iter().enumerate() {
            assert_eq!(ordinary.insert(key, at as u64), None);
            assert_eq!(reserved.insert(key, at as u64), None);
            assert_eq!(reserved.entries.pages.as_ptr(), entry_base);
            assert_eq!(reserved.slots.pages.as_ptr(), slot_base);
            assert_eq!(reserved.slots.len(), slots, "no intermediate rehash");
        }
        assert_eq!(reserved.entries, ordinary.entries);
        assert_eq!(capacities(&reserved.entries), capacities(&ordinary.entries));
        assert_eq!(reserved.slots, ordinary.slots);
        assert_eq!(capacities(&reserved.slots), capacities(&ordinary.slots));
        assert_eq!(reserved.overflow, ordinary.overflow);
        assert_eq!(reserved.tombstones, ordinary.tombstones);
        assert_eq!(reserved, ordinary);
        // Recovery must not move a whole-map allocation into the first
        // ordinary write. Follow both exact layouts through more inserts,
        // including growth boundaries and the empty-map case.
        for (at, &key) in next.iter().enumerate() {
            let value = keys.len() as u64 + at as u64;
            assert_eq!(reserved.insert(key, value), ordinary.insert(key, value));
            assert_eq!(reserved.entries, ordinary.entries);
            assert_eq!(capacities(&reserved.entries), capacities(&ordinary.entries));
            assert_eq!(reserved.slots, ordinary.slots);
            assert_eq!(capacities(&reserved.slots), capacities(&ordinary.slots));
            assert_eq!(reserved.overflow, ordinary.overflow);
        }
    }

    for count in [
        0, 1, 2, 31, 32, 33, 47, 48, 49, 63, 64, 65, 95, 96, 97, 127, 128, 129, 191, 192, 193, 255,
        256, 257, 383, 384, 385, 767, 768, 769, 1_535, 1_536, 1_537, 3_072, 3_073, 12_289,
    ] {
        let mut spread: Vec<_> = (0..count as u128 + 9)
            .map(|n| EId((n << 96) | (n.wrapping_mul(977) << 32) | (n % 11)))
            .collect();
        let mut collisions: Vec<_> = (0..count as u64 + 9).map(Colliding).collect();
        check(&spread);
        check(&collisions);
        // Rehashing must preserve the original insertion order, including
        // which of the colliding identities remain in bounded probe slots.
        spread.reverse();
        collisions.reverse();
        check(&spread);
        check(&collisions);
        let mut rng = Rng(0x8379_4ab1_8d02_4a77);
        for at in (1..spread.len()).rev() {
            let other = rng.below(at as u64 + 1) as usize;
            spread.swap(at, other);
            collisions.swap(at, other);
        }
        check(&spread);
        check(&collisions);
    }
}

#[derive(Debug)]
struct Counted {
    value: u64,
    copies: Arc<AtomicUsize>,
}

impl Clone for Counted {
    fn clone(&self) -> Self {
        self.copies.fetch_add(1, Ordering::Relaxed);
        Self {
            value: self.value,
            copies: Arc::clone(&self.copies),
        }
    }
}

#[test]
fn preparation_clones_share_tables_and_mutations_copy_only_touched_pages() {
    let copies = Arc::new(AtomicUsize::new(0));
    let count = super::PAGE_ENTRIES * 32;
    let original: IdMap<_, _> = (0..count)
        .map(|n| {
            (
                EId((1_u128 << 100) + n as u128),
                Counted {
                    value: n as u64,
                    copies: Arc::clone(&copies),
                },
            )
        })
        .collect();
    assert_eq!(copies.load(Ordering::Relaxed), 0);
    let mut updated = original.clone();
    assert!(Arc::ptr_eq(&updated.entries.pages, &original.entries.pages));
    assert!(Arc::ptr_eq(&updated.slots.pages, &original.slots.pages));
    assert!(Arc::ptr_eq(&updated.overflow, &original.overflow));
    assert_eq!(
        copies.load(Ordering::Relaxed),
        0,
        "clones borrow all records"
    );

    let key = EId((1_u128 << 100) + super::PAGE_ENTRIES as u128 + 3);
    updated.get_mut(&key).unwrap().value = u64::MAX;
    assert_eq!(copies.load(Ordering::Relaxed), super::PAGE_ENTRIES);
    let slot = updated.dense_slot(&key).unwrap();
    updated.at_slot_mut(slot).value = u64::MAX - 1;
    assert_eq!(copies.load(Ordering::Relaxed), super::PAGE_ENTRIES);
    assert_eq!(
        original.get(&key).unwrap().value,
        super::PAGE_ENTRIES as u64 + 3
    );
    assert_eq!(updated.get(&key).unwrap().value, u64::MAX - 1);
    assert_eq!(
        updated
            .entries
            .pages
            .iter()
            .zip(original.entries.pages.iter())
            .filter(|(a, b)| !Arc::ptr_eq(a, b))
            .count(),
        1,
    );

    copies.store(0, Ordering::Relaxed);
    let mut removed = original.clone();
    let removed_key = EId((1_u128 << 100) + 1);
    let last_key = EId((1_u128 << 100) + count as u128 - 1);
    assert_eq!(removed.remove(&removed_key).unwrap().value, 1);
    assert_eq!(copies.load(Ordering::Relaxed), 2 * super::PAGE_ENTRIES);
    assert_eq!(removed.dense_slot(&last_key), Some(1));
    assert_eq!(*removed.at_slot(1).0, last_key);
    assert_eq!(original.dense_slot(&last_key), Some(count as u32 - 1));
    assert_eq!(original.get(&removed_key).unwrap().value, 1);
    assert_eq!(original.len(), count);

    copies.store(0, Ordering::Relaxed);
    let mut appended = original.clone();
    appended.insert(
        EId(u128::MAX),
        Counted {
            value: u64::MAX,
            copies: Arc::clone(&copies),
        },
    );
    assert_eq!(
        copies.load(Ordering::Relaxed),
        0,
        "a new page copies no records"
    );
    assert!(original.get(&EId(u128::MAX)).is_none());
    assert!(
        appended
            .entries
            .pages
            .iter()
            .zip(original.entries.pages.iter())
            .all(|(a, b)| Arc::ptr_eq(a, b))
    );
    assert!(
        appended
            .slots
            .pages
            .iter()
            .zip(original.slots.pages.iter())
            .filter(|(a, b)| !Arc::ptr_eq(a, b))
            .count()
            <= 2,
        "a bounded probe touches at most two slot pages",
    );
}

#[test]
fn retained_folds_survive_removals_rehashes_and_colliding_overflow_updates() {
    fn check<K: IdKey + std::fmt::Debug>(keys: &[K]) {
        let original: IdMap<_, _> = keys
            .iter()
            .enumerate()
            .map(|(i, &k)| (k, i as u64))
            .collect();
        let mut fork = original.clone();
        let mut oracle: BTreeMap<_, _> = original.iter().map(|(&k, &v)| (k, v)).collect();
        for (i, key) in keys.iter().enumerate() {
            if i % 3 == 0 {
                assert_eq!(fork.remove(key), oracle.remove(key));
            } else {
                *fork.get_mut(key).unwrap() += 100;
                *oracle.get_mut(key).unwrap() += 100;
            }
        }
        let middle = fork.clone();
        let middle_oracle = oracle.clone();
        for &key in keys.iter().rev() {
            assert_eq!(fork.insert(key, u64::MAX), oracle.insert(key, u64::MAX));
        }
        for (i, key) in keys.iter().enumerate() {
            assert_eq!(original.get(key), Some(&(i as u64)));
            assert_eq!(middle.get(key), middle_oracle.get(key));
            assert_eq!(fork.get(key), oracle.get(key));
            let slot = fork.dense_slot(key).unwrap();
            assert_eq!(fork.at_slot(slot), (key, oracle.get(key).unwrap()));
        }
        for &key in keys.iter().rev() {
            assert_eq!(fork.remove(&key), oracle.remove(&key));
        }
        assert!(fork.is_empty());
        assert!(fork.entries.pages.is_empty());
        assert_eq!(original.len(), keys.len());
        assert_eq!(middle.len(), middle_oracle.len());
    }
    let count = super::PAGE_ENTRIES * 8 + 1;
    check(
        &(0..count)
            .map(|n| EId((n as u128) << 64 | n as u128))
            .collect::<Vec<_>>(),
    );
    check(&(0..count).map(|n| Colliding(n as u64)).collect::<Vec<_>>());
}

#[test]
fn appending_to_a_shared_partial_page_preserves_its_growth_capacity() {
    for count in [1, 3, 17, 65, super::PAGE_ENTRIES - 1] {
        let mut pages = super::Pages::new();
        for value in 0..count {
            pages.push(value);
        }
        let retained = pages.clone();
        pages.push(count);
        assert_eq!(
            retained.iter().copied().collect::<Vec<_>>(),
            (0..count).collect::<Vec<_>>()
        );
        assert_eq!(
            pages.iter().copied().collect::<Vec<_>>(),
            (0..=count).collect::<Vec<_>>()
        );
        assert!(pages.pages[0].0.capacity() <= super::PAGE_ENTRIES);
        assert!(pages.pages[0].0.capacity() >= retained.pages[0].0.capacity());
    }
}
