//! `LocalDeltaBatchIndex` — the bounded authenticated window over committed
//! delta batches, and the frontier that says how far it reaches.
//!
//! **A delta index is not an append-only map** (plan:1928). It is a *window*:
//! entries exist for every commit sequence in `(retained_after_commit_seq,
//! frontier]` and for none outside it, and the interval is required to be a
//! **gap-free exact map**. Both halves of that matter — a gap makes "the deltas
//! since N" unanswerable, and an entry outside the window is a batch the
//! retention story says was already dropped.
//!
//! THE LAW THIS TYPE EXISTS TO MAKE UNBREAKABLE (plan:397): apply "inserts
//! `(next_commit_seq -> batch_ref)` into `LocalDeltaBatchIndex`, and advances
//! `local_delta_frontier` to that same commit sequence **in the same state
//! transition**. The batch is therefore reachable from the candidate root at
//! the first crash point at which the commit exists; there is no separate Local
//! delta-publish command or unrooted interval."
//!
//! [`insert`](LocalDeltaBatchIndex::insert) admits each new batch and does
//! both jobs or neither. Already admitted windows can also be joined at
//! their authenticated boundary during recovery. There is deliberately no
//! `advance_frontier` and no `put_entry`: an API that could do one without the
//! other would let a commit exist whose batch is unreachable, which is the
//! interval the plan says must not exist. The invariant is maintained by
//! construction rather than checked afterwards.
//!
//! Plan:397 also enumerates the batch/index disagreements — "a missing,
//! duplicate, gapped, wrong-marker, or wrong-frontier insertion fails apply" —
//! and [`IndexError`] preserves that list, one arm each. The independent §5.2
//! arithmetic law adds the permanent `CommitSeqExhausted` refusal: the list of
//! malformed insertions does not authorize wrapping the global frontier.
//!
//! SUBSET NOTE (doctrine 7). The plan spells entries as
//! `StrongRef<LogicalDeltaBatch<LocalCommitted>>` and carries a
//! `retired_prefix_commitment` plus an `active_cut_ref`. The kinds are
//! `reserved` rather than `active` so the ref is not spellable, and the
//! commitment is a digest this crate cannot compute (`fgdb-crypto` is a higher
//! foundation position). Entries are therefore owned immutable values behind
//! process-local Arcs: each index retains its batches, and a cloned generation
//! shares their payloads. [`retire_prefix`](LocalDeltaBatchIndex::retire_prefix) *returns* the
//! batches it dropped so the consumer that owns hashing can commit to exactly
//! them. A commitment field stored here would be one nothing in this crate
//! could verify, and so one free to lie.

use crate::LogicalDeltaBatch;
use fgdb_types::{CommitSeq, CommitSeqExhausted as CommitSeqExhaustion};
use std::sync::Arc;

mod entries;
use entries::Entries;

/// Index format version (§16.6: durable formats are versioned from day one).
pub const INDEX_FORMAT_V1: u16 = 1;

/// Why an insertion or a retirement was refused.
///
/// The batch-disagreement arms are plan:397's enumeration verbatim, because a
/// caller that hits one needs to know which condition it hit — they have
/// different causes and different fixes. Sequence exhaustion is the separate
/// §5.2 permanent fail-closed condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexError {
    /// Sequence zero is the empty stream and cannot identify a committed
    /// boundary, even when the caller holds a commit capability.
    OriginAnchor,
    /// An admitted prefix and retained suffix do not meet at the same
    /// authenticated marker and source template, or their key ranges overlap.
    BoundaryMismatch { at: CommitSeq },
    /// The persisted frontier is the largest representable sequence, so no
    /// further batch can be assigned without wrapping to the reserved origin.
    CommitSeqExhausted(CommitSeqExhaustion),
    /// The batch's sequence is beyond `frontier + 1`: inserting it would leave
    /// a hole, making "the deltas since N" unanswerable for the skipped range.
    Gapped {
        expected: CommitSeq,
        found: CommitSeq,
    },
    /// The batch's sequence is at or below the frontier, so this window already
    /// covers it. Re-inserting would either duplicate an entry or silently
    /// replace one, and replacing is worse: the index would stop agreeing with
    /// the commit stream while still looking gap-free.
    Duplicate {
        frontier: CommitSeq,
        found: CommitSeq,
    },
    /// The batch's marker identity names a different commit sequence than the
    /// batch claims. One of the two is wrong and the index cannot tell which,
    /// so it refuses rather than pick.
    WrongMarker {
        batch_commit_seq: CommitSeq,
        marker_commit_seq: CommitSeq,
    },
    /// A local batch's own frontier must be its own commit sequence
    /// (plan:1926, `frontier: Local{commit_seq}`). Anything else is a batch
    /// built for a different role.
    WrongFrontier {
        commit_seq: CommitSeq,
        frontier: CommitSeq,
    },
    /// The durable index key and the batch stored under it name different
    /// commits. A decoder must preserve both values independently so
    /// verification can bind the map structure to the batch identity.
    WrongEntryKey { stored: CommitSeq, batch: CommitSeq },
    /// The declared index format is not one this build reads. Format is the
    /// first law verification enforces, because every other law is written
    /// against a format it does not know it has (fgdb-dzh4 item 1).
    UnsupportedFormat { format: u16 },
    /// A retirement that would move the retained floor past the frontier, or
    /// backwards. Either would leave the window describing an interval it does
    /// not hold.
    UnretirableInterval {
        retained_after: CommitSeq,
        frontier: CommitSeq,
        requested: CommitSeq,
    },
    /// A `since` cursor past the frontier. Clamping to the frontier would
    /// answer a question about the future with the present, and that answer
    /// would silently change meaning the moment the next commit lands.
    BeyondFrontier {
        asked: CommitSeq,
        frontier: CommitSeq,
    },
    /// A `since` cursor at or below a prefix the window no longer holds. The
    /// batches between the cursor and `retained_after` are gone; pretending
    /// the suffix is "everything since N" would emit a gapped stream.
    CursorRetired {
        asked: CommitSeq,
        retained_after: CommitSeq,
        frontier: CommitSeq,
    },
}

impl core::fmt::Display for IndexError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::OriginAnchor => f.write_str("the delta origin is not a committed boundary"),
            Self::BoundaryMismatch { at } => write!(f, "incompatible delta windows at {at:?}"),
            Self::CommitSeqExhausted(cause) => write!(f, "{cause}"),
            Self::Gapped { expected, found } => write!(
                f,
                "gapped insertion: expected commit_seq {expected:?}, found {found:?}"
            ),
            Self::Duplicate { frontier, found } => write!(
                f,
                "duplicate insertion: frontier is already {frontier:?}, found {found:?}"
            ),
            Self::WrongMarker {
                batch_commit_seq,
                marker_commit_seq,
            } => write!(
                f,
                "wrong marker: batch claims {batch_commit_seq:?}, its marker names {marker_commit_seq:?}"
            ),
            Self::WrongFrontier {
                commit_seq,
                frontier,
            } => write!(
                f,
                "wrong frontier: a local batch at {commit_seq:?} declares frontier {frontier:?}"
            ),
            Self::WrongEntryKey { stored, batch } => write!(
                f,
                "wrong entry key: index key {stored:?} stores a batch for {batch:?}"
            ),
            Self::UnsupportedFormat { format } => {
                write!(f, "index format {format} is not implemented")
            }
            Self::UnretirableInterval {
                retained_after,
                frontier,
                requested,
            } => write!(
                f,
                "cannot retire through {requested:?}: window is ({retained_after:?}, {frontier:?}]"
            ),
            Self::BeyondFrontier { asked, frontier } => write!(
                f,
                "since cursor {asked:?} is beyond the window frontier {frontier:?}"
            ),
            Self::CursorRetired {
                asked,
                retained_after,
                frontier,
            } => write!(
                f,
                "since cursor {asked:?} was retired: window is ({retained_after:?}, {frontier:?}]"
            ),
        }
    }
}

impl core::error::Error for IndexError {}

impl From<CommitSeqExhaustion> for IndexError {
    fn from(cause: CommitSeqExhaustion) -> Self {
        Self::CommitSeqExhausted(cause)
    }
}

/// The bounded window of retained local delta batches.
///
/// Cloning shares the ordered tree and each immutable batch allocation. An
/// append copies only a balanced search path when an older generation remains
/// pinned; retirement detaches a prefix without copying the retained suffix.
/// Historical rows are never recursively copied just to retain a generation.
#[derive(Debug, Clone, PartialEq)]
pub struct LocalDeltaBatchIndex {
    format: u16,
    retained_after_commit_seq: CommitSeq,
    frontier: CommitSeq,
    entries: Entries<LogicalDeltaBatch>,
    // Only the exact boundary identity, not its rows or a prefix commitment.
    // Set by retiring a present, envelope-checked batch or by the recovered
    // marker authority when checkpoint open omits its capsule. This is
    // process-local continuity evidence within the caller-authenticated index;
    // it neither authenticates an imported index nor authorizes object GC.
    retired_boundary: Option<(u16, fgdb_types::MarkerRef, [u8; 32])>,
}

impl Default for LocalDeltaBatchIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalDeltaBatchIndex {
    /// An empty window at the origin. `retained_after == frontier` means the
    /// interval `(0, 0]` is empty, which is exactly right before the first
    /// commit — not a special "uninitialised" state needing its own handling.
    pub fn new() -> Self {
        Self {
            format: INDEX_FORMAT_V1,
            retained_after_commit_seq: CommitSeq::ORIGIN,
            frontier: CommitSeq::ORIGIN,
            entries: Entries::new(),
            retired_boundary: None,
        }
    }

    /// An empty window at `frontier`, retaining no history: `(frontier,
    /// frontier]`. For a reader that serves only the generation at `frontier`.
    /// `since(frontier)` is the empty caught-up answer, every older cursor is
    /// [`IndexError::CursorRetired`], and the next insert must carry
    /// `frontier + 1`. It attests no retired boundary, so a consumer resuming
    /// exactly at `frontier` has no anchor to compare against here.
    pub fn empty_at(frontier: CommitSeq) -> Self {
        Self {
            format: INDEX_FORMAT_V1,
            retained_after_commit_seq: frontier,
            frontier,
            entries: Entries::new(),
            retired_boundary: None,
        }
    }

    /// An empty window bound to a caller-authenticated committed marker.
    ///
    /// Checkpoint recovery can retain the exact frontier identity without
    /// reading its capsule. The caller must authenticate BOTH the marker and
    /// its declared template digest from the same recovered chain. As with
    /// `LogicalDeltaBatch::order`, the commit capability is an authority
    /// witness, not a storage observation performed by this crate.
    ///
    /// This does not fabricate a batch, attest any old rows, or authorize
    /// retirement. Older cursors still refuse; a fresh snapshot consumer can
    /// bind its topology to this exact marker before following successors.
    pub fn empty_at_committed(
        marker: crate::CommittedMarker,
        source_template_digest: [u8; 32],
    ) -> Result<Self, IndexError> {
        let marker = marker.marker();
        if marker.commit_seq == CommitSeq::ORIGIN {
            return Err(IndexError::OriginAnchor);
        }
        let mut index = Self::empty_at(marker.commit_seq);
        // The capsule is not read, so the anchor's own format is unknown; the
        // boundary names the base format, which every reader accepts as an
        // anchor (the format only ever gates the reading of rows).
        index.retired_boundary = Some((crate::DELTA_FORMAT_V1, marker, source_template_digest));
        Ok(index)
    }

    /// Build a window from parts, INCLUDING incoherent ones.
    ///
    /// Test-facing. `insert` and `retire_prefix` maintain the gap-free
    /// invariant by construction, so a broken window is unreachable through the
    /// safe API — which would leave [`verify`](Self::verify) untestable, and an
    /// untested checker is indistinguishable from one that always returns `Ok`.
    /// A decoder reading durable bytes will need exactly this shape.
    #[doc(hidden)]
    pub fn from_parts_for_test(
        retained_after_commit_seq: CommitSeq,
        frontier: CommitSeq,
        keyed_batches: Vec<(CommitSeq, LogicalDeltaBatch)>,
    ) -> Self {
        let mut entries = Entries::new();
        for (stored_seq, batch) in keyed_batches {
            entries.insert(stored_seq.0, Arc::new(batch));
        }
        Self {
            format: INDEX_FORMAT_V1,
            retained_after_commit_seq,
            frontier,
            entries,
            // A decoded/test-shaped floor alone cannot attest a removed batch.
            retired_boundary: None,
        }
    }

    /// Exact identity copied by retirement, available only at the boundary.
    /// The kernel still checks the requested sequence and both identities.
    pub(crate) fn retired_boundary_identity(
        &self,
    ) -> Option<(u16, fgdb_types::MarkerRef, [u8; 32])> {
        self.retired_boundary
    }

    pub fn format(&self) -> u16 {
        self.format
    }

    pub fn frontier(&self) -> CommitSeq {
        self.frontier
    }

    pub fn retained_after_commit_seq(&self) -> CommitSeq {
        self.retained_after_commit_seq
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, commit_seq: CommitSeq) -> Option<&LogicalDeltaBatch> {
        self.entries.get(&commit_seq.0).map(Arc::as_ref)
    }

    /// Every retained batch in commit order.
    pub fn iter(&self) -> impl Iterator<Item = &LogicalDeltaBatch> {
        self.entries.values().map(Arc::as_ref)
    }

    /// The retained batches strictly after `after`, in commit order.
    ///
    /// This is the frontier-stream primitive: a consumer names the last
    /// sequence it has applied and receives the gap-free suffix, or a
    /// refusal that names why the question is unanswerable. Filtering
    /// [`iter`](Self::iter) by hand cannot see a retired prefix, and would
    /// emit a gapped feed as if it were complete.
    ///
    /// - `after > frontier` → [`IndexError::BeyondFrontier`]
    /// - `after < retained_after` → [`IndexError::CursorRetired`]
    /// - `after == frontier` → empty success (the consumer is caught up)
    /// - `after == retained_after` → the full window, including origin on a
    ///   fresh index
    ///
    /// The walk uses an exclusive lower bound so a frontier of `u64::MAX`
    /// cannot overflow into a wrapped start key.
    pub fn since(
        &self,
        after: CommitSeq,
    ) -> Result<impl Iterator<Item = &LogicalDeltaBatch>, IndexError> {
        if after.0 > self.frontier.0 {
            return Err(IndexError::BeyondFrontier {
                asked: after,
                frontier: self.frontier,
            });
        }
        if after.0 < self.retained_after_commit_seq.0 {
            return Err(IndexError::CursorRetired {
                asked: after,
                retained_after: self.retained_after_commit_seq,
                frontier: self.frontier,
            });
        }
        Ok(self.entries.after(after.0).map(|(_, batch)| batch.as_ref()))
    }

    /// The sequence the next insertion must carry.
    pub fn next_commit_seq(&self) -> Result<CommitSeq, IndexError> {
        Ok(self.frontier.checked_successor()?)
    }

    /// Validate the laws intrinsic to one local batch, independently of where
    /// an index stores it.
    ///
    /// Both insertion and durable-state verification use this one predicate.
    /// Otherwise `insert` can be fail-closed while a decoder constructs the
    /// same malformed batch through `from_parts` and `verify` blesses it.
    fn validate_batch(batch: &LogicalDeltaBatch) -> Result<(), IndexError> {
        let commit_seq = batch.commit_seq();
        let marker_commit_seq = batch.commit_marker_identity().commit_seq;
        if marker_commit_seq != commit_seq {
            return Err(IndexError::WrongMarker {
                batch_commit_seq: commit_seq,
                marker_commit_seq,
            });
        }
        if batch.frontier() != commit_seq {
            return Err(IndexError::WrongFrontier {
                commit_seq,
                frontier: batch.frontier(),
            });
        }
        Ok(())
    }

    /// Check whether `batch` can extend this exact window, without changing or
    /// copying it. A publisher can reject an invalid successor before I/O while
    /// keeping the old generation available to readers. This is not a permit:
    /// [`Self::insert`] repeats the checks against its then-current window.
    pub fn check_insert(&self, batch: &LogicalDeltaBatch) -> Result<(), IndexError> {
        let commit_seq = batch.commit_seq();

        // Once the persisted frontier is MAX, every attempted mutation is the
        // same permanent exhaustion refusal. Check this before inspecting the
        // offered batch so no diagnostic can make a wrapped/reused sequence
        // look admissible.
        let expected = self.next_commit_seq()?;

        // A local batch must agree with itself before the index will agree with
        // it: its marker must name its own sequence, and its frontier must be
        // that sequence. Both are cheap here and impossible to check later.
        Self::validate_batch(batch)?;

        // Duplicate is checked before gap so the diagnostic names the right
        // problem: a sequence at or below the frontier is not "a gap of
        // negative size", it is a re-insertion.
        if commit_seq.0 <= self.frontier.0 {
            return Err(IndexError::Duplicate {
                frontier: self.frontier,
                found: commit_seq,
            });
        }
        if commit_seq != expected {
            return Err(IndexError::Gapped {
                expected,
                found: commit_seq,
            });
        }
        // The duplicate law binds the ACTUAL map, not only the derived
        // frontier: a decoder-shaped window can hold keys above its claimed
        // frontier, and `entries.insert` would silently REPLACE one — the
        // outcome the `Duplicate` arm exists to forbid (fgdb-uqkt).
        if self.entries.contains_key(&commit_seq.0) {
            return Err(IndexError::Duplicate {
                frontier: self.frontier,
                found: commit_seq,
            });
        }

        Ok(())
    }

    /// Insert a batch AND advance the frontier — one transition, or neither.
    ///
    /// This is the only way to admit a new batch. Separate
    /// `put_entry` and `advance_frontier` operations would permit a state where
    /// a commit exists and its batch is not yet reachable, which plan:397 says
    /// must never exist ("no separate Local delta-publish command or unrooted
    /// interval"). Every check runs before anything mutates, so a refusal
    /// leaves the index exactly as it was.
    pub fn insert(&mut self, batch: LogicalDeltaBatch) -> Result<(), IndexError> {
        self.check_insert(&batch)?;
        let commit_seq = batch.commit_seq();
        self.entries.insert(commit_seq.0, Arc::new(batch));
        self.frontier = commit_seq;
        Ok(())
    }

    /// Reunite two independently admitted windows that meet at a committed
    /// boundary. The last batch in the prefix must authenticate the exact
    /// marker and source digest recorded by the suffix. Unanchored suffixes
    /// cannot establish that link. The prefix keeps its own retention floor.
    ///
    /// This joins the persistent index trees in logarithmic work and shares
    /// every retained payload. As with insertion, decoded windows must pass
    /// [`Self::verify`] before being used as admitted history.
    pub fn attach_committed_suffix(&mut self, suffix: &Self) -> Result<(), IndexError> {
        let at = self.frontier;
        let refused = IndexError::BoundaryMismatch { at };
        let batch = self.get(at).ok_or(refused)?;
        let (_, marker, digest) = suffix.retired_boundary.ok_or(refused)?;
        if at != suffix.retained_after_commit_seq
            || marker.commit_seq != at
            || batch.commit_marker_identity() != marker
            || *batch.source_template_digest() != digest
            || self.entries.after(at.0).next().is_some()
            || suffix
                .entries
                .iter()
                .next()
                .is_some_and(|(&key, _)| key <= at.0)
        {
            return Err(refused);
        }
        self.entries.append_ordered_suffix(&suffix.entries);
        self.frontier = suffix.frontier;
        Ok(())
    }

    /// Retire everything at or below `through`, returning the dropped batches
    /// in commit order. Unique batches transfer their existing payloads; a batch
    /// still shared with another window is cloned only for this owned return.
    /// Retained batches keep their shared allocations.
    ///
    /// They are RETURNED rather than discarded because the consumer owes a
    /// `retired_prefix_commitment` over exactly them, and it is the only layer
    /// that can hash. Dropping them here would leave that commitment
    /// uncomputable from anything the index still holds.
    ///
    /// Keep only the boundary batch's format, marker identity and template
    /// digest. A consumer already AT that boundary can compare its anchor and
    /// continue; a consumer behind it still has a retired cursor. This constant
    /// sized identity is not a retained batch or a retired-prefix commitment.
    /// No-op retirement preserves it. Imported windows without this evidence
    /// cannot manufacture it by retiring an already empty interval.
    pub fn retire_prefix(
        &mut self,
        through: CommitSeq,
    ) -> Result<Vec<LogicalDeltaBatch>, IndexError> {
        if through.0 < self.retained_after_commit_seq.0 || through.0 > self.frontier.0 {
            return Err(IndexError::UnretirableInterval {
                retained_after: self.retained_after_commit_seq,
                frontier: self.frontier,
                requested: through,
            });
        }
        let boundary = if through == self.retained_after_commit_seq {
            self.retired_boundary
        } else {
            let batch = self.entries.get(&through.0).ok_or(IndexError::Gapped {
                expected: through,
                found: self.frontier,
            })?;
            if batch.commit_seq() != through {
                return Err(IndexError::WrongEntryKey {
                    stored: through,
                    batch: batch.commit_seq(),
                });
            }
            Self::validate_batch(batch)?;
            Some((
                batch.format(),
                batch.commit_marker_identity(),
                *batch.source_template_digest(),
            ))
        };
        let retired = self
            .entries
            .take_through(through.0)
            .into_iter()
            .map(Arc::unwrap_or_clone)
            .collect();
        self.retired_boundary = boundary;
        self.retained_after_commit_seq = through;
        Ok(retired)
    }

    /// Check the window invariant: exactly one entry for every sequence in
    /// `(retained_after_commit_seq, frontier]` and nothing outside it.
    ///
    /// `insert` and `retire_prefix` maintain this by construction, so this is
    /// for a value that arrived some other way — decoded from durable bytes, or
    /// built by a future apply path — where "maintained by construction" is a
    /// claim about code that did not run here.
    ///
    /// The walk is proportional to retained entries, not to the numeric width
    /// of the claimed interval. A corrupt frontier near `u64::MAX` therefore
    /// cannot turn verification of a small decoded value into a vast loop.
    pub fn verify(&self) -> Result<(), IndexError> {
        // The format law is first, the same order the template validate gives
        // its own format arm (canonical.rs): a decoder-shaped index carrying an
        // unknown format must not verify clean because every OTHER law
        // happens to hold (fgdb-dzh4 item 1).
        if self.format != INDEX_FORMAT_V1 {
            return Err(IndexError::UnsupportedFormat {
                format: self.format,
            });
        }
        if self.retained_after_commit_seq.0 > self.frontier.0 {
            return Err(IndexError::UnretirableInterval {
                retained_after: self.retained_after_commit_seq,
                frontier: self.frontier,
                requested: self.retained_after_commit_seq,
            });
        }

        if let Some((_, marker, _)) = self.retired_boundary
            && marker.commit_seq != self.retained_after_commit_seq
        {
            return Err(IndexError::WrongMarker {
                batch_commit_seq: self.retained_after_commit_seq,
                marker_commit_seq: marker.commit_seq,
            });
        }
        let mut previous = self.retained_after_commit_seq.0;
        for (stored_seq, batch) in self.entries.iter() {
            if *stored_seq <= self.retained_after_commit_seq.0 || *stored_seq > self.frontier.0 {
                return Err(IndexError::UnretirableInterval {
                    retained_after: self.retained_after_commit_seq,
                    frontier: self.frontier,
                    requested: CommitSeq(*stored_seq),
                });
            }
            let batch_commit_seq = batch.commit_seq();
            if batch_commit_seq.0 != *stored_seq {
                return Err(IndexError::WrongEntryKey {
                    stored: CommitSeq(*stored_seq),
                    batch: batch_commit_seq,
                });
            }
            let expected = CommitSeq(previous).checked_successor()?;
            if CommitSeq(*stored_seq) != expected {
                return Err(IndexError::Gapped {
                    expected,
                    found: CommitSeq(*stored_seq),
                });
            }
            Self::validate_batch(batch)?;
            previous = *stored_seq;
        }

        if previous != self.frontier.0 {
            let expected = CommitSeq(previous).checked_successor()?;
            return Err(IndexError::Gapped {
                expected,
                found: self.frontier,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{IndexError, LocalDeltaBatchIndex};

    /// The format law is the FIRST law verify enforces: a window carrying an
    /// unknown format must not verify clean because every other law holds
    /// (fgdb-dzh4 item 1). Private-field access is exactly why this lives in
    /// the crate rather than the integration suite — the durable decoder
    /// path is what the format field exists for.
    #[test]
    fn verify_refuses_an_unknown_format() {
        let mut index = LocalDeltaBatchIndex::new();
        index.format = 99;
        assert_eq!(
            index.verify(),
            Err(IndexError::UnsupportedFormat { format: 99 })
        );
    }
}

#[cfg(test)]
#[path = "index/retired_tests.rs"]
mod retired_tests;

#[cfg(test)]
mod shared_batch_tests {
    use super::*;
    use crate::{CoordinateEntry, DeltaRow, LabelId, PropertyKeyId, RelationId, SchemaEpoch};
    use fgdb_types::{BranchId, CanonicalScalar, GraphId, MarkerRef, ObjectId, VId};

    fn batch(seq: u64) -> LogicalDeltaBatch {
        LogicalDeltaBatch::from_parts_for_test(
            vec![CoordinateEntry {
                graph: GraphId(1),
                branch: BranchId(1),
                relation: RelationId(1),
                schema_epoch: SchemaEpoch(1),
                schema_transition: None,
                rows: vec![DeltaRow::CreateVertex {
                    vid: VId(u128::from(seq)),
                    birth_ordinal: seq,
                    labels: vec![LabelId(1), LabelId(9)],
                    props: vec![
                        (
                            PropertyKeyId(3),
                            CanonicalScalar::bytes(vec![seq as u8; 1024])
                                .unwrap()
                                .into(),
                        ),
                        (
                            PropertyKeyId(8),
                            CanonicalScalar::ucs_basic_text("retained change")
                                .unwrap()
                                .into(),
                        ),
                    ],
                    valid_time: None,
                }],
            }],
            [seq as u8; 32],
            MarkerRef {
                marker_oid: ObjectId([seq as u8; 32]),
                commit_seq: CommitSeq(seq),
            },
            CommitSeq(seq),
            CommitSeq(seq),
        )
    }

    fn payload_addresses(batch: &LogicalDeltaBatch) -> [usize; 4] {
        let coordinates = batch.coordinate_entries();
        let rows = &coordinates[0].rows;
        let DeltaRow::CreateVertex { labels, props, .. } = &rows[0] else {
            panic!("the fixture must contain a scalar-bearing vertex creation");
        };
        [
            coordinates.as_ptr() as usize,
            rows.as_ptr() as usize,
            labels.as_ptr() as usize,
            props.as_ptr() as usize,
        ]
    }

    #[test]
    fn joining_committed_windows_requires_an_exact_boundary_and_is_atomic() {
        let mut complete = LocalDeltaBatchIndex::new();
        for seq in 1..=8 {
            complete.insert(batch(seq)).unwrap();
        }
        let mut prefix = LocalDeltaBatchIndex::new();
        for seq in 1..=3 {
            prefix.insert(batch(seq)).unwrap();
        }
        let mut suffix = complete.clone();
        suffix.retire_prefix(CommitSeq(3)).unwrap();
        let before = prefix.clone();
        let unanchored = LocalDeltaBatchIndex::empty_at(CommitSeq(3));
        let mut wrong_marker = suffix.clone();
        wrong_marker.retired_boundary.as_mut().unwrap().1.marker_oid = ObjectId([77; 32]);
        let mut wrong_digest = suffix.clone();
        wrong_digest.retired_boundary.as_mut().unwrap().2 = [77; 32];
        let mut wrong_floor = suffix.clone();
        wrong_floor.retire_prefix(CommitSeq(4)).unwrap();
        for wrong in [unanchored, wrong_marker, wrong_digest, wrong_floor] {
            assert_eq!(
                prefix.attach_committed_suffix(&wrong),
                Err(IndexError::BoundaryMismatch { at: CommitSeq(3) })
            );
            assert_eq!(prefix, before);
        }
        prefix.attach_committed_suffix(&suffix).unwrap();
        prefix.verify().unwrap();
        assert_eq!(prefix, complete);
        assert_eq!(suffix.retained_after_commit_seq(), CommitSeq(3));
        assert_eq!(before.frontier(), CommitSeq(3));
        for batch in before.iter().chain(suffix.iter()) {
            assert!(std::ptr::eq(batch, prefix.get(batch.commit_seq()).unwrap()));
        }
    }

    #[test]
    fn insertion_preflight_preserves_the_window_and_matches_every_refusal() {
        for frontier in [0, 1, 7, u64::MAX - 1, u64::MAX] {
            let index = LocalDeltaBatchIndex::empty_at(CommitSeq(frontier));
            for seq in [0, 1, 2, 7, 8, u64::MAX - 1, u64::MAX] {
                for (marker_seq, batch_frontier) in [(seq, seq), (seq ^ 1, seq), (seq, seq ^ 1)] {
                    let offered = LogicalDeltaBatch::from_parts_for_test(
                        vec![],
                        [0; 32],
                        MarkerRef {
                            marker_oid: ObjectId([1; 32]),
                            commit_seq: CommitSeq(marker_seq),
                        },
                        CommitSeq(seq),
                        CommitSeq(batch_frontier),
                    );
                    let before = index.clone();
                    let checked = index.check_insert(&offered);
                    assert_eq!(index, before, "preflight changed the published window");
                    let mut next = index.clone();
                    assert_eq!(checked, next.insert(offered));
                    if checked.is_err() {
                        assert_eq!(next, before, "a refusal changed the candidate window");
                    } else {
                        next.verify().unwrap();
                        assert_eq!(next.frontier(), CommitSeq(seq));
                        assert_eq!(next.len(), 1);
                    }
                }
            }
        }

        // Even an incoherent decoder-shaped map cannot replace an existing
        // entry above its declared frontier after a successful-looking check.
        let index = LocalDeltaBatchIndex::from_parts_for_test(
            CommitSeq(0),
            CommitSeq(1),
            vec![(CommitSeq(2), batch(2))],
        );
        assert_eq!(
            index.check_insert(&batch(2)),
            Err(IndexError::Duplicate {
                frontier: CommitSeq(1),
                found: CommitSeq(2),
            })
        );
    }

    #[test]
    fn insertion_preflight_does_not_authorize_a_later_changed_window() {
        let mut index = LocalDeltaBatchIndex::new();
        let offered = batch(1);
        index.check_insert(&offered).unwrap();
        index.insert(batch(1)).unwrap();
        let before = index.clone();
        assert_eq!(
            index.insert(offered),
            Err(IndexError::Duplicate {
                frontier: CommitSeq(1),
                found: CommitSeq(1),
            })
        );
        assert_eq!(index, before);
    }

    #[test]
    fn cloned_windows_share_payloads_while_appends_and_cursors_remain_independent() {
        let mut live = LocalDeltaBatchIndex::new();
        for seq in 1..=3 {
            live.insert(batch(seq)).unwrap();
        }
        let pinned = live.clone();
        for seq in 1..=3 {
            let left = live.get(CommitSeq(seq)).unwrap();
            let right = pinned.get(CommitSeq(seq)).unwrap();
            assert!(
                core::ptr::eq(left, right),
                "cloning a delta window copied batch {seq}"
            );
            assert_eq!(payload_addresses(left), payload_addresses(right));
        }

        live.insert(batch(4)).unwrap();
        live.verify().unwrap();
        pinned.verify().unwrap();
        assert_eq!(pinned.frontier(), CommitSeq(3));
        assert!(pinned.get(CommitSeq(4)).is_none());
        assert_eq!(
            live.iter()
                .map(LogicalDeltaBatch::commit_seq)
                .collect::<Vec<_>>(),
            vec![CommitSeq(1), CommitSeq(2), CommitSeq(3), CommitSeq(4)],
        );
        assert_eq!(
            live.since(CommitSeq(2))
                .unwrap()
                .map(LogicalDeltaBatch::commit_seq)
                .collect::<Vec<_>>(),
            vec![CommitSeq(3), CommitSeq(4)],
        );
        assert_eq!(
            pinned
                .since(CommitSeq(2))
                .unwrap()
                .map(LogicalDeltaBatch::commit_seq)
                .collect::<Vec<_>>(),
            vec![CommitSeq(3)],
        );
        for (left, right) in live.iter().zip(pinned.iter()) {
            assert!(core::ptr::eq(left, right));
        }
    }

    #[test]
    fn retirement_transfers_unique_payloads_and_copies_only_shared_removed_batches() {
        let mut unique = LocalDeltaBatchIndex::from_parts_for_test(
            CommitSeq(0),
            CommitSeq(3),
            (1..=3).map(|seq| (CommitSeq(seq), batch(seq))).collect(),
        );
        unique.verify().unwrap();
        let original: Vec<_> = unique.iter().map(payload_addresses).collect();
        let retired = unique.retire_prefix(CommitSeq(2)).unwrap();
        assert_eq!(retired, vec![batch(1), batch(2)]);
        for (actual, expected) in retired.iter().map(payload_addresses).zip(&original) {
            assert_eq!(
                actual, *expected,
                "unique retirement must transfer all nested allocations"
            );
        }
        assert_eq!(
            payload_addresses(unique.get(CommitSeq(3)).unwrap()),
            original[2]
        );
        unique.verify().unwrap();

        let mut live = LocalDeltaBatchIndex::new();
        for seq in 1..=4 {
            live.insert(batch(seq)).unwrap();
        }
        let pinned = live.clone();
        let retained = live.entries.get(&3).unwrap().clone();
        let removed = live.retire_prefix(CommitSeq(2)).unwrap();
        assert_eq!(removed, vec![batch(1), batch(2)]);
        for returned in &removed {
            let still_pinned = pinned.get(returned.commit_seq()).unwrap();
            for (owned_address, pinned_address) in payload_addresses(returned)
                .into_iter()
                .zip(payload_addresses(still_pinned))
            {
                assert_ne!(
                    owned_address, pinned_address,
                    "the owned retirement result aliases a still-pinned payload"
                );
            }
        }
        assert!(Arc::ptr_eq(live.entries.get(&3).unwrap(), &retained));
        assert!(core::ptr::eq(
            live.get(CommitSeq(4)).unwrap(),
            pinned.get(CommitSeq(4)).unwrap(),
        ));
        assert_eq!(live.retained_after_commit_seq(), CommitSeq(2));
        assert_eq!(pinned.retained_after_commit_seq(), CommitSeq(0));
        assert_eq!(pinned.iter().count(), 4);
        assert!(matches!(
            live.since(CommitSeq(1)),
            Err(IndexError::CursorRetired { .. })
        ));
        assert_eq!(pinned.since(CommitSeq(1)).unwrap().count(), 3);
        live.verify().unwrap();
        pinned.verify().unwrap();
        let boundary = live.retired_boundary_identity();
        assert_eq!(
            boundary,
            Some((
                batch(2).format(),
                batch(2).commit_marker_identity(),
                [2; 32]
            )),
        );
        assert!(live.retire_prefix(CommitSeq(2)).unwrap().is_empty());
        assert_eq!(live.retired_boundary_identity(), boundary);
    }

    #[test]
    fn refused_mutations_preserve_the_shared_window_and_payload_owners() {
        let mut live = LocalDeltaBatchIndex::new();
        live.insert(batch(1)).unwrap();
        live.insert(batch(2)).unwrap();
        let pinned = live.clone();
        let wrong_marker = LogicalDeltaBatch::from_parts_for_test(
            vec![],
            [3; 32],
            batch(2).commit_marker_identity(),
            CommitSeq(3),
            CommitSeq(3),
        );
        let wrong_frontier = LogicalDeltaBatch::from_parts_for_test(
            vec![],
            [3; 32],
            batch(3).commit_marker_identity(),
            CommitSeq(3),
            CommitSeq(4),
        );
        for (candidate, expected) in [
            (
                batch(2),
                IndexError::Duplicate {
                    frontier: CommitSeq(2),
                    found: CommitSeq(2),
                },
            ),
            (
                batch(4),
                IndexError::Gapped {
                    expected: CommitSeq(3),
                    found: CommitSeq(4),
                },
            ),
            (
                wrong_marker,
                IndexError::WrongMarker {
                    batch_commit_seq: CommitSeq(3),
                    marker_commit_seq: CommitSeq(2),
                },
            ),
            (
                wrong_frontier,
                IndexError::WrongFrontier {
                    commit_seq: CommitSeq(3),
                    frontier: CommitSeq(4),
                },
            ),
        ] {
            assert_eq!(live.insert(candidate), Err(expected));
            assert_eq!(live, pinned);
            for (left, right) in live.iter().zip(pinned.iter()) {
                assert!(core::ptr::eq(left, right));
            }
        }
        assert!(matches!(
            live.retire_prefix(CommitSeq(3)),
            Err(IndexError::UnretirableInterval { .. })
        ));
        assert_eq!(live, pinned);
        assert!(live.retired_boundary_identity().is_none());
        for (left, right) in live.iter().zip(pinned.iter()) {
            assert!(core::ptr::eq(left, right));
        }
        live.verify().unwrap();
    }
}
