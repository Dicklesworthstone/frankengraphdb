//! Merge authenticated incidence faces BEFORE applying multigraph reduction.
//! An incoming edge keeps its immutable endpoints/properties; only the neighbor
//! selected by this projection changes. At most two raw lookaheads are retained.

use super::{Directedness, SealedProjectionError, SealedProjectionSpec};
use crate::sealed_control::{Control, Guard};
use fgdb_strata::tiered::sealed::{
    SealedBuildEvent, SealedCursor, SealedEdge, SealedIncomingCursor, SealedIncomingIndex,
    SealedPartition, SealedScanBudget, SealedScanStep,
};
use fgdb_types::{CommitSeq, EId, VId};

pub(super) struct Incidences<'a> {
    outgoing: Option<SealedCursor<'a>>,
    incoming: Option<SealedIncomingCursor<'a>>,
    out_head: Option<SealedEdge<'a>>,
    in_head: Option<SealedEdge<'a>>,
    source: VId,
    undirected: bool,
    finished: bool,
    suspended: bool,
}

impl<'a> Incidences<'a> {
    /// True only after both physical faces and their lookahead reached EOF.
    /// A projected degree is not a substitute for this observation.
    pub(super) fn is_finished(&self) -> bool {
        self.finished
    }

    /// An empty face keeps the ordinary first-pull live check and scan-budget
    /// protocol without opening a descriptor or visiting retained history.
    pub(super) fn empty(source: VId, undirected: bool) -> Self {
        Self {
            outgoing: None,
            incoming: None,
            out_head: None,
            in_head: None,
            source,
            undirected,
            finished: false,
            suspended: false,
        }
    }

    pub(super) fn open(
        cx: &Control<'_, impl Guard>,
        partition: &'a SealedPartition,
        incoming: Option<&'a SealedIncomingIndex>,
        source: VId,
        config: &SealedProjectionSpec,
        relation_visible: bool,
        lower: Option<VId>,
    ) -> Result<Self, SealedProjectionError> {
        cx.checkpoint()?;
        let relation = config
            .selection
            .relations
            .single()
            .ok_or(SealedProjectionError::RelationRequired)?;
        let direction = config.projection.directedness;
        if !relation_visible {
            // A forbidden relation never opens either incidence face. Keep the
            // original authenticated image untouched, rather than inventing
            // an empty source or filtering a computed neighbor/degree result.
            return Ok(Self::empty(source, direction == Directedness::Undirected));
        }
        let outgoing = if direction == Directedness::Reversed {
            None
        } else {
            cx.checkpoint()?;
            let row = partition
                .row_from(cx.query, source, relation, config.as_of, lower)
                .map_err(SealedProjectionError::Read)?;
            // row_from owns an independent QueryCx checkpoint. Pair that
            // successful source check with the live guard before lending the
            // cursor, while preserving the guard before descriptor access.
            // Authorized construction transcripts can then replay every raw
            // checkpoint; a failed open never publishes a reusable projection.
            cx.guard()?;
            Some(row)
        };
        let incoming = if direction == Directedness::Directed {
            None
        } else {
            let index =
                incoming.ok_or(SealedProjectionError::UnsupportedDirectedness(direction))?;
            // This is the private construction invariant, not permission to
            // substitute an equal-looking image from another source generation.
            if index.source_anchor() != partition.anchor()
                || !index.source().shares_image_with(partition)
            {
                return Err(SealedProjectionError::Read(
                    fgdb_strata::tiered::sealed::SealedError::ImageMismatch,
                ));
            }
            cx.checkpoint()?;
            let row = index
                .row_from(cx.query, source, relation, config.as_of, lower)
                .map_err(SealedProjectionError::Read)?;
            // Keep the incoming row's own QueryCx-first check in the same
            // live admission transcript as its outgoing counterpart.
            cx.guard()?;
            Some(row)
        };
        Ok(Self {
            outgoing,
            incoming,
            out_head: None,
            in_head: None,
            source,
            undirected: direction == Directedness::Undirected,
            finished: false,
            suspended: false,
        })
    }

    pub(super) fn next_budgeted(
        &mut self,
        cx: &Control<'_, impl Guard>,
        budget: &mut SealedScanBudget,
    ) -> Result<SealedScanStep<(VId, SealedEdge<'a>)>, SealedProjectionError> {
        if self.finished {
            return Ok(SealedScanStep::End);
        }
        let result = self.next_inner(cx, budget);
        self.suspended = matches!(&result, Ok(SealedScanStep::Yield));
        if result.is_err() || matches!(&result, Ok(SealedScanStep::End)) {
            self.finished = true;
            self.outgoing = None;
            self.incoming = None;
            self.out_head = None;
            self.in_head = None;
        }
        result
    }

    fn next_inner(
        &mut self,
        cx: &Control<'_, impl Guard>,
        budget: &mut SealedScanBudget,
    ) -> Result<SealedScanStep<(VId, SealedEdge<'a>)>, SealedProjectionError> {
        cx.checkpoint_event(if self.suspended {
            SealedBuildEvent::Scheduling
        } else {
            SealedBuildEvent::Work
        })?;
        if budget.remaining() == 0 {
            return Ok(SealedScanStep::Yield);
        }
        if self.out_head.is_none()
            && let Some(cursor) = &mut self.outgoing
        {
            match cursor
                .next_budgeted_with_events(cx.query, budget, |event| cx.guard_event(event))?
            {
                SealedScanStep::Item(edge) => self.out_head = Some(edge),
                SealedScanStep::End => self.outgoing = None,
                SealedScanStep::Yield => return Ok(SealedScanStep::Yield),
            }
        }
        if self.in_head.is_none()
            && let Some(cursor) = &mut self.incoming
        {
            loop {
                let edge = cursor
                    .next_budgeted_with_events(cx.query, budget, |event| cx.guard_event(event))?;
                match edge {
                    // The outgoing face owns a loop. Skip its incoming copy
                    // before property observation or any input-edge counting.
                    SealedScanStep::Item(edge)
                        if self.undirected && edge.entry.src == self.source =>
                    {
                        continue;
                    }
                    SealedScanStep::Item(edge) => {
                        self.in_head = Some(edge);
                        break;
                    }
                    SealedScanStep::End => break,
                    // A loaded outgoing lookahead MUST survive while the
                    // incoming face pauses. It cannot be emitted until both
                    // heads (or their EOFs) determine the canonical order.
                    SealedScanStep::Yield => return Ok(SealedScanStep::Yield),
                }
            }
            if self.in_head.is_none() {
                self.incoming = None;
            }
        }
        let out_key = self.out_head.as_ref().map(|edge| key(edge.entry.dst, edge));
        let in_key = self.in_head.as_ref().map(|edge| key(edge.entry.src, edge));
        let next = if prefer_outgoing(out_key, in_key) {
            self.out_head.take().map(|edge| (edge.entry.dst, edge))
        } else {
            self.in_head.take().map(|edge| (edge.entry.src, edge))
        };
        Ok(next.map_or(SealedScanStep::End, SealedScanStep::Item))
    }
}

fn key(neighbor: VId, edge: &SealedEdge<'_>) -> (VId, EId, CommitSeq) {
    (neighbor, edge.entry.eid, edge.entry.created_at)
}

fn prefer_outgoing<K: Ord>(outgoing: Option<K>, incoming: Option<K>) -> bool {
    match (outgoing, incoming) {
        (Some(outgoing), Some(incoming)) => outgoing <= incoming,
        (Some(_), None) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_order_uses_full_width_neighbor_then_eid_not_incidence_face() {
        let keys = [
            (VId(0), EId(u128::MAX), CommitSeq(7)),
            (VId(1), EId(0), CommitSeq(1)),
            (VId(1), EId(1), CommitSeq(1)),
            (VId(1), EId(u128::MAX), CommitSeq(3)),
            (VId(u128::MAX), EId(0), CommitSeq(2)),
        ];
        for mask in 0..(1 << keys.len()) {
            let mut outgoing = keys
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, &key)| key)
                .peekable();
            let mut incoming = keys
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) == 0)
                .map(|(_, &key)| key)
                .peekable();
            let mut merged = Vec::new();
            while outgoing.peek().is_some() || incoming.peek().is_some() {
                let next = if prefer_outgoing(outgoing.peek().copied(), incoming.peek().copied()) {
                    outgoing.next()
                } else {
                    incoming.next()
                };
                merged.push(next.unwrap());
            }
            assert_eq!(merged, keys, "face assignment {mask}");
        }
        assert!(!prefer_outgoing::<usize>(None, None));
        assert!(prefer_outgoing(Some(7), Some(7)));
    }
}
