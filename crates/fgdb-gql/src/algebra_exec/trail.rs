//! Identity-sensitive expansion choices feeding the same binding continuation.

mod captured_shortest;

use super::{EId, GlaExecutionEvent, GraphPath, GraphWalkSearch, VId};
use crate::{GraphTrailCursor, GraphWalkBounds, IdentifiedNeighbors};
use captured_shortest::{CaptureMode, CapturedPathCursor};

pub(super) enum IdentifiedExpansion<'a> {
    Path(crate::walk::GraphPathCursor<'a>),
    Layered(CapturedPathCursor<'a>),
    Trail {
        cursor: GraphTrailCursor<'a>,
        capture: bool,
    },
}

impl<'a> IdentifiedExpansion<'a> {
    /// Clause-wide relationship restrictions participate in traversal before
    /// shortest selection. Filtering a chosen WALK afterwards can discard a
    /// shorter invalid walk without ever finding the actual shortest trail.
    pub(super) fn new_different_edges<E>(
        source: VId,
        bounds: GraphWalkBounds,
        search: GraphWalkSearch,
        adjacency: Option<&'a dyn IdentifiedNeighbors>,
        forbidden: Vec<EId>,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<Self, E> {
        let mode = match search {
            GraphWalkSearch::All | GraphWalkSearch::Trail => {
                return GraphTrailCursor::new(source, bounds, adjacency, control).map(|cursor| {
                    Self::Trail {
                        cursor: cursor.with_forbidden_edges(forbidden),
                        capture: true,
                    }
                });
            }
            GraphWalkSearch::AllShortest => CaptureMode::AllShortest,
            GraphWalkSearch::AnyShortest => CaptureMode::AnyShortest,
            GraphWalkSearch::Acyclic => CaptureMode::Acyclic,
            GraphWalkSearch::Simple => CaptureMode::Simple,
            GraphWalkSearch::AllShortestTrail
            | GraphWalkSearch::AnyShortestTrail
            | GraphWalkSearch::AllShortestAcyclic
            | GraphWalkSearch::AnyShortestAcyclic
            | GraphWalkSearch::AllShortestSimple
            | GraphWalkSearch::AnyShortestSimple
            | GraphWalkSearch::Shortest(_) => search,
        };
        CapturedPathCursor::new(source, bounds, mode, adjacency, control)
            .map(|cursor| Self::Layered(cursor.with_different_edges(forbidden)))
    }

    pub(super) fn new<E>(
        source: VId,
        bounds: GraphWalkBounds,
        search: GraphWalkSearch,
        adjacency: Option<&'a dyn IdentifiedNeighbors>,
        capture: bool,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<Self, E> {
        let mode = match search {
            GraphWalkSearch::Trail => {
                return Ok(Self::Trail {
                    cursor: GraphTrailCursor::new(source, bounds, adjacency, control)?,
                    capture,
                });
            }
            GraphWalkSearch::AnyShortest => {
                // ANY already coalesces equal-depth endpoint prefixes. Keep
                // its deterministic one-path-per-endpoint selection.
                return crate::walk::GraphPathCursor::new(
                    source, bounds, search, adjacency, control,
                )
                .map(Self::Path);
            }
            GraphWalkSearch::All => CaptureMode::All,
            GraphWalkSearch::AllShortest => CaptureMode::AllShortest,
            GraphWalkSearch::Acyclic => CaptureMode::Acyclic,
            GraphWalkSearch::Simple => CaptureMode::Simple,
            GraphWalkSearch::AllShortestTrail
            | GraphWalkSearch::AnyShortestTrail
            | GraphWalkSearch::AllShortestAcyclic
            | GraphWalkSearch::AnyShortestAcyclic
            | GraphWalkSearch::AllShortestSimple
            | GraphWalkSearch::AnyShortestSimple
            | GraphWalkSearch::Shortest(_) => search,
        };
        // The identified index is already sorted by (EId, VId). Share
        // reachability, not path histories or bags of tied path prefixes.
        CapturedPathCursor::new(source, bounds, mode, adjacency, control).map(Self::Layered)
    }

    pub(super) fn next_with_control<E>(
        &mut self,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<Option<(VId, Option<GraphPath>)>, E> {
        let path = match self {
            Self::Path(cursor) => cursor.next_with_control(control)?,
            Self::Layered(cursor) => cursor.next_with_control(control)?,
            Self::Trail {
                cursor,
                capture: true,
            } => cursor.next_with_control(control)?,
            Self::Trail {
                cursor,
                capture: false,
            } => {
                // Edge membership remains in the live frontier; endpoint-only
                // output need not clone any of that path into a GraphPath.
                return cursor
                    .next_endpoint_with_control(control)
                    .map(|value| value.map(|endpoint| (endpoint, None)));
            }
        };
        Ok(path.map(|path| {
            let endpoint = path.steps().last().map_or(path.start(), |step| step.1);
            (endpoint, Some(path))
        }))
    }
}
