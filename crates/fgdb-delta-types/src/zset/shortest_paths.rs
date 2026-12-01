//! Exact incremental single-source distances in a directed unweighted graph.
//!
//! Vertex and arc support are counted independently. Parallel retractions do
//! not change adjacency until the final witness disappears. The source must
//! remain live; an absent source rejects the whole update instead of becoming
//! an empty answer. Distances include its zero-hop row and an inclusive cutoff.
//!
//! Insertions relax retained distances. Deletions reconsider only vertices
//! whose old shortest predecessors were lost, in increasing old-distance order.
//! A vertex with another surviving shortest predecessor keeps its distance and
//! does not invalidate descendants. Invalidated vertices are then rediscovered
//! from surviving incoming boundaries and inserted arcs on the final topology.
//! Strictly increasing shortest-path levels prevent cycles from supporting a
//! distance after their last path from the source disappears. Unaffected rows
//! are neither cloned nor traversed; one change may still affect the whole
//! reachable graph. Ordered queues add logarithmic map/set costs.
//!
//! Preparation owns all prospective topology, distance and output changes.
//! Dropping the guard, cancellation or an admission error preserves old state.
//! Work/scratch controls count logical visits and entries, not allocator bytes,
//! arbitrary key comparisons or cloning; allocation/panic has the Z-set boundary.

use super::{ZSet, ZSetError, ZSetEvent, event};
use crate::{LimbLimit, ZWeight};
use std::collections::{BTreeMap, BTreeSet};

type Relation<V> = BTreeMap<V, BTreeSet<V>>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShortestPathError<E> {
    Delta(ZSetError<E>),
    NegativeVertexMultiplicity,
    NegativeEdgeMultiplicity,
    MissingEndpoint,
    MissingSource,
    DistanceOverflow,
}

impl<E> From<ZSetError<E>> for ShortestPathError<E> {
    fn from(error: ZSetError<E>) -> Self {
        Self::Delta(error)
    }
}

impl<E: core::fmt::Display> core::fmt::Display for ShortestPathError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Delta(error) => error.fmt(f),
            Self::NegativeVertexMultiplicity => f.write_str("negative vertex support"),
            Self::NegativeEdgeMultiplicity => f.write_str("negative edge support"),
            Self::MissingEndpoint => f.write_str("live edge has a non-live endpoint"),
            Self::MissingSource => f.write_str("shortest-path source is not a live vertex"),
            Self::DistanceOverflow => f.write_str("shortest-path distance exceeds u64"),
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for ShortestPathError<E> {}

#[derive(PartialEq, Eq)]
pub struct IncrementalShortestPaths<V: Ord> {
    source: V,
    cutoff: Option<u64>,
    vertices: ZSet<V>,
    edges: ZSet<(V, V)>,
    outgoing: Relation<V>,
    incoming: Relation<V>,
    distances: BTreeMap<V, u64>,
}

impl<V: Ord> IncrementalShortestPaths<V> {
    pub fn new(source: V, cutoff: Option<u64>) -> Self {
        Self {
            source,
            cutoff,
            vertices: ZSet::new(),
            edges: ZSet::new(),
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
            distances: BTreeMap::new(),
        }
    }

    pub fn source(&self) -> &V {
        &self.source
    }

    pub fn cutoff(&self) -> Option<u64> {
        self.cutoff
    }

    pub fn distance(&self, vertex: &V) -> Option<u64> {
        self.distances.get(vertex).copied()
    }

    pub fn distances(&self) -> impl DoubleEndedIterator<Item = (&V, &u64)> + ExactSizeIterator {
        self.distances.iter()
    }
}

impl<V: Ord> core::fmt::Debug for IncrementalShortestPaths<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IncrementalShortestPaths")
            .field("vertices", &self.vertices.len())
            .field("edges", &self.edges.len())
            .field("reachable", &self.distances.len())
            .field("data", &"[REDACTED]")
            .finish()
    }
}

fn live<V: Ord>(vertices: &ZSet<V>, changes: &BTreeMap<V, ZWeight>, vertex: &V) -> bool {
    changes
        .get(vertex)
        .or_else(|| vertices.weight(vertex))
        .is_some_and(|weight| weight > &ZWeight::ZERO)
}

fn retained<V: Ord>(removed: &Relation<V>, source: &V, target: &V) -> bool {
    !removed.get(source).is_some_and(|row| row.contains(target))
}

fn insert_pair<V: Ord + Clone, E>(
    relation: &mut Relation<V>,
    source: &V,
    target: &V,
    control: &mut impl FnMut(ZSetEvent) -> Result<(), E>,
) -> Result<(), ZSetError<E>> {
    event(control, ZSetEvent::Work)?;
    if !relation.contains_key(source) {
        event(control, ZSetEvent::ScratchEntry)?;
        relation.insert(source.clone(), BTreeSet::new());
    }
    let row = relation.get_mut(source).expect("inserted adjacency row");
    if !row.contains(target) {
        event(control, ZSetEvent::ScratchEntry)?;
        row.insert(target.clone());
    }
    Ok(())
}

fn remove_pair<V: Ord>(relation: &mut Relation<V>, source: &V, target: &V) {
    if let Some(row) = relation.get_mut(source) {
        row.remove(target);
        if row.is_empty() {
            relation.remove(source);
        }
    }
}

fn distance<V: Ord>(
    old: &BTreeMap<V, u64>,
    replacements: &BTreeMap<V, Option<u64>>,
    vertex: &V,
) -> Option<u64> {
    match replacements.get(vertex) {
        Some(next) => *next,
        None => old.get(vertex).copied(),
    }
}

fn candidate<V: Ord + Clone, E>(
    queue: &mut BTreeSet<(u64, V)>,
    vertex: &V,
    value: u64,
    control: &mut impl FnMut(ZSetEvent) -> Result<(), E>,
) -> Result<(), ZSetError<E>> {
    event(control, ZSetEvent::Work)?;
    if !queue.contains(&(value, vertex.clone())) {
        event(control, ZSetEvent::ScratchEntry)?;
        queue.insert((value, vertex.clone()));
    }
    Ok(())
}

struct Relaxation<'a, V: Ord> {
    old: &'a BTreeMap<V, u64>,
    cutoff: Option<u64>,
    replacements: BTreeMap<V, Option<u64>>,
    queue: BTreeSet<(u64, V)>,
}

impl<V: Ord + Clone> Relaxation<'_, V> {
    fn offer<E>(
        &mut self,
        vertex: &V,
        next: u64,
        control: &mut impl FnMut(ZSetEvent) -> Result<(), E>,
    ) -> Result<(), ZSetError<E>> {
        event(control, ZSetEvent::Work)?;
        if self.cutoff.is_some_and(|cutoff| next > cutoff) {
            return Ok(());
        }
        let old = distance(self.old, &self.replacements, vertex);
        if old.is_some_and(|old| old <= next) {
            return Ok(());
        }
        if !self.replacements.contains_key(vertex) {
            // Private replacement and eventual retained distance entry.
            event(control, ZSetEvent::ScratchEntry)?;
            event(control, ZSetEvent::ScratchEntry)?;
        }
        if let Some(old) = old {
            self.queue.remove(&(old, vertex.clone()));
        }
        candidate(&mut self.queue, vertex, next, control)?;
        self.replacements.insert(vertex.clone(), Some(next));
        Ok(())
    }
}

impl<V: Ord + Clone> IncrementalShortestPaths<V> {
    /// Stage a complete tick of counted vertex and directed edge support.
    /// Retiring a vertex requires retracting every incident edge in that tick.
    /// Unknown sources and malformed topology reject the whole preparation.
    pub fn prepare<E>(
        &mut self,
        vertices: &ZSet<V>,
        edges: &ZSet<(V, V)>,
        limbs: LimbLimit,
        control: &mut impl FnMut(ZSetEvent) -> Result<(), E>,
    ) -> Result<ShortestPathUpdate<'_, V>, ShortestPathError<E>> {
        event(control, ZSetEvent::Work)?;
        let vertex_weights = self
            .vertices
            .prepare_integration(vertices, limbs, control)?;
        let edge_weights = self.edges.prepare_integration(edges, limbs, control)?;
        for next in vertex_weights.values() {
            event(control, ZSetEvent::Work)?;
            if next < &ZWeight::ZERO {
                return Err(ShortestPathError::NegativeVertexMultiplicity);
            }
        }
        let mut inserted = Relation::new();
        let mut inserted_incoming = Relation::new();
        let mut removed = Relation::new();
        for ((source, target), next) in &edge_weights {
            event(control, ZSetEvent::Work)?;
            if next < &ZWeight::ZERO {
                return Err(ShortestPathError::NegativeEdgeMultiplicity);
            }
            let present = !next.is_zero();
            if present
                && (!live(&self.vertices, &vertex_weights, source)
                    || !live(&self.vertices, &vertex_weights, target))
            {
                return Err(ShortestPathError::MissingEndpoint);
            }
            if self
                .edges
                .weight(&(source.clone(), target.clone()))
                .is_some()
                == present
            {
                continue;
            }
            if present {
                insert_pair(&mut inserted, source, target, control)?;
                insert_pair(&mut inserted_incoming, target, source, control)?;
                // Both retained directions' group and member allocations.
                for _ in 0..4 {
                    event(control, ZSetEvent::ScratchEntry)?;
                }
            } else {
                insert_pair(&mut removed, source, target, control)?;
            }
        }
        for (vertex, next) in &vertex_weights {
            event(control, ZSetEvent::Work)?;
            if !next.is_zero() {
                continue;
            }
            for target in self.outgoing.get(vertex).into_iter().flatten() {
                event(control, ZSetEvent::Work)?;
                if retained(&removed, vertex, target) {
                    return Err(ShortestPathError::MissingEndpoint);
                }
            }
            for source in self.incoming.get(vertex).into_iter().flatten() {
                event(control, ZSetEvent::Work)?;
                if retained(&removed, source, vertex) {
                    return Err(ShortestPathError::MissingEndpoint);
                }
            }
        }
        if !live(&self.vertices, &vertex_weights, &self.source) {
            return Err(ShortestPathError::MissingSource);
        }

        let mut reconsider = BTreeSet::new();
        for (source, row) in &removed {
            event(control, ZSetEvent::Work)?;
            for target in row {
                event(control, ZSetEvent::Work)?;
                if let (Some(left), Some(right)) = (self.distance(source), self.distance(target))
                    && left.checked_add(1) == Some(right)
                {
                    candidate(&mut reconsider, target, right, control)?;
                }
            }
        }
        for (vertex, next) in &vertex_weights {
            event(control, ZSetEvent::Work)?;
            if next.is_zero()
                && let Some(old) = self.distance(vertex)
            {
                candidate(&mut reconsider, vertex, old, control)?;
            }
        }
        let mut relaxation = Relaxation {
            old: &self.distances,
            cutoff: self.cutoff,
            replacements: BTreeMap::new(),
            queue: BTreeSet::new(),
        };
        while let Some((old, vertex)) = reconsider.pop_first() {
            event(control, ZSetEvent::Work)?;
            if vertex == self.source {
                continue;
            }
            let mut supported = false;
            if live(&self.vertices, &vertex_weights, &vertex) {
                for predecessor in self
                    .incoming
                    .get(&vertex)
                    .into_iter()
                    .flatten()
                    .chain(inserted_incoming.get(&vertex).into_iter().flatten())
                {
                    event(control, ZSetEvent::Work)?;
                    if retained(&removed, predecessor, &vertex)
                        && distance(&self.distances, &relaxation.replacements, predecessor)
                            .and_then(|value| value.checked_add(1))
                            == Some(old)
                    {
                        supported = true;
                        break;
                    }
                }
            }
            if supported {
                continue;
            }
            event(control, ZSetEvent::ScratchEntry)?;
            relaxation.replacements.insert(vertex.clone(), None);
            // Only old shortest descendants can lose an old distance. All
            // predecessor levels are processed before any descendant level.
            for target in self.outgoing.get(&vertex).into_iter().flatten() {
                event(control, ZSetEvent::Work)?;
                if let Some(next) = self.distance(target)
                    && old.checked_add(1) == Some(next)
                {
                    candidate(&mut reconsider, target, next, control)?;
                }
            }
        }

        // Seed from final incoming boundaries, not cycles wholly inside the
        // invalidated region. Collect seeds before offering any, so every seed
        // is backed by an unchanged source path and iteration order is inert.
        let mut seeds = BTreeSet::new();
        for vertex in relaxation.replacements.keys() {
            event(control, ZSetEvent::Work)?;
            if !live(&self.vertices, &vertex_weights, vertex) {
                continue;
            }
            for predecessor in self
                .incoming
                .get(vertex)
                .into_iter()
                .flatten()
                .chain(inserted_incoming.get(vertex).into_iter().flatten())
            {
                event(control, ZSetEvent::Work)?;
                if retained(&removed, predecessor, vertex)
                    && let Some(old) =
                        distance(&self.distances, &relaxation.replacements, predecessor)
                {
                    let next = old
                        .checked_add(1)
                        .ok_or(ShortestPathError::DistanceOverflow)?;
                    candidate(&mut seeds, vertex, next, control)?;
                }
            }
        }
        for (source, row) in &inserted {
            event(control, ZSetEvent::Work)?;
            for target in row {
                event(control, ZSetEvent::Work)?;
                if let Some(old) = distance(&self.distances, &relaxation.replacements, source) {
                    let next = old
                        .checked_add(1)
                        .ok_or(ShortestPathError::DistanceOverflow)?;
                    candidate(&mut seeds, target, next, control)?;
                }
            }
        }
        relaxation.offer(&self.source, 0, control)?;
        for (next, vertex) in seeds {
            event(control, ZSetEvent::Work)?;
            relaxation.offer(&vertex, next, control)?;
        }
        while let Some((value, vertex)) = relaxation.queue.pop_first() {
            event(control, ZSetEvent::Work)?;
            if self.cutoff == Some(value) {
                continue;
            }
            let next = value
                .checked_add(1)
                .ok_or(ShortestPathError::DistanceOverflow)?;
            for target in self
                .outgoing
                .get(&vertex)
                .into_iter()
                .flatten()
                .chain(inserted.get(&vertex).into_iter().flatten())
            {
                event(control, ZSetEvent::Work)?;
                if retained(&removed, &vertex, target) {
                    relaxation.offer(target, next, control)?;
                }
            }
        }

        let mut delta = ZSet::new();
        let mut row_count = self.distances.len();
        for (vertex, next) in &relaxation.replacements {
            event(control, ZSetEvent::Work)?;
            let old = self.distance(vertex);
            if old == *next {
                continue;
            }
            if let Some(old) = old {
                delta.accumulate(
                    (vertex.clone(), old),
                    ZWeight::from_i128(-1),
                    limbs,
                    control,
                )?;
                row_count = row_count
                    .checked_sub(1)
                    .ok_or(ShortestPathError::DistanceOverflow)?;
            }
            if let Some(next) = next {
                delta.accumulate((vertex.clone(), *next), ZWeight::ONE, limbs, control)?;
                row_count = row_count
                    .checked_add(1)
                    .ok_or(ShortestPathError::DistanceOverflow)?;
            }
        }
        let replacements = relaxation.replacements;
        event(control, ZSetEvent::Work)?;
        Ok(ShortestPathUpdate {
            owner: self,
            vertex_weights,
            edge_weights,
            inserted,
            removed,
            replacements,
            delta,
            row_count,
        })
    }
}

#[must_use = "dropping a shortest-path update aborts it"]
pub struct ShortestPathUpdate<'a, V: Ord> {
    owner: &'a mut IncrementalShortestPaths<V>,
    vertex_weights: BTreeMap<V, ZWeight>,
    edge_weights: BTreeMap<(V, V), ZWeight>,
    inserted: Relation<V>,
    removed: Relation<V>,
    replacements: BTreeMap<V, Option<u64>>,
    delta: ZSet<(V, u64)>,
    row_count: usize,
}

impl<V: Ord> ShortestPathUpdate<'_, V> {
    pub fn delta(&self) -> &ZSet<(V, u64)> {
        &self.delta
    }

    pub fn row_count(&self) -> usize {
        self.row_count
    }

    /// Vertices whose distances were invalidated, newly discovered or improved.
    pub fn affected_vertices(&self) -> usize {
        self.replacements.len()
    }
}

impl<V: Ord + Clone> ShortestPathUpdate<'_, V> {
    /// Publish after all downstream sinks prepare, without fallible callbacks.
    pub fn commit(self) -> ZSet<(V, u64)> {
        self.owner.vertices.publish(self.vertex_weights);
        self.owner.edges.publish(self.edge_weights);
        for (source, row) in self.removed {
            for target in row {
                remove_pair(&mut self.owner.outgoing, &source, &target);
                remove_pair(&mut self.owner.incoming, &target, &source);
            }
        }
        for (source, row) in self.inserted {
            for target in &row {
                self.owner
                    .incoming
                    .entry(target.clone())
                    .or_default()
                    .insert(source.clone());
            }
            self.owner.outgoing.entry(source).or_default().extend(row);
        }
        for (vertex, next) in self.replacements {
            match next {
                Some(next) => {
                    self.owner.distances.insert(vertex, next);
                }
                None => {
                    self.owner.distances.remove(&vertex);
                }
            }
        }
        self.delta
    }
}

impl<V: Ord> core::fmt::Debug for ShortestPathUpdate<'_, V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ShortestPathUpdate")
            .field("changed_vertices", &self.replacements.len())
            .field("delta_rows", &self.delta.len())
            .field("data", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests;
