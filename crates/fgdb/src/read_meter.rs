//! Cumulative per-entry-point read meter for [`crate::Database`] and
//! [`crate::EmbeddedReadView`] (issue #5).
//!
//! Consumers such as `franken_accounting` use monotone snapshots from
//! [`crate::Database::read_meter`] to prove that authorization refusals,
//! `EXPLAIN` calls, and pre-observation validation errors perform zero
//! substrate reads, and that bounded sweeps do not fall back to full scans.
//!
//! All counters use `Relaxed` atomics inside a shared `Arc<ReadMeter>` with
//! zero `unsafe` code and zero per-read heap allocations. Pinned read views
//! created via [`crate::Database::pinned_read_view`] share their parent
//! database's meter so reads served through pinned snapshots are accounted on
//! both handles.

use fgdb_delta_types::LogicalDeltaBatch;
use std::sync::atomic::{AtomicU64, Ordering};

/// Snapshot of cumulative read counts observed on a [`crate::Database`] or
/// [`crate::EmbeddedReadView`].
///
/// Counters are monotone non-decreasing for the lifetime of the opened handle.
/// Compare two snapshots with `==` or subtract an earlier baseline with
/// `after - before` / [`ReadCounts::saturating_sub`] to measure a code path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadCounts {
    /// Cumulative successful calls to `vertex` / `vertex_at`.
    pub vertex_reads: u64,
    /// Cumulative successful calls to `vertices` / `vertices_at`.
    pub vertices_scans: u64,
    /// Cumulative vertex rows yielded by `vertices` / `vertices_at`.
    pub vertices_rows: u64,
    /// Cumulative successful calls to `edge` / `edge_at`.
    pub edge_reads: u64,
    /// Cumulative successful calls to `edges` / `edges_at` / `edges_by_relation_at`.
    pub edges_scans: u64,
    /// Cumulative edge rows yielded by `edges` / `edges_at` / `edges_by_relation_at`.
    pub edges_rows: u64,
    /// Cumulative successful calls to `neighbours` / `neighbours_at` /
    /// `in_neighbours` / `in_neighbours_at`.
    pub neighbour_reads: u64,
    /// Cumulative neighbour vertex IDs yielded across neighbour lookups.
    pub neighbour_rows: u64,
    /// Cumulative property entries exposed on returned vertices and edges.
    pub property_reads: u64,
    /// Cumulative successful calls to `delta_since`.
    pub delta_since_calls: u64,
    /// Cumulative delta batches yielded while iterating `delta_since`.
    pub delta_since_batches: u64,
    /// Cumulative delta rows inside batches yielded by `delta_since`.
    pub delta_since_rows: u64,
    /// Cumulative successful calls to pinned/prepared GQL entry points
    /// (`execute_gql*`, `execute_prepared_gql*`).
    pub gql_reads: u64,
    /// Cumulative rows yielded by pinned/prepared GQL entry points.
    pub gql_rows: u64,
    /// Cumulative successful calls to native GQL read entry points (`query`,
    /// governed/calibrated patterns/aggregates/sets/walks, and authorized reads).
    pub native_gql_reads: u64,
    /// Cumulative rows yielded by native GQL read entry points.
    pub native_gql_rows: u64,
    /// Cumulative successful calls to `execute_certified`.
    pub certified_reads: u64,
    /// Cumulative rows yielded by `execute_certified`.
    pub certified_rows: u64,
    /// Cumulative successful calls to `replay`.
    pub replay_reads: u64,
    /// Cumulative rows yielded by `replay`.
    pub replay_rows: u64,
}

impl ReadCounts {
    /// Total read entry-point invocations across all categories.
    #[must_use]
    pub const fn total_reads(&self) -> u64 {
        self.vertex_reads
            .saturating_add(self.vertices_scans)
            .saturating_add(self.edge_reads)
            .saturating_add(self.edges_scans)
            .saturating_add(self.neighbour_reads)
            .saturating_add(self.delta_since_calls)
            .saturating_add(self.gql_reads)
            .saturating_add(self.native_gql_reads)
            .saturating_add(self.certified_reads)
            .saturating_add(self.replay_reads)
    }

    /// Total rows, batches, and property entries yielded across all categories.
    #[must_use]
    pub const fn total_rows(&self) -> u64 {
        self.vertices_rows
            .saturating_add(self.edges_rows)
            .saturating_add(self.neighbour_rows)
            .saturating_add(self.property_reads)
            .saturating_add(self.delta_since_batches)
            .saturating_add(self.delta_since_rows)
            .saturating_add(self.gql_rows)
            .saturating_add(self.native_gql_rows)
            .saturating_add(self.certified_rows)
            .saturating_add(self.replay_rows)
    }

    /// True iff every counter is zero.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        self.total_reads() == 0 && self.total_rows() == 0
    }

    /// Per-field saturating difference `self - earlier`.
    #[must_use]
    pub const fn saturating_sub(&self, earlier: Self) -> Self {
        Self {
            vertex_reads: self.vertex_reads.saturating_sub(earlier.vertex_reads),
            vertices_scans: self.vertices_scans.saturating_sub(earlier.vertices_scans),
            vertices_rows: self.vertices_rows.saturating_sub(earlier.vertices_rows),
            edge_reads: self.edge_reads.saturating_sub(earlier.edge_reads),
            edges_scans: self.edges_scans.saturating_sub(earlier.edges_scans),
            edges_rows: self.edges_rows.saturating_sub(earlier.edges_rows),
            neighbour_reads: self.neighbour_reads.saturating_sub(earlier.neighbour_reads),
            neighbour_rows: self.neighbour_rows.saturating_sub(earlier.neighbour_rows),
            property_reads: self.property_reads.saturating_sub(earlier.property_reads),
            delta_since_calls: self
                .delta_since_calls
                .saturating_sub(earlier.delta_since_calls),
            delta_since_batches: self
                .delta_since_batches
                .saturating_sub(earlier.delta_since_batches),
            delta_since_rows: self
                .delta_since_rows
                .saturating_sub(earlier.delta_since_rows),
            gql_reads: self.gql_reads.saturating_sub(earlier.gql_reads),
            gql_rows: self.gql_rows.saturating_sub(earlier.gql_rows),
            native_gql_reads: self
                .native_gql_reads
                .saturating_sub(earlier.native_gql_reads),
            native_gql_rows: self.native_gql_rows.saturating_sub(earlier.native_gql_rows),
            certified_reads: self.certified_reads.saturating_sub(earlier.certified_reads),
            certified_rows: self.certified_rows.saturating_sub(earlier.certified_rows),
            replay_reads: self.replay_reads.saturating_sub(earlier.replay_reads),
            replay_rows: self.replay_rows.saturating_sub(earlier.replay_rows),
        }
    }
}

impl core::ops::Sub for ReadCounts {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self::Output {
        self.saturating_sub(rhs)
    }
}

/// Internal atomic storage behind [`crate::Database::read_meter`].
#[derive(Debug, Default)]
pub(crate) struct ReadMeter {
    vertex_reads: AtomicU64,
    vertices_scans: AtomicU64,
    vertices_rows: AtomicU64,
    edge_reads: AtomicU64,
    edges_scans: AtomicU64,
    edges_rows: AtomicU64,
    neighbour_reads: AtomicU64,
    neighbour_rows: AtomicU64,
    property_reads: AtomicU64,
    delta_since_calls: AtomicU64,
    delta_since_batches: AtomicU64,
    delta_since_rows: AtomicU64,
    gql_reads: AtomicU64,
    gql_rows: AtomicU64,
    native_gql_reads: AtomicU64,
    native_gql_rows: AtomicU64,
    certified_reads: AtomicU64,
    certified_rows: AtomicU64,
    replay_reads: AtomicU64,
    replay_rows: AtomicU64,
}

impl ReadMeter {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn snapshot(&self) -> ReadCounts {
        ReadCounts {
            vertex_reads: self.vertex_reads.load(Ordering::Relaxed),
            vertices_scans: self.vertices_scans.load(Ordering::Relaxed),
            vertices_rows: self.vertices_rows.load(Ordering::Relaxed),
            edge_reads: self.edge_reads.load(Ordering::Relaxed),
            edges_scans: self.edges_scans.load(Ordering::Relaxed),
            edges_rows: self.edges_rows.load(Ordering::Relaxed),
            neighbour_reads: self.neighbour_reads.load(Ordering::Relaxed),
            neighbour_rows: self.neighbour_rows.load(Ordering::Relaxed),
            property_reads: self.property_reads.load(Ordering::Relaxed),
            delta_since_calls: self.delta_since_calls.load(Ordering::Relaxed),
            delta_since_batches: self.delta_since_batches.load(Ordering::Relaxed),
            delta_since_rows: self.delta_since_rows.load(Ordering::Relaxed),
            gql_reads: self.gql_reads.load(Ordering::Relaxed),
            gql_rows: self.gql_rows.load(Ordering::Relaxed),
            native_gql_reads: self.native_gql_reads.load(Ordering::Relaxed),
            native_gql_rows: self.native_gql_rows.load(Ordering::Relaxed),
            certified_reads: self.certified_reads.load(Ordering::Relaxed),
            certified_rows: self.certified_rows.load(Ordering::Relaxed),
            replay_reads: self.replay_reads.load(Ordering::Relaxed),
            replay_rows: self.replay_rows.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn record_vertex(&self, property_count: u64) {
        self.vertex_reads.fetch_add(1, Ordering::Relaxed);
        if property_count > 0 {
            self.property_reads
                .fetch_add(property_count, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_vertices(&self, row_count: u64, property_count: u64) {
        self.vertices_scans.fetch_add(1, Ordering::Relaxed);
        if row_count > 0 {
            self.vertices_rows.fetch_add(row_count, Ordering::Relaxed);
        }
        if property_count > 0 {
            self.property_reads
                .fetch_add(property_count, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_edge(&self, property_count: u64) {
        self.edge_reads.fetch_add(1, Ordering::Relaxed);
        if property_count > 0 {
            self.property_reads
                .fetch_add(property_count, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_edges(&self, row_count: u64, property_count: u64) {
        self.edges_scans.fetch_add(1, Ordering::Relaxed);
        if row_count > 0 {
            self.edges_rows.fetch_add(row_count, Ordering::Relaxed);
        }
        if property_count > 0 {
            self.property_reads
                .fetch_add(property_count, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_neighbours(&self, row_count: u64) {
        self.neighbour_reads.fetch_add(1, Ordering::Relaxed);
        if row_count > 0 {
            self.neighbour_rows.fetch_add(row_count, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_delta_since_call(&self) {
        self.delta_since_calls.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_delta_since_batch(&self, row_count: u64) {
        self.delta_since_batches.fetch_add(1, Ordering::Relaxed);
        if row_count > 0 {
            self.delta_since_rows
                .fetch_add(row_count, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_gql(&self, row_count: u64) {
        self.gql_reads.fetch_add(1, Ordering::Relaxed);
        if row_count > 0 {
            self.gql_rows.fetch_add(row_count, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_native_gql(&self, row_count: u64) {
        self.native_gql_reads.fetch_add(1, Ordering::Relaxed);
        if row_count > 0 {
            self.native_gql_rows.fetch_add(row_count, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_native_gql_row(&self) {
        self.native_gql_rows.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_certified(&self, row_count: u64) {
        self.certified_reads.fetch_add(1, Ordering::Relaxed);
        if row_count > 0 {
            self.certified_rows.fetch_add(row_count, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_replay(&self, row_count: u64) {
        self.replay_reads.fetch_add(1, Ordering::Relaxed);
        if row_count > 0 {
            self.replay_rows.fetch_add(row_count, Ordering::Relaxed);
        }
    }
}

/// Iterator adapter that meters each yielded [`LogicalDeltaBatch`] and its
/// contained delta rows.
pub(crate) struct MeteredDeltaIter<'a, I> {
    inner: I,
    meter: &'a ReadMeter,
}

impl<'a, I> MeteredDeltaIter<'a, I> {
    pub(crate) fn new(inner: I, meter: &'a ReadMeter) -> Self {
        Self { inner, meter }
    }
}

impl<'a, I> Iterator for MeteredDeltaIter<'a, I>
where
    I: Iterator<Item = &'a LogicalDeltaBatch>,
{
    type Item = &'a LogicalDeltaBatch;

    fn next(&mut self) -> Option<Self::Item> {
        let batch = self.inner.next()?;
        let row_count: u64 = batch
            .coordinate_entries()
            .iter()
            .map(|entry| entry.rows.len() as u64)
            .sum();
        self.meter.record_delta_since_batch(row_count);
        Some(batch)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}
