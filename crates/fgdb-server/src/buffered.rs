//! Host-owned physical admission for capability-authorized FGP cold reads.

use crate::ServerError;
use crate::execute::Refusal;
use asupersync::fs::UnixVfs;
use fgdb::{
    BufferLimits, BufferedReadLimits, BufferedReadPublication, BufferedSealedAnalyticsLimits,
    Database, DatabaseKeys, MemoryPool, SymbolCatalogReadView,
};
use fgdb_protocol::body::ErrorCode;
use fgdb_strata::tiered::sealed::SealedLimits;
use fgdb_types::CommitCx;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Trusted execution policy for ordinary reads on a fixed cold mount.
///
/// Source preserves the source cursor's existing costs and admitted shapes.
/// Ordered enables the broader native external-query profile and prepays its
/// configured sort work; it requires an operator-owned scratch directory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BufferedDefaultRead {
    #[default]
    Source,
    Ordered,
}

/// Select bounded cold-storage sources for FGP `ReadStream` and prepared
/// `SourceStream`, plus `ReadOrdered` and prepared `OrderedStream` when query
/// scratch is configured. Both routes share this pool and concurrency limit;
/// ordered reads also retain their separate scratch admission.
///
/// This profile requires durable catalog names. Exact operator redeclarations
/// are accepted; process-local names absent from the selected cut refuse.
/// Writable hosts retain the resident writer and two-cut execution owner.
/// Read-only hosts use the same pool to open their fixed publication.
#[derive(Clone, Debug)]
pub struct BufferedReadConfig {
    /// Ordinary FGP, default prepared and HTTP query execution on fixed mounts.
    /// Explicit SourceStream/OrderedStream requests keep their own profiles.
    pub default_reads: BufferedDefaultRead,
    /// Shared metadata, extent-cache and native row reservations across reads.
    /// Wire frames and foundation I/O buffers have their existing separate bounds.
    pub memory_bytes: usize,
    /// Active cold reads, including ordering and reads suspended on client credit.
    pub max_concurrent: usize,
    /// Physical root, history, extent and cumulative scan work ceilings.
    pub limits: BufferedReadLimits,
    /// Optional decoder limits for authenticated sealed relation runs and
    /// their post-seal suffixes. These share the buffered memory pool.
    pub native_run_limits: Option<SealedLimits>,
    /// Explicit compressed analytics admission for fully visible compatible
    /// single-relation CALLs in ordered reads. Restricted scopes keep the
    /// existing decoded projection. Clients cannot replace these ceilings.
    pub sealed_analytics: Option<BufferedSealedAnalyticsLimits>,
    /// Reuse this live database writer's exact root admission. Accessed
    /// objects still authenticate and a missing proof takes the full walk.
    pub reuse_live_admission: bool,
}

impl BufferedReadConfig {
    #[must_use]
    pub fn new(memory_bytes: usize) -> Self {
        let root = BufferedReadLimits::root_bytes_for_pool(memory_bytes);
        Self {
            default_reads: BufferedDefaultRead::Source,
            memory_bytes,
            max_concurrent: 4,
            native_run_limits: None,
            sealed_analytics: None,
            reuse_live_admission: false,
            limits: BufferedReadLimits {
                max_root_bytes: root,
                max_source_bytes: 1024 * 1024 * 1024,
                max_blocks: root,
                max_vertex_patches: root,
                max_work: 10_000_000,
                buffer: BufferLimits {
                    max_frames: 32,
                    max_ghost_entries: 64,
                    max_extent_bytes: 16 * 1024,
                },
            },
        }
    }

    /// Match the standalone buffered reader's encoded-root allowance for a
    /// host that opens a fixed publication without a resident writer.
    #[must_use]
    pub fn for_read_only(memory_bytes: usize) -> Self {
        let mut config = Self::new(memory_bytes);
        config.limits.max_root_bytes =
            BufferedReadLimits::standalone_root_bytes_for_pool(memory_bytes);
        config
    }
}

pub(crate) struct BufferedReads {
    config: BufferedReadConfig,
    pool: MemoryPool,
    active: Arc<AtomicUsize>,
}

/// One authenticated checkpoint with its historical symbol bindings.
pub(crate) struct FixedBuffered {
    pub(crate) publication: BufferedReadPublication,
    pub(crate) catalog: SymbolCatalogReadView,
}

/// This slot outlives the native source, including while the client has no
/// credit. Dropping any opening/pull/delivery future releases the same slot.
pub(crate) struct BufferedLease(Arc<AtomicUsize>);

impl Drop for BufferedLease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl BufferedReads {
    pub(crate) fn new(config: BufferedReadConfig) -> Result<Self, ServerError> {
        if config.memory_bytes == 0
            || config.max_concurrent == 0
            || config.limits.max_root_bytes == 0
            || config.limits.max_source_bytes == 0
            || config.limits.max_work == 0
            || config.limits.buffer.max_frames == 0
            || config.limits.buffer.max_extent_bytes == 0
        {
            return Err(ServerError::InvalidLimits);
        }
        config
            .limits
            .metadata_bytes()
            .map_err(|_| ServerError::InvalidLimits)?;
        if let Some(limits) = config.native_run_limits {
            BufferedReadLimits::validate_native_run_limits(limits)
                .map_err(|_| ServerError::InvalidLimits)?;
        }
        if let Some(limits) = config.sealed_analytics {
            BufferedReadLimits::validate_native_run_limits(limits.sealing)
                .map_err(|_| ServerError::InvalidLimits)?;
        }
        let pool =
            MemoryPool::new(config.memory_bytes, 0).map_err(|_| ServerError::InvalidLimits)?;
        Ok(Self {
            config,
            pool,
            active: Arc::new(AtomicUsize::new(0)),
        })
    }

    #[cfg(test)]
    pub(crate) fn pool(&self) -> &MemoryPool {
        &self.pool
    }

    pub(crate) fn default_reads(&self) -> BufferedDefaultRead {
        self.config.default_reads
    }

    pub(crate) fn native_run_limits(&self) -> Option<SealedLimits> {
        self.config.native_run_limits
    }

    pub(crate) fn sealed_analytics_limits(&self) -> Option<BufferedSealedAnalyticsLimits> {
        self.config.sealed_analytics
    }

    pub(crate) fn reuse_live_admission(&self) -> bool {
        self.config.reuse_live_admission
    }

    pub(crate) async fn open_fixed(
        &self,
        cx: &CommitCx,
        path: &Path,
        keys: DatabaseKeys,
    ) -> Result<FixedBuffered, ServerError> {
        let publication = Database::open_buffered_publication_with_vfs(
            cx,
            UnixVfs::new(),
            path,
            keys,
            self.pool.clone(),
            self.config.limits,
        )
        .await
        .map_err(ServerError::BufferedOpen)?
        .reopen_pinned(self.pool.clone(), self.config.limits);
        let catalog = publication
            .symbol_catalog(cx)
            .await
            .map_err(|error| ServerError::BufferedOpen(error.into()))?;
        Ok(FixedBuffered {
            publication,
            catalog,
        })
    }

    /// Authentication precedes this admission; requests cannot replace any
    /// physical limit or select a separate pool to evade retained charges.
    pub(crate) fn admit(&self) -> Result<(MemoryPool, BufferedReadLimits, BufferedLease), Refusal> {
        self.active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < self.config.max_concurrent).then(|| count + 1)
            })
            .map_err(|_| {
                Refusal::new(ErrorCode::Budget, "buffered read concurrency limit reached")
            })?;
        Ok((
            self.pool.clone(),
            self.config.limits,
            BufferedLease(Arc::clone(&self.active)),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn larger_read_pools_admit_larger_roots_under_the_same_source_ceiling() {
        let normal = BufferedReadConfig::new(64 << 20);
        let larger = BufferedReadConfig::new(256 << 20);
        assert_eq!(normal.limits.max_root_bytes, 1 << 20);
        assert_eq!(larger.limits.max_root_bytes, 4 << 20);
        assert_eq!(
            larger.limits.max_source_bytes,
            normal.limits.max_source_bytes
        );
        assert_eq!(larger.limits.max_work, normal.limits.max_work);
        assert!(larger.limits.metadata_bytes().unwrap() < larger.memory_bytes);
    }
}
