//! Same-execution metadata for a completely collected cold result.
//!
//! The output phase keeps the affine publication and the original signed and
//! native counters. It never opens a second session or accepts a replacement
//! catalog, clock, policy or graph source.

use super::ordered::elements::{Checkout, Elements};
use super::*;
use crate::NativeSpoolError;
use core::future::{Future, poll_fn};
use core::task::Poll;
use fgdb_delta_types::ElementId;
use fgdb_gql::algebra::GraphValue;
use fgdb_gql::spill_set::AsyncSpillElementSource;
use fgdb_gql::{GlaExecutionStats, GlaLimitDimension, GlaLimitExceeded, GraphElementMetadata};
use std::sync::atomic::{AtomicBool, Ordering};

type Result<T> = core::result::Result<T, NativeSpoolError>;

// Only a successfully consumed output phase can return a transaction's
// affine statement. A cursor drop or swallowed output failure never sets it.
pub(super) type OutputCompletion = Arc<AtomicBool>;

fn authorized(error: QueryError) -> NativeSpoolError {
    NativeSpoolError::Authorized(Box::new(error))
}

fn memory(error: fgdb_strata::tiered::memory::MemoryError) -> NativeSpoolError {
    NativeSpoolError::BufferedRead(Box::new(BufferedReadError::Memory(error)))
}

pub(in super::super) trait Access: Send {
    fn statistics(&mut self, records: u64, evaluator: GlaExecutionStats);
    fn point_state(&mut self, state: Option<BufferedEdgeScanState>);
    fn work(&mut self, units: u64) -> Result<()>;
    fn complete(&mut self);
    fn metadata(
        &mut self,
        element: ElementId,
        kind: GraphElementMetadata,
    ) -> crate::SendFuture<'_, Result<Option<BufferedQueryRow<GraphValue>>>>;
}

pub(in super::super) type OutputAccess<'q> = Box<dyn Access + 'q>;

struct ColdAccess<'q, V: Vfs, C> {
    points: Option<BufferedEdgeScanState>,
    returned: Returned<V>,
    execution: Shared<'q, C>,
    cx: &'q QueryCx,
    at: CommitSeq,
    policy: GqlQueryPolicy,
    records: u64,
    evaluator: GlaExecutionStats,
    future_bytes: usize,
    completion: Option<OutputCompletion>,
    catalog: ReverseSymbolCatalog,
    pool: MemoryPool,
    // All owned reader/catalog fields precede their allocation reservation.
    _memory: MemoryCharge,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn access<'q, R, V, C>(
    resolver: &R,
    view: &BufferedReadView<V>,
    returned: Returned<V>,
    execution: Shared<'q, C>,
    cx: &'q QueryCx,
    at: CommitSeq,
    policy: GqlQueryPolicy,
    completion: Option<OutputCompletion>,
) -> core::result::Result<OutputAccess<'q>, AuthorizedBufferedError>
where
    R: GraphSymbolResolver,
    V: Vfs + Clone + 'q,
    C: FnMut() -> u64 + Send + 'q,
{
    execution.borrow_mut().poll_fresh()?;
    let bytes = resolver
        .reverse_catalog_allocation_bytes()
        .ok_or_else(|| QueryError::StreamingUnsupported {
            facade: crate::NativeReadClass::Pattern,
        })?
        .checked_add(1024 + size_of::<ColdAccess<'q, V, C>>())
        .ok_or(BufferedReadError::Memory(
            fgdb_strata::tiered::memory::MemoryError::SizeOverflow,
        ))?;
    let pool = view.memory_pool().clone();
    let charge = pool.reserve(cx, bytes).map_err(BufferedReadError::Memory)?;
    // Catalog admission is a physical mixed-scope cost, like publication
    // admission. Hidden catalog names must not debit signed visible work.
    let catalog = resolver
        .reverse_catalog()
        .ok_or_else(|| QueryError::StreamingUnsupported {
            facade: crate::NativeReadClass::Pattern,
        })?;
    execution.borrow_mut().poll_fresh()?;
    Ok(Box::new(ColdAccess {
        points: None,
        returned,
        execution,
        cx,
        at,
        policy,
        records: 0,
        evaluator: GlaExecutionStats::default(),
        future_bytes: 0,
        completion,
        catalog,
        pool,
        _memory: charge,
    }))
}

fn advance(used: u64, units: u64, limit: u64, dimension: GlaLimitDimension) -> Result<u64> {
    let observed = u128::from(used) + u128::from(units);
    if observed > u128::from(limit) {
        return Err(NativeSpoolError::BufferedExecute(Box::new(
            GqlQueryError::Evaluator(GlaLimitExceeded {
                dimension,
                limit,
                observed,
            }),
        )));
    }
    Ok(observed as u64)
}

impl<V: Vfs + Clone, C: FnMut() -> u64 + Send> Access for ColdAccess<'_, V, C> {
    fn statistics(&mut self, records: u64, evaluator: GlaExecutionStats) {
        self.records = records;
        self.evaluator = evaluator;
    }

    fn point_state(&mut self, state: Option<BufferedEdgeScanState>) {
        self.points = state;
    }

    fn work(&mut self, units: u64) -> Result<()> {
        let mut execution = self.execution.borrow_mut();
        execution.poll_fresh().map_err(authorized)?;
        let used = advance(
            self.evaluator.work_units,
            units,
            self.policy.evaluator.max_work_units,
            GlaLimitDimension::WorkUnits,
        )?;
        execution.reserve_work(units).map_err(authorized)?;
        execution.poll_fresh().map_err(authorized)?;
        self.evaluator.work_units = used;
        Ok(())
    }

    fn complete(&mut self) {
        if let Some(completion) = &self.completion {
            completion.store(true, Ordering::Release);
        }
    }

    fn metadata(
        &mut self,
        element: ElementId,
        kind: GraphElementMetadata,
    ) -> crate::SendFuture<'_, Result<Option<BufferedQueryRow<GraphValue>>>> {
        let admitted = (|| {
            self.work(0)?;
            // Measure an unpolled future, then admit its box before allocating
            // it. One exclusive metadata borrow can retain only one such box;
            // its peak allowance stays with this output owner until drop.
            let bytes = std::mem::size_of_val(&self.metadata_checked(element, kind))
                .checked_add(1024)
                .ok_or_else(|| memory(fgdb_strata::tiered::memory::MemoryError::SizeOverflow))?;
            self._memory
                .grow(self.cx, bytes.saturating_sub(self.future_bytes))
                .map_err(memory)?;
            self.future_bytes = self.future_bytes.max(bytes);
            Ok(())
        })();
        if let Err(error) = admitted {
            return Box::pin(async move { Err(error) });
        }
        Box::pin(self.metadata_checked(element, kind))
    }
}

impl<V: Vfs + Clone, C: FnMut() -> u64 + Send> ColdAccess<'_, V, C> {
    async fn metadata_checked(
        &mut self,
        element: ElementId,
        kind: GraphElementMetadata,
    ) -> Result<Option<BufferedQueryRow<GraphValue>>> {
        let execution = self.execution.clone();
        let mut future = core::pin::pin!(self.metadata_inner(element, kind));
        poll_fn(|task| {
            if let Err(error) = execution.borrow_mut().poll_fresh() {
                return Poll::Ready(Err(authorized(error)));
            }
            let outcome = future.as_mut().poll(task);
            if let Err(error) = execution.borrow_mut().poll_fresh() {
                return Poll::Ready(Err(authorized(error)));
            }
            outcome
        })
        .await
    }

    async fn metadata_inner(
        &mut self,
        element: ElementId,
        kind: GraphElementMetadata,
    ) -> Result<Option<BufferedQueryRow<GraphValue>>> {
        self.work(0)?;
        // Declaration order keeps the owned value and point source ahead
        // of their reservations on every failure and cancellation path.
        let mut charge = self.pool.reserve(self.cx, 4096).map_err(memory)?;
        let mut checkout = Checkout::new(self.returned.clone())?;
        let mut source = Elements::new(
            checkout.view(),
            self.points.take(),
            self.cx,
            self.at,
            self.execution.clone(),
            self.policy.rows,
            self.records,
        )?;
        let execution = &self.execution;
        let evaluator = &mut self.evaluator;
        let limits = self.policy.evaluator;
        let cx = self.cx;
        let mut control = |event| {
            if event == GlaExecutionEvent::ResultRow {
                return Err(NativeSpoolError::IncompleteCursor);
            }
            let work = advance(
                evaluator.work_units,
                1,
                limits.max_work_units,
                GlaLimitDimension::WorkUnits,
            )?;
            let scratch = advance(
                evaluator.scratch_entries,
                u64::from(event == GlaExecutionEvent::ScratchEntry),
                limits.max_scratch_entries,
                GlaLimitDimension::ScratchEntries,
            )?;
            execution.borrow_mut().reserve_work(1).map_err(authorized)?;
            if event == GlaExecutionEvent::ScratchEntry {
                // Native metadata admits each node/container/key and each
                // 64-byte payload unit before allocating the owned value.
                charge.grow(cx, 4096).map_err(memory)?;
            }
            *evaluator = GlaExecutionStats {
                work_units: work,
                scratch_entries: scratch,
            };
            Ok(())
        };
        let value = source
            .element_metadata_with_control(element, kind, &self.catalog, &mut control)
            .await
            .ok_or(NativeSpoolError::IncompleteCursor)??;
        let (points, records) = source.into_state();
        self.points = Some(points);
        self.records = records;
        self.execution
            .borrow_mut()
            .poll_fresh()
            .map_err(authorized)?;
        Ok(value.map(|value| BufferedQueryRow::from_parts((value, charge))))
    }
}

/// An opt-in output phase after a cold result has been collected completely.
/// Metadata and output conversion spend the original execution's remaining
/// signed and native allowance. Returned values retain their own pool charge.
pub struct AuthorizedBufferedGraphOutput<'q, V: Vfs> {
    access: OutputAccess<'q>,
    // Reader state and the execution retire before restoring/discarding the pin.
    guard: ReturnGuard<'q, V>,
    at: CommitSeq,
    failed: bool,
}

impl<V: Vfs> core::fmt::Debug for AuthorizedBufferedGraphOutput<'_, V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AuthorizedBufferedGraphOutput([REDACTED])")
    }
}

impl<'q, V: Vfs> AuthorizedBufferedGraphOutput<'q, V> {
    pub(super) fn new(access: OutputAccess<'q>, guard: ReturnGuard<'q, V>, at: CommitSeq) -> Self {
        Self {
            access,
            guard,
            at,
            failed: false,
        }
    }

    pub fn snapshot_seq(&self) -> CommitSeq {
        self.at
    }

    /// Finish every metadata read and host conversion before returning an
    /// explicit transaction statement. This consumes the output owner and
    /// freshly checks its original signed ledger; dropping it is not success.
    pub fn finish(mut self) -> Result<()> {
        self.reserve_output_work(0)?;
        self.access.complete();
        Ok(())
    }

    /// Even zero units perform a fresh cancellation/authority/clock check.
    /// Hosts must call this after their last conversion and before handoff.
    pub fn reserve_output_work(&mut self, units: u64) -> Result<()> {
        if self.failed {
            return Err(NativeSpoolError::IncompleteCursor);
        }
        self.failed = true;
        self.guard.armed = true;
        let result = self.access.work(units);
        match &result {
            Ok(()) => {
                self.failed = false;
                self.guard.armed = false;
            }
            Err(error) => self.guard.armed = super::super::ordered::terminal_spool(error),
        }
        result
    }

    /// Read from the original exact-cut publication. No catalog or policy
    /// parameter is accepted. A dropped polled call fuses this output phase.
    pub async fn metadata(
        &mut self,
        element: ElementId,
        kind: GraphElementMetadata,
    ) -> Result<Option<BufferedQueryRow<GraphValue>>> {
        if self.failed {
            return Err(NativeSpoolError::IncompleteCursor);
        }
        self.failed = true;
        self.guard.armed = true;
        let result = self.access.metadata(element, kind).await;
        match &result {
            Ok(_) => {
                self.failed = false;
                self.guard.armed = false;
            }
            Err(error) => self.guard.armed = super::super::ordered::terminal_spool(error),
        }
        result
    }
}

impl<V: Vfs> Drop for AuthorizedBufferedGraphOutput<'_, V> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.guard.armed = true;
        }
    }
}
