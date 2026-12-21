//! Private changefeed registrations follow the connection's owned consumer.
//! Drop only links an already allocated retirement node and wakes the EXISTING
//! host worker. No client task, detached task, I/O or query work is needed to
//! transfer cleanup. Database-exclusive reclamation precedes slot refunds.

use super::*;
use fgdb::{
    DurableAckReceipt, DurableBackpressureStatus, DurableResumeToken, DurableSubscription,
    DurableSubscriptionError, NativeSubscription, StandingQueryError, StandingQueryFailure,
    SubscriptionBatch, SubscriptionError, SubscriptionReceipt,
};
use fgdb_gql::GqlQueryPolicy;
use fgdb_types::{CommitCx, CommitSeq, QueryCx};
use std::num::NonZeroUsize;
use std::sync::Weak;

pub(super) struct Retirement {
    consumer: Option<NativeSubscription>,
    generation: u64,
    next: Option<Box<Retirement>>,
}

impl Drop for Retirement {
    fn drop(&mut self) {
        // A large operator-configured cap must not turn recovery's discard
        // into a recursively dropped list and exhaust the worker's stack.
        let mut next = self.next.take();
        while let Some(mut item) = next {
            next = item.next.take();
        }
    }
}

/// The server never exposes a producer/replay handle or forks this private
/// registration. Keep the native consumer behind only the delivery operations
/// that preserve its ownership; do not implement Deref to its wider API.
pub(crate) struct OwnedSubscription {
    gate: Weak<Gate>,
    retirement: Option<Box<Retirement>>,
}

/// Durable standing-query subscription owned by a served generation.
///
/// Reuses the exact same allocation-free retirement queue as
/// [`OwnedSubscription`] on drop so private circuit nodes are reclaimed by the
/// host worker while the authenticated on-disk checkpoint remains intact for
/// reconnect/resume across disconnects, recovery, or process restarts.
pub(crate) struct OwnedDurableSubscription {
    gate: Weak<Gate>,
    durable: Option<DurableSubscription>,
    retirement: Option<Box<Retirement>>,
}

impl Generation {
    pub(crate) fn own_subscription(&self, consumer: NativeSubscription) -> OwnedSubscription {
        debug_assert!(consumer.can_release_registration());
        OwnedSubscription {
            gate: Arc::downgrade(&self.gate),
            retirement: Some(Box::new(Retirement {
                consumer: Some(consumer),
                generation: self.value,
                next: None,
            })),
        }
    }

    pub(crate) fn own_durable_subscription(
        &self,
        durable: DurableSubscription,
    ) -> OwnedDurableSubscription {
        debug_assert!(durable.can_release_registration());
        OwnedDurableSubscription {
            gate: Arc::downgrade(&self.gate),
            durable: Some(durable),
            retirement: Some(Box::new(Retirement {
                consumer: None,
                generation: self.value,
                next: None,
            })),
        }
    }
}

impl OwnedDurableSubscription {
    fn durable(&self) -> Result<&DurableSubscription, DurableSubscriptionError> {
        self.durable
            .as_ref()
            .ok_or_else(|| SubscriptionError::Closed.into())
    }

    fn durable_mut(&mut self) -> Result<&mut DurableSubscription, DurableSubscriptionError> {
        self.durable
            .as_mut()
            .ok_or_else(|| SubscriptionError::Closed.into())
    }

    pub(crate) fn subscription_id(&self) -> Option<&str> {
        self.durable
            .as_ref()
            .map(DurableSubscription::subscription_id)
    }

    pub(crate) fn subscription_generation(&self) -> Option<u64> {
        self.durable
            .as_ref()
            .map(DurableSubscription::subscription_generation)
    }

    pub(crate) fn checkpoint_generation(&self) -> Option<u64> {
        self.durable
            .as_ref()
            .map(DurableSubscription::checkpoint_generation)
    }

    pub(crate) fn acknowledged_frontier(&self) -> Option<CommitSeq> {
        self.durable
            .as_ref()
            .and_then(DurableSubscription::acknowledged_frontier)
    }

    pub(crate) fn current_resume_token(&self) -> Option<&DurableResumeToken> {
        self.durable
            .as_ref()
            .map(DurableSubscription::current_resume_token)
    }

    pub(crate) fn poll(
        &mut self,
        database: &Database,
        cx: &QueryCx,
        max_ticks: NonZeroUsize,
        policy: GqlQueryPolicy,
    ) -> Result<Option<Arc<SubscriptionBatch>>, DurableSubscriptionError> {
        if max_ticks == NonZeroUsize::MIN {
            self.durable_mut()?.poll(database, cx, policy)
        } else {
            self.durable_mut()?
                .poll_coalesced(database, cx, max_ticks, policy)
        }
    }

    pub(crate) async fn acknowledge_durable(
        &mut self,
        database: &Database,
        commit_cx: &CommitCx,
        receipt: &SubscriptionReceipt,
    ) -> Result<DurableAckReceipt, DurableSubscriptionError> {
        self.durable_mut()?
            .acknowledge_durable(database, commit_cx, receipt)
            .await
    }

    pub(crate) async fn reset_to_replacement_baseline(
        &mut self,
        database: &mut Database,
        commit_cx: &CommitCx,
        query_cx: &QueryCx,
    ) -> Result<(Arc<SubscriptionBatch>, DurableResumeToken), DurableSubscriptionError> {
        self.durable_mut()?
            .reset_to_replacement_baseline(database, commit_cx, query_cx)
            .await
    }

    pub(crate) fn backpressure_status(
        &self,
        database: &Database,
        cx: &QueryCx,
    ) -> Result<DurableBackpressureStatus, DurableSubscriptionError> {
        self.durable()?.backpressure_status(database, cx)
    }

    /// Idempotent, allocation-free transfer of the private circuit to the
    /// host retirement worker while keeping the durable checkpoint intact.
    pub(crate) fn close(&mut self) {
        let Some(mut durable) = self.durable.take() else {
            return;
        };
        durable.close();
        let Some(mut item) = self.retirement.take() else {
            return;
        };
        item.consumer = Some(durable.into_native_for_retirement());
        let Some(gate) = self.gate.upgrade() else {
            return;
        };
        {
            let mut state = gate.state.write().unwrap_or_else(PoisonError::into_inner);
            if state.phase != Phase::Ready || state.generation != item.generation {
                return;
            }
            item.next = state.retired.take();
            state.retired = Some(item);
        }
        gate.signal.committed();
    }
}

impl Drop for OwnedDurableSubscription {
    fn drop(&mut self) {
        self.close();
    }
}

impl OwnedSubscription {
    fn consumer(&mut self) -> Result<&mut NativeSubscription, SubscriptionError> {
        self.retirement
            .as_mut()
            .and_then(|item| item.consumer.as_mut())
            .ok_or(SubscriptionError::Closed)
    }

    pub(crate) fn poll(
        &mut self,
        database: &Database,
        cx: &QueryCx,
        max_ticks: NonZeroUsize,
        policy: GqlQueryPolicy,
    ) -> Result<Option<Arc<SubscriptionBatch>>, SubscriptionError> {
        // Keep the default atomic replay's shared-payload path. Coalescing
        // is an explicit host policy, with one pending receipt for the whole
        // selected net transition; it never grants access to a producer handle.
        if max_ticks == NonZeroUsize::MIN {
            self.consumer()?.poll(database, cx, policy)
        } else {
            self.consumer()?
                .poll_coalesced(database, cx, max_ticks, policy)
        }
    }

    pub(crate) fn acknowledge(
        &mut self,
        receipt: &SubscriptionReceipt,
    ) -> Result<CommitSeq, SubscriptionError> {
        self.consumer()?.acknowledge(receipt)
    }

    pub(crate) fn restart_from_current(&mut self) -> Result<(), SubscriptionError> {
        self.consumer()?.restart_from_current()
    }

    #[cfg(test)]
    pub(crate) fn acknowledged_frontier(&self) -> Option<CommitSeq> {
        self.retirement
            .as_ref()
            .and_then(|item| item.consumer.as_ref())
            .and_then(NativeSubscription::acknowledged_frontier)
    }

    /// Idempotent, allocation-free transfer. The count remains reserved until
    /// the native circuit really retires. Old generations never refund a new
    /// generation's slots, including an old consumer dropped after recovery.
    pub(crate) fn close(&mut self) {
        let Some(mut item) = self.retirement.take() else {
            return;
        };
        if let Some(consumer) = item.consumer.as_mut() {
            consumer.close();
        }
        let Some(gate) = self.gate.upgrade() else {
            return;
        };
        {
            let mut state = gate.state.write().unwrap_or_else(PoisonError::into_inner);
            if state.phase != Phase::Ready || state.generation != item.generation {
                // Recovery/retirement owns the entire old registry. No handle
                // from that registry may be applied to its replacement.
                return;
            }
            item.next = state.retired.take();
            state.retired = Some(item);
        }
        gate.signal.committed();
    }
}

impl Drop for OwnedSubscription {
    fn drop(&mut self) {
        self.close();
    }
}

impl Shared {
    /// Called under the database write lock, never the lifecycle gate. Taking
    /// one item into an owned guard makes every refusal/unwind requeue it; no
    /// half-released registration can lose its cleanup obligation.
    pub(super) fn release_subscriptions(
        &self,
        cx: &Cx,
        database: &mut Database,
        generation: u64,
    ) -> Result<(), Unavailable> {
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        let query = crate::query_cx(&contexts);
        loop {
            let item = {
                let mut state = self
                    .gate
                    .state
                    .write()
                    .unwrap_or_else(PoisonError::into_inner);
                let Some(mut item) = state.retired.take() else {
                    return Ok(());
                };
                state.retired = item.next.take();
                item
            };
            if item.generation != generation {
                // Only recovery can replace the database, under this same
                // exclusive lock. That replacement already retired these nodes.
                drop(item);
                continue;
            }
            let mut owned = OwnedSubscription {
                gate: Arc::downgrade(&self.gate),
                retirement: Some(item),
            };
            let result = owned
                .retirement
                .as_mut()
                .expect("owned retirement")
                .consumer
                .as_mut()
                .expect("retired consumer")
                .close_and_release_for_shutdown(database, &query);
            if let Err(error) = result {
                if matches!(
                    &error,
                    SubscriptionError::Query(StandingQueryError::Interrupted(_))
                        | SubscriptionError::Query(StandingQueryError::Delivery(
                            StandingQueryFailure::Interrupted
                        ))
                ) {
                    // A request-side drain can be cancelled. The host worker
                    // retries using its own context, not the client's token.
                    return Err(Unavailable::Stopping);
                }
                self.failed(format!("private subscription cleanup refused: {error}"));
                return Err(Unavailable::Fenced);
            }
            // Invalidate the queued obligation before refunding. Recovery
            // cannot reset the counter while this database lock is held.
            drop(owned.retirement.take());
            let refunded = {
                let mut state = self
                    .gate
                    .state
                    .write()
                    .unwrap_or_else(PoisonError::into_inner);
                let refunded = self
                    .subscriptions
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                        count.checked_sub(1)
                    })
                    .is_ok();
                if refunded {
                    state.released_subscriptions = state.released_subscriptions.saturating_add(1);
                }
                refunded
            };
            if !refunded {
                self.failed("subscription registration accounting underflow".to_owned());
                return Err(Unavailable::Fenced);
            }
            self.gate.signal.committed();
        }
    }
}

impl crate::Server {
    /// Trusted-host subscription diagnostics: (allocated registrations,
    /// cumulative released registrations). Allocated includes pending cleanup
    /// until its circuit is actually removed; recovery releases the old
    /// generation as a whole. The released diagnostic saturates at u64::MAX.
    /// This is not exposed by the unauthenticated network health endpoint.
    pub fn subscription_counts(&self, cx: &Cx, name: &str) -> Option<(usize, u64)> {
        cx.checkpoint().ok()?;
        let database = self.databases.get(name)?;
        let state = database
            .db
            .shared
            .gate
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        Some((
            database.subscriptions.load(Ordering::Acquire),
            state.released_subscriptions,
        ))
    }
}

#[cfg(test)]
mod tests;
