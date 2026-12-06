//! One affine cold publication and one signed ledger across explicit reads.

use super::*;
use crate::NativeSpoolError;
use asupersync::io::{AsyncRead, AsyncSeek, AsyncWrite};
use fgdb_strata::tiered::memory::{MemoryError, SpillFile};
use std::sync::atomic::{AtomicBool, Ordering};

struct TransactionState<'a, R, C, V: Vfs> {
    view: Option<AuthorizedBufferedReadSource<V>>,
    permit: ExecutionPermit<'a, ReadAccess>,
    branch: String,
    resolver: R,
    policy: GqlQueryPolicy,
    clock: C,
    last_now_ms: u64,
    prepared: Option<Arc<AuthorizedPreparedRead>>,
    // The publication, catalog and branch retire before their reservation.
    _memory: MemoryCharge,
}

/// An explicit read-only transaction on one authenticated cold publication.
/// Its exact catalog, graph cut and original signed allowance survive every
/// successful statement. It cannot refresh, write, replace its capability or
/// attach another graph source. Native query policy applies per statement;
/// signed input, node, work and result-row limits apply cumulatively.
///
/// A statement takes the affine state until complete collection, graph output
/// and final live checks succeed. Any failed or abandoned statement closes the
/// transaction, including an output error that the host elects to swallow.
pub struct AuthorizedBufferedReadTransaction<'a, R, C, V: Vfs> {
    owner: Arc<()>,
    basis: CommitSeq,
    completed: u64,
    state: Option<TransactionState<'a, R, C, V>>,
}

/// An exclusive loan of a cold transaction's original execution ledger.
/// Open exactly one Source or Ordered cursor, exhaust it, consume its graph
/// output with `finish`, then consume this scope with `complete`. The borrowed
/// QueryCx and parameters are never retained between statements.
pub struct AuthorizedBufferedReadStatement<'q, 'a, R, C, V: Vfs> {
    prepared: Arc<AuthorizedPreparedRead>,
    completion: output::OutputCompletion,
    parent: &'q mut AuthorizedBufferedReadTransaction<'a, R, C, V>,
    state: Option<TransactionState<'a, R, C, V>>,
    cx: &'q QueryCx,
    params: &'q GqlParameters,
    started: bool,
    failed: bool,
    _memory: MemoryCharge,
}

impl<R, C, V: Vfs> core::fmt::Debug for AuthorizedBufferedReadTransaction<'_, R, C, V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthorizedBufferedReadTransaction")
            .field("active", &self.is_active())
            .field("completed_statements", &self.completed)
            .field("authority_and_generation", &"[REDACTED]")
            .finish()
    }
}

impl<R, C, V: Vfs> core::fmt::Debug for AuthorizedBufferedReadStatement<'_, '_, R, C, V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AuthorizedBufferedReadStatement([REDACTED])")
    }
}

fn stopped() -> QueryError {
    QueryError::Authorization(AuthorizationError::ExecutionStopped)
}

fn authorized(error: QueryError) -> NativeSpoolError {
    NativeSpoolError::Authorized(Box::new(error))
}

fn allocation(bytes: Option<usize>) -> Result<usize, AuthorizedBufferedError> {
    bytes.ok_or_else(|| BufferedReadError::Memory(MemoryError::SizeOverflow).into())
}

impl<R, C, V: Vfs> AuthorizedBufferedReadTransaction<'_, R, C, V> {
    pub const fn basis(&self) -> CommitSeq {
        self.basis
    }

    pub const fn completed_statements(&self) -> u64 {
        self.completed
    }

    pub fn is_active(&self) -> bool {
        self.state
            .as_ref()
            .is_some_and(|state| state.view.is_some())
    }

    /// Release the fixed publication without executing a query or committing.
    pub fn rollback(self) {}
}

impl<'a, R: GraphSymbolResolver, C: FnMut() -> u64, V: Vfs + Clone>
    AuthorizedBufferedReadTransaction<'a, R, C, V>
{
    /// Admit original UTF-8 text and canonical arguments under the transaction's
    /// existing allowance before lowering, parsing or calling its catalog.
    /// Any refusal leaves the parent terminal even if the caller catches it.
    pub fn statement<'q>(
        &'q mut self,
        cx: &'q QueryCx,
        text: &str,
        params: &'q GqlParameters,
    ) -> Result<AuthorizedBufferedReadStatement<'q, 'a, R, C, V>, AuthorizedBufferedError> {
        let mut state = self.state.take().ok_or_else(stopped)?;
        let owner = self.owner.clone();
        let (prepared, memory) = {
            let TransactionState {
                view,
                permit,
                branch,
                resolver,
                clock,
                last_now_ms,
                ..
            } = &mut state;
            let backend = view.as_ref().ok_or_else(stopped)?;
            let execution =
                RefCell::new(Execution::tracking_borrowed(cx, permit, clock, last_now_ms));
            execution.borrow_mut().poll_fresh()?;
            admit_text_input(&mut execution.borrow_mut(), text, params)?;
            // Compiler-owned text, expression nodes and lowered field schemas
            // are bounded by admitted input. Reserve a conservative expansion
            // before their first allocation and keep it through all execution.
            let bytes = allocation(
                text.len()
                    .checked_add(params.canonical_byte_len())
                    .and_then(|bytes| bytes.checked_mul(256))
                    .and_then(|bytes| bytes.checked_add(4096)),
            )?;
            let memory = backend
                .view
                .memory_pool()
                .reserve(cx, bytes)
                .map_err(BufferedReadError::Memory)?;
            let prepared = cx.with_restriction(|| {
                prepare_admitted_read(owner, branch, resolver, &execution, text, params)
            });
            // A parser or resolver failure cannot conceal late credentials.
            execution.borrow_mut().poll_fresh()?;
            (prepared?, memory)
        };
        Ok(AuthorizedBufferedReadStatement {
            prepared: Arc::new(prepared),
            completion: Arc::new(AtomicBool::new(false)),
            parent: self,
            state: Some(state),
            cx,
            params,
            started: false,
            failed: false,
            _memory: memory,
        })
    }

    /// Rebind the immutable template attached by the trusted publication host.
    /// Original arguments spend this transaction's cumulative allowance before
    /// map-field lowering or selector binding. No parser or catalog is called.
    pub fn prepared_statement<'q>(
        &'q mut self,
        cx: &'q QueryCx,
        params: &'q GqlParameters,
    ) -> Result<AuthorizedBufferedReadStatement<'q, 'a, R, C, V>, AuthorizedBufferedError> {
        let mut state = self.state.take().ok_or_else(stopped)?;
        let (prepared, memory) = {
            let TransactionState {
                view,
                permit,
                clock,
                last_now_ms,
                prepared,
                ..
            } = &mut state;
            let backend = view.as_ref().ok_or_else(stopped)?;
            let mut execution = Execution::tracking_borrowed(cx, permit, clock, last_now_ms);
            execution.poll_fresh()?;
            let prepared = prepared.as_ref().ok_or_else(|| QueryError::Unsupported {
                diagnostics: vec!["the cold transaction has no prepared template".to_owned()],
            })?;
            prepared.admit_input(&self.owner, params, &mut execution)?;
            let bytes = allocation(
                params
                    .canonical_byte_len()
                    .checked_mul(256)
                    .and_then(|bytes| bytes.checked_add(4096)),
            )?;
            let memory = backend
                .view
                .memory_pool()
                .reserve(cx, bytes)
                .map_err(BufferedReadError::Memory)?;
            execution.poll_fresh()?;
            (Arc::clone(prepared), memory)
        };
        Ok(AuthorizedBufferedReadStatement {
            prepared,
            completion: Arc::new(AtomicBool::new(false)),
            parent: self,
            state: Some(state),
            cx,
            params,
            started: false,
            failed: false,
            _memory: memory,
        })
    }

    fn attach_prepared(
        &mut self,
        cx: &QueryCx,
        selector: Arc<PreparedGraphBranchText>,
        native: Arc<PreparedNativeRead>,
        lowered: Option<Arc<fgdb_gql::GqlMapArgumentText>>,
    ) -> Result<(), AuthorizedBufferedError> {
        let mut state = self.state.take().ok_or_else(stopped)?;
        let prepared = {
            let mut execution = Execution::tracking_borrowed(
                cx,
                &mut state.permit,
                &mut state.clock,
                &mut state.last_now_ms,
            );
            execution.poll_fresh()?;
            let bytes = allocation(
                selector
                    .source()
                    .len()
                    .checked_mul(256)
                    .and_then(|bytes| bytes.checked_add(4096)),
            )?;
            state
                ._memory
                .grow(cx, bytes)
                .map_err(BufferedReadError::Memory)?;
            let prepared = cx.with_restriction(|| {
                AuthorizedPreparedRead::attach(self.owner.clone(), selector, native, lowered)
            });
            execution.poll_fresh()?;
            prepared?
        };
        state.prepared = Some(Arc::new(prepared));
        self.state = Some(state);
        Ok(())
    }

    /// Finish a read transaction without creating a write or a new snapshot.
    /// Expiry, retirement, cancellation and backwards time are checked even
    /// for an unused transaction. Its fixed publication always retires here.
    pub fn close(mut self, cx: &QueryCx) -> Result<CommitSeq, QueryError> {
        let mut state = self.state.take().ok_or_else(stopped)?;
        if state.view.is_none() {
            return Err(stopped());
        }
        Execution::tracking_borrowed(
            cx,
            &mut state.permit,
            &mut state.clock,
            &mut state.last_now_ms,
        )
        .poll_fresh()?;
        Ok(self.basis)
    }
}

impl<R: GraphSymbolResolver, C: FnMut() -> u64, V: Vfs + Clone>
    AuthorizedBufferedReadStatement<'_, '_, R, C, V>
{
    pub fn facade_class(&self) -> crate::NativeReadClass {
        self.prepared.facade_class()
    }

    /// Check the original ledger and request cancellation at a host await
    /// boundary without charging new work or creating another permit.
    pub fn checkpoint(&mut self) -> Result<(), NativeSpoolError> {
        if self.failed {
            return Err(NativeSpoolError::IncompleteCursor);
        }
        let result = (|| {
            let state = self.state.as_mut().ok_or_else(stopped)?;
            if state.view.is_none() {
                return Err(stopped());
            }
            Execution::tracking_borrowed(
                self.cx,
                &mut state.permit,
                &mut state.clock,
                &mut state.last_now_ms,
            )
            .poll_fresh()
        })();
        if result.is_err() {
            self.failed = true;
        }
        result.map_err(authorized)
    }

    fn start(&mut self) -> Result<(), NativeSpoolError> {
        self.checkpoint()?;
        if self.started {
            self.failed = true;
            return Err(NativeSpoolError::IncompleteCursor);
        }
        self.started = true;
        Ok(())
    }

    /// Restore the idle transaction only after its sole output owner finished.
    /// Neither a successful partial cursor nor dropping graph output suffices.
    pub fn complete(mut self) -> Result<(), NativeSpoolError> {
        self.checkpoint()?;
        if !self.started || !self.completion.load(Ordering::Acquire) {
            return Err(NativeSpoolError::IncompleteCursor);
        }
        let next =
            self.parent.completed.checked_add(1).ok_or_else(|| {
                authorized(QueryError::Authorization(AuthorizationError::TooLarge))
            })?;
        self.parent.state = self.state.take();
        self.parent.completed = next;
        Ok(())
    }
}

impl<R: GraphSymbolResolver, C: FnMut() -> u64 + Send, V: Vfs + Clone>
    AuthorizedBufferedReadStatement<'_, '_, R, C, V>
{
    /// Open the ordinary bounded cold source on this statement's original
    /// ledger. A graph-output phase is always retained for terminal completion.
    pub fn stream<'run>(
        &'run mut self,
    ) -> Result<AuthorizedBufferedRowCursor<'run, V, C>, AuthorizedBufferedError> {
        self.start().map_err(|error| match error {
            NativeSpoolError::Authorized(error) => AuthorizedBufferedError::Query(*error),
            _ => AuthorizedBufferedError::Query(stopped()),
        })?;
        let state = self.state.as_mut().ok_or_else(stopped)?;
        let TransactionState {
            view,
            permit,
            branch,
            resolver,
            policy,
            clock,
            last_now_ms,
            ..
        } = state;
        let cx = self.cx;
        let result = open_stream(
            &self.parent.owner,
            view,
            resolver,
            branch,
            *policy,
            cx,
            &self.prepared,
            self.params,
            false,
            true,
            Some(self.completion.clone()),
            move || {
                Ok(Shared(Arc::new(Mutex::new(Some(
                    Execution::tracking_borrowed(cx, permit, clock, last_now_ms),
                )))))
            },
        );
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn open_external<'run, T>(
        &'run mut self,
        limits: AuthorizedSortLimits,
        bind: impl FnOnce(
            &PreparedNativeRead,
            &GqlParameters,
            CommitSeq,
        ) -> Result<(T, CommitSeq), NativeSpoolError>,
    ) -> Result<ordered::Opened<'run, V, C, T>, NativeSpoolError> {
        self.start()?;
        if let Err(error) = limits.validate() {
            self.failed = true;
            return Err(error);
        }
        let state = self.state.as_mut().ok_or_else(|| authorized(stopped()))?;
        let TransactionState {
            view,
            permit,
            branch,
            resolver,
            policy,
            clock,
            last_now_ms,
            ..
        } = state;
        let cx = self.cx;
        let result = ordered::open_external_with(
            &self.parent.owner,
            view,
            resolver,
            branch,
            *policy,
            cx,
            &self.prepared,
            self.params,
            limits,
            false,
            true,
            Some(self.completion.clone()),
            bind,
            move || {
                Ok(Shared(Arc::new(Mutex::new(Some(
                    Execution::tracking_borrowed(cx, permit, clock, last_now_ms),
                )))))
            },
        );
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    /// Use three private host scratch files for one statement on this fixed
    /// publication. Files do not carry authority; their sort allowance is
    /// reserved from the same cumulative ledger before scratch I/O.
    pub fn execute_ordered<'run, A, B, D>(
        &'run mut self,
        scratch: &'run mut SpillFile<A>,
        destination: &'run mut SpillFile<B>,
        auxiliary: &'run mut SpillFile<D>,
        limits: AuthorizedSortLimits,
    ) -> Result<AuthorizedOrderExecution<'run, B, AuthorizedBufferedReadSource<V>>, NativeSpoolError>
    where
        A: AsyncRead + AsyncWrite + AsyncSeek + Unpin + Send + 'run,
        B: AsyncRead + AsyncWrite + AsyncSeek + Unpin + Send + 'run,
        D: AsyncRead + AsyncWrite + AsyncSeek + Unpin + Send + 'run,
    {
        let cx = self.cx;
        let opened = self.open_external(limits, ordered::bind_relation)?;
        ordered::execute_opened(opened, cx, scratch, destination, auxiliary, limits)
    }

    /// Complete native terminal aggregates and their graph-valued output with
    /// the same transaction ledger as Source and ordinary Ordered statements.
    pub fn execute_ordered_aggregate<'run, A, B, D>(
        &'run mut self,
        scratch: &'run mut SpillFile<A>,
        destination: &'run mut SpillFile<B>,
        auxiliary: &'run mut SpillFile<D>,
        limits: AuthorizedSortLimits,
    ) -> Result<
        AuthorizedAggregateOrderExecution<'run, B, AuthorizedBufferedReadSource<V>>,
        NativeSpoolError,
    >
    where
        A: AsyncRead + AsyncWrite + AsyncSeek + Unpin + Send + 'run,
        B: AsyncRead + AsyncWrite + AsyncSeek + Unpin + Send + 'run,
        D: AsyncRead + AsyncWrite + AsyncSeek + Unpin + Send + 'run,
    {
        let cx = self.cx;
        let opened = self.open_external(limits, ordered::bind_aggregate)?;
        ordered::execute_aggregate_opened(opened, cx, scratch, destination, auxiliary, limits)
    }
}

impl<V: Vfs + Clone> BufferedReadPublication<V> {
    /// Attach a host-prepared immutable template to one authenticated cold cut.
    /// The trusted catalog callback must validate the template's binding against
    /// this exact publication. The narrowed owner may only rebind arguments; it
    /// cannot replace the template, resolver, capability or selected graph.
    #[allow(clippy::too_many_arguments)]
    pub async fn into_authorized_prepared_read_transaction_with_resolver<
        'a,
        R: GraphSymbolResolver,
        C: FnMut() -> u64,
    >(
        self,
        commit_cx: &CommitCx,
        cx: &QueryCx,
        authority: &'a Authority,
        token: &CapabilityToken,
        branch: &str,
        at: CommitSeq,
        policy: GqlQueryPolicy,
        clock: C,
        selector: Arc<PreparedGraphBranchText>,
        native: Arc<PreparedNativeRead>,
        lowered: Option<Arc<fgdb_gql::GqlMapArgumentText>>,
        bind_catalog: impl FnOnce(SymbolCatalog) -> Result<R, String>,
    ) -> Result<AuthorizedBufferedReadTransaction<'a, R, C, V>, AuthorizedBufferedError> {
        let mut owner = self
            .into_authorized_read_transaction_with_resolver(
                commit_cx,
                cx,
                authority,
                token,
                branch,
                at,
                policy,
                clock,
                bind_catalog,
            )
            .await?;
        owner.attach_prepared(cx, selector, native, lowered)?;
        Ok(owner)
    }

    /// Begin an explicit read transaction without parsing a dummy statement.
    /// The selected publication and exact-cut catalog remain fixed until close,
    /// rollback, failure or drop. No resident hydration fallback is available.
    #[allow(clippy::too_many_arguments)]
    pub async fn into_authorized_read_transaction<'a, C: FnMut() -> u64>(
        self,
        commit_cx: &CommitCx,
        cx: &QueryCx,
        authority: &'a Authority,
        token: &CapabilityToken,
        branch: &str,
        at: CommitSeq,
        policy: GqlQueryPolicy,
        clock: C,
    ) -> Result<
        AuthorizedBufferedReadTransaction<'a, impl GraphSymbolResolver + use<V, C>, C, V>,
        AuthorizedBufferedError,
    > {
        self.into_authorized_read_transaction_with_resolver(
            commit_cx,
            cx,
            authority,
            token,
            branch,
            at,
            policy,
            clock,
            |catalog| Ok(Catalog(catalog)),
        )
        .await
    }

    /// Bind the trusted resolver once to this publication's authenticated
    /// historical catalog. One owning permit covers catalog admission, all
    /// statements, graph metadata, host conversion and transaction close.
    /// The historical catalog copy is prepaid from the publication's physical
    /// pool. The trusted callback owns admission of its additional allocations;
    /// its reported reverse-catalog bound is retained before native execution.
    #[allow(clippy::too_many_arguments)]
    pub async fn into_authorized_read_transaction_with_resolver<
        'a,
        R: GraphSymbolResolver,
        C: FnMut() -> u64,
    >(
        self,
        commit_cx: &CommitCx,
        cx: &QueryCx,
        authority: &'a Authority,
        token: &CapabilityToken,
        branch: &str,
        at: CommitSeq,
        policy: GqlQueryPolicy,
        mut clock: C,
        bind_catalog: impl FnOnce(SymbolCatalog) -> Result<R, String>,
    ) -> Result<AuthorizedBufferedReadTransaction<'a, R, C, V>, AuthorizedBufferedError> {
        if authority.namespace() != self.security_namespace() {
            return Err(QueryError::Authorization(AuthorizationError::WrongAuthority).into());
        }
        let now = clock();
        let capability = authority
            .verify_at(token, branch, now)
            .map_err(QueryError::Authorization)?;
        let mut permit = capability
            .into_read_at(branch, now)
            .map_err(QueryError::Authorization)?;
        let mut last_now_ms = now;
        let sealed_analytics = self.sealed_analytics_limits();
        let pool = self.memory_pool().clone();
        let (view, resolver, memory) = {
            // A late failure drops admitted payloads before refunding their
            // reservation, just as the installed transaction state does.
            let mut memory;
            let mut execution =
                Execution::tracking_borrowed(cx, &mut permit, &mut clock, &mut last_now_ms);
            execution.poll_fresh()?;
            if at > self.frontier() {
                return Err(BufferedReadError::BeyondPublication {
                    requested: at,
                    publication: self.frontier(),
                }
                .into());
            }
            let catalog_result = self.symbol_catalog(commit_cx).await;
            execution.poll_fresh()?;
            let catalog_view = catalog_result
                .map_err(|error| AuthorizedBufferedError::Open(BufferedOpenError::Open(error)))?;
            // Durable names grow monotonically. The borrowed current catalog
            // therefore bounds the selected historical copy before it exists.
            // Reserve both forward/reverse maps and an ordinary host resolver;
            // mixed-scope catalog names spend physical memory, not signed work.
            let retained_bytes = |bound: Option<usize>| {
                allocation(
                    bound
                        .and_then(|bytes| bytes.checked_mul(4))
                        .and_then(|bytes| bytes.checked_add(branch.len()))
                        .and_then(|bytes| {
                            bytes.checked_add(4096 + size_of::<TransactionState<'a, R, C, V>>())
                        }),
                )
            };
            let bytes = retained_bytes(
                CatalogSymbolResolver::new(catalog_view.symbol_catalog())
                    .reverse_catalog_allocation_bytes(),
            )?;
            memory = pool.reserve(cx, bytes).map_err(BufferedReadError::Memory)?;
            let catalog = catalog_view
                .symbol_catalog_at(at)
                .map_err(AuthorizedBufferedError::Catalog)?;
            drop(catalog_view);
            execution.checkpoint()?;
            let resolver_result = cx.with_restriction(|| bind_catalog(catalog));
            execution.poll_fresh()?;
            let resolver = resolver_result.map_err(AuthorizedBufferedError::CatalogBinding)?;
            // A trusted host may add aliases or share its own allocations.
            // Retain its declared bound before any subsequent native clone.
            let required = retained_bytes(resolver.reverse_catalog_allocation_bytes())?;
            memory
                .grow(cx, required.saturating_sub(bytes))
                .map_err(BufferedReadError::Memory)?;
            execution.poll_fresh()?;
            let view_result = self.into_read_view(commit_cx).await;
            execution.poll_fresh()?;
            let view = view_result.map_err(AuthorizedBufferedError::Open)?;
            execution.poll_fresh()?;
            (view, resolver, memory)
        };
        Ok(AuthorizedBufferedReadTransaction {
            owner: Arc::new(()),
            basis: at,
            completed: 0,
            state: Some(TransactionState {
                view: Some(AuthorizedBufferedReadSource {
                    view,
                    at,
                    sealed_analytics,
                }),
                permit,
                branch: branch.to_owned(),
                resolver,
                policy,
                clock,
                last_now_ms,
                prepared: None,
                _memory: memory,
            }),
        })
    }
}
