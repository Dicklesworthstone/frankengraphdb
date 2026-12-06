//! Explicit cold reads keep one native snapshot and signed permit across RUNs.
//! Each completed result retains its own physical admission through delivery.

use super::*;
use core::future::{Future, poll_fn};
use core::task::Poll;
use fgdb_types::CommitSeq;

type Native<'s> = fgdb::AuthorizedBufferedReadTransaction<'s, crate::Symbols, fn() -> u64, UnixVfs>;

pub(crate) struct BufferedReadTransaction<'s> {
    owner: Option<Box<Native<'s>>>,
    generation: Generation,
    basis: CommitSeq,
    pool: MemoryPool,
    // The native owner and catalog retire before their adapter box allowance.
    _memory: MemoryCharge,
}

impl<'s> BufferedReadTransaction<'s> {
    pub(crate) fn begin<'open>(
        cx: &'open Cx,
        db: &'s Served,
        token: &'open CapabilityToken,
        generation: Generation,
    ) -> Result<GraphCollection<'open, Self>, Refusal>
    where
        's: 'open,
    {
        authorize_read(db, token)?;
        let fixed = db.db.fixed_buffered().ok_or_else(|| {
            Refusal::new(
                ErrorCode::Statement,
                "cold transactions require a fixed publication",
            )
        })?;
        Self::begin_at(
            cx,
            db,
            token,
            generation,
            fixed.publication.frontier(),
            None,
        )
    }

    pub(crate) fn begin_at<'open>(
        cx: &'open Cx,
        db: &'s Served,
        token: &'open CapabilityToken,
        generation: Generation,
        at: CommitSeq,
        prepared: Option<&'open PreparedRead>,
    ) -> Result<GraphCollection<'open, Self>, Refusal>
    where
        's: 'open,
    {
        authorize_read(db, token)?;
        generation.check().map_err(Refusal::from)?;
        if let Some(prepared) = prepared {
            prepared.generation.check().map_err(Refusal::from)?;
        }
        let host = db
            .buffered_reads
            .as_ref()
            .ok_or_else(|| Refusal::new(ErrorCode::Statement, "buffered reads are not enabled"))?;
        let (pool, limits, lease) = host.admit()?;
        let frame_pool = pool.clone();
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        let admission = crate::query_cx(&contexts);
        let future = async move {
            let contexts = PurposeContexts::narrow_runtime_root(cx);
            let query = crate::query_cx(&contexts);
            let fixed = db.db.fixed_buffered().ok_or_else(|| {
                Refusal::new(
                    ErrorCode::Statement,
                    "cold transactions require a fixed publication",
                )
            })?;
            let memory = pool
                .reserve(&query, core::mem::size_of::<Native<'s>>() + 1024)
                .map_err(|_| output_budget())?;
            let publication = fixed
                .publication
                .reopen_pinned(pool.clone(), limits)
                .with_native_run_limits(host.native_run_limits())
                .map_err(|error| refusal(AuthorizedBufferedError::Open(error)))?;
            let publication = match host.sealed_analytics_limits() {
                Some(limits) => publication.with_sealed_analytics(limits),
                None => publication,
            };
            let basis = at;
            let owner = ordered::in_generation(&generation, async {
                match prepared {
                    Some(prepared) => publication
                        .into_authorized_prepared_read_transaction_with_resolver(
                            &contexts.commit(),
                            &query,
                            &db.authority,
                            token,
                            TRUNK,
                            basis,
                            db.query_policy,
                            unix_millis as fn() -> u64,
                            Arc::clone(&prepared.selector),
                            Arc::clone(&prepared.native),
                            prepared.lowered.clone(),
                            |catalog| resolve_publication_catalog(db, prepared, &catalog),
                        )
                        .await
                        .map_err(refusal),
                    None => publication
                        .into_authorized_read_transaction_with_resolver(
                            &contexts.commit(),
                            &query,
                            &db.authority,
                            token,
                            TRUNK,
                            basis,
                            db.query_policy,
                            unix_millis as fn() -> u64,
                            |catalog| {
                                buffered_symbols(db, Ok(catalog)).map_err(|error| error.message)
                            },
                        )
                        .await
                        .map_err(refusal),
                }
            })
            .await?;
            generation.check().map_err(Refusal::from)?;
            let owner = Box::new(owner);
            // BEGIN admission bounds opening. Idle transactions retain their
            // native pool charges; every RUN obtains its own query slot.
            drop(lease);
            Ok(Self {
                owner: Some(owner),
                generation,
                basis,
                pool,
                _memory: memory,
            })
        };
        GraphCollection::new(&admission, &frame_pool, future)
    }

    pub(crate) fn generation(&self) -> Generation {
        self.generation.clone()
    }

    pub(crate) const fn basis(&self) -> CommitSeq {
        self.basis
    }

    pub(crate) fn completed_statements(&self) -> u64 {
        self.owner
            .as_ref()
            .map_or(0, |owner| owner.completed_statements())
    }

    pub(crate) fn collect<'run, C: GraphCollector + 'run>(
        &'run mut self,
        cx: &'run Cx,
        db: &'s Served,
        text: &'run str,
        parameters: &'run GqlParameters,
        collector: C,
    ) -> Result<GraphCollection<'run, GraphAnswer<C::Output>>, Refusal>
    where
        's: 'run,
    {
        self.collect_mode(cx, db, Some(text), parameters, None, collector)
    }

    /// Continue one batch while its earlier results retain their memory. Only
    /// the execution slot transfers; the earlier output remains fully charged.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn collect_batch<'run, C: GraphCollector + 'run>(
        &'run mut self,
        cx: &'run Cx,
        db: &'s Served,
        text: &'run str,
        parameters: &'run GqlParameters,
        lease: Option<crate::buffered::BufferedLease>,
        collector: C,
    ) -> Result<GraphCollection<'run, GraphAnswer<C::Output>>, Refusal>
    where
        's: 'run,
    {
        self.collect_mode(cx, db, Some(text), parameters, lease, collector)
    }

    pub(crate) fn collect_prepared_batch<'run, C: GraphCollector + 'run>(
        &'run mut self,
        cx: &'run Cx,
        db: &'s Served,
        parameters: &'run GqlParameters,
        lease: Option<crate::buffered::BufferedLease>,
        collector: C,
    ) -> Result<GraphCollection<'run, GraphAnswer<C::Output>>, Refusal>
    where
        's: 'run,
    {
        self.collect_mode(cx, db, None, parameters, lease, collector)
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_mode<'run, C: GraphCollector + 'run>(
        &'run mut self,
        cx: &'run Cx,
        db: &'s Served,
        text: Option<&'run str>,
        parameters: &'run GqlParameters,
        lease: Option<crate::buffered::BufferedLease>,
        collector: C,
    ) -> Result<GraphCollection<'run, GraphAnswer<C::Output>>, Refusal>
    where
        's: 'run,
    {
        // Take before allocation, scratch admission or preparation. An error
        // or dropped future cannot restore a partially spent transaction.
        let owner = self.owner.take().ok_or_else(finished)?;
        let pool = self.pool.clone();
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        let query = crate::query_cx(&contexts);
        let future = self.collect_inner(owner, cx, db, (text, parameters, lease), collector);
        GraphCollection::new(&query, &pool, future)
    }

    async fn collect_inner<C: GraphCollector>(
        &mut self,
        mut owner: Box<Native<'s>>,
        cx: &Cx,
        db: &'s Served,
        input: (
            Option<&str>,
            &GqlParameters,
            Option<crate::buffered::BufferedLease>,
        ),
        collector: C,
    ) -> Result<GraphAnswer<C::Output>, Refusal> {
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        let query = crate::query_cx(&contexts);
        let generation = self.generation.clone();
        generation.check().map_err(Refusal::from)?;
        // Original authority and input admission precede physical slot
        // inspection. A full pool must not hide a retired transaction.
        let (text, parameters, lease) = input;
        let mut statement = match text {
            Some(text) => owner.statement(&query, text, parameters),
            None => owner.prepared_statement(&query, parameters),
        }
        .map_err(refusal)?;
        let host = db
            .buffered_reads
            .as_ref()
            .ok_or_else(|| Refusal::new(ErrorCode::Statement, "buffered reads are not enabled"))?;
        let (pool, lease) = match lease {
            Some(lease) => (self.pool.clone(), lease),
            None => {
                let (pool, _, lease) = host.admit()?;
                (pool, lease)
            }
        };
        let mut copies = CopyAllowance::new(&query, pool)?;
        let answer = if host.default_reads() == crate::BufferedDefaultRead::Ordered {
            let host = db.ordered_reads.as_ref().ok_or_else(|| {
                Refusal::new(ErrorCode::Statement, "ordered reads are not enabled")
            })?;
            let files = host.files(cx, &query);
            let mut files = core::pin::pin!(files);
            let (mut scratch, mut destination, mut auxiliary, order_lease) =
                ordered::in_generation(
                    &generation,
                    poll_fn(|task| {
                        if let Err(error) = statement.checkpoint() {
                            return Poll::Ready(Err(ordered::spool_refusal(error)));
                        }
                        let result = files.as_mut().poll(task);
                        if let Err(error) = statement.checkpoint() {
                            return Poll::Ready(Err(ordered::spool_refusal(error)));
                        }
                        result
                    }),
                )
                .await?;
            let aggregate = matches!(
                statement.facade_class(),
                fgdb::NativeReadClass::Aggregate
                    | fgdb::NativeReadClass::TemporalAggregate
                    | fgdb::NativeReadClass::PipelineAggregate
            );
            let (columns, mut cursor) = if aggregate {
                let execution = statement
                    .execute_ordered_aggregate(
                        &mut scratch,
                        &mut destination,
                        &mut auxiliary,
                        host.limits(),
                    )
                    .map_err(ordered::spool_refusal)?;
                let columns = copies.columns(&query, execution.columns())?;
                let cursor = ordered::in_generation(&generation, async {
                    execution.await.map_err(ordered::spool_refusal)
                })
                .await?;
                (
                    columns,
                    ordered::OrderedCursor::buffered_aggregate(cursor, generation.clone()),
                )
            } else {
                let execution = statement
                    .execute_ordered(
                        &mut scratch,
                        &mut destination,
                        &mut auxiliary,
                        host.limits(),
                    )
                    .map_err(ordered::spool_refusal)?;
                let columns = copies.columns(&query, execution.columns())?;
                let cursor = ordered::in_generation(&generation, async {
                    execution.await.map_err(ordered::spool_refusal)
                })
                .await?;
                (
                    columns,
                    ordered::OrderedCursor::buffered_rows(cursor, generation.clone()),
                )
            };
            let seq = cursor.snapshot_seq();
            let mut rows = Vec::new();
            while let Some(row) = cursor.next_collected(&query, &mut copies).await? {
                copies.append(&query, &mut rows, row)?;
            }
            let mut native = cursor.into_graph_output()?;
            let output = ordered::in_generation(
                &generation,
                collector.collect(&query, &generation, columns, rows, &mut copies, &mut native)?,
            )
            .await?;
            native.finish().map_err(ordered::spool_refusal)?;
            statement.complete().map_err(ordered::spool_refusal)?;
            generation.check().map_err(Refusal::from)?;
            drop((scratch, destination, auxiliary));
            GraphAnswer {
                output,
                seq,
                generation,
                retained: copies.finish(lease, Some(order_lease)),
            }
        } else {
            let mut cursor = statement.stream().map_err(refusal)?;
            let columns = copies.columns(&query, cursor.columns())?;
            let seq = cursor.snapshot_seq().0;
            let mut rows = Vec::new();
            loop {
                let row = ordered::in_generation(&generation, async {
                    cursor.next().await.transpose().map_err(refusal)
                })
                .await?;
                let Some(row) = row else { break };
                copies.graph(&query, row.values())?;
                copies.append(
                    &query,
                    &mut rows,
                    row.values().iter().map(convert::graph).collect(),
                )?;
            }
            let mut native = cursor.into_graph_output().map_err(ordered::spool_refusal)?;
            let output = ordered::in_generation(
                &generation,
                collector.collect(&query, &generation, columns, rows, &mut copies, &mut native)?,
            )
            .await?;
            native.finish().map_err(ordered::spool_refusal)?;
            statement.complete().map_err(ordered::spool_refusal)?;
            generation.check().map_err(Refusal::from)?;
            GraphAnswer {
                output,
                seq,
                generation,
                retained: copies.finish(lease, None),
            }
        };
        self.owner = Some(owner);
        Ok(answer)
    }

    pub(crate) fn close(mut self, cx: &Cx) -> Result<CommitSeq, Refusal> {
        let owner = self.owner.take().ok_or_else(finished)?;
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        let query = crate::query_cx(&contexts);
        self.generation.check().map_err(Refusal::from)?;
        let basis = (*owner).close(&query).map_err(query_refusal)?;
        self.generation.check().map_err(Refusal::from)?;
        Ok(basis)
    }
}

fn finished() -> Refusal {
    Refusal::new(
        ErrorCode::Statement,
        "the cold read transaction is finished",
    )
}
