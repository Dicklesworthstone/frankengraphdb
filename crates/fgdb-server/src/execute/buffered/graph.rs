//! Complete graph-aware adapters while the original cold execution is alive.
//! Rows, metadata hydration and adapter conversion share one signed permit;
//! only fully owned output and its host reservations leave this boundary.

use super::*;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};

pub(crate) struct GraphAnswer<T> {
    pub(crate) output: T,
    pub(crate) seq: u64,
    pub(crate) generation: Generation,
    // Payload fields must retire before the memory reservation on any refusal.
    pub(crate) retained: BufferedOutput,
}

/// Charge the actual collector frame before allocating its box. The box
/// retires before its reservation on success, refusal and cancellation.
pub(crate) struct GraphCollection<'a, T> {
    future: Pin<Box<dyn Future<Output = Result<T, Refusal>> + Send + 'a>>,
    _memory: MemoryCharge,
}

impl<'a, T> GraphCollection<'a, T> {
    pub(crate) fn new<F>(query: &QueryCx, pool: &MemoryPool, future: F) -> Result<Self, Refusal>
    where
        F: Future<Output = Result<T, Refusal>> + Send + 'a,
    {
        let bytes = core::mem::size_of_val(&future)
            .checked_add(1024)
            .ok_or_else(output_budget)?;
        let memory = pool.reserve(query, bytes).map_err(|_| output_budget())?;
        Ok(Self {
            future: Box::pin(future),
            _memory: memory,
        })
    }
}

impl<T> Future for GraphCollection<'_, T> {
    type Output = Result<T, Refusal>;

    fn poll(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut().future.as_mut().poll(task)
    }
}

pub(crate) trait GraphCollector: Send {
    type Output: Send;

    #[allow(clippy::too_many_arguments)]
    fn collect<'out, 'native: 'out>(
        self,
        query: &'out QueryCx,
        generation: &'out Generation,
        columns: Vec<String>,
        rows: Vec<Vec<WireValue>>,
        copies: &'out mut CopyAllowance,
        native: &'out mut fgdb::AuthorizedBufferedGraphOutput<'native, UnixVfs>,
    ) -> Result<GraphCollection<'out, Self::Output>, Refusal>
    where
        Self: 'out;
}

/// Select the same trusted source policy as ordinary collected reads, adding
/// an explicit native output phase before either session or permit retires.
pub(crate) async fn collect_with_graph_output<C: GraphCollector>(
    cx: &Cx,
    db: &Served,
    token: &CapabilityToken,
    definition: Option<&PreparedRead>,
    text: &str,
    parameters: &GqlParameters,
    collector: C,
) -> Result<GraphAnswer<C::Output>, Refusal> {
    if db
        .buffered_reads
        .as_ref()
        .is_some_and(|reads| reads.default_reads() == crate::BufferedDefaultRead::Ordered)
    {
        return ordered::collect_buffered_with_graph_output(
            cx, db, token, definition, text, parameters, collector,
        )
        .await;
    }
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let query = crate::query_cx(&contexts);
    let generation = ordered::ordered_generation(db, token)?;
    let (mut session, prepared) = read_buffered_session_for(
        cx,
        db,
        token,
        definition,
        generation.clone(),
        text,
        parameters,
    )
    .await?;
    let mut copies = CopyAllowance::new(&query, session.pool.clone())?;
    let mut source = {
        let _operation = generation.enter().map_err(Refusal::from)?;
        let source = session
            .native
            .stream_with_graph_output(&query, &prepared, parameters)
            .map_err(refusal)?;
        generation.check().map_err(Refusal::from)?;
        source
    };
    let columns = copies.columns(&query, source.columns())?;
    let seq = source.snapshot_seq().0;
    let mut rows = Vec::new();
    loop {
        let row = ordered::in_generation(&generation, async {
            source.next().await.transpose().map_err(refusal)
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
    let mut native = source.into_graph_output().map_err(ordered::spool_refusal)?;
    let output = ordered::in_generation(
        &generation,
        collector.collect(&query, &generation, columns, rows, &mut copies, &mut native)?,
    )
    .await?;
    native
        .reserve_output_work(0)
        .map_err(ordered::spool_refusal)?;
    generation.check().map_err(Refusal::from)?;
    drop(native);
    let retained = copies.finish(
        session.lease.take().expect("buffered source owns one slot"),
        None,
    );
    Ok(GraphAnswer {
        output,
        seq,
        generation,
        retained,
    })
}
