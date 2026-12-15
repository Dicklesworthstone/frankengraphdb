//! The real-root probe cursor uses the same non-Sync guarded fixture as paths.
//! Whole-edge scans panic in that fixture, so every probe must use incidence.

use super::*;
use crate::stream::{
    AsyncVertexProbeCursor, AsyncVertexProbePlan, VertexScanError, VertexScanState,
};

fn plan(text: &str) -> AsyncVertexProbePlan<GraphValueRow> {
    AsyncVertexProbePlan::compile(prepared(text).plan()).unwrap()
}

const ANTI: &str = "MATCH (a) WHERE NOT EXISTS { MATCH (a)-[:R]->(b) WHERE b.p=999 } RETURN a";

// Keep the existing walk fixture's prohibition on collection-output events.
// This adapter adds exactly that capability and tracks both independent
// reservation lifetimes; all root/incidence admission still uses Source.
#[derive(Default)]
struct CollectionCharges {
    retained: AtomicUsize,
    retained_peak: AtomicUsize,
    output: AtomicUsize,
}

struct CollectionRoot {
    inner: Root,
    charges: Arc<CollectionCharges>,
    retained: Cell<usize>,
}

impl AsyncVertexScanRecord for CollectionRoot {
    fn as_row(&self) -> VertexScanRow<'_> {
        self.inner.as_row()
    }
}

impl Drop for CollectionRoot {
    fn drop(&mut self) {
        self.charges
            .retained
            .fetch_sub(self.retained.get(), Ordering::SeqCst);
    }
}

struct CollectionOutput {
    _inner: Guard,
    charges: Arc<CollectionCharges>,
    copied: usize,
}

impl Drop for CollectionOutput {
    fn drop(&mut self) {
        self.charges.output.fetch_sub(self.copied, Ordering::SeqCst);
    }
}

struct CollectionSource {
    inner: Source,
    charges: Arc<CollectionCharges>,
    retained_limit: usize,
    output_limit: usize,
}

impl CollectionSource {
    fn new(mask: usize) -> Self {
        Self {
            inner: Source::new(mask),
            charges: Arc::default(),
            retained_limit: usize::MAX,
            output_limit: usize::MAX,
        }
    }
}

impl AsyncEdgeScanSource for CollectionSource {
    type Error = &'static str;
    type Record = Record;
    type OutputGuard = CollectionOutput;

    fn snapshot_seq(&self) -> CommitSeq {
        self.inner.snapshot_seq()
    }

    async fn next_candidate<C: Send>(
        &mut self,
        relation: EdgeRelation,
        control: &mut (impl FnMut(AsyncEdgeScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<AsyncEdgeCandidate<Record>>, EdgeScanSourceError<Self::Error, C>> {
        self.inner.next_candidate(relation, control).await
    }

    fn reserve_output<C>(
        &self,
        _: &Record,
        _: usize,
        _: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<CollectionOutput, EdgeScanSourceError<Self::Error, C>> {
        panic!("vertex collection output must retain its real root");
    }

    fn evaluation_event(
        &self,
        record: &Record,
        event: GlaExecutionEvent,
    ) -> Result<(), Self::Error> {
        self.inner.evaluation_event(record, event)
    }
}

impl AsyncEdgeJoinSource for CollectionSource {
    type TraversalGuard = Guard;

    async fn next_incident_candidate<C: Send>(
        &mut self,
        endpoint: VId,
        relation: EdgeRelation,
        direction: GlaDirection,
        after: Option<EId>,
        control: &mut (impl FnMut(AsyncEdgeScanEvent) -> Result<(), C> + Send),
    ) -> AsyncIncidentCandidateResult<Record, Self::Error, C> {
        self.inner
            .next_incident_candidate(endpoint, relation, direction, after, control)
            .await
    }

    fn reserve_traversal<C>(
        &self,
        hops: usize,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Guard, EdgeScanSourceError<Self::Error, C>> {
        self.inner.reserve_traversal(hops, control)
    }

    fn reserve_join_output<C>(
        &self,
        _: &[Record],
        _: usize,
        _: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<CollectionOutput, EdgeScanSourceError<Self::Error, C>> {
        panic!("vertex collection output must retain its real root");
    }

    fn join_output_event(
        &self,
        guard: &mut CollectionOutput,
        event: GlaExecutionEvent,
    ) -> Result<(), Self::Error> {
        if event == GlaExecutionEvent::ScratchEntry {
            if guard.copied == self.output_limit {
                return Err("collection output refused");
            }
            guard.copied += 1;
            guard.charges.output.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }
}

impl AsyncGraphWalkSource for CollectionSource {
    type RootRecord = CollectionRoot;

    async fn next_root_candidate<C: Send>(
        &mut self,
        control: &mut (impl FnMut(AsyncVertexScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<AsyncVertexCandidate<CollectionRoot>>, EdgeScanSourceError<Self::Error, C>>
    {
        Ok(self
            .inner
            .next_root_candidate(control)
            .await?
            .map(|candidate| AsyncVertexCandidate {
                vid: candidate.vid,
                record: candidate.record.map(|inner| CollectionRoot {
                    inner,
                    charges: self.charges.clone(),
                    retained: Cell::new(0),
                }),
            }))
    }

    fn root_evaluation_event(
        &self,
        root: &CollectionRoot,
        event: GlaExecutionEvent,
    ) -> Result<(), Self::Error> {
        if event == GlaExecutionEvent::ScratchEntry && root.retained.get() == self.retained_limit {
            return Err("collection root reservation refused");
        }
        self.inner.root_evaluation_event(&root.inner, event)?;
        if event == GlaExecutionEvent::ScratchEntry {
            root.retained.set(root.retained.get() + 1);
            let current = root.charges.retained.fetch_add(1, Ordering::SeqCst) + 1;
            root.charges
                .retained_peak
                .fetch_max(current, Ordering::SeqCst);
        }
        Ok(())
    }

    fn reserve_walk_output<C>(
        &self,
        root: &CollectionRoot,
        records: &[Record],
        columns: usize,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<CollectionOutput, EdgeScanSourceError<Self::Error, C>> {
        Ok(CollectionOutput {
            _inner: self
                .inner
                .reserve_walk_output(&root.inner, records, columns, control)?,
            charges: self.charges.clone(),
            copied: 0,
        })
    }

    fn reserve_shortest_state<C>(
        &self,
        _: usize,
        _: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Guard, EdgeScanSourceError<Self::Error, C>> {
        panic!("a fixed collection must not construct shortest-path state");
    }

    fn reserve_shortest_output<C>(
        &self,
        _: &CollectionRoot,
        _: &[Record],
        _: usize,
        _: usize,
        _: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<CollectionOutput, EdgeScanSourceError<Self::Error, C>> {
        panic!("a fixed collection must not construct shortest-path output");
    }

    fn release_shortest_temporaries(&self, _: &CollectionRoot, _: &[Record]) {
        panic!("a fixed collection must not clear retained root values");
    }
}

fn collections_released(counts: &Counts, charges: &CollectionCharges) {
    assert_eq!(counts.records.load(Ordering::SeqCst), 0);
    assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
    assert_eq!(charges.retained.load(Ordering::SeqCst), 0);
    assert_eq!(charges.output.load(Ordering::SeqCst), 0);
}

#[test]
fn each_root_is_admitted_once_and_only_reached_probes_open_incidence() {
    for (text, expected_seeks, expected_rows) in [
        ("MATCH (a) WHERE EXISTS { MATCH (a) } RETURN a", 0, 4),
        (
            "MATCH (a) WHERE EXISTS { MATCH WALK (a)-[:R*0..0]->(b) } RETURN a",
            0,
            4,
        ),
        (
            "MATCH (a) WHERE a.p<0 AND EXISTS { MATCH (a)-[:R]->(b) } RETURN a",
            0,
            0,
        ),
    ] {
        let mut source = Source::new(31);
        source.edge_fault = Fault::Io;
        let counts = source.counts.clone();
        let mut cursor = AsyncVertexProbeCursor::new(source, plan(text), wide(), ok);
        let mut rows = 0;
        while let Some(row) = run(cursor.next()) {
            drop(row.unwrap());
            rows += 1;
        }
        assert_eq!(rows, expected_rows);
        assert_eq!(cursor.row_stats().snapshot_records, 4);
        assert_eq!(counts.seeks.load(Ordering::SeqCst), expected_seeks);
        assert_eq!(counts.records.load(Ordering::SeqCst), 0);
        assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
    }
    let source = Source::new(31);
    let counts = source.counts.clone();
    let mut cursor = AsyncVertexProbeCursor::new(
        source,
        plan("MATCH (a) WHERE a.p=1 AND EXISTS { MATCH (a)-[:R]->(b) } RETURN a"),
        wide(),
        ok,
    );
    assert_eq!(
        run(cursor.next()).unwrap().unwrap().row().values(),
        &[GraphValue::Vertex(IDS[0])]
    );
    assert!(run(cursor.next()).is_none());
    assert_eq!(
        counts.seeks.load(Ordering::SeqCst),
        1,
        "the first witness ends a positive probe"
    );
    assert!(
        counts.peak.load(Ordering::SeqCst) <= 2,
        "no sibling incidence bag is retained"
    );
}

#[test]
fn source_protocol_and_memory_failures_never_turn_into_a_negative_witness() {
    for roots in [false, true] {
        for fault in [
            Fault::Io,
            Fault::Missing,
            Fault::Twice,
            Fault::Mismatch,
            Fault::FalseEof,
            Fault::Repeat,
        ] {
            let mut source = Source::new(31);
            if roots {
                source.root_fault = fault;
            } else {
                source.edge_fault = fault;
            }
            let counts = source.counts.clone();
            let mut cursor = AsyncVertexProbeCursor::new(source, plan(ANTI), wide(), ok);
            let mut failed = false;
            while let Some(row) = run(cursor.next()) {
                if row.is_err() {
                    failed = true;
                    break;
                }
            }
            assert!(failed, "root fault {roots}, fault {}", fault as u8);
            assert_eq!(cursor.state(), VertexScanState::Failed);
            assert!(run(cursor.next()).is_none());
            assert_eq!(counts.records.load(Ordering::SeqCst), 0);
            assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
            assert_eq!(counts.drops.load(Ordering::SeqCst), 1);
        }
    }
    for fault in [Fault::Unavailable, Fault::Dangling] {
        let mut source = Source::new(31);
        source.edge_fault = fault;
        let mut cursor = AsyncVertexProbeCursor::new(source, plan(ANTI), wide(), ok);
        assert!(run(cursor.next()).unwrap().is_err());
        assert_eq!(cursor.row_stats().result_rows, 0);
        assert!(run(cursor.next()).is_none());
    }
    for kind in 0..4 {
        let mut source = Source::new(31);
        match kind {
            0 => source.refuse_backing = true,
            1 => source.refuse_output = true,
            2 => source.refuse_evaluation = true,
            _ => source.scratch_limit = 0,
        }
        let counts = source.counts.clone();
        let mut cursor = AsyncVertexProbeCursor::new(source, plan(ANTI), wide(), ok);
        assert!(run(cursor.next()).unwrap().is_err());
        assert!(run(cursor.next()).is_none());
        assert_eq!(counts.records.load(Ordering::SeqCst), 0);
        assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn every_live_checkpoint_and_exact_cumulative_budget_covers_roots_and_probes() {
    let plan = plan(ANTI);
    let seen = Arc::new(AtomicUsize::new(0));
    let count = seen.clone();
    let mut cursor = AsyncVertexProbeCursor::new(Source::new(1), plan.clone(), wide(), move || {
        count.fetch_add(1, Ordering::SeqCst);
        Ok::<_, usize>(())
    });
    while let Some(row) = run(cursor.next()) {
        drop(row.unwrap());
    }
    let checkpoints = seen.load(Ordering::SeqCst);
    let rows = cursor.row_stats();
    let evaluator = cursor.evaluator_stats();
    for fail_at in 0..checkpoints {
        let source = Source::new(1);
        let counts = source.counts.clone();
        let mut called = 0;
        let mut cursor = AsyncVertexProbeCursor::new(source, plan.clone(), wide(), move || {
            let at = called;
            called += 1;
            if at == fail_at { Err(at) } else { Ok(()) }
        });
        let mut error = None;
        while let Some(row) = run(cursor.next()) {
            if let Err(failure) = row {
                error = Some(failure);
                break;
            }
        }
        assert!(matches!(error, Some(GqlQueryError::Interrupted(at)) if at == fail_at));
        assert_eq!(cursor.state(), VertexScanState::Failed);
        assert!(run(cursor.next()).is_none());
        assert_eq!(counts.records.load(Ordering::SeqCst), 0);
        assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
    }
    let exact = [
        rows.snapshot_records,
        rows.result_rows,
        evaluator.work_units,
        evaluator.scratch_entries,
    ];
    assert!(
        rows.snapshot_records > 4,
        "the incidence candidate shares root admission counters"
    );
    for dimension in 0..5 {
        let mut limits = exact;
        if dimension < 4 {
            limits[dimension] -= 1;
        }
        let policy = GqlQueryPolicy::new(limits[0], limits[1], limits[2], limits[3]);
        let mut cursor = AsyncVertexProbeCursor::new(Source::new(1), plan.clone(), policy, ok);
        let mut failed = false;
        while let Some(row) = run(cursor.next()) {
            if row.is_err() {
                failed = true;
                break;
            }
        }
        assert_eq!(failed, dimension < 4, "budget dimension {dimension}");
    }
}

#[test]
fn dropping_a_polled_probe_future_refunds_records_and_preserves_debited_counters() {
    for root_pending in [false, true] {
        let mut source = Source::new(31);
        if root_pending {
            source.root_fault = Fault::Pending;
        } else {
            source.edge_fault = Fault::Pending;
        }
        let counts = source.counts.clone();
        let mut cursor = AsyncVertexProbeCursor::new(source, plan(ANTI), wide(), ok);
        drop(cursor.next::<usize>());
        assert_eq!(cursor.state(), VertexScanState::Open);
        let mut future = Box::pin(cursor.next::<usize>());
        fn assert_send<T: Send>(_: &T) {}
        assert_send(&future);
        assert!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        drop(future);
        assert_eq!(cursor.state(), VertexScanState::Failed);
        assert!(run(cursor.next()).is_none());
        if !root_pending {
            assert_eq!(cursor.row_stats().snapshot_records, 1);
            assert!(
                cursor.evaluator_stats().scratch_entries > 1,
                "probe meter loan must restore its charges even when the await is dropped"
            );
        }
        assert_eq!(counts.records.load(Ordering::SeqCst), 0);
        assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
        assert_eq!(counts.drops.load(Ordering::SeqCst), 1);
    }
}

fn collection_definition(
    direction: GlaDirection,
    two: bool,
    count: Option<u64>,
) -> PreparedGraphPattern<GraphValueRow> {
    use crate::algebra::{GraphColumn, GraphMatchClause, GraphMatchMode, GraphPatternBuilder};

    let mut outer = GraphPatternBuilder::new();
    outer.vertex("a").unwrap();
    let mut inner = GraphPatternBuilder::new();
    inner.match_mode(GraphMatchMode::DifferentEdges);
    inner.vertex("a").unwrap().vertex("b").unwrap();
    inner.edge("a", R, direction, "b").unwrap();
    inner.capture_edge("r", 0).unwrap();
    let (last, edge, tuple) = if two {
        inner.vertex("c").unwrap();
        inner.edge("b", R, direction, "c").unwrap();
        inner.capture_edge("s", 1).unwrap();
        ("c", "s", vec!["a", "r", "b", "s", "c", "p"])
    } else {
        ("b", "r", vec!["a", "r", "b", "p"])
    };
    inner.capture_path("p").unwrap();
    outer
        .prepare_values_with_clauses(
            &[
                GraphMatchClause::collect(&inner, Some(last)),
                GraphMatchClause::collect(&inner, Some(edge)),
                GraphMatchClause::collect(&inner, Some("p")),
                GraphMatchClause::collect_tuple(&inner, tuple),
                GraphMatchClause::collect(&inner, None),
            ],
            &[
                GraphColumn::vertex("root", "a"),
                GraphColumn::collection("vertices", 0),
                GraphColumn::collection("edges", 1),
                GraphColumn::collection("paths", 2),
                GraphColumn::collection("tuples", 3),
                GraphColumn::collection("nulls", 4),
            ],
            0,
            count,
        )
        .unwrap()
}

fn collection_list(values: Vec<GraphValue>) -> GraphValue {
    GraphValue::List(values.into_boxed_slice())
}

// Literal relation products, independent of the compiled binding/collection
// kernels. The input IDs include parallel edges, a self-loop and an isolate.
fn expected_collections(
    source: &Source,
    direction: GlaDirection,
    two: bool,
) -> Vec<Vec<GraphValue>> {
    let orientations = |from, to| match direction {
        GlaDirection::Forward => vec![(from, to)],
        GlaDirection::Reverse => vec![(to, from)],
        GlaDirection::Undirected if from == to => vec![(from, to)],
        GlaDirection::Undirected => vec![(from, to), (to, from)],
    };
    let visible: Vec<_> = source
        .data
        .edges
        .iter()
        .copied()
        .filter(|&(eid, _, _)| source.hidden != Some(eid))
        .collect();
    let mut rows = Vec::new();
    for root in IDS {
        let mut routes = Vec::new();
        for &(first, from, to) in &visible {
            for (start, end) in orientations(from, to) {
                if start != root {
                    continue;
                }
                if two {
                    for &(second, from, to) in &visible {
                        if first == second {
                            continue;
                        }
                        for (next, target) in orientations(from, to) {
                            if next == end {
                                routes.push(vec![(first, end), (second, target)]);
                            }
                        }
                    }
                } else {
                    routes.push(vec![(first, end)]);
                }
            }
        }
        let mut vertices = Vec::new();
        let mut edges = Vec::new();
        let mut paths = Vec::new();
        let mut tuples = Vec::new();
        let mut nulls = Vec::new();
        for route in routes {
            let &(edge, end) = route.last().unwrap();
            let path = GraphValue::Path(GraphPath::new(root, route.clone().into_boxed_slice()));
            vertices.push(GraphValue::Vertex(end));
            edges.push(GraphValue::Edge(edge));
            paths.push(path.clone());
            let mut fields = vec![GraphValue::Vertex(root)];
            for (edge, end) in route {
                fields.push(GraphValue::Edge(edge));
                fields.push(GraphValue::Vertex(end));
            }
            fields.push(path);
            tuples.push(collection_list(fields));
            nulls.push(GraphValue::Scalar(CanonicalScalar::Null));
        }
        rows.push(vec![
            GraphValue::Vertex(root),
            collection_list(vertices),
            collection_list(edges),
            collection_list(paths),
            collection_list(tuples),
            collection_list(nulls),
        ]);
    }
    rows
}

#[test]
fn vertex_collections_match_finite_products_and_keep_empty_roots() {
    let mut cases = 0;
    for mask in 0..32 {
        for direction in [
            GlaDirection::Forward,
            GlaDirection::Reverse,
            GlaDirection::Undirected,
        ] {
            for two in [false, true] {
                for hidden in [None, Some(EId(5))] {
                    let mut source = CollectionSource::new(mask);
                    source.inner.hidden = hidden;
                    let want = expected_collections(&source.inner, direction, two);
                    let counts = source.inner.counts.clone();
                    let charges = source.charges.clone();
                    let definition = collection_definition(direction, two, None);
                    let frozen = definition.canonical_bytes();
                    let plan = AsyncVertexProbePlan::compile(definition.plan()).unwrap();
                    let selected = plan.selected_property_demand().unwrap();
                    assert!(selected.edge.is_empty());
                    assert!(selected.endpoints.is_empty());
                    assert_eq!(definition.canonical_bytes(), frozen);
                    let mut cursor = AsyncVertexProbeCursor::new(source, plan, wide(), ok);
                    let mut actual = Vec::new();
                    while let Some(row) = run(cursor.next()) {
                        let row = row.unwrap();
                        assert_eq!(charges.retained.load(Ordering::SeqCst), 0);
                        assert!(charges.output.load(Ordering::SeqCst) > 0);
                        actual.push(row.row().values().to_vec());
                    }
                    assert_eq!(actual, want, "mask={mask}, two={two}, hidden={hidden:?}");
                    assert_eq!(cursor.state(), VertexScanState::Exhausted);
                    assert!(counts.peak.load(Ordering::SeqCst) <= if two { 3 } else { 2 });
                    collections_released(&counts, &charges);
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 384);
}

#[test]
fn anonymous_vertex_collection_uses_endpoint_order_before_later_expressions() {
    let definition = prepared("MATCH (a) RETURN a,[(a)-[:R]->(b) | b] AS found");
    assert!(!definition.plan().requires_identified_edges());
    let source = CollectionSource::new(31);
    let mut expected = Vec::new();
    for root in IDS {
        let mut values: Vec<_> = source
            .inner
            .data
            .edges
            .iter()
            .filter(|&&(_, from, _)| from == root)
            .map(|&(_, _, to)| GraphValue::Vertex(to))
            .collect();
        values.sort();
        expected.push(vec![GraphValue::Vertex(root), collection_list(values)]);
    }
    assert_eq!(
        expected[0][1],
        collection_list(vec![
            GraphValue::Vertex(IDS[0]),
            GraphValue::Vertex(IDS[1]),
            GraphValue::Vertex(IDS[1]),
        ]),
        "the self-loop has the last EId but the first endpoint",
    );
    let plan = AsyncVertexProbePlan::compile(definition.plan()).unwrap();
    let mut cursor = AsyncVertexProbeCursor::new(source, plan, wide(), ok);
    let mut actual = Vec::new();
    while let Some(row) = run(cursor.next()) {
        actual.push(row.unwrap().row().values().to_vec());
    }
    assert_eq!(actual, expected);
}

#[test]
fn vertex_collection_selected_demand_covers_root_probe_body_and_hidden_order() {
    use crate::spill_set::{AsyncSpillSetPlan, AsyncSpillSetSourcePlan};

    let definition = prepared(
        "MATCH (a {p:1}) WHERE EXISTS { MATCH (a)-[:R]->(c) WHERE c.q > 0 } \
         RETURN a,[(a)-[r:R]->(b) WHERE r.q > 0 AND b.p = a.q | r] AS found \
         ORDER BY a.q DESC SKIP 1 LIMIT 0",
    );
    let frozen = definition.canonical_bytes();
    let plan =
        AsyncSpillSetPlan::compile_pattern_with_cold_element_metadata(definition.clone()).unwrap();
    let AsyncSpillSetSourcePlan::VertexProbe(input) = plan.source() else {
        panic!("complete vertex scopes must use the root/incidence source");
    };
    let selected = input.selected_property_demand().unwrap();
    assert_eq!(selected.edge.keys(), &[Q]);
    assert_eq!(selected.endpoints.keys(), &[P, Q]);
    let (_, tail) = AsyncVertexProbePlan::compile_sort_input(definition.plan()).unwrap();
    assert_eq!(tail.offset(), 1);
    assert_eq!(tail.count(), Some(0));
    assert_eq!(definition.canonical_bytes(), frozen);

    let key = |ordinal| PropertyKeyId((1_u64 << 40) | ordinal);
    let predicates = (0..PropertySelection::CAPACITY)
        .map(|ordinal| format!("b.k{ordinal} = r.k{ordinal}"))
        .collect::<Vec<_>>()
        .join(" AND ");
    for extra in [0, PropertySelection::CAPACITY] {
        let definition = PreparedGraphText::prepare(
            &format!(
                "MATCH (a) RETURN a,[(a)-[r:R]->(b) WHERE {predicates} | r] AS first,\
                 [(a)-[s:R]->(c) WHERE c.k{extra} > 0 AND s.k{extra} > 0 | s] AS second LIMIT 0",
            ),
            |kind, name| match (kind, name) {
                (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(R)),
                (GraphSymbolKind::Property, name) => name
                    .strip_prefix('k')
                    .and_then(|ordinal| ordinal.parse::<u64>().ok())
                    .map(|ordinal| GraphSymbol::Property(key(ordinal))),
                _ => None,
            },
        )
        .unwrap()
        .bind_parameters(&GqlParameters::new())
        .unwrap();
        let plan = AsyncVertexProbePlan::compile(definition.plan()).unwrap();
        if extra == 0 {
            let selected = plan.selected_property_demand().unwrap();
            let keys: Vec<_> = (0..PropertySelection::CAPACITY as u64).map(key).collect();
            assert_eq!(selected.edge.keys(), keys);
            assert_eq!(selected.endpoints.keys(), keys);
        } else {
            assert!(plan.selected_property_demand().is_none());
        }
    }
}

#[test]
fn a_pending_vertex_collection_keeps_accumulated_values_under_its_root() {
    let definition = collection_definition(GlaDirection::Forward, false, Some(1));
    let plan = AsyncVertexProbePlan::compile(definition.plan()).unwrap();
    let mut source = CollectionSource::new(31);
    source.inner.pending_after = 1;
    let counts = source.inner.counts.clone();
    let charges = source.charges.clone();
    let mut cursor = AsyncVertexProbeCursor::new(source, plan, wide(), ok);
    drop(cursor.next::<usize>());
    assert_eq!(cursor.state(), VertexScanState::Open);
    assert_eq!(counts.roots.load(Ordering::SeqCst), 0);
    let mut pending = Box::pin(cursor.next::<usize>());
    fn assert_send<T: Send>(_: &T) {}
    assert_send(&pending);
    assert!(
        pending
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert_eq!(counts.seeks.load(Ordering::SeqCst), 2);
    assert_eq!(counts.records.load(Ordering::SeqCst), 1);
    assert!(charges.retained.load(Ordering::SeqCst) > 1);
    assert_eq!(charges.output.load(Ordering::SeqCst), 0);
    drop(pending);
    assert_eq!(cursor.state(), VertexScanState::Failed);
    assert_eq!(cursor.row_stats().snapshot_records, 2);
    assert_eq!(cursor.row_stats().result_rows, 0);
    assert!(cursor.evaluator_stats().scratch_entries > 1);
    assert!(run(cursor.next()).is_none());
    assert_eq!(counts.drops.load(Ordering::SeqCst), 1);
    collections_released(&counts, &charges);
}

#[test]
fn vertex_collection_output_survives_its_source_and_partial_copy_refusals_are_atomic() {
    let definition = collection_definition(GlaDirection::Forward, true, Some(1));
    let plan = AsyncVertexProbePlan::compile(definition.plan()).unwrap();
    let source = CollectionSource::new(31);
    let expected = expected_collections(&source.inner, GlaDirection::Forward, true).remove(0);
    let counts = source.inner.counts.clone();
    let charges = source.charges.clone();
    let mut cursor = AsyncVertexProbeCursor::new(source, plan.clone(), wide(), ok);
    let row = run(cursor.next()).unwrap().unwrap();
    assert_eq!(cursor.state(), VertexScanState::Exhausted);
    assert_eq!(counts.drops.load(Ordering::SeqCst), 1);
    assert_eq!(counts.records.load(Ordering::SeqCst), 0);
    assert_eq!(charges.retained.load(Ordering::SeqCst), 0);
    let copied = charges.output.load(Ordering::SeqCst);
    let retained = charges.retained_peak.load(Ordering::SeqCst);
    assert!(copied > 1 && retained > 1);
    drop(cursor);
    assert_eq!(row.row().values(), expected);
    assert_eq!(charges.output.load(Ordering::SeqCst), copied);
    drop(row);
    collections_released(&counts, &charges);

    for root_limit in [false, true] {
        for limit in [0, if root_limit { retained - 1 } else { copied - 1 }] {
            let mut source = CollectionSource::new(31);
            if root_limit {
                source.retained_limit = limit;
            } else {
                source.output_limit = limit;
            }
            let counts = source.inner.counts.clone();
            let charges = source.charges.clone();
            let mut cursor = AsyncVertexProbeCursor::new(source, plan.clone(), wide(), ok);
            let failure = run(cursor.next()).unwrap();
            let wanted = if root_limit {
                "collection root reservation refused"
            } else {
                "collection output refused"
            };
            assert!(matches!(failure,
                Err(GqlQueryError::Source(VertexScanError::Source(error))) if error == wanted));
            assert_eq!(cursor.state(), VertexScanState::Failed);
            assert_eq!(cursor.row_stats().result_rows, 0);
            assert!(run(cursor.next()).is_none());
            collections_released(&counts, &charges);
        }
    }
}

#[test]
fn vertex_collections_share_exact_cumulative_budgets_with_root_intake() {
    let plan = plan("MATCH (a) RETURN a,[(a)-[r:R]->(b) | r] AS found");
    let mut cursor =
        AsyncVertexProbeCursor::new(CollectionSource::new(17), plan.clone(), wide(), ok);
    while let Some(row) = run(cursor.next()) {
        drop(row.unwrap());
    }
    let rows = cursor.row_stats();
    let evaluator = cursor.evaluator_stats();
    assert_eq!(rows.snapshot_records, 6);
    assert_eq!(rows.result_rows, 4);
    let exact = [
        rows.snapshot_records,
        rows.result_rows,
        evaluator.work_units,
        evaluator.scratch_entries,
    ];
    for dimension in 0..5 {
        let mut limits = exact;
        if dimension < 4 {
            limits[dimension] -= 1;
        }
        let policy = GqlQueryPolicy::new(limits[0], limits[1], limits[2], limits[3]);
        let source = CollectionSource::new(17);
        let counts = source.inner.counts.clone();
        let charges = source.charges.clone();
        let mut cursor = AsyncVertexProbeCursor::new(source, plan.clone(), policy, ok);
        let mut failed = false;
        while let Some(row) = run(cursor.next()) {
            if row.is_err() {
                failed = true;
                break;
            }
        }
        assert_eq!(failed, dimension < 4, "budget dimension {dimension}");
        assert!(run(cursor.next()).is_none());
        collections_released(&counts, &charges);
    }
}
