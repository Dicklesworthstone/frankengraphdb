use super::*;
use crate::algebra::GraphValueOrder;
use crate::scan_stream::ScanError;
use crate::{
    GraphElementKey, GraphIntegerBinary, GraphIntegerExpression, GraphIntegerOp,
    GraphSetProjection, GraphSetQuantifier, GraphSetValue, PreparedGraphSet,
};

// The native walk fixture deliberately refuses collection-output events.
// This adapter adds the independent computed-payload owner without weakening
// that assertion or letting VM copies hide in a retained route record.
struct ProjectionSource {
    source: Source,
    copied: Arc<AtomicUsize>,
    copy_limit: usize,
}
impl ProjectionSource {
    fn new(mask: usize) -> Self {
        Self {
            source: Source::new(mask),
            copied: Arc::default(),
            copy_limit: usize::MAX,
        }
    }
    fn output(&self, guard: Guard) -> ProjectionGuard {
        ProjectionGuard {
            _native: guard,
            copied: self.copied.clone(),
            amount: 0,
        }
    }
}
struct ProjectionGuard {
    _native: Guard,
    copied: Arc<AtomicUsize>,
    amount: usize,
}
impl Drop for ProjectionGuard {
    fn drop(&mut self) {
        self.copied.fetch_sub(self.amount, Ordering::SeqCst);
    }
}
impl AsyncEdgeScanSource for ProjectionSource {
    type Error = &'static str;
    type Record = Record;
    type OutputGuard = ProjectionGuard;

    fn snapshot_seq(&self) -> CommitSeq {
        self.source.snapshot_seq()
    }
    async fn next_candidate<C: Send>(
        &mut self,
        _: EdgeRelation,
        _: &mut (impl FnMut(AsyncEdgeScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<AsyncEdgeCandidate<Record>>, EdgeScanSourceError<Self::Error, C>> {
        panic!("computed walk must retain its vertex-rooted source")
    }
    fn reserve_output<C>(
        &self,
        _: &Record,
        _: usize,
        _: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<ProjectionGuard, EdgeScanSourceError<Self::Error, C>> {
        panic!("computed output must reserve the complete native walk")
    }
    fn evaluation_event(
        &self,
        record: &Record,
        event: GlaExecutionEvent,
    ) -> Result<(), Self::Error> {
        self.source.evaluation_event(record, event)
    }
}
impl AsyncEdgeJoinSource for ProjectionSource {
    type TraversalGuard = Guard;

    async fn next_incident_candidate<C: Send>(
        &mut self,
        endpoint: VId,
        relation: EdgeRelation,
        direction: GlaDirection,
        after: Option<EId>,
        control: &mut (impl FnMut(AsyncEdgeScanEvent) -> Result<(), C> + Send),
    ) -> AsyncIncidentCandidateResult<Record, Self::Error, C> {
        self.source
            .next_incident_candidate(endpoint, relation, direction, after, control)
            .await
    }
    fn reserve_traversal<C>(
        &self,
        hops: usize,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Guard, EdgeScanSourceError<Self::Error, C>> {
        self.source.reserve_traversal(hops, control)
    }
    fn reserve_join_output<C>(
        &self,
        _: &[Record],
        _: usize,
        _: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<ProjectionGuard, EdgeScanSourceError<Self::Error, C>> {
        panic!("walk output includes its independently admitted root")
    }
    fn join_output_event(
        &self,
        guard: &mut ProjectionGuard,
        event: GlaExecutionEvent,
    ) -> Result<(), Self::Error> {
        if event == GlaExecutionEvent::ScratchEntry {
            let live = self.copied.load(Ordering::SeqCst);
            if live >= self.copy_limit {
                return Err("computed output reservation refused");
            }
            self.copied.fetch_add(1, Ordering::SeqCst);
            guard.amount += 1;
        }
        Ok(())
    }
}
impl AsyncGraphWalkSource for ProjectionSource {
    type RootRecord = Root;

    async fn next_root_candidate<C: Send>(
        &mut self,
        control: &mut (impl FnMut(AsyncVertexScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<AsyncVertexCandidate<Root>>, EdgeScanSourceError<Self::Error, C>> {
        self.source.next_root_candidate(control).await
    }
    fn root_evaluation_event(
        &self,
        root: &Root,
        event: GlaExecutionEvent,
    ) -> Result<(), Self::Error> {
        self.source.root_evaluation_event(root, event)
    }
    fn reserve_walk_output<C>(
        &self,
        root: &Root,
        records: &[Record],
        columns: usize,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<ProjectionGuard, EdgeScanSourceError<Self::Error, C>> {
        self.source
            .reserve_walk_output(root, records, columns, control)
            .map(|guard| self.output(guard))
    }
    fn reserve_shortest_state<C>(
        &self,
        _: usize,
        _: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Guard, EdgeScanSourceError<Self::Error, C>> {
        panic!("computed DFS cannot claim shortest breadth order")
    }
    fn reserve_shortest_output<C>(
        &self,
        _: &Root,
        _: &[Record],
        _: usize,
        _: usize,
        _: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<ProjectionGuard, EdgeScanSourceError<Self::Error, C>> {
        panic!("computed DFS cannot claim shortest breadth order")
    }
    fn release_shortest_temporaries(&self, _: &Root, _: &[Record]) {
        panic!("computed DFS cannot claim shortest breadth order")
    }
}

fn property(column: usize, key: PropertyKeyId) -> GraphSetValue {
    GraphSetValue::MapGet {
        map: Box::new(GraphSetValue::Column(column)),
        key: format!("p{}", key.0).into(),
        property: GraphElementKey::Property(key),
    }
}
fn input(text: &str, search: GraphWalkSearch, different: bool) -> PreparedGraphSet {
    let mut pattern = prepared(text);
    pattern.logical = definition(text, search, different);
    pattern.into()
}
fn computed(text: &str, search: GraphWalkSearch, different: bool) -> PreparedGraphSet {
    let increment = GraphIntegerExpression::prepare_scalar(&[
        GraphIntegerOp::ScalarColumn(3),
        GraphIntegerOp::Literal(Some(1)),
        GraphIntegerOp::Binary(GraphIntegerBinary::Add),
    ])
    .unwrap();
    input(text, search, different)
        .project(
            vec![
                GraphSetProjection::new("route", GraphSetValue::Column(0)),
                GraphSetProjection::new("first", GraphSetValue::Column(1)),
                GraphSetProjection::new("last", GraphSetValue::Column(2)),
                GraphSetProjection::new("size", GraphSetValue::Integer(increment)),
                GraphSetProjection::new(
                    "fields",
                    GraphSetValue::List(vec![property(1, P), property(2, P)]),
                ),
                GraphSetProjection::new("vertices", GraphSetValue::Column(4)),
                GraphSetProjection::new("edges", GraphSetValue::Column(5)),
            ],
            GraphSetQuantifier::All,
        )
        .unwrap()
}
fn text(direction: GlaDirection, minimum: u32, maximum: u32) -> String {
    statement(direction, minimum, maximum).replace(
        "RETURN ALL a, b, p, length(p) AS n, nodes(p) AS vs, relationships(p) AS es, a.p AS ap, b.p AS bp",
        "RETURN ALL p, a, b, length(p) AS n, nodes(p) AS vs, relationships(p) AS es",
    )
}
fn assert_released(counts: &Counts, copied: &AtomicUsize) {
    assert_eq!(counts.records.load(Ordering::SeqCst), 0);
    assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
    assert_eq!(counts.traversal_hops.load(Ordering::SeqCst), 0);
    assert_eq!(counts.drops.load(Ordering::SeqCst), 1);
    assert_eq!(copied.load(Ordering::SeqCst), 0);
}

#[test]
fn computed_dfs_order_matches_independent_routes_without_sorting() {
    let mut cases = 0;
    for mask in [0, 1, 3, 13, 31] {
        for direction in [
            GlaDirection::Forward,
            GlaDirection::Reverse,
            GlaDirection::Undirected,
        ] {
            for search in [
                GraphWalkSearch::All,
                GraphWalkSearch::Trail,
                GraphWalkSearch::Acyclic,
                GraphWalkSearch::Simple,
            ] {
                for different in [false, true] {
                    for (minimum, maximum) in [(0, 0), (0, 3), (2, 3)] {
                        let source = ProjectionSource::new(mask);
                        let counts = source.source.counts.clone();
                        let copied = source.copied.clone();
                        let mut expected: Vec<Vec<GraphValue>> = oracle(
                            &source.source.data,
                            direction,
                            minimum,
                            maximum,
                            search,
                            different,
                        )
                        .into_iter()
                        .map(|row| {
                            let GraphValue::Scalar(CanonicalScalar::Int(length)) = row[3] else {
                                panic!("independent route length");
                            };
                            vec![
                                row[2].clone(),
                                row[0].clone(),
                                row[1].clone(),
                                GraphValue::Scalar(CanonicalScalar::Int(length + 1)),
                                GraphValue::List(vec![row[6].clone(), row[7].clone()].into()),
                                row[4].clone(),
                                row[5].clone(),
                            ]
                        })
                        .collect();
                        expected.sort();
                        let query = computed(&text(direction, minimum, maximum), search, different);
                        let plan = AsyncGraphWalkProjectionPlan::compile(&query).unwrap();
                        assert_eq!(plan.relation(), EdgeRelation::One(R));
                        assert_eq!(
                            plan.selected_property_demand(),
                            EdgeScanPropertySelection {
                                edge: PropertySelection::EMPTY,
                                endpoints: PropertySelection::one(P),
                            }
                        );
                        let mut cursor =
                            AsyncGraphWalkProjectionCursor::new(source, plan, wide(), ok);
                        let mut actual = Vec::new();
                        while let Some(row) = run(cursor.next()) {
                            actual.push(row.unwrap().values().to_vec());
                        }
                        // Deliberately do not sort actual: order and full-width
                        // identities are part of this physical proof.
                        assert_eq!(actual, expected, "{mask} {direction:?} {search:?}");
                        assert_eq!(cursor.snapshot_seq(), CommitSeq(41));
                        assert_eq!(cursor.state(), EdgeScanState::Exhausted);
                        assert_eq!(cursor.row_stats().result_rows, actual.len() as u64);
                        assert!(counts.peak.load(Ordering::SeqCst) <= maximum as usize + 2);
                        assert!(run(cursor.next()).is_none());
                        assert_released(&counts, &copied);
                        cases += 1;
                    }
                }
            }
        }
    }
    assert_eq!(cases, 360);
}

#[test]
fn endpoint_aliases_keep_zero_hop_and_retained_route_properties() {
    let select = |list, index| GraphSetValue::Index {
        list: Box::new(list),
        index: Box::new(GraphSetValue::Value(GraphValue::Scalar(
            CanonicalScalar::Int(index),
        ))),
    };
    let field = |map| GraphSetValue::MapGet {
        map: Box::new(map),
        key: "p".into(),
        property: GraphElementKey::Property(P),
    };
    for mask in [0, 31] {
        for direction in [
            GlaDirection::Forward,
            GlaDirection::Reverse,
            GlaDirection::Undirected,
        ] {
            for (minimum, maximum) in [(0, 0), (0, 2), (1, 2)] {
                let text = text(direction, minimum, maximum);
                let endpoints =
                    GraphSetValue::List(vec![GraphSetValue::Column(1), GraphSetValue::Column(2)]);
                let query = input(&text, GraphWalkSearch::All, true)
                    .project(
                        vec![
                            GraphSetProjection::new("route", GraphSetValue::Column(0)),
                            GraphSetProjection::new("first", field(select(endpoints.clone(), 0))),
                            GraphSetProjection::new(
                                "last",
                                field(GraphSetValue::Let {
                                    values: vec![endpoints],
                                    body: Box::new(select(GraphSetValue::Local(0), -1)),
                                }),
                            ),
                        ],
                        GraphSetQuantifier::All,
                    )
                    .unwrap();
                let plan = AsyncGraphWalkProjectionPlan::compile(&query).unwrap();
                assert_eq!(
                    plan.selected_property_demand(),
                    EdgeScanPropertySelection {
                        edge: PropertySelection::EMPTY,
                        endpoints: PropertySelection::one(P),
                    }
                );
                let mut source = ProjectionSource::new(mask);
                // The shared route oracle expects the fixture's field to be
                // present. Compute its paths first, then independently model
                // the one missing field by each route's endpoint identity.
                let mut expected: Vec<_> = oracle(
                    &source.source.data,
                    direction,
                    minimum,
                    maximum,
                    GraphWalkSearch::All,
                    true,
                )
                .into_iter()
                .map(|row| {
                    let field = |endpoint: usize, value: usize| {
                        if row[endpoint] == GraphValue::Vertex(IDS[1]) {
                            GraphValue::Scalar(CanonicalScalar::Null)
                        } else {
                            row[value].clone()
                        }
                    };
                    vec![row[2].clone(), field(0, 6), field(1, 7)]
                })
                .collect();
                expected.sort();
                // A retained identity with a missing field must remain NULL,
                // including when it is both ends of an empty path.
                Arc::get_mut(&mut source.source.data)
                    .unwrap()
                    .vertices
                    .get_mut(&IDS[1])
                    .unwrap()
                    .clear();
                let counts = source.source.counts.clone();
                let copied = source.copied.clone();
                let mut cursor = AsyncGraphWalkProjectionCursor::new(source, plan, wide(), ok);
                let mut actual = Vec::new();
                while let Some(row) = run(cursor.next()) {
                    actual.push(row.unwrap().values().to_vec());
                }
                assert_eq!(actual, expected, "{mask} {text}");
                assert_eq!(cursor.state(), EdgeScanState::Exhausted);
                assert!(counts.peak.load(Ordering::SeqCst) <= maximum as usize + 2);
                assert_released(&counts, &copied);

                // The aliases borrow the same current frame: no additional
                // root or incident history is opened to resolve a receiver.
                let baseline = Source::new(mask);
                let baseline_counts = baseline.counts.clone();
                let plan =
                    AsyncGraphWalkPlan::compile_path_ordered(prepared(&text).plan()).unwrap();
                let mut baseline = AsyncGraphWalkCursor::new(baseline, plan, wide(), ok);
                while let Some(row) = run(baseline.next()) {
                    row.unwrap();
                }
                assert_eq!(
                    cursor.row_stats().snapshot_records,
                    baseline.row_stats().snapshot_records
                );
                assert_eq!(
                    counts.roots.load(Ordering::SeqCst),
                    baseline_counts.roots.load(Ordering::SeqCst)
                );
                assert_eq!(
                    counts.seeks.load(Ordering::SeqCst),
                    baseline_counts.seeks.load(Ordering::SeqCst)
                );
            }
        }
    }
}

#[test]
fn hidden_path_order_keeps_duplicate_values_and_the_complete_source_intake() {
    let text = text(GlaDirection::Undirected, 0, 2);
    let native = prepared(&text);
    let mut baseline = AsyncGraphWalkCursor::new(
        Source::new(31),
        AsyncGraphWalkPlan::compile_sort_input(native.plan())
            .unwrap()
            .0,
        wide(),
        ok,
    );
    let mut occurrences = 0;
    while let Some(row) = run(baseline.next()) {
        row.unwrap();
        occurrences += 1;
    }
    assert!(occurrences > 4);
    for count in [0, 2] {
        let query = PreparedGraphSet::from(native.clone())
            .project(
                vec![
                    GraphSetProjection::new(
                        "values",
                        GraphSetValue::List(vec![GraphSetValue::Value(GraphValue::Scalar(
                            CanonicalScalar::Int(7),
                        ))]),
                    ),
                    GraphSetProjection::new("private_path", GraphSetValue::Column(0)),
                ],
                GraphSetQuantifier::All,
            )
            .unwrap()
            .with_order_by(&[GraphValueOrder::ascending(1)])
            .unwrap()
            .with_page(1, Some(count))
            .project_ordered_output(vec![GraphSetProjection::new(
                "values",
                GraphSetValue::Column(0),
            )])
            .unwrap();
        let canonical = query.canonical_bytes();
        let plan = AsyncGraphWalkProjectionPlan::compile(&query).unwrap();
        let source = ProjectionSource::new(31);
        let counts = source.source.counts.clone();
        let copied = source.copied.clone();
        let mut cursor = AsyncGraphWalkProjectionCursor::new(
            source,
            plan,
            GqlQueryPolicy::new(1_000_000, count, 100_000_000, 100_000_000),
            ok,
        );
        let mut actual = Vec::new();
        while let Some(row) = run(cursor.next()) {
            actual.push(row.unwrap().values().to_vec());
        }
        assert_eq!(actual.len(), count as usize);
        for row in actual {
            assert_eq!(
                row,
                [GraphValue::List(
                    vec![GraphValue::Scalar(CanonicalScalar::Int(7))].into()
                )]
            );
        }
        assert_eq!(cursor.state(), EdgeScanState::Exhausted);
        assert_eq!(cursor.row_stats().result_rows, count);
        assert_eq!(
            cursor.row_stats().snapshot_records,
            baseline.row_stats().snapshot_records
        );
        assert_eq!(counts.roots.load(Ordering::SeqCst), IDS.len() + 1);
        assert_eq!(query.canonical_bytes(), canonical);
        assert_released(&counts, &copied);
    }
}

#[test]
fn property_demand_covers_native_predicates_and_all_lazy_operands() {
    let make = |overflow| {
        let fields =
            GraphSetValue::List((0..16).map(|key| property(2, PropertyKeyId(key))).collect());
        let value = if overflow {
            GraphSetValue::Case {
                arms: vec![(
                    GraphSetValue::Value(GraphValue::Scalar(CanonicalScalar::Bool(true))),
                    fields,
                )],
                otherwise: Some(Box::new(property(1, PropertyKeyId(16)))),
            }
        } else {
            fields
        };
        input(
            "MATCH p=(a {p:1})-[:R*0..2 {q:3}]->(b) RETURN p,a,b",
            GraphWalkSearch::All,
            true,
        )
        .project(
            vec![
                GraphSetProjection::new("route", GraphSetValue::Column(0)),
                GraphSetProjection::new("fields", value),
            ],
            GraphSetQuantifier::All,
        )
        .unwrap()
    };
    let selected = AsyncGraphWalkProjectionPlan::compile(&make(false))
        .unwrap()
        .selected_property_demand();
    assert_eq!(selected.edge, PropertySelection::one(Q));
    assert_eq!(selected.endpoints.len(), 16);
    assert!(AsyncGraphWalkProjectionPlan::compile(&make(true)).is_err());

    let indirect = GraphSetValue::MapGet {
        map: Box::new(GraphSetValue::Index {
            list: Box::new(GraphSetValue::Column(4)),
            index: Box::new(GraphSetValue::Value(GraphValue::Scalar(
                CanonicalScalar::Int(0),
            ))),
        }),
        key: "p".into(),
        property: GraphElementKey::Property(P),
    };
    let query = input(
        &text(GlaDirection::Forward, 0, 2),
        GraphWalkSearch::All,
        true,
    )
    .project(
        vec![
            GraphSetProjection::new("route", GraphSetValue::Column(0)),
            GraphSetProjection::new("outside_binding", indirect),
        ],
        GraphSetQuantifier::All,
    )
    .unwrap();
    assert!(AsyncGraphWalkProjectionPlan::compile(&query).is_err());
}

#[test]
fn unproved_source_and_output_order_refuse_even_with_an_empty_page() {
    for (native, search) in [
        (
            "MATCH p=(a)-[:R*0..2]->(b) RETURN a,p,b",
            GraphWalkSearch::All,
        ),
        (
            "MATCH p=(a)-[:R*0..2]->(b) RETURN length(p),p",
            GraphWalkSearch::All,
        ),
        (
            "MATCH p=(a)-[:R*0..2]->(b) RETURN p,a ORDER BY p DESC",
            GraphWalkSearch::All,
        ),
        (
            "MATCH p=(a)-[:R*0..2]->(b) RETURN p,a LIMIT 1",
            GraphWalkSearch::All,
        ),
        (
            "MATCH p=(a)-[:R*0..]->(b) RETURN p,a",
            GraphWalkSearch::Trail,
        ),
        (
            "MATCH p=(a)-[:R*0..2]->(b) RETURN p,a",
            GraphWalkSearch::AnyShortest,
        ),
        (
            "MATCH p=(a)-[:R*0..2]->(b) RETURN p,a",
            GraphWalkSearch::AllShortest,
        ),
    ] {
        let query = input(native, search, true)
            .project(
                vec![GraphSetProjection::new("first", GraphSetValue::Column(0))],
                GraphSetQuantifier::All,
            )
            .unwrap()
            .with_page(0, Some(0));
        assert!(
            AsyncGraphWalkProjectionPlan::compile(&query).is_err(),
            "{native}"
        );
    }
    let native = input(
        "MATCH p=(a)-[:R*0..2]->(b) RETURN p,a",
        GraphWalkSearch::All,
        true,
    );
    for quantifier in [GraphSetQuantifier::All, GraphSetQuantifier::Distinct] {
        let query = native
            .clone()
            .project(
                vec![
                    GraphSetProjection::new("endpoint", GraphSetValue::Column(1)),
                    GraphSetProjection::new("route", GraphSetValue::Column(0)),
                ],
                quantifier,
            )
            .unwrap()
            .with_page(0, Some(0));
        assert!(AsyncGraphWalkProjectionPlan::compile(&query).is_err());
    }
    let descending = native
        .project(
            vec![GraphSetProjection::new("route", GraphSetValue::Column(0))],
            GraphSetQuantifier::All,
        )
        .unwrap()
        .with_order_by(&[GraphValueOrder::descending(0)])
        .unwrap()
        .with_page(0, Some(0));
    assert!(AsyncGraphWalkProjectionPlan::compile(&descending).is_err());
}

#[test]
fn skipped_and_suffix_expression_failures_keep_native_ordinals() {
    let division = GraphIntegerExpression::prepare_scalar(&[
        GraphIntegerOp::Literal(Some(10)),
        GraphIntegerOp::ScalarColumn(1),
        GraphIntegerOp::Binary(GraphIntegerBinary::Divide),
    ])
    .unwrap();
    let native = input(
        "MATCH p=(a)-[:R*0..0]->(b) RETURN p,a.p",
        GraphWalkSearch::All,
        true,
    );
    for (offset, count) in [(0, 0), (0, 1), (2, 1)] {
        let query = native
            .clone()
            .project(
                vec![
                    GraphSetProjection::new("route", GraphSetValue::Column(0)),
                    GraphSetProjection::new("quotient", GraphSetValue::Integer(division.clone())),
                ],
                GraphSetQuantifier::All,
            )
            .unwrap()
            .with_page(offset, Some(count));
        let plan = AsyncGraphWalkProjectionPlan::compile(&query).unwrap();
        let mut source = ProjectionSource::new(0);
        Arc::get_mut(&mut source.source.data)
            .unwrap()
            .vertices
            .insert(IDS[1], vec![(P, CanonicalScalar::Int(0).into())]);
        let counts = source.source.counts.clone();
        let copied = source.copied.clone();
        let mut cursor = AsyncGraphWalkProjectionCursor::new(source, plan, wide(), ok);
        if offset == 0 && count == 1 {
            drop(run(cursor.next()).unwrap().unwrap());
        }
        assert!(matches!(
            run(cursor.next()),
            Some(Err(GqlQueryError::Source(ScanError::Projection {
                row: 1,
                column: 1,
                error,
            }))) if error.kind == crate::GraphIntegerErrorKind::DivisionByZero
        ));
        assert_eq!(
            cursor.row_stats().result_rows,
            u64::from(offset == 0 && count == 1)
        );
        assert_eq!(cursor.state(), EdgeScanState::Failed);
        assert!(run(cursor.next()).is_none());
        assert_released(&counts, &copied);
    }
}

#[test]
fn output_copies_stay_charged_after_close_and_refuse_before_copying() {
    let query = computed(
        &text(GlaDirection::Forward, 0, 2),
        GraphWalkSearch::All,
        true,
    );
    let plan = AsyncGraphWalkProjectionPlan::compile(&query).unwrap();
    let source = ProjectionSource::new(31);
    let counts = source.source.counts.clone();
    let copied = source.copied.clone();
    let mut cursor = AsyncGraphWalkProjectionCursor::new(source, plan.clone(), wide(), ok);
    let first = run(cursor.next()).unwrap().unwrap();
    assert!(copied.load(Ordering::SeqCst) > 0);
    cursor.close();
    assert_eq!(cursor.state(), EdgeScanState::Closed);
    assert_eq!(counts.records.load(Ordering::SeqCst), 0);
    assert_eq!(counts.drops.load(Ordering::SeqCst), 1);
    assert_eq!(counts.guards.load(Ordering::SeqCst), 1);
    drop(cursor);
    assert!(copied.load(Ordering::SeqCst) > 0);
    assert!(matches!(&first.values()[0], GraphValue::Path(path) if path.is_empty()));
    drop(first);
    assert_released(&counts, &copied);

    let mut source = ProjectionSource::new(31);
    source.copy_limit = 0;
    let counts = source.source.counts.clone();
    let copied = source.copied.clone();
    let mut cursor = AsyncGraphWalkProjectionCursor::new(source, plan, wide(), ok);
    assert!(matches!(
        run(cursor.next()),
        Some(Err(GqlQueryError::Source(ScanError::Edge(
            EdgeScanError::Source("computed output reservation refused")
        ))))
    ));
    assert_eq!(cursor.state(), EdgeScanState::Failed);
    assert!(run(cursor.next()).is_none());
    assert_released(&counts, &copied);
}

#[test]
fn dropping_a_pending_computed_walk_releases_the_root_and_source() {
    let query = computed(
        &text(GlaDirection::Forward, 1, 2),
        GraphWalkSearch::All,
        true,
    );
    let plan = AsyncGraphWalkProjectionPlan::compile(&query).unwrap();
    let mut source = ProjectionSource::new(31);
    source.source.edge_fault = Fault::Pending;
    let counts = source.source.counts.clone();
    let copied = source.copied.clone();
    let mut cursor = AsyncGraphWalkProjectionCursor::new(source, plan, wide(), ok);
    drop(cursor.next());
    assert_eq!(cursor.state(), EdgeScanState::Open);
    assert_eq!(counts.roots.load(Ordering::SeqCst), 0);
    let mut pending = Box::pin(cursor.next());
    fn assert_send<T: Send>(_: &T) {}
    assert_send(&pending);
    assert!(
        pending
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert_eq!(counts.records.load(Ordering::SeqCst), 1);
    drop(pending);
    assert_eq!(cursor.state(), EdgeScanState::Failed);
    assert!(run(cursor.next()).is_none());
    assert_released(&counts, &copied);
}

#[test]
fn computed_pages_share_exact_budgets_and_cancel_at_every_checkpoint() {
    let query = computed(
        &text(GlaDirection::Forward, 0, 1),
        GraphWalkSearch::All,
        true,
    )
    .with_page(1, Some(1));
    let plan = AsyncGraphWalkProjectionPlan::compile(&query).unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let count = seen.clone();
    let mut cursor = AsyncGraphWalkProjectionCursor::new(
        ProjectionSource::new(1),
        plan.clone(),
        wide(),
        move || {
            count.fetch_add(1, Ordering::SeqCst);
            Ok::<_, usize>(())
        },
    );
    while let Some(row) = run(cursor.next()) {
        row.unwrap();
    }
    let stats = cursor.row_stats();
    let evaluator = cursor.evaluator_stats();
    assert_eq!(stats.result_rows, 1);
    assert!(stats.snapshot_records > stats.result_rows);
    let checkpoints = seen.load(Ordering::SeqCst);
    for stop in 0..checkpoints {
        let source = ProjectionSource::new(1);
        let counts = source.source.counts.clone();
        let copied = source.copied.clone();
        let mut called = 0;
        let mut cursor =
            AsyncGraphWalkProjectionCursor::new(source, plan.clone(), wide(), move || {
                let at = called;
                called += 1;
                if at == stop { Err(at) } else { Ok(()) }
            });
        let mut failure = None;
        while let Some(row) = run(cursor.next()) {
            if let Err(error) = row {
                failure = Some(error);
                break;
            }
        }
        assert!(matches!(failure, Some(GqlQueryError::Interrupted(at)) if at == stop));
        assert_eq!(cursor.state(), EdgeScanState::Failed);
        assert!(run(cursor.next()).is_none());
        assert_released(&counts, &copied);
    }
    let exact = [
        stats.snapshot_records,
        stats.result_rows,
        evaluator.work_units,
        evaluator.scratch_entries,
    ];
    for dimension in 0..5 {
        let mut limits = exact;
        if dimension < 4 {
            assert!(limits[dimension] > 0);
            limits[dimension] -= 1;
        }
        let source = ProjectionSource::new(1);
        let counts = source.source.counts.clone();
        let copied = source.copied.clone();
        let mut cursor = AsyncGraphWalkProjectionCursor::new(
            source,
            plan.clone(),
            GqlQueryPolicy::new(limits[0], limits[1], limits[2], limits[3]),
            ok,
        );
        let mut failed = false;
        while let Some(row) = run(cursor.next()) {
            if row.is_err() {
                failed = true;
                break;
            }
        }
        assert_eq!(failed, dimension < 4);
        assert!(run(cursor.next()).is_none());
        assert_released(&counts, &copied);
    }
}

#[test]
fn source_failure_after_the_selected_page_is_not_successful_exhaustion() {
    let query = computed(
        &text(GlaDirection::Forward, 0, 2),
        GraphWalkSearch::All,
        true,
    )
    .with_page(0, Some(1));
    let plan = AsyncGraphWalkProjectionPlan::compile(&query).unwrap();
    let mut source = ProjectionSource::new(31);
    source.source.edge_fault = Fault::Io;
    let counts = source.source.counts.clone();
    let copied = source.copied.clone();
    let mut cursor = AsyncGraphWalkProjectionCursor::new(source, plan, wide(), ok);
    drop(run(cursor.next()).unwrap().unwrap());
    assert_eq!(cursor.row_stats().result_rows, 1);
    assert!(matches!(
        run(cursor.next()),
        Some(Err(GqlQueryError::Source(ScanError::Edge(
            EdgeScanError::Source("edge read")
        ))))
    ));
    assert_eq!(cursor.state(), EdgeScanState::Failed);
    assert!(run(cursor.next()).is_none());
    assert_released(&counts, &copied);
}

fn stored_endpoint_query(direction: GlaDirection) -> PreparedGraphSet {
    use crate::GraphElementMetadata::{EndNode, StartNode};

    // The typed one-hop algebra can expose its captured EId directly. A
    // variable-length relationship list remains a list and is not evidence
    // that arbitrary extracted identities belong to the retained frame.
    let mut native = prepared(&text(direction, 1, 1));
    let mut operators = native.plan().operators().to_vec();
    for operator in &mut operators {
        if let GlaOperator::ProjectValues { columns } = operator {
            let ValueProjection::Path { function, .. } = &mut columns[5] else {
                panic!("native relationship collection");
            };
            assert_eq!(*function, GraphPathFunction::Edges);
            *function = GraphPathFunction::Edge;
        }
    }
    native.logical = GlaPlan::from_operators(operators);
    let endpoint = |kind| GraphSetValue::ElementMetadata {
        kind,
        value: Box::new(GraphSetValue::Column(5)),
        catalog: None,
    };
    let field = |value| GraphSetValue::MapGet {
        map: Box::new(value),
        key: "p".into(),
        property: GraphElementKey::Property(P),
    };
    PreparedGraphSet::from(native)
        .project(
            vec![
                GraphSetProjection::new("route", GraphSetValue::Column(0)),
                GraphSetProjection::new("from", endpoint(StartNode)),
                GraphSetProjection::new("to", endpoint(EndNode)),
                GraphSetProjection::new("from_field", field(endpoint(StartNode))),
                GraphSetProjection::new("to_field", field(endpoint(EndNode))),
            ],
            GraphSetQuantifier::All,
        )
        .unwrap()
}

#[test]
fn one_hop_capture_endpoints_keep_path_order_and_their_independent_charge() {
    for direction in [
        GlaDirection::Forward,
        GlaDirection::Reverse,
        GlaDirection::Undirected,
    ] {
        let source = ProjectionSource::new(31);
        let counts = source.source.counts.clone();
        let copied = source.copied.clone();
        let data = &source.source.data;
        let mut expected = oracle(data, direction, 1, 1, GraphWalkSearch::All, true)
            .into_iter()
            .map(|row| {
                let GraphValue::List(edges) = &row[5] else {
                    panic!("independent route edges");
                };
                let GraphValue::Edge(eid) = edges[0] else {
                    panic!("independent single edge");
                };
                let &(_, from, to) = data.edges.iter().find(|(id, _, _)| *id == eid).unwrap();
                let field =
                    |vid| GraphValue::Scalar(data.vertices[&vid][0].1.as_scalar().unwrap().clone());
                vec![
                    row[2].clone(),
                    GraphValue::Vertex(from),
                    GraphValue::Vertex(to),
                    field(from),
                    field(to),
                ]
            })
            .collect::<Vec<_>>();
        expected.sort();
        let query = stored_endpoint_query(direction);
        let plan = AsyncGraphWalkProjectionPlan::compile(&query).unwrap();
        assert_eq!(
            plan.selected_property_demand(),
            EdgeScanPropertySelection {
                edge: PropertySelection::EMPTY,
                endpoints: PropertySelection::one(P),
            }
        );
        let mut cursor = AsyncGraphWalkProjectionCursor::new(source, plan, wide(), ok);
        let mut rows = Vec::new();
        while let Some(row) = run(cursor.next()) {
            rows.push(row.unwrap());
        }
        assert_eq!(
            rows.iter()
                .map(|row| row.values().to_vec())
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(counts.records.load(Ordering::SeqCst), 0);
        assert_eq!(counts.drops.load(Ordering::SeqCst), 1);
        assert!(copied.load(Ordering::SeqCst) > 0);
        assert_eq!(counts.guards.load(Ordering::SeqCst), rows.len());
        drop(cursor);
        assert_eq!(
            rows.iter()
                .map(|row| row.values().to_vec())
                .collect::<Vec<_>>(),
            expected
        );
        drop(rows);
        assert_released(&counts, &copied);
    }
}

#[test]
fn path_edge_lists_cannot_prove_retained_metadata_receivers_even_for_limit_zero() {
    for bounds in [(0, 0), (1, 1), (0, 2)] {
        let query = input(
            &text(GlaDirection::Forward, bounds.0, bounds.1),
            GraphWalkSearch::All,
            true,
        )
        .project(
            vec![
                GraphSetProjection::new("route", GraphSetValue::Column(0)),
                GraphSetProjection::new(
                    "outside",
                    GraphSetValue::ElementMetadata {
                        kind: crate::GraphElementMetadata::StartNode,
                        value: Box::new(GraphSetValue::Index {
                            list: Box::new(GraphSetValue::Column(5)),
                            index: Box::new(GraphSetValue::Value(GraphValue::Scalar(
                                CanonicalScalar::Int(0),
                            ))),
                        }),
                        catalog: None,
                    },
                ),
            ],
            GraphSetQuantifier::All,
        )
        .unwrap()
        .with_page(0, Some(0));
        assert!(AsyncGraphWalkProjectionPlan::compile(&query).is_err());
    }
}

#[test]
fn endpoint_metadata_obeys_every_checkpoint_and_exact_row_budgets() {
    let query = stored_endpoint_query(GlaDirection::Undirected).with_page(0, Some(1));
    let plan = AsyncGraphWalkProjectionPlan::compile(&query).unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let count = seen.clone();
    let mut cursor = AsyncGraphWalkProjectionCursor::new(
        ProjectionSource::new(1),
        plan.clone(),
        wide(),
        move || {
            count.fetch_add(1, Ordering::SeqCst);
            Ok::<_, usize>(())
        },
    );
    while let Some(row) = run(cursor.next()) {
        row.unwrap();
    }
    let stats = cursor.row_stats();
    let evaluator = cursor.evaluator_stats();
    assert_eq!(stats.result_rows, 1);
    for stop in 0..seen.load(Ordering::SeqCst) {
        let source = ProjectionSource::new(1);
        let counts = source.source.counts.clone();
        let copied = source.copied.clone();
        let mut called = 0;
        let mut cursor =
            AsyncGraphWalkProjectionCursor::new(source, plan.clone(), wide(), move || {
                let at = called;
                called += 1;
                if at == stop { Err(at) } else { Ok(()) }
            });
        let mut failure = None;
        while let Some(row) = run(cursor.next()) {
            if let Err(error) = row {
                failure = Some(error);
                break;
            }
        }
        assert!(matches!(failure, Some(GqlQueryError::Interrupted(at)) if at == stop));
        assert_eq!(cursor.state(), EdgeScanState::Failed);
        assert!(run(cursor.next()).is_none());
        assert_released(&counts, &copied);
    }
    let exact = [
        stats.snapshot_records,
        stats.result_rows,
        evaluator.work_units,
        evaluator.scratch_entries,
    ];
    for dimension in 0..5 {
        let mut limits = exact;
        if dimension < 4 {
            assert!(limits[dimension] > 0);
            limits[dimension] -= 1;
        }
        let source = ProjectionSource::new(1);
        let counts = source.source.counts.clone();
        let copied = source.copied.clone();
        let mut cursor = AsyncGraphWalkProjectionCursor::new(
            source,
            plan.clone(),
            GqlQueryPolicy::new(limits[0], limits[1], limits[2], limits[3]),
            ok,
        );
        let mut failed = false;
        while let Some(row) = run(cursor.next()) {
            if row.is_err() {
                failed = true;
                break;
            }
        }
        assert_eq!(failed, dimension < 4);
        assert!(run(cursor.next()).is_none());
        assert_released(&counts, &copied);
    }

    let mut source = ProjectionSource::new(1);
    source.copy_limit = 0;
    let counts = source.source.counts.clone();
    let copied = source.copied.clone();
    let mut cursor = AsyncGraphWalkProjectionCursor::new(source, plan, wide(), ok);
    assert!(matches!(
        run(cursor.next()),
        Some(Err(GqlQueryError::Source(ScanError::Edge(
            EdgeScanError::Source("computed output reservation refused")
        ))))
    ));
    assert_eq!(cursor.state(), EdgeScanState::Failed);
    assert!(run(cursor.next()).is_none());
    assert_released(&counts, &copied);
}
