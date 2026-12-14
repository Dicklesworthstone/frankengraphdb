use super::*;
use crate::algebra::{GraphValue, PreparedGraphPattern};
use crate::{GqlParameters, GraphSymbol, GraphSymbolKind, PreparedGraphText};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::ops::Bound::{Excluded, Unbounded};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

mod optional;
mod projection;

const R: RelationId = RelationId(7);
const S: RelationId = RelationId(8);
const P: PropertyKeyId = PropertyKeyId(9);
const IDS: [VId; 3] = [VId(0), VId(1_u128 << 100), VId(u128::MAX)];

fn run<T>(future: impl Future<Output = T>) -> T {
    let mut future = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..1024 {
        if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            return value;
        }
    }
    panic!("fixture future did not finish");
}
fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(R)),
        (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(P)),
        _ => None,
    }
}
fn prepared(text: &str) -> PreparedGraphPattern<GraphValueRow> {
    PreparedGraphText::prepare(text, symbols)
        .unwrap()
        .bind_parameters(&GqlParameters::new())
        .unwrap()
}
fn plan(text: &str) -> AsyncEdgeJoinPlan {
    let definition = prepared(text);
    let bytes = definition.plan().canonical_bytes();
    let plan = AsyncEdgeJoinPlan::compile(definition.plan()).unwrap();
    assert_eq!(definition.plan().canonical_bytes(), bytes);
    plan
}
fn policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(100_000, 100_000, 10_000_000, 10_000_000)
}
fn ok() -> Result<(), ()> {
    Ok(())
}

#[derive(Default)]
struct Counts {
    roots: AtomicUsize,
    seeks: AtomicUsize,
    drops: AtomicUsize,
    records: AtomicUsize,
    peak: AtomicUsize,
    guards: AtomicUsize,
    output_columns: AtomicUsize,
}
#[derive(Clone)]
struct Image {
    from: VId,
    to: VId,
    relation: RelationId,
    props: Vec<(PropertyKeyId, CanonicalPropertyValue)>,
    left: Vec<(PropertyKeyId, CanonicalPropertyValue)>,
    right: Vec<(PropertyKeyId, CanonicalPropertyValue)>,
}
struct Record {
    image: Arc<Image>,
    counts: Arc<Counts>,
}
impl AsyncEdgeScanRecord for Record {
    fn edge(&self) -> EdgeScanRow<'_> {
        EdgeScanRow {
            source: self.image.from,
            target: self.image.to,
            relation: self.image.relation,
            properties: &self.image.props,
        }
    }
    fn vertex(&self, vid: VId) -> Option<VertexScanRow<'_>> {
        let properties = if vid == self.image.from {
            &self.image.left
        } else if vid == self.image.to {
            &self.image.right
        } else {
            return None;
        };
        Some(VertexScanRow {
            labels: &[],
            properties,
        })
    }
}
impl Drop for Record {
    fn drop(&mut self) {
        self.counts.records.fetch_sub(1, Ordering::SeqCst);
    }
}
struct Guard(Arc<Counts>);
impl Drop for Guard {
    fn drop(&mut self) {
        self.0.guards.fetch_sub(1, Ordering::SeqCst);
    }
}
#[derive(Clone, Copy)]
enum Admission {
    Exact,
    Missing,
    Twice,
    Different,
    Eof,
    Repeat,
}
struct Source {
    images: BTreeMap<EId, Arc<Image>>,
    outgoing: BTreeMap<VId, BTreeSet<EId>>,
    incoming: BTreeMap<VId, BTreeSet<EId>>,
    after: Option<EId>,
    counts: Arc<Counts>,
    admission: Admission,
    unavailable: bool,
    suspend: bool,
    suspend_seek: Option<usize>,
    fail_seek: Option<usize>,
    fail_reserve: bool,
    hidden: Option<EId>,
    expected_output_records: usize,
}
impl Source {
    fn new(mask: usize) -> Self {
        let mut source = Self {
            images: BTreeMap::new(),
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
            after: None,
            counts: Arc::default(),
            admission: Admission::Exact,
            unavailable: false,
            suspend: false,
            suspend_seek: None,
            fail_seek: None,
            fail_reserve: false,
            hidden: None,
            expected_output_records: 2,
        };
        for (at, (id, from, to, relation, prop)) in [
            (0, 0, 0, R, -2),
            (1, 0, 1, R, -1),
            (2, 0, 1, R, 0),
            (3, 1, 2, R, 1),
            (4, 2, 0, S, 2),
            (u128::MAX, 2, 2, R, 3),
        ]
        .into_iter()
        .enumerate()
        {
            if mask & (1 << at) == 0 {
                continue;
            }
            let (from, to) = (IDS[from], IDS[to]);
            let properties = |id| {
                if id == IDS[2] {
                    Vec::new()
                } else {
                    vec![(
                        P,
                        CanonicalPropertyValue::Scalar(CanonicalScalar::Int(if id == IDS[0] {
                            4
                        } else {
                            7
                        })),
                    )]
                }
            };
            source.outgoing.entry(from).or_default().insert(EId(id));
            source.incoming.entry(to).or_default().insert(EId(id));
            source.images.insert(
                EId(id),
                Arc::new(Image {
                    from,
                    to,
                    relation,
                    props: vec![(P, CanonicalScalar::Int(prop).into())],
                    left: properties(from),
                    right: properties(to),
                }),
            );
        }
        source
    }
    fn guard<C>(
        &self,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Guard, EdgeScanSourceError<&'static str, C>> {
        control(GlaExecutionEvent::ScratchEntry).map_err(EdgeScanSourceError::Control)?;
        if self.fail_reserve {
            return Err(EdgeScanSourceError::Source("reservation"));
        }
        self.counts.guards.fetch_add(1, Ordering::SeqCst);
        Ok(Guard(self.counts.clone()))
    }
    fn candidate<C>(
        &self,
        id: Option<EId>,
        admission: Admission,
        control: &mut impl FnMut(AsyncEdgeScanEvent) -> Result<(), C>,
    ) -> Result<Option<AsyncEdgeCandidate<Record>>, EdgeScanSourceError<&'static str, C>> {
        let Some(id) = id else {
            return Ok(None);
        };
        if !matches!(admission, Admission::Missing) {
            control(AsyncEdgeScanEvent::Candidate(id)).map_err(EdgeScanSourceError::Control)?;
        }
        if matches!(admission, Admission::Twice) {
            control(AsyncEdgeScanEvent::Candidate(id)).map_err(EdgeScanSourceError::Control)?;
        }
        if matches!(admission, Admission::Eof) {
            return Ok(None);
        }
        control(AsyncEdgeScanEvent::ScratchEntry).map_err(EdgeScanSourceError::Control)?;
        let record = if self.hidden == Some(id) {
            None
        } else {
            let live = self.counts.records.fetch_add(1, Ordering::SeqCst) + 1;
            self.counts.peak.fetch_max(live, Ordering::SeqCst);
            Some(Record {
                image: self.images[&id].clone(),
                counts: self.counts.clone(),
            })
        };
        let eid = if matches!(admission, Admission::Different) {
            EId(id.0 ^ 1)
        } else {
            id
        };
        Ok(Some(AsyncEdgeCandidate { eid, record }))
    }
}
impl Drop for Source {
    fn drop(&mut self) {
        self.counts.drops.fetch_add(1, Ordering::SeqCst);
    }
}
impl AsyncEdgeScanSource for Source {
    type Error = &'static str;
    type Record = Record;
    type OutputGuard = Guard;
    fn snapshot_seq(&self) -> CommitSeq {
        CommitSeq(13)
    }
    async fn next_candidate<C: Send>(
        &mut self,
        _relation: EdgeRelation,
        control: &mut (impl FnMut(AsyncEdgeScanEvent) -> Result<(), C> + Send),
    ) -> Result<Option<AsyncEdgeCandidate<Record>>, EdgeScanSourceError<Self::Error, C>> {
        self.counts.roots.fetch_add(1, Ordering::SeqCst);
        control(AsyncEdgeScanEvent::Work).map_err(EdgeScanSourceError::Control)?;
        let id = self
            .images
            .range((self.after.map_or(Unbounded, Excluded), Unbounded))
            .next()
            .map(|(&id, _)| id);
        if id.is_some() {
            self.after = id;
        }
        self.candidate(id, Admission::Exact, control)
    }
    fn evaluation_event(&self, _: &Record, _: GlaExecutionEvent) -> Result<(), Self::Error> {
        Ok(())
    }
    fn reserve_output<C>(
        &self,
        _: &Record,
        _: usize,
        _: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Guard, EdgeScanSourceError<Self::Error, C>> {
        panic!("a multi-record projection must use join admission");
    }
}
impl AsyncEdgeJoinSource for Source {
    type TraversalGuard = Guard;
    async fn next_incident_candidate<C: Send>(
        &mut self,
        endpoint: VId,
        _: EdgeRelation,
        direction: GlaDirection,
        after: Option<EId>,
        control: &mut (impl FnMut(AsyncEdgeScanEvent) -> Result<(), C> + Send),
    ) -> AsyncIncidentCandidateResult<Record, Self::Error, C> {
        let seek = self.counts.seeks.fetch_add(1, Ordering::SeqCst);
        if self.unavailable {
            return Err(EdgeExpansionSourceError::Unavailable);
        }
        control(AsyncEdgeScanEvent::Work)
            .map_err(|error| EdgeExpansionSourceError::Read(EdgeScanSourceError::Control(error)))?;
        if self.suspend || self.suspend_seek == Some(seek) {
            std::future::pending::<()>().await;
        }
        if self.fail_seek == Some(seek) {
            return Err(EdgeExpansionSourceError::Read(EdgeScanSourceError::Source(
                "incident I/O",
            )));
        }
        let next = |index: &BTreeMap<VId, BTreeSet<EId>>| {
            index.get(&endpoint).and_then(|set| {
                set.range((after.map_or(Unbounded, Excluded), Unbounded))
                    .next()
                    .copied()
            })
        };
        let id = if matches!(self.admission, Admission::Repeat) && after.is_some() {
            after
        } else {
            match direction {
                GlaDirection::Forward => next(&self.outgoing),
                GlaDirection::Reverse => next(&self.incoming),
                GlaDirection::Undirected => match (next(&self.outgoing), next(&self.incoming)) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                },
            }
        };
        self.candidate(id, self.admission, control)
            .map_err(EdgeExpansionSourceError::Read)
    }
    fn reserve_traversal<C>(
        &self,
        hops: usize,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Guard, EdgeScanSourceError<Self::Error, C>> {
        // Nullable scopes also reserve copied binding slots and frame headers.
        assert!(hops > 0 && hops <= MAX_PATTERN_BINDINGS);
        self.guard(control)
    }
    fn reserve_join_output<C>(
        &self,
        records: &[Record],
        columns: usize,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Guard, EdgeScanSourceError<Self::Error, C>> {
        assert_eq!(records.len(), self.expected_output_records);
        self.counts.output_columns.store(columns, Ordering::SeqCst);
        self.guard(control)
    }

    fn join_output_event(&self, _: &mut Guard, _: GlaExecutionEvent) -> Result<(), Self::Error> {
        Ok(())
    }
}
fn atom(name: &str, end: &str, direction: GlaDirection, any: bool) -> String {
    let relation = if any { "" } else { ":R" };
    match direction {
        GlaDirection::Forward => format!("-[{name}{relation}]->({end})"),
        GlaDirection::Reverse => format!("<-[{name}{relation}]-({end})"),
        GlaDirection::Undirected => format!("-[{name}{relation}]-({end})"),
    }
}
fn statement(
    shape: usize,
    directions: [GlaDirection; 2],
    any: bool,
    filter: bool,
    skip: usize,
    count: usize,
    distinct: bool,
) -> String {
    let first = format!("MATCH (a){}", atom("r", "b", directions[0], any));
    let next = match shape {
        1 => format!(", (a){}", atom("s", "c", directions[1], any)),
        2 => atom("s", "a", directions[1], any),
        _ => atom("s", "c", directions[1], any),
    };
    let end = if shape == 2 { "a AS c" } else { "c" };
    let filter = if filter {
        "WHERE r.p >= 0 AND s.p < 2"
    } else {
        ""
    };
    format!(
        "{first}{next} {filter} RETURN {} r, a, s, b, {end}, r.p AS rp, s.p AS sp SKIP {skip} LIMIT {count}",
        if distinct { "DISTINCT" } else { "ALL" }
    )
}
// Independent Cartesian relation oracle; it knows no cursor, state machine or
// compiler. Evaluate every orientation, join endpoint identities, sort/page.
fn oracle(
    source: &Source,
    shape: usize,
    directions: [GlaDirection; 2],
    any: bool,
    filter: bool,
    skip: usize,
    count: usize,
) -> Vec<Vec<GraphValue>> {
    let orientations = |image: &Image, direction| match direction {
        GlaDirection::Forward => vec![(image.from, image.to)],
        GlaDirection::Reverse => vec![(image.to, image.from)],
        GlaDirection::Undirected if image.from == image.to => vec![(image.from, image.to)],
        _ => vec![(image.from, image.to), (image.to, image.from)],
    };
    let mut rows = Vec::new();
    for (&r, left) in &source.images {
        if source.hidden == Some(r) || (!any && left.relation != R) {
            continue;
        }
        for (a, b) in orientations(left, directions[0]) {
            for (&s, right) in &source.images {
                if r == s || source.hidden == Some(s) || (!any && right.relation != R) {
                    continue;
                }
                for (from, c) in orientations(right, directions[1]) {
                    if from != (if shape == 1 { a } else { b }) || (shape == 2 && c != a) {
                        continue;
                    }
                    if filter
                        && !matches!((left.props[0].1.as_scalar().unwrap(), right.props[0].1.as_scalar().unwrap()),
                        (CanonicalScalar::Int(x), CanonicalScalar::Int(y)) if *x >= 0 && *y < 2)
                    {
                        continue;
                    }
                    rows.push(vec![
                        GraphValue::Edge(r),
                        GraphValue::Vertex(a),
                        GraphValue::Edge(s),
                        GraphValue::Vertex(b),
                        GraphValue::Vertex(c),
                        GraphValue::Scalar(left.props[0].1.as_scalar().unwrap().clone()),
                        GraphValue::Scalar(right.props[0].1.as_scalar().unwrap().clone()),
                    ]);
                }
            }
        }
    }
    rows.sort();
    rows.into_iter().skip(skip).take(count).collect()
}
const CHAIN: &str = "MATCH (a)-[r:R]->(b)-[s:R]->(c) RETURN r,a,s,b,c,r.p AS rp,s.p AS sp";

#[test]
fn async_different_edges_compares_eids_and_preserves_repeatable_occurrences() {
    let query = "MATCH (a)-[r:R]-(b)-[s:R]-(a) RETURN r,a,s";
    for (mask, different, repeatable) in [(2, 0, 2), (6, 4, 8), (1, 0, 1)] {
        for (text, expected) in [
            (query.to_owned(), different),
            (
                query.replacen("MATCH ", "MATCH REPEATABLE ELEMENTS ", 1),
                repeatable,
            ),
        ] {
            let source = Source::new(mask);
            let counts = source.counts.clone();
            let mut cursor = AsyncEdgeJoinCursor::new(source, plan(&text), policy(), ok);
            let mut rows = Vec::new();
            while let Some(row) = run(cursor.next()) {
                rows.push(row.unwrap().values().to_vec());
            }
            assert_eq!(rows.len(), expected, "{text}: {mask}");
            if !text.contains("REPEATABLE ELEMENTS") {
                assert!(rows.iter().all(|row| row[0] != row[2]));
            }
            assert_eq!(counts.records.load(Ordering::SeqCst), 0);
            assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
        }
    }
}

#[test]
fn indexed_async_chains_branches_and_cycles_match_independent_occurrence_oracles() {
    let directions = [
        GlaDirection::Forward,
        GlaDirection::Reverse,
        GlaDirection::Undirected,
    ];
    let mut cases = 0;
    for mask in [0, 10, 63] {
        for shape in 0..3 {
            for first in directions {
                for second in directions {
                    for any in [false, true] {
                        for filter in [false, true] {
                            for (skip, count) in [(0, 1000), (1, 3), (0, 0)] {
                                for distinct in [false, true] {
                                    let text = statement(
                                        shape,
                                        [first, second],
                                        any,
                                        filter,
                                        skip,
                                        count,
                                        distinct,
                                    );
                                    let source = Source::new(mask);
                                    let expected = oracle(
                                        &source,
                                        shape,
                                        [first, second],
                                        any,
                                        filter,
                                        skip,
                                        count,
                                    );
                                    let counts = source.counts.clone();
                                    let plan = plan(&text);
                                    assert_eq!(plan.hop_count(), 2);
                                    let mut cursor =
                                        AsyncEdgeJoinCursor::new(source, plan, policy(), ok);
                                    let rows = run(async {
                                        let mut rows = Vec::new();
                                        while let Some(row) = cursor.next().await {
                                            rows.push(row.unwrap().values().to_vec());
                                        }
                                        rows
                                    });
                                    assert_eq!(rows, expected, "{text} mask {mask}");
                                    assert_eq!(cursor.state(), EdgeScanState::Exhausted);
                                    assert_eq!(cursor.row_stats().result_rows, rows.len() as u64);
                                    assert_eq!(cursor.snapshot_seq(), CommitSeq(13));
                                    assert!(run(cursor.next()).is_none());
                                    assert!(counts.peak.load(Ordering::SeqCst) <= 2);
                                    assert_eq!(counts.records.load(Ordering::SeqCst), 0);
                                    assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
                                    assert_eq!(counts.drops.load(Ordering::SeqCst), 1);
                                    cases += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(cases, 1944);
}

#[test]
fn zero_limit_unpolled_and_cancelled_nested_pulls_release_without_draining() {
    let source = Source::new(63);
    let counts = source.counts.clone();
    let mut cursor =
        AsyncEdgeJoinCursor::new(source, plan(&format!("{CHAIN} LIMIT 0")), policy(), ok);
    let future = cursor.next();
    drop(future);
    assert_eq!(cursor.state(), EdgeScanState::Open);
    assert!(run(cursor.next()).is_none());
    assert_eq!(counts.roots.load(Ordering::SeqCst), 0);
    assert_eq!(counts.seeks.load(Ordering::SeqCst), 0);
    assert_eq!(counts.peak.load(Ordering::SeqCst), 0);

    let mut source = Source::new(63);
    source.suspend = true;
    let counts = source.counts.clone();
    let mut cursor = AsyncEdgeJoinCursor::new(source, plan(CHAIN), policy(), ok);
    let mut next = Box::pin(cursor.next());
    fn assert_send<T: Send>(_: &T) {}
    assert_send(&next);
    assert!(
        next.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert_eq!(counts.records.load(Ordering::SeqCst), 1);
    drop(next);
    assert_eq!(cursor.state(), EdgeScanState::Failed);
    assert!(run(cursor.next()).is_none());
    assert_eq!(counts.records.load(Ordering::SeqCst), 0);
    assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
    assert_eq!(counts.drops.load(Ordering::SeqCst), 1);
}

#[test]
fn early_close_keeps_only_the_delivered_output_reservation() {
    let source = Source::new(63);
    let counts = source.counts.clone();
    let mut cursor = AsyncEdgeJoinCursor::new(source, plan(CHAIN), policy(), ok);
    let row = run(cursor.next()).unwrap().unwrap();
    assert_eq!(counts.records.load(Ordering::SeqCst), 2);
    let reads = counts.roots.load(Ordering::SeqCst) + counts.seeks.load(Ordering::SeqCst);
    cursor.close();
    cursor.close();
    assert_eq!(cursor.state(), EdgeScanState::Closed);
    assert!(run(cursor.next()).is_none());
    assert_eq!(counts.records.load(Ordering::SeqCst), 0);
    assert_eq!(counts.guards.load(Ordering::SeqCst), 1);
    assert_eq!(
        reads,
        counts.roots.load(Ordering::SeqCst) + counts.seeks.load(Ordering::SeqCst)
    );
    drop(cursor);
    assert_eq!(row.values()[0], GraphValue::Edge(EId(0)));
    drop(row);
    assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
}

#[test]
fn private_join_keys_reserve_the_complete_projection_until_visible_output_is_dropped() {
    for (head, keys, extra, visible_keys, columns) in [
        (
            "MATCH (a)-[r:R]->(b)-[s:R]->(c)",
            "r, s",
            "r AS root_id, s AS next_id",
            "root_id, next_id",
            4,
        ),
        (
            "MATCH (a)-[r:R]-(b)-[s:R]->(c)",
            "r, a, s",
            "r AS root_id, a AS source_id, s AS next_id",
            "root_id, source_id, next_id",
            5,
        ),
    ] {
        let hidden = format!("{head} RETURN c.p AS cp, r.p AS rp ORDER BY {keys}");
        let visible =
            format!("{head} RETURN c.p AS cp, r.p AS rp, {extra} ORDER BY {visible_keys}");
        let mut complete = AsyncEdgeJoinCursor::new(Source::new(63), plan(&visible), policy(), ok);
        let mut expected = Vec::new();
        while let Some(row) = run(complete.next()) {
            expected.push(row.unwrap().values()[..2].to_vec());
        }
        let source = Source::new(63);
        let counts = source.counts.clone();
        let mut cursor = AsyncEdgeJoinCursor::new(source, plan(&hidden), policy(), ok);
        let mut actual = Vec::new();
        while let Some(row) = run(cursor.next()) {
            actual.push(row.unwrap().values().to_vec());
        }
        assert_eq!(actual, expected, "{hidden}");
        assert!(
            actual
                .iter()
                .any(|row| row[0] == GraphValue::Scalar(CanonicalScalar::Null))
        );
        assert_eq!(cursor.evaluator_stats(), complete.evaluator_stats());
        assert_eq!(cursor.row_stats(), complete.row_stats());
        assert_eq!(counts.output_columns.load(Ordering::SeqCst), columns);
        assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
        assert_eq!(counts.records.load(Ordering::SeqCst), 0);

        let source = Source::new(63);
        let counts = source.counts.clone();
        let mut cursor = AsyncEdgeJoinCursor::new(source, plan(&hidden), policy(), ok);
        let row = run(cursor.next()).unwrap().unwrap();
        assert_eq!(row.values().len(), 2);
        assert_eq!(counts.output_columns.load(Ordering::SeqCst), columns);
        let reads = counts.roots.load(Ordering::SeqCst) + counts.seeks.load(Ordering::SeqCst);
        cursor.close();
        assert!(run(cursor.next()).is_none());
        assert_eq!(counts.records.load(Ordering::SeqCst), 0);
        assert_eq!(counts.guards.load(Ordering::SeqCst), 1);
        assert_eq!(
            reads,
            counts.roots.load(Ordering::SeqCst) + counts.seeks.load(Ordering::SeqCst)
        );
        drop(row);
        assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn candidate_contract_and_missing_indexes_never_become_successful_eof() {
    for admission in [
        Admission::Missing,
        Admission::Twice,
        Admission::Different,
        Admission::Eof,
        Admission::Repeat,
    ] {
        let mut source = Source::new(63);
        source.admission = admission;
        let counts = source.counts.clone();
        let mut cursor = AsyncEdgeJoinCursor::new(source, plan(CHAIN), policy(), ok);
        let error = run(async {
            loop {
                match cursor.next().await {
                    Some(Ok(_)) => {}
                    Some(Err(error)) => break error,
                    None => panic!("false EOF"),
                }
            }
        });
        assert!(matches!(
            error,
            GqlQueryError::Source(
                EdgeScanError::InvalidCandidateAdmission | EdgeScanError::NonIncreasingIdentity
            )
        ));
        assert_eq!(cursor.state(), EdgeScanState::Failed);
        assert!(run(cursor.next()).is_none());
        assert_eq!(counts.records.load(Ordering::SeqCst), 0);
        assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
    }
    let mut source = Source::new(63);
    source.unavailable = true;
    let mut cursor = AsyncEdgeJoinCursor::new(source, plan(CHAIN), policy(), ok);
    assert!(matches!(
        run(cursor.next()),
        Some(Err(GqlQueryError::Source(
            EdgeScanError::ExpansionUnavailable
        )))
    ));
    assert!(run(cursor.next()).is_none());
    let mut source = Source::new(63);
    source.fail_seek = Some(1);
    // One row, then the seek fault. The first row binds the self-loop as both
    // r and s, which only REPEATABLE ELEMENTS admits (fgdb-vexfr).
    let repeatable = CHAIN.replacen("MATCH", "MATCH REPEATABLE ELEMENTS", 1);
    let mut cursor = AsyncEdgeJoinCursor::new(source, plan(&repeatable), policy(), ok);
    assert!(run(cursor.next()).unwrap().is_ok());
    assert!(matches!(
        run(cursor.next()),
        Some(Err(GqlQueryError::Source(EdgeScanError::Source(
            "incident I/O"
        ))))
    ));
    assert_eq!(cursor.row_stats().result_rows, 1);
    assert!(run(cursor.next()).is_none());
}

#[test]
fn all_checkpoint_boundaries_and_exact_cumulative_allowances_are_enforced() {
    let mut calls = 0;
    let mut cursor = AsyncEdgeJoinCursor::new(Source::new(10), plan(CHAIN), policy(), || {
        calls += 1;
        Ok::<_, usize>(())
    });
    run(async {
        while let Some(row) = cursor.next().await {
            row.unwrap();
        }
    });
    let stats = cursor.evaluator_stats();
    let rows = cursor.row_stats();
    drop(cursor);
    assert!(calls > 0 && rows.result_rows > 0);
    for boundary in 0..calls {
        let source = Source::new(10);
        let counts = source.counts.clone();
        let mut at = 0;
        let mut cursor = AsyncEdgeJoinCursor::new(source, plan(CHAIN), policy(), || {
            let current = at;
            at += 1;
            if current == boundary {
                Err(boundary)
            } else {
                Ok(())
            }
        });
        let error = run(async {
            loop {
                match cursor.next().await {
                    Some(Ok(_)) => {}
                    Some(Err(error)) => break error,
                    None => panic!("missed boundary"),
                }
            }
        });
        assert!(matches!(error, GqlQueryError::Interrupted(found) if found == boundary));
        assert!(run(cursor.next()).is_none());
        assert_eq!(counts.records.load(Ordering::SeqCst), 0);
        assert_eq!(counts.guards.load(Ordering::SeqCst), 0);
    }
    for dimension in 0..4 {
        for exact in [true, false] {
            let mut limits = [
                rows.snapshot_records,
                rows.result_rows,
                stats.work_units,
                stats.scratch_entries,
            ];
            if !exact {
                limits[dimension] -= 1;
            }
            let mut cursor = AsyncEdgeJoinCursor::new(
                Source::new(10),
                plan(CHAIN),
                GqlQueryPolicy::new(limits[0], limits[1], limits[2], limits[3]),
                ok,
            );
            let result = run(async {
                while let Some(row) = cursor.next().await {
                    row?;
                }
                Ok::<_, GqlQueryError<EdgeScanError<&str>, ()>>(())
            });
            assert_eq!(result.is_ok(), exact, "dimension {dimension}");
        }
    }
    let mut source = Source::new(10);
    source.fail_reserve = true;
    let counts = source.counts.clone();
    let mut cursor = AsyncEdgeJoinCursor::new(source, plan(CHAIN), policy(), ok);
    assert!(run(cursor.next()).unwrap().is_err());
    assert_eq!(counts.roots.load(Ordering::SeqCst), 0);
}

#[test]
fn sort_input_preserves_occurrences_and_defers_the_complete_tail() {
    let text = "MATCH (a)-[r:R]->(b)-[s:R]->(c) RETURN DISTINCT b ORDER BY b DESC SKIP 1 LIMIT 0";
    let definition = prepared(text);
    assert!(AsyncEdgeJoinPlan::compile(definition.plan()).is_err());
    let (plan, tail) = AsyncEdgeJoinPlan::compile_sort_input(definition.plan()).unwrap();
    assert!(tail.distinct());
    assert_eq!(tail.count(), Some(0));
    assert_eq!(tail.offset(), 1);
    let source = Source::new(63);
    let expected = oracle(
        &source,
        0,
        [GlaDirection::Forward; 2],
        false,
        false,
        0,
        1000,
    );
    let mut cursor = AsyncEdgeJoinCursor::new(source, plan, policy(), ok);
    let actual = run(async {
        let mut actual = Vec::new();
        while let Some(row) = cursor.next().await {
            actual.push(row.unwrap().values()[0].clone());
        }
        actual
    });
    let mut actual = actual;
    actual.sort();
    let mut values: Vec<_> = expected.into_iter().map(|row| row[3].clone()).collect();
    values.sort();
    assert_eq!(actual, values);
    assert!(
        actual.len() > actual.iter().collect::<BTreeSet<_>>().len(),
        "input duplicates survive"
    );
    let source = Source::new(63);
    let mut cursor = AsyncEdgeJoinCursor::new(
        source,
        AsyncEdgeJoinPlan::compile_sort_input(definition.plan())
            .unwrap()
            .0,
        GqlQueryPolicy::new(0, 100, 100_000, 100_000),
        ok,
    );
    assert!(matches!(
        run(cursor.next()),
        Some(Err(GqlQueryError::Rows(_)))
    ));
}

#[test]
fn invisible_candidates_are_charged_but_do_not_resurrect_as_join_bindings() {
    let mut source = Source::new(63);
    source.hidden = Some(EId(3));
    let expected = oracle(&source, 0, [GlaDirection::Forward; 2], true, false, 0, 1000);
    let text = statement(0, [GlaDirection::Forward; 2], true, false, 0, 1000, false);
    let mut cursor = AsyncEdgeJoinCursor::new(source, plan(&text), policy(), ok);
    let actual = run(async {
        let mut actual = Vec::new();
        while let Some(row) = cursor.next().await {
            actual.push(row.unwrap().values().to_vec());
        }
        actual
    });
    assert_eq!(actual, expected);
    assert!(
        cursor.row_stats().snapshot_records > 6,
        "nested candidates share root admission"
    );
}

fn selected_key(ordinal: u64) -> PropertyKeyId {
    PropertyKeyId((1_u64 << 40) | ordinal)
}

fn selected_definition(text: &str) -> PreparedGraphPattern<GraphValueRow> {
    PreparedGraphText::prepare(text, |kind, name| match (kind, name) {
        (GraphSymbolKind::Relation, "S") => Some(GraphSymbol::Relation(S)),
        (GraphSymbolKind::Property, name) if name.starts_with('p') => name[1..]
            .parse::<u64>()
            .ok()
            .map(|ordinal| GraphSymbol::Property(selected_key(ordinal))),
        _ => symbols(kind, name),
    })
    .unwrap()
    .bind_parameters(&GqlParameters::new())
    .unwrap()
}

#[test]
fn selected_join_properties_cover_every_hop_filter_and_projection() {
    for text in [
        "MATCH (a {p0:1})-[r:R]->(b {p1:2})-[s:S]->(c {p2:3}) \
         WHERE a.p3 = c.p4 AND (r.p5 > 0 OR s.p6 < 4) \
         RETURN r,a,s,c.p7 AS value,s.p8 AS score LIMIT 0",
        "MATCH (a {p0:1})<-[r:R]-(b {p1:2})-[s:S]-(c {p2:3}) \
         WHERE a.p3 = c.p4 AND (r.p5 > 0 OR s.p6 < 4) \
         RETURN r,a,s,c.p7 AS value,s.p8 AS score LIMIT 0",
        "MATCH (a {p0:1})-[r]->(b {p1:2})-[s:R|S]->(c {p2:3}) \
         WHERE a.p3 = c.p4 AND (r.p5 > 0 OR s.p6 < 4) \
         RETURN r,a,s,c.p7 AS value,s.p8 AS score LIMIT 0",
    ] {
        let definition = selected_definition(text);
        let frozen = definition.canonical_bytes();
        let compiled = AsyncEdgeJoinPlan::compile(definition.plan()).unwrap();
        assert_eq!(compiled.hop_count(), 2);
        let selected = compiled.selected_property_demand().unwrap();
        assert_eq!(
            selected.edge.keys(),
            &[selected_key(5), selected_key(6), selected_key(8)]
        );
        assert_eq!(
            selected.endpoints.keys(),
            &[
                selected_key(0),
                selected_key(1),
                selected_key(2),
                selected_key(3),
                selected_key(4),
                selected_key(7),
            ]
        );
        // The legacy complete-record API retains its conservative contract;
        // only the explicitly selected async join surface gains this proof.
        let legacy = EdgeScanPlan::compile(definition.plan()).unwrap();
        assert_eq!(legacy.property_demand(), EdgeScanPropertyDemand::Complete);
        assert!(legacy.selected_property_demand().is_none());
        assert_eq!(definition.canonical_bytes(), frozen);
    }

    let topology = plan("MATCH (a)-[r:R]-(b)-[s:R]-(a) RETURN r,a,s");
    let selected = topology.selected_property_demand().unwrap();
    assert!(selected.edge.is_empty());
    assert!(selected.endpoints.is_empty());
}

#[test]
fn selected_join_properties_include_hidden_sort_keys_at_zero_limit() {
    let definition = selected_definition(
        "MATCH (a)-[r:R]->(b)-[s:S]->(c) \
         RETURN c.p1 AS value ORDER BY r.p2 DESC,s.p3 SKIP 1 LIMIT 0",
    );
    let (compiled, tail) = AsyncEdgeJoinPlan::compile_sort_input(definition.plan()).unwrap();
    assert_eq!(tail.offset(), 1);
    assert_eq!(tail.count(), Some(0));
    let selected = compiled.selected_property_demand().unwrap();
    assert_eq!(selected.edge.keys(), &[selected_key(2), selected_key(3)]);
    assert_eq!(selected.endpoints.keys(), &[selected_key(1)]);
}

#[test]
fn selected_join_property_bounds_are_independent_and_never_truncate() {
    use crate::algebra::BindingSlot;

    let definition = prepared(CHAIN);
    let mut operators = definition.plan().operators().to_vec();
    let projection = operators
        .iter_mut()
        .find_map(|operator| match operator {
            GlaOperator::ProjectValues { columns } => Some(columns),
            _ => None,
        })
        .unwrap();
    projection.truncate(3); // The complete root/orientation/next-edge prefix.
    let keys: Vec<_> = (0..PropertySelection::CAPACITY as u64)
        .map(selected_key)
        .collect();
    for &key in &keys {
        projection.push(ValueProjection::EdgeProperty { capture: 0, key });
        projection.push(ValueProjection::Property {
            slot: BindingSlot(2),
            key,
        });
    }
    // Duplicates remain legal at the exact capacity on either family.
    projection.push(ValueProjection::EdgeProperty {
        capture: 1,
        key: keys[0],
    });
    projection.push(ValueProjection::Property {
        slot: BindingSlot(0),
        key: keys[0],
    });
    let exact = GlaPlan::from_operators(operators.clone());
    let selected = AsyncEdgeJoinPlan::compile(&exact)
        .unwrap()
        .selected_property_demand()
        .unwrap();
    assert_eq!(selected.edge.keys(), keys);
    assert_eq!(selected.endpoints.keys(), keys);

    for extra in [
        ValueProjection::EdgeProperty {
            capture: 1,
            key: selected_key(PropertySelection::CAPACITY as u64),
        },
        ValueProjection::Property {
            slot: BindingSlot(1),
            key: selected_key(PropertySelection::CAPACITY as u64),
        },
    ] {
        let mut overflow = operators.clone();
        let projection = overflow
            .iter_mut()
            .find_map(|operator| match operator {
                GlaOperator::ProjectValues { columns } => Some(columns),
                _ => None,
            })
            .unwrap();
        projection.push(extra);
        let overflow = GlaPlan::from_operators(overflow);
        let compiled = AsyncEdgeJoinPlan::compile(&overflow).unwrap();
        assert!(compiled.selected_property_demand().is_none());
    }
}

#[test]
fn selected_join_properties_include_fixed_probe_and_optional_scopes() {
    for predicate in ["EXISTS", "NOT EXISTS"] {
        let definition = selected_definition(&format!(
            "MATCH (a {{p0:1}})-[r:R]->(b) WHERE {predicate} {{ \
             MATCH (b)-[s:S]->(c {{p1:2}}) WHERE s.p2 > 0 AND b.p3 = c.p4 \
             }} RETURN r,a,b.p5 LIMIT 0",
        ));
        let compiled = AsyncEdgeJoinPlan::compile(definition.plan()).unwrap();
        let selected = compiled.selected_property_demand().unwrap();
        assert_eq!(selected.edge.keys(), &[selected_key(2)]);
        assert_eq!(
            selected.endpoints.keys(),
            &[
                selected_key(0),
                selected_key(1),
                selected_key(3),
                selected_key(4),
                selected_key(5),
            ],
        );
    }

    let definition = selected_definition(
        "MATCH (a {p0:1})-[r:R]->(b) OPTIONAL MATCH (b)-[s:S]->(c {p1:2}) \
         WHERE s.p2 > 0 AND b.p3 = c.p4 \
         RETURN r,a,s,c.p5,s.p6 ORDER BY r.p7 DESC LIMIT 0",
    );
    let (optional, _) = AsyncEdgeJoinPlan::compile_sort_input(definition.plan()).unwrap();
    let selected = optional.selected_property_demand().unwrap();
    assert_eq!(
        selected.edge.keys(),
        &[selected_key(2), selected_key(6), selected_key(7)],
    );
    assert_eq!(
        selected.endpoints.keys(),
        &[
            selected_key(0),
            selected_key(1),
            selected_key(3),
            selected_key(4),
            selected_key(5),
        ],
    );
}

#[test]
fn selected_join_properties_bound_the_entire_correlated_scope() {
    // Every key is individually legal and the last key belongs only to the
    // probe. Refuse the union's overflow instead of returning an incomplete
    // record that would silently turn TRUE into NULL/absence.
    let predicates = (0..PropertySelection::CAPACITY)
        .map(|key| format!("b.p{key} = 1"))
        .collect::<Vec<_>>()
        .join(" AND ");
    for extra in [0, PropertySelection::CAPACITY] {
        let definition = selected_definition(&format!(
            "MATCH (a)-[r:R]->(b) WHERE {predicates} AND EXISTS {{ \
             MATCH (b)-[s:S]->(c) WHERE c.p{extra} = 1 \
             }} RETURN r,a,b LIMIT 0",
        ));
        let compiled = AsyncEdgeJoinPlan::compile(definition.plan()).unwrap();
        assert_eq!(compiled.selected_property_demand().is_some(), extra == 0);
    }
}

#[test]
fn selected_join_properties_include_collection_predicates_and_hidden_order() {
    use crate::spill_set::{AsyncSpillSetPlan, AsyncSpillSetSourcePlan};

    let definition = selected_definition(
        "MATCH (a {p0:1})-[r:R]->(b) RETURN r,a,b.p1,\
         [(b)-[s:S]->(c {p2:2}) WHERE s.p3 > 0 AND b.p4 = c.p5 | s] AS edges,\
         [p = (b)-[t:S]->(d) WHERE t.p6 > 0 | p] AS paths \
         ORDER BY r.p7 DESC SKIP 1 LIMIT 0",
    );
    let frozen = definition.canonical_bytes();
    assert_eq!(
        definition
            .plan()
            .operators()
            .iter()
            .filter(|operator| matches!(operator, GlaOperator::Collect { .. }))
            .count(),
        2,
    );
    let plan =
        AsyncSpillSetPlan::compile_pattern_with_cold_element_metadata(definition.clone()).unwrap();
    let AsyncSpillSetSourcePlan::Join(compiled) = plan.source() else {
        panic!("native collections must retain their complete asynchronous join source");
    };
    let selected = compiled.selected_property_demand().unwrap();
    assert_eq!(
        selected.edge.keys(),
        &[selected_key(3), selected_key(6), selected_key(7)],
    );
    assert_eq!(
        selected.endpoints.keys(),
        &[
            selected_key(0),
            selected_key(1),
            selected_key(2),
            selected_key(4),
            selected_key(5),
        ],
    );
    let (_, tail) = AsyncEdgeJoinPlan::compile_sort_input(definition.plan()).unwrap();
    assert_eq!(tail.offset(), 1);
    assert_eq!(tail.count(), Some(0));
    assert_eq!(definition.canonical_bytes(), frozen);
}

#[test]
fn selected_collection_properties_bound_the_complete_predicate_union() {
    for (outer, local) in [("b", "c"), ("r", "s")] {
        let predicates = (0..PropertySelection::CAPACITY)
            .map(|key| format!("{outer}.p{key} = 1"))
            .collect::<Vec<_>>()
            .join(" AND ");
        for extra in [0, PropertySelection::CAPACITY] {
            let definition = selected_definition(&format!(
                "MATCH (a)-[r:R]->(b) WHERE {predicates} RETURN r,\
                 [(b)-[s:S]->(c) WHERE {local}.p{extra} = 1 | s] AS found LIMIT 0",
            ));
            let compiled = AsyncEdgeJoinPlan::compile(definition.plan()).unwrap();
            assert_eq!(compiled.selected_property_demand().is_some(), extra == 0);
        }
    }
}

#[test]
fn selected_join_properties_distinguish_fixed_collections_from_unproved_walks() {
    use crate::algebra::{GraphColumn, GraphMatchClause, GraphPatternBuilder};

    let probe = plan(
        "MATCH (a)-[r:R]->(b) WHERE EXISTS { MATCH (b)-[:R*1..2]->(c) } \
         RETURN r,a,b LIMIT 0",
    );
    assert!(probe.selected_property_demand().is_none());

    let mut outer = GraphPatternBuilder::new();
    outer.vertex("a").unwrap().vertex("b").unwrap();
    outer.edge("a", R, GlaDirection::Forward, "b").unwrap();
    outer.capture_edge("r", 0).unwrap();
    let mut inner = GraphPatternBuilder::new();
    inner.vertex("b").unwrap().vertex("c").unwrap();
    inner.edge("b", R, GlaDirection::Forward, "c").unwrap();
    let definition = outer
        .prepare_values_with_clauses(
            &[GraphMatchClause::collect(&inner, Some("c"))],
            &[
                GraphColumn::path("r", "r", GraphPathFunction::Edge),
                GraphColumn::vertex("a", "a"),
                GraphColumn::collection("found", 0),
            ],
            0,
            Some(0),
        )
        .unwrap();
    let collection = AsyncEdgeJoinPlan::compile(definition.plan()).unwrap();
    let selected = collection.selected_property_demand().unwrap();
    assert!(selected.edge.is_empty());
    assert!(selected.endpoints.is_empty());
}
