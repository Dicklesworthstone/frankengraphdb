//! Pull execution for ordered, single-vertex GLA scans.
//!
//! This is an operator cursor, not paging over an already computed result.
//! Each pull advances only until the next accepted identity. The source owns
//! one immutable, admitted generation and yields candidate identities in
//! strictly increasing order. Historical candidates may have no visible row.
//! Existing Select predicates, vertex-local Boolean/property comparisons,
//! identity tests, identity-led projection, DISTINCT/ALL, canonical order and
//! SKIP/LIMIT are admitted. Explicit ascending root-identity order also admits
//! ALL property-only output with private identity keys. Binding predicates use
//! the ordinary GLA evaluator,
//! including its eager operands and governed scalar-expression scratch.
//! Correlated/independent fixed-hop EXISTS/NOT EXISTS share the probe kernel;
//! their private bindings neither multiply nor change the ordered outer row.
//! Correlated fixed-edge Collect scopes reuse that same indexed traversal
//! and retain one bounded, metered witness list per group until projection.
//! Identified scopes keep EId witness order. Anonymous single-hop scopes with
//! infallible predicates normalize raw values to the eager endpoint order.
//! Unsupported operators refuse before a source is driven; there is no eager
//! fallback, AST interpreter, alternate property semantics or storage model.
//!
//! Previous successful pulls remain delivered after a later error. The error
//! is emitted once, permanently fuses the cursor, and drops its source. Closing
//! or dropping provides backpressure without scanning the unused suffix. This
//! does not promise a server lease, restart token, spill, or byte-memory limit.

use crate::algebra::{GlaOperator, GlaPlan, GraphValue, ValueProjection, VertexPredicate};
use crate::{
    GlaExecutionEvent, GlaExecutionStats, GqlBudgetDimension, GqlExecutionStats, GqlQueryError,
    GqlQueryPolicy,
};
use fgdb_delta_types::{LabelId, PropertyKeyId, PropertySelection};
use fgdb_types::{CanonicalPropertyValue, CanonicalScalar, CommitSeq, EId, VId};
use std::iter::FusedIterator;
use std::sync::Arc;

pub mod aggregate;
mod asynchronous;
pub use asynchronous::{
    AsyncVertexCandidate, AsyncVertexProbeCursor, AsyncVertexProbePlan,
    AsyncVertexProjectionCursor, AsyncVertexProjectionPlan, AsyncVertexScanCursor,
    AsyncVertexScanEvent, AsyncVertexScanOutput, AsyncVertexScanPlan, AsyncVertexScanRecord,
    AsyncVertexScanSource, AsyncVertexSpillAggregateCursor, AsyncVertexSpillAggregatePlan,
};
mod output;
mod probe;
mod record;
pub use output::VertexScanOutput;
pub use record::VertexScanRecord;

/// Property fields observed by the complete compiled single-vertex evaluator.
/// This projection proof grants no authority: every source still supplies the
/// same-cut identity and labels and performs its normal visibility admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VertexScanPropertyDemand {
    /// No vertex property is read.
    Topology,
    /// Every property read belongs to this bounded set on the scanned vertex.
    Properties(PropertySelection),
    /// The key bound is exceeded, a graph probe, or an unproved program.
    Complete,
}

impl VertexScanPropertyDemand {
    fn with_vertex_property(self, key: PropertyKeyId) -> Self {
        match self {
            Self::Topology => Self::Properties(PropertySelection::one(key)),
            Self::Properties(mut selected) => {
                if selected.insert(key).is_ok() {
                    Self::Properties(selected)
                } else {
                    Self::Complete
                }
            }
            Self::Complete => Self::Complete,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VertexScanBuildError {
    /// GLA instruction position, never source text or a graph identity.
    pub operator: usize,
}
impl core::fmt::Display for VertexScanBuildError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "operator {} is outside the ordered vertex-stream profile",
            self.operator
        )
    }
}
impl core::error::Error for VertexScanBuildError {}

#[derive(Clone)]
enum Test {
    Predicate(VertexPredicate),
    Identity(bool),
    Binding(GlaOperator),
    Probe(Arc<crate::edge_stream::Probe>),
    Collect(Arc<crate::edge_stream::Collection>),
}

/// Checked physical specialization of an existing GLA definition.
/// Preparation owns its predicates; polling neither reparses nor rebinds.
#[derive(Clone)]
pub struct VertexScanPlan<Row = VId> {
    empty: bool,
    tests: Arc<[Test]>,
    offset: u64,
    count: Option<u64>,
    projection: Arc<GlaOperator>,
    // Anonymous single-hop scopes use the eager lane's endpoint order.
    endpoint_ordered_collections: bool,
    // Public rows trim only after the complete governed projection. Blocking
    // consumers retain every evaluation cell for their own terminal clauses.
    visible_columns: Option<usize>,
    output: core::marker::PhantomData<fn() -> Row>,
}
impl<Row: VertexScanOutput> VertexScanPlan<Row> {
    pub fn compile(plan: &GlaPlan<Row>) -> Result<Self, VertexScanBuildError> {
        Self::compile_with_projection(plan, None, true, Row::accepts_projection)
    }

    /// Whether execution needs independently positioned graph reads. A host
    /// can retain its indexed source for these plans while using a lazy patch
    /// merge for a plain scan, without repeatedly seeking every source patch
    /// for each correlated or independent probe or collected neighborhood.
    #[must_use]
    pub fn has_graph_probes(&self) -> bool {
        self.tests
            .iter()
            .any(|test| matches!(test, Test::Probe(_) | Test::Collect(_)))
    }

    /// Whether the complete compiled evaluator may inspect a vertex property.
    /// Hidden ordering cells and aggregate inputs participate.
    #[must_use]
    pub fn requires_properties(&self) -> bool {
        self.property_demand() != VertexScanPropertyDemand::Topology
    }

    /// Prove the fields used by every local predicate and projection cell.
    /// Boolean programs include all eager operands, even inputs of unselected
    /// scalar branches. Repeated uses of an exact key share a selected field;
    /// a key-set overflow, graph probe or unknown operation requires complete
    /// records. The bounded selection itself needs no allocation.
    ///
    /// The local compiler proves every accepted binding and projected property
    /// belongs to slot zero, the one physical vertex. This proof never removes,
    /// evaluates or reorders an instruction, including on an empty output page.
    #[must_use]
    pub fn property_demand(&self) -> VertexScanPropertyDemand {
        use VertexScanPropertyDemand::{Complete, Topology};

        let mut demand = Topology;
        for test in self.tests.iter() {
            match test {
                Test::Predicate(VertexPredicate::HasLabel(_)) | Test::Identity(_) => {}
                Test::Predicate(
                    VertexPredicate::IntegerProperty { key, .. }
                    | VertexPredicate::ScalarProperty { key, .. }
                    | VertexPredicate::PropertyNull { key, .. },
                ) => demand = demand.with_vertex_property(*key),
                Test::Binding(GlaOperator::CompareProperties {
                    left_key,
                    right_key,
                    ..
                }) => {
                    demand = demand
                        .with_vertex_property(*left_key)
                        .with_vertex_property(*right_key);
                }
                Test::Binding(GlaOperator::SelectBoolean { expression }) => {
                    if expression.referenced_edge_properties().next().is_some() {
                        return Complete;
                    }
                    for (_, key) in expression.referenced_vertex_properties() {
                        demand = demand.with_vertex_property(key);
                    }
                }
                Test::Binding(_) | Test::Probe(_) | Test::Collect(_) => return Complete,
            }
        }
        match self.projection.as_ref() {
            GlaOperator::Project { .. } => {}
            GlaOperator::ProjectValues { columns } => {
                for column in columns {
                    match column {
                        ValueProjection::Vertex { .. } => {}
                        ValueProjection::Property { key, .. } => {
                            demand = demand.with_vertex_property(*key);
                        }
                        _ => return Complete,
                    }
                }
            }
            _ => return Complete,
        }
        demand
    }

    /// Infallible root predicates that precede every Boolean expression and
    /// existence probe. A source may use an exact candidate superset for one
    /// of these predicates, but must keep the ordinary visible-row checks.
    /// Later predicates cannot prune roots: doing so could hide an earlier
    /// expression or probe error. Source authorization still controls which
    /// property indexes may be consulted.
    pub fn leading_root_predicates(&self) -> impl Iterator<Item = &VertexPredicate> {
        self.tests
            .iter()
            .take_while(|test| matches!(test, Test::Predicate(_) | Test::Identity(_)))
            .filter_map(|test| match test {
                Test::Predicate(predicate) => Some(predicate),
                _ => None,
            })
    }

    /// A direct STARTS WITH conjunct in the first Boolean expression, after
    /// only infallible root predicates. Every scalar-expression conjunct must
    /// be a direct prefix test, so nontext values are UNKNOWN and no arithmetic
    /// sibling can be skipped. A source must prove compatible text ordering.
    /// Later Boolean expressions and probes are never crossed by this accessor.
    #[must_use]
    pub fn leading_root_prefix(&self) -> Option<(PropertyKeyId, &str)> {
        for test in self.tests.iter() {
            match test {
                Test::Predicate(_) | Test::Identity(_) => {}
                Test::Binding(GlaOperator::SelectBoolean { expression }) => {
                    return expression.starts_with_conjunct();
                }
                _ => return None,
            }
        }
        None
    }

    /// A necessary literal-membership bound from the first Boolean expression.
    /// Only infallible root predicates may precede it. Sources must prove the
    /// expression's property domain has no stored collections before pruning:
    /// scalar-value conversion may otherwise raise on a nonmatching row.
    /// The original Boolean program remains the visible-row predicate.
    #[must_use]
    pub fn leading_root_membership(&self) -> Option<&crate::algebra::BoundBooleanExpression> {
        for test in self.tests.iter() {
            match test {
                Test::Predicate(_) | Test::Identity(_) => {}
                Test::Binding(GlaOperator::SelectBoolean { expression }) => {
                    let _ = expression.literal_membership_conjunct()?;
                    return Some(expression);
                }
                _ => return None,
            }
        }
        None
    }

    // Private to this operator family. A checked global numeric aggregate may
    // consume an unordered value projection; ordinary row streams still prove
    // the requested canonical order through their sealed output profile.
    // Complete explicit source-identity orders may retain private key cells;
    // blocking sort inputs preserve all evaluation cells for their own tail.
    fn compile_with_projection(
        plan: &GlaPlan<Row>,
        sort_tail: Option<&crate::scan_stream::ScanSortTail>,
        public_rows: bool,
        accepts_projection: impl FnOnce(&GlaOperator, &GlaOperator) -> bool,
    ) -> Result<Self, VertexScanBuildError> {
        let operators = plan.operators();
        let empty = match operators.first() {
            Some(GlaOperator::ScanVertices) => false,
            Some(GlaOperator::Empty) => true,
            _ => return Err(VertexScanBuildError { operator: 0 }),
        };
        let mut at = 1;
        let mut tests = Vec::new();
        loop {
            match operators.get(at) {
                Some(GlaOperator::Probe { .. }) => {
                    let (probe, end) = crate::edge_stream::Probe::compile(operators, at, 1)
                        .map_err(|error| VertexScanBuildError {
                            operator: error.operator,
                        })?;
                    tests.push(Test::Probe(Arc::new(probe)));
                    at = end;
                }
                Some(GlaOperator::Collect { .. }) => {
                    let (collection, end) = crate::edge_stream::Collection::compile(
                        operators, at, 1,
                    )
                    .map_err(|error| VertexScanBuildError {
                        operator: error.operator,
                    })?;
                    // Identified plans keep the walker's EId witness order.
                    // A single anonymous hop can normalize its retained raw
                    // values before any fallible computed projection. Other
                    // endpoint-only bodies remain outside this profile.
                    if !plan.requires_identified_edges()
                        && !probe::endpoint_ordered_collection(&operators[at + 1..end])
                    {
                        return Err(VertexScanBuildError { operator: at });
                    }
                    if tests.iter().any(|test| {
                        matches!(test, Test::Collect(prior) if prior.group == collection.group)
                    }) {
                        return Err(VertexScanBuildError { operator: at });
                    }
                    tests.push(Test::Collect(Arc::new(collection)));
                    at = end;
                }
                Some(GlaOperator::Select { slot, predicates }) if slot.ordinal() == 0 => {
                    tests.extend(predicates.iter().cloned().map(Test::Predicate));
                }
                Some(GlaOperator::VertexIdentity { left, right, equal })
                    if left.ordinal() == 0 && right.ordinal() == 0 =>
                {
                    tests.push(Test::Identity(*equal));
                }
                Some(GlaOperator::SelectBoolean { expression }) => {
                    // Audit every bound operand while taking the owned copy.
                    // A captured edge or another slot must never become a
                    // missing property on the one vertex this cursor owns.
                    let mut local = !expression.contains_captured_edge();
                    let expression = expression.remap(|slot| {
                        local &= slot.ordinal() == 0;
                        slot
                    });
                    if !local {
                        return Err(VertexScanBuildError { operator: at });
                    }
                    tests.push(Test::Binding(GlaOperator::SelectBoolean { expression }));
                }
                Some(operator @ GlaOperator::CompareProperties { left, right, .. })
                    if left.ordinal() == 0 && right.ordinal() == 0 =>
                {
                    tests.push(Test::Binding(operator.clone()));
                }
                Some(GlaOperator::Project { .. } | GlaOperator::ProjectValues { .. }) => break,
                _ => return Err(VertexScanBuildError { operator: at }),
            }
            at += 1;
        }
        let projection_at = at;
        if let GlaOperator::ProjectValues { columns } = &operators[projection_at]
            && columns.iter().any(|column| {
                matches!(column, ValueProjection::Collected { group }
                if !tests.iter().any(|test| {
                    matches!(test, Test::Collect(collection) if collection.group == *group as usize)
                }))
            })
        {
            return Err(VertexScanBuildError {
                operator: projection_at,
            });
        }
        at += 1;
        let distinct = matches!(operators.get(at), Some(GlaOperator::Distinct));
        if distinct {
            at += 1;
        }
        let Some(order) = operators.get(at) else {
            return Err(VertexScanBuildError { operator: at });
        };
        // The old canonical profile keeps its unique visible identity. An
        // explicit identity order may instead keep that key private, provided
        // the ALL projection preserves every source occurrence.
        let explicit_identity = public_rows
            && Row::accepts_explicit_projection(
                &operators[projection_at],
                order,
                plan.visible_columns,
                distinct,
            );
        if !explicit_identity
            && ((plan.visible_columns.is_some() && sort_tail.is_none())
                || !accepts_projection(&operators[projection_at], order))
        {
            return Err(VertexScanBuildError { operator: at });
        }
        at += 1;
        let Some(GlaOperator::Limit { offset, count }) = operators.get(at) else {
            return Err(VertexScanBuildError { operator: at });
        };
        if at + 1 != operators.len() {
            return Err(VertexScanBuildError { operator: at + 1 });
        }
        Ok(Self {
            empty,
            tests: tests.into(),
            offset: *offset,
            count: *count,
            projection: Arc::new(operators[projection_at].clone()),
            endpoint_ordered_collections: !plan.requires_identified_edges(),
            visible_columns: if public_rows {
                plan.visible_columns
            } else {
                None
            },
            output: core::marker::PhantomData,
        })
    }

    fn accepts<S: VertexScanSource, C>(
        &self,
        vid: VId,
        row: VertexScanRow<'_>,
        source: &S,
        control: &mut impl FnMut(VertexScanEvent) -> ScanResult<(), S::Error, C>,
        record: &mut impl FnMut() -> ScanResult<(), S::Error, C>,
    ) -> ScanResult<Option<Vec<Option<GraphValue>>>, S::Error, C> {
        let mut collected = Vec::new();
        for test in self.tests.iter() {
            control(VertexScanEvent::Work)?;
            match test {
                Test::Probe(probe) => {
                    if !self::probe::accepts(probe, vid, source, control, record)? {
                        return Ok(None);
                    }
                }
                Test::Collect(collection) => {
                    while collected.len() <= collection.group {
                        control(VertexScanEvent::ScratchEntry)?;
                        collected.push(None);
                    }
                    collected[collection.group] = Some(self::probe::collect(
                        collection,
                        self.endpoint_ordered_collections,
                        vid,
                        source,
                        control,
                        record,
                    )?);
                }
                native if !accepts_native_test(native, vid, row, control)? => return Ok(None),
                _ => {}
            }
        }
        Ok(Some(collected))
    }

    // The synchronous and asynchronous source drivers enter this SAME row
    // kernel. Allocation admission belongs to the host and happens only after
    // filtering, SKIP and output-budget admission, before any projection copy.
    fn project_record<const EMIT: bool, S, F, C, Guard>(
        &self,
        vid: VId,
        row: VertexScanRow<'_>,
        source: &S,
        skip: &mut u64,
        meter: &mut Meter<F>,
        controls: (
            impl FnOnce(&mut Meter<F>) -> ScanResult<Guard, S::Error, C>,
            impl FnMut(VertexScanEvent) -> Result<(), S::Error>,
        ),
    ) -> ScanResult<Option<(Row, Guard)>, S::Error, C>
    where
        S: VertexScanSource,
        F: FnMut() -> Result<(), C>,
    {
        let (reserve, mut observe) = controls;
        let accepted = {
            let metered = std::cell::RefCell::new(&mut *meter);
            let observer = std::cell::RefCell::new(&mut observe);
            self.accepts(
                vid,
                row,
                source,
                &mut |event| {
                    row_event(
                        &mut metered.borrow_mut(),
                        &mut **observer.borrow_mut(),
                        event,
                    )
                },
                &mut || metered.borrow_mut().record(),
            )?
        };
        let Some(collected) = accepted else {
            return Ok(None);
        };
        self.project_accepted::<EMIT, _, _, _, _>(
            vid,
            row,
            &collected,
            skip,
            meter,
            (reserve, |_, event| observe(event)),
        )
    }

    // Both asynchronous intake contracts reuse this exact post-predicate
    // kernel. Scope completion cannot skip window, budget or projection work.
    // The output owner is available to the observer so retained collection
    // copies can stay charged after the source record has been released.
    fn project_accepted<const EMIT: bool, E, F, C, Guard>(
        &self,
        vid: VId,
        row: VertexScanRow<'_>,
        collected: &[Option<GraphValue>],
        skip: &mut u64,
        meter: &mut Meter<F>,
        controls: (
            impl FnOnce(&mut Meter<F>) -> ScanResult<Guard, E, C>,
            impl FnMut(&mut Guard, VertexScanEvent) -> Result<(), E>,
        ),
    ) -> ScanResult<Option<(Row, Guard)>, E, C>
    where
        F: FnMut() -> Result<(), C>,
    {
        let (reserve, mut observe) = controls;
        meter.event(VertexScanEvent::Work)?;
        if *skip != 0 {
            *skip -= 1;
            return Ok(None);
        }
        if EMIT {
            let _ = meter.next_result_count()?;
        }
        let mut guard = reserve(meter)?;
        let value = Row::project(vid, row, &self.projection, collected, &mut |event| {
            row_event(meter, &mut |event| observe(&mut guard, event), event)
        })?;
        if EMIT {
            meter.emit()?;
        } else {
            meter.event(VertexScanEvent::Work)?;
        }
        Ok(Some((value.retain_visible(self.visible_columns), guard)))
    }
}

fn accepts_native_test<E, C>(
    test: &Test,
    vid: VId,
    row: VertexScanRow<'_>,
    control: &mut impl FnMut(VertexScanEvent) -> ScanResult<(), E, C>,
) -> ScanResult<bool, E, C> {
    match test {
        Test::Identity(equal) => Ok(*equal),
        Test::Binding(operator) => accepts_binding(operator, vid, row, control),
        Test::Predicate(predicate) => {
            for _ in 0..predicate.comparison_work_units() {
                control(VertexScanEvent::Work)?;
            }
            let (label, property) = match predicate {
                VertexPredicate::HasLabel(wanted) => {
                    let found = seek(row.labels, wanted, |label| *label, control)?;
                    (found.copied(), None)
                }
                _ => {
                    let key = predicate.property_key().expect("property predicate");
                    let found = seek(row.properties, &key, |entry| entry.0, control)?;
                    (None, found.map(|(key, value)| (*key, value)))
                }
            };
            Ok(predicate.matches_borrowed(label, property))
        }
        Test::Probe(_) | Test::Collect(_) => {
            unreachable!("the selected source contract owns graph reads")
        }
    }
}

fn row_event<F, E, C>(
    meter: &mut Meter<F>,
    observe: &mut impl FnMut(VertexScanEvent) -> Result<(), E>,
    event: VertexScanEvent,
) -> ScanResult<(), E, C>
where
    F: FnMut() -> Result<(), C>,
{
    meter.event(event)?;
    // Resource refusal remains a source error, never a Boolean UNKNOWN or an
    // absent property. The logical allowance is checked before byte admission.
    observe(event).map_err(|error| GqlQueryError::Source(VertexScanError::Source(error)))
}

/// Reuse the bound evaluator rather than interpreting a second expression
/// language. Both its property callback and its instruction/payload controls
/// borrow the SAME meter, briefly and sequentially. No RefCell borrow survives
/// a callback, so a property lookup cannot re-enter a borrowed control.
fn accepts_binding<E: From<crate::GraphIntegerError>>(
    operator: &GlaOperator,
    vid: VId,
    row: VertexScanRow<'_>,
    control: &mut impl FnMut(VertexScanEvent) -> Result<(), E>,
) -> Result<bool, E> {
    let control = std::cell::RefCell::new(control);
    crate::algebra_exec::compare_properties(
        operator,
        &[Some(vid)],
        &mut |_, key| {
            seek(row.properties, &key, |entry| entry.0, &mut |event| {
                control.borrow_mut()(event)
            })
            .map(|entry| entry.map(|(_, value)| value))
        },
        &mut |event| {
            // Predicates do not release rows. Only Meter::emit, after the
            // complete projection and SKIP/LIMIT, changes ResultRows.
            control.borrow_mut()(match event {
                GlaExecutionEvent::ScratchEntry => VertexScanEvent::ScratchEntry,
                GlaExecutionEvent::Work | GlaExecutionEvent::ResultRow => VertexScanEvent::Work,
            })
        },
    )
}

impl<Row> core::fmt::Debug for VertexScanPlan<Row> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("VertexScanPlan([REDACTED])")
    }
}

fn seek<'a, T, K: Ord, E>(
    values: &'a [T],
    wanted: &K,
    key: impl Fn(&T) -> K,
    control: &mut impl FnMut(VertexScanEvent) -> Result<(), E>,
) -> Result<Option<&'a T>, E> {
    let (mut low, mut high) = (0, values.len());
    while low < high {
        control(VertexScanEvent::Work)?;
        let middle = low + (high - low) / 2;
        match key(&values[middle]).cmp(wanted) {
            core::cmp::Ordering::Less => low = middle + 1,
            core::cmp::Ordering::Greater => high = middle,
            core::cmp::Ordering::Equal => return Ok(Some(&values[middle])),
        }
    }
    Ok(None)
}

/// Borrowed fields from one already admitted visible vertex. Both slices are
/// canonically sorted with unique label/property keys. No payload is copied.
#[derive(Clone, Copy)]
pub struct VertexScanRow<'a> {
    pub labels: &'a [LabelId],
    /// Stored values: scalars, Lists and Maps (fgdb-k3nub).
    pub properties: &'a [(PropertyKeyId, CanonicalPropertyValue)],
}
impl core::fmt::Debug for VertexScanRow<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("VertexScanRow([REDACTED])")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VertexScanEvent {
    Work,
    ScratchEntry,
}

/// Source effects and caller controls remain distinct; neither becomes a
/// missing row. Implementations must propagate each refused control unchanged.
#[derive(Debug)]
pub enum VertexScanSourceError<E, C> {
    Source(E),
    Control(C),
}

/// An immutable, admitted source. This trait is an execution seam, NOT an
/// authentication interface: implementing it does not confer graph authority.
/// next_vertex must yield every candidate once in increasing VId order; vertex
/// resolves only that identity at snapshot_seq, including absence/retirement.
/// Controls precede source work or scratch growth. No I/O may bypass its host's
/// purpose context, and unvalidated raw records must not enter this interface.
pub trait VertexScanSource {
    type Error;
    fn snapshot_seq(&self) -> CommitSeq;
    fn next_vertex<C>(
        &mut self,
        control: &mut impl FnMut(VertexScanEvent) -> Result<(), C>,
    ) -> Result<Option<VId>, VertexScanSourceError<Self::Error, C>>;

    /// Recheck an optional root candidate restriction against an already
    /// resolved visible row. A scoped adapter must admit the row's authority
    /// before calling this method and may use a poll-only control so stale
    /// historical index entries do not consume candidate allowances.
    /// This does not replace ordinary predicates or narrow independent probes.
    fn root_is_candidate<C>(
        &self,
        _row: &VertexScanRow<'_>,
        _control: &mut impl FnMut(VertexScanEvent) -> Result<(), C>,
    ) -> Result<bool, VertexScanSourceError<Self::Error, C>> {
        Ok(true)
    }

    /// A cooperative consumer asks for one source examination at a time.
    /// Sources which internally filter a directory override this to return a
    /// skipped identity instead of synchronously consuming its unread suffix.
    /// Skips spend no candidate/result allowance. The ordinary source contract
    /// remains the default for sources that already return one history per call.
    fn next_vertex_step<C>(
        &mut self,
        control: &mut impl FnMut(VertexScanEvent) -> Result<(), C>,
    ) -> Result<crate::scan_stream::SourceStep<VId>, VertexScanSourceError<Self::Error, C>> {
        self.next_vertex(control).map(|next| match next {
            Some(vid) => crate::scan_stream::SourceStep::Item(vid),
            None => crate::scan_stream::SourceStep::Exhausted,
        })
    }
    fn vertex<'a, C>(
        &'a self,
        vid: VId,
        control: &mut impl FnMut(VertexScanEvent) -> Result<(), C>,
    ) -> Result<Option<VertexScanRow<'a>>, VertexScanSourceError<Self::Error, C>>;

    /// Resolve a root or probe candidate as borrowed fields or an owned,
    /// source-masked record. The default preserves zero-copy reads and controls.
    /// Owned records live only through this binding's tests/projection. Sources
    /// overriding this seam must apply the SAME policy in vertex_property;
    /// owning metadata alone is not authority over a different lookup route.
    fn vertex_record<'a, C>(
        &'a self,
        vid: VId,
        control: &mut impl FnMut(VertexScanEvent) -> Result<(), C>,
    ) -> Result<Option<VertexScanRecord<'a>>, VertexScanSourceError<Self::Error, C>> {
        self.vertex(vid, control)
            .map(|row| row.map(VertexScanRecord::Borrowed))
    }

    /// Borrow one admitted property without cloning a complete masked record.
    /// None means the vertex itself is absent; Some(None) means its property
    /// is absent or masked. Probe comparisons must not confuse a missing bound
    /// vertex with SQL NULL. Scoped sources override this route or refuse raw
    /// vertex(), and keep authorization/visibility tied to the same source cut.
    /// Defaults retain the original record lookup and governed binary search.
    fn vertex_property<'a, C>(
        &'a self,
        vid: VId,
        key: PropertyKeyId,
        control: &mut impl FnMut(VertexScanEvent) -> Result<(), C>,
    ) -> Result<Option<Option<&'a CanonicalPropertyValue>>, VertexScanSourceError<Self::Error, C>>
    {
        let Some(row) = self.vertex(vid, control)? else {
            return Ok(None);
        };
        seek(row.properties, &key, |entry| entry.0, control)
            .map(|entry| Some(entry.map(|(_, value)| value)))
            .map_err(VertexScanSourceError::Control)
    }

    /// Strict successor for an independent probe's caller-owned VId position.
    /// Unlike next_vertex(), this never moves the outer scan. Yield candidate
    /// histories (including isolates); vertex_record resolves their visibility.
    /// Implementations must retain the same snapshot and propagate controls.
    fn next_probe_vertex<C>(
        &self,
        _after: Option<VId>,
        _control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<VId>, crate::edge_stream::EdgeExpansionSourceError<Self::Error, C>> {
        Err(crate::edge_stream::EdgeExpansionSourceError::Unavailable)
    }

    /// Optional indexed probe access, at the SAME immutable cut as vertex().
    /// Return incident EIds strictly after `after`, in increasing order. The
    /// probe rechecks actual visibility, orientation and relation; historical
    /// supersets are legal, omissions and duplicates are not. Positions belong
    /// to the probe, never to the outer vertex scan. No neighbor bag is needed.
    /// Unsupported lookup MUST refuse, not report an empty neighborhood.
    fn next_probe_edge<C>(
        &self,
        _endpoint: VId,
        _direction: crate::algebra::GlaDirection,
        _after: Option<EId>,
        _control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<EId>, crate::edge_stream::EdgeExpansionSourceError<Self::Error, C>> {
        Err(crate::edge_stream::EdgeExpansionSourceError::Unavailable)
    }

    /// Relation-aware incidence admission for the checked probe expansion.
    /// The source may refuse a denied relation before opening any incidence
    /// directory. The default preserves the original lookup and event order;
    /// candidate edges are still rechecked for their actual relation/visibility.
    /// A missing allowed index must remain Unavailable, never an empty domain.
    /// This does not authorize vertex(), vertex_record(), or probe_edge().
    fn next_probe_edge_for_relation<C>(
        &self,
        endpoint: VId,
        _relation: crate::algebra::EdgeRelation,
        direction: crate::algebra::GlaDirection,
        after: Option<EId>,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<EId>, crate::edge_stream::EdgeExpansionSourceError<Self::Error, C>> {
        self.next_probe_edge(endpoint, direction, after, control)
    }

    /// Resolve one probe candidate using the same admitted generation. This
    /// second optional seam also refuses by default: implementing incidence
    /// alone cannot turn an unavailable edge reader into NOT EXISTS success.
    fn probe_edge<'a, C>(
        &'a self,
        _eid: EId,
        _control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<
        Option<crate::edge_stream::EdgeScanRow<'a>>,
        crate::edge_stream::EdgeExpansionSourceError<Self::Error, C>,
    > {
        Err(crate::edge_stream::EdgeExpansionSourceError::Unavailable)
    }

    /// Borrow a selected relationship property at the SAME admitted cut as
    /// probe_edge(). None is an absent edge; Some(None) is an absent or masked
    /// field on a present edge. An unavailable reader must refuse, not invent
    /// either answer. Private captures authorize no additional source access.
    ///
    /// The default preserves ordinary borrowed records and their controlled
    /// field search. A topology-only or scope-masked source must override this
    /// method with its own admitted field lookup (or refuse), rather than let
    /// omitted payloads masquerade as missing properties. Source authorization
    /// precedes payload inspection, work accounting and any value copy.
    fn probe_edge_property<'a, C>(
        &'a self,
        eid: EId,
        key: PropertyKeyId,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<
        Option<Option<&'a CanonicalPropertyValue>>,
        crate::edge_stream::EdgeExpansionSourceError<Self::Error, C>,
    > {
        let Some(row) = self.probe_edge(eid, control)? else {
            return Ok(None);
        };
        seek(row.properties, &key, |entry| entry.0, &mut |event| {
            control(match event {
                VertexScanEvent::Work => GlaExecutionEvent::Work,
                VertexScanEvent::ScratchEntry => GlaExecutionEvent::ScratchEntry,
            })
        })
        .map(|entry| Some(entry.map(|(_, value)| value)))
        .map_err(|error| {
            crate::edge_stream::EdgeExpansionSourceError::Read(VertexScanSourceError::Control(
                error,
            ))
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VertexScanState {
    Open,
    Exhausted,
    Closed,
    Failed,
}

#[derive(Debug)]
pub enum VertexScanError<E> {
    Source(E),
    Plan(VertexScanBuildError),
    /// The source repeated or reversed an identity; no bad row is delivered.
    NonIncreasingIdentity,
    /// Async intake must admit exactly the identity it then returns, before
    /// resolving its payload. Missing, repeated or mismatched admission fails.
    InvalidCandidateAdmission,
    CounterExhausted,
    /// Structural probe failure. Actual source errors remain Source(E), so
    /// native I/O classification and interruption handling stay unchanged.
    Probe(crate::edge_stream::EdgeScanError<E>),
}
impl<E: core::fmt::Display> core::fmt::Display for VertexScanError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Source(error) => error.fmt(f),
            Self::Plan(error) => error.fmt(f),
            Self::Probe(error) => error.fmt(f),
            Self::NonIncreasingIdentity => {
                f.write_str("vertex stream source is not strictly increasing")
            }
            Self::InvalidCandidateAdmission => {
                f.write_str("vertex stream source violated candidate admission")
            }
            Self::CounterExhausted => f.write_str("vertex stream counter exhausted"),
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for VertexScanError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Source(error) => Some(error),
            Self::Plan(error) => Some(error),
            Self::Probe(error) => Some(error),
            _ => None,
        }
    }
}

type ScanResult<T, E, C> = Result<T, GqlQueryError<VertexScanError<E>, C>>;

struct Meter<F> {
    checkpoint: F,
    policy: GqlQueryPolicy,
    rows: GqlExecutionStats,
    evaluator: GlaExecutionStats,
}
impl<F> Meter<F> {
    fn control<C>(
        &mut self,
        event: VertexScanEvent,
    ) -> Result<(), GqlQueryError<core::convert::Infallible, C>>
    where
        F: FnMut() -> Result<(), C>,
    {
        (self.checkpoint)().map_err(GqlQueryError::Interrupted)?;
        self.evaluator
            .charge_event(
                self.policy.evaluator,
                match event {
                    VertexScanEvent::Work => GlaExecutionEvent::Work,
                    VertexScanEvent::ScratchEntry => GlaExecutionEvent::ScratchEntry,
                },
            )
            .map_err(GqlQueryError::Evaluator)
    }
    fn event<E, C>(&mut self, event: VertexScanEvent) -> ScanResult<(), E, C>
    where
        F: FnMut() -> Result<(), C>,
    {
        self.control(event)
            .map_err(|error| error.map_source(|never| match never {}))
    }
    fn record<E, C>(&mut self) -> ScanResult<(), E, C> {
        let count = self
            .rows
            .snapshot_records
            .checked_add(1)
            .ok_or(GqlQueryError::Source(VertexScanError::CounterExhausted))?;
        self.policy
            .rows
            .check(GqlBudgetDimension::SnapshotRecords, count)
            .map_err(GqlQueryError::Rows)?;
        self.rows.snapshot_records = count;
        Ok(())
    }
    fn next_result_count<E, C>(&self) -> ScanResult<u64, E, C> {
        let count = self
            .rows
            .result_rows
            .checked_add(1)
            .ok_or(GqlQueryError::Source(VertexScanError::CounterExhausted))?;
        self.policy
            .rows
            .check(GqlBudgetDimension::ResultRows, count)
            .map_err(GqlQueryError::Rows)?;
        Ok(count)
    }
    fn emit<E, C>(&mut self) -> ScanResult<(), E, C>
    where
        F: FnMut() -> Result<(), C>,
    {
        let count = self.next_result_count()?;
        // Last fallible boundary before the caller receives this complete row.
        self.event(VertexScanEvent::Work)?;
        self.rows.result_rows = count;
        Ok(())
    }
}

/// A single-owner pull cursor. Source and predicate work share one cumulative
/// allowance across ALL pulls; collecting another page cannot reset it.
/// SnapshotRecords counts examined candidate identity histories (even when
/// invisible at the cut), plus each examined probe vertex/edge history before its
/// fields are resolved. Repeat probe examinations are charged again. ResultRows
/// counts emitted rows AFTER predicates and SKIP/LIMIT. This is not the
/// eager executor's complete-table admission count. Work/scratch are logical
/// controls, not allocator bytes, source residency, or caller collection space.
///
/// At most one source record (borrowed or owned) and one projected result are
/// live in the root pull path; the source may retain an entire shared immutable
/// database generation. Probe records are similarly temporary; scalar callbacks
/// borrow only fields admitted by their source's matching scope.
/// LIMIT exhaustion does not prefetch a later candidate. Natural EOF is known
/// on the first pull past the final result. An error is terminal, never EOF.
pub struct VertexScanCursor<S, F, Row = VId> {
    source: Option<S>,
    plan: VertexScanPlan<Row>,
    meter: Meter<F>,
    snapshot_seq: CommitSeq,
    last: Option<VId>,
    skip: u64,
    projected_rows: u64,
    state: VertexScanState,
    advancing: bool,
}
impl<S: VertexScanSource, F, Row: VertexScanOutput> VertexScanCursor<S, F, Row> {
    /// Pure construction: no source scan or checkpoint occurs until a pull.
    /// Database adapters admit ownership/frontier and QueryCx before this call.
    pub fn new(
        source: S,
        plan: VertexScanPlan<Row>,
        policy: GqlQueryPolicy,
        checkpoint: F,
    ) -> Self {
        Self {
            snapshot_seq: source.snapshot_seq(),
            skip: plan.offset,
            source: Some(source),
            plan,
            meter: Meter {
                checkpoint,
                policy,
                rows: GqlExecutionStats {
                    snapshot_records: 0,
                    result_rows: 0,
                },
                evaluator: GlaExecutionStats::default(),
            },
            last: None,
            projected_rows: 0,
            state: VertexScanState::Open,
            advancing: false,
        }
    }
    #[must_use]
    pub fn snapshot_seq(&self) -> CommitSeq {
        self.snapshot_seq
    }
    #[must_use]
    pub fn state(&self) -> VertexScanState {
        self.state
    }
    #[must_use]
    pub fn row_stats(&self) -> GqlExecutionStats {
        self.meter.rows
    }
    #[must_use]
    pub fn evaluator_stats(&self) -> GlaExecutionStats {
        self.meter.evaluator
    }
    /// Idempotent close drops the pinned source without reading its suffix.
    /// Completed/failed state and all counters remain inspectable unchanged.
    pub fn close(&mut self) {
        if self.state == VertexScanState::Open {
            self.state = VertexScanState::Closed;
        }
        self.source = None;
        self.advancing = false;
    }

    /// Examine at most 64 root candidates before yielding. Invisible and
    /// predicate-rejected histories count toward the cooperative quantum,
    /// while their ordinary logical admission remains unchanged. Source
    /// callbacks and one row's probes/projection remain governed synchronous
    /// operations; this is not a wall-clock bound.
    pub fn poll_next<C>(
        &mut self,
        context: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Option<ScanResult<Row, S::Error, C>>>
    where
        F: FnMut() -> Result<(), C>,
    {
        if self.state != VertexScanState::Open {
            return core::task::Poll::Ready(None);
        }
        let mut remaining = 64;
        let result = match self.advance_bounded_inner::<true, C>(&mut remaining) {
            Ok(core::task::Poll::Pending) => {
                context.waker().wake_by_ref();
                return core::task::Poll::Pending;
            }
            Ok(core::task::Poll::Ready(value)) => Ok(value),
            Err(error) => Err(error),
        };
        core::task::Poll::Ready(self.finish(result))
    }

    fn finish<E>(&mut self, result: Result<Option<Row>, E>) -> Option<Result<Row, E>> {
        let item = match result {
            Ok(Some(row)) => {
                if self.plan.count == Some(self.meter.rows.result_rows) {
                    self.state = VertexScanState::Exhausted;
                }
                Some(Ok(row))
            }
            Ok(None) => {
                self.state = VertexScanState::Exhausted;
                None
            }
            Err(error) => {
                self.state = VertexScanState::Failed;
                Some(Err(error))
            }
        };
        if self.state != VertexScanState::Open {
            self.close();
        }
        item
    }

    fn advance<C>(&mut self) -> ScanResult<Option<Row>, S::Error, C>
    where
        F: FnMut() -> Result<(), C>,
    {
        self.advance_inner::<true, C>()
    }

    // Aggregate input is a private occurrence, not a delivered result row.
    // Keep source, predicates and projection in this same governed loop.
    fn advance_inner<const EMIT: bool, C>(&mut self) -> ScanResult<Option<Row>, S::Error, C>
    where
        F: FnMut() -> Result<(), C>,
    {
        loop {
            let mut remaining = usize::MAX;
            if let core::task::Poll::Ready(row) =
                self.advance_bounded_inner::<EMIT, C>(&mut remaining)?
            {
                return Ok(row);
            }
        }
    }

    fn advance_bounded_inner<const EMIT: bool, C>(
        &mut self,
        remaining: &mut usize,
    ) -> ScanResult<core::task::Poll<Option<Row>>, S::Error, C>
    where
        F: FnMut() -> Result<(), C>,
    {
        let result = self.advance_batch::<EMIT, C>(remaining);
        if !matches!(result, Ok(core::task::Poll::Pending)) {
            self.advancing = false;
        }
        result
    }

    fn advance_batch<const EMIT: bool, C>(
        &mut self,
        remaining: &mut usize,
    ) -> ScanResult<core::task::Poll<Option<Row>>, S::Error, C>
    where
        F: FnMut() -> Result<(), C>,
    {
        let meter = &mut self.meter;
        if self.plan.empty || self.plan.count == Some(0) {
            // An empty page drives no source/evaluator work, but a pending
            // cancellation still wins before successful exhaustion.
            (meter.checkpoint)().map_err(GqlQueryError::Interrupted)?;
            return Ok(core::task::Poll::Ready(None));
        }
        if !self.advancing {
            meter.event(VertexScanEvent::Work)?;
            self.advancing = true;
        }
        let source = self.source.as_mut().expect("open cursor owns its source");
        loop {
            if *remaining == 0 {
                return Ok(core::task::Poll::Pending);
            }
            *remaining -= 1;
            let next = flatten(source.next_vertex_step(&mut |event| meter.event(event)))?;
            let vid = match next {
                crate::scan_stream::SourceStep::Item(vid) => vid,
                crate::scan_stream::SourceStep::Skipped(_) => continue,
                crate::scan_stream::SourceStep::Exhausted => {
                    return Ok(core::task::Poll::Ready(None));
                }
            };
            meter.event(VertexScanEvent::Work)?;
            if self.last.is_some_and(|last| vid <= last) {
                return Err(GqlQueryError::Source(
                    VertexScanError::NonIncreasingIdentity,
                ));
            }
            self.last = Some(vid);
            meter.record()?;
            let record = flatten(source.vertex_record(vid, &mut |event| meter.event(event)))?;
            let Some(record) = record else {
                continue;
            };
            if let Some((value, ())) = self.plan.project_record::<EMIT, _, _, _, _>(
                vid,
                record.as_row(),
                &*source,
                &mut self.skip,
                meter,
                (|_| Ok(()), |_| Ok(())),
            )? {
                return Ok(core::task::Poll::Ready(Some(value)));
            }
        }
    }
}
fn flatten<T, E, C>(
    result: Result<T, VertexScanSourceError<E, GqlQueryError<VertexScanError<E>, C>>>,
) -> ScanResult<T, E, C> {
    result.map_err(|error| match error {
        VertexScanSourceError::Source(error) => {
            GqlQueryError::Source(VertexScanError::Source(error))
        }
        VertexScanSourceError::Control(error) => error,
    })
}
impl<S, F, C, Row> Iterator for VertexScanCursor<S, F, Row>
where
    S: VertexScanSource,
    F: FnMut() -> Result<(), C>,
    Row: VertexScanOutput,
{
    type Item = ScanResult<Row, S::Error, C>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.state != VertexScanState::Open {
            return None;
        }
        let result = self.advance();
        self.finish(result)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        // An open cursor may emit an error, so LIMIT is not an item upper bound.
        (0, (self.state != VertexScanState::Open).then_some(0))
    }
}
impl<S, F, C, Row> FusedIterator for VertexScanCursor<S, F, Row>
where
    S: VertexScanSource,
    F: FnMut() -> Result<(), C>,
    Row: VertexScanOutput,
{
}
impl<S, F, Row> core::fmt::Debug for VertexScanCursor<S, F, Row> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VertexScanCursor")
            .field("snapshot_seq", &self.snapshot_seq)
            .field("state", &self.state)
            .field("rows", &self.meter.rows)
            .field("evaluator", &self.meter.evaluator)
            .field("definition_and_source", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests;
