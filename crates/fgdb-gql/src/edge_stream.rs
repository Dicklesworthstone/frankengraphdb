//! Ordered, pull-driven execution of identified fixed-edge GLA patterns.
//!
//! The leading edge identity proves whole-row order and uniqueness for a
//! directed root. Undirected roots additionally require the source vertex to
//! distinguish both orientations of a non-self edge. An explicit ascending
//! traversal-identity order may keep those keys private for ALL output.
//! No adjacency/result bag, sorting, DISTINCT set or unread suffix is built.
//! This is a physical specialization of compiler-owned GLA, not a text parser.

pub mod aggregate;
mod asynchronous;
pub use asynchronous::{
    AsyncEdgeCandidate, AsyncEdgeProjectionCursor, AsyncEdgeProjectionPlan, AsyncEdgeScanCursor,
    AsyncEdgeScanEvent, AsyncEdgeScanOutput, AsyncEdgeScanPlan, AsyncEdgeScanRecord,
    AsyncEdgeScanSource, AsyncEdgeSpillAggregateCursor, AsyncEdgeSpillAggregatePlan,
};
mod join;
pub use join::{
    AsyncEdgeJoinCursor, AsyncEdgeJoinOutput, AsyncEdgeJoinPlan, AsyncEdgeJoinProjectionCursor,
    AsyncEdgeJoinProjectionPlan, AsyncEdgeJoinSource, AsyncIncidentCandidateResult,
};
pub(crate) use join::{Collection, Probe};
mod record;
pub use record::EdgeScanRecord;
mod walk;
pub use walk::{
    AsyncGraphWalkCursor, AsyncGraphWalkOutput, AsyncGraphWalkPlan, AsyncGraphWalkProjectionCursor,
    AsyncGraphWalkProjectionPlan, AsyncGraphWalkSource,
};

use crate::algebra::{
    GlaDirection, GlaOperator, GlaOutput, GlaPlan, GraphPath, GraphPathFunction, GraphValueRow,
    ValueProjection, VertexPredicate,
};
use crate::algebra_exec::{ProjectedRows, compare_element_properties};
use crate::{
    GlaExecutionEvent, GlaExecutionStats, GqlBudgetDimension, GqlExecutionStats, GqlQueryError,
    GqlQueryPolicy,
};
use fgdb_delta_types::{PropertyKeyId, PropertySelection, RelationId};
#[cfg(test)]
use fgdb_types::CanonicalScalar;
use fgdb_types::{CanonicalPropertyValue, CommitSeq, EId, VId};
use std::sync::Arc;

pub use crate::stream::{
    VertexScanRecord, VertexScanRow, VertexScanSourceError as EdgeScanSourceError,
};

/// Property fields observed by the complete compiled single-edge evaluator.
/// This is a projection proof, not an authorization grant. Every variant still
/// requires the edge topology and both endpoints' same-cut identities/labels.
/// Unknown or multi-edge programs require complete records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeScanPropertyDemand {
    /// No edge or endpoint property is read.
    Topology,
    /// Every property read belongs to this bounded set on the captured edge.
    Properties(PropertySelection),
    /// The key bound is exceeded, endpoint properties, or an unproved program.
    Complete,
}

/// Bounded property fields used by a complete edge evaluator. Endpoint keys
/// are the union for its logical vertices; edge keys are the union for its
/// captured edges. Any physical record may occupy more than one binding under
/// incoming, undirected or joined traversal. Reading this selection still
/// requires independent topology and property authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdgeScanPropertySelection {
    pub edge: PropertySelection,
    pub endpoints: PropertySelection,
}

impl EdgeScanPropertySelection {
    // Shared by local and fixed-hop proofs. These operations only accumulate
    // demands; they never evaluate, remove or reorder an instruction.
    pub(crate) fn include_instruction(&mut self, instruction: &GlaOperator) -> Option<()> {
        match instruction {
            GlaOperator::Select { predicates, .. } => {
                for key in predicates.iter().filter_map(VertexPredicate::property_key) {
                    self.endpoints.insert(key).ok()?;
                }
            }
            GlaOperator::VertexIdentity { .. } | GlaOperator::CapturePath { .. } => {}
            GlaOperator::CompareProperties {
                left_key,
                right_key,
                ..
            } => {
                self.endpoints.insert(*left_key).ok()?;
                self.endpoints.insert(*right_key).ok()?;
            }
            GlaOperator::SelectBoolean { expression } => {
                for (_, key) in expression.referenced_vertex_properties() {
                    self.endpoints.insert(key).ok()?;
                }
                for (_, key) in expression.referenced_edge_properties() {
                    self.edge.insert(key).ok()?;
                }
            }
            _ => return None,
        }
        Some(())
    }

    pub(crate) fn include_projection(&mut self, column: &ValueProjection) -> Option<()> {
        match column {
            ValueProjection::Vertex { .. }
            | ValueProjection::Path {
                function:
                    GraphPathFunction::Value
                    | GraphPathFunction::Length
                    | GraphPathFunction::Nodes
                    | GraphPathFunction::Edges
                    | GraphPathFunction::Edge,
                ..
            } => {}
            ValueProjection::Property { key, .. } => {
                self.endpoints.insert(*key).ok()?;
            }
            ValueProjection::EdgeProperty { key, .. } => {
                self.edge.insert(*key).ok()?;
            }
            _ => return None,
        }
        Some(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdgeScanBuildError {
    /// First instruction outside this physical profile; never a data identity.
    pub operator: usize,
}
impl core::fmt::Display for EdgeScanBuildError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "operator {} is outside the ordered edge-stream profile",
            self.operator
        )
    }
}
impl core::error::Error for EdgeScanBuildError {}

/// Checked fixed-edge plan. For multiple connected edges, the output prefix
/// is root edge, optionally its source vertex, then every appended edge in GLA
/// traversal order. The source vertex is required for an undirected root.
/// This covers chains, branches and identity-constrained cycle closures; other
/// output shapes and unsupported operators fail physical preparation.
///
/// For one edge: The output must begin with the captured edge identity,
/// followed by slot zero's vertex identity when the root is undirected.
/// Remaining columns may contain either
/// endpoint, their properties, edge properties or this one-edge path/functions.
/// This prefix permits DISTINCT and ALL without storing a seen-set. Explicit
/// ascending traversal-identity ordering also admits ALL projections with
/// hidden identity keys, trimmed only after their complete governed projection.
/// Other ordering, optional/variable-length expansions, and catalog-name output
/// refuse before a source is driven. Boolean filters use the ordinary engine.
/// Correlated and independent fixed-hop EXISTS/NOT EXISTS use indexed,
/// short-circuit probes; nested/optional probe bodies remain unavailable.
#[derive(Clone)]
pub struct EdgeScanPlan {
    relation: crate::algebra::EdgeRelation,
    direction: GlaDirection,
    instructions: Arc<[GlaOperator]>,
    projection: Arc<GlaOperator>,
    visible_columns: Option<usize>,
    offset: u64,
    count: Option<u64>,
    joined: Option<Arc<join::JoinPlan>>,
}

// Output admission changes only the terminal proof. The single-edge compiler
// and evaluator continue to own every binding, filter and path capture.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LocalOutput {
    OrderedRows,
    AggregateInput,
    SortInput,
}

impl EdgeScanPlan {
    /// Whether the complete compiled evaluator may inspect an edge or vertex
    /// property. Hidden ordering cells and aggregate inputs participate.
    #[must_use]
    pub fn requires_properties(&self) -> bool {
        self.property_demand() != EdgeScanPropertyDemand::Topology
    }

    /// Prove the fields used by every local instruction and projection cell.
    /// Boolean programs include all eager operands, even inputs of unselected
    /// scalar branches. Repeated uses of an exact edge key share a selected
    /// field; a key-set overflow, any endpoint property, joined/probed plan or
    /// unrecognized instruction/projection retains complete-record admission.
    ///
    /// The proof never removes, evaluates or reorders an instruction. All path
    /// captures in this local profile denote the same single physical edge.
    #[must_use]
    pub fn property_demand(&self) -> EdgeScanPropertyDemand {
        match self.selected_property_demand() {
            Some(selected) if selected.endpoints.is_empty() => {
                if selected.edge.is_empty() {
                    EdgeScanPropertyDemand::Topology
                } else {
                    EdgeScanPropertyDemand::Properties(selected.edge)
                }
            }
            _ => EdgeScanPropertyDemand::Complete,
        }
    }

    /// Prove bounded selections for edge and endpoint properties together.
    /// All predicates, eager Boolean operands, hidden sort cells and aggregate
    /// inputs participate, including operands of branches that may not run.
    /// Each selection has its own fixed key bound. A complete property map,
    /// joined/probed program, or an unproved instruction returns `None`.
    ///
    /// Unlike [`Self::property_demand`], this proof is for sources that can
    /// retain selected properties for both endpoints. It does not change the
    /// conservative complete-record contract of that existing API.
    #[must_use]
    pub fn selected_property_demand(&self) -> Option<EdgeScanPropertySelection> {
        if self.joined.is_some() {
            return None;
        }
        let mut selected = EdgeScanPropertySelection {
            edge: PropertySelection::EMPTY,
            endpoints: PropertySelection::EMPTY,
        };
        for instruction in self.instructions.iter() {
            selected.include_instruction(instruction)?;
        }
        let GlaOperator::ProjectValues { columns } = self.projection.as_ref() else {
            return None;
        };
        for column in columns {
            selected.include_projection(column)?;
        }
        Some(selected)
    }

    pub fn compile(plan: &GlaPlan<GraphValueRow>) -> Result<Self, EdgeScanBuildError> {
        let ops = plan.operators();
        if ops.iter().any(|op| {
            matches!(
                op,
                GlaOperator::Expand { .. }
                    | GlaOperator::Probe { .. }
                    | GlaOperator::Collect { .. }
            )
        }) {
            return join::compile(plan);
        }
        Self::compile_local(plan, LocalOutput::OrderedRows)
    }

    fn compile_local(
        plan: &GlaPlan<GraphValueRow>,
        output: LocalOutput,
    ) -> Result<Self, EdgeScanBuildError> {
        let ops = plan.operators();
        let Some(GlaOperator::ScanEdges {
            relation,
            direction,
        }) = ops.first()
        else {
            return Err(EdgeScanBuildError { operator: 0 });
        };
        let mut at = 1;
        let mut captures = 0_usize;
        let mut instructions = Vec::new();
        loop {
            let bad = || EdgeScanBuildError { operator: at };
            let Some(op) = ops.get(at) else {
                return Err(bad());
            };
            match op {
                GlaOperator::Select { slot, .. } if slot.ordinal() < 2 => {}
                GlaOperator::VertexIdentity {
                    left,
                    right,
                    equal: _,
                } if left.ordinal() < 2 && right.ordinal() < 2 => {}
                GlaOperator::CompareProperties { left, right, .. }
                    if left.ordinal() < 2 && right.ordinal() < 2 => {}
                GlaOperator::CapturePath {
                    capture,
                    start,
                    segments,
                } if *capture as usize == captures
                    && start.ordinal() == 0
                    && segments.len() == 1
                    && segments[0].ordinal() == 1 =>
                {
                    captures += 1;
                }
                GlaOperator::SelectBoolean { expression } => {
                    let mut vertices_valid = true;
                    let mut captures_valid = true;
                    let _ = expression.remap_elements(
                        |slot| {
                            vertices_valid &= slot.ordinal() < 2;
                            slot
                        },
                        |capture| {
                            captures_valid &= (capture as usize) < captures;
                            capture
                        },
                    );
                    if !vertices_valid || !captures_valid {
                        return Err(bad());
                    }
                }
                GlaOperator::ProjectValues { columns } => {
                    let column_valid = |column: &ValueProjection| match column {
                        ValueProjection::Vertex { slot }
                        | ValueProjection::Property { slot, .. } => slot.ordinal() < 2,
                        ValueProjection::EdgeProperty { capture, .. } => {
                            (*capture as usize) < captures
                        }
                        ValueProjection::Path { capture, function } => {
                            (*capture as usize) < captures
                                && matches!(
                                    function,
                                    GraphPathFunction::Value
                                        | GraphPathFunction::Length
                                        | GraphPathFunction::Nodes
                                        | GraphPathFunction::Edges
                                        | GraphPathFunction::Edge
                                )
                        }
                        _ => false,
                    };
                    if !columns.iter().all(column_valid) {
                        return Err(bad());
                    }
                    break;
                }
                _ => return Err(bad()),
            }
            instructions.push(op.clone());
            at += 1;
        }
        let projection = Arc::new(ops[at].clone());
        at += 1;
        let distinct = matches!(ops.get(at), Some(GlaOperator::Distinct));
        if distinct {
            if output == LocalOutput::AggregateInput {
                return Err(EdgeScanBuildError { operator: at });
            }
            at += 1;
        }
        let Some(order) = ops.get(at) else {
            return Err(EdgeScanBuildError { operator: at });
        };
        let GlaOperator::ProjectValues { columns } = projection.as_ref() else {
            unreachable!("the source compiler checked every projection cell")
        };
        let edge_identity = |column: &ValueProjection| {
            matches!(
                column,
                ValueProjection::Path {
                    function: GraphPathFunction::Edge,
                    ..
                }
            )
        };
        let canonical_prefix = columns.first().is_some_and(edge_identity)
            && (*direction != GlaDirection::Undirected
                || matches!(columns.get(1), Some(ValueProjection::Vertex { slot }) if slot.ordinal() == 0));
        let explicit_prefix = output == LocalOutput::OrderedRows
            && crate::scan_stream::identity_ordered_projection(
                &projection,
                order,
                plan.visible_columns,
                distinct,
                if *direction == GlaDirection::Undirected {
                    2
                } else {
                    1
                },
                |index, column| {
                    if index == 0 {
                        edge_identity(column)
                    } else {
                        matches!(column, ValueProjection::Vertex { slot } if slot.ordinal() == 0)
                    }
                },
            );
        let ordered = match output {
            LocalOutput::OrderedRows => {
                explicit_prefix
                    || (plan.visible_columns.is_none()
                        && canonical_prefix
                        && matches!(order, GlaOperator::OrderByValues))
            }
            LocalOutput::AggregateInput => {
                plan.visible_columns.is_none() && matches!(order, GlaOperator::OrderByValues)
            }
            LocalOutput::SortInput => matches!(
                order,
                GlaOperator::OrderByValues | GlaOperator::OrderByValueColumns { .. }
            ),
        };
        if !ordered {
            return Err(EdgeScanBuildError { operator: at });
        }
        at += 1;
        let Some(GlaOperator::Limit { offset, count }) = ops.get(at) else {
            return Err(EdgeScanBuildError { operator: at });
        };
        if output == LocalOutput::AggregateInput && (*offset != 0 || count.is_some()) {
            return Err(EdgeScanBuildError { operator: at });
        }
        if at + 1 != ops.len() {
            return Err(EdgeScanBuildError { operator: at + 1 });
        }
        Ok(Self {
            relation: *relation,
            direction: *direction,
            instructions: instructions.into(),
            projection,
            visible_columns: if output == LocalOutput::OrderedRows {
                plan.visible_columns
            } else {
                None
            },
            offset: if output == LocalOutput::SortInput {
                0
            } else {
                *offset
            },
            count: if output == LocalOutput::SortInput {
                None
            } else {
                *count
            },
            joined: None,
        })
    }
}
impl core::fmt::Debug for EdgeScanPlan {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EdgeScanPlan([REDACTED])")
    }
}

/// One visible edge in its stored orientation. Fields are borrowed from one
/// admitted immutable generation. Properties have unique, sorted canonical keys.
#[derive(Clone, Copy)]
pub struct EdgeScanRow<'a> {
    pub source: VId,
    pub target: VId,
    pub relation: RelationId,
    /// Stored values: scalars, Lists and Maps (fgdb-k3nub).
    pub properties: &'a [(PropertyKeyId, CanonicalPropertyValue)],
}
impl core::fmt::Debug for EdgeScanRow<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EdgeScanRow([REDACTED])")
    }
}

/// Immutable source seam, not an authorization grant. Candidate EIds must be
/// strictly increasing, with no omission or repetition. edge() resolves only
/// that identity at snapshot_seq(), including absence/retirement. vertex()
/// resolves endpoints at the SAME cut. Controls precede scalable source work
/// and scratch growth. Source failures and control refusals must stay distinct.
pub trait EdgeScanSource {
    type Error;
    fn snapshot_seq(&self) -> CommitSeq;
    fn next_edge<C>(
        &mut self,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<EId>, EdgeScanSourceError<Self::Error, C>>;

    /// Root scans name the plan's relation before opening its candidate index.
    /// The default preserves next_edge's ordering and event transcript. A
    /// scoped source may return EOF for a denied relation, but must propagate
    /// failures for an allowed one; candidates still require visible edge and
    /// endpoint admission. This is not authorization for a raw source.
    fn next_edge_for_relation<C>(
        &mut self,
        _relation: crate::algebra::EdgeRelation,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<EId>, EdgeScanSourceError<Self::Error, C>> {
        self.next_edge(control)
    }

    /// One root directory examination for a cooperative consumer. Scoped
    /// sources may return Skipped without charging a hidden candidate. The
    /// default preserves sources which already return one history per call.
    fn next_edge_step_for_relation<C>(
        &mut self,
        relation: crate::algebra::EdgeRelation,
        _continuing: bool,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<crate::scan_stream::SourceStep<EId>, EdgeScanSourceError<Self::Error, C>> {
        self.next_edge_for_relation(relation, control)
            .map(|next| match next {
                Some(eid) => crate::scan_stream::SourceStep::Item(eid),
                None => crate::scan_stream::SourceStep::Exhausted,
            })
    }
    fn edge<'a, C>(
        &'a self,
        eid: EId,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<EdgeScanRow<'a>>, EdgeScanSourceError<Self::Error, C>>;

    /// Full fields for one root binding, borrowed or owned after source masking.
    /// Topology-only edge() readers may redact properties and override this
    /// route. Both routes must enforce the same cut and endpoint/relation scope.
    fn edge_record<'a, C>(
        &'a self,
        eid: EId,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<EdgeScanRecord<'a>>, EdgeScanSourceError<Self::Error, C>> {
        self.edge(eid, control)
            .map(|row| row.map(EdgeScanRecord::Borrowed))
    }

    /// A joined/captured edge field, with the same scope as edge_record().
    /// None means an absent edge, Some(None) an absent/masked property. An
    /// absent bound edge is a structural failure, not a NULL property value.
    fn edge_property<'a, C>(
        &'a self,
        eid: EId,
        key: PropertyKeyId,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<Option<&'a CanonicalPropertyValue>>, EdgeScanSourceError<Self::Error, C>>
    {
        let Some(row) = self.edge(eid, control)? else {
            return Ok(None);
        };
        seek(row.properties, &key, |entry| entry.0, control)
            .map(|entry| Some(entry.map(|(_, value)| value)))
            .map_err(EdgeScanSourceError::Control)
    }
    fn vertex<'a, C>(
        &'a self,
        vid: VId,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<VertexScanRow<'a>>, EdgeScanSourceError<Self::Error, C>>;

    /// Endpoint/probe metadata may be owned after source masking. Indexed
    /// joins and probes keep the record only while testing this binding; they
    /// never retain a graph-wide metadata cache. The default borrows unchanged.
    /// A scoped source must enforce the same policy in vertex_property too.
    fn vertex_record<'a, C>(
        &'a self,
        vid: VId,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<VertexScanRecord<'a>>, EdgeScanSourceError<Self::Error, C>> {
        self.vertex(vid, control)
            .map(|row| row.map(VertexScanRecord::Borrowed))
    }

    /// Borrow a source-admitted scalar without retaining a copied whole row.
    /// None is an absent vertex; Some(None) is an absent/masked property. The
    /// source's complete-record and field routes must share one immutable cut
    /// and policy. A source unable to lend masked fields must refuse, never
    /// delegate to a less restrictive source. Defaults preserve borrowed reads.
    fn vertex_property<'a, C>(
        &'a self,
        vid: VId,
        key: PropertyKeyId,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<Option<&'a CanonicalPropertyValue>>, EdgeScanSourceError<Self::Error, C>>
    {
        let Some(row) = self.vertex(vid, control)? else {
            return Ok(None);
        };
        seek(row.properties, &key, |entry| entry.0, control)
            .map(|entry| Some(entry.map(|(_, value)| value)))
            .map_err(EdgeScanSourceError::Control)
    }

    /// Independent probe scan at snapshot_seq(). Yield candidate VIds strictly
    /// after the caller-owned position; vertex_record() resolves visibility.
    /// Do not advance a root cursor, omit isolates, or allocate a candidate bag.
    /// Each probe/local scan has its own position; no result cache suppresses
    /// later fallible source reads. An unavailable index is NOT an empty graph.
    fn next_probe_vertex<C>(
        &self,
        _after: Option<VId>,
        _control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<VId>, EdgeExpansionSourceError<Self::Error, C>> {
        Err(EdgeExpansionSourceError::Unavailable)
    }

    /// Strict successor in the chosen endpoint's incident EId histories. Each
    /// invocation resumes from `after`; separate nested bindings have separate
    /// positions. Historical membership may be a superset: the cursor rechecks
    /// visible topology/relation at the SAME cut. Never scan unrelated graph
    /// edges, collect an adjacency vector, or use an identity+1 sentinel here.
    /// Existing single-edge sources need not implement this optional ability:
    /// the default explicitly refuses a demanded expansion, never returns EOF.
    fn next_incident_edge<C>(
        &self,
        _endpoint: VId,
        _direction: GlaDirection,
        _after: Option<EId>,
        _control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<EId>, EdgeExpansionSourceError<Self::Error, C>> {
        Err(EdgeExpansionSourceError::Unavailable)
    }

    /// Admit the requested relation before seeking a joined/probe incidence.
    /// Defaults retain the existing index and controls, with ordinary candidate
    /// relation/visibility rechecks afterward. A scoped source can reject the
    /// relation without opening the underlying directory. Unavailable allowed
    /// indexes must still refuse. The root edge scan has its own admission.
    fn next_incident_edge_for_relation<C>(
        &self,
        endpoint: VId,
        _relation: crate::algebra::EdgeRelation,
        direction: GlaDirection,
        after: Option<EId>,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<EId>, EdgeExpansionSourceError<Self::Error, C>> {
        self.next_incident_edge(endpoint, direction, after, control)
    }

    /// One indexed successor examination. A skipped identity advances only
    /// this traversal's position and spends no candidate allowance; it cannot
    /// enter a binding, projection, predicate or aggregate.
    fn next_incident_edge_step_for_relation<C>(
        &self,
        endpoint: VId,
        relation: crate::algebra::EdgeRelation,
        direction: GlaDirection,
        after: Option<EId>,
        _continuing: bool,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<crate::scan_stream::SourceStep<EId>, EdgeExpansionSourceError<Self::Error, C>> {
        self.next_incident_edge_for_relation(endpoint, relation, direction, after, control)
            .map(|next| match next {
                Some(eid) => crate::scan_stream::SourceStep::Item(eid),
                None => crate::scan_stream::SourceStep::Exhausted,
            })
    }
}

/// An optional indexed lookup cannot silently become an empty search domain.
#[derive(Debug)]
pub enum EdgeExpansionSourceError<E, C> {
    Unavailable,
    Read(EdgeScanSourceError<E, C>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeScanState {
    Open,
    Exhausted,
    Closed,
    Failed,
}
#[derive(Debug)]
pub enum EdgeScanError<E> {
    Source(E),
    Plan(EdgeScanBuildError),
    NonIncreasingIdentity,
    /// Candidate admission was omitted, repeated, or did not name the result.
    InvalidCandidateAdmission,
    /// An admitted visible edge has no visible endpoint; never a null binding.
    DanglingEndpoint,
    CounterExhausted,
    ExpansionUnavailable,
    BoundEdgeUnavailable,
}
impl<E: core::fmt::Display> core::fmt::Display for EdgeScanError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Source(error) => error.fmt(f),
            Self::Plan(error) => error.fmt(f),
            Self::NonIncreasingIdentity => {
                f.write_str("edge stream source is not strictly increasing")
            }
            Self::InvalidCandidateAdmission => {
                f.write_str("edge stream candidate does not match its admission")
            }
            Self::DanglingEndpoint => f.write_str("edge stream source has a dangling endpoint"),
            Self::CounterExhausted => f.write_str("edge stream counter exhausted"),
            Self::ExpansionUnavailable => {
                f.write_str("graph source lacks a required indexed lookup")
            }
            Self::BoundEdgeUnavailable => {
                f.write_str("a bound edge disappeared from the immutable source")
            }
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for EdgeScanError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Source(e) => Some(e),
            Self::Plan(e) => Some(e),
            _ => None,
        }
    }
}
type ScanResult<T, E, C> = Result<T, GqlQueryError<EdgeScanError<E>, C>>;
fn flatten<T, E, C>(
    r: Result<T, EdgeScanSourceError<E, GqlQueryError<EdgeScanError<E>, C>>>,
) -> ScanResult<T, E, C> {
    r.map_err(|e| match e {
        EdgeScanSourceError::Source(e) => GqlQueryError::Source(EdgeScanError::Source(e)),
        EdgeScanSourceError::Control(e) => e,
    })
}

pub(crate) struct Meter<F> {
    pub(crate) checkpoint: F,
    pub(crate) policy: GqlQueryPolicy,
    pub(crate) rows: GqlExecutionStats,
    pub(crate) evaluator: GlaExecutionStats,
}
impl<F> Meter<F> {
    fn control<C>(
        &mut self,
        event: GlaExecutionEvent,
    ) -> Result<(), GqlQueryError<core::convert::Infallible, C>>
    where
        F: FnMut() -> Result<(), C>,
    {
        (self.checkpoint)().map_err(GqlQueryError::Interrupted)?;
        self.evaluator
            .charge_event(self.policy.evaluator, event)
            .map_err(GqlQueryError::Evaluator)
    }
    fn event<E, C>(&mut self, event: GlaExecutionEvent) -> ScanResult<(), E, C>
    where
        F: FnMut() -> Result<(), C>,
    {
        self.control(event)
            .map_err(|error| error.map_source(|never| match never {}))
    }
    fn increment<E, C>(&self, dimension: GqlBudgetDimension, prior: u64) -> ScanResult<u64, E, C> {
        let next = prior
            .checked_add(1)
            .ok_or(GqlQueryError::Source(EdgeScanError::CounterExhausted))?;
        self.policy
            .rows
            .check(dimension, next)
            .map_err(GqlQueryError::Rows)?;
        Ok(next)
    }
}

/// Streaming one-edge results with a cumulative source/work/scratch/output
/// allowance. SnapshotRecords counts examined candidate edge histories, not an
/// eager full-table admission or each orientation/endpoint. LIMIT 0 never reads
/// a candidate. Two orientations share one record charge. At most one projected
/// row is retained; a source may still own a full decoded immutable generation.
/// Errors are yielded once and fuse/drop the source; close/drop never drain it.
/// Connected fixed-hop joins extend this lane with depth-bounded resumable
/// adjacency positions, not per-prefix neighbor/result bags. Their record meter
/// counts edge and independent-probe vertex examinations at every join level
/// (including re-examinations under different outer bindings). This is not arbitrary-order joining,
/// variable-length traversal, spilling, a byte-memory cap or a durable cursor.
pub struct EdgeScanCursor<S, F> {
    source: Option<S>,
    plan: EdgeScanPlan,
    meter: Meter<F>,
    seq: CommitSeq,
    last: Option<EId>,
    reverse_pending: Option<EId>,
    skip: u64,
    projected_rows: u64,
    state: EdgeScanState,
    traversal: Option<join::Traversal>,
    advancing: bool,
    source_pending: bool,
}
impl<S: EdgeScanSource, F> EdgeScanCursor<S, F> {
    /// No candidate scan or checkpoint occurs during construction.
    pub fn new(source: S, plan: EdgeScanPlan, policy: GqlQueryPolicy, checkpoint: F) -> Self {
        Self {
            seq: source.snapshot_seq(),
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
            reverse_pending: None,
            projected_rows: 0,
            state: EdgeScanState::Open,
            traversal: None,
            advancing: false,
            source_pending: false,
        }
    }
    #[must_use]
    pub fn state(&self) -> EdgeScanState {
        self.state
    }
    #[must_use]
    pub fn snapshot_seq(&self) -> CommitSeq {
        self.seq
    }
    #[must_use]
    pub fn row_stats(&self) -> GqlExecutionStats {
        self.meter.rows
    }
    #[must_use]
    pub fn evaluator_stats(&self) -> GlaExecutionStats {
        self.meter.evaluator
    }
    pub fn close(&mut self) {
        if self.state == EdgeScanState::Open {
            self.state = EdgeScanState::Closed;
        }
        self.source = None;
        self.reverse_pending = None;
        self.traversal = None;
        self.advancing = false;
        self.source_pending = false;
    }

    /// Examine at most 64 root/incidence candidates or fixed-join transitions
    /// before yielding. Skipped source histories and unsuccessful joins also
    /// yield; suspension preserves every source position and logical charge.
    /// One source callback or probe remains a governed synchronous operation.
    pub fn poll_next<C>(
        &mut self,
        context: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Option<ScanResult<GraphValueRow, S::Error, C>>>
    where
        F: FnMut() -> Result<(), C>,
    {
        if self.state != EdgeScanState::Open {
            return core::task::Poll::Ready(None);
        }
        let mut remaining = 64;
        let result = match self.advance_bounded(&mut remaining) {
            Ok(core::task::Poll::Pending) => {
                context.waker().wake_by_ref();
                return core::task::Poll::Pending;
            }
            Ok(core::task::Poll::Ready(value)) => Ok(value),
            Err(error) => Err(error),
        };
        core::task::Poll::Ready(self.finish(result))
    }

    fn finish<E>(
        &mut self,
        result: Result<Option<GraphValueRow>, E>,
    ) -> Option<Result<GraphValueRow, E>> {
        let item = match result {
            Ok(Some(row)) => {
                if self.plan.count == Some(self.meter.rows.result_rows) {
                    self.state = EdgeScanState::Exhausted;
                }
                Some(Ok(row))
            }
            Ok(None) => {
                self.state = EdgeScanState::Exhausted;
                None
            }
            Err(error) => {
                self.state = EdgeScanState::Failed;
                Some(Err(error))
            }
        };
        if self.state != EdgeScanState::Open {
            self.close();
        }
        item
    }
    /// Pull and project one complete row under this cursor's single meter.
    ///
    /// The cursor must be compiled from pull.pattern(), with that same checked
    /// pull retained for every call, as for the vertex projection adapter.
    /// The private pattern input does not publish a ResultRow. Its properties
    /// are resolved through this same retained, admitted source, and every
    /// owned property copy is charged before cloning. Only a successful final
    /// projection selected by the output window consumes the result allowance.
    /// Skipped and suffix rows keep their source ordinal and are still projected.
    /// After the last selected row, a further pull drains that suffix before
    /// successful EOF; LIMIT 0 drains on its first pull. A later source, expression,
    /// or control failure preserves earlier rows and fuses/releases the cursor.
    /// SnapshotRecords also admits each dynamic property lookup before the
    /// source inspects its history; its version/payload work shares this meter.
    pub fn next_projected<C, E>(
        &mut self,
        pull: &crate::GraphSetRowPull,
        mut scan: impl FnMut(GqlQueryError<EdgeScanError<S::Error>, C>) -> E,
        arithmetic: impl FnOnce(u64, usize, crate::GraphIntegerError) -> E,
    ) -> Option<Result<GraphValueRow, E>>
    where
        F: FnMut() -> Result<(), C>,
    {
        if self.state != EdgeScanState::Open {
            return None;
        }
        let mut arithmetic = Some(arithmetic);
        loop {
            let mut remaining = usize::MAX;
            let result = match self.advance_projected_bounded(
                pull,
                &mut remaining,
                &mut scan,
                &mut arithmetic,
            ) {
                Ok(core::task::Poll::Pending) => continue,
                Ok(core::task::Poll::Ready(value)) => Ok(value),
                Err(error) => Err(error),
            };
            return self.finish(result);
        }
    }

    /// Cooperatively project the same row sequence as next_projected. Skipped
    /// and post-LIMIT input still runs the checked projection before EOF, with
    /// the same ordinals, errors, source reads and cumulative allowances.
    pub fn poll_next_projected<C, E>(
        &mut self,
        context: &mut core::task::Context<'_>,
        pull: &crate::GraphSetRowPull,
        mut scan: impl FnMut(GqlQueryError<EdgeScanError<S::Error>, C>) -> E,
        arithmetic: impl FnOnce(u64, usize, crate::GraphIntegerError) -> E,
    ) -> core::task::Poll<Option<Result<GraphValueRow, E>>>
    where
        F: FnMut() -> Result<(), C>,
    {
        if self.state != EdgeScanState::Open {
            return core::task::Poll::Ready(None);
        }
        let mut remaining = 64;
        let result = match self.advance_projected_bounded(
            pull,
            &mut remaining,
            &mut scan,
            &mut Some(arithmetic),
        ) {
            Ok(core::task::Poll::Pending) => {
                context.waker().wake_by_ref();
                return core::task::Poll::Pending;
            }
            Ok(core::task::Poll::Ready(value)) => Ok(value),
            Err(error) => Err(error),
        };
        core::task::Poll::Ready(self.finish(result))
    }

    fn advance_projected_bounded<C, E>(
        &mut self,
        pull: &crate::GraphSetRowPull,
        remaining: &mut usize,
        scan: &mut impl FnMut(GqlQueryError<EdgeScanError<S::Error>, C>) -> E,
        arithmetic: &mut Option<impl FnOnce(u64, usize, crate::GraphIntegerError) -> E>,
    ) -> Result<core::task::Poll<Option<GraphValueRow>>, E>
    where
        F: FnMut() -> Result<(), C>,
    {
        loop {
            let row = match self
                .advance_bounded_inner::<false, C>(remaining)
                .map_err(&mut *scan)?
            {
                core::task::Poll::Pending => return Ok(core::task::Poll::Pending),
                core::task::Poll::Ready(None) => return Ok(core::task::Poll::Ready(None)),
                core::task::Poll::Ready(Some(row)) => row,
            };
            let ordinal = self.projected_rows;
            let next_ordinal = ordinal
                .checked_add(1)
                .ok_or_else(|| scan(GqlQueryError::Source(EdgeScanError::CounterExhausted)))?;
            let selected = pull.selects_row(ordinal);
            let next = if selected {
                Some(
                    self.meter
                        .increment(GqlBudgetDimension::ResultRows, self.meter.rows.result_rows)
                        .map_err(&mut *scan)?,
                )
            } else {
                None
            };
            let projected = {
                let source = self.source.as_ref().expect("open cursor owns its source");
                // VM checkpoints and property callbacks execute serially. Both
                // debit the same meter before work, allocation, or source read.
                let meter = std::cell::RefCell::new(&mut self.meter);
                let mapping = std::cell::RefCell::new(&mut *scan);
                pull.project_with_properties(
                    &row,
                    ordinal,
                    &mut |event| {
                        meter
                            .borrow_mut()
                            .event(match event {
                                GlaExecutionEvent::ScratchEntry => GlaExecutionEvent::ScratchEntry,
                                GlaExecutionEvent::Work | GlaExecutionEvent::ResultRow => {
                                    GlaExecutionEvent::Work
                                }
                            })
                            .map_err(&mut **mapping.borrow_mut())
                    },
                    &mut |element, key| {
                        // Dynamic operands can name elements outside the root
                        // binding. Admit their histories before source access.
                        {
                            let mut meter = meter.borrow_mut();
                            let next = meter
                                .increment(
                                    GqlBudgetDimension::SnapshotRecords,
                                    meter.rows.snapshot_records,
                                )
                                .map_err(&mut **mapping.borrow_mut())?;
                            meter.rows.snapshot_records = next;
                        }
                        let mut control = |event| meter.borrow_mut().event(event);
                        let value = match element {
                            fgdb_delta_types::ElementId::Vertex(vid) => {
                                flatten(source.vertex_property(vid, key, &mut control))
                            }
                            fgdb_delta_types::ElementId::Edge(eid) => {
                                flatten(source.edge_property(eid, key, &mut control))
                            }
                        }
                        .map_err(&mut **mapping.borrow_mut())?
                        .flatten();
                        value
                            .map(|value| {
                                crate::algebra::GraphValue::charge_property_value(
                                    value,
                                    &mut |event| {
                                        meter
                                            .borrow_mut()
                                            .event(event)
                                            .map_err(&mut **mapping.borrow_mut())
                                    },
                                )?;
                                Ok(value.clone())
                            })
                            .transpose()
                    },
                    |column, error| {
                        arithmetic.take().expect("a projection error ends the pull")(
                            ordinal, column, error,
                        )
                    },
                )?
            };
            self.projected_rows = next_ordinal;
            let Some(next) = next else {
                continue;
            };
            self.meter
                .event(GlaExecutionEvent::ResultRow)
                .map_err(&mut *scan)?;
            self.meter.rows.result_rows = next;
            return Ok(core::task::Poll::Ready(Some(projected)));
        }
    }

    fn advance<C>(&mut self) -> ScanResult<Option<GraphValueRow>, S::Error, C>
    where
        F: FnMut() -> Result<(), C>,
    {
        self.advance_inner::<true, C>()
    }

    fn advance_inner<const EMIT: bool, C>(
        &mut self,
    ) -> ScanResult<Option<GraphValueRow>, S::Error, C>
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

    fn advance_bounded<C>(
        &mut self,
        remaining: &mut usize,
    ) -> ScanResult<core::task::Poll<Option<GraphValueRow>>, S::Error, C>
    where
        F: FnMut() -> Result<(), C>,
    {
        self.advance_bounded_inner::<true, C>(remaining)
    }

    fn advance_bounded_inner<const EMIT: bool, C>(
        &mut self,
        remaining: &mut usize,
    ) -> ScanResult<core::task::Poll<Option<GraphValueRow>>, S::Error, C>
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
    ) -> ScanResult<core::task::Poll<Option<GraphValueRow>>, S::Error, C>
    where
        F: FnMut() -> Result<(), C>,
    {
        if self.plan.joined.is_some() {
            return join::advance::<EMIT, S, F, C>(self, remaining);
        }
        let meter = &mut self.meter;
        if !self.advancing {
            meter.event(GlaExecutionEvent::Work)?;
            self.advancing = true;
        }
        if self.plan.count == Some(0) {
            return Ok(core::task::Poll::Ready(None));
        }
        let source = self
            .source
            .as_mut()
            .expect("open edge cursor owns its source");
        loop {
            if *remaining == 0 {
                return Ok(core::task::Poll::Pending);
            }
            *remaining -= 1;
            let (eid, second) = if let Some(eid) = self.reverse_pending.take() {
                (eid, true)
            } else {
                let next = flatten(source.next_edge_step_for_relation(
                    self.plan.relation,
                    self.source_pending,
                    &mut |event| meter.event(event),
                ))?;
                let eid = match next {
                    crate::scan_stream::SourceStep::Item(eid) => {
                        self.source_pending = false;
                        eid
                    }
                    crate::scan_stream::SourceStep::Skipped(_) => {
                        self.source_pending = true;
                        continue;
                    }
                    crate::scan_stream::SourceStep::Exhausted => {
                        self.source_pending = false;
                        return Ok(core::task::Poll::Ready(None));
                    }
                };
                meter.event(GlaExecutionEvent::Work)?;
                if self.last.is_some_and(|last| eid <= last) {
                    return Err(GqlQueryError::Source(EdgeScanError::NonIncreasingIdentity));
                }
                self.last = Some(eid);
                meter.rows.snapshot_records = meter.increment(
                    GqlBudgetDimension::SnapshotRecords,
                    meter.rows.snapshot_records,
                )?;
                (eid, false)
            };
            let Some(record) = flatten(source.edge_record(eid, &mut |event| meter.event(event)))?
            else {
                continue;
            };
            let edge = record.as_row();
            meter.event(GlaExecutionEvent::Work)?;
            if !self.plan.relation.matches(edge.relation) {
                continue;
            }
            let (from, to) = match self.plan.direction {
                GlaDirection::Forward => (edge.source, edge.target),
                GlaDirection::Reverse => (edge.target, edge.source),
                GlaDirection::Undirected => {
                    let low = edge.source.min(edge.target);
                    let high = edge.source.max(edge.target);
                    if !second && low != high {
                        self.reverse_pending = Some(eid);
                    }
                    if second { (high, low) } else { (low, high) }
                }
            };
            let left = flatten(source.vertex_record(from, &mut |event| meter.event(event)))?
                .ok_or(GqlQueryError::Source(EdgeScanError::DanglingEndpoint))?;
            let right = if from == to {
                None
            } else {
                Some(
                    flatten(source.vertex_record(to, &mut |event| meter.event(event)))?
                        .ok_or(GqlQueryError::Source(EdgeScanError::DanglingEndpoint))?,
                )
            };
            let image = Binding {
                eid,
                ids: [from, to],
                vertices: [
                    left.as_row(),
                    right.as_ref().map_or_else(|| left.as_row(), |r| r.as_row()),
                ],
                edge: edge.properties,
            };
            let Some(paths) = self.plan.test(&image, &mut |event| meter.event(event))? else {
                continue;
            };
            if self.skip != 0 {
                self.skip -= 1;
                continue;
            }
            // Only public delivery spends ResultRows. A private input row
            // still projects under the same source/work/scratch controls.
            let next = if EMIT {
                meter.increment(GqlBudgetDimension::ResultRows, meter.rows.result_rows)?
            } else {
                meter.rows.result_rows
            };
            let row = self
                .plan
                .project(&image, &paths, &mut |event| meter.event(event))?;
            if EMIT {
                meter.event(GlaExecutionEvent::ResultRow)?;
                meter.rows.result_rows = next;
            } else {
                meter.event(GlaExecutionEvent::Work)?;
            }
            return Ok(core::task::Poll::Ready(Some(row)));
        }
    }
}
impl<S: EdgeScanSource, F: FnMut() -> Result<(), C>, C> Iterator for EdgeScanCursor<S, F> {
    type Item = ScanResult<GraphValueRow, S::Error, C>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.state != EdgeScanState::Open {
            return None;
        }
        let result = self.advance();
        self.finish(result)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, (self.state != EdgeScanState::Open).then_some(0))
    }
}
impl<S: EdgeScanSource, F: FnMut() -> Result<(), C>, C> std::iter::FusedIterator
    for EdgeScanCursor<S, F>
{
}
impl<S, F> core::fmt::Debug for EdgeScanCursor<S, F> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EdgeScanCursor")
            .field("sequence", &self.seq)
            .field("state", &self.state)
            .field("rows", &self.meter.rows)
            .field("evaluator", &self.meter.evaluator)
            .field("source_and_plan", &"[REDACTED]")
            .finish()
    }
}

struct Binding<'a> {
    eid: EId,
    ids: [VId; 2],
    vertices: [VertexScanRow<'a>; 2],
    edge: &'a [(PropertyKeyId, CanonicalPropertyValue)],
}
fn seek<'a, T, K: Ord, E>(
    values: &'a [T],
    wanted: &K,
    key: impl Fn(&T) -> K,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<Option<&'a T>, E> {
    let (mut low, mut high) = (0, values.len());
    while low < high {
        control(GlaExecutionEvent::Work)?;
        let middle = low + (high - low) / 2;
        match key(&values[middle]).cmp(wanted) {
            core::cmp::Ordering::Less => low = middle + 1,
            core::cmp::Ordering::Greater => high = middle,
            core::cmp::Ordering::Equal => return Ok(Some(&values[middle])),
        }
    }
    Ok(None)
}
impl<'a> Binding<'a> {
    fn property<E>(
        &self,
        vid: VId,
        key: PropertyKeyId,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<Option<&'a CanonicalPropertyValue>, E> {
        let slot = if vid == self.ids[0] {
            0
        } else {
            debug_assert_eq!(vid, self.ids[1]);
            1
        };
        seek(
            self.vertices[slot].properties,
            &key,
            |entry| entry.0,
            control,
        )
        .map(|entry| entry.map(|(_, v)| v))
    }
    fn edge_property<E>(
        &self,
        eid: EId,
        key: PropertyKeyId,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<Option<&'a CanonicalPropertyValue>, E> {
        debug_assert_eq!(eid, self.eid);
        seek(self.edge, &key, |entry| entry.0, control).map(|entry| entry.map(|(_, v)| v))
    }
}
impl EdgeScanPlan {
    fn test<E: From<crate::GraphIntegerError>>(
        &self,
        row: &Binding<'_>,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<Option<Vec<Option<GraphPath>>>, E> {
        let mut paths = Vec::new();
        for op in self.instructions.iter() {
            control(GlaExecutionEvent::Work)?;
            match op {
                GlaOperator::Select { slot, predicates } => {
                    let vertex = row.vertices[slot.ordinal() as usize];
                    for predicate in predicates {
                        control(GlaExecutionEvent::Work)?;
                        for _ in 0..predicate.comparison_work_units() {
                            control(GlaExecutionEvent::Work)?;
                        }
                        let (label, property) = match predicate {
                            VertexPredicate::HasLabel(wanted) => (
                                seek(vertex.labels, wanted, |id| *id, control)?.copied(),
                                None,
                            ),
                            _ => {
                                let key = predicate.property_key().expect("property predicate");
                                (
                                    None,
                                    seek(vertex.properties, &key, |entry| entry.0, control)?
                                        .map(|(k, v)| (*k, v)),
                                )
                            }
                        };
                        if !predicate.matches_borrowed(label, property) {
                            return Ok(None);
                        }
                    }
                }
                GlaOperator::VertexIdentity { left, right, equal } => {
                    if (row.ids[left.ordinal() as usize] == row.ids[right.ordinal() as usize])
                        != *equal
                    {
                        return Ok(None);
                    }
                }
                GlaOperator::CapturePath { .. } => {
                    // One retained capture, one edge identity and one endpoint.
                    for _ in 0..3 {
                        control(GlaExecutionEvent::ScratchEntry)?;
                    }
                    paths.push(Some(GraphPath::new(
                        row.ids[0],
                        vec![(row.eid, row.ids[1])].into_boxed_slice(),
                    )));
                }
                GlaOperator::SelectBoolean { .. } | GlaOperator::CompareProperties { .. } => {
                    let meter = std::cell::RefCell::new(&mut *control);
                    if !compare_element_properties(
                        op,
                        &[Some(row.ids[0]), Some(row.ids[1])],
                        &paths,
                        &mut |vid, key| row.property(vid, key, &mut **meter.borrow_mut()),
                        &mut |eid, key| row.edge_property(eid, key, &mut **meter.borrow_mut()),
                        &mut |event| (**meter.borrow_mut())(event),
                    )? {
                        return Ok(None);
                    }
                }
                _ => unreachable!("checked edge-stream instruction"),
            }
        }
        Ok(Some(paths))
    }
    fn retain_visible(&self, row: GraphValueRow) -> GraphValueRow {
        match self.visible_columns {
            Some(width) => row.into_prefix(width),
            None => row,
        }
    }

    fn project<E: From<crate::GraphIntegerError>>(
        &self,
        row: &Binding<'_>,
        paths: &[Option<GraphPath>],
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<GraphValueRow, E> {
        collect_one::<GraphValueRow, E>(&self.projection, row, paths, control)
            .map(|row| self.retain_visible(row))
    }
}
fn collect_one<Row: GlaOutput, E: From<crate::GraphIntegerError>>(
    projection: &GlaOperator,
    row: &Binding<'_>,
    paths: &[Option<GraphPath>],
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<Row, E> {
    let meter = std::cell::RefCell::new(control);
    let mut projected = ProjectedRows::new(true);
    Row::collect_element_properties(
        projection,
        &[Some(row.ids[0]), Some(row.ids[1])],
        paths,
        &mut projected,
        &mut |vid, key| row.property(vid, key, &mut **meter.borrow_mut()),
        &mut |eid, key| row.edge_property(eid, key, &mut **meter.borrow_mut()),
        &mut |_| unreachable!("catalog labels outside this profile"),
        &mut |_| unreachable!("catalog types outside this profile"),
        &mut |event| (**meter.borrow_mut())(event),
    )?;
    let mut rows = projected.into_rows();
    let row = rows.next().expect("one complete binding projects one row");
    debug_assert!(rows.next().is_none());
    Ok(row)
}

/// Resolve only a physical endpoint of an already admitted relationship.
/// The caller supplies its retained-record lookup; this seam cannot open a
/// source, perform a new authorization, or infer orientation from a binding.
/// The existing metadata VM preserves an original control refusal separately
/// from the Interrupted marker used by this synchronous reader.
fn endpoint_metadata<'a, E, C>(
    element: fgdb_delta_types::ElementId,
    kind: crate::GraphElementMetadata,
    control: &mut dyn FnMut(GlaExecutionEvent) -> Result<(), ()>,
    edge: impl FnOnce(
        EId,
        &mut dyn FnMut(GlaExecutionEvent) -> Result<(), ()>,
    ) -> Result<Option<EdgeScanRow<'a>>, EdgeScanSourceError<E, ()>>,
) -> Result<
    Option<crate::algebra::GraphValue>,
    crate::GraphElementMetadataError<GqlQueryError<crate::scan_stream::ScanError<E>, C>>,
> {
    use crate::GraphElementMetadata::{EndNode, StartNode};
    use crate::GraphElementMetadataError as Error;
    let failure = |error| {
        Error::Source(GqlQueryError::Source(crate::scan_stream::ScanError::Edge(
            error,
        )))
    };
    if !matches!(kind, StartNode | EndNode) {
        return Err(failure(EdgeScanError::Plan(EdgeScanBuildError {
            operator: 0,
        })));
    }
    let fgdb_delta_types::ElementId::Edge(eid) = element else {
        return Err(failure(EdgeScanError::BoundEdgeUnavailable));
    };
    control(GlaExecutionEvent::Work).map_err(|()| Error::Interrupted)?;
    let record = edge(eid, control)
        .map_err(|error| match error {
            EdgeScanSourceError::Source(error) => failure(EdgeScanError::Source(error)),
            EdgeScanSourceError::Control(()) => Error::Interrupted,
        })?
        .ok_or_else(|| failure(EdgeScanError::BoundEdgeUnavailable))?;
    let vertex = if kind == StartNode {
        record.source
    } else {
        record.target
    };
    control(GlaExecutionEvent::ScratchEntry).map_err(|()| Error::Interrupted)?;
    Ok(Some(crate::algebra::GraphValue::Vertex(vertex)))
}

#[cfg(test)]
mod tests;
