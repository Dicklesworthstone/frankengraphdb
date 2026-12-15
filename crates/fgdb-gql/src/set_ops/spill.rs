//! Physical admission for external relations. Preserve evaluation barriers:
//! every child's complete evaluation and selected row order precede its
//! parent's operation, including when a later stage requests LIMIT zero.
//! Only the native selected-product seam may fuse transparent copies/filter.

pub use super::aggregate::SpillSetAggregateRowError;
pub use super::merge::SpillSetMergeStep;
use super::{
    GraphSetColumnType, GraphSetExecutionError, GraphSetOperation, GraphSetProjection,
    GraphSetQuantifier, GraphSetValue, PreparedGraphSet, SetNode, filter::RowPredicate, merge,
    projection,
};
use crate::algebra::{
    GlaOperator, GlaPlan, GraphPathFunction, GraphValue, GraphValueOrder, GraphValueRow,
    MAX_PATTERN_VERTICES, PreparedGraphPattern, ValueProjection,
};
use crate::edge_stream::{
    AsyncEdgeJoinPlan, AsyncEdgeScanPlan, AsyncGraphWalkPlan, EdgeScanBuildError,
};
use crate::scan_stream::{ScanKind, ScanSortTail};
use crate::spill_aggregate::SpillAggregateDefinition;
use crate::stream::{AsyncVertexProbePlan, AsyncVertexScanPlan, VertexScanBuildError};
use crate::{GlaExecutionEvent, GraphAggregateError, GraphAggregateRow};
use core::convert::Infallible;
use fgdb_delta_types::{ElementId, PropertyKeyId};

mod apply;
mod procedure;
mod relational_join;
mod selected_cross;
pub use super::execute::scalar_to_vid;
pub use apply::{SpillSetApplyKind, SpillSetApplyPlan, SpillSetArgumentsPlan, SpillSetCollection};
pub use procedure::SpillSetProcedurePlan;
pub use relational_join::SpillSetJoinPlan;

/// The executing host's pinned, awaitable element-property reader.
///
/// The returned property retains its source reservation until the evaluator
/// has admitted and copied its scalar. Reads must use the same snapshot and
/// authority as the input rows. Only reached operands call this reader, so
/// CASE/coalesce, comprehensions and reduce preserve their original effects.
/// `Some(Ok(None))` is an absent property; outer `None` means this host cannot
/// read element properties and preserves the typed expression refusal.
/// Original source errors pass through without conversion to NULL.
pub trait AsyncSpillElementSource: Send {
    type Error: Send;
    type Property: std::borrow::Borrow<fgdb_types::CanonicalPropertyValue> + Send;

    fn element_property(
        &mut self,
        element: ElementId,
        key: PropertyKeyId,
    ) -> impl Future<Output = Option<Result<Option<Self::Property>, Self::Error>>> + Send;

    /// Read through the evaluator's existing cumulative work/scratch control.
    /// Unscoped resident hosts use it for every history search and property-key
    /// comparison. Scoped hosts admit visible work here and poll hidden source
    /// traversal separately, preserving their noninterference contract. This is
    /// the same control that admits expression evaluation and the property copy,
    /// not a fresh meter. Existing awaitable sources retain their read admission.
    fn element_property_with_control(
        &mut self,
        element: ElementId,
        key: PropertyKeyId,
        _control: &mut (impl FnMut(GlaExecutionEvent) -> Result<(), Self::Error> + Send),
    ) -> impl Future<Output = Option<Result<Option<Self::Property>, Self::Error>>> + Send {
        self.element_property(element, key)
    }

    /// Ordinary external relations have one pinned read cut. Preserve the
    /// reached-operand contract when the shared evaluator also identifies an
    /// original input column for mutation-specific resident readers.
    fn element_property_for_column_with_control(
        &mut self,
        _column: Option<usize>,
        element: ElementId,
        key: PropertyKeyId,
        control: &mut (impl FnMut(GlaExecutionEvent) -> Result<(), Self::Error> + Send),
    ) -> impl Future<Output = Option<Result<Option<Self::Property>, Self::Error>>> + Send {
        self.element_property_with_control(element, key, control)
    }

    /// Metadata uses the same cumulative evaluator control and snapshot as
    /// property reads. Hosts must charge before constructing any list/map or
    /// copying a payload, and stop on the first control error. The supplied
    /// catalog is immutable statement evidence, not a source-side lookup.
    fn element_metadata_with_control(
        &mut self,
        _element: ElementId,
        _kind: super::projection::GraphElementMetadata,
        _catalog: &crate::ReverseSymbolCatalog,
        _control: &mut (impl FnMut(GlaExecutionEvent) -> Result<(), Self::Error> + Send),
    ) -> impl Future<Output = Option<Result<Option<GraphValue>, Self::Error>>> + Send {
        async { None }
    }
}

/// A refusal found before any graph source or scratch writer is opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpillSetBuildError {
    /// Scope, selection, projection, UNWIND, numeric grouping, Cartesian
    /// products, correlated inner/optional/collected Apply and binary sets over graph,
    /// singleton or argument leaves are admitted. This ordinal is the depth
    /// from the root, including across binary and correlated operands.
    Unsupported {
        depth: usize,
    },
    Vertex(VertexScanBuildError),
    Edge(EdgeScanBuildError),
}
impl core::fmt::Display for SpillSetBuildError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unsupported { depth } => {
                write!(
                    f,
                    "external relation has an unsupported node at depth {depth}"
                )
            }
            Self::Vertex(error) => error.fmt(f),
            Self::Edge(error) => error.fmt(f),
        }
    }
}
impl core::error::Error for SpillSetBuildError {}

/// The ordinary async sort-input compiler owns all graph predicates, captures
/// and projection. Values owns the native singleton and opens no graph source.
/// Binary owns both complete operand plans and their checked set semantics.
/// Cross owns both complete children and their native left-major product.
/// Aggregate owns one complete input and the existing exact numeric reducer.
/// Apply owns a complete left input and a complete body per selected occurrence;
/// Arguments reads only its nearest enclosing Apply's imported row.
/// Procedure is available only through explicit single-procedure compilation;
/// the host admits and completes its source before downstream stages run.
/// This is a fixed source choice, never a fallback strategy.
#[derive(Clone, Debug)]
pub enum AsyncSpillSetSourcePlan {
    Values(SpillSetValuesPlan),
    Vertex(AsyncVertexScanPlan<GraphValueRow>),
    VertexProbe(AsyncVertexProbePlan<GraphValueRow>),
    Edge(AsyncEdgeScanPlan),
    Join(AsyncEdgeJoinPlan),
    Walk(AsyncGraphWalkPlan),
    Binary(SpillSetBinaryPlan),
    Cross(SpillSetCrossPlan),
    RowJoin(SpillSetJoinPlan),
    Aggregate(SpillSetAggregatePlan),
    Apply(SpillSetApplyPlan),
    Arguments(SpillSetArgumentsPlan),
    Procedure(SpillSetProcedurePlan),
}
impl AsyncSpillSetSourcePlan {
    pub fn kind(&self) -> ScanKind {
        match self {
            Self::Values(_) | Self::Arguments(_) => ScanKind::Values,
            Self::Vertex(_) | Self::VertexProbe(_) => ScanKind::Vertex,
            Self::Edge(_) | Self::Join(_) | Self::Walk(_) => ScanKind::Edge,
            Self::Binary(_)
            | Self::Cross(_)
            | Self::RowJoin(_)
            | Self::Apply(_)
            | Self::Procedure(_) => ScanKind::Set,
            Self::Aggregate(aggregate) => aggregate.input().source().kind(),
        }
    }
}

/// A compiler-owned Cartesian or selected product of complete native relations.
///
/// Complete the left child, then the right child exactly once, including when
/// either is empty or an enclosing page is zero. Each child retains its own
/// order, DISTINCT, grouping and page. Preserve the original left-major,
/// right-major occurrence sequence; neither child nor this product gains an
/// implicit result ordering. A compiler-proved native selection tests borrowed
/// pairs and copies only TRUE occurrences. Necessary equalities may restrict
/// candidate groups if private sorting restores the exact original occurrence
/// sequence before exposing output. Other correlations remain later row filters.
/// The enclosing Identity stage owns this node's ORDER BY/SKIP/LIMIT.
///
/// Plain output concatenates the original children; a selected product may
/// carry the native seam's column-only projection. No coercion or null padding
/// is introduced. Complete the selected product before a parent consumes it.
#[derive(Clone)]
pub struct SpillSetCrossPlan {
    left: Box<AsyncSpillSetPlan>,
    right: Box<AsyncSpillSetPlan>,
    columns: Vec<String>,
    types: Vec<GraphSetColumnType>,
    selection: Option<selected_cross::Selection>,
}

impl core::fmt::Debug for SpillSetCrossPlan {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SpillSetCrossPlan")
            .field("columns", &self.columns.len())
            .finish_non_exhaustive()
    }
}

impl SpillSetCrossPlan {
    pub fn left(&self) -> &AsyncSpillSetPlan {
        &self.left
    }
    pub fn right(&self) -> &AsyncSpillSetPlan {
        &self.right
    }
    pub fn columns(&self) -> &[String] {
        &self.columns
    }
    pub fn column_types(&self) -> &[GraphSetColumnType] {
        &self.types
    }

    /// Admit one pair against the original child schemas, then copy its output
    /// with the native value-copy kernels. This is not a witness test: physical
    /// hosts use select_pair_with_control before retaining selected products.
    /// InputSchema's operand is local to this pair: zero is left, one is right.
    /// NULL remains valid in each nullable domain, without narrowing Any.
    ///
    /// The host reserves both authenticated input rows before this call, then
    /// charges its cumulative meter and grows a separate output reservation on
    /// every ScratchEntry BEFORE returning success. Retain all three ownership
    /// guards through the returned row's awaited encode/append. No ResultRow
    /// event is charged, and failures never authorize a partial product.
    pub fn copy_pair_with_control<E>(
        &self,
        left: &GraphValueRow,
        right: &GraphValueRow,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<GraphValueRow, SpillSetRowError<E>> {
        self.validate_pair_with_control(left, right, control)?;
        self.copy_output_with_control(left, right, control)
    }
}

/// A compiler-owned intermediate numeric aggregate over a complete relation.
///
/// Finish the entire input, including every child grouping, DISTINCT, set
/// operation, order and page, before invoking definition(). The ordinary
/// external reducer owns all numeric and argument-DISTINCT semantics. Visit
/// its completed groups in native canonical key order, then convert EVERY
/// group to the ordinary row domain before starting the enclosing plan's
/// first stage. That Identity stage owns this node's ORDER BY/SKIP/LIMIT;
/// a later LIMIT zero cannot conceal a conversion or child-evaluation error.
///
/// Counts and integer sums require an exact Int64 representation. Exact
/// rational averages refuse even when their denominator is one; floating
/// results, extrema and NULL retain their canonical native values. No numeric
/// coercion, collection reducer or graph source is synthesized here.
#[derive(Clone)]
pub struct SpillSetAggregatePlan {
    input: Box<AsyncSpillSetPlan>,
    definition: SpillAggregateDefinition,
    columns: Vec<String>,
    types: Vec<GraphSetColumnType>,
}

impl core::fmt::Debug for SpillSetAggregatePlan {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SpillSetAggregatePlan")
            .field("columns", &self.columns.len())
            .field("definition", &"[REDACTED]")
            .finish()
    }
}

impl SpillSetAggregatePlan {
    pub fn input(&self) -> &AsyncSpillSetPlan {
        &self.input
    }
    pub fn definition(&self) -> &SpillAggregateDefinition {
        &self.definition
    }
    pub fn columns(&self) -> &[String] {
        &self.columns
    }
    pub fn column_types(&self) -> &[GraphSetColumnType] {
        &self.types
    }

    /// The SAME checked conversion as native materialized grouping. The host
    /// retains the authenticated group's reservation, charges its cumulative
    /// query meter and admits memory on ScratchEntry BEFORE this call owns a
    /// value. Retain the new reservation through all uses of the returned row,
    /// including awaited encoding/appends. No final ResultRow is charged.
    ///
    /// A value/control failure invalidates the entire tentative result. Do not
    /// publish a prefix or retry with a different aggregate or scalar domain.
    pub fn convert_row_with_control<E>(
        &self,
        row: &GraphAggregateRow,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<GraphValueRow, SpillSetAggregateRowError<E>> {
        if row.keys().len() != self.definition.key_columns().len()
            || row.values().len() != self.definition.aggregate_columns().len()
        {
            return Err(SpillSetAggregateRowError::Value(
                GraphAggregateError::InvalidReductionInput,
            ));
        }
        super::aggregate::convert_row(row, control)
    }

    /// Complete the native conversion barrier once after every group succeeds,
    /// including when a keyed input has no groups. This final Work checkpoint
    /// precedes every downstream expression, filter, ordering and page.
    pub fn finish_conversion_with_control<E>(
        &self,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<(), SpillSetAggregateRowError<E>> {
        super::aggregate::finish_conversion(control)
    }
}

/// A compiler-owned binary relation, including both complete child plans.
///
/// Execute the complete left child, then the complete right child, even if
/// either returns no rows or a parent asks for LIMIT zero. Only after both
/// children succeed, sort each completed child by canonical whole-row order
/// (NULL first). DISTINCT additionally deduplicates EACH child before merging;
/// output-only deduplication does not implement EXCEPT DISTINCT. Operand order
/// and pagination belong to the child and must run before this canonical sort.
///
/// The merge emits canonical whole-row order. Its enclosing plan's first stage
/// then applies the binary node's own ORDER BY/SKIP/LIMIT before any parent
/// stage. Column names belong to the left child; position and value domains of
/// both children were checked by the native relational binder.
#[derive(Clone)]
pub struct SpillSetBinaryPlan {
    left: Box<AsyncSpillSetPlan>,
    right: Box<AsyncSpillSetPlan>,
    operation: GraphSetOperation,
    quantifier: GraphSetQuantifier,
    columns: Vec<String>,
    types: Vec<GraphSetColumnType>,
}

impl core::fmt::Debug for SpillSetBinaryPlan {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SpillSetBinaryPlan")
            .field("operation", &self.operation)
            .field("quantifier", &self.quantifier)
            .field("columns", &self.columns.len())
            .field("definition", &"[REDACTED]")
            .finish()
    }
}

impl SpillSetBinaryPlan {
    pub fn left(&self) -> &AsyncSpillSetPlan {
        &self.left
    }
    pub fn right(&self) -> &AsyncSpillSetPlan {
        &self.right
    }
    pub fn operation(&self) -> GraphSetOperation {
        self.operation
    }
    pub fn quantifier(&self) -> GraphSetQuantifier {
        self.quantifier
    }
    pub fn columns(&self) -> &[String] {
        &self.columns
    }
    pub fn column_types(&self) -> &[GraphSetColumnType] {
        &self.types
    }

    /// Decide one step using the SAME transition as the native resident merge.
    /// The caller owns at most one current head per sorted child and may use
    /// canonical encoded rows without allocating a decoded copy. The comparator
    /// must implement complete native canonical row ordering, including value
    /// type identity and NULL equality, and charge its own work through control.
    /// An explicit ORDER BY comparator or raw framing-byte order is invalid.
    ///
    /// This charges Work before comparison/decision, never ScratchEntry or a
    /// final ResultRow. The host uses its original cumulative query allowance,
    /// reserves payload bytes before pulling heads, and retains each reservation
    /// through any awaited append. A refusal is terminal for the host's tentative
    /// merge; no output handle may escape. Follow a returned advance exactly once
    /// and call again until Done, including the unselected suffix of either child.
    pub fn next_with_control<T: ?Sized, E, C, F>(
        &self,
        left: Option<&T>,
        right: Option<&T>,
        control: &mut C,
        compare: &mut F,
    ) -> Result<SpillSetMergeStep, E>
    where
        C: FnMut(GlaExecutionEvent) -> Result<(), E>,
        F: FnMut(&T, &T, &mut C) -> Result<core::cmp::Ordering, E>,
    {
        merge::next_step(
            left,
            right,
            self.operation,
            self.quantifier,
            control,
            compare,
        )
    }
}

/// A compiler-owned native singleton source with one zero-column occurrence.
/// Starting it performs no graph access or source-record accounting. The host
/// separately admits its private input occurrence before encoding or appending.
#[derive(Clone, Debug)]
pub struct SpillSetValuesPlan {
    _private: (),
}
impl SpillSetValuesPlan {
    /// Charge the existing native Values work and retention before constructing
    /// its identity tuple. These events belong to the SAME cumulative allowance
    /// used by every following stage; no final ResultRow is charged here.
    ///
    /// The host retains the returned cursor's reservation, used by the yielded
    /// row's last use, including awaited encoding/appends. The consuming cursor
    /// emits exactly one unit row and then exhausts. Its first stage still owns
    /// the Values node's page; a later LIMIT zero never skips this source.
    pub fn start<E>(
        &self,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<SpillSetRows, SpillSetRowError<E>> {
        control(GlaExecutionEvent::Work).map_err(SpillSetRowError::Control)?;
        control(GlaExecutionEvent::ScratchEntry).map_err(SpillSetRowError::Control)?;
        Ok(SpillSetRows {
            state: StageRows::One(Some(GraphValueRow::unit())),
        })
    }
}

#[derive(Clone)]
struct GraphSourceMetadata {
    pattern: PreparedGraphPattern<GraphValueRow>,
    tail: ScanSortTail,
}

/// A bound source, binary relation, Cartesian product or grouping with row barriers.
///
/// First consume the complete source and apply its source_tail(), when present,
/// including hidden-column removal. Values emits one zero-column identity tuple
/// and has no graph pattern or scan tail. Binary executes both complete child
/// plans and merges them according to its native contract, also without a graph
/// pattern or scan tail. Cross preserves both complete children in a left-major
/// product. Aggregate reduces its complete child and converts all groups through
/// the native row-domain boundary. Then execute stages() in order. An admitted
/// Set canonicalizes visible graph tuples after the leaf's ORDER BY/SKIP/LIMIT.
/// A standalone pattern retains the order established by its own tail.
/// No source, expression, clause or unsupported descendant is erased even when
/// the final count is zero. Bound plans contain no storage or query authority.
#[derive(Clone)]
pub struct AsyncSpillSetPlan {
    source: AsyncSpillSetSourcePlan,
    graph: Option<GraphSourceMetadata>,
    stages: Vec<SpillSetStage>,
}

#[derive(Default)]
struct SourceAdmission {
    max_count: usize,
    count: usize,
    bounded_walks: bool,
    repeated_procedures: bool,
    complete_metadata: bool,
}

impl AsyncSpillSetPlan {
    pub fn compile(query: &PreparedGraphSet) -> Result<Self, SpillSetBuildError> {
        Self::compile_at(query, 0, &mut SourceAdmission::default(), false)
    }

    /// Compile a standalone graph RETURN, preserving its tail through delivery.
    pub fn compile_pattern(
        pattern: PreparedGraphPattern<GraphValueRow>,
    ) -> Result<Self, SpillSetBuildError> {
        Self::compile_standalone(pattern, false, false)
    }

    /// Preserve a standalone RETURN's order and page on a host that supplies
    /// both same-cut vertex roots and independently positioned incidence reads.
    pub fn compile_pattern_with_bounded_walks(
        pattern: PreparedGraphPattern<GraphValueRow>,
    ) -> Result<Self, SpillSetBuildError> {
        Self::compile_standalone(pattern, true, false)
    }

    /// Compile a standalone graph RETURN for a cold host with same-cut,
    /// governed element metadata reads. Metadata columns carry identities
    /// out of the selected source and are completed before their original
    /// ordering, DISTINCT and page. Other physical profiles are unchanged.
    pub fn compile_pattern_with_cold_element_metadata(
        pattern: PreparedGraphPattern<GraphValueRow>,
    ) -> Result<Self, SpillSetBuildError> {
        Self::compile_standalone(pattern, true, true)
    }

    fn compile_standalone(
        pattern: PreparedGraphPattern<GraphValueRow>,
        bounded_walks: bool,
        complete_metadata: bool,
    ) -> Result<Self, SpillSetBuildError> {
        let types: Vec<_> = pattern
            .value_columns()
            .iter()
            .map(GraphSetColumnType::from)
            .collect();
        let output = SpillSetStage {
            input: types.clone(),
            columns: pattern.columns().to_vec(),
            types,
            operation: Operation::Identity,
            order: None,
            distinct: false,
            offset: 0,
            count: None,
        };
        Self::compile_graph_source(pattern, vec![output], bounded_walks, complete_metadata)
    }

    /// Admit native variable-length graph leaves for a host with a vertex
    /// root and independently positioned incidence reads at the same cut.
    /// Every route occurrence is retained until the ordinary external tail
    /// applies canonical ordering, DISTINCT and paging. The asynchronous walk
    /// compiler admits finite bounds, supported shortest selectors and open
    /// TRAIL/ACYCLIC/SIMPLE or DIFFERENT EDGES routes. Unbounded repeatable WALK
    /// and unsupported local instructions still refuse.
    /// Ordinary resident and authorized hosts keep their own source profile.
    pub fn compile_with_bounded_walks(
        query: &PreparedGraphSet,
    ) -> Result<Self, SpillSetBuildError> {
        Self::compile_at(
            query,
            0,
            &mut SourceAdmission {
                bounded_walks: true,
                ..SourceAdmission::default()
            },
            false,
        )
    }

    /// The cold ordered host supplies bounded graph leaves, governed metadata
    /// point reads and repeated procedures at one pinned cut. It must inspect
    /// every procedure definition before I/O and charge all sources and row
    /// stages against the original cumulative policy. This explicit profile
    /// does not widen ordinary resident or selected-scan admission.
    pub fn compile_with_cold_element_metadata(
        query: &PreparedGraphSet,
    ) -> Result<Self, SpillSetBuildError> {
        Self::compile_at(
            query,
            0,
            &mut SourceAdmission {
                max_count: usize::MAX,
                bounded_walks: true,
                repeated_procedures: true,
                complete_metadata: true,
                ..SourceAdmission::default()
            },
            false,
        )
    }

    /// Admit exactly one procedure source that executes once, outside every
    /// correlated Apply body. The ordinary compiler still refuses procedures.
    /// This is a physical-source capability, not query or storage authority.
    ///
    /// Before opening any source or scratch writer, the host must inspect
    /// `procedure_source()` and admit its namespace, signature, graph selection
    /// and output profile. Arguments remain unevaluated until that source is
    /// reached: earlier children and expressions retain their error order.
    /// All ordinary descendants are still compiled, even beneath empty pages.
    pub fn compile_with_single_procedure(
        query: &PreparedGraphSet,
    ) -> Result<Self, SpillSetBuildError> {
        Self::compile_with_procedure_limit(query, 1, false, false)
    }

    /// Admit one or more independent procedure sources, each executed once
    /// in its original child order. Procedures inside every Apply body still
    /// refuse, including uncorrelated bodies and bodies hidden by empty pages.
    /// Ordinary compilation and the explicit single-source API keep their
    /// existing refusal boundaries.
    ///
    /// Before opening any source or scratch writer, the host must inspect
    /// EVERY procedure through `all_procedure_sources` and admit its registered
    /// shape. This capability grants no query or storage authority. Arguments
    /// remain lazy at each reached source, and all source, evaluator and
    /// physical work belongs to the enclosing query's cumulative allowance.
    pub fn compile_with_independent_procedures(
        query: &PreparedGraphSet,
    ) -> Result<Self, SpillSetBuildError> {
        Self::compile_with_procedure_limit(query, usize::MAX, false, false)
    }

    /// Combine independent procedures with the buffered host's admitted path
    /// leaves. Every procedure still requires complete host admission before
    /// I/O, and calls inside Apply bodies still refuse. The host must support
    /// both source capabilities at the same cut with cumulative allowances.
    /// This does not widen ordinary, single-procedure or authorized profiles.
    pub fn compile_with_independent_procedures_and_bounded_walks(
        query: &PreparedGraphSet,
    ) -> Result<Self, SpillSetBuildError> {
        Self::compile_with_procedure_limit(query, usize::MAX, true, false)
    }

    /// Admit procedure sources inside Apply bodies as well as independent
    /// sources. Every reached outer occurrence executes its complete body with
    /// the same pinned cut and the enclosing query's remaining allowances.
    /// Correlated arguments evaluate against the body's explicit imported
    /// frame; constants still use the native unit row. Reached element reads
    /// use the same pinned source. No kernel or completed result is reused.
    ///
    /// Before I/O, the host must admit EVERY definition through
    /// `all_procedure_sources`, including bodies skipped by empty or NULL input.
    /// Ordinary, single-source and independent-source profiles remain unchanged.
    pub fn compile_with_repeated_procedures(
        query: &PreparedGraphSet,
    ) -> Result<Self, SpillSetBuildError> {
        Self::compile_with_procedure_limit(query, usize::MAX, false, true)
    }

    /// Combine repeated procedures with admitted path leaves for a host that
    /// implements both capabilities under one snapshot and cumulative policy.
    pub fn compile_with_repeated_procedures_and_bounded_walks(
        query: &PreparedGraphSet,
    ) -> Result<Self, SpillSetBuildError> {
        Self::compile_with_procedure_limit(query, usize::MAX, true, true)
    }

    fn compile_with_procedure_limit(
        query: &PreparedGraphSet,
        max_count: usize,
        bounded_walks: bool,
        repeated_procedures: bool,
    ) -> Result<Self, SpillSetBuildError> {
        let mut admission = SourceAdmission {
            max_count,
            count: 0,
            bounded_walks,
            repeated_procedures,
            complete_metadata: false,
        };
        let plan = Self::compile_at(query, 0, &mut admission, false)?;
        if admission.count == 0 {
            return Err(SpillSetBuildError::Unsupported { depth: 0 });
        }
        Ok(plan)
    }

    fn compile_at(
        query: &PreparedGraphSet,
        depth: usize,
        admission: &mut SourceAdmission,
        in_apply_body: bool,
    ) -> Result<Self, SpillSetBuildError> {
        let mut stages = Vec::new();
        let pattern = match compile_stages(query, depth, &mut stages, admission, in_apply_body)? {
            CompiledSource::Values => {
                return Ok(Self {
                    source: AsyncSpillSetSourcePlan::Values(SpillSetValuesPlan { _private: () }),
                    graph: None,
                    stages,
                });
            }
            CompiledSource::Binary(binary) => {
                return Ok(Self {
                    source: AsyncSpillSetSourcePlan::Binary(binary),
                    graph: None,
                    stages,
                });
            }
            CompiledSource::Cross(cross) => {
                return Ok(Self {
                    source: AsyncSpillSetSourcePlan::Cross(cross),
                    graph: None,
                    stages,
                });
            }
            CompiledSource::RowJoin(join) => {
                return Ok(Self {
                    source: AsyncSpillSetSourcePlan::RowJoin(join),
                    graph: None,
                    stages,
                });
            }
            CompiledSource::Aggregate(aggregate) => {
                return Ok(Self {
                    source: AsyncSpillSetSourcePlan::Aggregate(aggregate),
                    graph: None,
                    stages,
                });
            }
            CompiledSource::Apply(apply) => {
                return Ok(Self {
                    source: AsyncSpillSetSourcePlan::Apply(apply),
                    graph: None,
                    stages,
                });
            }
            CompiledSource::Arguments(arguments) => {
                return Ok(Self {
                    source: AsyncSpillSetSourcePlan::Arguments(arguments),
                    graph: None,
                    stages,
                });
            }
            CompiledSource::Procedure(procedure) => {
                return Ok(Self {
                    source: AsyncSpillSetSourcePlan::Procedure(procedure),
                    graph: None,
                    stages,
                });
            }
            CompiledSource::Pattern(pattern) => pattern,
        };
        Self::compile_graph_source(
            pattern.clone(),
            stages,
            admission.bounded_walks,
            admission.complete_metadata,
        )
    }

    fn compile_graph_source(
        pattern: PreparedGraphPattern<GraphValueRow>,
        mut stages: Vec<SpillSetStage>,
        bounded_walks: bool,
        complete_metadata: bool,
    ) -> Result<Self, SpillSetBuildError> {
        let pattern = if complete_metadata {
            lower_cold_metadata(pattern, &mut stages)?
        } else {
            pattern
        };
        let (source, source_tail) = if bounded_walks
            && matches!(
                pattern.plan().operators().first(),
                Some(GlaOperator::ScanVertices)
            )
            && pattern
                .plan()
                .operators()
                .iter()
                .any(|op| matches!(op, GlaOperator::Probe { .. } | GlaOperator::Collect { .. }))
        {
            let (plan, tail) = AsyncVertexProbePlan::compile_sort_input(pattern.plan())
                .map_err(SpillSetBuildError::Vertex)?;
            (AsyncSpillSetSourcePlan::VertexProbe(plan), tail)
        } else if bounded_walks
            && matches!(
                pattern.plan().operators().first(),
                Some(GlaOperator::ScanVertices)
            )
            && pattern
                .plan()
                .operators()
                .iter()
                .any(|op| matches!(op, GlaOperator::VarLengthExpand { .. }))
        {
            let (plan, tail) = AsyncGraphWalkPlan::compile_sort_input(pattern.plan())
                .map_err(SpillSetBuildError::Edge)?;
            (AsyncSpillSetSourcePlan::Walk(plan), tail)
        } else if matches!(
            pattern.plan().operators().first(),
            Some(GlaOperator::ScanEdges { .. })
        ) {
            // Choose the source contract from the complete native program,
            // never by retrying a failed single-edge plan or storage operation.
            // Correlated probes and collections require the asynchronous join
            // driver even when the outer match has only its root edge.
            if pattern.plan().operators().iter().any(|op| {
                matches!(
                    op,
                    GlaOperator::Expand { .. }
                        | GlaOperator::Probe { .. }
                        | GlaOperator::Collect { .. }
                        | GlaOperator::Optional { .. }
                )
            }) {
                let (plan, tail) = AsyncEdgeJoinPlan::compile_sort_input(pattern.plan())
                    .map_err(SpillSetBuildError::Edge)?;
                (AsyncSpillSetSourcePlan::Join(plan), tail)
            } else {
                let (plan, tail) = AsyncEdgeScanPlan::compile_sort_input(pattern.plan())
                    .map_err(SpillSetBuildError::Edge)?;
                (AsyncSpillSetSourcePlan::Edge(plan), tail)
            }
        } else {
            let (plan, tail) = AsyncVertexScanPlan::compile_sort_input(pattern.plan())
                .map_err(SpillSetBuildError::Vertex)?;
            (AsyncSpillSetSourcePlan::Vertex(plan), tail)
        };
        Ok(Self {
            source,
            graph: Some(GraphSourceMetadata {
                pattern,
                tail: source_tail,
            }),
            stages,
        })
    }

    pub fn source_pattern(&self) -> Option<&PreparedGraphPattern<GraphValueRow>> {
        self.graph.as_ref().map(|graph| &graph.pattern)
    }
    pub fn source(&self) -> &AsyncSpillSetSourcePlan {
        &self.source
    }

    /// The first explicit procedure source in original child order.
    /// Single-source hosts may inspect their sole capability here; plural
    /// hosts must use `all_procedure_sources` to admit every source instead.
    /// Default-compiled plans return None. This definition-only inspection
    /// never evaluates arguments or reads data.
    pub fn procedure_source(&self) -> Option<&SpillSetProcedurePlan> {
        match &self.source {
            AsyncSpillSetSourcePlan::Procedure(procedure) => Some(procedure),
            AsyncSpillSetSourcePlan::Binary(binary) => binary
                .left()
                .procedure_source()
                .or_else(|| binary.right().procedure_source()),
            AsyncSpillSetSourcePlan::Cross(cross) => cross
                .left()
                .procedure_source()
                .or_else(|| cross.right().procedure_source()),
            AsyncSpillSetSourcePlan::RowJoin(join) => join
                .left()
                .procedure_source()
                .or_else(|| join.right().procedure_source()),
            AsyncSpillSetSourcePlan::Aggregate(aggregate) => aggregate.input().procedure_source(),
            AsyncSpillSetSourcePlan::Apply(apply) => apply
                .left()
                .procedure_source()
                .or_else(|| apply.right().procedure_source()),
            _ => None,
        }
    }

    /// Visit procedure definitions in original child order without allocation,
    /// argument evaluation or source reads. Return false immediately when the
    /// predicate refuses one definition. Empty source sets return true without
    /// invoking the predicate; a host requiring a procedure must track whether
    /// it saw one. Every child is inspected even when a page or empty sibling
    /// would suppress its output. Apply bodies are included even when their
    /// runtime invocation is skipped; this visits definitions, not invocations.
    pub fn all_procedure_sources(
        &self,
        predicate: &mut impl FnMut(&SpillSetProcedurePlan) -> bool,
    ) -> bool {
        match &self.source {
            AsyncSpillSetSourcePlan::Procedure(procedure) => predicate(procedure),
            AsyncSpillSetSourcePlan::Binary(binary) => {
                binary.left().all_procedure_sources(predicate)
                    && binary.right().all_procedure_sources(predicate)
            }
            AsyncSpillSetSourcePlan::Cross(cross) => {
                cross.left().all_procedure_sources(predicate)
                    && cross.right().all_procedure_sources(predicate)
            }
            AsyncSpillSetSourcePlan::RowJoin(join) => {
                join.left().all_procedure_sources(predicate)
                    && join.right().all_procedure_sources(predicate)
            }
            AsyncSpillSetSourcePlan::Aggregate(aggregate) => {
                aggregate.input().all_procedure_sources(predicate)
            }
            AsyncSpillSetSourcePlan::Apply(apply) => {
                apply.left().all_procedure_sources(predicate)
                    && apply.right().all_procedure_sources(predicate)
            }
            _ => true,
        }
    }

    pub fn source_columns(&self) -> &[String] {
        match &self.source {
            AsyncSpillSetSourcePlan::Binary(binary) => binary.columns(),
            AsyncSpillSetSourcePlan::Cross(cross) => cross.columns(),
            AsyncSpillSetSourcePlan::RowJoin(join) => join.columns(),
            AsyncSpillSetSourcePlan::Aggregate(aggregate) => aggregate.columns(),
            AsyncSpillSetSourcePlan::Apply(apply) => apply.columns(),
            AsyncSpillSetSourcePlan::Arguments(arguments) => arguments.columns(),
            AsyncSpillSetSourcePlan::Procedure(procedure) => procedure.columns(),
            _ => self
                .graph
                .as_ref()
                .map_or(&[], |graph| graph.pattern.columns()),
        }
    }
    pub fn source_tail(&self) -> Option<&ScanSortTail> {
        self.graph.as_ref().map(|graph| &graph.tail)
    }
    pub fn stages(&self) -> &[SpillSetStage] {
        &self.stages
    }

    /// A complete source-free program with at most one output occurrence.
    /// The native Values leaf is followed only by non-expanding row stages;
    /// their order and DISTINCT are therefore identities, while every stage's
    /// expressions and page must still run in sequence. No graph/procedure,
    /// imported argument, element read or UNWIND can enter this profile.
    pub fn is_singleton_projection(&self) -> bool {
        matches!(self.source, AsyncSpillSetSourcePlan::Values(_))
            && self.stages.iter().all(|stage| {
                matches!(
                    stage.operation,
                    Operation::Identity | Operation::Filter(_) | Operation::Project { .. }
                ) && !stage.may_read_elements()
            })
    }

    /// Logical graph/procedure-source count, independent of runtime row cardinality.
    /// An Apply body keeps the same source-ordinal range on every invocation,
    /// including when the left child has no rows and the body never runs.
    /// Values and Arguments occupy no graph-source ordinal.
    pub fn source_count(&self) -> usize {
        match &self.source {
            AsyncSpillSetSourcePlan::Vertex(_)
            | AsyncSpillSetSourcePlan::VertexProbe(_)
            | AsyncSpillSetSourcePlan::Edge(_)
            | AsyncSpillSetSourcePlan::Join(_)
            | AsyncSpillSetSourcePlan::Walk(_)
            | AsyncSpillSetSourcePlan::Procedure(_) => 1,
            AsyncSpillSetSourcePlan::Values(_) | AsyncSpillSetSourcePlan::Arguments(_) => 0,
            AsyncSpillSetSourcePlan::Binary(binary) => {
                binary.left().source_count() + binary.right().source_count()
            }
            AsyncSpillSetSourcePlan::Cross(cross) => {
                cross.left().source_count() + cross.right().source_count()
            }
            AsyncSpillSetSourcePlan::RowJoin(join) => {
                join.left().source_count() + join.right().source_count()
            }
            AsyncSpillSetSourcePlan::Aggregate(aggregate) => aggregate.input().source_count(),
            AsyncSpillSetSourcePlan::Apply(apply) => {
                apply.left().source_count() + apply.right().source_count()
            }
        }
    }
    /// Total bounded physical barriers, including both binary descendants and
    /// their two canonicalization passes plus merge, Cartesian descendants and
    /// product/copy passes or keyed occurrence restoration, and every
    /// aggregate's input, reduction, canonical group order and checked row
    /// conversion.
    /// Internal aggregate partitions/argument support have their own finite
    /// limits; aggregate_count() gives their number of independent reducers.
    /// This is a static plan bound, not an Apply invocation-count bound. Hosts
    /// must retire each completed invocation's transient metadata or separately
    /// admit it under the original cumulative allowance. It never grants larger
    /// byte or work allowances.
    pub fn stage_count(&self) -> usize {
        let descendants = match &self.source {
            AsyncSpillSetSourcePlan::Binary(binary) => binary
                .left()
                .stage_count()
                .saturating_add(binary.right().stage_count())
                .saturating_add(3),
            AsyncSpillSetSourcePlan::Cross(cross) => cross
                .left()
                .stage_count()
                .saturating_add(cross.right().stage_count())
                // Keyed selection tags and sorts both original children,
                // emits candidates through the native predicate, restores
                // occurrence order, strips private tags, then copies output.
                .saturating_add(if cross.supports_keyed_selection() {
                    8
                } else {
                    2
                }),
            AsyncSpillSetSourcePlan::RowJoin(join) => join
                .left()
                .stage_count()
                .saturating_add(join.right().stage_count())
                // Keyed joins sort both children, then write one output run.
                // Residual right-absence sweeps only reread these same runs.
                // General unkeyed joins emit and copy.
                .saturating_add(
                    if join.supports_merge_presence()
                        || join.supports_merge_pairs()
                        || join.supports_merge_filtered()
                    {
                        3
                    } else {
                        2
                    },
                ),
            AsyncSpillSetSourcePlan::Aggregate(aggregate) => {
                aggregate.input().stage_count().saturating_add(3)
            }
            AsyncSpillSetSourcePlan::Apply(apply) => apply
                .left()
                .stage_count()
                .saturating_add(apply.right().stage_count())
                .saturating_add(2),
            _ => 0,
        };
        self.stages.len().saturating_add(descendants)
    }
    /// Exact number of intermediate numeric reducers, including all binary
    /// descendants. Hosts reserve each reducer's partition/DISTINCT append
    /// envelope without refreshing the cumulative query's disk or work budget.
    pub fn aggregate_count(&self) -> usize {
        match &self.source {
            AsyncSpillSetSourcePlan::Aggregate(aggregate) => {
                aggregate.input().aggregate_count().saturating_add(1)
            }
            AsyncSpillSetSourcePlan::Binary(binary) => binary
                .left()
                .aggregate_count()
                .saturating_add(binary.right().aggregate_count()),
            AsyncSpillSetSourcePlan::Cross(cross) => cross
                .left()
                .aggregate_count()
                .saturating_add(cross.right().aggregate_count()),
            AsyncSpillSetSourcePlan::RowJoin(join) => join
                .left()
                .aggregate_count()
                .saturating_add(join.right().aggregate_count()),
            AsyncSpillSetSourcePlan::Apply(apply) => apply
                .left()
                .aggregate_count()
                .saturating_add(apply.right().aggregate_count()),
            _ => 0,
        }
    }
    pub fn columns(&self) -> &[String] {
        self.stages
            .last()
            .expect("every admitted source leaf is a stage")
            .columns()
    }
    pub fn column_types(&self) -> &[GraphSetColumnType] {
        self.stages
            .last()
            .expect("every admitted source leaf is a stage")
            .column_types()
    }
}
impl core::fmt::Debug for AsyncSpillSetPlan {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AsyncSpillSetPlan")
            .field("source", &self.source.kind())
            .field("stages", &self.stages.len())
            .field("definition", &"[REDACTED]")
            .finish()
    }
}

/// Keep the selected scan's finite record demand while completing native leaf
/// metadata through the host's governed point reader. The original full-width
/// tail belongs to the completed values: sorting identities or trimming hidden
/// cells first would change DISTINCT, ordering and page membership.
fn lower_cold_metadata(
    pattern: PreparedGraphPattern<GraphValueRow>,
    stages: &mut Vec<SpillSetStage>,
) -> Result<PreparedGraphPattern<GraphValueRow>, SpillSetBuildError> {
    use projection::GraphElementMetadata;

    let Some((projection_at, columns)) = pattern
        .plan()
        .operators()
        .iter()
        .enumerate()
        .rev()
        .find_map(|(at, operator)| match operator {
            GlaOperator::ProjectValues { columns } => Some((at, columns)),
            _ => None,
        })
    else {
        return Ok(pattern);
    };
    if !columns.iter().any(|column| {
        matches!(
            column,
            ValueProjection::Properties { .. }
                | ValueProjection::EdgeProperties { .. }
                | ValueProjection::Labels { .. }
                | ValueProjection::Type { .. }
        )
    }) {
        return Ok(pattern);
    }
    let unsupported = || SpillSetBuildError::Unsupported { depth: 0 };
    let tail = ScanSortTail::compile(pattern.plan()).map_err(|_| unsupported())?;
    let catalog = pattern
        .plan()
        .reverse_catalog
        .as_ref()
        .ok_or_else(unsupported)?
        .clone();
    if pattern.columns().len() != tail.visible_width() {
        return Err(unsupported());
    }

    let names_only = lower_cold_keys_projection(columns, &tail, stages);
    let types: Vec<_> = columns
        .iter()
        .enumerate()
        .map(|(index, column)| {
            if names_only.as_ref().is_some_and(|keys| keys[index]) {
                GraphSetColumnType::List
            } else {
                GraphSetColumnType::from(column)
            }
        })
        .collect();
    let mut names = pattern.columns().to_vec();
    for index in names.len()..columns.len() {
        let mut name = format!("__fgdb_spill_hidden_{index}");
        while names.contains(&name) {
            name.push('_');
        }
        names.push(name);
    }
    let mut raw_columns = Vec::with_capacity(columns.len());
    let mut projection = Vec::with_capacity(columns.len());
    for (index, column) in columns.iter().enumerate() {
        let properties = if names_only.as_ref().is_some_and(|keys| keys[index]) {
            GraphElementMetadata::Keys
        } else {
            GraphElementMetadata::Properties
        };
        let (raw, metadata) = match *column {
            ValueProjection::Properties { slot } => {
                (ValueProjection::Vertex { slot }, Some(properties))
            }
            ValueProjection::EdgeProperties { capture } => (
                ValueProjection::Path {
                    capture,
                    function: GraphPathFunction::Edge,
                },
                Some(properties),
            ),
            ValueProjection::Labels { slot } => (
                ValueProjection::Vertex { slot },
                Some(GraphElementMetadata::Labels),
            ),
            ValueProjection::Type { capture } => (
                ValueProjection::Path {
                    capture,
                    function: GraphPathFunction::Edge,
                },
                Some(GraphElementMetadata::Type),
            ),
            _ => (*column, None),
        };
        raw_columns.push(raw);
        let value = GraphSetValue::Column(index);
        projection.push(GraphSetProjection::new(
            names[index].clone(),
            match metadata {
                Some(kind) => GraphSetValue::ElementMetadata {
                    kind,
                    value: Box::new(value),
                    catalog: Some(catalog.clone()),
                },
                None => value,
            },
        ));
    }
    let raw_types = raw_columns.iter().map(GraphSetColumnType::from).collect();
    let mut operators = pattern.plan().operators()[..projection_at].to_vec();
    operators.push(GlaOperator::ProjectValues {
        columns: raw_columns,
    });
    operators.push(GlaOperator::OrderByValues);
    operators.push(GlaOperator::Limit {
        offset: 0,
        count: None,
    });
    let mut logical = GlaPlan::from_operators(operators);
    logical.reverse_catalog = Some(catalog);

    let mut lowered = vec![SpillSetStage {
        input: raw_types,
        columns: names.clone(),
        types: types.clone(),
        operation: Operation::Project {
            projection,
            element_effect: projection::ElementReadEffect::Metadata,
        },
        order: Some(if tail.has_explicit_order() {
            tail.order().to_vec()
        } else {
            Vec::new()
        }),
        distinct: tail.distinct(),
        offset: tail.offset(),
        count: tail.count(),
    }];
    if tail.visible_width() != tail.evaluation_width() {
        lowered.push(SpillSetStage {
            input: types.clone(),
            columns: pattern.columns().to_vec(),
            types: types[..tail.visible_width()].to_vec(),
            operation: Operation::Project {
                projection: pattern
                    .columns()
                    .iter()
                    .enumerate()
                    .map(|(index, name)| {
                        GraphSetProjection::new(name.clone(), GraphSetValue::Column(index))
                    })
                    .collect(),
                element_effect: projection::ElementReadEffect::None,
            },
            order: None,
            distinct: false,
            offset: 0,
            count: None,
        });
    }
    lowered.append(stages);
    *stages = lowered;
    Ok(pattern.with_physical_projection(logical, names))
}

/// Elide complete property values only across a transparent graph boundary.
/// The first consuming projection may only copy cells or read direct keys()
/// and size(keys()) from native map columns, and must restore output order.
/// Size retains its ordinary NULL, checked length and control semantics.
/// Source selection, hidden ranks and other expressions retain the full-map
/// path. Explicit keys(properties(n)) uses ElementMetadata, so its reached
/// properties() operation is not removed by this optimization.
fn lower_cold_keys_projection(
    columns: &[ValueProjection],
    tail: &ScanSortTail,
    stages: &mut [SpillSetStage],
) -> Option<Vec<bool>> {
    fn keys_column(value: &GraphSetValue) -> Option<usize> {
        let value = match value {
            GraphSetValue::Size(value) => value.as_ref(),
            value => value,
        };
        let GraphSetValue::Keys(value) = value else {
            return None;
        };
        let GraphSetValue::Column(index) = value.as_ref() else {
            return None;
        };
        Some(*index)
    }

    if tail.distinct()
        || tail.offset() != 0
        || tail.count().is_some()
        || tail.has_explicit_order()
        || tail.visible_width() != tail.evaluation_width()
    {
        return None;
    }
    let project_at = stages
        .iter()
        .position(|stage| !matches!(stage.operation, Operation::Identity))?;
    if stages[..project_at].iter().any(|stage| {
        stage.distinct
            || stage.offset != 0
            || stage.count.is_some()
            || stage.order.as_ref().is_some_and(|order| !order.is_empty())
            || stage.input != stage.types
            || stage.types.len() != columns.len()
    }) {
        return None;
    }
    let stage = &stages[project_at];
    let Operation::Project { projection, .. } = &stage.operation else {
        return None;
    };
    if stage.order.is_none() || stage.input.len() != columns.len() {
        return None;
    }

    let mut names_only = vec![false; columns.len()];
    let mut observed = vec![false; columns.len()];
    for output in projection {
        match output.value() {
            GraphSetValue::Column(index) => *observed.get_mut(*index)? = true,
            value => {
                let index = keys_column(value)?;
                if !matches!(
                    columns.get(index)?,
                    ValueProjection::Properties { .. } | ValueProjection::EdgeProperties { .. }
                ) {
                    return None;
                }
                names_only[index] = true;
            }
        }
    }
    for (keys, observed) in names_only.iter_mut().zip(observed) {
        *keys &= !observed;
    }
    if !names_only.iter().any(|keys| *keys) {
        return None;
    }

    for stage in &mut stages[..=project_at] {
        for (index, keys) in names_only.iter().enumerate() {
            if *keys {
                stage.input[index] = GraphSetColumnType::List;
                if matches!(stage.operation, Operation::Identity) {
                    stage.types[index] = GraphSetColumnType::List;
                }
            }
        }
    }
    if let Operation::Project { projection, .. } = &mut stages[project_at].operation {
        for output in projection {
            let Some(index) = keys_column(output.value()) else {
                continue;
            };
            if !names_only[index] {
                continue;
            }
            let mut value = output.value().clone();
            let inner = match &mut value {
                GraphSetValue::Size(inner) => inner.as_mut(),
                other => other,
            };
            *inner = GraphSetValue::Column(index);
            let name = output.name().to_owned();
            *output = GraphSetProjection::new(name, value);
        }
    }
    Some(names_only)
}

#[derive(Clone)]
enum Operation {
    Identity,
    Project {
        projection: Vec<GraphSetProjection>,
        element_effect: projection::ElementReadEffect,
    },
    Filter(RowPredicate),
    Unwind {
        value: GraphSetValue,
        element_effect: projection::ElementReadEffect,
    },
}

/// A checked per-input operation and its complete finish contract.
///
/// Consume and evaluate EVERY input row first, in the preceding stage's order.
/// UNWIND appends each list element in order and retains duplicate occurrences.
/// Once that input succeeds, sort when order() is Some, deduplicate complete
/// tuples when distinct(), then apply offset()/count(). Only the resulting
/// complete sequence may feed the next stage. No stage has hidden columns.
/// None order preserves the child's sequence; Some(empty) requests canonical
/// whole-row order with NULL first, while a nonempty order uses the native
/// explicit key directions/null placements and canonical whole-row tie break.
#[derive(Clone)]
pub struct SpillSetStage {
    input: Vec<GraphSetColumnType>,
    columns: Vec<String>,
    types: Vec<GraphSetColumnType>,
    operation: Operation,
    order: Option<Vec<GraphValueOrder>>,
    distinct: bool,
    offset: u64,
    count: Option<u64>,
}
impl SpillSetStage {
    pub fn columns(&self) -> &[String] {
        &self.columns
    }
    pub fn input_types(&self) -> &[GraphSetColumnType] {
        &self.input
    }
    pub fn column_types(&self) -> &[GraphSetColumnType] {
        &self.types
    }
    pub fn order(&self) -> Option<&[GraphValueOrder]> {
        self.order.as_deref()
    }
    pub fn distinct(&self) -> bool {
        self.distinct
    }
    pub fn offset(&self) -> u64 {
        self.offset
    }
    pub fn count(&self) -> Option<u64> {
        self.count
    }

    /// Whether this stage can request a property or metadata value from a
    /// carried element. Hosts without a scoped point reader use this cached
    /// effect to refuse the complete program before opening any source.
    pub fn may_read_elements(&self) -> bool {
        self.element_read_effect() != projection::ElementReadEffect::None
    }

    /// Whether any expression child can request element metadata, including
    /// complete properties, keys, labels, type or stored endpoints. This
    /// includes lazy branches without evaluating them; a selected-field host
    /// can reject the complete program before graph or scratch access.
    pub fn may_read_element_metadata(&self) -> bool {
        self.element_read_effect() == projection::ElementReadEffect::Metadata
    }

    /// Complete element property maps and key sets require enumeration, while
    /// topology readers can serve labels, type and endpoints independently.
    /// Inspect the whole stage before I/O, including an unchosen lazy branch;
    /// maps already carried as values do not require element enumeration.
    pub fn requires_complete_element_metadata(&self) -> bool {
        match &self.operation {
            Operation::Identity | Operation::Filter(_) => false,
            Operation::Project { projection, .. } => projection
                .iter()
                .any(|output| output.value().requires_complete_element_metadata()),
            Operation::Unwind { value, .. } => value.requires_complete_element_metadata(),
        }
    }

    fn element_read_effect(&self) -> projection::ElementReadEffect {
        match &self.operation {
            Operation::Identity | Operation::Filter(_) => projection::ElementReadEffect::None,
            Operation::Project { element_effect, .. }
            | Operation::Unwind { element_effect, .. } => *element_effect,
        }
    }

    /// The finite occurrence window of a singleton range or its immediately
    /// following identity projection. Neither stage may reorder the members.
    pub fn singleton_range_page(&self, next: Option<&Self>) -> Option<(u64, u64)> {
        if self.order.is_some()
            || self.distinct
            || !matches!(
                self.operation,
                Operation::Unwind {
                    value: GraphSetValue::Range { .. },
                    ..
                }
            )
        {
            return None;
        }
        let page = if self.count.is_some() || self.offset != 0 {
            self
        } else {
            let next = next?;
            if next.order.is_some() || next.distinct {
                return None;
            }
            match &next.operation {
                Operation::Identity => {}
                Operation::Project { projection, .. }
                    if projection.len() == self.columns.len()
                        && projection.iter().enumerate().all(|(index, item)| {
                            matches!(item.value(), GraphSetValue::Column(column) if *column == index)
                        }) => {}
                _ => return None,
            }
            next
        };
        Some((page.offset, page.count.filter(|&count| count > 0)?))
    }

    /// Start one admitted input occurrence using the existing native kernel.
    /// This never sorts, deduplicates, windows, reads storage or charges a final
    /// ResultRow. row_index is its position in this stage's complete input,
    /// matching the ordinary projection error vocabulary.
    ///
    /// The host must own the input's byte reservation before calling. Every
    /// callback precedes its native operation; charge the SAME cumulative query
    /// meter and grow a reservation on ScratchEntry before returning success.
    /// This reservation owns the returned cursor's input and evaluated state;
    /// retain it through the last emitted row's use, including awaited encoding
    /// or scratch append. UNWIND evaluates one complete list per input, never
    /// the expanded output bag. Its minimum resident state must fit admission.
    /// Each cursor step takes a separate control for its new output allocations.
    /// Refusals pass through unchanged; an unaccounted guard supplies no byte
    /// bound. Neither an empty output page nor a later stage skips this work.
    pub fn start<E>(
        &self,
        row: GraphValueRow,
        row_index: usize,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<SpillSetRows, SpillSetRowError<E>> {
        self.admit_input(&row, control)?;
        let mut event = |event| control(event).map_err(SpillSetRowError::Control);
        let state = match &self.operation {
            Operation::Identity => StageRows::One(Some(row)),
            Operation::Filter(predicate) => {
                StageRows::One(predicate.evaluate(&row, &mut event)?.then_some(row))
            }
            Operation::Project { projection, .. } => StageRows::One(Some(
                GraphSetProjection::evaluate_numbered_row_with_control(
                    &row,
                    row_index as u64,
                    projection,
                    &mut event,
                    &mut projection::no_element_reads,
                    |column, error| {
                        SpillSetRowError::Native(GraphSetExecutionError::Projection {
                            row: row_index,
                            column,
                            error,
                        })
                    },
                )?,
            )),
            Operation::Unwind { value, .. } => StageRows::Unwind(
                projection::UnwindRows::new(
                    row,
                    value,
                    &mut event,
                    &mut projection::no_element_reads,
                )
                .map_err(|error| match error {
                    projection::ProjectionFailure::Control(error) => error,
                    projection::ProjectionFailure::Arithmetic { column, error } => {
                        SpillSetRowError::Native(GraphSetExecutionError::Projection {
                            row: row_index,
                            column,
                            error,
                        })
                    }
                })?,
            ),
        };
        Ok(SpillSetRows { state })
    }

    /// Evaluate one input with the same schema, native events and error order
    /// as start(), awaiting only reached element-property operands. No source
    /// is prefetched or replayed. Dropping the future releases its private
    /// evaluation state; it never publishes a prefix.
    ///
    /// Preparation caches whether an expression can read an element. Stages
    /// without that effect retain the synchronous evaluator without recursive
    /// frame allocations or a per-row expression-tree scan.
    ///
    /// reserve_frame must grant the requested exact future byte size BEFORE
    /// its Box allocation and retain that grant through the future's last use
    /// or cancellation. These physical reservations are separate from native
    /// logical work. As with start(), ScratchEntry reservations must retain
    /// all evaluated values through the returned rows' awaited uses.
    pub async fn start_with_async_elements<E, S, M, G>(
        &self,
        row: GraphValueRow,
        row_index: usize,
        control: &mut (impl FnMut(GlaExecutionEvent) -> Result<(), E> + Send),
        source: &mut S,
        reserve_frame: &M,
    ) -> Result<SpillSetRows, SpillSetRowError<E>>
    where
        E: Send,
        S: AsyncSpillElementSource<Error = E>,
        M: Fn(usize) -> Result<G, E> + Sync,
        G: Send,
    {
        if !self.may_read_elements() {
            return self.start(row, row_index, control);
        }
        self.admit_input(&row, control)?;
        let expression_error = |error| match error {
            projection::ProjectionFailure::Control(error) => SpillSetRowError::Control(error),
            projection::ProjectionFailure::Arithmetic { column, error } => {
                SpillSetRowError::Native(GraphSetExecutionError::Projection {
                    row: row_index,
                    column,
                    error,
                })
            }
        };
        let state = match &self.operation {
            Operation::Identity => StageRows::One(Some(row)),
            Operation::Filter(predicate) => StageRows::One(
                predicate
                    .evaluate(&row, &mut |event| {
                        control(event).map_err(SpillSetRowError::Control)
                    })?
                    .then_some(row),
            ),
            Operation::Project { projection, .. } => StageRows::One(Some(
                projection::evaluate_async(
                    &row,
                    projection,
                    Some(row_index as u64),
                    control,
                    source,
                    reserve_frame,
                )
                .await
                .map_err(expression_error)?,
            )),
            // range() streams its members instead of materializing them
            // (fgdb-85aal), exactly as the synchronous UnwindRows::new does.
            Operation::Unwind {
                value: GraphSetValue::Range { start, end, step },
                ..
            } => {
                control(GlaExecutionEvent::Work).map_err(SpillSetRowError::Control)?;
                StageRows::Unwind(
                    projection::unwind_range_async(
                        row,
                        (start, end, step.as_deref()),
                        control,
                        source,
                        reserve_frame,
                    )
                    .await
                    .map_err(expression_error)?,
                )
            }
            Operation::Unwind { value, .. } => {
                control(GlaExecutionEvent::Work).map_err(SpillSetRowError::Control)?;
                let list = projection::evaluate_value_async(
                    value,
                    &row,
                    row.len(),
                    None,
                    control,
                    source,
                    reserve_frame,
                )
                .await
                .map_err(expression_error)?;
                StageRows::Unwind(
                    projection::UnwindRows::from_evaluated(row, list, control)
                        .map_err(expression_error)?,
                )
            }
        };
        Ok(SpillSetRows { state })
    }

    fn admit_input<E>(
        &self,
        row: &GraphValueRow,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<(), SpillSetRowError<E>> {
        control(GlaExecutionEvent::Work).map_err(SpillSetRowError::Control)?;
        if row.len() != self.input.len() {
            return Err(SpillSetRowError::Native(
                GraphSetExecutionError::InputSchema { operand: 0 },
            ));
        }
        for (kind, value) in self.input.iter().zip(row.values()) {
            control(GlaExecutionEvent::Work).map_err(SpillSetRowError::Control)?;
            if !kind.accepts(value) {
                return Err(SpillSetRowError::Native(
                    GraphSetExecutionError::InputSchema { operand: 0 },
                ));
            }
        }
        Ok(())
    }
}
impl core::fmt::Debug for SpillSetStage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SpillSetStage([REDACTED])")
    }
}

enum StageRows {
    One(Option<GraphValueRow>),
    Unwind(projection::UnwindRows),
}

/// The owned output sequence of one original input occurrence.
///
/// Drain and retain this cursor with the reservation used by start(). UNWIND
/// state includes the original input and the evaluated list's backing storage.
/// No borrow of the plan, source, host control or storage survives evaluation.
#[must_use = "drain every stage input before applying its output clauses"]
pub struct SpillSetRows {
    state: StageRows,
}

impl SpillSetRows {
    /// Seek after bounds and input validation. Return the offset already
    /// consumed, which the owning window subtracts from its SKIP. A range
    /// above the original pre-page ceiling follows the complete failure path.
    pub fn page_admitted_range(&mut self, offset: u64, count: u64, max_input_rows: u64) -> u64 {
        if let StageRows::Unwind(rows) = &mut self.state {
            return rows.page_admitted_range(offset, count, max_input_rows);
        }
        0
    }

    /// Inspect retained values and their backing capacities without allocating
    /// or charging native evaluator events. Capacity is in [`GraphValue`] cells.
    /// Each callback names one owned allocation: a boxed row has capacity equal
    /// to its length; UNWIND also reports its evaluated list's original `Vec`
    /// capacity even after elements have moved out of the iterator.
    ///
    /// For memory admission, take this snapshot immediately after
    /// [`SpillSetStage::start`] and before the first [`Self::next_with_control`].
    /// Keep that initial bound through every emitted row's use, including
    /// awaited encoding or scratch append: moved elements still own payload
    /// admitted during start. A later visit sees only the remaining values and
    /// cannot account for those outputs.
    /// Visitor errors propagate unchanged and do not advance the cursor.
    pub fn visit_retained_values<E>(
        &self,
        visitor: &mut impl FnMut(&[GraphValue], usize) -> Result<(), E>,
    ) -> Result<(), E> {
        match &self.state {
            StageRows::One(Some(row)) => visitor(row.values(), row.len()),
            StageRows::One(None) => Ok(()),
            StageRows::Unwind(rows) => rows.visit_retained_values(visitor),
        }
    }

    /// Produce the next occurrence and its remaining cursor, or finish.
    ///
    /// The host supplies a fresh output reservation on each call and charges
    /// every event to the original cumulative query meter. ScratchEntry admits
    /// new output allocations before they occur. Keep that reservation with
    /// the output through encoding or awaited scratch append, then release it
    /// before requesting the next row. The state reservation remains live too:
    /// moved list elements still own payload admitted during start().
    ///
    /// Consuming self makes a refusal terminal: no remaining cursor escapes
    /// after interruption or failed admission. This method never charges a
    /// public ResultRow; only the host's complete final stage may do so.
    pub fn next_with_control<E>(
        self,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<Option<(GraphValueRow, Self)>, SpillSetRowError<E>> {
        match self.state {
            StageRows::One(Some(row)) => Ok(Some((
                row,
                Self {
                    state: StageRows::One(None),
                },
            ))),
            StageRows::One(None) => Ok(None),
            StageRows::Unwind(rows) => rows
                .next_with_control(control)
                .map(|next| {
                    next.map(|(row, rows)| {
                        (
                            row,
                            Self {
                                state: StageRows::Unwind(rows),
                            },
                        )
                    })
                })
                .map_err(SpillSetRowError::Control),
        }
    }
}

impl core::fmt::Debug for SpillSetRows {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SpillSetRows([REDACTED])")
    }
}

/// Native row failures contain no fabricated storage error. The host may lift
/// Infallible with an exhaustive match; typed source/control refusals stay in
/// their own domain, never converted to a string or an empty relation.
#[derive(Debug, PartialEq, Eq)]
pub enum SpillSetRowError<E> {
    Control(E),
    Native(GraphSetExecutionError<Infallible>),
}
impl<E: core::fmt::Display> core::fmt::Display for SpillSetRowError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Control(error) => error.fmt(f),
            Self::Native(error) => error.fmt(f),
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for SpillSetRowError<E> {}

fn compile_stages<'a>(
    query: &'a PreparedGraphSet,
    depth: usize,
    stages: &mut Vec<SpillSetStage>,
    admission: &mut SourceAdmission,
    in_apply_body: bool,
) -> Result<CompiledSource<'a>, SpillSetBuildError> {
    if let Some(cross) = selected_cross::compile(query, depth, stages, admission, in_apply_body)? {
        return Ok(CompiledSource::Cross(cross));
    }
    let (pattern, input, operation, canonical, distinct) = match &query.node {
        SetNode::Values => (
            CompiledSource::Values,
            Vec::new(),
            Operation::Identity,
            false,
            false,
        ),
        SetNode::Arguments => (
            CompiledSource::Arguments(SpillSetArgumentsPlan {
                columns: query.columns.clone(),
                types: query.types.clone(),
            }),
            query.types.clone(),
            Operation::Identity,
            false,
            false,
        ),
        SetNode::Pattern(pattern) => (
            CompiledSource::Pattern(pattern),
            query.types.clone(),
            Operation::Identity,
            true,
            false,
        ),
        SetNode::Scope(input) => (
            compile_stages(input, depth + 1, stages, admission, in_apply_body)?,
            input.types.clone(),
            Operation::Identity,
            false,
            false,
        ),
        SetNode::Filter { input, predicate } => (
            compile_stages(input, depth + 1, stages, admission, in_apply_body)?,
            input.types.clone(),
            Operation::Filter(predicate.clone()),
            false,
            false,
        ),
        SetNode::Project {
            input,
            projection,
            quantifier,
            preserve_order,
        } => (
            compile_stages(input, depth + 1, stages, admission, in_apply_body)?,
            input.types.clone(),
            Operation::Project {
                projection: projection.clone(),
                element_effect: projection
                    .iter()
                    .map(|output| output.value().element_read_effect())
                    .max()
                    .unwrap_or(projection::ElementReadEffect::None),
            },
            (!*preserve_order && !input.preserves_row_order())
                || *quantifier == GraphSetQuantifier::Distinct,
            *quantifier == GraphSetQuantifier::Distinct,
        ),
        SetNode::Unwind { input, value } => (
            compile_stages(input, depth + 1, stages, admission, in_apply_body)?,
            input.types.clone(),
            Operation::Unwind {
                value: value.clone(),
                element_effect: value.element_read_effect(),
            },
            false,
            false,
        ),
        SetNode::Binary {
            operation,
            quantifier,
            left,
            right,
        } => (
            CompiledSource::Binary(SpillSetBinaryPlan {
                left: Box::new(AsyncSpillSetPlan::compile_at(
                    left,
                    depth + 1,
                    admission,
                    in_apply_body,
                )?),
                right: Box::new(AsyncSpillSetPlan::compile_at(
                    right,
                    depth + 1,
                    admission,
                    in_apply_body,
                )?),
                operation: *operation,
                quantifier: *quantifier,
                columns: query.columns.clone(),
                types: query.types.clone(),
            }),
            query.types.clone(),
            Operation::Identity,
            false,
            false,
        ),
        SetNode::CrossJoin { left, right } => {
            if query.columns.len() > MAX_PATTERN_VERTICES {
                return Err(SpillSetBuildError::Unsupported { depth });
            }
            (
                CompiledSource::Cross(SpillSetCrossPlan {
                    left: Box::new(AsyncSpillSetPlan::compile_at(
                        left,
                        depth + 1,
                        admission,
                        in_apply_body,
                    )?),
                    right: Box::new(AsyncSpillSetPlan::compile_at(
                        right,
                        depth + 1,
                        admission,
                        in_apply_body,
                    )?),
                    columns: query.columns.clone(),
                    types: query.types.clone(),
                    selection: None,
                }),
                query.types.clone(),
                Operation::Identity,
                false,
                false,
            )
        }
        SetNode::Aggregate(summary) => {
            let input = AsyncSpillSetPlan::compile_at(
                summary.input(),
                depth + 1,
                admission,
                in_apply_body,
            )?;
            let definition = SpillAggregateDefinition::from_relation(summary)
                .map_err(|_| SpillSetBuildError::Unsupported { depth })?;
            (
                CompiledSource::Aggregate(SpillSetAggregatePlan {
                    input: Box::new(input),
                    definition,
                    columns: query.columns.clone(),
                    types: query.types.clone(),
                }),
                query.types.clone(),
                Operation::Identity,
                false,
                false,
            )
        }
        SetNode::Join { left, right, spec } => (
            CompiledSource::RowJoin(SpillSetJoinPlan {
                left: Box::new(AsyncSpillSetPlan::compile_at(
                    left,
                    depth + 1,
                    admission,
                    in_apply_body,
                )?),
                right: Box::new(AsyncSpillSetPlan::compile_at(
                    right,
                    depth + 1,
                    admission,
                    in_apply_body,
                )?),
                spec: spec.clone(),
                columns: query.columns.clone(),
                types: query.types.clone(),
                vertex_seed_column: SpillSetJoinPlan::seed_column_for(right, spec),
                identity_seed_column: SpillSetJoinPlan::identity_seed_column_for(right, spec),
            }),
            query.types.clone(),
            Operation::Identity,
            true,
            false,
        ),
        SetNode::Apply {
            left,
            right,
            imports,
            kind,
        } => {
            let kind = match kind {
                super::ApplyKind::Inner => SpillSetApplyKind::Inner,
                super::ApplyKind::Optional => SpillSetApplyKind::Optional,
                super::ApplyKind::Collect { null_input } => SpillSetApplyKind::Collect {
                    null_input: *null_input,
                },
            };
            if query.columns.len() > MAX_PATTERN_VERTICES {
                return Err(SpillSetBuildError::Unsupported { depth });
            }
            (
                CompiledSource::Apply(SpillSetApplyPlan {
                    left: Box::new(AsyncSpillSetPlan::compile_at(
                        left,
                        depth + 1,
                        admission,
                        in_apply_body,
                    )?),
                    // A procedure below this body would execute once for each
                    // outer occurrence, even with no imported argument cells.
                    right: Box::new(AsyncSpillSetPlan::compile_at(
                        right,
                        depth + 1,
                        admission,
                        true,
                    )?),
                    imports: imports.clone(),
                    kind,
                    columns: query.columns.clone(),
                    types: query.types.clone(),
                }),
                query.types.clone(),
                Operation::Identity,
                false,
                false,
            )
        }
        SetNode::ProcedureCall(call) => {
            if (in_apply_body && !admission.repeated_procedures)
                || admission.count >= admission.max_count
            {
                return Err(SpillSetBuildError::Unsupported { depth });
            }
            admission.count = admission
                .count
                .checked_add(1)
                .ok_or(SpillSetBuildError::Unsupported { depth })?;
            (
                CompiledSource::Procedure(SpillSetProcedurePlan {
                    call: call.clone(),
                    columns: query.columns.clone(),
                    types: query.types.clone(),
                    reads_elements: call
                        .arguments
                        .iter()
                        .any(GraphSetValue::may_read_element_properties),
                }),
                query.types.clone(),
                Operation::Identity,
                !call.preserves_row_order(),
                false,
            )
        }
        SetNode::Owned { .. } => {
            return Err(SpillSetBuildError::Unsupported { depth });
        }
    };
    let order = if !query.order.is_empty() {
        Some(query.order.clone())
    } else {
        canonical.then(Vec::new)
    };
    stages.push(SpillSetStage {
        input,
        columns: query.columns.clone(),
        types: query.types.clone(),
        operation,
        order,
        distinct,
        offset: query.offset,
        count: query.count,
    });
    Ok(pattern)
}

enum CompiledSource<'a> {
    Values,
    Pattern(&'a PreparedGraphPattern<GraphValueRow>),
    Binary(SpillSetBinaryPlan),
    Cross(SpillSetCrossPlan),
    RowJoin(SpillSetJoinPlan),
    Aggregate(SpillSetAggregatePlan),
    Apply(SpillSetApplyPlan),
    Arguments(SpillSetArgumentsPlan),
    Procedure(SpillSetProcedurePlan),
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgdb_types::{CanonicalScalar, VId};

    fn retained_shape(cursor: &SpillSetRows) -> Vec<(usize, usize)> {
        let mut shape = Vec::new();
        cursor
            .visit_retained_values(&mut |values, capacity| {
                shape.push((values.len(), capacity));
                Ok::<_, ()>(())
            })
            .unwrap();
        shape
    }

    #[test]
    fn retained_values_inspect_owned_payload_without_copying_or_advancing() {
        let mut bytes = Vec::with_capacity(4096);
        bytes.extend_from_slice(b"abc");
        let capacity = bytes.capacity();
        let cursor = SpillSetRows {
            state: StageRows::One(Some(GraphValueRow::from_owned_values(vec![
                GraphValue::Scalar(CanonicalScalar::bytes(bytes).unwrap()),
            ]))),
        };
        cursor
            .visit_retained_values(&mut |values, backing_capacity| {
                assert_eq!(backing_capacity, 1);
                let [GraphValue::Scalar(value)] = values else {
                    panic!("the complete original scalar must remain visible");
                };
                assert_eq!(value.owned_heap_bytes(), Some(capacity));
                Ok::<_, ()>(())
            })
            .unwrap();
        let (row, cursor) = cursor
            .next_with_control(&mut |_| Ok::<_, ()>(()))
            .unwrap()
            .unwrap();
        assert_eq!(
            row.values(),
            &[GraphValue::Scalar(
                CanonicalScalar::bytes(b"abc".to_vec()).unwrap()
            )]
        );
        assert!(retained_shape(&cursor).is_empty());
        assert!(
            cursor
                .next_with_control(&mut |_| Ok::<_, ()>(()))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn retained_values_keep_original_unwind_backing_capacity_after_moves() {
        let stage = SpillSetStage {
            input: vec![GraphSetColumnType::Vertex],
            columns: vec!["owner".into(), "item".into()],
            types: vec![GraphSetColumnType::Vertex; 2],
            operation: Operation::Unwind {
                value: GraphSetValue::Value(GraphValue::Vertices(
                    vec![VId(1), VId(2), VId(3)].into_boxed_slice(),
                )),
                element_effect: projection::ElementReadEffect::None,
            },
            order: None,
            distinct: false,
            offset: 0,
            count: None,
        };
        let mut cursor = stage
            .start(
                GraphValueRow::from_owned_values(vec![GraphValue::Vertex(VId(99))]),
                0,
                &mut |_| Ok::<_, ()>(()),
            )
            .unwrap();
        let initial = retained_shape(&cursor);
        assert_eq!(initial.len(), 2);
        assert_eq!(initial[0], (1, 1));
        assert_eq!(initial[1].0, 3);
        let capacity = initial[1].1;
        assert!(capacity >= 3);

        let mut visits = 0;
        assert_eq!(
            cursor.visit_retained_values(&mut |_, _| {
                visits += 1;
                Err(17)
            }),
            Err(17)
        );
        assert_eq!(visits, 1);
        assert_eq!(retained_shape(&cursor), initial);

        for (remaining, value) in [(2, 1), (1, 2), (0, 3)] {
            let (row, next) = cursor
                .next_with_control(&mut |_| Ok::<_, ()>(()))
                .unwrap()
                .unwrap();
            assert_eq!(
                row.values(),
                &[GraphValue::Vertex(VId(99)), GraphValue::Vertex(VId(value))]
            );
            cursor = next;
            assert_eq!(retained_shape(&cursor), vec![(1, 1), (remaining, capacity)]);
        }
        assert!(
            cursor
                .next_with_control(&mut |_| Ok::<_, ()>(()))
                .unwrap()
                .is_none()
        );
    }
}
