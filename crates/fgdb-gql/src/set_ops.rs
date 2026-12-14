//! Typed set algebra over complete GLA value projections.
//!
//! Operands keep their own DISTINCT, ordering and page. Set equality is over
//! the entire canonical row (null equals null here, unlike WHERE). Column
//! positions must agree, and each column keeps its common domain: equal
//! concrete domains remain concrete, Any stays open, and different concrete
//! domains refuse. Output names come from the left operand. This is the bounded
//! materialized implementation, not a spill engine, incremental derivative,
//! or full GQL conformance claim.

mod aggregate;
mod execute;
pub(crate) use aggregate::{WriteReturnGroup, WriteReturnGroupSpec};
pub(crate) use execute::{
    finish_owned_aggregate_reading, finish_owned_projection_reading, finish_owned_tail_reading,
    owned_head_policy, sort_canonical_values,
};
mod filter;
mod incremental;
mod join;
mod merge;
mod procedure;
pub(crate) mod projection;
pub(crate) mod spill;
pub use aggregate::PreparedGraphSetAggregate;
pub use filter::incremental as row_filter;
pub use filter::{GraphSetFilterError, GraphSetOperand, GraphSetPredicateOp};
pub use incremental::{
    MaintainedApplyJoin, MaintainedCollectedCount, MaintainedCountJoin, MaintainedDistinctApply,
    MaintainedExistenceJoin, MaintainedFilteredAggregate, MaintainedUnionApply, MaintainedUnionArm,
    MaintainedUnionBody, MaintainedWindowApply,
};
pub(crate) use merge::InPlaceSort;
pub(crate) use procedure::WithOwnedRows;
pub(crate) use procedure::{BorrowedSource, DynPatterns, DynProcedures, DynSeeded, PatternSource};
pub use procedure::{
    GraphElementReader, GraphPatternFactorExecution, GraphProcedureExecution,
    GraphProcedureRowCursor, GraphSeeds, GraphSetSource, PreparedProcedureCall,
    ProcedureGraphDirection, ProcedureGraphProjection, ProcedureGraphWeight,
    ProcedureMissingWeight, ProcedureParallelEdges, ProcedureSelfLoops, WithElementMetadata,
    WithElementReads, WithProcedureRows, WithProcedures, WithSeededPatterns, procedure_row_source,
    with_element_metadata,
};
pub(crate) use procedure::{
    append_catalog_transcript, canonicalize_catalog_symbols, catalog_procedure_output,
};
pub(crate) use projection::{
    ElementRead, ProjectionFailure, UnwindRows, construct_temporal, evaluate_equality,
    evaluate_order, evaluate_value, evaluate_value_reading, map_keys, no_element_reads,
    overlay_map, range_member_count, range_values, slice_bounds, temporal_arithmetic,
    temporal_field, temporal_field_name, temporal_field_scratch_entries, timestamp_text,
    value_function,
};
pub use projection::{
    GqlTimeZones, GraphElementKey, GraphElementMetadata, GraphElementMetadataError,
    GraphElementPropertyError, GraphListQuantifier, GraphSetProjection, GraphSetProjectionError,
    GraphSetValue, GraphTemporalFunction, GraphValueFunction,
};

use crate::algebra::{
    GraphOrderError, GraphValueOrder, GraphValueRow, PreparedGraphPattern, ValueProjection,
};
use crate::{GqlBudgetDimension, GqlQueryError, GqlQueryExecution, GqlQueryPolicy};

pub const MAX_GRAPH_SET_OPERANDS: usize = 32;
pub const MAX_GRAPH_SET_DEPTH: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphSetOperation {
    Union,
    Intersect,
    Except,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphSetQuantifier {
    All,
    Distinct,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphSetColumnType {
    Vertex,
    Scalar,
    Path,
    Vertices,
    Edges,
    Edge,
    List,
    /// Every canonical native value, including maps, lists and graph elements.
    /// Combining this open domain with a concrete one never narrows it.
    Any,
    /// A stored property value (fgdb-k3nub, fgdb-kr8j1): a scalar, or a
    /// stored List or Map, never a graph element at any depth. A property
    /// column has this domain; every consumer that admits a Scalar column
    /// admits it too, and a scalar-only operator still refuses a collection
    /// at run time with its own typed error. Scalar keeps its strict domain.
    Stored,
}
impl From<&ValueProjection> for GraphSetColumnType {
    fn from(column: &ValueProjection) -> Self {
        use crate::algebra::GraphPathFunction;
        match column {
            ValueProjection::Vertex { .. } => Self::Vertex,
            ValueProjection::Property { .. } | ValueProjection::EdgeProperty { .. } => Self::Stored,
            ValueProjection::Type { .. } => Self::Scalar,
            ValueProjection::Labels { .. } | ValueProjection::Collected { .. } => Self::List,
            ValueProjection::Properties { .. } | ValueProjection::EdgeProperties { .. } => {
                Self::Any
            }
            ValueProjection::Path { function, .. } => match function {
                GraphPathFunction::Value => Self::Path,
                GraphPathFunction::Length => Self::Scalar,
                GraphPathFunction::Nodes => Self::Vertices,
                GraphPathFunction::Edges => Self::Edges,
                GraphPathFunction::Edge => Self::Edge,
                GraphPathFunction::Labels => Self::List,
                GraphPathFunction::Type => Self::Scalar,
                GraphPathFunction::Properties => Self::Any,
            },
        }
    }
}
impl GraphSetColumnType {
    pub(crate) const fn parameter_domain(kind: crate::GqlParameterType) -> Self {
        match kind {
            crate::GqlParameterType::List => Self::List,
            crate::GqlParameterType::Map => Self::Any,
            _ => Self::Scalar,
        }
    }

    pub(crate) const fn tag(self) -> u8 {
        match self {
            Self::Vertex => 0,
            Self::Scalar => 1,
            Self::Path => 2,
            Self::Vertices => 3,
            Self::Edges => 4,
            Self::Edge => 5,
            Self::List => 6,
            Self::Any => 7,
            Self::Stored => 8,
        }
    }

    /// Whether this column may be read as a scalar operand: a Scalar column,
    /// or a stored property value, whose collections refuse at run time.
    #[must_use]
    pub(crate) const fn is_scalar_like(self) -> bool {
        matches!(self, Self::Scalar | Self::Stored)
    }

    /// The common checked domain of two set-operand columns. Any already
    /// admits every native value, so it remains open when paired with a known
    /// domain. A stored property value widens a Scalar column it is paired
    /// with, and is itself widened to Any by a List column, whose lists may
    /// hold graph elements. Other different concrete domains still refuse;
    /// this changes schema admission only, never canonical equality, values or
    /// numeric coercion.
    ///
    /// Native and maintained set compilers share this rule. Apply it to the
    /// complete declared schemas before inspecting any rows, including empty
    /// or all-NULL operands. The result must remain the output domain for all
    /// later updates and consumers; currently observed values cannot narrow it.
    /// This does not admit a source, grant capabilities, or make unsupported
    /// operators maintainable.
    #[must_use]
    pub fn common_set_domain(self, other: Self) -> Option<Self> {
        if self == Self::Any || other == Self::Any {
            Some(Self::Any)
        } else if self == other {
            Some(self)
        } else if self.is_scalar_like() && other.is_scalar_like() {
            Some(Self::Stored)
        } else if matches!(
            (self, other),
            (Self::Stored, Self::List) | (Self::List, Self::Stored)
        ) {
            Some(Self::Any)
        } else {
            None
        }
    }

    pub(crate) fn accepts(self, value: &crate::algebra::GraphValue) -> bool {
        use crate::algebra::GraphValue;
        self == Self::Any
            || value.is_null()
            || match (self, value) {
                (Self::Stored, GraphValue::Scalar(_)) => true,
                (Self::Stored, GraphValue::List(_) | GraphValue::Map { .. }) => {
                    value.is_stored_value()
                }
                _ => matches!(
                    (self, value),
                    (Self::Vertex, GraphValue::Vertex(_))
                        | (Self::Scalar, GraphValue::Scalar(_))
                        | (Self::Path, GraphValue::Path(_))
                        | (Self::Vertices, GraphValue::Vertices(_))
                        | (Self::Edges, GraphValue::Edges(_))
                        | (Self::Edge, GraphValue::Edge(_))
                        | (Self::List, GraphValue::List(_))
                ),
            }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GraphSetBuildError {
    /// An Apply import does not name a column of its left input.
    UnknownArgument {
        argument: usize,
        input: usize,
    },
    TooManyArguments {
        limit: usize,
        observed: usize,
    },
    /// The complete left (0) or right (1) schema differs from the checked join.
    JoinInputSchema {
        side: usize,
    },
    TooManyOperands {
        limit: usize,
        observed: usize,
    },
    TooDeep {
        limit: usize,
        observed: usize,
    },
    ColumnCount {
        left: usize,
        right: usize,
    },
    ColumnType {
        column: usize,
        left: GraphSetColumnType,
        right: GraphSetColumnType,
    },
}
impl core::fmt::Display for GraphSetBuildError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnknownArgument { argument, input } => {
                write!(f, "Apply argument {argument} imports absent column {input}")
            }
            Self::TooManyArguments { limit, observed } => {
                write!(f, "Apply imports {observed} arguments, limit {limit}")
            }
            Self::JoinInputSchema { side } => {
                write!(f, "join input {side} does not have the checked schema")
            }
            Self::TooManyOperands { limit, observed } => {
                write!(f, "set operation has {observed} operands, limit {limit}")
            }
            Self::TooDeep { limit, observed } => {
                write!(f, "query nests {observed} levels deep, limit {limit}")
            }
            Self::ColumnCount { left, right } => write!(
                f,
                "set operation operands return {left} and {right} columns; they must match"
            ),
            Self::ColumnType {
                column,
                left,
                right,
            } => write!(
                f,
                "set operation column {column} combines {left} with {right}, which have no common type"
            ),
        }
    }
}
impl core::fmt::Display for GraphSetColumnType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Vertex => "a vertex",
            Self::Scalar => "a scalar",
            Self::Path => "a path",
            Self::Vertices => "a vertex list",
            Self::Edges => "an edge list",
            Self::Edge => "an edge",
            Self::List => "a list",
            Self::Any => "any value",
            Self::Stored => "a stored property value",
        })
    }
}
impl core::error::Error for GraphSetBuildError {}

#[derive(Debug, PartialEq, Eq)]
pub enum GraphSetExecutionError<E> {
    Source(E),
    /// Native join refusal after source admission; control errors keep their
    /// original outer GqlQueryError instead of being hidden inside this arm.
    Join(crate::row_join::RowJoinError<core::convert::Infallible>),
    /// Native grouping or checked row-domain output failed after its complete
    /// input succeeded. Boxing keeps nested relational/aggregate errors finite.
    Aggregate(Box<crate::GraphAggregateError<E>>),
    InputSchema {
        operand: usize,
    },
    InvalidSourceStatistics {
        operand: usize,
    },
    AccountingOverflow {
        dimension: GqlBudgetDimension,
    },
    Projection {
        row: usize,
        column: usize,
        error: crate::GraphIntegerError,
    },
    /// A CALL source reached a host that executes no procedures.
    ProcedureUnavailable {
        operand: usize,
    },
    /// A host advertised factors but supplied no source for a checked request.
    PatternFactorsUnavailable {
        operand: usize,
    },
    /// An owned-row leaf reached a host that supplies no owned rows.
    OwnedRowsUnavailable,
    /// An argument relation is executable only inside its owning Apply body.
    ArgumentsUnavailable,
}
impl<E> GraphSetExecutionError<E> {
    /// Preserve relational failures while translating only the host source.
    pub fn map_source<T>(self, map: impl FnOnce(E) -> T) -> GraphSetExecutionError<T> {
        match self {
            Self::Source(source) => GraphSetExecutionError::Source(map(source)),
            Self::Join(error) => GraphSetExecutionError::Join(error),
            Self::Aggregate(error) => {
                GraphSetExecutionError::Aggregate(Box::new((*error).map_source(map)))
            }
            Self::InputSchema { operand } => GraphSetExecutionError::InputSchema { operand },
            Self::InvalidSourceStatistics { operand } => {
                GraphSetExecutionError::InvalidSourceStatistics { operand }
            }
            Self::AccountingOverflow { dimension } => {
                GraphSetExecutionError::AccountingOverflow { dimension }
            }
            Self::Projection { row, column, error } => {
                GraphSetExecutionError::Projection { row, column, error }
            }
            Self::ProcedureUnavailable { operand } => {
                GraphSetExecutionError::ProcedureUnavailable { operand }
            }
            Self::PatternFactorsUnavailable { operand } => {
                GraphSetExecutionError::PatternFactorsUnavailable { operand }
            }
            Self::OwnedRowsUnavailable => GraphSetExecutionError::OwnedRowsUnavailable,
            Self::ArgumentsUnavailable => GraphSetExecutionError::ArgumentsUnavailable,
        }
    }
}
impl<E: core::fmt::Display> core::fmt::Display for GraphSetExecutionError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Source(error) => error.fmt(f),
            Self::Join(error) => error.fmt(f),
            Self::Aggregate(error) => write!(f, "aggregate row stage: {error}"),
            Self::InputSchema { operand } => {
                write!(f, "set operand {operand} returned an incompatible row")
            }
            Self::InvalidSourceStatistics { operand } => write!(
                f,
                "set operand {operand} returned inconsistent row statistics"
            ),
            Self::AccountingOverflow { dimension } => {
                write!(f, "set {dimension:?} accounting overflow")
            }
            Self::Projection { row, column, error } => {
                write!(f, "projection row {row} column {column}: {error}")
            }
            Self::ProcedureUnavailable { operand } => {
                write!(
                    f,
                    "set operand {operand} calls a procedure this host does not run"
                )
            }
            Self::OwnedRowsUnavailable => {
                f.write_str("a write tail reached a host without its head rows")
            }
            Self::ArgumentsUnavailable => {
                f.write_str("an argument relation was executed outside its Apply scope")
            }
            Self::PatternFactorsUnavailable { operand } => {
                write!(
                    f,
                    "set operand {operand} promised graph factors but supplied none"
                )
            }
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for GraphSetExecutionError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Source(error) => Some(error),
            Self::Join(error) => Some(error),
            Self::Aggregate(error) => Some(error.as_ref()),
            Self::Projection { error, .. } => Some(error),
            _ => None,
        }
    }
}

type SetResult<T, E, C> = Result<T, GqlQueryError<GraphSetExecutionError<E>, C>>;

/// Correlated row extension and its compiler-owned list reduction share one
/// governed argument frame and source-ordinal contract.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ApplyKind {
    Inner,
    Optional,
    Collect { null_input: usize },
}

#[derive(Clone, PartialEq, Eq)]
enum SetNode {
    Pattern(PreparedGraphPattern<GraphValueRow>),
    Aggregate(Box<PreparedGraphSetAggregate>),
    Values,
    /// One imported row from the nearest enclosing Apply. Unlike Owned, each
    /// occurrence reads the frame without consuming it and charges its copy.
    Arguments,
    Unwind {
        input: Box<PreparedGraphSet>,
        value: GraphSetValue,
    },
    /// A procedure's rows, supplied by the host (Appendix C `ProcedureCall`).
    ProcedureCall(Box<PreparedProcedureCall>),
    /// A write's RETURN head, owned and already charged by the write, under
    /// its WITH tail (`SET ... WITH n WHERE ... RETURN`). The executing host
    /// supplies the rows through `GraphSetSource::owned`; no read builds one.
    Owned {
        preserve_order: bool,
    },
    CrossJoin {
        left: Box<PreparedGraphSet>,
        right: Box<PreparedGraphSet>,
    },
    Apply {
        left: Box<PreparedGraphSet>,
        right: Box<PreparedGraphSet>,
        imports: Vec<usize>,
        kind: ApplyKind,
    },
    Join {
        left: Box<PreparedGraphSet>,
        right: Box<PreparedGraphSet>,
        spec: crate::row_join::RowJoinSpec,
    },
    Scope(Box<PreparedGraphSet>),
    Filter {
        input: Box<PreparedGraphSet>,
        predicate: filter::RowPredicate,
    },
    Project {
        input: Box<PreparedGraphSet>,
        projection: Vec<GraphSetProjection>,
        quantifier: GraphSetQuantifier,
        /// A compiler-owned output projection after ranking removes private
        /// sort cells without canonicalizing the selected occurrence sequence.
        preserve_order: bool,
    },
    Binary {
        operation: GraphSetOperation,
        quantifier: GraphSetQuantifier,
        left: Box<PreparedGraphSet>,
        right: Box<PreparedGraphSet>,
    },
}

/// Immutable relational composition. It deliberately does not expose a fake
/// binding pattern: a set result has values, not the operands' private slots.
/// Operand and depth caps also bound recursive compilation, execution and drop.
#[derive(Clone, PartialEq, Eq)]
pub struct PreparedGraphSet {
    node: SetNode,
    columns: Vec<String>,
    types: Vec<GraphSetColumnType>,
    operands: usize,
    depth: usize,
    order: Vec<GraphValueOrder>,
    offset: u64,
    count: Option<u64>,
}
impl core::fmt::Debug for PreparedGraphSet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedGraphSet")
            .field("operands", &self.operands)
            .field("columns", &self.columns.len())
            .field("definition", &"[REDACTED]")
            .finish()
    }
}
impl From<PreparedGraphPattern<GraphValueRow>> for PreparedGraphSet {
    fn from(pattern: PreparedGraphPattern<GraphValueRow>) -> Self {
        let types = pattern
            .value_columns()
            .iter()
            .map(GraphSetColumnType::from)
            .collect();
        Self {
            columns: pattern.columns().to_vec(),
            types,
            operands: 1,
            depth: 1,
            node: SetNode::Pattern(pattern),
            order: Vec::new(),
            offset: 0,
            count: None,
        }
    }
}
fn check_depth(depth: usize) -> Result<(), GraphSetBuildError> {
    if depth > MAX_GRAPH_SET_DEPTH {
        Err(GraphSetBuildError::TooDeep {
            limit: MAX_GRAPH_SET_DEPTH,
            observed: depth,
        })
    } else {
        Ok(())
    }
}
impl PreparedGraphSet {
    /// A typed argument relation for a correlated Apply body. Names are local
    /// aliases; `apply` checks these domains against its imported left columns.
    /// This relation has exactly one row per body invocation, including when
    /// an imported value is NULL. It cannot obtain ambient or host-owned rows.
    pub fn arguments(
        columns: Vec<String>,
        types: Vec<GraphSetColumnType>,
    ) -> Result<Self, GraphSetProjectionError> {
        use GraphSetProjectionError as Error;
        if columns.len() != types.len() {
            return Err(Error::SetBuild(GraphSetBuildError::ColumnCount {
                left: columns.len(),
                right: types.len(),
            }));
        }
        if columns.len() > crate::algebra::MAX_PATTERN_VERTICES {
            return Err(Error::TooManyColumns {
                limit: crate::algebra::MAX_PATTERN_VERTICES,
                observed: columns.len(),
            });
        }
        for (column, name) in columns.iter().enumerate() {
            projection::validate_binding_name(name, column)?;
            if columns[..column].contains(name) {
                return Err(Error::DuplicateName { column });
            }
        }
        Ok(Self {
            node: SetNode::Arguments,
            columns,
            types,
            operands: 0,
            depth: 1,
            order: Vec::new(),
            offset: 0,
            count: None,
        })
    }

    /// A write head's owned rows under its WITH tail: the schema only. The
    /// executing write supplies the rows (`GraphSetSource::owned`).
    pub(crate) fn owned(columns: Vec<String>, types: Vec<GraphSetColumnType>) -> Self {
        Self {
            node: SetNode::Owned {
                preserve_order: false,
            },
            columns,
            types,
            operands: 0,
            depth: 1,
            order: Vec::new(),
            offset: 0,
            count: None,
        }
    }

    /// External row inputs retain source occurrence order, like UNWIND.
    pub(crate) fn ordered_owned(columns: Vec<String>, types: Vec<GraphSetColumnType>) -> Self {
        let mut input = Self::owned(columns, types);
        input.node = SetNode::Owned {
            preserve_order: true,
        };
        input
    }

    /// A zero-column, one-row relation with no graph source admission.
    #[must_use]
    pub fn singleton() -> Self {
        Self {
            node: SetNode::Values,
            columns: Vec::new(),
            types: Vec::new(),
            operands: 0,
            depth: 1,
            order: Vec::new(),
            offset: 0,
            count: None,
        }
    }

    /// Append each element of the evaluated list to its input row, preserving
    /// input and element order. NULL and empty lists emit no rows; other
    /// non-list values fail atomically during governed execution.
    pub fn unwind(
        self,
        name: String,
        value: GraphSetValue,
    ) -> Result<Self, GraphSetProjectionError> {
        use GraphSetProjectionError as Error;
        let column = self.columns.len();
        if column >= crate::algebra::MAX_PATTERN_VERTICES {
            return Err(Error::TooManyColumns {
                limit: crate::algebra::MAX_PATTERN_VERTICES,
                observed: column + 1,
            });
        }
        let depth = self.depth + 1;
        check_depth(depth).map_err(Error::SetBuild)?;
        projection::validate_binding_name(&name, column)?;
        if self.columns.contains(&name) {
            return Err(Error::DuplicateName { column });
        }
        projection::value_type(&value, &self.types, column)?;
        let mut columns = self.columns.clone();
        columns.push(name);
        let mut types = self.types.clone();
        types.push(GraphSetColumnType::Any);
        let operands = self.operands;
        Ok(Self {
            node: SetNode::Unwind {
                input: Box::new(self),
                value,
            },
            columns,
            types,
            operands,
            depth,
            order: Vec::new(),
            offset: 0,
            count: None,
        })
    }

    /// A registered procedure's rows joined to this pipeline (Appendix C
    /// `ProcedureCall`). Constant arguments run once per execution; an
    /// existing input composes through the ordinary CrossJoin. Arguments that
    /// read input columns instead lower to Apply and run once per selected
    /// input occurrence, including duplicates. `outputs` pairs
    /// each procedure output with its column alias; every column is the Any
    /// domain. Argument expressions retain the input's checked row schema.
    /// `vertices` lists, ascending, the YIELD positions the statement matches
    /// as vertices; the host must refuse unless each is vertex-valued.
    pub fn procedure_call(
        self,
        namespace: String,
        name: String,
        arguments: Vec<GraphSetValue>,
        names: Vec<String>,
        outputs: Vec<(String, String)>,
        vertices: Vec<usize>,
    ) -> Result<Self, GraphSetProjectionError> {
        self.procedure_call_with_projection(
            namespace, name, arguments, names, outputs, vertices, None,
        )
    }

    /// A procedure call with a catalog-bound graph projection. The projection
    /// narrows the host's authorized snapshot; source, output and argument
    /// checks are the same as [`Self::procedure_call`].
    #[allow(clippy::too_many_arguments)]
    pub fn procedure_call_with_projection(
        self,
        namespace: String,
        name: String,
        arguments: Vec<GraphSetValue>,
        names: Vec<String>,
        outputs: Vec<(String, String)>,
        vertices: Vec<usize>,
        graph_projection: Option<ProcedureGraphProjection>,
    ) -> Result<Self, GraphSetProjectionError> {
        self.procedure_call_with_catalog(
            namespace,
            name,
            arguments,
            names,
            outputs,
            vertices,
            graph_projection,
            None,
        )
    }

    /// Bind a complete catalog enumeration into a procedure source. Catalog
    /// entries retain their typed identities so each executing host can apply
    /// its authority. A catalog call accepts no runtime arguments or vertex
    /// outputs, and its result columns have the scalar domain. Names must fit
    /// canonical text and be unique across different symbol identities.
    #[allow(clippy::too_many_arguments)]
    pub fn procedure_call_with_catalog(
        self,
        namespace: String,
        name: String,
        arguments: Vec<GraphSetValue>,
        names: Vec<String>,
        outputs: Vec<(String, String)>,
        vertices: Vec<usize>,
        graph_projection: Option<ProcedureGraphProjection>,
        mut catalog_symbols: Option<Vec<(crate::GraphSymbol, String)>>,
    ) -> Result<Self, GraphSetProjectionError> {
        if let Some(symbols) = &mut catalog_symbols {
            let Some((kind, output)) = catalog_procedure_output(&namespace, &name) else {
                return Err(GraphSetProjectionError::InvalidValue { column: 0 });
            };
            if !arguments.is_empty()
                || !names.is_empty()
                || !vertices.is_empty()
                || graph_projection.is_some()
                || outputs
                    .iter()
                    .any(|(name, _)| !name.eq_ignore_ascii_case(output))
                || symbols.iter().any(|(symbol, _)| symbol.kind() != kind)
            {
                return Err(GraphSetProjectionError::InvalidValue { column: 0 });
            }
            canonicalize_catalog_symbols(symbols)
                .map_err(|_| GraphSetProjectionError::InvalidValue { column: 0 })?;
        }
        self.procedure_call_in_frame(
            namespace,
            name,
            arguments,
            names,
            outputs,
            vertices,
            graph_projection,
            catalog_symbols,
            Vec::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn procedure_call_in_frame(
        self,
        namespace: String,
        name: String,
        arguments: Vec<GraphSetValue>,
        names: Vec<String>,
        outputs: Vec<(String, String)>,
        vertices: Vec<usize>,
        graph_projection: Option<ProcedureGraphProjection>,
        catalog_symbols: Option<Vec<(crate::GraphSymbol, String)>>,
        input_types: Vec<GraphSetColumnType>,
    ) -> Result<Self, GraphSetProjectionError> {
        use GraphSetProjectionError as Error;
        if !matches!(self.node, SetNode::Values)
            || !self.columns.is_empty()
            || !self.order.is_empty()
            || self.offset != 0
            || self.count.is_some()
        {
            let observed = self.columns.len().saturating_add(outputs.len());
            if observed > crate::algebra::MAX_PATTERN_VERTICES {
                return Err(Error::TooManyColumns {
                    limit: crate::algebra::MAX_PATTERN_VERTICES,
                    observed,
                });
            }
            for (column, (_, alias)) in outputs.iter().enumerate() {
                if self.columns.contains(alias) {
                    return Err(Error::DuplicateName {
                        column: self.columns.len() + column,
                    });
                }
            }
            // Type every expression, including lazy branches, against the
            // actual incoming schema before choosing its invocation scope.
            // Rechecking against an empty schema detects input references
            // without evaluating literals, errors or lexical list locals.
            let mut correlated = false;
            for (column, argument) in arguments.iter().enumerate() {
                projection::value_type(argument, &self.types, column)?;
                correlated |= projection::value_type(argument, &[], column).is_err();
            }
            let frame_types = if correlated {
                self.types.clone()
            } else {
                Vec::new()
            };
            let right = Self::singleton().procedure_call_in_frame(
                namespace,
                name,
                arguments,
                names,
                outputs,
                vertices,
                graph_projection,
                catalog_symbols,
                frame_types,
            )?;
            if correlated {
                let imports = (0..self.types.len()).collect();
                return self.apply(right, imports).map_err(Error::SetBuild);
            }
            return self.cross_join(right).map_err(Error::SetBuild);
        }
        if outputs.is_empty() {
            return Err(Error::Empty);
        }
        for (column, &input) in vertices.iter().enumerate() {
            let ascending = column == 0 || vertices[column - 1] < input;
            if input >= outputs.len() || !ascending {
                return Err(Error::UnknownInput { column, input });
            }
        }
        if outputs.len() > crate::algebra::MAX_PATTERN_VERTICES {
            return Err(Error::TooManyColumns {
                limit: crate::algebra::MAX_PATTERN_VERTICES,
                observed: outputs.len(),
            });
        }
        for (column, argument) in arguments.iter().enumerate() {
            projection::value_type(argument, &input_types, column)?;
        }
        // Named arguments name every argument, each once.
        if !names.is_empty() {
            if names.len() != arguments.len() {
                return Err(Error::Empty);
            }
            for (column, argument) in names.iter().enumerate() {
                projection::validate_binding_name(argument, column)?;
                if names[..column].contains(argument) {
                    return Err(Error::DuplicateName { column });
                }
            }
        }
        let mut columns = Vec::with_capacity(outputs.len());
        let mut output_names = Vec::with_capacity(outputs.len());
        for (column, (output, alias)) in outputs.into_iter().enumerate() {
            projection::validate_binding_name(&alias, column)?;
            if columns.contains(&alias) {
                return Err(Error::DuplicateName { column });
            }
            columns.push(alias);
            output_names.push(output);
        }
        let operands = self.operands + 1;
        if operands > MAX_GRAPH_SET_OPERANDS {
            return Err(Error::SetBuild(GraphSetBuildError::TooManyOperands {
                limit: MAX_GRAPH_SET_OPERANDS,
                observed: operands,
            }));
        }
        let output_type = if catalog_symbols.is_some() {
            GraphSetColumnType::Scalar
        } else {
            GraphSetColumnType::Any
        };
        let types = vec![output_type; columns.len()];
        Ok(Self {
            node: SetNode::ProcedureCall(Box::new(PreparedProcedureCall {
                namespace,
                name,
                arguments,
                input_types,
                names,
                graph_projection,
                catalog_symbols,
                outputs: output_names,
                vertices,
            })),
            columns,
            types,
            operands,
            depth: self.depth,
            order: Vec::new(),
            offset: 0,
            count: None,
        })
    }

    /// Concatenate each left row with each right row, in left-major order.
    /// Both children retain their own ordering/page and execute exactly once.
    pub fn cross_join(self, right: Self) -> Result<Self, GraphSetBuildError> {
        let operands = self.operands + right.operands;
        if operands > MAX_GRAPH_SET_OPERANDS {
            return Err(GraphSetBuildError::TooManyOperands {
                limit: MAX_GRAPH_SET_OPERANDS,
                observed: operands,
            });
        }
        let depth = 1 + self.depth.max(right.depth);
        check_depth(depth)?;
        let mut columns = self.columns.clone();
        columns.extend_from_slice(&right.columns);
        let mut types = self.types.clone();
        types.extend_from_slice(&right.types);
        Ok(Self {
            node: SetNode::CrossJoin {
                left: Box::new(self),
                right: Box::new(right),
            },
            columns,
            types,
            operands,
            depth,
            order: Vec::new(),
            offset: 0,
            count: None,
        })
    }

    /// Evaluate `right` once per selected left occurrence under one cumulative
    /// allowance. Its argument relations receive `imports` in that order.
    /// Each right result extends that left row; an empty body emits no row.
    /// Right ordering, grouping and pagination are local to each invocation.
    /// Nested Apply shadows its argument frame only while its body executes.
    /// This is the bounded relational Apply operator, not CALL syntax or a
    /// claim of spill/incremental support.
    pub fn apply(self, right: Self, imports: Vec<usize>) -> Result<Self, GraphSetBuildError> {
        self.apply_with(right, imports, ApplyKind::Inner)
    }

    /// As [`Self::apply`], except that a left occurrence whose body yields
    /// no row emits one row with NULL in every body column: an OPTIONAL
    /// MATCH whose WHERE reads the incoming row filters inside the body,
    /// before that null extension.
    pub fn optional_apply(
        self,
        right: Self,
        imports: Vec<usize>,
    ) -> Result<Self, GraphSetBuildError> {
        self.apply_with(right, imports, ApplyKind::Optional)
    }

    /// A compiler-owned list comprehension. The body emits exactly one mapped
    /// cell per retained member; collect those cells in body occurrence order,
    /// retaining NULLs and duplicates. Its saved input list is evaluated before
    /// this operator: a NULL list returns NULL without invoking the body.
    /// Unlike an ordinary COLLECT aggregate, this operation never discards a
    /// mapped NULL and never invents a singleton wrapper around a member.
    pub(crate) fn collect_apply(
        self,
        right: Self,
        imports: Vec<usize>,
        null_input: usize,
    ) -> Result<Self, GraphSetBuildError> {
        if right.columns.len() != 1 {
            return Err(GraphSetBuildError::ColumnCount {
                left: 1,
                right: right.columns.len(),
            });
        }
        if null_input >= self.columns.len() {
            return Err(GraphSetBuildError::UnknownArgument {
                argument: imports.len(),
                input: null_input,
            });
        }
        self.apply_with(right, imports, ApplyKind::Collect { null_input })
    }

    fn apply_with(
        self,
        right: Self,
        imports: Vec<usize>,
        kind: ApplyKind,
    ) -> Result<Self, GraphSetBuildError> {
        if imports.len() > crate::algebra::MAX_PATTERN_VERTICES {
            return Err(GraphSetBuildError::TooManyArguments {
                limit: crate::algebra::MAX_PATTERN_VERTICES,
                observed: imports.len(),
            });
        }
        let mut arguments = Vec::with_capacity(imports.len());
        for (argument, &input) in imports.iter().enumerate() {
            let kind = self
                .types
                .get(input)
                .ok_or(GraphSetBuildError::UnknownArgument { argument, input })?;
            arguments.push(*kind);
        }
        right.check_arguments(&arguments)?;
        let operands = self.operands + right.operands;
        if operands > MAX_GRAPH_SET_OPERANDS {
            return Err(GraphSetBuildError::TooManyOperands {
                limit: MAX_GRAPH_SET_OPERANDS,
                observed: operands,
            });
        }
        let depth = 1 + self.depth.max(right.depth);
        check_depth(depth)?;
        let mut columns = self.columns.clone();
        columns.extend_from_slice(&right.columns);
        let mut types = self.types.clone();
        if matches!(kind, ApplyKind::Collect { .. }) {
            types.push(GraphSetColumnType::List);
        } else {
            types.extend_from_slice(&right.types);
        }
        Ok(Self {
            node: SetNode::Apply {
                left: Box::new(self),
                right: Box::new(right),
                imports,
                kind,
            },
            columns,
            types,
            operands,
            depth,
            order: Vec::new(),
            offset: 0,
            count: None,
        })
    }

    fn check_arguments(&self, arguments: &[GraphSetColumnType]) -> Result<(), GraphSetBuildError> {
        match &self.node {
            SetNode::Arguments => {
                if self.types.len() != arguments.len() {
                    return Err(GraphSetBuildError::ColumnCount {
                        left: arguments.len(),
                        right: self.types.len(),
                    });
                }
                for (column, (&left, &right)) in arguments.iter().zip(&self.types).enumerate() {
                    if left != right {
                        return Err(GraphSetBuildError::ColumnType {
                            column,
                            left,
                            right,
                        });
                    }
                }
            }
            SetNode::Aggregate(summary) => summary.input().check_arguments(arguments)?,
            SetNode::Unwind { input, .. }
            | SetNode::Scope(input)
            | SetNode::Filter { input, .. }
            | SetNode::Project { input, .. }
            | SetNode::Apply { left: input, .. } => input.check_arguments(arguments)?,
            SetNode::CrossJoin { left, right }
            | SetNode::Join { left, right, .. }
            | SetNode::Binary { left, right, .. } => {
                left.check_arguments(arguments)?;
                right.check_arguments(arguments)?;
            }
            SetNode::ProcedureCall(call) if !call.input_types.is_empty() => {
                if arguments.len() != call.input_types.len() {
                    return Err(GraphSetBuildError::ColumnCount {
                        left: arguments.len(),
                        right: call.input_types.len(),
                    });
                }
                for (column, (&left, &right)) in arguments.iter().zip(&call.input_types).enumerate()
                {
                    if left != right {
                        return Err(GraphSetBuildError::ColumnType {
                            column,
                            left,
                            right,
                        });
                    }
                }
            }
            SetNode::Pattern(_)
            | SetNode::Values
            | SetNode::Owned { .. }
            | SetNode::ProcedureCall(_) => {}
        }
        Ok(())
    }

    /// The actual sole graph leaf, for a host that admits that source once.
    /// This does not turn a relation into a pattern or flatten any row stage.
    /// Multiple graph sources require a multi-source admission owner.
    pub(crate) fn single_pattern_input(&self) -> Option<&PreparedGraphPattern<GraphValueRow>> {
        if self.operands == 1 {
            self.first_pattern_input()
        } else {
            None
        }
    }

    /// Visit every real graph leaf before execution, including conditional
    /// Apply bodies. This is admission, not source execution: a body is visited
    /// once here even when its owning Apply executes it for many outer rows.
    pub fn admit_patterns<E>(
        &self,
        visitor: &mut impl FnMut(&PreparedGraphPattern<GraphValueRow>) -> Result<(), E>,
    ) -> Result<(), E> {
        match &self.node {
            SetNode::Pattern(pattern) => visitor(pattern),
            SetNode::Aggregate(summary) => summary.input().admit_patterns(visitor),
            SetNode::Scope(input)
            | SetNode::Project { input, .. }
            | SetNode::Unwind { input, .. }
            | SetNode::Filter { input, .. } => input.admit_patterns(visitor),
            SetNode::Apply { left, right, .. }
            | SetNode::CrossJoin { left, right }
            | SetNode::Join { left, right, .. }
            | SetNode::Binary { left, right, .. } => {
                left.admit_patterns(visitor)?;
                right.admit_patterns(visitor)
            }
            SetNode::Values
            | SetNode::Arguments
            | SetNode::ProcedureCall(_)
            | SetNode::Owned { .. } => Ok(()),
        }
    }

    fn preserves_row_order(&self) -> bool {
        match &self.node {
            SetNode::Values
            | SetNode::Arguments
            | SetNode::Unwind { .. }
            | SetNode::Apply { .. } => true,
            // Procedure rows are canonically sorted on arrival, like a pattern,
            // unless the procedure itself defines a ranked output order (`hybrid.*`).
            SetNode::ProcedureCall(call) => call.preserves_row_order(),
            SetNode::Owned { preserve_order } => *preserve_order,
            SetNode::Pattern(_) | SetNode::Aggregate(_) | SetNode::Join { .. } => false,
            SetNode::Scope(input)
            | SetNode::Project { input, .. }
            | SetNode::Filter { input, .. } => input.preserves_row_order(),
            // The product retains left-major child delivery, but does not
            // turn canonical graph/procedure rows into a ranked sequence.
            // A later projection must sort its actual tuple unless a child
            // already carries list, argument or procedure ranking order.
            SetNode::Binary { left, right, .. } | SetNode::CrossJoin { left, right } => {
                left.preserves_row_order() || right.preserves_row_order()
            }
        }
    }

    /// Combining a relational stage with a new owner must include that owner
    /// in the same depth bound, not reset admission at a subsystem boundary.
    pub(crate) fn check_parent_depth(&self) -> Result<(), GraphSetBuildError> {
        check_depth(self.depth + 1)
    }

    pub(crate) fn check_ancestor_depth(&self, ancestors: usize) -> Result<(), GraphSetBuildError> {
        check_depth(self.depth.saturating_add(ancestors))
    }

    /// Combine exact, position-compatible relations. A column with the open Any
    /// domain widens the corresponding output column to Any; different concrete
    /// domains refuse. Heterogeneous canonical scalar kinds remain distinct;
    /// there is no implicit value conversion or numeric coercion.
    pub fn combine(
        self,
        operation: GraphSetOperation,
        quantifier: GraphSetQuantifier,
        right: Self,
    ) -> Result<Self, GraphSetBuildError> {
        let operands = self.operands + right.operands;
        if operands > MAX_GRAPH_SET_OPERANDS {
            return Err(GraphSetBuildError::TooManyOperands {
                limit: MAX_GRAPH_SET_OPERANDS,
                observed: operands,
            });
        }
        let depth = 1 + self.depth.max(right.depth);
        check_depth(depth)?;
        if self.types.len() != right.types.len() {
            return Err(GraphSetBuildError::ColumnCount {
                left: self.types.len(),
                right: right.types.len(),
            });
        }
        let mut types = Vec::with_capacity(self.types.len());
        for (column, (&left, &right)) in self.types.iter().zip(&right.types).enumerate() {
            types.push(
                left.common_set_domain(right)
                    .ok_or(GraphSetBuildError::ColumnType {
                        column,
                        left,
                        right,
                    })?,
            );
        }
        Ok(Self {
            columns: self.columns.clone(),
            types,
            operands,
            depth,
            node: SetNode::Binary {
                operation,
                quantifier,
                left: Box::new(self),
                right: Box::new(right),
            },
            order: Vec::new(),
            offset: 0,
            count: None,
        })
    }

    /// Establish a new relational scope without replacing the input's order or
    /// page. An outer ORDER BY or LIMIT must operate on the already selected
    /// inner rows, not overwrite the inner selection. Sources are not copied or
    /// rerun. Without an outer order, this scope retains the input's ordering.
    pub fn nested(self) -> Result<Self, GraphSetBuildError> {
        let depth = self.depth + 1;
        check_depth(depth)?;
        Ok(Self {
            columns: self.columns.clone(),
            types: self.types.clone(),
            operands: self.operands,
            depth,
            node: SetNode::Scope(Box::new(self)),
            order: Vec::new(),
            offset: 0,
            count: None,
        })
    }

    #[must_use]
    pub fn columns(&self) -> &[String] {
        &self.columns
    }
    #[must_use]
    pub fn column_types(&self) -> &[GraphSetColumnType] {
        &self.types
    }
    #[must_use]
    pub const fn operand_count(&self) -> usize {
        self.operands
    }

    /// Rank this completed set before its page. Child ordering/pages are not
    /// changed. Null placement is independent of ASC/DESC; whole rows break
    /// ties. Repeated calls replace, rather than accumulate, sort metadata.
    pub fn with_order_by(mut self, order: &[GraphValueOrder]) -> Result<Self, GraphOrderError> {
        if order.is_empty() {
            return Err(GraphOrderError::EmptyOrder);
        }
        if order.len() > self.columns.len() {
            return Err(GraphOrderError::TooManyColumns {
                limit: self.columns.len(),
                observed: order.len(),
            });
        }
        for (at, key) in order.iter().enumerate() {
            if key.column >= self.columns.len() {
                return Err(GraphOrderError::UnknownColumn { column: key.column });
            }
            if order[..at].iter().any(|prior| prior.column == key.column) {
                return Err(GraphOrderError::DuplicateColumn { column: key.column });
            }
        }
        self.order = order.to_vec();
        Ok(self)
    }

    #[must_use]
    pub fn with_page(mut self, offset: u64, count: Option<u64>) -> Self {
        self.offset = offset;
        self.count = count;
        self
    }

    /// Application transcript, not an Appendix A durable format. Preserve
    /// operand grouping/order, quantifiers and every local/final page. Aliases
    /// are schema metadata, as in the underlying pattern transcript.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = b"fgdb:bounded-set:v1\0".to_vec();
        self.append_transcript(&mut bytes);
        bytes
    }
    fn append_transcript(&self, bytes: &mut Vec<u8>) {
        match &self.node {
            SetNode::Pattern(pattern) => {
                bytes.push(0);
                let input = pattern.canonical_bytes();
                bytes.extend_from_slice(&(input.len() as u64).to_be_bytes());
                bytes.extend_from_slice(&input);
            }
            SetNode::Aggregate(summary) => {
                bytes.push(9);
                let definition = summary.canonical_bytes();
                bytes.extend_from_slice(&(definition.len() as u64).to_be_bytes());
                bytes.extend_from_slice(&definition);
            }
            SetNode::Values => bytes.push(5),
            SetNode::Arguments => {
                bytes.push(0xff);
                bytes.extend_from_slice(b"fgdb:set:arguments:v1\0");
                bytes.extend_from_slice(&(self.types.len() as u64).to_be_bytes());
                for kind in &self.types {
                    bytes.push(kind.tag());
                }
            }
            SetNode::Owned {
                preserve_order: false,
            } => bytes.push(11),
            SetNode::Owned {
                preserve_order: true,
            } => {
                bytes.push(0xff);
                bytes.extend_from_slice(b"fgdb:set:ordered-owned:v1\0");
            }
            SetNode::ProcedureCall(call) => {
                bytes.push(10);
                call.append_transcript(bytes);
            }
            SetNode::Unwind { input, value } => {
                bytes.push(6);
                input.append_transcript(bytes);
                projection::append_value_transcript(value, bytes);
            }
            SetNode::CrossJoin { left, right } => {
                bytes.push(7);
                left.append_transcript(bytes);
                right.append_transcript(bytes);
            }
            SetNode::Apply {
                left,
                right,
                imports,
                kind,
            } => {
                bytes.push(0xff);
                let tag: &[u8] = match kind {
                    ApplyKind::Inner => b"fgdb:set:apply:v1\0",
                    ApplyKind::Optional => b"fgdb:set:optional-apply:v1\0",
                    ApplyKind::Collect { .. } => b"fgdb:set:collect-apply:v1\0",
                };
                bytes.extend_from_slice(tag);
                if let ApplyKind::Collect { null_input } = kind {
                    bytes.extend_from_slice(&(*null_input as u64).to_be_bytes());
                }
                left.append_transcript(bytes);
                right.append_transcript(bytes);
                bytes.extend_from_slice(&(imports.len() as u64).to_be_bytes());
                for &input in imports {
                    bytes.extend_from_slice(&(input as u64).to_be_bytes());
                }
            }
            SetNode::Join { left, right, spec } => {
                bytes.push(8);
                left.append_transcript(bytes);
                right.append_transcript(bytes);
                join::append_transcript(spec, bytes);
            }
            SetNode::Binary {
                operation,
                quantifier,
                left,
                right,
            } => {
                bytes.push(1);
                bytes.push(match operation {
                    GraphSetOperation::Union => 0,
                    GraphSetOperation::Intersect => 1,
                    GraphSetOperation::Except => 2,
                });
                bytes.push(match quantifier {
                    GraphSetQuantifier::All => 0,
                    GraphSetQuantifier::Distinct => 1,
                });
                left.append_transcript(bytes);
                right.append_transcript(bytes);
            }
            SetNode::Scope(input) => {
                bytes.push(2);
                input.append_transcript(bytes);
            }
            SetNode::Filter { input, predicate } => {
                bytes.push(4);
                input.append_transcript(bytes);
                predicate.append_transcript(bytes);
            }
            SetNode::Project {
                input,
                projection,
                quantifier,
                preserve_order,
            } => {
                bytes.extend_from_slice(&[
                    if *preserve_order { 11 } else { 3 },
                    u8::from(*quantifier == GraphSetQuantifier::Distinct),
                ]);
                input.append_transcript(bytes);
                projection::append_transcript(projection, bytes);
            }
        }
        if !self.order.is_empty() {
            // Sorting semantics are part of the logical definition. Empty
            // order keys still mean the unchanged canonical row contract.
            bytes.extend_from_slice(b"fgdb:set-orderability:v1\0");
        }
        bytes.extend_from_slice(&(self.order.len() as u64).to_be_bytes());
        for key in &self.order {
            bytes.extend_from_slice(&(key.column as u64).to_be_bytes());
            bytes.extend_from_slice(&[u8::from(key.descending), u8::from(key.nulls_first)]);
        }
        bytes.extend_from_slice(&self.offset.to_be_bytes());
        bytes.push(u8::from(self.count.is_some()));
        if let Some(count) = self.count {
            bytes.extend_from_slice(&count.to_be_bytes());
        }
    }

    /// Execute typed set operators over the ordinary governed GLA entrypoint.
    /// The host must pin ONE immutable snapshot/transaction overlay and the
    /// same authorization/catalog context for every source invocation. This
    /// closure is a trusted source adapter, not an arbitrary result provider.
    /// Database and pinned-view adapters enforce that lifetime structurally.
    ///
    /// Ordinary set and join operands execute exactly once, left-to-right,
    /// including an empty right side and LIMIT 0. Apply evaluates its body once
    /// per selected left occurrence; an empty left input never invokes it.
    /// No ordinary-set short circuit erases negative-read witnesses
    /// or turns a late source failure into a successful difference. Source
    /// record counts are admission VISITS summed across operands, not unique
    /// database records. All work/scratch shares one allowance. Only the final
    /// page consumes the external result-row allowance; operand rows remain
    /// private, and are additionally charged as retained set scratch.
    pub fn execute_governed<E, C>(
        &self,
        policy: GqlQueryPolicy,
        mut source: impl FnMut(
            &PreparedGraphPattern<GraphValueRow>,
            GqlQueryPolicy,
        ) -> Result<GqlQueryExecution<GraphValueRow>, GqlQueryError<E, C>>,
        mut checkpoint: impl FnMut() -> Result<(), C>,
    ) -> SetResult<GqlQueryExecution<GraphValueRow>, E, C> {
        let patterns: &mut DynPatterns<'_, E, C> = &mut source;
        let mut source = PatternSource { patterns };
        let checkpoint: &mut dyn FnMut() -> Result<(), C> = &mut checkpoint;
        execute::execute(self, policy, &mut source, checkpoint)
    }

    /// `execute_governed` plus a procedure host for CALL sources. `procedures`
    /// receives each call with its evaluated constant arguments and returns
    /// exactly `call.outputs()` columns per row, under the same allowance and
    /// pinned snapshot contract as `patterns`. Without this entry a CALL
    /// source refuses with `ProcedureUnavailable`.
    pub fn execute_governed_with_procedures<E, C>(
        &self,
        policy: GqlQueryPolicy,
        mut patterns: impl FnMut(
            &PreparedGraphPattern<GraphValueRow>,
            GqlQueryPolicy,
        )
            -> Result<GqlQueryExecution<GraphValueRow>, GqlQueryError<E, C>>,
        mut procedures: impl FnMut(
            &PreparedProcedureCall,
            &[crate::algebra::GraphValue],
            GqlQueryPolicy,
        )
            -> Result<GqlQueryExecution<GraphValueRow>, GqlQueryError<E, C>>,
        mut checkpoint: impl FnMut() -> Result<(), C>,
    ) -> SetResult<GqlQueryExecution<GraphValueRow>, E, C> {
        let patterns: &mut DynPatterns<'_, E, C> = &mut patterns;
        let procedures: &mut DynProcedures<'_, E, C> = &mut procedures;
        let mut source = WithProcedures {
            patterns,
            procedures,
        };
        let checkpoint: &mut dyn FnMut() -> Result<(), C> = &mut checkpoint;
        execute::execute(self, policy, &mut source, checkpoint)
    }

    /// `execute_governed_with_procedures` plus the host's element property
    /// reader. Properties and metadata of an expression-produced vertex or
    /// edge use the same pinned cut and authorization as `patterns`. A plain
    /// property callback remains supported; `with_element_metadata` also
    /// supplies labels, relationship types, keys and complete property maps.
    pub fn execute_governed_with_elements<E, C>(
        &self,
        policy: GqlQueryPolicy,
        mut patterns: impl FnMut(
            &PreparedGraphPattern<GraphValueRow>,
            GqlQueryPolicy,
        )
            -> Result<GqlQueryExecution<GraphValueRow>, GqlQueryError<E, C>>,
        mut procedures: impl FnMut(
            &PreparedProcedureCall,
            &[crate::algebra::GraphValue],
            GqlQueryPolicy,
        )
            -> Result<GqlQueryExecution<GraphValueRow>, GqlQueryError<E, C>>,
        elements: impl GraphElementReader<E>,
        mut checkpoint: impl FnMut() -> Result<(), C>,
    ) -> SetResult<GqlQueryExecution<GraphValueRow>, E, C> {
        let patterns: &mut DynPatterns<'_, E, C> = &mut patterns;
        let procedures: &mut DynProcedures<'_, E, C> = &mut procedures;
        let mut source = WithElementReads {
            source: WithProcedures {
                patterns,
                procedures,
            },
            elements,
        };
        let checkpoint: &mut dyn FnMut() -> Result<(), C> = &mut checkpoint;
        execute::execute(self, policy, &mut source, checkpoint)
    }

    /// `execute_governed_with_elements` plus the host's seeded reader for a
    /// single-root vertex pattern that a leading bag binds by identity
    /// (fgdb-2acff). `seeded(pattern, seeds, allowance)` follows
    /// [`GraphSetSource::seeded_pattern`]: `None` declines the shape and the
    /// unchanged `patterns` leaf runs. Results equal the unseeded execution;
    /// only the admitted records and work differ.
    pub fn execute_governed_with_seeded_elements<E, C>(
        &self,
        policy: GqlQueryPolicy,
        mut patterns: impl FnMut(
            &PreparedGraphPattern<GraphValueRow>,
            GqlQueryPolicy,
        )
            -> Result<GqlQueryExecution<GraphValueRow>, GqlQueryError<E, C>>,
        mut seeded: impl FnMut(
            &PreparedGraphPattern<GraphValueRow>,
            GraphSeeds<'_>,
            GqlQueryPolicy,
        )
            -> Option<Result<GqlQueryExecution<GraphValueRow>, GqlQueryError<E, C>>>,
        mut procedures: impl FnMut(
            &PreparedProcedureCall,
            &[crate::algebra::GraphValue],
            GqlQueryPolicy,
        )
            -> Result<GqlQueryExecution<GraphValueRow>, GqlQueryError<E, C>>,
        elements: impl GraphElementReader<E>,
        mut checkpoint: impl FnMut() -> Result<(), C>,
    ) -> SetResult<GqlQueryExecution<GraphValueRow>, E, C> {
        let patterns: &mut DynPatterns<'_, E, C> = &mut patterns;
        let procedures: &mut DynProcedures<'_, E, C> = &mut procedures;
        let seeded: &mut DynSeeded<'_, E, C> = &mut seeded;
        let mut source = WithSeededPatterns {
            source: WithElementReads {
                source: WithProcedures {
                    patterns,
                    procedures,
                },
                elements,
            },
            seeded,
        };
        let checkpoint: &mut dyn FnMut() -> Result<(), C> = &mut checkpoint;
        execute::execute(self, policy, &mut source, checkpoint)
    }

    /// Execute over one trusted host supplying the optional source capabilities.
    /// Each source must retain the same pinned snapshot, authority and cumulative
    /// policy contract as the closure-based entrypoints. Completed procedure
    /// cursors may be folded into a bounded page without retaining a row table.
    pub fn execute_governed_from_source<E, C>(
        &self,
        policy: GqlQueryPolicy,
        mut source: impl GraphSetSource<E, C>,
        mut checkpoint: impl FnMut() -> Result<(), C>,
    ) -> SetResult<GqlQueryExecution<GraphValueRow>, E, C> {
        execute::execute(self, policy, &mut source, &mut checkpoint)
    }

    /// A write tail over its head's owned rows. The tail holds row stages
    /// over one `SetNode::Owned` leaf and never a graph source.
    pub(crate) fn execute_over_owned_reading<E, C>(
        &self,
        rows: Vec<GraphValueRow>,
        policy: GqlQueryPolicy,
        elements: &mut ElementRead<'_, E>,
        mut checkpoint: impl FnMut() -> Result<(), C>,
    ) -> SetResult<GqlQueryExecution<GraphValueRow>, E, C> {
        struct OwnedRows<'a, 'read, E> {
            rows: Option<Vec<GraphValueRow>>,
            elements: &'a mut ElementRead<'read, E>,
        }
        impl<E, C> GraphSetSource<E, C> for OwnedRows<'_, '_, E> {
            fn call_arguments(&self) -> Option<std::sync::Arc<GraphValueRow>> {
                self.elements.call_arguments()
            }

            fn pattern(
                &mut self,
                _: &PreparedGraphPattern<GraphValueRow>,
                _: GqlQueryPolicy,
            ) -> Result<GqlQueryExecution<GraphValueRow>, GqlQueryError<E, C>> {
                unreachable!("a write tail reads no graph source")
            }
            fn owned(&mut self) -> Option<Vec<GraphValueRow>> {
                self.rows.take()
            }
            fn element_property(
                &mut self,
                element: fgdb_delta_types::ElementId,
                key: fgdb_delta_types::PropertyKeyId,
            ) -> Option<Result<Option<fgdb_types::CanonicalPropertyValue>, E>> {
                self.elements.property(element, key)
            }
            fn element_metadata(
                &mut self,
                element: fgdb_delta_types::ElementId,
                kind: GraphElementMetadata,
                catalog: &crate::ReverseSymbolCatalog,
                control: &mut dyn FnMut(crate::GlaExecutionEvent) -> Result<(), ()>,
            ) -> Option<Result<Option<crate::algebra::GraphValue>, GraphElementMetadataError<E>>>
            {
                self.elements.metadata(element, kind, catalog, control)
            }
        }
        let checkpoint: &mut dyn FnMut() -> Result<(), C> = &mut checkpoint;
        execute::execute(
            self,
            policy,
            &mut OwnedRows {
                rows: Some(rows),
                elements,
            },
            checkpoint,
        )
    }

    /// The executor over any trusted source, for relational consumers (a
    /// grouped aggregate) that forward their caller's procedure host.
    pub(crate) fn execute_with_source<E, C>(
        &self,
        policy: GqlQueryPolicy,
        source: &mut dyn GraphSetSource<E, C>,
        mut checkpoint: impl FnMut() -> Result<(), C>,
    ) -> SetResult<GqlQueryExecution<GraphValueRow>, E, C> {
        let checkpoint: &mut dyn FnMut() -> Result<(), C> = &mut checkpoint;
        execute::execute(self, policy, source, checkpoint)
    }

    /// Whether any source of this relation reads the graph: a pattern or a
    /// procedure call. Owned rows and literal values read nothing.
    #[must_use]
    pub fn reads_graph(&self) -> bool {
        match &self.node {
            SetNode::Pattern(_) | SetNode::ProcedureCall(_) => true,
            SetNode::Values | SetNode::Arguments | SetNode::Owned { .. } => false,
            SetNode::Aggregate(summary) => summary.input().reads_graph(),
            SetNode::Unwind { input, .. }
            | SetNode::Scope(input)
            | SetNode::Filter { input, .. }
            | SetNode::Project { input, .. } => input.reads_graph(),
            SetNode::CrossJoin { left, right }
            | SetNode::Apply { left, right, .. }
            | SetNode::Join { left, right, .. }
            | SetNode::Binary { left, right, .. } => left.reads_graph() || right.reads_graph(),
        }
    }

    /// A closed input-domain proof for edge-only writes: every graph source
    /// reads only vertices and every expression preserves vertices/stored
    /// values. Consequently even a lazy `row.key` cannot read an edge. Merely
    /// checking the pattern leaves is insufficient: a bound list may carry an
    /// edge identity into a later property access.
    ///
    /// Imported/owned frames, procedures, aggregates and correlated Apply
    /// require stronger provenance and are deliberately outside this profile.
    /// Only row-preserving projections, filters and the left-major product
    /// are admitted: global grouping, ordering, pages and DISTINCT could alter
    /// source occurrence semantics. This proof supplies neither a snapshot nor
    /// an authorization/witness shortcut.
    pub(crate) fn is_vertex_read_input(&self) -> bool {
        // A page or sort belongs to the complete relation. Reusing it across
        // source occurrences would differ from the bounded row writer.
        if !self.order.is_empty() || self.offset != 0 || self.count.is_some() {
            return false;
        }
        match &self.node {
            SetNode::Pattern(pattern) => !pattern.plan().reads_edges(),
            SetNode::Values => true,
            SetNode::Unwind { input, value } => {
                input.is_vertex_read_input() && value.preserves_vertex_input()
            }
            SetNode::Project {
                input,
                projection,
                quantifier: GraphSetQuantifier::All,
                preserve_order,
            } => {
                (*preserve_order || input.preserves_row_order())
                    && input.is_vertex_read_input()
                    && projection
                        .iter()
                        .all(|column| column.value().preserves_vertex_input())
            }
            SetNode::Scope(input) | SetNode::Filter { input, .. } => input.is_vertex_read_input(),
            SetNode::CrossJoin { left, right } => {
                left.is_vertex_read_input() && right.is_vertex_read_input()
            }
            SetNode::Project {
                quantifier: GraphSetQuantifier::Distinct,
                ..
            }
            | SetNode::Join { .. }
            | SetNode::Binary { .. }
            | SetNode::Aggregate(_)
            | SetNode::Arguments
            | SetNode::Owned { .. }
            | SetNode::ProcedureCall(_)
            | SetNode::Apply { .. } => false,
        }
    }

    /// Conservative demand for a carried-element reader, including lazy value
    /// branches. Aggregate finalizers can also read carried elements, so their
    /// host must admit that capability before evaluating their input.
    pub(crate) fn reads_elements(&self) -> bool {
        match &self.node {
            SetNode::Pattern(_) | SetNode::ProcedureCall(_) => false,
            SetNode::Aggregate(_) => true,
            SetNode::Values | SetNode::Arguments | SetNode::Owned { .. } => false,
            SetNode::Unwind { input, value } => {
                input.reads_elements() || value.may_read_element_properties()
            }
            SetNode::Project {
                input, projection, ..
            } => {
                input.reads_elements()
                    || projection
                        .iter()
                        .any(|column| column.value().may_read_element_properties())
            }
            SetNode::Scope(input) | SetNode::Filter { input, .. } => input.reads_elements(),
            SetNode::CrossJoin { left, right }
            | SetNode::Apply { left, right, .. }
            | SetNode::Join { left, right, .. }
            | SetNode::Binary { left, right, .. } => {
                left.reads_elements() || right.reads_elements()
            }
        }
    }

    /// Whether any source of this relation is a procedure call.
    #[must_use]
    pub fn calls_procedure(&self) -> bool {
        match &self.node {
            SetNode::ProcedureCall(_) => true,
            SetNode::Pattern(_) | SetNode::Values | SetNode::Arguments | SetNode::Owned { .. } => {
                false
            }
            SetNode::Aggregate(summary) => summary.input().calls_procedure(),
            SetNode::Unwind { input, .. }
            | SetNode::Scope(input)
            | SetNode::Filter { input, .. }
            | SetNode::Project { input, .. } => input.calls_procedure(),
            SetNode::CrossJoin { left, right }
            | SetNode::Apply { left, right, .. }
            | SetNode::Join { left, right, .. }
            | SetNode::Binary { left, right, .. } => {
                left.calls_procedure() || right.calls_procedure()
            }
        }
    }

    /// The row-by-row pull of this relation, when it has one (fgdb-7xqxb):
    /// `Project ALL` over one vertex-rooted pattern without relationships,
    /// with no order or page at either level. The first output cell is the
    /// root vertex itself; every other cell is a column, a bound constant,
    /// integer arithmetic over columns or a temporal constructor over a
    /// closed bound value.
    ///
    /// The vertex scan visits strictly increasing identities, and each row
    /// leads with its own identity. Its visitation order is therefore exactly
    /// the canonical row order the eager projection sorts into, and no two
    /// rows can tie. Any other shape returns None: there is no pull fallback.
    #[must_use]
    pub fn row_pull(&self) -> Option<GraphSetRowPull> {
        if !self.order.is_empty() || self.offset != 0 || self.count.is_some() {
            return None;
        }
        let (pull, GraphSetQuantifier::All) = self.vertex_projection()? else {
            return None;
        };
        let GraphSetValue::Column(column) = *pull.projection.first()?.value() else {
            return None;
        };
        if !matches!(
            pull.pattern.value_columns().get(column),
            Some(ValueProjection::Vertex { slot }) if slot.ordinal() == 0
        ) {
            return None;
        }
        Some(pull)
    }

    /// A property-aware projection over an ordered vertex-rooted graph cursor.
    ///
    /// The native vertex compiler owns every predicate and fixed-edge Collect
    /// scope. A canonical projection retains the leading root identity.
    /// An explicit ascending root-identity order may place it anywhere,
    /// including a private ranking cell removed after projection. The native
    /// compiler proves source order, so neither profile needs a sort or seen set.
    /// Dynamic properties must be read through that cursor's admitted source;
    /// metadata, randomness and relational barriers remain outside this
    /// profile. The final window selects completed projections, including
    /// evaluating skipped rows and the suffix before successful exhaustion.
    /// The row-only row_pull/ordered_row_pull contracts stay narrow for hosts
    /// that have not supplied an element reader.
    #[must_use]
    pub fn vertex_graph_row_pull(&self) -> Option<GraphSetRowPull> {
        let parts = self.identity_row_projection()?;
        let pattern = parts.pattern;
        let operators = pattern.plan().operators();
        if pattern.plan().visible_columns.is_some()
            || !matches!(
                operators.get(operators.len().checked_sub(2)?),
                Some(crate::algebra::GlaOperator::OrderByValues)
            )
            || !matches!(
                operators.last(),
                Some(crate::algebra::GlaOperator::Limit {
                    offset: 0,
                    count: None,
                })
            )
            || !parts
                .projection
                .iter()
                .all(|cell| cell.value().is_element_scan_local())
        {
            return None;
        }
        crate::stream::VertexScanPlan::compile(pattern.plan()).ok()?;
        if !parts.preserves_identity_order(1, |_, column| {
            matches!(
                pattern.value_columns().get(column),
                Some(ValueProjection::Vertex { slot }) if slot.ordinal() == 0
            )
        }) {
            return None;
        }
        Some(parts.into_pull())
    }

    /// A property-aware projection over an ordered fixed-edge cursor.
    ///
    /// The source retains its complete unique traversal identity prefix.
    /// Final canonical output keeps that prefix; an explicit ascending order
    /// may address it elsewhere, including compiler-private ranking cells.
    /// Both cases prove the exact source order without a sort or seen-set,
    /// including both orientations of an undirected root.
    /// Every expression uses the existing row VM and the source's admitted
    /// property readers; catalog metadata and random draws remain unavailable.
    /// The final window selects completed projections; neither SKIP nor LIMIT
    /// can hide an expression failure in the consumed input. DISTINCT and
    /// unproved relational barriers refuse. Private keys remain charged until
    /// the completed projection removes their suffix.
    ///
    /// This is a separate profile: the vertex-only contracts of row_pull and
    /// ordered_row_pull remain unchanged for their existing host adapters.
    #[must_use]
    pub fn edge_row_pull(&self) -> Option<GraphSetRowPull> {
        let parts = self.identity_row_projection()?;
        let pattern = parts.pattern;
        let operators = pattern.plan().operators();
        if pattern.plan().visible_columns.is_some()
            || !matches!(
                operators.get(operators.len().checked_sub(2)?),
                Some(crate::algebra::GlaOperator::OrderByValues)
            )
            || !matches!(
                operators.last(),
                Some(crate::algebra::GlaOperator::Limit {
                    offset: 0,
                    count: None,
                })
            )
            || !parts
                .projection
                .iter()
                .all(|cell| cell.value().is_element_scan_local())
        {
            return None;
        }
        let source = crate::edge_stream::EdgeScanPlan::compile(pattern.plan()).ok()?;
        let prefix = source.canonical_identity_prefix_width();
        if !parts.preserves_identity_order(prefix, |index, column| column == index) {
            return None;
        }
        Some(parts.into_pull())
    }

    /// A property-aware projection over one bounded variable-length atom.
    ///
    /// The native input leads with its complete path. Its vertex-rooted DFS
    /// visits increasing root identities and edge incidences, offering each
    /// prefix before its extensions, exactly matching canonical path order.
    /// This unique key must also lead the final canonical projection or its
    /// explicit ascending order; the latter may keep the path key private.
    ///
    /// Only the current admitted root and route records supply element reads.
    /// Every matching occurrence reaches the ordinary VM, including skipped
    /// rows and the suffix after LIMIT. Shortest breadth searches, unbounded
    /// atoms, DISTINCT projections and unproved ordering require another
    /// physical profile and refuse here before opening a source.
    #[must_use]
    pub fn walk_row_pull(&self) -> Option<GraphSetRowPull> {
        let parts = self.identity_row_projection()?;
        if !parts
            .projection
            .iter()
            .all(|cell| cell.value().is_element_scan_local())
        {
            return None;
        }
        crate::edge_stream::AsyncGraphWalkPlan::compile_path_ordered(parts.pattern.plan()).ok()?;
        if !parts.preserves_identity_order(1, |_, column| column == 0) {
            return None;
        }
        Some(parts.into_pull())
    }

    /// Recognize the native projection and, when present, the compiler's
    /// private ORDER BY output removal. The source is still exactly one
    /// unpaged pattern; this never flattens an arbitrary relational stage.
    ///
    /// A page with a hidden key lowers to an all-column identity projection
    /// followed by a prefix projection that preserves its selected order.
    /// Neither copy evaluates an expression, changes multiplicity, or reads
    /// an element. The complete original expression projection is retained
    /// and metered before removing its private suffix.
    fn identity_row_projection(&self) -> Option<IdentityRowProjection<'_>> {
        let (ordered, visible_columns) = match &self.node {
            SetNode::Project {
                input,
                projection,
                quantifier: GraphSetQuantifier::All,
                preserve_order: true,
            } => {
                if !self.order.is_empty()
                    || self.offset != 0
                    || self.count.is_some()
                    || projection.is_empty()
                    || projection.len() > input.columns.len()
                    || !projection.iter().enumerate().all(|(index, column)| {
                        matches!(column.value(), GraphSetValue::Column(source) if *source == index)
                    })
                    || input.order.is_empty()
                {
                    return None;
                }
                (input.as_ref(), Some(projection.len()))
            }
            _ => (self, None),
        };
        let expression = match &ordered.node {
            SetNode::Project {
                input,
                projection,
                quantifier: GraphSetQuantifier::All,
                preserve_order: false,
            } if !ordered.order.is_empty()
                && matches!(&input.node, SetNode::Project { .. })
                && projection.len() == input.columns.len()
                && projection.iter().enumerate().all(|(index, column)| {
                    matches!(column.value(), GraphSetValue::Column(source) if *source == index)
                }) =>
            {
                if !input.order.is_empty() || input.offset != 0 || input.count.is_some() {
                    return None;
                }
                input.as_ref()
            }
            _ => ordered,
        };
        let SetNode::Project {
            input,
            projection,
            quantifier: GraphSetQuantifier::All,
            preserve_order: false,
        } = &expression.node
        else {
            return None;
        };
        if !input.order.is_empty()
            || input.offset != 0
            || input.count.is_some()
            || visible_columns.is_some_and(|width| width > projection.len())
        {
            return None;
        }
        let SetNode::Pattern(pattern) = &input.node else {
            return None;
        };
        Some(IdentityRowProjection {
            pattern,
            projection,
            order: &ordered.order,
            offset: ordered.offset,
            count: ordered.count,
            visible_columns,
        })
    }

    /// The ordered pull of this relation, when it has one (fgdb-7xqxb): the
    /// same checked projection over one vertex-rooted pattern as
    /// [`Self::row_pull`], with this relation's ALL/DISTINCT, ORDER BY and
    /// page returned as the external sort's tail. Without ORDER BY, the
    /// tail specifies the ordinary canonical whole-row order, NULL first.
    ///
    /// The caller projects every scanned row with [`GraphSetRowPull::project`]
    /// and sorts the complete projected bag by the tail. DISTINCT removes
    /// equal complete projected rows only after sorting and before the page;
    /// it never deduplicates source rows or skips a fallible projection.
    /// Every evaluated cell is visible. Ties then break on
    /// the whole typed row, as the eager projection's canonical sort followed
    /// by its stable ORDER BY does, so no output cell needs to lead with the
    /// root. The pattern's own rows must lead with the root vertex, or
    /// project no cell. The scan then numbers source rows exactly as the
    /// eager path numbers its canonically sorted input.
    #[must_use]
    pub fn ordered_row_pull(&self) -> Option<(GraphSetRowPull, crate::scan_stream::ScanSortTail)> {
        let (pull, quantifier) = self.vertex_projection()?;
        let columns = pull.pattern.value_columns();
        if !columns.is_empty()
            && !matches!(
                columns.first(),
                Some(ValueProjection::Vertex { slot }) if slot.ordinal() == 0
            )
        {
            return None;
        }
        let tail = crate::scan_stream::ScanSortTail::for_relation(
            pull.projection.len(),
            self.order.clone(),
            quantifier,
            self.offset,
            self.count,
        )?;
        Some((pull, tail))
    }

    /// A property-aware graph projection for a blocking external order.
    ///
    /// The unpaged pattern must already have the canonical identity prefix
    /// proved by its native vertex or fixed-edge cursor. Projection therefore
    /// observes the same source order and failure ordinals as eager execution,
    /// including the source's collected witness order. The final projection
    /// need not retain that prefix: the returned tail orders its complete
    /// rows, applies DISTINCT, and selects the final page exactly once.
    ///
    /// The host must use the cursor's admitted element readers and original
    /// meter for every expression, then exhaust the input before publishing
    /// the ordered result. This accessor does not grant asynchronous source
    /// access or change the row-only contract of [`Self::ordered_row_pull`].
    #[must_use]
    pub fn ordered_graph_row_pull(
        &self,
    ) -> Option<(GraphSetRowPull, crate::scan_stream::ScanSortTail)> {
        let SetNode::Project {
            input,
            projection,
            quantifier,
            preserve_order: false,
        } = &self.node
        else {
            return None;
        };
        if !input.order.is_empty() || input.offset != 0 || input.count.is_some() {
            return None;
        }
        let SetNode::Pattern(pattern) = &input.node else {
            return None;
        };
        let operators = pattern.plan().operators();
        if pattern.plan().visible_columns.is_some()
            || !matches!(
                operators.get(operators.len().checked_sub(2)?),
                Some(crate::algebra::GlaOperator::OrderByValues)
            )
            || !matches!(
                operators.last(),
                Some(crate::algebra::GlaOperator::Limit {
                    offset: 0,
                    count: None,
                })
            )
            || !projection
                .iter()
                .all(|cell| cell.value().is_element_scan_local())
        {
            return None;
        }
        match operators.first()? {
            crate::algebra::GlaOperator::ScanVertices => {
                crate::stream::VertexScanPlan::compile(pattern.plan()).ok()?;
            }
            crate::algebra::GlaOperator::ScanEdges { .. } => {
                crate::edge_stream::EdgeScanPlan::compile(pattern.plan()).ok()?;
            }
            _ => return None,
        }
        let tail = crate::scan_stream::ScanSortTail::for_relation(
            projection.len(),
            self.order.clone(),
            *quantifier,
            self.offset,
            self.count,
        )?;
        Some((
            GraphSetRowPull {
                pattern: pattern.clone(),
                projection: projection.clone(),
                offset: 0,
                count: None,
                visible_columns: None,
            },
            tail,
        ))
    }

    /// A projection over one vertex-rooted, relationship-free pattern with
    /// no inner order or page, whose every cell a pull can evaluate: a column,
    /// a bound constant or integer arithmetic over columns.
    /// The consumer, not this accessor, owns the returned quantifier.
    fn vertex_projection(&self) -> Option<(GraphSetRowPull, GraphSetQuantifier)> {
        let SetNode::Project {
            input,
            projection,
            quantifier,
            preserve_order: false,
        } = &self.node
        else {
            return None;
        };
        if !input.order.is_empty() || input.offset != 0 || input.count.is_some() {
            return None;
        }
        let SetNode::Pattern(pattern) = &input.node else {
            return None;
        };
        let operators = pattern.plan().operators();
        let roots = operators
            .iter()
            .filter(|operator| matches!(operator, crate::algebra::GlaOperator::ScanVertices))
            .count();
        if roots != 1
            || !matches!(
                operators.first(),
                Some(crate::algebra::GlaOperator::ScanVertices)
            )
            || pattern.plan().reads_edges()
        {
            return None;
        }
        if projection.is_empty()
            || !projection.iter().all(|cell| match cell.value() {
                GraphSetValue::Column(_)
                | GraphSetValue::Literal(_)
                | GraphSetValue::Value(_)
                | GraphSetValue::TypedNull(_)
                | GraphSetValue::Integer(_) => true,
                // Current-time constructors already bind their one trusted
                // instant as a literal. The existing projection VM owns the
                // temporal conversion; no clock or element read runs here.
                GraphSetValue::Temporal { argument, .. } => matches!(
                    argument.as_ref(),
                    GraphSetValue::Literal(_)
                        | GraphSetValue::TypedNull(_)
                        | GraphSetValue::Value(_)
                ),
                _ => false,
            })
        {
            return None;
        }
        Some((
            GraphSetRowPull {
                pattern: pattern.clone(),
                projection: projection.clone(),
                offset: 0,
                count: None,
                visible_columns: None,
            },
            *quantifier,
        ))
    }
}

/// Borrowed proof inputs for an identity-ordered, one-pattern row projection.
struct IdentityRowProjection<'a> {
    pattern: &'a PreparedGraphPattern<GraphValueRow>,
    projection: &'a [GraphSetProjection],
    order: &'a [GraphValueOrder],
    offset: u64,
    count: Option<u64>,
    visible_columns: Option<usize>,
}

impl IdentityRowProjection<'_> {
    fn preserves_identity_order(
        &self,
        width: usize,
        mut is_identity: impl FnMut(usize, usize) -> bool,
    ) -> bool {
        if width == 0 {
            return false;
        }
        if self.order.is_empty() {
            // Canonical whole-row order is source order only when the actual
            // output starts with the complete unique traversal identity.
            return self.projection.len() >= width
                && self.projection.iter().take(width).enumerate().all(|(index, cell)| {
                    matches!(cell.value(), GraphSetValue::Column(column) if is_identity(index, *column))
                });
        }
        // Once these nonnullable, unique keys agree, no two source rows tie.
        // Additional keys and NULL placement cannot change the result order.
        // Identity keys may be private, but every projected cell still runs.
        self.order.len() >= width
            && self.order.iter().take(width).enumerate().all(|(index, key)| {
                !key.descending
                    && self.projection.get(key.column).is_some_and(|cell| {
                        matches!(cell.value(), GraphSetValue::Column(column) if is_identity(index, *column))
                    })
            })
    }

    fn into_pull(self) -> GraphSetRowPull {
        GraphSetRowPull {
            pattern: self.pattern.clone(),
            projection: self.projection.to_vec(),
            offset: self.offset,
            count: self.count,
            visible_columns: self.visible_columns,
        }
    }
}

/// A relation that pulls row by row: one checked source pattern and the
/// projection each of its rows takes, followed by its final output window.
/// The accessor selects a row-local or property-aware graph profile; it does
/// not grant source capabilities. A window never moves before projection.
/// Explicit identity ordering may retain compiler-private ranking cells;
/// they are evaluated with the public cells and removed only afterwards.
#[derive(Clone)]
pub struct GraphSetRowPull {
    pattern: PreparedGraphPattern<GraphValueRow>,
    projection: Vec<GraphSetProjection>,
    offset: u64,
    count: Option<u64>,
    // Only the compiler-private prefix removal after a proved identity order.
    // All cells are evaluated and charged before this suffix is released.
    visible_columns: Option<usize>,
}

impl core::fmt::Debug for GraphSetRowPull {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GraphSetRowPull")
            .field("columns", &self.projection.len())
            .field("definition", &"[REDACTED]")
            .finish()
    }
}

impl GraphSetRowPull {
    /// Collect every possible VM field lookup before opening the source.
    /// Receivers must derive only from this pattern's root vertex or stored
    /// values. Container selection and lexical aliases preserve that proof;
    /// lazy operands and private ranking cells participate before masking.
    pub(crate) fn vertex_projection_properties(
        &self,
    ) -> Option<fgdb_delta_types::PropertySelection> {
        let mut keys = fgdb_delta_types::PropertySelection::EMPTY;
        self.projection_properties(|column, endpoint, key| {
            if endpoint
                || !matches!(column, ValueProjection::Vertex { slot } if slot.ordinal() == 0)
            {
                return None;
            }
            keys.insert(key).ok()
        })?;
        Some(keys)
    }

    /// Edge and endpoint fields of current bound elements, including values
    /// selected from containers and lexical aliases. The complete edge
    /// compiler still proves that those bindings belong to its retained frame.
    /// An unproved origin cannot acquire a field through an indirect receiver.
    pub(crate) fn edge_projection_properties(
        &self,
    ) -> Option<crate::edge_stream::EdgeScanPropertySelection> {
        let mut selected = crate::edge_stream::EdgeScanPropertySelection {
            edge: fgdb_delta_types::PropertySelection::EMPTY,
            endpoints: fgdb_delta_types::PropertySelection::EMPTY,
        };
        self.projection_properties(|column, endpoint, key| match column {
            ValueProjection::Vertex { .. } if !endpoint => selected.endpoints.insert(key).ok(),
            ValueProjection::Path {
                function: crate::algebra::GraphPathFunction::Edge,
                ..
            } if endpoint => selected.endpoints.insert(key).ok(),
            ValueProjection::Path {
                function: crate::algebra::GraphPathFunction::Edge,
                ..
            } => selected.edge.insert(key).ok(),
            _ => None,
        })?;
        Some(selected)
    }

    // One exhaustive preparation-time effect/provenance walk for both source
    // profiles. Origins name native input columns, not arbitrary identities.
    // Nested origins are transitive: extracting one container member retains
    // their conservative union at both depths, so another index/map lookup
    // cannot erase an element hidden in a deeper container. This is a demand
    // proof only; it never evaluates, folds or moves an expression.
    fn projection_properties(
        &self,
        mut keys: impl FnMut(&ValueProjection, bool, fgdb_delta_types::PropertyKeyId) -> Option<()>,
    ) -> Option<()> {
        #[derive(Clone, Default)]
        struct Origins {
            columns: std::collections::BTreeSet<usize>,
            // Stored endpoints of these retained edge columns. Keep this
            // separate so a later field read requests endpoint, not edge, keys.
            endpoints: std::collections::BTreeSet<usize>,
            unknown: bool,
        }
        impl Origins {
            fn include(&mut self, other: &Self) {
                self.columns.extend(other.columns.iter().copied());
                self.endpoints.extend(other.endpoints.iter().copied());
                self.unknown |= other.unknown;
            }
        }
        #[derive(Clone, Default)]
        struct Provenance {
            direct: Origins,
            nested: Origins,
        }
        impl Provenance {
            fn unknown() -> Self {
                let origins = Origins {
                    columns: std::collections::BTreeSet::new(),
                    endpoints: std::collections::BTreeSet::new(),
                    unknown: true,
                };
                Self {
                    direct: origins.clone(),
                    nested: origins,
                }
            }

            fn include(&mut self, other: &Self) {
                self.direct.include(&other.direct);
                self.nested.include(&other.nested);
            }

            fn contain(&mut self, other: &Self) {
                self.nested.include(&other.direct);
                self.nested.include(&other.nested);
            }

            fn extracted(&self) -> Self {
                Self {
                    direct: self.nested.clone(),
                    nested: self.nested.clone(),
                }
            }
        }

        fn include(
            value: &GraphSetValue,
            columns: &[ValueProjection],
            locals: &mut Vec<Provenance>,
            keys: &mut impl FnMut(&ValueProjection, bool, fgdb_delta_types::PropertyKeyId) -> Option<()>,
        ) -> Option<Provenance> {
            use GraphSetValue as V;
            let mut output = Provenance::default();
            match value {
                V::Column(column) => {
                    use crate::algebra::GraphPathFunction as Path;
                    match columns.get(*column)? {
                        ValueProjection::Vertex { .. }
                        | ValueProjection::Path {
                            function: Path::Edge,
                            ..
                        } => {
                            output.direct.columns.insert(*column);
                        }
                        // These values can carry identities outside the
                        // retained binding frame; no finite field proof is
                        // implied by their being native output columns.
                        ValueProjection::Collected { .. }
                        | ValueProjection::Path {
                            function: Path::Value | Path::Nodes | Path::Edges,
                            ..
                        } => output = Provenance::unknown(),
                        ValueProjection::Property { .. }
                        | ValueProjection::EdgeProperty { .. }
                        | ValueProjection::Labels { .. }
                        | ValueProjection::Type { .. }
                        | ValueProjection::Properties { .. }
                        | ValueProjection::EdgeProperties { .. }
                        | ValueProjection::Path {
                            function: Path::Length | Path::Labels | Path::Type | Path::Properties,
                            ..
                        } => {}
                    }
                }
                V::Literal(_) | V::TypedNull(_) => {}
                V::Integer(expression) => {
                    // The checked scalar VM can concatenate a list or map
                    // loaded from a column/local. Its only composite output
                    // is an owned list; preserve every possible nested input
                    // origin instead of treating all arithmetic as scalar.
                    if expression.joins_values() {
                        for column in expression.scalar_columns() {
                            output.contain(&include(&V::Column(column), columns, locals, keys)?);
                        }
                        for offset in expression.referenced_locals() {
                            output.contain(&include(&V::Local(offset), columns, locals, keys)?);
                        }
                    }
                }
                V::Value(value) => {
                    // Includes every nested literal. Possessing an identity
                    // literal is not proof that its record belongs to this
                    // cursor, even if it happens to equal a current binding.
                    if !value.is_stored_value() {
                        output = Provenance::unknown();
                    }
                }
                V::Local(offset) => {
                    let distance = offset.checked_add(1)?;
                    output = locals.get(locals.len().checked_sub(distance)?)?.clone();
                }
                V::ElementMetadata {
                    kind: GraphElementMetadata::StartNode | GraphElementMetadata::EndNode,
                    value,
                    ..
                } => {
                    let receiver = include(value, columns, locals, keys)?;
                    if receiver.direct.unknown {
                        return None;
                    }
                    for column in receiver.direct.columns {
                        if matches!(
                            columns.get(column)?,
                            ValueProjection::Path {
                                function: crate::algebra::GraphPathFunction::Edge,
                                ..
                            }
                        ) {
                            output.direct.endpoints.insert(column);
                        }
                    }
                    // NULL remains NULL. Stored values and retained vertices
                    // retain the VM's type error before any metadata callback;
                    // they cannot produce a successful endpoint identity.
                }
                V::ElementMetadata { .. } | V::Random { .. } => return None,
                V::MapGet { map, property, .. } => {
                    let receiver = include(map, columns, locals, keys)?;
                    if let crate::GraphElementKey::Property(key) = property {
                        if receiver.direct.unknown {
                            return None;
                        }
                        for column in &receiver.direct.columns {
                            keys(columns.get(*column)?, false, *key)?;
                        }
                        for column in &receiver.direct.endpoints {
                            keys(columns.get(*column)?, true, *key)?;
                        }
                    }
                    // A graph field is a canonical stored value and contains
                    // no identities. A map entry can contain graph values;
                    // only the receiver's nested origins survive this read.
                    output = receiver.extracted();
                }
                V::List(values) => {
                    for value in values {
                        output.contain(&include(value, columns, locals, keys)?);
                    }
                }
                V::Size(value)
                | V::Keys(value)
                | V::Temporal {
                    argument: value, ..
                } => {
                    include(value, columns, locals, keys)?;
                }
                V::Function {
                    function: GraphValueFunction::Coalesce,
                    argument,
                } => match argument.as_ref() {
                    V::List(values) => {
                        // Each syntactic argument may be selected. Do not
                        // interpret a runtime list as an argument vector.
                        for value in values {
                            output.include(&include(value, columns, locals, keys)?);
                        }
                    }
                    single => output = include(single, columns, locals, keys)?,
                },
                V::Function { function, argument } => {
                    let input = include(argument, columns, locals, keys)?;
                    match function {
                        GraphValueFunction::Reverse => output.nested = input.nested,
                        GraphValueFunction::Add => output.contain(&input),
                        GraphValueFunction::PathNodes | GraphValueFunction::PathRelationships => {
                            output.contain(&input);
                        }
                        GraphValueFunction::Split
                        | GraphValueFunction::Subtract
                        | GraphValueFunction::PercentileDisc
                        | GraphValueFunction::PercentileCont
                        | GraphValueFunction::StDev
                        | GraphValueFunction::StDevP => {}
                        GraphValueFunction::Coalesce => {
                            unreachable!("coalesce arguments keep their syntactic scope above")
                        }
                    }
                }
                V::Index { list, index } => {
                    output = include(list, columns, locals, keys)?.extracted();
                    include(index, columns, locals, keys)?;
                }
                V::In { value, list } => {
                    include(value, columns, locals, keys)?;
                    include(list, columns, locals, keys)?;
                }
                V::Equal { left, right } | V::Ordered { left, right, .. } => {
                    include(left, columns, locals, keys)?;
                    include(right, columns, locals, keys)?;
                }
                V::Comprehension { list, filter, map } => {
                    let member = include(list, columns, locals, keys)?.extracted();
                    locals.push(member.clone());
                    if let Some(filter) = filter {
                        include(filter, columns, locals, keys)?;
                    }
                    let mapped = match map {
                        Some(map) => include(map, columns, locals, keys)?,
                        None => member,
                    };
                    locals.pop();
                    output.contain(&mapped);
                }
                V::Quantifier {
                    list, predicate, ..
                } => {
                    let member = include(list, columns, locals, keys)?.extracted();
                    locals.push(member);
                    include(predicate, columns, locals, keys)?;
                    locals.pop();
                }
                V::Slice { list, from, to } => {
                    output.nested = include(list, columns, locals, keys)?.nested;
                    for value in [from.as_deref(), to.as_deref()].into_iter().flatten() {
                        include(value, columns, locals, keys)?;
                    }
                }
                V::Range { start, end, step } => {
                    include(start, columns, locals, keys)?;
                    include(end, columns, locals, keys)?;
                    if let Some(step) = step {
                        include(step, columns, locals, keys)?;
                    }
                }
                V::Reduce { init, list, expr } => {
                    include(init, columns, locals, keys)?;
                    let member = include(list, columns, locals, keys)?.extracted();
                    // The accumulator changes on every iteration. Without a
                    // fixed-point proof it cannot supply a graph receiver;
                    // ordinary scalar reductions and member reads still use
                    // their original VM and cumulative execution meter.
                    locals.push(Provenance::unknown());
                    locals.push(member);
                    include(expr, columns, locals, keys)?;
                    locals.pop();
                    locals.pop();
                    output = Provenance::unknown();
                }
                V::MapLiteral { values, guard, .. } => {
                    for value in values {
                        output.contain(&include(value, columns, locals, keys)?);
                    }
                    if let Some(guard) = guard {
                        include(guard, columns, locals, keys)?;
                    }
                }
                V::MapOverlay { base, values, .. } => {
                    output.nested = include(base, columns, locals, keys)?.nested;
                    for value in values {
                        output.contain(&include(value, columns, locals, keys)?);
                    }
                }
                V::Let { body, values } => {
                    // Every initializer reads the enclosing scope. Appending
                    // them one at a time would rebind later Local offsets.
                    let bindings = values
                        .iter()
                        .map(|value| include(value, columns, locals, keys))
                        .collect::<Option<Vec<_>>>()?;
                    let start = locals.len();
                    locals.extend(bindings);
                    output = include(body, columns, locals, keys)?;
                    locals.truncate(start);
                }
                V::Case { arms, otherwise } => {
                    for (condition, value) in arms {
                        include(condition, columns, locals, keys)?;
                        output.include(&include(value, columns, locals, keys)?);
                    }
                    if let Some(value) = otherwise {
                        output.include(&include(value, columns, locals, keys)?);
                    }
                }
            }
            Some(output)
        }
        for cell in &self.projection {
            if !cell.value().is_element_scan_local() {
                return None;
            }
            include(
                cell.value(),
                self.pattern.value_columns(),
                &mut Vec::new(),
                &mut keys,
            )?;
        }
        Some(())
    }

    /// The source pattern whose native cursor supplies the input rows.
    #[must_use]
    pub fn pattern(&self) -> &PreparedGraphPattern<GraphValueRow> {
        &self.pattern
    }

    /// Whether a completed projection belongs to the final output window.
    /// `ordinal` numbers source rows from zero, including skipped rows.
    /// Evaluate every reached projection before discarding an unselected row,
    /// and exhaust the input before reporting successful completion. LIMIT 0
    /// therefore still observes source, expression and control failures.
    #[must_use]
    pub fn selects_row(&self, ordinal: u64) -> bool {
        ordinal
            .checked_sub(self.offset)
            .is_some_and(|selected| self.count.is_none_or(|count| selected < count))
    }

    /// Project one source row exactly as the eager projection does.
    /// - `ordinal` numbers the source rows from zero.
    /// - Every evaluation event goes to `control`.
    /// - An arithmetic failure becomes `arithmetic(column, error)`, as the
    ///   eager path's Projection error. Its row is the caller's ordinal.
    pub fn project<E>(
        &self,
        row: &GraphValueRow,
        ordinal: u64,
        control: &mut impl FnMut(crate::GlaExecutionEvent) -> Result<(), E>,
        arithmetic: impl FnOnce(usize, crate::GraphIntegerError) -> E,
    ) -> Result<GraphValueRow, E> {
        let projected = GraphSetProjection::evaluate_numbered_row_with_control(
            row,
            ordinal,
            &self.projection,
            control,
            &mut projection::no_element_reads,
            arithmetic,
        )?;
        Ok(match self.visible_columns {
            Some(width) => projected.into_prefix(width),
            None => projected,
        })
    }

    /// Project one source row with property reads at that source's admitted cut.
    /// The host must meter every source operation and admit the entire owned
    /// property copy before cloning it. Absent or masked values yield None;
    /// source and control failures retain their original typed error.
    pub fn project_with_properties<E>(
        &self,
        row: &GraphValueRow,
        ordinal: u64,
        control: &mut impl FnMut(crate::GlaExecutionEvent) -> Result<(), E>,
        read: &mut impl FnMut(
            fgdb_delta_types::ElementId,
            fgdb_delta_types::PropertyKeyId,
        ) -> Result<Option<fgdb_types::CanonicalPropertyValue>, E>,
        arithmetic: impl FnOnce(usize, crate::GraphIntegerError) -> E,
    ) -> Result<GraphValueRow, E> {
        self.project_with_elements(row, ordinal, control, read, arithmetic)
    }

    /// Project one source row with the host's admitted property and metadata
    /// reader. Every callback retains the same cut, authority and live input
    /// frame; this method adds no graph lookup or permission of its own.
    /// Controlled metadata uses the same numbered VM and error propagation as
    /// ordinary row execution, including skipped rows and private sort cells.
    pub fn project_with_elements<E>(
        &self,
        row: &GraphValueRow,
        ordinal: u64,
        control: &mut impl FnMut(crate::GlaExecutionEvent) -> Result<(), E>,
        read: &mut impl GraphElementReader<E>,
        arithmetic: impl FnOnce(usize, crate::GraphIntegerError) -> E,
    ) -> Result<GraphValueRow, E> {
        let projected = GraphSetProjection::evaluate_numbered_row_with_control(
            row,
            ordinal,
            &self.projection,
            control,
            &mut projection::HostElements(read),
            arithmetic,
        )?;
        Ok(match self.visible_columns {
            Some(width) => projected.into_prefix(width),
            None => projected,
        })
    }
}

#[cfg(test)]
mod pulled_projection_tests {
    use super::*;
    use crate::algebra::{GraphValue, GraphValueOrder};
    use crate::{GqlParameters, GraphSymbol, GraphSymbolKind, PreparedGraphText};
    use fgdb_delta_types::PropertyKeyId;
    use fgdb_types::{CanonicalScalar, VId};

    fn input(text: &str) -> PreparedGraphSet {
        PreparedGraphSet::from(
            PreparedGraphText::prepare(text, |kind, name: &str| {
                (kind == GraphSymbolKind::Property && name == "p")
                    .then_some(GraphSymbol::Property(PropertyKeyId(1)))
            })
            .unwrap()
            .bind_parameters(&GqlParameters::new())
            .unwrap(),
        )
    }

    #[test]
    fn fixed_edge_projection_pulls_preserve_the_existing_vertex_contract() {
        let prepare = |text: &str| {
            crate::PreparedGraphSetText::prepare(text, |kind, name: &str| match (kind, name) {
                (GraphSymbolKind::Relation, "R") => {
                    Some(GraphSymbol::Relation(fgdb_delta_types::RelationId(1)))
                }
                (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(PropertyKeyId(1))),
                _ => None,
            })
            .unwrap()
            .bind_parameters(&GqlParameters::new())
            .unwrap()
        };
        for (left, right) in [("-", "->"), ("<-", "-"), ("-", "-")] {
            for suffix in [
                "r.p + 1 AS cost",
                "[(b)-[s:R]->(c) | c.p] AS neighbors, [(b)-[s:R]->(c) | s.p] AS weights",
            ] {
                for page in ["", " SKIP 1 LIMIT 2", " LIMIT 0"] {
                    let text =
                        format!("MATCH (a){left}[r:R]{right}(b) RETURN r,a,b,{suffix}{page}");
                    let query = prepare(&text);
                    let frozen = query.canonical_bytes();
                    let pull = query.edge_row_pull().expect(&text);
                    assert!(query.row_pull().is_none(), "{text}");
                    assert!(query.ordered_row_pull().is_none(), "{text}");
                    assert!(
                        crate::edge_stream::EdgeScanPlan::compile(pull.pattern().plan()).is_ok()
                    );
                    assert_eq!(query.canonical_bytes(), frozen);
                }
            }
        }
        for text in [
            "MATCH (a)-[r:R]->(b) RETURN a,r,b,r.p + 1 AS cost",
            "MATCH (a)-[r:R]-(b) RETURN r,r.p + 1 AS cost",
            "MATCH (a)-[r:R]->(b) RETURN DISTINCT r,a,b,r.p + 1 AS cost",
            "MATCH (a)-[r:R]->(b) RETURN r,a,b,r.p + 1 AS cost ORDER BY r DESC",
            "MATCH (a)-[r:R]->(b) RETURN r,a,b,rand() AS draw",
        ] {
            assert!(prepare(text).edge_row_pull().is_none(), "{text}");
        }
    }

    #[test]
    fn explicit_identity_order_pulls_native_computed_values_and_keeps_complete_keys() {
        let prepare = |text: &str| {
            crate::PreparedGraphSetText::prepare(text, |kind, name: &str| match (kind, name) {
                (GraphSymbolKind::Relation, "R") => {
                    Some(GraphSymbol::Relation(fgdb_delta_types::RelationId(1)))
                }
                (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(PropertyKeyId(1))),
                _ => None,
            })
            .unwrap()
            .bind_parameters(&GqlParameters::new())
            .unwrap()
        };
        for text in [
            "MATCH (n) RETURN n AS id,n.p+1 AS value ORDER BY id",
            "MATCH (n) RETURN n AS id,[n.p, n.p+1] AS values ORDER BY id NULLS FIRST",
            "MATCH (a)-[r:R]->(b) RETURN r AS id,r.p+1 AS cost ORDER BY id",
            "MATCH (a)-[r:R]-(b) RETURN r AS id,a AS origin,r.p+1 AS cost ORDER BY id,origin",
            "MATCH (a)-[r:R]->(b)-[s:R]->(c) RETURN r AS id,s AS next_id,r.p+s.p AS cost ORDER BY id,next_id",
        ] {
            for page in ["", " SKIP 1 LIMIT 2", " LIMIT 0"] {
                let statement = format!("{text}{page}");
                let query = prepare(&statement);
                let canonical = query.canonical_bytes();
                let pull = query
                    .vertex_graph_row_pull()
                    .or_else(|| query.edge_row_pull())
                    .expect(&statement);
                assert_eq!(query.canonical_bytes(), canonical);
                assert_eq!(pull.selects_row(0), page.is_empty());
                if page == " SKIP 1 LIMIT 2" {
                    assert!(pull.selects_row(1));
                    assert!(pull.selects_row(2));
                    assert!(!pull.selects_row(3));
                }
            }
        }
        for text in [
            "MATCH (n) RETURN n AS id,n.p+1 AS value ORDER BY id DESC",
            "MATCH (n) RETURN n AS id,n.p+1 AS value ORDER BY value,id",
            "MATCH (n) RETURN DISTINCT n AS id,n.p+1 AS value ORDER BY id",
            "MATCH (n) RETURN n.p+1 AS value",
            "MATCH (a)-[r:R]-(b) RETURN r AS id,a AS origin,r.p+1 AS cost ORDER BY id",
            "MATCH (a)-[r:R]-(b) RETURN r AS id,a AS origin,r.p+1 AS cost ORDER BY origin,id",
            "MATCH (a)-[r:R]->(b)-[s:R]->(c) RETURN r AS id,s AS next_id,r.p+s.p AS cost ORDER BY id",
        ] {
            let query = prepare(text);
            assert!(query.vertex_graph_row_pull().is_none(), "{text}");
            assert!(query.edge_row_pull().is_none(), "{text}");
        }
    }

    #[test]
    fn computed_map_text_retains_a_private_identity_order_without_exposing_its_key() {
        let query = crate::PreparedGraphSetText::prepare(
            "MATCH (n) RETURN {node:n,value:n.p+1} AS doc ORDER BY n SKIP 1 LIMIT 2",
            |kind, name: &str| {
                (kind == GraphSymbolKind::Property && name == "p")
                    .then_some(GraphSymbol::Property(PropertyKeyId(1)))
            },
        )
        .unwrap()
        .bind_parameters(&GqlParameters::new())
        .unwrap();
        let canonical = query.canonical_bytes();
        let pull = query.vertex_graph_row_pull().unwrap();
        let row = GraphValueRow::from_owned_values(vec![
            GraphValue::Vertex(VId(7)),
            GraphValue::Scalar(CanonicalScalar::Int(2)),
        ]);
        let projected = pull
            .project(
                &row,
                1,
                &mut |_| Ok::<_, &'static str>(()),
                |_, _| "expression",
            )
            .unwrap();
        assert_eq!(query.columns(), &["doc"]);
        assert_eq!(
            projected.values(),
            &[GraphValue::map(vec![
                ("node".into(), GraphValue::Vertex(VId(7))),
                ("value".into(), GraphValue::Scalar(CanonicalScalar::Int(3))),
            ])
            .unwrap()]
        );
        assert!(!pull.selects_row(0));
        assert!(pull.selects_row(1));
        assert!(pull.selects_row(2));
        assert!(!pull.selects_row(3));
        assert_eq!(query.canonical_bytes(), canonical);
    }

    fn hidden_identity_projection(extra_key: Option<GraphSetValue>) -> PreparedGraphSet {
        let mut projection = vec![
            GraphSetProjection::new(
                "values",
                GraphSetValue::List(vec![GraphSetValue::Column(1)]),
            ),
            GraphSetProjection::new("private_identity", GraphSetValue::Column(0)),
        ];
        if let Some(value) = extra_key {
            projection.push(GraphSetProjection::new("private_expression", value));
        }
        let expression = input("MATCH (n) RETURN ALL n AS id,n.p AS p")
            .project(projection, GraphSetQuantifier::All)
            .unwrap();
        // Exactly the native page lowering: a column-only evaluation copy,
        // then ORDER BY and its page, then visible-prefix output removal.
        let copy = expression
            .columns()
            .iter()
            .enumerate()
            .map(|(index, name)| {
                GraphSetProjection::new(name.clone(), GraphSetValue::Column(index))
            })
            .collect();
        let ordered = expression
            .project(copy, GraphSetQuantifier::All)
            .unwrap()
            .with_order_by(&[GraphValueOrder::ascending(1)])
            .unwrap()
            .with_page(1, Some(1));
        ordered
            .project_ordered_output(vec![GraphSetProjection::new(
                "values",
                GraphSetValue::Column(0),
            )])
            .unwrap()
    }

    #[test]
    fn private_identity_keys_do_not_escape_or_deduplicate_computed_results() {
        let query = hidden_identity_projection(None);
        let canonical = query.canonical_bytes();
        let pull = query.vertex_graph_row_pull().unwrap();
        assert_eq!(query.columns(), &["values"]);
        let mut complete = Vec::new();
        let mut selected = Vec::new();
        for (ordinal, (id, value)) in [(1, 7), (2, 7), (3, -4)].into_iter().enumerate() {
            let row = GraphValueRow::from_owned_values(vec![
                GraphValue::Vertex(VId(id)),
                GraphValue::Scalar(CanonicalScalar::Int(value)),
            ]);
            let projected = pull
                .project(
                    &row,
                    ordinal as u64,
                    &mut |_| Ok::<_, &'static str>(()),
                    |_, _| "expression",
                )
                .unwrap();
            assert_eq!(projected.values().len(), 1);
            if pull.selects_row(ordinal as u64) {
                selected.push(projected.clone());
            }
            complete.push(projected);
        }
        let value = |number| {
            GraphValueRow::from_owned_values(vec![GraphValue::List(
                vec![GraphValue::Scalar(CanonicalScalar::Int(number))].into_boxed_slice(),
            )])
        };
        assert_eq!(complete, [value(7), value(7), value(-4)]);
        assert_eq!(selected, [value(7)]);
        assert_eq!(query.canonical_bytes(), canonical);
    }

    #[test]
    fn private_expressions_are_metered_and_cannot_hide_errors_outside_the_page() {
        let division = crate::GraphIntegerExpression::prepare_scalar(&[
            crate::GraphIntegerOp::Literal(Some(10)),
            crate::GraphIntegerOp::ScalarColumn(1),
            crate::GraphIntegerOp::Binary(crate::GraphIntegerBinary::Divide),
        ])
        .unwrap();
        let query = hidden_identity_projection(Some(GraphSetValue::Integer(division)));
        let pull = query.vertex_graph_row_pull().unwrap();
        let row = |value| {
            GraphValueRow::from_owned_values(vec![
                GraphValue::Vertex(VId(7)),
                GraphValue::Scalar(CanonicalScalar::Int(value)),
            ])
        };
        // Both an earlier skipped row and the suffix after the selected page
        // retain the private expression's exact failure.
        for ordinal in [0, 2] {
            assert!(!pull.selects_row(ordinal));
            assert!(matches!(
                pull.project(
                    &row(0),
                    ordinal,
                    &mut |_| Ok::<_, crate::GraphIntegerError>(()),
                    |_, error| error,
                ),
                Err(error) if error.kind == crate::GraphIntegerErrorKind::DivisionByZero
            ));
        }
        let mut events = 0;
        pull.project(
            &row(2),
            1,
            &mut |_| {
                events += 1;
                Ok::<_, &'static str>(())
            },
            |_, _| "expression",
        )
        .unwrap();
        assert!(events > 0);
        for stop in 1..=events {
            let mut visited = 0;
            assert_eq!(
                pull.project(
                    &row(2),
                    1,
                    &mut |_| {
                        visited += 1;
                        if visited == stop {
                            Err("stopped")
                        } else {
                            Ok(())
                        }
                    },
                    |_, _| "expression",
                ),
                Err("stopped")
            );
            assert_eq!(visited, stop);
        }
    }

    #[test]
    fn ordered_graph_pulls_keep_source_order_and_defer_every_final_clause() {
        let prepare = |text: &str| {
            crate::PreparedGraphSetText::prepare(text, |kind, name: &str| match (kind, name) {
                (GraphSymbolKind::Relation, "R") => {
                    Some(GraphSymbol::Relation(fgdb_delta_types::RelationId(1)))
                }
                (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(PropertyKeyId(1))),
                _ => None,
            })
            .unwrap()
            .bind_parameters(&GqlParameters::new())
            .unwrap()
        };
        for (head, width, anchor) in [
            ("MATCH (a)", "size([a])", "a"),
            ("MATCH (a)-[r:R]->(b)", "size([r,a])", "b"),
            ("MATCH (a)<-[r:R]-(b)", "size([r,a])", "b"),
            ("MATCH (a)-[r:R]-(b)", "size([r,a])", "b"),
        ] {
            for distinct in [false, true] {
                for (page, offset, count) in [
                    ("", 0, None),
                    (" SKIP 1 LIMIT 2", 1, Some(2)),
                    (" LIMIT 0", 0, Some(0)),
                ] {
                    let text = format!(
                        "{head} RETURN {}{width} AS width, [({anchor})-[s:R]->(c) | c.p] AS neighbors ORDER BY neighbors DESC{page}",
                        if distinct { "DISTINCT " } else { "" },
                    );
                    let query = prepare(&text);
                    let frozen = query.canonical_bytes();
                    let (pull, tail) = query.ordered_graph_row_pull().expect(&text);
                    assert!(query.ordered_row_pull().is_none(), "{text}");
                    assert_eq!(query.canonical_bytes(), frozen);
                    assert!(pull.selects_row(0));
                    assert!(pull.selects_row(u64::MAX));
                    assert_eq!((tail.offset(), tail.count()), (offset, count));
                    assert_eq!(tail.distinct(), distinct);
                    assert_eq!(tail.order(), &[GraphValueOrder::descending(1)]);
                    assert_eq!((tail.evaluation_width(), tail.visible_width()), (2, 2));
                    assert!(matches!(
                        pull.pattern().plan().operators().last(),
                        Some(crate::algebra::GlaOperator::Limit {
                            offset: 0,
                            count: None,
                        })
                    ));
                    // Edge joins retain an independent output-byte owner into
                    // spill encoding. Vertex-root collection intake remains
                    // outside that physical profile.
                    assert_eq!(
                        crate::spill_set::AsyncSpillSetPlan::compile(&query).is_ok(),
                        anchor == "b",
                        "{text}"
                    );
                }
            }
        }
    }

    #[test]
    fn ordered_graph_pulls_refuse_unproved_source_order_and_hidden_effects() {
        let source = input("MATCH (n) RETURN n AS id,n.p AS p");
        for child in [
            source.clone().with_page(0, Some(0)),
            source.clone().with_page(1, None),
            source.clone().nested().unwrap(),
            input("MATCH (n) RETURN n.p AS p,n AS id"),
        ] {
            let query = child
                .project(
                    vec![GraphSetProjection::new("first", GraphSetValue::Column(0))],
                    GraphSetQuantifier::All,
                )
                .unwrap()
                .with_page(0, Some(0));
            assert!(query.ordered_graph_row_pull().is_none());
        }
        for hidden in [
            GraphSetValue::Random { site: 0, scope: 0 },
            GraphSetValue::ElementMetadata {
                kind: crate::GraphElementMetadata::Properties,
                value: Box::new(GraphSetValue::Column(0)),
                catalog: None,
            },
        ] {
            let query = source
                .clone()
                .project(
                    vec![GraphSetProjection::new(
                        "hidden",
                        GraphSetValue::List(vec![GraphSetValue::Column(0), hidden]),
                    )],
                    GraphSetQuantifier::All,
                )
                .unwrap()
                .with_page(0, Some(0));
            assert!(query.ordered_graph_row_pull().is_none());
        }
    }

    #[test]
    fn fixed_edge_projection_pulls_inspect_unevaluated_effects() {
        let source = input("MATCH (a)-[r]->(b) RETURN r,a,b");
        for hidden in [
            GraphSetValue::Random { site: 0, scope: 0 },
            GraphSetValue::ElementMetadata {
                kind: GraphElementMetadata::Properties,
                value: Box::new(GraphSetValue::Column(1)),
                catalog: None,
            },
        ] {
            let query = source
                .clone()
                .project(
                    vec![
                        GraphSetProjection::new("r", GraphSetValue::Column(0)),
                        GraphSetProjection::new("a", GraphSetValue::Column(1)),
                        GraphSetProjection::new("b", GraphSetValue::Column(2)),
                        GraphSetProjection::new(
                            "hidden",
                            GraphSetValue::Case {
                                arms: vec![(
                                    GraphSetValue::Value(GraphValue::Scalar(
                                        CanonicalScalar::Bool(false),
                                    )),
                                    hidden,
                                )],
                                otherwise: None,
                            },
                        ),
                    ],
                    GraphSetQuantifier::All,
                )
                .unwrap();
            assert!(query.edge_row_pull().is_none());
        }
    }

    #[test]
    fn relational_sort_tails_pin_quantifiers_windows_and_canonical_null_order() {
        use crate::scan_stream::ScanSortTail;
        for quantifier in [GraphSetQuantifier::All, GraphSetQuantifier::Distinct] {
            for width in [1, crate::algebra::MAX_PATTERN_VERTICES] {
                for (offset, count) in [(0, None), (0, Some(0)), (u64::MAX, Some(1))] {
                    let tail =
                        ScanSortTail::for_relation(width, Vec::new(), quantifier, offset, count)
                            .unwrap();
                    let expected: Vec<_> = (0..width)
                        .map(|column| GraphValueOrder::ascending(column).with_nulls_first(true))
                        .collect();
                    assert_eq!(tail.order(), expected);
                    assert_eq!(
                        (tail.evaluation_width(), tail.visible_width()),
                        (width, width)
                    );
                    assert_eq!(tail.distinct(), quantifier == GraphSetQuantifier::Distinct);
                    assert_eq!((tail.offset(), tail.count()), (offset, count));
                }
            }
            let keys = vec![
                GraphValueOrder::descending(1),
                GraphValueOrder::ascending(0),
            ];
            let tail = ScanSortTail::for_relation(2, keys.clone(), quantifier, 1, Some(3)).unwrap();
            assert_eq!(tail.order(), keys);
            for (width, keys) in [
                (0, Vec::new()),
                (crate::algebra::MAX_PATTERN_VERTICES + 1, Vec::new()),
                (2, vec![GraphValueOrder::ascending(2)]),
                (2, vec![GraphValueOrder::ascending(0); 2]),
            ] {
                assert!(ScanSortTail::for_relation(width, keys, quantifier, 0, Some(0)).is_none());
            }
        }
    }

    #[test]
    fn distinct_pull_keeps_every_projected_occurrence_for_the_existing_sorter() {
        let source = input("MATCH (n) RETURN n AS id,n.p AS p");
        let source_bytes = source.incremental_pattern().unwrap().canonical_bytes();
        for quantifier in [GraphSetQuantifier::All, GraphSetQuantifier::Distinct] {
            let query = source
                .clone()
                .project(
                    vec![
                        GraphSetProjection::new("p", GraphSetValue::Column(1)),
                        GraphSetProjection::new(
                            "marker",
                            GraphSetValue::Value(GraphValue::Scalar(CanonicalScalar::Null)),
                        ),
                    ],
                    quantifier,
                )
                .unwrap()
                .with_page(1, Some(2));
            let frozen = query.canonical_bytes();
            let (pull, tail) = query.ordered_row_pull().unwrap();
            assert_eq!(query.canonical_bytes(), frozen);
            assert_eq!(pull.pattern().canonical_bytes(), source_bytes);
            assert_eq!(tail.distinct(), quantifier == GraphSetQuantifier::Distinct);
            assert_eq!((tail.offset(), tail.count()), (1, Some(2)));
            let mut events = 0;
            let mut projected = Vec::new();
            for (ordinal, value) in [9, -4, 9].into_iter().enumerate() {
                let row = GraphValueRow::from_owned_values(vec![
                    GraphValue::Vertex(VId(ordinal as u128 + 1)),
                    GraphValue::Scalar(CanonicalScalar::Int(value)),
                ]);
                projected.push(
                    pull.project(
                        &row,
                        ordinal as u64,
                        &mut |_| {
                            events += 1;
                            Ok::<_, ()>(())
                        },
                        |_, _| (),
                    )
                    .unwrap(),
                );
            }
            assert!(events > 0);
            assert_eq!(projected.len(), 3);
            assert_eq!(projected[0], projected[2]);
            assert_eq!(
                projected[1].values(),
                &[
                    GraphValue::Scalar(CanonicalScalar::Int(-4)),
                    GraphValue::Scalar(CanonicalScalar::Null),
                ]
            );
        }
    }

    #[test]
    fn bound_temporal_projections_pull_through_the_native_vm_without_element_reads() {
        let instant = fgdb_types::CanonicalTimestamp::offset_only(123_000_000_000, 0).unwrap();
        let arguments = GqlParameters::new()
            .with_statement_time(instant.clone())
            .unwrap();
        let query = crate::PreparedGraphSetText::prepare(
            "MATCH (n) RETURN n AS vertex, datetime() AS t, datetime() AS repeated",
            |_: GraphSymbolKind, _: &str| None,
        )
        .unwrap()
        .bind_parameters(&arguments)
        .unwrap();
        let pull = query.row_pull().unwrap();
        let row = GraphValueRow::from_owned_values(vec![GraphValue::Vertex(VId(7))]);
        let projected = pull
            .project(
                &row,
                0,
                &mut |_| Ok::<_, &'static str>(()),
                |_, _| "expression",
            )
            .unwrap();
        assert_eq!(
            projected.values(),
            &[
                GraphValue::Vertex(VId(7)),
                GraphValue::Scalar(CanonicalScalar::Timestamp(instant.clone())),
                GraphValue::Scalar(CanonicalScalar::Timestamp(instant)),
            ]
        );
        assert_eq!(
            pull.project(&row, 0, &mut |_| Err("stopped"), |_, _| "expression"),
            Err("stopped")
        );
        let requires_element = input("MATCH (n) RETURN n AS id")
            .project(
                vec![
                    GraphSetProjection::new("id", GraphSetValue::Column(0)),
                    GraphSetProjection::new(
                        "t",
                        GraphSetValue::Temporal {
                            function: crate::GraphTemporalFunction::DateTime,
                            argument: Box::new(GraphSetValue::ElementMetadata {
                                kind: crate::GraphElementMetadata::Properties,
                                value: Box::new(GraphSetValue::Column(0)),
                                catalog: None,
                            }),
                            zones: None,
                        },
                    ),
                ],
                GraphSetQuantifier::All,
            )
            .unwrap();
        assert!(requires_element.row_pull().is_none());
        assert!(requires_element.ordered_row_pull().is_none());
    }

    #[test]
    fn distinct_sort_admission_never_widens_unordered_or_unproved_source_profiles() {
        let source = input("MATCH (n) RETURN n AS id,n.p AS p");
        for quantifier in [GraphSetQuantifier::All, GraphSetQuantifier::Distinct] {
            let identity = source
                .clone()
                .project(
                    vec![GraphSetProjection::new("id", GraphSetValue::Column(0))],
                    quantifier,
                )
                .unwrap();
            assert_eq!(
                identity.row_pull().is_some(),
                quantifier == GraphSetQuantifier::All
            );
            assert!(identity.ordered_row_pull().is_some());
            for child in [
                source.clone().with_page(0, Some(0)),
                source.clone().with_page(1, None),
                source.clone().nested().unwrap(),
                input("MATCH (n) RETURN n.p AS p,n AS id"),
            ] {
                let query = child
                    .project(
                        vec![GraphSetProjection::new("first", GraphSetValue::Column(0))],
                        quantifier,
                    )
                    .unwrap()
                    .with_page(0, Some(0));
                assert!(query.ordered_row_pull().is_none());
            }
        }
    }
}

#[cfg(test)]
mod column_domain_tests {
    use super::GraphSetColumnType;
    use crate::algebra::GraphValue;
    use fgdb_types::{CanonicalScalar, EId, VId};

    /// fgdb-kr8j1: a property column is Stored. It admits a scalar or a stored
    /// List or Map, nested ones included, and refuses a graph element at any
    /// depth. Scalar keeps its exact shape, so a spilled or copied Scalar
    /// column still refuses a collection.
    #[test]
    fn a_stored_column_admits_stored_collections_and_never_an_element() {
        let int = |value| GraphValue::Scalar(CanonicalScalar::Int(value));
        let list = |values: Vec<GraphValue>| GraphValue::List(values.into_boxed_slice());
        let map = |entries: Vec<(&str, GraphValue)>| {
            GraphValue::map(
                entries
                    .into_iter()
                    .map(|(key, value)| (key.into(), value))
                    .collect(),
            )
            .unwrap()
        };
        let stored = [
            int(1),
            list(vec![]),
            list(vec![int(1), list(vec![int(2)])]),
            map(vec![("a", int(1)), ("b", list(vec![int(2)]))]),
        ];
        for value in &stored {
            assert!(GraphSetColumnType::Stored.accepts(value), "{value:?}");
        }
        for element in [
            GraphValue::Vertex(VId(1)),
            GraphValue::Edge(EId(1)),
            list(vec![GraphValue::Vertex(VId(1))]),
            list(vec![list(vec![GraphValue::Edge(EId(1))])]),
            map(vec![("a", GraphValue::Vertex(VId(1)))]),
        ] {
            assert!(!GraphSetColumnType::Stored.accepts(&element), "{element:?}");
        }
        assert!(GraphSetColumnType::Scalar.accepts(&stored[0]));
        for collection in &stored[1..] {
            assert!(
                !GraphSetColumnType::Scalar.accepts(collection),
                "{collection:?}"
            );
        }
        assert!(!GraphSetColumnType::Vertex.accepts(&list(vec![])));
        assert!(!GraphSetColumnType::List.accepts(&int(1)));
    }

    /// A set operand pairing keeps Scalar strict, widens Scalar with Stored
    /// to Stored, and Stored with List to Any. Elements never pair with it.
    #[test]
    fn set_operands_widen_a_stored_column_only_to_a_domain_holding_both() {
        use GraphSetColumnType as T;
        for (left, right, common) in [
            (T::Scalar, T::Scalar, Some(T::Scalar)),
            (T::Scalar, T::Stored, Some(T::Stored)),
            (T::Stored, T::Scalar, Some(T::Stored)),
            (T::Stored, T::Stored, Some(T::Stored)),
            (T::Stored, T::List, Some(T::Any)),
            (T::List, T::Stored, Some(T::Any)),
            (T::Stored, T::Any, Some(T::Any)),
            (T::Scalar, T::List, None),
            (T::Stored, T::Vertex, None),
            (T::Edge, T::Stored, None),
        ] {
            assert_eq!(left.common_set_domain(right), common, "{left:?} {right:?}");
        }
        assert!(T::Stored.is_scalar_like() && T::Scalar.is_scalar_like());
        assert!(!T::Any.is_scalar_like() && !T::List.is_scalar_like());
        assert_ne!(T::Stored.tag(), T::Scalar.tag());
    }
}
