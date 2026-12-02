//! Bounded, parameterized `UNWIND $rows AS row` graph-write batches.
//!
//! This adapter lowers a single MERGE or MATCH mutation to the existing native
//! write compiler, then binds every input row before returning ONE ordinary
//! atomic program. It does not execute source text or interpolate row values.
//! Native UNWIND CREATE/INSERT and CREATE RETURN keep their existing compiler.
//!
//! The admitted source is a nonempty list of native values. A bare alias binds
//! a scalar; static selectors traverse maps/lists (missing fields yield null).
//! An `IN` operand may select a list of scalar values from each row. Other
//! selected operands must be scalar and have one exact non-null
//! kind per column; no numeric coercion is introduced. Static nested map fields
//! and signed list indexes select scalar leaves without copying their containers.
//! Chained UNWIND clauses expand nested lists, retaining earlier aliases as
//! borrowed bindings. Each stage is bounded before any native program escapes.
//! The root may select a list from a parameter document using the same static
//! map keys and signed indexes as later sources, without copying that document.
//! Alias rebinding, dynamic indexes, multiple statements and empty batches refuse.
//!
//! Vertex, relationship or mixed SET/REMOVE batches that write their
//! MATCH's selection fields freeze selections against the entry overlay for
//! resolved constant assignments, then apply updates in input order.
//! Graph-reading RHS feedback remains unsupported. MERGE and admitted disjoint row
//! updates retain sequential visibility. Feedback involving multi-element
//! deletion still refuses typed.

mod controlled;
mod expansion;
mod offsets;
pub use controlled::{GraphUnwindBindError, GraphUnwindBindEvent, GraphUnwindInputAdmission};
pub(crate) use expansion::UnwindSource;
pub(crate) use offsets::{UnwindSourceOffset, original_offset_in, restore_script_error};

use crate::algebra::GraphValue;
use crate::{
    BoundGraphWriteScriptBatch, GqlParameterError, GqlParameterType, GqlParameters, GraphSymbol,
    GraphSymbolKind, GraphWriteScriptBatchError, GraphWriteScriptError, PreparedGraphWriteScript,
};
use fgdb_delta_types::RelationId;
use fgdb_types::CanonicalScalar;

/// A cap on the SUM of expanded argument transcripts, including repeated global
/// arguments. It is not an execution quota, allocator-byte bound or storage cap.
pub const MAX_UNWIND_BOUND_PARAMETER_BYTES: usize =
    crate::parameters::MAX_GQL_PARAMETER_TRANSCRIPT_BYTES;

/// Definition bound on a row-field path, including its first map key. This is
/// independent of the caller's existing list/map value-depth admission limit.
pub const MAX_UNWIND_FIELD_STEPS: usize = 64;

/// Maximum UNWIND clauses, including the root parameter source. Each later
/// source is a static path from an earlier alias, not a graph read or a query.
pub const MAX_UNWIND_SOURCES: usize = 8;

/// The next two-letter native parameter name not already in `reserved`.
/// Parsing names row fields with it; binding names a row map's key fields.
pub(crate) fn fresh_parameter(
    reserved: &mut std::collections::BTreeSet<String>,
    cursor: &mut usize,
) -> Option<String> {
    const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    while *cursor < LETTERS.len() * LETTERS.len() {
        let index = *cursor;
        *cursor += 1;
        let name = String::from_utf8(vec![
            LETTERS[index / LETTERS.len()],
            LETTERS[index % LETTERS.len()],
        ])
        .expect("ASCII parameter name");
        if reserved.insert(name.clone()) {
            return Some(name);
        }
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphUnwindRowError {
    ExpectedMap,
    ExpectedMapField,
    ExpectedListField,
    ExpectedScalarField,
    IncompatibleFieldTypes,
    /// A row map assigned with `+=` names a different key set than row 0's.
    /// One native template serves every row, and a missing key would assign
    /// NULL where `+=` leaves the field unchanged.
    MapKeysDiffer,
    /// A row map key the native lexer cannot represent as a delimited name.
    UnsupportedMapKey,
}

/// Errors contain coordinates and typed causes, never source text or row values.
#[derive(Debug)]
pub enum GraphUnwindWriteError {
    Syntax(GraphWriteScriptError),
    /// The named UNWIND source is missing, or a bare source is not a list parameter.
    SourceParameter,
    /// Supplied names must be exactly the names referenced by the original text.
    ArgumentNames,
    /// The ordinary atomic batch executor currently requires a nonempty batch.
    Empty,
    TooManyRows {
        limit: usize,
        observed: usize,
    },
    /// A multirow MATCH mutation could change a later input row's selection.
    /// Its shape is outside the closed frozen field-update profiles, so
    /// sequential execution would be a different query. It refuses before binding.
    RowFeedsLaterMatch {
        statement: usize,
    },
    /// A source failed before scalar binding. `row` addresses the selected root
    /// list; `clause` is zero-based. Root selection failures use row/clause zero.
    Expansion {
        row: usize,
        clause: usize,
        offset: usize,
        kind: GraphUnwindRowError,
    },
    /// A scalar field failed in the flattened, deterministic argument sequence.
    Row {
        row: usize,
        offset: usize,
        kind: GraphUnwindRowError,
    },
    Parameter {
        row: usize,
        source: GqlParameterError,
    },
    ExpandedParametersTooLarge {
        limit: usize,
        observed: u128,
    },
    Definition(GraphWriteScriptError),
    Binding(GraphWriteScriptBatchError),
}

impl core::fmt::Display for GraphUnwindWriteError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Syntax(source) | Self::Definition(source) => source.fmt(f),
            Self::SourceParameter => f.write_str("UNWIND requires its named list parameter"),
            Self::ArgumentNames => f.write_str("UNWIND argument names do not match its definition"),
            Self::Empty => {
                f.write_str("UNWIND write batch requires at least one expanded input row")
            }
            Self::TooManyRows { limit, observed } => {
                write!(f, "UNWIND write batch has {observed} rows; limit {limit}")
            }
            Self::RowFeedsLaterMatch { statement } => write!(
                f,
                "UNWIND statement {statement} requires a frozen MATCH across its input rows"
            ),
            Self::Row { row, offset, kind } => {
                write!(f, "UNWIND input row {row} at byte {offset}: {kind:?}")
            }
            Self::Expansion {
                row,
                clause,
                offset,
                kind,
            } => write!(
                f,
                "UNWIND root row {row}, clause {clause} at byte {offset}: {kind:?}"
            ),
            Self::Parameter { row, source } => {
                write!(f, "UNWIND input row {row}: {source}")
            }
            Self::ExpandedParametersTooLarge { limit, observed } => write!(
                f,
                "UNWIND expanded argument transcripts use {observed} bytes; limit {limit}"
            ),
            Self::Binding(source) => source.fmt(f),
        }
    }
}
impl core::error::Error for GraphUnwindWriteError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Syntax(source) | Self::Definition(source) => Some(source),
            Self::Parameter { source, .. } => Some(source),
            Self::Binding(source) => Some(source),
            _ => None,
        }
    }
}

/// Admission failures are distinct from execution or publication failures.
/// An execution error keeps the batch's input coordinates and the original
/// commit outcome; this wrapper does not imply that a failed publish rolled back.
#[derive(Debug)]
pub enum GraphUnwindWriteExecutionError<E, A, C> {
    /// The complete input was refused before entering the program executor.
    Binding(GraphUnwindWriteError),
    /// The ordinary batch executor's error, without a partial success receipt.
    Execution(crate::GraphWriteScriptExecutionError<E, A, C>),
}

impl<E: core::fmt::Display, A: core::fmt::Display, C: core::fmt::Display> core::fmt::Display
    for GraphUnwindWriteExecutionError<E, A, C>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Binding(source) => source.fmt(f),
            Self::Execution(source) => source.fmt(f),
        }
    }
}

impl<
    E: core::error::Error + 'static,
    A: core::error::Error + 'static,
    C: core::error::Error + 'static,
> core::error::Error for GraphUnwindWriteExecutionError<E, A, C>
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Binding(source) => Some(source),
            Self::Execution(source) => Some(source),
        }
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum UnwindFieldAccess {
    Key(String),
    Index(i64),
}

#[derive(Clone)]
pub(crate) struct UnwindField {
    pub(crate) source: usize,
    pub(crate) path: Box<[UnwindFieldAccess]>,
    pub(crate) parameter: String,
    pub(crate) offset: usize,
    /// Parameter offsets when every use is a whole-map SET operand.
    pub(crate) map_sites: Option<Vec<usize>>,
    /// Every occurrence is the right operand of IN, so a list may bind here.
    pub(crate) membership_operand: bool,
}

/// A parameter-only source's static container contract. The parameter may be
/// NULL; a non-NULL value must have this container type before its selectors
/// can reach the list. Repeated uses of one name remain separate occurrences.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GraphUnwindSourceParameter<'a> {
    pub name: &'a str,
    pub parameter_type: GqlParameterType,
    pub offset: usize,
}

/// Closed native-owner profiles for a reusable, bounded UNWIND source.
/// The lexical candidate and the bound typed program must name the same
/// profile. Neither one supplies authorization or an execution allowance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphUnwindMergeProfile {
    /// A single vertex MERGE over parameter-only rows.
    SourceVertex,
    /// A single relationship MERGE between already matched vertices. Its
    /// input reads no relationships and its actions change only the edge, so
    /// an earlier occurrence cannot change a later endpoint selection.
    MatchedVertices,
}

/// Lexically admitted UNWIND text. Parsing uses the native lexer. Binding also
/// runs the native write compiler: this object alone is not a validated query,
/// an authorization grant, or an executable program.
///
/// `parse_if_supported` leaves existing native CREATE/INSERT forms alone. The
/// explicit `parse` entrypoint refuses non-target forms. Bind with a relation
/// coordinate and the same symbol resolver used for ordinary write scripts.
#[derive(Clone)]
pub struct GraphUnwindWriteText {
    pub(crate) original: String,
    pub(crate) lowered: String,
    pub(crate) source_offsets: Box<[UnwindSourceOffset]>,
    pub(crate) source_parameter: String,
    pub(crate) source_path: Box<[UnwindFieldAccess]>,
    pub(crate) source_offset: usize,
    pub(crate) sources: Box<[UnwindSource]>,
    pub(crate) external_parameters: Box<[String]>,
    pub(crate) fields: Box<[UnwindField]>,
    pub(crate) prepared_merge_profile: Option<GraphUnwindMergeProfile>,
}
impl core::fmt::Debug for GraphUnwindWriteText {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GraphUnwindWriteText")
            .field("sources", &(self.sources.len() + 1))
            .field("fields", &self.fields.len())
            .field("parameters", &(self.external_parameters.len() + 1))
            .field("definition", &"[REDACTED]")
            .finish()
    }
}

impl GraphUnwindWriteText {
    #[must_use]
    pub fn text(&self) -> &str {
        &self.original
    }

    /// The source prefix and write framing identify a candidate native MERGE
    /// owner. This is a routing fact, not definition admission: the compiler
    /// must still validate the complete statement, and the bound typed chain
    /// must prove the same profile before a host executes it.
    #[must_use]
    pub fn prepared_merge_profile(&self) -> Option<GraphUnwindMergeProfile> {
        self.prepared_merge_profile
    }

    /// Static metadata for the root and independent parameter sources, in
    /// clause order. A NULL representative can therefore declare its actual
    /// List/Map source contract without inventing an input occurrence. A host
    /// must preserve all uses when a name occurs in more than one source.
    pub fn source_parameters(&self) -> impl Iterator<Item = GraphUnwindSourceParameter<'_>> {
        let source_type = |path: &[UnwindFieldAccess]| match path.first() {
            Some(UnwindFieldAccess::Key(_)) => GqlParameterType::Map,
            None | Some(UnwindFieldAccess::Index(_)) => GqlParameterType::List,
        };
        core::iter::once(GraphUnwindSourceParameter {
            name: &self.source_parameter,
            parameter_type: source_type(&self.source_path),
            offset: self.source_offset,
        })
        .chain(self.sources.iter().filter_map(move |source| {
            source
                .parameter
                .as_deref()
                .map(|name| GraphUnwindSourceParameter {
                    name,
                    parameter_type: source_type(&source.path),
                    offset: source.offset,
                })
        }))
    }

    /// Admit at most 64 rows at each UNWIND boundary and bind the final rows
    /// into one native atomic write program.
    pub fn bind(
        &self,
        arguments: &GqlParameters,
        relation: RelationId,
        resolve: impl FnMut(GraphSymbolKind, &str) -> Option<GraphSymbol>,
    ) -> Result<BoundGraphWriteScriptBatch, GraphUnwindWriteError> {
        self.bind_with_limit(
            arguments,
            relation,
            crate::MAX_GRAPH_MUTATION_STATEMENTS,
            resolve,
        )
    }

    /// Bind a finite batch without per-row transactions, quota refreshes or
    /// retries. Row-count, shape, column-type and expanded-transcript admission
    /// all precede catalog resolution. Every row binds before a program escapes.
    ///
    /// Null does not fix a column's kind: a later non-null value does. An absent
    /// map key or out-of-range signed list index remains null, including through
    /// later selectors. Negative indexes count from the end. A non-null value
    /// of the wrong container kind or a non-scalar final leaf refuses before
    /// catalog resolution. Containers and unselected siblings are never cloned.
    /// Global parameters retain their exact original types. The cap is clamped
    /// to the ordinary batch executor's 65,536-statement hard ceiling.
    /// It applies independently at EVERY UNWIND boundary, so a later empty
    /// list cannot conceal an unbounded intermediate expansion. Missing/null
    /// sources and empty lists produce no child bindings; a list's null item
    /// does produce a binding. Scalar, map and list items retain their earlier
    /// aliases. A direct IN operand can bind a per-row list of scalars. If a
    /// column has list type, each occurrence must supply a list, including an
    /// empty list or a list containing NULL. Other mutation operands are scalar;
    /// an alias used as another UNWIND source must resolve to a list or null.
    /// A list-valued alias can be expanded directly or indexed with a static
    /// signed index. No collection is coerced to a stored scalar property.
    /// This program-only binder retains the explicit Empty refusal. Public
    /// text writers route empty sources through the native row-chain compiler,
    /// preserving the original write definition and its authorization checks.
    ///
    /// Original UTF-8 diagnostics and batch locations survive lowering, even
    /// when a one-byte alias needs a longer generated parameter token. Native
    /// definition size limits still apply to the lowered statement. Execution
    /// uses the ordinary program executor and its existing
    /// rollback, authorization, cancellation, allocation and commit semantics.
    /// Homogeneous vertex or relationship updates that write their own MATCH's
    /// selection fields freeze all row selections against the entry overlay,
    /// then stage resolved constant assignments in input order. Feedback with
    /// graph-reading RHS values, mixed targets, or deletion whose MATCH depends
    /// on edges or another vertex binding still refuses.
    /// Disjoint updates, simple single-vertex deletion and MERGE retain
    /// sequential program semantics.
    pub fn bind_with_limit(
        &self,
        arguments: &GqlParameters,
        relation: RelationId,
        max_rows: usize,
        resolve: impl FnMut(GraphSymbolKind, &str) -> Option<GraphSymbol>,
    ) -> Result<BoundGraphWriteScriptBatch, GraphUnwindWriteError> {
        self.bind_with_limit_resolver(arguments, relation, max_rows, resolve)
    }

    /// As [`Self::bind_with_limit`], with a host resolver whose pinned tzdb
    /// the batch's statements use (fgdb-txbg9).
    pub fn bind_with_limit_resolver(
        &self,
        arguments: &GqlParameters,
        relation: RelationId,
        max_rows: usize,
        resolve: impl crate::GraphSymbolResolver,
    ) -> Result<BoundGraphWriteScriptBatch, GraphUnwindWriteError> {
        self.bind_with_limit_controlled_resolver(arguments, relation, max_rows, resolve, |_| {
            Ok::<(), core::convert::Infallible>(())
        })
        .map_err(|error| match error {
            GraphUnwindBindError::Binding(error) => error,
            GraphUnwindBindError::Interrupted(never) => match never {},
        })
    }
}

fn scalar_field<'a, C>(
    row: &'a GraphValue,
    field: &UnwindField,
    row_index: usize,
    control: &mut impl FnMut(GraphUnwindBindEvent<'_>) -> Result<(), C>,
) -> Result<Option<&'a CanonicalScalar>, GraphUnwindBindError<C>> {
    let Some(current) = field_value(row, &field.path, field.offset, row_index, control)? else {
        return Ok(None);
    };
    match current {
        GraphValue::Scalar(value) => Ok(Some(value)),
        _ => Err(GraphUnwindWriteError::Row {
            row: row_index,
            offset: field.offset,
            kind: GraphUnwindRowError::ExpectedScalarField,
        }
        .into()),
    }
}

// One selector implementation for nested list sources and scalar leaves.
// It borrows containers and charges before the same bounded lookups as before.
fn field_value<'a, C>(
    row: &'a GraphValue,
    path: &[UnwindFieldAccess],
    offset: usize,
    row_index: usize,
    control: &mut impl FnMut(GraphUnwindBindEvent<'_>) -> Result<(), C>,
) -> Result<Option<&'a GraphValue>, GraphUnwindBindError<C>> {
    let refusal = |kind| GraphUnwindWriteError::Row {
        row: row_index,
        offset,
        kind,
    };
    let mut current = row;
    if path.is_empty() {
        // A direct scalar/list alias is a real operand lookup too. Admission
        // and expansion retain one cumulative control, including bare aliases.
        control(GraphUnwindBindEvent::Work(1)).map_err(GraphUnwindBindError::Interrupted)?;
    }
    for access in path {
        // Both the admission pass and expansion pass debit the SAME host
        // allowance before each bounded lookup. No container is materialized.
        control(GraphUnwindBindEvent::Work(1)).map_err(GraphUnwindBindError::Interrupted)?;
        if current.is_null() {
            return Ok(None);
        }
        current = match access {
            UnwindFieldAccess::Key(name) => {
                let Some((keys, values)) = current.as_map() else {
                    return Err(refusal(GraphUnwindRowError::ExpectedMapField).into());
                };
                let Ok(index) = keys.binary_search_by(|key| key.as_ref().cmp(name.as_str())) else {
                    return Ok(None);
                };
                &values[index]
            }
            UnwindFieldAccess::Index(index) => {
                let GraphValue::List(values) = current else {
                    return Err(refusal(GraphUnwindRowError::ExpectedListField).into());
                };
                // unsigned_abs handles i64::MIN; checked conversion/subtraction
                // also works on narrower hosts and never wraps an invalid index.
                let position = if *index < 0 {
                    usize::try_from(index.unsigned_abs())
                        .ok()
                        .and_then(|distance| values.len().checked_sub(distance))
                } else {
                    usize::try_from(*index).ok()
                };
                let Some(value) = position.and_then(|position| values.get(position)) else {
                    return Ok(None);
                };
                value
            }
        };
    }
    Ok(Some(current))
}

#[cfg(test)]
mod nested_tests;

#[cfg(test)]
mod scalar_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{GraphPatternTextErrorKind, GraphWriteScriptErrorKind};
    use fgdb_delta_types::{LabelId, PropertyKeyId};

    const QUERY: &str = "UNWIND $rows AS row MERGE (n:Entity {id:row.id}) SET n.name=row.name";

    fn resolve(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        match (kind, name) {
            (GraphSymbolKind::Label, "Entity") => Some(GraphSymbol::Label(LabelId(1))),
            (GraphSymbolKind::Property, "id") => Some(GraphSymbol::Property(PropertyKeyId(1))),
            (GraphSymbolKind::Property, "name") => Some(GraphSymbol::Property(PropertyKeyId(2))),
            (GraphSymbolKind::Property, "greeting") => {
                Some(GraphSymbol::Property(PropertyKeyId(3)))
            }
            _ => None,
        }
    }
    fn map(fields: &[(&str, CanonicalScalar)]) -> GraphValue {
        GraphValue::map(
            fields
                .iter()
                .map(|(name, value)| ((*name).into(), GraphValue::Scalar(value.clone())))
                .collect(),
        )
        .unwrap()
    }
    fn text(value: &str) -> CanonicalScalar {
        CanonicalScalar::ucs_basic_text(value).unwrap()
    }
    fn rows(values: Vec<GraphValue>) -> GqlParameters {
        GqlParameters::new().with_list("rows", values).unwrap()
    }

    #[test]
    fn empty_source_probe_preserves_null_occurrences_and_complete_statement_binding() {
        let empty = rows(vec![]);
        let null_source = GqlParameters::new()
            .with_scalar("rows", CanonicalScalar::Null)
            .unwrap();
        for arguments in [&empty, &null_source] {
            assert!(GraphUnwindWriteText::has_empty_input(QUERY, arguments, 64).unwrap());
            let declarations: Vec<_> = arguments.parameter_types().collect();
            let prepared =
                crate::PreparedGraphWriteChainText::prepare_statement_with_parameter_types(
                    QUERY,
                    RelationId(1),
                    &declarations,
                    resolve,
                )
                .unwrap();
            let bound = prepared.bind_parameters(arguments).unwrap();
            assert!(!bound.returns_rows());
            assert!(
                !bound.steps().is_empty(),
                "the write definition survives an empty source"
            );
            assert!(
                crate::PreparedGraphWriteChainText::prepare_statement_with_parameter_types(
                    "UNWIND $rows AS row MERGE (n:Missing {id:row.id})",
                    RelationId(1),
                    &declarations,
                    resolve,
                )
                .is_err()
            );
        }
        assert!(
            !GraphUnwindWriteText::has_empty_input(
                QUERY,
                &rows(vec![GraphValue::Scalar(CanonicalScalar::Null)]),
                64,
            )
            .unwrap()
        );
        assert!(matches!(
            GraphUnwindWriteText::has_empty_input(QUERY, &GqlParameters::new(), 64),
            Err(GraphUnwindWriteError::SourceParameter)
        ));
        assert!(matches!(
            GraphUnwindWriteText::has_empty_input(
                QUERY,
                &empty.with_int64("unused", 1).unwrap(),
                64,
            ),
            Err(GraphUnwindWriteError::ArgumentNames)
        ));
    }

    #[test]
    fn empty_source_probe_retains_nested_bounds_shapes_and_live_controls() {
        let text = "UNWIND $rows AS row UNWIND row.children AS child \
            MERGE (n:Entity {id:child.id})";
        let plan = GraphUnwindWriteText::parse(text).unwrap();
        let empty_children = GraphValue::map(vec![(
            "children".into(),
            GraphValue::List(vec![].into_boxed_slice()),
        )])
        .unwrap();
        let arguments = rows(vec![
            empty_children.clone(),
            GraphValue::map(vec![]).unwrap(),
        ]);
        assert!(GraphUnwindWriteText::has_empty_input(text, &arguments, 64).unwrap());
        assert!(matches!(
            GraphUnwindWriteText::has_empty_input(text, &arguments, 1),
            Err(GraphUnwindWriteError::TooManyRows {
                limit: 1,
                observed: 2
            })
        ));
        assert!(matches!(
            plan.input_is_empty_controlled(&arguments, 64, |_| Err(7_u8)),
            Err(GraphUnwindBindError::Interrupted(7))
        ));
        let malformed = rows(vec![
            empty_children,
            map(&[("children", CanonicalScalar::Int(1))]),
        ]);
        assert!(matches!(
            GraphUnwindWriteText::has_empty_input(text, &malformed, 64),
            Err(GraphUnwindWriteError::Expansion {
                kind: GraphUnwindRowError::ExpectedListField,
                ..
            })
        ));
        let independent = "UNWIND $rows AS row UNWIND $other AS child \
            MERGE (n:Entity {id:child.id})";
        let malformed = rows(vec![]).with_int64("other", 1).unwrap();
        assert!(matches!(
            GraphUnwindWriteText::has_empty_input(independent, &malformed, 64),
            Err(GraphUnwindWriteError::Expansion {
                kind: GraphUnwindRowError::ExpectedListField,
                ..
            })
        ));
    }

    #[test]
    fn binds_a_complete_map_batch_with_original_statement_coordinates() {
        let parsed = GraphUnwindWriteText::parse(QUERY).unwrap();
        let arguments = rows(vec![
            map(&[("id", CanonicalScalar::Int(1)), ("name", text("Ada"))]),
            map(&[("id", CanonicalScalar::Int(2)), ("name", text("Bob"))]),
            map(&[("id", CanonicalScalar::Int(1)), ("name", text("Updated"))]),
        ]);
        let frozen = arguments.canonical_bytes();
        let batch = parsed.bind(&arguments, RelationId(1), resolve).unwrap();
        assert_eq!(batch.argument_sets(), 3);
        assert_eq!(batch.program().statements().len(), 3);
        assert_eq!(batch.location(2).unwrap().argument_set, 2);
        assert_eq!(batch.location(2).unwrap().span, 0..QUERY.len());
        assert!(batch.location(3).is_none());
        assert_eq!(arguments.canonical_bytes(), frozen);
        assert_eq!(parsed.text(), QUERY);
    }

    #[test]
    fn null_and_missing_fields_do_not_freeze_column_type_to_null() {
        let parsed = GraphUnwindWriteText::parse(QUERY).unwrap();
        let arguments = rows(vec![
            map(&[("id", CanonicalScalar::Int(1))]),
            map(&[("id", CanonicalScalar::Int(2)), ("name", text("Ada"))]),
            map(&[
                ("id", CanonicalScalar::Int(3)),
                ("name", CanonicalScalar::Null),
            ]),
        ]);
        assert_eq!(
            parsed
                .bind(&arguments, RelationId(1), resolve)
                .unwrap()
                .argument_sets(),
            3
        );
    }

    #[test]
    fn mixed_column_kinds_refuse_before_catalog_callbacks() {
        let parsed = GraphUnwindWriteText::parse(QUERY).unwrap();
        let arguments = rows(vec![
            map(&[("id", CanonicalScalar::Int(1)), ("name", text("Ada"))]),
            map(&[
                ("id", CanonicalScalar::Int(2)),
                ("name", CanonicalScalar::Bool(true)),
            ]),
        ]);
        let mut calls = 0;
        let result = parsed.bind(&arguments, RelationId(1), |kind, name| {
            calls += 1;
            resolve(kind, name)
        });
        assert!(matches!(
            result,
            Err(GraphUnwindWriteError::Row {
                row: 1,
                kind: GraphUnwindRowError::IncompatibleFieldTypes,
                ..
            })
        ));
        assert_eq!(calls, 0);
    }

    #[test]
    fn count_and_row_shape_admission_precede_resolution() {
        let parsed = GraphUnwindWriteText::parse(QUERY).unwrap();
        let arguments = rows(vec![GraphValue::Scalar(CanonicalScalar::Int(1))]);
        let mut calls = 0;
        let mut catalog = |kind, name: &str| {
            calls += 1;
            resolve(kind, name)
        };
        assert!(matches!(
            parsed.bind_with_limit(&arguments, RelationId(1), 0, &mut catalog),
            Err(GraphUnwindWriteError::TooManyRows {
                limit: 0,
                observed: 1
            })
        ));
        assert!(matches!(
            parsed.bind(&arguments, RelationId(1), &mut catalog),
            Err(GraphUnwindWriteError::Row {
                kind: GraphUnwindRowError::ExpectedMapField,
                ..
            })
        ));
        assert_eq!(calls, 0);
    }

    #[test]
    fn nested_fields_and_unused_arguments_refuse_without_catalog_access() {
        let parsed = GraphUnwindWriteText::parse(QUERY).unwrap();
        let composite = GraphValue::map(vec![
            ("id".into(), GraphValue::Scalar(CanonicalScalar::Int(1))),
            (
                "name".into(),
                GraphValue::List(Vec::new().into_boxed_slice()),
            ),
        ])
        .unwrap();
        assert!(matches!(
            parsed.bind(&rows(vec![composite]), RelationId(1), |_, _| panic!(
                "catalog"
            )),
            Err(GraphUnwindWriteError::Row {
                kind: GraphUnwindRowError::ExpectedScalarField,
                ..
            })
        ));
        let arguments = rows(vec![map(&[("id", CanonicalScalar::Int(1))])])
            .with_int64("unused", 9)
            .unwrap();
        assert!(matches!(
            parsed.bind(&arguments, RelationId(1), |_, _| panic!("catalog")),
            Err(GraphUnwindWriteError::ArgumentNames)
        ));
    }

    #[test]
    fn missing_source_and_empty_batches_are_explicit_refusals() {
        let parsed = GraphUnwindWriteText::parse(QUERY).unwrap();
        assert!(matches!(
            parsed.bind(&GqlParameters::new(), RelationId(1), resolve),
            Err(GraphUnwindWriteError::SourceParameter)
        ));
        assert!(matches!(
            parsed.bind(&rows(vec![]), RelationId(1), resolve),
            Err(GraphUnwindWriteError::Empty)
        ));
    }

    #[test]
    fn lowering_preserves_literals_comments_and_utf8_byte_offsets() {
        let query = "UNWIND /* é */ $rows AS row\nMERGE (n:Entity {id:row /* gap */ . id}) \
            SET n.name='row.name; $aa é'";
        let parsed = GraphUnwindWriteText::parse(query).unwrap();
        assert_eq!(parsed.lowered.len(), query.len());
        let literal = "'row.name; $aa é'";
        let start = query.find(literal).unwrap();
        assert_eq!(&parsed.lowered[start..start + literal.len()], literal);
        let merge = query.find("MERGE").unwrap();
        assert_eq!(&parsed.lowered[merge..merge + 5], "MERGE");
        assert_eq!(
            parsed.lowered.bytes().filter(|byte| *byte == b'\n').count(),
            query.bytes().filter(|byte| *byte == b'\n').count()
        );
    }

    #[test]
    fn synthetic_parameters_do_not_capture_user_parameters_or_repeat_fields() {
        // A MERGE's SET takes literal or parameter values (a computed value
        // such as `$aa + r.name` refuses typed), so the repeated field and the
        // user parameter each appear as a whole value here.
        let query = "UNWIND $rows AS r MERGE (n:Entity {id:r.id}) \
            ON CREATE SET n.name=r.name ON MATCH SET n.name=r.name SET n.greeting=$aa";
        let parsed = GraphUnwindWriteText::parse(query).unwrap();
        assert_eq!(parsed.fields.len(), 2);
        assert!(parsed.fields.iter().all(|field| field.parameter != "aa"));
        let arguments = rows(vec![map(&[
            ("id", CanonicalScalar::Int(1)),
            ("name", text("Ada")),
        ])])
        .with_text("aa", "Hello ")
        .unwrap();
        parsed.bind(&arguments, RelationId(1), resolve).unwrap();
    }

    #[test]
    fn map_values_are_field_uses_and_labels_spelled_like_the_alias_are_not() {
        let query = "UNWIND $rows AS row MERGE (n:row {id:row.id})-[:row]->(m:Entity {id:row.to})";
        let parsed = GraphUnwindWriteText::parse(query).unwrap();
        let keys: Vec<&str> = parsed
            .fields
            .iter()
            .map(|field| match &field.path[0] {
                UnwindFieldAccess::Key(key) => key.as_str(),
                UnwindFieldAccess::Index(_) => panic!("field starts with a map key"),
            })
            .collect();
        assert_eq!(keys, ["id", "to"]);
        assert!(!parsed.lowered.contains("row."));
        assert_eq!(parsed.lowered.matches(":row ").count(), 1);
        assert_eq!(parsed.lowered.matches(":row]").count(), 1);
    }

    #[test]
    fn native_create_and_create_return_are_not_intercepted() {
        for query in [
            "UNWIND $rows AS row CREATE (n {id:row.id})",
            "UNWIND $rows AS row MATCH (a) CREATE (n {id:row.id})",
            "UNWIND $rows AS row CREATE (n {id:row.id}) RETURN n",
            "CREATE (n)",
            "UNWIND [1,2] AS id CREATE (n {id:id})",
        ] {
            assert!(
                GraphUnwindWriteText::parse_if_supported(query)
                    .unwrap()
                    .is_none(),
                "{query}"
            );
        }
    }

    /// An edge-only CREATE after a vertex-only MATCH runs row by row
    /// (fgdb-0s2pq); a relationship read, a new or labelled vertex, OPTIONAL,
    /// a pattern predicate or a RETURN keeps the native pipeline.
    #[test]
    fn only_an_edge_only_create_after_a_vertex_only_match_is_intercepted() {
        for query in [
            "UNWIND $rows AS row MATCH (a:Source {p: row.from}), (b:Source {p: row.to}) \
             CREATE (a)-[:R {p: row.w}]->(b)",
            "UNWIND $rows AS row MATCH (a {id: row.a}) MATCH (b {id: row.b}) \
             CREATE (a)-[:R]->(b), (b)<-[:R]-(a)",
            "UNWIND $rows AS row MATCH (a), (b) WHERE a.id = row.a AND b.id = row.b \
             CREATE (a)-[:R]->(b)",
        ] {
            assert!(
                GraphUnwindWriteText::parse_if_supported(query)
                    .unwrap()
                    .is_some(),
                "{query}"
            );
        }
        for query in [
            "UNWIND $rows AS row MATCH (a)-[:R]->(b {id: row.b}) CREATE (a)-[:R]->(b)",
            "UNWIND $rows AS row MATCH (a {id: row.a}) CREATE (a)-[:R]->(c)",
            "UNWIND $rows AS row MATCH (a {id: row.a}) CREATE (a)-[:R]->(:N {id: row.b})",
            "UNWIND $rows AS row MATCH (a {id: row.a}), (b {id: row.b}) \
             CREATE (a)-[:R]->(b:N)",
            "UNWIND $rows AS row MATCH (a {id: row.a}), (b {id: row.b}) \
             CREATE (a)-[:R]->(b) RETURN a",
            "UNWIND $rows AS row OPTIONAL MATCH (a {id: row.a}) MATCH (b {id: row.b}) \
             CREATE (a)-[:R]->(b)",
            "UNWIND $rows AS row MATCH (a {id: row.a}), (b {id: row.b}) \
             WHERE NOT exists((a)-->(b)) CREATE (a)-[:R]->(b)",
            "UNWIND $rows AS row MATCH p = (a {id: row.a}) CREATE (a)-[:R]->(a)",
        ] {
            assert!(
                GraphUnwindWriteText::parse_if_supported(query)
                    .unwrap()
                    .is_none(),
                "{query}"
            );
        }
    }

    #[test]
    fn imported_row_cannot_be_rebound_or_used_as_an_identity() {
        for query in [
            "UNWIND $rows AS row MERGE (row:Entity {id:row.id})",
            "UNWIND $rows AS row MATCH (row) SET row.name='x'",
            "UNWIND $rows AS row MERGE (n:Entity {id:row.id[$index]})",
        ] {
            // A lexical definition alone is not executable. Short scalar
            // aliases now lower to parameter operands; the native compiler
            // still refuses them in graph binding/identity positions.
            let result = GraphUnwindWriteText::parse(query).and_then(|parsed| {
                parsed.bind(
                    &rows(vec![map(&[("id", CanonicalScalar::Int(1))])]),
                    RelationId(1),
                    |_, _| panic!("invalid binding cannot enter catalog"),
                )
            });
            assert!(result.is_err(), "{query}");
        }
    }

    #[test]
    fn native_preparation_errors_still_point_into_the_original_text() {
        let query = "UNWIND $rows AS row MERGE (n:Missing {id:row.id})";
        let parsed = GraphUnwindWriteText::parse(query).unwrap();
        let error = parsed
            .bind(
                &rows(vec![map(&[("id", CanonicalScalar::Int(1))])]),
                RelationId(1),
                resolve,
            )
            .unwrap_err();
        let GraphUnwindWriteError::Definition(source) = error else {
            panic!("{error}")
        };
        assert!(source.offset >= query.find("MERGE").unwrap());
        assert!(source.offset < query.len());
        assert!(!matches!(
            source.kind,
            GraphWriteScriptErrorKind::Syntax(GraphPatternTextErrorKind::Expected(
                "a supported graph write statement"
            ))
        ));
    }
}
