//! Precedence-aware integer RHS lowering on the shared MATCH lexer.
//! Only preparation sees these temporary nodes. Binding substitutes typed
//! operands into checked bytecode, never into source text or an AST evaluator.

mod conditional;

use super::return_projection::{Route, element_column_at};
use super::*;
use crate::set_text::ReadValueTemplate;
use crate::{
    GraphIntegerBinary, GraphIntegerBuildError, GraphIntegerExpression, GraphIntegerOp,
    GraphIntegerUnary, GraphNumericFunction, MAX_GRAPH_INTEGER_INSTRUCTIONS,
};
use fgdb_types::CanonicalScalarKind;

const MAX_INTEGER_NESTING: usize = 64;
// The precedence/CASE compiler is shared by graph assignments and relational
// stages. A row scope resolves only admitted aliases, never ambient graph names.
enum ExpressionColumns<'columns, 'text> {
    Graph(&'columns mut Vec<Projection<'text>>),
    Row(&'columns [(Name<'text>, crate::GraphSetColumnType)]),
    Resolved(
        &'columns mut dyn FnMut(&mut Parser<'text>) -> Result<Option<usize>, GraphPatternTextError>,
    ),
}
enum ExpressionBoundary {
    Whole,
    Predicate,
    Operand,
    /// One operand of a `+`/`-` chain: a product, stopping at `+` and `-`.
    Product,
}
enum ParsedOp {
    Atom(Operand, usize),
    ParameterField {
        index: usize,
        keys: Box<[Box<str>]>,
        at: usize,
    },
    /// `IN $list` (fgdb-dn9q3): the list argument's membership test.
    ListMembers {
        index: usize,
        at: usize,
    },
    RegexTemplate(MutationIntegerTemplateOp),
    Unary(GraphIntegerUnary),
    Binary(GraphIntegerBinary),
    Coalesce,
    Bound(GraphIntegerOp),
    /// Let slot `i` of the expression being parsed (fgdb-o5o9t). It becomes
    /// a `Local` once the expression's slot count is known.
    LetRef(usize),
}

/// Whether a postfix operand's root is text before binding: a text literal
/// or a text-producing function or concatenation.
fn static_text(root: Option<&ParsedOp>) -> bool {
    match root {
        Some(ParsedOp::Atom(Operand::Literal(value), _)) => {
            matches!(value.value(), CanonicalScalar::Text(_))
        }
        Some(ParsedOp::Bound(op)) => matches!(
            op,
            GraphIntegerOp::Upper
                | GraphIntegerOp::Lower
                | GraphIntegerOp::Trim
                | GraphIntegerOp::LTrim
                | GraphIntegerOp::RTrim
                | GraphIntegerOp::Substring
                | GraphIntegerOp::SubstringFrom
                | GraphIntegerOp::CypherSubstring
                | GraphIntegerOp::CypherSubstringToEnd
                | GraphIntegerOp::Left
                | GraphIntegerOp::Right
                | GraphIntegerOp::Replace
                | GraphIntegerOp::Concat
                | GraphIntegerOp::ToText
                | GraphIntegerOp::IdentityColumn { text: true, .. }
        ),
        _ => false,
    }
}

/// Definition-only scalar witnesses for the existing bytecode type checker.
/// They are never evaluated or retained in the executable template. Unknown
/// domains must remain actual local/column instructions in the type witness.
fn scalar_type_witness(kind: CanonicalScalarKind) -> Option<GraphIntegerOp> {
    let scalar = match kind {
        CanonicalScalarKind::Null => return Some(GraphIntegerOp::Literal(None)),
        CanonicalScalarKind::Int => return Some(GraphIntegerOp::Literal(Some(0))),
        CanonicalScalarKind::Bool => return Some(GraphIntegerOp::Truth(Some(false))),
        CanonicalScalarKind::Float => CanonicalScalar::Float(fgdb_types::CanonicalF64::new(0.0)),
        CanonicalScalarKind::Decimal => {
            CanonicalScalar::Decimal(fgdb_types::CanonicalDecimal::default())
        }
        CanonicalScalarKind::Text => {
            CanonicalScalar::ucs_basic_text("").expect("empty text is canonical")
        }
        _ => return None,
    };
    Some(GraphIntegerOp::Scalar(
        crate::GqlScalarParameter::new(scalar)
            .expect("the canonical scalar witness is admitted")
            .predicate(IntegerComparison::Equal),
    ))
}

fn failure(at: usize, kind: GraphMutationTextErrorKind) -> GraphMutationTextError {
    GraphMutationTextError { offset: at, kind }
}
fn emit(
    program: &mut Vec<ParsedOp>,
    op: ParsedOp,
    at: usize,
) -> Result<(), GraphMutationTextError> {
    if program.len() >= MAX_GRAPH_INTEGER_INSTRUCTIONS {
        return Err(failure(
            at,
            GraphMutationTextErrorKind::IntegerExpression(
                GraphIntegerBuildError::TooManyInstructions {
                    limit: MAX_GRAPH_INTEGER_INSTRUCTIONS,
                    observed: program.len() + 1,
                },
            ),
        ));
    }
    program.push(op);
    Ok(())
}

fn parameter_field(
    values: &[GqlParameterValue],
    index: usize,
    keys: &[Box<str>],
    at: usize,
) -> Result<GqlScalarParameter, GraphMutationTextError> {
    let refused = || failure(at, GraphMutationTextErrorKind::IntegerOperand);
    let mut value = match values.get(index) {
        Some(GqlParameterValue::Map(map)) => Some(map.value()),
        Some(GqlParameterValue::Scalar(value)) if value.kind() == CanonicalScalarKind::Null => None,
        _ => return Err(refused()),
    };
    for key in keys {
        value = match value {
            None => None,
            Some(value) if value.is_null() => None,
            Some(crate::algebra::GraphValue::Map { keys, values }) => keys
                .binary_search_by(|candidate| candidate.as_bytes().cmp(key.as_bytes()))
                .ok()
                .map(|at| &values[at]),
            _ => return Err(refused()),
        };
    }
    let value = match value {
        None => CanonicalScalar::Null,
        Some(crate::algebra::GraphValue::Scalar(value)) => value.clone(),
        _ => return Err(refused()),
    };
    GqlScalarParameter::new(value).map_err(|_| refused())
}

/// `IN $list` (fgdb-dn9q3): each member becomes a scalar operand, then one
/// InList over them, so the membership is exactly the literal list's (three
/// valued, an empty list FALSE). A NULL argument compares `= NULL`, UNKNOWN for
/// every operand. A nested list or map member, or a list beyond the scalar
/// predicate byte bound, refuses. A definition that would exceed the opcode
/// limit retains the checked argument as one operand instead.
fn list_members(
    ops: &mut Vec<GraphIntegerOp>,
    values: &[GqlParameterValue],
    index: usize,
    at: usize,
    compact: bool,
) -> Result<(), GraphMutationTextError> {
    let refused = || failure(at, GraphMutationTextErrorKind::IntegerOperand);
    let list = match values.get(index) {
        Some(GqlParameterValue::List(list)) => list,
        Some(GqlParameterValue::Scalar(value)) if value.kind() == CanonicalScalarKind::Null => {
            ops.push(GraphIntegerOp::Literal(None));
            ops.push(GraphIntegerOp::Compare(IntegerComparison::Equal));
            return Ok(());
        }
        _ => return Err(refused()),
    };
    if list.canonical_bytes().len() > crate::algebra::MAX_SCALAR_PREDICATE_BYTES {
        return Err(refused());
    }
    if compact {
        if list
            .values()
            .iter()
            .any(|value| !matches!(value, crate::algebra::GraphValue::Scalar(_)))
        {
            return Err(refused());
        }
        ops.push(GraphIntegerOp::InParameter(list.clone()));
        return Ok(());
    }
    for member in list.values() {
        let crate::algebra::GraphValue::Scalar(member) = member else {
            return Err(refused());
        };
        let member = GqlScalarParameter::new(member.clone()).map_err(|_| refused())?;
        ops.push(GraphIntegerOp::Scalar(
            member.predicate(IntegerComparison::Equal),
        ));
    }
    ops.push(GraphIntegerOp::InList {
        members: list.values().len(),
    });
    Ok(())
}

/// A regex template has the same unary, text-to-Boolean shape regardless of
/// the eventual parameter. This program is a type witness, never executed.
pub(super) fn regex_parameter_shape() -> GraphIntegerOp {
    GraphIntegerOp::Matches(Box::new(
        crate::regex::CompiledRegex::compile("").expect("the empty regex is in profile 1"),
    ))
}

fn bind_regex_parameter(
    ops: &mut Vec<GraphIntegerOp>,
    values: &[GqlParameterValue],
    index: usize,
    at: usize,
) -> Result<(), GraphMutationTextError> {
    let refused = || failure(at, GraphMutationTextErrorKind::IntegerOperand);
    let Some(GqlParameterValue::Scalar(value)) = values.get(index) else {
        return Err(refused());
    };
    match value.value() {
        CanonicalScalar::Text(pattern) => {
            let regex = crate::regex::CompiledRegex::compile(pattern.as_str()).map_err(|_| {
                failure(
                    at,
                    GraphMutationTextErrorKind::Query(GraphPatternTextErrorKind::Expected(
                        "a regular expression in fgdb regex profile 1",
                    )),
                )
            })?;
            ops.push(GraphIntegerOp::Matches(Box::new(regex)));
        }
        CanonicalScalar::Null => {
            // Preserve the regex operand's text validation and evaluation,
            // including errors and cancellation in that operand. Comparing
            // its text length to NULL yields UNKNOWN without a matcher.
            ops.push(GraphIntegerOp::CharLength);
            ops.push(GraphIntegerOp::Literal(None));
            ops.push(GraphIntegerOp::Compare(IntegerComparison::Equal));
        }
        _ => return Err(refused()),
    }
    Ok(())
}

/// Whether the list literal `lexer` is just past the `[` of has an element
/// that is itself a list or map literal, at its own level. Only lexical
/// lookahead: nothing is read.
fn literal_has_composite_element(lexer: &Lexer<'_>) -> Result<bool, GraphPatternTextError> {
    let mut lexer = lexer.clone();
    let mut depth = 1_usize;
    let mut element_start = true;
    loop {
        let token = lexer.next()?;
        match token.kind {
            TokenKind::Punct(b'[' | b'{') if depth == 1 && element_start => return Ok(true),
            TokenKind::Punct(b'(' | b'[' | b'{') => depth += 1,
            TokenKind::Punct(b')' | b']' | b'}') => {
                depth -= 1;
                if depth == 0 {
                    return Ok(false);
                }
            }
            TokenKind::End => return Ok(false),
            _ => {}
        }
        element_start = depth == 1 && matches!(token.kind, TokenKind::Punct(b','));
    }
}

pub(in crate::graph_text) fn bind_integer(
    program: &[MutationIntegerTemplateOp],
    values: &[GqlParameterValue],
    at: usize,
) -> Result<GraphIntegerExpression, GraphMutationTextError> {
    // Keep the existing execution and transcript of every previously
    // admissible program. Count the extra opcodes before allocating them.
    let expanded = program.iter().fold(program.len(), |count, op| {
        let extra = match op {
            MutationIntegerTemplateOp::ListMembers { index, .. } => match values.get(*index) {
                Some(GqlParameterValue::List(list)) => list.values().len(),
                Some(GqlParameterValue::Scalar(value)) if value.kind() == CanonicalScalarKind::Null => 1,
                _ => 0,
            },
            MutationIntegerTemplateOp::RegexParameter { index, .. }
                if matches!(values.get(*index), Some(GqlParameterValue::Scalar(value)) if value.kind() == CanonicalScalarKind::Null) => 2,
            _ => 0,
        };
        count.saturating_add(extra)
    });
    let mut ops = Vec::with_capacity(program.len());
    for op in program {
        if let MutationIntegerTemplateOp::ListMembers { index, at } = op {
            list_members(
                &mut ops,
                values,
                *index,
                *at,
                expanded > MAX_GRAPH_INTEGER_INSTRUCTIONS,
            )?;
            continue;
        }
        if let MutationIntegerTemplateOp::RegexParameter { index, at } = op {
            bind_regex_parameter(&mut ops, values, *index, *at)?;
            continue;
        }
        ops.push(match op {
            MutationIntegerTemplateOp::ListMembers { .. }
            | MutationIntegerTemplateOp::RegexParameter { .. } => unreachable!("expanded above"),
            MutationIntegerTemplateOp::Bound(op) => op.clone(),
            MutationIntegerTemplateOp::Parameter { index, at } => {
                let value = values
                    .get(*index)
                    .ok_or_else(|| failure(*at, GraphMutationTextErrorKind::IntegerOperand))?;
                GraphIntegerOp::Scalar(
                    scalar(value.clone(), *at)?.predicate(IntegerComparison::Equal),
                )
            }
            MutationIntegerTemplateOp::ParameterField { index, keys, at } => {
                GraphIntegerOp::Scalar(
                    parameter_field(values, *index, keys, *at)?.predicate(IntegerComparison::Equal),
                )
            }
        });
    }
    GraphIntegerExpression::prepare_scalar(&ops)
        .map_err(|error| failure(at, GraphMutationTextErrorKind::IntegerExpression(error)))
}

impl<'a> Parser<'a> {
    pub(in crate::graph_text) fn bind_boolean_scalar(
        program: &[MutationIntegerTemplateOp],
        values: &[GqlParameterValue],
        at: usize,
    ) -> Result<GraphIntegerExpression, GraphPatternTextError> {
        bind_integer(program, values, at)
            .map_err(|source| error(source.offset, GraphPatternTextErrorKind::BooleanExpression))
    }

    /// A pattern WHERE scalar predicate: its program and its columns, each a
    /// variable with a property key or, for id()/elementId() (fgdb-j687q,
    /// fgdb-cdbie), the vertex or captured relationship itself (no key). A
    /// path column has no Boolean operand and refuses.
    #[allow(clippy::type_complexity)]
    pub(in crate::graph_text) fn boolean_scalar_expression(
        &mut self,
    ) -> Result<
        (
            Vec<(Name<'a>, Option<Name<'a>>)>,
            Vec<MutationIntegerTemplateOp>,
        ),
        GraphPatternTextError,
    > {
        let at = self.current.at;
        let mut columns = Vec::new();
        let operand = self
            .checked_expression_with_boundary(
                &mut ExpressionColumns::Graph(&mut columns),
                ExpressionBoundary::Predicate,
            )
            .map_err(|source| error(source.offset, GraphPatternTextErrorKind::BooleanExpression))?;
        let program = match operand {
            Operand::Integer { program, .. } => program,
            Operand::Column(column) => vec![MutationIntegerTemplateOp::Bound(
                GraphIntegerOp::ScalarColumn(column),
            )],
            Operand::Literal(value) => vec![MutationIntegerTemplateOp::Bound(
                GraphIntegerOp::Scalar(value.predicate(IntegerComparison::Equal)),
            )],
            Operand::Number(Number::Literal(value)) => vec![MutationIntegerTemplateOp::Bound(
                GraphIntegerOp::Scalar(scalar(value, at)?.predicate(IntegerComparison::Equal)),
            )],
            Operand::Number(Number::Parameter(index)) => {
                vec![MutationIntegerTemplateOp::Parameter { index, at }]
            }
        };
        let columns = columns
            .into_iter()
            .map(|column| match (column.property, column.path) {
                (Some(key), _) => Ok((column.variable, Some(key))),
                // The element itself: a vertex, or a pattern relationship
                // (bound later as the captured edge).
                (None, None | Some(crate::graph_text::GraphPathFunction::Edge)) => {
                    Ok((column.variable, None))
                }
                (None, Some(_)) => Err(error(at, GraphPatternTextErrorKind::BooleanExpression)),
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok((columns, program))
    }

    pub(super) fn mutation_expression(
        &mut self,
        columns: &mut Vec<Projection<'a>>,
    ) -> Result<Operand, GraphMutationTextError> {
        self.checked_expression(&mut ExpressionColumns::Graph(columns), true)
    }

    pub(super) fn aggregate_value_expression(
        &mut self,
        columns: &mut Vec<Projection<'a>>,
        predicates: bool,
    ) -> Result<Operand, GraphMutationTextError> {
        // HAVING owns predicates around GROUP BY keys and aggregate
        // arguments; a RETURN item's key is a whole expression (`predicates`).
        self.checked_expression(&mut ExpressionColumns::Graph(columns), predicates)
    }

    /// A whole expression over graph columns whose composite operands
    /// (list quantifiers, comprehensions, list functions, keys(), size())
    /// return beside it as let slots (fgdb-o5o9t).
    pub(super) fn mutation_expression_with_lets(
        &mut self,
        columns: &mut Vec<Projection<'a>>,
    ) -> Result<(Operand, Vec<ReadValueTemplate>), GraphMutationTextError> {
        self.checked_expression_scoped(
            &mut ExpressionColumns::Graph(columns),
            ExpressionBoundary::Whole,
            true,
        )
    }

    /// One operand at the concatenation level in a graph scope, with its let
    /// slots: where `mutation_expression_with_lets` would read on through a
    /// comparison, AND or OR.
    pub(super) fn mutation_operand_with_lets(
        &mut self,
        columns: &mut Vec<Projection<'a>>,
    ) -> Result<(Operand, Vec<ReadValueTemplate>), GraphMutationTextError> {
        self.checked_expression_scoped(
            &mut ExpressionColumns::Graph(columns),
            ExpressionBoundary::Operand,
            true,
        )
    }

    /// Add `value` as the next let slot of the expression being parsed and
    /// read it as an operand.
    fn let_slot(
        &mut self,
        program: &mut Vec<ParsedOp>,
        value: ReadValueTemplate,
        at: usize,
    ) -> Result<(), GraphMutationTextError> {
        let slots = self.lets.as_mut().expect("callers check the let sink");
        slots.push(value);
        let slot = slots.len() - 1;
        emit(program, ParsedOp::LetRef(slot), at)
    }

    /// One composite operand read in the value language, as a let slot
    /// carries it (fgdb-o5o9t). A resolved scope reads it through its own
    /// leaves: `n.tags + ['x']` over a write row, `size(collect(x)) + 1` over
    /// aggregate results.
    fn composite_value(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        nesting: usize,
    ) -> Result<ReadValueTemplate, GraphMutationTextError> {
        Ok(match columns {
            ExpressionColumns::Graph(columns) => {
                self.read_composite_operand(Some(&mut **columns), &[], nesting)?
            }
            ExpressionColumns::Row(schema) => self.read_composite_operand(None, schema, nesting)?,
            ExpressionColumns::Resolved(resolve) => {
                self.read_resolved_composite_operand(&mut **resolve, nesting)?
            }
        })
    }

    /// Whether a let-carrying expression has a node pattern followed by a
    /// relationship at the current `(`. Out of line and infallible:
    /// integer_unary repeats once per nested parenthesis, and a Result here
    /// would widen every one of those frames (fgdb-9cawv). A lexer error
    /// reads as false; the ordinary operand reader then reports it.
    #[inline(never)]
    fn bare_pattern_follows(&self) -> bool {
        self.lets.is_some()
            && self.is_punct(b'(')
            && crate::graph_text::scoped::pattern_predicate_follows(
                self.current.kind,
                &mut self.lexer.clone(),
            )
            .unwrap_or(false)
    }

    // The two let-slot readers below are out of line on purpose: their
    // templates would otherwise sit in `integer_unary`'s frame, which repeats
    // once per nested parenthesis up to MAX_INTEGER_NESTING, and a wider frame
    // overflows a test thread's stack at that depth (fgdb-9cawv).

    /// One composite operand read through a let slot (fgdb-o5o9t).
    #[inline(never)]
    fn composite_slot(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
        at: usize,
    ) -> Result<(), GraphMutationTextError> {
        let nesting = self.let_base + depth + 1;
        let value = self.composite_value(columns, nesting)?;
        self.let_slot(program, value, at)
    }

    /// Scalar CASE and COALESCE defer their selected operands, but their
    /// enclosing let slots are eager. Collected functions, including calls
    /// nested inside composite wrappers, cannot occupy those outer slots
    /// without changing error visibility.
    /// Existing value-language branches have their own slot scope and keep
    /// their established routing; ordinary aggregate columns need no slots.
    fn admit_lazy_collected_calls(
        &self,
        start: usize,
        at: usize,
    ) -> Result<(), GraphMutationTextError> {
        if self.collected_scalar_calls != start {
            return Err(failure(
                at,
                GraphMutationTextErrorKind::Query(GraphPatternTextErrorKind::Expected(
                    "collected aggregate functions outside scalar CASE and COALESCE",
                )),
            ));
        }
        Ok(())
    }

    /// A `+`/`-` chain with a list operand (sum_has_list), read whole by
    /// list_sum; false, with nothing consumed, for any other chain. Out of
    /// line: integer_sum repeats once per nested parenthesis.
    #[inline(never)]
    fn list_sum_here(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
    ) -> Result<bool, GraphMutationTextError> {
        if !self.sum_has_list(columns)? {
            return Ok(false);
        }
        self.list_sum(columns, depth, program)?;
        Ok(true)
    }

    /// The typed row that routes a list operand, list CASE or element CASE
    /// result to the value language: a row scope's schema, or the WITH row a
    /// write's resolver addresses (resolved_row), so `DETACH DELETE CASE WHEN
    /// c THEN a ELSE b END` after WITH reads its vertex results as values.
    fn routing_row<'s>(
        &'s self,
        columns: &'s ExpressionColumns<'_, 'a>,
    ) -> Option<&'s [(Name<'a>, crate::GraphSetColumnType)]> {
        match columns {
            ExpressionColumns::Row(schema) => Some(*schema),
            ExpressionColumns::Resolved(_) => self.resolved_row.as_deref(),
            ExpressionColumns::Graph(_) => None,
        }
    }

    /// The routing lookahead's names here (Route): the typed row, and in a
    /// graph scope the MATCH elements, so `RETURN CASE WHEN c THEN a ELSE b
    /// END` without WITH reads its vertex results as values too.
    fn route<'s>(&'s self, columns: &'s ExpressionColumns<'_, 'a>) -> Route<'s, 'a> {
        Route {
            row: self.routing_row(columns),
            graph: (matches!(columns, ExpressionColumns::Graph(_))
                || (matches!(columns, ExpressionColumns::Resolved(_)) && self.resolved_graph))
                .then_some(self),
        }
    }

    /// A bare row column read whole (row_list_column, row_element_column):
    /// by its position in a row scope, and through a write's own resolver,
    /// which names the same column the scalar compiler would read.
    fn bare_column_value(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        column: usize,
    ) -> Result<ReadValueTemplate, GraphMutationTextError> {
        if let ExpressionColumns::Resolved(resolve) = columns {
            let at = self.current.at;
            let resolved = resolve(self)?
                .ok_or_else(|| error(at, GraphPatternTextErrorKind::UnknownVariable))?;
            return Ok(ReadValueTemplate::Column(resolved));
        }
        self.advance()?;
        Ok(ReadValueTemplate::Column(column))
    }

    /// A searched CASE with a list result (list_case_follows), read in the
    /// value language as one let slot: `CASE WHEN c THEN reverse(l) ELSE l
    /// END` (fgdb-13l85). False, with nothing consumed, for any other CASE,
    /// which keeps the scalar program. Out of line: integer_unary repeats
    /// once per nested parenthesis.
    #[inline(never)]
    fn list_case_here(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
        at: usize,
    ) -> Result<bool, GraphMutationTextError> {
        if !self.list_case_follows(self.route(columns))? {
            return Ok(false);
        }
        let nesting = self.let_base + depth + 1;
        let value = self.list_case_value(columns, nesting, at)?;
        self.let_slot(program, value, at)?;
        Ok(true)
    }

    /// The Case template of a CASE with a list result, from its `CASE` to
    /// its `END`, read without handing the CASE back to the scalar compiler.
    fn list_case_value(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        nesting: usize,
        at: usize,
    ) -> Result<ReadValueTemplate, GraphMutationTextError> {
        self.advance()?;
        // A simple CASE compares its subject with each WHEN value: equality
        // is three-valued, so a NULL subject or value never selects.
        let subject = if self.is_word("WHEN") {
            None
        } else {
            Some(self.case_result(columns, nesting, at)?)
        };
        let mut arms = Vec::new();
        while self.take_word("WHEN")? {
            // A searched WHEN is a Boolean position, as in the scalar CASE.
            if subject.is_none() {
                self.boolean_operand_at = self.current.at;
            }
            let mut condition = self.case_result(columns, nesting, at)?;
            if let Some(subject) = &subject {
                condition = ReadValueTemplate::Equal {
                    left: Box::new(subject.clone()),
                    right: Box::new(condition),
                };
            }
            self.word("THEN")?;
            arms.push((condition, self.case_result(columns, nesting, at)?));
        }
        if arms.is_empty() {
            self.word("WHEN")?;
        }
        let otherwise = if self.take_word("ELSE")? {
            Some(Box::new(self.case_result(columns, nesting, at)?))
        } else {
            None
        };
        self.word("END")?;
        Ok(ReadValueTemplate::Case { arms, otherwise })
    }

    /// One list operand of a list sum or CASE, read as a value: a list-typed
    /// row column or a list CASE directly, since the value reader would hand
    /// either back to the scalar compiler and re-read the whole chain, and
    /// any other list operand through the value reader.
    fn list_operand_value(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        nesting: usize,
        at: usize,
    ) -> Result<ReadValueTemplate, GraphMutationTextError> {
        let row = self.routing_row(columns);
        // A vertex, edge or path column is a whole CASE result too.
        if let Some(column) = match self.row_list_column(row)? {
            None => self.row_element_column(row)?,
            list => list,
        } {
            return self.bare_column_value(columns, column);
        }
        if self.list_case_follows(self.route(columns))? {
            return self.list_case_value(columns, nesting, at);
        }
        // A list- or map-typed parameter is that argument's value. Read it
        // here: the composite reader would hand a bare parameter back to the
        // scalar compiler, which sees the same comparison again.
        if let TokenKind::Parameter(name) = self.current.kind
            && let Some(kind @ (GqlParameterType::List | GqlParameterType::Map)) =
                self.parameter_types.get(name).copied()
        {
            let at = self.current.at;
            let Number::Parameter(index) = self.number(kind)? else {
                unreachable!("the current native token is a parameter");
            };
            return Ok(ReadValueTemplate::parameter(index, at, kind));
        }
        self.composite_value(columns, nesting)
    }

    /// The list operand of `IN`. openCypher binds IN tighter than comparisons,
    /// AND, OR and XOR, but looser than additive list concatenation. Consume a
    /// complete list-valued +/- chain before bounding an ordinary value at the
    /// concatenation level (fgdb-klah2).
    fn membership_list(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        nesting: usize,
        at: usize,
    ) -> Result<ReadValueTemplate, GraphMutationTextError> {
        let operand_at = self.current.at;
        let list = if self.sum_has_list(columns)? {
            self.list_sum_value(columns, nesting, at)?
        } else if let Some(column) = self.row_list_column(self.routing_row(columns))? {
            self.bare_column_value(columns, column)?
        } else if self.list_case_follows(self.route(columns))? {
            self.list_case_value(columns, nesting, at)?
        } else {
            // Only the value read that starts here is bounded: it takes the
            // flag on entry, so nested operands do not inherit it.
            self.membership_list = true;
            let list = self.composite_value(columns, nesting);
            self.membership_list = false;
            list?
        };
        if super::return_projection::known_nonlist(&list) {
            return Err(failure(
                operand_at,
                GraphMutationTextErrorKind::Query(GraphPatternTextErrorKind::InvalidArgumentType(
                    "a list or NULL after IN",
                )),
            ));
        }
        Ok(list)
    }

    /// One condition or result of a list CASE: a lone list operand read as
    /// a value, or a whole expression with its own let slots.
    fn case_result(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        nesting: usize,
        at: usize,
    ) -> Result<ReadValueTemplate, GraphMutationTextError> {
        if self.lone_case_result(self.route(columns))? {
            return self.list_operand_value(columns, nesting, at);
        }
        let base = core::mem::replace(&mut self.let_base, nesting);
        let parsed = self.checked_expression_scoped(columns, ExpressionBoundary::Whole, true);
        self.let_base = base;
        let (operand, slots) = parsed?;
        Ok(self.scalar_let_value(operand, slots, at)?)
    }

    /// Whether a list or map literal (starts_composite_comparison) or a
    /// list-typed row column (list_column_compared) is compared here, or a
    /// dynamically typed one is ordered (any_column_ordered). Anywhere but at
    /// the comparison level's left operand (`compared` false) only a
    /// membership starts: a comparison's right operand may begin one
    /// (starts_composite_membership). Out of line: integer_unary repeats once
    /// per nested parenthesis.
    #[inline(never)]
    fn composite_comparison_follows(
        &self,
        columns: &ExpressionColumns<'_, 'a>,
        compared: bool,
    ) -> Result<bool, GraphMutationTextError> {
        if !compared {
            return Ok(self.starts_composite_membership(self.routing_row(columns))?);
        }
        if self.starts_composite_comparison()? {
            return Ok(true);
        }
        let row = self.routing_row(columns);
        // Two bare graph elements compared (element_compared). A resolved
        // scope's WITH WHERE keeps its own element filter.
        // A comprehension element against an element is no WITH element
        // filter, so it routes in a resolved scope too.
        Ok(self.list_column_compared(row)?
            || self.any_column_ordered(row)?
            || self.local_ordered(row)?
            || self.local_element_compared(self.route(columns))?
            || self.open_element_compared(self.route(columns))?
            || ((!matches!(columns, ExpressionColumns::Resolved(_)) || self.resolved_graph)
                && self.element_compared(self.route(columns))?))
    }

    /// Whether a bare list-comprehension element (fgdb-20foe) is ordered
    /// here, `<`, `<=`, `>` or `>=`, against a list literal or a bare
    /// dynamically typed row column: `[x IN values WHERE x < value]` over
    /// lists (TCK WithOrderBy1 [45]). Both sides may then be lists, which
    /// order element by element (any_column_ordered). Against any other
    /// operand the element keeps the scalar program, which aggregate output
    /// expressions require (`[x IN collect(n.p) WHERE x > 1]`).
    fn local_ordered(
        &self,
        row: Option<&[(Name<'a>, crate::GraphSetColumnType)]>,
    ) -> Result<bool, GraphMutationTextError> {
        let TokenKind::Word(word) = self.current.kind else {
            return Ok(false);
        };
        if !self.elements.contains(&word) {
            return Ok(false);
        }
        let mut lexer = self.lexer.clone();
        let mut right = match lexer.next()?.kind {
            TokenKind::Punct(b'<' | b'>') => lexer.next()?,
            _ => return Ok(false),
        };
        match right.kind {
            // `<>` is not an ordering.
            TokenKind::Punct(b'>') => return Ok(false),
            TokenKind::Punct(b'=') => right = lexer.next()?,
            _ => {}
        }
        // The right operand must also end where the comparison does, as for
        // a column (any_column_ordered): `x < value IS NULL` keeps the scalar
        // program and its precedence.
        match right.kind {
            TokenKind::Punct(b'[') => super::return_projection::skip_group(&mut lexer)?,
            TokenKind::Word(name) => {
                let dynamic = !self.elements.contains(&name)
                    && row.is_some_and(|schema| {
                        schema[..self.visible_width(schema)]
                            .iter()
                            .any(|(column, kind)| {
                                column.text == name && *kind == crate::GraphSetColumnType::Any
                            })
                    });
                if !dynamic
                    || matches!(
                        lexer.clone().next()?.kind,
                        TokenKind::Punct(b'.' | b'(' | b'[')
                    )
                {
                    return Ok(false);
                }
            }
            _ => return Ok(false),
        }
        Ok(!super::return_projection::tighter_than_comparison(
            &mut lexer,
        )?)
    }

    /// Whether the `+`/`-` chain here has a list operand, which the value
    /// language reads whole (fgdb-c4i0d).
    fn sum_has_list(
        &self,
        columns: &ExpressionColumns<'_, 'a>,
    ) -> Result<bool, GraphMutationTextError> {
        Ok(self.list_chain_follows(self.route(columns))?)
    }

    /// openCypher list concatenation: a `+`/`-` chain with a list operand
    /// (sum_has_list), read whole in the value language as one let slot.
    /// Each operand is a list value or a scalar product, left-associative,
    /// so `+` keeps binding looser than `*` and tighter than comparisons.
    #[inline(never)]
    fn list_sum(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
    ) -> Result<(), GraphMutationTextError> {
        let at = self.current.at;
        let nesting = self.let_base + depth + 1;
        let value = self.list_sum_value(columns, nesting, at)?;
        self.let_slot(program, value, at)
    }

    /// Value form of list_sum. Membership uses the same additive operand
    /// without first materializing it as a scalar let slot.
    fn list_sum_value(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        nesting: usize,
        at: usize,
    ) -> Result<ReadValueTemplate, GraphMutationTextError> {
        let mut value = self.sum_operand(columns, nesting, at)?;
        loop {
            let function = if self.take(b'+')? {
                crate::GraphValueFunction::Add
            } else if self.take(b'-')? {
                crate::GraphValueFunction::Subtract
            } else {
                break;
            };
            let right = self.sum_operand(columns, nesting, at)?;
            value = ReadValueTemplate::Function {
                function,
                argument: Box::new(ReadValueTemplate::List(vec![value, right])),
            };
        }
        Ok(value)
    }

    /// One operand of a list sum: a list value with its postfix reads, or a
    /// scalar product with its own let slots.
    fn sum_operand(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        nesting: usize,
        at: usize,
    ) -> Result<ReadValueTemplate, GraphMutationTextError> {
        // A parenthesized value with a postfix read (`(m{v}).v`, `(l)[0]`)
        // is one value-language operand: the scalar program would read the
        // group and leave its postfix unread, ending the chain there.
        if self.list_operand_here(self.route(columns))? || self.parenthesized_postfix_value()? {
            return self.list_operand_value(columns, nesting, at);
        }
        let base = core::mem::replace(&mut self.let_base, nesting);
        let parsed = self.checked_expression_scoped(columns, ExpressionBoundary::Product, true);
        self.let_base = base;
        let (operand, slots) = parsed?;
        // A lone comprehension or reduce local is its whole value, as
        // comparison_operand reads it: in `reduce(acc = [], x IN l | acc +
        // [x])` the accumulator holds a list, which a scalar program refuses.
        if slots.is_empty()
            && let Operand::Integer { program, .. } = &operand
            && let [MutationIntegerTemplateOp::Bound(GraphIntegerOp::Local(offset))] =
                program.as_slice()
        {
            return Ok(ReadValueTemplate::Local(*offset));
        }
        Ok(self.scalar_let_value(operand, slots, at)?)
    }

    /// Whether a parsed operand root is a parameter declared STRING.
    fn text_parameter(&self, root: Option<&ParsedOp>) -> bool {
        let Some(ParsedOp::Atom(Operand::Number(Number::Parameter(index)), _)) = root else {
            return false;
        };
        matches!(
            self.syntax.parameters[*index].parameter_type,
            GqlParameterType::Scalar(CanonicalScalarKind::Text)
        )
    }

    /// Local offsets precede the current expression's private let slots.
    /// Resolve the lexical binding, so a same-named nested element cannot
    /// inherit the outer collection's domain.
    fn element_scalar_kind(&self, offset: usize) -> Option<CanonicalScalarKind> {
        let binding = self.elements.len().checked_sub(offset.checked_add(1)?)?;
        self.scalar_elements
            .iter()
            .rev()
            .find_map(|&(slot, kind)| (slot == binding).then_some(kind))
    }

    fn text_element(&self, root: Option<&ParsedOp>) -> bool {
        matches!(root, Some(ParsedOp::Bound(GraphIntegerOp::Local(offset)))
            if self.element_scalar_kind(*offset) == Some(CanonicalScalarKind::Text))
    }

    /// Whether a lone operand (a number or text literal, a parameter, a
    /// name with optional `.key` reads, TRUE/FALSE/NULL, or a parenthesized
    /// expression such as `(a = b)`) stands here directly before IN, and the
    /// list after IN is not a `[` literal.
    fn starts_operand_membership(&self) -> Result<bool, GraphPatternTextError> {
        let mut lexer = self.lexer.clone();
        let after = match self.current.kind {
            TokenKind::Digits(_) | TokenKind::Quoted(_) | TokenKind::Parameter(_) => {
                lexer.next()?
            }
            // TCK Precedence1: `(a = b) IN c` over a list column.
            TokenKind::Punct(b'(') => {
                super::return_projection::skip_group(&mut lexer)?;
                lexer.next()?
            }
            TokenKind::Word(_) => {
                let mut token = lexer.next()?;
                while matches!(token.kind, TokenKind::Punct(b'.')) {
                    if !matches!(
                        lexer.next()?.kind,
                        TokenKind::Word(_) | TokenKind::DelimitedKeyword(_)
                    ) {
                        return Ok(false);
                    }
                    token = lexer.next()?;
                }
                token
            }
            _ => return Ok(false),
        };
        let mut after = after;
        if matches!(after.kind, TokenKind::Word(word) if word.eq_ignore_ascii_case("NOT")) {
            after = lexer.next()?;
        }
        if !matches!(after.kind, TokenKind::Word(word) if word.eq_ignore_ascii_case("IN")) {
            return Ok(false);
        }
        if !matches!(lexer.next()?.kind, TokenKind::Punct(b'[')) {
            return Ok(true);
        }
        // A list literal keeps the scalar IN, unless an element is a list or
        // map literal (`false IN [[3, 4], false]`, TCK Precedence3 [6]), which
        // the scalar members cannot hold, or a slice, subscript or additive
        // list concatenation reads it (`3 IN [1, 2, 3][0..1]`, `2 IN [1] +
        // 2`): then the list is a value.
        if literal_has_composite_element(&lexer)? {
            return Ok(true);
        }
        super::return_projection::skip_group(&mut lexer)?;
        Ok(matches!(
            lexer.next()?.kind,
            TokenKind::Punct(b'[' | b'+' | b'-')
        ))
    }

    /// `operand IN value` whose list is not a literal (a name, a parameter,
    /// keys(n), list[0], list[0..1]) is one membership in the value language,
    /// as `[..] IN list` is (fgdb-9cawv). Only a lone operand directly before
    /// IN qualifies, so `1 + x IN l` keeps `1 + x` as its left side; a list
    /// literal keeps the scalar IN. False when this is not such a membership.
    /// Out of line: scalar_predicate repeats once per nested parenthesis up to
    /// MAX_INTEGER_NESTING, and these temporaries would widen every frame.
    #[inline(never)]
    fn operand_membership(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
    ) -> Result<bool, GraphMutationTextError> {
        if self.lets.is_none() || !self.starts_operand_membership()? {
            return Ok(false);
        }
        let at = self.current.at;
        self.composite_comparison(columns, depth, program, at, true)?;
        Ok(true)
    }

    /// The left side of `operand IN value` (starts_operand_membership): one
    /// operand at the concatenation level, with its own let slots, as a value.
    fn membership_operand(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        nesting: usize,
        at: usize,
    ) -> Result<ReadValueTemplate, GraphMutationTextError> {
        // A bare list belongs to the enclosing IN. The nested scalar
        // operand reader would recognize and consume that same membership.
        if let Some(column) = self.row_list_column(self.routing_row(columns))? {
            return self.bare_column_value(columns, column);
        }
        let base = core::mem::replace(&mut self.let_base, nesting);
        let parsed = self.checked_expression_scoped(columns, ExpressionBoundary::Operand, true);
        self.let_base = base;
        let (operand, slots) = parsed?;
        Ok(self.scalar_let_value(operand, slots, at)?)
    }

    /// One side of a composite comparison. A comprehension element or a bare
    /// column that no tighter operator follows is read whole:
    /// the composite reader would hand it back to the scalar compiler, which
    /// would see the same comparison again. Everything else is
    /// list_operand_value: a sum such as `y + [3]`, or `b IS NOT NULL`,
    /// which binds tighter than the comparison.
    fn comparison_operand(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        nesting: usize,
        at: usize,
    ) -> Result<ReadValueTemplate, GraphMutationTextError> {
        let tighter = super::return_projection::tighter_than_comparison(&mut self.lexer.clone())?;
        // A comprehension element shadows every row name (local_ordered).
        if let TokenKind::Word(word) = self.current.kind
            && let Some(binding) = self.elements.iter().rposition(|name| *name == word)
        {
            if !tighter
                && !matches!(
                    self.lexer.clone().next()?.kind,
                    TokenKind::Punct(b'.' | b'(' | b'[')
                )
            {
                let offset = self.element_offset(binding, at)?;
                self.advance()?;
                return Ok(ReadValueTemplate::Local(offset));
            }
        } else if let Some(column) = self.row_bare_column(self.routing_row(columns), |_| true)?
            && !tighter
            && !matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b':'))
        {
            return self.bare_column_value(columns, column);
        }
        // A later MATCH can supply an element absent from the incoming row.
        // Resolve it here once: the scalar fallback would rediscover this
        // same comparison without consuming the element name. Native write
        // leaves own created names outside both routing schemas, so the
        // resolver admits their bare names here as well.
        let write_name = self.write_leaves
            && matches!(self.current.kind, TokenKind::Word(word)
                if !["TRUE", "FALSE", "NULL"].iter().any(|literal| word.eq_ignore_ascii_case(literal)))
            && !matches!(
                self.lexer.clone().next()?.kind,
                TokenKind::Punct(b'.' | b'(' | b'[' | b':')
            );
        if !tighter
            && (write_name || element_column_at(self.current, &self.lexer, self.route(columns))?)
            && let ExpressionColumns::Resolved(resolve) = columns
        {
            let column = resolve(self)?
                .ok_or_else(|| error(at, GraphPatternTextErrorKind::UnknownVariable))?;
            return Ok(ReadValueTemplate::Column(column));
        }
        // An equality such as `1 = open` owns the comparison around this
        // literal. Read just its atom: the whole scalar expression would
        // rediscover the same equality, or consume a following Boolean clause.
        if let Some(consumed) = Self::scalar_atom_tokens_at(self.current, &self.lexer)? {
            let mut lexer = self.lexer.clone();
            for _ in 1..consumed {
                lexer.next()?;
            }
            let postfix = matches!(
                lexer.clone().next()?.kind,
                TokenKind::Punct(b'(' | b'.' | b'[' | b':')
            );
            let collection = matches!(self.current.kind, TokenKind::Parameter(name)
                if matches!(self.parameter_types.get(name),
                    Some(GqlParameterType::List | GqlParameterType::Map)));
            if !postfix
                && !collection
                && !super::return_projection::tighter_than_comparison(&mut lexer)?
            {
                let literal_at = self.current.at;
                let operand = self.row_operand(&[])?;
                return Ok(self.scalar_let_value(operand, Vec::new(), literal_at)?);
            }
        }
        self.list_operand_value(columns, nesting, at)
    }

    /// `[..] = rhs`, `{..} <> rhs` or `[..] IN list`, read whole in the
    /// value language as one let slot (fgdb-9cawv); `<>` is NOT of the
    /// equality. `operand IN value` with a non-literal list takes the same
    /// path (starts_operand_membership).
    #[inline(never)]
    fn composite_comparison(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
        at: usize,
        lone_operand: bool,
    ) -> Result<(), GraphMutationTextError> {
        let nesting = self.let_base + depth + 1;
        // A lone scalar operand is read up to the IN and no further: read as a
        // whole expression it would rediscover this same membership.
        let left = if lone_operand {
            self.membership_operand(columns, nesting, at)?
        } else {
            // A literal, or a list-typed row column read as its value.
            self.comparison_operand(columns, nesting, at)?
        };
        let membership = self.is_word("IN")
            || (self.is_word("NOT")
                && matches!(
                    self.lexer.clone().next()?.kind,
                    TokenKind::Word(word) if word.eq_ignore_ascii_case("IN")
                ));
        if membership {
            let negate = self.take_word("NOT")?;
            self.word("IN")?;
            let list = self.membership_list(columns, nesting, at)?;
            let value = ReadValueTemplate::In {
                value: Box::new(left),
                list: Box::new(list),
            };
            self.let_slot(program, value, at)?;
            if negate {
                emit(program, ParsedOp::Bound(GraphIntegerOp::Not), at)?;
            }
            return Ok(());
        }
        // A chain compares each neighbouring pair: `a < b <= c` is `a < b AND
        // b <= c` (TCK Comparison3), one composite comparison per link.
        let comparison = self.comparison()?;
        let mut right = self.composite_comparison_right(columns, nesting, at)?;
        self.composite_link(program, left, comparison, right.clone(), at)?;
        while matches!(
            self.current.kind,
            TokenKind::Punct(b'=' | b'!' | b'<' | b'>')
        ) && !(self.is_punct(b'=')
            && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'~')))
        {
            let comparison = self.comparison()?;
            let next = self.composite_comparison_right(columns, nesting, at)?;
            let left = core::mem::replace(&mut right, next.clone());
            self.composite_link(program, left, comparison, next, at)?;
            emit(program, ParsedOp::Bound(GraphIntegerOp::And), at)?;
        }
        Ok(())
    }

    /// The right operand of one composite comparison. IN binds tighter than
    /// a comparison, as in the scalar grammar: `[1, 2] = [3, 4] IN l`
    /// compares with the membership (openCypher Precedence3 [6]).
    fn composite_comparison_right(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        nesting: usize,
        at: usize,
    ) -> Result<ReadValueTemplate, GraphMutationTextError> {
        let mut right = self.comparison_operand(columns, nesting, at)?;
        while self.is_word("IN")
            || (self.is_word("NOT")
                && matches!(
                    self.lexer.clone().next()?.kind,
                    TokenKind::Word(word) if word.eq_ignore_ascii_case("IN")
                ))
        {
            let negate = self.take_word("NOT")?;
            self.word("IN")?;
            let list = self.membership_list(columns, nesting, at)?;
            right = ReadValueTemplate::In {
                value: Box::new(right),
                list: Box::new(list),
            };
            if negate {
                right = ReadValueTemplate::Let {
                    values: vec![right],
                    body: Box::new(ReadValueTemplate::Integer {
                        program: vec![
                            MutationIntegerTemplateOp::Bound(GraphIntegerOp::Local(0)),
                            MutationIntegerTemplateOp::Bound(GraphIntegerOp::Not),
                        ],
                        at,
                    }),
                };
            }
        }
        Ok(right)
    }

    /// One composite comparison as a let slot: `=` element by element, `<>`
    /// its negation, and an ordering as openCypher orders lists.
    fn composite_link(
        &mut self,
        program: &mut Vec<ParsedOp>,
        left: ReadValueTemplate,
        comparison: IntegerComparison,
        right: ReadValueTemplate,
        at: usize,
    ) -> Result<(), GraphMutationTextError> {
        let (left, right) = (Box::new(left), Box::new(right));
        let value = match comparison {
            IntegerComparison::Equal | IntegerComparison::NotEqual => {
                ReadValueTemplate::Equal { left, right }
            }
            comparison => ReadValueTemplate::Ordered {
                comparison,
                left,
                right,
            },
        };
        self.let_slot(program, value, at)?;
        if comparison == IntegerComparison::NotEqual {
            emit(program, ParsedOp::Bound(GraphIntegerOp::Not), at)?;
        }
        Ok(())
    }

    /// `m.key` of a dynamically typed row column, such as a map from WITH or
    /// UNWIND, reads the entry through a let slot (fgdb-o5o9t), and so does a
    /// temporal field of a scalar column (a stored date's `.year`). A carried
    /// vertex's `n.p` is a Vertex column read at the boundary. False, with
    /// nothing consumed, when the operand here is not such a read. Out of line
    /// so its template and results never widen integer_unary's frame, which
    /// repeats once per nested parenthesis.
    #[inline(never)]
    fn row_entry_slot(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        program: &mut Vec<ParsedOp>,
        at: usize,
    ) -> Result<bool, GraphMutationTextError> {
        if self.lets.is_some()
            && let ExpressionColumns::Row(schema) = columns
            && let TokenKind::Word(word) = self.current.kind
            && !self.elements.contains(&word)
            && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'.'))
            && let Some(column) = schema[..self.visible_width(schema)]
                .iter()
                .position(|(name, _)| name.text == word)
            && match schema[column].1 {
                crate::GraphSetColumnType::Any => true,
                // While the boundary's scope lasts, its hidden column holds
                // the read (row_operand takes it). Past that scope, after an
                // UNWIND or a later WITH, the element read does, as for any
                // element value (fgdb-xnd7x).
                crate::GraphSetColumnType::Vertex | crate::GraphSetColumnType::Edge => {
                    self.call_element_reads
                        || (self.read_elements && !self.boundary_carries(schema.len(), word)?)
                }
                crate::GraphSetColumnType::Scalar | crate::GraphSetColumnType::Stored => {
                    self.temporal_field_follows()?
                }
                _ => false,
            }
        {
            self.advance()?;
            let value = self.map_entries(ReadValueTemplate::Column(column))?;
            self.let_slot(program, value, at)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// A graph function of literal NULL (`type(null)`, `nodes(null)`) is NULL
    /// (TCK Graph4 [3], Path1 [1], Path2 [3]); false, with nothing consumed,
    /// otherwise. Out of line: integer_unary repeats once per nesting level.
    #[inline(never)]
    fn null_graph_function(
        &mut self,
        program: &mut Vec<ParsedOp>,
        at: usize,
    ) -> Result<bool, GraphMutationTextError> {
        let TokenKind::Word(word) = self.current.kind else {
            return Ok(false);
        };
        let mut lexer = self.lexer.clone();
        if Parser::path_function(Name { text: word, at }).is_err()
            || !matches!(lexer.next()?.kind, TokenKind::Punct(b'('))
            || !matches!(lexer.next()?.kind, TokenKind::Word(null) if null.eq_ignore_ascii_case("NULL"))
            || !matches!(lexer.next()?.kind, TokenKind::Punct(b')'))
        {
            return Ok(false);
        }
        for _ in 0..4 {
            self.advance()?;
        }
        let null = GqlScalarParameter::new(CanonicalScalar::Null)
            .map_err(|_| error(at, GraphPatternTextErrorKind::ScalarLiteral))?;
        emit(program, ParsedOp::Atom(Operand::Literal(null), at), at)?;
        Ok(true)
    }

    /// Whether `.field` follows the current name and names a temporal field,
    /// the only read a scalar column can answer with a value.
    fn temporal_field_follows(&self) -> Result<bool, GraphPatternTextError> {
        let mut lexer = self.lexer.clone();
        lexer.next()?;
        Ok(matches!(
            lexer.next()?.kind,
            TokenKind::Word(key) | TokenKind::DelimitedKeyword(key)
                if crate::set_ops::temporal_field_name(key)
        ))
    }

    /// `.key` reads after `value`, each one a map entry.
    fn map_entries(
        &mut self,
        mut value: ReadValueTemplate,
    ) -> Result<ReadValueTemplate, GraphMutationTextError> {
        while self.is_punct(b'.')
            && matches!(
                self.lexer.clone().next()?.kind,
                TokenKind::Word(_) | TokenKind::DelimitedKeyword(_)
            )
        {
            self.advance()?;
            let key = self.schema_name()?;
            value = self.map_get(value, key.text);
        }
        Ok(value)
    }

    /// The row-scope entry the compiler laws drive: the production path,
    /// with no composite operands to return.
    #[cfg(test)]
    fn row_expression(
        &mut self,
        columns: &[(Name<'a>, crate::GraphSetColumnType)],
    ) -> Result<Operand, GraphMutationTextError> {
        self.row_expression_with_lets(columns)
            .map(|(operand, _)| operand)
    }

    /// [`Self::mutation_expression_with_lets`] over a row scope.
    pub(super) fn row_expression_with_lets(
        &mut self,
        columns: &[(Name<'a>, crate::GraphSetColumnType)],
    ) -> Result<(Operand, Vec<ReadValueTemplate>), GraphMutationTextError> {
        self.checked_expression_scoped(
            &mut ExpressionColumns::Row(columns),
            ExpressionBoundary::Whole,
            true,
        )
    }

    /// One operand at the concatenation level in a row scope, with its let
    /// slots (mutation_operand_with_lets).
    pub(super) fn row_operand_with_lets(
        &mut self,
        columns: &[(Name<'a>, crate::GraphSetColumnType)],
    ) -> Result<(Operand, Vec<ReadValueTemplate>), GraphMutationTextError> {
        self.checked_expression_scoped(
            &mut ExpressionColumns::Row(columns),
            ExpressionBoundary::Operand,
            true,
        )
    }

    /// A whole Boolean predicate over resolved leaves: a list-comprehension
    /// WHERE in the aggregate-resolution scope (fgdb-20foe).
    pub(super) fn resolved_predicate(
        &mut self,
        resolve: &mut dyn FnMut(&mut Parser<'a>) -> Result<Option<usize>, GraphPatternTextError>,
    ) -> Result<Operand, GraphMutationTextError> {
        self.checked_expression(&mut ExpressionColumns::Resolved(resolve), true)
    }

    /// [`Self::resolved_predicate`] with its own let sink: a composite operand
    /// or a list element's entry (`x.key`) reads as a let slot, as it does in
    /// a graph or row scope. A quantifier or comprehension WHERE over row
    /// aliases (a MATCH WHERE deferred past an implicit WITH *, fgdb-1c29d)
    /// reads element properties this way.
    pub(super) fn resolved_predicate_with_lets(
        &mut self,
        resolve: &mut dyn FnMut(&mut Parser<'a>) -> Result<Option<usize>, GraphPatternTextError>,
    ) -> Result<(Operand, Vec<ReadValueTemplate>), GraphMutationTextError> {
        self.checked_expression_scoped(
            &mut ExpressionColumns::Resolved(resolve),
            ExpressionBoundary::Whole,
            true,
        )
    }

    /// One operand over resolved leaves, with its own let sink for element
    /// and map entries (`x.p`, `row.key`).
    pub(super) fn resolved_expression(
        &mut self,
        resolve: &mut dyn FnMut(&mut Parser<'a>) -> Result<Option<usize>, GraphPatternTextError>,
    ) -> Result<(Operand, Vec<ReadValueTemplate>), GraphMutationTextError> {
        self.checked_expression_scoped(
            &mut ExpressionColumns::Resolved(resolve),
            ExpressionBoundary::Operand,
            true,
        )
    }

    fn checked_expression(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        predicates: bool,
    ) -> Result<Operand, GraphMutationTextError> {
        self.checked_expression_with_boundary(
            columns,
            if predicates {
                ExpressionBoundary::Whole
            } else {
                ExpressionBoundary::Operand
            },
        )
    }

    fn checked_expression_with_boundary(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        boundary: ExpressionBoundary,
    ) -> Result<Operand, GraphMutationTextError> {
        self.checked_expression_scoped(columns, boundary, false)
            .map(|(operand, _)| operand)
    }

    /// One expression with its own let sink: `lets` admits composite
    /// operands, and a nested expression never sees or fills the enclosing
    /// expression's slots.
    fn checked_expression_scoped(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        boundary: ExpressionBoundary,
        lets: bool,
    ) -> Result<(Operand, Vec<ReadValueTemplate>), GraphMutationTextError> {
        let outer = core::mem::replace(&mut self.lets, lets.then(Vec::new));
        let operand = self.checked_expression_body(columns, boundary);
        let slots = core::mem::replace(&mut self.lets, outer).unwrap_or_default();
        operand.map(|operand| (operand, slots))
    }

    fn checked_expression_body(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        boundary: ExpressionBoundary,
    ) -> Result<Operand, GraphMutationTextError> {
        let at = self.current.at;
        let mut parsed = Vec::new();
        // A Product ends below the comparison level, so no composite
        // comparison starts atop it (comparison_start): it is a list sum's
        // operand. An Operand's caller owns the comparisons around it, but
        // its first operand may still begin one composite comparison, read
        // whole (`WITH x WHERE [1] = x`, `[1] IN l`).
        match boundary {
            ExpressionBoundary::Product => {
                self.comparison_start = usize::MAX;
                self.predicate_start = usize::MAX;
            }
            ExpressionBoundary::Operand => {
                self.comparison_start = if self.comparison_right_at == at {
                    usize::MAX
                } else {
                    at
                };
                self.predicate_start = at;
            }
            ExpressionBoundary::Whole | ExpressionBoundary::Predicate => {}
        }
        match boundary {
            ExpressionBoundary::Whole => self.scalar_boolean(columns, 0, &mut parsed)?,
            // The graph Boolean parser owns AND/OR between its leaves. Consuming
            // them here would regroup A AND scalar(B) OR C as A AND (B OR C).
            // Parentheses still parse their complete internal Boolean expression.
            ExpressionBoundary::Predicate => self.scalar_negation(columns, 0, &mut parsed)?,
            // HAVING owns comparisons and Boolean operators around each operand.
            ExpressionBoundary::Operand => self.scalar_concat(columns, 0, &mut parsed)?,
            ExpressionBoundary::Product => self.integer_product(columns, 0, &mut parsed)?,
        }
        // A lone list element is a one-instruction program, not an atom.
        if parsed.len() == 1 && matches!(parsed[0], ParsedOp::Atom(..)) {
            let ParsedOp::Atom(value, _) = parsed.pop().expect("one parsed operand") else {
                unreachable!("operators and CASE also contain their operands")
            };
            // Preserve all prior scalar assignments and their transcript bytes.
            // An arithmetic operator/function, not parentheses, selects i64.
            return Ok(value);
        }
        // The body of a Let reads the enclosing row extended by its slots, so
        // an enclosing element sits `slots` further from the end.
        let slots = self.lets.as_ref().map_or(0, Vec::len);
        let mut program = Vec::with_capacity(parsed.len());
        for op in parsed {
            program.push(match op {
                ParsedOp::Bound(GraphIntegerOp::Local(offset)) => {
                    MutationIntegerTemplateOp::Bound(GraphIntegerOp::Local(offset + slots))
                }
                ParsedOp::LetRef(slot) => {
                    MutationIntegerTemplateOp::Bound(GraphIntegerOp::Local(slots - 1 - slot))
                }
                ParsedOp::Bound(op) => MutationIntegerTemplateOp::Bound(op),
                ParsedOp::ParameterField { index, keys, at } => {
                    MutationIntegerTemplateOp::ParameterField { index, keys, at }
                }
                ParsedOp::ListMembers { index, at } => {
                    MutationIntegerTemplateOp::ListMembers { index, at }
                }
                ParsedOp::RegexTemplate(op) => op,
                ParsedOp::Unary(op) => MutationIntegerTemplateOp::Bound(GraphIntegerOp::Unary(op)),
                ParsedOp::Binary(op) => {
                    MutationIntegerTemplateOp::Bound(GraphIntegerOp::Binary(op))
                }
                ParsedOp::Coalesce => MutationIntegerTemplateOp::Bound(GraphIntegerOp::Coalesce),
                ParsedOp::Atom(Operand::Column(column), at) => {
                    // Refuse only columns that can never hold a scalar. A
                    // dynamically typed column (an UNWIND element, an Any
                    // projection) is checked per value by the evaluator, which
                    // answers a typed NonScalar/NonInteger error, never a panic.
                    if let ExpressionColumns::Row(schema) = columns
                        && !schema[column].1.is_scalar_like()
                        && schema[column].1 != crate::GraphSetColumnType::Any
                    {
                        return Err(failure(at, GraphMutationTextErrorKind::IntegerOperand));
                    }
                    MutationIntegerTemplateOp::Bound(GraphIntegerOp::ScalarColumn(column))
                }
                ParsedOp::Atom(Operand::Literal(value), _) => MutationIntegerTemplateOp::Bound(
                    GraphIntegerOp::Scalar(value.predicate(IntegerComparison::Equal)),
                ),
                ParsedOp::Atom(Operand::Number(Number::Literal(value)), at) => {
                    MutationIntegerTemplateOp::Bound(GraphIntegerOp::Scalar(
                        scalar(value, at)?.predicate(IntegerComparison::Equal),
                    ))
                }
                ParsedOp::Atom(Operand::Number(Number::Parameter(index)), at) => {
                    // This compiler also serves text and Boolean expressions.
                    // Binding substitutes the declared scalar and validates its
                    // operator context with GraphIntegerExpression::prepare_scalar.
                    let parameter_type = self.syntax.parameters[index].parameter_type;
                    if !matches!(
                        parameter_type,
                        GqlParameterType::Int64 | GqlParameterType::Scalar(_)
                    ) {
                        return Err(failure(at, GraphMutationTextErrorKind::IntegerOperand));
                    }
                    MutationIntegerTemplateOp::Parameter { index, at }
                }
                ParsedOp::Atom(Operand::Integer { .. }, _) => {
                    unreachable!("atoms never recurse into expression preparation")
                }
            });
        }
        // Validate declared scalar kinds before catalog access. These values
        // are type witnesses only; preparation never executes the program.
        let mut noninteger_parameter = None;
        let shape: Vec<_> = program
            .iter()
            .map(|op| match op {
                MutationIntegerTemplateOp::Bound(GraphIntegerOp::Local(offset)) => {
                    // A private let slot is not a lexical list element. Only
                    // the latter has a source-domain proof, and only this
                    // temporary shape substitutes the type witness. Runtime
                    // locals, nullable values and short circuiting are intact.
                    Ok(offset
                        .checked_sub(slots)
                        .and_then(|offset| self.element_scalar_kind(offset))
                        .and_then(scalar_type_witness)
                        .unwrap_or(GraphIntegerOp::Local(*offset)))
                }
                MutationIntegerTemplateOp::Bound(op) => Ok(op.clone()),
                MutationIntegerTemplateOp::ParameterField { .. } => {
                    // A field's kind is known only after the Map argument is
                    // bound. NULL checks structure without assuming an integer
                    // or text domain; bind_integer validates the actual scalar.
                    Ok(GraphIntegerOp::Literal(None))
                }
                // The members arrive at binding; an empty membership has the
                // same shape (one operand in, one Boolean out).
                MutationIntegerTemplateOp::ListMembers { .. } => {
                    Ok(GraphIntegerOp::InList { members: 0 })
                }
                MutationIntegerTemplateOp::RegexParameter { .. } => Ok(regex_parameter_shape()),
                MutationIntegerTemplateOp::Parameter { index, at } => {
                    let kind = self.syntax.parameters[*index].parameter_type;
                    let kind = match kind {
                        GqlParameterType::Int64 => CanonicalScalarKind::Int,
                        GqlParameterType::Scalar(kind) => kind,
                        _ => return Err(failure(*at, GraphMutationTextErrorKind::IntegerOperand)),
                    };
                    if !matches!(kind, CanonicalScalarKind::Int | CanonicalScalarKind::Null) {
                        noninteger_parameter.get_or_insert(*at);
                    }
                    scalar_type_witness(kind)
                        .ok_or_else(|| failure(*at, GraphMutationTextErrorKind::IntegerOperand))
                }
            })
            .collect::<Result<_, _>>()?;
        GraphIntegerExpression::prepare_scalar(&shape).map_err(|error| {
            if matches!(error, GraphIntegerBuildError::OperandType { .. })
                && let Some(parameter_at) = noninteger_parameter
            {
                failure(parameter_at, GraphMutationTextErrorKind::IntegerOperand)
            } else {
                failure(at, GraphMutationTextErrorKind::IntegerExpression(error))
            }
        })?;
        Ok(Operand::Integer { program, at })
    }

    fn scalar_boolean(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
    ) -> Result<(), GraphMutationTextError> {
        self.scalar_exclusive(columns, depth, program)?;
        while self.take_word("OR")? {
            let at = self.current.at;
            self.boolean_operand_at = at;
            self.scalar_exclusive(columns, depth, program)?;
            emit(program, ParsedOp::Bound(GraphIntegerOp::Or), at)?;
        }
        Ok(())
    }

    /// `XOR` binds tighter than `OR` and looser than `AND`, as in openCypher.
    fn scalar_exclusive(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
    ) -> Result<(), GraphMutationTextError> {
        self.scalar_conjunction(columns, depth, program)?;
        while self.take_word("XOR")? {
            let at = self.current.at;
            self.boolean_operand_at = at;
            self.scalar_conjunction(columns, depth, program)?;
            emit(program, ParsedOp::Bound(GraphIntegerOp::Xor), at)?;
        }
        Ok(())
    }

    fn scalar_conjunction(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
    ) -> Result<(), GraphMutationTextError> {
        self.scalar_negation(columns, depth, program)?;
        while self.is_word("AND") {
            // Scoped EXISTS is owned by the graph clause parser. An
            // expression with let slots (a projection's) reads `exists(...)`
            // itself, through one (fgdb-8tb9l).
            let mut lexer = self.lexer.clone();
            let mut next = lexer.next()?;
            if matches!(next.kind, TokenKind::Word(word) if word.eq_ignore_ascii_case("NOT")) {
                next = lexer.next()?;
            }
            if self.lets.is_none()
                && matches!(next.kind, TokenKind::Word(word) if word.eq_ignore_ascii_case("EXISTS"))
            {
                break;
            }
            self.advance()?;
            let at = self.current.at;
            self.boolean_operand_at = at;
            self.scalar_negation(columns, depth, program)?;
            emit(program, ParsedOp::Bound(GraphIntegerOp::And), at)?;
        }
        Ok(())
    }

    fn scalar_negation(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
    ) -> Result<(), GraphMutationTextError> {
        if depth > MAX_INTEGER_NESTING {
            return Err(failure(
                self.current.at,
                GraphMutationTextErrorKind::IntegerNesting {
                    limit: MAX_INTEGER_NESTING,
                },
            ));
        }
        if self.is_word("NOT") && !matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'.'))
        {
            let at = self.current.at;
            self.advance()?;
            self.boolean_operand_at = self.current.at;
            self.scalar_negation(columns, depth + 1, program)?;
            return emit(program, ParsedOp::Bound(GraphIntegerOp::Not), at);
        }
        self.scalar_comparison(columns, depth, program)
    }

    /// openCypher's comparison level: `=`, `<>`, `<`, `>`, `<=`, `>=` between
    /// predicate-level operands. A chain compares neighbours: `a < b <= c` is
    /// `a < b AND b <= c` (TCK Comparison3, Comparison4 [1]). The string, list
    /// and null predicates bind tighter, so `a = b IS NULL` is `a = (b IS
    /// NULL)` and `a = b IN [..]` is `a = (b IN [..])` (TCK Precedence1 [8],
    /// [11]).
    fn scalar_comparison(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
    ) -> Result<(), GraphMutationTextError> {
        self.comparison_start = self.current.at;
        self.scalar_predicate(columns, depth, program)?;
        if matches!(
            self.current.kind,
            TokenKind::Punct(b'=' | b'!' | b'<' | b'>')
        ) {
            self.comparison_tail(columns, depth, program)?;
        }
        Ok(())
    }

    // The operator loops of the levels below are out of line, each entered
    // only at its operator: these levels repeat once per nested parenthesis
    // up to MAX_INTEGER_NESTING, and a loop's locals and temporaries would
    // widen every frame of a deeply parenthesized operand.

    /// The comparisons after a comparison level's first operand.
    #[inline(never)]
    fn comparison_tail(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
    ) -> Result<(), GraphMutationTextError> {
        // A right operand, or a chained comparison's re-read left one, never
        // starts a composite comparison (comparison_start).
        self.comparison_start = usize::MAX;
        // Where the previous comparison's right operand starts, once one has
        // been read: a chained comparison reads it again as its left operand.
        let mut previous = None;
        while matches!(
            self.current.kind,
            TokenKind::Punct(b'=' | b'!' | b'<' | b'>')
        ) {
            let at = self.current.at;
            let chained = previous.is_some();
            if let Some(start) = previous {
                self.chained_operand(columns, depth, program, start)?;
            }
            let comparison = self.comparison()?;
            previous = Some(self.current.at);
            self.comparison_right_operand(columns, depth, program)?;
            emit(
                program,
                ParsedOp::Bound(GraphIntegerOp::Compare(comparison)),
                at,
            )?;
            if chained {
                emit(program, ParsedOp::Bound(GraphIntegerOp::And), at)?;
            }
        }
        Ok(())
    }

    /// The left operand of a chained comparison: the previous comparison's
    /// right operand, read again from `start`, its first token. The text is
    /// the same, so the reading ends where it ended before, at this
    /// comparison's operator, and the token count is left as it was. Out of
    /// line: scalar_comparison repeats once per nested parenthesis.
    #[inline(never)]
    fn chained_operand(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
        start: usize,
    ) -> Result<(), GraphMutationTextError> {
        let (resume, tokens) = (self.current.at, self.lexer.tokens);
        self.lexer = crate::graph_text::Lexer {
            text: self.lexer.text,
            at: start,
            tokens,
        };
        self.current = self.lexer.next()?;
        self.comparison_right_operand(columns, depth, program)?;
        debug_assert_eq!(
            self.current.at, resume,
            "a reread operand ends where it did"
        );
        self.lexer.tokens = tokens;
        Ok(())
    }

    /// A comparison's right operand, or a chained comparison's left one read
    /// again. A whole list or map (composite_right_operand) is a let slot,
    /// which the scalar program compares as the value language compares it
    /// (fgdb-bqri3): `n.tags = ['a']`, `x <> $map`, `x = l`. Anything else is
    /// a predicate-level operand. Out of line: comparison_tail and
    /// chained_operand repeat once per nested parenthesis.
    #[inline(never)]
    fn comparison_right_operand(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
    ) -> Result<(), GraphMutationTextError> {
        if self.lets.is_some() && self.composite_right_operand(self.routing_row(columns))? {
            let at = self.current.at;
            let nesting = self.let_base + depth + 1;
            let value = self.list_operand_value(columns, nesting, at)?;
            return self.let_slot(program, value, at);
        }
        self.scalar_predicate(columns, depth, program)
    }

    /// openCypher's string, list and null predicate level: STARTS WITH,
    /// ENDS WITH, CONTAINS, `=~`, [NOT] IN and IS [NOT] NULL, applied left to
    /// right to one concatenation-level operand.
    fn scalar_predicate(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
    ) -> Result<(), GraphMutationTextError> {
        self.predicate_start = self.current.at;
        if self.lets.is_some() && self.sum_has_list(columns)? {
            // IN binds below additive list concatenation (Precedence3):
            // parse the complete left list sum before deciding membership.
            let at = self.current.at;
            let nesting = self.let_base + depth + 1;
            let left = self.list_sum_value(columns, nesting, at)?;
            let membership = self.is_word("IN")
                || (self.is_word("NOT")
                    && matches!(
                        self.lexer.clone().next()?.kind,
                        TokenKind::Word(word) if word.eq_ignore_ascii_case("IN")
                    ));
            if membership {
                let negate = self.take_word("NOT")?;
                self.word("IN")?;
                let list = self.membership_list(columns, nesting, at)?;
                self.let_slot(
                    program,
                    ReadValueTemplate::In {
                        value: Box::new(left),
                        list: Box::new(list),
                    },
                    at,
                )?;
                if negate {
                    emit(program, ParsedOp::Bound(GraphIntegerOp::Not), at)?;
                }
            } else {
                self.let_slot(program, left, at)?;
                if self.is_punct(b'|') {
                    self.concat_tail(columns, depth, program)?;
                }
            }
        } else if !self.operand_membership(columns, depth, program)? {
            self.scalar_concat(columns, depth, program)?;
        }
        if matches!(
            self.current.kind,
            TokenKind::Word(_) | TokenKind::Punct(b'=')
        ) {
            self.predicate_tail(columns, depth, program)?;
        }
        Ok(())
    }

    /// The string, list and null predicates after a predicate level's operand.
    #[inline(never)]
    fn predicate_tail(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
    ) -> Result<(), GraphMutationTextError> {
        loop {
            let at = self.current.at;
            let op = if self.take_word("STARTS")? {
                self.word("WITH")?;
                Some(GraphIntegerOp::StartsWith)
            } else if self.take_word("ENDS")? {
                self.word("WITH")?;
                Some(GraphIntegerOp::EndsWith)
            } else if self.take_word("CONTAINS")? {
                Some(GraphIntegerOp::Contains)
            } else {
                None
            };
            if let Some(op) = op {
                self.scalar_concat(columns, depth, program)?;
                emit(program, ParsedOp::Bound(op), at)?;
                continue;
            }
            if self.is_word("IN")
                || (self.is_word("NOT")
                    && matches!(self.lexer.clone().next()?.kind,
                TokenKind::Word(word) if word.eq_ignore_ascii_case("IN")))
            {
                let negate = self.take_word("NOT")?;
                self.word("IN")?;
                if let TokenKind::Parameter(name) = self.current.kind
                    && matches!(self.parameter_types.get(name), Some(GqlParameterType::List))
                {
                    // `n.p IN $ids`: binding pushes the argument's members as
                    // the literal list's operands, so the same three-valued
                    // InList decides (fgdb-dn9q3).
                    let list_at = self.current.at;
                    let Number::Parameter(index) = self.number(GqlParameterType::List)? else {
                        unreachable!("the current native token is a parameter");
                    };
                    emit(program, ParsedOp::ListMembers { index, at: list_at }, at)?;
                } else {
                    self.punct(b'[', "[")?;
                    let mut members = 0;
                    if !self.take(b']')? {
                        loop {
                            self.scalar_concat(columns, depth + 1, program)?;
                            members += 1;
                            if self.take(b']')? {
                                break;
                            }
                            self.punct(b',', ",")?;
                        }
                    }
                    emit(
                        program,
                        ParsedOp::Bound(GraphIntegerOp::InList { members }),
                        at,
                    )?;
                }
                if negate {
                    emit(program, ParsedOp::Bound(GraphIntegerOp::Not), at)?;
                }
                continue;
            }
            if self.take_word("IS")? {
                let negate = self.take_word("NOT")?;
                self.word("NULL")?;
                emit(
                    program,
                    ParsedOp::Bound(GraphIntegerOp::IsNull(!negate)),
                    at,
                )?;
                continue;
            }
            // The row-predicate parser uses the same bounded operand owner.
            if self.is_punct(b'=')
                && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'~'))
            {
                let matcher = self.read_regex_pattern()?;
                emit(program, ParsedOp::RegexTemplate(matcher), at)?;
                continue;
            }
            break;
        }
        Ok(())
    }

    /// Read the pattern of one =~ operation. Literals compile at preparation;
    /// typed text/NULL parameters retain a hole until binding. Row predicates
    /// and scalar expressions share this owner, including errors and limits.
    pub(in crate::graph_text) fn read_regex_pattern(
        &mut self,
    ) -> Result<MutationIntegerTemplateOp, GraphPatternTextError> {
        self.punct(b'=', "=~")?;
        self.punct(b'~', "=~")?;
        let at = self.current.at;
        let expected = |item| error(at, GraphPatternTextErrorKind::Expected(item));
        if let TokenKind::Parameter(name) = self.current.kind {
            let kind = self
                .parameter_types
                .get(name)
                .copied()
                .unwrap_or(GqlParameterType::Scalar(CanonicalScalarKind::Text));
            if !matches!(
                kind,
                GqlParameterType::Scalar(CanonicalScalarKind::Text | CanonicalScalarKind::Null)
            ) {
                return Err(expected("a text or NULL regular-expression parameter"));
            }
            let Number::Parameter(index) = self.number(kind)? else {
                unreachable!("the current native token is a parameter")
            };
            return Ok(MutationIntegerTemplateOp::RegexParameter { index, at });
        }
        let TokenKind::Quoted(raw) = self.current.kind else {
            return Err(expected(
                "a regular-expression text literal or parameter after =~",
            ));
        };
        let CanonicalScalar::Text(pattern) = crate::graph_text::literal::text_scalar(raw, at)?
        else {
            return Err(expected("a regular-expression text literal after =~"));
        };
        let regex = crate::regex::CompiledRegex::compile(pattern.as_str())
            .map_err(|_| expected("a regular expression in fgdb regex profile 1"))?;
        self.advance()?;
        Ok(MutationIntegerTemplateOp::Bound(GraphIntegerOp::Matches(
            Box::new(regex),
        )))
    }

    fn scalar_concat(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
    ) -> Result<(), GraphMutationTextError> {
        self.integer_sum(columns, depth, program)?;
        if self.is_punct(b'|') {
            self.concat_tail(columns, depth, program)?;
        }
        Ok(())
    }

    /// The `||` concatenations after a concatenation level's operand.
    #[inline(never)]
    fn concat_tail(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
    ) -> Result<(), GraphMutationTextError> {
        // Only `||` continues an expression. A lone `|` ends it: it separates
        // a list comprehension's predicate from its projection (fgdb-20foe).
        while self.is_punct(b'|')
            && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'|'))
        {
            self.advance()?;
            let at = self.current.at;
            self.punct(b'|', "||")?;
            self.integer_sum(columns, depth, program)?;
            emit(program, ParsedOp::Bound(GraphIntegerOp::Concat), at)?;
        }
        Ok(())
    }

    fn integer_sum(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
    ) -> Result<(), GraphMutationTextError> {
        if self.lets.is_some() && self.list_sum_here(columns, depth, program)? {
            return Ok(());
        }
        self.integer_product(columns, depth, program)?;
        if matches!(self.current.kind, TokenKind::Punct(b'+' | b'-')) {
            self.sum_tail(columns, depth, program)?;
        }
        Ok(())
    }

    /// The `+` and `-` operands after a sum level's first product.
    #[inline(never)]
    fn sum_tail(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
    ) -> Result<(), GraphMutationTextError> {
        loop {
            let at = self.current.at;
            let op = if self.take(b'+')? {
                GraphIntegerBinary::Add
            } else if self.take(b'-')? {
                GraphIntegerBinary::Subtract
            } else {
                break;
            };
            if matches!(op, GraphIntegerBinary::Subtract) {
                self.require_numeric_local(program.last(), at)?;
            }
            let right = program.len();
            self.integer_product(columns, depth, program)?;
            if matches!(op, GraphIntegerBinary::Subtract) {
                self.require_numeric_local(program.last(), at)?;
            }
            // openCypher `+` concatenates when either operand is statically
            // text (fgdb-j687q), compiling to exactly the program `||` does.
            // Over operands of unknown type, Add concatenates when a value is
            // text, and a text/integer mix is the typed Concat operand refusal.
            // A parameter declared STRING is as static as a text literal.
            let concat = matches!(op, GraphIntegerBinary::Add)
                && [program[..right].last(), program.last()]
                    .into_iter()
                    .any(|root| {
                        static_text(root) || self.text_parameter(root) || self.text_element(root)
                    });
            if concat {
                emit(program, ParsedOp::Bound(GraphIntegerOp::Concat), at)?;
            } else {
                emit(program, ParsedOp::Binary(op), at)?;
            }
        }
        Ok(())
    }
    fn integer_product(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
    ) -> Result<(), GraphMutationTextError> {
        self.integer_unary(columns, depth, program)?;
        if self.is_punct(b'^') {
            self.power_tail(columns, depth, program)?;
        }
        if matches!(self.current.kind, TokenKind::Punct(b'*' | b'/' | b'%')) {
            self.product_tail(columns, depth, program)?;
        }
        Ok(())
    }

    fn require_numeric_local(
        &self,
        operand: Option<&ParsedOp>,
        at: usize,
    ) -> Result<(), GraphMutationTextError> {
        if let Some(ParsedOp::Bound(GraphIntegerOp::Local(offset))) = operand
            && *offset < self.elements.len()
            && self
                .nonnumeric_elements
                .contains(&(self.elements.len() - 1 - offset))
        {
            return Err(failure(
                at,
                GraphMutationTextErrorKind::Query(GraphPatternTextErrorKind::InvalidArgumentType(
                    "an arithmetic operand",
                )),
            ));
        }
        Ok(())
    }

    /// The `*`, `/` and `%` operands after a product level's first factor.
    #[inline(never)]
    fn product_tail(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
    ) -> Result<(), GraphMutationTextError> {
        loop {
            let at = self.current.at;
            let op = if self.take(b'*')? {
                GraphIntegerBinary::Multiply
            } else if self.take(b'/')? {
                GraphIntegerBinary::Divide
            } else if self.take(b'%')? {
                GraphIntegerBinary::Remainder
            } else {
                break;
            };
            self.require_numeric_local(program.last(), at)?;
            self.integer_unary(columns, depth, program)?;
            if self.is_punct(b'^') {
                self.power_tail(columns, depth, program)?;
            }
            self.require_numeric_local(program.last(), at)?;
            emit(program, ParsedOp::Binary(op), at)?;
        }
        Ok(())
    }

    /// openCypher `^` after a unary operand, left-associative and binding
    /// tighter than `*`, `/` and `%`, looser than a sign: `-3 ^ 2` is
    /// `(-3) ^ 2`, `4 ^ 3 ^ 2` is `(4 ^ 3) ^ 2` (TCK Precedence2). Out of line,
    /// and entered only at a `^`, so the per-parenthesis frames are unchanged.
    #[inline(never)]
    fn power_tail(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
    ) -> Result<(), GraphMutationTextError> {
        while self.is_punct(b'^') {
            let at = self.current.at;
            self.require_numeric_local(program.last(), at)?;
            self.advance()?;
            self.integer_unary(columns, depth, program)?;
            self.require_numeric_local(program.last(), at)?;
            emit(program, ParsedOp::Bound(GraphIntegerOp::Power), at)?;
        }
        Ok(())
    }

    /// Whether length(...) uses the scalar program's dynamic value overload.
    /// A list element or a row of unknown type may hold either text or a path.
    /// A statically known MATCH path, carried path read or Path row column
    /// stays with its graph-function reader. Nothing is consumed. Out of line:
    /// integer_unary repeats once per nested parenthesis.
    #[inline(never)]
    fn text_length_call(
        &self,
        columns: &ExpressionColumns<'_, 'a>,
    ) -> Result<bool, GraphPatternTextError> {
        if !self.is_word("LENGTH") {
            return Ok(false);
        }
        let Some(argument) = Self::length_argument(self.lexer.clone())? else {
            return Ok(false);
        };
        let Some(name) = argument else {
            return Ok(true);
        };
        if self.elements.contains(&name) {
            return Ok(true);
        }
        let carried = self.boundary_reads.as_ref().is_some_and(|boundary| {
            (boundary.functions.iter())
                .any(|&(read, function, _)| read == name && function == GraphPathFunction::Length)
        });
        let row_path = match columns {
            ExpressionColumns::Row(schema) => schema.iter().any(|(column, kind)| {
                column.text == name && *kind == crate::GraphSetColumnType::Path
            }),
            _ => false,
        };
        Ok(!self.syntax.names_path(name)
            && !self.write_paths.contains(&name)
            && !carried
            && !row_path)
    }

    /// A carried path is already a value, so its length needs no graph read.
    /// Compose the existing governed path-relationship and size operators;
    /// their temporary list and per-edge work retain the caller's allowance.
    /// Created paths in a write's first head stay with that head's own resolver.
    #[inline(never)]
    fn row_path_length_slot(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        program: &mut Vec<ParsedOp>,
        at: usize,
    ) -> Result<bool, GraphMutationTextError> {
        if self.lets.is_none() || !(self.is_word("LENGTH") || self.is_word("PATH_LENGTH")) {
            return Ok(false);
        }
        let Some(Some(name)) = Self::length_argument(self.lexer.clone())? else {
            return Ok(false);
        };
        if self.elements.contains(&name) {
            return Ok(false);
        }
        let Some(column) = self.routing_row(columns).and_then(|schema| {
            // A resolved scope lends a separate domain table. Its aliases
            // must not inherit a graph boundary's visibility merely because
            // the two unrelated tables happen to have the same width. The
            // resolver still admits each actual name and column below.
            let visible = if matches!(columns, ExpressionColumns::Row(_)) {
                self.visible_width(schema)
            } else {
                schema.len()
            };
            schema[..visible].iter().position(|(binding, kind)| {
                binding.text == name && *kind == crate::GraphSetColumnType::Path
            })
        }) else {
            return Ok(false);
        };
        self.advance()?;
        self.punct(b'(', "(")?;
        let column = match columns {
            ExpressionColumns::Resolved(resolve) => resolve(self)?
                .ok_or_else(|| error(at, GraphPatternTextErrorKind::UnknownVariable))?,
            ExpressionColumns::Row(_) => {
                self.name()?;
                column
            }
            ExpressionColumns::Graph(_) => unreachable!("only typed row paths route here"),
        };
        self.punct(b')', ")")?;
        self.let_slot(
            program,
            ReadValueTemplate::Size(Box::new(ReadValueTemplate::Function {
                function: crate::GraphValueFunction::PathRelationships,
                argument: Box::new(ReadValueTemplate::Column(column)),
            })),
            at,
        )?;
        Ok(true)
    }

    /// openCypher pi() and e(), just after their `(`: the binary64 nearest
    /// each constant. False, with nothing consumed, for any other function.
    /// Out of line: integer_unary repeats once per nested parenthesis.
    #[inline(never)]
    fn constant_function(
        &mut self,
        function: &str,
        program: &mut Vec<ParsedOp>,
        at: usize,
    ) -> Result<bool, GraphMutationTextError> {
        let constant = if function.eq_ignore_ascii_case("PI") {
            core::f64::consts::PI
        } else if function.eq_ignore_ascii_case("E") {
            core::f64::consts::E
        } else {
            return Ok(false);
        };
        self.punct(b')', ")")?;
        let value = crate::GqlScalarParameter::new(CanonicalScalar::Float(
            fgdb_types::CanonicalF64::new(constant),
        ))
        .map_err(|_| failure(at, GraphMutationTextErrorKind::IntegerOperand))?;
        emit(
            program,
            ParsedOp::Bound(GraphIntegerOp::Scalar(
                value.predicate(IntegerComparison::Equal),
            )),
            at,
        )?;
        Ok(true)
    }

    fn integer_unary(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
    ) -> Result<(), GraphMutationTextError> {
        let at = self.current.at;
        if depth > MAX_INTEGER_NESTING {
            return Err(failure(
                at,
                GraphMutationTextErrorKind::IntegerNesting {
                    limit: MAX_INTEGER_NESTING,
                },
            ));
        }
        if self.starts_integer_case(self.routing_row(columns))? {
            if self.lets.is_some() && self.list_case_here(columns, depth, program, at)? {
                return Ok(());
            }
            let start = self.collected_scalar_calls;
            self.advance()?;
            self.integer_case(columns, depth + 1, program, at)?;
            return self.admit_lazy_collected_calls(start, at);
        }
        // -9223372036854775808 is one legal signed literal, not negation of
        // an unrepresentable positive integer. Other signs are checked unary
        // IR, including `-2.5`: negation of a float literal.
        // A signed literal compared with an open value must enter the value
        // comparison before unary parsing moves past its comparison boundary.
        if self.is_punct(b'-')
            && self.lets.is_some()
            && !(self.having_operand && self.let_base + depth == 0)
            && self.comparison_start == at
            && self.open_element_compared(self.route(columns))?
        {
            return self.composite_comparison(columns, depth, program, at, false);
        }
        let signed_literal = self.is_punct(b'-')
            && matches!(self.lexer.clone().next()?.kind, TokenKind::Digits(_))
            && self.scan_float_literal()?.is_none();
        if (self.is_punct(b'+') || self.is_punct(b'-')) && !signed_literal {
            let op = if self.is_punct(b'+') {
                GraphIntegerUnary::Plus
            } else {
                GraphIntegerUnary::Negate
            };
            self.advance()?;
            self.integer_unary(columns, depth + 1, program)?;
            self.require_numeric_local(program.last(), at)?;
            return emit(program, ParsedOp::Unary(op), at);
        }
        // A bare pattern in a Boolean position is its existence test, read
        // through a let slot as `exists(...)` is (pattern_count).
        if self.boolean_operand_at == at && self.bare_pattern_follows() {
            return self.composite_slot(columns, depth, program, at);
        }
        // Grouping a value does not detach its postfix reads. Consume the
        // whole factor through the value reader before ordinary parentheses
        // would stop at `)` and leave `(COLLECT(item))[0].p` unfinished.
        if self.lets.is_some() && self.parenthesized_postfix_value()? {
            return self.composite_slot(columns, depth, program, at);
        }
        if self.take(b'(')? {
            // `NOT ((a)-->(b))`: the Boolean position is inside the parentheses.
            if self.boolean_operand_at == at {
                self.boolean_operand_at = self.current.at;
            }
            self.scalar_boolean(columns, depth + 1, program)?;
            self.punct(b')', ")")?;
            return Ok(());
        }
        // A list or map literal compared with `=`, `<>`, `!=` or IN is one
        // three-valued comparison in the value language (fgdb-9cawv), read
        // only from the operand that starts its comparison level. HAVING
        // consumes its own outer comparison, including between two aliases.
        if self.lets.is_some()
            && !(self.having_operand && self.let_base + depth == 0)
            && (self.comparison_start == at || self.predicate_start == at)
            && self.composite_comparison_follows(columns, self.comparison_start == at)?
        {
            return self.composite_comparison(columns, depth, program, at, false);
        }
        // A composite operand evaluates as a let slot of this expression
        // (fgdb-o5o9t), read like a list element.
        if self.lets.is_some() && self.composite_let_operand_here(columns, depth)? {
            return self.composite_slot(columns, depth, program, at);
        }
        if self.row_entry_slot(columns, program, at)? {
            return Ok(());
        }
        // `n[key]` of a MATCH element reads through a let slot too (Graph7).
        if self.lets.is_some()
            && matches!(columns, ExpressionColumns::Graph(_))
            && self.element_subscript_follows()?
        {
            return self.composite_slot(columns, depth, program, at);
        }
        if self.null_graph_function(program, at)? {
            return Ok(());
        }
        if self.row_path_length_slot(columns, program, at)? {
            return Ok(());
        }
        if self.scalar_function_call(columns, depth, program, at)? {
            return Ok(());
        }
        if self.parameter_field_operand(program, at)? {
            return Ok(());
        }
        if self.list_element_operand(program, at)? {
            return Ok(());
        }
        if self.identity_operand(columns, program, at)? {
            return Ok(());
        }
        if self.element_null_operand(columns, program, at, depth)? {
            return Ok(());
        }
        if self.label_test_operand(columns, program, at)? {
            return Ok(());
        }
        self.plain_operand(columns, program, at)
    }

    /// Whether the operand here is a composite read through a let slot
    /// (fgdb-o5o9t): a let operand, a collected aggregate in a resolved
    /// scope, or a labels()/type()/keys()/properties() call over a value.
    /// Nothing is consumed.
    #[inline(never)]
    fn composite_let_operand_here(
        &self,
        columns: &ExpressionColumns<'_, 'a>,
        depth: usize,
    ) -> Result<bool, GraphPatternTextError> {
        let row = self.routing_row(columns);
        let collected = matches!(columns, ExpressionColumns::Resolved(_))
            && (self.collected_aggregate_call()? || self.aggregate_postfix_operand()?);
        let metadata = self
            .value_metadata_call(
                matches!(columns, ExpressionColumns::Graph(_)),
                row.unwrap_or(&[]),
            )?
            .is_some();
        // HAVING owns its outer null test. Resolve the complete grouping key
        // through the operand reader without re-entering the same null test.
        let composite_null = !(self.having_operand && self.let_base + depth == 0)
            && self.predicate_start == self.current.at
            && self.starts_composite_null(row)?;
        Ok(self.let_operand_here(self.route(columns))? || collected || metadata || composite_null)
    }

    /// The operand every other form leaves: a property, column or row
    /// value read through the scope's own operand rules.
    #[inline(never)]
    fn plain_operand(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        program: &mut Vec<ParsedOp>,
        at: usize,
    ) -> Result<(), GraphMutationTextError> {
        let operand = match columns {
            ExpressionColumns::Graph(columns) => self.mutation_operand(columns)?,
            ExpressionColumns::Row(schema) => self.row_operand(schema)?,
            ExpressionColumns::Resolved(resolve) => match resolve(self)? {
                // `.key` after a resolved value reads its entry through a let
                // slot, as a row scope's row_entry_slot does: an imported
                // map's `row.key` beside MATCH reads (fgdb-0s2pq). Other
                // resolver scopes keep their own entry rules.
                Some(column) if self.lets.is_some() && self.resolved_entries => {
                    match self.map_entries(ReadValueTemplate::Column(column))? {
                        ReadValueTemplate::Column(column) => Operand::Column(column),
                        entry => return self.let_slot(program, entry, at),
                    }
                }
                Some(column) => Operand::Column(column),
                None => self.row_operand(&[])?,
            },
        };
        emit(program, ParsedOp::Atom(operand, at), at)
    }

    /// A scalar function call at the current token (`upper(x)`,
    /// `substring(s, 1)`, `coalesce(a, b)`), consumed whole. False, with
    /// nothing consumed, when no such call starts here. Out of line, like the
    /// other operand forms below: integer_unary repeats once per nested
    /// parenthesis or CASE, and every operand form it held inline cost each
    /// level its temporaries (a 65-deep CASE overflowed the 2 MiB test stack
    /// at 17.5 KiB per integer_unary frame).
    #[inline(never)]
    fn scalar_function_call(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
        at: usize,
    ) -> Result<bool, GraphMutationTextError> {
        let function = if (crate::graph_text::SCALAR_FUNCTIONS
            .iter()
            .any(|name| self.is_word(name))
            || self.text_length_call(columns)?)
            && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'('))
        {
            let TokenKind::Word(name) = self.current.kind else {
                unreachable!("checked function word")
            };
            name
        } else {
            return Ok(false);
        };
        self.scalar_function_arguments(columns, depth, program, function, at)?;
        Ok(true)
    }

    /// The parenthesized arguments of the scalar function `function`, whose
    /// name is the current token, and the instruction that applies it.
    #[inline(never)]
    fn scalar_function_arguments(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        depth: usize,
        program: &mut Vec<ParsedOp>,
        function: &'a str,
        at: usize,
    ) -> Result<(), GraphMutationTextError> {
        let start = self.collected_scalar_calls;
        self.advance()?;
        self.punct(b'(', "(")?;
        if self.constant_function(function, program, at)? {
            return Ok(());
        }
        // An argument is a whole expression, comparisons and Boolean
        // operators included (`toString(1 < 0)`, TCK TypeConversion4 [3]),
        // exactly as inside parentheses.
        self.scalar_boolean(columns, depth + 1, program)?;
        let spelled =
            |names: [&str; 2]| names.iter().any(|name| function.eq_ignore_ascii_case(name));
        let text_op = if spelled(["UPPER", "TOUPPER"]) {
            Some(GraphIntegerOp::Upper)
        } else if spelled(["LOWER", "TOLOWER"]) {
            Some(GraphIntegerOp::Lower)
        } else if function.eq_ignore_ascii_case("TRIM") {
            Some(GraphIntegerOp::Trim)
        } else if function.eq_ignore_ascii_case("LTRIM") {
            Some(GraphIntegerOp::LTrim)
        } else if function.eq_ignore_ascii_case("RTRIM") {
            Some(GraphIntegerOp::RTrim)
        } else if function.eq_ignore_ascii_case("TOSTRING") {
            Some(GraphIntegerOp::ToText)
        } else if function.eq_ignore_ascii_case("TOINTEGER") {
            Some(GraphIntegerOp::ToInteger)
        } else if function.eq_ignore_ascii_case("TOBOOLEAN") {
            Some(GraphIntegerOp::ToBoolean)
        } else if function.eq_ignore_ascii_case("SIZE") {
            Some(GraphIntegerOp::Size)
        } else if function.eq_ignore_ascii_case("CHAR_LENGTH") {
            Some(GraphIntegerOp::CharLength)
        } else if function.eq_ignore_ascii_case("LENGTH") {
            Some(GraphIntegerOp::Length)
        } else {
            None
        };
        if let Some(op) = text_op {
            self.punct(b')', ")")?;
            return emit(program, ParsedOp::Bound(op), at);
        }
        if let Some(numeric) = GraphNumericFunction::named(function) {
            // toFloat additionally accepts text. Other numeric functions
            // cannot consume a proved nonnumeric collection element, even
            // when its domain is a non-scalar list/map mixture.
            if numeric != GraphNumericFunction::ToFloat {
                self.require_numeric_local(program.last(), at)?;
            }
            // Neo4j's round(value, precision).
            if numeric == GraphNumericFunction::Round && self.take(b',')? {
                self.scalar_boolean(columns, depth + 1, program)?;
                self.require_numeric_local(program.last(), at)?;
                self.punct(b')', ")")?;
                return emit(program, ParsedOp::Bound(GraphIntegerOp::RoundTo), at);
            }
            self.punct(b')', ")")?;
            return emit(
                program,
                ParsedOp::Bound(GraphIntegerOp::Numeric(numeric)),
                at,
            );
        }
        // GQL/SQL SUBSTRING(s FROM start [FOR length]) counts from 1;
        // the openCypher comma form substring(s, start [, length]) counts
        // from 0 (fgdb-qkeq2). Without a length, the rest of the text.
        if function.eq_ignore_ascii_case("SUBSTRING") {
            let sql = self.take_word("FROM")?;
            if !sql {
                self.punct(b',', ", or FROM")?;
            }
            self.scalar_boolean(columns, depth + 1, program)?;
            if self.take(b')')? {
                let op = if sql {
                    GraphIntegerOp::SubstringFrom
                } else {
                    GraphIntegerOp::CypherSubstringToEnd
                };
                return emit(program, ParsedOp::Bound(op), at);
            }
            if sql {
                self.word("FOR")?;
            } else {
                self.punct(b',', ",")?;
            }
            self.scalar_boolean(columns, depth + 1, program)?;
            self.punct(b')', ")")?;
            let op = if sql {
                GraphIntegerOp::Substring
            } else {
                GraphIntegerOp::CypherSubstring
            };
            return emit(program, ParsedOp::Bound(op), at);
        }
        if function.eq_ignore_ascii_case("ABS") {
            self.require_numeric_local(program.last(), at)?;
            self.punct(b')', ")")?;
            return emit(program, ParsedOp::Unary(GraphIntegerUnary::Abs), at);
        }
        // COALESCE accepts one or more operands. Its unary scalar form is
        // the operand itself; binary functions below still require a comma.
        if function.eq_ignore_ascii_case("COALESCE") && self.take(b')')? {
            return self.admit_lazy_collected_calls(start, at);
        }
        if function.eq_ignore_ascii_case("ATAN2") {
            self.require_numeric_local(program.last(), at)?;
        }
        self.punct(b',', ",")?;
        self.scalar_boolean(columns, depth + 1, program)?;
        if function.eq_ignore_ascii_case("NULLIF") {
            self.punct(b')', ")")?;
            return emit(program, ParsedOp::Binary(GraphIntegerBinary::NullIf), at);
        }
        if function.eq_ignore_ascii_case("ATAN2") {
            self.require_numeric_local(program.last(), at)?;
            self.punct(b')', ")")?;
            return emit(program, ParsedOp::Bound(GraphIntegerOp::Atan2), at);
        }
        // openCypher left/right(text, length), replace(text, search,
        // replacement) (fgdb-20foe).
        if spelled(["LEFT", "RIGHT"]) {
            self.punct(b')', ")")?;
            let op = if function.eq_ignore_ascii_case("LEFT") {
                GraphIntegerOp::Left
            } else {
                GraphIntegerOp::Right
            };
            return emit(program, ParsedOp::Bound(op), at);
        }
        if function.eq_ignore_ascii_case("REPLACE") {
            self.punct(b',', ",")?;
            self.scalar_boolean(columns, depth + 1, program)?;
            self.punct(b')', ")")?;
            return emit(program, ParsedOp::Bound(GraphIntegerOp::Replace), at);
        }
        emit(program, ParsedOp::Coalesce, at)?;
        while self.take(b',')? {
            self.scalar_boolean(columns, depth + 1, program)?;
            emit(program, ParsedOp::Coalesce, at)?;
        }
        self.punct(b')', ")")?;
        self.admit_lazy_collected_calls(start, at)
    }

    /// `$doc.key` reads a map argument's field; `$from..` is a slice bound
    /// before the range dots (TCK List2 [10]), not a field read. False, with
    /// nothing consumed, for any other operand.
    #[inline(never)]
    fn parameter_field_operand(
        &mut self,
        program: &mut Vec<ParsedOp>,
        at: usize,
    ) -> Result<bool, GraphMutationTextError> {
        let TokenKind::Parameter(name) = self.current.kind else {
            return Ok(false);
        };
        if !self.property_dot_follows()? {
            return Ok(false);
        }
        self.parameter_types
            .entry(name.to_owned())
            .or_insert(GqlParameterType::Map);
        let Number::Parameter(index) = self.number(GqlParameterType::Map)? else {
            unreachable!("the current native token is a parameter");
        };
        let mut keys = Vec::new();
        while self.take(b'.')? {
            if keys.len() == MAX_INTEGER_NESTING {
                return Err(failure(
                    at,
                    GraphMutationTextErrorKind::IntegerNesting {
                        limit: MAX_INTEGER_NESTING,
                    },
                ));
            }
            keys.push(self.schema_name()?.text.into());
        }
        emit(
            program,
            ParsedOp::ParameterField {
                index,
                keys: keys.into_boxed_slice(),
                at,
            },
            at,
        )?;
        Ok(true)
    }

    /// A list-comprehension element (fgdb-20foe) shadows every row and graph
    /// name. Reading a vertex element's property would need storage access
    /// inside the element scope, so `x.p` never falls through to a
    /// same-named pattern variable. With a let sink, `x.key` reads a map
    /// element's entry as a let slot (fgdb-o5o9t); any other element is
    /// the evaluator's typed non-map failure. Without one it refuses. False,
    /// with nothing consumed, when the current word names no element or is
    /// called as a function.
    #[inline(never)]
    fn list_element_operand(
        &mut self,
        program: &mut Vec<ParsedOp>,
        at: usize,
    ) -> Result<bool, GraphMutationTextError> {
        let TokenKind::Word(word) = self.current.kind else {
            return Ok(false);
        };
        let Some(binding) = self.elements.iter().rposition(|name| *name == word) else {
            return Ok(false);
        };
        match self.lexer.clone().next()?.kind {
            TokenKind::Punct(b'.') if self.lets.is_some() => {
                let element = ReadValueTemplate::Local(self.element_offset(binding, at)?);
                self.advance()?;
                let value = self.map_entries(element)?;
                self.let_slot(program, value, at)?;
            }
            TokenKind::Punct(b'.') => {
                return Err(failure(
                    at,
                    GraphMutationTextErrorKind::Query(GraphPatternTextErrorKind::Expected(
                        "a list element used as a value, not a property read",
                    )),
                ));
            }
            TokenKind::Punct(b'(') => return Ok(false),
            _ => {
                let offset = self.element_offset(binding, at)?;
                self.advance()?;
                emit(program, ParsedOp::Bound(GraphIntegerOp::Local(offset)), at)?;
            }
        }
        Ok(true)
    }

    /// openCypher id(x)/elementId(x) (fgdb-j687q): the column naming the
    /// vertex or edge x holds the element itself, and IdentityColumn reads
    /// its identity, so no element value ever enters the scalar stack. False,
    /// with nothing consumed, when no such call starts here.
    #[inline(never)]
    fn identity_operand(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        program: &mut Vec<ParsedOp>,
        at: usize,
    ) -> Result<bool, GraphMutationTextError> {
        if !(self.is_word("ID") || self.is_word("ELEMENTID"))
            || !matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'('))
        {
            return Ok(false);
        }
        let text = self.is_word("ELEMENTID");
        self.advance()?;
        self.punct(b'(', "(")?;
        let element = self.current.at;
        let not_element = || {
            failure(
                element,
                GraphMutationTextErrorKind::Query(GraphPatternTextErrorKind::Expected(
                    "a vertex or edge for id()/elementId()",
                )),
            )
        };
        let column = match columns {
            ExpressionColumns::Graph(columns) => {
                let variable = self.any_variable()?;
                self.mutation_projection(columns, variable, None)?
            }
            ExpressionColumns::Row(schema) => {
                let name = self.name()?;
                schema
                    .iter()
                    .position(|(column, kind)| {
                        column.text == name.text
                            && matches!(
                                kind,
                                crate::GraphSetColumnType::Vertex
                                    | crate::GraphSetColumnType::Edge
                                    | crate::GraphSetColumnType::Any
                            )
                    })
                    .ok_or_else(not_element)?
            }
            ExpressionColumns::Resolved(resolve) => resolve(self)?.ok_or_else(not_element)?,
        };
        self.punct(b')', ")")?;
        emit(
            program,
            ParsedOp::Bound(GraphIntegerOp::IdentityColumn { column, text }),
            at,
        )?;
        Ok(true)
    }

    /// The operand of `x IS [NOT] NULL` when `x` names a vertex or edge
    /// (openCypher `RETURN a IS NOT NULL`, `s IS NULL` for an OPTIONAL edge).
    /// The element itself never enters the scalar stack: its identity column
    /// stands in, as text so a wide identity cannot overflow, and the IS NULL
    /// test the caller applies next consumes it, so only NULL-ness is ever
    /// observed. False, with nothing consumed, when the operand here is not
    /// such a binding. Out of line: integer_unary repeats once per nested
    /// parenthesis.
    #[inline(never)]
    fn element_null_operand(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        program: &mut Vec<ParsedOp>,
        at: usize,
        depth: usize,
    ) -> Result<bool, GraphMutationTextError> {
        let TokenKind::Word(word) = self.current.kind else {
            return Ok(false);
        };
        // A top-level HAVING operand's IS [NOT] NULL is HAVING's own test
        // (having_operand): its resolver reads the grouping key as itself,
        // keeping the direct column and flat lowering. Nested predicates
        // still test an element's NULL-ness through its identity.
        if (self.having_operand && self.let_base + depth == 0)
            || self.elements.contains(&word)
            || !matches!(self.lexer.clone().next()?.kind,
                TokenKind::Word(next) if next.eq_ignore_ascii_case("IS"))
        {
            return Ok(false);
        }
        let graph = self.syntax.variables.iter().any(|name| name.text == word)
            || self.syntax.visible_edge(word).is_some();
        // Exactly IS [NOT] NULL (not IS TRUE): only then may an operand read
        // its NULL-ness alone (PresenceColumn).
        let null_test = {
            let mut lexer = self.lexer.clone();
            lexer.next()?;
            let mut test = lexer.next()?.kind;
            if matches!(test, TokenKind::Word(word) if word.eq_ignore_ascii_case("NOT")) {
                test = lexer.next()?.kind;
            }
            matches!(test, TokenKind::Word(word) if word.eq_ignore_ascii_case("NULL"))
        };
        let column = match columns {
            ExpressionColumns::Graph(columns) if graph => {
                let variable = self.any_variable()?;
                self.mutation_projection(columns, variable, None)?
            }
            // A path is NULL exactly when its length is: an OPTIONAL MATCH
            // that found no `p = shortestPath(...)` (LDBC SNB IC13's `CASE
            // path IS NULL WHEN true THEN -1 ELSE length(path) END`).
            ExpressionColumns::Graph(columns) if self.syntax.names_path(word) => {
                let variable = self.path_variable()?;
                let column = self.projection_slot(
                    columns,
                    Projection {
                        variable,
                        property: None,
                        path: Some(GraphPathFunction::Length),
                        collect: None,
                    },
                )?;
                emit(program, ParsedOp::Atom(Operand::Column(column), at), at)?;
                return Ok(true);
            }
            ExpressionColumns::Row(schema) => {
                use crate::GraphSetColumnType::{Any, Edge, Edges, Path, Vertex, Vertices};
                let visible = self.visible_width(schema);
                let Some(column) = schema[..visible].iter().position(|(name, kind)| {
                    name.text == word
                        && matches!(kind, Vertex | Edge | Any | Path | Vertices | Edges)
                }) else {
                    return Ok(false);
                };
                // An open column (an UNWIND of mixed values) or a path may
                // hold what a scalar load refuses; only its NULL-ness is read,
                // so only IS [NOT] NULL takes this operand (IS TRUE does not).
                if !matches!(schema[column].1, Vertex | Edge) {
                    if !null_test {
                        return Ok(false);
                    }
                    self.advance()?;
                    emit(
                        program,
                        ParsedOp::Bound(GraphIntegerOp::PresenceColumn(column)),
                        at,
                    )?;
                    return Ok(true);
                }
                self.advance()?;
                column
            }
            ExpressionColumns::Resolved(resolve) if graph => match resolve(self)? {
                Some(column) => column,
                None => return Ok(false),
            },
            // A resolved name the typed row (resolved_row) types as an open,
            // path or element-list column, which may hold what a scalar load
            // refuses, reads only its NULL-ness.
            ExpressionColumns::Resolved(resolve)
                if null_test
                    && self.resolved_row.as_ref().is_some_and(|row| {
                        use crate::GraphSetColumnType::{Any, Edges, Path, Vertices};
                        row.iter()
                            .rev()
                            .find(|(name, _)| name.text == word)
                            .is_some_and(|(_, kind)| matches!(kind, Any | Path | Vertices | Edges))
                    }) =>
            {
                let Some(column) = resolve(self)? else {
                    return Ok(false);
                };
                emit(
                    program,
                    ParsedOp::Bound(GraphIntegerOp::PresenceColumn(column)),
                    at,
                )?;
                return Ok(true);
            }
            _ => return Ok(false),
        };
        emit(
            program,
            ParsedOp::Bound(GraphIntegerOp::IdentityColumn { column, text: true }),
            at,
        )?;
        Ok(true)
    }

    /// openCypher `v:L1:L2` as a value (Graph5, Return2 [8], fgdb-qo3jv).
    /// A vertex test is `'L1' IN labels(v) AND 'L2' IN labels(v)` over the
    /// labels() column, each membership a let slot. A relationship test is
    /// `type(r) = 'T'`. Either is NULL for a NULL element, and a label no
    /// catalog name matches is simply absent. Over a graph-to-row boundary (a
    /// WITH's WHERE, a MATCH WHERE deferred past an implicit `WITH *`) a
    /// carried element reads the labels() or type() column the boundary
    /// hoisted for it, as `labels(v)` there does. False, with nothing
    /// consumed, unless a MATCH vertex or relationship, or such a carried
    /// element, is followed by `:`. Out of line: integer_unary repeats once
    /// per nested parenthesis.
    #[inline(never)]
    fn label_test_operand(
        &mut self,
        columns: &mut ExpressionColumns<'_, 'a>,
        program: &mut Vec<ParsedOp>,
        at: usize,
    ) -> Result<bool, GraphMutationTextError> {
        let TokenKind::Word(word) = self.current.kind else {
            return Ok(false);
        };
        if self.elements.contains(&word)
            || !matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b':'))
        {
            return Ok(false);
        }
        let (column, function) = match columns {
            ExpressionColumns::Graph(columns) => {
                let (variable, function) = match self.insertion_match_kind(word) {
                    Some(crate::GraphSetColumnType::Vertex) => {
                        (self.vertex_variable()?, GraphPathFunction::Labels)
                    }
                    Some(crate::GraphSetColumnType::Edge) => {
                        (self.edge_variable()?, GraphPathFunction::Type)
                    }
                    _ => return Ok(false),
                };
                if function == GraphPathFunction::Labels && self.lets.is_none() {
                    return Err(failure(
                        at,
                        GraphMutationTextErrorKind::Query(GraphPatternTextErrorKind::Expected(
                            "a label test where values are read (RETURN, WITH or ORDER BY)",
                        )),
                    ));
                }
                let column = self.projection_slot(
                    columns,
                    Projection {
                        variable,
                        property: None,
                        path: Some(function),
                        collect: None,
                    },
                )?;
                (column, function)
            }
            ExpressionColumns::Resolved(resolve) => {
                let hoisted = self.boundary_reads.as_ref().is_some_and(|boundary| {
                    boundary.functions.iter().any(|&(alias, function, _)| {
                        alias == word
                            && matches!(
                                function,
                                GraphPathFunction::Labels | GraphPathFunction::Type
                            )
                    })
                });
                if !hoisted || self.lets.is_none() {
                    return Ok(false);
                }
                // Only the boundary row's own resolver reads the hoisted
                // column; a nested row of another width resolves the name
                // as something else, which is no label test.
                self.label_test = Some(None);
                let resolved = resolve(self);
                let function = self.label_test.take().flatten();
                match (resolved?, function) {
                    (Some(column), Some(function)) => (column, function),
                    (None, None) => return Ok(false),
                    _ => {
                        return Err(failure(
                            at,
                            GraphMutationTextErrorKind::Query(GraphPatternTextErrorKind::Expected(
                                "a label test over a MATCH element carried unchanged",
                            )),
                        ));
                    }
                }
            }
            ExpressionColumns::Row(_) => return Ok(false),
        };
        let mut first = true;
        while self.take(b':')? {
            let label = self.schema_name()?;
            let name = CanonicalScalar::ucs_basic_text(label.text)
                .ok()
                .and_then(|text| GqlScalarParameter::new(text).ok())
                .ok_or_else(|| {
                    failure(
                        label.at,
                        GraphMutationTextErrorKind::Query(GraphPatternTextErrorKind::ScalarLiteral),
                    )
                })?;
            if function == GraphPathFunction::Labels {
                let membership = ReadValueTemplate::In {
                    value: Box::new(ReadValueTemplate::Literal(name)),
                    list: Box::new(ReadValueTemplate::Column(column)),
                };
                self.let_slot(program, membership, label.at)?;
            } else {
                emit(
                    program,
                    ParsedOp::Atom(Operand::Column(column), at),
                    label.at,
                )?;
                emit(
                    program,
                    ParsedOp::Atom(Operand::Literal(name), at),
                    label.at,
                )?;
                emit(
                    program,
                    ParsedOp::Bound(GraphIntegerOp::Compare(IntegerComparison::Equal)),
                    label.at,
                )?;
            }
            if !first {
                emit(program, ParsedOp::Bound(GraphIntegerOp::And), label.at)?;
            }
            first = false;
        }
        Ok(true)
    }

    pub(super) fn row_operand(
        &mut self,
        schema: &[(Name<'a>, crate::GraphSetColumnType)],
    ) -> Result<Operand, GraphPatternTextError> {
        // `n.p` of a carried MATCH vertex inside a graph-to-row WITH's scope
        // reads its hidden boundary column (fgdb-1tgko); the private names of
        // those columns never resolve as text.
        if let Some(column) = self.boundary_read(schema.len())? {
            return Ok(Operand::Column(column));
        }
        if let TokenKind::Word(word) = self.current.kind {
            let visible = self.visible_width(schema);
            // A name before `(` is a call, never a column: `sum(a.num)` after
            // `... AS sum` repeats the item (TCK WithOrderBy4 [11]).
            let call = matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'('));
            if !call
                && let Some(column) = schema[..visible]
                    .iter()
                    .position(|(name, _)| name.text == word)
            {
                self.advance()?;
                return Ok(Operand::Column(column));
            }
            // An alias wins; then a grouping WITH's own item expression.
            if let Some(column) = self.projected_source(schema.len())? {
                return Ok(Operand::Column(column));
            }
            if !(word.eq_ignore_ascii_case("TRUE")
                || word.eq_ignore_ascii_case("FALSE")
                || word.eq_ignore_ascii_case("NULL"))
                || self.property_dot_follows()?
            {
                return Err(error(
                    self.current.at,
                    GraphPatternTextErrorKind::UnknownVariable,
                ));
            }
        }
        // Only literals/parameters remain. In particular, no root variable or
        // property lookup can reach the graph operand branch of this helper.
        self.mutation_operand(&mut Vec::new())
    }
}

#[cfg(test)]
mod predicate_boundary_tests {
    use super::*;
    use crate::GqlQueryPolicy;
    use fgdb_types::{CanonicalPropertyValue, VId};

    fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        match (kind, name) {
            (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(PropertyKeyId(1))),
            (GraphSymbolKind::Property, "q") => Some(GraphSymbol::Property(PropertyKeyId(2))),
            _ => None,
        }
    }

    fn rows(predicate: &str) -> Vec<VId> {
        let p = PropertyKeyId(1);
        let q = PropertyKeyId(2);
        let values: [Vec<(PropertyKeyId, CanonicalPropertyValue)>; 5] = [
            vec![
                (p, CanonicalScalar::Int(0).into()),
                (q, CanonicalScalar::Int(1).into()),
            ],
            vec![
                (p, CanonicalScalar::Int(1).into()),
                (q, CanonicalScalar::Int(0).into()),
            ],
            vec![
                (p, CanonicalScalar::Int(2).into()),
                (q, CanonicalScalar::Int(2).into()),
            ],
            vec![
                (p, CanonicalScalar::Null.into()),
                (q, CanonicalScalar::Int(1).into()),
            ],
            vec![(q, CanonicalScalar::Int(1).into())],
        ];
        let pattern =
            PreparedGraphText::prepare(&format!("MATCH (n) WHERE {predicate} RETURN n"), symbols)
                .unwrap()
                .bind_parameters(&GqlParameters::new())
                .unwrap();
        pattern
            .plan()
            .execute_governed_with_properties(
                5,
                (1..=5).map(VId),
                [],
                |vid, predicate| {
                    Ok::<_, ()>(
                        predicate
                            .iter()
                            .all(|p| p.matches(&[], &values[vid.0 as usize - 1])),
                    )
                },
                |vid, key| {
                    Ok(values[vid.0 as usize - 1]
                        .iter()
                        .find(|(property, _)| *property == key)
                        .map(|(_, value)| value))
                },
                GqlQueryPolicy::new(100, 100, 100_000, 100_000),
                || Ok::<_, ()>(()),
            )
            .unwrap()
            .value
            .iter()
            .map(|row| row.get(0).unwrap().as_vertex().unwrap())
            .collect()
    }

    #[test]
    fn scalar_where_leaves_do_not_swallow_outer_conjunctions_or_disjunctions() {
        for (predicate, expected) in [
            ("n.p=1 AND n.q+1=1 OR n.p=0", vec![VId(1), VId(2)]),
            ("n.p=1 AND (n.q+1=1 OR n.p=0)", vec![VId(2)]),
            ("NOT n.p=1 AND n.q+1=1 OR n.p=0", vec![VId(1)]),
            ("n.p=1 AND NOT n.q+1=1 OR n.p=0", vec![VId(1)]),
            (
                "n.q+1=1 AND n.p BETWEEN 0 AND 1 OR n.p=2",
                vec![VId(2), VId(3)],
            ),
            (
                "n.p=1 AND n.q+1=1 OR n.p IS NULL",
                vec![VId(2), VId(4), VId(5)],
            ),
        ] {
            assert_eq!(rows(predicate), expected, "{predicate}");
        }
    }

    #[test]
    fn graph_boolean_program_keeps_separate_scalar_leaves_and_operator_order() {
        use crate::graph_text::boolean::SyntaxItem;
        let syntax = Parser::new("MATCH (n) WHERE n.p+1=1 AND n.q+1=1 OR n.p=2 RETURN n")
            .unwrap()
            .parse()
            .unwrap();
        let [Filter::Boolean { program, .. }] = syntax.filters.as_slice() else {
            panic!("one graph Boolean program");
        };
        assert!(matches!(
            program.as_slice(),
            [
                SyntaxItem::Expression { .. },
                SyntaxItem::Expression { .. },
                SyntaxItem::And,
                SyntaxItem::Atom(Filter::Property { .. }),
                SyntaxItem::Or,
            ]
        ));
    }

    #[test]
    fn assignment_and_row_expressions_still_parse_the_whole_boolean_expression() {
        let text = "1=1 AND 2=2 OR 3=4";
        let mut predicate = Parser::new(text).unwrap();
        predicate.boolean_scalar_expression().unwrap();
        assert!(predicate.is_word("AND"));
        for row_scope in [false, true] {
            let mut parser = Parser::new(text).unwrap();
            let operand = if row_scope {
                parser.row_expression(&[]).unwrap()
            } else {
                parser.mutation_expression(&mut Vec::new()).unwrap()
            };
            assert!(matches!(parser.current.kind, TokenKind::End));
            let Operand::Integer { program, .. } = operand else {
                panic!("whole Boolean expression bytecode");
            };
            assert!(matches!(
                program.last(),
                Some(MutationIntegerTemplateOp::Bound(GraphIntegerOp::Or))
            ));
        }
    }
}

#[cfg(test)]
mod float_parameter_tests {
    use super::*;
    use crate::algebra::GraphValue;
    use crate::{GraphIntegerErrorKind, GraphIntegerEvaluationError};
    use fgdb_types::CanonicalF64;

    fn float(value: f64) -> CanonicalScalar {
        CanonicalScalar::Float(CanonicalF64::new(value))
    }

    fn template(text: &str, kind: CanonicalScalarKind) -> (Vec<MutationIntegerTemplateOp>, usize) {
        let mut parser =
            Parser::new_with_parameter_types(text, &[("delta", GqlParameterType::Scalar(kind))])
                .unwrap();
        let columns = [(Name { text: "x", at: 0 }, crate::GraphSetColumnType::Scalar)];
        let operand = parser.row_expression(&columns).unwrap();
        assert!(matches!(parser.current.kind, TokenKind::End));
        let Operand::Integer { program, at } = operand else {
            panic!("an expression must retain its native parameter holes")
        };
        (program, at)
    }

    fn evaluate(
        template: &(Vec<MutationIntegerTemplateOp>, usize),
        parameter: CanonicalScalar,
        property: CanonicalScalar,
    ) -> Result<CanonicalScalar, GraphIntegerErrorKind> {
        let value = GqlParameterValue::Scalar(crate::GqlScalarParameter::new(parameter).unwrap());
        bind_integer(&template.0, &[value], template.1)
            .unwrap()
            .evaluate_scalar_with_control(&[GraphValue::Scalar(property)], &mut |_| Ok::<_, ()>(()))
            .map_err(|error| match error {
                GraphIntegerEvaluationError::Value(error) => error.kind,
                GraphIntegerEvaluationError::Control(()) => unreachable!(),
            })
    }

    fn decimal(coefficient: i128) -> CanonicalScalar {
        CanonicalScalar::Decimal(
            fgdb_types::CanonicalDecimal::from_coefficient(coefficient).unwrap(),
        )
    }

    #[test]
    fn declared_decimal_parameters_reach_exact_arithmetic_and_conversions() {
        const UNIT: i128 = 1_000_000_000_000_000_000;
        for (text, expected) in [
            ("x + $delta", 15 * UNIT / 2),
            ("x - $delta", 7 * UNIT / 2),
            ("x * $delta", 11 * UNIT),
            ("x / $delta", 11 * UNIT / 4),
            ("x % $delta", 3 * UNIT / 2),
            ("ABS(-$delta)", 2 * UNIT),
            ("+$delta", 2 * UNIT),
        ] {
            let prepared = template(text, CanonicalScalarKind::Decimal);
            assert_eq!(
                evaluate(&prepared, decimal(2 * UNIT), decimal(11 * UNIT / 2)),
                Ok(decimal(expected)),
                "{text}"
            );
        }
        let prepared = template("x * $delta", CanonicalScalarKind::Decimal);
        // Literal coefficients pin half-even rounding on opposite sides of
        // a tie. Reuse the SAME template with new arguments, not new syntax.
        for (input, factor, expected) in [
            (10 * UNIT + 1, UNIT / 2, 5 * UNIT),
            (20 * UNIT + 3, UNIT / 2, 10 * UNIT + 2),
            (10 * UNIT + 1, UNIT / 4, 5 * UNIT / 2),
            (20 * UNIT + 3, UNIT / 4, 5 * UNIT + 1),
            (-20 * UNIT - 3, UNIT / 2, -10 * UNIT - 2),
        ] {
            assert_eq!(
                evaluate(&prepared, decimal(factor), decimal(input)),
                Ok(decimal(expected))
            );
        }
        let wide = decimal(9_007_199_254_740_993 * UNIT + 1);
        assert_eq!(
            evaluate(
                &template("toInteger($delta)", CanonicalScalarKind::Decimal),
                wide.clone(),
                CanonicalScalar::Null,
            ),
            Ok(CanonicalScalar::Int(9_007_199_254_740_993))
        );
        assert_eq!(
            evaluate(
                &template("toString($delta)", CanonicalScalarKind::Decimal),
                wide,
                CanonicalScalar::Null,
            ),
            Ok(CanonicalScalar::ucs_basic_text("9007199254740993.000000000000000001").unwrap())
        );
    }

    #[test]
    fn decimal_witnesses_preserve_parameter_holes_nulls_and_lazy_branches() {
        const UNIT: i128 = 1_000_000_000_000_000_000;
        let prepared = template("x / $delta", CanonicalScalarKind::Decimal);
        assert!(
            prepared
                .0
                .iter()
                .any(|op| matches!(op, MutationIntegerTemplateOp::Parameter { index: 0, .. }))
        );
        let transcript = |program: &[MutationIntegerTemplateOp]| {
            let mut bytes = Vec::new();
            for op in program {
                op.append_template_transcript(&mut bytes);
            }
            bytes
        };
        let before = transcript(&prepared.0);
        assert_eq!(
            evaluate(&prepared, decimal(2 * UNIT), decimal(7 * UNIT)),
            Ok(decimal(7 * UNIT / 2))
        );
        assert_eq!(
            evaluate(&prepared, CanonicalScalar::Null, decimal(7 * UNIT)),
            Ok(CanonicalScalar::Null)
        );
        assert_eq!(transcript(&prepared.0), before);
        // The type witness is zero even in a denominator, but neither it nor
        // an unselected branch may execute during preparation or binding.
        for text in [
            "COALESCE($delta, x / x)",
            "CASE WHEN TRUE THEN $delta ELSE x / x END",
        ] {
            assert_eq!(
                evaluate(
                    &template(text, CanonicalScalarKind::Decimal),
                    decimal(3 * UNIT + 1),
                    decimal(0),
                ),
                Ok(decimal(3 * UNIT + 1)),
                "{text}"
            );
        }
        assert_eq!(
            evaluate(
                &template("NULLIF($delta, $delta)", CanonicalScalarKind::Decimal),
                decimal(1),
                CanonicalScalar::Null,
            ),
            Ok(CanonicalScalar::Null)
        );
    }

    #[test]
    fn decimal_parameter_failures_reach_the_native_typed_error_boundary() {
        const UNIT: i128 = 1_000_000_000_000_000_000;
        for (text, delta, input, expected) in [
            (
                "x / $delta",
                decimal(0),
                decimal(UNIT),
                GraphIntegerErrorKind::DivisionByZero,
            ),
            (
                "x % $delta",
                decimal(0),
                decimal(UNIT),
                GraphIntegerErrorKind::DivisionByZero,
            ),
            (
                "x * $delta",
                decimal(fgdb_types::MAX_DECIMAL_COEFFICIENT),
                decimal(2 * UNIT),
                GraphIntegerErrorKind::Overflow,
            ),
            (
                "x + $delta",
                decimal(1),
                decimal(fgdb_types::MAX_DECIMAL_COEFFICIENT),
                GraphIntegerErrorKind::Overflow,
            ),
            (
                "x * $delta",
                decimal(UNIT),
                CanonicalScalar::Int(2),
                GraphIntegerErrorKind::IncompatibleOperands,
            ),
            (
                "x * $delta",
                decimal(UNIT),
                float(0.5),
                GraphIntegerErrorKind::IncompatibleOperands,
            ),
        ] {
            assert_eq!(
                evaluate(&template(text, CanonicalScalarKind::Decimal), delta, input),
                Err(expected),
                "{text}"
            );
        }
    }

    #[test]
    fn decimal_parameters_do_not_weaken_nonnumeric_or_integer_only_admission() {
        for text in [
            "UPPER($delta)",
            "$delta AND TRUE",
            "SUBSTRING('abc', $delta, 1)",
            "SUBSTRING('abc', 1, $delta)",
            "SUBSTRING('abc' FROM $delta FOR 1)",
            "SUBSTRING('abc' FROM 1 FOR $delta)",
            "FLOOR($delta)",
        ] {
            let mut parser = Parser::new_with_parameter_types(
                text,
                &[(
                    "delta",
                    GqlParameterType::Scalar(CanonicalScalarKind::Decimal),
                )],
            )
            .unwrap();
            let error = parser
                .row_expression(&[])
                .err()
                .expect("invalid decimal context");
            assert_eq!(error.offset, text.find('$').unwrap(), "{text}");
            assert!(matches!(
                error.kind,
                GraphMutationTextErrorKind::IntegerOperand
            ));
        }
    }

    #[test]
    fn bound_decimal_arithmetic_keeps_every_evaluator_checkpoint() {
        const UNIT: i128 = 1_000_000_000_000_000_000;
        for text in ["x + $delta", "x * $delta", "x / $delta", "x % $delta"] {
            let prepared = template(text, CanonicalScalarKind::Decimal);
            let value =
                GqlParameterValue::Scalar(GqlScalarParameter::new(decimal(2 * UNIT)).unwrap());
            let bound = bind_integer(&prepared.0, &[value], prepared.1).unwrap();
            let row = [GraphValue::Scalar(decimal(7 * UNIT))];
            let mut calls = 0;
            bound
                .evaluate_scalar_with_control(&row, &mut |_| {
                    calls += 1;
                    Ok::<_, usize>(())
                })
                .unwrap();
            assert!(calls > 0);
            for stop in 1..=calls {
                let mut seen = 0;
                let result = bound.evaluate_scalar_with_control(&row, &mut |_| {
                    seen += 1;
                    if seen == stop { Err(stop) } else { Ok(()) }
                });
                assert!(
                    matches!(
                        result,
                        Err(GraphIntegerEvaluationError::Control(at)) if at == stop
                    ),
                    "{text}: checkpoint {stop}"
                );
            }
        }
    }

    #[test]
    fn declared_float_parameters_reach_every_numeric_operator() {
        for (text, expected) in [
            ("x + $delta", 7.5),
            ("x - $delta", 3.5),
            ("x * $delta", 11.0),
            ("x / $delta", 2.75),
            ("x % $delta", 1.5),
            ("ABS(-$delta)", 2.0),
            ("+$delta", 2.0),
        ] {
            let prepared = template(text, CanonicalScalarKind::Float);
            assert_eq!(
                evaluate(&prepared, float(2.0), float(5.5)),
                Ok(float(expected)),
                "{text}"
            );
        }
        let prepared = template("x + $delta", CanonicalScalarKind::Float);
        for delta in [0.5, 1.25, -2.0] {
            assert_eq!(
                evaluate(&prepared, float(delta), CanonicalScalar::Int(2)),
                Ok(float(2.0 + delta)),
            );
        }
    }

    #[test]
    fn nullable_parameters_and_lazy_branches_do_not_execute_type_witnesses() {
        for (text, delta, expected) in [
            ("x / $delta", float(2.0), float(2.75)),
            ("x / $delta", CanonicalScalar::Null, CanonicalScalar::Null),
            (
                "COALESCE($delta, 2.0) * 2",
                CanonicalScalar::Null,
                float(4.0),
            ),
            ("COALESCE($delta, 1.0 / 0.0)", float(1.25), float(1.25)),
            (
                "CASE WHEN x > 0 THEN $delta ELSE 1.0 / 0.0 END",
                float(3.5),
                float(3.5),
            ),
            ("NULLIF($delta, 2.0)", float(2.0), CanonicalScalar::Null),
        ] {
            let prepared = template(text, CanonicalScalarKind::Float);
            assert_eq!(
                evaluate(&prepared, delta, float(5.5)),
                Ok(expected),
                "{text}"
            );
        }
    }

    #[test]
    fn float_parameters_do_not_weaken_text_boolean_or_integer_only_admission() {
        for text in [
            "UPPER($delta)",
            "$delta AND TRUE",
            "SUBSTRING('abc', $delta, 1)",
            "SUBSTRING('abc', 1, $delta)",
            "SUBSTRING('abc' FROM $delta FOR 1)",
            "SUBSTRING('abc' FROM 1 FOR $delta)",
        ] {
            let mut parser = Parser::new_with_parameter_types(
                text,
                &[(
                    "delta",
                    GqlParameterType::Scalar(CanonicalScalarKind::Float),
                )],
            )
            .unwrap();
            let error = parser
                .row_expression(&[])
                .err()
                .expect("invalid operand kind");
            assert_eq!(error.offset, text.find('$').unwrap(), "{text}");
            assert!(matches!(
                error.kind,
                GraphMutationTextErrorKind::IntegerOperand
            ));
        }
        for kind in [CanonicalScalarKind::Bool, CanonicalScalarKind::Text] {
            let text = "$delta * 2";
            let mut parser = Parser::new_with_parameter_types(
                text,
                &[("delta", GqlParameterType::Scalar(kind))],
            )
            .unwrap();
            assert!(parser.row_expression(&[]).is_err());
        }
    }

    #[test]
    fn float_parameter_failures_remain_typed_arithmetic_exceptions() {
        for (text, delta, expected) in [
            ("x / $delta", 0.0, GraphIntegerErrorKind::DivisionByZero),
            ("$delta * 2.0", f64::MAX, GraphIntegerErrorKind::Overflow),
            (
                "$delta + 1.0",
                f64::INFINITY,
                GraphIntegerErrorKind::Overflow,
            ),
            ("$delta + 1.0", f64::NAN, GraphIntegerErrorKind::Overflow),
        ] {
            let prepared = template(text, CanonicalScalarKind::Float);
            assert_eq!(
                evaluate(&prepared, float(delta), float(5.5)),
                Err(expected),
                "{text}"
            );
        }
    }

    #[test]
    fn integer_parameter_division_and_overflow_are_unchanged() {
        let prepared = template("$delta / 2", CanonicalScalarKind::Int);
        assert_eq!(
            evaluate(&prepared, CanonicalScalar::Int(5), CanonicalScalar::Null),
            Ok(CanonicalScalar::Int(2)),
        );
        let prepared = template("$delta + 1", CanonicalScalarKind::Int);
        assert_eq!(
            evaluate(
                &prepared,
                CanonicalScalar::Int(i64::MAX),
                CanonicalScalar::Null
            ),
            Err(GraphIntegerErrorKind::Overflow),
        );
    }

    #[test]
    fn exact_mixed_numeric_comparison_is_not_rounded_by_parameter_admission() {
        let prepared = template("x = $delta", CanonicalScalarKind::Float);
        assert_eq!(
            evaluate(
                &prepared,
                float(9_007_199_254_740_992.0),
                CanonicalScalar::Int(9_007_199_254_740_993)
            ),
            Ok(CanonicalScalar::Bool(false)),
        );
        assert_eq!(
            evaluate(
                &prepared,
                float(9_007_199_254_740_992.0),
                CanonicalScalar::Int(9_007_199_254_740_992)
            ),
            Ok(CanonicalScalar::Bool(true)),
        );
    }
}

#[cfg(test)]
mod map_parameter_field_tests {
    use super::*;
    use crate::algebra::GraphValue;

    fn template(text: &str) -> Vec<MutationIntegerTemplateOp> {
        let mut parser =
            Parser::new_with_parameter_types(text, &[("m", GqlParameterType::Map)]).unwrap();
        let Operand::Integer { program, .. } = parser.row_expression(&[]).unwrap() else {
            panic!("map fields use a native parameterized scalar program");
        };
        assert!(matches!(parser.current.kind, TokenKind::End));
        program
    }

    fn arguments(value: GraphValue) -> Vec<GqlParameterValue> {
        vec![GqlParameterValue::Map(
            crate::GqlMapParameter::new(vec![("value".into(), value)]).unwrap(),
        )]
    }

    fn evaluate(program: &[MutationIntegerTemplateOp], value: GraphValue) -> CanonicalScalar {
        bind_integer(program, &arguments(value), 0)
            .unwrap()
            .evaluate_scalar_with_control(&[], &mut |_| Ok::<_, ()>(()))
            .unwrap()
    }

    #[test]
    fn map_field_binding_retains_actual_numeric_text_and_null_domains() {
        let int = |value| GraphValue::Scalar(CanonicalScalar::Int(value));
        let float = |value| {
            GraphValue::Scalar(CanonicalScalar::Float(fgdb_types::CanonicalF64::new(value)))
        };
        let arithmetic = template("$m.value * 2 + 1");
        assert_eq!(evaluate(&arithmetic, int(4)), CanonicalScalar::Int(9));
        assert_eq!(
            evaluate(&arithmetic, float(0.25)),
            CanonicalScalar::Float(fgdb_types::CanonicalF64::new(1.5))
        );
        assert_eq!(
            evaluate(
                &template("upper($m.value)"),
                GraphValue::Scalar(CanonicalScalar::ucs_basic_text("aBc").unwrap())
            ),
            CanonicalScalar::ucs_basic_text("ABC").unwrap()
        );
        assert_eq!(
            evaluate(
                &template("$m.value"),
                GraphValue::Scalar(CanonicalScalar::Bool(true))
            ),
            CanonicalScalar::Bool(true)
        );
        let missing = template("coalesce($m.value.absent, 7)");
        assert_eq!(
            evaluate(&missing, GraphValue::map(Vec::new()).unwrap()),
            CanonicalScalar::Int(7)
        );
        assert_eq!(
            evaluate(&missing, GraphValue::Scalar(CanonicalScalar::Null)),
            CanonicalScalar::Int(7)
        );
        let null =
            GqlParameterValue::Scalar(GqlScalarParameter::new(CanonicalScalar::Null).unwrap());
        assert_eq!(
            bind_integer(&arithmetic, &[null], 0)
                .unwrap()
                .evaluate_scalar_with_control(&[], &mut |_| Ok::<_, ()>(()))
                .unwrap(),
            CanonicalScalar::Null
        );
        for value in [
            GraphValue::Scalar(CanonicalScalar::Bool(true)),
            GraphValue::map(Vec::new()).unwrap(),
            GraphValue::List(Vec::new().into()),
        ] {
            assert!(bind_integer(&arithmetic, &arguments(value), 0).is_err());
        }
        assert!(bind_integer(&missing, &arguments(int(1)), 0).is_err());
    }

    #[test]
    fn parameter_field_transcripts_pin_path_order_and_parser_bounds() {
        let program = template("$m.outer.value + 1");
        let mut transcript = Vec::new();
        for op in &program {
            op.append_template_transcript(&mut transcript);
        }
        let mut expected = vec![2];
        expected.extend_from_slice(&0_u64.to_be_bytes());
        expected.extend_from_slice(&2_u64.to_be_bytes());
        for key in ["outer", "value"] {
            expected.extend_from_slice(&(key.len() as u64).to_be_bytes());
            expected.extend_from_slice(key.as_bytes());
        }
        let mut field = Vec::new();
        program[0].append_template_transcript(&mut field);
        assert_eq!(field, expected);
        let other = template("$m.value.outer + 1");
        let mut other_bytes = Vec::new();
        for op in &other {
            op.append_template_transcript(&mut other_bytes);
        }
        assert_ne!(transcript, other_bytes);
        let mut scalar =
            Parser::new_with_parameter_types("$m.value + 1", &[("m", GqlParameterType::Int64)])
                .unwrap();
        assert!(scalar.row_expression(&[]).is_err());
        let deep = format!("$m{} + 1", ".field".repeat(MAX_INTEGER_NESTING + 1));
        let mut parser =
            Parser::new_with_parameter_types(&deep, &[("m", GqlParameterType::Map)]).unwrap();
        assert!(matches!(
            parser.row_expression(&[]),
            Err(GraphMutationTextError {
                kind: GraphMutationTextErrorKind::IntegerNesting {
                    limit: MAX_INTEGER_NESTING
                },
                ..
            })
        ));
    }
}
