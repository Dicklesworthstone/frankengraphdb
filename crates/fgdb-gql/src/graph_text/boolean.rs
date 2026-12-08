//! Boolean WHERE preparation through the shared lexer, schema and GLA compiler.
//! The parser emits bounded postfix instructions, never a second graph matcher.
//! Flat conjunctions retain their existing lowering. Extended expressions use
//! eager three-valued evaluation and may span several bound vertices. EXISTS
//! remains a scoped clause, not a Boolean leaf in this deliberately bounded
//! profile; unsupported mixtures are rejected before catalog resolution.
//! Property IN/NOT IN lists and BETWEEN/NOT BETWEEN ranges lower to the same
//! checked comparisons, preserving UNKNOWN, typed arguments and source errors.

mod row_comparison;
pub(super) use row_comparison::RowComparison;

use super::*;
use crate::algebra::{
    GraphBooleanExpression, GraphBooleanOp as Op, GraphBooleanOperand as Operand,
    MAX_BOOLEAN_INSTRUCTIONS, ScalarPredicate,
};
use fgdb_types::{CanonicalPropertyValue, CanonicalScalar};

const MAX_BOOLEAN_NESTING: usize = 64;

/// Admit constant constructors and their retained argument payloads before
/// binding copies them. This inspects structure only; the ordinary value
/// compiler and governed evaluator perform all expression evaluation.
fn admit_literal_template(
    template: &crate::set_text::ReadValueTemplate,
    parameters: Option<&[GqlParameterValue]>,
) -> bool {
    use crate::GraphIntegerOp;
    use crate::mutation_text::MutationIntegerTemplateOp as Integer;
    use crate::set_text::ReadValueTemplate as Value;

    fn charge(remaining: &mut usize, bytes: usize) -> bool {
        let Some(next) = remaining.checked_sub(bytes) else {
            return false;
        };
        *remaining = next;
        true
    }
    fn argument(
        index: usize,
        parameters: Option<&[GqlParameterValue]>,
        remaining: &mut usize,
    ) -> bool {
        let Some(parameters) = parameters else {
            return true;
        };
        let bytes = match parameters.get(index) {
            Some(GqlParameterValue::Int64(_) | GqlParameterValue::UInt64(_)) => 9,
            Some(GqlParameterValue::Scalar(value)) => value.canonical_bytes().len(),
            Some(GqlParameterValue::List(value)) => value.canonical_bytes().len(),
            Some(GqlParameterValue::Map(value)) => value.canonical_bytes().len(),
            None => return false,
        };
        charge(remaining, bytes)
    }
    fn visit(value: &Value, parameters: Option<&[GqlParameterValue]>, left: &mut usize) -> bool {
        match value {
            Value::Literal(value) => charge(left, value.canonical_bytes().len()),
            Value::Parameter { index, .. } => argument(*index, parameters, left),
            Value::List(items) => {
                charge(left, 1) && items.iter().all(|value| visit(value, parameters, left))
            }
            Value::MapLiteral {
                keys,
                values,
                guard: None,
            } => {
                charge(left, 1)
                    && keys.iter().all(|key| charge(left, key.len()))
                    && values.iter().all(|value| visit(value, parameters, left))
            }
            Value::Integer { program, .. } => program.iter().all(|op| match op {
                Integer::Bound(
                    GraphIntegerOp::Column(_)
                    | GraphIntegerOp::ScalarColumn(_)
                    | GraphIntegerOp::IdentityColumn { .. }
                    | GraphIntegerOp::PresenceColumn(_)
                    | GraphIntegerOp::Local(_),
                ) => false,
                Integer::Bound(GraphIntegerOp::Scalar(value)) => {
                    charge(left, value.canonical_value_bytes().len())
                }
                Integer::Bound(_) => charge(left, 1),
                Integer::Parameter { index, .. }
                | Integer::ParameterField { index, .. }
                | Integer::RegexParameter { index, .. }
                | Integer::ListMembers { index, .. } => argument(*index, parameters, left),
            }),
            _ => false,
        }
    }
    let mut remaining = crate::algebra::MAX_SCALAR_PREDICATE_BYTES;
    visit(template, parameters, &mut remaining)
}

pub(super) fn bind_stored_literal(
    template: &crate::set_text::ReadValueTemplate,
    parameters: &[GqlParameterValue],
    at: usize,
) -> Result<CanonicalPropertyValue, GraphPatternTextError> {
    let invalid = || error(at, GraphPatternTextErrorKind::StoredLiteral);
    if !admit_literal_template(template, Some(parameters)) {
        return Err(invalid());
    }
    let expression =
        super::scoped::mutation::return_projection::bind_read_value(template, parameters)
            .map_err(|_| invalid())?;
    let row = crate::algebra::GraphValueRow::from_owned_values(Vec::new());
    // A bound literal has no query Cx. A fixed admission budget bounds native
    // constant evaluation before allocating any result, as for MERGE values.
    let mut remaining = 1_u32 << 20;
    let value = crate::set_ops::evaluate_value(&expression, &row, 0, &mut |_| {
        remaining = remaining.checked_sub(1).ok_or(())?;
        Ok::<_, ()>(())
    })
    .map_err(|_| invalid())?;
    let cap = crate::algebra::MAX_SCALAR_PREDICATE_BYTES;
    if value
        .canonical_byte_len()
        .ok()
        .is_none_or(|bytes| bytes > cap)
    {
        return Err(invalid());
    }
    let value = value.to_property_value().ok_or_else(invalid)?;
    if value
        .canonical_encoded_len()
        .ok()
        .is_none_or(|bytes| bytes > cap)
    {
        return Err(invalid());
    }
    Ok(value)
}

pub(super) enum SyntaxItem<'a> {
    Atom(Filter<'a>),
    /// A stored-value comparison belongs to the pattern that wrote it,
    /// including a nullable or existential child pattern.
    StoredProperty {
        variable: Name<'a>,
        key: Name<'a>,
        comparison: IntegerComparison,
        value: crate::set_text::ReadValueTemplate,
    },
    /// A column with no key is a vertex read by id()/elementId() (fgdb-j687q).
    Expression {
        columns: Vec<(Name<'a>, Option<Name<'a>>)>,
        program: Vec<crate::mutation_text::MutationIntegerTemplateOp>,
    },
    Truth(Option<bool>),
    And,
    Or,
    Xor,
    Not,
}

struct Parsed<'a> {
    program: Vec<SyntaxItem<'a>>,
    extended: bool,
    /// `q.v = m` against an imported row column (fgdb-ezgeq): variable,
    /// correlation target, row column and offset. Valid only as a top-level AND
    /// conjunct, where it is the join key `(q {v: m})` already makes. With
    /// `Element`, `q = m` equates the element itself with the row value; with
    /// `Identity`, `id(q) = m` / `elementId(q) = m` equates its scalar identity.
    correlations: Vec<(Name<'a>, CorrelationTarget<'a>, usize, usize)>,
    /// Non-equality top-level conjuncts owned by a multipart join's ON.
    comparisons: Vec<RowComparison<'a>>,
    /// `v:L` label predicates. Valid only as top-level AND conjuncts, where
    /// each is the label `(v:L)` writes inline in this scope.
    labels: Vec<(Name<'a>, Name<'a>)>,
    /// Relationship type tests on this clause's edges (relation_type_test),
    /// each an edge and its admitted types. Valid only as top-level AND
    /// conjuncts, as labels are.
    relations: Vec<(Name<'a>, Vec<Name<'a>>)>,
    /// `v.k = <constant>` leaves (fgdb-2npty): the program index of each
    /// Expression item and the root equality it lowers to when the whole
    /// predicate stays flat. Otherwise the Expression stays as written.
    constants: Vec<(usize, Filter<'a>)>,
}
impl<'a> Parsed<'a> {
    fn push(&mut self, item: SyntaxItem<'a>, at: usize) -> Result<(), GraphPatternTextError> {
        if self.program.len() >= MAX_BOOLEAN_INSTRUCTIONS {
            return Err(error(at, GraphPatternTextErrorKind::BooleanExpression));
        }
        self.program.push(item);
        Ok(())
    }
}

impl<'a> Parser<'a> {
    /// Collections and closed expressions in fixed relationship maps compare
    /// the stored value on the captured element. Closed vertex expressions
    /// keep their scalar index-probe lowering.
    pub(super) fn stored_property_operand(
        &mut self,
        variable: Name<'a>,
        key: Name<'a>,
        edge: bool,
    ) -> Result<Option<Filter<'a>>, GraphPatternTextError> {
        let collection = match self.current.kind {
            TokenKind::Punct(b'[' | b'{') => true,
            TokenKind::Parameter(name) => matches!(
                self.parameter_types.get(name),
                Some(GqlParameterType::List | GqlParameterType::Map)
            ),
            _ => false,
        };
        if !collection && !(edge && self.computed_value_follows()?) {
            return Ok(None);
        }
        let at = self.current.at;
        let value = self.read_row_value(&[], 0).map_err(|source| {
            error(
                source.offset,
                match source.kind {
                    crate::GraphSetTextErrorKind::Pattern(kind) => kind,
                    _ => GraphPatternTextErrorKind::StoredLiteral,
                },
            )
        })?;
        if !admit_literal_template(&value, None) {
            return Err(error(at, GraphPatternTextErrorKind::StoredLiteral));
        }
        Ok(Some(Filter::Boolean {
            program: vec![SyntaxItem::StoredProperty {
                variable,
                key,
                comparison: IntegerComparison::Equal,
                value,
            }],
            at,
        }))
    }

    /// A node-map value computed from literals and parameters alone
    /// (computed_value_follows): one value-language template, admitted as a
    /// constant here and evaluated once at bind (fgdb-2npty).
    pub(super) fn constant_property_operand(
        &mut self,
        variable: Name<'a>,
        key: Name<'a>,
    ) -> Result<Filter<'a>, GraphPatternTextError> {
        let at = self.current.at;
        let refused = || {
            error(
                at,
                GraphPatternTextErrorKind::Expected("literal or typed parameter in node map"),
            )
        };
        let value = self.read_row_value(&[], 0).map_err(|source| {
            error(
                source.offset,
                match source.kind {
                    crate::GraphSetTextErrorKind::Pattern(kind) => kind,
                    _ => GraphPatternTextErrorKind::Expected(
                        "literal or typed parameter in node map",
                    ),
                },
            )
        })?;
        if !admit_literal_template(&value, None) {
            return Err(refused());
        }
        Ok(Filter::ConstantProperty {
            variable,
            key,
            value: Box::new(value),
            at,
        })
    }

    /// An operand in a quantified relationship's WHERE. The resolver supplies
    /// no graph or row columns. Reading at operand precedence leaves AND for
    /// the next per-hop comparison.
    pub(super) fn walk_comparison_operand(
        &mut self,
    ) -> Result<Box<crate::set_text::ReadValueTemplate>, GraphPatternTextError> {
        let at = self.current.at;
        let value = self
            .read_resolved_value(&mut |_| Ok(None), 0)
            .map_err(|source| {
                error(
                    source.offset,
                    match source.kind {
                        crate::GraphSetTextErrorKind::Pattern(kind) => kind,
                        _ => GraphPatternTextErrorKind::StoredLiteral,
                    },
                )
            })?;
        if !admit_literal_template(&value, None) {
            return Err(error(at, GraphPatternTextErrorKind::StoredLiteral));
        }
        Ok(Box::new(value))
    }

    /// `v.k = <value>`, or `<value> = v.k`, where `v` is this pattern's
    /// vertex and the value reads only literals and parameters through
    /// unary conversions and binary arithmetic (fgdb-2npty): the root
    /// equality `(v {k: <value>})` makes. The postfix program must split
    /// into the one column, one complete value and the final `=`. Any shape
    /// the conservative arity table below cannot prove stays an Expression.
    fn constant_equality(
        &self,
        columns: &[(Name<'a>, Option<Name<'a>>)],
        program: &[crate::mutation_text::MutationIntegerTemplateOp],
        at: usize,
    ) -> Option<Filter<'a>> {
        use crate::GraphIntegerOp as Op;
        use crate::mutation_text::MutationIntegerTemplateOp as Template;
        let [(variable, Some(key))] = columns else {
            return None;
        };
        if !self
            .syntax
            .variables
            .iter()
            .any(|name| name.text == variable.text)
            || self.syntax.visible_edge(variable.text).is_some()
        {
            return None;
        }
        let (Template::Bound(Op::Compare(IntegerComparison::Equal)), body) =
            program.split_last()?
        else {
            return None;
        };
        let column =
            |op: &Template| matches!(op, Template::Bound(Op::Column(0) | Op::ScalarColumn(0)));
        let value = match body {
            [first, rest @ ..] if column(first) => rest,
            [rest @ .., last] if column(last) => rest,
            _ => return None,
        };
        let mut depth = 0_usize;
        for op in value {
            let pops = match op {
                Template::Parameter { .. }
                | Template::ParameterField { .. }
                | Template::Bound(Op::Literal(_) | Op::Scalar(_)) => 0,
                Template::Bound(
                    Op::ToInteger
                    | Op::ToText
                    | Op::ToBoolean
                    | Op::Upper
                    | Op::Lower
                    | Op::Trim
                    | Op::Unary(_),
                ) => 1,
                Template::Bound(Op::Binary(_)) => 2,
                _ => return None,
            };
            depth = depth.checked_sub(pops)? + 1;
        }
        if depth != 1 {
            return None;
        }
        let value = crate::set_text::ReadValueTemplate::Integer {
            program: value.to_vec(),
            at,
        };
        admit_literal_template(&value, None).then(|| Filter::ConstantProperty {
            variable: *variable,
            key: *key,
            value: Box::new(value),
            at,
        })
    }

    pub(super) fn boolean_predicates(&mut self) -> Result<bool, GraphPatternTextError> {
        self.boolean_predicates_of(false)
    }

    /// A scalar or imported-equality AND conjunct of a named path's root
    /// WHERE. Read one term so a following `length(p) > 2` keeps its path
    /// owner. Imported equality uses the ordinary MATCH correlation channel;
    /// OR/NOT never become unconditional join keys.
    pub(super) fn scalar_conjunct(&mut self) -> Result<Option<bool>, GraphPatternTextError> {
        if let Some((variable, target, row, _)) = self.identity_row_correlation()? {
            self.read_correlations.push((variable, target, row));
            return Ok(Some(false));
        }
        if !self.read_row_bindings.is_empty()
            && let Some((variable, target, row, _)) = self.computed_row_correlation()?
        {
            self.read_correlations.push((variable, target, row));
            return Ok(Some(false));
        }
        if let Some((variable, target, row, _)) = self.row_correlation()? {
            self.read_correlations.push((variable, target, row));
            return Ok(Some(false));
        }
        if !self.starts_scalar_predicate()? {
            return Ok(None);
        }
        self.boolean_predicates_of(true).map(Some)
    }

    fn boolean_predicates_of(&mut self, conjunct: bool) -> Result<bool, GraphPatternTextError> {
        let at = self.current.at;
        let mut parsed = Parsed {
            program: Vec::new(),
            extended: false,
            correlations: Vec::new(),
            comparisons: Vec::new(),
            labels: Vec::new(),
            relations: Vec::new(),
            constants: Vec::new(),
        };
        if conjunct {
            self.boolean_unary(0, &mut parsed)?;
        } else {
            self.boolean_or(0, &mut parsed)?;
        }
        if let Some(&(variable, _)) = parsed.labels.first() {
            // Under OR, NOT or parentheses a label test is a Boolean leaf the
            // compound evaluator cannot read; flat, it is an inline label.
            if parsed.extended {
                return Err(error(
                    variable.at,
                    GraphPatternTextErrorKind::Expected(
                        "a label predicate only as a top-level AND conjunct",
                    ),
                ));
            }
            self.syntax.labels.extend(parsed.labels.iter().copied());
        }
        if let Some(&(variable, _)) = parsed.relations.first() {
            // A type test is not a Boolean leaf: flat, it narrows its edge.
            if parsed.extended {
                return Err(error(
                    variable.at,
                    GraphPatternTextErrorKind::Expected(
                        "a relationship type test only as a top-level AND conjunct",
                    ),
                ));
            }
            for (variable, types) in parsed.relations.drain(..) {
                let edge = self
                    .syntax
                    .edges
                    .iter_mut()
                    .find(|edge| {
                        edge.walk.is_none()
                            && edge.variable.is_some_and(|name| name.text == variable.text)
                    })
                    .expect("relation_type_test admits only this clause's edges");
                edge.type_tests.push(types);
            }
        }
        if let Some(&(_, _, _, at)) = parsed.correlations.first() {
            // Under OR, NOT or parentheses the equality is no longer a join
            // key, and a row value is not a filter operand in this profile.
            if parsed.extended {
                return Err(error(
                    at,
                    GraphPatternTextErrorKind::Expected(
                        "an imported row value compared with = only as a top-level AND conjunct",
                    ),
                ));
            }
            self.read_correlations.extend(
                (parsed.correlations.iter()).map(|&(variable, key, row, _)| (variable, key, row)),
            );
        }
        if let Some(comparison) = parsed.comparisons.first() {
            if parsed.extended {
                return Err(error(
                    comparison.at,
                    GraphPatternTextErrorKind::Expected(
                        "an imported row comparison only as a top-level AND conjunct",
                    ),
                ));
            }
            self.read_comparisons
                .as_mut()
                .expect("row comparisons require a multipart ON owner")
                .extend(parsed.comparisons);
        }
        if !parsed.extended {
            // This is the old AND-only profile, not a migration to a different
            // predicate order, cache or transcript merely because syntax grew.
            let mut constants = parsed.constants.into_iter().peekable();
            for (index, item) in parsed.program.into_iter().enumerate() {
                match item {
                    SyntaxItem::Atom(filter) => self.syntax.filters.push(filter),
                    SyntaxItem::And => {}
                    SyntaxItem::Expression { .. }
                        if constants.peek().is_some_and(|(at, _)| *at == index) =>
                    {
                        let (_, filter) = constants.next().expect("peeked constant leaf");
                        self.syntax.filters.push(filter);
                    }
                    _ => unreachable!("extended syntax sets its marker during parsing"),
                }
            }
            return Ok(false);
        }
        // Identity atoms in a compound expression are ordinary Boolean leaves,
        // not unconditional structural constraints. Move their admission count
        // into the common predicate budget without charging any atom twice.
        let identities = parsed
            .program
            .iter()
            .filter(|item| matches!(item, SyntaxItem::Atom(Filter::Identity { .. })))
            .count();
        let predicates = self.predicates.saturating_add(identities);
        if predicates > MAX_PATTERN_PREDICATES {
            return Err(error(
                at,
                GraphPatternTextErrorKind::Build(PatternBuildError::LimitExceeded {
                    dimension: crate::algebra::PatternLimitDimension::Predicates,
                    limit: MAX_PATTERN_PREDICATES,
                    observed: predicates,
                }),
            ));
        }
        self.identities -= identities;
        self.predicates = predicates;
        self.syntax.filters.push(Filter::Boolean {
            program: parsed.program,
            at,
        });
        Ok(true)
    }

    fn boolean_or(
        &mut self,
        depth: usize,
        parsed: &mut Parsed<'a>,
    ) -> Result<(), GraphPatternTextError> {
        self.boolean_xor(depth, parsed)?;
        while self.is_word("OR") {
            let at = self.current.at;
            self.advance()?;
            parsed.extended = true;
            self.boolean_xor(depth, parsed)?;
            parsed.push(SyntaxItem::Or, at)?;
        }
        Ok(())
    }

    fn boolean_xor(
        &mut self,
        depth: usize,
        parsed: &mut Parsed<'a>,
    ) -> Result<(), GraphPatternTextError> {
        self.boolean_and(depth, parsed)?;
        while self.is_word("XOR") {
            let at = self.current.at;
            self.advance()?;
            parsed.extended = true;
            self.boolean_and(depth, parsed)?;
            parsed.push(SyntaxItem::Xor, at)?;
        }
        Ok(())
    }

    fn boolean_and(
        &mut self,
        depth: usize,
        parsed: &mut Parsed<'a>,
    ) -> Result<(), GraphPatternTextError> {
        self.boolean_unary(depth, parsed)?;
        while self.is_word("AND") {
            // Leave the delimiter itself to the existing scoped clause parser.
            // A compound expression plus a scope is refused by that owner; it
            // is never silently rearranged into (A OR B) AND EXISTS.
            if depth == 0 && self.and_starts_existence()? {
                break;
            }
            let at = self.current.at;
            self.advance()?;
            self.boolean_unary(depth, parsed)?;
            parsed.push(SyntaxItem::And, at)?;
        }
        Ok(())
    }

    fn and_starts_existence(&self) -> Result<bool, GraphPatternTextError> {
        let mut lexer = self.lexer.clone();
        let mut token = lexer.next()?;
        if matches!(token.kind, TokenKind::Word(word) if word.eq_ignore_ascii_case("NOT")) {
            token = lexer.next()?;
        }
        if !matches!(token.kind, TokenKind::Word(word) if word.eq_ignore_ascii_case("EXISTS")) {
            return super::scoped::pattern_predicate_follows(token.kind, &mut lexer);
        }
        super::scoped::exists_introducer_follows(&mut lexer)
    }

    // Preserve preexisting variables called not/true/false/null when followed
    // by an atom's identifier syntax. Quoted strings are already one token and
    // cannot introduce operators, parentheses or scopes through this lookahead.
    fn boolean_word_is_variable(&self) -> Result<bool, GraphPatternTextError> {
        let token = self.lexer.clone().next()?;
        Ok(matches!(
            token.kind,
            TokenKind::Punct(b'.' | b'=' | b'!' | b'<' | b'>')
        ) || matches!(token.kind, TokenKind::Word(word) if word.eq_ignore_ascii_case("IS")))
    }

    fn boolean_unary(
        &mut self,
        depth: usize,
        parsed: &mut Parsed<'a>,
    ) -> Result<(), GraphPatternTextError> {
        if depth > MAX_BOOLEAN_NESTING {
            return Err(error(
                self.current.at,
                GraphPatternTextErrorKind::BooleanNesting {
                    limit: MAX_BOOLEAN_NESTING,
                },
            ));
        }
        if self.starts_existence()? {
            return Err(error(
                self.current.at,
                GraphPatternTextErrorKind::UnsupportedBooleanScope,
            ));
        }
        let at = self.current.at;
        // Before the scalar or non-equality ON path claims its function call or arithmetic.
        if let Some(correlation) = self.identity_row_correlation()? {
            parsed.correlations.push(correlation);
            return Ok(());
        }
        if let Some(comparison) = self.computed_row_comparison()? {
            parsed.comparisons.push(comparison);
            return Ok(());
        }
        if !self.read_row_bindings.is_empty()
            && let Some(correlation) = self.computed_row_correlation()?
        {
            parsed.correlations.push(correlation);
            return Ok(());
        }
        if self.relation_type_test(parsed)? {
            return Ok(());
        }
        if self.starts_scalar_predicate()? {
            self.admit_compound_leaf()?;
            let (columns, program) = self.boolean_scalar_expression()?;
            // A flat `v.k = <constant>` keeps the index probe a node map's
            // computed value has (fgdb-2npty); anything else is extended.
            match self.constant_equality(&columns, &program, at) {
                Some(filter) => parsed.constants.push((parsed.program.len(), filter)),
                None => parsed.extended = true,
            }
            return parsed.push(SyntaxItem::Expression { columns, program }, at);
        }
        if self.is_word("NOT") && !self.boolean_word_is_variable()? {
            self.advance()?;
            parsed.extended = true;
            self.boolean_unary(depth + 1, parsed)?;
            return parsed.push(SyntaxItem::Not, at);
        }
        // A bare literal left operand with an IN/NOT IN list takes the shared
        // scalar path, so three-valued membership keeps its unknown result
        // instead of collapsing into a Boolean Truth leaf. Property-left lists
        // retain their pinned OR-of-equality lowering below.
        if (self.is_word("TRUE")
            || self.is_word("FALSE")
            || self.is_word("NULL")
            || matches!(self.current.kind, TokenKind::Quoted(_)))
            && !self.boolean_word_is_variable()?
            && self.literal_starts_in_list()?
        {
            self.admit_compound_leaf()?;
            let (columns, program) = self.boolean_scalar_expression()?;
            parsed.extended = true;
            return parsed.push(SyntaxItem::Expression { columns, program }, at);
        }
        if self.take(b'(')? {
            parsed.extended = true;
            self.boolean_or(depth + 1, parsed)?;
            self.punct(b')', ")")?;
            return Ok(());
        }
        if (self.is_word("TRUE") || self.is_word("FALSE") || self.is_word("NULL"))
            && !self.boolean_word_is_variable()?
        {
            self.capacity(
                self.predicates,
                MAX_PATTERN_PREDICATES,
                crate::algebra::PatternLimitDimension::Predicates,
            )?;
            let value = if self.is_word("NULL") {
                None
            } else {
                Some(self.is_word("TRUE"))
            };
            self.advance()?;
            self.predicates += 1;
            parsed.extended = true;
            return parsed.push(SyntaxItem::Truth(value), at);
        }
        // openCypher `v:L1:L2` over a vertex bound in this scope. No program
        // item: boolean_predicates lowers it or refuses it.
        if let TokenKind::Word(word) = self.current.kind
            && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b':'))
        {
            if !self.syntax.variables.iter().any(|name| name.text == word) {
                return Err(error(at, GraphPatternTextErrorKind::UnknownVariable));
            }
            let variable = self.name()?;
            while self.take(b':')? {
                self.capacity(
                    self.predicates,
                    MAX_PATTERN_PREDICATES,
                    crate::algebra::PatternLimitDimension::Predicates,
                )?;
                parsed.labels.push((variable, self.schema_name()?));
                self.predicates += 1;
            }
            return Ok(());
        }
        if self.compound_property_predicate(parsed)? {
            return Ok(());
        }
        if let Some(correlation) = self.row_correlation()? {
            // No program item: the flat profile ignores its AND, and any
            // other profile refuses the correlation (boolean_predicates).
            parsed.correlations.push(correlation);
            return Ok(());
        }
        if let Some(comparison) = self.row_comparison()? {
            parsed.comparisons.push(comparison);
            return Ok(());
        }
        self.positive_predicate()?;
        let filter = self
            .syntax
            .filters
            .pop()
            .expect("one positive predicate was just parsed");
        parsed.extended |= match &filter {
            Filter::VertexNull { .. } => true,
            // Vertex identity can retain the original structural shortcut.
            // Relationship identity needs the existing typed Boolean operands,
            // including mixed vertex/edge domains and nullable captures.
            Filter::Identity { left, right, .. } => {
                self.syntax.visible_edge(left.text).is_some()
                    || self.syntax.visible_edge(right.text).is_some()
            }
            _ => false,
        };
        parsed.push(SyntaxItem::Atom(filter), at)
    }

    /// A relationship type test on a fixed-length edge of this clause
    /// (fgdb-fj106 design 1): `r:T` (each further `:T` another test),
    /// `type(r) = 'T'`, `'T' = type(r)` or `type(r) IN ['A', 'B']`, which
    /// the comparison's end must follow. No program item: the edge's type
    /// narrows to the tested ones (boolean_predicates). Anything else
    /// consumes nothing and parses as before.
    fn relation_type_test(
        &mut self,
        parsed: &mut Parsed<'a>,
    ) -> Result<bool, GraphPatternTextError> {
        if let TokenKind::Word(word) = self.current.kind
            && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b':'))
            && self.clause_edge(word)
        {
            let variable = self.name()?;
            while self.take(b':')? {
                self.capacity(
                    self.predicates,
                    MAX_PATTERN_PREDICATES,
                    crate::algebra::PatternLimitDimension::Predicates,
                )?;
                parsed.relations.push((variable, vec![self.schema_name()?]));
                self.predicates += 1;
            }
            return Ok(true);
        }
        let snapshot = (self.lexer.clone(), self.current);
        if let Some(test) = self.type_function_test()? {
            self.capacity(
                self.predicates,
                MAX_PATTERN_PREDICATES,
                crate::algebra::PatternLimitDimension::Predicates,
            )?;
            parsed.relations.push(test);
            self.predicates += 1;
            return Ok(true);
        }
        (self.lexer, self.current) = snapshot;
        Ok(false)
    }

    /// Whether `word` names a fixed-length relationship of this clause that
    /// no comprehension local shadows: the edges whose type a test narrows.
    fn clause_edge(&self, word: &str) -> bool {
        !self.elements.contains(&word)
            && self.syntax.edges.iter().any(|edge| {
                edge.walk.is_none() && edge.variable.is_some_and(|name| name.text == word)
            })
    }

    /// `type(r) = 'T'`, `'T' = type(r)` or `type(r) IN [...]`, read on the
    /// parser itself; `None` when the text is not one (the caller restores
    /// the lexer).
    fn type_function_test(
        &mut self,
    ) -> Result<Option<(Name<'a>, Vec<Name<'a>>)>, GraphPatternTextError> {
        if let Some(literal) = self.type_literal()? {
            if !self.take(b'=')? || self.is_punct(b'~') {
                return Ok(None);
            }
            let Some(variable) = self.type_call()? else {
                return Ok(None);
            };
            return Ok(Self::ends_boolean_atom(self.current.kind).then(|| (variable, vec![literal])));
        }
        let Some(variable) = self.type_call()? else {
            return Ok(None);
        };
        let types = if self.take(b'=')? {
            if self.is_punct(b'~') {
                return Ok(None);
            }
            let Some(literal) = self.type_literal()? else {
                return Ok(None);
            };
            vec![literal]
        } else if self.take_word("IN")? {
            if !self.take(b'[')? {
                return Ok(None);
            }
            let mut types = Vec::new();
            if !self.take(b']')? {
                loop {
                    let Some(literal) = self.type_literal()? else {
                        return Ok(None);
                    };
                    types.push(literal);
                    if self.take(b']')? {
                        break;
                    }
                    if !self.take(b',')? {
                        return Ok(None);
                    }
                }
            }
            types
        } else {
            return Ok(None);
        };
        Ok(Self::ends_boolean_atom(self.current.kind).then_some((variable, types)))
    }

    /// `type(r)` over a fixed-length edge of this clause.
    fn type_call(&mut self) -> Result<Option<Name<'a>>, GraphPatternTextError> {
        if !self.is_word("TYPE")
            || !matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'('))
        {
            return Ok(None);
        }
        self.advance()?;
        self.advance()?;
        let TokenKind::Word(word) = self.current.kind else {
            return Ok(None);
        };
        if !self.clause_edge(word) {
            return Ok(None);
        }
        let variable = Name {
            text: word,
            at: self.current.at,
        };
        self.advance()?;
        Ok(self.take(b')')?.then_some(variable))
    }

    /// A quoted type name with no escape, as the name it spells.
    fn type_literal(&mut self) -> Result<Option<Name<'a>>, GraphPatternTextError> {
        let TokenKind::Quoted(raw) = self.current.kind else {
            return Ok(None);
        };
        let delimiter = raw.as_bytes()[0];
        let body = &raw[1..raw.len() - 1];
        if body.contains('\\') || body.as_bytes().contains(&delimiter) {
            return Ok(None);
        }
        let name = Name {
            text: body,
            at: self.current.at + 1,
        };
        self.advance()?;
        Ok(Some(name))
    }

    /// A type test or a bare property ends at a Boolean connective, a closing
    /// bracket, a comprehension's `|`, a clause keyword or the end.
    fn ends_boolean_atom(kind: TokenKind<'a>) -> bool {
        match kind {
            TokenKind::End | TokenKind::Punct(b')' | b'}' | b']' | b'|') => true,
            TokenKind::Word(word) => {
                ["AND", "OR", "XOR"]
                    .iter()
                    .any(|connective| word.eq_ignore_ascii_case(connective))
                    || Self::ends_where(word, None)
            }
            _ => false,
        }
    }

    /// `q.v = m` or `m = q.v`, where `m` is a bare imported row column after
    /// WITH, UNWIND or CALL (fgdb-ezgeq). openCypher defines `(q {v: m})` as
    /// this same equality, and the engine already lowers that map to an
    /// equi-join key. Its semantics are the WHERE comparison's: NULL never
    /// matches and kinds never coerce. Inside an OPTIONAL or EXISTS scope the
    /// row columns are hidden, so nothing here matches. Any other shape (an
    /// operator after `m`, `<`, `<>`) consumes nothing and parses as before.
    ///
    /// `x = m` or `m = x`, where `x` is a root vertex or a root relationship
    /// of this MATCH, is the identity form of the same key: openCypher's
    /// `MATCH (a) WITH a MATCH (b) WHERE a = b` correlates `b` with the
    /// carried `a` exactly as `MATCH (a)` reusing the name does.
    /// `v.k = <value>` where `v` is a root vertex of this MATCH and the value
    /// computes from the leading row, as in `toInteger(row.s)` or `row.a + 1`
    /// (fgdb-2npty): the join key `(v {k: <value>})` makes. The value becomes
    /// a private computed column, as a dotted imported key does.
    /// `id(v) = <imported>`, `<imported> = id(v)`, `elementId(v) = <imported>`
    /// or `<imported> = elementId(v)`, where `v` is an unshadowed root vertex
    /// or unscoped fixed-length relationship of this MATCH and `<imported>`
    /// reads the leading row without consulting any graph variable (fgdb-2acff).
    #[allow(clippy::type_complexity)]
    fn identity_row_correlation(
        &mut self,
    ) -> Result<Option<(Name<'a>, CorrelationTarget<'a>, usize, usize)>, GraphPatternTextError>
    {
        if self.read_row_bindings.is_empty() {
            return Ok(None);
        }
        let at = self.current.at;
        let roots = (self.syntax.variables.get(..self.syntax.root_variables))
            .unwrap_or(&self.syntax.variables);
        let graph_element = |word: &str| -> Option<Name<'a>> {
            if self.elements.contains(&word)
                || self
                    .read_row_bindings
                    .iter()
                    .any(|binding| binding.text == word)
            {
                return None;
            }
            roots
                .iter()
                .copied()
                .find(|variable| variable.text == word)
                .or_else(|| {
                    self.syntax
                        .visible_edge(word)
                        .filter(|(edge, scoped)| !*scoped && edge.walk.is_none())
                        .and_then(|(edge, _)| edge.variable)
                })
        };
        let graph_any = |word: &str| -> bool {
            !self.elements.contains(&word)
                && !self
                    .read_row_bindings
                    .iter()
                    .any(|binding| binding.text == word)
                && (self.syntax.variables.iter().any(|var| var.text == word)
                    || self.syntax.visible_edge(word).is_some()
                    || self.syntax.names_path(word))
        };
        let imported_word = |word: &str| -> bool {
            !self.elements.contains(&word)
                && self
                    .read_row_bindings
                    .iter()
                    .any(|binding| binding.text == word)
        };
        let identity_call =
            |first: Token<'a>,
             lexer: &mut Lexer<'a>|
             -> Result<Option<(Name<'a>, bool, Token<'a>)>, GraphPatternTextError> {
                let TokenKind::Word(func) = first.kind else {
                    return Ok(None);
                };
                let text = if func.eq_ignore_ascii_case("id") {
                    false
                } else if func.eq_ignore_ascii_case("elementId") {
                    true
                } else {
                    return Ok(None);
                };
                if lexer.next()?.kind != TokenKind::Punct(b'(') {
                    return Ok(None);
                }
                let arg = lexer.next()?;
                let TokenKind::Word(word) = arg.kind else {
                    return Ok(None);
                };
                let Some(variable) = graph_element(word) else {
                    return Ok(None);
                };
                if lexer.next()?.kind != TokenKind::Punct(b')') {
                    return Ok(None);
                }
                let after = lexer.next()?;
                Ok(Some((variable, text, after)))
            };
        let atom_boundary = |token: Token<'a>, previous: Option<TokenKind<'a>>| -> bool {
            match token.kind {
                TokenKind::End | TokenKind::Punct(b')' | b'}' | b']' | b'|') => true,
                TokenKind::Word(word) => {
                    ["AND", "OR", "XOR", "INTERSECT", "EXCEPT"]
                        .iter()
                        .any(|kw| word.eq_ignore_ascii_case(kw))
                        || Self::ends_where(word, previous)
                }
                _ => false,
            }
        };
        let scan_imported =
            |start: Token<'a>,
             mut lexer: Lexer<'a>,
             until_eq: bool|
             -> Result<Option<(Token<'a>, Lexer<'a>)>, GraphPatternTextError> {
                let mut token = start;
                let mut depth = 0_usize;
                let mut reads_row = false;
                let mut after_dot = false;
                let mut previous = None;
                loop {
                    if depth == 0 {
                        if until_eq {
                            if token.kind == TokenKind::Punct(b'=') {
                                let next = lexer.next()?;
                                if matches!(next.kind, TokenKind::Punct(b'~' | b'=')) || !reads_row
                                {
                                    return Ok(None);
                                }
                                return Ok(Some((next, lexer)));
                            }
                            if matches!(token.kind, TokenKind::Punct(b'!' | b'<' | b'>'))
                                || atom_boundary(token, previous)
                            {
                                return Ok(None);
                            }
                        } else if atom_boundary(token, previous) {
                            return Ok(reads_row.then_some((token, lexer)));
                        } else if matches!(token.kind, TokenKind::Punct(b'=' | b'!' | b'<' | b'>'))
                        {
                            return Ok(None);
                        }
                        if let TokenKind::Word(word) = token.kind
                            && !after_dot
                            && ["IN", "IS", "STARTS", "ENDS", "CONTAINS", "BETWEEN", "NOT"]
                                .iter()
                                .any(|op| word.eq_ignore_ascii_case(op))
                        {
                            return Ok(None);
                        }
                    }
                    match token.kind {
                        TokenKind::End => return Ok(None),
                        TokenKind::Punct(b'(' | b'[' | b'{') => depth += 1,
                        TokenKind::Punct(b')' | b']' | b'}') => {
                            let Some(next) = depth.checked_sub(1) else {
                                return Ok(None);
                            };
                            depth = next;
                        }
                        TokenKind::Word(word)
                            if !after_dot
                                && !matches!(
                                    lexer.clone().next()?.kind,
                                    TokenKind::Punct(b'(' | b':')
                                ) =>
                        {
                            if graph_any(word) {
                                return Ok(None);
                            }
                            reads_row |= imported_word(word);
                        }
                        _ => {}
                    }
                    after_dot = token.kind == TokenKind::Punct(b'.');
                    previous = Some(token.kind);
                    token = lexer.next()?;
                }
            };

        let mut call_lex = self.lexer.clone();
        if let Some((variable, text, after)) = identity_call(self.current, &mut call_lex)?
            && after.kind == TokenKind::Punct(b'=')
        {
            let rhs = call_lex.next()?;
            if !matches!(rhs.kind, TokenKind::Punct(b'~' | b'='))
                && scan_imported(rhs, call_lex, false)?.is_some()
            {
                self.capacity(
                    self.predicates,
                    MAX_PATTERN_PREDICATES,
                    crate::algebra::PatternLimitDimension::Predicates,
                )?;
                self.advance()?;
                self.punct(b'(', "(")?;
                self.advance()?;
                self.punct(b')', ")")?;
                self.punct(b'=', "=")?;
                let row = if !self.row_value_is_computed()?
                    && let Some(row) = self.imported_row_field()?
                {
                    row
                } else {
                    self.computed_imported_operand()?
                };
                self.predicates += 1;
                return Ok(Some((
                    variable,
                    CorrelationTarget::Identity { text },
                    row,
                    at,
                )));
            }
        }

        if let Some((rhs, mut rhs_lex)) = scan_imported(self.current, self.lexer.clone(), true)?
            && let Some((variable, text, after)) = identity_call(rhs, &mut rhs_lex)?
            && atom_boundary(after, Some(TokenKind::Punct(b')')))
        {
            self.capacity(
                self.predicates,
                MAX_PATTERN_PREDICATES,
                crate::algebra::PatternLimitDimension::Predicates,
            )?;
            let row = if !self.row_value_is_computed()?
                && let Some(row) = self.imported_row_field()?
            {
                row
            } else {
                self.computed_imported_operand()?
            };
            self.punct(b'=', "=")?;
            self.advance()?;
            self.punct(b'(', "(")?;
            self.advance()?;
            self.punct(b')', ")")?;
            self.predicates += 1;
            return Ok(Some((
                variable,
                CorrelationTarget::Identity { text },
                row,
                at,
            )));
        }

        Ok(None)
    }

    #[allow(clippy::type_complexity)]
    fn computed_row_correlation(
        &mut self,
    ) -> Result<Option<(Name<'a>, CorrelationTarget<'a>, usize, usize)>, GraphPatternTextError>
    {
        let at = self.current.at;
        let mut lexer = self.lexer.clone();
        let (
            TokenKind::Word(name),
            TokenKind::Punct(b'.'),
            TokenKind::Word(_) | TokenKind::DelimitedKeyword(_),
            TokenKind::Punct(b'='),
        ) = (
            self.current.kind,
            lexer.next()?.kind,
            lexer.next()?.kind,
            lexer.next()?.kind,
        )
        else {
            return Ok(None);
        };
        let roots = (self.syntax.variables.get(..self.syntax.root_variables))
            .unwrap_or(&self.syntax.variables);
        if !roots.iter().any(|variable| variable.text == name)
            || self.syntax.visible_edge(name).is_some()
            || self
                .read_row_bindings
                .iter()
                .any(|binding| binding.text == name)
        {
            return Ok(None);
        }
        // Classify the value from its first token, consuming nothing.
        let first = lexer.next()?;
        if !self.row_value_computes_from(first, lexer)? {
            return Ok(None);
        }
        self.capacity(
            self.predicates,
            MAX_PATTERN_PREDICATES,
            crate::algebra::PatternLimitDimension::Predicates,
        )?;
        let variable = self.property_variable()?;
        self.punct(b'.', ".")?;
        let key = self.schema_name()?;
        self.punct(b'=', "=")?;
        let row = self.computed_imported_operand()?;
        self.predicates += 1;
        Ok(Some((variable, CorrelationTarget::Property(key), row, at)))
    }

    #[allow(clippy::type_complexity)]
    fn row_correlation(
        &mut self,
    ) -> Result<Option<(Name<'a>, CorrelationTarget<'a>, usize, usize)>, GraphPatternTextError>
    {
        if let Some(correlation) = self.row_field_correlation()? {
            return Ok(Some(correlation));
        }
        if self.read_row_bindings.is_empty() {
            return Ok(None);
        }
        let at = self.current.at;
        let mut lexer = self.lexer.clone();
        let tokens = [
            self.current.kind,
            lexer.next()?.kind,
            lexer.next()?.kind,
            lexer.next()?.kind,
            lexer.next()?.kind,
        ];
        if let [
            TokenKind::Word(left),
            TokenKind::Punct(b'='),
            TokenKind::Word(right),
            TokenKind::End | TokenKind::Word(_) | TokenKind::Punct(b')'),
            _,
        ] = tokens
        {
            let row = |word: &str| {
                (self.read_row_bindings.iter()).position(|binding| binding.text == word)
            };
            // Inside a later required MATCH the variables are that clause's
            // own, all of them candidates; the root count is the outer one.
            let roots = (self.syntax.variables.get(..self.syntax.root_variables))
                .unwrap_or(&self.syntax.variables);
            let element = |word: &str| {
                (roots.iter())
                    .copied()
                    .find(|variable| variable.text == word)
                    .or_else(|| {
                        self.syntax
                            .visible_edge(word)
                            .filter(|(edge, scoped)| !*scoped && edge.walk.is_none())
                            .and_then(|(edge, _)| edge.variable)
                    })
            };
            let pair = match (row(left), element(left), row(right), element(right)) {
                (Some(row), None, None, Some(variable))
                | (None, Some(variable), Some(row), None) => Some((row, variable)),
                _ => None,
            };
            if let Some((row, variable)) = pair {
                self.capacity(
                    self.predicates,
                    MAX_PATTERN_PREDICATES,
                    crate::algebra::PatternLimitDimension::Predicates,
                )?;
                self.advance()?;
                self.punct(b'=', "=")?;
                self.advance()?;
                self.predicates += 1;
                return Ok(Some((variable, CorrelationTarget::Element, row, at)));
            }
        }
        // The atom must end at its fifth token.
        if !matches!(
            lexer.next()?.kind,
            TokenKind::End | TokenKind::Word(_) | TokenKind::Punct(b')')
        ) {
            return Ok(None);
        }
        let row =
            |word: &str| (self.read_row_bindings.iter()).position(|binding| binding.text == word);
        let (row, property_first) = match tokens {
            [
                TokenKind::Word(_),
                TokenKind::Punct(b'.'),
                TokenKind::Word(_) | TokenKind::DelimitedKeyword(_),
                TokenKind::Punct(b'='),
                TokenKind::Word(name),
            ] => (row(name), true),
            [
                TokenKind::Word(name),
                TokenKind::Punct(b'='),
                TokenKind::Word(_),
                TokenKind::Punct(b'.'),
                TokenKind::Word(_) | TokenKind::DelimitedKeyword(_),
            ] => (row(name), false),
            _ => (None, false),
        };
        let Some(row) = row else {
            return Ok(None);
        };
        self.capacity(
            self.predicates,
            MAX_PATTERN_PREDICATES,
            crate::algebra::PatternLimitDimension::Predicates,
        )?;
        if !property_first {
            self.advance()?;
            self.punct(b'=', "=")?;
        }
        let variable = self.property_variable()?;
        self.punct(b'.', ".")?;
        let key = self.schema_name()?;
        if property_first {
            self.punct(b'=', "=")?;
            self.advance()?;
        }
        self.predicates += 1;
        Ok(Some((variable, CorrelationTarget::Property(key), row, at)))
    }

    fn literal_starts_in_list(&self) -> Result<bool, GraphPatternTextError> {
        let mut lexer = self.lexer.clone();
        let mut token = lexer.next()?;
        if matches!(token.kind, TokenKind::Word(word) if word.eq_ignore_ascii_case("NOT")) {
            token = lexer.next()?;
        }
        Ok(matches!(token.kind, TokenKind::Word(word) if word.eq_ignore_ascii_case("IN")))
    }

    fn starts_scalar_predicate(&self) -> Result<bool, GraphPatternTextError> {
        // A number or text literal on the left (`1 = a.n`, `'b' < a.s`) is a
        // scalar comparison; the flat lowering reads only `v.p op value`.
        if matches!(
            self.current.kind,
            TokenKind::Digits(_) | TokenKind::Quoted(_)
        ) {
            return Ok(true);
        }
        let mut lexer = self.lexer.clone();
        let mut token = self.current;
        let mut depth = 0_usize;
        let mut list_depth = 0_usize;
        let mut arithmetic = false;
        let mut operand_end = false;
        let mut after_dot = false;
        let mut previous = None;
        // A bare property is a Boolean input. The scalar VM preserves NULL
        // for a missing value and treats a non-Boolean scalar as UNKNOWN.
        if let Some(mut suffix) = self.after_property()?
            && Self::ends_boolean_atom(suffix.next()?.kind)
        {
            return Ok(true);
        }
        let property_compound = self.starts_compound_property_predicate()?;
        // A comparison chain (`a.p < b.q = c.r`) needs the scalar compiler;
        // `<=`, `<>`, `>=` and `!=` each count once.
        let mut comparisons = 0_usize;
        let mut comparing = false;
        loop {
            match token.kind {
                TokenKind::End | TokenKind::Punct(b'{' | b'}') => break,
                TokenKind::Punct(b'(') => depth += 1,
                TokenKind::Punct(b')') if depth == 0 => break,
                TokenKind::Punct(b')') => depth -= 1,
                TokenKind::Punct(b'[') => list_depth += 1,
                TokenKind::Punct(b']') if list_depth != 0 => list_depth -= 1,
                // A comprehension's single pipe ends its WHERE predicate.
                // Only a pair is concatenation. Keep pipes inside a nested
                // list expression on the scalar path that owns that list.
                TokenKind::Punct(b'|')
                    if depth == 0
                        && list_depth == 0
                        && !matches!(lexer.clone().next()?.kind, TokenKind::Punct(b'|')) =>
                {
                    break;
                }
                // `||` concatenation and `=~` matching need the scalar compiler.
                TokenKind::Punct(b'|' | b'~') => return Ok(true),
                TokenKind::Punct(b'<' | b'>' | b'=' | b'!') if depth == 0 && !comparing => {
                    comparisons += 1;
                    if comparisons > 1 {
                        return Ok(true);
                    }
                }
                TokenKind::Punct(b'+' | b'*' | b'/' | b'%' | b'^') => arithmetic = true,
                TokenKind::Parameter(_)
                    if matches!(lexer.clone().next()?.kind, TokenKind::Punct(b'.')) =>
                {
                    // Map argument fields are bound operands of the existing
                    // scalar VM, including simple property comparisons.
                    return Ok(true);
                }
                TokenKind::Punct(b'-') => {
                    // A signed numeric RHS keeps the original typed comparison
                    // (including i64::MIN). Binary subtraction and nonliteral
                    // unary negation require the existing scalar compiler.
                    if operand_end
                        || token.at == self.current.at
                        || !matches!(lexer.clone().next()?.kind, TokenKind::Digits(_))
                    {
                        arithmetic = true;
                    }
                }
                TokenKind::Word(word) => {
                    // id(x)/elementId(x) (fgdb-j687q) are scalar operands too;
                    // their argument is an element column, not a scalar, so
                    // they are not SCALAR_FUNCTIONS.
                    if !after_dot
                        && (super::SCALAR_FUNCTIONS
                            .iter()
                            .any(|keyword| word.eq_ignore_ascii_case(keyword))
                            || word.eq_ignore_ascii_case("ID")
                            || word.eq_ignore_ascii_case("ELEMENTID"))
                        && matches!(lexer.clone().next()?.kind, TokenKind::Punct(b'('))
                    {
                        return Ok(true);
                    }
                    // `length(<expression>)` of text; `length(p)` of a lone
                    // name keeps the path predicate reading (fgdb-20foe).
                    if !after_dot
                        && word.eq_ignore_ascii_case("LENGTH")
                        && Self::length_argument(lexer.clone())? == Some(None)
                    {
                        return Ok(true);
                    }
                    if !after_dot
                        && operand_end
                        && ["STARTS", "ENDS", "CONTAINS"]
                            .iter()
                            .any(|keyword| word.eq_ignore_ascii_case(keyword))
                    {
                        return Ok(true);
                    }
                    // The atom ends at a Boolean connector or a clause keyword: a
                    // following `CREATE (a)-[:R]->(b)` is not arithmetic.
                    if depth == 0
                        && !after_dot
                        && (word.eq_ignore_ascii_case("AND")
                            || word.eq_ignore_ascii_case("OR")
                            || word.eq_ignore_ascii_case("XOR")
                            || Self::ends_where(word, previous))
                    {
                        break;
                    }
                    // Ordinary property membership retains comparison lowering
                    // and its per-member admission. Continue scanning so an
                    // actual computed list operand still selects scalar IR.
                    // Other left operands (including literals) need scalar IN.
                    // NOT is scanned normally, never by consuming an extra token.
                    if depth == 0
                        && !after_dot
                        && !property_compound
                        && word.eq_ignore_ascii_case("IN")
                    {
                        return Ok(true);
                    }
                }
                _ => {}
            }
            operand_end = match token.kind {
                TokenKind::Digits(_)
                | TokenKind::Parameter(_)
                | TokenKind::Quoted(_)
                | TokenKind::DelimitedKeyword(_)
                | TokenKind::Punct(b')' | b']') => true,
                TokenKind::Word(word) => {
                    after_dot
                        || !["NOT", "IN", "BETWEEN", "IS", "AND", "OR", "XOR"]
                            .iter()
                            .any(|keyword| word.eq_ignore_ascii_case(keyword))
                }
                _ => false,
            };
            after_dot = matches!(token.kind, TokenKind::Punct(b'.'));
            comparing = matches!(token.kind, TokenKind::Punct(b'<' | b'>' | b'=' | b'!'));
            previous = Some(token.kind);
            token = lexer.next()?;
        }
        Ok(arithmetic)
    }

    /// Recognize a graph property without consuming its source tokens.
    fn after_property(&self) -> Result<Option<Lexer<'a>>, GraphPatternTextError> {
        if !matches!(self.current.kind, TokenKind::Word(_)) {
            return Ok(None);
        }
        let mut lexer = self.lexer.clone();
        if matches!(lexer.next()?.kind, TokenKind::Punct(b'.'))
            && matches!(lexer.next()?.kind, TokenKind::Word(_) | TokenKind::DelimitedKeyword(_))
        {
            Ok(Some(lexer))
        } else {
            Ok(None)
        }
    }

    /// Look ahead with the existing bounded lexer. Never consume a partial
    /// ordinary comparison, and do not mistake keyword-looking names for
    /// operators. Syntax errors still precede every catalog callback.
    fn starts_compound_property_predicate(&self) -> Result<bool, GraphPatternTextError> {
        let Some(mut lexer) = self.after_property()? else {
            return Ok(false);
        };
        let mut token = lexer.next()?;
        if matches!(token.kind, TokenKind::Word(word) if word.eq_ignore_ascii_case("NOT")) {
            token = lexer.next()?;
        }
        Ok(match token.kind {
            TokenKind::Word(word) if word.eq_ignore_ascii_case("BETWEEN") => true,
            // A list argument (`n.p IN $ids`) is the scalar compiler's
            // membership; this lowering reads only a literal list (fgdb-dn9q3).
            TokenKind::Word(word) if word.eq_ignore_ascii_case("IN") => {
                !matches!(lexer.next()?.kind, TokenKind::Parameter(_))
            }
            _ => false,
        })
    }

    fn admit_compound_leaf(&mut self) -> Result<(), GraphPatternTextError> {
        self.capacity(
            self.predicates,
            MAX_PATTERN_PREDICATES,
            crate::algebra::PatternLimitDimension::Predicates,
        )?;
        self.predicates += 1;
        Ok(())
    }

    fn compound_operand(
        &mut self,
        variable: Name<'a>,
        key: Name<'a>,
        comparison: IntegerComparison,
        parsed: &mut Parsed<'a>,
    ) -> Result<(), GraphPatternTextError> {
        let at = self.current.at;
        self.admit_compound_leaf()?;
        let filter = self.property_operand(variable, key, comparison)?;
        parsed.push(SyntaxItem::Atom(filter), at)
    }

    /// IN is a left-associated OR of equality comparisons; BETWEEN is the
    /// conjunction of inclusive comparisons. Apply NOT to the complete result,
    /// never to individual operands: a NULL member must remain UNKNOWN when
    /// nothing matches. Explicit operands can be literals, typed parameters or
    /// bound properties. These are bounded list constructors, not list-valued
    /// parameters, subqueries, or a new scalar comparison implementation.
    fn compound_property_predicate(
        &mut self,
        parsed: &mut Parsed<'a>,
    ) -> Result<bool, GraphPatternTextError> {
        if !self.starts_compound_property_predicate()? {
            return Ok(false);
        }
        let at = self.current.at;
        let variable = self.property_variable()?;
        self.punct(b'.', ".")?;
        let key = self.schema_name()?;
        let negate = self.take_word("NOT")?;
        parsed.extended = true;
        if self.take_word("IN")? {
            self.punct(b'[', "[")?;
            if self.take(b']')? {
                // Even an empty list must resolve its left property and retain
                // the eager evaluator's source-error boundary. IS NULL is
                // total; (property IS NULL AND FALSE) is always FALSE, including
                // missing/stored NULL. Negation below makes NOT IN [] TRUE.
                self.admit_compound_leaf()?;
                parsed.push(
                    SyntaxItem::Atom(Filter::Null {
                        variable,
                        key,
                        is_null: true,
                    }),
                    at,
                )?;
                self.admit_compound_leaf()?;
                parsed.push(SyntaxItem::Truth(Some(false)), at)?;
                parsed.push(SyntaxItem::And, at)?;
            } else {
                let mut first = true;
                loop {
                    self.compound_operand(variable, key, IntegerComparison::Equal, parsed)?;
                    if !first {
                        parsed.push(SyntaxItem::Or, at)?;
                    }
                    first = false;
                    if self.take(b']')? {
                        break;
                    }
                    self.punct(b',', ", or ]")?;
                }
            }
        } else {
            self.word("BETWEEN")?;
            self.compound_operand(variable, key, IntegerComparison::GreaterOrEqual, parsed)?;
            // This AND belongs to the range, not to the surrounding Boolean
            // conjunction. Parentheses, NOT and OR retain their usual binding.
            self.word("AND")?;
            self.compound_operand(variable, key, IntegerComparison::LessOrEqual, parsed)?;
            parsed.push(SyntaxItem::And, at)?;
        }
        if negate {
            parsed.push(SyntaxItem::Not, at)?;
        }
        Ok(true)
    }
}

#[derive(Clone)]
enum Atom {
    Property {
        variable: String,
        key: PropertyKeyId,
        comparison: IntegerComparison,
        value: Number,
    },
    Scalar {
        variable: String,
        key: PropertyKeyId,
        predicate: ScalarPredicate,
    },
    Null {
        variable: String,
        key: PropertyKeyId,
        is_null: bool,
    },
    VertexNull {
        variable: String,
        is_null: bool,
    },
    Identity {
        left: String,
        right: String,
        equal: bool,
    },
    Properties {
        left: String,
        left_key: PropertyKeyId,
        right: String,
        right_key: PropertyKeyId,
        comparison: IntegerComparison,
    },
}
#[derive(Clone)]
enum Item {
    Atom(Atom),
    StoredProperty {
        variable: String,
        key: PropertyKeyId,
        comparison: IntegerComparison,
        value: crate::set_text::ReadValueTemplate,
    },
    /// A column with no key is the vertex itself (id()/elementId()).
    Expression {
        columns: Vec<(String, Option<PropertyKeyId>)>,
        program: Vec<crate::mutation_text::MutationIntegerTemplateOp>,
    },
    Truth(Option<bool>),
    And,
    Or,
    Xor,
    Not,
}

/// Resolved immutable syntax. Only typed numeric/scalar operands vary during
/// binding; names are not resolved again and arguments never become text.
#[derive(Clone)]
pub(super) struct BoundBooleanTemplate {
    program: Vec<Item>,
    at: usize,
    edge_variables: Vec<String>,
}

impl BoundBooleanTemplate {
    /// Inspect the same resolved property operands and eager scalar columns
    /// that binding supplies to the Boolean evaluator. No argument value can
    /// erase a read, and names distinguish domains rather than entity aliases.
    /// Keyless scalar columns are element identities; other graph projections
    /// are refused by `boolean_scalar_expression` before this template exists.
    pub(super) fn selects_on_any_property(
        &self,
        mut property: impl FnMut(crate::GraphSetColumnType, PropertyKeyId) -> bool,
    ) -> bool {
        let mut reads = |variable: &str, key| {
            let kind = if self.edge_variables.iter().any(|name| name == variable) {
                crate::GraphSetColumnType::Edge
            } else {
                crate::GraphSetColumnType::Vertex
            };
            property(kind, key)
        };
        self.program.iter().any(|item| match item {
            Item::StoredProperty { variable, key, .. } => reads(variable, *key),
            Item::Atom(atom) => match atom {
                Atom::Property { variable, key, .. }
                | Atom::Scalar { variable, key, .. }
                | Atom::Null { variable, key, .. } => reads(variable, *key),
                Atom::Properties {
                    left,
                    left_key,
                    right,
                    right_key,
                    ..
                } => reads(left, *left_key) || reads(right, *right_key),
                Atom::VertexNull { .. } | Atom::Identity { .. } => false,
            },
            Item::Expression { columns, .. } => columns
                .iter()
                .any(|(variable, key)| key.is_some_and(|key| reads(variable, key))),
            Item::Truth(_) | Item::And | Item::Or | Item::Xor | Item::Not => false,
        })
    }

    /// Append the resolved unbound program: variable/property identities,
    /// comparisons and structure only. Numeric operands encode as typed
    /// literals or parameter indices through the shared helper; scalar
    /// predicates keep their canonical transcript. Values never enter.
    pub(super) fn append_template_transcript(&self, bytes: &mut Vec<u8>) {
        fn encode_atom(bytes: &mut Vec<u8>, atom: &Atom) {
            match atom {
                Atom::Property {
                    variable,
                    key,
                    comparison,
                    value,
                } => {
                    bytes.push(0);
                    append_name(bytes, variable);
                    bytes.extend_from_slice(&key.0.to_be_bytes());
                    bytes.push(comparison_tag(*comparison));
                    append_number(bytes, value);
                }
                Atom::Scalar {
                    variable,
                    key,
                    predicate,
                } => {
                    bytes.push(1);
                    append_name(bytes, variable);
                    bytes.extend_from_slice(&key.0.to_be_bytes());
                    append_scalar_predicate(bytes, predicate);
                }
                Atom::Null {
                    variable,
                    key,
                    is_null,
                } => {
                    bytes.push(2);
                    append_name(bytes, variable);
                    bytes.extend_from_slice(&key.0.to_be_bytes());
                    bytes.push(u8::from(*is_null));
                }
                Atom::VertexNull { variable, is_null } => {
                    bytes.push(3);
                    append_name(bytes, variable);
                    bytes.push(u8::from(*is_null));
                }
                Atom::Identity { left, right, equal } => {
                    bytes.push(4);
                    append_name(bytes, left);
                    append_name(bytes, right);
                    bytes.push(u8::from(*equal));
                }
                Atom::Properties {
                    left,
                    left_key,
                    right,
                    right_key,
                    comparison,
                } => {
                    bytes.push(5);
                    append_name(bytes, left);
                    bytes.extend_from_slice(&left_key.0.to_be_bytes());
                    append_name(bytes, right);
                    bytes.extend_from_slice(&right_key.0.to_be_bytes());
                    bytes.push(comparison_tag(*comparison));
                }
            }
        }
        fn encode_item(bytes: &mut Vec<u8>, item: &Item) {
            match item {
                Item::StoredProperty {
                    variable,
                    key,
                    comparison,
                    value,
                } => {
                    if *comparison == IntegerComparison::Equal {
                        bytes.push(7);
                    } else {
                        bytes.push(8);
                        bytes.push(comparison_tag(*comparison));
                    }
                    append_name(bytes, variable);
                    bytes.extend_from_slice(&key.0.to_be_bytes());
                    value.append_template_transcript(bytes);
                }
                Item::Atom(atom) => {
                    bytes.push(0);
                    encode_atom(bytes, atom);
                }
                Item::Expression { columns, program } => {
                    // Property-only expressions keep their bytes; a vertex
                    // column (id()/elementId(), fgdb-j687q) selects tag 6,
                    // which tags each column.
                    let vertices = columns.iter().any(|(_, key)| key.is_none());
                    bytes.push(if vertices { 6 } else { 1 });
                    bytes.extend_from_slice(&(columns.len() as u64).to_be_bytes());
                    for (variable, key) in columns {
                        append_name(bytes, variable);
                        match key {
                            Some(key) => {
                                if vertices {
                                    bytes.push(1);
                                }
                                bytes.extend_from_slice(&key.0.to_be_bytes());
                            }
                            None => bytes.push(0),
                        }
                    }
                    bytes.extend_from_slice(&(program.len() as u64).to_be_bytes());
                    for op in program {
                        op.append_template_transcript(bytes);
                    }
                }
                Item::Truth(value) => {
                    bytes.push(2);
                    bytes.push(match value {
                        None => 0,
                        Some(false) => 1,
                        Some(true) => 2,
                    });
                }
                Item::And => bytes.push(3),
                Item::Or => bytes.push(4),
                Item::Not => bytes.push(5),
                Item::Xor => bytes.push(9),
            }
        }
        bytes.extend_from_slice(&(self.program.len() as u64).to_be_bytes());
        for instruction in &self.program {
            encode_item(bytes, instruction);
        }
        if !self.edge_variables.is_empty() {
            bytes.extend_from_slice(b"edge-properties\0");
            bytes.extend_from_slice(&(self.edge_variables.len() as u64).to_be_bytes());
            for variable in &self.edge_variables {
                append_name(bytes, variable);
            }
        }
    }
}

/// Comparison tag mirroring the algebra transcript convention, shared by
/// sibling aggregate and having transcripts within this module tree.
pub(super) fn comparison_tag(comparison: IntegerComparison) -> u8 {
    match comparison {
        IntegerComparison::Equal => 0,
        IntegerComparison::NotEqual => 1,
        IntegerComparison::Less => 2,
        IntegerComparison::LessOrEqual => 3,
        IntegerComparison::Greater => 4,
        IntegerComparison::GreaterOrEqual => 5,
    }
}

/// Canonical scalar predicate identity: kind-tagged canonical value plus the
/// comparison tag, without the algebra-private transcript convention.
fn append_scalar_predicate(bytes: &mut Vec<u8>, predicate: &ScalarPredicate) {
    bytes.push(comparison_tag(predicate.comparison()));
    let value = predicate.canonical_value_bytes();
    bytes.extend_from_slice(&(value.len() as u64).to_be_bytes());
    bytes.extend_from_slice(value);
}

/// Fixed-width identifier framing over resolved, immutable variable names.
fn append_name(bytes: &mut Vec<u8>, name: &str) {
    bytes.extend_from_slice(&(name.len() as u64).to_be_bytes());
    bytes.extend_from_slice(name.as_bytes());
}

/// Shared unbound numeric operand encoding: typed literal or parameter index.
pub(super) fn append_number(bytes: &mut Vec<u8>, number: &Number) {
    match number {
        Number::Literal(GqlParameterValue::Int64(value)) => {
            bytes.push(0);
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        Number::Literal(GqlParameterValue::UInt64(value)) => {
            bytes.push(1);
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        Number::Parameter(index) => {
            bytes.push(2);
            bytes.extend_from_slice(&(*index as u64).to_be_bytes());
        }
        Number::Literal(_) => unreachable!("numeric syntax and schema agree"),
    }
}

impl BoundBooleanTemplate {
    pub(super) fn resolve<'a>(
        program: Vec<SyntaxItem<'a>>,
        at: usize,
        edges: &[Edge<'a>],
        symbol: &mut impl FnMut(GraphSymbolKind, Name<'a>) -> Result<GraphSymbol, GraphPatternTextError>,
    ) -> Result<Self, GraphPatternTextError> {
        let mut property = |name| {
            let GraphSymbol::Property(key) = symbol(GraphSymbolKind::Property, name)? else {
                unreachable!("the shared catalog resolver checks the symbol domain")
            };
            Ok::<_, GraphPatternTextError>(key)
        };
        let mut resolved = Vec::new();
        for instruction in program {
            resolved.push(match instruction {
                SyntaxItem::StoredProperty {
                    variable,
                    key,
                    comparison,
                    value,
                } => Item::StoredProperty {
                    variable: variable.text.to_owned(),
                    key: property(key)?,
                    comparison,
                    value,
                },
                SyntaxItem::Expression { columns, program } => Item::Expression {
                    columns: columns
                        .into_iter()
                        .map(|(variable, key)| {
                            key.map(&mut property)
                                .transpose()
                                .map(|key| (variable.text.to_owned(), key))
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                    program,
                },
                SyntaxItem::Truth(value) => Item::Truth(value),
                SyntaxItem::And => Item::And,
                SyntaxItem::Or => Item::Or,
                SyntaxItem::Xor => Item::Xor,
                SyntaxItem::Not => Item::Not,
                SyntaxItem::Atom(filter) => Item::Atom(match filter {
                    Filter::Property {
                        variable,
                        key,
                        comparison,
                        value,
                    } => Atom::Property {
                        variable: variable.text.to_owned(),
                        key: property(key)?,
                        comparison,
                        value,
                    },
                    Filter::Scalar {
                        variable,
                        key,
                        predicate,
                    } => Atom::Scalar {
                        variable: variable.text.to_owned(),
                        key: property(key)?,
                        predicate,
                    },
                    Filter::Null {
                        variable,
                        key,
                        is_null,
                    } => Atom::Null {
                        variable: variable.text.to_owned(),
                        key: property(key)?,
                        is_null,
                    },
                    Filter::VertexNull { variable, is_null } => Atom::VertexNull {
                        variable: variable.text.to_owned(),
                        is_null,
                    },
                    Filter::Identity { left, right, equal } => Atom::Identity {
                        left: left.text.to_owned(),
                        right: right.text.to_owned(),
                        equal,
                    },
                    Filter::Properties {
                        left,
                        left_key,
                        right,
                        right_key,
                        comparison,
                    } => Atom::Properties {
                        left: left.text.to_owned(),
                        left_key: property(left_key)?,
                        right: right.text.to_owned(),
                        right_key: property(right_key)?,
                        comparison,
                    },
                    Filter::Boolean { .. } => {
                        return Err(error(at, GraphPatternTextErrorKind::BooleanExpression));
                    }
                    // Only a node map writes one, and a node's map binds at
                    // its own pattern, never inside a Boolean program.
                    Filter::ConstantProperty { at, .. } => {
                        return Err(error(
                            at,
                            GraphPatternTextErrorKind::Expected(
                                "literal or typed parameter in relationship map",
                            ),
                        ));
                    }
                    // Path predicates bind only at the root scope (see
                    // scoped::predicate_captures); a Boolean program refuses them.
                    Filter::PathCapture(_)
                    | Filter::PathLength { .. }
                    | Filter::PathNull { .. } => {
                        return Err(error(
                            at,
                            GraphPatternTextErrorKind::Expected("root path predicate"),
                        ));
                    }
                }),
            });
        }
        let edge_variables = edges
            .iter()
            .filter_map(|edge| edge.variable)
            .filter(|name| {
                resolved.iter().any(|item| match item {
                    Item::StoredProperty { variable, .. } => variable == name.text,
                    Item::Atom(
                        Atom::Property { variable, .. }
                        | Atom::Scalar { variable, .. }
                        | Atom::Null { variable, .. }
                        | Atom::VertexNull { variable, .. },
                    ) => variable == name.text,
                    Item::Atom(
                        Atom::Properties { left, right, .. } | Atom::Identity { left, right, .. },
                    ) => left == name.text || right == name.text,
                    Item::Expression { columns, .. } => {
                        columns.iter().any(|(variable, _)| variable == name.text)
                    }
                    _ => false,
                })
            })
            .map(|name| name.text.to_owned())
            .collect();
        Ok(Self {
            program: resolved,
            at,
            edge_variables,
        })
    }

    fn property_operand<'a>(&self, variable: &'a str, key: PropertyKeyId) -> Operand<'a> {
        if self.edge_variables.iter().any(|name| name == variable) {
            Operand::EdgeProperty { variable, key }
        } else {
            Operand::Property { variable, key }
        }
    }

    /// A key-less scalar column (id()/elementId()) reads the element itself:
    /// the captured relationship for an edge variable, else the vertex.
    fn element_operand<'a>(&self, variable: &'a str) -> Operand<'a> {
        if self.edge_variables.iter().any(|name| name == variable) {
            Operand::Edge(variable)
        } else {
            Operand::Vertex(variable)
        }
    }

    pub(super) fn bind(
        &self,
        values: &[GqlParameterValue],
    ) -> Result<GraphBooleanExpression, GraphPatternTextError> {
        let property = |variable, key| self.property_operand(variable, key);
        let stored = self
            .program
            .iter()
            .map(|item| match item {
                Item::StoredProperty { value, .. } => {
                    bind_stored_literal(value, values, self.at).map(Some)
                }
                _ => Ok(None),
            })
            .collect::<Result<Vec<_>, GraphPatternTextError>>()?;
        // Finish the operand storage before taking any references into it.
        // Canonical scalar arguments reuse their checked Arc/encoding; numeric
        // operands encode once for this bound immutable expression.
        let literals = self
            .program
            .iter()
            .map(|item| match item {
                Item::Atom(Atom::Scalar { predicate, .. }) => Ok(Some(predicate.clone())),
                Item::Atom(Atom::Property { value, .. }) => match value.value(values) {
                    GqlParameterValue::Int64(value) => {
                        ScalarPredicate::new(CanonicalScalar::Int(value), IntegerComparison::Equal)
                            .map(Some)
                            .map_err(|_| error(self.at, GraphPatternTextErrorKind::ScalarLiteral))
                    }
                    GqlParameterValue::Scalar(value) => {
                        Ok(Some(value.predicate(IntegerComparison::Equal)))
                    }
                    GqlParameterValue::UInt64(_)
                    | GqlParameterValue::List(_)
                    | GqlParameterValue::Map(_) => {
                        Err(error(self.at, GraphPatternTextErrorKind::BooleanExpression))
                    }
                },
                _ => Ok(None),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let expressions = self
            .program
            .iter()
            .map(|item| match item {
                Item::Expression { program, .. } => {
                    Parser::bind_boolean_scalar(program, values, self.at).map(Some)
                }
                _ => Ok(None),
            })
            .collect::<Result<Vec<_>, GraphPatternTextError>>()?;
        let expression_columns = self
            .program
            .iter()
            .map(|item| match item {
                Item::Expression { columns, .. } => columns
                    .iter()
                    .map(|(variable, key)| match key {
                        Some(key) => property(variable, *key),
                        None => self.element_operand(variable),
                    })
                    .collect(),
                _ => Vec::new(),
            })
            .collect::<Vec<Vec<Operand<'_>>>>();
        let mut program = Vec::new();
        for (index, (item, literal)) in self.program.iter().zip(&literals).enumerate() {
            program.push(match item {
                Item::StoredProperty {
                    variable,
                    key,
                    comparison,
                    ..
                } => Op::Compare {
                    left: property(variable, *key),
                    comparison: *comparison,
                    right: Operand::StoredLiteral(
                        stored[index].as_ref().expect("bound stored literal"),
                    ),
                },
                Item::Expression { .. } => Op::Expression {
                    expression: expressions[index]
                        .as_ref()
                        .expect("bound scalar expression"),
                    columns: &expression_columns[index],
                },
                Item::Truth(value) => Op::Truth(*value),
                Item::And => Op::And,
                Item::Or => Op::Or,
                Item::Xor => Op::Xor,
                Item::Not => Op::Not,
                Item::Atom(atom) => match atom {
                    Atom::Property {
                        variable,
                        key,
                        comparison,
                        ..
                    } => Op::Compare {
                        left: property(variable, *key),
                        comparison: *comparison,
                        right: Operand::CheckedLiteral(
                            literal.as_ref().expect("bound numeric/scalar literal"),
                        ),
                    },
                    Atom::Scalar {
                        variable,
                        key,
                        predicate,
                    } => Op::Compare {
                        left: property(variable, *key),
                        comparison: predicate.comparison(),
                        right: Operand::CheckedLiteral(
                            literal.as_ref().expect("bound scalar literal"),
                        ),
                    },
                    Atom::Null {
                        variable,
                        key,
                        is_null,
                    } => Op::IsNull {
                        operand: property(variable, *key),
                        is_null: *is_null,
                    },
                    Atom::VertexNull { variable, is_null } => Op::IsNull {
                        operand: self.element_operand(variable),
                        is_null: *is_null,
                    },
                    Atom::Identity { left, right, equal } => Op::Compare {
                        left: self.element_operand(left),
                        right: self.element_operand(right),
                        comparison: if *equal {
                            IntegerComparison::Equal
                        } else {
                            IntegerComparison::NotEqual
                        },
                    },
                    Atom::Properties {
                        left,
                        left_key,
                        right,
                        right_key,
                        comparison,
                    } => Op::Compare {
                        left: property(left, *left_key),
                        comparison: *comparison,
                        right: property(right, *right_key),
                    },
                },
            });
        }
        GraphBooleanExpression::prepare(&program)
            .map_err(|_| error(self.at, GraphPatternTextErrorKind::BooleanExpression))
    }
    pub(super) fn template_bytes(&self) -> Vec<u8> {
        let mut bytes = b"fgdb:gql:boolean-text-template:v1\0".to_vec();
        self.append_template_transcript(&mut bytes);
        bytes
    }
}

/// Same spelling, different resolved meaning: the transcript follows the
/// catalog symbols and argument contract, not the source text bytes.
#[cfg(test)]
mod template_tests {
    use super::*;

    fn template(
        statement: &str,
        resolve: impl FnMut(GraphSymbolKind, &str) -> Option<GraphSymbol>,
    ) -> Vec<u8> {
        boolean_template_bytes(&PreparedGraphText::prepare(statement, resolve).unwrap())
    }

    fn template_with_parameters(
        statement: &str,
        declarations: &[(&str, GqlParameterType)],
        resolve: impl FnMut(GraphSymbolKind, &str) -> Option<GraphSymbol>,
    ) -> Vec<u8> {
        boolean_template_bytes(
            &PreparedGraphText::prepare_with_parameter_types(statement, declarations, resolve)
                .unwrap(),
        )
    }

    /// Full resolved template via the facade accessor.
    fn boolean_template_bytes(prepared: &PreparedGraphText) -> Vec<u8> {
        prepared.template_bytes()
    }

    fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        match (kind, name) {
            (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(PropertyKeyId(1))),
            (GraphSymbolKind::Property, "q") => Some(GraphSymbol::Property(PropertyKeyId(2))),
            _ => None,
        }
    }

    fn other_symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        match (kind, name) {
            (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(PropertyKeyId(2))),
            (GraphSymbolKind::Property, "q") => Some(GraphSymbol::Property(PropertyKeyId(1))),
            _ => None,
        }
    }

    #[test]
    fn inline_collection_reads_remain_visible_before_binding_to_write_selection_analysis() {
        let resolve = |kind, name: &str| {
            if kind == GraphSymbolKind::Relation && name == "R" {
                Some(GraphSymbol::Relation(RelationId(1)))
            } else {
                symbols(kind, name)
            }
        };
        for (statement, feeds) in [
            ("MATCH (n {p: [1]}) SET n.p = 2", true),
            ("MATCH (n {p: [1]}) SET n.q = 2", false),
            (
                "MATCH (a) OPTIONAL MATCH (a)-[:R]->(b {p: []}) SET b.p = 2",
                true,
            ),
            ("MATCH (a)-[r:R {p: []}]->(b) SET r.p = 2", true),
            ("MATCH (a)-[r:R {p: []}]->(b) SET a.p = 2", false),
        ] {
            let prepared =
                crate::PreparedGraphMutationText::prepare(statement, RelationId(1), resolve)
                    .unwrap();
            assert_eq!(prepared.feeds_own_match(), feeds, "{statement}");
        }
    }

    #[test]
    fn template_tracks_resolved_symbols_and_parameter_identity() {
        let base = template("MATCH (n) WHERE n.p = 1 RETURN n", symbols);
        assert_eq!(base, template("MATCH (n) WHERE n.p = 1 RETURN n", symbols));
        assert_ne!(base, template("MATCH (n) WHERE n.q = 1 RETURN n", symbols));
        assert_ne!(base, template("MATCH (n) WHERE n.p = 2 RETURN n", symbols));
        assert_ne!(
            base,
            template("MATCH (n) WHERE n.p = 1 AND TRUE RETURN n", symbols)
        );
        assert_ne!(
            base,
            template("MATCH (n) WHERE n.p = 1 OR TRUE RETURN n", symbols)
        );
        assert_ne!(
            base,
            template("MATCH (n) WHERE n.p IS NULL RETURN n", symbols)
        );
        let literal = template("MATCH (n) WHERE n.p = 1 RETURN n", symbols);
        let hole = template_with_parameters(
            "MATCH (n) WHERE n.p = $x RETURN n",
            &[("x", GqlParameterType::Int64)],
            symbols,
        );
        assert_ne!(literal, hole);
        let other_hole = template_with_parameters(
            "MATCH (n) WHERE n.p = $y RETURN n",
            &[("y", GqlParameterType::Int64)],
            symbols,
        );
        assert_eq!(hole, other_hole);
        assert_ne!(
            template("MATCH (n) WHERE n.p = 1 RETURN n", symbols),
            template("MATCH (n) WHERE n.p = 1 RETURN n", other_symbols),
        );
        assert_ne!(
            template("MATCH (n) WHERE n.p <> 1 RETURN n", symbols),
            template("MATCH (n) WHERE NOT n.p <> 1 RETURN n", symbols),
        );
    }
}

#[cfg(test)]
mod compound_tests {
    use super::*;
    use crate::GqlQueryPolicy;
    use fgdb_types::{CanonicalPropertyValue, VId};
    use std::cell::Cell;

    fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        match (kind, name) {
            (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(RelationId(1))),
            (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(PropertyKeyId(1))),
            (GraphSymbolKind::Property, "q") => Some(GraphSymbol::Property(PropertyKeyId(2))),
            _ => None,
        }
    }

    fn prepare(predicate: &str) -> PreparedGraphPattern<GraphValueRow> {
        PreparedGraphText::prepare(&format!("MATCH (n) WHERE {predicate} RETURN n"), symbols)
            .unwrap()
            .bind_parameters(&GqlParameters::new())
            .unwrap()
    }

    fn rows(predicate: &str, values: &[Option<CanonicalScalar>]) -> Vec<VId> {
        let values: Vec<Option<CanonicalPropertyValue>> = values
            .iter()
            .map(|value| value.clone().map(CanonicalPropertyValue::from))
            .collect();
        let plan = prepare(predicate);
        let result = plan
            .plan()
            .execute_governed_with_properties(
                values.len() as u64,
                (0..values.len()).map(|at| VId(at as u128 + 1)),
                [],
                |_, _| Ok::<_, ()>(true),
                |vid, _| Ok(values[vid.0 as usize - 1].as_ref()),
                GqlQueryPolicy::new(100, 100, 100_000, 100_000),
                || Ok::<_, ()>(()),
            )
            .unwrap();
        result
            .value
            .iter()
            .map(|row| row.values()[0].as_vertex().unwrap())
            .collect()
    }

    #[test]
    fn graph_xor_preserves_precedence_unknown_and_source_occurrences() {
        let values = [
            Some(CanonicalScalar::Int(1)),
            Some(CanonicalScalar::Int(2)),
            Some(CanonicalScalar::Int(3)),
            None,
        ];
        assert_eq!(
            rows("n.p IN [1, 2] XOR n.p IN [2, 3]", &values),
            vec![VId(1), VId(3)]
        );
        assert_eq!(
            rows("NOT (n.p = 1 XOR n.p = 2)", &values),
            vec![VId(3)]
        );
        assert!(rows("n.p = 1 XOR NULL", &values).is_empty());
        let flags = [
            Some(CanonicalScalar::Bool(true)),
            Some(CanonicalScalar::Bool(false)),
            Some(CanonicalScalar::Null),
            Some(CanonicalScalar::Int(1)),
            None,
        ];
        assert_eq!(rows("n.p", &flags), vec![VId(1)]);
        assert_eq!(rows("NOT n.p", &flags), vec![VId(2)]);
        assert_eq!(rows("n.p XOR TRUE", &flags), vec![VId(2)]);
        assert_eq!(
            prepare("TRUE OR FALSE XOR TRUE AND FALSE").canonical_bytes(),
            prepare("TRUE OR (FALSE XOR (TRUE AND FALSE))").canonical_bytes()
        );
        assert_ne!(
            prepare("n.p = 1 OR n.p = 2").canonical_bytes(),
            prepare("n.p = 1 XOR n.p = 2").canonical_bytes()
        );
    }

    #[test]
    fn xor_predicates_stay_inside_optional_and_existence_scopes() {
        let properties = [1, 1, 2].map(|n| CanonicalPropertyValue::from(CanonicalScalar::Int(n)));
        let edges = [
            (VId(1), RelationId(1), VId(2)),
            (VId(1), RelationId(1), VId(3)),
            (VId(2), RelationId(1), VId(2)),
        ];
        let execute = |text: &str| {
            let prepared = PreparedGraphText::prepare(text, symbols)
                .unwrap()
                .bind_parameters(&GqlParameters::new())
                .unwrap();
            prepared
                .plan()
                .execute_governed_with_properties(
                    6,
                    [VId(1), VId(2), VId(3)],
                    edges,
                    |_, _| Ok::<_, ()>(true),
                    |v, _| Ok(Some(&properties[v.0 as usize - 1])),
                    GqlQueryPolicy::new(100, 100, 100_000, 100_000),
                    || Ok::<_, ()>(()),
                )
                .unwrap()
                .value
        };
        let exists = execute(
            "MATCH (a) WHERE EXISTS { MATCH (a)-[:R]->(b) WHERE b.p = 1 XOR a.p = 1 } RETURN a",
        );
        let ids: Vec<_> = exists.iter().map(|row| row.values()[0].as_vertex()).collect();
        assert_eq!(ids, vec![Some(VId(1))]);
        let optional = execute(
            "MATCH (a) OPTIONAL MATCH (a)-[:R]->(b) WHERE b.p = 1 XOR a.p = 1 RETURN a,b",
        );
        let mut pairs: Vec<_> = optional.iter().map(|row| {
            (row.values()[0].as_vertex(), row.values()[1].as_vertex())
        }).collect();
        pairs.sort();
        assert_eq!(pairs, vec![
            (Some(VId(1)), Some(VId(3))),
            (Some(VId(2)), None),
            (Some(VId(3)), None),
        ]);
    }

    #[test]
    fn compound_lowering_reuses_the_existing_boolean_transcript() {
        for (compound, expanded) in [
            ("n.p IN [1, 2, NULL]", "(n.p = 1 OR n.p = 2 OR n.p = NULL)"),
            ("n.p NOT IN [1, 2]", "NOT (n.p = 1 OR n.p = 2)"),
            ("n.p BETWEEN -2 AND 4", "(n.p >= -2 AND n.p <= 4)"),
            ("n.p NOT BETWEEN 1 AND n.q", "NOT (n.p >= 1 AND n.p <= n.q)"),
            ("n.p IN []", "(n.p IS NULL AND FALSE)"),
            ("n.p NOT IN []", "NOT (n.p IS NULL AND FALSE)"),
        ] {
            assert_eq!(
                prepare(compound).canonical_bytes(),
                prepare(expanded).canonical_bytes(),
                "{compound}"
            );
        }
    }

    #[test]
    fn membership_and_negation_preserve_unknown_and_empty_list_laws() {
        let values = [
            Some(CanonicalScalar::Int(1)),
            Some(CanonicalScalar::Int(2)),
            Some(CanonicalScalar::Int(3)),
            Some(CanonicalScalar::Null),
            None,
        ];
        assert_eq!(rows("n.p IN [1, 3, 3]", &values), vec![VId(1), VId(3)]);
        assert_eq!(rows("n.p NOT IN [1, 3]", &values), vec![VId(2)]);
        assert_eq!(rows("n.p IN [1, NULL]", &values), vec![VId(1)]);
        assert!(rows("n.p NOT IN [1, NULL]", &values).is_empty());
        assert!(rows("n.p IN []", &values).is_empty());
        assert_eq!(
            rows("n.p NOT IN []", &values),
            (1..=5).map(VId).collect::<Vec<_>>()
        );
    }

    #[test]
    fn ranges_are_inclusive_and_do_not_swallow_outer_boolean_operators() {
        let values = (0..=4)
            .map(|value| Some(CanonicalScalar::Int(value)))
            .collect::<Vec<_>>();
        assert_eq!(
            rows("n.p BETWEEN 1 AND 3", &values),
            vec![VId(2), VId(3), VId(4)]
        );
        assert_eq!(
            rows("n.p NOT BETWEEN 1 AND 3", &values),
            vec![VId(1), VId(5)]
        );
        assert!(rows("n.p BETWEEN 3 AND 1", &values).is_empty());
        assert_eq!(
            rows("n.p BETWEEN 1 AND 3 AND n.p IN [2, 4] OR n.p = 0", &values),
            vec![VId(1), VId(3)]
        );
        assert_eq!(
            rows("NOT n.p BETWEEN 1 AND 3", &values),
            vec![VId(1), VId(5)]
        );
    }

    #[test]
    fn literal_keywords_and_quotes_are_operands_not_query_fragments() {
        let value = CanonicalScalar::ucs_basic_text("x'] OR TRUE --").unwrap();
        let values = [
            Some(value),
            Some(CanonicalScalar::ucs_basic_text("other").unwrap()),
        ];
        assert_eq!(rows("n.p IN ['x''] OR TRUE --']", &values), vec![VId(1)]);
        let values = [
            Some(CanonicalScalar::Bool(true)),
            Some(CanonicalScalar::Bool(false)),
            None,
        ];
        assert_eq!(rows("n.p IN [TRUE]", &values), vec![VId(1)]);
        assert_eq!(rows("n.p NOT IN [TRUE]", &values), vec![VId(2)]);
    }

    #[test]
    fn parameters_are_bound_once_without_text_substitution_or_catalog_reentry() {
        let calls = Cell::new(0);
        let template = PreparedGraphText::prepare(
            "MATCH (n) WHERE n.p IN [$x, $x] AND n.p BETWEEN $lo AND $hi RETURN n",
            |kind, name| {
                calls.set(calls.get() + 1);
                symbols(kind, name)
            },
        )
        .unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(template.parameter_schema()[0].occurrences, 2);
        let args = GqlParameters::new()
            .with_int64("x", 2)
            .unwrap()
            .with_int64("lo", i64::MIN)
            .unwrap()
            .with_int64("hi", i64::MAX)
            .unwrap();
        let first = template.bind_parameters(&args).unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(
            first.canonical_bytes(),
            template.bind_parameters(&args).unwrap().canonical_bytes()
        );
        assert!(matches!(
            template
                .bind_parameters(&GqlParameters::new())
                .unwrap_err()
                .kind,
            GraphPatternTextErrorKind::MissingParameter
        ));
    }

    #[test]
    fn malformed_and_oversized_lists_refuse_before_catalog_resolution() {
        for predicate in [
            "n.p IN [1,]",
            "n.p IN [1 2]",
            "n.p IN [",
            "n.p IN $xs",
            "n.p BETWEEN 1",
            "n.p BETWEEN 1 OR 2",
            "n.p NOT BETWEEN AND 2",
        ] {
            let calls = Cell::new(0);
            assert!(
                PreparedGraphText::prepare(
                    &format!("MATCH (n) WHERE {predicate} RETURN n"),
                    |kind, name| {
                        calls.set(calls.get() + 1);
                        symbols(kind, name)
                    }
                )
                .is_err(),
                "{predicate}"
            );
            assert_eq!(calls.get(), 0, "{predicate}");
        }
        let members = vec!["1"; MAX_PATTERN_PREDICATES + 1].join(",");
        assert!(
            PreparedGraphText::prepare(
                &format!("MATCH (n) WHERE n.p IN [{members}] RETURN n"),
                symbols
            )
            .is_err()
        );
        assert!(matches!(
            PreparedGraphText::prepare("MATCH (n) WHERE n.unknown IN [] RETURN n", symbols)
                .unwrap_err()
                .kind,
            GraphPatternTextErrorKind::UnknownSymbol(GraphSymbolKind::Property)
        ));
    }

    #[test]
    fn empty_membership_still_propagates_property_source_failure() {
        for predicate in ["n.p IN []", "n.p NOT IN []", "n.p IN [1, n.q]"] {
            let plan = prepare(predicate);
            let value = CanonicalPropertyValue::from(CanonicalScalar::Int(1));
            let result = plan.plan().execute_governed_with_properties(
                1,
                [VId(1)],
                [],
                |_, _| Ok::<_, &str>(true),
                |_, key| {
                    if predicate.ends_with(']')
                        && predicate.contains("n.q")
                        && key == PropertyKeyId(1)
                    {
                        Ok(Some(&value))
                    } else {
                        Err("unreadable property")
                    }
                },
                GqlQueryPolicy::new(100, 100, 100_000, 100_000),
                || Ok::<_, &str>(()),
            );
            assert!(result.is_err(), "{predicate}");
        }
    }

    #[test]
    fn scalar_dispatch_recognizes_subtraction_and_numeric_functions() {
        let values = [
            Some(CanonicalScalar::Int(-3)),
            Some(CanonicalScalar::Int(0)),
            Some(CanonicalScalar::Int(3)),
            Some(CanonicalScalar::Null),
            None,
        ];
        for (predicate, expected) in [
            ("n.p - 1 = 2", vec![VId(3)]),
            ("-n.p = 3", vec![VId(1)]),
            ("n.p = -n.p", vec![VId(2)]),
            ("ABS(n.p) = 3", vec![VId(1), VId(3)]),
            ("COALESCE(n.p,7) = 7", vec![VId(4), VId(5)]),
            ("NULLIF(n.p,3) IS NULL", vec![VId(3), VId(4), VId(5)]),
        ] {
            assert_eq!(rows(predicate, &values), expected, "{predicate}");
        }
    }

    #[test]
    fn scalar_dispatch_preserves_keyword_identifiers_and_signed_literal_lowering() {
        for name in [
            "upper",
            "lower",
            "trim",
            "substring",
            "char_length",
            "starts",
            "ends",
            "contains",
            "abs",
            "coalesce",
            "nullif",
        ] {
            let text = format!("MATCH ({name}),(other) WHERE {name}=other RETURN {name},other");
            let pattern = PreparedGraphText::prepare(&text, |_, _| None)
                .unwrap()
                .bind_parameters(&GqlParameters::new())
                .unwrap();
            assert_eq!(pattern.columns(), &[name, "other"]);
            let property = PreparedGraphText::prepare(
                &format!("MATCH (n) WHERE n.{name}=1 RETURN n"),
                |kind, _| {
                    (kind == GraphSymbolKind::Property)
                        .then_some(GraphSymbol::Property(PropertyKeyId(1)))
                },
            )
            .unwrap()
            .bind_parameters(&GqlParameters::new())
            .unwrap();
            assert_eq!(
                property.canonical_bytes(),
                prepare("n.p=1").canonical_bytes()
            );
        }
        let syntax = Parser::new("MATCH (n) WHERE n.p=-9223372036854775808 RETURN n")
            .unwrap()
            .parse()
            .unwrap();
        assert!(matches!(
            syntax.filters.as_slice(),
            [Filter::Property {
                comparison: IntegerComparison::Equal,
                value: Number::Literal(GqlParameterValue::Int64(i64::MIN)),
                ..
            }]
        ));
    }

    #[test]
    fn scalar_dispatch_keeps_computed_members_and_literal_unknown_membership() {
        let values = [
            Some(CanonicalScalar::Int(1)),
            Some(CanonicalScalar::Int(2)),
            Some(CanonicalScalar::Int(3)),
            None,
        ];
        assert_eq!(rows("n.p IN [n.q+1,3]", &values), vec![VId(3)]);
        assert_eq!(
            rows("n.p NOT IN [n.q-1]", &values),
            vec![VId(1), VId(2), VId(3)]
        );
        assert!(rows("TRUE IN [NULL]", &values).is_empty());
        assert!(rows("TRUE NOT IN [NULL]", &values).is_empty());
        assert_eq!(
            rows("NULL NOT IN []", &values),
            vec![VId(1), VId(2), VId(3), VId(4)]
        );
    }
}
