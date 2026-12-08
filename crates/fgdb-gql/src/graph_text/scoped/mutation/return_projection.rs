//! Read projection uses the mutation parser's existing scalar operands and
//! precedence compiler. Only terminal semantics differ: no action or write is
//! constructed. Hidden source columns retain every requested property read.

mod aggregate;
pub(super) mod pipeline;
pub(super) mod with_aggregate;

use super::mutation_query::{ReturnLeaves, ReturnMapInput};
use super::*;
use crate::graph_text::parameters::UnresolvedGraphText;
use crate::set_text::{
    BoundSetTextInput, ReadProjectionTemplate, ReadStageTemplate, ReadValueTemplate,
};
use crate::{
    GraphSetColumnType, GraphSetProjection, GraphSetTextError, GraphSetTextErrorKind,
    GraphSetValue, PreparedGraphSet,
};

/// Expression leaves and write leaves share one value grammar. Only the
/// owner of a write can bind a parsed map selector to post-statement data.
enum ValueResolver<'r, 'a> {
    /// Leaves of an operand whose enclosing grammar owns the comparisons and
    /// Boolean connectors around it (a WITH WHERE operand, an ORDER BY key):
    /// the value stops before them.
    Columns(&'r mut dyn FnMut(&mut Parser<'a>) -> Result<Option<usize>, GraphPatternTextError>),
    /// Leaves of a whole projection item, whose comparisons, IS [NOT] NULL
    /// and Boolean connectors belong to the value (`RETURN count(*) > 0 AS
    /// any`).
    Items(&'r mut dyn FnMut(&mut Parser<'a>) -> Result<Option<usize>, GraphPatternTextError>),
    /// A write RETURN item or aggregate argument, a whole value too.
    Write(&'r mut dyn ReturnLeaves<'a>),
}

struct ReadValueRoute {
    at: usize,
    membership_list: bool,
    scalar: bool,
    comprehension: bool,
    subscript_base: bool,
    imported_element: Option<usize>,
    endpoint: bool,
}

/// Numeric summaries evaluated from a hidden Collect need the same lazy
/// branch ownership as composite values. Recognize calls without consuming
/// input or registering either their summary or their argument reads.
fn collected_aggregate_at(
    token: Token<'_>,
    lexer: &Lexer<'_>,
) -> Result<bool, GraphPatternTextError> {
    Ok(matches!(token.kind, TokenKind::Word(word)
        if ["PERCENTILEDISC", "PERCENTILECONT", "STDEV", "STDEVP"]
            .iter()
            .any(|name| word.eq_ignore_ascii_case(name)))
        && matches!(lexer.clone().next()?.kind, TokenKind::Punct(b'(')))
}

/// A resolved aggregate followed by an index or slice is one value operand.
/// Its resolver owns the call; the value reader owns the complete postfix.
/// Lookahead must not register an aggregate or evaluate its argument.
fn aggregate_postfix_at(
    token: Token<'_>,
    lexer: &Lexer<'_>,
) -> Result<bool, GraphPatternTextError> {
    if !matches!(token.kind, TokenKind::Word(word)
        if ["COUNT", "SUM", "SUM_INT", "AVG", "AVG_INT", "MIN", "MAX", "COLLECT"]
            .iter()
            .any(|name| word.eq_ignore_ascii_case(name)))
    {
        return Ok(false);
    }
    let mut lexer = lexer.clone();
    if !matches!(lexer.next()?.kind, TokenKind::Punct(b'(')) {
        return Ok(false);
    }
    skip_group(&mut lexer)?;
    Ok(matches!(lexer.next()?.kind, TokenKind::Punct(b'[')))
}

/// A parenthesized factor followed by an index, slice or property read is
/// one value operand. Use the same lexical check in scalar routing and lazy
/// branches so parentheses cannot detach a postfix or make its reads eager.
fn parenthesized_postfix_at(
    token: Token<'_>,
    lexer: &Lexer<'_>,
) -> Result<bool, GraphPatternTextError> {
    if !matches!(token.kind, TokenKind::Punct(b'(')) {
        return Ok(false);
    }
    let mut lexer = lexer.clone();
    skip_group(&mut lexer)?;
    Ok(match lexer.next()?.kind {
        TokenKind::Punct(b'[') => true,
        TokenKind::Punct(b'.') => matches!(
            lexer.next()?.kind,
            TokenKind::Word(_) | TokenKind::DelimitedKeyword(_)
        ),
        _ => false,
    })
}

impl<'a> ValueResolver<'_, 'a> {
    fn leaf(&mut self, parser: &mut Parser<'a>) -> Result<Option<usize>, GraphPatternTextError> {
        match self {
            Self::Columns(resolve) | Self::Items(resolve) => resolve(parser),
            Self::Write(leaves) => match parser.metadata_probe.take() {
                Some(source) => leaves.metadata_leaf(parser, source),
                None => leaves.leaf(parser),
            },
        }
    }

    /// Whether the value is a whole expression, predicates included.
    fn whole(&self) -> bool {
        !matches!(self, Self::Columns(_))
    }

    fn map_input(
        &mut self,
        parser: &mut Parser<'a>,
        source: Name<'a>,
        input: ReturnMapInput<'a>,
    ) -> Result<usize, GraphPatternTextError> {
        match self {
            Self::Write(leaves) => leaves.map_input(parser, source, input),
            Self::Columns(_) | Self::Items(_) => Err(error(
                source.at,
                GraphPatternTextErrorKind::Expected("a map source in the current projection scope"),
            )),
        }
    }

    fn map_properties(
        &mut self,
        parser: &mut Parser<'a>,
        source: Name<'a>,
    ) -> Result<ReadValueTemplate, GraphPatternTextError> {
        match self {
            Self::Write(leaves) => leaves.map_properties(parser, source),
            Self::Columns(_) | Self::Items(_) => Err(error(
                source.at,
                GraphPatternTextErrorKind::Expected("a map source in the current projection scope"),
            )),
        }
    }
}

fn expression_error(source: GraphMutationTextError) -> GraphSetTextError {
    let kind = match source.kind {
        GraphMutationTextErrorKind::Query(kind) => GraphSetTextErrorKind::Pattern(kind),
        GraphMutationTextErrorKind::IntegerExpression(kind) => {
            GraphSetTextErrorKind::IntegerExpression(kind)
        }
        GraphMutationTextErrorKind::IntegerOperand => GraphSetTextErrorKind::IntegerOperand,
        GraphMutationTextErrorKind::IntegerNesting { limit } => {
            GraphSetTextErrorKind::IntegerNesting { limit }
        }
        GraphMutationTextErrorKind::Relation(kind) => kind,
        GraphMutationTextErrorKind::Build(_) | GraphMutationTextErrorKind::ReturnBuild(_) => {
            GraphSetTextErrorKind::Expected("read scalar expression")
        }
    };
    GraphSetTextError {
        offset: source.offset,
        kind,
    }
}

/// Possible successful result domains proved by an expression's constructors.
/// This is separate from relational column types: Any can describe a known
/// map, while scalar bytecode can carry a composite local. NULL is retained
/// so null-only operands preserve the functions' propagation law.
#[derive(Clone, Copy)]
struct KnownValueShape(u8);

impl KnownValueShape {
    const NULL: Self = Self(1);
    const SCALAR: Self = Self(2);
    const LIST: Self = Self(4);
    const MAP: Self = Self(8);
    const VERTEX: Self = Self(16);
    const EDGE: Self = Self(32);

    fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    fn disjoint_nonnull(self, accepted: Self) -> bool {
        self.0 & !Self::NULL.0 != 0 && self.0 & accepted.0 == 0
    }
}

fn known_null(value: &ReadValueTemplate) -> bool {
    known_value_shape(value).is_some_and(|shape| shape.0 == KnownValueShape::NULL.0)
}

/// Inspect definitions only. No conditions, lazy branches, parameters or
/// graph reads execute to discover a type. Missing evidence remains unknown.
fn known_value_shape(value: &ReadValueTemplate) -> Option<KnownValueShape> {
    use crate::{GraphElementMetadata as Metadata, GraphValueFunction as Function};
    use KnownValueShape as Shape;
    use ReadValueTemplate as Value;

    let nullable = |shape: Shape| shape.union(Shape::NULL);
    let propagating = |input: &Value, shape: Shape| {
        if known_null(input) {
            Shape::NULL
        } else {
            nullable(shape)
        }
    };
    Some(match value {
        Value::Literal(value) => match value.value() {
            CanonicalScalar::Null => Shape::NULL,
            _ => Shape::SCALAR,
        },
        Value::List(_) => Shape::LIST,
        Value::MapLiteral { guard, .. } => match guard.as_deref() {
            Some(guard) => propagating(guard, Shape::MAP),
            None => Shape::MAP,
        },
        Value::MapOverlay { base, .. } => propagating(base, Shape::MAP),
        Value::Comprehension { list, .. } => propagating(list, Shape::LIST),
        Value::Slice { list, from, to } => {
            if [Some(list.as_ref()), from.as_deref(), to.as_deref()]
                .into_iter()
                .flatten()
                .any(known_null)
            {
                Shape::NULL
            } else {
                nullable(Shape::LIST)
            }
        }
        Value::Range { start, end, step } => {
            if [Some(start.as_ref()), Some(end.as_ref()), step.as_deref()]
                .into_iter()
                .flatten()
                .any(known_null)
            {
                Shape::NULL
            } else {
                nullable(Shape::LIST)
            }
        }
        Value::Size(input) => propagating(input, Shape::SCALAR),
        Value::Quantifier { list, .. } | Value::In { list, .. } => propagating(list, Shape::SCALAR),
        Value::Equal { left, right } | Value::Ordered { left, right, .. } => {
            if known_null(left) || known_null(right) {
                Shape::NULL
            } else {
                nullable(Shape::SCALAR)
            }
        }
        Value::Keys(input) => propagating(input, Shape::LIST),
        Value::ElementMetadata { kind, value, .. } => propagating(
            value,
            match kind {
                Metadata::Labels | Metadata::Keys => Shape::LIST,
                Metadata::Type => Shape::SCALAR,
                Metadata::Properties => Shape::MAP,
                Metadata::StartNode | Metadata::EndNode => Shape::VERTEX,
            },
        ),
        Value::Temporal { argument, .. } => propagating(argument, Shape::SCALAR),
        Value::Random { .. } => Shape::SCALAR,
        Value::Function { function, argument } => match function {
            Function::PathNodes | Function::PathRelationships => propagating(argument, Shape::LIST),
            Function::Split => {
                if let Value::List(arguments) = argument.as_ref()
                    && arguments.iter().any(known_null)
                {
                    Shape::NULL
                } else {
                    nullable(Shape::LIST)
                }
            }
            Function::Reverse => propagating(argument, Shape::LIST.union(Shape::SCALAR)),
            Function::Add | Function::Subtract => {
                if let Value::List(arguments) = argument.as_ref()
                    && arguments.iter().any(known_null)
                {
                    Shape::NULL
                } else if matches!(function, Function::Add) {
                    nullable(Shape::LIST.union(Shape::SCALAR))
                } else {
                    nullable(Shape::SCALAR)
                }
            }
            Function::PercentileDisc
            | Function::PercentileCont
            | Function::StDev
            | Function::StDevP => nullable(Shape::SCALAR),
            Function::Coalesce => {
                let Value::List(values) = argument.as_ref() else {
                    return None;
                };
                let mut shape = Shape::NULL;
                for value in values {
                    shape = shape.union(known_value_shape(value)?);
                }
                shape
            }
        },
        Value::Case { arms, otherwise } => {
            let mut shape = Shape::NULL;
            for (_, value) in arms {
                shape = shape.union(known_value_shape(value)?);
            }
            if let Some(value) = otherwise {
                shape = shape.union(known_value_shape(value)?);
            }
            shape
        }
        Value::Let { body, .. } => known_value_shape(body)?,
        Value::Column(_)
        | Value::Local(_)
        | Value::Parameter { .. }
        | Value::Integer { .. }
        | Value::Index { .. }
        | Value::MapGet { .. }
        | Value::Reduce { .. } => return None,
    })
}

pub(super) fn known_nonlist(value: &ReadValueTemplate) -> bool {
    known_value_shape(value).is_some_and(|shape| shape.disjoint_nonnull(KnownValueShape::LIST))
}

fn admit_list_operand(value: &ReadValueTemplate, at: usize) -> Result<(), GraphSetTextError> {
    if known_nonlist(value) {
        return Err(GraphSetTextError {
            offset: at,
            kind: GraphSetTextErrorKind::Pattern(GraphPatternTextErrorKind::InvalidArgumentType(
                "a list or NULL",
            )),
        });
    }
    Ok(())
}

/// Reject a proved-incompatible domain before catalog access, even when the
/// source is empty or LIMIT is zero. Mixed and unknown domains stay dynamic.
fn admit_metadata_operand(
    kind: crate::GraphElementMetadata,
    value: &ReadValueTemplate,
    at: usize,
) -> Result<(), GraphSetTextError> {
    use crate::GraphElementMetadata;

    let accepted = match kind {
        GraphElementMetadata::Labels => KnownValueShape::VERTEX,
        GraphElementMetadata::Type
        | GraphElementMetadata::StartNode
        | GraphElementMetadata::EndNode => KnownValueShape::EDGE,
        GraphElementMetadata::Properties | GraphElementMetadata::Keys => KnownValueShape::VERTEX
            .union(KnownValueShape::EDGE)
            .union(KnownValueShape::MAP),
    };
    if known_value_shape(value).is_some_and(|shape| shape.disjoint_nonnull(accepted)) {
        let expected = match kind {
            GraphElementMetadata::Labels => "a vertex or NULL",
            GraphElementMetadata::Type
            | GraphElementMetadata::StartNode
            | GraphElementMetadata::EndNode => "an edge or NULL",
            GraphElementMetadata::Properties | GraphElementMetadata::Keys => {
                "a vertex, edge, map or NULL"
            }
        };
        return Err(GraphSetTextError {
            offset: at,
            kind: GraphSetTextErrorKind::Pattern(GraphPatternTextErrorKind::InvalidArgumentType(
                expected,
            )),
        });
    }
    Ok(())
}

/// A scalar body over its composite operands (fgdb-o5o9t). A body that only
/// reads its one slot is that composite, so `(any(...))` stays a quantifier.
fn let_value(mut slots: Vec<ReadValueTemplate>, body: ReadValueTemplate) -> ReadValueTemplate {
    let lone_slot = match &body {
        ReadValueTemplate::Integer { program, .. } => matches!(
            program.as_slice(),
            [MutationIntegerTemplateOp::Bound(
                crate::GraphIntegerOp::Local(0)
            )]
        ),
        _ => false,
    };
    match slots.len() {
        0 => body,
        1 if lone_slot => slots.pop().expect("one slot"),
        _ => ReadValueTemplate::Let {
            values: slots,
            body: Box::new(body),
        },
    }
}

/// Advance past the bracketed group whose opening token was just read. An
/// unbalanced group stops at the end; the parser itself reports it.
pub(in crate::graph_text) fn skip_group(
    lexer: &mut Lexer<'_>,
) -> Result<(), GraphPatternTextError> {
    let mut depth = 1_usize;
    loop {
        match lexer.next()?.kind {
            TokenKind::Punct(b'(' | b'[' | b'{') => depth += 1,
            TokenKind::Punct(b')' | b']' | b'}') => {
                depth -= 1;
                if depth == 0 {
                    return Ok(());
                }
            }
            TokenKind::End => return Ok(()),
            _ => {}
        }
    }
}

/// Shared lexical proof for a graph pattern comprehension. Multipart row
/// routing consumes the same admitted tokens as the ordinary graph owner;
/// a list literal or list-local comprehension never becomes a graph source.
fn pattern_comprehension_follows(
    first: TokenKind<'_>,
    lexer: &Lexer<'_>,
) -> Result<bool, GraphPatternTextError> {
    if !matches!(first, TokenKind::Punct(b'[')) {
        return Ok(false);
    }
    let mut lexer = lexer.clone();
    let mut first = lexer.next()?;
    if matches!(first.kind, TokenKind::Word(_)) {
        if !matches!(lexer.next()?.kind, TokenKind::Punct(b'=')) {
            return Ok(false);
        }
        first = lexer.next()?;
    }
    let mut after = lexer.clone();
    if !crate::graph_text::scoped::pattern_predicate_follows(first.kind, &mut lexer)? {
        return Ok(false);
    }
    skip_group(&mut after)?;
    if matches!(
        (after.next()?.kind, after.next()?.kind),
        (TokenKind::Punct(b'-'), TokenKind::Punct(b'-'))
    ) {
        return Ok(matches!(after.next()?.kind, TokenKind::Punct(b'(' | b'>')));
    }
    Ok(true)
}

/// Whether the next token starts an operator that binds tighter than a
/// comparison: arithmetic, a null predicate (`IS`), [NOT] IN, a string predicate
/// or `=~`. `a < b IS NOT NULL` is `a < (b IS NOT NULL)` (TCK Precedence1
/// [23]), so `b` is then not the comparison's whole right operand.
pub(super) fn tighter_than_comparison(
    lexer: &mut Lexer<'_>,
) -> Result<bool, GraphPatternTextError> {
    Ok(match lexer.next()?.kind {
        TokenKind::Punct(b'+' | b'-' | b'*' | b'/' | b'%' | b'^') => true,
        TokenKind::Punct(b'=') => matches!(lexer.next()?.kind, TokenKind::Punct(b'~')),
        TokenKind::Word(word) if word.eq_ignore_ascii_case("NOT") => matches!(
            lexer.next()?.kind,
            TokenKind::Word(word) if word.eq_ignore_ascii_case("IN")
        ),
        TokenKind::Word(word) => ["IS", "IN", "STARTS", "ENDS", "CONTAINS"]
            .iter()
            .any(|operator| word.eq_ignore_ascii_case(operator)),
        _ => false,
    })
}

pub(super) fn membership_keyword(
    token: TokenKind<'_>,
    lexer: &Lexer<'_>,
) -> Result<bool, GraphPatternTextError> {
    Ok(match token {
        TokenKind::Word(word) if word.eq_ignore_ascii_case("IN") => true,
        TokenKind::Word(word) if word.eq_ignore_ascii_case("NOT") => {
            matches!(
                lexer.clone().next()?.kind,
                TokenKind::Word(word) if word.eq_ignore_ascii_case("IN")
            )
        }
        _ => false,
    })
}

/// The first token after a value's postfix reads (`[...]` subscripts and
/// `.key` entries), with `lexer` just past the value itself.
fn after_postfix<'t>(lexer: &mut Lexer<'t>) -> Result<Token<'t>, GraphPatternTextError> {
    let mut next = lexer.next()?;
    loop {
        match next.kind {
            TokenKind::Punct(b'[') => {
                skip_group(lexer)?;
                next = lexer.next()?;
            }
            TokenKind::Punct(b'.')
                if matches!(
                    lexer.clone().next()?.kind,
                    TokenKind::Word(_) | TokenKind::DelimitedKeyword(_)
                ) =>
            {
                lexer.next()?;
                next = lexer.next()?;
            }
            _ => return Ok(next),
        }
    }
}

/// The first token after the factor `token` starts, with `lexer` just past
/// `token`: a group, a CASE ... END, a call, a name or literal, each with
/// its postfix reads. Any other token is returned unread.
fn skip_factor<'t>(
    token: Token<'t>,
    lexer: &mut Lexer<'t>,
) -> Result<Token<'t>, GraphPatternTextError> {
    match token.kind {
        TokenKind::Punct(b'(' | b'[' | b'{') => skip_group(lexer)?,
        TokenKind::Word(word) if word.eq_ignore_ascii_case("CASE") => {
            let mut depth = 1_usize;
            while depth > 0 {
                match lexer.next()?.kind {
                    TokenKind::Word(word) if word.eq_ignore_ascii_case("CASE") => depth += 1,
                    TokenKind::Word(word) if word.eq_ignore_ascii_case("END") => depth -= 1,
                    TokenKind::End => break,
                    _ => {}
                }
            }
        }
        TokenKind::Word(_) => {
            if matches!(lexer.clone().next()?.kind, TokenKind::Punct(b'(')) {
                lexer.next()?;
                skip_group(lexer)?;
            }
        }
        TokenKind::Digits(_) => {
            // A float literal spans `digits . digits`.
            let mut ahead = lexer.clone();
            if matches!(ahead.next()?.kind, TokenKind::Punct(b'.'))
                && matches!(ahead.next()?.kind, TokenKind::Digits(_))
            {
                *lexer = ahead;
            }
        }
        TokenKind::Quoted(_) | TokenKind::Parameter(_) | TokenKind::DelimitedKeyword(_) => {}
        _ => return Ok(token),
    }
    after_postfix(lexer)
}

/// What a routing lookahead types a bare name against: the typed row of a
/// row scope or of a write's WITH row, and in a graph scope the parser whose
/// MATCH elements a bare name reads whole (Parser::graph_element).
#[derive(Clone, Copy)]
pub(super) struct Route<'s, 'a> {
    pub(super) row: Option<&'s [(Name<'a>, GraphSetColumnType)]>,
    pub(super) graph: Option<&'s Parser<'a>>,
}

impl Route<'_, '_> {
    /// No typed names: only literals and calls route.
    pub(super) const NONE: Self = Self {
        row: None,
        graph: None,
    };
}

/// Whether `token` (with `lexer` just past it) starts a list operand of a
/// `+` chain (fgdb-c4i0d): a list literal or comprehension, a call of a
/// list-valued function (reverse, split, tail, range, keys), or a
/// list-typed row column read whole.
fn list_operand_at(
    token: Token<'_>,
    lexer: &Lexer<'_>,
    route: Route<'_, '_>,
) -> Result<bool, GraphPatternTextError> {
    match token.kind {
        TokenKind::Punct(b'[') => Ok(true),
        TokenKind::Word(word) if word.eq_ignore_ascii_case("CASE") => case_has_list(lexer, route),
        TokenKind::Word(word) => Ok(match lexer.clone().next()?.kind {
            TokenKind::Punct(b'(') => ["REVERSE", "SPLIT", "TAIL", "RANGE", "KEYS", "LABELS"]
                .iter()
                .any(|name| word.eq_ignore_ascii_case(name)),
            TokenKind::Punct(b'.' | b'[') => false,
            _ => route.row.is_some_and(|schema| {
                schema
                    .iter()
                    .any(|(name, kind)| name.text == word && *kind == GraphSetColumnType::List)
            }),
        }),
        _ => Ok(false),
    }
}

/// A visibly list-valued RHS without typed row names or parameters. Write
/// dispatch uses the same lookahead as the value compiler, so a list nested
/// inside a scalar call does not change that assignment's execution owner.
pub(super) fn explicit_list_value_at<'a>(
    token: Token<'a>,
    lexer: &Lexer<'a>,
) -> Result<bool, GraphPatternTextError> {
    Ok(list_operand_at(token, lexer, Route::NONE)? || list_chain_at(token, lexer, Route::NONE)?)
}

fn list_chain_at<'a>(
    mut token: Token<'a>,
    lexer: &Lexer<'a>,
    route: Route<'_, 'a>,
) -> Result<bool, GraphPatternTextError> {
    let mut lexer = lexer.clone();
    let mut list = false;
    let mut joined = false;
    loop {
        while matches!(token.kind, TokenKind::Punct(b'-' | b'+')) {
            token = lexer.next()?;
        }
        list |= list_operand_at(token, &lexer, route)?;
        loop {
            token = skip_factor(token, &mut lexer)?;
            if !matches!(token.kind, TokenKind::Punct(b'*' | b'/' | b'%' | b'^')) {
                break;
            }
            token = lexer.next()?;
            while matches!(token.kind, TokenKind::Punct(b'-' | b'+')) {
                token = lexer.next()?;
            }
        }
        if !matches!(token.kind, TokenKind::Punct(b'+' | b'-')) {
            return Ok(list && joined);
        }
        joined = true;
        token = lexer.next()?;
    }
}

/// Whether the CASE that `lexer` is just past the `CASE` of has a THEN or
/// ELSE result that starts with a list operand (list_operand_at), at its own
/// level: such a CASE is read as a value-language Case (fgdb-13l85).
fn case_has_list(lexer: &Lexer<'_>, route: Route<'_, '_>) -> Result<bool, GraphPatternTextError> {
    let mut lexer = lexer.clone();
    let mut groups = 0_usize;
    let mut cases = 1_usize;
    loop {
        match lexer.next()?.kind {
            TokenKind::End => return Ok(false),
            TokenKind::Punct(b'(' | b'[' | b'{') => groups += 1,
            TokenKind::Punct(b')' | b']' | b'}') => groups = groups.saturating_sub(1),
            TokenKind::Word(word) if word.eq_ignore_ascii_case("CASE") => cases += 1,
            TokenKind::Word(word) if word.eq_ignore_ascii_case("END") => {
                cases -= 1;
                if cases == 0 {
                    return Ok(false);
                }
            }
            TokenKind::Word(word)
                if groups == 0
                    && cases == 1
                    && (word.eq_ignore_ascii_case("THEN") || word.eq_ignore_ascii_case("ELSE")) =>
            {
                let mut ahead = lexer.clone();
                let result = ahead.next()?;
                if list_operand_at(result, &ahead, route)?
                    || dynamic_column_at(result, &ahead, route.row)?
                    || element_column_at(result, &ahead, route)?
                    || composite_result_at(result, &ahead)?
                {
                    return Ok(true);
                }
            }
            _ => {}
        }
    }
}

/// Whether a CASE result starting at `token` (with `lexer` just past it) needs
/// the value language: a map literal (`THEN {a: 1}`), or a subscript or slice
/// of a name (`THEN items[1]`, `THEN items[1..]`), which the scalar program
/// cannot read. The value-language Case returns scalars too.
fn composite_result_at(token: Token<'_>, lexer: &Lexer<'_>) -> Result<bool, GraphPatternTextError> {
    Ok(match token.kind {
        TokenKind::Punct(b'{') => true,
        TokenKind::Word(word) => match lexer.clone().next()?.kind {
            TokenKind::Punct(b'[') => true,
            TokenKind::Punct(b'(') => [
                "LABELS",
                "TYPE",
                "PROPERTIES",
                "KEYS",
                "STARTNODE",
                "ENDNODE",
            ]
            .iter()
            .any(|name| word.eq_ignore_ascii_case(name)),
            _ => false,
        },
        _ => false,
    })
}

/// Whether `token` (with `lexer` just past it) starts a read of a dynamically
/// typed row column, bare or through its postfix reads: `input.list` over an
/// UNWIND of maps may be a list or a map as well as a scalar. A CASE that
/// returns one is read in the value language, typed per row, since the scalar
/// program refuses a non-scalar result when it runs (TCK Quantifier9-12's
/// `CASE WHEN input.fixed THEN input.list ELSE null END`).
fn dynamic_column_at(
    token: Token<'_>,
    lexer: &Lexer<'_>,
    row: Option<&[(Name<'_>, GraphSetColumnType)]>,
) -> Result<bool, GraphPatternTextError> {
    let TokenKind::Word(word) = token.kind else {
        return Ok(false);
    };
    if matches!(lexer.clone().next()?.kind, TokenKind::Punct(b'(')) {
        return Ok(false);
    }
    Ok(row.is_some_and(|schema| {
        schema
            .iter()
            .any(|(name, kind)| name.text == word && *kind == GraphSetColumnType::Any)
    }))
}

/// Whether `token` (with `lexer` just past it) is a bare row column holding a
/// graph element: a vertex, edge or path, or a list of vertices or edges, or
/// in a graph scope a bare MATCH element. The scalar program cannot carry
/// one, so a CASE that returns it (`CASE WHEN c THEN a ELSE b END`) is read
/// in the value language. A property read or a call on the name stays with
/// the scalar program.
pub(super) fn element_column_at(
    token: Token<'_>,
    lexer: &Lexer<'_>,
    route: Route<'_, '_>,
) -> Result<bool, GraphPatternTextError> {
    let TokenKind::Word(word) = token.kind else {
        return Ok(false);
    };
    if matches!(
        lexer.clone().next()?.kind,
        TokenKind::Punct(b'(' | b'.' | b'[')
    ) {
        return Ok(false);
    }
    // The incoming row owns a reused name, including a scalar alias which
    // shadows an earlier graph element. Only an absent row name can resolve
    // to a MATCH binding in a mixed multipart projection.
    if let Some((_, kind)) = route
        .row
        .and_then(|schema| schema.iter().find(|(name, _)| name.text == word))
    {
        return Ok(is_element_column(*kind));
    }
    Ok(route.graph.is_some_and(|parser| parser.graph_element(word)))
}

fn is_element_column(kind: GraphSetColumnType) -> bool {
    matches!(
        kind,
        GraphSetColumnType::Vertex
            | GraphSetColumnType::Edge
            | GraphSetColumnType::Path
            | GraphSetColumnType::Vertices
            | GraphSetColumnType::Edges
    )
}

/// The column domain of one graph input: a property is a stored value, a bare
/// variable its element, a path function its own result.
fn projection_type(input: &Projection<'_>) -> GraphSetColumnType {
    // A Collect scope's column is the list of its witnesses: an existence
    // test's (hoist_existence_reads) or a pattern comprehension's.
    if input.collect.is_some() {
        return GraphSetColumnType::List;
    }
    if input.property.is_some() {
        return GraphSetColumnType::Stored;
    }
    match input.path {
        None => GraphSetColumnType::Vertex,
        Some(GraphPathFunction::Value) => GraphSetColumnType::Path,
        Some(GraphPathFunction::Length | GraphPathFunction::Type) => GraphSetColumnType::Scalar,
        Some(GraphPathFunction::Nodes) => GraphSetColumnType::Vertices,
        Some(GraphPathFunction::Edges) => GraphSetColumnType::Edges,
        Some(GraphPathFunction::Edge) => GraphSetColumnType::Edge,
        Some(GraphPathFunction::Labels) => GraphSetColumnType::List,
        Some(GraphPathFunction::Properties) => GraphSetColumnType::Any,
    }
}

/// Whether a value can statically hold a map, so `.key` may read it
/// (fgdb-2jw3z). A row column qualifies only when its type is dynamic
/// (`column_type` reads the row scope's, or a resolver's known row). A graph
/// property-map projection is identified separately by the parser, without
/// admitting an arbitrary graph identity.
fn map_capable(
    value: &ReadValueTemplate,
    key: &str,
    column_type: &dyn Fn(usize) -> Option<GraphSetColumnType>,
    parameters: &[GqlParameterSpec],
) -> bool {
    match value {
        // A temporal value's `.year` reads as a map entry does.
        ReadValueTemplate::MapLiteral { .. }
        | ReadValueTemplate::MapOverlay { .. }
        | ReadValueTemplate::MapGet { .. }
        | ReadValueTemplate::Local(_)
        | ReadValueTemplate::Index { .. }
        | ReadValueTemplate::Reduce { .. }
        | ReadValueTemplate::Temporal { .. } => true,
        ReadValueTemplate::ElementMetadata {
            kind:
                crate::GraphElementMetadata::Properties
                | crate::GraphElementMetadata::StartNode
                | crate::GraphElementMetadata::EndNode,
            ..
        } => true,
        ReadValueTemplate::Function {
            function: crate::GraphValueFunction::Coalesce,
            argument,
        } => match argument.as_ref() {
            ReadValueTemplate::List(values) => values.iter().any(|value| {
                // A selectable graph binding keeps its field access through
                // COALESCE. The projection still proves and masks its origin.
                matches!(value, ReadValueTemplate::Column(at)
                    if matches!(column_type(*at),
                        Some(GraphSetColumnType::Vertex | GraphSetColumnType::Edge)))
                    || map_capable(value, key, column_type, parameters)
            }),
            _ => false,
        },
        // A scalar column (a stored property, say) may hold a temporal value,
        // so it reads that value's fields. Any other key could only be NULL
        // or an error, and stays refused here.
        ReadValueTemplate::Column(at) => column_type(*at).is_some_and(|kind| match kind {
            GraphSetColumnType::Any => true,
            GraphSetColumnType::Scalar | GraphSetColumnType::Stored => {
                crate::set_ops::temporal_field_name(key)
            }
            _ => false,
        }),
        ReadValueTemplate::Parameter { index, .. } => {
            parameters[*index].parameter_type == GqlParameterType::Map
        }
        _ => false,
    }
}

/// The openCypher list functions parsed as values (fgdb-20foe).
#[derive(Clone, Copy)]
enum ListFunction {
    Head,
    Last,
    Tail,
    Range,
    Reduce,
}

pub(super) struct GraphProjectionHead<'a> {
    with: bool,
    /// A written WITH that neither groups nor deduplicates. openCypher lets
    /// its own WHERE and pages also read the MATCH bindings it drops.
    plain: bool,
    inputs: Vec<Projection<'a>>,
    outputs: Vec<(Name<'a>, ReadValueTemplate)>,
}
impl<'a> GraphProjectionHead<'a> {
    fn schema(&self, parameters: &[GqlParameterSpec]) -> pipeline::RowSchema<'a> {
        // Match the native source-column domains. A property on an edge is
        // still a stored value; the Edge marker selects its owner, not its
        // value type.
        let types: Vec<_> = self
            .inputs
            .iter()
            .map(|input| {
                if input.property.is_some() {
                    return GraphSetColumnType::Stored;
                }
                // A pattern comprehension's collected list (fgdb-7nwox).
                if input.collect.is_some() {
                    return GraphSetColumnType::List;
                }
                match input.path {
                    Some(GraphPathFunction::Value) => GraphSetColumnType::Path,
                    Some(GraphPathFunction::Length | GraphPathFunction::Type) => {
                        GraphSetColumnType::Scalar
                    }
                    Some(GraphPathFunction::Nodes) => GraphSetColumnType::Vertices,
                    Some(GraphPathFunction::Edges) => GraphSetColumnType::Edges,
                    Some(GraphPathFunction::Edge) => GraphSetColumnType::Edge,
                    Some(GraphPathFunction::Labels) => GraphSetColumnType::List,
                    Some(GraphPathFunction::Properties) => GraphSetColumnType::Any,
                    None => GraphSetColumnType::Vertex,
                }
            })
            .collect();
        self.outputs
            .iter()
            .map(|(name, operand)| (*name, operand.column_type(&types, parameters)))
            .collect()
    }
}

impl<'a> Parser<'a> {
    /// A WITH item may keep an existing variable without AS. Source reads and
    /// functions also lower to Column, so the lowered value alone cannot prove
    /// that the item names a variable. Retain the token boundary of a possible
    /// variable, allowing grouping parentheses and trivia; the caller checks
    /// that normal expression parsing ends at exactly that boundary.
    fn implicit_with_binding(&self) -> Result<Option<(Name<'a>, usize)>, GraphPatternTextError> {
        let mut lexer = self.lexer.clone();
        let mut token = self.current;
        let mut parentheses = 0_usize;
        while matches!(token.kind, TokenKind::Punct(b'(')) {
            // Match the read/integer expression nesting bound. The real parser
            // owns the typed refusal; this lookahead need not scan its suffix.
            if parentheses == 64 {
                return Ok(None);
            }
            parentheses += 1;
            token = lexer.next()?;
        }
        let TokenKind::Word(text) = token.kind else {
            return Ok(None);
        };
        let name = Name { text, at: token.at };
        token = lexer.next()?;
        while parentheses != 0 {
            if !matches!(token.kind, TokenKind::Punct(b')')) {
                return Ok(None);
            }
            parentheses -= 1;
            token = lexer.next()?;
        }
        Ok(Some((name, token.at)))
    }

    /// A parenthesized factor directly followed by `.key` or `[`. A lone
    /// name needs this route too: parenthesized_name owns only names without
    /// an operator or postfix after their closing parentheses.
    pub(super) fn parenthesized_postfix_value(&self) -> Result<bool, GraphPatternTextError> {
        parenthesized_postfix_at(self.current, &self.lexer)
    }

    /// How many parentheses wrap a lone name here, as in `((n))`, when no
    /// operator, subscript or entry read follows the last one; `None` for
    /// anything else, which keeps its scalar or postfix reading.
    fn parenthesized_name(&self) -> Result<Option<usize>, GraphPatternTextError> {
        if !self.is_punct(b'(') {
            return Ok(None);
        }
        let mut lexer = self.lexer.clone();
        let mut parentheses = 1_usize;
        let mut token = lexer.next()?;
        while matches!(token.kind, TokenKind::Punct(b'(')) {
            if parentheses == 64 {
                return Ok(None);
            }
            parentheses += 1;
            token = lexer.next()?;
        }
        if !matches!(token.kind, TokenKind::Word(_)) {
            return Ok(None);
        }
        for _ in 0..parentheses {
            if !matches!(lexer.next()?.kind, TokenKind::Punct(b')')) {
                return Ok(None);
            }
        }
        let after = lexer.next()?;
        let continues = match after.kind {
            TokenKind::Punct(byte) => b"=<>!+-*/%^.[".contains(&byte),
            TokenKind::Word(word) => ["AND", "OR", "XOR", "IS", "IN", "STARTS", "ENDS", "CONTAINS"]
                .iter()
                .any(|operator| word.eq_ignore_ascii_case(operator)),
            _ => false,
        };
        Ok((!continues).then_some(parentheses))
    }

    fn property_map_projection(
        &self,
        columns: &mut Vec<Projection<'a>>,
        source: Name<'a>,
    ) -> Result<usize, GraphPatternTextError> {
        self.require_property_variable(source)?;
        self.projection_slot(
            columns,
            Projection {
                variable: source,
                property: None,
                path: Some(GraphPathFunction::Properties),
                collect: None,
            },
        )
    }

    /// A function call resolved by a graph/row boundary callback. KEYS uses
    /// the same map source; its list conversion stays in the row evaluator.
    fn property_map_function(
        &mut self,
        columns: &mut Vec<Projection<'a>>,
    ) -> Result<usize, GraphPatternTextError> {
        self.advance()?;
        self.punct(b'(', "(")?;
        let source = self.property_variable()?;
        self.punct(b')', ")")?;
        self.property_map_projection(columns, source)
    }

    fn boundary_property_map(
        &self,
        schema: &[(Name<'a>, GraphSetColumnType)],
        alias: &str,
    ) -> Option<usize> {
        let boundary = self.boundary_reads.as_ref()?;
        if boundary.width != schema.len() {
            return None;
        }
        boundary
            .reads
            .iter()
            .find(|(name, key, _)| *name == alias && key.is_properties())
            .map(|(_, _, column)| *column)
    }

    /// Parse a MATCH leaf exactly once. Composition owns the enclosing set
    /// delimiters and pagination; this parser owns names, expressions and the
    /// original shared parameter table. No statement substring is rewritten.
    pub(in crate::graph_text) fn parse_return_for_composition(
        mut self,
        statement: &'a str,
    ) -> Result<UnresolvedGraphText<'a>, GraphSetTextError> {
        if self.is_word("FILTER")
            || self.is_word("UNWIND")
            || self.is_word("CALL")
            || self.is_word("RETURN")
            || self.is_word("WITH")
        {
            return self.parse_leading_pipeline(statement);
        }
        self.defer_where = true;
        self.parse_match_prefix()?;
        self.defer_where = false;
        let mut head = if let Some((lexer, at_where)) = self.deferred_where.take() {
            // MATCH ... WHERE <over list values> is MATCH ... WITH * WHERE ...
            // (fgdb-1c29d): the row pipeline reads the predicate after an
            // implicit boundary that projects every visible binding.
            if !self.syntax.scopes.is_empty()
                || !(self.is_word("RETURN") || self.is_word("WITH") || self.is_word("FILTER"))
            {
                return Err(GraphSetTextError {
                    offset: self.current.at,
                    kind: GraphSetTextErrorKind::Expected(
                        "RETURN or WITH right after a MATCH WHERE over list values",
                    ),
                });
            }
            let head = self.implicit_with_head()?;
            self.lexer = lexer;
            self.current = at_where;
            head
        } else {
            self.graph_projection_head()?
        };
        self.hoist_boundary_reads(&mut head, 0)?;
        let pipeline = if head.with {
            self.row_pipeline(head.schema(&self.syntax.parameters))?
        } else {
            self.graph_expression_page(&mut head, &[], false)?
                .into_iter()
                .collect()
        };
        self.end()?;
        self.finish_graph_projection(statement, head, pipeline)
    }

    fn parse_leading_pipeline(
        mut self,
        statement: &'a str,
    ) -> Result<UnresolvedGraphText<'a>, GraphSetTextError> {
        let (schema, leading) = self.leading_row_prefix()?;
        let implied = if self.is_word("MATCH") {
            Vec::new()
        } else {
            self.implied_call_vertices(&schema, &leading)?
        };
        if self.is_word("MATCH") || !implied.is_empty() {
            let (part, _) = self.leading_graph_part(statement, schema, leading, implied, false)?;
            return Ok(part);
        }
        // A standalone `CALL ... YIELD a, b` is a complete read that returns
        // exactly its yielded columns, as `... YIELD a, b RETURN a, b` does
        // (openCypher's standalone CALL).
        let pipeline = if matches!(leading.as_slice(), [ReadStageTemplate::Call { .. }])
            && matches!(self.current.kind, TokenKind::End)
        {
            vec![ReadStageTemplate::Project {
                at: self.current.at,
                projection: (schema.iter().enumerate())
                    .map(|(index, (name, _))| ReadProjectionTemplate {
                        name: name.text.to_owned(),
                        value: ReadValueTemplate::Column(index),
                    })
                    .collect(),
                quantifier: crate::GraphSetQuantifier::All,
            }]
        } else {
            self.row_pipeline(schema)?
        };
        self.end()?;
        Ok(UnresolvedGraphText {
            statement,
            syntax: self.syntax,
            projection: None,
            pipeline: leading.into_iter().chain(pipeline).collect(),
            singleton: true,
            leading: Vec::new(),
            leading_types: Vec::new(),
            correlations: Vec::new(),
            row_fields: Vec::new(),
        })
    }

    /// The MATCH part after a leading pipeline (`UNWIND ... MATCH ...` or a
    /// read CALL's implied MATCH), joined to the leading rows by its
    /// correlations. A read parses through its RETURN. With `aggregate` the
    /// part stops before the terminal aggregate RETURN and also returns the
    /// row schema there (the first WITH's, or the implicit leading columns
    /// and MATCH vertices): the aggregate owner compiles RETURN over it with
    /// the same parser.
    #[allow(clippy::type_complexity)]
    pub(super) fn leading_graph_part(
        &mut self,
        statement: &'a str,
        mut schema: Vec<(Name<'a>, GraphSetColumnType)>,
        mut leading: Vec<ReadStageTemplate>,
        implied: Vec<Name<'a>>,
        aggregate: bool,
    ) -> Result<(UnresolvedGraphText<'a>, Option<pipeline::RowSchema<'a>>), GraphSetTextError> {
        self.read_row_bindings = schema.iter().map(|(name, _)| *name).collect();
        let mut deferred = None;
        if implied.is_empty() {
            self.parse_match_prefix()?;
            deferred = self.deferred_where.take();
        } else {
            // The implied `MATCH (n)` for each read CALL output: exactly
            // the root a written one parses, and nothing else.
            for name in implied {
                self.capacity(
                    self.syntax.variables.len(),
                    MAX_PATTERN_VERTICES,
                    crate::algebra::PatternLimitDimension::Vertices,
                )?;
                self.syntax.variables.push(name);
            }
            self.syntax.root_variables = self.syntax.variables.len();
            self.syntax.return_at = self.current.at;
        }
        let correlations = core::mem::take(&mut self.read_correlations);
        let row_fields = core::mem::take(&mut self.read_row_fields);
        let width = schema.len();
        let rebound = self
            .syntax
            .path
            .into_iter()
            .chain(self.syntax.scope_paths.iter().copied())
            .chain(
                self.syntax
                    .visible_edges()
                    .filter_map(|(edge, _)| edge.variable),
            )
            .find(|name| {
                self.read_row_bindings
                    .iter()
                    .any(|row| row.text == name.text)
            });
        if let Some(name) = rebound {
            return Err(GraphSetTextError {
                offset: name.at,
                kind: GraphSetTextErrorKind::Expected(
                    "a new name for a path or edge after a leading stage",
                ),
            });
        }
        let mut inputs = Vec::new();
        let mut bound_correlations = Vec::new();
        // The graph bindings a WITH-less projection exposes after the
        // leading columns, as (name, combined-row column). Relationship and
        // path bindings keep the same domains as an explicit WITH *.
        let mut exposed = Vec::new();
        // (leading column, graph vertex input) pairs equal by the join.
        let mut identity = Vec::new();
        for variable in self
            .syntax
            .variables
            .iter()
            .copied()
            .chain(self.syntax.path)
            .chain(self.syntax.scope_paths.iter().copied())
            .chain(
                self.syntax
                    .visible_edges()
                    .filter_map(|(edge, _)| edge.variable),
            )
        {
            let index = self.mutation_projection(&mut inputs, variable, None)?;
            // A MATCH vertex reusing a leading column's name IS that
            // value: an identity correlation, never a second binding that
            // shadows the first and silently crosses every row.
            match (self.read_row_bindings.iter()).position(|row| row.text == variable.text) {
                Some(row) => {
                    bound_correlations.push(crate::set_text::BoundCorrelation::Column {
                        left: row,
                        right: index,
                    });
                    identity.push((row, index));
                }
                None => {
                    schema.push((variable, projection_type(&inputs[index])));
                    exposed.push((variable, width + index));
                }
            }
        }
        for (variable, target, row) in correlations {
            match target {
                CorrelationTarget::Element => {
                    let index = self.mutation_projection(&mut inputs, variable, None)?;
                    bound_correlations.push(crate::set_text::BoundCorrelation::Column {
                        left: row,
                        right: index,
                    });
                }
                CorrelationTarget::Property(key) => {
                    let index = self.mutation_projection(&mut inputs, variable, Some(key))?;
                    bound_correlations.push(crate::set_text::BoundCorrelation::Column {
                        left: row,
                        right: index,
                    });
                }
                CorrelationTarget::Identity { text } => {
                    let index = self.mutation_projection(&mut inputs, variable, None)?;
                    bound_correlations.push(crate::set_text::BoundCorrelation::Identity {
                        left: row,
                        right: index,
                        text,
                    });
                }
            }
        }
        // A CALL output matched as a vertex must be one (fgdb-luq0b):
        // record it, so the host refuses a scalar instead of letting the
        // identity join drop every row.
        for stage in &mut leading {
            if let ReadStageTemplate::Call {
                outputs, vertices, ..
            } = stage
            {
                // UNWIND and earlier CALLs may precede this source. Match
                // each alias to its own YIELD position, never a row offset.
                *vertices = outputs
                    .iter()
                    .enumerate()
                    .filter_map(|(column, (_, alias))| {
                        identity
                            .iter()
                            .any(|&(row, _)| self.read_row_bindings[row].text == alias.as_str())
                            .then_some(column)
                    })
                    .collect();
            }
        }
        // The first WITH is the graph-to-row boundary, exactly as it is
        // for a statement that starts at MATCH: `n.p` there reads a graph
        // property. Later stages see only the projected row.
        let mut tail = None;
        let (projection, pipeline) = if deferred.is_some()
            || self.is_word("WITH")
            || self.is_word("FILTER")
        {
            let (outputs, distinct, at) = if let Some((lexer, at_where)) = deferred {
                // A WHERE the graph predicate refused reads the row after
                // the implicit `WITH *` (unresolved_read_input).
                self.lexer = lexer;
                self.current = at_where;
                let outputs = self.leading_star_outputs(&schema, width, &mut inputs)?;
                (outputs, false, at_where.at)
            } else if self.is_word("FILTER") {
                let outputs = self.leading_star_outputs(&schema, width, &mut inputs)?;
                (outputs, false, self.current.at)
            } else {
                self.leading_with_head(&schema, width, &mut inputs)?
            };
            let mut types: Vec<_> = schema[..width].iter().map(|(_, kind)| *kind).collect();
            types.extend(inputs.iter().map(projection_type));
            let next: pipeline::RowSchema<'a> = outputs
                .iter()
                .map(|(name, value)| (*name, value.column_type(&types, &self.syntax.parameters)))
                .collect();
            let mut pipeline = Vec::new();
            if distinct {
                // Deduplicate the projected rows, not the graph child's.
                pipeline.push(ReadStageTemplate::Project {
                    at,
                    projection: next
                        .iter()
                        .enumerate()
                        .map(|(index, (name, _))| ReadProjectionTemplate {
                            name: name.text.to_owned(),
                            value: ReadValueTemplate::Column(index),
                        })
                        .collect(),
                    quantifier: crate::GraphSetQuantifier::Distinct,
                });
            }
            if aggregate {
                let (stages, schema, _) = self.row_pipeline_prefix(next)?;
                pipeline.extend(stages);
                tail = Some(schema);
            } else {
                pipeline.extend(self.row_pipeline(next)?);
            }
            let projection = outputs
                .into_iter()
                .map(|(name, value)| ReadProjectionTemplate {
                    name: name.text.to_owned(),
                    value,
                })
                .collect();
            (projection, pipeline)
        } else {
            // Without a WITH the row is the leading columns, then the new
            // MATCH vertices. A leading column a MATCH vertex correlates
            // with is carried as that vertex's graph column (equal by the
            // join, and typed Vertex), so a later `n.p` reads its
            // properties through hidden boundary reads.
            let outputs = (self.read_row_bindings.iter().copied().enumerate())
                .map(|(row, name)| {
                    let column = identity
                        .iter()
                        .find(|&&(at, _)| at == row)
                        .map_or(row, |&(_, input)| width + input);
                    (name, ReadValueTemplate::Column(column))
                })
                .chain(
                    (exposed.into_iter())
                        .map(|(name, column)| (name, ReadValueTemplate::Column(column))),
                )
                .collect();
            let mut head = GraphProjectionHead {
                with: true,
                plain: false,
                inputs: core::mem::take(&mut inputs),
                outputs,
            };
            self.hoist_boundary_reads_with_imports(&mut head, width, &schema[..width], false)?;
            inputs = head.inputs;
            let mut types: Vec<_> = schema[..width].iter().map(|(_, kind)| *kind).collect();
            types.extend(inputs.iter().map(projection_type));
            let next: pipeline::RowSchema<'a> = (head.outputs.iter())
                .map(|(name, value)| (*name, value.column_type(&types, &self.syntax.parameters)))
                .collect();
            let projection = (head.outputs.into_iter())
                .map(|(name, value)| ReadProjectionTemplate {
                    name: name.text.to_owned(),
                    value,
                })
                .collect();
            // An aggregate RETURN reads this implicit row: the leading
            // columns, the new MATCH vertices and their hidden property reads.
            let pipeline = if aggregate {
                let (stages, schema, _) = self.row_pipeline_prefix(next)?;
                tail = Some(schema);
                stages
            } else {
                self.row_pipeline(next)?
            };
            (projection, pipeline)
        };
        if !aggregate {
            self.end()?;
        }
        if !row_fields.is_empty() {
            self.capacity(
                width + inputs.len() + row_fields.len() - 1,
                MAX_PATTERN_VERTICES,
                crate::algebra::PatternLimitDimension::Columns,
            )?;
        }
        self.syntax.columns = inputs
            .into_iter()
            .map(|source| Column {
                variable: source.variable,
                property: source.property,
                path: source.path,
                alias: source.variable,
                collect: source.collect,
            })
            .collect();
        let projection = Some(projection);
        Ok((
            UnresolvedGraphText {
                statement,
                syntax: self.take_part_syntax()?,
                projection,
                pipeline,
                singleton: false,
                leading,
                leading_types: vec![GraphSetColumnType::Any; width],
                correlations: bound_correlations,
                row_fields,
            },
            tail,
        ))
    }

    /// `UNWIND ... MATCH ...` (with or without a WITH) before a pipeline
    /// aggregate RETURN:
    /// the leading pipeline's graph part, parsed exactly as a read parses it
    /// (one CrossJoin of the unwound rows and the pattern, filtered by the
    /// correlations), stopped before RETURN. `UNWIND $ids AS id MATCH (n {id:
    /// id}) WITH n.p AS p RETURN count(*)`.
    #[allow(clippy::type_complexity)]
    pub(in crate::graph_text) fn leading_aggregate_prefix(
        &mut self,
        statement: &'a str,
    ) -> Result<(UnresolvedGraphText<'a>, pipeline::RowSchema<'a>, usize), GraphSetTextError> {
        let (schema, leading) = self.leading_row_prefix()?;
        let at = self.current.at;
        let (part, tail) = self.leading_graph_part(statement, schema, leading, Vec::new(), true)?;
        let schema = tail.ok_or(GraphSetTextError {
            offset: at,
            kind: GraphSetTextErrorKind::Expected(
                "a row schema before a pipeline aggregate RETURN",
            ),
        })?;
        let depth = part.depth();
        Ok((part, schema, depth))
    }

    /// Same public binding order as native RETURN *: named vertices, a
    /// captured path, then named edges. Anonymous compiler slots stay private.
    pub(in crate::graph_text::scoped) fn visible_graph_bindings(
        &self,
    ) -> impl Iterator<Item = Name<'a>> + '_ {
        self.syntax
            .variables
            .iter()
            .copied()
            .filter(|name| !name.text.starts_with(Self::ANONYMOUS_PREFIX))
            .chain(self.syntax.path)
            .chain(self.syntax.scope_paths.iter().copied())
            .chain(
                self.syntax
                    .visible_edges()
                    .filter_map(|(edge, _)| edge.variable)
                    .filter(|name| !name.text.starts_with(Self::ANONYMOUS_PREFIX)),
            )
    }

    /// `WITH *` after `UNWIND ... MATCH`, written or implicit before a
    /// deferred WHERE: the leading columns, then the same visible graph
    /// bindings as a MATCH-first `WITH *`; anonymous compiler slots stay
    /// private. The hidden reads of the scope that follows are hoisted.
    fn leading_star_outputs(
        &mut self,
        schema: &[(Name<'a>, GraphSetColumnType)],
        width: usize,
        inputs: &mut Vec<Projection<'a>>,
    ) -> Result<Vec<(Name<'a>, ReadValueTemplate)>, GraphSetTextError> {
        let leading: Vec<Name<'a>> = schema[..width].iter().map(|(name, _)| *name).collect();
        let mut outputs = Vec::new();
        for (index, name) in leading.iter().enumerate() {
            // A correlated graph identity retains its source domain even
            // through WITH *. Other procedure/UNWIND values stay ordinary
            // row columns and never acquire graph lookup authority.
            let column = match self
                .visible_graph_bindings()
                .find(|binding| binding.text == name.text)
            {
                Some(variable) => width + self.mutation_projection(inputs, variable, None)?,
                None => index,
            };
            outputs.push((*name, ReadValueTemplate::Column(column)));
        }
        let visible: Vec<_> = self.visible_graph_bindings().collect();
        for variable in visible {
            // A vertex reusing a leading name is that leading column.
            if leading.iter().any(|name| name.text == variable.text) {
                continue;
            }
            let index = self.mutation_projection(inputs, variable, None)?;
            outputs.push((variable, ReadValueTemplate::Column(width + index)));
        }
        let mut head = GraphProjectionHead {
            with: true,
            plain: false,
            inputs: core::mem::take(inputs),
            outputs,
        };
        self.hoist_boundary_reads_with_imports(&mut head, width, &schema[..width], false)?;
        *inputs = head.inputs;
        Ok(head.outputs)
    }

    /// The first WITH after `UNWIND ... MATCH`: each item may read a leading
    /// UNWIND column by name, or a MATCH variable or `variable.property`,
    /// which becomes a hidden graph input column (the same
    /// `mutation_projection` the correlations and the MATCH-first head use).
    /// Column indices address the combined row: leading columns, then graph
    /// inputs. Returns the named items, whether DISTINCT was requested, and
    /// the WITH offset.
    #[allow(clippy::type_complexity)]
    fn leading_with_head(
        &mut self,
        schema: &[(Name<'a>, GraphSetColumnType)],
        width: usize,
        inputs: &mut Vec<Projection<'a>>,
    ) -> Result<(Vec<(Name<'a>, ReadValueTemplate)>, bool, usize), GraphSetTextError> {
        if self.with_has_aggregate()? {
            let at = self.current.at;
            let head = self.with_graph_head(&schema[..width], core::mem::take(inputs), false)?;
            *inputs = head.inputs;
            return Ok((head.outputs, false, at));
        }
        let at = self.current.at;
        self.word("WITH")?;
        let distinct = self.take_word("DISTINCT")?;
        if !distinct {
            self.take_all_quantifier()?;
        }
        let leading: Vec<Name<'a>> = schema[..width].iter().map(|(name, _)| *name).collect();
        let mut outputs = Vec::<(Name<'a>, ReadValueTemplate)>::new();
        if self.take(b'*')? {
            return Ok((
                self.leading_star_outputs(schema, width, inputs)?,
                distinct,
                at,
            ));
        }
        loop {
            self.capacity(
                outputs.len(),
                MAX_PATTERN_VERTICES,
                crate::algebra::PatternLimitDimension::Columns,
            )?;
            let item_at = self.current.at;
            let implicit = self.implicit_with_binding()?;
            let value = self.read_resolved_item(
                &mut |parser| {
                    let TokenKind::Word(word) = parser.current.kind else {
                        return Ok(None);
                    };
                    if (word.eq_ignore_ascii_case("properties")
                        || word.eq_ignore_ascii_case("keys"))
                        && let Some(argument) =
                            pipeline::property_map_source(word, parser.current.at, &parser.lexer)?
                        && parser
                            .visible_graph_bindings()
                            .any(|name| name.text == argument.text)
                    {
                        return parser
                            .property_map_function(inputs)
                            .map(|column| Some(width + column));
                    }
                    if pipeline::metadata_source(word, parser.current.at, &parser.lexer)?.is_some()
                    {
                        let Operand::Column(column) = parser.mutation_operand(inputs)? else {
                            unreachable!("native metadata projects one source column");
                        };
                        return Ok(Some(width + column));
                    }
                    if matches!(parser.lexer.clone().next()?.kind, TokenKind::Punct(b'(')) {
                        return Ok(None);
                    }
                    let graph = parser.syntax.variables.iter().any(|v| v.text == word)
                        || parser.syntax.names_path(word)
                        || parser.syntax.visible_edge(word).is_some();
                    if graph {
                        let variable = parser.any_variable()?;
                        let property = if parser.take(b'.')? {
                            Some(parser.schema_name()?)
                        } else {
                            None
                        };
                        let index = parser.mutation_projection(inputs, variable, property)?;
                        return Ok(Some(width + index));
                    }
                    if let Some(index) = leading.iter().position(|name| name.text == word) {
                        parser.advance()?;
                        return Ok(Some(index));
                    }
                    Ok(None)
                },
                0,
            )?;
            let end = self.current.at;
            let alias = if self.take_word("AS")? {
                self.name()?
            } else {
                implicit
                    .filter(|(_, boundary)| {
                        *boundary == end && matches!(value, ReadValueTemplate::Column(_))
                    })
                    .map(|(name, _)| name)
                    .ok_or(GraphSetTextError {
                        offset: item_at,
                        kind: GraphSetTextErrorKind::Expected("AS alias for a computed WITH value"),
                    })?
            };
            if outputs.iter().any(|(name, _)| name.text == alias.text) {
                return Err(error(
                    alias.at,
                    GraphPatternTextErrorKind::Build(PatternBuildError::DuplicateProjection),
                )
                .into());
            }
            outputs.push((alias, value));
            if !self.take(b',')? {
                break;
            }
        }
        let mut head = GraphProjectionHead {
            with: true,
            plain: false,
            inputs: core::mem::take(inputs),
            outputs,
        };
        self.hoist_boundary_reads_with_imports(&mut head, width, &schema[..width], false)?;
        *inputs = head.inputs;
        Ok((head.outputs, distinct, at))
    }

    /// The implicit boundary after a MATCH that a WITH would otherwise write:
    /// every visible binding, unchanged (`MATCH ... UNWIND`, and a MATCH WHERE
    /// over list values, fgdb-1c29d).
    fn implicit_with_head(&mut self) -> Result<GraphProjectionHead<'a>, GraphSetTextError> {
        let mut inputs = Vec::new();
        let mut outputs = Vec::new();
        for variable in self.visible_graph_bindings() {
            let index = self.mutation_projection(&mut inputs, variable, None)?;
            outputs.push((variable, ReadValueTemplate::Column(index)));
        }
        Ok(GraphProjectionHead {
            with: true,
            plain: false,
            inputs,
            outputs,
        })
    }

    /// Shared graph-to-row boundary. Exact grouped RETURN uses this same first
    /// WITH projection and row-stage parser, not a synthetic RETURN statement.
    fn graph_projection_head(&mut self) -> Result<GraphProjectionHead<'a>, GraphSetTextError> {
        if self.with_has_aggregate()? {
            return self.with_graph_head(&[], Vec::new(), false);
        }
        if self.is_word("FILTER")
            || self.is_word("UNWIND")
            || self.implicit_withs.contains(&self.current.at)
        {
            return self.implicit_with_head();
        }
        let with = self.take_word("WITH")?;
        if !with {
            self.word("RETURN")?;
        }
        self.syntax.distinct = self.take_word("DISTINCT")?;
        if !self.syntax.distinct {
            self.take_all_quantifier()?;
        }
        let mut inputs = Vec::<Projection<'a>>::new();
        let mut outputs = Vec::<(Name<'a>, ReadValueTemplate)>::new();
        // A DISTINCT WITH's own ORDER BY may repeat an item's expression, as
        // a grouping WITH's may (`WITH DISTINCT a.name AS name ORDER BY
        // a.name`).
        let mut repeatable = Vec::new();
        if self.take(b'*')? {
            for variable in self.visible_graph_bindings() {
                let at = self.mutation_projection(&mut inputs, variable, None)?;
                outputs.push((variable, ReadValueTemplate::Column(at)));
            }
            // openCypher orders RETURN *'s columns by name (fgdb-7jja3);
            // WITH * keeps the bindings' order.
            if !with {
                outputs.sort_by(|(a, _), (b, _)| a.text.cmp(b.text));
            }
        } else {
            loop {
                self.capacity(
                    outputs.len(),
                    MAX_PATTERN_VERTICES,
                    crate::algebra::PatternLimitDimension::Columns,
                )?;
                let at = self.current.at;
                let implicit = if with {
                    self.implicit_with_binding()?
                } else {
                    None
                };
                let operand = self.read_graph_value(&mut inputs, 0)?;
                let end = self.current.at;
                if with && self.syntax.distinct && self.repeatable_item(at, end)? {
                    repeatable.push((at, end, outputs.len()));
                }
                let alias = if self.take_word("AS")? {
                    self.name()?
                } else if with {
                    implicit
                        .filter(|(_, boundary)| {
                            *boundary == end && matches!(operand, ReadValueTemplate::Column(_))
                        })
                        .map(|(name, _)| name)
                        .ok_or(GraphSetTextError {
                            offset: at,
                            kind: GraphSetTextErrorKind::Expected(
                                "AS alias for a computed WITH value",
                            ),
                        })?
                } else {
                    // openCypher names an unaliased RETURN item by its exact
                    // text (`a.name`, `labels(n)`, `n.p + 1`).
                    self.source_name(at, end)
                };
                if outputs.iter().any(|(name, _)| name.text == alias.text) {
                    return Err(error(
                        alias.at,
                        GraphPatternTextErrorKind::Build(PatternBuildError::DuplicateProjection),
                    )
                    .into());
                }
                self.record_parameter_alias(alias, &operand, &[]);
                outputs.push((alias, operand));
                if !self.take(b',')? {
                    break;
                }
            }
        }
        self.projected_sources = (!repeatable.is_empty()).then_some((outputs.len(), repeatable));
        Ok(GraphProjectionHead {
            with,
            plain: with && !self.syntax.distinct,
            inputs,
            outputs,
        })
    }

    /// The read part of a write after WITH (fgdb-sl4ym): the WITH head over
    /// the MATCH just parsed and every later stage, up to the write clause,
    /// with the row schema there. The write reads that row and nothing else.
    #[allow(clippy::type_complexity)]
    pub(super) fn write_row_prefix(
        &mut self,
    ) -> Result<
        (
            GraphProjectionHead<'a>,
            Vec<ReadStageTemplate>,
            Vec<(Name<'a>, GraphSetColumnType)>,
        ),
        GraphSetTextError,
    > {
        let head = self.graph_projection_head()?;
        if !head.with {
            return Err(GraphSetTextError {
                offset: self.current.at,
                kind: GraphSetTextErrorKind::Expected("WITH before the write clause"),
            });
        }
        self.write_row_after_head(head)
    }

    /// The read part of `MATCH ... MERGE (v ...)` without WITH (fgdb-cpny9):
    /// the write reads every MATCH binding, as `WITH *` would carry them,
    /// through any later UNWIND or WITH stages.
    #[allow(clippy::type_complexity)]
    pub(super) fn implicit_write_row_prefix(
        &mut self,
    ) -> Result<
        (
            GraphProjectionHead<'a>,
            Vec<ReadStageTemplate>,
            Vec<(Name<'a>, GraphSetColumnType)>,
        ),
        GraphSetTextError,
    > {
        let mut head = self.implicit_with_head()?;
        if head.outputs.is_empty()
            && let Some(&variable) = self.syntax.variables.first()
        {
            // `MATCH () MERGE ...`: no binding has a name, yet the write runs
            // once per MATCH row. Carry the anonymous vertex, which no name
            // addresses.
            let index = self.mutation_projection(&mut head.inputs, variable, None)?;
            head.outputs
                .push((variable, ReadValueTemplate::Column(index)));
        }
        self.write_row_after_head(head)
    }

    /// Source-free WITH stages (and any WHERE, page or UNWIND among them) a
    /// statement's first write follows: `WITH 42 AS v MERGE ...`, `UNWIND
    /// [1] AS x WITH x WHERE x > 0 MERGE ...` (fgdb-cpny9). `schema` is the
    /// leading UNWINDs' row, or empty.
    #[allow(clippy::type_complexity)]
    pub(super) fn leading_row_stages(
        &mut self,
        schema: Vec<(Name<'a>, GraphSetColumnType)>,
    ) -> Result<(Vec<ReadStageTemplate>, Vec<(Name<'a>, GraphSetColumnType)>), GraphSetTextError>
    {
        self.write_prefix = true;
        let prefix = self.row_pipeline_prefix(schema);
        self.write_prefix = false;
        let (stages, schema, _) = prefix?;
        Ok((stages, schema))
    }

    #[allow(clippy::type_complexity)]
    fn write_row_after_head(
        &mut self,
        mut head: GraphProjectionHead<'a>,
    ) -> Result<
        (
            GraphProjectionHead<'a>,
            Vec<ReadStageTemplate>,
            Vec<(Name<'a>, GraphSetColumnType)>,
        ),
        GraphSetTextError,
    > {
        self.hoist_boundary_reads(&mut head, 0)?;
        let schema = head.schema(&self.syntax.parameters);
        // A carried element's hidden reads stay in the row: the write's
        // values and RETURN read them as the boundary does.
        self.write_prefix = true;
        let prefix = self.row_pipeline_prefix(schema);
        self.write_prefix = false;
        let (stages, schema, _) = prefix?;
        Ok((head, stages, schema))
    }

    /// The relation [`Self::write_row_prefix`] parsed, once the write and any
    /// RETURN after it are read: every parameter of the statement is in it.
    pub(super) fn finish_write_row_prefix(
        self,
        statement: &'a str,
        head: GraphProjectionHead<'a>,
        stages: Vec<ReadStageTemplate>,
    ) -> Result<UnresolvedGraphText<'a>, GraphSetTextError> {
        self.finish_graph_projection(statement, head, stages)
    }

    fn finish_graph_projection(
        mut self,
        statement: &'a str,
        head: GraphProjectionHead<'a>,
        pipeline: Vec<ReadStageTemplate>,
    ) -> Result<UnresolvedGraphText<'a>, GraphSetTextError> {
        let GraphProjectionHead {
            with,
            plain: _,
            mut inputs,
            outputs,
        } = head;
        if !with
            && outputs
                .iter()
                .all(|(_, operand)| matches!(operand, ReadValueTemplate::Column(_)))
        {
            // Keep the existing plan/counters/transcript for plain projections,
            // including repeated fields under different public aliases.
            self.syntax.columns = outputs
                .into_iter()
                .map(|(alias, operand)| {
                    let ReadValueTemplate::Column(index) = operand else {
                        unreachable!("plain projection checked above")
                    };
                    let source = inputs[index];
                    Column {
                        variable: source.variable,
                        property: source.property,
                        path: source.path,
                        alias,
                        collect: source.collect,
                    }
                })
                .collect();
            return Ok(UnresolvedGraphText {
                statement,
                syntax: self.syntax,
                projection: None,
                pipeline,
                singleton: false,
                leading: Vec::new(),
                leading_types: Vec::new(),
                correlations: Vec::new(),
                row_fields: Vec::new(),
            });
        }
        if inputs.is_empty() {
            let variable = self.syntax.variables[0];
            let _ = self.mutation_projection(&mut inputs, variable, None)?;
        }
        self.syntax.columns = inputs
            .into_iter()
            .map(|source| Column {
                variable: source.variable,
                property: source.property,
                path: source.path,
                alias: source.variable,
                collect: source.collect,
            })
            .collect();
        let mut projection = Vec::new();
        for (alias, value) in outputs {
            projection.push(ReadProjectionTemplate {
                name: alias.text.to_owned(),
                value,
            });
        }
        Ok(UnresolvedGraphText {
            statement,
            syntax: self.syntax,
            projection: Some(projection),
            pipeline,
            singleton: false,
            leading: Vec::new(),
            leading_types: Vec::new(),
            correlations: Vec::new(),
            row_fields: Vec::new(),
        })
    }

    fn read_value_template(
        &self,
        operand: Operand,
        at: usize,
    ) -> Result<ReadValueTemplate, GraphPatternTextError> {
        Ok(match operand {
            Operand::Column(input) => ReadValueTemplate::Column(input),
            Operand::Literal(value) => ReadValueTemplate::Literal(value),
            Operand::Number(Number::Literal(value)) => {
                ReadValueTemplate::Literal(scalar(value, at)?)
            }
            Operand::Number(Number::Parameter(index)) => ReadValueTemplate::parameter(
                index,
                self.syntax.parameter_offsets[index],
                self.syntax.parameters[index].parameter_type,
            ),
            Operand::Integer { program, at } => {
                if let [MutationIntegerTemplateOp::ParameterField { index, keys, at }] =
                    program.as_slice()
                {
                    // A lone field remains a general value in RETURN/CREATE:
                    // `$payload.meta` may itself be a map or list. Composed
                    // scalar expressions retain the native scalar program.
                    let mut value = ReadValueTemplate::parameter(
                        *index,
                        *at,
                        self.syntax.parameters[*index].parameter_type,
                    );
                    // A parameter never holds a graph element; its fields
                    // need no element key.
                    for key in keys {
                        value = ReadValueTemplate::MapGet {
                            map: Box::new(value),
                            key: key.clone(),
                            property: crate::set_text::ElementKeySlot::default(),
                        };
                    }
                    value
                } else {
                    ReadValueTemplate::Integer { program, at }
                }
            }
        })
    }

    /// openCypher map projection over a graph row (fgdb-20foe): `n{.a}` reads
    /// n's property a, `k: e` is any value, and `v` is the binding v itself.
    /// Keys are sorted and must be unique, as in a map literal. The source is
    /// the map's guard: a NULL n (an OPTIONAL MATCH without a witness) makes
    /// the whole projection NULL, never `{a: NULL}`. `.*` reads the complete
    /// admitted property map, and explicit entries replace its named fields.
    #[allow(clippy::type_complexity)]
    fn map_projection(
        &mut self,
        mut columns: Option<&mut Vec<Projection<'a>>>,
        schema: &[(Name<'a>, GraphSetColumnType)],
        resolve: &mut Option<ValueResolver<'_, 'a>>,
        depth: usize,
        at: usize,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        let source = self.name()?;
        // Read boundaries retain their admitted maps, including adapters that
        // cannot look up an identity again. Owned post-write tails discard those
        // preimages before reaching this parser and use the staged graph reader.
        let native = if columns.is_none()
            && resolve.is_none()
            && self.read_elements
            && self.boundary_property_map(schema, source.text).is_none()
        {
            schema[..self.visible_width(schema)]
                .iter()
                .position(|(name, kind)| {
                    name.text == source.text
                        && matches!(kind, GraphSetColumnType::Vertex | GraphSetColumnType::Edge)
                })
        } else {
            None
        };
        let carried = if columns.is_none() && !matches!(resolve, Some(ValueResolver::Write(_))) {
            native.or_else(|| {
                self.boundary_property_map(schema, source.text).or_else(|| {
                    schema[..self.visible_width(schema)]
                        .iter()
                        .position(|(name, kind)| {
                            name.text == source.text
                                && (kind.is_scalar_like() || *kind == GraphSetColumnType::Any)
                        })
                })
            })
        } else {
            None
        };
        if columns.is_none() && carried.is_none() && resolve.is_none() {
            return Err(error(source.at, GraphPatternTextErrorKind::UnknownVariable).into());
        }
        // A WHERE operand can carry a read-row map while its scalar leaves
        // still use the predicate's resolver. Write selectors use staged data.
        let resolve_source = resolve.is_some() && carried.is_none();
        self.punct(b'{', "{")?;
        let mut entries: Vec<(Box<str>, ReadValueTemplate)> = Vec::new();
        let mut all = false;
        if !self.take(b'}')? {
            loop {
                self.capacity(
                    entries.len(),
                    crate::MAX_GRAPH_INTEGER_INSTRUCTIONS,
                    crate::algebra::PatternLimitDimension::Columns,
                )?;
                let entry = if self.take(b'.')? {
                    if self.take(b'*')? {
                        all = true;
                        if self.take(b'}')? {
                            break;
                        }
                        self.punct(b',', ", or }")?;
                        continue;
                    }
                    let key = self.schema_name()?;
                    let value = if let Some(columns) = columns.as_deref_mut() {
                        ReadValueTemplate::Column(self.mutation_projection(
                            columns,
                            source,
                            Some(key),
                        )?)
                    } else if let Some(resolve) = resolve.as_mut().filter(|_| resolve_source) {
                        ReadValueTemplate::Column(resolve.map_input(
                            self,
                            source,
                            ReturnMapInput::Property(key),
                        )?)
                    } else {
                        self.map_get(
                            ReadValueTemplate::Column(carried.expect("carried map source checked")),
                            key.text,
                        )
                    };
                    (key.text.into(), value)
                } else {
                    let key = self.schema_name()?;
                    if self.take(b':')? {
                        let value = self.read_recursive_value(
                            columns.as_deref_mut(),
                            schema,
                            resolve,
                            depth + 1,
                        )?;
                        (key.text.into(), value)
                    } else if let Some(index) = schema[..self.visible_width(schema)]
                        .iter()
                        .position(|(name, _)| name.text == key.text)
                    {
                        (key.text.into(), ReadValueTemplate::Column(index))
                    } else if let Some(resolve) = resolve.as_mut() {
                        let column = resolve.map_input(self, key, ReturnMapInput::Identity)?;
                        (key.text.into(), ReadValueTemplate::Column(column))
                    } else if columns.is_some()
                        && (self
                            .syntax
                            .variables
                            .iter()
                            .any(|name| name.text == key.text)
                            || self.syntax.visible_edge(key.text).is_some())
                    {
                        let column = self.mutation_projection(
                            columns.as_deref_mut().expect("graph columns checked"),
                            key,
                            None,
                        )?;
                        (key.text.into(), ReadValueTemplate::Column(column))
                    } else {
                        return Err(
                            error(key.at, GraphPatternTextErrorKind::UnknownVariable).into()
                        );
                    }
                };
                entries.push(entry);
                if self.take(b'}')? {
                    break;
                }
                self.punct(b',', ", or }")?;
            }
        }
        entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        if entries.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(GraphSetTextError {
                offset: at,
                kind: GraphSetTextErrorKind::Expected("unique keys in a map projection"),
            });
        }
        let (keys, values): (Vec<_>, Vec<_>) = entries.into_iter().unzip();
        if all {
            let base = match (columns.as_deref_mut(), native) {
                (Some(columns), _) => {
                    ReadValueTemplate::Column(self.property_map_projection(columns, source)?)
                }
                (None, _) if resolve_source => resolve
                    .as_mut()
                    .expect("resolver checked")
                    .map_properties(self, source)?,
                (None, Some(column)) => ReadValueTemplate::ElementMetadata {
                    kind: crate::GraphElementMetadata::Properties,
                    value: Box::new(ReadValueTemplate::Column(column)),
                    catalog: self.syntax.element_catalog.request(),
                },
                (None, None) => {
                    ReadValueTemplate::Column(carried.expect("carried map source checked"))
                }
            };
            return Ok(ReadValueTemplate::MapOverlay {
                base: Box::new(base),
                keys: keys.into_boxed_slice(),
                values,
            });
        }
        let guard = match (columns, native) {
            (Some(columns), _) => {
                ReadValueTemplate::Column(self.mutation_projection(columns, source, None)?)
            }
            (None, _) if resolve_source => {
                ReadValueTemplate::Column(resolve.as_mut().expect("resolver checked").map_input(
                    self,
                    source,
                    ReturnMapInput::Guard,
                )?)
            }
            (None, Some(column)) => ReadValueTemplate::Column(column),
            (None, None) => ReadValueTemplate::MapOverlay {
                base: Box::new(ReadValueTemplate::Column(
                    carried.expect("carried map source checked"),
                )),
                keys: Box::new([]),
                values: Vec::new(),
            },
        };
        Ok(ReadValueTemplate::MapLiteral {
            keys: keys.into_boxed_slice(),
            values,
            guard: Some(Box::new(guard)),
        })
    }

    pub(super) fn read_graph_value(
        &mut self,
        inputs: &mut Vec<Projection<'a>>,
        depth: usize,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        self.read_recursive_value(Some(inputs), &[], &mut None, depth)
    }

    pub(in crate::graph_text) fn read_row_value(
        &mut self,
        schema: &[(Name<'a>, GraphSetColumnType)],
        depth: usize,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        self.read_recursive_value(None, schema, &mut None, depth)
    }

    /// Resolve grouped keys and aggregate calls as column leaves while using
    /// the same scalar precedence, parameters and list grammar as ordinary rows.
    /// A read scope sees committed values, so `.key` after a resolved leaf
    /// reads that element's or map's entry (`WITH n WITH n WHERE n.p = 2`).
    pub(in crate::graph_text) fn read_resolved_value(
        &mut self,
        resolve: &mut dyn FnMut(&mut Parser<'a>) -> Result<Option<usize>, GraphPatternTextError>,
        depth: usize,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        self.read_resolved_row_operand(&[], resolve, depth)
    }

    fn read_resolved_row_operand(
        &mut self,
        schema: &[(Name<'a>, GraphSetColumnType)],
        resolve: &mut dyn FnMut(&mut Parser<'a>) -> Result<Option<usize>, GraphPatternTextError>,
        depth: usize,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        let entries = core::mem::replace(&mut self.resolved_entries, true);
        let value = self.read_recursive_value(
            None,
            schema,
            &mut Some(ValueResolver::Columns(resolve)),
            depth,
        );
        self.resolved_entries = entries;
        value
    }

    /// As [`Self::read_resolved_value`] for a whole RETURN or WITH item:
    /// comparisons, IS [NOT] NULL and Boolean connectors are part of it.
    pub(in crate::graph_text) fn read_resolved_item(
        &mut self,
        resolve: &mut dyn FnMut(&mut Parser<'a>) -> Result<Option<usize>, GraphPatternTextError>,
        depth: usize,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        let entries = core::mem::replace(&mut self.resolved_entries, true);
        let value =
            self.read_recursive_value(None, &[], &mut Some(ValueResolver::Items(resolve)), depth);
        self.resolved_entries = entries;
        value
    }

    /// A private leaf registry supplies types by its own slot indices. Named
    /// input columns remain a separate lexical scope, so COLLECT(item)'s first
    /// private leaf cannot inherit the vertex type of input column zero.
    #[allow(clippy::type_complexity)]
    pub(super) fn read_typed_resolved_value(
        &mut self,
        resolve: &mut dyn FnMut(
            &mut Parser<'a>,
        ) -> Result<
            Option<(usize, GraphSetColumnType)>,
            GraphPatternTextError,
        >,
        depth: usize,
        whole: bool,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        let previous = self.resolved_leaf_types.replace(Vec::new());
        let mut leaf = |parser: &mut Parser<'a>| {
            let Some((column, kind)) = resolve(parser)? else {
                return Ok(None);
            };
            parser.capacity(
                column,
                crate::MAX_GRAPH_INTEGER_INSTRUCTIONS,
                crate::algebra::PatternLimitDimension::Columns,
            )?;
            let types = parser
                .resolved_leaf_types
                .as_mut()
                .expect("private resolver owns its leaf type scope");
            if types.len() <= column {
                types.resize(column + 1, GraphSetColumnType::Any);
            }
            types[column] = kind;
            Ok(Some(column))
        };
        let value = if whole {
            self.read_resolved_item(&mut leaf, depth)
        } else {
            self.read_resolved_value(&mut leaf, depth)
        };
        self.resolved_leaf_types = previous;
        value
    }

    /// A continuation's WITH/RETURN reads the typed incoming prefix and this
    /// MATCH part's elements through one resolver (fgdb-hj2nw). Give expression
    /// routing those same domains, while the resolver remains the sole owner
    /// of actual column positions and name admission. Restore the scope even
    /// when parsing refuses; later row stages cannot inherit graph names.
    pub(in crate::graph_text::scoped::mutation::return_projection) fn read_multipart_item(
        &mut self,
        incoming: &[(Name<'a>, GraphSetColumnType)],
        resolve: &mut dyn FnMut(&mut Parser<'a>) -> Result<Option<usize>, GraphPatternTextError>,
        depth: usize,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        let row = self.resolved_row.replace(incoming.to_vec());
        let graph = core::mem::replace(&mut self.resolved_graph, true);
        let value = self.read_resolved_item(resolve, depth);
        self.resolved_graph = graph;
        self.resolved_row = row;
        value
    }

    pub(super) fn read_write_value(
        &mut self,
        leaves: &mut impl ReturnLeaves<'a>,
        depth: usize,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        self.read_recursive_value(None, &[], &mut Some(ValueResolver::Write(leaves)), depth)
    }

    fn read_recursive_value(
        &mut self,
        inputs: Option<&mut Vec<Projection<'a>>>,
        schema: &[(Name<'a>, GraphSetColumnType)],
        resolve: &mut Option<ValueResolver<'_, 'a>>,
        depth: usize,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        self.read_value_inner(inputs, schema, resolve, depth, true)
    }

    /// Preserve only identity projections. A computed expression, list member,
    /// graph field or aggregate does not impose its result type on a parameter
    /// inside it. Binding offsets keep same-spelled aliases in distinct scopes
    /// independent, and WITH * preserves the original binding unchanged.
    pub(in crate::graph_text) fn record_parameter_alias(
        &mut self,
        alias: Name<'a>,
        value: &ReadValueTemplate,
        schema: &[(Name<'a>, GraphSetColumnType)],
    ) {
        let parameter = match value {
            ReadValueTemplate::Parameter { index, .. } => self
                .syntax
                .parameters
                .get(*index)
                .map(|spec| spec.name.clone()),
            ReadValueTemplate::Column(column) => schema
                .get(*column)
                .and_then(|(name, _)| self.parameter_aliases.get(&name.at))
                .cloned(),
            _ => None,
        };
        if let Some(parameter) = parameter {
            self.parameter_aliases.insert(alias.at, parameter);
        }
    }

    /// The actual visible binding, with local element names taking precedence.
    fn parameter_alias(&self, schema: &[(Name<'a>, GraphSetColumnType)]) -> Option<&str> {
        let TokenKind::Word(word) = self.current.kind else {
            return None;
        };
        if self.elements.contains(&word) {
            return None;
        }
        let schema = if schema.is_empty() {
            self.resolved_row.as_deref().unwrap_or(schema)
        } else {
            schema
        };
        schema
            .iter()
            .find(|(name, _)| name.text == word)
            .and_then(|(name, _)| self.parameter_aliases.get(&name.at))
            .map(String::as_str)
    }

    /// A collection-only use of an actual row binding constrains its bare
    /// parameter origin. Explicit declarations keep their existing binding and
    /// NULL semantics. Inferred contracts must agree at every use: dynamic value
    /// operators cannot reject every incompatible domain during preparation.
    fn infer_parameter_alias(
        &mut self,
        kind: GqlParameterType,
        schema: &[(Name<'a>, GraphSetColumnType)],
    ) -> Result<(), GraphPatternTextError> {
        let Some(parameter) = self.parameter_alias(schema) else {
            return Ok(());
        };
        self.check_inferred_collection_parameter(parameter, kind, self.current.at)?;
        if self.parameter_types.contains_key(parameter) {
            return Ok(());
        }
        if let Some(inference) = &self.parameter_inference {
            inference
                .borrow_mut()
                .entry(parameter.to_owned())
                .or_insert(kind);
            // The owner observes the new monotone constraint and reparses;
            // this provisional type error never escapes as a final verdict.
            return Err(error(
                self.current.at,
                GraphPatternTextErrorKind::ConflictingParameterTypes,
            ));
        }
        Ok(())
    }

    /// A discovered structural contract must agree at every later use, even
    /// when a value operator accepts a dynamic column during type admission.
    /// Explicit declarations are not discovery constraints: their nullable
    /// scalar domains retain the ordinary value grammar and evaluator.
    fn check_inferred_collection_parameter(
        &self,
        name: &str,
        required: GqlParameterType,
        at: usize,
    ) -> Result<(), GraphPatternTextError> {
        if self.inherited_parameter_names.contains(name) {
            self.check_declared_parameter(name, required, at)?;
        }
        if self.parameter_inference.as_ref().is_some_and(|inference| {
            inference
                .borrow()
                .get(name)
                .is_some_and(|previous| *previous != required)
        }) {
            return Err(error(
                at,
                GraphPatternTextErrorKind::ConflictingParameterTypes,
            ));
        }
        Ok(())
    }

    /// A bare argument in a collection-only position has a structural type.
    /// Keep explicit declarations, including nullable scalar arguments, and
    /// let the shared parameter table reject incompatible earlier uses.
    /// Postfix reads and composed expressions do not constrain their base:
    /// a list source such as $map.items or $value + [1] is not a bare list.
    fn infer_collection_parameter(
        &mut self,
        kind: GqlParameterType,
        schema: &[(Name<'a>, GraphSetColumnType)],
    ) -> Result<(), GraphPatternTextError> {
        let next = self.lexer.clone().next()?.kind;
        if matches!(next, TokenKind::Punct(b')' | b']' | b'|'))
            || matches!(next, TokenKind::Word(word)
                if word.eq_ignore_ascii_case("WHERE") || word.eq_ignore_ascii_case("AS"))
        {
            if let TokenKind::Parameter(name) = self.current.kind {
                self.check_inferred_collection_parameter(name, kind, self.current.at)?;
                if !self.parameter_types.contains_key(name)
                    && let Some(inference) = &self.parameter_inference
                {
                    inference
                        .borrow_mut()
                        .entry(name.to_owned())
                        .or_insert(kind);
                }
                self.parameter_types.entry(name.to_owned()).or_insert(kind);
            } else {
                self.infer_parameter_alias(kind, schema)?;
            }
        }
        Ok(())
    }

    /// The composite value a scalar expression reads through a let slot
    /// (fgdb-o5o9t). It never hands its own head back to the scalar compiler.
    pub(super) fn read_composite_operand(
        &mut self,
        inputs: Option<&mut Vec<Projection<'a>>>,
        schema: &[(Name<'a>, GraphSetColumnType)],
        depth: usize,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        self.read_value_inner(inputs, schema, &mut None, depth, false)
    }

    /// A named subscript in a resolved WHERE or aggregate scope retains the
    /// caller's leaf resolver while the ordinary reader applies its postfix.
    pub(super) fn read_resolved_composite_operand(
        &mut self,
        resolve: &mut dyn FnMut(&mut Parser<'a>) -> Result<Option<usize>, GraphPatternTextError>,
        depth: usize,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        self.read_value_inner(
            None,
            &[],
            &mut Some(ValueResolver::Columns(resolve)),
            depth,
            false,
        )
    }

    /// A scalar expression in a graph or row scope: whole, or with `operand`
    /// one operand at the concatenation level (the list of an `IN`). Its
    /// composite operands wrap it as a Let.
    fn read_scalar_value(
        &mut self,
        inputs: Option<&mut Vec<Projection<'a>>>,
        schema: &[(Name<'a>, GraphSetColumnType)],
        at: usize,
        depth: usize,
        operand: bool,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        let base = core::mem::replace(&mut self.let_base, depth);
        let parsed = match (inputs, operand) {
            (Some(columns), false) => self.mutation_expression_with_lets(columns),
            (Some(columns), true) => self.mutation_operand_with_lets(columns),
            (None, false) => self.row_expression_with_lets(schema),
            (None, true) => self.row_operand_with_lets(schema),
        };
        self.let_base = base;
        let (operand, slots) = parsed.map_err(expression_error)?;
        self.scalar_let_value(operand, slots, at)
    }

    /// A scalar expression over a resolved scope's leaves: the whole value,
    /// or, for an operand-only resolver, one concatenation-level operand.
    /// Its composite operands read through the same leaves.
    fn resolved_scalar_value(
        &mut self,
        resolve: &mut ValueResolver<'_, 'a>,
        depth: usize,
        at: usize,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        let base = core::mem::replace(&mut self.let_base, depth);
        let write = self.write_leaves;
        let entries = self.resolved_entries;
        self.write_leaves |= matches!(resolve, ValueResolver::Write(_));
        let whole = resolve.whole();
        let mut leaf = |parser: &mut Parser<'a>| {
            let column = resolve.leaf(parser)?;
            if let ValueResolver::Write(leaves) = resolve {
                // The scalar compiler asks this resolver before consuming a
                // postfix. Admit only this exact private RETURN slot's entry;
                // it is not an incoming row or an ambient graph binding.
                parser.resolved_entries = match (column, parser.current.kind) {
                    (Some(column), TokenKind::Punct(b'.')) => {
                        match parser.lexer.clone().next()?.kind {
                            TokenKind::Word(key) | TokenKind::DelimitedKeyword(key) => {
                                let types = leaves.types();
                                map_capable(
                                    &ReadValueTemplate::Column(column),
                                    key,
                                    &|at| types.get(at).copied(),
                                    &parser.syntax.parameters,
                                )
                            }
                            _ => false,
                        }
                    }
                    _ => false,
                };
            }
            Ok(column)
        };
        let parsed = if whole {
            self.resolved_predicate_with_lets(&mut leaf)
        } else {
            self.resolved_expression(&mut leaf)
        };
        self.resolved_entries = entries;
        self.write_leaves = write;
        self.let_base = base;
        let (operand, slots) = parsed.map_err(expression_error)?;
        self.scalar_let_value(operand, slots, at)
    }

    /// A parsed scalar operand and the let slots its composites took, as one
    /// value: the body inside a Let when there are slots.
    pub(super) fn scalar_let_value(
        &mut self,
        operand: Operand,
        slots: Vec<ReadValueTemplate>,
        at: usize,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        let body = self.read_value_template(operand, at)?;
        Ok(let_value(slots, body))
    }

    /// The temporal function called here (fgdb-txbg9), in any case: a
    /// constructor `date(`, `localtime(`, `time(`, `localdatetime(` or
    /// `datetime(`, or a dotted call such as `date.truncate(` or
    /// `datetime.fromepoch(`, which is reported with `true`.
    fn temporal_call(
        &self,
    ) -> Result<Option<(crate::GraphTemporalFunction, bool)>, GraphPatternTextError> {
        let TokenKind::Word(word) = self.current.kind else {
            return Ok(None);
        };
        let mut lexer = self.lexer.clone();
        match lexer.next()?.kind {
            TokenKind::Punct(b'(') => {
                Ok(crate::GraphTemporalFunction::named(word).map(|function| (function, false)))
            }
            TokenKind::Punct(b'.') => {
                let TokenKind::Word(operation) = lexer.next()?.kind else {
                    return Ok(None);
                };
                if !matches!(lexer.next()?.kind, TokenKind::Punct(b'(')) {
                    return Ok(None);
                }
                Ok(crate::GraphTemporalFunction::dotted(word, operation)
                    .map(|function| (function, true)))
            }
            _ => Ok(None),
        }
    }

    /// Whether a composite value starts here that a scalar expression reads
    /// through a let slot (fgdb-o5o9t): a list comprehension or quantifier,
    /// head/last/tail/range/reduce, keys(), a temporal constructor, or size()
    /// of a list literal, a parameter or a name. The scalar SIZE keeps a
    /// property read and every literal.
    pub(super) fn starts_let_operand(&self) -> Result<bool, GraphPatternTextError> {
        self.starts_let_operand_in(Route::NONE)
    }

    fn starts_let_operand_in(&self, route: Route<'_, 'a>) -> Result<bool, GraphPatternTextError> {
        // A pattern count (`COUNT { ... }`) is the size of a list the value
        // reader gathers, or already gathered into a hidden column
        // (hoist_comprehension).
        if self.at_hoisted_comprehension() || self.starts_pattern_count()? {
            return Ok(true);
        }
        let mut lexer = self.lexer.clone();
        if self.is_punct(b'[') {
            return Ok(matches!(lexer.next()?.kind, TokenKind::Word(_))
                && matches!(lexer.next()?.kind,
                    TokenKind::Word(word) if word.eq_ignore_ascii_case("IN")));
        }
        if self.list_quantifier()?.is_some()
            || self.list_function()?.is_some()
            || self.value_function()?.is_some()
            || self.endpoint_call()?.is_some()
            || self.random_call()?
            || self.timestamp_call()?
        {
            return Ok(true);
        }
        // A temporal value (fgdb-txbg9) is compared, converted and read in a
        // slot.
        if self.temporal_call()?.is_some() {
            return Ok(true);
        }
        // Coalesce can produce a composite operand from a literal, a bound
        // element, or a typed row value, even inside scalar arithmetic.
        if self.composite_coalesce(route)? {
            return Ok(true);
        }
        let call = matches!(lexer.next()?.kind, TokenKind::Punct(b'('));
        if !call || !(self.is_word("KEYS") || self.is_word("PROPERTIES") || self.is_word("SIZE")) {
            return Ok(false);
        }
        if self.is_word("KEYS") || self.is_word("PROPERTIES") {
            return Ok(true);
        }
        // A literal keeps the scalar SIZE too, with its preparation-time
        // refusal of a non-text literal. A property may hold a stored List
        // (fgdb-k3nub), so `size(n.tags) + 1` reads it in the value language,
        // whose Size counts a text's characters as the scalar SIZE does.
        let argument = lexer.next()?;
        Ok(match argument.kind {
            TokenKind::Word(word) => !["TRUE", "FALSE", "NULL"]
                .iter()
                .any(|literal| word.eq_ignore_ascii_case(literal)),
            TokenKind::Punct(b'[') | TokenKind::Parameter(_) => true,
            _ => false,
        })
    }

    /// These numeric aggregates apply a value function to a hidden Collect.
    /// A resolved scalar expression may read that function through one let
    /// slot; the graph/row scalar grammar does not acquire aggregate calls.
    pub(super) fn collected_aggregate_call(&self) -> Result<bool, GraphPatternTextError> {
        collected_aggregate_at(self.current, &self.lexer)
    }

    pub(super) fn aggregate_postfix_operand(&self) -> Result<bool, GraphPatternTextError> {
        aggregate_postfix_at(self.current, &self.lexer)
    }

    /// Whether the value here is a let operand, or size(), followed by a
    /// scalar operator, as in `none(...) = all(...)` or `size(l) > 0`
    /// (fgdb-o5o9t). The lookahead skips the value and its postfix reads on
    /// a cloned lexer, so nothing is consumed or registered.
    fn composite_operand_continues(&self) -> Result<bool, GraphPatternTextError> {
        if self.starts_composite_comparison()? {
            return Ok(true);
        }
        // A list literal in a `+` or `-` chain (fgdb-c4i0d).
        if self.is_punct(b'[') {
            let mut lexer = self.lexer.clone();
            skip_group(&mut lexer)?;
            if matches!(
                after_postfix(&mut lexer)?.kind,
                TokenKind::Punct(b'+' | b'-')
            ) {
                return Ok(true);
            }
        }
        // A named value's subscript reads through the same let slot as an
        // element subscript: `items[0] + 1` must not leave `+ 1` unread.
        let subscript = self.named_subscript_follows()?;
        let parenthesized = self.parenthesized_postfix_value()?;
        let entry = self.call_element_reads && self.property_dot_follows()?;
        let size = self.is_word("SIZE")
            && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'('));
        let metadata = (self.is_word("LABELS") || self.is_word("TYPE"))
            && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'('));
        // A coalesce over a row element's field takes the branch-local value
        // route when it is the whole value (6fa695829). Followed by a scalar
        // operator it is that operator's operand, as in `1 + coalesce(n.p,
        // 0)`: `coalesce(n.p, 0) + 1` must not leave `+ 1` unread.
        let coalesce = self.is_word("COALESCE")
            && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'('));
        if !subscript
            && !parenthesized
            && !entry
            && !size
            && !metadata
            && !coalesce
            && !self.starts_let_operand()?
            && !self.collected_aggregate_call()?
            && !self.aggregate_postfix_operand()?
        {
            return Ok(false);
        }
        let mut lexer = self.lexer.clone();
        let hoisted_end = self.hoisted_value_end();
        if let Some(end) = hoisted_end {
            // The planner has already parsed the complete conditional or
            // collection. Its next token starts the ordinary value postfix.
            lexer.at = end;
        } else if !entry && !parenthesized && !self.is_punct(b'[') {
            lexer.next()?;
            // A dotted temporal call: step over `.name` to its `(`.
            if matches!(self.temporal_call()?, Some((_, true))) {
                lexer.next()?;
                lexer.next()?;
            }
        }
        if hoisted_end.is_none() && !entry {
            skip_group(&mut lexer)?;
        }
        Ok(match after_postfix(&mut lexer)?.kind {
            TokenKind::Punct(byte) => b"=<>!+-*/%^".contains(&byte),
            TokenKind::Word(word) if word.eq_ignore_ascii_case("NOT") => matches!(
                lexer.next()?.kind,
                TokenKind::Word(word) if word.eq_ignore_ascii_case("IN")
            ),
            TokenKind::Word(word) => ["AND", "OR", "XOR", "IS", "IN", "STARTS", "ENDS", "CONTAINS"]
                .iter()
                .any(|operator| word.eq_ignore_ascii_case(operator)),
            _ => false,
        })
    }

    /// Whether a list or map literal starts here and, after its postfix
    /// reads, is compared with `=`, `<>`, `!=` or IN, as in `[1, 2] = [1]`
    /// or `{k: 1} <> {}` (fgdb-9cawv), or a list literal with `<`, `<=`, `>`
    /// or `>=`, as in `[1, 0] >= [1]`. The scalar compiler reads such a
    /// comparison whole in the value language; it never compares composites.
    pub(super) fn starts_composite_comparison(&self) -> Result<bool, GraphPatternTextError> {
        if self.comparison_right_at == self.current.at {
            return self.starts_composite_membership(None);
        }
        // Element metadata produces ordinary lists/maps. Compare the
        // complete value rather than coercing labels()/keys()/properties()
        // into a scalar let reference.
        let metadata = (self.is_word("LABELS")
            || self.is_word("KEYS")
            || self.is_word("PROPERTIES")
            || self.is_word("STARTNODE")
            || self.is_word("ENDNODE"))
            && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'('));
        let hoisted_end = self.hoisted_value_end();
        if metadata || hoisted_end.is_some() {
            let mut lexer = self.lexer.clone();
            if let Some(end) = hoisted_end {
                lexer.at = end;
            } else {
                lexer.next()?;
                skip_group(&mut lexer)?;
            }
            return Ok(match after_postfix(&mut lexer)?.kind {
                TokenKind::Punct(b'=') => !matches!(lexer.next()?.kind, TokenKind::Punct(b'~')),
                TokenKind::Punct(b'<' | b'>') => true,
                TokenKind::Punct(b'!') => matches!(lexer.next()?.kind, TokenKind::Punct(b'=')),
                kind => membership_keyword(kind, &lexer)?,
            });
        }
        // A list- or map-typed parameter compared whole (`$rows = [1]`), as
        // its literal is and as `[1] = $rows` already was. `$rows[0]` and
        // `$map.key` keep their element and entry reads.
        if let TokenKind::Parameter(name) = self.current.kind {
            if !matches!(
                self.parameter_types.get(name),
                Some(crate::GqlParameterType::List | crate::GqlParameterType::Map)
            ) {
                return Ok(false);
            }
            let mut lexer = self.lexer.clone();
            return Ok(match lexer.next()?.kind {
                TokenKind::Punct(b'=') => !matches!(lexer.next()?.kind, TokenKind::Punct(b'~')),
                TokenKind::Punct(b'<' | b'>') => true,
                TokenKind::Punct(b'!') => matches!(lexer.next()?.kind, TokenKind::Punct(b'=')),
                kind => membership_keyword(kind, &lexer)?,
            });
        }
        let list = self.is_punct(b'[');
        if !(self.is_punct(b'{') || (list && !self.starts_let_operand()?)) {
            return Ok(false);
        }
        let mut lexer = self.lexer.clone();
        skip_group(&mut lexer)?;
        Ok(match after_postfix(&mut lexer)?.kind {
            TokenKind::Punct(b'=') => !matches!(lexer.next()?.kind, TokenKind::Punct(b'~')),
            TokenKind::Punct(b'<') => list || matches!(lexer.next()?.kind, TokenKind::Punct(b'>')),
            TokenKind::Punct(b'>') => list,
            TokenKind::Punct(b'!') => matches!(lexer.next()?.kind, TokenKind::Punct(b'=')),
            kind => membership_keyword(kind, &lexer)?,
        })
    }

    fn hoisted_value_end(&self) -> Option<usize> {
        self.comprehension_reads
            .as_ref()?
            .1
            .iter()
            .find_map(|&(start, end, _)| (start == self.current.at).then_some(end))
    }

    /// Whether the chain starting here joins two or more operands with `+`
    /// or `-` and one of them is a list (list_operand_at), with nothing
    /// consumed: the lookahead steps over each product of the chain
    /// (fgdb-c4i0d). A lone list operand keeps its own reading.
    pub(super) fn list_chain_follows(
        &self,
        route: Route<'_, 'a>,
    ) -> Result<bool, GraphPatternTextError> {
        list_chain_at(self.current, &self.lexer, route)
    }

    /// The visible list-typed row column a bare name here reads, when no
    /// `.`, call or subscript follows it (fgdb-c4i0d). Compact path-node and
    /// relationship lists retain their typed storage but use the same value
    /// operations. A list sum or CASE reads the column directly: the scalar
    /// compiler cannot consume the list's complete value.
    pub(super) fn row_list_column(
        &self,
        row: Option<&[(Name<'a>, GraphSetColumnType)]>,
    ) -> Result<Option<usize>, GraphPatternTextError> {
        self.row_bare_column(row, |kind| {
            matches!(
                kind,
                GraphSetColumnType::List | GraphSetColumnType::Vertices | GraphSetColumnType::Edges
            )
        })
    }

    /// A bare dynamically typed (Any) row column.
    pub(super) fn row_any_column(
        &self,
        row: Option<&[(Name<'a>, GraphSetColumnType)]>,
    ) -> Result<Option<usize>, GraphPatternTextError> {
        self.row_bare_column(row, |kind| kind == GraphSetColumnType::Any)
    }

    /// A bare row column holding a graph element (element_column_at).
    pub(super) fn row_element_column(
        &self,
        row: Option<&[(Name<'a>, GraphSetColumnType)]>,
    ) -> Result<Option<usize>, GraphPatternTextError> {
        self.row_bare_column(row, is_element_column)
    }

    /// Whether `word` names a MATCH vertex, relationship or path that no
    /// local shadows: a graph scope's value reader reads it bare as the
    /// element itself.
    fn graph_element(&self, word: &str) -> bool {
        !self.elements.contains(&word)
            && (self.syntax.variables.iter().any(|name| name.text == word)
                || self.syntax.names_path(word)
                || self.syntax.visible_edge(word).is_some())
    }

    /// The visible row column named by the current word when no property
    /// read, call or subscript follows it and its type is accepted.
    pub(super) fn row_bare_column(
        &self,
        row: Option<&[(Name<'a>, GraphSetColumnType)]>,
        accepts: impl Fn(GraphSetColumnType) -> bool,
    ) -> Result<Option<usize>, GraphPatternTextError> {
        let (Some(schema), TokenKind::Word(word)) = (row, self.current.kind) else {
            return Ok(None);
        };
        if self.elements.contains(&word)
            || matches!(
                self.lexer.clone().next()?.kind,
                TokenKind::Punct(b'.' | b'(' | b'[')
            )
        {
            return Ok(None);
        }
        let visible = self.visible_width(schema);
        Ok(schema[..visible]
            .iter()
            .position(|(name, kind)| name.text == word && accepts(*kind)))
    }

    /// Whether a bare graph element is compared here with `=`, `<>` or `!=`
    /// against another bare element, ending the comparison: `a = b`, `r <>
    /// s`, `p = q` (TCK Comparison1 [14]). The scalar program holds no
    /// element, so the comparison is one value-language test read whole
    /// (composite_comparison): elements compare by identity and paths step
    /// by step (membership::equal). Both operands are bare elements, which
    /// the composite reader takes directly, never handing one back.
    pub(super) fn element_compared(
        &self,
        route: Route<'_, 'a>,
    ) -> Result<bool, GraphPatternTextError> {
        let element =
            |token: Token<'a>, lexer: &Lexer<'a>| -> Result<bool, GraphPatternTextError> {
                if matches!(token.kind, TokenKind::Word(word) if self.elements.contains(&word))
                    || matches!(lexer.clone().next()?.kind, TokenKind::Punct(b':'))
                {
                    return Ok(false);
                }
                element_column_at(token, lexer, route)
            };
        if !element(self.current, &self.lexer)? {
            return Ok(false);
        }
        let mut lexer = self.lexer.clone();
        let follows = match lexer.next()?.kind {
            TokenKind::Punct(b'=') => true,
            TokenKind::Punct(b'<') => matches!(lexer.next()?.kind, TokenKind::Punct(b'>')),
            TokenKind::Punct(b'!') => matches!(lexer.next()?.kind, TokenKind::Punct(b'=')),
            _ => false,
        };
        if !follows {
            return Ok(false);
        }
        let right = lexer.next()?;
        Ok(element(right, &lexer)? && !tighter_than_comparison(&mut lexer)?)
    }

    /// Whole-value equality involving an endpoint call or a bare
    /// open/element value and a named subscript, in either order. These
    /// expressions may yield graph identities, which scalar comparisons
    /// cannot load. This is lexical routing only: the value parser validates
    /// the complete operands and indexes.
    fn indexed_element_compared_at(
        &self,
        first: Token<'a>,
        lexer: &Lexer<'a>,
        route: Route<'_, 'a>,
    ) -> Result<bool, GraphPatternTextError> {
        // Leave the lexer immediately after each admitted operand. The
        // flags distinguish indexed and endpoint values from bare elements;
        // scalar-only comparisons keep their existing compiler.
        let operand = |token: Token<'a>,
                       lexer: &mut Lexer<'a>|
         -> Result<Option<(bool, bool)>, GraphPatternTextError> {
            let TokenKind::Word(word) = token.kind else {
                return Ok(None);
            };
            if (word.eq_ignore_ascii_case("STARTNODE") || word.eq_ignore_ascii_case("ENDNODE"))
                && matches!(lexer.clone().next()?.kind, TokenKind::Punct(b'('))
            {
                lexer.next()?;
                skip_group(lexer)?;
                return Ok(Some((false, true)));
            }
            let local = self.elements.contains(&word);
            let kind = route.row.and_then(|schema| {
                schema[..self.visible_width(schema)]
                    .iter()
                    .find(|(name, _)| name.text == word)
                    .map(|(_, kind)| *kind)
            });
            if matches!(lexer.clone().next()?.kind, TokenKind::Punct(b'[')) {
                if !local
                    && !matches!(
                        kind,
                        Some(
                            GraphSetColumnType::Any
                                | GraphSetColumnType::List
                                | GraphSetColumnType::Vertices
                                | GraphSetColumnType::Edges
                        )
                    )
                {
                    return Ok(None);
                }
                while matches!(lexer.clone().next()?.kind, TokenKind::Punct(b'[')) {
                    lexer.next()?;
                    skip_group(lexer)?;
                }
                return Ok(Some((true, false)));
            }
            if matches!(
                lexer.clone().next()?.kind,
                TokenKind::Punct(b'(' | b'.' | b':')
            ) {
                return Ok(None);
            }
            let bare = local
                || kind
                    .is_some_and(|kind| kind == GraphSetColumnType::Any || is_element_column(kind))
                || (kind.is_none() && route.graph.is_some_and(|parser| parser.graph_element(word)))
                // Native write leaves own created names outside the incoming
                // row. The actual resolver validates their scope and domain;
                // lexical routing must still let them compare with endpoints.
                || (kind.is_none()
                    && self.write_leaves
                    && !["TRUE", "FALSE", "NULL"]
                        .iter()
                        .any(|literal| word.eq_ignore_ascii_case(literal)));
            Ok(bare.then_some((false, false)))
        };
        let mut lexer = lexer.clone();
        let Some((left_indexed, left_endpoint)) = operand(first, &mut lexer)? else {
            return Ok(false);
        };
        let equality = match lexer.next()?.kind {
            TokenKind::Punct(b'=') => true,
            TokenKind::Punct(b'<') => matches!(lexer.next()?.kind, TokenKind::Punct(b'>')),
            TokenKind::Punct(b'!') => matches!(lexer.next()?.kind, TokenKind::Punct(b'=')),
            _ => false,
        };
        if !equality {
            return Ok(false);
        }
        let right = lexer.next()?;
        let Some((right_indexed, right_endpoint)) = operand(right, &mut lexer)? else {
            return Ok(false);
        };
        let after = lexer.clone().next()?;
        if (left_indexed == right_indexed && !left_endpoint && !right_endpoint)
            || matches!(after.kind, TokenKind::Punct(b'(' | b'.' | b':' | b'['))
            || matches!(after.kind, TokenKind::Word(word) if word.eq_ignore_ascii_case("NOT"))
        {
            return Ok(false);
        }
        Ok(!tighter_than_comparison(&mut lexer)?)
    }

    /// Whether an open (Any) row column or bare comprehension local is compared
    /// with another bare value, literal or parameter using `=`, `<>` or `!=`.
    /// An open value may hold a graph identity, list or map even when the other
    /// operand is scalar, so equality must use the value language (fgdb-hj2nw).
    /// A list-local
    /// predicate's correlated Apply binds `p` of `[p IN posts WHERE NOT p =
    /// person AND (p)-->()]` as such a column (68812ac2), and it may hold an
    /// element the scalar program cannot read, so the comparison is the
    /// value language's. This is no WITH element filter, so it routes in a
    /// resolved scope too. Nothing is consumed.
    pub(super) fn open_element_compared(
        &self,
        route: Route<'_, 'a>,
    ) -> Result<bool, GraphPatternTextError> {
        if self.indexed_element_compared_at(self.current, &self.lexer, route)? {
            return Ok(true);
        }
        // Leave the lookahead immediately after one complete operand. Name
        // resolution still belongs to the ordinary reader; locals shadow rows.
        let operand = |token: Token<'a>,
                       lexer: &mut Lexer<'a>|
         -> Result<Option<bool>, GraphPatternTextError> {
            let kind = if let TokenKind::Word(word) = token.kind {
                if self.elements.contains(&word) {
                    // Locals have the full value domain too. In particular,
                    // two nested locals can both hold graph identities. Their
                    // names shadow every row column, regardless of its type.
                    Some(GraphSetColumnType::Any)
                } else {
                    route.row.and_then(|schema| {
                        schema[..self.visible_width(schema)]
                            .iter()
                            .find(|(name, _)| name.text == word)
                            .map(|(_, kind)| *kind)
                    })
                }
            } else {
                None
            };
            if kind.is_none() {
                let Some(consumed) = Self::scalar_atom_tokens_at(token, lexer)? else {
                    return Ok(None);
                };
                for _ in 1..consumed {
                    lexer.next()?;
                }
            }
            if matches!(
                lexer.clone().next()?.kind,
                TokenKind::Punct(b'(' | b'.' | b'[' | b':')
            ) {
                return Ok(None);
            }
            Ok(Some(kind == Some(GraphSetColumnType::Any)))
        };
        let mut lexer = self.lexer.clone();
        let Some(left_open) = operand(self.current, &mut lexer)? else {
            return Ok(false);
        };
        let follows = match lexer.next()?.kind {
            TokenKind::Punct(b'=') => true,
            TokenKind::Punct(b'<') => matches!(lexer.next()?.kind, TokenKind::Punct(b'>')),
            TokenKind::Punct(b'!') => matches!(lexer.next()?.kind, TokenKind::Punct(b'=')),
            _ => false,
        };
        if !follows {
            return Ok(false);
        }
        let right = lexer.next()?;
        let Some(right_open) = operand(right, &mut lexer)? else {
            return Ok(false);
        };
        Ok((left_open || right_open) && !tighter_than_comparison(&mut lexer)?)
    }

    /// Whether a bare list-comprehension element (fgdb-20foe) and a bare
    /// graph element or element-typed row column are compared here with `=`,
    /// `<>` or `!=`, in either order: `[p IN posts WHERE NOT p = person]`
    /// (LDBC SNB IC10). The local may hold a vertex, which the scalar program
    /// cannot read, so the comparison is the value language's, as two
    /// elements' is (element_compared). Nothing is consumed.
    pub(super) fn local_element_compared(
        &self,
        route: Route<'_, 'a>,
    ) -> Result<bool, GraphPatternTextError> {
        let local = |token: Token<'a>, lexer: &Lexer<'a>| -> Result<bool, GraphPatternTextError> {
            Ok(
                matches!(token.kind, TokenKind::Word(word) if self.elements.contains(&word))
                    && !matches!(
                        lexer.clone().next()?.kind,
                        TokenKind::Punct(b'(' | b'.' | b'[' | b':')
                    ),
            )
        };
        let element =
            |token: Token<'a>, lexer: &Lexer<'a>| -> Result<bool, GraphPatternTextError> {
                if matches!(token.kind, TokenKind::Word(word) if self.elements.contains(&word))
                    || matches!(lexer.clone().next()?.kind, TokenKind::Punct(b':'))
                {
                    return Ok(false);
                }
                element_column_at(token, lexer, route)
            };
        let left_local = local(self.current, &self.lexer)?;
        if !left_local && !element(self.current, &self.lexer)? {
            return Ok(false);
        }
        let mut lexer = self.lexer.clone();
        let follows = match lexer.next()?.kind {
            TokenKind::Punct(b'=') => true,
            TokenKind::Punct(b'<') => matches!(lexer.next()?.kind, TokenKind::Punct(b'>')),
            TokenKind::Punct(b'!') => matches!(lexer.next()?.kind, TokenKind::Punct(b'=')),
            _ => false,
        };
        if !follows {
            return Ok(false);
        }
        let right = lexer.next()?;
        let other = if left_local {
            element(right, &lexer)?
        } else {
            local(right, &lexer)?
        };
        Ok(other && !tighter_than_comparison(&mut lexer)?)
    }

    /// Whether a list-typed row column (row_list_column) is compared here
    /// with `=`, `<>`, `!=`, `<`, `<=`, `>`, `>=` or IN, as in TCK
    /// WithOrderBy1 [45] `orderedX = range(0, n - 1)` (fgdb-9cawv): one
    /// comparison in the value language, as a list literal's is.
    pub(super) fn list_column_compared(
        &self,
        row: Option<&[(Name<'a>, GraphSetColumnType)]>,
    ) -> Result<bool, GraphPatternTextError> {
        if self.row_list_column(row)?.is_none() {
            return Ok(false);
        }
        let mut lexer = self.lexer.clone();
        Ok(match lexer.next()?.kind {
            TokenKind::Punct(b'=') => !matches!(lexer.next()?.kind, TokenKind::Punct(b'~')),
            TokenKind::Punct(b'<' | b'>') => true,
            TokenKind::Punct(b'!') => matches!(lexer.next()?.kind, TokenKind::Punct(b'=')),
            kind => membership_keyword(kind, &lexer)?,
        })
    }

    /// Whether a bare dynamically typed (Any) row column is ordered here,
    /// `<`, `<=`, `>` or `>=`. Its value may be a list, a map or a graph
    /// element, which openCypher orders against its own kind only and
    /// otherwise compares as NULL (membership::order), so the comparison
    /// reads both values whole (TCK Comparison2 [3]). Scalars compare as the
    /// scalar program compares them (evaluate_scalar_pair).
    pub(super) fn any_column_ordered(
        &self,
        row: Option<&[(Name<'a>, GraphSetColumnType)]>,
    ) -> Result<bool, GraphPatternTextError> {
        if self.row_any_column(row)?.is_none() {
            return Ok(false);
        }
        let mut lexer = self.lexer.clone();
        let first = lexer.next()?.kind;
        if !matches!(first, TokenKind::Punct(b'<' | b'>')) {
            return Ok(false);
        }
        let mut right = lexer.next()?;
        match right.kind {
            // `<>` is not an ordering.
            TokenKind::Punct(b'>') if matches!(first, TokenKind::Punct(b'<')) => return Ok(false),
            TokenKind::Punct(b'=') => right = lexer.next()?,
            _ => {}
        }
        // The right operand must end where the comparison does: a bare name,
        // or a list literal, that no tighter operator follows. Anything else
        // keeps the scalar program and its precedence
        // (tighter_than_comparison).
        match right.kind {
            TokenKind::Word(_) => {
                let mut after = lexer.clone();
                if matches!(after.next()?.kind, TokenKind::Punct(b'.' | b'(' | b'[')) {
                    return Ok(false);
                }
            }
            TokenKind::Punct(b'[') => skip_group(&mut lexer)?,
            _ => return Ok(false),
        }
        Ok(!tighter_than_comparison(&mut lexer)?)
    }

    /// Whether a list or map literal, a list- or map-typed parameter or a
    /// bare list-typed row column starts a membership here, `[1] IN l`. IN
    /// binds tighter than a comparison, so a comparison's right operand may
    /// begin with one, though never with a composite comparison of its own
    /// (starts_composite_comparison).
    pub(super) fn starts_composite_membership(
        &self,
        row: Option<&[(Name<'a>, GraphSetColumnType)]>,
    ) -> Result<bool, GraphPatternTextError> {
        let mut lexer = self.lexer.clone();
        let after = match self.current.kind {
            TokenKind::Parameter(name)
                if matches!(
                    self.parameter_types.get(name),
                    Some(crate::GqlParameterType::List | crate::GqlParameterType::Map)
                ) =>
            {
                lexer.next()?
            }
            TokenKind::Punct(b'{') => {
                skip_group(&mut lexer)?;
                after_postfix(&mut lexer)?
            }
            TokenKind::Punct(b'[') if !self.starts_let_operand()? => {
                skip_group(&mut lexer)?;
                after_postfix(&mut lexer)?
            }
            TokenKind::Word(_) if self.row_list_column(row)?.is_some() => lexer.next()?,
            _ => return Ok(false),
        };
        membership_keyword(after.kind, &lexer)
    }

    /// Whether a whole composite stands here as a comparison's right
    /// operand: a list or map literal, a list- or map-typed parameter or a
    /// bare list-typed row column, which no subscript, slice, entry read or
    /// call or operator binding tighter than a comparison follows
    /// (fgdb-bqri3). A following comparison ends this operand: the ordinary
    /// comparison tail reads it again as the next pair's left operand
    /// (fgdb-fc7cx). A list comprehension is a let operand of its own
    /// (starts_let_operand).
    pub(super) fn composite_right_operand(
        &self,
        row: Option<&[(Name<'a>, GraphSetColumnType)]>,
    ) -> Result<bool, GraphPatternTextError> {
        let mut lexer = self.lexer.clone();
        match self.current.kind {
            TokenKind::Punct(b'{') => skip_group(&mut lexer)?,
            TokenKind::Punct(b'[') if !self.starts_let_operand()? => skip_group(&mut lexer)?,
            TokenKind::Parameter(name)
                if matches!(
                    self.parameter_types.get(name),
                    Some(crate::GqlParameterType::List | crate::GqlParameterType::Map)
                ) => {}
            TokenKind::Word(_) if self.row_list_column(row)?.is_some() => {}
            _ => return Ok(false),
        }
        Ok(!matches!(
            lexer.clone().next()?.kind,
            TokenKind::Punct(b'[' | b'.' | b'(')
        ) && !tighter_than_comparison(&mut lexer)?)
    }

    /// Whether a list or map literal, a list- or map-typed parameter or a
    /// bare list-typed row column starts a null predicate here (`[1] IS NULL`,
    /// `{k:1} IS NOT NULL`). `IS [NOT] NULL` binds tighter than a comparison,
    /// so a comparison's right operand may begin with one (`x = [1] IS NULL =
    /// false`, fgdb-fc7cx).
    pub(super) fn starts_composite_null(
        &self,
        row: Option<&[(Name<'a>, GraphSetColumnType)]>,
    ) -> Result<bool, GraphPatternTextError> {
        let mut lexer = self.lexer.clone();
        let after = match self.current.kind {
            TokenKind::Parameter(name)
                if matches!(
                    self.parameter_types.get(name),
                    Some(crate::GqlParameterType::List | crate::GqlParameterType::Map)
                ) =>
            {
                after_postfix(&mut lexer)?
            }
            TokenKind::Punct(b'{') => {
                skip_group(&mut lexer)?;
                after_postfix(&mut lexer)?
            }
            TokenKind::Punct(b'[') if !self.starts_let_operand()? => {
                skip_group(&mut lexer)?;
                after_postfix(&mut lexer)?
            }
            // Compact path lists already have a presence-only row read in
            // element_null_operand, including after WITH and OPTIONAL MATCH.
            TokenKind::Word(_)
                if self
                    .row_bare_column(row, |kind| kind == GraphSetColumnType::List)?
                    .is_some() =>
            {
                after_postfix(&mut lexer)?
            }
            _ => return Ok(false),
        };
        let TokenKind::Word(word) = after.kind else {
            return Ok(false);
        };
        if !word.eq_ignore_ascii_case("IS") {
            return Ok(false);
        }
        let next = lexer.next()?;
        Ok(match next.kind {
            TokenKind::Word(word) if word.eq_ignore_ascii_case("NULL") => true,
            TokenKind::Word(word) if word.eq_ignore_ascii_case("NOT") => matches!(
                lexer.next()?.kind,
                TokenKind::Word(word) if word.eq_ignore_ascii_case("NULL")
            ),
            _ => false,
        })
    }

    /// starts_let_operand, a list literal read through a subscript or slice
    /// (`[5, [6, 7], 10][1]`), or a map literal read through an entry or
    /// subscript (`{k:1}.k`, `{k:1}['k']`), whose element may be a composite
    /// or a scalar (fgdb-c4i0d, fgdb-fc7cx). A literal compared with `=` or IN
    /// was already taken by starts_composite_comparison.
    pub(super) fn let_operand_here(
        &self,
        route: Route<'_, 'a>,
    ) -> Result<bool, GraphPatternTextError> {
        if self.starts_let_operand_in(route)? || self.named_subscript_follows()? {
            return Ok(true);
        }
        if self.is_punct(b'{') {
            let mut lexer = self.lexer.clone();
            skip_group(&mut lexer)?;
            return Ok(matches!(lexer.next()?.kind, TokenKind::Punct(b'.' | b'[')));
        }
        if !self.is_punct(b'[') {
            return Ok(false);
        }
        let mut lexer = self.lexer.clone();
        skip_group(&mut lexer)?;
        Ok(matches!(lexer.next()?.kind, TokenKind::Punct(b'[')))
    }

    /// A row value, element local, parameter or graph element followed by a
    /// subscript. The value reader resolves its base in the current scope;
    /// the scalar compiler reads the resulting value through a let slot.
    pub(super) fn named_subscript_follows(&self) -> Result<bool, GraphPatternTextError> {
        Ok(matches!(
            self.current.kind,
            TokenKind::Word(_) | TokenKind::Parameter(_)
        ) && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'[')))
    }

    /// Whether a MATCH vertex or fixed-length relationship is subscripted
    /// here, `n[key]`: openCypher dynamic property access (Graph7), read as
    /// the subscript of the element's property map.
    pub(super) fn element_subscript_follows(&self) -> Result<bool, GraphPatternTextError> {
        let TokenKind::Word(word) = self.current.kind else {
            return Ok(false);
        };
        Ok(!self.elements.contains(&word)
            && !self.syntax.names_path(word)
            && (self.syntax.variables.iter().any(|name| name.text == word)
                || self
                    .syntax
                    .visible_edge(word)
                    .is_some_and(|(edge, _)| edge.walk.is_none()))
            && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'[')))
    }

    /// Whether a list operand of a `+` chain starts here (list_operand_at).
    pub(super) fn list_operand_here(
        &self,
        route: Route<'_, 'a>,
    ) -> Result<bool, GraphPatternTextError> {
        list_operand_at(self.current, &self.lexer, route)
    }

    /// Whether one CASE operand may carry a non-scalar value. This is only
    /// routing lookahead; the ordinary value reader still validates the
    /// complete operand. Parentheses around an element keep its domain.
    fn case_value_operand_at(
        &self,
        mut token: Token<'a>,
        lexer: &Lexer<'a>,
        route: Route<'_, 'a>,
    ) -> Result<bool, GraphPatternTextError> {
        let mut lexer = lexer.clone();
        let mut parentheses = 0_usize;
        while matches!(token.kind, TokenKind::Punct(b'(')) {
            if parentheses == 64 {
                return Ok(false);
            }
            parentheses += 1;
            token = lexer.next()?;
        }
        if let TokenKind::Parameter(name) = token.kind {
            // list_operand_value consumes a bare typed parameter. Postfix
            // reads keep their existing complete scalar/value reader.
            return Ok(
                !matches!(lexer.clone().next()?.kind, TokenKind::Punct(b'.' | b'['))
                    && matches!(
                        self.parameter_types.get(name),
                        Some(GqlParameterType::List | GqlParameterType::Map)
                    ),
            );
        }
        Ok(list_operand_at(token, &lexer, route)?
            || dynamic_column_at(token, &lexer, route.row)?
            || element_column_at(token, &lexer, route)?
            || composite_result_at(token, &lexer)?)
    }

    /// A complete CASE subject or WHEN operand needing the value language.
    /// A following operator keeps an ordinary scalar expression on its
    /// existing route: `CASE n IS NULL ...` does not compare the element.
    fn whole_case_value_operand(
        &self,
        token: Token<'a>,
        lexer: &Lexer<'a>,
        route: Route<'_, 'a>,
        boundary: &str,
    ) -> Result<bool, GraphPatternTextError> {
        if !self.case_value_operand_at(token, lexer, route)? {
            return Ok(false);
        }
        Ok(matches!(
            skip_factor(token, &mut lexer.clone())?.kind,
            TokenKind::Word(word) if word.eq_ignore_ascii_case(boundary)
        ))
    }

    /// Whether a CASE needs branch-local value scopes. Element locals are
    /// dynamically typed, and their property/subscript reads use let slots.
    /// Those slots must stay inside the selected branch, even when the CASE
    /// ultimately returns a scalar. A simple CASE's subject and WHEN values
    /// also need this route when they carry elements or composites: its
    /// equality compares whole values, never a scalar representation of them.
    pub(super) fn list_case_follows(
        &self,
        route: Route<'_, 'a>,
    ) -> Result<bool, GraphPatternTextError> {
        if !self.is_word("CASE") || self.at_hoisted_comprehension() {
            return Ok(false);
        }
        if case_has_list(&self.lexer, route)? {
            return Ok(true);
        }
        let mut lexer = self.lexer.clone();
        let subject = lexer.next()?;
        let simple = !matches!(subject.kind,
            TokenKind::Word(word) if word.eq_ignore_ascii_case("WHEN"));
        if simple && self.whole_case_value_operand(subject, &lexer, route, "WHEN")? {
            return Ok(true);
        }
        let mut lexer = self.lexer.clone();
        let mut cases = 1_usize;
        let mut groups = 0_usize;
        let mut property = false;
        loop {
            let token = lexer.next()?;
            // Postfix reads of a parenthesized value belong to this CASE
            // arm, including those nested inside ordinary scalar arithmetic.
            if !property && parenthesized_postfix_at(token, &lexer)? {
                return Ok(true);
            }
            match token.kind {
                TokenKind::Punct(b'(' | b'[' | b'{') => groups += 1,
                TokenKind::Punct(b')' | b']' | b'}') => groups = groups.saturating_sub(1),
                _ => {}
            }
            if let TokenKind::Word(word) = token.kind
                && !property
            {
                // The collection is an aggregate input, but applying its
                // numeric function belongs to the reached WHEN or selected
                // result. An outer scalar let would evaluate untaken arms.
                if collected_aggregate_at(token, &lexer)? || aggregate_postfix_at(token, &lexer)? {
                    return Ok(true);
                }
                if simple && cases == 1 && groups == 0 && word.eq_ignore_ascii_case("WHEN") {
                    let mut ahead = lexer.clone();
                    let value = ahead.next()?;
                    if self.whole_case_value_operand(value, &ahead, route, "THEN")? {
                        return Ok(true);
                    }
                }
                // A comparison let slot belongs to the reached WHEN. In a
                // scalar CASE it would otherwise be hoisted before all arms.
                if self.indexed_element_compared_at(token, &lexer, route)? {
                    return Ok(true);
                }
                if self.elements.contains(&word) {
                    return Ok(true);
                }
                // Open/carried element fields use governed let slots just as
                // list-local fields do. Hoisting them out of a scalar CASE
                // would read even the unselected branch (including payloads
                // the capability cannot observe).
                if matches!(lexer.clone().next()?.kind, TokenKind::Punct(b'.'))
                    && route.row.is_some_and(|schema| {
                        schema.iter().any(|(name, kind)| {
                            name.text == word
                                && matches!(
                                    kind,
                                    GraphSetColumnType::Any
                                        | GraphSetColumnType::Vertex
                                        | GraphSetColumnType::Edge
                                )
                        })
                    })
                {
                    return Ok(true);
                }
                // Metadata is a source read even when its result is scalar.
                // Its let slots belong to the selected branch, including
                // calls nested in scalar functions such as upper(type(x)).
                if [
                    "LABELS",
                    "TYPE",
                    "PROPERTIES",
                    "KEYS",
                    "STARTNODE",
                    "ENDNODE",
                ]
                .iter()
                .any(|name| word.eq_ignore_ascii_case(name))
                    && matches!(lexer.clone().next()?.kind, TokenKind::Punct(b'('))
                {
                    return Ok(true);
                }
                if word.eq_ignore_ascii_case("CASE") {
                    cases += 1;
                } else if word.eq_ignore_ascii_case("END") {
                    cases -= 1;
                    if cases == 0 {
                        return Ok(false);
                    }
                }
            }
            if matches!(token.kind, TokenKind::End) {
                return Ok(false);
            }
            property = matches!(token.kind, TokenKind::Punct(b'.'));
        }
    }

    /// Whether a list operand here is a whole CASE result: WHEN, THEN, ELSE
    /// or END follows it.
    pub(super) fn lone_case_result(
        &self,
        route: Route<'_, 'a>,
    ) -> Result<bool, GraphPatternTextError> {
        // A map literal or a name's subscript or slice is a whole result too
        // (case_has_list routes its CASE here): the value reader reads it.
        if !self.case_value_operand_at(self.current, &self.lexer, route)?
            && !matches!(self.current.kind, TokenKind::Word(word) if self.elements.contains(&word))
        {
            return Ok(false);
        }
        let mut lexer = self.lexer.clone();
        Ok(matches!(skip_factor(self.current, &mut lexer)?.kind,
            TokenKind::Word(word) if ["WHEN", "THEN", "ELSE", "END"]
                .iter()
                .any(|keyword| word.eq_ignore_ascii_case(keyword))))
    }

    #[inline(never)]
    fn read_value_route(
        &mut self,
        graph_inputs: bool,
        resolved: bool,
        schema: &[(Name<'a>, GraphSetColumnType)],
        depth: usize,
        operators: bool,
    ) -> Result<ReadValueRoute, GraphSetTextError> {
        let at = self.current.at;
        // Taken here, so only this read is the bounded IN list (fgdb-klah2).
        let membership_list = core::mem::take(&mut self.membership_list);
        if depth > 64 {
            return Err(GraphSetTextError {
                offset: at,
                kind: GraphSetTextErrorKind::IntegerNesting { limit: 64 },
            });
        }
        // A field read on a bare parameter alias has the same map contract
        // as `$parameter.key`. Declared scalar/temporal domains retain their
        // own field semantics; local and graph bindings are not aliases.
        if matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'.'))
            && self.temporal_call()?.is_none()
        {
            self.infer_parameter_alias(GqlParameterType::Map, schema)?;
        }
        // A composite that is an operator's left operand is one operand of
        // the scalar expression, not the whole value: `size(l) > 0`, `[0] +
        // n.tags`. A resolved scope compiles it over its own leaves, so
        // `size(collect(x)) + 1` reads its aggregate (composite_value).
        // A bare MATCH element compared with another (`RETURN a = b`) is
        // such an operand too: the scalar compiler routes the comparison
        // (element_compared), where read whole here it would end at `=`.
        let scalar = operators
            && (self.composite_operand_continues()?
                || (!graph_inputs && !resolved && self.at_hoisted_existence_value())
                || (graph_inputs
                    && !resolved
                    && (self.element_compared(Route {
                        row: None,
                        graph: Some(self),
                    })? || self.open_element_compared(Route {
                        row: None,
                        graph: Some(self),
                    })?)));
        let comprehension = self.is_punct(b'[') && {
            let mut lexer = self.lexer.clone();
            matches!(lexer.next()?.kind, TokenKind::Word(_))
                && matches!(lexer.next()?.kind,
                    TokenKind::Word(word) if word.eq_ignore_ascii_case("IN"))
        };
        // A let-slot operand must read the base directly before applying its
        // postfix. Re-entering the scalar compiler at `items[0]` would ask
        // for the same let slot recursively. Graph elements retain their
        // property-map projection below; locals shadow both graph and row
        // names, and parameters use the ordinary declared-type reader.
        // Literals and unknown names also take that direct reader: falling
        // back to a scalar expression here would request the same let slot
        // again instead of producing NULL or a typed name refusal.
        let subscript_base = !operators
            && (self.named_subscript_follows()?
                || (resolved && self.aggregate_postfix_operand()?))
            && (!graph_inputs
                || !matches!(self.current.kind, TokenKind::Word(word)
                    if !self.elements.contains(&word)
                        && (self.syntax.variables.iter().any(|name| name.text == word)
                            || self.syntax.names_path(word)
                            || self.syntax.visible_edge(word).is_some())));
        let imported_element = if self.call_element_reads
            && !graph_inputs
            && !resolved
            && let TokenKind::Word(word) = self.current.kind
            && !self.elements.contains(&word)
            && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'.'))
        {
            schema[..self.visible_width(schema)]
                .iter()
                .position(|(name, kind)| {
                    name.text == word
                        && matches!(kind, GraphSetColumnType::Vertex | GraphSetColumnType::Edge)
                })
        } else {
            None
        };
        let endpoint = self.endpoint_call()?.is_some();
        Ok(ReadValueRoute {
            at,
            membership_list,
            scalar,
            comprehension,
            subscript_base,
            imported_element,
            endpoint,
        })
    }

    #[allow(clippy::type_complexity)]
    fn read_value_inner(
        &mut self,
        mut inputs: Option<&mut Vec<Projection<'a>>>,
        schema: &[(Name<'a>, GraphSetColumnType)],
        resolve: &mut Option<ValueResolver<'_, 'a>>,
        depth: usize,
        operators: bool,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        let ReadValueRoute {
            at,
            membership_list,
            scalar,
            comprehension,
            subscript_base,
            imported_element,
            endpoint,
        } = self.read_value_route(
            inputs.is_some(),
            resolve.is_some(),
            schema,
            depth,
            operators,
        )?;
        let mut graph_map = false;
        let value = if scalar && let Some(resolve) = resolve.as_mut() {
            self.resolved_scalar_value(resolve, depth, at)?
        } else if scalar {
            self.read_scalar_value(inputs.as_deref_mut(), schema, at, depth, false)?
        } else if let Some(column) = imported_element {
            // Preserve whole stored lists/maps as well as scalars. Arithmetic
            // above uses the same element entry through a governed let slot.
            self.advance()?;
            graph_map = true;
            ReadValueTemplate::Column(column)
        } else if subscript_base {
            self.read_subscript_base(schema, resolve, at)?
        } else if let Some(column) = self.comprehension_read(schema.len())? {
            // A graph head already gathered this pattern comprehension into
            // a hidden column (hoist_comprehension).
            ReadValueTemplate::Column(column)
        } else if resolve.is_none()
            && self.at_hoisted_existence_value()
            && let Some(column) = self.existence_read(schema.len())?
        {
            // A row-scope Apply gathered this Boolean before RETURN. Read
            // its private slot without re-parsing or re-running the pattern.
            ReadValueTemplate::Column(column)
        } else if (self.at_hoisted_comprehension() || self.at_hoisted_existence_value())
            && let Some(resolve) = resolve.as_mut()
            && let Some(column) = resolve.leaf(self)?
        {
            // A resolved scope addresses its row through its resolver.
            self.read_value_template(Operand::Column(column), at)?
        } else if self.starts_pattern_comprehension()? {
            // `[(n)-->(m) | m.p]` (fgdb-7nwox) reads the MATCH bindings of a
            // graph projection; a row or aggregate scope has none to correlate.
            let Some(inputs) = inputs.as_deref_mut().filter(|_| resolve.is_none()) else {
                return Err(GraphSetTextError {
                    offset: at,
                    kind: GraphSetTextErrorKind::Expected(
                        "a pattern comprehension over the MATCH bindings of a RETURN",
                    ),
                });
            };
            self.pattern_comprehension(inputs, schema, resolve, depth)?
        } else if self.starts_pattern_count()? {
            // `COUNT { ... }`, as a comprehension's list.
            let Some(inputs) = inputs.as_deref_mut().filter(|_| resolve.is_none()) else {
                return Err(GraphSetTextError {
                    offset: at,
                    kind: GraphSetTextErrorKind::Expected(
                        "a pattern count over the MATCH bindings of a RETURN",
                    ),
                });
            };
            self.pattern_count(inputs)?
        } else if comprehension {
            // openCypher `[x IN list WHERE p | e]` (fgdb-20foe).
            self.advance()?;
            let (list, filter, map) =
                self.element_scope(inputs.as_deref_mut(), schema, resolve, depth, true)?;
            self.punct(b']', "]")?;
            ReadValueTemplate::Comprehension {
                list: Box::new(list),
                filter: filter.map(Box::new),
                map: map.map(Box::new),
            }
        } else if let Some(kind) = self.list_quantifier()? {
            // any/all/none/single(x IN list WHERE p) (fgdb-20foe).
            self.advance()?;
            self.punct(b'(', "(")?;
            let (list, predicate, _) =
                self.element_scope(inputs.as_deref_mut(), schema, resolve, depth, false)?;
            let predicate = predicate.ok_or(GraphSetTextError {
                offset: self.current.at,
                kind: GraphSetTextErrorKind::Expected("WHERE predicate of a list quantifier"),
            })?;
            self.punct(b')', ")")?;
            ReadValueTemplate::Quantifier {
                kind,
                list: Box::new(list),
                predicate: Box::new(predicate),
            }
        } else if self.take(b'[')? {
            self.read_list_literal(inputs.as_deref_mut(), schema, resolve, depth)?
        } else if self.take(b'{')? {
            self.read_map_literal(inputs.as_deref_mut(), schema, resolve, depth, at)?
        } else if let Some(column) = self.static_endpoint_read(inputs.as_deref_mut())? {
            ReadValueTemplate::Column(column)
        } else if let Some(column) = self.resolved_write_metadata(resolve)? {
            // Native CREATE endpoint cells are vertices. A postfix field
            // reads their final staged values through the ordinary element
            // reader; MERGE may already have consumed it as a native field.
            graph_map = endpoint && self.is_punct(b'.');
            ReadValueTemplate::Column(column)
        } else if let Some((value, graph)) =
            self.read_builtin_value(inputs.as_deref_mut(), schema, resolve, depth, at)?
        {
            graph_map = graph;
            value
        } else if let Some(parentheses) = self.parenthesized_name()? {
            // `(n)`, `((n))`: parentheses around a lone name that no operator
            // follows group nothing, so the name is read as it would be bare
            // (a vertex is an element, not a scalar operand; a grouped name
            // still resolves as a key).
            for _ in 0..parentheses {
                self.advance()?;
            }
            let inner = self.read_value_inner(
                inputs.as_deref_mut(),
                schema,
                resolve,
                depth + 1,
                operators,
            )?;
            for _ in 0..parentheses {
                self.punct(b')', ")")?;
            }
            inner
        } else if self.parenthesized_postfix_value()? {
            // `(list[1]).key`, `([1, 2])[0]`: a parenthesized value that a
            // map read or subscript follows is one value, read whole; the
            // postfix loop below applies (TCK Graph6 [4], [8], Map1 [3]).
            self.advance()?;
            let inner =
                self.read_recursive_value(inputs.as_deref_mut(), schema, resolve, depth + 1)?;
            self.punct(b')', ")")?;
            inner
        } else if matches!(self.current.kind, TokenKind::Word(word)
                if !self.elements.contains(&word)
                    && (self.syntax.variables.iter().any(|name| name.text == word)
                        || self.syntax.visible_edge(word).is_some_and(|(edge, _)| edge.walk.is_none())
                        || schema.iter().any(|(name, _)| name.text == word)
                        || resolve.is_some()))
            && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'{'))
        {
            self.map_projection(inputs.as_deref_mut(), schema, resolve, depth, at)?
        } else if resolve.is_some() && self.collected_aggregate_call()? {
            self.read_collected_function(inputs.as_deref_mut(), schema, resolve, depth, at)?
        } else if let Some(resolve) = resolve.as_mut() {
            // Element and map entries (`x.p` of a comprehension element over
            // COLLECT, an imported `row.key`) take let slots, as the element
            // filter's do (fgdb-1c29d, fgdb-694ga, fgdb-0s2pq).
            self.resolved_scalar_value(resolve, depth, at)?
        } else if let Some(columns) = inputs.as_deref_mut() {
            self.read_graph_leaf(columns, schema, at, depth, membership_list)?
        } else {
            self.read_scalar_value(None, schema, at, depth, membership_list)?
        };
        self.read_value_postfix(inputs, schema, resolve, depth, value, graph_map)
    }

    // Keep function-call temporaries off the recursive path through nested
    // list literals, map literals and map projections.
    #[inline(never)]
    fn read_builtin_value(
        &mut self,
        mut inputs: Option<&mut Vec<Projection<'a>>>,
        schema: &[(Name<'a>, GraphSetColumnType)],
        resolve: &mut Option<ValueResolver<'_, 'a>>,
        depth: usize,
        at: usize,
    ) -> Result<Option<(ReadValueTemplate, bool)>, GraphSetTextError> {
        let value = if let Some(kind) = self.value_metadata_call(inputs.is_some(), schema)? {
            self.advance()?;
            self.punct(b'(', "(")?;
            let argument_at = self.current.at;
            let value =
                self.read_recursive_value(inputs.as_deref_mut(), schema, resolve, depth + 1)?;
            self.punct(b')', ")")?;
            admit_metadata_operand(kind, &value, argument_at)?;
            ReadValueTemplate::ElementMetadata {
                kind,
                value: Box::new(value),
                catalog: if matches!(
                    kind,
                    crate::GraphElementMetadata::StartNode | crate::GraphElementMetadata::EndNode
                ) {
                    // A stored endpoint is an identity, not a catalog lookup.
                    crate::set_text::ElementCatalogSlot::default()
                } else {
                    self.syntax.element_catalog.request()
                },
            }
        } else if (self.is_word("KEYS") || self.is_word("PROPERTIES"))
            && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'('))
        {
            return self
                .read_map_function(inputs, schema, resolve, depth)
                .map(Some);
        } else if let Some(function) = self.list_function()? {
            // head/last/tail/range/reduce (fgdb-20foe).
            self.advance()?;
            self.punct(b'(', "(")?;
            let value = self.list_function_call(
                function,
                inputs.as_deref_mut(),
                schema,
                resolve,
                depth,
                at,
            )?;
            self.punct(b')', ")")?;
            value
        } else if let Some(function) = self.path_value_function(inputs.is_some(), schema)? {
            // nodes(x) or relationships(x) over a path value.
            self.advance()?;
            self.punct(b'(', "(")?;
            self.value_function_call(function, inputs.as_deref_mut(), schema, resolve, depth)?
        } else if let Some(function) = self.value_function()? {
            // reverse() and split() (fgdb-13l85).
            self.advance()?;
            self.punct(b'(', "(")?;
            self.value_function_call(function, inputs.as_deref_mut(), schema, resolve, depth)?
        } else if self.composite_coalesce(Route {
            // A resolved operand must use the same named domains as the
            // scalar compiler's routing lookahead. Losing its row here would
            // send a COALESCE over a stored property back to that compiler
            // without consuming the call, recursively requesting the same
            // composite let slot.
            row: if resolve.is_some() {
                self.resolved_row.as_deref().or(Some(schema))
            } else {
                Some(schema)
            },
            graph: (inputs.is_some() || (resolve.is_some() && self.resolved_graph)).then_some(self),
        })? {
            // coalesce over a list, map or element: a value function.
            self.advance()?;
            self.punct(b'(', "(")?;
            self.value_function_call(
                crate::GraphValueFunction::Coalesce,
                inputs.as_deref_mut(),
                schema,
                resolve,
                depth,
            )?
        } else if self.random_call()? {
            self.random_value()?
        } else if self.timestamp_call()? {
            let at = self.current.at;
            self.advance()?;
            self.punct(b'(', "(")?;
            self.punct(b')', "() without arguments")?;
            ReadValueTemplate::MapGet {
                map: Box::new(self.statement_time_value(at)?),
                key: "epochMillis".into(),
                // Execution context is a scalar, never a graph element.
                property: crate::set_text::ElementKeySlot::default(),
            }
        } else if self.is_word("SIZE")
            && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'('))
        {
            self.advance()?;
            self.punct(b'(', "(")?;
            self.infer_collection_parameter(GqlParameterType::List, schema)?;
            let inner =
                self.read_recursive_value(inputs.as_deref_mut(), schema, resolve, depth + 1)?;
            self.punct(b')', ")")?;
            ReadValueTemplate::Size(Box::new(inner))
        } else if let Some(call) = self.temporal_call()? {
            self.read_temporal_constructor(call, inputs, schema, resolve, depth)?
        } else {
            return Ok(None);
        };
        Ok(Some((value, false)))
    }

    #[inline(never)]
    fn read_graph_leaf(
        &mut self,
        columns: &mut Vec<Projection<'a>>,
        schema: &[(Name<'a>, GraphSetColumnType)],
        at: usize,
        depth: usize,
        membership_list: bool,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        // `n IS NULL` is a scalar predicate over the element, which the
        // scalar compiler reads (element_null_operand).
        let bare = matches!(self.current.kind, TokenKind::Word(word)
            if !self.elements.contains(&word)
                && (self.syntax.variables.iter().any(|name| name.text == word)
                || self.syntax.names_path(word)
                || self.syntax.visible_edge(word).is_some()))
            // `v:L` is a label test, an expression over the element
            // (fgdb-qo3jv), never the bare element.
            && !matches!(
                self.lexer.clone().next()?.kind,
                TokenKind::Punct(b'.' | b'(' | b':')
            )
            && !matches!(self.lexer.clone().next()?.kind,
                TokenKind::Word(next) if next.eq_ignore_ascii_case("IS"));
        if bare && self.element_subscript_follows()? {
            // `n[key]` subscripts n's property map, so an absent key
            // reads NULL and a non-text key fails as for any map.
            let variable = self.property_variable()?;
            Ok(ReadValueTemplate::Column(self.projection_slot(
                columns,
                Projection {
                    variable,
                    property: None,
                    path: Some(GraphPathFunction::Properties),
                    collect: None,
                },
            )?))
        } else if bare {
            let variable = self.any_variable()?;
            Ok(ReadValueTemplate::Column(
                self.mutation_projection(columns, variable, None)?,
            ))
        } else {
            self.read_scalar_value(Some(columns), schema, at, depth, membership_list)
        }
    }

    #[inline(never)]
    fn read_subscript_base(
        &mut self,
        schema: &[(Name<'a>, GraphSetColumnType)],
        resolve: &mut Option<ValueResolver<'_, 'a>>,
        at: usize,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        if let TokenKind::Word(word) = self.current.kind
            && let Some(binding) = self.elements.iter().rposition(|name| *name == word)
        {
            let offset = self.element_offset(binding, at)?;
            self.advance()?;
            Ok(ReadValueTemplate::Local(offset))
        } else if let Some(resolve) = resolve.as_mut() {
            let operand = match resolve.leaf(self)? {
                Some(column) => Operand::Column(column),
                None => self.row_operand(schema)?,
            };
            Ok(self.read_value_template(operand, at)?)
        } else {
            let operand = self.row_operand(schema)?;
            Ok(self.read_value_template(operand, at)?)
        }
    }

    #[inline(never)]
    fn read_collected_function(
        &mut self,
        inputs: Option<&mut Vec<Projection<'a>>>,
        schema: &[(Name<'a>, GraphSetColumnType)],
        resolve: &mut Option<ValueResolver<'_, 'a>>,
        depth: usize,
        at: usize,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        // percentileDisc(x, p): the resolver collects x as a hidden
        // aggregate, and p reads after aggregation (fgdb-qbaex).
        // stDev(x) and stDevP(x) take the collected list alone.
        let function = if self.is_word("PERCENTILEDISC") {
            crate::GraphValueFunction::PercentileDisc
        } else if self.is_word("PERCENTILECONT") {
            crate::GraphValueFunction::PercentileCont
        } else if self.is_word("STDEV") {
            crate::GraphValueFunction::StDev
        } else {
            crate::GraphValueFunction::StDevP
        };
        self.advance()?;
        self.punct(b'(', "(")?;
        self.percentile_leaf = true;
        let collected = match resolve.as_mut() {
            Some(resolve) => resolve.leaf(self)?,
            None => None,
        };
        let (false, Some(collected)) = (core::mem::take(&mut self.percentile_leaf), collected)
        else {
            return Err(GraphSetTextError {
                offset: at,
                kind: GraphSetTextErrorKind::Expected(
                    "percentileDisc, percentileCont, stDev or stDevP as an aggregating item",
                ),
            });
        };
        let argument = if matches!(
            function,
            crate::GraphValueFunction::StDev | crate::GraphValueFunction::StDevP
        ) {
            ReadValueTemplate::Column(collected)
        } else {
            self.punct(b',', ",")?;
            let p = self.read_recursive_value(inputs, schema, resolve, depth + 1)?;
            ReadValueTemplate::List(vec![ReadValueTemplate::Column(collected), p])
        };
        self.punct(b')', ")")?;
        // Count at the value reader, so a scalar lazy owner's eager
        // slot cannot hide a collected call inside SIZE, a list/map,
        // or a subscript. Value-language conditional owners do not
        // observe this count and keep their own deferred branch scopes.
        self.collected_scalar_calls += 1;
        Ok(ReadValueTemplate::Function {
            function,
            argument: Box::new(argument),
        })
    }

    // Keep these frames separate from primary dispatch: recursive composite
    // values must reach the existing depth guard on ordinary thread stacks.
    #[inline(never)]
    fn read_value_postfix(
        &mut self,
        mut inputs: Option<&mut Vec<Projection<'a>>>,
        schema: &[(Name<'a>, GraphSetColumnType)],
        resolve: &mut Option<ValueResolver<'_, 'a>>,
        depth: usize,
        mut value: ReadValueTemplate,
        mut graph_map: bool,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        // A lone element is the element's whole value, not a scalar program,
        // so a list, vertex or path element passes through intact.
        if let ReadValueTemplate::Integer { program, .. } = &value
            && let [MutationIntegerTemplateOp::Bound(crate::GraphIntegerOp::Local(offset))] =
                program.as_slice()
        {
            value = ReadValueTemplate::Local(*offset);
        }
        loop {
            let column_type = |at: usize| {
                if let Some(inputs) = inputs.as_ref() {
                    inputs.get(at).map(projection_type).filter(|kind| {
                        matches!(kind, GraphSetColumnType::Vertex | GraphSetColumnType::Edge)
                    })
                } else if resolve.is_none() {
                    schema.get(at).map(|(_, kind)| *kind)
                } else if let Some(ValueResolver::Write(leaves)) = resolve.as_ref() {
                    // Write leaves allocate RETURN binding slots
                    // lazily, in expression order. Their types
                    // belong to those slots, never incoming indices.
                    leaves.types().get(at).copied()
                } else if let Some(types) = &self.resolved_leaf_types {
                    types.get(at).copied()
                } else {
                    // A resolver over a known row (a write's
                    // WITH row) states its column types.
                    self.resolved_row
                        .as_ref()
                        .and_then(|row| row.get(at).map(|(_, kind)| *kind))
                }
            };
            // `.key` reads a map entry (fgdb-2jw3z), only on a value that can
            // statically be a map, or a temporal field of a scalar column. A
            // graph property read or a WITH-carried vertex's hidden read never
            // reaches this postfix, and on any other value the `.` stays
            // unconsumed, so a vertex column's `.p` past its readable scope
            // still refuses at preparation.
            if self.is_punct(b'.')
                && let TokenKind::Word(key) | TokenKind::DelimitedKeyword(key) =
                    self.lexer.clone().next()?.kind
                && (graph_map || map_capable(&value, key, &column_type, &self.syntax.parameters))
            {
                self.advance()?;
                let key = self.schema_name()?;
                value = self.map_get(value, key.text);
                graph_map = false;
                continue;
            }
            if !self.is_punct(b'[') {
                break;
            }
            // A boundary map belongs to the same row that supplied its identity.
            // Adapters can furnish that map without supporting fresh graph reads.
            let element = match &value {
                ReadValueTemplate::Column(at) => matches!(
                    column_type(*at),
                    Some(GraphSetColumnType::Vertex | GraphSetColumnType::Edge)
                ),
                ReadValueTemplate::ElementMetadata { kind, .. } => matches!(
                    kind,
                    crate::GraphElementMetadata::StartNode | crate::GraphElementMetadata::EndNode
                ),
                _ => false,
            };
            let retained_map = if element
                && inputs.is_none()
                && resolve.is_none()
                && let ReadValueTemplate::Column(at) = &value
                && let Some((name, _)) = schema.get(*at)
            {
                self.boundary_property_map(schema, name.text)
            } else {
                None
            };
            self.advance()?;
            let literal_key = if element
                && let TokenKind::Quoted(raw) = self.current.kind
                && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b']'))
            {
                let body = &raw[1..raw.len() - 1];
                (!body.contains(['\\', char::from(raw.as_bytes()[0])])).then_some(body)
            } else {
                None
            };
            // `[i]` indexes; `[a..b]`, `[a..]` and `[..b]` slice (fgdb-20foe).
            let from = if self.starts_range_dots()? {
                None
            } else {
                Some(self.read_recursive_value(
                    inputs.as_deref_mut(),
                    schema,
                    resolve,
                    depth + 1,
                )?)
            };
            if self.starts_range_dots()? {
                self.advance()?;
                self.advance()?;
                let to = if self.is_punct(b']') {
                    None
                } else {
                    Some(self.read_recursive_value(
                        inputs.as_deref_mut(),
                        schema,
                        resolve,
                        depth + 1,
                    )?)
                };
                self.punct(b']', "]")?;
                value = ReadValueTemplate::Slice {
                    list: Box::new(value),
                    from: from.map(Box::new),
                    to: to.map(Box::new),
                };
            } else {
                let index = from.ok_or(GraphSetTextError {
                    offset: self.current.at,
                    kind: GraphSetTextErrorKind::Expected("a list index or slice"),
                })?;
                self.punct(b']', "]")?;
                if let Some(map) = retained_map {
                    value = ReadValueTemplate::Column(map);
                } else if element && !known_null(&index) {
                    // An unchanged literal body is a borrowed schema name. Bind
                    // it like .key and read just that field, even on a host that
                    // cannot enumerate complete maps. Escaped and computed keys
                    // use their decoded value against the scoped property map.
                    if let Some(key) = literal_key {
                        value = self.map_get(value, key);
                        graph_map = false;
                        continue;
                    }
                    value = ReadValueTemplate::ElementMetadata {
                        kind: crate::GraphElementMetadata::Properties,
                        value: Box::new(value),
                        catalog: self.syntax.element_catalog.request(),
                    };
                }
                value = ReadValueTemplate::Index {
                    list: Box::new(value),
                    index: Box::new(index),
                };
            }
        }
        Ok(value)
    }

    #[inline(never)]
    fn read_list_literal(
        &mut self,
        mut inputs: Option<&mut Vec<Projection<'a>>>,
        schema: &[(Name<'a>, GraphSetColumnType)],
        resolve: &mut Option<ValueResolver<'_, 'a>>,
        depth: usize,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        let mut items = Vec::new();
        if !self.take(b']')? {
            loop {
                self.capacity(
                    items.len(),
                    crate::MAX_GRAPH_INTEGER_INSTRUCTIONS,
                    crate::algebra::PatternLimitDimension::Columns,
                )?;
                items.push(self.read_recursive_value(
                    inputs.as_deref_mut(),
                    schema,
                    resolve,
                    depth + 1,
                )?);
                if self.take(b']')? {
                    break;
                }
                self.punct(b',', ", or ]")?;
            }
        }
        Ok(ReadValueTemplate::List(items))
    }

    #[inline(never)]
    fn read_map_literal(
        &mut self,
        mut inputs: Option<&mut Vec<Projection<'a>>>,
        schema: &[(Name<'a>, GraphSetColumnType)],
        resolve: &mut Option<ValueResolver<'_, 'a>>,
        depth: usize,
        at: usize,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        // A map literal {k: e, ...} (fgdb-2jw3z), keys sorted and unique.
        let mut entries: Vec<(Box<str>, ReadValueTemplate)> = Vec::new();
        if !self.take(b'}')? {
            loop {
                self.capacity(
                    entries.len(),
                    crate::MAX_GRAPH_INTEGER_INSTRUCTIONS,
                    crate::algebra::PatternLimitDimension::Columns,
                )?;
                let key = self.schema_name()?;
                self.punct(b':', ":")?;
                let value =
                    self.read_recursive_value(inputs.as_deref_mut(), schema, resolve, depth + 1)?;
                entries.push((key.text.into(), value));
                if self.take(b'}')? {
                    break;
                }
                self.punct(b',', ", or }")?;
            }
        }
        entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        if entries.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(GraphSetTextError {
                offset: at,
                kind: GraphSetTextErrorKind::Expected("unique keys in a map literal"),
            });
        }
        let (keys, values): (Vec<_>, Vec<_>) = entries.into_iter().unzip();
        Ok(ReadValueTemplate::MapLiteral {
            keys: keys.into_boxed_slice(),
            values,
            guard: None,
        })
    }

    #[inline(never)]
    fn read_map_function(
        &mut self,
        mut inputs: Option<&mut Vec<Projection<'a>>>,
        schema: &[(Name<'a>, GraphSetColumnType)],
        resolve: &mut Option<ValueResolver<'_, 'a>>,
        depth: usize,
    ) -> Result<(ReadValueTemplate, bool), GraphSetTextError> {
        let keys = self.is_word("KEYS");
        let resolved = self.resolved_map_leaf(inputs.is_none() && schema.is_empty(), resolve)?;
        let mut stored_map = false;
        let (map, graph) = if let Some(column) = resolved {
            (ReadValueTemplate::Column(column), true)
        } else {
            self.advance()?;
            self.punct(b'(', "(")?;
            let argument_at = self.current.at;
            self.infer_collection_parameter(GqlParameterType::Map, schema)?;
            let source = match self.current.kind {
                TokenKind::Word(word)
                    if !self.elements.contains(&word)
                        && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b')')) =>
                {
                    Some(Name {
                        text: word,
                        at: self.current.at,
                    })
                }
                _ => None,
            };
            // A bare alias of a Map parameter is already materialized. Its
            // schema may be Any, but keys()/properties() need no element read.
            stored_map = source.is_some()
                && self.parameter_alias(schema).is_some_and(|name| {
                    self.parameter_types.get(name) == Some(&GqlParameterType::Map)
                });
            let column = if let Some(source) = source {
                if let Some(columns) = inputs.as_deref_mut()
                    && (self
                        .syntax
                        .variables
                        .iter()
                        .any(|name| name.text == source.text)
                        || self.syntax.visible_edge(source.text).is_some())
                {
                    Some(self.property_map_projection(columns, source)?)
                } else {
                    self.boundary_property_map(schema, source.text)
                }
            } else {
                None
            };
            let (map, graph) = if let Some(column) = column {
                self.advance()?;
                (ReadValueTemplate::Column(column), true)
            } else {
                (
                    self.read_recursive_value(inputs, schema, resolve, depth + 1)?,
                    false,
                )
            };
            self.punct(b')', ")")?;
            admit_metadata_operand(
                if keys {
                    crate::GraphElementMetadata::Keys
                } else {
                    crate::GraphElementMetadata::Properties
                },
                &map,
                argument_at,
            )?;
            (map, graph)
        };
        let value = if graph || stored_map {
            if keys {
                ReadValueTemplate::Keys(Box::new(map))
            } else {
                map
            }
        } else {
            ReadValueTemplate::ElementMetadata {
                kind: if keys {
                    crate::GraphElementMetadata::Keys
                } else {
                    crate::GraphElementMetadata::Properties
                },
                value: Box::new(map),
                catalog: self.syntax.element_catalog.request(),
            }
        };
        Ok((value, graph))
    }

    #[inline(never)]
    fn read_temporal_constructor(
        &mut self,
        (function, dotted): (crate::GraphTemporalFunction, bool),
        mut inputs: Option<&mut Vec<Projection<'a>>>,
        schema: &[(Name<'a>, GraphSetColumnType)],
        resolve: &mut Option<ValueResolver<'_, 'a>>,
        depth: usize,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        // A temporal constructor of a map, text, temporal value or NULL,
        // or a dotted call such as date.truncate(unit, value, map) whose
        // argument is the list of its arguments (fgdb-txbg9). Empty
        // constructors share one explicit statement-time parameter.
        let at = self.current.at;
        self.advance()?;
        if dotted {
            self.advance()?;
            self.advance()?;
        }
        self.punct(b'(', "(")?;
        let argument =
            if !dotted && function != crate::GraphTemporalFunction::Duration && self.take(b')')? {
                self.statement_time_value(at)?
            } else if let Some((least, most)) = function.arity() {
                let mut items = Vec::new();
                loop {
                    items.push(self.read_recursive_value(
                        inputs.as_deref_mut(),
                        schema,
                        resolve,
                        depth + 1,
                    )?);
                    if self.take(b')')? {
                        break;
                    }
                    if items.len() == most {
                        return Err(GraphSetTextError {
                            offset: self.current.at,
                            kind: GraphSetTextErrorKind::Expected(")"),
                        });
                    }
                    self.punct(b',', ", or )")?;
                }
                if items.len() < least {
                    return Err(GraphSetTextError {
                        offset: at,
                        kind: GraphSetTextErrorKind::Expected("more temporal function arguments"),
                    });
                }
                ReadValueTemplate::List(items)
            } else {
                let argument = self.read_recursive_value(inputs, schema, resolve, depth + 1)?;
                self.punct(b')', ")")?;
                argument
            };
        Ok(ReadValueTemplate::Temporal {
            function,
            argument: Box::new(argument),
            zones: self.zones.clone(),
        })
    }

    fn starts_range_dots(&self) -> Result<bool, GraphPatternTextError> {
        Ok(
            self.is_punct(b'.')
                && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'.')),
        )
    }

    /// RAND directly followed by `(` (fgdb-13l85).
    fn random_call(&self) -> Result<bool, GraphPatternTextError> {
        Ok(self.is_word("RAND")
            && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'(')))
    }

    fn timestamp_call(&self) -> Result<bool, GraphPatternTextError> {
        Ok(self.is_word("TIMESTAMP")
            && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'(')))
    }

    fn statement_time_value(
        &mut self,
        at: usize,
    ) -> Result<ReadValueTemplate, GraphPatternTextError> {
        let index = self.statement_time_parameter(at)?;
        Ok(ReadValueTemplate::parameter(
            index,
            at,
            self.syntax.parameters[index].parameter_type,
        ))
    }

    /// `rand()`: the next call site, keyed on the element locals in force.
    /// Out of line, so the value reader's recursive frame stays as narrow as
    /// before.
    #[inline(never)]
    fn random_value(&mut self) -> Result<ReadValueTemplate, GraphSetTextError> {
        let at = self.current.at;
        if self.aggregate_argument.is_some() {
            return Err(GraphSetTextError {
                offset: at,
                kind: GraphSetTextErrorKind::Expected(
                    "a deterministic aggregate argument: rand() inside an aggregate is a non-constant expression",
                ),
            });
        }
        self.advance()?;
        self.punct(b'(', "(")?;
        self.punct(b')', "() without arguments")?;
        let overflow = || GraphSetTextError {
            offset: at,
            kind: GraphSetTextErrorKind::Expected("fewer rand() calls"),
        };
        let site = self.random_sites;
        self.random_sites = site.checked_add(1).ok_or_else(overflow)?;
        let scope = u32::try_from(self.elements.len()).map_err(|_| overflow())?;
        Ok(ReadValueTemplate::Random { site, scope })
    }

    /// `nodes(x)` or `relationships(x)` (also `edges(x)`) whose lone argument
    /// is a path VALUE rather than a graph binding: a list, quantifier or
    /// reduce local (`[x IN collect(p) | nodes(x)]`), or a row column no graph
    /// read carries (an unwound path, a grouping key). A graph binding of a
    /// `graph` scope and a path a boundary already reads keep their graph
    /// readers, and NULL and unknown names their own answers. Only lexical
    /// lookahead: nothing is consumed.
    fn path_value_function(
        &self,
        graph: bool,
        schema: &[(Name<'a>, GraphSetColumnType)],
    ) -> Result<Option<crate::GraphValueFunction>, GraphPatternTextError> {
        let (function, path) = if self.is_word("NODES") {
            (
                crate::GraphValueFunction::PathNodes,
                GraphPathFunction::Nodes,
            )
        } else if self.is_word("RELATIONSHIPS") || self.is_word("EDGES") {
            (
                crate::GraphValueFunction::PathRelationships,
                GraphPathFunction::Edges,
            )
        } else {
            return Ok(None);
        };
        let mut lexer = self.lexer.clone();
        if !matches!(lexer.next()?.kind, TokenKind::Punct(b'(')) {
            return Ok(None);
        }
        let TokenKind::Word(name) = lexer.next()?.kind else {
            return Ok(None);
        };
        if !matches!(lexer.next()?.kind, TokenKind::Punct(b')')) {
            return Ok(None);
        }
        if self.elements.contains(&name) {
            return Ok(Some(function));
        }
        if graph
            && (self
                .syntax
                .variables
                .iter()
                .any(|variable| variable.text == name)
                || self.syntax.names_path(name)
                || self.syntax.visible_edge(name).is_some())
        {
            return Ok(None);
        }
        let carried = self.boundary_reads.as_ref().is_some_and(|boundary| {
            (boundary.functions.iter()).any(|&(read, known, _)| read == name && known == path)
        });
        Ok((!carried && schema.iter().any(|(column, _)| column.text == name)).then_some(function))
    }

    /// The native column of a complete `keys(x)`/`properties(x)` in a
    /// resolved scope: a graph binding's resolver column, or the map a write
    /// owner holds for an element it created or merged (carried values are
    /// declined and take the dynamic read). A created or merged path is never
    /// an element and refuses before catalog access, as a MATCH path's graph
    /// route does. Out of line: read_value_inner recurses once per nested
    /// value, so its frame stays small.
    #[inline(never)]
    fn resolved_map_leaf(
        &mut self,
        scoped: bool,
        resolve: &mut Option<ValueResolver<'_, 'a>>,
    ) -> Result<Option<usize>, GraphSetTextError> {
        let map_source = match self.current.kind {
            TokenKind::Word(word) => {
                pipeline::property_map_source(word, self.current.at, &self.lexer)?
                    .filter(|source| !self.elements.contains(&source.text))
            }
            _ => None,
        };
        if let Some(source) = map_source
            && self.write_paths.contains(&source.text)
        {
            return Err(GraphSetTextError {
                offset: source.at,
                kind: GraphSetTextErrorKind::Expected("a vertex or edge for keys()/properties()"),
            });
        }
        if !scoped {
            return Ok(None);
        }
        let graph_argument = map_source.is_some_and(|source| self.graph_element(source.text));
        Ok(match (resolve.as_mut(), map_source) {
            (Some(resolve), _) if graph_argument => resolve.leaf(self)?,
            (Some(ValueResolver::Write(leaves)), Some(source)) => {
                leaves.metadata_leaf(self, source)?
            }
            _ => None,
        })
    }

    /// Preserve native final metadata cells owned by CREATE/MERGE/SET, and a
    /// resolved scope's native labels()/type() column of a graph binding. The
    /// owner explicitly declines carried values that need a dynamic read.
    fn resolved_write_metadata(
        &mut self,
        resolve: &mut Option<ValueResolver<'_, 'a>>,
    ) -> Result<Option<usize>, GraphPatternTextError> {
        let endpoint = self.endpoint_call()?.is_some();
        if !(self.is_word("LABELS") || self.is_word("TYPE") || endpoint) {
            return Ok(None);
        }
        let TokenKind::Word(word) = self.current.kind else {
            return Ok(None);
        };
        let source = if endpoint {
            self.endpoint_argument()?
        } else {
            pipeline::metadata_source(word, self.current.at, &self.lexer)?.map(|(source, _)| source)
        };
        let Some(source) = source else {
            return Ok(None);
        };
        if self.elements.contains(&source.text) {
            return Ok(None);
        }
        match resolve.as_mut() {
            Some(ValueResolver::Write(leaves)) => leaves.metadata_leaf(self, source),
            // The write owner behind the scalar compiler's closure (a list
            // CASE result, a let slot) answers through the same gate.
            Some(resolve) if self.write_leaves => {
                self.metadata_probe = Some(source);
                let column = resolve.leaf(self);
                self.metadata_probe = None;
                column
            }
            // A graph binding keeps its resolver's native column, as
            // keys()/properties() do; a declining resolver leaves the
            // dynamic read.
            Some(resolve)
                if self.graph_element(source.text)
                    && (!endpoint
                        || self
                            .edge_endpoint(source, self.is_word("STARTNODE"))
                            .is_ok()) =>
            {
                resolve.leaf(self)
            }
            _ => Ok(None),
        }
    }

    /// Retain the zero-read projection of a directed, nonoptional MATCH
    /// relationship. Other operands fall through to a stored-endpoint read.
    fn static_endpoint_read(
        &mut self,
        columns: Option<&mut Vec<Projection<'a>>>,
    ) -> Result<Option<usize>, GraphPatternTextError> {
        let Some(columns) = columns else {
            return Ok(None);
        };
        let Some(source) = self.endpoint_argument()? else {
            return Ok(None);
        };
        if self.elements.contains(&source.text) {
            return Ok(None);
        }
        let Ok(vertex) = self.edge_endpoint(source, self.is_word("STARTNODE")) else {
            return Ok(None);
        };
        self.advance()?;
        self.punct(b'(', "(")?;
        self.name()?;
        self.punct(b')', ")")?;
        let property = if self.take(b'.')? {
            Some(self.schema_name()?)
        } else {
            None
        };
        self.mutation_projection(columns, vertex, property)
            .map(Some)
    }

    /// A complete bare endpoint operand. Lookahead never consumes a token;
    /// a list/subscript/local expression keeps its ordinary value grammar.
    fn endpoint_argument(&self) -> Result<Option<Name<'a>>, GraphPatternTextError> {
        if self.endpoint_call()?.is_none() {
            return Ok(None);
        }
        let mut lexer = self.lexer.clone();
        lexer.next()?;
        let argument = lexer.next()?;
        let TokenKind::Word(text) = argument.kind else {
            return Ok(None);
        };
        Ok(
            matches!(lexer.next()?.kind, TokenKind::Punct(b')')).then_some(Name {
                text,
                at: argument.at,
            }),
        )
    }

    /// Keep existing graph-column metadata reads where available. Every
    /// other argument is an ordinary value expression, including subscripts,
    /// comprehension locals and elements carried through UNWIND or grouping.
    pub(super) fn value_metadata_call(
        &self,
        graph: bool,
        schema: &[(Name<'a>, GraphSetColumnType)],
    ) -> Result<Option<crate::GraphElementMetadata>, GraphPatternTextError> {
        if let Some(endpoint) = self.endpoint_call()? {
            return Ok(Some(endpoint));
        }
        let (kind, function) = if self.is_word("LABELS") {
            (
                crate::GraphElementMetadata::Labels,
                GraphPathFunction::Labels,
            )
        } else if self.is_word("TYPE") {
            (crate::GraphElementMetadata::Type, GraphPathFunction::Type)
        } else {
            return Ok(None);
        };
        let mut lexer = self.lexer.clone();
        if !matches!(lexer.next()?.kind, TokenKind::Punct(b'(')) {
            return Ok(None);
        }
        if let TokenKind::Word(name) = lexer.next()?.kind
            && matches!(lexer.next()?.kind, TokenKind::Punct(b')'))
            && !self.elements.contains(&name)
        {
            // The current row owns a shadowed name. A known non-element
            // domain must not fall back to its former graph binding. Any
            // includes polymorphic NULL and dynamically carried elements.
            let row = schema
                .iter()
                .rev()
                .find(|(column, _)| column.text == name)
                .map(|&(_, kind)| kind);
            if self.write_paths.contains(&name)
                || row.is_some_and(|domain| {
                    domain != GraphSetColumnType::Any
                        && !matches!(
                            (kind, domain),
                            (
                                crate::GraphElementMetadata::Labels,
                                GraphSetColumnType::Vertex
                            ) | (crate::GraphElementMetadata::Type, GraphSetColumnType::Edge)
                        )
                })
                || (!graph && row.is_none() && self.syntax.names_path(name))
            {
                return Err(error(
                    self.current.at,
                    GraphPatternTextErrorKind::Expected("a vertex or edge for labels()/type()"),
                ));
            }
            // Its graph route refuses labels(p) and type(p) of a MATCH path
            // before catalog access, as nodes() routes it.
            if graph
                && (self
                    .syntax
                    .variables
                    .iter()
                    .any(|variable| variable.text == name)
                    || self.syntax.names_path(name)
                    || self.syntax.visible_edge(name).is_some())
            {
                return Ok(None);
            }
            if self.boundary_reads.as_ref().is_some_and(|boundary| {
                boundary.width == schema.len()
                    && boundary
                        .functions
                        .iter()
                        .any(|&(read, known, _)| read == name && known == function)
            }) {
                return Ok(None);
            }
        }
        Ok(Some(kind))
    }

    /// Endpoint functions accept any relationship-valued expression. Their
    /// direction comes from the record, including undirected matches and
    /// relationships carried through lists, grouping or a write tail.
    fn endpoint_call(&self) -> Result<Option<crate::GraphElementMetadata>, GraphPatternTextError> {
        let kind = if self.is_word("STARTNODE") {
            crate::GraphElementMetadata::StartNode
        } else if self.is_word("ENDNODE") {
            crate::GraphElementMetadata::EndNode
        } else {
            return Ok(None);
        };
        Ok(matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'(')).then_some(kind))
    }

    /// REVERSE or SPLIT directly followed by `(` (fgdb-13l85).
    fn value_function(&self) -> Result<Option<crate::GraphValueFunction>, GraphPatternTextError> {
        let TokenKind::Word(word) = self.current.kind else {
            return Ok(None);
        };
        let Some(function) = crate::GraphValueFunction::named(word) else {
            return Ok(None);
        };
        Ok(matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'(')).then_some(function))
    }

    /// `coalesce(` with a composite argument: a list or map literal, a named
    /// subscript or slice, a call that makes a list, a row column that is not
    /// a scalar, or in a `graph` scope a bare MATCH element (`coalesce(b, a)`
    /// over an OPTIONAL MATCH).
    /// That call is the value function; the scalar COALESCE keeps every
    /// all-scalar call. Only lexical lookahead: nothing is read or registered.
    fn composite_coalesce(&self, route: Route<'_, 'a>) -> Result<bool, GraphPatternTextError> {
        if !self.is_word("COALESCE") {
            return Ok(false);
        }
        let mut lexer = self.lexer.clone();
        if !matches!(lexer.next()?.kind, TokenKind::Punct(b'(')) {
            return Ok(false);
        }
        let schema = route.row.unwrap_or_default();
        let mut depth = 1_usize;
        let mut first = true;
        let mut property = false;
        loop {
            let token = lexer.next()?;
            // COALESCE evaluates its arguments left to right. In particular,
            // a failing percentile/deviation in a later argument must not be
            // evaluated after an earlier non-NULL value already won.
            if !property
                && (collected_aggregate_at(token, &lexer)?
                    || aggregate_postfix_at(token, &lexer)?
                    || parenthesized_postfix_at(token, &lexer)?)
            {
                return Ok(true);
            }
            // As for CASE, a local may be an element or collection. Its
            // value/property reads must be evaluated in this argument's
            // scope, after earlier non-NULL arguments have been considered.
            if matches!(token.kind, TokenKind::Word(word) if self.elements.contains(&word)) {
                return Ok(true);
            }
            if matches!(token.kind, TokenKind::Word(word)
                if schema.iter().any(|(name, kind)| name.text == word
                    && matches!(kind, GraphSetColumnType::Any | GraphSetColumnType::Vertex | GraphSetColumnType::Edge)))
                && matches!(lexer.clone().next()?.kind, TokenKind::Punct(b'.'))
            {
                return Ok(true);
            }
            if matches!(token.kind, TokenKind::Word(word)
                if ["LABELS", "TYPE", "PROPERTIES", "KEYS", "STARTNODE", "ENDNODE"]
                    .iter()
                    .any(|name| word.eq_ignore_ascii_case(name)))
                && matches!(lexer.clone().next()?.kind, TokenKind::Punct(b'('))
            {
                return Ok(true);
            }
            if first && depth == 1 {
                first = false;
                match token.kind {
                    TokenKind::Punct(b'[' | b'{') => return Ok(true),
                    TokenKind::Parameter(name)
                        if matches!(
                            self.parameter_types.get(name),
                            Some(GqlParameterType::List | GqlParameterType::Map)
                        ) =>
                    {
                        return Ok(true);
                    }
                    TokenKind::Word(word) => {
                        let next = lexer.clone().next()?.kind;
                        // A named subscript (including a later .property)
                        // needs a branch-local value scope. Lowering it to an
                        // outer scalar let would read it before COALESCE can
                        // select an earlier non-NULL argument.
                        if matches!(next, TokenKind::Punct(b'[')) {
                            return Ok(true);
                        }
                        let bare = matches!(next, TokenKind::Punct(b',' | b')'));
                        if bare
                            && (schema.iter().any(|(name, kind)| {
                                name.text == word && *kind != GraphSetColumnType::Scalar
                            }) || route.graph.is_some_and(|parser| parser.graph_element(word)))
                        {
                            return Ok(true);
                        }
                        let listing = [
                            "COLLECT",
                            "REVERSE",
                            "SPLIT",
                            "RANGE",
                            "TAIL",
                            "KEYS",
                            "LABELS",
                            "NODES",
                            "RELATIONSHIPS",
                        ];
                        if matches!(next, TokenKind::Punct(b'('))
                            && listing.iter().any(|name| word.eq_ignore_ascii_case(name))
                        {
                            return Ok(true);
                        }
                    }
                    _ => {}
                }
            }
            match token.kind {
                TokenKind::Punct(b'(' | b'[' | b'{') => depth += 1,
                TokenKind::Punct(b')' | b']' | b'}') => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(false);
                    }
                }
                TokenKind::Punct(b',') if depth == 1 => first = true,
                TokenKind::End => return Ok(false),
                _ => {}
            }
            property = matches!(token.kind, TokenKind::Punct(b'.'));
        }
    }

    /// The arguments and closing parenthesis of a value function call, after
    /// its `(`: a fixed unary function takes its value directly. COALESCE
    /// always keeps an argument vector, so one list value cannot be mistaken
    /// for several arguments. Out of line to keep the recursive frame narrow.
    #[inline(never)]
    fn value_function_call(
        &mut self,
        function: crate::GraphValueFunction,
        mut inputs: Option<&mut Vec<Projection<'a>>>,
        schema: &[(Name<'a>, GraphSetColumnType)],
        resolve: &mut Option<ValueResolver<'_, 'a>>,
        depth: usize,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        let mut arguments = Vec::new();
        loop {
            arguments.push(self.read_recursive_value(
                inputs.as_deref_mut(),
                schema,
                resolve,
                depth + 1,
            )?);
            match function.arity() {
                Some(arity) if arguments.len() == arity => break,
                None if !self.is_punct(b',') => break,
                _ => self.punct(b',', ", and the next argument")?,
            }
        }
        self.punct(b')', ")")?;
        let argument = if arguments.len() == 1 && function != crate::GraphValueFunction::Coalesce {
            arguments.pop().expect("one argument")
        } else {
            ReadValueTemplate::List(arguments)
        };
        Ok(ReadValueTemplate::Function {
            function,
            argument: Box::new(argument),
        })
    }

    /// HEAD, LAST, TAIL, RANGE or REDUCE directly followed by `(`.
    fn list_function(&self) -> Result<Option<ListFunction>, GraphPatternTextError> {
        let TokenKind::Word(word) = self.current.kind else {
            return Ok(None);
        };
        let function = [
            ("HEAD", ListFunction::Head),
            ("LAST", ListFunction::Last),
            ("TAIL", ListFunction::Tail),
            ("RANGE", ListFunction::Range),
            ("REDUCE", ListFunction::Reduce),
        ]
        .into_iter()
        .find(|(name, _)| word.eq_ignore_ascii_case(name))
        .map(|(_, function)| function);
        let Some(function) = function else {
            return Ok(None);
        };
        Ok(matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'(')).then_some(function))
    }

    /// The arguments of a list function, after `(` and before `)`. head and
    /// last are index desugars, tail a slice from 1; reduce binds its
    /// accumulator then its element, innermost last.
    #[allow(clippy::type_complexity)]
    fn list_function_call(
        &mut self,
        function: ListFunction,
        mut inputs: Option<&mut Vec<Projection<'a>>>,
        schema: &[(Name<'a>, GraphSetColumnType)],
        resolve: &mut Option<ValueResolver<'_, 'a>>,
        depth: usize,
        at: usize,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        let integer = |value: i64| -> Result<ReadValueTemplate, GraphSetTextError> {
            Ok(ReadValueTemplate::Literal(scalar(
                GqlParameterValue::Int64(value),
                at,
            )?))
        };
        let next = |parser: &mut Self,
                    inputs: Option<&mut Vec<Projection<'a>>>,
                    resolve: &mut Option<_>| {
            parser.read_recursive_value(inputs, schema, resolve, depth + 1)
        };
        Ok(match function {
            ListFunction::Head | ListFunction::Last | ListFunction::Tail => {
                self.infer_collection_parameter(GqlParameterType::List, schema)?;
                let list_at = self.current.at;
                let list = Box::new(next(self, inputs, resolve)?);
                admit_list_operand(&list, list_at)?;
                match function {
                    ListFunction::Head => ReadValueTemplate::Index {
                        list,
                        index: Box::new(integer(0)?),
                    },
                    ListFunction::Last => ReadValueTemplate::Index {
                        list,
                        index: Box::new(integer(-1)?),
                    },
                    _ => ReadValueTemplate::Slice {
                        list,
                        from: Some(Box::new(integer(1)?)),
                        to: None,
                    },
                }
            }
            ListFunction::Range => {
                let start = Box::new(next(self, inputs.as_deref_mut(), resolve)?);
                self.punct(b',', ",")?;
                let end = Box::new(next(self, inputs.as_deref_mut(), resolve)?);
                let step = if self.take(b',')? {
                    Some(Box::new(next(self, inputs, resolve)?))
                } else {
                    None
                };
                ReadValueTemplate::Range { start, end, step }
            }
            ListFunction::Reduce => {
                let accumulator = self.name()?;
                self.punct(b'=', "=")?;
                let init = Box::new(next(self, inputs.as_deref_mut(), resolve)?);
                self.punct(b',', ",")?;
                let element = self.name()?;
                self.word("IN")?;
                self.infer_collection_parameter(GqlParameterType::List, schema)?;
                let list_at = self.current.at;
                let list = Box::new(next(self, inputs.as_deref_mut(), resolve)?);
                admit_list_operand(&list, list_at)?;
                self.punct(b'|', "|")?;
                self.elements.push(accumulator.text);
                let scalar_types = self.scalar_elements.len();
                let nonnumeric_types = self.nonnumeric_elements.len();
                self.record_element_type(&list);
                self.elements.push(element.text);
                let expr = next(self, inputs, resolve);
                self.elements.truncate(self.elements.len() - 2);
                self.scalar_elements.truncate(scalar_types);
                self.nonnumeric_elements.truncate(nonnumeric_types);
                ReadValueTemplate::Reduce {
                    init,
                    list,
                    expr: Box::new(expr?),
                }
            }
        })
    }

    /// `x IN list (WHERE p)? (| e)?`, with `x` in scope only for `p` and `e`
    /// (fgdb-20foe). The scope is popped on every exit, errors included.
    #[allow(clippy::type_complexity)]
    fn element_scope(
        &mut self,
        mut inputs: Option<&mut Vec<Projection<'a>>>,
        schema: &[(Name<'a>, GraphSetColumnType)],
        resolve: &mut Option<ValueResolver<'_, 'a>>,
        depth: usize,
        projection: bool,
    ) -> Result<
        (
            ReadValueTemplate,
            Option<ReadValueTemplate>,
            Option<ReadValueTemplate>,
        ),
        GraphSetTextError,
    > {
        let element = self.name()?;
        self.word("IN")?;
        self.infer_collection_parameter(GqlParameterType::List, schema)?;
        let list_at = self.current.at;
        let list = self.read_recursive_value(inputs.as_deref_mut(), schema, resolve, depth + 1)?;
        admit_list_operand(&list, list_at)?;
        let scalar_types = self.scalar_elements.len();
        let nonnumeric_types = self.nonnumeric_elements.len();
        self.record_element_type(&list);
        self.elements.push(element.text);
        let parts = self.element_parts(inputs, schema, resolve, depth, projection);
        self.elements.pop();
        self.scalar_elements.truncate(scalar_types);
        self.nonnumeric_elements.truncate(nonnumeric_types);
        let (filter, map) = parts?;
        Ok((list, filter, map))
    }

    /// Retain a literal collection's element domain at its lexical binding,
    /// never at its spelling. NULL members are compatible with a known scalar
    /// domain; an all-NULL list has the NULL domain. Empty, heterogeneous and
    /// computed collections keep dynamic scalar admission. The separate
    /// nonnumeric proof also covers mixtures of text, Boolean, list and map
    /// values without pretending those mixtures have one scalar type.
    fn record_element_type(&mut self, list: &ReadValueTemplate) {
        use fgdb_types::CanonicalScalarKind as Kind;

        let ReadValueTemplate::List(items) = list else {
            return;
        };
        if items.is_empty() {
            return;
        }
        let mut kind = Some(Kind::Null);
        let mut nonnumeric = true;
        let mut nonnull = false;
        for item in items {
            let literal = match item {
                ReadValueTemplate::Literal(value) => Some(value.kind()),
                _ => None,
            };
            kind = match (kind, literal) {
                (Some(previous), Some(Kind::Null)) => Some(previous),
                (Some(Kind::Null), Some(next)) => Some(next),
                (Some(previous), Some(next)) if previous == next => Some(previous),
                _ => None,
            };
            match item {
                ReadValueTemplate::Literal(value) => match value.value() {
                    CanonicalScalar::Null => {}
                    CanonicalScalar::Text(_) | CanonicalScalar::Bool(_) => nonnull = true,
                    _ => nonnumeric = false,
                },
                ReadValueTemplate::List(_) | ReadValueTemplate::MapLiteral { guard: None, .. } => {
                    nonnull = true
                }
                _ => nonnumeric = false,
            }
        }
        if let Some(kind) = kind {
            self.scalar_elements.push((self.elements.len(), kind));
        }
        if nonnumeric && nonnull {
            self.nonnumeric_elements.push(self.elements.len());
        }
    }

    #[allow(clippy::type_complexity)]
    fn element_parts(
        &mut self,
        mut inputs: Option<&mut Vec<Projection<'a>>>,
        schema: &[(Name<'a>, GraphSetColumnType)],
        resolve: &mut Option<ValueResolver<'_, 'a>>,
        depth: usize,
        projection: bool,
    ) -> Result<(Option<ReadValueTemplate>, Option<ReadValueTemplate>), GraphSetTextError> {
        let filter = if self.take_word("WHERE")? {
            // A predicate parses the whole Boolean expression in every scope,
            // including the operand-only aggregate-resolution scope.
            let at = self.current.at;
            Some(if let Some(resolve) = resolve.as_mut() {
                // Composite operands and element entries (`x.age`) take let
                // slots here too, as read_scalar_value's do (fgdb-1c29d).
                let base = core::mem::replace(&mut self.let_base, depth + 1);
                let parsed = self.resolved_predicate_with_lets(&mut |parser| resolve.leaf(parser));
                self.let_base = base;
                let (operand, slots) = parsed.map_err(expression_error)?;
                self.scalar_let_value(operand, slots, at)?
            } else {
                self.read_scalar_value(inputs.as_deref_mut(), schema, at, depth + 1, false)?
            })
        } else {
            None
        };
        let map = if projection && self.take(b'|')? {
            Some(self.read_recursive_value(inputs, schema, resolve, depth + 1)?)
        } else {
            None
        };
        Ok((filter, map))
    }

    /// `ANY`, `ALL`, `NONE` or `SINGLE` opening `(x IN ...`: the same
    /// lookahead that keeps RETURN/WITH from reading `all(` as `ALL`.
    fn list_quantifier(&self) -> Result<Option<crate::GraphListQuantifier>, GraphPatternTextError> {
        use crate::GraphListQuantifier as Quantifier;
        if !self.starts_list_quantifier()? {
            return Ok(None);
        }
        let TokenKind::Word(word) = self.current.kind else {
            return Ok(None);
        };
        let kind = [
            ("ANY", Quantifier::Any),
            ("ALL", Quantifier::All),
            ("NONE", Quantifier::None),
            ("SINGLE", Quantifier::Single),
        ]
        .into_iter()
        .find(|(name, _)| word.eq_ignore_ascii_case(name))
        .map(|(_, kind)| kind);
        Ok(kind)
    }

    /// Whether a pattern comprehension starts here (fgdb-7nwox): `[`, an
    /// optional `name =`, then a node pattern a relationship follows. A bare
    /// `--` must reach a node or an arrow head, so `[(x) - -1]` stays
    /// arithmetic.
    fn starts_pattern_comprehension(&self) -> Result<bool, GraphPatternTextError> {
        pattern_comprehension_follows(self.current.kind, &self.lexer)
    }

    /// A named witness value in the plain prepared-pattern column surface.
    /// Reuse the row compiler's lexical proof and scoped pattern/predicate
    /// parser; only the projection is restricted to one declared binding.
    pub(in crate::graph_text) fn named_pattern_comprehension_column(
        &mut self,
    ) -> Result<Option<(Name<'a>, usize)>, GraphPatternTextError> {
        if !self.starts_pattern_comprehension()? {
            return Ok(None);
        }
        let scope = self.syntax.scopes.len();
        self.advance()?;
        self.scope(ScopeKind::Collect, ScopeForm::Comprehension)?;
        self.punct(b'|', "| before a pattern comprehension value")?;
        let element = self.name()?;
        let body = &self.syntax.scopes[scope].body;
        if !body.variables.iter().any(|name| name.text == element.text)
            && !body
                .edges
                .iter()
                .any(|edge| edge.variable.is_some_and(|name| name.text == element.text))
            && !body.filters.iter().any(
                |filter| matches!(filter, Filter::PathCapture(name) if name.text == element.text),
            )
        {
            return Err(error(
                element.at,
                GraphPatternTextErrorKind::UnknownVariable,
            ));
        }
        self.syntax.scopes[scope].element = Some(element);
        self.punct(b']', "] after a pattern comprehension")?;
        Ok(Some((element, scope)))
    }

    /// Whether a pattern count starts here: `COUNT {`, a count subquery, or
    /// an existence test read as a value, `EXISTS {` or `exists(` and a
    /// pattern (`RETURN exists((n)-->()) AS out`). `size((n)-->())`, the
    /// openCypher 9 pattern expression inside size(), stays refused: the
    /// openCypher TCK requires a SyntaxError for it (List6 [6]). Only lexical
    /// lookahead: nothing is consumed.
    pub(in crate::graph_text) fn starts_pattern_count(
        &self,
    ) -> Result<bool, GraphPatternTextError> {
        let mut lexer = self.lexer.clone();
        // A label or type spelled COUNT or EXISTS before its property map
        // (`CREATE (:Count {c: 1})` after a WITH) is no subquery: braces that
        // hold `key:` or nothing are a map, which no subquery body starts as.
        let subquery_body = |mut lexer: Lexer<'a>| -> Result<bool, GraphPatternTextError> {
            Ok(match lexer.next()?.kind {
                TokenKind::Punct(b'}') => false,
                TokenKind::Word(_) | TokenKind::DelimitedKeyword(_) => {
                    !matches!(lexer.next()?.kind, TokenKind::Punct(b':'))
                }
                _ => true,
            })
        };
        if self.is_word("COUNT") {
            return Ok(
                matches!(lexer.next()?.kind, TokenKind::Punct(b'{')) && subquery_body(lexer)?
            );
        }
        // A bare pattern in a Boolean position (boolean_operand_at).
        if self.boolean_operand_at == self.current.at && self.is_punct(b'(') {
            return crate::graph_text::scoped::pattern_predicate_follows(
                self.current.kind,
                &mut lexer,
            );
        }
        if !self.is_word("EXISTS") {
            return Ok(false);
        }
        match lexer.next()?.kind {
            TokenKind::Punct(b'{') => subquery_body(lexer),
            TokenKind::Punct(b'(') => {
                let first = lexer.next()?;
                crate::graph_text::scoped::pattern_predicate_follows(first.kind, &mut lexer)
            }
            _ => Ok(false),
        }
    }

    /// A pattern count over the MATCH bindings of a graph projection: the
    /// pattern is a Collect scope, as an existence predicate's is
    /// (existence_body), and the count is the size of its witness list, one
    /// entry per witness. It takes either form EXISTS takes, and the bare
    /// pattern a Boolean position takes (boolean_operand_at). An existence
    /// test is that size being positive.
    fn pattern_count(
        &mut self,
        inputs: &mut Vec<Projection<'a>>,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        let at = self.current.at;
        let scope = self.syntax.scopes.len();
        let bare = self.boolean_operand_at == at && self.is_punct(b'(');
        let exists = bare || self.take_word("EXISTS")?;
        if !exists {
            self.word("COUNT")?;
        }
        if bare {
            self.scope(ScopeKind::Collect, ScopeForm::Pattern)?;
        } else if exists && self.take(b'(')? {
            self.scope(ScopeKind::Collect, ScopeForm::Pattern)?;
            self.punct(b')', ")")?;
        } else {
            self.punct(b'{', "{")?;
            self.scope(ScopeKind::Collect, ScopeForm::Clause)?;
        }
        // A list comprehension, quantifier or reduce local varies within the
        // row, and the count is gathered once per row (pattern_comprehension).
        if let Some(local) = self.syntax.scopes[scope].find_name(&|name| {
            (self.elements.iter()).any(|element| !element.is_empty() && *element == name.text)
        }) {
            return Err(GraphSetTextError {
                offset: local.at,
                kind: GraphSetTextErrorKind::Pattern(GraphPatternTextErrorKind::Expected(
                    "a pattern count that reads no enclosing comprehension local",
                )),
            });
        }
        let column = self.projection_slot(
            inputs,
            Projection {
                variable: Name { text: "", at },
                property: None,
                path: None,
                collect: Some(scope),
            },
        )?;
        let size = ReadValueTemplate::Size(Box::new(ReadValueTemplate::Column(column)));
        Ok(if exists {
            let zero =
                GqlScalarParameter::new(CanonicalScalar::Int(0)).expect("zero is a bounded scalar");
            ReadValueTemplate::Ordered {
                comparison: crate::algebra::IntegerComparison::Greater,
                left: Box::new(size),
                right: Box::new(ReadValueTemplate::Literal(zero)),
            }
        } else {
            size
        })
    }

    /// The locals of Collect scope `scope` that the projection after `|`
    /// reads: its path, or vertices/relationships the pattern introduces.
    /// Keep their first-reference order so one witness tuple binds each name
    /// once; no locals means each witness only contributes a NULL placeholder.
    fn comprehension_elements(&self, scope: usize) -> Result<Vec<Name<'a>>, GraphPatternTextError> {
        let body = &self.syntax.scopes[scope].body;
        let local = |word: &str| {
            !word.starts_with(Self::ANONYMOUS_PREFIX)
                && !self.syntax.variables.iter().any(|outer| outer.text == word)
                && (body.variables.iter().any(|name| name.text == word)
                    || body
                        .edges
                        .iter()
                        .any(|edge| edge.variable.is_some_and(|name| name.text == word))
                    || body.filters.iter().any(
                        |filter| matches!(filter, Filter::PathCapture(path) if path.text == word),
                    ))
        };
        let mut lexer = self.lexer.clone();
        let mut token = self.current;
        let mut depth = 0_usize;
        let mut after_dot = false;
        let mut elements: Vec<Name<'a>> = Vec::new();
        loop {
            match token.kind {
                TokenKind::End => break,
                TokenKind::Punct(b'(' | b'[' | b'{') => depth += 1,
                TokenKind::Punct(b']') if depth == 0 => break,
                TokenKind::Punct(b')' | b']' | b'}') => depth = depth.saturating_sub(1),
                TokenKind::Word(word)
                    if !after_dot
                        && local(word)
                        && !elements.iter().any(|seen| seen.text == word) =>
                {
                    self.capacity(
                        elements.len(),
                        MAX_PATTERN_VERTICES,
                        crate::algebra::PatternLimitDimension::Columns,
                    )?;
                    elements.push(Name {
                        text: word,
                        at: token.at,
                    });
                }
                _ => {}
            }
            after_dot = matches!(token.kind, TokenKind::Punct(b'.'));
            token = lexer.next()?;
        }
        Ok(elements)
    }

    /// openCypher pattern comprehension (fgdb-7nwox) over the MATCH bindings
    /// of a graph projection: `[p = (n)-->(m) WHERE pred | expr]`. The
    /// pattern is a Collect scope, which gathers one element per witness, in
    /// enumeration order, into a list column: the local `expr` reads, a tuple
    /// when it reads several, or NULL when it reads none. The list maps through
    /// `expr` with the locals bound through the ordinary value evaluator. A
    /// direct single-local projection keeps its existing compact path, and an
    /// empty match is the empty list, never NULL.
    fn pattern_comprehension(
        &mut self,
        inputs: &mut Vec<Projection<'a>>,
        schema: &[(Name<'a>, GraphSetColumnType)],
        resolve: &mut Option<ValueResolver<'_, 'a>>,
        depth: usize,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        let at = self.current.at;
        self.advance()?;
        let scope = self.syntax.scopes.len();
        self.scope(ScopeKind::Collect, ScopeForm::Comprehension)?;
        // The comprehension is gathered once per row, but a list
        // comprehension, quantifier or reduce local varies within the row:
        // `[x IN nodes(p) | size([(x)-->() | 1])]` would read the row's x
        // for every element. Refuse it typed (TCK Pattern2 [7]).
        if let Some(local) = self.syntax.scopes[scope].find_name(&|name| {
            (self.elements.iter()).any(|element| !element.is_empty() && *element == name.text)
        }) {
            return Err(GraphSetTextError {
                offset: local.at,
                kind: GraphSetTextErrorKind::Pattern(GraphPatternTextErrorKind::Expected(
                    "a pattern comprehension that reads no enclosing comprehension local",
                )),
            });
        }
        let column = self.projection_slot(
            inputs,
            Projection {
                variable: Name { text: "", at },
                property: None,
                path: None,
                collect: Some(scope),
            },
        )?;
        let map =
            self.pattern_comprehension_projection(scope, Some(inputs), schema, resolve, depth)?;
        Ok(if matches!(map, ReadValueTemplate::Local(0)) {
            ReadValueTemplate::Column(column)
        } else {
            ReadValueTemplate::Comprehension {
                list: Box::new(ReadValueTemplate::Column(column)),
                filter: None,
                map: Some(Box::new(map)),
            }
        })
    }
    /// Bind the locals of one native Collect witness while parsing its map.
    /// The graph owner reads graph projections; a carried-row owner reads its
    /// unchanged row namespace after identity correlation. Both use the same
    /// tuple capture and value grammar, including NULL projection results.
    fn pattern_comprehension_projection(
        &mut self,
        scope: usize,
        inputs: Option<&mut Vec<Projection<'a>>>,
        schema: &[(Name<'a>, GraphSetColumnType)],
        resolve: &mut Option<ValueResolver<'_, 'a>>,
        depth: usize,
    ) -> Result<ReadValueTemplate, GraphSetTextError> {
        let elements = self.comprehension_elements(scope)?;
        let tuple = elements.len() > 1;
        if tuple {
            self.syntax.scopes[scope].tuple = Some(elements.clone());
        } else {
            self.syntax.scopes[scope].element = elements.first().copied();
        }
        self.punct(b'|', "| and the projection of a pattern comprehension")?;
        let outer = self.elements.len();
        if tuple {
            // The comprehension supplies one tuple local. Let then extends
            // that same row by each field, in first-reference order, exactly
            // matching the parser's local offsets even inside nested lists.
            self.elements.push("");
            self.elements.extend(elements.iter().map(|name| name.text));
        } else {
            self.elements
                .push(elements.first().map_or("", |name| name.text));
        }
        let map = self.read_recursive_value(inputs, schema, resolve, depth + 1);
        self.elements.truncate(outer);
        let mut map = map?;
        self.punct(b']', "]")?;
        if tuple {
            let values = (0..elements.len())
                .map(|index| ReadValueTemplate::Index {
                    list: Box::new(ReadValueTemplate::Local(0)),
                    index: Box::new(ReadValueTemplate::Literal(
                        GqlScalarParameter::new(CanonicalScalar::Int(index as i64))
                            .expect("bounded tuple field index"),
                    )),
                })
                .collect();
            map = ReadValueTemplate::Let {
                values,
                body: Box::new(map),
            };
        }
        Ok(map)
    }
}

impl BoundSetTextInput {
    /// Derive every imported join operand once per leading occurrence. The
    /// caller removes these private cells after equality filtering, leaving
    /// every previously compiled CREATE/RETURN column at its original slot.
    pub(crate) fn bind_row_fields(
        &self,
        input: PreparedGraphSet,
        values: &[GqlParameterValue],
    ) -> Result<PreparedGraphSet, GraphSetTextError> {
        if self.row_fields.is_empty() {
            return Ok(input);
        }
        let mut projection: Vec<_> = input
            .columns()
            .iter()
            .enumerate()
            .map(|(column, name)| {
                GraphSetProjection::new(name.clone(), GraphSetValue::Column(column))
            })
            .collect();
        for value in &self.row_fields {
            let mut ordinal = projection.len();
            let name = loop {
                let name = format!("__fg_match_key_{ordinal}");
                if projection.iter().all(|column| column.name() != name) {
                    break name;
                }
                ordinal += 1;
            };
            projection.push(GraphSetProjection::new(
                name,
                bind_read_value(value, values)?,
            ));
        }
        input
            .project_ordered_output(projection)
            .map_err(|kind| GraphSetTextError {
                offset: self.return_at,
                kind: GraphSetTextErrorKind::ProjectionBuild(kind),
            })
    }

    pub(crate) fn parameter_schema(&self) -> &[GqlParameterSpec] {
        &self.parameters
    }
    pub(crate) fn checked_arguments(
        &self,
        arguments: &GqlParameters,
    ) -> Result<Vec<GqlParameterValue>, GraphPatternTextError> {
        if let Some(selection) = &self.selection {
            return selection.checked_arguments(arguments);
        }
        crate::graph_text::checked_parameter_values(
            &self.parameters,
            &self.parameter_offsets,
            self.return_at,
            arguments,
        )
    }

    /// Only callers that checked the COMPLETE native argument table may use
    /// this path. Shared grouped terminals need that same table for HAVING/page.
    pub(crate) fn bind_values(
        &self,
        values: &[GqlParameterValue],
    ) -> Result<PreparedGraphSet, GraphSetTextError> {
        let owned = self
            .owned
            .as_deref()
            .map(|(columns, types)| PreparedGraphSet::owned(columns.clone(), types.clone()));
        let mut input = match owned {
            // A chained write reads the previous write's rows, filled by the
            // executing host; there is no graph source to bind.
            Some(owned) if self.selection.is_none() => owned,
            None if self.leading.is_empty() && !self.singleton => self
                .selection
                .as_ref()
                .expect("graph source")
                .bind_values(values)?
                .into(),
            // A chained write's MATCH (`WITH p UNWIND $ids AS id MATCH (t {id:
            // id}) CREATE (p)-[:R]->(t)`) joins the previous write's rows as
            // a leading UNWIND's rows join one.
            owned => {
                let start = owned.unwrap_or_else(PreparedGraphSet::singleton);
                let mut leading = bind_stages(start, &self.leading, values)?;
                if let Some(selection) = &self.selection {
                    let imported_width = leading.column_types().len();
                    leading = self.bind_row_fields(leading, values)?;
                    let width = leading.column_types().len();
                    leading = leading
                        .cross_join(selection.bind_values(values)?.into())
                        .map_err(|kind| GraphSetTextError {
                            offset: self.return_at,
                            kind: GraphSetTextErrorKind::SetBuild(kind),
                        })?;
                    let mut code = Vec::new();
                    for &correlation in &self.correlations {
                        let (left, right) = match correlation {
                            crate::set_text::BoundCorrelation::Column { left, right } => (
                                crate::GraphSetOperand::Column(left),
                                crate::GraphSetOperand::Column(width + right),
                            ),
                            crate::set_text::BoundCorrelation::Identity { left, right, text } => (
                                crate::GraphSetOperand::Column(left),
                                crate::GraphSetOperand::IdentityColumn {
                                    column: width + right,
                                    text,
                                },
                            ),
                        };
                        code.push(crate::GraphSetPredicateOp::Compare {
                            left,
                            comparison: IntegerComparison::Equal,
                            right,
                        });
                        if code.len() > 1 {
                            code.push(crate::GraphSetPredicateOp::And);
                        }
                    }
                    if !code.is_empty() {
                        leading = leading.filter(&code).map_err(|kind| GraphSetTextError {
                            offset: self.return_at,
                            kind: GraphSetTextErrorKind::FilterBuild(kind),
                        })?;
                    }
                    if !self.row_fields.is_empty() {
                        let projection = (0..imported_width)
                            .chain(width..leading.column_types().len())
                            .enumerate()
                            .map(|(output, column)| {
                                // The preexisting cross product permits names
                                // shared by its children. These are private input
                                // cells, so give them unique compiler names before
                                // the public projection restores user aliases.
                                GraphSetProjection::new(
                                    format!("__fg_match_input_{output}"),
                                    GraphSetValue::Column(column),
                                )
                            })
                            .collect();
                        leading = leading.project_ordered_output(projection).map_err(|kind| {
                            GraphSetTextError {
                                offset: self.return_at,
                                kind: GraphSetTextErrorKind::ProjectionBuild(kind),
                            }
                        })?;
                    }
                }
                leading
            }
        };
        if let Some(projection) = &self.projection {
            input = bind_projection(input, projection, self.quantifier, values, self.return_at)?;
        }
        bind_stages(input, &self.pipeline, values)
    }
}

pub(super) fn bind_stages(
    mut input: PreparedGraphSet,
    stages: &[ReadStageTemplate],
    values: &[GqlParameterValue],
) -> Result<PreparedGraphSet, GraphSetTextError> {
    for stage in stages {
        input = match stage {
            ReadStageTemplate::Arguments { columns, types } => {
                PreparedGraphSet::arguments(columns.clone(), types.clone()).map_err(|kind| {
                    GraphSetTextError {
                        offset: 0,
                        kind: GraphSetTextErrorKind::ProjectionBuild(kind),
                    }
                })?
            }
            ReadStageTemplate::RestoreArguments {
                at,
                columns,
                types,
                imports,
                insert_at,
            } => {
                let width = input.column_types().len();
                let names = input.columns().to_vec();
                let arguments = PreparedGraphSet::arguments(columns.clone(), types.clone())
                    .and_then(|arguments| {
                        arguments.project_ordered_output(
                            imports
                                .iter()
                                .map(|&column| {
                                    GraphSetProjection::new(
                                        columns[column].clone(),
                                        GraphSetValue::Column(column),
                                    )
                                })
                                .collect(),
                        )
                    })
                    .map_err(|kind| GraphSetTextError {
                        offset: *at,
                        kind: GraphSetTextErrorKind::ProjectionBuild(kind),
                    })?;
                let joined = input
                    .cross_join(arguments)
                    .map_err(|kind| GraphSetTextError {
                        offset: *at,
                        kind: GraphSetTextErrorKind::SetBuild(kind),
                    })?;
                // Keep private boundary columns behind the visible imports.
                // Ordered projection preserves the body's explicit row order.
                let projection = (0..*insert_at)
                    .map(|column| (names[column].clone(), column))
                    .chain(
                        imports
                            .iter()
                            .enumerate()
                            .map(|(index, &column)| (columns[column].clone(), width + index)),
                    )
                    .chain((*insert_at..width).map(|column| (names[column].clone(), column)))
                    .map(|(name, column)| {
                        GraphSetProjection::new(name, GraphSetValue::Column(column))
                    })
                    .collect();
                joined
                    .project_ordered_output(projection)
                    .map_err(|kind| GraphSetTextError {
                        offset: *at,
                        kind: GraphSetTextErrorKind::ProjectionBuild(kind),
                    })?
            }
            ReadStageTemplate::Aggregate { at, stage } => stage.bind(input, values, *at)?,
            // Only the CSV chain binder constructs this validated first
            // stage. It retains the same one-column schema and source order
            // as UNWIND, without making the entire relation a list value.
            ReadStageTemplate::InputRows { name } => {
                PreparedGraphSet::ordered_owned(vec![name.clone()], vec![GraphSetColumnType::Any])
            }
            ReadStageTemplate::Unwind { at, name, value } => input
                .unwind(name.clone(), bind_unwind_value(value, values)?)
                .map_err(|kind| GraphSetTextError {
                    offset: *at,
                    kind: GraphSetTextErrorKind::ProjectionBuild(kind),
                })?,
            ReadStageTemplate::Call {
                at,
                namespace,
                name,
                arguments,
                names,
                outputs,
                vertices,
                graph_projection,
                catalog_symbols,
                ..
            } => {
                let mut bound = Vec::with_capacity(arguments.len());
                for argument in arguments {
                    bound.push(bind_read_value(argument, values)?);
                }
                input
                    .procedure_call_with_catalog(
                        namespace.clone(),
                        name.clone(),
                        bound,
                        names.clone(),
                        outputs.clone(),
                        vertices.clone(),
                        graph_projection.as_deref().copied(),
                        catalog_symbols.clone(),
                    )
                    .map_err(|kind| GraphSetTextError {
                        offset: *at,
                        kind: GraphSetTextErrorKind::ProjectionBuild(kind),
                    })?
            }
            ReadStageTemplate::Project {
                at,
                projection,
                quantifier,
            } => bind_projection(input, projection, *quantifier, values, *at)?,
            ReadStageTemplate::Filter { at, code } => {
                let code = pipeline::bind_filter(code, Some(values))?;
                input.filter(&code).map_err(|kind| GraphSetTextError {
                    offset: *at,
                    kind: GraphSetTextErrorKind::FilterBuild(kind),
                })?
            }
            ReadStageTemplate::Page {
                at,
                order,
                offset,
                count,
                computed,
            } => {
                let visible = computed.as_ref().map(|projection| projection.visible);
                if let Some(computed) = computed {
                    let mut projection: Vec<_> = input
                        .columns()
                        .iter()
                        .enumerate()
                        .map(|(column, name)| {
                            GraphSetProjection::new(name.clone(), GraphSetValue::Column(column))
                        })
                        .collect();
                    for value in &computed.values {
                        let mut ordinal = projection.len();
                        let name = loop {
                            let name = format!("__fg_order_{ordinal}");
                            if projection.iter().all(|column| column.name() != name) {
                                break name;
                            }
                            ordinal += 1;
                        };
                        projection.push(GraphSetProjection::new(
                            name,
                            bind_read_value(value, values)?,
                        ));
                    }
                    input = input
                        .project(projection, crate::GraphSetQuantifier::All)
                        .map_err(|kind| GraphSetTextError {
                            offset: *at,
                            kind: GraphSetTextErrorKind::ProjectionBuild(kind),
                        })?;
                }
                if !order.is_empty() {
                    input = input
                        .with_order_by(order)
                        .map_err(|kind| GraphSetTextError {
                            offset: *at,
                            kind: GraphSetTextErrorKind::OrderBuild(kind),
                        })?;
                }
                input = input.with_page(
                    pipeline::page_value(offset, values)?,
                    count
                        .as_ref()
                        .map(|count| pipeline::page_value(count, values))
                        .transpose()?,
                );
                if let Some(visible) = visible {
                    let projection = input.columns()[..visible]
                        .iter()
                        .enumerate()
                        .map(|(column, name)| {
                            GraphSetProjection::new(name.clone(), GraphSetValue::Column(column))
                        })
                        .collect();
                    input = input.project_ordered_output(projection).map_err(|kind| {
                        GraphSetTextError {
                            offset: *at,
                            kind: GraphSetTextErrorKind::ProjectionBuild(kind),
                        }
                    })?;
                }
                input
            }
        };
    }
    Ok(input)
}

fn bind_projection(
    input: PreparedGraphSet,
    projection: &[ReadProjectionTemplate],
    quantifier: crate::GraphSetQuantifier,
    values: &[GqlParameterValue],
    at: usize,
) -> Result<PreparedGraphSet, GraphSetTextError> {
    let mut columns = Vec::new();
    for output in projection {
        let value = bind_read_value(&output.value, values)?;
        columns.push(GraphSetProjection::new(output.name.clone(), value));
    }
    input
        .project(columns, quantifier)
        .map_err(|kind| GraphSetTextError {
            offset: at,
            kind: GraphSetTextErrorKind::ProjectionBuild(kind),
        })
}

/// Preserve the parameter's declared nullable domain instead of deriving its
/// schema from a NULL payload. Both row and aggregate projections share this
/// lowering after their complete argument maps have passed type admission.
pub(in crate::graph_text) fn bind_read_parameter(
    value: &GqlParameterValue,
    at: usize,
    null_type: GraphSetColumnType,
) -> Result<GraphSetValue, GraphPatternTextError> {
    Ok(match value {
        GqlParameterValue::List(value) => {
            if value.canonical_bytes().len() > crate::algebra::MAX_SCALAR_PREDICATE_BYTES {
                return Err(error(at, GraphPatternTextErrorKind::ScalarLiteral));
            }
            GraphSetValue::Value(value.value().clone())
        }
        GqlParameterValue::Map(value) => GraphSetValue::Value(value.value().clone()),
        value => {
            let value = scalar(value.clone(), at)?;
            if null_type != GraphSetColumnType::Scalar
                && matches!(value.value(), CanonicalScalar::Null)
            {
                GraphSetValue::TypedNull(null_type)
            } else {
                GraphSetValue::Literal(value)
            }
        }
    })
}

/// A direct UNWIND list argument is a row source, not one predicate operand.
/// Only that source position may consume the larger admitted document. Every
/// nested expression and every other use of the same parameter still binds
/// through `bind_read_parameter`, which checks its cap before copying it.
fn bind_unwind_value(
    value: &ReadValueTemplate,
    values: &[GqlParameterValue],
) -> Result<GraphSetValue, GraphSetTextError> {
    if let ReadValueTemplate::Parameter { index, .. } = value
        && let GqlParameterValue::List(value) = &values[*index]
    {
        return Ok(GraphSetValue::Value(value.value().clone()));
    }
    bind_read_value(value, values)
}

pub(in crate::graph_text) fn bind_read_value(
    value: &ReadValueTemplate,
    values: &[GqlParameterValue],
) -> Result<GraphSetValue, GraphSetTextError> {
    Ok(match value {
        ReadValueTemplate::Column(input) => GraphSetValue::Column(*input),
        // NULL belongs to every type: a NULL value is dynamically typed, so a
        // later `.key` or subscript of it reads NULL (TCK Map1 [2], Null1 [5]).
        ReadValueTemplate::Literal(value) if matches!(value.value(), CanonicalScalar::Null) => {
            GraphSetValue::TypedNull(GraphSetColumnType::Any)
        }
        ReadValueTemplate::Literal(value) => GraphSetValue::Literal(value.clone()),
        ReadValueTemplate::Parameter {
            index,
            at,
            null_type,
        } => bind_read_parameter(&values[*index], *at, *null_type)?,
        ReadValueTemplate::Integer { program, at } => GraphSetValue::Integer(
            integer::bind_integer(program, values, *at).map_err(expression_error)?,
        ),
        ReadValueTemplate::List(items) => GraphSetValue::List(
            items
                .iter()
                .map(|value| bind_read_value(value, values))
                .collect::<Result<_, _>>()?,
        ),
        ReadValueTemplate::Index { list, index } => GraphSetValue::Index {
            list: Box::new(bind_read_value(list, values)?),
            index: Box::new(bind_read_value(index, values)?),
        },
        ReadValueTemplate::In { value, list } => GraphSetValue::In {
            value: Box::new(bind_read_value(value, values)?),
            list: Box::new(bind_read_value(list, values)?),
        },
        ReadValueTemplate::Equal { left, right } => GraphSetValue::Equal {
            left: Box::new(bind_read_value(left, values)?),
            right: Box::new(bind_read_value(right, values)?),
        },
        ReadValueTemplate::Ordered {
            comparison,
            left,
            right,
        } => GraphSetValue::Ordered {
            comparison: *comparison,
            left: Box::new(bind_read_value(left, values)?),
            right: Box::new(bind_read_value(right, values)?),
        },
        ReadValueTemplate::Temporal {
            function,
            argument,
            zones,
        } => GraphSetValue::Temporal {
            function: *function,
            argument: Box::new(bind_read_value(argument, values)?),
            zones: zones.clone(),
        },
        ReadValueTemplate::Function { function, argument } => GraphSetValue::Function {
            function: *function,
            argument: Box::new(bind_read_value(argument, values)?),
        },
        ReadValueTemplate::ElementMetadata {
            kind,
            value,
            catalog,
        } => GraphSetValue::ElementMetadata {
            kind: *kind,
            value: Box::new(bind_read_value(value, values)?),
            catalog: catalog.bind(),
        },
        ReadValueTemplate::Case { arms, otherwise } => GraphSetValue::Case {
            arms: arms
                .iter()
                .map(|(condition, value)| -> Result<_, GraphSetTextError> {
                    Ok((
                        bind_read_value(condition, values)?,
                        bind_read_value(value, values)?,
                    ))
                })
                .collect::<Result<_, _>>()?,
            otherwise: otherwise
                .as_deref()
                .map(|value| bind_read_value(value, values).map(Box::new))
                .transpose()?,
        },
        ReadValueTemplate::Size(value) => {
            GraphSetValue::Size(Box::new(bind_read_value(value, values)?))
        }
        ReadValueTemplate::Local(offset) => GraphSetValue::Local(*offset),
        ReadValueTemplate::Random { site, scope } => GraphSetValue::Random {
            site: *site,
            scope: *scope,
        },
        ReadValueTemplate::Comprehension { list, filter, map } => {
            let part = |part: &Option<Box<ReadValueTemplate>>| {
                part.as_deref()
                    .map(|part| bind_read_value(part, values).map(Box::new))
                    .transpose()
            };
            GraphSetValue::Comprehension {
                list: Box::new(bind_read_value(list, values)?),
                filter: part(filter)?,
                map: part(map)?,
            }
        }
        ReadValueTemplate::Quantifier {
            kind,
            list,
            predicate,
        } => GraphSetValue::Quantifier {
            kind: *kind,
            list: Box::new(bind_read_value(list, values)?),
            predicate: Box::new(bind_read_value(predicate, values)?),
        },
        ReadValueTemplate::Slice { list, from, to } => {
            let part = |part: &Option<Box<ReadValueTemplate>>| {
                part.as_deref()
                    .map(|part| bind_read_value(part, values).map(Box::new))
                    .transpose()
            };
            GraphSetValue::Slice {
                list: Box::new(bind_read_value(list, values)?),
                from: part(from)?,
                to: part(to)?,
            }
        }
        ReadValueTemplate::Range { start, end, step } => GraphSetValue::Range {
            start: Box::new(bind_read_value(start, values)?),
            end: Box::new(bind_read_value(end, values)?),
            step: step
                .as_deref()
                .map(|step| bind_read_value(step, values).map(Box::new))
                .transpose()?,
        },
        ReadValueTemplate::Reduce { init, list, expr } => GraphSetValue::Reduce {
            init: Box::new(bind_read_value(init, values)?),
            list: Box::new(bind_read_value(list, values)?),
            expr: Box::new(bind_read_value(expr, values)?),
        },
        ReadValueTemplate::MapLiteral {
            keys,
            values: entries,
            guard,
        } => GraphSetValue::MapLiteral {
            keys: keys.clone(),
            values: entries
                .iter()
                .map(|value| bind_read_value(value, values))
                .collect::<Result<_, _>>()?,
            guard: guard
                .as_deref()
                .map(|guard| bind_read_value(guard, values).map(Box::new))
                .transpose()?,
        },
        ReadValueTemplate::MapGet { map, key, property } => GraphSetValue::MapGet {
            map: Box::new(bind_read_value(map, values)?),
            key: key.clone(),
            property: property.bind(),
        },
        ReadValueTemplate::MapOverlay {
            base,
            keys,
            values: entries,
        } => GraphSetValue::MapOverlay {
            base: Box::new(bind_read_value(base, values)?),
            keys: keys.clone(),
            values: entries
                .iter()
                .map(|value| bind_read_value(value, values))
                .collect::<Result<_, _>>()?,
        },
        ReadValueTemplate::Keys(map) => {
            GraphSetValue::Keys(Box::new(bind_read_value(map, values)?))
        }
        ReadValueTemplate::Let {
            values: slots,
            body,
        } => GraphSetValue::Let {
            values: slots
                .iter()
                .map(|value| bind_read_value(value, values))
                .collect::<Result<_, _>>()?,
            body: Box::new(bind_read_value(body, values)?),
        },
    })
}

#[cfg(test)]
mod graph_scope_tests {
    use super::*;
    use crate::algebra::{GraphValue, GraphValueRow};
    use crate::{
        GqlExecutionStats, GqlQueryError, GqlQueryExecution, GqlQueryPolicy, PreparedGraphSetText,
    };

    fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        match (kind, name) {
            (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(RelationId(1))),
            _ => None,
        }
    }

    fn check_schema(text: &str, expected: &[GraphSetColumnType]) {
        let prepared = PreparedGraphSetText::prepare(text, symbols).unwrap();
        assert_eq!(prepared.column_types(), expected, "{text}");
        assert_eq!(
            prepared
                .bind_parameters(&GqlParameters::new())
                .unwrap()
                .column_types(),
            expected,
            "{text}"
        );
    }

    #[test]
    fn metadata_scalars_keep_their_types_through_filters_and_alias_shadowing() {
        for text in [
            "MATCH p = (a)-[:R]->{1,2}(b) WITH path_length(p) AS hops \
             WHERE hops > 0 ORDER BY hops DESC LIMIT 1 RETURN hops + 1 AS score",
            "MATCH p = (a)-[:R]->{1,2}(b) WITH path_length(p) AS p RETURN p + 1 AS score",
            "MATCH (a)-[e:R]->(b) WITH type(e) AS name RETURN upper(name) AS value",
        ] {
            check_schema(text, &[GraphSetColumnType::Scalar]);
        }
        check_schema(
            "MATCH p = (a)-[:R]->{1,2}(b) WITH p AS route, nodes(p) AS vertices, \
             edges(p) AS relationships RETURN route, vertices, relationships",
            &[
                GraphSetColumnType::Path,
                GraphSetColumnType::Vertices,
                GraphSetColumnType::Edges,
            ],
        );
        check_schema(
            "MATCH (a) WITH labels(a) AS names RETURN names",
            &[GraphSetColumnType::List],
        );
    }

    #[test]
    fn wildcards_and_implicit_unwind_preserve_named_graph_bindings() {
        for terminal in ["RETURN *", "WITH * RETURN *"] {
            check_schema(
                &format!("MATCH p = (a)-[:R]->{{1,2}}(b) {terminal}"),
                &[
                    GraphSetColumnType::Vertex,
                    GraphSetColumnType::Vertex,
                    GraphSetColumnType::Path,
                ],
            );
            check_schema(
                &format!("MATCH (a)-[e:R]->(b) {terminal}"),
                &[
                    GraphSetColumnType::Vertex,
                    GraphSetColumnType::Vertex,
                    GraphSetColumnType::Edge,
                ],
            );
        }
        check_schema(
            "MATCH (a)-[e:R]->(b) UNWIND [1] AS value RETURN e, value",
            &[GraphSetColumnType::Edge, GraphSetColumnType::Any],
        );
        check_schema(
            "MATCH p = (a)-[:R]->{1,2}(b) UNWIND [1] AS value RETURN p, value",
            &[GraphSetColumnType::Path, GraphSetColumnType::Any],
        );
        let prepared =
            PreparedGraphSetText::prepare("MATCH ()-[e:R]->() WITH * RETURN *", symbols).unwrap();
        assert_eq!(prepared.columns(), &["e".to_owned()]);
        assert_eq!(prepared.column_types(), &[GraphSetColumnType::Edge]);
        assert!(prepared.bind_parameters(&GqlParameters::new()).is_ok());
    }

    #[test]
    fn bulk_list_sources_do_not_enlarge_predicate_or_expression_operands() {
        let values: Vec<_> = (0..5_000)
            .map(|value| GraphValue::Scalar(CanonicalScalar::Int(value)))
            .collect();
        let arguments = GqlParameters::new().with_list("rows", values).unwrap();
        let small = GqlParameters::new()
            .with_list("rows", vec![GraphValue::Scalar(CanonicalScalar::Int(1))])
            .unwrap();
        let types = [("rows", GqlParameterType::List)];

        for text in [
            "UNWIND $rows AS row RETURN row",
            "UNWIND $rows AS row WITH row WHERE row > 2 RETURN row LIMIT 1",
        ] {
            let prepared =
                PreparedGraphSetText::prepare_with_parameter_types(text, &types, symbols).unwrap();
            let bound = prepared.bind_parameters(&arguments).unwrap();
            let output = bound
                .execute_governed(
                    GqlQueryPolicy::new(0, 10_000, 1_000_000, 1_000_000),
                    |_, _| -> Result<_, GqlQueryError<(), ()>> {
                        panic!("a parameter-only UNWIND must not open a graph source")
                    },
                    || Ok::<_, ()>(()),
                )
                .unwrap();
            let expected: Vec<_> = if text.ends_with("LIMIT 1") {
                vec![3]
            } else {
                (0..5_000).collect()
            };
            assert_eq!(
                output.value,
                expected
                    .into_iter()
                    .map(
                        |value| GraphValueRow::from_owned_values(vec![GraphValue::Scalar(
                            CanonicalScalar::Int(value)
                        )])
                    )
                    .collect::<Vec<_>>(),
                "{text}"
            );
        }
        for text in [
            "RETURN $rows AS value",
            "RETURN 1 IN $rows AS value",
            "RETURN $rows = [1] AS value",
            "RETURN size($rows) AS value",
            "UNWIND $rows AS row WITH row WHERE row IN $rows RETURN row",
            "UNWIND [$rows] AS row RETURN row",
        ] {
            let prepared =
                PreparedGraphSetText::prepare_with_parameter_types(text, &types, symbols).unwrap();
            assert!(
                prepared.bind_parameters(&small).is_ok(),
                "small control: {text}"
            );
            let error = prepared.bind_parameters(&arguments).unwrap_err();
            assert!(
                matches!(
                    error.kind,
                    GraphSetTextErrorKind::Pattern(GraphPatternTextErrorKind::ScalarLiteral)
                ),
                "large operand: {text}: {error:?}"
            );
        }
    }

    #[test]
    fn list_expression_cap_is_exact_and_checked_independently_of_transport() {
        let value = |key_bytes| {
            vec![
                GraphValue::map(vec![(
                    "x".repeat(key_bytes).into(),
                    GraphValue::Scalar(CanonicalScalar::Null),
                )])
                .unwrap(),
            ]
        };
        let framing = crate::GqlListParameter::new(value(0))
            .unwrap()
            .canonical_bytes()
            .len();
        let plan = PreparedGraphSetText::prepare_with_parameter_types(
            "RETURN $rows AS value",
            &[("rows", GqlParameterType::List)],
            symbols,
        )
        .unwrap();
        for extra in [0, 1] {
            let argument = crate::GqlListParameter::new(value(
                crate::algebra::MAX_SCALAR_PREDICATE_BYTES - framing + extra,
            ))
            .unwrap();
            assert_eq!(
                argument.canonical_bytes().len(),
                crate::algebra::MAX_SCALAR_PREDICATE_BYTES + extra
            );
            let mut arguments = GqlParameters::new();
            arguments
                .insert("rows", GqlParameterValue::List(argument))
                .unwrap();
            assert_eq!(plan.bind_parameters(&arguments).is_ok(), extra == 0);
        }
    }

    #[test]
    fn metadata_pipeline_executes_filter_page_and_arithmetic_in_written_order() {
        let query = PreparedGraphSetText::prepare(
            "MATCH p = (a)-[:R]->{0,3}(b) WITH path_length(p) AS hops \
             WHERE hops > 0 ORDER BY hops DESC SKIP 1 LIMIT 1 RETURN hops + 10 AS score",
            symbols,
        )
        .unwrap()
        .bind_parameters(&GqlParameters::new())
        .unwrap();
        // Inject the native source's single path-length column to isolate the
        // row stages from graph traversal. All post-source work stays governed.
        let mut calls = 0;
        let result = query
            .execute_governed(
                GqlQueryPolicy::new(100, 100, 100_000, 100_000),
                |_, _| {
                    calls += 1;
                    Ok::<_, GqlQueryError<(), ()>>(GqlQueryExecution {
                        value: [0, 1, 3, 2]
                            .into_iter()
                            .map(|value| {
                                GraphValueRow::from_owned_values(vec![GraphValue::Scalar(
                                    CanonicalScalar::Int(value),
                                )])
                            })
                            .collect(),
                        rows: GqlExecutionStats {
                            snapshot_records: 4,
                            result_rows: 4,
                        },
                        evaluator: Default::default(),
                    })
                },
                || Ok::<_, ()>(()),
            )
            .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(
            result.value,
            vec![GraphValueRow::from_owned_values(vec![GraphValue::Scalar(
                CanonicalScalar::Int(12),
            )])]
        );
        assert_eq!(result.rows.result_rows, 1);
    }

    #[test]
    fn indexed_element_equality_preserves_domains_case_laziness_and_precedence() {
        use crate::{GraphIntegerErrorKind, GraphSetExecutionError};
        use fgdb_types::{CanonicalF64, EId, VId};

        fn int(value: i64) -> GraphValue {
            GraphValue::Scalar(CanonicalScalar::Int(value))
        }
        fn one(value: GraphValue) -> Vec<GraphValueRow> {
            vec![GraphValueRow::from_owned_values(vec![value])]
        }
        fn execute(
            text: &str,
            values: Vec<GraphValue>,
        ) -> Result<Vec<GraphValueRow>, GqlQueryError<GraphSetExecutionError<()>, ()>> {
            let parameters = GqlParameters::new().with_list("items", values).unwrap();
            let query = PreparedGraphSetText::prepare_with_parameter_types(
                text,
                &[("items", GqlParameterType::List)],
                symbols,
            )
            .unwrap_or_else(|error| panic!("{text}: {error:?}"))
            .bind_parameters(&parameters)
            .unwrap();
            query
                .execute_governed(
                    GqlQueryPolicy::new(100, 100, 100_000, 100_000),
                    |_, _| -> Result<_, GqlQueryError<(), ()>> {
                        panic!("this value fixture has no graph source")
                    },
                    || Ok::<_, ()>(()),
                )
                .map(|execution| execution.value)
        }

        let vertex = GraphValue::Vertex(VId((1_u128 << 100) | 7));
        let other = GraphValue::Vertex(VId((2_u128 << 100) | 7));
        let edge = GraphValue::Edge(EId((1_u128 << 100) | 7));
        let null = GraphValue::Scalar(CanonicalScalar::Null);
        for (left, right, equal) in [
            (vertex.clone(), vertex.clone(), Some(true)),
            (vertex.clone(), other.clone(), Some(false)),
            (edge.clone(), edge.clone(), Some(true)),
            (vertex.clone(), edge, Some(false)),
            (
                GraphValue::List(vec![int(2)].into_boxed_slice()),
                GraphValue::List(vec![int(2)].into_boxed_slice()),
                Some(true),
            ),
            (
                int(2),
                GraphValue::Scalar(CanonicalScalar::Float(CanonicalF64::new(2.0))),
                Some(true),
            ),
            (null.clone(), vertex.clone(), None),
            (vertex.clone(), null, None),
        ] {
            for (comparison, negate) in [
                ("x = xs[1]", false),
                ("xs[1] = x", false),
                ("x <> xs[1]", true),
                ("xs[1] != x", true),
            ] {
                let text = format!(
                    "WITH $items AS xs WITH xs,xs[0] AS x RETURN \
                     CASE WHEN {comparison} THEN 7 ELSE 9 END AS value"
                );
                let selected = equal.map(|value| value != negate) == Some(true);
                assert_eq!(
                    execute(&text, vec![left.clone(), right.clone()]).unwrap(),
                    one(int(if selected { 7 } else { 9 })),
                    "{text}"
                );
            }
        }

        let values = vec![vertex.clone(), vertex.clone()];
        for expression in [
            "CASE WHEN true THEN 7 WHEN x = xs[1/0] THEN 8 ELSE 9 END",
            "CASE WHEN false THEN 1/0 WHEN xs[1] = x THEN 7 ELSE 9 END",
        ] {
            let text = format!("WITH $items AS xs WITH xs,xs[0] AS x RETURN {expression} AS value");
            assert_eq!(
                execute(&text, values.clone()).unwrap(),
                one(int(7)),
                "{text}"
            );
        }
        for expression in [
            "CASE WHEN false THEN 7 WHEN x = xs[1/0] THEN 8 ELSE 9 END",
            "CASE WHEN x = xs[1] THEN 1/0 ELSE 7 END",
        ] {
            for suffix in ["", " LIMIT 0"] {
                let text = format!(
                    "WITH $items AS xs WITH xs,xs[0] AS x RETURN {expression} AS value{suffix}"
                );
                let error = execute(&text, values.clone()).unwrap_err();
                assert!(
                    matches!(&error, GqlQueryError::Source(
                        GraphSetExecutionError::Projection { error, .. }
                    ) if error.kind == GraphIntegerErrorKind::DivisionByZero),
                    "{text}: {error:?}"
                );
            }
        }

        // Arithmetic and IS retain their tighter precedence; the lookahead
        // must not route a prefix of either complete right operand.
        for (condition, values) in [
            ("x = xs[1] + 1", vec![int(5), int(4)]),
            (
                "x = xs[1] IS NULL",
                vec![GraphValue::Scalar(CanonicalScalar::Bool(false)), int(4)],
            ),
            (
                "x = xs[1] IN [1,2]",
                vec![GraphValue::Scalar(CanonicalScalar::Bool(true)), int(2)],
            ),
        ] {
            let text = format!(
                "WITH $items AS xs WITH xs,xs[0] AS x RETURN \
                 CASE WHEN {condition} THEN 7 ELSE 9 END AS value"
            );
            assert_eq!(execute(&text, values).unwrap(), one(int(7)), "{text}");
        }

        // The list-local x shadows a different outer element. Whole-value
        // comparison must read that lexical local, not the outer row column.
        let text = "WITH $items AS xs WITH xs,xs[0] AS x RETURN \
                    [x IN [xs[1]] | CASE WHEN xs[1] = x THEN 7 ELSE 9 END] AS value";
        assert_eq!(
            execute(text, vec![vertex, other]).unwrap(),
            one(GraphValue::List(vec![int(7)].into_boxed_slice()))
        );
    }

    #[test]
    fn graph_identity_aliases_are_not_reclassified_as_scalars() {
        for text in [
            "MATCH p = (a)-[:R]->{1,2}(b) WITH p AS route RETURN route + 1 AS bad",
            "MATCH (a)-[e:R]->(b) WITH e AS edge RETURN edge + 1 AS bad",
            "MATCH p = (a)-[:R]->{1,2}(b) WITH nodes(p) AS vertices \
             RETURN vertices + 1 AS bad",
        ] {
            let mut calls = 0;
            let result = PreparedGraphSetText::prepare(text, |kind, name| {
                calls += 1;
                symbols(kind, name)
            });
            assert!(result.is_err(), "{text}");
            assert_eq!(calls, 0, "{text}");
        }
    }
}
