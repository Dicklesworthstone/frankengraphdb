//! Bounded graph-pattern text preparation, not a query interpreter.
//!
//! Parse once, resolve graph names once, then bind typed numeric arguments into
//! the existing GraphPatternBuilder. Execution uses the ordinary governed GLA
//! entrypoints. This profile is separate from the legacy two-hop statement and
//! artifact contract; it never falls back to that parser after a refusal.

mod aggregate;
mod boolean;
pub(crate) mod literal;
mod map_arguments;
mod ordering;
pub(crate) mod page;
mod parameters;
mod row_fields;
mod scoped;
mod transaction_control;
pub use crate::algebra::GraphPathFunction;
use crate::algebra::{
    GlaDirection, GraphColumn, GraphMatchMode, GraphPatternBuilder, GraphValueOrder, GraphValueRow,
    IntegerComparison, MAX_PATTERN_EDGES, MAX_PATTERN_IDENTITIES, MAX_PATTERN_NAME_BYTES,
    MAX_PATTERN_PREDICATES, MAX_PATTERN_VERTICES, PatternBuildError, PreparedGraphPattern,
    VertexPredicate,
};
use crate::set_text::ReadPageNumber;
use crate::{GqlParameterSpec, GqlParameterType, GqlParameterValue, GqlParameters};
pub(crate) use aggregate::having::HavingTemplate;
pub use aggregate::{GraphAggregateTextSlot, PreparedGraphAggregateText};
use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId};
pub use map_arguments::{GqlMapArgumentError, GqlMapArgumentText, GqlTextOffsets};
use scoped::{BoundScope, ScopeSyntax};
use std::collections::{BTreeMap, BTreeSet};
pub use transaction_control::{GraphSavepointOperation, PreparedGraphTransactionControl};

/// Definition admission, not execution work or a promise of cheap matching.
pub const MAX_GRAPH_TEXT_BYTES: usize = 65_536;
/// At least two bytes a token on average, so a statement at the token limit
/// still fits the byte limit with room to spare. 24576 admits the openCypher
/// TCK's largest single statement, Create4 [2] (about 16,400 tokens).
pub const MAX_GRAPH_TEXT_TOKENS: usize = 24_576;

/// Scalar function names the shared expression compiler accepts before `(`.
/// TOUPPER, TOLOWER and SIZE are the openCypher spellings of UPPER, LOWER and
/// CHAR_LENGTH (fgdb-xakp1): a scalar is never a list, so SIZE of one is its
/// character count. A leading SIZE(...) row value keeps the list-or-text
/// Size node instead. The Boolean lowering lookahead and the compiler read
/// this one table, so a name cannot be known to one and not the other. PI()
/// and E() take no argument; ATAN2, LEFT and RIGHT take two, REPLACE three.
/// LENGTH is not here: `text_length_call` tells text's length from a path's.
const SCALAR_FUNCTIONS: [&str; 41] = [
    "ABS",
    "TOFLOAT",
    "FLOOR",
    "CEIL",
    "ROUND",
    "SQRT",
    "EXP",
    "LOG",
    "LOG10",
    "SIN",
    "COS",
    "TAN",
    "COT",
    "ASIN",
    "ACOS",
    "ATAN",
    "ATAN2",
    "DEGREES",
    "RADIANS",
    "HAVERSIN",
    "SIGN",
    "PI",
    "E",
    "COALESCE",
    "NULLIF",
    "UPPER",
    "TOUPPER",
    "LOWER",
    "TOLOWER",
    "TRIM",
    "LTRIM",
    "RTRIM",
    "SUBSTRING",
    "LEFT",
    "RIGHT",
    "REPLACE",
    "CHAR_LENGTH",
    "SIZE",
    "TOSTRING",
    "TOINTEGER",
    "TOBOOLEAN",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GraphSymbolKind {
    Relation,
    Label,
    Property,
}

/// A host catalog resolves a name in the requested domain. Returning a symbol
/// from another domain is an error, never an integer cast or a guessed name.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GraphSymbol {
    Relation(RelationId),
    Label(LabelId),
    Property(PropertyKeyId),
}

impl GraphSymbol {
    #[must_use]
    pub const fn kind(self) -> GraphSymbolKind {
        match self {
            Self::Relation(_) => GraphSymbolKind::Relation,
            Self::Label(_) => GraphSymbolKind::Label,
            Self::Property(_) => GraphSymbolKind::Property,
        }
    }
}

impl core::fmt::Debug for GraphSymbol {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:?}([REDACTED])", self.kind())
    }
}

pub const COMMON_GRAPH_SYMBOLS: &[&str] = &[
    "Person", "Agent", "Company", "User", "Account", "Device", "Post", "Comment", "Tag", "Group",
    "Member", "Admin", "Item", "Product", "Order", "Customer", "Source", "Copy", "Node", "Edge",
    "Entity", "Link", "L", "M", "N", "A", "B", "C", "KNOWS", "WORKS_AT", "SHIPS", "BACKS", "TO",
    "R", "S", "T", "RELATION", "REL",
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReverseSymbolCatalog {
    pub labels: BTreeMap<LabelId, String>,
    pub relations: BTreeMap<RelationId, String>,
    /// Host-declared names for actual property IDs. Enumeration reads the
    /// source row and refuses any visible ID missing here; this map is never
    /// treated as evidence that an unlisted property does not exist.
    pub properties: BTreeMap<PropertyKeyId, String>,
}

impl ReverseSymbolCatalog {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_label(&mut self, id: LabelId, name: impl Into<String>) {
        self.labels.insert(id, name.into());
    }

    pub fn insert_relation(&mut self, id: RelationId, name: impl Into<String>) {
        self.relations.insert(id, name.into());
    }

    pub fn insert_property(&mut self, id: PropertyKeyId, name: impl Into<String>) {
        self.properties.insert(id, name.into());
    }

    pub fn from_resolver<R: GraphSymbolResolver + ?Sized>(resolver: &mut R, text: &str) -> Self {
        if let Some(catalog) = resolver.reverse_catalog() {
            return catalog;
        }
        let mut catalog = Self::default();
        let mut probe_name = |name: &str| {
            if let Some(GraphSymbol::Label(id)) =
                resolver.resolve_symbol(GraphSymbolKind::Label, name)
            {
                catalog.insert_label(id, name);
            }
            if let Some(GraphSymbol::Relation(id)) =
                resolver.resolve_symbol(GraphSymbolKind::Relation, name)
            {
                catalog.insert_relation(id, name);
            }
        };
        for common in COMMON_GRAPH_SYMBOLS {
            probe_name(common);
        }
        for word in text.split(|c: char| !c.is_alphanumeric() && c != '_') {
            if !word.is_empty()
                && (word.as_bytes()[0].is_ascii_alphabetic() || word.as_bytes()[0] == b'_')
            {
                probe_name(word);
            }
        }
        catalog
    }
}

pub trait GraphSymbolResolver {
    fn resolve_symbol(&mut self, kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol>;
    /// The host's pinned tzdb for named time zones (`timezone:
    /// 'Europe/Stockholm'`). A statement prepared without one refuses a
    /// named zone; asking for it is not a catalog symbol lookup.
    fn time_zones(&self) -> Option<crate::GqlTimeZones> {
        None
    }
    fn reverse_catalog(&self) -> Option<ReverseSymbolCatalog> {
        None
    }
    /// A conservative heap bound for the catalog returned by `reverse_catalog`.
    /// Physical adapters reserve it before asking a trusted resolver to clone
    /// names. A resolver without this bound cannot opt into cold graph output.
    fn reverse_catalog_allocation_bytes(&self) -> Option<usize> {
        None
    }
    fn reverse_label(&self, _id: LabelId) -> Option<String> {
        None
    }
    fn reverse_relation(&self, _id: RelationId) -> Option<String> {
        None
    }
}

impl<F> GraphSymbolResolver for F
where
    F: FnMut(GraphSymbolKind, &str) -> Option<GraphSymbol>,
{
    fn resolve_symbol(&mut self, kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        self(kind, name)
    }
}

/// Lends a resolver to a callee that takes one by value. Every method
/// forwards, so the callee keeps the lender's reverse catalog; wrapping the
/// lender in a closure would drop it.
pub(crate) struct LentResolver<'r, R: ?Sized>(pub(crate) &'r mut R);

impl<R: GraphSymbolResolver + ?Sized> GraphSymbolResolver for LentResolver<'_, R> {
    fn resolve_symbol(&mut self, kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        self.0.resolve_symbol(kind, name)
    }

    fn time_zones(&self) -> Option<crate::GqlTimeZones> {
        self.0.time_zones()
    }

    fn reverse_catalog(&self) -> Option<ReverseSymbolCatalog> {
        self.0.reverse_catalog()
    }

    fn reverse_catalog_allocation_bytes(&self) -> Option<usize> {
        self.0.reverse_catalog_allocation_bytes()
    }

    fn reverse_label(&self, id: LabelId) -> Option<String> {
        self.0.reverse_label(id)
    }

    fn reverse_relation(&self, id: RelationId) -> Option<String> {
        self.0.reverse_relation(id)
    }
}

/// Diagnostics contain byte positions and structural classes, not query text,
/// identifiers, catalog IDs, or supplied argument values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GraphPatternTextError {
    pub offset: usize,
    pub kind: GraphPatternTextErrorKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GraphPatternTextErrorKind {
    DefinitionTooLarge,
    TooManyTokens,
    InvalidToken,
    NameTooLong,
    Expected(&'static str),
    /// The operand parsed successfully, but its literal type rules out the operation.
    InvalidArgumentType(&'static str),
    /// Syntax was accepted, but a native catalog CALL cannot bind the host's
    /// missing or invalid complete reverse catalog.
    Catalog(&'static str),
    IntegerOutOfRange,
    /// A bound pagination expression must produce a nonnegative integer.
    InvalidPageValue,
    /// Preparing or binding a page cannot run an unbounded expression.
    PageExpressionLimit,
    ScalarLiteral,
    StoredLiteral,
    BooleanExpression,
    BooleanNesting {
        limit: usize,
    },
    UnsupportedBooleanScope,
    UnknownVariable,
    UnknownSymbol(GraphSymbolKind),
    WrongSymbolKind {
        expected: GraphSymbolKind,
        found: GraphSymbolKind,
    },
    ParameterDeclaration,
    UnusedParameterDeclaration,
    ConflictingParameterTypes,
    MissingParameter,
    /// A current-time constructor needs an explicit host-captured instant.
    StatementTimeRequired,
    ParameterTypeMismatch {
        expected: GqlParameterType,
        found: GqlParameterType,
    },
    UnexpectedArguments,
    Build(PatternBuildError),
    OrderBuild(crate::algebra::GraphOrderError),
    AggregateBuild(crate::GraphAggregateBuildError),
}

/// What a statement-preparation refusal asks of its author. A closed set:
/// hosts map every text error onto one (the CLI's robot `code`), so a new
/// error kind must choose its class here, not at each boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GqlRefusalClass {
    /// The text does not parse; fix it at the reported byte.
    Syntax,
    /// A recognized construct this engine does not support yet.
    Unsupported,
    /// A label, relation or property name has no binding in the catalog.
    NotFound,
    /// A parameter is missing, unexpected or mistyped, or a literal is out of
    /// range for its type.
    InvalidValue,
    /// The statement parses but its definition is refused: a static limit,
    /// an inadmissible shape or a mix of clauses one statement cannot hold.
    Statement,
}

/// `expected "("` for punctuation, `expected RETURN` for words. The item is
/// the grammar's own static text, never a fragment of the statement.
pub(crate) fn write_expected(f: &mut core::fmt::Formatter<'_>, item: &str) -> core::fmt::Result {
    if item.bytes().any(|byte| byte.is_ascii_alphanumeric()) {
        write!(f, "expected {item}")
    } else {
        write!(f, "expected \"{item}\"")
    }
}

impl core::fmt::Display for GraphSymbolKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Relation => "relation",
            Self::Label => "label",
            Self::Property => "property",
        })
    }
}

impl core::fmt::Display for GraphPatternTextErrorKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::DefinitionTooLarge => f.write_str("statement text is too large"),
            Self::TooManyTokens => f.write_str("statement has too many tokens"),
            Self::InvalidToken => f.write_str("invalid token"),
            Self::NameTooLong => f.write_str("name is too long"),
            Self::Expected(item) | Self::InvalidArgumentType(item) => write_expected(f, item),
            Self::Catalog(constraint) => write!(f, "catalog requires {constraint}"),
            Self::IntegerOutOfRange => f.write_str("integer literal is out of range"),
            Self::InvalidPageValue => {
                f.write_str("page expression must evaluate to a nonnegative integer")
            }
            Self::PageExpressionLimit => {
                f.write_str("page expression exceeds its bounded evaluation allowance")
            }
            Self::ScalarLiteral => f.write_str("literal is not a valid scalar value here"),
            Self::StoredLiteral => {
                f.write_str("literal is not a valid bounded stored property value here")
            }
            Self::BooleanExpression => f.write_str("invalid boolean expression"),
            Self::BooleanNesting { limit } => {
                write!(f, "boolean expression nests deeper than {limit} levels")
            }
            Self::UnsupportedBooleanScope => {
                f.write_str("an existential subquery is not supported in this expression")
            }
            Self::UnknownVariable => f.write_str("unknown variable"),
            Self::UnknownSymbol(kind) => write!(f, "unknown {kind} name"),
            Self::WrongSymbolKind { expected, found } => {
                write!(f, "expected a {expected} name, found a {found} name")
            }
            Self::ParameterDeclaration => f.write_str("invalid parameter declaration"),
            Self::UnusedParameterDeclaration => f.write_str("a declared parameter is never used"),
            Self::ConflictingParameterTypes => {
                f.write_str("a parameter is used where two different types are required")
            }
            Self::MissingParameter => f.write_str("missing parameter value"),
            Self::StatementTimeRequired => {
                f.write_str("statement time must be supplied by the host")
            }
            Self::ParameterTypeMismatch { expected, found } => {
                write!(f, "parameter has type {found}, expected {expected}")
            }
            Self::UnexpectedArguments => {
                f.write_str("arguments supplied for parameters the statement does not use")
            }
            Self::Build(error) => error.fmt(f),
            Self::OrderBuild(error) => error.fmt(f),
            Self::AggregateBuild(error) => error.fmt(f),
        }
    }
}

impl GraphPatternTextErrorKind {
    #[must_use]
    pub fn class(&self) -> GqlRefusalClass {
        use GqlRefusalClass as C;
        match self {
            Self::InvalidToken
            | Self::Expected(_)
            | Self::InvalidArgumentType(_)
            | Self::BooleanExpression
            | Self::UnknownVariable => C::Syntax,
            Self::UnsupportedBooleanScope => C::Unsupported,
            Self::UnknownSymbol(_) | Self::WrongSymbolKind { .. } => C::NotFound,
            Self::IntegerOutOfRange
            | Self::InvalidPageValue
            | Self::ScalarLiteral
            | Self::StoredLiteral
            | Self::ParameterDeclaration
            | Self::UnusedParameterDeclaration
            | Self::ConflictingParameterTypes
            | Self::MissingParameter
            | Self::StatementTimeRequired
            | Self::ParameterTypeMismatch { .. }
            | Self::UnexpectedArguments => C::InvalidValue,
            Self::DefinitionTooLarge
            | Self::Catalog(_)
            | Self::PageExpressionLimit
            | Self::TooManyTokens
            | Self::NameTooLong
            | Self::BooleanNesting { .. }
            | Self::Build(_)
            | Self::OrderBuild(_)
            | Self::AggregateBuild(_) => C::Statement,
        }
    }
}

impl GraphPatternTextError {
    #[must_use]
    pub fn class(&self) -> GqlRefusalClass {
        self.kind.class()
    }
}

impl core::fmt::Display for GraphPatternTextError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "byte {}: {}", self.offset, self.kind)
    }
}
impl core::error::Error for GraphPatternTextError {}

fn error(offset: usize, kind: GraphPatternTextErrorKind) -> GraphPatternTextError {
    GraphPatternTextError { offset, kind }
}
fn built<T>(
    offset: usize,
    result: Result<T, PatternBuildError>,
) -> Result<T, GraphPatternTextError> {
    result.map_err(|kind| error(offset, GraphPatternTextErrorKind::Build(kind)))
}

#[derive(Clone, Copy)]
struct Name<'a> {
    text: &'a str,
    at: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TokenKind<'a> {
    Word(&'a str),
    // A name that is never a grammar word: a delimited keyword spelling, or
    // a reserved word where only a schema name can stand (`n.order`,
    // `:Order`, `{limit: 1}`). Schema-name positions admit it; variable,
    // alias and operand positions retain their explicit refusal.
    DelimitedKeyword(&'a str),
    Digits(&'a str),
    Parameter(&'a str),
    Quoted(&'a str),
    Punct(u8),
    End,
}
#[derive(Clone, Copy)]
struct Token<'a> {
    kind: TokenKind<'a>,
    at: usize,
}

/// The magnitude a `Digits` token spells: decimal, or the openCypher and GQL
/// hexadecimal `0x`, octal `0o` and binary `0b` forms. `None` past `u64`.
pub(crate) fn integer_magnitude(digits: &str) -> Option<u64> {
    let (radix, body) = match digits.as_bytes() {
        [b'0', b'x', ..] => (16, &digits[2..]),
        [b'0', b'o', ..] => (8, &digits[2..]),
        [b'0', b'b', ..] => (2, &digits[2..]),
        _ => (10, digits),
    };
    u64::from_str_radix(body, radix).ok()
}

/// Whether `statement` calls openCypher `id()` or `elementId()` (fgdb-j687q).
/// Capability-scoped sessions refuse such statements before preparation,
/// because engine identities are not masked (owner ruling 2026-09-30).
///
/// The scan reads the same tokens the parser does, so comments cannot split
/// the call and quoted text cannot fake it. Surfaces strip their own framing
/// (`SUBSCRIBE TO`, a trailing `;`, `AT BRANCH`) before the graph parser runs,
/// so a byte this lexer rejects is skipped and the scan resumes after it: no
/// text past an error goes unread. It over-approximates, never under: any other
/// `id`/`elementId` word directly followed by `(` (a procedure of that name)
/// refuses too, and so does a text beyond the parser's size or token caps.
#[must_use]
pub fn reads_element_identity(statement: &str) -> bool {
    if statement.len() > MAX_GRAPH_TEXT_BYTES {
        return true;
    }
    let mut lexer = Lexer {
        text: statement,
        at: 0,
        tokens: 0,
    };
    let mut identity_word = false;
    loop {
        let token = match lexer.next() {
            Ok(token) => token,
            Err(error) if error.kind == GraphPatternTextErrorKind::TooManyTokens => return true,
            Err(error) => {
                // Resume after the rejected character.
                let at = error.offset.max(lexer.at);
                let Some(width) = statement.get(at..).and_then(|rest| rest.chars().next()) else {
                    return false;
                };
                lexer.at = at + width.len_utf8();
                identity_word = false;
                continue;
            }
        };
        match token.kind {
            TokenKind::End => return false,
            TokenKind::Punct(b'(') if identity_word => return true,
            TokenKind::Word(word) => {
                identity_word =
                    word.eq_ignore_ascii_case("id") || word.eq_ignore_ascii_case("elementId");
            }
            _ => identity_word = false,
        }
    }
}

/// Whether native text contains a current-time constructor. The shared lexer
/// skips comments and quoted values; only a bare zero-argument DATE, TIME,
/// LOCALTIME, DATETIME, LOCALDATETIME or TIMESTAMP call requests context.
/// Hosts may capture once before binding writes, whose templates are prepared
/// internally. Script separators use the native script lexer, so a call in a
/// later statement shares the same context. This is a routing hint; normal
/// preparation owns syntax errors.
#[must_use]
pub fn statement_time_required(statement: &str) -> bool {
    if statement.len() > crate::MAX_GRAPH_WRITE_SCRIPT_BYTES {
        return false;
    }
    let mut lexer = Lexer {
        text: statement,
        at: 0,
        tokens: 0,
    };
    let mut previous_dot = false;
    let mut first = true;
    loop {
        let Ok(token) = scoped::mutation::script::next_script_token(&mut lexer) else {
            return false;
        };
        if first
            && matches!(token.kind, TokenKind::Word(word) if word.eq_ignore_ascii_case("EXPLAIN"))
        {
            return false;
        }
        first = false;
        match token.kind {
            TokenKind::End => return false,
            TokenKind::Punct(b';') => lexer.tokens = 0,
            TokenKind::Word(word)
                if !previous_dot
                    && statement.as_bytes().get(token.at) != Some(&b'`')
                    && [
                        "DATE",
                        "TIME",
                        "LOCALTIME",
                        "DATETIME",
                        "LOCALDATETIME",
                        "TIMESTAMP",
                    ]
                    .iter()
                    .any(|name| word.eq_ignore_ascii_case(name)) =>
            {
                let mut lookahead = lexer.clone();
                if matches!(
                    lookahead.next().map(|token| token.kind),
                    Ok(TokenKind::Punct(b'('))
                ) && matches!(
                    lookahead.next().map(|token| token.kind),
                    Ok(TokenKind::Punct(b')'))
                ) {
                    return true;
                }
            }
            _ => {}
        }
        previous_dot = matches!(token.kind, TokenKind::Punct(b'.'));
    }
}

/// Whether a leading native Prism call selects its graph in the statement.
/// An inline map or a named argument envelope belongs to the native compiler,
/// including malformed contents that the compiler must diagnose. This routing
/// hint reads the shared lexer; it does not parse arguments or inspect a tail.
#[must_use]
pub fn starts_fnx_graph_projection(statement: &str) -> bool {
    if statement.len() > MAX_GRAPH_TEXT_BYTES {
        return false;
    }
    let mut lexer = Lexer {
        text: statement,
        at: 0,
        tokens: 0,
    };
    for position in 0..5 {
        let Ok(token) = lexer.next() else {
            return false;
        };
        let matches = match (position, token.kind) {
            (0, TokenKind::Word(word)) => word.eq_ignore_ascii_case("CALL"),
            (1, TokenKind::Word("fnx"))
            | (2, TokenKind::Punct(b'.'))
            | (3, TokenKind::Word(_))
            | (4, TokenKind::Punct(b'(')) => true,
            _ => false,
        };
        if !matches {
            return false;
        }
    }
    match lexer.next().map(|token| token.kind) {
        Ok(TokenKind::Punct(b'{')) => true,
        Ok(TokenKind::Word(_) | TokenKind::DelimitedKeyword(_)) => {
            matches!(
                lexer.next().map(|token| token.kind),
                Ok(TokenKind::Punct(b'='))
            ) && matches!(
                lexer.next().map(|token| token.kind),
                Ok(TokenKind::Punct(b'>'))
            )
        }
        _ => false,
    }
}

#[derive(Clone)]
struct Lexer<'a> {
    text: &'a str,
    at: usize,
    tokens: usize,
}
impl<'a> Lexer<'a> {
    fn next(&mut self) -> Result<Token<'a>, GraphPatternTextError> {
        self.skip_trivia()?;
        let at = self.at;
        let bytes = self.text.as_bytes();
        if at == bytes.len() {
            return Ok(Token {
                kind: TokenKind::End,
                at,
            });
        }
        if self.tokens == MAX_GRAPH_TEXT_TOKENS {
            return Err(error(at, GraphPatternTextErrorKind::TooManyTokens));
        }
        self.tokens += 1;
        let ch = bytes[at];
        if matches!(ch, b'\'' | b'"' | b'`') {
            return self.quoted();
        }
        let parameter = ch == b'$';
        if parameter {
            self.at += 1;
        }
        let start = self.at;
        if bytes
            .get(start)
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        {
            self.at += 1;
            while bytes
                .get(self.at)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                self.at += 1;
            }
            if self.at - start > MAX_PATTERN_NAME_BYTES {
                return Err(error(at, GraphPatternTextErrorKind::NameTooLong));
            }
            let name = &self.text[start..self.at];
            return Ok(Token {
                kind: if parameter {
                    TokenKind::Parameter(name)
                } else if self.names_schema(at, name) {
                    TokenKind::DelimitedKeyword(name)
                } else if self.pages_offset(at, name) {
                    TokenKind::Word("SKIP")
                } else {
                    TokenKind::Word(name)
                },
                at,
            });
        }
        // openCypher also names a parameter by a decimal integer: `$1`, but
        // never `$9bad`.
        if parameter && bytes.get(start).is_some_and(u8::is_ascii_digit) {
            while bytes.get(self.at).is_some_and(u8::is_ascii_digit) {
                self.at += 1;
            }
            if bytes
                .get(self.at)
                .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
            {
                return Err(error(
                    at,
                    GraphPatternTextErrorKind::Expected("parameter name immediately after $"),
                ));
            }
            if self.at - start > MAX_PATTERN_NAME_BYTES {
                return Err(error(at, GraphPatternTextErrorKind::NameTooLong));
            }
            return Ok(Token {
                kind: TokenKind::Parameter(&self.text[start..self.at]),
                at,
            });
        }
        if parameter {
            return Err(error(
                at,
                GraphPatternTextErrorKind::Expected("parameter name immediately after $"),
            ));
        }
        if ch.is_ascii_digit() {
            // A radix prefix stays in the token; `integer_magnitude` reads it.
            let radix = match (ch, bytes.get(at + 1), bytes.get(at + 2)) {
                (b'0', Some(b'x'), Some(digit)) if digit.is_ascii_hexdigit() => 16,
                (b'0', Some(b'o'), Some(b'0'..=b'7')) => 8,
                (b'0', Some(b'b'), Some(b'0' | b'1')) => 2,
                _ => 10,
            };
            self.at += if radix == 10 { 1 } else { 2 };
            while bytes
                .get(self.at)
                .is_some_and(|byte| char::from(*byte).is_digit(radix))
            {
                self.at += 1;
            }
            return Ok(Token {
                kind: TokenKind::Digits(&self.text[at..self.at]),
                at,
            });
        }
        if b"()[]{}:,.<>=!-*+/%|~^".contains(&ch) {
            self.at += 1;
            return Ok(Token {
                kind: TokenKind::Punct(ch),
                at,
            });
        }
        Err(error(at, GraphPatternTextErrorKind::InvalidToken))
    }

    /// Whether the reserved word `word` at `at` (the lexer just past it)
    /// stands where openCypher reads any SchemaName: directly after `.` or
    /// `:` unless it opens a call (`{k: all(...)}`), or directly before a map
    /// entry's `:`. No grammar word follows `.` or `:` or precedes `:`, so
    /// such a spelling is a property key, label or type, and its delimited
    /// token keeps every clause lookahead from reading `n.limit` as LIMIT.
    fn names_schema(&self, at: usize, word: &str) -> bool {
        if !RESERVED_NAMES
            .iter()
            .any(|reserved| word.eq_ignore_ascii_case(reserved))
        {
            return false;
        }
        let bytes = self.text.as_bytes();
        let before = bytes[..at]
            .iter()
            .rev()
            .find(|byte| !byte.is_ascii_whitespace());
        let after = bytes[self.at..]
            .iter()
            .find(|byte| !byte.is_ascii_whitespace());
        match before {
            Some(b'.') => true,
            Some(b':') => after != Some(&b'('),
            _ => after == Some(&b':'),
        }
    }

    /// Whether `word` at `at` (the lexer just past it) is ISO GQL's OFFSET
    /// page: OFFSET followed by what starts a page expression (a number, a
    /// parameter, `(` or a call), and not a key after `.` or `:`. That OFFSET
    /// lexes as SKIP, the one clause both languages spell, so every parser
    /// and clause lookahead that reads SKIP reads it. Any other `offset` is a
    /// plain name: `WITH 1 AS offset RETURN offset`, `d.offset`.
    fn pages_offset(&self, at: usize, word: &str) -> bool {
        if !word.eq_ignore_ascii_case("OFFSET") {
            return false;
        }
        let before = self.text.as_bytes()[..at]
            .iter()
            .rev()
            .find(|byte| !byte.is_ascii_whitespace());
        if matches!(before, Some(b'.' | b':')) {
            return false;
        }
        let mut lexer = self.clone();
        match lexer.next().map(|token| token.kind) {
            Ok(TokenKind::Digits(_) | TokenKind::Parameter(_) | TokenKind::Punct(b'(')) => true,
            Ok(TokenKind::Word(function))
                if !RESERVED_NAMES
                    .iter()
                    .any(|clause| function.eq_ignore_ascii_case(clause))
                    && ![
                        "CALL",
                        "WITH",
                        "UNWIND",
                        "CREATE",
                        "INSERT",
                        "MERGE",
                        "SET",
                        "REMOVE",
                        "DELETE",
                        "DETACH",
                        "FOREACH",
                        "GROUP",
                        "HAVING",
                        "UNION",
                        "INTERSECT",
                        "EXCEPT",
                        "WHEN",
                        "THEN",
                        "ELSE",
                        "END",
                    ]
                    .iter()
                    .any(|clause| function.eq_ignore_ascii_case(clause)) =>
            {
                // `AS offset MATCH (...)` declares an alias before the next
                // clause, not an OFFSET whose page is a function named MATCH.
                matches!(
                    lexer.next().map(|token| token.kind),
                    Ok(TokenKind::Punct(b'('))
                )
            }
            _ => false,
        }
    }
}

/// The words no variable, alias or function name may spell undelimited:
/// each starts or continues a clause wherever an operand may end.
const RESERVED_NAMES: &[&str] = &[
    "MATCH", "WHERE", "RETURN", "ALL", "DISTINCT", "AS", "AND", "OR", "SKIP", "LIMIT", "OPTIONAL",
    "ORDER", "BY",
];

#[derive(Clone)]
pub(crate) enum Number {
    Literal(GqlParameterValue),
    Parameter(usize),
}
impl Number {
    fn value(&self, arguments: &[GqlParameterValue]) -> GqlParameterValue {
        match self {
            Self::Literal(value) => value.clone(),
            Self::Parameter(at) => arguments[*at].clone(),
        }
    }
    fn signed(&self, arguments: &[GqlParameterValue]) -> i64 {
        match self.value(arguments) {
            GqlParameterValue::Int64(value) => value,
            _ => unreachable!("private numeric syntax and schema agree"),
        }
    }
}

struct WalkProperty<'a> {
    key: Name<'a>,
    comparison: IntegerComparison,
    value: Box<crate::set_text::ReadValueTemplate>,
    at: usize,
}

struct Edge<'a> {
    variable: Option<Name<'a>>,
    source: Name<'a>,
    relation: Option<Name<'a>>,
    /// The further types of an alternation `:A|B|:C`, after `relation`.
    alternatives: Vec<Name<'a>>,
    /// The relationship type tests a WHERE writes on this edge, one per
    /// top-level conjunct, each a set of alternatives (`r:T`, `type(r) =
    /// 'T'`, `type(r) IN [...]`). They intersect with the written type, and
    /// a type no catalog names matches nothing (fgdb-fj106 design 1).
    type_tests: Vec<Vec<Name<'a>>>,
    direction: GlaDirection,
    destination: Name<'a>,
    walk: Option<crate::GraphWalkBounds>,
    search: crate::algebra::GraphWalkSearch,
    /// Comparisons on every traversed relationship, before path selection.
    /// The values are closed templates rebound once per execution.
    walk_properties: Vec<WalkProperty<'a>>,
}
enum Filter<'a> {
    PathCapture(Name<'a>),
    PathLength {
        variable: Name<'a>,
        comparison: IntegerComparison,
        value: Number,
    },
    PathNull {
        variable: Name<'a>,
        function: GraphPathFunction,
        is_null: bool,
    },
    Boolean {
        program: Vec<boolean::SyntaxItem<'a>>,
        at: usize,
    },
    Properties {
        left: Name<'a>,
        left_key: Name<'a>,
        right: Name<'a>,
        right_key: Name<'a>,
        comparison: IntegerComparison,
    },
    VertexNull {
        variable: Name<'a>,
        is_null: bool,
    },
    Property {
        variable: Name<'a>,
        key: Name<'a>,
        comparison: IntegerComparison,
        value: Number,
    },
    Scalar {
        variable: Name<'a>,
        key: Name<'a>,
        predicate: crate::algebra::ScalarPredicate,
    },
    /// A node-map value computed from literals and parameters alone, as in
    /// `{id: toInteger($s)}` (fgdb-2npty). It is evaluated once at bind and
    /// becomes the exact equality a parameter binds, index probe included.
    ConstantProperty {
        variable: Name<'a>,
        key: Name<'a>,
        value: Box<crate::set_text::ReadValueTemplate>,
        at: usize,
    },
    Null {
        variable: Name<'a>,
        key: Name<'a>,
        is_null: bool,
    },
    Identity {
        left: Name<'a>,
        right: Name<'a>,
        equal: bool,
    },
}
struct Column<'a> {
    variable: Name<'a>,
    property: Option<Name<'a>>,
    path: Option<GraphPathFunction>,
    alias: Name<'a>,
    /// The scope index of the pattern comprehension whose list this column
    /// is (fgdb-7nwox).
    collect: Option<usize>,
}
struct Syntax<'a> {
    match_mode: GraphMatchMode,
    variables: Vec<Name<'a>>,
    path: Option<Name<'a>>,
    /// Whether `path` names a variable-length relationship rather than a
    /// path: `MATCH (a)-[r*1..2]->(b)` captures the path of its only edge
    /// under `r`, and a bare `r` is that path's edge list (openCypher).
    path_edges: bool,
    /// Paths named by a later required or OPTIONAL MATCH (`OPTIONAL MATCH
    /// p = (a)-->(b)`), in clause order. Each is exported like the clause's
    /// vertices, and is NULL where an OPTIONAL clause has no witness.
    scope_paths: Vec<Name<'a>>,
    /// The `scope_paths` a clause captured for its only variable-length
    /// relationship (`MATCH (a)-[r*2]->()`): a bare name is the edge list.
    scope_edge_paths: Vec<&'a str>,
    root_variables: usize,
    labels: Vec<(Name<'a>, Name<'a>)>,
    edges: Vec<Edge<'a>>,
    filters: Vec<Filter<'a>>,
    scopes: Vec<ScopeSyntax<'a>>,
    columns: Vec<Column<'a>>,
    visible_columns: Option<usize>,
    ordering: Vec<GraphValueOrder>,
    parameters: Vec<GqlParameterSpec>,
    parameter_offsets: Vec<usize>,
    offset: ReadPageNumber,
    count: Option<ReadPageNumber>,
    distinct: bool,
    return_at: usize,
    /// Every `x.key` read this part's expressions parsed, with the slot its
    /// template binds through (fgdb-xnd7x). Resolution fills each slot once.
    element_keys: Vec<(&'a str, crate::set_text::ElementKeySlot)>,
    element_catalog: crate::set_text::ElementCatalogSlot,
}

impl<'a> Syntax<'a> {
    /// What a bare name denotes when it names the path or a relationship:
    /// the path, or the edge list of a captured variable-length relationship
    /// (`path_edges`, or one standing anywhere in a chain), or the identity
    /// of a fixed relationship.
    fn bare_path_function(&self, name: &str) -> Option<GraphPathFunction> {
        if self.path.is_some_and(|path| path.text == name) {
            Some(if self.path_edges {
                GraphPathFunction::Edges
            } else {
                GraphPathFunction::Value
            })
        } else if self.scope_paths.iter().any(|path| path.text == name) {
            Some(if self.scope_edge_paths.contains(&name) {
                GraphPathFunction::Edges
            } else {
                GraphPathFunction::Value
            })
        } else if let Some((edge, _)) = self.visible_edge(name) {
            Some(if edge.walk.is_some() {
                GraphPathFunction::Edges
            } else {
                GraphPathFunction::Edge
            })
        } else {
            None
        }
    }

    /// Whether `name` is a path bound by the root MATCH or a later clause.
    fn names_path(&self, name: &str) -> bool {
        self.path.is_some_and(|path| path.text == name)
            || self.scope_paths.iter().any(|path| path.text == name)
    }

    /// The root's relationship patterns, then those exported by each required
    /// or OPTIONAL clause, each with whether it can be NULL (OPTIONAL).
    fn visible_edges(&self) -> impl Iterator<Item = (&Edge<'a>, bool)> {
        self.edges
            .iter()
            .map(|edge| (edge, false))
            .chain(self.scopes.iter().flat_map(ScopeSyntax::exported_edges))
    }

    fn visible_edge(&self, name: &str) -> Option<(&Edge<'a>, bool)> {
        self.visible_edges()
            .find(|(edge, _)| edge.variable.is_some_and(|variable| variable.text == name))
    }
}

#[derive(Clone, Copy)]
enum CorrelationTarget<'a> {
    Element,
    Property(Name<'a>),
    Identity { text: bool },
}

/// Scope-clause imports retain their original values for one CALL invocation.
/// The argument schema belongs to that invocation's native Apply or write
/// scheduler frame; imported names remain visible across projections without becoming
/// implicit grouping keys.
#[derive(Clone)]
struct CallScope<'a> {
    arguments: Vec<(Name<'a>, crate::GraphSetColumnType)>,
    imports: Vec<Name<'a>>,
}

struct Parser<'a> {
    lexer: Lexer<'a>,
    current: Token<'a>,
    syntax: Syntax<'a>,
    predicates: usize,
    identities: usize,
    edge_count: usize,
    /// All scopes started in this definition, including unfinished ancestors.
    /// The common clause cap also bounds recursive EXISTS parsing depth.
    scope_count: usize,
    /// Anonymous nodes in active ancestor scopes. Their private spellings
    /// must never make a newly parsed `()` correlate with an ancestor node.
    outer_anonymous: Vec<&'a str>,
    parameter_types: BTreeMap<String, GqlParameterType>,
    /// Undeclared argument types fixed by a preceding write step or CALL arm.
    inherited_parameter_names: BTreeSet<String>,
    /// A WITH alias retains the origin of a bare parameter, keyed by its
    /// actual binding occurrence rather than its spelling. Collection-only
    /// uses can constrain that origin without confusing shadowed bindings.
    parameter_aliases: BTreeMap<usize, String>,
    /// Preparation-only, monotone constraints discovered after a parameter's
    /// first projection. The owner rebuilds the complete unresolved template
    /// when a constraint is added; no partly retyped plan can escape.
    parameter_inference:
        Option<std::rc::Rc<std::cell::RefCell<BTreeMap<String, GqlParameterType>>>>,
    /// Implicit UInt64 declarations used only by bare pagination operands.
    /// Only a pagination expression may refine that default to Int64; other
    /// scalar/unsigned uses keep their strict declaration contract.
    flexible_page_parameters: BTreeSet<String>,
    page_expression_parameters: BTreeSet<String>,
    in_page_expression: bool,
    read_row_bindings: Vec<Name<'a>>,
    read_correlations: Vec<(Name<'a>, CorrelationTarget<'a>, usize)>,
    /// Computed imported join keys, evaluated once per leading row before
    /// its graph product. Their private columns never enter public schemas.
    read_row_fields: Vec<crate::set_text::ReadValueTemplate>,
    /// Enabled only while a multipart graph part can lower its WHERE to ON.
    /// Other read/write owners must not silently accept an unexecuted predicate.
    read_comparisons: Option<Vec<boolean::RowComparison<'a>>>,
    /// The leading columns a column resolver addresses, named and typed,
    /// while one runs over a known row (a write's WITH row): a map column's
    /// `m.key` reads its entry, and a CASE or list operand over a column is
    /// routed by its type as in a row scope. `None` keeps resolved columns
    /// untyped.
    resolved_row: Option<Vec<(Name<'a>, crate::GraphSetColumnType)>>,
    /// A resolver may allocate private expression leaves in a different
    /// order from its named input row. Postfix reads use these leaf types,
    /// while routing and name admission continue to use `resolved_row`.
    resolved_leaf_types: Option<Vec<crate::GraphSetColumnType>>,
    /// A multipart projection resolver also reads this part's visible MATCH
    /// elements. Only that owner enables graph-name routing; an ordinary row
    /// resolver must not consult an earlier part's ambient graph names.
    resolved_graph: bool,
    /// Created path names only while compiling a write's RETURN/WITH items.
    /// Scalar routing sees their domain; MATCH never gains source bindings.
    write_paths: Vec<&'a str>,
    /// Set while a write owner's leaves compile a scalar expression through
    /// the shared compiler; its composite operands still reach that owner.
    write_leaves: bool,
    /// A bare labels()/type() argument the write owner answers through its
    /// metadata gate (ValueResolver::leaf), never through an ordinary leaf.
    metadata_probe: Option<Name<'a>>,
    boundary_reads: Option<BoundaryReads<'a>>,
    /// A resolved leaf followed by `.key` reads that entry (an imported
    /// map's `row.key` beside MATCH reads, fgdb-0s2pq). Read scopes enable it
    /// (read_resolved_value/item), as does the insertion value compiler. A
    /// write RETURN never does, except for an imported map's own leaf: its
    /// other leaves are post-write values that an element read would miss.
    resolved_entries: bool,
    /// Inline read bodies and their returning row scopes may dereference
    /// visible graph identities. Ordinary WITH keeps its hidden-read boundary.
    call_element_reads: bool,
    /// Inside an inline CALL body. Its terminal RETURN may aggregate the
    /// body's rows, once per outer row, as a row-domain aggregate stage.
    call_body: bool,
    call_scope: Option<CallScope<'a>>,
    /// An EXISTS/COUNT body may finish its branch with the completed read
    /// relation at UNION or its closing brace, without an explicit RETURN.
    /// A nested ordinary CALL still requires its own RETURN.
    existence_body: bool,
    /// The next graph part is an optional Apply's body: it ends at its
    /// deferred WHERE and exports only its own bindings
    /// (multipart_optional_apply).
    optional_body: bool,
    /// A read statement's host reads element values at the statement's cut,
    /// so a carried vertex's `n.p` past its boundary's scope (after an UNWIND
    /// or a later WITH) reads through that element reader (fgdb-xnd7x). A
    /// write tail never sets it: its fields are post-write values, which an
    /// element read at the cut would miss.
    read_elements: bool,
    /// List-comprehension element bindings in scope, innermost last
    /// (fgdb-20foe). An element name shadows every row or graph name.
    elements: Vec<&'a str>,
    /// Lexical element slots whose source contains only values that cannot
    /// be numeric operands, apart from NULL. Names may be shadowed.
    nonnumeric_elements: Vec<usize>,
    /// Homogeneous literal-list element domains. NULL members do not widen a
    /// known domain; mixed or computed members remain dynamic. These hints
    /// validate scalar programs without replacing their runtime local reads.
    scalar_elements: Vec<(usize, fgdb_types::CanonicalScalarKind)>,
    /// The byte offsets of WITH aliases known to hold maps: literals, map
    /// projections, declared map parameters and aliases of those bindings.
    /// Such a binding is a map, never a node, although its column type is the
    /// open `Any` (TCK Match1 [11], VariableTypeConflict).
    map_aliases: Vec<usize>,
    /// The composite operands of the scalar expression being parsed, when
    /// its caller can carry them as a `ReadValueTemplate::Let` (fgdb-o5o9t).
    /// `None` keeps a composite operand refused.
    lets: Option<Vec<crate::set_text::ReadValueTemplate>>,
    /// The value nesting depth at which the current let-carrying expression
    /// began. A composite operand continues from it plus the scalar depth,
    /// so alternating values and expressions stay within one nesting bound.
    let_base: usize,
    /// Where the innermost comparison level's left operand starts
    /// (scalar_comparison), or an Operand sub-expression's first operand.
    /// Only that operand may begin a composite comparison: one read later,
    /// after `+`, `*` or a sign, as a comparison's right operand, or atop a
    /// list sum's Product operand (usize::MAX), is part of a tighter operand,
    /// so `[0] + x < [1]` compares the sum.
    comparison_start: usize,
    /// Where a row-filter comparison's right operand starts (`selection.rs`),
    /// so a composite at that exact offset may begin a tighter `[NOT] IN`
    /// membership without consuming a following comparison link.
    comparison_right_at: usize,
    /// Where the innermost predicate-level operand starts (scalar_predicate):
    /// a comparison's right operand may begin a composite membership, which
    /// binds tighter than the comparison (`true = [1] IN l`).
    predicate_start: usize,
    /// Where the operand of a NOT, AND, OR or XOR, or a searched CASE's WHEN
    /// condition, starts, through any parentheses: a Boolean position, where
    /// a bare pattern is its existence test (`NOT (a)-[:K]-(b)` is `NOT
    /// exists((a)-[:K]-(b))`, LDBC SNB IC7). Anywhere else a bare pattern
    /// stays a syntax error (TCK Pattern1 [22]-[24]).
    boolean_operand_at: usize,
    /// Set for exactly the next value read: it is the list operand of `IN`,
    /// which ends at the concatenation level, so a following AND, OR or
    /// comparison stays outside it (fgdb-klah2).
    membership_list: bool,
    /// The repeatable items of the grouping or DISTINCT WITH whose own ORDER
    /// BY is next: a repeat of one item's expression there is that output
    /// (openCypher: `WITH a.name AS name, count(*) AS c ORDER BY a.name`).
    projected_sources: Option<ProjectedSources>,
    /// The existence predicates of the WITH WHERE that is next, each a hidden
    /// Boolean column of its head (hoist_existence_reads): the head's row
    /// width and each predicate's (source start, source end, column).
    existence_reads: Option<HoistedReads>,
    /// The pattern comprehensions of the grouping WITH that is next, each a
    /// hidden list column of its graph head (hoist_comprehension): the head's
    /// row width and each comprehension's (source start, source end, column).
    comprehension_reads: Option<HoistedReads>,
    /// The patterns (comprehensions, counts, existence tests) that the scope
    /// after a later grouping WITH reads over that WITH's bare keys alone,
    /// each a hidden column of the graph head before it (hoist_boundary_reads):
    /// the head's row width and each one's (source start, source end,
    /// column). The grouping WITH carries each as a hidden key.
    grouped_comprehensions: Option<HoistedReads>,
    /// The rand() calls read so far: the next call's site (fgdb-13l85).
    random_sites: u32,
    /// An aggregate argument is being read: enclosing element locals below
    /// this index exist only after aggregation and cannot be input operands.
    /// Locals introduced inside the argument remain legal. Also refuses a
    /// non-constant rand() (Return6 [15], NonConstantExpression).
    aggregate_argument: Option<usize>,
    /// The value reader asks the resolver for a percentile's collected
    /// argument (fgdb-qbaex): a resolver that registers a hidden collect of
    /// the expression here clears it, and one that leaves it set refuses.
    percentile_leaf: bool,
    /// Collected value functions read so far. Lazy scalar constructs compare
    /// this bounded, monotonic count around their operands: a call anywhere
    /// inside their eager let slots cannot retain deferred evaluation.
    collected_scalar_calls: usize,
    /// A HAVING operand is being resolved: an `IS [NOT] NULL` after a group
    /// key belongs to the HAVING test, not to the key expression.
    having_operand: bool,
    /// A label test `v:L` over a row is being read (fgdb-qo3jv): the
    /// resolver's boundary_read takes a carried element followed by `:` to
    /// the labels() or type() column its boundary hoisted, and records here
    /// which of the two it read.
    label_test: Option<Option<GraphPathFunction>>,
    /// The host's pinned tzdb, carried by every temporal constructor the
    /// statement reads (fgdb-txbg9): named zones resolve only through it.
    zones: Option<crate::GqlTimeZones>,
    /// The read composition entry lets a root MATCH WHERE that needs the
    /// value language run as a row filter after the match (fgdb-1c29d).
    defer_where: bool,
    /// An OPTIONAL MATCH continuation is being read: a later clause-level
    /// MATCH or OPTIONAL MATCH ends it at an implicit `WITH *`, the boundary
    /// openCypher's clause-by-clause left joins already draw.
    optional_part: bool,
    /// The lexer and token at that WHERE keyword, once it was deferred.
    deferred_where: Option<(Lexer<'a>, Token<'a>)>,
    /// Offsets of required continuation WHERE keywords that run as a row
    /// filter after an implicit `WITH *`, because the graph predicate refused
    /// them (unresolved_read_input). Every other WHERE parses as before.
    deferred_wheres: Vec<usize>,
    /// Offsets of MATCH or OPTIONAL MATCH clauses that start a new part at
    /// an implicit `WITH *`, because they read a name their child scope
    /// cannot see: an earlier clause's relationship, or an imported column
    /// (unresolved_read_input).
    implicit_withs: Vec<usize>,
    /// Whether the required MATCH clause being read may start a new
    /// required clause at a comma before a named path, and the offset of
    /// that comma and the clause's match mode once it did (`MATCH (a), (b),
    /// p = shortestPath(...)`).
    split_paths: bool,
    comma_clause: Option<(usize, GraphMatchMode)>,
    /// A write clause after WITH is being read (fgdb-sl4ym): its scope is
    /// the WITH row alone, so the MATCH bindings WITH dropped stay hidden.
    write_row_scope: bool,
    /// The WITH stages before a write are being read: the hidden reads of
    /// the elements the row carries stay in it, for the write and RETURN.
    write_prefix: bool,
    /// A write's WITH tail may end at the next write of a chained statement
    /// (`CREATE (a) WITH a CREATE (b)`) instead of a RETURN.
    chain_write: bool,
    /// The row such a tail ended with, for the next write to read.
    chained_row: Option<Vec<(Name<'a>, crate::GraphSetColumnType)>>,
}

/// A WITH's row width and its repeatable items as (source start, source
/// end, output column).
type ProjectedSources = (usize, Vec<(usize, usize, usize)>);

/// A WITH head's row width and the expressions it hoisted into hidden
/// columns, as (source start, source end, column).
type HoistedReads = (usize, Vec<(usize, usize, usize)>);

/// A whole element map is distinct from every literal property name,
/// including the valid quoted name `*`. Retain its source offset for errors.
#[derive(Clone, Copy)]
enum BoundaryReadKey<'a> {
    Property(Name<'a>),
    Properties { at: usize },
}

impl BoundaryReadKey<'_> {
    fn at(self) -> usize {
        match self {
            Self::Property(name) => name.at,
            Self::Properties { at } => at,
        }
    }

    fn is_property(self, key: &str) -> bool {
        matches!(self, Self::Property(name) if name.text == key)
    }

    fn is_properties(self) -> bool {
        matches!(self, Self::Properties { .. })
    }
}

/// Property reads a graph-to-row WITH's scope makes through a projected MATCH
/// binding (`WITH n WHERE n.p = 3 ORDER BY n.q RETURN n.r`). Each is a hidden
/// column appended to the boundary projection after its `visible` columns.
/// Within the scope, `alias.property` resolves to one; the hidden columns are
/// projected away before any later stage or part. `width` is the boundary
/// row's width, visible plus hidden; an expression over any other row (a
/// nested scope) sees none of this. Each read is the carried alias, the
/// property name (with its first offset) and the column.
///
/// `grouped` belongs to a grouping WITH's graph head only (fgdb-ezgeq): reads
/// the scope AFTER the grouping makes through a vertex or edge the WITH keeps
/// as a bare key (`WITH p, count(*) AS c RETURN p.name`). Each is the output
/// alias, the binding, the property and its hidden head column. The grouping
/// stage turns each into a hidden key, and those keys become the grouped row's
/// own `reads`.
///
/// `scoped` belongs to a plain WITH (openCypher): the MATCH bindings it drops,
/// read by its own WHERE and pages only, never by the RETURN or a later
/// stage. Each is the binding, the property (`None` for the element itself)
/// and the hidden column.
#[derive(Clone)]
struct BoundaryReads<'a> {
    visible: usize,
    width: usize,
    reads: Vec<(&'a str, BoundaryReadKey<'a>, usize)>,
    /// Native metadata of an unchanged carried element or captured path.
    /// Kept separate from property names so a property named `labels` or
    /// `type` cannot alias a function read.
    functions: Vec<(&'a str, GraphPathFunction, usize)>,
    grouped: Vec<(&'a str, &'a str, BoundaryReadKey<'a>, usize)>,
    scoped: Vec<(&'a str, Option<&'a str>, usize)>,
}

impl<'a> Parser<'a> {
    /// Carry the host's pinned tzdb into every temporal constructor read.
    fn with_zones(mut self, zones: Option<crate::GqlTimeZones>) -> Self {
        self.zones = zones;
        self
    }

    fn new(text: &'a str) -> Result<Self, GraphPatternTextError> {
        if text.len() > MAX_GRAPH_TEXT_BYTES {
            return Err(error(
                MAX_GRAPH_TEXT_BYTES,
                GraphPatternTextErrorKind::DefinitionTooLarge,
            ));
        }
        let mut lexer = Lexer {
            text,
            at: 0,
            tokens: 0,
        };
        let current = lexer.next()?;
        Ok(Self {
            lexer,
            current,
            predicates: 0,
            identities: 0,
            edge_count: 0,
            scope_count: 0,
            outer_anonymous: Vec::new(),
            parameter_types: BTreeMap::new(),
            inherited_parameter_names: BTreeSet::new(),
            parameter_aliases: BTreeMap::new(),
            parameter_inference: None,
            flexible_page_parameters: BTreeSet::new(),
            page_expression_parameters: BTreeSet::new(),
            in_page_expression: false,
            read_row_bindings: Vec::new(),
            read_correlations: Vec::new(),
            read_row_fields: Vec::new(),
            read_comparisons: None,
            resolved_row: None,
            resolved_leaf_types: None,
            resolved_graph: false,
            write_paths: Vec::new(),
            write_leaves: false,
            metadata_probe: None,
            boundary_reads: None,
            resolved_entries: false,
            call_element_reads: false,
            call_body: false,
            call_scope: None,
            existence_body: false,
            optional_body: false,
            read_elements: false,
            elements: Vec::new(),
            nonnumeric_elements: Vec::new(),
            scalar_elements: Vec::new(),
            map_aliases: Vec::new(),
            lets: None,
            let_base: 0,
            comparison_start: usize::MAX,
            comparison_right_at: usize::MAX,
            predicate_start: usize::MAX,
            boolean_operand_at: usize::MAX,
            membership_list: false,
            projected_sources: None,
            existence_reads: None,
            comprehension_reads: None,
            grouped_comprehensions: None,
            random_sites: 0,
            aggregate_argument: None,
            percentile_leaf: false,
            collected_scalar_calls: 0,
            having_operand: false,
            label_test: None,
            zones: None,
            defer_where: false,
            optional_part: false,
            deferred_where: None,
            deferred_wheres: Vec::new(),
            implicit_withs: Vec::new(),
            split_paths: false,
            comma_clause: None,
            write_row_scope: false,
            write_prefix: false,
            chain_write: false,
            chained_row: None,
            syntax: Syntax {
                match_mode: GraphMatchMode::DifferentEdges,
                variables: Vec::new(),
                path: None,
                path_edges: false,
                scope_paths: Vec::new(),
                scope_edge_paths: Vec::new(),
                root_variables: 0,
                labels: Vec::new(),
                edges: Vec::new(),
                filters: Vec::new(),
                scopes: Vec::new(),
                columns: Vec::new(),
                visible_columns: None,
                ordering: Vec::new(),
                parameters: Vec::new(),
                parameter_offsets: Vec::new(),
                offset: ReadPageNumber::Literal(0),
                count: None,
                distinct: false,
                return_at: 0,
                element_keys: Vec::new(),
                element_catalog: crate::set_text::ElementCatalogSlot::default(),
            },
        })
    }
    fn advance(&mut self) -> Result<(), GraphPatternTextError> {
        self.current = self.lexer.next()?;
        Ok(())
    }
    /// A `map.key` read, with its key recorded for this part's preparation to
    /// bind against a vertex or edge operand (fgdb-xnd7x).
    fn map_get(
        &mut self,
        map: crate::set_text::ReadValueTemplate,
        key: &'a str,
    ) -> crate::set_text::ReadValueTemplate {
        let property = crate::set_text::ElementKeySlot::default();
        self.syntax.element_keys.push((key, property.clone()));
        crate::set_text::ReadValueTemplate::MapGet {
            map: Box::new(map),
            key: key.into(),
            property,
        }
    }
    /// The statement text of `[at, end)` without trailing trivia: the
    /// openCypher name of an unaliased RETURN item (`count(n)`, `a.title`).
    fn source_name(&self, at: usize, end: usize) -> Name<'a> {
        let text = self.lexer.text.get(at..end).unwrap_or("").trim_end();
        Name { text, at }
    }
    /// The argument of an openCypher `length(...)` call (fgdb-20foe), read
    /// through `after`, a look-ahead lexer just past a `length` word: `None`
    /// when no call opens. A whole argument of one name is `Some(Some(name))`,
    /// which only its scope can type: a path has a hop count, text a
    /// character count. Any other argument is text's: `Some(None)`.
    fn length_argument(
        mut after: Lexer<'a>,
    ) -> Result<Option<Option<&'a str>>, GraphPatternTextError> {
        if !matches!(after.next()?.kind, TokenKind::Punct(b'(')) {
            return Ok(None);
        }
        let TokenKind::Word(name) = after.next()?.kind else {
            return Ok(Some(None));
        };
        Ok(Some(
            matches!(after.next()?.kind, TokenKind::Punct(b')')).then_some(name),
        ))
    }
    fn is_word(&self, word: &str) -> bool {
        matches!(self.current.kind, TokenKind::Word(actual) if actual.eq_ignore_ascii_case(word))
    }
    fn word(&mut self, word: &'static str) -> Result<(), GraphPatternTextError> {
        if !self.is_word(word) {
            return Err(error(
                self.current.at,
                GraphPatternTextErrorKind::Expected(word),
            ));
        }
        self.advance()
    }
    fn take_word(&mut self, word: &'static str) -> Result<bool, GraphPatternTextError> {
        if !self.is_word(word) {
            return Ok(false);
        }
        self.advance()?;
        Ok(true)
    }
    /// The RETURN/WITH or aggregate-argument set quantifier `ALL`, unless it opens the
    /// openCypher list quantifier `all(x IN list WHERE p)` (fgdb-20foe).
    fn take_all_quantifier(&mut self) -> Result<bool, GraphPatternTextError> {
        if self.starts_list_quantifier()? {
            return Ok(false);
        }
        self.take_word("ALL")
    }
    /// `ANY`, `ALL`, `NONE` or `SINGLE`, then `(`, an element name and `IN`.
    fn starts_list_quantifier(&self) -> Result<bool, GraphPatternTextError> {
        if !["ANY", "ALL", "NONE", "SINGLE"]
            .iter()
            .any(|word| self.is_word(word))
        {
            return Ok(false);
        }
        let mut lexer = self.lexer.clone();
        Ok(matches!(lexer.next()?.kind, TokenKind::Punct(b'('))
            && matches!(lexer.next()?.kind, TokenKind::Word(_))
            && matches!(lexer.next()?.kind,
                TokenKind::Word(word) if word.eq_ignore_ascii_case("IN")))
    }
    fn is_punct(&self, ch: u8) -> bool {
        matches!(self.current.kind, TokenKind::Punct(actual) if actual == ch)
    }
    fn take(&mut self, ch: u8) -> Result<bool, GraphPatternTextError> {
        if !self.is_punct(ch) {
            return Ok(false);
        }
        self.advance()?;
        Ok(true)
    }
    fn punct(&mut self, ch: u8, expected: &'static str) -> Result<(), GraphPatternTextError> {
        if self.take(ch)? {
            Ok(())
        } else {
            Err(error(
                self.current.at,
                GraphPatternTextErrorKind::Expected(expected),
            ))
        }
    }
    fn name(&mut self) -> Result<Name<'a>, GraphPatternTextError> {
        self.reject_delimited_keyword()?;
        let TokenKind::Word(text) = self.current.kind else {
            return Err(error(
                self.current.at,
                GraphPatternTextErrorKind::Expected("identifier"),
            ));
        };
        if RESERVED_NAMES
            .iter()
            .any(|word| text.eq_ignore_ascii_case(word))
        {
            return Err(error(
                self.current.at,
                GraphPatternTextErrorKind::Expected("non-keyword identifier"),
            ));
        }
        let name = Name {
            text,
            at: self.current.at,
        };
        if text.starts_with(Self::ANONYMOUS_PREFIX) {
            return Err(error(
                name.at,
                GraphPatternTextErrorKind::Expected(
                    "identifier outside the reserved __fgdb_anonymous_ namespace",
                ),
            ));
        }
        self.advance()?;
        Ok(name)
    }
    fn reject_delimited_keyword(&self) -> Result<(), GraphPatternTextError> {
        if matches!(self.current.kind, TokenKind::DelimitedKeyword(_)) {
            return Err(error(
                self.current.at,
                GraphPatternTextErrorKind::Expected("a delimited identifier that is not a keyword"),
            ));
        }
        Ok(())
    }
    /// A label, relationship type, property key or map key: openCypher's
    /// SchemaName, which any keyword may spell (`:Order`, `n.limit`,
    /// ``{`match`: 1}``). It has no clause or function dispatch, so it admits
    /// the delimited token; plain names follow the identifier checks.
    fn schema_name(&mut self) -> Result<Name<'a>, GraphPatternTextError> {
        let TokenKind::DelimitedKeyword(text) = self.current.kind else {
            return self.name();
        };
        let name = Name {
            text,
            at: self.current.at,
        };
        self.advance()?;
        Ok(name)
    }
    /// Graph-only operand shortcuts must respect the same element scopes as
    /// the scalar compiler. A shadowed name denotes the local value; it must
    /// never silently rebind to a graph entity in id(), COUNT(), or metadata.
    fn require_unshadowed_graph_binding(
        &self,
        name: Name<'a>,
    ) -> Result<(), GraphPatternTextError> {
        if self.elements.contains(&name.text) {
            return Err(error(name.at, GraphPatternTextErrorKind::UnknownVariable));
        }
        Ok(())
    }

    /// Resolve a lexical element without capturing a post-aggregate local
    /// into an input expression evaluated before that local exists.
    fn element_offset(&self, binding: usize, at: usize) -> Result<usize, GraphPatternTextError> {
        if self.aggregate_argument.is_some_and(|base| binding < base) {
            return Err(error(
                at,
                GraphPatternTextErrorKind::Expected(
                    "an aggregate argument independent of enclosing element locals",
                ),
            ));
        }
        Ok(self.elements.len() - 1 - binding)
    }

    fn variable(&mut self) -> Result<Name<'a>, GraphPatternTextError> {
        let name = self.name()?;
        self.require_unshadowed_graph_binding(name)?;
        if !self
            .syntax
            .variables
            .iter()
            .any(|var| var.text == name.text)
        {
            return Err(error(name.at, GraphPatternTextErrorKind::UnknownVariable));
        }
        Ok(name)
    }
    fn require_property_variable(&self, name: Name<'a>) -> Result<(), GraphPatternTextError> {
        self.require_unshadowed_graph_binding(name)?;
        if self
            .syntax
            .variables
            .iter()
            .any(|variable| variable.text == name.text)
            || self
                .syntax
                .visible_edge(name.text)
                .is_some_and(|(edge, _)| edge.walk.is_none())
        {
            return Ok(());
        }
        if self.syntax.names_path(name.text) || self.syntax.visible_edge(name.text).is_some() {
            return Err(error(
                name.at,
                GraphPatternTextErrorKind::Expected("single fixed-length relationship or vertex"),
            ));
        }
        Err(error(name.at, GraphPatternTextErrorKind::UnknownVariable))
    }

    fn property_variable(&mut self) -> Result<Name<'a>, GraphPatternTextError> {
        let name = self.name()?;
        self.require_property_variable(name)?;
        Ok(name)
    }
    fn capacity(
        &self,
        count: usize,
        limit: usize,
        dimension: crate::algebra::PatternLimitDimension,
    ) -> Result<(), GraphPatternTextError> {
        if count < limit {
            return Ok(());
        }
        Err(error(
            self.current.at,
            GraphPatternTextErrorKind::Build(PatternBuildError::LimitExceeded {
                dimension,
                limit,
                observed: count + 1,
            }),
        ))
    }
    /// Reserved namespace prefix for anonymous pattern-node bindings. The
    /// lexer's identifier grammar admits it and `name()` refuses it for
    /// user-written identifiers, making the names unreferenceable public
    /// syntax while remaining ordinary validated builder variables.
    const ANONYMOUS_PREFIX: &'static str = "__fgdb_anonymous_";

    fn anonymous_name(ordinal: usize) -> &'static str {
        const ANONYMOUS_NAMES: [&str; MAX_PATTERN_VERTICES] = [
            "__fgdb_anonymous_0",
            "__fgdb_anonymous_1",
            "__fgdb_anonymous_2",
            "__fgdb_anonymous_3",
            "__fgdb_anonymous_4",
            "__fgdb_anonymous_5",
            "__fgdb_anonymous_6",
            "__fgdb_anonymous_7",
            "__fgdb_anonymous_8",
            "__fgdb_anonymous_9",
            "__fgdb_anonymous_10",
            "__fgdb_anonymous_11",
            "__fgdb_anonymous_12",
            "__fgdb_anonymous_13",
            "__fgdb_anonymous_14",
            "__fgdb_anonymous_15",
            "__fgdb_anonymous_16",
            "__fgdb_anonymous_17",
            "__fgdb_anonymous_18",
            "__fgdb_anonymous_19",
            "__fgdb_anonymous_20",
            "__fgdb_anonymous_21",
            "__fgdb_anonymous_22",
            "__fgdb_anonymous_23",
            "__fgdb_anonymous_24",
            "__fgdb_anonymous_25",
            "__fgdb_anonymous_26",
            "__fgdb_anonymous_27",
            "__fgdb_anonymous_28",
            "__fgdb_anonymous_29",
            "__fgdb_anonymous_30",
            "__fgdb_anonymous_31",
            "__fgdb_anonymous_32",
            "__fgdb_anonymous_33",
            "__fgdb_anonymous_34",
            "__fgdb_anonymous_35",
            "__fgdb_anonymous_36",
            "__fgdb_anonymous_37",
            "__fgdb_anonymous_38",
            "__fgdb_anonymous_39",
            "__fgdb_anonymous_40",
            "__fgdb_anonymous_41",
            "__fgdb_anonymous_42",
            "__fgdb_anonymous_43",
            "__fgdb_anonymous_44",
            "__fgdb_anonymous_45",
            "__fgdb_anonymous_46",
            "__fgdb_anonymous_47",
            "__fgdb_anonymous_48",
            "__fgdb_anonymous_49",
            "__fgdb_anonymous_50",
            "__fgdb_anonymous_51",
            "__fgdb_anonymous_52",
            "__fgdb_anonymous_53",
            "__fgdb_anonymous_54",
            "__fgdb_anonymous_55",
            "__fgdb_anonymous_56",
            "__fgdb_anonymous_57",
            "__fgdb_anonymous_58",
            "__fgdb_anonymous_59",
            "__fgdb_anonymous_60",
            "__fgdb_anonymous_61",
            "__fgdb_anonymous_62",
            "__fgdb_anonymous_63",
            "__fgdb_anonymous_64",
        ];
        ANONYMOUS_NAMES[ordinal]
    }
    /// A relationship written without a name but with a property map gets a
    /// private binding in the same reserved namespace, so the map filters it
    /// as it filters a named relationship. The ordinal is the relationship's
    /// position in the statement, which no other live relationship shares.
    fn anonymous_edge_name(ordinal: usize) -> &'static str {
        const ANONYMOUS_EDGE_NAMES: [&str; MAX_PATTERN_EDGES] = [
            "__fgdb_anonymous_r0",
            "__fgdb_anonymous_r1",
            "__fgdb_anonymous_r2",
            "__fgdb_anonymous_r3",
            "__fgdb_anonymous_r4",
            "__fgdb_anonymous_r5",
            "__fgdb_anonymous_r6",
            "__fgdb_anonymous_r7",
            "__fgdb_anonymous_r8",
            "__fgdb_anonymous_r9",
            "__fgdb_anonymous_r10",
            "__fgdb_anonymous_r11",
            "__fgdb_anonymous_r12",
            "__fgdb_anonymous_r13",
            "__fgdb_anonymous_r14",
            "__fgdb_anonymous_r15",
            "__fgdb_anonymous_r16",
            "__fgdb_anonymous_r17",
            "__fgdb_anonymous_r18",
            "__fgdb_anonymous_r19",
            "__fgdb_anonymous_r20",
            "__fgdb_anonymous_r21",
            "__fgdb_anonymous_r22",
            "__fgdb_anonymous_r23",
            "__fgdb_anonymous_r24",
            "__fgdb_anonymous_r25",
            "__fgdb_anonymous_r26",
            "__fgdb_anonymous_r27",
            "__fgdb_anonymous_r28",
            "__fgdb_anonymous_r29",
            "__fgdb_anonymous_r30",
            "__fgdb_anonymous_r31",
            "__fgdb_anonymous_r32",
            "__fgdb_anonymous_r33",
            "__fgdb_anonymous_r34",
            "__fgdb_anonymous_r35",
            "__fgdb_anonymous_r36",
            "__fgdb_anonymous_r37",
            "__fgdb_anonymous_r38",
            "__fgdb_anonymous_r39",
            "__fgdb_anonymous_r40",
            "__fgdb_anonymous_r41",
            "__fgdb_anonymous_r42",
            "__fgdb_anonymous_r43",
            "__fgdb_anonymous_r44",
            "__fgdb_anonymous_r45",
            "__fgdb_anonymous_r46",
            "__fgdb_anonymous_r47",
            "__fgdb_anonymous_r48",
            "__fgdb_anonymous_r49",
            "__fgdb_anonymous_r50",
            "__fgdb_anonymous_r51",
            "__fgdb_anonymous_r52",
            "__fgdb_anonymous_r53",
            "__fgdb_anonymous_r54",
            "__fgdb_anonymous_r55",
            "__fgdb_anonymous_r56",
            "__fgdb_anonymous_r57",
            "__fgdb_anonymous_r58",
            "__fgdb_anonymous_r59",
            "__fgdb_anonymous_r60",
            "__fgdb_anonymous_r61",
            "__fgdb_anonymous_r62",
            "__fgdb_anonymous_r63",
        ];
        ANONYMOUS_EDGE_NAMES[ordinal]
    }
    /// The private name for the relationship being parsed. Its statement
    /// ordinal is free unless a rolled-back probe reused it, so every visible
    /// relationship and every ancestor's private spelling is checked too: a
    /// shared name would correlate two different relationships.
    fn anonymous_edge(&self) -> Result<Name<'a>, GraphPatternTextError> {
        let taken = |name: &str| {
            self.outer_anonymous.contains(&name)
                || self
                    .syntax
                    .visible_edges()
                    .any(|(edge, _)| edge.variable.is_some_and(|seen| seen.text == name))
        };
        let ordinal = (self.edge_count..MAX_PATTERN_EDGES)
            .chain(0..self.edge_count)
            .find(|&ordinal| !taken(Self::anonymous_edge_name(ordinal)))
            .ok_or_else(|| {
                error(
                    self.current.at,
                    GraphPatternTextErrorKind::Build(PatternBuildError::LimitExceeded {
                        dimension: crate::algebra::PatternLimitDimension::Edges,
                        limit: MAX_PATTERN_EDGES,
                        observed: MAX_PATTERN_EDGES + 1,
                    }),
                )
            })?;
        Ok(Name {
            text: Self::anonymous_edge_name(ordinal),
            at: self.current.at,
        })
    }
    fn node_head(&mut self) -> Result<Name<'a>, GraphPatternTextError> {
        use crate::algebra::PatternLimitDimension;
        self.punct(b'(', "(")?;
        // A node with only labels, a property map or a predicate is anonymous.
        let name = if matches!(self.current.kind, TokenKind::Punct(b')' | b':' | b'{'))
            || self.is_word("WHERE")
        {
            self.capacity(
                self.syntax.variables.len(),
                MAX_PATTERN_VERTICES,
                PatternLimitDimension::Vertices,
            )?;
            // Anonymous node: synthesize a private binding under the reserved
            // `__fgdb_anonymous_` prefix, skipping every user-written name and
            // every prior synthesis. The names are still validated builder
            // variables, so scoped bodies, boolean templates and property
            // filters work unchanged; they are invisible because `name()`
            // refuses the prefix and the RETURN * expansion skips it.
            let ordinal = (0..MAX_PATTERN_VERTICES)
                .find(|&ordinal| {
                    let name = Self::anonymous_name(ordinal);
                    !self.outer_anonymous.contains(&name)
                        && !self.syntax.variables.iter().any(|var| var.text == name)
                })
                .ok_or_else(|| {
                    error(
                        self.current.at,
                        GraphPatternTextErrorKind::Build(PatternBuildError::LimitExceeded {
                            dimension: PatternLimitDimension::Vertices,
                            limit: MAX_PATTERN_VERTICES,
                            observed: MAX_PATTERN_VERTICES + 1,
                        }),
                    )
                })?;
            self.syntax.variables.push(Name {
                text: Self::anonymous_name(ordinal),
                at: self.current.at,
            });
            *self.syntax.variables.last().expect("just pushed")
        } else {
            let name = self.name()?;
            if self.syntax.names_path(name.text) {
                return Err(error(
                    name.at,
                    GraphPatternTextErrorKind::Expected("vertex distinct from path binding"),
                ));
            }
            if !self
                .syntax
                .variables
                .iter()
                .any(|var| var.text == name.text)
            {
                self.capacity(
                    self.syntax.variables.len(),
                    MAX_PATTERN_VERTICES,
                    PatternLimitDimension::Vertices,
                )?;
                self.syntax.variables.push(name);
            }
            name
        };
        while self.take(b':')? {
            self.capacity(
                self.predicates,
                MAX_PATTERN_PREDICATES,
                PatternLimitDimension::Predicates,
            )?;
            let label = self.schema_name()?;
            self.syntax.labels.push((name, label));
            self.predicates += 1;
        }
        Ok(name)
    }

    fn finish_node(&mut self, name: Name<'a>) -> Result<(), GraphPatternTextError> {
        self.property_map(name, false)?;
        if self.take_word("WHERE")? {
            // Attach to the positive pattern before OPTIONAL null extension or
            // EXISTS witness selection. Only already-visible bindings resolve.
            self.boolean_predicates()?;
        }
        self.punct(b')', ")")
    }

    /// Inline maps are conjunctions in this positive pattern, not assignments
    /// or a separate evaluator. In particular, OPTIONAL owns these predicates
    /// before null extension, and equality with NULL is not an IS NULL test.
    /// A fixed relationship's map filters its captured occurrence, including
    /// when its comparison value comes from a preceding WITH or UNWIND row.
    fn property_map(
        &mut self,
        variable: Name<'a>,
        edge: bool,
    ) -> Result<(), GraphPatternTextError> {
        if !self.take(b'{')? || self.take(b'}')? {
            return Ok(());
        }
        let mut keys = Vec::new();
        loop {
            self.capacity(
                self.predicates,
                MAX_PATTERN_PREDICATES,
                crate::algebra::PatternLimitDimension::Predicates,
            )?;
            let key = self.schema_name()?;
            if keys.contains(&key.text) {
                return Err(error(
                    key.at,
                    GraphPatternTextErrorKind::Expected(if edge {
                        "distinct property name in relationship map"
                    } else {
                        "distinct property name in node map"
                    }),
                ));
            }
            self.punct(b':', ":")?;
            let row = if self.row_value_is_computed()? {
                // A key computed from the leading row is a private join
                // column, as `row.key` is (fgdb-2npty).
                Some(self.computed_imported_operand()?)
            } else {
                self.imported_row_field()?
            };
            if let Some(row) = row {
                self.read_correlations
                    .push((variable, CorrelationTarget::Property(key), row));
            } else if let Some(predicate) = self.stored_property_operand(variable, key, edge)? {
                self.syntax.filters.push(predicate);
            } else if !edge && self.computed_value_follows()? {
                let predicate = self.constant_property_operand(variable, key)?;
                self.syntax.filters.push(predicate);
            } else {
                // A visible element's property is a row-dependent equality,
                // lowered by the same scope and identity rules as WHERE.
                let predicate = self.property_operand(variable, key, IntegerComparison::Equal)?;
                self.syntax.filters.push(predicate);
            }
            keys.push(key.text);
            self.predicates += 1;
            if !self.take(b',')? {
                break;
            }
        }
        self.punct(b'}', "}")
    }

    fn number(&mut self, expected: GqlParameterType) -> Result<Number, GraphPatternTextError> {
        self.reject_delimited_keyword()?;
        let at = self.current.at;
        if let TokenKind::Parameter(name) = self.current.kind {
            self.check_declared_parameter(name, expected, at)?;
            let index = self.register_parameter(name, expected, at)?;
            self.advance()?;
            return Ok(Number::Parameter(index));
        }
        let negative = expected == GqlParameterType::Int64 && self.take(b'-')?;
        let TokenKind::Digits(digits) = self.current.kind else {
            return Err(error(
                at,
                GraphPatternTextErrorKind::Expected("typed integer or numeric parameter"),
            ));
        };
        let magnitude = integer_magnitude(digits)
            .ok_or_else(|| error(at, GraphPatternTextErrorKind::IntegerOutOfRange))?;
        let value = match expected {
            GqlParameterType::Scalar(_) => {
                return Err(error(
                    at,
                    GraphPatternTextErrorKind::Expected("declared scalar parameter"),
                ));
            }
            GqlParameterType::UInt64 => GqlParameterValue::UInt64(magnitude),
            GqlParameterType::Int64 => {
                let signed = if negative {
                    -i128::from(magnitude)
                } else {
                    i128::from(magnitude)
                };
                GqlParameterValue::Int64(
                    i64::try_from(signed)
                        .map_err(|_| error(at, GraphPatternTextErrorKind::IntegerOutOfRange))?,
                )
            }
            GqlParameterType::List | GqlParameterType::Map => {
                return Err(error(
                    at,
                    GraphPatternTextErrorKind::Expected(
                        "collection parameters are not scalar operands",
                    ),
                ));
            }
        };
        self.advance()?;
        Ok(Number::Literal(value))
    }

    /// Named arguments and implicit execution context spend the same admitted
    /// slot budget, regardless of which one is encountered first.
    fn register_parameter(
        &mut self,
        name: &str,
        expected: GqlParameterType,
        at: usize,
    ) -> Result<usize, GraphPatternTextError> {
        let page_only = self.flexible_page_parameters.remove(name);
        if let Some(index) = self
            .syntax
            .parameters
            .iter()
            .position(|spec| spec.name == name)
        {
            let spec = &mut self.syntax.parameters[index];
            if spec.parameter_type != expected {
                if page_only
                    && self.in_page_expression
                    && spec.parameter_type == GqlParameterType::UInt64
                    && expected == GqlParameterType::Int64
                    && !self.parameter_types.contains_key(name)
                {
                    spec.parameter_type = expected;
                } else {
                    return Err(error(
                        at,
                        GraphPatternTextErrorKind::ConflictingParameterTypes,
                    ));
                }
            }
            spec.occurrences += 1;
            return Ok(index);
        }
        if self.syntax.parameters.len() >= crate::parameters::MAX_GQL_PARAMETER_COUNT {
            return Err(error(at, GraphPatternTextErrorKind::ParameterDeclaration));
        }
        let index = self.syntax.parameters.len();
        self.syntax.parameters.push(GqlParameterSpec {
            name: name.to_owned(),
            parameter_type: expected,
            requires_positive: false,
            occurrences: 1,
        });
        self.syntax.parameter_offsets.push(at);
        Ok(index)
    }

    /// Register one shared, instant-free requirement for every current-time
    /// call in this template. The reserved name is impossible in user text.
    fn statement_time_parameter(&mut self, at: usize) -> Result<usize, GraphPatternTextError> {
        self.register_parameter(
            crate::parameters::STATEMENT_TIME_PARAMETER,
            GqlParameterType::Scalar(fgdb_types::CanonicalScalarKind::Timestamp),
            at,
        )
    }
    /// Whether a comparison operator starts at the current token.
    fn at_comparison(&self) -> bool {
        matches!(
            self.current.kind,
            TokenKind::Punct(b'=' | b'!' | b'<' | b'>')
        )
    }
    fn comparison(&mut self) -> Result<IntegerComparison, GraphPatternTextError> {
        use IntegerComparison::*;
        if self.take(b'=')? {
            return Ok(Equal);
        }
        if self.take(b'!')? {
            self.punct(b'=', "!=")?;
            return Ok(NotEqual);
        }
        if self.take(b'<')? {
            return Ok(if self.take(b'=')? {
                LessOrEqual
            } else if self.take(b'>')? {
                NotEqual
            } else {
                Less
            });
        }
        if self.take(b'>')? {
            return Ok(if self.take(b'=')? {
                GreaterOrEqual
            } else {
                Greater
            });
        }
        Err(error(
            self.current.at,
            GraphPatternTextErrorKind::Expected("comparison operator"),
        ))
    }
    /// Common scoped MATCH/WHERE grammar for ordinary and aggregate RETURN.
    fn parse_head(&mut self) -> Result<(), GraphPatternTextError> {
        self.parse_scoped_head()
    }
    fn parse(mut self) -> Result<Syntax<'a>, GraphPatternTextError> {
        self.parse_head()?;
        self.parse_columns()?;
        self.parse_row_ordering()?;
        self.parse_pagination()?;
        self.end()?;
        Ok(self.syntax)
    }

    fn parse_columns(&mut self) -> Result<(), GraphPatternTextError> {
        use crate::algebra::PatternLimitDimension;
        self.syntax.distinct = self.take_word("DISTINCT")?;
        if !self.syntax.distinct {
            self.take_all_quantifier()?;
        }
        if self.take(b'*')? {
            self.syntax.columns.extend(
                self.syntax
                    .variables
                    .iter()
                    .copied()
                    .filter(|name| !name.text.starts_with(Self::ANONYMOUS_PREFIX))
                    .map(|name| Column {
                        variable: name,
                        property: None,
                        path: None,
                        alias: name,
                        collect: None,
                    }),
            );
            let paths: Vec<_> = (self.syntax.path.iter())
                .chain(&self.syntax.scope_paths)
                .copied()
                .collect();
            for name in paths {
                self.capacity(
                    self.syntax.columns.len(),
                    MAX_PATTERN_VERTICES,
                    PatternLimitDimension::Columns,
                )?;
                let path = self.syntax.bare_path_function(name.text);
                self.syntax.columns.push(Column {
                    variable: name,
                    property: None,
                    path,
                    alias: name,
                    collect: None,
                });
            }
            let edges: Vec<_> = self
                .syntax
                .visible_edges()
                .filter_map(|(edge, _)| edge.variable)
                .filter(|name| !name.text.starts_with(Self::ANONYMOUS_PREFIX))
                .collect();
            for name in edges {
                self.capacity(
                    self.syntax.columns.len(),
                    MAX_PATTERN_VERTICES,
                    PatternLimitDimension::Columns,
                )?;
                let path = self.syntax.bare_path_function(name.text);
                self.syntax.columns.push(Column {
                    variable: name,
                    property: None,
                    path,
                    alias: name,
                    collect: None,
                });
            }
            // openCypher orders RETURN *'s columns by name (fgdb-7jja3).
            self.syntax
                .columns
                .sort_by(|a, b| a.alias.text.cmp(b.alias.text));
        } else {
            loop {
                self.capacity(
                    self.syntax.columns.len(),
                    MAX_PATTERN_VERTICES,
                    PatternLimitDimension::Columns,
                )?;
                let at = self.current.at;
                let (expression, collect) = match self.named_pattern_comprehension_column()? {
                    Some((element, scope)) => (element, Some(scope)),
                    None => (self.name()?, None),
                };
                let start = expression.text.eq_ignore_ascii_case("startNode");
                let (variable, property, path) = if collect.is_some() {
                    (expression, None, None)
                } else if self.is_punct(b'(')
                    && (start || expression.text.eq_ignore_ascii_case("endNode"))
                {
                    // openCypher startNode(r)/endNode(r): the bound endpoint.
                    self.advance()?;
                    let edge = self.edge_variable()?;
                    self.punct(b')', ")")?;
                    (self.edge_endpoint(edge, start)?, None, None)
                } else if self.is_punct(b'(') {
                    let function = Self::path_function(expression)?;
                    self.advance()?;
                    let variable = match function {
                        GraphPathFunction::Labels => self.vertex_variable()?,
                        GraphPathFunction::Type => self.edge_variable()?,
                        GraphPathFunction::Properties => self.property_variable()?,
                        _ => self.path_variable()?,
                    };
                    self.punct(b')', ")")?;
                    (variable, None, Some(function))
                } else if self.syntax.names_path(expression.text) {
                    (
                        expression,
                        None,
                        self.syntax.bare_path_function(expression.text),
                    )
                } else if self.syntax.visible_edge(expression.text).is_some() {
                    let property = if self.take(b'.')? {
                        self.require_property_variable(expression)?;
                        Some(self.schema_name()?)
                    } else {
                        None
                    };
                    // A quantified relationship is its walk's edge list.
                    let path = self.syntax.bare_path_function(expression.text);
                    (expression, property, path)
                } else {
                    if !self
                        .syntax
                        .variables
                        .iter()
                        .any(|name| name.text == expression.text)
                    {
                        return Err(error(
                            expression.at,
                            GraphPatternTextErrorKind::UnknownVariable,
                        ));
                    }
                    let property = if self.take(b'.')? {
                        Some(self.schema_name()?)
                    } else {
                        None
                    };
                    (expression, property, None)
                };
                // An unaliased item is named by its exact source text, as in
                // openCypher (`a.title`, `labels(p)`): never by its siblings.
                let end = self.current.at;
                let alias = if self.take_word("AS")? {
                    self.name()?
                } else {
                    self.source_name(at, end)
                };
                if self
                    .syntax
                    .columns
                    .iter()
                    .any(|column| column.alias.text == alias.text)
                {
                    return Err(error(
                        alias.at,
                        GraphPatternTextErrorKind::Build(PatternBuildError::DuplicateProjection),
                    ));
                }
                self.syntax.columns.push(Column {
                    variable,
                    property,
                    path,
                    alias,
                    collect,
                });
                if !self.take(b',')? {
                    break;
                }
            }
        }
        Ok(())
    }

    fn path_function(name: Name<'a>) -> Result<GraphPathFunction, GraphPatternTextError> {
        // `length(p)` is the openCypher spelling of PATH_LENGTH (fgdb-j687q).
        if name.text.eq_ignore_ascii_case("path_length") || name.text.eq_ignore_ascii_case("length")
        {
            Ok(GraphPathFunction::Length)
        } else if name.text.eq_ignore_ascii_case("nodes") {
            Ok(GraphPathFunction::Nodes)
        } else if name.text.eq_ignore_ascii_case("edges")
            // openCypher's spelling of the same list (fgdb-2277w laws use it).
            || name.text.eq_ignore_ascii_case("relationships")
        {
            Ok(GraphPathFunction::Edges)
        } else if name.text.eq_ignore_ascii_case("labels") {
            Ok(GraphPathFunction::Labels)
        } else if name.text.eq_ignore_ascii_case("type") {
            Ok(GraphPathFunction::Type)
        } else if name.text.eq_ignore_ascii_case("properties") {
            Ok(GraphPathFunction::Properties)
        } else {
            Err(error(
                name.at,
                GraphPatternTextErrorKind::Expected("path function"),
            ))
        }
    }

    fn vertex_variable(&mut self) -> Result<Name<'a>, GraphPatternTextError> {
        let name = self.name()?;
        self.require_unshadowed_graph_binding(name)?;
        if !self.syntax.variables.iter().any(|v| v.text == name.text) {
            return Err(error(name.at, GraphPatternTextErrorKind::UnknownVariable));
        }
        Ok(name)
    }

    fn edge_variable(&mut self) -> Result<Name<'a>, GraphPatternTextError> {
        let name = self.name()?;
        self.require_unshadowed_graph_binding(name)?;
        if self.syntax.visible_edge(name.text).is_none() {
            return Err(error(name.at, GraphPatternTextErrorKind::UnknownVariable));
        }
        Ok(name)
    }

    /// The vertex a directed single-hop pattern edge starts (`start`) or ends
    /// at. `(a)-[r]->(b)` starts at `a`; `(a)<-[r]-(b)` starts at `b`. An
    /// undirected or quantified edge has no statically known endpoint. Nor
    /// does an OPTIONAL edge: where it is NULL its endpoint vertex may still
    /// be bound, and startNode(NULL) is NULL.
    fn edge_endpoint(
        &self,
        edge: Name<'a>,
        start: bool,
    ) -> Result<Name<'a>, GraphPatternTextError> {
        let (found, nullable) = self
            .syntax
            .visible_edge(edge.text)
            .ok_or_else(|| error(edge.at, GraphPatternTextErrorKind::UnknownVariable))?;
        if nullable {
            return Err(error(
                edge.at,
                GraphPatternTextErrorKind::Expected(
                    "a relationship outside OPTIONAL MATCH for startNode/endNode",
                ),
            ));
        }
        match (found.direction, found.walk) {
            (GlaDirection::Forward, None) => Ok(if start {
                found.source
            } else {
                found.destination
            }),
            (GlaDirection::Reverse, None) => Ok(if start {
                found.destination
            } else {
                found.source
            }),
            _ => Err(error(
                edge.at,
                GraphPatternTextErrorKind::Expected(
                    "a directed single-hop edge for startNode/endNode",
                ),
            )),
        }
    }

    fn path_variable(&mut self) -> Result<Name<'a>, GraphPatternTextError> {
        let name = self.name()?;
        self.require_unshadowed_graph_binding(name)?;
        if !self.syntax.names_path(name.text) {
            return Err(error(name.at, GraphPatternTextErrorKind::UnknownVariable));
        }
        Ok(name)
    }

    pub(in crate::graph_text) fn any_variable(
        &mut self,
    ) -> Result<Name<'a>, GraphPatternTextError> {
        let name = self.name()?;
        self.require_unshadowed_graph_binding(name)?;
        if !self.syntax.variables.iter().any(|v| v.text == name.text)
            && !self.syntax.names_path(name.text)
            && self.syntax.visible_edge(name.text).is_none()
        {
            return Err(error(name.at, GraphPatternTextErrorKind::UnknownVariable));
        }
        Ok(name)
    }
    fn parse_pagination(&mut self) -> Result<(), GraphPatternTextError> {
        if self.take_word("SKIP")? {
            self.syntax.offset = self.page_number()?;
        }
        if self.take_word("LIMIT")? {
            self.syntax.count = Some(self.page_number()?);
        }
        Ok(())
    }

    fn end(&self) -> Result<(), GraphPatternTextError> {
        if !matches!(self.current.kind, TokenKind::End) {
            return Err(error(
                self.current.at,
                GraphPatternTextErrorKind::Expected("end of statement"),
            ));
        }
        // A chain step parses with the statement's declarations, which other
        // steps may read; the chain checks them once, over every step.
        if self.chain_write {
            return Ok(());
        }
        self.check_parameter_declarations()
    }
}

#[derive(Clone)]
enum BoundFilter {
    WalkProperty {
        edge: usize,
        key: PropertyKeyId,
        comparison: IntegerComparison,
        value: Box<crate::set_text::ReadValueTemplate>,
        at: usize,
    },
    PathLength {
        variable: String,
        comparison: IntegerComparison,
        value: Number,
    },
    Property {
        variable: String,
        key: PropertyKeyId,
        comparison: IntegerComparison,
        value: Number,
    },
    /// Filter::ConstantProperty with its key resolved.
    ConstantProperty {
        variable: String,
        key: PropertyKeyId,
        value: Box<crate::set_text::ReadValueTemplate>,
        at: usize,
    },
    Boolean(boolean::BoundBooleanTemplate),
}
#[derive(Clone)]
struct BoundColumn {
    alias: String,
    variable: String,
    key: Option<PropertyKeyId>,
    path: Option<GraphPathFunction>,
    /// A pattern comprehension's list: its Collect clause (fgdb-7nwox).
    collect: Option<usize>,
}
impl BoundColumn {
    fn declaration(&self) -> GraphColumn<'_> {
        if let Some(clause) = self.collect {
            return GraphColumn::collection(&self.alias, clause);
        }
        if self.path == Some(GraphPathFunction::Edge)
            && let Some(key) = self.key
        {
            return GraphColumn::edge_property(&self.alias, &self.variable, key);
        }
        if let Some(function) = self.path {
            return GraphColumn::path(&self.alias, &self.variable, function);
        }
        match self.key {
            Some(key) => GraphColumn::property(&self.alias, &self.variable, key),
            None => GraphColumn::vertex(&self.alias, &self.variable),
        }
    }
}

/// Prepared syntax and schema, independent of parameter values and database
/// generations. Binding never lexes text, calls the catalog, or reads storage.
/// The host pins catalog/authorization validity; this is not a session lease.
#[derive(Clone)]
pub struct PreparedGraphText {
    statement: String,
    builder: GraphPatternBuilder,
    filters: Vec<BoundFilter>,
    scopes: Vec<BoundScope>,
    columns: Vec<BoundColumn>,
    visible_columns: Option<usize>,
    ordering: Vec<GraphValueOrder>,
    parameters: Vec<GqlParameterSpec>,
    parameter_offsets: Vec<usize>,
    offset: ReadPageNumber,
    count: Option<ReadPageNumber>,
    distinct: bool,
    return_at: usize,
    pub reverse_catalog: Option<std::sync::Arc<ReverseSymbolCatalog>>,
}

impl core::fmt::Debug for PreparedGraphText {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedGraphText")
            .field("columns", &self.columns.len())
            .field("parameters", &self.parameters.len())
            .field("scopes", &self.scopes.len())
            .field("definition", &"[REDACTED]")
            .finish()
    }
}

/// Each declared parameter's admitted argument, in declaration order. A
/// missing or mistyped argument refuses at its first use, and an argument no
/// parameter names refuses at `end`.
pub(crate) fn checked_parameter_values(
    parameters: &[GqlParameterSpec],
    offsets: &[usize],
    end: usize,
    arguments: &GqlParameters,
) -> Result<Vec<GqlParameterValue>, GraphPatternTextError> {
    // Signed client integers for SKIP/LIMIT parameters (fgdb-3dnpu).
    let admitted = arguments.admit_unsigned(parameters);
    let arguments: &GqlParameters = &admitted;
    let mut values = Vec::new();
    for (index, spec) in parameters.iter().enumerate() {
        let at = offsets[index];
        let value = arguments.get(&spec.name).ok_or_else(|| {
            error(
                at,
                if spec.is_statement_time() {
                    GraphPatternTextErrorKind::StatementTimeRequired
                } else {
                    GraphPatternTextErrorKind::MissingParameter
                },
            )
        })?;
        if !spec.parameter_type.accepts(value.parameter_type()) {
            return Err(error(
                at,
                GraphPatternTextErrorKind::ParameterTypeMismatch {
                    expected: spec.parameter_type,
                    found: value.parameter_type(),
                },
            ));
        }
        values.push(value);
    }
    if arguments.len()
        != parameters
            .iter()
            .filter(|spec| !spec.is_statement_time())
            .count()
    {
        return Err(error(end, GraphPatternTextErrorKind::UnexpectedArguments));
    }
    Ok(values)
}

#[cfg(test)]
mod statement_time_parameter_tests {
    use super::*;

    #[test]
    fn statement_time_and_named_parameters_share_the_slot_limit_in_either_order() {
        let limit = crate::parameters::MAX_GQL_PARAMETER_COUNT;
        for time_first in [false, true] {
            let mut parser = Parser::new("").unwrap();
            if time_first {
                assert_eq!(parser.statement_time_parameter(0).unwrap(), 0);
            }
            for index in 0..limit - usize::from(time_first) {
                parser
                    .register_parameter(&format!("p{index}"), GqlParameterType::Int64, index)
                    .unwrap();
            }
            assert_eq!(parser.syntax.parameters.len(), limit);
            let error = if time_first {
                // Repeated calls retain one slot even when every slot is used.
                assert_eq!(parser.statement_time_parameter(limit).unwrap(), 0);
                parser
                    .register_parameter("overflow", GqlParameterType::Int64, limit)
                    .unwrap_err()
            } else {
                parser.statement_time_parameter(limit).unwrap_err()
            };
            assert_eq!(error.kind, GraphPatternTextErrorKind::ParameterDeclaration);
            assert_eq!(error.offset, limit);
            assert_eq!(parser.syntax.parameters.len(), limit);
            assert_eq!(parser.syntax.parameter_offsets.len(), limit);
        }
    }
}

impl PreparedGraphText {
    /// Prepare the bounded graph-pattern text profile. Keywords are ASCII
    /// case-insensitive; names are case-sensitive. RETURN defaults to ALL.
    /// The mandatory root may have AND-conjoined EXISTS/NOT EXISTS { MATCH }
    /// predicates, followed by correlated OPTIONAL MATCH clauses. A WHERE
    /// after OPTIONAL belongs to that child, before null extension. Scoped
    /// children require a visible correlation; other components may be
    /// independent. Nested scopes and wholly uncorrelated children refuse.
    /// Comma-separated components may join through property or identity
    /// comparisons without an edge between them. Independent scans use one
    /// complete admitted vertex domain, preserve isolates and bag occurrences,
    /// and conservatively retain whole-vertex transaction scan observations.
    /// This is governed nested-loop enumeration, not a hash/FreeJoin optimizer.
    /// Property WHERE operands also accept single-quoted UCS_BASIC strings,
    /// TRUE/FALSE/NULL, and IS [NOT] NULL. Only doubled quotes escape a quote;
    /// quoted keywords and parameter-looking text remain literal payloads.
    /// Nodes also accept `{key: literal, other: $parameter}` equality maps.
    /// Empty maps are no-ops; duplicate keys and expression operands refuse.
    /// Each entry shares the predicate budget and stays in its MATCH scope.
    /// WHERE also supports parentheses and NOT > AND > OR precedence, with
    /// three-valued comparisons over properties or vertex identities. The new
    /// Boolean program evaluates leaves eagerly; only final TRUE survives.
    /// Existing flat conjunctions retain their original lowering. Boolean
    /// subquery operands/mixed root EXISTS expressions remain unsupported;
    /// positive WHERE expressions inside EXISTS and OPTIONAL are supported.
    /// ORDER BY selects returned expressions or aliases, with ASC/DESC and
    /// independent NULLS FIRST/LAST (default LAST). Whole rows break ties.
    /// Ordering precedes SKIP/LIMIT. An unprojected property, path function
    /// or bound variable sorts through a hidden cell, refused under DISTINCT.
    ///
    /// Plain MATCH and explicit MATCH WALK accept bounded `[:R*min..max]`,
    /// `[:R*k]` and `[:R*..max]` atoms. The omitted minimum is one; zero is
    /// explicit. Bounds are integer literals with 0 <= min <= max <= 1024.
    /// The default DIFFERENT EDGES match mode forbids relationship reuse across
    /// every atom and comma-separated part of one MATCH, in either direction.
    /// Repeated vertices and parallel relationships remain distinct occurrences.
    /// MATCH REPEATABLE ELEMENTS permits relationship reuse; MATCH TRAIL still
    /// forbids reuse within its atom. Each later MATCH, OPTIONAL MATCH and
    /// existential pattern has its own match mode and relationship inventory.
    /// A root `MATCH p = ...` captures its ordered path, including real edge IDs.
    /// MATCH ALL SHORTEST WALK prefix selects all tied minimum-hop occurrences
    /// within the interval, separately for each endpoint pair. This native
    /// profile requires exactly one quantified atom in its positive pattern;
    /// compound shortest-path patterns refuse rather than selecting each atom
    /// independently and pretending to minimize total path length.
    /// Endpoint predicates do not filter transit vertices. OPTIONAL and
    /// existential MATCH use the same finite bounds. The same head grammar feeds
    /// aggregate queries and query-selected writes. Bare/open-ended quantifiers,
    /// hop parameters and weighted search remain unsupported. Captured paths
    /// support RETURN p, path_length(p), nodes(p), edges(p), and conjunctive
    /// length comparisons or IS [NOT] NULL predicates. Scoped captures refuse.
    ///
    /// Syntax is completely validated before calling `resolve`. Each unique
    /// (kind,name) is resolved once across ALL scopes. Unknown/wrong-kind names
    /// refuse. Numeric arguments use one schema and retain original offsets.
    pub fn prepare(
        statement: &str,
        resolve: impl FnMut(GraphSymbolKind, &str) -> Option<GraphSymbol>,
    ) -> Result<Self, GraphPatternTextError> {
        Self::from_syntax(statement, Parser::new(statement)?.parse()?, resolve)
    }

    pub fn prepare_with_resolver(
        statement: &str,
        resolve: impl GraphSymbolResolver,
    ) -> Result<Self, GraphPatternTextError> {
        let parser = Parser::new(statement)?.with_zones(resolve.time_zones());
        Self::from_syntax(statement, parser.parse()?, resolve)
    }

    fn from_syntax<'a>(
        statement: &str,
        syntax: Syntax<'a>,
        mut resolve: impl GraphSymbolResolver,
    ) -> Result<Self, GraphPatternTextError> {
        // Aggregate output expressions share this syntax but are not part
        // of the input projection. Freeze their metadata catalog here too.
        syntax.element_catalog.resolve(&mut resolve, statement);
        let mut cache = BTreeMap::new();
        let mut symbol = |kind, name: Name<'a>| -> Result<GraphSymbol, GraphPatternTextError> {
            let key = (kind, name.text.to_owned());
            if let Some(value) = cache.get(&key) {
                return Ok(*value);
            }
            let value = resolve
                .resolve_symbol(kind, name.text)
                .ok_or_else(|| error(name.at, GraphPatternTextErrorKind::UnknownSymbol(kind)))?;
            if value.kind() != kind {
                return Err(error(
                    name.at,
                    GraphPatternTextErrorKind::WrongSymbolKind {
                        expected: kind,
                        found: value.kind(),
                    },
                ));
            }
            cache.insert(key, value);
            Ok(value)
        };
        let edge_variables: Vec<&str> = syntax
            .visible_edges()
            .filter_map(|(edge, _)| edge.variable.map(|name| name.text))
            .collect();
        let (builder, filters) = scoped::resolve_pattern(
            syntax.match_mode,
            &syntax.variables[..syntax.root_variables],
            &syntax.labels,
            &syntax.edges,
            syntax.filters,
            &mut symbol,
        )?;
        let mut scopes = Vec::new();
        for scope in syntax.scopes {
            scopes.push(scope.resolve(&mut symbol)?);
        }
        let mut columns = Vec::new();
        let mut hidden_alias = 0usize;
        for (index, column) in syntax.columns.iter().enumerate() {
            let key = if let Some(name) = column.property {
                let GraphSymbol::Property(key) = symbol(GraphSymbolKind::Property, name)? else {
                    unreachable!("symbol domain checked above")
                };
                Some(key)
            } else {
                None
            };
            columns.push(BoundColumn {
                alias: if syntax.visible_columns.is_some_and(|width| index >= width) {
                    loop {
                        let alias = format!("__fgdb_sort_{hidden_alias}");
                        hidden_alias += 1;
                        if !syntax
                            .columns
                            .iter()
                            .any(|column| column.alias.text == alias)
                        {
                            break alias;
                        }
                    }
                } else {
                    column.alias.text.to_owned()
                },
                variable: column.variable.text.to_owned(),
                key,
                path: if key.is_some() && edge_variables.contains(&column.variable.text) {
                    Some(GraphPathFunction::Edge)
                } else {
                    column.path
                },
                collect: column.collect,
            });
        }
        // Compile the actual scope topology for structural validation. Do not
        // flatten optional edges into mandatory MATCH or expose EXISTS locals.
        // Numeric operands are not inspected by this preparation-only check.
        let clauses: Vec<_> = scopes.iter().map(BoundScope::clause).collect();
        let projected: Vec<_> = columns.iter().map(BoundColumn::declaration).collect();
        built(
            syntax.return_at,
            builder.prepare_values_with_clauses(&clauses, &projected, 0, None),
        )?;
        let needs_reverse = columns.iter().any(|c| {
            matches!(
                c.path,
                Some(
                    GraphPathFunction::Labels
                        | GraphPathFunction::Type
                        | GraphPathFunction::Properties
                )
            )
        });
        let reverse_catalog = if needs_reverse {
            Some(std::sync::Arc::new(ReverseSymbolCatalog::from_resolver(
                &mut resolve,
                statement,
            )))
        } else {
            None
        };
        Ok(Self {
            statement: statement.to_owned(),
            builder,
            filters,
            scopes,
            columns,
            visible_columns: syntax.visible_columns,
            ordering: syntax.ordering,
            parameters: syntax.parameters,
            parameter_offsets: syntax.parameter_offsets,
            offset: syntax.offset,
            count: syntax.count,
            distinct: syntax.distinct,
            return_at: syntax.return_at,
            reverse_catalog,
        })
    }

    /// Explicit plaintext definition export; Debug never emits it.
    #[must_use]
    pub fn statement(&self) -> &str {
        &self.statement
    }
    #[must_use]
    pub fn parameter_schema(&self) -> &[GqlParameterSpec] {
        &self.parameters
    }

    /// Versioned, value-independent template transcript: resolved builder
    /// template, filters, scopes, projections, ordering, paging shape and
    /// parameter identity. Statement text and parameter values never enter.
    #[must_use]
    pub fn template_bytes(&self) -> Vec<u8> {
        use crate::graph_text::boolean::append_number;
        fn append_name(bytes: &mut Vec<u8>, value: &str) {
            bytes.extend_from_slice(&(value.len() as u64).to_be_bytes());
            bytes.extend_from_slice(value.as_bytes());
        }
        fn comparison_tag(comparison: IntegerComparison) -> u8 {
            match comparison {
                IntegerComparison::Equal => 0,
                IntegerComparison::NotEqual => 1,
                IntegerComparison::Less => 2,
                IntegerComparison::LessOrEqual => 3,
                IntegerComparison::Greater => 4,
                IntegerComparison::GreaterOrEqual => 5,
            }
        }
        fn append_filter(bytes: &mut Vec<u8>, filter: &BoundFilter) {
            match filter {
                BoundFilter::WalkProperty {
                    edge,
                    key,
                    comparison,
                    value,
                    ..
                } => {
                    if *comparison == IntegerComparison::Equal {
                        bytes.push(4);
                    } else {
                        bytes.push(5);
                        bytes.push(comparison_tag(*comparison));
                    }
                    bytes.extend_from_slice(&(*edge as u64).to_be_bytes());
                    bytes.extend_from_slice(&key.0.to_be_bytes());
                    value.append_template_transcript(bytes);
                }
                BoundFilter::PathLength {
                    variable,
                    comparison,
                    value,
                } => {
                    bytes.push(0);
                    append_name(bytes, variable);
                    bytes.push(comparison_tag(*comparison));
                    append_number(bytes, value);
                }
                BoundFilter::Property {
                    variable,
                    key,
                    comparison,
                    value,
                } => {
                    bytes.push(1);
                    append_name(bytes, variable);
                    bytes.extend_from_slice(&key.0.to_be_bytes());
                    bytes.push(comparison_tag(*comparison));
                    append_number(bytes, value);
                }
                BoundFilter::Boolean(template) => {
                    bytes.push(2);
                    let encoded = template.template_bytes();
                    bytes.extend_from_slice(&(encoded.len() as u64).to_be_bytes());
                    bytes.extend_from_slice(&encoded);
                }
                BoundFilter::ConstantProperty {
                    variable,
                    key,
                    value,
                    at: _,
                } => {
                    bytes.push(3);
                    append_name(bytes, variable);
                    bytes.extend_from_slice(&key.0.to_be_bytes());
                    value.append_template_transcript(bytes);
                }
            }
        }
        fn append_scope(bytes: &mut Vec<u8>, scope: &BoundScope) {
            // The high bit introduces a nested predicate list. Old flat
            // scopes retain their exact transcript bytes.
            let nested = scope.nested();
            bytes.push(scope.kind_tag() | if nested.is_empty() { 0 } else { 0x80 });
            // A Collect scope's element follows its tag (fgdb-7nwox).
            if scope.kind_tag() == 4 {
                if let Some(tuple) = scope.tuple() {
                    bytes.push(2);
                    bytes.extend_from_slice(&(tuple.len() as u64).to_be_bytes());
                    for element in tuple {
                        append_name(bytes, element);
                    }
                } else {
                    match scope.element() {
                        Some(element) => {
                            bytes.push(1);
                            append_name(bytes, element);
                        }
                        None => bytes.push(0),
                    }
                }
            }
            bytes.extend_from_slice(&scope.builder().canonical_template_bytes());
            bytes.extend_from_slice(&(scope.filters().len() as u64).to_be_bytes());
            for filter in scope.filters() {
                append_filter(bytes, filter);
            }
            if !nested.is_empty() {
                bytes.extend_from_slice(&(nested.len() as u64).to_be_bytes());
                for child in nested {
                    append_scope(bytes, child);
                }
            }
        }
        let mut bytes = b"fgdb:gql:pattern-text-template:v1\0".to_vec();
        bytes.extend_from_slice(&self.builder.canonical_template_bytes());
        bytes.extend_from_slice(&(self.scopes.len() as u64).to_be_bytes());
        for scope in &self.scopes {
            append_scope(&mut bytes, scope);
        }
        bytes.extend_from_slice(&(self.filters.len() as u64).to_be_bytes());
        for filter in &self.filters {
            append_filter(&mut bytes, filter);
        }
        bytes.extend_from_slice(&(self.columns.len() as u64).to_be_bytes());
        for column in &self.columns {
            append_name(&mut bytes, &column.alias);
            append_name(&mut bytes, &column.variable);
            match column.key {
                None => bytes.push(0),
                Some(key) => {
                    bytes.push(1);
                    bytes.extend_from_slice(&key.0.to_be_bytes());
                }
            }
            // A collected list is its clause, in the path slot's tag 2.
            match (column.path, column.collect) {
                (_, Some(clause)) => {
                    bytes.push(2);
                    bytes.extend_from_slice(&(clause as u64).to_be_bytes());
                }
                (None, None) => bytes.push(0),
                (Some(function), None) => {
                    bytes.push(1);
                    bytes.push(function as u8);
                }
            }
        }
        bytes.extend_from_slice(&(self.ordering.len() as u64).to_be_bytes());
        for order in &self.ordering {
            bytes.extend_from_slice(&(order.column as u64).to_be_bytes());
            bytes.push(u8::from(order.descending));
            bytes.push(u8::from(order.nulls_first));
        }
        self.offset.append_pattern_transcript(&mut bytes);
        match &self.count {
            None => bytes.push(0),
            Some(count) => {
                bytes.push(1);
                count.append_pattern_transcript(&mut bytes);
            }
        }
        bytes.push(u8::from(self.distinct));
        if let Some(width) = self.visible_columns {
            bytes.extend_from_slice(b"visible-prefix\0");
            bytes.extend_from_slice(&(width as u64).to_be_bytes());
        }
        if self
            .columns
            .iter()
            .any(|column| column.path == Some(GraphPathFunction::Properties))
        {
            crate::algebra::append_property_catalog_transcript(
                self.reverse_catalog.as_deref(),
                &mut bytes,
            );
        }
        bytes
    }

    /// Logical template operators in declaration order, before lowering.
    #[must_use]
    pub fn template_operators(&self) -> Vec<&'static str> {
        let mut operators = self.builder.template_operators();
        operators.extend(std::iter::repeat_n("MatchScope", self.scopes.len()));
        for filter in &self.filters {
            operators.push(match filter {
                BoundFilter::WalkProperty { .. } => "FilterWalkEdgeProperty",
                BoundFilter::PathLength { .. } => "FilterPathLength",
                BoundFilter::Property { .. } | BoundFilter::ConstantProperty { .. } => {
                    "FilterProperty"
                }
                BoundFilter::Boolean(_) => "FilterBoolean",
            });
        }
        operators.push("Project");
        if self.distinct {
            operators.push("Distinct");
        }
        if !self.ordering.is_empty() {
            operators.push("OrderBy");
        }
        operators.push("Limit");
        operators
    }

    /// Validate the exact argument set before building any concrete predicate.
    /// Returned plans are owned and immutable and use all existing governed
    /// snapshot/transaction entrypoints, including their original refusals.
    pub fn bind_parameters(
        &self,
        arguments: &GqlParameters,
    ) -> Result<PreparedGraphPattern<GraphValueRow>, GraphPatternTextError> {
        let values = self.checked_arguments(arguments)?;
        self.bind_values(&values)
    }

    fn checked_arguments(
        &self,
        arguments: &GqlParameters,
    ) -> Result<Vec<GqlParameterValue>, GraphPatternTextError> {
        checked_parameter_values(
            &self.parameters,
            &self.parameter_offsets,
            self.statement.len(),
            arguments,
        )
    }

    fn bind_values(
        &self,
        values: &[GqlParameterValue],
    ) -> Result<PreparedGraphPattern<GraphValueRow>, GraphPatternTextError> {
        let builder = scoped::bind_builder(&self.builder, &self.filters, values, self.return_at)?;
        let scopes = self
            .scopes
            .iter()
            .map(|scope| scope.bind_values(values, self.return_at))
            .collect::<Result<Vec<_>, _>>()?;
        let clauses: Vec<_> = scopes.iter().map(BoundScope::clause).collect();
        let columns: Vec<_> = self.columns.iter().map(BoundColumn::declaration).collect();
        let pattern = built(
            self.return_at,
            builder.prepare_values_with_clauses(
                &clauses,
                &columns,
                self.offset.bind_values(values)?,
                self.count
                    .as_ref()
                    .map(|count| count.bind_values(values))
                    .transpose()?,
            ),
        )?;
        let pattern = if self.distinct {
            pattern
        } else {
            pattern.with_duplicates()
        };
        let mut pattern = if self.ordering.is_empty() {
            pattern
        } else {
            pattern.with_order_by(&self.ordering).map_err(|kind| {
                error(self.return_at, GraphPatternTextErrorKind::OrderBuild(kind))
            })?
        };
        if let Some(catalog) = &self.reverse_catalog {
            pattern.logical.reverse_catalog = Some(std::sync::Arc::clone(catalog));
        }
        Ok(match self.visible_columns {
            // parse_row_ordering admits a hidden cell under DISTINCT only
            // when it is a property of an element RETURN projects bare.
            Some(width) if self.distinct => pattern.with_dependent_visible_columns(width),
            Some(width) => pattern.with_visible_columns(width),
            None => pattern,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{GqlQueryError, GqlQueryPolicy};
    use fgdb_types::{CanonicalPropertyValue, CanonicalScalar, EId, VId};
    use std::cell::Cell;

    fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        match (kind, name) {
            (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(RelationId(1))),
            (GraphSymbolKind::Relation, "S") => Some(GraphSymbol::Relation(RelationId(2))),
            (GraphSymbolKind::Label, "L") => Some(GraphSymbol::Label(LabelId(3))),
            (GraphSymbolKind::Property, "n") => Some(GraphSymbol::Property(PropertyKeyId(4))),
            _ => None,
        }
    }
    fn query(text: &str) -> PreparedGraphPattern<GraphValueRow> {
        PreparedGraphText::prepare(text, symbols)
            .unwrap()
            .bind_parameters(&GqlParameters::new())
            .unwrap()
    }
    fn policy() -> GqlQueryPolicy {
        GqlQueryPolicy::new(10_000, 10_000, 1_000_000, 1_000_000)
    }

    #[test]
    fn native_prism_projection_routing_reads_parser_tokens() {
        for text in [
            "CALL fnx.connected_components({}) YIELD vertex RETURN vertex",
            "/* before */ cAlL /* namespace */ fnx . connected_components ( {",
            "CALL fnx.degree({unknown: 'invalid'}) YIELD vertex RETURN vertex",
            "CALL fnx.degree(args => [], label => 'L') YIELD vertex RETURN vertex",
            "CALL fnx.degree(label /* split */ = /* arrow */ > 'L')",
            "CALL fnx.degree(unknown => 'invalid')",
        ] {
            assert!(starts_fnx_graph_projection(text), "{text}");
        }
        for text in [
            "CALL fnx.connected_components() YIELD vertex RETURN vertex",
            "CALL fnx.degree($projection) YIELD vertex RETURN vertex",
            "CALL fnx.degree('literal { args => [] }')",
            "CALL fnx.degree(args)",
            "CALL fnx.degree(args = [1])",
            "CALL fnx.degree($args => [])",
            "CALL FNX.degree({})",
            "CALL fnx_other.degree({})",
            "RETURN 'CALL fnx.degree({})'",
            "MATCH (n) CALL fnx.degree({})",
            "CALL fnx.degree",
        ] {
            assert!(!starts_fnx_graph_projection(text), "{text}");
        }
    }

    #[test]
    fn element_identity_scan_reads_parser_tokens_and_fails_closed() {
        for text in [
            "MATCH (n) RETURN id(n) AS i",
            "MATCH (n) RETURN ElementId(n) AS e",
            "MATCH (n) RETURN ID // a line comment\n(n) AS i",
            "MATCH (n) RETURN id /* split */ (n) AS i",
            // Over-approximation: a procedure of that name refuses too.
            "CALL fnx.id(GRAPH g)",
            // A rejected byte is skipped, never a reason to stop reading.
            "SUBSCRIBE TO MATCH (n) RETURN id(n);",
            "MATCH (n) RETURN ; id(n) AS i",
            "MATCH (n) RETURN 'unterminated id(n)",
        ] {
            assert!(reads_element_identity(text), "{text}");
        }
        for text in [
            "SUBSCRIBE TO MATCH (p:Person) WHERE p.name = 'Bob';",
            "MATCH (n) RETURN 'unterminated",
            "MATCH (n) RETURN n AS id",
            "MATCH (n) RETURN n.id AS value",
            "MATCH (n {id: 1}) RETURN n AS identity",
            "MATCH (n) RETURN 'id(n)' AS quoted",
            "MATCH (n) RETURN `id` AS name",
            "MATCH (n) RETURN ids(n) AS plural",
        ] {
            assert!(!reads_element_identity(text), "{text}");
        }
    }
    fn vertex_rows(rows: &[GraphValueRow]) -> Vec<Vec<VId>> {
        rows.iter()
            .map(|row| {
                row.values()
                    .iter()
                    .map(|value| value.as_vertex().unwrap())
                    .collect()
            })
            .collect()
    }

    #[test]
    fn element_name_functions_prepare_and_lower_positively() {
        // An unaliased call is named by its source text, as in openCypher.
        for function in ["labels(p)", "type(r)"] {
            let text = format!("MATCH (p:L)-[r:R]->(q) RETURN {function}");
            let template = PreparedGraphText::prepare(&text, symbols).expect("positive prepare");
            let pattern = template
                .bind_parameters(&GqlParameters::new())
                .expect("bind");
            assert_eq!(pattern.columns(), &[function]);
            assert!(pattern.plan().reverse_catalog.is_some());
        }
    }

    #[test]
    fn text_lowering_matches_manual_compiler_and_resolves_each_name_once() {
        let text = "MATCH (a:L)-[:R]->(b), (c)<-[:S]-(d), (b)-[:R]->(c), (d)-[:S]->(a) \
            WHERE c.n >= $min AND a <> d RETURN DISTINCT a AS owner,c.n AS score,d AS carrier SKIP $off LIMIT $count";
        let mut calls = BTreeMap::new();
        let template = PreparedGraphText::prepare(text, |kind, name| {
            *calls.entry((kind, name.to_owned())).or_insert(0) += 1;
            symbols(kind, name)
        })
        .unwrap();
        assert_eq!(calls.len(), 4);
        assert!(calls.values().all(|count| *count == 1));
        let arguments = GqlParameters::new()
            .with_int64("min", 7)
            .unwrap()
            .with_uint64("off", 1)
            .unwrap()
            .with_uint64("count", 3)
            .unwrap();
        let actual = template.bind_parameters(&arguments).unwrap();
        let mut expected = GraphPatternBuilder::new();
        expected.match_mode(GraphMatchMode::DifferentEdges);
        for name in ["a", "b", "c", "d"] {
            expected.vertex(name).unwrap();
        }
        expected
            .filter("a", VertexPredicate::HasLabel(LabelId(3)))
            .unwrap();
        for (left, relation, direction, right) in [
            ("a", 1, GlaDirection::Forward, "b"),
            ("c", 2, GlaDirection::Reverse, "d"),
            ("b", 1, GlaDirection::Forward, "c"),
            ("d", 2, GlaDirection::Forward, "a"),
        ] {
            expected
                .edge(left, RelationId(relation), direction, right)
                .unwrap();
        }
        expected.identity("a", "d", false).unwrap();
        expected
            .filter(
                "c",
                VertexPredicate::IntegerProperty {
                    key: PropertyKeyId(4),
                    comparison: IntegerComparison::GreaterOrEqual,
                    value: 7,
                },
            )
            .unwrap();
        let expected = expected
            .prepare_values(
                &[
                    GraphColumn::vertex("owner", "a"),
                    GraphColumn::property("score", "c", PropertyKeyId(4)),
                    GraphColumn::vertex("carrier", "d"),
                ],
                1,
                Some(3),
            )
            .unwrap();
        assert_eq!(actual, expected);
        assert_eq!(template.statement(), text);
        assert_eq!(actual.columns(), &["owner", "score", "carrier"]);
    }

    #[test]
    fn text_bags_and_cycles_match_independent_complete_assignment_enumeration() {
        type Atom = (usize, u64, u8, usize);
        type Case<'a> = (&'a str, &'a [Atom], [usize; 2], bool, bool);
        fn edge_disjoint_assignments(choices: &[Vec<usize>], used: &mut Vec<usize>) -> usize {
            let Some((first, rest)) = choices.split_first() else {
                return 1;
            };
            let mut count = 0;
            for &edge in first {
                if !used.contains(&edge) {
                    used.push(edge);
                    count += edge_disjoint_assignments(rest, used);
                    used.pop();
                }
            }
            count
        }
        let cases: [Case<'_>; 3] = [
            (
                "MATCH (a)-[:R]->(b)-[:S]->(c) RETURN a,c",
                &[(0, 1, 0, 1), (1, 2, 0, 2)],
                [0, 2],
                false,
                false,
            ),
            (
                "MATCH (a)<-[:R]-(b)-[:S]-(c) WHERE a <> c RETURN ALL c,a",
                &[(0, 1, 1, 1), (1, 2, 2, 2)],
                [2, 0],
                false,
                true,
            ),
            (
                "MATCH (a)-[:R]-(b),(c)-[:S]->(b),(c)-[:R]->(a) RETURN DISTINCT c,a",
                &[(0, 1, 2, 1), (2, 2, 0, 1), (2, 1, 0, 0)],
                [2, 0],
                true,
                false,
            ),
        ];
        let universe: Vec<_> = (1..=2)
            .flat_map(|r| {
                (1..=2).flat_map(move |s| (1..=2).map(move |d| (VId(s), RelationId(r), VId(d))))
            })
            .collect();
        for mask in 0..256_usize {
            let mut edges: Vec<_> = universe
                .iter()
                .enumerate()
                .filter(|(at, _)| mask & (1 << at) != 0)
                .map(|(_, edge)| *edge)
                .collect();
            if let Some(first) = edges.first().copied() {
                edges.push(first);
            }
            for (text, atoms, selected, distinct, unequal) in cases {
                let mut expected = Vec::new();
                for bits in 0..8 {
                    let assignment = [
                        VId(1 + (bits & 1)),
                        VId(1 + ((bits >> 1) & 1)),
                        VId(1 + ((bits >> 2) & 1)),
                    ];
                    if unequal && assignment[0] == assignment[2] {
                        continue;
                    }
                    let choices: Vec<Vec<usize>> = atoms
                        .iter()
                        .map(|&(left, relation, direction, right)| {
                            edges
                                .iter()
                                .enumerate()
                                .filter(|&(_, &(s, r, d))| {
                                    if r != RelationId(relation) {
                                        return false;
                                    }
                                    let (a, b) = (assignment[left], assignment[right]);
                                    match direction {
                                        0 => s == a && d == b,
                                        1 => d == a && s == b,
                                        _ => (s == a && d == b) || (s == b && d == a),
                                    }
                                })
                                .map(|(index, _)| index)
                                .collect()
                        })
                        .collect();
                    let multiplicity = edge_disjoint_assignments(&choices, &mut Vec::new());
                    for _ in 0..multiplicity {
                        expected.push(selected.map(|at| assignment[at]).to_vec());
                    }
                }
                expected.sort();
                if distinct {
                    expected.dedup();
                }
                let pattern = query(text);
                let actual = pattern
                    .plan()
                    .execute_governed_with_identified_properties(
                        edges.len() as u64,
                        [],
                        edges.iter().enumerate().map(
                            |(index, &(source, relation, destination))| {
                                (EId(index as u128), source, relation, destination)
                            },
                        ),
                        |_, _| Ok::<_, ()>(true),
                        |_, _| Ok(None),
                        policy(),
                        || Ok::<_, ()>(()),
                    )
                    .unwrap();
                assert_eq!(vertex_rows(&actual.value), expected, "mask={mask}, {text}");
            }
        }
    }

    #[test]
    fn anonymous_nodes_match_named_middle_reference() {
        let edges: Vec<(VId, RelationId, VId)> = vec![
            (VId(1), RelationId(1), VId(2)),
            // A duplicate occurrence: anonymous matching must preserve
            // multiplicities exactly like the named spelling.
            (VId(1), RelationId(1), VId(2)),
            (VId(2), RelationId(1), VId(3)),
            (VId(3), RelationId(1), VId(1)),
            (VId(4), RelationId(1), VId(2)),
        ];
        let anonymous = query("MATCH (a)-[:R]->()-[:R]->(c) RETURN a,c");
        let named = query("MATCH (a)-[:R]->(m)-[:R]->(c) RETURN a,c");
        let anonymous_start = query("MATCH ()-[:R]->(x) RETURN x");
        let named_start = query("MATCH (m)-[:R]->(x) RETURN x");
        let run = |pattern: &PreparedGraphPattern<GraphValueRow>| -> Vec<Vec<VId>> {
            pattern
                .plan()
                .execute_governed_with_identified_properties(
                    edges.len() as u64,
                    [],
                    edges
                        .iter()
                        .enumerate()
                        .map(|(index, &(source, relation, destination))| {
                            (EId(index as u128), source, relation, destination)
                        }),
                    |_, _| Ok::<_, ()>(true),
                    |_, _| Ok(None),
                    policy(),
                    || Ok::<_, ()>(()),
                )
                .unwrap()
                .value
                .iter()
                .map(|row| {
                    vertex_rows(std::slice::from_ref(row))
                        .pop()
                        .expect("one row")
                })
                .collect()
        };
        // Independent complete-assignment enumeration: one row per (a, m, c)
        // assignment weighted by the edge-occurrence product.
        let mut expected = Vec::new();
        for a in 1..=4 {
            for middle in 1..=4 {
                for c in 1..=4 {
                    let multiplicity = edges
                        .iter()
                        .filter(|&&(s, _, d)| s == VId(a) && d == VId(middle))
                        .count()
                        * edges
                            .iter()
                            .filter(|&&(s, _, d)| s == VId(middle) && d == VId(c))
                            .count();
                    for _ in 0..multiplicity {
                        expected.push(vec![VId(a), VId(c)]);
                    }
                }
            }
        }
        expected.sort();
        let anonymous_rows = vertex_rows(
            &anonymous
                .plan()
                .execute_governed_with_identified_properties(
                    edges.len() as u64,
                    [],
                    edges
                        .iter()
                        .enumerate()
                        .map(|(index, &(source, relation, destination))| {
                            (EId(index as u128), source, relation, destination)
                        }),
                    |_, _| Ok::<_, ()>(true),
                    |_, _| Ok(None),
                    policy(),
                    || Ok::<_, ()>(()),
                )
                .unwrap()
                .value,
        );
        assert!(
            !anonymous_rows.is_empty(),
            "anti-vacuity: two-hop rows exist"
        );
        assert_eq!(anonymous_rows, expected);
        assert_eq!(anonymous_rows, run(&named));
        let mut start_expected: Vec<Vec<VId>> = edges.iter().map(|&(_, _, d)| vec![d]).collect();
        start_expected.sort();
        assert_eq!(run(&anonymous_start), start_expected);
        assert_eq!(run(&anonymous_start), run(&named_start));
    }

    #[test]
    fn anonymous_bindings_stay_private_and_reserved() {
        // RETURN * must not leak synthesized bindings.
        let pattern = query("MATCH (a)-[:R]->() RETURN *");
        assert_eq!(pattern.columns(), &["a"]);
        // User-written identifiers may never use the reserved namespace.
        for text in [
            "MATCH (n), (__fgdb_anonymous_0) RETURN n",
            "MATCH (n:__fgdb_anonymous_0) RETURN n",
            "MATCH (n), (__fgdb_anonymous_63)-[:R]->(n) RETURN n",
        ] {
            let failure = PreparedGraphText::prepare(text, symbols).unwrap_err();
            assert!(
                matches!(
                    failure.kind,
                    GraphPatternTextErrorKind::Expected(
                        "identifier outside the reserved __fgdb_anonymous_ namespace"
                    )
                ),
                "{text}: {failure:?}"
            );
        }
    }

    #[test]
    fn binding_reuses_resolved_structure_and_enforces_exact_typed_arguments() {
        let calls = Cell::new(0);
        let source = "MATCH (n:L) WHERE n.n >= $x AND n.n <= $x RETURN n SKIP $page LIMIT $page";
        let template = PreparedGraphText::prepare(source, |kind, name| {
            calls.set(calls.get() + 1);
            symbols(kind, name)
        })
        .unwrap();
        let before = calls.get();
        assert_eq!(template.parameter_schema().len(), 2);
        assert!(
            template
                .parameter_schema()
                .iter()
                .all(|spec| spec.occurrences == 2)
        );
        let args = GqlParameters::new()
            .with_int64("x", i64::MIN)
            .unwrap()
            .with_uint64("page", 0)
            .unwrap();
        let first = template.bind_parameters(&args).unwrap();
        let frozen = first.canonical_bytes();
        let changed = GqlParameters::new()
            .with_int64("x", i64::MAX)
            .unwrap()
            .with_uint64("page", 1)
            .unwrap();
        assert_ne!(
            frozen,
            template
                .bind_parameters(&changed)
                .unwrap()
                .canonical_bytes()
        );
        assert_eq!(first.canonical_bytes(), frozen);
        assert_eq!(calls.get(), before);
        assert!(matches!(
            template
                .bind_parameters(&GqlParameters::new())
                .unwrap_err()
                .kind,
            GraphPatternTextErrorKind::MissingParameter
        ));
        let wrong = GqlParameters::new()
            .with_uint64("x", 1)
            .unwrap()
            .with_uint64("page", 1)
            .unwrap();
        assert!(matches!(
            template.bind_parameters(&wrong).unwrap_err().kind,
            GraphPatternTextErrorKind::ParameterTypeMismatch { .. }
        ));
        let extra = changed.with_int64("unused", 5).unwrap();
        assert_eq!(
            template.bind_parameters(&extra).unwrap_err().kind,
            GraphPatternTextErrorKind::UnexpectedArguments
        );
        let mut resolves = 0;
        let conflict = PreparedGraphText::prepare(
            "MATCH (n:L) WHERE n.n = $x RETURN n LIMIT $x",
            |kind, name| {
                resolves += 1;
                symbols(kind, name)
            },
        )
        .unwrap_err();
        assert_eq!(
            conflict.kind,
            GraphPatternTextErrorKind::ConflictingParameterTypes
        );
        assert_eq!(resolves, 0);
    }

    #[test]
    fn unsupported_or_malformed_input_never_reaches_name_resolution() {
        for text in [
            "",
            "MATCH",
            "MATCH () RETURN *",
            "MATCH (a)-[:R]->(b) RETURN DISTINCT ALL a",
            "MATCH (a)-[:R]->(b) RETURN missing",
            "MATCH (a) RETURN a;",
            "MATCH (a) RETURN a DROP GRAPH x",
            "MATCH (a) RETURN a ORDER BY missing",
            "MATCH (a) WHERE a.n = 1 OR OR a.n = 2 RETURN a",
            "MATCH (a) WHERE a > a RETURN a",
            // `1.5` and `.5` are Float literals (fgdb-qnqrj, fgdb-yyygp);
            // these are not decimals.
            "MATCH (a) WHERE a.n = 1. RETURN a",
            "MATCH (a) WHERE a.n = . 5 RETURN a",
            "MATCH (a) WHERE a.n = $ x RETURN a",
            "MATCH (a) RETURN a SKIP -1",
            "MATCH (a) RETURN a LIMIT 18446744073709551616",
            "MATCH (a) WHERE a.n = 9223372036854775808 RETURN a",
            "MATCH (a) WHERE a.n = -9223372036854775809 RETURN a",
            "MATCH (a {n:}) RETURN a",
            "MATCH (a) RETURN *,a",
            "MATCH (a) OPTIONAL MATCH (a)-[:R]->(b) WHERE EXISTS { MATCH (b) RETURN a",
        ] {
            let mut calls = 0;
            assert!(
                PreparedGraphText::prepare(text, |kind, name| {
                    calls += 1;
                    symbols(kind, name)
                })
                .is_err(),
                "{text}"
            );
            assert_eq!(calls, 0, "failed syntax called the catalog: {text}");
        }
        // Nested EXISTS is supported in OPTIONAL MATCH. Keep the malformed
        // brace above as a pre-catalog refusal, and pin the original valid
        // query's multiplicity and null-extension instead of rejecting it.
        let pattern =
            query("MATCH (a) OPTIONAL MATCH (a)-[:R]->(b) WHERE EXISTS { MATCH (b) } RETURN a");
        let rows = pattern
            .plan()
            .execute_governed_with_identified_properties(
                5,
                [VId(1), VId(2), VId(3)],
                [
                    (fgdb_types::EId(1), VId(1), RelationId(1), VId(2)),
                    (fgdb_types::EId(2), VId(1), RelationId(1), VId(3)),
                ],
                |_, _| Ok::<_, ()>(true),
                |_, _| Ok(None),
                policy(),
                || Ok::<_, ()>(()),
            )
            .unwrap();
        assert_eq!(
            vertex_rows(&rows.value),
            vec![vec![VId(1)], vec![VId(1)], vec![VId(2)], vec![VId(3)]]
        );
    }
    #[test]
    fn named_relationship_captures_prepare_and_reach_name_resolution() {
        let mut calls = 0;
        let prepared = PreparedGraphText::prepare("MATCH (a)-[e:R]->(b) RETURN a", |kind, name| {
            calls += 1;
            symbols(kind, name)
        })
        .expect("named relationship captures are legal since fgdb-kp80 (482e77f0)");
        let pattern = prepared.bind_parameters(&GqlParameters::new()).unwrap();
        assert_eq!(pattern.columns(), &["a"]);
        let actual = pattern
            .plan()
            .execute_governed_with_identified_properties(
                3,
                [],
                [
                    (fgdb_types::EId(1), VId(1), RelationId(1), VId(2)),
                    (fgdb_types::EId(2), VId(1), RelationId(1), VId(3)),
                    (fgdb_types::EId(3), VId(2), RelationId(2), VId(3)),
                ],
                |_, _| Ok::<_, ()>(true),
                |_, _| Ok(None),
                policy(),
                || Ok::<_, ()>(()),
            )
            .unwrap();
        assert_eq!(vertex_rows(&actual.value), vec![vec![VId(1)], vec![VId(1)]]);
        assert!(calls > 0, "legal input must reach name resolution");
    }

    #[test]
    fn unprojected_bound_variables_sort_through_hidden_cells() {
        // Edge ids rise with (source, target), so the order below holds
        // whichever of the two an edge value compares by first.
        let edges = [
            (fgdb_types::EId(1), VId(1), RelationId(1), VId(2)),
            (fgdb_types::EId(2), VId(1), RelationId(1), VId(3)),
            (fgdb_types::EId(3), VId(3), RelationId(1), VId(1)),
        ];
        for (text, expected) in [
            ("MATCH (a)-[e:R]->(b) RETURN b ORDER BY e", [2, 3, 1]),
            ("MATCH (a)-[e:R]->(b) RETURN b ORDER BY e DESC", [1, 3, 2]),
            (
                "MATCH (a)-[:R]->(b) RETURN b ORDER BY a DESC, b DESC",
                [1, 3, 2],
            ),
        ] {
            let pattern = query(text);
            assert_eq!(pattern.columns(), &["b"], "{text}");
            let actual = pattern
                .plan()
                .execute_governed_with_identified_properties(
                    3,
                    [],
                    edges,
                    |_, _| Ok::<_, ()>(true),
                    |_, _| Ok(None),
                    policy(),
                    || Ok::<_, ()>(()),
                )
                .unwrap();
            let expected: Vec<_> = expected.into_iter().map(|b| vec![VId(b)]).collect();
            assert_eq!(vertex_rows(&actual.value), expected, "{text}");
        }
        assert_eq!(
            query("MATCH p = (a)-[:R]->(b) RETURN b ORDER BY p").columns(),
            &["b"]
        );
        assert_eq!(
            PreparedGraphText::prepare(
                "MATCH (a)-[e:R]->(b) RETURN DISTINCT b ORDER BY e",
                symbols
            )
            .unwrap_err()
            .kind,
            GraphPatternTextErrorKind::Expected(
                "projected ORDER BY expression or alias under DISTINCT"
            )
        );
    }

    #[test]
    fn inline_property_map_selects_only_equal_values() {
        let pattern = query("MATCH (a {n:1}) RETURN a");
        let values: [CanonicalPropertyValue; 2] = [
            CanonicalScalar::Int(1).into(),
            CanonicalScalar::Int(2).into(),
        ];
        let actual = pattern
            .plan()
            .execute_governed_with_properties(
                3,
                [VId(1), VId(2), VId(3)],
                [],
                |vid, predicates| {
                    Ok::<_, ()>(predicates.iter().all(|predicate| match predicate {
                        VertexPredicate::IntegerProperty {
                            key: _,
                            comparison,
                            value,
                        } => {
                            values.get(vid.0 as usize - 1)
                                == Some(&CanonicalPropertyValue::from(CanonicalScalar::Int(*value)))
                                && *comparison == IntegerComparison::Equal
                        }
                        _ => true,
                    }))
                },
                |vid, _| Ok(values.get(vid.0 as usize - 1)),
                policy(),
                || Ok::<_, ()>(()),
            )
            .unwrap();
        assert_eq!(vertex_rows(&actual.value), vec![vec![VId(1)]]);
    }

    #[test]
    fn lexical_and_structural_limits_refuse_before_unbounded_preparation() {
        let oversized = " ".repeat(MAX_GRAPH_TEXT_BYTES + 1);
        assert_eq!(
            PreparedGraphText::prepare(&oversized, symbols)
                .unwrap_err()
                .kind,
            GraphPatternTextErrorKind::DefinitionTooLarge
        );
        let long_name = format!(
            "MATCH ({}) RETURN *",
            "x".repeat(MAX_PATTERN_NAME_BYTES + 1)
        );
        assert_eq!(
            PreparedGraphText::prepare(&long_name, symbols)
                .unwrap_err()
                .kind,
            GraphPatternTextErrorKind::NameTooLong
        );
        let tokens = format!(
            "MATCH {}(n) RETURN n",
            "(n),".repeat(MAX_GRAPH_TEXT_TOKENS / 3)
        );
        assert_eq!(
            PreparedGraphText::prepare(&tokens, symbols)
                .unwrap_err()
                .kind,
            GraphPatternTextErrorKind::TooManyTokens
        );
        let mut longest = "MATCH (n0)".to_owned();
        for at in 1..=MAX_PATTERN_EDGES {
            longest.push_str(&format!("-[:R]->(n{at})"));
        }
        let valid = query(&format!("{longest} RETURN * LIMIT 0"));
        assert_eq!(valid.columns().len(), MAX_PATTERN_VERTICES);
        longest.push_str("-[:R]->(overflow) RETURN *");
        assert!(matches!(
            PreparedGraphText::prepare(&longest, symbols)
                .unwrap_err()
                .kind,
            GraphPatternTextErrorKind::Build(PatternBuildError::LimitExceeded { .. })
        ));
        let disconnected = query("MATCH (a)-[:R]->(b),(c)-[:S]->(d) RETURN *");
        assert_eq!(disconnected.columns(), &["a", "b", "c", "d"]);
        assert!(!disconnected.plan().scans_edges());
        assert!(disconnected.plan().reads_edges());
        assert_eq!(disconnected.required_vertex_label(), None);
    }

    #[test]
    fn property_nulls_and_duplicate_pagination_use_existing_value_semantics() {
        let null = CanonicalPropertyValue::from(CanonicalScalar::Null);
        let value = CanonicalPropertyValue::from(CanonicalScalar::Int(7));
        let edges = [
            (VId(1), RelationId(1), VId(2)),
            (VId(1), RelationId(1), VId(3)),
            (VId(1), RelationId(1), VId(4)),
        ];
        let run = |tail: &str| {
            query(&format!("MATCH (a)-[:R]->(b) RETURN {tail}"))
                .plan()
                .execute_governed_with_properties(
                    3,
                    [],
                    edges,
                    |_, _| Ok::<_, ()>(true),
                    |vid, _| {
                        Ok(match vid {
                            VId(2) => None,
                            VId(3) => Some(&null),
                            _ => Some(&value),
                        })
                    },
                    policy(),
                    || Ok::<_, ()>(()),
                )
                .unwrap()
                .value
        };
        assert_eq!(run("b.n"), run("ALL b.n"));
        assert_eq!(run("b.n").len(), 3);
        assert_eq!(run("DISTINCT b.n").len(), 2);
        assert!(run("b.n SKIP 1 LIMIT 1")[0].get(0).unwrap().is_null());
        assert_eq!(
            run("b.n SKIP 2 LIMIT 1")[0].get(0).unwrap().as_scalar(),
            Some(&CanonicalScalar::Int(7))
        );
        assert!(run("b.n LIMIT 0").is_empty());
        assert_eq!(
            query("match (a)-[:R]->(b) return b.n as value").columns(),
            &["value"]
        );
        // An unaliased item is named by its source text, as openCypher names
        // it, whatever its siblings; an explicit alias is never renamed.
        assert_eq!(query("MATCH (a)-[:R]->(b) RETURN b.n").columns(), &["b.n"]);
        assert_eq!(
            query("MATCH (a)-[:R]->(b) RETURN a.n,b.n").columns(),
            &["a.n", "b.n"]
        );
        assert_eq!(
            query("MATCH (a)-[:R]->(b) RETURN a.n AS n, b.n").columns(),
            &["n", "b.n"]
        );
        assert_eq!(
            PreparedGraphText::prepare("MATCH (a)-[:R]->(b) RETURN a.n AS x, b.n AS x", symbols)
                .unwrap_err()
                .kind,
            GraphPatternTextErrorKind::Build(PatternBuildError::DuplicateProjection)
        );
        assert_eq!(
            PreparedGraphText::prepare("MATCH (a)-[:R]->(b) RETURN a.n, a.n", symbols)
                .unwrap_err()
                .kind,
            GraphPatternTextErrorKind::Build(PatternBuildError::DuplicateProjection)
        );
    }

    #[test]
    fn error_messages_are_redacted_and_symbol_domains_cannot_be_confused() {
        let query_text = "MATCH (private_name:SecretLabel) RETURN private_name";
        let failed = PreparedGraphText::prepare(query_text, |_, _| None).unwrap_err();
        assert_eq!(
            failed.kind,
            GraphPatternTextErrorKind::UnknownSymbol(GraphSymbolKind::Label)
        );
        assert_eq!(failed.offset, query_text.find("SecretLabel").unwrap());
        assert!(!format!("{failed:?} {failed}").contains("SecretLabel"));
        let wrong = PreparedGraphText::prepare(query_text, |_, _| {
            Some(GraphSymbol::Relation(RelationId(999)))
        })
        .unwrap_err();
        assert!(matches!(
            wrong.kind,
            GraphPatternTextErrorKind::WrongSymbolKind { .. }
        ));
        let prepared =
            PreparedGraphText::prepare("MATCH (secret_name) RETURN secret_name", symbols).unwrap();
        assert!(!format!("{prepared:?}").contains("secret_name"));
        assert!(!format!("{:?}", GraphSymbol::Relation(RelationId(999))).contains("999"));
    }

    #[test]
    fn text_queries_share_all_policy_dimensions_and_every_interruption_checkpoint() {
        let pattern = query("MATCH (a)-[:R]->(b)-[:S]->(c) RETURN ALL a,c.n AS score");
        let edges = [
            (EId(1), VId(1), RelationId(1), VId(2)),
            (EId(2), VId(1), RelationId(1), VId(2)),
            (EId(3), VId(2), RelationId(2), VId(3)),
            (EId(4), VId(2), RelationId(2), VId(4)),
        ];
        let scalar = CanonicalPropertyValue::from(CanonicalScalar::Int(7));
        let run = |cap| {
            pattern.plan().execute_governed_with_identified_properties(
                4,
                [],
                edges,
                |_, _| Ok::<_, ()>(true),
                |_, _| Ok(Some(&scalar)),
                cap,
                || Ok::<_, ()>(()),
            )
        };
        let measured = run(policy()).unwrap();
        let exact = GqlQueryPolicy::new(
            4,
            4,
            measured.evaluator.work_units,
            measured.evaluator.scratch_entries,
        );
        assert_eq!(run(exact).unwrap(), measured);
        assert!(matches!(
            run(GqlQueryPolicy::new(3, 4, 100_000, 100_000)),
            Err(GqlQueryError::Rows(_))
        ));
        assert!(matches!(
            run(GqlQueryPolicy::new(4, 3, 100_000, 100_000)),
            Err(GqlQueryError::Rows(_))
        ));
        assert!(matches!(
            run(GqlQueryPolicy::new(
                4,
                4,
                exact.evaluator.max_work_units - 1,
                100_000
            )),
            Err(GqlQueryError::Evaluator(_))
        ));
        assert!(matches!(
            run(GqlQueryPolicy::new(
                4,
                4,
                100_000,
                exact.evaluator.max_scratch_entries - 1
            )),
            Err(GqlQueryError::Evaluator(_))
        ));
        let mut calls = 0;
        pattern
            .plan()
            .execute_governed_with_identified_properties(
                4,
                [],
                edges,
                |_, _| Ok::<_, ()>(true),
                |_, _| Ok(Some(&scalar)),
                policy(),
                || {
                    calls += 1;
                    Ok::<_, usize>(())
                },
            )
            .unwrap();
        for stop in 1..=calls {
            let mut at = 0;
            let result = pattern.plan().execute_governed_with_identified_properties(
                4,
                [],
                edges,
                |_, _| Ok::<_, ()>(true),
                |_, _| Ok(Some(&scalar)),
                policy(),
                || {
                    at += 1;
                    if at == stop { Err(stop) } else { Ok(()) }
                },
            );
            assert!(matches!(result, Err(GqlQueryError::Interrupted(value)) if value == stop));
            assert_eq!(at, stop);
        }
    }

    #[test]
    fn lexical_boundaries_unicode_space_and_repeated_nodes_preserve_identity() {
        let source = "\u{2003}match (n:L:L)-[:R]->(m:L)-[:S]->(n) return distinct *";
        // RETURN *'s columns are in name order (fgdb-7jja3).
        assert_eq!(query(source).columns(), &["m", "n"]);
        // Every UTF-8 prefix must be parsed or refused without invalid slicing.
        for at in (0..=source.len()).filter(|at| source.is_char_boundary(*at)) {
            let _ = PreparedGraphText::prepare(&source[..at], symbols);
        }
        for text in [
            "MATCHER (a) RETURN a",
            "MATCH (a) RETURN a LIMITER 1",
            "MATCH (a) WHERE a.n=1foo RETURN a",
        ] {
            assert!(PreparedGraphText::prepare(text, symbols).is_err());
        }
        assert!(
            PreparedGraphText::prepare(
                "MATCH (n:L) WHERE n.n=-9223372036854775808 RETURN n LIMIT 18446744073709551615",
                symbols
            )
            .is_ok()
        );
        assert_eq!(
            query("MATCH (a) RETURN a AS x,a AS y").columns(),
            &["x", "y"]
        );
    }

    #[test]
    fn inline_node_maps_lower_to_existing_predicates_in_every_match_scope() {
        for (inline, expanded) in [
            ("MATCH (a {}) RETURN a", "MATCH (a) RETURN a"),
            (
                "MATCH (a:L {n:7})-[:R]->(b {n:8}) RETURN a,b",
                "MATCH (a:L)-[:R]->(b) WHERE a.n=7 AND b.n=8 RETURN a,b",
            ),
            (
                "MATCH (a) OPTIONAL MATCH (a)-[:R]->(b {n:7}) RETURN a,b",
                "MATCH (a) OPTIONAL MATCH (a)-[:R]->(b) WHERE b.n=7 RETURN a,b",
            ),
            (
                "MATCH (a) MATCH (a)-[:R]->(b {n:7}) RETURN a,b",
                "MATCH (a) MATCH (a)-[:R]->(b) WHERE b.n=7 RETURN a,b",
            ),
            (
                "MATCH (a) WHERE EXISTS { MATCH (a)-[:R]->(b {n:7}) } RETURN a",
                "MATCH (a) WHERE EXISTS { MATCH (a)-[:R]->(b) WHERE b.n=7 } RETURN a",
            ),
            (
                "MATCH (a) WHERE NOT EXISTS { MATCH (a)-[:R]->(b {n:7}) } RETURN a",
                "MATCH (a) WHERE NOT EXISTS { MATCH (a)-[:R]->(b) WHERE b.n=7 } RETURN a",
            ),
            (
                "MATCH (a {n:'O''Brien 🦀, $x: RETURN'}) RETURN a",
                "MATCH (a) WHERE a.n='O''Brien 🦀, $x: RETURN' RETURN a",
            ),
            (
                "MATCH (a {n:TRUE}) RETURN a",
                "MATCH (a) WHERE a.n=TRUE RETURN a",
            ),
            (
                "MATCH (a {n:NULL}) RETURN a",
                "MATCH (a) WHERE a.n=NULL RETURN a",
            ),
        ] {
            assert_eq!(query(inline), query(expanded), "{inline}");
        }
        let text = "MATCH (a {n:$value})-[:R]->(b {n:$value}) RETURN a,b";
        let mut resolutions = 0;
        let template = PreparedGraphText::prepare(text, |kind, name| {
            resolutions += 1;
            symbols(kind, name)
        })
        .unwrap();
        assert_eq!(resolutions, 2);
        assert_eq!(template.parameter_schema().len(), 1);
        assert_eq!(template.parameter_schema()[0].occurrences, 2);
        let expanded = PreparedGraphText::prepare(
            "MATCH (a)-[:R]->(b) WHERE a.n=$value AND b.n=$value RETURN a,b",
            symbols,
        )
        .unwrap();
        for value in [i64::MIN, 0, i64::MAX] {
            let arguments = GqlParameters::new().with_int64("value", value).unwrap();
            assert_eq!(
                template.bind_parameters(&arguments).unwrap(),
                expanded.bind_parameters(&arguments).unwrap()
            );
        }
        let missing = template.bind_parameters(&GqlParameters::new()).unwrap_err();
        assert_eq!(missing.kind, GraphPatternTextErrorKind::MissingParameter);
        assert_eq!(missing.offset, text.find("$value").unwrap());
    }

    #[test]
    fn inline_node_maps_keep_optional_rows_parallel_edges_and_null_semantics() {
        let values = BTreeMap::from([
            (
                VId(1),
                CanonicalPropertyValue::from(CanonicalScalar::Int(1)),
            ),
            (
                VId(2),
                CanonicalPropertyValue::from(CanonicalScalar::Int(7)),
            ),
            (VId(3), CanonicalPropertyValue::from(CanonicalScalar::Null)),
        ]);
        let edges = [
            (VId(1), RelationId(1), VId(2)),
            (VId(1), RelationId(1), VId(2)),
            (VId(1), RelationId(1), VId(3)),
        ];
        let run = |text: &str| {
            query(text)
                .plan()
                .execute_governed_with_properties(
                    4,
                    [VId(1), VId(2), VId(3), VId(4)],
                    edges,
                    |vid, predicate| {
                        let properties: Vec<_> = values
                            .get(&vid)
                            .map(|value| (PropertyKeyId(4), value.clone()))
                            .into_iter()
                            .collect();
                        Ok::<_, ()>(predicate.iter().all(|p| p.matches(&[], &properties)))
                    },
                    |vid, _| Ok(values.get(&vid)),
                    policy(),
                    || Ok::<_, ()>(()),
                )
                .unwrap()
                .value
        };
        let rows = run("MATCH (a {n:1}) OPTIONAL MATCH (a)-[:R]->(b {n:7}) RETURN a,b");
        assert_eq!(vertex_rows(&rows), vec![vec![VId(1), VId(2)]; 2]);
        let absent = run("MATCH (a {n:1}) OPTIONAL MATCH (a)-[:R]->(b {n:9}) RETURN a,b");
        assert_eq!(absent.len(), 1);
        assert_eq!(absent[0].get(0).unwrap().as_vertex(), Some(VId(1)));
        assert!(absent[0].get(1).unwrap().is_null());
        assert!(run("MATCH (a {n:NULL}) RETURN a").is_empty());
        assert_eq!(
            vertex_rows(&run("MATCH (a) WHERE a.n IS NULL RETURN a")),
            vec![vec![VId(3)], vec![VId(4)]]
        );
        assert!(run("MATCH (a {n:1})-[:R]->(a {n:7}) RETURN a").is_empty());
    }

    #[test]
    fn inline_node_map_errors_precede_catalog_and_share_the_global_predicate_limit() {
        for text in [
            "MATCH (a {n:1,n:2}) RETURN a",
            "MATCH (a {n:1,}) RETURN a",
            "MATCH (a {n 1}) RETURN a",
            "MATCH (a {n:[1,]}) RETURN a",
            "MATCH (a {n:{n:}}) RETURN a",
            "MATCH (a {n:a.n}) RETURN a",
            "MATCH (a {n:$x}) RETURN a LIMIT $x",
            "MATCH (a {n:'unterminated}) RETURN a",
        ] {
            let mut calls = 0;
            assert!(
                PreparedGraphText::prepare(text, |kind, name| {
                    calls += 1;
                    symbols(kind, name)
                })
                .is_err(),
                "{text}"
            );
            assert_eq!(calls, 0, "{text}");
        }
        // These exact forms used to refuse. Stored collection equality now
        // admits them, and a value computed from literals alone binds once as
        // a constant (`1+2` refused here before fgdb-2npty); keep them as
        // executed positives instead of dropping coverage when extending the
        // literal grammar.
        let values = BTreeMap::from([
            (
                VId(1),
                CanonicalPropertyValue::List(
                    fgdb_types::CanonicalList::try_new(vec![CanonicalScalar::Int(1).into()])
                        .unwrap(),
                ),
            ),
            (
                VId(2),
                CanonicalPropertyValue::Map(
                    fgdb_types::CanonicalMap::try_new(vec![fgdb_types::CanonicalMapEntry::new(
                        fgdb_types::CanonicalText::new_ucs_basic("n").unwrap(),
                        CanonicalScalar::Int(1).into(),
                    )])
                    .unwrap(),
                ),
            ),
            (
                VId(3),
                CanonicalPropertyValue::from(CanonicalScalar::Int(1)),
            ),
        ]);
        for (text, expected) in [
            ("MATCH (a {n:[1]}) RETURN a", VId(1)),
            ("MATCH (a {n:{n:1}}) RETURN a", VId(2)),
            ("MATCH (a {n:0+1}) RETURN a", VId(3)),
        ] {
            let rows = query(text)
                .plan()
                .execute_governed_with_properties(
                    3,
                    [VId(1), VId(2), VId(3)],
                    [],
                    |vid, predicates| {
                        let properties = [(PropertyKeyId(4), values[&vid].clone())];
                        Ok::<_, ()>(predicates.iter().all(|p| p.matches(&[], &properties)))
                    },
                    |vid, key| {
                        assert_eq!(key, PropertyKeyId(4));
                        Ok(values.get(&vid))
                    },
                    policy(),
                    || Ok::<_, ()>(()),
                )
                .unwrap()
                .value;
            assert_eq!(vertex_rows(&rows), vec![vec![expected]], "{text}");
        }
        let entries = (0..MAX_PATTERN_PREDICATES)
            .map(|index| format!("p{index}:1"))
            .collect::<Vec<_>>()
            .join(",");
        let resolve = |kind, name: &str| match kind {
            GraphSymbolKind::Property => name
                .strip_prefix('p')
                .and_then(|id| id.parse().ok())
                .map(|id| GraphSymbol::Property(PropertyKeyId(id))),
            _ => symbols(kind, name),
        };
        let exact = format!("MATCH (a {{{entries}}}) RETURN a");
        let template = PreparedGraphText::prepare(&exact, resolve).unwrap();
        assert!(template.bind_parameters(&GqlParameters::new()).is_ok());
        for text in [
            format!("MATCH (a {{{entries},extra:1}}) RETURN a"),
            format!("MATCH (a:L {{{entries}}}) RETURN a"),
            format!("MATCH (a {{{entries}}}) WHERE a.p0=1 RETURN a"),
            format!("MATCH (a {{{entries}}}) OPTIONAL MATCH (a {{n:1}}) RETURN a"),
        ] {
            let mut calls = 0;
            let failure = PreparedGraphText::prepare(&text, |kind, name| {
                calls += 1;
                resolve(kind, name)
            })
            .unwrap_err();
            assert!(matches!(
                failure.kind,
                GraphPatternTextErrorKind::Build(PatternBuildError::LimitExceeded {
                    limit: MAX_PATTERN_PREDICATES,
                    ..
                })
            ));
            assert_eq!(calls, 0);
        }
    }
}
