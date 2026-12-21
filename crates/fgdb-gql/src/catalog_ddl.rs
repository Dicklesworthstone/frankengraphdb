//! Typed parser for graph catalog DDL, branch DDL, and explicit branch/revision
//! selectors on the native GQL path (issue #9, FrankenOS §3.3 / STA.09).
//!
//! Uses the same quoting and comment rules as [`crate::graph_text::literal`]
//! (`'...'`, `"..."`, `` `...` ``, `//` line comments, and `/* ... */` block
//! comments). Keywords inside string literals, comments, property accesses
//! (`.word`), or label positions (`:word`) are never treated as catalog DDL or
//! selectors. Multi-statement scripts are split at top-level `;` and validated
//! completely before any execution begins so a later syntax or semantic error
//! can never commit an unintended prefix.

use crate::{
    GqlParameterValue, GqlParameters, GqlRefusalClass, MAX_GRAPH_TEXT_BYTES, MAX_GRAPH_TEXT_TOKENS,
};
use fgdb_types::CanonicalScalar;

/// Maximum UTF-8 byte length of a decoded graph or branch identifier.
pub const MAX_CATALOG_NAME_BYTES: usize = crate::MAX_GRAPH_BRANCH_NAME_BYTES;

/// Maximum number of statements admitted in one catalog script.
pub const MAX_CATALOG_SCRIPT_STATEMENTS: usize = 64;

/// Typed classification for catalog DDL / branch-selector parse failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogDdlErrorKind {
    DefinitionTooLarge,
    TooManyTokens,
    TooManyStatements,
    EmptyScript,
    UnclosedQuote,
    UnclosedComment,
    UnbalancedDelimiter,
    InvalidIdentifier,
    UnexpectedToken,
    ExpectedKeyword(&'static str),
    ConflictingClauses,
    InvalidRevision,
    DuplicateSelector,
    InvalidSelectorPosition,
    MissingParameter,
    ParameterTypeMismatch,
}

/// Parse or bind failure carrying the exact byte offset in the original script.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatalogDdlError {
    pub offset: usize,
    pub kind: CatalogDdlErrorKind,
}

impl CatalogDdlErrorKind {
    #[must_use]
    pub fn class(&self) -> GqlRefusalClass {
        use GqlRefusalClass as C;
        match self {
            Self::DefinitionTooLarge | Self::TooManyTokens | Self::TooManyStatements => {
                C::Statement
            }
            Self::InvalidRevision | Self::MissingParameter | Self::ParameterTypeMismatch => {
                C::InvalidValue
            }
            Self::EmptyScript
            | Self::UnclosedQuote
            | Self::UnclosedComment
            | Self::UnbalancedDelimiter
            | Self::InvalidIdentifier
            | Self::UnexpectedToken
            | Self::ExpectedKeyword(_)
            | Self::ConflictingClauses
            | Self::DuplicateSelector
            | Self::InvalidSelectorPosition => C::Syntax,
        }
    }
}

impl CatalogDdlError {
    #[must_use]
    pub fn class(&self) -> GqlRefusalClass {
        self.kind.class()
    }
}

impl core::fmt::Display for CatalogDdlErrorKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::DefinitionTooLarge => f.write_str("statement text is too large"),
            Self::TooManyTokens => f.write_str("statement has too many tokens"),
            Self::TooManyStatements => f.write_str("script exceeds statement limit"),
            Self::EmptyScript => f.write_str("expected a statement"),
            Self::UnclosedQuote => f.write_str("unclosed quoted text"),
            Self::UnclosedComment => f.write_str("unclosed block comment"),
            Self::UnbalancedDelimiter => f.write_str("unbalanced brackets or parentheses"),
            Self::InvalidIdentifier => f.write_str("expected a valid graph or branch identifier"),
            Self::UnexpectedToken => f.write_str("unexpected token in graph/branch statement"),
            Self::ExpectedKeyword(word) => write!(f, "expected keyword {word}"),
            Self::ConflictingClauses => {
                f.write_str("OR REPLACE and IF NOT EXISTS cannot be combined")
            }
            Self::InvalidRevision => f.write_str("expected a non-negative integer revision"),
            Self::DuplicateSelector => f.write_str("AT BRANCH or AT GRAPH appears more than once"),
            Self::InvalidSelectorPosition => {
                f.write_str("AT BRANCH or AT GRAPH is not allowed at this position")
            }
            Self::MissingParameter => f.write_str("missing branch parameter value"),
            Self::ParameterTypeMismatch => f.write_str("branch selector parameter must be text"),
        }
    }
}

impl core::fmt::Display for CatalogDdlError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "byte {}: {}", self.offset, self.kind)
    }
}

impl core::error::Error for CatalogDdlError {}

/// A branch reference, optionally qualified by graph name (`graph@branch` or `branch`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GraphBranchRef {
    pub graph: Option<String>,
    pub branch: String,
}

impl GraphBranchRef {
    #[must_use]
    pub fn unqualified(branch: impl Into<String>) -> Self {
        Self {
            graph: None,
            branch: branch.into(),
        }
    }

    #[must_use]
    pub fn qualified(graph: impl Into<String>, branch: impl Into<String>) -> Self {
        Self {
            graph: Some(graph.into()),
            branch: branch.into(),
        }
    }
}

/// Explicit revision selection for branch forks and branch-scoped queries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GraphRevisionSelector {
    #[default]
    Current,
    CommitSeq(u64),
}

/// Target graph, branch, and optional explicit revision resolved from a data
/// statement's `AT GRAPH` / `AT BRANCH` / `AT SEQ` clauses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GraphBranchSelector {
    pub graph: Option<String>,
    pub branch: Option<String>,
    pub revision: GraphRevisionSelector,
    /// Original byte offset of the first selector keyword, if present.
    pub offset: Option<usize>,
    /// Parameter name consumed exclusively by `AT BRANCH $param`, if any.
    pub consumed_parameter: Option<String>,
}

impl GraphBranchSelector {
    #[must_use]
    pub fn is_explicit(&self) -> bool {
        self.graph.is_some()
            || self.branch.is_some()
            || !matches!(self.revision, GraphRevisionSelector::Current)
    }
}

/// Typed AST for supported graph and branch catalog DDL statements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GraphCatalogDdl {
    CreateGraph {
        name: String,
        if_not_exists: bool,
        or_replace: bool,
        property_graph: bool,
        offset: usize,
    },
    DropGraph {
        name: String,
        if_exists: bool,
        property_graph: bool,
        restrict: bool,
        offset: usize,
    },
    CreateBranch {
        name: String,
        if_not_exists: bool,
        target_graph: Option<String>,
        source_graph: Option<String>,
        source_branch: Option<String>,
        source_revision: GraphRevisionSelector,
        offset: usize,
    },
    MergeBranch {
        source: GraphBranchRef,
        target: Option<GraphBranchRef>,
        expected_base: Option<u64>,
        offset: usize,
    },
    DropBranch {
        target: GraphBranchRef,
        if_exists: bool,
        restrict: bool,
        offset: usize,
    },
}

impl GraphCatalogDdl {
    #[must_use]
    pub const fn offset(&self) -> usize {
        match self {
            Self::CreateGraph { offset, .. }
            | Self::DropGraph { offset, .. }
            | Self::CreateBranch { offset, .. }
            | Self::MergeBranch { offset, .. }
            | Self::DropBranch { offset, .. } => *offset,
        }
    }
}

/// One validated statement inside a [`PreparedGraphCatalogScript`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CatalogScriptStep {
    Ddl(GraphCatalogDdl),
    Data {
        /// Exact byte offset where this statement starts in the original script.
        offset: usize,
        /// Optional `AT GRAPH` / `AT BRANCH` / `AT SEQ` selector.
        selector: GraphBranchSelector,
        /// Native GQL body with any selector bytes replaced by ASCII spaces so
        /// byte offsets inside `statement` align with `text[offset..]` (or, when
        /// `offset > 0`, with `offset + local_offset`).
        statement: String,
    },
}

impl CatalogScriptStep {
    #[must_use]
    pub const fn offset(&self) -> usize {
        match self {
            Self::Ddl(ddl) => ddl.offset(),
            Self::Data { offset, .. } => *offset,
        }
    }
}

/// Complete, pre-validated sequence of catalog DDL and branch-selected data
/// statements parsed from a single GQL script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedGraphCatalogScript {
    steps: Vec<CatalogScriptStep>,
}

impl PreparedGraphCatalogScript {
    /// Parse a single statement or `;`-separated script with empty parameters.
    pub fn parse(text: &str) -> Result<Self, CatalogDdlError> {
        Self::parse_with_params(text, &GqlParameters::new())
    }

    /// Parse a single statement or `;`-separated script, binding any `$param`
    /// branch selector against `params`.
    pub fn parse_with_params(text: &str, params: &GqlParameters) -> Result<Self, CatalogDdlError> {
        if text.len() > MAX_GRAPH_TEXT_BYTES {
            return Err(err(
                MAX_GRAPH_TEXT_BYTES,
                CatalogDdlErrorKind::DefinitionTooLarge,
            ));
        }
        let tokens = lex(text)?;
        let slices = split_statements(&tokens)?;
        if slices.is_empty() {
            return Err(err(0, CatalogDdlErrorKind::EmptyScript));
        }
        if slices.len() > MAX_CATALOG_SCRIPT_STATEMENTS {
            return Err(err(
                slices[MAX_CATALOG_SCRIPT_STATEMENTS][0].start,
                CatalogDdlErrorKind::TooManyStatements,
            ));
        }
        let mut steps = Vec::with_capacity(slices.len());
        for stmt_tokens in slices {
            steps.push(parse_statement(text, stmt_tokens, params)?);
        }
        Ok(Self { steps })
    }

    /// Fast lexical check for whether `text` contains any catalog DDL keyword
    /// sequence or top-level `AT BRANCH` / `AT GRAPH` selector (ignoring string
    /// literals, comments, `.property` accesses, and `:Label` references).
    #[must_use]
    pub fn contains_catalog_syntax(text: &str) -> bool {
        let Ok(tokens) = lex(text) else {
            return false;
        };
        for (i, token) in tokens.iter().enumerate() {
            if token.depth != 0 {
                continue;
            }
            if i > 0 && matches!(tokens[i - 1].kind, TokKind::Punct(b'.' | b':')) {
                continue;
            }
            let TokKind::Word(word) = token.kind else {
                continue;
            };
            let is = |skip: usize, kw: &str| {
                tokens
                    .get(i + 1 + skip)
                    .is_some_and(|t| t.depth == 0 && t.word(kw))
            };
            if word.eq_ignore_ascii_case("CREATE") {
                let mut skip = if is(0, "OR") && is(1, "REPLACE") {
                    2
                } else {
                    0
                };
                if is(skip, "PROPERTY") {
                    skip += 1;
                }
                if is(skip, "GRAPH") || is(0, "BRANCH") {
                    return true;
                }
            } else if word.eq_ignore_ascii_case("DROP") {
                let skip = usize::from(is(0, "PROPERTY"));
                if is(skip, "GRAPH") || is(0, "BRANCH") {
                    return true;
                }
            } else if (word.eq_ignore_ascii_case("MERGE") && is(0, "BRANCH"))
                || (word.eq_ignore_ascii_case("AT") && (is(0, "BRANCH") || is(0, "GRAPH")))
            {
                return true;
            }
        }
        false
    }

    #[must_use]
    pub fn steps(&self) -> &[CatalogScriptStep] {
        &self.steps
    }

    #[must_use]
    pub fn has_ddl(&self) -> bool {
        self.steps
            .iter()
            .any(|step| matches!(step, CatalogScriptStep::Ddl(_)))
    }

    #[must_use]
    pub fn has_branch_selector(&self) -> bool {
        self.steps.iter().any(|step| match step {
            CatalogScriptStep::Data { selector, .. } => selector.is_explicit(),
            CatalogScriptStep::Ddl(_) => false,
        })
    }

    #[must_use]
    pub fn has_catalog_syntax(&self) -> bool {
        self.has_ddl() || self.has_branch_selector()
    }
}

fn err(offset: usize, kind: CatalogDdlErrorKind) -> CatalogDdlError {
    CatalogDdlError { offset, kind }
}

#[derive(Clone, Copy, Debug)]
enum TokKind<'a> {
    Word(&'a str),
    Quoted(&'a str, u8),
    Param(&'a str),
    Number(&'a str),
    Punct(u8),
    Other,
}

#[derive(Clone, Copy, Debug)]
struct Tok<'a> {
    start: usize,
    end: usize,
    depth: usize,
    kind: TokKind<'a>,
}

impl Tok<'_> {
    fn word(&self, expected: &str) -> bool {
        matches!(self.kind, TokKind::Word(w) if w.eq_ignore_ascii_case(expected))
    }

    fn punct(&self, ch: u8) -> bool {
        matches!(self.kind, TokKind::Punct(b) if b == ch)
    }
}

fn lex(text: &str) -> Result<Vec<Tok<'_>>, CatalogDdlError> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut at = 0usize;
    let mut depth = 0usize;

    while at < bytes.len() {
        let byte = bytes[at];
        if byte == b'/' && bytes.get(at + 1) == Some(&b'/') {
            if let Some(end) = crate::graph_text::literal::opaque_end(text, at) {
                at = end;
                continue;
            }
            at = bytes.len();
            continue;
        }
        if byte == b'/' && bytes.get(at + 1) == Some(&b'*') {
            match crate::graph_text::literal::opaque_end(text, at) {
                Some(end) => {
                    at = end;
                    continue;
                }
                None => return Err(err(at, CatalogDdlErrorKind::UnclosedComment)),
            }
        }
        if matches!(byte, b'\'' | b'"' | b'`') {
            let start = at;
            let Some(end) = crate::graph_text::literal::opaque_end(text, at) else {
                return Err(err(start, CatalogDdlErrorKind::UnclosedQuote));
            };
            let inner = &text[start + 1..end - 1];
            push_token(
                &mut out,
                Tok {
                    start,
                    end,
                    depth,
                    kind: TokKind::Quoted(inner, byte),
                },
            )?;
            at = end;
            continue;
        }
        if byte.is_ascii_alphabetic() || byte == b'_' {
            let start = at;
            while bytes
                .get(at)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                at += 1;
            }
            push_token(
                &mut out,
                Tok {
                    start,
                    end: at,
                    depth,
                    kind: TokKind::Word(&text[start..at]),
                },
            )?;
            continue;
        }
        if byte == b'$' {
            let start = at;
            at += 1;
            let name_start = at;
            while bytes
                .get(at)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                at += 1;
            }
            push_token(
                &mut out,
                Tok {
                    start,
                    end: at,
                    depth,
                    kind: TokKind::Param(&text[name_start..at]),
                },
            )?;
            continue;
        }
        if byte.is_ascii_digit() {
            let start = at;
            while bytes.get(at).is_some_and(u8::is_ascii_digit) {
                at += 1;
            }
            push_token(
                &mut out,
                Tok {
                    start,
                    end: at,
                    depth,
                    kind: TokKind::Number(&text[start..at]),
                },
            )?;
            continue;
        }
        let ch = text[at..].chars().next().expect("UTF-8 char boundary");
        let start = at;
        at += ch.len_utf8();
        if ch.is_whitespace() {
            continue;
        }
        if matches!(byte, b'(' | b'[' | b'{') {
            push_token(
                &mut out,
                Tok {
                    start,
                    end: at,
                    depth,
                    kind: TokKind::Punct(byte),
                },
            )?;
            depth += 1;
        } else if matches!(byte, b')' | b']' | b'}') {
            if depth == 0 {
                return Err(err(start, CatalogDdlErrorKind::UnbalancedDelimiter));
            }
            depth -= 1;
            push_token(
                &mut out,
                Tok {
                    start,
                    end: at,
                    depth,
                    kind: TokKind::Punct(byte),
                },
            )?;
        } else if byte.is_ascii() {
            push_token(
                &mut out,
                Tok {
                    start,
                    end: at,
                    depth,
                    kind: TokKind::Punct(byte),
                },
            )?;
        } else {
            push_token(
                &mut out,
                Tok {
                    start,
                    end: at,
                    depth,
                    kind: TokKind::Other,
                },
            )?;
        }
    }

    if depth != 0 {
        return Err(err(bytes.len(), CatalogDdlErrorKind::UnbalancedDelimiter));
    }
    Ok(out)
}

fn push_token<'a>(out: &mut Vec<Tok<'a>>, tok: Tok<'a>) -> Result<(), CatalogDdlError> {
    if out.len() >= MAX_GRAPH_TEXT_TOKENS {
        return Err(err(tok.start, CatalogDdlErrorKind::TooManyTokens));
    }
    out.push(tok);
    Ok(())
}

fn split_statements<'a>(tokens: &'a [Tok<'a>]) -> Result<Vec<&'a [Tok<'a>]>, CatalogDdlError> {
    let mut statements = Vec::new();
    let mut start = 0usize;
    for (idx, tok) in tokens.iter().enumerate() {
        if tok.depth == 0 && tok.punct(b';') {
            if start < idx {
                statements.push(&tokens[start..idx]);
            }
            start = idx + 1;
        }
    }
    if start < tokens.len() {
        statements.push(&tokens[start..]);
    }
    Ok(statements)
}

fn parse_statement(
    full_text: &str,
    tokens: &[Tok<'_>],
    params: &GqlParameters,
) -> Result<CatalogScriptStep, CatalogDdlError> {
    let first = tokens[0];
    let is = |idx: usize, kw: &str| tokens.get(idx).is_some_and(|t| t.depth == 0 && t.word(kw));

    if first.word("CREATE") {
        // CREATE [OR REPLACE] [PROPERTY] GRAPH [IF NOT EXISTS] <name>
        let mut cursor = 1usize;
        let or_replace = if is(cursor, "OR") && is(cursor + 1, "REPLACE") {
            cursor += 2;
            true
        } else {
            false
        };
        let property_graph = if is(cursor, "PROPERTY") {
            cursor += 1;
            true
        } else {
            false
        };
        if is(cursor, "GRAPH") {
            return parse_create_graph(tokens, first.start, cursor + 1, or_replace, property_graph)
                .map(CatalogScriptStep::Ddl);
        }
        if !or_replace && !property_graph && is(1, "BRANCH") {
            return parse_create_branch(tokens, first.start, 2).map(CatalogScriptStep::Ddl);
        }
    } else if first.word("DROP") {
        let property_graph = is(1, "PROPERTY");
        let next_idx = 1 + usize::from(property_graph);
        if is(next_idx, "GRAPH") {
            return parse_drop_graph(tokens, first.start, next_idx + 1, property_graph)
                .map(CatalogScriptStep::Ddl);
        }
        if !property_graph && is(1, "BRANCH") {
            return parse_drop_branch(tokens, first.start, 2).map(CatalogScriptStep::Ddl);
        }
    } else if first.word("MERGE") && is(1, "BRANCH") {
        return parse_merge_branch(tokens, first.start, 2).map(CatalogScriptStep::Ddl);
    }

    parse_data_statement(full_text, tokens, params)
}

fn parse_create_graph(
    tokens: &[Tok<'_>],
    offset: usize,
    mut pos: usize,
    or_replace: bool,
    property_graph: bool,
) -> Result<GraphCatalogDdl, CatalogDdlError> {
    let if_not_exists = parse_if_not_exists(tokens, &mut pos)?;
    if or_replace && if_not_exists {
        return Err(err(
            tokens[pos.saturating_sub(3)].start,
            CatalogDdlErrorKind::ConflictingClauses,
        ));
    }
    let name = parse_identifier(tokens, &mut pos, offset)?;
    ensure_end(tokens, pos)?;
    Ok(GraphCatalogDdl::CreateGraph {
        name,
        if_not_exists,
        or_replace,
        property_graph,
        offset,
    })
}

fn parse_drop_graph(
    tokens: &[Tok<'_>],
    offset: usize,
    mut pos: usize,
    property_graph: bool,
) -> Result<GraphCatalogDdl, CatalogDdlError> {
    let if_exists = parse_if_exists(tokens, &mut pos)?;
    let name = parse_identifier(tokens, &mut pos, offset)?;
    let restrict = if tokens.get(pos).is_some_and(|t| t.word("RESTRICT")) {
        pos += 1;
        true
    } else {
        false
    };
    ensure_end(tokens, pos)?;
    Ok(GraphCatalogDdl::DropGraph {
        name,
        if_exists,
        property_graph,
        restrict,
        offset,
    })
}

fn parse_create_branch(
    tokens: &[Tok<'_>],
    offset: usize,
    mut pos: usize,
) -> Result<GraphCatalogDdl, CatalogDdlError> {
    let if_not_exists = parse_if_not_exists(tokens, &mut pos)?;
    let target = parse_branch_ref(tokens, &mut pos, offset)?;
    let mut target_graph = target.graph;
    let name = target.branch;

    if tokens.get(pos).is_some_and(|t| t.word("ON")) {
        let on_offset = tokens[pos].start;
        pos += 1;
        let graph = parse_identifier(tokens, &mut pos, on_offset)?;
        if target_graph.replace(graph).is_some() {
            return Err(err(on_offset, CatalogDdlErrorKind::DuplicateSelector));
        }
    }

    let mut source_graph = None;
    let mut source_branch = None;
    if tokens.get(pos).is_some_and(|t| t.word("FROM")) {
        let from_offset = tokens[pos].start;
        pos += 1;
        let src = parse_branch_ref(tokens, &mut pos, from_offset)?;
        source_graph = src.graph;
        source_branch = Some(src.branch);
    }

    let source_revision = if tokens.get(pos).is_some_and(|t| t.word("AT")) {
        let at_offset = tokens[pos].start;
        pos += 1;
        parse_revision_value(tokens, &mut pos, at_offset)?
    } else {
        GraphRevisionSelector::Current
    };

    ensure_end(tokens, pos)?;
    Ok(GraphCatalogDdl::CreateBranch {
        name,
        if_not_exists,
        target_graph,
        source_graph,
        source_branch,
        source_revision,
        offset,
    })
}

fn parse_merge_branch(
    tokens: &[Tok<'_>],
    offset: usize,
    mut pos: usize,
) -> Result<GraphCatalogDdl, CatalogDdlError> {
    let source = parse_branch_ref(tokens, &mut pos, offset)?;
    let target = if tokens.get(pos).is_some_and(|t| t.word("INTO")) {
        let into_offset = tokens[pos].start;
        pos += 1;
        Some(parse_branch_ref(tokens, &mut pos, into_offset)?)
    } else {
        None
    };
    let expected_base = if tokens
        .get(pos)
        .is_some_and(|t| t.word("AT") || t.word("FROM"))
    {
        let kw_offset = tokens[pos].start;
        pos += 1;
        if !tokens.get(pos).is_some_and(|t| t.word("BASE")) {
            return Err(err(
                tokens.get(pos).map_or(kw_offset, |t| t.start),
                CatalogDdlErrorKind::ExpectedKeyword("BASE"),
            ));
        }
        let base_offset = tokens[pos].start;
        pos += 1;
        if tokens
            .get(pos)
            .is_some_and(|t| t.word("SEQ") || t.word("REVISION"))
        {
            pos += 1;
        }
        Some(parse_u64(tokens, &mut pos, base_offset)?)
    } else {
        None
    };
    ensure_end(tokens, pos)?;
    Ok(GraphCatalogDdl::MergeBranch {
        source,
        target,
        expected_base,
        offset,
    })
}

fn parse_drop_branch(
    tokens: &[Tok<'_>],
    offset: usize,
    mut pos: usize,
) -> Result<GraphCatalogDdl, CatalogDdlError> {
    let if_exists = parse_if_exists(tokens, &mut pos)?;
    let target = parse_branch_ref(tokens, &mut pos, offset)?;
    let restrict = if tokens.get(pos).is_some_and(|t| t.word("RESTRICT")) {
        pos += 1;
        true
    } else {
        false
    };
    ensure_end(tokens, pos)?;
    Ok(GraphCatalogDdl::DropBranch {
        target,
        if_exists,
        restrict,
        offset,
    })
}

fn parse_data_statement(
    full_text: &str,
    tokens: &[Tok<'_>],
    params: &GqlParameters,
) -> Result<CatalogScriptStep, CatalogDdlError> {
    let stmt_start = tokens[0].start;
    let stmt_end = tokens[tokens.len() - 1].end;

    // Scan for top-level `AT GRAPH` / `AT BRANCH` clauses.
    let mut graph_sel: Option<(usize, usize, String)> = None;
    let mut branch_sel: Option<(
        usize,
        usize,
        GraphBranchRef,
        GraphRevisionSelector,
        Option<String>,
    )> = None;

    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i];
        if i > 0 && matches!(tokens[i - 1].kind, TokKind::Punct(b'.' | b':')) {
            i += 1;
            continue;
        }
        if tok.word("AT")
            && tokens
                .get(i + 1)
                .is_some_and(|next| next.word("GRAPH") || next.word("BRANCH"))
        {
            if tok.depth != 0 || tokens[i + 1].depth != 0 {
                return Err(err(tok.start, CatalogDdlErrorKind::InvalidSelectorPosition));
            }
            let is_graph = tokens[i + 1].word("GRAPH");
            let clause_start_idx = i;
            let clause_start_byte = tok.start;
            let mut pos = i + 2;

            if is_graph {
                if graph_sel.is_some() {
                    return Err(err(
                        clause_start_byte,
                        CatalogDdlErrorKind::DuplicateSelector,
                    ));
                }
                let gname = parse_identifier(tokens, &mut pos, clause_start_byte)?;
                let clause_end_byte = tokens[pos - 1].end;
                validate_selector_position(tokens, clause_start_idx, pos, clause_start_byte)?;
                graph_sel = Some((clause_start_byte, clause_end_byte, gname));
                i = pos;
                continue;
            }

            if branch_sel.is_some() {
                return Err(err(
                    clause_start_byte,
                    CatalogDdlErrorKind::DuplicateSelector,
                ));
            }
            let (bref, consumed_param) =
                parse_branch_ref_or_param(tokens, &mut pos, clause_start_byte, params)?;
            let revision = if tokens
                .get(pos)
                .is_some_and(|t| t.depth == 0 && t.word("AT"))
                && tokens.get(pos + 1).is_some_and(|t| {
                    t.depth == 0
                        && (t.word("SEQ")
                            || t.word("REVISION")
                            || matches!(t.kind, TokKind::Number(_)))
                }) {
                let at_off = tokens[pos].start;
                pos += 1;
                parse_revision_value(tokens, &mut pos, at_off)?
            } else {
                GraphRevisionSelector::Current
            };
            let clause_end_byte = tokens[pos - 1].end;
            validate_selector_position(tokens, clause_start_idx, pos, clause_start_byte)?;
            branch_sel = Some((
                clause_start_byte,
                clause_end_byte,
                bref,
                revision,
                consumed_param,
            ));
            i = pos;
            continue;
        }
        i += 1;
    }

    let mut slice_bytes = full_text.as_bytes()[stmt_start..stmt_end].to_vec();
    let mut mask = |abs_start: usize, abs_end: usize| {
        let rel_start = abs_start.saturating_sub(stmt_start);
        let rel_end = abs_end.saturating_sub(stmt_start).min(slice_bytes.len());
        for b in &mut slice_bytes[rel_start..rel_end] {
            *b = b' ';
        }
    };

    let mut selector = GraphBranchSelector::default();
    if let Some((start, end, graph)) = graph_sel {
        selector.graph = Some(graph);
        selector.offset = Some(start);
        mask(start, end);
    }
    if let Some((start, end, bref, revision, consumed_param)) = branch_sel {
        if let Some(g) = bref.graph {
            if selector.graph.is_some() {
                return Err(err(start, CatalogDdlErrorKind::DuplicateSelector));
            }
            selector.graph = Some(g);
        }
        selector.branch = Some(bref.branch);
        selector.revision = revision;
        selector.offset = Some(selector.offset.map_or(start, |prev| prev.min(start)));
        selector.consumed_parameter = consumed_param;
        mask(start, end);
    }

    let statement = String::from_utf8(slice_bytes).expect("ASCII spaces preserve UTF-8");
    if statement.trim().is_empty() {
        return Err(err(
            selector.offset.unwrap_or(stmt_start),
            CatalogDdlErrorKind::EmptyScript,
        ));
    }
    Ok(CatalogScriptStep::Data {
        offset: stmt_start,
        selector,
        statement,
    })
}

fn validate_selector_position(
    tokens: &[Tok<'_>],
    clause_start_idx: usize,
    clause_end_idx: usize,
    clause_offset: usize,
) -> Result<(), CatalogDdlError> {
    let prefix = clause_start_idx == 0;
    let after_prefix_selector = clause_start_idx > 0
        && tokens[..clause_start_idx]
            .iter()
            .any(|t| t.depth == 0 && t.word("AT"));
    let suffix = clause_end_idx == tokens.len();
    let after_match = clause_start_idx > 0 && tokens[clause_start_idx - 1].word("MATCH");
    let after_pattern = clause_start_idx > 0
        && tokens[clause_start_idx - 1].punct(b')')
        && tokens.get(clause_end_idx).is_some_and(|next| {
            [
                "WHERE", "RETURN", "WITH", "MATCH", "OPTIONAL", "FOR", "SET", "CREATE", "INSERT",
                "DELETE", "DETACH", "REMOVE", "MERGE", "AT",
            ]
            .iter()
            .any(|kw| next.word(kw))
        });
    if !(prefix || after_prefix_selector || suffix || after_match || after_pattern) {
        return Err(err(
            clause_offset,
            CatalogDdlErrorKind::InvalidSelectorPosition,
        ));
    }
    if tokens[..clause_start_idx]
        .iter()
        .any(|t| t.depth == 0 && t.word("UNION"))
        && !suffix
    {
        return Err(err(
            clause_offset,
            CatalogDdlErrorKind::InvalidSelectorPosition,
        ));
    }
    Ok(())
}

fn parse_if_not_exists(tokens: &[Tok<'_>], pos: &mut usize) -> Result<bool, CatalogDdlError> {
    if !tokens.get(*pos).is_some_and(|t| t.word("IF")) {
        return Ok(false);
    }
    let if_off = tokens[*pos].start;
    *pos += 1;
    if !tokens.get(*pos).is_some_and(|t| t.word("NOT")) {
        return Err(err(
            tokens.get(*pos).map_or(if_off, |t| t.start),
            CatalogDdlErrorKind::ExpectedKeyword("NOT"),
        ));
    }
    *pos += 1;
    if !tokens.get(*pos).is_some_and(|t| t.word("EXISTS")) {
        return Err(err(
            tokens.get(*pos).map_or(if_off, |t| t.start),
            CatalogDdlErrorKind::ExpectedKeyword("EXISTS"),
        ));
    }
    *pos += 1;
    Ok(true)
}

fn parse_if_exists(tokens: &[Tok<'_>], pos: &mut usize) -> Result<bool, CatalogDdlError> {
    if !tokens.get(*pos).is_some_and(|t| t.word("IF")) {
        return Ok(false);
    }
    let if_off = tokens[*pos].start;
    *pos += 1;
    if !tokens.get(*pos).is_some_and(|t| t.word("EXISTS")) {
        return Err(err(
            tokens.get(*pos).map_or(if_off, |t| t.start),
            CatalogDdlErrorKind::ExpectedKeyword("EXISTS"),
        ));
    }
    *pos += 1;
    Ok(true)
}

fn parse_identifier(
    tokens: &[Tok<'_>],
    pos: &mut usize,
    fallback_offset: usize,
) -> Result<String, CatalogDdlError> {
    let tok = tokens
        .get(*pos)
        .copied()
        .ok_or_else(|| err(fallback_offset, CatalogDdlErrorKind::InvalidIdentifier))?;
    if tok.depth != 0 {
        return Err(err(tok.start, CatalogDdlErrorKind::InvalidIdentifier));
    }
    let decoded = match tok.kind {
        TokKind::Word(raw) => validate_name(raw, tok.start)?,
        TokKind::Quoted(raw, quote) => decode_quoted_name(raw, quote, tok.start)?,
        _ => return Err(err(tok.start, CatalogDdlErrorKind::InvalidIdentifier)),
    };
    *pos += 1;
    Ok(decoded)
}

fn parse_branch_ref(
    tokens: &[Tok<'_>],
    pos: &mut usize,
    fallback_offset: usize,
) -> Result<GraphBranchRef, CatalogDdlError> {
    let first = parse_identifier(tokens, pos, fallback_offset)?;
    if tokens.get(*pos).is_some_and(|t| t.punct(b'@')) {
        let at_off = tokens[*pos].start;
        *pos += 1;
        let second = parse_identifier(tokens, pos, at_off)?;
        Ok(GraphBranchRef::qualified(first, second))
    } else {
        Ok(GraphBranchRef::unqualified(first))
    }
}

fn parse_branch_ref_or_param(
    tokens: &[Tok<'_>],
    pos: &mut usize,
    fallback_offset: usize,
    params: &GqlParameters,
) -> Result<(GraphBranchRef, Option<String>), CatalogDdlError> {
    let tok = tokens
        .get(*pos)
        .copied()
        .ok_or_else(|| err(fallback_offset, CatalogDdlErrorKind::InvalidIdentifier))?;
    if let TokKind::Param(name) = tok.kind {
        if name.is_empty() {
            return Err(err(tok.start, CatalogDdlErrorKind::InvalidIdentifier));
        }
        let value = params
            .get(name)
            .ok_or_else(|| err(tok.start, CatalogDdlErrorKind::MissingParameter))?;
        let GqlParameterValue::Scalar(scalar) = value else {
            return Err(err(tok.start, CatalogDdlErrorKind::ParameterTypeMismatch));
        };
        let CanonicalScalar::Text(text) = scalar.value() else {
            return Err(err(tok.start, CatalogDdlErrorKind::ParameterTypeMismatch));
        };
        let bref = parse_branch_ref_from_text(text.as_str(), tok.start)?;
        *pos += 1;
        return Ok((bref, Some(name.to_owned())));
    }
    let bref = parse_branch_ref(tokens, pos, fallback_offset)?;
    Ok((bref, None))
}

fn parse_branch_ref_from_text(raw: &str, offset: usize) -> Result<GraphBranchRef, CatalogDdlError> {
    if let Some((graph, branch)) = raw.split_once('@') {
        Ok(GraphBranchRef::qualified(
            validate_name(graph, offset)?,
            validate_name(branch, offset)?,
        ))
    } else {
        Ok(GraphBranchRef::unqualified(validate_name(raw, offset)?))
    }
}

fn parse_revision_value(
    tokens: &[Tok<'_>],
    pos: &mut usize,
    fallback_offset: usize,
) -> Result<GraphRevisionSelector, CatalogDdlError> {
    if tokens
        .get(*pos)
        .is_some_and(|t| t.word("SEQ") || t.word("REVISION"))
    {
        *pos += 1;
    }
    let seq = parse_u64(tokens, pos, fallback_offset)?;
    Ok(GraphRevisionSelector::CommitSeq(seq))
}

fn parse_u64(
    tokens: &[Tok<'_>],
    pos: &mut usize,
    fallback_offset: usize,
) -> Result<u64, CatalogDdlError> {
    let tok = tokens
        .get(*pos)
        .copied()
        .ok_or_else(|| err(fallback_offset, CatalogDdlErrorKind::InvalidRevision))?;
    let TokKind::Number(digits) = tok.kind else {
        return Err(err(tok.start, CatalogDdlErrorKind::InvalidRevision));
    };
    let parsed = digits
        .parse::<u64>()
        .map_err(|_| err(tok.start, CatalogDdlErrorKind::InvalidRevision))?;
    *pos += 1;
    Ok(parsed)
}

fn ensure_end(tokens: &[Tok<'_>], pos: usize) -> Result<(), CatalogDdlError> {
    if let Some(extra) = tokens.get(pos) {
        return Err(err(extra.start, CatalogDdlErrorKind::UnexpectedToken));
    }
    Ok(())
}

fn decode_quoted_name(raw: &str, quote: u8, offset: usize) -> Result<String, CatalogDdlError> {
    if raw.len() > 2 * MAX_CATALOG_NAME_BYTES {
        return Err(err(offset, CatalogDdlErrorKind::InvalidIdentifier));
    }
    let (doubled, single) = match quote {
        b'\'' => ("''", "'"),
        b'"' => ("\"\"", "\""),
        b'`' => ("``", "`"),
        _ => return Err(err(offset, CatalogDdlErrorKind::InvalidIdentifier)),
    };
    let decoded = raw.replace(doubled, single);
    validate_name(&decoded, offset)
}

fn validate_name(name: &str, offset: usize) -> Result<String, CatalogDdlError> {
    if name.is_empty()
        || name.len() > MAX_CATALOG_NAME_BYTES
        || name.chars().any(|c| c.is_control())
    {
        return Err(err(offset, CatalogDdlErrorKind::InvalidIdentifier));
    }
    Ok(name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_graph_and_branch_ddl_forms_with_exact_offsets() {
        let script = PreparedGraphCatalogScript::parse(
            "CREATE GRAPH social; \
             CREATE BRANCH what_if FROM social@trunk AT SEQ 4; \
             MERGE BRANCH social@what_if INTO social@trunk AT BASE 4; \
             DROP BRANCH IF EXISTS social@what_if RESTRICT; \
             DROP PROPERTY GRAPH IF EXISTS social",
        )
        .expect("valid catalog script");
        assert_eq!(script.steps().len(), 5);
        assert!(script.has_ddl());

        assert!(matches!(
            &script.steps()[0],
            CatalogScriptStep::Ddl(GraphCatalogDdl::CreateGraph {
                name,
                if_not_exists: false,
                or_replace: false,
                property_graph: false,
                offset: 0,
            }) if name == "social"
        ));
        assert!(matches!(
            &script.steps()[1],
            CatalogScriptStep::Ddl(GraphCatalogDdl::CreateBranch {
                name,
                source_graph: Some(sg),
                source_branch: Some(sb),
                source_revision: GraphRevisionSelector::CommitSeq(4),
                offset: 21,
                ..
            }) if name == "what_if" && sg == "social" && sb == "trunk"
        ));
        assert!(matches!(
            &script.steps()[2],
            CatalogScriptStep::Ddl(GraphCatalogDdl::MergeBranch {
                source: GraphBranchRef { graph: Some(sg), branch: sb },
                target: Some(GraphBranchRef { graph: Some(tg), branch: tb }),
                expected_base: Some(4),
                ..
            }) if sg == "social" && sb == "what_if" && tg == "social" && tb == "trunk"
        ));
        assert!(matches!(
            &script.steps()[3],
            CatalogScriptStep::Ddl(GraphCatalogDdl::DropBranch {
                target: GraphBranchRef { graph: Some(g), branch: b },
                if_exists: true,
                restrict: true,
                ..
            }) if g == "social" && b == "what_if"
        ));
        assert!(matches!(
            &script.steps()[4],
            CatalogScriptStep::Ddl(GraphCatalogDdl::DropGraph {
                name,
                if_exists: true,
                property_graph: true,
                restrict: false,
                ..
            }) if name == "social"
        ));
    }

    #[test]
    fn parses_quoted_identifiers_and_ignores_keywords_in_strings_and_comments() {
        let input = concat!(
            "/* CREATE GRAPH fake */ CREATE GRAPH `my ``graph```; // DROP BRANCH fake\n",
            "CREATE BRANCH \"branch \"\"1\"\"\" FROM `my ``graph```@trunk; ",
            "AT BRANCH `my ``graph```@\"branch \"\"1\"\"\" ",
            "CREATE (:Person {note: 'CREATE GRAPH inner; DROP BRANCH inner'})",
        );
        let script =
            PreparedGraphCatalogScript::parse(input).expect("quoted names + comments + strings");
        assert_eq!(script.steps().len(), 3);
        match &script.steps()[0] {
            CatalogScriptStep::Ddl(GraphCatalogDdl::CreateGraph { name, offset, .. }) => {
                assert_eq!(name, "my `graph`");
                assert_eq!(*offset, 24);
            }
            other => panic!("unexpected step 0: {other:?}"),
        }
        match &script.steps()[1] {
            CatalogScriptStep::Ddl(GraphCatalogDdl::CreateBranch {
                name,
                source_graph,
                source_branch,
                ..
            }) => {
                assert_eq!(name, "branch \"1\"");
                assert_eq!(source_graph.as_deref(), Some("my `graph`"));
                assert_eq!(source_branch.as_deref(), Some("trunk"));
            }
            other => panic!("unexpected step 1: {other:?}"),
        }
        match &script.steps()[2] {
            CatalogScriptStep::Data {
                selector,
                statement,
                ..
            } => {
                assert_eq!(selector.graph.as_deref(), Some("my `graph`"));
                assert_eq!(selector.branch.as_deref(), Some("branch \"1\""));
                assert!(statement.contains("'CREATE GRAPH inner; DROP BRANCH inner'"));
            }
            other => panic!("unexpected step 2: {other:?}"),
        }
        assert!(!PreparedGraphCatalogScript::contains_catalog_syntax(
            "CREATE (:Person {name: 'CREATE GRAPH g'}) // DROP BRANCH b /* MERGE BRANCH a INTO b */"
        ));
    }

    #[test]
    fn rejects_invalid_second_statement_with_exact_offset() {
        let text = "CREATE GRAPH social; CREATE BRANCH bad FROM";
        let err = PreparedGraphCatalogScript::parse(text).expect_err("must reject");
        assert_eq!(err.kind, CatalogDdlErrorKind::InvalidIdentifier);
        assert_eq!(err.offset, text.find("FROM").unwrap());
    }

    #[test]
    fn parses_mid_statement_write_selector_preserving_byte_offsets() {
        let text = "MATCH (p:Person {name: 'Ada'}) AT BRANCH what_if SET p.born = 1816";
        let script = PreparedGraphCatalogScript::parse(text).expect("mid-statement write selector");
        assert_eq!(script.steps().len(), 1);
        match &script.steps()[0] {
            CatalogScriptStep::Data {
                offset,
                selector,
                statement,
            } => {
                assert_eq!(*offset, 0);
                assert_eq!(selector.branch.as_deref(), Some("what_if"));
                assert_eq!(selector.offset, Some(31));
                assert_eq!(statement.len(), text.len());
                assert_eq!(statement.find("SET"), text.find("SET"));
            }
            other => panic!("unexpected step: {other:?}"),
        }
    }
}
