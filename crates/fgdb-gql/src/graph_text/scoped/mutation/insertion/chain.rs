//! Chained CREATE statements (fgdb-cpny9): framing, preparation and binding.
//! The CREATE compiler prepares every step; this module only threads one
//! step's WITH tail row into the next and binds each step's own arguments.

use super::*;
use crate::mutation_text::PreparedGraphVertexMergeRowsText;
use crate::write_chain::{ChainTextStep, PreparedGraphCallText, PreparedGraphForeachText};
use crate::{
    GraphWriteChainStep, GraphWriteChainTextError, PreparedGraphWriteChain,
    PreparedGraphWriteChainText,
};
use std::collections::BTreeSet;

enum MatchedWrite {
    Foreach,
    UnitCall,
    Insert,
    MultipartInsert,
    Mutation,
    MultipartMutation,
    VertexMerge,
    MultipartVertexMerge,
    EdgeMerge,
    MultipartEdgeMerge,
}

/// One native continuation. Scoped CALL preparation suspends at another CALL
/// so its parser frames can live on a bounded heap stack instead of recursing.
pub(super) enum PreparedContinuation<'a> {
    UnitCall(ChainContinuation<'a>),
    Write(ChainTextStep, Option<ChainContinuation<'a>>),
    /// A native terminal RETURN's exact names and types. This is preparation
    /// metadata only; its existing write query still owns the executable IR.
    Returned(Vec<(Name<'a>, GraphSetColumnType)>),
    Read(Box<PreparedReadContinuation<'a>>),
}

pub(super) struct PreparedReadContinuation<'a> {
    pub(super) input: crate::set_text::multipart::BoundReadInput,
    pub(super) keys: Vec<PropertyKeyId>,
    pub(super) output: Vec<(Name<'a>, GraphSetColumnType)>,
}

impl PreparedGraphWriteChainText {
    /// Classify with native token framing. A chain is a top-level write
    /// followed by another write in the same statement, or a scoped FOREACH:
    /// - a CREATE, a WITH after it, then another CREATE;
    /// - a MERGE after a CREATE, with or without a WITH between;
    /// - a vertex MERGE first, then another CREATE or MERGE;
    /// - a relationship MERGE introducing an endpoint, or after a WITH;
    /// - a MERGE action building a list from its target's stored properties.
    ///
    /// Consecutive CREATE clauses without a WITH are one insertion. A first
    /// vertex MERGE with scalar or constant-list ON/SET clauses is an upsert.
    /// Quoted values,
    /// property keys, aliases, `ON CREATE` and `STARTS WITH` / `ENDS WITH`
    /// are not clauses. A second statement ends the scan. This validates
    /// nothing and resolves no symbol.
    pub fn is_chain(statement: &str) -> Result<bool, GraphInsertTextError> {
        if statement.len() > crate::MAX_GRAPH_WRITE_SCRIPT_BYTES {
            return Err(error(
                0,
                GraphPatternTextErrorKind::Expected("bounded native write text"),
            )
            .into());
        }
        let mut lexer = Lexer {
            text: statement,
            at: 0,
            tokens: 0,
        };
        // Peek the first clause without consuming it: it may be the write.
        let first = script::next_script_token(&mut lexer.clone())?;
        if !matches!(first.kind, TokenKind::Word(word) if ["CREATE", "INSERT", "UNWIND", "MATCH", "OPTIONAL", "CALL", "MERGE", "WITH", "FOREACH"].iter().any(|kind| word.eq_ignore_ascii_case(kind)))
        {
            return Ok(false);
        }
        let leading_rows = matches!(first.kind, TokenKind::Word(word)
            if word.eq_ignore_ascii_case("UNWIND") || word.eq_ignore_ascii_case("WITH"));
        // `written`: a CREATE was seen; `merged`: the first clause is a
        // vertex MERGE; `headed`: a WITH followed the CREATE; `unwound`: the
        // first clause is an UNWIND of a non-parameter source; `matched`: the
        // first clause is a MATCH. An UNWIND of a `$param` before MERGE is
        // the parameter batch writer's (unwind_write).
        let (mut written, mut merged, mut headed) = (false, false, false);
        // Whether that MERGE was a vertex MERGE: only one returns rows as a
        // chain; a relationship MERGE stays the batch writer's.
        let mut merged_vertex = false;
        // The read/write framing lexes one statement: a `;` ends its scan
        // exactly as it ends the loop below.
        let first_statement = {
            let mut scan = lexer.clone();
            loop {
                let token = script::next_script_token(&mut scan)?;
                if matches!(token.kind, TokenKind::End | TokenKind::Punct(b';')) {
                    break &statement[..token.at];
                }
            }
        };
        lexer.text = first_statement;
        let multipart_mutation =
            PreparedGraphInsertText::multipart_source_kind(first_statement, &[])?
                == Some(ReadWriteKind::Mutation);
        let (mut unwound, mut matched) = (false, multipart_mutation);
        // `UNWIND $rows`: one MERGE after it is the batch writer's, but a
        // vertex MERGE another write follows heads a chain (fgdb-0s2pq).
        let mut parameter_unwound = false;
        // A MATCH after `UNWIND $rows`: the batch writer lowers no vertex
        // MERGE over its bindings, so one heads a chain.
        let mut parameter_matched = false;
        // A MATCH after a leading UNWIND of a non-parameter source: it binds
        // a relationship MERGE's endpoints, which the chain reads per row.
        let mut unwound_matched = false;
        // A SET, REMOVE or DELETE after a leading MATCH: a chain once
        // another independent write clause follows it.
        let mut mutated = false;
        let mut field_updates_only = true;
        // A WITH or UNWIND stage after the leading MATCH, before any write:
        // the unique upsert reads a MATCH only, so a relationship MERGE's
        // ON/SET clauses there are the chain's row actions.
        let mut staged = false;
        // Known bindings suffice to retain the established bound-endpoint
        // owner. A WITH may drop, rename or introduce them, so its following
        // relationship MERGE uses the chain's complete native row prefix.
        // This is framing only: preparation checks actual scopes and types.
        let mut bindings = BTreeSet::new();
        let (mut match_pattern, mut unwind_source, mut projected) = (false, false, false);
        let mut depth = 0_usize;
        let mut previous: Option<TokenKind<'_>> = None;
        loop {
            let token = script::next_script_token(&mut lexer)?;
            match token.kind {
                TokenKind::End | TokenKind::Punct(b';') => return Ok(false),
                TokenKind::Punct(open @ (b'(' | b'[' | b'{')) => {
                    if depth == 0
                        && match_pattern
                        && matches!(open, b'(' | b'[')
                        && let TokenKind::Word(name) =
                            script::next_script_token(&mut lexer.clone())?.kind
                    {
                        bindings.insert(name);
                    }
                    depth += 1;
                }
                TokenKind::Punct(b')' | b']' | b'}') => depth = depth.saturating_sub(1),
                TokenKind::Word(word) if depth == 0 => {
                    let clause = !matches!(previous, Some(TokenKind::Punct(b'.')))
                        && !matches!(previous, Some(TokenKind::Word(prior))
                            if ["AS", "ON", "STARTS", "ENDS"].iter().any(|not| prior.eq_ignore_ascii_case(not)));
                    // A clause starts a node pattern; a bound name does not.
                    let pattern = || -> Result<bool, GraphPatternTextError> {
                        Ok(matches!(
                            script::next_script_token(&mut lexer.clone())?.kind,
                            TokenKind::Punct(b'(')
                        ))
                    };
                    if clause && word.eq_ignore_ascii_case("FOREACH") && pattern()? {
                        return Ok(true);
                    }
                    if clause
                        && word.eq_ignore_ascii_case("CALL")
                        && Self::call_has_write(lexer.clone())?
                    {
                        return Ok(true);
                    }
                    if clause {
                        if word.eq_ignore_ascii_case("MATCH")
                            && (pattern()? || Self::named_merge_pattern(lexer.clone())?)
                        {
                            match_pattern = true;
                            unwind_source = false;
                        } else if [
                            "WHERE", "WITH", "UNWIND", "CALL", "RETURN", "CREATE", "INSERT",
                            "MERGE", "SET", "REMOVE", "DELETE", "DETACH",
                        ]
                        .iter()
                        .any(|end| word.eq_ignore_ascii_case(end))
                        {
                            match_pattern = false;
                            unwind_source = word.eq_ignore_ascii_case("UNWIND");
                            projected |= word.eq_ignore_ascii_case("WITH");
                        }
                    }
                    if unwind_source && word.eq_ignore_ascii_case("AS") {
                        if let TokenKind::Word(name) =
                            script::next_script_token(&mut lexer.clone())?.kind
                        {
                            bindings.insert(name);
                        }
                        unwind_source = false;
                    }
                    let mutation = || -> Result<bool, GraphPatternTextError> {
                        if word.eq_ignore_ascii_case("SET") || word.eq_ignore_ascii_case("REMOVE") {
                            Self::mutation_clause_target(lexer.clone())
                        } else if word.eq_ignore_ascii_case("DELETE")
                            || word.eq_ignore_ascii_case("DETACH")
                        {
                            Self::deletion_clause_target(
                                lexer.clone(),
                                previous,
                                word.eq_ignore_ascii_case("DETACH"),
                            )
                        } else {
                            Ok(false)
                        }
                    };
                    if clause
                        && (written || merged || mutated)
                        && (word.eq_ignore_ascii_case("MATCH")
                            || (word.eq_ignore_ascii_case("OPTIONAL")
                                && matches!(script::next_script_token(&mut lexer.clone())?.kind,
                                    TokenKind::Word(next) if next.eq_ignore_ascii_case("MATCH")))
                            || (word.eq_ignore_ascii_case("CALL")
                                && Self::graph_call_after_keyword(lexer.clone())?))
                    {
                        // A graph read after the write consumes its private
                        // rows and complete staged overlay in this statement.
                        return Ok(true);
                    } else if clause
                        && (word.eq_ignore_ascii_case("CREATE")
                            || word.eq_ignore_ascii_case("INSERT"))
                    {
                        if pattern()? {
                            if headed || merged || mutated {
                                return Ok(true);
                            }
                            written = true;
                        }
                    } else if clause && written && word.eq_ignore_ascii_case("WITH") {
                        headed = true;
                    } else if clause && written && mutation()? {
                        // A SET, REMOVE or DELETE after a CREATE writes its
                        // rows (`CREATE (n) SET n.p = 1`, fgdb-cpny9).
                        return Ok(true);
                    } else if clause
                        && (matched || parameter_matched || unwound_matched)
                        && mutation()?
                    {
                        // Repeated plain mutations are sequential proposals.
                        // A MERGE's ON CREATE/ON MATCH SET clauses retain its
                        // upsert owner; DELETE within DETACH DELETE is still
                        // the same clause rather than a second mutation.
                        // The parameter batch writer already owns a SET/REMOVE
                        // field proposal: its frozen selection and original
                        // row-major authorization must survive a trailing REMOVE.
                        // A second SET, staged row source, later RETURN or any
                        // other write still has the native chain's ownership.
                        let frozen_parameter_remove = parameter_matched
                            && !staged
                            && field_updates_only
                            && word.eq_ignore_ascii_case("REMOVE");
                        if mutated
                            && !merged
                            && !frozen_parameter_remove
                            && !matches!(previous, Some(TokenKind::Word(prior))
                                if word.eq_ignore_ascii_case("DELETE")
                                    && prior.eq_ignore_ascii_case("DETACH"))
                        {
                            return Ok(true);
                        }
                        mutated = true;
                        field_updates_only &=
                            word.eq_ignore_ascii_case("SET") || word.eq_ignore_ascii_case("REMOVE");
                    } else if clause
                        && mutated
                        && (leading_rows || multipart_mutation)
                        && word.eq_ignore_ascii_case("RETURN")
                    {
                        // The parameter batch writer returns no rows. Keep
                        // a mutation over a leading or multipart relation on the
                        // chain's existing frozen-input and RETURN owner.
                        return Ok(true);
                    } else if clause
                        && (matched || parameter_matched)
                        && !written
                        && (word.eq_ignore_ascii_case("WITH")
                            || word.eq_ignore_ascii_case("UNWIND"))
                    {
                        staged = true;
                    } else if previous.is_none() && word.eq_ignore_ascii_case("UNWIND") {
                        parameter_unwound = matches!(
                            script::next_script_token(&mut lexer.clone())?.kind,
                            TokenKind::Parameter(_)
                        );
                        unwound = !parameter_unwound;
                    } else if previous.is_none() && word.eq_ignore_ascii_case("WITH") {
                        // A leading source-free WITH (`WITH 42 AS v MERGE ...`)
                        // is a row prefix, as a leading UNWIND is.
                        unwound = true;
                    } else if previous.is_none() && word.eq_ignore_ascii_case("MATCH") {
                        matched = true;
                    } else if clause && parameter_unwound && word.eq_ignore_ascii_case("MATCH") {
                        parameter_matched = true;
                    } else if clause && unwound && word.eq_ignore_ascii_case("MATCH") {
                        unwound_matched = true;
                    } else if clause
                        && word.eq_ignore_ascii_case("MERGE")
                        && (pattern()? || Self::named_merge_pattern(lexer.clone())?)
                    {
                        if written || merged || mutated {
                            return Ok(true);
                        }
                        // A first-clause vertex MERGE heads a chain, and one
                        // after a leading UNWIND or MATCH is one; a
                        // relationship MERGE there is its own statement.
                        if previous.is_none() || unwound || matched || parameter_unwound {
                            let mut lookahead = lexer.clone();
                            let mut nested = 0_usize;
                            loop {
                                match script::next_script_token(&mut lookahead)?.kind {
                                    TokenKind::Punct(b'(' | b'[' | b'{') => nested += 1,
                                    TokenKind::Punct(b')' | b']' | b'}') => {
                                        nested = nested.saturating_sub(1);
                                        if nested == 0 {
                                            break;
                                        }
                                    }
                                    TokenKind::End | TokenKind::Punct(b';') => return Ok(false),
                                    _ => {}
                                }
                            }
                            let vertex = !matches!(
                                script::next_script_token(&mut lookahead)?.kind,
                                TokenKind::Punct(b'-' | b'<')
                            );
                            if !vertex
                                && (projected
                                    || Self::edge_merge_has_unbound_endpoint(
                                        lexer.clone(),
                                        &bindings,
                                    )?)
                            {
                                return Ok(true);
                            }
                            if parameter_matched && vertex {
                                return Ok(true);
                            }
                            // `UNWIND $rows AS row WITH ... MERGE (n {id: k})`:
                            // the batch writer binds row fields only and
                            // declines a WITH stage; the chain's vertex MERGE
                            // reads the stage's rows, RETURN or not (fgdb-2npty).
                            if parameter_unwound && projected && vertex {
                                return Ok(true);
                            }
                            // A whole row map supplies dynamic property keys;
                            // the chain's catalog-bound action owner evaluates
                            // it even when this ingestion statement has no
                            // WITH or RETURN (fgdb-at06q).
                            if vertex
                                && Self::vertex_actions_need_rows(lexer.clone(), parameter_unwound)?
                            {
                                return Ok(true);
                            }
                            if !vertex
                                && (matched || parameter_matched)
                                && Self::edge_actions_need_rows(
                                    lookahead.clone(),
                                    Self::named_merge_pattern(lexer.clone())?,
                                    staged,
                                    // A later row stage is outside the flat
                                    // parameter-batch adapter's profile.
                                    parameter_matched && !staged,
                                )?
                            {
                                return Ok(true);
                            }
                            if previous.is_some() && !parameter_unwound && (vertex || !matched) {
                                // A vertex MERGE after the leading UNWIND or
                                // MATCH. A relationship MERGE after UNWIND is
                                // its own statement, unless a MATCH after the
                                // UNWIND binds its endpoints: the chain reads
                                // those rows (fgdb-at06q).
                                return Ok(vertex || unwound_matched);
                            }
                            // A first vertex MERGE, a vertex MERGE after
                            // `UNWIND $rows`, or a relationship MERGE after a
                            // leading MATCH: a chain once another write
                            // follows.
                            merged = vertex || matched || parameter_matched;
                            merged_vertex = vertex;
                        }
                    } else if clause
                        && parameter_unwound
                        && (merged_vertex || (merged && parameter_matched))
                        && word.eq_ignore_ascii_case("RETURN")
                    {
                        // The batch writer has no RETURN: a vertex MERGE over
                        // `UNWIND $rows` that returns rows is the chain's, as
                        // over a literal UNWIND (fgdb-0s2pq), and so is a
                        // relationship MERGE between the MATCH's vertices
                        // there (fgdb-at06q).
                        return Ok(true);
                    }
                    // Other ON/SET clauses stay with the first MERGE. A
                    // subsequent write makes that MERGE head a chain.
                }
                _ => {}
            }
            previous = Some(token.kind);
        }
    }

    /// Inspect endpoint names without mistaking labels, map values, quoted
    /// text or a named path for bindings. An anonymous endpoint is new too.
    /// The caller already framed a relationship after the first node; the
    /// actual pattern compiler owns malformed or multi-edge patterns.
    fn edge_merge_has_unbound_endpoint(
        mut lexer: Lexer<'_>,
        bindings: &BTreeSet<&str>,
    ) -> Result<bool, GraphPatternTextError> {
        let (mut depth, mut endpoints) = (0_usize, 0_usize);
        loop {
            match script::next_script_token(&mut lexer)?.kind {
                TokenKind::End | TokenKind::Punct(b';') => return Ok(false),
                TokenKind::Punct(open @ (b'(' | b'[' | b'{')) => {
                    if depth == 0 && open == b'(' {
                        endpoints += 1;
                        if !matches!(
                            script::next_script_token(&mut lexer.clone())?.kind,
                            TokenKind::Word(name) if bindings.contains(name)
                        ) {
                            return Ok(true);
                        }
                    }
                    depth += 1;
                }
                TokenKind::Punct(b')' | b']' | b'}') => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && endpoints == 2 {
                        return Ok(false);
                    }
                }
                _ => {}
            }
        }
    }

    /// Whether the ON/SET clauses of a relationship MERGE after a leading
    /// MATCH need the chain's row actions (fgdb-at06q): the relationship is
    /// anonymous, an assignment writes or reads (`a.key`) an element other
    /// than it, or its property map reads one (`{k: a.v}`), which only the
    /// chain's row MERGE computes per row. The unique upsert writes only its
    /// named relationship, from constant map values.
    /// `lexer` is just past the `-` or `<` after the first node pattern.
    /// `any`: every ON/SET action needs the chain's rows, as after a WITH or
    /// UNWIND stage, which the unique MATCH-only upsert cannot read.
    /// `replacement_only`: after `UNWIND $rows`, the batch writer binds each
    /// row and reads `row.k` and other elements itself, so only a whole-map
    /// replacement of the relationship needs the chain's rows.
    fn edge_actions_need_rows(
        mut lexer: Lexer<'_>,
        named_path: bool,
        any: bool,
        replacement_only: bool,
    ) -> Result<bool, GraphPatternTextError> {
        const ENDS: [&str; 12] = [
            "RETURN", "WITH", "CREATE", "INSERT", "MERGE", "MATCH", "OPTIONAL", "UNWIND", "DELETE",
            "DETACH", "REMOVE", "FOREACH",
        ];
        let mut token = script::next_script_token(&mut lexer)?;
        if matches!(token.kind, TokenKind::Punct(b'-')) {
            token = script::next_script_token(&mut lexer)?;
        }
        if !matches!(token.kind, TokenKind::Punct(b'[')) {
            return Ok(false);
        }
        let relationship = match script::next_script_token(&mut lexer)?.kind {
            TokenKind::Word(word) => Some(word),
            _ => None,
        };
        let (mut depth, mut actions, mut map_reads) = (1_usize, false, false);
        let (mut previous, mut before): (Option<TokenKind<'_>>, Option<TokenKind<'_>>) =
            (None, None);
        loop {
            let token = script::next_script_token(&mut lexer)?;
            match token.kind {
                TokenKind::End | TokenKind::Punct(b';') => return Ok(false),
                TokenKind::Punct(b'(' | b'[' | b'{') => depth += 1,
                TokenKind::Punct(b')' | b']' | b'}') => depth = depth.saturating_sub(1),
                // A property read inside the relationship's brackets: its map
                // reads a binding of the row.
                TokenKind::Word(_)
                    if depth > 1
                        && !actions
                        && !matches!(previous, Some(TokenKind::Punct(b'.')))
                        && matches!(
                            script::next_script_token(&mut lexer.clone())?.kind,
                            TokenKind::Punct(b'.')
                        ) =>
                {
                    map_reads = true;
                }
                // `ON CREATE` and `ON MATCH` name a branch, not a clause.
                TokenKind::Word(word)
                    if depth == 0
                        && ENDS.iter().any(|end| word.eq_ignore_ascii_case(end))
                        && !matches!(previous, Some(TokenKind::Word(on))
                            if on.eq_ignore_ascii_case("ON")) =>
                {
                    return Ok(false);
                }
                TokenKind::Word(word)
                    if depth == 0
                        && (word.eq_ignore_ascii_case("ON")
                            || word.eq_ignore_ascii_case("SET")) =>
                {
                    if !replacement_only
                        && (named_path || relationship.is_none() || any || map_reads)
                    {
                        return Ok(true);
                    }
                    actions = true;
                }
                TokenKind::Punct(b'.') if actions && !replacement_only => {
                    if let Some(TokenKind::Word(element)) = previous
                        && !matches!(before, Some(TokenKind::Punct(b'.')))
                        && Some(element) != relationship
                    {
                        return Ok(true);
                    }
                }
                TokenKind::Punct(b'=')
                    if actions
                        && depth == 0
                        && Self::target_list_value_needs_rows(lexer.clone(), relationship)? =>
                {
                    return Ok(true);
                }
                // Replacing the relationship's map needs a governed key
                // read at each clause, which the row-action owner supplies.
                // This also admits an empty map and a map parameter after
                // the ordinary map-argument expansion.
                TokenKind::Punct(b'=')
                    if actions
                        && depth == 0
                        && matches!(previous, Some(TokenKind::Word(element))
                            if Some(element) == relationship)
                        && !matches!(before, Some(TokenKind::Punct(b'.'))) =>
                {
                    return Ok(true);
                }
                // `r += a` or `r += m` over anything but a literal map: a
                // copied property map, which the row actions evaluate per
                // row (fgdb-at06q). A literal `r += {...}` stays the upsert's.
                TokenKind::Punct(b'+')
                    if actions
                        && depth == 0
                        && matches!(previous, Some(TokenKind::Word(element))
                            if Some(element) == relationship)
                        && !matches!(before, Some(TokenKind::Punct(b'.')))
                        && Self::copied_map_after(lexer.clone())? =>
                {
                    return Ok(true);
                }
                _ => {}
            }
            before = previous;
            previous = Some(token.kind);
        }
    }

    /// Target-dependent lists need the row-action owner's stored input frame.
    /// A parameter-UNWIND's copied maps also need that owner's frozen catalog.
    /// Scalar and constant-list assignments retain their existing dispatch.
    fn vertex_actions_need_rows(
        mut lexer: Lexer<'_>,
        copied_maps: bool,
    ) -> Result<bool, GraphPatternTextError> {
        if !matches!(
            script::next_script_token(&mut lexer)?.kind,
            TokenKind::Punct(b'(')
        ) {
            return Ok(false);
        }
        let vertex = match script::next_script_token(&mut lexer)?.kind {
            TokenKind::Word(name) => Some(name),
            _ => None,
        };
        let (mut depth, mut actions, mut target_clause) = (1_usize, false, true);
        let (mut previous, mut before) = (None, None);
        loop {
            let token = script::next_script_token(&mut lexer)?;
            match token.kind {
                TokenKind::End | TokenKind::Punct(b';') => return Ok(false),
                TokenKind::Punct(b'(' | b'[' | b'{') => depth += 1,
                TokenKind::Punct(b')' | b']' | b'}') => depth = depth.saturating_sub(1),
                TokenKind::Word(word)
                    if depth == 0
                        && [
                            "RETURN", "WITH", "UNWIND", "MERGE", "CREATE", "INSERT", "MATCH",
                            "OPTIONAL", "DELETE", "DETACH", "REMOVE", "FOREACH", "CALL",
                        ]
                        .iter()
                        .any(|end| word.eq_ignore_ascii_case(end))
                        && !matches!(previous, Some(TokenKind::Punct(b'.')))
                        && !matches!(previous, Some(TokenKind::Word(on)) if on.eq_ignore_ascii_case("ON")) =>
                {
                    if !copied_maps {
                        return Ok(false);
                    }
                    // Preserve the parameter batch's established copied-map
                    // lookahead across WITH. Only the new target-list proof
                    // belongs to this MERGE's own ON/SET clauses.
                    target_clause = false;
                }
                TokenKind::Word(word)
                    if depth == 0
                        && word.eq_ignore_ascii_case("SET")
                        && !matches!(previous, Some(TokenKind::Punct(b'.'))) =>
                {
                    actions = true;
                }
                TokenKind::Punct(b'=')
                    if actions
                        && target_clause
                        && depth == 0
                        && Self::target_list_value_needs_rows(lexer.clone(), vertex)? =>
                {
                    return Ok(true);
                }
                TokenKind::Punct(b'=')
                    if copied_maps
                        && actions
                        && depth == 0
                        && matches!(previous, Some(TokenKind::Word(name)) if Some(name) == vertex)
                        && !matches!(before, Some(TokenKind::Punct(b'.')))
                        && !matches!(
                            script::next_script_token(&mut lexer.clone())?.kind,
                            TokenKind::Punct(b'{')
                        ) =>
                {
                    return Ok(true);
                }
                TokenKind::Punct(b'+')
                    if copied_maps
                        && actions
                        && depth == 0
                        && matches!(previous, Some(TokenKind::Word(name)) if Some(name) == vertex)
                        && !matches!(before, Some(TokenKind::Punct(b'.')))
                        && Self::copied_map_after(lexer.clone())? =>
                {
                    return Ok(true);
                }
                _ => {}
            }
            before = previous;
            previous = Some(token.kind);
        }
    }

    /// Framing only: one assignment's RHS is visibly list-valued and reads
    /// a field of the MERGE target. Use the compiler's list lookahead and
    /// native tokens so scalar calls, quoted text, map keys, local bindings,
    /// sibling assignments and later clauses cannot supply a false proof.
    /// The selected native compiler still owns all typing.
    fn target_list_value_needs_rows(
        mut lexer: Lexer<'_>,
        target: Option<&str>,
    ) -> Result<bool, GraphPatternTextError> {
        let Some(target) = target else {
            return Ok(false);
        };
        let mut ahead = lexer.clone();
        let first = script::next_script_token(&mut ahead)?;
        if !return_projection::explicit_list_value_at(first, &ahead)? {
            return Ok(false);
        }
        let mut depth = 0_usize;
        // A list/quantifier local starts after its source (WHERE or |); a
        // reduce accumulator starts after its initializer and source (|).
        // Reads in those sources still refer to the outer MERGE target.
        let mut shadows: Vec<(usize, bool)> = Vec::new();
        let mut reductions = Vec::new();
        let mut previous = None;
        loop {
            let token = script::next_script_token(&mut lexer)?;
            match token.kind {
                TokenKind::End | TokenKind::Punct(b';') => return Ok(false),
                TokenKind::Punct(b',' | b')' | b']' | b'}') if depth == 0 => return Ok(false),
                TokenKind::Punct(b'(' | b'[' | b'{') => depth += 1,
                TokenKind::Punct(b')' | b']' | b'}') => {
                    depth -= 1;
                    shadows.retain(|(scope, _)| *scope <= depth);
                    reductions.retain(|scope| *scope <= depth);
                }
                TokenKind::Punct(b'|') => {
                    for (scope, active) in &mut shadows {
                        if *scope == depth {
                            *active = true;
                        }
                    }
                }
                TokenKind::Word(word)
                    if depth == 0
                        && [
                            "ON", "SET", "RETURN", "WITH", "UNWIND", "MERGE", "CREATE", "INSERT",
                            "MATCH", "OPTIONAL", "DELETE", "DETACH", "REMOVE", "FOREACH", "CALL",
                        ]
                        .iter()
                        .any(|end| word.eq_ignore_ascii_case(end))
                        && !matches!(previous, Some(TokenKind::Punct(b'.')))
                        && !matches!(
                            script::next_script_token(&mut lexer.clone())?.kind,
                            TokenKind::Punct(b'.')
                        ) =>
                {
                    return Ok(false);
                }
                TokenKind::Word(word) if !matches!(previous, Some(TokenKind::Punct(b'.'))) => {
                    let next = script::next_script_token(&mut lexer.clone())?.kind;
                    if word.eq_ignore_ascii_case("REDUCE") && matches!(next, TokenKind::Punct(b'('))
                    {
                        reductions.push(depth + 1);
                    }
                    if word == target
                        && depth > 0
                        && ((matches!(next, TokenKind::Word(in_word) if in_word.eq_ignore_ascii_case("IN"))
                            && matches!(previous, Some(TokenKind::Punct(b'[' | b'(' | b','))))
                            || (matches!(next, TokenKind::Punct(b'='))
                                && matches!(previous, Some(TokenKind::Punct(b'(')))
                                && reductions.last() == Some(&depth)))
                    {
                        shadows.push((depth, false));
                    }
                    if word.eq_ignore_ascii_case("WHERE") && reductions.last() != Some(&depth) {
                        for (scope, active) in &mut shadows {
                            if *scope == depth {
                                *active = true;
                            }
                        }
                    }
                    if word == target
                        && matches!(next, TokenKind::Punct(b'.'))
                        && !shadows.iter().any(|(_, active)| *active)
                    {
                        return Ok(true);
                    }
                }
                _ => {}
            }
            previous = Some(token.kind);
        }
    }

    /// Whether `= value` follows a `+`, with a value other than a literal map.
    fn copied_map_after(mut lexer: Lexer<'_>) -> Result<bool, GraphPatternTextError> {
        Ok(matches!(
            script::next_script_token(&mut lexer)?.kind,
            TokenKind::Punct(b'=')
        ) && !matches!(
            script::next_script_token(&mut lexer)?.kind,
            TokenKind::Punct(b'{')
        ))
    }

    /// The write family owning a read prefix after an earlier write. CREATE
    /// keeps its established direct MATCH prefix and uses the complete native
    /// read relation for multipart, OPTIONAL and CALL prefixes. Mutations
    /// and MERGE share that relation before their native writes. Everything
    /// else remains a terminal read. This is framing only: the selected compiler
    /// still admits the complete relation and write.
    /// Property keys, labels, aliases, map entries and STARTS/ENDS WITH are
    /// never clause boundaries.
    fn matched_write(mut lexer: Lexer<'_>) -> Result<Option<MatchedWrite>, GraphPatternTextError> {
        let mut depth = 0_usize;
        let mut row_stages = false;
        let mut multipart = false;
        let mut matched = false;
        let mut previous: Option<TokenKind<'_>> = None;
        let mut before_previous = None;
        let mut previous_delimited = false;
        loop {
            let token = script::next_script_token(&mut lexer)?;
            match token.kind {
                TokenKind::End | TokenKind::Punct(b';') => return Ok(None),
                TokenKind::Punct(b'(' | b'[' | b'{') => depth += 1,
                TokenKind::Punct(b')' | b']' | b'}') => depth = depth.saturating_sub(1),
                TokenKind::Word(word)
                    if depth == 0
                        && !matches!(previous, Some(TokenKind::Punct(b'.' | b':')))
                        && !matches!(previous, Some(TokenKind::Word(prior))
                            if ["AS", "STARTS", "ENDS"].iter().any(|not| prior.eq_ignore_ascii_case(not))) =>
                {
                    if word.eq_ignore_ascii_case("FOREACH")
                        && matches!(
                            script::next_script_token(&mut lexer.clone())?.kind,
                            TokenKind::Punct(b'(')
                        )
                    {
                        return Ok(Some(MatchedWrite::Foreach));
                    }
                    if word.eq_ignore_ascii_case("CALL") && Self::call_has_write(lexer.clone())? {
                        return Ok(Some(MatchedWrite::UnitCall));
                    }
                    if (word.eq_ignore_ascii_case("CREATE") || word.eq_ignore_ascii_case("INSERT"))
                        && (matches!(
                            script::next_script_token(&mut lexer.clone())?.kind,
                            TokenKind::Punct(b'(')
                        ) || Self::named_merge_pattern(lexer.clone())?)
                    {
                        return Ok(Some(if row_stages || multipart {
                            MatchedWrite::MultipartInsert
                        } else {
                            MatchedWrite::Insert
                        }));
                    }
                    if word.eq_ignore_ascii_case("MERGE")
                        && (matches!(
                            script::next_script_token(&mut lexer.clone())?.kind,
                            TokenKind::Punct(b'(')
                        ) || Self::named_merge_pattern(lexer.clone())?)
                    {
                        // Both MERGE families read the complete MATCH
                        // relation. Inspect past the whole node pattern,
                        // including nested property values, before choosing
                        // its native owner.
                        let mut pattern = lexer.clone();
                        let mut nested = 0_usize;
                        loop {
                            match script::next_script_token(&mut pattern)?.kind {
                                TokenKind::Punct(b'(' | b'[' | b'{') => nested += 1,
                                TokenKind::Punct(b')' | b']' | b'}') => {
                                    nested = nested.saturating_sub(1);
                                    if nested == 0 {
                                        break;
                                    }
                                }
                                TokenKind::End | TokenKind::Punct(b';') => return Ok(None),
                                _ => {}
                            }
                        }
                        let vertex = !matches!(
                            script::next_script_token(&mut pattern)?.kind,
                            TokenKind::Punct(b'-' | b'<')
                        );
                        return Ok(Some(match (vertex, multipart) {
                            (true, false) => MatchedWrite::VertexMerge,
                            (true, true) => MatchedWrite::MultipartVertexMerge,
                            (false, false) => MatchedWrite::EdgeMerge,
                            (false, true) => MatchedWrite::MultipartEdgeMerge,
                        }));
                    }
                    if (word.eq_ignore_ascii_case("SET") || word.eq_ignore_ascii_case("REMOVE"))
                        && Self::mutation_clause_target(lexer.clone())?
                    {
                        return Ok(Some(if multipart {
                            MatchedWrite::MultipartMutation
                        } else {
                            MatchedWrite::Mutation
                        }));
                    }
                    if (word.eq_ignore_ascii_case("DELETE") || word.eq_ignore_ascii_case("DETACH"))
                        && Self::deletion_clause_target(
                            lexer.clone(),
                            previous,
                            word.eq_ignore_ascii_case("DETACH"),
                        )?
                    {
                        return Ok(Some(if multipart {
                            MatchedWrite::MultipartMutation
                        } else {
                            MatchedWrite::Mutation
                        }));
                    }
                    if word.eq_ignore_ascii_case("RETURN")
                        || (word.eq_ignore_ascii_case("UNION")
                            && Self::call_union_separator(
                                token,
                                previous,
                                before_previous,
                                previous_delimited,
                                &lexer,
                            )?)
                    {
                        return Ok(None);
                    }
                    if word.eq_ignore_ascii_case("MATCH") {
                        multipart |= matched;
                        matched = true;
                    }
                    if word.eq_ignore_ascii_case("OPTIONAL") || word.eq_ignore_ascii_case("CALL") {
                        multipart = true;
                    }
                    if ["WITH", "UNWIND", "ORDER", "SKIP", "LIMIT"]
                        .iter()
                        .any(|stage| word.eq_ignore_ascii_case(stage))
                    {
                        row_stages = true;
                    }
                }
                _ => {}
            }
            before_previous = previous;
            previous = Some(token.kind);
            previous_delimited = lexer.text.as_bytes().get(token.at) == Some(&b'`');
        }
    }

    /// Both a subquery and a qualified procedure can read the staged graph.
    /// Leave a carried column named `call` in the ordinary row grammar.
    pub(in crate::graph_text::scoped::mutation) fn graph_call_after_keyword(
        mut lexer: Lexer<'_>,
    ) -> Result<bool, GraphPatternTextError> {
        Ok(match script::next_script_token(&mut lexer)?.kind {
            TokenKind::Punct(b'{' | b'(') => true,
            TokenKind::Word(_) => matches!(
                script::next_script_token(&mut lexer)?.kind,
                TokenKind::Punct(b'.')
            ),
            _ => false,
        })
    }

    /// A named MERGE path has the same native pattern owner as an unnamed
    /// one. This is token framing only; the pattern compiler checks the name,
    /// complete pattern, scopes and endpoint types.
    pub(in crate::graph_text::scoped::mutation) fn named_merge_pattern(
        mut lexer: Lexer<'_>,
    ) -> Result<bool, GraphPatternTextError> {
        Ok(matches!(
            script::next_script_token(&mut lexer)?.kind,
            TokenKind::Word(_)
        ) && matches!(
            script::next_script_token(&mut lexer)?.kind,
            TokenKind::Punct(b'=')
        ) && matches!(
            script::next_script_token(&mut lexer)?.kind,
            TokenKind::Punct(b'(')
        ))
    }

    /// Inspect the complete first node, including labels and computed maps,
    /// before selecting the relationship compiler. A named path has the same
    /// owner. Do not reduce this to `(name)`: whole-pattern endpoints may be
    /// anonymous or newly declared with their own labels and properties.
    pub(super) fn relationship_merge(mut lexer: Lexer<'_>) -> Result<bool, GraphPatternTextError> {
        let mut depth = 0_usize;
        loop {
            match script::next_script_token(&mut lexer)?.kind {
                TokenKind::Punct(b'(' | b'[' | b'{') => depth += 1,
                TokenKind::Punct(b')' | b']' | b'}') => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Ok(matches!(
                            script::next_script_token(&mut lexer)?.kind,
                            TokenKind::Punct(b'-' | b'<')
                        ));
                    }
                }
                TokenKind::End | TokenKind::Punct(b';') => return Ok(false),
                _ => {}
            }
        }
    }

    /// DELETE and DETACH are also legal identifiers. A deletion clause
    /// follows a complete read expression and starts a new target expression;
    /// `WITH delete`, `ORDER BY detach` and `n.p = delete` remain row uses.
    /// The mutation compiler owns the target's actual type and scope, including
    /// list/map/path targets and the runtime refusal of a non-element value.
    pub(in crate::graph_text::scoped::mutation) fn deletion_clause_target(
        mut lexer: Lexer<'_>,
        previous: Option<TokenKind<'_>>,
        detach: bool,
    ) -> Result<bool, GraphPatternTextError> {
        if matches!(
            previous,
            Some(TokenKind::Punct(
                b',' | b'.'
                    | b':'
                    | b'+'
                    | b'-'
                    | b'*'
                    | b'/'
                    | b'%'
                    | b'^'
                    | b'|'
                    | b'~'
                    | b'!'
                    | b'='
                    | b'<'
                    | b'>'
            ))
        ) || matches!(previous, Some(TokenKind::Word(word))
                if ["WITH", "BY", "WHERE", "AS", "AND", "OR", "XOR", "NOT", "WHEN", "THEN",
                    "ELSE", "IN", "IS", "UNWIND", "SKIP", "LIMIT", "STARTS", "ENDS", "CONTAINS"]
                    .iter().any(|prefix| word.eq_ignore_ascii_case(prefix)))
        {
            return Ok(false);
        }
        if detach
            && !matches!(script::next_script_token(&mut lexer)?.kind,
                TokenKind::Word(word) if word.eq_ignore_ascii_case("DELETE"))
        {
            return Ok(false);
        }
        Ok(match script::next_script_token(&mut lexer)?.kind {
            TokenKind::Word(word) => !RESERVED_NAMES
                .iter()
                .any(|reserved| word.eq_ignore_ascii_case(reserved)),
            TokenKind::Digits(_) | TokenKind::Parameter(_) | TokenKind::Quoted(_) => true,
            TokenKind::Punct(b'(' | b'[' | b'{' | b'+' | b'-') => true,
            _ => false,
        })
    }

    /// SET and REMOVE are legal row aliases. Only the native target prefix
    /// distinguishes a mutation clause from `WITH set`, `ORDER BY remove`,
    /// or a property of either name. The mutation compiler validates the
    /// target's scope, domain and complete action after this framing check.
    pub(in crate::graph_text::scoped::mutation) fn mutation_clause_target(
        mut lexer: Lexer<'_>,
    ) -> Result<bool, GraphPatternTextError> {
        match script::next_script_token(&mut lexer)?.kind {
            TokenKind::Word(_) => match script::next_script_token(&mut lexer)?.kind {
                TokenKind::Punct(b'.' | b':' | b'=') => Ok(true),
                TokenKind::Punct(b'+') => Ok(matches!(
                    script::next_script_token(&mut lexer)?.kind,
                    TokenKind::Punct(b'=')
                )),
                _ => Ok(false),
            },
            TokenKind::Punct(b'(') => Ok(matches!(
                script::next_script_token(&mut lexer)?.kind,
                TokenKind::Word(_)
            ) && matches!(
                script::next_script_token(&mut lexer)?.kind,
                TokenKind::Punct(b')')
            ) && matches!(
                script::next_script_token(&mut lexer)?.kind,
                TokenKind::Punct(b'.')
            )),
            _ => Ok(false),
        }
    }

    /// Compile one continuation through its existing native owner. A scoped
    /// body starts with an owned import row and requests a complete native
    /// input, including property reads from the current staged graph.
    pub(super) fn prepare_continuation<'a>(
        body: &'a str,
        relation: RelationId,
        declarations: &[(&str, GqlParameterType)],
        resolve: &mut impl GraphSymbolResolver,
        from: ChainContinuation<'a>,
        native_input: bool,
    ) -> Result<PreparedContinuation<'a>, GraphWriteChainTextError> {
        let mut lexer = Lexer {
            text: body,
            at: from.at,
            tokens: 0,
        };
        let clause = lexer.clone().next()?.kind;
        if matches!(clause, TokenKind::End) {
            return Ok(PreparedContinuation::Returned(from.row));
        }
        let reading = matches!(clause, TokenKind::Word(word)
            if ["MATCH", "OPTIONAL", "CALL", "WITH", "UNWIND", "RETURN"].iter().any(|read| word.eq_ignore_ascii_case(read)));
        let matched = if reading {
            Self::matched_write(lexer.clone())?
        } else {
            None
        };
        if matches!(matched, Some(MatchedWrite::UnitCall)) {
            return Ok(PreparedContinuation::UnitCall(from));
        }
        if matches!(matched, Some(MatchedWrite::Foreach))
            || matches!(clause, TokenKind::Word(word) if word.eq_ignore_ascii_case("FOREACH"))
        {
            let (foreach, after) = PreparedGraphForeachText::prepare_step(
                body,
                relation,
                declarations,
                resolve,
                Some(from),
            )?;
            return Ok(PreparedContinuation::Write(
                ChainTextStep::Foreach(Box::new(foreach)),
                after,
            ));
        }
        if reading && matched.is_none() {
            let (columns, types) = from.owned_columns();
            let parser = Parser::new_with_parameter_types(body, declarations)?
                .with_zones(resolve.time_zones())
                .with_call_scope(from.call_scope)
                .resume_after(from.boundary, &from.parameters, from.at)?;
            let (unresolved, output) = parser.write_read_continuation(body, from.row)?;
            let slots = unresolved.element_key_slots();
            let mut input = unresolved.resolve(resolve)?;
            input.first.owned = Some(Box::new((columns, types)));
            let keys = slots
                .iter()
                .filter_map(|slot| match slot.bind() {
                    crate::GraphElementKey::Property(key) => Some(key),
                    crate::GraphElementKey::Unbound | crate::GraphElementKey::Missing => None,
                })
                .collect();
            return Ok(PreparedContinuation::Read(Box::new(
                PreparedReadContinuation {
                    input,
                    keys,
                    output,
                },
            )));
        }
        if matches!(
            matched,
            Some(MatchedWrite::Mutation | MatchedWrite::MultipartMutation)
        ) || matches!(clause, TokenKind::Word(word)
            if ["SET", "REMOVE", "DELETE", "DETACH"].iter().any(|kind| word.eq_ignore_ascii_case(kind)))
        {
            let (step, returning, after) =
                crate::mutation_text::PreparedGraphMutationRowsText::prepare_chained(
                    body,
                    relation,
                    declarations,
                    resolve,
                    from,
                    native_input || matches!(matched, Some(MatchedWrite::MultipartMutation)),
                )?;
            return Ok(PreparedContinuation::Write(
                ChainTextStep::Mutation(Box::new((step, returning))),
                after,
            ));
        }
        let matched_vertex_merge = matches!(
            matched,
            Some(MatchedWrite::VertexMerge | MatchedWrite::MultipartVertexMerge)
        );
        let matched_edge_merge = matches!(
            matched,
            Some(MatchedWrite::EdgeMerge | MatchedWrite::MultipartEdgeMerge)
        );
        let multipart_merge = native_input
            || matches!(
                matched,
                Some(MatchedWrite::MultipartVertexMerge | MatchedWrite::MultipartEdgeMerge)
            );
        let merge = matched_vertex_merge
            || matched_edge_merge
            || matches!(lexer.next()?.kind, TokenKind::Word(word) if word.eq_ignore_ascii_case("MERGE"));
        if merge
            && !matched_vertex_merge
            && !matched_edge_merge
            && Self::named_merge_pattern(lexer.clone())?
        {
            lexer.next()?; // path name
            lexer.next()?; // equals
        }
        let relationship = matched_edge_merge
            || (merge && !matched_vertex_merge && Self::relationship_merge(lexer)?);
        if merge && !relationship {
            let (merge, after) = PreparedGraphVertexMergeRowsText::prepare_step(
                body,
                relation,
                declarations,
                resolve,
                Some(from),
                multipart_merge,
            )?;
            Ok(PreparedContinuation::Write(
                ChainTextStep::VertexMerge(Box::new(merge)),
                after,
            ))
        } else if merge {
            let (merge, returning, after) = crate::PreparedGraphEdgeMergeText::prepare_chained(
                body,
                declarations,
                resolve,
                from,
                multipart_merge,
            )?;
            let (step, next) = match (returning, after) {
                (Some(returning), Some((_, from))) => (
                    ChainTextStep::EdgeMerge(Box::new((merge, Some(returning)))),
                    Some(from),
                ),
                (None, Some((keep, from))) => (
                    ChainTextStep::EdgeMergeRows(Box::new((merge, keep))),
                    Some(from),
                ),
                (returning, None) => (ChainTextStep::EdgeMerge(Box::new((merge, returning))), None),
            };
            Ok(PreparedContinuation::Write(step, next))
        } else {
            let (step, returning, after) = PreparedGraphInsertText::prepare_chained(
                body,
                relation,
                declarations,
                crate::graph_text::LentResolver(resolve),
                from,
                native_input || matches!(matched, Some(MatchedWrite::MultipartInsert)),
            )?;
            Ok(PreparedContinuation::Write(
                ChainTextStep::Insert(Box::new((step, returning))),
                after,
            ))
        }
    }

    pub fn prepare(
        statement: &str,
        relation: RelationId,
        resolve: impl GraphSymbolResolver,
    ) -> Result<Self, GraphWriteChainTextError> {
        Self::prepare_with_parameter_types(statement, relation, &[], resolve)
    }

    pub fn prepare_with_parameter_types(
        statement: &str,
        relation: RelationId,
        declarations: &[(&str, GqlParameterType)],
        resolve: impl GraphSymbolResolver,
    ) -> Result<Self, GraphWriteChainTextError> {
        Self::prepare_statement_core(statement, relation, declarations, resolve, false)
    }

    /// Compile one native write statement for an explicit transaction owner.
    /// Ordinary CREATE, SET/REMOVE/DELETE and MERGE use precisely the same
    /// typed steps and binding as multi-clause chains. This does not alter
    /// `is_chain` or the existing autocommit routing contract.
    pub fn prepare_statement(
        statement: &str,
        relation: RelationId,
        resolve: impl GraphSymbolResolver,
    ) -> Result<Self, GraphWriteChainTextError> {
        Self::prepare_statement_with_parameter_types(statement, relation, &[], resolve)
    }

    /// The parameterized explicit-statement compiler. Declaration validation,
    /// original offsets and every write-family diagnostic stay in the shared
    /// parser; only the requirement for a second write is relaxed.
    pub fn prepare_statement_with_parameter_types(
        statement: &str,
        relation: RelationId,
        declarations: &[(&str, GqlParameterType)],
        resolve: impl GraphSymbolResolver,
    ) -> Result<Self, GraphWriteChainTextError> {
        Self::prepare_statement_core(statement, relation, declarations, resolve, true)
    }

    fn prepare_statement_core(
        statement: &str,
        relation: RelationId,
        declarations: &[(&str, GqlParameterType)],
        mut resolve: impl GraphSymbolResolver,
        allow_single: bool,
    ) -> Result<Self, GraphWriteChainTextError> {
        let body = query::statement_body(statement)?;
        let first_write = Self::matched_write(Lexer {
            text: body,
            at: 0,
            tokens: 0,
        })?;
        let first_foreach = matches!(first_write, Some(MatchedWrite::Foreach));
        let first_unit_call = matches!(first_write, Some(MatchedWrite::UnitCall));
        // The first write is a MERGE (`first_merge` is where it starts) when
        // it is the first clause or follows only a leading UNWIND, or a
        // leading MATCH and its read stages; otherwise it is a CREATE. A SET,
        // REMOVE or DELETE after a leading MATCH is a first mutation step
        // (`first_mutation`), before another write or a RETURN over a leading
        // row relation.
        let mut first_mutation = !first_foreach
            && !first_unit_call
            && PreparedGraphInsertText::multipart_source_kind(body, declarations)?
                == Some(ReadWriteKind::Mutation);
        let first_merge = if first_foreach || first_unit_call {
            None
        } else {
            let mut lexer = Lexer {
                text: body,
                at: 0,
                tokens: 0,
            };
            let (mut depth, mut first, mut unwound) = (0_usize, true, false);
            let mut matched = first_mutation;
            loop {
                let token = script::next_script_token(&mut lexer)?;
                match token.kind {
                    TokenKind::End | TokenKind::Punct(b';') => break None,
                    TokenKind::Punct(b'(' | b'[' | b'{') => depth += 1,
                    TokenKind::Punct(b')' | b']' | b'}') => depth = depth.saturating_sub(1),
                    TokenKind::Word(word) if depth == 0 => {
                        if word.eq_ignore_ascii_case("MERGE") {
                            break (first || unwound || matched).then_some(token.at);
                        }
                        if matched
                            && ["SET", "REMOVE", "DELETE", "DETACH"]
                                .iter()
                                .any(|clause| word.eq_ignore_ascii_case(clause))
                        {
                            first_mutation = true;
                            break None;
                        }
                        if word.eq_ignore_ascii_case("UNWIND") {
                            unwound |= first;
                        } else if first && word.eq_ignore_ascii_case("WITH") {
                            // A leading source-free WITH is a row prefix.
                            unwound = true;
                        } else if (first || (unwound && !matched))
                            && word.eq_ignore_ascii_case("MATCH")
                        {
                            // A MATCH after the leading UNWIND stages reads
                            // their rows (`UNWIND $rows AS row MATCH (y {k:
                            // row.k}) MERGE ...`), as a leading MATCH does.
                            matched = true;
                        } else if ["CREATE", "INSERT"]
                            .iter()
                            .any(|clause| word.eq_ignore_ascii_case(clause))
                            || (!matched
                                && (["MATCH", "OPTIONAL"]
                                    .iter()
                                    .any(|clause| word.eq_ignore_ascii_case(clause))
                                    || (!unwound && word.eq_ignore_ascii_case("WITH"))))
                        {
                            break None;
                        }
                    }
                    _ => {}
                }
                first = false;
            }
        };
        // A first MERGE whose node pattern a `-` or `<` follows is a
        // relationship MERGE (after a leading MATCH, as is_chain admits).
        let relationship = match first_merge {
            Some(at) => {
                let mut lexer = Lexer {
                    text: body,
                    at,
                    tokens: 0,
                };
                script::next_script_token(&mut lexer)?;
                Self::relationship_merge(lexer)?
            }
            None => false,
        };
        let mut steps = Vec::new();
        let mut next = if first_unit_call {
            let (call, after) = PreparedGraphCallText::prepare_step(
                body,
                relation,
                declarations,
                &mut resolve,
                None,
            )?;
            steps.push(ChainTextStep::Call(Box::new(call)));
            after
        } else if first_foreach {
            let (foreach, after) = PreparedGraphForeachText::prepare_step(
                body,
                relation,
                declarations,
                &mut resolve,
                None,
            )?;
            steps.push(ChainTextStep::Foreach(Box::new(foreach)));
            after
        } else if first_mutation {
            let (step, returning, after) =
                crate::mutation_text::PreparedGraphMutationRowsText::prepare_first_step(
                    body,
                    relation,
                    declarations,
                    &mut resolve,
                )?;
            steps.push(ChainTextStep::Mutation(Box::new((step, returning))));
            after
        } else if first_merge.is_some() && relationship {
            let (merge, returning, after) = crate::PreparedGraphEdgeMergeText::prepare_first_step(
                body,
                declarations,
                &mut resolve,
            )?;
            match (returning, after) {
                // A WITH head: a query step whose rows the next write reads.
                (Some(returning), Some((_, from))) => {
                    steps.push(ChainTextStep::EdgeMerge(Box::new((merge, Some(returning)))));
                    Some(from)
                }
                (None, Some((keep, from))) => {
                    steps.push(ChainTextStep::EdgeMergeRows(Box::new((merge, keep))));
                    Some(from)
                }
                (returning, None) => {
                    steps.push(ChainTextStep::EdgeMerge(Box::new((merge, returning))));
                    None
                }
            }
        } else if first_merge.is_some() {
            let (merge, after) = PreparedGraphVertexMergeRowsText::prepare_step(
                body,
                relation,
                declarations,
                &mut resolve,
                None,
                false,
            )?;
            steps.push(ChainTextStep::VertexMerge(Box::new(merge)));
            after
        } else {
            let (first, returning, after) = PreparedGraphInsertText::prepare_step(
                body,
                relation,
                declarations,
                crate::graph_text::LentResolver(&mut resolve),
                !allow_single,
                true,
            )?;
            steps.push(ChainTextStep::Insert(Box::new((first, returning))));
            after
        };
        let mut read = None;
        // The property keys the terminal read names on carried elements.
        let mut read_keys = Vec::new();
        while let Some(from) = next {
            match Self::prepare_continuation(
                body,
                relation,
                declarations,
                &mut resolve,
                from,
                false,
            )? {
                PreparedContinuation::UnitCall(from) => {
                    let (call, after) = PreparedGraphCallText::prepare_step(
                        body,
                        relation,
                        declarations,
                        &mut resolve,
                        Some(from),
                    )?;
                    steps.push(ChainTextStep::Call(Box::new(call)));
                    next = after;
                }
                PreparedContinuation::Write(step, after) => {
                    steps.push(step);
                    next = after;
                }
                PreparedContinuation::Read(input) => {
                    let PreparedReadContinuation { input, keys, .. } = *input;
                    read = Some(input);
                    read_keys = keys;
                    break;
                }
                PreparedContinuation::Returned(_) => break,
            }
        }
        // One write is a chain as a target-list vertex MERGE, one over a leading UNWIND
        // or MATCH (`UNWIND [1, 2] AS x MERGE (n {id: x}) RETURN n`, `MATCH
        // (p:Person) MERGE (c:City {name: p.bornIn})`), or as a relationship
        // MERGE is_chain claims: one whose ON/SET clauses read or write the
        // row, one over a WITH row, a multipart read or a leading UNWIND or
        // WITH (fgdb-at06q), or one that introduces an endpoint (fgdb-de6mf).
        // TCK Merge5 [16], [17] (`MATCH (n) WITH n AS a, n AS b MERGE
        // (a)-[r:T]->(b) RETURN a.id`) refused here once is_chain claimed
        // every relationship MERGE after a WITH.
        let unwound_merge = matches!(steps.as_slice(), [ChainTextStep::VertexMerge(merge)]
            if matches!(merge.input, crate::mutation_text::VertexMergeRowsTextInput::Relation(_)));
        let target_list_merge = !unwound_merge
            && matches!(steps.as_slice(), [ChainTextStep::VertexMerge(_)])
            && Self::is_chain(body)?;
        let edge_merge = matches!(steps.as_slice(), [ChainTextStep::EdgeMerge(_)]);
        let returning_row_mutation = matches!(steps.as_slice(), [ChainTextStep::Mutation(step)]
            if step.1.is_some())
            && Self::is_chain(body)?;
        if !allow_single
            && steps.len() < 2
            && !first_foreach
            && !first_unit_call
            && !unwound_merge
            && !target_list_merge
            && !edge_merge
            && !returning_row_mutation
            && read.is_none()
        {
            return Err(expected(body.len(), "another write after the first").into());
        }
        let chain = Self {
            statement: statement.to_owned(),
            steps,
            read,
            read_keys,
        };
        // Each step skipped the unused-declaration check, since another step
        // may read a declaration; every one must name a parameter some step
        // reads.
        let schema = chain.parameter_schema();
        if declarations
            .iter()
            .any(|(name, _)| !schema.iter().any(|spec| spec.name == *name))
        {
            return Err(error(
                body.len(),
                GraphPatternTextErrorKind::UnusedParameterDeclaration,
            )
            .into());
        }
        Ok(chain)
    }

    #[must_use]
    pub fn statement(&self) -> &str {
        &self.statement
    }

    /// Every parameter of every step, once, in first-use order. A parameter
    /// keeps the type its first step gave it.
    #[must_use]
    pub fn parameter_schema(&self) -> Vec<GqlParameterSpec> {
        let mut schema: Vec<GqlParameterSpec> = Vec::new();
        for step in &self.steps {
            let specs = match step {
                ChainTextStep::Call(call) => {
                    for spec in call.parameter_schema() {
                        if !schema.iter().any(|known| known.name == spec.name) {
                            schema.push(spec);
                        }
                    }
                    continue;
                }
                ChainTextStep::Foreach(foreach) => {
                    for spec in foreach.parameter_schema() {
                        if !schema.iter().any(|known| known.name == spec.name) {
                            schema.push(spec);
                        }
                    }
                    continue;
                }
                ChainTextStep::Insert(step) => step.0.parameter_schema(),
                ChainTextStep::EdgeMerge(step) => step.0.parameter_schema(),
                ChainTextStep::EdgeMergeRows(step) => step.0.parameter_schema(),
                ChainTextStep::VertexMerge(merge) => merge.parameter_schema(),
                ChainTextStep::Mutation(step) => step.0.parameter_schema(),
            };
            for spec in specs {
                if !schema.iter().any(|known| known.name == spec.name) {
                    schema.push(spec.clone());
                }
            }
        }
        if let Some(read) = &self.read {
            for spec in read.parameter_schema() {
                if !schema.iter().any(|known| known.name == spec.name) {
                    schema.push(spec.clone());
                }
            }
        }
        schema
    }

    /// Replace exactly one leading list-parameter expansion with a typed
    /// external row relation. The native CSV adapter supplies one map cell per
    /// record; every later read stage and write keeps its compiled row schema.
    /// The parameter remains as an empty, admitted shape argument only: no
    /// source record is ever collected into that scalar container.
    pub(crate) fn bind_csv_row_source(
        &self,
        parameter: &str,
        context: &GqlParameters,
    ) -> Result<PreparedGraphWriteChain, GraphWriteChainTextError> {
        use crate::set_text::{ReadStageTemplate, ReadValueTemplate};
        let refused = || expected(0, "one leading UNWIND of the CSV row source");
        let schema = self
            .parameter_schema()
            .into_iter()
            .filter(|spec| !spec.is_statement_time())
            .collect::<Vec<_>>();
        if context.get(parameter).is_some()
            || !schema.iter().any(|spec| {
                spec.name == parameter
                    && spec.parameter_type == GqlParameterType::List
                    && spec.occurrences == 1
            })
        {
            return Err(refused().into());
        }
        // parameter_schema() keeps the first step's entry for a shared name.
        // Count actual native tokens too: a later clause must not observe the
        // empty shape argument in place of the caller's complete row source.
        let mut lexer = Lexer {
            text: &self.statement,
            at: 0,
            tokens: 0,
        };
        let mut occurrences = 0;
        loop {
            match script::next_script_token(&mut lexer)?.kind {
                TokenKind::Parameter(name) if name == parameter => {
                    occurrences += 1;
                    if occurrences > 1 {
                        return Err(refused().into());
                    }
                }
                TokenKind::End => break,
                _ => {}
            }
        }
        if occurrences != 1 {
            return Err(refused().into());
        }
        let mut template = self.clone();
        let input = match template.steps.first_mut() {
            Some(ChainTextStep::Foreach(foreach)) => &mut foreach.input.first,
            Some(ChainTextStep::Call(call)) => &mut call.input.first,
            Some(ChainTextStep::VertexMerge(merge)) => match &mut merge.input {
                crate::mutation_text::VertexMergeRowsTextInput::Relation(input) => &mut **input,
                _ => return Err(refused().into()),
            },
            Some(ChainTextStep::Insert(step)) => match &mut step.0.input {
                InsertTextInput::Relation { input, .. } => input,
                _ => return Err(refused().into()),
            },
            Some(ChainTextStep::EdgeMerge(step)) => match &mut step.0.input {
                crate::mutation_text::EdgeMergeTextInput::Row { input, .. } => &mut **input,
                _ => return Err(refused().into()),
            },
            Some(ChainTextStep::EdgeMergeRows(step)) => match &mut step.0.input {
                crate::mutation_text::EdgeMergeTextInput::Row { input, .. } => &mut **input,
                _ => return Err(refused().into()),
            },
            _ => return Err(refused().into()),
        };
        // A multipart unit prefix (including FOREACH) stores its first
        // UNWIND in the ordinary pipeline. Other write owners keep the same
        // source expansion in `leading`. Both are a unit followed by exactly
        // one external row-source expansion; never replace a graph-backed or
        // already projected input with caller rows.
        let stages = if input.leading.is_empty()
            && input.singleton
            && input.selection.is_none()
            && input.projection.is_none()
        {
            &mut input.pipeline
        } else {
            &mut input.leading
        };
        let Some(ReadStageTemplate::Unwind {
            name,
            value: ReadValueTemplate::Parameter { index, .. },
            ..
        }) = stages.first()
        else {
            return Err(refused().into());
        };
        if input.owned.is_some()
            || !input.parameters.get(*index).is_some_and(|spec| {
                spec.name == parameter
                    && spec.parameter_type == GqlParameterType::List
                    && spec.occurrences == 1
            })
        {
            return Err(refused().into());
        }
        stages[0] = ReadStageTemplate::InputRows { name: name.clone() };
        // Fixed arguments retain their ordinary typed binders in every step.
        // Only the external row source gets an empty structural placeholder.
        // Missing, unused or mistyped fixed values fail before any CSV read.
        let arguments = context
            .clone()
            .with_list(parameter, Vec::new())
            .map_err(|_| refused())?;
        template.bind_parameters(&arguments)
    }

    /// Bind each step with exactly the arguments it names. An argument no
    /// step names refuses, as for every native statement.
    pub fn bind_parameters(
        &self,
        arguments: &GqlParameters,
    ) -> Result<PreparedGraphWriteChain, GraphWriteChainTextError> {
        self.bind_parameters_with_input(arguments, None)
    }

    /// A scoped native body imports its checked outer row and loop member.
    /// Ordinary statements have no external input schema.
    pub(crate) fn bind_parameters_with_input(
        &self,
        arguments: &GqlParameters,
        mut previous: Option<Vec<GraphSetColumnType>>,
    ) -> Result<PreparedGraphWriteChain, GraphWriteChainTextError> {
        let mut named = std::collections::BTreeSet::new();
        // A step's own arguments, by its schema names: each was already
        // admitted into `arguments`, so the subset admits too.
        let mut own =
            |schema: &[GqlParameterSpec]| -> Result<GqlParameters, GraphPatternTextError> {
                for spec in schema {
                    named.insert(spec.name.clone());
                }
                Ok(arguments.subset_for(schema))
            };
        let mut steps = Vec::with_capacity(self.steps.len());
        for step in &self.steps {
            match step {
                ChainTextStep::Foreach(foreach) => {
                    let bound = foreach
                        .bind_parameters(&own(&foreach.parameter_schema())?, previous.as_deref())?;
                    previous = Some(bound.column_types().to_vec());
                    steps.push(GraphWriteChainStep::Foreach(Box::new(bound)));
                }
                ChainTextStep::Call(call) => {
                    let bound =
                        call.bind_parameters(&own(&call.parameter_schema())?, previous.as_deref())?;
                    previous = Some(match &bound {
                        GraphWriteChainStep::UnitCall(call) => call.column_types().to_vec(),
                        GraphWriteChainStep::ReturningCall(call) => call.column_types().to_vec(),
                        _ => unreachable!("a scoped call binds to its checked call kind"),
                    });
                    steps.push(bound);
                }
                _ => self.bind_non_foreach_step(step, &mut own, &mut previous, &mut steps)?,
            }
        }
        let read = self
            .read
            .as_ref()
            .map(|read| {
                Self::reads_previous_write_row(
                    read.first.owned.as_deref(),
                    &previous,
                    self.statement.len(),
                )?;
                read.bind_parameters(&own(read.parameter_schema())?)
                    .map_err(GraphWriteChainTextError::from)
            })
            .transpose()?;
        if arguments
            .parameter_types()
            .any(|(name, _)| !named.contains(name))
        {
            return Err(GraphInsertTextError::from(error(
                self.statement.len(),
                GraphPatternTextErrorKind::UnexpectedArguments,
            ))
            .into());
        }
        let chain = PreparedGraphWriteChain {
            steps,
            initial_rows: None,
            read,
            read_keys: self.read_keys.clone(),
        };
        if let Some(read) = chain.read_continuation()
            && !chain.accepts_read_continuation(read)
        {
            return Err(expected(
                self.statement.len(),
                "one complete write-row input to the read",
            )
            .into());
        }
        Ok(chain)
    }

    fn reads_previous_write_row(
        owned: Option<&(Vec<String>, Vec<GraphSetColumnType>)>,
        previous: &Option<Vec<GraphSetColumnType>>,
        at: usize,
    ) -> Result<(), GraphInsertTextError> {
        // The row a later step reads is exactly the previous step's output.
        match owned {
            Some((_, types)) if previous.as_ref() != Some(types) => {
                Err(expected(at, "the previous write's WITH row"))
            }
            _ => Ok(()),
        }
    }

    // Every write-family binder keeps its original typed path and error
    // order. Its large sibling temporaries must not stay on the thread stack
    // while the separate FOREACH branch descends into another bounded body.
    #[inline(never)]
    fn bind_non_foreach_step(
        &self,
        step: &ChainTextStep,
        own: &mut impl FnMut(&[GqlParameterSpec]) -> Result<GqlParameters, GraphPatternTextError>,
        previous: &mut Option<Vec<GraphSetColumnType>>,
        steps: &mut Vec<GraphWriteChainStep>,
    ) -> Result<(), GraphWriteChainTextError> {
        match step {
            ChainTextStep::Foreach(_) | ChainTextStep::Call(_) => {
                return Err(expected(self.statement.len(), "a non-scoped write binding").into());
            }
            ChainTextStep::VertexMerge(merge) => {
                let own = own(merge.parameter_schema())?;
                if let Some(input) = merge.owned_column_types()
                    && previous.as_deref() != Some(input)
                {
                    return Err(expected(merge.end, "the previous write's WITH row").into());
                }
                let bound = merge.bind_parameters(&own)?;
                // Its rows: the row's visible columns, then the vertex;
                // or the rows of its WITH head (or RETURN).
                *previous = match &bound {
                    GraphWriteChainStep::VertexMerge(rows) => {
                        let mut output = rows.input_column_types().to_vec();
                        output.truncate(merge.keep);
                        output.push(GraphSetColumnType::Vertex);
                        Some(output)
                    }
                    GraphWriteChainStep::VertexMergeQuery(query) => {
                        Some(query.column_types().to_vec())
                    }
                    _ => None,
                };
                steps.push(bound);
            }
            ChainTextStep::Insert(step) => {
                let (insertion, returning) = &**step;
                let values = insertion.checked_arguments(&own(insertion.parameter_schema())?)?;
                let owned = match &insertion.input {
                    InsertTextInput::Relation { input, .. } => input.owned.as_deref(),
                    InsertTextInput::Multipart { input, .. } => input.first.owned.as_deref(),
                    InsertTextInput::Match(_) | InsertTextInput::Unit { .. } => None,
                };
                Self::reads_previous_write_row(owned, previous, insertion.create_at)?;
                let selection = match &insertion.input {
                    InsertTextInput::Match(selection) => Some(selection.bind_values(&values)?),
                    InsertTextInput::Relation { .. }
                    | InsertTextInput::Multipart { .. }
                    | InsertTextInput::Unit { .. } => None,
                };
                let bound = insertion.instantiate(selection, Some(&values))?;
                steps.push(match returning {
                    Some(returning) => {
                        let query = returning.bind(bound, &values)?;
                        *previous = Some(query.column_types().to_vec());
                        GraphWriteChainStep::Query(Box::new(query))
                    }
                    None => {
                        *previous = None;
                        GraphWriteChainStep::Insert(bound)
                    }
                });
            }
            ChainTextStep::EdgeMerge(step) => {
                let (merge, returning) = &**step;
                let own = own(merge.parameter_schema())?;
                let owned = match &merge.input {
                    crate::mutation_text::EdgeMergeTextInput::Row { input, .. } => {
                        input.owned.as_deref()
                    }
                    crate::mutation_text::EdgeMergeTextInput::Multipart { input, .. } => {
                        input.first.owned.as_deref()
                    }
                    crate::mutation_text::EdgeMergeTextInput::Match(_) => None,
                };
                Self::reads_previous_write_row(owned, previous, merge.input.return_at())?;
                let values = merge
                    .input
                    .checked_arguments(&own)
                    .map_err(crate::GraphEdgeMergeTextError::from)?;
                let bound = merge.bind_values(&values)?;
                let upsert = merge.bind_row_upsert(&bound, &values)?;
                // A RETURN, or a WITH head another write reads.
                steps.push(match returning {
                    Some(returning) => {
                        let query = returning.bind(bound, &values)?;
                        *previous = Some(query.column_types().to_vec());
                        match upsert {
                            Some(upsert) => GraphWriteChainStep::EdgeUpsertQuery {
                                upsert: Box::new(upsert),
                                query: Box::new(query),
                            },
                            None => GraphWriteChainStep::EdgeMergeQuery(Box::new(query)),
                        }
                    }
                    None => {
                        *previous = None;
                        match upsert {
                            Some(upsert) => GraphWriteChainStep::EdgeUpsert(Box::new(upsert)),
                            None => GraphWriteChainStep::EdgeMerge(Box::new(bound)),
                        }
                    }
                });
            }
            ChainTextStep::EdgeMergeRows(step) => {
                let (merge, keep) = &**step;
                let own = own(merge.parameter_schema())?;
                let owned = match &merge.input {
                    crate::mutation_text::EdgeMergeTextInput::Row { input, .. } => {
                        input.owned.as_deref()
                    }
                    crate::mutation_text::EdgeMergeTextInput::Multipart { input, .. } => {
                        input.first.owned.as_deref()
                    }
                    crate::mutation_text::EdgeMergeTextInput::Match(_) => None,
                };
                Self::reads_previous_write_row(owned, previous, merge.input.return_at())?;
                let values = merge
                    .input
                    .checked_arguments(&own)
                    .map_err(crate::GraphEdgeMergeTextError::from)?;
                let bound = merge.bind_values(&values)?;
                let upsert = merge.bind_row_upsert(&bound, &values)?;
                // Its rows: the row's visible columns, then the edge. The
                // row is the previous write's, or a MATCH-led first step's
                // own read row, which no owned leaf carries.
                let mut output = bound.input_column_types();
                output.truncate(*keep);
                output.push(GraphSetColumnType::Edge);
                *previous = Some(output);
                steps.push(match upsert {
                    Some(upsert) => GraphWriteChainStep::EdgeUpsertRows {
                        upsert: Box::new(upsert),
                        keep: *keep,
                    },
                    None => GraphWriteChainStep::EdgeMergeRows {
                        merge: Box::new(bound),
                        keep: *keep,
                    },
                });
            }
            ChainTextStep::Mutation(step) => {
                let (mutation, returning) = &**step;
                let own = own(mutation.parameter_schema())?;
                if mutation.owned_column_types() != previous.as_deref() {
                    return Err(expected(mutation.at, "the previous write's WITH row").into());
                }
                steps.push(match returning {
                    Some(returning) => {
                        let query = mutation.bind_query(returning, &own)?;
                        *previous = Some(query.column_types().to_vec());
                        GraphWriteChainStep::MutationQuery(Box::new(query))
                    }
                    None => {
                        *previous = None;
                        GraphWriteChainStep::Mutation(Box::new(mutation.bind_parameters(&own)?))
                    }
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::PreparedGraphWriteChainText;

    #[test]
    fn post_write_call_can_be_a_carried_vertex_or_a_graph_procedure() {
        use crate::{GqlParameters, GraphSymbol, GraphSymbolKind, PreparedGraphInsertQueryText};
        use fgdb_delta_types::{PropertyKeyId, RelationId};

        let projection = "CREATE (n {p:7}) WITH n AS call RETURN call.p AS value";
        assert!(!PreparedGraphWriteChainText::is_chain(projection).unwrap());
        let query =
            PreparedGraphInsertQueryText::prepare(projection, RelationId(1), |kind, name: &str| {
                (kind == GraphSymbolKind::Property && name == "p")
                    .then_some(GraphSymbol::Property(PropertyKeyId(1)))
            })
            .unwrap()
            .bind_parameters(&GqlParameters::new())
            .unwrap();
        assert_eq!(query.columns(), &["value"]);
        assert!(
            PreparedGraphWriteChainText::is_chain(
                "CREATE (n) WITH n AS call CALL fnx.degree_centrality() YIELD vertex RETURN vertex"
            )
            .unwrap()
        );
    }

    #[test]
    fn leading_row_mutation_returns_prepare_and_bind_the_existing_query_step() {
        use crate::algebra::GraphValue;
        use crate::{
            GqlParameterType, GqlParameters, GraphSymbol, GraphSymbolKind, GraphWriteChainStep,
        };
        use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId};
        use fgdb_types::CanonicalScalar;

        let symbols = |kind, name: &str| match (kind, name) {
            (GraphSymbolKind::Label, "N") => Some(GraphSymbol::Label(LabelId(1))),
            (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(RelationId(1))),
            (GraphSymbolKind::Property, "id") => Some(GraphSymbol::Property(PropertyKeyId(1))),
            (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(PropertyKeyId(2))),
            _ => None,
        };
        let arguments = GqlParameters::new()
            .with_list(
                "rows",
                vec![
                    GraphValue::map(vec![(
                        "id".into(),
                        GraphValue::Scalar(CanonicalScalar::Int(1)),
                    )])
                    .unwrap(),
                ],
            )
            .unwrap();
        let empty = GqlParameters::new();
        for (text, parameter) in [
            (
                "UNWIND $rows AS row MATCH (n:N {id:row.id}) SET n.p=7 RETURN n.p AS value",
                true,
            ),
            (
                "UNWIND $rows AS row WITH row.id AS k MATCH (n:N {id:k}) \
                 SET n.p=7 RETURN n.p AS value",
                true,
            ),
            (
                "UNWIND [1,1] AS k WITH k MATCH (n:N {id:k}) SET n.p=7 RETURN n.p AS value",
                false,
            ),
            (
                "UNWIND [1] AS k MATCH (n:N {id:k}) REMOVE n.p RETURN n AS value",
                false,
            ),
            (
                "WITH 1 AS k MATCH (n:N {id:k}) DELETE n RETURN k AS value",
                false,
            ),
            (
                "UNWIND [1] AS k MATCH (n:N {id:k}) DETACH DELETE n RETURN k AS value",
                false,
            ),
            (
                "MATCH (a:N {id:1}) WITH a MATCH (a)-[:R]->(n) \
                 SET n.p=7 RETURN n.p AS value",
                false,
            ),
            (
                "CALL { RETURN 1 AS k } MATCH (n:N {id:k}) SET n.p=7 RETURN n.p AS value",
                false,
            ),
        ] {
            assert!(
                PreparedGraphWriteChainText::is_chain(text).unwrap(),
                "{text}"
            );
            let declarations = if parameter {
                &[("rows", GqlParameterType::List)][..]
            } else {
                &[][..]
            };
            let template = PreparedGraphWriteChainText::prepare_with_parameter_types(
                text,
                RelationId(1),
                declarations,
                symbols,
            )
            .unwrap_or_else(|error| panic!("{text}: {error:?}"));
            assert!(template.returns_rows(), "{text}");
            let bound = template
                .bind_parameters(if parameter { &arguments } else { &empty })
                .unwrap_or_else(|error| panic!("{text}: {error:?}"));
            assert!(
                matches!(bound.steps(), [GraphWriteChainStep::MutationQuery(_)]),
                "{text}: the native mutation query owns RETURN",
            );
            assert_eq!(bound.columns(), &["value"], "{text}");
            assert!(bound.read_continuation().is_none(), "{text}");
            if parameter {
                assert!(template.bind_parameters(&empty).is_err(), "{text}");
                assert!(
                    template
                        .bind_parameters(&GqlParameters::new().with_int64("rows", 1).unwrap())
                        .is_err(),
                    "{text}: a scalar cannot replace the row list",
                );
            }
        }
    }

    #[test]
    fn mutation_return_routing_preserves_lexical_boundaries_and_existing_families() {
        for text in [
            "MATCH (n:N) SET n.p=7 RETURN n.p",
            "MATCH (n:N) WITH n SET n.p=7 RETURN n.p",
            "UNWIND $rows AS row MATCH (n:N {id:row.id}) SET n.p=7",
            "/* café */ UNWIND $rows AS row MATCH (n:N {p:row.a}) \
             SET n.p=row.b REMOVE n:N",
            "UNWIND $rows AS row MATCH (n:N {id:row.id}) \
             REMOVE n.p REMOVE n.q",
            "UNWIND $rows AS row MATCH (n:N {id:row.id}) SET n.return=1",
            "UNWIND [1] AS k MATCH (n:N {id:k}) SET n.p='RETURN n'",
            "UNWIND [1] AS k MATCH (n:N {id:k}) SET n.p=7 /* RETURN n */",
            "UNWIND $rows AS row MATCH (n:N {id:row.id}) SET n.p=7; RETURN 1",
            "UNWIND $rows AS row MERGE (n:N {id:row.id}) ON CREATE SET n.p=7",
            "UNWIND $rows AS row MERGE (n:N {id:row.id}) ON MATCH SET n.p=7",
            "UNWIND $rows AS row MATCH (a:N {id:row.id}),(b:N {id:row.id}) \
             MERGE (a)-[r:R]->(b) ON CREATE SET r.p=7 ON MATCH SET r.p=r.p+1",
            "MATCH (n:N) DETACH DELETE n",
            "MATCH (n:N) SET n.p=2,n.p=3 RETURN n.p",
            "MATCH (n:N) SET n.p='SET n.p=3' RETURN n.p",
            "MATCH (n:N) SET n.p=2 /* SET n.p=3 */ RETURN n.p",
            "MATCH (n:N) SET n.p=2; SET n.p=3 RETURN n.p",
        ] {
            assert!(
                !PreparedGraphWriteChainText::is_chain(text).unwrap(),
                "{text}"
            );
        }
    }

    #[test]
    fn frozen_parameter_fields_do_not_capture_sequential_or_returning_chains() {
        for text in [
            "MATCH (n:N) SET n.p=n.p+1 SET n.p=n.p*10 RETURN n.p",
            "UNWIND $rows AS row MATCH (n:N {id:row.id}) \
             SET n.p=n.p+1 SET n.p=n.p*10",
            "UNWIND $rows AS row MATCH (n:N {id:row.id}) \
             SET n.p=row.p REMOVE n.q RETURN n.p",
            "UNWIND $rows AS row MATCH (n:N {id:row.id}) \
             SET n.p=row.p REMOVE n.q SET n.p=n.p+1",
            "UNWIND $rows AS row MATCH (n:N {id:row.id}) \
             SET n.p=row.p WITH n REMOVE n.q",
            "UNWIND $rows AS row MATCH (n:N {id:row.id}) \
             DELETE n REMOVE n.p",
        ] {
            assert!(
                PreparedGraphWriteChainText::is_chain(text).unwrap(),
                "{text}"
            );
        }
    }

    #[test]
    fn foreach_routing_uses_a_real_outer_clause_and_stops_at_statement_boundaries() {
        for text in [
            "FOREACH (x IN [1,2] | CREATE (:F {p:x}))",
            "WITH 1 AS value FOREACH (x IN [value] | CREATE (:F {p:x})) RETURN value",
            "MATCH (n) WITH collect(n) AS ns FOREACH (n IN ns | SET n.p=1)",
            "UNWIND $rows AS row FOREACH (x IN row.values | CREATE (:F {p:x}))",
            "CREATE (n) FOREACH (x IN [] | SET n.p=x) RETURN n",
            "MATCH (n) SET n.p=0 FOREACH (x IN [1] | SET n.p=x)",
            "MERGE (n:F {p:1}) FOREACH (x IN [2] | SET n.p=x)",
            "OPTIONAL MATCH (n) FOREACH (x IN [] | CREATE (:F)) RETURN n",
        ] {
            assert!(
                PreparedGraphWriteChainText::is_chain(text).unwrap(),
                "{text}"
            );
        }
        for text in [
            "CREATE (n {p:'FOREACH (x IN [1] | CREATE (:F))'})",
            "MATCH (n) RETURN n.foreach",
            "WITH 1 AS foreach RETURN foreach",
            "WITH 1 AS `FOREACH` RETURN `FOREACH`",
            "CREATE (n) /* FOREACH (x IN [1] | CREATE (:F)) */",
            "MATCH (n) RETURN n; FOREACH (x IN [1] | CREATE (:F))",
        ] {
            assert!(
                !PreparedGraphWriteChainText::is_chain(text).unwrap(),
                "{text}"
            );
        }
    }

    #[test]
    fn a_chain_is_a_create_then_with_then_another_create_at_top_level() {
        for text in [
            "CREATE (a) WITH a CREATE (b)",
            "CREATE (a) WITH a WITH * CREATE (b) CREATE (a)<-[:T]-(b)",
            "MATCH (n) WITH n AS a CREATE (a)-[:T]->() WITH a AS x CREATE (x)-[:T]->() RETURN x",
            "CREATE (a) WITH a UNWIND [0] AS i CREATE (b)",
            "create (a) with a create (b);",
            // A relationship MERGE after a CREATE, with or without WITH.
            "CREATE (a), (b) MERGE (a)-[:X]->(b) RETURN count(a)",
            "CREATE (a), (b) WITH a, b MERGE (a)<-[r:X]-(b)",
            // A vertex MERGE after a CREATE, or first and then another write
            // (TCK Merge5 [9], Create3 [11], [13], Merge1 [7]).
            "CREATE (a) MERGE (b:X)",
            "CREATE (:X) CREATE (:X) MERGE (:X)",
            "CREATE (a) WITH a MERGE () CREATE (b) CREATE (a)<-[:T]-(b)",
            "MERGE (a:A) MERGE (b:B) MERGE (a)-[:FOO]->(b)",
            "MERGE (t:T {id: 42}) CREATE (f:R) CREATE (t)-[:REL]->(f)",
            // A vertex MERGE over a leading UNWIND of a non-parameter source
            // (TCK Merge9 [1], [2]).
            "UNWIND [1] AS x MERGE (n {id: x})",
            "UNWIND [1, 2, 3, 4] AS int MERGE (n {id: int}) RETURN count(*)",
            "UNWIND ['a', 'b'] AS actor MERGE (m:Movie {name: 'M'}) MERGE (p:Person {name: actor}) \
             MERGE (p)-[:ACTED_IN]->(m)",
            // A vertex MERGE over a leading MATCH, directly or after its
            // read stages (TCK Merge1 [9], [11]).
            "MATCH (a) MERGE (b) RETURN b",
            "MATCH (person:Person) MERGE (city:City {name: person.bornIn})",
            "MATCH (foo) WITH foo.x AS x, foo.y AS y MERGE (:N {x: x, y: y}) RETURN x, y",
            "MATCH (a) UNWIND [1, 2] AS i MERGE (b {i: i})",
            // ON/SET clauses on a MERGE step (TCK Merge4 [1], [2]), and on a
            // first MERGE another write follows.
            "MATCH () MERGE (a:L) ON MATCH SET a:M1 ON CREATE SET a:M2",
            "MATCH (person:Person) MERGE (city:City) ON MATCH SET city.name = person.bornIn \
             ON CREATE SET city.name = person.bornIn RETURN person.bornIn",
            "MERGE (a:A) ON CREATE SET a.p = 1 MERGE (b:B)",
            "MERGE (a:A) SET a.p = 1 CREATE (a)-[:R]->(b)",
            // A relationship MERGE over a leading MATCH another write follows
            // (TCK Merge5 [18]).
            "MATCH (a), (b) MERGE (a)-[:X]->(b) MERGE (c)",
            "MATCH (n) MATCH (m) WITH n AS a, m AS b MERGE (a)-[:T]->(b) WITH a AS x, b AS y \
             MERGE (a) MERGE (b) MERGE (a)-[:T]->(b) RETURN x.id AS x, y.id AS y",
            // A relationship MERGE over a leading MATCH whose ON/SET clauses
            // write a carried vertex, read one, or follow an anonymous
            // relationship: the unique upsert writes only its named
            // relationship (TCK Merge6 [1], Merge7 [1], fgdb-at06q).
            "MATCH (a:A), (b:B) MERGE (a)-[:KNOWS]->(b) ON CREATE SET b.created = 1",
            "MATCH (a:A), (b:B) MERGE (a)<-[:KNOWS]-(b) ON MATCH SET b.created = 1",
            "MATCH (a), (b) MERGE (a)-[r:R]->(b) ON CREATE SET b.p = 1",
            "MATCH (a), (b) MERGE (a)-[r:R]->(b) ON MATCH SET r.p = a.p",
            "MATCH (a), (b) WITH a, b MERGE (a)-[r:R {k: 1}]->(b) SET r.p = 1, b.q = 2",
            "MATCH (a), (b) MERGE (a)-[r:R]->(b) ON CREATE SET r += {p: a.p} RETURN r",
            // A vertex MERGE after source-free WITH stages (TCK Merge1 [8],
            // Merge9 [4]).
            "WITH 42 AS var MERGE (c:N {var: var})",
            "UNWIND [42] AS props WITH props WHERE props > 32 WITH DISTINCT props AS p \
             MERGE (a:A {num: p}) RETURN a.num AS prop",
            // Chained writes over a parameter UNWIND (fgdb-0s2pq).
            "UNWIND $pairs AS row MERGE (a:N {id: row.a}) MERGE (b:N {id: row.b}) \
             MERGE (a)-[:S]->(b)",
            "UNWIND $rows AS row MERGE (n:N {id: row.id}) CREATE (n)-[:R]->(:M)",
            // A RETURN after one vertex MERGE over a parameter UNWIND, with
            // or without its ON/SET clauses: the batch writer has no RETURN.
            "UNWIND $rows AS row MERGE (n:N {id: row.id}) RETURN count(*) AS c",
            "UNWIND $rows AS row MERGE (n:N {id: row.id}) ON CREATE SET n.name = row.name \
             RETURN n.id AS id, n.name AS name",
            "UNWIND $rows AS row MERGE (n:N {id: row.id}) SET n.name = row.name RETURN n",
            // A mutation over a leading row relation must retain its RETURN;
            // the nonreturning parameter batch owner cannot consume it.
            "UNWIND $rows AS row MATCH (n:N {id:row.id}) SET n.p=7 RETURN n.p",
            "UNWIND $rows AS row WITH row.id AS k MATCH (n:N {id:k}) SET n.p=7 RETURN n.p",
            "UNWIND [1,1] AS k WITH k MATCH (n:N {id:k}) SET n.p=7 RETURN n.p",
            "UNWIND [1] AS k MATCH (n:N {id:k}) REMOVE n.p RETURN n",
            "WITH 1 AS k MATCH (n:N {id:k}) DELETE n RETURN k",
            "UNWIND $rows AS row MERGE (n:N {id: row.id}) ON CREATE SET n = row",
            "UNWIND $rows AS row MERGE (n:N {id: row.id}) ON MATCH SET n += row",
            // A vertex MERGE after a WITH stage over a parameter UNWIND, RETURN
            // or not: the batch writer declines the stage (fgdb-2npty).
            "UNWIND $rows AS row WITH row, toInteger(row.s) AS k MERGE (n:N {id: k})",
            "UNWIND $rows AS row WITH row MERGE (n:N {id: row.id}) SET n.name = row.name",
            // A vertex MERGE over the bindings of a MATCH after the UNWIND
            // (TCK Unwind1 [6]), over a parameter or a literal list.
            "UNWIND $events AS event MATCH (y:Year {year: event.year}) \
             MERGE (e:Event {id: event.id}) MERGE (y)<-[:IN]-(e) RETURN e.id AS x ORDER BY x",
            "UNWIND $events AS event MATCH (y:Year {year: event.year}) MERGE (e:Event {id: event.id})",
            "UNWIND [1, 2] AS v MATCH (y:Year {year: v}) MERGE (e:Event {id: v})",
            // A relationship MERGE between the vertices of a MATCH after a
            // literal UNWIND, and one over `UNWIND $pairs` that returns rows:
            // the batch writer has no RETURN, and refused it at RETURN
            // (fgdb-at06q).
            "UNWIND [1, 2] AS i MATCH (n {id: i}), (y {id: 9}) MERGE (n)-[:R]->(y)",
            "UNWIND [1, 2] AS x MATCH (a:A), (b:B) MERGE (a)-[r:R {k: x}]->(b) RETURN r.k",
            "UNWIND $pairs AS row MATCH (a {id: row.a}), (b {id: row.b}) MERGE (a)-[:R]->(b) \
             RETURN count(*) AS c",
            // ON/SET after a map that reads the MATCH row: only the chain's
            // row MERGE computes the value per row (fgdb-at06q).
            "MATCH (a), (b) MERGE (a)-[r:R {k: a.p}]->(b) ON CREATE SET r.q = 1",
            // A copied property map, replaced or merged, is evaluated per row
            // (TCK Merge6 [6], Merge7 [4]).
            "MATCH (a), (b) MERGE (a)-[r:R]->(b) ON CREATE SET r = a",
            "MATCH (a), (b) MERGE (a)-[r:R]->(b) ON MATCH SET r += properties(b)",
            // A SET, REMOVE or DELETE after a CREATE writes its rows.
            "CREATE (n) SET n.p = 1",
            "CREATE (n:P {p: 1}) SET n.p = n.p + 1 RETURN n.p",
            "UNWIND [1, 2] AS i CREATE (n) SET n.i = i",
            "MATCH (a) CREATE (b) SET b.k = a.k RETURN b.k",
            "CREATE (n) WITH n SET n.p = 1 RETURN n",
            "CREATE (n {p: 1}) REMOVE n.p",
            "MATCH () CREATE (n) DELETE n",
            "CREATE (n) DETACH DELETE n",
            // A write after a SET, REMOVE or DELETE reads its post-write rows
            // (TCK Match5 [26], Merge1 [14], Merge5 [21]).
            "MATCH (a)-[r:OLD]->(b) DELETE r CREATE (a)-[:NEW]->(b)",
            "MATCH (a)-[r:OLD]->(b) WITH a, b, r DELETE r CREATE (a)-[:NEW]->(b)",
            "MATCH (n:A) SET n.x = 1 WITH n CREATE (n)-[:T]->(:C)",
            "MATCH (n) REMOVE n.x MERGE (m:M)",
            "MATCH (a:A) DELETE a MERGE (a2:A) RETURN a2.num",
            "MATCH (a)-[t:T]->(b) DELETE t MERGE (a)-[t2:T {name: 'rel3'}]->(b) RETURN t2.name",
            "CREATE (n) SET n.p = 1 CREATE (m)",
        ] {
            assert!(
                PreparedGraphWriteChainText::is_chain(text).unwrap(),
                "{text}"
            );
        }
        for text in [
            "CREATE (a) WITH a RETURN a",
            "CREATE (a) CREATE (b)",
            "MATCH (n) WITH n AS a CREATE (a)-[:T]->()",
            "MATCH (create) WITH create CREATE (b)",
            "MATCH (n) WHERE n.name STARTS WITH 'x' CREATE (m) RETURN m",
            "CREATE (n {p: 'WITH CREATE (x)'}) WITH n RETURN n",
            "CREATE (a); MATCH (n) WITH n CREATE (b)",
            "MATCH (a) SET a.p = 1; MATCH (b) CREATE (c)",
            "RETURN 1",
            // A lone relationship MERGE with already bound endpoints and a
            // lone first vertex MERGE keep their established families.
            "MATCH (a), (b) MERGE (a)-[:X]->(b) RETURN a",
            "OPTIONAL MATCH (a) MERGE (b)",
            // ON/SET clauses that write and read only the named relationship
            // stay with the unique upsert; reads in a RETURN do not count.
            "MATCH (a), (b) MERGE (a)-[r:R]->(b) ON CREATE SET r.p = 1 ON MATCH SET r.p = r.p + 1",
            "MATCH (a), (b) MERGE (a)-[r:R]->(b) SET r += {p: 1, q: 'a.b'} RETURN a.p, r.p",
            "MATCH (a), (b) MERGE (a)-[r:R]->(b) ON CREATE SET r.p = $x.p",
            // An UNWIND of a parameter before one MERGE is the batch writer's,
            // its ON/SET clauses and a relationship MERGE after MATCH included,
            // unless a RETURN follows.
            "UNWIND $rows AS row MERGE (n:Entity {id: row.id})",
            "UNWIND $rows AS row MERGE (n:Entity {id: row.id}) SET n.name = row.name",
            "UNWIND $rows AS row MERGE (n:Entity {id: row.id}) SET n += {name: row.name}",
            "UNWIND $rows AS row MERGE (n:Entity {id: row.id}) SET n.name = 'SET n = row'",
            "UNWIND $pairs AS row MATCH (a {id: row.a}), (b {id: row.b}) MERGE (a)-[:R]->(b)",
            // It binds each row itself, so actions reading `row.k` stay its own;
            // only a whole-map replacement of the relationship is the chain's.
            "UNWIND $pairs AS row MATCH (a {id: row.a}), (b {id: row.b}) MERGE (a)-[r:R]->(b) \
             ON CREATE SET r.w = 0 SET r.w = r.w + row.d",
            "UNWIND $rows AS row MERGE (n:Entity {p: 'RETURN'})",
            "MERGE (a:A) ON CREATE SET a.p = 1",
            "MERGE (a:A) ON CREATE SET a.p = 1 ON MATCH SET a.q = 2 RETURN a",
            "MERGE (n:L) SET n.p = 1",
            "MERGE (n:L) RETURN n",
            // A SET without a CREATE before it is the mutation's own.
            "MATCH (n) SET n.p = 1",
            "MATCH (n) SET n.p = 1 RETURN n",
            "MATCH (n) SET n.p = 1 WITH n RETURN n.p",
            "MATCH (n) WITH n SET n.p = 1 RETURN n",
            "UNWIND $rows AS row MATCH (n:N {id:row.id}) SET n.return=1",
            "UNWIND [1] AS k MATCH (n:N {id:k}) SET n.p='RETURN n'",
            "UNWIND $rows AS row MATCH (n:N {id:row.id}) SET n.p=7; RETURN 1",
            "MATCH (n {p: 'CREATE (x)'}) DELETE n",
        ] {
            assert!(
                !PreparedGraphWriteChainText::is_chain(text).unwrap(),
                "{text}"
            );
        }
    }

    #[test]
    fn whole_pattern_relationship_merges_use_native_chain_rows() {
        for text in [
            "MERGE (a)-[:R]->(b)",
            "MERGE (a)-[:R]->(b) MERGE (c)",
            "MERGE ()-[:R]->()",
            "MERGE (a:Visible {p:1})<-[r:R {p:2}]-(b:Visible {p:3}) RETURN a,b,r",
            "MERGE route=(a:Visible {p:1})-[r:R]-(a) RETURN route",
            "MATCH (a) MERGE (a)-[:R]->(b)",
            "MATCH (b) MERGE (a)<-[:R]-(b)",
            "MATCH (a) MERGE (a)-[:R]->()",
            "MATCH (a {b:1}) MERGE (a)-[:R]->(b)",
            "MATCH (a) WHERE coalesce(b,1)=1 MERGE (a)-[:R]->(b)",
            "MATCH (a) MERGE route=(a)-[r:R {p:[1,(2+3)]}]->(b:Visible {p:2})",
            "UNWIND [1] AS x MERGE (a {p:x})-[:R]->(b)",
            "UNWIND $rows AS row MERGE (a {p:row.a})-[:R]->(b {p:row.b})",
            "UNWIND $rows AS row MATCH (a {p:row.a}) MERGE (a)-[:R]->(b {p:row.b})",
            "UNWIND $rows AS row MATCH route=(a)-[:R]->(b) MERGE (b)-[:R]->(c)",
            "MATCH (a), (b) WITH a,b MERGE (a)-[:R]->(b)",
            "MATCH (a), (b) WITH a MERGE (a)-[:R]->(b)",
            "MATCH (a) WITH a AS b MERGE (a)-[:R]->(b)",
            "WITH 1 AS value MERGE (a {p:value})-[:R]->(b)",
        ] {
            assert!(
                PreparedGraphWriteChainText::is_chain(text).unwrap(),
                "{text}"
            );
        }
        for text in [
            "MATCH (a), (b) MERGE (a)-[:R]->(b)",
            "MATCH (a) MATCH (b) MERGE (a)-[r:R]->(b) ON CREATE SET r.p=1",
            "MATCH route=(a)-[edge:R]->(b) MERGE (a)-[:R]->(b)",
            "MATCH (a) MERGE (a)-[:R]->(a)",
            "MATCH (a),(b) WHERE a.p STARTS WITH 'WITH' MERGE (a)-[:R]->(b)",
            "MATCH (a {p:'MERGE (new)-[:R]->()'}),(b) MERGE (a)-[:R]->(b)",
            "UNWIND $pairs AS row MATCH (a {p:row.a}),(b {p:row.b}) MERGE (a)-[:R]->(b)",
            "UNWIND $left AS a UNWIND $right AS b MERGE (a)-[:R]->(b)",
            "MATCH (a),(b) MERGE (a)-[:R]->(b); MERGE (new)-[:R]->()",
            "MATCH (a) RETURN a; MERGE (new)-[:R]->()",
        ] {
            assert!(
                !PreparedGraphWriteChainText::is_chain(text).unwrap(),
                "{text}"
            );
        }
    }
}
