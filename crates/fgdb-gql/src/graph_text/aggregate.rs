//! Aggregate RETURN with implicit or explicit grouping over the shared parser.
//! No source rewriting, second lexer or catalog re-resolution. Ordinary inputs
//! keep streaming; computed input uses the existing bounded projection path.
//! Group pagination is never pushed into the matching child.

pub(super) mod having;
mod order;

use super::boolean::{append_number, comparison_tag};
use super::*;
use crate::algebra::GraphValueOrder;
use crate::set_text::{ReadProjectionTemplate, ReadValueTemplate};
use crate::{
    GraphAggregate, GraphAggregateColumn, GraphAggregateFilter, GraphAggregateFunction,
    GraphAggregateOrder, GraphAggregateTest, GraphNullPlacement, MAX_AGGREGATE_FILTERS,
    PreparedGraphAggregate,
};

/// Position of a textual RETURN item in the public aggregate result. Hidden
/// grouping keys have no slot; clause indices use the separate evaluation schema.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphAggregateTextSlot {
    GroupKey(usize),
    Aggregate(usize),
}

fn column_path(syntax: &Syntax<'_>, variable: Name<'_>) -> Option<GraphPathFunction> {
    syntax.bare_path_function(variable.text)
}

#[derive(Clone)]
struct Summary {
    function: GraphAggregateFunction,
    column: Option<usize>,
    alias: String,
}

// Parse-time ORDER BY addresses either the original evaluation schema or a
// computed RETURN slot. Execution receives only one validated ordering owner.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ResultOrderColumn {
    Evaluation(GraphAggregateColumn),
    Projected(usize),
    Computed(usize),
}

#[derive(Clone)]
enum HavingTest {
    Integer {
        comparison: IntegerComparison,
        value: Number,
    },
    IsNull,
    IsNotNull,
}
#[derive(Clone)]
struct Having {
    column: GraphAggregateColumn,
    test: HavingTest,
}
impl Summary {
    fn declaration(&self) -> GraphAggregate<'_> {
        match (self.function, self.column) {
            (GraphAggregateFunction::CountRows, None) => GraphAggregate::count_rows(&self.alias),
            (GraphAggregateFunction::Count, Some(at)) => GraphAggregate::count(&self.alias, at),
            (GraphAggregateFunction::CountDistinct, Some(at)) => {
                GraphAggregate::count_distinct(&self.alias, at)
            }
            (GraphAggregateFunction::SumInt, Some(at)) => GraphAggregate::sum_int(&self.alias, at),
            (GraphAggregateFunction::SumIntDistinct, Some(at)) => {
                GraphAggregate::sum_int_distinct(&self.alias, at)
            }
            (GraphAggregateFunction::AverageInt, Some(at)) => {
                GraphAggregate::average_int(&self.alias, at)
            }
            (GraphAggregateFunction::AverageIntDistinct, Some(at)) => {
                GraphAggregate::average_int_distinct(&self.alias, at)
            }
            (GraphAggregateFunction::Min, Some(at)) => GraphAggregate::min(&self.alias, at),
            (GraphAggregateFunction::Max, Some(at)) => GraphAggregate::max(&self.alias, at),
            (GraphAggregateFunction::Collect, Some(at)) => GraphAggregate::collect(&self.alias, at),
            (GraphAggregateFunction::CollectDistinct, Some(at)) => {
                GraphAggregate::collect_distinct(&self.alias, at)
            }
            _ => unreachable!("private aggregate parser pairs functions and arguments"),
        }
    }
}

/// Parse-once grouped text definition. Binding returns the existing aggregate
/// with one shared governed source at execution time. Without GROUP BY, each
/// distinct nonaggregate RETURN expression is a grouping key, in first-use
/// order. An explicit GROUP BY remains authoritative: row-dependent nonaggregate
/// RETURN expressions must occur in it, but its keys may be omitted from RETURN.
/// GROUP BY () declares a global aggregate; row-independent returned values
/// are then evaluated after grouping, including for an empty input.
/// Projected aliases resolve to the original expression, not a new key.
/// Operands occurring only inside aggregate output expressions never create
/// implicit grouping keys. The bounded profile still requires an aggregate
/// somewhere in RETURN, HAVING or ORDER BY, not a grouping-only statement,
/// and ORDER BY never groups by itself: an aggregate only there needs GROUP
/// BY, HAVING or a RETURN aggregate.
/// SUM/SUM_INT and AVG/AVG_INT accept integer/null arguments; argument DISTINCT
/// follows expression evaluation. AVG returns an exact reduced fraction.
///
/// Arguments and grouping keys support the same literals, typed parameters,
/// checked i64 arithmetic, ABS, NULLIF and COALESCE as computed read projections.
/// An unaliased RETURN item is named by its source text, as in openCypher
/// (`n.p`, `count(*)`, `n.p + 1`). Repeated expressions share
/// a projection slot; repeated aggregate calls share their existing summary.
/// Plain column inputs retain the ordinary streaming path and transcript.
/// Computed inputs use bounded materialization, not spill or numeric coercion.
///
/// HAVING and ORDER BY may compute aggregates omitted from RETURN. Hidden keys
/// and summaries retain all reads, errors and resource costs. ALL preserves
/// distinct groups with equal visible cells; DISTINCT removes duplicate visible
/// rows after filtering/ranking and before pagination, never from child matches.
/// ORDER BY expressions read grouping keys, aggregate calls and computed
/// RETURN aliases without changing the visible tuple or its exact cell types.
#[derive(Clone)]
pub struct PreparedGraphAggregateText {
    child: PreparedGraphText,
    input_projection: Option<Vec<ReadProjectionTemplate>>,
    output_projection: Option<Vec<ReadProjectionTemplate>>,
    keys: Vec<usize>,
    output_keys: Vec<usize>,
    summaries: Vec<Summary>,
    output_aggregates: usize,
    output_distinct: bool,
    names: Vec<String>,
    slots: Vec<GraphAggregateTextSlot>,
    offset: ReadPageNumber,
    count: Option<ReadPageNumber>,
    having: Vec<Having>,
    having_expression: Option<having::HavingTemplate>,
    ordering: Vec<GraphAggregateOrder>,
    projected_ordering: Vec<GraphValueOrder>,
    computed_ordering: Vec<ReadValueTemplate>,
}
impl core::fmt::Debug for PreparedGraphAggregateText {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedGraphAggregateText")
            .field("columns", &self.names.len())
            .field("parameters", &self.child.parameters.len())
            .field("definition", &"[REDACTED]")
            .finish()
    }
}

/// The complete unresolved grouping contract. Generated aliases and catalog
/// binding are deliberately later: an inferred parameter discovered in a
/// result clause must rebuild the earlier input expressions first.
struct ParsedAggregate<'a> {
    parser: Parser<'a>,
    computed: ComputedInputs<'a>,
    returned: Vec<ReturnItem<'a>>,
    groups: Vec<Expression<'a>>,
    hidden: Vec<HiddenSummary<'a>>,
    output_columns: Vec<usize>,
    distinct: bool,
    has_output_projection: bool,
    having: Vec<Having>,
    having_expression: Option<having::HavingTemplate>,
    ordering: Vec<GraphAggregateOrder>,
    projected_ordering: Vec<GraphValueOrder>,
    computed_ordering: Vec<ReadValueTemplate>,
}

impl PreparedGraphAggregateText {
    /// Validate the complete bounded grammar and grouping before calling the
    /// host resolver. Numeric operands register with the original parser's
    /// parameter table, including arguments used only in output pagination.
    pub fn prepare(
        statement: &str,
        resolve: impl FnMut(GraphSymbolKind, &str) -> Option<GraphSymbol>,
    ) -> Result<Self, GraphPatternTextError> {
        Self::prepare_with_parameter_types(statement, &[], resolve)
    }

    /// One parameter table spans MATCH, computed grouping/arguments, HAVING
    /// and pagination. Every explicit occurrence is registered once, even when
    /// repeated scalar programs or hidden aggregate calls share storage.
    pub fn prepare_with_parameter_types(
        statement: &str,
        declarations: &[(&str, GqlParameterType)],
        resolve: impl FnMut(GraphSymbolKind, &str) -> Option<GraphSymbol>,
    ) -> Result<Self, GraphPatternTextError> {
        Self::prepare_with_parameter_types_and_resolver(statement, declarations, resolve)
    }

    /// As [`Self::prepare_with_parameter_types`] with a host resolver: one
    /// with a reverse catalog names `type(r)` and `labels(n)` keys whose
    /// symbols the statement text never spells.
    pub fn prepare_with_parameter_types_and_resolver(
        statement: &str,
        declarations: &[(&str, GqlParameterType)],
        mut resolve: impl GraphSymbolResolver,
    ) -> Result<Self, GraphPatternTextError> {
        // Generated names live until from_syntax has made the child owned.
        // They are private metadata, never inserted into statement text or
        // the namespace used to resolve HAVING/ORDER BY aliases.
        let mut hidden_aliases: Vec<String> = Vec::new();
        let mut key_aliases: Vec<(String, usize)> = Vec::new();
        let mut source_aliases: Vec<String> = Vec::new();
        let zones = resolve.time_zones();
        let ParsedAggregate {
            mut parser,
            mut computed,
            returned,
            groups,
            hidden,
            output_columns,
            distinct,
            has_output_projection,
            having,
            having_expression,
            ordering,
            projected_ordering,
            computed_ordering,
        } = Parser::infer_parameter_aliases(
            statement,
            declarations,
            |mut parser| -> Result<_, GraphPatternTextError> {
                let mut computed = ComputedInputs::default();
                let mut output_leaves = Vec::new();
                parser.zones = zones.clone();
                parser.parse_head()?;
                let distinct = parser.take_word("DISTINCT")?;
                if !distinct {
                    parser.take_all_quantifier()?;
                }
                let mut returned = Vec::new();
                loop {
                    parser.capacity(
                        returned.len(),
                        MAX_PATTERN_VERTICES,
                        crate::algebra::PatternLimitDimension::Columns,
                    )?;
                    let item = parser.aggregate_item(&mut computed, &mut output_leaves)?;
                    if returned
                        .iter()
                        .any(|previous: &ReturnItem<'_>| previous.alias.text == item.alias.text)
                    {
                        return Err(error(
                            item.alias.at,
                            GraphPatternTextErrorKind::Build(
                                PatternBuildError::DuplicateProjection,
                            ),
                        ));
                    }
                    if item.function.is_none() {
                        let value = item.output.as_ref().or_else(|| {
                            item.expression
                                .and_then(|expression| expression.computed)
                                .map(|index| &computed.operands[index])
                        });
                        if let Some(value) = value {
                            parser.record_parameter_alias(item.alias, value, &[]);
                        }
                    }
                    returned.push(item);
                    if !parser.take(b',')? {
                        break;
                    }
                }
                let mut groups = Vec::new();
                let explicit_groups = parser.take_word("GROUP")?;
                if explicit_groups {
                    parser.word("BY")?;
                    let empty_grouping = matches!(parser.current.kind, TokenKind::Punct(b'('))
                        && matches!(parser.lexer.clone().next()?.kind, TokenKind::Punct(b')'));
                    if empty_grouping {
                        parser.advance()?;
                        parser.advance()?;
                    }
                    loop {
                        if empty_grouping {
                            break;
                        }
                        parser.capacity(
                            groups.len(),
                            MAX_PATTERN_VERTICES,
                            crate::algebra::PatternLimitDimension::Columns,
                        )?;
                        let expression = if let TokenKind::Word(word) = parser.current.kind
                            && !matches!(
                                parser.lexer.clone().next()?.kind,
                                TokenKind::Punct(b'.' | b'(')
                            )
                            && let Some(item) = returned.iter().find(|item| {
                                item.alias.text == word
                                    && item.function.is_none()
                                    && item.output.is_none()
                            }) {
                            let expression =
                                item.expression.expect("nonaggregate RETURN expression");
                            parser.advance()?;
                            expression
                        } else {
                            parser.aggregate_expression(&mut computed)?
                        };
                        if groups
                            .iter()
                            .any(|previous: &Expression<'_>| previous.same(expression))
                        {
                            return Err(error(
                                expression.variable.at,
                                GraphPatternTextErrorKind::Expected("unique GROUP BY expression"),
                            ));
                        }
                        groups.push(expression);
                        if !parser.take(b',')? {
                            break;
                        }
                    }
                } else {
                    // Reuse parsed expressions, not source text or individual property
                    // leaves. Inference must not register parameter occurrences twice.
                    // RETURN admission bounds this set. Repeated expressions under
                    // different aliases retain distinct output slots but share one key.
                    for item in &returned {
                        if item.function.is_none() && item.output.is_none() {
                            let expression =
                                item.expression.expect("nonaggregate RETURN expression");
                            if !groups.iter().any(|group| group.same(expression)) {
                                groups.push(expression);
                            }
                        }
                    }
                }
                if explicit_groups {
                    // Explicit keys decide the groups. Independent values that were
                    // not themselves named as keys belong to the post-group output.
                    // Reuse the parsed program so parameter occurrences and catalog
                    // reads are not registered twice. Implicit grouping deliberately
                    // retains these expressions as keys, even on an empty input.
                    for item in &mut returned {
                        if item.function.is_none()
                            && let Some(expression) = item.expression
                            && !groups.iter().any(|group| group.same(expression))
                            && let Some(index) = expression.computed
                            && computed.operands[index].row_independent()
                        {
                            item.expression = None;
                            item.output = Some(computed.operands[index].clone());
                        }
                    }
                }
                for item in &returned {
                    if item.function.is_none()
                        && item.output.is_none()
                        && !groups
                            .iter()
                            .any(|group| group.same(item.expression.expect("key expression")))
                    {
                        return Err(error(
                            item.alias.at,
                            GraphPatternTextErrorKind::Expected(
                                "nonaggregate RETURN expression in GROUP BY",
                            ),
                        ));
                    }
                }
                // Hidden grouping keys consume real evaluation columns. Bound their
                // combined width with returned summaries before any catalog access.
                for (at, _) in returned
                    .iter()
                    .filter(|item| item.function.is_some())
                    .enumerate()
                {
                    parser.capacity(
                        groups.len() + at,
                        MAX_PATTERN_VERTICES,
                        crate::algebra::PatternLimitDimension::Columns,
                    )?;
                }
                let mut hidden = Vec::new();
                let mut has_output_projection = returned.iter().any(|item| item.output.is_some());
                let visible = returned
                    .iter()
                    .filter(|item| item.function.is_some())
                    .count();
                let mut output_columns = Vec::new();
                for leaf in &output_leaves {
                    let column = match leaf {
                        OutputLeaf::Aggregate(leaf) => {
                            let index = if let Some(index) = returned
                                .iter()
                                .filter(|item| item.function.is_some())
                                .position(|item| {
                                    item.function == Some(leaf.function)
                                        && same_expression(item.expression, leaf.expression)
                                }) {
                                index
                            } else if let Some(index) =
                                hidden.iter().position(|item: &HiddenSummary<'_>| {
                                    item.function == leaf.function
                                        && same_expression(item.expression, leaf.expression)
                                })
                            {
                                visible + index
                            } else {
                                parser.capacity(
                                    groups.len() + visible + hidden.len(),
                                    MAX_PATTERN_VERTICES,
                                    crate::algebra::PatternLimitDimension::Columns,
                                )?;
                                let index = visible + hidden.len();
                                hidden.push(HiddenSummary {
                                    expression: leaf.expression,
                                    function: leaf.function,
                                    at: leaf.at,
                                });
                                index
                            };
                            groups.len() + index
                        }
                        OutputLeaf::Group(expression) => groups
                            .iter()
                            .position(|group| group.same(*expression))
                            .ok_or_else(|| {
                                error(
                                    expression.variable.at,
                                    GraphPatternTextErrorKind::Expected(
                                        "nonaggregate RETURN expression in GROUP BY",
                                    ),
                                )
                            })?,
                    };
                    output_columns.push(column);
                }
                let (having, having_expression) = having::parse(
                    &mut parser,
                    &returned,
                    &groups,
                    &output_columns,
                    &mut hidden,
                    &mut computed,
                )?;
                // ORDER BY sorts the rows RETURN produces and never changes them. An
                // aggregate there needs a statement already grouped by GROUP BY, a
                // RETURN aggregate or HAVING; otherwise it would silently turn one
                // row per match into one row per key (openCypher InvalidAggregation).
                let grouped = explicit_groups
                    || visible > 0
                    || !hidden.is_empty()
                    || !having.is_empty()
                    || having_expression.is_some();
                let mut result_order: Vec<(ResultOrderColumn, bool, GraphNullPlacement, usize)> =
                    Vec::new();
                let mut order_expressions = Vec::new();
                if parser.take_word("ORDER")? {
                    parser.word("BY")?;
                    loop {
                        parser.capacity(
                            result_order.len(),
                            MAX_PATTERN_VERTICES,
                            crate::algebra::PatternLimitDimension::Columns,
                        )?;
                        let at = parser.current.at;
                        let column = parser.aggregate_order_expression(
                            &returned,
                            &groups,
                            &mut hidden,
                            &mut computed,
                            &mut order_expressions,
                        )?;
                        if result_order
                            .iter()
                            .any(|(previous, _, _, _)| *previous == column)
                        {
                            return Err(error(
                                at,
                                GraphPatternTextErrorKind::Expected("unique ORDER BY column"),
                            ));
                        }
                        let descending =
                            parser.take_word("DESC")? || parser.take_word("DESCENDING")?;
                        if !descending && !parser.take_word("ASC")? {
                            parser.take_word("ASCENDING")?;
                        }
                        let nulls = if parser.take_word("NULLS")? {
                            if parser.take_word("FIRST")? {
                                GraphNullPlacement::First
                            } else {
                                parser.word("LAST")?;
                                GraphNullPlacement::Last
                            }
                        } else {
                            GraphNullPlacement::Last
                        };
                        result_order.push((column, descending, nulls, at));
                        if !parser.take(b',')? {
                            break;
                        }
                    }
                }
                let mut ordering = Vec::new();
                let mut projected_ordering = Vec::new();
                let mut computed_ordering = Vec::new();
                let projected_column = |column: ResultOrderColumn| match column {
                    ResultOrderColumn::Projected(column) => Some(column),
                    ResultOrderColumn::Evaluation(GraphAggregateColumn::GroupKey(key)) => {
                        returned.iter().position(|item| {
                            item.function.is_none()
                                && item.output.is_none()
                                && item.expression.is_some_and(|expr| expr.same(groups[key]))
                        })
                    }
                    ResultOrderColumn::Evaluation(GraphAggregateColumn::Aggregate(summary)) => {
                        returned
                            .iter()
                            .enumerate()
                            .filter(|(_, item)| item.function.is_some())
                            .nth(summary)
                            .map(|(column, _)| column)
                    }
                    ResultOrderColumn::Computed(_) => None,
                };
                let projected = result_order
                    .iter()
                    .any(|(column, _, _, _)| matches!(column, ResultOrderColumn::Projected(_)));
                let private_rank = !order_expressions.is_empty()
                    || (projected
                        && result_order
                            .iter()
                            .any(|(column, _, _, _)| projected_column(*column).is_none()));
                if private_rank {
                    has_output_projection = true;
                    let width = groups.len() + visible + hidden.len();
                    let input_column = |column| match column {
                        ResultOrderColumn::Evaluation(GraphAggregateColumn::GroupKey(at)) => at,
                        ResultOrderColumn::Evaluation(GraphAggregateColumn::Aggregate(at)) => {
                            groups.len() + at
                        }
                        ResultOrderColumn::Projected(at) => width + at,
                        ResultOrderColumn::Computed(_) => {
                            unreachable!("expression leaves are columns")
                        }
                    };
                    for (column, descending, nulls, _) in result_order {
                        let value = if let ResultOrderColumn::Computed(index) = column {
                            let (value, leaves) = &order_expressions[index];
                            let mut value = value.clone();
                            let columns =
                                leaves.iter().copied().map(input_column).collect::<Vec<_>>();
                            remap_output_columns(&mut value, &columns);
                            value
                        } else {
                            ReadValueTemplate::Column(input_column(column))
                        };
                        projected_ordering.push(GraphValueOrder {
                            column: computed_ordering.len(),
                            descending,
                            nulls_first: nulls == GraphNullPlacement::First,
                        });
                        computed_ordering.push(value);
                    }
                } else if projected {
                    // A computed alias selects the existing post-group projection
                    // owner. Other keys must be in that same returned tuple; hidden
                    // evaluation keys cannot masquerade as projected positions.
                    for (column, descending, nulls, at) in result_order {
                        let column = match column {
                    ResultOrderColumn::Projected(column) => Some(column),
                    ResultOrderColumn::Evaluation(GraphAggregateColumn::GroupKey(key)) => {
                        returned.iter().position(|item| {
                            item.function.is_none()
                                && item.output.is_none()
                                && item.expression.is_some_and(|expr| expr.same(groups[key]))
                        })
                    }
                    ResultOrderColumn::Evaluation(GraphAggregateColumn::Aggregate(summary)) => {
                        returned
                            .iter()
                            .enumerate()
                            .filter(|(_, item)| item.function.is_some())
                            .nth(summary)
                            .map(|(column, _)| column)
                    }
                    ResultOrderColumn::Computed(_) => unreachable!("private rank selected above"),
                }
                .ok_or_else(|| {
                    error(
                        at,
                        GraphPatternTextErrorKind::Expected(
                            "returned ORDER BY column when ordering a computed aggregate alias",
                        ),
                    )
                })?;
                        if projected_ordering
                            .iter()
                            .any(|key: &GraphValueOrder| key.column == column)
                        {
                            return Err(error(
                                at,
                                GraphPatternTextErrorKind::Expected("unique ORDER BY column"),
                            ));
                        }
                        projected_ordering.push(GraphValueOrder {
                            column,
                            descending,
                            nulls_first: nulls == GraphNullPlacement::First,
                        });
                    }
                } else {
                    // Unchanged column-only queries keep their evaluation owner and
                    // exact previous template and bound-plan transcripts.
                    for (column, descending, nulls, _) in result_order {
                        let ResultOrderColumn::Evaluation(column) = column else {
                            unreachable!("projected ordering was selected above");
                        };
                        ordering.push(GraphAggregateOrder {
                            column,
                            descending,
                            nulls,
                        });
                    }
                }
                if !grouped && let Some(first) = hidden.first() {
                    return Err(error(
                        first.at,
                        GraphPatternTextErrorKind::Expected(
                            "GROUP BY, HAVING or a RETURN aggregate before an ORDER BY aggregate",
                        ),
                    ));
                }
                parser.parse_pagination()?;
                parser.end()?;
                Ok(ParsedAggregate {
                    parser,
                    computed,
                    returned,
                    groups,
                    hidden,
                    output_columns,
                    distinct,
                    has_output_projection,
                    having,
                    having_expression,
                    ordering,
                    projected_ordering,
                    computed_ordering,
                })
            },
        )?;
        let output_aggregates = returned
            .iter()
            .filter(|item| item.function.is_some())
            .count();
        if output_aggregates == 0 && hidden.is_empty() {
            return Err(error(
                parser.syntax.return_at,
                GraphPatternTextErrorKind::Expected("at least one aggregate expression"),
            ));
        }
        // A caller may choose any valid public alias, including our usual
        // internal spelling. Choose collision-free names without changing or
        // reinterpreting any of those public aliases. The bounded registry
        // limits this search to at most RETURN width + hidden width choices.
        let mut candidate = 0;
        for _ in &hidden {
            loop {
                let alias = format!("__fgdb_hidden_{candidate}");
                candidate += 1;
                if !returned.iter().any(|item| item.alias.text == alias) {
                    hidden_aliases.push(alias);
                    break;
                }
            }
        }
        // Preserve the original GROUP BY order, including hidden leading keys.
        // Public key slots are a projection of this evaluation order, not a
        // renumbering of the HAVING/ORDER BY namespace. Private key names use
        // a disjoint prefix from private summary names and skip public aliases.
        let mut output_keys = Vec::new();
        let mut candidate = 0;
        for (at, group) in groups.iter().enumerate() {
            if let Some(item) = returned.iter().find(|item| {
                item.function.is_none()
                    && item.output.is_none()
                    && item
                        .expression
                        .is_some_and(|expression| expression.same(*group))
            }) {
                output_keys.push(at);
                key_aliases.push((item.alias.text.to_owned(), item.alias.at));
            } else {
                loop {
                    let alias = format!("__fgdb_group_{candidate}");
                    candidate += 1;
                    if !returned.iter().any(|item| item.alias.text == alias) {
                        key_aliases.push((alias, group.variable.at));
                        break;
                    }
                }
            }
        }
        // With every grouping key visible, output DISTINCT is redundant.
        // Preserve that existing profile's exact bound definitions/transcripts.
        let output_distinct =
            distinct && (has_output_projection || output_keys.len() != groups.len());
        // Emit all logical group inputs before aggregate arguments. Until the
        // computed/source split below, these Columns are only schema metadata.
        let mut inputs: Vec<Expression<'_>> = Vec::new();
        for (group, (text, at)) in groups.iter().zip(&key_aliases) {
            let alias = Name {
                text: text.as_str(),
                at: *at,
            };
            inputs.push(*group);
            parser.syntax.columns.push(Column {
                variable: group.variable,
                property: group.property,
                path: group.path,
                alias,
                collect: None,
            });
        }
        let keys = (0..groups.len()).collect();
        let mut summaries = Vec::new();
        let mut slots = Vec::new();
        let mut names = Vec::new();
        let mut output_projection = has_output_projection.then(Vec::new);
        for item in &returned {
            names.push(item.alias.text.to_owned());
            if let Some(value) = &item.output {
                let mut value = value.clone();
                remap_output_columns(&mut value, &output_columns);
                output_projection
                    .as_mut()
                    .expect("computed output projection")
                    .push(ReadProjectionTemplate {
                        name: item.alias.text.to_owned(),
                        value,
                    });
                slots.push(GraphAggregateTextSlot::Aggregate(names.len() - 1));
                continue;
            }
            if let Some(function) = item.function {
                let column = item.expression.map(|expression| {
                    if let Some(at) = inputs.iter().position(|previous| previous.same(expression)) {
                        return at;
                    }
                    let at = inputs.len();
                    inputs.push(expression);
                    parser.syntax.columns.push(Column {
                        variable: expression.variable,
                        property: expression.property,
                        path: expression.path,
                        alias: item.alias,
                        collect: None,
                    });
                    at
                });
                if let Some(projection) = &mut output_projection {
                    projection.push(ReadProjectionTemplate {
                        name: item.alias.text.to_owned(),
                        value: ReadValueTemplate::Column(groups.len() + summaries.len()),
                    });
                }
                slots.push(GraphAggregateTextSlot::Aggregate(summaries.len()));
                summaries.push(Summary {
                    function,
                    column,
                    alias: item.alias.text.to_owned(),
                });
            } else {
                if let Some(projection) = &mut output_projection {
                    projection.push(ReadProjectionTemplate {
                        name: item.alias.text.to_owned(),
                        value: ReadValueTemplate::Column(
                            groups
                                .iter()
                                .position(|group| {
                                    group.same(item.expression.expect("key expression"))
                                })
                                .expect("group checked above"),
                        ),
                    });
                }
                slots.push(GraphAggregateTextSlot::GroupKey(
                    output_keys
                        .iter()
                        .position(|at| groups[*at].same(item.expression.expect("key expression")))
                        .expect("group checked above"),
                ));
            }
            if has_output_projection {
                *slots.last_mut().expect("returned slot") =
                    GraphAggregateTextSlot::Aggregate(names.len() - 1);
            }
        }
        // Computed summaries form one returned prefix followed by a private
        // suffix. Repeated argument expressions retain one logical input slot.
        for (item, text) in hidden.iter().zip(&hidden_aliases) {
            let alias = Name {
                text: text.as_str(),
                at: item.at,
            };
            let column = item.expression.map(|expression| {
                if let Some(at) = inputs.iter().position(|previous| previous.same(expression)) {
                    return at;
                }
                let at = inputs.len();
                inputs.push(expression);
                parser.syntax.columns.push(Column {
                    variable: expression.variable,
                    property: expression.property,
                    path: expression.path,
                    alias,
                    collect: None,
                });
                at
            });
            summaries.push(Summary {
                function: item.function,
                column,
                alias: text.clone(),
            });
        }
        let input_projection = if !inputs.iter().any(|input| input.computed.is_some()) {
            None
        } else {
            let mut projection = Vec::new();
            for (expression, column) in inputs.iter().zip(&parser.syntax.columns) {
                let value = match expression.computed {
                    Some(index) => computed.operands[index].clone(),
                    None => {
                        let index = computed
                            .sources
                            .iter()
                            .position(|(variable, property, path)| {
                                variable.text == expression.variable.text
                                    && property.map(|name| name.text)
                                        == expression.property.map(|name| name.text)
                                    && *path == expression.path
                            })
                            .expect("every plain argument registered its source");
                        ReadValueTemplate::Column(index)
                    }
                };
                projection.push(ReadProjectionTemplate {
                    name: column.alias.text.to_owned(),
                    value,
                });
            }
            if computed.sources.is_empty() {
                // SUM(1), COUNT(NULL), and constant grouping still visit every
                // match, including isolates and duplicate WALK occurrences.
                let variable = parser.syntax.variables[0];
                computed
                    .sources
                    .push((variable, None, column_path(&parser.syntax, variable)));
            }
            source_aliases.extend(
                (0..computed.sources.len()).map(|index| format!("__aggregate_source_{index}")),
            );
            parser.syntax.columns = computed
                .sources
                .iter()
                .zip(&source_aliases)
                .map(|(&(variable, property, path), alias)| Column {
                    variable,
                    property,
                    alias: Name {
                        text: alias.as_str(),
                        at: variable.at,
                    },
                    path,
                    collect: None,
                })
                .collect();
            Some(projection)
        };
        if parser.syntax.columns.is_empty() {
            // COUNT(*) alone still needs the existing nonempty child shape.
            // This bound identity is not a group key or a counted argument.
            let variable = parser.syntax.variables[0];
            parser.syntax.columns.push(Column {
                variable,
                property: None,
                path: None,
                alias: Name {
                    text: "__count_source",
                    at: variable.at,
                },
                collect: None,
            });
        }
        let offset = core::mem::replace(&mut parser.syntax.offset, ReadPageNumber::Literal(0));
        let count = parser.syntax.count.take();
        parser.syntax.distinct = false;
        // Every `x.key` an output reads binds its key now, as a pipeline's
        // do (fgdb-xnd7x): an element of a collected list then reads that
        // stored property, and a key the catalog lacks reads NULL.
        for (key, slot) in &parser.syntax.element_keys {
            slot.resolve(
                match resolve.resolve_symbol(GraphSymbolKind::Property, key) {
                    Some(GraphSymbol::Property(key)) => Some(key),
                    _ => None,
                },
            );
        }
        let child = PreparedGraphText::from_syntax(statement, parser.syntax, resolve)?;
        Ok(Self {
            child,
            input_projection,
            output_projection,
            keys,
            output_keys,
            summaries,
            output_aggregates,
            output_distinct,
            names,
            slots,
            offset,
            count,
            having,
            having_expression,
            ordering,
            projected_ordering,
            computed_ordering,
        })
    }

    /// Explicit definition and schema exports; Debug does not expose them.
    #[must_use]
    pub fn statement(&self) -> &str {
        self.child.statement()
    }
    #[must_use]
    pub fn parameter_schema(&self) -> &[GqlParameterSpec] {
        self.child.parameter_schema()
    }
    #[must_use]
    pub fn columns(&self) -> &[String] {
        &self.names
    }
    /// RETURN position i selects keys()[k] or values()[a] in the result row.
    #[must_use]
    pub fn output_slots(&self) -> &[GraphAggregateTextSlot] {
        &self.slots
    }

    /// Versioned, value-independent template transcript: child template,
    /// computed input projection, resolved grouping/summary structure,
    /// HAVING (filters and expression program), ordering and paging shape.
    /// Statement text and parameter values never enter; parameters appear as
    /// their declared indices through the shared numeric operand encoding.
    #[must_use]
    pub fn canonical_template_bytes(&self) -> Vec<u8> {
        let mut bytes = b"fgdb:gql:aggregate-text-template:v1\0".to_vec();
        let child = self.child.template_bytes();
        bytes.extend_from_slice(&(child.len() as u64).to_be_bytes());
        bytes.extend_from_slice(&child);
        match &self.input_projection {
            None => bytes.push(0),
            Some(projection) => {
                bytes.push(1);
                bytes.extend_from_slice(&(projection.len() as u64).to_be_bytes());
                for item in projection {
                    item.append_template_transcript(&mut bytes);
                }
            }
        }
        fn ordinal(bytes: &mut Vec<u8>, value: usize) {
            bytes.extend_from_slice(&(value as u64).to_be_bytes());
        }
        ordinal(&mut bytes, self.keys.len());
        for key in &self.keys {
            ordinal(&mut bytes, *key);
        }
        ordinal(&mut bytes, self.output_keys.len());
        for key in &self.output_keys {
            ordinal(&mut bytes, *key);
        }
        ordinal(&mut bytes, self.summaries.len());
        for summary in &self.summaries {
            bytes.push(match summary.function {
                GraphAggregateFunction::CountRows => 0,
                GraphAggregateFunction::Count => 1,
                GraphAggregateFunction::CountDistinct => 2,
                GraphAggregateFunction::SumInt => 3,
                GraphAggregateFunction::SumIntDistinct => 4,
                GraphAggregateFunction::AverageInt => 5,
                GraphAggregateFunction::AverageIntDistinct => 6,
                GraphAggregateFunction::Min => 7,
                GraphAggregateFunction::Max => 8,
                GraphAggregateFunction::Collect => 9,
                GraphAggregateFunction::CollectDistinct => 10,
            });
            match summary.column {
                None => bytes.push(0),
                Some(column) => {
                    bytes.push(1);
                    ordinal(&mut bytes, column);
                }
            }
        }
        ordinal(&mut bytes, self.output_aggregates);
        bytes.push(u8::from(self.output_distinct));
        ordinal(&mut bytes, self.names.len());
        for name in &self.names {
            ordinal(&mut bytes, name.len());
            bytes.extend_from_slice(name.as_bytes());
        }
        ordinal(&mut bytes, self.slots.len());
        for slot in &self.slots {
            match slot {
                GraphAggregateTextSlot::GroupKey(at) => {
                    bytes.push(0);
                    ordinal(&mut bytes, *at);
                }
                GraphAggregateTextSlot::Aggregate(at) => {
                    bytes.push(1);
                    ordinal(&mut bytes, *at);
                }
            }
        }
        ordinal(&mut bytes, self.having.len());
        for filter in &self.having {
            encode_aggregate_column(&mut bytes, &filter.column);
            match &filter.test {
                HavingTest::Integer { comparison, value } => {
                    bytes.push(0);
                    bytes.push(comparison_tag(*comparison));
                    append_number(&mut bytes, value);
                }
                HavingTest::IsNull => bytes.push(1),
                HavingTest::IsNotNull => bytes.push(2),
            }
        }
        match &self.having_expression {
            None => bytes.push(0),
            Some(expression) => {
                bytes.push(1);
                let program = having::template_program_bytes(expression);
                bytes.extend_from_slice(&(program.len() as u64).to_be_bytes());
                bytes.extend_from_slice(&program);
            }
        }
        ordinal(&mut bytes, self.ordering.len());
        for order in &self.ordering {
            encode_aggregate_column(&mut bytes, &order.column);
            bytes.push(u8::from(order.descending));
            bytes.push(match order.nulls {
                GraphNullPlacement::First => 0,
                GraphNullPlacement::Last => 1,
            });
        }
        self.offset.append_pattern_transcript(&mut bytes);
        match &self.count {
            None => bytes.push(0),
            Some(count) => {
                bytes.push(1);
                count.append_pattern_transcript(&mut bytes);
            }
        }
        if let Some(projection) = &self.output_projection {
            bytes.extend_from_slice(b"fgdb:gql:aggregate-output-projection:v1\0");
            ordinal(&mut bytes, projection.len());
            for item in projection {
                item.append_template_transcript(&mut bytes);
            }
        }
        if !self.projected_ordering.is_empty() {
            bytes.extend_from_slice(b"fgdb:gql:aggregate-projected-order:v1\0");
            ordinal(&mut bytes, self.projected_ordering.len());
            for order in &self.projected_ordering {
                ordinal(&mut bytes, order.column);
                bytes.push(u8::from(order.descending));
                bytes.push(u8::from(order.nulls_first));
            }
        }
        if !self.computed_ordering.is_empty() {
            bytes.extend_from_slice(b"fgdb:gql:aggregate-computed-order:v1\0");
            ordinal(&mut bytes, self.computed_ordering.len());
            for expression in &self.computed_ordering {
                expression.append_template_transcript(&mut bytes);
            }
        }
        bytes
    }

    /// Logical template operators of the aggregate pipeline in evaluation
    /// order: the child scan topology, optional projection, grouping and
    /// summaries, optional HAVING, ordering and output shaping.
    #[must_use]
    pub fn template_operators(&self) -> Vec<&'static str> {
        let mut operators = self.child.template_operators();
        if self.input_projection.is_some() {
            operators.push("ProjectValues");
        }
        operators.push("Aggregate");
        if !self.having.is_empty() || self.having_expression.is_some() {
            operators.push("SelectHaving");
        }
        if self.output_projection.is_some() {
            operators.push("ProjectValues");
        }
        if !self.ordering.is_empty() || !self.projected_ordering.is_empty() {
            operators.push("OrderByAggregate");
        }
        if self.output_distinct {
            operators.push("Distinct");
        }
        operators.push("Limit");
        operators
    }
}

fn encode_aggregate_column(bytes: &mut Vec<u8>, column: &GraphAggregateColumn) {
    match column {
        GraphAggregateColumn::GroupKey(at) => {
            bytes.push(0);
            bytes.extend_from_slice(&(*at as u64).to_be_bytes());
        }
        GraphAggregateColumn::Aggregate(at) => {
            bytes.push(1);
            bytes.extend_from_slice(&(*at as u64).to_be_bytes());
        }
    }
}

impl PreparedGraphAggregateText {
    /// One argument validation and one lowering; no parsing, resolving, source
    /// access, or materialization of child matches. Previously bound aggregates
    /// remain immutable. Output pagination does not alter the child pattern.
    pub fn bind_parameters(
        &self,
        arguments: &GqlParameters,
    ) -> Result<PreparedGraphAggregate, GraphPatternTextError> {
        let values = self.child.checked_arguments(arguments)?;
        let input = self.child.bind_values(&values)?;
        let summaries: Vec<_> = self.summaries.iter().map(Summary::declaration).collect();
        let having: Vec<_> = self
            .having
            .iter()
            .map(|filter| GraphAggregateFilter {
                column: filter.column,
                test: match &filter.test {
                    HavingTest::Integer { comparison, value } => GraphAggregateTest::Integer {
                        comparison: *comparison,
                        value: i128::from(value.signed(&values)),
                    },
                    HavingTest::IsNull => GraphAggregateTest::IsNull,
                    HavingTest::IsNotNull => GraphAggregateTest::IsNotNull,
                },
            })
            .collect();
        let offset = self.offset.bind_values(&values)?;
        let count = self
            .count
            .as_ref()
            .map(|count| count.bind_values(&values))
            .transpose()?;
        let prepared = match &self.input_projection {
            Some(projection) => PreparedGraphAggregate::prepare_projected(
                input,
                Self::bind_input_projection(projection, &values)?,
                &self.keys,
                &summaries,
                offset,
                count,
            ),
            None => PreparedGraphAggregate::prepare(input, &self.keys, &summaries, offset, count),
        };
        let aggregate = prepared
            .and_then(|aggregate| aggregate.with_key_output_columns(&self.output_keys))
            .and_then(|aggregate| aggregate.with_aggregate_output_prefix(self.output_aggregates))
            .map(|aggregate| aggregate.with_distinct_output(self.output_distinct))
            .and_then(|aggregate| aggregate.with_result_clauses(&having, &self.ordering))
            .map_err(|kind| {
                error(
                    self.child.return_at,
                    GraphPatternTextErrorKind::AggregateBuild(kind),
                )
            })?;
        let aggregate = match &self.having_expression {
            Some(expression) => expression.attach(aggregate, &values)?,
            None => aggregate,
        };
        let aggregate = match &self.output_projection {
            Some(projection) => aggregate
                .with_output_projection(Self::bind_input_projection(projection, &values)?)
                .map_err(|kind| {
                    error(
                        self.child.return_at,
                        GraphPatternTextErrorKind::AggregateBuild(kind),
                    )
                })?,
            None => aggregate,
        };
        if !self.computed_ordering.is_empty() {
            let expressions = self
                .computed_ordering
                .iter()
                .map(|value| Self::bind_input_value(value, &values))
                .collect::<Result<Vec<_>, _>>()?;
            aggregate
                .with_computed_order_by(expressions, &self.projected_ordering)
                .map_err(|kind| {
                    error(
                        self.child.return_at,
                        GraphPatternTextErrorKind::AggregateBuild(kind),
                    )
                })
        } else if self.projected_ordering.is_empty() {
            Ok(aggregate)
        } else {
            aggregate
                .with_projected_order_by(&self.projected_ordering)
                .map_err(|kind| {
                    error(
                        self.child.return_at,
                        GraphPatternTextErrorKind::AggregateBuild(kind),
                    )
                })
        }
    }
}

/// Parse-only registry shared across RETURN, GROUP BY, HAVING and ORDER BY.
/// The scalar compiler owns registration and ignores diagnostic offsets when
/// interning programs; parameters retain their actual explicit-use counts.
#[derive(Default)]
pub(in crate::graph_text) struct ComputedInputs<'a> {
    /// Each read source with its path function: `type(r)` is not a `r`.
    pub(in crate::graph_text) sources: Vec<(Name<'a>, Option<Name<'a>>, Option<GraphPathFunction>)>,
    pub(in crate::graph_text) operands: Vec<ReadValueTemplate>,
}

#[derive(Clone, Copy)]
pub(in crate::graph_text) struct Expression<'a> {
    pub(in crate::graph_text) variable: Name<'a>,
    pub(in crate::graph_text) property: Option<Name<'a>>,
    /// The projected function of the variable, e.g. `type(r)` or `labels(n)`,
    /// or the variable's own identity (an edge, a path) for a bare reference.
    pub(in crate::graph_text) path: Option<GraphPathFunction>,
    pub(in crate::graph_text) computed: Option<usize>,
}
impl Expression<'_> {
    fn same(self, other: Self) -> bool {
        match (self.computed, other.computed) {
            (Some(left), Some(right)) => left == right,
            (None, None) => {
                self.variable.text == other.variable.text
                    && self.property.map(|name| name.text) == other.property.map(|name| name.text)
                    && self.path == other.path
            }
            _ => false,
        }
    }
}
struct ReturnItem<'a> {
    expression: Option<Expression<'a>>,
    function: Option<GraphAggregateFunction>,
    alias: Name<'a>,
    output: Option<ReadValueTemplate>,
}
/// Shared first-use registry for explicit nonreturned aggregate calls. Its
/// entries retain source offsets; aliases are assigned only after parsing.
struct HiddenSummary<'a> {
    expression: Option<Expression<'a>>,
    function: GraphAggregateFunction,
    at: usize,
}

enum OutputLeaf<'a> {
    Aggregate(HiddenSummary<'a>),
    Group(Expression<'a>),
}

pub(in crate::graph_text) fn remap_output_columns(
    value: &mut ReadValueTemplate,
    columns: &[usize],
) {
    let result: Result<(), core::convert::Infallible> = visit_output_leaves(value, &mut |leaf| {
        match leaf {
            ReadValueTemplate::Column(index) => *index = columns[*index],
            ReadValueTemplate::Integer { program, .. } => {
                for op in program {
                    if let crate::mutation_text::MutationIntegerTemplateOp::Bound(
                        crate::GraphIntegerOp::Column(index)
                        | crate::GraphIntegerOp::ScalarColumn(index)
                        | crate::GraphIntegerOp::IdentityColumn { column: index, .. }
                        | crate::GraphIntegerOp::PresenceColumn(index),
                    ) = op
                    {
                        *index = columns[*index];
                    }
                }
            }
            _ => unreachable!("only column-bearing leaves are visited"),
        }
        Ok(())
    });
    result.unwrap_or_else(|never| match never {});
}

/// Visit column references at their original evaluation sites, including
/// inside lazy branches. Inserted leaf programs already own their columns.
fn visit_output_leaves<E>(
    value: &mut ReadValueTemplate,
    visit: &mut impl FnMut(&mut ReadValueTemplate) -> Result<(), E>,
) -> Result<(), E> {
    visit_output_values(value, 0, &mut |value, _| {
        if matches!(
            value,
            ReadValueTemplate::Column(_) | ReadValueTemplate::Integer { .. }
        ) {
            visit(value)?;
            Ok(false)
        } else {
            Ok(true)
        }
    })
}

/// Visit the original value tree with its structural depth. Returning false
/// leaves a replacement opaque, so its already-resolved columns are neither
/// substituted a second time nor mistaken for the consumer's private slots.
fn visit_output_values<E>(
    value: &mut ReadValueTemplate,
    depth: usize,
    visit: &mut impl FnMut(&mut ReadValueTemplate, usize) -> Result<bool, E>,
) -> Result<(), E> {
    if !visit(value, depth)? {
        return Ok(());
    }
    match value {
        ReadValueTemplate::List(items) => {
            for item in items {
                visit_output_values(item, depth + 1, visit)?;
            }
        }
        ReadValueTemplate::Index { list, index } => {
            visit_output_values(list, depth + 1, visit)?;
            visit_output_values(index, depth + 1, visit)?;
        }
        ReadValueTemplate::Size(inner) => visit_output_values(inner, depth + 1, visit)?,
        ReadValueTemplate::In { value, list } => {
            visit_output_values(value, depth + 1, visit)?;
            visit_output_values(list, depth + 1, visit)?;
        }
        ReadValueTemplate::Equal { left, right }
        | ReadValueTemplate::Ordered { left, right, .. } => {
            visit_output_values(left, depth + 1, visit)?;
            visit_output_values(right, depth + 1, visit)?;
        }
        ReadValueTemplate::Temporal { argument, .. }
        | ReadValueTemplate::Function { argument, .. }
        | ReadValueTemplate::ElementMetadata {
            value: argument, ..
        } => visit_output_values(argument, depth + 1, visit)?,
        ReadValueTemplate::Comprehension { list, filter, map } => {
            visit_output_values(list, depth + 1, visit)?;
            for part in [filter, map].into_iter().flatten() {
                visit_output_values(part, depth + 1, visit)?;
            }
        }
        ReadValueTemplate::Quantifier {
            list, predicate, ..
        } => {
            visit_output_values(list, depth + 1, visit)?;
            visit_output_values(predicate, depth + 1, visit)?;
        }
        ReadValueTemplate::Slice { list, from, to } => {
            visit_output_values(list, depth + 1, visit)?;
            for bound in [from, to].into_iter().flatten() {
                visit_output_values(bound, depth + 1, visit)?;
            }
        }
        ReadValueTemplate::Range { start, end, step } => {
            visit_output_values(start, depth + 1, visit)?;
            visit_output_values(end, depth + 1, visit)?;
            if let Some(step) = step {
                visit_output_values(step, depth + 1, visit)?;
            }
        }
        ReadValueTemplate::Reduce { init, list, expr } => {
            for part in [init, list, expr] {
                visit_output_values(part, depth + 1, visit)?;
            }
        }
        ReadValueTemplate::MapLiteral { values, guard, .. } => {
            for value in values {
                visit_output_values(value, depth + 1, visit)?;
            }
            if let Some(guard) = guard {
                visit_output_values(guard, depth + 1, visit)?;
            }
        }
        ReadValueTemplate::MapGet { map, .. } | ReadValueTemplate::Keys(map) => {
            visit_output_values(map, depth + 1, visit)?;
        }
        ReadValueTemplate::MapOverlay { base, values, .. } => {
            visit_output_values(base, depth + 1, visit)?;
            for value in values {
                visit_output_values(value, depth + 1, visit)?;
            }
        }
        ReadValueTemplate::Let { values, body } => {
            for value in values {
                visit_output_values(value, depth + 1, visit)?;
            }
            visit_output_values(body, depth + 1, visit)?;
        }
        ReadValueTemplate::Case { arms, otherwise } => {
            for (condition, value) in arms {
                visit_output_values(condition, depth + 1, visit)?;
                visit_output_values(value, depth + 1, visit)?;
            }
            if let Some(otherwise) = otherwise {
                visit_output_values(otherwise, depth + 1, visit)?;
            }
        }
        ReadValueTemplate::Column(_)
        | ReadValueTemplate::Integer { .. }
        | ReadValueTemplate::Literal(_)
        | ReadValueTemplate::Parameter { .. }
        | ReadValueTemplate::Local(_)
        | ReadValueTemplate::Random { .. } => {}
    }
    Ok(())
}

impl<'a> Parser<'a> {
    fn aggregate_expression(
        &mut self,
        computed: &mut ComputedInputs<'a>,
    ) -> Result<Expression<'a>, GraphPatternTextError> {
        self.aggregate_scalar_expression(computed, false)
    }

    /// A RETURN item's grouping key: a whole expression, so `n.p > 1 AS big`
    /// groups by its three-valued Boolean.
    fn aggregate_item_key(
        &mut self,
        computed: &mut ComputedInputs<'a>,
    ) -> Result<Expression<'a>, GraphPatternTextError> {
        self.aggregate_scalar_expression(computed, true)
    }

    /// Whether the aggregate argument starting here calls rand() anywhere
    /// before the call's closing parenthesis, at any nesting.
    fn argument_calls_random(&self) -> Result<bool, GraphPatternTextError> {
        let mut lexer = self.lexer.clone();
        let mut token = self.current;
        let mut depth = 0_usize;
        loop {
            match token.kind {
                TokenKind::End => return Ok(false),
                TokenKind::Punct(b'(' | b'[' | b'{') => depth += 1,
                TokenKind::Punct(b')' | b']' | b'}') => {
                    if depth == 0 {
                        return Ok(false);
                    }
                    depth -= 1;
                }
                TokenKind::Word(word)
                    if word.eq_ignore_ascii_case("RAND")
                        && matches!(lexer.clone().next()?.kind, TokenKind::Punct(b'(')) =>
                {
                    return Ok(true);
                }
                _ => {}
            }
            token = lexer.next()?;
        }
    }

    fn starts_aggregate_call(&self) -> Result<bool, GraphPatternTextError> {
        let TokenKind::Word(word) = self.current.kind else {
            return Ok(false);
        };
        Ok([
            "COUNT", "SUM", "SUM_INT", "AVG", "AVG_INT", "MIN", "MAX", "COLLECT",
        ]
        .iter()
        .any(|name| word.eq_ignore_ascii_case(name))
            && matches!(self.lexer.clone().next()?.kind, TokenKind::Punct(b'(')))
    }

    /// Look ahead using the shared lexer only to select the scalar compiler.
    /// A lone aggregate retains its original lowering and canonical bytes.
    fn return_contains_aggregate(&self) -> Result<bool, GraphPatternTextError> {
        let mut lexer = self.lexer.clone();
        let mut token = self.current;
        let direct = self.starts_aggregate_call()?;
        let mut depth = 0usize;
        let mut aggregate = false;
        let mut direct_closed = false;
        let mut continued = false;
        loop {
            if depth == 0
                && (matches!(token.kind, TokenKind::End | TokenKind::Punct(b',' | b';'))
                    || matches!(token.kind, TokenKind::Word(word) if ["AS", "GROUP", "HAVING", "ORDER", "SKIP", "LIMIT"].iter().any(|name| word.eq_ignore_ascii_case(name))))
            {
                break;
            }
            if direct_closed {
                continued = true;
            }
            let next = lexer.next()?;
            // A percentile is an aggregate that the value reader applies
            // after aggregation (fgdb-qbaex), never a direct call.
            if let TokenKind::Word(word) = token.kind
                && matches!(next.kind, TokenKind::Punct(b'('))
                && [
                    "COUNT",
                    "SUM",
                    "SUM_INT",
                    "AVG",
                    "AVG_INT",
                    "MIN",
                    "MAX",
                    "COLLECT",
                    "PERCENTILEDISC",
                    "PERCENTILECONT",
                    "STDEV",
                    "STDEVP",
                ]
                .iter()
                .any(|name| word.eq_ignore_ascii_case(name))
            {
                aggregate = true;
            }
            match token.kind {
                TokenKind::Punct(b'(' | b'[' | b'{') => depth += 1,
                TokenKind::Punct(b')' | b']' | b'}') => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && direct {
                        direct_closed = true;
                    }
                }
                TokenKind::End => break,
                _ => {}
            }
            token = next;
        }
        Ok(aggregate && (!direct || continued))
    }

    fn aggregate_output_item(
        &mut self,
        computed: &mut ComputedInputs<'a>,
        leaves: &mut Vec<OutputLeaf<'a>>,
    ) -> Result<ReturnItem<'a>, GraphPatternTextError> {
        let at = self.current.at;
        let value = self
            .read_resolved_item(
                &mut |parser| {
                    // Identity functions resolve their argument directly here.
                    // A scoped element must never fall back to a same-named
                    // graph binding while that element shadows it.
                    if matches!(parser.current.kind, TokenKind::Word(word)
                        if parser.elements.contains(&word))
                        && !matches!(parser.lexer.clone().next()?.kind, TokenKind::Punct(b'('))
                    {
                        return Ok(None);
                    }
                    let leaf = if core::mem::take(&mut parser.percentile_leaf) {
                        // A percentile's first argument is a hidden collect,
                        // which the value reader applies the percentile to
                        // (fgdb-qbaex).
                        let at = parser.current.at;
                        OutputLeaf::Aggregate(HiddenSummary {
                            expression: Some(parser.aggregate_argument_expression(computed)?),
                            function: GraphAggregateFunction::Collect,
                            at,
                        })
                    } else if parser.starts_aggregate_call()? {
                        let name = parser.name()?;
                        parser.punct(b'(', "(")?;
                        // Arguments use the input compiler, which cannot resolve an
                        // aggregate as an operand: nested aggregate calls stay invalid.
                        let (expression, function) = parser.aggregate_call(name, computed)?;
                        OutputLeaf::Aggregate(HiddenSummary {
                            expression,
                            function,
                            at: name.at,
                        })
                    } else if (parser.is_word("PROPERTIES") || parser.is_word("KEYS"))
                        && matches!(parser.lexer.clone().next()?.kind, TokenKind::Punct(b'('))
                        && {
                            let mut lookahead = parser.lexer.clone();
                            lookahead.next()?;
                            matches!(lookahead.next()?.kind, TokenKind::Word(word)
                                if parser.syntax.variables.iter().any(|name| name.text == word)
                                    || parser.syntax.visible_edge(word).is_some())
                                && matches!(lookahead.next()?.kind, TokenKind::Punct(b')'))
                        }
                    {
                        parser.advance()?;
                        parser.punct(b'(', "(")?;
                        let variable = parser.property_variable()?;
                        parser.punct(b')', ")")?;
                        OutputLeaf::Group(Expression {
                            variable,
                            property: None,
                            path: Some(GraphPathFunction::Properties),
                            computed: None,
                        })
                    } else if matches!(parser.current.kind, TokenKind::Word(word)
                        if parser.syntax.visible_edge(word)
                            .is_some_and(|(edge, _)| edge.walk.is_none()))
                        && !matches!(
                            parser.lexer.clone().next()?.kind,
                            TokenKind::Punct(b'.' | b'(')
                        )
                    {
                        // A bare relationship groups by its identity, so
                        // `r IS NULL` after an OPTIONAL MATCH is a key.
                        let variable = parser.edge_variable()?;
                        OutputLeaf::Group(Expression {
                            variable,
                            property: None,
                            path: column_path(&parser.syntax, variable),
                            computed: None,
                        })
                    } else if matches!(parser.current.kind, TokenKind::Word(word)
                if parser.syntax.variables.iter().any(|variable| variable.text == word))
                    {
                        let variable = parser.variable()?;
                        let property = if parser.take(b'.')? {
                            Some(parser.schema_name()?)
                        } else {
                            None
                        };
                        OutputLeaf::Group(Expression {
                            variable,
                            property,
                            path: column_path(&parser.syntax, variable),
                            computed: None,
                        })
                    } else {
                        return Ok(None);
                    };
                    parser.capacity(
                        leaves.len(),
                        crate::MAX_GRAPH_INTEGER_INSTRUCTIONS,
                        crate::algebra::PatternLimitDimension::Columns,
                    )?;
                    let index = leaves.len();
                    leaves.push(leaf);
                    Ok(Some(index))
                },
                0,
            )
            .map_err(|source| {
                let kind = match source.kind {
                    crate::GraphSetTextErrorKind::Pattern(kind) => kind,
                    _ => GraphPatternTextErrorKind::Expected(
                        "valid bounded aggregate output expression",
                    ),
                };
                error(source.offset, kind)
            })?;
        let end = self.current.at;
        let alias = if self.take_word("AS")? {
            self.name()?
        } else {
            self.source_name(at, end)
        };
        Ok(ReturnItem {
            expression: None,
            function: None,
            alias,
            output: Some(value),
        })
    }

    fn aggregate_item(
        &mut self,
        computed: &mut ComputedInputs<'a>,
        output_leaves: &mut Vec<OutputLeaf<'a>>,
    ) -> Result<ReturnItem<'a>, GraphPatternTextError> {
        let at = self.current.at;
        if self.return_contains_aggregate()? {
            return self.aggregate_output_item(computed, output_leaves);
        }
        let (expression, function) = if self.starts_aggregate_call()? {
            let name = self.name()?;
            self.punct(b'(', "(")?;
            let (expression, function) = self.aggregate_call(name, computed)?;
            (expression, Some(function))
        } else {
            (Some(self.aggregate_item_key(computed)?), None)
        };
        let end = self.current.at;
        // An unaliased item is named by its exact source text, as in
        // openCypher (`count(*)`, `a.title`, `type(r)`).
        let alias = if self.take_word("AS")? {
            self.name()?
        } else {
            self.source_name(at, end)
        };
        Ok(ReturnItem {
            expression,
            function,
            alias,
            output: None,
        })
    }

    /// Called after the opening parenthesis. RETURN and post-aggregate
    /// references share exactly one aggregate-function grammar.
    fn aggregate_call(
        &mut self,
        name: Name<'a>,
        computed: &mut ComputedInputs<'a>,
    ) -> Result<(Option<Expression<'a>>, GraphAggregateFunction), GraphPatternTextError> {
        let function = if name.text.eq_ignore_ascii_case("COUNT") {
            GraphAggregateFunction::Count
        } else if name.text.eq_ignore_ascii_case("SUM") || name.text.eq_ignore_ascii_case("SUM_INT")
        {
            GraphAggregateFunction::SumInt
        } else if name.text.eq_ignore_ascii_case("AVG") || name.text.eq_ignore_ascii_case("AVG_INT")
        {
            GraphAggregateFunction::AverageInt
        } else if name.text.eq_ignore_ascii_case("MIN") {
            GraphAggregateFunction::Min
        } else if name.text.eq_ignore_ascii_case("MAX") {
            GraphAggregateFunction::Max
        } else if name.text.eq_ignore_ascii_case("COLLECT") {
            GraphAggregateFunction::Collect
        } else {
            return Err(error(
                name.at,
                GraphPatternTextErrorKind::Expected(
                    "COUNT, SUM, SUM_INT, AVG, AVG_INT, MIN, MAX or COLLECT",
                ),
            ));
        };
        let distinct = self.take_word("DISTINCT")?;
        if !distinct {
            self.take_all_quantifier()?;
        }
        let result = if self.take(b'*')? {
            if function != GraphAggregateFunction::Count || distinct {
                return Err(error(
                    name.at,
                    GraphPatternTextErrorKind::Expected("COUNT(*) without argument DISTINCT"),
                ));
            }
            (None, GraphAggregateFunction::CountRows)
        } else {
            // GQL admits DISTINCT on every aggregate. For MIN/MAX it cannot
            // change the result — the minimum (maximum) of a bag equals the
            // minimum (maximum) of its distinct values — so it binds to the
            // plain extreme function rather than a separate variant.
            let function = match (function, distinct) {
                (GraphAggregateFunction::Count, true) => GraphAggregateFunction::CountDistinct,
                (GraphAggregateFunction::Collect, true) => GraphAggregateFunction::CollectDistinct,
                (GraphAggregateFunction::SumInt, true) => GraphAggregateFunction::SumIntDistinct,
                (GraphAggregateFunction::AverageInt, true) => {
                    GraphAggregateFunction::AverageIntDistinct
                }
                (function, true)
                    if matches!(
                        function,
                        GraphAggregateFunction::Min | GraphAggregateFunction::Max
                    ) =>
                {
                    function
                }
                (_, true) => {
                    return Err(error(
                        name.at,
                        GraphPatternTextErrorKind::Expected(
                            "DISTINCT argument for COUNT, SUM, AVG, MIN, MAX or COLLECT",
                        ),
                    ));
                }
                (function, false) => function,
            };
            (
                Some(self.aggregate_argument_expression(computed)?),
                function,
            )
        };
        self.punct(b')', ")")?;
        Ok(result)
    }

    /// An aggregate call's own argument, not a grouping key. A percentile's
    /// first argument reads here too, up to its comma (fgdb-qbaex).
    fn aggregate_argument_expression(
        &mut self,
        computed: &mut ComputedInputs<'a>,
    ) -> Result<Expression<'a>, GraphPatternTextError> {
        // rand() anywhere in the argument is a non-constant expression
        // (Return6 [15]). This reader's own grammar would otherwise read
        // `rand(` as a path function, so look for it first.
        if self.argument_calls_random()? {
            return Err(error(
                self.current.at,
                GraphPatternTextErrorKind::Expected(
                    "a deterministic aggregate argument: rand() inside an aggregate is a non-constant expression",
                ),
            ));
        }
        let outer = self.aggregate_argument.replace(self.elements.len());
        let argument = self.aggregate_expression(computed);
        self.aggregate_argument = outer;
        argument
    }

    /// Resolve public aliases and expressions. Explicit aggregate calls first
    /// reuse returned summaries, then registered private summaries. Computed
    /// grouping expressions share the same input registry as their RETURN use.
    fn result_column(
        &mut self,
        returned: &[ReturnItem<'a>],
        groups: &[Expression<'a>],
        hidden: &mut Vec<HiddenSummary<'a>>,
        computed: &mut ComputedInputs<'a>,
    ) -> Result<GraphAggregateColumn, GraphPatternTextError> {
        let at = self.current.at;
        if self.starts_aggregate_call()? {
            let name = self.name()?;
            self.punct(b'(', "(")?;
            let (expression, function) = self.aggregate_call(name, computed)?;
            let visible = returned.iter().filter(|item| item.function.is_some());
            if let Some(at) = visible.clone().position(|item| {
                item.function == Some(function) && same_expression(item.expression, expression)
            }) {
                return Ok(GraphAggregateColumn::Aggregate(at));
            }
            let prefix = visible.count();
            if let Some(at) = hidden.iter().position(|item| {
                item.function == function && same_expression(item.expression, expression)
            }) {
                return Ok(GraphAggregateColumn::Aggregate(prefix + at));
            }
            self.capacity(
                groups.len() + prefix + hidden.len(),
                MAX_PATTERN_VERTICES,
                crate::algebra::PatternLimitDimension::Columns,
            )?;
            let at = prefix + hidden.len();
            hidden.push(HiddenSummary {
                expression,
                function,
                at: name.at,
            });
            return Ok(GraphAggregateColumn::Aggregate(at));
        }
        if let TokenKind::Word(word) = self.current.kind
            && !matches!(
                self.lexer.clone().next()?.kind,
                TokenKind::Punct(b'.' | b'(')
            )
            && let Some(selected) = returned.iter().position(|item| item.alias.text == word)
        {
            self.advance()?;
            let item = &returned[selected];
            if item.output.is_some() {
                return Err(error(
                    at,
                    GraphPatternTextErrorKind::Expected("GROUP BY expression or aggregate"),
                ));
            }
            if item.function.is_some() {
                return Ok(GraphAggregateColumn::Aggregate(
                    returned[..selected]
                        .iter()
                        .filter(|item| item.function.is_some())
                        .count(),
                ));
            }
            let expression = item.expression.expect("nonaggregate return expression");
            return Ok(GraphAggregateColumn::GroupKey(
                groups
                    .iter()
                    .position(|group| group.same(expression))
                    .expect("nonaggregate outputs were validated as keys"),
            ));
        }
        let expression = self.aggregate_expression(computed)?;
        groups
            .iter()
            .position(|group| group.same(expression))
            .map(GraphAggregateColumn::GroupKey)
            .ok_or_else(|| {
                error(
                    at,
                    GraphPatternTextErrorKind::Expected("GROUP BY expression or aggregate"),
                )
            })
    }
}

fn same_expression(left: Option<Expression<'_>>, right: Option<Expression<'_>>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => left.same(right),
        (None, None) => true,
        _ => false,
    }
}
