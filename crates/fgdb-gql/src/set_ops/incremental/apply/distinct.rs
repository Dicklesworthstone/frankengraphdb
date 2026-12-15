//! Per-invocation DISTINCT and UNWIND without losing duplicate outer occurrences.
//! The native projection owner maintains each argument tuple's support. All
//! body barriers retain a private exact argument key, and a final join restores
//! the original outer bag. No ordinal or synthetic element identity is stored.

use super::*;
use crate::algebra::GraphPath;
use crate::{GraphIntegerExpression, GraphIntegerOp};
use fgdb_types::{EId, VId};
use std::borrow::Cow;

/// A keyed correlated body expressed entirely by native operators.
///
/// `outer` appends private keys to the ORIGINAL left bag. `arguments` projects
/// that bag to distinct imported tuples. Join those tuples with the complete
/// right source and apply `body` in order. Finally `restore` joins the original
/// keyed outer bag to those results, then `output` restores the public schema.
/// Every source is shared, including across simultaneous left/right changes.
/// An argument-only body owns a zero-column unit source; its expressions run
/// only after that unit joins an active invocation, never during preparation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaintainedDistinctApply<'a> {
    pub left: &'a PreparedGraphSet,
    pub right: Cow<'a, PreparedGraphSet>,
    pub outer: RowProjectionSpec,
    pub arguments: RowProjectionSpec,
    pub join: RowJoinSpec,
    pub body: Vec<RowProjectionSpec>,
    pub restore: RowJoinSpec,
    pub output: Vec<RowProjectionSpec>,
}

/// One branch of an invocation-local set expression. Its argument projection
/// consumes the shared normalized outer bag. The final body frame contains
/// exactly its public exports followed by the common invocation key; temporary
/// restored originals have already been removed. No branch restores outer
/// multiplicity or supplies OPTIONAL null extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaintainedUnionArm<'a> {
    pub right: Cow<'a, PreparedGraphSet>,
    pub arguments: RowProjectionSpec,
    pub join: RowJoinSpec,
    pub body: Vec<RowProjectionSpec>,
}

/// Preserve the checked binary tree and each ALL/DISTINCT quantifier. Both
/// native set forms canonicalize rows; UNION ALL is not ordered concatenation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MaintainedUnionBody<'a> {
    Arm(Box<MaintainedUnionArm<'a>>),
    /// Execute only this recipe's invocation pipeline, through completed
    /// summary and window. Its left/outer agree with the shared UNION owner;
    /// its restore/output are not separate physical owners. Summary rows end
    /// in exactly the common key, with temporary restored originals removed.
    Aggregate(Box<MaintainedFilteredAggregate<'a>>),
    Union {
        quantifier: GraphSetQuantifier,
        left: Box<Self>,
        right: Box<Self>,
    },
}

/// Maintain all branches over one complete invocation identity, then restore
/// the original outer occurrences once. The key contains every declared
/// import, including values used by only one sibling. DISTINCT therefore
/// remains local to one invocation, while OPTIONAL observes the combined body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaintainedUnionApply<'a> {
    pub left: &'a PreparedGraphSet,
    pub outer: RowProjectionSpec,
    pub body: MaintainedUnionBody<'a>,
    pub restore: RowJoinSpec,
    pub output: Vec<RowProjectionSpec>,
}

fn restoration<E>(
    left: &PreparedGraphSet,
    right: &PreparedGraphSet,
    kind: ApplyKind,
    outer: &RowProjectionSpec,
    types: &[GraphSetColumnType],
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<Option<(RowJoinSpec, Vec<RowProjectionSpec>)>, E> {
    let left_width = left.types.len();
    let width = right.types.len();
    let key_width = outer.column_types().len() - left_width;
    charge(key_width, control)?;
    let keys: Vec<_> = (0..key_width)
        .map(|key| (left_width + key, width + key))
        .collect();
    let Ok(restore) = RowJoinSpec::new_identity(outer.column_types(), types, &keys) else {
        return Ok(None);
    };
    let restore = restore.with_kind(if kind == ApplyKind::Optional {
        RowJoinKind::Left
    } else {
        RowJoinKind::Inner
    });
    let input_types: Vec<_> = restore.column_types().collect();
    charge(left_width + width, control)?;
    let values = (0..left_width)
        .chain(left_width + key_width..left_width + key_width + width)
        .map(GraphSetValue::Column)
        .collect();
    let Some(public) = project(&input_types, values, control)? else {
        return Ok(None);
    };
    charge(left_width + width, control)?;
    let types: Vec<_> = left.types.iter().chain(&right.types).copied().collect();
    if public.column_types() != types.as_slice() {
        return Ok(None);
    }
    let columns = left.columns.iter().chain(&right.columns).cloned().collect();
    let Ok(named) =
        RowProjectionSpec::selection(types, columns, &[GraphSetPredicateOp::Truth(Some(true))])
    else {
        return Ok(None);
    };
    control(GlaExecutionEvent::Work)?;
    Ok(Some((restore, vec![public, named])))
}

/// CALL lowering restores return names with an identity ALL projection after
/// each UNION. It neither changes the already-canonical bag nor evaluates an
/// expression. Peel only that exact shape and transparent scopes; no page,
/// filter, DISTINCT or computed projection may move across a set boundary.
fn union_input<'a, E>(
    mut query: &'a PreparedGraphSet,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<&'a PreparedGraphSet, E> {
    loop {
        control(GlaExecutionEvent::Work)?;
        if !query.unadorned_incremental_node() {
            return Ok(query);
        }
        match &query.node {
            SetNode::Scope(input) => query = input,
            SetNode::Project {
                input,
                projection,
                quantifier: GraphSetQuantifier::All,
                ..
            } if query.types == input.types => {
                for (column, cell) in projection.iter().enumerate() {
                    control(GlaExecutionEvent::Work)?;
                    if cell.value() != &GraphSetValue::Column(column) {
                        return Ok(query);
                    }
                }
                query = input;
            }
            _ => return Ok(query),
        }
    }
}

pub(super) fn projection<E>(
    input: &[GraphSetColumnType],
    values: Vec<GraphSetValue>,
    quantifier: GraphSetQuantifier,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<Option<RowProjectionSpec>, E> {
    charge(input.len() + values.len(), control)?;
    Ok(RowProjectionSpec::new(
        input.to_vec(),
        values
            .into_iter()
            .enumerate()
            .map(|(column, value)| GraphSetProjection::new(format!("__fg_apply_{column}"), value))
            .collect(),
        quantifier,
    )
    .ok())
}

/// Ordinary equality joins deliberately do not match NULL. Invocation identity
/// does: two NULL imports name the same invocation. Encode each admitted import
/// as (is_null, nonnull_value), using a same-domain filler only when NULL. The
/// flag distinguishes a real filler value, including vertex/edge zero. These
/// private values never enter a source read or escape into the public result.
pub(super) fn keyed_outer<E>(
    input: &[GraphSetColumnType],
    columns: &[usize],
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<Option<RowProjectionSpec>, E> {
    charge(input.len(), control)?;
    let mut values: Vec<_> = (0..input.len()).map(GraphSetValue::Column).collect();
    let mut defaults = Vec::new();
    for &column in columns {
        charge(4, control)?;
        let filler = match input[column] {
            GraphSetColumnType::Scalar | GraphSetColumnType::Stored | GraphSetColumnType::Any => {
                GraphValue::Scalar(CanonicalScalar::Bool(false))
            }
            GraphSetColumnType::Vertex => GraphValue::Vertex(VId(0)),
            GraphSetColumnType::Edge => GraphValue::Edge(EId(0)),
            GraphSetColumnType::Path => GraphValue::Path(GraphPath::new(VId(0), Box::new([]))),
            GraphSetColumnType::Vertices => GraphValue::Vertices(Box::new([])),
            GraphSetColumnType::Edges => GraphValue::Edges(Box::new([])),
            GraphSetColumnType::List => GraphValue::List(Box::new([])),
        };
        let Ok(presence) = GraphIntegerExpression::prepare_scalar(&[
            GraphIntegerOp::PresenceColumn(column),
            GraphIntegerOp::IsNull(true),
        ]) else {
            return Ok(None);
        };
        let is_null = GraphSetValue::Integer(presence);
        values.push(is_null);
        defaults.push((values.len(), filler));
        values.push(GraphSetValue::Column(column));
    }
    // The no-import body still activates only when the outer bag is nonempty.
    // A fixed key lets the ordinary indexed join restore each outer occurrence.
    if columns.is_empty() {
        charge(1, control)?;
        values.push(GraphSetValue::Value(GraphValue::Scalar(
            CanonicalScalar::Bool(true),
        )));
    }
    let Some(mut projected) = project(input, values, control)? else {
        return Ok(None);
    };
    for (column, fallback) in defaults {
        control(GlaExecutionEvent::Work)?;
        let Ok(normalized) = projected.with_null_default(column, fallback) else {
            return Ok(None);
        };
        projected = normalized;
    }
    Ok(Some(projected))
}

impl PreparedGraphSet {
    /// Prove an unpaged Inner/Optional Apply with per-invocation DISTINCT or UNWIND.
    ///
    /// The complete independent source obeys the same conditional-effect proof
    /// as the row/count recipes. The argument side can reorder/repeat imports;
    /// every bounded native value is keyed by exact canonical identity,
    /// including NULL, nested collections and paths. Native row-local stages
    /// retain their execution order. Each DISTINCT includes the invocation key, so unrelated
    /// invocations cannot collapse one another. Later ALL projections retain
    /// any multiplicity they introduce. Duplicate outer occurrences rejoin only
    /// AFTER all body barriers, so they never become one occurrence themselves.
    /// Reader-free list/range UNWIND keeps its original position among those
    /// barriers. Each expansion restores the original public frame before the
    /// private invocation suffix, preserving repeated elements and later
    /// expression addresses. NULL and empty lists produce no body rows.
    /// Argument-only and no-import source-free bodies use a fixed unit source;
    /// only active argument tuples can evaluate their expressions or fail.
    ///
    /// Optional null extension belongs to the final restoration join, after
    /// every body filter/projection. An empty body emits one entirely NULL
    /// export per outer occurrence, without evaluating an expression on a
    /// fabricated row. A genuine all-NULL export is still a matching row.
    ///
    /// Pages/order, grouping, nested invocation and reader/ordinal effects
    /// refuse. This proves canonical bags; positional windows retain their
    /// existing separate admission. The recipe
    /// is derived without changing the original query or its identity.
    pub fn incremental_apply_distinct_with_control<E>(
        &self,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<Option<MaintainedDistinctApply<'_>>, E> {
        self.keyed_apply_with_control(None, control)
    }

    pub(super) fn keyed_apply_with_control<E>(
        &self,
        terminal: Option<&PreparedGraphSet>,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<Option<MaintainedDistinctApply<'_>>, E> {
        self.keyed_apply_body_with_control(None, terminal, control)
    }

    fn keyed_apply_body_with_control<'a, E>(
        &'a self,
        branch: Option<&'a PreparedGraphSet>,
        terminal: Option<&PreparedGraphSet>,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<Option<MaintainedDistinctApply<'a>>, E> {
        control(GlaExecutionEvent::Work)?;
        if !self.unadorned_incremental_node() {
            return Ok(None);
        }
        let SetNode::Apply {
            left,
            right,
            imports,
            kind,
        } = &self.node
        else {
            return Ok(None);
        };
        if matches!(kind, ApplyKind::Collect { .. }) {
            return Ok(None);
        }
        let union_arm = branch.is_some();
        let right = branch.unwrap_or(right);
        let mut stages = Vec::new();
        let Some(source) =
            count::summary_stages(right, imports, terminal, None, &mut stages, control)?
        else {
            return Ok(None);
        };
        let mut has_distinct = false;
        let mut has_unwind = false;
        for stage in &stages {
            control(GlaExecutionEvent::Work)?;
            match stage {
                count::SummaryStage::Project(_, _, quantifier) => {
                    has_distinct |= *quantifier == GraphSetQuantifier::Distinct;
                }
                count::SummaryStage::Filter(_) | count::SummaryStage::Restore(_, _) => {}
                count::SummaryStage::Unwind(_, _) => has_unwind = true,
                count::SummaryStage::CollectionOrder(_) | count::SummaryStage::InputWindow(_) => {
                    return Ok(None);
                }
            }
        }
        if !has_distinct && !has_unwind && terminal.is_none() && !union_arm {
            return Ok(None);
        }
        let (argument_source, right_source, source_join) = match &source.node {
            SetNode::Arguments => {
                charge(1, control)?;
                (
                    Some(source),
                    Cow::Owned(PreparedGraphSet::singleton()),
                    None,
                )
            }
            SetNode::Values => (None, Cow::Borrowed(source), None),
            _ => {
                // A legacy UNION sibling can omit imports entirely even when
                // the shared frame includes another sibling's declarations.
                // Its source still passes the same conditional-effect proof.
                let Some(base) = body_base(source, imports.is_empty() || union_arm) else {
                    return Ok(None);
                };
                let independent = if terminal.is_some() {
                    window::independent_window(base.right, control)?
                } else {
                    independent(base.right, control)?
                };
                if !independent {
                    return Ok(None);
                }
                (base.arguments, Cow::Borrowed(base.right), base.spec)
            }
        };
        let arguments = match argument_source {
            Some(input) => {
                let Some(slots) = argument_slots(input, imports, control)? else {
                    return Ok(None);
                };
                slots
            }
            None => Vec::new(),
        };
        let key_columns = if union_arm { imports } else { &arguments };
        charge(key_columns.len(), control)?;
        let mut key_slots = key_columns.to_vec();
        let restored = count::restored_columns(stages.iter(), &mut key_slots, control)?;
        let Some(outer) = keyed_outer(&left.types, &key_slots, control)? else {
            return Ok(None);
        };
        let left_width = left.types.len();
        let argument_width = arguments.len();
        let key_width = outer.column_types().len() - left_width;
        let private_width = key_width + restored.len();
        let right_width = right_source.types.len();
        charge(argument_width + private_width, control)?;
        let mut values: Vec<_> = arguments.into_iter().map(GraphSetValue::Column).collect();
        values.extend((left_width..left_width + key_width).map(GraphSetValue::Column));
        values.extend(restored.iter().copied().map(GraphSetValue::Column));
        let Some(arguments) = projection(
            outer.column_types(),
            values,
            GraphSetQuantifier::Distinct,
            control,
        )?
        else {
            return Ok(None);
        };
        let joined = if let Some(spec) = source_join
            && !spec.keys().is_empty()
        {
            RowJoinSpec::new(arguments.column_types(), &right_source.types, spec.keys())
        } else {
            RowJoinSpec::cross(arguments.column_types(), &right_source.types)
        };
        let Ok(mut join) = joined else {
            return Ok(None);
        };
        if let Some(code) = source_join.and_then(RowJoinSpec::predicate) {
            charge(argument_width + right_width, control)?;
            let slots: Vec<_> = (0..argument_width)
                .chain((0..right_width).map(|column| argument_width + private_width + column))
                .collect();
            let code = rebound(code, &slots, control)?;
            let Ok(selected) = join.with_predicate(&code) else {
                return Ok(None);
            };
            join = selected;
        }
        // Restore the original body frame before running its unchanged VM
        // expressions. The invocation key is carried as a private suffix.
        charge(argument_width + right_width + private_width, control)?;
        let values = (0..argument_width)
            .chain(argument_width + private_width..argument_width + private_width + right_width)
            .chain(argument_width..argument_width + private_width)
            .map(GraphSetValue::Column)
            .collect();
        let input_types: Vec<_> = join.column_types().collect();
        let Some(frame) = project(&input_types, values, control)? else {
            return Ok(None);
        };
        let Some((mut body, None)) =
            count::summary_steps(frame, stages, &restored, key_width, control)?
        else {
            return Ok(None);
        };
        let width = right.types.len();
        if !restored.is_empty() {
            // Restored originals have served their last body projection. The
            // window and restoration join consume just the invocation key.
            let types = body.last().expect("body frame").column_types();
            charge(width + key_width, control)?;
            let values = (0..width + key_width).map(GraphSetValue::Column).collect();
            let Some(output) = project(types, values, control)? else {
                return Ok(None);
            };
            body.push(output);
        }
        let types = body.last().expect("body frame").column_types();
        let Some((restore, output)) = restoration(left, right, *kind, &outer, types, control)?
        else {
            return Ok(None);
        };
        Ok(Some(MaintainedDistinctApply {
            left,
            right: right_source,
            outer,
            arguments,
            join,
            body,
            restore,
            output,
        }))
    }

    /// Prove an unpaged Inner/Optional Apply whose body combines row-local or
    /// aggregate branches through UNION or UNION ALL. Each complete source
    /// retains the ordinary keyed-Apply effect proof and host admission. All
    /// branch expressions are downstream of active arguments, including a
    /// sibling with no imports or a source-free body.
    ///
    /// Preserve the binary tree and quantifiers, then restore outer occurrence
    /// weights once. The shared key includes ALL declared imports, not merely
    /// the slots used by an individual branch. NULLs, nested values and scoped
    /// restoration keep the same exact identity contract as a single body.
    /// Only transparent scopes and positional identity ALL projections may
    /// wrap a union. Aggregate arms retain their complete grouping, empty/HAVING
    /// completion, collection-order and input-page proofs. Nested-call,
    /// reader/ordinal, terminal order/page and arbitrary post-union stages
    /// retain their existing refusals.
    pub fn incremental_apply_union_with_control<E>(
        &self,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<Option<MaintainedUnionApply<'_>>, E> {
        control(GlaExecutionEvent::Work)?;
        if !self.unadorned_incremental_node() {
            return Ok(None);
        }
        let SetNode::Apply {
            left,
            right,
            imports,
            kind,
        } = &self.node
        else {
            return Ok(None);
        };
        if matches!(kind, ApplyKind::Collect { .. }) {
            return Ok(None);
        }
        let root = union_input(right, control)?;
        if !root.unadorned_incremental_node()
            || !matches!(
                root.node,
                SetNode::Binary {
                    operation: GraphSetOperation::Union,
                    ..
                }
            )
        {
            return Ok(None);
        }
        let Some(outer) = keyed_outer(&left.types, imports, control)? else {
            return Ok(None);
        };
        let Some(body) = self.union_body_with_control(root, &outer, control)? else {
            return Ok(None);
        };
        charge(
            right.types.len() + outer.column_types().len() - left.types.len(),
            control,
        )?;
        let types: Vec<_> = right
            .types
            .iter()
            .chain(&outer.column_types()[left.types.len()..])
            .copied()
            .collect();
        let Some((restore, output)) = restoration(left, right, *kind, &outer, &types, control)?
        else {
            return Ok(None);
        };
        Ok(Some(MaintainedUnionApply {
            left,
            outer,
            body,
            restore,
            output,
        }))
    }

    fn union_body_with_control<'a, E>(
        &'a self,
        query: &'a PreparedGraphSet,
        outer: &RowProjectionSpec,
        control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
    ) -> Result<Option<MaintainedUnionBody<'a>>, E> {
        let query = union_input(query, control)?;
        if !query.unadorned_incremental_node() {
            return Ok(None);
        }
        if let SetNode::Binary {
            operation: GraphSetOperation::Union,
            quantifier,
            left,
            right,
        } = &query.node
        {
            let Some(left) = self.union_body_with_control(left, outer, control)? else {
                return Ok(None);
            };
            let Some(right) = self.union_body_with_control(right, outer, control)? else {
                return Ok(None);
            };
            charge(2, control)?;
            return Ok(Some(MaintainedUnionBody::Union {
                quantifier: *quantifier,
                left: Box::new(left),
                right: Box::new(right),
            }));
        }
        if let Some(arm) = self.filtered_aggregate_body_with_control(Some(query), control)? {
            charge(outer.column_types().len(), control)?;
            if &arm.outer != outer {
                return Ok(None);
            }
            control(GlaExecutionEvent::ScratchEntry)?;
            return Ok(Some(MaintainedUnionBody::Aggregate(Box::new(arm))));
        }
        let Some(arm) = self.keyed_apply_body_with_control(Some(query), None, control)? else {
            return Ok(None);
        };
        charge(outer.column_types().len(), control)?;
        if &arm.outer != outer {
            return Ok(None);
        }
        control(GlaExecutionEvent::ScratchEntry)?;
        Ok(Some(MaintainedUnionBody::Arm(Box::new(
            MaintainedUnionArm {
                right: arm.right,
                arguments: arm.arguments,
                join: arm.join,
                body: arm.body,
            },
        ))))
    }
}

#[cfg(test)]
mod tests;
