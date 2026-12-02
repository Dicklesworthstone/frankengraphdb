//! Relationship MERGE actions over the occurrence bag of a chained write.
//!
//! The ordinary MERGE definition owns endpoint identity and exact matching.
//! These clauses own only property assignments to each resolved relationship.

mod provenance;

use crate::algebra::GraphValueRow;
use crate::{
    GraphEdgeUpsertAction, GraphEdgeUpsertBranch, GraphEdgeUpsertBuildError, GraphEdgeUpsertValue,
    GraphIntegerExpression, GraphSetColumnType, GraphVertexMergeRowInput,
    MAX_GRAPH_EDGE_UPSERT_ACTIONS, PreparedGraphEdgeMerge,
};
use fgdb_delta_types::PropertyKeyId;
use std::collections::BTreeSet;

/// A value computed from the carried row by the shared native value compiler.
#[derive(Clone, PartialEq, Eq)]
pub struct GraphEdgeMergeRowComputed(pub(crate) crate::GraphVertexMergeRowComputed);

impl GraphEdgeMergeRowComputed {
    /// Admit and evaluate the row value as an ordinary stored property value.
    /// `None` is a value outside the stored-property domain.
    pub fn written<C>(
        &self,
        row: &GraphValueRow,
        control: &mut impl FnMut(crate::GlaExecutionEvent) -> Result<(), C>,
    ) -> Result<Option<fgdb_types::CanonicalPropertyValue>, crate::GraphIntegerEvaluationError<C>>
    {
        self.0.written(row, control)
    }

    /// As [`Self::written`], with the host's point reader at the same frozen
    /// input cut as the carried row. An open element's `x.key` must observe
    /// that cut even after an earlier occurrence has changed the property.
    /// Source and control failures retain the caller's original error type.
    pub fn written_with_elements<C>(
        &self,
        row: &GraphValueRow,
        control: &mut impl FnMut(crate::GlaExecutionEvent) -> Result<(), C>,
        elements: &mut impl crate::GraphElementReader<C>,
    ) -> Result<Option<fgdb_types::CanonicalPropertyValue>, crate::GraphIntegerEvaluationError<C>>
    {
        let value = self.0.value_with_elements(row, control, elements)?;
        // Evaluation produced an owned GraphValue. Conversion makes another
        // stored-value copy; admit its payload before that copy allocates.
        // Inline scalars need no payload allocation. Lists also allocate their
        // nested cells, as counted by the shared native value representation.
        if let crate::algebra::GraphValue::Scalar(scalar) = &value {
            crate::algebra_exec::charge_payload(scalar, &mut |event| {
                control(event)?;
                control(crate::GlaExecutionEvent::ScratchEntry)
            })
            .map_err(crate::GraphIntegerEvaluationError::Control)?;
        } else if matches!(&value, crate::algebra::GraphValue::List(_)) {
            for _ in 0..value.payload_units() {
                control(crate::GlaExecutionEvent::Work)
                    .map_err(crate::GraphIntegerEvaluationError::Control)?;
                control(crate::GlaExecutionEvent::ScratchEntry)
                    .map_err(crate::GraphIntegerEvaluationError::Control)?;
            }
        }
        Ok(value.to_written_property())
    }

    /// As [`Self::written_with_elements`], keeping the evaluated value: a
    /// copied property map (`r = a`, `r += m`) is read entry by entry.
    pub fn value_with_elements<C>(
        &self,
        row: &GraphValueRow,
        control: &mut impl FnMut(crate::GlaExecutionEvent) -> Result<(), C>,
        elements: &mut impl crate::GraphElementReader<C>,
    ) -> Result<crate::algebra::GraphValue, crate::GraphIntegerEvaluationError<C>> {
        self.0.value_with_elements(row, control, elements)
    }
}

/// One assignment in a simultaneous ON or trailing SET clause.
#[derive(Clone, PartialEq, Eq)]
pub enum GraphEdgeMergeRowAction {
    /// A scalar or stored constant. Expression and Composite values are
    /// rejected by preparation; row expressions use the explicit input frame.
    Edge(GraphEdgeUpsertAction<GraphEdgeUpsertValue>),
    /// Remove every visible relationship property outside `keep`. The key
    /// set is sorted and unique and contains every edge assignment in the
    /// same simultaneous clause. Actual removals spend the effect allowance.
    ClearProperties { keep: Vec<PropertyKeyId> },
    /// `r = m` or `r += m` over a map the row computes; `r = a` reads the
    /// element `a`'s properties (fgdb-at06q). Each entry is one assignment
    /// whose name resolves through `names`, the statement catalog's
    /// injective names in byte order, and NULL unsets. `replace` also unsets
    /// every visible relationship property the map omits. It is the
    /// clause's only relationship assignment, so no entry can compete with
    /// another; every actual write spends the effect allowance.
    Properties {
        value: GraphEdgeMergeRowComputed,
        replace: bool,
        names: std::sync::Arc<[(Box<str>, PropertyKeyId)]>,
    },
    Expression {
        key: PropertyKeyId,
        inputs: Vec<GraphVertexMergeRowInput>,
        value: GraphIntegerExpression,
    },
    Value {
        key: PropertyKeyId,
        /// None borrows the original carried row. Some constructs the native
        /// value VM's explicit property/column frame for the selected clause.
        inputs: Option<Vec<GraphVertexMergeRowInput>>,
        value: GraphEdgeMergeRowComputed,
    },
    /// `v.key = value` on the vertex in input column `column` (an endpoint
    /// or another vertex the row carries), not on the relationship. The
    /// value uses the same clause-local property/column frame as `Value`.
    RowVertex {
        column: usize,
        key: PropertyKeyId,
        /// None borrows the carried row; Some freezes selected-edge fields
        /// and original row columns before any simultaneous assignment.
        inputs: Option<Vec<GraphVertexMergeRowInput>>,
        value: GraphEdgeMergeRowComputed,
    },
}

impl GraphEdgeMergeRowAction {
    /// After the complete input relation proves vertex/stored-value origins,
    /// action frames contain only those columns and the selected edge's stored
    /// properties at the current clause cut. Constants embedded only in an
    /// action still need the same recursive proof, including lazy branches.
    /// A vertex assignment could change later endpoint selection and refuses.
    pub(crate) fn is_prepared_unwind_action(&self) -> bool {
        match self {
            Self::Edge(action) => matches!(
                action.value,
                GraphEdgeUpsertValue::Literal(_) | GraphEdgeUpsertValue::Stored(_)
            ),
            Self::ClearProperties { .. } | Self::Expression { .. } => true,
            Self::Value { value, .. } | Self::Properties { value, .. } => {
                value.0.0.preserves_vertex_input()
            }
            Self::RowVertex { .. } => false,
        }
    }

    #[must_use]
    pub const fn key(&self) -> Option<PropertyKeyId> {
        match self {
            Self::Edge(action) => Some(action.key),
            Self::Expression { key, .. }
            | Self::Value { key, .. }
            | Self::RowVertex { key, .. } => Some(*key),
            Self::ClearProperties { .. } | Self::Properties { .. } => None,
        }
    }

    /// The input column of the vertex this assignment writes, or `None`
    /// when it writes the merged relationship.
    #[must_use]
    pub const fn vertex_column(&self) -> Option<usize> {
        match self {
            Self::RowVertex { column, .. } => Some(*column),
            Self::Edge(_)
            | Self::Expression { .. }
            | Self::Value { .. }
            | Self::ClearProperties { .. }
            | Self::Properties { .. } => None,
        }
    }
}

impl core::fmt::Debug for GraphEdgeMergeRowAction {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Edge(_) => "Edge([REDACTED])",
            Self::ClearProperties { .. } => "ClearProperties([REDACTED])",
            Self::Properties { .. } => "Properties([REDACTED])",
            Self::Expression { .. } => "Expression([REDACTED])",
            Self::Value { .. } => "Value([REDACTED])",
            Self::RowVertex { .. } => "RowVertex([REDACTED])",
        })
    }
}

/// Only the selected ON clause runs, followed by the common SET clause.
/// Every input occurrence resolves again after the previous occurrence's
/// actions, and every parallel match receives its own selected clauses.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct GraphEdgeMergeRowActions {
    pub on_match: Vec<GraphEdgeMergeRowAction>,
    pub on_create: Vec<GraphEdgeMergeRowAction>,
    pub after: Vec<GraphEdgeMergeRowAction>,
}

/// A row-fed relationship MERGE with occurrence-preserving property actions.
#[derive(Clone, PartialEq, Eq)]
pub struct PreparedGraphEdgeUpsertRows {
    merge: PreparedGraphEdgeMerge,
    actions: GraphEdgeMergeRowActions,
}

impl core::fmt::Debug for PreparedGraphEdgeUpsertRows {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedGraphEdgeUpsertRows")
            .field("actions", &self.actions)
            .field("definition", &"[REDACTED]")
            .finish()
    }
}

impl PreparedGraphEdgeUpsertRows {
    /// Validate every branch's input frame and clause-local target uniqueness
    /// (one assignment per element and key). Reassigning a property in the
    /// later SET remains a distinct action.
    pub fn prepare(
        merge: PreparedGraphEdgeMerge,
        actions: GraphEdgeMergeRowActions,
    ) -> Result<Self, GraphEdgeUpsertBuildError> {
        let mut types = merge.input_column_types();
        // The native owner validates endpoint identities before any branch
        // runs. Refine their action domain without changing the MERGE input
        // relation or the reader's original-column provenance.
        types[merge.source_column()] = GraphSetColumnType::Vertex;
        types[merge.destination_column()] = GraphSetColumnType::Vertex;
        let new_endpoints: Vec<_> = merge.unbound_columns().collect();
        for (branch, selected) in [
            (GraphEdgeUpsertBranch::Match, &actions.on_match),
            (GraphEdgeUpsertBranch::Create, &actions.on_create),
        ] {
            let observed = selected.len().saturating_add(actions.after.len());
            if observed > MAX_GRAPH_EDGE_UPSERT_ACTIONS {
                return Err(GraphEdgeUpsertBuildError::TooManyActions {
                    branch,
                    limit: MAX_GRAPH_EDGE_UPSERT_ACTIONS,
                    observed,
                });
            }
            for clause in [selected, &actions.after] {
                let mut keys = BTreeSet::new();
                let mut replacement = None;
                let mut copied = None;
                for (action, assignment) in clause.iter().enumerate() {
                    if let Some(key) = assignment.key()
                        && !keys.insert((assignment.vertex_column(), key))
                    {
                        return Err(GraphEdgeUpsertBuildError::DuplicateProperty { branch });
                    }
                    let valid = match assignment {
                        GraphEdgeMergeRowAction::ClearProperties { keep } => {
                            if replacement.is_some()
                                || keep.len() > MAX_GRAPH_EDGE_UPSERT_ACTIONS
                                || keep.windows(2).any(|keys| keys[0] >= keys[1])
                            {
                                return Err(GraphEdgeUpsertBuildError::PropertyReplacement {
                                    branch,
                                    action,
                                });
                            }
                            replacement = Some((action, keep));
                            true
                        }
                        GraphEdgeMergeRowAction::Properties { value, names, .. } => {
                            if copied.is_some()
                                || names.windows(2).any(|names| names[0].0 >= names[1].0)
                            {
                                return Err(GraphEdgeUpsertBuildError::PropertyReplacement {
                                    branch,
                                    action,
                                });
                            }
                            copied = Some(action);
                            matches!(
                                crate::GraphSetProjection::admit_output(&value.0.0, &types, action),
                                Ok(GraphSetColumnType::Stored | GraphSetColumnType::Any)
                            )
                        }
                        GraphEdgeMergeRowAction::Edge(action) => matches!(
                            action.value,
                            GraphEdgeUpsertValue::Literal(_) | GraphEdgeUpsertValue::Stored(_)
                        ),
                        GraphEdgeMergeRowAction::Expression { inputs, value, .. } => {
                            if inputs.len() > MAX_GRAPH_EDGE_UPSERT_ACTIONS {
                                return Err(GraphEdgeUpsertBuildError::TooManyInputs {
                                    branch,
                                    action,
                                    limit: MAX_GRAPH_EDGE_UPSERT_ACTIONS,
                                    observed: inputs.len(),
                                });
                            }
                            inputs.iter().all(|input| match input {
                                GraphVertexMergeRowInput::Property(_) => true,
                                GraphVertexMergeRowInput::Column(column) => matches!(
                                    types.get(*column),
                                    Some(
                                        GraphSetColumnType::Scalar
                                            | GraphSetColumnType::Stored
                                            | GraphSetColumnType::Any
                                    )
                                ),
                            }) && !value
                                .referenced_columns()
                                .any(|column| column >= inputs.len())
                                && value.referenced_locals().next().is_none()
                        }
                        GraphEdgeMergeRowAction::Value { inputs, value, .. }
                        | GraphEdgeMergeRowAction::RowVertex { inputs, value, .. } => {
                            // Open carried targets are checked again by the
                            // native host. NULL skips the complete assignment.
                            let target_valid = assignment.vertex_column().is_none_or(|column| {
                                matches!(
                                    types.get(column),
                                    Some(GraphSetColumnType::Vertex | GraphSetColumnType::Any)
                                )
                            });
                            let frame;
                            let schema = if let Some(inputs) = inputs {
                                if inputs.len() > MAX_GRAPH_EDGE_UPSERT_ACTIONS {
                                    return Err(GraphEdgeUpsertBuildError::TooManyInputs {
                                        branch,
                                        action,
                                        limit: MAX_GRAPH_EDGE_UPSERT_ACTIONS,
                                        observed: inputs.len(),
                                    });
                                }
                                frame = inputs
                                    .iter()
                                    .map(|input| match input {
                                        GraphVertexMergeRowInput::Property(_) => {
                                            Some(GraphSetColumnType::Stored)
                                        }
                                        GraphVertexMergeRowInput::Column(column) => {
                                            types.get(*column).copied()
                                        }
                                    })
                                    .collect::<Option<Vec<_>>>()
                                    .ok_or(GraphEdgeUpsertBuildError::InvalidExpressionInput {
                                        branch,
                                        action,
                                    })?;
                                &frame[..]
                            } else {
                                &types[..]
                            };
                            target_valid
                                && matches!(
                                    crate::GraphSetProjection::admit_output(
                                        &value.0.0, schema, action
                                    ),
                                    Ok(GraphSetColumnType::Scalar
                                        | GraphSetColumnType::Stored
                                        | GraphSetColumnType::List
                                        | GraphSetColumnType::Any)
                                )
                        }
                    };
                    if !valid {
                        return Err(GraphEdgeUpsertBuildError::InvalidExpressionInput {
                            branch,
                            action,
                        });
                    }
                    // The native schema check above bounds the expression
                    // before the preparation-only provenance walk visits it.
                    let provenance_valid = match assignment {
                        GraphEdgeMergeRowAction::Value {
                            inputs: Some(inputs),
                            value,
                            ..
                        }
                        | GraphEdgeMergeRowAction::RowVertex {
                            inputs: Some(inputs),
                            value,
                            ..
                        } => {
                            // The VM names frame cells; the source reader names
                            // original columns. Preserve all newly bound endpoint
                            // aliases, including repeated cells, in this walk.
                            let endpoints = inputs
                                .iter()
                                .enumerate()
                                .filter_map(|(at, input)| match input {
                                    GraphVertexMergeRowInput::Column(column)
                                        if new_endpoints.contains(column) =>
                                    {
                                        Some(at)
                                    }
                                    _ => None,
                                })
                                .collect::<Vec<_>>();
                            provenance::direct_endpoint_reads(&value.0.0, &endpoints)
                        }
                        GraphEdgeMergeRowAction::Value { value, .. }
                        | GraphEdgeMergeRowAction::RowVertex { value, .. }
                        | GraphEdgeMergeRowAction::Properties { value, .. } => {
                            provenance::direct_endpoint_reads(&value.0.0, &new_endpoints)
                        }
                        _ => true,
                    };
                    if !provenance_valid {
                        return Err(GraphEdgeUpsertBuildError::InvalidExpressionInput {
                            branch,
                            action,
                        });
                    }
                }
                if let Some((action, keep)) = replacement
                    && keys
                        .iter()
                        .any(|(vertex, key)| vertex.is_none() && keep.binary_search(key).is_err())
                {
                    return Err(GraphEdgeUpsertBuildError::PropertyReplacement { branch, action });
                }
                // A copied map's entries are known only per row, so no other
                // relationship assignment or replacement may share its clause.
                if let Some(action) = copied
                    && (replacement.is_some() || keys.iter().any(|(vertex, _)| vertex.is_none()))
                {
                    return Err(GraphEdgeUpsertBuildError::PropertyReplacement { branch, action });
                }
            }
        }
        Ok(Self { merge, actions })
    }

    #[must_use]
    pub fn merge(&self) -> &PreparedGraphEdgeMerge {
        &self.merge
    }

    /// Whether this step's actions preserve each bound pair's match keys.
    /// The native collector must still evaluate every row's keys and use its
    /// query-equality encoding; different keys have different target sets.
    ///
    /// Named non-key relationship assignments and carried-vertex property
    /// assignments preserve edge identity, topology and endpoint labels. The
    /// original input rows are already selected. Whole-map writes and clears
    /// are not proved here, nor are newly introduced endpoints. A row whose
    /// evaluated key is non-reflexive must retain native resolution.
    #[must_use]
    pub fn preserves_match_targets(&self) -> bool {
        self.merge.shares_pair_outcomes()
            && self
                .actions
                .on_match
                .iter()
                .chain(&self.actions.on_create)
                .chain(&self.actions.after)
                .all(|action| {
                    let key = match action {
                        GraphEdgeMergeRowAction::Edge(action) => action.key,
                        GraphEdgeMergeRowAction::Expression { key, .. }
                        | GraphEdgeMergeRowAction::Value { key, .. } => *key,
                        GraphEdgeMergeRowAction::RowVertex { .. } => return true,
                        GraphEdgeMergeRowAction::ClearProperties { .. }
                        | GraphEdgeMergeRowAction::Properties { .. } => return false,
                    };
                    self.merge.property_keys().all(|matched| matched != key)
                })
    }

    #[must_use]
    pub fn actions(&self) -> &GraphEdgeMergeRowActions {
        &self.actions
    }

    #[must_use]
    pub fn action_count(&self, branch: GraphEdgeUpsertBranch) -> usize {
        let selected = match branch {
            GraphEdgeUpsertBranch::NoInput => return 0,
            GraphEdgeUpsertBranch::Match => &self.actions.on_match,
            GraphEdgeUpsertBranch::Create => &self.actions.on_create,
        };
        selected
            .iter()
            .chain(&self.actions.after)
            .filter(|action| {
                !matches!(
                    action,
                    GraphEdgeMergeRowAction::ClearProperties { .. }
                        | GraphEdgeMergeRowAction::Properties { .. }
                )
            })
            .count()
    }

    /// Bind identities, input positions, branch order and action bytecode to
    /// one deterministic definition. Values remain redacted by Debug.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        fn field(bytes: &mut Vec<u8>, value: &[u8]) {
            bytes.extend_from_slice(&(value.len() as u64).to_be_bytes());
            bytes.extend_from_slice(value);
        }
        let mut bytes = b"fgdb:edge-upsert-rows:v1\0".to_vec();
        field(&mut bytes, &self.merge.canonical_bytes());
        for clause in [
            &self.actions.on_match,
            &self.actions.on_create,
            &self.actions.after,
        ] {
            bytes.extend_from_slice(&(clause.len() as u64).to_be_bytes());
            for action in clause {
                // The new tag 5 uses the otherwise ordinary key slot as a
                // canonical zero prefix; it does not address property zero.
                bytes.extend_from_slice(&action.key().map_or(0, |key| key.0).to_be_bytes());
                match action {
                    GraphEdgeMergeRowAction::ClearProperties { keep } => {
                        bytes.push(5);
                        bytes.extend_from_slice(&(keep.len() as u64).to_be_bytes());
                        for key in keep {
                            bytes.extend_from_slice(&key.0.to_be_bytes());
                        }
                    }
                    // Tag 6 binds the map value and every name it may
                    // resolve through, since those names decide the keys.
                    GraphEdgeMergeRowAction::Properties {
                        value,
                        replace,
                        names,
                    } => {
                        bytes.push(6);
                        bytes.push(u8::from(*replace));
                        let mut encoded = Vec::new();
                        value.0.0.append_canonical_bytes(&mut encoded);
                        field(&mut bytes, &encoded);
                        bytes.extend_from_slice(&(names.len() as u64).to_be_bytes());
                        for (name, key) in names.iter() {
                            field(&mut bytes, name.as_bytes());
                            bytes.extend_from_slice(&key.0.to_be_bytes());
                        }
                    }
                    GraphEdgeMergeRowAction::Edge(action) => match &action.value {
                        GraphEdgeUpsertValue::Literal(value) => {
                            bytes.push(0);
                            field(&mut bytes, value.canonical_bytes());
                        }
                        GraphEdgeUpsertValue::Stored(value) => match value.encode() {
                            Ok(value) => {
                                bytes.push(1);
                                field(&mut bytes, &value);
                            }
                            Err(_) => bytes.push(255),
                        },
                        // Preparation rejects these variants.
                        GraphEdgeUpsertValue::Expression { .. }
                        | GraphEdgeUpsertValue::Composite { .. } => bytes.push(254),
                    },
                    GraphEdgeMergeRowAction::Expression { inputs, value, .. } => {
                        bytes.push(2);
                        bytes.extend_from_slice(&(inputs.len() as u64).to_be_bytes());
                        for input in inputs {
                            match input {
                                GraphVertexMergeRowInput::Property(key) => {
                                    bytes.push(0);
                                    bytes.extend_from_slice(&key.0.to_be_bytes());
                                }
                                GraphVertexMergeRowInput::Column(column) => {
                                    bytes.push(1);
                                    bytes.extend_from_slice(&(*column as u64).to_be_bytes());
                                }
                            }
                        }
                        field(&mut bytes, &value.canonical_bytes());
                    }
                    GraphEdgeMergeRowAction::Value { inputs, value, .. } => {
                        if let Some(inputs) = inputs {
                            bytes.push(7);
                            bytes.extend_from_slice(&(inputs.len() as u64).to_be_bytes());
                            for input in inputs {
                                match input {
                                    GraphVertexMergeRowInput::Property(key) => {
                                        bytes.push(0);
                                        bytes.extend_from_slice(&key.0.to_be_bytes());
                                    }
                                    GraphVertexMergeRowInput::Column(column) => {
                                        bytes.push(1);
                                        bytes.extend_from_slice(&(*column as u64).to_be_bytes());
                                    }
                                }
                            }
                        } else {
                            // Preserve the row-only value transcript exactly.
                            bytes.push(3);
                        }
                        let mut encoded = Vec::new();
                        value.0.0.append_canonical_bytes(&mut encoded);
                        field(&mut bytes, &encoded);
                    }
                    GraphEdgeMergeRowAction::RowVertex {
                        column,
                        inputs,
                        value,
                        ..
                    } => {
                        // Keep the original row-only transcript. The new arm
                        // also binds every field and original row coordinate.
                        bytes.push(if inputs.is_some() { 8 } else { 4 });
                        bytes.extend_from_slice(&(*column as u64).to_be_bytes());
                        if let Some(inputs) = inputs {
                            bytes.extend_from_slice(&(inputs.len() as u64).to_be_bytes());
                            for input in inputs {
                                match input {
                                    GraphVertexMergeRowInput::Property(key) => {
                                        bytes.push(0);
                                        bytes.extend_from_slice(&key.0.to_be_bytes());
                                    }
                                    GraphVertexMergeRowInput::Column(column) => {
                                        bytes.push(1);
                                        bytes.extend_from_slice(&(*column as u64).to_be_bytes());
                                    }
                                }
                            }
                        }
                        let mut encoded = Vec::new();
                        value.0.0.append_canonical_bytes(&mut encoded);
                        field(&mut bytes, &encoded);
                    }
                }
            }
        }
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algebra::GraphValue;
    use crate::{
        GqlParameters, GraphSymbol, GraphSymbolKind, GraphWriteChainStep, PreparedGraphWriteChain,
        PreparedGraphWriteChainText,
    };
    use fgdb_delta_types::{ElementId, LabelId, RelationId};
    use fgdb_types::{CanonicalPropertyValue, CanonicalScalar, EId, VId};

    const R: RelationId = RelationId(1);
    const P: PropertyKeyId = PropertyKeyId(1);
    const Q: PropertyKeyId = PropertyKeyId(2);

    fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        match (kind, name) {
            (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(R)),
            (GraphSymbolKind::Relation, "S") => Some(GraphSymbol::Relation(RelationId(2))),
            (GraphSymbolKind::Label, "A" | "Visible") => Some(GraphSymbol::Label(LabelId(1))),
            (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(P)),
            (GraphSymbolKind::Property, "q") => Some(GraphSymbol::Property(Q)),
            (GraphSymbolKind::Property, "secret") => Some(GraphSymbol::Property(PropertyKeyId(3))),
            _ => None,
        }
    }

    fn scalar(value: i64) -> GraphValue {
        GraphValue::Scalar(CanonicalScalar::Int(value))
    }

    fn bound(text: &str, parameters: &GqlParameters) -> PreparedGraphWriteChain {
        assert!(PreparedGraphWriteChainText::is_chain(text).unwrap());
        let parsed = PreparedGraphWriteChainText::prepare(text, R, symbols).unwrap();
        let bound = parsed.bind_parameters(parameters).unwrap();
        assert_eq!(parsed.returns_rows(), bound.returns_rows());
        bound
    }

    fn definition(step: &GraphWriteChainStep) -> &PreparedGraphEdgeUpsertRows {
        match step {
            GraphWriteChainStep::EdgeUpsert(upsert)
            | GraphWriteChainStep::EdgeUpsertRows { upsert, .. }
            | GraphWriteChainStep::EdgeUpsertQuery { upsert, .. } => upsert,
            _ => panic!("expected action-bearing relationship MERGE"),
        }
    }

    #[test]
    fn relationship_replacement_uses_rows_and_checks_simultaneous_keep_sets() {
        for prefix in [
            "MATCH (a:A), (b:A)",
            "MATCH (a:A), (b:A) WITH a,b",
            "UNWIND [1] AS x MATCH (a:A), (b:A)",
        ] {
            let program = bound(
                &format!(
                    "{prefix} MERGE (a)-[r:R]->(b) ON MATCH SET r = {{q:r.p}}, r.p = r.q SET r = {{}}"
                ),
                &GqlParameters::new(),
            );
            let upsert = definition(program.steps().last().unwrap());
            assert!(upsert.actions().on_match.iter().any(|action| matches!(
                action, GraphEdgeMergeRowAction::ClearProperties { keep } if keep == &[P, Q]
            )));
            assert!(matches!(&upsert.actions().after[..],
                [GraphEdgeMergeRowAction::ClearProperties { keep }] if keep.is_empty()
            ));
            assert_eq!(upsert.action_count(GraphEdgeUpsertBranch::Match), 2);
            assert_eq!(upsert.action_count(GraphEdgeUpsertBranch::Create), 0);
            let bytes = upsert.canonical_bytes();
            for keep in [vec![Q, P], vec![P, P], vec![], vec![P]] {
                let mut actions = upsert.actions().clone();
                let replacement = actions
                    .on_match
                    .iter_mut()
                    .find(|action| {
                        matches!(action, GraphEdgeMergeRowAction::ClearProperties { .. })
                    })
                    .unwrap();
                *replacement = GraphEdgeMergeRowAction::ClearProperties { keep };
                assert!(matches!(
                    PreparedGraphEdgeUpsertRows::prepare(upsert.merge().clone(), actions),
                    Err(GraphEdgeUpsertBuildError::PropertyReplacement { .. })
                ));
            }
            let mut twice = upsert.actions().clone();
            twice
                .on_match
                .push(GraphEdgeMergeRowAction::ClearProperties { keep: vec![P, Q] });
            assert!(matches!(
                PreparedGraphEdgeUpsertRows::prepare(upsert.merge().clone(), twice),
                Err(GraphEdgeUpsertBuildError::PropertyReplacement { .. })
            ));
            // The clear may appear anywhere in a typed simultaneous clause;
            // its valid keep set prevents action-vector order changing effects.
            let mut reordered = upsert.actions().clone();
            reordered.on_match.rotate_right(1);
            let admitted =
                PreparedGraphEdgeUpsertRows::prepare(upsert.merge().clone(), reordered).unwrap();
            assert_ne!(admitted.canonical_bytes(), bytes);
        }
        assert!(
            PreparedGraphWriteChainText::is_chain(
                "UNWIND $rows AS row MATCH (a:A {p:row.p}), (b:A {p:row.q}) \
             MERGE (a)-[r:R]->(b) SET r = {p:row.p}"
            )
            .unwrap()
        );
        assert!(
            PreparedGraphWriteChainText::prepare(
                "MATCH (a:A), (b:A) MERGE (a)-[r:R]->(b) ON MATCH SET r.p = 1, r = {}",
                R,
                symbols,
            )
            .is_err()
        );
    }

    #[test]
    fn parameter_map_actions_bind_shared_values_and_keep_return_metadata() {
        let row = GraphValue::map(vec![
            ("s".into(), scalar(1)),
            ("d".into(), scalar(2)),
            ("w".into(), scalar(7)),
        ])
        .unwrap();
        let parameters = GqlParameters::new()
            .with_list("rows", vec![row.clone()])
            .unwrap()
            .with_int64("tail", 9)
            .unwrap();
        let text = "UNWIND $rows AS row MERGE (a:A {p:row.s}) \
                    MERGE (b:A {p:row.d}) MERGE (a)-[e:R]->(b) \
                    ON CREATE SET e.p=row.w ON MATCH SET e.p=row.w \
                    SET e.q=$tail RETURN e.p AS weight,e.q AS tail \
                    ORDER BY weight LIMIT 1";
        let parsed = PreparedGraphWriteChainText::prepare(text, R, symbols).unwrap();
        assert_eq!(parsed.parameter_schema().len(), 2);
        let program = parsed.bind_parameters(&parameters).unwrap();
        let last = program.steps().last().unwrap();
        assert!(matches!(last, GraphWriteChainStep::EdgeUpsertQuery { .. }));
        assert_eq!(program.columns(), &["weight", "tail"]);
        assert!(program.returns_rows());
        let upsert = definition(last);
        assert_eq!(upsert.action_count(GraphEdgeUpsertBranch::Create), 2);
        assert_eq!(upsert.action_count(GraphEdgeUpsertBranch::Match), 2);
        assert_eq!(upsert.action_count(GraphEdgeUpsertBranch::NoInput), 0);
        let input = GraphValueRow::from_owned_values(vec![
            row.clone(),
            GraphValue::Vertex(VId(11)),
            GraphValue::Vertex(VId(12)),
        ]);
        for actions in [&upsert.actions().on_create, &upsert.actions().on_match] {
            let GraphEdgeMergeRowAction::Value {
                key,
                inputs: None,
                value,
            } = &actions[0]
            else {
                panic!("row.w must use the shared row-value compiler");
            };
            assert_eq!(*key, P);
            assert_eq!(
                value.written(&input, &mut |_| Ok::<_, ()>(())).unwrap(),
                Some(CanonicalScalar::Int(7).into()),
            );
        }
        let changed = GqlParameters::new()
            .with_list("rows", vec![row])
            .unwrap()
            .with_int64("tail", 10)
            .unwrap();
        let changed = parsed.bind_parameters(&changed).unwrap();
        assert_ne!(
            upsert.canonical_bytes(),
            definition(changed.steps().last().unwrap()).canonical_bytes(),
        );
    }

    #[test]
    fn carried_vertices_are_assignment_targets_of_their_own() {
        // TCK Merge6 [1]: an anonymous relationship's ON clause writes an
        // endpoint (fgdb-at06q).
        let targets = |text: &str| {
            let program = bound(text, &GqlParameters::new());
            let upsert = definition(&program.steps()[0]).clone();
            let target = |actions: &[GraphEdgeMergeRowAction]| {
                actions
                    .iter()
                    .map(|action| (action.vertex_column(), action.key().expect("assignment")))
                    .collect::<Vec<_>>()
            };
            (
                target(&upsert.actions().on_create),
                target(&upsert.actions().on_match),
                target(&upsert.actions().after),
                upsert.canonical_bytes(),
            )
        };
        let (create, matched, after, endpoint) =
            targets("MATCH (a:A), (b:A) MERGE (a)-[:R]->(b) ON CREATE SET b.p = 1");
        assert_eq!(create, [(Some(1), P)]);
        assert!(matched.is_empty() && after.is_empty());
        // The same key on the relationship and on each endpoint is three
        // assignments, not a duplicate; the trailing SET writes too.
        let (create, matched, after, _) = targets(
            "MATCH (a:A), (b:A) MERGE (a)-[r:R]->(b) \
             ON CREATE SET a.p = 1, b.p = a.p, r.p = 3 ON MATCH SET b.q = 2 SET r.q = r.p",
        );
        assert_eq!(create, [(Some(0), P), (Some(1), P), (None, P)]);
        assert_eq!(matched, [(Some(1), Q)]);
        assert_eq!(after, [(None, Q)]);
        // The definition binds which element an assignment writes.
        let (_, _, _, source) =
            targets("MATCH (a:A), (b:A) MERGE (a)-[:R]->(b) ON CREATE SET a.p = 1");
        assert_ne!(endpoint, source);
    }

    #[test]
    fn computed_endpoint_columns_admit_actions_without_erasing_target_types() {
        for endpoints in [
            "WITH ns[0] AS a, ns[1] AS b",
            "WITH head(ns) AS a, last(ns) AS b",
            "UNWIND ns AS a WITH a, a AS b",
        ] {
            let text = format!(
                "MATCH (n:A) WITH collect(n) AS ns {endpoints} \
                 MERGE (a)-[r:R]->(b) ON CREATE SET a.q=1 ON MATCH SET b.q=2"
            );
            let program = bound(&text, &GqlParameters::new());
            let upsert = definition(program.steps().last().unwrap());
            assert_eq!(upsert.actions().on_create[0].vertex_column(), Some(0));
            assert_eq!(upsert.actions().on_match[0].vertex_column(), Some(1));
            assert_eq!(
                &upsert.merge().input_column_types()[..2],
                &[GraphSetColumnType::Any, GraphSetColumnType::Any]
            );
        }
        // An explicitly scalar or relationship target is still a definition
        // error. Only an open value defers the vertex check to the native host.
        for input in ["1", "true", "[1,2]"] {
            let text = format!(
                "MATCH (a:A),(b:A) WITH a,b,{input} AS target \
                 MERGE (a)-[r:R]->(b) ON CREATE SET target.q=1"
            );
            assert!(
                PreparedGraphWriteChainText::prepare(&text, R, symbols).is_err(),
                "{text}"
            );
        }
        assert!(
            PreparedGraphWriteChainText::prepare(
                "MATCH (a)-[e:R]->(b) MERGE (a)-[r:S]->(b) ON CREATE SET e.q=1",
                R,
                symbols,
            )
            .is_err()
        );
    }

    #[test]
    fn computed_actions_have_explicit_edge_and_row_inputs_and_private_continuations() {
        let program = bound(
            "UNWIND [1,2] AS delta MERGE (a:A {p:1}) MERGE (b:A {p:2}) \
             MERGE (a)-[r:R]->(b) ON MATCH SET r.p=r.p+delta SET r.q=r.p \
             CREATE (a)-[:S]->(b)",
            &GqlParameters::new(),
        );
        assert!(!program.returns_rows());
        let step = &program.steps()[2];
        assert!(matches!(
            step,
            GraphWriteChainStep::EdgeUpsertRows { keep: 3, .. }
        ));
        let upsert = definition(step);
        let GraphEdgeMergeRowAction::Expression { key, inputs, value } =
            &upsert.actions().on_match[0]
        else {
            panic!("mixed edge and row inputs need an explicit scalar frame");
        };
        assert_eq!(*key, P);
        assert_eq!(
            inputs,
            &[
                GraphVertexMergeRowInput::Property(P),
                GraphVertexMergeRowInput::Column(0)
            ],
        );
        assert_eq!(
            value
                .evaluate_scalar_with_control(&[scalar(10), scalar(2)], &mut |_| Ok::<_, ()>(()))
                .unwrap(),
            CanonicalScalar::Int(12),
        );
        let input = GraphValueRow::from_owned_values(vec![
            scalar(2),
            GraphValue::Vertex(VId(11)),
            GraphValue::Vertex(VId(12)),
        ]);
        let continued = step
            .continuation_row_controlled(&input, ElementId::Edge(EId(20)), &mut |_| {
                Ok::<_, crate::GraphIntegerError>(())
            })
            .unwrap();
        assert_eq!(
            continued.values(),
            &[
                scalar(2),
                GraphValue::Vertex(VId(11)),
                GraphValue::Vertex(VId(12)),
                GraphValue::Edge(EId(20)),
            ],
        );
        let mut malformed = upsert.actions().clone();
        let GraphEdgeMergeRowAction::Expression { inputs, .. } = &mut malformed.on_match[0] else {
            unreachable!();
        };
        inputs[1] = GraphVertexMergeRowInput::Column(99);
        assert!(matches!(
            PreparedGraphEdgeUpsertRows::prepare(upsert.merge().clone(), malformed),
            Err(GraphEdgeUpsertBuildError::InvalidExpressionInput { .. }),
        ));
    }

    #[test]
    fn mixed_property_and_map_columns_use_the_native_value_frame() {
        let program = bound(
            "WITH {step:2} AS row MERGE (a:A {p:1}) MERGE (b:A {p:2}) \
             MERGE (a)-[r:R]->(b) ON MATCH SET r.p=r.p*10+row.step",
            &GqlParameters::new(),
        );
        let upsert = definition(program.steps().last().unwrap());
        let [
            GraphEdgeMergeRowAction::Value {
                key,
                inputs: Some(inputs),
                value,
            },
        ] = &upsert.actions().on_match[..]
        else {
            panic!("the mixed RHS must keep its explicit native frame");
        };
        assert_eq!(*key, P);
        assert_eq!(
            &inputs[..],
            &[
                GraphVertexMergeRowInput::Property(P),
                GraphVertexMergeRowInput::Column(0),
            ]
        );
        let frame = GraphValueRow::from_owned_values(vec![
            scalar(1),
            GraphValue::map(vec![("step".into(), scalar(2))]).unwrap(),
        ]);
        assert_eq!(
            value.written(&frame, &mut |_| Ok::<_, ()>(())).unwrap(),
            Some(CanonicalScalar::Int(12).into())
        );
        let bytes = upsert.canonical_bytes();
        let mut changed = upsert.actions().clone();
        let GraphEdgeMergeRowAction::Value {
            inputs: Some(inputs),
            ..
        } = &mut changed.on_match[0]
        else {
            unreachable!()
        };
        inputs[0] = GraphVertexMergeRowInput::Property(Q);
        let changed =
            PreparedGraphEdgeUpsertRows::prepare(upsert.merge().clone(), changed).unwrap();
        assert_ne!(
            bytes,
            changed.canonical_bytes(),
            "property coordinates bind the transcript"
        );
        let mut malformed = upsert.actions().clone();
        let GraphEdgeMergeRowAction::Value {
            inputs: Some(inputs),
            ..
        } = &mut malformed.on_match[0]
        else {
            unreachable!()
        };
        inputs[1] = GraphVertexMergeRowInput::Column(99);
        assert!(matches!(
            PreparedGraphEdgeUpsertRows::prepare(upsert.merge().clone(), malformed),
            Err(GraphEdgeUpsertBuildError::InvalidExpressionInput {
                branch: GraphEdgeUpsertBranch::Match,
                action: 0,
            })
        ));
        let mut oversized = upsert.actions().clone();
        let GraphEdgeMergeRowAction::Value { inputs, .. } = &mut oversized.on_match[0] else {
            unreachable!()
        };
        *inputs = Some(vec![
            GraphVertexMergeRowInput::Property(P);
            MAX_GRAPH_EDGE_UPSERT_ACTIONS + 1
        ]);
        assert!(matches!(
            PreparedGraphEdgeUpsertRows::prepare(upsert.merge().clone(), oversized),
            Err(GraphEdgeUpsertBuildError::TooManyInputs {
                branch: GraphEdgeUpsertBranch::Match, action: 0, limit, observed,
            }) if limit == MAX_GRAPH_EDGE_UPSERT_ACTIONS && observed == limit + 1
        ));
    }

    #[test]
    fn carried_vertex_actions_bind_edge_frames_and_fresh_parameter_values() {
        let text = "WITH 5 AS bump MERGE (a:A {p:1}) MERGE (b:A {p:2}) \
                    MERGE (a)-[r:R]->(b) \
                    ON CREATE SET a.q=[coalesce(r.p,0),bump,$delta] \
                    ON MATCH SET b.q=[r.p,bump,$delta]";
        let parsed = PreparedGraphWriteChainText::prepare(text, R, symbols).unwrap();
        let mut previous = None;
        for delta in [7, 9] {
            let parameters = GqlParameters::new().with_int64("delta", delta).unwrap();
            let program = parsed.bind_parameters(&parameters).unwrap();
            let upsert = definition(program.steps().last().unwrap());
            for (actions, target, property, expected) in [
                (
                    &upsert.actions().on_create,
                    1,
                    GraphValue::Scalar(CanonicalScalar::Null),
                    0,
                ),
                (&upsert.actions().on_match, 2, scalar(11), 11),
            ] {
                let [
                    GraphEdgeMergeRowAction::RowVertex {
                        column,
                        key,
                        inputs: Some(inputs),
                        value,
                    },
                ] = &actions[..]
                else {
                    panic!("carried target must own its selected-edge value frame");
                };
                assert_eq!((*column, *key), (target, Q));
                assert_eq!(
                    &inputs[..],
                    &[
                        GraphVertexMergeRowInput::Property(P),
                        GraphVertexMergeRowInput::Column(0),
                    ]
                );
                let frame = GraphValueRow::from_owned_values(vec![property, scalar(5)]);
                let expected = CanonicalPropertyValue::List(
                    fgdb_types::CanonicalList::try_new(
                        [expected, 5, delta]
                            .into_iter()
                            .map(|value| CanonicalScalar::Int(value).into())
                            .collect(),
                    )
                    .unwrap(),
                );
                assert_eq!(
                    value.written(&frame, &mut |_| Ok::<_, ()>(())).unwrap(),
                    Some(expected),
                );
            }
            let bytes = upsert.canonical_bytes();
            if let Some(previous) = previous {
                assert_ne!(
                    bytes, previous,
                    "binding must not retain representative values"
                );
            }
            previous = Some(bytes);
        }

        // A complete Boolean RHS uses the value language's comparison owner,
        // not only its arithmetic operand parser.
        let program = bound(
            "MATCH (a:A),(b:A) MERGE (a)-[r:R]->(b) \
             ON CREATE SET a.q=r.p IS NULL OR r.p > 2",
            &GqlParameters::new(),
        );
        let upsert = definition(program.steps().last().unwrap());
        let GraphEdgeMergeRowAction::RowVertex { value, .. } = &upsert.actions().on_create[0]
        else {
            panic!("carried Boolean assignment");
        };
        for (input, expected) in [
            (GraphValue::Scalar(CanonicalScalar::Null), true),
            (scalar(1), false),
            (scalar(3), true),
        ] {
            assert_eq!(
                value
                    .written(
                        &GraphValueRow::from_owned_values(vec![input]),
                        &mut |_| Ok::<_, ()>(()),
                    )
                    .unwrap(),
                Some(CanonicalScalar::Bool(expected).into()),
            );
        }
    }

    #[test]
    fn carried_vertex_frames_validate_coordinates_and_bind_the_definition() {
        let program = bound(
            "WITH {step:2} AS row MERGE (a:A {p:1}) MERGE (b:A {p:2}) \
             MERGE (a)-[r:R]->(b) ON MATCH SET a.q=r.p+row.step",
            &GqlParameters::new(),
        );
        let upsert = definition(program.steps().last().unwrap());
        let [
            GraphEdgeMergeRowAction::RowVertex {
                column,
                inputs: Some(inputs),
                value,
                ..
            },
        ] = &upsert.actions().on_match[..]
        else {
            panic!("mixed carried-target frame");
        };
        assert_eq!(*column, 1);
        assert_eq!(
            &inputs[..],
            &[
                GraphVertexMergeRowInput::Property(P),
                GraphVertexMergeRowInput::Column(0),
            ]
        );
        assert_eq!(
            value
                .written(
                    &GraphValueRow::from_owned_values(vec![
                        scalar(7),
                        GraphValue::map(vec![("step".into(), scalar(2))]).unwrap(),
                    ]),
                    &mut |_| Ok::<_, ()>(()),
                )
                .unwrap(),
            Some(CanonicalScalar::Int(9).into()),
        );
        for invalid in 0..3 {
            let mut actions = upsert.actions().clone();
            let GraphEdgeMergeRowAction::RowVertex { column, inputs, .. } =
                &mut actions.on_match[0]
            else {
                unreachable!();
            };
            match invalid {
                0 => *column = usize::MAX,
                1 => inputs.as_mut().unwrap()[1] = GraphVertexMergeRowInput::Column(usize::MAX),
                _ => {
                    *inputs = Some(vec![
                        GraphVertexMergeRowInput::Property(P);
                        MAX_GRAPH_EDGE_UPSERT_ACTIONS + 1
                    ]);
                }
            }
            assert!(PreparedGraphEdgeUpsertRows::prepare(upsert.merge().clone(), actions).is_err());
        }
        let mut actions = upsert.actions().clone();
        let GraphEdgeMergeRowAction::RowVertex {
            inputs: Some(inputs),
            ..
        } = &mut actions.on_match[0]
        else {
            unreachable!();
        };
        inputs[0] = GraphVertexMergeRowInput::Property(Q);
        let different =
            PreparedGraphEdgeUpsertRows::prepare(upsert.merge().clone(), actions).unwrap();
        assert_ne!(
            different.canonical_bytes(),
            upsert.canonical_bytes(),
            "selected-edge property coordinates must bind the action transcript",
        );
    }

    #[test]
    fn stored_conversion_debits_its_own_payload_and_preserves_control_refusal() {
        use crate::{GlaExecutionEvent, GraphIntegerEvaluationError};
        let text = GraphValue::Scalar(CanonicalScalar::ucs_basic_text(&"x".repeat(129)).unwrap());
        // 129 text bytes occupy three 64-byte quanta. The list additionally
        // copies its root cell and its two scalar cells: 3 + 1 + 2 = 6.
        for (input, conversion_units) in [
            (text.clone(), 3),
            (
                GraphValue::List(vec![text, scalar(7)].into_boxed_slice()),
                6,
            ),
        ] {
            let parameters = GqlParameters::new()
                .with_map("arg", vec![("value".into(), input.clone())])
                .unwrap();
            let statement = "WITH $arg AS row MERGE (a:A {p:1}) MERGE (b:A {p:2}) \
                 MERGE (a)-[r:R]->(b) ON MATCH SET r.p=row.value";
            assert!(PreparedGraphWriteChainText::is_chain(statement).unwrap());
            // Preparation fixes the row domain before binding sees its value.
            // The generic bound helper declares no map parameters, so its
            // default scalar domain cannot admit this row's entry postfix.
            let template = PreparedGraphWriteChainText::prepare_with_parameter_types(
                statement,
                R,
                &[("arg", crate::GqlParameterType::Map)],
                symbols,
            )
            .unwrap();
            assert_eq!(
                template.parameter_schema()[0].parameter_type,
                crate::GqlParameterType::Map
            );
            let program = template.bind_parameters(&parameters).unwrap();
            assert_eq!(template.returns_rows(), program.returns_rows());
            let upsert = definition(program.steps().last().unwrap());
            let [
                GraphEdgeMergeRowAction::Value {
                    inputs: None,
                    value,
                    ..
                },
            ] = &upsert.actions().on_match[..]
            else {
                panic!("ordinary row-value action")
            };
            let row = GraphValueRow::from_owned_values(vec![
                GraphValue::map(vec![("value".into(), input)]).unwrap(),
                GraphValue::Vertex(VId(1)),
                GraphValue::Vertex(VId(2)),
            ]);
            let mut elements =
                |_: ElementId,
                 _: PropertyKeyId|
                 -> Result<Option<fgdb_types::CanonicalPropertyValue>, u8> {
                    panic!("this compiled row value has no graph property read")
                };
            let mut evaluation = Vec::new();
            let evaluated = value
                .value_with_elements(
                    &row,
                    &mut |event| {
                        evaluation.push(event);
                        Ok::<_, u8>(())
                    },
                    &mut elements,
                )
                .unwrap();
            let expected = evaluated.to_written_property();
            let mut events = Vec::new();
            let written = value
                .written_with_elements(
                    &row,
                    &mut |event| {
                        events.push(event);
                        Ok::<_, u8>(())
                    },
                    &mut elements,
                )
                .unwrap();
            assert_eq!(written, expected);
            assert_eq!(&events[..evaluation.len()], &evaluation[..]);
            assert_eq!(
                &events[evaluation.len()..],
                [GlaExecutionEvent::Work, GlaExecutionEvent::ScratchEntry].repeat(conversion_units)
            );
            let mut seen = 0;
            let stopped = value.written_with_elements(
                &row,
                &mut |_| {
                    seen += 1;
                    if seen > evaluation.len() {
                        Err(17_u8)
                    } else {
                        Ok(())
                    }
                },
                &mut elements,
            );
            assert!(matches!(
                stopped,
                Err(GraphIntegerEvaluationError::Control(17))
            ));
            assert_eq!(
                seen,
                evaluation.len() + 1,
                "the first conversion debit stops before the stored copy"
            );
        }
    }

    #[test]
    fn with_head_and_plain_set_preserve_existing_step_boundaries() {
        let headed = bound(
            "MERGE (a:A {p:1}) MERGE (b:A {p:2}) MERGE (a)-[r:R]->(b) \
             ON CREATE SET r.p=7 WITH a,b,r CREATE (a)-[:S]->(b)",
            &GqlParameters::new(),
        );
        assert!(matches!(
            headed.steps()[2],
            GraphWriteChainStep::EdgeUpsertQuery { .. }
        ));
        assert!(!headed.returns_rows());
        for (tail, upsert) in [
            ("SET r.p=3", true),
            ("SET r={p:r.q}", true),
            ("SET a.p=3", false),
            ("SET r.p=3,a.q=4", false),
            // A complete copy of the merged element needs the native
            // post-write reader, not an upsert's current-property slots.
            ("SET r+=r", false),
            ("SET r=properties(r)", false),
        ] {
            let program = bound(
                &format!("MERGE (a:A {{p:1}}) MERGE (b:A {{p:2}}) MERGE (a)-[r:R]->(b) {tail}"),
                &GqlParameters::new(),
            );
            if upsert {
                assert!(matches!(
                    program.steps().last().unwrap(),
                    GraphWriteChainStep::EdgeUpsert(_)
                ));
            } else {
                assert!(matches!(
                    program.steps()[2],
                    GraphWriteChainStep::EdgeMergeRows { .. }
                ));
                assert!(matches!(
                    program.steps().last().unwrap(),
                    GraphWriteChainStep::Mutation(_)
                ));
            }
            assert!(!program.returns_rows());
        }
    }

    #[test]
    fn following_create_reads_final_merge_fields_through_admitted_private_bindings() {
        let private = bound(
            "CREATE (a:Visible), (b:Visible) MERGE (a)-[e:R]->(b) \
             CREATE (c:Visible {p:e.secret})",
            &GqlParameters::new(),
        );
        assert!(!private.returns_rows());
        let GraphWriteChainStep::EdgeMergeQuery(query) = &private.steps()[1] else {
            panic!("a future field read needs the MERGE's final-state projection");
        };
        assert!(
            query
                .bindings()
                .contains(&crate::GraphEdgeMergeBinding::Property(PropertyKeyId(3),))
        );
        assert!(matches!(private.steps()[2], GraphWriteChainStep::Insert(_)));

        let endpoints = bound(
            "MATCH (a:Visible)-[:R]->(b:Visible) MERGE (a)-[s:S {p:7}]-(b) \
             CREATE (copy:Visible {p:b.p}) RETURN copy.p AS destination ORDER BY destination",
            &GqlParameters::new(),
        );
        let GraphWriteChainStep::EdgeMergeQuery(query) = &endpoints.steps()[0] else {
            panic!("the carried endpoint field must be a final-state binding");
        };
        assert!(query.bindings().iter().any(|binding| matches!(
            binding,
            crate::GraphEdgeMergeBinding::InputProperty { key: P, .. }
        )));
        assert_eq!(endpoints.columns(), &["destination"]);

        for head in ["WITH r", "WITH r AS edge"] {
            let variable = if head.ends_with("edge") { "edge" } else { "r" };
            let actions = bound(
                &format!(
                    "MERGE (a {{p:10}}) MERGE (b {{p:20}}) MERGE (a)-[r:R]->(b) \
                     ON MATCH SET r.p=r.q,r.q=r.p SET r.p=r.p+10 {head} \
                     CREATE (c {{p:{variable}.p,q:{variable}.q}}) RETURN c.p,c.q"
                ),
                &GqlParameters::new(),
            );
            let GraphWriteChainStep::EdgeUpsertQuery { query, .. } = &actions.steps()[2] else {
                panic!("the ON/SET head must keep its private final-state fields");
            };
            assert_eq!(
                query.column_types(),
                &[
                    GraphSetColumnType::Edge,
                    GraphSetColumnType::Stored,
                    GraphSetColumnType::Stored,
                ],
            );
            assert!(
                query
                    .bindings()
                    .contains(&crate::GraphEdgeMergeBinding::Property(P))
            );
            assert!(
                query
                    .bindings()
                    .contains(&crate::GraphEdgeMergeBinding::Property(Q))
            );
            assert_eq!(actions.columns(), &["c.p", "c.q"]);
        }
    }

    #[test]
    fn vertex_with_preimages_are_overlaid_by_the_terminal_set_before_return() {
        let program = bound(
            "UNWIND [1,2] AS k MERGE (a {p:k}) ON CREATE SET a.p=k \
             MERGE (b {p:k+10}) ON CREATE SET b.p=k+10 \
             WITH a,b SET b.p=b.p+100 RETURN b.p",
            &GqlParameters::new(),
        );
        let GraphWriteChainStep::VertexMergeQuery(head) = &program.steps()[1] else {
            panic!("WITH must retain the MERGE's final property preimage");
        };
        assert!(
            head.bindings()
                .contains(&crate::GraphVertexMergeRowsBinding::Property(P))
        );
        assert_eq!(
            head.column_types(),
            &[
                GraphSetColumnType::Vertex,
                GraphSetColumnType::Vertex,
                GraphSetColumnType::Stored,
            ],
        );
        let GraphWriteChainStep::MutationQuery(tail) = &program.steps()[2] else {
            panic!("the terminal SET must keep its existing mutation/RETURN owner");
        };
        let incoming = vec![
            GraphValueRow::from_owned_values(vec![
                GraphValue::Vertex(VId(1)),
                GraphValue::Vertex(VId(11)),
                scalar(11),
            ]),
            GraphValueRow::from_owned_values(vec![
                GraphValue::Vertex(VId(2)),
                GraphValue::Vertex(VId(12)),
                scalar(12),
            ]),
        ];
        let proposal = tail
            .execute_governed_over::<(), ()>(
                Some(incoming),
                crate::GraphMutationPolicy::new(
                    crate::GqlQueryPolicy::new(0, 2, 100_000, 100_000),
                    2,
                ),
                |_, _| panic!("the mutation consumes only its admitted private row"),
                || Ok(()),
            )
            .unwrap();
        let (_, returning) = proposal.into_parts();
        assert_eq!(returning.rows.result_rows, 2);
        assert_eq!(returning.value[0].values(), &[scalar(111)]);
        assert_eq!(returning.value[1].values(), &[scalar(112)]);
    }

    #[test]
    fn invalid_branch_targets_duplicates_and_schemas_refuse_before_execution() {
        for tail in [
            "ON CREATE SET r:A",
            "ON CREATE SET a:A",
            "ON CREATE SET r.p=1 ON CREATE SET r.q=2",
            "ON MATCH SET r.p=1,r.p=2",
            "ON MATCH SET a.p=1,a.p=2",
            "ON MATCH SET r.p=unknown.p",
            "ON MATCH SET unknown.p=1",
            "ON MATCH SET r.p=a",
            "ON MATCH SET a.p=b",
        ] {
            let text =
                format!("MERGE (a:A {{p:1}}) MERGE (b:A {{p:2}}) MERGE (a)-[r:R]->(b) {tail}");
            let result = PreparedGraphWriteChainText::prepare(&text, R, symbols)
                .and_then(|parsed| parsed.bind_parameters(&GqlParameters::new()));
            assert!(result.is_err(), "{text}");
        }
        let anonymous = "MERGE (a:A {p:1}) MERGE (b:A {p:2}) \
                         MERGE (a)-[:R]->(b) ON CREATE SET r.p=1";
        assert!(PreparedGraphWriteChainText::prepare(anonymous, R, symbols).is_err());
    }

    #[test]
    fn row_computed_merge_keys_remain_identity_separate_from_branch_actions() {
        // The map remains part of MERGE identity even when a carried row
        // computes it. ON CREATE is a separate assignment, not the map owner.
        let dynamic_map = "UNWIND [1] AS w MERGE (a:A {p:1}) MERGE (b:A {p:2}) \
                           MERGE (a)-[r:R {p:w}]->(b) ON CREATE SET r.q=w";
        let program = bound(dynamic_map, &GqlParameters::new());
        let upsert = definition(program.steps().last().unwrap());
        let merge = upsert.merge();
        assert!(merge.has_row_properties());
        assert_eq!(merge.property_keys().collect::<Vec<_>>(), [P]);
        assert_eq!(
            merge.input_column_types(),
            [
                GraphSetColumnType::Any,
                GraphSetColumnType::Vertex,
                GraphSetColumnType::Vertex
            ]
        );
        let row = GraphValueRow::from_owned_values(vec![
            scalar(7),
            GraphValue::Vertex(VId(11)),
            GraphValue::Vertex(VId(12)),
        ]);
        let (values, equality_key) = merge
            .row_values::<(), (), ()>(0, &row, &mut |_| Ok(()))
            .unwrap();
        assert_eq!(values, [(P, CanonicalScalar::Int(7).into())]);
        assert!(equality_key.is_some());
        let [
            GraphEdgeMergeRowAction::Value {
                key,
                inputs: None,
                value,
            },
        ] = &upsert.actions().on_create[..]
        else {
            panic!("the ON action must retain its separate row-value input");
        };
        assert_eq!(*key, Q);
        assert_eq!(
            value.written(&row, &mut |_| Ok::<_, ()>(())).unwrap(),
            Some(CanonicalScalar::Int(7).into())
        );
        assert!(upsert.actions().on_match.is_empty());
        for value in [
            GraphValue::Scalar(CanonicalScalar::Null),
            GraphValue::Vertex(VId(7)),
        ] {
            let invalid = GraphValueRow::from_owned_values(vec![
                value,
                GraphValue::Vertex(VId(11)),
                GraphValue::Vertex(VId(12)),
            ]);
            assert!(matches!(
                merge.row_values::<(), (), ()>(0, &invalid, &mut |_| Ok(())),
                Err(crate::GqlQueryError::Source(
                    crate::GraphEdgeMergeError::RowValue {
                        row: 0,
                        property: 0
                    }
                ))
            ));
        }
    }

    /// A host resolver that names every property, as a database's does; a
    /// bare closure names none, so a copied map could resolve no entry.
    #[derive(Clone, Copy)]
    struct Catalog;
    impl crate::GraphSymbolResolver for Catalog {
        fn resolve_symbol(&mut self, kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
            symbols(kind, name)
        }
        fn reverse_catalog(&self) -> Option<crate::ReverseSymbolCatalog> {
            let mut catalog = crate::ReverseSymbolCatalog::new();
            catalog.insert_label(LabelId(1), "A");
            catalog.insert_relation(R, "R");
            catalog.insert_relation(RelationId(2), "S");
            for (key, name) in [(P, "p"), (Q, "q"), (PropertyKeyId(3), "secret")] {
                catalog.insert_property(key, name);
            }
            Some(catalog)
        }
    }

    fn bound_with_catalog(text: &str) -> PreparedGraphWriteChain {
        assert!(
            PreparedGraphWriteChainText::is_chain(text).unwrap(),
            "{text}"
        );
        PreparedGraphWriteChainText::prepare(text, R, Catalog)
            .unwrap()
            .bind_parameters(&GqlParameters::new())
            .unwrap()
    }

    /// Read independently supplied properties through the public value VM,
    /// rather than checking the compiler's chosen expression representation.
    #[derive(Default)]
    struct ActionReader {
        properties: Vec<(ElementId, PropertyKeyId)>,
        metadata: Vec<ElementId>,
    }

    impl crate::GraphElementReader<u8> for ActionReader {
        fn element_property(
            &mut self,
            element: ElementId,
            key: PropertyKeyId,
        ) -> Result<Option<CanonicalPropertyValue>, u8> {
            self.properties.push((element, key));
            let ElementId::Vertex(vertex) = element else {
                panic!("only carried endpoints are read by this fixture");
            };
            Ok(Some(
                CanonicalScalar::Int(
                    i64::try_from(vertex.0).unwrap() * 10 + i64::try_from(key.0).unwrap() - 1,
                )
                .into(),
            ))
        }

        fn element_metadata(
            &mut self,
            element: ElementId,
            kind: crate::GraphElementMetadata,
            _catalog: &crate::ReverseSymbolCatalog,
            control: &mut dyn FnMut(crate::GlaExecutionEvent) -> Result<(), ()>,
        ) -> Option<Result<Option<GraphValue>, crate::GraphElementMetadataError<u8>>> {
            Some((|| {
                control(crate::GlaExecutionEvent::Work)
                    .map_err(|()| crate::GraphElementMetadataError::Interrupted)?;
                self.metadata.push(element);
                assert_eq!(kind, crate::GraphElementMetadata::Properties);
                let ElementId::Vertex(vertex) = element else {
                    panic!("only carried endpoints are read by this fixture");
                };
                let p = i64::try_from(vertex.0).unwrap() * 10;
                Ok(Some(
                    GraphValue::map(vec![
                        ("p".into(), scalar(p)),
                        ("q".into(), scalar(p + 1)),
                        ("secret".into(), scalar(p + 2)),
                    ])
                    .unwrap(),
                ))
            })())
        }
    }

    #[test]
    fn computed_endpoint_action_maps_read_validated_vertices() {
        for endpoints in [
            "WITH ns[0] AS a,ns[1] AS b",
            "WITH head(ns) AS a,last(ns) AS b",
            "UNWIND ns AS a WITH a,a AS b",
        ] {
            for (source, expected) in [
                ("a", vec![("p", 10), ("q", 11), ("secret", 12)]),
                ("a{.*,q:$bump}", vec![("p", 10), ("q", 91), ("secret", 12)]),
                ("a{.p,q:b.p}", vec![("p", 10), ("q", 20)]),
            ] {
                let text = format!(
                    "MATCH (n:A) WITH collect(n) AS ns {endpoints} \
                     MERGE (a)-[r:R]->(b) ON CREATE SET r={source} ON MATCH SET r+=b"
                );
                let parameters = if source.contains("$bump") {
                    GqlParameters::new().with_int64("bump", 91).unwrap()
                } else {
                    GqlParameters::new()
                };
                let program = PreparedGraphWriteChainText::prepare(&text, R, Catalog)
                    .unwrap_or_else(|error| panic!("{text}: {error}"))
                    .bind_parameters(&parameters)
                    .unwrap();
                let upsert = definition(program.steps().last().unwrap());
                let merge = upsert.merge();
                let types = merge.input_column_types();
                assert_eq!(types[merge.source_column()], GraphSetColumnType::Any);
                assert_eq!(types[merge.destination_column()], GraphSetColumnType::Any);
                let mut values = vec![GraphValue::Scalar(CanonicalScalar::Null); types.len()];
                values[merge.source_column()] = GraphValue::Vertex(VId(1));
                values[merge.destination_column()] = GraphValue::Vertex(VId(2));
                let row = GraphValueRow::from_owned_values(values);
                for (action, expected, replace) in [
                    (&upsert.actions().on_create[0], expected, true),
                    (
                        &upsert.actions().on_match[0],
                        vec![("p", 20), ("q", 21), ("secret", 22)],
                        false,
                    ),
                ] {
                    let GraphEdgeMergeRowAction::Properties {
                        value,
                        replace: actual,
                        ..
                    } = action
                    else {
                        panic!("a copied map uses the native row-value owner");
                    };
                    assert_eq!(*actual, replace);
                    let mut reader = ActionReader::default();
                    let actual = value
                        .value_with_elements(&row, &mut |_| Ok::<_, u8>(()), &mut reader)
                        .unwrap();
                    assert_eq!(
                        actual,
                        GraphValue::map(
                            expected
                                .into_iter()
                                .map(|(name, value)| (name.into(), scalar(value)))
                                .collect()
                        )
                        .unwrap(),
                        "{text}"
                    );
                    assert!(!reader.metadata.is_empty() || !reader.properties.is_empty());
                    assert!(matches!(
                        value.value_with_elements(&row, &mut |_| Err(17_u8), &mut reader),
                        Err(crate::GraphIntegerEvaluationError::Control(17))
                    ));
                }
            }
        }
    }

    #[test]
    fn computed_endpoint_action_frames_keep_identity_coordinates_and_open_columns() {
        let program = bound_with_catalog(
            "MATCH (n:A) WITH collect(n) AS ns \
             WITH head(ns) AS a,last(ns) AS b,ns[2] AS spare \
             MERGE (a)-[r:R]->(b) \
             ON CREATE SET a.q=properties(b).p+r.p,b.q=a.p+r.p,a.p=properties(b)['q']+r.p \
             ON MATCH SET r=spare",
        );
        let upsert = definition(program.steps().last().unwrap());
        let types = upsert.merge().input_column_types();
        assert_eq!(&types[..3], &[GraphSetColumnType::Any; 3]);
        let mut values = vec![GraphValue::Scalar(CanonicalScalar::Null); types.len()];
        values[0] = GraphValue::Vertex(VId(1));
        values[1] = GraphValue::Vertex(VId(2));
        values[2] = GraphValue::Vertex(VId(3));
        let row = GraphValueRow::from_owned_values(values);
        for (action, expected, target) in [
            (&upsert.actions().on_create[0], 27, 0),
            (&upsert.actions().on_create[1], 17, 1),
            (&upsert.actions().on_create[2], 28, 0),
        ] {
            let GraphEdgeMergeRowAction::RowVertex {
                column,
                inputs: Some(inputs),
                value,
                ..
            } = action
            else {
                panic!("mixed endpoint and relationship reads require an explicit frame");
            };
            assert_eq!(*column, target);
            let frame = GraphValueRow::from_owned_values(
                inputs
                    .iter()
                    .map(|input| match input {
                        GraphVertexMergeRowInput::Column(column) => row.values()[*column].clone(),
                        GraphVertexMergeRowInput::Property(key) => {
                            assert_eq!(*key, P);
                            scalar(7)
                        }
                    })
                    .collect(),
            );
            let mut reader = ActionReader::default();
            assert_eq!(
                value
                    .written_with_elements(&frame, &mut |_| Ok::<_, u8>(()), &mut reader)
                    .unwrap(),
                Some(CanonicalScalar::Int(expected).into())
            );
        }
        let GraphEdgeMergeRowAction::Properties { value, .. } = &upsert.actions().on_match[0]
        else {
            panic!("the unrelated open column retains ordinary map semantics");
        };
        let mut reader = ActionReader::default();
        assert_eq!(
            value
                .value_with_elements(&row, &mut |_| Ok::<_, u8>(()), &mut reader)
                .unwrap(),
            GraphValue::Vertex(VId(3))
        );
        assert!(reader.properties.is_empty() && reader.metadata.is_empty());
    }

    #[test]
    fn copied_maps_are_their_clause_only_relationship_assignment() {
        for prefix in ["MATCH (a:A), (b:A)", "MATCH (a:A), (b:A) WITH a, b"] {
            let text =
                |actions: &str| format!("{prefix} MERGE (a)-[r:R]->(b) {actions} RETURN r.p, r.q");
            let program =
                bound_with_catalog(&text("ON CREATE SET r = a ON MATCH SET r += properties(b)"));
            let upsert = definition(program.steps().last().unwrap());
            let Some(GraphEdgeMergeRowAction::Properties { names, .. }) =
                upsert.actions().on_create.first()
            else {
                panic!("expected a copied map on create");
            };
            // The host catalog's names, in byte order, decide each key.
            assert_eq!(
                &names[..],
                &[
                    ("p".into(), P),
                    ("q".into(), Q),
                    ("secret".into(), PropertyKeyId(3))
                ]
            );
            assert!(matches!(
                &upsert.actions().on_create[..],
                [GraphEdgeMergeRowAction::Properties { replace: true, .. }]
            ));
            assert!(matches!(
                &upsert.actions().on_match[..],
                [GraphEdgeMergeRowAction::Properties { replace: false, .. }]
            ));
            // Each entry spends its own effect when it runs.
            assert_eq!(upsert.action_count(GraphEdgeUpsertBranch::Create), 0);
            let merged = bound_with_catalog(&text(
                "ON CREATE SET r += a ON MATCH SET r += properties(b)",
            ));
            assert_ne!(
                definition(merged.steps().last().unwrap()).canonical_bytes(),
                upsert.canonical_bytes()
            );
            for actions in [
                "ON CREATE SET r = a, r.p = 1",
                "ON CREATE SET r.p = 1, r = a",
                "ON CREATE SET r = a, r += b",
                "ON CREATE SET r = properties(r)",
            ] {
                assert!(
                    PreparedGraphWriteChainText::prepare(&text(actions), R, Catalog).is_err(),
                    "{actions}"
                );
            }
        }
    }

    #[test]
    fn vertex_copied_maps_bind_the_same_catalog_and_clause_boundaries() {
        use crate::GraphVertexMergeRowAction;
        for prefix in ["MATCH (a:A)", "MATCH (a:A) WITH a"] {
            let text =
                |actions: &str| format!("{prefix} MERGE (n:A {{p:2}}) {actions} RETURN n.p, n.q");
            let program =
                bound_with_catalog(&text("ON CREATE SET n = a ON MATCH SET n += properties(a)"));
            let Some(GraphWriteChainStep::VertexMergeQuery(query)) = program.steps().last() else {
                panic!("expected a vertex MERGE with copied maps");
            };
            let actions = query.merge().actions().unwrap();
            let [
                GraphVertexMergeRowAction::Properties {
                    replace: true,
                    names,
                    ..
                },
            ] = &actions.on_create[..]
            else {
                panic!("expected replacement from the carried vertex");
            };
            assert_eq!(
                &names[..],
                &[
                    ("p".into(), P),
                    ("q".into(), Q),
                    ("secret".into(), PropertyKeyId(3))
                ]
            );
            assert!(matches!(
                &actions.on_match[..],
                [GraphVertexMergeRowAction::Properties { replace: false, .. }]
            ));
            for actions in [
                "ON MATCH SET n = a, n.p = 1",
                "ON MATCH SET n.p = 1, n = a",
                "ON MATCH SET n = a, n += a",
                "ON MATCH SET n = properties(n)",
            ] {
                assert!(
                    PreparedGraphWriteChainText::prepare(&text(actions), R, Catalog).is_err(),
                    "{actions}"
                );
            }
        }
        let program = bound_with_catalog(
            "MATCH (a:A) WITH a, {p:7,q:[1,2]} AS m MERGE (n:A {p:2}) \
             ON MATCH SET n = m RETURN n.p",
        );
        let Some(GraphWriteChainStep::VertexMergeQuery(query)) = program.steps().last() else {
            panic!("expected row-map vertex MERGE");
        };
        assert!(matches!(
            &query.merge().actions().unwrap().on_match[..],
            [GraphVertexMergeRowAction::Properties { replace: true, .. }]
        ));
    }
    #[test]
    fn row_target_reuse_proves_only_bound_key_preserving_actions() {
        let prefix = "UNWIND [1,2,1.0] AS x MATCH (a:A),(b:A) ";
        let common = bound(
            &format!(
                "{prefix} MERGE (a)-[r:R {{p:x}}]->(b)                  ON CREATE SET r.q=x ON MATCH SET r.q=r.q+x SET a.p=x"
            ),
            &GqlParameters::new(),
        );
        // The original common SET is a separate completed-bag mutation,
        // not an action of this MERGE's occurrence-preserving owner.
        assert!(matches!(
            common.steps().last(),
            Some(GraphWriteChainStep::Mutation(_))
        ));
        let upsert = definition(
            common
                .steps()
                .iter()
                .find(|step| {
                    matches!(
                        step,
                        GraphWriteChainStep::EdgeUpsert(_)
                            | GraphWriteChainStep::EdgeUpsertRows { .. }
                            | GraphWriteChainStep::EdgeUpsertQuery { .. }
                    )
                })
                .unwrap(),
        );
        assert!(upsert.preserves_match_targets());
        assert!(upsert.actions().after.is_empty());
        let stable = bound(
            &format!(
                "{prefix} MERGE (a)-[r:R {{p:x}}]->(b) \
                 ON CREATE SET r.q=x,a.p=x ON MATCH SET r.q=r.q+x,a.p=x"
            ),
            &GqlParameters::new(),
        );
        let upsert = definition(stable.steps().last().unwrap());
        assert!(upsert.merge().has_row_properties());
        assert!(upsert.preserves_match_targets());
        assert!(upsert.actions().after.is_empty());
        for branch in [&upsert.actions().on_create, &upsert.actions().on_match] {
            assert_eq!(branch.len(), 2);
            assert!(matches!(
                branch.last(),
                Some(GraphEdgeMergeRowAction::RowVertex { key: P, .. })
            ));
        }

        for action in [
            "ON CREATE SET r.p=x",
            "ON MATCH SET r.p=x",
            "SET r.p=x",
            "SET r = {q:x}",
        ] {
            let program = bound(
                &format!("{prefix} MERGE (a)-[r:R {{p:x}}]->(b) {action}"),
                &GqlParameters::new(),
            );
            assert!(
                !definition(program.steps().last().unwrap()).preserves_match_targets(),
                "{action}"
            );
        }

        for text in [
            "UNWIND [1] AS x MATCH (a:A)              MERGE (a)-[r:R {p:x}]->(b:A {p:2}) SET r.q=x",
            "UNWIND [1] AS x MATCH (a:A),(b:A)              MERGE (a)-[r:R {p:[1,null]}]->(b) SET r.q=x",
        ] {
            let program = bound(text, &GqlParameters::new());
            assert!(
                !definition(program.steps().last().unwrap()).preserves_match_targets(),
                "{text}"
            );
        }
    }

    #[test]
    fn returned_map_entries_use_the_write_binding_frame_in_every_item_order() {
        let prefix = "UNWIND [{delta:7,nested:{value:9}},null] AS row \
            MATCH (a:A),(b:A) MERGE (a)-[r:R {p:1}]->(b) ON MATCH SET r.q=1";
        let edge = GraphValue::Edge(EId(41));
        let null = GraphValue::Scalar(CanonicalScalar::Null);
        for (items, expected) in [
            (
                "row.delta,r",
                vec![
                    vec![scalar(7), edge.clone()],
                    vec![null.clone(), edge.clone()],
                ],
            ),
            (
                "r,row.delta",
                vec![
                    vec![edge.clone(), scalar(7)],
                    vec![edge.clone(), null.clone()],
                ],
            ),
            (
                "row.delta+1,r",
                vec![
                    vec![scalar(8), edge.clone()],
                    vec![null.clone(), edge.clone()],
                ],
            ),
            (
                "r,row.delta+1",
                vec![
                    vec![edge.clone(), scalar(8)],
                    vec![edge.clone(), null.clone()],
                ],
            ),
            (
                "r,row.nested.value+1",
                vec![
                    vec![edge.clone(), scalar(10)],
                    vec![edge.clone(), null.clone()],
                ],
            ),
            (
                "r.p,row.delta",
                vec![vec![scalar(4), scalar(7)], vec![scalar(4), null.clone()]],
            ),
            (
                "row.nested.value,row.absent,r",
                vec![
                    vec![scalar(9), null.clone(), edge.clone()],
                    vec![null.clone(), null.clone(), edge.clone()],
                ],
            ),
        ] {
            let text = format!("{prefix} RETURN {items}");
            let program = bound(&text, &GqlParameters::new());
            let Some(GraphWriteChainStep::EdgeUpsertQuery { upsert, query }) =
                program.steps().last()
            else {
                panic!("expected the native action-bearing MERGE RETURN: {text}");
            };
            let map = GraphValue::map(vec![
                ("delta".into(), scalar(7)),
                (
                    "nested".into(),
                    GraphValue::map(vec![("value".into(), scalar(9))]).unwrap(),
                ),
            ])
            .unwrap();
            // Exercise the actual compiled finalizer over its declared input
            // frame. A graph property remains the native Property binding;
            // map keys are not schema symbols and never ask the catalog.
            let rows = [map, null.clone()]
                .into_iter()
                .map(|map| {
                    query
                        .bindings()
                        .iter()
                        .map(|binding| match binding {
                            crate::GraphEdgeMergeBinding::Input(column) => {
                                assert_eq!(
                                    upsert.merge().input_column_types()[*column],
                                    GraphSetColumnType::Any
                                );
                                map.clone()
                            }
                            crate::GraphEdgeMergeBinding::Edge => edge.clone(),
                            crate::GraphEdgeMergeBinding::Property(key) if *key == P => scalar(4),
                            _ => panic!("unexpected RETURN binding: {text}"),
                        })
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            let result = query
                .finish_governed::<(), ()>(
                    rows,
                    crate::GqlExecutionStats {
                        snapshot_records: 0,
                        result_rows: 2,
                    },
                    crate::GlaExecutionStats::default(),
                    crate::GqlQueryPolicy::new(0, 2, 100_000, 20_000),
                    || Ok(()),
                )
                .unwrap();
            assert_eq!(
                result
                    .value
                    .iter()
                    .map(|row| row.values().to_vec())
                    .collect::<Vec<_>>(),
                expected,
                "{text}"
            );
        }
        for text in [
            "WITH 7 AS value MATCH (a:A),(b:A) MERGE (a)-[r:R]->(b) ON MATCH SET r.q=1 RETURN value.delta+1",
            "WITH [7] AS value MATCH (a:A),(b:A) MERGE (a)-[r:R]->(b) ON MATCH SET r.q=1 RETURN value.delta",
            "UNWIND [{delta:7}] AS row MATCH (a:A),(b:A) MERGE (a)-[r:R]->(b) ON MATCH SET r.q=1 WITH r RETURN row.delta",
        ] {
            let parsed = PreparedGraphWriteChainText::prepare(text, R, symbols);
            assert!(
                parsed.is_err(),
                "a static or dropped source gained an entry: {text}"
            );
        }
    }
}
