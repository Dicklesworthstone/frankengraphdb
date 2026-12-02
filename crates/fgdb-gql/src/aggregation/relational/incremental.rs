//! Native numeric definitions share the complete-row maintained group owner.
//! Normalization reads no source and executes no expressions. Shape admission
//! and resource accounting remain with the returned circuit's ordinary owner.

use super::*;

impl PreparedGraphAggregate {
    /// Normalize supported numeric or collection aggregates for a maintained
    /// relational group circuit. Unlike a runtime fallback, this choice depends
    /// only on the immutable definition, before reading any graph records.
    ///
    /// Numeric sums/averages are order-independent. Keep the complete original
    /// graph source and every computed input column, then use the same exact
    /// integer/binary64 group kernel as explicit WITH/UNWIND pipelines. No
    /// expression, scope, grouping key, hidden aggregate, HAVING or result
    /// modifier may disappear. The host must admit the returned source and
    /// count every private node before registering it.
    ///
    /// COLLECT always uses its separate occurrence-order proof, even alongside
    /// numeric aggregates. Count/extremum-only definitions keep their existing
    /// direct engine. An unknown source profile or excessive complete width
    /// supplies no normalization; this is not permission to omit operators.
    #[must_use]
    pub fn incremental_group_relation(&self) -> Option<PreparedGraphSetAggregate> {
        if self.relational_input.is_some() {
            return None;
        }
        if self.aggregates.iter().any(|aggregate| {
            matches!(
                aggregate.function,
                GraphAggregateFunction::Collect | GraphAggregateFunction::CollectDistinct
            )
        }) {
            return self.incremental_collection_relation();
        }
        if !self.aggregates.iter().any(|aggregate| {
            matches!(
                aggregate.function,
                GraphAggregateFunction::SumInt
                    | GraphAggregateFunction::SumIntDistinct
                    | GraphAggregateFunction::AverageInt
                    | GraphAggregateFunction::AverageIntDistinct
            )
        }) {
            return None;
        }
        self.complete_group_relation()
    }

    /// Preserve the complete canonical graph input for an external numeric
    /// reducer. This broadens no maintained-circuit source profile: callers
    /// must independently admit every operator in the returned relation.
    /// Counts and extrema, like exact sums and averages, do not depend on
    /// occurrence order. Direct captured-edge collections consume complete
    /// canonical graph rows. Other collections keep their visitation-order proof.
    pub(crate) fn complete_group_relation(&self) -> Option<PreparedGraphSetAggregate> {
        self.complete_group_relation_for_source(false)
    }

    /// Complete metadata uses the ordinary materialized element-map executor's
    /// canonical whole-row order. Only the cold point-reader owner admits those
    /// collections here; ordinary source profiles retain their existing proof.
    pub(crate) fn complete_cold_group_relation(&self) -> Option<PreparedGraphSetAggregate> {
        self.complete_group_relation_for_source(true)
    }

    fn complete_group_relation_for_source(
        &self,
        complete_metadata: bool,
    ) -> Option<PreparedGraphSetAggregate> {
        if self.relational_input.is_some() {
            return None;
        }
        let source = self.input.0.as_ref()?;
        let [
            bindings @ ..,
            GlaOperator::ProjectValues { columns },
            GlaOperator::OrderByValues,
            GlaOperator::Limit {
                offset: 0,
                count: None,
            },
        ] = source.plan().operators()
        else {
            return None;
        };
        if self.aggregates.iter().any(|aggregate| {
            matches!(
                aggregate.function,
                GraphAggregateFunction::Collect | GraphAggregateFunction::CollectDistinct
            )
        }) {
            // Native identified aggregation materializes this complete one-edge
            // projection in canonical row order before updating any group.
            // The external relation supplies exactly that order and multiplicity.
            let captured_edge = self.computed_input.is_none()
                && matches!(bindings, [
                    GlaOperator::ScanEdges { .. },
                    GlaOperator::CapturePath { start, segments, .. }
                ] if start.ordinal() == 0 && matches!(segments.as_slice(), [end] if end.ordinal() == 1));
            // The element-map executor also materializes labels, types and
            // complete properties before grouping, even for a vertex-only
            // match. Their COLLECT order is the original canonical whole row,
            // not identity order or the value of one aggregate argument.
            // Computed inputs keep their separate leading-source-row proof.
            let materialized_metadata = complete_metadata
                && self.computed_input.is_none()
                && (source.plan().projects_labels()
                    || source.plan().projects_types()
                    || source.plan().projects_property_maps());
            if !captured_edge && !materialized_metadata {
                return self.incremental_collection_relation();
            }
        }
        // The row producer requires a private COUNT cell. Hidden source cells
        // are not recoverable from the declared schema, even for numeric input.
        if columns.is_empty()
            || columns.len() != source.columns().len()
            || columns.len() >= MAX_PATTERN_VERTICES
            || !source.preserves_duplicates()
        {
            return None;
        }
        let mut relation = PreparedGraphSet::from(source.clone());
        if let Some(projection) = &self.computed_input {
            relation = relation
                .project(projection.clone(), GraphSetQuantifier::All)
                .ok()?;
        }
        relation.check_parent_depth().ok()?;
        let mut summary = self.clone();
        summary.computed_input = None;
        summary.relational_input = Some(relation);
        // Input addresses do not move: the optional projection keeps its exact
        // schema and declaration order. Output addresses remain untouched too.
        PreparedGraphSetAggregate::from_relation(summary)
    }
}
