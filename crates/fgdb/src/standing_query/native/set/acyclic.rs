//! Exact directed-cycle presence through existing maintained row owners.
//!
//! SCC membership detects cycles containing distinct vertices. Actual
//! selected edge rows detect self-loops before synthetic lifetime self-pairs
//! enter the SCC input. The final Boolean is an existence circuit, so support
//! remains exact without narrowing a count or introducing a second graph kernel.

use super::*;
use fgdb_gql::algebra::{GraphValue, IntegerComparison};
use fgdb_gql::{GraphSetOperand, GraphSetPredicateOp};
use fgdb_types::CanonicalScalar;

pub(super) fn output_projection(
    query: &PreparedGraphSet,
    bound: &fgdb_prism::FnxCallSpec,
) -> Result<RowProjectionSpec, StandingQueryError> {
    let mut projection = Vec::with_capacity(bound.outputs().len());
    for (column, name) in bound.outputs().iter().zip(query.columns()) {
        if column.field != FnxOutput::Acyclic {
            return Err(StandingQueryError::Unsupported);
        }
        projection.push(GraphSetProjection::new(
            name.clone(),
            GraphSetValue::Column(0),
        ));
    }
    RowProjectionSpec::new(
        vec![GraphSetColumnType::Scalar],
        projection,
        GraphSetQuantifier::All,
    )
    .and_then(|spec| spec.widen_output_types(query.column_types().to_vec()))
    .map_err(StandingQueryError::ProjectionSchema)
}

fn boolean(value: bool) -> GraphSetValue {
    GraphSetValue::Value(GraphValue::Scalar(CanonicalScalar::Bool(value)))
}

fn pair_selection(
    columns: [&str; 2],
    comparison: IntegerComparison,
) -> Result<RowProjectionSpec, StandingQueryError> {
    RowProjectionSpec::selection(
        vec![GraphSetColumnType::Vertex; 2],
        columns.into_iter().map(str::to_owned).collect(),
        &[GraphSetPredicateOp::Compare {
            left: GraphSetOperand::Column(0),
            comparison,
            right: GraphSetOperand::Column(1),
        }],
    )
    .map_err(StandingQueryError::ProjectionSchema)
}

impl<V: Vfs + Clone> Staging<'_, V> {
    pub(super) fn compile_acyclic(
        &mut self,
        cx: &QueryCx,
        sources: (&PreparedGraphSet, &PreparedGraphSet),
        keep_self_loops: bool,
        policy: GqlQueryPolicy,
        checkpoint: &mut impl FnMut() -> Result<(), StandingQueryError>,
    ) -> Result<sets::State, StandingQueryError> {
        let input_policy = group::input_policy(policy);
        let (topology, edges) =
            self.compile_topology_union(cx, sources, input_policy, checkpoint)?;
        let state = self.database.prepare_standing_components(
            cx,
            components::ComponentRelation::selected_rows(topology, true),
            input_policy,
        )?;
        let components = self.append_private(StandingQuery::Components(Box::new(state)));
        checkpoint()?;

        // Every SCC with at least two vertices has a non-minimal member.
        // Singletons, including isolated vertices, contribute no witness.
        let state = self.database.prepare_standing_projection(
            cx,
            components,
            pair_selection(["vertex", "component"], IntegerComparison::NotEqual)?,
            input_policy,
            self.database.standing_queries.len(),
        )?;
        let mut witnesses = self.append_private(StandingQuery::Projection(Box::new(state)));
        checkpoint()?;
        if keep_self_loops {
            let state = self.database.prepare_standing_projection(
                cx,
                edges,
                pair_selection(["a", "b"], IntegerComparison::Equal)?,
                input_policy,
                self.database.standing_queries.len(),
            )?;
            let loops = self.append_private(StandingQuery::Projection(Box::new(state)));
            checkpoint()?;
            let state = self.database.prepare_standing_set(
                cx,
                [witnesses, loops],
                SetOperation::UnionAll,
                input_policy,
                self.database.standing_queries.len(),
            )?;
            witnesses = self.append_private(StandingQuery::Set(Box::new(state)));
            checkpoint()?;
        }

        // DISTINCT integrates the entire witness bag before thresholding.
        // Deleting one of several cycles or parallel loops keeps false.
        let spec = RowProjectionSpec::new(
            vec![GraphSetColumnType::Vertex; 2],
            vec![GraphSetProjection::new("acyclic", boolean(false))],
            GraphSetQuantifier::Distinct,
        )
        .map_err(StandingQueryError::ProjectionSchema)?;
        let state = self.database.prepare_standing_projection(
            cx,
            witnesses,
            spec,
            input_policy,
            self.database.standing_queries.len(),
        )?;
        let cyclic = self.append_private(StandingQuery::Projection(Box::new(state)));
        checkpoint()?;

        let unit = PreparedGraphSet::singleton()
            .project(
                vec![GraphSetProjection::new("acyclic", boolean(true))],
                GraphSetQuantifier::All,
            )
            .map_err(|error| StandingQueryError::ProjectionSchema(error.into()))?;
        let state = self
            .database
            .prepare_standing_constant(cx, unit, input_policy)?;
        let unit = self.append_private(StandingQuery::Constant(Box::new(state)));
        checkpoint()?;
        let spec = RowJoinSpec::cross(
            &[GraphSetColumnType::Scalar],
            &[GraphSetColumnType::Scalar],
        )
        .map_err(StandingQueryError::JoinSchema)?
        .with_kind(RowJoinKind::Anti);
        let state = self.database.prepare_standing_join_spec(
            cx,
            [unit, cyclic],
            &spec,
            input_policy,
            self.database.standing_queries.len(),
        )?;
        let acyclic = self.append_private(StandingQuery::Join(Box::new(state)));
        checkpoint()?;

        // Exactly one branch contains a weight-one Boolean. All children are
        // private input; only this complete result and YIELD use public rows.
        self.database.prepare_standing_set(
            cx,
            [cyclic, acyclic],
            SetOperation::UnionAll,
            policy,
            self.database.standing_queries.len(),
        )
    }
}
