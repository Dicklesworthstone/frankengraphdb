//! Exact degree centrality through the existing maintained relational circuit.
//!
//! Shared vertex and edge sources feed counted simple incidence and a single
//! vertex-count group. A changed denominator reaches every current vertex through
//! the ordinary join derivative. Edge-only changes retain local degree updates.

use super::*;
use fgdb_gql::algebra::{GraphValue, IntegerComparison};
use fgdb_gql::{
    GraphAggregate, GraphIntegerBinary, GraphIntegerExpression, GraphIntegerOp,
    GraphNumericFunction, GraphSetOperand, GraphSetPredicateOp,
};
use fgdb_types::CanonicalScalar;

#[derive(Clone, Copy)]
enum Mode {
    Undirected,
    Incoming,
    Outgoing,
    Total,
}

#[derive(Clone, Copy)]
pub(in crate::standing_query::native) struct Profile {
    mode: Mode,
    drop_loops: bool,
}

impl Profile {
    pub(super) fn for_call(
        bound: &fgdb_prism::FnxCallSpec,
        projection: fgdb_prism::ProjectionSpec,
    ) -> Result<Option<Self>, StandingQueryError> {
        if matches!(
            bound.algorithm(),
            FnxAlgorithm::InDegreeCentrality | FnxAlgorithm::OutDegreeCentrality
        ) && projection.directedness == Directedness::Undirected
        {
            return Err(StandingQueryError::Unsupported);
        }
        let reversed = projection.directedness == Directedness::Reversed;
        let mode = match bound.algorithm() {
            FnxAlgorithm::Foundation(FoundationAlgorithm::DegreeCentrality) => {
                // Prism's total-degree contract refuses loops. A maintained
                // registration must choose Drop so future loops stay legal.
                if projection.self_loops != SelfLoopPolicy::Drop {
                    return Err(StandingQueryError::Unsupported);
                }
                if projection.directedness == Directedness::Undirected {
                    Mode::Undirected
                } else {
                    Mode::Total
                }
            }
            FnxAlgorithm::InDegreeCentrality if reversed => Mode::Outgoing,
            FnxAlgorithm::OutDegreeCentrality if reversed => Mode::Incoming,
            FnxAlgorithm::InDegreeCentrality => Mode::Incoming,
            FnxAlgorithm::OutDegreeCentrality => Mode::Outgoing,
            _ => return Ok(None),
        };
        Ok(Some(Self {
            mode,
            drop_loops: projection.self_loops == SelfLoopPolicy::Drop,
        }))
    }

    fn reverse_union(self) -> Option<GraphSetQuantifier> {
        match self.mode {
            Mode::Undirected => Some(GraphSetQuantifier::Distinct),
            Mode::Total => Some(GraphSetQuantifier::All),
            Mode::Incoming | Mode::Outgoing => None,
        }
    }

    pub(in crate::standing_query::native) fn derived_nodes(self) -> u64 {
        // Simple pairs, optional reverse/union, neighbor Semi join, incidence
        // projection, degree group, owner Left join, zero completion, vertex
        // count group, cross join, score and YIELD. Sources are counted apart.
        10 + 2 * u64::from(self.reverse_union().is_some())
    }

    fn loop_filter(self) -> Vec<GraphSetPredicateOp> {
        if self.drop_loops {
            vec![GraphSetPredicateOp::Compare {
                left: GraphSetOperand::Column(0),
                comparison: IntegerComparison::NotEqual,
                right: GraphSetOperand::Column(1),
            }]
        } else {
            Vec::new()
        }
    }

    fn score(self) -> Result<GraphSetValue, StandingQueryError> {
        use GraphIntegerBinary::{Divide, Multiply, Subtract};
        use GraphIntegerOp::{Binary, Compare, Literal, Numeric, ScalarColumn};
        let mut ops = vec![
            ScalarColumn(2),
            Literal(Some(1)),
            Compare(IntegerComparison::Equal),
            Literal(Some(1)),
            Numeric(GraphNumericFunction::ToFloat),
            ScalarColumn(1),
            Numeric(GraphNumericFunction::ToFloat),
        ];
        let reciprocal = matches!(self.mode, Mode::Undirected | Mode::Total);
        if reciprocal {
            ops.extend([Literal(Some(1)), Numeric(GraphNumericFunction::ToFloat)]);
        }
        ops.extend([
            ScalarColumn(2),
            Literal(Some(1)),
            Binary(Subtract),
            Numeric(GraphNumericFunction::ToFloat),
            Binary(Divide),
        ]);
        if reciprocal {
            // Pinned undirected and total-degree Prism multiply by 1/(n-1).
            // The directional profiles divide. Keep their distinct f64 bits.
            ops.push(Binary(Multiply));
        }
        // CASE is lazy, so a singleton has the registered score 1.0 without
        // evaluating a zero denominator. Empty graphs have no score rows.
        ops.push(GraphIntegerOp::Case);
        GraphIntegerExpression::prepare_scalar(&ops)
            .map(GraphSetValue::Integer)
            .map_err(|_| StandingQueryError::Unsupported)
    }
}

pub(super) fn output_projection(
    query: &PreparedGraphSet,
    bound: &fgdb_prism::FnxCallSpec,
) -> Result<RowProjectionSpec, StandingQueryError> {
    let projection = bound
        .outputs()
        .iter()
        .zip(query.columns())
        .map(|(output, name)| {
            let column = match output.field {
                FnxOutput::Vertex => 0,
                FnxOutput::Score => 1,
                _ => return Err(StandingQueryError::Unsupported),
            };
            Ok(GraphSetProjection::new(
                name.clone(),
                GraphSetValue::Column(column),
            ))
        })
        .collect::<Result<Vec<_>, _>>()?;
    RowProjectionSpec::new(
        vec![GraphSetColumnType::Vertex, GraphSetColumnType::Scalar],
        projection,
        GraphSetQuantifier::All,
    )
    .and_then(|spec| spec.widen_output_types(query.column_types().to_vec()))
    .map_err(StandingQueryError::ProjectionSchema)
}

fn endpoint_join(endpoint: usize) -> Result<RowJoinSpec, StandingQueryError> {
    RowJoinSpec::new(
        &[GraphSetColumnType::Vertex; 2],
        &[GraphSetColumnType::Vertex],
        &[(endpoint, 0)],
    )
    .map(|spec| spec.with_kind(RowJoinKind::Semi))
    .map_err(StandingQueryError::JoinSchema)
}

fn pair_projection(reverse: bool) -> Vec<GraphSetProjection> {
    let [a, b] = if reverse { [1, 0] } else { [0, 1] };
    vec![
        GraphSetProjection::new("a", GraphSetValue::Column(a)),
        GraphSetProjection::new("b", GraphSetValue::Column(b)),
    ]
}

fn count_projection(vertex: usize, count: i64) -> Vec<GraphSetProjection> {
    vec![
        GraphSetProjection::new("vertex", GraphSetValue::Column(vertex)),
        GraphSetProjection::new(
            "count",
            GraphSetValue::Value(GraphValue::Scalar(CanonicalScalar::Int(count))),
        ),
    ]
}

impl<V: Vfs + Clone> Staging<'_, V> {
    pub(super) fn compile_degree(
        &mut self,
        cx: &QueryCx,
        sources: (&PreparedGraphSet, &PreparedGraphSet),
        profile: Profile,
        policy: GqlQueryPolicy,
        checkpoint: &mut impl FnMut() -> Result<(), StandingQueryError>,
    ) -> Result<projection::State, StandingQueryError> {
        let input_policy = group::input_policy(policy);
        let vertices = self.compile_group_input(cx, sources.0, input_policy, checkpoint)?;
        let edges = self.compile_group_input(cx, sources.1, input_policy, checkpoint)?;
        let filter = profile.loop_filter();
        // Every pair is [owner, neighbor]. Reverse incoming incidence before
        // selecting neighbors, so all profiles share one induced-degree plan.
        let pairs = pair_projection(matches!(profile.mode, Mode::Incoming));
        let spec = RowProjectionSpec::new(
            vec![GraphSetColumnType::Vertex; 2],
            pairs.clone(),
            GraphSetQuantifier::Distinct,
        )
        .map_err(StandingQueryError::ProjectionSchema)?;
        let spec = if filter.is_empty() {
            spec
        } else {
            spec.with_filter(&filter)
                .map_err(StandingQueryError::ProjectionSchema)?
        };
        let state = self.database.prepare_standing_projection(
            cx,
            edges,
            spec,
            input_policy,
            self.database.standing_queries.len(),
        )?;
        let mut incidence = self.append_private(StandingQuery::Projection(Box::new(state)));
        checkpoint()?;

        // The complete aggregate recipe uses the selected vertex source only
        // once. Owner selection commutes with grouping by that owner; apply it
        // afterward with a Left join, which also retains zero-degree isolates.
        // This keeps all sixteen label/relation selectors below the ordinary
        // operand limit without placeholder recipes or duplicated sources.
        let mut input = sources.1.clone();
        if !filter.is_empty() {
            input = input.filter(&filter).map_err(|error| {
                StandingQueryError::FilterSchema(
                    fgdb_gql::row_filter::RowFilterBuildError::Predicate(error),
                )
            })?;
        }
        input = input
            .project(pairs, GraphSetQuantifier::Distinct)
            .map_err(|error| StandingQueryError::ProjectionSchema(error.into()))?;
        if let Some(quantifier) = profile.reverse_union() {
            let reverse = pair_projection(true);
            let spec = RowProjectionSpec::new(
                vec![GraphSetColumnType::Vertex; 2],
                reverse.clone(),
                GraphSetQuantifier::All,
            )
            .map_err(StandingQueryError::ProjectionSchema)?;
            let state = self.database.prepare_standing_projection(
                cx,
                incidence,
                spec,
                input_policy,
                self.database.standing_queries.len(),
            )?;
            let reversed = self.append_private(StandingQuery::Projection(Box::new(state)));
            checkpoint()?;
            let operation = match quantifier {
                GraphSetQuantifier::All => SetOperation::UnionAll,
                GraphSetQuantifier::Distinct => SetOperation::UnionDistinct,
            };
            let state = self.database.prepare_standing_set(
                cx,
                [incidence, reversed],
                operation,
                input_policy,
                self.database.standing_queries.len(),
            )?;
            incidence = self.append_private(StandingQuery::Set(Box::new(state)));
            checkpoint()?;
            let reversed = input
                .clone()
                .project(reverse, GraphSetQuantifier::All)
                .map_err(|error| StandingQueryError::ProjectionSchema(error.into()))?;
            input = input
                .combine(GraphSetOperation::Union, quantifier, reversed)
                .map_err(StandingQueryError::SetSchema)?;
        }
        let spec = endpoint_join(1)?;
        let state = self.database.prepare_standing_join_spec(
            cx,
            [incidence, vertices],
            &spec,
            input_policy,
            self.database.standing_queries.len(),
        )?;
        incidence = self.append_private(StandingQuery::Join(Box::new(state)));
        checkpoint()?;
        input = input
            .join(sources.0.clone(), spec)
            .map_err(StandingQueryError::SetSchema)?;
        let counts = count_projection(0, 1);
        let spec = RowProjectionSpec::new(
            vec![GraphSetColumnType::Vertex; 2],
            counts.clone(),
            GraphSetQuantifier::All,
        )
        .map_err(StandingQueryError::ProjectionSchema)?;
        let state = self.database.prepare_standing_projection(
            cx,
            incidence,
            spec,
            input_policy,
            self.database.standing_queries.len(),
        )?;
        incidence = self.append_private(StandingQuery::Projection(Box::new(state)));
        checkpoint()?;
        input = input
            .project(counts, GraphSetQuantifier::All)
            .map_err(|error| StandingQueryError::ProjectionSchema(error.into()))?;

        let degree = PreparedGraphSetAggregate::prepare(
            input,
            &[0],
            &[GraphAggregate::sum_int("degree", 1)],
            0,
            None,
        )
        .map_err(|_| StandingQueryError::Unsupported)?;
        let degree_types = [GraphSetColumnType::Vertex, GraphSetColumnType::Scalar];
        let state = self.database.prepare_standing_group_rows(
            cx,
            incidence,
            degree,
            input_policy,
            self.database.standing_queries.len(),
            &["vertex".into(), "degree".into()],
            &degree_types,
        )?;
        let degrees = self.append_private(StandingQuery::Group(Box::new(state)));
        checkpoint()?;

        let spec = RowJoinSpec::new(&[GraphSetColumnType::Vertex], &degree_types, &[(0, 0)])
            .map_err(StandingQueryError::JoinSchema)?
            .with_kind(RowJoinKind::Left);
        let state = self.database.prepare_standing_join_spec(
            cx,
            [vertices, degrees],
            &spec,
            input_policy,
            self.database.standing_queries.len(),
        )?;
        let selected = self.append_private(StandingQuery::Join(Box::new(state)));
        checkpoint()?;
        let degree = GraphIntegerExpression::prepare_scalar(&[
            GraphIntegerOp::ScalarColumn(2),
            GraphIntegerOp::Literal(Some(0)),
            GraphIntegerOp::Coalesce,
        ])
        .map_err(|_| StandingQueryError::Unsupported)?;
        let spec = RowProjectionSpec::new(
            vec![
                GraphSetColumnType::Vertex,
                GraphSetColumnType::Vertex,
                GraphSetColumnType::Scalar,
            ],
            vec![
                GraphSetProjection::new("vertex", GraphSetValue::Column(0)),
                GraphSetProjection::new("degree", GraphSetValue::Integer(degree)),
            ],
            GraphSetQuantifier::All,
        )
        .map_err(StandingQueryError::ProjectionSchema)?;
        let state = self.database.prepare_standing_projection(
            cx,
            selected,
            spec,
            input_policy,
            self.database.standing_queries.len(),
        )?;
        let degrees = self.append_private(StandingQuery::Projection(Box::new(state)));
        checkpoint()?;

        let nodes = PreparedGraphSetAggregate::prepare(
            sources.0.clone(),
            &[],
            &[GraphAggregate::count_rows("nodes")],
            0,
            None,
        )
        .map_err(|_| StandingQueryError::Unsupported)?;
        let state = self.database.prepare_standing_group_rows(
            cx,
            vertices,
            nodes,
            input_policy,
            self.database.standing_queries.len(),
            &["nodes".into()],
            &[GraphSetColumnType::Scalar],
        )?;
        let node_count = self.append_private(StandingQuery::Group(Box::new(state)));
        checkpoint()?;
        let spec = RowJoinSpec::cross(&degree_types, &[GraphSetColumnType::Scalar])
            .map_err(StandingQueryError::JoinSchema)?;
        let state = self.database.prepare_standing_join_spec(
            cx,
            [degrees, node_count],
            &spec,
            input_policy,
            self.database.standing_queries.len(),
        )?;
        let normalized = self.append_private(StandingQuery::Join(Box::new(state)));
        checkpoint()?;
        let spec = RowProjectionSpec::new(
            vec![
                GraphSetColumnType::Vertex,
                GraphSetColumnType::Scalar,
                GraphSetColumnType::Scalar,
            ],
            vec![
                GraphSetProjection::new("vertex", GraphSetValue::Column(0)),
                GraphSetProjection::new("score", profile.score()?),
            ],
            GraphSetQuantifier::All,
        )
        .map_err(StandingQueryError::ProjectionSchema)?;
        self.database.prepare_standing_projection(
            cx,
            normalized,
            spec,
            policy,
            self.database.standing_queries.len(),
        )
    }
}
