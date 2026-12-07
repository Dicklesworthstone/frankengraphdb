//! Exact counts from a source's already admitted live cardinality.
//!
//! This is a checked physical input to the ordinary aggregate finalizer, not
//! a cached result. Source admission stays the host's responsibility. Only
//! filterless inputs or predicates with metadata-proven populations qualify.
//! Exact metadata also admits COUNT of a proven nonnull vertex or edge identity,
//! and DISTINCT when its exact identity population is known.
//! Property values, nullable bindings and repeated endpoints need real input.
//! The scan-summary path preserves the original evaluator event order. An
//! exact-metadata input spends only its own lookup and finalization work.

use super::*;
use crate::algebra::{EdgeRelation, EdgeRelationSet, GlaDirection};
use fgdb_delta_types::LabelId;

/// The live source whose exact cardinality a checked count can use.
/// A typed edge count examines every admitted edge, including other relations,
/// but only occurrences of the named relation contribute to its value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphCountSource {
    Vertices,
    /// Every directed edge occurrence, including parallel edges and self-loops.
    /// Only exact metadata can replace this input; wildcard scans retain the
    /// ordinary evaluator's per-binding work and scratch transcript.
    Edges,
    /// Vertices with one label, counted once even when they have other labels.
    /// Only exact metadata can replace this input; ordinary label scans retain
    /// their predicate reads and interleaved work/scratch transcript.
    Label(LabelId),
    Relation(RelationId),
    /// Undirected binding occurrences: each non-loop edge contributes both
    /// orientations, while a self-loop contributes once. This is not a count
    /// of distinct relationships or endpoints.
    UndirectedEdges,
    /// Undirected binding occurrences of one relationship type.
    UndirectedRelation(RelationId),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CountInput {
    Single(GraphCountSource),
    Alternatives(EdgeRelationSet, GlaDirection),
    LabelIntersection,
}

impl CountInput {
    fn single(self) -> Option<GraphCountSource> {
        match self {
            Self::Single(source) => Some(source),
            Self::Alternatives(_, _) | Self::LabelIntersection => None,
        }
    }
    /// Collapse the two orientations of each non-loop edge to its one EId.
    fn edge_identities(self) -> Option<Self> {
        match self {
            Self::Single(GraphCountSource::UndirectedEdges) => {
                Some(Self::Single(GraphCountSource::Edges))
            }
            Self::Single(GraphCountSource::UndirectedRelation(r)) => {
                Some(Self::Single(GraphCountSource::Relation(r)))
            }
            Self::Alternatives(set, GlaDirection::Undirected) => {
                Some(Self::Alternatives(set, GlaDirection::Forward))
            }
            _ => None,
        }
    }

    fn lookup<E>(
        self,
        lookup: &mut impl FnMut(GraphCountSource) -> Result<Option<u64>, E>,
    ) -> Result<Option<u64>, E> {
        match self {
            Self::Single(source) => lookup(source),
            Self::Alternatives(set, direction) => {
                // Each identity belongs to one sorted, deduplicated type.
                let mut total = 0_u64;
                for &relation in set.relations() {
                    let source = if direction == GlaDirection::Undirected {
                        GraphCountSource::UndirectedRelation(relation)
                    } else {
                        GraphCountSource::Relation(relation)
                    };
                    let Some(count) = lookup(source)? else {
                        return Ok(None);
                    };
                    let Some(next) = total.checked_add(count) else {
                        return Ok(None);
                    };
                    total = next;
                }
                Ok(Some(total))
            }
            Self::LabelIntersection => unreachable!("label overlap needs its separate proof"),
        }
    }
}

struct Shape {
    source: CountInput,
    columns: usize,
    universal_endpoint_labels: bool,
    distinct_edges: Option<CountInput>,
}

/// A source summary bound to one checked aggregate definition. It borrows
/// that definition, including its output expressions, HAVING and pagination;
/// none can be replaced or omitted while executing the summary.
pub struct PreparedGraphCount<'query> {
    query: &'query PreparedGraphAggregate,
    shape: Shape,
    examined: u64,
    matching: u64,
    distinct_edges: Option<u64>,
    metadata: bool,
}

impl PreparedGraphAggregate {
    fn count_shape(&self, metadata: bool) -> Option<Shape> {
        self.count_shape_with_labels(metadata, false)
    }

    fn count_shape_with_labels(&self, metadata: bool, endpoint_labels: bool) -> Option<Shape> {
        if self.computed_input.is_some()
            || self.relational_input.is_some()
            || !self.keys.is_empty()
            || self.aggregates.is_empty()
            || self
                .aggregates
                .iter()
                .any(|aggregate| match aggregate.function {
                    GraphAggregateFunction::CountRows => false,
                    GraphAggregateFunction::Count | GraphAggregateFunction::CountDistinct => {
                        !metadata
                    }
                    _ => true,
                })
        {
            return None;
        }
        let operators = self.input.plan().operators();
        let (mut source, slots, undirected) = match operators.first()? {
            GlaOperator::ScanVertices => (CountInput::Single(GraphCountSource::Vertices), 1, false),
            GlaOperator::ScanEdges {
                relation,
                direction,
            } if metadata || *direction != GlaDirection::Undirected => (
                match relation {
                    EdgeRelation::One(relation) => {
                        CountInput::Single(if *direction == GlaDirection::Undirected {
                            GraphCountSource::UndirectedRelation(*relation)
                        } else {
                            GraphCountSource::Relation(*relation)
                        })
                    }
                    EdgeRelation::Any => {
                        CountInput::Single(if *direction == GlaDirection::Undirected {
                            GraphCountSource::UndirectedEdges
                        } else {
                            GraphCountSource::Edges
                        })
                    }
                    EdgeRelation::Set(set) if metadata => {
                        CountInput::Alternatives(*set, *direction)
                    }
                    EdgeRelation::Set(_) => return None,
                },
                2,
                *direction == GlaDirection::Undirected,
            ),
            _ => return None,
        };
        let mut columns = None;
        let mut distinct_countable = Vec::new();
        let mut edge_captures = Vec::new();
        let mut universal_endpoint_labels = false;
        for operator in &operators[1..] {
            match operator {
                GlaOperator::Select { slot, predicates }
                    if slots == 1 && columns.is_none() && slot.ordinal() == 0 =>
                {
                    if predicates.is_empty() {
                        return None;
                    }
                    for predicate in predicates {
                        let crate::algebra::VertexPredicate::HasLabel(label) = predicate else {
                            return None;
                        };
                        source = match source {
                            CountInput::Single(GraphCountSource::Vertices) => {
                                CountInput::Single(GraphCountSource::Label(*label))
                            }
                            _ if metadata => CountInput::LabelIntersection,
                            _ => return None,
                        };
                    }
                }
                GlaOperator::Select { slot, predicates }
                    if endpoint_labels
                        && metadata
                        && columns.is_none()
                        && matches!(
                            source,
                            CountInput::Single(
                                GraphCountSource::Edges
                                    | GraphCountSource::Relation(_)
                                    | GraphCountSource::UndirectedEdges
                                    | GraphCountSource::UndirectedRelation(_)
                            )
                        )
                        && slot.ordinal() < slots
                        && predicates.iter().all(|predicate| {
                            matches!(predicate, crate::algebra::VertexPredicate::HasLabel(_))
                        }) =>
                {
                    universal_endpoint_labels = true;
                }
                GlaOperator::CapturePath {
                    capture,
                    start,
                    segments,
                } if metadata
                    && columns.is_none()
                    && slots == 2
                    && start.ordinal() == 0
                    && matches!(segments.as_slice(), [end] if end.ordinal() == 1)
                    && !edge_captures.contains(capture) =>
                {
                    // An edge root binds one existing relationship per
                    // occurrence. Its one-edge capture cannot be null, filter a
                    // row, or collapse parallel edges. No expansion or OPTIONAL
                    // is admitted by this shape, so captures cannot refer to a
                    // different path or a null-extended relationship.
                    edge_captures.push(*capture);
                }
                GlaOperator::ProjectValues { columns: output }
                    if columns.is_none()
                        && output.iter().all(|column| match column {
                            ValueProjection::Vertex { slot } => slot.ordinal() < slots,
                            ValueProjection::Path {
                                capture,
                                function: crate::algebra::GraphPathFunction::Edge,
                            } => metadata && edge_captures.contains(capture),
                            _ => false,
                        }) =>
                {
                    columns = Some(output.len());
                    distinct_countable = output
                        .iter()
                        .map(|column| match column {
                            // A vertex scan visits each identity once, even
                            // with a label filter. An edge scan can repeat
                            // either endpoint through parallel edges, loops,
                            // or different incident relationships.
                            ValueProjection::Vertex { .. } => slots == 1,
                            // Directed roots visit each EId once. Undirected
                            // roots repeat a non-loop EId in both orientations.
                            ValueProjection::Path { .. } => true,
                            _ => false,
                        })
                        .collect();
                }
                GlaOperator::OrderByValues if columns.is_some() => {}
                GlaOperator::Limit {
                    offset: 0,
                    count: None,
                } if columns.is_some() => {}
                // In particular, even a SelectBoolean that currently looks
                // constant keeps its normal expression/error semantics.
                _ => return None,
            }
        }
        let columns = columns?;
        // COUNT(expr) ignores NULL, unlike COUNT(*). Every admitted projection
        // above is a present identity. DISTINCT additionally requires one
        // unique identity per source occurrence; nonnull endpoints alone are
        // insufficient. Retain both proofs at this physical-input boundary.
        if self.aggregates.iter().any(|aggregate| {
            matches!(
                aggregate.function,
                GraphAggregateFunction::Count | GraphAggregateFunction::CountDistinct
            ) && aggregate.column.is_none_or(|column| {
                column >= columns
                    || (aggregate.function == GraphAggregateFunction::CountDistinct
                        && !distinct_countable[column])
            })
        }) {
            return None;
        }
        // Keep captured-edge inputs on their existing identified-source path.
        // This additional proof admits only ordinary endpoint selections, so
        // an unavailable proof falls back to the original binding visitor.
        if universal_endpoint_labels && !edge_captures.is_empty() {
            return None;
        }
        // On an undirected root, a distinct edge count uses the physical EId
        // population. Its accompanying non-distinct counts use oriented rows.
        // Distinct endpoints were excluded above: neither statistic counts them.
        let mut distinct_edges = None;
        if undirected
            && self
                .aggregates
                .iter()
                .any(|a| a.function == GraphAggregateFunction::CountDistinct)
        {
            let identities = source.edge_identities()?;
            if self
                .aggregates
                .iter()
                .all(|a| a.function == GraphAggregateFunction::CountDistinct)
            {
                source = identities;
            } else {
                distinct_edges = Some(identities);
            }
        }
        Some(Shape {
            source,
            columns,
            universal_endpoint_labels,
            distinct_edges,
        })
    }

    /// Whether exact live-source counts can replace this definition's input
    /// traversal. Labels, wildcard edges, filters, grouping, computed values,
    /// undirected or multi-hop patterns and other aggregate functions return
    /// `None`. Wildcard edges have a different ordinary visitor transcript.
    #[must_use]
    pub fn count_summary_source(&self) -> Option<GraphCountSource> {
        self.count_shape(false)
            .and_then(|shape| match shape.source.single()? {
                GraphCountSource::Edges
                | GraphCountSource::Label(_)
                | GraphCountSource::UndirectedEdges
                | GraphCountSource::UndirectedRelation(_) => None,
                source => Some(source),
            })
    }

    /// The exact current-snapshot cardinality this definition may consume.
    /// Filterless edges may name one relation or match every type;
    /// one vertex-label predicate also qualifies. COUNT of the root vertex,
    /// either edge endpoint, or the captured one-hop edge is equivalent to
    /// COUNT(*) because each admitted occurrence has that identity. DISTINCT
    /// also qualifies for the root vertex or a directed captured edge, whose
    /// identities are unique per occurrence. An undirected DISTINCT edge count uses the physical edge population.
    /// Mixed distinct/non-distinct undirected counts require two lookups.
    /// Multiple labels, property predicates and label-filtered edge counts
    /// need additional proofs of their intersection's size.
    #[must_use]
    pub fn count_metadata_source(&self) -> Option<GraphCountSource> {
        self.count_shape(true)
            .filter(|shape| shape.distinct_edges.is_none())
            .and_then(|shape| shape.source.single())
    }

    /// Keep potential exact-count definitions on the host's metadata path,
    /// including edge endpoint labels whose universality it must prove from
    /// one snapshot. This shape-only candidate supplies neither counts nor
    /// that proof; execution still requires the checked metadata preparation.
    pub(crate) fn count_metadata_candidate_source(&self) -> Option<GraphCountSource> {
        self.count_shape_with_labels(true, true)
            .and_then(|shape| shape.source.single())
    }

    /// Whether this count can sum exact populations of disjoint
    /// relationship types. A host without a complete relation histogram at
    /// its selected cut can keep its ordinary scan strategy.
    #[must_use]
    pub fn can_count_relation_alternation(&self) -> bool {
        matches!(
            self.input.plan().operators().first(),
            Some(GlaOperator::ScanEdges {
                relation: EdgeRelation::Set(_),
                ..
            })
        ) && self.count_shape(true).is_some()
    }

    /// A mixed undirected count needs both the number of oriented bindings
    /// and the number of physical relationships from the same snapshot.
    #[must_use]
    pub fn counts_edge_identities_and_orientations(&self) -> bool {
        self.count_shape(true)
            .is_some_and(|shape| shape.distinct_edges.is_some())
    }

    /// Whether exact per-label populations may prove a vertex conjunction.
    /// The proof checks overlap at execution against the selected generation.
    #[must_use]
    pub fn can_count_label_intersection(&self) -> bool {
        matches!(
            self.input.plan().operators().first(),
            Some(GlaOperator::ScanVertices)
        ) && self
            .count_shape(true)
            .is_some_and(|shape| shape.source == CountInput::LabelIntersection)
    }

    /// Bind a trusted source's exact, already admitted counts to this query.
    /// `examined` counts all live rows that the ordinary input iterator would
    /// yield; `matching` counts the named relation's occurrences, or the same
    /// live vertex count for a vertex input. Both must describe the same
    /// snapshot, cut and visible scope as source admission. This constructor
    /// checks the query shape, source kind and the counts' structural bounds
    /// before the host spends any admission work.
    #[must_use]
    pub fn prepare_count_summary(
        &self,
        source: GraphCountSource,
        examined: u64,
        matching: u64,
    ) -> Option<PreparedGraphCount<'_>> {
        let shape = self.count_shape(false)?;
        if shape.source.single() != Some(source)
            || matches!(
                source,
                GraphCountSource::Edges
                    | GraphCountSource::Label(_)
                    | GraphCountSource::UndirectedEdges
                    | GraphCountSource::UndirectedRelation(_)
            )
            || matching > examined
            || (source == GraphCountSource::Vertices && examined != matching)
        {
            return None;
        }
        Some(PreparedGraphCount {
            query: self,
            shape,
            examined,
            matching,
            distinct_edges: None,
            metadata: false,
        })
    }

    /// Bind an exact cardinality read from a trusted generation's metadata.
    /// The host must prove the same cut and unrestricted visible scope, admit
    /// the metadata read, and charge its actual lookup work. This is a distinct
    /// physical input: it does not replay work for rows it never traverses.
    /// Output expressions, HAVING, ordering, pagination and errors still use
    /// the original aggregate finalizer.
    #[must_use]
    pub fn prepare_count_metadata(
        &self,
        source: GraphCountSource,
        matching: u64,
    ) -> Option<PreparedGraphCount<'_>> {
        let shape = self.count_shape(true)?;
        (shape.distinct_edges.is_none() && shape.source.single() == Some(source)).then_some(
            PreparedGraphCount {
                query: self,
                shape,
                examined: 0,
                matching,
                distinct_edges: None,
                metadata: true,
            },
        )
    }

    /// Bind exact current-generation counts, summing disjoint relation
    /// alternatives or proving vertex-label intersections and universal endpoint
    /// labels over that same live vertex population.
    ///
    /// The host supplies trusted, unrestricted counts at one exact cut and
    /// admits every lookup through its ordinary controls. Unknown counts or
    /// a proper label subset return `None`; independent population sizes never
    /// estimate an intersection. The complete shape is checked before the
    /// first lookup, and property predicates, captures and extra hops retain
    /// their ordinary sources. Output expressions and errors remain native.
    pub fn prepare_count_metadata_with_universal_labels<E>(
        &self,
        mut lookup: impl FnMut(GraphCountSource) -> Result<Option<u64>, E>,
    ) -> Result<Option<PreparedGraphCount<'_>>, E> {
        let Some(shape) = self.count_shape_with_labels(true, true) else {
            return Ok(None);
        };
        let matching = match shape.source {
            CountInput::LabelIntersection => {
                let Some(vertices) = lookup(GraphCountSource::Vertices)? else {
                    return Ok(None);
                };
                // Universal labels impose no restriction. A zero population
                // proves an empty intersection; otherwise two distinct proper
                // subsets have unknown overlap, even with equal cardinalities.
                let mut subset = None;
                let mut ambiguous = false;
                let mut size = vertices;
                'labels: for operator in self.input.plan().operators() {
                    if let GlaOperator::Select { predicates, .. } = operator {
                        for predicate in predicates {
                            let crate::algebra::VertexPredicate::HasLabel(label) = predicate else {
                                unreachable!("the shape checked every label predicate")
                            };
                            let Some(count) = lookup(GraphCountSource::Label(*label))? else {
                                return Ok(None);
                            };
                            if count > vertices {
                                return Ok(None);
                            }
                            if count == 0 {
                                size = 0;
                                break 'labels;
                            }
                            if count < vertices {
                                ambiguous |= subset.is_some_and(|previous| previous != *label);
                                subset = Some(*label);
                                size = count;
                            }
                        }
                    }
                }
                if size != 0 && ambiguous {
                    return Ok(None);
                }
                size
            }
            source => {
                let Some(count) = source.lookup(&mut lookup)? else {
                    return Ok(None);
                };
                count
            }
        };
        let distinct_edges = if let Some(source) = shape.distinct_edges {
            let Some(identities) = source.lookup(&mut lookup)? else {
                return Ok(None);
            };
            // Each EId contributes one or two bindings. Do not multiply at
            // u64's upper bound, or accept inconsistent host populations.
            if identities > matching || matching - identities > identities {
                return Ok(None);
            }
            Some(identities)
        } else {
            None
        };
        if shape.universal_endpoint_labels {
            let Some(vertices) = lookup(GraphCountSource::Vertices)? else {
                return Ok(None);
            };
            for operator in self.input.plan().operators() {
                if let GlaOperator::Select { predicates, .. } = operator {
                    for predicate in predicates {
                        let crate::algebra::VertexPredicate::HasLabel(label) = predicate else {
                            unreachable!("the complete metadata shape checked every predicate")
                        };
                        if lookup(GraphCountSource::Label(*label))? != Some(vertices) {
                            return Ok(None);
                        }
                    }
                }
            }
        }
        Ok(Some(PreparedGraphCount {
            query: self,
            shape,
            examined: 0,
            matching,
            distinct_edges,
            metadata: true,
        }))
    }
}

impl PreparedGraphCount<'_> {
    /// Execute the bound physical input with the original aggregate finalizer.
    /// A scan summary replays the scan's evaluator transcript; exact metadata
    /// spends one cardinality update. The host must first admit its source and
    /// deduct that work/scratch from `policy`. No record allowance is reset,
    /// and LIMIT 0 still consumes source and evaluator work before output.
    pub fn execute_governed<E, C>(
        &self,
        snapshot_records: u64,
        policy: GqlQueryPolicy,
        checkpoint: impl crate::GovernedCheckpoint<C>,
    ) -> Result<GqlQueryExecution<GraphAggregateRow>, GqlQueryError<GraphAggregateError<E>, C>>
    {
        self.execute_with_reads(
            snapshot_records,
            &mut crate::set_ops::no_element_reads,
            policy,
            checkpoint,
        )
    }

    /// Finalize an exact source count with the host's pinned element-property
    /// reader. Output expressions still execute after the original scan work,
    /// including for empty sources and LIMIT 0.
    pub fn execute_governed_with_element_reads<E, C>(
        &self,
        snapshot_records: u64,
        mut elements: impl crate::GraphElementReader<E>,
        policy: GqlQueryPolicy,
        checkpoint: impl crate::GovernedCheckpoint<C>,
    ) -> Result<GqlQueryExecution<GraphAggregateRow>, GqlQueryError<GraphAggregateError<E>, C>>
    {
        self.execute_with_reads(
            snapshot_records,
            &mut crate::set_ops::projection::HostElements(&mut elements),
            policy,
            checkpoint,
        )
    }

    fn execute_with_reads<E, C>(
        &self,
        snapshot_records: u64,
        elements: &mut crate::set_ops::ElementRead<'_, E>,
        policy: GqlQueryPolicy,
        mut checkpoint: impl crate::GovernedCheckpoint<C>,
    ) -> Result<GqlQueryExecution<GraphAggregateRow>, GqlQueryError<GraphAggregateError<E>, C>>
    {
        checkpoint.unit().map_err(GqlQueryError::Interrupted)?;
        policy
            .rows
            .check(GqlBudgetDimension::SnapshotRecords, snapshot_records)
            .map_err(GqlQueryError::Rows)?;
        let mut charges = Charges::new(checkpoint, policy, snapshot_records);
        charges.event(GlaExecutionEvent::ScratchEntry)?;
        let mut state = new_group(&self.query.aggregates, &mut |event| charges.event(event))?;

        // Identity projections spend one Work each and have no variable
        // payload. A global group spends one lookup and one update per
        // aggregate. Vertex scans do that for every vertex after their two
        // scan/projection events. The single-edge visitor first spends one
        // Work per examined edge, then visits its nonempty weighted total
        // once. Every event here is Work: no reader or data exception can
        // occur between them for a shape admitted above.
        let visit_work = self.shape.columns as u128 + 1 + self.query.aggregates.len() as u128;
        let work = if self.metadata {
            // One admitted weighted cardinality and one update per aggregate.
            1 + self.query.aggregates.len() as u128
        } else {
            match self
                .shape
                .source
                .single()
                .expect("scan summaries admit one source")
            {
                GraphCountSource::Vertices => u128::from(self.examined) * (2 + visit_work),
                GraphCountSource::Edges
                | GraphCountSource::Label(_)
                | GraphCountSource::UndirectedEdges
                | GraphCountSource::UndirectedRelation(_) => {
                    unreachable!("this input admits exact metadata, never scan summaries")
                }
                GraphCountSource::Relation(_) => {
                    u128::from(self.examined) + u128::from(self.matching > 0) * visit_work
                }
            }
        };
        let visited = charges.work(work).map(|()| {
            for (cell, aggregate) in state.iter_mut().zip(&self.query.aggregates) {
                // A checked unique identity count needs no retained set.
                // Count is also the ordinary finalized representation of a
                // DISTINCT count; output expressions and HAVING still run
                // through the unchanged aggregate finalizer below.
                debug_assert!(matches!(
                    cell,
                    Accumulator::Count(_) | Accumulator::Distinct(_)
                ));
                let count = if aggregate.function == GraphAggregateFunction::CountDistinct {
                    self.distinct_edges.unwrap_or(self.matching)
                } else {
                    self.matching
                };
                *cell = Accumulator::Count(count);
            }
        });
        let finished = visited.and_then(|()| {
            let mut groups = BTreeMap::new();
            groups.insert(Vec::new(), state);
            let value =
                self.query
                    .finish_groups_with_elements(&groups, elements, &mut |event| {
                        charges.event(event)
                    })?;
            charges.event(GlaExecutionEvent::Work)?;
            Ok(value)
        });
        // Like execute_input, settle deferred host work before exposing any
        // evaluator/output error or result. A refusing host is not polled
        // again after settlement fails.
        charges.settle()?;
        Ok(GqlQueryExecution {
            value: finished?,
            rows: charges.rows,
            evaluator: charges.evaluator,
        })
    }
}

#[cfg(test)]
mod tests;
