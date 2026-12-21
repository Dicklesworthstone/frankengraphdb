//! Bounded GQL parsing, binding, preparation, and evidence vocabulary.
//!
//! [`PreparedGqlQuery`] owns one coherent statement, bind map and bound plan.

#![forbid(unsafe_code)]

mod aggregation;
pub mod algebra;
mod algebra_exec;
mod branch_text;
mod catalog_ddl;
mod cheapest_path;
mod cheapest_path_stream;
mod cheapest_path_text;
mod construct;
pub mod csv_parameters;
pub mod csv_records;
pub mod csv_write_chain;
pub mod csv_write_script;
mod deletion;
mod edge_merge;
mod edge_merge_query;
pub mod edge_stream;
mod edge_upsert;
mod edge_upsert_query;
mod edge_upsert_rows;
mod edge_upsert_text;
mod evidence_artifact;
mod evidence_cursor;
mod evidence_limits;
mod evidence_page;
pub mod free_join;
mod graph_text;
pub mod id_hash;
pub mod id_sort;
mod identified;
pub mod insertion;
pub mod insertion_query;
mod insertion_query_text;
mod insertion_text;
mod integer_expression;
mod mutation;
mod mutation_program;
mod mutation_program_template;
mod mutation_text;
mod native_write_text;
mod overlay_evidence;
mod parameters;
mod parser;
mod pipeline_aggregate_text;
mod prepared;
pub mod query_write;
pub mod regex;
pub mod result_diff;
pub mod row_aggregate;
pub mod row_join;
pub mod row_projection;
pub mod row_window;
pub mod scan_stream;
mod set_ops;
mod set_text;
mod shortest_walk;
pub mod spill_aggregate;
pub mod spill_set;
pub mod stream;
pub mod symbol_bindings;
mod temporal_aggregate_text;
mod temporal_set_text;
mod temporal_text;
mod trail;
pub mod unwind_write;
mod vertex_merge;
mod vertex_upsert;
mod vertex_upsert_text;
mod walk;
mod write_chain;
mod write_query;
mod write_receipt;
mod write_script;

pub use branch_text::{
    BoundGraphBranchText, GraphBranchTextError, GraphBranchTextErrorKind,
    MAX_GRAPH_BRANCH_NAME_BYTES, PreparedGraphBranchText,
};
pub use cheapest_path::{
    GraphCheapestPathCursor, GraphCheapestPathError, GraphCheapestPathMode, GraphCostPath,
    GraphPathCostError, PreparedGraphCheapestPath,
};
pub use cheapest_path_stream::{
    GraphCheapestPathStream, GraphCheapestPathStreamIterator, GraphCheapestPathStreamState,
};
pub use cheapest_path_text::{
    BoundGraphCheapestPathQuery, GraphCheapestPathTextError, GraphCheapestPathTextErrorKind,
    PreparedGraphCheapestPathText,
};
pub use catalog_ddl::{
    CatalogDdlError, CatalogDdlErrorKind, CatalogScriptStep, GraphBranchRef, GraphBranchSelector,
    GraphCatalogDdl, GraphRevisionSelector, MAX_CATALOG_NAME_BYTES, MAX_CATALOG_SCRIPT_STATEMENTS,
    PreparedGraphCatalogScript,
};
pub use construct::{GqlHostCapabilities, GqlUnsupportedConstruct, GqlUnsupportedConstructKind};
pub use pipeline_aggregate_text::{
    GraphPipelineAggregateTextError, GraphPipelineAggregateTextErrorKind,
    PreparedGraphPipelineAggregateText,
};
pub use write_chain::{
    GraphWriteChainCursor, GraphWriteChainError, GraphWriteChainRead, GraphWriteChainReadPhase,
    GraphWriteChainStep, GraphWriteChainTask, GraphWriteChainTextError, PreparedGraphCallArm,
    PreparedGraphForeach, PreparedGraphReturningCall, PreparedGraphUnitCall,
    PreparedGraphWriteChain, PreparedGraphWriteChainText,
};
pub use write_script::{
    BoundGraphWriteScriptBatch, GraphWriteScriptBatchBindError, GraphWriteScriptBatchError,
    GraphWriteScriptBatchLocation, GraphWriteScriptError, GraphWriteScriptErrorKind,
    GraphWriteScriptExecutionError, MAX_GRAPH_WRITE_SCRIPT_BYTES, PreparedGraphWriteScript,
};

pub use aggregation::{
    BoundAggregate, GraphAggregate, GraphAggregateBuildError, GraphAggregateColumn,
    GraphAggregateError, GraphAggregateFilter, GraphAggregateFunction, GraphAggregateOrder,
    GraphAggregateRow, GraphAggregateTest, GraphAggregateValue, GraphCountSource,
    GraphExactAverage, GraphHavingError, GraphHavingExpression, GraphHavingOp, GraphHavingOperand,
    GraphNullPlacement, MAX_AGGREGATE_FILTERS, MAX_HAVING_INSTRUCTIONS, PositionedEdge,
    PositionedGraph, PreparedGraphAggregate, PreparedGraphCount,
};
pub use algebra::{GraphMatchMode, PreparedGraphPatternFactors};
pub use algebra_exec::{
    GlaExecution, GlaExecutionError, GlaExecutionEvent, GlaExecutionLimits, GlaExecutionStats,
    GlaLimitDimension, GlaLimitExceeded, GovernedCheckpoint, GqlQueryError, GqlQueryExecution,
    GqlQueryPolicy,
};
pub use deletion::{
    GraphDeleteBuildError, GraphDeleteError, GraphDeletePolicy, GraphDeleteProposal,
    GraphDeleteStats, MAX_GRAPH_DELETE_TARGETS, PreparedGraphDelete,
};
pub use edge_merge::{
    GraphEdgeMergeBuildError, GraphEdgeMergeError, GraphEdgeMergeOutcome, GraphEdgeMergePolicy,
    GraphEdgeMergeRequest, GraphEdgeMergeStats, GraphEdgeWholeMergeProposal,
    GraphEdgeWholeMergeRow, MAX_GRAPH_EDGE_MERGE_PROPERTIES, PreparedGraphEdgeMerge,
};
pub use edge_merge_query::{
    GraphEdgeMergeBinding, GraphEdgeMergeQueryBuildError, GraphEdgeMergeQueryError,
    PreparedGraphEdgeMergeQuery,
};
pub use edge_upsert::{
    GraphEdgeUpsertAction, GraphEdgeUpsertBranch, GraphEdgeUpsertBuildError, GraphEdgeUpsertError,
    GraphEdgeUpsertPolicy, GraphEdgeUpsertStats, GraphEdgeUpsertValue,
    MAX_GRAPH_EDGE_UPSERT_ACTIONS, PreparedGraphEdgeUpsert,
};
pub use edge_upsert_query::{
    GraphEdgeReturnBinding, GraphEdgeUpsertBatchStats, GraphEdgeUpsertQueryBuildError,
    GraphEdgeUpsertQueryError, PreparedGraphEdgeUpsertQuery,
};
pub use edge_upsert_rows::{
    GraphEdgeMergeRowAction, GraphEdgeMergeRowActions, GraphEdgeMergeRowComputed,
    PreparedGraphEdgeUpsertRows,
};
pub use edge_upsert_text::{
    GraphEdgeUpsertTextError, GraphEdgeUpsertTextErrorKind, PreparedGraphEdgeUpsertQueryText,
    PreparedGraphEdgeUpsertText,
};
pub use evidence_artifact::{
    GqlEvidenceArtifactKind, GqlEvidenceAuditError, GqlEvidenceDecodeError,
    GqlOverlayResultArtifact, GqlPreparedResultArtifact,
};
pub use evidence_cursor::{
    GqlEvidenceCursor, GqlEvidenceCursorError, GqlEvidenceCursorLimitDimension,
    GqlEvidenceCursorLimitExceeded, GqlEvidenceCursorLimits, GqlEvidenceCursorState,
};
pub use evidence_limits::{
    GqlEvidenceLimitDimension, GqlEvidenceLimitExceeded, GqlEvidenceLimitedAuditError,
    GqlEvidenceLimitedDecodeError, GqlEvidenceLimits,
};
pub use evidence_page::{
    GQL_EVIDENCE_PAGE_TOKEN_LEN, GqlEvidencePage, GqlEvidencePageAuditError, GqlEvidencePageError,
    GqlEvidencePageToken, GqlEvidencePageTokenDecodeError,
};
pub use graph_text::{
    GqlMapArgumentError, GqlMapArgumentText, GqlRefusalClass, GqlTextOffsets,
    GraphAggregateTextSlot, GraphPatternTextError, GraphPatternTextErrorKind,
    GraphSavepointOperation, GraphSymbol, GraphSymbolKind, GraphSymbolResolver,
    MAX_GRAPH_TEXT_BYTES, MAX_GRAPH_TEXT_TOKENS, PreparedGraphAggregateText, PreparedGraphText,
    PreparedGraphTransactionControl, ReverseSymbolCatalog, reads_element_identity,
    starts_fnx_graph_projection, statement_time_required,
};
pub use identified::IdentifiedNeighbors;
pub use insertion_query::{
    GraphInsertBinding, GraphInsertQueryBatch, GraphInsertQueryBuildError,
    GraphInsertQueryCollection, GraphInsertQueryError, GraphInsertQueryOutput,
    PreparedGraphInsertQuery,
};
pub use insertion_query_text::PreparedGraphInsertQueryText;
pub use insertion_text::{GraphInsertTextError, GraphInsertTextErrorKind, PreparedGraphInsertText};
pub use integer_expression::{
    GraphIntegerBinary, GraphIntegerBuildError, GraphIntegerError, GraphIntegerErrorKind,
    GraphIntegerEvaluationError, GraphIntegerExpression, GraphIntegerOp, GraphIntegerUnary,
    GraphNumericFunction, MAX_GRAPH_INTEGER_INSTRUCTIONS,
};
pub use mutation::{
    GraphMutationAction, GraphMutationBatch, GraphMutationBinding, GraphMutationBuildError,
    GraphMutationError, GraphMutationIntent, GraphMutationPolicy, GraphMutationQueryBatch,
    GraphMutationQueryBuildError, GraphMutationQueryError, GraphMutationStats, GraphMutationValue,
    MAX_GRAPH_MUTATION_ACTIONS, PreparedGraphMutation, PreparedGraphMutationQuery,
};
pub use mutation_program::mixed::{
    GraphWriteIdentityRequest, GraphWriteProgramError, GraphWriteProgramPolicy,
    GraphWriteProgramStats, GraphWriteStatement, GraphWriteStepError, GraphWriteStepStats,
    PreparedGraphWriteProgram,
};
pub use mutation_program::{
    GraphMutationProgramBuildError, GraphMutationProgramDimension, GraphMutationProgramError,
    GraphMutationProgramStats, MAX_GRAPH_MUTATION_STATEMENTS, PreparedGraphMutationProgram,
};
pub use mutation_program_template::mixed::{
    GraphWriteProgramTemplateError, GraphWriteTemplateStatement, PreparedGraphWriteProgramTemplate,
};
pub use mutation_program_template::{
    GraphMutationProgramTemplateError, PreparedGraphMutationProgramTemplate,
};
pub use mutation_text::{
    GraphDeleteTextError, GraphDeleteTextErrorKind, GraphEdgeMergeTextError,
    GraphEdgeMergeTextErrorKind, GraphMutationTextError, GraphMutationTextErrorKind,
    GraphVertexMergeTextError, GraphVertexMergeTextErrorKind, PreparedGraphDeleteText,
    PreparedGraphEdgeMergeQueryText, PreparedGraphEdgeMergeText, PreparedGraphMutationQueryText,
    PreparedGraphMutationText, PreparedGraphVertexMergeText,
};
pub use native_write_text::{ArgumentCatalog, BoundNativeGraphWrite, NativeGraphWriteBindError};
pub use overlay_evidence::GqlOverlayResultCertificate;
pub use parameters::{
    GqlListParameter, GqlMapParameter, GqlParameterError, GqlParameterSpec, GqlParameterType,
    GqlParameterValue, GqlParameters, GqlScalarParameter, PreparedGqlTemplate,
};
pub use parser::{
    BindError, BoundPlan, EdgeDirection, ParseError, ParseErrorKind, RelationBind, ReturnProjection,
};
pub use prepared::{
    BudgetedGqlError, BudgetedGqlExecution, GqlBudgetDimension, GqlBudgetExceeded,
    GqlExecutionBudget, GqlExecutionStats, PreparedGqlQuery,
};
pub use set_ops::row_filter;
pub use set_ops::{
    GqlTimeZones, GraphElementKey, GraphElementMetadata, GraphElementMetadataError,
    GraphElementPropertyError, GraphElementReader, GraphListQuantifier,
    GraphPatternFactorExecution, GraphProcedureExecution, GraphProcedureRowCursor, GraphSeeds,
    GraphSetBuildError, GraphSetColumnType, GraphSetExecutionError, GraphSetFilterError,
    GraphSetOperand, GraphSetOperation, GraphSetPredicateOp, GraphSetProjection,
    GraphSetProjectionError, GraphSetQuantifier, GraphSetRowPull, GraphSetSource, GraphSetValue,
    GraphTemporalFunction, GraphValueFunction, MAX_GRAPH_SET_DEPTH, MAX_GRAPH_SET_OPERANDS,
    MaintainedApplyJoin, MaintainedCollectedCount, MaintainedCountJoin, MaintainedDistinctApply,
    MaintainedExistenceJoin, MaintainedFilteredAggregate, MaintainedUnionApply, MaintainedUnionArm,
    MaintainedUnionBody, MaintainedWindowApply, PreparedGraphSet, PreparedGraphSetAggregate,
    PreparedProcedureCall, ProcedureGraphDirection, ProcedureGraphProjection, ProcedureGraphWeight,
    ProcedureMissingWeight, ProcedureParallelEdges, ProcedureSelfLoops, WithElementMetadata,
    WithElementReads, WithProcedureRows, WithProcedures, WithSeededPatterns, procedure_row_source,
    with_element_metadata,
};
pub use set_text::{GraphSetTextError, GraphSetTextErrorKind, PreparedGraphSetText};
pub use shortest_walk::GraphShortestWalkCursor;
pub use temporal_aggregate_text::{
    BoundTemporalAggregateQuery, BoundTemporalGraphAggregateQuery,
    PreparedTemporalGraphAggregateText, TemporalAggregatePlan,
};
pub use temporal_set_text::{
    BoundTemporalGraphSetQuery, GraphTemporalSetTextError, GraphTemporalSetTextErrorKind,
    PreparedTemporalGraphSetText, bind_graph_snapshot_selector,
};
pub use temporal_text::{
    BoundTemporalGraphQuery, GraphTemporalTextError, GraphTemporalTextErrorKind,
    PreparedTemporalGraphText,
};
pub use trail::GraphTrailCursor;
pub use vertex_merge::{
    GraphVertexMergeBuildError, GraphVertexMergeError, GraphVertexMergeOutcome,
    GraphVertexMergePolicy, GraphVertexMergeRowAction, GraphVertexMergeRowActions,
    GraphVertexMergeRowComputed, GraphVertexMergeRowInput, GraphVertexMergeRowsBinding,
    GraphVertexMergeRowsQueryBuildError, GraphVertexMergeRowsQueryError, GraphVertexMergeStats,
    PreparedGraphVertexMerge, PreparedGraphVertexMergeRows, PreparedGraphVertexMergeRowsQuery,
};
pub use vertex_upsert::{
    GraphVertexReturnBinding, GraphVertexUpsertAction, GraphVertexUpsertBranch,
    GraphVertexUpsertBuildError, GraphVertexUpsertError, GraphVertexUpsertPolicy,
    GraphVertexUpsertQueryBuildError, GraphVertexUpsertStats, MAX_GRAPH_VERTEX_UPSERT_ACTIONS,
    PreparedGraphVertexUpsert, PreparedGraphVertexUpsertQuery,
};
pub use vertex_upsert_text::{
    GraphVertexUpsertTextError, GraphVertexUpsertTextErrorKind, PreparedGraphVertexUpsertQueryText,
    PreparedGraphVertexUpsertText,
};
pub use walk::{GraphWalkBounds, GraphWalkBoundsError, GraphWalkCursor, MAX_GRAPH_WALK_HOPS};
pub use write_query::GraphWriteQueryError;
pub use write_receipt::{GraphWriteProgramReceipt, GraphWriteStepReceipt};
