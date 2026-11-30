//! Public Chronicle -> Strata -> Prism checks. No fabricated source anchors.
#![recursion_limit = "256"]

use asupersync::{Budget, runtime::RuntimeBuilder};
use fgdb::{Database, DatabaseKeys, MemVfs, WriteBatch};
use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId};
use fgdb_prism::*;
use fgdb_strata::tiered::sealed::{SealedError, SealedLimits};
use fgdb_types::context::SimulationCheckpointProbe;
use fgdb_types::{
    CanonicalScalar, DatabaseSecurityNamespaceId, EId, PurposeContexts, QueryCx, VId,
};
use std::mem::size_of;
use std::sync::Arc;

fn keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0x81; 32],
        DatabaseSecurityNamespaceId([0x82; 32]),
        [0x83; 32],
    )
}
fn options(direction: Directedness) -> FnxReadOptions {
    FnxReadOptions {
        as_of: None,
        selection: FnxSelection {
            vertex_labels: Some(LabelId(1)).into(),
            relations: Some(RelationId(1)).into(),
            weight: FnxWeightSpec::Property {
                key: PropertyKeyId(1),
                missing: MissingWeightPolicy::Reject,
            },
        },
        projection: ProjectionSpec {
            directedness: direction,
            parallel_edges: ParallelEdgePolicy::Sum,
            self_loops: SelfLoopPolicy::Keep,
        },
        source_limits: FnxSourceLimits {
            max_work_units: 100_000,
            max_scratch_entries: 10_000,
            max_staging_bytes: 1 << 20,
        },
        projection_limits: ProjectionLimits {
            max_vertices: 100,
            max_input_edges: 1000,
            max_adjacency_entries: 2000,
            max_workspace_bytes: 1 << 20,
        },
        execution_limits: FnxExecutionLimits {
            max_iterations: 1000,
            max_result_rows: 100,
            max_estimated_work: 1 << 26,
        },
    }
}
fn memory() -> FnxMemoryLimits {
    FnxMemoryLimits {
        max_kernel_workspace_bytes: 1 << 20,
        max_result_bytes: 1 << 20,
    }
}
fn fixture() -> WriteBatch {
    let mut batch = WriteBatch::new(RelationId(1));
    for v in [1, 2, 3, 4, u128::MAX] {
        batch.create_vertex(VId(v), vec![LabelId(1)], vec![]);
    }
    batch.create_vertex(VId(99), vec![LabelId(2)], vec![]);
    // Canonical sum 1 + 2^53 + 1 = 2^53. Summing outgoing and incoming groups
    // separately changes one face to 2^53 + 2 and destroys symmetry.
    for (eid, s, t, weight) in [
        (1, 1, 2, 1),
        (2, 2, 1, 1i64 << 53),
        (3, 1, 2, 1),
        (4, 2, 3, 0),
        (5, 3, 4, 2),
        (6, 4, 2, 1),
        (7, 2, 2, 3),
        (8, 4, u128::MAX, 4),
    ] {
        batch.add_edge(
            EId(eid),
            VId(s),
            VId(t),
            vec![(PropertyKeyId(1), CanonicalScalar::Int(weight))],
        );
    }
    // More than eight raw incidences forces the existing compressed CSR tier.
    for eid in 100..110 {
        batch.add_edge(
            EId(eid),
            VId(1),
            VId(3),
            vec![(PropertyKeyId(1), CanonicalScalar::Int(1))],
        );
    }
    for (eid, s, t) in [(900, 99, 2), (901, 3, 99)] {
        batch.add_edge(
            EId(eid),
            VId(s),
            VId(t),
            vec![(PropertyKeyId(1), CanonicalScalar::Bool(true))],
        );
    }
    batch
}
async fn project(db: &Database<MemVfs>, cx: &QueryCx, opt: FnxReadOptions) -> SealedGraphView {
    db.prism_sealed_projection_at(
        cx,
        opt.as_of,
        opt.selection,
        opt.projection,
        opt.projection_limits,
        opt.source_limits,
        SealedLimits::default(),
    )
    .await
    .unwrap()
}
fn row(
    graph: &SealedGraphView,
    cx: &QueryCx,
    source: usize,
    lower: Option<VId>,
) -> Vec<(usize, u64)> {
    let mut cursor = graph.neighbor_cursor_from(cx, source, lower).unwrap();
    let mut values = Vec::new();
    while let Some((target, weight)) = cursor.next(cx).unwrap() {
        values.push((target, weight.to_bits()));
    }
    assert!(cursor.next(cx).unwrap().is_none());
    values
}
fn call(text: &str) -> FnxCallSpec {
    FnxCallSpec::bind(text, &FnxParameters::new()).unwrap()
}
const RANK: &str = "CALL fnx.pagerank(0.85,1000,1e-10,true) YIELD score,vertex";
const BFS: &str = "CALL fnx.single_source_shortest_path_length(1) YIELD vertex,distance";
const CC: &str = "CALL fnx.connected_components() YIELD vertex,component";
const WCC: &str = "CALL fnx.weakly_connected_components() YIELD vertex,component";
const SCC: &str = "CALL fnx.strongly_connected_components() YIELD vertex,component";

async fn exact_sealed_limits(
    procedure: &FnxCallSpec,
    query: &QueryCx,
    graph: &SealedGraphView,
    options: FnxReadOptions,
    expected: &FnxResult,
    db: &Database<MemVfs>,
) {
    let limits = options.execution_limits;
    let n = graph.node_count();
    let integer = size_of::<usize>();
    assert_eq!(graph.selection(), options.selection);
    assert_eq!(graph.spec(), options.projection);
    // These kernels borrow the admitted opposite face and/or retain an
    // optional active frontier. Derive mandatory arrays from their layouts
    // and any missing incoming-index peak from an independent source owner.
    // Shared projection directories and degrees are already charged once.
    let layout = match procedure.algorithm() {
        FnxAlgorithm::Cdlp { max_iter } => Some((
            n * if max_iter == 0 { integer } else { 4 * integer },
            n != 0 && max_iter != 0 && graph.spec().directedness != Directedness::Undirected,
            if n != 0 && max_iter >= 2 {
                n * integer + 2 * n.div_ceil(64) * (size_of::<u64>() + integer)
            } else {
                0
            },
        )),
        FnxAlgorithm::DirectedClusteringCoefficient => Some((
            (n * (4 * integer + size_of::<u8>())).max(n * (2 * integer + size_of::<f64>())),
            n != 0,
            0,
        )),
        FnxAlgorithm::Foundation(FoundationAlgorithm::BetweennessCentrality) => Some((
            n * (2 * integer + 3 * size_of::<f64>()),
            n != 0 && graph.spec().directedness != Directedness::Undirected,
            0,
        )),
        _ => None,
    };
    let workspace = if let Some((arrays, reverse, frontier)) = layout {
        // The affected fixtures are below the producer's 512-vertex prefix
        // threshold. Their generous original admission retains incoming
        // degrees, which the opposite face borrows without another allocation.
        assert!(n < 512, "this declared layout is for the small fixtures");
        let index = if reverse {
            let source_directory = n * (size_of::<VId>() + integer)
                + graph
                    .incoming_index_stats()
                    .map_or(0, |stats| stats.charged_workspace_bytes);
            assert_eq!(
                graph.charged_workspace_bytes(),
                source_directory + n * integer,
                "the fixture retains the incoming degrees borrowed by the opposite face"
            );
            let mut opposite_options = options;
            assert_ne!(graph.spec().directedness, Directedness::Undirected);
            opposite_options.projection.directedness =
                if graph.spec().directedness == Directedness::Directed {
                    Directedness::Reversed
                } else {
                    Directedness::Directed
                };
            let opposite = project(db, query, opposite_options).await;
            assert_eq!(opposite.binding(), graph.binding());
            assert_eq!(opposite.selection(), graph.selection());
            assert_eq!(opposite.vertex_ids(), graph.vertex_ids());
            assert_eq!(
                opposite.scan_incidence_bound(),
                graph.scan_incidence_bound()
            );
            if opposite.spec().directedness == Directedness::Reversed {
                let stats = opposite.incoming_index_stats().unwrap();
                assert_eq!(stats.incidences, graph.scan_incidence_bound());
                stats.charged_workspace_bytes
            } else {
                assert!(opposite.incoming_index_stats().is_none());
                0
            }
        } else {
            0
        };
        let mandatory = arrays + index;
        let optional = frontier;
        assert_eq!(
            expected.certificate.kernel_workspace_bytes,
            mandatory + optional,
            "full allowance retains the declared optional backing"
        );
        Some((arrays, index, mandatory, optional))
    } else {
        None
    };
    let result_bytes = procedure.outputs().len() * size_of::<String>()
        + procedure
            .outputs()
            .iter()
            .map(|column| column.name.len())
            .sum::<usize>()
        + expected.rows.len()
            * (size_of::<Vec<FnxValue>>() + procedure.outputs().len() * size_of::<FnxValue>());
    let exact = FnxExecutionLimits {
        max_estimated_work: expected.certificate.estimated_work,
        max_result_rows: expected.rows.len(),
        ..limits
    };
    let memory = FnxMemoryLimits {
        max_kernel_workspace_bytes: expected.certificate.kernel_workspace_bytes,
        max_result_bytes: result_bytes,
    };
    assert_eq!(
        procedure
            .execute_sealed(query, graph, exact, memory)
            .unwrap(),
        *expected
    );
    for (dimension, (limits, memory)) in [
        (
            FnxExecutionLimits {
                max_estimated_work: exact.max_estimated_work - 1,
                ..exact
            },
            memory,
        ),
        (
            FnxExecutionLimits {
                max_result_rows: exact.max_result_rows - 1,
                ..exact
            },
            memory,
        ),
        (
            exact,
            FnxMemoryLimits {
                max_kernel_workspace_bytes: memory.max_kernel_workspace_bytes - 1,
                ..memory
            },
        ),
        (
            exact,
            FnxMemoryLimits {
                max_result_bytes: memory.max_result_bytes - 1,
                ..memory
            },
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let result = procedure.execute_sealed(query, graph, limits, memory);
        if dimension == 2 && workspace.is_some_and(|(_, _, _, optional)| optional != 0) {
            let actual = result.unwrap();
            same_workspace_answer(&actual, expected);
            let (_, _, mandatory, _) = workspace.unwrap();
            assert!(actual.certificate.kernel_workspace_bytes >= mandatory);
            assert!(actual.certificate.kernel_workspace_bytes <= memory.max_kernel_workspace_bytes);
            assert!(
                actual.certificate.kernel_workspace_bytes
                    < expected.certificate.kernel_workspace_bytes
            );
        } else {
            assert!(
                result.is_err(),
                "minus-one dimension {dimension}: {result:?}"
            );
        }
    }
    if let Some((arrays, index, mandatory, _)) = workspace {
        let exact_memory = FnxMemoryLimits {
            max_kernel_workspace_bytes: mandatory,
            ..memory
        };
        let actual = procedure
            .execute_sealed(query, graph, exact, exact_memory)
            .unwrap();
        same_workspace_answer(&actual, expected);
        assert_eq!(actual.certificate.kernel_workspace_bytes, mandatory);
        if mandatory != 0 {
            let below = procedure.execute_sealed(
                query,
                graph,
                exact,
                FnxMemoryLimits {
                    max_kernel_workspace_bytes: mandatory - 1,
                    ..memory
                },
            );
            let expected_refusal = if index != 0 {
                matches!(&below, Err(FnxSealedExecutionError::Source(
                    SealedProjectionError::Read(SealedError::Limit {
                        resource: "incoming workspace bytes", requested, limit,
                    })
                )) if *requested == index && *limit == index - 1)
            } else {
                matches!(&below, Err(FnxSealedExecutionError::Execution(
                    FnxExecutionError::LimitExceeded {
                        resource: "kernel workspace bytes", requested, limit,
                    }
                )) if *requested == arrays && *limit == arrays - 1)
            };
            assert!(expected_refusal, "mandatory workspace minus one: {below:?}");
        }
    }
}

fn same_workspace_answer(actual: &FnxResult, expected: &FnxResult) {
    assert_eq!(actual.columns, expected.columns);
    assert_eq!(actual.rows, expected.rows);
    let actual = &actual.certificate;
    let expected = &expected.certificate;
    assert_eq!(actual.registry_version, expected.registry_version);
    assert_eq!(
        actual.implementation_revision,
        expected.implementation_revision
    );
    assert_eq!(actual.execution_kernel, expected.execution_kernel);
    assert_eq!(actual.kernel_source_digest, expected.kernel_source_digest);
    assert_eq!(actual.numeric_profile, expected.numeric_profile);
    assert_eq!(actual.snapshot, expected.snapshot);
    assert_eq!(actual.projection_digest, expected.projection_digest);
    assert_eq!(actual.call_digest, expected.call_digest);
    assert_eq!(actual.result_digest, expected.result_digest);
    assert_eq!(actual.adapter, expected.adapter);
    assert_eq!(actual.vertices, expected.vertices);
    assert_eq!(actual.edges, expected.edges);
    assert_eq!(actual.input_edges, expected.input_edges);
    assert_eq!(actual.estimated_work, expected.estimated_work);
    // Optional frontier backing may change the kernel's actual witness and
    // certificate digest. Logical answers and all selected
    // source identities above remain exact; this is not RSS or a perf win.
}

#[test]
fn sealed_cdlp_matches_decoded_calls_across_history_directions_and_reductions() {
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys()).await.unwrap();
        let original = db.write(&commit, fixture()).await.unwrap();
        let mut update = WriteBatch::new(RelationId(1));
        update.create_vertex(VId(40), vec![LabelId(1)], vec![]);
        update.delete_edge(EId(6));
        update.add_edge(EId(3000), VId(1), VId(u128::MAX),
            vec![(PropertyKeyId(1), CanonicalScalar::Int(7))]);
        let current = db.write(&commit, update).await.unwrap();
        let view = db.read_session().unwrap();
        for at in [original, current] {
            for direction in [Directedness::Directed, Directedness::Reversed, Directedness::Undirected] {
                for reduction in [ParallelEdgePolicy::Sum, ParallelEdgePolicy::Minimum,
                    ParallelEdgePolicy::Maximum, ParallelEdgePolicy::CollapseUnit] {
                    let mut opt = options(direction);
                    opt.as_of = Some(at);
                    opt.projection.parallel_edges = reduction;
                    opt.projection.self_loops = SelfLoopPolicy::Drop;
                    let graph = project(&db, &query, opt).await;
                    for iterations in [0, 1, 2, 5] {
                        let text = format!("CALL fnx.cdlp(max_iter => {iterations}) YIELD component AS community,vertex AS node");
                        let procedure = call(&text);
                        assert!(procedure.supports_sealed_execution());
                        let expected = view.execute_fnx(&query, &procedure, opt).unwrap();
                        let actual = procedure.execute_sealed(&query, &graph, opt.execution_limits, memory()).unwrap();
                        assert_eq!(actual.columns, expected.analytics.columns);
                        assert_eq!(actual.rows, expected.analytics.rows,
                            "{at:?} {direction:?} {reduction:?} {iterations}");
                        assert_eq!(actual.certificate.result_digest, expected.analytics.certificate.result_digest);
                        assert_eq!(actual.certificate.adapter, AdapterPath::CompressedCursor);
                        assert_eq!(actual.certificate.snapshot, graph.binding());
                        assert_eq!(actual.rows.len(), graph.node_count());
                        if iterations == 0 {
                            for row in &actual.rows {
                                assert_eq!(row[0], row[1], "zero rounds retain each stable VId");
                            }
                        }
                        exact_sealed_limits(&procedure, &query, &graph, opt, &actual, &db).await;
                        if iterations == 2 && reduction == ParallelEdgePolicy::Sum {
                            let hosted = db.call_fnx_sealed(&query, &text, &FnxParameters::new(),
                                opt, memory(), SealedLimits::default()).await.unwrap();
                            assert_eq!(hosted.analytics, actual);
                        }
                    }
                }
                let opt = options(direction);
                let graph = project(&db, &query, opt).await;
                // The registered loop refusal applies even with zero rounds.
                for iterations in [0, 2] {
                    assert!(matches!(FnxCallSpec::cdlp(iterations).execute_sealed(
                        &query, &graph, opt.execution_limits, memory()),
                        Err(FnxSealedExecutionError::Execution(FnxExecutionError::SelfLoopRefused))));
                }
            }
        }
        assert_eq!(contexts.outstanding_obligations(), 0);
    });
}

#[test]
fn sealed_cdlp_auxiliary_face_and_output_guards_preserve_the_source_after_refusal() {
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys())
            .await
            .unwrap();
        db.write(&commit, fixture()).await.unwrap();
        let mut opt = options(Directedness::Directed);
        opt.projection.self_loops = SelfLoopPolicy::Drop;
        let graph = project(&db, &query, opt).await;
        let procedure = FnxCallSpec::cdlp(2);
        let before = graph.digest();
        let steps = std::cell::Cell::new(0usize);
        let expected = procedure
            .execute_sealed_with_checkpoint(&query, &graph, opt.execution_limits, memory(), || {
                steps.set(steps.get() + 1);
                Ok(())
            })
            .unwrap();
        let total = steps.get();
        assert!(total > graph.input_edge_count());
        // Every boundary includes incoming-index build, parallel-edge reduction,
        // iteration and final public-row encoding. A refusal publishes no rows.
        for stop in 1..=total {
            steps.set(0);
            assert!(
                procedure
                    .execute_sealed_with_checkpoint(
                        &query,
                        &graph,
                        opt.execution_limits,
                        memory(),
                        || {
                            steps.set(steps.get() + 1);
                            if steps.get() == stop {
                                Err(SealedProjectionError::UnknownOrdinal(usize::MAX))
                            } else {
                                Ok(())
                            }
                        }
                    )
                    .is_err(),
                "guard at {stop}/{total} must prevent publication"
            );
            assert_eq!(steps.get(), stop);
            assert_eq!(graph.digest(), before);
        }
        assert_eq!(
            procedure
                .execute_sealed(&query, &graph, opt.execution_limits, memory())
                .unwrap(),
            expected
        );
        assert_eq!(contexts.outstanding_obligations(), 0);
    });
}

const DIRECTED_LCC: &str =
    "CALL fnx.directed_clustering_coefficient() YIELD score AS coefficient,vertex AS node";

#[test]
fn sealed_directed_clustering_matches_decoded_history_reductions_and_exact_limits() {
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys())
            .await
            .unwrap();
        let original = db.write(&commit, fixture()).await.unwrap();
        let mut update = WriteBatch::new(RelationId(1));
        update.create_vertex(VId(40), vec![LabelId(1)], vec![]);
        update.delete_edge(EId(6));
        update.set_edge_property(EId(3), PropertyKeyId(1), Some(CanonicalScalar::Int(4)));
        update.add_edge(
            EId(3000),
            VId(1),
            VId(u128::MAX),
            vec![(PropertyKeyId(1), CanonicalScalar::Int(7))],
        );
        let current = db.write(&commit, update).await.unwrap();
        let view = db.read_session().unwrap();
        let procedure = call(DIRECTED_LCC);
        assert!(procedure.supports_sealed_execution());
        for at in [original, current] {
            for direction in [Directedness::Directed, Directedness::Reversed] {
                for reduction in [
                    ParallelEdgePolicy::Sum,
                    ParallelEdgePolicy::Minimum,
                    ParallelEdgePolicy::Maximum,
                    ParallelEdgePolicy::CollapseUnit,
                ] {
                    for loops in [SelfLoopPolicy::Keep, SelfLoopPolicy::Drop] {
                        let mut opt = options(direction);
                        opt.as_of = Some(at);
                        opt.projection.parallel_edges = reduction;
                        opt.projection.self_loops = loops;
                        let graph = project(&db, &query, opt).await;
                        assert!(graph.scan_incidence_bound() > 8);
                        let expected = view.execute_fnx(&query, &procedure, opt).unwrap();
                        let actual = procedure
                            .execute_sealed(&query, &graph, opt.execution_limits, memory())
                            .unwrap();
                        assert_eq!(actual.columns, expected.analytics.columns);
                        assert_eq!(
                            actual.rows, expected.analytics.rows,
                            "{at:?} {direction:?} {reduction:?} {loops:?}"
                        );
                        assert_eq!(
                            actual.certificate.result_digest,
                            expected.analytics.certificate.result_digest
                        );
                        assert_eq!(actual.certificate.adapter, AdapterPath::CompressedCursor);
                        assert_eq!(actual.certificate.snapshot, graph.binding());
                        assert_eq!(actual.certificate.snapshot.as_of, at);
                        assert_eq!(
                            actual.certificate.execution_kernel,
                            "fgdb-prism/sealed-directed-clustering-retained-cost-v1"
                        );
                        assert_eq!(actual.rows.len(), graph.node_count());
                        if at == current {
                            assert!(
                                actual.rows.contains(&vec![
                                    FnxValue::Score(0.0),
                                    FnxValue::Vertex(VId(40)),
                                ])
                            );
                        }
                        exact_sealed_limits(&procedure, &query, &graph, opt, &actual, &db).await;
                        if reduction == ParallelEdgePolicy::Sum {
                            let hosted = db
                                .call_fnx_sealed(
                                    &query,
                                    DIRECTED_LCC,
                                    &FnxParameters::new(),
                                    opt,
                                    memory(),
                                    SealedLimits::default(),
                                )
                                .await
                                .unwrap();
                            assert_eq!(hosted.analytics, actual);
                        }
                    }
                }
            }
        }

        // A missing relation retains the selected population as isolates.
        // It is distinct from an empty vertex selection, which has no rows.
        for direction in [Directedness::Directed, Directedness::Reversed] {
            let mut opt = options(direction);
            opt.selection.relations = Some(RelationId(999)).into();
            let graph = project(&db, &query, opt).await;
            assert_eq!(graph.scan_incidence_bound(), 0);
            assert_eq!(graph.node_count(), 6);
            let expected = view.execute_fnx(&query, &procedure, opt).unwrap();
            let isolated = procedure
                .execute_sealed(&query, &graph, opt.execution_limits, memory())
                .unwrap();
            assert_eq!(isolated.rows, expected.analytics.rows);
            assert_eq!(
                isolated.certificate.result_digest,
                expected.analytics.certificate.result_digest
            );
            assert!(
                isolated
                    .rows
                    .iter()
                    .all(|row| row[0] == FnxValue::Score(0.0))
            );
            exact_sealed_limits(&procedure, &query, &graph, opt, &isolated, &db).await;

            opt.selection.relations = Some(RelationId(1)).into();
            opt.selection.vertex_labels = Some(LabelId(999)).into();
            opt.execution_limits.max_estimated_work = 0;
            opt.execution_limits.max_result_rows = 0;
            let graph = project(&db, &query, opt).await;
            assert_eq!(graph.node_count(), 0);
            assert!(graph.scan_incidence_bound() > 8);
            let result_bytes = procedure.outputs().len() * size_of::<String>()
                + procedure
                    .outputs()
                    .iter()
                    .map(|column| column.name.len())
                    .sum::<usize>();
            let empty_memory = FnxMemoryLimits {
                max_kernel_workspace_bytes: 0,
                max_result_bytes: result_bytes,
            };
            // Retained source history must not trigger an auxiliary incoming
            // index or a copied vertex directory when no vertex is selected.
            let empty = procedure
                .execute_sealed(&query, &graph, opt.execution_limits, empty_memory)
                .unwrap();
            assert!(empty.rows.is_empty());
            assert_eq!(empty.certificate.snapshot, graph.binding());
            assert_eq!(empty.certificate.estimated_work, 0);
            assert_eq!(empty.certificate.kernel_workspace_bytes, 0);
            assert_eq!(empty.certificate.witness.nodes_touched, 0);
            assert_eq!(empty.certificate.witness.edges_scanned, 0);
            assert!(matches!(
                procedure.execute_sealed(
                    &query,
                    &graph,
                    opt.execution_limits,
                    FnxMemoryLimits {
                        max_result_bytes: result_bytes - 1,
                        ..empty_memory
                    },
                ),
                Err(FnxSealedExecutionError::Execution(
                    FnxExecutionError::LimitExceeded {
                        resource: "result bytes",
                        ..
                    }
                ))
            ));
            let hosted = db
                .call_fnx_sealed(
                    &query,
                    DIRECTED_LCC,
                    &FnxParameters::new(),
                    opt,
                    empty_memory,
                    SealedLimits::default(),
                )
                .await
                .unwrap();
            assert_eq!(hosted.analytics, empty);
        }

        let mut invalid = options(Directedness::Undirected);
        let graph = project(&db, &query, invalid).await;
        invalid.source_limits.max_work_units = 0;
        invalid.projection_limits.max_workspace_bytes = 0;
        invalid.execution_limits.max_estimated_work = 0;
        invalid.execution_limits.max_result_rows = 0;
        let no_memory = FnxMemoryLimits {
            max_kernel_workspace_bytes: 0,
            max_result_bytes: 0,
        };
        assert!(matches!(
            procedure.execute_sealed(&query, &graph, invalid.execution_limits, no_memory),
            Err(FnxSealedExecutionError::Execution(
                FnxExecutionError::GraphKind {
                    required: FnxGraphKind::Directed
                }
            ))
        ));
        assert!(matches!(
            db.call_fnx_sealed(
                &query,
                DIRECTED_LCC,
                &FnxParameters::new(),
                invalid,
                no_memory,
                SealedLimits::default(),
            )
            .await,
            Err(FnxSealedReadError::Execution(
                FnxSealedExecutionError::Execution(FnxExecutionError::GraphKind {
                    required: FnxGraphKind::Directed
                })
            ))
        ));
        assert_eq!(contexts.outstanding_obligations(), 0);
    });
}

#[test]
fn sealed_directed_clustering_live_guards_preserve_both_faces_after_every_refusal() {
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys())
            .await
            .unwrap();
        db.write(&commit, fixture()).await.unwrap();
        let procedure = call(DIRECTED_LCC);
        for direction in [Directedness::Directed, Directedness::Reversed] {
            let opt = options(direction);
            let graph = project(&db, &query, opt).await;
            let before = graph.digest();
            let binding = graph.binding();
            let steps = std::cell::Cell::new(0usize);
            let expected = procedure
                .execute_sealed_with_checkpoint(
                    &query,
                    &graph,
                    opt.execution_limits,
                    memory(),
                    || {
                        steps.set(steps.get() + 1);
                        Ok(())
                    },
                )
                .unwrap();
            let total = steps.get();
            assert!(total > graph.scan_incidence_bound());
            // Interrupt each auxiliary-projection, raw-cursor, scalar-count,
            // and final row-encoding boundary, with no public result prefix.
            for stop in 1..=total {
                steps.set(0);
                assert!(
                    procedure
                        .execute_sealed_with_checkpoint(
                            &query,
                            &graph,
                            opt.execution_limits,
                            memory(),
                            || {
                                steps.set(steps.get() + 1);
                                if steps.get() == stop {
                                    Err(SealedProjectionError::UnknownOrdinal(usize::MAX))
                                } else {
                                    Ok(())
                                }
                            },
                        )
                        .is_err(),
                    "{direction:?}: guard at {stop}/{total} must prevent publication"
                );
                assert_eq!(steps.get(), stop);
                assert_eq!(graph.digest(), before);
                assert_eq!(graph.binding(), binding);
            }
            assert_eq!(
                procedure
                    .execute_sealed(&query, &graph, opt.execution_limits, memory())
                    .unwrap(),
                expected
            );
        }
        assert_eq!(contexts.outstanding_obligations(), 0);
    });
}

const BETWEENNESS: &str = "CALL fnx.betweenness_centrality() YIELD score,vertex";

#[test]
fn sealed_betweenness_matches_decoded_history_reductions_and_exact_limits() {
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys())
            .await
            .unwrap();
        let original = db.write(&commit, fixture()).await.unwrap();
        let mut update = WriteBatch::new(RelationId(1));
        update.create_vertex(VId(40), vec![LabelId(1)], vec![]);
        update.delete_edge(EId(6));
        update.set_edge_property(EId(3), PropertyKeyId(1), Some(CanonicalScalar::Int(4)));
        update.add_edge(
            EId(3000),
            VId(1),
            VId(u128::MAX),
            vec![(PropertyKeyId(1), CanonicalScalar::Int(7))],
        );
        let current = db.write(&commit, update).await.unwrap();
        let view = db.read_session().unwrap();
        let procedure = call(BETWEENNESS);
        assert!(procedure.supports_sealed_execution());
        for at in [original, current] {
            for reduction in [
                ParallelEdgePolicy::Sum,
                ParallelEdgePolicy::Minimum,
                ParallelEdgePolicy::Maximum,
                ParallelEdgePolicy::CollapseUnit,
            ] {
                let mut opt = options(Directedness::Undirected);
                opt.as_of = Some(at);
                opt.projection.parallel_edges = reduction;
                opt.projection.self_loops = SelfLoopPolicy::Drop;
                let graph = project(&db, &query, opt).await;
                assert!(graph.scan_incidence_bound() > 8);
                let expected = view.execute_fnx(&query, &procedure, opt).unwrap();
                let actual = procedure
                    .execute_sealed(&query, &graph, opt.execution_limits, memory())
                    .unwrap();
                assert_eq!(actual.columns, expected.analytics.columns);
                assert_eq!(actual.rows, expected.analytics.rows, "{at:?} {reduction:?}");
                for (actual, expected) in actual.rows.iter().zip(&expected.analytics.rows) {
                    match (&actual[0], &expected[0]) {
                        (FnxValue::Score(actual), FnxValue::Score(expected)) => {
                            assert_eq!(actual.to_bits(), expected.to_bits());
                        }
                        _ => panic!("betweenness must return a score in its first column"),
                    }
                }
                assert_eq!(
                    actual.certificate.result_digest,
                    expected.analytics.certificate.result_digest
                );
                assert!(actual.rows.iter().any(|row| {
                    matches!(row.first(), Some(FnxValue::Score(score)) if *score > 0.0)
                }));
                assert_eq!(
                    actual.rows.last().unwrap()[1],
                    FnxValue::Vertex(VId(u128::MAX))
                );
                assert_eq!(actual.rows.len(), graph.node_count());
                if at == current {
                    assert!(
                        actual
                            .rows
                            .contains(&vec![FnxValue::Score(0.0), FnxValue::Vertex(VId(40)),])
                    );
                }
                assert_eq!(actual.certificate.adapter, AdapterPath::CompressedCursor);
                assert_eq!(actual.certificate.snapshot, graph.binding());
                assert_eq!(actual.certificate.snapshot.as_of, at);
                assert_eq!(
                    actual.certificate.execution_kernel,
                    "fgdb-prism/sealed-betweenness-brandes-v2"
                );
                exact_sealed_limits(&procedure, &query, &graph, opt, &actual, &db).await;
                let hosted = db
                    .call_fnx_sealed(
                        &query,
                        BETWEENNESS,
                        &FnxParameters::new(),
                        opt,
                        memory(),
                        SealedLimits::default(),
                    )
                    .await
                    .unwrap();
                assert_eq!(hosted.analytics, actual);

                // The catalog refuses a retained loop even though weights
                // are ignored and every non-loop parallel group is reduced.
                opt.projection.self_loops = SelfLoopPolicy::Keep;
                let with_loop = project(&db, &query, opt).await;
                assert!(matches!(
                    procedure.execute_sealed(&query, &with_loop, opt.execution_limits, memory(),),
                    Err(FnxSealedExecutionError::Execution(
                        FnxExecutionError::SelfLoopRefused
                    ))
                ));
                assert!(matches!(
                    db.call_fnx_sealed(
                        &query,
                        BETWEENNESS,
                        &FnxParameters::new(),
                        opt,
                        memory(),
                        SealedLimits::default(),
                    )
                    .await,
                    Err(FnxSealedReadError::Execution(
                        FnxSealedExecutionError::Execution(FnxExecutionError::SelfLoopRefused)
                    ))
                ));
            }
        }

        // An empty selected population still binds the authenticated image.
        // Derive the exact work ceiling from the kernel's public certificate:
        // scalar admission and output metadata may have a fixed nonzero cost.
        let mut opt = options(Directedness::Undirected);
        opt.projection.self_loops = SelfLoopPolicy::Drop;
        opt.selection.vertex_labels = Some(LabelId(999)).into();
        opt.execution_limits.max_result_rows = 0;
        let graph = project(&db, &query, opt).await;
        assert_eq!(graph.node_count(), 0);
        assert!(graph.scan_incidence_bound() > 8);
        let decoded = view.execute_fnx(&query, &procedure, opt).unwrap();
        let empty = procedure
            .execute_sealed(&query, &graph, opt.execution_limits, memory())
            .unwrap();
        assert_eq!(empty.columns, decoded.analytics.columns);
        assert_eq!(empty.rows, decoded.analytics.rows);
        assert!(empty.rows.is_empty());
        assert_eq!(
            empty.certificate.result_digest,
            decoded.analytics.certificate.result_digest
        );
        assert_eq!(empty.certificate.snapshot, graph.binding());
        assert_eq!(empty.certificate.kernel_workspace_bytes, 0);
        assert_eq!(empty.certificate.witness.nodes_touched, 0);
        assert_eq!(empty.certificate.witness.edges_scanned, 0);
        let result_bytes = procedure.outputs().len() * size_of::<String>()
            + procedure
                .outputs()
                .iter()
                .map(|column| column.name.len())
                .sum::<usize>();
        opt.execution_limits.max_estimated_work = empty.certificate.estimated_work;
        let empty_memory = FnxMemoryLimits {
            max_kernel_workspace_bytes: 0,
            max_result_bytes: result_bytes,
        };
        assert_eq!(
            procedure
                .execute_sealed(&query, &graph, opt.execution_limits, empty_memory)
                .unwrap(),
            empty
        );
        if opt.execution_limits.max_estimated_work != 0 {
            let mut short = opt.execution_limits;
            short.max_estimated_work -= 1;
            assert!(matches!(
                procedure.execute_sealed(&query, &graph, short, empty_memory),
                Err(FnxSealedExecutionError::Execution(
                    FnxExecutionError::LimitExceeded {
                        resource: "estimated work",
                        ..
                    }
                ))
            ));
        }
        assert!(matches!(
            procedure.execute_sealed(
                &query,
                &graph,
                opt.execution_limits,
                FnxMemoryLimits {
                    max_result_bytes: result_bytes - 1,
                    ..empty_memory
                },
            ),
            Err(FnxSealedExecutionError::Execution(
                FnxExecutionError::LimitExceeded {
                    resource: "result bytes",
                    ..
                }
            ))
        ));
        let hosted = db
            .call_fnx_sealed(
                &query,
                BETWEENNESS,
                &FnxParameters::new(),
                opt,
                empty_memory,
                SealedLimits::default(),
            )
            .await
            .unwrap();
        assert_eq!(hosted.analytics, empty);

        for direction in [Directedness::Directed, Directedness::Reversed] {
            let mut opt = options(direction);
            opt.projection.self_loops = SelfLoopPolicy::Drop;
            let graph = project(&db, &query, opt).await;
            let decoded = view.execute_fnx(&query, &procedure, opt).unwrap();
            let actual = procedure
                .execute_sealed(&query, &graph, opt.execution_limits, memory())
                .unwrap();
            assert_eq!(actual.columns, decoded.analytics.columns);
            assert_eq!(actual.rows, decoded.analytics.rows);
            assert_eq!(
                actual.certificate.result_digest,
                decoded.analytics.certificate.result_digest
            );
            assert_eq!(actual.certificate.adapter, AdapterPath::CompressedCursor);
            assert_eq!(actual.certificate.snapshot, graph.binding());
            exact_sealed_limits(&procedure, &query, &graph, opt, &actual, &db).await;
            let hosted = db
                .call_fnx_sealed(
                    &query,
                    BETWEENNESS,
                    &FnxParameters::new(),
                    opt,
                    memory(),
                    SealedLimits::default(),
                )
                .await
                .unwrap();
            assert_eq!(hosted.analytics, actual);

            // These directions are admitted. Tight execution grants must now
            // fail for their own resource on both reusable and hosted images.
            for resource in [
                "estimated work",
                "result rows",
                "kernel workspace bytes",
                "result bytes",
            ] {
                let mut limited = opt;
                let mut limited_memory = memory();
                match resource {
                    "estimated work" => limited.execution_limits.max_estimated_work = 0,
                    "result rows" => limited.execution_limits.max_result_rows = 0,
                    "kernel workspace bytes" => limited_memory.max_kernel_workspace_bytes = 0,
                    "result bytes" => limited_memory.max_result_bytes = 0,
                    _ => unreachable!(),
                }
                assert!(matches!(
                    procedure.execute_sealed(
                        &query,
                        &graph,
                        limited.execution_limits,
                        limited_memory,
                    ),
                    Err(FnxSealedExecutionError::Execution(
                        FnxExecutionError::LimitExceeded { resource: actual, .. }
                    )) if actual == resource
                ));
                assert!(matches!(
                    db.call_fnx_sealed(
                        &query,
                        BETWEENNESS,
                        &FnxParameters::new(),
                        limited,
                        limited_memory,
                        SealedLimits::default(),
                    )
                    .await,
                    Err(FnxSealedReadError::Execution(
                        FnxSealedExecutionError::Execution(
                            FnxExecutionError::LimitExceeded { resource: actual, .. }
                        )
                    )) if actual == resource
                ));
            }

            let mut limited = opt;
            limited.source_limits.max_work_units = 0;
            assert!(matches!(
                db.call_fnx_sealed(
                    &query,
                    BETWEENNESS,
                    &FnxParameters::new(),
                    limited,
                    memory(),
                    SealedLimits::default(),
                )
                .await,
                Err(FnxSealedReadError::Input(FnxReadError::SourceLimit {
                    resource: "work units",
                    ..
                }))
            ));
            let mut limited = opt;
            limited.projection_limits.max_workspace_bytes = 0;
            assert!(matches!(
                db.call_fnx_sealed(
                    &query,
                    BETWEENNESS,
                    &FnxParameters::new(),
                    limited,
                    memory(),
                    SealedLimits::default(),
                )
                .await,
                Err(FnxSealedReadError::Projection(
                    SealedProjectionError::Projection(ProjectionError::LimitExceeded { .. })
                ))
            ));
        }
        assert_eq!(contexts.outstanding_obligations(), 0);
    });
}

#[test]
fn sealed_betweenness_live_guards_preserve_the_source_after_every_refusal() {
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys())
            .await
            .unwrap();
        db.write(&commit, fixture()).await.unwrap();
        let mut opt = options(Directedness::Undirected);
        opt.projection.self_loops = SelfLoopPolicy::Drop;
        let graph = project(&db, &query, opt).await;
        let procedure = call(BETWEENNESS);
        let before = graph.digest();
        let binding = graph.binding();
        let steps = std::cell::Cell::new(0usize);
        let expected = procedure
            .execute_sealed_with_checkpoint(&query, &graph, opt.execution_limits, memory(), || {
                steps.set(steps.get() + 1);
                Ok(())
            })
            .unwrap();
        assert!(
            expected
                .rows
                .iter()
                .any(|row| { matches!(row.first(), Some(FnxValue::Score(score)) if *score > 0.0) })
        );
        let total = steps.get();
        assert!(total > graph.scan_incidence_bound());
        // Cover initialization, each source BFS, reverse dependencies,
        // source-ordered accumulation, normalization and public row encoding.
        for stop in 1..=total {
            steps.set(0);
            assert!(
                procedure
                    .execute_sealed_with_checkpoint(
                        &query,
                        &graph,
                        opt.execution_limits,
                        memory(),
                        || {
                            steps.set(steps.get() + 1);
                            if steps.get() == stop {
                                Err(SealedProjectionError::UnknownOrdinal(usize::MAX))
                            } else {
                                Ok(())
                            }
                        },
                    )
                    .is_err(),
                "guard at {stop}/{total} must prevent publication"
            );
            assert_eq!(steps.get(), stop);
            assert_eq!(graph.digest(), before);
            assert_eq!(graph.binding(), binding);
        }
        assert_eq!(
            procedure
                .execute_sealed(&query, &graph, opt.execution_limits, memory())
                .unwrap(),
            expected
        );
        assert_eq!(contexts.outstanding_obligations(), 0);
    });
}

#[test]
fn all_directions_reductions_loops_and_full_width_seeks_match_decoded_rows() {
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys())
            .await
            .unwrap();
        db.write(&commit, fixture()).await.unwrap();
        let view = db.read_session().unwrap();
        for direction in [
            Directedness::Directed,
            Directedness::Reversed,
            Directedness::Undirected,
        ] {
            for policy in [
                ParallelEdgePolicy::Sum,
                ParallelEdgePolicy::Minimum,
                ParallelEdgePolicy::Maximum,
                ParallelEdgePolicy::CollapseUnit,
            ] {
                for loops in [SelfLoopPolicy::Keep, SelfLoopPolicy::Drop] {
                    let mut opt = options(direction);
                    opt.projection.parallel_edges = policy;
                    opt.projection.self_loops = loops;
                    let graph = project(&db, &query, opt).await;
                    let oracle = view
                        .prism_projection_at(
                            &query,
                            view.frontier(),
                            opt.selection,
                            opt.projection,
                            opt.projection_limits,
                            opt.source_limits,
                        )
                        .unwrap();
                    assert_eq!(graph.vertex_ids(), oracle.vertex_ids());
                    assert_eq!(graph.edge_count(), oracle.edge_count());
                    assert_eq!(graph.input_edge_count(), 18); // original selected EIds, not faces
                    let mut arcs = 0;
                    for source in 0..graph.node_count() {
                        let (targets, weights) = oracle.projected_row(source).unwrap();
                        let expected: Vec<_> = targets
                            .iter()
                            .copied()
                            .zip(weights.iter().map(|w| w.to_bits()))
                            .collect();
                        arcs += targets.len();
                        assert_eq!(
                            row(&graph, &query, source, None),
                            expected,
                            "{direction:?} {policy:?} {loops:?} source={source}"
                        );
                        assert_eq!(graph.degree(source), Some(targets.len()));
                        for lower in [VId(0), VId(1), VId(2), VId(3), VId(5), VId(u128::MAX)] {
                            let suffix: Vec<_> = expected
                                .iter()
                                .copied()
                                .filter(|(index, _)| graph.vertex_id(*index).unwrap() >= lower)
                                .collect();
                            assert_eq!(row(&graph, &query, source, Some(lower)), suffix);
                        }
                    }
                    assert_eq!(graph.adjacency_entry_count(), arcs);
                    assert_eq!(
                        graph.incoming_index_stats().is_some(),
                        direction != Directedness::Directed
                    );
                    if direction == Directedness::Undirected && policy == ParallelEdgePolicy::Sum {
                        assert_eq!(
                            row(&graph, &query, 0, None)[0],
                            (1, ((1u64 << 53) as f64).to_bits())
                        );
                        assert_eq!(
                            row(&graph, &query, 1, None)[0],
                            (0, ((1u64 << 53) as f64).to_bits())
                        );
                    }
                }
            }
        }
    });
}

#[test]
fn completed_components_omit_compressed_tails_across_history_and_cooperative_quanta() {
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys())
            .await
            .unwrap();
        let vertices: Vec<_> = (0..18)
            .map(|i| {
                VId(if i == 17 {
                    u128::MAX
                } else {
                    ((i as u128) << 64) | 1
                })
            })
            .collect();
        let mut first = WriteBatch::new(RelationId(1));
        for &vertex in &vertices {
            first.create_vertex(vertex, vec![LabelId(1)], vec![]);
        }
        first.create_vertex(VId(99), vec![LabelId(2)], vec![]);
        let mut eid = 1;
        for &source in &vertices[..12] {
            for &target in &vertices[..12] {
                if source != target {
                    first.add_edge(
                        EId(eid),
                        source,
                        target,
                        vec![(PropertyKeyId(1), CanonicalScalar::Int(-1))],
                    );
                    eid += 1;
                }
            }
        }
        // Hidden endpoints and their nonnumeric weights cannot connect the
        // visible isolate or enter the admitted completion population.
        first.add_edge(
            EId(eid),
            vertices[0],
            VId(99),
            vec![(PropertyKeyId(1), CanonicalScalar::Bool(true))],
        );
        first.add_edge(
            EId(eid + 1),
            VId(99),
            vertices[17],
            vec![(PropertyKeyId(1), CanonicalScalar::Bool(true))],
        );
        db.write(&commit, first).await.unwrap();
        let historical = db.frontier().unwrap();
        let mut bridge = WriteBatch::new(RelationId(1));
        bridge.add_edge(
            EId(eid + 2),
            vertices[0],
            vertices[12],
            vec![(PropertyKeyId(1), CanonicalScalar::Int(-1))],
        );
        db.write(&commit, bridge).await.unwrap();
        let view = db.read_session().unwrap();
        for (at, active) in [(historical, 12), (db.frontier().unwrap(), 13)] {
            for direction in [
                Directedness::Directed,
                Directedness::Reversed,
                Directedness::Undirected,
            ] {
                let mut opt = options(direction);
                opt.as_of = Some(at);
                let call = if direction == Directedness::Undirected {
                    FnxCallSpec::connected_components()
                } else {
                    FnxCallSpec::weakly_connected_components()
                };
                let graph = project(&db, &query, opt).await;
                let expected = view.execute_fnx(&query, &call, opt).unwrap();
                let actual = db
                    .execute_fnx_sealed(&query, &call, opt, memory(), SealedLimits::default())
                    .await
                    .unwrap()
                    .analytics;
                assert_eq!(actual.rows, expected.analytics.rows);
                assert_eq!(
                    actual.certificate.result_digest,
                    expected.analytics.certificate.result_digest
                );
                for (index, row) in actual.rows.iter().enumerate() {
                    assert_eq!(row[0], FnxValue::Vertex(vertices[index]));
                    assert_eq!(
                        row[1],
                        FnxValue::Vertex(if index < active {
                            vertices[0]
                        } else {
                            vertices[index]
                        })
                    );
                }
                if direction == Directedness::Undirected {
                    assert_eq!(actual.certificate.witness.nodes_touched, 1);
                    assert_eq!(actual.certificate.witness.edges_scanned, active - 1);
                } else {
                    // A zero outgoing degree is not an authorized isolate proof
                    // for directed or reversed WCC: every row remains eligible.
                    assert_eq!(actual.certificate.witness.nodes_touched, vertices.len());
                    assert_eq!(
                        actual.certificate.witness.edges_scanned,
                        graph.adjacency_entry_count()
                    );
                }
                exact_sealed_limits(&call, &query, &graph, opt, &actual, &db).await;
                let mut prior = None;
                for quantum in [1, 7, 257] {
                    let cooperative = call
                        .execute_sealed_cooperative(
                            &query,
                            &graph,
                            opt.execution_limits,
                            memory(),
                            std::num::NonZeroUsize::new(quantum).unwrap(),
                            asupersync::runtime::yield_now::yield_now,
                        )
                        .await
                        .unwrap();
                    assert_eq!(cooperative.rows, actual.rows);
                    assert_eq!(cooperative.certificate.witness, actual.certificate.witness);
                    assert_eq!(
                        cooperative.certificate.estimated_work,
                        actual.certificate.estimated_work
                    );
                    assert_eq!(
                        cooperative.certificate.kernel_workspace_bytes,
                        actual.certificate.kernel_workspace_bytes
                    );
                    if let Some(prior) = &prior {
                        assert_eq!(&cooperative, prior);
                    }
                    prior = Some(cooperative);
                }
            }
        }
    });
}

#[test]
fn registered_procedures_reach_directional_images_from_database_and_reusable_projection() {
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys())
            .await
            .unwrap();
        db.write(&commit, fixture()).await.unwrap();
        let view = db.read_session().unwrap();
        for direction in [
            Directedness::Directed,
            Directedness::Reversed,
            Directedness::Undirected,
        ] {
            let opt = options(direction);
            let graph = project(&db, &query, opt).await;
            let mut texts = vec![
                RANK,
                BFS,
                "CALL fnx.single_source_shortest_path_length(4,0) YIELD distance,vertex",
                "CALL fnx.single_source_dijkstra_path_length(1,NULL,true) YIELD vertex,distance",
                "CALL fnx.single_source_dijkstra_path_length(4,3,false) YIELD distance,vertex",
            ];
            if direction == Directedness::Undirected {
                texts.push(CC);
            } else {
                texts.extend([WCC, SCC]);
            }
            for text in texts {
                let call = call(text);
                let expected = view.execute_fnx(&query, &call, opt).unwrap();
                let output = db
                    .execute_fnx_sealed(&query, &call, opt, memory(), SealedLimits::default())
                    .await
                    .unwrap();
                assert_eq!(output.analytics.columns, expected.analytics.columns);
                assert_eq!(
                    output.analytics.rows, expected.analytics.rows,
                    "{direction:?} {text}"
                );
                assert_eq!(
                    output.analytics.certificate.result_digest,
                    expected.analytics.certificate.result_digest
                );
                assert_eq!(
                    output.analytics.certificate.adapter,
                    AdapterPath::CompressedCursor
                );
                assert_eq!(output.analytics.certificate.edges, graph.edge_count());
                assert_eq!(
                    output.analytics,
                    call.execute_sealed(&query, &graph, opt.execution_limits, memory())
                        .unwrap()
                );
                if text == CC {
                    assert_eq!(
                        output.analytics.certificate.execution_kernel,
                        "fgdb-prism/sealed-union-find-seed-component-v3"
                    );
                    assert!(
                        output
                            .analytics
                            .rows
                            .iter()
                            .all(|r| r[1] == FnxValue::Vertex(VId(1)))
                    );
                    assert_eq!(
                        output.analytics.rows.last().unwrap()[0],
                        FnxValue::Vertex(VId(u128::MAX))
                    );
                }
            }
        }
    });
}

#[test]
fn graph_kind_preflight_refuses_before_source_budgets_or_incoming_construction() {
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit(); let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys()).await.unwrap();
        db.write(&commit, fixture()).await.unwrap();
        for (text, direction, required) in [
            (CC, Directedness::Directed, FnxGraphKind::Undirected),
            (CC, Directedness::Reversed, FnxGraphKind::Undirected),
            (WCC, Directedness::Undirected, FnxGraphKind::Directed),
            (SCC, Directedness::Undirected, FnxGraphKind::Directed),
        ] {
            let mut opt = options(direction);
            opt.source_limits.max_work_units = 0; opt.projection_limits.max_workspace_bytes = 0;
            assert!(matches!(db.execute_fnx_sealed(&query, &call(text), opt, memory(), SealedLimits::default()).await,
                Err(FnxSealedReadError::Execution(FnxSealedExecutionError::Execution(
                    FnxExecutionError::GraphKind { required: actual }))) if actual == required));
            let graph = project(&db, &query, options(direction)).await;
            assert!(matches!(call(text).execute_sealed(&query, &graph, opt.execution_limits, memory()),
                Err(FnxSealedExecutionError::Execution(FnxExecutionError::GraphKind { required: actual }))
                    if actual == required));
        }
        // 0c285a92 implemented these kernels on compressed rows for undirected
        // projections only. Other directions must refuse on graph kind, never
        // silently serve a directed projection or fall back to decoding.
        for text in ["CALL fnx.triangles()", "CALL fnx.clustering_coefficient()"] {
            assert!(call(text).validate_sealed_projection(Directedness::Undirected).is_ok());
            for direction in [Directedness::Directed, Directedness::Reversed] {
                assert!(matches!(call(text).validate_sealed_projection(direction),
                    Err(FnxSealedExecutionError::Execution(FnxExecutionError::GraphKind {
                        required: FnxGraphKind::Undirected }))));
            }
        }
    });
}

#[test]
fn incoming_build_peak_and_undirected_arcs_are_admitted_not_just_simple_edges() {
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys())
            .await
            .unwrap();
        db.write(&commit, fixture()).await.unwrap();
        for direction in [Directedness::Reversed, Directedness::Undirected] {
            let mut opt = options(direction);
            let graph = project(&db, &query, opt).await;
            let stats = graph.incoming_index_stats().unwrap();
            let directory = graph.node_count() * (size_of::<VId>() + size_of::<usize>());
            let mandatory = directory + stats.charged_workspace_bytes;
            assert_eq!(
                graph.charged_workspace_bytes(),
                mandatory
                    + if direction == Directedness::Reversed {
                        graph.node_count() * size_of::<usize>()
                    } else {
                        0
                    }
            );
            assert!(stats.charged_workspace_bytes > stats.charged_resident_bytes);
            assert_eq!(stats.incidences, 20); // includes both excluded endpoints
            opt.projection_limits.max_workspace_bytes = graph.charged_workspace_bytes();
            assert_eq!(project(&db, &query, opt).await.digest(), graph.digest());
            // Optional incoming degrees may disappear without changing the
            // graph. The mandatory incoming-index construction still refuses
            // exactly one byte below its original admitted peak.
            opt.projection_limits.max_workspace_bytes = mandatory;
            assert_eq!(project(&db, &query, opt).await.digest(), graph.digest());
            opt.projection_limits.max_workspace_bytes = mandatory - 1;
            assert!(matches!(
                db.prism_sealed_projection_at(
                    &query,
                    None,
                    opt.selection,
                    opt.projection,
                    opt.projection_limits,
                    opt.source_limits,
                    SealedLimits::default()
                )
                .await,
                Err(FnxSealedReadError::Projection(SealedProjectionError::Read(
                    SealedError::Limit { .. }
                )))
            ));
            opt = options(direction);
            opt.projection_limits.max_adjacency_entries = graph.adjacency_entry_count();
            project(&db, &query, opt).await;
            opt.projection_limits.max_adjacency_entries -= 1;
            assert!(matches!(
                db.prism_sealed_projection_at(
                    &query,
                    None,
                    opt.selection,
                    opt.projection,
                    opt.projection_limits,
                    opt.source_limits,
                    SealedLimits::default()
                )
                .await,
                Err(FnxSealedReadError::Projection(
                    SealedProjectionError::Projection(ProjectionError::LimitExceeded {
                        resource: "adjacency entries",
                        ..
                    })
                ))
            ));
            opt = options(direction);
            opt.projection_limits.max_input_edges = 19;
            assert!(matches!(
                db.prism_sealed_projection_at(
                    &query,
                    None,
                    opt.selection,
                    opt.projection,
                    opt.projection_limits,
                    opt.source_limits,
                    SealedLimits::default()
                )
                .await,
                Err(FnxSealedReadError::Projection(
                    SealedProjectionError::Projection(ProjectionError::LimitExceeded {
                        resource: "source incidences",
                        ..
                    })
                ))
            ));
            if direction == Directedness::Undirected {
                assert_eq!(graph.adjacency_entry_count(), 2 * graph.edge_count() - 1);
            }
            // H is the physical retained population. The executor charges both
            // faces separately; do not change this source bound into an arc count.
            assert_eq!(graph.scan_incidence_bound(), 20);
            let output = call(BFS)
                .execute_sealed(&query, &graph, opt.execution_limits, memory())
                .unwrap();
            let exact = FnxExecutionLimits {
                max_estimated_work: output.certificate.estimated_work,
                ..opt.execution_limits
            };
            assert_eq!(
                call(BFS)
                    .execute_sealed(&query, &graph, exact, memory())
                    .unwrap(),
                output
            );
            assert!(matches!(
                call(BFS).execute_sealed(
                    &query,
                    &graph,
                    FnxExecutionLimits {
                        max_estimated_work: exact.max_estimated_work - 1,
                        ..exact
                    },
                    memory()
                ),
                Err(FnxSealedExecutionError::Execution(
                    FnxExecutionError::LimitExceeded {
                        resource: "estimated work",
                        ..
                    }
                ))
            ));
        }
    });
}

#[test]
fn reciprocal_eids_are_parallel_but_a_self_loop_is_never_its_own_parallel_edge() {
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys())
            .await
            .unwrap();
        let mut initial = WriteBatch::new(RelationId(1));
        for v in [1, 2] {
            initial.create_vertex(VId(v), vec![LabelId(1)], vec![]);
        }
        initial.add_edge(
            EId(1),
            VId(1),
            VId(1),
            vec![(PropertyKeyId(1), CanonicalScalar::Int(3))],
        );
        db.write(&commit, initial).await.unwrap();
        let mut opt = options(Directedness::Undirected);
        opt.projection.parallel_edges = ParallelEdgePolicy::Reject;
        let graph = project(&db, &query, opt).await;
        assert_eq!(row(&graph, &query, 0, None), vec![(0, 3.0f64.to_bits())]);
        assert_eq!(
            (
                graph.edge_count(),
                graph.input_edge_count(),
                graph.adjacency_entry_count()
            ),
            (1, 1, 1)
        );
        let mut update = WriteBatch::new(RelationId(1));
        update.delete_edge(EId(1));
        for (eid, s, t) in [(2, 1, 2), (3, 2, 1)] {
            update.add_edge(
                EId(eid),
                VId(s),
                VId(t),
                vec![(PropertyKeyId(1), CanonicalScalar::Int(2))],
            );
        }
        db.write(&commit, update).await.unwrap();
        opt.projection.self_loops = SelfLoopPolicy::Reject;
        for direction in [Directedness::Directed, Directedness::Reversed] {
            opt.projection.directedness = direction;
            assert_eq!(project(&db, &query, opt).await.edge_count(), 2);
        }
        opt.projection.directedness = Directedness::Undirected;
        assert!(matches!(
            db.prism_sealed_projection_at(
                &query,
                None,
                opt.selection,
                opt.projection,
                opt.projection_limits,
                opt.source_limits,
                SealedLimits::default()
            )
            .await,
            Err(FnxSealedReadError::Projection(
                SealedProjectionError::Projection(ProjectionError::ParallelEdge { .. })
            ))
        ));
    });
}

#[test]
fn historical_directional_projections_remain_immutable_after_writer_progress_and_drop() {
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys())
            .await
            .unwrap();
        db.write(&commit, fixture()).await.unwrap();
        let old = db.read_session().unwrap();
        let mut pinned = Vec::new();
        for direction in [Directedness::Reversed, Directedness::Undirected] {
            let opt = options(direction);
            let graph = project(&db, &query, opt).await;
            let expected = call(BFS)
                .execute_sealed(&query, &graph, opt.execution_limits, memory())
                .unwrap();
            pinned.push((direction, graph, expected));
        }
        let mut update = WriteBatch::new(RelationId(1));
        update.set_edge_property(EId(3), PropertyKeyId(1), Some(CanonicalScalar::Int(4)));
        update.delete_vertex(VId(4));
        db.write(&commit, update).await.unwrap();
        let latest = db.read_session().unwrap();
        for (direction, graph, expected) in &pinned {
            let mut opt = options(*direction);
            opt.as_of = Some(old.frontier());
            let historical = project(&db, &query, opt).await;
            assert_ne!(historical.binding().root, graph.binding().root);
            assert_eq!(historical.vertex_ids(), graph.vertex_ids());
            for source in 0..graph.node_count() {
                assert_eq!(
                    row(&historical, &query, source, None),
                    row(graph, &query, source, None)
                );
            }
            assert_eq!(
                call(BFS)
                    .execute_sealed(&query, &historical, opt.execution_limits, memory())
                    .unwrap()
                    .rows,
                expected.rows
            );
            opt.as_of = None;
            let current = project(&db, &query, opt).await;
            assert_eq!(current.node_count(), 4);
            assert_eq!(
                call(BFS)
                    .execute_sealed(&query, &current, opt.execution_limits, memory())
                    .unwrap()
                    .rows,
                latest
                    .execute_fnx(&query, &call(BFS), opt)
                    .unwrap()
                    .analytics
                    .rows
            );
        }
        drop(db);
        drop(latest);
        drop(old);
        for (direction, graph, expected) in pinned {
            assert_eq!(
                call(BFS)
                    .execute_sealed(
                        &query,
                        &graph.clone(),
                        options(direction).execution_limits,
                        memory()
                    )
                    .unwrap(),
                expected
            );
        }
    });
}

#[test]
fn every_directional_checkpoint_refuses_atomically_and_failed_row_cursors_are_fused() {
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys())
            .await
            .unwrap();
        let mut batch = WriteBatch::new(RelationId(1));
        for v in 1..=3 {
            batch.create_vertex(VId(v), vec![LabelId(1)], vec![]);
        }
        for (id, s, t) in [(1, 1, 2), (2, 2, 1), (3, 2, 3)] {
            batch.add_edge(
                EId(id),
                VId(s),
                VId(t),
                vec![(PropertyKeyId(1), CanonicalScalar::Int(1))],
            );
        }
        db.write(&commit, batch).await.unwrap();
        let before = db.read_session().unwrap();
        for direction in [Directedness::Reversed, Directedness::Undirected] {
            let opt = options(direction);
            let procedure = call(if direction == Directedness::Undirected {
                CC
            } else {
                WCC
            });
            let mut cold_total = 0;
            // Keep full cold construction coverage and separately exercise
            // every live checkpoint on a proven retained-cache hit.
            for retained in [false, true] {
                db.set_read_cache_limits(
                    &query,
                    fgdb::ReadCacheLimits {
                        sealed_projection_bytes: if retained {
                            fgdb::ReadCacheLimits::default().sealed_projection_bytes
                        } else {
                            0
                        },
                        ..fgdb::ReadCacheLimits::default()
                    },
                )
                .unwrap();
                if retained {
                    db.execute_fnx_sealed(
                        &query,
                        &procedure,
                        opt,
                        memory(),
                        SealedLimits::default(),
                    )
                    .await
                    .unwrap();
                    assert!(
                        db.read_cache_status(&query)
                            .unwrap()
                            .sealed_projections
                            .entries
                            > 0
                    );
                }
                let probe = Arc::new(SimulationCheckpointProbe::new(None));
                let measured = query.with_checkpoint_probe(Arc::clone(&probe));
                let expected = db
                    .execute_fnx_sealed(
                        &measured,
                        &procedure,
                        opt,
                        memory(),
                        SealedLimits::default(),
                    )
                    .await
                    .unwrap();
                let total = probe.calls();
                if retained {
                    assert!(total > 0 && total < cold_total);
                } else {
                    assert!(total > 20);
                    cold_total = total;
                }
                for stop in 1..=total {
                    let probe = Arc::new(SimulationCheckpointProbe::new(Some(stop)));
                    let controlled = query.with_checkpoint_probe(Arc::clone(&probe));
                    assert!(
                        db.execute_fnx_sealed(
                            &controlled,
                            &procedure,
                            opt,
                            memory(),
                            SealedLimits::default()
                        )
                        .await
                        .is_err()
                    );
                    assert_eq!(probe.calls(), stop);
                    assert_eq!(
                        db.read_session().unwrap().partition_root(),
                        before.partition_root()
                    );
                }
                assert_eq!(
                    db.execute_fnx_sealed(
                        &query,
                        &procedure,
                        opt,
                        memory(),
                        SealedLimits::default()
                    )
                    .await
                    .unwrap(),
                    expected
                );
                let graph = project(&db, &query, opt).await;
                let probe = Arc::new(SimulationCheckpointProbe::new(None));
                let measured = query.with_checkpoint_probe(Arc::clone(&probe));
                let mut cursor = graph.neighbor_cursor(&query, 1).unwrap();
                while cursor.next(&measured).unwrap().is_some() {}
                for stop in 1..=probe.calls() {
                    let probe = Arc::new(SimulationCheckpointProbe::new(Some(stop)));
                    let controlled = query.with_checkpoint_probe(Arc::clone(&probe));
                    let mut cursor = graph.neighbor_cursor(&query, 1).unwrap();
                    loop {
                        match cursor.next(&controlled) {
                            Ok(Some(_)) => {}
                            Ok(None) => panic!("cancellation became EOF"),
                            Err(SealedProjectionError::Read(SealedError::Interrupted(_))) => break,
                            Err(error) => panic!("wrong error: {error:?}"),
                        }
                    }
                    assert_eq!(probe.calls(), stop);
                    assert!(cursor.next(&query).unwrap().is_none());
                }
            }
        }
        assert_eq!(contexts.outstanding_obligations(), 0);
    });
}

#[test]
fn empty_images_and_isolates_work_in_every_direction_without_invented_sources() {
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys())
            .await
            .unwrap();
        for direction in [
            Directedness::Directed,
            Directedness::Reversed,
            Directedness::Undirected,
        ] {
            let mut opt = options(direction);
            opt.projection_limits = ProjectionLimits {
                max_vertices: 0,
                max_input_edges: 0,
                max_adjacency_entries: 0,
                max_workspace_bytes: 0,
            };
            let graph = project(&db, &query, opt).await;
            assert_eq!(graph.charged_workspace_bytes(), 0);
            assert!(
                call(RANK)
                    .execute_sealed(&query, &graph, opt.execution_limits, memory())
                    .unwrap()
                    .rows
                    .is_empty()
            );
            assert!(matches!(
                graph.neighbor_cursor(&query, usize::MAX),
                Err(SealedProjectionError::UnknownOrdinal(_))
            ));
        }
        let mut batch = WriteBatch::new(RelationId(1));
        batch.create_vertex(VId(u128::MAX), vec![LabelId(1)], vec![]);
        db.write(&commit, batch).await.unwrap();
        let graph = project(&db, &query, options(Directedness::Undirected)).await;
        let output = call(CC)
            .execute_sealed(
                &query,
                &graph,
                options(Directedness::Undirected).execution_limits,
                memory(),
            )
            .unwrap();
        assert_eq!(
            output.rows,
            vec![vec![
                FnxValue::Vertex(VId(u128::MAX)),
                FnxValue::Vertex(VId(u128::MAX))
            ]]
        );
    });
}

const DEGREE: &str = "CALL fnx.degree_centrality() YIELD score AS rank, vertex AS node";

#[test]
fn sealed_incoming_degree_directory_matches_independent_history_counts_and_scan_fallback() {
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys())
            .await
            .unwrap();
        let original = db.write(&commit, fixture()).await.unwrap();
        let mut update = WriteBatch::new(RelationId(1));
        update.create_vertex(VId(40), vec![LabelId(1)], vec![]);
        update.delete_edge(EId(6));
        update.add_edge(
            EId(3000),
            VId(1),
            VId(u128::MAX),
            vec![(PropertyKeyId(1), CanonicalScalar::Int(7))],
        );
        db.write(&commit, update).await.unwrap();
        let mut unrelated = WriteBatch::new(RelationId(2));
        unrelated.add_edge(
            EId(4000),
            VId(1),
            VId(u128::MAX),
            vec![(PropertyKeyId(1), CanonicalScalar::Bool(true))],
        );
        let current = db.write(&commit, unrelated).await.unwrap();
        let procedure = call("CALL fnx.in_degree_centrality() YIELD vertex,score");
        let view = db.read_session().unwrap();
        let mut retained = Vec::new();
        for at in [original, current] {
            for direction in [Directedness::Directed, Directedness::Reversed] {
                for loops in [SelfLoopPolicy::Keep, SelfLoopPolicy::Drop] {
                    for reduction in [
                        ParallelEdgePolicy::Sum,
                        ParallelEdgePolicy::Minimum,
                        ParallelEdgePolicy::Maximum,
                        ParallelEdgePolicy::CollapseUnit,
                    ] {
                        let mut opt = options(direction);
                        opt.as_of = Some(at);
                        opt.projection.self_loops = loops;
                        opt.projection.parallel_edges = reduction;
                        let decoded_options = opt;
                        let graph = project(&db, &query, opt).await;
                        let n = graph.node_count();
                        let extra = n * size_of::<usize>();
                        let mandatory = n * (size_of::<VId>() + size_of::<usize>())
                            + graph
                                .incoming_index_stats()
                                .map_or(0, |stats| stats.charged_workspace_bytes);
                        assert_eq!(graph.charged_workspace_bytes(), mandatory + extra);
                        // One byte short drops the optional directory, keeping
                        // the original exact construction budget admissible.
                        opt.projection_limits.max_workspace_bytes = mandatory + extra - 1;
                        let fallback = project(&db, &query, opt).await;
                        assert_eq!(fallback.charged_workspace_bytes(), mandatory);
                        assert_eq!(
                            graph.charged_resident_bytes(),
                            fallback.charged_resident_bytes() + extra
                        );
                        assert_eq!(graph.digest(), fallback.digest());
                        assert_eq!(graph.binding(), fallback.binding());

                        // Independent simple-edge oracle: parallel EIds collapse,
                        // excluded label/relation rows do not contribute, and a
                        // retained loop contributes once. No cursor supplies it.
                        let mut pairs = vec![
                            (1, 2),
                            (2, 1),
                            (2, 3),
                            (3, 4),
                            (4, 2),
                            (2, 2),
                            (4, u128::MAX),
                            (1, 3),
                        ];
                        if at == current {
                            pairs.retain(|&pair| pair != (4, 2));
                            pairs.push((1, u128::MAX));
                        }
                        let expected: Vec<_> = graph
                            .vertex_ids()
                            .iter()
                            .map(|&vertex| {
                                let count = pairs
                                    .iter()
                                    .filter(|&&(source, target)| {
                                        (loops == SelfLoopPolicy::Keep || source != target)
                                            && if direction == Directedness::Directed {
                                                target == vertex.0
                                            } else {
                                                source == vertex.0
                                            }
                                    })
                                    .count();
                                vec![
                                    FnxValue::Vertex(vertex),
                                    FnxValue::Score(count as f64 / (n - 1) as f64),
                                ]
                            })
                            .collect();
                        let actual = procedure
                            .execute_sealed(&query, &graph, opt.execution_limits, memory())
                            .unwrap();
                        let scanned = procedure
                            .execute_sealed(&query, &fallback, opt.execution_limits, memory())
                            .unwrap();
                        let decoded = view
                            .execute_fnx(&query, &procedure, decoded_options)
                            .unwrap();
                        assert_eq!(actual.rows, expected);
                        assert_eq!(scanned.rows, expected);
                        assert_eq!(decoded.analytics.rows, expected);
                        assert_eq!(
                            actual.certificate.result_digest,
                            scanned.certificate.result_digest
                        );
                        assert_eq!(
                            actual.certificate.projection_digest,
                            scanned.certificate.projection_digest
                        );
                        assert_eq!(
                            actual.certificate.execution_kernel,
                            "fgdb-prism/sealed-in-degree-directory-v2"
                        );
                        assert_eq!(
                            scanned.certificate.execution_kernel,
                            "fgdb-prism/sealed-in-degree-v1"
                        );
                        assert_eq!(actual.certificate.witness.edges_scanned, 0);
                        assert_eq!(
                            scanned.certificate.witness.edges_scanned,
                            graph.adjacency_entry_count()
                        );
                        assert_eq!(actual.certificate.estimated_work, n + 2);
                        assert_eq!(
                            actual.certificate.kernel_workspace_bytes,
                            n * size_of::<f64>()
                        );
                        assert_eq!(
                            scanned.certificate.kernel_workspace_bytes,
                            actual.certificate.kernel_workspace_bytes + extra
                        );
                        exact_sealed_limits(&procedure, &query, &graph, opt, &actual, &db).await;
                        exact_sealed_limits(&procedure, &query, &fallback, opt, &scanned, &db)
                            .await;
                        retained.push((graph, opt.execution_limits, actual));
                    }
                }
            }
        }
        drop(view);
        db.compact(&commit).await.unwrap();
        drop(db);
        for (graph, limits, expected) in retained {
            assert_eq!(
                procedure
                    .execute_sealed(&query, &graph, limits, memory())
                    .unwrap(),
                expected
            );
        }
        assert_eq!(contexts.outstanding_obligations(), 0);
    });
}

#[test]
fn sealed_degree_directory_preserves_reductions_history_pins_and_exact_limits() {
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys())
            .await
            .unwrap();
        let original = db.write(&commit, fixture()).await.unwrap();
        let mut update = WriteBatch::new(RelationId(1));
        update.create_vertex(VId(40), vec![LabelId(1)], vec![]);
        update.delete_edge(EId(6));
        update.add_edge(
            EId(3000),
            VId(1),
            VId(u128::MAX),
            vec![(PropertyKeyId(1), CanonicalScalar::Int(7))],
        );
        let current = db.write(&commit, update).await.unwrap();
        let view = db.read_session().unwrap();
        let procedure = call(DEGREE);
        assert!(procedure.supports_sealed_execution());
        assert!(procedure.supports_cooperative_sealed_execution());
        let mut retained = Vec::new();
        for at in [original, current] {
            for reduction in [
                ParallelEdgePolicy::Sum,
                ParallelEdgePolicy::Minimum,
                ParallelEdgePolicy::CollapseUnit,
            ] {
                let mut opt = options(Directedness::Undirected);
                opt.as_of = Some(at);
                opt.projection.parallel_edges = reduction;
                opt.projection.self_loops = SelfLoopPolicy::Drop;
                let expected = view.execute_fnx(&query, &procedure, opt).unwrap();
                let graph = project(&db, &query, opt).await;
                let n = graph.node_count();
                let workspace = n * size_of::<f64>();
                let work = n + 2;
                let result_bytes = procedure.outputs().len() * size_of::<String>()
                    + procedure
                        .outputs()
                        .iter()
                        .map(|column| column.name.len())
                        .sum::<usize>()
                    + n * (size_of::<Vec<FnxValue>>()
                        + procedure.outputs().len() * size_of::<FnxValue>());
                let exact_memory = FnxMemoryLimits {
                    max_kernel_workspace_bytes: workspace,
                    max_result_bytes: result_bytes,
                };
                let mut exact_limits = opt.execution_limits;
                exact_limits.max_result_rows = n;
                exact_limits.max_estimated_work = work;
                // Historical raw edges and their incoming locators were already
                // admitted by projection. The degree kernel does not scan them.
                assert!(graph.scan_incidence_bound() > n);
                let actual = procedure
                    .execute_sealed(&query, &graph, exact_limits, exact_memory)
                    .unwrap();
                assert_eq!(actual.columns, expected.analytics.columns);
                assert_eq!(actual.rows, expected.analytics.rows);
                assert_eq!(
                    actual.certificate.result_digest,
                    expected.analytics.certificate.result_digest
                );
                assert_eq!(actual.certificate.adapter, AdapterPath::CompressedCursor);
                assert_eq!(
                    actual.certificate.execution_kernel,
                    "fgdb-prism/sealed-degree-directory-v1"
                );
                assert_eq!(actual.certificate.kernel_workspace_bytes, workspace);
                assert_eq!(actual.certificate.estimated_work, work);
                assert_eq!(actual.certificate.witness.nodes_touched, n);
                assert_eq!(actual.certificate.witness.edges_scanned, 0);
                assert!(
                    !actual
                        .certificate
                        .witness
                        .complexity_claim
                        .contains("incoming")
                );
                for resource in [
                    "result rows",
                    "estimated work",
                    "kernel workspace bytes",
                    "result bytes",
                ] {
                    let mut limits = exact_limits;
                    let mut memory = exact_memory;
                    match resource {
                        "result rows" => limits.max_result_rows -= 1,
                        "estimated work" => limits.max_estimated_work -= 1,
                        "kernel workspace bytes" => memory.max_kernel_workspace_bytes -= 1,
                        "result bytes" => memory.max_result_bytes -= 1,
                        _ => unreachable!(),
                    }
                    assert!(
                        matches!(
                            procedure.execute_sealed(&query, &graph, limits, memory),
                            Err(FnxSealedExecutionError::Execution(
                                FnxExecutionError::LimitExceeded { resource: observed, .. }
                            )) if observed == resource
                        ),
                        "{resource}"
                    );
                }
                // The native stored-source entrypoint admits this procedure too.
                let native = db
                    .call_fnx_sealed(
                        &query,
                        DEGREE,
                        &FnxParameters::new(),
                        opt,
                        exact_memory,
                        SealedLimits::default(),
                    )
                    .await
                    .unwrap();
                assert_eq!(native.analytics.rows, actual.rows);
                assert_eq!(
                    native.analytics.certificate.result_digest,
                    actual.certificate.result_digest
                );
                retained.push((graph, exact_limits, exact_memory, actual));
            }
        }
        drop(view);
        db.compact(&commit).await.unwrap();
        drop(db);
        for (graph, limits, memory, expected) in retained {
            assert_eq!(
                procedure
                    .execute_sealed(&query, &graph, limits, memory)
                    .unwrap(),
                expected
            );
        }
    });
}

#[test]
fn sealed_degree_empty_singleton_and_retained_loops_match_the_catalog_contract() {
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let procedure = call(DEGREE);
        let mut db = Database::<MemVfs>::open_memory(&commit, keys())
            .await
            .unwrap();
        let mut opt = options(Directedness::Undirected);
        opt.projection.parallel_edges = ParallelEdgePolicy::CollapseUnit;
        let graph = project(&db, &query, opt).await;
        let empty = procedure
            .execute_sealed(&query, &graph, opt.execution_limits, memory())
            .unwrap();
        assert!(empty.rows.is_empty());
        assert_eq!(empty.certificate.kernel_workspace_bytes, 0);
        let mut batch = WriteBatch::new(RelationId(1));
        batch.create_vertex(VId(u128::MAX), vec![LabelId(1)], vec![]);
        db.write(&commit, batch).await.unwrap();
        let graph = project(&db, &query, opt).await;
        let singleton = procedure
            .execute_sealed(&query, &graph, opt.execution_limits, memory())
            .unwrap();
        assert_eq!(
            singleton.rows,
            vec![vec![FnxValue::Score(1.0), FnxValue::Vertex(VId(u128::MAX))]]
        );
        // Parallel self-loops reduce to one retained loop, not an even pair
        // of non-loop incidences that could evade the degree metadata check.
        let mut loops = WriteBatch::new(RelationId(1));
        for eid in 1..=2 {
            loops.add_edge(EId(eid), VId(u128::MAX), VId(u128::MAX), vec![]);
        }
        db.write(&commit, loops).await.unwrap();
        let graph = project(&db, &query, opt).await;
        assert_eq!(graph.edge_count(), 1);
        assert_eq!(graph.adjacency_entry_count(), 1);
        assert!(matches!(
            procedure.execute_sealed(&query, &graph, opt.execution_limits, memory()),
            Err(FnxSealedExecutionError::Execution(
                FnxExecutionError::SelfLoopRefused
            ))
        ));
        opt.projection.self_loops = SelfLoopPolicy::Drop;
        let dropped = project(&db, &query, opt).await;
        assert_eq!(
            procedure
                .execute_sealed(&query, &dropped, opt.execution_limits, memory())
                .unwrap()
                .rows,
            singleton.rows
        );
    });
}

#[test]
fn retained_endpoint_directory_matches_tight_workspace_fallback_in_every_direction() {
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys())
            .await
            .unwrap();
        let mut batch = fixture();
        let extra: Vec<_> = (1..=513u128).map(|id| VId((id << 118) | id)).collect();
        for &vertex in &extra {
            batch.create_vertex(vertex, vec![LabelId(1)], vec![]);
        }
        for (index, (source, target)) in [
            (VId(1), extra[0]),
            (extra[0], extra[256]),
            (extra[256], extra[512]),
            (extra[512], VId(u128::MAX)),
        ]
        .into_iter()
        .enumerate()
        {
            batch.add_edge(
                EId(2000 + index as u128),
                source,
                target,
                vec![(PropertyKeyId(1), CanonicalScalar::Int(1))],
            );
        }
        db.write(&commit, batch).await.unwrap();
        for direction in [
            Directedness::Directed,
            Directedness::Reversed,
            Directedness::Undirected,
        ] {
            let mut opt = options(direction);
            opt.projection_limits.max_vertices = 1024;
            opt.execution_limits.max_result_rows = 1024;
            let cached = project(&db, &query, opt).await;
            assert_eq!(cached.node_count(), 518);
            // The fixture's excluded endpoints have invalid Bool weights.
            // Successful construction must exclude them before weight binding.
            assert_eq!(cached.input_edge_count(), 22);
            let mandatory_bytes = cached.node_count() * (size_of::<VId>() + size_of::<usize>())
                + cached
                    .incoming_index_stats()
                    .map_or(0, |stats| stats.charged_workspace_bytes);
            assert!(cached.charged_workspace_bytes() > mandatory_bytes);
            opt.projection_limits.max_workspace_bytes = mandatory_bytes;
            let fallback = project(&db, &query, opt).await;
            assert_eq!(fallback.charged_workspace_bytes(), mandatory_bytes);
            assert_eq!(cached.binding(), fallback.binding());
            assert_eq!(cached.digest(), fallback.digest());
            assert_eq!(cached.vertex_ids(), fallback.vertex_ids());
            assert_eq!(cached.edge_count(), fallback.edge_count());
            assert_eq!(cached.input_edge_count(), fallback.input_edge_count());
            assert_eq!(
                cached.adjacency_entry_count(),
                fallback.adjacency_entry_count()
            );
            assert_eq!(
                cached.scan_incidence_bound(),
                fallback.scan_incidence_bound()
            );
            for (ordinal, &vertex) in cached.vertex_ids().iter().enumerate() {
                assert_eq!(cached.vertex_ordinal(vertex), Some(ordinal));
                assert_eq!(fallback.vertex_ordinal(vertex), Some(ordinal));
                assert_eq!(cached.degree(ordinal), fallback.degree(ordinal));
                for lower in [None, Some(extra[256])] {
                    assert_eq!(
                        row(&cached, &query, ordinal, lower),
                        row(&fallback, &query, ordinal, lower),
                        "{direction:?} source={ordinal} lower={lower:?}"
                    );
                }
            }
            for absent in [VId(0), VId(99), VId(extra[256].0 ^ (1u128 << 127))] {
                assert_eq!(cached.vertex_ordinal(absent), None);
                assert_eq!(fallback.vertex_ordinal(absent), None);
            }
            // Exercise source lookup and repeated compressed passes, including
            // all isolates, with identical rows and complete certificates.
            for text in [BFS, RANK] {
                let call = call(text);
                assert_eq!(
                    call.execute_sealed(&query, &cached, opt.execution_limits, memory())
                        .unwrap(),
                    call.execute_sealed(&query, &fallback, opt.execution_limits, memory())
                        .unwrap(),
                    "{direction:?} {text}"
                );
            }
        }
    });
}

// This independent one-round oracle uses the fixture's logical simple pairs,
// not a Prism row or either degree directory. Reciprocal arcs cast two votes;
// parallel EIds in one direction cast only one reduced-neighbor vote.
fn opposite_one_round_labels(vertices: &[VId], pairs: &[(u128, u128)]) -> Vec<Vec<FnxValue>> {
    vertices
        .iter()
        .map(|&vertex| {
            let mut votes = std::collections::BTreeMap::<u128, usize>::new();
            for &(source, target) in pairs {
                if source == target {
                    continue;
                }
                if source == vertex.0 {
                    *votes.entry(target).or_default() += 1;
                }
                if target == vertex.0 {
                    *votes.entry(source).or_default() += 1;
                }
            }
            let mut label = vertex.0;
            let mut largest = 0;
            for (candidate, count) in votes {
                if count > largest {
                    label = candidate;
                    largest = count;
                }
            }
            vec![FnxValue::Vertex(vertex), FnxValue::Vertex(VId(label))]
        })
        .collect()
}

#[test]
fn opposite_faces_borrow_admitted_counts_or_own_only_reduced_neighbor_counts() {
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys())
            .await
            .unwrap();
        let original = db.write(&commit, fixture()).await.unwrap();
        let mut update = WriteBatch::new(RelationId(1));
        update.create_vertex(VId(40), vec![LabelId(1)], vec![]);
        update.delete_edge(EId(6));
        update.add_edge(
            EId(3000),
            VId(1),
            VId(u128::MAX),
            vec![(PropertyKeyId(1), CanonicalScalar::Int(7))],
        );
        let current = db.write(&commit, update).await.unwrap();
        let procedure = call("CALL fnx.cdlp(max_iter => 1) YIELD vertex,component");
        for at in [original, current] {
            let mut pairs = vec![
                (1, 2),
                (2, 1),
                (2, 3),
                (3, 4),
                (4, 2),
                (4, u128::MAX),
                (1, 3),
            ];
            if at == current {
                pairs.retain(|&pair| pair != (4, 2));
                pairs.push((1, u128::MAX));
            }
            for direction in [Directedness::Directed, Directedness::Reversed] {
                for reduction in [
                    ParallelEdgePolicy::Sum,
                    ParallelEdgePolicy::Minimum,
                    ParallelEdgePolicy::Maximum,
                    ParallelEdgePolicy::CollapseUnit,
                ] {
                    let mut opt = options(direction);
                    opt.as_of = Some(at);
                    opt.projection.self_loops = SelfLoopPolicy::Drop;
                    opt.projection.parallel_edges = reduction;
                    let graph = project(&db, &query, opt).await;
                    let count_bytes = graph.node_count() * size_of::<usize>();
                    let original_mandatory = graph.node_count()
                        * (size_of::<VId>() + size_of::<usize>())
                        + graph
                            .incoming_index_stats()
                            .map_or(0, |stats| stats.charged_workspace_bytes);
                    assert_eq!(
                        graph.charged_workspace_bytes(),
                        original_mandatory + count_bytes
                    );
                    // These admitted rows contain hidden endpoints, parallel
                    // incidences, a dropped loop and retained retired history.
                    assert!(graph.scan_incidence_bound() > graph.adjacency_entry_count());
                    let expected = opposite_one_round_labels(graph.vertex_ids(), &pairs);
                    let before: Vec<_> = (0..graph.node_count())
                        .map(|source| row(&graph, &query, source, None))
                        .collect();
                    let mut tight = opt;
                    tight.projection_limits.max_workspace_bytes = original_mandatory;
                    let no_counts = project(&db, &query, tight).await;
                    assert_eq!(no_counts.charged_workspace_bytes(), original_mandatory);
                    assert_eq!(graph.digest(), no_counts.digest());
                    assert_eq!(graph.binding(), no_counts.binding());

                    let added_index = if direction == Directedness::Directed {
                        let mut opposite = opt;
                        opposite.projection.directedness = Directedness::Reversed;
                        let rebuilt = project(&db, &query, opposite).await;
                        let stats = rebuilt.incoming_index_stats().unwrap();
                        assert_eq!(stats.incidences, graph.scan_incidence_bound());
                        assert!(stats.charged_workspace_bytes > stats.charged_resident_bytes);
                        stats.charged_workspace_bytes
                    } else {
                        0
                    };
                    for (selected, added_counts) in [(&graph, 0), (&no_counts, count_bytes)] {
                        // A single round has four mandatory label vectors and
                        // no optional frontier. Borrowed selection/prefix/count
                        // storage belongs to the original graph, not this call.
                        let mandatory = 4 * count_bytes + added_index + added_counts;
                        let exact = FnxMemoryLimits {
                            max_kernel_workspace_bytes: mandatory,
                            ..memory()
                        };
                        let actual = procedure
                            .execute_sealed(&query, selected, opt.execution_limits, exact)
                            .unwrap();
                        assert_eq!(actual.rows, expected, "{at:?} {direction:?} {reduction:?}");
                        assert_eq!(actual.certificate.kernel_workspace_bytes, mandatory);
                        assert_eq!(actual.certificate.snapshot, selected.binding());
                        assert_eq!(actual.certificate.projection_digest, selected.digest());
                        let refused = procedure
                            .execute_sealed(
                                &query,
                                selected,
                                opt.execution_limits,
                                FnxMemoryLimits {
                                    max_kernel_workspace_bytes: mandatory - 1,
                                    ..exact
                                },
                            )
                            .unwrap_err();
                        match (direction, added_counts) {
                            (Directedness::Reversed, 0) => assert!(matches!(
                                refused,
                                FnxSealedExecutionError::Execution(
                                    FnxExecutionError::LimitExceeded {
                                        resource: "kernel workspace bytes",
                                        requested,
                                        limit,
                                    }
                                ) if requested == mandatory && limit == mandatory - 1
                            )),
                            (Directedness::Reversed, _) => assert!(matches!(
                                refused,
                                FnxSealedExecutionError::Source(
                                    SealedProjectionError::Projection(
                                        ProjectionError::LimitExceeded {
                                            resource: "workspace bytes",
                                            observed,
                                            limit,
                                        }
                                    )
                                ) if observed == count_bytes && limit == count_bytes - 1
                            )),
                            (Directedness::Directed, _) => assert!(matches!(
                                refused,
                                FnxSealedExecutionError::Source(
                                    SealedProjectionError::Read(SealedError::Limit {
                                        resource: "incoming workspace bytes",
                                        requested,
                                        limit,
                                    })
                                ) if requested == added_index && limit == added_index - 1
                            )),
                            _ => unreachable!(),
                        }
                        if at == current && reduction == ParallelEdgePolicy::Sum {
                            for quantum in [1, 7, usize::MAX] {
                                let cooperative = procedure
                                    .execute_sealed_cooperative(
                                        &query,
                                        selected,
                                        opt.execution_limits,
                                        exact,
                                        std::num::NonZeroUsize::new(quantum).unwrap(),
                                        asupersync::runtime::yield_now::yield_now,
                                    )
                                    .await
                                    .unwrap();
                                assert_eq!(cooperative.rows, actual.rows);
                                assert_eq!(
                                    cooperative.certificate.result_digest,
                                    actual.certificate.result_digest
                                );
                                assert_eq!(
                                    cooperative.certificate.kernel_workspace_bytes,
                                    mandatory
                                );
                                assert_eq!(
                                    cooperative.certificate.witness,
                                    actual.certificate.witness
                                );
                            }
                        }
                    }
                    for (source, expected_row) in before.into_iter().enumerate() {
                        assert_eq!(row(&graph, &query, source, None), expected_row);
                        assert_eq!(row(&no_counts, &query, source, None), expected_row);
                    }
                }
            }
        }
        assert_eq!(contexts.outstanding_obligations(), 0);
    });
}

#[test]
fn opposite_count_fallback_keeps_literal_incoming_distances_and_original_identity() {
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys())
            .await
            .unwrap();
        let vertices = [VId(1), VId(2), VId(u128::MAX)];
        let mut batch = WriteBatch::new(RelationId(1));
        for vertex in vertices {
            batch.create_vertex(vertex, vec![LabelId(1)], vec![]);
        }
        for (eid, source, target) in [(1, vertices[0], vertices[1]), (2, vertices[1], vertices[2])]
        {
            batch.add_edge(EId(eid), source, target, vec![]);
        }
        db.write(&commit, batch).await.unwrap();
        for direction in [Directedness::Directed, Directedness::Reversed] {
            let mut opt = options(direction);
            opt.projection.parallel_edges = ParallelEdgePolicy::CollapseUnit;
            opt.projection.self_loops = SelfLoopPolicy::Drop;
            let admitted = project(&db, &query, opt).await;
            let count_bytes = vertices.len() * size_of::<usize>();
            opt.projection_limits.max_workspace_bytes = vertices.len()
                * (size_of::<VId>() + size_of::<usize>())
                + admitted
                    .incoming_index_stats()
                    .map_or(0, |stats| stats.charged_workspace_bytes);
            let fallback = project(&db, &query, opt).await;
            assert_eq!(
                admitted.charged_workspace_bytes(),
                fallback.charged_workspace_bytes() + count_bytes
            );
            for (text, mut scores) in [
                (
                    "CALL fnx.closeness_centrality() YIELD vertex,score",
                    [0.0, 0.5, 2.0 / 3.0],
                ),
                (
                    "CALL fnx.harmonic_centrality() YIELD vertex,score",
                    [0.0, 1.0, 1.5],
                ),
            ] {
                if direction == Directedness::Reversed {
                    scores.reverse();
                }
                let expected: Vec<_> = vertices
                    .into_iter()
                    .zip(scores)
                    .map(|(vertex, score)| vec![FnxValue::Vertex(vertex), FnxValue::Score(score)])
                    .collect();
                let procedure = call(text);
                let borrowed = procedure
                    .execute_sealed(&query, &admitted, opt.execution_limits, memory())
                    .unwrap();
                let counted = procedure
                    .execute_sealed(&query, &fallback, opt.execution_limits, memory())
                    .unwrap();
                assert_eq!(borrowed.rows, expected);
                assert_eq!(counted.rows, expected);
                assert_eq!(
                    counted.certificate.kernel_workspace_bytes,
                    borrowed.certificate.kernel_workspace_bytes + count_bytes
                );
                assert_eq!(counted.certificate.snapshot, fallback.binding());
                assert_eq!(counted.certificate.projection_digest, fallback.digest());
                assert_eq!(
                    counted.certificate.result_digest,
                    borrowed.certificate.result_digest
                );
            }
        }
    });
}

fn opposite_pause_once() -> impl std::future::Future<Output = ()> {
    let mut suspended = false;
    std::future::poll_fn(move |cx| {
        if suspended {
            std::task::Poll::Ready(())
        } else {
            suspended = true;
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    })
}

#[test]
fn opposite_count_fallback_preserves_every_refusal_and_live_yield_drop_boundary() {
    use std::cell::Cell;
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    fn require_send<T: Send>(future: T) -> T {
        future
    }

    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys())
            .await
            .unwrap();
        db.write(&commit, fixture()).await.unwrap();
        let mut retired = WriteBatch::new(RelationId(1));
        retired.delete_edge(EId(6));
        db.write(&commit, retired).await.unwrap();
        let procedure = call("CALL fnx.cdlp(max_iter => 1) YIELD vertex,component");
        for direction in [Directedness::Directed, Directedness::Reversed] {
            let mut opt = options(direction);
            opt.projection.self_loops = SelfLoopPolicy::Drop;
            let retained = project(&db, &query, opt).await;
            opt.projection_limits.max_workspace_bytes = retained.node_count()
                * (size_of::<VId>() + size_of::<usize>())
                + retained
                    .incoming_index_stats()
                    .map_or(0, |stats| stats.charged_workspace_bytes);
            let graph = project(&db, &query, opt).await;
            assert_eq!(
                retained.charged_workspace_bytes(),
                graph.charged_workspace_bytes() + graph.node_count() * size_of::<usize>()
            );
            let before: Vec<_> = (0..graph.node_count())
                .map(|source| row(&graph, &query, source, None))
                .collect();
            let digest = graph.digest();
            let probe = Arc::new(SimulationCheckpointProbe::new(None));
            let measured = query.with_checkpoint_probe(Arc::clone(&probe));
            let expected = procedure
                .execute_sealed(&measured, &graph, opt.execution_limits, memory())
                .unwrap();
            let checkpoints = probe.calls();
            assert!(checkpoints > graph.scan_incidence_bound());
            for stop in 1..=checkpoints {
                let probe = Arc::new(SimulationCheckpointProbe::new(Some(stop)));
                let controlled = query.with_checkpoint_probe(Arc::clone(&probe));
                assert!(matches!(
                    procedure.execute_sealed(&controlled, &graph, opt.execution_limits, memory(),),
                    Err(FnxSealedExecutionError::Cancelled(_))
                ));
                assert_eq!(probe.calls(), stop);
            }

            // This owner future must remain movable even while its missing
            // count directory or incoming locator builder is suspended.
            let quantum = std::num::NonZeroUsize::new(1).unwrap();
            let mut task = Context::from_waker(Waker::noop());
            let mut measured = Box::pin(require_send(procedure.execute_sealed_cooperative(
                &query,
                &graph,
                opt.execution_limits,
                memory(),
                quantum,
                opposite_pause_once,
            )));
            let mut pauses = 0;
            let cooperative = loop {
                match measured.as_mut().poll(&mut task) {
                    Poll::Pending => pauses += 1,
                    Poll::Ready(result) => break result.unwrap(),
                }
            };
            drop(measured);
            assert!(pauses > graph.node_count());
            assert_eq!(cooperative.rows, expected.rows);
            assert_eq!(
                cooperative.certificate.witness,
                expected.certificate.witness
            );
            assert_eq!(
                cooperative.certificate.kernel_workspace_bytes,
                expected.certificate.kernel_workspace_bytes
            );

            // Refuse at early, middle and final yielded prefixes, then abandon
            // identical prefixes. All unpublished count/index state belongs to
            // that one future; neither action changes the admitted graph.
            for prefix in [0, 1, pauses / 2, pauses] {
                let allow = Cell::new(true);
                let guards = Cell::new(0usize);
                let mut future = Box::pin(procedure.execute_sealed_cooperative_with_checkpoint(
                    &query,
                    &graph,
                    opt.execution_limits,
                    memory(),
                    quantum,
                    opposite_pause_once,
                    || {
                        guards.set(guards.get() + 1);
                        if allow.get() {
                            Ok(())
                        } else {
                            Err(SealedProjectionError::Guard(Box::new(
                                std::io::Error::other("opposite face live refusal"),
                            )))
                        }
                    },
                ));
                for _ in 0..prefix {
                    assert!(future.as_mut().poll(&mut task).is_pending());
                }
                let prior = guards.get();
                allow.set(false);
                let Poll::Ready(result) = future.as_mut().poll(&mut task) else {
                    panic!("live refusal must precede further suspended work");
                };
                assert!(matches!(
                    result,
                    Err(FnxSealedExecutionError::Source(SealedProjectionError::Guard(error)))
                        if error.to_string() == "opposite face live refusal"
                ));
                assert_eq!(guards.get(), prior + 1);
                drop(future);

                let mut abandoned = Box::pin(procedure.execute_sealed_cooperative(
                    &query,
                    &graph,
                    opt.execution_limits,
                    memory(),
                    quantum,
                    opposite_pause_once,
                ));
                for _ in 0..prefix {
                    assert!(abandoned.as_mut().poll(&mut task).is_pending());
                }
                drop(abandoned);
                assert_eq!(graph.digest(), digest);
                for (source, expected_row) in before.iter().enumerate() {
                    assert_eq!(&row(&graph, &query, source, None), expected_row);
                }
                assert_eq!(
                    procedure
                        .execute_sealed(&query, &graph, opt.execution_limits, memory())
                        .unwrap(),
                    expected
                );
                assert_eq!(contexts.outstanding_obligations(), 0);
            }
        }
    });
}

#[test]
fn opposite_faces_borrow_large_identity_prefixes_and_keep_hidden_relations_empty() {
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys())
            .await
            .unwrap();
        let mut batch = fixture();
        for id in 1..=513u128 {
            batch.create_vertex(VId((id << 118) | id), vec![LabelId(1)], vec![]);
        }
        db.write(&commit, batch).await.unwrap();
        let mut opt = options(Directedness::Reversed);
        opt.projection.self_loops = SelfLoopPolicy::Drop;
        opt.projection_limits.max_vertices = 1024;
        opt.execution_limits.max_result_rows = 1024;
        let graph = project(&db, &query, opt).await;
        let n = graph.node_count();
        assert_eq!(n, 518);
        let count_bytes = n * size_of::<usize>();
        let mandatory = n * (size_of::<VId>() + size_of::<usize>())
            + graph
                .incoming_index_stats()
                .unwrap()
                .charged_workspace_bytes;
        // More than the mandatory directory and incoming counts: admission
        // also retained its optional full-width identity-prefix accelerator.
        assert!(graph.charged_workspace_bytes() > mandatory + count_bytes);
        let procedure = call("CALL fnx.cdlp(max_iter => 1) YIELD vertex,component");
        let exact = FnxMemoryLimits {
            max_kernel_workspace_bytes: 4 * count_bytes,
            ..memory()
        };
        let actual = procedure
            .execute_sealed(&query, &graph, opt.execution_limits, exact)
            .unwrap();
        let pairs = [
            (1, 2),
            (2, 1),
            (2, 3),
            (3, 4),
            (4, 2),
            (4, u128::MAX),
            (1, 3),
        ];
        assert_eq!(
            actual.rows,
            opposite_one_round_labels(graph.vertex_ids(), &pairs)
        );
        assert_eq!(actual.certificate.kernel_workspace_bytes, 4 * count_bytes);
        assert_eq!(actual.certificate.projection_digest, graph.digest());

        // No relation incidence can be observed under either hidden-weight
        // bit. Tight admission has no incoming index, prefix or count cache;
        // an empty admitted graph may borrow its known-zero outgoing degrees.
        for direction in [Directedness::Directed, Directedness::Reversed] {
            for weight_property_visible in [false, true] {
                let mut config = SealedProjectionSpec {
                    as_of: graph.binding().as_of,
                    selection: graph.selection(),
                    projection: graph.spec(),
                };
                config.projection.directedness = direction;
                let hidden = SealedGraphView::build_with_checkpoint(
                    &query,
                    graph.unmasked_source().unwrap(),
                    graph.vertex_ids(),
                    config,
                    SealedProjectionMask {
                        relation_visible: false,
                        weight_property_visible,
                    },
                    ProjectionLimits {
                        max_workspace_bytes: n * (size_of::<VId>() + size_of::<usize>()),
                        ..opt.projection_limits
                    },
                    || Ok(()),
                )
                .unwrap();
                assert_eq!(hidden.adjacency_entry_count(), 0);
                assert!(hidden.incoming_index_stats().is_none());
                let empty = procedure
                    .execute_sealed(&query, &hidden, opt.execution_limits, exact)
                    .unwrap();
                let expected: Vec<_> = hidden
                    .vertex_ids()
                    .iter()
                    .map(|&vertex| vec![FnxValue::Vertex(vertex), FnxValue::Vertex(vertex)])
                    .collect();
                assert_eq!(empty.rows, expected);
                assert_eq!(empty.certificate.kernel_workspace_bytes, 4 * count_bytes);
                assert_eq!(empty.certificate.witness.edges_scanned, 0);
                assert_eq!(empty.certificate.projection_digest, hidden.digest());
            }
        }
        assert_eq!(contexts.outstanding_obligations(), 0);
    });
}

#[test]
fn sealed_dfs_ancestors_fit_bounded_memory_across_history_direction_and_cutsets() {
    const CHAIN: usize = 257;
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(async {
        let commit = contexts.commit();
        let query = contexts.query();
        let mut db = Database::<MemVfs>::open_memory(&commit, keys())
            .await
            .unwrap();
        let vertices: Vec<_> = (0..CHAIN)
            .map(|index| VId((1_u128 << 100) + index as u128 * 17))
            .collect();
        let isolate = VId(u128::MAX);
        let hidden = VId(u128::MAX - 1);
        let mut batch = WriteBatch::new(RelationId(1));
        for &vertex in &vertices {
            batch.create_vertex(vertex, vec![LabelId(1)], vec![]);
        }
        batch.create_vertex(isolate, vec![LabelId(1)], vec![]);
        batch.create_vertex(hidden, vec![LabelId(2)], vec![]);
        for (index, endpoints) in vertices.windows(2).enumerate() {
            // Two physical identities reduce to one neighbor. A compact tail
            // must follow complete reduction, not a guessed edge count.
            for duplicate in 0..2_u128 {
                batch.add_edge(
                    EId((1_u128 << 110) + index as u128 * 2 + duplicate),
                    endpoints[0],
                    endpoints[1],
                    vec![(PropertyKeyId(1), CanonicalScalar::Int(1))],
                );
            }
            if index % 32 == 0 {
                // These higher identities remain physical suffixes after the
                // final visible child. Exclusion must precede weight reads.
                batch.add_edge(
                    EId((1_u128 << 111) + index as u128),
                    endpoints[0],
                    hidden,
                    vec![(PropertyKeyId(1), CanonicalScalar::Bool(true))],
                );
            }
        }
        let historical = db.write(&commit, batch).await.unwrap();
        let mut cycle = WriteBatch::new(RelationId(1));
        cycle.delete_edge(EId((1_u128 << 110) + 1));
        cycle.add_edge(
            EId(u128::MAX),
            vertices[CHAIN - 1],
            vertices[0],
            vec![(PropertyKeyId(1), CanonicalScalar::Int(1))],
        );
        let current = db.write(&commit, cycle).await.unwrap();

        // This permits a small cursor working set and per-vertex integers,
        // but cannot retain even one public compressed cursor per ancestor.
        // It is a functional admission limit, not a throughput measurement.
        let cursor_bytes = size_of::<SealedNeighborCursor<'_>>();
        let ceiling = 96 * cursor_bytes + 128 * (CHAIN + 1);
        assert!(ceiling < CHAIN * cursor_bytes);
        let bounded = FnxMemoryLimits {
            max_kernel_workspace_bytes: ceiling,
            ..memory()
        };
        for at in [historical, current] {
            for direction in [
                Directedness::Directed,
                Directedness::Reversed,
                Directedness::Undirected,
            ] {
                let mut opt = options(direction);
                opt.as_of = Some(at);
                opt.projection.self_loops = SelfLoopPolicy::Drop;
                opt.projection_limits.max_vertices = CHAIN + 1;
                opt.execution_limits.max_result_rows = CHAIN + 1;
                let graph = project(&db, &query, opt).await;
                assert_eq!(graph.node_count(), CHAIN + 1);
                assert_eq!(graph.vertex_ids().last(), Some(&isolate));
                assert_eq!(graph.vertex_ordinal(hidden), None);
                let calls = if direction == Directedness::Undirected {
                    vec![FnxCallSpec::articulation_points(), FnxCallSpec::bridges()]
                } else {
                    vec![
                        FnxCallSpec::strongly_connected_components(),
                        FnxCallSpec::topological_sort(),
                        FnxCallSpec::is_directed_acyclic_graph(),
                    ]
                };
                for procedure in calls {
                    if at == current && procedure.algorithm() == FnxAlgorithm::TopologicalSort {
                        assert!(matches!(
                            procedure
                                .execute_sealed(&query, &graph, opt.execution_limits, bounded,),
                            Err(FnxSealedExecutionError::Execution(
                                FnxExecutionError::DirectedCycle
                            ))
                        ));
                        continue;
                    }
                    let expected = db.execute_fnx(&query, &procedure, opt).unwrap();
                    let actual = procedure
                        .execute_sealed(&query, &graph, opt.execution_limits, bounded)
                        .unwrap();
                    assert_eq!(actual.rows, expected.analytics.rows);
                    assert_eq!(
                        actual.certificate.result_digest,
                        expected.analytics.certificate.result_digest
                    );
                    assert_eq!(actual.certificate.snapshot, graph.binding());
                    assert_eq!(actual.certificate.projection_digest, graph.digest());
                    match procedure.algorithm() {
                        FnxAlgorithm::StronglyConnectedComponents => {
                            for (index, result) in actual.rows.iter().enumerate() {
                                let vertex = graph.vertex_ids()[index];
                                let representative = if at == current && vertex != isolate {
                                    vertices[0]
                                } else {
                                    vertex
                                };
                                assert_eq!(
                                    result,
                                    &[FnxValue::Vertex(vertex), FnxValue::Vertex(representative)]
                                );
                            }
                        }
                        FnxAlgorithm::IsDirectedAcyclicGraph => {
                            assert_eq!(actual.rows, vec![vec![FnxValue::Boolean(at == historical)]])
                        }
                        FnxAlgorithm::ArticulationPoints => {
                            let expected: Vec<_> = if at == historical {
                                vertices[1..CHAIN - 1]
                                    .iter()
                                    .map(|&vertex| vec![FnxValue::Vertex(vertex)])
                                    .collect()
                            } else {
                                Vec::new()
                            };
                            assert_eq!(actual.rows, expected);
                        }
                        FnxAlgorithm::Bridges => {
                            let expected: Vec<_> = if at == historical {
                                vertices
                                    .windows(2)
                                    .map(|pair| {
                                        vec![FnxValue::Vertex(pair[0]), FnxValue::Vertex(pair[1])]
                                    })
                                    .collect()
                            } else {
                                Vec::new()
                            };
                            assert_eq!(actual.rows, expected);
                        }
                        FnxAlgorithm::TopologicalSort => assert_eq!(actual.rows.len(), CHAIN + 1),
                        _ => unreachable!("the fixture owns a closed DFS call set"),
                    }
                    let peak = actual.certificate.kernel_workspace_bytes;
                    assert!(peak > 0 && peak <= ceiling);
                    let exact = FnxMemoryLimits {
                        max_kernel_workspace_bytes: peak,
                        ..bounded
                    };
                    let rerun = procedure
                        .execute_sealed(&query, &graph, opt.execution_limits, exact)
                        .unwrap();
                    same_workspace_answer(&rerun, &actual);
                    assert!(rerun.certificate.kernel_workspace_bytes <= peak);
                    let below = FnxMemoryLimits {
                        max_kernel_workspace_bytes: peak - 1,
                        ..exact
                    };
                    // A tighter allowance may select flat ancestor storage
                    // and save its slab directory, so a measured peak is not
                    // an invariant lower bound across backing choices.
                    match procedure.execute_sealed(
                        &query,
                        &graph,
                        opt.execution_limits,
                        below,
                    ) {
                        Ok(smaller) => {
                            same_workspace_answer(&smaller, &actual);
                            assert!(smaller.certificate.kernel_workspace_bytes < peak);
                        }
                        Err(FnxSealedExecutionError::Execution(
                            FnxExecutionError::LimitExceeded {
                                resource: "kernel workspace bytes",
                                limit,
                                ..
                            },
                        )) => assert_eq!(limit, peak - 1),
                        Err(error) => panic!("unexpected tighter DFS admission: {error:?}"),
                    }
                    // Every selected DFS kernel needs at least one complete
                    // per-vertex integer array, independently of frame layout.
                    let below_arrays = FnxMemoryLimits {
                        max_kernel_workspace_bytes: graph.node_count() * size_of::<usize>() - 1,
                        ..bounded
                    };
                    assert!(matches!(
                        procedure.execute_sealed(&query, &graph, opt.execution_limits, below_arrays),
                        Err(FnxSealedExecutionError::Execution(
                            FnxExecutionError::LimitExceeded {
                                resource: "kernel workspace bytes", limit, ..
                            }
                        )) if limit == below_arrays.max_kernel_workspace_bytes
                    ));
                    for quantum in [1, 257] {
                        let cooperative = procedure
                            .execute_sealed_cooperative(
                                &query,
                                &graph,
                                opt.execution_limits,
                                exact,
                                std::num::NonZeroUsize::new(quantum).unwrap(),
                                asupersync::runtime::yield_now::yield_now,
                            )
                            .await
                            .unwrap();
                        assert_eq!(cooperative.rows, actual.rows);
                        assert_eq!(
                            cooperative.certificate.result_digest,
                            actual.certificate.result_digest
                        );
                        assert_eq!(cooperative.certificate.witness, rerun.certificate.witness);
                        assert_eq!(
                            cooperative.certificate.kernel_workspace_bytes,
                            rerun.certificate.kernel_workspace_bytes
                        );
                    }
                }
            }
        }
        assert_eq!(db.frontier().unwrap(), current);
        assert_eq!(contexts.outstanding_obligations(), 0);
    });
}
