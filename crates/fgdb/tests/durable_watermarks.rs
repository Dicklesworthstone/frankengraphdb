//! E2E verification and fault-injection negative controls for durable
//! Chronicle-watermarked Beacon indexes and Ripple standing-query Z-set
//! arrangements (`fgdb-rc1111-durable-watermarks-c1g98`, `FG-INV-18`).

use std::io::{self, SeekFrom};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use asupersync::fs::{Metadata, OpenOptions, Permissions, ReadDir, Vfs, VfsFile};
use asupersync::io::{AsyncRead, AsyncSeek, AsyncWrite, ReadBuf};
use asupersync::lab::run_async_under_lab;
use fgdb::{
    CoreProjection, Database, DatabaseKeys, DerivedCheckpointError, DerivedCheckpointOutcome,
    DerivedRebuildReason, MaintainedBeaconError, MemVfs, ResidentIndexError, StandingQueryError,
    StandingQueryFailure, StandingQueryHandle, WriteBatch,
};
use fgdb_beacon::expansion::{ExpansionDirection, ExpansionLimits, ExpansionSpec};
use fgdb_beacon::read::{ReadOptions, ReadPolicy, Search};
use fgdb_beacon::{
    BeaconError, DistanceMetric, ExactHybridQuery, ExactRrfProfile, GraphHybridQuery, HnswConfig,
    TextMatch, VectorSearch,
};
use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId};
use fgdb_gql::{
    GqlParameters, GqlQueryPolicy, GraphSymbol, GraphSymbolKind, PreparedGraphSet,
    PreparedGraphSetText,
};
use fgdb_types::{
    CanonicalScalar, CommitCx, CommitSeq, DatabaseSecurityNamespaceId, EId, PurposeContexts,
    QueryCx, VId,
};

const DOC: LabelId = LabelId(1);
const BODY: PropertyKeyId = PropertyKeyId(1);
const X: PropertyKeyId = PropertyKeyId(2);
const LINKS: RelationId = RelationId(1);

type BeaconOptions = ReadOptions<PropertyKeyId, LabelId>;

const HYBRID_GQL: &str = "CALL hybrid.search(text => 'graph quantum', text_property => 'body', \
    vector => [2.0], vector_properties => ['x'], label => 'Doc', \
    candidates => 12, k => 6) \
    YIELD node, score, vector_rank, text_rank, vector_distance, text_score \
    RETURN node, score, vector_rank, text_rank, vector_distance, text_score";

fn keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0xc1; 32],
        DatabaseSecurityNamespaceId([0xc2; 32]),
        [0xc3; 32],
    )
}

fn text(value: &str) -> CanonicalScalar {
    CanonicalScalar::ucs_basic_text(value).unwrap()
}

fn beacon_options() -> BeaconOptions {
    let mut options = BeaconOptions::text(BODY);
    options.vertex_label = Some(DOC);
    options.projection.vector = vec![X];
    options.index.vector = Some(HnswConfig::new(1, DistanceMetric::SquaredEuclidean));
    options
}

fn graph_request() -> GraphHybridQuery<'static> {
    GraphHybridQuery {
        retrieval: ExactHybridQuery {
            vector: &[2.0],
            text: "graph quantum",
            boolean_text: None,
            k: 16,
            vector_candidates: 12,
            text_candidates: 12,
            vector_mode: VectorSearch::Exact,
            text_mode: TextMatch::Any,
            profile: ExactRrfProfile::new(60, 1, 1).unwrap(),
        },
        graph_candidates: 12,
        graph_weight: 100,
    }
}

fn graph_expansion() -> ExpansionSpec<'static, RelationId> {
    ExpansionSpec {
        seeds: &[VId(1)],
        relation: Some(LINKS),
        direction: ExpansionDirection::Outgoing,
        max_hops: 4,
        include_seeds: false,
        limits: ExpansionLimits::default(),
    }
}

fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Label, "Doc") => Some(GraphSymbol::Label(DOC)),
        (GraphSymbolKind::Property, "body") => Some(GraphSymbol::Property(BODY)),
        (GraphSymbolKind::Property, "x") => Some(GraphSymbol::Property(X)),
        (GraphSymbolKind::Relation, "LINKS") => Some(GraphSymbol::Relation(LINKS)),
        _ => None,
    }
}

fn prepare(statement: &str) -> PreparedGraphSet {
    PreparedGraphSetText::prepare(statement, symbols)
        .unwrap()
        .bind_parameters(&GqlParameters::new())
        .unwrap()
}

fn rebuild_policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(50_000, 10_000, 100_000_000, 200_000)
}

fn zero_scan_policy() -> GqlQueryPolicy {
    // Zero snapshot records allowed: any full-graph vertex or Strata block scan
    // fails closed with SnapshotBudget!
    GqlQueryPolicy::new(0, 10_000, 100_000_000, 200_000)
}

fn assert_send<T: Send>(value: T) -> T {
    value
}

async fn seed_base_graph(cx: &CommitCx, db: &mut Database<MemVfs>) -> CommitSeq {
    let mut batch = WriteBatch::new(LINKS);
    for id in 1..=64_u128 {
        let body = if id % 5 == 0 {
            "graph quantum topology"
        } else {
            "storage retrieval database"
        };
        batch.create_vertex(
            VId(id),
            vec![DOC],
            vec![(BODY, text(body)), (X, CanonicalScalar::Int(id as i64))],
        );
    }
    // Chain 1 -> 2 -> 3 -> 4 -> 5 plus parallel edge on 2 -> 3.
    batch.add_edge(EId(101), VId(1), VId(2), vec![]);
    batch.add_edge(EId(102), VId(2), VId(3), vec![]);
    batch.add_edge(EId(103), VId(2), VId(3), vec![]);
    batch.add_edge(EId(104), VId(3), VId(4), vec![]);
    batch.add_edge(EId(105), VId(4), VId(5), vec![]);
    db.write(cx, batch).await.unwrap()
}

const CORE_WIDE: u128 = 1_u128 << 100;
const CORE_OTHER: RelationId = RelationId(2);

async fn seed_core_checkpoint_graph(cx: &CommitCx, db: &mut Database<MemVfs>) -> CommitSeq {
    let mut selected = WriteBatch::new(LINKS);
    for vertex in [0, 1, 2, CORE_WIDE, u128::MAX] {
        selected.create_vertex(VId(vertex), vec![], vec![]);
    }
    // K4 plus a live isolate. The reverse duplicate must preserve the 0--1
    // support after its first EId is removed; the isolate's loop adds no degree.
    for (id, source, target) in [
        (11, 0, 1),
        (12, 0, 2),
        (13, 0, CORE_WIDE),
        (14, 1, 2),
        (15, 1, CORE_WIDE),
        (16, 2, CORE_WIDE),
        (17, 1, 0),
        (18, u128::MAX, u128::MAX),
    ] {
        selected.add_edge(EId(id), VId(source), VId(target), vec![]);
    }
    let mut other = WriteBatch::new(CORE_OTHER);
    other.add_edge(EId(1000), VId(CORE_WIDE), VId(u128::MAX), vec![]);
    db.write_atomic(cx, vec![selected, other]).await.unwrap()
}

fn assert_checkpoint_cores<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    handle: &StandingQueryHandle,
    expected: &[(u128, u64)],
) {
    let view = db.standing_core_numbers(cx, handle).unwrap();
    assert_eq!(view.frontier(), db.frontier().unwrap());
    let actual: Vec<_> = view
        .rows()
        .iter()
        .map(|(&(vertex, core), weight)| {
            assert_eq!(weight.to_i128(), Some(1));
            assert_eq!(
                db.standing_core_number(cx, handle, vertex).unwrap(),
                Some(core)
            );
            (vertex.0, core)
        })
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn directed_core_checkpoint_replays_orientation_support_and_binds_its_projection() {
    let ((), report) = run_async_under_lab(0xc198_0021, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        let vfs = MemVfs::new().unwrap();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        let mut seed = WriteBatch::new(LINKS);
        for vertex in [VId(0), VId(CORE_WIDE)] {
            seed.create_vertex(vertex, vec![], vec![]);
        }
        for (eid, src, dst) in [
            (1, 0, CORE_WIDE),
            (2, 0, CORE_WIDE),
            (3, CORE_WIDE, 0),
            (4, 0, 0),
        ] {
            seed.add_edge(EId(eid), VId(src), VId(dst), vec![]);
        }
        let watermark = db.write(&commit, seed).await.unwrap();
        let directed = db
            .register_standing_projected_core_numbers(
                &query,
                LINKS,
                CoreProjection::Directed,
                rebuild_policy(),
            )
            .unwrap();
        // A reciprocal pair has directed core two despite having only one neighbor.
        let reciprocal = [(0, 2), (CORE_WIDE, 2)];
        assert_checkpoint_cores(&db, &query, &directed, &reciprocal);
        db.save_standing_core_numbers_checkpoint(&commit, &query, &directed, "arc-core")
            .await
            .unwrap();
        let mut partial = WriteBatch::new(LINKS);
        partial.delete_edge(EId(1));
        let head = db.write(&commit, partial).await.unwrap();
        drop(db);
        let mut db = Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        let (restored, outcome) = assert_send(
            db.load_or_rebuild_standing_projected_core_numbers_checkpoint(
                &commit,
                &query,
                "arc-core",
                LINKS,
                CoreProjection::Directed,
                zero_scan_policy(),
            ),
        )
        .await
        .unwrap();
        assert_eq!(
            outcome,
            DerivedCheckpointOutcome::CatchUp {
                watermark_seq: watermark,
                head_seq: head,
                commits_replayed: 1,
                touched_vertices: 0,
                healed_by_raptorq: false,
            }
        );
        assert_checkpoint_cores(&db, &query, &restored, &reciprocal);
        // The same name must not install a directed kernel for an undirected caller.
        let (undirected, outcome) = db
            .load_or_rebuild_standing_core_numbers_checkpoint(
                &commit,
                &query,
                "arc-core",
                LINKS,
                rebuild_policy(),
            )
            .await
            .unwrap();
        assert_eq!(
            outcome,
            DerivedCheckpointOutcome::RebuiltFromChronicle {
                reason: DerivedRebuildReason::CorruptOrIncompatible,
            }
        );
        let single = [(0, 1), (CORE_WIDE, 1)];
        assert_checkpoint_cores(&db, &query, &undirected, &single);
        // Removing the last forward arc leaves only the reverse orientation.
        let mut last = WriteBatch::new(LINKS);
        last.delete_edge(EId(2));
        db.write(&commit, last).await.unwrap();
        assert_checkpoint_cores(&db, &query, &restored, &single);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn core_checkpoints_restore_without_base_scans_and_replay_parallel_support_exactly() {
    let ((), report) = run_async_under_lab(0xc198_0012, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        let vfs = MemVfs::new().unwrap();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        let watermark = seed_core_checkpoint_graph(&commit, &mut db).await;
        let handle = db
            .register_standing_core_numbers(&query, LINKS, rebuild_policy())
            .unwrap();
        let complete = [(0, 3), (1, 3), (2, 3), (CORE_WIDE, 3), (u128::MAX, 0)];
        assert_checkpoint_cores(&db, &query, &handle, &complete);
        assert_eq!(
            db.save_standing_core_numbers_checkpoint(&commit, &query, &handle, "core")
                .await
                .unwrap(),
            watermark,
        );
        drop(db);

        let mut db = Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        let before_window = db.delta_index().unwrap().clone();
        let (restored, exact) = assert_send(db.load_or_rebuild_standing_core_numbers_checkpoint(
            &commit,
            &query,
            "core",
            LINKS,
            zero_scan_policy(),
        ))
        .await
        .unwrap();
        assert_eq!(
            exact,
            DerivedCheckpointOutcome::CatchUp {
                watermark_seq: watermark,
                head_seq: watermark,
                commits_replayed: 0,
                touched_vertices: 0,
                healed_by_raptorq: false,
            },
        );
        assert_eq!(db.delta_index().unwrap(), &before_window);
        assert_checkpoint_cores(&db, &query, &restored, &complete);

        let mut partial = WriteBatch::new(LINKS);
        partial.delete_edge(EId(11));
        db.write(&commit, partial).await.unwrap();
        assert_checkpoint_cores(&db, &query, &restored, &complete);
        let mut irrelevant = WriteBatch::new(CORE_OTHER);
        irrelevant.set_vertex_property(VId(u128::MAX), X, Some(CanonicalScalar::Int(9)));
        db.write(&commit, irrelevant).await.unwrap();
        let mut last_support = WriteBatch::new(LINKS);
        last_support.delete_edge(EId(17));
        db.write(&commit, last_support).await.unwrap();
        let mut isolate = WriteBatch::new(CORE_OTHER);
        isolate.create_vertex(VId(7), vec![], vec![]);
        let head = db.write(&commit, isolate).await.unwrap();
        let reduced = [
            (0, 2),
            (1, 2),
            (2, 2),
            (7, 0),
            (CORE_WIDE, 2),
            (u128::MAX, 0),
        ];
        assert_checkpoint_cores(&db, &query, &restored, &reduced);
        drop(db);

        let mut db = Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        let before_window = db.delta_index().unwrap().clone();
        assert!(before_window.is_empty());
        let (restored, outcome) = db
            .load_or_rebuild_standing_core_numbers_checkpoint(
                &commit,
                &query,
                "core",
                LINKS,
                zero_scan_policy(),
            )
            .await
            .unwrap();
        assert_eq!(
            outcome,
            DerivedCheckpointOutcome::CatchUp {
                watermark_seq: watermark,
                head_seq: head,
                commits_replayed: 4,
                touched_vertices: 0,
                healed_by_raptorq: false,
            },
        );
        assert_eq!(db.delta_index().unwrap(), &before_window);
        assert_checkpoint_cores(&db, &query, &restored, &reduced);

        // The exact total includes decode, peeling and every suffix tick.
        // Cutting either total one event short must not install partial state
        // or spend a new allowance by rebuilding from the graph.
        let used = *db
            .standing_core_numbers(&query, &restored)
            .unwrap()
            .last_maintenance();
        assert!(used.work_units > 0 && used.scratch_entries > 0);
        for (policy, expected) in [
            (
                GqlQueryPolicy::new(0, 100, used.work_units - 1, used.scratch_entries),
                StandingQueryFailure::WorkBudget,
            ),
            (
                GqlQueryPolicy::new(0, 100, used.work_units, used.scratch_entries - 1),
                StandingQueryFailure::ScratchBudget,
            ),
            (
                GqlQueryPolicy::new(0, 5, used.work_units, used.scratch_entries),
                StandingQueryFailure::ResultBudget,
            ),
        ] {
            assert!(matches!(
                db.load_or_rebuild_standing_core_numbers_checkpoint(
                    &commit, &query, "core", LINKS, policy,
                )
                .await,
                Err(DerivedCheckpointError::Standing(StandingQueryError::Maintenance(actual)))
                    if actual == expected
            ));
            assert_eq!(db.delta_index().unwrap(), &before_window);
            assert_eq!(
                *db.standing_core_numbers(&query, &restored)
                    .unwrap()
                    .last_maintenance(),
                used,
            );
            assert_checkpoint_cores(&db, &query, &restored, &reduced);
        }
        let (retried, retried_outcome) = db
            .load_or_rebuild_standing_core_numbers_checkpoint(
                &commit,
                &query,
                "core",
                LINKS,
                GqlQueryPolicy::new(0, 100, used.work_units, used.scratch_entries),
            )
            .await
            .unwrap();
        assert_eq!(retried_outcome, outcome);
        assert_checkpoint_cores(&db, &query, &retried, &reduced);

        // Deleting the wide vertex retracts both selected and unselected
        // EIds. A checkpoint that retained only selected adjacency cannot
        // validate this subsequent committed-input cascade.
        let mut cascade = WriteBatch::new(CORE_OTHER);
        cascade.delete_vertex(VId(CORE_WIDE));
        db.write(&commit, cascade).await.unwrap();
        let final_rows = [(0, 1), (1, 1), (2, 1), (7, 0), (u128::MAX, 0)];
        assert_checkpoint_cores(&db, &query, &restored, &final_rows);
        assert_eq!(
            db.standing_core_number(&query, &restored, VId(CORE_WIDE))
                .unwrap(),
            None
        );
        db.save_standing_core_numbers_checkpoint(&commit, &query, &restored, "core")
            .await
            .unwrap();
        drop(db);
        let mut db = Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        let (restored, outcome) = db
            .load_or_rebuild_standing_core_numbers_checkpoint(
                &commit,
                &query,
                "core",
                LINKS,
                zero_scan_policy(),
            )
            .await
            .unwrap();
        assert!(matches!(
            outcome,
            DerivedCheckpointOutcome::CatchUp {
                commits_replayed: 0,
                ..
            }
        ));
        assert_checkpoint_cores(&db, &query, &restored, &final_rows);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn core_checkpoint_refusals_preserve_live_handles_and_rebuild_only_optional_damage() {
    let ((), report) = run_async_under_lab(0xc198_0013, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        let vfs = MemVfs::new().unwrap();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        seed_core_checkpoint_graph(&commit, &mut db).await;
        let expected = [(0, 3), (1, 3), (2, 3), (CORE_WIDE, 3), (u128::MAX, 0)];
        let (healthy, outcome) = db
            .load_or_rebuild_standing_core_numbers_checkpoint(
                &commit,
                &query,
                "missing",
                LINKS,
                rebuild_policy(),
            )
            .await
            .unwrap();
        assert_eq!(
            outcome,
            DerivedCheckpointOutcome::RebuiltFromChronicle {
                reason: DerivedRebuildReason::Missing,
            },
        );
        db.save_standing_core_numbers_checkpoint(&commit, &query, &healthy, "core")
            .await
            .unwrap();
        let path = vfs
            .database_dir()
            .join(db.standing_core_numbers_checkpoint_relative_path("core"));
        let saved = vfs.read(&path).await.unwrap();
        let before_window = db.delta_index().unwrap().clone();

        let components = db
            .register_standing_components(&query, LINKS, rebuild_policy())
            .unwrap();
        assert!(matches!(
            db.save_standing_core_numbers_checkpoint(&commit, &query, &components, "core")
                .await,
            Err(DerivedCheckpointError::Standing(
                StandingQueryError::Unsupported
            )),
        ));
        assert!(matches!(
            db.save_standing_core_numbers_checkpoint(&commit, &query, &healthy, "")
                .await,
            Err(DerivedCheckpointError::EmptyName),
        ));
        assert!(matches!(
            db.load_or_rebuild_standing_core_numbers_checkpoint(
                &commit,
                &query,
                "",
                LINKS,
                rebuild_policy(),
            )
            .await,
            Err(DerivedCheckpointError::EmptyName),
        ));
        assert_eq!(vfs.read(&path).await.unwrap(), saved);

        root.set_cancel_requested(true);
        let cancelled_load = db
            .load_or_rebuild_standing_core_numbers_checkpoint(
                &commit,
                &query,
                "core",
                LINKS,
                rebuild_policy(),
            )
            .await;
        let cancelled_save = db
            .save_standing_core_numbers_checkpoint(&commit, &query, &healthy, "core")
            .await;
        root.set_cancel_requested(false);
        assert!(matches!(
            cancelled_load,
            Err(DerivedCheckpointError::Interrupted(_))
        ));
        assert!(matches!(
            cancelled_save,
            Err(DerivedCheckpointError::Interrupted(_))
        ));
        assert_eq!(vfs.read(&path).await.unwrap(), saved);
        assert_eq!(db.delta_index().unwrap(), &before_window);
        assert_checkpoint_cores(&db, &query, &healthy, &expected);

        // A valid checkpoint of another relation is incompatible, even though
        // the saved vertices and source frontier are otherwise identical.
        let (other, outcome) = db
            .load_or_rebuild_standing_core_numbers_checkpoint(
                &commit,
                &query,
                "core",
                CORE_OTHER,
                rebuild_policy(),
            )
            .await
            .unwrap();
        assert_eq!(
            outcome,
            DerivedCheckpointOutcome::RebuiltFromChronicle {
                reason: DerivedRebuildReason::CorruptOrIncompatible,
            },
        );
        assert_checkpoint_cores(
            &db,
            &query,
            &other,
            &[(0, 0), (1, 0), (2, 0), (CORE_WIDE, 1), (u128::MAX, 1)],
        );
        assert_checkpoint_cores(&db, &query, &healthy, &expected);

        vfs.write(&path, b"not an authenticated core checkpoint")
            .await
            .unwrap();
        for name in ["core", "never-written"] {
            assert!(matches!(
                db.load_or_rebuild_standing_core_numbers_checkpoint(
                    &commit,
                    &query,
                    name,
                    LINKS,
                    zero_scan_policy(),
                )
                .await,
                Err(DerivedCheckpointError::Standing(
                    StandingQueryError::Maintenance(StandingQueryFailure::SnapshotBudget)
                )),
            ));
            assert_checkpoint_cores(&db, &query, &healthy, &expected);
            assert_eq!(db.delta_index().unwrap(), &before_window);
        }
        let (rebuilt, outcome) = db
            .load_or_rebuild_standing_core_numbers_checkpoint(
                &commit,
                &query,
                "core",
                LINKS,
                rebuild_policy(),
            )
            .await
            .unwrap();
        assert_eq!(
            outcome,
            DerivedCheckpointOutcome::RebuiltFromChronicle {
                reason: DerivedRebuildReason::CorruptOrIncompatible,
            },
        );
        assert_checkpoint_cores(&db, &query, &rebuilt, &expected);
        assert_checkpoint_cores(&db, &query, &healthy, &expected);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn core_checkpoints_cannot_replace_an_older_or_divergent_chronicle_history() {
    let ((), report) = run_async_under_lab(0xc198_0014, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        let vfs = MemVfs::new().unwrap();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        let s1 = seed_core_checkpoint_graph(&commit, &mut db).await;
        let handle = db
            .register_standing_core_numbers(&query, LINKS, rebuild_policy())
            .unwrap();
        let mut remove_support = WriteBatch::new(LINKS);
        remove_support.delete_edge(EId(11));
        remove_support.delete_edge(EId(17));
        let s2 = db.write(&commit, remove_support).await.unwrap();
        db.save_standing_core_numbers_checkpoint(&commit, &query, &handle, "core")
            .await
            .unwrap();
        let relative = db.standing_core_numbers_checkpoint_relative_path("core");
        let bytes = vfs.read(&vfs.database_dir().join(&relative)).await.unwrap();
        drop(db);

        for divergent in [false, true] {
            let other_vfs = MemVfs::new().unwrap();
            let path = other_vfs.database_dir();
            let mut other = Database::create_with_vfs(&commit, other_vfs.clone(), &path, keys())
                .await
                .unwrap();
            assert_eq!(seed_core_checkpoint_graph(&commit, &mut other).await, s1);
            if divergent {
                let mut different = WriteBatch::new(CORE_OTHER);
                different.delete_vertex(VId(CORE_WIDE));
                assert_eq!(other.write(&commit, different).await.unwrap(), s2);
            }
            drop(other);
            let checkpoint_path = path.join(&relative);
            other_vfs
                .create_dir_all(checkpoint_path.parent().unwrap())
                .await
                .unwrap();
            other_vfs.write(&checkpoint_path, &bytes).await.unwrap();
            let mut other = Database::open_with_vfs(&commit, other_vfs, &path, keys())
                .await
                .unwrap();
            let (restored, outcome) = other
                .load_or_rebuild_standing_core_numbers_checkpoint(
                    &commit,
                    &query,
                    "core",
                    LINKS,
                    rebuild_policy(),
                )
                .await
                .unwrap();
            let expected_reason = if divergent {
                DerivedRebuildReason::ChainMismatch { watermark_seq: s2 }
            } else {
                DerivedRebuildReason::AheadOfChronicleHead {
                    watermark_seq: s2,
                    head_seq: s1,
                }
            };
            assert_eq!(
                outcome,
                DerivedCheckpointOutcome::RebuiltFromChronicle {
                    reason: expected_reason
                },
            );
            if divergent {
                assert_checkpoint_cores(
                    &other,
                    &query,
                    &restored,
                    &[(0, 2), (1, 2), (2, 2), (u128::MAX, 0)],
                );
                assert_eq!(
                    other
                        .standing_core_number(&query, &restored, VId(CORE_WIDE))
                        .unwrap(),
                    None
                );
            } else {
                assert_checkpoint_cores(
                    &other,
                    &query,
                    &restored,
                    &[(0, 3), (1, 3), (2, 3), (CORE_WIDE, 3), (u128::MAX, 0)],
                );
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

/// Inject derived-checkpoint metadata or one selected sync refusal while
/// preserving the real database bytes. Counters witness the exercised fault.
#[derive(Clone, Debug)]
struct CheckpointFaultVfs {
    inner: MemVfs,
    metadata: Option<Metadata>,
    checkpoint_reads: Arc<AtomicUsize>,
    checkpoint_metadata: Arc<AtomicUsize>,
    sync_failure_path: Arc<Mutex<Option<PathBuf>>>,
    sync_failures: Arc<AtomicUsize>,
}

#[derive(Debug)]
struct CheckpointFaultFile {
    inner: <MemVfs as Vfs>::File,
    oversized: Option<Metadata>,
    checkpoint_reads: Arc<AtomicUsize>,
    checkpoint_metadata: Arc<AtomicUsize>,
    path: PathBuf,
    sync_failure_path: Arc<Mutex<Option<PathBuf>>>,
    sync_failures: Arc<AtomicUsize>,
}

impl AsyncRead for CheckpointFaultFile {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.oversized.is_some() {
            this.checkpoint_reads.fetch_add(1, Ordering::SeqCst);
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for CheckpointFaultFile {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl AsyncSeek for CheckpointFaultFile {
    fn poll_seek(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        pos: SeekFrom,
    ) -> Poll<io::Result<u64>> {
        Pin::new(&mut self.get_mut().inner).poll_seek(cx, pos)
    }
}

impl VfsFile for CheckpointFaultFile {
    async fn metadata(&self) -> io::Result<Metadata> {
        if let Some(metadata) = &self.oversized {
            self.checkpoint_metadata.fetch_add(1, Ordering::SeqCst);
            Ok(metadata.clone())
        } else {
            self.inner.metadata().await
        }
    }

    async fn sync_all(&self) -> io::Result<()> {
        let fail = self.sync_failure_path.lock().unwrap().as_deref() == Some(self.path.as_path());
        if fail {
            self.sync_failures.fetch_add(1, Ordering::SeqCst);
            return Err(io::Error::other("injected checkpoint sync failure"));
        }
        self.inner.sync_all().await
    }

    async fn sync_data(&self) -> io::Result<()> {
        self.inner.sync_data().await
    }

    async fn set_len(&self, size: u64) -> io::Result<()> {
        self.inner.set_len(size).await
    }

    async fn set_permissions(&self, perm: Permissions) -> io::Result<()> {
        self.inner.set_permissions(perm).await
    }
}

impl Vfs for CheckpointFaultVfs {
    type File = CheckpointFaultFile;

    async fn open(&self, path: &Path, options: &OpenOptions) -> io::Result<Self::File> {
        let is_checkpoint = path.starts_with(self.inner.database_dir().join("derived"))
            && path
                .extension()
                .is_some_and(|extension| extension == "fgec");
        Ok(CheckpointFaultFile {
            inner: self.inner.open(path, options).await?,
            oversized: if is_checkpoint {
                self.metadata.clone()
            } else {
                None
            },
            checkpoint_reads: Arc::clone(&self.checkpoint_reads),
            checkpoint_metadata: Arc::clone(&self.checkpoint_metadata),
            path: path.to_path_buf(),
            sync_failure_path: Arc::clone(&self.sync_failure_path),
            sync_failures: Arc::clone(&self.sync_failures),
        })
    }

    async fn metadata(&self, path: &Path) -> io::Result<Metadata> {
        self.inner.metadata(path).await
    }

    async fn symlink_metadata(&self, path: &Path) -> io::Result<Metadata> {
        self.inner.symlink_metadata(path).await
    }

    async fn set_permissions(&self, path: &Path, perm: Permissions) -> io::Result<()> {
        self.inner.set_permissions(path, perm).await
    }

    async fn create_dir(&self, path: &Path) -> io::Result<()> {
        self.inner.create_dir(path).await
    }

    async fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        self.inner.create_dir_all(path).await
    }

    async fn remove_dir(&self, path: &Path) -> io::Result<()> {
        self.inner.remove_dir(path).await
    }

    async fn remove_file(&self, path: &Path) -> io::Result<()> {
        self.inner.remove_file(path).await
    }

    async fn read_dir(&self, path: &Path) -> io::Result<ReadDir> {
        self.inner.read_dir(path).await
    }

    async fn remove_dir_all(&self, path: &Path) -> io::Result<()> {
        self.inner.remove_dir_all(path).await
    }

    async fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.inner.rename(from, to).await
    }

    async fn copy(&self, from: &Path, to: &Path) -> io::Result<u64> {
        self.inner.copy(from, to).await
    }

    async fn hard_link(&self, original: &Path, link: &Path) -> io::Result<()> {
        self.inner.hard_link(original, link).await
    }

    async fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        self.inner.canonicalize(path).await
    }

    async fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        self.inner.read_link(path).await
    }

    async fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.inner.read(path).await
    }

    async fn read_to_string(&self, path: &Path) -> io::Result<String> {
        self.inner.read_to_string(path).await
    }

    async fn write(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        self.inner.write(path, bytes).await
    }
}

#[test]
fn core_checkpoint_sync_failures_leave_complete_old_or_new_files_and_allow_retry() {
    let ((), report) = run_async_under_lab(0xc198_0018, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        let memory = MemVfs::new().unwrap();
        let path = memory.database_dir();
        let mut original = Database::create_with_vfs(&commit, memory.clone(), &path, keys())
            .await
            .unwrap();
        let watermark = seed_core_checkpoint_graph(&commit, &mut original).await;
        let handle = original
            .register_standing_core_numbers(&query, LINKS, rebuild_policy())
            .unwrap();
        original
            .save_standing_core_numbers_checkpoint(&commit, &query, &handle, "sync_failure")
            .await
            .unwrap();
        let checkpoint =
            path.join(original.standing_core_numbers_checkpoint_relative_path("sync_failure"));
        let old_bytes = memory.read(&checkpoint).await.unwrap();
        drop(original);

        let vfs = CheckpointFaultVfs {
            inner: memory.clone(),
            metadata: None,
            checkpoint_reads: Arc::new(AtomicUsize::new(0)),
            checkpoint_metadata: Arc::new(AtomicUsize::new(0)),
            sync_failure_path: Arc::new(Mutex::new(None)),
            sync_failures: Arc::new(AtomicUsize::new(0)),
        };
        let mut db = Database::open_with_vfs(&commit, vfs.clone(), &path, keys())
            .await
            .unwrap();
        let (mut handle, _) = db
            .load_or_rebuild_standing_core_numbers_checkpoint(
                &commit,
                &query,
                "sync_failure",
                LINKS,
                zero_scan_policy(),
            )
            .await
            .unwrap();
        let mut change = WriteBatch::new(LINKS);
        change.delete_edge(EId(11));
        change.delete_edge(EId(17));
        let head = db.write(&commit, change).await.unwrap();
        let expected = [(0, 2), (1, 2), (2, 2), (CORE_WIDE, 2), (u128::MAX, 0)];
        assert_checkpoint_cores(&db, &query, &handle, &expected);
        // The container authenticates its definition and Chronicle cut, not
        // its filename. An independent successful save witnesses the complete
        // replacement bytes before either failure is injected.
        db.save_standing_core_numbers_checkpoint(&commit, &query, &handle, "sync_reference")
            .await
            .unwrap();
        let new_bytes = memory
            .read(&path.join(db.standing_core_numbers_checkpoint_relative_path("sync_reference")))
            .await
            .unwrap();
        assert_ne!(old_bytes, new_bytes);

        for (attempt, failure_path) in [
            checkpoint.with_extension("staging"),
            checkpoint.parent().unwrap().to_path_buf(),
        ]
        .into_iter()
        .enumerate()
        {
            let window = db.delta_index().unwrap().clone();
            let stats = *db
                .standing_core_numbers(&query, &handle)
                .unwrap()
                .last_maintenance();
            *vfs.sync_failure_path.lock().unwrap() = Some(failure_path);
            assert!(matches!(
                db.save_standing_core_numbers_checkpoint(&commit, &query, &handle, "sync_failure")
                    .await,
                Err(DerivedCheckpointError::Io(error))
                    if error.to_string() == "injected checkpoint sync failure"
            ));
            assert_eq!(vfs.sync_failures.load(Ordering::SeqCst), attempt + 1);
            *vfs.sync_failure_path.lock().unwrap() = None;

            // Before rename, the previous named checkpoint survives exactly.
            // A directory-sync error occurs after atomic replacement, so the
            // complete new file is already visible despite the returned error.
            assert_eq!(
                memory.read(&checkpoint).await.unwrap(),
                if attempt == 0 { &old_bytes } else { &new_bytes }.as_slice(),
            );
            assert_eq!(db.frontier().unwrap(), head);
            assert_eq!(db.delta_index().unwrap(), &window);
            assert_eq!(
                db.standing_core_numbers(&query, &handle)
                    .unwrap()
                    .last_maintenance(),
                &stats,
            );
            assert_checkpoint_cores(&db, &query, &handle, &expected);
            drop(db);

            // Reopen verifies visible-file authentication and restoration
            // without a base scan after either failure. MemVfs does not model
            // persistence across a power loss.
            db = Database::open_with_vfs(&commit, vfs.clone(), &path, keys())
                .await
                .unwrap();
            let (restored, outcome) = db
                .load_or_rebuild_standing_core_numbers_checkpoint(
                    &commit,
                    &query,
                    "sync_failure",
                    LINKS,
                    zero_scan_policy(),
                )
                .await
                .unwrap();
            assert_eq!(
                outcome,
                DerivedCheckpointOutcome::CatchUp {
                    watermark_seq: if attempt == 0 { watermark } else { head },
                    head_seq: head,
                    commits_replayed: if attempt == 0 { 1 } else { 0 },
                    touched_vertices: 0,
                    healed_by_raptorq: false,
                },
            );
            assert_checkpoint_cores(&db, &query, &restored, &expected);
            handle = restored;
        }
        assert_eq!(
            db.save_standing_core_numbers_checkpoint(&commit, &query, &handle, "sync_failure")
                .await
                .unwrap(),
            head,
        );
        assert_eq!(memory.read(&checkpoint).await.unwrap(), new_bytes);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn oversized_checkpoint_metadata_rebuilds_without_reading_payload_and_keeps_views_live() {
    let ((), report) = run_async_under_lab(0xc198_0003, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        let memory = MemVfs::new().unwrap();
        let path = memory.database_dir();
        let mut db = Database::create_with_vfs(&commit, memory.clone(), &path, keys())
            .await
            .unwrap();
        seed_base_graph(&commit, &mut db).await;
        let beacon = db
            .register_beacon_index(&query, &beacon_options(), ReadPolicy::default())
            .unwrap();
        let reach = db
            .register_standing_reachability(&query, LINKS, rebuild_policy())
            .unwrap();
        db.save_beacon_checkpoint(&commit, &query, &beacon, "oversized_beacon")
            .await
            .unwrap();
        db.save_standing_reachability_checkpoint(&commit, &query, &reach, "oversized_reach")
            .await
            .unwrap();
        drop(db);

        // Metadata wraps a native stat result. A sparse file supplies a 1 TiB
        // logical length without allocating or reading a checkpoint-sized buffer.
        let sparse = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path.parent().unwrap().join("oversized-checkpoint-metadata"))
            .await
            .unwrap();
        sparse.set_len(1_u64 << 40).await.unwrap();
        let metadata = sparse.metadata().await.unwrap();
        drop(sparse);
        let vfs = CheckpointFaultVfs {
            inner: memory,
            metadata: Some(metadata),
            checkpoint_reads: Arc::new(AtomicUsize::new(0)),
            checkpoint_metadata: Arc::new(AtomicUsize::new(0)),
            sync_failure_path: Arc::new(Mutex::new(None)),
            sync_failures: Arc::new(AtomicUsize::new(0)),
        };
        let mut restored = Database::open_with_vfs(&commit, vfs.clone(), &path, keys())
            .await
            .unwrap();
        let expected = DerivedCheckpointOutcome::RebuiltFromChronicle {
            reason: DerivedRebuildReason::CorruptOrIncompatible,
        };
        let (beacon, outcome) = restored
            .load_or_rebuild_beacon_checkpoint(
                &commit,
                &query,
                "oversized_beacon",
                &beacon_options(),
                ReadPolicy::default(),
            )
            .await
            .unwrap();
        assert_eq!(outcome, expected);
        let (reach, outcome) = restored
            .load_or_rebuild_standing_reachability_checkpoint(
                &commit,
                &query,
                "oversized_reach",
                LINKS,
                rebuild_policy(),
            )
            .await
            .unwrap();
        assert_eq!(outcome, expected);
        assert_eq!(vfs.checkpoint_metadata.load(Ordering::SeqCst), 2);
        assert_eq!(vfs.checkpoint_reads.load(Ordering::SeqCst), 0);
        assert_eq!(restored.frontier().unwrap(), CommitSeq(1));
        let search = Search::Text {
            query: "graph",
            k: 64,
            mode: TextMatch::Any,
        };
        assert_eq!(
            restored
                .search_beacon_index(&query, &beacon, search, ReadPolicy::default())
                .unwrap()
                .len(),
            12,
        );
        assert!(
            restored
                .standing_reachability(&query, &reach)
                .unwrap()
                .rows()
                .weight(&(VId(1), VId(5)))
                .is_some(),
        );

        let mut change = WriteBatch::new(LINKS);
        change.create_vertex(
            VId(65),
            vec![DOC],
            vec![
                (BODY, text("graph recovered")),
                (X, CanonicalScalar::Int(65)),
            ],
        );
        change.add_edge(EId(106), VId(5), VId(65), vec![]);
        assert_eq!(restored.write(&commit, change).await.unwrap(), CommitSeq(2));
        assert_eq!(
            restored
                .search_beacon_index(&query, &beacon, search, ReadPolicy::default())
                .unwrap()
                .len(),
            13,
        );
        assert!(
            restored
                .standing_reachability(&query, &reach)
                .unwrap()
                .rows()
                .weight(&(VId(1), VId(65)))
                .is_some(),
        );
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn durable_watermarks_catch_up_in_o_delta_with_zero_full_scans_and_heal_raptorq_bit_rot() {
    let ((), report) = run_async_under_lab(0xc198_0001, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        let vfs = MemVfs::new().unwrap();

        let mut db = Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        let s1 = seed_base_graph(&commit, &mut db).await;
        assert_eq!(s1, CommitSeq(1));

        // Bare Database::create + write must NOT create <db_dir>/derived/ lazily.
        assert!(
            vfs.metadata(&vfs.database_dir().join("derived"))
                .await
                .is_err()
        );

        let beacon_h = db
            .register_beacon_graph_index(&query, &beacon_options(), ReadPolicy::default())
            .unwrap();
        let reach_h = db
            .register_standing_reachability(&query, LINKS, rebuild_policy())
            .unwrap();

        assert_eq!(
            db.save_beacon_checkpoint(&commit, &query, &beacon_h, "doc_hybrid")
                .await
                .unwrap(),
            s1,
        );
        assert_eq!(
            db.save_standing_reachability_checkpoint(&commit, &query, &reach_h, "links_reach")
                .await
                .unwrap(),
            s1,
        );

        // Append two delta commits S1+1..=S2 touching only 3 vertices and mutating topology.
        let mut delta1 = WriteBatch::new(LINKS);
        delta1.create_vertex(
            VId(65),
            vec![DOC],
            vec![
                (BODY, text("graph quantum needle")),
                (X, CanonicalScalar::Int(2)),
            ],
        );
        delta1.set_vertex_property(VId(2), BODY, Some(text("graph quantum promoted")));
        delta1.set_vertex_property(VId(2), X, Some(CanonicalScalar::Int(2)));
        delta1.delete_edge(EId(104)); // breaks 3 -> 4
        assert_eq!(db.write(&commit, delta1).await.unwrap(), CommitSeq(2));

        let mut delta2 = WriteBatch::new(LINKS);
        delta2.delete_vertex(VId(10));
        delta2.add_edge(EId(106), VId(2), VId(65), vec![]);
        delta2.add_edge(EId(107), VId(65), VId(5), vec![]); // restores 1 -> 2 -> 65 -> 5
        let s2 = db.write(&commit, delta2).await.unwrap();
        assert_eq!(s2, CommitSeq(3));

        // Corrupt 16 bytes inside each FGEC extent payload (within RaptorQ R=4 repair budget).
        let beacon_rel = db.beacon_checkpoint_relative_path("doc_hybrid");
        let reach_rel = db.standing_reachability_checkpoint_relative_path("links_reach");
        drop(db);

        // Build fresh reference expectations from a clean reopen at S2 BEFORE injecting bit-rot!
        let hybrid_plan = prepare(HYBRID_GQL);
        let text_req = Search::Text {
            query: "graph quantum",
            k: 6,
            mode: TextMatch::Any,
        };
        let vec_req = Search::Vector {
            query: &[2.0],
            k: 6,
            mode: VectorSearch::Exact,
        };
        let (expected_gql, expected_text_rows, expected_vec_rows, expected_graph, expected_pairs) = {
            let mut fresh_ref =
                Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                    .await
                    .unwrap();
            let fresh_reach = fresh_ref
                .register_standing_reachability(&query, LINKS, rebuild_policy())
                .unwrap();
            let expected_gql = fresh_ref
                .execute_graph_set_governed(&query, &hybrid_plan, rebuild_policy())
                .unwrap();
            let expected_text_rows = fresh_ref
                .beacon_search(&query, &beacon_options(), text_req)
                .unwrap();
            let expected_vec_rows = fresh_ref
                .beacon_search(&query, &beacon_options(), vec_req)
                .unwrap();
            let expected_graph = fresh_ref
                .beacon_search_graph_indexed(
                    &query,
                    &beacon_options(),
                    graph_request(),
                    graph_expansion(),
                )
                .unwrap();
            let expected_pairs: Vec<_> = fresh_ref
                .standing_reachability(&query, &fresh_reach)
                .unwrap()
                .rows()
                .iter()
                .map(|(&pair, w)| (pair, w.to_i128().unwrap()))
                .collect();
            (
                expected_gql,
                expected_text_rows,
                expected_vec_rows,
                expected_graph,
                expected_pairs,
            )
        };

        for rel in [&beacon_rel, &reach_rel] {
            let full_path = vfs.database_dir().join(rel);
            let mut raw = vfs.read(&full_path).await.unwrap();
            assert!(raw.len() > 300);
            let flip_offset = raw.len() - 180;
            for byte in &mut raw[flip_offset..flip_offset + 16] {
                *byte ^= 0xA5;
            }
            vfs.write(&full_path, &raw).await.unwrap();
        }

        // Reopen cold from disk!
        let mut reopened =
            Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                .await
                .unwrap();
        assert_eq!(reopened.frontier().unwrap(), s2);
        let loaded_window = reopened.delta_index().unwrap().clone();
        assert!(loaded_window.is_empty());
        assert_eq!(loaded_window.retained_after_commit_seq(), s2);
        let pinned_before_restore = reopened.pinned_read_view().unwrap();

        // Catch up Beacon with max_staging_rows = 4 (vs 64-vertex corpus -> proves 0 full-graph scan!).
        let delta_only_maintenance = ReadPolicy {
            max_work_units: 10_000_000,
            max_source_scratch: 32,
            max_staging_rows: 4,
            max_result_rows: 64,
        };
        let mut restore_options = beacon_options();
        restore_options.policy.max_staging_rows = 0;
        restore_options.policy.max_source_scratch = 0;
        let (restored_beacon, beacon_outcome) = reopened
            .load_or_rebuild_beacon_graph_checkpoint(
                &commit,
                &query,
                "doc_hybrid",
                &restore_options,
                delta_only_maintenance,
            )
            .await
            .unwrap();
        assert_eq!(
            beacon_outcome,
            DerivedCheckpointOutcome::CatchUp {
                watermark_seq: s1,
                head_seq: s2,
                commits_replayed: 2,
                touched_vertices: 3,
                healed_by_raptorq: true,
            },
        );
        assert_eq!(reopened.delta_index().unwrap(), &loaded_window);
        let restored_pin = reopened
            .beacon_index_snapshot(&query, &restored_beacon)
            .unwrap();
        assert!(restored_pin.has_graph_source());
        let graph_search_policy = ReadPolicy {
            max_staging_rows: 0,
            ..ReadPolicy::default()
        };
        let graph_hits = restored_pin
            .search_graph(
                &query,
                graph_request(),
                graph_expansion(),
                graph_search_policy,
            )
            .unwrap();
        assert_eq!(graph_hits, expected_graph);
        assert_eq!(
            graph_hits
                .iter()
                .find(|hit| hit.id == VId(65))
                .unwrap()
                .graph_hops,
            Some(2),
        );
        assert_eq!(
            graph_hits
                .iter()
                .find(|hit| hit.id == VId(5))
                .unwrap()
                .graph_hops,
            Some(3),
        );
        assert!(graph_hits.iter().all(|hit| hit.id != VId(10)));
        assert!(
            graph_hits
                .iter()
                .all(|hit| hit.id != VId(4) || hit.graph_hops.is_none()),
            "the deleted edge must not survive in the restored graph lane",
        );

        // Catch up Ripple reachability with max_snapshot_records = 0 (proves 0 Strata block scans!).
        let (restored_reach, reach_outcome) = reopened
            .load_or_rebuild_standing_reachability_checkpoint(
                &commit,
                &query,
                "links_reach",
                LINKS,
                zero_scan_policy(),
            )
            .await
            .unwrap();
        assert_eq!(
            reach_outcome,
            DerivedCheckpointOutcome::CatchUp {
                watermark_seq: s1,
                head_seq: s2,
                commits_replayed: 2,
                touched_vertices: 0,
                healed_by_raptorq: true,
            },
        );
        assert_eq!(reopened.delta_index().unwrap(), &loaded_window);
        assert_eq!(pinned_before_restore.frontier(), s2);
        let pinned_result = pinned_before_restore
            .execute_graph_set_governed(&query, &hybrid_plan, rebuild_policy())
            .unwrap();
        assert_eq!(pinned_result.value, expected_gql.value);
        assert_eq!(pinned_result.rows.snapshot_records, 64);

        // Execute CALL hybrid.search on `reopened` with max_snapshot_records = 0:
        // proves CALL hybrid.search reuses the restored MaintainedBeaconIndex with 0 vertex scans!
        let actual_gql = reopened
            .execute_graph_set_governed(&query, &hybrid_plan, zero_scan_policy())
            .unwrap();
        assert_eq!(actual_gql.value, expected_gql.value);
        assert_eq!(actual_gql.rows.snapshot_records, 0);
        assert_eq!(expected_gql.rows.snapshot_records, 64);

        for (req, expected_rows) in [
            (text_req, &expected_text_rows),
            (vec_req, &expected_vec_rows),
        ] {
            let mut zero_stage_opts = beacon_options();
            zero_stage_opts.policy.max_staging_rows = 0;
            zero_stage_opts.policy.max_source_scratch = 0;
            assert_eq!(
                &reopened
                    .beacon_search(&query, &zero_stage_opts, req)
                    .unwrap(),
                expected_rows,
            );
            assert_eq!(
                &reopened
                    .search_beacon_index(&query, &restored_beacon, req, ReadPolicy::default())
                    .unwrap(),
                expected_rows,
            );
        }

        let actual_pairs: Vec<_> = reopened
            .standing_reachability(&query, &restored_reach)
            .unwrap()
            .rows()
            .iter()
            .map(|(&pair, w)| (pair, w.to_i128().unwrap()))
            .collect();
        assert_eq!(actual_pairs, expected_pairs);
        assert!(actual_pairs.contains(&((VId(1), VId(5)), 1)));
        assert!(!actual_pairs.iter().any(|&((_, dst), _)| dst == VId(4)));

        // Verify live commits after reopen continue maintaining both restored views seamlessly.
        let mut delta3 = WriteBatch::new(LINKS);
        delta3.add_edge(EId(108), VId(5), VId(4), vec![]);
        reopened.write(&commit, delta3).await.unwrap();
        let current_pin = reopened
            .beacon_index_snapshot(&query, &restored_beacon)
            .unwrap();
        assert_eq!(current_pin.source_sequence(), CommitSeq(4));
        let current_graph = current_pin
            .search_graph(
                &query,
                graph_request(),
                graph_expansion(),
                graph_search_policy,
            )
            .unwrap();
        assert_eq!(
            current_graph
                .iter()
                .find(|hit| hit.id == VId(4))
                .unwrap()
                .graph_hops,
            Some(4),
            "edge-only commits must advance the restored graph source",
        );
        assert_eq!(restored_pin.source_sequence(), s2);
        assert_eq!(
            restored_pin
                .search_graph(
                    &query,
                    graph_request(),
                    graph_expansion(),
                    graph_search_policy
                )
                .unwrap(),
            expected_graph,
            "a caller's old pin must keep the pre-write graph and retrieval lanes",
        );
        let post_write_pairs: Vec<_> = reopened
            .standing_reachability(&query, &restored_reach)
            .unwrap()
            .rows()
            .iter()
            .map(|(&pair, _)| pair)
            .collect();
        assert!(post_write_pairs.contains(&(VId(1), VId(4))));
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn graph_checkpoint_restore_at_head_reuses_two_lane_bytes_and_refuses_before_installation() {
    let ((), report) = run_async_under_lab(0xc198_0011, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        let vfs = MemVfs::new().unwrap();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        let watermark = seed_base_graph(&commit, &mut db).await;
        // The graph opt-in belongs to the host restore request. The saved
        // search lanes need no graph-capability bit or new durable format.
        let ordinary = db
            .register_beacon_index(&query, &beacon_options(), ReadPolicy::default())
            .unwrap();
        db.save_beacon_checkpoint(&commit, &query, &ordinary, "graph_restore")
            .await
            .unwrap();
        let checkpoint_path = vfs
            .database_dir()
            .join(db.beacon_checkpoint_relative_path("graph_restore"));
        drop(db);

        let mut reopened =
            Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                .await
                .unwrap();
        let mut no_build = beacon_options();
        no_build.policy.max_staging_rows = 0;
        no_build.policy.max_source_scratch = 0;
        let search_policy = ReadPolicy {
            max_staging_rows: 0,
            ..ReadPolicy::default()
        };
        let (restored, outcome) = assert_send(reopened.load_or_rebuild_beacon_graph_checkpoint(
            &commit,
            &query,
            "graph_restore",
            &no_build,
            ReadPolicy::default(),
        ))
        .await
        .unwrap();
        assert_eq!(
            outcome,
            DerivedCheckpointOutcome::CatchUp {
                watermark_seq: watermark,
                head_seq: watermark,
                commits_replayed: 0,
                touched_vertices: 0,
                healed_by_raptorq: false,
            },
        );
        let pinned = reopened.beacon_index_snapshot(&query, &restored).unwrap();
        assert!(pinned.has_graph_source());
        let initial = pinned
            .search_graph(&query, graph_request(), graph_expansion(), search_policy)
            .unwrap();
        assert_eq!(
            initial
                .iter()
                .find(|hit| hit.id == VId(5))
                .unwrap()
                .graph_hops,
            Some(4),
        );

        let (ordinary, _) = reopened
            .load_or_rebuild_beacon_checkpoint(
                &commit,
                &query,
                "graph_restore",
                &no_build,
                ReadPolicy::default(),
            )
            .await
            .unwrap();
        assert!(
            !reopened
                .beacon_index_snapshot(&query, &ordinary)
                .unwrap()
                .has_graph_source()
        );
        let before_refusal = reopened.delta_index().unwrap().clone();
        let mut denied_decode = no_build.clone();
        denied_decode.policy.max_work_units = 0;
        assert!(matches!(
            reopened
                .load_or_rebuild_beacon_graph_checkpoint(
                    &commit,
                    &query,
                    "graph_restore",
                    &denied_decode,
                    ReadPolicy::default(),
                )
                .await,
            Err(DerivedCheckpointError::Beacon(
                MaintainedBeaconError::Resident(ResidentIndexError::Index(
                    BeaconError::WorkBudgetExceeded
                ))
            ))
        ));
        assert_eq!(reopened.delta_index().unwrap(), &before_refusal);
        assert_eq!(
            reopened
                .beacon_index_status(&query, &restored)
                .unwrap()
                .source_sequence,
            watermark,
        );

        let mut delete = WriteBatch::new(LINKS);
        delete.delete_edge(EId(104));
        let head = reopened.write(&commit, delete).await.unwrap();
        assert_eq!(head, CommitSeq(2));
        let before_refusal = reopened.delta_index().unwrap().clone();
        assert!(matches!(
            reopened
                .load_or_rebuild_beacon_graph_checkpoint(
                    &commit,
                    &query,
                    "graph_restore",
                    &no_build,
                    ReadPolicy {
                        max_work_units: 0,
                        ..ReadPolicy::default()
                    },
                )
                .await,
            Err(DerivedCheckpointError::Beacon(
                MaintainedBeaconError::Resident(ResidentIndexError::Index(
                    BeaconError::WorkBudgetExceeded
                ))
            ))
        ));
        assert_eq!(reopened.delta_index().unwrap(), &before_refusal);
        let (retried, outcome) = reopened
            .load_or_rebuild_beacon_graph_checkpoint(
                &commit,
                &query,
                "graph_restore",
                &no_build,
                ReadPolicy::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            outcome,
            DerivedCheckpointOutcome::CatchUp {
                watermark_seq: watermark,
                head_seq: head,
                commits_replayed: 1,
                touched_vertices: 0,
                healed_by_raptorq: false,
            },
        );
        let current = reopened
            .beacon_index_snapshot(&query, &retried)
            .unwrap()
            .search_graph(&query, graph_request(), graph_expansion(), search_policy)
            .unwrap();
        let expected = reopened
            .beacon_search_graph_indexed(
                &query,
                &beacon_options(),
                graph_request(),
                graph_expansion(),
            )
            .unwrap();
        assert_eq!(current, expected);
        assert_ne!(current, initial);
        assert_eq!(
            pinned
                .search_graph(&query, graph_request(), graph_expansion(), search_policy)
                .unwrap(),
            initial,
        );

        // A damaged optional checkpoint cannot supply graph truth, and the
        // rebuild must still pay the ordinary corpus admission budget.
        vfs.write(&checkpoint_path, b"FGDCtruncated-corrupt")
            .await
            .unwrap();
        assert!(
            reopened
                .load_or_rebuild_beacon_graph_checkpoint(
                    &commit,
                    &query,
                    "graph_restore",
                    &no_build,
                    ReadPolicy::default(),
                )
                .await
                .is_err(),
        );
        for (name, reason) in [
            ("graph_restore", DerivedRebuildReason::CorruptOrIncompatible),
            ("missing_graph", DerivedRebuildReason::Missing),
        ] {
            let (rebuilt, outcome) = reopened
                .load_or_rebuild_beacon_graph_checkpoint(
                    &commit,
                    &query,
                    name,
                    &beacon_options(),
                    ReadPolicy::default(),
                )
                .await
                .unwrap();
            assert_eq!(
                outcome,
                DerivedCheckpointOutcome::RebuiltFromChronicle { reason }
            );
            let rebuilt = reopened.beacon_index_snapshot(&query, &rebuilt).unwrap();
            assert!(rebuilt.has_graph_source());
            assert_eq!(
                rebuilt
                    .search_graph(&query, graph_request(), graph_expansion(), search_policy)
                    .unwrap(),
                expected,
            );
        }
        assert_eq!(reopened.delta_index().unwrap(), &before_refusal);
        assert!(
            reopened
                .beacon_index_status(&query, &restored)
                .unwrap()
                .failure
                .is_none()
        );
        assert!(
            reopened
                .beacon_index_status(&query, &retried)
                .unwrap()
                .failure
                .is_none()
        );
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn streamed_catch_up_coalesces_repeated_vertices_and_preserves_the_lazy_window_on_refusal() {
    let ((), report) = run_async_under_lab(0xc198_0007, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        let vfs = MemVfs::new().unwrap();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        let watermark = seed_base_graph(&commit, &mut db).await;
        let beacon = db
            .register_beacon_index(&query, &beacon_options(), ReadPolicy::default())
            .unwrap();
        let reach = db
            .register_standing_reachability(&query, LINKS, rebuild_policy())
            .unwrap();
        db.save_beacon_checkpoint(&commit, &query, &beacon, "repeated")
            .await
            .unwrap();
        db.save_standing_reachability_checkpoint(&commit, &query, &reach, "repeated")
            .await
            .unwrap();

        // Eight global ticks contain two versions of ONE changed document,
        // two true no-ops, and edge lifetimes inside and outside the selected
        // relation. The selected edge exercises real arrangement rederivation.
        // No-op or irrelevant ticks must still advance the restored anchor.
        let unrelated = RelationId(2);
        for step in 0..8 {
            let mut batch = WriteBatch::new(if matches!(step, 2 | 4) {
                unrelated
            } else {
                LINKS
            });
            match step {
                0 => batch.set_vertex_property(VId(2), BODY, Some(text("intermediate value"))),
                2 => batch.add_edge(EId(990), VId(5), VId(1), vec![]),
                3 => batch.set_vertex_property(VId(2), BODY, Some(text("restored needle"))),
                4 => batch.delete_edge(EId(990)),
                6 => batch.add_edge(EId(991), VId(5), VId(6), vec![]),
                7 => batch.delete_edge(EId(991)),
                _ => batch.ensure_vertex(VId(2), vec![], vec![]),
            };
            assert_eq!(db.write(&commit, batch).await.unwrap(), CommitSeq(step + 2));
        }
        let head = CommitSeq(9);
        let expected_pairs: Vec<_> = (1..5_u128)
            .flat_map(|source| ((source + 1)..=5).map(move |target| (VId(source), VId(target))))
            .collect();
        assert_eq!(
            db.standing_reachability(&query, &reach)
                .unwrap()
                .rows()
                .iter()
                .map(|(&pair, weight)| {
                    assert_eq!(weight.to_i128(), Some(1));
                    pair
                })
                .collect::<Vec<_>>(),
            expected_pairs,
        );
        let search = Search::Text {
            query: "needle",
            k: 8,
            mode: TextMatch::Any,
        };
        let expected_search = db
            .search_beacon_index(&query, &beacon, search, ReadPolicy::default())
            .unwrap();
        assert_eq!(expected_search.len(), 1);
        drop(db);

        let mut reopened =
            Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                .await
                .unwrap();
        let loaded_window = reopened.delta_index().unwrap().clone();
        assert!(loaded_window.is_empty());
        assert_eq!(loaded_window.retained_after_commit_seq(), head);
        let pinned = reopened.pinned_read_view().unwrap();
        let one_document = ReadPolicy {
            max_work_units: 10_000_000,
            max_source_scratch: 256,
            max_staging_rows: 1,
            max_result_rows: 64,
        };
        let (restored_beacon, outcome) = assert_send(reopened.load_or_rebuild_beacon_checkpoint(
            &commit,
            &query,
            "repeated",
            &beacon_options(),
            one_document,
        ))
        .await
        .unwrap();
        assert_eq!(
            outcome,
            DerivedCheckpointOutcome::CatchUp {
                watermark_seq: watermark,
                head_seq: head,
                commits_replayed: 8,
                touched_vertices: 1,
                healed_by_raptorq: false,
            },
        );
        assert_eq!(reopened.delta_index().unwrap(), &loaded_window);
        assert_eq!(
            reopened
                .search_beacon_index(&query, &restored_beacon, search, ReadPolicy::default())
                .unwrap(),
            expected_search,
        );
        let (restored_reach, outcome) =
            assert_send(reopened.load_or_rebuild_standing_reachability_checkpoint(
                &commit,
                &query,
                "repeated",
                LINKS,
                zero_scan_policy(),
            ))
            .await
            .unwrap();
        assert_eq!(
            outcome,
            DerivedCheckpointOutcome::CatchUp {
                watermark_seq: watermark,
                head_seq: head,
                commits_replayed: 8,
                touched_vertices: 0,
                healed_by_raptorq: false,
            },
        );
        assert_eq!(reopened.delta_index().unwrap(), &loaded_window);
        assert_eq!(
            reopened
                .standing_reachability(&query, &restored_reach)
                .unwrap()
                .rows()
                .iter()
                .map(|(&pair, _)| pair)
                .collect::<Vec<_>>(),
            expected_pairs,
        );

        // Decode and every replay tick share the same Ripple allowance. Use
        // the observed complete-restore cost to cut each allowance one event
        // short, including after actual relation changes and their retraction.
        let restore_stats = *reopened
            .standing_query_node_stats(&query, &restored_reach)
            .unwrap()
            .next()
            .unwrap();
        assert!(restore_stats.work_units > 0);
        assert!(restore_stats.scratch_entries > 0);
        for (policy, expected_failure) in [
            (
                GqlQueryPolicy::new(0, 10_000, restore_stats.work_units - 1, 200_000),
                StandingQueryFailure::WorkBudget,
            ),
            (
                GqlQueryPolicy::new(0, 10_000, 100_000_000, restore_stats.scratch_entries - 1),
                StandingQueryFailure::ScratchBudget,
            ),
        ] {
            assert!(matches!(
                reopened
                    .load_or_rebuild_standing_reachability_checkpoint(
                        &commit,
                        &query,
                        "repeated",
                        LINKS,
                        policy,
                    )
                    .await,
                Err(DerivedCheckpointError::Standing(StandingQueryError::Maintenance(actual)))
                    if actual == expected_failure
            ));
            assert_eq!(reopened.delta_index().unwrap(), &loaded_window);
            assert_eq!(
                reopened
                    .standing_query_node_stats(&query, &restored_reach)
                    .unwrap()
                    .next()
                    .copied(),
                Some(restore_stats),
            );
            assert_eq!(
                reopened
                    .standing_reachability(&query, &restored_reach)
                    .unwrap()
                    .frontier(),
                head,
            );
        }
        let (retried_reach, retry_outcome) = reopened
            .load_or_rebuild_standing_reachability_checkpoint(
                &commit,
                &query,
                "repeated",
                LINKS,
                GqlQueryPolicy::new(
                    0,
                    10_000,
                    restore_stats.work_units,
                    restore_stats.scratch_entries,
                ),
            )
            .await
            .unwrap();
        assert_eq!(retry_outcome, outcome);
        assert_eq!(reopened.delta_index().unwrap(), &loaded_window);
        assert_eq!(
            reopened
                .standing_reachability(&query, &retried_reach)
                .unwrap()
                .rows()
                .iter()
                .map(|(&pair, _)| pair)
                .collect::<Vec<_>>(),
            expected_pairs,
        );

        // The same saved checkpoint now needs TWO distinct documents. Each
        // tick fits the one-document cap by itself; the complete suffix does
        // not. Refusal must preserve the already installed live generations
        // and the partly loaded native window, then permit an explicit retry.
        let mut another = WriteBatch::new(LINKS);
        another.set_vertex_property(VId(3), BODY, Some(text("another needle")));
        let newest = reopened.write(&commit, another).await.unwrap();
        assert_eq!(newest, CommitSeq(10));
        let before_refusal = reopened.delta_index().unwrap().clone();
        assert_eq!(before_refusal.len(), 1);
        assert_eq!(before_refusal.retained_after_commit_seq(), head);
        let expected_latest = reopened
            .search_beacon_index(&query, &restored_beacon, search, ReadPolicy::default())
            .unwrap();
        assert_eq!(expected_latest.len(), 2);
        assert!(matches!(
            reopened
                .load_or_rebuild_beacon_checkpoint(
                    &commit,
                    &query,
                    "repeated",
                    &beacon_options(),
                    one_document,
                )
                .await,
            Err(DerivedCheckpointError::Beacon(
                MaintainedBeaconError::Resident(ResidentIndexError::Index(
                    BeaconError::ResourceLimit {
                        resource: "refresh vertices",
                        limit: 1,
                    }
                ))
            ))
        ));
        assert_eq!(reopened.delta_index().unwrap(), &before_refusal);
        let status = reopened
            .beacon_index_status(&query, &restored_beacon)
            .unwrap();
        assert_eq!(status.source_sequence, newest);
        assert!(status.failure.is_none());
        assert_eq!(
            reopened
                .search_beacon_index(&query, &restored_beacon, search, ReadPolicy::default())
                .unwrap(),
            expected_latest,
        );
        let (retried, outcome) = reopened
            .load_or_rebuild_beacon_checkpoint(
                &commit,
                &query,
                "repeated",
                &beacon_options(),
                ReadPolicy {
                    max_staging_rows: 2,
                    ..one_document
                },
            )
            .await
            .unwrap();
        assert_eq!(
            outcome,
            DerivedCheckpointOutcome::CatchUp {
                watermark_seq: watermark,
                head_seq: newest,
                commits_replayed: 9,
                touched_vertices: 2,
                healed_by_raptorq: false,
            },
        );
        assert_eq!(reopened.delta_index().unwrap(), &before_refusal);
        assert_eq!(
            reopened
                .search_beacon_index(&query, &retried, search, ReadPolicy::default())
                .unwrap(),
            expected_latest,
        );
        let current_reach = reopened
            .standing_reachability(&query, &restored_reach)
            .unwrap();
        assert_eq!(current_reach.frontier(), newest);
        assert_eq!(
            current_reach
                .rows()
                .iter()
                .map(|(&pair, _)| pair)
                .collect::<Vec<_>>(),
            expected_pairs,
        );
        assert_eq!(pinned.frontier(), head);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn fg_inv_18_discards_corrupt_rolled_back_and_forked_checkpoints_and_rebuilds_cleanly() {
    let ((), report) = run_async_under_lab(0xc198_0002, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let query = contexts.query();
        let vfs = MemVfs::new().unwrap();

        // Create a clean S1 database directory in `s1_vfs` (Chronicle head = S1).
        let s1_vfs = MemVfs::new().unwrap();
        let mut s1_db =
            Database::create_with_vfs(&commit, s1_vfs.clone(), s1_vfs.database_dir(), keys())
                .await
                .unwrap();
        let s1_only = seed_base_graph(&commit, &mut s1_db).await;
        assert_eq!(s1_only, CommitSeq(1));
        drop(s1_db);

        let mut db = Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
            .await
            .unwrap();
        let s1 = seed_base_graph(&commit, &mut db).await;
        assert_eq!(s1, CommitSeq(1));

        let beacon_h = db
            .register_beacon_index(&query, &beacon_options(), ReadPolicy::default())
            .unwrap();
        let reach_h = db
            .register_standing_reachability(&query, LINKS, rebuild_policy())
            .unwrap();

        // Advance to S2 and persist derived checkpoints at watermark_seq = S2.
        let mut s2_batch = WriteBatch::new(LINKS);
        s2_batch.create_vertex(
            VId(999),
            vec![DOC],
            vec![
                (BODY, text("graph quantum rolled_back_ghost")),
                (X, CanonicalScalar::Int(2)),
            ],
        );
        s2_batch.add_edge(EId(999), VId(5), VId(999), vec![]);
        let s2 = db.write(&commit, s2_batch).await.unwrap();
        assert_eq!(s2, CommitSeq(2));

        db.save_beacon_checkpoint(&commit, &query, &beacon_h, "doc_hybrid")
            .await
            .unwrap();
        db.save_standing_reachability_checkpoint(&commit, &query, &reach_h, "links_reach")
            .await
            .unwrap();
        let beacon_rel = db.beacon_checkpoint_relative_path("doc_hybrid");
        let reach_rel = db.standing_reachability_checkpoint_relative_path("links_reach");
        let beacon_s2_bytes = vfs
            .read(&vfs.database_dir().join(&beacon_rel))
            .await
            .unwrap();
        let reach_s2_bytes = vfs
            .read(&vfs.database_dir().join(&reach_rel))
            .await
            .unwrap();
        drop(db);

        // Negative Control 1: Chronicle at S1 (`s1_vfs`) while derived/ holds authentic S2 checkpoints!
        let s1_beacon_path = s1_vfs.database_dir().join(&beacon_rel);
        let s1_reach_path = s1_vfs.database_dir().join(&reach_rel);
        s1_vfs
            .create_dir_all(s1_beacon_path.parent().unwrap())
            .await
            .unwrap();
        s1_vfs
            .create_dir_all(s1_reach_path.parent().unwrap())
            .await
            .unwrap();
        s1_vfs
            .write(&s1_beacon_path, &beacon_s2_bytes)
            .await
            .unwrap();
        s1_vfs.write(&s1_reach_path, &reach_s2_bytes).await.unwrap();

        let mut rolled_back =
            Database::open_with_vfs(&commit, s1_vfs.clone(), s1_vfs.database_dir(), keys())
                .await
                .unwrap();
        assert_eq!(rolled_back.frontier().unwrap(), s1);

        let (rb_beacon, rb_beacon_outcome) = rolled_back
            .load_or_rebuild_beacon_checkpoint(
                &commit,
                &query,
                "doc_hybrid",
                &beacon_options(),
                ReadPolicy::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            rb_beacon_outcome,
            DerivedCheckpointOutcome::RebuiltFromChronicle {
                reason: DerivedRebuildReason::AheadOfChronicleHead {
                    watermark_seq: s2,
                    head_seq: s1,
                },
            },
        );
        let ghost_hits = rolled_back
            .search_beacon_index(
                &query,
                &rb_beacon,
                Search::Text {
                    query: "rolled_back_ghost",
                    k: 10,
                    mode: TextMatch::Any,
                },
                ReadPolicy::default(),
            )
            .unwrap();
        assert_eq!(ghost_hits.len(), 0, "rolled-back vertex must never leak!");

        let (rb_reach, rb_reach_outcome) = rolled_back
            .load_or_rebuild_standing_reachability_checkpoint(
                &commit,
                &query,
                "links_reach",
                LINKS,
                rebuild_policy(),
            )
            .await
            .unwrap();
        assert_eq!(
            rb_reach_outcome,
            DerivedCheckpointOutcome::RebuiltFromChronicle {
                reason: DerivedRebuildReason::AheadOfChronicleHead {
                    watermark_seq: s2,
                    head_seq: s1,
                },
            },
        );
        assert!(
            rolled_back
                .standing_reachability(&query, &rb_reach)
                .unwrap()
                .rows()
                .weight(&(VId(1), VId(999)))
                .is_none(),
            "rolled-back edge must never leak!",
        );
        drop(rolled_back);

        // Negative Control 2: Truncate/corrupt derived checkpoint files completely -> clean discard + rebuild!
        vfs.write(
            &vfs.database_dir().join(&beacon_rel),
            b"FGDCtruncated-corrupt",
        )
        .await
        .unwrap();
        vfs.write(&vfs.database_dir().join(&reach_rel), &[0xFF; 200])
            .await
            .unwrap();

        let mut corrupt_open =
            Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                .await
                .unwrap();
        let (_, corrupt_beacon_outcome) = corrupt_open
            .load_or_rebuild_beacon_checkpoint(
                &commit,
                &query,
                "doc_hybrid",
                &beacon_options(),
                ReadPolicy::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            corrupt_beacon_outcome,
            DerivedCheckpointOutcome::RebuiltFromChronicle {
                reason: DerivedRebuildReason::CorruptOrIncompatible,
            },
        );
        let (_, corrupt_reach_outcome) = corrupt_open
            .load_or_rebuild_standing_reachability_checkpoint(
                &commit,
                &query,
                "links_reach",
                LINKS,
                rebuild_policy(),
            )
            .await
            .unwrap();
        assert_eq!(
            corrupt_reach_outcome,
            DerivedCheckpointOutcome::RebuiltFromChronicle {
                reason: DerivedRebuildReason::CorruptOrIncompatible,
            },
        );
        assert!(
            corrupt_open
                .standing_reachability(&query, &rb_reach)
                .is_err(),
            "foreign handle from previous open remains rejected",
        );
        drop(corrupt_open);

        // Negative Control 3: Transplant valid S2 checkpoints into a forked history at CommitSeq(2) -> ChainMismatch!
        let forked_vfs = MemVfs::new().unwrap();
        let mut forked = Database::create_with_vfs(
            &commit,
            forked_vfs.clone(),
            forked_vfs.database_dir(),
            keys(),
        )
        .await
        .unwrap();
        seed_base_graph(&commit, &mut forked).await;
        let mut alt_s2 = WriteBatch::new(LINKS);
        alt_s2.create_vertex(
            VId(777),
            vec![DOC],
            vec![
                (BODY, text("alternate branch commit")),
                (X, CanonicalScalar::Int(7)),
            ],
        );
        assert_eq!(forked.write(&commit, alt_s2).await.unwrap(), CommitSeq(2));
        drop(forked);

        let forked_beacon_path = forked_vfs.database_dir().join(&beacon_rel);
        let forked_reach_path = forked_vfs.database_dir().join(&reach_rel);
        forked_vfs
            .create_dir_all(forked_beacon_path.parent().unwrap())
            .await
            .unwrap();
        forked_vfs
            .create_dir_all(forked_reach_path.parent().unwrap())
            .await
            .unwrap();
        forked_vfs
            .write(&forked_beacon_path, &beacon_s2_bytes)
            .await
            .unwrap();
        forked_vfs
            .write(&forked_reach_path, &reach_s2_bytes)
            .await
            .unwrap();

        let mut forked_reopen = Database::open_with_vfs(
            &commit,
            forked_vfs.clone(),
            forked_vfs.database_dir(),
            keys(),
        )
        .await
        .unwrap();
        let (_, forked_beacon_outcome) = forked_reopen
            .load_or_rebuild_beacon_checkpoint(
                &commit,
                &query,
                "doc_hybrid",
                &beacon_options(),
                ReadPolicy::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            forked_beacon_outcome,
            DerivedCheckpointOutcome::RebuiltFromChronicle {
                reason: DerivedRebuildReason::ChainMismatch { watermark_seq: s2 },
            },
        );
        let (_, forked_reach_outcome) = forked_reopen
            .load_or_rebuild_standing_reachability_checkpoint(
                &commit,
                &query,
                "links_reach",
                LINKS,
                rebuild_policy(),
            )
            .await
            .unwrap();
        assert_eq!(
            forked_reach_outcome,
            DerivedCheckpointOutcome::RebuiltFromChronicle {
                reason: DerivedRebuildReason::ChainMismatch { watermark_seq: s2 },
            },
        );
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
