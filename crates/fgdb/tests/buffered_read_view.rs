//! The public cold reader uses the real Chronicle/Strata checkpoint and Vfs.
//! Resident views are an independent oracle; explicit expected values also
//! distinguish historical property changes, deletion and parallel incidence.
// Commit-pack reads nest the store's futures past the default recursion
// limit when this crate proves one Send (see fgdb-strata's lib.rs).
#![recursion_limit = "256"]

#[path = "buffered_read_view/computed_projection.rs"]
mod computed_projection;
#[path = "buffered_read_view/edge_query.rs"]
mod edge_query;
#[path = "buffered_read_view/property_free.rs"]
mod property_free;

use asupersync::lab::run_async_under_lab;
use fgdb::{
    BufferLimits, BufferedOpenError, BufferedReadError, BufferedReadLimits, Database, DatabaseKeys,
    DerivedPublicationStage, EmbeddedReadView, MemVfs, MemoryPool, WriteBatch, WriteError,
};
use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId};
use fgdb_gql::algebra::{GraphValue, GraphValueRow, PreparedGraphPattern};
use fgdb_gql::stream::{VertexScanError, VertexScanState};
use fgdb_gql::{
    GqlParameters, GqlQueryError, GqlQueryPolicy, GraphSymbol, GraphSymbolKind, PreparedGraphText,
};
use fgdb_types::{
    CanonicalScalar, CommitCx, CommitSeq, DatabaseSecurityNamespaceId, EId, PurposeContexts, VId,
};

const PROPERTY: PropertyKeyId = PropertyKeyId(1);
const RELATION: RelationId = RelationId(7);

fn keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0xb1; 32],
        DatabaseSecurityNamespaceId([0xb2; 32]),
        [0xb3; 32],
    )
}

fn limits() -> BufferedReadLimits {
    BufferedReadLimits {
        max_root_bytes: 64 * 1024,
        max_source_bytes: 4 * 1024 * 1024,
        max_blocks: 512,
        max_vertex_patches: 512,
        max_work: 100_000,
        buffer: BufferLimits {
            max_frames: 1,
            max_ghost_entries: 2,
            max_extent_bytes: 16 * 1024,
        },
    }
}

fn pool() -> MemoryPool {
    MemoryPool::new(16 * 1024 * 1024, 0).unwrap()
}

fn query_policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(10_000, 10_000, 1_000_000, 1_000_000)
}

fn query(text: &str) -> PreparedGraphPattern<GraphValueRow> {
    PreparedGraphText::prepare(text, |kind, name| match (kind, name) {
        (GraphSymbolKind::Label, "L") => Some(GraphSymbol::Label(LabelId(1))),
        (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(PROPERTY)),
        (GraphSymbolKind::Property, "missing") => Some(GraphSymbol::Property(PropertyKeyId(2))),
        (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(RELATION)),
        (GraphSymbolKind::Relation, "S") => Some(GraphSymbol::Relation(RelationId(8))),
        _ => None,
    })
    .unwrap()
    .bind_parameters(&GqlParameters::new())
    .unwrap()
}

fn vertex_batch(vid: u128, value: i64) -> WriteBatch {
    let mut batch = WriteBatch::new(RELATION);
    batch.create_vertex(
        VId(vid),
        vec![LabelId(1)],
        vec![(PROPERTY, CanonicalScalar::Int(value))],
    );
    batch
}

async fn history(cx: &CommitCx) -> (MemVfs, EmbeddedReadView) {
    let vfs = MemVfs::new().unwrap();
    let path = vfs.database_dir();
    let mut db = Database::create_with_vfs(cx, vfs.clone(), &path, keys())
        .await
        .unwrap();
    let mut first = WriteBatch::new(RELATION);
    for vid in 1..=4 {
        first.create_vertex(
            VId(vid),
            vec![LabelId(1)],
            vec![(PROPERTY, CanonicalScalar::Int(vid as i64))],
        );
    }
    for (eid, src, dst, value) in [
        (101, 1, 2, 7),
        (102, 1, 3, 8),
        (103, 4, 1, 9),
        (104, 1, 2, 10),
    ] {
        first.add_edge(
            EId(eid),
            VId(src),
            VId(dst),
            vec![(PROPERTY, CanonicalScalar::Int(value))],
        );
    }
    assert_eq!(db.write(cx, first).await.unwrap(), CommitSeq(1));
    let mut second = WriteBatch::new(RELATION);
    second.set_vertex_property(VId(1), PROPERTY, Some(CanonicalScalar::Int(11)));
    second.set_edge_property(EId(101), PROPERTY, Some(CanonicalScalar::Int(17)));
    second.delete_vertex(VId(3));
    assert_eq!(db.write(cx, second).await.unwrap(), CommitSeq(2));
    let mut third = WriteBatch::new(RelationId(8));
    third.add_edge(
        EId(105),
        VId(1),
        VId(4),
        vec![(PROPERTY, CanonicalScalar::Int(20))],
    );
    assert_eq!(db.write(cx, third).await.unwrap(), CommitSeq(3));
    (vfs, db.read_session().unwrap())
}

#[test]
fn buffered_reads_match_resident_history_and_stay_on_their_root_through_eviction_and_compaction() {
    let ((), report) = run_async_under_lab(0x6275_6601, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, reference) = history(&commit).await;
        let path = vfs.database_dir();
        let pool = pool();
        let mut view = Database::open_buffered_read_view_with_vfs(
            &commit,
            vfs.clone(),
            &path,
            keys(),
            pool.clone(),
            limits(),
        )
        .await
        .unwrap();
        assert_eq!(view.frontier(), CommitSeq(3));
        assert_eq!(view.partition_root(), reference.partition_root());
        assert_eq!(view.manifest(), reference.manifest());
        assert_eq!(
            view.buffer_stats().misses,
            0,
            "admission leaves a cold cache"
        );

        for seq in 0..=3 {
            let cut = CommitSeq(seq);
            for vid in [1, 2, 3, 4, 999] {
                let expected = reference.vertex_at(VId(vid), cut).unwrap();
                let actual = view.vertex_at(&cx, VId(vid), cut).await.unwrap();
                assert_eq!(
                    actual.as_deref(),
                    expected.as_ref(),
                    "vertex {vid} at {seq}"
                );
            }
            for eid in [101, 102, 103, 104, 105, 999] {
                let expected = reference.edge_at(EId(eid), cut).unwrap();
                let actual = view.edge_at(&cx, EId(eid), cut).await.unwrap();
                assert_eq!(
                    actual.as_ref().map(|row| (&row.entry, &row.props)),
                    expected.as_ref().map(|row| (&row.entry, &row.props)),
                    "edge {eid} at {seq}"
                );
            }
            for vertex in [VId(1), VId(3), VId(4)] {
                for incoming in [false, true] {
                    for relation in [None, Some(RELATION), Some(RelationId(8))] {
                        let mut expected: Vec<_> = reference
                            .edges_at(cut)
                            .unwrap()
                            .into_iter()
                            .map(|row| row.entry)
                            .filter(|row| {
                                (if incoming { row.dst } else { row.src }) == vertex
                                    && relation.is_none_or(|wanted| row.relation == wanted)
                            })
                            .collect();
                        expected
                            .sort_unstable_by_key(|row| (row.src, row.relation, row.dst, row.eid));
                        let actual = view
                            .adjacency_at(&cx, vertex, relation, incoming, cut, 32)
                            .await
                            .unwrap();
                        assert_eq!(actual.as_ref(), &expected);
                    }
                }
            }
        }
        assert_eq!(
            view.vertex_at(&cx, VId(1), CommitSeq(1))
                .await
                .unwrap()
                .unwrap()
                .props,
            [(PROPERTY, CanonicalScalar::Int(1).into())]
        );
        assert_eq!(
            view.edge_at(&cx, EId(101), CommitSeq(1))
                .await
                .unwrap()
                .unwrap()
                .props,
            [(PROPERTY, CanonicalScalar::Int(7).into())]
        );
        assert!(view.vertex(&cx, VId(3)).await.unwrap().is_none());
        assert!(view.edge(&cx, EId(102)).await.unwrap().is_none());
        let incidence = view.adjacency(&cx, VId(1), None, 32).await.unwrap();
        assert_eq!(
            incidence.iter().map(|row| row.eid).collect::<Vec<_>>(),
            [EId(101), EId(104), EId(105)]
        );
        drop(incidence);
        assert!(view.buffer_stats().misses > 1);
        assert!(view.buffer_stats().evictions > 0);
        assert!(pool.used() <= pool.limit());

        // The cold view owns no writer lease. A successor and compaction use
        // the real writer while this view continues to refault its old objects.
        let mut writer = Database::open_with_vfs(&commit, vfs, &path, keys())
            .await
            .unwrap();
        let mut change = WriteBatch::new(RELATION);
        change.set_vertex_property(VId(1), PROPERTY, Some(CanonicalScalar::Int(99)));
        assert_eq!(writer.write(&commit, change).await.unwrap(), CommitSeq(4));
        writer.compact(&commit).await.unwrap();
        drop(writer);
        let answer = view.vertex(&cx, VId(1)).await.unwrap().unwrap();
        assert_eq!(answer.props, [(PROPERTY, CanonicalScalar::Int(11).into())]);
        assert_eq!(view.frontier(), CommitSeq(3));
        drop(view);
        assert!(pool.used() > 0, "a retained answer keeps its own charge");
        assert_eq!(answer.props, [(PROPERTY, CanonicalScalar::Int(11).into())]);
        drop(answer);
        assert_eq!(
            pool.used(),
            0,
            "all view and answer reservations are refunded"
        );
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn buffered_limits_refuse_whole_opens_or_reads_and_refund_every_reservation() {
    let ((), report) = run_async_under_lab(0x6275_6602, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, _) = history(&commit).await;
        let path = vfs.database_dir();
        for selected_limits in [
            BufferedReadLimits {
                max_root_bytes: 1,
                ..limits()
            },
            BufferedReadLimits {
                max_blocks: 0,
                ..limits()
            },
            BufferedReadLimits {
                max_vertex_patches: 0,
                ..limits()
            },
            BufferedReadLimits {
                max_source_bytes: 0,
                ..limits()
            },
            BufferedReadLimits {
                max_work: 0,
                ..limits()
            },
        ] {
            let pool = pool();
            assert!(
                Database::open_buffered_read_view_with_vfs(
                    &commit,
                    vfs.clone(),
                    &path,
                    keys(),
                    pool.clone(),
                    selected_limits,
                )
                .await
                .is_err(),
                "{selected_limits:?}"
            );
            assert_eq!(pool.used(), 0, "failed admission retains no decoded state");
        }
        let bounded_pool = pool();
        let wide_root_limit = BufferedReadLimits {
            max_root_bytes: usize::MAX,
            ..limits()
        };
        let mut wide_view = Database::open_buffered_read_view_with_vfs(
            &commit,
            vfs.clone(),
            &path,
            keys(),
            bounded_pool.clone(),
            wide_root_limit,
        )
        .await
        .unwrap();
        assert_eq!(wide_view.frontier(), CommitSeq(3));
        let answer = wide_view.vertex(&cx, VId(1)).await.unwrap().unwrap();
        assert_eq!(answer.props, [(PROPERTY, CanonicalScalar::Int(11).into())]);
        drop(answer);
        drop(wide_view);
        assert_eq!(bounded_pool.used(), 0);

        let overflowing_policy = BufferedReadLimits {
            buffer: BufferLimits {
                max_ghost_entries: usize::MAX,
                ..limits().buffer
            },
            ..limits()
        };
        assert!(matches!(
            Database::open_buffered_read_view_with_vfs(
                &commit,
                vfs.clone(),
                &path,
                keys(),
                bounded_pool.clone(),
                overflowing_policy,
            )
            .await,
            Err(BufferedOpenError::Read(BufferedReadError::SizeOverflow))
        ));
        assert_eq!(bounded_pool.used(), 0);

        let empty_pool = MemoryPool::new(0, 0).unwrap();
        assert!(matches!(
            Database::open_buffered_read_view_with_vfs(
                &commit,
                vfs.clone(),
                &path,
                keys(),
                empty_pool.clone(),
                limits(),
            )
            .await,
            Err(BufferedOpenError::Memory(_))
        ));
        assert_eq!(empty_pool.used(), 0);

        let pool = pool();
        let mut view = Database::open_buffered_read_view_with_vfs(
            &commit,
            vfs,
            &path,
            keys(),
            pool.clone(),
            limits(),
        )
        .await
        .unwrap();
        assert!(matches!(
            view.adjacency(&cx, VId(1), None, 0).await,
            Err(BufferedReadError::Limit {
                resource: "buffered adjacency identities",
                ..
            })
        ));
        let before = pool.used();
        assert!(matches!(
            view.vertex_at(&cx, VId(1), CommitSeq(4)).await,
            Err(BufferedReadError::BeyondPublication {
                requested: CommitSeq(4),
                publication: CommitSeq(3),
            })
        ));
        assert_eq!(pool.used(), before);
        let occupied = pool.reserve(&cx, pool.available()).unwrap();
        assert!(view.vertex(&cx, VId(1)).await.is_err());
        drop(occupied);
        assert!(view.vertex(&cx, VId(1)).await.unwrap().is_some());
        drop(view);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn buffered_catalog_charges_root_selection_and_keeps_historical_names() {
    use fgdb_delta_types::catalog::{CatalogSymbol, SymbolCatalog};

    let ((), report) = run_async_under_lab(0x6275_ca70, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let vfs = MemVfs::new().unwrap();
        let path = vfs.database_dir();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
            .await
            .unwrap();
        let mut names = SymbolCatalog::default();
        names
            .bind_all([("score", CatalogSymbol::Property(PROPERTY))])
            .unwrap();
        db.register_symbols(&commit, &names).await.unwrap();
        let frontier = db.write(&commit, vertex_batch(1, 7)).await.unwrap();
        let pool = pool();
        let reservation = pool.reserve(&commit, pool.available() - 1).unwrap();
        assert!(matches!(
            Database::open_buffered_symbol_catalog_with_vfs(
                &commit,
                vfs.clone(),
                &path,
                keys(),
                &pool,
                limits(),
            )
            .await,
            Err(BufferedOpenError::Memory(_))
        ));
        drop(reservation);
        let mut narrow = limits();
        narrow.max_root_bytes = 1;
        assert!(matches!(
            Database::open_buffered_symbol_catalog_with_vfs(
                &commit,
                vfs.clone(),
                &path,
                keys(),
                &pool,
                narrow,
            )
            .await,
            Err(BufferedOpenError::Read(_))
        ));
        assert_eq!(pool.used(), 0);
        let metadata_only = BufferedReadLimits {
            max_source_bytes: 0,
            max_work: 0,
            ..limits()
        };
        let catalog = Database::open_buffered_symbol_catalog_with_vfs(
            &commit,
            vfs.clone(),
            &path,
            keys(),
            &pool,
            metadata_only,
        )
        .await
        .unwrap();
        assert_eq!(catalog.frontier(), frontier);
        assert_eq!(catalog.symbol_catalog_at(frontier).unwrap(), names);
        let origin = db.symbol_catalog_at(CommitSeq::ORIGIN).unwrap();
        assert!(origin.bindings().next().is_none());
        assert_eq!(
            catalog.symbol_catalog_at(CommitSeq::ORIGIN).unwrap(),
            origin
        );
        assert_eq!(pool.used(), 0);
        let publication = Database::open_buffered_publication_with_vfs(
            &commit,
            vfs,
            &path,
            keys(),
            pool.clone(),
            limits(),
        )
        .await
        .unwrap();
        let later = db.write(&commit, vertex_batch(2, 99)).await.unwrap();
        assert!(later > frontier);
        let pinned = publication.symbol_catalog(&commit).await.unwrap();
        assert_eq!(pinned.frontier(), frontier);
        assert_eq!(pinned.symbol_catalog_at(frontier).unwrap(), names);
        let mut view = publication.into_read_view(&commit).await.unwrap();
        assert_eq!(view.frontier(), pinned.frontier());
        assert!(
            view.vertex(&contexts.query(), VId(1))
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            view.vertex(&contexts.query(), VId(2))
                .await
                .unwrap()
                .is_none()
        );
        drop(view);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn a_lagging_checkpoint_requires_explicit_recovery_before_buffered_open() {
    let ((), report) = run_async_under_lab(0x6275_6603, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let vfs = MemVfs::new().unwrap();
        let path = vfs.database_dir();
        let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
            .await
            .unwrap();
        db.write(&commit, vertex_batch(1, 7)).await.unwrap();
        assert!(matches!(
            db.write_with_publication_failure(
                &commit,
                vertex_batch(2, 9),
                DerivedPublicationStage::PublishPartitionRoot,
            )
            .await,
            Err(WriteError::CommittedNeedsRecovery { .. })
        ));
        drop(db);
        let pool = pool();
        assert!(matches!(
            Database::open_buffered_symbol_catalog_with_vfs(
                &commit,
                vfs.clone(),
                &path,
                keys(),
                &pool,
                limits(),
            )
            .await,
            Err(BufferedOpenError::RecoveryRequired)
        ));
        assert!(matches!(
            Database::open_buffered_read_view_with_vfs(
                &commit,
                vfs.clone(),
                &path,
                keys(),
                pool.clone(),
                limits(),
            )
            .await,
            Err(BufferedOpenError::RecoveryRequired)
        ));
        assert_eq!(pool.used(), 0);

        // Recovery is an explicit writable operation, never an implicit
        // full-generation allocation hidden behind a buffered read request.
        let recovered = Database::open_with_vfs(&commit, vfs.clone(), &path, keys())
            .await
            .unwrap();
        drop(recovered);
        let mut view = Database::open_buffered_read_view_with_vfs(
            &commit,
            vfs,
            &path,
            keys(),
            pool.clone(),
            limits(),
        )
        .await
        .unwrap();
        assert_eq!(view.frontier(), CommitSeq(2));
        let vertex = view.vertex(&cx, VId(2)).await.unwrap().unwrap();
        assert_eq!(vertex.props, [(PROPERTY, CanonicalScalar::Int(9).into())]);
        drop(vertex);
        drop(view);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn buffered_gql_uses_native_predicates_projection_and_windows_at_every_historical_cut() {
    let ((), report) = run_async_under_lab(0x6275_6604, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, reference) = history(&commit).await;
        let path = vfs.database_dir();
        let pool = pool();
        let mut view = Database::open_buffered_read_view_with_vfs(
            &commit,
            vfs,
            &path,
            keys(),
            pool.clone(),
            limits(),
        )
        .await
        .unwrap();
        let statements = [
            "MATCH (n:L) WHERE n.p >= 2 RETURN n, n.p",
            "MATCH (n:L) WHERE n.p > 0 AND (n.p = 2 OR n.p = 11) RETURN DISTINCT n, n.p SKIP 1 LIMIT 2",
            "MATCH (n) RETURN ALL n, n.missing, n.p, n.p AS again",
            "MATCH (n) RETURN n, n.p SKIP 2 LIMIT 1",
        ];
        for text in statements {
            let prepared = query(text);
            for cut in 0..=3 {
                let as_of = CommitSeq(cut);
                let expected = reference
                    .execute_graph_pattern_governed_at(&cx, &prepared, as_of, query_policy())
                    .unwrap()
                    .value;
                let mut cursor = view
                    .stream_graph_values_governed_at(&cx, &prepared, as_of, query_policy())
                    .unwrap();
                assert_eq!(cursor.snapshot_seq(), as_of);
                assert_eq!(cursor.row_stats().snapshot_records, 0);
                let mut actual = Vec::new();
                while let Some(row) = cursor.next().await {
                    actual.push(row.unwrap().as_ref().clone());
                }
                assert_eq!(actual, expected, "{text} at {cut}");
                assert_eq!(cursor.row_stats().result_rows, actual.len() as u64);
                assert_eq!(cursor.state(), VertexScanState::Exhausted);
                assert!(cursor.next().await.is_none());
            }
        }

        // An explicit oracle catches changes shared by both physical paths.
        let prepared = query("MATCH (n) RETURN n, n.p");
        let mut cursor = view
            .stream_graph_values_governed(&cx, &prepared, query_policy())
            .unwrap();
        for (vid, value) in [(1, 11), (2, 2), (4, 4)] {
            let row = cursor.next().await.unwrap().unwrap();
            assert_eq!(
                row.values(),
                [
                    GraphValue::Vertex(VId(vid)),
                    GraphValue::Scalar(CanonicalScalar::Int(value))
                ]
            );
        }
        assert!(cursor.next().await.is_none());
        assert_eq!(
            cursor.row_stats().snapshot_records,
            4,
            "retired identity is counted"
        );
        drop(cursor);
        drop(view);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn buffered_gql_refuses_unavailable_profiles_and_future_cuts_before_payload_reads() {
    let ((), report) = run_async_under_lab(0x6275_6605, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, _) = history(&commit).await;
        let path = vfs.database_dir();
        let pool = pool();
        let mut view = Database::open_buffered_read_view_with_vfs(
            &commit,
            vfs,
            &path,
            keys(),
            pool.clone(),
            limits(),
        )
        .await
        .unwrap();
        let before = pool.used();
        for text in [
            "MATCH (n) RETURN n.p",
            "MATCH (n) RETURN n, n.p ORDER BY n.p",
            "MATCH (n)-[:R]->(m) RETURN n, m",
            "MATCH (n) WHERE EXISTS { MATCH (n)-[:R]->(m) } RETURN n, n.p",
        ] {
            let prepared = query(text);
            assert!(
                matches!(
                    view.stream_graph_values_governed(&cx, &prepared, query_policy()),
                    Err(GqlQueryError::Source(VertexScanError::Plan(_)))
                ),
                "{text}"
            );
            assert_eq!(pool.used(), before);
            assert_eq!(view.buffer_stats().misses, 0);
        }
        let empty = query("MATCH (n) RETURN n, n.p LIMIT 0");
        assert!(matches!(
            view.stream_graph_values_governed_at(&cx, &empty, CommitSeq(4), query_policy()),
            Err(GqlQueryError::Source(VertexScanError::Source(
                BufferedReadError::BeyondPublication { .. }
            )))
        ));
        let mut cursor = view
            .stream_graph_values_governed(&cx, &empty, query_policy())
            .unwrap();
        assert!(cursor.next().await.is_none());
        assert_eq!(cursor.row_stats().snapshot_records, 0);
        assert_eq!(cursor.state(), VertexScanState::Exhausted);
        drop(cursor);
        assert_eq!(view.buffer_stats().misses, 0);
        assert_eq!(pool.used(), before);
        drop(view);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn buffered_gql_budgets_fuse_and_returned_rows_keep_their_own_memory() {
    let ((), report) = run_async_under_lab(0x6275_6606, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, _) = history(&commit).await;
        let path = vfs.database_dir();
        let pool = pool();
        let mut view = Database::open_buffered_read_view_with_vfs(
            &commit,
            vfs,
            &path,
            keys(),
            pool.clone(),
            limits(),
        )
        .await
        .unwrap();
        let prepared = query("MATCH (n) RETURN n, n.p");

        let mut zero = query_policy();
        zero.rows = fgdb_gql::GqlExecutionBudget::new(0, 100);
        let mut cursor = view
            .stream_graph_values_governed(&cx, &prepared, zero)
            .unwrap();
        assert!(matches!(
            cursor.next().await,
            Some(Err(GqlQueryError::Rows(_)))
        ));
        assert_eq!(cursor.state(), VertexScanState::Failed);
        assert!(cursor.next().await.is_none());
        drop(cursor);
        assert_eq!(
            view.buffer_stats().misses,
            0,
            "record allowance precedes decoding"
        );

        let mut cursor = view
            .stream_graph_values_governed(&cx, &prepared, query_policy())
            .unwrap();
        let occupied = pool.reserve(&cx, pool.available()).unwrap();
        assert!(matches!(
            cursor.next().await,
            Some(Err(GqlQueryError::Source(VertexScanError::Source(
                BufferedReadError::Memory(_)
                    | BufferedReadError::Buffer(fgdb_strata::tiered::buffer::BufferError::Memory(
                        _
                    ))
            ))))
        ));
        drop(occupied);
        assert_eq!(cursor.state(), VertexScanState::Failed);
        assert!(cursor.next().await.is_none());
        drop(cursor);

        let mut one = query_policy();
        one.rows = fgdb_gql::GqlExecutionBudget::new(100, 1);
        let mut cursor = view
            .stream_graph_values_governed(&cx, &prepared, one)
            .unwrap();
        let retained = cursor.next().await.unwrap().unwrap();
        assert!(matches!(
            cursor.next().await,
            Some(Err(GqlQueryError::Rows(_)))
        ));
        assert_eq!(cursor.row_stats().result_rows, 1);
        assert!(cursor.next().await.is_none());
        drop(cursor);
        drop(view);
        assert!(pool.used() > 0, "a delivered row still owns payload memory");
        assert_eq!(
            retained.values(),
            [
                GraphValue::Vertex(VId(1)),
                GraphValue::Scalar(CanonicalScalar::Int(11))
            ]
        );
        drop(retained);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn buffered_gql_reports_arithmetic_failure_after_its_delivered_prefix() {
    let ((), report) = run_async_under_lab(0x6275_6607, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, _) = history(&commit).await;
        let path = vfs.database_dir();
        let pool = pool();
        let mut view = Database::open_buffered_read_view_with_vfs(
            &commit,
            vfs,
            &path,
            keys(),
            pool.clone(),
            limits(),
        )
        .await
        .unwrap();
        let prepared = query("MATCH (n) WHERE 10 / (n.p - 2) > 0 RETURN n, n.p");
        let mut cursor = view
            .stream_graph_values_governed(&cx, &prepared, query_policy())
            .unwrap();
        let prefix = cursor.next().await.unwrap().unwrap();
        assert_eq!(prefix.values()[0], GraphValue::Vertex(VId(1)));
        assert!(matches!(
            cursor.next().await,
            Some(Err(GqlQueryError::Data(_)))
        ));
        assert_eq!(cursor.state(), VertexScanState::Failed);
        assert_eq!(cursor.row_stats().result_rows, 1);
        assert!(cursor.next().await.is_none());
        drop(prefix);
        drop(cursor);
        drop(view);
        assert_eq!(pool.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn buffered_views_release_opening_metadata_for_shared_pool_history_reads() {
    let ((), report) = run_async_under_lab(0x6275_6608, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, reference) = history(&commit).await;
        let path = vfs.database_dir();
        let writer = Database::open_with_vfs(&commit, vfs.clone(), &path, keys())
            .await
            .unwrap();
        // Refunding vanished root-decode slack must not erase either of the
        // simultaneous incoming/birth-refault object workspaces. One fits in
        // this pool, but both do not; the complete history must still refuse.
        let insufficient = MemoryPool::new(2 * 1024 * 1024, 0).unwrap();
        let refusal = Database::open_buffered_read_view_with_vfs(
            &commit,
            vfs.clone(),
            &path,
            keys(),
            insufficient.clone(),
            limits(),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            refusal,
            BufferedOpenError::Read(BufferedReadError::Memory(
                fgdb::MemoryError::ResourceExhausted { requested, available, limit }
            )) if requested > available && limit == insufficient.limit()
        ));
        assert_eq!(insufficient.used(), 0);
        let parent = MemoryPool::new(3 * 1024 * 1024, 0).unwrap();
        let cold_pool = parent.child(parent.limit(), 0).unwrap();
        let trusted_pool = parent.child(parent.limit(), 0).unwrap();
        let opening_bytes = limits().metadata_bytes().unwrap();
        let mut cold = Database::open_buffered_read_view_with_vfs(
            &commit,
            vfs,
            &path,
            keys(),
            cold_pool.clone(),
            limits(),
        )
        .await
        .unwrap();
        let mut trusted = writer
            .buffered_read_view(&cx, trusted_pool.clone(), limits())
            .await
            .unwrap();
        drop(writer);
        assert!(cold_pool.used() < opening_bytes);
        assert!(trusted_pool.used() < opening_bytes);
        assert_eq!(parent.used(), cold_pool.used() + trusted_pool.used());

        // Both sources keep their original root-byte admission ceiling. Its
        // temporary decode allowance now leaves room for property-bearing
        // reads, whose result and object workspaces coexist in this same pool.
        for view in [&mut cold, &mut trusted] {
            for seq in 0..=3 {
                let cut = CommitSeq(seq);
                for vid in [1, 3, 4, 999] {
                    let expected = reference.vertex_at(VId(vid), cut).unwrap();
                    let actual = view.vertex_at(&cx, VId(vid), cut).await.unwrap();
                    assert_eq!(
                        actual.as_deref(),
                        expected.as_ref(),
                        "vertex {vid} at {seq}"
                    );
                }
                for eid in [101, 102, 104, 105, 999] {
                    let expected = reference.edge_at(EId(eid), cut).unwrap();
                    let actual = view.edge_at(&cx, EId(eid), cut).await.unwrap();
                    assert_eq!(
                        actual.as_ref().map(|row| (&row.entry, &row.props)),
                        expected.as_ref().map(|row| (&row.entry, &row.props)),
                        "edge {eid} at {seq}"
                    );
                }
                for incoming in [false, true] {
                    let mut expected: Vec<_> = reference
                        .edges_at(cut)
                        .unwrap()
                        .into_iter()
                        .map(|row| row.entry)
                        .filter(|row| (if incoming { row.dst } else { row.src }) == VId(1))
                        .collect();
                    expected.sort_unstable_by_key(|row| (row.src, row.relation, row.dst, row.eid));
                    let actual = view
                        .adjacency_at(&cx, VId(1), None, incoming, cut, 32)
                        .await
                        .unwrap();
                    assert_eq!(actual.as_ref(), &expected);
                }
            }
        }
        assert_eq!(parent.used(), cold_pool.used() + trusted_pool.used());
        let retained = cold
            .edge_at(&cx, EId(101), CommitSeq(1))
            .await
            .unwrap()
            .unwrap();
        drop(cold);
        drop(trusted);
        assert_eq!(trusted_pool.used(), 0);
        assert_eq!(parent.used(), cold_pool.used());
        assert!(parent.used() > 0, "the returned edge keeps its own charge");
        assert_eq!(retained.props, [(PROPERTY, CanonicalScalar::Int(7).into())]);
        drop(retained);
        assert_eq!(cold_pool.used(), 0);
        assert_eq!(parent.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn buffered_metadata_keeps_peak_admission_and_refunds_every_interrupted_open() {
    use fgdb_types::context::SimulationCheckpointProbe;
    use std::sync::Arc;

    let ((), report) = run_async_under_lab(0x6275_6609, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let cx = contexts.query();
        let (vfs, _) = history(&commit).await;
        let path = vfs.database_dir();
        let writer = Database::open_with_vfs(&commit, vfs.clone(), &path, keys())
            .await
            .unwrap();
        let opening_bytes = limits().metadata_bytes().unwrap();
        for trusted in [false, true] {
            let parent = MemoryPool::new(opening_bytes - 1, 0).unwrap();
            let child = parent.child(3 * 1024 * 1024, 0).unwrap();
            let failure = if trusted {
                writer
                    .buffered_read_view(&cx, child.clone(), limits())
                    .await
            } else {
                Database::open_buffered_read_view_with_vfs(
                    &commit,
                    vfs.clone(),
                    &path,
                    keys(),
                    child.clone(),
                    limits(),
                )
                .await
            }
            .unwrap_err();
            assert!(matches!(
                failure,
                BufferedOpenError::Memory(fgdb::MemoryError::ResourceExhausted {
                    requested, available, limit,
                })
                | BufferedOpenError::Read(BufferedReadError::Memory(
                    fgdb::MemoryError::ResourceExhausted { requested, available, limit }
                )) if requested == opening_bytes
                    && available == opening_bytes - 1
                    && limit == opening_bytes - 1
            ));
            assert_eq!(child.used(), 0);
            assert_eq!(parent.used(), 0);
        }

        let parent = MemoryPool::new(3 * 1024 * 1024, 0).unwrap();
        let child = parent.child(parent.limit(), 0).unwrap();
        let trace = Arc::new(SimulationCheckpointProbe::new(None));
        let complete = writer
            .buffered_read_view(
                &cx.with_checkpoint_probe(Arc::clone(&trace)),
                child.clone(),
                limits(),
            )
            .await
            .unwrap();
        let checkpoints = trace.calls();
        assert!(checkpoints > 3);
        drop(complete);
        assert_eq!(child.used(), 0);
        assert_eq!(parent.used(), 0);
        // Includes directory construction and the final checkpoint after the
        // transient root/descriptor allowance has already been refunded.
        for stop in 1..=checkpoints {
            let probe = Arc::new(SimulationCheckpointProbe::new(Some(stop)));
            let controlled = cx.with_checkpoint_probe(Arc::clone(&probe));
            assert!(
                writer
                    .buffered_read_view(&controlled, child.clone(), limits())
                    .await
                    .is_err(),
                "checkpoint {stop}"
            );
            assert_eq!(probe.calls(), stop);
            assert_eq!(child.used(), 0, "checkpoint {stop}");
            assert_eq!(parent.used(), 0, "checkpoint {stop}");
        }
        let retry = writer
            .buffered_read_view(&cx, child.clone(), limits())
            .await
            .unwrap();
        drop(retry);
        assert_eq!(child.used(), 0);
        assert_eq!(parent.used(), 0);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
