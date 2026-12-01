use super::*;
use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId};
use fgdb_types::{CanonicalScalar, EId, VId};
use fgdb_warden::Scope;

#[test]
fn served_shortest_paths_mask_before_search_and_replay_exact_signed_distances() {
    let ((), report) = run_async_under_lab(0x79a0_5501, |root| async move {
        let (mut server, token, _) = served(&root, "subscription-shortest-paths").await;
        let configuration = Arc::get_mut(server.databases.get_mut("test").unwrap()).unwrap();
        configuration
            .symbols
            .bind(fgdb_gql::GraphSymbolKind::Relation, "R", 1)
            .unwrap();
        let db = &server.databases["test"];
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let mut seed = fgdb::WriteBatch::new(RelationId(1));
        for id in [1, 2, 3, 5] {
            seed.create_vertex(VId(id), vec![LabelId(1)], vec![]);
        }
        seed.create_vertex(VId(4), vec![LabelId(2)], vec![]);
        for (id, source, target) in [
            (1, 1, 2),
            (2, 2, 3),
            (3, 3, 5),
            (4, 1, 2),
            (5, 3, 2),
            (6, 1, 4),
            (7, 4, 5),
        ] {
            seed.add_edge(EId(id), VId(source), VId(target), vec![]);
        }
        db.db
            .write(&root)
            .await
            .unwrap()
            .write(&contexts.commit(), seed)
            .await
            .unwrap();
        let mut hidden_relation = fgdb::WriteBatch::new(RelationId(2));
        hidden_relation.add_edge(EId(8), VId(1), VId(3), vec![]);
        db.db
            .write(&root)
            .await
            .unwrap()
            .write(&contexts.commit(), hidden_relation)
            .await
            .unwrap();
        let scoped = token
            .attenuate(Restriction::Labels(Scope::only([LabelId(1)])))
            .unwrap()
            .attenuate(Restriction::Relations(Scope::only([RelationId(1)])))
            .unwrap()
            .attenuate(Restriction::Properties(Scope::only([])))
            .unwrap();
        let text = "SUBSCRIBE TO CALL fnx.single_source_shortest_path_length(\
            source => 1, cutoff => 3, relation => 'R', parallel => 'collapse') \
            YIELD distance AS hops,vertex AS node RETURN node,hops";
        let mut subscription = success(subscribe(&root, db, &scoped, &request(text)).await);
        assert_eq!(subscription.columns, ["node", "hops"]);
        let baseline = success(poll(&root, db, &scoped, &mut subscription).await).unwrap();
        let row = |vertex, distance| vec![WireValue::Vertex(vertex), WireValue::Int(distance)];
        assert_eq!(
            baseline.entries,
            vec![
                (1, row(1, 0)),
                (1, row(2, 1)),
                (1, row(3, 2)),
                (1, row(5, 3)),
            ]
        );
        assert!(baseline.batch.is_snapshot());
        // The hidden bridge would shorten 1->5 to two hops, and a hidden
        // relation would shorten 1->3 to one. Neither can enter path search.
        let reserved = db.subscriptions.load(Ordering::Acquire);
        refused(
            subscribe(
                &root,
                db,
                &scoped,
                &request(&text.replace("source => 1", "source => 4")),
            )
            .await,
            ErrorCode::Execution,
        );
        assert_eq!(db.subscriptions.load(Ordering::Acquire), reserved);

        for tick in 0..3 {
            let mut change = fgdb::WriteBatch::new(RelationId(1));
            match tick {
                0 => {
                    change.delete_edge(EId(4));
                }
                1 => {
                    change.delete_edge(EId(1));
                }
                _ => {
                    change.add_edge(EId(10), VId(1), VId(3), vec![]);
                }
            }
            db.db
                .write(&root)
                .await
                .unwrap()
                .write(&contexts.commit(), change)
                .await
                .unwrap();
        }
        let repeat = success(poll(&root, db, &scoped, &mut subscription).await).unwrap();
        assert!(Arc::ptr_eq(&baseline.batch, &repeat.batch));
        assert_eq!(baseline.entries, repeat.entries);
        subscription
            .consumer
            .acknowledge(baseline.batch.receipt())
            .unwrap();
        let mut previous = baseline.batch.frontier();
        for expected in [
            vec![],
            vec![(-1, row(2, 1)), (-1, row(3, 2)), (-1, row(5, 3))],
            vec![(1, row(2, 2)), (1, row(3, 1)), (1, row(5, 2))],
        ] {
            let frame = success(poll(&root, db, &scoped, &mut subscription).await).unwrap();
            assert!(!frame.batch.is_snapshot());
            assert_eq!(frame.batch.from(), Some(previous));
            assert_eq!(
                frame.batch.frontier(),
                previous.checked_successor().unwrap()
            );
            assert_eq!(frame.entries, expected);
            previous = frame.batch.frontier();
            subscription
                .consumer
                .acknowledge(frame.batch.receipt())
                .unwrap();
        }
        assert!(success(poll(&root, db, &scoped, &mut subscription).await).is_none());
        let mut hidden = fgdb::WriteBatch::new(RelationId(1));
        hidden.set_vertex_property(VId(4), PropertyKeyId(2), Some(CanonicalScalar::Int(7)));
        db.db
            .write(&root)
            .await
            .unwrap()
            .write(&contexts.commit(), hidden)
            .await
            .unwrap();
        assert!(
            success(poll(&root, db, &scoped, &mut subscription).await).is_none(),
            "hidden-only commits do not advance the visible distance frontier"
        );
        let mut lose_source = fgdb::WriteBatch::new(RelationId(1));
        lose_source.set_vertex_label(VId(1), LabelId(1), false);
        db.db
            .write(&root)
            .await
            .unwrap()
            .write(&contexts.commit(), lose_source)
            .await
            .unwrap();
        refused(
            poll(&root, db, &scoped, &mut subscription).await,
            ErrorCode::Execution,
        );
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
