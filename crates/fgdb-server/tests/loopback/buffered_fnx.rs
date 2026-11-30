//! Native analytics over the configured cold-only FGP backend, including
//! sealed topology, prepared historical cuts and signed delivery limits.
use super::*;

#[test]
fn cold_only_fnx_keeps_induced_topology_history_and_stream_ownership() {
    run(async |cx| {
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        let (path, mut database) = create_buffered_database(cx, "buffered-fnx").await;
        let mut seed = fgdb::WriteBatch::new(RelationId(1));
        for (id, label, age) in [
            (1, 1, 1),
            (2, 1, 2),
            (3, 1, 3),
            (4, 1, 4),
            (8, 1, 8),
            (9, 2, 99),
        ] {
            seed.create_vertex(
                VId(id),
                vec![LabelId(label)],
                vec![
                    (PropertyKeyId(2), CanonicalScalar::Int(age)),
                    (
                        PropertyKeyId(1),
                        CanonicalScalar::ucs_basic_text("private").unwrap(),
                    ),
                ],
            );
        }
        // The hidden company closes a four-cycle. Masking after the kernel
        // would incorrectly raise the visible path's core numbers to two.
        for (id, from, to) in [(1, 1, 2), (2, 2, 3), (3, 3, 9), (4, 9, 1), (5, 1, 1)] {
            seed.add_edge(
                EId(id),
                VId(from),
                VId(to),
                vec![(
                    PropertyKeyId(2),
                    CanonicalScalar::ucs_basic_text("not a weight").unwrap(),
                )],
            );
        }
        assert_eq!(
            database.write(&contexts.commit(), seed).await.unwrap(),
            CommitSeq(2)
        );
        let mut denied = fgdb::WriteBatch::new(RelationId(2));
        denied.add_edge(EId(7), VId(2), VId(4), vec![]);
        assert_eq!(
            database.write(&contexts.commit(), denied).await.unwrap(),
            CommitSeq(3)
        );
        let sealed = SealedLimits {
            max_rows: 32,
            max_incidences: 128,
            max_image_bytes: 65_536,
            max_property_bytes: 4096,
        };
        database
            .seal_relation(
                &contexts.commit(),
                &contexts.query(),
                RelationId(1),
                CommitSeq(0),
                sealed,
                RootReadLimits::default(),
            )
            .await
            .unwrap();
        let mut suffix = fgdb::WriteBatch::new(RelationId(1));
        suffix.add_edge(EId(6), VId(3), VId(1), vec![]);
        assert_eq!(
            database.write(&contexts.commit(), suffix).await.unwrap(),
            CommitSeq(4)
        );
        drop(database);

        let mut buffered = buffered_config();
        buffered.native_run_limits = Some(sealed);
        // The serving owner has no resident Database fallback. Five FnX rows
        // cross the two-row wire window and multiple private spill runs.
        let (addr, shutdown, mut task, directory) =
            start_buffered_at(cx, &path, true, buffered, true, 2).await;
        let mut scope = reader_grant();
        let mut reader = Client::connect(cx, addr, token(&scope)).await.unwrap();
        reader.select(cx, "social").await.unwrap();
        let call = "CALL fnx.core_number({relations:['KNOWS'],direction:'undirected',\
                    parallel:'collapse',self_loops:'drop',weight:'age'})";
        let statement = format!(
            "{call} YIELD vertex AS node,core \
             RETURN node.age AS age,core,node.name AS hidden ORDER BY age"
        );
        let expected = |core: i64| {
            [(1, core), (2, core), (3, core), (4, 0), (8, 0)]
                .map(|(age, core)| vec![WireValue::Int(age), WireValue::Int(core), WireValue::Null])
                .to_vec()
        };
        let current = reader
            .execute(cx, ExecuteMode::ReadOrdered, &statement, vec![])
            .await
            .unwrap();
        assert_eq!(current.columns, ["age", "core", "hidden"]);
        assert_eq!(current.rows, expected(2));
        assert_eq!(current.outcome, Outcome::Rows { seq: 4 });

        let historical = format!(
            "{call} YIELD vertex AS node,core \
             MATCH (node) FOR SYSTEM_TIME AS OF SEQ $cut \
             RETURN node.age AS age,core,node.name AS hidden ORDER BY age"
        );
        let args = |cut| vec![("cut".into(), WireValue::Count(cut))];
        let history = reader.prepare_read(cx, &historical, args(3)).await.unwrap();
        for cut in [3, 4, 3] {
            let mut rows = Vec::new();
            let outcome = reader
                .execute_prepared_streaming(
                    cx,
                    PreparedReadMode::OrderedStream,
                    history,
                    args(cut),
                    |columns| {
                        assert_eq!(columns, ["age", "core", "hidden"]);
                        Ok(())
                    },
                    |row| {
                        rows.push(row);
                        Ok(())
                    },
                )
                .await
                .unwrap();
            assert_eq!(rows, expected(if cut == 3 { 1 } else { 2 }));
            assert_eq!(outcome, Outcome::Rows { seq: cut });
        }
        reader.release_prepared(cx, history).await.unwrap();

        // Intermediate algorithm rows do not spend the signed wire allowance.
        scope.limits.max_rows = 2;
        let mut limited = Client::connect(cx, addr, token(&scope)).await.unwrap();
        limited.select(cx, "social").await.unwrap();
        let aggregate =
            format!("{call} YIELD core RETURN core AS shell,COUNT(*) AS members ORDER BY shell");
        let grouped = limited
            .execute(cx, ExecuteMode::ReadOrdered, &aggregate, vec![])
            .await
            .unwrap();
        assert_eq!(
            grouped.rows,
            [
                vec![WireValue::Int(0), WireValue::Count(2)],
                vec![WireValue::Int(2), WireValue::Count(3)],
            ]
        );
        let mut delivered = Vec::new();
        let error = limited
            .execute_streaming(
                cx,
                ExecuteMode::ReadOrdered,
                &statement,
                vec![],
                |_| Ok(()),
                |row| {
                    delivered.push(row);
                    Ok(())
                },
            )
            .await
            .unwrap_err();
        assert_eq!(server_code(error), ErrorCode::Budget);
        assert_eq!(delivered, expected(2)[..2]);
        limited.ping(cx, 0x666e_7803).await.unwrap();
        super::super::ordered_stream::empty_scratch(&directory).await;

        // Cancelling a prepared stream releases both private files and the
        // sole cold-reader slot, so the same prepared handle can run again.
        let page = format!("{statement} LIMIT $take");
        let take = |rows| vec![("take".into(), WireValue::Count(rows))];
        let prepared = limited.prepare_read(cx, &page, take(5)).await.unwrap();
        let mut callbacks = 0;
        let error = limited
            .execute_prepared_streaming(
                cx,
                PreparedReadMode::OrderedStream,
                prepared,
                take(5),
                |_| Ok(()),
                |row| {
                    callbacks += 1;
                    assert_eq!(row, expected(2)[0]);
                    Err(ClientError::Protocol("cancel cold analytics"))
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ClientError::Protocol("cancel cold analytics")
        ));
        assert_eq!(callbacks, 1);
        limited.ping(cx, 0x666e_7804).await.unwrap();
        super::super::ordered_stream::empty_scratch(&directory).await;
        let mut rebound = Vec::new();
        assert_eq!(
            limited
                .execute_prepared_streaming(
                    cx,
                    PreparedReadMode::OrderedStream,
                    prepared,
                    take(2),
                    |_| Ok(()),
                    |row| {
                        rebound.push(row);
                        Ok(())
                    },
                )
                .await
                .unwrap(),
            Outcome::Rows { seq: 4 }
        );
        assert_eq!(rebound, expected(2)[..2]);
        limited.release_prepared(cx, prepared).await.unwrap();
        limited.close(cx).await.unwrap();
        reader.close(cx).await.unwrap();
        shutdown.trigger();
        task.join(cx).await.unwrap();
        super::super::ordered_stream::empty_scratch(&directory).await;
    });
}
