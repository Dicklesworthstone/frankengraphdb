use super::*;
use crate::{DatabaseKeys, WriteBatch};
use asupersync::lab::run_async_under_lab;
use fgdb_types::{DatabaseSecurityNamespaceId, EId, PurposeContexts};

fn policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(100_000, 100_000, 10_000_000, 10_000_000)
}
fn build(snapshot: &crate::Snapshot) -> State {
    let mut checkpoint = || Ok(());
    let mut meter = Meter {
        policy: policy(),
        stats: StandingQueryStats::default(),
        checkpoint: &mut checkpoint,
    };
    State::from_snapshot(snapshot, ComponentRelation::Weak(RelationId(1)), &mut meter).unwrap()
}
fn unchanged(actual: &State, before: &State) {
    assert_eq!(actual.input, before.input);
    assert_eq!(actual.components, before.components);
    assert_eq!(actual.rows, before.rows);
    assert_eq!(actual.relational, before.relational);
    assert_eq!(actual.frontier, before.frontier);
    assert_eq!(actual.stats, before.stats);
    assert_eq!(actual.policy, before.policy);
    assert_eq!(actual.failure, before.failure);
}

#[test]
fn every_composed_refusal_and_exact_budget_preserves_atomic_publication() {
    let ((), report) = run_async_under_lab(0x6363_6410, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let keys = DatabaseKeys::new(
            [0xb1; 32],
            DatabaseSecurityNamespaceId([0xb2; 32]),
            [0xb3; 32],
        );
        let mut db = Database::open_memory(&commit, keys).await.unwrap();
        let mut seed = WriteBatch::new(RelationId(1));
        for v in 0..5 {
            seed.create_vertex(VId(v), vec![], vec![]);
        }
        for (eid, a, b) in [(1, 0, 1), (2, 1, 2), (3, 3, 4)] {
            seed.add_edge(EId(eid), VId(a), VId(b), vec![]);
        }
        db.write(&commit, seed).await.unwrap();
        let baseline = Arc::clone(&db.snapshot);
        let before = build(&baseline);
        let mut change = WriteBatch::new(RelationId(1));
        change.delete_vertex(VId(0));
        change.create_vertex(VId(6), vec![], vec![]);
        change.add_edge(EId(4), VId(2), VId(3), vec![]);
        db.write(&commit, change).await.unwrap();
        let batch = db.delta_since(baseline.frontier).unwrap().next().unwrap();
        let expected = build(&db.snapshot);
        let mut success = build(&baseline);
        let mut calls = 0;
        let stats = {
            let mut checkpoint = || {
                calls += 1;
                Ok(())
            };
            let mut meter = Meter {
                policy: policy(),
                stats: StandingQueryStats::default(),
                checkpoint: &mut checkpoint,
            };
            success.maintain(&commit, batch, None, &mut meter).unwrap();
            meter.stats
        };
        assert_eq!(success.rows, expected.rows);
        assert_eq!(success.components, expected.components);
        assert_eq!(success.input, expected.input);
        assert!(calls > 0 && stats.work_units > 0 && stats.scratch_entries > 0);
        for stop in 1..=calls {
            let mut state = build(&baseline);
            let mut seen = 0;
            {
                let mut checkpoint = || {
                    seen += 1;
                    if seen == stop {
                        Err(StandingQueryFailure::Interrupted)
                    } else {
                        Ok(())
                    }
                };
                let mut meter = Meter {
                    policy: policy(),
                    stats: StandingQueryStats::default(),
                    checkpoint: &mut checkpoint,
                };
                assert_eq!(
                    state.maintain(&commit, batch, None, &mut meter),
                    Err(StandingQueryFailure::Interrupted)
                );
            }
            assert_eq!(seen, stop);
            unchanged(&state, &before);
        }
        for (work, scratch, rows, refusal) in [
            (stats.work_units, stats.scratch_entries, 5, None),
            (
                stats.work_units - 1,
                stats.scratch_entries,
                5,
                Some(StandingQueryFailure::WorkBudget),
            ),
            (
                stats.work_units,
                stats.scratch_entries - 1,
                5,
                Some(StandingQueryFailure::ScratchBudget),
            ),
            (
                stats.work_units,
                stats.scratch_entries,
                4,
                Some(StandingQueryFailure::ResultBudget),
            ),
        ] {
            let mut state = build(&baseline);
            let mut checkpoint = || Ok(());
            let mut meter = Meter {
                policy: GqlQueryPolicy::new(100_000, rows, work, scratch),
                stats: StandingQueryStats::default(),
                checkpoint: &mut checkpoint,
            };
            let result = state.maintain(&commit, batch, None, &mut meter);
            if let Some(reason) = refusal {
                assert_eq!(result, Err(reason));
                unchanged(&state, &before);
            } else {
                result.unwrap();
                assert_eq!(state.rows, expected.rows);
                assert_eq!(state.components, expected.components);
            }
        }
        // Shared bootstrap admits the COMBINED physical source size. A budget
        // sufficient for edges alone must not hide vertex history or isolates.
        let physical = db.snapshot.blocks.iter().map(|b| b.len()).sum::<usize>()
            + db.snapshot.patches.iter().map(|p| p.len()).sum::<usize>();
        assert!(physical > 0);
        for records in [physical as u64, physical as u64 - 1] {
            let mut checkpoint = || Ok(());
            let mut meter = Meter {
                policy: GqlQueryPolicy::new(records, 5, 10_000_000, 10_000_000),
                stats: StandingQueryStats::default(),
                checkpoint: &mut checkpoint,
            };
            let result = State::from_snapshot(
                &db.snapshot,
                ComponentRelation::Weak(RelationId(1)),
                &mut meter,
            );
            if records == physical as u64 {
                assert_eq!(result.unwrap().rows, expected.rows);
            } else {
                assert!(matches!(result, Err(StandingQueryFailure::SnapshotBudget)));
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn catalog_topology_admission_binds_the_exact_batch_and_retains_atomic_refusals() {
    use fgdb_delta_types::catalog::{CatalogSymbol, SymbolCatalog};

    let ((), report) = run_async_under_lab(0x6363_6411, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let commit = contexts.commit();
        let mut db = Database::open_memory(
            &commit,
            DatabaseKeys::new(
                [0xb1; 32],
                DatabaseSecurityNamespaceId([0xb2; 32]),
                [0xb3; 32],
            ),
        )
        .await
        .unwrap();
        let mut seed = WriteBatch::new(RelationId(1));
        seed.create_vertex(VId(1), vec![], vec![]);
        seed.create_vertex(VId(2), vec![], vec![]);
        seed.create_vertex(VId(u128::MAX), vec![], vec![]);
        seed.add_edge(EId(1), VId(1), VId(2), vec![]);
        db.write(&commit, seed).await.unwrap();
        let baseline = Arc::clone(&db.snapshot);
        let before = build(&baseline);
        let mut catalog = SymbolCatalog::default();
        catalog
            .bind(
                "later",
                CatalogSymbol::Property(fgdb_delta_types::PropertyKeyId(9)),
            )
            .unwrap();
        let at = db.register_symbols(&commit, &catalog).await.unwrap();
        let batch = db.delta_index().unwrap().get(at).unwrap();
        let proof = db
            .snapshot
            .schema
            .topology_compatibility(&commit, batch)
            .unwrap();

        // Strict detached readers have no publisher proof. Even an identical
        // independently owned body cannot borrow the proof for this batch.
        let copied = batch.clone();
        for (candidate_batch, proof) in [(batch, None), (&copied, Some(&proof))] {
            let mut state = build(&baseline);
            let mut checkpoint = || Ok(());
            let mut meter = Meter {
                policy: policy(),
                stats: StandingQueryStats::default(),
                checkpoint: &mut checkpoint,
            };
            assert_eq!(
                state.maintain(&commit, candidate_batch, proof, &mut meter),
                Err(StandingQueryFailure::InvalidDelta)
            );
            unchanged(&state, &before);
        }

        for corruption in 0..5 {
            let mut coordinates = batch.coordinate_entries().to_vec();
            let coordinate = &mut coordinates[0];
            match corruption {
                0 => coordinate.schema_transition = None,
                1 => {
                    let oid = fgdb_types::ObjectId([0xa7; 32]);
                    coordinate.schema_transition = Some(oid);
                    let DeltaRow::Schema { transition_oid, .. } = &mut coordinate.rows[0] else {
                        unreachable!("one committed schema row");
                    };
                    *transition_oid = oid;
                }
                2 => {
                    let DeltaRow::Schema { after_epoch, .. } = &mut coordinate.rows[0] else {
                        unreachable!("one committed schema row");
                    };
                    after_epoch.0 += 1;
                }
                3 => coordinate.rows.push(coordinate.rows[0].clone()),
                _ => coordinate.rows.clear(),
            }
            let forged = LogicalDeltaBatch::from_parts_for_test(
                coordinates,
                *batch.source_template_digest(),
                batch.commit_marker_identity(),
                at,
                at,
            );
            let forged_proof = db.snapshot.schema.topology_compatibility(&commit, &forged);
            let mut state = build(&baseline);
            let mut checkpoint = || Ok(());
            let mut meter = Meter {
                policy: policy(),
                stats: StandingQueryStats::default(),
                checkpoint: &mut checkpoint,
            };
            assert_eq!(
                state.maintain(&commit, &forged, forged_proof.as_ref(), &mut meter),
                Err(StandingQueryFailure::InvalidDelta),
                "corruption {corruption}"
            );
            unchanged(&state, &before);
        }

        let mut accepted = build(&baseline);
        let mut calls = 0;
        let stats = {
            let mut checkpoint = || {
                calls += 1;
                Ok(())
            };
            let mut meter = Meter {
                policy: policy(),
                stats: StandingQueryStats::default(),
                checkpoint: &mut checkpoint,
            };
            accepted
                .maintain(&commit, batch, Some(&proof), &mut meter)
                .unwrap();
            meter.stats
        };
        assert_eq!(accepted.rows, before.rows);
        assert_eq!(accepted.components, before.components);
        assert!(accepted.relational.delta().unwrap().is_empty());
        let Input::Graph(input) = &accepted.input else {
            panic!("direct input");
        };
        assert_eq!(input.frontier(), at);
        assert!(calls > 0 && stats.work_units > 0 && stats.scratch_entries > 0);
        assert_eq!(stats.affected_vertices, 0);

        for stop in 1..=calls {
            let mut state = build(&baseline);
            let mut seen = 0;
            {
                let mut checkpoint = || {
                    seen += 1;
                    if seen == stop {
                        Err(StandingQueryFailure::Interrupted)
                    } else {
                        Ok(())
                    }
                };
                let mut meter = Meter {
                    policy: policy(),
                    stats: StandingQueryStats::default(),
                    checkpoint: &mut checkpoint,
                };
                assert_eq!(
                    state.maintain(&commit, batch, Some(&proof), &mut meter),
                    Err(StandingQueryFailure::Interrupted)
                );
            }
            assert_eq!(seen, stop);
            unchanged(&state, &before);
        }
        for (work, scratch, refusal) in [
            (stats.work_units, stats.scratch_entries, None),
            (
                stats.work_units - 1,
                stats.scratch_entries,
                Some(StandingQueryFailure::WorkBudget),
            ),
            (
                stats.work_units,
                stats.scratch_entries - 1,
                Some(StandingQueryFailure::ScratchBudget),
            ),
        ] {
            let mut state = build(&baseline);
            let mut checkpoint = || Ok(());
            let mut meter = Meter {
                policy: GqlQueryPolicy::new(100_000, 3, work, scratch),
                stats: StandingQueryStats::default(),
                checkpoint: &mut checkpoint,
            };
            assert_eq!(
                state.maintain(&commit, batch, Some(&proof), &mut meter),
                refusal.map_or(Ok(()), Err)
            );
            if refusal.is_some() {
                unchanged(&state, &before);
            } else {
                assert_eq!(state.input, accepted.input);
                assert_eq!(state.rows, accepted.rows);
                assert_eq!(state.relational.delta(), accepted.relational.delta());
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
