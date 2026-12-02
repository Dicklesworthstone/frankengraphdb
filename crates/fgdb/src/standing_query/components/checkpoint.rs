//! Direct component checkpoint binding and private, cumulative catch-up.
//!
//! Checkpoints retain topology, not merely representative labels. Restoration
//! rebuilds the existing weak/strong kernel from those authenticated bytes and
//! verifies the saved membership before reading the committed suffix. It avoids
//! a base Strata scan; it is not an O(delta) total-work claim.

use super::*;
use crate::{DeltaReplayError, DerivedCheckpointError};
use fgdb_delta_types::zset::components::checkpoint::{
    self as codec, ComponentCheckpointError, ComponentCheckpointKind,
};

impl ComponentRelation {
    fn checkpoint_definition(
        self,
    ) -> Result<(Option<RelationId>, ComponentCheckpointKind), StandingQueryError> {
        match self {
            Self::Weak(relation) => Ok((Some(relation), ComponentCheckpointKind::Weak)),
            Self::Strong(relation) => Ok((Some(relation), ComponentCheckpointKind::Strong)),
            Self::WeakAll => Ok((None, ComponentCheckpointKind::Weak)),
            Self::StrongAll => Ok((None, ComponentCheckpointKind::Strong)),
            Self::WeakRows(_) | Self::StrongRows(_) => Err(StandingQueryError::Unsupported),
        }
    }
}

impl State {
    fn encode_checkpoint(
        &self,
        cx: &QueryCx,
        max_bytes: usize,
    ) -> Result<(CommitSeq, Vec<u8>), DerivedCheckpointError> {
        let (relation, kind) = self
            .relation
            .checkpoint_definition()
            .map_err(DerivedCheckpointError::Standing)?;
        let Input::Graph(input) = &self.input else {
            return Err(DerivedCheckpointError::Standing(
                StandingQueryError::Unsupported,
            ));
        };
        if input.frontier() != self.frontier {
            return Err(DerivedCheckpointError::Standing(
                StandingQueryError::Maintenance(StandingQueryFailure::InvalidDelta),
            ));
        }
        cx.checkpoint()
            .map_err(DerivedCheckpointError::Interrupted)?;
        cx.with_restriction(|| {
            let mut checkpoint = || {
                cx.checkpoint()
                    .map_err(|_| StandingQueryFailure::Interrupted)
            };
            let mut meter = Meter {
                policy: self.policy,
                stats: StandingQueryStats::default(),
                checkpoint: &mut checkpoint,
            };
            let bytes = codec::encode(input, relation, kind, &self.rows, max_bytes, &mut |event| {
                meter.charge(event)
            })
            .map_err(|error| match error {
                ComponentCheckpointError::Control(error) => DerivedCheckpointError::Standing(
                    StandingQueryError::Delivery(zset_error(error)),
                ),
                ComponentCheckpointError::Malformed(_) => DerivedCheckpointError::Standing(
                    StandingQueryError::Maintenance(StandingQueryFailure::InvalidDelta),
                ),
                ComponentCheckpointError::ByteLimit { required, limit } => {
                    DerivedCheckpointError::Extent(
                        fgdb_strata::store::ecs_extent::ExtentError::PlaintextTooLarge {
                            limit: limit as u64,
                            observed: required as u64,
                        },
                    )
                }
                ComponentCheckpointError::SizeOverflow => DerivedCheckpointError::Extent(
                    fgdb_strata::store::ecs_extent::ExtentError::PlaintextTooLarge {
                        limit: max_bytes as u64,
                        observed: u64::MAX,
                    },
                ),
                ComponentCheckpointError::AllocationFailed { requested } => {
                    DerivedCheckpointError::Io(std::io::Error::other(format!(
                        "allocator refused {requested} component checkpoint bytes"
                    )))
                }
            })?;
            Ok((self.frontier, bytes))
        })
    }

    fn decode_checkpoint(
        cx: &QueryCx,
        bytes: &[u8],
        watermark: CommitSeq,
        definition: ComponentRelation,
        policy: GqlQueryPolicy,
        boundary: &fgdb_delta_types::LocalDeltaBatchIndex,
    ) -> Result<Option<Self>, StandingQueryError> {
        let (relation, kind) = definition.checkpoint_definition()?;
        cx.checkpoint().map_err(StandingQueryError::Interrupted)?;
        cx.with_restriction(|| {
            let mut checkpoint = || {
                cx.checkpoint()
                    .map_err(|_| StandingQueryFailure::Interrupted)
            };
            let mut meter = Meter {
                policy,
                stats: StandingQueryStats::default(),
                checkpoint: &mut checkpoint,
            };
            let decoded = match codec::decode(
                bytes,
                crate::GRAPH,
                crate::BRANCH,
                relation,
                kind,
                LIMBS,
                &mut |event| meter.charge(event),
            ) {
                Ok(decoded) => decoded,
                Err(ComponentCheckpointError::Control(error)) => {
                    return Err(StandingQueryError::Maintenance(zset_error(error)));
                }
                Err(_) => return Ok(None),
            };
            let codec::DecodedComponents {
                mut input,
                vertices,
                edges,
                membership,
            } = decoded;
            if input.frontier() != watermark || boundary.frontier() != watermark {
                return Ok(None);
            }
            // Even an unchanged-head restore verifies the exact stored marker
            // AND template digest, not only the outer sequence/chain hash.
            match input.prepare_next(boundary, LIMBS, &mut |event| meter.charge(event)) {
                Ok(None) => {}
                Ok(Some(_)) => return Ok(None),
                Err(error) => match input_error(error) {
                    StandingQueryFailure::InvalidDelta => return Ok(None),
                    error => return Err(StandingQueryError::Maintenance(error)),
                },
            }
            result_bound(membership.len(), policy).map_err(StandingQueryError::Maintenance)?;
            let mut components = definition.empty_kernel();
            let rows = match components.apply(&vertices, &edges, None, &mut meter) {
                Ok(rows) => rows,
                Err(StandingQueryFailure::InvalidDelta) => return Ok(None),
                Err(error) => return Err(StandingQueryError::Maintenance(error)),
            };
            if rows.len() != membership.len() {
                return Ok(None);
            }
            for (actual, recorded) in rows.iter().zip(membership.iter()) {
                meter
                    .charge(ZSetEvent::Work)
                    .map_err(StandingQueryError::Maintenance)?;
                if actual != recorded {
                    return Ok(None);
                }
            }
            let relational = rows::State::from_membership(&rows, &mut meter)
                .map_err(StandingQueryError::Maintenance)?;
            (meter.checkpoint)().map_err(StandingQueryError::Maintenance)?;
            Ok(Some(Self {
                input: Input::Graph(input),
                components,
                rows,
                relational,
                relation: definition,
                policy,
                frontier: watermark,
                stats: meter.stats,
                failure: None,
            }))
        })
    }

    fn charge_checkpoint_pull(&mut self, cx: &QueryCx) -> Result<(), StandingQueryError> {
        let mut checkpoint = || {
            cx.checkpoint()
                .map_err(|_| StandingQueryFailure::Interrupted)
        };
        let mut meter = Meter {
            policy: self.policy,
            stats: self.stats,
            checkpoint: &mut checkpoint,
        };
        meter
            .charge(ZSetEvent::Work)
            .map_err(StandingQueryError::Maintenance)?;
        self.stats = meter.stats;
        Ok(())
    }

    fn apply_checkpoint_successor(
        &mut self,
        commit: &CommitCx,
        query: &QueryCx,
        batch: &LogicalDeltaBatch,
        topology: Option<&CommittedSchemaCompatibility<'_>>,
    ) -> Result<bool, StandingQueryError> {
        query
            .checkpoint()
            .map_err(StandingQueryError::Interrupted)?;
        query.with_restriction(|| {
            let mut checkpoint = || {
                query
                    .checkpoint()
                    .map_err(|_| StandingQueryFailure::Interrupted)
            };
            let mut meter = Meter {
                policy: self.policy,
                stats: self.stats,
                checkpoint: &mut checkpoint,
            };
            let result = self.maintain(commit, batch, topology, &mut meter);
            // A strict schema refusal may trigger an authenticated retry. Its
            // input/kernel guards roll back; its resource debits do not.
            self.stats = meter.stats;
            match result {
                Ok(()) => {
                    self.frontier = batch.commit_seq();
                    Ok(true)
                }
                Err(StandingQueryFailure::InvalidDelta) => Ok(false),
                Err(error) => Err(StandingQueryError::Maintenance(error)),
            }
        })
    }

    fn verify_checkpoint_boundary(
        &mut self,
        cx: &QueryCx,
        boundary: &fgdb_delta_types::LocalDeltaBatchIndex,
    ) -> Result<bool, StandingQueryError> {
        cx.checkpoint().map_err(StandingQueryError::Interrupted)?;
        let Input::Graph(input) = &mut self.input else {
            return Ok(false);
        };
        if self.frontier != input.frontier() || self.frontier != boundary.frontier() {
            return Ok(false);
        }
        cx.with_restriction(|| {
            let mut checkpoint = || {
                cx.checkpoint()
                    .map_err(|_| StandingQueryFailure::Interrupted)
            };
            let mut meter = Meter {
                policy: self.policy,
                stats: self.stats,
                checkpoint: &mut checkpoint,
            };
            let result = match input.prepare_next(boundary, LIMBS, &mut |event| meter.charge(event))
            {
                Ok(None) => Ok(true),
                Ok(Some(_)) => Ok(false),
                Err(error) => match input_error(error) {
                    StandingQueryFailure::InvalidDelta => Ok(false),
                    error => Err(StandingQueryError::Maintenance(error)),
                },
            };
            self.stats = meter.stats;
            result
        })
    }
}

impl<V: Vfs + Clone> Database<V> {
    pub(crate) fn export_standing_components_checkpoint(
        &self,
        cx: &QueryCx,
        handle: &StandingQueryHandle,
        max_bytes: usize,
    ) -> Result<(CommitSeq, Vec<u8>), DerivedCheckpointError> {
        let StandingQuery::Components(state) = self
            .admitted_standing_query(cx, handle)
            .map_err(DerivedCheckpointError::Standing)?
        else {
            return Err(DerivedCheckpointError::Standing(
                StandingQueryError::Unsupported,
            ));
        };
        state.encode_checkpoint(cx, max_bytes)
    }

    pub(crate) async fn catch_up_or_none_standing_components(
        &mut self,
        commit: &CommitCx,
        query: &QueryCx,
        bytes: &[u8],
        watermark: CommitSeq,
        selection: (Option<RelationId>, bool),
        policy: GqlQueryPolicy,
    ) -> Result<Option<(State, u64)>, DerivedCheckpointError> {
        let (relation, strong) = selection;
        query
            .checkpoint()
            .map_err(DerivedCheckpointError::Interrupted)?;
        let target = self.frontier().map_err(DerivedCheckpointError::Read)?;
        let mut cursor = self.delta_replay(watermark, target)?;
        let boundary = crate::empty_delta_window_at(commit, &self.coordinator, watermark)
            .map_err(DeltaReplayError::from)?;
        let definition = ComponentRelation::direct(relation, strong);
        let Some(mut state) =
            State::decode_checkpoint(query, bytes, watermark, definition, policy, &boundary)
                .map_err(DerivedCheckpointError::Standing)?
        else {
            return Ok(None);
        };
        while !cursor.is_exhausted() {
            state
                .charge_checkpoint_pull(query)
                .map_err(DerivedCheckpointError::Standing)?;
            let batch = self.next_delta_replay(commit, &mut cursor).await?.ok_or(
                DeltaReplayError::Gap {
                    expected: CommitSeq(state.frontier.0 + 1),
                },
            )?;
            let topology = self.snapshot.schema.topology_compatibility(commit, &batch);
            if !state
                .apply_checkpoint_successor(commit, query, &batch, topology.as_ref())
                .map_err(DerivedCheckpointError::Standing)?
            {
                if self.snapshot.schema.has_topology_lineage() {
                    return Ok(None);
                }
                self.authenticate_checkpoint_topology(commit, query, policy, &mut state.stats)
                    .await?;
                let topology = self.snapshot.schema.topology_compatibility(commit, &batch);
                if !state
                    .apply_checkpoint_successor(commit, query, &batch, topology.as_ref())
                    .map_err(DerivedCheckpointError::Standing)?
                {
                    return Ok(None);
                }
            }
        }
        let boundary = crate::empty_delta_window_at(commit, &self.coordinator, target)
            .map_err(DeltaReplayError::from)?;
        if !state
            .verify_checkpoint_boundary(query, &boundary)
            .map_err(DerivedCheckpointError::Standing)?
        {
            return Ok(None);
        }
        // A new registration has a baseline, not a consumer-visible delta
        // corresponding only to whichever replay tick happened to be last.
        state.relational.reset_delta();
        Ok(Some((state, target.0 - watermark.0)))
    }

    pub(crate) fn install_restored_standing_components(
        &mut self,
        cx: &QueryCx,
        state: State,
    ) -> Result<StandingQueryHandle, StandingQueryError> {
        self.store_standing_components(cx, state)
    }
}

#[cfg(test)]
mod catalog_tests {
    use super::*;
    use crate::{DatabaseKeys, MemVfs, WriteBatch};
    use asupersync::lab::run_async_under_lab;
    use fgdb_delta_types::catalog::{CatalogSymbol, SymbolCatalog};
    use fgdb_delta_types::{LabelId, PropertyKeyId};
    use fgdb_types::context::SimulationCheckpointProbe;
    use fgdb_types::{DatabaseSecurityNamespaceId, EId, PurposeContexts};
    use std::sync::Arc;

    const RELATION: RelationId = RelationId(1);

    fn keys() -> DatabaseKeys {
        DatabaseKeys::new(
            [0xc1; 32],
            DatabaseSecurityNamespaceId([0xc2; 32]),
            [0xc3; 32],
        )
    }

    fn policy(work: u64, scratch: u64) -> GqlQueryPolicy {
        GqlQueryPolicy::new(0, 100, work, scratch)
    }

    fn seed() -> WriteBatch {
        let mut batch = WriteBatch::new(RELATION);
        for vertex in 1..=3 {
            batch.create_vertex(VId(vertex), vec![], vec![]);
        }
        batch.add_edge(EId(1), VId(1), VId(2), vec![]);
        batch
    }

    #[test]
    fn private_catalog_audit_is_cumulative_cancel_safe_and_leaves_snapshot_history_untouched() {
        #[derive(Clone, Copy)]
        enum Refusal {
            Work,
            Scratch,
            Cancel(usize),
        }

        let ((), report) = run_async_under_lab(0x6363_6421, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let commit = contexts.commit();
            let query = contexts.query();
            let vfs = MemVfs::new().unwrap();
            let mut db =
                Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                    .await
                    .unwrap();
            db.write(&commit, seed()).await.unwrap();
            let mut names = SymbolCatalog::default();
            names
                .bind("Node", CatalogSymbol::Label(LabelId(1)))
                .unwrap();
            db.register_symbols(&commit, &names).await.unwrap();
            let mut edge = WriteBatch::new(RELATION);
            edge.add_edge(EId(2), VId(2), VId(3), vec![]);
            db.write(&commit, edge).await.unwrap();
            let mut floors = SymbolCatalog::default();
            floors.reserve_through(CatalogSymbol::Property(PropertyKeyId(99)));
            db.register_symbols(&commit, &floors).await.unwrap();
            drop(db);

            let initial = StandingQueryStats {
                work_units: 7,
                scratch_entries: 11,
                ..StandingQueryStats::default()
            };
            let mut db = Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                .await
                .unwrap();
            assert!(!db.snapshot.schema.has_topology_lineage());
            let snapshot = Arc::clone(&db.snapshot);
            let window = db.delta_index().unwrap().clone();
            let probe = Arc::new(SimulationCheckpointProbe::new(None));
            let observed = query.with_checkpoint_probe(Arc::clone(&probe));
            let mut used = initial;
            db.authenticate_checkpoint_topology(
                &commit,
                &observed,
                policy(1_000_000, 1_000_000),
                &mut used,
            )
            .await
            .unwrap();
            assert!(used.work_units > initial.work_units);
            assert!(used.scratch_entries > initial.scratch_entries);
            assert!(used.delta_rows > 0);
            assert!(db.snapshot.schema.has_topology_lineage());
            assert!(db.snapshot.schema.at(CommitSeq::ORIGIN).is_err());
            assert!(Arc::ptr_eq(&snapshot, &db.snapshot));
            assert_eq!(db.delta_index().unwrap(), &window);
            assert!(db.standing_queries.is_empty());
            let calls = probe.calls();
            assert!(calls > 2);
            drop(snapshot);
            drop(db);

            let mut refusals = vec![Refusal::Work, Refusal::Scratch];
            refusals.extend((1..=calls).map(Refusal::Cancel));
            for refusal in refusals {
                let mut db =
                    Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                        .await
                        .unwrap();
                let snapshot = Arc::clone(&db.snapshot);
                let window = db.delta_index().unwrap().clone();
                let limit = match refusal {
                    Refusal::Work => policy(used.work_units - 1, used.scratch_entries),
                    Refusal::Scratch => policy(used.work_units, used.scratch_entries - 1),
                    Refusal::Cancel(_) => policy(used.work_units, used.scratch_entries),
                };
                let stop = match refusal {
                    Refusal::Cancel(stop) => Some(stop),
                    _ => None,
                };
                let interrupted =
                    query.with_checkpoint_probe(Arc::new(SimulationCheckpointProbe::new(stop)));
                let mut stats = initial;
                let error = db
                    .authenticate_checkpoint_topology(&commit, &interrupted, limit, &mut stats)
                    .await
                    .unwrap_err();
                match refusal {
                    Refusal::Work => assert!(matches!(
                        error,
                        DerivedCheckpointError::Standing(StandingQueryError::Maintenance(
                            StandingQueryFailure::WorkBudget
                        ))
                    )),
                    Refusal::Scratch => assert!(matches!(
                        error,
                        DerivedCheckpointError::Standing(StandingQueryError::Maintenance(
                            StandingQueryFailure::ScratchBudget
                        ))
                    )),
                    Refusal::Cancel(_) => assert!(matches!(
                        error,
                        DerivedCheckpointError::Interrupted(_)
                            | DerivedCheckpointError::Standing(StandingQueryError::Maintenance(
                                StandingQueryFailure::Interrupted
                            ))
                    )),
                }
                assert!(stats.work_units >= initial.work_units);
                assert!(stats.scratch_entries >= initial.scratch_entries);
                assert!(!db.snapshot.schema.has_topology_lineage());
                assert!(db.snapshot.schema.at(CommitSeq::ORIGIN).is_err());
                assert!(Arc::ptr_eq(&snapshot, &db.snapshot));
                assert_eq!(db.delta_index().unwrap(), &window);
                assert!(db.standing_queries.is_empty());
            }

            let mut db = Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                .await
                .unwrap();
            let mut exact = initial;
            db.authenticate_checkpoint_topology(
                &commit,
                &query,
                policy(used.work_units, used.scratch_entries),
                &mut exact,
            )
            .await
            .unwrap();
            assert_eq!(exact, used);
            // Evidence is monotonic on this opened lineage: a later request
            // does not repeat the audit or replace its historical catalog.
            db.authenticate_checkpoint_topology(&commit, &query, policy(0, 0), &mut exact)
                .await
                .unwrap();
            assert_eq!(exact, used);
            assert!(db.snapshot.schema.at(CommitSeq::ORIGIN).is_err());
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn root_only_unchanged_and_same_epoch_checkpoint_tails_do_not_audit_origin() {
        let ((), report) = run_async_under_lab(0x6363_6422, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let commit = contexts.commit();
            let query = contexts.query();
            let vfs = MemVfs::new().unwrap();
            let mut db =
                Database::create_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                    .await
                    .unwrap();
            let mut names = SymbolCatalog::default();
            names
                .bind("Node", CatalogSymbol::Label(LabelId(1)))
                .unwrap();
            db.register_symbols(&commit, &names).await.unwrap();
            let watermark = db.write(&commit, seed()).await.unwrap();
            let handle = db
                .register_standing_components(
                    &query,
                    RELATION,
                    GqlQueryPolicy::new(100, 100, 1_000_000, 1_000_000),
                )
                .unwrap();
            db.save_standing_components_checkpoint(&commit, &query, &handle, "strict")
                .await
                .unwrap();
            drop(db);

            for replayed in 0..=1 {
                let mut db =
                    Database::open_with_vfs(&commit, vfs.clone(), vfs.database_dir(), keys())
                        .await
                        .unwrap();
                let window = db.delta_index().unwrap().clone();
                assert!(!db.snapshot.schema.has_topology_lineage());
                let (_, outcome) = db
                    .load_or_rebuild_standing_components_checkpoint(
                        &commit,
                        &query,
                        "strict",
                        RELATION,
                        policy(1_000_000, 1_000_000),
                    )
                    .await
                    .unwrap();
                assert!(matches!(
                    outcome,
                    crate::DerivedCheckpointOutcome::CatchUp {
                        watermark_seq,
                        commits_replayed,
                        ..
                    } if watermark_seq == watermark && commits_replayed == replayed
                ));
                assert!(!db.snapshot.schema.has_topology_lineage());
                assert_eq!(db.delta_index().unwrap(), &window);
                if replayed == 0 {
                    let mut edge = WriteBatch::new(RELATION);
                    edge.add_edge(EId(2), VId(2), VId(3), vec![]);
                    db.write(&commit, edge).await.unwrap();
                }
            }
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }
}
