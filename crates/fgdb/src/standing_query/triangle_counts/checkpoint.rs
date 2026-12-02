//! Direct native counter checkpoints with private, cumulatively admitted replay.
//!
//! Saved lifetimes/topology reconstruct the existing triangle kernel and counter
//! sink. Every integer counter is compared before either is installed. The
//! Chronicle marker and template anchors are checked at both boundaries; only
//! complete authenticated suffix batches advance this private candidate.

use super::*;
use crate::{DeltaReplayError, DerivedCheckpointError};
use fgdb_delta_types::zset::triangles::counts_checkpoint::{
    self as codec, TriangleCountsCheckpointError,
};

impl State {
    fn checkpoint_input(&self) -> Result<&CommittedEdgeInput, StandingQueryError> {
        if self.selected.is_some() {
            return Err(StandingQueryError::Unsupported);
        }
        let Input::Committed(input) = &self.input else {
            return Err(StandingQueryError::Unsupported);
        };
        if input.frontier() != self.frontier {
            return Err(StandingQueryError::Maintenance(
                StandingQueryFailure::InvalidDelta,
            ));
        }
        Ok(input)
    }

    fn encode_checkpoint(
        &self,
        cx: &QueryCx,
        max_bytes: usize,
    ) -> Result<(CommitSeq, Vec<u8>), DerivedCheckpointError> {
        let input = self
            .checkpoint_input()
            .map_err(DerivedCheckpointError::Standing)?;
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
            let bytes = codec::encode(
                input,
                self.relation,
                self.output() == Output::Clustering,
                &self.counts.vertices,
                max_bytes,
                &mut |event| meter.charge(event),
            )
            .map_err(|error| match error {
                TriangleCountsCheckpointError::Control(error) => DerivedCheckpointError::Standing(
                    StandingQueryError::Delivery(zset_error(error)),
                ),
                TriangleCountsCheckpointError::Malformed(_) => DerivedCheckpointError::Standing(
                    StandingQueryError::Maintenance(StandingQueryFailure::InvalidDelta),
                ),
                TriangleCountsCheckpointError::ByteLimit { required, limit } => {
                    DerivedCheckpointError::Extent(
                        fgdb_strata::store::ecs_extent::ExtentError::PlaintextTooLarge {
                            limit: u64::try_from(limit).unwrap_or(u64::MAX),
                            observed: u64::try_from(required).unwrap_or(u64::MAX),
                        },
                    )
                }
                TriangleCountsCheckpointError::SizeOverflow => DerivedCheckpointError::Extent(
                    fgdb_strata::store::ecs_extent::ExtentError::PlaintextTooLarge {
                        limit: u64::try_from(max_bytes).unwrap_or(u64::MAX),
                        observed: u64::MAX,
                    },
                ),
                TriangleCountsCheckpointError::AllocationFailed { requested } => {
                    DerivedCheckpointError::Io(std::io::Error::other(format!(
                        "allocator refused {requested} vertex-triangle checkpoint bytes"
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
        definition: (Option<RelationId>, bool),
        policy: GqlQueryPolicy,
        boundary: &fgdb_delta_types::LocalDeltaBatchIndex,
    ) -> Result<Option<Self>, StandingQueryError> {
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
            let (relation, clustering) = definition;
            let decoded = match codec::decode(
                bytes,
                crate::GRAPH,
                crate::BRANCH,
                relation,
                clustering,
                LIMBS,
                &mut |event| meter.charge(event),
            ) {
                Ok(decoded) => decoded,
                Err(TriangleCountsCheckpointError::Control(error)) => {
                    return Err(StandingQueryError::Maintenance(zset_error(error)));
                }
                Err(_) => return Ok(None),
            };
            let codec::DecodedTriangleCounts {
                mut input,
                vertices,
                edges,
                counts,
            } = decoded;
            if input.frontier() != watermark || boundary.frontier() != watermark {
                return Ok(None);
            }
            // The authenticated outer watermark does not replace either of
            // the exact committed input anchors, including at an unchanged head.
            match input.prepare_next(boundary, LIMBS, &mut |event| meter.charge(event)) {
                Ok(None) => {}
                Ok(Some(_)) => return Ok(None),
                Err(error) => match components::input_error(error) {
                    StandingQueryFailure::InvalidDelta => return Ok(None),
                    error => return Err(StandingQueryError::Maintenance(error)),
                },
            }
            components::result_bound(counts.len(), policy)
                .map_err(StandingQueryError::Maintenance)?;
            let output = if clustering {
                Output::Clustering
            } else {
                Output::Triangles
            };
            let mut state =
                match Self::from_topology(input, &vertices, &edges, relation, output, &mut meter) {
                    Ok(state) => state,
                    Err(StandingQueryFailure::InvalidDelta) => return Ok(None),
                    Err(error) => return Err(StandingQueryError::Maintenance(error)),
                };
            if state.counts.vertices.len() != counts.len() {
                return Ok(None);
            }
            for (actual, recorded) in state.counts.vertices.iter().zip(counts.iter()) {
                meter
                    .charge(ZSetEvent::Work)
                    .map_err(StandingQueryError::Maintenance)?;
                if actual != recorded {
                    return Ok(None);
                }
            }
            (meter.checkpoint)().map_err(StandingQueryError::Maintenance)?;
            state.stats = meter.stats;
            Ok(Some(state))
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
                // Missing evidence retains strict admission. Cached data
                // errors rebuild; authority/control failures remain errors.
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
        let Input::Committed(input) = &mut self.input else {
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
                Err(error) => match components::input_error(error) {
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
    pub(crate) fn export_standing_triangle_counts_checkpoint(
        &self,
        cx: &QueryCx,
        handle: &StandingQueryHandle,
        max_bytes: usize,
    ) -> Result<(CommitSeq, Vec<u8>), DerivedCheckpointError> {
        let query = self
            .admitted_standing_query(cx, handle)
            .map_err(DerivedCheckpointError::Standing)?;
        // Protected circuits have a separate visible clock and input. A
        // complete owner-level topology checkpoint grants them no authority.
        if self.containing_capability_scope(handle.index).is_some() {
            return Err(DerivedCheckpointError::Standing(
                StandingQueryError::Unsupported,
            ));
        }
        let StandingQuery::TriangleCounts(state) = query else {
            return Err(DerivedCheckpointError::Standing(
                StandingQueryError::Unsupported,
            ));
        };
        state.encode_checkpoint(cx, max_bytes)
    }

    pub(crate) async fn catch_up_or_none_standing_triangle_counts(
        &mut self,
        commit: &CommitCx,
        query: &QueryCx,
        bytes: &[u8],
        watermark: CommitSeq,
        definition: (Option<RelationId>, bool),
        policy: GqlQueryPolicy,
    ) -> Result<Option<(State, u64)>, DerivedCheckpointError> {
        query
            .checkpoint()
            .map_err(DerivedCheckpointError::Interrupted)?;
        let target = self.frontier().map_err(DerivedCheckpointError::Read)?;
        let mut cursor = self.delta_replay(watermark, target)?;
        let boundary = crate::empty_delta_window_at(commit, &self.coordinator, watermark)
            .map_err(DeltaReplayError::from)?;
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
                    expected: state.frontier.checked_successor().map_err(|_| {
                        DerivedCheckpointError::Standing(StandingQueryError::Maintenance(
                            StandingQueryFailure::Arithmetic,
                        ))
                    })?,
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
        Ok(Some((state, target.0 - watermark.0)))
    }

    pub(crate) fn install_restored_standing_triangle_counts(
        &mut self,
        cx: &QueryCx,
        mut state: State,
    ) -> Result<StandingQueryHandle, StandingQueryError> {
        cx.checkpoint().map_err(StandingQueryError::Interrupted)?;
        if self.active_registration_scope.is_some() {
            return Err(StandingQueryError::Unsupported);
        }
        let _ = state.checkpoint_input()?;
        if self.frontier().map_err(StandingQueryError::Read)? != state.frontier {
            return Err(StandingQueryError::Maintenance(
                StandingQueryFailure::InvalidDelta,
            ));
        }
        // A new registration exposes one accepted baseline. Replayed ticks
        // are not previously promised delivery history for this new handle.
        state.counts.last_delta = None;
        self.store_standing_triangle_counts(cx, state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DatabaseKeys, WriteBatch};
    use asupersync::lab::run_async_under_lab;
    use fgdb_types::{DatabaseSecurityNamespaceId, EId, PurposeContexts};

    const R: RelationId = RelationId(1);
    const NS: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([0xc6; 32]);

    fn keys() -> DatabaseKeys {
        DatabaseKeys::new([0xc5; 32], NS, [0xc7; 32])
    }

    fn policy() -> GqlQueryPolicy {
        GqlQueryPolicy::new(1000, 1000, 10_000_000, 10_000_000)
    }

    fn no_scan() -> GqlQueryPolicy {
        GqlQueryPolicy::new(0, 1000, 10_000_000, 10_000_000)
    }

    fn seed() -> WriteBatch {
        let mut batch = WriteBatch::new(R);
        for vertex in [1, 2, 3, 9] {
            batch.create_vertex(VId(vertex), vec![], vec![]);
        }
        for (eid, source, target) in [(1, 1, 2), (2, 2, 1), (3, 2, 3), (4, 3, 1)] {
            batch.add_edge(EId(eid), VId(source), VId(target), vec![]);
        }
        batch
    }

    #[test]
    fn valid_outer_cut_cannot_substitute_false_integer_counters_or_either_inner_anchor() {
        let ((), report) = run_async_under_lab(0x7472_7901, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let commit = contexts.commit();
            let query = contexts.query();
            for clustering in [false, true] {
                let mut db = Database::open_memory(&commit, keys()).await.unwrap();
                let watermark = db.write(&commit, seed()).await.unwrap();
                let original = if clustering {
                    db.register_standing_clustering_coefficients(&query, R, policy())
                } else {
                    db.register_standing_triangle_counts(&query, R, policy())
                }
                .unwrap();
                let (saved_at, payload) = db
                    .export_standing_triangle_counts_checkpoint(&query, &original, usize::MAX)
                    .unwrap();
                assert_eq!(saved_at, watermark);
                assert_eq!(&payload[..6], b"FGVC\x01\x00");
                assert_eq!(payload[48], 1);
                let rows = payload.len() - 4 * 48;
                assert_eq!(
                    u64::from_le_bytes(payload[rows + 16..rows + 24].try_into().unwrap()),
                    1
                );
                for with_suffix in [false, true] {
                    if with_suffix {
                        let mut partial = WriteBatch::new(R);
                        partial.delete_edge(EId(1));
                        db.write(&commit, partial).await.unwrap();
                    }
                    let snapshot = Arc::clone(&db.snapshot);
                    let window = db.delta_index().unwrap().clone();
                    let registrations = db.standing_queries.len();
                    for corruption in 0..5 {
                        let mut false_payload = payload.clone();
                        match corruption {
                            0 => false_payload[57] ^= 0x80,
                            1 => false_payload[89] ^= 0x80,
                            2 => false_payload[rows + 16..rows + 24]
                                .copy_from_slice(&0_u64.to_le_bytes()),
                            3 => false_payload[rows + 24..rows + 32]
                                .copy_from_slice(&3_u64.to_le_bytes()),
                            _ => false_payload[rows + 32..rows + 48]
                                .copy_from_slice(&4_i128.to_le_bytes()),
                        }
                        // Each altered counter is numerically valid and fits
                        // the simple-graph bounds; the original topology and
                        // this real Chronicle cut must still contradict it.
                        assert!(
                            codec::decode(
                                &false_payload,
                                crate::GRAPH,
                                crate::BRANCH,
                                Some(R),
                                clustering,
                                LIMBS,
                                &mut |_| Ok::<_, ()>(()),
                            )
                            .is_ok()
                        );
                        assert!(
                            db.catch_up_or_none_standing_triangle_counts(
                                &commit,
                                &query,
                                &false_payload,
                                watermark,
                                (Some(R), clustering),
                                no_scan(),
                            )
                            .await
                            .unwrap()
                            .is_none(),
                            "corruption {corruption}, suffix {with_suffix}, clustering {clustering}"
                        );
                        assert_eq!(db.standing_queries.len(), registrations);
                        assert!(Arc::ptr_eq(&db.snapshot, &snapshot));
                        assert_eq!(db.delta_index().unwrap(), &window);
                    }
                    let (restored, replayed) = db
                        .catch_up_or_none_standing_triangle_counts(
                            &commit,
                            &query,
                            &payload,
                            watermark,
                            (Some(R), clustering),
                            no_scan(),
                        )
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(replayed, u64::from(with_suffix));
                    let StandingQuery::TriangleCounts(expected) =
                        &db.standing_queries[original.index]
                    else {
                        panic!("direct counter state");
                    };
                    assert_eq!(restored.counts.vertices, expected.counts.vertices);
                    assert_eq!(restored.rows(), expected.rows());
                    assert_eq!(restored.input, expected.input);
                    assert_eq!(restored.triangles, expected.triangles);
                }
            }
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn capability_containment_refuses_even_a_numerically_identical_direct_checkpoint() {
        use asupersync::security::key::AuthKey;
        use fgdb_delta_types::SchemaEpoch;
        use fgdb_warden::{Authority, Grant, QueryLimits, Scope};

        let ((), report) = run_async_under_lab(0x7472_7902, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let commit = contexts.commit();
            let query = contexts.query();
            let mut db = Database::open_memory(&commit, keys()).await.unwrap();
            db.write(&commit, seed()).await.unwrap();
            let issuer = Authority::new(
                AuthKey::from_seed(0x7472_7902),
                NS,
                "graph",
                SchemaEpoch(0),
                1,
            )
            .unwrap();
            let mut grant = Grant::read_only(
                "main",
                1000,
                QueryLimits {
                    max_nodes: 1000,
                    max_work: 10_000_000,
                    max_rows: 1000,
                },
            );
            grant.labels = Scope::All;
            grant.relations = Scope::only([R]);
            grant.properties = Scope::All;
            let token = issuer.issue_at(&grant, 0).unwrap();
            let authority = issuer.verify_at(&token, "main", 1).unwrap();
            let scope = crate::standing_query::capability::State::build(
                &db,
                authority.predicates().clone(),
                policy(),
                &mut || Ok(()),
            )
            .unwrap();
            assert_eq!(scope.visible_frontier, db.frontier().unwrap());
            // Private negative fixture: even if a caller inside the engine
            // supplies an otherwise valid direct node under a scoped owner,
            // it must not export that owner's clock/source as a raw checkpoint.
            db.standing_queries
                .push(StandingQuery::CapabilityScope(Box::new(scope)));
            let direct = db
                .prepare_standing_triangle_counts(&query, Some(R), Output::Triangles, policy())
                .unwrap();
            let handle = db.store_standing_triangle_counts(&query, direct).unwrap();
            assert!(db.containing_capability_scope(handle.index).is_some());
            let StandingQuery::TriangleCounts(state) =
                db.admitted_standing_query(&query, &handle).unwrap()
            else {
                panic!("counter state");
            };
            let (watermark, payload) = state.encode_checkpoint(&query, usize::MAX).unwrap();
            assert!(matches!(
                db.export_standing_triangle_counts_checkpoint(&query, &handle, usize::MAX),
                Err(DerivedCheckpointError::Standing(
                    StandingQueryError::Unsupported
                ))
            ));
            let boundary =
                crate::empty_delta_window_at(&commit, &db.coordinator, watermark).unwrap();
            let restored = State::decode_checkpoint(
                &query,
                &payload,
                watermark,
                (Some(R), false),
                no_scan(),
                &boundary,
            )
            .unwrap()
            .unwrap();
            let count = db.standing_queries.len();
            db.active_registration_scope = Some(0);
            assert!(matches!(
                db.install_restored_standing_triangle_counts(&query, restored),
                Err(StandingQueryError::Unsupported)
            ));
            assert!(matches!(
                db.register_standing_triangle_counts(&query, R, policy()),
                Err(StandingQueryError::Unsupported)
            ));
            assert!(matches!(
                db.register_standing_clustering_coefficients(&query, R, policy()),
                Err(StandingQueryError::Unsupported)
            ));
            assert_eq!(db.standing_queries.len(), count);
            db.active_registration_scope = None;
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }
}
