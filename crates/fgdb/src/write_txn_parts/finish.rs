include!("mixed_rebase.rs");

enum RebasePreparation {
    Automatic,
    Append(u64),
    DisjointFields(u64),
    Mixed(u64),
}

enum ConflictScope {
    Reads,
    ReadsAndWrites,
}

/// Signed work follows the caller's logical footprint. Intervening history
/// belongs to the host: its hidden rows must not spend a scoped allowance or
/// determine how often the holder's clock is sampled (FG-INV-20).
trait CompletionChecks {
    fn logical(&mut self) -> Result<(), WriteTxnError>;
    fn private_validation(&mut self) -> Result<(), WriteTxnError>;
    fn validation_complete(&mut self) -> Result<(), WriteTxnError>;
}

impl<F: FnMut() -> Result<(), WriteTxnError>> CompletionChecks for F {
    fn logical(&mut self) -> Result<(), WriteTxnError> {
        self()
    }

    fn private_validation(&mut self) -> Result<(), WriteTxnError> {
        self()
    }

    fn validation_complete(&mut self) -> Result<(), WriteTxnError> {
        Ok(())
    }
}

// Completion owns cleanup across returns, Rust unwinding and dropped futures.
// It never performs durable work in Drop or turns an unknown marker into abort.
struct TxnCompletionGuard<'txn, 'db, V: Vfs + Clone> {
    transaction: &'txn mut WriteTxn,
    database: &'db mut Database<V>,
    starting_frontier: CommitSeq,
    entered_commit: bool,
}

impl<'txn, 'db, V: Vfs + Clone> TxnCompletionGuard<'txn, 'db, V> {
    fn new(transaction: &'txn mut WriteTxn, database: &'db mut Database<V>) -> Self {
        let starting_frontier = database.snapshot.frontier;
        Self {
            transaction,
            database,
            starting_frontier,
            entered_commit: false,
        }
    }
}

impl<V: Vfs + Clone> Drop for TxnCompletionGuard<'_, '_, V> {
    fn drop(&mut self) {
        if !self.transaction.state.is_terminal() {
            self.transaction.state = if self.entered_commit {
                match self.database.state() {
                    crate::DatabaseState::Healthy { published_frontier }
                        if published_frontier == self.starting_frontier =>
                    {
                        EmbeddedTxnState::Aborted
                    }
                    crate::DatabaseState::Healthy { published_frontier }
                        if published_frontier.0 > self.starting_frontier.0 =>
                    {
                        // This guard has the exclusive database borrow. An
                        // advanced healthy frontier can only be its write.
                        EmbeddedTxnState::Completed(EmbeddedTxnCompletion::WriteCommitted {
                            commit_seq: published_frontier,
                        })
                    }
                    crate::DatabaseState::Healthy { published_frontier }
                    | crate::DatabaseState::CommitOutcomeUnknown { published_frontier } => {
                        EmbeddedTxnState::CommitOutcomeUnknown { published_frontier }
                    }
                    crate::DatabaseState::NeedsAuthoritativeRecovery(recovery) => {
                        EmbeddedTxnState::CommittedNeedsRecovery {
                            commit_seq: recovery.durable_frontier,
                        }
                    }
                }
            } else {
                EmbeddedTxnState::Aborted
            };
        }
        // Validation's temporary RefCell borrows and the inner commit future
        // are already dropped. Exclusive access allows nonpanicking get_mut.
        self.transaction.discard_terminal_workspace();
    }
}

/// The delta type owns the complete element-dependency vocabulary. Preserve
/// the existing first checkpoint, then check each additional cascade element
/// independently so cancellation cannot disappear inside a wide delete.
fn validation_touches(
    row: &fgdb_delta_types::DeltaRow,
    touched: &mut std::collections::BTreeSet<ElementId>,
    checkpoint: &mut impl FnMut() -> Result<(), WriteTxnError>,
) -> Result<(), WriteTxnError> {
    checkpoint()?;
    let mut first = true;
    row.visit_touched_elements(&mut |element| {
        if !first {
            checkpoint()?;
        }
        first = false;
        touched.insert(element);
        Ok(())
    })
}

impl WriteTxn {
    /// Validate recorded dependencies and complete either kind of workspace.
    /// A prepared batch returns WriteCommitted, including a normalized no-op.
    /// With no prepared batch, return ReadClosed without writing a capsule,
    /// marker, root or sequence. ReadClosed retains the original snapshot and
    /// separately reports the healthy frontier through which reads validated.
    ///
    /// A write conflict may trigger one deterministic replay of the retained
    /// raw mutation program: independent appends, disjoint field edits and the
    /// supported mixed creation/edit/retirement program use their existing
    /// independence laws. Every original read witness must validate first.
    /// Replay runs under MergeEvalCx, is bounded by the exact evaluator-input
    /// rows admitted at preparation, and must reproduce the original canonical
    /// effects. No application callback or query is repeated. Ineligible
    /// conflicts keep their original FCW error. Live savepoints, active program
    /// scopes and authorization-bound writes retain strict behavior.
    /// Use finish_strict to retain element-level conflict rejection throughout.
    ///
    /// Ordinary validation authenticates omitted history one complete batch
    /// at a time without retaining it in the database. Only an actual write
    /// conflict enters the resident-history semantic replay path. This is a
    /// bound on retained delta batches, not a whole-handle memory ceiling.
    ///
    /// The validation contract is the existing conservative embedded read and
    /// scan witness contract, not full SSI or the durable session protocol.
    /// A dropped UNPOLLED future has no effect. Once polled and admitted by the
    /// owner, every terminal return, unwind or dropped future releases the pin
    /// and workspace; state() distinguishes abort from unknown or committed.
    /// Wrong-owner calls preserve all state for the correct database.
    /// Validation checkpoints every scalable traversal, including cascades;
    /// no new cancellation checkpoint follows publication or read acceptance.
    pub async fn finish<V: Vfs + Clone>(
        &mut self,
        database: &mut Database<V>,
        cx: &CommitCx,
    ) -> Result<EmbeddedTxnCompletion, WriteTxnError> {
        self.finish_with_crash(database, cx, None).await
    }

    /// The same completion path with the existing production commit fault seam.
    /// A read close performs no write and therefore cannot hit a crash point.
    #[doc(hidden)]
    pub async fn finish_with_crash<V: Vfs + Clone>(
        &mut self,
        database: &mut Database<V>,
        cx: &CommitCx,
        crash_at: Option<fgdb_chronicle::commit::CrashPoint>,
    ) -> Result<EmbeddedTxnCompletion, WriteTxnError> {
        self.complete(
            database,
            cx,
            crash_at,
            false,
            Some(RebasePreparation::Automatic),
        )
        .await
    }

    /// Complete using the original element-level conflict policy, without
    /// semantic replay. Read-only completion and terminal cleanup are the same
    /// as finish; a conflicting prepared write is refused at its original basis.
    pub async fn finish_strict<V: Vfs + Clone>(
        &mut self,
        database: &mut Database<V>,
        cx: &CommitCx,
    ) -> Result<EmbeddedTxnCompletion, WriteTxnError> {
        self.complete(database, cx, None, false, None).await
    }

    /// Require a prepared write, validate it, commit and release its pin.
    /// For a workspace that may be read-only, use finish's typed outcome.
    /// Uses the same bounded automatic semantic replay as finish.
    pub async fn commit<V: Vfs + Clone>(
        &mut self,
        database: &mut Database<V>,
        cx: &CommitCx,
    ) -> Result<CommitSeq, WriteTxnError> {
        self.commit_with_crash(database, cx, None).await
    }

    /// Commit through the production crash-point path. Wrong-owner calls leave
    /// the transaction unchanged. An admitted owner's terminal attempt releases
    /// the pin even when its future is dropped before the await returns.
    pub async fn commit_with_crash<V: Vfs + Clone>(
        &mut self,
        database: &mut Database<V>,
        cx: &CommitCx,
        crash_at: Option<fgdb_chronicle::commit::CrashPoint>,
    ) -> Result<CommitSeq, WriteTxnError> {
        match self
            .complete(
                database,
                cx,
                crash_at,
                true,
                Some(RebasePreparation::Automatic),
            )
            .await?
        {
            EmbeddedTxnCompletion::WriteCommitted { commit_seq } => Ok(commit_seq),
            EmbeddedTxnCompletion::ReadClosed { .. } => {
                unreachable!("write-only completion refuses before read close")
            }
        }
    }

    /// Require a prepared write and commit with strict element-level conflict
    /// rejection. This opts out of commit's automatic semantic replay while
    /// retaining the same owner guard, pin cleanup and publication path.
    pub async fn commit_strict<V: Vfs + Clone>(
        &mut self,
        database: &mut Database<V>,
        cx: &CommitCx,
    ) -> Result<CommitSeq, WriteTxnError> {
        match self.complete(database, cx, None, true, None).await? {
            EmbeddedTxnCompletion::WriteCommitted { commit_seq } => Ok(commit_seq),
            EmbeddedTxnCompletion::ReadClosed { .. } => {
                unreachable!("write-only completion refuses before read close")
            }
        }
    }

    // Type-erased because every finish and commit crosses this one boundary:
    // a caller's `Send` proof stops at `dyn Future + Send` instead of
    // descending through validation and the commit tail (fgdb-a5y6m).
    fn complete<'a, V: Vfs + Clone>(
        &'a mut self,
        database: &'a mut Database<V>,
        cx: &'a CommitCx,
        crash_at: Option<fgdb_chronicle::commit::CrashPoint>,
        require_write: bool,
        rebase: Option<RebasePreparation>,
    ) -> crate::SendFuture<'a, Result<EmbeddedTxnCompletion, WriteTxnError>> {
        Box::pin(cx.with_restriction_async(self.complete_rebased_controlled(
            database,
            cx,
            crash_at,
            require_write,
            rebase,
            || cx.checkpoint().map_err(WriteTxnError::Interrupted),
        )))
    }

    // The private checkpoint seam is shared verbatim by production and the
    // interruption/unwind tests. Authorized callers also use this STRICT seam:
    // their original-basis authorization never implicitly grants replay authority.
    fn complete_controlled<V: Vfs + Clone>(
        &mut self,
        database: &mut Database<V>,
        cx: &CommitCx,
        crash_at: Option<fgdb_chronicle::commit::CrashPoint>,
        require_write: bool,
        checkpoint: impl FnMut() -> Result<(), WriteTxnError>,
    ) -> impl Future<Output = Result<EmbeddedTxnCompletion, WriteTxnError>> {
        self.complete_rebased_controlled(database, cx, crash_at, require_write, None, checkpoint)
    }

    // Explicit re-evaluation stays INSIDE the same terminal guard and BEFORE
    // ordinary validation/publication. Every existing caller retains its basis.
    fn complete_with_basis_controlled<V: Vfs + Clone>(
        &mut self,
        database: &mut Database<V>,
        cx: &CommitCx,
        crash_at: Option<fgdb_chronicle::commit::CrashPoint>,
        require_write: bool,
        append_rebase: Option<u64>,
        checkpoint: impl FnMut() -> Result<(), WriteTxnError>,
    ) -> impl Future<Output = Result<EmbeddedTxnCompletion, WriteTxnError>> {
        self.complete_rebased_controlled(
            database,
            cx,
            crash_at,
            require_write,
            append_rebase.map(RebasePreparation::Append),
            checkpoint,
        )
    }

    // Every finalization policy shares this one owner guard, acceptance point
    // and commit future. Policy selection never creates another publication lane.
    async fn complete_rebased_controlled<V: Vfs + Clone>(
        &mut self,
        database: &mut Database<V>,
        cx: &CommitCx,
        crash_at: Option<fgdb_chronicle::commit::CrashPoint>,
        require_write: bool,
        mut rebase: Option<RebasePreparation>,
        mut checkpoint: impl CompletionChecks,
    ) -> Result<EmbeddedTxnCompletion, WriteTxnError> {
        self.ensure_database(database)?;
        let mut attempt = TxnCompletionGuard::new(self, database);
        // Health must be checked even for an empty read set. No snapshot
        // observation can bless a handle fenced by an earlier ambiguous write.
        let validated_through = attempt.database.frontier()?;
        if require_write && attempt.transaction.prepared.is_none() {
            return Err(WriteTxnError::NoPreparedWrite);
        }
        checkpoint.logical()?;
        let strict_conflict = if matches!(rebase, None | Some(RebasePreparation::Automatic)) {
            let conflict = attempt
                .transaction
                .transaction_conflict_streamed(attempt.database, cx, &mut checkpoint)
                .await?;
            if rebase.is_some()
                && let Some((law, element, committed_at)) = conflict
            {
                if law != "FG-LAW-FCW-01" {
                    // The stream authenticated the complete suffix before
                    // reporting this read conflict. No replay policy may
                    // change an observation, so refuse without retaining it.
                    return Err(WriteError::FirstCommitterWins {
                        law,
                        detail: format!(
                            "rebase read {element:?} changed at {committed_at:?} after pinned basis {:?}",
                            attempt.transaction.basis
                        ),
                    }
                    .into());
                }
                // Only an actual conservative write conflict can need the
                // resident history consumed by semantic replay below.
                None
            } else {
                // Read-only and independent write completions use the same
                // bounded history validation as strict completion. Leave the
                // checkpoint's omitted prefix unloaded when no replay is needed.
                rebase = None;
                Some(conflict)
            }
        } else {
            None
        };
        let mut checkpoint = || checkpoint.logical();
        if strict_conflict.is_none() {
            // Semantic replay still consumes its existing synchronous history
            // contract. Strict validation does not install an omitted prefix.
            attempt
                .database
                .ensure_delta_window(cx, attempt.transaction.basis)
                .await
                .map_err(|error| match error {
                    crate::RebuildError::Interrupted(error) => WriteTxnError::Interrupted(error),
                    error => WriteTxnError::Write(WriteError::from(error)),
                })?;
        }
        // A new apply basis must never erase the interval over which earlier
        // point, negative and query observations need validation. Reuse the
        // ordinary witness checker BEFORE any policy can replace the basis.
        // Only write conflicts receive policy-specific independence rules.
        if rebase.is_some()
            && let Some((law, element, committed_at)) = attempt
                .transaction
                .transaction_conflict_in(attempt.database, ConflictScope::Reads, &mut checkpoint)?
        {
            return Err(WriteError::FirstCommitterWins {
                law,
                detail: format!(
                    "rebase read {element:?} changed at {committed_at:?} after pinned basis {:?}",
                    attempt.transaction.basis
                ),
            }
            .into());
        }
        // Intent replay runs under the capability-empty merge context only
        // (FG-INV-17); the commit context stays with validation and publication.
        let merge = cx.merge_eval();
        match rebase {
            Some(RebasePreparation::Automatic) => attempt.transaction.prepare_automatic_rebase(
                attempt.database,
                &merge,
                &mut checkpoint,
            )?,
            Some(RebasePreparation::Append(limit)) => attempt.transaction.prepare_append_rebase(
                attempt.database,
                limit,
                &merge,
                &mut checkpoint,
            )?,
            Some(RebasePreparation::DisjointFields(limit)) => attempt
                .transaction
                .prepare_field_rebase(attempt.database, limit, &merge, &mut checkpoint)?,
            Some(RebasePreparation::Mixed(limit)) => attempt.transaction.prepare_mixed_rebase(
                attempt.database,
                limit,
                &merge,
                &mut checkpoint,
            )?,
            None => {}
        }
        let conflict = match strict_conflict {
            Some(conflict) => conflict,
            None => attempt
                .transaction
                .transaction_conflict(attempt.database, &mut checkpoint)?,
        };
        if let Some((law, element, committed_at)) = conflict {
            return Err(WriteTxnError::Write(WriteError::FirstCommitterWins {
                law,
                detail: format!(
                    "transaction dependency {element:?} changed at {committed_at:?} after pinned basis {:?}",
                    attempt.transaction.basis
                ),
            }));
        }
        // The final validation checkpoint precedes BOTH kinds of acceptance.
        // Never return Interrupted after a marker or a successful read close.
        checkpoint()?;
        let completion = if let Some(prepared) = attempt.transaction.prepared.take() {
            attempt.transaction.staged.clear();
            // Completion consumes every rollback point. Release their shared
            // prefixes before taking ownership for the ordinary commit path.
            attempt.transaction.savepoints.clear();
            let mut prepared = std::sync::Arc::unwrap_or_clone(prepared);
            if prepared.authorization_decision_digest.is_none() {
                prepared.authorization_decision_digest =
                    attempt.transaction.authorization_decision_digest;
            }
            // Set before polling the cancellable publication future. Drop
            // consults its retained database fence, never guesses rollback.
            attempt.entered_commit = true;
            let commit_seq = attempt
                .database
                .commit_prepared_with_crash(cx, prepared, crash_at)
                .await
                .map_err(|error| match error {
                    // A strict write may replay its omitted prefix again for
                    // prepared FCW. Interruption there is still pre-publication
                    // validation, with the same typed transaction outcome.
                    WriteError::HistoryRebuild(error) => match *error {
                        crate::RebuildError::Interrupted(error) => {
                            WriteTxnError::Interrupted(error)
                        }
                        error => WriteTxnError::Write(WriteError::HistoryRebuild(Box::new(error))),
                    },
                    error => WriteTxnError::Write(error),
                })?;
            EmbeddedTxnCompletion::WriteCommitted { commit_seq }
        } else {
            debug_assert!(attempt.transaction.staged.is_empty());
            EmbeddedTxnCompletion::ReadClosed {
                snapshot_seq: attempt.transaction.basis,
                validated_through,
            }
        };
        attempt.transaction.state = EmbeddedTxnState::Completed(completion);
        Ok(completion)
    }

    // Automatic replay is an escape from an actual conservative write conflict,
    // never an eager refresh of every stale workspace. The caller has already
    // checked every original read witness under this same terminal guard.
    fn prepare_automatic_rebase<V: Vfs + Clone>(
        &mut self,
        database: &mut Database<V>,
        merge: &fgdb_types::MergeEvalCx,
        checkpoint: &mut impl FnMut() -> Result<(), WriteTxnError>,
    ) -> Result<(), WriteTxnError> {
        // The ordinary final check below still validates this workspace. No
        // drift can require replay, so do not build its mutation footprint twice.
        if self.prepared.is_none() || self.basis == database.frontier()? {
            return Ok(());
        }
        let Some((law, element, committed_at)) = self.transaction_conflict(database, checkpoint)?
        else {
            return Ok(());
        };
        let original_conflict = WriteTxnError::Write(WriteError::FirstCommitterWins {
            law,
            detail: format!(
                "transaction dependency {element:?} changed at {committed_at:?} after pinned basis {:?}",
                self.basis
            ),
        });
        if law != "FG-LAW-FCW-01"
            || !self.savepoints.is_empty()
            || self.program_multi_relation
            || self.authorization_decision_digest.is_some()
        {
            return Err(original_conflict);
        }
        let previous = self
            .prepared
            .as_ref()
            .expect("prepared write checked above");
        let Some(limit) = previous.replay_row_allowance else {
            return Err(original_conflict);
        };
        if previous.authorization_decision_digest.is_some() {
            return Err(original_conflict);
        }
        // Bind replay to the exact catalog at the original basis, not to the
        // catalog-free epoch. Registered names do not change these existing
        // independence laws when their immutable generation stayed fixed.
        // Even floor-only catalog changes remain ineligible: equal visible
        // names are not proof that the original schema contract is unchanged.
        let Ok(basis_schema) = database.snapshot.schema.at(self.basis) else {
            return Err(original_conflict);
        };
        if basis_schema.reference != database.snapshot.schema.reference {
            return Err(original_conflict);
        }
        let schema_epoch = basis_schema.catalog.epoch();
        // Inspect coordinate metadata even when it has no rows: a row-free
        // schema transition or forged epoch must not authorize replay.
        let supported_coordinate = |coordinate: &fgdb_delta_types::CoordinateEntry| {
            coordinate.graph == crate::GRAPH
                && coordinate.branch == crate::BRANCH
                && coordinate.schema_epoch == schema_epoch
                && coordinate.schema_transition.is_none()
        };
        for coordinate in previous.template.coordinate_entries() {
            checkpoint()?;
            if !supported_coordinate(coordinate) {
                return Err(original_conflict);
            }
        }
        for batch in database.delta_since(self.basis)? {
            checkpoint()?;
            for coordinate in batch.coordinate_entries() {
                checkpoint()?;
                if !supported_coordinate(coordinate) {
                    return Err(original_conflict);
                }
            }
        }
        let mut appends = false;
        let mut fields = false;
        let mut retirements = false;
        for batch in &self.staged {
            checkpoint()?;
            for row in &batch.rows {
                checkpoint()?;
                match row {
                    PendingRow::Vertex { ensure: false, .. }
                    | PendingRow::Edge { ensure: false, .. } => appends = true,
                    PendingRow::SetProperty { .. }
                    | PendingRow::SetEdgeProperty { .. }
                    | PendingRow::SetLabel { .. }
                    | PendingRow::CompareAndSet { .. } => fields = true,
                    PendingRow::DeleteVertex { .. } | PendingRow::DeleteEdge { .. } => {
                        retirements = true;
                    }
                    // Raw ENSURE remains a decision even when normalization
                    // removed its effect. No idempotence is inferred here.
                    _ => return Err(original_conflict),
                }
            }
        }
        // Select exactly one existing replay law; never retry a rejected rung
        // through a more permissive policy or rerun application code.
        let result = if retirements || (appends && fields) {
            self.prepare_mixed_rebase(database, limit, merge, checkpoint)
        } else if appends {
            self.prepare_append_rebase(database, limit, merge, checkpoint)
        } else if fields {
            self.prepare_field_rebase(database, limit, merge, checkpoint)
        } else {
            return Err(original_conflict);
        };
        match result {
            Err(
                WriteTxnError::AppendRebaseIneligible
                | WriteTxnError::FieldRebaseIneligible
                | WriteTxnError::MixedRebaseIneligible
                | WriteTxnError::OrderedWriteBudgetExceeded { .. }
                | WriteTxnError::UnsupportedAtomicMutation
                | WriteTxnError::Write(WriteError::FirstCommitterWins { .. }),
            ) => Err(original_conflict),
            // Cancellation, history/rebuild failure and native evaluator
            // errors retain their meaning; they are not eligibility refusals.
            result => result,
        }
    }

    /// End the transaction without publishing its prepared batch.
    pub fn abort(mut self) {
        if !self.state.is_terminal() {
            self.state = EmbeddedTxnState::Aborted;
        }
        self.discard_terminal_workspace();
    }

    fn discard_terminal_workspace(&mut self) {
        self.staged.clear();
        self.prepared = None;
        self.authorization_decision_digest = None;
        self.savepoints.clear();
        self.read_set.get_mut().clear();
        self.point_reads.get_mut().clear();
        *self.count_reads.get_mut() = CountReads::default();
        self.match_expansions.get_mut().clear();
        self.scanned_vertex_labels.get_mut().clear();
        self.scanned_vertices.set(false);
        self.scanned_edges.set(false);
        self.scanned_edge_relations.get_mut().clear();
        self.release_pin();
    }

    fn combined_batch(staged: &[WriteBatch]) -> Option<WriteBatch> {
        let mut batches = staged.iter().cloned();
        let mut combined = batches.next()?;
        for mut batch in batches {
            debug_assert_eq!(batch.relation, combined.relation);
            combined.rows.append(&mut batch.rows);
        }
        Some(combined)
    }

    fn overlay_property(
        props: &mut Vec<(fgdb_delta_types::PropertyKeyId, CanonicalPropertyValue)>,
        key: fgdb_delta_types::PropertyKeyId,
        value: Option<&CanonicalPropertyValue>,
    ) {
        match props.binary_search_by_key(&key, |(property, _)| *property) {
            Ok(at) => match value {
                Some(value) => props[at].1 = value.clone(),
                None => {
                    props.remove(at);
                }
            },
            Err(at) => {
                if let Some(value) = value {
                    props.insert(at, (key, value.clone()));
                }
            }
        }
    }

    /// Preparation observes more than its net writes: conditional no-ops and
    /// ensure-existing operations still depend on their targets, and edge
    /// creation depends on its endpoints. Keep those dependencies even when
    /// canonicalization removes the corresponding mutation from the template.
    fn mutation_footprint(
        &self,
        checkpoint: &mut impl FnMut() -> Result<(), WriteTxnError>,
    ) -> Result<std::collections::BTreeSet<ElementId>, WriteTxnError> {
        let mut footprint = std::collections::BTreeSet::new();
        for pending in self.staged.iter().flat_map(|batch| &batch.rows) {
            checkpoint()?;
            match pending {
                PendingRow::Vertex { vid, .. }
                | PendingRow::DeleteVertex { vid, .. }
                | PendingRow::SetLabel { vid, .. }
                | PendingRow::SetProperty { vid, .. } => {
                    footprint.insert(ElementId::Vertex(*vid));
                }
                PendingRow::Edge { eid, src, dst, .. } => {
                    footprint.insert(ElementId::Edge(*eid));
                    footprint.insert(ElementId::Vertex(*src));
                    footprint.insert(ElementId::Vertex(*dst));
                }
                PendingRow::DeleteEdge { eid, .. } | PendingRow::SetEdgeProperty { eid, .. } => {
                    footprint.insert(ElementId::Edge(*eid));
                }
                PendingRow::CompareAndSet { elem, .. } => {
                    footprint.insert(*elem);
                }
            }
        }
        if let Some(prepared) = &self.prepared {
            for coordinate in prepared.template.coordinate_entries() {
                checkpoint()?;
                for row in &coordinate.rows {
                    validation_touches(row, &mut footprint, checkpoint)?;
                }
            }
        }
        Ok(footprint)
    }

    fn transaction_conflict<V: Vfs + Clone>(
        &self,
        database: &Database<V>,
        checkpoint: &mut impl FnMut() -> Result<(), WriteTxnError>,
    ) -> Result<Option<(&'static str, ElementId, CommitSeq)>, WriteTxnError> {
        self.transaction_conflict_in(database, ConflictScope::ReadsAndWrites, checkpoint)
    }

    // One witness interpretation for ordinary completion, refresh and rebase.
    // Reads are never refined to just output identities or to current values:
    // every original positive/negative observation and intervening write counts.
    /// An intervening schema or constraint transition changes the basis on
    /// which every prepared statement and read scope was admitted. Preserve
    /// the stable FCW refusal class rather than inventing an element identity.
    fn catalog_transition_conflict(basis: CommitSeq, at: CommitSeq) -> WriteTxnError {
        WriteTxnError::Write(WriteError::FirstCommitterWins {
            law: "FG-LAW-FCW-READ-01",
            detail: format!(
                "schema or constraint changed at {at:?} after transaction basis {basis:?}"
            ),
        })
    }

    fn transaction_conflict_in<V: Vfs + Clone>(
        &self,
        database: &Database<V>,
        scope: ConflictScope,
        checkpoint: &mut impl FnMut() -> Result<(), WriteTxnError>,
    ) -> Result<Option<(&'static str, ElementId, CommitSeq)>, WriteTxnError> {
        let mutation_footprint = match scope {
            ConflictScope::Reads => std::collections::BTreeSet::new(),
            ConflictScope::ReadsAndWrites => self.mutation_footprint(checkpoint)?,
        };
        if !self.has_conflict_observations(&mutation_footprint) {
            return Ok(None);
        }
        for batch in database.delta_since(self.basis)? {
            let mut catalog_change = None;
            let conflict = self.transaction_conflict_in_batch(
                database,
                batch,
                &mutation_footprint,
                &mut catalog_change,
                checkpoint,
            )?;
            if let Some(at) = catalog_change {
                return Err(Self::catalog_transition_conflict(self.basis, at));
            }
            if let Some(conflict) = conflict {
                return Ok(Some(conflict));
            }
        }
        Ok(None)
    }

    fn has_conflict_observations(
        &self,
        mutation_footprint: &std::collections::BTreeSet<ElementId>,
    ) -> bool {
        !self.read_set.borrow().is_empty()
            || !self.point_reads.borrow().is_empty()
            || !self.count_reads.borrow().is_empty()
            || !self.match_expansions.borrow().is_empty()
            || !self.scanned_vertex_labels.borrow().is_empty()
            || !self.scanned_edge_relations.borrow().is_empty()
            || !mutation_footprint.is_empty()
            || self.prepared.is_some()
            || self.scanned_vertices.get()
            || self.scanned_edges.get()
    }

    /// Preserve the earliest semantic conflict privately while authenticating
    /// every omitted batch. The source window and all live graph state remain
    /// untouched, including when a later capsule fails after an early conflict.
    async fn transaction_conflict_streamed<V: Vfs + Clone>(
        &mut self,
        database: &mut Database<V>,
        cx: &CommitCx,
        checkpoint: &mut impl CompletionChecks,
    ) -> Result<Option<(&'static str, ElementId, CommitSeq)>, WriteTxnError> {
        let mutation_footprint = self.mutation_footprint(&mut || checkpoint.logical())?;
        let observed = self.has_conflict_observations(&mutation_footprint);
        let basis = self.basis;
        let mut first_conflict = None;
        let mut first_catalog_change = None;
        let conflict = &mut first_conflict;
        let catalog_change = &mut first_catalog_change;
        // Move the exclusive transaction borrow into the callback. Shared
        // RefCell borrows are confined to the synchronous batch helper; none
        // survives source I/O or makes the completion future require Sync.
        let transaction = &mut *self;
        let validation_checkpoint = &mut *checkpoint;
        let result = database
            .visit_delta_history(cx, basis, move |database, batch| {
                let mut poll = || validation_checkpoint.private_validation();
                poll()?;
                if observed && conflict.is_none() && catalog_change.is_none() {
                    *conflict = transaction.transaction_conflict_in_batch(
                        database,
                        batch,
                        &mutation_footprint,
                        catalog_change,
                        &mut poll,
                    )?;
                }
                Ok(())
            })
            .await;
        // Private traversal may suspend for I/O. Recheck before disclosing a
        // conflict or source failure as well as before accepting a clean suffix.
        checkpoint.validation_complete()?;
        result.map_err(|error| match error {
            crate::delta_replay::DeltaHistoryError::Source(
                crate::DeltaReplayError::Interrupted(error),
            ) => WriteTxnError::Interrupted(error),
            crate::delta_replay::DeltaHistoryError::Source(error) => {
                WriteTxnError::Write(WriteError::from(error))
            }
            crate::delta_replay::DeltaHistoryError::Observer(error) => error,
        })?;
        if let Some(at) = first_catalog_change {
            return Err(Self::catalog_transition_conflict(basis, at));
        }
        Ok(first_conflict)
    }

    // Shared verbatim by resident rebase/refresh and streamed completion. The
    // original per-row and read-before-write conflict precedence stays
    // inside this helper rather than being reimplemented by a replay adapter.
    fn transaction_conflict_in_batch<V: Vfs + Clone>(
        &self,
        database: &Database<V>,
        batch: &fgdb_delta_types::LogicalDeltaBatch,
        mutation_footprint: &std::collections::BTreeSet<ElementId>,
        catalog_change: &mut Option<CommitSeq>,
        checkpoint: &mut impl FnMut() -> Result<(), WriteTxnError>,
    ) -> Result<Option<(&'static str, ElementId, CommitSeq)>, WriteTxnError> {
        let read_set = self.read_set.borrow();
        let point_reads = self.point_reads.borrow();
        let count_reads = self.count_reads.borrow();
        let match_expansions = self.match_expansions.borrow();
        let scanned_vertex_labels = self.scanned_vertex_labels.borrow();
        let scanned_vertices = self.scanned_vertices.get();
        let scanned_edges = self.scanned_edges.get();
        let scanned_edge_relations = self.scanned_edge_relations.borrow();
        checkpoint()?;
        let seq = batch.commit_seq();
        let mut touched = std::collections::BTreeSet::new();
        let mut endpoints = std::collections::BTreeSet::new();
        for coordinate in batch.coordinate_entries() {
            checkpoint()?;
            for row in &coordinate.rows {
                checkpoint()?;
                match row {
                    fgdb_delta_types::DeltaRow::Schema { .. }
                    | fgdb_delta_types::DeltaRow::Constraint { .. } => {
                        if catalog_change.is_none() {
                            *catalog_change = Some(seq);
                        }
                    }
                    fgdb_delta_types::DeltaRow::CreateVertex { vid, labels, .. } => {
                        if scanned_vertices {
                            return Ok(Some(("FG-LAW-FCW-READ-01", ElementId::Vertex(*vid), seq)));
                        }
                        for label in labels {
                            checkpoint()?;
                            if scanned_vertex_labels.contains(label) {
                                return Ok(Some((
                                    "FG-LAW-FCW-READ-01",
                                    ElementId::Vertex(*vid),
                                    seq,
                                )));
                            }
                        }
                    }
                    fgdb_delta_types::DeltaRow::LabelMembership {
                        vid,
                        label,
                        after: true,
                        ..
                    } if scanned_vertex_labels.contains(label) => {
                        return Ok(Some(("FG-LAW-FCW-READ-01", ElementId::Vertex(*vid), seq)));
                    }
                    fgdb_delta_types::DeltaRow::CreateEdge {
                        eid, src, relation, ..
                    } if scanned_edges
                        || scanned_edge_relations.contains(relation)
                        || match_expansions.contains(&(*src, *relation)) =>
                    {
                        return Ok(Some(("FG-LAW-FCW-READ-01", ElementId::Edge(*eid), seq)));
                    }
                    _ => {}
                }
                if let Some(element) = point_reads.conflict(row, checkpoint)? {
                    return Ok(Some(("FG-LAW-FCW-READ-01", element, seq)));
                }
                if let Some(element) = count_reads.conflict(database, row, seq, checkpoint)? {
                    return Ok(Some(("FG-LAW-FCW-READ-01", element, seq)));
                }
                if let Some(element) =
                    point_reads.vertex_scan_conflict(database, row, seq, checkpoint)?
                {
                    return Ok(Some(("FG-LAW-FCW-READ-01", element, seq)));
                }
                crate::adjacency_endpoints(row, &mut endpoints);
                validation_touches(row, &mut touched, checkpoint)?;
            }
        }
        // Preserve read-before-write conflict precedence and each set's
        // canonical order. Every inspected element is cancellable.
        for element in endpoints.iter().chain(touched.iter()) {
            checkpoint()?;
            if read_set.contains(element) {
                return Ok(Some(("FG-LAW-FCW-READ-01", *element, seq)));
            }
        }
        for element in endpoints.iter().chain(touched.iter()) {
            checkpoint()?;
            if mutation_footprint.contains(element) {
                return Ok(Some(("FG-LAW-FCW-01", *element, seq)));
            }
        }
        Ok(None)
    }

    fn release_pin(&mut self) {
        if let Some(pin) = self.pin.take() {
            let _receipt = pin.abort();
        }
    }
}

#[cfg(test)]
mod completion_tests {
    include!("completion_tests.rs");
}

#[cfg(test)]
mod automatic_rebase_tests {
    include!("automatic_rebase_tests.rs");
}
