//! The served database's authoritative recovery owner (fgdb-t79am).
//!
//! One host-region child owns recovery, independently of client connections.
//! A write guard fences admission on Drop, including cancellation after D1/D2.
//! Recovery waits for admitted source operations, consumes the old writer, and
//! reopens through Chronicle. It never replays a client statement. A failed or
//! interrupted recovery leaves the slot fenced; there is no retry loop.

mod subscriptions;
pub(crate) use subscriptions::{OwnedDurableSubscription, OwnedSubscription};

use crate::commits::CommitSignal;
use asupersync::Cx;
use asupersync::runtime::TaskHandle;
use asupersync::sync::{Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use core::future::{Future, poll_fn};
use core::ops::{Deref, DerefMut};
use core::task::Poll;
use fgdb::{Database, DatabaseState, EmbeddedReadView, WeakEmbeddedReadView};
use fgdb_protocol::body::ErrorCode;
use fgdb_types::{CommitSeq, PurposeContexts};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock as GateLock};

/// Host diagnostics, never an unauthenticated network endpoint. Recovery
/// errors are retained for the operator; public requests get a uniform class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DatabaseStatus {
    Ready { generation: u64 },
    Recovering { generation: u64 },
    Fenced { generation: u64, reason: String },
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Ready,
    Recovering,
    Fenced,
}

struct State {
    phase: Phase,
    generation: u64,
    active: usize,
    stopping: bool,
    failure: Option<String>,
    /// A backup proved source loss while no mutable database guard was held.
    history_recovery_required: bool,
    published: Option<WeakEmbeddedReadView>,
    retired: Option<Box<subscriptions::Retirement>>,
    released_subscriptions: u64,
    beacon_indexes: Vec<crate::beacon::ConfiguredIndex>,
}

struct Gate {
    state: GateLock<State>,
    signal: Arc<CommitSignal>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unavailable {
    Recovering,
    Fenced,
    Stopping,
    Stale,
    ReadOnly,
}

impl Unavailable {
    pub(crate) fn code(self) -> ErrorCode {
        match self {
            Self::Recovering | Self::Stale => ErrorCode::DatabaseRecovering,
            Self::Fenced => ErrorCode::DatabaseUnavailable,
            Self::Stopping => ErrorCode::Draining,
            Self::ReadOnly => ErrorCode::Statement,
        }
    }

    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::Recovering => "database is recovering; retry with a new request",
            Self::Stale => "database generation changed; start a new statement or transaction",
            Self::Fenced => "database recovery failed; the database remains unavailable",
            Self::Stopping => "database is draining",
            Self::ReadOnly => "this database serves only buffered FGP reads",
        }
    }
}

impl core::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.message())
    }
}

fn current(state: &State, generation: u64) -> Result<(), Unavailable> {
    match state.phase {
        Phase::Recovering => Err(Unavailable::Recovering),
        Phase::Fenced => Err(Unavailable::Fenced),
        Phase::Ready if state.generation != generation => Err(Unavailable::Stale),
        Phase::Ready => Ok(()),
    }
}

/// An ephemeral generation fence, not a credential or a database reference.
/// Retained sessions and queued output keep their original value after reopen.
#[derive(Clone)]
pub(crate) struct Generation {
    gate: Arc<Gate>,
    value: u64,
}

impl Generation {
    pub(crate) fn watcher(&self) -> crate::commits::CommitWatcher {
        self.gate.signal.watcher()
    }

    pub(crate) fn check(&self) -> Result<(), Unavailable> {
        self.with_current(|| ())
    }

    /// Hold the lifecycle gate for one nonblocking transport poll. Recovery
    /// cannot invalidate the generation between its check and that poll's
    /// physical writes. The guard never survives Pending or an await.
    pub(crate) fn with_current<T>(&self, action: impl FnOnce() -> T) -> Result<T, Unavailable> {
        let state = self
            .gate
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        current(&state, self.value)?;
        Ok(action())
    }

    pub(crate) fn enter(&self) -> Result<Operation, Unavailable> {
        let mut state = self
            .gate
            .state
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        current(&state, self.value)?;
        if state.stopping {
            return Err(Unavailable::Stopping);
        }
        state.active = state.active.checked_add(1).ok_or(Unavailable::Fenced)?;
        Ok(Operation {
            generation: self.clone(),
        })
    }
}

/// One admitted source operation. This is separate from a pinned session:
/// an idle Bolt transaction cannot prevent recovery indefinitely.
pub(crate) struct Operation {
    generation: Generation,
}

impl Drop for Operation {
    fn drop(&mut self) {
        let empty = {
            let mut state = self
                .generation
                .gate
                .state
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            state.active -= 1;
            state.active == 0 && (state.phase != Phase::Ready || state.stopping)
        };
        if empty {
            self.generation.gate.signal.committed();
        }
    }
}

struct Shared {
    database: RwLock<Option<Database>>,
    gate: Arc<Gate>,
    subscriptions: Arc<AtomicUsize>,
    beacon_definitions: Vec<crate::BeaconIndexConfig>,
    capsule_donors: Option<(std::path::PathBuf, Vec<std::path::PathBuf>)>,
}

impl Shared {
    fn new(
        database: Option<Database>,
        signal: Arc<CommitSignal>,
        subscriptions: Arc<AtomicUsize>,
        beacon: crate::beacon::ConfiguredIndexes,
        capsule_donors: Option<(std::path::PathBuf, Vec<std::path::PathBuf>)>,
    ) -> Self {
        let published = database.as_ref().map(|database| {
            database
                .pinned_read_view()
                .expect("a newly opened served database is healthy")
                .downgrade()
        });
        Self {
            database: RwLock::new(database),
            gate: Arc::new(Gate {
                state: GateLock::new(State {
                    phase: Phase::Ready,
                    generation: 1,
                    active: 0,
                    stopping: false,
                    failure: None,
                    history_recovery_required: false,
                    published,
                    retired: None,
                    released_subscriptions: 0,
                    beacon_indexes: beacon.handles,
                }),
                signal,
            }),
            subscriptions,
            beacon_definitions: beacon.definitions,
            capsule_donors,
        }
    }

    /// The database borrow is held under the writer lock. Clone only the
    /// bounded handle/diagnostic registry and never retain the lifecycle lock
    /// across encoding or I/O. A failed derived save cannot fence base state.
    async fn checkpoint_beacon_indexes(
        &self,
        cx: &Cx,
        database: &mut Database,
        generation: u64,
        force: bool,
    ) -> Result<Vec<crate::BeaconCheckpointReport>, Unavailable> {
        let mut indexes = {
            let state = self
                .gate
                .state
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            current(&state, generation)?;
            state.beacon_indexes.clone()
        };
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        let reports = crate::beacon::checkpoint(
            &contexts.commit(),
            &contexts.query(),
            database,
            &mut indexes,
            force,
        )
        .await;
        let mut state = self
            .gate
            .state
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        current(&state, generation)?;
        state.beacon_indexes = indexes;
        Ok(reports)
    }

    fn fence(&self) {
        self.fence_generation(None);
    }

    fn fence_generation(&self, history_failure: Option<&Generation>) {
        let (changed, previous) = {
            let mut state = self
                .gate
                .state
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(generation) = history_failure {
                if !Arc::ptr_eq(&self.gate, &generation.gate)
                    || current(&state, generation.value).is_err()
                {
                    return;
                }
                state.history_recovery_required = true;
            }
            let changed = if state.phase != Phase::Ready {
                false
            } else if let Some(next) = state.generation.checked_add(1) {
                state.generation = next;
                state.phase = Phase::Recovering;
                true
            } else {
                state.phase = Phase::Fenced;
                state.failure = Some("database recovery generation exhausted".to_owned());
                true
            };
            (changed, state.published.take())
        };
        drop(previous);
        if changed {
            self.gate.signal.committed();
        }
    }

    fn failed(&self, reason: String) {
        let previous = {
            let mut state = self
                .gate
                .state
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            state.phase = Phase::Fenced;
            state.failure = Some(reason);
            state.published.take()
        };
        drop(previous);
        self.gate.signal.committed();
    }
}

/// A writable database owns one recovery task independently of listener count.
/// The task captures only Shared, never this owner or Server, so no Arc cycle
/// can retain an unopened listener's database. Drop stops/aborts its child;
/// ordinary shutdown joins it explicitly through stop_and_join.
/// The opening Cx must be the long-lived host region, not a request region.
pub(crate) struct DatabaseSlot {
    shared: Arc<Shared>,
    worker: Mutex<Option<TaskHandle<()>>>,
    fixed: Option<Box<crate::buffered::FixedBuffered>>,
}

impl DatabaseSlot {
    pub(crate) fn new(
        cx: &Cx,
        database: Database,
        signal: Arc<CommitSignal>,
        subscriptions: Arc<AtomicUsize>,
        beacon: crate::beacon::ConfiguredIndexes,
        capsule_donors: Option<(std::path::PathBuf, Vec<std::path::PathBuf>)>,
    ) -> Result<Self, crate::ServerError> {
        let shared = Arc::new(Shared::new(
            Some(database),
            signal,
            subscriptions,
            beacon,
            capsule_donors,
        ));
        let task_shared = Arc::clone(&shared);
        // Construct this before spawn, not on the child's first poll: a
        // cancelled/unadmitted task must fence its slot even if never polled.
        let task_exit = WorkerExit {
            shared: Arc::clone(&shared),
            finished: false,
        };
        let worker = cx
            .spawn(move |child| async move {
                recover(&child, task_shared, task_exit).await;
            })
            .map_err(|_| crate::ServerError::Spawn)?;
        Ok(Self {
            shared,
            worker: Mutex::new(Some(worker)),
            fixed: None,
        })
    }

    pub(crate) fn fixed(
        publication: crate::buffered::FixedBuffered,
        signal: Arc<CommitSignal>,
        subscriptions: Arc<AtomicUsize>,
    ) -> Self {
        let shared = Shared::new(
            None,
            signal,
            subscriptions,
            crate::beacon::ConfiguredIndexes {
                handles: Vec::new(),
                definitions: Vec::new(),
            },
            None,
        );
        Self {
            shared: Arc::new(shared),
            worker: Mutex::new(None),
            fixed: Some(Box::new(publication)),
        }
    }

    pub(crate) fn fixed_buffered(&self) -> Option<&crate::buffered::FixedBuffered> {
        self.fixed.as_deref()
    }

    pub(crate) async fn selected_frontier(
        &self,
        cx: &Cx,
    ) -> Result<(CommitSeq, Generation), Unavailable> {
        if let Some(fixed) = self.fixed_buffered() {
            cx.checkpoint().map_err(|_| Unavailable::Stopping)?;
            return Ok((fixed.publication.frontier(), self.generation()?));
        }
        let (view, generation) = self.read_view(cx).await?;
        Ok((view.frontier(), generation))
    }

    pub(crate) fn generation(&self) -> Result<Generation, Unavailable> {
        let state = self
            .shared
            .gate
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        current(&state, state.generation)?;
        if state.stopping {
            return Err(Unavailable::Stopping);
        }
        Ok(Generation {
            gate: Arc::clone(&self.shared.gate),
            value: state.generation,
        })
    }

    pub(crate) async fn beacon_status(
        &self,
        cx: &Cx,
    ) -> Result<Vec<crate::BeaconIndexStatus>, Unavailable> {
        cx.checkpoint().map_err(|_| Unavailable::Stopping)?;
        let database = self
            .shared
            .database
            .read(cx)
            .await
            .map_err(|_| Unavailable::Stopping)?;
        let state = self
            .shared
            .gate
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        // Trusted diagnostics may inspect a fully stopped healthy owner,
        // including its final checkpoint failures. The database read lock
        // pins the registry and graph together; no source operation or client
        // admission is created and recovery cannot replace either underneath.
        current(&state, state.generation)?;
        let database = database.as_ref().ok_or(Unavailable::Fenced)?;
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        state
            .beacon_indexes
            .iter()
            .map(|index| {
                database
                    .beacon_index_status(&contexts.query(), &index.handle)
                    .map(|status| crate::BeaconIndexStatus {
                        name: index.name.clone(),
                        status,
                        restoration: index.restoration,
                        checkpoint_sequence: index.checkpoint_sequence,
                        checkpoint_error: index.checkpoint_error.clone(),
                    })
                    .map_err(|_| Unavailable::Fenced)
            })
            .collect()
    }

    /// The trusted host's maintenance admission retains the operation guard.
    /// The writer lock serializes the checkpoint staging filename with every
    /// other save and pins each index together with its Chronicle frontier.
    pub(crate) async fn checkpoint_beacon_indexes(
        &self,
        cx: &Cx,
        force: bool,
    ) -> Result<Vec<crate::BeaconCheckpointReport>, Unavailable> {
        let mut database = self.write(cx).await?;
        let generation = database.generation.value;
        self.shared
            .checkpoint_beacon_indexes(cx, &mut database, generation, force)
            .await
    }

    pub(crate) fn enter(&self) -> Result<Operation, Unavailable> {
        self.generation()?.enter()
    }

    /// Pin one published graph/frontier and its recovery fence together.
    ///
    /// Throughout commit publication I/O the writer owns the old snapshot, so a
    /// read upgrades it without acquiring the writer's lock. A weak record
    /// alone does not force a history-sized metadata copy on every commit.
    /// If an otherwise unpinned snapshot is dissociated by Arc::make_mut,
    /// admission falls back to the existing database lock. The commit path
    /// dissociates it only in its final synchronous snapshot replacement, after
    /// the publication I/O. This is not a
    /// lock-free or universally nonblocking reader contract.
    pub(crate) async fn read_view(
        &self,
        cx: &Cx,
    ) -> Result<(EmbeddedReadView, Generation), Unavailable> {
        cx.checkpoint().map_err(|_| Unavailable::Stopping)?;
        let published = {
            let state = self
                .shared
                .gate
                .state
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            current(&state, state.generation)?;
            if state.stopping {
                return Err(Unavailable::Stopping);
            }
            state
                .published
                .as_ref()
                .and_then(WeakEmbeddedReadView::upgrade)
                .map(|view| {
                    (
                        view,
                        Generation {
                            gate: Arc::clone(&self.shared.gate),
                            value: state.generation,
                        },
                    )
                })
        };
        if let Some(published) = published {
            return Ok(published);
        }
        let guard = self.read(cx).await?;
        let view = guard.pinned_read_view().map_err(|_| Unavailable::Fenced)?;
        Ok((view, guard.generation()))
    }

    pub(crate) async fn read(&self, cx: &Cx) -> Result<ReadGuard<'_>, Unavailable> {
        let generation = self.generation()?;
        if self.fixed.is_some() {
            return Err(Unavailable::ReadOnly);
        }
        let guard = self
            .shared
            .database
            .read(cx)
            .await
            .map_err(|_| Unavailable::Stopping)?;
        generation.check()?;
        if guard.is_none() {
            return Err(Unavailable::Fenced);
        }
        Ok(ReadGuard { guard, generation })
    }

    pub(crate) async fn write(&self, cx: &Cx) -> Result<WriteGuard<'_>, Unavailable> {
        let generation = self.generation()?;
        if self.fixed.is_some() {
            return Err(Unavailable::ReadOnly);
        }
        let mut guard = self
            .shared
            .database
            .write(cx)
            .await
            .map_err(|_| Unavailable::Stopping)?;
        generation.check()?;
        if guard.is_none() {
            return Err(Unavailable::Fenced);
        }
        // Admission cannot race ahead of queued cleanup and mistake a cap on
        // live registrations for a lifetime cap. The host worker also drains
        // these obligations when no request follows a disconnect.
        self.shared.release_subscriptions(
            cx,
            guard.as_mut().expect("admitted database slot"),
            generation.value,
        )?;
        Ok(WriteGuard {
            guard,
            shared: &self.shared,
            generation,
        })
    }

    /// A classified source loss must invalidate all retained serving views
    /// before another await or caller cancellation can discard the evidence.
    /// The admitted operation pins this owner until the worker can take it;
    /// the originating generation prevents a late report fencing a successor.
    pub(crate) fn history_verification_failed(&self, generation: &Generation) {
        if self.fixed.is_none() {
            self.shared.fence_generation(Some(generation));
        }
    }

    pub(crate) fn status(&self) -> DatabaseStatus {
        let state = self
            .shared
            .gate
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        match state.phase {
            Phase::Ready if state.stopping => DatabaseStatus::Stopped,
            Phase::Ready => DatabaseStatus::Ready {
                generation: state.generation,
            },
            Phase::Recovering => DatabaseStatus::Recovering {
                generation: state.generation,
            },
            Phase::Fenced => DatabaseStatus::Fenced {
                generation: state.generation,
                reason: state
                    .failure
                    .clone()
                    .unwrap_or_else(|| "recovery worker unavailable".to_owned()),
            },
        }
    }

    fn stop(&self) {
        let previous = {
            let mut state = self
                .shared
                .gate
                .state
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            state.stopping = true;
            state.published.take()
        };
        // Weak views still own search-index pins. A retained generation fence
        // must not retain those allocations after this database stops, and
        // their final destruction must never run under the lifecycle gate.
        drop(previous);
        self.shared.gate.signal.committed();
    }

    pub(crate) async fn stop_and_join(&self, cx: &Cx) {
        self.stop();
        // Only the ownership handoff is masked. The guard is consumed in
        // the synchronous poll, before either lock waiting or join yields.
        // Cancellation must not strand the worker behind a cancelled lock.
        let handle = {
            let mut locking = core::pin::pin!(self.worker.lock(cx));
            poll_fn(|task| {
                cx.masked(|| {
                    locking
                        .as_mut()
                        .poll(task)
                        .map(|result| result.ok().and_then(|mut worker| worker.take()))
                })
            })
            .await
        };
        if let Some(mut handle) = handle {
            let _ = handle.join(cx).await;
        }
    }
}

impl Drop for DatabaseSlot {
    fn drop(&mut self) {
        self.stop();
        if let Ok(worker) = self.worker.try_lock()
            && let Some(handle) = worker.as_ref()
        {
            handle.abort();
        }
    }
}

pub(crate) struct ReadGuard<'a> {
    guard: RwLockReadGuard<'a, Option<Database>>,
    generation: Generation,
}
impl ReadGuard<'_> {
    pub(crate) fn generation(&self) -> Generation {
        self.generation.clone()
    }
}
impl Deref for ReadGuard<'_> {
    type Target = Database;
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("admitted database slot")
    }
}

pub(crate) struct WriteGuard<'a> {
    guard: RwLockWriteGuard<'a, Option<Database>>,
    shared: &'a Shared,
    generation: Generation,
}
impl WriteGuard<'_> {
    pub(crate) fn generation(&self) -> Generation {
        self.generation.clone()
    }
}
impl Deref for WriteGuard<'_> {
    type Target = Database;
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("admitted database slot")
    }
}
impl DerefMut for WriteGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().expect("admitted database slot")
    }
}
impl Drop for WriteGuard<'_> {
    fn drop(&mut self) {
        let Some(database) = self.guard.as_ref() else {
            self.shared.fence();
            return;
        };
        if !matches!(database.state(), DatabaseState::Healthy { .. }) {
            // Publish the fence before releasing the write lock. A waiting
            // request cannot acquire this old handle through the gap.
            self.shared.fence();
            return;
        }
        // A healthy write publishes its read generation before releasing the
        // writer lock. A refusing or read-only operation refreshes the same
        // view, including maintained search pins at an unchanged frontier.
        let published = database
            .pinned_read_view()
            .expect("healthy database")
            .downgrade();
        let previous = {
            let mut state = self
                .shared
                .gate
                .state
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            if state.stopping || current(&state, self.generation.value).is_err() {
                return;
            }
            state.published.replace(published)
        };
        drop(previous);
    }
}

struct WorkerExit {
    shared: Arc<Shared>,
    finished: bool,
}
impl Drop for WorkerExit {
    fn drop(&mut self) {
        if !self.finished {
            self.shared
                .failed("authoritative recovery worker was interrupted".to_owned());
        }
    }
}

#[derive(Clone, Copy)]
enum Maintenance {
    Recover,
    Retire(u64),
    Stop,
}

async fn recover(cx: &Cx, shared: Arc<Shared>, mut exit: WorkerExit) {
    let mut watcher = shared.gate.signal.watcher();
    loop {
        let needed = poll_fn(|task| {
            loop {
                if cx.checkpoint().is_err() {
                    return Poll::Ready(Maintenance::Stop);
                }
                {
                    let state = shared
                        .gate
                        .state
                        .read()
                        .unwrap_or_else(PoisonError::into_inner);
                    if state.phase == Phase::Recovering && state.active == 0 {
                        return Poll::Ready(Maintenance::Recover);
                    }
                    if state.phase == Phase::Ready && state.retired.is_some() {
                        return Poll::Ready(Maintenance::Retire(state.generation));
                    }
                    if state.active == 0 && (state.stopping || state.phase == Phase::Fenced) {
                        return Poll::Ready(Maintenance::Stop);
                    }
                }
                if !watcher.poll_changed(task) {
                    return Poll::Pending;
                }
            }
        })
        .await;
        if matches!(needed, Maintenance::Stop) {
            // Graceful drain has stopped admission and waited for every
            // admitted source operation. Persist healthy derived indexes on
            // this already-owned worker, independently of graph commit
            // outcomes. Cancellation or a fenced generation does not start
            // checkpoint work, and a save failure never changes base state.
            if cx.checkpoint().is_ok() {
                let generation = {
                    let state = shared
                        .gate
                        .state
                        .read()
                        .unwrap_or_else(PoisonError::into_inner);
                    (state.stopping && state.phase == Phase::Ready && state.active == 0)
                        .then_some(state.generation)
                };
                if let Some(generation) = generation
                    && let Ok(mut guard) = shared.database.write(cx).await
                    && let Some(database) = guard.as_mut()
                    && matches!(database.state(), DatabaseState::Healthy { .. })
                {
                    let _ = shared
                        .checkpoint_beacon_indexes(cx, database, generation, false)
                        .await;
                }
            }
            exit.finished = cx.checkpoint().is_ok();
            return;
        }
        if let Maintenance::Retire(generation) = needed {
            let Ok(mut guard) = shared.database.write(cx).await else {
                return;
            };
            let ready = {
                let state = shared
                    .gate
                    .state
                    .read()
                    .unwrap_or_else(PoisonError::into_inner);
                current(&state, generation).is_ok()
            };
            if ready {
                let Some(database) = guard.as_mut() else {
                    shared.failed("subscription cleanup has no database handle".to_owned());
                    exit.finished = true;
                    return;
                };
                if let Err(error) = shared.release_subscriptions(cx, database, generation) {
                    exit.finished = error == Unavailable::Fenced;
                    return;
                }
            }
            // A writer may have fenced the generation while this task waited
            // for its lock. Re-evaluate recovery instead of touching new state.
            continue;
        }
        let candidate = match shared.database.write(cx).await {
            Ok(mut guard) => guard.take(),
            Err(_) => return,
        };
        let Some(mut candidate) = candidate else {
            shared.failed("authoritative recovery has no database handle".to_owned());
            exit.finished = true;
            return;
        };
        let history_recovery_required = shared
            .gate
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .history_recovery_required;
        if history_recovery_required {
            candidate.require_history_recovery();
        }
        let contexts = PurposeContexts::narrow_runtime_root(cx);
        let rebuild_indexes = !matches!(candidate.state(), DatabaseState::Healthy { .. });
        let recovery = match shared.capsule_donors.as_ref() {
            Some((primary, fallbacks)) => {
                let sources = fgdb_chronicle::commit::donor::CapsuleDonors::with_fallbacks(
                    primary, fallbacks,
                )
                .expect("served donor configuration was validated at startup");
                candidate
                    .recover_with_capsule_donors(&contexts.commit(), &contexts.repl(), sources)
                    .await
            }
            None => candidate
                .recover_authoritatively(&contexts.commit())
                .await
                .map_err(fgdb::CapsuleRecoveryError::Open),
        };
        let mut recovered = match recovery {
            Ok(database) => database,
            Err(error) => {
                shared.failed(error.to_string());
                exit.finished = true;
                return;
            }
        };
        let beacon_indexes = if rebuild_indexes {
            match crate::beacon::register(
                &contexts.commit(),
                &contexts.query(),
                &mut recovered,
                &shared.beacon_definitions,
            )
            .await
            {
                Ok(handles) => handles,
                Err(error) => {
                    shared.failed(error.to_string());
                    exit.finished = true;
                    return;
                }
            }
        } else {
            shared
                .gate
                .state
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .beacon_indexes
                .clone()
        };
        let Ok(mut guard) = shared.database.write(cx).await else {
            return;
        };
        let published = recovered
            .pinned_read_view()
            .expect("recovery returns a healthy database")
            .downgrade();
        *guard = Some(recovered);
        // The old registry was consumed. Clear its queued obligations before
        // making the replacement available; late old drops cannot refund it.
        let (previous, retired) = {
            let mut state = shared
                .gate
                .state
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let released = shared.subscriptions.swap(0, Ordering::AcqRel);
            state.released_subscriptions =
                state.released_subscriptions.saturating_add(released as u64);
            let retired = state.retired.take();
            state.beacon_indexes = beacon_indexes;
            state.history_recovery_required = false;
            state.phase = Phase::Ready;
            let previous = if state.stopping {
                state.published.take()
            } else {
                state.published.replace(published)
            };
            (previous, retired)
        };
        drop((previous, retired));
        drop(guard);
        shared.gate.signal.committed();
    }
}

#[cfg(test)]
pub(crate) mod tests;
