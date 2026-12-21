//! Served durable standing-query subscription execution over `fgdb`'s
//! authenticated dual-slot durable checkpoints and Warden capabilities.

use super::*;
use crate::recovery::{DatabaseStatus, OwnedDurableSubscription};
use fgdb::{
    DurableAckReceipt, DurableBackpressureStatus, DurableResumeToken, DurableSubscriptionConfig,
    DurableSubscriptionError, ReplacementBaselineRequired, SubscriptionReceipt,
};
use fgdb_types::CommitSeq;

/// One completely admitted and wire-converted batch from a served durable
/// standing-query subscription.
pub struct DurableDelivery {
    pub batch: Arc<SubscriptionBatch>,
    pub entries: Vec<(i128, Vec<WireValue>)>,
}

impl core::fmt::Debug for DurableDelivery {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DurableDelivery")
            .field("frontier", &self.batch.frontier())
            .field("snapshot", &self.batch.is_snapshot())
            .field("entry_count", &self.entries.len())
            .finish()
    }
}

/// Live handle to a served durable standing-query subscription.
///
/// Dropping this handle retires its in-memory private circuit via the served
/// database's host recovery worker while preserving the authenticated dual-slot
/// checkpoint on disk for later resume.
pub struct ServedDurableSubscription {
    pub(crate) database_name: String,
    pub(crate) consumer: OwnedDurableSubscription,
    pub(crate) columns: Vec<String>,
    pub(crate) generation: Generation,
    pub(crate) scope: PlannerPredicates,
    pub(crate) admitted: QueryLimits,
}

impl core::fmt::Debug for ServedDurableSubscription {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServedDurableSubscription")
            .field("database_name", &self.database_name)
            .field("subscription_id", &self.subscription_id())
            .field("subscription_generation", &self.subscription_generation())
            .field("checkpoint_generation", &self.checkpoint_generation())
            .field("acknowledged_frontier", &self.acknowledged_frontier())
            .finish_non_exhaustive()
    }
}

impl ServedDurableSubscription {
    #[must_use]
    pub fn database_name(&self) -> &str {
        &self.database_name
    }

    #[must_use]
    pub fn subscription_id(&self) -> Option<&str> {
        self.consumer.subscription_id()
    }

    #[must_use]
    pub fn columns(&self) -> &[String] {
        &self.columns
    }

    #[must_use]
    pub fn subscription_generation(&self) -> Option<u64> {
        self.consumer.subscription_generation()
    }

    #[must_use]
    pub fn checkpoint_generation(&self) -> Option<u64> {
        self.consumer.checkpoint_generation()
    }

    #[must_use]
    pub fn acknowledged_frontier(&self) -> Option<CommitSeq> {
        self.consumer.acknowledged_frontier()
    }

    #[must_use]
    pub fn resume_token(&self) -> Option<&DurableResumeToken> {
        self.consumer.current_resume_token()
    }

    /// Close this in-memory handle and transfer its private circuit to the
    /// host retirement worker while keeping its durable on-disk checkpoint.
    pub fn close(&mut self) {
        self.consumer.close();
    }
}

/// Typed error surface for served durable standing-query operations.
#[derive(Debug)]
pub enum ServedDurableError {
    UnknownDatabase(String),
    Refusal { code: ErrorCode, message: String },
    ReplacementBaselineRequired(ReplacementBaselineRequired),
    Durable(DurableSubscriptionError),
    Unavailable(DatabaseStatus),
}

impl ServedDurableError {
    #[must_use]
    pub fn replacement_baseline_required(&self) -> Option<&ReplacementBaselineRequired> {
        match self {
            Self::ReplacementBaselineRequired(req) => Some(req),
            Self::Durable(DurableSubscriptionError::ReplacementBaselineRequired(req)) => Some(req),
            _ => None,
        }
    }

    #[must_use]
    pub fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Refusal { code, .. } => Some(*code),
            _ => None,
        }
    }
}

impl core::fmt::Display for ServedDurableError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnknownDatabase(name) => write!(f, "database {name:?} is not served"),
            Self::Refusal { code, message } => write!(f, "{}: {message}", code.name()),
            Self::ReplacementBaselineRequired(req) => req.fmt(f),
            Self::Durable(error) => error.fmt(f),
            Self::Unavailable(status) => write!(f, "database is unavailable: {status:?}"),
        }
    }
}

impl core::error::Error for ServedDurableError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::ReplacementBaselineRequired(req) => Some(req),
            Self::Durable(error) => Some(error),
            _ => None,
        }
    }
}

impl From<Refusal> for ServedDurableError {
    fn from(refusal: Refusal) -> Self {
        Self::Refusal {
            code: refusal.code,
            message: refusal.message,
        }
    }
}

impl From<DurableSubscriptionError> for ServedDurableError {
    fn from(error: DurableSubscriptionError) -> Self {
        match error {
            DurableSubscriptionError::ReplacementBaselineRequired(req) => {
                Self::ReplacementBaselineRequired(req)
            }
            DurableSubscriptionError::Subscription(sub_err) => Self::from(Refusal::from(sub_err)),
            DurableSubscriptionError::Subscribe(sub_err) => Self::from(subscribe_refusal(sub_err)),
            other => Self::Durable(other),
        }
    }
}

fn map_unavailable(db: &Served, error: Unavailable) -> ServedDurableError {
    match error {
        Unavailable::Recovering | Unavailable::Fenced | Unavailable::Stopping => {
            ServedDurableError::Unavailable(db.db.status())
        }
        other => ServedDurableError::from(Refusal::from(other)),
    }
}

pub(crate) async fn subscribe_durable(
    cx: &Cx,
    db: &Served,
    database_name: &str,
    token: &CapabilityToken,
    subscription_id: &str,
    statement: &str,
    parameters: &[(String, WireValue)],
) -> Result<
    (
        ServedDurableSubscription,
        DurableDelivery,
        DurableResumeToken,
    ),
    ServedDurableError,
> {
    let _operation = db.db.enter().map_err(|e| map_unavailable(db, e))?;
    let now = unix_millis();
    let capability = db
        .authority
        .verify_at(token, TRUNK, now)
        .map_err(authorization)?;
    let mut permit = capability
        .begin_read_at(TRUNK, now)
        .map_err(authorization)?;
    refuse_element_identity(statement)?;
    let scope = capability.predicates().clone();
    let limits = scope.limits();
    let registration_work = db
        .query_policy
        .evaluator
        .max_work_units
        .min(limits.max_work);
    permit
        .charge_work_at(now, registration_work)
        .map_err(authorization)?;
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let query = crate::query_cx(&contexts);
    let commit = contexts.commit();
    let mut preparation = Work {
        cx: &query,
        remaining: registration_work,
        scratch: db.query_policy.evaluator.max_scratch_entries,
        scale: 4,
    };
    preparation.charge(1)?;
    preparation.bytes(statement.len())?;
    for (name, value) in parameters {
        preparation.bytes(name.len())?;
        preparation.argument(value)?;
    }

    let mut guard = db.db.write(cx).await.map_err(|e| map_unavailable(db, e))?;
    let generation = guard.generation();
    permit.checkpoint_at(unix_millis()).map_err(authorization)?;
    let gql_params = db
        .parameters(parameters)
        .map_err(|error| Refusal::new(ErrorCode::Statement, error.to_string()))?;
    let gql_params = db
        .statement_clock
        .capture_parameters(&query, statement, &gql_params)
        .map_err(statement_time_refusal)?;
    let lowered = fgdb_gql::GqlMapArgumentText::lower_fields(statement, &gql_params);
    let (text, gql_params) = lowered
        .as_ref()
        .map_or((statement, gql_params.as_ref()), |(lowered, derived)| {
            (lowered.text(), derived)
        });
    let symbols = guard
        .symbol_catalog()
        .map_err(|error| query_refusal(QueryError::Read(error)))
        .and_then(|catalog| {
            db.symbols.with_catalog(catalog).map_err(|_| {
                Refusal::new(
                    ErrorCode::Conflict,
                    "configured symbol bindings conflict with the selected catalog",
                )
            })
        })?;
    permit.checkpoint_at(unix_millis()).map_err(authorization)?;
    checkpoint(&query)?;
    generation.check().map_err(|e| map_unavailable(db, e))?;

    let prepared = PreparedNativeRead::prepare_subscription(&query, text, gql_params, symbols)
        .map_err(subscribe_refusal)?;
    let (nodes, source_width) = prepared
        .subscription_footprint_authorized(&query, gql_params, &scope)
        .map_err(native_refusal)?;
    let reservation = reserve_with_retention(
        db.query_policy,
        limits,
        preparation.remaining,
        preparation.scratch,
        nodes,
        source_width,
        db.subscription_retention.as_replay_limits(),
    )?;
    permit
        .charge_nodes_at(unix_millis(), reservation.nodes)
        .map_err(authorization)?;
    if db
        .subscriptions
        .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
            (count < db.max_subscriptions).then_some(count + 1)
        })
        .is_err()
    {
        return Err(Refusal::new(
            ErrorCode::Budget,
            "this database's live subscription registration limit is reached",
        )
        .into());
    }
    let mut registration = Registration {
        count: &db.subscriptions,
        accepted: false,
    };

    let config = DurableSubscriptionConfig::new(
        subscription_id,
        reservation.setup.maintenance,
        reservation.setup.delivery,
    )
    .with_retention(db.subscription_retention)
    .with_authority_commitment(db.authority_commitment);

    let (mut durable, batch, resume_token) = prepared
        .subscribe_durable(
            &mut guard,
            &commit,
            &query,
            text,
            gql_params,
            Some(&scope),
            config,
        )
        .await?;

    let delivery_result = (|| {
        let rows = check_rows(&batch, row_limit(db.query_policy, limits))?;
        permit
            .charge_rows_at(unix_millis(), rows)
            .map_err(authorization)?;
        let mut work = Work {
            cx: &query,
            remaining: reservation.wire_work,
            scratch: reservation.wire_scratch,
            scale: 1,
        };
        let columns = durable.columns().to_vec();
        work.bytes(columns.len())?;
        for name in &columns {
            work.bytes(name.len())?;
        }
        let entries = wire_entries(&batch, &mut work)?;
        permit.checkpoint_at(unix_millis()).map_err(authorization)?;
        checkpoint(&query)?;
        generation.check().map_err(Refusal::from)?;
        Ok::<_, Refusal>((columns, DurableDelivery { batch, entries }))
    })();

    let (columns, delivery) = match delivery_result {
        Ok(ok) => ok,
        Err(refusal) => {
            let _ = durable.close_and_release_for_shutdown(&mut guard, &query);
            return Err(refusal.into());
        }
    };

    let consumer = generation.own_durable_subscription(durable);
    registration.accepted = true;
    Ok((
        ServedDurableSubscription {
            database_name: database_name.to_owned(),
            consumer,
            columns,
            generation,
            scope,
            admitted: limits,
        },
        delivery,
        resume_token,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn resume_durable(
    cx: &Cx,
    db: &Served,
    database_name: &str,
    token: &CapabilityToken,
    subscription_id: &str,
    statement: &str,
    parameters: &[(String, WireValue)],
    resume_token: &DurableResumeToken,
) -> Result<ServedDurableSubscription, ServedDurableError> {
    let _operation = db.db.enter().map_err(|e| map_unavailable(db, e))?;
    let now = unix_millis();
    let capability = db
        .authority
        .verify_at(token, TRUNK, now)
        .map_err(authorization)?;
    let mut permit = capability
        .begin_read_at(TRUNK, now)
        .map_err(authorization)?;
    refuse_element_identity(statement)?;
    let scope = capability.predicates().clone();
    let limits = scope.limits();
    let registration_work = db
        .query_policy
        .evaluator
        .max_work_units
        .min(limits.max_work);
    permit
        .charge_work_at(now, registration_work)
        .map_err(authorization)?;
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let query = crate::query_cx(&contexts);
    let commit = contexts.commit();
    let mut preparation = Work {
        cx: &query,
        remaining: registration_work,
        scratch: db.query_policy.evaluator.max_scratch_entries,
        scale: 4,
    };
    preparation.charge(1)?;
    preparation.bytes(statement.len())?;
    for (name, value) in parameters {
        preparation.bytes(name.len())?;
        preparation.argument(value)?;
    }

    let mut guard = db.db.write(cx).await.map_err(|e| map_unavailable(db, e))?;
    let generation = guard.generation();
    permit.checkpoint_at(unix_millis()).map_err(authorization)?;
    let gql_params = db
        .parameters(parameters)
        .map_err(|error| Refusal::new(ErrorCode::Statement, error.to_string()))?;
    let gql_params = db
        .statement_clock
        .capture_parameters(&query, statement, &gql_params)
        .map_err(statement_time_refusal)?;
    let lowered = fgdb_gql::GqlMapArgumentText::lower_fields(statement, &gql_params);
    let (text, gql_params) = lowered
        .as_ref()
        .map_or((statement, gql_params.as_ref()), |(lowered, derived)| {
            (lowered.text(), derived)
        });
    let symbols = guard
        .symbol_catalog()
        .map_err(|error| query_refusal(QueryError::Read(error)))
        .and_then(|catalog| {
            db.symbols.with_catalog(catalog).map_err(|_| {
                Refusal::new(
                    ErrorCode::Conflict,
                    "configured symbol bindings conflict with the selected catalog",
                )
            })
        })?;
    permit.checkpoint_at(unix_millis()).map_err(authorization)?;
    checkpoint(&query)?;
    generation.check().map_err(|e| map_unavailable(db, e))?;

    let prepared = PreparedNativeRead::prepare_subscription(&query, text, gql_params, symbols)
        .map_err(subscribe_refusal)?;
    let (nodes, source_width) = prepared
        .subscription_footprint_authorized(&query, gql_params, &scope)
        .map_err(native_refusal)?;
    let reservation = reserve_with_retention(
        db.query_policy,
        limits,
        preparation.remaining,
        preparation.scratch,
        nodes,
        source_width,
        db.subscription_retention.as_replay_limits(),
    )?;
    permit
        .charge_nodes_at(unix_millis(), reservation.nodes)
        .map_err(authorization)?;
    if db
        .subscriptions
        .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
            (count < db.max_subscriptions).then_some(count + 1)
        })
        .is_err()
    {
        return Err(Refusal::new(
            ErrorCode::Budget,
            "this database's live subscription registration limit is reached",
        )
        .into());
    }
    let mut registration = Registration {
        count: &db.subscriptions,
        accepted: false,
    };

    let config = DurableSubscriptionConfig::new(
        subscription_id,
        reservation.setup.maintenance,
        reservation.setup.delivery,
    )
    .with_retention(db.subscription_retention)
    .with_authority_commitment(db.authority_commitment);

    let durable = prepared
        .resume_durable(
            &mut guard,
            &commit,
            &query,
            text,
            gql_params,
            Some(&scope),
            config,
            resume_token,
        )
        .await?;

    let columns = durable.columns().to_vec();
    let consumer = generation.own_durable_subscription(durable);
    registration.accepted = true;
    Ok(ServedDurableSubscription {
        database_name: database_name.to_owned(),
        consumer,
        columns,
        generation,
        scope,
        admitted: limits,
    })
}

pub(crate) async fn poll_durable(
    cx: &Cx,
    db: &Served,
    token: &CapabilityToken,
    subscription: &mut ServedDurableSubscription,
) -> Result<Option<DurableDelivery>, ServedDurableError> {
    let _operation = subscription
        .generation
        .enter()
        .map_err(|e| map_unavailable(db, e))?;
    let now = unix_millis();
    let capability = db
        .authority
        .verify_at(token, TRUNK, now)
        .map_err(authorization)?;
    let mut permit = capability
        .begin_read_at(TRUNK, now)
        .map_err(authorization)?;
    if !capability
        .predicates()
        .same_graph_scope(&subscription.scope)
    {
        return Err(Refusal::new(
            ErrorCode::PermissionDenied,
            "a durable subscription poll cannot change the registered capability graph scope",
        )
        .into());
    }
    let current = capability.predicates().limits();
    let limits = QueryLimits {
        max_nodes: current.max_nodes.min(subscription.admitted.max_nodes),
        max_work: current.max_work.min(subscription.admitted.max_work),
        max_rows: current.max_rows.min(subscription.admitted.max_rows),
    };
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let query = crate::query_cx(&contexts);
    let maximum = db
        .query_policy
        .evaluator
        .max_work_units
        .min(limits.max_work);
    let share = maximum / 3;
    let native_work = share / 2;
    let scratch = (db.query_policy.evaluator.max_scratch_entries / 3).min(share - native_work);
    if native_work == 0 || scratch == 0 {
        return Err(budget().into());
    }
    permit
        .charge_work_at(now, share * 3)
        .map_err(authorization)?;
    let mut policy = db.query_policy;
    policy.evaluator.max_work_units = native_work;
    policy.evaluator.max_scratch_entries = scratch;
    policy.rows = GqlExecutionBudget::new(0, row_limit(db.query_policy, limits));

    let guard = db.db.read(cx).await.map_err(|e| map_unavailable(db, e))?;
    subscription
        .generation
        .check()
        .map_err(|e| map_unavailable(db, e))?;
    permit.checkpoint_at(unix_millis()).map_err(authorization)?;

    let batch =
        subscription
            .consumer
            .poll(&guard, &query, db.subscription_max_coalesced_ticks, policy)?;
    let Some(batch) = batch else {
        permit.checkpoint_at(unix_millis()).map_err(authorization)?;
        return Ok(None);
    };
    let rows = check_rows(&batch, policy.rows.max_result_rows().unwrap_or(u64::MAX))?;
    permit
        .charge_rows_at(unix_millis(), rows)
        .map_err(authorization)?;
    let entries = wire_entries(
        &batch,
        &mut Work {
            cx: &query,
            remaining: share,
            scratch,
            scale: 1,
        },
    )?;
    permit.checkpoint_at(unix_millis()).map_err(authorization)?;
    checkpoint(&query)?;
    subscription
        .generation
        .check()
        .map_err(|e| map_unavailable(db, e))?;
    Ok(Some(DurableDelivery { batch, entries }))
}

pub(crate) async fn acknowledge_durable(
    cx: &Cx,
    db: &Served,
    token: &CapabilityToken,
    subscription: &mut ServedDurableSubscription,
    receipt: &SubscriptionReceipt,
) -> Result<DurableAckReceipt, ServedDurableError> {
    let _operation = subscription
        .generation
        .enter()
        .map_err(|e| map_unavailable(db, e))?;
    let now = unix_millis();
    let capability = db
        .authority
        .verify_at(token, TRUNK, now)
        .map_err(authorization)?;
    let mut permit = capability
        .begin_read_at(TRUNK, now)
        .map_err(authorization)?;
    if !capability
        .predicates()
        .same_graph_scope(&subscription.scope)
    {
        return Err(Refusal::new(
            ErrorCode::PermissionDenied,
            "a durable subscription acknowledgement cannot change the registered capability graph scope",
        )
        .into());
    }
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let commit = contexts.commit();
    let guard = db.db.read(cx).await.map_err(|e| map_unavailable(db, e))?;
    subscription
        .generation
        .check()
        .map_err(|e| map_unavailable(db, e))?;
    permit.checkpoint_at(unix_millis()).map_err(authorization)?;
    subscription
        .consumer
        .acknowledge_durable(&guard, &commit, receipt)
        .await
        .map_err(ServedDurableError::from)
}

pub(crate) async fn reset_durable(
    cx: &Cx,
    db: &Served,
    token: &CapabilityToken,
    subscription: &mut ServedDurableSubscription,
) -> Result<(DurableDelivery, DurableResumeToken), ServedDurableError> {
    let _operation = subscription
        .generation
        .enter()
        .map_err(|e| map_unavailable(db, e))?;
    let now = unix_millis();
    let capability = db
        .authority
        .verify_at(token, TRUNK, now)
        .map_err(authorization)?;
    let mut permit = capability
        .begin_read_at(TRUNK, now)
        .map_err(authorization)?;
    if !capability
        .predicates()
        .same_graph_scope(&subscription.scope)
    {
        return Err(Refusal::new(
            ErrorCode::PermissionDenied,
            "a durable subscription reset cannot change the registered capability graph scope",
        )
        .into());
    }
    let current = capability.predicates().limits();
    let limits = QueryLimits {
        max_nodes: current.max_nodes.min(subscription.admitted.max_nodes),
        max_work: current.max_work.min(subscription.admitted.max_work),
        max_rows: current.max_rows.min(subscription.admitted.max_rows),
    };
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let query = crate::query_cx(&contexts);
    let commit = contexts.commit();
    let maximum = db
        .query_policy
        .evaluator
        .max_work_units
        .min(limits.max_work);
    let share = maximum / 3;
    let scratch = (db.query_policy.evaluator.max_scratch_entries / 3).min(share);
    if share == 0 || scratch == 0 {
        return Err(budget().into());
    }
    permit
        .charge_work_at(now, share * 3)
        .map_err(authorization)?;

    let mut guard = db.db.write(cx).await.map_err(|e| map_unavailable(db, e))?;
    subscription
        .generation
        .check()
        .map_err(|e| map_unavailable(db, e))?;
    permit.checkpoint_at(unix_millis()).map_err(authorization)?;

    let (batch, resume_token) = subscription
        .consumer
        .reset_to_replacement_baseline(&mut guard, &commit, &query)
        .await?;

    let rows = check_rows(&batch, row_limit(db.query_policy, limits))?;
    permit
        .charge_rows_at(unix_millis(), rows)
        .map_err(authorization)?;
    let entries = wire_entries(
        &batch,
        &mut Work {
            cx: &query,
            remaining: share,
            scratch,
            scale: 1,
        },
    )?;
    permit.checkpoint_at(unix_millis()).map_err(authorization)?;
    checkpoint(&query)?;
    subscription
        .generation
        .check()
        .map_err(|e| map_unavailable(db, e))?;
    Ok((DurableDelivery { batch, entries }, resume_token))
}

pub(crate) async fn backpressure_durable(
    cx: &Cx,
    db: &Served,
    token: &CapabilityToken,
    subscription: &ServedDurableSubscription,
) -> Result<DurableBackpressureStatus, ServedDurableError> {
    let _operation = subscription
        .generation
        .enter()
        .map_err(|e| map_unavailable(db, e))?;
    let now = unix_millis();
    let capability = db
        .authority
        .verify_at(token, TRUNK, now)
        .map_err(authorization)?;
    let mut permit = capability
        .begin_read_at(TRUNK, now)
        .map_err(authorization)?;
    if !capability
        .predicates()
        .same_graph_scope(&subscription.scope)
    {
        return Err(Refusal::new(
            ErrorCode::PermissionDenied,
            "a durable subscription status check cannot change the registered capability graph scope",
        )
        .into());
    }
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    let query = crate::query_cx(&contexts);
    let guard = db.db.read(cx).await.map_err(|e| map_unavailable(db, e))?;
    subscription
        .generation
        .check()
        .map_err(|e| map_unavailable(db, e))?;
    permit.checkpoint_at(unix_millis()).map_err(authorization)?;
    subscription
        .consumer
        .backpressure_status(&guard, &query)
        .map_err(ServedDurableError::from)
}
