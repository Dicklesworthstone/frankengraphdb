//! End-to-end server acceptance tests for durable standing-query subscriptions
//! across full `Server` restarts, supervised recovery, Warden capability
//! verification, fail-closed continuity refusals, and concurrent throttled
//! subscriber backpressure (`Dicklesworthstone/frankengraphdb#7`).

use asupersync::net::TcpListener;
use asupersync::security::key::AuthKey;
use asupersync::{Budget, Cx};
use fgdb::{
    ContinuityRefusalReason, Database, DatabaseKeys, DurableResumeToken, DurableRetentionPolicy,
};
use fgdb_delta_types::catalog::{CatalogSymbol, SymbolCatalog};
use fgdb_delta_types::{LabelId, PropertyKeyId, SchemaEpoch};
use fgdb_gql::GraphSymbolKind;
use fgdb_protocol::body::{ExecuteMode, WireValue};
use fgdb_protocol::client::Client;
use fgdb_server::{
    DatabaseConfig, DatabaseStatus, Server, ServerLimits, Symbols, issue_token, issuer,
};
use fgdb_types::{CommitSeq, DatabaseSecurityNamespaceId, PurposeContexts};
use fgdb_warden::{CapabilityToken, Grant, QueryLimits, Restriction, Rights, Scope};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

static DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "fgdb-server-audit7-{label}-{}-{seq}-{nanos}",
        std::process::id()
    ))
}

fn keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0x81; 32],
        DatabaseSecurityNamespaceId([0x82; 32]),
        [0x83; 32],
    )
}

fn issuer_key() -> AuthKey {
    AuthKey::from_seed(9107)
}

fn symbols() -> Symbols {
    let mut symbols = Symbols::new();
    for (kind, name, id) in [
        (GraphSymbolKind::Label, "Person", 1),
        (GraphSymbolKind::Label, "Secret", 2),
        (GraphSymbolKind::Relation, "KNOWS", 1),
        (GraphSymbolKind::Property, "name", 1),
        (GraphSymbolKind::Property, "age", 2),
    ] {
        symbols.bind(kind, name, id).unwrap();
    }
    symbols
}

fn grant(rights: Rights) -> Grant {
    Grant {
        branch: fgdb_server::TRUNK.into(),
        labels: Scope::All,
        relations: Scope::All,
        properties: Scope::All,
        rights,
        limits: QueryLimits {
            max_nodes: 1_000_000,
            max_work: 100_000_000,
            max_rows: 1_000_000,
        },
        expires_at_ms: u64::MAX / 2,
    }
}

fn cap_token(policy_epoch: u64, grant: &Grant) -> (CapabilityToken, Vec<u8>) {
    let authority = issuer(issuer_key(), &keys(), policy_epoch).unwrap();
    let encoded = issue_token(&authority, grant).unwrap();
    let decoded = CapabilityToken::decode(&encoded).unwrap();
    (decoded, encoded)
}

fn run<F: core::future::Future<Output = ()>>(f: impl FnOnce(Cx) -> F) {
    let runtime = fgdb::runtime_builder().build().expect("production runtime");
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    runtime.block_on(f(root));
}

async fn open_server(
    cx: &Cx,
    path: &Path,
    policy_epoch: u64,
    retention: DurableRetentionPolicy,
) -> Arc<Server> {
    let mut config = DatabaseConfig::new("social", keys(), issuer_key());
    config.policy_epoch = policy_epoch;
    config.symbols = symbols();
    config.subscription_retention = retention;
    let mut server = Server::new(cx, ServerLimits::default()).unwrap();
    server.open_database(cx, path, config).await.unwrap();
    Arc::new(server)
}

struct ServingHost {
    server: Arc<Server>,
    addr: std::net::SocketAddr,
    task: asupersync::runtime::TaskHandle<()>,
}

impl ServingHost {
    async fn start(
        cx: &Cx,
        path: &Path,
        policy_epoch: u64,
        retention: DurableRetentionPolicy,
    ) -> Self {
        let server = open_server(cx, path, policy_epoch, retention).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::clone(&server);
        let task = cx
            .spawn(move |child| async move {
                let _ = srv.serve(&child, listener).await;
            })
            .unwrap();
        Self { server, addr, task }
    }

    async fn exec_write(&self, cx: &Cx, raw_token: &[u8], statement: &str) {
        let mut client = Client::connect(cx, self.addr, raw_token.to_vec())
            .await
            .unwrap();
        client.select(cx, "social").await.unwrap();
        client
            .execute(cx, ExecuteMode::Write, statement, vec![])
            .await
            .unwrap();
        client.close(cx).await.unwrap();
    }

    async fn full_query_bag(
        &self,
        cx: &Cx,
        raw_token: &[u8],
        statement: &str,
    ) -> BTreeMap<Vec<String>, i128> {
        let mut client = Client::connect(cx, self.addr, raw_token.to_vec())
            .await
            .unwrap();
        client.select(cx, "social").await.unwrap();
        let result = client
            .execute(cx, ExecuteMode::Read, statement, vec![])
            .await
            .unwrap();
        client.close(cx).await.unwrap();
        let mut bag = BTreeMap::new();
        for row in result.rows {
            let key: Vec<String> = row.iter().map(|v| format!("{v:?}")).collect();
            *bag.entry(key).or_insert(0) += 1;
        }
        bag
    }

    async fn stop(mut self, cx: &Cx) {
        self.server.shutdown().trigger();
        let _ = self.task.join(cx).await;
        self.server.finish_shutdown(cx).await;
    }
}

fn apply_entries(bag: &mut BTreeMap<Vec<String>, i128>, entries: &[(i128, Vec<WireValue>)]) {
    for (weight, row) in entries {
        let key: Vec<String> = row.iter().map(|v| format!("{v:?}")).collect();
        let next = bag.get(&key).copied().unwrap_or(0) + *weight;
        if next == 0 {
            bag.remove(&key);
        } else {
            bag.insert(key, next);
        }
    }
}

#[test]
fn served_process_loss_matrix_reopens_across_all_four_boundaries() {
    run(|cx| async move {
        let path = temp_dir("served-matrix");
        let contexts = PurposeContexts::narrow_runtime_root(&cx);
        drop(
            Database::create(&contexts.commit(), &path, keys())
                .await
                .unwrap(),
        );

        let (rw_cap, rw_raw) = cap_token(1, &grant(Rights::ReadWrite));
        let (r_cap, r_raw) = cap_token(1, &grant(Rights::Read));
        let sub_stmt = "SUBSCRIBE TO MATCH (p:Person) RETURN p.name AS name, p.age AS age";
        let read_stmt = "MATCH (p:Person) RETURN p.name AS name, p.age AS age";

        // Start server generation 1, seed initial data, subscribe durable & ACK.
        let host = ServingHost::start(&cx, &path, 1, DurableRetentionPolicy::default()).await;
        host.exec_write(&cx, &rw_raw, "CREATE (:Person {name: 'Ann', age: 30})")
            .await;

        let (mut sub, baseline, _init_tok) = host
            .server
            .subscribe_durable(&cx, "social", &r_cap, "srv_sub", sub_stmt, &[])
            .await
            .unwrap();
        assert!(baseline.batch.is_snapshot());
        let mut materialized = BTreeMap::new();
        apply_entries(&mut materialized, &baseline.entries);
        assert_eq!(
            materialized,
            host.full_query_bag(&cx, &r_raw, read_stmt).await
        );

        let ack1 = host
            .server
            .acknowledge_durable_subscription(&cx, &r_cap, &mut sub, baseline.batch.receipt())
            .await
            .unwrap();
        let mut token = ack1.resume_token;

        // Boundary (a): Terminate server BEFORE next commit.
        drop(sub);
        host.stop(&cx).await;

        let host = ServingHost::start(&cx, &path, 1, DurableRetentionPolicy::default()).await;
        let mut sub = host
            .server
            .resume_durable_subscription(&cx, "social", &r_cap, "srv_sub", sub_stmt, &[], &token)
            .await
            .unwrap();
        assert!(
            host.server
                .poll_durable_subscription(&cx, &r_cap, &mut sub)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            materialized,
            host.full_query_bag(&cx, &r_raw, read_stmt).await
        );

        // Boundary (b): Commit C2 via FGP, terminate server BEFORE delivery!
        host.exec_write(&cx, &rw_raw, "CREATE (:Person {name: 'Bob', age: 35})")
            .await;
        drop(sub);
        host.stop(&cx).await;

        let host = ServingHost::start(&cx, &path, 1, DurableRetentionPolicy::default()).await;
        let mut sub = host
            .server
            .resume_durable_subscription(&cx, "social", &r_cap, "srv_sub", sub_stmt, &[], &token)
            .await
            .unwrap();
        let d2 = host
            .server
            .poll_durable_subscription(&cx, &r_cap, &mut sub)
            .await
            .unwrap()
            .unwrap();
        assert!(!d2.batch.is_snapshot());
        apply_entries(&mut materialized, &d2.entries);
        assert_eq!(
            materialized,
            host.full_query_bag(&cx, &r_raw, read_stmt).await
        );
        let ack2 = host
            .server
            .acknowledge_durable_subscription(&cx, &r_cap, &mut sub, d2.batch.receipt())
            .await
            .unwrap();
        token = ack2.resume_token;

        // Boundary (c): Commit C3, DELIVER to subscriber, terminate server BEFORE ACK!
        host.exec_write(&cx, &rw_raw, "CREATE (:Person {name: 'Cara', age: 40})")
            .await;
        let d3_unacked = host
            .server
            .poll_durable_subscription(&cx, &r_cap, &mut sub)
            .await
            .unwrap()
            .unwrap();
        assert!(!d3_unacked.batch.is_snapshot());
        assert_eq!(d3_unacked.batch.frontier(), CommitSeq(3));
        drop(sub);
        host.stop(&cx).await;

        let host = ServingHost::start(&cx, &path, 1, DurableRetentionPolicy::default()).await;
        let mut sub = host
            .server
            .resume_durable_subscription(&cx, "social", &r_cap, "srv_sub", sub_stmt, &[], &token)
            .await
            .unwrap();
        let d3 = host
            .server
            .poll_durable_subscription(&cx, &r_cap, &mut sub)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(d3.batch.frontier(), CommitSeq(3));
        apply_entries(&mut materialized, &d3.entries);
        assert_eq!(
            materialized,
            host.full_query_bag(&cx, &r_raw, read_stmt).await
        );
        let ack3 = host
            .server
            .acknowledge_durable_subscription(&cx, &r_cap, &mut sub, d3.batch.receipt())
            .await
            .unwrap();
        token = ack3.resume_token;

        // Boundary (d): Terminate server AFTER durable ACK of C3!
        drop(sub);
        host.stop(&cx).await;

        let host = ServingHost::start(&cx, &path, 1, DurableRetentionPolicy::default()).await;
        assert_eq!(
            host.server.database_status(&cx, "social"),
            Some(DatabaseStatus::Ready { generation: 1 })
        );
        let mut sub = host
            .server
            .resume_durable_subscription(&cx, "social", &r_cap, "srv_sub", sub_stmt, &[], &token)
            .await
            .unwrap();
        // Zero duplicate redelivery of C3!
        assert!(
            host.server
                .poll_durable_subscription(&cx, &r_cap, &mut sub)
                .await
                .unwrap()
                .is_none()
        );
        // Subsequent live write C4 flows cleanly.
        host.exec_write(&cx, &rw_raw, "CREATE (:Person {name: 'Dan', age: 45})")
            .await;
        let d4 = host
            .server
            .poll_durable_subscription(&cx, &r_cap, &mut sub)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(d4.batch.frontier(), CommitSeq(4));
        apply_entries(&mut materialized, &d4.entries);
        assert_eq!(
            materialized,
            host.full_query_bag(&cx, &r_raw, read_stmt).await
        );
        let _ = host
            .server
            .acknowledge_durable_subscription(&cx, &r_cap, &mut sub, d4.batch.receipt())
            .await
            .unwrap();
        // Verify host worker reclaims dropped durable subscriptions cleanly!
        drop(sub);
        for _ in 0..50 {
            if host.server.subscription_counts(&cx, "social") == Some((0, 1)) {
                break;
            }
            asupersync::runtime::yield_now().await;
        }
        assert_eq!(host.server.subscription_counts(&cx, "social"), Some((0, 1)));
        let _ = rw_cap;
        host.stop(&cx).await;
    });
}

#[test]
fn served_fail_closed_continuity_refusals_across_restarts() {
    run(|cx| async move {
        let path = temp_dir("served-refusals");
        let contexts = PurposeContexts::narrow_runtime_root(&cx);
        drop(
            Database::create(&contexts.commit(), &path, keys())
                .await
                .unwrap(),
        );

        let (r_cap, _) = cap_token(1, &grant(Rights::Read));
        let (_, rw_raw) = cap_token(1, &grant(Rights::ReadWrite));
        let sub_stmt = "SUBSCRIBE TO MATCH (p:Person) RETURN p.name AS name, p.age AS age";

        let host = ServingHost::start(&cx, &path, 1, DurableRetentionPolicy::default()).await;
        host.exec_write(&cx, &rw_raw, "CREATE (:Person {name: 'Ann', age: 30})")
            .await;
        let (mut sub, base, init_tok) = host
            .server
            .subscribe_durable(&cx, "social", &r_cap, "guard_sub", sub_stmt, &[])
            .await
            .unwrap();
        let tok1 = host
            .server
            .acknowledge_durable_subscription(&cx, &r_cap, &mut sub, base.batch.receipt())
            .await
            .unwrap()
            .resume_token;
        drop(sub);

        // 1. Stale token -> ReplacementBaselineRequired(StaleResumeToken)
        let err = host
            .server
            .resume_durable_subscription(
                &cx,
                "social",
                &r_cap,
                "guard_sub",
                sub_stmt,
                &[],
                &init_tok,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err.replacement_baseline_required().map(|r| &r.reason),
            Some(ContinuityRefusalReason::StaleResumeToken { .. })
        ));

        // 2. Changed capability scope (attenuated to hide age) -> AuthorizationChanged
        let attenuated = r_cap
            .attenuate(Restriction::DenyProperties([PropertyKeyId(2)].into()))
            .unwrap();
        let err = host
            .server
            .resume_durable_subscription(
                &cx,
                "social",
                &attenuated,
                "guard_sub",
                sub_stmt,
                &[],
                &tok1,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err.replacement_baseline_required().map(|r| &r.reason),
            Some(ContinuityRefusalReason::AuthorizationChanged)
        ));

        // 3. Compacted history floor via Server::advance_standing_retention_floor -> HistoryCompacted
        host.exec_write(&cx, &rw_raw, "CREATE (:Person {name: 'Bob', age: 31})")
            .await;
        host.server
            .advance_standing_retention_floor(&cx, "social", CommitSeq(2))
            .await
            .unwrap();
        let slots = host
            .server
            .durable_standing_query_slot_paths(&cx, "social", "guard_sub")
            .await
            .unwrap();
        host.stop(&cx).await;

        let host = ServingHost::start(&cx, &path, 1, DurableRetentionPolicy::default()).await;
        let err = host
            .server
            .resume_durable_subscription(&cx, "social", &r_cap, "guard_sub", sub_stmt, &[], &tok1)
            .await
            .unwrap_err();
        assert!(matches!(
            err.replacement_baseline_required().map(|r| &r.reason),
            Some(ContinuityRefusalReason::HistoryCompacted {
                retention_floor: CommitSeq(2),
                ..
            })
        ));

        // 4. Policy epoch bump on restart -> AuthorizationChanged!
        let (mut sub2, base2, _) = host
            .server
            .subscribe_durable(&cx, "social", &r_cap, "guard_sub", sub_stmt, &[])
            .await
            .unwrap();
        let tok2 = host
            .server
            .acknowledge_durable_subscription(&cx, &r_cap, &mut sub2, base2.batch.receipt())
            .await
            .unwrap()
            .resume_token;
        drop(sub2);
        host.stop(&cx).await;

        let host_epoch2 =
            ServingHost::start(&cx, &path, 2, DurableRetentionPolicy::default()).await;
        let (r_cap_epoch2, _) = cap_token(2, &grant(Rights::Read));
        let err = host_epoch2
            .server
            .resume_durable_subscription(
                &cx,
                "social",
                &r_cap_epoch2,
                "guard_sub",
                sub_stmt,
                &[],
                &tok2,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err.replacement_baseline_required().map(|r| &r.reason),
            Some(ContinuityRefusalReason::AuthorizationChanged)
        ));
        host_epoch2.stop(&cx).await;

        // 5. Schema epoch change -> SchemaEpochChanged!
        {
            let mut db = Database::open(&contexts.commit(), &path, keys())
                .await
                .unwrap();
            let mut catalog = SymbolCatalog::default();
            catalog
                .bind("Person", CatalogSymbol::Label(LabelId(1)))
                .unwrap();
            db.register_symbols(&contexts.commit(), &catalog)
                .await
                .unwrap();
            assert_eq!(db.schema_epoch().unwrap(), SchemaEpoch(1));
        }
        let host = ServingHost::start(&cx, &path, 1, DurableRetentionPolicy::default()).await;
        let err = host
            .server
            .resume_durable_subscription(&cx, "social", &r_cap, "guard_sub", sub_stmt, &[], &tok2)
            .await
            .unwrap_err();
        assert!(matches!(
            err.replacement_baseline_required().map(|r| &r.reason),
            Some(ContinuityRefusalReason::SchemaEpochChanged {
                expected: SchemaEpoch(0),
                observed: SchemaEpoch(1),
            })
        ));

        // 6. Corrupted checkpoint slot file -> CorruptedCheckpoint!
        let mut raw = std::fs::read(&slots[0]).unwrap();
        raw[16] ^= 0x5a;
        std::fs::write(&slots[0], &raw).unwrap();
        let err = host
            .server
            .resume_durable_subscription(&cx, "social", &r_cap, "guard_sub", sub_stmt, &[], &tok2)
            .await
            .unwrap_err();
        assert!(matches!(
            err.replacement_baseline_required().map(|r| &r.reason),
            Some(ContinuityRefusalReason::CorruptedCheckpoint { .. })
        ));
        let _ = DurableResumeToken::decode(&tok2.encode()).unwrap();
        host.stop(&cx).await;
    });
}

#[test]
fn served_throttled_subscriber_concurrent_updates_bounded_state_and_zero_loss() {
    run(|cx| async move {
        let path = temp_dir("served-throttled");
        let contexts = PurposeContexts::narrow_runtime_root(&cx);
        drop(
            Database::create(&contexts.commit(), &path, keys())
                .await
                .unwrap(),
        );

        let retention = DurableRetentionPolicy::new(4, 32, 16_384, 1 << 20);
        let host = ServingHost::start(&cx, &path, 1, retention).await;
        let (r_cap, r_raw) = cap_token(1, &grant(Rights::Read));
        let (_, rw_raw) = cap_token(1, &grant(Rights::ReadWrite));
        let sub_stmt = "SUBSCRIBE TO MATCH (p:Person) RETURN p.name AS name, p.age AS age";
        let read_stmt = "MATCH (p:Person) RETURN p.name AS name, p.age AS age";

        host.exec_write(&cx, &rw_raw, "CREATE (:Person {name: 'Seed', age: 1})")
            .await;

        let (mut sub, base, _) = host
            .server
            .subscribe_durable(&cx, "social", &r_cap, "throttle_srv", sub_stmt, &[])
            .await
            .unwrap();
        let mut materialized = BTreeMap::new();
        apply_entries(&mut materialized, &base.entries);
        let mut token = host
            .server
            .acknowledge_durable_subscription(&cx, &r_cap, &mut sub, base.batch.receipt())
            .await
            .unwrap()
            .resume_token;

        // Run concurrent writes in bounded bursts while the subscriber stays
        // throttled (holding an unacked frame across concurrent writer commits).
        let addr = host.addr;
        let mut observed_deltas = 0usize;
        for wave in 0..4usize {
            let rw_token_clone = rw_raw.clone();
            let base_id = wave * 3 + 1;
            let mut writer_task = cx
                .spawn(move |child| async move {
                    let mut client = Client::connect(&child, addr, rw_token_clone).await.unwrap();
                    client.select(&child, "social").await.unwrap();
                    for offset in 0..3usize {
                        let id = base_id + offset;
                        client
                            .execute(
                                &child,
                                ExecuteMode::Write,
                                &format!("CREATE (:Person {{name: 'P{id}', age: {}}})", 10 + id),
                                vec![],
                            )
                            .await
                            .unwrap();
                    }
                    client.close(&child).await.unwrap();
                })
                .unwrap();

            // Wait until the first update of the wave becomes visible, hold it
            // unacked while concurrent writes finish!
            let pending = loop {
                if let Some(delivery) = host
                    .server
                    .poll_durable_subscription(&cx, &r_cap, &mut sub)
                    .await
                    .unwrap()
                {
                    break delivery;
                }
                asupersync::runtime::yield_now().await;
            };
            writer_task.join(&cx).await.unwrap();

            // Inspect backpressure while holding `pending` unacked!
            let bp = host
                .server
                .durable_subscription_backpressure(&cx, &r_cap, &sub)
                .await
                .unwrap();
            assert!(bp.pending_unacknowledged_frame);
            assert!(bp.backpressure_active);
            assert!(!bp.continuity_evicted);
            assert!(bp.retained_ticks <= retention.max_ticks);
            assert!(bp.retained_rows <= retention.max_rows);
            assert!(bp.retained_payload_units <= retention.max_payload_units);

            // Apply and durably ACK pending + remaining queued deltas in this wave!
            apply_entries(&mut materialized, &pending.entries);
            token = host
                .server
                .acknowledge_durable_subscription(&cx, &r_cap, &mut sub, pending.batch.receipt())
                .await
                .unwrap()
                .resume_token;
            observed_deltas += 1;

            while let Some(delta) = host
                .server
                .poll_durable_subscription(&cx, &r_cap, &mut sub)
                .await
                .unwrap()
            {
                apply_entries(&mut materialized, &delta.entries);
                token = host
                    .server
                    .acknowledge_durable_subscription(&cx, &r_cap, &mut sub, delta.batch.receipt())
                    .await
                    .unwrap()
                    .resume_token;
                observed_deltas += 1;
            }
            assert_eq!(
                materialized,
                host.full_query_bag(&cx, &r_raw, read_stmt).await
            );
        }
        assert_eq!(observed_deltas, 12);

        // Now overrun retention (7 concurrent commits > max_ticks = 4), prove
        // bounded retained state + fail-closed ReplacementBaselineRequired + reset!
        for i in 0..7usize {
            host.exec_write(
                &cx,
                &rw_raw,
                &format!("CREATE (:Person {{name: 'Burst{i}', age: {}}})", 100 + i),
            )
            .await;
        }
        let bp = host
            .server
            .durable_subscription_backpressure(&cx, &r_cap, &sub)
            .await
            .unwrap();
        assert!(bp.retained_ticks <= retention.max_ticks);
        assert!(bp.continuity_evicted);
        let err = host
            .server
            .poll_durable_subscription(&cx, &r_cap, &mut sub)
            .await
            .unwrap_err();
        assert!(matches!(
            err.replacement_baseline_required().map(|r| &r.reason),
            Some(ContinuityRefusalReason::RetentionLimitExceeded { max_ticks: 4, .. })
        ));

        let (replacement, _) = host
            .server
            .reset_durable_subscription(&cx, &r_cap, &mut sub)
            .await
            .unwrap();
        assert!(replacement.batch.is_snapshot());
        materialized.clear();
        apply_entries(&mut materialized, &replacement.entries);
        assert_eq!(
            materialized,
            host.full_query_bag(&cx, &r_raw, read_stmt).await
        );
        let _ = host
            .server
            .acknowledge_durable_subscription(&cx, &r_cap, &mut sub, replacement.batch.receipt())
            .await
            .unwrap();
        let _ = token;
        drop(sub);
        host.stop(&cx).await;
    });
}
