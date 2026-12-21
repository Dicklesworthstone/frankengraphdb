//! End-to-end acceptance tests for durable graph catalog DDL, branch isolation,
//! explicit revision selectors, 3-way merge conflicts, moved bases, retained
//! snapshots across drops, crash recovery on both sides of publication, Warden
//! authorization, quoted identifiers, strings/comments, unsupported hosts,
//! statement byte offsets, and atomic multi-statement refusal (issue #9).

#![forbid(unsafe_code)]

use asupersync::Budget;
use asupersync::security::key::AuthKey;
use fgdb::{
    CatalogCrashPoint, CatalogExecutionOutcome, CatalogMergeConflictKind, DatabaseKeys,
    GraphCatalog, GraphCatalogError, QueryResult,
};
use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId, SchemaEpoch};
use fgdb_gql::algebra::GraphValue;
use fgdb_gql::{
    CatalogDdlErrorKind, GqlHostCapabilities, GqlParameters, GqlQueryPolicy,
    GqlUnsupportedConstructKind, GraphAggregateValue, GraphSymbol, GraphSymbolKind,
};
use fgdb_types::{CanonicalScalar, DatabaseSecurityNamespaceId, PurposeContexts};
use fgdb_warden::{Authority, Error as AuthError, Grant, QueryLimits, Rights, Scope};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

const NS: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([0x91; 32]);
const OTHER_NS: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([0x92; 32]);
const REL_KNOWS: RelationId = RelationId(1);

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_catalog_dir(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("fgdb-issue9-{}-{}-{label}", std::process::id(), id))
}

fn keys() -> DatabaseKeys {
    DatabaseKeys::new([0x31; 32], NS, [0x42; 32])
}

fn policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(10_000, 10_000, 5_000_000, 5_000_000)
}

fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Label, "Person") => Some(GraphSymbol::Label(LabelId(1))),
        (GraphSymbolKind::Relation, "KNOWS") => Some(GraphSymbol::Relation(REL_KNOWS)),
        (GraphSymbolKind::Property, "name") => Some(GraphSymbol::Property(PropertyKeyId(1))),
        (GraphSymbolKind::Property, "born") => Some(GraphSymbol::Property(PropertyKeyId(2))),
        (GraphSymbolKind::Property, "note") => Some(GraphSymbol::Property(PropertyKeyId(3))),
        _ => None,
    }
}

fn authority(seed: u64, namespace: DatabaseSecurityNamespaceId) -> Authority {
    Authority::new(
        AuthKey::from_seed(seed),
        namespace,
        "catalog-authority",
        SchemaEpoch(0),
        1,
    )
    .expect("authority")
}

fn grant_for(branch_scope: &str, rights: Rights) -> Grant {
    let mut grant = Grant::read_only(
        branch_scope,
        10_000,
        QueryLimits {
            max_nodes: 10_000,
            max_work: 5_000_000,
            max_rows: 10_000,
        },
    );
    grant.rights = rights;
    grant.labels = Scope::All;
    grant.relations = Scope::All;
    grant.properties = Scope::All;
    grant
}

fn extract_name_born(outcome: CatalogExecutionOutcome) -> Vec<(String, i64)> {
    let rows = match outcome {
        CatalogExecutionOutcome::Rows {
            result: QueryResult::Rows { rows, .. },
            ..
        } => Some(rows),
        _ => None,
    }
    .expect("expected Rows outcome");
    rows.into_iter()
        .map(|row| {
            let name = match &row[0] {
                GraphAggregateValue::Value(GraphValue::Scalar(CanonicalScalar::Text(s))) => {
                    Some(s.as_str().to_owned())
                }
                _ => None,
            }
            .expect("expected Text name cell");
            let born = match &row[1] {
                GraphAggregateValue::Value(GraphValue::Scalar(CanonicalScalar::Int(i))) => Some(*i),
                _ => None,
            }
            .expect("expected Int born cell");
            (name, born)
        })
        .collect()
}

fn run_on_disk<F, Fut>(test: F)
where
    F: FnOnce(PurposeContexts) -> Fut,
    Fut: core::future::Future<Output = ()>,
{
    let runtime = fgdb::runtime_builder().build().expect("runtime");
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    runtime.block_on(test(contexts));
}

#[test]
fn create_graph_insert_branch_mutate_reopen_and_merge_lifecycle() {
    run_on_disk(|ctx| async move {
        let dir = temp_catalog_dir("lifecycle");
        let params = GqlParameters::new();

        let (trunk_pre_merge_seq, what_if_pre_edit_seq) = {
            let mut catalog = GraphCatalog::create(&ctx.commit(), &dir, keys())
                .await
                .expect("create catalog");

            // Create graph `social` and insert two people on `social@trunk`.
            catalog
                .execute_gql(
                    &ctx.txn(),
                    &ctx.query(),
                    &ctx.commit(),
                    "CREATE GRAPH social; \
                     AT BRANCH social@trunk CREATE (:Person {name: 'Ada', born: 1815}), (:Person {name: 'Charles', born: 1791})",
                    &params,
                    symbols,
                    REL_KNOWS,
                    policy(),
                )
                .await
                .expect("create social + seed trunk");

            let trunk_info = catalog
                .branch_info("social", "trunk")
                .expect("social@trunk");
            let trunk_seq = trunk_info.published_seq;

            // Fork `what_if` from `social@trunk` at its explicit revision.
            catalog
                .execute_gql(
                    &ctx.txn(),
                    &ctx.query(),
                    &ctx.commit(),
                    &format!(
                        "CREATE BRANCH what_if FROM social@trunk AT SEQ {}",
                        trunk_seq.0
                    ),
                    &params,
                    symbols,
                    REL_KNOWS,
                    policy(),
                )
                .await
                .expect("create branch what_if");

            let what_if_initial_seq = catalog
                .branch_info("social", "what_if")
                .expect("social@what_if")
                .published_seq;

            // Mutate ONLY `social@what_if` (update Ada and insert Grace).
            catalog
                .execute_gql(
                    &ctx.txn(),
                    &ctx.query(),
                    &ctx.commit(),
                    "MATCH (p:Person {name: 'Ada'}) AT BRANCH social@what_if SET p.born = 1816; \
                     AT BRANCH social@what_if CREATE (:Person {name: 'Grace', born: 1906})",
                    &params,
                    symbols,
                    REL_KNOWS,
                    policy(),
                )
                .await
                .expect("mutate what_if only");

            // Query BOTH views before reopen.
            let trunk_rows = extract_name_born(
                catalog
                    .query_gql(
                        &ctx.commit(),
                        &ctx.query(),
                        "MATCH (p:Person) AT BRANCH social@trunk RETURN p.name AS name, p.born AS born ORDER BY name",
                        &params,
                        symbols,
                        policy(),
                    )
                    .await
                    .expect("query trunk"),
            );
            assert_eq!(
                trunk_rows,
                vec![("Ada".to_owned(), 1815), ("Charles".to_owned(), 1791)]
            );

            let branch_rows = extract_name_born(
                catalog
                    .query_gql(
                        &ctx.commit(),
                        &ctx.query(),
                        "MATCH (p:Person) AT BRANCH social@what_if RETURN p.name AS name, p.born AS born ORDER BY name",
                        &params,
                        symbols,
                        policy(),
                    )
                    .await
                    .expect("query what_if"),
            );
            assert_eq!(
                branch_rows,
                vec![
                    ("Ada".to_owned(), 1816),
                    ("Charles".to_owned(), 1791),
                    ("Grace".to_owned(), 1906),
                ]
            );

            // Explicit historical revision selector on `what_if` still sees pre-edit state!
            let hist_rows = extract_name_born(
                catalog
                    .query_gql(
                        &ctx.commit(),
                        &ctx.query(),
                        &format!(
                            "MATCH (p:Person) AT BRANCH social@what_if AT SEQ {} RETURN p.name AS name, p.born AS born ORDER BY name",
                            what_if_initial_seq.0
                        ),
                        &params,
                        symbols,
                        policy(),
                    )
                    .await
                    .expect("query what_if at initial seq"),
            );
            assert_eq!(
                hist_rows,
                vec![("Ada".to_owned(), 1815), ("Charles".to_owned(), 1791)]
            );

            (trunk_seq, what_if_initial_seq)
        };

        // Reopen cleanly from durable storage; original revision must be unchanged
        // until a permitted merge executes.
        {
            let mut reopened = GraphCatalog::open(&ctx.commit(), &dir, keys())
                .await
                .expect("reopen catalog");
            assert!(reopened.graph_names().contains(&"social".to_owned()));
            assert_eq!(
                reopened
                    .branch_info("social", "trunk")
                    .expect("trunk")
                    .published_seq,
                trunk_pre_merge_seq
            );

            let trunk_after_reopen = extract_name_born(
                reopened
                    .query_gql(
                        &ctx.commit(),
                        &ctx.query(),
                        "MATCH (p:Person) AT BRANCH social@trunk RETURN p.name AS name, p.born AS born ORDER BY name",
                        &params,
                        symbols,
                        policy(),
                    )
                    .await
                    .expect("query trunk after reopen"),
            );
            assert_eq!(
                trunk_after_reopen,
                vec![("Ada".to_owned(), 1815), ("Charles".to_owned(), 1791)]
            );

            // An unauthorized read-only token MUST be denied MERGE BRANCH.
            let auth = authority(1, NS);
            let ro_token = auth
                .issue_at(&grant_for("social@trunk", Rights::Read), 10)
                .expect("ro token");
            let denied = reopened
                .execute_gql_authorized(
                    &ctx.txn(),
                    &ctx.query(),
                    &ctx.commit(),
                    &auth,
                    &ro_token,
                    "MERGE BRANCH social@what_if INTO social@trunk",
                    &params,
                    symbols,
                    REL_KNOWS,
                    policy(),
                    || 10,
                )
                .await;
            assert!(
                matches!(denied, Err(GraphCatalogError::Authorization(_))),
                "read-only token must not merge: {denied:?}"
            );

            // Now perform the permitted merge against the exact expected base!
            reopened
                .execute_gql(
                    &ctx.txn(),
                    &ctx.query(),
                    &ctx.commit(),
                    &format!(
                        "MERGE BRANCH social@what_if INTO social@trunk AT BASE {}",
                        trunk_pre_merge_seq.0
                    ),
                    &params,
                    symbols,
                    REL_KNOWS,
                    policy(),
                )
                .await
                .expect("permitted merge");

            // Check historical revision selector on `what_if` still works.
            let hist_after_merge = extract_name_born(
                reopened
                    .query_gql(
                        &ctx.commit(),
                        &ctx.query(),
                        &format!(
                            "MATCH (p:Person) AT BRANCH social@what_if AT SEQ {} RETURN p.name AS name, p.born AS born ORDER BY name",
                            what_if_pre_edit_seq.0
                        ),
                        &params,
                        symbols,
                        policy(),
                    )
                    .await
                    .expect("hist query"),
            );
            assert_eq!(
                hist_after_merge,
                vec![("Ada".to_owned(), 1815), ("Charles".to_owned(), 1791)]
            );
        }

        // Reopen a second time after merge and prove both merged head AND pre-merge
        // historical revision on `social@trunk` are durable!
        let final_open = GraphCatalog::open(&ctx.commit(), &dir, keys())
            .await
            .expect("reopen after merge");
        let merged_rows = extract_name_born(
            final_open
                .query_gql(
                    &ctx.commit(),
                    &ctx.query(),
                    "MATCH (p:Person) AT BRANCH social@trunk RETURN p.name AS name, p.born AS born ORDER BY name",
                    &params,
                    symbols,
                    policy(),
                )
                .await
                .expect("query merged trunk"),
        );
        assert_eq!(
            merged_rows,
            vec![
                ("Ada".to_owned(), 1816),
                ("Charles".to_owned(), 1791),
                ("Grace".to_owned(), 1906),
            ]
        );
        let pre_merge_rows = extract_name_born(
            final_open
                .query_gql(
                    &ctx.commit(),
                    &ctx.query(),
                    &format!(
                        "MATCH (p:Person) AT BRANCH social@trunk AT SEQ {} RETURN p.name AS name, p.born AS born ORDER BY name",
                        trunk_pre_merge_seq.0
                    ),
                    &params,
                    symbols,
                    policy(),
                )
                .await
                .expect("query pre-merge revision on trunk"),
        );
        assert_eq!(
            pre_merge_rows,
            vec![("Ada".to_owned(), 1815), ("Charles".to_owned(), 1791)]
        );
    });
}

#[test]
fn race_conflicts_moved_base_drop_retained_snapshot_and_crash_recovery() {
    run_on_disk(|ctx| async move {
        let dir = temp_catalog_dir("conflicts-crash");
        let params = GqlParameters::new();

        let mut catalog = GraphCatalog::create(&ctx.commit(), &dir, keys())
            .await
            .expect("create catalog");

        catalog
            .execute_gql(
                &ctx.txn(),
                &ctx.query(),
                &ctx.commit(),
                "CREATE GRAPH social; \
                 AT BRANCH social@trunk CREATE (:Person {name: 'Ada', born: 1815}), (:Person {name: 'Charles', born: 1791}); \
                 CREATE BRANCH b1 FROM social@trunk; \
                 CREATE BRANCH b2 FROM social@trunk",
                &params,
                symbols,
                REL_KNOWS,
                policy(),
            )
            .await
            .expect("seed graph and two branches");

        // 1. Create conflicts (duplicate graph & duplicate branch).
        let dup_graph = catalog
            .execute_gql(
                &ctx.txn(),
                &ctx.query(),
                &ctx.commit(),
                "CREATE GRAPH social",
                &params,
                symbols,
                REL_KNOWS,
                policy(),
            )
            .await;
        assert!(matches!(
            dup_graph,
            Err(GraphCatalogError::GraphAlreadyExists { ref graph, offset: 0 }) if graph == "social"
        ));
        let dup_branch = catalog
            .execute_gql(
                &ctx.txn(),
                &ctx.query(),
                &ctx.commit(),
                "CREATE BRANCH b1 FROM social@trunk",
                &params,
                symbols,
                REL_KNOWS,
                policy(),
            )
            .await;
        assert!(matches!(
            dup_branch,
            Err(GraphCatalogError::BranchAlreadyExists { ref branch, offset: 0, .. }) if branch == "b1"
        ));

        let original_trunk_seq = catalog
            .branch_info("social", "trunk")
            .expect("trunk")
            .published_seq;

        // 2. Incompatible concurrent edits on b1 and b2 against the same vertex property.
        catalog
            .execute_gql(
                &ctx.txn(),
                &ctx.query(),
                &ctx.commit(),
                "MATCH (p:Person {name: 'Ada'}) AT BRANCH social@b1 SET p.born = 1816; \
                 MATCH (p:Person {name: 'Ada'}) AT BRANCH social@b2 SET p.born = 1899",
                &params,
                symbols,
                REL_KNOWS,
                policy(),
            )
            .await
            .expect("diverge b1 and b2");

        // Merge b1 into trunk first (succeeds and advances trunk).
        catalog
            .execute_gql(
                &ctx.txn(),
                &ctx.query(),
                &ctx.commit(),
                "MERGE BRANCH social@b1 INTO social@trunk",
                &params,
                symbols,
                REL_KNOWS,
                policy(),
            )
            .await
            .expect("merge b1");

        let moved_trunk_seq = catalog
            .branch_info("social", "trunk")
            .expect("trunk")
            .published_seq;
        assert!(moved_trunk_seq > original_trunk_seq);
        let gen_before_conflicts = catalog.generation();

        // 3a. Merge b2 with explicit stale AT BASE -> MergeBaseMoved, zero visibility change.
        let moved_err = catalog
            .execute_gql(
                &ctx.txn(),
                &ctx.query(),
                &ctx.commit(),
                &format!(
                    "MERGE BRANCH social@b2 INTO social@trunk AT BASE {}",
                    original_trunk_seq.0
                ),
                &params,
                symbols,
                REL_KNOWS,
                policy(),
            )
            .await;
        assert!(matches!(
            moved_err,
            Err(GraphCatalogError::MergeBaseMoved {
                expected_base,
                actual_base,
                ..
            }) if expected_base == original_trunk_seq && actual_base == moved_trunk_seq
        ));

        // 3b. Merge b2 without AT BASE against moved trunk with conflicting edit -> MergeConflict!
        let conflict_err = catalog
            .execute_gql(
                &ctx.txn(),
                &ctx.query(),
                &ctx.commit(),
                "MERGE BRANCH social@b2 INTO social@trunk",
                &params,
                symbols,
                REL_KNOWS,
                policy(),
            )
            .await;
        let conflicts = match conflict_err {
            Err(GraphCatalogError::MergeConflict { conflicts, .. }) => Some(conflicts),
            _ => None,
        }
        .expect("expected MergeConflict");
        assert!(
            conflicts
                .iter()
                .any(|c| matches!(c, CatalogMergeConflictKind::VertexPropertyConflict { .. })),
            "expected VertexPropertyConflict, got {conflicts:?}"
        );
        assert_eq!(catalog.generation(), gen_before_conflicts);
        let trunk_after_conflict = extract_name_born(
            catalog
                .query_gql(
                    &ctx.commit(),
                    &ctx.query(),
                    "MATCH (p:Person) AT BRANCH social@trunk RETURN p.name AS name, p.born AS born ORDER BY name",
                    &params,
                    symbols,
                    policy(),
                )
                .await
                .expect("query trunk"),
        );
        assert_eq!(
            trunk_after_conflict,
            vec![("Ada".to_owned(), 1816), ("Charles".to_owned(), 1791)]
        );

        // 3c. Optimistic concurrency race across two handles (`ConcurrentModification`).
        let stale_gen = catalog.generation();
        let mut racer = GraphCatalog::open(&ctx.commit(), &dir, keys())
            .await
            .expect("open second handle");
        racer
            .execute_gql(
                &ctx.txn(),
                &ctx.query(),
                &ctx.commit(),
                "CREATE GRAPH racer_winner",
                &params,
                symbols,
                REL_KNOWS,
                policy(),
            )
            .await
            .expect("racer wins");
        let stale_loser = catalog
            .execute_gql_if_generation(
                &ctx.txn(),
                &ctx.query(),
                &ctx.commit(),
                stale_gen,
                "CREATE GRAPH racer_loser",
                &params,
                symbols,
                REL_KNOWS,
                policy(),
            )
            .await;
        assert!(matches!(
            stale_loser,
            Err(GraphCatalogError::ConcurrentModification { expected_generation, actual_generation })
                if expected_generation == stale_gen && actual_generation == stale_gen + 1
        ));

        // Refresh our handle to the winner's generation.
        let mut catalog = GraphCatalog::open(&ctx.commit(), &dir, keys())
            .await
            .expect("reopen refreshed");
        assert!(catalog.graph_names().contains(&"racer_winner".to_owned()));
        assert!(!catalog.graph_names().contains(&"racer_loser".to_owned()));

        // 4. Drop with retained snapshot & live reader lease.
        let retained_snap = catalog
            .pin_branch_snapshot(&ctx.commit(), "social", "b2", None)
            .await
            .expect("pin snapshot on b2");
        assert_eq!(catalog.active_readers("social", "b2"), 1);

        // DROP BRANCH ... RESTRICT refuses while live reader is pinned.
        let restricted = catalog
            .execute_gql(
                &ctx.txn(),
                &ctx.query(),
                &ctx.commit(),
                "DROP BRANCH social@b2 RESTRICT",
                &params,
                symbols,
                REL_KNOWS,
                policy(),
            )
            .await;
        assert!(matches!(
            restricted,
            Err(GraphCatalogError::LiveReadersActive {
                active_readers: 1,
                ..
            })
        ));

        // Non-RESTRICT DROP removes the live branch name while preserving the
        // retained snapshot's immutable backing data.
        let drop_outcome = catalog
            .execute_gql(
                &ctx.txn(),
                &ctx.query(),
                &ctx.commit(),
                "DROP BRANCH social@b2",
                &params,
                symbols,
                REL_KNOWS,
                policy(),
            )
            .await
            .expect("drop b2 with retained snapshot");
        let affected = match drop_outcome {
            CatalogExecutionOutcome::CatalogUpdated { affected, .. } => Some(affected),
            _ => None,
        }
        .expect("expected CatalogUpdated");
        assert_eq!(affected[0].retained_readers, 1);
        assert!(catalog.branch_info("social", "b2").is_none());
        let after_drop_lookup = catalog
            .query_gql(
                &ctx.commit(),
                &ctx.query(),
                "MATCH (p:Person) AT BRANCH social@b2 RETURN p.name AS name, p.born AS born",
                &params,
                symbols,
                policy(),
            )
            .await;
        assert!(matches!(
            after_drop_lookup,
            Err(GraphCatalogError::BranchNotFound { ref branch, .. }) if branch == "b2"
        ));

        // Retained snapshot STILL serves its exact pre-drop rows cleanly!
        let snap_res = retained_snap
            .query(
                &ctx.query(),
                "MATCH (p:Person) RETURN p.name AS name, p.born AS born ORDER BY name",
                &params,
                symbols,
                policy(),
            )
            .expect("retained snapshot query after DROP BRANCH");
        let snap_rows = extract_name_born(CatalogExecutionOutcome::Rows {
            graph: retained_snap.graph().to_owned(),
            branch: retained_snap.branch().to_owned(),
            revision: retained_snap.revision(),
            catalog_generation: retained_snap.catalog_generation(),
            result: snap_res,
        });
        assert_eq!(
            snap_rows,
            vec![("Ada".to_owned(), 1899), ("Charles".to_owned(), 1791)]
        );
        drop(retained_snap);
        assert_eq!(catalog.active_readers("social", "b2"), 0);

        // 5. Crash recovery on BOTH sides of catalog publication.
        // 5a. BeforeSlotWrite: shadow DB is written, catalog slot NOT updated -> zero visibility.
        catalog.arm_crash_point(Some(CatalogCrashPoint::BeforeSlotWrite));
        let pre_crash = catalog
            .execute_gql(
                &ctx.txn(),
                &ctx.query(),
                &ctx.commit(),
                "CREATE GRAPH pre_crash_g; AT BRANCH pre_crash_g@trunk CREATE (:Person {name: 'Ghost', born: 2001})",
                &params,
                symbols,
                REL_KNOWS,
                policy(),
            )
            .await;
        assert!(matches!(
            pre_crash,
            Err(GraphCatalogError::InjectedCrash(
                CatalogCrashPoint::BeforeSlotWrite
            ))
        ));
        drop(catalog);
        let mut recovered = GraphCatalog::open(&ctx.commit(), &dir, keys())
            .await
            .expect("recover after BeforeSlotWrite");
        assert!(!recovered.graph_names().contains(&"pre_crash_g".to_owned()));

        // 5b. TornSlotWrite: inactive slot half-written -> BLAKE3 MAC rejects torn slot!
        recovered.arm_crash_point(Some(CatalogCrashPoint::TornSlotWrite));
        let torn_crash = recovered
            .execute_gql(
                &ctx.txn(),
                &ctx.query(),
                &ctx.commit(),
                "CREATE GRAPH torn_g; AT BRANCH torn_g@trunk CREATE (:Person {name: 'Torn', born: 2002})",
                &params,
                symbols,
                REL_KNOWS,
                policy(),
            )
            .await;
        assert!(matches!(
            torn_crash,
            Err(GraphCatalogError::InjectedCrash(
                CatalogCrashPoint::TornSlotWrite
            ))
        ));
        drop(recovered);
        let mut recovered = GraphCatalog::open(&ctx.commit(), &dir, keys())
            .await
            .expect("recover after TornSlotWrite");
        assert!(!recovered.graph_names().contains(&"torn_g".to_owned()));

        // 5c. AfterSlotPublish: slot synced before crash -> BOTH catalog AND data survive atomically!
        recovered.arm_crash_point(Some(CatalogCrashPoint::AfterSlotPublish));
        let post_crash = recovered
            .execute_gql(
                &ctx.txn(),
                &ctx.query(),
                &ctx.commit(),
                "CREATE GRAPH post_crash_g; AT BRANCH post_crash_g@trunk CREATE (:Person {name: 'Durable', born: 2026})",
                &params,
                symbols,
                REL_KNOWS,
                policy(),
            )
            .await;
        assert!(matches!(
            post_crash,
            Err(GraphCatalogError::InjectedCrash(
                CatalogCrashPoint::AfterSlotPublish
            ))
        ));
        drop(recovered);
        let recovered = GraphCatalog::open(&ctx.commit(), &dir, keys())
            .await
            .expect("recover after AfterSlotPublish");
        assert!(recovered.graph_names().contains(&"post_crash_g".to_owned()));
        let durable_rows = extract_name_born(
            recovered
                .query_gql(
                    &ctx.commit(),
                    &ctx.query(),
                    "MATCH (p:Person) AT BRANCH post_crash_g@trunk RETURN p.name AS name, p.born AS born",
                    &params,
                    symbols,
                    policy(),
                )
                .await
                .expect("query durable post-crash graph"),
        );
        assert_eq!(durable_rows, vec![("Durable".to_owned(), 2026)]);
    });
}

#[test]
fn permission_denial_quoted_names_strings_comments_unsupported_host_offsets_and_atomicity() {
    run_on_disk(|ctx| async move {
        let dir = temp_catalog_dir("security-syntax");
        let params = GqlParameters::new();

        let mut catalog = GraphCatalog::create(&ctx.commit(), &dir, keys())
            .await
            .expect("create catalog");

        // 1. Permission denials via Warden (wrong namespace, expired, read-only, wrong branch scope).
        let auth = authority(77, NS);
        let wrong_ns_auth = authority(78, OTHER_NS);
        let wrong_ns_token = wrong_ns_auth
            .issue_at(&grant_for("sec@trunk", Rights::ReadWrite), 10)
            .expect("wrong ns");
        assert!(matches!(
            catalog
                .execute_gql_authorized(
                    &ctx.txn(),
                    &ctx.query(),
                    &ctx.commit(),
                    &wrong_ns_auth,
                    &wrong_ns_token,
                    "CREATE GRAPH sec",
                    &params,
                    symbols,
                    REL_KNOWS,
                    policy(),
                    || 10,
                )
                .await,
            Err(GraphCatalogError::Authorization(AuthError::WrongAuthority))
        ));

        let expired_token = auth
            .issue_at(&grant_for("sec@trunk", Rights::ReadWrite), 10)
            .expect("expired");
        assert!(matches!(
            catalog
                .execute_gql_authorized(
                    &ctx.txn(),
                    &ctx.query(),
                    &ctx.commit(),
                    &auth,
                    &expired_token,
                    "CREATE GRAPH sec",
                    &params,
                    symbols,
                    REL_KNOWS,
                    policy(),
                    || 20_000,
                )
                .await,
            Err(GraphCatalogError::Authorization(AuthError::Expired))
        ));

        let ro_token = auth
            .issue_at(&grant_for("sec@trunk", Rights::Read), 10)
            .expect("ro");
        assert!(matches!(
            catalog
                .execute_gql_authorized(
                    &ctx.txn(),
                    &ctx.query(),
                    &ctx.commit(),
                    &auth,
                    &ro_token,
                    "CREATE GRAPH sec",
                    &params,
                    symbols,
                    REL_KNOWS,
                    policy(),
                    || 10,
                )
                .await,
            Err(GraphCatalogError::Authorization(
                AuthError::PermissionDenied
            ))
        ));

        // Permitted graph creation on `sec@trunk`.
        let sec_trunk_rw = auth
            .issue_at(&grant_for("sec@trunk", Rights::ReadWrite), 10)
            .expect("sec trunk rw");
        catalog
            .execute_gql_authorized(
                &ctx.txn(),
                &ctx.query(),
                &ctx.commit(),
                &auth,
                &sec_trunk_rw,
                "CREATE GRAPH sec; AT BRANCH sec@trunk CREATE (:Person {name: 'Ada', born: 1815})",
                &params,
                symbols,
                REL_KNOWS,
                policy(),
                || 10,
            )
            .await
            .expect("authorized create sec + seed");

        // A token scoped to `sec@other` cannot read or write `sec@trunk` or drop `sec`.
        let other_scope_token = auth
            .issue_at(&grant_for("sec@other", Rights::ReadWrite), 10)
            .expect("other scope");
        assert!(matches!(
            catalog
                .execute_gql_authorized(
                    &ctx.txn(),
                    &ctx.query(),
                    &ctx.commit(),
                    &auth,
                    &other_scope_token,
                    "DROP GRAPH sec",
                    &params,
                    symbols,
                    REL_KNOWS,
                    policy(),
                    || 10,
                )
                .await,
            Err(GraphCatalogError::Authorization(AuthError::ScopeDenied))
        ));
        assert!(catalog.graph_names().contains(&"sec".to_owned()));

        // Read-only `query_gql` rejects DDL with ReadOnlyHost at exact offset.
        let ro_ddl = catalog
            .query_gql(
                &ctx.commit(),
                &ctx.query(),
                "  CREATE GRAPH forbidden",
                &params,
                symbols,
                policy(),
            )
            .await;
        assert!(matches!(
            ro_ddl,
            Err(GraphCatalogError::ReadOnlyHost { offset: 2 })
        ));

        // 2. Quoted names (spaces + escaped quotes) and keywords inside strings & comments!
        let quoted_script = concat!(
            "/* CREATE GRAPH fake_comment */ CREATE GRAPH `my ``graph```; // DROP BRANCH fake\n",
            "CREATE BRANCH \"feature \"\"1\"\"\" FROM `my ``graph```@trunk; ",
            "AT BRANCH `my ``graph```@\"feature \"\"1\"\"\" ",
            "CREATE (:Person {name: 'CREATE GRAPH inner; DROP BRANCH inner', born: 2025})",
        );
        catalog
            .execute_gql(
                &ctx.txn(),
                &ctx.query(),
                &ctx.commit(),
                quoted_script,
                &params,
                symbols,
                REL_KNOWS,
                policy(),
            )
            .await
            .expect("quoted graph + branch + string/comment keywords");

        assert!(catalog.graph_names().contains(&"my `graph`".to_owned()));
        assert!(!catalog.graph_names().contains(&"fake_comment".to_owned()));
        let quoted_rows = extract_name_born(
            catalog
                .query_gql(
                    &ctx.commit(),
                    &ctx.query(),
                    "/* AT BRANCH fake */ MATCH (p:Person) AT BRANCH `my ``graph```@\"feature \"\"1\"\"\" RETURN p.name AS name, p.born AS born",
                    &params,
                    symbols,
                    policy(),
                )
                .await
                .expect("query quoted branch"),
        );
        assert_eq!(
            quoted_rows,
            vec![("CREATE GRAPH inner; DROP BRANCH inner".to_owned(), 2025)]
        );

        // 3. Unsupported host keeps explicit refusal and exact byte offset.
        let unsupported_host = GraphCatalog::open(&ctx.commit(), &dir, keys())
            .await
            .expect("open unsupported host")
            .with_capabilities(GqlHostCapabilities::single_graph());
        let unsup_ddl = unsupported_host
            .query_gql(
                &ctx.commit(),
                &ctx.query(),
                "  CREATE GRAPH nope",
                &params,
                symbols,
                policy(),
            )
            .await;
        assert!(matches!(
            unsup_ddl,
            Err(GraphCatalogError::UnsupportedHost(c))
                if c.offset == 2 && c.kind == GqlUnsupportedConstructKind::CreateGraph
        ));
        let unsup_sel = unsupported_host
            .query_gql(
                &ctx.commit(),
                &ctx.query(),
                "MATCH (p:Person) AT BRANCH what_if RETURN p.name",
                &params,
                symbols,
                policy(),
            )
            .await;
        assert!(matches!(
            unsup_sel,
            Err(GraphCatalogError::UnsupportedHost(c))
                if c.offset == 17 && c.kind == GqlUnsupportedConstructKind::BranchSelector
        ));

        // 4. Multi-statement atomicity & exact statement offsets:
        //    A later parse error OR runtime error OR auth denial MUST NOT commit
        //    an unintended prefix!
        let gen_before_bad_scripts = catalog.generation();

        // 4a. Parse error on statement 2: exact offset preserved, prefix never executes.
        let bad_syntax = "CREATE GRAPH prefix_syntax; CREATE BRANCH broken FROM";
        let syn_err = catalog
            .execute_gql(
                &ctx.txn(),
                &ctx.query(),
                &ctx.commit(),
                bad_syntax,
                &params,
                symbols,
                REL_KNOWS,
                policy(),
            )
            .await
            .expect_err("must fail syntax on stmt 2");
        assert!(matches!(
            syn_err,
            GraphCatalogError::Parse(e)
                if e.kind == CatalogDdlErrorKind::InvalidIdentifier
                    && e.offset == bad_syntax.find("FROM").unwrap()
        ));

        // 4b. Runtime error on statement 3 after valid statement 1 + statement 2!
        let bad_runtime = "CREATE GRAPH prefix_runtime; \
                           AT BRANCH prefix_runtime@trunk CREATE (:Person {name: 'Leak', born: 1}); \
                           DROP GRAPH missing_graph";
        let rt_err = catalog
            .execute_gql(
                &ctx.txn(),
                &ctx.query(),
                &ctx.commit(),
                bad_runtime,
                &params,
                symbols,
                REL_KNOWS,
                policy(),
            )
            .await
            .expect_err("must fail runtime on stmt 3");
        assert!(matches!(
            rt_err,
            GraphCatalogError::GraphNotFound { ref graph, offset }
                if graph == "missing_graph" && offset == bad_runtime.find("DROP GRAPH").unwrap()
        ));

        assert_eq!(catalog.generation(), gen_before_bad_scripts);
        drop(catalog);

        // Reopen from disk and prove zero unintended prefix landed!
        let verified = GraphCatalog::open(&ctx.commit(), &dir, keys())
            .await
            .expect("reopen verify atomicity");
        assert!(!verified.graph_names().contains(&"prefix_syntax".to_owned()));
        assert!(
            !verified
                .graph_names()
                .contains(&"prefix_runtime".to_owned())
        );
        assert_eq!(verified.generation(), gen_before_bad_scripts);
    });
}
