//! Standalone downstream consumer qualifying a versioned, rebuildable
//! system-graph projection over `fgdb`'s public Rust API
//! (`Dicklesworthstone/frankengraphdb#8`).
//!
//! Strictly uses public crate APIs only (`#![forbid(unsafe_code)]`):
//! - Projects an immutable, ordered system-graph event stream (typed vertices,
//!   typed edges, property/label updates, edge & vertex deletes, explicit
//!   `WriteTxn` savepoint rollback/commit & abort, compaction, as-of reads,
//!   Beacon full-text index & watermarked derived checkpoints).
//! - Interrupts every publication boundary (`CrashPoint::AfterD1`,
//!   `CrashPoint::AfterMarkerBeforeD2`, `DerivedPublicationStage::PublishEdgeBlocks`,
//!   `PublishManifest`, `PublishRootSlot`), injects torn `.staging` files and
//!   corrupted derived Beacon checkpoints, replays duplicate and out-of-order
//!   input events through an idempotent sequence-guarded projector, and
//!   verifies 100% equivalence against an independent clean rebuild from the
//!   immutable ordered event stream at the exact same cut.
//! - Qualifies persistent full and point-in-time backups, independent restore,
//!   tampered backup refusal, storage-format version compatibility (including
//!   additive minor-0 compatibility), and typed fail-closed migration refusals
//!   (`OpenError::UnsupportedStorageFormat` and `OpenError::UnsupportedManifestFormat`)
//!   with zero-mutation on-disk proofs.
//! - Provides `--failing-control`, which intentionally perturbs the projected
//!   database out-of-band relative to the immutable event stream and verifies
//!   the exact same comparator emits `FIRST_DIVERGENCE:` and exits nonzero.

#![forbid(unsafe_code)]

use asupersync::Budget;
use fgdb::{
    BufferLimits, BufferedOpenError, BufferedReadLimits, CrashPoint, Database, DatabaseKeys,
    DatabaseState, DerivedCheckpointOutcome, DerivedPublicationStage, DerivedRebuildReason,
    MemoryPool, OpenError, QueryResult, QueryValue, RelationBind, SUPPORTED_STORAGE_FORMAT,
    WriteBatch, WriteError,
};
use fgdb_beacon::TextMatch;
use fgdb_beacon::read::{ReadOptions, ReadPolicy, Rows, Search};
use fgdb_chronicle::{ROOT_FORMAT_MAJOR, ROOT_FORMAT_MINOR, RootSelection, RootStore, select_root};
use fgdb_crypto::Hasher;
use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId};
use fgdb_gql::{GqlParameters, GqlQueryPolicy, GraphSymbol, GraphSymbolKind};
use fgdb_strata::manifest::manifest_id;
use fgdb_strata::store::BLOCK_DIR;
use fgdb_types::context::PurposeContexts;
use fgdb_types::ids::{DatabaseSecurityNamespaceId, ObjectId};
use fgdb_types::{CanonicalPropertyValue, CanonicalScalar, CommitSeq, EId, QueryCx, VId};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

// ---------------------------------------------------------------------------
// System-graph domain schema (immutable typed IDs)
// ---------------------------------------------------------------------------

const L_SERVICE: LabelId = LabelId(1);
const L_HOST: LabelId = LabelId(2);
const L_VOLUME: LabelId = LabelId(3);
const L_PROCESS: LabelId = LabelId(4);
const L_DEGRADED: LabelId = LabelId(5);
const L_PROJECTION_META: LabelId = LabelId(99);

const R_RUNS_ON: RelationId = RelationId(1);
const R_MOUNTS: RelationId = RelationId(2);
const R_DEPENDS_ON: RelationId = RelationId(3);
const R_SPAWNED: RelationId = RelationId(4);
const R_META: RelationId = RelationId(99);

const P_NAME: PropertyKeyId = PropertyKeyId(1);
const P_STATE: PropertyKeyId = PropertyKeyId(2);
const P_GENERATION: PropertyKeyId = PropertyKeyId(3);
const P_DESCRIPTION: PropertyKeyId = PropertyKeyId(4);
const P_WEIGHT: PropertyKeyId = PropertyKeyId(5);
const P_APPLIED_SEQ: PropertyKeyId = PropertyKeyId(99);

const META_VID: VId = VId(99_000);
const BEACON_CHECKPOINT_NAME: &str = "sysgraph_descriptions";

fn text(value: &str) -> CanonicalScalar {
    CanonicalScalar::ucs_basic_text(value).expect("valid canonical UCS text")
}

fn db_keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0x61; 32],
        DatabaseSecurityNamespaceId([0x62; 32]),
        [0x63; 32],
    )
}

fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Label, "Service") => Some(GraphSymbol::Label(L_SERVICE)),
        (GraphSymbolKind::Label, "Host") => Some(GraphSymbol::Label(L_HOST)),
        (GraphSymbolKind::Label, "Volume") => Some(GraphSymbol::Label(L_VOLUME)),
        (GraphSymbolKind::Label, "Process") => Some(GraphSymbol::Label(L_PROCESS)),
        (GraphSymbolKind::Label, "Degraded") => Some(GraphSymbol::Label(L_DEGRADED)),
        (GraphSymbolKind::Relation, "RUNS_ON") => Some(GraphSymbol::Relation(R_RUNS_ON)),
        (GraphSymbolKind::Relation, "MOUNTS") => Some(GraphSymbol::Relation(R_MOUNTS)),
        (GraphSymbolKind::Relation, "DEPENDS_ON") => Some(GraphSymbol::Relation(R_DEPENDS_ON)),
        (GraphSymbolKind::Relation, "SPAWNED") => Some(GraphSymbol::Relation(R_SPAWNED)),
        (GraphSymbolKind::Property, "name") => Some(GraphSymbol::Property(P_NAME)),
        (GraphSymbolKind::Property, "state") => Some(GraphSymbol::Property(P_STATE)),
        (GraphSymbolKind::Property, "generation") => Some(GraphSymbol::Property(P_GENERATION)),
        (GraphSymbolKind::Property, "description") => Some(GraphSymbol::Property(P_DESCRIPTION)),
        (GraphSymbolKind::Property, "weight") => Some(GraphSymbol::Property(P_WEIGHT)),
        _ => None,
    }
}

fn query_policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(100_000, 100_000, 10_000_000, 10_000_000)
}

fn beacon_options() -> ReadOptions<PropertyKeyId, LabelId> {
    let mut opts = ReadOptions::text(P_DESCRIPTION);
    opts.vertex_label = Some(L_SERVICE);
    opts
}

// ---------------------------------------------------------------------------
// Immutable ordered system-graph event stream
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum SystemEventKind {
    RegisterHost {
        vid: VId,
        name: &'static str,
        generation: i64,
    },
    RegisterService {
        vid: VId,
        name: &'static str,
        state: &'static str,
        description: &'static str,
        host_vid: VId,
        runs_on_eid: EId,
    },
    AttachVolume {
        vid: VId,
        name: &'static str,
        service_vid: VId,
        mounts_eid: EId,
    },
    AddDependency {
        eid: EId,
        from_service: VId,
        to_service: VId,
        weight: i64,
    },
    SpawnProcess {
        vid: VId,
        name: &'static str,
        service_vid: VId,
        spawned_eid: EId,
    },
    UpdateServiceState {
        vid: VId,
        state: &'static str,
        description: &'static str,
        degraded: bool,
    },
    RemoveDependency {
        eid: EId,
    },
    RetireProcess {
        vid: VId,
        spawned_eid: EId,
    },
    PromoteServiceViaTxn {
        vid: VId,
        generation: i64,
        state: &'static str,
        description: &'static str,
    },
}

#[derive(Clone, Debug)]
struct SystemEvent {
    seq: u64,
    kind: SystemEventKind,
}

fn canonical_event_stream() -> Vec<SystemEvent> {
    vec![
        SystemEvent {
            seq: 1,
            kind: SystemEventKind::RegisterHost {
                vid: VId(10),
                name: "host-alpha",
                generation: 1,
            },
        },
        SystemEvent {
            seq: 2,
            kind: SystemEventKind::RegisterHost {
                vid: VId(11),
                name: "host-beta",
                generation: 1,
            },
        },
        SystemEvent {
            seq: 3,
            kind: SystemEventKind::RegisterService {
                vid: VId(100),
                name: "identity-core",
                state: "ready",
                description: "kernel identity authority token verification",
                host_vid: VId(10),
                runs_on_eid: EId(1001),
            },
        },
        SystemEvent {
            seq: 4,
            kind: SystemEventKind::RegisterService {
                vid: VId(101),
                name: "scheduler-daemon",
                state: "ready",
                description: "deterministic scheduler dispatch queue",
                host_vid: VId(10),
                runs_on_eid: EId(1002),
            },
        },
        SystemEvent {
            seq: 5,
            kind: SystemEventKind::RegisterService {
                vid: VId(102),
                name: "storage-projector",
                state: "warming",
                description: "durable chronicle strata projection engine",
                host_vid: VId(11),
                runs_on_eid: EId(1003),
            },
        },
        SystemEvent {
            seq: 6,
            kind: SystemEventKind::AttachVolume {
                vid: VId(200),
                name: "nvme-ledger-0",
                service_vid: VId(102),
                mounts_eid: EId(2001),
            },
        },
        SystemEvent {
            seq: 7,
            kind: SystemEventKind::AddDependency {
                eid: EId(3001),
                from_service: VId(101),
                to_service: VId(100),
                weight: 10,
            },
        },
        SystemEvent {
            seq: 8,
            kind: SystemEventKind::AddDependency {
                eid: EId(3002),
                from_service: VId(102),
                to_service: VId(100),
                weight: 20,
            },
        },
        SystemEvent {
            seq: 9,
            kind: SystemEventKind::AddDependency {
                eid: EId(3003),
                from_service: VId(102),
                to_service: VId(101),
                weight: 30,
            },
        },
        SystemEvent {
            seq: 10,
            kind: SystemEventKind::SpawnProcess {
                vid: VId(300),
                name: "worker-ingest-1",
                service_vid: VId(102),
                spawned_eid: EId(4001),
            },
        },
        SystemEvent {
            seq: 11,
            kind: SystemEventKind::UpdateServiceState {
                vid: VId(102),
                state: "degraded",
                description: "durable chronicle strata projection engine degraded recovery",
                degraded: true,
            },
        },
        SystemEvent {
            seq: 12,
            kind: SystemEventKind::RemoveDependency { eid: EId(3003) },
        },
        SystemEvent {
            seq: 13,
            kind: SystemEventKind::RetireProcess {
                vid: VId(300),
                spawned_eid: EId(4001),
            },
        },
        SystemEvent {
            seq: 14,
            kind: SystemEventKind::PromoteServiceViaTxn {
                vid: VId(102),
                generation: 2,
                state: "ready",
                description: "durable chronicle strata projection engine healthy",
            },
        },
    ]
}

fn fixture_digest(events: &[SystemEvent]) -> String {
    let mut hasher = Hasher::new();
    hasher.update(b"fgdb:audit08:system-graph-event-stream:v1\0");
    for event in events {
        hasher.update(&event.seq.to_le_bytes());
        hasher.update(format!("{:?}", event.kind).as_bytes());
        hasher.update(&[0u8]);
    }
    oid_hex(ObjectId(hasher.finalize().0))
}

fn oid_hex(oid: ObjectId) -> String {
    let mut out = String::with_capacity(64);
    for byte in oid.0 {
        use core::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

// ---------------------------------------------------------------------------
// Idempotent sequence-guarded projection engine
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum ApplyOutcome {
    Applied(CommitSeq),
    DuplicateIgnored { current_seq: u64 },
    OutOfOrderRefused { expected_seq: u64, got_seq: u64 },
}

fn current_applied_event_seq(db: &Database) -> Result<u64, String> {
    let Some(row) = db
        .vertex(META_VID)
        .map_err(|e| format!("read projection metadata vertex: {e}"))?
    else {
        return Ok(0);
    };
    for (key, value) in &row.props {
        if *key == P_APPLIED_SEQ
            && let CanonicalPropertyValue::Scalar(CanonicalScalar::Int(seq)) = value
            && let Ok(seq_u64) = u64::try_from(*seq)
        {
            return Ok(seq_u64);
        }
    }
    Err("projection metadata vertex missing integer P_APPLIED_SEQ".to_owned())
}

fn stamp_meta_watermark(batch: &mut WriteBatch, seq: u64) -> Result<(), String> {
    let seq_i64 = i64::try_from(seq).map_err(|_| "event seq overflows i64".to_owned())?;
    if seq == 1 {
        batch.create_vertex(
            META_VID,
            vec![L_PROJECTION_META],
            vec![(P_APPLIED_SEQ, CanonicalScalar::Int(seq_i64))],
        );
    } else {
        batch.set_vertex_property(META_VID, P_APPLIED_SEQ, Some(CanonicalScalar::Int(seq_i64)));
    }
    Ok(())
}

fn build_batch_for_event(event: &SystemEvent) -> Result<WriteBatch, String> {
    let mut batch = match &event.kind {
        SystemEventKind::RegisterHost {
            vid,
            name,
            generation,
        } => {
            let mut b = WriteBatch::new(R_META);
            b.create_vertex(
                *vid,
                vec![L_HOST],
                vec![
                    (P_NAME, text(name)),
                    (P_GENERATION, CanonicalScalar::Int(*generation)),
                ],
            );
            b
        }
        SystemEventKind::RegisterService {
            vid,
            name,
            state,
            description,
            host_vid,
            runs_on_eid,
        } => {
            let mut b = WriteBatch::new(R_RUNS_ON);
            b.create_vertex(
                *vid,
                vec![L_SERVICE],
                vec![
                    (P_NAME, text(name)),
                    (P_STATE, text(state)),
                    (P_GENERATION, CanonicalScalar::Int(1)),
                    (P_DESCRIPTION, text(description)),
                ],
            );
            b.add_edge(*runs_on_eid, *vid, *host_vid, vec![]);
            b
        }
        SystemEventKind::AttachVolume {
            vid,
            name,
            service_vid,
            mounts_eid,
        } => {
            let mut b = WriteBatch::new(R_MOUNTS);
            b.create_vertex(*vid, vec![L_VOLUME], vec![(P_NAME, text(name))]);
            b.add_edge(*mounts_eid, *service_vid, *vid, vec![]);
            b
        }
        SystemEventKind::AddDependency {
            eid,
            from_service,
            to_service,
            weight,
        } => {
            let mut b = WriteBatch::new(R_DEPENDS_ON);
            b.add_edge(
                *eid,
                *from_service,
                *to_service,
                vec![(P_WEIGHT, CanonicalScalar::Int(*weight))],
            );
            b
        }
        SystemEventKind::SpawnProcess {
            vid,
            name,
            service_vid,
            spawned_eid,
        } => {
            let mut b = WriteBatch::new(R_SPAWNED);
            b.create_vertex(*vid, vec![L_PROCESS], vec![(P_NAME, text(name))]);
            b.add_edge(*spawned_eid, *service_vid, *vid, vec![]);
            b
        }
        SystemEventKind::UpdateServiceState {
            vid,
            state,
            description,
            degraded,
        } => {
            let mut b = WriteBatch::new(R_META);
            b.set_vertex_property(*vid, P_STATE, Some(text(state)));
            b.set_vertex_property(*vid, P_DESCRIPTION, Some(text(description)));
            b.set_vertex_label(*vid, L_DEGRADED, *degraded);
            b
        }
        SystemEventKind::RemoveDependency { eid } => {
            let mut b = WriteBatch::new(R_DEPENDS_ON);
            b.delete_edge(*eid);
            b
        }
        SystemEventKind::RetireProcess { vid, spawned_eid } => {
            let mut b = WriteBatch::new(R_SPAWNED);
            b.delete_edge(*spawned_eid);
            b.delete_vertex(*vid);
            b
        }
        SystemEventKind::PromoteServiceViaTxn {
            vid,
            generation,
            state,
            description,
        } => {
            let mut b = WriteBatch::new(R_META);
            b.set_vertex_property(*vid, P_GENERATION, Some(CanonicalScalar::Int(*generation)));
            b.set_vertex_property(*vid, P_STATE, Some(text(state)));
            b.set_vertex_property(*vid, P_DESCRIPTION, Some(text(description)));
            b.set_vertex_label(*vid, L_DEGRADED, false);
            b
        }
    };
    stamp_meta_watermark(&mut batch, event.seq)?;
    Ok(batch)
}

async fn apply_event(
    db: &mut Database,
    contexts: &PurposeContexts,
    event: &SystemEvent,
    exercise_savepoint_txn: bool,
) -> Result<ApplyOutcome, String> {
    let applied = current_applied_event_seq(db)?;
    if event.seq <= applied {
        return Ok(ApplyOutcome::DuplicateIgnored {
            current_seq: applied,
        });
    }
    if event.seq != applied + 1 {
        return Ok(ApplyOutcome::OutOfOrderRefused {
            expected_seq: applied + 1,
            got_seq: event.seq,
        });
    }
    let commit_cx = contexts.commit();

    if exercise_savepoint_txn && matches!(event.kind, SystemEventKind::PromoteServiceViaTxn { .. })
    {
        let txn_cx = contexts.txn();
        let mut txn = db
            .begin(&txn_cx)
            .map_err(|e| format!("begin WriteTxn: {e}"))?;
        let batch = build_batch_for_event(event)?;
        txn.write(db, batch)
            .map_err(|e| format!("stage event 14 in WriteTxn: {e}"))?;
        txn.savepoint(db, "sp_promote")
            .map_err(|e| format!("create savepoint: {e}"))?;

        // Stage an intentionally invalid tentative mutation and roll it back via savepoint.
        let mut tentative = WriteBatch::new(R_META);
        tentative.set_vertex_property(VId(102), P_STATE, Some(text("corrupted-tentative")));
        txn.write(db, tentative)
            .map_err(|e| format!("stage tentative mutation: {e}"))?;
        txn.rollback_to_savepoint(db, "sp_promote")
            .map_err(|e| format!("rollback savepoint: {e}"))?;

        let committed = txn
            .commit(db, &commit_cx)
            .await
            .map_err(|e| format!("commit WriteTxn: {e}"))?;

        // Also prove an aborted transaction leaves zero trace.
        let mut aborted_txn = db
            .begin(&txn_cx)
            .map_err(|e| format!("begin aborted WriteTxn: {e}"))?;
        let mut junk = WriteBatch::new(R_META);
        junk.create_vertex(VId(999_999), vec![L_HOST], vec![(P_NAME, text("ghost"))]);
        aborted_txn
            .write(db, junk)
            .map_err(|e| format!("stage aborted junk: {e}"))?;
        aborted_txn.abort();

        return Ok(ApplyOutcome::Applied(committed));
    }

    let batch = build_batch_for_event(event)?;
    let seq = db
        .write(&commit_cx, batch)
        .await
        .map_err(|e| format!("commit event {}: {e}", event.seq))?;
    Ok(ApplyOutcome::Applied(seq))
}

// ---------------------------------------------------------------------------
// Canonical projection snapshot & exact equivalence comparator
// ---------------------------------------------------------------------------

type PropertyList = Vec<(PropertyKeyId, CanonicalPropertyValue)>;
type CanonicalVertex = (VId, Vec<LabelId>, PropertyList);
type CanonicalEdge = (EId, VId, VId, RelationId, PropertyList);

#[derive(Debug, PartialEq, Eq)]
struct CanonicalProjection {
    applied_event_seq: u64,
    frontier: CommitSeq,
    vertices: Vec<CanonicalVertex>,
    edges: Vec<CanonicalEdge>,
    service_deps_gql: Vec<Vec<QueryValue>>,
    service_count_by_state_gql: Vec<Vec<QueryValue>>,
    as_of_checks: Vec<(CommitSeq, Vec<VId>, Vec<Vec<QueryValue>>)>,
    beacon_hits: Vec<VId>,
}

const KNOWN_VIDS: &[VId] = &[
    VId(10),
    VId(11),
    VId(100),
    VId(101),
    VId(102),
    VId(200),
    VId(300),
    VId(999_999),
    META_VID,
];

fn capture_projection(
    db: &mut Database,
    query_cx: &QueryCx,
    as_of_cuts: &[CommitSeq],
) -> Result<CanonicalProjection, String> {
    let applied_event_seq = current_applied_event_seq(db)?;
    let frontier = db.frontier().map_err(|e| format!("frontier: {e}"))?;

    let mut vertices = Vec::new();
    for &vid in KNOWN_VIDS {
        if let Some(row) = db
            .vertex(vid)
            .map_err(|e| format!("vertex({vid:?}): {e}"))?
        {
            let mut labels = row.labels;
            labels.sort();
            let mut props = row.props;
            props.sort_by_key(|(k, _)| *k);
            vertices.push((vid, labels, props));
        }
    }

    let mut edges = Vec::new();
    for edge in db.edges().map_err(|e| format!("edges: {e}"))? {
        let mut props = edge.props;
        props.sort_by_key(|(k, _)| *k);
        edges.push((
            edge.entry.eid,
            edge.entry.src,
            edge.entry.dst,
            edge.entry.relation,
            props,
        ));
    }
    edges.sort_by_key(|(eid, _, _, _, _)| *eid);

    let params = GqlParameters::new();
    let policy = query_policy();
    let service_deps_gql = run_gql_rows(
        db,
        query_cx,
        "MATCH (s:Service)-[:DEPENDS_ON]->(t:Service) RETURN s.name AS src, t.name AS dst ORDER BY src, dst",
        &params,
        policy,
    )?;
    let service_count_by_state_gql = run_gql_rows(
        db,
        query_cx,
        "MATCH (s:Service) RETURN s.state AS st, count(*) AS cnt ORDER BY st",
        &params,
        policy,
    )?;

    let bind = RelationBind::new().with_relation("DEPENDS_ON", R_DEPENDS_ON);
    let mut as_of_checks = Vec::new();
    for &cut in as_of_cuts {
        if cut <= frontier {
            let gql_adj = db
                .execute_gql_at("MATCH (a)-[:DEPENDS_ON]->(b) RETURN b", &bind, cut)
                .map_err(|e| format!("execute_gql_at({cut:?}): {e}"))?;
            let sql_time_travel = run_gql_rows(
                db,
                query_cx,
                &format!(
                    "MATCH (s:Service) FOR SYSTEM_TIME AS OF SEQ {} RETURN s.name AS n, s.state AS st ORDER BY n",
                    cut.0
                ),
                &params,
                policy,
            )?;
            as_of_checks.push((cut, gql_adj, sql_time_travel));
        }
    }

    // Exercise Beacon text index on service descriptions.
    let opts = beacon_options();
    let handle = db
        .register_beacon_index(query_cx, &opts, ReadPolicy::default())
        .map_err(|e| format!("register_beacon_index: {e}"))?;
    let search = Search::Text {
        query: "durable chronicle projection",
        k: 8,
        mode: TextMatch::Any,
    };
    let rows = db
        .search_beacon_index(query_cx, &handle, search, ReadPolicy::default())
        .map_err(|e| format!("search_beacon_index: {e}"))?;
    let beacon_hits: Vec<VId> = match rows {
        Rows::Text(hits) => hits.into_iter().map(|hit| hit.id).collect(),
        other => {
            return Err(format!(
                "expected Rows::Text from beacon search, got {other:?}"
            ));
        }
    };
    db.unregister_beacon_index(query_cx, &handle)
        .map_err(|e| format!("unregister_beacon_index: {e}"))?;

    Ok(CanonicalProjection {
        applied_event_seq,
        frontier,
        vertices,
        edges,
        service_deps_gql,
        service_count_by_state_gql,
        as_of_checks,
        beacon_hits,
    })
}

fn run_gql_rows(
    db: &Database,
    query_cx: &QueryCx,
    text: &str,
    params: &GqlParameters,
    policy: GqlQueryPolicy,
) -> Result<Vec<Vec<QueryValue>>, String> {
    match db
        .query(query_cx, text, params, symbols, policy)
        .map_err(|e| format!("GQL `{text}`: {e}"))?
    {
        QueryResult::Rows { rows, .. } => Ok(rows),
        other => Err(format!(
            "expected QueryResult::Rows for `{text}`, got {other:?}"
        )),
    }
}

fn assert_projections_equal(
    label: &str,
    expected: &CanonicalProjection,
    observed: &CanonicalProjection,
) -> Result<(), String> {
    if expected.applied_event_seq != observed.applied_event_seq {
        return Err(format!(
            "FIRST_DIVERGENCE: [{label}] applied_event_seq expected={} observed={}",
            expected.applied_event_seq, observed.applied_event_seq
        ));
    }
    if expected.vertices != observed.vertices {
        return Err(format!(
            "FIRST_DIVERGENCE: [{label}] vertices mismatch expected={:?} observed={:?}",
            expected.vertices, observed.vertices
        ));
    }
    if expected.edges != observed.edges {
        return Err(format!(
            "FIRST_DIVERGENCE: [{label}] edges mismatch expected={:?} observed={:?}",
            expected.edges, observed.edges
        ));
    }
    if expected.service_deps_gql != observed.service_deps_gql {
        return Err(format!(
            "FIRST_DIVERGENCE: [{label}] service_deps_gql mismatch expected={:?} observed={:?}",
            expected.service_deps_gql, observed.service_deps_gql
        ));
    }
    if expected.service_count_by_state_gql != observed.service_count_by_state_gql {
        return Err(format!(
            "FIRST_DIVERGENCE: [{label}] service_count_by_state_gql mismatch expected={:?} observed={:?}",
            expected.service_count_by_state_gql, observed.service_count_by_state_gql
        ));
    }
    if expected.as_of_checks != observed.as_of_checks {
        return Err(format!(
            "FIRST_DIVERGENCE: [{label}] as_of_checks mismatch expected={:?} observed={:?}",
            expected.as_of_checks, observed.as_of_checks
        ));
    }
    if expected.beacon_hits != observed.beacon_hits {
        return Err(format!(
            "FIRST_DIVERGENCE: [{label}] beacon_hits mismatch expected={:?} observed={:?}",
            expected.beacon_hits, observed.beacon_hits
        ));
    }
    Ok(())
}

async fn build_independent_oracle(
    dir: &Path,
    contexts: &PurposeContexts,
    events: &[SystemEvent],
    through_seq: u64,
    as_of_cuts: &[CommitSeq],
) -> Result<CanonicalProjection, String> {
    let commit_cx = contexts.commit();
    let query_cx = contexts.query();
    let mut oracle = Database::create(&commit_cx, dir, db_keys())
        .await
        .map_err(|e| format!("create oracle db: {e}"))?;
    for event in events.iter().filter(|ev| ev.seq <= through_seq) {
        let outcome = apply_event(&mut oracle, contexts, event, false).await?;
        if !matches!(outcome, ApplyOutcome::Applied(_)) {
            return Err(format!(
                "oracle failed to apply event {}: {outcome:?}",
                event.seq
            ));
        }
    }
    capture_projection(&mut oracle, &query_cx, as_of_cuts)
}

fn snapshot_tree(root: &Path) -> Result<BTreeMap<PathBuf, Vec<u8>>, String> {
    let mut files = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries =
            std::fs::read_dir(&dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
            let path = entry.path();
            let ft = entry.file_type().map_err(|e| format!("file_type: {e}"))?;
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|e| format!("strip_prefix: {e}"))?
                    .to_path_buf();
                let bytes =
                    std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
                files.insert(rel, bytes);
            }
        }
    }
    Ok(files)
}

fn write_both_root_slots(
    db_dir: &Path,
    slot_bytes: &[u8; fgdb_chronicle::SLOT_LEN],
) -> Result<(), String> {
    let mut pair = Vec::with_capacity(fgdb_chronicle::ROOT_FILE_LEN);
    pair.extend_from_slice(slot_bytes);
    pair.extend_from_slice(slot_bytes);
    let staging = db_dir.join("manifest.root.consumer-staging");
    let target = db_dir.join("manifest.root");
    std::fs::write(&staging, &pair).map_err(|e| format!("write staging root: {e}"))?;
    std::fs::rename(&staging, &target).map_err(|e| format!("rename staging root: {e}"))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Campaigns
// ---------------------------------------------------------------------------

async fn campaign_core_projection(
    workdir: &Path,
    contexts: &PurposeContexts,
    events: &[SystemEvent],
) -> Result<(), String> {
    let commit_cx = contexts.commit();
    let query_cx = contexts.query();
    let live_dir = workdir.join("c1-live");
    let oracle_dir = workdir.join("c1-oracle");

    let mut db = Database::create(&commit_cx, &live_dir, db_keys())
        .await
        .map_err(|e| format!("c1 create: {e}"))?;
    if db.storage_format_version() != SUPPORTED_STORAGE_FORMAT {
        return Err(format!(
            "c1 storage_format_version mismatch: {:?} != {:?}",
            db.storage_format_version(),
            SUPPORTED_STORAGE_FORMAT
        ));
    }

    for event in events {
        let outcome = apply_event(&mut db, contexts, event, true).await?;
        if !matches!(outcome, ApplyOutcome::Applied(_)) {
            return Err(format!(
                "c1 unexpected outcome on event {}: {outcome:?}",
                event.seq
            ));
        }
    }

    // Save a Beacon derived checkpoint, compact the database, then drop and reopen.
    let beacon_handle = db
        .register_beacon_index(&query_cx, &beacon_options(), ReadPolicy::default())
        .map_err(|e| format!("c1 register beacon: {e}"))?;
    let saved_seq = db
        .save_beacon_checkpoint(
            &commit_cx,
            &query_cx,
            &beacon_handle,
            BEACON_CHECKPOINT_NAME,
        )
        .await
        .map_err(|e| format!("c1 save beacon checkpoint: {e}"))?;
    if saved_seq != CommitSeq(14) {
        return Err(format!(
            "c1 expected beacon checkpoint at seq 14, got {saved_seq:?}"
        ));
    }
    db.unregister_beacon_index(&query_cx, &beacon_handle)
        .map_err(|e| format!("c1 unregister beacon: {e}"))?;

    db.compact(&commit_cx)
        .await
        .map_err(|e| format!("c1 compact: {e}"))?;
    let root_before_reopen = db.partition_root().map_err(|e| format!("c1 root: {e}"))?;
    drop(db);

    let mut reopened = Database::open(&commit_cx, &live_dir, db_keys())
        .await
        .map_err(|e| format!("c1 reopen: {e}"))?;
    let (restored_beacon, beacon_outcome) = reopened
        .load_or_rebuild_beacon_checkpoint(
            &commit_cx,
            &query_cx,
            BEACON_CHECKPOINT_NAME,
            &beacon_options(),
            ReadPolicy::default(),
        )
        .await
        .map_err(|e| format!("c1 load beacon checkpoint: {e}"))?;
    if !matches!(beacon_outcome, DerivedCheckpointOutcome::CatchUp { .. }) {
        return Err(format!(
            "c1 expected beacon CatchUp, got {beacon_outcome:?}"
        ));
    }
    reopened
        .unregister_beacon_index(&query_cx, &restored_beacon)
        .map_err(|e| format!("c1 unregister restored beacon: {e}"))?;

    if reopened
        .partition_root()
        .map_err(|e| format!("c1 reopened root: {e}"))?
        != root_before_reopen
    {
        return Err("c1 partition_root drifted across reopen".to_owned());
    }

    let as_of_cuts = [CommitSeq(5), CommitSeq(9), CommitSeq(11), CommitSeq(14)];
    let observed = capture_projection(&mut reopened, &query_cx, &as_of_cuts)?;
    let expected = build_independent_oracle(&oracle_dir, contexts, events, 14, &as_of_cuts).await?;
    assert_projections_equal("c1_core_reopen_vs_oracle", &expected, &observed)?;

    // Verify full open_rebuilding matches as well.
    drop(reopened);
    let mut rebuilt_in_place = Database::open_rebuilding(&commit_cx, &live_dir, db_keys())
        .await
        .map_err(|e| format!("c1 open_rebuilding: {e}"))?;
    let observed_rebuilt = capture_projection(&mut rebuilt_in_place, &query_cx, &as_of_cuts)?;
    assert_projections_equal("c1_open_rebuilding_vs_oracle", &expected, &observed_rebuilt)?;

    println!(
        "PASS campaign=core_projection events=14 frontier={} format=v{}.{} beacon_hits={}",
        observed.frontier.0,
        SUPPORTED_STORAGE_FORMAT.root_major,
        SUPPORTED_STORAGE_FORMAT.root_minor,
        observed.beacon_hits.len()
    );
    Ok(())
}

async fn campaign_crash_and_replay(
    workdir: &Path,
    contexts: &PurposeContexts,
    events: &[SystemEvent],
) -> Result<(), String> {
    let commit_cx = contexts.commit();
    let query_cx = contexts.query();
    let live_dir = workdir.join("c2-crash-live");
    let oracle_dir = workdir.join("c2-crash-oracle");

    let mut db = Database::create(&commit_cx, &live_dir, db_keys())
        .await
        .map_err(|e| format!("c2 create: {e}"))?;

    // Apply events 1..=4 normally.
    for event in &events[..4] {
        apply_event(&mut db, contexts, event, false).await?;
    }

    // Boundary A: CrashPoint::AfterD1 on event 5 (before Chronicle marker D2).
    // Must NOT commit event 5; reopen must stay at applied_event_seq=4; replay applies 5.
    let batch5 = build_batch_for_event(&events[4])?;
    let err_d1 = db
        .write_with_crash(&commit_cx, batch5, Some(CrashPoint::AfterD1))
        .await
        .expect_err("AfterD1 must return Err");
    let _ = err_d1;
    drop(db);
    let mut db = Database::open(&commit_cx, &live_dir, db_keys())
        .await
        .map_err(|e| format!("c2 reopen after AfterD1: {e}"))?;
    if current_applied_event_seq(&db)? != 4 {
        return Err(format!(
            "c2 AfterD1 leaked event 5: applied_event_seq={}",
            current_applied_event_seq(&db)?
        ));
    }
    let replay5 = apply_event(&mut db, contexts, &events[4], false).await?;
    if !matches!(replay5, ApplyOutcome::Applied(CommitSeq(5))) {
        return Err(format!("c2 replay event 5 after AfterD1: {replay5:?}"));
    }

    // Boundary B: CrashPoint::AfterMarkerBeforeD2 on event 6 (marker IS durable!).
    // Reopen MUST recover event 6; replaying event 6 MUST be idempotent DuplicateIgnored!
    let batch6 = build_batch_for_event(&events[5])?;
    let err_m = db
        .write_with_crash(&commit_cx, batch6, Some(CrashPoint::AfterMarkerBeforeD2))
        .await
        .expect_err("AfterMarkerBeforeD2 must return Err");
    let _ = err_m;
    drop(db);
    let mut db = Database::open(&commit_cx, &live_dir, db_keys())
        .await
        .map_err(|e| format!("c2 reopen after AfterMarkerBeforeD2: {e}"))?;
    if current_applied_event_seq(&db)? != 6 {
        return Err(format!(
            "c2 AfterMarkerBeforeD2 lost committed event 6: applied_event_seq={}",
            current_applied_event_seq(&db)?
        ));
    }
    let dup6 = apply_event(&mut db, contexts, &events[5], false).await?;
    if dup6 != (ApplyOutcome::DuplicateIgnored { current_seq: 6 }) {
        return Err(format!("c2 duplicate event 6 was not idempotent: {dup6:?}"));
    }

    // Boundaries C, D, E: Post-D2 derived publication interruptions on events 7, 8, 9.
    for (idx, stage) in [
        (6usize, DerivedPublicationStage::PublishEdgeBlocks),
        (7usize, DerivedPublicationStage::PublishManifest),
        (8usize, DerivedPublicationStage::PublishRootSlot),
    ] {
        let ev = &events[idx];
        let batch = build_batch_for_event(ev)?;
        let err = db
            .write_with_publication_failure(&commit_cx, batch, stage)
            .await
            .expect_err("publication failure must return Err");
        if !matches!(err, WriteError::CommittedNeedsRecovery { .. }) {
            return Err(format!(
                "c2 stage {stage:?}: expected CommittedNeedsRecovery, got {err:?}"
            ));
        }
        if !matches!(db.state(), DatabaseState::NeedsAuthoritativeRecovery(_)) {
            return Err(format!(
                "c2 stage {stage:?}: handle did not fence to NeedsAuthoritativeRecovery"
            ));
        }
        drop(db);
        db = Database::open(&commit_cx, &live_dir, db_keys())
            .await
            .map_err(|e| format!("c2 reopen after {stage:?}: {e}"))?;
        if current_applied_event_seq(&db)? != ev.seq {
            return Err(format!(
                "c2 reopen after {stage:?}: expected seq {}, got {}",
                ev.seq,
                current_applied_event_seq(&db)?
            ));
        }
        let dup = apply_event(&mut db, contexts, ev, false).await?;
        if dup
            != (ApplyOutcome::DuplicateIgnored {
                current_seq: ev.seq,
            })
        {
            return Err(format!("c2 duplicate after {stage:?}: {dup:?}"));
        }
    }

    // Boundary F: Corrupt derived Beacon checkpoint + stray torn .staging file.
    let bh = db
        .register_beacon_index(&query_cx, &beacon_options(), ReadPolicy::default())
        .map_err(|e| format!("c2 register beacon: {e}"))?;
    db.save_beacon_checkpoint(&commit_cx, &query_cx, &bh, BEACON_CHECKPOINT_NAME)
        .await
        .map_err(|e| format!("c2 save beacon: {e}"))?;
    let rel_ckpt = db.beacon_checkpoint_relative_path(BEACON_CHECKPOINT_NAME);
    db.unregister_beacon_index(&query_cx, &bh)
        .map_err(|e| format!("c2 unregister beacon: {e}"))?;
    drop(db);

    let ckpt_abs = live_dir.join(&rel_ckpt);
    std::fs::write(&ckpt_abs, b"FGDC\x01\x00CORRUPTED_BEYOND_REPAIR")
        .map_err(|e| format!("c2 corrupt beacon checkpoint: {e}"))?;
    if let Some(parent) = ckpt_abs.parent() {
        std::fs::write(parent.join("torn.staging"), b"PARTIAL_TORN_STAGING")
            .map_err(|e| format!("c2 write torn staging: {e}"))?;
    }

    let mut db = Database::open(&commit_cx, &live_dir, db_keys())
        .await
        .map_err(|e| format!("c2 reopen with corrupt derived checkpoint: {e}"))?;
    let (rebuilt_beacon, ckpt_outcome) = db
        .load_or_rebuild_beacon_checkpoint(
            &commit_cx,
            &query_cx,
            BEACON_CHECKPOINT_NAME,
            &beacon_options(),
            ReadPolicy::default(),
        )
        .await
        .map_err(|e| format!("c2 load_or_rebuild corrupt beacon: {e}"))?;
    if !matches!(
        ckpt_outcome,
        DerivedCheckpointOutcome::RebuiltFromChronicle {
            reason: DerivedRebuildReason::CorruptOrIncompatible
        }
    ) {
        return Err(format!(
            "c2 expected CorruptOrIncompatible rebuild on damaged checkpoint, got {ckpt_outcome:?}"
        ));
    }
    db.unregister_beacon_index(&query_cx, &rebuilt_beacon)
        .map_err(|e| format!("c2 unregister rebuilt beacon: {e}"))?;

    // Replay campaign with duplicates AND out-of-order deliveries for events 10..=14.
    // Delivery schedule: [dup 3, dup 9, out-of-order 12, out-of-order 14, 10, dup 10,
    //                     out-of-order 13, 11, 12, dup 11, 13, 14, dup 14]
    let chaotic_schedule = [3usize, 9, 12, 14, 10, 10, 13, 11, 12, 11, 13, 14, 14];
    let mut duplicates_seen = 0u64;
    let mut out_of_order_refused = 0u64;
    for seq_1based in chaotic_schedule {
        let ev = &events[seq_1based - 1];
        match apply_event(&mut db, contexts, ev, true).await? {
            ApplyOutcome::Applied(_) => {}
            ApplyOutcome::DuplicateIgnored { .. } => duplicates_seen += 1,
            ApplyOutcome::OutOfOrderRefused { .. } => out_of_order_refused += 1,
        }
    }
    if duplicates_seen != 5 || out_of_order_refused != 3 {
        return Err(format!(
            "c2 unexpected replay counts: duplicates={duplicates_seen} out_of_order={out_of_order_refused}"
        ));
    }

    drop(db);
    let mut reopened_final = Database::open(&commit_cx, &live_dir, db_keys())
        .await
        .map_err(|e| format!("c2 final reopen: {e}"))?;
    let as_of_cuts = [CommitSeq(5), CommitSeq(9), CommitSeq(11), CommitSeq(14)];
    let observed = capture_projection(&mut reopened_final, &query_cx, &as_of_cuts)?;
    let expected = build_independent_oracle(&oracle_dir, contexts, events, 14, &as_of_cuts).await?;
    assert_projections_equal("c2_crash_replay_vs_oracle", &expected, &observed)?;

    println!(
        "PASS campaign=crash_and_replay crash_boundaries=6 duplicates_ignored={} out_of_order_refused={} frontier={}",
        duplicates_seen, out_of_order_refused, observed.frontier.0
    );
    Ok(())
}

async fn campaign_backup_restore_and_version_compat(
    workdir: &Path,
    contexts: &PurposeContexts,
    events: &[SystemEvent],
) -> Result<(), String> {
    let commit_cx = contexts.commit();
    let query_cx = contexts.query();
    let src_dir = workdir.join("c3-source");
    let backup_mid_dir = workdir.join("c3-backup-seq9");
    let backup_head_dir = workdir.join("c3-backup-seq14");
    let tampered_backup_dir = workdir.join("c3-backup-tampered");
    let future_major_dir = workdir.join("c3-future-major");
    let future_manifest_dir = workdir.join("c3-future-manifest");
    let minor0_dir = workdir.join("c3-minor0");
    let oracle_mid_dir = workdir.join("c3-oracle-seq9");
    let oracle_head_dir = workdir.join("c3-oracle-seq14");

    let mut db = Database::create(&commit_cx, &src_dir, db_keys())
        .await
        .map_err(|e| format!("c3 create: {e}"))?;
    let mut marker_seq9 = None;
    for event in events {
        apply_event(&mut db, contexts, event, false).await?;
        if event.seq == 9 {
            marker_seq9 = db
                .branch_head()
                .map_err(|e| format!("c3 branch_head at 9: {e}"))?;
        }
    }
    let marker_seq9 = marker_seq9.ok_or_else(|| "c3 missing marker at seq 9".to_owned())?;

    // 1. Point-in-time backup at seq 9 + full head backup at seq 14.
    let src_mid = db
        .capture_history_backup_at(marker_seq9)
        .map_err(|e| format!("c3 capture mid backup: {e}"))?;
    let src_head = db
        .capture_history_backup()
        .map_err(|e| format!("c3 capture head backup: {e}"))?;
    src_mid
        .backup_to(&commit_cx, &backup_mid_dir)
        .await
        .map_err(|e| format!("c3 backup mid: {e}"))?;
    src_head
        .backup_to(&commit_cx, &backup_head_dir)
        .await
        .map_err(|e| format!("c3 backup head: {e}"))?;

    let mut restored_mid = Database::open(&commit_cx, &backup_mid_dir, db_keys())
        .await
        .map_err(|e| format!("c3 open restored mid: {e}"))?;
    let obs_mid = capture_projection(&mut restored_mid, &query_cx, &[CommitSeq(5), CommitSeq(9)])?;
    let exp_mid = build_independent_oracle(
        &oracle_mid_dir,
        contexts,
        events,
        9,
        &[CommitSeq(5), CommitSeq(9)],
    )
    .await?;
    assert_projections_equal("c3_restored_seq9_vs_oracle", &exp_mid, &obs_mid)?;

    let mut restored_head = Database::open(&commit_cx, &backup_head_dir, db_keys())
        .await
        .map_err(|e| format!("c3 open restored head: {e}"))?;
    let cuts = [CommitSeq(5), CommitSeq(9), CommitSeq(11), CommitSeq(14)];
    let obs_head = capture_projection(&mut restored_head, &query_cx, &cuts)?;
    let exp_head = build_independent_oracle(&oracle_head_dir, contexts, events, 14, &cuts).await?;
    assert_projections_equal("c3_restored_seq14_vs_oracle", &exp_head, &obs_head)?;

    // 2. Tampered backup fails closed on open.
    src_head
        .backup_to(&commit_cx, &tampered_backup_dir)
        .await
        .map_err(|e| format!("c3 backup tamper target: {e}"))?;
    let mut tampered_bytes = std::fs::read(tampered_backup_dir.join("manifest.root"))
        .map_err(|e| format!("c3 read tampered root: {e}"))?;
    tampered_bytes[20] ^= 0xff;
    tampered_bytes[fgdb_chronicle::SLOT_LEN + 20] ^= 0xff;
    std::fs::write(tampered_backup_dir.join("manifest.root"), &tampered_bytes)
        .map_err(|e| format!("c3 write tampered root: {e}"))?;
    if Database::open(&commit_cx, &tampered_backup_dir, db_keys())
        .await
        .is_ok()
    {
        return Err("c3 tampered backup unexpectedly opened".to_owned());
    }

    // 3. Storage-format additive minor-0 compatibility.
    src_head
        .backup_to(&commit_cx, &minor0_dir)
        .await
        .map_err(|e| format!("c3 backup minor0: {e}"))?;
    let raw_minor0 = std::fs::read(minor0_dir.join("manifest.root"))
        .map_err(|e| format!("c3 read minor0 root: {e}"))?;
    let mut minor0_slot = match select_root(&raw_minor0) {
        RootSelection::Selected { slot, .. } | RootSelection::IdenticalPair { slot } => *slot,
        other => return Err(format!("c3 expected valid root slot, got {other:?}")),
    };
    minor0_slot.format_minor = 0;
    minor0_slot.bootstrap.opener_payload_len = 2;
    minor0_slot.bootstrap.opener_payload[2..].fill(0);
    write_both_root_slots(&minor0_dir, &minor0_slot.serialize())?;
    let mut reopened_minor0 = Database::open(&commit_cx, &minor0_dir, db_keys())
        .await
        .map_err(|e| format!("c3 open minor0: {e}"))?;
    if reopened_minor0.storage_format_version().root_minor != 0 {
        return Err(format!(
            "c3 expected root_minor=0 on legacy slot, got {:?}",
            reopened_minor0.storage_format_version()
        ));
    }
    let obs_minor0 = capture_projection(&mut reopened_minor0, &query_cx, &cuts)?;
    assert_projections_equal("c3_minor0_compat_vs_oracle", &exp_head, &obs_minor0)?;

    // 4. Typed migration refusal on future storage format major v2.0 (zero bytes written).
    src_head
        .backup_to(&commit_cx, &future_major_dir)
        .await
        .map_err(|e| format!("c3 backup future major: {e}"))?;
    let raw_future = std::fs::read(future_major_dir.join("manifest.root"))
        .map_err(|e| format!("c3 read future root: {e}"))?;
    let mut future_slot = match select_root(&raw_future) {
        RootSelection::Selected { slot, .. } | RootSelection::IdenticalPair { slot } => *slot,
        other => {
            return Err(format!(
                "c3 expected valid slot for future major, got {other:?}"
            ));
        }
    };
    future_slot.format_major = ROOT_FORMAT_MAJOR + 1;
    future_slot.format_minor = 0;
    write_both_root_slots(&future_major_dir, &future_slot.serialize())?;

    let snap_before_major = snapshot_tree(&future_major_dir)?;
    match Database::open(&commit_cx, &future_major_dir, db_keys()).await {
        Err(OpenError::UnsupportedStorageFormat {
            found_major,
            found_minor: 0,
            supported_major,
            supported_minor,
            ..
        }) if found_major == ROOT_FORMAT_MAJOR + 1
            && supported_major == ROOT_FORMAT_MAJOR
            && supported_minor == ROOT_FORMAT_MINOR => {}
        other => {
            return Err(format!(
                "c3 expected OpenError::UnsupportedStorageFormat on future major, got {other:?}"
            ));
        }
    }
    match Database::open_read_view(&commit_cx, &future_major_dir, db_keys()).await {
        Err(OpenError::UnsupportedStorageFormat { found_major, .. })
            if found_major == ROOT_FORMAT_MAJOR + 1 => {}
        Err(other) => {
            return Err(format!(
                "c3 expected OpenError::UnsupportedStorageFormat on read_view, got {other:?}"
            ));
        }
        Ok(_) => {
            return Err("c3 read_view unexpectedly opened future major version".to_owned());
        }
    }
    match Database::open_rebuilding(&commit_cx, &future_major_dir, db_keys()).await {
        Err(OpenError::UnsupportedStorageFormat { found_major, .. })
            if found_major == ROOT_FORMAT_MAJOR + 1 => {}
        other => {
            return Err(format!(
                "c3 expected OpenError::UnsupportedStorageFormat on open_rebuilding, got {other:?}"
            ));
        }
    }
    let pool = MemoryPool::new(16 * 1024 * 1024, 0).map_err(|e| format!("c3 memory pool: {e}"))?;
    let limits = BufferedReadLimits {
        max_root_bytes: 64 * 1024,
        max_source_bytes: 16 * 1024 * 1024,
        max_blocks: 256,
        max_vertex_patches: 256,
        max_work: 1_000_000,
        buffer: BufferLimits {
            max_frames: 8,
            max_ghost_entries: 16,
            max_extent_bytes: 64 * 1024,
        },
    };
    match Database::open_buffered_read_view(&commit_cx, &future_major_dir, db_keys(), pool, limits)
        .await
    {
        Err(BufferedOpenError::Open(OpenError::UnsupportedStorageFormat {
            found_major, ..
        })) if found_major == ROOT_FORMAT_MAJOR + 1 => {}
        Err(other) => {
            return Err(format!(
                "c3 expected BufferedOpenError::Open(UnsupportedStorageFormat), got {other:?}"
            ));
        }
        Ok(_) => {
            return Err(
                "c3 buffered_read_view unexpectedly opened future major version".to_owned(),
            );
        }
    }
    if snapshot_tree(&future_major_dir)? != snap_before_major {
        return Err("c3 refused future-major open modified files on disk".to_owned());
    }

    // 5. Typed migration refusal on future Strata manifest format v99 (zero bytes written).
    src_head
        .backup_to(&commit_cx, &future_manifest_dir)
        .await
        .map_err(|e| format!("c3 backup future manifest: {e}"))?;
    let rstore = RootStore::new(&future_manifest_dir);
    let mut mslot = rstore
        .current(&commit_cx)
        .await
        .map_err(|e| format!("c3 current slot: {e}"))?;
    let old_oid = ObjectId(mslot.root_manifest_oid);
    let old_manifest_path = future_manifest_dir
        .join(BLOCK_DIR)
        .join(format!("{}.block", oid_hex(old_oid)));
    let mut mbytes =
        std::fs::read(&old_manifest_path).map_err(|e| format!("c3 read manifest block: {e}"))?;
    let future_fmt: u16 = 99;
    mbytes[4..6].copy_from_slice(&future_fmt.to_be_bytes());
    let new_oid = manifest_id(db_keys().k_oid(), db_keys().namespace, &mbytes);
    let new_manifest_path = future_manifest_dir
        .join(BLOCK_DIR)
        .join(format!("{}.block", oid_hex(new_oid)));
    std::fs::write(&new_manifest_path, &mbytes)
        .map_err(|e| format!("c3 write future manifest: {e}"))?;
    mslot.root_manifest_oid = new_oid.0;
    mslot.slot_generation += 1;
    write_both_root_slots(&future_manifest_dir, &mslot.serialize())?;

    let snap_before_manifest = snapshot_tree(&future_manifest_dir)?;
    match Database::open(&commit_cx, &future_manifest_dir, db_keys()).await {
        Err(OpenError::UnsupportedManifestFormat { format: 99, .. }) => {}
        other => {
            return Err(format!(
                "c3 expected OpenError::UnsupportedManifestFormat(99), got {other:?}"
            ));
        }
    }
    if snapshot_tree(&future_manifest_dir)? != snap_before_manifest {
        return Err("c3 refused future-manifest open modified files on disk".to_owned());
    }

    println!(
        "PASS campaign=backup_restore_and_version_compat backups=2 tamper_refused=true minor0_compat=true future_major_refused=true future_manifest_refused=true"
    );
    Ok(())
}

async fn campaign_failing_control(
    workdir: &Path,
    contexts: &PurposeContexts,
    events: &[SystemEvent],
) -> Result<(), String> {
    let commit_cx = contexts.commit();
    let query_cx = contexts.query();
    let live_dir = workdir.join("c4-failing-control-live");
    let oracle_dir = workdir.join("c4-failing-control-oracle");

    let mut db = Database::create(&commit_cx, &live_dir, db_keys())
        .await
        .map_err(|e| format!("c4 create: {e}"))?;
    for event in events {
        apply_event(&mut db, contexts, event, false).await?;
    }

    // Deliberately introduce an out-of-band divergence not present in the event stream.
    let mut rogue = WriteBatch::new(R_META);
    rogue.set_vertex_property(VId(102), P_STATE, Some(text("tampered-state")));
    db.write(&commit_cx, rogue)
        .await
        .map_err(|e| format!("c4 inject rogue write: {e}"))?;

    let cuts = [CommitSeq(5), CommitSeq(14)];
    let observed = capture_projection(&mut db, &query_cx, &cuts)?;
    let expected = build_independent_oracle(&oracle_dir, contexts, events, 14, &cuts).await?;
    assert_projections_equal("c4_failing_control", &expected, &observed)
}

fn parse_args() -> Result<(PathBuf, bool), String> {
    let mut workdir: Option<PathBuf> = None;
    let mut failing_control = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--workdir" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--workdir requires a path argument".to_owned())?;
                workdir = Some(PathBuf::from(value));
            }
            "--failing-control" => {
                failing_control = true;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    let dir = workdir.unwrap_or_else(|| {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        std::env::temp_dir().join(format!(
            "fgdb-audit08-consumer-{}-{nanos}",
            std::process::id()
        ))
    });
    Ok((dir, failing_control))
}

fn main() -> ExitCode {
    let (workdir, failing_control) = match parse_args() {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("ARGUMENT_ERROR: {error}");
            return ExitCode::from(2);
        }
    };
    if let Err(error) = std::fs::create_dir_all(&workdir) {
        eprintln!(
            "IO_ERROR: cannot create workdir {}: {error}",
            workdir.display()
        );
        return ExitCode::from(2);
    }

    let events = canonical_event_stream();
    let digest = fixture_digest(&events);
    println!(
        "AUDIT08_CONSUMER library_version={} root_format=v{}.{} fixture_events={} fixture_sha256={} mode={}",
        SUPPORTED_STORAGE_FORMAT.library_version,
        SUPPORTED_STORAGE_FORMAT.root_major,
        SUPPORTED_STORAGE_FORMAT.root_minor,
        events.len(),
        digest,
        if failing_control {
            "failing-control"
        } else {
            "qualify"
        }
    );

    let runtime = match fgdb::runtime_builder().build() {
        Ok(rt) => rt,
        Err(error) => {
            eprintln!("RUNTIME_ERROR: {error}");
            return ExitCode::from(2);
        }
    };
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);

    let result = runtime.block_on(async {
        if failing_control {
            campaign_failing_control(&workdir, &contexts, &events).await
        } else {
            campaign_core_projection(&workdir, &contexts, &events).await?;
            campaign_crash_and_replay(&workdir, &contexts, &events).await?;
            campaign_backup_restore_and_version_compat(&workdir, &contexts, &events).await?;
            Ok(())
        }
    });

    match result {
        Ok(()) => {
            println!("AUDIT08_CONSUMER_RESULT: PASS");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(1)
        }
    }
}
