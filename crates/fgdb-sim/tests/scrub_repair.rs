//! Engine capsule scrub acceptance: exact inventory, canonical bytes, loss fencing,
//! retained-snapshot answers, and crashes at every repair I/O boundary.

#![recursion_limit = "256"]

use asupersync::fs::Vfs;
use asupersync::lab::run_async_under_lab;
use fgdb::{
    CAPSULE_OBJECT_KIND, Database, DatabaseKeys, EdgeRecord, GqlError, ReadError, RelationBind,
    ScrubCrashPoint, ScrubSummary, VertexRow, WriteBatch,
};
use fgdb_chronicle::capsule::{
    CAPSULE_HEADER_BYTES_V1, CapsuleKeys, CapsuleProfile, SealedCapsule, decode_container,
    encode_container,
};
use fgdb_chronicle::commit::{CAPSULE_DIR, CommitCoordinator, CommitError};
use fgdb_chronicle::marker::EffectSource;
use fgdb_chronicle::scrub::LostReason;
use fgdb_chronicle::symbol::HEADER_LEN_V1;
use fgdb_delta_types::RelationId;
use fgdb_sim::vfs::{FaultPlan, FaultVfs, Trigger};
use fgdb_types::context::{CommitCx, PurposeContexts};
use fgdb_types::ids::DatabaseSecurityNamespaceId;
use fgdb_types::{CommitSeq, EId, ObjectId, VId};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const R: RelationId = RelationId(1);
const PINNED: &str = "MATCH (a)-[:R]->(b) RETURN b";
const K_OID: [u8; 32] = [0x5a; 32];
const NAMESPACE: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([0x77; 32]);
const DEK: [u8; 32] = [0x3c; 32];
const COMMITS: usize = 4;

fn engine_keys() -> DatabaseKeys {
    DatabaseKeys::new(K_OID, NAMESPACE, DEK)
}

fn oracle_keys() -> CapsuleKeys {
    CapsuleKeys::new(
        K_OID,
        NAMESPACE,
        DEK,
        CAPSULE_OBJECT_KIND,
        CapsuleProfile::balanced(),
    )
}

fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    std::env::temp_dir().join(format!(
        "fgdb-scrub-{}-{}-{name}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

fn bind_r() -> RelationBind {
    RelationBind::new().with_relation("R", R)
}

fn four_batches() -> [WriteBatch; COMMITS] {
    let mut a = WriteBatch::new(R);
    a.create_vertex(VId(1), vec![], vec![]);
    a.create_vertex(VId(2), vec![], vec![]);
    a.add_edge(EId(10), VId(1), VId(2), vec![]);
    let mut b = WriteBatch::new(R);
    b.create_vertex(VId(3), vec![], vec![]);
    b.add_edge(EId(11), VId(3), VId(2), vec![]);
    let mut c = WriteBatch::new(R);
    c.create_vertex(VId(4), vec![], vec![]);
    c.add_edge(EId(12), VId(4), VId(1), vec![]);
    let mut d = WriteBatch::new(R);
    d.create_vertex(VId(5), vec![], vec![]);
    d.add_edge(EId(13), VId(5), VId(3), vec![]);
    [a, b, c, d]
}

async fn commit_four<V: Vfs + Clone>(database: &mut Database<V>, cx: &CommitCx) {
    for batch in four_batches() {
        database
            .write(cx, batch)
            .await
            .expect("commit distinct capsule");
    }
    assert_eq!(
        database.frontier().expect("frontier"),
        CommitSeq(COMMITS as u64)
    );
}

async fn committed_ids(cx: &CommitCx, dir: &Path) -> Vec<ObjectId> {
    // The expected inventory comes from durable markers, not scrub's output.
    let oracle = CommitCoordinator::open(cx, dir, oracle_keys())
        .await
        .expect("marker oracle");
    let ids: Vec<_> = oracle
        .chain()
        .entries()
        .iter()
        .map(|entry| match &entry.marker.effect_source {
            EffectSource::Local { capsule_ref, .. } => *capsule_ref,
        })
        .collect();
    assert_eq!(ids.len(), COMMITS);
    assert_eq!(
        id_set(&ids).len(),
        COMMITS,
        "all four commits have distinct objects"
    );
    ids
}

fn capsule_disk_path(dir: &Path, oid: ObjectId) -> PathBuf {
    let mut name = String::with_capacity(72);
    for byte in oid.0 {
        name.push(char::from_digit(u32::from(byte >> 4), 16).expect("nibble"));
        name.push(char::from_digit(u32::from(byte & 15), 16).expect("nibble"));
    }
    name.push_str(".capsule");
    dir.join(CAPSULE_DIR).join(name)
}

#[derive(Debug, PartialEq, Eq)]
struct Answers {
    at: CommitSeq,
    gql: Vec<VId>,
    vertices: Vec<VertexRow>,
    edges: Vec<EdgeRecord>,
    outgoing: Vec<Vec<VId>>,
    incoming: Vec<Vec<VId>>,
}

fn answers<V: Vfs + Clone>(database: &Database<V>) -> Vec<Answers> {
    (0..=COMMITS as u64)
        .map(|seq| {
            let at = CommitSeq(seq);
            let vertices = database
                .vertices_at(at)
                .expect("native vertices at retained snapshot");
            let edges = database
                .edges_at(at)
                .expect("native edges at retained snapshot");
            // Pin the fixture independently too: a shared before/after omission is not an oracle.
            assert_eq!(vertices.len(), if seq == 0 { 0 } else { seq as usize + 1 });
            assert_eq!(edges.len(), seq as usize);
            for row in &edges {
                assert_eq!(
                    database.edge_at(row.entry.eid, at).expect("native edge"),
                    Some(row.clone())
                );
            }
            Answers {
                at,
                gql: database
                    .execute_gql_at(PINNED, &bind_r(), at)
                    .expect("GQL at retained snapshot"),
                vertices,
                edges,
                outgoing: (1..=5)
                    .map(|vid| {
                        database
                            .neighbours_at(VId(vid), R, at)
                            .expect("native outgoing")
                    })
                    .collect(),
                incoming: (1..=5)
                    .map(|vid| {
                        database
                            .in_neighbours_at(VId(vid), R, at)
                            .expect("native incoming")
                    })
                    .collect(),
            }
        })
        .collect()
}

fn id_set(ids: &[ObjectId]) -> BTreeSet<ObjectId> {
    ids.iter().copied().collect()
}

fn assert_summary(
    summary: &ScrubSummary,
    clean: &[ObjectId],
    repaired: &[ObjectId],
    lost: &[ObjectId],
) {
    assert_eq!(
        summary.objects, COMMITS,
        "every marker-reachable object is enumerated"
    );
    assert_eq!(summary.clean.len(), clean.len(), "clean multiplicity");
    assert_eq!(
        summary.repaired.len(),
        repaired.len(),
        "repair multiplicity"
    );
    assert_eq!(summary.lost.len(), lost.len(), "lost multiplicity");
    assert_eq!(id_set(&summary.clean), id_set(clean));
    assert_eq!(id_set(&summary.repaired), id_set(repaired));
    assert_eq!(
        summary
            .lost
            .iter()
            .map(|item| item.object_id)
            .collect::<BTreeSet<_>>(),
        id_set(lost)
    );
}

fn flip_distinct_symbols(original: &[u8], oid: ObjectId, count: usize, mut seed: u64) -> Vec<u8> {
    let (descriptor, mut symbols) = decode_container(original).expect("decode genuine container");
    assert!(count <= symbols.len());
    let mut indices: Vec<_> = (0..symbols.len()).collect();
    for nth in 0..count {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let pick = nth + (seed as usize % (indices.len() - nth));
        indices.swap(nth, pick);
        let symbol = &mut symbols[indices[nth]];
        // Alter payload, preserving the descriptor, framing, symbol ID and old MAC.
        let payload_at =
            usize::from(HEADER_LEN_V1) + (seed as usize % usize::from(descriptor.symbol_size));
        symbol[payload_at] ^= 1 << ((seed >> 32) % 8);
    }
    let damaged = encode_container(&SealedCapsule {
        object_id: oid,
        descriptor,
        symbols,
    });
    assert_ne!(
        damaged, original,
        "the control really damages distinct authenticated symbols"
    );
    damaged
}

#[test]
fn scrub_enumerates_every_committed_capsule_and_repairs_within_budget() {
    let dir = scratch("enumerate-repair");
    let ((), report) = run_async_under_lab(0xbe01, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.commit();
        let mut database = Database::create(&cx, &dir, engine_keys())
            .await
            .expect("create");
        commit_four(&mut database, &cx).await;
        let before = answers(&database);
        drop(database);
        let ids = committed_ids(&cx, &dir).await;
        let mut database = Database::open(&cx, &dir, engine_keys())
            .await
            .expect("reopen after inventory oracle releases writer lease");
        assert_summary(
            &database.scrub(&cx).await.expect("clean scrub"),
            &ids,
            &[],
            &[],
        );
        let target = capsule_disk_path(&dir, ids[1]);
        let original = std::fs::read(&target).expect("original capsule");
        let damaged = flip_distinct_symbols(&original, ids[1], 1, 0xbe01);
        std::fs::write(&target, damaged).expect("plant payload corruption while handle is open");
        let clean = [ids[0], ids[2], ids[3]];
        assert_summary(
            &database.scrub(&cx).await.expect("repair scrub"),
            &clean,
            &[ids[1]],
            &[],
        );
        // Negative-control insertion target: resealing under any different nonce must fail here.
        assert_eq!(
            std::fs::read(&target).expect("repaired capsule"),
            original,
            "canonical container byte identity, not just recovered plaintext"
        );
        assert_summary(
            &database.scrub(&cx).await.expect("second scrub"),
            &ids,
            &[],
            &[],
        );
        assert_eq!(answers(&database), before);
        drop(database);
        let reopened = Database::open(&cx, &dir, engine_keys())
            .await
            .expect("cold reopen");
        assert_eq!(answers(&reopened), before);
    });
    assert!(report.lab_test_passed(), "lab failed: {report:?}");
}

#[test]
fn scrub_fences_a_changed_journal_before_repairing_any_capsule() {
    let ((), report) = run_async_under_lab(0xbe72, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.commit();
        let dir = scratch("live-journal");
        let path = dir.join(fgdb_chronicle::commit::COMMIT_LOG_NAME);
        let mut db = Database::create(&cx, &dir, engine_keys()).await.unwrap();
        assert_eq!(db.scrub(&cx).await.unwrap().objects, 0);
        commit_four(&mut db, &cx).await;
        let admitted = std::fs::read(&path).unwrap();
        drop(db);
        let ids = committed_ids(&cx, &dir).await;
        let capsule = capsule_disk_path(&dir, ids[0]);
        let pristine = std::fs::read(&capsule).unwrap();
        let degraded = flip_distinct_symbols(&pristine, ids[0], 1, 0x51);

        // A separately committed replacement passes ordinary framing, chain and
        // sequence checks through the very same frontier.
        let fork = scratch("live-journal-fork");
        let mut other = Database::create(&cx, &fork, engine_keys()).await.unwrap();
        let mut batches = four_batches();
        batches[0].create_vertex(VId(42), vec![], vec![]);
        for batch in batches {
            other.write(&cx, batch).await.unwrap();
        }
        let fork_bytes = std::fs::read(fork.join(fgdb_chronicle::commit::COMMIT_LOG_NAME)).unwrap();
        assert_ne!(fork_bytes, admitted);
        drop(other);

        let mut tail = admitted.clone();
        tail.extend_from_slice(&fgdb_chronicle::commit::ENTRY_MAGIC[..2]);
        for replacement in [
            Some(&admitted[..admitted.len() - 1]),
            Some(&fork_bytes[..]),
            Some(&tail[..]),
            None,
        ] {
            let mut db = Database::open(&cx, &dir, engine_keys()).await.unwrap();
            std::fs::write(&capsule, &degraded).unwrap();
            match replacement {
                Some(bytes) => std::fs::write(&path, bytes).unwrap(),
                None => std::fs::remove_file(&path).unwrap(),
            }
            assert!(db.scrub(&cx).await.is_err());
            assert!(matches!(db.frontier(), Err(ReadError::RecoveryRequired(_))));
            assert!(matches!(db.scrub(&cx).await, Err(CommitError::Poisoned)));
            assert_eq!(std::fs::read(&capsule).unwrap(), degraded);
            assert_eq!(std::fs::read(&path).ok().as_deref(), replacement);
            drop(db);
            std::fs::write(&path, &admitted).unwrap();
        }
        let mut db = Database::open(&cx, &dir, engine_keys()).await.unwrap();
        let clean = [ids[1], ids[2], ids[3]];
        assert_summary(&db.scrub(&cx).await.unwrap(), &clean, &[ids[0]], &[]);
        assert_eq!(db.frontier().unwrap(), CommitSeq(COMMITS as u64));
        assert_eq!(std::fs::read(&capsule).unwrap(), pristine);
        assert_eq!(std::fs::read(&path).unwrap(), admitted);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn scrub_repairs_missing_repair_symbol_inventory_after_truncation() {
    let dir = scratch("missing-symbols");
    let ((), report) = run_async_under_lab(0xbe02, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.commit();
        let mut database = Database::create(&cx, &dir, engine_keys())
            .await
            .expect("create");
        commit_four(&mut database, &cx).await;
        let before = answers(&database);
        drop(database);
        let ids = committed_ids(&cx, &dir).await;
        let mut database = Database::open(&cx, &dir, engine_keys())
            .await
            .expect("reopen before planting truncation");
        let target = capsule_disk_path(&dir, ids[2]);
        let original = std::fs::read(&target).expect("original capsule");
        let (descriptor, symbols) = decode_container(&original).expect("decode original");
        let missing = CapsuleProfile::balanced().erasure_budget();
        assert_eq!(missing, descriptor.repair_symbols as usize);
        let retained = symbols.len() - missing;
        let end = CAPSULE_HEADER_BYTES_V1
            + symbols[..retained]
                .iter()
                .map(|symbol| 4 + symbol.len())
                .sum::<usize>();
        let truncated = &original[..end];
        assert_eq!(
            decode_container(truncated)
                .expect("truncated inventory remains parseable")
                .1
                .len(),
            retained
        );
        std::fs::write(&target, truncated)
            .expect("drop all repair symbols but retain original declared inventory");
        assert_summary(
            &database.scrub(&cx).await.expect("repair missing symbols"),
            &[ids[0], ids[1], ids[3]],
            &[ids[2]],
            &[],
        );
        assert_eq!(
            std::fs::read(&target).expect("restored inventory"),
            original
        );
        assert_summary(
            &database.scrub(&cx).await.expect("second scrub"),
            &ids,
            &[],
            &[],
        );
        drop(database);
        let reopened = Database::open(&cx, &dir, engine_keys())
            .await
            .expect("cold reopen");
        assert_eq!(answers(&reopened), before);
    });
    assert!(report.lab_test_passed(), "lab failed: {report:?}");
}

async fn lost_control(cx: &CommitCx, dir: &Path, missing_file: bool) {
    let mut database = Database::create(cx, dir, engine_keys())
        .await
        .expect("create");
    commit_four(&mut database, cx).await;
    let before = answers(&database);
    drop(database);
    let ids = committed_ids(cx, dir).await;
    let mut database = Database::open(cx, dir, engine_keys())
        .await
        .expect("reopen before planting loss");
    let target = capsule_disk_path(dir, ids[3]);
    let original = std::fs::read(&target).expect("original capsule");
    let ruined = if missing_file {
        // Explicit bead control: only this test's unique scratch capsule is deleted.
        std::fs::remove_file(&target).expect("delete one marker-reachable capsule");
        None
    } else {
        let count = CapsuleProfile::balanced().erasure_budget() + 1;
        let bytes = flip_distinct_symbols(&original, ids[3], count, 0xbe03);
        std::fs::write(&target, &bytes).expect("damage beyond the erasure budget");
        Some(bytes)
    };
    // Scrub runs on the open handle. A reopen reads no capsule (fgdb-agp1o),
    // so it would not see the loss; the scrub pass is what finds it.
    let summary = database
        .scrub(cx)
        .await
        .expect("loss is a typed verdict, not a scrub I/O refusal");
    assert_summary(&summary, &ids[..3], &[], &[ids[3]]);
    assert_eq!(summary.lost[0].reason, LostReason::InsufficientSymbols);
    if let Some(bytes) = &ruined {
        assert_eq!(
            &std::fs::read(&target).expect("lost bytes retained"),
            bytes,
            "never rewrite beyond-budget evidence"
        );
    } else {
        assert!(
            !target.exists(),
            "scrub must not recreate a missing object from invented data"
        );
    }
    for snapshot in &before {
        assert!(
            matches!(
                database.edges_at(snapshot.at),
                Err(ReadError::RecoveryRequired(_))
            ),
            "native reads fail closed at every retained snapshot"
        );
        assert!(
            matches!(
                database.execute_gql_at(PINNED, &bind_r(), snapshot.at),
                Err(GqlError::Read(ReadError::RecoveryRequired(_)))
            ),
            "GQL must not return cached partial rows"
        );
    }
    drop(database);
    // A checkpoint open reads no capsule (fgdb-agp1o): it serves the published
    // generation. Reading the history is where the unrecoverable committed
    // capsule is refused, with a typed rebuild error.
    let mut reopened = Database::open(cx, dir, engine_keys())
        .await
        .expect("a checkpoint open reads no capsule");
    assert!(
        reopened
            .ensure_delta_window(cx, CommitSeq::ORIGIN)
            .await
            .is_err(),
        "materializing the history refuses the unrecoverable committed capsule \
         with a typed rebuild error"
    );
    drop(reopened);
    if let Some(bytes) = ruined {
        assert_eq!(
            std::fs::read(target).expect("evidence after refusal"),
            bytes
        );
    } else {
        assert!(!target.exists());
    }
}

#[test]
fn scrub_reports_deleted_marker_reachable_capsule_and_fences_reads() {
    let dir = scratch("deleted-capsule");
    let ((), report) = run_async_under_lab(0xbe03, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        lost_control(&contexts.commit(), &dir, true).await;
    });
    assert!(report.lab_test_passed(), "lab failed: {report:?}");
}

#[test]
fn scrub_beyond_budget_preserves_ruined_bytes_and_fences_reads() {
    let dir = scratch("beyond-budget");
    let ((), report) = run_async_under_lab(0xbe04, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        lost_control(&contexts.commit(), &dir, false).await;
    });
    assert!(report.lab_test_passed(), "lab failed: {report:?}");
}

#[test]
fn seeded_fault_matrix_repairs_every_commit_and_preserves_all_retained_answers() {
    for (seed, count) in [(0xbe11, 1), (0xbe12, 2), (0xbe13, 3)] {
        let dir = scratch(&format!("seeded-{seed:x}"));
        let ((), report) = run_async_under_lab(seed, move |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let cx = contexts.commit();
            let vfs = FaultVfs::unix(FaultPlan {
                seed,
                ..FaultPlan::faultless()
            });
            let mut database = Database::create_with_vfs(&cx, vfs.clone(), &dir, engine_keys())
                .await
                .expect("create through FaultVfs");
            commit_four(&mut database, &cx).await;
            let before = answers(&database);
            drop(database);
            let ids = committed_ids(&cx, &dir).await;
            let mut database = Database::open_with_vfs(&cx, vfs.clone(), &dir, engine_keys())
                .await
                .expect("reopen same fault model after inventory oracle");
            assert!(count <= CapsuleProfile::balanced().erasure_budget());
            let mut originals = Vec::new();
            for (index, oid) in ids.iter().copied().enumerate() {
                let path = capsule_disk_path(&dir, oid);
                let original = std::fs::read(&path).expect("original capsule");
                let damaged = flip_distinct_symbols(&original, oid, count, seed + index as u64);
                vfs.write(&path, &damaged)
                    .await
                    .expect("seeded distinct-symbol corruption across all commits");
                originals.push((path, original));
            }
            assert_summary(
                &database.scrub(&cx).await.expect("scrub through FaultVfs"),
                &[],
                &ids,
                &[],
            );
            for (path, original) in &originals {
                assert_eq!(
                    &std::fs::read(path).expect("canonical repaired container"),
                    original
                );
            }
            assert_summary(
                &database.scrub(&cx).await.expect("second scrub"),
                &ids,
                &[],
                &[],
            );
            assert_eq!(answers(&database), before);
            drop(database);
            vfs.crash().await.expect("discard every volatile handle");
            let reopened = Database::open(&cx, &dir, engine_keys())
                .await
                .expect("cold reopen after modeled process loss");
            assert_eq!(
                answers(&reopened),
                before,
                "seed {seed:x}: all retained GQL/native answers"
            );
        });
        assert!(
            report.lab_test_passed(),
            "seed {seed:x}: lab failed: {report:?}"
        );
    }
}

mod publication_metadata {
    use super::*;
    use fgdb::MemVfs;
    use fgdb_delta_types::PropertyKeyId;
    use fgdb_strata::root::RootFrame;
    use fgdb_strata::root_segment::SEGMENT_REFS;
    use fgdb_strata::store::BlockStore;
    use fgdb_types::CanonicalScalar;
    use std::collections::BTreeMap;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Kind {
        Manifest,
        Root,
        Segment,
        VertexPatch,
        EdgeBlock,
        EdgeProperties,
    }
    impl Kind {
        fn metadata(self) -> bool {
            matches!(self, Self::Manifest | Self::Root | Self::Segment)
        }
    }
    #[derive(Clone)]
    struct Object {
        kind: Kind,
        path: PathBuf,
        bytes: Vec<u8>,
        /// Whether `path` holds the object. A bulk commit's objects live in
        /// a commit pack instead (fgdb-79kyi); the packed-object campaign
        /// independently locates their containing file and byte ranges.
        loose: bool,
    }

    async fn remember(
        objects: &mut BTreeMap<ObjectId, Object>,
        vfs: &MemVfs,
        store: &BlockStore<MemVfs>,
        id: ObjectId,
        kind: Kind,
    ) {
        let path = store.path(id);
        let (loose, bytes) = on_disk(vfs, store, id).await;
        objects.insert(
            id,
            Object {
                kind,
                path,
                bytes,
                loose,
            },
        );
    }

    /// The stored bytes of `id` as the on-disk format holds them, read
    /// without the store's own lookup: its loose file, else its entry in a
    /// commit pack (`FGPK`, version 1, count, then `{id, offset u64, len
    /// u32}` entries). Returns whether the object is loose.
    async fn on_disk(vfs: &MemVfs, store: &BlockStore<MemVfs>, id: ObjectId) -> (bool, Vec<u8>) {
        let path = store.path(id);
        if let Ok(bytes) = vfs.read(&path).await {
            return (true, bytes);
        }
        let packs = path.parent().unwrap().join(fgdb_strata::store::PACK_DIR);
        let mut entries = vfs.read_dir(&packs).await.unwrap();
        while let Some(entry) = entries.next_entry().await.unwrap() {
            let pack = vfs.read(&entry.path()).await.unwrap();
            if pack.len() < 12 || pack[..4] != *b"FGPK" {
                continue;
            }
            let count = u32::from_le_bytes(pack[8..12].try_into().unwrap()) as usize;
            for row in pack[12..12 + count * 44].chunks(44) {
                if row[..32] == id.0 {
                    let offset = u64::from_le_bytes(row[32..40].try_into().unwrap()) as usize;
                    let len = u32::from_le_bytes(row[40..44].try_into().unwrap()) as usize;
                    return (false, pack[offset..offset + len].to_vec());
                }
            }
        }
        panic!("object {id:?} is neither loose nor packed");
    }

    struct Pack {
        path: PathBuf,
        bytes: Vec<u8>,
        members: Vec<(ObjectId, usize, usize)>,
    }

    // Test-only physical lookup, independent of BlockStore's pack index and
    // cache. Resolve it before damage so the expected loss inventory cannot
    // disappear with a broken container header or table.
    async fn containing_pack(vfs: &MemVfs, store: &BlockStore<MemVfs>, id: ObjectId) -> Pack {
        let dir = store
            .path(id)
            .parent()
            .unwrap()
            .join(fgdb_strata::store::PACK_DIR);
        let mut entries = vfs.read_dir(&dir).await.unwrap();
        while let Some(entry) = entries.next_entry().await.unwrap() {
            let path = entry.path();
            if path.extension().is_none_or(|extension| extension != "pack") {
                continue;
            }
            let bytes = vfs.read(&path).await.unwrap();
            assert_eq!(&bytes[..4], b"FGPK");
            let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
            let members: Vec<_> = bytes[12..12 + count * 44]
                .as_chunks::<44>()
                .0
                .iter()
                .map(|row| {
                    (
                        ObjectId(row[..32].try_into().unwrap()),
                        u64::from_le_bytes(row[32..40].try_into().unwrap()) as usize,
                        u32::from_le_bytes(row[40..44].try_into().unwrap()) as usize,
                    )
                })
                .collect();
            if members.iter().any(|member| member.0 == id) {
                return Pack {
                    path,
                    bytes,
                    members,
                };
            }
        }
        panic!("expected packed object {id:?}");
    }

    // The oracle walks the authenticated on-disk format BEFORE any mutation.
    // It does not use scrub's receipts accessor or its metadata read methods.
    async fn inventory(
        db: &Database<MemVfs>,
        cx: &CommitCx,
        vfs: &MemVfs,
        store: &BlockStore<MemVfs>,
    ) -> BTreeMap<ObjectId, Object> {
        let manifest = db.manifest().unwrap();
        let roots = store.resolve_manifest(cx, manifest).await.unwrap();
        let mut objects = BTreeMap::new();
        remember(&mut objects, vfs, store, manifest.0, Kind::Manifest).await;
        for (record, root) in roots {
            remember(&mut objects, vfs, store, record.root.0, Kind::Root).await;
            let bytes = vfs.read(&store.path(record.root.0)).await.unwrap();
            // Segments and V5 index segments are all root metadata.
            let mut segments = Vec::new();
            match fgdb_strata::root::decode_root_frame(&bytes).unwrap() {
                RootFrame::V3(_) => {}
                RootFrame::V4(frame) => segments.extend(
                    frame
                        .block_segments
                        .iter()
                        .chain(&frame.patch_segments)
                        .map(|reference| reference.segment_id),
                ),
                RootFrame::V5(frame)
                | RootFrame::V6(fgdb_strata::root::RootFrameV6 {
                    membership: frame, ..
                }) => {
                    for index in frame.block_index.iter().chain(&frame.patch_index) {
                        segments.push(index.segment_id);
                        let bytes = vfs.read(&store.path(index.segment_id)).await.unwrap();
                        let (index, _) = fgdb_strata::root_segment::decode_index(&bytes).unwrap();
                        segments.extend(index.segments.iter().map(|named| named.segment_id));
                    }
                    segments.extend(
                        frame
                            .block_segments
                            .iter()
                            .chain(&frame.patch_segments)
                            .map(|reference| reference.segment_id),
                    );
                }
            }
            for segment_id in segments {
                remember(&mut objects, vfs, store, segment_id, Kind::Segment).await;
            }
            for reference in root.blocks {
                let (_, bytes) = on_disk(vfs, store, reference.block_id).await;
                if let Some((id, _)) = fgdb_strata::decode_block_with_properties(&bytes).unwrap().1
                {
                    remember(&mut objects, vfs, store, id, Kind::EdgeProperties).await;
                }
                remember(
                    &mut objects,
                    vfs,
                    store,
                    reference.block_id,
                    Kind::EdgeBlock,
                )
                .await;
            }
            for reference in root.vertex_patches {
                remember(
                    &mut objects,
                    vfs,
                    store,
                    reference.patch_id,
                    Kind::VertexPatch,
                )
                .await;
            }
        }
        objects
    }

    fn verified(summary: &ScrubSummary, objects: &BTreeMap<ObjectId, Object>, lost: &[ObjectId]) {
        assert_eq!(summary.objects, 1);
        assert_eq!(summary.clean.len(), 1);
        assert!(summary.repaired.is_empty() && summary.lost.is_empty());
        for metadata in [false, true] {
            let expected: BTreeSet<_> = objects
                .iter()
                .filter_map(|(id, object)| (object.kind.metadata() == metadata).then_some(*id))
                .collect();
            let (count, clean, failures) = if metadata {
                (
                    summary.metadata_objects,
                    &summary.metadata_clean,
                    &summary.metadata_lost,
                )
            } else {
                (
                    summary.block_objects,
                    &summary.block_clean,
                    &summary.block_lost,
                )
            };
            assert_eq!(count, expected.len());
            let expected_lost: BTreeSet<_> = expected
                .iter()
                .copied()
                .filter(|id| lost.contains(id))
                .collect();
            let expected_clean: BTreeSet<_> =
                expected.difference(&expected_lost).copied().collect();
            assert_eq!(clean.len(), expected_clean.len());
            assert_eq!(id_set(clean), expected_clean);
            assert_eq!(failures.len(), expected_lost.len());
            assert_eq!(
                failures
                    .iter()
                    .map(|failure| failure.object_id)
                    .collect::<BTreeSet<_>>(),
                expected_lost
            );
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Damage {
        Flip,
        Truncate,
        Missing,
        LegacySegmentBoundary,
        Oversized,
    }

    #[derive(Clone, Copy, Debug)]
    enum PackDamage {
        BlockPayload,
        PropertyPayload,
        Header,
        TableOffset,
        TableIdentity,
        Truncate,
        TrailingBytes,
        Missing,
    }

    #[test]
    fn scrub_rereads_packed_storage_after_clean_sweeps_and_fences_every_loss() {
        let ((), report) = run_async_under_lab(0x5c15, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let cx = contexts.commit();
            let vfs = MemVfs::new().unwrap();
            let dir = vfs.database_dir();
            let mut db = Database::create_with_vfs(&cx, vfs.clone(), &dir, engine_keys())
                .await
                .unwrap();
            let edges = fgdb_strata::store::PACK_MIN_OBJECTS as u128 + 1;
            let mut batch = WriteBatch::new(R);
            for id in 1..=edges + 1 {
                batch.create_vertex(VId(id), vec![], vec![]);
            }
            for id in 1..=edges {
                batch.add_edge(
                    EId(id),
                    VId(id),
                    VId(edges + 1),
                    vec![(PropertyKeyId(2), CanonicalScalar::Int(id as i64))],
                );
            }
            db.write(&cx, batch).await.unwrap();
            let store = BlockStore::open_with_vfs(&cx, vfs.clone(), &dir, K_OID, NAMESPACE)
                .await
                .unwrap();
            let objects = inventory(&db, &cx, &vfs, &store).await;
            let block = *objects
                .iter()
                .find(|(_, object)| object.kind == Kind::EdgeBlock && !object.loose)
                .unwrap()
                .0;
            let pack = containing_pack(&vfs, &store, block).await;
            let property = pack
                .members
                .iter()
                .find(|(id, _, _)| {
                    objects
                        .get(id)
                        .is_some_and(|object| object.kind == Kind::EdgeProperties)
                })
                .unwrap()
                .0;
            let all_lost: Vec<_> = pack
                .members
                .iter()
                .filter_map(|(id, _, _)| objects.contains_key(id).then_some(*id))
                .collect();
            assert!(all_lost.len() >= fgdb_strata::store::PACK_MIN_OBJECTS);

            for damage in [
                PackDamage::BlockPayload,
                PackDamage::PropertyPayload,
                PackDamage::Header,
                PackDamage::TableOffset,
                PackDamage::TableIdentity,
                PackDamage::Truncate,
                PackDamage::TrailingBytes,
                PackDamage::Missing,
            ] {
                // Both sweeps run through the SAME live database handle.
                // Ordinary getters would leave the whole pack resident and
                // make the later sweep falsely report clean storage.
                verified(&db.scrub(&cx).await.unwrap(), &objects, &[]);
                verified(&db.scrub(&cx).await.unwrap(), &objects, &[]);
                let mut damaged = pack.bytes.clone();
                let (lost, reason) = match damage {
                    PackDamage::BlockPayload | PackDamage::PropertyPayload => {
                        let target = if matches!(damage, PackDamage::BlockPayload) {
                            block
                        } else {
                            property
                        };
                        let (_, offset, len) = pack
                            .members
                            .iter()
                            .find(|member| member.0 == target)
                            .unwrap();
                        damaged[offset + len / 2] ^= 1;
                        (vec![target], LostReason::IdentityMismatch)
                    }
                    PackDamage::TableIdentity => {
                        let at = pack
                            .members
                            .iter()
                            .position(|member| member.0 == block)
                            .unwrap();
                        damaged[12 + at * 44] ^= 0x80;
                        let substituted =
                            ObjectId(damaged[12 + at * 44..12 + at * 44 + 32].try_into().unwrap());
                        assert!(!objects.contains_key(&substituted));
                        (vec![block], LostReason::Unusable)
                    }
                    _ => {
                        match damage {
                            PackDamage::Header => damaged[0] ^= 1,
                            PackDamage::TableOffset => damaged[12 + 32] ^= 1,
                            PackDamage::Truncate => {
                                damaged.pop();
                            }
                            PackDamage::TrailingBytes => damaged.push(0),
                            PackDamage::Missing => {}
                            _ => unreachable!("handled individual member damage"),
                        }
                        (all_lost.clone(), LostReason::Unusable)
                    }
                };
                let kept = pack.path.with_extension("scrub-kept");
                if matches!(damage, PackDamage::Missing) {
                    vfs.rename(&pack.path, &kept).await.unwrap();
                } else {
                    vfs.write(&pack.path, &damaged).await.unwrap();
                }
                let summary = db.scrub(&cx).await.unwrap();
                verified(&summary, &objects, &lost);
                assert!(
                    summary
                        .block_lost
                        .iter()
                        .chain(&summary.metadata_lost)
                        .all(|loss| loss.reason == reason),
                    "{damage:?}: {summary:?}"
                );
                assert!(matches!(db.frontier(), Err(ReadError::RecoveryRequired(_))));
                assert!(matches!(
                    db.vertex(VId(1)),
                    Err(ReadError::RecoveryRequired(_))
                ));
                assert!(matches!(db.scrub(&cx).await, Err(CommitError::Poisoned)));
                drop(db);
                if matches!(damage, PackDamage::Missing) {
                    assert!(vfs.read(&pack.path).await.is_err());
                    assert_eq!(vfs.read(&kept).await.unwrap(), pack.bytes);
                    vfs.rename(&kept, &pack.path).await.unwrap();
                } else {
                    assert_eq!(
                        vfs.read(&pack.path).await.unwrap(),
                        damaged,
                        "{damage:?}: scrub must preserve damaged physical evidence"
                    );
                    vfs.write(&pack.path, &pack.bytes).await.unwrap();
                }
                db = Database::open_with_vfs(&cx, vfs.clone(), &dir, engine_keys())
                    .await
                    .unwrap();
                assert_eq!(db.frontier().unwrap(), CommitSeq(1));
                assert_eq!(db.edges().unwrap().len(), edges as usize);
                assert_eq!(db.vertices().unwrap().len(), edges as usize + 1);
            }
            verified(&db.scrub(&cx).await.unwrap(), &objects, &[]);
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn every_admitted_metadata_family_and_vertex_patch_is_swept_even_with_damaged_parents() {
        let ((), report) = run_async_under_lab(0x5c14, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let cx = contexts.commit();
            let vfs = MemVfs::new().unwrap();
            let dir = vfs.database_dir();
            let mut db = Database::create_with_vfs(&cx, vfs.clone(), &dir, engine_keys())
                .await
                .unwrap();
            let mut batch = WriteBatch::new(R);
            let edges = SEGMENT_REFS as u128 + 1;
            for id in 1..=edges + 1 {
                batch.create_vertex(
                    VId(id),
                    vec![],
                    vec![(PropertyKeyId(1), CanonicalScalar::Int(id as i64))],
                );
            }
            for id in 1..=edges {
                // A distinct source per family forces a real V4 block segment.
                batch.add_edge(
                    EId(id),
                    VId(id),
                    VId(edges + 1),
                    vec![(PropertyKeyId(2), CanonicalScalar::Int(7))],
                );
            }
            db.write(&cx, batch).await.unwrap();
            let store = BlockStore::open_with_vfs(&cx, vfs.clone(), &dir, K_OID, NAMESPACE)
                .await
                .unwrap();
            let objects = inventory(&db, &cx, &vfs, &store).await;
            assert!(objects.values().any(|object| object.kind == Kind::Segment));
            assert!(
                objects
                    .values()
                    .any(|object| object.kind == Kind::VertexPatch)
            );
            // An object-shaped orphan is not made reachable by its filename.
            let orphan = store.path(ObjectId([0xf3; 32]));
            vfs.write(&orphan, b"unpublished and malformed")
                .await
                .unwrap();
            verified(&db.scrub(&cx).await.unwrap(), &objects, &[]);
            let selected: Vec<_> = [Kind::Manifest, Kind::Root, Kind::Segment, Kind::VertexPatch]
                .into_iter()
                .map(|kind| {
                    let (id, object) = objects
                        .iter()
                        .find(|(_, object)| object.kind == kind)
                        .unwrap();
                    (*id, object.clone())
                })
                .collect();
            // Damage is planted by path, so every damaged object must be the
            // file at that path; a packed one would leave the damage unread.
            assert!(selected.iter().all(|(_, object)| object.loose));
            assert!(
                objects
                    .values()
                    .any(|object| object.kind == Kind::EdgeBlock && !object.loose),
                "this commit's blocks are packed, so the inventory crossed a pack"
            );
            for (id, object) in &selected {
                for damage in [
                    Damage::Flip,
                    Damage::Truncate,
                    Damage::Missing,
                    Damage::LegacySegmentBoundary,
                    Damage::Oversized,
                ] {
                    if matches!(damage, Damage::LegacySegmentBoundary)
                        && object.kind != Kind::Segment
                    {
                        continue;
                    }
                    if matches!(damage, Damage::Oversized)
                        && !matches!(object.kind, Kind::Segment | Kind::VertexPatch)
                    {
                        continue; // Large root/manifest caps have sparse-file store tests.
                    }
                    let kept = object.path.with_extension("scrub-kept");
                    let damaged = match damage {
                        Damage::Flip => {
                            let mut bytes = object.bytes.clone();
                            bytes[object.bytes.len() / 2] ^= 1;
                            bytes
                        }
                        Damage::Truncate => object.bytes[..object.bytes.len() / 2].to_vec(),
                        Damage::Missing => Vec::new(),
                        // Keep the old V1-size input: V2's descriptor ceiling
                        // admits its length, then its wrong identity refuses.
                        Damage::LegacySegmentBoundary => {
                            vec![0; fgdb_strata::root_segment::SEGMENT_BYTES + 1]
                        }
                        Damage::Oversized => vec![
                            0;
                            if object.kind == Kind::Segment {
                                fgdb_strata::root_segment::MAX_SEGMENT_BYTES + 1
                            } else {
                                fgdb_strata::MAX_BLOCK_ENTRIES as usize * 64 + 1
                            }
                        ],
                    };
                    if matches!(damage, Damage::Missing) {
                        vfs.rename(&object.path, &kept).await.unwrap();
                    } else {
                        vfs.write(&object.path, &damaged).await.unwrap();
                    }
                    let summary = db.scrub(&cx).await.unwrap();
                    verified(&summary, &objects, &[*id]);
                    let expected_reason = if matches!(damage, Damage::Missing | Damage::Oversized) {
                        LostReason::Unusable
                    } else {
                        LostReason::IdentityMismatch
                    };
                    let loss = summary
                        .metadata_lost
                        .iter()
                        .chain(&summary.block_lost)
                        .next()
                        .unwrap();
                    assert_eq!(loss.reason, expected_reason, "{:?} {damage:?}", object.kind);
                    assert!(matches!(
                        db.vertex(VId(1)),
                        Err(ReadError::RecoveryRequired(_))
                    ));
                    assert!(matches!(db.scrub(&cx).await, Err(CommitError::Poisoned)));
                    drop(db);
                    if matches!(damage, Damage::Missing) {
                        assert!(vfs.read(&object.path).await.is_err());
                        assert_eq!(vfs.read(&kept).await.unwrap(), object.bytes);
                        vfs.rename(&kept, &object.path).await.unwrap();
                    } else {
                        assert_eq!(
                            vfs.read(&object.path).await.unwrap(),
                            damaged,
                            "scrub must preserve loss evidence"
                        );
                        vfs.write(&object.path, &object.bytes).await.unwrap();
                    }
                    db = Database::open_with_vfs(&cx, vfs.clone(), &dir, engine_keys())
                        .await
                        .unwrap();
                    assert_eq!(db.edges().unwrap().len(), edges as usize);
                    assert_eq!(db.vertices().unwrap().len(), edges as usize + 1);
                }
            }
            // A traversal which rereads a parent to discover its children would
            // stop at the manifest/root/segment and miss another planted loss.
            for (_, object) in &selected {
                let mut damaged = object.bytes.clone();
                damaged[0] ^= 1;
                vfs.write(&object.path, &damaged).await.unwrap();
            }
            let lost: Vec<_> = selected.iter().map(|(id, _)| *id).collect();
            verified(&db.scrub(&cx).await.unwrap(), &objects, &lost);
            assert!(matches!(db.frontier(), Err(ReadError::RecoveryRequired(_))));
            assert_eq!(
                vfs.read(&orphan).await.unwrap(),
                b"unpublished and malformed"
            );
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn a_cancelled_sweep_cannot_restore_health_without_verifying_the_inventory() {
        // A runtime request context, not the lab root task: the sweep's first
        // checkpoint acknowledges the cancellation, and a lab task that
        // acknowledges its own cancellation completes as cancelled, so the lab
        // discards the very outcome this law asserts.
        let runtime = asupersync::runtime::RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.commit();
        runtime.block_on(async {
            let mut db = Database::open_memory(&cx, engine_keys()).await.unwrap();
            root.set_cancel_requested(true);
            assert!(matches!(db.scrub(&cx).await,
                Err(CommitError::Io(error)) if error.kind() == std::io::ErrorKind::Interrupted));
            assert!(matches!(db.frontier(), Err(ReadError::RecoveryRequired(_))));
            // Lifting the cancellation does not let a second sweep restore it.
            root.set_cancel_requested(false);
            assert!(matches!(db.scrub(&cx).await, Err(CommitError::Poisoned)));
            assert!(matches!(db.frontier(), Err(ReadError::RecoveryRequired(_))));
        });
    }
}

#[test]
fn every_repair_io_crash_preserves_recoverable_old_or_identical_repaired_container() {
    let points = [
        ScrubCrashPoint::AfterTempCreate,
        ScrubCrashPoint::AfterTempWrite,
        ScrubCrashPoint::AfterTempFlush,
        ScrubCrashPoint::AfterTempFileSync,
        ScrubCrashPoint::AfterRename,
        ScrubCrashPoint::AfterDirectorySync,
    ];
    // Never is essential: if rename happens to survive, skipping the temp file
    // fsync must expose an empty inode, not be hidden by rolling the rename back.
    for (loss_index, dirent_loss) in [Trigger::Never, Trigger::Always].into_iter().enumerate() {
        for (point_index, point) in points.into_iter().enumerate() {
            let seed = 0xbe20 + (loss_index * points.len() + point_index) as u64;
            let dir = scratch(&format!("crash-{loss_index}-{point_index}"));
            let ((), report) = run_async_under_lab(seed, move |root| async move {
                let contexts = PurposeContexts::narrow_runtime_root(&root);
                let cx = contexts.commit();
                let vfs = FaultVfs::unix(FaultPlan {
                    seed,
                    dirent_loss,
                    ..FaultPlan::faultless()
                });
                let mut database = Database::create_with_vfs(&cx, vfs.clone(), &dir, engine_keys())
                    .await
                    .expect("create through crash model");
                commit_four(&mut database, &cx).await;
                let before = answers(&database);
                drop(database);
                let ids = committed_ids(&cx, &dir).await;
                let mut database = Database::open_with_vfs(&cx, vfs.clone(), &dir, engine_keys())
                    .await
                    .expect("reopen same crash model before planting damage");
                let originals: Vec<_> = ids
                    .iter()
                    .copied()
                    .map(|oid| {
                        let path = capsule_disk_path(&dir, oid);
                        let bytes = std::fs::read(&path).expect("original capsule");
                        (path, bytes)
                    })
                    .collect();
                let (target, original) = &originals[1];
                let damaged = flip_distinct_symbols(original, ids[1], 2, seed);
                vfs.write(target, &damaged)
                    .await
                    .expect("plant durable recoverable old image through the inode cache");
                let result = database.scrub_with_crash(&cx, Some(point)).await;
                assert!(
                    matches!(&result, Err(CommitError::Io(error)) if error.kind() == std::io::ErrorKind::Interrupted),
                    "production repair must reach {point:?}: {result:?}"
                );
                drop(database);
                vfs.crash()
                    .await
                    .expect("real modeled crash at repair boundary");
                let survived = std::fs::read(target).expect("committed capsule name survives");
                // Negative-control insertion target: remove temp sync before rename.
                // AfterRename + dirent_loss Never then leaves neither legal image.
                assert!(
                    survived == damaged || survived == *original,
                    "{point:?}, loss={dirent_loss:?}: neither old recoverable nor exact canonical bytes survived"
                );
                for (index, (path, bytes)) in originals.iter().enumerate() {
                    if index != 1 {
                        assert_eq!(&std::fs::read(path).expect("untouched capsule"), bytes);
                    }
                }
                let mut reopened = Database::open(&cx, &dir, engine_keys())
                    .await
                    .expect("cold reopen must decode whichever image survived");
                assert_eq!(
                    answers(&reopened),
                    before,
                    "all retained answers after {point:?}"
                );
                let summary = reopened
                    .scrub(&cx)
                    .await
                    .expect("resume repair after crash");
                if survived == damaged {
                    assert_summary(&summary, &[ids[0], ids[2], ids[3]], &[ids[1]], &[]);
                } else {
                    assert_summary(&summary, &ids, &[], &[]);
                }
                assert_eq!(
                    &std::fs::read(target).expect("canonical after resumed repair"),
                    original
                );
                assert_summary(
                    &reopened.scrub(&cx).await.expect("resumed second scrub"),
                    &ids,
                    &[],
                    &[],
                );
            });
            assert!(
                report.lab_test_passed(),
                "{point:?}, loss={dirent_loss:?}: lab failed: {report:?}"
            );
        }
    }
}
