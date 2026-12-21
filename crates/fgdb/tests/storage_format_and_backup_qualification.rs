//! End-to-end qualification tests for versioned storage-format compatibility,
//! typed fail-closed migration refusals, and persistent history backup/restore
//! (`Dicklesworthstone/frankengraphdb#8`).

#![forbid(unsafe_code)]

use asupersync::Budget;
use fgdb::{
    BufferLimits, BufferedOpenError, BufferedReadLimits, Database, DatabaseKeys, MemoryPool,
    OpenError, SUPPORTED_STORAGE_FORMAT, StorageFormatVersion, WriteBatch,
};
use fgdb_chronicle::{ROOT_FORMAT_MAJOR, ROOT_FORMAT_MINOR, RootSelection, RootStore, select_root};
use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId};
use fgdb_strata::manifest::manifest_id;
use fgdb_strata::store::BLOCK_DIR;
use fgdb_types::context::PurposeContexts;
use fgdb_types::ids::{DatabaseSecurityNamespaceId, ObjectId};
use fgdb_types::{CanonicalScalar, CommitSeq, EId, VId};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const SERVICE: LabelId = LabelId(1);
const HOST: LabelId = LabelId(2);
const RUNS_ON: RelationId = RelationId(1);
const NAME: PropertyKeyId = PropertyKeyId(1);

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn fresh_dir(tag: &str) -> PathBuf {
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!(
        "fgdb-audit08-qual-{tag}-{}-{seq}-{nanos}",
        std::process::id()
    ))
}

fn keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0x41; 32],
        DatabaseSecurityNamespaceId([0x42; 32]),
        [0x43; 32],
    )
}

fn text(s: &str) -> CanonicalScalar {
    CanonicalScalar::ucs_basic_text(s).expect("valid canonical text")
}

fn oid_hex(oid: ObjectId) -> String {
    let mut out = String::with_capacity(64);
    for byte in oid.0 {
        use core::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir).expect("read directory");
        for entry in entries {
            let entry = entry.expect("directory entry");
            let path = entry.path();
            let ft = entry.file_type().expect("file type");
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .expect("relative path")
                    .to_path_buf();
                let bytes = std::fs::read(&path).expect("read file bytes");
                files.insert(rel, bytes);
            }
        }
    }
    files
}

fn write_both_slots(db_dir: &Path, slot_bytes: &[u8; fgdb_chronicle::SLOT_LEN]) {
    let mut pair = Vec::with_capacity(fgdb_chronicle::ROOT_FILE_LEN);
    pair.extend_from_slice(slot_bytes);
    pair.extend_from_slice(slot_bytes);
    let root_path = db_dir.join("manifest.root");
    let staging = db_dir.join("manifest.root.qual-staging");
    std::fs::write(&staging, &pair).expect("stage manifest.root");
    std::fs::rename(&staging, &root_path).expect("replace manifest.root");
}

#[test]
fn storage_format_version_compatibility_and_typed_migration_refusals() {
    let runtime = fgdb::runtime_builder().build().expect("runtime");
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    let cx = contexts.commit();

    // 1. Verify active format descriptor on fresh database creation and reopen.
    let supported: StorageFormatVersion =
        Database::<asupersync::fs::UnixVfs>::supported_storage_format();
    assert_eq!(supported, SUPPORTED_STORAGE_FORMAT);
    assert_eq!(supported.library_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(supported.root_major, ROOT_FORMAT_MAJOR);
    assert_eq!(supported.root_minor, ROOT_FORMAT_MINOR);
    assert_eq!(supported.capsule_format, fgdb_chronicle::CAPSULE_FORMAT_V1);

    let db_dir = fresh_dir("format-compat");
    runtime.block_on(async {
        let mut db = Database::create(&cx, &db_dir, keys()).await.expect("create");
        assert_eq!(db.storage_format_version(), SUPPORTED_STORAGE_FORMAT);

        let mut b1 = WriteBatch::new(RUNS_ON);
        b1.create_vertex(VId(1), vec![SERVICE], vec![(NAME, text("api"))]);
        b1.create_vertex(VId(2), vec![HOST], vec![(NAME, text("node-a"))]);
        b1.add_edge(EId(10), VId(1), VId(2), vec![]);
        let seq1 = db.write(&cx, b1).await.expect("commit 1");
        assert_eq!(seq1, CommitSeq(1));
        assert_eq!(db.storage_format_version(), SUPPORTED_STORAGE_FORMAT);
        drop(db);

        // 2. Verify additive minor-0 compatibility: downgrade slot format_minor to 0
        //    with the documented minor-0 bare 2-byte PLAIN opener payload, reopen
        //    cleanly, confirm exact data and root_minor=0, then write to confirm
        //    forward minor upgrade to root_minor=1.
        let raw_root = std::fs::read(db_dir.join("manifest.root")).expect("read manifest.root");
        let slot = match select_root(&raw_root) {
            RootSelection::Selected { slot, .. } | RootSelection::IdenticalPair { slot } => *slot,
            other => {
                assert!(
                    matches!(
                        other,
                        RootSelection::Selected { .. } | RootSelection::IdenticalPair { .. }
                    ),
                    "expected credible root slot, got {other:?}"
                );
                return;
            }
        };
        let mut minor0_slot = slot.clone();
        minor0_slot.format_minor = 0;
        minor0_slot.bootstrap.opener_payload_len = 2;
        minor0_slot.bootstrap.opener_payload[2..].fill(0);
        write_both_slots(&db_dir, &minor0_slot.serialize());

        let mut reopened_minor0 = Database::open(&cx, &db_dir, keys())
            .await
            .expect("minor-0 slot must remain readable");
        assert_eq!(reopened_minor0.storage_format_version().root_major, 1);
        assert_eq!(reopened_minor0.storage_format_version().root_minor, 0);
        assert_eq!(
            reopened_minor0.neighbours(VId(1), RUNS_ON).expect("neighbours"),
            vec![VId(2)]
        );
        let mut b2 = WriteBatch::new(RUNS_ON);
        b2.create_vertex(VId(3), vec![HOST], vec![(NAME, text("node-b"))]);
        b2.add_edge(EId(11), VId(1), VId(3), vec![]);
        let seq2 = reopened_minor0.write(&cx, b2).await.expect("commit 2");
        assert_eq!(seq2, CommitSeq(2));
        assert_eq!(
            reopened_minor0.storage_format_version().root_minor,
            ROOT_FORMAT_MINOR
        );
        drop(reopened_minor0);

        // 3. Synthetic future storage format major v2.0 in manifest.root:
        //    MUST fail closed with typed OpenError::UnsupportedStorageFormat across
        //    ALL open entry points (writable open, read view, open_rebuilding,
        //    buffered read view) and write ZERO bytes to disk.
        let future_dir = fresh_dir("future-major");
        let backup = Database::open(&cx, &db_dir, keys())
            .await
            .expect("reopen source")
            .capture_history_backup()
            .expect("capture backup");
        backup.backup_to(&cx, &future_dir).await.expect("copy db");

        let future_root_raw =
            std::fs::read(future_dir.join("manifest.root")).expect("read future manifest.root");
        let mut future_slot = match select_root(&future_root_raw) {
            RootSelection::Selected { slot, .. } | RootSelection::IdenticalPair { slot } => *slot,
            other => {
                assert!(
                    matches!(
                        other,
                        RootSelection::Selected { .. } | RootSelection::IdenticalPair { .. }
                    ),
                    "expected credible slot in copied db, got {other:?}"
                );
                return;
            }
        };
        future_slot.format_major = ROOT_FORMAT_MAJOR + 1;
        future_slot.format_minor = 3;
        write_both_slots(&future_dir, &future_slot.serialize());

        let before_future_open = snapshot_tree(&future_dir);
        let expect_unsupported_storage = |err: OpenError, label: &str| {
            assert!(
                matches!(
                    err,
                    OpenError::UnsupportedStorageFormat {
                        found_major,
                        found_minor,
                        supported_major,
                        supported_minor,
                        ..
                    } if found_major == ROOT_FORMAT_MAJOR + 1
                        && found_minor == 3
                        && supported_major == ROOT_FORMAT_MAJOR
                        && supported_minor == ROOT_FORMAT_MINOR
                ),
                "{label}: expected OpenError::UnsupportedStorageFormat v2.3, got {err:?}"
            );
        };

        let err_open = Database::open(&cx, &future_dir, keys())
            .await
            .expect_err("writable open must refuse future major version");
        expect_unsupported_storage(err_open, "Database::open");

        let Err(err_view) = Database::open_read_view(&cx, &future_dir, keys()).await else {
            panic!("read view must refuse future major version");
        };
        expect_unsupported_storage(err_view, "Database::open_read_view");

        let err_rebuild = Database::open_rebuilding(&cx, &future_dir, keys())
            .await
            .expect_err("open_rebuilding must refuse future major version before writing");
        expect_unsupported_storage(err_rebuild, "Database::open_rebuilding");

        let pool = MemoryPool::new(16 * 1024 * 1024, 0).expect("memory pool");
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
        let err_buffered =
            Database::open_buffered_read_view(&cx, &future_dir, keys(), pool, limits)
                .await
                .expect_err("buffered read view must refuse future major version");
        assert!(
            matches!(
                err_buffered,
                BufferedOpenError::Open(OpenError::UnsupportedStorageFormat {
                    found_major,
                    found_minor: 3,
                    ..
                }) if found_major == ROOT_FORMAT_MAJOR + 1
            ),
            "expected BufferedOpenError::Open(UnsupportedStorageFormat), got {err_buffered:?}"
        );

        assert_eq!(
            snapshot_tree(&future_dir),
            before_future_open,
            "typed UnsupportedStorageFormat refusals must leave on-disk bytes untouched"
        );

        // 4. Synthetic future Strata manifest format (format = 99) referenced by an
        //    otherwise valid v1.1 root slot: MUST fail closed with
        //    OpenError::UnsupportedManifestFormat and write ZERO bytes.
        let future_manifest_dir = fresh_dir("future-manifest");
        backup
            .backup_to(&cx, &future_manifest_dir)
            .await
            .expect("copy db for future manifest");
        let store = RootStore::new(&future_manifest_dir);
        let mut slot = store.current(&cx).await.expect("current root slot");
        let old_oid = ObjectId(slot.root_manifest_oid);
        let manifest_path = future_manifest_dir
            .join(BLOCK_DIR)
            .join(format!("{}.block", oid_hex(old_oid)));
        let mut manifest_bytes = std::fs::read(&manifest_path).expect("read manifest block");
        let future_manifest_fmt: u16 = 99;
        manifest_bytes[4..6].copy_from_slice(&future_manifest_fmt.to_be_bytes());
        let new_oid = manifest_id(keys().k_oid(), keys().namespace, &manifest_bytes);
        let new_manifest_path = future_manifest_dir
            .join(BLOCK_DIR)
            .join(format!("{}.block", oid_hex(new_oid)));
        std::fs::write(&new_manifest_path, &manifest_bytes).expect("write future manifest block");
        slot.root_manifest_oid = new_oid.0;
        slot.slot_generation += 1;
        write_both_slots(&future_manifest_dir, &slot.serialize());

        let before_manifest_open = snapshot_tree(&future_manifest_dir);
        let err_manifest_open = Database::open(&cx, &future_manifest_dir, keys())
            .await
            .expect_err("writable open must refuse unsupported manifest format");
        assert!(
            matches!(
                err_manifest_open,
                OpenError::UnsupportedManifestFormat {
                    slot_manifest,
                    format: 99,
                    ..
                } if slot_manifest == new_oid
            ),
            "expected OpenError::UnsupportedManifestFormat(99), got {err_manifest_open:?}"
        );
        let Err(err_manifest_view) =
            Database::open_read_view(&cx, &future_manifest_dir, keys()).await
        else {
            panic!("read view must refuse unsupported manifest format");
        };
        assert!(
            matches!(
                err_manifest_view,
                OpenError::UnsupportedManifestFormat {
                    slot_manifest,
                    format: 99,
                    ..
                } if slot_manifest == new_oid
            ),
            "expected OpenError::UnsupportedManifestFormat(99) on read view, got {err_manifest_view:?}"
        );
        assert_eq!(
            snapshot_tree(&future_manifest_dir),
            before_manifest_open,
            "typed UnsupportedManifestFormat refusals must leave on-disk bytes untouched"
        );
    });
}

#[test]
fn persistent_history_backup_point_in_time_restore_and_tamper_refusal() {
    let runtime = fgdb::runtime_builder().build().expect("runtime");
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    let cx = contexts.commit();

    let source_dir = fresh_dir("backup-source");
    let backup_c1_dir = fresh_dir("backup-at-c1");
    let backup_c2_dir = fresh_dir("backup-at-c2");
    let tampered_dir = fresh_dir("backup-tampered");

    runtime.block_on(async {
        let mut db = Database::create(&cx, &source_dir, keys())
            .await
            .expect("create");

        let mut b1 = WriteBatch::new(RUNS_ON);
        b1.create_vertex(VId(1), vec![SERVICE], vec![(NAME, text("auth"))]);
        b1.create_vertex(VId(2), vec![HOST], vec![(NAME, text("host-1"))]);
        b1.add_edge(EId(100), VId(1), VId(2), vec![]);
        let seq1 = db.write(&cx, b1).await.expect("write 1");
        assert_eq!(seq1, CommitSeq(1));
        let marker_c1 = db.branch_head().expect("branch head").expect("marker 1");

        let mut b2 = WriteBatch::new(RUNS_ON);
        b2.create_vertex(VId(3), vec![HOST], vec![(NAME, text("host-2"))]);
        b2.add_edge(EId(101), VId(1), VId(3), vec![]);
        b2.set_vertex_property(VId(1), NAME, Some(text("auth-v2")));
        let seq2 = db.write(&cx, b2).await.expect("write 2");
        assert_eq!(seq2, CommitSeq(2));

        // Capture both a point-in-time backup at commit 1 and a head backup at commit 2.
        let src_c1 = db
            .capture_history_backup_at(marker_c1)
            .expect("capture backup at c1");
        let src_c2 = db.capture_history_backup().expect("capture backup at c2");
        let receipt_c1 = src_c1
            .backup_to(&cx, &backup_c1_dir)
            .await
            .expect("backup c1");
        let receipt_c2 = src_c2
            .backup_to(&cx, &backup_c2_dir)
            .await
            .expect("backup c2");
        assert_eq!(receipt_c1.marker, marker_c1);
        assert_eq!(receipt_c2.marker.commit_seq, CommitSeq(2));

        // Restore point-in-time c1 independently and verify exact commit-1 state.
        let restored_c1 = Database::open(&cx, &backup_c1_dir, keys())
            .await
            .expect("open restored c1");
        assert_eq!(restored_c1.frontier().expect("frontier"), CommitSeq(1));
        assert_eq!(
            restored_c1.neighbours(VId(1), RUNS_ON).expect("neighbours"),
            vec![VId(2)]
        );
        assert_eq!(
            restored_c1
                .vertex(VId(1))
                .expect("vertex 1")
                .expect("present")
                .props,
            vec![(
                NAME,
                fgdb_types::CanonicalPropertyValue::Scalar(text("auth"))
            )]
        );
        assert!(restored_c1.vertex(VId(3)).expect("v3 absent").is_none());

        // Restore head c2 independently and verify both live state and historical as-of c1.
        let restored_c2 = Database::open(&cx, &backup_c2_dir, keys())
            .await
            .expect("open restored c2");
        assert_eq!(restored_c2.frontier().expect("frontier"), CommitSeq(2));
        assert_eq!(
            restored_c2.neighbours(VId(1), RUNS_ON).expect("neighbours"),
            vec![VId(2), VId(3)]
        );
        assert_eq!(
            restored_c2
                .neighbours_at(VId(1), RUNS_ON, CommitSeq(1))
                .expect("as-of neighbours"),
            vec![VId(2)]
        );
        assert_eq!(
            restored_c2
                .vertex(VId(1))
                .expect("v1")
                .expect("present")
                .props,
            vec![(
                NAME,
                fgdb_types::CanonicalPropertyValue::Scalar(text("auth-v2"))
            )]
        );
        assert_eq!(
            restored_c2
                .vertex_at(VId(1), CommitSeq(1))
                .expect("v1 at c1")
                .expect("present")
                .props,
            vec![(
                NAME,
                fgdb_types::CanonicalPropertyValue::Scalar(text("auth"))
            )]
        );
        assert_eq!(
            restored_c2.partition_root().expect("restored root"),
            db.partition_root().expect("live root")
        );

        // Tampered backup MUST fail closed on open: corrupt both slots of manifest.root
        // beyond tear checksum validity.
        src_c2
            .backup_to(&cx, &tampered_dir)
            .await
            .expect("backup for tamper test");
        let tampered_root = tampered_dir.join("manifest.root");
        let mut raw = std::fs::read(&tampered_root).expect("read backup manifest.root");
        raw[16] ^= 0xff;
        raw[fgdb_chronicle::SLOT_LEN + 16] ^= 0xff;
        std::fs::write(&tampered_root, &raw).expect("corrupt backup manifest.root");

        let tamper_err = Database::open(&cx, &tampered_dir, keys())
            .await
            .expect_err("tampered backup must refuse to open");
        assert!(
            matches!(
                tamper_err,
                OpenError::Slot(fgdb_chronicle::StoreError::NoCredibleRoot)
            ),
            "expected NoCredibleRoot on corrupted manifest.root, got {tamper_err:?}"
        );
    });
}
