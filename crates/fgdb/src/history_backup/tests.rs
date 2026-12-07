use super::*;
use crate::{EdgeRecord, VertexRow, WriteBatch};
use asupersync::fs::{Metadata, OpenOptions, Permissions, ReadDir};
use asupersync::lab::run_async_under_lab;
use fgdb_chronicle::marker::CHAIN_ORIGIN;
use fgdb_delta_types::catalog::{CatalogSymbol, CatalogSymbolKind, SymbolCatalog};
use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId};
use fgdb_strata::catalog::SchemaCatalog;
use fgdb_types::{
    CanonicalScalar, DatabaseSecurityNamespaceId, EId, ObjectId, PurposeContexts, VId,
};
use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::task::Poll;

const FIRST: VId = VId((1_u128 << 100) + 1);
const SECOND: VId = VId((1_u128 << 100) + 2);
const ISOLATE: VId = VId((1_u128 << 100) + 3);
const EARLY_EDGE: EId = EId((1_u128 << 105) + 1);
const PARALLEL_EDGE: EId = EId((1_u128 << 105) + 2);

fn keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0xa1; 32],
        DatabaseSecurityNamespaceId([0xa2; 32]),
        [0xa3; 32],
    )
}

fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "fgdb-history-backup-{name}-{}-{nonce}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed),
    ));
    std::fs::create_dir(&path).unwrap();
    std::fs::canonicalize(path).unwrap()
}

fn inventory(path: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn visit(root: &Path, path: &Path, files: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in std::fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                visit(root, &path, files);
            } else {
                files.insert(
                    path.strip_prefix(root).unwrap().to_path_buf(),
                    std::fs::read(&path).unwrap(),
                );
            }
        }
    }
    let mut files = BTreeMap::new();
    visit(path, path, &mut files);
    files
}

fn bindings(later: bool) -> SymbolCatalog {
    let mut catalog = SymbolCatalog::default();
    let entries = if later {
        [
            ("LaterLabel", CatalogSymbol::Label(LabelId(2))),
            ("LaterRelation", CatalogSymbol::Relation(RelationId(9))),
            ("later_property", CatalogSymbol::Property(PropertyKeyId(3))),
        ]
    } else {
        [
            ("Person", CatalogSymbol::Label(LabelId(1))),
            ("Knows", CatalogSymbol::Relation(RelationId(7))),
            ("score", CatalogSymbol::Property(PropertyKeyId(1))),
        ]
    };
    catalog.bind_all(entries).unwrap();
    catalog
}

struct Expected {
    cut: (CommitSeq, Digest),
    vertices: Vec<VertexRow>,
    edges: Vec<EdgeRecord>,
    catalog: Arc<SchemaCatalog>,
}

impl Expected {
    fn capture<V: Vfs + Clone>(db: &Database<V>) -> Self {
        Self {
            cut: (db.frontier().unwrap(), db.coordinator.chain().chain_value()),
            vertices: db.vertices().unwrap(),
            edges: db.edges().unwrap(),
            catalog: Arc::clone(&db.snapshot.schema.catalog),
        }
    }

    fn assert_database<V: Vfs + Clone>(&self, db: &Database<V>) {
        assert_eq!(db.frontier().unwrap(), self.cut.0);
        assert_eq!(db.coordinator.chain().chain_value(), self.cut.1);
        assert_eq!(db.vertices().unwrap(), self.vertices);
        assert_eq!(db.edges().unwrap(), self.edges);
        assert_eq!(db.symbol_catalog().unwrap(), self.catalog.symbols());
        assert_eq!(db.snapshot.schema.catalog, self.catalog);
    }
}

struct Fixture {
    db: Database<UnixVfs>,
    early: Expected,
    latest: Expected,
    first_catalog: ObjectId,
    first_transition: ObjectId,
}

async fn fixture(cx: &CommitCx, path: &Path, keys: DatabaseKeys) -> Fixture {
    let mut db = Database::create(cx, path, keys).await.unwrap();
    assert_eq!(
        db.register_symbols(cx, &bindings(false)).await.unwrap(),
        CommitSeq(1)
    );
    let first_catalog = db.snapshot.schema.reference.unwrap().root.0;
    let first_transition = db
        .snapshot
        .delta_index
        .get(CommitSeq(1))
        .unwrap()
        .coordinate_entries()[0]
        .schema_transition
        .unwrap();
    let mut batch = WriteBatch::new(RelationId(7));
    for (id, score) in [(FIRST, 10), (SECOND, 20), (ISOLATE, 30)] {
        batch.create_vertex(
            id,
            vec![LabelId(1)],
            vec![(PropertyKeyId(1), CanonicalScalar::Int(score))],
        );
    }
    batch.add_edge(
        EARLY_EDGE,
        FIRST,
        SECOND,
        vec![(PropertyKeyId(1), CanonicalScalar::Int(50))],
    );
    batch.add_edge(PARALLEL_EDGE, FIRST, SECOND, vec![]);
    assert_eq!(db.write(cx, batch).await.unwrap(), CommitSeq(2));
    let early = Expected::capture(&db);
    assert_eq!(
        db.register_symbols(cx, &bindings(true)).await.unwrap(),
        CommitSeq(3)
    );
    let mut batch = WriteBatch::new(RelationId(7));
    batch.set_vertex_property(FIRST, PropertyKeyId(1), Some(CanonicalScalar::Int(99)));
    batch.delete_edge(EARLY_EDGE);
    batch.create_vertex(
        VId((1_u128 << 100) + 4),
        vec![LabelId(2)],
        vec![(PropertyKeyId(3), CanonicalScalar::Int(42))],
    );
    assert_eq!(db.write(cx, batch).await.unwrap(), CommitSeq(4));
    let latest = Expected::capture(&db);
    Fixture {
        db,
        early,
        latest,
        first_catalog,
        first_transition,
    }
}

#[test]
fn origin_and_catalog_complete_cuts_reopen_without_source_or_writer_release() {
    let ((), report) = run_async_under_lab(0xbac0_0011, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.commit();
        for encoded in [false, true] {
            let parent = scratch(if encoded { "encoded" } else { "plain" });
            let source = parent.join("source");
            let keys = if encoded {
                keys().with_default_strata_ecs()
            } else {
                keys()
            };
            let blank_source = parent.join("blank-source");
            let blank = Database::create(&cx, &blank_source, keys.clone())
                .await
                .unwrap();
            let blank_before = inventory(&blank_source);
            let blank_expected = Expected::capture(&blank);
            let blank_destination = parent.join("blank-archive");
            Database::backup_history_through(
                &cx,
                &blank_source,
                &blank_destination,
                keys.clone(),
                blank_expected.cut,
            )
            .await
            .unwrap();
            let blank_restored = Database::open(&cx, &blank_destination, keys.clone())
                .await
                .unwrap();
            blank_expected.assert_database(&blank_restored);
            assert_eq!(inventory(&blank_source), blank_before);
            drop(blank_restored);
            drop(blank);

            let mut fixture = fixture(&cx, &source, keys.clone()).await;
            // A conflicting rename is unsupported by the immutable catalog;
            // refusal must not manufacture a generation for the archive.
            let mut rename = SymbolCatalog::default();
            rename
                .bind("RenamedPerson", CatalogSymbol::Label(LabelId(1)))
                .unwrap();
            assert!(fixture.db.register_symbols(&cx, &rename).await.is_err());
            fixture.latest.assert_database(&fixture.db);
            let before = inventory(&source);
            let empty = parent.join("origin");
            assert_eq!(
                Database::backup_history_through(
                    &cx,
                    &source,
                    &empty,
                    keys.clone(),
                    (CommitSeq::ORIGIN, CHAIN_ORIGIN),
                )
                .await
                .unwrap(),
                CHAIN_ORIGIN
            );
            let origin = Database::open(&cx, &empty, keys.clone()).await.unwrap();
            assert_eq!(origin.frontier().unwrap(), CommitSeq::ORIGIN);
            assert!(origin.vertices().unwrap().is_empty());
            assert!(origin.edges().unwrap().is_empty());
            assert!(origin.symbol_catalog().unwrap().is_empty());
            drop(origin);

            for (name, expected) in [("historical", &fixture.early), ("current", &fixture.latest)] {
                let destination = parent.join(name);
                assert_eq!(
                    Database::backup_history_through(
                        &cx,
                        &source,
                        &destination,
                        keys.clone(),
                        expected.cut,
                    )
                    .await
                    .unwrap(),
                    expected.cut.1
                );
                assert!(destination.join("manifest.root").is_file());
                assert!(!destination.join("keys").exists());
                assert_eq!(
                    inventory(&source),
                    before,
                    "the live source is byte-for-byte read-only"
                );

                // No source graph, catalog, marker or capsule path is available
                // to this physical open. The source writer remains alive.
                let unavailable = parent.join("source-unavailable");
                std::fs::rename(&source, &unavailable).unwrap();
                let restored = Database::open(&cx, &destination, keys.clone()).await;
                std::fs::rename(&unavailable, &source).unwrap();
                let mut restored = restored.unwrap();
                expected.assert_database(&restored);
                let early_names = restored.symbol_catalog_at(fixture.early.cut.0).unwrap();
                assert_eq!(
                    early_names.resolve(CatalogSymbolKind::Relation, "Knows"),
                    Some(CatalogSymbol::Relation(RelationId(7)))
                );
                assert_eq!(
                    early_names.resolve(CatalogSymbolKind::Label, "LaterLabel"),
                    None
                );
                assert_eq!(
                    early_names.resolve(CatalogSymbolKind::Relation, "LaterRelation"),
                    None
                );
                assert_eq!(
                    early_names.resolve(CatalogSymbolKind::Property, "later_property"),
                    None
                );
                let mut append = WriteBatch::new(RelationId(7));
                append.create_vertex(VId((1_u128 << 110) + 1), vec![], vec![]);
                assert_eq!(
                    restored.write(&cx, append).await.unwrap(),
                    CommitSeq(expected.cut.0.0 + 1)
                );
                assert_eq!(inventory(&source), before);
            }
            fixture.latest.assert_database(&fixture.db);
            assert_eq!(inventory(&source), before);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn restore_assembles_a_pinned_cut_from_complementary_read_only_archives() {
    let ((), report) = run_async_under_lab(0xbac0_0233, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.commit();
        let repl = contexts.repl();
        for encoded in [false, true] {
            let parent = scratch("complementary-restore");
            let source = parent.join("source");
            let first = parent.join("first");
            let second = parent.join("second");
            let keys = if encoded { keys().with_default_strata_ecs() } else { keys() };
            let fixture = fixture(&cx, &source, keys.clone()).await;
            for archive in [&first, &second] {
                Database::backup_history_through(&cx, &source, archive, keys.clone(), fixture.early.cut)
                    .await.unwrap();
            }
            let cut = (std::num::NonZeroU64::new(fixture.early.cut.0.0).unwrap(), fixture.early.cut.1);
            let catalog_path = fixture.db.store.path(fixture.first_catalog);
            let catalog = catalog_path.strip_prefix(&source).unwrap();
            let transition_path = fixture.db.store.path(fixture.first_transition);
            let transition = transition_path.strip_prefix(&source).unwrap();
            drop(fixture.db);
            // Neither archive covers the whole cut. Their journals have no authority.
            std::fs::rename(first.join("commits.log"), first.join("unused-journal")).unwrap();
            std::fs::write(second.join("commits.log"), b"unrelated journal").unwrap();
            std::fs::rename(source.join("manifest.root"), parent.join("lost-root")).unwrap();
            std::fs::rename(source.join("strata-blocks"), parent.join("lost-strata")).unwrap();
            std::fs::write(first.join(transition), b"wrong transition").unwrap();
            std::fs::write(second.join(catalog), b"wrong catalog").unwrap();
            let objects: Vec<_> = std::fs::read_dir(first.join("capsules")).unwrap()
                .map(|entry| entry.unwrap().file_name()).collect();
            assert_eq!(objects.len(), 2);
            for (index, object) in objects.iter().enumerate() {
                std::fs::write(source.join("capsules").join(object), b"damaged").unwrap();
                let broken = if index == 0 { &first } else { &second };
                std::fs::write(broken.join("capsules").join(object), b"wrong object").unwrap();
            }
            let images = [inventory(&source), inventory(&first), inventory(&second)];
            let others = [second.clone()];
            let donors = CapsuleDonors::with_fallbacks(&first, &others).unwrap();
            for (name, expected, inputs) in [
                ("insufficient", cut.1, CapsuleDonors::new(&first)),
                ("wrong-tip", Digest([0; 32]), donors),
            ] {
                let destination = parent.join(name);
                assert!(Database::restore_history_with_donors(
                    &cx, &repl, &source, &destination, keys.clone(), (cut.0, expected), inputs,
                ).await.is_err());
                assert!(!destination.join("commits.log").exists());
            }
            let destination = parent.join("restored");
            assert_eq!(Database::restore_history_with_donors(
                &cx, &repl, &source, &destination, keys.clone(), cut, donors,
            ).await.unwrap(), cut.1);
            let restored = Database::open(&cx, &destination, keys).await.unwrap();
            fixture.early.assert_database(&restored);
            assert_eq!([inventory(&source), inventory(&first), inventory(&second)], images);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn archive_donors_restore_only_missing_committed_schema_objects() {
    let ((), report) = run_async_under_lab(0xbac0_0022, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.commit();
        let repl = contexts.repl();
        for encoded in [false, true] {
            let parent = scratch("schema-donor");
            let source = parent.join("source");
            let first = parent.join("first");
            let second = parent.join("second");
            let keys = if encoded {
                keys().with_default_strata_ecs()
            } else {
                keys()
            };
            let fixture = fixture(&cx, &source, keys.clone()).await;
            for archive in [&first, &second] {
                Database::backup_history_through(
                    &cx,
                    &source,
                    archive,
                    keys.clone(),
                    fixture.latest.cut,
                )
                .await
                .unwrap();
            }
            let catalog = fixture.db.store.path(fixture.first_catalog);
            let transition = fixture.db.store.path(fixture.first_transition);
            drop(fixture.db);
            // Neither donor covers both dependencies. Rebinding a valid file
            // to the other family's name must fail authentication.
            let catalog_name = catalog.strip_prefix(&source).unwrap();
            let transition_name = transition.strip_prefix(&source).unwrap();
            std::fs::copy(first.join(catalog_name), first.join(transition_name)).unwrap();
            std::fs::rename(second.join(catalog_name), second.join("withheld")).unwrap();
            let donor_images = (inventory(&first), inventory(&second));
            let original_journal = std::fs::read(source.join("commits.log")).unwrap();
            std::fs::rename(&transition, parent.join("lost-transition")).unwrap();
            std::fs::write(&catalog, b"preserved damaged catalog").unwrap();

            let fallbacks = [second.clone()];
            let donors =
                fgdb_chronicle::commit::donor::CapsuleDonors::with_fallbacks(&first, &fallbacks)
                    .unwrap();
            assert!(
                Database::open_with_capsule_donors(&cx, &repl, &source, keys.clone(), donors)
                    .await
                    .is_err()
            );
            assert_eq!(
                std::fs::read(&catalog).unwrap(),
                b"preserved damaged catalog"
            );
            assert!(
                !transition.exists(),
                "catalog refusal precedes transition publication"
            );

            std::fs::rename(&catalog, parent.join("lost-catalog")).unwrap();
            let recovered =
                Database::open_with_capsule_donors(&cx, &repl, &source, keys.clone(), donors)
                    .await
                    .unwrap();
            fixture.latest.assert_database(&recovered);
            assert_eq!(
                &recovered.symbol_catalog_at(fixture.early.cut.0).unwrap(),
                fixture.early.catalog.symbols()
            );
            drop(recovered);
            let reopened = Database::open(&cx, &source, keys.clone()).await.unwrap();
            fixture.latest.assert_database(&reopened);
            assert_eq!(
                std::fs::read(source.join("commits.log")).unwrap(),
                original_journal
            );
            assert_eq!((inventory(&first), inventory(&second)), donor_images);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn wrong_keys_cuts_and_destinations_refuse_without_source_changes() {
    let ((), report) = run_async_under_lab(0xbac0_0012, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.commit();
        let parent = scratch("refusals");
        let source = parent.join("source");
        let fixture = fixture(&cx, &source, keys()).await;
        let before = inventory(&source);
        for (index, wrong) in [
            DatabaseKeys::new(
                [0xb1; 32],
                DatabaseSecurityNamespaceId([0xa2; 32]),
                [0xa3; 32],
            ),
            DatabaseKeys::new(
                [0xa1; 32],
                DatabaseSecurityNamespaceId([0xb2; 32]),
                [0xa3; 32],
            ),
            DatabaseKeys::new(
                [0xa1; 32],
                DatabaseSecurityNamespaceId([0xa2; 32]),
                [0xb3; 32],
            ),
        ]
        .into_iter()
        .enumerate()
        {
            for (label, cut) in [
                ("origin", (CommitSeq::ORIGIN, CHAIN_ORIGIN)),
                ("current", fixture.latest.cut),
            ] {
                let destination = parent.join(format!("wrong-key-{index}-{label}"));
                assert!(
                    Database::backup_history_through(
                        &cx,
                        &source,
                        &destination,
                        wrong.clone(),
                        cut,
                    )
                    .await
                    .is_err()
                );
                assert!(
                    !destination.exists(),
                    "identity refusal precedes destination creation"
                );
            }
        }
        let existing = parent.join("existing");
        std::fs::create_dir(&existing).unwrap();
        std::fs::write(existing.join("sentinel"), b"must survive").unwrap();
        let existing_before = inventory(&existing);
        for destination in [&existing, &source.join("nested")] {
            assert!(
                Database::backup_history_through(
                    &cx,
                    &source,
                    destination,
                    keys(),
                    fixture.latest.cut,
                )
                .await
                .is_err()
            );
        }
        assert_eq!(inventory(&existing), existing_before);
        assert!(!source.join("nested").exists());
        for (name, cut) in [
            ("wrong-hash", (fixture.latest.cut.0, CHAIN_ORIGIN)),
            ("unreached", (CommitSeq(5), fixture.latest.cut.1)),
            ("wrong-origin", (CommitSeq::ORIGIN, fixture.latest.cut.1)),
        ] {
            let destination = parent.join(name);
            assert!(
                Database::backup_history_through(&cx, &source, &destination, keys(), cut)
                    .await
                    .is_err()
            );
            assert!(!destination.join("commits.log").exists());
        }
        assert_eq!(inventory(&source), before);
        fixture.latest.assert_database(&fixture.db);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn catalog_verification_authenticates_only_the_selected_prefix_without_repair() {
    let ((), report) = run_async_under_lab(0xbac0_0021, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.commit();
        for encoded in [false, true] {
            let parent = scratch("catalog-audit");
            let source = parent.join("source");
            let keys = if encoded {
                keys().with_default_strata_ecs()
            } else {
                keys()
            };
            let fixture = fixture(&cx, &source, keys.clone()).await;
            let verify = async |cut: CommitSeq| {
                Database::verify_history_catalogs_with_vfs(
                    &cx,
                    UnixVfs::new(),
                    &source,
                    keys.clone(),
                    cut.0.try_into().unwrap(),
                )
                .await
            };
            let pristine = inventory(&source);
            assert_eq!(
                verify(fixture.latest.cut.0).await.unwrap(),
                fixture.latest.cut.1
            );
            assert_eq!(inventory(&source), pristine);

            // Break only the later catalog. Physical marker and capsule
            // authentication still succeeds to the latest cut. Schema-aware
            // verification can confirm the early cut but refuses the later one.
            let latest_catalog = fixture.db.snapshot.schema.reference.unwrap().root;
            let object = fixture.db.store.path(latest_catalog.0);
            std::fs::rename(&object, object.with_extension("withheld")).unwrap();
            let damaged = inventory(&source);
            assert_eq!(
                CommitCoordinator::verify_history_through(
                    &cx,
                    &UnixVfs::new(),
                    &source,
                    &keys.capsule_keys(),
                    fixture.latest.cut.0.0.try_into().unwrap(),
                    crate::template_digest,
                )
                .await
                .unwrap(),
                fixture.latest.cut.1,
            );
            assert_eq!(
                verify(fixture.early.cut.0).await.unwrap(),
                fixture.early.cut.1
            );
            assert!(matches!(
                verify(fixture.latest.cut.0).await,
                Err(DatabaseBackupError::Rebuild(error)) if matches!(*error, RebuildError::Store(_))
            ));
            assert_eq!(inventory(&source), damaged);
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn historical_catalog_and_transition_damage_refuses_before_journal_publication() {
    let ((), report) = run_async_under_lab(0xbac0_0013, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.commit();
        let parent = scratch("schema-damage");
        let source = parent.join("source");
        let fixture = fixture(&cx, &source, keys()).await;
        let clean_source = inventory(&source);
        for (kind, oid) in [
            ("catalog", fixture.first_catalog),
            ("transition", fixture.first_transition),
        ] {
            let object = fixture.db.store.path(oid);
            let clean = std::fs::read(&object).unwrap();
            for missing in [false, true] {
                let unavailable = object.with_extension("unavailable");
                if missing {
                    std::fs::rename(&object, &unavailable).unwrap();
                } else {
                    std::fs::write(&object, b"damaged historical schema dependency").unwrap();
                }
                let damaged_source = inventory(&source);
                let destination = parent.join(format!("{kind}-{missing}"));
                let error = Database::backup_history_through(
                    &cx,
                    &source,
                    &destination,
                    keys(),
                    fixture.latest.cut,
                )
                .await
                .unwrap_err();
                assert!(
                    matches!(
                        error,
                        DatabaseBackupError::Rebuild(ref error)
                            if matches!(error.as_ref(), RebuildError::Store(_))
                    ),
                    "{kind}, missing={missing}: {error:?}"
                );
                assert!(!destination.join("commits.log").exists());
                assert_eq!(
                    inventory(&source),
                    damaged_source,
                    "backup never repairs its source"
                );
                fixture.latest.assert_database(&fixture.db);
                if missing {
                    std::fs::rename(&unavailable, &object).unwrap();
                } else {
                    std::fs::write(&object, &clean).unwrap();
                }
                assert_eq!(inventory(&source), clean_source);
            }
        }
        let destination = parent.join("repaired-by-owner");
        Database::backup_history_through(&cx, &source, &destination, keys(), fixture.latest.cut)
            .await
            .unwrap();
        let restored = Database::open(&cx, &destination, keys()).await.unwrap();
        fixture.latest.assert_database(&restored);
        assert_eq!(inventory(&source), clean_source);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

/// Faults only the destination readback/publication boundary. Every ordinary
/// filesystem operation remains UnixVfs, including real non-replacing links.
#[derive(Clone)]
struct BackupVfs {
    inner: UnixVfs,
    destination: PathBuf,
    mode: Arc<AtomicU8>,
    reached: Arc<AtomicBool>,
}

impl BackupVfs {
    fn new(destination: &Path) -> Self {
        Self {
            inner: UnixVfs::new(),
            destination: destination.to_path_buf(),
            mode: Arc::new(AtomicU8::new(0)),
            reached: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl Vfs for BackupVfs {
    type File = <UnixVfs as Vfs>::File;

    async fn open(&self, path: &Path, options: &OpenOptions) -> io::Result<Self::File> {
        self.inner.open(path, options).await
    }

    async fn open_read(&self, path: &Path) -> io::Result<Self::File> {
        if path == self.destination.join("commits.log") && self.mode.load(Ordering::SeqCst) == 5 {
            // Grow the journal between the name check and descriptor acquisition.
            let mut journal = self.inner.read(path).await?;
            journal.push(0);
            self.inner.write(path, &journal).await?;
        }
        if path.parent() == Some(self.destination.join("capsules").as_path())
            && self.mode.load(Ordering::SeqCst) == 1
        {
            self.reached.store(true, Ordering::SeqCst);
            poll_fn(|_| {
                if self.mode.load(Ordering::SeqCst) == 1 {
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
            .await;
        }
        self.inner.open_read(path).await
    }

    async fn metadata(&self, path: &Path) -> io::Result<Metadata> {
        self.inner.metadata(path).await
    }

    async fn symlink_metadata(&self, path: &Path) -> io::Result<Metadata> {
        self.inner.symlink_metadata(path).await
    }

    async fn set_permissions(&self, path: &Path, permissions: Permissions) -> io::Result<()> {
        self.inner.set_permissions(path, permissions).await
    }

    async fn create_dir(&self, path: &Path) -> io::Result<()> {
        self.inner.create_dir(path).await
    }

    async fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        self.inner.create_dir_all(path).await
    }

    async fn remove_dir(&self, path: &Path) -> io::Result<()> {
        self.inner.remove_dir(path).await
    }

    async fn remove_file(&self, path: &Path) -> io::Result<()> {
        self.inner.remove_file(path).await
    }

    async fn read_dir(&self, path: &Path) -> io::Result<ReadDir> {
        self.inner.read_dir(path).await
    }

    async fn remove_dir_all(&self, path: &Path) -> io::Result<()> {
        self.inner.remove_dir_all(path).await
    }

    async fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.inner.rename(from, to).await
    }

    async fn copy(&self, from: &Path, to: &Path) -> io::Result<u64> {
        self.inner.copy(from, to).await
    }

    async fn hard_link(&self, original: &Path, link: &Path) -> io::Result<()> {
        if link == self.destination.join("commits.log") {
            match self.mode.load(Ordering::SeqCst) {
                2 => return Err(io::Error::other("injected before journal publication")),
                3 => {
                    self.inner.hard_link(original, link).await?;
                    return Err(io::Error::other("injected after journal publication"));
                }
                4 => {
                    self.inner.hard_link(original, link).await?;
                    // Model equal-length media damage after a successful link.
                    let mut journal = self.inner.read(link).await?;
                    journal[0] ^= 1;
                    self.inner.write(link, &journal).await?;
                    return Ok(());
                }
                _ => {}
            }
        }
        self.inner.hard_link(original, link).await
    }

    async fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        self.inner.canonicalize(path).await
    }

    async fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        self.inner.read_link(path).await
    }

    async fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.inner.read(path).await
    }

    async fn read_to_string(&self, path: &Path) -> io::Result<String> {
        self.inner.read_to_string(path).await
    }

    async fn write(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        self.inner.write(path, bytes).await
    }
}

#[test]
fn readback_refusals_dropped_futures_and_publication_faults_never_report_success() {
    let ((), report) = run_async_under_lab(0xbac0_0014, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.commit();
        let parent = scratch("publication");
        let source = parent.join("source");
        let fixture = fixture(&cx, &source, keys()).await;
        let before = inventory(&source);
        let capsule_keys = keys().capsule_keys();

        // Finishing readback does not authorize a different pending journal,
        // including a same-length overwrite after the reader reached the cut.
        for (name, append) in [
            ("unread", None),
            ("longer", Some(true)),
            ("overwritten", Some(false)),
        ] {
            let destination = parent.join(format!("premature-{name}"));
            let vfs = BackupVfs::new(&destination);
            let mut staged = CommitCoordinator::prepare_history_backup_through(
                &cx,
                &vfs,
                &source,
                &destination,
                &capsule_keys,
                fixture.latest.cut,
                crate::template_digest,
            )
            .await
            .unwrap();
            if let Some(append) = append {
                while staged.next_capsule(&cx).await.unwrap().is_some() {}
                use std::io::Write;
                std::fs::OpenOptions::new()
                    .write(true)
                    .append(append)
                    .open(destination.join("commits.pending"))
                    .unwrap()
                    .write_all(b"changed")
                    .unwrap();
            }
            assert!(staged.publish(&cx).await.is_err());
            assert!(!destination.join("commits.log").exists());
        }

        // Cancellation at entry or at EOF is terminal, even with a healthy
        // context on a later publish attempt.
        for at_eof in [false, true] {
            let destination = parent.join(format!("cancel-token-{at_eof}"));
            let vfs = BackupVfs::new(&destination);
            let mut staged = CommitCoordinator::prepare_history_backup_through(
                &cx,
                &vfs,
                &source,
                &destination,
                &capsule_keys,
                fixture.latest.cut,
                crate::template_digest,
            )
            .await
            .unwrap();
            if at_eof {
                while staged.next_capsule(&cx).await.unwrap().is_some() {}
            }
            root.set_cancel_requested(true);
            assert!(staged.next_capsule(&cx).await.is_err());
            root.set_cancel_requested(false);
            assert!(staged.next_capsule(&cx).await.is_err());
            assert!(staged.publish(&cx).await.is_err());
            assert!(!destination.join("commits.log").exists());
        }

        let destination = parent.join("dropped-read");
        let vfs = BackupVfs::new(&destination);
        let mut staged = CommitCoordinator::prepare_history_backup_through(
            &cx,
            &vfs,
            &source,
            &destination,
            &capsule_keys,
            fixture.latest.cut,
            crate::template_digest,
        )
        .await
        .unwrap();
        vfs.mode.store(1, Ordering::SeqCst);
        let mut pending = Box::pin(staged.next_capsule(&cx));
        poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            if vfs.reached.load(Ordering::SeqCst) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        drop(pending);
        vfs.mode.store(0, Ordering::SeqCst);
        assert!(staged.next_capsule(&cx).await.is_err());
        assert!(staged.publish(&cx).await.is_err());
        assert!(!destination.join("commits.log").exists());

        let destination = parent.join("cancel-api");
        let vfs = BackupVfs::new(&destination);
        vfs.mode.store(1, Ordering::SeqCst);
        let mut pending = Box::pin(Database::backup_history_through_with_vfs(
            &cx,
            vfs.clone(),
            &source,
            &destination,
            keys(),
            fixture.latest.cut,
        ));
        poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            if vfs.reached.load(Ordering::SeqCst) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        root.set_cancel_requested(true);
        vfs.mode.store(0, Ordering::SeqCst);
        assert!(pending.await.is_err());
        root.set_cancel_requested(false);
        assert!(!destination.join("commits.log").exists());

        // Chronicle itself must refuse a damaged final name, before the
        // database-level owner could catch the same defect during reopen.
        for mode in [4, 5] {
            let destination = parent.join(format!("published-damage-{mode}"));
            let vfs = BackupVfs::new(&destination);
            vfs.mode.store(mode, Ordering::SeqCst);
            let (through, hash) = fixture.latest.cut;
            let result = CommitCoordinator::backup_history_through_classified(
                &cx,
                &vfs,
                &source,
                &destination,
                &capsule_keys,
                (std::num::NonZeroU64::new(through.0).unwrap(), hash),
                crate::template_digest,
            )
            .await;
            assert!(matches!(result, Err(HistoryBackupFailure::Destination(_))));
            assert!(destination.join("commits.log").is_file());
            assert_eq!(inventory(&source), before);
        }

        for mode in [2, 3] {
            let destination = parent.join(format!("link-fault-{mode}"));
            let vfs = BackupVfs::new(&destination);
            vfs.mode.store(mode, Ordering::SeqCst);
            assert!(
                Database::backup_history_through_with_vfs(
                    &cx,
                    vfs.clone(),
                    &source,
                    &destination,
                    keys(),
                    fixture.latest.cut,
                )
                .await
                .is_err()
            );
            assert_eq!(destination.join("commits.log").is_file(), mode == 3);
            if mode == 3 {
                // The caller received no success receipt. Once the journal
                // name exists, all its capsule and catalog dependencies must
                // already support ordinary independent recovery.
                vfs.mode.store(0, Ordering::SeqCst);
                let reopened = Database::open_with_vfs(&cx, vfs, &destination, keys())
                    .await
                    .unwrap();
                fixture.latest.assert_database(&reopened);
            }
            assert_eq!(inventory(&source), before);
        }
        fixture.latest.assert_database(&fixture.db);
        assert_eq!(inventory(&source), before);
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
