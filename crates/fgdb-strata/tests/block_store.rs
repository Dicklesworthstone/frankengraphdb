//! Laws of the block store — where a partition stops needing the whole stream.
//!
//! **THE STORE'S ONE JOB IS THAT THE PATH IS NOT THE NAME.** A block's filename is
//! derived from its identity, and a read RE-DERIVES that identity from the bytes it
//! found. Every interesting law here is a way of asking whether the store trusts
//! its own layout: if it does, it returns whatever sits at the expected path, which
//! is the exact failure content-addressing exists to prevent and the one that is
//! silent.
//!
//! The store is the first thing in `fgdb-strata` that touches a disk. Writes use
//! `&CommitCx`, while every synchronous read accepts the shared sealed
//! `StorageReadCx` contract and runs under the caller's role restriction — the
//! doctrine-3 boundary a lab runtime swaps to inject filesystem faults.
// Commit-pack reads nest the store's futures past the default recursion
// limit when a lab test proves them Send (see fgdb-strata's lib.rs).
#![recursion_limit = "256"]

use asupersync::lab::run_async_under_lab;
use fgdb_delta_types::RelationId;
use fgdb_strata::store::{BLOCK_DIR, BlockStore, BlockStoreCrashPoint, StoreError};
use fgdb_strata::{
    AdjacencyEntry, DeltaBlockVersion, PartitionRootVersion, block_id, encode_block,
};
use fgdb_types::context::{CommitCx, PurposeContexts};
use fgdb_types::ids::{DatabaseSecurityNamespaceId, ObjectId};
use fgdb_types::{CommitSeq, EId, VId};
use std::fs::OpenOptions;
use std::future::Future;
use std::path::PathBuf;

const K_OID: [u8; 32] = [0x5a; 32];
const NAMESPACE: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([0x77; 32]);
const REL: RelationId = RelationId(1);

#[path = "block_store/root_append.rs"]
mod root_append;

fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fgdb-blockstore-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn under_lab<T, Fut>(seed: u64, test: impl FnOnce(CommitCx) -> Fut + Send + 'static) -> T
where
    T: Send + 'static,
    Fut: Future<Output = T> + Send,
{
    let (output, report) = run_async_under_lab(seed, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        test(contexts.commit()).await
    });
    assert!(
        report.invariant_violations.is_empty(),
        "lab invariant violation: {report:?}"
    );
    output
}

fn entry(src: u128, dst: u128, created: u64) -> AdjacencyEntry {
    edge(
        src.wrapping_mul(1_000_000).wrapping_add(dst),
        src,
        dst,
        created,
        None,
    )
}

fn edge(eid: u128, src: u128, dst: u128, created: u64, retired: Option<u64>) -> AdjacencyEntry {
    AdjacencyEntry {
        src: VId(src),
        relation: REL,
        dst: VId(dst),
        eid: EId(eid),
        created_at: CommitSeq(created),
        retired_at: retired.map(CommitSeq),
    }
}

fn sample() -> Vec<u8> {
    encode_block(0, None, &[entry(1, 2, 1), entry(1, 3, 2)]).expect("encodes")
}

/// A stored block reads back as the same entries, under the identity the store
/// derived.
#[test]
fn a_stored_block_reads_back() {
    let dir = scratch_dir("roundtrip");
    under_lab(31, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let bytes = sample();
        let id = store.put(&cx, &bytes).await.expect("stores");

        assert_eq!(
            id.0,
            block_id(&K_OID, NAMESPACE, &bytes),
            "derived, not accepted"
        );
        assert!(store.contains(&cx, id).await);
        assert_eq!(
            store.get(&cx, id).await.expect("loads"),
            fgdb_strata::decode_block(&bytes).expect("decodes")
        );
        assert_eq!(store.get_bytes(&cx, id).await.expect("loads bytes"), bytes);
    });
}

/// A durable directory inode is not yet a durable `strata-blocks` name. Model
/// the loss arm with a second database directory rather than deleting the live
/// fixture: it contains only namespace entries that crossed the database-parent
/// barrier at the named instant.
#[test]
fn store_directory_creation_waits_for_database_directory_sync() {
    let working_dir = scratch_dir("store-dirent-working");
    let crash_image = scratch_dir("store-dirent-image");
    under_lab(39, move |cx| async move {
        let crashed = BlockStore::open_with_crash(
            &cx,
            &working_dir,
            K_OID,
            NAMESPACE,
            Some(BlockStoreCrashPoint::AfterStoreDirectorySyncBeforeDatabaseDirectorySync),
        )
        .await;
        assert!(
            crashed.is_err(),
            "open must not acknowledge before parent sync"
        );
        assert!(
            working_dir.join(BLOCK_DIR).is_dir(),
            "the directory inode exists in the working view"
        );
        assert!(
            !crash_image.join(BLOCK_DIR).exists(),
            "the legal loss-arm image has no unsynced directory entry"
        );

        let lost = BlockStore::open(&cx, &crash_image, K_OID, NAMESPACE)
            .await
            .expect("reopen loss-arm database");
        assert!(
            !lost
                .contains(&cx, DeltaBlockVersion(ObjectId([0x23; 32])))
                .await
        );

        // The other legal outcome is that the unsynced name survived. Reopen
        // re-establishes both directory barriers before any write is accepted.
        let survived = BlockStore::open(&cx, &working_dir, K_OID, NAMESPACE)
            .await
            .expect("reopen survival-arm database");
        let bytes = sample();
        let id = survived.put(&cx, &bytes).await.expect("store after reopen");
        assert_eq!(survived.get_bytes(&cx, id).await.expect("read"), bytes);
    });
}

/// Syncing a block inode does not publish its content-addressed name. The
/// working view proves the bytes exist; a second store is the legal crash image
/// in which the unsynced dirent was lost. Neither fixture is deleted or
/// rewritten to model the crash.
#[test]
fn block_creation_waits_for_store_directory_sync() {
    let working_dir = scratch_dir("block-dirent-working");
    let crash_image = scratch_dir("block-dirent-image");
    under_lab(40, move |cx| async move {
        let bytes = sample();
        let id = DeltaBlockVersion(block_id(&K_OID, NAMESPACE, &bytes));
        let store = BlockStore::open(&cx, &working_dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let crashed = store
            .put_with_crash(
                &cx,
                &bytes,
                Some(BlockStoreCrashPoint::AfterBlockFileSyncBeforeStoreDirectorySync),
            )
            .await;
        assert!(
            crashed.is_err(),
            "put must not acknowledge before directory sync"
        );
        assert!(
            store.path(id.0).is_file(),
            "the durable inode exists in the working view"
        );
        drop(store);

        let lost = BlockStore::open(&cx, &crash_image, K_OID, NAMESPACE)
            .await
            .expect("reopen loss-arm database");
        assert!(
            !lost.contains(&cx, id).await,
            "the legal loss arm cannot resolve an unsynced block name"
        );

        let survived = BlockStore::open(&cx, &working_dir, K_OID, NAMESPACE)
            .await
            .expect("reopen survival-arm database");
        assert_eq!(
            survived
                .get_bytes(&cx, id)
                .await
                .expect("surviving dirent reads"),
            bytes
        );
    });
}

/// A writer may die after its staging inode is complete. That inode is not a
/// block until publication: the canonical path must remain absent, and the next
/// publication permit owner must be able to reuse the staging slot and finish.
#[test]
fn a_staging_crash_never_exposes_partial_canonical_bytes() {
    let dir = scratch_dir("staging-before-publication");
    under_lab(43, move |cx| async move {
        let bytes = sample();
        let id = DeltaBlockVersion(block_id(&K_OID, NAMESPACE, &bytes));
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");

        let interrupted = store
            .put_with_crash(
                &cx,
                &bytes,
                Some(BlockStoreCrashPoint::AfterStagingFileSyncBeforePublication),
            )
            .await;
        assert!(
            interrupted.is_err(),
            "staging completion is not canonical publication"
        );
        assert!(
            !store.path(id.0).exists(),
            "no partial or empty canonical path may be visible"
        );

        assert_eq!(
            store.put(&cx, &bytes).await.expect("retry publishes"),
            id,
            "the next permit owner reuses the noncanonical staging slot"
        );
        assert_eq!(
            store.get_bytes(&cx, id).await.expect("published bytes"),
            bytes
        );
    });
}

/// Equal existing bytes are still namespace-uncertain after a reopen. The
/// idempotent path must re-enter the durability barrier instead of returning
/// merely because the bytes happen to be visible in the current kernel view.
#[test]
fn an_equal_existing_block_reestablishes_durability_after_reopen() {
    let dir = scratch_dir("idempotent-reopen-barrier");
    under_lab(44, move |cx| async move {
        let bytes = sample();
        let id = {
            let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
                .await
                .expect("opens");
            store.put(&cx, &bytes).await.expect("initial store")
        };
        let modified_at = std::fs::metadata(
            BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
                .await
                .expect("reopens")
                .path(id.0),
        )
        .and_then(|metadata| metadata.modified())
        .expect("mtime");

        let reopened = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("reopens again");
        let interrupted = reopened
            .put_with_crash(
                &cx,
                &bytes,
                Some(BlockStoreCrashPoint::AfterBlockFileSyncBeforeStoreDirectorySync),
            )
            .await;
        assert!(
            interrupted.is_err(),
            "equal existing bytes must not bypass the durability barrier"
        );
        assert_eq!(
            std::fs::metadata(reopened.path(id.0))
                .and_then(|metadata| metadata.modified())
                .expect("mtime after re-put"),
            modified_at,
            "re-establishing durability must not rewrite immutable bytes"
        );
        assert_eq!(reopened.get_bytes(&cx, id).await.expect("read"), bytes);
    });
}

/// **THE LOAD-BEARING LAW: the store does not trust its own path.**
///
/// The file at a block's expected path is replaced with a DIFFERENT lawful block.
/// A store that returned whatever sat there would hand back a valid-looking
/// partition made of the wrong data, with nothing anywhere reporting a problem —
/// and the bytes decode perfectly, so no format check would catch it either.
#[test]
fn bytes_at_the_right_path_that_are_the_wrong_block_are_refused() {
    let dir = scratch_dir("wrongblock");
    under_lab(32, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let mine = sample();
        let id = store.put(&cx, &mine).await.expect("stores");

        // A different, perfectly lawful block written over the path.
        let other = encode_block(0, None, &[entry(9, 9, 7)]).expect("encodes");
        assert_ne!(other, mine);
        std::fs::write(store.path(id.0), &other).expect("overwrite");

        let actual = block_id(&K_OID, NAMESPACE, &other);
        assert!(
            matches!(
                store.get(&cx, id).await,
                Err(StoreError::IdentityMismatch { expected, actual: got })
                    if expected == id.0 && got == actual
            ),
            "a store that trusts its layout returns the wrong partition silently"
        );
        // And the raw-bytes path enforces it too — a caller that skips decoding
        // must not thereby skip the identity check.
        assert!(matches!(
            store.get_bytes(&cx, id).await,
            Err(StoreError::IdentityMismatch { .. })
        ));
    });
}

/// Damaged bytes are refused as an IDENTITY failure, not a parse failure.
///
/// The order matters for the diagnostic: "you fetched the wrong object" and "this
/// object is corrupt" send an operator to completely different places, and damage
/// makes the bytes a different object before it makes them unparseable.
#[test]
fn damaged_bytes_are_refused_by_identity_first() {
    let dir = scratch_dir("damaged");
    under_lab(33, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let id = store.put(&cx, &sample()).await.expect("stores");

        let mut bytes = std::fs::read(store.path(id.0)).expect("read");
        let at = bytes.len() / 2;
        bytes[at] ^= 0x40;
        std::fs::write(store.path(id.0), &bytes).expect("write");

        assert!(matches!(
            store.get(&cx, id).await,
            Err(StoreError::IdentityMismatch { .. })
        ));
    });
}

/// Storing the same bytes twice is a NO-OP, not an overwrite.
///
/// Blocks are immutable and content-addressed, so a repeat write has nothing to
/// change. Truncating and rewriting would take a durable object that is currently
/// readable and make it briefly absent, to replace it with what it already
/// contained — the hazard fgdb-capsule-no-overwrite-pysi names for capsules.
#[test]
fn storing_the_same_bytes_twice_is_a_no_op() {
    let dir = scratch_dir("idempotent");
    under_lab(34, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let bytes = sample();
        let first = store.put(&cx, &bytes).await.expect("stores");
        let modified_at = std::fs::metadata(store.path(first.0))
            .and_then(|m| m.modified())
            .expect("mtime");

        let second = store.put(&cx, &bytes).await.expect("stores again");
        assert_eq!(first, second);
        assert_eq!(
            std::fs::metadata(store.path(first.0))
                .and_then(|m| m.modified())
                .expect("mtime"),
            modified_at,
            "the file must not have been rewritten"
        );
        assert_eq!(store.get_bytes(&cx, first).await.expect("loads"), bytes);
    });
}

/// DAMAGE IS REFUSED without being promoted to cryptographic evidence.
///
/// Bytes that derive a different identity from their canonical path are a key or
/// namespace mix-up, a nonconforming writer, or corruption. A true collision is
/// two different byte strings deriving the same keyed identity; conflating those
/// states would make an ordinary repair incident look like a cryptographic break.
#[test]
fn a_damaged_existing_file_is_not_misreported_as_a_collision() {
    let dir = scratch_dir("collision");
    under_lab(35, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let bytes = sample();
        let id = store.put(&cx, &bytes).await.expect("stores");

        // Something else has taken this identity's path with different bytes.
        let other = encode_block(0, None, &[entry(4, 5, 6)]).expect("encodes");
        std::fs::write(store.path(id.0), &other).expect("plant");

        let error = store
            .put(&cx, &bytes)
            .await
            .expect_err("damage must be refused");
        assert!(
            matches!(
                error,
                StoreError::DamagedExisting { expected, actual }
                    if expected == id.0 && actual == block_id(&K_OID, NAMESPACE, &other)
            ),
            "bytes whose own identity differs from their path are damage, not a hash collision: \
             {error:?}"
        );
        assert_eq!(
            std::fs::read(store.path(id.0)).expect("read"),
            other,
            "and the refusal left the existing file untouched"
        );
    });
}

/// THE IDENTITY IS SCOPED TO THE DATABASE, so two stores under different keys do
/// not see each other's blocks even in one directory.
///
/// Without this a block copied between databases would resolve under the wrong
/// key's root — the cross-database confusion `block_id`'s namespace binding exists
/// to prevent, here at the point where it actually matters.
#[test]
fn two_stores_with_different_keys_do_not_share_blocks() {
    let dir = scratch_dir("scoped");
    under_lab(36, move |cx| async move {
        let mine = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let theirs = BlockStore::open(&cx, &dir, [0x11; 32], NAMESPACE)
            .await
            .expect("opens");
        let bytes = sample();

        let my_id = mine.put(&cx, &bytes).await.expect("stores");
        let their_id = theirs.put(&cx, &bytes).await.expect("stores");
        assert_ne!(my_id, their_id, "different keys, different objects");
        assert!(
            !mine.contains(&cx, their_id).await,
            "one key's store must not claim to hold another key's block, even \
             though the file is right there in the shared directory"
        );
        assert!(
            theirs.contains(&cx, their_id).await,
            "while its own store does"
        );

        // Each store resolves its OWN identity and refuses the other's.
        assert_eq!(mine.get_bytes(&cx, my_id).await.expect("loads"), bytes);
        assert!(
            matches!(
                mine.get(&cx, their_id).await,
                Err(StoreError::IdentityMismatch { .. })
            ),
            "the same bytes under another key are not this store's object"
        );
    });
}

/// A missing block is an IO failure naming the path, not a silent empty result.
#[test]
fn a_missing_block_is_an_error() {
    let dir = scratch_dir("missing");
    under_lab(37, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let absent = DeltaBlockVersion(ObjectId([0xab; 32]));
        assert!(!store.contains(&cx, absent).await);
        assert!(matches!(
            store.get(&cx, absent).await,
            Err(StoreError::Io(_))
        ));
    });
}

/// A block that is NOT a lawful block is refused as malformed once its identity
/// checks out — the decoder's laws still apply to bytes the store vouches for.
///
/// Identity says "these are the bytes you asked for"; it says nothing about whether
/// they are a block. A store that stopped at the identity check would hand a caller
/// garbage it had personally certified.
#[test]
fn stored_bytes_that_are_not_a_block_are_refused_as_malformed() {
    let dir = scratch_dir("notablock");
    under_lab(38, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        // Stored honestly — the store derives the identity, so this IS the object
        // it names. It simply is not a block.
        let id = store
            .put(&cx, b"this is not a strata block")
            .await
            .expect("stores");
        assert!(matches!(
            store.get(&cx, id).await,
            Err(StoreError::Malformed(_))
        ));
        assert!(
            store.get_bytes(&cx, id).await.is_ok(),
            "and the raw path still returns them, since identity is all it claims"
        );
    });
}

// ---------------------------------------------------------------------------
// Reopening a partition from disk
// ---------------------------------------------------------------------------

use fgdb_delta_types::DeltaRow;
use fgdb_strata::root::{
    BlockRef, EdgeBirth, EdgeIdentityConflict, MAX_ENCODED_ROOT_BYTES, PartitionRoot, RootError,
    merge_neighbours, root_id as derive_root_id,
};
use fgdb_strata::writer::BlockWriter;
use fgdb_types::{BranchId, GraphId};

/// Plant a root exactly as a damaged/restored store can present it: at the
/// root transcript's own derived path, without asking the admission writer to
/// validate its block set first.  Roots and blocks now have distinct §5.1
/// headers, so the generic block writer is deliberately not a valid substitute.
fn plant_unadmitted_root(store: &BlockStore, root_bytes: &[u8]) -> PartitionRootVersion {
    let root_id = PartitionRootVersion(derive_root_id(&K_OID, NAMESPACE, root_bytes));
    std::fs::write(store.path(root_id.0), root_bytes).expect("plants raw root object");
    root_id
}

fn create(eid: u128, src: u128, dst: u128) -> DeltaRow {
    DeltaRow::CreateEdge {
        eid: EId(eid),
        birth_ordinal: eid as u64,
        src: VId(src),
        relation: REL,
        dst: VId(dst),
        canonical_key: None,
        props: vec![],
        valid_time: None,
    }
}

fn create_vertex(vid: u128) -> DeltaRow {
    DeltaRow::CreateVertex {
        vid: VId(vid),
        birth_ordinal: 900 + vid as u64,
        labels: vec![],
        props: vec![],
        valid_time: None,
    }
}

fn seed_triangle(writer: &mut BlockWriter, keys: (&[u8; 32], DatabaseSecurityNamespaceId)) {
    for vid in [1u128, 2, 3] {
        if !writer.is_vertex_live(VId(vid)) {
            writer
                .apply(keys, CommitSeq(1), &create_vertex(vid))
                .expect("seed vertex");
        }
    }
}

fn assert_identity_conflict<T>(
    result: Result<T, StoreError>,
    eid: EId,
    expected: EdgeBirth,
    found: EdgeBirth,
) {
    let actual = result.err().and_then(|error| match error {
        StoreError::MalformedRoot(RootError::EdgeIdentityMismatch {
            eid: actual,
            conflict,
        }) => Some((actual, *conflict)),
        _ => None,
    });
    assert_eq!(
        actual,
        Some((eid, EdgeIdentityConflict { expected, found })),
        "root admission must retain both incompatible births"
    );
}

/// A root is admitted only after every named block proves the range the root
/// would authenticate. Otherwise a caller with commit authority could persist
/// a keyed, content-addressed lie and a later snapshot reader could treat its
/// understated `first_seq` as permission to skip relevant history.
#[test]
fn putting_a_root_refuses_a_false_block_range_before_publication() {
    let dir = scratch_dir("root-range-admission");
    under_lab(44, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let bytes = sample();
        let block_id = store.put(&cx, &bytes).await.expect("stores block");
        let root = PartitionRoot {
            graph: GraphId(1),
            branch: BranchId(1),
            partition: 0,
            published_at: CommitSeq(3),
            blocks: vec![BlockRef {
                block_id: block_id.0,
                first_seq: CommitSeq(2),
                last_seq: CommitSeq(2),
            }],
            vertex_patches: vec![],
        };
        let root_bytes = fgdb_strata::root::encode_root(&root).expect("encodes root");
        let root_id = derive_root_id(&K_OID, NAMESPACE, &root_bytes);

        assert!(matches!(
            store.put_root(&cx, &root).await,
            Err(StoreError::MalformedRoot(RootError::BlockRangeMismatch {
                at: 0,
                declared: (CommitSeq(2), CommitSeq(2)),
                actual: (CommitSeq(1), CommitSeq(2)),
            }))
        ));
        assert!(
            !store.path(root_id).exists(),
            "a root that failed admission must not acquire a canonical path"
        );
    });
}

/// Root admission proves cross-block EId continuity before publication or before
/// minting a token that may skip future block I/O. Otherwise an early snapshot
/// could answer from the first birth while the conflicting later birth remained
/// hidden behind a truthful future range.
#[test]
fn root_admission_refuses_eid_reuse_in_a_future_block() {
    let dir = scratch_dir("root-eid-admission");
    under_lab(50, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let early = edge(10, 1, 2, 1, Some(3));
        let future = edge(10, 1, 2, 5, None);
        let early_bytes = encode_block(0, None, &[early]).expect("early block encodes");
        let early_id = store
            .put(&cx, &early_bytes)
            .await
            .expect("stores early block");
        // The future block LINKS the early one lawfully (V6), so the refusal
        // under test stays the identity law rather than the chain law.
        let future_bytes = encode_block(
            0,
            Some(fgdb_strata::DeltaBlockVersion(early_id.0)),
            &[future],
        )
        .expect("future block encodes");
        let future_id = store
            .put(&cx, &future_bytes)
            .await
            .expect("stores future block");
        let root = PartitionRoot {
            graph: GraphId(1),
            branch: BranchId(1),
            partition: 0,
            published_at: CommitSeq(6),
            blocks: vec![
                BlockRef {
                    block_id: early_id.0,
                    first_seq: CommitSeq(1),
                    last_seq: CommitSeq(3),
                },
                BlockRef {
                    block_id: future_id.0,
                    first_seq: CommitSeq(5),
                    last_seq: CommitSeq(5),
                },
            ],
            vertex_patches: vec![],
        };
        let expected = EdgeBirth {
            src: VId(1),
            relation: REL,
            dst: VId(2),
            created_at: CommitSeq(1),
        };
        let found = EdgeBirth {
            created_at: CommitSeq(5),
            ..expected
        };

        let root_bytes = fgdb_strata::root::encode_root(&root).expect("root encodes");
        let root_id = derive_root_id(&K_OID, NAMESPACE, &root_bytes);
        assert_identity_conflict(store.put_root(&cx, &root).await, EId(10), expected, found);
        assert!(
            !store.path(root_id).exists(),
            "failed admission must not publish the malformed root"
        );

        // Plant the same well-formed root bytes through its own raw identity path
        // to model a pre-existing or restored store. Fresh selective reopen reads
        // every block before minting its skip token, even though sequence 2 would
        // retain only the early block.
        let planted_id = plant_unadmitted_root(&store, &root_bytes);
        assert_identity_conflict(
            store.reopen_at(&cx, planted_id, CommitSeq(2)).await,
            EId(10),
            expected,
            found,
        );
    });
}

/// A structurally valid root is not publishable before every named block is
/// present. Admission and canonical naming are one ordered operation.
#[test]
fn putting_a_root_requires_every_named_block_before_publication() {
    let dir = scratch_dir("root-block-presence-admission");
    under_lab(46, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let root = PartitionRoot {
            graph: GraphId(1),
            branch: BranchId(1),
            partition: 0,
            published_at: CommitSeq(2),
            blocks: vec![BlockRef {
                block_id: ObjectId([0x61; 32]),
                first_seq: CommitSeq(1),
                last_seq: CommitSeq(1),
            }],
            vertex_patches: vec![],
        };
        let root_bytes = fgdb_strata::root::encode_root(&root).expect("encodes root");
        let root_id = derive_root_id(&K_OID, NAMESPACE, &root_bytes);

        assert!(matches!(
            store.put_root(&cx, &root).await,
            Err(StoreError::RootBlockLoad { at: 0, error })
                if matches!(*error, StoreError::Io(ref io)
                    if io.kind() == std::io::ErrorKind::NotFound)
        ));
        assert!(
            !store.path(root_id).exists(),
            "an incomplete root must not acquire a canonical path"
        );
    });
}

/// Root decoding has a much smaller structural ceiling than a full block. The
/// store must apply that exact ceiling before materializing bytes, not first
/// allocate up to the block-format maximum and let the root decoder complain.
#[test]
fn a_root_read_uses_the_root_formats_exact_byte_ceiling() {
    let dir = scratch_dir("root-byte-ceiling");
    under_lab(45, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let id = PartitionRootVersion(ObjectId([0x51; 32]));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(store.path(id.0))
            .expect("creates sparse planted root");
        file.set_len(MAX_ENCODED_ROOT_BYTES as u64 + 1)
            .expect("extends sparse planted root");

        assert!(matches!(
            store.get_root(&cx, id).await,
            Err(StoreError::ObjectTooLarge { limit, observed })
                if limit == MAX_ENCODED_ROOT_BYTES as u64
                    && observed == MAX_ENCODED_ROOT_BYTES as u64 + 1
        ));
    });
}

/// **THE PAYOFF: a partition reopens from disk with no stream replay.**
///
/// The writer produces blocks and a root; all of it goes into the store; and a
/// FRESH store handle — as a restarted process would have — is given nothing but
/// the root identity and reconstructs the whole partition, answering the same
/// adjacency queries. Until this existed a partition could only be produced by
/// folding the entire commit history, which is correct and is not a storage tier.
#[test]
fn a_partition_reopens_from_disk_with_no_stream_replay() {
    let dir = scratch_dir("reopen");
    under_lab(41, move |cx| async move {
        let strata_keys: (&[u8; 32], DatabaseSecurityNamespaceId) = (&K_OID, NAMESPACE);
        let mut writer = BlockWriter::new(GraphId(1), BranchId(1), 0);
        seed_triangle(&mut writer, strata_keys);
        writer
            .apply(strata_keys, CommitSeq(1), &create(10, 1, 2))
            .expect("creates");
        writer
            .apply(strata_keys, CommitSeq(2), &create(11, 1, 3))
            .expect("creates");
        writer.seal(strata_keys).expect("seals");
        writer
            .apply(strata_keys, CommitSeq(4), &create(12, 2, 3))
            .expect("creates");
        let (root, blocks, patches) = writer
            .publish(strata_keys, CommitSeq(9))
            .expect("publishes");
        assert!(blocks.len() >= 2, "the fixture spans more than one block");

        let root_id = {
            let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
                .await
                .expect("opens");
            for block in &blocks {
                store.put(&cx, &block.bytes).await.expect("stores a block");
            }
            for patch in &patches {
                store
                    .put_patch(&cx, &patch.bytes)
                    .await
                    .expect("stores a vertex patch");
            }
            store.put_root(&cx, &root).await.expect("stores the root")
        };
        // A FRESH handle, holding nothing but the root identity.
        let reopened = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("reopens");
        let cold = reopened
            .verify_root(&cx, &root, &mut PublishReceipts::new())
            .await
            .expect("fresh full admission");
        assert_eq!(
            root_id,
            cold.id(),
            "root publication and full verification share one authoritative transcript"
        );
        let (loaded_root, loaded_blocks, _block_props, _patches) = reopened
            .reopen(&cx, root_id)
            .await
            .expect("reopens the partition");

        assert_eq!(loaded_root, root, "the root came back exactly");
        assert_eq!(loaded_blocks.len(), blocks.len());
        assert_eq!(
            merge_neighbours(&loaded_blocks, VId(1), REL, CommitSeq(9)).expect("merges"),
            vec![VId(2), VId(3)],
            "and the partition answers the same adjacency it did in memory"
        );
        assert_eq!(
            merge_neighbours(&loaded_blocks, VId(2), REL, CommitSeq(9)).expect("merges"),
            vec![VId(3)]
        );
    });
}

/// A fresh selective reopen proves every range but retains only blocks that can
/// affect the requested snapshot. This is the bounded-memory first-open path;
/// the returned admission token supplies the actual I/O skip on later reads.
#[test]
fn selective_reopen_retains_only_blocks_visible_at_the_snapshot() {
    let dir = scratch_dir("selective-reopen");
    under_lab(47, move |cx| async move {
        let strata_keys: (&[u8; 32], DatabaseSecurityNamespaceId) = (&K_OID, NAMESPACE);
        let mut writer = BlockWriter::new(GraphId(1), BranchId(1), 0);
        seed_triangle(&mut writer, strata_keys);
        writer
            .apply(strata_keys, CommitSeq(1), &create(10, 1, 2))
            .expect("creates the first block");
        writer.seal(strata_keys).expect("seals the first block");
        writer
            .apply(strata_keys, CommitSeq(7), &create(11, 1, 3))
            .expect("creates the future block");
        let (root, blocks, patches) = writer
            .publish(strata_keys, CommitSeq(9))
            .expect("publishes");
        assert_eq!(blocks.len(), 2, "the fixture needs one skippable block");

        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        for block in &blocks {
            store.put(&cx, &block.bytes).await.expect("stores block");
        }
        for patch in &patches {
            store
                .put_patch(&cx, &patch.bytes)
                .await
                .expect("stores a vertex patch");
        }
        let root_id = store.put_root(&cx, &root).await.expect("stores root");

        let (admitted, visible, _patches) = store
            .reopen_at(&cx, root_id, CommitSeq(3))
            .await
            .expect("selectively reopens");
        assert_eq!(admitted.root_id(), root_id);
        assert_eq!(admitted.root(), &root);
        assert_eq!(visible.len(), 1, "the block beginning at 7 is not retained");
        assert_eq!(
            merge_neighbours(&visible, VId(1), REL, CommitSeq(3)).expect("merges"),
            vec![VId(2)]
        );
    });
}

/// Fresh selective reopen cannot use a root's lower bounds until the actual
/// blocks have proved them. Otherwise a forged high `first_seq` could hide live
/// history from every early snapshot.
#[test]
fn fresh_selective_reopen_refuses_an_unproved_skip_range() {
    let dir = scratch_dir("selective-reopen-range-admission");
    under_lab(49, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let bytes = sample();
        let block_id = store.put(&cx, &bytes).await.expect("stores block");
        let lying = PartitionRoot {
            graph: GraphId(1),
            branch: BranchId(1),
            partition: 0,
            published_at: CommitSeq(9),
            blocks: vec![BlockRef {
                block_id: block_id.0,
                first_seq: CommitSeq(7),
                last_seq: CommitSeq(7),
            }],
            vertex_patches: vec![],
        };
        let root_bytes = fgdb_strata::root::encode_root(&lying).expect("encodes root");
        let root_id = plant_unadmitted_root(&store, &root_bytes);

        assert!(matches!(
            store.reopen_at(&cx, root_id, CommitSeq(3)).await,
            Err(StoreError::MalformedRoot(RootError::BlockRangeMismatch {
                at: 0,
                declared: (CommitSeq(7), CommitSeq(7)),
                actual: (CommitSeq(1), CommitSeq(2)),
            }))
        ));
    });
}

/// Once every range has been admitted, a later snapshot read loads exactly its
/// candidate blocks. Damage planted in a future-only block is therefore outside
/// an earlier read, but is still detected when that block becomes relevant.
#[test]
fn an_admitted_root_skips_future_block_io_on_reuse() {
    let dir = scratch_dir("admitted-root-skip");
    under_lab(48, move |cx| async move {
        let strata_keys: (&[u8; 32], DatabaseSecurityNamespaceId) = (&K_OID, NAMESPACE);
        let mut writer = BlockWriter::new(GraphId(1), BranchId(1), 0);
        seed_triangle(&mut writer, strata_keys);
        writer
            .apply(strata_keys, CommitSeq(1), &create(10, 1, 2))
            .expect("creates the first block");
        writer.seal(strata_keys).expect("seals the first block");
        writer
            .apply(strata_keys, CommitSeq(7), &create(11, 1, 3))
            .expect("creates the future block");
        let (root, blocks, patches) = writer
            .publish(strata_keys, CommitSeq(9))
            .expect("publishes");
        assert_eq!(blocks.len(), 2, "the fixture needs one future block");

        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        for block in &blocks {
            store.put(&cx, &block.bytes).await.expect("stores block");
        }
        for patch in &patches {
            store
                .put_patch(&cx, &patch.bytes)
                .await
                .expect("stores a vertex patch");
        }
        let root_id = store.put_root(&cx, &root).await.expect("stores root");
        let admitted = store
            .admit_root(&cx, root_id)
            .await
            .expect("admits every range");
        let future_block_id = root
            .blocks
            .get(1)
            .map(|reference| reference.block_id)
            .expect("the writer published the future block reference");

        std::fs::write(store.path(future_block_id), b"damaged after admission")
            .expect("plants later damage");

        let early = admitted
            .resolve_blocks_at(&cx, CommitSeq(3))
            .await
            .expect("future-only damage is skipped");
        assert_eq!(early.len(), 1);
        assert_eq!(
            merge_neighbours(&early, VId(1), REL, CommitSeq(3)).expect("merges"),
            vec![VId(2)]
        );
        assert!(matches!(
            admitted.resolve_blocks_at(&cx, CommitSeq(7)).await,
            Err(StoreError::RootBlockLoad { at: 1, error })
                if matches!(*error, StoreError::IdentityMismatch { .. })
        ));
    });
}

/// A root naming a block the store does not hold is refused, naming the block's
/// position — a partial partition is not a partition.
#[test]
fn reopening_with_a_missing_block_is_refused() {
    let dir = scratch_dir("reopen-missing");
    under_lab(42, move |cx| async move {
        let strata_keys: (&[u8; 32], DatabaseSecurityNamespaceId) = (&K_OID, NAMESPACE);
        let mut writer = BlockWriter::new(GraphId(1), BranchId(1), 0);
        seed_triangle(&mut writer, strata_keys);
        writer
            .apply(strata_keys, CommitSeq(1), &create(10, 1, 2))
            .expect("creates");
        writer.seal(strata_keys).expect("seals");
        writer
            .apply(strata_keys, CommitSeq(4), &create(11, 1, 3))
            .expect("creates");
        let (root, blocks, _patches) = writer
            .publish(strata_keys, CommitSeq(9))
            .expect("publishes");

        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        // Store only the FIRST block. `put_root` itself rejects this incomplete
        // publication; the root's raw identity path models a damaged/restored
        // store that still reaches read.
        store.put(&cx, &blocks[0].bytes).await.expect("stores");
        let root_bytes = fgdb_strata::root::encode_root(&root).expect("encodes root");
        let root_id = plant_unadmitted_root(&store, &root_bytes);

        assert!(
            matches!(
                store.reopen(&cx, root_id).await,
                Err(StoreError::RootBlockLoad { at: 1, error })
                    if matches!(*error, StoreError::Io(ref io)
                        if io.kind() == std::io::ErrorKind::NotFound)
            ),
            "a missing stored block must retain both its position and I/O diagnosis"
        );
        // The root itself is still perfectly readable — the failure is about the
        // partition, not about the root object, and the two are worth telling apart.
        assert_eq!(
            store
                .get_root(&cx, root_id)
                .await
                .expect("the root is fine"),
            root
        );
    });
}

/// Reopen reads up to `OPEN_READS_IN_FLIGHT` objects ahead of admission, but
/// admits them in root order. With two damaged blocks inside one window, the
/// earlier one in root order is the one reported, by both reopen faces, as a
/// serial walk would report it.
#[test]
fn a_prefetching_reopen_reports_the_first_damaged_block_in_root_order() {
    use fgdb_strata::store::OPEN_READS_IN_FLIGHT;
    let dir = scratch_dir("reopen-prefetch-order");
    under_lab(43, move |cx| async move {
        let strata_keys: (&[u8; 32], DatabaseSecurityNamespaceId) = (&K_OID, NAMESPACE);
        let mut writer = BlockWriter::new(GraphId(1), BranchId(1), 0);
        seed_triangle(&mut writer, strata_keys);
        // One source vertex per edge, so every edge is its own block family.
        for i in 0..40u128 {
            writer
                .apply(strata_keys, CommitSeq(1), &create_vertex(1_000 + i))
                .expect("creates a source");
            writer
                .apply(strata_keys, CommitSeq(1), &create(100 + i, 1_000 + i, 1))
                .expect("creates an edge");
        }
        writer.seal(strata_keys).expect("seals");
        let (root, blocks, patches) = writer
            .publish(strata_keys, CommitSeq(1))
            .expect("publishes");
        let (early, late) = (3, OPEN_READS_IN_FLIGHT + 2);
        assert!(
            blocks.len() > late,
            "the window must reach past the first damage"
        );

        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        for block in &blocks {
            store.put(&cx, &block.bytes).await.expect("stores block");
        }
        for patch in &patches {
            store
                .put_patch(&cx, &patch.bytes)
                .await
                .expect("stores a vertex patch");
        }
        let root_id = store.put_root(&cx, &root).await.expect("stores root");
        let clean = store.reopen(&cx, root_id).await.expect("reopens");
        assert_eq!(clean.1.len(), blocks.len());

        for at in [late, early] {
            std::fs::write(store.path(root.blocks[at].block_id), b"damaged")
                .expect("plants damage");
        }
        let first_damage = |result: Result<(), StoreError>| {
            matches!(result, Err(StoreError::RootBlockLoad { at, error })
                if at == early && matches!(*error, StoreError::IdentityMismatch { .. }))
        };
        assert!(first_damage(store.reopen(&cx, root_id).await.map(|_| ())));
        assert!(first_damage(
            store.reopen_sealed(&cx, root_id).await.map(|_| ())
        ));

        // A lawful sibling block under the early block's name: it decodes, and
        // its span, partition and (fresh) family chain all pass. Only the
        // identity check refuses it, wherever the walk runs that check.
        std::fs::write(
            store.path(root.blocks[early].block_id),
            &blocks[early + 2].bytes,
        )
        .expect("plants a lawful foreign block");
        assert!(first_damage(store.reopen(&cx, root_id).await.map(|_| ())));
        assert!(first_damage(
            store.reopen_sealed(&cx, root_id).await.map(|_| ())
        ));
    });
}

/// **A root walk that reads each block's hosted property patch ahead of
/// admission, and proves it off the async task, accepts and refuses exactly as
/// the one-object-at-a-time walk (fgdb-2n2a2).** Forty propertied blocks, so
/// the window reaches past the first damage. The bounded reopen (window 1: the
/// patch is read at admission) and both prefetching reopen faces return the
/// same rows, then report the same first refusal: the early block's patch
/// replaced by a later block's lawful patch (an identity refusal naming both),
/// then the early patch over the object ceiling (a read refusal at its
/// position). Meanwhile a patch inside the window is garbage, so a walk that
/// reported whichever proof failed first, or trusted a prefetched proof it
/// never ran, is caught.
#[test]
fn a_prefetching_reopen_proves_hosted_patches_as_the_serial_walk_does() {
    use fgdb_delta_types::{DeltaRow, LabelId, PropertyKeyId};
    use fgdb_strata::edge_props::EdgePropertyPatchError;
    use fgdb_strata::store::{OPEN_READS_IN_FLIGHT, RootReadError, RootReadLimits};
    use fgdb_types::CanonicalScalar;
    let dir = scratch_dir("reopen-prefetch-patches");
    let ((), report) = run_async_under_lab(0x2a_6e, move |runtime| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&runtime);
        let (cx, query) = (contexts.commit(), contexts.query());
        let keys: (&[u8; 32], DatabaseSecurityNamespaceId) = (&K_OID, NAMESPACE);
        let mut writer = BlockWriter::new(GraphId(1), BranchId(1), 0);
        seed_triangle(&mut writer, keys);
        // One source vertex per edge, so every edge is its own block family,
        // and every edge carries a property, so every block hosts a patch.
        let label = LabelId(7);
        for vid in [VId(1), VId(2)] {
            writer
                .apply(
                    keys,
                    CommitSeq(1),
                    &DeltaRow::LabelMembership {
                        vid,
                        label,
                        before: false,
                        after: true,
                    },
                )
                .expect("two nonempty published label slices");
        }
        for i in 0..40u128 {
            writer
                .apply(keys, CommitSeq(1), &create_vertex(1_000 + i))
                .expect("creates a source");
            let row = DeltaRow::CreateEdge {
                eid: EId(100 + i),
                birth_ordinal: 100 + i as u64,
                src: VId(1_000 + i),
                relation: REL,
                dst: VId(1),
                canonical_key: None,
                props: vec![(PropertyKeyId(7), CanonicalScalar::Int(i as i64).into())],
                valid_time: None,
            };
            writer
                .apply(keys, CommitSeq(1), &row)
                .expect("creates a propertied edge");
        }
        writer.seal(keys).expect("seals");
        let (root, blocks, patches) = writer.publish(keys, CommitSeq(1)).expect("publishes");
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        for block in &blocks {
            let hosted = block
                .property_patch
                .as_ref()
                .expect("every block hosts a patch");
            store
                .put_edge_property_patch(&cx, &hosted.bytes)
                .await
                .expect("stores the hosted patch");
            store.put(&cx, &block.bytes).await.expect("stores block");
        }
        for patch in &patches {
            store
                .put_patch(&cx, &patch.bytes)
                .await
                .expect("stores a vertex patch");
        }
        let root_id = store.put_root(&cx, &root).await.expect("stores root");

        let (early, late) = (3, 3 + OPEN_READS_IN_FLIGHT / 2);
        assert!(
            root.blocks.len() > late,
            "the window reaches the later damage"
        );
        let hosted_at = |at: usize| {
            let id = root.blocks[at].block_id;
            let block = blocks.iter().find(|block| block.block_id == id);
            block
                .and_then(|block| block.property_patch.clone())
                .expect("a root-named propertied block")
        };
        let (early_patch, late_patch) = (hosted_at(early), hosted_at(late));

        let bounded = store
            .reopen_adjacency_bounded(&query, root_id, CommitSeq(1), RootReadLimits::default())
            .await
            .expect("the serial walk reopens");
        let prefetched = store.reopen(&cx, root_id).await.expect("reopens");
        let sealed = store.reopen_sealed(&cx, root_id).await.expect("reopens");
        assert_eq!(bounded.2.len(), 40);
        assert!(
            bounded
                .2
                .iter()
                .all(|props| props.as_ref().is_some_and(|props| props.rows.len() == 1))
        );
        assert_eq!(prefetched.1, bounded.1, "the same entries");
        assert_eq!(prefetched.2, bounded.2, "the same proven rows");
        assert_eq!(sealed.block_props, bounded.2, "the same proven rows");

        assert!(matches!(
            BlockWriter::from_root_admission(
                sealed.sealed_blocks.clone(),
                sealed.sealed_patches.clone(),
                &sealed.admission,
                &sealed.blocks,
                &sealed.block_props[..sealed.block_props.len() - 1],
                &sealed.patches,
            ),
            Err(fgdb_strata::root::RootError::BlockPropsArity { blocks, props })
                if blocks == sealed.blocks.len() && props + 1 == blocks
        ));
        let mut from_walk = BlockWriter::from_root_admission(
            sealed.sealed_blocks.clone(),
            sealed.sealed_patches.clone(),
            &sealed.admission,
            &sealed.blocks,
            &sealed.block_props,
            &sealed.patches,
        )
        .expect("reconstructs from the same admitted walk");
        let mut revalidated = BlockWriter::from_published_partition(
            root.graph,
            root.branch,
            root.partition,
            sealed.sealed_blocks.clone(),
            sealed.sealed_patches.clone(),
            &sealed.blocks,
            &sealed.block_props,
            &sealed.patches,
            root.published_at,
        )
        .expect("independently revalidates the full history");
        assert_eq!(format!("{from_walk:?}"), format!("{revalidated:?}"));
        let mut changed = from_walk.clone();
        changed
            .apply(
                keys,
                CommitSeq(2),
                &DeltaRow::LabelMembership {
                    vid: VId(1),
                    label,
                    before: true,
                    after: false,
                },
            )
            .unwrap();
        for vid in [VId(1), VId(2)] {
            let published = sealed
                .patches
                .iter()
                .flatten()
                .find(|row| row.vid == vid)
                .unwrap();
            assert_eq!(published.labels, [label]);
            assert!(std::ptr::eq(
                from_walk.live_vertex_labels(vid).unwrap(),
                published.labels.as_slice()
            ));
            if vid == VId(2) {
                assert!(std::ptr::eq(
                    changed.live_vertex_labels(vid).unwrap(),
                    published.labels.as_slice()
                ));
            }
        }
        assert!(changed.live_vertex_labels(VId(1)).unwrap().is_empty());
        for recovered in [&mut from_walk, &mut revalidated] {
            recovered
                .apply(keys, CommitSeq(2), &create_vertex(2_000))
                .expect("the reconstructed fold continues normally");
        }
        assert_eq!(
            from_walk.publish(keys, CommitSeq(2)).unwrap(),
            revalidated.publish(keys, CommitSeq(2)).unwrap(),
            "the next root and every sealed byte are identical"
        );

        std::fs::write(store.path(late_patch.patch_id), b"damaged").expect("plants garbage");
        std::fs::write(store.path(early_patch.patch_id), &late_patch.bytes)
            .expect("plants a lawful foreign patch");
        let foreign = |error: &StoreError| {
            matches!(error, StoreError::MalformedEdgePropertyPatch(
                EdgePropertyPatchError::IdentityMismatch { expected, actual }
            ) if *expected == early_patch.patch_id && *actual == late_patch.patch_id)
        };
        let oversized = |error: &StoreError| {
            matches!(error, StoreError::BlockPatchLoad { at, error }
                if *at == early && matches!(**error, StoreError::ObjectTooLarge { .. }))
        };
        for (damage, refusal) in [
            (None, &foreign as &(dyn Fn(&StoreError) -> bool + Sync)),
            (Some(vec![0u8; 64 * 256 + 1]), &oversized),
        ] {
            if let Some(bytes) = damage {
                std::fs::write(store.path(early_patch.patch_id), bytes).expect("plants");
            }
            match store
                .reopen_adjacency_bounded(&query, root_id, CommitSeq(1), RootReadLimits::default())
                .await
            {
                Err(RootReadError::Store(error)) => assert!(refusal(&error), "{error:?}"),
                other => panic!("the serial walk must refuse: {:?}", other.map(|_| ())),
            }
            let error = store.reopen(&cx, root_id).await.expect_err("refuses");
            assert!(refusal(&error), "{error:?}");
            match store.reopen_sealed(&cx, root_id).await {
                Err(error) => assert!(refusal(&error), "{error:?}"),
                Ok(_) => panic!("the sealed reopen must refuse"),
            }
        }
    });
    assert!(
        report.invariant_violations.is_empty(),
        "lab invariant violation: {report:?}"
    );
}

// ---------------------------------------------------------------------------
// The receipted publish path (fgdb-gieu)
// ---------------------------------------------------------------------------

use fgdb_strata::store::PublishReceipts;

fn delete(eid: u128) -> DeltaRow {
    DeltaRow::DeleteEdge {
        eid: EId(eid),
        before_version: ObjectId([0; 32]),
    }
}

/// **The receipted path derives the identical publication.** One writer
/// lineage, two stores: every commit's root id must agree between the plain
/// path and the receipted path — including across a seal boundary and a
/// cross-block tombstone, the shapes that exercise the receipts' cumulative
/// edge-history state. This is the differential that makes the memoisation
/// claim falsifiable: a receipt that skipped work the slow path needed would
/// eventually publish a different root or refuse a lawful one.
#[test]
fn the_receipted_path_publishes_the_same_roots_as_the_plain_path() {
    let dir_plain = scratch_dir("receipts-differential-plain");
    let dir_receipted = scratch_dir("receipts-differential-receipted");
    under_lab(51, move |cx| async move {
        let strata_keys: (&[u8; 32], DatabaseSecurityNamespaceId) = (&K_OID, NAMESPACE);
        let plain = BlockStore::open(&cx, &dir_plain, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let receipted = BlockStore::open(&cx, &dir_receipted, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let mut receipts = PublishReceipts::new();
        let mut writer = BlockWriter::new(GraphId(1), BranchId(1), 0);
        seed_triangle(&mut writer, strata_keys);

        let rows: [DeltaRow; 4] = [
            create(10, 1, 2),
            create(11, 1, 3),
            delete(10),
            create(12, 2, 3),
        ];
        for (b, row) in rows.iter().enumerate() {
            let seq = CommitSeq(b as u64 + 1);
            writer.apply(strata_keys, seq, row).expect("applies");
            if b == 0 {
                // Force a sealed prefix so the later tombstone restates a birth
                // ACROSS blocks, the case the cumulative validator must accept.
                writer.seal(strata_keys).expect("seals");
            }
            let (root, blocks, patches) =
                writer.clone().publish(strata_keys, seq).expect("publishes");

            for block in &blocks {
                plain.put(&cx, &block.bytes).await.expect("plain put");
            }
            for patch in &patches {
                plain
                    .put_patch(&cx, &patch.bytes)
                    .await
                    .expect("plain put_patch");
            }
            let plain_root = plain.put_root(&cx, &root).await.expect("plain put_root");

            for block in &blocks {
                receipted
                    .put_verified(&cx, &block.bytes, None, &mut receipts)
                    .await
                    .expect("put_verified");
            }
            for patch in &patches {
                receipted
                    .put_patch_verified(&cx, &patch.bytes, &mut receipts)
                    .await
                    .expect("put_patch_verified");
            }
            let receipted_root = receipted
                .put_root_verified(&cx, &root, &mut receipts)
                .await
                .expect("put_root_verified");

            assert_eq!(
                receipted_root, plain_root,
                "commit {seq:?}: the receipted path published a different root"
            );
        }
    });
}

#[test]
fn batch_publication_matches_standalone_and_defers_receipts() {
    let plain_dir = scratch_dir("batch-plain");
    let batch_dir = scratch_dir("batch-shared");
    under_lab(0x9_110, move |cx| async move {
        let plain = BlockStore::open(&cx, &plain_dir, K_OID, NAMESPACE)
            .await
            .expect("plain store");
        let store = BlockStore::open(&cx, &batch_dir, K_OID, NAMESPACE)
            .await
            .expect("batch store");
        let bytes = sample();
        let id = plain.put(&cx, &bytes).await.expect("standalone");
        let mut receipts = PublishReceipts::new();
        let mut abandoned = store
            .publication_batch(&cx, &mut receipts, None)
            .expect("batch");
        assert_eq!(
            abandoned
                .put_verified(&cx, &bytes, None)
                .await
                .expect("staged"),
            id
        );
        drop(abandoned);
        assert!(
            !receipts.holds(id),
            "dropping before finish cannot mint receipts"
        );
        let mut batch = store
            .publication_batch(&cx, &mut receipts, None)
            .expect("retry");
        assert_eq!(
            batch
                .put_verified(&cx, &bytes, None)
                .await
                .expect("restaged"),
            id
        );
        batch.finish(&cx).await.expect("durable batch");
        assert!(receipts.holds(id));
        assert_eq!(
            store.get_bytes(&cx, id).await.expect("batch bytes"),
            plain.get_bytes(&cx, id).await.expect("plain bytes")
        );
        let keys = (&K_OID, NAMESPACE);
        let mut writer = BlockWriter::new(GraphId(1), BranchId(1), 0);
        seed_triangle(&mut writer, keys);
        writer
            .apply(
                keys,
                CommitSeq(2),
                &DeltaRow::CreateEdge {
                    eid: EId(20),
                    birth_ordinal: 20,
                    src: VId(1),
                    relation: REL,
                    dst: VId(2),
                    canonical_key: None,
                    props: vec![(
                        fgdb_delta_types::PropertyKeyId(7),
                        fgdb_types::CanonicalScalar::Int(42).into(),
                    )],
                    valid_time: None,
                },
            )
            .expect("propertied edge");
        let (root, blocks, patches) = writer.publish(keys, CommitSeq(2)).expect("mixed objects");
        // A new lineage keeps the independent single-block probe above out of
        // this writer's edge-history validator.
        let mut mixed_receipts = PublishReceipts::new();
        let mut batch = store
            .publication_batch(&cx, &mut mixed_receipts, None)
            .expect("mixed batch");
        assert!(blocks.iter().any(|block| block.property_patch.is_some()));
        assert!(!patches.is_empty());
        for block in &blocks {
            if let Some(patch) = &block.property_patch {
                plain
                    .put_edge_property_patch(&cx, &patch.bytes)
                    .await
                    .expect("plain property");
            }
            let expected = plain.put(&cx, &block.bytes).await.expect("plain block");
            assert_eq!(
                batch
                    .put_verified(
                        &cx,
                        &block.bytes,
                        block
                            .property_patch
                            .as_ref()
                            .map(|patch| patch.bytes.as_ref())
                    )
                    .await
                    .expect("batch block"),
                expected
            );
        }
        for patch in &patches {
            let expected = plain
                .put_patch(&cx, &patch.bytes)
                .await
                .expect("plain vertex patch");
            assert_eq!(
                batch
                    .put_patch_verified(&cx, &patch.bytes)
                    .await
                    .expect("batch vertex patch"),
                expected
            );
        }
        batch.finish(&cx).await.expect("mixed finish");
        for block in &blocks {
            let id = DeltaBlockVersion(block.block_id);
            assert_eq!(
                store.get_bytes(&cx, id).await.expect("batch bytes"),
                plain.get_bytes(&cx, id).await.expect("plain bytes")
            );
            if let Some(patch) = &block.property_patch {
                let id =
                    fgdb_strata::edge_props::property_patch_id(&K_OID, NAMESPACE, &patch.bytes);
                assert_eq!(
                    store
                        .get_edge_property_patch_bytes(&cx, id)
                        .await
                        .expect("batch property bytes"),
                    patch.bytes.as_ref()
                );
            }
        }
        for patch in &patches {
            let id = fgdb_strata::vertex::VertexPatchVersion(fgdb_strata::vertex::vertex_patch_id(
                &K_OID,
                NAMESPACE,
                &patch.bytes,
            ));
            assert_eq!(
                store
                    .get_patch_bytes(&cx, id)
                    .await
                    .expect("batch vertex bytes"),
                patch.bytes.as_ref()
            );
        }
        assert_eq!(
            store
                .put_root_verified(&cx, &root, &mut mixed_receipts)
                .await
                .expect("batch root"),
            plain.put_root(&cx, &root).await.expect("plain root")
        );
    });
}

/// Distinct single-entry blocks, six more than one batch flush holds.
fn more_blocks_than_one_flush() -> (Vec<Vec<u8>>, Vec<DeltaBlockVersion>) {
    let count = u128::try_from(fgdb_strata::store::BATCH_SYNCS_IN_FLIGHT).expect("fits") + 6;
    let blocks: Vec<Vec<u8>> = (0..count)
        .map(|i| encode_block(0, None, &[entry(i + 1, i + 2, 1)]).expect("block"))
        .collect();
    let ids = blocks
        .iter()
        .map(|bytes| DeltaBlockVersion(block_id(&K_OID, NAMESPACE, bytes)))
        .collect();
    (blocks, ids)
}

/// **A BATCH NAMES NO OBJECT BEFORE ITS STAGED SYNCS, AND REWRITES WHAT A CRASH
/// LEFT STAGED.** A flush writes its objects under noncanonical staging names
/// (one inode per object below `PACK_MIN_OBJECTS`, one pack inode at or above
/// it), syncs them and proves their durable bytes, and only then renames them
/// to canonical names. Crashing a flush after its syncs but before its
/// renames must leave every one of its objects without a canonical name and
/// unreadable, only noncanonical staging inodes. A clean retry must rewrite
/// those leftovers, not refuse them, and leave none behind. Both publication
/// units are exercised: a loose batch, then a packed one.
#[test]
fn a_batch_names_no_object_before_its_staged_syncs_and_rewrites_leftover_staging() {
    use fgdb_strata::store::{PACK_DIR, PACK_MIN_OBJECTS};
    let dir = scratch_dir("batch-flush-window");
    under_lab(0x9_111, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("store");
        let staging_names = || {
            let loose = std::fs::read_dir(dir.join(BLOCK_DIR))
                .expect("blocks directory")
                .map(|entry| entry.expect("entry").file_name())
                .filter(|name| {
                    name.to_string_lossy()
                        .starts_with(".block-publication.staging.")
                })
                .count();
            let packed = std::fs::read_dir(dir.join(BLOCK_DIR).join(PACK_DIR))
                .map(|entries| {
                    entries
                        .map(|entry| entry.expect("entry").file_name())
                        .filter(|name| name.to_string_lossy() == ".pack-staging")
                        .count()
                })
                .unwrap_or(0);
            (loose, packed)
        };
        let (blocks, ids) = more_blocks_than_one_flush();
        let loose = PACK_MIN_OBJECTS - 1;
        assert!(blocks.len() - loose >= PACK_MIN_OBJECTS);
        for (blocks, ids, staged) in [
            (&blocks[..loose], &ids[..loose], (loose, 0)),
            (&blocks[loose..], &ids[loose..], (0, 1)),
        ] {
            let mut receipts = PublishReceipts::new();
            let mut batch = store
                .publication_batch(
                    &cx,
                    &mut receipts,
                    Some(BlockStoreCrashPoint::AfterStagingFileSyncBeforePublication),
                )
                .expect("batch");
            for bytes in blocks {
                batch.put_verified(&cx, bytes, None).await.expect("staged");
            }
            let error = batch.finish(&cx).await.expect_err("the crash instant");
            assert!(
                error
                    .to_string()
                    .contains("complete staging inode before canonical publication"),
                "wrong crash instant: {error}"
            );
            for id in ids {
                assert!(
                    !store.path(id.0).exists(),
                    "a staged object was named before its flush renamed it"
                );
                assert!(
                    store.get_bytes(&cx, *id).await.is_err(),
                    "a staged object was readable before its flush named it"
                );
                assert!(!receipts.holds(*id));
            }
            assert_eq!(staging_names(), staged);

            let mut batch = store
                .publication_batch(&cx, &mut receipts, None)
                .expect("retry");
            for bytes in blocks {
                batch
                    .put_verified(&cx, bytes, None)
                    .await
                    .expect("restaged");
            }
            batch.finish(&cx).await.expect("durable batch");
            for (id, bytes) in ids.iter().zip(blocks) {
                assert!(receipts.holds(*id));
                assert_eq!(&store.get_bytes(&cx, *id).await.expect("published"), bytes);
            }
            assert_eq!(
                staging_names(),
                (0, 0),
                "a flush renames every staging inode away"
            );
        }
    });
}

/// The same over-full batch under a runtime with a blocking pool, where each
/// flush's syncs are genuinely in flight together (the lab completes them
/// inline, one per poll): every sync must be driven to completion and every
/// object published under its receipt.
#[test]
fn a_batch_publishes_every_object_with_its_syncs_on_a_blocking_pool() {
    let dir = scratch_dir("batch-blocking-pool");
    let runtime = asupersync::runtime::RuntimeBuilder::new()
        .blocking_threads(0, fgdb_strata::store::BATCH_SYNCS_IN_FLIGHT)
        .build()
        .expect("runtime");
    let root = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
    let cx = PurposeContexts::narrow_runtime_root(&root).commit();
    runtime.block_on(async {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("store");
        let (blocks, ids) = more_blocks_than_one_flush();
        let mut receipts = PublishReceipts::new();
        let mut batch = store
            .publication_batch(&cx, &mut receipts, None)
            .expect("batch");
        for bytes in &blocks {
            batch.put_verified(&cx, bytes, None).await.expect("staged");
        }
        batch.finish(&cx).await.expect("durable batch");
        for (id, bytes) in ids.iter().zip(&blocks) {
            assert!(receipts.holds(*id));
            assert_eq!(&store.get_bytes(&cx, *id).await.expect("published"), bytes);
        }
    });
}

/// **A receipt really is a filesystem skip, and it is scoped to what this
/// session proved.** Damage planted over a receipted block's file makes the
/// plain idempotent put refuse (`DamagedExisting`) — it re-reads the file —
/// while the receipted put returns the identity without touching the inode:
/// the receipt records that THIS process already made those exact bytes
/// durable, and content addressing makes re-deriving that from a disk that
/// can only agree or be damaged pure re-verification. The damage is not
/// thereby forgiven: any path that actually reads the block (`get`, reopen,
/// recovery) still refuses it by identity, exactly as the planted-damage laws
/// above pin.
#[test]
fn a_receipted_block_is_admitted_without_rereading_its_file() {
    let dir = scratch_dir("receipts-skip");
    under_lab(52, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let mut receipts = PublishReceipts::new();
        let bytes = sample();
        let id = store
            .put_verified(&cx, &bytes, None, &mut receipts)
            .await
            .expect("earns the receipt");
        assert!(receipts.holds(id));

        let other = encode_block(0, None, &[entry(9, 9, 7)]).expect("encodes");
        std::fs::write(store.path(id.0), &other).expect("plants damage");

        assert!(
            matches!(
                store.put(&cx, &bytes).await,
                Err(StoreError::DamagedExisting { .. })
            ),
            "the plain path re-reads the file and must see the damage"
        );
        assert_eq!(
            store
                .put_verified(&cx, &bytes, None, &mut receipts)
                .await
                .expect("the receipt answers without the file"),
            id,
            "a receipted identity resolves from the session's own proof"
        );
        assert!(
            matches!(
                store.get(&cx, id).await,
                Err(StoreError::IdentityMismatch { .. })
            ),
            "and every reading path still refuses the damaged bytes"
        );
    });
}

/// **An edge-property patch this session made durable is a receipt too
/// (fgdb-8y2jj).** Two blocks of different families host byte-identical
/// property rows, so they name one patch. After the first block's batch
/// makes it durable, damage planted over the patch file does not reach the
/// second block's batch: the receipt answers, exactly as a block receipt
/// does. A fresh session has no receipt, re-reads the file and refuses.
#[test]
fn a_receipted_property_patch_is_not_reread_by_a_later_block() {
    let dir = scratch_dir("receipts-property-patch");
    under_lab(54, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let keys = (&K_OID, NAMESPACE);
        let mut writer = BlockWriter::new(GraphId(1), BranchId(1), 0);
        seed_triangle(&mut writer, keys);
        for (eid, src) in [(20_u128, 1_u128), (21, 2)] {
            writer
                .apply(
                    keys,
                    CommitSeq(2),
                    &DeltaRow::CreateEdge {
                        eid: EId(eid),
                        birth_ordinal: eid as u64,
                        src: VId(src),
                        relation: REL,
                        dst: VId(3),
                        canonical_key: None,
                        props: vec![(
                            fgdb_delta_types::PropertyKeyId(7),
                            fgdb_types::CanonicalScalar::Int(42).into(),
                        )],
                        valid_time: None,
                    },
                )
                .expect("propertied edge");
        }
        let (_, blocks, _) = writer.publish(keys, CommitSeq(2)).expect("blocks");
        let hosts: Vec<_> = blocks
            .iter()
            .filter(|block| block.property_patch.is_some())
            .collect();
        assert_eq!(hosts.len(), 2, "one propertied block per family");
        let patch = hosts[0].property_patch.clone().expect("hosted patch");
        assert_eq!(
            hosts[1].property_patch.as_ref(),
            Some(&patch),
            "precondition: both blocks name one byte-identical patch"
        );
        assert_ne!(hosts[0].block_id, hosts[1].block_id);

        let mut receipts = PublishReceipts::new();
        let mut batch = store
            .publication_batch(&cx, &mut receipts, None)
            .expect("batch");
        batch
            .put_verified(&cx, &hosts[0].bytes, Some(&patch.bytes))
            .await
            .expect("first host stages the patch");
        batch.finish(&cx).await.expect("first host publishes");
        assert!(receipts.holds_property_patch(patch.patch_id));

        let other = encode_block(0, None, &[entry(9, 9, 7)]).expect("encodes");
        std::fs::write(store.path(patch.patch_id), &other).expect("plants damage");

        let mut batch = store
            .publication_batch(&cx, &mut receipts, None)
            .expect("batch");
        batch
            .put_verified(&cx, &hosts[1].bytes, Some(&patch.bytes))
            .await
            .expect("the receipt answers without re-reading the patch file");
        batch.finish(&cx).await.expect("second host publishes");

        let mut fresh = PublishReceipts::new();
        let mut batch = store
            .publication_batch(&cx, &mut fresh, None)
            .expect("batch");
        // Objects are staged in memory and checked against their canonical
        // files when the batch publishes them, so the refusal is the batch's.
        let published = match batch
            .put_verified(&cx, &hosts[1].bytes, Some(&patch.bytes))
            .await
        {
            Ok(_) => batch.finish(&cx).await,
            Err(error) => Err(error),
        };
        assert!(
            matches!(published, Err(StoreError::DamagedExisting { .. })),
            "a session without the receipt re-reads the file and sees the damage"
        );
    });
}

/// A root that lies about a receipted block's range gets no benefit from the
/// receipt: the span mismatch routes that reference back through full disk
/// admission, which refuses it with exactly the diagnostic the plain path
/// gives. The memoised fast path must never be the wider one.
#[test]
fn a_root_lying_about_a_receipted_range_is_still_refused() {
    let dir = scratch_dir("receipts-range-lie");
    under_lab(53, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let mut receipts = PublishReceipts::new();
        let bytes = sample();
        let block_id = store
            .put_verified(&cx, &bytes, None, &mut receipts)
            .await
            .expect("stores block");
        let lying = PartitionRoot {
            graph: GraphId(1),
            branch: BranchId(1),
            partition: 0,
            published_at: CommitSeq(3),
            blocks: vec![BlockRef {
                block_id: block_id.0,
                first_seq: CommitSeq(2),
                last_seq: CommitSeq(2),
            }],
            vertex_patches: vec![],
        };
        let root_bytes = fgdb_strata::root::encode_root(&lying).expect("encodes root");
        let root_id = derive_root_id(&K_OID, NAMESPACE, &root_bytes);

        assert!(matches!(
            store.put_root_verified(&cx, &lying, &mut receipts).await,
            Err(StoreError::MalformedRoot(RootError::BlockRangeMismatch {
                at: 0,
                declared: (CommitSeq(2), CommitSeq(2)),
                actual: (CommitSeq(1), CommitSeq(2)),
            }))
        ));
        assert!(
            !store.path(root_id).exists(),
            "a refused root must not acquire a canonical path"
        );
    });
}

/// Fresh receipts degrade to one full admission, not to weaker checking: a
/// session that inherits a store populated by someone else re-reads every
/// referenced block from disk on its first publication, earns the receipts,
/// and only then skips.
#[test]
fn fresh_receipts_fall_back_to_full_disk_admission() {
    let dir = scratch_dir("receipts-fallback");
    under_lab(54, move |cx| async move {
        let strata_keys: (&[u8; 32], DatabaseSecurityNamespaceId) = (&K_OID, NAMESPACE);
        let mut writer = BlockWriter::new(GraphId(1), BranchId(1), 0);
        seed_triangle(&mut writer, strata_keys);
        writer
            .apply(strata_keys, CommitSeq(1), &create(10, 1, 2))
            .expect("creates");
        writer.seal(strata_keys).expect("seals");
        writer
            .apply(strata_keys, CommitSeq(4), &create(11, 1, 3))
            .expect("creates");
        let (root, blocks, patches) = writer
            .publish(strata_keys, CommitSeq(4))
            .expect("publishes");
        assert_eq!(blocks.len(), 2, "the fixture needs a sealed prefix");

        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        for block in &blocks {
            store.put(&cx, &block.bytes).await.expect("plain put");
        }
        for patch in &patches {
            store
                .put_patch(&cx, &patch.bytes)
                .await
                .expect("plain put_patch");
        }
        let expected = store.put_root(&cx, &root).await.expect("plain put_root");

        // A NEW session over the same store: no receipts, so admission must
        // come from disk — and must succeed, seeding every receipt.
        let mut receipts = PublishReceipts::new();
        let republished = store
            .put_root_verified(&cx, &root, &mut receipts)
            .await
            .expect("full-admission fallback");
        assert_eq!(republished, expected);
        for block in &blocks {
            assert!(
                receipts.holds(DeltaBlockVersion(block.block_id)),
                "the fallback earns the receipt it verified"
            );
        }
    });
}

/// The verified-root-prefix memo (fgdb-d5vo4) resumes only after a prefix that
/// matches the last verified root reference FOR reference, span claims
/// included. A republication that keeps every block identity but lies about a
/// prefix block's span, or reorders the prefix, must still be refused exactly
/// as it would be with fresh receipts; an honest republication still passes.
#[test]
fn a_warm_root_memo_never_admits_a_changed_or_reordered_prefix() {
    let dir = scratch_dir("receipts-root-memo");
    under_lab(58, move |cx| async move {
        let strata_keys: (&[u8; 32], DatabaseSecurityNamespaceId) = (&K_OID, NAMESPACE);
        let mut writer = BlockWriter::new(GraphId(1), BranchId(1), 0);
        seed_triangle(&mut writer, strata_keys);
        writer
            .apply(strata_keys, CommitSeq(1), &create(10, 1, 2))
            .expect("creates");
        writer.seal(strata_keys).expect("seals");
        writer
            .apply(strata_keys, CommitSeq(4), &create(11, 1, 3))
            .expect("creates");
        let (root, blocks, patches) = writer
            .publish(strata_keys, CommitSeq(4))
            .expect("publishes");
        assert_eq!(blocks.len(), 2, "the fixture needs a two-block prefix");
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let mut receipts = PublishReceipts::new();
        for block in &blocks {
            store
                .put_verified(&cx, &block.bytes, None, &mut receipts)
                .await
                .expect("stores block");
        }
        for patch in &patches {
            store
                .put_patch(&cx, &patch.bytes)
                .await
                .expect("stores patch");
        }
        let first = store
            .put_root_verified(&cx, &root, &mut receipts)
            .await
            .expect("first publication warms the memo");
        let warm = (2, patches.len());
        assert_eq!(receipts.verified_root_prefix(0), warm);

        let mut lying = root.clone();
        lying.blocks[0].last_seq = CommitSeq(lying.blocks[0].last_seq.0 + 1);
        assert!(matches!(
            store.put_root_verified(&cx, &lying, &mut receipts).await,
            Err(StoreError::MalformedRoot(_))
        ));
        assert_eq!(
            receipts.verified_root_prefix(0),
            (0, 0),
            "a refusal drops the memo"
        );

        let mut reordered = root.clone();
        reordered.blocks.swap(0, 1);
        assert!(
            store
                .put_root_verified(&cx, &reordered, &mut receipts)
                .await
                .is_err()
        );

        let again = store
            .put_root_verified(&cx, &root, &mut receipts)
            .await
            .expect("an honest republication still passes");
        assert_eq!(again, first);
        assert_eq!(receipts.verified_root_prefix(0), warm);
    });
}

/// The cross-block EId law survives memoisation — and fires EARLIER. The
/// receipted path validates each block's entries as the receipt is earned, so
/// a future block reusing a spent EId is refused at `put_verified` time,
/// before any root could even name it. The plain path refuses the same defect
/// at `put_root`; both refuse, neither publishes.
#[test]
fn receipted_puts_refuse_eid_reuse_as_the_receipt_is_earned() {
    let dir = scratch_dir("receipts-eid-reuse");
    under_lab(55, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let mut receipts = PublishReceipts::new();
        let early = edge(10, 1, 2, 1, Some(3));
        let future = edge(10, 1, 2, 5, None);
        let early_bytes = encode_block(0, None, &[early]).expect("encodes");
        let future_bytes = encode_block(0, None, &[future]).expect("encodes");

        store
            .put_verified(&cx, &early_bytes, None, &mut receipts)
            .await
            .expect("the first birth is lawful");
        assert!(matches!(
            store
                .put_verified(&cx, &future_bytes, None, &mut receipts)
                .await,
            Err(StoreError::MalformedRoot(RootError::EdgeIdentityMismatch {
                eid: EId(10),
                ..
            }))
        ));
    });
}

/// A root is subject to the same identity rule as a block: bytes at its path that
/// are a DIFFERENT root are refused.
#[test]
fn a_root_at_the_wrong_identity_is_refused() {
    let dir = scratch_dir("reopen-wrongroot");
    under_lab(43, move |cx| async move {
        let strata_keys: (&[u8; 32], DatabaseSecurityNamespaceId) = (&K_OID, NAMESPACE);
        let mut writer = BlockWriter::new(GraphId(1), BranchId(1), 0);
        seed_triangle(&mut writer, strata_keys);
        writer
            .apply(strata_keys, CommitSeq(1), &create(10, 1, 2))
            .expect("creates");
        let (root, blocks, patches) = writer
            .publish(strata_keys, CommitSeq(9))
            .expect("publishes");

        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        for block in &blocks {
            store.put(&cx, &block.bytes).await.expect("stores block");
        }
        for patch in &patches {
            store
                .put_patch(&cx, &patch.bytes)
                .await
                .expect("stores a vertex patch");
        }
        let root_id = store.put_root(&cx, &root).await.expect("stores");

        // A different lawful root written over the path.
        let other = fgdb_strata::root::PartitionRoot {
            published_at: CommitSeq(11),
            ..root
        };
        let other_bytes = fgdb_strata::root::encode_root(&other).expect("encodes");
        std::fs::write(store.path(root_id.0), &other_bytes).expect("plant");

        assert!(matches!(
            store.get_root(&cx, root_id).await,
            Err(StoreError::MalformedRoot(
                RootError::IdentityMismatch { .. }
            ))
        ));
    });
}

// ---------------------------------------------------------------------------
// Block-hosted edge property patches (fgdb-yqor increment 2)
// ---------------------------------------------------------------------------

/// The writer seals an FGSP patch beside any block whose entries carry
/// properties, the store admits the pair through the root, and a reopen
/// re-proves the joint bijection — while a root over a propertied block whose
/// patch was never stored FAILS CLOSED at the unreachable patch.
#[test]
fn a_propertied_block_admits_only_with_its_patch_reachable() {
    let dir = scratch_dir("propertied-admission");
    under_lab(0x9a_01, move |cx| async move {
        use fgdb_delta_types::{DeltaRow, PropertyKeyId};
        use fgdb_strata::writer::BlockWriter;
        use fgdb_types::ids::{BranchId, GraphId};
        use fgdb_types::{CanonicalPropertyValue, CanonicalScalar};

        let keys = (&K_OID, NAMESPACE);
        let mut writer = BlockWriter::new(GraphId(1), BranchId(1), 0);
        for vid in [1u128, 2, 3] {
            writer
                .apply(
                    keys,
                    CommitSeq(1),
                    &DeltaRow::CreateVertex {
                        vid: VId(vid),
                        birth_ordinal: vid as u64,
                        labels: vec![],
                        props: vec![],
                        valid_time: None,
                    },
                )
                .expect("vertex folds");
        }
        writer
            .apply(
                keys,
                CommitSeq(2),
                &DeltaRow::CreateEdge {
                    eid: EId(10),
                    birth_ordinal: 10,
                    src: VId(1),
                    relation: REL,
                    dst: VId(2),
                    canonical_key: None,
                    props: vec![(PropertyKeyId(7), CanonicalScalar::Int(1815).into())],
                    valid_time: None,
                },
            )
            .expect("propertied edge folds");
        writer
            .apply(
                keys,
                CommitSeq(2),
                &DeltaRow::CreateEdge {
                    eid: EId(11),
                    birth_ordinal: 11,
                    src: VId(1),
                    relation: REL,
                    dst: VId(3),
                    canonical_key: None,
                    props: vec![],
                    valid_time: None,
                },
            )
            .expect("bare edge folds");
        let (root, blocks, patches) = writer.publish(keys, CommitSeq(2)).expect("publishes");

        let propertied = blocks
            .iter()
            .find(|block| block.property_patch.is_some())
            .expect("the propertied entry forced a hosted patch");
        let hosted = propertied.property_patch.as_ref().expect("present");
        let rows = fgdb_strata::edge_props::decode_property_patch(&hosted.bytes)
            .expect("the sealed patch decodes");
        assert_eq!(
            rows,
            vec![vec![(
                PropertyKeyId(7),
                CanonicalPropertyValue::Scalar(CanonicalScalar::Int(1815))
            )]],
            "the patch carries exactly the propertied entry's list"
        );

        // WITHOUT the patch stored, the root is refused at the unreachable
        // patch — reachability is root -> block -> patch.
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("store opens");
        for block in &blocks {
            store
                .put(&cx, &block.bytes)
                .await
                .expect("stores the block");
        }
        for patch in &patches {
            store
                .put_patch(&cx, &patch.bytes)
                .await
                .expect("stores vertex patch");
        }
        assert!(
            matches!(
                store.put_root(&cx, &root).await,
                Err(StoreError::BlockPatchLoad { .. })
            ),
            "an unreachable hosted patch must refuse the root"
        );

        // With the patch durable, admission and a fresh reopen both hold.
        store
            .put_edge_property_patch(&cx, &hosted.bytes)
            .await
            .expect("stores the hosted patch");
        let root_id = store.put_root(&cx, &root).await.expect("root admits");
        let (_, reopened_blocks, _block_props, _) =
            store.reopen(&cx, root_id).await.expect("reopens");
        let total: usize = reopened_blocks.iter().map(Vec::len).sum();
        assert_eq!(total, 2, "both edges survive the round trip");
    });
}

/// A tombstone RESTATES the properties: after a delete, the superseding
/// statement's block hosts a patch carrying the same list, so pre-retirement
/// snapshots keep answering them.
#[test]
fn a_tombstone_restates_the_properties_in_its_own_patch() {
    let dir = scratch_dir("tombstone-props");
    under_lab(0x9a_02, move |cx| async move {
        use fgdb_delta_types::{DeltaRow, PropertyKeyId};
        use fgdb_strata::writer::BlockWriter;
        use fgdb_types::ids::{BranchId, GraphId};
        use fgdb_types::{CanonicalPropertyValue, CanonicalScalar};

        let keys = (&K_OID, NAMESPACE);
        let mut writer = BlockWriter::new(GraphId(1), BranchId(1), 0);
        for vid in [1u128, 2] {
            writer
                .apply(
                    keys,
                    CommitSeq(1),
                    &DeltaRow::CreateVertex {
                        vid: VId(vid),
                        birth_ordinal: vid as u64,
                        labels: vec![],
                        props: vec![],
                        valid_time: None,
                    },
                )
                .expect("vertex folds");
        }
        writer
            .apply(
                keys,
                CommitSeq(2),
                &DeltaRow::CreateEdge {
                    eid: EId(10),
                    birth_ordinal: 10,
                    src: VId(1),
                    relation: REL,
                    dst: VId(2),
                    canonical_key: None,
                    props: vec![(PropertyKeyId(7), CanonicalScalar::Int(1).into())],
                    valid_time: None,
                },
            )
            .expect("creates");
        writer.seal(keys).expect("seals the creation");
        writer
            .apply(
                keys,
                CommitSeq(5),
                &DeltaRow::DeleteEdge {
                    eid: EId(10),
                    before_version: ObjectId([0u8; 32]),
                },
            )
            .expect("retires");
        let (root, blocks, patches) = writer.publish(keys, CommitSeq(5)).expect("publishes");

        let tombstone_block = blocks
            .iter()
            .find(|block| {
                fgdb_strata::decode_block(&block.bytes)
                    .expect("decodes")
                    .iter()
                    .any(|entry| entry.retired_at == Some(CommitSeq(5)))
            })
            .expect("the tombstone sealed into its own block");
        let hosted = tombstone_block
            .property_patch
            .as_ref()
            .expect("the tombstone RESTATES the properties");
        assert_eq!(
            fgdb_strata::edge_props::decode_property_patch(&hosted.bytes).expect("decodes"),
            vec![vec![(
                PropertyKeyId(7),
                CanonicalPropertyValue::Scalar(CanonicalScalar::Int(1))
            )]],
        );

        // Full round trip: store everything, admit, reopen.
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("store opens");
        for block in &blocks {
            if let Some(patch) = &block.property_patch {
                store
                    .put_edge_property_patch(&cx, &patch.bytes)
                    .await
                    .expect("stores hosted patch");
            }
            store.put(&cx, &block.bytes).await.expect("stores block");
        }
        for patch in &patches {
            store
                .put_patch(&cx, &patch.bytes)
                .await
                .expect("stores vertex patch");
        }
        let root_id = store.put_root(&cx, &root).await.expect("root admits");
        store
            .reopen(&cx, root_id)
            .await
            .expect("the history reopens whole");
    });
}

/// **THE TRANSPLANT LAW (V5, fgdb-da6b): a root refuses a block whose durable
/// `partition_id` is another partition's.** Without this, moving one
/// content-addressed file between partition directories would silently merge
/// a foreign partition's history — well-formed, correctly addressed, and
/// wrong.
#[test]
fn a_root_refuses_a_block_transplanted_from_another_partition() {
    let dir = scratch_dir("partition-transplant");
    under_lab(52, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let foreign = encode_block(9, None, &[entry(1, 2, 1), entry(1, 3, 2)]).expect("encodes");
        let block_id = store.put(&cx, &foreign).await.expect("stores block");
        let root = PartitionRoot {
            graph: GraphId(1),
            branch: BranchId(1),
            partition: 0,
            published_at: CommitSeq(3),
            blocks: vec![BlockRef {
                block_id: block_id.0,
                first_seq: CommitSeq(1),
                last_seq: CommitSeq(2),
            }],
            vertex_patches: vec![],
        };
        assert!(matches!(
            store.put_root(&cx, &root).await,
            Err(StoreError::MalformedRoot(
                RootError::BlockPartitionMismatch {
                    at: 0,
                    root_partition: 0,
                    block_partition: 9,
                }
            )),
        ));

        // CONTROL: the same content at the root's own partition admits — the
        // refusal above is the partition law firing, not fixture debris.
        let home = encode_block(0, None, &[entry(1, 2, 1), entry(1, 3, 2)]).expect("encodes");
        let home_id = store.put(&cx, &home).await.expect("stores block");
        let root = PartitionRoot {
            blocks: vec![BlockRef {
                block_id: home_id.0,
                first_seq: CommitSeq(1),
                last_seq: CommitSeq(2),
            }],
            ..root
        };
        store
            .put_root(&cx, &root)
            .await
            .expect("the home block admits");
    });
}

/// **THE JOINT DIGEST LAW (V5): a propertied block whose declared digest
/// disowns its own rows is refused at admission**, where block and patch are
/// first in hand together — the same seam as the row-count bijection. The
/// splice targets the digest field itself: bytes the encoder cannot emit.
#[test]
fn admission_refuses_a_propertied_block_with_a_forged_digest() {
    use fgdb_delta_types::PropertyKeyId;
    use fgdb_strata::edge_props::{encode_property_patch, property_patch_id};
    use fgdb_types::{CanonicalPropertyValue, CanonicalScalar};

    let dir = scratch_dir("forged-joint-digest");
    under_lab(53, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let rows = vec![vec![(
            PropertyKeyId(7),
            CanonicalPropertyValue::Scalar(CanonicalScalar::Int(1815)),
        )]];
        let patch_bytes = encode_property_patch(&rows).expect("encodes");
        let patch_id = property_patch_id(&K_OID, NAMESPACE, &patch_bytes);
        let entries = vec![entry(1, 2, 1), entry(1, 3, 2)];
        let mut bytes =
            fgdb_strata::encode_block_with_properties(0, None, &entries, patch_id, &[1, 0], &rows)
                .expect("encodes");
        bytes[49] ^= 0x01; // forge the digest; content addressing follows the bytes
        store
            .put_edge_property_patch(&cx, &patch_bytes)
            .await
            .expect("patch stores");
        let block_id = store.put(&cx, &bytes).await.expect("block stores");
        let root = PartitionRoot {
            graph: GraphId(1),
            branch: BranchId(1),
            partition: 0,
            published_at: CommitSeq(3),
            blocks: vec![BlockRef {
                block_id: block_id.0,
                first_seq: CommitSeq(1),
                last_seq: CommitSeq(2),
            }],
            vertex_patches: vec![],
        };
        assert!(matches!(
            store.put_root(&cx, &root).await,
            Err(StoreError::Malformed(
                fgdb_strata::BlockError::LogicalDigestMismatch { .. }
            )),
        ));
    });
}

/// **THE CHAIN LAW AT ADMISSION (V6, fgdb-4391): a family's blocks must link
/// in exactly the root's publication order.** A missing link and a forged
/// link are both refused; the lawful chain is the control. The chain IS
/// publication order restricted to one family, so FG-INV-03's finite /
/// acyclic / newer-first properties hold by construction once this law does.
#[test]
fn a_root_refuses_a_broken_or_forged_family_chain() {
    use fgdb_strata::DeltaBlockVersion;

    let dir = scratch_dir("family-chain");
    under_lab(54, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let first_bytes = encode_block(0, None, &[edge(10, 1, 2, 1, None)]).expect("encodes");
        let first_id = store.put(&cx, &first_bytes).await.expect("stores");
        let reference = |id: fgdb_strata::DeltaBlockVersion, first: u64, last: u64| BlockRef {
            block_id: id.0,
            first_seq: CommitSeq(first),
            last_seq: CommitSeq(last),
        };
        let root_of = |blocks: Vec<BlockRef>| PartitionRoot {
            graph: GraphId(1),
            branch: BranchId(1),
            partition: 0,
            published_at: CommitSeq(6),
            blocks,
            vertex_patches: vec![],
        };

        // A second family block that LINKS NOTHING: the chain skips.
        let unlinked = encode_block(0, None, &[edge(11, 1, 3, 5, None)]).expect("encodes");
        let unlinked_id = store.put(&cx, &unlinked).await.expect("stores");
        assert!(matches!(
            store
                .put_root(
                    &cx,
                    &root_of(vec![
                        reference(first_id, 1, 1),
                        reference(unlinked_id, 5, 5),
                    ])
                )
                .await,
            Err(StoreError::MalformedRoot(RootError::BlockChainMismatch {
                at: 1,
                declared: None,
                expected: Some(_),
            })),
        ));

        // A second family block that links a FOREIGN identity.
        let forged = encode_block(
            0,
            Some(DeltaBlockVersion(ObjectId([0xee; 32]))),
            &[edge(11, 1, 3, 5, None)],
        )
        .expect("encodes");
        let forged_id = store.put(&cx, &forged).await.expect("stores");
        assert!(matches!(
            store
                .put_root(
                    &cx,
                    &root_of(vec![reference(first_id, 1, 1), reference(forged_id, 5, 5),])
                )
                .await,
            Err(StoreError::MalformedRoot(RootError::BlockChainMismatch {
                at: 1,
                ..
            })),
        ));

        // CONTROL: the lawful link admits.
        let chained = encode_block(0, Some(first_id), &[edge(11, 1, 3, 5, None)]).expect("encodes");
        let chained_id = store.put(&cx, &chained).await.expect("stores");
        store
            .put_root(
                &cx,
                &root_of(vec![reference(first_id, 1, 1), reference(chained_id, 5, 5)]),
            )
            .await
            .expect("the lawful chain admits");

        // And a DIFFERENT family in between does not break the chain: the
        // law is family-scoped, not adjacency-scoped.
        let other_family = encode_block(0, None, &[edge(20, 2, 4, 3, None)]).expect("encodes");
        let other_id = store.put(&cx, &other_family).await.expect("stores");
        store
            .put_root(
                &cx,
                &root_of(vec![
                    reference(first_id, 1, 1),
                    reference(other_id, 3, 3),
                    reference(chained_id, 5, 5),
                ]),
            )
            .await
            .expect("an interleaved foreign family leaves the chain lawful");
    });
}

/// **THE EDGE CHAIN LAWS AT ADMISSION (fgdb-ls5b): a content-version
/// successor must begin exactly where its predecessor retired and carry the
/// same topology.** An overlap is aliasing, a topology change is a different
/// edge wearing a spent EId — both refuse; the lawful chain is the control,
/// and history answers each version in its own interval.
#[test]
fn edge_content_chains_admit_contiguously_and_refuse_aliasing_and_drift() {
    let dir = scratch_dir("edge-chains");
    under_lab(57, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let reference = |id: fgdb_strata::DeltaBlockVersion, first: u64, last: u64| BlockRef {
            block_id: id.0,
            first_seq: CommitSeq(first),
            last_seq: CommitSeq(last),
        };
        let root_of = |blocks: Vec<BlockRef>| PartitionRoot {
            graph: GraphId(1),
            branch: BranchId(1),
            partition: 0,
            published_at: CommitSeq(9),
            blocks,
            vertex_patches: vec![],
        };

        // The predecessor statement: eid 10, alive [1, 5).
        let first_bytes = encode_block(0, None, &[edge(10, 1, 2, 1, Some(5))]).expect("encodes");
        let first_id = store.put(&cx, &first_bytes).await.expect("stores");

        // ALIASING: a successor that begins inside the predecessor's life.
        // Its span reaches PAST the predecessor's frontier so the root-order
        // law stays satisfied and the refusal under test is the chain law.
        let overlap =
            encode_block(0, Some(first_id), &[edge(10, 1, 2, 3, Some(9))]).expect("frame-lawful");
        let overlap_id = store.put(&cx, &overlap).await.expect("stores");
        assert!(matches!(
            store
                .put_root(
                    &cx,
                    &root_of(vec![reference(first_id, 1, 5), reference(overlap_id, 3, 9),])
                )
                .await,
            Err(StoreError::MalformedRoot(RootError::EdgeIdentityMismatch {
                eid: EId(10),
                ..
            })),
        ));

        // TOPOLOGY DRIFT: contiguous, but the successor moved the edge.
        let drift =
            encode_block(0, Some(first_id), &[edge(10, 1, 3, 5, None)]).expect("frame-lawful");
        let drift_id = store.put(&cx, &drift).await.expect("stores");
        assert!(matches!(
            store
                .put_root(
                    &cx,
                    &root_of(vec![reference(first_id, 1, 5), reference(drift_id, 5, 5),])
                )
                .await,
            Err(StoreError::MalformedRoot(RootError::EdgeIdentityMismatch {
                eid: EId(10),
                ..
            })),
        ));

        // CONTROL: the contiguous same-topology successor admits, and each
        // version answers in its own interval.
        let lawful = encode_block(0, Some(first_id), &[edge(10, 1, 2, 5, None)]).expect("encodes");
        let lawful_id = store.put(&cx, &lawful).await.expect("stores");
        store
            .put_root(
                &cx,
                &root_of(vec![reference(first_id, 1, 5), reference(lawful_id, 5, 5)]),
            )
            .await
            .expect("the lawful chain admits");
        let history = vec![
            vec![edge(10, 1, 2, 1, Some(5))],
            vec![edge(10, 1, 2, 5, None)],
        ];
        for (as_of, expect_created) in [(1u64, 1u64), (4, 1), (5, 5), (9, 5)] {
            let answered =
                merge_neighbours(&history, VId(1), REL, CommitSeq(as_of)).expect("merges");
            assert_eq!(answered, vec![VId(2)], "one edge, every content version");
            let statement = fgdb_strata::root::merge_edge(&history, EId(10), CommitSeq(as_of))
                .expect("merges")
                .expect("visible at every probed sequence");
            assert_eq!(
                statement.created_at,
                CommitSeq(expect_created),
                "as_of {as_of} answers its own content version"
            );
        }
    });
}

/// fgdb-a7sz regression: roots admit against THEIR OWN format ceiling
/// (MAX_ENCODED_ROOT_BYTES), not the block-derived object bound. A root whose
/// reference enumeration lawfully outgrew 16 KiB -- here 400 refs x 48 B --
/// used to be refused at publication AFTER its commit marker was durable, and
/// rebuild re-offered the same root on every later open: the directory
/// admitted no recovery. The store now applies each family's own ceiling.
///
/// V6 stores these 400 refs as one described segment plus a 144-reference
/// described tail. That root itself exceeds 16 KiB, so the same fixture also
/// exercises publication under the root family's independent object ceiling.
#[test]
fn a_root_lawful_under_its_own_format_ceiling_is_admitted() {
    let dir = scratch_dir("root-format-ceiling-admission");
    under_lab(7, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        const REFS: usize = 400;
        let root = batch_of_blocks(&cx, &store, REFS).await;
        let flat = fgdb_strata::root::encode_root(&root).expect("encodes root");
        assert!(
            flat.len() > 16_384,
            "fixture regressed: {} flat bytes no longer outgrow the block bound",
            flat.len()
        );
        assert!(flat.len() <= MAX_ENCODED_ROOT_BYTES);

        let root_id = store
            .put_root(&cx, &root)
            .await
            .expect("a format-lawful root is admitted");
        assert!(store.get_root_bytes(&cx, root_id).await.unwrap().len() > 16_384);
        let read_back = store.get_root(&cx, root_id).await.expect("reads back");
        assert_eq!(read_back, root);
    });
}

// ---------------------------------------------------------------------------
// Two-level roots (fgdb-d5vo4)
// ---------------------------------------------------------------------------

use fgdb_strata::root::{
    MAX_ENCODED_ROOT_V4_BYTES, MAX_ENCODED_ROOT_V5_BYTES, MAX_ROOT_READ_BYTES, RootFrame,
    SegmentCache, decode_root_frame,
};
use fgdb_strata::root_segment::{MAX_SEGMENT_BYTES, SEGMENT_BYTES, SEGMENT_REFS, SegmentError};

async fn published_v6_segments(
    store: &BlockStore,
    cx: &CommitCx,
    id: PartitionRootVersion,
) -> Vec<(ObjectId, Vec<u8>)> {
    let bytes = store.get_root_bytes(cx, id).await.unwrap();
    let RootFrame::V6(frame) = decode_root_frame(&bytes).unwrap() else {
        panic!("new publications carry V6 descriptors")
    };
    assert!(frame.membership.block_index.is_empty());
    assert!(frame.membership.patch_index.is_empty());
    let mut segments = Vec::new();
    for reference in frame
        .membership
        .block_segments
        .iter()
        .chain(&frame.membership.patch_segments)
    {
        segments.push((
            reference.segment_id,
            store
                .get_root_segment_bytes(cx, reference.segment_id)
                .await
                .unwrap(),
        ));
    }
    segments
}
use fgdb_strata::store::{RootReadError, RootReadLimits};

/// `count` single-entry blocks, each its own family, made durable through one
/// publication batch, and the root naming them in order.
async fn batch_of_blocks(cx: &CommitCx, store: &BlockStore, count: usize) -> PartitionRoot {
    let mut receipts = PublishReceipts::new();
    let mut batch = store
        .publication_batch(cx, &mut receipts, None)
        .expect("batch");
    let mut blocks = Vec::with_capacity(count);
    for k in 0..count as u128 {
        let bytes = encode_block(0, None, &[entry(1_000 + k, 500_000 + k, 1)]).expect("encodes");
        let id = batch.put_verified(cx, &bytes, None).await.expect("staged");
        blocks.push(BlockRef {
            block_id: id.0,
            first_seq: CommitSeq(1),
            last_seq: CommitSeq(1),
        });
    }
    batch.finish(cx).await.expect("durable batch");
    PartitionRoot {
        graph: GraphId(1),
        branch: BranchId(1),
        partition: 0,
        published_at: CommitSeq(2),
        blocks,
        vertex_patches: vec![],
    }
}

/// **A TWO-LEVEL ROOT IS PUBLISHED AS ITS FULL SEGMENTS PLUS A SMALL ROOT, AND
/// EVERY READER SEES THE ONE FLAT ROOT.** 600 blocks are two full segments and
/// an 88-reference tail: the stored root holds two 80-byte segment references
/// in place of 512 flat ones, each segment sits at its own derived identity,
/// and a fresh handle reopens every block, in order, through them.
#[test]
fn a_two_level_root_publishes_its_segments_and_reopens_through_them() {
    let dir = scratch_dir("v4-root-segments");
    under_lab(0xd5, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let root = batch_of_blocks(&cx, &store, 2 * SEGMENT_REFS + 88).await;
        let root_id = store.put_root(&cx, &root).await.expect("publishes");

        let stored = std::fs::read(store.path(root_id.0)).expect("root object");
        assert_eq!(
            stored.len(),
            94 + 2 * 80 + 88 * (48 + 205) + 32,
            "two segment refs + membership digest + described tail"
        );
        let cold = store
            .verify_root(&cx, &root, &mut PublishReceipts::new())
            .await
            .expect("full admission");
        assert_eq!(root_id, cold.id());
        let segments = published_v6_segments(&store, &cx, root_id).await;
        assert_eq!(segments.len(), 2);
        for (segment_id, bytes) in &segments {
            assert_eq!(bytes.len(), MAX_SEGMENT_BYTES);
            assert_eq!(
                &std::fs::read(store.path(*segment_id)).expect("segment object"),
                bytes
            );
        }

        let reopened = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("reopens");
        let selected = reopened.get_root(&cx, root_id).await.expect("reads");
        assert_eq!(selected, root);
        assert_eq!(
            selected.blocks.capacity(),
            root.blocks.len(),
            "the 88-reference tail must not double the retained membership"
        );
        let (read_back, blocks, _, _) = reopened
            .reopen(&cx, root_id)
            .await
            .expect("reopens the whole partition");
        assert_eq!(read_back, root);
        for (k, entries) in blocks.iter().enumerate() {
            let k = k as u128;
            assert_eq!(
                entries,
                &vec![entry(1_000 + k, 500_000 + k, 1)],
                "block {k}"
            );
        }
        assert_eq!(
            reopened.put_root(&cx, &root).await.expect("idempotent"),
            root_id,
            "republication over existing segments is idempotent"
        );
    });
}

/// **A ROOT PUBLICATION PACKS A BULK COMMIT'S NEW SEGMENTS AND KEEPS ITS ROOT
/// AND MANIFEST LOOSE.** A root naming seven new segments publishes them as
/// loose files, as a small transaction's objects are. The next root, eight
/// segments longer, publishes those eight as one pack beside the loose seven,
/// while its root and the manifest naming it stay loose files, which slot
/// recovery and the damage tooling address by path. A fresh handle resolves
/// the manifest and reopens every block through both kinds of segment.
#[test]
fn a_root_publication_packs_a_bulk_commits_segments_and_keeps_its_root_loose() {
    use fgdb_strata::manifest::ManifestRecord;
    use fgdb_strata::store::{PACK_DIR, ROOT_SEGMENT_PACK_MIN};
    let dir = scratch_dir("root-segment-pack");
    under_lab(0xd9, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let (loose, packed) = (ROOT_SEGMENT_PACK_MIN - 1, ROOT_SEGMENT_PACK_MIN);
        let grown = batch_of_blocks(&cx, &store, (loose + packed) * SEGMENT_REFS + 1).await;
        let mut small = grown.clone();
        small.blocks.truncate(loose * SEGMENT_REFS + 1);
        let packs = || {
            std::fs::read_dir(dir.join(BLOCK_DIR).join(PACK_DIR))
                .expect("the blocks were packed")
                .map(|entry| entry.expect("entry").file_name())
                .filter(|name| !name.to_string_lossy().starts_with('.'))
                .count()
        };
        let block_packs = packs();

        let mut receipts = PublishReceipts::new();
        let mut manifest = None;
        let mut prior_segments = Vec::new();
        for (root, carried, new_count, packs_after) in [
            (&small, 0, loose, block_packs),
            (&grown, loose, packed, block_packs + 1),
        ] {
            let verified = store
                .verify_root(&cx, root, &mut receipts)
                .await
                .expect("verifies");
            let root_id = verified.id();
            let records = [ManifestRecord {
                graph: root.graph,
                branch: root.branch,
                partition: root.partition,
                root: root_id,
                published_chain_hash: fgdb_crypto::Digest([0xa1; 32]),
                schema: None,
            }];
            let (manifest_id, _) = store
                .publish_root_and_manifest(&cx, verified, &records, &mut receipts)
                .await
                .expect("publishes");
            let segments = published_v6_segments(&store, &cx, root_id).await;
            assert_eq!(segments.len(), carried + new_count);
            let new = &segments[carried..];
            assert_eq!(packs(), packs_after, "{} new segments", new.len());
            for (segment, _) in new {
                assert_eq!(
                    store.path(*segment).is_file(),
                    new.len() < ROOT_SEGMENT_PACK_MIN,
                    "a segment is loose exactly when its root names fewer than the minimum new"
                );
            }
            assert!(store.path(root_id.0).is_file(), "the root is loose");
            assert!(store.path(manifest_id.0).is_file(), "the manifest is loose");
            manifest = Some((manifest_id, root_id));
            if carried == 0 {
                prior_segments = segments.into_iter().map(|(id, _)| id).collect();
            }
        }
        for segment in &prior_segments {
            assert!(
                store.path(*segment).is_file(),
                "an earlier root's segments stay put"
            );
        }

        let (manifest_id, root_id) = manifest.expect("published");
        let reopened = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("reopens");
        let resolved = reopened
            .resolve_manifest(&cx, manifest_id)
            .await
            .expect("resolves through packed segments");
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].0.root, root_id);
        assert_eq!(resolved[0].1, grown);
        let (_, blocks, _, _) = reopened
            .reopen(&cx, root_id)
            .await
            .expect("reopens the whole partition");
        assert_eq!(blocks.len(), grown.blocks.len());
        for (k, entries) in blocks.iter().enumerate() {
            let k = k as u128;
            assert_eq!(
                entries,
                &vec![entry(1_000 + k, 500_000 + k, 1)],
                "block {k}"
            );
        }
    });
}

/// **RECEIPTS SEEDED FROM A REOPEN ARE THE RECEIPTS ITS PUBLISHER HELD**
/// (fgdb-ibbuq). A 767-block root is two full segments plus a 255-reference
/// tail, and the next root adds one block, which fills a third segment. Three
/// sessions verify that next root:
/// - the publisher, with its live receipts;
/// - a fresh handle seeded from `reopen_sealed`'s admission;
/// - a fresh handle with empty receipts.
///
/// The seeded session holds every block and resumes after the whole root. All
/// three derive the same root identity, so seeding (segment cache included)
/// changes no byte. A seeded session still refuses a next root that lies
/// about a seeded block's range.
#[test]
fn receipts_seeded_from_a_reopen_verify_what_the_publisher_would() {
    let dir = scratch_dir("receipts-seeded-from-reopen");
    under_lab(0xd8, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let root = batch_of_blocks(&cx, &store, 3 * SEGMENT_REFS - 1).await;
        let mut live = PublishReceipts::new();
        let root_id = store
            .put_root_verified(&cx, &root, &mut live)
            .await
            .expect("publishes");
        let added = encode_block(0, None, &[entry(9_000, 900_000, 2)]).expect("encodes");
        let added = store.put(&cx, &added).await.expect("durable block");
        let mut next = root.clone();
        next.published_at = CommitSeq(3);
        next.blocks.push(BlockRef {
            block_id: added.0,
            first_seq: CommitSeq(2),
            last_seq: CommitSeq(2),
        });

        let reopened = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("reopens");
        let (handle, read_cx) = (&reopened, &cx);
        let seed = || async move {
            PublishReceipts::for_published_root(
                handle
                    .reopen_sealed(read_cx, root_id)
                    .await
                    .expect("reopens the partition")
                    .admission,
            )
        };
        let mut seeded = seed().await;
        assert_eq!(seeded.verified_root_prefix(0), (root.blocks.len(), 0));
        for reference in &root.blocks {
            assert!(seeded.holds(DeltaBlockVersion(reference.block_id)));
        }
        assert!(!seeded.holds(added));

        let live_id = store
            .verify_root(&cx, &next, &mut live)
            .await
            .expect("live receipts verify")
            .id();
        let seeded_id = reopened
            .verify_root(&cx, &next, &mut seeded)
            .await
            .expect("seeded receipts verify")
            .id();
        let cold_id = reopened
            .verify_root(&cx, &next, &mut PublishReceipts::new())
            .await
            .expect("cold receipts verify")
            .id();
        assert_eq!(seeded_id, live_id);
        assert_eq!(cold_id, live_id);

        // The last seeded block claims (1, 2) for its actual (1, 1). The added
        // block after it keeps the order lawful, so only the span check can
        // refuse it.
        let last_seeded = root.blocks.len() - 1;
        let mut lying = next.clone();
        lying.blocks[last_seeded].last_seq = CommitSeq(2);
        let refused = reopened.verify_root(&cx, &lying, &mut seed().await).await;
        assert!(
            matches!(
                refused,
                Err(StoreError::MalformedRoot(RootError::BlockRangeMismatch { at, .. }))
                    if at == last_seeded
            ),
            "a seeded session must refuse the range lie: {refused:?}"
        );
    });
}

/// **A SEGMENT IS AUTHENTICATED LIKE ANY OBJECT.** A byte flipped in a stored
/// segment, or another genuine segment planted at its path, is refused by
/// identity before its references are trusted; restoring the bytes restores
/// the read, so the refusal is the segment's and not the fixture's.
#[test]
fn a_damaged_or_substituted_segment_refuses_the_root() {
    let dir = scratch_dir("v4-root-segment-damage");
    under_lab(0xd6, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let root = batch_of_blocks(&cx, &store, 2 * SEGMENT_REFS + 1).await;
        let root_id = store.put_root(&cx, &root).await.expect("publishes");
        let segments = published_v6_segments(&store, &cx, root_id).await;
        let (first, genuine) = &segments[0];
        let path = store.path(*first);

        let mut flipped = genuine.clone();
        flipped[200] ^= 1;
        std::fs::write(&path, &flipped).expect("plant damage");
        assert!(matches!(
            store.get_root(&cx, root_id).await,
            Err(StoreError::MalformedRoot(RootError::Segment(
                SegmentError::IdentityMismatch { .. }
            )))
        ));

        std::fs::write(&path, &segments[1].1).expect("plant a genuine other segment");
        assert!(matches!(
            store.get_root(&cx, root_id).await,
            Err(StoreError::MalformedRoot(RootError::Segment(
                SegmentError::IdentityMismatch { .. }
            )))
        ));

        std::fs::write(&path, genuine).expect("restore");
        assert_eq!(store.get_root(&cx, root_id).await.expect("restored"), root);
    });
}

/// **A TWO-LEVEL ROOT'S SEGMENTS SHARE THE ROOT'S BYTE BUDGET.** A bounded
/// read admits the root plus every segment it names at exactly their summed
/// size and refuses one byte less. The default ceiling admits the largest
/// lawful V4 read, which is larger than the flat format's ceiling: clamping
/// to the flat one would refuse a lawful root.
#[test]
fn a_bounded_root_read_charges_every_segment_it_names() {
    // Both lists at a format's ceiling: V4 at the flat one, V5 at its own.
    const V4_REFS: usize = 2 * fgdb_strata::root::MAX_FLAT_ROOT_BLOCKS as usize;
    const V5_REFS: usize = 2 * fgdb_strata::root::MAX_ROOT_BLOCKS as usize;
    const LARGEST_V4_READ: usize =
        MAX_ENCODED_ROOT_V4_BYTES + V4_REFS / SEGMENT_REFS * SEGMENT_BYTES;
    // A V5 read at the ceilings: the root, every full index segment of both
    // lists, and every segment.
    const LARGEST_V5_READ: usize = MAX_ENCODED_ROOT_V5_BYTES
        + V5_REFS / (SEGMENT_REFS * fgdb_strata::root_segment::INDEX_REFS)
            * fgdb_strata::root_segment::INDEX_BYTES
        + V5_REFS / SEGMENT_REFS * SEGMENT_BYTES;
    const DESCRIBED_READ_CEILING: usize = MAX_ENCODED_ROOT_V5_BYTES
        .saturating_add(32 + (SEGMENT_REFS - 1) * (205 + 80))
        .saturating_add(
            V5_REFS / (SEGMENT_REFS * fgdb_strata::root_segment::INDEX_REFS)
                * fgdb_strata::root_segment::INDEX_BYTES,
        )
        .saturating_add((V5_REFS / SEGMENT_REFS).saturating_mul(MAX_SEGMENT_BYTES));
    const _: () = assert!(LARGEST_V4_READ > MAX_ENCODED_ROOT_BYTES);
    const _: () = assert!(MAX_ROOT_READ_BYTES >= LARGEST_V4_READ);
    const _: () = assert!(MAX_ROOT_READ_BYTES >= LARGEST_V5_READ);
    const _: () = assert!(MAX_ROOT_READ_BYTES >= DESCRIBED_READ_CEILING);
    assert_eq!(
        RootReadLimits::default().max_root_bytes,
        MAX_ROOT_READ_BYTES
    );

    let dir = scratch_dir("v4-root-budget");
    let (output, report) = run_async_under_lab(0xd7, |runtime| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&runtime);
        let (cx, query) = (contexts.commit(), contexts.query());
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let root = batch_of_blocks(&cx, &store, 2 * SEGMENT_REFS + 5).await;
        let root_id = store.put_root(&cx, &root).await.expect("publishes");
        let exact = std::fs::read(store.path(root_id.0))
            .expect("root object")
            .len()
            + 2 * MAX_SEGMENT_BYTES;
        let limits = |max_root_bytes| RootReadLimits {
            max_root_bytes,
            ..RootReadLimits::default()
        };
        let admitted = store
            .reopen_adjacency_bounded(&query, root_id, CommitSeq(2), limits(exact))
            .await
            .map(|(read, _, _)| read);
        let refused = store
            .reopen_adjacency_bounded(&query, root_id, CommitSeq(2), limits(exact - 1))
            .await
            .map(|_| ());
        (admitted, refused, root)
    });
    assert!(
        report.invariant_violations.is_empty(),
        "lab invariant violation: {report:?}"
    );
    let (admitted, refused, root) = output;
    assert_eq!(admitted.expect("the exact budget admits"), root);
    assert!(
        matches!(&refused, Err(RootReadError::Store(error))
            if matches!(**error, StoreError::ObjectTooLarge { .. })),
        "{refused:?}"
    );
}

mod admitted_counts {
    use super::*;
    use fgdb_delta_types::LabelId;
    use fgdb_strata::root::PatchRef;
    use fgdb_strata::store::AdmittedCountEvent;
    use fgdb_strata::vertex::{VertexRow, encode_patch};
    use std::collections::BTreeMap;

    #[derive(Debug, Default, PartialEq, Eq)]
    struct Counts {
        work: usize,
        vertices: u64,
        edges: u64,
        self_loops: u64,
        labels: BTreeMap<LabelId, u64>,
        relations: BTreeMap<RelationId, u64>,
        relation_self_loops: BTreeMap<RelationId, u64>,
    }

    impl Counts {
        fn observe(&mut self, event: AdmittedCountEvent<'_>) -> Result<(), StoreError> {
            match event {
                AdmittedCountEvent::Work => self.work += 1,
                AdmittedCountEvent::Vertex(labels) => {
                    self.vertices += 1;
                    for &label in labels {
                        *self.labels.entry(label).or_default() += 1;
                    }
                }
                AdmittedCountEvent::Edge {
                    relation,
                    self_loop,
                } => {
                    self.edges += 1;
                    *self.relations.entry(relation).or_default() += 1;
                    if self_loop {
                        self.self_loops += 1;
                        *self.relation_self_loops.entry(relation).or_default() += 1;
                    }
                }
            }
            Ok(())
        }
    }

    fn vertex(vid: u128, created: u64, retired: Option<u64>, labels: &[u64]) -> VertexRow {
        VertexRow {
            vid: VId(vid),
            birth_ordinal: vid as u64,
            created_at: CommitSeq(created),
            retired_at: retired.map(CommitSeq),
            labels: labels.iter().copied().map(LabelId).collect(),
            props: vec![],
        }
    }

    #[test]
    fn current_counts_reuse_admission_without_counting_versions_or_restatements() {
        let dir = scratch_dir("admitted-current-counts");
        under_lab(0xc017, move |cx| async move {
            let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE).await.unwrap();
            let first = store
                .put(
                    &cx,
                    &encode_block(0, None, &[edge(10, 1, 2, 1, None), edge(11, 1, 2, 1, None)])
                        .unwrap(),
                )
                .await
                .unwrap();
            let loop_edge = AdjacencyEntry {
                relation: RelationId(2),
                ..edge(12, 1, 1, 1, None)
            };
            let second = store
                .put(&cx, &encode_block(0, None, &[loop_edge]).unwrap())
                .await
                .unwrap();
            let first_patch = store
                .put_patch(
                    &cx,
                    &encode_patch(&[
                        vertex(1, 1, None, &[1]),
                        vertex(2, 1, None, &[2]),
                        vertex(4, 1, None, &[1]),
                    ])
                    .unwrap(),
                )
                .await
                .unwrap();
            let mut root = PartitionRoot {
                graph: GraphId(1),
                branch: BranchId(1),
                partition: 0,
                published_at: CommitSeq(1),
                blocks: vec![
                    BlockRef {
                        block_id: first.0,
                        first_seq: CommitSeq(1),
                        last_seq: CommitSeq(1),
                    },
                    BlockRef {
                        block_id: second.0,
                        first_seq: CommitSeq(1),
                        last_seq: CommitSeq(1),
                    },
                ],
                vertex_patches: vec![PatchRef {
                    patch_id: first_patch.0,
                    first_seq: CommitSeq(1),
                    last_seq: CommitSeq(1),
                }],
            };
            let original = store.put_root(&cx, &root).await.unwrap();
            let changed = store
                .put(
                    &cx,
                    &encode_block(
                        0,
                        Some(first),
                        &[
                            edge(10, 1, 2, 1, Some(3)),
                            edge(10, 1, 2, 3, None),
                            edge(11, 1, 2, 1, Some(4)),
                        ],
                    )
                    .unwrap(),
                )
                .await
                .unwrap();
            let added = store
                .put(
                    &cx,
                    &encode_block(
                        0,
                        None,
                        &[AdjacencyEntry {
                            relation: RelationId(2),
                            ..edge(13, 3, 3, 5, None)
                        }],
                    )
                    .unwrap(),
                )
                .await
                .unwrap();
            let changed_patch = store
                .put_patch(
                    &cx,
                    &encode_patch(&[
                        vertex(1, 1, Some(3), &[1]),
                        vertex(1, 3, None, &[2, 3]),
                        vertex(3, 5, None, &[]),
                        vertex(4, 1, Some(4), &[1]),
                    ])
                    .unwrap(),
                )
                .await
                .unwrap();
            root.published_at = CommitSeq(5);
            root.blocks.extend([
                BlockRef {
                    block_id: changed.0,
                    first_seq: CommitSeq(1),
                    last_seq: CommitSeq(4),
                },
                BlockRef {
                    block_id: added.0,
                    first_seq: CommitSeq(5),
                    last_seq: CommitSeq(5),
                },
            ]);
            root.vertex_patches.push(PatchRef {
                patch_id: changed_patch.0,
                first_seq: CommitSeq(1),
                last_seq: CommitSeq(5),
            });
            let updated = store.put_root(&cx, &root).await.unwrap();

            for (id, expected) in [
                (
                    original,
                    Counts {
                        work: 8,
                        vertices: 3,
                        edges: 3,
                        self_loops: 1,
                        labels: BTreeMap::from([(LabelId(1), 2), (LabelId(2), 1)]),
                        relations: BTreeMap::from([(REL, 2), (RelationId(2), 1)]),
                        relation_self_loops: BTreeMap::from([(RelationId(2), 1)]),
                    },
                ),
                (
                    updated,
                    Counts {
                        work: 11,
                        vertices: 3,
                        edges: 3,
                        self_loops: 2,
                        labels: BTreeMap::from([(LabelId(2), 2), (LabelId(3), 1)]),
                        relations: BTreeMap::from([(REL, 1), (RelationId(2), 2)]),
                        relation_self_loops: BTreeMap::from([(RelationId(2), 2)]),
                    },
                ),
            ] {
                let ordinary = store.reopen(&cx, id).await.unwrap();
                let mut counted = Counts::default();
                let reopened = store
                    .reopen_counted(&cx, id, |event| counted.observe(event))
                    .await
                    .unwrap();
                assert_eq!(
                    reopened, ordinary,
                    "counting preserves admitted source rows"
                );
                assert_eq!(counted, expected, "counts belong to the selected root");

                let sealed = store.reopen_sealed(&cx, id).await.unwrap();
                let mut from_admission = Counts::default();
                sealed
                    .admission
                    .visit_current_counts(|event| from_admission.observe(event))
                    .unwrap();
                assert_eq!(
                    from_admission, expected,
                    "both open owners use the same heads"
                );

                let mut visited = 0;
                let refused = sealed.admission.visit_current_counts(|_| {
                    visited += 1;
                    if visited == 4 { Err(17u8) } else { Ok(()) }
                });
                assert_eq!(refused, Err(17));
                assert_eq!(visited, 4, "refusal stops before another callback");
                let mut retry = Counts::default();
                sealed
                    .admission
                    .visit_current_counts(|event| retry.observe(event))
                    .unwrap();
                assert_eq!(retry, expected, "refusal cannot alter the admitted history");
            }
        });
    }

    #[test]
    fn empty_count_admission_has_refusable_initial_and_final_fences() {
        let dir = scratch_dir("admitted-empty-count-fences");
        under_lab(0xc018, move |cx| async move {
            let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE).await.unwrap();
            let root = PartitionRoot {
                graph: GraphId(1),
                branch: BranchId(1),
                partition: 0,
                published_at: CommitSeq(0),
                blocks: vec![],
                vertex_patches: vec![],
            };
            let id = store.put_root(&cx, &root).await.unwrap();
            for refuse_at in [1, 2] {
                let mut work = 0;
                let result = store
                    .reopen_counted(&cx, id, |event| {
                        assert!(matches!(event, AdmittedCountEvent::Work));
                        work += 1;
                        if work == refuse_at {
                            Err(StoreError::Io(std::io::Error::new(
                                std::io::ErrorKind::Interrupted,
                                "count admission refused",
                            )))
                        } else {
                            Ok(())
                        }
                    })
                    .await;
                assert!(matches!(result, Err(StoreError::Io(error))
                    if error.kind() == std::io::ErrorKind::Interrupted));
                assert_eq!(work, refuse_at);
            }
            let mut counted = Counts::default();
            store
                .reopen_counted(&cx, id, |event| counted.observe(event))
                .await
                .unwrap();
            assert_eq!(
                counted,
                Counts {
                    work: 2,
                    ..Counts::default()
                }
            );
            let sealed = store.reopen_sealed(&cx, id).await.unwrap();
            let mut from_admission = Counts::default();
            sealed
                .admission
                .visit_current_counts(|event| from_admission.observe(event))
                .unwrap();
            assert_eq!(from_admission, counted);
        });
    }
}

/// **THE WRITER'S SEGMENT CACHE NEVER CHANGES WHAT IS PUBLISHED.** A warm root
/// memo seals only the segment an extension fills; a root at another branch
/// over the very same references extends the memo's prefix exactly, yet every
/// cached segment binds the old coordinate, so all of them are re-sealed.
/// Each publication is byte-identical to a cold one and reads back.
#[test]
fn a_warm_segment_cache_publishes_exactly_what_a_cold_one_would() {
    let dir = scratch_dir("v4-root-warm-cache");
    under_lab(0xd8, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let grown = batch_of_blocks(&cx, &store, 3 * SEGMENT_REFS + 88).await;
        let mut trunk = grown.clone();
        trunk.blocks.truncate(2 * SEGMENT_REFS + 88);
        let forked = PartitionRoot {
            branch: BranchId(2),
            ..grown.clone()
        };
        let mut receipts = PublishReceipts::new();
        for root in [&trunk, &grown, &forked] {
            let warm = store
                .put_root_verified(&cx, root, &mut receipts)
                .await
                .expect("publishes");
            let cold = store
                .verify_root(&cx, root, &mut PublishReceipts::new())
                .await
                .expect("full admission");
            assert_eq!(
                warm,
                cold.id(),
                "branch {:?}, {} blocks",
                root.branch,
                root.blocks.len()
            );
            assert_eq!(&store.get_root(&cx, warm).await.expect("reads back"), root);
        }
    });
}
