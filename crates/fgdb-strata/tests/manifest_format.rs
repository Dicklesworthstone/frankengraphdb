//! Laws of the partition manifest (`fgdb-63w2`, the mechanism half of
//! `fgdb-ge6a`): the durable object that makes a database directory reach its
//! partitions.
//!
//! Same disciplines as the sibling format suites — DISTINCT values per field
//! (two decoder offset defects shipped in this subsystem precisely because
//! equal values made a wrong-offset read look right), an every-strict-prefix
//! truncation sweep with an append control, and refusals proven in BOTH
//! directions. The store half proves the two ge6a laws with teeth: a
//! closed-and-reopened store resolves every named partition with nothing
//! carried in memory, and an absent root is a typed refusal NAMING the
//! missing identity — never a silently smaller graph.
// Commit-pack reads nest the store's futures past the default recursion
// limit when a lab test proves them Send (see fgdb-strata's lib.rs).
#![recursion_limit = "256"]

use asupersync::lab::run_async_under_lab;
use fgdb_delta_types::RelationId;
use fgdb_strata::manifest::{
    DecodedManifest, IdentityReservation, MANIFEST_FORMAT_V2, MANIFEST_FORMAT_V3,
    MANIFEST_FORMAT_V4, MANIFEST_FORMAT_V5, ManifestError, ManifestRecord, ManifestVersion,
    decode_manifest, decode_manifest_with_reservations, encode_manifest,
    encode_manifest_with_reservations, manifest_id, read_manifest, read_manifest_with_reservations,
};
use fgdb_strata::root::{BlockRef, PartitionRoot};
use fgdb_strata::store::{BlockStore, StoreError};
use fgdb_strata::{AdjacencyEntry, PartitionRootVersion, encode_block};
use fgdb_types::context::{CommitCx, PurposeContexts};
use fgdb_types::ids::{DatabaseSecurityNamespaceId, ObjectId};
use fgdb_types::{BranchId, CommitSeq, EId, GraphId, VId};
use std::future::Future;
use std::path::PathBuf;

const K_OID: [u8; 32] = [0x5a; 32];
const NAMESPACE: DatabaseSecurityNamespaceId = DatabaseSecurityNamespaceId([0x77; 32]);

fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fgdb-manifest-{}-{name}", std::process::id()));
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

/// Records whose every field is distinct, so a wrong-offset decode cannot
/// reproduce the input.
fn distinct_records() -> Vec<ManifestRecord> {
    vec![
        ManifestRecord {
            graph: GraphId(3),
            branch: BranchId(5),
            partition: 7,
            root: PartitionRootVersion(ObjectId([0x11; 32])),
            published_chain_hash: fgdb_crypto::Digest([0xa1; 32]),
            schema: None,
        },
        ManifestRecord {
            graph: GraphId(3),
            branch: BranchId(5),
            partition: 9,
            root: PartitionRootVersion(ObjectId([0x22; 32])),
            published_chain_hash: fgdb_crypto::Digest([0xa2; 32]),
            schema: None,
        },
        ManifestRecord {
            graph: GraphId(4),
            branch: BranchId(2),
            partition: 1,
            root: PartitionRootVersion(ObjectId([0x33; 32])),
            published_chain_hash: fgdb_crypto::Digest([0xa3; 32]),
            schema: None,
        },
    ]
}

#[test]
fn a_manifest_round_trips_with_distinct_values() {
    let records = distinct_records();
    let bytes = encode_manifest(&records).expect("canonical records encode");
    assert_eq!(decode_manifest(&bytes).expect("decodes"), records);
    let empty = encode_manifest(&[]).expect("an empty database has an empty manifest");
    assert_eq!(decode_manifest(&empty).expect("decodes"), vec![]);
}

#[test]
fn every_strict_prefix_is_a_typed_refusal_with_an_append_control() {
    let bytes = encode_manifest(&distinct_records()).expect("encodes");
    for cut in 0..bytes.len() {
        let result = decode_manifest(&bytes[..cut]);
        assert!(
            matches!(
                result,
                Err(ManifestError::Truncated { .. }) | Err(ManifestError::NotAManifest)
            ),
            "prefix of {cut} bytes must refuse, got {result:?}"
        );
    }
    let mut appended = bytes;
    appended.push(0);
    assert_eq!(
        decode_manifest(&appended),
        Err(ManifestError::TrailingBytes { extra: 1 })
    );
}

/// Commit packs (fgdb-79kyi) bumped the format: every manifest is written as
/// V3, so a pre-pack reader, whose decoder admits only V2, refuses it by
/// version before it reads any partition object. A V2 manifest written before
/// packs, whose objects are all loose, stays readable with the same records.
#[test]
fn manifests_are_written_as_v3_and_v2_stays_readable() {
    let records = distinct_records();
    let bytes = encode_manifest(&records).expect("encodes");
    assert_eq!(
        u16::from_be_bytes([bytes[4], bytes[5]]),
        MANIFEST_FORMAT_V3,
        "the format a pre-pack reader refuses"
    );
    assert_ne!(MANIFEST_FORMAT_V3, MANIFEST_FORMAT_V2);
    let mut previous = bytes.clone();
    previous[4..6].copy_from_slice(&MANIFEST_FORMAT_V2.to_be_bytes());
    assert_eq!(decode_manifest(&previous).expect("a V2 manifest"), records);
    assert_eq!(decode_manifest(&bytes).expect("a V3 manifest"), records);
    for format in [0, 1, MANIFEST_FORMAT_V5 + 1, u16::MAX] {
        let mut other = bytes.clone();
        other[4..6].copy_from_slice(&format.to_be_bytes());
        assert_eq!(
            decode_manifest(&other),
            Err(ManifestError::UnsupportedFormat { format })
        );
    }
}

#[test]
fn foreign_bytes_future_formats_and_identity_are_distinct_refusals() {
    let records = distinct_records();
    let bytes = encode_manifest(&records).expect("encodes");

    let mut wrong_magic = bytes.clone();
    wrong_magic[..4].copy_from_slice(b"FGSB");
    assert_eq!(
        decode_manifest(&wrong_magic),
        Err(ManifestError::NotAManifest)
    );

    let mut future = bytes.clone();
    future[4..6].copy_from_slice(&(MANIFEST_FORMAT_V5 + 1).to_be_bytes());
    assert_eq!(
        decode_manifest(&future),
        Err(ManifestError::UnsupportedFormat {
            format: MANIFEST_FORMAT_V5 + 1
        })
    );

    let id = ManifestVersion(manifest_id(&K_OID, NAMESPACE, &bytes));
    assert_eq!(
        read_manifest(&K_OID, NAMESPACE, &bytes, id).expect("identity matches"),
        records
    );
    let mut flipped = bytes;
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    assert!(matches!(
        read_manifest(&K_OID, NAMESPACE, &flipped, id),
        Err(ManifestError::IdentityMismatch { .. })
    ));
}

#[test]
fn order_duplicates_and_the_zero_root_are_refused_in_both_directions() {
    let records = distinct_records();

    let mut unsorted = records.clone();
    unsorted.swap(0, 2);
    assert_eq!(
        encode_manifest(&unsorted),
        Err(ManifestError::NonCanonicalOrder { at: 1 })
    );
    let duplicate = vec![records[0], records[0]];
    assert_eq!(
        encode_manifest(&duplicate),
        Err(ManifestError::NonCanonicalOrder { at: 1 }),
        "one coordinate, one root — a duplicate makes the answer ambiguous"
    );
    let zero = vec![ManifestRecord {
        root: PartitionRootVersion(ObjectId([0u8; 32])),
        ..records[0]
    }];
    assert_eq!(
        encode_manifest(&zero),
        Err(ManifestError::ZeroRoot { at: 0 })
    );

    // Decoder independence: splice the second record's coordinate into a copy
    // of the first — bytes the encoder cannot emit.
    let bytes = encode_manifest(&records).expect("encodes");
    let mut spliced = bytes.clone();
    let (first, second) = (10, 10 + 104);
    let head: Vec<u8> = spliced[first..first + 40].to_vec();
    spliced[second..second + 40].copy_from_slice(&head);
    assert_eq!(
        decode_manifest(&spliced),
        Err(ManifestError::NonCanonicalOrder { at: 1 })
    );
    let mut zeroed = bytes;
    for byte in &mut zeroed[first + 40..first + 72] {
        *byte = 0;
    }
    assert_eq!(
        decode_manifest(&zeroed),
        Err(ManifestError::ZeroRoot { at: 0 })
    );
}

// ---------------------------------------------------------------------------
// The store half: the two ge6a laws with teeth
// ---------------------------------------------------------------------------

const REL: RelationId = RelationId(1);

fn entry(src: u128, dst: u128, eid: u128, created: u64) -> AdjacencyEntry {
    AdjacencyEntry {
        src: VId(src),
        relation: REL,
        dst: VId(dst),
        eid: EId(eid),
        created_at: CommitSeq(created),
        retired_at: None,
    }
}

/// Publish one single-block partition and return its root identity.
async fn publish_partition(
    cx: &CommitCx,
    store: &BlockStore,
    partition: u64,
    src: u128,
) -> PartitionRootVersion {
    let bytes =
        encode_block(partition, None, &[entry(src, src + 1, src * 10, 1)]).expect("encodes");
    let block_id = store.put(cx, &bytes).await.expect("stores block");
    let root = PartitionRoot {
        graph: GraphId(1),
        branch: BranchId(1),
        partition,
        published_at: CommitSeq(2),
        blocks: vec![BlockRef {
            block_id: block_id.0,
            first_seq: CommitSeq(1),
            last_seq: CommitSeq(1),
        }],
        vertex_patches: vec![],
    };
    store.put_root(cx, &root).await.expect("root admits")
}

/// **THE RESOLUTION LAW: a manifest written, closed, and re-read resolves
/// every partition it names, with the store holding nothing in memory across
/// the close.** Until this object existed, every apparent reopen held a root
/// identity in a variable — which is not a reopen.
#[test]
fn a_reopened_store_resolves_every_partition_the_manifest_names() {
    let dir = scratch_dir("resolution");
    let manifest_id = under_lab(61, {
        let dir = dir.clone();
        move |cx| async move {
            let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
                .await
                .expect("opens");
            let first = publish_partition(&cx, &store, 0, 1).await;
            let second = publish_partition(&cx, &store, 1, 5).await;
            let records = vec![
                ManifestRecord {
                    graph: GraphId(1),
                    branch: BranchId(1),
                    partition: 0,
                    root: first,
                    published_chain_hash: fgdb_crypto::Digest([0xb1; 32]),
                    schema: None,
                },
                ManifestRecord {
                    graph: GraphId(1),
                    branch: BranchId(1),
                    partition: 1,
                    root: second,
                    published_chain_hash: fgdb_crypto::Digest([0xb2; 32]),
                    schema: None,
                },
            ];
            store
                .put_manifest(&cx, &records)
                .await
                .expect("manifest stores")
        }
    });

    // NOTHING crosses this line except the directory, the keys, and the
    // manifest identity a root slot would carry.
    under_lab(62, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("reopens");
        let resolved = store
            .resolve_manifest(&cx, manifest_id)
            .await
            .expect("every named partition resolves");
        assert_eq!(resolved.len(), 2);
        assert_eq!(
            resolved
                .iter()
                .map(|(record, root)| (record.partition, root.partition))
                .collect::<Vec<_>>(),
            vec![(0, 0), (1, 1)],
            "each record resolves to the root of ITS partition"
        );
        for (record, root) in &resolved {
            assert!(
                !root.blocks.is_empty(),
                "partition {} resolved to an empty root — the fixture published one block",
                record.partition
            );
        }
    });
}

/// A database written before commit packs (fgdb-79kyi) keeps resolving: its
/// V2 manifest sits loose at its content address, exactly as a pre-pack
/// binary left it, and names roots whose objects are all loose.
#[test]
fn a_pre_pack_v2_manifest_left_on_disk_still_resolves() {
    let dir = scratch_dir("pre-pack-v2");
    let (manifest_id, records) = under_lab(63, {
        let dir = dir.clone();
        move |cx| async move {
            let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
                .await
                .expect("opens");
            let root = publish_partition(&cx, &store, 0, 3).await;
            let records = vec![ManifestRecord {
                graph: GraphId(1),
                branch: BranchId(1),
                partition: 0,
                root,
                published_chain_hash: fgdb_crypto::Digest([0xc3; 32]),
                schema: None,
            }];
            let mut v2 = encode_manifest(&records).expect("encodes");
            v2[4..6].copy_from_slice(&MANIFEST_FORMAT_V2.to_be_bytes());
            let id = ManifestVersion(manifest_id(&K_OID, NAMESPACE, &v2));
            std::fs::write(store.path(id.0), &v2).expect("a pre-pack manifest file");
            (id, records)
        }
    });
    under_lab(64, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("reopens");
        let resolved = store
            .resolve_manifest(&cx, manifest_id)
            .await
            .expect("a V2 manifest resolves");
        assert_eq!(
            resolved
                .iter()
                .map(|(record, _)| *record)
                .collect::<Vec<_>>(),
            records
        );
        assert!(!resolved[0].1.blocks.is_empty());
    });
}

/// **THE FAIL-CLOSED LAW: a manifest naming an absent root refuses with the
/// missing identity in the error.** A silently smaller graph is the failure
/// mode that looks exactly like correct operation, so the refusal must be
/// loud and must name what is missing.
#[test]
fn a_manifest_naming_an_absent_root_fails_closed_with_the_identity() {
    let dir = scratch_dir("absent-root");
    under_lab(63, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE)
            .await
            .expect("opens");
        let real = publish_partition(&cx, &store, 0, 1).await;
        let ghost = PartitionRootVersion(ObjectId([0xee; 32]));
        let records = vec![
            ManifestRecord {
                graph: GraphId(1),
                branch: BranchId(1),
                partition: 0,
                root: real,
                published_chain_hash: fgdb_crypto::Digest([0xc1; 32]),
                schema: None,
            },
            ManifestRecord {
                graph: GraphId(1),
                branch: BranchId(1),
                partition: 1,
                root: ghost,
                published_chain_hash: fgdb_crypto::Digest([0xc2; 32]),
                schema: None,
            },
        ];
        let id = store
            .put_manifest(&cx, &records)
            .await
            .expect("manifest stores");
        let result = store.resolve_manifest(&cx, id).await;
        let refusal = result.err().and_then(|error| match error {
            StoreError::ManifestRootLoad { at, root, .. } => Some((at, root)),
            _ => None,
        });
        assert_eq!(
            refusal,
            Some((1, ghost.0)),
            "an absent root must refuse resolution, naming the gap"
        );
    });
}

#[test]
fn catalog_manifests_preserve_legacy_bytes_and_admit_exact_optional_references() {
    use fgdb_delta_types::SchemaEpoch;
    use fgdb_strata::catalog::{CatalogRef, CatalogVersion};
    let legacy = distinct_records();
    let legacy_bytes = encode_manifest(&legacy).unwrap();
    assert_eq!(&legacy_bytes[4..6], &MANIFEST_FORMAT_V3.to_be_bytes());
    let mut records = legacy.clone();
    records[1].schema = Some(CatalogRef {
        root: CatalogVersion(ObjectId([0x64; 32])),
        epoch: SchemaEpoch(7),
    });
    records[0].schema = records[1].schema;
    let bytes = encode_manifest(&records).unwrap();
    assert_eq!(&bytes[4..6], &MANIFEST_FORMAT_V4.to_be_bytes());
    assert_eq!(bytes.len(), 10 + records.len() * 145);
    assert_eq!(decode_manifest(&bytes).unwrap(), records);
    for cut in 0..bytes.len() {
        assert!(
            decode_manifest(&bytes[..cut]).is_err(),
            "catalog prefix {cut}"
        );
    }
    let mut malformed = bytes.clone();
    malformed[10 + 2 * 145 + 104 + 1] = 1;
    assert_eq!(
        decode_manifest(&malformed),
        Err(ManifestError::InvalidCatalog { at: 2 })
    );
    malformed = bytes.clone();
    malformed[10 + 145 + 104] = 2;
    assert_eq!(
        decode_manifest(&malformed),
        Err(ManifestError::InvalidCatalog { at: 1 })
    );
    malformed = bytes;
    malformed[10 + 104..10 + 145].fill(0);
    malformed[10 + 145 + 104..10 + 2 * 145].fill(0);
    assert_eq!(
        decode_manifest(&malformed),
        Err(ManifestError::NonCanonicalFormat)
    );
    records[1].schema.as_mut().unwrap().epoch = SchemaEpoch(8);
    assert_eq!(
        encode_manifest(&records),
        Err(ManifestError::InvalidCatalog { at: 1 })
    );
    records[1].schema.as_mut().unwrap().epoch = SchemaEpoch(0);
    assert_eq!(
        encode_manifest(&records),
        Err(ManifestError::InvalidCatalog { at: 1 })
    );
    assert_eq!(encode_manifest(&legacy).unwrap(), legacy_bytes);
}

#[test]
fn catalog_objects_reopen_through_manifest_and_corruption_cannot_supply_names() {
    use fgdb_delta_types::catalog::{CatalogSymbol, CatalogSymbolKind, SymbolCatalog};
    use fgdb_delta_types::{LabelId, SchemaEpoch};
    use fgdb_strata::catalog::{CatalogRef, SchemaCatalog, SchemaTransition};
    use fgdb_types::MarkerRef;

    let dir = scratch_dir("catalog-reopen");
    let (manifest, transition_id) = under_lab(67, {
        let dir = dir.clone();
        move |cx| async move {
            let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE).await.unwrap();
            let mut symbols = SymbolCatalog::default();
            symbols
                .bind("Person", CatalogSymbol::Label(LabelId(73)))
                .unwrap();
            let catalog = SchemaCatalog::empty(GraphId(1), BranchId(1))
                .successor(CommitSeq(1), &symbols)
                .unwrap()
                .unwrap();
            let catalog_id = store.put_catalog(&cx, &catalog).await.unwrap();
            let schema = CatalogRef {
                root: catalog_id,
                epoch: SchemaEpoch(1),
            };
            let transition = SchemaTransition {
                graph: GraphId(1),
                branch: BranchId(1),
                apply_basis: Some(MarkerRef {
                    marker_oid: ObjectId([0x90; 32]),
                    commit_seq: CommitSeq(1),
                }),
                before: None,
                after: schema,
            };
            let transition_id = store.put_schema_transition(&cx, &transition).await.unwrap();
            assert_eq!(
                store
                    .get_schema_transition(&cx, transition_id)
                    .await
                    .unwrap(),
                transition
            );
            let root = publish_partition(&cx, &store, 0, 1).await;
            let manifest = store
                .put_manifest(
                    &cx,
                    &[ManifestRecord {
                        graph: GraphId(1),
                        branch: BranchId(1),
                        partition: 0,
                        root,
                        published_chain_hash: fgdb_crypto::Digest([0xd1; 32]),
                        schema: Some(schema),
                    }],
                )
                .await
                .unwrap();
            (manifest, transition_id)
        }
    });
    under_lab(68, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE).await.unwrap();
        let resolved = store.resolve_manifest(&cx, manifest).await.unwrap();
        let schema = resolved[0].0.schema.unwrap();
        let catalog = store.get_catalog(&cx, schema.root).await.unwrap();
        assert_eq!(catalog.epoch(), schema.epoch);
        assert_eq!(
            catalog
                .symbols_at(CommitSeq(1))
                .unwrap()
                .resolve(CatalogSymbolKind::Label, "Person"),
            None
        );
        assert_eq!(
            catalog
                .symbols_at(CommitSeq(2))
                .unwrap()
                .resolve(CatalogSymbolKind::Label, "Person"),
            Some(CatalogSymbol::Label(LabelId(73)))
        );
        let transition = store
            .get_schema_transition(&cx, transition_id)
            .await
            .unwrap();
        assert_eq!(transition.after, schema);
        let path = store.path(schema.root.0);
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        assert!(matches!(
            store.get_catalog(&cx, schema.root).await,
            Err(StoreError::IdentityMismatch { .. })
        ));
    });
}

#[test]
fn unreserved_manifests_keep_independent_legacy_wire_images() {
    use fgdb_delta_types::SchemaEpoch;
    use fgdb_strata::catalog::{CatalogRef, CatalogVersion};

    let mut record = distinct_records()[0];
    let mut expected = b"FGSM\x00\x03\x00\x00\x00\x01".to_vec();
    expected.extend_from_slice(&3u128.to_be_bytes());
    expected.extend_from_slice(&5u128.to_be_bytes());
    expected.extend_from_slice(&7u64.to_be_bytes());
    expected.extend_from_slice(&[0x11; 32]);
    expected.extend_from_slice(&[0xa1; 32]);
    assert_eq!(encode_manifest(&[record]).unwrap(), expected);
    assert_eq!(
        encode_manifest_with_reservations(&[record], None).unwrap(),
        expected
    );
    let decoded = DecodedManifest {
        records: vec![record],
        identity_reservation: None,
    };
    assert_eq!(
        decode_manifest_with_reservations(&expected).unwrap(),
        decoded
    );
    let mut v2 = expected.clone();
    v2[4..6].copy_from_slice(&MANIFEST_FORMAT_V2.to_be_bytes());
    assert_eq!(decode_manifest_with_reservations(&v2).unwrap(), decoded);

    record.schema = Some(CatalogRef {
        root: CatalogVersion(ObjectId([0x64; 32])),
        epoch: SchemaEpoch(7),
    });
    expected[4..6].copy_from_slice(&MANIFEST_FORMAT_V4.to_be_bytes());
    expected.push(1);
    expected.extend_from_slice(&[0x64; 32]);
    expected.extend_from_slice(&7u64.to_be_bytes());
    assert_eq!(encode_manifest(&[record]).unwrap(), expected);
    assert_eq!(
        encode_manifest_with_reservations(&[record], None).unwrap(),
        expected
    );
    assert_eq!(
        decode_manifest_with_reservations(&expected).unwrap(),
        DecodedManifest {
            records: vec![record],
            identity_reservation: None,
        }
    );
    assert_eq!(
        encode_manifest_with_reservations(&[], None).unwrap(),
        b"FGSM\x00\x03\x00\x00\x00\x00".to_vec()
    );
}

#[test]
fn reservations_round_trip_with_catalogs_and_the_full_counter_domain() {
    use fgdb_delta_types::SchemaEpoch;
    use fgdb_strata::catalog::{CatalogRef, CatalogVersion};

    let reservations = [
        IdentityReservation {
            vertex: 0x0102_0304_0506_0708,
            edge: 0x1112_1314_1516_1718,
        },
        IdentityReservation {
            vertex: u64::MAX,
            edge: 0,
        },
        IdentityReservation {
            vertex: 0,
            edge: u64::MAX,
        },
        IdentityReservation {
            vertex: u64::MAX,
            edge: u64::MAX,
        },
    ];
    for reservation in reservations {
        for with_catalog in [false, true] {
            let mut records = distinct_records();
            if with_catalog {
                let schema = Some(CatalogRef {
                    root: CatalogVersion(ObjectId([0x65; 32])),
                    epoch: SchemaEpoch(23),
                });
                records[0].schema = schema;
                records[1].schema = schema;
            }
            let bytes = encode_manifest_with_reservations(&records, Some(reservation)).unwrap();
            assert_eq!(&bytes[4..6], &MANIFEST_FORMAT_V5.to_be_bytes());
            assert_eq!(&bytes[10..18], &reservation.vertex.to_be_bytes());
            assert_eq!(&bytes[18..26], &reservation.edge.to_be_bytes());
            assert_eq!(bytes.len(), 26 + 145 * records.len());
            let expected = DecodedManifest {
                records: records.clone(),
                identity_reservation: Some(reservation),
            };
            assert_eq!(decode_manifest_with_reservations(&bytes).unwrap(), expected);
            assert_eq!(decode_manifest(&bytes).unwrap(), records);
            let id = ManifestVersion(manifest_id(&K_OID, NAMESPACE, &bytes));
            assert_eq!(
                read_manifest_with_reservations(&K_OID, NAMESPACE, &bytes, id).unwrap(),
                expected
            );
            assert_eq!(
                read_manifest(&K_OID, NAMESPACE, &bytes, id).unwrap(),
                records
            );
        }
    }
    assert_eq!(
        fgdb_strata::manifest::MAX_ENCODED_MANIFEST_BYTES,
        26 + fgdb_strata::manifest::MAX_MANIFEST_RECORDS as usize * 145
    );
}

#[test]
fn reservations_can_precede_the_first_partition_but_cannot_be_all_zero() {
    let reservation = IdentityReservation {
        vertex: 37,
        edge: 0,
    };
    let bytes = encode_manifest_with_reservations(&[], Some(reservation)).unwrap();
    assert_eq!(bytes.len(), 26);
    assert_eq!(
        decode_manifest_with_reservations(&bytes).unwrap(),
        DecodedManifest {
            records: vec![],
            identity_reservation: Some(reservation),
        }
    );
    assert_eq!(
        encode_manifest_with_reservations(&[], Some(IdentityReservation::default())),
        Err(ManifestError::InvalidIdentityReservation)
    );
    let mut zeroed = bytes;
    zeroed[10..26].fill(0);
    assert_eq!(
        decode_manifest_with_reservations(&zeroed),
        Err(ManifestError::InvalidIdentityReservation)
    );
}

#[test]
fn reservation_header_lengths_and_identity_are_independently_checked() {
    let records = distinct_records();
    let reservation = IdentityReservation {
        vertex: 0x0102_0304_0506_0708,
        edge: 0x1112_1314_1516_1718,
    };
    let bytes = encode_manifest_with_reservations(&records, Some(reservation)).unwrap();
    let id = ManifestVersion(manifest_id(&K_OID, NAMESPACE, &bytes));
    for cut in 0..bytes.len() {
        assert!(
            matches!(
                decode_manifest_with_reservations(&bytes[..cut]),
                Err(ManifestError::Truncated { .. }) | Err(ManifestError::NotAManifest)
            ),
            "reserved manifest prefix {cut}"
        );
    }
    let mut appended = bytes.clone();
    appended.push(0);
    assert_eq!(
        decode_manifest_with_reservations(&appended),
        Err(ManifestError::TrailingBytes { extra: 1 })
    );
    for at in [10, 17, 18, 25] {
        let mut changed = bytes.clone();
        changed[at] ^= 0x40;
        assert_ne!(
            decode_manifest_with_reservations(&changed)
                .unwrap()
                .identity_reservation,
            Some(reservation)
        );
        assert!(matches!(
            read_manifest_with_reservations(&K_OID, NAMESPACE, &changed, id),
            Err(ManifestError::IdentityMismatch { .. })
        ));
    }
    let mut excessive = bytes;
    let count = fgdb_strata::manifest::MAX_MANIFEST_RECORDS + 1;
    excessive[6..10].copy_from_slice(&count.to_be_bytes());
    assert_eq!(
        decode_manifest_with_reservations(&excessive),
        Err(ManifestError::ImplausibleRecordCount { declared: count })
    );
}

#[test]
fn reservation_records_retain_catalog_root_and_order_refusals() {
    let records = distinct_records();
    let reservation = Some(IdentityReservation {
        vertex: 41,
        edge: 97,
    });
    let bytes = encode_manifest_with_reservations(&records, reservation).unwrap();
    let first = 26;
    let second = first + 145;
    let mut duplicate = bytes.clone();
    let coordinate = duplicate[first..first + 40].to_vec();
    duplicate[second..second + 40].copy_from_slice(&coordinate);
    assert_eq!(
        decode_manifest_with_reservations(&duplicate),
        Err(ManifestError::NonCanonicalOrder { at: 1 })
    );
    assert_eq!(
        encode_manifest_with_reservations(&[records[0], records[0]], reservation),
        Err(ManifestError::NonCanonicalOrder { at: 1 })
    );
    let mut zero_root = bytes.clone();
    zero_root[first + 40..first + 72].fill(0);
    assert_eq!(
        decode_manifest_with_reservations(&zero_root),
        Err(ManifestError::ZeroRoot { at: 0 })
    );
    let mut invalid_flag = bytes.clone();
    invalid_flag[first + 104] = 2;
    assert_eq!(
        decode_manifest_with_reservations(&invalid_flag),
        Err(ManifestError::InvalidCatalog { at: 0 })
    );
    let mut hidden_catalog = bytes.clone();
    hidden_catalog[first + 105] = 1;
    assert_eq!(
        decode_manifest_with_reservations(&hidden_catalog),
        Err(ManifestError::InvalidCatalog { at: 0 })
    );
    let mut empty_catalog = bytes;
    empty_catalog[first + 104] = 1;
    assert_eq!(
        decode_manifest_with_reservations(&empty_catalog),
        Err(ManifestError::InvalidCatalog { at: 0 })
    );
}

#[test]
fn root_publication_preserves_reservations_across_a_store_reopen() {
    use fgdb_strata::store::PublishReceipts;

    let dir = scratch_dir("reservation-reopen");
    let reservation = IdentityReservation {
        vertex: 89,
        edge: 233,
    };
    let (manifest, record) = under_lab(71, {
        let dir = dir.clone();
        move |cx| async move {
            let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE).await.unwrap();
            let root_id = publish_partition(&cx, &store, 0, 3).await;
            let root = store.get_root(&cx, root_id).await.unwrap();
            let mut receipts = PublishReceipts::new();
            let verified = store.verify_root(&cx, &root, &mut receipts).await.unwrap();
            let record = ManifestRecord {
                graph: root.graph,
                branch: root.branch,
                partition: root.partition,
                root: verified.id(),
                published_chain_hash: fgdb_crypto::Digest([0xd7; 32]),
                schema: None,
            };
            let (manifest, encoded_len) = store
                .publish_root_and_manifest_with_reservations(
                    &cx,
                    verified,
                    &[record],
                    Some(reservation),
                    &mut receipts,
                )
                .await
                .unwrap();
            assert_eq!(encoded_len, 26 + 145);
            assert_eq!(
                store
                    .put_manifest_with_reservations(&cx, &[record], Some(reservation))
                    .await
                    .unwrap(),
                manifest
            );
            assert_ne!(store.put_manifest(&cx, &[record]).await.unwrap(), manifest);
            (manifest, record)
        }
    });
    under_lab(72, move |cx| async move {
        let store = BlockStore::open(&cx, &dir, K_OID, NAMESPACE).await.unwrap();
        let decoded = store
            .get_manifest_with_reservations(&cx, manifest)
            .await
            .unwrap();
        assert_eq!(decoded.identity_reservation, Some(reservation));
        assert_eq!(decoded.records, vec![record]);
        let resolved = store.resolve_manifest(&cx, manifest).await.unwrap();
        assert_eq!(resolved[0].0, record);
        assert_eq!(resolved[0].1.published_at, CommitSeq(2));
        assert!(!resolved[0].1.blocks.is_empty());
    });
}
