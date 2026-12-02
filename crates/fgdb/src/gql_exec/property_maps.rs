//! Complete, bounded property maps for admitted snapshot and overlay rows.
//! Visibility is applied before catalog access, payload inspection or charging.

use super::source::SourceEvent;
use crate::{ReadError, VertexRow};
use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId};
use fgdb_gql::algebra::{GRAPH_VALUE_PAYLOAD_UNIT_BYTES, GraphValue};
use fgdb_gql::{GraphElementMetadata, ReverseSymbolCatalog};
use fgdb_types::{CanonicalPropertyValue, CanonicalScalar, EId, VId};
use std::collections::BTreeMap;

#[derive(Default)]
pub(crate) struct PropertyMaps {
    pub(crate) vertices: BTreeMap<VId, GraphValue>,
    pub(crate) edges: BTreeMap<EId, GraphValue>,
}

/// A borrowed, visible record at the executing statement's pinned cut. The
/// host admits the element and both edge endpoints before constructing this
/// view; field masking still precedes every catalog lookup and allocation.
pub(crate) enum MetadataRecord<'a> {
    Vertex(&'a VertexRow),
    Edge {
        relation: RelationId,
        source: VId,
        destination: VId,
        properties: &'a [(PropertyKeyId, CanonicalPropertyValue)],
    },
}

/// Materialize metadata through the caller's cumulative control. Reusing the
/// ordinary property-map collector keeps nested values, missing catalog names,
/// cancellation and pre-copy reservations identical to bound element reads.
pub(crate) fn metadata<E>(
    record: MetadataRecord<'_>,
    kind: GraphElementMetadata,
    catalog: &ReverseSymbolCatalog,
    visible_label: impl FnMut(LabelId) -> bool,
    visible_property: impl FnMut(PropertyKeyId) -> bool,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
    failure: &impl Fn(ReadError) -> E,
) -> Result<GraphValue, E> {
    match (kind, record) {
        (GraphElementMetadata::Properties, record) => {
            let properties = match record {
                MetadataRecord::Vertex(row) => row.props.as_slice(),
                MetadataRecord::Edge { properties, .. } => properties,
            };
            collect(
                properties.iter().map(|(key, value)| (*key, value)),
                Some(catalog),
                visible_property,
                control,
                failure,
            )
        }
        (GraphElementMetadata::Keys, record) => {
            let properties = match record {
                MetadataRecord::Vertex(row) => row.props.as_slice(),
                MetadataRecord::Edge { properties, .. } => properties,
            };
            collect_keys(
                properties.iter().map(|(key, value)| (*key, value)),
                catalog,
                visible_property,
                control,
                failure,
            )
        }
        (GraphElementMetadata::Labels, MetadataRecord::Vertex(row)) => collect_labels(
            row.labels.iter().copied(),
            catalog,
            visible_label,
            control,
            failure,
        ),
        (GraphElementMetadata::Type, MetadataRecord::Edge { relation, .. }) => {
            relation_type(relation, catalog, control, failure)
        }
        (GraphElementMetadata::StartNode, MetadataRecord::Edge { source, .. }) => {
            endpoint(source, control)
        }
        (GraphElementMetadata::EndNode, MetadataRecord::Edge { destination, .. }) => {
            endpoint(destination, control)
        }
        // The value evaluator rejects these domains before calling its host.
        // Retain a typed failure if a host invokes this helper independently.
        _ => Err(failure(ReadError::InvalidPropertyMap)),
    }
}

/// Endpoints have already passed the host's element and both-endpoint masks.
/// Returning one identity observes neither fields nor the ambient catalog.
pub(crate) fn endpoint<E>(
    vertex: VId,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
) -> Result<GraphValue, E> {
    control(SourceEvent::Work)?;
    control(SourceEvent::ScratchEntry)?;
    Ok(GraphValue::Vertex(vertex))
}

/// The same bounded key collector also accepts a borrowed canonical overlay.
/// Only the top-level NULL tag affects membership, as in `collect`; nested
/// payloads are neither traversed nor copied. Mask keys before either check.
pub(crate) fn collect_keys<'a, E>(
    properties: impl IntoIterator<Item = (PropertyKeyId, &'a CanonicalPropertyValue)>,
    catalog: &ReverseSymbolCatalog,
    mut visible: impl FnMut(PropertyKeyId) -> bool,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
    failure: &impl Fn(ReadError) -> E,
) -> Result<GraphValue, E> {
    collect_present_keys(
        core::iter::once(properties)
            .flatten()
            .filter_map(|(key, value)| {
                (visible(key) && !crate::is_null_property(value)).then_some(key)
            }),
        catalog,
        control,
        failure,
    )
}

/// Name actual stored keys whose visibility and non-NULL membership have
/// already been established. Cold readers can supply this projection without
/// allocating or resolving the property values. Keep the same name ordering,
/// duplicate detection and cumulative reservations as ordinary keys().
pub(crate) fn collect_present_keys<E>(
    keys: impl IntoIterator<Item = PropertyKeyId>,
    catalog: &ReverseSymbolCatalog,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
    failure: &impl Fn(ReadError) -> E,
) -> Result<GraphValue, E> {
    control(SourceEvent::Work)?;
    control(SourceEvent::ScratchEntry)?;
    let mut names = BTreeMap::new();
    for key in keys {
        control(SourceEvent::Work)?;
        if names.len() >= GraphValue::MAX_LIST_NODES - 1 {
            return Err(failure(ReadError::InvalidPropertyMap));
        }
        let name = catalog
            .properties
            .get(&key)
            .ok_or_else(|| failure(ReadError::UnmappedProperty(key)))?;
        control(SourceEvent::ScratchEntry)?;
        if names.insert(name.as_str(), key).is_some() {
            return Err(failure(ReadError::InvalidPropertyMap));
        }
    }
    let mut values = Vec::new();
    for (name, key) in names {
        control(SourceEvent::Work)?;
        control(SourceEvent::ScratchEntry)?;
        payload(name.len(), control)?;
        values.push(GraphValue::Scalar(
            CanonicalScalar::ucs_basic_text(name)
                .map_err(|_| failure(ReadError::UnmappedProperty(key)))?,
        ));
    }
    Some(GraphValue::List(values.into_boxed_slice()))
        .filter(GraphValue::validate_bounds)
        .ok_or_else(|| failure(ReadError::InvalidPropertyMap))
}

/// Input is canonical sorted, unique label identities, including staged edits.
/// Mask before naming or retaining a label, just as for committed records.
pub(crate) fn collect_labels<E>(
    labels: impl IntoIterator<Item = LabelId>,
    catalog: &ReverseSymbolCatalog,
    mut visible: impl FnMut(LabelId) -> bool,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
    failure: &impl Fn(ReadError) -> E,
) -> Result<GraphValue, E> {
    control(SourceEvent::Work)?;
    control(SourceEvent::ScratchEntry)?;
    let mut names = Vec::new();
    for label in labels {
        if !visible(label) {
            continue;
        }
        control(SourceEvent::Work)?;
        if names.len() >= GraphValue::MAX_LIST_NODES - 1 {
            return Err(failure(ReadError::InvalidPropertyMap));
        }
        let name = catalog
            .labels
            .get(&label)
            .ok_or_else(|| failure(ReadError::UnmappedLabel(label)))?;
        control(SourceEvent::ScratchEntry)?;
        payload(name.len(), control)?;
        names.push(GraphValue::Scalar(
            CanonicalScalar::ucs_basic_text(name)
                .map_err(|_| failure(ReadError::UnmappedLabel(label)))?,
        ));
    }
    Some(GraphValue::List(names.into_boxed_slice()))
        .filter(GraphValue::validate_bounds)
        .ok_or_else(|| failure(ReadError::InvalidPropertyMap))
}

pub(crate) fn relation_type<E>(
    relation: RelationId,
    catalog: &ReverseSymbolCatalog,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
    failure: &impl Fn(ReadError) -> E,
) -> Result<GraphValue, E> {
    control(SourceEvent::Work)?;
    let name = catalog
        .relations
        .get(&relation)
        .ok_or_else(|| failure(ReadError::UnmappedRelation(relation)))?;
    control(SourceEvent::ScratchEntry)?;
    payload(name.len(), control)?;
    CanonicalScalar::ucs_basic_text(name)
        .map(GraphValue::Scalar)
        .map_err(|_| failure(ReadError::UnmappedRelation(relation)))
}

/// Enumerate effective source properties, never the catalog's known-key set.
/// Each retained cell and variable payload is reserved before copying. The
/// map constructor owns canonical key ordering and refuses duplicate names.
/// A NULL an earlier binary stored is an absent property (fgdb-e26tv): it is
/// skipped before any charge, exactly as if it had been removed.
pub(crate) fn collect<'a, E>(
    properties: impl IntoIterator<Item = (PropertyKeyId, &'a CanonicalPropertyValue)>,
    catalog: Option<&ReverseSymbolCatalog>,
    mut visible: impl FnMut(PropertyKeyId) -> bool,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
    failure: &impl Fn(ReadError) -> E,
) -> Result<GraphValue, E> {
    control(SourceEvent::Work)?;
    control(SourceEvent::ScratchEntry)?;
    let mut entries = Vec::new();
    for (key, value) in properties {
        // Hidden keys may be unmapped and have arbitrarily large payloads.
        // Neither fact may affect this execution's errors or resource charges.
        if !visible(key) || crate::is_null_property(value) {
            continue;
        }
        control(SourceEvent::Work)?;
        // The map itself is one value node; every property contributes one
        // scalar child. Check before retaining or copying the excess field.
        if entries.len() >= GraphValue::MAX_LIST_NODES - 1 {
            return Err(failure(ReadError::InvalidPropertyMap));
        }
        let name = catalog
            .and_then(|catalog| catalog.properties.get(&key))
            .ok_or_else(|| failure(ReadError::UnmappedProperty(key)))?;
        // Temporary entry, final key slot and final scalar slot. These are
        // logical scratch units, not an allocator-byte memory guarantee.
        for _ in 0..3 {
            control(SourceEvent::ScratchEntry)?;
        }
        payload(name.len(), control)?;
        stored_payload(value, control)?;
        // A stored List or Map is the query value it holds (fgdb-k3nub).
        let value = GraphValue::from_property_value(value)
            .ok_or_else(|| failure(ReadError::InvalidPropertyMap))?;
        entries.push((name.as_str().into(), value));
    }
    // Lists and Maps add nested nodes: the whole map must fit the bounds.
    GraphValue::map(entries)
        .filter(GraphValue::validate_bounds)
        .ok_or_else(|| failure(ReadError::InvalidPropertyMap))
}

/// Reserve a stored value's payload before copying it: a scalar's variable
/// bytes, and for a List or Map one scratch entry per element, each key's
/// bytes, and every nested scalar (fgdb-k3nub).
fn stored_payload<E>(
    value: &CanonicalPropertyValue,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
) -> Result<(), E> {
    match value {
        CanonicalPropertyValue::Scalar(scalar) => scalar_payload(scalar, control),
        CanonicalPropertyValue::List(list) => list.values().iter().try_for_each(|value| {
            control(SourceEvent::ScratchEntry)?;
            stored_payload(value, &mut *control)
        }),
        CanonicalPropertyValue::Map(map) => map.entries().iter().try_for_each(|entry| {
            control(SourceEvent::ScratchEntry)?;
            payload(entry.key().as_str().len(), control)?;
            stored_payload(entry.value(), &mut *control)
        }),
    }
}

fn scalar_payload<E>(
    value: &CanonicalScalar,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
) -> Result<(), E> {
    let sizes = match value {
        CanonicalScalar::Text(value) => [
            value.len(),
            value.canonical_sort_key().map_or(0, <[u8]>::len),
        ],
        CanonicalScalar::Bytes(value) => [value.as_slice().len(), 0],
        CanonicalScalar::Timestamp(value) => {
            [value.zone().map_or(0, |zone| zone.identifier().len()), 0]
        }
        CanonicalScalar::Null
        | CanonicalScalar::Bool(_)
        | CanonicalScalar::Int(_)
        | CanonicalScalar::Decimal(_)
        | CanonicalScalar::Float(_)
        | CanonicalScalar::Date(_)
        | CanonicalScalar::LocalTime(_)
        | CanonicalScalar::Time(_)
        | CanonicalScalar::LocalDateTime(_)
        | CanonicalScalar::Duration(_) => [0, 0],
    };
    for bytes in sizes {
        payload(bytes, control)?;
    }
    Ok(())
}

fn payload<E>(
    bytes: usize,
    control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
) -> Result<(), E> {
    for _ in 0..bytes.div_ceil(GRAPH_VALUE_PAYLOAD_UNIT_BYTES) {
        // Source scratch also consumes work through the shared AdmissionUsage.
        control(SourceEvent::ScratchEntry)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_collector_admits_before_entering_the_property_iterator() {
        struct Rows<'a> {
            value: &'a CanonicalPropertyValue,
            entered: &'a std::cell::Cell<bool>,
        }
        impl<'a> IntoIterator for Rows<'a> {
            type Item = (PropertyKeyId, &'a CanonicalPropertyValue);
            type IntoIter = core::iter::Once<Self::Item>;

            fn into_iter(self) -> Self::IntoIter {
                self.entered.set(true);
                core::iter::once((PropertyKeyId(1), self.value))
            }
        }
        let value = CanonicalScalar::Int(1).into();
        let catalog = ReverseSymbolCatalog::new();
        for stop in [1, 2] {
            let entered = std::cell::Cell::new(false);
            let mut seen = 0;
            let result = collect_keys(
                Rows {
                    value: &value,
                    entered: &entered,
                },
                &catalog,
                |_| true,
                &mut |_| {
                    seen += 1;
                    if seen == stop { Err("stop") } else { Ok(()) }
                },
                &|_| "invalid",
            );
            assert!(matches!(result, Err("stop")));
            assert_eq!(seen, stop);
            assert!(!entered.get());
        }
    }

    #[test]
    fn metadata_masks_unknown_fields_before_errors_and_every_allocation() {
        let visible = VertexRow {
            vid: VId(u128::MAX),
            birth_ordinal: 0,
            created_at: fgdb_types::CommitSeq(1),
            retired_at: None,
            labels: vec![LabelId(1), LabelId(2)],
            props: vec![(PropertyKeyId(1), CanonicalScalar::Int(7).into())],
        };
        let mut hidden = visible.clone();
        hidden.labels.push(LabelId(99));
        hidden.props.push((
            PropertyKeyId(99),
            CanonicalScalar::ucs_basic_text(&"secret".repeat(2048))
                .unwrap()
                .into(),
        ));
        let mut catalog = ReverseSymbolCatalog::new();
        catalog.insert_label(LabelId(1), "zeta");
        catalog.insert_label(LabelId(2), "alpha");
        catalog.insert_property(PropertyKeyId(1), "value");
        catalog.insert_relation(RelationId(1), "LINK");
        let run = |row: &VertexRow, kind| {
            let mut events = Vec::new();
            let value = metadata(
                MetadataRecord::Vertex(row),
                kind,
                &catalog,
                |id| id != LabelId(99),
                |id| id != PropertyKeyId(99),
                &mut |event| {
                    events.push(event);
                    Ok::<_, ReadError>(())
                },
                &core::convert::identity,
            )
            .unwrap();
            (value, events)
        };
        for kind in [
            GraphElementMetadata::Labels,
            GraphElementMetadata::Properties,
            GraphElementMetadata::Keys,
        ] {
            assert_eq!(run(&hidden, kind), run(&visible, kind));
        }
        let mut large = visible.clone();
        large.props[0].1 = GraphValue::map(vec![(
            "nested".into(),
            GraphValue::List(
                vec![GraphValue::Scalar(
                    CanonicalScalar::ucs_basic_text(&"payload".repeat(8192)).unwrap(),
                )]
                .into_boxed_slice(),
            ),
        )])
        .unwrap()
        .to_property_value()
        .unwrap();
        assert_eq!(
            run(&large, GraphElementMetadata::Keys),
            run(&visible, GraphElementMetadata::Keys),
            "keys must not inspect or copy a visible property's nested payload"
        );
        let expected_labels = GraphValue::List(
            vec![
                GraphValue::Scalar(CanonicalScalar::ucs_basic_text("zeta").unwrap()),
                GraphValue::Scalar(CanonicalScalar::ucs_basic_text("alpha").unwrap()),
            ]
            .into_boxed_slice(),
        );
        assert_eq!(
            run(&visible, GraphElementMetadata::Labels).0,
            expected_labels
        );
        assert!(matches!(
            metadata(
                MetadataRecord::Vertex(&hidden),
                GraphElementMetadata::Labels,
                &catalog,
                |_| true,
                |_| true,
                &mut |_| Ok::<_, ReadError>(()),
                &core::convert::identity,
            ),
            Err(ReadError::UnmappedLabel(LabelId(99)))
        ));

        for kind in [
            GraphElementMetadata::Labels,
            GraphElementMetadata::Type,
            GraphElementMetadata::Properties,
            GraphElementMetadata::Keys,
            GraphElementMetadata::StartNode,
            GraphElementMetadata::EndNode,
        ] {
            let execute = |stop| {
                let mut calls = 0;
                let record = if matches!(
                    kind,
                    GraphElementMetadata::Type
                        | GraphElementMetadata::StartNode
                        | GraphElementMetadata::EndNode
                ) {
                    MetadataRecord::Edge {
                        relation: RelationId(1),
                        source: VId(1),
                        destination: VId(2),
                        properties: &visible.props,
                    }
                } else {
                    MetadataRecord::Vertex(&visible)
                };
                let result = metadata(
                    record,
                    kind,
                    &catalog,
                    |_| true,
                    |_| true,
                    &mut |_| {
                        calls += 1;
                        if calls == stop { Err(calls) } else { Ok(()) }
                    },
                    &|_| usize::MAX,
                );
                (result, calls)
            };
            let (complete, calls) = execute(usize::MAX);
            assert!(complete.is_ok());
            assert!(calls > 0);
            for stop in 1..=calls {
                let (result, observed) = execute(stop);
                assert_eq!(result, Err(stop), "{kind:?} stop={stop}");
                assert_eq!(observed, stop);
            }
        }
    }

    #[test]
    fn masked_unknown_properties_match_physical_removal_in_values_and_charges() {
        let visible: [(PropertyKeyId, CanonicalPropertyValue); 2] = [
            (PropertyKeyId(1), CanonicalScalar::Int(7).into()),
            (PropertyKeyId(2), CanonicalScalar::Bool(false).into()),
        ];
        let mut with_hidden = visible.to_vec();
        with_hidden.push((
            PropertyKeyId(99),
            CanonicalScalar::ucs_basic_text(&"hidden".repeat(1024))
                .unwrap()
                .into(),
        ));
        let mut catalog = ReverseSymbolCatalog::new();
        catalog.insert_property(PropertyKeyId(1), "zeta");
        catalog.insert_property(PropertyKeyId(2), "alpha");
        let run = |properties: &[(PropertyKeyId, CanonicalPropertyValue)]| {
            let mut events = Vec::new();
            let value = collect(
                properties.iter().map(|(key, value)| (*key, value)),
                Some(&catalog),
                |key| key != PropertyKeyId(99),
                &mut |event| {
                    events.push(event);
                    Ok::<_, ReadError>(())
                },
                &core::convert::identity,
            )
            .unwrap();
            (value, events)
        };
        let (value, events) = run(&visible);
        assert_eq!(run(&with_hidden), (value.clone(), events));
        assert_eq!(
            value,
            GraphValue::map(vec![
                (
                    "alpha".into(),
                    GraphValue::Scalar(CanonicalScalar::Bool(false))
                ),
                ("zeta".into(), GraphValue::Scalar(CanonicalScalar::Int(7))),
            ])
            .unwrap()
        );
        assert!(matches!(
            collect(
                with_hidden.iter().map(|(key, value)| (*key, value)),
                Some(&catalog),
                |_| true,
                &mut |_| Ok::<_, ReadError>(()),
                &core::convert::identity,
            ),
            Err(ReadError::UnmappedProperty(PropertyKeyId(99)))
        ));
    }

    /// A NULL stored before fgdb-e26tv is an absent property: the map, its
    /// keys and every charge equal those of the same row without that field,
    /// and its name need not even be in the catalog.
    #[test]
    fn stored_null_reads_as_physical_removal_in_values_and_charges() {
        fn read_metadata<E>(
            properties: &[(PropertyKeyId, CanonicalPropertyValue)],
            kind: GraphElementMetadata,
            edge: bool,
            catalog: &ReverseSymbolCatalog,
            control: &mut impl FnMut(SourceEvent) -> Result<(), E>,
            failure: &impl Fn(ReadError) -> E,
        ) -> Result<GraphValue, E> {
            let row = VertexRow {
                vid: VId(1),
                birth_ordinal: 0,
                created_at: fgdb_types::CommitSeq(1),
                retired_at: None,
                labels: vec![],
                props: properties.to_vec(),
            };
            let record = if edge {
                MetadataRecord::Edge {
                    relation: RelationId(1),
                    source: VId(1),
                    destination: VId(2),
                    properties: &row.props,
                }
            } else {
                MetadataRecord::Vertex(&row)
            };
            metadata(record, kind, catalog, |_| true, |_| true, control, failure)
        }

        let present: [(PropertyKeyId, CanonicalPropertyValue); 1] =
            [(PropertyKeyId(1), CanonicalScalar::Int(7).into())];
        let mut legacy = present.to_vec();
        legacy.push((PropertyKeyId(2), CanonicalScalar::Null.into()));
        legacy.push((PropertyKeyId(3), CanonicalScalar::Null.into()));
        let mut catalog = ReverseSymbolCatalog::new();
        catalog.insert_property(PropertyKeyId(1), "zeta");
        catalog.insert_property(PropertyKeyId(2), "alpha");
        let run = |properties: &[(PropertyKeyId, CanonicalPropertyValue)]| {
            let mut events = Vec::new();
            let value = collect(
                properties.iter().map(|(key, value)| (*key, value)),
                Some(&catalog),
                |_| true,
                &mut |event| {
                    events.push(event);
                    Ok::<_, ReadError>(())
                },
                &core::convert::identity,
            )
            .unwrap();
            (value, events)
        };
        let (value, events) = run(&legacy);
        assert_eq!((value.clone(), events), run(&present));
        assert_eq!(
            value,
            GraphValue::map(vec![(
                "zeta".into(),
                GraphValue::Scalar(CanonicalScalar::Int(7))
            )])
            .unwrap()
        );
        for edge in [false, true] {
            for kind in [GraphElementMetadata::Properties, GraphElementMetadata::Keys] {
                let expected = if kind == GraphElementMetadata::Properties {
                    value.clone()
                } else {
                    GraphValue::List(
                        vec![GraphValue::Scalar(
                            CanonicalScalar::ucs_basic_text("zeta").unwrap(),
                        )]
                        .into_boxed_slice(),
                    )
                };
                let mut legacy_events = Vec::new();
                let actual = read_metadata(
                    &legacy,
                    kind,
                    edge,
                    &catalog,
                    &mut |event| {
                        legacy_events.push(event);
                        Ok::<_, ReadError>(())
                    },
                    &core::convert::identity,
                )
                .unwrap();
                assert_eq!(actual, expected, "{kind:?}, edge={edge}");
                let mut present_events = Vec::new();
                assert_eq!(
                    read_metadata(
                        &present,
                        kind,
                        edge,
                        &catalog,
                        &mut |event| {
                            present_events.push(event);
                            Ok::<_, ReadError>(())
                        },
                        &core::convert::identity,
                    )
                    .unwrap(),
                    expected,
                );
                assert_eq!(legacy_events, present_events);
                for stop in 1..=legacy_events.len() {
                    let mut calls = 0;
                    let result = read_metadata(
                        &legacy,
                        kind,
                        edge,
                        &catalog,
                        &mut |_| {
                            calls += 1;
                            if calls == stop { Err(calls) } else { Ok(()) }
                        },
                        &|_| usize::MAX,
                    );
                    assert_eq!(result, Err(stop));
                    assert_eq!(calls, stop);
                }
            }
            let mut unknown = legacy.clone();
            unknown[2].1 = CanonicalScalar::Int(9).into();
            assert!(matches!(
                read_metadata(
                    &unknown,
                    GraphElementMetadata::Keys,
                    edge,
                    &catalog,
                    &mut |_| Ok::<_, ReadError>(()),
                    &core::convert::identity,
                ),
                Err(ReadError::UnmappedProperty(PropertyKeyId(3)))
            ));
        }
    }

    #[test]
    fn legacy_null_keys_match_bound_values_after_native_commit_and_reopen() {
        use crate::{
            Database, DatabaseKeys, MemVfs, PendingRow, QueryResult, QueryValue, WriteBatch,
        };
        use asupersync::lab::run_async_under_lab;
        use fgdb_gql::{
            GqlParameters, GqlQueryPolicy, GraphSymbol, GraphSymbolKind, GraphSymbolResolver,
        };
        use fgdb_types::{CommitSeq, DatabaseSecurityNamespaceId, PurposeContexts};

        struct Symbols;
        impl GraphSymbolResolver for Symbols {
            fn resolve_symbol(&mut self, kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
                match (kind, name) {
                    (GraphSymbolKind::Label, "Thing") => Some(GraphSymbol::Label(LabelId(1))),
                    (GraphSymbolKind::Label, "Other") => Some(GraphSymbol::Label(LabelId(2))),
                    (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(RelationId(1))),
                    (GraphSymbolKind::Property, "known") => {
                        Some(GraphSymbol::Property(PropertyKeyId(1)))
                    }
                    (GraphSymbolKind::Property, "dead") => {
                        Some(GraphSymbol::Property(PropertyKeyId(2)))
                    }
                    _ => None,
                }
            }

            fn reverse_catalog(&self) -> Option<ReverseSymbolCatalog> {
                let mut catalog = ReverseSymbolCatalog::new();
                catalog.insert_label(LabelId(1), "Thing");
                catalog.insert_label(LabelId(2), "Other");
                catalog.insert_relation(RelationId(1), "R");
                catalog.insert_property(PropertyKeyId(1), "known");
                catalog.insert_property(PropertyKeyId(2), "dead");
                Some(catalog)
            }
        }

        fn cells(result: QueryResult) -> Vec<Vec<GraphValue>> {
            let QueryResult::Rows { rows, .. } = result else {
                panic!("expected metadata rows");
            };
            rows.into_iter()
                .map(|row| {
                    row.into_iter()
                        .map(|value| match value {
                            QueryValue::Value(value) => value,
                            value => panic!("unexpected metadata cell {value:?}"),
                        })
                        .collect()
                })
                .collect()
        }

        let ((), report) = run_async_under_lab(0x6c65_6b79, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let (commit, cx) = (contexts.commit(), contexts.query());
            let keys = || {
                DatabaseKeys::new(
                    [0x61; 32],
                    DatabaseSecurityNamespaceId([0x62; 32]),
                    [0x63; 32],
                )
            };
            let policy = || GqlQueryPolicy::new(100_000, 100_000, 1_000_000, 1_000_000);
            for unmapped_null in [false, true] {
                let vfs = MemVfs::new().unwrap();
                let path = vfs.database_dir();
                let mut db = Database::create_with_vfs(&commit, vfs.clone(), &path, keys())
                    .await
                    .unwrap();
                let mut batch = WriteBatch::new(RelationId(1));
                batch.create_vertex(
                    VId(1),
                    vec![LabelId(1)],
                    vec![(PropertyKeyId(1), CanonicalScalar::Int(7))],
                );
                batch.create_vertex(VId(2), vec![LabelId(2)], vec![]);
                batch.add_edge(
                    EId(1),
                    VId(1),
                    VId(2),
                    vec![(PropertyKeyId(1), CanonicalScalar::Int(11))],
                );
                // Older builders retained these legal stored values. Seed
                // that historical input before the ordinary native validator,
                // commit, encoding and reopen; production builders stay intact.
                for row in &mut batch.rows {
                    let properties = match row {
                        PendingRow::Vertex { vid, props, .. } if *vid == VId(1) => props,
                        PendingRow::Edge { props, .. } => props,
                        _ => continue,
                    };
                    properties.push((PropertyKeyId(2), CanonicalScalar::Null.into()));
                    if unmapped_null {
                        properties.push((PropertyKeyId(3), CanonicalScalar::Null.into()));
                    }
                }
                db.write(&commit, batch).await.unwrap();
                drop(db);
                let mut db = Database::open_with_vfs(&commit, vfs, &path, keys())
                    .await
                    .unwrap();
                let vertex = crate::gql_exec::source::find_vertex(
                    &db.snapshot,
                    VId(1),
                    CommitSeq(1),
                    &mut |_| Ok::<_, ()>(()),
                )
                .unwrap()
                .unwrap();
                let has_null = |properties: &[(PropertyKeyId, CanonicalPropertyValue)]| {
                    properties.iter().any(|(key, value)| {
                        *key == PropertyKeyId(2)
                            && matches!(
                                value,
                                CanonicalPropertyValue::Scalar(CanonicalScalar::Null)
                            )
                    })
                };
                assert!(
                    has_null(&vertex.props),
                    "legacy vertex fixture must survive reopen"
                );
                let (block, row) = db
                    .snapshot
                    .adjacency_index()
                    .statement_at_controlled(&db.snapshot.blocks, EId(1), CommitSeq(1), &mut |_| {
                        Ok::<_, ()>(())
                    })
                    .unwrap()
                    .unwrap();
                assert!(
                    has_null(crate::gql_exec::source::edge_properties_at(
                        &db.snapshot.block_props,
                        block,
                        row,
                    )),
                    "legacy edge fixture must survive reopen"
                );

                let names = GraphValue::List(
                    vec![GraphValue::Scalar(
                        CanonicalScalar::ucs_basic_text("known").unwrap(),
                    )]
                    .into_boxed_slice(),
                );
                let expected = |value| {
                    vec![
                        GraphValue::map(vec![(
                            "known".into(),
                            GraphValue::Scalar(CanonicalScalar::Int(value)),
                        )])
                        .unwrap(),
                        names.clone(),
                    ]
                };
                let parameters = GqlParameters::new();
                for (statement, value) in [
                    (
                        "MATCH (n:Thing) RETURN properties(n) AS props, keys(n) AS keys",
                        7,
                    ),
                    (
                        "MATCH ()-[r:R]->() RETURN properties(r) AS props, keys(r) AS keys",
                        11,
                    ),
                ] {
                    assert_eq!(
                        cells(
                            db.query(&cx, statement, &parameters, Symbols, policy())
                                .unwrap()
                        ),
                        vec![expected(value)],
                        "{statement}",
                    );
                }
                let parameters = GqlParameters::new()
                    .with_list(
                        "refs",
                        vec![GraphValue::Vertex(VId(1)), GraphValue::Edge(EId(1))],
                    )
                    .unwrap();
                let actual = cells(
                    db.query(
                        &cx,
                        "UNWIND $refs AS x RETURN properties(x) AS props, keys(x) AS keys",
                        &parameters,
                        Symbols,
                        policy(),
                    )
                    .unwrap(),
                );
                assert_eq!(actual.len(), 2);
                assert!(actual.contains(&expected(7)));
                assert!(actual.contains(&expected(11)));
                // Change both legacy-bearing elements: literal updated values
                // prove these reads use the governed overlay, whose borrowed
                // base still contains each stored NULL key.
                let prepared = crate::PreparedNativeRead::prepare(
                    "UNWIND $refs AS x RETURN properties(x) AS props, keys(x) AS keys",
                    &parameters,
                    Symbols,
                )
                .unwrap();
                let txcx = contexts.txn();
                let mut transaction = db.begin(&txcx).unwrap();
                let mut staged = WriteBatch::new(RelationId(1));
                staged.set_vertex_property(
                    VId(1),
                    PropertyKeyId(1),
                    Some(CanonicalScalar::Int(13)),
                );
                staged.set_edge_property(EId(1), PropertyKeyId(1), Some(CanonicalScalar::Int(17)));
                transaction.write(&mut db, staged).unwrap();
                let staged_rows = cells(
                    prepared
                        .execute_in_transaction(&transaction, &db, &cx, &parameters, policy())
                        .unwrap(),
                );
                assert_eq!(staged_rows.len(), 2);
                assert!(staged_rows.contains(&expected(13)));
                assert!(staged_rows.contains(&expected(17)));
                transaction.abort();
                assert_eq!(txcx.outstanding_obligations(), 0);
                assert_eq!(
                    cells(
                        db.query(
                            &cx,
                            "RETURN keys({dead: NULL, known: 7}) AS keys",
                            &GqlParameters::new(),
                            Symbols,
                            policy(),
                        )
                        .unwrap()
                    ),
                    vec![vec![GraphValue::List(
                        vec![
                            GraphValue::Scalar(CanonicalScalar::ucs_basic_text("dead").unwrap()),
                            GraphValue::Scalar(CanonicalScalar::ucs_basic_text("known").unwrap()),
                        ]
                        .into_boxed_slice(),
                    )]],
                    "NULL is absent only at an element property, not a literal map entry",
                );
            }
        });
        assert!(report.lab_test_passed(), "{report:?}");
    }

    #[test]
    fn empty_maps_need_no_catalog_and_ambiguous_names_refuse() {
        let empty = collect(
            [],
            None,
            |_| true,
            &mut |_| Ok::<_, ReadError>(()),
            &core::convert::identity,
        )
        .unwrap();
        assert_eq!(empty, GraphValue::map(Vec::new()).unwrap());
        let value = CanonicalPropertyValue::from(CanonicalScalar::Int(1));
        let mut catalog = ReverseSymbolCatalog::new();
        catalog.insert_property(PropertyKeyId(1), "same");
        catalog.insert_property(PropertyKeyId(2), "same");
        assert!(matches!(
            collect(
                [(PropertyKeyId(1), &value), (PropertyKeyId(2), &value)],
                Some(&catalog),
                |_| true,
                &mut |_| Ok::<_, ReadError>(()),
                &core::convert::identity,
            ),
            Err(ReadError::InvalidPropertyMap)
        ));
    }

    #[test]
    fn every_payload_reservation_refusal_returns_no_map_and_stops_callbacks() {
        let value = CanonicalPropertyValue::from(
            CanonicalScalar::ucs_basic_text(&"payload".repeat(33)).unwrap(),
        );
        let mut catalog = ReverseSymbolCatalog::new();
        catalog.insert_property(PropertyKeyId(1), "name".repeat(33));
        let run = |stop| {
            let mut calls = 0;
            let result = collect(
                [(PropertyKeyId(1), &value)],
                Some(&catalog),
                |_| true,
                &mut |_| {
                    calls += 1;
                    if calls == stop { Err(calls) } else { Ok(()) }
                },
                &|_| usize::MAX,
            );
            (result, calls)
        };
        let (expected, total) = run(usize::MAX);
        assert!(expected.is_ok());
        for stop in 1..=total {
            assert_eq!(run(stop), (Err(stop), stop));
        }
        assert_eq!(run(usize::MAX).0, expected);
    }
}
