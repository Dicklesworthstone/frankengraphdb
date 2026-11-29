//! The G0/W2 logical delta **schema** (Appendix B, ~plan line 2807).
//!
//! Scope discipline: this crate owns the type/value layer, including exact
//! finite-support Z-set arithmetic. Committed circuit scheduling, durable
//! arrangements, view publication and subscriptions remain the Ripple/composition
//! owners'. The differential machinery — deriving templates from
//! `NetEffectNormalForm`, applying batches, indexes, frontier streams — is bead
//! `fgdb-w2-delta-batches`.
//! What lives here is the normative shape:
//!
//! - the nine exact typed delta-row families (create / delete / property /
//!   valid-time / counter / escrow / sketch / schema / constraint),
//! - the **sequence-neutral** [`LogicalDeltaTemplate`], keyed by
//!   graph/branch/relation/schema/`IntentSemanticsOid` and carrying no
//!   commit order anywhere in its type,
//! - the law that **only the committed `MarkerRef` turns the template into
//!   an ordered [`LogicalDeltaBatch`]** — expressed as a type distinction:
//!   the only constructor of a batch consumes a [`CommittedMarker`], and a
//!   bare [`MarkerRef`](fgdb_types::MarkerRef) (an identity, per the
//!   Appendix A reference law) is not accepted.
//!
//! Field notes: identifier widths for labels/property keys/relations are
//! catalog-interned ordinals whose durable pinning belongs to
//! `fgdb-w4-schema-catalog`; valid-time *semantics* (contracts, selectors)
//! belong to `fgdb-w4-valid-time` — the rows here carry the assignments as
//! opaque-but-ordered period bounds. Neither crate exists yet; these types
//! are the subset both will consume, never a substitute for them.

#![forbid(unsafe_code)]

mod canonical;
pub mod catalog;
mod fold;
mod index;
mod schema_selection;
pub mod zset;
mod zweight;

use fgdb_types::{
    BranchId, CanonicalPropertyValue, CanonicalScalar, CommitCx, EId, GraphId, MarkerRef, ObjectId,
    VId,
};

pub use canonical::{
    CanonicalError, DELTA_FORMAT_V1, DELTA_FORMAT_V2, DELTA_FORMAT_V3, canonicalize,
    delta_format_for, is_supported_delta_format,
};
pub use fgdb_bigint::{ArithmeticOperation as ZWeightOperation, LimbLimit};
pub use fold::fold_target_disjoint;
pub use index::{INDEX_FORMAT_V1, IndexError, LocalDeltaBatchIndex};
pub use schema_selection::{
    MAX_SCHEMA_SELECTION_IDS, PropertySelection, PropertySelectionLimit, SchemaSelection,
    SchemaSelectionLimit,
};
pub use zset::{ZSet, ZSetError, ZSetEvent};
pub use zweight::{ZWeight, ZWeightError};

/// Catalog-interned label ordinal (durable pinning: `fgdb-w4-schema-catalog`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct LabelId(pub u64);

/// Catalog-interned property-key ordinal.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct PropertyKeyId(pub u64);

/// Catalog-interned relation (edge-type) ordinal.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct RelationId(pub u64);

/// Schema epoch under which a template's rows were produced.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct SchemaEpoch(pub u64);

/// Registered unique operation key (ACI merge dedupes on these before
/// checked summation — Appendix B "set-union of unique operation keys").
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct OperationKey(pub [u8; 32]);

/// Escrow domain identity (§4.7 custody ledger).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct EscrowDomainId(pub u128);

/// A graph element: vertex or edge.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum ElementId {
    Vertex(VId),
    Edge(EId),
}

/// Valid-time assignment bounds as they appear in delta rows. Microseconds
/// since the profile epoch; `end: None` is an open period. Semantics
/// (contracts, overlap laws, selectors) are `fgdb-w4-valid-time`'s.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct ValidTimePeriod {
    pub start_micros: i64,
    pub end_micros: Option<i64>,
}

/// The nine exact typed delta-row families. Every arm carries explicit
/// before/after images where the normal form requires them; nothing here is
/// conditional and nothing carries commit order (that is the batch's job).
#[derive(Clone, PartialEq, Debug)]
pub enum DeltaRow {
    /// Create-family: a vertex with its permanent identity and birth ordinal.
    CreateVertex {
        vid: VId,
        birth_ordinal: u64,
        labels: Vec<LabelId>,
        /// Stored property values: scalars, Lists and Maps (fgdb-k3nub).
        props: Vec<(PropertyKeyId, CanonicalPropertyValue)>,
        valid_time: Option<ValidTimePeriod>,
    },
    /// Create-family: an edge with endpoints, relation, optional canonical key.
    CreateEdge {
        eid: EId,
        birth_ordinal: u64,
        src: VId,
        relation: RelationId,
        dst: VId,
        canonical_key: Option<CanonicalScalar>,
        props: Vec<(PropertyKeyId, CanonicalPropertyValue)>,
        valid_time: Option<ValidTimePeriod>,
    },
    /// Delete-family: vertex retirement with its complete cascade
    /// before-image (sorted retired incident edges).
    DeleteVertex {
        vid: VId,
        before_version: ObjectId,
        sorted_retired_incident_edges: Vec<EId>,
    },
    /// Delete-family: edge retirement.
    DeleteEdge { eid: EId, before_version: ObjectId },
    /// Property-family: label membership flip with before/after.
    LabelMembership {
        vid: VId,
        label: LabelId,
        before: bool,
        after: bool,
    },
    /// Property-family: property transition with full before/after images
    /// (`None` = absent).
    Property {
        elem: ElementId,
        property: PropertyKeyId,
        before: Option<CanonicalPropertyValue>,
        after: Option<CanonicalPropertyValue>,
    },
    /// Valid-time-family: period transition under a named contract.
    ValidTime {
        elem: ElementId,
        contract_id: ObjectId,
        before: Option<ValidTimePeriod>,
        after: Option<ValidTimePeriod>,
    },
    /// Counter-family: checked adjustment identified by a registered algebra
    /// profile and deduped by operation key. Overflow policy is always
    /// Reject (Appendix B) — there is no saturating arm to encode.
    Counter {
        operation_key: OperationKey,
        elem: ElementId,
        property: PropertyKeyId,
        algebra_profile: ObjectId,
        delta: i128,
        before: i128,
        after: i128,
    },
    /// Escrow-family: custody-ledger adjustment (§4.7).
    Escrow {
        domain_id: EscrowDomainId,
        epoch: u64,
        operation_key: OperationKey,
        subject: ElementId,
        subject_property: Option<PropertyKeyId>,
        delta: i128,
        before_value: i128,
        after_value: i128,
    },
    /// Sketch-family: profile-governed state transition; the before image is
    /// a digest and the after image a content address.
    Sketch {
        operation_key: OperationKey,
        sketch_profile_oid: ObjectId,
        before_state_digest: [u8; 32],
        after_state_oid: ObjectId,
    },
    /// Schema-family: a coordinate schema transition, referenced by its
    /// canonical transition object.
    Schema {
        transition_oid: ObjectId,
        before_epoch: SchemaEpoch,
        after_epoch: SchemaEpoch,
    },
    /// Constraint-family: constraint-state root transition with explicit
    /// before/after roots on both the schema and constraint axes.
    Constraint {
        before_schema_root: ObjectId,
        after_schema_root: ObjectId,
        before_constraint_root: ObjectId,
        after_constraint_root: ObjectId,
    },
}

impl DeltaRow {
    /// Visit every graph element whose version this delta changes. This single
    /// vocabulary is shared by FCW, transaction dependency validation and the
    /// durable version-head fold; all three must observe the same typed rows.
    ///
    /// The vertex-deletion cascade is visited element by element so callers
    /// can enforce cancellation and work budgets without allocating an
    /// intermediate set. Creating an edge touches its EId; endpoint insertion
    /// gaps are separate adjacency witnesses. Schema, constraint and sketch
    /// transitions have no individual element and require their own validators.
    pub fn visit_touched_elements<E>(
        &self,
        visit: &mut impl FnMut(ElementId) -> Result<(), E>,
    ) -> Result<(), E> {
        match self {
            Self::CreateVertex { vid, .. }
            | Self::DeleteVertex {
                vid,
                sorted_retired_incident_edges: _,
                ..
            }
            | Self::LabelMembership { vid, .. } => {
                visit(ElementId::Vertex(*vid))?;
                if let Self::DeleteVertex {
                    sorted_retired_incident_edges,
                    ..
                } = self
                {
                    for eid in sorted_retired_incident_edges {
                        visit(ElementId::Edge(*eid))?;
                    }
                }
            }
            Self::CreateEdge { eid, .. } | Self::DeleteEdge { eid, .. } => {
                visit(ElementId::Edge(*eid))?;
            }
            Self::Property { elem, .. }
            | Self::ValidTime { elem, .. }
            | Self::Counter { elem, .. } => {
                visit(*elem)?;
            }
            Self::Escrow { subject, .. } => {
                visit(*subject)?;
            }
            Self::Sketch { .. } | Self::Schema { .. } | Self::Constraint { .. } => {}
        }
        Ok(())
    }

    /// The named family (bead vocabulary) this row belongs to.
    pub fn family(&self) -> DeltaFamily {
        match self {
            DeltaRow::CreateVertex { .. } | DeltaRow::CreateEdge { .. } => DeltaFamily::Create,
            DeltaRow::DeleteVertex { .. } | DeltaRow::DeleteEdge { .. } => DeltaFamily::Delete,
            DeltaRow::LabelMembership { .. } | DeltaRow::Property { .. } => DeltaFamily::Property,
            DeltaRow::ValidTime { .. } => DeltaFamily::ValidTime,
            DeltaRow::Counter { .. } => DeltaFamily::Counter,
            DeltaRow::Escrow { .. } => DeltaFamily::Escrow,
            DeltaRow::Sketch { .. } => DeltaFamily::Sketch,
            DeltaRow::Schema { .. } => DeltaFamily::Schema,
            DeltaRow::Constraint { .. } => DeltaFamily::Constraint,
        }
    }
}

/// The nine families named by the plan ("Create/delete/property/valid-time/
/// counter/escrow/sketch/schema/constraint deltas are exact typed rows").
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum DeltaFamily {
    Create,
    Delete,
    Property,
    ValidTime,
    Counter,
    Escrow,
    Sketch,
    Schema,
    Constraint,
}

/// One coordinate's slice of a template: the graph/branch/relation it applies
/// to, the schema state it was validated under, and its delta payload.
///
/// This is Appendix A's `coordinate_entries[]` element (plan:1924). It is a
/// separate level rather than being folded into the template root because one
/// commit may touch several graphs or branches **atomically**; a template that
/// can name only one coordinate cannot express such a commit at all, and the
/// only way to encode it would be to split it into commits that are no longer
/// atomic. The shape is therefore load-bearing, not organisational.
///
/// SUBSET NOTE (doctrine 7). The plan spells the payload as
/// `delta_payload_ref: ConditionalCoordinateRef` plus a `delta_payload_digest`
/// that cross-checks it. Neither is spellable today: `LogicalDeltaTemplate`
/// and the payload kinds are `reserved` rather than `active` in the Appendix A
/// catalog, and `fgdb-types` const-asserts the active set, so naming them
/// would not compile. The rows are therefore carried inline — the payload
/// itself rather than a reference to it, which is a subset of the final
/// abstraction and not a substitute for it. When those kinds activate, the
/// rows move behind the ref and the digest becomes a stored field; the
/// canonical bytes defined here are already exactly what that digest is taken
/// over, so no part of the format has to be re-derived.
#[derive(Clone, PartialEq, Debug)]
pub struct CoordinateEntry {
    pub graph: GraphId,
    pub branch: BranchId,
    pub relation: RelationId,
    /// Stands in for the plan's `validated_schema_binding`: the schema epoch
    /// these rows were validated under. The full binding is
    /// `fgdb-w4-schema-catalog`'s to define.
    pub schema_epoch: SchemaEpoch,
    /// `schema_transition: None | Some{transition_ref}`, named by object id
    /// until `SchemaTransition` is an active kind.
    pub schema_transition: Option<ObjectId>,
    /// The payload: canonically ordered, duplicate-free delta rows.
    pub rows: Vec<DeltaRow>,
}

/// Sequence-neutral logical delta template. By construction this type has no
/// commit sequence, no marker, and no ordering field of any kind — it cannot
/// express "when", only "what".
///
/// Its identity is the digest of [`canonical_bytes`](Self::canonical_bytes),
/// which is why there is no constructor that skips canonicalization: a
/// template built from unordered entries would carry an identity nobody could
/// reproduce from the same effects, and the capsule, the marker, and every
/// downstream cross-check compare precisely that digest.
#[derive(Clone, PartialEq, Debug)]
pub struct LogicalDeltaTemplate {
    format: u16,
    intent_semantics_oid: ObjectId,
    source_intent_root_digest: [u8; 32],
    coordinate_entries: Vec<CoordinateEntry>,
}

impl LogicalDeltaTemplate {
    /// Build a template, validating rows while canonicalizing the entries.
    ///
    /// The owned canonicalizer checks each row through the ordinary encoder
    /// and rejects duplicate coordinates and row encodings. The format is
    /// derived from those checked values. No second payload-encoding pass is
    /// needed; decoding still performs the independent full validation.
    /// Merging two entries for one coordinate remains `NetEffectNormalForm`'s
    /// job, and an encoder that quietly did it would be inventing effects.
    pub fn build(
        intent_semantics_oid: ObjectId,
        source_intent_root_digest: [u8; 32],
        mut coordinate_entries: Vec<CoordinateEntry>,
    ) -> Result<Self, CanonicalError> {
        // The entries are this call's own: an error drops them, so no row
        // needs a defensive copy.
        canonical::canonicalize_owned(&mut coordinate_entries)?;
        Ok(LogicalDeltaTemplate {
            format: delta_format_for(&coordinate_entries),
            intent_semantics_oid,
            source_intent_root_digest,
            coordinate_entries,
        })
    }

    /// Retain selected rows of an existing coordinate and add new effects.
    ///
    /// Returns `None` when the coordinate is absent. The receiver and every
    /// coordinate's metadata remain unchanged. New rows use the ordinary
    /// canonical encoder; retained rows are a subsequence of this immutable,
    /// already checked template. Merging preserves their order without
    /// encoding and sorting every accumulated payload again. Duplicate rows
    /// still refuse at their position in the complete canonical result.
    ///
    /// This does not fold overlapping effects: the caller must produce the
    /// net effects before adding them, just as for [`Self::build`].
    pub fn replace_coordinate_rows(
        &self,
        coordinate: (GraphId, BranchId, RelationId),
        retain: impl FnMut(&DeltaRow) -> bool,
        additional: Vec<DeltaRow>,
    ) -> Result<Option<Self>, CanonicalError> {
        let Ok(index) = self
            .coordinate_entries
            .binary_search_by_key(&coordinate, CoordinateEntry::coordinate)
        else {
            return Ok(None);
        };
        let additional = canonical::canonical_row_additions(additional)?;
        let rows = canonical::replace_canonical_rows(
            &self.coordinate_entries[index].rows,
            retain,
            additional,
            index,
        )?;
        // Avoid cloning the target's old payload only to replace it. Other
        // coordinates keep their existing canonical rows and all metadata.
        let mut coordinate_entries: Vec<_> = self
            .coordinate_entries
            .iter()
            .enumerate()
            .map(|(at, entry)| CoordinateEntry {
                graph: entry.graph,
                branch: entry.branch,
                relation: entry.relation,
                schema_epoch: entry.schema_epoch,
                schema_transition: entry.schema_transition,
                rows: if at == index {
                    Vec::new()
                } else {
                    entry.rows.clone()
                },
            })
            .collect();
        coordinate_entries[index].rows = rows;
        Ok(Some(Self {
            format: delta_format_for(&coordinate_entries),
            intent_semantics_oid: self.intent_semantics_oid,
            source_intent_root_digest: self.source_intent_root_digest,
            coordinate_entries,
        }))
    }

    /// Replace rows in several existing coordinates with one composition pass.
    ///
    /// Each map key selects a coordinate whose old rows are filtered by
    /// `retain` before adding its new net effects. Unselected coordinates and
    /// every coordinate's metadata remain unchanged. Returns `None` if any key
    /// is absent, before inspecting additions or calling `retain`.
    ///
    /// All additions are validated in canonical coordinate order before any
    /// duplicate is reported, as in [`Self::build`] on that coordinate order.
    /// Each selected coordinate then uses the same canonical merge as
    /// [`Self::replace_coordinate_rows`]. Retained payloads are copied once,
    /// rather than once per selected coordinate; only additions are sorted.
    /// The caller must already have folded overlapping effects to net rows.
    pub fn replace_coordinate_rows_many(
        &self,
        mut retain: impl FnMut((GraphId, BranchId, RelationId), &DeltaRow) -> bool,
        additional: std::collections::BTreeMap<(GraphId, BranchId, RelationId), Vec<DeltaRow>>,
    ) -> Result<Option<Self>, CanonicalError> {
        if additional.keys().any(|coordinate| {
            self.coordinate_entries
                .binary_search_by_key(coordinate, CoordinateEntry::coordinate)
                .is_err()
        }) {
            return Ok(None);
        }
        // Finish admission even when an earlier coordinate has duplicate
        // additions or duplicates against retained rows. A malformed row in
        // a later coordinate still owns the first error, exactly as in build.
        let mut admitted = additional
            .into_iter()
            .map(|(coordinate, rows)| {
                canonical::canonical_row_additions(rows).map(|rows| (coordinate, rows))
            })
            .collect::<Result<std::collections::BTreeMap<_, _>, _>>()?;
        let coordinate_entries = self
            .coordinate_entries
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                let coordinate = entry.coordinate();
                let rows = match admitted.remove(&coordinate) {
                    Some(rows) => canonical::replace_canonical_rows(
                        &entry.rows,
                        |row| retain(coordinate, row),
                        rows,
                        index,
                    )?,
                    None => entry.rows.clone(),
                };
                Ok(CoordinateEntry {
                    graph: entry.graph,
                    branch: entry.branch,
                    relation: entry.relation,
                    schema_epoch: entry.schema_epoch,
                    schema_transition: entry.schema_transition,
                    rows,
                })
            })
            .collect::<Result<Vec<_>, CanonicalError>>()?;
        Ok(Some(Self {
            format: delta_format_for(&coordinate_entries),
            intent_semantics_oid: self.intent_semantics_oid,
            source_intent_root_digest: self.source_intent_root_digest,
            coordinate_entries,
        }))
    }

    pub fn format(&self) -> u16 {
        self.format
    }

    pub fn intent_semantics_oid(&self) -> ObjectId {
        self.intent_semantics_oid
    }

    pub fn source_intent_root_digest(&self) -> &[u8; 32] {
        &self.source_intent_root_digest
    }

    pub fn coordinate_entries(&self) -> &[CoordinateEntry] {
        &self.coordinate_entries
    }

    /// Every row across every coordinate, in canonical order.
    pub fn rows(&self) -> impl Iterator<Item = &DeltaRow> {
        self.coordinate_entries.iter().flat_map(|e| e.rows.iter())
    }

    /// Total rows across every coordinate.
    pub fn row_count(&self) -> usize {
        self.coordinate_entries.iter().map(|e| e.rows.len()).sum()
    }
}

/// A marker attested as **committed** (both fsyncs of the two-fsync protocol
/// complete). This is a distinct type from the bare identity
/// [`MarkerRef`](fgdb_types::MarkerRef) so the delta layer can demand
/// committedness in signatures. Production construction sites live in the
/// W2 commit pipeline (`fgdb-w2-commit-protocol`), after the marker fsync. The
/// attestation boundary requires a purpose-typed [`CommitCx`], so a bare marker
/// identity outside the commit lane cannot be promoted through this API.
///
/// The tuple field is private and direct construction is rejected:
///
/// ```compile_fail,E0423
/// use fgdb_delta_types::CommittedMarker;
/// use fgdb_types::MarkerRef;
///
/// fn forge(marker: MarkerRef) -> CommittedMarker {
///     CommittedMarker(marker)
/// }
/// ```
///
/// Attestation without the commit-purpose capability is also rejected:
///
/// ```compile_fail,E0061
/// use fgdb_delta_types::CommittedMarker;
/// use fgdb_types::MarkerRef;
///
/// fn forge(marker: MarkerRef) -> CommittedMarker {
///     CommittedMarker::attest(marker)
/// }
/// ```
///
/// A different purpose context cannot stand in for commit authority:
///
/// ```compile_fail,E0308
/// use fgdb_delta_types::CommittedMarker;
/// use fgdb_types::{MarkerRef, QueryCx};
///
/// fn forge(marker: MarkerRef, query_cx: &QueryCx) -> CommittedMarker {
///     CommittedMarker::attest(marker, query_cx)
/// }
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct CommittedMarker(MarkerRef);

impl CommittedMarker {
    /// Attests that `marker` is durably committed. The W2 commit pipeline may
    /// call this only after its marker-fsync boundary; requiring `commit_cx`
    /// makes that authority explicit and excludes query/transaction/maintenance
    /// purpose contexts at compile time. Possession of `CommitCx` is an
    /// authority witness, not an observation of storage state: the W2
    /// transition checker remains responsible for proving that this call is
    /// downstream of the marker fsync.
    pub const fn attest(marker: MarkerRef, _commit_cx: &CommitCx) -> Self {
        CommittedMarker(marker)
    }

    pub const fn marker(&self) -> MarkerRef {
        self.0
    }
}

/// An **ordered** logical delta batch: a template joined to the committed
/// marker that gives it its place in history. The only constructor consumes
/// a [`CommittedMarker`]; there is deliberately no way to build one from a
/// bare `MarkerRef`.
///
/// ```compile_fail,E0308
/// use fgdb_delta_types::{LogicalDeltaBatch, LogicalDeltaTemplate};
/// use fgdb_types::MarkerRef;
///
/// fn order_with_bare_identity(template: LogicalDeltaTemplate, marker: MarkerRef) {
///     let _ = LogicalDeltaBatch::order(&template, [0u8; 32], marker);
/// }
/// ```
///
/// The fields are private, so callers cannot bypass [`LogicalDeltaBatch::order`]
/// even when they already hold both inputs:
///
/// ```compile_fail,E0451
/// use fgdb_delta_types::{CommittedMarker, LogicalDeltaBatch, LogicalDeltaTemplate};
///
/// fn bypass(
///     template: LogicalDeltaTemplate,
///     marker: CommittedMarker,
/// ) -> LogicalDeltaBatch {
///     LogicalDeltaBatch {
///         format: 1,
///         coordinate_entries: template.coordinate_entries().to_vec(),
///         source_template_digest: [0u8; 32],
///         commit_marker_identity: marker.marker(),
///         commit_seq: marker.marker().commit_seq,
///         frontier: marker.marker().commit_seq,
///     }
/// }
/// ```
#[derive(Clone, PartialEq, Debug)]
pub struct LogicalDeltaBatch {
    format: u16,
    /// The payloads, OWNED. A batch that referenced its template would keep the
    /// template alive for as long as the batch is retained, which is the
    /// opposite of the retention direction the plan specifies.
    coordinate_entries: Vec<CoordinateEntry>,
    /// Non-retaining provenance: the digest of the template this was derived
    /// from, not the template.
    source_template_digest: [u8; 32],
    /// Non-retaining provenance: the marker's IDENTITY. Ordering still requires
    /// a [`CommittedMarker`] to construct, so the committedness law is intact —
    /// but the batch stores only the identity, not the capability.
    commit_marker_identity: MarkerRef,
    commit_seq: fgdb_types::CommitSeq,
    frontier: fgdb_types::CommitSeq,
}

impl LogicalDeltaBatch {
    /// The one door: order a sequence-neutral template by its committed
    /// marker.
    pub fn order(
        template: &LogicalDeltaTemplate,
        source_template_digest: [u8; 32],
        marker: CommittedMarker,
    ) -> Self {
        let commit_seq = marker.marker().commit_seq;
        LogicalDeltaBatch {
            format: template.format(),
            coordinate_entries: template.coordinate_entries().to_vec(),
            source_template_digest,
            commit_marker_identity: marker.marker(),
            commit_seq,
            // Local frontier IS this batch's own sequence (plan:1926
            // `frontier: Local{commit_seq}`): a local batch advances the
            // frontier to exactly the commit that produced it.
            frontier: commit_seq,
        }
    }

    /// Build a batch from parts, INCLUDING inconsistent ones.
    ///
    /// Test-facing, and it exists because `order` derives `commit_seq` and
    /// `frontier` from the marker, so a wrong-marker or wrong-frontier batch is
    /// unconstructible through the safe API. `LocalDeltaBatchIndex` checks for
    /// both anyway — a batch decoded from durable bytes carries no construction
    /// guarantee — and a check nothing can reach is a check nothing has tested.
    /// This is what lets those two laws be witnessed rather than asserted.
    #[doc(hidden)]
    pub fn from_parts_for_test(
        coordinate_entries: Vec<CoordinateEntry>,
        source_template_digest: [u8; 32],
        commit_marker_identity: MarkerRef,
        commit_seq: fgdb_types::CommitSeq,
        frontier: fgdb_types::CommitSeq,
    ) -> Self {
        LogicalDeltaBatch {
            format: delta_format_for(&coordinate_entries),
            coordinate_entries,
            source_template_digest,
            commit_marker_identity,
            commit_seq,
            frontier,
        }
    }

    pub fn format(&self) -> u16 {
        self.format
    }

    /// The payloads this batch owns.
    pub fn coordinate_entries(&self) -> &[CoordinateEntry] {
        &self.coordinate_entries
    }

    pub fn source_template_digest(&self) -> &[u8; 32] {
        &self.source_template_digest
    }

    /// The marker identity, which is provenance rather than a retained edge.
    pub fn commit_marker_identity(&self) -> MarkerRef {
        self.commit_marker_identity
    }

    pub fn frontier(&self) -> fgdb_types::CommitSeq {
        self.frontier
    }

    /// The batch's position in history(from its committed marker).
    pub fn commit_seq(&self) -> fgdb_types::CommitSeq {
        self.commit_seq
    }

    /// Project a committed batch under a capability homomorphism to a scoped
    /// visible frontier (`FG-INV-20`), preserving marker identity provenance
    /// while stamping the scoped sequence across batch, frontier, and marker.
    #[must_use]
    pub fn project_committed(
        &self,
        coordinate_entries: Vec<CoordinateEntry>,
        projected_seq: fgdb_types::CommitSeq,
    ) -> Self {
        let mut commit_marker_identity = self.commit_marker_identity;
        commit_marker_identity.commit_seq = projected_seq;
        Self {
            format: self.format,
            coordinate_entries,
            source_template_digest: self.source_template_digest,
            commit_marker_identity,
            frontier: projected_seq,
            commit_seq: projected_seq,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asupersync::lab::run_async_under_lab;
    use fgdb_types::{CommitSeq, PurposeContexts};

    /// The delta index retains one row per change, two scalars wide for a
    /// property change; it was 432 bytes while `CanonicalScalar` was 192.
    #[test]
    fn a_delta_row_stays_at_most_one_hundred_ninety_two_bytes() {
        assert!(
            core::mem::size_of::<DeltaRow>() <= 192,
            "DeltaRow is {} bytes",
            core::mem::size_of::<DeltaRow>()
        );
    }

    fn with_commit_cx<T, F>(seed: u64, run: F) -> T
    where
        T: Send + 'static,
        F: FnOnce(CommitCx) -> T + Send + 'static,
    {
        let (output, report) = run_async_under_lab(seed, |root| async move {
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            run(contexts.commit())
        });
        assert!(report.quiescent, "lab run did not quiesce: {report:?}");
        assert!(
            report.oracle_report.total > 0 && report.oracle_report.all_passed(),
            "lab oracle failed: {report:?}"
        );
        assert!(
            report.invariant_violations.is_empty(),
            "lab invariant violation: {report:?}"
        );
        output
    }

    const INTENT_SEMANTICS: ObjectId = ObjectId([0x11; 32]);

    fn entry(rows: Vec<DeltaRow>) -> CoordinateEntry {
        CoordinateEntry {
            graph: GraphId(1),
            branch: BranchId(1),
            relation: RelationId(3),
            schema_epoch: SchemaEpoch(2),
            schema_transition: None,
            rows,
        }
    }

    fn template() -> LogicalDeltaTemplate {
        LogicalDeltaTemplate::build(
            INTENT_SEMANTICS,
            [0x22; 32],
            vec![entry(one_row_of_each_family())],
        )
        .expect("canonical template")
    }

    fn one_row_of_each_family() -> Vec<DeltaRow> {
        vec![
            DeltaRow::CreateVertex {
                vid: VId(1),
                birth_ordinal: 1,
                labels: vec![LabelId(1)],
                props: vec![(PropertyKeyId(1), CanonicalScalar::Int(1815).into())],
                valid_time: None,
            },
            DeltaRow::CreateEdge {
                eid: EId(1),
                birth_ordinal: 2,
                src: VId(1),
                relation: RelationId(3),
                dst: VId(2),
                canonical_key: None,
                props: vec![],
                valid_time: Some(ValidTimePeriod {
                    start_micros: 0,
                    end_micros: None,
                }),
            },
            DeltaRow::DeleteVertex {
                vid: VId(9),
                before_version: ObjectId([2; 32]),
                sorted_retired_incident_edges: vec![EId(4), EId(7)],
            },
            DeltaRow::DeleteEdge {
                eid: EId(4),
                before_version: ObjectId([3; 32]),
            },
            DeltaRow::LabelMembership {
                vid: VId(1),
                label: LabelId(2),
                before: false,
                after: true,
            },
            DeltaRow::Property {
                elem: ElementId::Vertex(VId(1)),
                property: PropertyKeyId(2),
                before: None,
                after: Some(
                    CanonicalScalar::ucs_basic_text("Ada")
                        .expect("small UCS_BASIC fixture is canonical")
                        .into(),
                ),
            },
            DeltaRow::ValidTime {
                elem: ElementId::Edge(EId(1)),
                contract_id: ObjectId([4; 32]),
                before: None,
                after: Some(ValidTimePeriod {
                    start_micros: 10,
                    end_micros: Some(20),
                }),
            },
            DeltaRow::Counter {
                operation_key: OperationKey([5; 32]),
                elem: ElementId::Vertex(VId(1)),
                property: PropertyKeyId(3),
                algebra_profile: ObjectId([6; 32]),
                delta: 5,
                before: 10,
                after: 15,
            },
            DeltaRow::Escrow {
                domain_id: EscrowDomainId(1),
                epoch: 1,
                operation_key: OperationKey([7; 32]),
                subject: ElementId::Vertex(VId(1)),
                subject_property: None,
                delta: -3,
                before_value: 10,
                after_value: 7,
            },
            DeltaRow::Sketch {
                operation_key: OperationKey([8; 32]),
                sketch_profile_oid: ObjectId([9; 32]),
                before_state_digest: [0; 32],
                after_state_oid: ObjectId([10; 32]),
            },
            DeltaRow::Schema {
                transition_oid: ObjectId([11; 32]),
                before_epoch: SchemaEpoch(2),
                after_epoch: SchemaEpoch(3),
            },
            DeltaRow::Constraint {
                before_schema_root: ObjectId([12; 32]),
                after_schema_root: ObjectId([13; 32]),
                before_constraint_root: ObjectId([14; 32]),
                after_constraint_root: ObjectId([15; 32]),
            },
        ]
    }

    #[test]
    fn every_typed_row_uses_one_cancellable_element_witness_vocabulary() {
        let rows = one_row_of_each_family();
        let expected = [
            vec![ElementId::Vertex(VId(1))],
            vec![ElementId::Edge(EId(1))],
            vec![
                ElementId::Vertex(VId(9)),
                ElementId::Edge(EId(4)),
                ElementId::Edge(EId(7)),
            ],
            vec![ElementId::Edge(EId(4))],
            vec![ElementId::Vertex(VId(1))],
            vec![ElementId::Vertex(VId(1))],
            vec![ElementId::Edge(EId(1))],
            vec![ElementId::Vertex(VId(1))],
            vec![ElementId::Vertex(VId(1))],
            vec![],
            vec![],
            vec![],
        ];
        assert_eq!(rows.len(), expected.len());
        for (row, expected) in rows.iter().zip(expected) {
            let mut observed = Vec::new();
            row.visit_touched_elements(&mut |element| {
                observed.push(element);
                Ok::<(), core::convert::Infallible>(())
            })
            .unwrap();
            assert_eq!(observed, expected, "family {:?}", row.family());
        }

        // A wide delete must never hide its cascade from a cancelling
        // validator, even when no user-visible vertex row survives.
        for stop in 0..3 {
            let mut observed = Vec::new();
            let refused = rows[2].visit_touched_elements(&mut |element| {
                observed.push(element);
                if observed.len() == stop + 1 {
                    Err(stop)
                } else {
                    Ok(())
                }
            });
            assert_eq!(refused, Err(stop));
            assert_eq!(observed.len(), stop + 1);
        }
    }

    /// The reference uses the public borrowed canonicalizer and constructs
    /// the private template directly before invoking the independent reader
    /// validator. It never calls the owned builder being checked.
    #[test]
    fn owned_build_matches_independent_full_validation() {
        let mut pool = one_row_of_each_family();
        pool.push(DeltaRow::CreateVertex {
            vid: VId(91),
            birth_ordinal: 1,
            labels: vec![LabelId(9), LabelId(2)],
            props: vec![],
            valid_time: None,
        });
        pool.push(DeltaRow::CreateVertex {
            vid: VId(92),
            birth_ordinal: 1,
            labels: vec![LabelId(2), LabelId(2)],
            props: vec![],
            valid_time: None,
        });
        pool.push(DeltaRow::CreateEdge {
            eid: EId(93),
            birth_ordinal: 1,
            src: VId(1),
            relation: RelationId(3),
            dst: VId(2),
            canonical_key: None,
            props: vec![
                (PropertyKeyId(1), CanonicalScalar::Int(1).into()),
                (PropertyKeyId(1), CanonicalScalar::Int(2).into()),
            ],
            valid_time: None,
        });
        let mut seed = 0x6972_7175_3200_0001_u64;
        let mut choose = |bound: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % bound as u64) as usize
        };
        let (mut accepted, mut refused) = (0, 0);
        for _ in 0..512 {
            let width = 1 + choose(4);
            let mut entries = Vec::new();
            for _ in 0..width {
                let mut coordinate = entry(Vec::new());
                coordinate.graph = GraphId(choose(3) as u128);
                coordinate.branch = BranchId(choose(2) as u128);
                coordinate.relation = RelationId(choose(2) as u64);
                for _ in 0..choose(10) {
                    coordinate.rows.push(pool[choose(pool.len())].clone());
                }
                entries.push(coordinate);
            }
            let mut reference = entries.clone();
            let expected = (|| {
                canonicalize(&mut reference)?;
                let template = LogicalDeltaTemplate {
                    format: delta_format_for(&reference),
                    intent_semantics_oid: INTENT_SEMANTICS,
                    source_intent_root_digest: [0x22; 32],
                    coordinate_entries: reference,
                };
                template.validate()?;
                Ok::<_, CanonicalError>(template)
            })();
            let actual = LogicalDeltaTemplate::build(INTENT_SEMANTICS, [0x22; 32], entries);
            assert_eq!(actual, expected);
            match actual {
                Ok(template) => {
                    let bytes = template.canonical_bytes().expect("canonical encoding");
                    assert_eq!(
                        LogicalDeltaTemplate::decode_canonical(&bytes).expect("reader validates"),
                        template
                    );
                    accepted += 1;
                }
                Err(_) => refused += 1,
            }
        }
        assert!(
            accepted > 0 && refused > 0,
            "{accepted} accepted, {refused} refused"
        );
    }

    #[test]
    fn every_arm_maps_into_the_nine_families() {
        let rows = one_row_of_each_family();
        let mut seen: Vec<DeltaFamily> = rows.iter().map(|r| r.family()).collect();
        seen.dedup();
        assert_eq!(
            seen,
            [
                DeltaFamily::Create,
                DeltaFamily::Delete,
                DeltaFamily::Property,
                DeltaFamily::ValidTime,
                DeltaFamily::Counter,
                DeltaFamily::Escrow,
                DeltaFamily::Sketch,
                DeltaFamily::Schema,
                DeltaFamily::Constraint,
            ],
            "the twelve arms cover exactly the nine plan families, in order"
        );
    }

    #[test]
    fn template_is_sequence_neutral_and_batch_is_ordered() {
        with_commit_cx(0x000D_317A, |commit_cx| {
            let template = template();
            // The template type carries no order: its full public surface is the
            // coordinate entries and their rows. (The absence of any marker or
            // sequence accessor is the compile-time half of this test.)
            assert_eq!(template.coordinate_entries().len(), 1);
            assert_eq!(template.row_count(), 12);
            assert_eq!(template.intent_semantics_oid(), INTENT_SEMANTICS);

            let marker = MarkerRef {
                marker_oid: ObjectId([0xAA; 32]),
                commit_seq: CommitSeq(41999),
            };
            let committed = CommittedMarker::attest(marker, &commit_cx);
            let batch = LogicalDeltaBatch::order(&template, [0x33; 32], committed);
            assert_eq!(batch.commit_seq(), CommitSeq(41999));
            assert_eq!(
                batch.frontier(),
                CommitSeq(41999),
                "a local batch's frontier is its own sequence"
            );
            // The batch OWNS the payloads and RETAINS neither the template nor
            // the marker capability — only their identities.
            assert_eq!(batch.coordinate_entries(), template.coordinate_entries());
            assert_eq!(batch.source_template_digest(), &[0x33; 32]);
            assert_eq!(batch.commit_marker_identity(), marker);
        });
    }

    /// THE RETENTION DIRECTION (plan:1926): "a retained batch owns payloads
    /// directly but does not retain template/fragment, marker/decision,
    /// capsule, or predecessor history."
    ///
    /// Demonstrated by DROPPING the template and finding the batch whole. A
    /// batch that referenced its template would keep it alive for as long as
    /// the batch is retained, which inverts the intended lifetime and is the
    /// shape this type had before.
    #[test]
    fn a_batch_owns_its_payloads_and_retains_neither_template_nor_marker() {
        with_commit_cx(0x000D_317C, |commit_cx| {
            let source = template();
            let entries = source.coordinate_entries().to_vec();
            let marker = MarkerRef {
                marker_oid: ObjectId([0xAA; 32]),
                commit_seq: CommitSeq(7),
            };
            let batch = LogicalDeltaBatch::order(
                &source,
                [0x33; 32],
                CommittedMarker::attest(marker, &commit_cx),
            );

            drop(source);

            assert_eq!(
                batch.coordinate_entries(),
                entries,
                "the payloads outlive the template they came from"
            );
            assert_eq!(batch.source_template_digest(), &[0x33; 32]);
            assert_eq!(batch.commit_marker_identity(), marker);
            assert_eq!(batch.commit_seq(), CommitSeq(7));
            assert_eq!(batch.frontier(), CommitSeq(7));

            // Provenance is in the transcript: identical payloads from a
            // different commit are a different batch.
            let other = LogicalDeltaBatch::order(
                &template(),
                [0x33; 32],
                CommittedMarker::attest(
                    MarkerRef {
                        marker_oid: ObjectId([0xBB; 32]),
                        commit_seq: CommitSeq(8),
                    },
                    &commit_cx,
                ),
            );
            assert_ne!(
                batch.canonical_bytes().expect("encodes"),
                other.canonical_bytes().expect("encodes")
            );
        });
    }

    #[test]
    fn identical_templates_under_different_markers_are_different_batches() {
        with_commit_cx(0x000D_317B, |commit_cx| {
            let t = template();
            let m1 = CommittedMarker::attest(
                MarkerRef {
                    marker_oid: ObjectId([1; 32]),
                    commit_seq: CommitSeq(1),
                },
                &commit_cx,
            );
            let m2 = CommittedMarker::attest(
                MarkerRef {
                    marker_oid: ObjectId([2; 32]),
                    commit_seq: CommitSeq(2),
                },
                &commit_cx,
            );
            let b1 = LogicalDeltaBatch::order(&t, [0x33; 32], m1);
            let b2 = LogicalDeltaBatch::order(&t, [0x33; 32], m2);
            assert_ne!(b1, b2, "order comes from the marker, not the rows");
            assert_eq!(
                b1.coordinate_entries(),
                b2.coordinate_entries(),
                "identical payloads under different markers"
            );
        });
    }
}
