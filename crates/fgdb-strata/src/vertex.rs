//! The Tier-D vertex row patch: the durable form of vertex existence, labels,
//! and properties (`fgdb-3xoi`, the spine increment split out of
//! `fgdb-w3-properties-gou`).
//!
//! Until this module existed, tier D was ADJACENCY ONLY: `CreateVertex` rows
//! were committed, durable, and materialized by the oracle, but the block fold
//! ignored them, so `fgdb::Database::neighbours` was the entire read surface
//! and a written label or property could never be read back. This is the
//! durable object that closes that gap: an immutable, content-addressed patch
//! holding one partition's vertex rows, encoded canonically, refused
//! fail-closed at every boundary the block format refuses at.
//!
//! **THE SAME EXPOSURE NOTE AS `FGSB`/`FGSR` APPLIES.** These bytes are
//! deliberately unregistered: Appendix A's `w3-properties` rows own the
//! normative sealed property layout, and this patch is the Tier-D subset that
//! `fgdb-w3-properties-gou` will absorb — columnar sealed chunks, label
//! membership bitmaps, edge property chunks, and the embedding-matrix contract
//! all stay with that bead. Registering this shape today would freeze a
//! subset as the normative contract, which is the mistake the block format's
//! doc comment documents at length. The object kind below shares the interim
//! numbering caveat of [`crate::DELTA_BLOCK_OBJECT_KIND`].
//!
//! **CANONICAL MEANS EXACTLY ONE BYTE STRING PER VALUE.** Rows are strictly
//! ascending by `(VId, created_at)`; labels are strictly ascending; property keys are
//! strictly ascending; property values are encoded through
//! [`CanonicalScalar::encode`], the single definition of what a value's bytes
//! are. The ENCODER refuses non-canonical input rather than repairing it, and
//! the DECODER independently refuses the same shapes, so a hand-built patch
//! cannot smuggle an order the encoder would never emit.

use std::sync::Arc;

use fgdb_delta_types::{LabelId, PropertyKeyId, PropertySelection};
use fgdb_types::ids::{DatabaseSecurityNamespaceId, ObjectId};
use fgdb_types::{
    CanonicalPropertyValue, CanonicalPropertyValueError, CanonicalScalar, CanonicalScalarResolver,
    CommitSeq, ScalarDecodeError, ScalarEncodeError, ScalarProfileVersion, VId,
};

/// `FGSV` — FrankenGraph Strata Vertex patch.
pub const VERTEX_PATCH_MAGIC: [u8; 4] = *b"FGSV";

/// The retired first cut, refused by name so an old patch reads as "a version
/// this build does not implement" rather than "not our file".
///
/// V2 is a breaking bump (§16.6): V1 admitted exactly one statement per
/// `VId`, while V2 orders rows by `(vid, created_at)` and admits a version
/// CHAIN per vid (fgdb-stb6) — bytes a V1 reader would refuse as unsorted.
/// No production database predates V2; the spine's databases live in per-run
/// scratch directories.
pub const VERTEX_PATCH_FORMAT_V1: u16 = 1;
/// Format version. Durable formats are versioned from day one (§16.6):
/// additive-minor, breaking-major.
pub const VERTEX_PATCH_FORMAT_V2: u16 = 2;
/// V2 plus property values of scalar profile version 2 (fgdb-hbi8s). An
/// exact additive minor: a patch is V3 if and only if a row holds such a
/// value ([`vertex_patch_format_for`]), so every other patch keeps its V2
/// bytes and identity, and an older reader refuses V3 by name.
pub const VERTEX_PATCH_FORMAT_V3: u16 = 3;
/// V3 plus List and Map property values (fgdb-k3nub), encoded as
/// [`CanonicalPropertyValue`] bytes whose scalars keep their scalar bytes.
/// Exact, as V3 is: a patch is V4 if and only if a row holds a collection, so
/// every scalar-only patch keeps its V2 or V3 bytes and identity.
pub const VERTEX_PATCH_FORMAT_V4: u16 = 4;

/// The one format `rows` may be written in.
pub fn vertex_patch_format_for(rows: &[VertexRow]) -> u16 {
    let values = || {
        rows.iter()
            .flat_map(|row| row.props.iter().map(|(_, value)| value))
    };
    if values().any(CanonicalPropertyValue::is_collection) {
        return VERTEX_PATCH_FORMAT_V4;
    }
    let profile = values()
        .map(CanonicalPropertyValue::required_scalar_profile)
        .max()
        .unwrap_or(ScalarProfileVersion::V1);
    if profile > ScalarProfileVersion::V1 {
        VERTEX_PATCH_FORMAT_V3
    } else {
        VERTEX_PATCH_FORMAT_V2
    }
}

/// One property value's patch bytes. A scalar is its scalar encoding, with
/// the scalar error; a collection is its [`CanonicalPropertyValue`] encoding.
pub(crate) fn encode_property_value(
    at: usize,
    value: &CanonicalPropertyValue,
) -> Result<Vec<u8>, VertexPatchError> {
    match value.as_scalar() {
        Some(scalar) => scalar
            .encode()
            .map_err(|error| VertexPatchError::ScalarEncode { at, error }),
        None => value
            .encode()
            .map_err(|error| VertexPatchError::PropertyValue { at, error }),
    }
}

/// Decode one property value: a List or Map tag through
/// [`CanonicalPropertyValue::decode`], every other value exactly as the
/// scalar decoder reads it.
fn decode_property_value(
    at: usize,
    encoded: &[u8],
    resolver: Option<&dyn CanonicalScalarResolver>,
) -> Result<CanonicalPropertyValue, VertexPatchError> {
    if CanonicalPropertyValue::is_collection_encoding(encoded) {
        return match resolver {
            Some(resolver) => CanonicalPropertyValue::decode_with_resolver(encoded, resolver),
            None => CanonicalPropertyValue::decode_stored(encoded),
        }
        .map_err(|error| VertexPatchError::PropertyValue { at, error });
    }
    // This is the closed graph-value decoder; no JWT or signature state exists here.
    // ubs:ignore -- exact false match is `CanonicalScalar::decode`, not a JWT decoder.
    match resolver {
        Some(resolver) => CanonicalScalar::decode_with_resolver(encoded, resolver),
        None => CanonicalScalar::decode_stored(encoded),
    }
    .map(CanonicalPropertyValue::Scalar)
    .map_err(|error| VertexPatchError::ScalarDecode { at, error })
}

/// Durable object kind for a Tier-D vertex row patch — part of the §5.1
/// logical-identity header, separate from the payload framing for the same
/// reason as [`crate::DELTA_BLOCK_OBJECT_KIND`], and carrying the same
/// interim-numbering caveat: these kinds are renumbered when `fgdb-ge6a`
/// registers the Strata formats against the live reservation table.
pub const VERTEX_PATCH_OBJECT_KIND: u16 = 0x057f;

/// More rows than this build will materialize from one patch — the same
/// role as `MAX_BLOCK_ENTRIES`: a format ceiling, not a seal policy.
pub const MAX_PATCH_ROWS: u32 = 256;

/// The content identity of one immutable vertex row patch.
///
/// Like `DeltaBlockVersion` and `PartitionRootVersion`, a semantic type
/// boundary around the ordinary §5.1 [`ObjectId`], so a patch identity cannot
/// be passed accidentally where a block or root is expected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct VertexPatchVersion(pub ObjectId);

/// One versioned vertex row: identity, birth, visibility interval, labels,
/// properties.
///
/// The interval is HALF-OPEN, `[created_at, retired_at)`, exactly like
/// [`crate::AdjacencyEntry`] and for the same reason. `retired_at` is carried
/// by the format even though the current producer folds only creations
/// (deletes are `fgdb-w5-effects-normal-form-819`'s), so landing deletes is a
/// producer change and not a format break.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VertexRow {
    pub vid: VId,
    pub birth_ordinal: u64,
    pub created_at: CommitSeq,
    /// The sequence that retired this row, or `None` while it is live.
    pub retired_at: Option<CommitSeq>,
    /// Strictly ascending label memberships at creation.
    pub labels: Vec<LabelId>,
    /// Strictly ascending by key; values are canonical scalars, Lists and
    /// Maps (fgdb-k3nub).
    pub props: Vec<(PropertyKeyId, CanonicalPropertyValue)>,
}

impl VertexRow {
    /// Is this row visible to a reader at `as_of`?
    ///
    /// `created_at <= as_of < retired_at` — the tier's one visibility rule,
    /// shared verbatim with [`crate::AdjacencyEntry::visible_at`].
    pub fn visible_at(&self, as_of: CommitSeq) -> bool {
        self.created_at.0 <= as_of.0 && self.retired_at.is_none_or(|r| as_of.0 < r.0)
    }

    /// This row as a transaction pinned at `as_of` sees it: a retirement
    /// stamped after `as_of` reads as live, exactly as
    /// [`crate::AdjacencyEntry::seen_at`].
    #[must_use]
    pub fn seen_at(mut self, as_of: CommitSeq) -> Self {
        self.retired_at = self.retired_at.filter(|retired| retired.0 <= as_of.0);
        self
    }
}

/// Canonical patch rows, retaining the ordering proved by decoding or packing.
/// Immutable access keeps `(vid, created_at)` ordering valid for point search.
/// Clones share the same immutable row allocation, including labels and scalar
/// payloads, so retaining an old generation does not copy every decoded row.
/// This proves row shape, not content identity, root admission or authorization.
///
/// ```compile_fail
/// use fgdb_strata::vertex::VertexPatchRows;
/// use fgdb_types::VId;
/// fn reorder(rows: &mut VertexPatchRows) {
///     rows[0].vid = VId(0);
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VertexPatchRows(Arc<Vec<VertexRow>>);

impl core::ops::Deref for VertexPatchRows {
    type Target = [VertexRow];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<'a> IntoIterator for &'a VertexPatchRows {
    type Item = &'a VertexRow;
    type IntoIter = core::slice::Iter<'a, VertexRow>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl IntoIterator for VertexPatchRows {
    type Item = VertexRow;
    type IntoIter = std::vec::IntoIter<VertexRow>;

    fn into_iter(self) -> Self::IntoIter {
        // Consuming unique rows transfers their existing allocations. Explicit
        // ownership while another immutable reader shares them requires a copy.
        Arc::unwrap_or_clone(self.0).into_iter()
    }
}

/// Why a vertex patch could not be encoded, decoded, or trusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VertexPatchError {
    /// The bytes do not begin with [`VERTEX_PATCH_MAGIC`].
    NotAVertexPatch,
    /// A format version this build does not implement.
    UnsupportedFormat { format: u16 },
    /// A supported format that is not the one the rows require
    /// ([`vertex_patch_format_for`]): V2 over a profile-2 value, V3 over rows
    /// V2 encodes, V2 or V3 over a collection, or V4 over scalar-only rows.
    FormatMismatch { format: u16, required: u16 },
    /// The bytes end before the declared rows do.
    Truncated { at: usize },
    /// Bytes remain after the declared rows — a concatenation or damage,
    /// both wrong to read past.
    TrailingBytes { extra: usize },
    /// Rows are not strictly ascending by `(vid, created_at)`.
    NonCanonicalOrder { at: usize },
    /// A same-vid successor does not begin exactly where its predecessor
    /// retired. Updates are atomic at one sequence, so `created_at` must
    /// EQUAL the predecessor's `retired_at`: a gap is a resurrection and an
    /// overlap is two simultaneous versions of one identity — both refused
    /// (fgdb-stb6).
    ChainDiscontinuity {
        at: usize,
        expected: Option<CommitSeq>,
        found: CommitSeq,
    },
    /// A same-vid successor changed the birth ordinal, which is immutable
    /// along a version chain.
    ChainBirthDrift { at: usize },
    /// A row was created at sequence zero, which names the empty stream.
    CreatedAtZero { at: usize },
    /// A row claims to have been retired at or before it was created.
    RetiredBeforeCreated {
        at: usize,
        created_at: CommitSeq,
        retired_at: CommitSeq,
    },
    /// A row's labels are not strictly ascending.
    NonCanonicalLabels { at: usize },
    /// A row's property keys are not strictly ascending.
    NonCanonicalProps { at: usize },
    /// More rows than this build will materialize from one patch.
    ImplausibleRowCount { declared: u32 },
    /// An indivisible row exceeds current store admission, not the format.
    RowExceedsStorageLimit { bytes: u64, limit: u64 },
    /// A property value refused canonical encoding.
    ScalarEncode { at: usize, error: ScalarEncodeError },
    /// A property value's bytes refused canonical decoding.
    ScalarDecode { at: usize, error: ScalarDecodeError },
    /// A List or Map property value refused canonical encoding or decoding.
    PropertyValue {
        at: usize,
        error: CanonicalPropertyValueError,
    },
    /// The bytes are well-formed and WRONG — not the patch that was asked
    /// for. Kept distinct exactly as in `BlockError::IdentityMismatch`.
    IdentityMismatch {
        expected: ObjectId,
        actual: ObjectId,
    },
}

impl core::fmt::Display for VertexPatchError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotAVertexPatch => write!(f, "not a strata vertex patch"),
            Self::UnsupportedFormat { format } => {
                write!(f, "vertex patch format {format} is not implemented")
            }
            Self::FormatMismatch { format, required } => write!(
                f,
                "vertex patch format {format} declared over rows that require format {required}"
            ),
            Self::Truncated { at } => {
                write!(
                    f,
                    "vertex patch bytes end inside the structure at offset {at}"
                )
            }
            Self::TrailingBytes { extra } => write!(f, "{extra} bytes after the last row"),
            Self::NonCanonicalOrder { at } => {
                write!(
                    f,
                    "rows must be strictly ascending by (vid, created_at); violated at row {at}"
                )
            }
            Self::ChainDiscontinuity {
                at,
                expected,
                found,
            } => write!(
                f,
                "row {at} begins a same-vid version at {found:?}, but the predecessor \
                 retired at {expected:?}; a chain has no gaps and no overlaps"
            ),
            Self::ChainBirthDrift { at } => {
                write!(f, "row {at} changed its vid's birth ordinal mid-chain")
            }
            Self::CreatedAtZero { at } => {
                write!(f, "row {at} was created at sequence zero")
            }
            Self::RetiredBeforeCreated {
                at,
                created_at,
                retired_at,
            } => write!(
                f,
                "row {at} retired at {retired_at:?} at or before its creation {created_at:?}"
            ),
            Self::NonCanonicalLabels { at } => {
                write!(f, "row {at} labels must be strictly ascending")
            }
            Self::NonCanonicalProps { at } => {
                write!(f, "row {at} property keys must be strictly ascending")
            }
            Self::ImplausibleRowCount { declared } => {
                write!(
                    f,
                    "{declared} rows exceeds the {MAX_PATCH_ROWS}-row format ceiling"
                )
            }
            Self::ScalarEncode { at, error } => {
                write!(f, "row {at} property value refused encoding: {error:?}")
            }
            Self::RowExceedsStorageLimit { bytes, limit } => {
                write!(
                    f,
                    "vertex row needs {bytes} stored bytes; admission limit is {limit}"
                )
            }
            Self::ScalarDecode { at, error } => {
                write!(f, "row {at} property value refused decoding: {error:?}")
            }
            Self::PropertyValue { at, error } => {
                write!(f, "row {at} collection property value: {error}")
            }
            Self::IdentityMismatch { expected, actual } => {
                write!(f, "bytes are {actual:?}, not the requested {expected:?}")
            }
        }
    }
}

impl core::error::Error for VertexPatchError {}

/// The full canonical-shape check for one row, shared by encode, decode, and
/// the writer's fold-time admission.
pub(crate) fn validate_patch_row(at: usize, row: &VertexRow) -> Result<(), VertexPatchError> {
    if row.created_at.0 == 0 {
        return Err(VertexPatchError::CreatedAtZero { at });
    }
    if let Some(retired_at) = row.retired_at
        && retired_at.0 <= row.created_at.0
    {
        return Err(VertexPatchError::RetiredBeforeCreated {
            at,
            created_at: row.created_at,
            retired_at,
        });
    }
    validate_content(at, &row.labels, &row.props)
}

fn validate_content(
    at: usize,
    labels: &[LabelId],
    props: &[(PropertyKeyId, CanonicalPropertyValue)],
) -> Result<(), VertexPatchError> {
    if labels.windows(2).any(|pair| pair[0].0 >= pair[1].0) {
        return Err(VertexPatchError::NonCanonicalLabels { at });
    }
    if props.windows(2).any(|pair| pair[0].0.0 >= pair[1].0.0) {
        return Err(VertexPatchError::NonCanonicalProps { at });
    }
    Ok(())
}

/// Admit one final vertex after-image under the current store budget, before
/// a commit sequence is assigned. Identity, birth and visibility occupy fixed
/// width fields; content uses the very same encoder as the durable row.
/// This resource limit does not narrow the canonical scalar or patch format.
pub fn admit_row_content(
    labels: &[LabelId],
    props: &[(PropertyKeyId, CanonicalPropertyValue)],
) -> Result<(), VertexPatchError> {
    validate_content(0, labels, props)?;
    let mut content = Vec::new();
    encode_content(0, labels, props, &mut content)?;
    let bytes = (encode_patch(&[])?.len()
        + VId(0).0.to_le_bytes().len()
        + 3 * 0u64.to_le_bytes().len()
        + content.len()) as u64;
    let limit = crate::store::MAX_STORED_OBJECT_BYTES;
    if bytes > limit {
        return Err(VertexPatchError::RowExceedsStorageLimit { bytes, limit });
    }
    Ok(())
}

fn encode_content(
    at: usize,
    labels: &[LabelId],
    props: &[(PropertyKeyId, CanonicalPropertyValue)],
    out: &mut Vec<u8>,
) -> Result<(), VertexPatchError> {
    let label_count =
        u32::try_from(labels.len()).expect("label count bounded by canonical admission");
    out.extend_from_slice(&label_count.to_le_bytes());
    for label in labels {
        out.extend_from_slice(&label.0.to_le_bytes());
    }
    let prop_count = u32::try_from(props.len()).expect("prop count bounded by canonical admission");
    out.extend_from_slice(&prop_count.to_le_bytes());
    for (key, value) in props {
        let encoded = encode_property_value(at, value)?;
        out.extend_from_slice(&key.0.to_le_bytes());
        let len = u32::try_from(encoded.len()).expect("value bounds limit its encoding");
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&encoded);
    }
    Ok(())
}

/// The cross-row canonical law, shared by encode and decode: strict
/// `(vid, created_at)` ascent, and same-vid CONTIGUITY — a successor begins
/// exactly where its predecessor retired, under an immutable birth ordinal.
fn validate_succession(
    at: usize,
    previous: Option<&VertexRow>,
    row: &VertexRow,
) -> Result<(), VertexPatchError> {
    let Some(previous) = previous else {
        return Ok(());
    };
    if (previous.vid, previous.created_at.0) >= (row.vid, row.created_at.0) {
        return Err(VertexPatchError::NonCanonicalOrder { at });
    }
    if previous.vid == row.vid {
        if previous.retired_at != Some(row.created_at) {
            return Err(VertexPatchError::ChainDiscontinuity {
                at,
                expected: previous.retired_at,
                found: row.created_at,
            });
        }
        if previous.birth_ordinal != row.birth_ordinal {
            return Err(VertexPatchError::ChainBirthDrift { at });
        }
    }
    Ok(())
}

/// Encode rows into one canonical patch. Refuses non-canonical input rather
/// than sorting it, for the reason the block encoder gives: a caller handing
/// over a different order is describing a different intent.
pub fn encode_patch(rows: &[VertexRow]) -> Result<Vec<u8>, VertexPatchError> {
    let count = u32::try_from(rows.len())
        .map_err(|_| VertexPatchError::ImplausibleRowCount { declared: u32::MAX })?;
    if count > MAX_PATCH_ROWS {
        return Err(VertexPatchError::ImplausibleRowCount { declared: count });
    }
    let mut out = Vec::new();
    out.extend_from_slice(&VERTEX_PATCH_MAGIC);
    out.extend_from_slice(&vertex_patch_format_for(rows).to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    for (at, row) in rows.iter().enumerate() {
        validate_succession(at, rows[..at].last(), row)?;
        validate_patch_row(at, row)?;
        out.extend_from_slice(&row.vid.0.to_le_bytes());
        out.extend_from_slice(&row.birth_ordinal.to_le_bytes());
        out.extend_from_slice(&row.created_at.0.to_le_bytes());
        out.extend_from_slice(&row.retired_at.map_or(0, |r| r.0).to_le_bytes());
        encode_content(at, &row.labels, &row.props, &mut out)?;
    }
    Ok(out)
}

fn patch_full(rows: usize, bytes: u64, row_bytes: u64) -> bool {
    rows == MAX_PATCH_ROWS as usize
        || bytes
            .checked_add(row_bytes)
            .is_none_or(|total| total > crate::store::MAX_STORED_OBJECT_BYTES)
}

struct PatchOrder<'a>(&'a VertexRow, usize);

impl PartialEq for PatchOrder<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}
impl Eq for PatchOrder<'_> {}
impl PartialOrd for PatchOrder<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for PatchOrder<'_> {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        (self.0.vid, self.0.created_at, self.1).cmp(&(other.0.vid, other.0.created_at, other.1))
    }
}

// The zero-floor compactor's borrowed packing predicate. A positive result
// relies on the caller's existing whole-root admission; no new history proof
// or durable owner is minted. Inspect one row's canonical encoding at a time.
pub(crate) fn is_packed<E>(
    patches: &[VertexPatchRows],
    checkpoint: &mut impl FnMut() -> Result<(), E>,
) -> Result<bool, E> {
    checkpoint()?;
    let mut order = Vec::new();
    if order.try_reserve_exact(patches.len()).is_err() {
        return Ok(false);
    }
    let mut publication = None;
    for (at, patch) in patches.iter().enumerate() {
        checkpoint()?;
        let Some(first) = patch.first() else {
            return Ok(false);
        };
        if patch.len() > MAX_PATCH_ROWS as usize {
            return Ok(false);
        }
        let Some((lower, upper)) = span_of_rows(patch) else {
            return Ok(false);
        };
        let key = (upper, lower, first.vid, first.created_at);
        if publication.is_some_and(|previous| previous >= key) {
            return Ok(false);
        }
        publication = Some(key);
        order.push(PatchOrder(first, at));
    }
    crate::tiered::edge_scan::sort(&mut order, checkpoint)?;
    let header_bytes = match encode_patch(&[]) {
        Ok(bytes) => bytes.len() as u64,
        Err(_) => return Ok(false),
    };
    let mut previous: Option<&VertexRow> = None;
    let mut previous_shape = None;
    for PatchOrder(_, at) in order {
        checkpoint()?;
        let patch = &patches[at];
        let mut bytes = header_bytes;
        for (position, row) in patch.iter().enumerate() {
            checkpoint()?;
            if validate_succession(position, previous, row).is_err() {
                return Ok(false);
            }
            let single_bytes = match encode_patch(core::slice::from_ref(row)) {
                Ok(bytes) => bytes.len() as u64,
                Err(_) => return Ok(false),
            };
            if single_bytes > crate::store::MAX_STORED_OBJECT_BYTES {
                return Ok(false);
            }
            let row_bytes = single_bytes - header_bytes;
            if position == 0 {
                if let Some((rows, bytes)) = previous_shape
                    && !patch_full(rows, bytes, row_bytes)
                {
                    return Ok(false);
                }
            } else if patch_full(position, bytes, row_bytes) {
                return Ok(false);
            }
            let Some(total) = bytes.checked_add(row_bytes) else {
                return Ok(false);
            };
            bytes = total;
            previous = Some(row);
        }
        previous_shape = Some((patch.len(), bytes));
    }
    checkpoint()?;
    Ok(true)
}

/// Pack staging rows under both the format's row ceiling and the store's
/// byte admission. Measure with the canonical encoder so variable labels and
/// scalar encodings cannot drift from a second size formula. Sealing and
/// compaction share this rule; neither changes the row bytes or their order.
///
/// An individually oversized row is refused: splitting a logical row is
/// not part of this format. Callers can therefore establish admission before
/// committing effects that would require an unsupported representation.
pub(crate) fn pack_rows(rows: Vec<VertexRow>) -> Result<Vec<VertexPatchRows>, VertexPatchError> {
    let header_bytes = encode_patch(&[])?.len();
    let mut packed = Vec::new();
    let mut pending = Vec::new();
    let mut pending_bytes = header_bytes as u64;
    for row in rows {
        let single_bytes = encode_patch(core::slice::from_ref(&row))?.len();
        if single_bytes as u64 > crate::store::MAX_STORED_OBJECT_BYTES {
            return Err(VertexPatchError::RowExceedsStorageLimit {
                bytes: single_bytes as u64,
                limit: crate::store::MAX_STORED_OBJECT_BYTES,
            });
        }
        let row_bytes = (single_bytes - header_bytes) as u64;
        if !pending.is_empty() && patch_full(pending.len(), pending_bytes, row_bytes) {
            packed.push(VertexPatchRows(Arc::new(core::mem::take(&mut pending))));
            pending_bytes = header_bytes as u64;
        }
        validate_succession(pending.len(), pending.last(), &row)?;
        pending_bytes += row_bytes;
        pending.push(row);
    }
    if !pending.is_empty() {
        packed.push(VertexPatchRows(Arc::new(pending)));
    }
    Ok(packed)
}

/// A little-endian cursor that refuses to read past the end, so every
/// truncation is a typed refusal at a named offset rather than a panic.
struct Cursor<'bytes> {
    bytes: &'bytes [u8],
    at: usize,
}

impl<'bytes> Cursor<'bytes> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], VertexPatchError> {
        let end = self
            .at
            .checked_add(N)
            .filter(|&end| end <= self.bytes.len())
            .ok_or(VertexPatchError::Truncated { at: self.at })?;
        let mut out = [0u8; N];
        out.copy_from_slice(&self.bytes[self.at..end]);
        self.at = end;
        Ok(out)
    }

    fn take_slice(&mut self, len: usize) -> Result<&'bytes [u8], VertexPatchError> {
        let end = self
            .at
            .checked_add(len)
            .filter(|&end| end <= self.bytes.len())
            .ok_or(VertexPatchError::Truncated { at: self.at })?;
        let out = &self.bytes[self.at..end];
        self.at = end;
        Ok(out)
    }

    fn u16(&mut self) -> Result<u16, VertexPatchError> {
        self.take().map(u16::from_le_bytes)
    }

    fn u32(&mut self) -> Result<u32, VertexPatchError> {
        self.take().map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Result<u64, VertexPatchError> {
        self.take().map(u64::from_le_bytes)
    }

    fn u128(&mut self) -> Result<u128, VertexPatchError> {
        self.take().map(u128::from_le_bytes)
    }
}

/// Decode a patch, independently re-checking every canonical law the encoder
/// enforces.
pub fn decode_patch(bytes: &[u8]) -> Result<VertexPatchRows, VertexPatchError> {
    decode_patch_inner(bytes, None)
}

/// Decode a patch using explicit pinned artifacts for artifact-bound scalars.
pub fn decode_patch_with_resolver(
    bytes: &[u8],
    resolver: &dyn CanonicalScalarResolver,
) -> Result<VertexPatchRows, VertexPatchError> {
    decode_patch_inner(bytes, Some(resolver))
}

pub(crate) fn decode_patch_inner(
    bytes: &[u8],
    resolver: Option<&dyn CanonicalScalarResolver>,
) -> Result<VertexPatchRows, VertexPatchError> {
    decode_patch_fields(bytes, resolver, PatchPropertyAccess::Decode)
}

/// Project vertex identity, lifetime and labels from an already admitted patch.
///
/// Only the buffered reader may use this after its complete root admission
/// authenticated the patch, validated every property and format profile, and
/// proved its history. The current fault must match that admitted extent's
/// checksum. This is not a validator for untrusted bytes: property values are
/// skipped using their stored lengths, and the returned empty property vectors
/// mean "not requested", never "the vertex has no properties".
///
/// Framing, row order, labels and lifetime use the full decoder's parser and
/// checks. Full public decode/read entry points always decode every property
/// and independently verify the format profile.
pub(crate) fn decode_admitted_patch_topology(
    bytes: &[u8],
) -> Result<VertexPatchRows, VertexPatchError> {
    decode_patch_fields(bytes, None, PatchPropertyAccess::SkipAdmitted)
}

/// Read topology and record each row's property byte range in the same pass.
/// The buffered scan keeps these ranges with the authenticated frame that
/// produced them. No property value is decoded by this operation.
pub(crate) fn decode_admitted_patch_topology_with_ranges(
    bytes: &[u8],
) -> Result<(VertexPatchRows, Vec<core::ops::Range<usize>>), VertexPatchError> {
    let mut ranges = Vec::new();
    let rows = decode_patch_fields_with_ranges(
        bytes,
        None,
        PatchPropertyAccess::SkipAdmitted,
        Some(&mut ranges),
    )?;
    Ok((rows, ranges))
}

/// Read the entry count after winner selection and before the bounded decode.
/// The span itself has already passed the admitted topology parser.
pub(crate) fn admitted_row_property_entries(bytes: &[u8]) -> Result<u32, VertexPatchError> {
    Cursor { bytes, at: 0 }.u32()
}

/// Decode selected values from one row's validated range in its original
/// authenticated frame. The caller must select the authorized history winner
/// before borrowing its range.
pub(crate) fn decode_admitted_row_properties(
    bytes: &[u8],
    row: usize,
    keys: PropertySelection,
    resolver: Option<&dyn CanonicalScalarResolver>,
) -> Result<Vec<(PropertyKeyId, CanonicalPropertyValue)>, VertexPatchError> {
    let mut cursor = Cursor { bytes, at: 0 };
    let properties = decode_patch_properties(&mut cursor, row, resolver, false, Some(keys))?;
    if cursor.at != bytes.len() {
        return Err(VertexPatchError::TrailingBytes {
            extra: bytes.len() - cursor.at,
        });
    }
    Ok(properties)
}

/// Visit the actual fields in one already authenticated, winning row. The
/// caller's mask runs before a value is decoded or retained. Unlike selected
/// query keys, a complete visible map has no schema-cardinality ceiling.
pub(crate) fn decode_admitted_row_filtered_properties(
    bytes: &[u8],
    row: usize,
    visible: &mut impl FnMut(PropertyKeyId) -> bool,
    resolver: Option<&dyn CanonicalScalarResolver>,
) -> Result<Vec<(PropertyKeyId, CanonicalPropertyValue)>, VertexPatchError> {
    let mut properties = Vec::new();
    visit_admitted_row_properties(bytes, row, &mut |key, encoded| {
        if visible(key) {
            properties.push((key, decode_property_value(row, encoded, resolver)?));
        }
        Ok(())
    })?;
    Ok(properties)
}

/// Enumerate only visible, present keys from the same winning-row range.
/// Initial immutable admission already validated every value. The canonical
/// NULL byte string denotes absence; other payload bytes need no decoding,
/// scalar artifacts, nested traversal or value allocation to answer keys().
pub(crate) fn decode_admitted_row_property_keys(
    bytes: &[u8],
    row: usize,
    visible: &mut impl FnMut(PropertyKeyId) -> bool,
) -> Result<Vec<PropertyKeyId>, VertexPatchError> {
    let mut keys = Vec::new();
    visit_admitted_row_properties(bytes, row, &mut |key, encoded| {
        if visible(key) && !admitted_property_is_null(encoded) {
            keys.push(key);
        }
        Ok(())
    })?;
    Ok(keys)
}

/// Only for completely admitted canonical property bytes: scalar NULL is the
/// one-byte tag 0 in every readable scalar/collection patch profile.
pub(crate) fn admitted_property_is_null(encoded: &[u8]) -> bool {
    encoded == [0]
}

fn visit_admitted_row_properties(
    bytes: &[u8],
    row: usize,
    visit: &mut impl FnMut(PropertyKeyId, &[u8]) -> Result<(), VertexPatchError>,
) -> Result<(), VertexPatchError> {
    let mut cursor = Cursor { bytes, at: 0 };
    let count = cursor.u32()?;
    let mut previous = None;
    for _ in 0..count {
        let key = PropertyKeyId(cursor.u64()?);
        let len = cursor.u32()? as usize;
        let encoded = cursor.take_slice(len)?;
        if previous.is_some_and(|previous| previous >= key) {
            return Err(VertexPatchError::NonCanonicalProps { at: row });
        }
        previous = Some(key);
        visit(key, encoded)?;
    }
    if cursor.at != bytes.len() {
        return Err(VertexPatchError::TrailingBytes {
            extra: bytes.len() - cursor.at,
        });
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PatchPropertyAccess {
    Decode,
    DecodeVertex(VId),
    DecodeVertexProperties(VId, PropertySelection),
    DecodeRow(usize, Option<PropertySelection>),
    SkipAdmitted,
}

fn decode_patch_fields(
    bytes: &[u8],
    resolver: Option<&dyn CanonicalScalarResolver>,
    properties: PatchPropertyAccess,
) -> Result<VertexPatchRows, VertexPatchError> {
    decode_patch_fields_with_ranges(bytes, resolver, properties, None)
}

fn decode_patch_fields_with_ranges(
    bytes: &[u8],
    resolver: Option<&dyn CanonicalScalarResolver>,
    properties: PatchPropertyAccess,
    mut ranges: Option<&mut Vec<core::ops::Range<usize>>>,
) -> Result<VertexPatchRows, VertexPatchError> {
    let mut cursor = Cursor { bytes, at: 0 };
    if cursor.take::<4>()? != VERTEX_PATCH_MAGIC {
        return Err(VertexPatchError::NotAVertexPatch);
    }
    let format = cursor.u16()?;
    if !matches!(
        format,
        VERTEX_PATCH_FORMAT_V2 | VERTEX_PATCH_FORMAT_V3 | VERTEX_PATCH_FORMAT_V4
    ) {
        return Err(VertexPatchError::UnsupportedFormat { format });
    }
    let declared = cursor.u32()?;
    if declared > MAX_PATCH_ROWS {
        return Err(VertexPatchError::ImplausibleRowCount { declared });
    }
    let mut rows = Vec::with_capacity(declared as usize);
    if let Some(ranges) = &mut ranges {
        ranges.reserve_exact(declared as usize);
    }
    for at in 0..declared as usize {
        let vid = VId(cursor.u128()?);
        let birth_ordinal = cursor.u64()?;
        let created_at = CommitSeq(cursor.u64()?);
        let retired_raw = cursor.u64()?;
        let retired_at = (retired_raw != 0).then_some(CommitSeq(retired_raw));
        let label_count = cursor.u32()?;
        let mut labels = Vec::with_capacity(label_count.min(MAX_PATCH_ROWS) as usize);
        for _ in 0..label_count {
            labels.push(LabelId(cursor.u64()?));
        }
        let decode_properties = match properties {
            PatchPropertyAccess::Decode => true,
            PatchPropertyAccess::DecodeVertex(selected) => selected == vid,
            PatchPropertyAccess::DecodeRow(selected, None) => selected == at,
            PatchPropertyAccess::DecodeVertexProperties(_, _)
            | PatchPropertyAccess::DecodeRow(_, Some(_))
            | PatchPropertyAccess::SkipAdmitted => false,
        };
        let selected_keys = match properties {
            PatchPropertyAccess::DecodeVertexProperties(selected, keys) if selected == vid => {
                Some(keys)
            }
            PatchPropertyAccess::DecodeRow(selected, keys) if selected == at => keys,
            _ => None,
        };
        let property_start = cursor.at;
        let props =
            decode_patch_properties(&mut cursor, at, resolver, decode_properties, selected_keys)?;
        if let Some(ranges) = &mut ranges {
            ranges.push(property_start..cursor.at);
        }
        let row = VertexRow {
            vid,
            birth_ordinal,
            created_at,
            retired_at,
            labels,
            props,
        };
        validate_succession(at, rows.last(), &row)?;
        validate_patch_row(at, &row)?;
        rows.push(row);
    }
    if cursor.at != bytes.len() {
        return Err(VertexPatchError::TrailingBytes {
            extra: bytes.len() - cursor.at,
        });
    }
    // The full value decoder admits every tag this build knows under every
    // header, so its header is checked against what the rows hold. An admitted
    // projection inherits this proof only from the immutable extent; omitted
    // properties cannot determine the complete patch's format profile.
    if properties == PatchPropertyAccess::Decode {
        let required = vertex_patch_format_for(&rows);
        if format != required {
            return Err(VertexPatchError::FormatMismatch { format, required });
        }
    }
    Ok(VertexPatchRows(Arc::new(rows)))
}

fn decode_patch_properties(
    cursor: &mut Cursor<'_>,
    at: usize,
    resolver: Option<&dyn CanonicalScalarResolver>,
    decode_properties: bool,
    selected_keys: Option<PropertySelection>,
) -> Result<Vec<(PropertyKeyId, CanonicalPropertyValue)>, VertexPatchError> {
    let prop_count = cursor.u32()?;
    let mut props = if decode_properties {
        Vec::with_capacity(prop_count.min(MAX_PATCH_ROWS) as usize)
    } else if let Some(keys) = selected_keys {
        Vec::with_capacity(keys.len().min(prop_count as usize))
    } else {
        Vec::new()
    };
    let mut previous_key = None;
    for _ in 0..prop_count {
        let key = PropertyKeyId(cursor.u64()?);
        let len = cursor.u32()? as usize;
        let encoded = cursor.take_slice(len)?;
        if decode_properties {
            props.push((key, decode_property_value(at, encoded, resolver)?));
        } else {
            if previous_key.is_some_and(|previous| previous >= key) {
                return Err(VertexPatchError::NonCanonicalProps { at });
            }
            previous_key = Some(key);
            if selected_keys.is_some_and(|keys| keys.contains(key)) {
                props.push((key, decode_property_value(at, encoded, resolver)?));
            }
        }
    }
    Ok(props)
}

/// The §5.1 logical object identity of a patch's canonical bytes, namespaced
/// by [`VERTEX_PATCH_OBJECT_KIND`] exactly as [`crate::block_id`] namespaces
/// blocks.
pub fn vertex_patch_id(
    k_oid: &[u8; 32],
    namespace: DatabaseSecurityNamespaceId,
    bytes: &[u8],
) -> ObjectId {
    ObjectId(
        fgdb_crypto::logical_object_id(
            k_oid,
            &namespace.0,
            &VERTEX_PATCH_OBJECT_KIND.to_le_bytes(),
            bytes,
        )
        .0,
    )
}

/// The sequence range a patch's rows mention — the vertex counterpart of
/// [`crate::root::span_of`], with the identical low/high rule so a root's
/// claimed range means the same thing for both object families.
pub fn span_of_rows(rows: &[VertexRow]) -> Option<(CommitSeq, CommitSeq)> {
    let mut low = u64::MAX;
    let mut high = 0u64;
    for row in rows {
        low = low.min(row.created_at.0);
        high = high.max(row.created_at.0);
        if let Some(retired) = row.retired_at {
            high = high.max(retired.0);
        }
    }
    (!rows.is_empty()).then_some((CommitSeq(low), CommitSeq(high)))
}

/// Merge the vertex patches of a partition and answer one vertex at one
/// sequence — the vertex counterpart of [`crate::root::merge_neighbours`].
///
/// The cross-patch model is the same tombstone supersede as blocks, PER
/// VERSION STATEMENT (fgdb-stb6): a statement is keyed by
/// `(vid, created_at)`, patches arrive in publication order, and a later
/// patch may restate one exact statement to add its retirement — the later
/// statement of that key is the truth. The chain-contiguity law makes the
/// winning statements non-overlapping, so at most one is visible at `as_of`.
pub fn merge_vertex(patches: &[VertexPatchRows], vid: VId, as_of: CommitSeq) -> Option<VertexRow> {
    let mut statements: std::collections::BTreeMap<u64, &VertexRow> =
        std::collections::BTreeMap::new();
    for rows in patches {
        // All versions of this vid are contiguous under the retained
        // canonical ordering. Only those statements participate in the
        // same publication-order retirement merge used by the full scan.
        if rows.first().is_none_or(|row| row.vid > vid)
            || rows.last().is_some_and(|row| row.vid < vid)
        {
            continue;
        }
        let first = rows.partition_point(|row| row.vid < vid);
        for row in rows[first..].iter().take_while(|row| row.vid == vid) {
            statements.insert(row.created_at.0, row);
        }
    }
    statements
        .into_values()
        .find(|row| row.visible_at(as_of))
        .cloned()
}

/// Every vertex with a visible statement at `as_of`, in ascending VId order —
/// [`merge_vertex`] over the whole patch family in one pass (fgdb-9k5w). The
/// chain-contiguity law makes the winning statements per VId non-overlapping,
/// so the visibility filter selects at most one row per vertex.
pub fn merge_all_vertices(patches: &[VertexPatchRows], as_of: CommitSeq) -> Vec<VertexRow> {
    let mut statements: std::collections::BTreeMap<(VId, u64), &VertexRow> =
        std::collections::BTreeMap::new();
    for rows in patches {
        for row in rows {
            statements.insert((row.vid, row.created_at.0), row);
        }
    }
    statements
        .into_values()
        .filter(|row| row.visible_at(as_of))
        .cloned()
        .collect()
}

/// Decode a patch that must be the one named by `expected`.
pub fn read_patch(
    k_oid: &[u8; 32],
    namespace: DatabaseSecurityNamespaceId,
    bytes: &[u8],
    expected: VertexPatchVersion,
) -> Result<VertexPatchRows, VertexPatchError> {
    read_patch_inner(k_oid, namespace, bytes, expected, None)
}

/// Verify a patch's identity and decode its scalars against explicit pinned artifacts.
pub fn read_patch_with_resolver(
    k_oid: &[u8; 32],
    namespace: DatabaseSecurityNamespaceId,
    bytes: &[u8],
    expected: VertexPatchVersion,
    resolver: &dyn CanonicalScalarResolver,
) -> Result<VertexPatchRows, VertexPatchError> {
    read_patch_inner(k_oid, namespace, bytes, expected, Some(resolver))
}

pub(crate) fn read_patch_inner(
    k_oid: &[u8; 32],
    namespace: DatabaseSecurityNamespaceId,
    bytes: &[u8],
    expected: VertexPatchVersion,
    resolver: Option<&dyn CanonicalScalarResolver>,
) -> Result<VertexPatchRows, VertexPatchError> {
    read_patch_fields(
        k_oid,
        namespace,
        bytes,
        expected,
        resolver,
        PatchPropertyAccess::Decode,
    )
}

/// Read one identity's properties from a completely admitted immutable patch.
///
/// The buffered reader has already validated every property, format profile
/// and cross-patch history, and the current fault must match its admitted
/// extent checksum. Recheck keyed identity and all row framing, labels,
/// lifetime and ordering, but decode properties only for `vid`. Keep every
/// version of that identity so the caller resolves its historical winner.
/// Other rows retain topology with empty property vectors meaning "not read",
/// never "absent"; callers must not expose them as complete vertex rows.
pub(crate) fn read_admitted_patch_for_vertex(
    k_oid: &[u8; 32],
    namespace: DatabaseSecurityNamespaceId,
    bytes: &[u8],
    expected: VertexPatchVersion,
    resolver: Option<&dyn CanonicalScalarResolver>,
    vid: VId,
) -> Result<VertexPatchRows, VertexPatchError> {
    read_patch_fields(
        k_oid,
        namespace,
        bytes,
        expected,
        resolver,
        PatchPropertyAccess::DecodeVertex(vid),
    )
}

/// Read one identity's selected properties after complete immutable admission.
/// The point reader uses this only when authenticated routing and the patch's
/// validated sequence span prove that the identity can have at most one row.
/// Every other row retains topology with its property values unread.
pub(crate) fn read_admitted_patch_for_vertex_properties(
    k_oid: &[u8; 32],
    namespace: DatabaseSecurityNamespaceId,
    bytes: &[u8],
    expected: VertexPatchVersion,
    resolver: Option<&dyn CanonicalScalarResolver>,
    vid: VId,
    keys: PropertySelection,
) -> Result<VertexPatchRows, VertexPatchError> {
    read_patch_fields(
        k_oid,
        namespace,
        bytes,
        expected,
        resolver,
        PatchPropertyAccess::DecodeVertexProperties(vid, keys),
    )
}

/// Authenticate a completely admitted patch and read only its topology.
///
/// Point reads use this before choosing the exact historical row. Keyed
/// identity and every row's framing, labels, lifetime and ordering remain
/// checked; only property values inherit admission from the immutable extent.
pub(crate) fn read_admitted_patch_topology(
    k_oid: &[u8; 32],
    namespace: DatabaseSecurityNamespaceId,
    bytes: &[u8],
    expected: VertexPatchVersion,
) -> Result<VertexPatchRows, VertexPatchError> {
    read_patch_fields(
        k_oid,
        namespace,
        bytes,
        expected,
        None,
        PatchPropertyAccess::SkipAdmitted,
    )
}

/// Read the properties of one exact row in a completely admitted patch.
///
/// Authentication, framing, labels, lifetimes and the complete property-key
/// order remain checked. `keys` narrows that row to selected properties; None reads
/// all of its properties. Other versions of the same identity stay unread.
/// Skipped value bytes inherit semantic validation from complete admission.
/// The caller binds the row ordinal to its already-selected historical winner
/// and must never expose any other partial row as a complete vertex row.
pub(crate) fn read_admitted_patch_for_row(
    k_oid: &[u8; 32],
    namespace: DatabaseSecurityNamespaceId,
    bytes: &[u8],
    expected: VertexPatchVersion,
    resolver: Option<&dyn CanonicalScalarResolver>,
    row: usize,
    keys: Option<PropertySelection>,
) -> Result<VertexPatchRows, VertexPatchError> {
    read_patch_fields(
        k_oid,
        namespace,
        bytes,
        expected,
        resolver,
        PatchPropertyAccess::DecodeRow(row, keys),
    )
}

/// Reauthenticate an admitted patch and retain its validated property ranges.
/// The owner selects one exact historical row before visiting that range.
pub(crate) fn read_admitted_patch_topology_with_ranges(
    k_oid: &[u8; 32],
    namespace: DatabaseSecurityNamespaceId,
    bytes: &[u8],
    expected: VertexPatchVersion,
) -> Result<(VertexPatchRows, Vec<core::ops::Range<usize>>), VertexPatchError> {
    let actual = vertex_patch_id(k_oid, namespace, bytes);
    if actual != expected.0 {
        return Err(VertexPatchError::IdentityMismatch {
            expected: expected.0,
            actual,
        });
    }
    decode_admitted_patch_topology_with_ranges(bytes)
}

fn read_patch_fields(
    k_oid: &[u8; 32],
    namespace: DatabaseSecurityNamespaceId,
    bytes: &[u8],
    expected: VertexPatchVersion,
    resolver: Option<&dyn CanonicalScalarResolver>,
    properties: PatchPropertyAccess,
) -> Result<VertexPatchRows, VertexPatchError> {
    let actual = vertex_patch_id(k_oid, namespace, bytes);
    if actual != expected.0 {
        return Err(VertexPatchError::IdentityMismatch {
            expected: expected.0,
            actual,
        });
    }
    decode_patch_fields(bytes, resolver, properties)
}

#[cfg(test)]
mod shared_rows_tests {
    use super::*;

    fn sample_rows() -> Vec<VertexRow> {
        vec![
            VertexRow {
                vid: VId(1),
                birth_ordinal: 7,
                created_at: CommitSeq(2),
                retired_at: Some(CommitSeq(5)),
                labels: vec![LabelId(2), LabelId(9)],
                props: vec![
                    (
                        PropertyKeyId(3),
                        CanonicalScalar::bytes(vec![0x5a; 1024]).unwrap().into(),
                    ),
                    (
                        PropertyKeyId(8),
                        CanonicalScalar::ucs_basic_text("shared history")
                            .unwrap()
                            .into(),
                    ),
                ],
            },
            VertexRow {
                vid: VId(1),
                birth_ordinal: 7,
                created_at: CommitSeq(5),
                retired_at: None,
                labels: vec![LabelId(9)],
                props: vec![(PropertyKeyId(3), CanonicalScalar::Int(42).into())],
            },
        ]
    }

    #[test]
    fn admitted_property_ranges_select_exact_historical_rows() {
        let expected = sample_rows();
        let encoded = encode_patch(&expected).unwrap();
        let (topology, ranges) = decode_admitted_patch_topology_with_ranges(&encoded).unwrap();
        assert_eq!(ranges.len(), expected.len());
        assert!(ranges[0].end <= ranges[1].start);
        for (at, range) in ranges.into_iter().enumerate() {
            let mut row = expected[at].clone();
            row.props.clear();
            assert_eq!(topology[at], row);
            let bytes = &encoded[range];
            assert_eq!(
                admitted_row_property_entries(bytes).unwrap() as usize,
                expected[at].props.len(),
            );
            for key in [PropertyKeyId(3), PropertyKeyId(8)] {
                let keys = PropertySelection::one(key);
                let actual = decode_admitted_row_properties(bytes, at, keys, None).unwrap();
                let selected: Vec<_> = expected[at]
                    .props
                    .iter()
                    .filter(|(property, _)| *property == key)
                    .cloned()
                    .collect();
                assert_eq!(actual, selected);
                assert!(matches!(
                    decode_admitted_row_properties(&bytes[..bytes.len() - 1], at, keys, None),
                    Err(VertexPatchError::Truncated { .. })
                ));
            }
        }
    }

    #[test]
    fn decoded_and_packed_patch_clones_share_rows_and_nested_allocations() {
        let expected = sample_rows();
        let encoded = encode_patch(&expected).unwrap();
        let decoded = decode_patch(&encoded).unwrap();
        let mut packed = pack_rows(expected.clone()).unwrap();
        assert_eq!(packed.len(), 1);
        for rows in [decoded, packed.pop().unwrap()] {
            assert_eq!(&*rows, expected.as_slice());
            let cloned = rows.clone();
            assert_eq!(
                rows.as_ptr(),
                cloned.as_ptr(),
                "a retained patch must not allocate another row array"
            );
            for (before, after) in rows.iter().zip(cloned.iter()) {
                assert_eq!(before.labels.as_ptr(), after.labels.as_ptr());
                assert_eq!(before.props.as_ptr(), after.props.as_ptr());
            }
            assert_eq!(encode_patch(&cloned).unwrap(), encoded);
            drop(rows);
            assert_eq!(&*cloned, expected.as_slice());
        }
    }

    #[test]
    fn consuming_unique_rows_transfers_storage_and_shared_rows_remain_independent() {
        let expected = sample_rows();
        let unique = VertexPatchRows(Arc::new(expected.clone()));
        let row_address = unique.as_ptr();
        let labels_address = unique[0].labels.as_ptr();
        let props_address = unique[0].props.as_ptr();
        let owned = unique.into_iter();
        assert_eq!(owned.as_slice().as_ptr(), row_address);
        assert_eq!(owned.as_slice()[0].labels.as_ptr(), labels_address);
        assert_eq!(owned.as_slice()[0].props.as_ptr(), props_address);
        assert_eq!(owned.collect::<Vec<_>>(), expected);

        let shared = VertexPatchRows(Arc::new(expected.clone()));
        let sibling = shared.clone();
        assert_eq!(shared.as_ptr(), sibling.as_ptr());
        let mut owned = shared.into_iter().collect::<Vec<_>>();
        assert_ne!(owned.as_ptr(), sibling.as_ptr());
        assert_ne!(owned[0].labels.as_ptr(), sibling[0].labels.as_ptr());
        assert_ne!(owned[0].props.as_ptr(), sibling[0].props.as_ptr());
        owned[0].labels.clear();
        owned[0].props[0].1 = CanonicalScalar::Int(-1).into();
        assert_eq!(&*sibling, expected.as_slice());
    }
}

#[cfg(test)]
mod admitted_topology_tests {
    use super::*;
    use fgdb_types::{
        CanonicalDate, CanonicalList, CanonicalMap, CanonicalMapEntry, CanonicalText,
        CanonicalTimestamp, CollationResolver, CollationResolverError, NonBinaryTextBinding,
        TzdbResolver,
    };
    use std::cell::Cell;

    fn rows(value: CanonicalPropertyValue) -> Vec<VertexRow> {
        vec![
            VertexRow {
                vid: VId(101),
                birth_ordinal: 17,
                created_at: CommitSeq(3),
                retired_at: Some(CommitSeq(5)),
                labels: vec![LabelId(2), LabelId(11)],
                props: vec![
                    (PropertyKeyId(41), value.clone()),
                    (
                        PropertyKeyId(59),
                        CanonicalScalar::bytes(vec![0x13; 257]).unwrap().into(),
                    ),
                ],
            },
            VertexRow {
                vid: VId(101),
                birth_ordinal: 17,
                created_at: CommitSeq(5),
                retired_at: Some(CommitSeq(9)),
                labels: vec![LabelId(23), LabelId(41)],
                props: vec![(PropertyKeyId(41), value)],
            },
            VertexRow {
                vid: VId(u128::MAX),
                birth_ordinal: 29,
                created_at: CommitSeq(7),
                retired_at: None,
                labels: vec![],
                props: vec![],
            },
        ]
    }

    fn format_values() -> Vec<(u16, CanonicalPropertyValue)> {
        let date = CanonicalScalar::Date(CanonicalDate::from_civil(2015, 7, 21).unwrap());
        let nested = CanonicalPropertyValue::Map(
            CanonicalMap::try_new(vec![CanonicalMapEntry::new(
                CanonicalText::new_ucs_basic("nested").unwrap(),
                CanonicalPropertyValue::List(
                    CanonicalList::try_new(vec![
                        date.clone().into(),
                        CanonicalScalar::bytes(vec![0, 1, 0xff]).unwrap().into(),
                    ])
                    .unwrap(),
                ),
            )])
            .unwrap(),
        );
        vec![
            (VERTEX_PATCH_FORMAT_V2, CanonicalScalar::Int(-1815).into()),
            (VERTEX_PATCH_FORMAT_V3, date.into()),
            (VERTEX_PATCH_FORMAT_V4, nested),
        ]
    }

    fn assert_projection(bytes: &[u8], admitted: &VertexPatchRows) {
        let topology = decode_admitted_patch_topology(bytes).unwrap();
        let expected: Vec<_> = admitted
            .iter()
            .map(|row| VertexRow {
                vid: row.vid,
                birth_ordinal: row.birth_ordinal,
                created_at: row.created_at,
                retired_at: row.retired_at,
                labels: row.labels.clone(),
                props: Vec::new(),
            })
            .collect();
        assert_eq!(&*topology, expected.as_slice());
        assert_eq!(span_of_rows(&topology), span_of_rows(admitted));
        for (projected, complete) in topology.iter().zip(admitted.iter()) {
            assert_eq!(
                projected.props.capacity(),
                0,
                "skipping values must not reserve a property vector"
            );
            for cut in [0, 2, 3, 4, 5, 7, 8, 9, 10, u64::MAX] {
                assert_eq!(
                    projected.visible_at(CommitSeq(cut)),
                    complete.visible_at(CommitSeq(cut)),
                    "vertex {:?}, cut {cut}",
                    complete.vid,
                );
            }
        }
    }

    #[test]
    fn every_readable_format_matches_full_decode_without_property_allocations() {
        for (format, value) in format_values() {
            let expected = rows(value);
            let bytes = encode_patch(&expected).unwrap();
            assert_eq!(bytes[4..6], format.to_le_bytes());
            let admitted = decode_patch(&bytes).unwrap();
            assert_eq!(&*admitted, expected.as_slice());
            assert_projection(&bytes, &admitted);
        }
        assert_projection(
            &encode_patch(&[]).unwrap(),
            &decode_patch(&encode_patch(&[]).unwrap()).unwrap(),
        );
    }

    #[test]
    fn selected_vertex_matches_full_decode_across_formats_and_historical_cuts() {
        let key = [0x53; 32];
        let namespace = DatabaseSecurityNamespaceId([0x71; 32]);
        for (_, value) in format_values() {
            let expected = rows(value);
            let mut birth = expected[0].clone();
            birth.retired_at = None;
            let mut successor = expected[1].clone();
            successor.retired_at = None;
            let patches = [
                vec![birth],
                vec![expected[0].clone(), successor],
                vec![expected[1].clone(), expected[2].clone()],
            ];
            let encoded: Vec<_> = patches
                .iter()
                .map(|rows| {
                    let bytes = encode_patch(rows).unwrap();
                    let id = VertexPatchVersion(vertex_patch_id(&key, namespace, &bytes));
                    (bytes, id)
                })
                .collect();
            let complete: Vec<_> = encoded
                .iter()
                .map(|(bytes, id)| read_patch(&key, namespace, bytes, *id).unwrap())
                .collect();
            for vid in [VId(0), VId(101), VId(102), VId(u128::MAX)] {
                let selected: Vec<_> = encoded
                    .iter()
                    .zip(&complete)
                    .map(|((bytes, id), complete)| {
                        let selected =
                            read_admitted_patch_for_vertex(&key, namespace, bytes, *id, None, vid)
                                .unwrap();
                        assert_eq!(span_of_rows(&selected), span_of_rows(complete));
                        assert_eq!(selected.len(), complete.len());
                        for (selected, complete) in selected.iter().zip(complete.iter()) {
                            let mut expected = complete.clone();
                            if expected.vid != vid {
                                expected.props.clear();
                                assert_eq!(selected.props.capacity(), 0);
                            }
                            assert_eq!(*selected, expected);
                        }
                        selected
                    })
                    .collect();
                for cut in [0, 2, 3, 4, 5, 6, 7, 8, 9, 10, u64::MAX] {
                    assert_eq!(
                        merge_vertex(&selected, vid, CommitSeq(cut)),
                        merge_vertex(&complete, vid, CommitSeq(cut)),
                        "identity {vid:?}, cut {cut}",
                    );
                }
            }
        }
        let empty = encode_patch(&[]).unwrap();
        let id = VertexPatchVersion(vertex_patch_id(&key, namespace, &empty));
        assert!(
            read_admitted_patch_for_vertex(&key, namespace, &empty, id, None, VId(1))
                .unwrap()
                .is_empty()
        );
    }

    #[derive(Default)]
    struct Resolver {
        calls: Cell<usize>,
    }

    impl Resolver {
        fn called(&self) {
            self.calls.set(self.calls.get() + 1);
        }
    }

    impl CollationResolver for Resolver {
        fn artifact_available(&self, object_id: &ObjectId) -> bool {
            self.called();
            [1, 2, 3, 4]
                .into_iter()
                .any(|id| *object_id == ObjectId([id; 32]))
        }

        fn canonical_sort_key_len(
            &self,
            _: &NonBinaryTextBinding,
            text: &str,
        ) -> Result<usize, CollationResolverError> {
            self.called();
            Ok(text.len())
        }

        fn write_canonical_sort_key(
            &self,
            _: &NonBinaryTextBinding,
            text: &str,
            output: &mut [u8],
        ) -> Result<usize, CollationResolverError> {
            self.called();
            if output.len() != text.len() {
                return Err(CollationResolverError::new(1));
            }
            output.copy_from_slice(text.as_bytes());
            Ok(output.len())
        }

        fn canonical_sort_key_matches(
            &self,
            _: &NonBinaryTextBinding,
            text: &str,
            candidate: &[u8],
        ) -> Result<bool, CollationResolverError> {
            self.called();
            Ok(candidate == text.as_bytes())
        }
    }

    impl TzdbResolver for Resolver {
        fn contains_tzdb(&self, tzdb_oid: &ObjectId) -> bool {
            self.called();
            *tzdb_oid == ObjectId([9; 32])
        }

        fn canonical_utc_offset_seconds(
            &self,
            tzdb_oid: &ObjectId,
            zone_identifier: &str,
            instant_utc_nanos: i128,
        ) -> Option<i32> {
            self.called();
            (*tzdb_oid == ObjectId([9; 32])
                && zone_identifier == "America/New_York"
                && instant_utc_nanos == 1_735_689_600_123_456_789)
                .then_some(-18_000)
        }
    }

    #[test]
    fn admitted_artifact_properties_need_no_resolver_when_only_topology_is_requested() {
        let resolver = Resolver::default();
        let text = CanonicalScalar::Text(
            CanonicalText::new_non_binary(
                "already admitted",
                NonBinaryTextBinding::new(
                    ObjectId([1; 32]),
                    ObjectId([2; 32]),
                    ObjectId([3; 32]),
                    ObjectId([4; 32]),
                ),
                &resolver,
            )
            .unwrap(),
        );
        let timestamp = CanonicalScalar::Timestamp(
            CanonicalTimestamp::zoned(
                1_735_689_600_123_456_789,
                -18_000,
                "America/New_York",
                ObjectId([9; 32]),
                &resolver,
            )
            .unwrap(),
        );
        for value in [
            text.clone().into(),
            CanonicalPropertyValue::List(
                CanonicalList::try_new(vec![text.into(), timestamp.into()]).unwrap(),
            ),
        ] {
            let expected = rows(value);
            let bytes = encode_patch(&expected).unwrap();
            let before = resolver.calls.get();
            let admitted = decode_patch_with_resolver(&bytes, &resolver).unwrap();
            assert_eq!(&*admitted, expected.as_slice());
            assert!(resolver.calls.get() > before);
            assert!(
                decode_patch(&bytes).is_err(),
                "full decode must still require the non-binary text artifacts"
            );
            let after_admission = resolver.calls.get();
            assert_projection(&bytes, &admitted);
            assert_eq!(resolver.calls.get(), after_admission);

            let key = [0x53; 32];
            let namespace = DatabaseSecurityNamespaceId([0x71; 32]);
            let id = VertexPatchVersion(vertex_patch_id(&key, namespace, &bytes));
            let unselected = read_admitted_patch_for_vertex(
                &key,
                namespace,
                &bytes,
                id,
                Some(&resolver),
                VId(u128::MAX),
            )
            .unwrap();
            assert_eq!(resolver.calls.get(), after_admission);
            assert_eq!(unselected[2], admitted[2]);
            assert!(unselected[..2].iter().all(|row| row.props.is_empty()));
            assert!(
                read_admitted_patch_for_vertex(&key, namespace, &bytes, id, None, VId(101),)
                    .is_err(),
                "requested properties still require their pinned artifacts"
            );
            let selected = read_admitted_patch_for_vertex(
                &key,
                namespace,
                &bytes,
                id,
                Some(&resolver),
                VId(101),
            )
            .unwrap();
            assert_eq!(&selected[..2], &admitted[..2]);
            assert!(resolver.calls.get() > after_admission);
        }
    }

    #[test]
    fn skipped_payloads_still_require_complete_framing_and_no_trailing_bytes() {
        for (_, value) in format_values() {
            let bytes = encode_patch(&rows(value)).unwrap();
            for end in 0..bytes.len() {
                assert!(
                    matches!(
                        decode_admitted_patch_topology(&bytes[..end]),
                        Err(VertexPatchError::Truncated { .. })
                    ),
                    "strict prefix {end} of {} bytes must refuse",
                    bytes.len()
                );
                for vid in [VId(101), VId(u128::MAX)] {
                    assert!(matches!(
                        decode_patch_fields(
                            &bytes[..end],
                            None,
                            PatchPropertyAccess::DecodeVertex(vid),
                        ),
                        Err(VertexPatchError::Truncated { .. })
                    ));
                }
            }
            let mut appended = bytes;
            appended.push(0x91);
            assert_eq!(
                decode_admitted_patch_topology(&appended),
                Err(VertexPatchError::TrailingBytes { extra: 1 }),
            );
            assert_eq!(
                decode_patch_fields(&appended, None, PatchPropertyAccess::DecodeVertex(VId(101)),),
                Err(VertexPatchError::TrailingBytes { extra: 1 }),
            );
        }
    }

    #[test]
    fn projected_fields_keep_the_full_decoders_structural_refusals() {
        let expected = rows(CanonicalScalar::Int(7).into());
        let original = encode_patch(&expected).unwrap();
        let second_row = encode_patch(&expected[..1]).unwrap().len();
        // Offsets are the independently specified FGSV framing: 10-byte
        // header; vid u128; birth/creation/retirement u64; label count u32.
        for (at, replacement, error) in [
            (0, b"FGSB".to_vec(), VertexPatchError::NotAVertexPatch),
            (
                4,
                99_u16.to_le_bytes().to_vec(),
                VertexPatchError::UnsupportedFormat { format: 99 },
            ),
            (
                6,
                (MAX_PATCH_ROWS + 1).to_le_bytes().to_vec(),
                VertexPatchError::ImplausibleRowCount {
                    declared: MAX_PATCH_ROWS + 1,
                },
            ),
            (
                34,
                0_u64.to_le_bytes().to_vec(),
                VertexPatchError::CreatedAtZero { at: 0 },
            ),
            (
                42,
                3_u64.to_le_bytes().to_vec(),
                VertexPatchError::RetiredBeforeCreated {
                    at: 0,
                    created_at: CommitSeq(3),
                    retired_at: CommitSeq(3),
                },
            ),
            (
                62,
                2_u64.to_le_bytes().to_vec(),
                VertexPatchError::NonCanonicalLabels { at: 0 },
            ),
            (
                second_row,
                100_u128.to_le_bytes().to_vec(),
                VertexPatchError::NonCanonicalOrder { at: 1 },
            ),
        ] {
            let mut bytes = original.clone();
            bytes[at..at + replacement.len()].copy_from_slice(&replacement);
            assert_eq!(decode_patch(&bytes), Err(error.clone()));
            assert_eq!(decode_admitted_patch_topology(&bytes), Err(error.clone()));
            for (vid, row) in [(VId(101), 0), (VId(u128::MAX), 2)] {
                assert_eq!(
                    decode_patch_fields(&bytes, None, PatchPropertyAccess::DecodeVertex(vid)),
                    Err(error.clone()),
                );
                for property in [None, Some(PropertyKeyId(41))] {
                    assert_eq!(
                        decode_patch_fields(
                            &bytes,
                            None,
                            PatchPropertyAccess::DecodeRow(
                                row,
                                property.map(PropertySelection::one)
                            ),
                        ),
                        Err(error.clone()),
                    );
                }
            }
        }
    }

    #[test]
    fn selected_vertex_still_authenticates_the_complete_patch() {
        let key = [0x53; 32];
        let namespace = DatabaseSecurityNamespaceId([0x71; 32]);
        let mut bytes = encode_patch(&rows(CanonicalScalar::Int(7).into())).unwrap();
        let id = VertexPatchVersion(vertex_patch_id(&key, namespace, &bytes));
        for (key, namespace) in [
            ([0x54; 32], namespace),
            (key, DatabaseSecurityNamespaceId([0x72; 32])),
        ] {
            assert!(matches!(
                read_admitted_patch_for_vertex(&key, namespace, &bytes, id, None, VId(u128::MAX),),
                Err(VertexPatchError::IdentityMismatch { .. })
            ));
        }
        // Change an unrelated row's scalar payload. Selecting another identity
        // must not make the complete keyed-identity check optional.
        bytes[87] ^= 1;
        assert!(matches!(
            read_admitted_patch_for_vertex(&key, namespace, &bytes, id, None, VId(u128::MAX),),
            Err(VertexPatchError::IdentityMismatch { .. })
        ));
    }

    #[test]
    fn selected_properties_match_complete_histories_including_absence_and_null() {
        let key = [0x53; 32];
        let namespace = DatabaseSecurityNamespaceId([0x71; 32]);
        let values = format_values()
            .into_iter()
            .map(|(_, value)| value)
            .chain([CanonicalScalar::Null.into()]);
        for value in values {
            let expected = rows(value);
            let mut birth = expected[0].clone();
            birth.retired_at = None;
            let mut successor = expected[1].clone();
            successor.retired_at = None;
            let encoded: Vec<_> = [
                vec![birth],
                vec![expected[0].clone(), successor],
                vec![expected[1].clone(), expected[2].clone()],
            ]
            .iter()
            .map(|rows| {
                let bytes = encode_patch(rows).unwrap();
                let id = VertexPatchVersion(vertex_patch_id(&key, namespace, &bytes));
                (bytes, id)
            })
            .collect();
            let complete: Vec<_> = encoded
                .iter()
                .map(|(bytes, id)| read_patch(&key, namespace, bytes, *id).unwrap())
                .collect();
            for vid in [VId(0), VId(101), VId(u128::MAX)] {
                for selection in [
                    None,
                    Some(PropertySelection::EMPTY),
                    Some(PropertySelection::one(PropertyKeyId(41))),
                    Some(PropertySelection::one(PropertyKeyId(59))),
                    Some(PropertySelection::one(PropertyKeyId(99))),
                    Some(
                        PropertySelection::try_from_slice(&[
                            PropertyKeyId(59),
                            PropertyKeyId(41),
                            PropertyKeyId(59),
                        ])
                        .unwrap(),
                    ),
                    Some(
                        PropertySelection::try_from_slice(&[
                            PropertyKeyId(u64::MAX),
                            PropertyKeyId(59),
                            PropertyKeyId(99),
                        ])
                        .unwrap(),
                    ),
                ] {
                    for cut in [0, 2, 3, 4, 5, 6, 7, 8, 9, 10, u64::MAX] {
                        let selected: Vec<_> = encoded
                            .iter()
                            .zip(&complete)
                            .map(|((bytes, id), complete)| {
                                let winner = complete
                                    .iter()
                                    .enumerate()
                                    .filter(|(_, row)| row.vid == vid && row.created_at.0 <= cut)
                                    .max_by_key(|(at, row)| (row.created_at, *at))
                                    .map(|(at, _)| at);
                                let selected = match winner {
                                    Some(at) => read_admitted_patch_for_row(
                                        &key, namespace, bytes, *id, None, at, selection,
                                    ),
                                    None => {
                                        read_admitted_patch_topology(&key, namespace, bytes, *id)
                                    }
                                }
                                .unwrap();
                                assert_eq!(span_of_rows(&selected), span_of_rows(complete));
                                assert_eq!(selected.len(), complete.len());
                                for (at, (selected, complete)) in
                                    selected.iter().zip(complete.iter()).enumerate()
                                {
                                    let mut expected = complete.clone();
                                    expected.props.retain(|(candidate, _)| {
                                        winner == Some(at)
                                            && selection
                                                .is_none_or(|keys| keys.contains(*candidate))
                                    });
                                    assert_eq!(*selected, expected);
                                    if let Some(keys) = selection {
                                        assert!(selected.props.len() <= keys.len());
                                    }
                                    if winner != Some(at) {
                                        assert_eq!(selected.props.capacity(), 0);
                                    }
                                }
                                selected
                            })
                            .collect();
                        let mut expected = merge_vertex(&complete, vid, CommitSeq(cut));
                        if let Some(row) = &mut expected {
                            row.props.retain(|(candidate, _)| {
                                selection.is_none_or(|keys| keys.contains(*candidate))
                            });
                        }
                        assert_eq!(
                            merge_vertex(&selected, vid, CommitSeq(cut)),
                            expected,
                            "identity {vid:?}, selection {selection:?}, cut {cut}",
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn filtered_maps_and_present_keys_match_complete_rows_beyond_selected_key_capacity() {
        let key = [0x53; 32];
        let namespace = DatabaseSecurityNamespaceId([0x71; 32]);
        for (_, value) in format_values() {
            let mut expected = rows(value);
            expected[0]
                .props
                .insert(0, (PropertyKeyId(13), CanonicalScalar::Null.into()));
            for at in 0..PropertySelection::CAPACITY + 5 {
                expected[0].props.push((
                    PropertyKeyId(100 + at as u64),
                    CanonicalScalar::Int(at as i64).into(),
                ));
            }
            let bytes = encode_patch(&expected).unwrap();
            let id = VertexPatchVersion(vertex_patch_id(&key, namespace, &bytes));
            let admitted = read_patch(&key, namespace, &bytes, id).unwrap();
            let (topology, ranges) =
                read_admitted_patch_topology_with_ranges(&key, namespace, &bytes, id).unwrap();
            assert_eq!(span_of_rows(&topology), span_of_rows(&admitted));
            for (row, span) in ranges.iter().enumerate() {
                for mode in 0..3 {
                    let visible = |key: PropertyKeyId| match mode {
                        0 => true,
                        1 => key.0 % 2 == 0,
                        _ => false,
                    };
                    let expected_values: Vec<_> = admitted[row]
                        .props
                        .iter()
                        .filter(|(key, _)| visible(*key))
                        .cloned()
                        .collect();
                    let expected_keys: Vec<_> = expected_values
                        .iter()
                        .filter(|(_, value)| {
                            !matches!(value.as_scalar(), Some(CanonicalScalar::Null))
                        })
                        .map(|(key, _)| *key)
                        .collect();
                    let properties = decode_admitted_row_filtered_properties(
                        &bytes[span.clone()],
                        row,
                        &mut |key| visible(key),
                        None,
                    )
                    .unwrap();
                    let keys =
                        decode_admitted_row_property_keys(&bytes[span.clone()], row, &mut |key| {
                            visible(key)
                        })
                        .unwrap();
                    assert_eq!(properties, expected_values);
                    assert_eq!(keys, expected_keys);
                    if mode == 2 {
                        assert_eq!(properties.capacity(), 0);
                        assert_eq!(keys.capacity(), 0);
                    }
                    if row == 0 && mode == 0 {
                        assert!(keys.len() > PropertySelection::CAPACITY);
                    }
                }
                let selected = &bytes[span.clone()];
                for end in 0..selected.len() {
                    assert!(
                        decode_admitted_row_property_keys(&selected[..end], row, &mut |_| false)
                            .is_err()
                    );
                }
                let mut trailing = selected.to_vec();
                trailing.push(0);
                assert!(matches!(
                    decode_admitted_row_property_keys(&trailing, row, &mut |_| false),
                    Err(VertexPatchError::TrailingBytes { .. })
                ));
            }
            assert!(matches!(
                read_admitted_patch_topology_with_ranges(
                    &key,
                    namespace,
                    &bytes,
                    VertexPatchVersion(ObjectId([0; 32])),
                ),
                Err(VertexPatchError::IdentityMismatch { .. })
            ));
        }
    }

    #[test]
    fn complete_keys_skip_nested_artifacts_and_filtered_maps_never_decode_denied_values() {
        let resolver = Resolver::default();
        let bound = CanonicalScalar::Text(
            CanonicalText::new_non_binary(
                "unrequested property value",
                NonBinaryTextBinding::new(
                    ObjectId([1; 32]),
                    ObjectId([2; 32]),
                    ObjectId([3; 32]),
                    ObjectId([4; 32]),
                ),
                &resolver,
            )
            .unwrap(),
        );
        let nested = CanonicalPropertyValue::List(
            CanonicalList::try_new(vec![
                bound.into(),
                CanonicalScalar::bytes(vec![0x71; 4096]).unwrap().into(),
            ])
            .unwrap(),
        );
        let mut expected = rows(nested);
        expected[0]
            .props
            .insert(0, (PropertyKeyId(13), CanonicalScalar::Null.into()));
        let bytes = encode_patch(&expected).unwrap();
        let admitted = decode_patch_with_resolver(&bytes, &resolver).unwrap();
        let (_, ranges) = decode_admitted_patch_topology_with_ranges(&bytes).unwrap();
        let before = resolver.calls.get();
        let properties = decode_admitted_row_filtered_properties(
            &bytes[ranges[0].clone()],
            0,
            &mut |key| key == PropertyKeyId(59),
            Some(&resolver),
        )
        .unwrap();
        assert_eq!(properties, admitted[0].props[2..]);
        assert_eq!(resolver.calls.get(), before);
        assert_eq!(
            decode_admitted_row_property_keys(&bytes[ranges[0].clone()], 0, &mut |_| true,)
                .unwrap(),
            vec![PropertyKeyId(41), PropertyKeyId(59)],
        );
        assert_eq!(resolver.calls.get(), before);
        assert!(
            decode_admitted_row_filtered_properties(
                &bytes[ranges[0].clone()],
                0,
                &mut |_| true,
                None,
            )
            .is_err(),
            "actually requested artifact-bound values still need their resolver",
        );
        let mut malformed = bytes[ranges[0].clone()].to_vec();
        // The first property has one-byte NULL; restate its key in the next
        // header. Even a deny-all projection must reject stored duplicates.
        malformed[17..25].copy_from_slice(&13u64.to_le_bytes());
        assert!(matches!(
            decode_admitted_row_property_keys(&malformed, 0, &mut |_| false),
            Err(VertexPatchError::NonCanonicalProps { at: 0 })
        ));
    }

    #[test]
    fn selected_property_skips_other_values_of_the_same_vertex() {
        let resolver = Resolver::default();
        let bound = CanonicalScalar::Text(
            CanonicalText::new_non_binary(
                "already admitted but not requested",
                NonBinaryTextBinding::new(
                    ObjectId([1; 32]),
                    ObjectId([2; 32]),
                    ObjectId([3; 32]),
                    ObjectId([4; 32]),
                ),
                &resolver,
            )
            .unwrap(),
        );
        let expected = rows(bound.into());
        let bytes = encode_patch(&expected).unwrap();
        let complete = decode_patch_with_resolver(&bytes, &resolver).unwrap();
        let after_admission = resolver.calls.get();
        let key = [0x53; 32];
        let namespace = DatabaseSecurityNamespaceId([0x71; 32]);
        let id = VertexPatchVersion(vertex_patch_id(&key, namespace, &bytes));
        for property in [PropertyKeyId(59), PropertyKeyId(99)] {
            let selected = read_admitted_patch_for_row(
                &key,
                namespace,
                &bytes,
                id,
                None,
                0,
                Some(PropertySelection::one(property)),
            )
            .unwrap();
            assert_eq!(resolver.calls.get(), after_admission);
            for (at, (selected, complete)) in selected.iter().zip(complete.iter()).enumerate() {
                let expected: Vec<_> = complete
                    .props
                    .iter()
                    .filter(|(candidate, _)| at == 0 && *candidate == property)
                    .cloned()
                    .collect();
                assert_eq!(selected.props, expected);
            }
        }
        assert!(
            read_admitted_patch_for_row(
                &key,
                namespace,
                &bytes,
                id,
                None,
                0,
                Some(PropertySelection::one(PropertyKeyId(41))),
            )
            .is_err(),
            "the selected value still requires its real pinned artifacts",
        );
        let selected = read_admitted_patch_for_row(
            &key,
            namespace,
            &bytes,
            id,
            Some(&resolver),
            0,
            Some(PropertySelection::one(PropertyKeyId(41))),
        )
        .unwrap();
        assert_eq!(selected[0].props.as_slice(), &complete[0].props[..1]);
        assert!(resolver.calls.get() > after_admission);
    }

    #[test]
    fn exact_row_payload_skips_superseded_and_future_versions_of_the_same_vertex() {
        let resolver = Resolver::default();
        let bound: CanonicalPropertyValue = CanonicalScalar::Text(
            CanonicalText::new_non_binary(
                "unrequested historical payload",
                NonBinaryTextBinding::new(
                    ObjectId([1; 32]),
                    ObjectId([2; 32]),
                    ObjectId([3; 32]),
                    ObjectId([4; 32]),
                ),
                &resolver,
            )
            .unwrap(),
        )
        .into();
        let mut expected = rows(bound.clone());
        expected[1].props = vec![(PropertyKeyId(41), CanonicalScalar::Int(83).into())];
        expected[2] = VertexRow {
            vid: VId(101),
            birth_ordinal: 17,
            created_at: CommitSeq(9),
            retired_at: None,
            labels: vec![LabelId(29)],
            props: vec![(PropertyKeyId(41), bound)],
        };
        let bytes = encode_patch(&expected).unwrap();
        let key = [0x53; 32];
        let namespace = DatabaseSecurityNamespaceId([0x71; 32]);
        let id = VertexPatchVersion(vertex_patch_id(&key, namespace, &bytes));
        let admitted = read_patch_with_resolver(&key, namespace, &bytes, id, &resolver).unwrap();
        let before = resolver.calls.get();
        assert!(
            read_admitted_patch_for_vertex(&key, namespace, &bytes, id, None, VId(101)).is_err(),
            "the prior identity-wide path reaches an unrequested version's artifacts",
        );
        for property in [None, Some(PropertyKeyId(41)), Some(PropertyKeyId(99))] {
            let selected = read_admitted_patch_for_row(
                &key,
                namespace,
                &bytes,
                id,
                Some(&resolver),
                1,
                property.map(PropertySelection::one),
            )
            .unwrap();
            assert_eq!(resolver.calls.get(), before);
            assert_eq!(span_of_rows(&selected), span_of_rows(&admitted));
            assert!(selected[0].props.is_empty() && selected[2].props.is_empty());
            assert_eq!(selected[0].props.capacity(), 0);
            assert_eq!(selected[2].props.capacity(), 0);
            let mut winner = expected[1].clone();
            winner
                .props
                .retain(|(key, _)| property.is_none_or(|property| *key == property));
            let props_address = selected[1].props.as_ptr();
            let selected = selected.into_iter().nth(1).unwrap();
            assert_eq!(selected, winner);
            assert_eq!(selected.props.as_ptr(), props_address);
        }
        for at in [0, 2] {
            assert!(
                read_admitted_patch_for_row(&key, namespace, &bytes, id, None, at, None).is_err(),
                "an actually selected artifact-bound value keeps its resolver requirement",
            );
        }
    }

    #[test]
    fn selected_properties_keep_complete_framing_key_order_and_authentication() {
        let key = [0x53; 32];
        let namespace = DatabaseSecurityNamespaceId([0x71; 32]);
        let expected = rows(CanonicalScalar::Int(7).into());
        let bytes = encode_patch(&expected).unwrap();
        let id = VertexPatchVersion(vertex_patch_id(&key, namespace, &bytes));
        for keys in [
            PropertySelection::EMPTY,
            PropertySelection::one(PropertyKeyId(41)),
            PropertySelection::one(PropertyKeyId(59)),
            PropertySelection::one(PropertyKeyId(99)),
            PropertySelection::try_from_slice(&[PropertyKeyId(59), PropertyKeyId(41)]).unwrap(),
        ] {
            let access = PatchPropertyAccess::DecodeRow(0, Some(keys));
            for end in 0..bytes.len() {
                assert!(matches!(
                    decode_patch_fields(&bytes[..end], None, access),
                    Err(VertexPatchError::Truncated { .. }),
                ));
            }
            let mut appended = bytes.clone();
            appended.push(0x91);
            assert_eq!(
                decode_patch_fields(&appended, None, access),
                Err(VertexPatchError::TrailingBytes { extra: 1 }),
            );
            // Header + fixed row fields + two labels + property count.
            let first_key = 10 + 16 + 8 + 8 + 8 + 4 + 2 * 8 + 4;
            let second_key = first_key
                + 8
                + 4
                + encode_property_value(0, &expected[0].props[0].1)
                    .unwrap()
                    .len();
            let mut duplicate = bytes.clone();
            duplicate[second_key..second_key + 8].copy_from_slice(&41_u64.to_le_bytes());
            assert_eq!(
                decode_patch_fields(&duplicate, None, access),
                Err(VertexPatchError::NonCanonicalProps { at: 0 }),
            );
            let mut changed = bytes.clone();
            // Authentication still covers a second property's value, even
            // when the requested key is the first property or is absent.
            changed[second_key + 8 + 4 + 1] ^= 1;
            assert!(matches!(
                read_admitted_patch_for_row(&key, namespace, &changed, id, None, 0, Some(keys),),
                Err(VertexPatchError::IdentityMismatch { .. }),
            ));
            for (wrong_key, wrong_namespace) in [
                ([0x54; 32], namespace),
                (key, DatabaseSecurityNamespaceId([0x72; 32])),
            ] {
                assert!(matches!(
                    read_admitted_patch_for_row(
                        &wrong_key,
                        wrong_namespace,
                        &bytes,
                        id,
                        None,
                        0,
                        Some(keys),
                    ),
                    Err(VertexPatchError::IdentityMismatch { .. }),
                ));
            }
        }
    }

    #[test]
    #[ignore = "paired live identity-wide/winner-row codec measurement; run explicitly"]
    fn benchmark_historical_vertex_winner_decode() {
        use std::hint::black_box;
        use std::time::Instant;

        let key = [0x53; 32];
        let namespace = DatabaseSecurityNamespaceId([0x71; 32]);
        let rounds = 7;
        let reads = 256;
        for versions in [1, 4, 16] {
            for values in [0, 48] {
                let rows: Vec<_> = (0..versions)
                    .map(|at| VertexRow {
                        vid: VId(101),
                        birth_ordinal: 1,
                        created_at: CommitSeq(at as u64 + 1),
                        retired_at: (at + 1 < versions).then_some(CommitSeq(at as u64 + 2)),
                        labels: vec![],
                        props: if values == 0 {
                            Vec::new()
                        } else {
                            vec![(
                                PropertyKeyId(1),
                                CanonicalPropertyValue::List(
                                    CanonicalList::try_new(
                                        (0..values)
                                            .map(|item| {
                                                CanonicalScalar::Int(item + at as i64).into()
                                            })
                                            .collect(),
                                    )
                                    .unwrap(),
                                ),
                            )]
                        },
                    })
                    .collect();
                let bytes = encode_patch(&rows).unwrap();
                assert!(bytes.len() as u64 <= crate::store::MAX_STORED_OBJECT_BYTES);
                let id = VertexPatchVersion(vertex_patch_id(&key, namespace, &bytes));
                let cut = CommitSeq(versions as u64);
                let mut times = [Vec::new(), Vec::new()];
                for round in 0..rounds {
                    let mut outputs = [Vec::new(), Vec::new()];
                    for which in [round % 2, 1 - round % 2] {
                        let start = Instant::now();
                        for _ in 0..reads {
                            let value = if which == 0 {
                                let decoded = read_admitted_patch_for_vertex(
                                    &key,
                                    namespace,
                                    black_box(&bytes),
                                    id,
                                    None,
                                    VId(101),
                                )
                                .unwrap();
                                decoded.iter().find(|row| row.visible_at(cut)).cloned()
                            } else if versions == 1 {
                                // This fixture has one routed patch. Its
                                // admitted one-row bound proves uniqueness,
                                // so the public point reader keeps one parse.
                                read_admitted_patch_for_vertex(
                                    &key,
                                    namespace,
                                    black_box(&bytes),
                                    id,
                                    None,
                                    VId(101),
                                )
                                .unwrap()
                                .into_iter()
                                .next()
                            } else {
                                let topology = read_admitted_patch_topology(
                                    &key,
                                    namespace,
                                    black_box(&bytes),
                                    id,
                                )
                                .unwrap();
                                let winner = topology
                                    .iter()
                                    .enumerate()
                                    .filter(|(_, row)| row.created_at <= cut)
                                    .max_by_key(|(at, row)| (row.created_at, *at))
                                    .map(|(at, _)| at)
                                    .unwrap();
                                drop(topology);
                                read_admitted_patch_for_row(
                                    &key, namespace, &bytes, id, None, winner, None,
                                )
                                .unwrap()
                                .into_iter()
                                .nth(winner)
                            };
                            outputs[which].push(black_box(value));
                        }
                        times[which].push(start.elapsed().as_nanos());
                    }
                    assert_eq!(outputs[0], outputs[1]);
                    assert!(outputs[0].iter().all(|row| row.as_ref() == rows.last()));
                }
                for samples in &mut times {
                    samples.sort_unstable();
                }
                eprintln!(
                    "historical_vertex_winner_codec versions={versions} values={values} bytes={} reads={reads} rounds={rounds} identity_wide_ns={} winner_row_ns={}",
                    bytes.len(),
                    times[0][rounds / 2],
                    times[1][rounds / 2],
                );
            }
        }
    }

    #[test]
    #[ignore = "paired actual full/selected patch read measurement; run explicitly"]
    fn benchmark_selected_vertex_patch_reads() {
        use std::hint::black_box;
        use std::time::Instant;

        let key = [0x53; 32];
        let namespace = DatabaseSecurityNamespaceId([0x71; 32]);
        let rounds = 9;
        let reads = 256;
        for (count, payload_bytes) in [(1, 2048), (16, 256), (128, 0)] {
            for property_kind in ["none", "scalar", "list"] {
                let rows: Vec<_> = (0..count)
                    .map(|at| VertexRow {
                        vid: VId((1_u128 << 127) | at as u128),
                        birth_ordinal: at as u64,
                        created_at: CommitSeq(3),
                        retired_at: None,
                        labels: vec![],
                        props: match property_kind {
                            "none" => Vec::new(),
                            "scalar" => {
                                vec![(PropertyKeyId(1), CanonicalScalar::Int(at as i64).into())]
                            }
                            _ => vec![(
                                PropertyKeyId(1),
                                CanonicalPropertyValue::List(
                                    CanonicalList::try_new(vec![
                                        CanonicalScalar::Int(at as i64).into(),
                                        CanonicalScalar::bytes(vec![0xa5; payload_bytes])
                                            .unwrap()
                                            .into(),
                                    ])
                                    .unwrap(),
                                ),
                            )],
                        },
                    })
                    .collect();
                let bytes = encode_patch(&rows).unwrap();
                assert!(bytes.len() as u64 <= crate::store::MAX_STORED_OBJECT_BYTES);
                let id = VertexPatchVersion(vertex_patch_id(&key, namespace, &bytes));
                let mut times = [Vec::new(), Vec::new()];
                for round in 0..rounds {
                    let mut outputs = [Vec::new(), Vec::new()];
                    for which in [round % 2, 1 - round % 2] {
                        let start = Instant::now();
                        for read in 0..reads {
                            let vid = rows[(read * 53) % count].vid;
                            let decoded = if which == 0 {
                                read_patch(&key, namespace, black_box(&bytes), id)
                            } else {
                                read_admitted_patch_for_vertex(
                                    &key,
                                    namespace,
                                    black_box(&bytes),
                                    id,
                                    None,
                                    vid,
                                )
                            }
                            .unwrap();
                            let winner = decoded.iter().find(|row| row.vid == vid).cloned();
                            outputs[which].push(black_box(winner));
                        }
                        times[which].push(start.elapsed().as_nanos());
                    }
                    assert_eq!(outputs[0], outputs[1]);
                }
                eprintln!(
                    "selected_vertex_patch rows={count} properties={property_kind} bytes={} reads={reads} rounds={rounds} full_ns={:?} selected_ns={:?}",
                    bytes.len(),
                    times[0],
                    times[1],
                );
                for samples in &mut times {
                    samples.sort_unstable();
                }
                eprintln!(
                    "selected_vertex_patch_median rows={count} properties={property_kind} full_ns={} selected_ns={}",
                    times[0][rounds / 2],
                    times[1][rounds / 2],
                );
            }
        }
    }

    #[test]
    fn ordinary_decode_still_checks_property_contents_and_exact_format_profile() {
        let mut bytes = encode_patch(&rows(CanonicalScalar::Int(7).into())).unwrap();
        // The first property starts after the row's two labels, property
        // count, eight-byte key and four-byte payload length.
        bytes[86] = 0xff;
        assert!(matches!(
            decode_patch(&bytes),
            Err(VertexPatchError::ScalarDecode { at: 0, .. })
        ));
        let (_, temporal) = format_values().remove(1);
        let mut bytes = encode_patch(&rows(temporal)).unwrap();
        bytes[4..6].copy_from_slice(&VERTEX_PATCH_FORMAT_V2.to_le_bytes());
        assert_eq!(
            decode_patch(&bytes),
            Err(VertexPatchError::FormatMismatch {
                format: VERTEX_PATCH_FORMAT_V2,
                required: VERTEX_PATCH_FORMAT_V3,
            })
        );
    }
}
