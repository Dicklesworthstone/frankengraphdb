//! Read requests shared by Beacon's database adapters. These are in-memory
//! plans, not durable index definitions, authority grants or certificates.
//!
//! Property/label keys stay generic so this search crate does not acquire a
//! storage dependency. The embedded adapter instantiates them with the native
//! PropertyKeyId/LabelId types. Coordinate ORDER is semantic and never sorted.

use fgdb_types::{CanonicalPropertyValue, CanonicalScalar, CommitSeq, VId};

/// A stored property value that is scalar NULL or absent. A List or Map
/// (fgdb-k3nub) is present and must match the selected projection's value kind.
fn is_null(value: Option<&CanonicalPropertyValue>) -> bool {
    matches!(
        value,
        None | Some(CanonicalPropertyValue::Scalar(CanonicalScalar::Null))
    )
}

use crate::{
    BeaconError, BooleanTextQuery, ExactHybridHit, ExactHybridQuery, IndexConfig, IndexDocument,
    IndexSnapshot, Neighbor, TextHit, TextMatch, VectorSearch, WorkControl,
};

mod numeric;

/// Explicit stored-property projection. Missing/null text omits that lane;
/// ANY missing/null coordinate omits the vector lane. A missing/null packed
/// or list property also omits the vector lane. A present wrong-typed value
/// refuses the read. Absent lanes are never filled with synthetic zeros.
///
/// Numeric coordinates round once to the nearest f32 by default
/// (`CoordinatesRoundedF32`, fgdb-ekic6); exact admission requires the explicit
/// `Coordinates` encoding. Stored values are never changed. Repeated keys
/// deliberately repeat coordinates. A caller must mask keys BEFORE resolving
/// their values. `encoding` says how the vector keys hold coordinates.
#[derive(Clone, Debug)]
pub struct Projection<K> {
    pub text: Option<K>,
    pub vector: Vec<K>,
    pub encoding: VectorEncoding,
}

/// How a vector projection's keys hold its coordinates. Part of the index
/// definition: the same bytes under another encoding are another vector.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum VectorEncoding {
    /// One key per coordinate, each an integer or float exactly
    /// representable as f32; any other value refuses the read. The explicit
    /// exact opt-in (`coordinates`); it was the default before fgdb-ekic6.
    Coordinates,
    /// Exactly one key whose value is a byte string of `dimensions`
    /// little-endian IEEE-754 binary32 values (4 bytes each), every one
    /// finite: an embedding stored as one property. Any other length or a
    /// non-byte value refuses the read rather than truncating or padding.
    PackedF32Le,
    /// One key per coordinate, rounded once to the nearest binary32 (ties to
    /// even), the default. Integers and finite binary64 values use Rust's
    /// numeric cast, as `hybrid.search` query vectors do; exact decimals parse
    /// directly to f32, without an intervening binary64 rounding. Overflow and
    /// nonfinite input refuse. Underflow to a subnormal or signed zero is allowed.
    /// Search distances are over these projected f32s, not the original values.
    /// Every value `Coordinates` admits projects to the same f32 here.
    #[default]
    CoordinatesRoundedF32,
    /// Exactly one key holding a List of `dimensions` numeric scalar values,
    /// in coordinate order. Each integer, finite binary64 or decimal uses the
    /// same once-rounded f32 projection as `CoordinatesRoundedF32`. A wrong
    /// length, null cell, nested collection or nonnumeric cell refuses the
    /// read. A missing or scalar NULL property omits the whole vector lane.
    ListRoundedF32,
}

impl<K> Projection<K> {
    /// Whether the vector keys can supply exactly `dimensions` coordinates.
    #[must_use]
    pub fn fits(&self, dimensions: usize) -> bool {
        match self.encoding {
            VectorEncoding::Coordinates | VectorEncoding::CoordinatesRoundedF32 => {
                self.vector.len() == dimensions
            }
            VectorEncoding::PackedF32Le | VectorEncoding::ListRoundedF32 => {
                self.vector.len() == 1 && dimensions > 0
            }
        }
    }
}

/// One allowance covers source traversal, scalar projection, construction,
/// search, and final return. Scratch entries count source admission events,
/// not RSS; staging rows count borrowed historical winners, not copied rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadPolicy {
    pub max_work_units: usize,
    pub max_source_scratch: usize,
    pub max_staging_rows: usize,
    pub max_result_rows: usize,
}

impl Default for ReadPolicy {
    fn default() -> Self {
        Self {
            max_work_units: 100_000_000,
            max_source_scratch: 100_000,
            max_staging_rows: 100_000,
            max_result_rows: 100_000,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ReadOptions<K, L> {
    pub as_of: Option<CommitSeq>,
    pub vertex_label: Option<L>,
    pub projection: Projection<K>,
    pub index: IndexConfig,
    pub policy: ReadPolicy,
}

impl<K, L> ReadOptions<K, L> {
    #[must_use]
    pub fn text(property: K) -> Self {
        Self {
            as_of: None,
            vertex_label: None,
            projection: Projection {
                text: Some(property),
                vector: Vec::new(),
                encoding: VectorEncoding::default(),
            },
            index: IndexConfig::default(),
            policy: ReadPolicy::default(),
        }
    }

    /// Disable unused lanes before validation or source access. A text-only
    /// request must not observe invalid, expensive or unauthorized vectors.
    pub fn config_for(&self, query: Search<'_>) -> Result<IndexConfig, BeaconError> {
        let (vector, text) = query.lanes();
        let mut config = self.index.clone();
        if !vector {
            config.vector = None;
        }
        if !text {
            config.text = None;
        }
        config.validate()?;
        if text && (config.text.is_none() || self.projection.text.is_none()) {
            return Err(BeaconError::InvalidConfig(
                "text search needs a text property and lane",
            ));
        }
        if vector {
            let vector = config
                .vector
                .as_ref()
                .ok_or(BeaconError::Disabled("vector"))?;
            if !self.projection.fits(vector.dimensions) {
                return Err(BeaconError::InvalidConfig(
                    "vector properties must match dimensions",
                ));
            }
        }
        if query.k() > self.policy.max_result_rows {
            return Err(BeaconError::ResourceLimit {
                resource: "result rows",
                limit: self.policy.max_result_rows,
            });
        }
        Ok(config)
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Search<'a> {
    Text {
        query: &'a str,
        k: usize,
        mode: TextMatch,
    },
    /// Exact-token clauses over one text projection. All clauses share the
    /// configured query limits and the admitted corpus's BM25 statistics.
    /// This is text retrieval; Boolean clauses do not imply hybrid fusion.
    BooleanText {
        query: BooleanTextQuery<'a>,
        k: usize,
    },
    Vector {
        query: &'a [f32],
        k: usize,
        mode: VectorSearch,
    },
    /// Exact rational fusion of the requested candidate sets; NOT an
    /// exhaustive hybrid answer or an AnswerContract::Exact certificate.
    Hybrid(ExactHybridQuery<'a>),
}

impl Search<'_> {
    #[must_use]
    pub fn k(self) -> usize {
        match self {
            Self::Text { k, .. } | Self::BooleanText { k, .. } | Self::Vector { k, .. } => k,
            Self::Hybrid(query) => query.k,
        }
    }

    #[must_use]
    pub fn lanes(self) -> (bool, bool) {
        match self {
            Self::Text { .. } | Self::BooleanText { .. } => (false, true),
            Self::Vector { .. } => (true, false),
            Self::Hybrid(query) => (
                query.profile.vector_weight() != 0,
                query.profile.text_weight() != 0,
            ),
        }
    }

    /// Validate native query parameters before reading the corpus. No search
    /// mode changes here: exact/approximate selection remains caller-owned.
    pub fn validate(
        self,
        config: &IndexConfig,
        work: &mut dyn WorkControl,
    ) -> Result<(), BeaconError> {
        work.charge(1)?;
        let vector = |query: &[f32], mode, work: &mut dyn WorkControl| {
            config
                .vector
                .as_ref()
                .ok_or(BeaconError::Disabled("vector"))?
                .validate_vector(query, work)?;
            if matches!(mode, VectorSearch::Approximate { ef_search: 0 }) {
                return Err(BeaconError::InvalidQuery("ef_search must be positive"));
            }
            Ok(())
        };
        match self {
            Self::Vector { query, mode, .. } => vector(query, mode, work),
            Self::Text { .. } | Self::BooleanText { .. } => Ok(()),
            Self::Hybrid(query) => {
                query.validate_text_selection()?;
                let (v, t) = self.lanes();
                let count = u64::from(query.vector_candidates) * u64::from(v)
                    + u64::from(query.text_candidates) * u64::from(t);
                if query.k as u128 > u128::from(count) {
                    return Err(BeaconError::InvalidQuery(
                        "RRF k exceeds active candidate depths",
                    ));
                }
                if v && query.vector_candidates != 0 {
                    vector(query.vector, query.vector_mode, work)?;
                }
                if let Some(clauses) = query.boolean_text
                    && t
                {
                    // Validate the complete Boolean profile before corpus
                    // admission, even with zero candidates or result rows.
                    // All clauses share the ordinary analyzer's limits and
                    // this caller's work/scratch control.
                    crate::bm25::boolean::AnalyzedBooleanQuery::prepare(
                        clauses,
                        config.text.as_ref().ok_or(BeaconError::Disabled("text"))?,
                        work,
                    )?;
                }
                Ok(())
            }
        }
    }

    pub fn execute(
        self,
        snapshot: &IndexSnapshot,
        work: &mut dyn WorkControl,
    ) -> Result<Rows, BeaconError> {
        self.execute_filtered(snapshot, |_| true, work)
    }

    /// Apply a stable result predicate inside each native candidate search,
    /// before source depths, rank assignment, and final top-k. Filtering an
    /// already-truncated `Rows` value can otherwise lose valid matches.
    ///
    /// This is not authorization: the snapshot must already contain only the
    /// admitted corpus, including its statistics and index topology. A result
    /// predicate does not change BM25 corpus statistics or make ANN exact.
    /// The native search mode and the caller's work allowance are preserved;
    /// failures expose no partial `Rows` value.
    pub fn execute_filtered(
        self,
        snapshot: &IndexSnapshot,
        eligible: impl Fn(VId) -> bool,
        work: &mut dyn WorkControl,
    ) -> Result<Rows, BeaconError> {
        match self {
            Self::Text { query, k, mode } => snapshot
                .text_search(query, k, mode, eligible, work)
                .map(Rows::Text),
            Self::BooleanText { query, k } => snapshot
                .text_search_boolean(query, k, eligible, work)
                .map(Rows::Text),
            Self::Vector { query, k, mode } => snapshot
                .knn(query, k, mode, eligible, work)
                .map(Rows::Vector),
            Self::Hybrid(query) => snapshot
                .hybrid_search_exact_fusion(query, eligible, work)
                .map(Rows::Hybrid),
        }
    }
}

/// Only search hits leave an execution; private corpus statistics and index
/// topology are not returned. Raw scores retain their native numeric domains.
#[derive(Clone, Debug, PartialEq)]
pub enum Rows {
    Text(Vec<TextHit>),
    Vector(Vec<Neighbor>),
    Hybrid(Vec<ExactHybridHit>),
}

impl Rows {
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Text(rows) => rows.len(),
            Self::Vector(rows) => rows.len(),
            Self::Hybrid(rows) => rows.len(),
        }
    }
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Keep native read/frontier and interruption causes instead of flattening
/// them to an index failure. Warden adapters use their typed QueryError as C.
#[derive(Debug)]
pub enum ReadError<R, C> {
    Read(R),
    Interrupted(C),
    Index(BeaconError),
}
impl<R: core::fmt::Display, C: core::fmt::Display> core::fmt::Display for ReadError<R, C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Read(e) => e.fmt(f),
            Self::Interrupted(e) => e.fmt(f),
            Self::Index(e) => e.fmt(f),
        }
    }
}
impl<R: core::error::Error + 'static, C: core::error::Error + 'static> core::error::Error
    for ReadError<R, C>
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Read(e) => Some(e),
            Self::Interrupted(e) => Some(e),
            Self::Index(e) => Some(e),
        }
    }
}

impl<K: Copy> Projection<K> {
    /// Resolve one selected historical row, under an already narrowed key
    /// resolver. Copy at most one document at a time; the builder owns totals.
    pub fn project<'a>(
        &self,
        id: VId,
        config: &IndexConfig,
        mut property: impl FnMut(K) -> Option<&'a CanonicalPropertyValue>,
        work: &mut dyn WorkControl,
    ) -> Result<IndexDocument, BeaconError> {
        work.charge(1)?;
        let text = if config.text.is_some() {
            match self.text.and_then(&mut property) {
                None | Some(CanonicalPropertyValue::Scalar(CanonicalScalar::Null)) => None,
                Some(CanonicalPropertyValue::Scalar(CanonicalScalar::Text(text))) => {
                    let text = text.as_str();
                    if text.len() > config.max_text_bytes {
                        return Err(BeaconError::ResourceLimit {
                            resource: "staged text bytes",
                            limit: config.max_text_bytes,
                        });
                    }
                    work.charge(text.len())?;
                    let mut owned = String::new();
                    owned.try_reserve_exact(text.len()).map_err(|_| {
                        BeaconError::ResourceLimit {
                            resource: "text allocation",
                            limit: config.max_text_bytes,
                        }
                    })?;
                    owned.push_str(text);
                    Some(owned)
                }
                Some(_) => {
                    return Err(BeaconError::InvalidQuery(
                        "indexed text property must be text",
                    ));
                }
            }
        } else {
            None
        };
        let vector = if let Some(vector) = &config.vector {
            if !self.fits(vector.dimensions) {
                return Err(BeaconError::InvalidConfig(
                    "vector properties must match dimensions",
                ));
            }
            if vector.dimensions > config.max_vector_values {
                return Err(BeaconError::ResourceLimit {
                    resource: "staged vector values",
                    limit: config.max_vector_values,
                });
            }
            match self.encoding {
                VectorEncoding::PackedF32Le => {
                    return packed(id, text, self.vector[0], vector.dimensions, property, work);
                }
                VectorEncoding::ListRoundedF32 => {
                    return numeric_list(
                        id,
                        text,
                        self.vector[0],
                        vector.dimensions,
                        property,
                        work,
                    );
                }
                VectorEncoding::Coordinates | VectorEncoding::CoordinatesRoundedF32 => {}
            }
            // Establish completeness before validating any coordinate. An
            // absent (including capability-masked) lane is uniformly absent.
            let mut complete = true;
            for &key in &self.vector {
                work.charge(1)?;
                if is_null(property(key)) {
                    complete = false;
                }
            }
            if complete {
                let mut values = Vec::new();
                values.try_reserve_exact(self.vector.len()).map_err(|_| {
                    BeaconError::ResourceLimit {
                        resource: "vector allocation",
                        limit: config.max_vector_values,
                    }
                })?;
                for &key in &self.vector {
                    work.charge(1)?;
                    let value = match property(key) {
                        Some(CanonicalPropertyValue::Scalar(value))
                            if self.encoding == VectorEncoding::CoordinatesRoundedF32 =>
                        {
                            numeric::rounded(value, work)?
                        }
                        Some(CanonicalPropertyValue::Scalar(CanonicalScalar::Int(value))) => {
                            let narrowed = *value as f32;
                            if narrowed as i128 != i128::from(*value) {
                                return Err(BeaconError::InvalidQuery(
                                    "vector integer is not exactly representable as f32",
                                ));
                            }
                            narrowed
                        }
                        Some(CanonicalPropertyValue::Scalar(CanonicalScalar::Float(value))) => {
                            let value = value.get();
                            let narrowed = value as f32;
                            if !narrowed.is_finite() || f64::from(narrowed) != value {
                                return Err(BeaconError::InvalidQuery(
                                    "vector float is not finite exact f32",
                                ));
                            }
                            narrowed
                        }
                        _ => {
                            return Err(BeaconError::InvalidQuery(
                                "vector coordinates must be integers or floats",
                            ));
                        }
                    };
                    values.push(value);
                }
                Some(values)
            } else {
                None
            }
        } else {
            None
        };
        work.charge(1)?;
        Ok(IndexDocument { id, vector, text })
    }
}

/// The document of a packed-vector projection: one byte-string value holding
/// exactly `dimensions` little-endian binary32 coordinates.
fn packed<'a, K>(
    id: VId,
    text: Option<String>,
    key: K,
    dimensions: usize,
    mut property: impl FnMut(K) -> Option<&'a CanonicalPropertyValue>,
    work: &mut dyn WorkControl,
) -> Result<IndexDocument, BeaconError> {
    work.charge(1)?;
    let vector = match property(key) {
        // An absent (including capability-masked) vector omits the lane.
        None | Some(CanonicalPropertyValue::Scalar(CanonicalScalar::Null)) => None,
        Some(CanonicalPropertyValue::Scalar(CanonicalScalar::Bytes(bytes))) => {
            let bytes = bytes.as_slice();
            if dimensions.checked_mul(4) != Some(bytes.len()) {
                return Err(BeaconError::InvalidQuery(
                    "packed vector byte length is not 4 * dimensions",
                ));
            }
            work.charge(dimensions)?;
            let mut values = Vec::new();
            values
                .try_reserve_exact(dimensions)
                .map_err(|_| BeaconError::ResourceLimit {
                    resource: "vector allocation",
                    limit: dimensions,
                })?;
            for chunk in bytes.as_chunks::<4>().0 {
                let value = f32::from_le_bytes(*chunk);
                if !value.is_finite() {
                    return Err(BeaconError::InvalidQuery(
                        "packed vector coordinate is not finite",
                    ));
                }
                values.push(value);
            }
            Some(values)
        }
        Some(_) => {
            return Err(BeaconError::InvalidQuery(
                "a packed vector property must be a byte string",
            ));
        }
    };
    work.charge(1)?;
    Ok(IndexDocument { id, vector, text })
}

/// One stored numeric List is one embedding. Projection happens only after
/// the caller's resolver has applied property visibility. Reserve the entire
/// coordinate allowance before allocation or inspecting individual cells.
fn numeric_list<'a, K>(
    id: VId,
    text: Option<String>,
    key: K,
    dimensions: usize,
    mut property: impl FnMut(K) -> Option<&'a CanonicalPropertyValue>,
    work: &mut dyn WorkControl,
) -> Result<IndexDocument, BeaconError> {
    work.charge(1)?;
    let vector = match property(key) {
        None | Some(CanonicalPropertyValue::Scalar(CanonicalScalar::Null)) => None,
        Some(CanonicalPropertyValue::List(list)) => {
            if list.len() != dimensions {
                return Err(BeaconError::InvalidQuery(
                    "vector list length must match dimensions",
                ));
            }
            work.charge(dimensions)?;
            let mut values = Vec::new();
            values
                .try_reserve_exact(dimensions)
                .map_err(|_| BeaconError::ResourceLimit {
                    resource: "vector allocation",
                    limit: dimensions,
                })?;
            for value in list.values() {
                let CanonicalPropertyValue::Scalar(value) = value else {
                    return Err(BeaconError::InvalidQuery(
                        "vector list coordinates must be numeric scalars",
                    ));
                };
                values.push(numeric::rounded(value, work)?);
            }
            Some(values)
        }
        Some(_) => {
            return Err(BeaconError::InvalidQuery(
                "a list vector property must be a numeric list",
            ));
        }
    };
    work.charge(1)?;
    Ok(IndexDocument { id, vector, text })
}

#[cfg(test)]
mod filtered_search_tests {
    use super::*;
    use crate::{BeaconIndex, DistanceMetric, ExactRrfProfile, HnswConfig, WorkBudget};

    fn index() -> IndexSnapshot {
        BeaconIndex::build(
            IndexConfig {
                vector: Some(HnswConfig::new(1, DistanceMetric::SquaredEuclidean)),
                ..IndexConfig::default()
            },
            [
                IndexDocument {
                    id: VId(1),
                    vector: Some(vec![0.0]),
                    text: Some("red".into()),
                },
                IndexDocument {
                    id: VId(2),
                    vector: Some(vec![1.0]),
                    text: Some("red".into()),
                },
            ],
            &mut WorkBudget::new(100_000),
        )
        .unwrap()
        .snapshot()
    }

    fn queries() -> [Search<'static>; 4] {
        [
            Search::Text {
                query: "red",
                k: 1,
                mode: TextMatch::Any,
            },
            Search::BooleanText {
                query: BooleanTextQuery {
                    required: "red",
                    ..BooleanTextQuery::default()
                },
                k: 1,
            },
            Search::Vector {
                query: &[0.0],
                k: 1,
                mode: VectorSearch::Exact,
            },
            Search::Hybrid(ExactHybridQuery {
                vector: &[0.0],
                text: "red",
                boolean_text: None,
                k: 1,
                vector_candidates: 1,
                text_candidates: 1,
                vector_mode: VectorSearch::Exact,
                text_mode: TextMatch::Any,
                profile: ExactRrfProfile::default(),
            }),
        ]
    }

    fn ids(rows: &Rows) -> Vec<VId> {
        match rows {
            Rows::Text(rows) => rows.iter().map(|hit| hit.id).collect(),
            Rows::Vector(rows) => rows.iter().map(|hit| hit.id).collect(),
            Rows::Hybrid(rows) => rows.iter().map(|hit| hit.id).collect(),
        }
    }

    #[test]
    fn all_read_variants_select_eligible_candidates_before_their_limits() {
        let snapshot = index();
        for query in queries() {
            let unfiltered = query
                .execute(&snapshot, &mut WorkBudget::new(100_000))
                .unwrap();
            assert_eq!(ids(&unfiltered), [VId(1)]);
            let filtered = query
                .execute_filtered(&snapshot, |id| id == VId(2), &mut WorkBudget::new(100_000))
                .unwrap();
            assert_eq!(ids(&filtered), [VId(2)]);
            if let Rows::Hybrid(hits) = filtered {
                assert_eq!(hits[0].vector_rank, std::num::NonZeroU32::new(1));
                assert_eq!(hits[0].text_rank, std::num::NonZeroU32::new(1));
                assert_eq!(hits[0].score.numerator(), 2);
                assert_eq!(hits[0].score.denominator(), 61);
            }
        }
    }

    #[test]
    fn rejecting_every_candidate_returns_an_empty_native_result() {
        let snapshot = index();
        for query in queries() {
            assert!(
                query
                    .execute_filtered(&snapshot, |_| false, &mut WorkBudget::new(100_000))
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[derive(Default)]
    struct Count(usize);
    impl WorkControl for Count {
        fn charge(&mut self, units: usize) -> Result<(), BeaconError> {
            self.0 += units;
            Ok(())
        }
    }

    #[test]
    fn every_native_work_cut_refuses_without_a_partial_result() {
        let snapshot = index();
        for query in queries() {
            let mut count = Count::default();
            let expected = query
                .execute_filtered(&snapshot, |id| id == VId(2), &mut count)
                .unwrap();
            for units in 0..count.0 {
                assert_eq!(
                    query
                        .execute_filtered(
                            &snapshot,
                            |id| id == VId(2),
                            &mut WorkBudget::new(units),
                        )
                        .unwrap_err(),
                    BeaconError::WorkBudgetExceeded
                );
            }
            assert_eq!(
                query
                    .execute_filtered(&snapshot, |id| id == VId(2), &mut WorkBudget::new(count.0),)
                    .unwrap(),
                expected
            );
        }
    }
}
