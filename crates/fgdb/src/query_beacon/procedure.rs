//! `CALL hybrid.search(name => value, ...) YIELD node, score, ...`: Beacon's
//! exact reciprocal-rank retrieval as the procedure source of a native read,
//! so GraphRAG retrieval composes with the rest of the statement
//! (`YIELD node, score RETURN node.name, score`) at the read's own snapshot.
//!
//! The corpus is the EXPLICIT projection the arguments name, exactly as the
//! CLI's `search` flags do: `text` over `text_property` (BM25, `text_match`
//! any/all/phrase/prefix/prefix-all/fuzzy1/fuzzy2/fuzzy1-all/fuzzy2-all, `max_expansions`),
//! or exact-token Boolean `text_required`/`text_optional`/`text_excluded`
//! clauses with `text_minimum_optional`. Boolean clauses share the ordinary
//! analyzer and query limits and replace `text`/`text_match`/`max_expansions`.
//! They constrain the text lane only; vector and graph candidates still fuse
//! independently, and `eligible` remains the all-lane endpoint restriction.
//! `vector` over one `vector_properties` entry per coordinate, or over one
//! `vector_property` holding the whole embedding as packed little-endian f32
//! bytes, or a numeric List with explicit `vector_encoding => 'list-rounded'`
//! (`metric`
//! l2/cosine/dot, exact unless `ann` gives the HNSW `ef_search`), restricted
//! to `label` when given. Numeric properties round once to the nearest f32 by
//! default (`vector_encoding => 'coordinates-rounded'`: finite integers, floats
//! and decimals; fgdb-ekic6); `vector_encoding => 'coordinates'` opts into exact
//! f32 admission, which refuses any other value. The original properties are
//! unchanged.
//! `seeds` with an explicit nonnegative `max_hops`
//! enable the graph lane (`relation`, `direction` out/in/both, `include_seeds`,
//! `graph_candidates`, `graph_weight`). Seeds may be the ONLY retrieval input:
//! that path reads topology without projecting properties or creating an index.
//! Zero hops with include_seeds returns admitted seeds, including isolates,
//! without scanning edges. Schema names resolve at prepare time (`fgdb_gql`
//! symbol arguments), so a prepared call never re-resolves.
//!
//! Native calls also accept `eligible => [vertex, ...]` (vertices
//! or nonnegative integer IDs). This restricts RESULT endpoints before every
//! candidate limit, not corpus statistics, authorization or transit vertices.
//! NULL/omission is unrestricted; an empty list selects no results. Preparation
//! and membership checks spend the statement's existing work/scratch allowance.
//! Transaction reads apply the same restriction to the canonical staged
//! overlay, retaining the whole observed corpus and graph dependencies.
//!
//! Every requested lane is fused by exact RRF (`fusion => 'RRF'`, the only
//! profile; `vector_weight`/`text_weight` default 1, rank constant 60), so
//! `score` always means the same thing: the fused Decimal score. Each lane's
//! own rank and score are separate outputs, null where that lane did not
//! return the vertex. Rows arrive best first, ties by ascending vertex.
//!
//! Immutable graph-only reads default to demand-driven membership and
//! historical adjacency: only probed vertex histories and reached incidences
//! are admitted. Unreached vertices do not consume the source/node allowance,
//! and no complete vertex directory or search index is prepared. Reads with
//! text/vector lanes retain the indexed default, which prepares the selected
//! vertex directory and opens incidences only below max_hops. Graph limits
//! count admitted incidence visits (parallel edges separately, undirected
//! edges at each expanded endpoint), not the whole edge population. There is
//! no full-graph retry on refusal. `graph_access => 'indexed'` selects the
//! complete-directory profile explicitly;
//! `graph_access => 'materialized'` selects the whole-edge preparation profile.
//! Both execute the same graph/ranking semantics, with distinct source limits.
//! Transaction overlays retain the materialized default. Explicit indexed
//! access merges pinned historical adjacency with canonical staged replacements,
//! including deletions and cascades; it never ignores edits or uses a newer cut.
//! Both transaction profiles retain conservative global edge-scan witnesses.
//! Omitted/null access retains the host's default; a nonnull choice needs seeds.
//!
//! `graph_access => 'demand'` resolves only probed vertex histories and
//! reached incidences, without a full vertex directory, property projection or
//! index build. Graph-only retrieval needs no index. Privileged immutable and
//! fully visible authorized reads may also enable text/vector lanes when a
//! compatible maintained exact index is pinned at the same cut; a missing,
//! stale or mismatched generation refuses.
//! The endpoint restriction never changes the index corpus or BM25 statistics.
//! Visible membership, incidences and kernel buffers share the source allowance;
//! native scratch also reserves the output capacity. Privileged and graph-only
//! node admission counts unique visible probes. Authorized mixed demand admits
//! the complete live vertex population once against signed nodes and native
//! source records, without scanning or rebuilding the corpus. Transactions
//! retain graph-only demand over canonical staged membership and the native/
//! staged incidence merge, with negative and edge-scan dependencies. Masked
//! demand retains graph-only execution; a global corpus is never an authority grant.
//! Explicit indexed/materialized accounting is unchanged. Storage itself
//! remains resident; this does not claim spill or physical timing isolation.
//!
//! Privileged text/vector calls reuse a compatible healthy maintained
//! generation at the database or read view's exact cut with fresh accounting.
//! Fully visible authorized indexed calls also reuse compatible text and exact
//! vector lanes, while admitting the complete population to their original
//! signed node and native source limits. Graph expansion retains its selected
//! vertex directory and incidence admission. Older historical selectors,
//! approximate, masked and transaction reads retain their source build. Endpoint eligibility
//! never changes the reused BM25 corpus.
//! This is exact fusion of selected candidates, not an exhaustive hybrid
//! top-k; `ann` remains approximate. It is not a durable index definition.

use super::{Meter, Options, Scan, SharedWork};
use super::{demand, graph, indexed};
use crate::query::ProcedureError;
use crate::{GqlError, ReadError, Snapshot, VertexRow};
use fgdb_beacon::expansion::{ExpansionDirection, ExpansionLimits, ExpansionSpec};
use fgdb_beacon::read::{Projection, ReadError as BeaconReadError, ReadPolicy, VectorEncoding};
use fgdb_beacon::{
    BeaconError, BooleanTextQuery, DistanceMetric, EditDistance, ExactHybridQuery, ExactRrfProfile,
    GraphHybridHit, GraphHybridQuery, HnswConfig, IndexConfig, TextMatch, VectorSearch,
    WorkControl,
};
use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId};
use fgdb_gql::algebra::{GraphValue, GraphValueRow};
use fgdb_gql::{
    GlaExecutionStats, GqlExecutionStats, GqlQueryError, GqlQueryExecution, GqlQueryPolicy,
    PreparedProcedureCall,
};
use fgdb_types::{CanonicalF64, CanonicalScalar, CommitSeq, QueryCx, VId};
use std::cell::{Cell, RefCell};

#[path = "procedure/filter.rs"]
mod filter;
pub(crate) use filter::EndpointFilter;

type Cancel = Box<asupersync::error::Error>;

/// The procedure's outputs, in the order a bare `YIELD *` would list them.
pub const HYBRID_SEARCH_OUTPUTS: [&str; 8] = [
    "node",
    "score",
    "vector_rank",
    "text_rank",
    "graph_rank",
    "vector_distance",
    "text_score",
    "graph_hops",
];

/// Vocabulary terms a prefix or fuzzy match may expand to unless `max_expansions`
/// says otherwise, as for the CLI. Exceeding it refuses, never truncates.
const DEFAULT_MAX_EXPANSIONS: usize = 64;

/// Why a `CALL hybrid.*` stage was refused before or during retrieval.
#[derive(Debug)]
pub enum HybridCallError {
    /// The namespace has exactly one procedure, `hybrid.search`.
    UnknownProcedure(String),
    /// `hybrid.search` takes named arguments only (`k => 10`).
    Positional,
    /// No such argument.
    UnknownArgument(String),
    /// An argument outside its domain.
    Argument {
        name: &'static str,
        expected: &'static str,
    },
    /// Arguments that need each other, or exclude each other.
    Combination(&'static str),
    /// A YIELD name the procedure does not output.
    Yield(String),
    /// The statement reads this output as a vertex; only `node` is one.
    NotVertex(String),
    /// Beacon refused the query, its projection or its index construction.
    Index(BeaconError),
}

impl core::fmt::Display for HybridCallError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnknownProcedure(name) => {
                write!(f, "no procedure hybrid.{name}; the namespace has search")
            }
            Self::Positional => f.write_str("hybrid.search takes named arguments (k => 10)"),
            Self::UnknownArgument(name) => write!(f, "hybrid.search has no argument {name:?}"),
            Self::Argument { name, expected } => {
                write!(f, "hybrid.search argument {name} must be {expected}")
            }
            Self::Combination(rule) => write!(f, "hybrid.search: {rule}"),
            Self::Yield(name) => write!(f, "hybrid.search does not output {name:?}"),
            Self::NotVertex(name) => write!(
                f,
                "hybrid.search output {name:?} is not a vertex; only node is"
            ),
            Self::Index(error) => write!(f, "hybrid.search: {error}"),
        }
    }
}

impl core::error::Error for HybridCallError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Index(error) => Some(error),
            _ => None,
        }
    }
}

/// Whether a CALL stage belongs to this host rather than Prism.
pub(crate) fn is_hybrid(call: &PreparedProcedureCall) -> bool {
    call.namespace() == "hybrid"
}

pub(crate) fn refuse<C>(error: HybridCallError) -> GqlQueryError<GqlError, C> {
    GqlQueryError::Source(GqlError::Procedure(ProcedureError::Search(error)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GraphAccess {
    Materialized,
    Indexed,
    Demand,
}

/// A bound `hybrid.search`: the frozen corpus definition and query inputs.
pub(crate) struct HybridSearch<'a> {
    options: Options,
    text: String,
    text_mode: TextMatch,
    // Borrow the already-admitted argument row. Analysis owns its ordinary
    // byte/term/work limits; binding creates no second retained clause copy.
    boolean_text: Option<BooleanTextQuery<'a>>,
    vector: Vec<f32>,
    vector_mode: VectorSearch,
    k: usize,
    candidates: u32,
    profile: ExactRrfProfile,
    seeds: Vec<VId>,
    relation: Option<RelationId>,
    direction: ExpansionDirection,
    max_hops: u32,
    include_seeds: bool,
    graph_candidates: u32,
    graph_weight: u16,
    graph_access: GraphAccess,
    /// For each YIELD column, its position in [`HYBRID_SEARCH_OUTPUTS`].
    outputs: Vec<usize>,
}

fn domain(name: &'static str, expected: &'static str) -> HybridCallError {
    HybridCallError::Argument { name, expected }
}

fn text_value<'v>(name: &'static str, value: &'v GraphValue) -> Result<&'v str, HybridCallError> {
    match value {
        GraphValue::Scalar(CanonicalScalar::Text(text)) => Ok(text.as_str()),
        _ => Err(domain(name, "text")),
    }
}

fn int_value(name: &'static str, value: &GraphValue) -> Result<i64, HybridCallError> {
    match value {
        GraphValue::Scalar(CanonicalScalar::Int(value)) => Ok(*value),
        _ => Err(domain(name, "an integer")),
    }
}

fn positive<T: TryFrom<i64>>(name: &'static str, value: &GraphValue) -> Result<T, HybridCallError> {
    let value = int_value(name, value)?;
    (value > 0)
        .then(|| T::try_from(value).ok())
        .flatten()
        .ok_or(domain(name, "a positive integer in range"))
}

/// A symbol argument arrives as the identity its name resolved to.
fn identity(name: &'static str, value: &GraphValue) -> Result<u64, HybridCallError> {
    u64::try_from(int_value(name, value)?).map_err(|_| domain(name, "a schema name"))
}

fn list<'v>(
    name: &'static str,
    value: &'v GraphValue,
) -> Result<&'v [GraphValue], HybridCallError> {
    match value {
        GraphValue::List(items) => Ok(items),
        _ => Err(domain(name, "a list")),
    }
}

impl<'a> HybridSearch<'a> {
    /// Bind a host backed by the canonical staged overlay. Preserve its
    /// materialized default while honoring indexed and demand source choices.
    pub(crate) fn bind_filtered(
        call: &PreparedProcedureCall,
        arguments: &'a [GraphValue],
        at: CommitSeq,
        remaining: GqlQueryPolicy,
    ) -> Result<(Self, Option<&'a [GraphValue]>), HybridCallError> {
        Self::bind_arguments(call, arguments, at, remaining, false)
    }

    /// Immutable graph-only hosts default to demand-driven membership; mixed
    /// retrieval retains its indexed default. Explicit profiles use the same
    /// binder as transaction execution, not a second procedure grammar.
    pub(crate) fn bind_snapshot_filtered(
        call: &PreparedProcedureCall,
        arguments: &'a [GraphValue],
        at: CommitSeq,
        remaining: GqlQueryPolicy,
    ) -> Result<(Self, Option<&'a [GraphValue]>), HybridCallError> {
        Self::bind_arguments(call, arguments, at, remaining, true)
    }

    /// Borrow the optional eligible list; allocation and per-ID validation
    /// happen later under the SAME live meter as source preparation/search.
    /// The call's named arguments and YIELD list bind once. `at` pins the read's
    /// snapshot; `remaining` caps Beacon's own work and staging allowances
    /// by what the read has left, so retrieval cannot outspend the statement.
    fn bind_arguments(
        call: &PreparedProcedureCall,
        arguments: &'a [GraphValue],
        at: CommitSeq,
        remaining: GqlQueryPolicy,
        immutable: bool,
    ) -> Result<(Self, Option<&'a [GraphValue]>), HybridCallError> {
        if call.name() != "search" {
            return Err(HybridCallError::UnknownProcedure(call.name().to_owned()));
        }
        if call.argument_names().len() != arguments.len() {
            return Err(HybridCallError::Positional);
        }
        let mut eligible = None;
        let mut text = None;
        let mut text_required = None;
        let mut text_optional = None;
        let mut text_excluded = None;
        let mut text_minimum_optional = None;
        let mut text_property = None;
        let mut text_match = None;
        let mut max_expansions = None;
        let mut vector = None;
        let mut vector_properties = None;
        let mut vector_property = None;
        let mut vector_encoding = None;
        let mut metric = None;
        let mut ann = None;
        let mut label = None;
        let mut k = None;
        let mut candidates = None;
        let mut fusion = false;
        let mut vector_weight = None;
        let mut text_weight = None;
        let mut seeds = None;
        let mut relation = None;
        let mut direction = None;
        let mut max_hops = None;
        let mut include_seeds = None;
        let mut graph_candidates = None;
        let mut graph_weight = None;
        let mut graph_access = None;
        for (name, value) in call.argument_names().iter().zip(arguments) {
            // A null argument is an absent one, so `vector => $q` with a
            // null $q runs the remaining lanes.
            if matches!(value, GraphValue::Scalar(CanonicalScalar::Null)) {
                continue;
            }
            match name.as_str() {
                "eligible" => eligible = Some(list("eligible", value)?),
                "graph_access" => {
                    graph_access = Some(match text_value("graph_access", value)? {
                        "materialized" => GraphAccess::Materialized,
                        "indexed" => GraphAccess::Indexed,
                        "demand" => GraphAccess::Demand,
                        _ => {
                            return Err(domain(
                                "graph_access",
                                "'materialized', 'indexed' or 'demand'",
                            ));
                        }
                    });
                }
                "text" => text = Some(text_value("text", value)?.to_owned()),
                "text_required" => text_required = Some(text_value("text_required", value)?),
                "text_optional" => text_optional = Some(text_value("text_optional", value)?),
                "text_excluded" => text_excluded = Some(text_value("text_excluded", value)?),
                "text_minimum_optional" => {
                    text_minimum_optional = Some(
                        usize::try_from(int_value("text_minimum_optional", value)?).map_err(
                            |_| domain("text_minimum_optional", "a nonnegative integer in range"),
                        )?,
                    );
                }
                "text_property" => {
                    text_property = Some(PropertyKeyId(identity("text_property", value)?));
                }
                "text_match" => {
                    let fuzzy = |distance, require_all| TextMatch::Fuzzy {
                        distance,
                        require_all,
                        max_expansions: DEFAULT_MAX_EXPANSIONS,
                    };
                    text_match = Some(match text_value("text_match", value)? {
                        "any" => TextMatch::Any,
                        "all" => TextMatch::All,
                        "phrase" => TextMatch::Phrase,
                        name @ ("prefix" | "prefix-all") => TextMatch::Prefix {
                            require_all: name == "prefix-all",
                            max_expansions: DEFAULT_MAX_EXPANSIONS,
                        },
                        "fuzzy1" => fuzzy(EditDistance::One, false),
                        "fuzzy2" => fuzzy(EditDistance::Two, false),
                        "fuzzy1-all" => fuzzy(EditDistance::One, true),
                        "fuzzy2-all" => fuzzy(EditDistance::Two, true),
                        _ => {
                            return Err(domain(
                                "text_match",
                                "any, all, phrase, prefix, prefix-all, fuzzy1, fuzzy2, fuzzy1-all or fuzzy2-all",
                            ));
                        }
                    });
                }
                "max_expansions" => {
                    max_expansions = Some(positive::<usize>("max_expansions", value)?);
                }
                "vector" => {
                    let mut coordinates = Vec::new();
                    for item in list("vector", value)? {
                        let coordinate = match item {
                            GraphValue::Scalar(CanonicalScalar::Float(x)) => x.get() as f32,
                            GraphValue::Scalar(CanonicalScalar::Int(x)) => *x as f32,
                            _ => return Err(domain("vector", "a list of finite numbers")),
                        };
                        if !coordinate.is_finite() {
                            return Err(domain("vector", "a list of finite numbers"));
                        }
                        coordinates.push(coordinate);
                    }
                    vector = Some(coordinates);
                }
                "vector_property" => {
                    vector_property = Some(PropertyKeyId(identity("vector_property", value)?));
                }
                "vector_properties" => {
                    let mut keys = Vec::new();
                    for item in list("vector_properties", value)? {
                        let key = PropertyKeyId(identity("vector_properties", item)?);
                        if keys.contains(&key) {
                            return Err(domain("vector_properties", "distinct properties"));
                        }
                        keys.push(key);
                    }
                    vector_properties = Some(keys);
                }
                "vector_encoding" => {
                    vector_encoding = Some(match text_value("vector_encoding", value)? {
                        "coordinates" => VectorEncoding::Coordinates,
                        "coordinates-rounded" => VectorEncoding::CoordinatesRoundedF32,
                        "packed" => VectorEncoding::PackedF32Le,
                        "list-rounded" => VectorEncoding::ListRoundedF32,
                        _ => {
                            return Err(domain(
                                "vector_encoding",
                                "'coordinates', 'coordinates-rounded', 'packed' or 'list-rounded'",
                            ));
                        }
                    });
                }
                "metric" => {
                    metric = Some(match text_value("metric", value)? {
                        "l2" => DistanceMetric::SquaredEuclidean,
                        "cosine" => DistanceMetric::Cosine,
                        "dot" => DistanceMetric::NegativeDotProduct,
                        _ => return Err(domain("metric", "l2, cosine or dot")),
                    });
                }
                "ann" => ann = Some(positive::<usize>("ann", value)?),
                "label" => label = Some(LabelId(identity("label", value)?)),
                "k" => k = Some(positive::<usize>("k", value)?),
                "candidates" => candidates = Some(positive::<u32>("candidates", value)?),
                "fusion" => {
                    if !text_value("fusion", value)?.eq_ignore_ascii_case("RRF") {
                        return Err(domain("fusion", "'RRF'"));
                    }
                    fusion = true;
                }
                "vector_weight" => vector_weight = Some(positive::<u16>("vector_weight", value)?),
                "text_weight" => text_weight = Some(positive::<u16>("text_weight", value)?),
                "seeds" => {
                    let mut vertices = Vec::new();
                    for item in list("seeds", value)? {
                        vertices.push(match item {
                            GraphValue::Vertex(vertex) => *vertex,
                            GraphValue::Scalar(CanonicalScalar::Int(id)) if *id >= 0 => {
                                VId(*id as u128)
                            }
                            _ => return Err(domain("seeds", "a list of vertices")),
                        });
                    }
                    seeds = Some(vertices);
                }
                "relation" => relation = Some(RelationId(identity("relation", value)?)),
                "direction" => {
                    direction = Some(match text_value("direction", value)? {
                        "out" => ExpansionDirection::Outgoing,
                        "in" => ExpansionDirection::Incoming,
                        "both" => ExpansionDirection::Undirected,
                        _ => return Err(domain("direction", "out, in or both")),
                    });
                }
                "max_hops" => {
                    max_hops = Some(
                        u32::try_from(int_value("max_hops", value)?)
                            .map_err(|_| domain("max_hops", "a nonnegative integer within u32"))?,
                    );
                }
                "include_seeds" => {
                    include_seeds = Some(match value {
                        GraphValue::Scalar(CanonicalScalar::Bool(value)) => *value,
                        _ => return Err(domain("include_seeds", "a boolean")),
                    });
                }
                "graph_candidates" => {
                    graph_candidates = Some(positive::<u32>("graph_candidates", value)?);
                }
                "graph_weight" => graph_weight = Some(positive::<u16>("graph_weight", value)?),
                other => return Err(HybridCallError::UnknownArgument(other.to_owned())),
            }
        }
        let _ = fusion;
        let boolean = text_required.is_some() || text_optional.is_some() || text_excluded.is_some();
        if !boolean && text_minimum_optional.is_some() {
            return Err(HybridCallError::Combination(
                "text_minimum_optional requires a Boolean text clause",
            ));
        }
        if boolean && (text.is_some() || text_match.is_some() || max_expansions.is_some()) {
            return Err(HybridCallError::Combination(
                "Boolean text clauses cannot be combined with text, text_match or max_expansions",
            ));
        }
        let boolean_text = boolean.then_some(BooleanTextQuery {
            required: text_required.unwrap_or_default(),
            optional: text_optional.unwrap_or_default(),
            excluded: text_excluded.unwrap_or_default(),
            minimum_optional: text_minimum_optional.unwrap_or(0),
        });
        // A present text lane still follows the one source/config/profile
        // path below. The Boolean candidate owner replaces the empty ordinary
        // query; no positive clause is concatenated or analyzed a second way.
        if boolean {
            text = Some(String::new());
        }
        let (text, text_property) = match (text, text_property) {
            (Some(text), Some(key)) => (Some(text), Some(key)),
            (None, None) => (None, None),
            _ => {
                return Err(HybridCallError::Combination(
                    "text or Boolean text clauses and text_property are given together",
                ));
            }
        };
        // A vector is projected either one property per coordinate, or from
        // one property holding packed f32 bytes or an explicit numeric List.
        // An explicit encoding may not reinterpret the other declaration shape.
        let vector = match (vector, vector_properties, vector_property) {
            (Some(coordinates), Some(keys), None) => {
                if coordinates.len() != keys.len() || keys.is_empty() {
                    return Err(HybridCallError::Combination(
                        "vector needs exactly one vector_properties entry per coordinate",
                    ));
                }
                if matches!(
                    vector_encoding,
                    Some(VectorEncoding::PackedF32Le | VectorEncoding::ListRoundedF32)
                ) {
                    return Err(HybridCallError::Combination(
                        "packed or list vector_encoding requires vector_property, not vector_properties",
                    ));
                }
                Some((coordinates, keys, vector_encoding.unwrap_or_default()))
            }
            (Some(coordinates), None, Some(key)) if !coordinates.is_empty() => {
                let encoding = vector_encoding.unwrap_or(VectorEncoding::PackedF32Le);
                if !matches!(
                    encoding,
                    VectorEncoding::PackedF32Le | VectorEncoding::ListRoundedF32
                ) {
                    return Err(HybridCallError::Combination(
                        "coordinate vector_encoding requires vector_properties, not vector_property",
                    ));
                }
                Some((coordinates, vec![key], encoding))
            }
            (None, None, None) => None,
            (_, Some(_), Some(_)) => {
                return Err(HybridCallError::Combination(
                    "vector_properties and vector_property are alternatives",
                ));
            }
            _ => {
                return Err(HybridCallError::Combination(
                    "vector is given with vector_properties or vector_property",
                ));
            }
        };
        if vector.is_none() && vector_encoding.is_some() {
            return Err(HybridCallError::Combination("vector_encoding needs vector"));
        }
        if text.is_none() && vector.is_none() && seeds.is_none() {
            return Err(HybridCallError::Combination(
                "a search needs text, a vector, or seeds with an explicit max_hops",
            ));
        }
        if text.is_none()
            && (text_match.is_some() || max_expansions.is_some() || text_weight.is_some())
        {
            return Err(HybridCallError::Combination(
                "text_match, max_expansions and text_weight need text",
            ));
        }
        if vector.is_none() && (metric.is_some() || ann.is_some() || vector_weight.is_some()) {
            return Err(HybridCallError::Combination(
                "metric, ann and vector_weight need vector",
            ));
        }
        let mut text_mode = text_match.unwrap_or(TextMatch::Any);
        if let Some(bound) = max_expansions {
            match &mut text_mode {
                TextMatch::Prefix { max_expansions, .. } | TextMatch::Fuzzy { max_expansions, .. } => {
                    *max_expansions = bound;
                }
                _ => {
                    return Err(HybridCallError::Combination(
                        "max_expansions applies only to a prefix or fuzzy text_match",
                    ));
                }
            }
        }
        let graph = seeds.is_some();
        if graph_access.is_some() && !graph {
            return Err(HybridCallError::Combination("graph_access requires seeds"));
        }
        let graph_access = graph_access.unwrap_or(if immutable {
            if graph && text.is_none() && vector.is_none() {
                GraphAccess::Demand
            } else {
                GraphAccess::Indexed
            }
        } else {
            GraphAccess::Materialized
        });
        if graph_access == GraphAccess::Demand && !immutable && (text.is_some() || vector.is_some())
        {
            return Err(HybridCallError::Combination(
                "demand graph access requires a graph-only read",
            ));
        }
        if !graph
            && (max_hops.is_some()
                || relation.is_some()
                || direction.is_some()
                || include_seeds.is_some()
                || graph_candidates.is_some()
                || graph_weight.is_some())
        {
            return Err(HybridCallError::Combination(
                "max_hops, relation, direction, include_seeds, graph_candidates and graph_weight need seeds",
            ));
        }
        let max_hops = match (graph, max_hops) {
            (true, None) => {
                return Err(HybridCallError::Combination(
                    "seeds need an explicit max_hops",
                ));
            }
            (_, hops) => hops.unwrap_or(0),
        };
        let k = k.unwrap_or(10);
        let candidates = match candidates {
            Some(candidates) => candidates,
            None => u32::try_from(k).map_err(|_| domain("k", "a count within u32"))?,
        };
        let profile = if text.is_none() && vector.is_none() {
            // Only the graph-query owner may create a neutral base profile.
            // It validates graph weight/depth and final output admission; no
            // arbitrary zero-weight profile or synthetic modality is admitted.
            GraphHybridQuery::graph_only(
                k,
                graph_candidates.unwrap_or(candidates),
                graph_weight.unwrap_or(1),
                60,
            )
            .map_err(HybridCallError::Index)?
            .retrieval
            .profile
        } else {
            ExactRrfProfile::new(
                60,
                if vector.is_some() {
                    vector_weight.unwrap_or(1)
                } else {
                    0
                },
                if text.is_some() {
                    text_weight.unwrap_or(1)
                } else {
                    0
                },
            )
            .map_err(HybridCallError::Index)?
        };
        let mut outputs = Vec::with_capacity(call.outputs().len());
        for output in call.outputs() {
            let position = HYBRID_SEARCH_OUTPUTS
                .iter()
                .position(|known| known == output)
                .ok_or_else(|| HybridCallError::Yield(output.clone()))?;
            outputs.push(position);
        }
        for &column in call.vertex_outputs() {
            if outputs.get(column) != Some(&0) {
                let name = call.outputs().get(column).cloned().unwrap_or_default();
                return Err(HybridCallError::NotVertex(name));
            }
        }
        let default = ReadPolicy::default();
        let records = remaining
            .rows
            .max_snapshot_records()
            .map_or(usize::MAX, |records| {
                usize::try_from(records).unwrap_or(usize::MAX)
            });
        let options = Options {
            as_of: Some(at),
            vertex_label: label,
            projection: Projection {
                text: text_property,
                vector: vector
                    .as_ref()
                    .map(|(_, keys, _)| keys.clone())
                    .unwrap_or_default(),
                encoding: vector
                    .as_ref()
                    .map_or(VectorEncoding::Coordinates, |(_, _, encoding)| *encoding),
            },
            index: IndexConfig {
                vector: vector.as_ref().map(|(coordinates, _, _)| {
                    let config = HnswConfig::new(
                        coordinates.len(),
                        metric.unwrap_or(DistanceMetric::SquaredEuclidean),
                    );
                    // This call's index serves only this call: an exact search
                    // never reads HNSW links, so do not build them (fgdb-43k4t).
                    if ann.is_some() {
                        config
                    } else {
                        config.exact_only()
                    }
                }),
                ..IndexConfig::default()
            },
            policy: ReadPolicy {
                // The statement's remaining evaluator allowance is the bound:
                // the caller's --max-work-units raises it as well as lowers it.
                max_work_units: usize::try_from(remaining.evaluator.max_work_units)
                    .unwrap_or(usize::MAX),
                // A transaction demand source caches absent probes as well as
                // surviving records. Do not turn its physical membership cap
                // into a proxy for the GQL record allowance: an absent-only
                // search legitimately reports zero snapshot records. Its live
                // observer separately admits every actual record and scratch
                // entry. Existing directory/immutable profiles are unchanged.
                max_staging_rows: if graph_access == GraphAccess::Demand && !immutable {
                    default.max_staging_rows
                } else {
                    default.max_staging_rows.min(records)
                },
                ..default
            },
        };
        Ok((
            Self {
                options,
                text: text.unwrap_or_default(),
                text_mode,
                boolean_text,
                vector: vector
                    .map(|(coordinates, _, _)| coordinates)
                    .unwrap_or_default(),
                vector_mode: ann.map_or(VectorSearch::Exact, |ef_search| {
                    VectorSearch::Approximate { ef_search }
                }),
                k,
                candidates,
                profile,
                seeds: seeds.unwrap_or_default(),
                relation,
                direction: direction.unwrap_or(ExpansionDirection::Outgoing),
                max_hops,
                include_seeds: include_seeds.unwrap_or(false),
                graph_candidates: if graph {
                    graph_candidates.unwrap_or(candidates)
                } else {
                    0
                },
                graph_weight: if graph { graph_weight.unwrap_or(1) } else { 0 },
                graph_access,
                outputs,
            },
            eligible,
        ))
    }

    pub(crate) fn options(&self) -> &Options {
        &self.options
    }

    /// The transaction host must carry the bound physical source choice all
    /// the way to its canonical overlay; it is not an immutable-source handle.
    pub(crate) fn uses_indexed_graph(&self) -> bool {
        self.graph_access == GraphAccess::Indexed
    }

    /// Select the transaction's demand source, never an immutable fallback.
    pub(crate) fn uses_demand_graph(&self) -> bool {
        self.graph_access == GraphAccess::Demand
    }

    /// The fused query. A lane that was not requested has weight zero and is
    /// neither validated nor searched; without seeds the graph lane is off.
    pub(crate) fn query(&self) -> GraphHybridQuery<'_> {
        GraphHybridQuery {
            retrieval: ExactHybridQuery {
                vector: &self.vector,
                text: &self.text,
                boolean_text: self.boolean_text,
                k: self.k,
                vector_candidates: if self.profile.vector_weight() == 0 {
                    0
                } else {
                    self.candidates
                },
                text_candidates: if self.profile.text_weight() == 0 {
                    0
                } else {
                    self.candidates
                },
                vector_mode: self.vector_mode,
                text_mode: self.text_mode,
                profile: self.profile,
            },
            graph_candidates: self.graph_candidates,
            graph_weight: self.graph_weight,
        }
    }

    pub(crate) fn expansion(&self) -> ExpansionSpec<'_, RelationId> {
        ExpansionSpec {
            seeds: &self.seeds,
            relation: self.relation,
            direction: self.direction,
            max_hops: self.max_hops,
            include_seeds: self.include_seeds,
            limits: ExpansionLimits::default(),
        }
    }

    /// Reuse an already matched, fully visible exact generation for a query
    /// without graph expansion. The authorized owner admits the complete
    /// population on its original permit after query validation and before
    /// search. Eligibility retains the same refusal latch and ranking semantics.
    pub(crate) fn execute_index_filtered(
        &self,
        eligible: Option<&[GraphValue]>,
        remaining: GqlQueryPolicy,
        index: &fgdb_beacon::IndexSnapshot,
        work: &RefCell<impl WorkControl>,
        admit_population: impl FnOnce() -> Result<(), BeaconError>,
    ) -> Result<(Vec<GraphHybridHit>, u64), BeaconError> {
        let query = self.query();
        if query.graph_enabled() || !self.uses_indexed_graph() {
            return Err(BeaconError::Invariant(
                "maintained CALL reuse requires the index-only source profile",
            ));
        }
        let filter = EndpointFilter::prepare(
            eligible,
            self.k,
            remaining.evaluator.max_scratch_entries,
            &mut SharedWork(work),
        )?;
        work.borrow_mut().charge(1)?;
        let config = self.options.config_for_graph(query)?;
        fgdb_beacon::read::Search::Hybrid(query.source_query())
            .validate(&config, &mut SharedWork(work))?;
        admit_population()?;
        let result = indexed::search_index(index, query, work, |id| filter.admits(id, work));
        filter
            .finish(result)
            .map(|hits| (hits, filter.scratch_entries()))
    }

    /// Demand traversal with an already matched, fully visible exact corpus.
    /// The authorized owner admits the whole live population on its original
    /// permit before source access. Membership probes then spend work/scratch,
    /// but cannot charge those same vertices to the signed node budget twice.
    /// No registry lookup, source build or profile fallback occurs here.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_demand_index_filtered(
        &self,
        eligible: Option<&[GraphValue]>,
        remaining: GqlQueryPolicy,
        snapshot: &Snapshot,
        at: CommitSeq,
        index: &fgdb_beacon::IndexSnapshot,
        work: &RefCell<impl WorkControl>,
        scan: Scan<'_>,
        admit_population: impl FnOnce() -> Result<(), BeaconError>,
    ) -> Result<(Vec<GraphHybridHit>, u64), BeaconError> {
        if !self.uses_demand_graph() || self.query().is_graph_only() {
            return Err(BeaconError::Invariant(
                "maintained demand reuse requires enabled text or vector lanes",
            ));
        }
        let filter = EndpointFilter::prepare(
            eligible,
            self.k,
            remaining.evaluator.max_scratch_entries,
            &mut SharedWork(work),
        )?;
        work.borrow_mut().charge(1)?;
        let config = self.options.config_for_graph(self.query())?;
        fgdb_beacon::read::Search::Hybrid(self.query().source_query())
            .validate(&config, &mut SharedWork(work))?;
        admit_population()?;
        let result = self.demand_budgeted(remaining, filter.scratch_entries(), |options| {
            demand::evaluate_prepared(
                snapshot,
                at,
                options,
                self.query(),
                self.expansion(),
                Some(index),
                work,
                scan,
                |_| Ok(true),
                |_| true,
                |_| true,
                || Ok(()),
                |id| filter.admits(id, work),
            )
        });
        filter.finish(result).and_then(|(hits, source_entries)| {
            let scratch = filter
                .scratch_entries()
                .checked_add(source_entries)
                .ok_or(BeaconError::Invariant("demand scratch accounting overflow"))?;
            Ok((hits, scratch))
        })
    }

    /// Both immutable hosts use this body, including the bool-predicate
    /// refusal latch. Eligibility and the requested physical profile cannot be
    /// lost between binding and execution. Neither source is a fallback.
    /// Registry pins require the caller's complete visibility and exact-cut
    /// checks; indexed graph execution still admits its full vertex directory.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_filtered(
        &self,
        eligible: Option<&[GraphValue]>,
        remaining: GqlQueryPolicy,
        snapshot: &Snapshot,
        at: CommitSeq,
        work: &RefCell<impl WorkControl>,
        registry: Option<&super::BeaconQueryIndexes>,
        scan: Scan<'_>,
        admit: impl FnMut(&VertexRow) -> Result<bool, BeaconError>,
        label_allowed: impl FnMut(LabelId) -> bool,
        property_allowed: impl FnMut(PropertyKeyId) -> bool,
        relation_allowed: impl FnMut(RelationId) -> bool,
    ) -> Result<(Vec<GraphHybridHit>, u64), BeaconError> {
        let filter = EndpointFilter::prepare(
            eligible,
            self.k,
            remaining.evaluator.max_scratch_entries,
            &mut SharedWork(work),
        )?;
        let source_entries = Cell::new(0_u64);
        let result = match self.graph_access {
            GraphAccess::Materialized => graph::evaluate_filtered(
                snapshot,
                at,
                &self.options,
                self.query(),
                self.expansion(),
                work,
                scan,
                admit,
                label_allowed,
                property_allowed,
                relation_allowed,
                || Ok(()),
                |id| filter.admits(id, work),
            ),
            GraphAccess::Indexed => indexed::evaluate_with_registry(
                snapshot,
                at,
                &self.options,
                self.query(),
                self.expansion(),
                work,
                registry,
                scan,
                admit,
                label_allowed,
                property_allowed,
                relation_allowed,
                || Ok(()),
                |id| filter.admits(id, work),
            ),
            GraphAccess::Demand => self
                .demand_budgeted(remaining, filter.scratch_entries(), |options| {
                    demand::evaluate_filtered(
                        snapshot,
                        at,
                        options,
                        self.query(),
                        self.expansion(),
                        work,
                        scan,
                        admit,
                        label_allowed,
                        relation_allowed,
                        || Ok(()),
                        |id| filter.admits(id, work),
                    )
                })
                .map(|(hits, retained)| {
                    source_entries.set(retained);
                    hits
                }),
        };
        filter.finish(result).and_then(|hits| {
            let scratch = filter
                .scratch_entries()
                .checked_add(source_entries.get())
                .ok_or(BeaconError::Invariant("demand scratch accounting overflow"))?;
            Ok((hits, scratch))
        })
    }

    /// Bound demand retention before source access, for either graph-only
    /// masked execution or a privileged mixed query with an exact index pin.
    /// The parent owns output rows: reserve their maximum capacity here and
    /// report unused slots too, so replaying the exact reported allowance
    /// cannot leave less room for source/kernel state.
    fn demand_budgeted(
        &self,
        remaining: GqlQueryPolicy,
        filter_entries: u64,
        run: impl FnOnce(&Options) -> Result<(Vec<GraphHybridHit>, u64), BeaconError>,
    ) -> Result<(Vec<GraphHybridHit>, u64), BeaconError> {
        let output = u64::try_from(self.k)
            .map_err(|_| BeaconError::InvalidQuery("demand result capacity exceeds u64"))?;
        let available = remaining
            .evaluator
            .max_scratch_entries
            .checked_sub(filter_entries)
            .and_then(|entries| entries.checked_sub(output))
            .ok_or(BeaconError::ResourceLimit {
                resource: "demand graph scratch entries",
                limit: usize::try_from(remaining.evaluator.max_scratch_entries)
                    .unwrap_or(usize::MAX),
            })?;
        let mut options = self.options.clone();
        options.policy.max_source_scratch = options
            .policy
            .max_source_scratch
            .min(usize::try_from(available).unwrap_or(usize::MAX));
        let (hits, admissions) = run(&options)?;
        let delivered = u64::try_from(hits.len())
            .map_err(|_| BeaconError::Invariant("demand result count exceeds u64"))?;
        let retained = output
            .checked_sub(delivered)
            .and_then(|unused| admissions.checked_add(unused))
            .ok_or(BeaconError::Invariant("demand scratch accounting overflow"))?;
        Ok((hits, retained))
    }

    /// Fused hits as rows of exactly the YIELD columns, best first.
    pub(crate) fn rows(&self, hits: Vec<GraphHybridHit>) -> Vec<GraphValueRow> {
        let rank = |rank: Option<core::num::NonZeroU32>| {
            rank.map_or(GraphValue::Scalar(CanonicalScalar::Null), |rank| {
                GraphValue::Scalar(CanonicalScalar::Int(i64::from(rank.get())))
            })
        };
        let float = |value: Option<f64>| {
            value.map_or(GraphValue::Scalar(CanonicalScalar::Null), |value| {
                GraphValue::Scalar(CanonicalScalar::Float(CanonicalF64::new(value)))
            })
        };
        hits.into_iter()
            .map(|hit| {
                let values = self
                    .outputs
                    .iter()
                    .map(|&output| match output {
                        0 => GraphValue::Vertex(hit.id),
                        1 => GraphValue::Scalar(CanonicalScalar::Decimal(hit.decimal_score)),
                        2 => rank(hit.vector_rank),
                        3 => rank(hit.text_rank),
                        4 => rank(hit.graph_rank),
                        5 => float(hit.vector_distance),
                        6 => float(hit.text_score),
                        _ => hit
                            .graph_hops
                            .map_or(GraphValue::Scalar(CanonicalScalar::Null), |hops| {
                                GraphValue::Scalar(CanonicalScalar::Int(i64::from(hops)))
                            }),
                    })
                    .collect();
                GraphValueRow::from_owned_values(values)
            })
            .collect()
    }
}

/// A failed retrieval: the caller's own interruption, or a typed refusal.
pub(crate) fn failure<C>(error: BeaconReadError<ReadError, C>) -> GqlQueryError<GqlError, C> {
    match error {
        BeaconReadError::Interrupted(cancel) => GqlQueryError::Interrupted(cancel),
        BeaconReadError::Index(error) => refuse(HybridCallError::Index(error)),
        BeaconReadError::Read(error) => GqlQueryError::Source(GqlError::Read(error)),
    }
}

/// The privileged host: the whole snapshot at `at`, metered against the
/// read's remaining allowance like every other privileged source.
#[allow(clippy::too_many_arguments)]
pub(crate) fn privileged(
    snapshot: &Snapshot,
    registry: Option<&super::BeaconQueryIndexes>,
    at: CommitSeq,
    call: &PreparedProcedureCall,
    arguments: &[GraphValue],
    remaining: GqlQueryPolicy,
    cx: &QueryCx,
) -> Result<GqlQueryExecution<GraphValueRow>, GqlQueryError<GqlError, Cancel>> {
    privileged_with_registry(snapshot, registry, at, call, arguments, remaining, cx)
}

/// Privileged host with optional access to the opened database's maintained
/// Beacon registry. Reuses a healthy current pin when one covers the bound
/// definition and lanes; otherwise builds for this execution from `snapshot`.
pub(crate) fn privileged_with_registry(
    snapshot: &Snapshot,
    registry: Option<&super::BeaconQueryIndexes>,
    at: CommitSeq,
    call: &PreparedProcedureCall,
    arguments: &[GraphValue],
    remaining: GqlQueryPolicy,
    cx: &QueryCx,
) -> Result<GqlQueryExecution<GraphValueRow>, GqlQueryError<GqlError, Cancel>> {
    let (search, eligible) =
        HybridSearch::bind_snapshot_filtered(call, arguments, at, remaining).map_err(refuse)?;
    let spent = Cell::new(0_u64);
    let admitted = Cell::new(0_u64);
    let work = RefCell::new(Meter::new(search.options.policy.max_work_units, |units| {
        spent.set(spent.get().saturating_add(units as u64));
        cx.checkpoint()
    }));
    let admit = |_: &VertexRow| {
        admitted.set(admitted.get() + 1);
        Ok(true)
    };
    let result = (|| {
        if let Some(registry) = registry
            && matches!(
                search.graph_access,
                GraphAccess::Indexed | GraphAccess::Demand
            )
        {
            let filter = EndpointFilter::prepare(
                eligible,
                search.k,
                remaining.evaluator.max_scratch_entries,
                &mut SharedWork(&work),
            )?;
            let result = if search.graph_access == GraphAccess::Demand {
                search.demand_budgeted(remaining, filter.scratch_entries(), |options| {
                    demand::evaluate_privileged(
                        snapshot,
                        at,
                        options,
                        search.query(),
                        search.expansion(),
                        &work,
                        registry,
                        admit,
                        |id| filter.admits(id, &work),
                    )
                })
            } else {
                indexed::evaluate_privileged(
                    snapshot,
                    at,
                    &search.options,
                    search.query(),
                    search.expansion(),
                    &work,
                    registry,
                    admit,
                    |id| filter.admits(id, &work),
                )
                .map(|hits| (hits, 0))
            };
            return filter.finish(result).and_then(|(hits, source_entries)| {
                let scratch = filter
                    .scratch_entries()
                    .checked_add(source_entries)
                    .ok_or(BeaconError::Invariant("demand scratch accounting overflow"))?;
                Ok((hits, scratch))
            });
        }
        search.execute_filtered(
            eligible,
            remaining,
            snapshot,
            at,
            &work,
            None,
            Scan::Metered,
            admit,
            |_| true,
            |_| true,
            |_| true,
        )
    })();
    let (hits, filter_entries) = work
        .into_inner()
        .finish::<ReadError, _>(result)
        .map_err(failure)?;
    let value = search.rows(hits);
    Ok(GqlQueryExecution {
        rows: GqlExecutionStats {
            snapshot_records: admitted.get(),
            result_rows: value.len() as u64,
        },
        evaluator: GlaExecutionStats {
            work_units: spent.get(),
            scratch_entries: filter_entries + value.len() as u64,
        },
        value,
    })
}

#[cfg(test)]
#[path = "procedure/indexed_tests.rs"]
mod indexed_tests;

#[cfg(test)]
#[path = "procedure/mixed_demand_tests.rs"]
mod mixed_demand_tests;
