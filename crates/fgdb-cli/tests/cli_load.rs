//! Real subprocess ingestion, checkpoint recovery, and caller-keyed engine differential.
// The binary root (src/main.rs) takes the same limit: proving `Send` for
// an in-process open here descends the whole verified-reopen future.
#![recursion_limit = "256"]
use asupersync::{Budget, runtime::RuntimeBuilder};
use fgdb::{
    BulkEdge, BulkLoadCheckpoint, BulkLoadPolicy, BulkRow, BulkVertex, Database, DatabaseKeys,
};
use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId};
use fgdb_gql::algebra::GraphValue;
use fgdb_gql::{GqlParameters, GqlQueryPolicy, GraphSymbol, GraphSymbolKind, PreparedGraphText};
use fgdb_types::{
    CanonicalPropertyValue, CanonicalScalar, CommitSeq, DatabaseSecurityNamespaceId, EId,
    PurposeContexts, QueryCx, VId,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Debug, PartialEq, Eq)]
enum Json {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
}
impl Json {
    fn object(&self) -> &BTreeMap<String, Self> {
        let Self::Object(value) = self else {
            panic!("expected object: {self:?}")
        };
        value
    }
    fn get(&self, key: &str) -> &Self {
        &self.object()[key]
    }
    fn string(&self) -> &str {
        let Self::String(value) = self else {
            panic!("expected string: {self:?}")
        };
        value
    }
    fn unsigned(&self) -> u64 {
        let Self::Number(value) = self else {
            panic!("expected number: {self:?}")
        };
        value.parse().unwrap()
    }
    fn array(&self) -> &[Self] {
        let Self::Array(value) = self else {
            panic!("expected array: {self:?}")
        };
        value
    }
}

// Same dependency-free JSON-reader convention as cli_robot.rs. Parse values,
// not substrings: escaped strings, duplicated fields and trailing bytes matter.
struct Parser<'a> {
    input: &'a str,
    offset: usize,
}
impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.input.as_bytes().get(self.offset).copied()
    }
    fn take(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.offset += 1;
            true
        } else {
            false
        }
    }
    fn expect(&mut self, byte: u8) {
        assert!(
            self.take(byte),
            "expected {byte} at {} in {:?}",
            self.offset,
            self.input
        );
    }
    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.offset += 1;
        }
    }
    fn quad(&mut self) -> u32 {
        let mut result = 0;
        for _ in 0..4 {
            result = result * 16 + char::from(self.peek().unwrap()).to_digit(16).unwrap();
            self.offset += 1;
        }
        result
    }
    fn string(&mut self) -> String {
        self.expect(b'"');
        let mut result = String::new();
        loop {
            match self.peek().expect("terminated JSON string") {
                b'"' => {
                    self.offset += 1;
                    return result;
                }
                b'\\' => {
                    self.offset += 1;
                    let escape = self.peek().unwrap();
                    self.offset += 1;
                    result.push(match escape {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'b' => '\u{08}',
                        b'f' => '\u{0c}',
                        b'u' => {
                            let first = self.quad();
                            let scalar = if (0xd800..=0xdbff).contains(&first) {
                                self.expect(b'\\');
                                self.expect(b'u');
                                let second = self.quad();
                                assert!((0xdc00..=0xdfff).contains(&second));
                                0x10000 + ((first - 0xd800) << 10) + second - 0xdc00
                            } else {
                                first
                            };
                            char::from_u32(scalar).unwrap()
                        }
                        _ => panic!("invalid JSON escape"),
                    });
                }
                0..=31 => panic!("unescaped JSON control"),
                _ => {
                    let ch = self.input[self.offset..].chars().next().unwrap();
                    self.offset += ch.len_utf8();
                    result.push(ch);
                }
            }
        }
    }
    fn value(&mut self) -> Json {
        self.space();
        match self.peek().unwrap() {
            b'"' => Json::String(self.string()),
            b'{' => {
                self.offset += 1;
                self.space();
                let mut fields = BTreeMap::new();
                if self.take(b'}') {
                    return Json::Object(fields);
                }
                loop {
                    self.space();
                    let key = self.string();
                    self.space();
                    self.expect(b':');
                    assert!(
                        fields.insert(key, self.value()).is_none(),
                        "duplicate JSON field"
                    );
                    self.space();
                    if self.take(b'}') {
                        break;
                    }
                    self.expect(b',');
                }
                Json::Object(fields)
            }
            b'[' => {
                self.offset += 1;
                self.space();
                let mut values = Vec::new();
                if self.take(b']') {
                    return Json::Array(values);
                }
                loop {
                    values.push(self.value());
                    self.space();
                    if self.take(b']') {
                        break;
                    }
                    self.expect(b',');
                }
                Json::Array(values)
            }
            b'n' | b't' | b'f' => {
                let (literal, value) = match self.peek().unwrap() {
                    b'n' => ("null", Json::Null),
                    b't' => ("true", Json::Bool(true)),
                    _ => ("false", Json::Bool(false)),
                };
                assert!(self.input[self.offset..].starts_with(literal));
                self.offset += literal.len();
                value
            }
            b'-' | b'0'..=b'9' => {
                let start = self.offset;
                self.take(b'-');
                if !self.take(b'0') {
                    let digits = self.offset;
                    while matches!(self.peek(), Some(b'0'..=b'9')) {
                        self.offset += 1;
                    }
                    assert!(self.offset > digits);
                }
                Json::Number(self.input[start..self.offset].to_owned())
            }
            _ => panic!("invalid JSON value"),
        }
    }
}
fn json(input: &str) -> Json {
    let mut parser = Parser { input, offset: 0 };
    let result = parser.value();
    parser.space();
    assert_eq!(parser.offset, input.len());
    result
}
fn quote(input: &str) -> String {
    let mut result = String::from("\"");
    for ch in input.chars() {
        match ch {
            '"' => result.push_str("\\\""),
            '\\' => result.push_str("\\\\"),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            _ => {
                assert!(!ch.is_control());
                result.push(ch);
            }
        }
    }
    result.push('"');
    result
}
fn encode(value: &Json) -> String {
    match value {
        Json::Null => "null".into(),
        Json::Bool(value) => value.to_string(),
        Json::Number(value) => value.clone(),
        Json::String(value) => quote(value),
        Json::Array(values) => format!(
            "[{}]",
            values.iter().map(encode).collect::<Vec<_>>().join(",")
        ),
        Json::Object(fields) => format!(
            "{{{}}}",
            fields
                .iter()
                .map(|(key, value)| format!("{}:{}", quote(key), encode(value)))
                .collect::<Vec<_>>()
                .join(",")
        ),
    }
}
struct Outcome {
    output: Output,
    events: Vec<Json>,
}
impl Outcome {
    fn new(output: Output) -> Self {
        let stdout = std::str::from_utf8(&output.stdout).unwrap();
        assert!(stdout.ends_with('\n'), "{stdout:?}");
        let events: Vec<_> = stdout.lines().map(json).collect();
        assert_eq!(events[0], json(r#"{"v":1,"event":"invocation"}"#));
        for event in &events {
            assert_eq!(event.get("v").unsigned(), 1);
        }
        Self { output, events }
    }
    fn success(&self) -> &Self {
        assert!(
            self.output.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&self.output.stdout),
            String::from_utf8_lossy(&self.output.stderr)
        );
        assert!(self.output.stderr.is_empty());
        self
    }
    fn terminal(&self) -> &Json {
        self.events.last().unwrap()
    }
    fn progress(&self) -> Vec<(u64, u64)> {
        self.events
            .iter()
            .filter(|event| event.get("event").string() == "progress")
            .map(|event| {
                assert_eq!(
                    event
                        .object()
                        .keys()
                        .map(String::as_str)
                        .collect::<Vec<_>>(),
                    ["event", "rows", "seq", "v"]
                );
                (event.get("rows").unsigned(), event.get("seq").unsigned())
            })
            .collect()
    }
    fn loaded(&self, rows: usize, chunks: usize, frontier: u64) {
        self.success();
        assert_eq!(
            *self.terminal(),
            json(&format!(
                r#"{{"v":1,"event":"result","kind":"loaded","seq":{frontier},"count":{rows},"statements":{chunks}}}"#
            ))
        );
    }
    fn refusal(&self, kind: &str, line: Option<usize>) {
        assert_eq!(self.output.status.code(), Some(3), "{:?}", self.output);
        assert_eq!(self.terminal().get("event").string(), "error");
        assert_eq!(self.terminal().get("class").string(), "query");
        let diagnostics = self.terminal().get("diagnostics");
        let text = format!("{diagnostics:?}");
        assert!(text.contains(kind), "expected {kind}: {text}");
        if let Some(line) = line {
            assert!(
                text.contains(&format!("line {line}:")),
                "expected 1-based line {line}: {text}"
            );
        }
    }
}
fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "fgdb-cli-load-{name}-{}-{time}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}
fn keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0x5a; 32],
        DatabaseSecurityNamespaceId([0x77; 32]),
        [0x3c; 32],
    )
}
struct Fixture {
    root: PathBuf,
    db: PathBuf,
    key: PathBuf,
    input: PathBuf,
    checkpoint: PathBuf,
    basis: u64,
}
impl Fixture {
    fn new(name: &str, input: &str) -> Self {
        let root = scratch(name);
        std::fs::create_dir(&root).unwrap();
        let key = root.join("keys");
        std::fs::write(
            &key,
            format!(
                "{}\n{}\n{}\n",
                "5a".repeat(32),
                "77".repeat(32),
                "3c".repeat(32)
            ),
        )
        .unwrap();
        // Key files must be owner-only (the CLI refuses group/other bits).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut result = Self {
            db: root.join("db"),
            input: root.join("input.ndjson"),
            checkpoint: root.join("checkpoint"),
            key,
            root,
            basis: 0,
        };
        std::fs::write(&result.input, input).unwrap();
        let created = result.run("create", &[]);
        created.success();
        result.basis = created.terminal().get("seq").unsigned();
        result
    }
    fn command(&self, verb: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_fgdb"));
        command
            .env_remove("FGDB_LOAD_CRASH_CHUNK")
            .env_remove("FGDB_LOAD_CRASH_POINT");
        command
            .args(["--robot", verb, "--db"])
            .arg(&self.db)
            .arg("--key-file")
            .arg(&self.key);
        command.args([
            "--label",
            "Person=1",
            "--label",
            "Other=2",
            "--relation",
            "R=1",
            "--relation",
            "S=2",
            "--property",
            "p=1",
            "--property",
            "k=2",
            "--property",
            "text=3",
            "--property",
            "active=4",
            "--property",
            "nullable=5",
        ]);
        command
    }
    fn run(&self, verb: &str, args: &[&str]) -> Outcome {
        Outcome::new(self.command(verb).args(args).output().unwrap())
    }
    fn load_command(&self, chunk: Option<usize>) -> Command {
        let mut command = self.command("load");
        command
            .arg("--input")
            .arg(&self.input)
            .arg("--checkpoint")
            .arg(&self.checkpoint);
        if let Some(chunk) = chunk {
            command.arg("--rows-per-chunk").arg(chunk.to_string());
        }
        command
    }
    fn load(&self, chunk: Option<usize>) -> Outcome {
        Outcome::new(self.load_command(chunk).output().unwrap())
    }
    fn checkpoint(&self) -> BulkLoadCheckpoint {
        let text = std::fs::read_to_string(&self.checkpoint).unwrap();
        let value = json(&text);
        if value.get("v").unsigned() == 2 {
            assert!(
                text.len() <= 1024,
                "compact receipt must not grow with key maps"
            );
            assert!(!value.object().contains_key("vertices"));
            assert!(!value.object().contains_key("edges"));
            return self.compact_checkpoint(&value);
        }
        assert_eq!(value.get("v").unsigned(), 1);
        BulkLoadCheckpoint {
            vertices: value
                .get("vertices")
                .object()
                .iter()
                .map(|(key, id)| {
                    let n: u128 = id.string().parse().unwrap();
                    assert_eq!(n.to_string(), id.string());
                    (key.clone(), VId(n))
                })
                .collect(),
            edges: value
                .get("edges")
                .object()
                .iter()
                .map(|(key, id)| {
                    let n: u128 = id.string().parse().unwrap();
                    assert_eq!(n.to_string(), id.string());
                    (key.clone(), EId(n))
                })
                .collect(),
            next_row: value.get("next_row").unsigned() as usize,
            frontier: CommitSeq(value.get("frontier").unsigned()),
            committed_chunks: value.get("committed_chunks").unsigned() as usize,
        }
    }

    // Generated fixtures carry an independent unique ordinal property K in
    // each element kind. Recover caller keys through public HISTORICAL reads,
    // not the loader's issue-order pairing or its checkpoint decoder. Existing
    // logical() comparisons still check every label, property, endpoint and
    // relation, as well as missing/extra elements and aliased identities.
    fn compact_checkpoint(&self, value: &Json) -> BulkLoadCheckpoint {
        let mut cp = BulkLoadCheckpoint {
            next_row: usize::try_from(value.get("next_row").unsigned()).unwrap(),
            frontier: CommitSeq(value.get("frontier").unsigned()),
            committed_chunks: usize::try_from(value.get("committed_chunks").unsigned()).unwrap(),
            ..BulkLoadCheckpoint::default()
        };
        let source: Vec<_> = std::fs::read_to_string(&self.input)
            .unwrap()
            .lines()
            .take(cp.next_row)
            .map(json)
            .collect();
        assert_eq!(source.len(), cp.next_row);
        let mut vertex_keys = BTreeMap::new();
        let mut edge_keys = BTreeMap::new();
        for row in &source {
            let ordinal: i64 = row
                .get("props")
                .get("k")
                .string()
                .strip_prefix("int:")
                .unwrap()
                .parse()
                .unwrap();
            let keys = match row.get("kind").string() {
                "vertex" => &mut vertex_keys,
                "edge" => &mut edge_keys,
                _ => panic!("generated element kind"),
            };
            assert!(
                keys.insert(ordinal, row.get("key").string().to_owned())
                    .is_none()
            );
        }
        let ordinal = |props: &[(PropertyKeyId, CanonicalPropertyValue)]| {
            let (_, CanonicalPropertyValue::Scalar(CanonicalScalar::Int(value))) = props
                .iter()
                .find(|(key, _)| *key == K)
                .expect("fixture ordinal must survive")
            else {
                panic!("fixture ordinal must retain integer type");
            };
            *value
        };
        runtime_check(async |contexts| {
            let db = open(&self.db, &contexts).await;
            // A commit may be durable beyond this receipt. Using the live
            // frontier here would erase the checkpoint-before-ACK negative.
            let vertices = db.vertices_at(cp.frontier).unwrap();
            let edges = db.edges_at(cp.frontier).unwrap();
            assert_eq!(vertices.len(), vertex_keys.len());
            assert_eq!(edges.len(), edge_keys.len());
            for row in vertices {
                let key = vertex_keys
                    .get(&ordinal(&row.props))
                    .expect("unexpected vertex");
                assert!(cp.vertices.insert(key.clone(), row.vid).is_none());
            }
            for row in edges {
                let key = edge_keys
                    .get(&ordinal(&row.props))
                    .expect("unexpected edge");
                assert!(cp.edges.insert(key.clone(), row.entry.eid).is_none());
            }
        });
        assert_eq!(cp.vertices.len(), vertex_keys.len());
        assert_eq!(cp.edges.len(), edge_keys.len());
        assert_eq!(
            identity_hash(&source, &cp),
            value.get("identity_hash").string()
        );
        cp
    }
}

// Independent byte-vector transcript oracle. The production path incrementally
// advances a cloned source cursor and streams fields into a Hasher instead.
fn identity_hash(source: &[Json], cp: &BulkLoadCheckpoint) -> String {
    let domain = b"fgdb.cli.load.identity-prefix.v2\0";
    let mut digest = fgdb_crypto::hash(domain).0;
    for row in source {
        let key = row.get("key").string();
        let (kind, id) = match row.get("kind").string() {
            "vertex" => (0_u8, cp.vertices[key].0),
            "edge" => (1_u8, cp.edges[key].0),
            _ => panic!("source kind"),
        };
        let mut bytes = domain.to_vec();
        bytes.extend_from_slice(&digest);
        bytes.push(kind);
        bytes.extend_from_slice(&u64::try_from(key.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(key.as_bytes());
        bytes.extend_from_slice(&id.to_be_bytes());
        digest = fgdb_crypto::hash(&bytes).0;
    }
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}
const P: PropertyKeyId = PropertyKeyId(1);
const K: PropertyKeyId = PropertyKeyId(2);
const R: RelationId = RelationId(1);
const S: RelationId = RelationId(2);
fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(R)),
        (GraphSymbolKind::Relation, "S") => Some(GraphSymbol::Relation(S)),
        (GraphSymbolKind::Label, "Person") => Some(GraphSymbol::Label(LabelId(1))),
        (GraphSymbolKind::Property, "p") => Some(GraphSymbol::Property(P)),
        (GraphSymbolKind::Property, "k") => Some(GraphSymbol::Property(K)),
        _ => None,
    }
}
fn query_text(relation: RelationId) -> String {
    format!(
        "MATCH (a)-[:{}]->(b) RETURN ALL a.k AS ak, b.k AS bk",
        if relation == R { "R" } else { "S" }
    )
}
fn answers(db: &Database, cx: &QueryCx, relation: RelationId) -> Vec<Vec<i64>> {
    let query = PreparedGraphText::prepare(&query_text(relation), symbols)
        .unwrap()
        .bind_parameters(&GqlParameters::new())
        .unwrap();
    let mut rows: Vec<Vec<i64>> = db
        .execute_graph_pattern_governed(
            cx,
            &query,
            GqlQueryPolicy::new(100_000, 100_000, 10_000_000, 10_000_000),
        )
        .unwrap()
        .value
        .iter()
        .map(|row| {
            row.values()
                .iter()
                .map(|value| {
                    let GraphValue::Scalar(CanonicalScalar::Int(value)) = value else {
                        panic!("expected int {value:?}")
                    };
                    *value
                })
                .collect()
        })
        .collect();
    rows.sort();
    rows
}
fn cli_answers(fixture: &Fixture, relation: RelationId) -> Vec<Vec<i64>> {
    let output = fixture.run("query", &[&query_text(relation)]);
    output.success();
    let mut rows: Vec<Vec<i64>> = output
        .events
        .iter()
        .filter(|row| row.get("event").string() == "row")
        .map(|row| {
            row.get("cells")
                .array()
                .iter()
                .map(|cell| {
                    assert_eq!(cell.get("type").string(), "int");
                    cell.get("value").string().parse().unwrap()
                })
                .collect()
        })
        .collect();
    rows.sort();
    rows
}
type Vertices = BTreeMap<String, (Vec<LabelId>, Vec<(PropertyKeyId, CanonicalPropertyValue)>)>;
type Edges = BTreeMap<
    String,
    (
        String,
        String,
        RelationId,
        Vec<(PropertyKeyId, CanonicalPropertyValue)>,
    ),
>;
fn logical(db: &Database, checkpoint: &BulkLoadCheckpoint) -> (Vertices, Edges) {
    let vertices: BTreeMap<_, _> = checkpoint
        .vertices
        .iter()
        .map(|(key, id)| (*id, key.clone()))
        .collect();
    let edges: BTreeMap<_, _> = checkpoint
        .edges
        .iter()
        .map(|(key, id)| (*id, key.clone()))
        .collect();
    assert_eq!(
        vertices.len(),
        checkpoint.vertices.len(),
        "caller keys cannot alias identities"
    );
    assert_eq!(edges.len(), checkpoint.edges.len());
    let actual_vertices = db.vertices().unwrap();
    let actual_edges = db.edges().unwrap();
    assert_eq!(
        actual_vertices.len(),
        vertices.len(),
        "no unmapped duplicate vertices"
    );
    assert_eq!(
        actual_edges.len(),
        edges.len(),
        "no unmapped duplicate edges"
    );
    (
        actual_vertices
            .into_iter()
            .map(|row| (vertices[&row.vid].clone(), (row.labels, row.props)))
            .collect(),
        actual_edges
            .into_iter()
            .map(|row| {
                (
                    edges[&row.entry.eid].clone(),
                    (
                        vertices[&row.entry.src].clone(),
                        vertices[&row.entry.dst].clone(),
                        row.entry.relation,
                        row.props,
                    ),
                )
            })
            .collect(),
    )
}
fn expected(rows: &[BulkRow]) -> (Vertices, Edges) {
    // Source NULLs remain in generated()/ndjson() and in the sealed raw source.
    // The independent graph oracle reflects GQL's top-level NULL-as-absence
    // semantics; all nonnull typed values remain exact.
    let stored = |props: &[(PropertyKeyId, CanonicalPropertyValue)]| {
        props
            .iter()
            .filter(|(_, value)| {
                !matches!(value, CanonicalPropertyValue::Scalar(CanonicalScalar::Null))
            })
            .cloned()
            .collect()
    };
    let mut vertices = BTreeMap::new();
    let mut edges = BTreeMap::new();
    for row in rows {
        match row {
            BulkRow::Vertex(row) => {
                assert!(
                    vertices
                        .insert(row.key.clone(), (row.labels.clone(), stored(&row.props)))
                        .is_none()
                );
            }
            BulkRow::Edge(row) => {
                assert!(
                    edges
                        .insert(
                            row.key.clone(),
                            (
                                row.source.key().unwrap().to_owned(),
                                row.destination.key().unwrap().to_owned(),
                                row.relation,
                                stored(&row.props)
                            )
                        )
                        .is_none()
                );
            }
        }
    }
    (vertices, edges)
}
fn props(n: usize, payload: i64) -> Vec<(PropertyKeyId, CanonicalPropertyValue)> {
    vec![
        (P, CanonicalScalar::Int(payload).into()),
        (K, CanonicalScalar::Int(n as i64).into()),
        (
            PropertyKeyId(3),
            CanonicalScalar::ucs_basic_text(&format!("row {n}: \"quoted\" \\ newline\nUnicode λ"))
                .unwrap()
                .into(),
        ),
        (
            PropertyKeyId(4),
            CanonicalScalar::Bool(n.is_multiple_of(2)).into(),
        ),
        (PropertyKeyId(5), CanonicalScalar::Null.into()),
    ]
}
fn generated(seed: u64) -> Vec<BulkRow> {
    let mut state = seed;
    let mut next = || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        state >> 17
    };
    let mut rows = Vec::with_capacity(256);
    for n in 0..48 {
        rows.push(BulkRow::Vertex(BulkVertex {
            key: format!("v{n}"),
            labels: vec![LabelId(if n % 3 == 0 { 2 } else { 1 })],
            props: props(n, (next() % 1999) as i64 - 999),
        }));
    }
    for n in 0..208 {
        rows.push(BulkRow::Edge(BulkEdge {
            key: format!("e{n}"),
            source: format!("v{}", next() % 48).into(),
            destination: format!("v{}", next() % 48).into(),
            relation: if n % 2 == 0 { R } else { S },
            props: props(n, (next() % 1999) as i64 - 999),
        }));
    }
    rows
}
fn ndjson(rows: &[BulkRow]) -> String {
    let properties = |props: &[(PropertyKeyId, CanonicalPropertyValue)]| {
        props
            .iter()
            .map(|(key, value)| {
                let name = match key.0 {
                    1 => "p",
                    2 => "k",
                    3 => "text",
                    4 => "active",
                    5 => "nullable",
                    _ => panic!("unknown test property"),
                };
                let value = match value {
                    CanonicalPropertyValue::Scalar(CanonicalScalar::Int(value)) => {
                        format!("int:{value}")
                    }
                    CanonicalPropertyValue::Scalar(CanonicalScalar::Bool(value)) => {
                        format!("bool:{value}")
                    }
                    CanonicalPropertyValue::Scalar(CanonicalScalar::Null) => "null".into(),
                    _ if *key == PropertyKeyId(3) => {
                        // Derive text from the independent ordinal property; the logical
                        // comparison below checks its actual persisted canonical value.
                        let (_, CanonicalPropertyValue::Scalar(CanonicalScalar::Int(n))) =
                            props.iter().find(|(key, _)| *key == K).unwrap()
                        else {
                            panic!("ordinal")
                        };
                        format!("text:row {n}: \"quoted\" \\ newline\nUnicode λ")
                    }
                    _ => panic!("unsupported generated value"),
                };
                format!("{}:{}", quote(name), quote(&value))
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    rows.iter().map(|row| match row {
        BulkRow::Vertex(row) => format!("{{\"kind\":\"vertex\",\"key\":{},\"labels\":[{}],\"props\":{{{}}}}}\n", quote(&row.key), row.labels.iter().map(|label| quote(if label.0 == 1 { "Person" } else { "Other" })).collect::<Vec<_>>().join(","), properties(&row.props)),
        BulkRow::Edge(row) => format!("{{\"kind\":\"edge\",\"key\":{},\"source\":{},\"destination\":{},\"relation\":{},\"props\":{{{}}}}}\n", quote(&row.key), quote(row.source.key().unwrap()), quote(row.destination.key().unwrap()), quote(if row.relation == R { "R" } else { "S" }), properties(&row.props)),
    }).collect()
}
fn runtime_check(test: impl AsyncFnOnce(PurposeContexts)) {
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    runtime.block_on(test(PurposeContexts::narrow_runtime_root(&root)));
}
async fn open(path: &Path, contexts: &PurposeContexts) -> Database {
    Database::open(&contexts.commit(), path, keys())
        .await
        .unwrap()
}

#[test]
fn load_progress_and_exact_typed_values() {
    let rows = generated(7);
    let fixture = Fixture::new("values", &ndjson(&rows[..53]));
    let outcome = fixture.load(Some(11));
    outcome.loaded(53, 5, fixture.basis + 5);
    assert_eq!(
        outcome.progress(),
        vec![
            (11, fixture.basis + 1),
            (22, fixture.basis + 2),
            (33, fixture.basis + 3),
            (44, fixture.basis + 4),
            (53, fixture.basis + 5)
        ]
    );
    let checkpoint = fixture.checkpoint();
    assert_eq!(
        (
            checkpoint.next_row,
            checkpoint.committed_chunks,
            checkpoint.frontier
        ),
        (53, 5, CommitSeq(fixture.basis + 5))
    );
    runtime_check(async |contexts| {
        let mut db = open(&fixture.db, &contexts).await;
        db.ensure_delta_window(&contexts.commit(), CommitSeq(fixture.basis))
            .await
            .unwrap();
        assert_eq!(logical(&db, &checkpoint), expected(&rows[..53]));
        assert_eq!(db.delta_since(CommitSeq(fixture.basis)).unwrap().count(), 5);
    });
}

#[test]
fn default_chunk_size_and_completed_resume_do_not_invent_commits() {
    let rows = generated(9);
    let fixture = Fixture::new("default", &ndjson(&rows));
    fixture.load(None).loaded(256, 1, fixture.basis + 1);
    let saved = std::fs::read(&fixture.checkpoint).unwrap();
    let resumed = fixture.load(None);
    resumed.loaded(256, 1, fixture.basis + 1);
    assert!(resumed.progress().is_empty());
    assert_eq!(
        saved,
        std::fs::read(&fixture.checkpoint).unwrap(),
        "completed checkpoint encoding is stable"
    );
}

/// Without --rows-per-chunk the loader fits chunks to the input
/// (fgdb-hkp7k): 3,000 small rows commit as ONE chunk, past the old fixed
/// 1,000-row default, and 3,000 rows carrying 3,000 characters of text each
/// (~3.4 KB of transcript and of capsule template: text is group-encoded,
/// 8 bytes to 9) take the largest power of two whose every chunk stays
/// within the 8 MiB transcript cap and the 8 MiB template budget, 2,048, so
/// they commit as 2,048 + 952. (Before the template budget the fit held
/// chunks to half the transcript cap, and 1,500-character rows did this.)
#[test]
fn the_default_chunk_is_fitted_to_the_input() {
    let small: String = (0..3000)
        .map(|n| {
            format!(
                "{{\"kind\":\"vertex\",\"key\":\"v{n}\",\"labels\":[\"Person\"],\"props\":{{\"p\":\"int:{n}\"}}}}\n"
            )
        })
        .collect();
    let fixture = Fixture::new("fit-small", &small);
    let outcome = fixture.load(None);
    outcome.loaded(3000, 1, fixture.basis + 1);
    assert_eq!(outcome.progress(), [(3000, fixture.basis + 1)]);

    let text = "x".repeat(3000);
    let large: String = (0..3000)
        .map(|n| {
            format!(
                "{{\"kind\":\"vertex\",\"key\":\"v{n}\",\"labels\":[\"Person\"],\"props\":{{\"text\":\"text:{text}\"}}}}\n"
            )
        })
        .collect();
    let fixture = Fixture::new("fit-large", &large);
    let outcome = fixture.load(None);
    outcome.loaded(3000, 2, fixture.basis + 2);
    assert_eq!(
        outcome.progress(),
        [(2048, fixture.basis + 1), (3000, fixture.basis + 2)]
    );
}

/// The whole-input row and key-byte bounds are the caller's: a graph past the
/// engine defaults (1,000,000 rows) needs no rebuild to load. Each bound admits
/// an input exactly at it and refuses one row or byte past it, before anything
/// commits; omitting a flag keeps its default.
#[test]
fn source_row_and_key_byte_bounds_are_caller_selected() {
    let rows: String = (0..300)
        .map(|n| {
            format!(
                "{{\"kind\":\"vertex\",\"key\":\"v{n:03}\",\"labels\":[\"Person\"],\"props\":{{\"p\":\"int:{n}\"}}}}\n"
            )
        })
        .collect();
    // 300 keys of four bytes each: 1,200 key bytes.
    for (flags, admitted, refusal) in [
        (vec!["--max-source-rows", "300"], true, ""),
        (vec!["--max-source-rows", "299"], false, "source_rows"),
        (vec!["--max-total-key-bytes", "1200"], true, ""),
        (
            vec!["--max-total-key-bytes", "1199"],
            false,
            "total_key_bytes",
        ),
        (vec![], true, ""),
    ] {
        let fixture = Fixture::new("source-bounds", &rows);
        let outcome = Outcome::new(fixture.load_command(None).args(&flags).output().unwrap());
        if admitted {
            outcome.loaded(300, 1, fixture.basis + 1);
        } else {
            outcome.refusal(refusal, None);
            assert!(outcome.progress().is_empty(), "{flags:?}");
            runtime_check(async |contexts| {
                let db = open(&fixture.db, &contexts).await;
                assert_eq!(
                    db.frontier().unwrap(),
                    CommitSeq(fixture.basis),
                    "{flags:?}"
                );
            });
        }
    }
    // Repeating a bound, or a non-decimal bound, is a usage error.
    let fixture = Fixture::new("source-bounds-usage", &rows);
    for flags in [
        ["--max-source-rows", "1", "--max-source-rows", "2"].as_slice(),
        ["--max-source-rows", "-1"].as_slice(),
        ["--max-source-rows", "+5"].as_slice(),
        ["--max-total-key-bytes", "many"].as_slice(),
    ] {
        let output = fixture.load_command(None).args(flags).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{flags:?}: {output:?}");
    }
}

/// Incremental ingest across invocations (fgdb-srnr7): vertices load first,
/// then a separate input's edges name them by `{label, property, value}`. A
/// match that names no committed vertex refuses at its line before anything
/// commits; an endpoint object with an unknown field is a malformed row.
#[test]
fn edges_in_a_later_load_name_committed_vertices_by_property() {
    let zones: String = (0..5)
        .map(|n| {
            format!("{{\"kind\":\"vertex\",\"key\":\"z{n}\",\"labels\":[\"Person\"],\"props\":{{\"k\":\"int:{n}\"}}}}\n")
        })
        .collect();
    let fixture = Fixture::new("match-endpoints", &zones);
    fixture.load(None).loaded(5, 1, fixture.basis + 1);
    let endpoint =
        |n: i64| format!("{{\"label\":\"Person\",\"property\":\"k\",\"value\":\"int:{n}\"}}");
    let trip = |n: usize, from: i64, to: String| {
        format!(
            "{{\"kind\":\"edge\",\"key\":\"t{n}\",\"source\":{},\"destination\":{to},\"relation\":\"R\",\"props\":{{}}}}\n",
            endpoint(from)
        )
    };
    let load = |name: &str, text: String| {
        let input = fixture.root.join(name);
        std::fs::write(&input, text).unwrap();
        Outcome::new(
            fixture
                .command("load")
                .arg("--input")
                .arg(&input)
                .output()
                .unwrap(),
        )
    };
    let frontier = fixture.basis + 1;
    // Line 3 names k=99, which no committed vertex carries.
    let refused = load(
        "bad.ndjson",
        [
            trip(0, 0, endpoint(1)),
            trip(1, 1, endpoint(2)),
            trip(2, 2, endpoint(99)),
        ]
        .concat(),
    );
    refused.refusal("UnresolvedEndpoint", Some(3));
    // The refusal names the endpoint as the input did, not by internal IDs.
    let diagnostics = format!("{:?}", refused.terminal().get("diagnostics"));
    assert!(
        diagnostics.contains("label Person, property k, value Int(99)"),
        "{diagnostics}"
    );
    assert!(refused.progress().is_empty());
    let malformed = load(
        "malformed.ndjson",
        trip(
            0,
            0,
            "{\"property\":\"k\",\"value\":\"int:1\",\"extra\":1}".to_owned(),
        ),
    );
    malformed.refusal("MalformedRow", Some(1));
    // A key endpoint for a vertex of the same input still works beside matches.
    let trips = [
        trip(0, 0, endpoint(1)),
        trip(1, 1, endpoint(2)),
        "{\"kind\":\"vertex\",\"key\":\"fresh\",\"labels\":[\"Other\"],\"props\":{\"k\":\"int:7\"}}\n"
            .to_owned(),
        trip(2, 4, "\"fresh\"".to_owned()),
    ]
    .concat();
    load("trips.ndjson", trips).loaded(4, 1, frontier + 1);
    let answer = fixture.run(
        "query",
        &["MATCH (a:Person)-[:R]->(b) RETURN a.k AS a, b.k AS b ORDER BY a"],
    );
    answer.success();
    let rows: Vec<Vec<String>> = answer
        .events
        .iter()
        .filter(|event| event.get("event").string() == "row")
        .map(|event| {
            event
                .get("cells")
                .array()
                .iter()
                .map(|cell| cell.get("value").string().to_owned())
                .collect()
        })
        .collect();
    assert_eq!(rows, [["0", "1"], ["1", "2"], ["4", "7"]]);
}

#[test]
fn queried_vertex_cells_feed_edges_between_vertices_without_lookup_properties() {
    let fixture = Fixture::new(
        "vertex-cell-endpoints",
        concat!(
            r#"{"kind":"vertex","key":"a","labels":["Person"],"props":{}}"#,
            "\n",
            r#"{"kind":"vertex","key":"b","labels":["Other"],"props":{}}"#,
            "\n",
        ),
    );
    fixture.load(None).loaded(2, 1, fixture.basis + 1);
    let cell = |label: &str| {
        let result = fixture.run("query", &[&format!("MATCH (n:{label}) RETURN n")]);
        result.success();
        let row = result
            .events
            .iter()
            .find(|event| event.get("event").string() == "row")
            .unwrap();
        let cell = &row.get("cells").array()[0];
        assert_eq!(cell.get("type").string(), "vertex");
        cell.clone()
    };
    let from = cell("Person");
    let to = cell("Other");
    let edge = |key: &str, dest: &str| {
        format!(
            r#"{{"kind":"edge","key":"{key}","source":{},"destination":{dest},"relation":"R","props":{{}}}}"#,
            encode(&from),
        )
    };
    let load = |rows: String| {
        let path = fixture.root.join("cell-edges.ndjson");
        std::fs::write(&path, rows).unwrap();
        Outcome::new(
            fixture
                .command("load")
                .args(["--rows-per-chunk", "1", "--input"])
                .arg(path)
                .output()
                .unwrap(),
        )
    };
    let good = edge("e1", &encode(&to));
    for (destination, refusal) in [
        (
            r#"{"type":"vertex","value":"340282366920938463463374607431768211455"}"#,
            "UnresolvedEndpoint",
        ),
        (r#"{"type":"edge","value":"1"}"#, "MalformedRow"),
        (r#"{"type":"vertex","value":"01"}"#, "MalformedRow"),
        (r#"{"type":"vertex","value":1}"#, "MalformedRow"),
        (
            r#"{"type":"vertex","value":"1","label":"Person"}"#,
            "MalformedRow",
        ),
    ] {
        let result = load(format!("{good}\n{}\n", edge("e2", destination)));
        result.refusal(refusal, Some(2));
        assert!(result.progress().is_empty());
    }
    load(format!("{good}\n")).loaded(1, 1, fixture.basis + 2);
    let result = fixture.run("query", &["MATCH (a)-[:R]->(b) RETURN a,b"]);
    result.success();
    let rows: Vec<_> = result
        .events
        .iter()
        .filter(|event| event.get("event").string() == "row")
        .collect();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get("cells").array(), &[from, to]);
}

fn refusal_preserves_frontier(bad: &str, kind: &str) {
    let prefix = "{\"kind\":\"vertex\",\"key\":\"v0\",\"labels\":[\"Person\"],\"props\":{\"p\":\"int:7\"}}\n";
    let fixture = Fixture::new("refusal", &format!("{prefix}{bad}\n"));
    // A pre-existing commit makes an accidental reset-to-zero frontier visible.
    fixture
        .run("write", &["CREATE (n:Person {p:99})"])
        .success();
    let baseline = fixture.run("query", &["MATCH (n:Person) RETURN n.p AS value"]);
    baseline.success();
    let frontier = baseline.terminal().get("seq").unsigned();
    let failure = fixture.load(Some(1));
    failure.refusal(kind, Some(2));
    assert!(
        failure.progress().is_empty(),
        "full-input preflight rejects before committing"
    );
    let after = fixture.run("query", &["MATCH (n:Person) RETURN n.p AS value"]);
    after.success();
    assert_eq!(after.events, baseline.events);
    runtime_check(async |contexts| {
        let db = open(&fixture.db, &contexts).await;
        assert_eq!(db.frontier().unwrap(), CommitSeq(frontier));
        assert_eq!(db.delta_since(CommitSeq(frontier)).unwrap().count(), 0);
        assert_eq!(db.vertices().unwrap().len(), 1);
        assert!(db.edges().unwrap().is_empty());
    });
}
/// The loader reads and parses rows a batch of 16,384 lines ahead, across
/// threads (fgdb-load-beats-memgraph-xf2n8). A source spanning three
/// batches loads every row. A malformed row is reported at its own line
/// with nothing committed, whether it is a batch's last line, the next
/// batch's first, or mid-batch.
#[test]
fn rows_parsed_in_batches_keep_their_lines_and_all_load() {
    let row = |n: usize| {
        format!(
            "{{\"kind\":\"vertex\",\"key\":\"v{n}\",\"labels\":[\"Person\"],\"props\":{{\"p\":\"int:{n}\"}}}}\n"
        )
    };
    let rows: Vec<String> = (0..40_000).map(row).collect();
    let fixture = Fixture::new("batches", &rows.concat());
    fixture.load(None).loaded(40_000, 1, fixture.basis + 1);
    runtime_check(async |contexts| {
        let db = open(&fixture.db, &contexts).await;
        let vertices = db.vertices().unwrap();
        assert_eq!(vertices.len(), 40_000);
        let mut values: Vec<i64> = vertices
            .iter()
            .map(|vertex| match vertex.props[..] {
                [(_, CanonicalPropertyValue::Scalar(CanonicalScalar::Int(value)))] => value,
                _ => panic!("{vertex:?}"),
            })
            .collect();
        values.sort_unstable();
        assert!(values.iter().copied().eq(0..40_000));
    });
    for line in [16_384, 16_385, 33_000] {
        let mut bad = rows.clone();
        bad[line - 1] = "{not-json}\n".into();
        let fixture = Fixture::new("batches-bad", &bad.concat());
        let failure = fixture.load(None);
        failure.refusal("MalformedRow", Some(line));
        assert!(failure.progress().is_empty(), "line {line}");
    }
}

#[test]
fn malformed_line_is_typed_line_two_and_atomic() {
    refusal_preserves_frontier("{not-json}", "MalformedRow");
}
#[test]
fn unknown_label_relation_and_property_are_typed_line_two_and_atomic() {
    for row in [
        r#"{"kind":"vertex","key":"v1","labels":["Missing"],"props":{}}"#,
        r#"{"kind":"vertex","key":"v1","labels":["Person"],"props":{"missing":"int:1"}}"#,
        r#"{"kind":"edge","key":"e1","source":"v0","destination":"v0","relation":"Missing","props":{}}"#,
    ] {
        refusal_preserves_frontier(row, "UnknownBinding");
    }
}
#[test]
fn duplicate_caller_key_across_kinds_is_typed_line_two_and_atomic() {
    refusal_preserves_frontier(
        r#"{"kind":"edge","key":"v0","source":"v0","destination":"v0","relation":"R","props":{}}"#,
        "DuplicateCallerKey",
    );
}
#[test]
fn dangling_endpoint_is_typed_line_two_and_atomic() {
    refusal_preserves_frontier(
        r#"{"kind":"edge","key":"e1","source":"v0","destination":"missing","relation":"R","props":{}}"#,
        "DanglingEndpointKey",
    );
}
#[test]
fn unstorable_unsigned_and_invalid_parameter_are_typed_line_two_and_atomic() {
    for value in [
        "uint:18446744073709551615",
        "list:[int:1]",
        "int:not-a-number",
    ] {
        refusal_preserves_frontier(
            &format!(
                "{{\"kind\":\"vertex\",\"key\":\"v1\",\"labels\":[\"Person\"],\"props\":{{\"p\":{}}}}}",
                quote(value)
            ),
            "InvalidProperty",
        );
    }
}

fn resume_scenario(before_capsule: bool) {
    let rows = generated(0xcafe);
    let source = ndjson(&rows);
    let fixture = Fixture::new("resume", &source);
    let uninterrupted = Fixture::new("uninterrupted", &source);
    let mut interrupted_command = fixture.load_command(Some(31));
    interrupted_command.env("FGDB_LOAD_CRASH_CHUNK", "2");
    if before_capsule {
        interrupted_command.env("FGDB_LOAD_CRASH_POINT", "before-capsule");
    }
    let interrupted = Outcome::new(interrupted_command.output().unwrap());
    assert!(
        !interrupted.output.status.success(),
        "production crash seam must interrupt"
    );
    assert_eq!(
        interrupted.progress(),
        vec![(31, fixture.basis + 1), (62, fixture.basis + 2)]
    );
    let checkpoint = fixture.checkpoint();
    // This is the planted-negative witness: checkpoint-before-ack incorrectly
    // exposes the failing chunk and violates these exact durable prefix values.
    assert_eq!(
        (
            checkpoint.next_row,
            checkpoint.committed_chunks,
            checkpoint.frontier
        ),
        (62, 2, CommitSeq(fixture.basis + 2))
    );
    assert_eq!(
        (checkpoint.vertices.len(), checkpoint.edges.len()),
        (48, 14)
    );
    runtime_check(async |contexts| {
        let mut recovered = open(&fixture.db, &contexts).await;
        recovered
            .ensure_delta_window(&contexts.commit(), CommitSeq(fixture.basis))
            .await
            .unwrap();
        let committed = if before_capsule { 2 } else { 3 };
        assert_eq!(
            recovered.frontier().unwrap(),
            CommitSeq(fixture.basis + committed)
        );
        assert_eq!(
            recovered
                .delta_since(CommitSeq(fixture.basis))
                .unwrap()
                .count(),
            committed as usize
        );
        if before_capsule {
            assert_eq!(logical(&recovered, &checkpoint), expected(&rows[..62]));
        }
    });
    let resumed = fixture.load(Some(31));
    resumed.loaded(256, 9, fixture.basis + 9);
    let remaining: Vec<_> = (3..=9)
        .map(|chunk| ((chunk * 31).min(256), fixture.basis + chunk))
        .collect();
    assert_eq!(
        resumed.progress(),
        remaining,
        "recovery acknowledges each formerly unacknowledged chunk exactly once"
    );
    uninterrupted
        .load(Some(31))
        .loaded(256, 9, uninterrupted.basis + 9);
    let completed = fixture.checkpoint();
    let baseline = uninterrupted.checkpoint();
    let cli_actual = [R, S].map(|relation| cli_answers(&fixture, relation));
    let cli_reference = [R, S].map(|relation| cli_answers(&uninterrupted, relation));
    runtime_check(async |contexts| {
        let mut actual = open(&fixture.db, &contexts).await;
        actual
            .ensure_delta_window(&contexts.commit(), CommitSeq(fixture.basis))
            .await
            .unwrap();
        let reference = open(&uninterrupted.db, &contexts).await;
        assert_eq!(logical(&actual, &completed), expected(&rows));
        assert_eq!(logical(&actual, &completed), logical(&reference, &baseline));
        assert_eq!(
            actual
                .delta_since(CommitSeq(fixture.basis))
                .unwrap()
                .count(),
            9
        );
        for (index, relation) in [R, S].into_iter().enumerate() {
            let answer = answers(&reference, &contexts.query(), relation);
            assert_eq!(answers(&actual, &contexts.query(), relation), answer);
            assert_eq!(cli_actual[index], answer);
            assert_eq!(cli_reference[index], answer);
        }
    });
}
#[test]
fn checkpoint_resumes_in_new_process_without_duplicates() {
    resume_scenario(false);
}
#[test]
fn checkpoint_never_acknowledges_failed_chunk_before_capsule() {
    resume_scenario(true);
}

/// A resume without --rows-per-chunk continues at the chunk size its
/// checkpoint recorded. These 256 rows alone fit one chunk, so refitting
/// would refuse a load interrupted at 31 rows per chunk, as it refused every
/// load an older binary with a smaller fit interrupted. A different explicit
/// size is still refused, before anything commits.
#[test]
fn a_resume_without_a_chunk_size_continues_at_the_checkpoints() {
    let rows = generated(0xcafe);
    let source = ndjson(&rows);
    let fixture = Fixture::new("resume-recorded", &source);
    let uninterrupted = Fixture::new("resume-recorded-reference", &source);
    let mut interrupted = fixture.load_command(Some(31));
    interrupted
        .env("FGDB_LOAD_CRASH_CHUNK", "2")
        .env("FGDB_LOAD_CRASH_POINT", "before-capsule");
    let interrupted = Outcome::new(interrupted.output().unwrap());
    assert!(!interrupted.output.status.success());
    assert_eq!(
        interrupted.progress(),
        vec![(31, fixture.basis + 1), (62, fixture.basis + 2)]
    );
    fixture.load(Some(32)).refusal("chunk policy changed", None);
    let resumed = fixture.load(None);
    resumed.loaded(256, 9, fixture.basis + 9);
    let remaining: Vec<_> = (3..=9)
        .map(|chunk| ((chunk * 31).min(256), fixture.basis + chunk))
        .collect();
    assert_eq!(resumed.progress(), remaining);
    uninterrupted
        .load(Some(31))
        .loaded(256, 9, uninterrupted.basis + 9);
    let completed = fixture.checkpoint();
    runtime_check(async |contexts| {
        let mut actual = open(&fixture.db, &contexts).await;
        actual
            .ensure_delta_window(&contexts.commit(), CommitSeq(fixture.basis))
            .await
            .unwrap();
        let reference = open(&uninterrupted.db, &contexts).await;
        assert_eq!(logical(&actual, &completed), expected(&rows));
        for relation in [R, S] {
            assert_eq!(
                answers(&actual, &contexts.query(), relation),
                answers(&reference, &contexts.query(), relation)
            );
        }
    });
}

#[test]
fn checkpoint_future_frontier_is_invalid_resume_and_atomic() {
    let fixture = Fixture::new("future", &ndjson(&generated(11)));
    fixture.load(Some(31)).loaded(256, 9, fixture.basis + 9);
    let mut checkpoint = json(&std::fs::read_to_string(&fixture.checkpoint).unwrap());
    let Json::Object(fields) = &mut checkpoint else {
        unreachable!()
    };
    fields.insert(
        "frontier".into(),
        Json::Number((fixture.basis + 1000).to_string()),
    );
    let forged = encode(&checkpoint);
    std::fs::write(&fixture.checkpoint, &forged).unwrap();
    let failure = fixture.load(Some(31));
    failure.refusal("InvalidResume", None);
    assert!(failure.progress().is_empty());
    assert_eq!(
        std::fs::read_to_string(&fixture.checkpoint).unwrap(),
        forged
    );
    runtime_check(async |contexts| {
        let db = open(&fixture.db, &contexts).await;
        assert_eq!(db.frontier().unwrap(), CommitSeq(fixture.basis + 9));
        assert_eq!(
            db.delta_since(CommitSeq(fixture.basis + 9))
                .unwrap()
                .count(),
            0
        );
        assert_eq!(
            (db.vertices().unwrap().len(), db.edges().unwrap().len()),
            (48, 208)
        );
    });
}

#[test]
fn three_seed_256_row_subprocess_matches_bulk_load_by_caller_key_and_gql() {
    for seed in [1_u64, 0xfeed_beef, 0x1234_5678_9abc_def0] {
        let rows = generated(seed);
        assert_eq!(rows.len(), 256);
        let fixture = Fixture::new("differential", &ndjson(&rows));
        let outcome = fixture.load(Some(31));
        outcome.loaded(256, 9, fixture.basis + 9);
        assert_eq!(
            outcome.progress(),
            (1..=9)
                .map(|chunk| ((chunk * 31).min(256), fixture.basis + chunk))
                .collect::<Vec<_>>()
        );
        let checkpoint = fixture.checkpoint();
        let cli_actual = [R, S].map(|relation| cli_answers(&fixture, relation));
        runtime_check(async |contexts| {
            let mut reference =
                Database::create(&contexts.commit(), fixture.root.join("reference"), keys())
                    .await
                    .unwrap();
            // Deliberately different chunking: joins use caller keys, never a
            // coincidental common identity allocation or commit sequence.
            let reference_checkpoint = reference
                .bulk_load(
                    &contexts.query(),
                    &contexts.commit(),
                    rows.clone(),
                    BulkLoadPolicy::new(47, R),
                )
                .await
                .unwrap();
            let actual = open(&fixture.db, &contexts).await;
            assert_eq!(
                logical(&actual, &checkpoint),
                expected(&rows),
                "seed={seed}"
            );
            assert_eq!(
                logical(&actual, &checkpoint),
                logical(&reference, &reference_checkpoint),
                "seed={seed}"
            );
            for (index, relation) in [R, S].into_iter().enumerate() {
                let mut expected_answers: Vec<Vec<i64>> = rows
                    .iter()
                    .filter_map(|row| match row {
                        BulkRow::Edge(row) if row.relation == relation => Some(vec![
                            row.source
                                .key()
                                .unwrap()
                                .strip_prefix('v')
                                .unwrap()
                                .parse()
                                .unwrap(),
                            row.destination
                                .key()
                                .unwrap()
                                .strip_prefix('v')
                                .unwrap()
                                .parse()
                                .unwrap(),
                        ]),
                        _ => None,
                    })
                    .collect();
                expected_answers.sort();
                assert_eq!(
                    answers(&reference, &contexts.query(), relation),
                    expected_answers,
                    "oracle seed={seed}"
                );
                assert_eq!(
                    answers(&actual, &contexts.query(), relation),
                    expected_answers,
                    "engine seed={seed}"
                );
                assert_eq!(cli_actual[index], expected_answers, "CLI seed={seed}");
            }
        });
    }
}

fn legacy_checkpoint(value: &Json, cp: &BulkLoadCheckpoint) -> Json {
    let mut fields = value.object().clone();
    fields.insert("v".into(), Json::Number("1".into()));
    assert!(fields.remove("identity_hash").is_some());
    fields.insert(
        "vertices".into(),
        Json::Object(
            cp.vertices
                .iter()
                .map(|(key, id)| (key.clone(), Json::String(id.0.to_string())))
                .collect(),
        ),
    );
    fields.insert(
        "edges".into(),
        Json::Object(
            cp.edges
                .iter()
                .map(|(key, id)| (key.clone(), Json::String(id.0.to_string())))
                .collect(),
        ),
    );
    Json::Object(fields)
}

#[test]
fn compact_identity_commitment_refuses_a_wrong_mapping_before_overwrite_or_resume() {
    let rows = generated(0xc028);
    let fixture = Fixture::new("compact-forgery", &ndjson(&rows));
    let interrupted = Outcome::new(
        fixture
            .load_command(Some(31))
            .env("FGDB_LOAD_CRASH_CHUNK", "2")
            .env("FGDB_LOAD_CRASH_POINT", "before-capsule")
            .output()
            .unwrap(),
    );
    assert!(!interrupted.output.status.success());
    let cp = fixture.checkpoint();
    assert_eq!(cp.next_row, 62);
    let good = std::fs::read_to_string(&fixture.checkpoint).unwrap();
    let source: Vec<_> = ndjson(&rows[..cp.next_row]).lines().map(json).collect();
    // Keep valid counters, source and base identities. Only the mapping is
    // wrong, so a missing digest check cannot hide behind another refusal.
    let mut wrong = cp.clone();
    let first = wrong.vertices["v0"];
    let second = wrong.vertices["v1"];
    wrong.vertices.insert("v0".into(), second);
    wrong.vertices.insert("v1".into(), first);
    let forged_hash = identity_hash(&source, &wrong);
    let mut forged = json(&good);
    let Json::Object(fields) = &mut forged else {
        unreachable!()
    };
    assert_ne!(fields["identity_hash"].string(), forged_hash);
    fields.insert("identity_hash".into(), Json::String(forged_hash));
    let forged = encode(&forged);
    std::fs::write(&fixture.checkpoint, &forged).unwrap();
    let refusal = fixture.load(Some(31));
    refusal.refusal("identity commitment", None);
    assert!(refusal.progress().is_empty());
    assert_eq!(
        std::fs::read_to_string(&fixture.checkpoint).unwrap(),
        forged
    );
    runtime_check(async |contexts| {
        let db = open(&fixture.db, &contexts).await;
        assert_eq!(db.frontier().unwrap(), cp.frontier);
        assert_eq!(logical(&db, &cp), expected(&rows[..62]));
    });
    std::fs::write(&fixture.checkpoint, good).unwrap();
    fixture.load(Some(31)).loaded(256, 9, fixture.basis + 9);
    let completed = fixture.checkpoint();
    runtime_check(async |contexts| {
        let db = open(&fixture.db, &contexts).await;
        assert_eq!(logical(&db, &completed), expected(&rows));
    });
}

#[test]
fn legacy_maps_are_verified_before_upgrade_and_unacknowledged_history_is_reconciled() {
    let rows = generated(0xc029);
    let fixture = Fixture::new("compact-upgrade", &ndjson(&rows));
    let interrupted = Outcome::new(
        fixture
            .load_command(Some(31))
            .env("FGDB_LOAD_CRASH_CHUNK", "2")
            .env("FGDB_LOAD_CRASH_POINT", "after-marker-sync")
            .output()
            .unwrap(),
    );
    assert!(!interrupted.output.status.success());
    let cp = fixture.checkpoint();
    assert_eq!(cp.next_row, 62);
    let compact = json(&std::fs::read_to_string(&fixture.checkpoint).unwrap());
    let legacy = legacy_checkpoint(&compact, &cp);
    // Same cardinalities/frontiers but wrong identity: V1 must still use exact
    // map equality, not silently ignore its maps during the V2 migration.
    let mut wrong = cp.clone();
    let first = wrong.vertices["v0"];
    let second = wrong.vertices["v1"];
    wrong.vertices.insert("v0".into(), second);
    wrong.vertices.insert("v1".into(), first);
    let forged = encode(&legacy_checkpoint(&compact, &wrong));
    std::fs::write(&fixture.checkpoint, &forged).unwrap();
    let refusal = fixture.load(Some(31));
    refusal.refusal("InvalidResume", None);
    assert!(refusal.progress().is_empty());
    assert_eq!(
        std::fs::read_to_string(&fixture.checkpoint).unwrap(),
        forged
    );
    let mut prefix_markers = Vec::new();
    runtime_check(async |contexts| {
        let mut db = open(&fixture.db, &contexts).await;
        assert_eq!(db.frontier().unwrap(), CommitSeq(fixture.basis + 3));
        db.ensure_delta_window(&contexts.commit(), CommitSeq(fixture.basis))
            .await
            .unwrap();
        prefix_markers = db
            .delta_since(CommitSeq(fixture.basis))
            .unwrap()
            .map(|batch| batch.commit_marker_identity())
            .collect();
    });
    std::fs::write(&fixture.checkpoint, encode(&legacy)).unwrap();
    let resumed = fixture.load(Some(31));
    resumed.loaded(256, 9, fixture.basis + 9);
    assert_eq!(
        resumed.progress(),
        (3..=9)
            .map(|chunk| ((chunk * 31).min(256), fixture.basis + chunk))
            .collect::<Vec<_>>()
    );
    let upgraded = std::fs::read_to_string(&fixture.checkpoint).unwrap();
    assert_eq!(json(&upgraded).get("v").unsigned(), 2);
    assert!(upgraded.len() <= 1024);
    let completed = fixture.checkpoint();
    runtime_check(async |contexts| {
        let mut db = open(&fixture.db, &contexts).await;
        assert_eq!(logical(&db, &completed), expected(&rows));
        db.ensure_delta_window(&contexts.commit(), CommitSeq(fixture.basis))
            .await
            .unwrap();
        assert_eq!(
            db.delta_since(CommitSeq(fixture.basis))
                .unwrap()
                .take(3)
                .map(|batch| batch.commit_marker_identity())
                .collect::<Vec<_>>(),
            prefix_markers
        );
    });
}

#[test]
fn compact_receipts_resume_every_durability_boundary_with_original_sequence_progress() {
    let rows = generated(0xc02a);
    let rows = &rows[..53];
    let size = 11;
    let chunks = rows.len().div_ceil(size);
    for point in ["before-capsule", "after-d1", "after-marker-sync"] {
        for stop in 0..chunks {
            let fixture = Fixture::new("compact-boundaries", &ndjson(rows));
            let interrupted = Outcome::new(
                fixture
                    .load_command(Some(size))
                    .env("FGDB_LOAD_CRASH_CHUNK", stop.to_string())
                    .env("FGDB_LOAD_CRASH_POINT", point)
                    .output()
                    .unwrap(),
            );
            assert!(!interrupted.output.status.success(), "{point} chunk={stop}");
            let cp = fixture.checkpoint();
            // The persisted receipt may lag already delivered progress. Keep
            // the existing geometric cadence and its sequence-stable replay.
            let saved = [0, 1, 2, 2, 4][stop];
            assert_eq!(cp.next_row, saved * size, "{point} chunk={stop}");
            assert_eq!(cp.committed_chunks, saved);
            assert_eq!(cp.frontier, CommitSeq(fixture.basis + saved as u64));
            let mut markers = Vec::new();
            runtime_check(async |contexts| {
                let mut db = open(&fixture.db, &contexts).await;
                let durable = stop + usize::from(point == "after-marker-sync");
                assert_eq!(
                    db.frontier().unwrap(),
                    CommitSeq(fixture.basis + durable as u64)
                );
                db.ensure_delta_window(&contexts.commit(), CommitSeq(fixture.basis))
                    .await
                    .unwrap();
                markers = db
                    .delta_since(CommitSeq(fixture.basis))
                    .unwrap()
                    .map(|batch| batch.commit_marker_identity())
                    .collect();
            });
            let resumed = fixture.load(Some(size));
            resumed.loaded(rows.len(), chunks, fixture.basis + chunks as u64);
            assert_eq!(
                interrupted.progress(),
                (1..=stop)
                    .map(|chunk| (
                        (chunk * size).min(rows.len()) as u64,
                        fixture.basis + chunk as u64,
                    ))
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                resumed.progress(),
                (saved + 1..=chunks)
                    .map(|chunk| (
                        (chunk * size).min(rows.len()) as u64,
                        fixture.basis + chunk as u64,
                    ))
                    .collect::<Vec<_>>(),
                "{point} chunk={stop}"
            );
            let completed = fixture.checkpoint();
            runtime_check(async |contexts| {
                let mut db = open(&fixture.db, &contexts).await;
                assert_eq!(logical(&db, &completed), expected(rows));
                db.ensure_delta_window(&contexts.commit(), CommitSeq(fixture.basis))
                    .await
                    .unwrap();
                assert_eq!(
                    db.delta_since(CommitSeq(fixture.basis))
                        .unwrap()
                        .take(markers.len())
                        .map(|batch| batch.commit_marker_identity())
                        .collect::<Vec<_>>(),
                    markers
                );
            });
            let bytes = std::fs::read(&fixture.checkpoint).unwrap();
            assert!(bytes.len() <= 1024);
            let finished = fixture.load(Some(size));
            finished.loaded(rows.len(), chunks, fixture.basis + chunks as u64);
            assert!(finished.progress().is_empty());
            assert_eq!(std::fs::read(&fixture.checkpoint).unwrap(), bytes);
        }
    }
}

mod stored_lists {
    use super::*;
    use fgdb_types::{CanonicalF64, CanonicalList};

    const SOURCE: &str = concat!(
        r#"{"kind":"vertex","key":"near","labels":["Person"],"props":{"p":"json:[0.1,0.2]","k":"int:0","text":"json:[true,[null,7],[]]","nullable":"null"}}"#,
        "\n",
        r#"{"kind":"vertex","key":"far","labels":["Person"],"props":{"p":"json:[6,1]","k":"int:1","nullable":"json:[null]"}}"#,
        "\n",
        r#"{"kind":"vertex","key":"middle","labels":["Person"],"props":{"p":"json:[3,2]","k":"int:2","text":"json:[]"}}"#,
        "\n",
        r#"{"kind":"edge","key":"e0","source":"near","destination":"far","relation":"R","props":{"p":"json:[1,null,[true,2]]","k":"int:3"}}"#,
        "\n",
        r#"{"kind":"edge","key":"e1","source":"far","destination":"middle","relation":"S","props":{"p":"json:[]","k":"int:4"}}"#,
        "\n",
    );

    fn list(values: Vec<CanonicalPropertyValue>) -> CanonicalPropertyValue {
        CanonicalPropertyValue::List(CanonicalList::try_new(values).unwrap())
    }

    fn rows() -> Vec<BulkRow> {
        // Construct the expected canonical graph independently of the CLI's
        // typed-parameter decoder and native written-value conversion.
        vec![
            BulkRow::Vertex(BulkVertex {
                key: "near".into(),
                labels: vec![LabelId(1)],
                props: vec![
                    (
                        P,
                        list(vec![
                            CanonicalScalar::Float(CanonicalF64::new(0.1)).into(),
                            CanonicalScalar::Float(CanonicalF64::new(0.2)).into(),
                        ]),
                    ),
                    (K, CanonicalScalar::Int(0).into()),
                    (
                        PropertyKeyId(3),
                        list(vec![
                            CanonicalScalar::Bool(true).into(),
                            list(vec![
                                CanonicalScalar::Null.into(),
                                CanonicalScalar::Int(7).into(),
                            ]),
                            list(vec![]),
                        ]),
                    ),
                    (PropertyKeyId(5), CanonicalScalar::Null.into()),
                ],
            }),
            BulkRow::Vertex(BulkVertex {
                key: "far".into(),
                labels: vec![LabelId(1)],
                props: vec![
                    (
                        P,
                        list(vec![
                            CanonicalScalar::Int(6).into(),
                            CanonicalScalar::Int(1).into(),
                        ]),
                    ),
                    (K, CanonicalScalar::Int(1).into()),
                    (PropertyKeyId(5), list(vec![CanonicalScalar::Null.into()])),
                ],
            }),
            BulkRow::Vertex(BulkVertex {
                key: "middle".into(),
                labels: vec![LabelId(1)],
                props: vec![
                    (
                        P,
                        list(vec![
                            CanonicalScalar::Int(3).into(),
                            CanonicalScalar::Int(2).into(),
                        ]),
                    ),
                    (K, CanonicalScalar::Int(2).into()),
                    (PropertyKeyId(3), list(vec![])),
                ],
            }),
            BulkRow::Edge(BulkEdge {
                key: "e0".into(),
                source: "near".into(),
                destination: "far".into(),
                relation: R,
                props: vec![
                    (
                        P,
                        list(vec![
                            CanonicalScalar::Int(1).into(),
                            CanonicalScalar::Null.into(),
                            list(vec![
                                CanonicalScalar::Bool(true).into(),
                                CanonicalScalar::Int(2).into(),
                            ]),
                        ]),
                    ),
                    (K, CanonicalScalar::Int(3).into()),
                ],
            }),
            BulkRow::Edge(BulkEdge {
                key: "e1".into(),
                source: "far".into(),
                destination: "middle".into(),
                relation: S,
                props: vec![(P, list(vec![])), (K, CanonicalScalar::Int(4).into())],
            }),
        ]
    }

    fn resume_and_search(before_capsule: bool) {
        let fixture = Fixture::new("list-resume", SOURCE);
        let reference = Fixture::new("list-uninterrupted", SOURCE);
        let mut interrupted = fixture.load_command(Some(2));
        interrupted.env("FGDB_LOAD_CRASH_CHUNK", "1");
        if before_capsule {
            interrupted.env("FGDB_LOAD_CRASH_POINT", "before-capsule");
        }
        let interrupted = Outcome::new(interrupted.output().unwrap());
        assert!(!interrupted.output.status.success());
        assert_eq!(interrupted.progress(), [(2, fixture.basis + 1)]);
        let checkpoint = fixture.checkpoint();
        assert_eq!(checkpoint.next_row, 2);
        assert_eq!(checkpoint.committed_chunks, 1);
        assert_eq!(checkpoint.frontier, CommitSeq(fixture.basis + 1));
        let saved = std::fs::read(&fixture.checkpoint).unwrap();
        let durable = fixture.basis + if before_capsule { 1 } else { 2 };

        // Equal decoded values do not authorize replacing the sealed raw
        // source. Refuse before acknowledging or writing any remaining chunk.
        let respelled = SOURCE.replace("[0.1,0.2]", "[0.10,0.2]");
        assert_ne!(respelled, SOURCE);
        std::fs::write(&fixture.input, respelled).unwrap();
        let refusal = fixture.load(None);
        refusal.refusal("InvalidResume", None);
        assert!(refusal.progress().is_empty());
        assert_eq!(std::fs::read(&fixture.checkpoint).unwrap(), saved);
        runtime_check(async |contexts| {
            let db = open(&fixture.db, &contexts).await;
            assert_eq!(db.frontier().unwrap(), CommitSeq(durable));
        });
        std::fs::write(&fixture.input, SOURCE).unwrap();

        let resumed = fixture.load(None);
        resumed.loaded(5, 3, fixture.basis + 3);
        assert_eq!(
            resumed.progress(),
            [(4, fixture.basis + 2), (5, fixture.basis + 3)]
        );
        reference.load(Some(2)).loaded(5, 3, reference.basis + 3);
        let completed = fixture.checkpoint();
        let baseline = reference.checkpoint();
        runtime_check(async |contexts| {
            let db = open(&fixture.db, &contexts).await;
            let control = open(&reference.db, &contexts).await;
            assert_eq!(logical(&db, &completed), expected(&rows()));
            assert_eq!(logical(&db, &completed), logical(&control, &baseline));
        });

        // Every search opens a new process. The first saves a named index;
        // the second restores it from the persisted numeric-List definition.
        let search = || {
            fixture.run(
                "search",
                &[
                    "--vector",
                    "0.1,0.2",
                    "--vector-property",
                    "p",
                    "--vector-encoding",
                    "list-rounded",
                    "--vertex-label",
                    "Person",
                    "--k",
                    "3",
                    "--index-checkpoint",
                    "loaded-lists",
                ],
            )
        };
        let searched = search();
        searched.success();
        assert_eq!(searched.terminal().get("kind").string(), "searched");
        assert_eq!(searched.terminal().get("seq").unsigned(), fixture.basis + 3);
        let hits: Vec<_> = searched
            .events
            .iter()
            .filter(|event| event.get("event").string() == "row")
            .map(|event| event.get("cells").array())
            .collect();
        assert_eq!(hits.len(), 3);
        for (hit, key) in hits.iter().zip(["near", "middle", "far"]) {
            assert_eq!(hit[0].get("type").string(), "vertex");
            assert_eq!(
                hit[0].get("value").string(),
                completed.vertices[key].0.to_string()
            );
        }
        assert_eq!(hits[0][1], json(r#"{"type":"float","value":"0"}"#));
        let restored = search();
        restored.success();
        assert_eq!(restored.events, searched.events);

        let saved = std::fs::read(&fixture.checkpoint).unwrap();
        let finished = fixture.load(None);
        finished.loaded(5, 3, fixture.basis + 3);
        assert!(finished.progress().is_empty());
        assert_eq!(std::fs::read(&fixture.checkpoint).unwrap(), saved);
    }

    #[test]
    fn lists_resume_after_a_durable_unacknowledged_chunk_and_feed_vector_search() {
        resume_and_search(false);
    }

    #[test]
    fn lists_resume_before_capsule_publication_and_feed_vector_search() {
        resume_and_search(true);
    }

    #[test]
    fn invalid_collection_properties_and_nonscalar_endpoints_refuse_before_writes() {
        let too_deep = format!("json:{}0{}", "[".repeat(65), "]".repeat(65));
        for value in [
            "json:{}",
            "json:[{}]",
            "json:[1,[null,[{}]]]",
            "json:[9223372036854775808]",
            "json:[1e999]",
            &too_deep,
        ] {
            refusal_preserves_frontier(
                &format!(
                    r#"{{"kind":"vertex","key":"bad","labels":["Person"],"props":{{"p":{}}}}}"#,
                    quote(value),
                ),
                "InvalidProperty",
            );
        }
        for value in ["json:[]", "json:[1]", "json:{}", "uint:1"] {
            refusal_preserves_frontier(
                &format!(
                    r#"{{"kind":"edge","key":"bad","source":{{"property":"p","value":{}}},"destination":"v0","relation":"R","props":{{"p":"json:[1,2]"}}}}"#,
                    quote(value),
                ),
                "InvalidProperty",
            );
        }
    }
}
