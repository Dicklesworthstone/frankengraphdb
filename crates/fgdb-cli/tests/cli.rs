//! Process-level lifecycle contracts for the local-owner `fgdb` binary:
//! create, write, query, compact and reopen each run in a fresh process
//! against the real durable engine. Temporary artifacts are retained for
//! diagnosis; no fixture deletes files. Key files are created owner-only
//! (0600), as the CLI requires on Unix.
// The binary root (src/main.rs) takes the same limit: proving `Send` for
// an in-process open here descends the whole verified-reopen future.
#![recursion_limit = "256"]

use asupersync::{Budget, runtime::RuntimeBuilder};
use fgdb::{Database, DatabaseKeys, WriteBatch};
use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId};
use fgdb_types::{
    CanonicalScalar, EId, VId, context::PurposeContexts, ids::DatabaseSecurityNamespaceId,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    dir: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "fgdb-cli-{name}-{}-{now}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(
            dir.join("keys"),
            format!(
                "{}\n{}\n{}\n",
                "41".repeat(32),
                "42".repeat(32),
                "43".repeat(32)
            ),
        )
        .unwrap();
        // Key files must be owner-only (the CLI refuses group/other bits).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.join("keys"), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        Self { dir }
    }

    fn db(&self) -> PathBuf {
        self.dir.join("db")
    }

    fn run(&self, robot: bool, operation: &str, args: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_fgdb"));
        command.current_dir(&self.dir);
        if robot {
            command.arg("--robot");
        }
        command
            .arg(operation)
            .arg("--db")
            .arg(self.db())
            .args(["--key-file", "keys"])
            .args(["--label", "Person=1", "--property", "id=1"])
            .args(args);
        command.output().unwrap()
    }

    fn robot(&self, operation: &str, args: &[&str]) -> Output {
        self.run(true, operation, args)
    }

    /// A fresh invocation with no implicit test-fixture symbol declarations.
    fn discovered(&self, operation: &str, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_fgdb"))
            .current_dir(&self.dir)
            .args(["--robot", operation, "--db"])
            .arg(self.db())
            .args(["--key-file", "keys"])
            .args(args)
            .output()
            .unwrap()
    }
}

#[track_caller]
fn terminal(output: &Output) -> String {
    let stdout = String::from_utf8(output.stdout.clone()).unwrap();
    stdout.lines().last().unwrap_or("").to_owned()
}

#[track_caller]
fn succeeded(output: &Output, kind: &str) -> u64 {
    let last = terminal(output);
    assert!(
        output.status.success() && last.contains(&format!("\"kind\":\"{kind}\"")),
        "status {:?}\nstdout {}\nstderr {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let seq = last.split("\"seq\":").nth(1).unwrap();
    seq[..seq.find(|c: char| !c.is_ascii_digit()).unwrap()]
        .parse()
        .unwrap()
}

#[track_caller]
fn refused(output: &Output, code: i32, class: &str) {
    assert_eq!(
        output.status.code(),
        Some(code),
        "stdout {}\nstderr {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let last = terminal(output);
    assert!(
        last.contains(&format!("\"event\":\"error\",\"class\":\"{class}\"")),
        "{last}"
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("\"event\":\"result\""));
}

/// Every file under `root` with its bytes, so any publication is visible.
fn directory_bytes(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                files.insert(path.clone(), std::fs::read(&path).unwrap());
            }
        }
    }
    files
}

/// Copy a stopped database with ordinary file copies: adoption must establish
/// durability without relying on a writer handle in the copying process.
fn copy_directory(source: &Path, target: &Path) {
    std::fs::create_dir(target).unwrap();
    for entry in std::fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let destination = target.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_directory(&entry.path(), &destination);
        } else {
            assert!(entry.file_type().unwrap().is_file());
            std::fs::copy(entry.path(), destination).unwrap();
        }
    }
}

#[test]
fn adopt_copied_database_preserves_bytes_and_allows_fresh_process_writes() {
    let fixture = Fixture::new("adopt-copy");
    succeeded(&fixture.robot("create", &[]), "created");
    let before_seq = succeeded(
        &fixture.robot("write", &["CREATE (:Person {id: 1})"]),
        "written",
    );
    let copy = fixture.dir.join("copied database");
    copy_directory(&fixture.db(), &copy);
    let original_bytes = directory_bytes(&fixture.db());
    let copied_bytes = directory_bytes(&copy);

    // There is no key file argument or open writer in the adoption process.
    let adopted = Command::new(env!("CARGO_BIN_EXE_fgdb"))
        .args(["--robot", "adopt", "--db"])
        .arg(&copy)
        .output()
        .unwrap();
    assert!(adopted.status.success(), "{adopted:?}");
    assert!(terminal(&adopted).contains("\"kind\":\"adopted\""));
    assert_eq!(directory_bytes(&copy), copied_bytes);
    assert_eq!(directory_bytes(&fixture.db()), original_bytes);

    let write = Command::new(env!("CARGO_BIN_EXE_fgdb"))
        .args(["--robot", "write", "--db"])
        .arg(&copy)
        .arg("--key-file")
        .arg(fixture.dir.join("keys"))
        .args([
            "--label",
            "Person=1",
            "--property",
            "id=1",
            "CREATE (:Person {id: 2})",
        ])
        .output()
        .unwrap();
    assert_eq!(succeeded(&write, "written"), before_seq + 1);
    let query = Command::new(env!("CARGO_BIN_EXE_fgdb"))
        .args(["--robot", "query", "--db"])
        .arg(&copy)
        .arg("--key-file")
        .arg(fixture.dir.join("keys"))
        .args([
            "--label",
            "Person=1",
            "--property",
            "id=1",
            "MATCH (n:Person) RETURN n.id AS id ORDER BY id",
        ])
        .output()
        .unwrap();
    assert_eq!(succeeded(&query, "rows"), before_seq + 1);
    assert_eq!(
        rows(&query),
        [
            r#"{"v":1,"event":"row","cells":[{"type":"int","value":"1"}]}"#,
            r#"{"v":1,"event":"row","cells":[{"type":"int","value":"2"}]}"#,
        ]
    );
    assert_eq!(directory_bytes(&fixture.db()), original_bytes);
}

#[test]
fn adopt_refuses_non_database_and_invalid_invocations_without_writing() {
    let fixture = Fixture::new("adopt-refusals");
    let ordinary = fixture.dir.join("ordinary");
    std::fs::create_dir(&ordinary).unwrap();
    std::fs::write(ordinary.join("keep"), b"unrelated data").unwrap();
    let before = directory_bytes(&ordinary);
    let output = Command::new(env!("CARGO_BIN_EXE_fgdb"))
        .args(["--robot", "adopt", "--db"])
        .arg(&ordinary)
        .output()
        .unwrap();
    refused(&output, 4, "open");
    assert_eq!(directory_bytes(&ordinary), before);

    succeeded(&fixture.robot("create", &[]), "created");
    let before = directory_bytes(&fixture.db());
    let database = fixture.db();
    let database = database.to_str().unwrap();
    for arguments in [
        vec![],
        vec!["--db"],
        vec!["--db", database, "--db", database],
        vec!["--db", database, "--key-file", "not-read"],
        vec!["--db", database, "CREATE (:Person)"],
        vec!["--unknown", database],
        vec!["--db", ""],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_fgdb"))
            .args(["--robot", "adopt"])
            .args(arguments)
            .output()
            .unwrap();
        refused(&output, 2, "usage");
        assert_eq!(directory_bytes(&fixture.db()), before);
    }
}

/// The keys `Fixture` writes, for the embedded library.
fn keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0x41; 32],
        DatabaseSecurityNamespaceId([0x42; 32]),
        [0x43; 32],
    )
}

/// Commit through the embedded library, not the CLI.
fn seed_through_the_library(path: &Path) {
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let cx = PurposeContexts::narrow_runtime_root(&root).commit();
    runtime.block_on(async {
        let mut db = Database::open(&cx, path, keys()).await.unwrap();
        let mut batch = WriteBatch::new(RelationId(1));
        batch.create_vertex(VId(1), vec![LabelId(17)], vec![]);
        batch.create_vertex(VId(2), vec![], vec![]);
        batch.add_edge(EId(10), VId(1), VId(2), vec![]);
        db.write(&cx, batch).await.unwrap();
    });
}

fn rows(output: &Output) -> Vec<String> {
    String::from_utf8(output.stdout.clone())
        .unwrap()
        .lines()
        .filter(|line| line.contains("\"event\":\"row\""))
        .map(str::to_owned)
        .collect()
}

#[test]
fn compact_preserves_every_query_result_across_process_reopens() {
    let fixture = Fixture::new("compact");
    let created = succeeded(&fixture.robot("create", &[]), "created");
    let mut last = created;
    for id in 1..=6 {
        let param = format!("id=int:{id}");
        last = succeeded(
            &fixture.robot("write", &["--param", &param, "CREATE (n:Person {id:$id})"]),
            "written",
        );
    }
    succeeded(
        &fixture.robot("write", &["MATCH (n:Person) WHERE n.id=3 DELETE n"]),
        "written",
    );
    let read = "MATCH (n:Person) RETURN n.id AS id ORDER BY id";
    let before = fixture.robot("query", &[read]);
    succeeded(&before, "rows");
    assert_eq!(rows(&before).len(), 5);

    let published = directory_bytes(&fixture.db());
    let compacted = succeeded(&fixture.robot("compact", &[]), "compacted");
    assert!(compacted >= last, "compaction must not rewind the frontier");
    // A real compaction publishes a successor slot generation; a dispatcher
    // that reported success without compacting would leave the store as-is.
    let after_compact = directory_bytes(&fixture.db());
    assert!(
        published != after_compact,
        "compact must publish a new generation; files: {:?}",
        after_compact.keys()
    );
    let after = fixture.robot("query", &[read]);
    succeeded(&after, "rows");
    assert_eq!(
        rows(&after),
        rows(&before),
        "compaction changed a query result"
    );

    // Compaction is repeatable and remains readable by a later process.
    succeeded(&fixture.robot("compact", &[]), "compacted");
    assert_eq!(rows(&fixture.robot("query", &[read])), rows(&before));
    // A write after compaction still lands and is visible.
    succeeded(
        &fixture.robot("write", &["CREATE (n:Person {id:7})"]),
        "written",
    );
    assert_eq!(rows(&fixture.robot("query", &[read])).len(), 6);

    let human = fixture.run(false, "compact", &[]);
    assert!(human.status.success());
    assert!(String::from_utf8_lossy(&human.stdout).starts_with("compacted (seq "));
    assert!(created < compacted);
}

#[test]
fn compact_refuses_arguments_and_a_missing_database() {
    let fixture = Fixture::new("compact-refusals");
    refused(&fixture.robot("compact", &[]), 4, "open");
    assert!(
        !fixture.db().exists(),
        "compact must never create a database"
    );
    succeeded(&fixture.robot("create", &[]), "created");
    refused(
        &fixture.robot("compact", &["MATCH (n) RETURN n"]),
        2,
        "usage",
    );
    refused(
        &fixture.robot("compact", &["--param", "x=int:1"]),
        2,
        "usage",
    );
}

#[test]
fn query_refuses_a_write_statement_without_mutating_or_echoing_it() {
    let fixture = Fixture::new("read-only");
    succeeded(&fixture.robot("create", &[]), "created");
    let before = directory_bytes(&fixture.db());
    for statement in [
        "CREATE (n:Person {id:424242})",
        "CALL() { CREATE (n:Person {id:424242}) } RETURN 1",
        "WITH 424242 AS value CALL(value) { CREATE (n:Person {id:value}) } RETURN value",
        "CALL() { CREATE (n:Person {id:424242}) RETURN n } RETURN n",
    ] {
        let output = fixture.robot("query", &[statement]);
        refused(&output, 3, "query");
        assert!(rows(&output).is_empty());
        assert!(String::from_utf8_lossy(&output.stdout).contains("\"code\":\"permission\""));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("424242"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("424242"));
        assert_eq!(directory_bytes(&fixture.db()), before);
    }
    // Graph DDL is now an executable write statement on the native catalog path:
    // read-only `query` refuses it with `permission` without mutating disk bytes.
    let read_only_ddl = fixture.robot("query", &["CREATE GRAPH social"]);
    refused(&read_only_ddl, 3, "query");
    assert!(rows(&read_only_ddl).is_empty());
    assert!(String::from_utf8_lossy(&read_only_ddl.stdout).contains("\"code\":\"permission\""));
    assert_eq!(directory_bytes(&fixture.db()), before);
    // An unsupported single-generation host (`--buffered`) still refuses
    // graph/branch constructs explicitly with `unsupported`.
    let unsupported = fixture.robot("query", &["--buffered", "CREATE GRAPH social"]);
    refused(&unsupported, 3, "query");
    assert!(rows(&unsupported).is_empty());
    assert!(String::from_utf8_lossy(&unsupported.stdout).contains("\"code\":\"unsupported\""));
    assert_eq!(directory_bytes(&fixture.db()), before);
    let count = fixture.robot("query", &["MATCH (n:Person) RETURN COUNT(n) AS total"]);
    succeeded(&count, "rows");
    assert!(rows(&count)[0].contains("\"type\":\"count\",\"value\":\"0\""));
}

/// fgdb-694ga / fgdb-mf7og: deferred collection element reads see the write's
/// completed assignments. A later expression failure preserves every database
/// byte and the committed values, including beneath an empty output page.
#[test]
fn computed_write_with_pages_keep_effects_front_ends_and_atomic_late_errors() {
    let fixture = Fixture::new("write-with-order");
    succeeded(&fixture.robot("create", &[]), "created");
    let run = |operation: &str, text: &str| {
        fixture.robot(operation, &["--property", "q=2", "--relation", "R=1", text])
    };
    let created = run(
        "write",
        "UNWIND [1,2,3] AS id CREATE (n:Person {id:id}) \
         WITH n.id AS id ORDER BY -id SKIP 1 LIMIT 1 RETURN id",
    );
    let seeded = succeeded(&created, "written");
    assert_eq!(
        rows(&created),
        [r#"{"v":1,"event":"row","cells":[{"type":"int","value":"2"}]}"#]
    );
    let matched = run(
        "write",
        "MATCH (n:Person) SET n.q=n.id*3 WITH n AS saved \
         ORDER BY -saved.q LIMIT 2 RETURN saved.id AS id,saved.q AS q",
    );
    assert_eq!(succeeded(&matched, "written"), seeded + 1);
    assert_eq!(
        rows(&matched),
        [
            r#"{"v":1,"event":"row","cells":[{"type":"int","value":"2"},{"type":"int","value":"6"}]}"#,
            r#"{"v":1,"event":"row","cells":[{"type":"int","value":"3"},{"type":"int","value":"9"}]}"#,
        ]
    );
    let merged = run(
        "write",
        "UNWIND [1,2,3] AS id MERGE (n:Person {id:id}) ON MATCH SET n.q=n.q+1 \
         WITH n AS saved ORDER BY -saved.q LIMIT 1 RETURN saved.id AS id,saved.q AS q",
    );
    succeeded(&merged, "written");
    assert_eq!(
        rows(&merged),
        [
            r#"{"v":1,"event":"row","cells":[{"type":"int","value":"3"},{"type":"int","value":"10"}]}"#
        ]
    );
    for (statement, expected) in [
        (
            "MATCH (a:Person {id:1}),(b:Person {id:2}) \
             MERGE (a)-[r:R {q:5}]->(b) WITH r.q AS q ORDER BY -q RETURN q",
            "5",
        ),
        (
            "MATCH (a:Person {id:1}),(b:Person {id:2}) \
             MERGE (a)-[r:R]->(b) ON MATCH SET r.q=r.q+1 \
             WITH r AS saved ORDER BY -saved.q RETURN saved.q AS q",
            "6",
        ),
    ] {
        let output = run("write", statement);
        succeeded(&output, "written");
        assert_eq!(
            rows(&output),
            [format!(
                r#"{{"v":1,"event":"row","cells":[{{"type":"int","value":"{expected}"}}]}}"#
            )]
        );
    }
    let chained = run(
        "write",
        "MATCH (n:Person) SET n.q=n.id*3 WITH n AS saved ORDER BY -saved.q LIMIT 1 \
         SET saved.q=saved.q+100 RETURN saved.id AS id,saved.q AS q",
    );
    succeeded(&chained, "written");
    assert_eq!(
        rows(&chained),
        [
            r#"{"v":1,"event":"row","cells":[{"type":"int","value":"3"},{"type":"int","value":"109"}]}"#
        ]
    );
    let before = directory_bytes(&fixture.db());
    let failed = run(
        "write",
        "MATCH (n:Person) SET n.q=n.id*7 WITH n AS saved \
         ORDER BY 1/(saved.q-14) LIMIT 0 RETURN saved.q AS q",
    );
    refused(&failed, 3, "query");
    assert!(terminal(&failed).contains("\"code\":\"invalid_value\""));
    assert!(String::from_utf8_lossy(&failed.stdout).contains("DivisionByZero"));
    assert!(rows(&failed).is_empty());
    assert_eq!(directory_bytes(&fixture.db()), before);
    let persisted = run(
        "query",
        "MATCH (n:Person) RETURN n.id AS id,n.q AS q ORDER BY id",
    );
    succeeded(&persisted, "rows");
    assert_eq!(
        rows(&persisted),
        [
            r#"{"v":1,"event":"row","cells":[{"type":"int","value":"1"},{"type":"int","value":"3"}]}"#,
            r#"{"v":1,"event":"row","cells":[{"type":"int","value":"2"},{"type":"int","value":"6"}]}"#,
            r#"{"v":1,"event":"row","cells":[{"type":"int","value":"3"},{"type":"int","value":"109"}]}"#,
        ]
    );
}

#[test]
fn a_write_return_reads_collected_element_properties_at_the_post_write_cut() {
    let fixture = Fixture::new("write-collect");
    succeeded(&fixture.robot("create", &[]), "created");
    let run = |operation: &str, text: &str| fixture.robot(operation, &["--property", "q=2", text]);
    let collected_values = |output: &Output| {
        let values = rows(output);
        assert_eq!(values.len(), 1);
        assert!(values[0].contains("\"type\":\"list\""));
        assert_eq!(values[0].matches("\"type\":\"int\"").count(), 2);
        let mut qs: Vec<_> = values[0]
            .split("\"value\":\"")
            .skip(1)
            .map(|cell| cell[..cell.find('"').unwrap()].to_owned())
            .collect();
        qs.sort();
        qs
    };
    let seeded = succeeded(
        &run("write", "CREATE (:Person {id: 1}), (:Person {id: 2})"),
        "written",
    );
    let initial = run("query", "MATCH (n:Person) RETURN n.q AS q");
    succeeded(&initial, "rows");
    assert_eq!(
        rows(&initial),
        [r#"{"v":1,"event":"row","cells":[{"type":"null"}]}"#; 2]
    );
    let collected = run(
        "write",
        "MATCH (n:Person) SET n.q = n.id * 3 RETURN [x IN collect(n) | x.q] AS qs",
    );
    assert_eq!(succeeded(&collected, "written"), seeded + 1);
    assert_eq!(collected_values(&collected), ["3", "6"]);

    let before = directory_bytes(&fixture.db());
    let failed = run(
        "write",
        "MATCH (n:Person) SET n.q = n.id * 7 \
         RETURN [x IN collect(n) | 1 / (x.q - 7)] AS qs LIMIT 0",
    );
    refused(&failed, 3, "query");
    assert!(terminal(&failed).contains("\"code\":\"invalid_value\""));
    assert!(String::from_utf8_lossy(&failed.stdout).contains("DivisionByZero"));
    assert!(rows(&failed).is_empty());
    assert_eq!(directory_bytes(&fixture.db()), before);
    let unchanged = run("query", "MATCH (n:Person) RETURN n.q AS q ORDER BY n.id");
    succeeded(&unchanged, "rows");
    assert_eq!(
        rows(&unchanged),
        [
            r#"{"v":1,"event":"row","cells":[{"type":"int","value":"3"}]}"#,
            r#"{"v":1,"event":"row","cells":[{"type":"int","value":"6"}]}"#,
        ]
    );
    let read = run(
        "query",
        "MATCH (n:Person) WITH n ORDER BY n.id RETURN [x IN collect(n) | x.id] AS ids",
    );
    succeeded(&read, "rows");
    assert_eq!(
        rows(&read),
        [
            r#"{"v":1,"event":"row","cells":[{"type":"list","value":[{"type":"int","value":"1"},{"type":"int","value":"2"}]}]}"#
        ]
    );
    let written = run(
        "write",
        "MATCH (n:Person) SET n.q = n.id * 3 RETURN collect(n.q) AS qs",
    );
    succeeded(&written, "written");
    assert_eq!(collected_values(&written), ["3", "6"]);
}

/// fgdb-dn9q3: `WHERE n.id IN $ids` with a list argument selects exactly
/// the listed vertices in a pattern WHERE, as its WITH spelling does, and
/// drives SET and DETACH DELETE the same way. NOT IN selects the rest.
#[test]
fn a_list_argument_selects_in_a_pattern_where_for_reads_and_writes() {
    let fixture = Fixture::new("in-list-argument");
    succeeded(&fixture.robot("create", &[]), "created");
    let run = |operation: &str, text: &str| {
        fixture.robot(
            operation,
            &["--property", "hit=2", "--param", "ids=json:[1, 3]", text],
        )
    };
    succeeded(
        &fixture.robot(
            "write",
            &["CREATE (:Person {id: 1}), (:Person {id: 2}), (:Person {id: 3}), (:Person {id: 4})"],
        ),
        "written",
    );
    let id = |value: i64| {
        format!(r#"{{"v":1,"event":"row","cells":[{{"type":"int","value":"{value}"}}]}}"#)
    };
    let count = |value: u64| {
        format!(r#"{{"v":1,"event":"row","cells":[{{"type":"count","value":"{value}"}}]}}"#)
    };
    let selected = run(
        "query",
        "MATCH (n:Person) WHERE n.id IN $ids RETURN n.id AS id ORDER BY id",
    );
    succeeded(&selected, "rows");
    assert_eq!(rows(&selected), [id(1), id(3)]);
    let spelled = run(
        "query",
        "MATCH (n:Person) WITH n WHERE n.id IN $ids RETURN n.id AS id ORDER BY id",
    );
    succeeded(&spelled, "rows");
    assert_eq!(rows(&spelled), rows(&selected));
    let rest = run(
        "query",
        "MATCH (n:Person) WHERE NOT n.id IN $ids RETURN count(n) AS c",
    );
    succeeded(&rest, "rows");
    assert_eq!(rows(&rest), [count(2)]);
    succeeded(
        &run(
            "write",
            "MATCH (n:Person) WHERE n.id IN $ids SET n.hit = true",
        ),
        "written",
    );
    // No `$ids` here: a declared parameter the text never reads is refused.
    let hit = fixture.robot(
        "query",
        &[
            "--property",
            "hit=2",
            "MATCH (n:Person) WHERE n.hit = true RETURN n.id AS id ORDER BY id",
        ],
    );
    succeeded(&hit, "rows");
    assert_eq!(rows(&hit), [id(1), id(3)]);
    succeeded(
        &run(
            "write",
            "MATCH (n:Person) WHERE n.id IN $ids DETACH DELETE n",
        ),
        "written",
    );
    let left = run(
        "query",
        "MATCH (n:Person) WHERE NOT n.id IN $ids RETURN n.id AS id ORDER BY id",
    );
    succeeded(&left, "rows");
    assert_eq!(rows(&left), [id(2), id(4)]);
}

#[test]
fn query_does_not_silently_create_a_missing_database() {
    let fixture = Fixture::new("missing");
    refused(
        &fixture.robot("query", &["MATCH (n) RETURN COUNT(n) AS total"]),
        4,
        "open",
    );
    assert!(!fixture.db().exists());
}

#[test]
fn help_needs_neither_database_nor_keys() {
    let output = Command::new(env!("CARGO_BIN_EXE_fgdb"))
        .arg("help")
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    for command in ["create", "compact", "import-csv", "query", "write"] {
        assert!(
            text.contains(&format!("  {command} ")),
            "help omits {command}"
        );
    }
}

/// The catalog names a label the statement text never mentions, so
/// `labels(a)` can only answer from the supplied bindings.
const CATALOG: [&str; 4] = [
    "--relation",
    "KNOWS=1",
    "--label",
    "UnmentionedStoredLabel=17",
];

#[test]
fn native_catalog_procedures_enumerate_declared_bindings_and_compose_in_fresh_processes() {
    let fixture = Fixture::new("catalog-procedures");
    let created = succeeded(&fixture.robot("create", &[]), "created");
    for (statement, expected) in [
        ("CALL db.labels()", vec!["Company", "Person"]),
        (
            "CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType",
            vec!["KNOWS"],
        ),
        ("CALL db.propertyKeys()", vec!["id", "name"]),
        (
            "CALL db.labels() YIELD label WITH label WHERE label STARTS WITH 'P' RETURN label",
            vec!["Person"],
        ),
    ] {
        let answer = fixture.robot(
            "query",
            &[
                "--label",
                "Company=7",
                "--relation",
                "KNOWS=1",
                "--property",
                "name=2",
                statement,
            ],
        );
        assert_eq!(succeeded(&answer, "rows"), created);
        let expected: Vec<_> = expected
            .into_iter()
            .map(|name| {
                format!(r#"{{"v":1,"event":"row","cells":[{{"type":"text","value":"{name}"}}]}}"#)
            })
            .collect();
        assert_eq!(rows(&answer), expected, "{statement}");
    }
}

#[test]
fn library_writes_are_read_by_cli_processes_with_catalog_reflection() {
    let fixture = Fixture::new("library");
    succeeded(&fixture.robot("create", &[]), "created");
    seed_through_the_library(&fixture.db());
    let query = |text: &str| {
        let mut args = CATALOG.to_vec();
        args.push(text);
        fixture.robot("query", &args)
    };
    let edge = query("MATCH (a)-[:KNOWS]->(b) RETURN b");
    succeeded(&edge, "rows");
    assert_eq!(
        rows(&edge),
        [r#"{"v":1,"event":"row","cells":[{"type":"vertex","value":"2"}]}"#]
    );
    let labels = query("MATCH (a)-[:KNOWS]->(b) RETURN labels(a) AS l");
    succeeded(&labels, "rows");
    assert_eq!(
        rows(&labels),
        [
            r#"{"v":1,"event":"row","cells":[{"type":"list","value":[{"type":"text","value":"UnmentionedStoredLabel"}]}]}"#
        ]
    );
    let explain = query("EXPLAIN MATCH (a)-[:KNOWS]->(b) RETURN b");
    assert!(
        explain.status.success() && terminal(&explain).contains("\"event\":\"result\""),
        "{}",
        String::from_utf8_lossy(&explain.stdout)
    );
}

#[test]
fn spilled_carried_properties_match_resident_rows_and_keep_pinned_history() {
    let fixture = Fixture::new("spill-carried-properties");
    succeeded(&fixture.robot("create", &[]), "created");
    let catalog = [
        "--relation",
        "KNOWS=1",
        "--property",
        "name=2",
        "--property",
        "score=3",
        "--property",
        "missing=4",
    ];
    let command = |operation: &str, options: &[&str], text: &str| {
        let mut args = catalog.to_vec();
        args.extend_from_slice(options);
        args.push(text);
        fixture.robot(operation, &args)
    };
    let basis = succeeded(
        &command(
            "write",
            &[],
            "CREATE (a:Person {id:1,name:'A',score:20}),(b:Person {id:2,name:'B',score:0}),(c:Person {id:3,name:'C'}),(a)-[:KNOWS {score:7}]->(b),(a)-[:KNOWS {score:9}]->(c)",
        ),
        "written",
    );
    let latest = succeeded(
        &command(
            "write",
            &[],
            "MATCH (n:Person) WHERE n.id=1 SET n.name='changed',n.score=30",
        ),
        "written",
    );
    let directory = fixture.dir.join("spill");
    std::fs::create_dir(&directory).unwrap();
    let spill = directory.to_str().unwrap();
    let queries = [
        ("MATCH (n:Person) WITH n AS kept RETURN kept.id AS id,kept.name AS name,kept.missing AS absent ORDER BY id".to_owned(), latest),
        ("MATCH (a:Person)-[r:KNOWS]->(b:Person) WITH {node:b,edge:r} AS record RETURN record.node.id AS id,record.edge.score AS score ORDER BY id".to_owned(), latest),
        ("MATCH (n:Person) WITH [n] AS nodes RETURN [x IN nodes WHERE x.id>=2 | coalesce(x.score,5)] AS values,reduce(total=0,x IN nodes | total+coalesce(x.score,5)) AS total ORDER BY total,values".to_owned(), latest),
        ("MATCH (n:Person) WITH n AS kept RETURN CASE WHEN kept.id=2 THEN 99 ELSE 10/coalesce(kept.score,5) END AS value ORDER BY value".to_owned(), latest),
        (format!("MATCH (n:Person) FOR SYSTEM_TIME AS OF SEQ {basis} WITH n AS kept RETURN kept.id AS id,kept.name AS name,kept.score AS score ORDER BY id"), basis),
    ];
    for phase in ["before compaction", "after compaction"] {
        if phase == "after compaction" {
            succeeded(&fixture.robot("compact", &[]), "compacted");
        }
        for (text, seq) in &queries {
            let expected = command("query", &[], text);
            assert_eq!(succeeded(&expected, "rows"), *seq, "{phase}: {text}");
            for buffered in [false, true] {
                let mut options = vec!["--spill-dir", spill, "--spill-memory-bytes", "2097152"];
                if buffered {
                    options.extend_from_slice(&["--buffered", "--buffer-memory-bytes", "8388608"]);
                }
                let actual = command("query", &options, text);
                // Both source profiles use the native unary spill stages.
                // Compare every carried-property row and the exact pinned
                // cut, including historical reads after compaction.
                assert_eq!(succeeded(&actual, "rows"), *seq, "{phase}: {text}");
                assert_eq!(
                    rows(&actual),
                    rows(&expected),
                    "{phase}, buffered={buffered}: {text}"
                );
                assert!(terminal(&actual).contains("\"stream\":true"));
                assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);
            }
        }
    }
    // A parallel physical edge must survive both shortest spellings and the
    // cold path source. Keep literal rows as well as the resident differential:
    // an ANY-only fallback would lose the second identical projected row.
    let parallel = succeeded(
        &command(
            "write",
            &[],
            "MATCH (a:Person {id:1}),(b:Person {id:2}) \
             CREATE (a)-[:KNOWS {score:7}]->(b)",
        ),
        "written",
    );
    let tied = vec![
        r#"{"v":1,"event":"row","cells":[{"type":"int","value":"2"},{"type":"int","value":"1"}]}"#.to_owned();
        2
    ];
    let shortest = [
        (
            "MATCH p = ALL SHORTEST (a:Person {id:1})-[:KNOWS*0..3]->(b:Person {id:2}) RETURN b.id AS id,length(p) AS hops ORDER BY id,hops".to_owned(),
            tied.clone(),
            parallel,
        ),
        (
            "MATCH p = ALL SHORTEST (a:Person {id:1})-[:KNOWS*0..]->(b:Person {id:2}) RETURN b.id AS id,length(p) AS hops ORDER BY id,hops".to_owned(),
            tied.clone(),
            parallel,
        ),
        (
            "MATCH p = allShortestPaths((a:Person {id:1})-[:KNOWS*0..]->(b:Person {id:2})) RETURN b.id AS id,length(p) AS hops ORDER BY id,hops".to_owned(),
            tied.clone(),
            parallel,
        ),
        (
            "MATCH p = ALL SHORTEST (a:Person {id:1})-[:KNOWS*0..]->(b) RETURN DISTINCT b.id AS id ORDER BY id DESC SKIP 1 LIMIT 1".to_owned(),
            vec![r#"{"v":1,"event":"row","cells":[{"type":"int","value":"2"}]}"#.to_owned()],
            parallel,
        ),
        (
            "MATCH p = ALL SHORTEST (a:Person {id:1})-[:KNOWS*0..]->(b) WITH b.id AS id,length(p) AS hops ORDER BY hops DESC,id DESC SKIP 1 LIMIT 2 RETURN id,hops ORDER BY id,hops".to_owned(),
            tied.clone(),
            parallel,
        ),
        (
            format!("MATCH p = ALL SHORTEST (a:Person {{id:1}})-[:KNOWS*0..]->(b:Person {{id:2}}) FOR SYSTEM_TIME AS OF SEQ {basis} RETURN b.id AS id,length(p) AS hops ORDER BY id,hops"),
            vec![tied[0].clone()],
            basis,
        ),
    ];
    for phase in ["before shortest compaction", "after shortest compaction"] {
        if phase == "after shortest compaction" {
            succeeded(&fixture.robot("compact", &[]), "compacted");
        }
        let before = directory_bytes(&fixture.db());
        for (text, expected, seq) in &shortest {
            let resident = command("query", &[], text);
            assert_eq!(succeeded(&resident, "rows"), *seq, "{phase}: {text}");
            assert_eq!(rows(&resident), *expected, "{phase}: {text}");
            let options = [
                "--buffered",
                "--buffer-memory-bytes",
                "8388608",
                "--spill-dir",
                spill,
                "--spill-memory-bytes",
                "2097152",
            ];
            let actual = command("query", &options, text);
            assert_eq!(succeeded(&actual, "rows"), *seq, "{phase}: {text}");
            assert_eq!(rows(&actual), *expected, "{phase}: {text}");
            assert!(terminal(&actual).contains("\"stream\":true"));
            assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);
            assert_eq!(directory_bytes(&fixture.db()), before);
        }
    }
    let empty = "MATCH p = ALL SHORTEST (a:Person {id:1})-[:KNOWS*0..]->(b:Person {id:2}) RETURN b.id AS id LIMIT 0";
    let before = directory_bytes(&fixture.db());
    for (cap, accepts) in [("2", true), ("1", false)] {
        let options = [
            "--buffered",
            "--buffer-memory-bytes",
            "8388608",
            "--spill-dir",
            spill,
            "--max-spill-rows",
            cap,
        ];
        let actual = command("query", &options, empty);
        if accepts {
            assert_eq!(succeeded(&actual, "rows"), parallel);
            assert!(rows(&actual).is_empty());
        } else {
            refused(&actual, 3, "query");
            let error = terminal(&actual);
            assert!(error.contains("\"code\":\"budget\""), "{error}");
            assert!(
                error.contains("GQL ResultRows budget exceeded: observed 2, limit 1 (raise with --max-spill-rows)"),
                "{error}"
            );
            for event in ["columns", "row", "result"] {
                assert!(
                    !String::from_utf8_lossy(&actual.stdout)
                        .contains(&format!("\"event\":\"{event}\""))
                );
            }
        }
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);
        assert_eq!(directory_bytes(&fixture.db()), before);
    }
    // The same typed ResultRows refusal can name private intake or final
    // delivery. Keep both real spill sources, zero final allowance, equal
    // limits and ordinary non-spilled delivery in this durable regression.
    let fixed = "MATCH (a:Person {id:1})-[:KNOWS]->(b:Person {id:2}) RETURN b.id AS id";
    for buffered in [false, true] {
        for (input_cap, output_cap, zero_page, hint) in [
            ("1", "1000000", true, Some("--max-spill-rows")),
            ("2", "0", true, None),
            ("10", "1", false, Some("--max-result-rows")),
            (
                "1",
                "1",
                true,
                Some("--max-spill-rows for input or --max-result-rows for final output"),
            ),
        ] {
            let mut options = vec![
                "--spill-dir",
                spill,
                "--spill-memory-bytes",
                "2097152",
                "--max-spill-rows",
                input_cap,
                "--max-result-rows",
                output_cap,
            ];
            if buffered {
                options.extend_from_slice(&["--buffered", "--buffer-memory-bytes", "8388608"]);
            }
            let text = format!("{fixed}{}", if zero_page { " LIMIT 0" } else { "" });
            let actual = command("query", &options, &text);
            if let Some(hint) = hint {
                refused(&actual, 3, "query");
                let error = terminal(&actual);
                assert!(error.contains("\"code\":\"budget\""), "{error}");
                assert!(
                    error.contains(&format!(
                        "GQL ResultRows budget exceeded: observed 2, limit 1 (raise with {hint})"
                    )),
                    "buffered={buffered}: {error}"
                );
                for event in ["columns", "row", "result"] {
                    assert!(
                        !String::from_utf8_lossy(&actual.stdout)
                            .contains(&format!("\"event\":\"{event}\""))
                    );
                }
            } else {
                assert_eq!(succeeded(&actual, "rows"), parallel);
                assert!(rows(&actual).is_empty());
            }
            assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);
            assert_eq!(directory_bytes(&fixture.db()), before);
        }
    }
    let ordinary = command("query", &["--max-result-rows", "1"], fixed);
    refused(&ordinary, 3, "query");
    assert!(terminal(&ordinary).contains("\"code\":\"budget\""));
    assert!(terminal(&ordinary).contains(" (raise with --max-result-rows)"));
    assert!(!terminal(&ordinary).contains("--max-spill-rows"));
    assert_eq!(directory_bytes(&fixture.db()), before);
    assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);

    // In either source profile, LIMIT cannot hide a bad property expression
    // in a later row. No columns, rows, result handle or scratch may escape.
    for limit in ["0", "1"] {
        let text = format!(
            "MATCH (n:Person) WITH n AS kept RETURN 10/kept.score AS value ORDER BY value LIMIT {limit}"
        );
        for buffered in [false, true] {
            let mut options = vec!["--spill-dir", spill];
            if buffered {
                options.push("--buffered");
            }
            let failed = command("query", &options, &text);
            refused(&failed, 3, "query");
            assert!(terminal(&failed).contains("DivisionByZero"), "{text}");
            let stdout = String::from_utf8(failed.stdout).unwrap();
            for event in ["columns", "row", "result"] {
                assert!(!stdout.contains(&format!("\"event\":\"{event}\"")));
            }
            assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);
        }
    }
}

#[test]
fn invalid_key_files_are_refused_without_creating_a_database() {
    let line = "ab".repeat(32);
    let cases: [(&str, Vec<u8>); 7] = [
        ("empty", Vec::new()),
        ("two lines", format!("{line}\n{line}\n").into_bytes()),
        (
            "four lines",
            format!("{line}\n{line}\n{line}\n{line}\n").into_bytes(),
        ),
        (
            "short line",
            format!("{line}\n{line}\n{}\n", &line[1..]).into_bytes(),
        ),
        (
            "non-hex",
            format!("{line}\n{line}\n{}zz\n", &line[2..]).into_bytes(),
        ),
        // The retired binary's raw 96-byte key file is not silently accepted.
        ("legacy raw 96 bytes", vec![0x41; 96]),
        // Valid keys padded past the 64 KiB cap by a comment: refused unread.
        (
            "oversized",
            format!("{line}\n{line}\n{line}\n# {}\n", "x".repeat(70_000)).into_bytes(),
        ),
    ];
    for (name, bytes) in cases {
        let fixture = Fixture::new("bad-keys");
        std::fs::write(fixture.dir.join("keys"), bytes).unwrap();
        let output = fixture.robot("create", &[]);
        assert_eq!(output.status.code(), Some(4), "{name}");
        refused(&output, 4, "open");
        assert!(!fixture.db().exists(), "{name}");
        // Diagnostics never echo key material.
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!text.contains(&line[..16]), "{name}: {text}");
    }
    let fixture = Fixture::new("missing-keys");
    let output = Command::new(env!("CARGO_BIN_EXE_fgdb"))
        .current_dir(&fixture.dir)
        .args(["--robot", "create", "--db"])
        .arg(fixture.db())
        .args(["--key-file", "no-such-keys"])
        .output()
        .unwrap();
    refused(&output, 4, "open");
    assert!(!fixture.db().exists());
}

#[test]
fn diff_output_cap_refuses_rather_than_reporting_a_partial_diff() {
    let fixture = Fixture::new("diff-cap");
    // The cap is diff-only: offering it to create is a usage error that
    // fires before any database exists.
    refused(
        &fixture.robot("create", &["--max-output-bytes", "1"]),
        2,
        "usage",
    );
    assert!(!fixture.db().exists());
    let before = succeeded(&fixture.robot("create", &[]), "created").to_string();
    let after = succeeded(
        &fixture.robot("write", &["CREATE (n:Person {id:1})"]),
        "written",
    )
    .to_string();
    let diff = |cap: &str| {
        fixture.robot(
            "diff",
            &[
                "--before",
                &before,
                "--after",
                &after,
                "--max-output-bytes",
                cap,
                "MATCH (n:Person) RETURN n.id AS id",
            ],
        )
    };
    // Control: uncapped, the diff reports the added row and completes.
    let whole = diff("16777216");
    let stdout = String::from_utf8_lossy(&whole.stdout);
    assert!(whole.status.success(), "{stdout}");
    assert!(terminal(&whole).contains("\"kind\":\"diff\""), "{stdout}");
    assert!(stdout.contains("\"event\":\"change\""), "{stdout}");
    // One byte admits no frame: an error, never a complete or partial diff.
    let capped = diff("1");
    let stdout = String::from_utf8_lossy(&capped.stdout);
    assert_ne!(capped.status.code(), Some(0), "{stdout}");
    assert!(
        terminal(&capped).contains("\"event\":\"error\""),
        "{stdout}"
    );
    assert!(!stdout.contains("\"event\":\"result\""), "{stdout}");
    assert!(!stdout.contains("\"event\":\"change\""), "{stdout}");
}

#[cfg(unix)]
#[test]
fn key_files_accessible_to_group_or_others_are_refused_without_creating_a_database() {
    use std::os::unix::fs::PermissionsExt;
    // Whoever can read the key file can read the database, so any group or
    // other bit refuses, exactly as the retired binary did.
    for mode in [0o640, 0o604, 0o620, 0o644, 0o660] {
        let fixture = Fixture::new("key-mode");
        std::fs::set_permissions(
            fixture.dir.join("keys"),
            std::fs::Permissions::from_mode(mode),
        )
        .unwrap();
        let output = fixture.robot("create", &[]);
        assert_eq!(output.status.code(), Some(4), "mode {mode:o}");
        refused(&output, 4, "open");
        assert!(!fixture.db().exists(), "mode {mode:o}");
    }
    // Control: the same bytes at 0600 create the database.
    let fixture = Fixture::new("key-mode-owner");
    succeeded(&fixture.robot("create", &[]), "created");
    // A directory is not a key file, whatever its mode.
    let fixture = Fixture::new("key-directory");
    std::fs::create_dir(fixture.dir.join("key-directory")).unwrap();
    std::fs::set_permissions(
        fixture.dir.join("key-directory"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_fgdb"))
        .current_dir(&fixture.dir)
        .args(["--robot", "create", "--db"])
        .arg(fixture.db())
        .args(["--key-file", "key-directory"])
        .output()
        .unwrap();
    refused(&output, 4, "open");
    assert!(!fixture.db().exists());
}

#[cfg(target_os = "linux")]
#[test]
fn a_fifo_key_file_is_refused_without_blocking() {
    // Opening a FIFO blocks until a writer appears, so the refusal must come
    // before the open. A regression shows up here as a hang, bounded below.
    let fixture = Fixture::new("key-fifo");
    let fifo = fixture.dir.join("key-fifo");
    assert!(
        Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgdb"))
        .current_dir(&fixture.dir)
        .args(["--robot", "create", "--db"])
        .arg(fixture.db())
        .args(["--key-file", "key-fifo"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() > deadline {
            child.kill().unwrap();
            panic!("a FIFO key file must be refused, not opened and read");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    refused(&output, 4, "open");
    assert!(!fixture.db().exists());
}

#[test]
fn query_limits_govern_a_read_and_the_refusal_names_the_limit() {
    let fixture = Fixture::new("query-limits");
    succeeded(&fixture.robot("create", &[]), "created");
    for id in 1..=3 {
        let text = format!("INSERT (:Person {{id: {id}}})");
        succeeded(&fixture.robot("write", &[&text]), "written");
    }
    let text = "MATCH (n:Person) RETURN n.id";
    let default = fixture.robot("query", &[text]);
    succeeded(&default, "rows");

    let starved = fixture.robot("query", &["--max-work-units", "1", text]);
    refused(&starved, 3, "query");
    assert!(String::from_utf8_lossy(&starved.stdout).contains("WorkUnits"));
    assert!(String::from_utf8_lossy(&starved.stdout).contains("(raise with --max-work-units)"));
    let starved = fixture.robot("query", &["--max-snapshot-records", "1", text]);
    refused(&starved, 3, "query");
    assert!(String::from_utf8_lossy(&starved.stdout).contains("SnapshotRecords"));
    assert!(
        String::from_utf8_lossy(&starved.stdout).contains("(raise with --max-snapshot-records)")
    );

    // A sufficient explicit limit answers exactly as the defaults do.
    let raised = fixture.robot("query", &["--max-work-units", "100000000", text]);
    assert_eq!(raised.stdout, default.stdout);

    // Replaying a certificate is governed by the same limits.
    let certificate = fixture.dir.join("certificate");
    let certificate = certificate.to_str().unwrap();
    succeeded(
        &fixture.robot("query", &["--certify-to", certificate, text]),
        "rows",
    );
    succeeded(
        &fixture.robot("replay", &["--certificate", certificate]),
        "replayed",
    );
    let starved = ["--max-work-units", "1", "--certificate", certificate];
    let starved = fixture.robot("replay", &starved);
    refused(&starved, 3, "query");
    assert!(String::from_utf8_lossy(&starved.stdout).contains("WorkUnits"));
    assert!(String::from_utf8_lossy(&starved.stdout).contains("(raise with --max-work-units)"));

    // A repeated or malformed limit is a usage error. Compact takes no
    // execution limits.
    let twice = ["--max-work-units", "1", "--max-work-units", "2", text];
    refused(&fixture.robot("query", &twice), 2, "usage");
    refused(
        &fixture.robot("query", &["--max-work-units", "1e3", text]),
        2,
        "usage",
    );
    // A write is governed by the same limits (fgdb-ewc7i), and refused
    // before anything commits.
    let write = ["--max-work-units", "1", "INSERT (:Person {id: 9})"];
    let starved = fixture.robot("write", &write);
    refused(&starved, 3, "query");
    assert!(String::from_utf8_lossy(&starved.stdout).contains("WorkUnits"));
    let count = fixture.robot("query", &["MATCH (n:Person {id: 9}) RETURN count(*) AS c"]);
    succeeded(&count, "rows");
    assert!(String::from_utf8_lossy(&count.stdout).contains(r#""value":"0""#));
    refused(
        &fixture.robot("compact", &["--max-work-units", "1"]),
        2,
        "usage",
    );
}

const NATIVE_RUN_FLAGS: [(&str, &str); 4] = [
    ("--native-run-max-rows", "64"),
    ("--native-run-max-incidences", "128"),
    ("--native-run-image-bytes", "65536"),
    ("--native-run-property-bytes", "4096"),
];

fn native_run_arguments() -> Vec<&'static str> {
    let mut args = vec!["--buffered", "--buffer-memory-bytes", "67108864"];
    for (flag, value) in NATIVE_RUN_FLAGS {
        args.extend_from_slice(&[flag, value]);
    }
    args
}

fn native_run_query(fixture: &Fixture, options: &[&str], text: &str) -> Output {
    let mut args = vec!["--relation", "KNOWS=1", "--property", "score=2"];
    args.extend_from_slice(options);
    args.push(text);
    fixture.robot("query", &args)
}

/// Seal in a separate CLI process, then publish property replacements,
/// retirements and lower edge identities through the library. Every subsequent
/// query process must recover and admit this carried run plus its suffix.
fn native_run_history(fixture: &Fixture) -> PathBuf {
    succeeded(&fixture.robot("create", &[]), "created");
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let commit = PurposeContexts::narrow_runtime_root(&root).commit();
    runtime.block_on(async {
        let mut writer = Database::open(&commit, fixture.db(), keys()).await.unwrap();
        let mut first = WriteBatch::new(RelationId(1));
        for (vertex, value) in [(1, 10), (2, 20), (3, 30)] {
            first.create_vertex(
                VId(vertex),
                vec![LabelId(1)],
                vec![(PropertyKeyId(1), CanonicalScalar::Int(value))],
            );
        }
        first.add_edge(
            EId(101),
            VId(1),
            VId(2),
            vec![(PropertyKeyId(2), CanonicalScalar::Int(7))],
        );
        first.add_edge(
            EId(103),
            VId(3),
            VId(1),
            vec![(PropertyKeyId(2), CanonicalScalar::Int(9))],
        );
        writer.write(&commit, first).await.unwrap();
        let mut second = WriteBatch::new(RelationId(1));
        second.set_edge_property(EId(101), PropertyKeyId(2), Some(CanonicalScalar::Int(17)));
        writer.write(&commit, second).await.unwrap();
        assert_eq!(writer.frontier().unwrap().0, 2);
    });
    let sealed = fixture.robot("seal", &["--seal-relation", "1", "--retain-from", "0"]);
    assert_eq!(succeeded(&sealed, "sealed"), 2);
    let result = terminal(&sealed);
    let run = result
        .split("\"run\":\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    assert_eq!(run.len(), 64);
    assert!(run.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let run_path = fixture
        .db()
        .join("strata-blocks")
        .join(format!("{run}.block"));
    assert!(run_path.is_file());
    runtime.block_on(async {
        let mut writer = Database::open(&commit, fixture.db(), keys()).await.unwrap();
        let mut third = WriteBatch::new(RelationId(1));
        third.set_edge_property(EId(101), PropertyKeyId(2), None);
        third.delete_edge(EId(103));
        third.add_edge(
            EId(0),
            VId(3),
            VId(1),
            vec![(PropertyKeyId(2), CanonicalScalar::Int(31))],
        );
        third.add_edge(
            EId(42),
            VId(2),
            VId(3),
            vec![(PropertyKeyId(2), CanonicalScalar::Int(32))],
        );
        writer.write(&commit, third).await.unwrap();
        let mut fourth = WriteBatch::new(RelationId(1));
        fourth.set_edge_property(EId(101), PropertyKeyId(2), Some(CanonicalScalar::Int(77)));
        fourth.delete_edge(EId(42));
        fourth.set_vertex_property(VId(1), PropertyKeyId(1), Some(CanonicalScalar::Int(40)));
        writer.write(&commit, fourth).await.unwrap();
        assert_eq!(writer.frontier().unwrap().0, 4);
    });
    run_path
}

const NATIVE_RUN_CURRENT: &str =
    "MATCH (a)-[r:KNOWS]->(b) RETURN r,a,b,r.score AS score,a.id AS source,b.id AS target";
const NATIVE_RUN_LATEST_ROWS: [&str; 2] = [
    r#"{"v":1,"event":"row","cells":[{"type":"edge","value":"0"},{"type":"vertex","value":"3"},{"type":"vertex","value":"1"},{"type":"int","value":"31"},{"type":"int","value":"30"},{"type":"int","value":"40"}]}"#,
    r#"{"v":1,"event":"row","cells":[{"type":"edge","value":"101"},{"type":"vertex","value":"1"},{"type":"vertex","value":"2"},{"type":"int","value":"77"},{"type":"int","value":"40"},{"type":"int","value":"20"}]}"#,
];

#[test]
fn native_run_cli_profile_preserves_sealed_and_post_seal_history_across_cold_processes() {
    let fixture = Fixture::new("native-run-history");
    native_run_history(&fixture);
    let profile = native_run_arguments();
    let expected: [(u64, &[&str]); 4] = [
        (
            1,
            &[
                r#"{"v":1,"event":"row","cells":[{"type":"edge","value":"101"},{"type":"vertex","value":"1"},{"type":"vertex","value":"2"},{"type":"int","value":"7"},{"type":"int","value":"10"},{"type":"int","value":"20"}]}"#,
                r#"{"v":1,"event":"row","cells":[{"type":"edge","value":"103"},{"type":"vertex","value":"3"},{"type":"vertex","value":"1"},{"type":"int","value":"9"},{"type":"int","value":"30"},{"type":"int","value":"10"}]}"#,
            ],
        ),
        (
            2,
            &[
                r#"{"v":1,"event":"row","cells":[{"type":"edge","value":"101"},{"type":"vertex","value":"1"},{"type":"vertex","value":"2"},{"type":"int","value":"17"},{"type":"int","value":"10"},{"type":"int","value":"20"}]}"#,
                r#"{"v":1,"event":"row","cells":[{"type":"edge","value":"103"},{"type":"vertex","value":"3"},{"type":"vertex","value":"1"},{"type":"int","value":"9"},{"type":"int","value":"30"},{"type":"int","value":"10"}]}"#,
            ],
        ),
        (
            3,
            &[
                r#"{"v":1,"event":"row","cells":[{"type":"edge","value":"0"},{"type":"vertex","value":"3"},{"type":"vertex","value":"1"},{"type":"int","value":"31"},{"type":"int","value":"30"},{"type":"int","value":"10"}]}"#,
                r#"{"v":1,"event":"row","cells":[{"type":"edge","value":"42"},{"type":"vertex","value":"2"},{"type":"vertex","value":"3"},{"type":"int","value":"32"},{"type":"int","value":"20"},{"type":"int","value":"30"}]}"#,
                r#"{"v":1,"event":"row","cells":[{"type":"edge","value":"101"},{"type":"vertex","value":"1"},{"type":"vertex","value":"2"},{"type":"null"},{"type":"int","value":"10"},{"type":"int","value":"20"}]}"#,
            ],
        ),
        (4, &NATIVE_RUN_LATEST_ROWS),
    ];
    for (cut, literal) in expected {
        let text = format!(
            "MATCH (a)-[r:KNOWS]->(b) FOR SYSTEM_TIME AS OF SEQ {cut} \
             RETURN r,a,b,r.score AS score,a.id AS source,b.id AS target"
        );
        let actual = native_run_query(&fixture, &profile, &text);
        assert_eq!(succeeded(&actual, "rows"), cut);
        assert_eq!(rows(&actual), literal, "historical cut {cut}");
        assert!(terminal(&actual).contains("\"stream\":true"));
        let ordinary = native_run_query(&fixture, &["--buffered"], &text);
        assert_eq!(succeeded(&ordinary, "rows"), cut);
        assert_eq!(
            rows(&ordinary),
            literal,
            "ordinary buffered source at cut {cut}"
        );
    }
    let current = native_run_query(&fixture, &profile, NATIVE_RUN_CURRENT);
    assert_eq!(succeeded(&current, "rows"), 4);
    assert_eq!(rows(&current), NATIVE_RUN_LATEST_ROWS);
    assert_eq!(succeeded(&fixture.robot("compact", &[]), "compacted"), 4);
    let reopened = native_run_query(&fixture, &profile, NATIVE_RUN_CURRENT);
    assert_eq!(succeeded(&reopened, "rows"), 4);
    assert_eq!(reopened.stdout, current.stdout);
}

#[test]
fn native_run_cli_profile_is_demand_driven_and_selected_corruption_never_falls_back() {
    let fixture = Fixture::new("native-run-demand");
    let run_path = native_run_history(&fixture);
    let profile = native_run_arguments();

    // The base has three retained incidences, while suffix statements include
    // superseded and retired versions. The profile bounds their raw combined
    // population, not the two visible rows returned by the current query.
    let mut tight = profile.clone();
    let at = tight
        .iter()
        .position(|flag| *flag == "--native-run-max-incidences")
        .unwrap();
    tight[at + 1] = "3";
    let cap = native_run_query(&fixture, &tight, NATIVE_RUN_CURRENT);
    refused(&cap, 3, "query");
    assert!(terminal(&cap).contains("\"code\":\"budget\""));
    assert!(terminal(&cap).contains("native run source incidences"));
    assert!(rows(&cap).is_empty());

    let spill = fixture.dir.join("native-spill");
    std::fs::create_dir(&spill).unwrap();
    let mut spilled = vec![
        "--spill-dir",
        spill.to_str().unwrap(),
        "--spill-memory-bytes",
        "8388608",
    ];
    spilled.extend_from_slice(&profile);
    let ordered = format!("{NATIVE_RUN_CURRENT} ORDER BY r DESC");
    let external = native_run_query(&fixture, &spilled, &ordered);
    assert_eq!(succeeded(&external, "rows"), 4);
    assert_eq!(
        rows(&external),
        [NATIVE_RUN_LATEST_ROWS[1], NATIVE_RUN_LATEST_ROWS[0]]
    );
    assert_eq!(std::fs::read_dir(&spill).unwrap().count(), 0);

    let original = std::fs::read(&run_path).unwrap();
    let mut damaged = original.clone();
    let middle = damaged.len() / 2;
    damaged[middle] ^= 1;
    std::fs::write(&run_path, &damaged).unwrap();
    let before = directory_bytes(&fixture.db());
    // Every Tier-D source is healthy. Ordinary cold admission and query work;
    // the opted-in cursor must nevertheless surface its selected run failure.
    let ordinary = native_run_query(&fixture, &["--buffered"], NATIVE_RUN_CURRENT);
    assert_eq!(succeeded(&ordinary, "rows"), 4);
    assert_eq!(rows(&ordinary), NATIVE_RUN_LATEST_ROWS);
    let selected = native_run_query(&fixture, &profile, NATIVE_RUN_CURRENT);
    refused(&selected, 3, "query");
    assert!(terminal(&selected).contains("\"code\":\"execution\""));
    assert!(rows(&selected).is_empty());

    // External ordering must consume its complete native input before the
    // selected page, so LIMIT 0 cannot conceal a selected run failure here.
    let external_zero = format!("{ordered} LIMIT 0");
    let failed_order = native_run_query(&fixture, &spilled, &external_zero);
    refused(&failed_order, 3, "query");
    assert!(terminal(&failed_order).contains("\"code\":\"execution\""));
    assert!(!String::from_utf8_lossy(&failed_order.stdout).contains("\"event\":\"columns\""));
    assert_eq!(std::fs::read_dir(&spill).unwrap().count(), 0);

    let mut quota = profile.clone();
    quota.extend_from_slice(&["--max-snapshot-records", "0"]);
    let refused_before_payload = native_run_query(&fixture, &quota, NATIVE_RUN_CURRENT);
    refused(&refused_before_payload, 3, "query");
    assert!(terminal(&refused_before_payload).contains("\"code\":\"budget\""));
    assert!(terminal(&refused_before_payload).contains("SnapshotRecords"));
    assert!(rows(&refused_before_payload).is_empty());

    let zero_page = format!("{NATIVE_RUN_CURRENT} LIMIT 0");
    let empty = native_run_query(&fixture, &quota, &zero_page);
    assert_eq!(succeeded(&empty, "rows"), 4);
    assert!(rows(&empty).is_empty());
    // Zero is an explicit profile value, never silently raised. With no
    // source demand even this profile can finish without reading the bad run.
    let mut zero = vec!["--buffered"];
    for (flag, _) in NATIVE_RUN_FLAGS {
        zero.extend_from_slice(&[flag, "0"]);
    }
    assert_eq!(
        succeeded(&native_run_query(&fixture, &zero, &zero_page), "rows"),
        4
    );
    assert_eq!(directory_bytes(&fixture.db()), before);
    std::fs::write(&run_path, &original).unwrap();
    let zero_refusal = native_run_query(&fixture, &zero, NATIVE_RUN_CURRENT);
    refused(&zero_refusal, 3, "query");
    assert!(terminal(&zero_refusal).contains("\"code\":\"budget\""));
    let healthy = native_run_query(&fixture, &profile, NATIVE_RUN_CURRENT);
    assert_eq!(succeeded(&healthy, "rows"), 4);
    assert_eq!(rows(&healthy), NATIVE_RUN_LATEST_ROWS);
}

#[test]
fn native_run_cli_profile_requires_four_explicit_native_bounds_before_open() {
    let fixture = Fixture::new("native-run-preflight");
    let profile = native_run_arguments();
    let refuse = |args: &[&str]| {
        refused(
            &native_run_query(&fixture, args, NATIVE_RUN_CURRENT),
            2,
            "usage",
        );
        assert!(!fixture.db().exists());
    };
    let mut without_buffered = Vec::new();
    for (flag, value) in NATIVE_RUN_FLAGS {
        without_buffered.extend_from_slice(&[flag, value]);
    }
    refuse(&without_buffered);
    for (missing, _) in NATIVE_RUN_FLAGS {
        let mut partial = vec!["--buffered"];
        for (flag, value) in NATIVE_RUN_FLAGS {
            if flag != missing {
                partial.extend_from_slice(&[flag, value]);
            }
        }
        refuse(&partial);
        let mut repeated = profile.clone();
        repeated.extend_from_slice(&[missing, "1"]);
        refuse(&repeated);
    }
    for (flag, bad) in [
        ("--native-run-max-rows", "-1"),
        ("--native-run-max-incidences", "1e3"),
        ("--native-run-image-bytes", "1.5"),
        ("--native-run-property-bytes", "18446744073709551616"),
        ("--native-run-max-incidences", "18446744073709551615"),
    ] {
        let mut invalid = profile.clone();
        let at = invalid
            .iter()
            .position(|candidate| *candidate == flag)
            .unwrap();
        invalid[at + 1] = bad;
        refuse(&invalid);
    }
    for extra in [
        &["--stream"][..],
        &["--certify-to", "never-created.cert"][..],
        &["--sealed"][..],
    ] {
        let mut incompatible = profile.clone();
        incompatible.extend_from_slice(extra);
        refuse(&incompatible);
    }
    for (extra, text) in [
        (&[][..], "CALL fnx.pagerank() YIELD vertex,score"),
        (&["--sealed"][..], "CALL fnx.pagerank() YIELD vertex,score"),
        (
            &["--sealed"][..],
            "CALL fnx.weakly_connected_components() YIELD vertex RETURN vertex LIMIT 0",
        ),
    ] {
        let mut incompatible = profile.clone();
        incompatible.extend_from_slice(extra);
        refused(&native_run_query(&fixture, &incompatible, text), 2, "usage");
        assert!(!fixture.db().exists());
    }
    assert!(!fixture.dir.join("never-created.cert").exists());
}

/// `--bindings-file` adds its bindings to the flags' (the fixture binds
/// Person and id by flag), a name or ID repeated across the two is a usage
/// error, and a FIFO is refused without being opened (opening one blocks).
#[test]
fn a_bindings_file_adds_to_the_flag_bindings() {
    let fixture = Fixture::new("bindings-file");
    let file = fixture.dir.join("bindings");
    std::fs::write(
        &file,
        "# robots\nlabel Robot=2\nproperty serial=2\n\nrelation BUILT=3\n",
    )
    .unwrap();
    let file = file.to_str().unwrap();
    succeeded(&fixture.robot("create", &[]), "created");
    let write = "INSERT (:Person {id: 1})-[:BUILT]->(:Robot {serial: 7})";
    succeeded(
        &fixture.robot("write", &["--bindings-file", file, write]),
        "written",
    );
    let read = "MATCH (:Person {id: 1})-[:BUILT]->(r:Robot) RETURN r.serial AS serial";
    let answer = fixture.robot("query", &["--bindings-file", file, read]);
    succeeded(&answer, "rows");
    assert_eq!(
        rows(&answer),
        [r#"{"v":1,"event":"row","cells":[{"type":"int","value":"7"}]}"#]
    );
    // Without the file, Robot is unbound.
    refused(&fixture.robot("query", &[read]), 3, "query");

    for (name, text) in [
        ("same-name", "label Person=9\n"),
        ("same-id", "property other=1\n"),
    ] {
        let repeated = fixture.dir.join(name);
        std::fs::write(&repeated, text).unwrap();
        let output = fixture.robot(
            "query",
            &["--bindings-file", repeated.to_str().unwrap(), read],
        );
        refused(&output, 2, "usage");
    }

    #[cfg(unix)]
    {
        let fifo = fixture.dir.join("bindings-fifo");
        assert!(
            Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let mut child = Command::new(env!("CARGO_BIN_EXE_fgdb"))
            .current_dir(&fixture.dir)
            .args(["--robot", "query", "--db"])
            .arg(fixture.db())
            .args([
                "--key-file",
                "keys",
                "--bindings-file",
                "bindings-fifo",
                read,
            ])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while child.try_wait().unwrap().is_none() {
            if std::time::Instant::now() > deadline {
                child.kill().unwrap();
                panic!("a FIFO bindings file must be refused, not opened and read");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        refused(&child.wait_with_output().unwrap(), 2, "usage");
    }
}

#[test]
fn as_of_reads_report_selected_seq_and_certify_to_refuses_overwrite() {
    let fixture = Fixture::new("as-of-seq-and-certify-overwrite");
    succeeded(&fixture.robot("create", &[]), "created");
    succeeded(
        &fixture.robot("write", &["INSERT (:Person {id: 1})"]),
        "written",
    );
    succeeded(
        &fixture.robot("write", &["INSERT (:Person {id: 2})"]),
        "written",
    );

    let historical = "MATCH (n:Person) FOR SYSTEM_TIME AS OF SEQ $at RETURN n, n.id";
    let eager = fixture.robot("query", &["--param", "at=uint:1", historical]);
    succeeded(&eager, "rows");
    assert!(
        String::from_utf8_lossy(&eager.stdout)
            .contains(r#"{"v":1,"event":"result","kind":"rows","seq":1,"count":1}"#),
        "{}",
        String::from_utf8_lossy(&eager.stdout)
    );

    let streamed = fixture.robot("query", &["--stream", "--param", "at=uint:1", historical]);
    succeeded(&streamed, "rows");
    assert!(
        String::from_utf8_lossy(&streamed.stdout)
            .contains(r#"{"v":1,"event":"result","kind":"rows","stream":true,"seq":1,"count":1}"#),
        "{}",
        String::from_utf8_lossy(&streamed.stdout)
    );

    let spill_dir = fixture.dir.join("spill");
    std::fs::create_dir(&spill_dir).unwrap();
    let spilled = fixture.robot(
        "query",
        &[
            "--spill-dir",
            spill_dir.to_str().unwrap(),
            "--param",
            "at=uint:1",
            historical,
        ],
    );
    succeeded(&spilled, "rows");
    assert!(
        String::from_utf8_lossy(&spilled.stdout)
            .contains(r#"{"v":1,"event":"result","kind":"rows","stream":true,"seq":1,"count":1}"#),
        "{}",
        String::from_utf8_lossy(&spilled.stdout)
    );

    let certificate = fixture.dir.join("c1.cert");
    let certificate_str = certificate.to_str().unwrap();
    let certified = fixture.robot(
        "query",
        &[
            "--certify-to",
            certificate_str,
            "--param",
            "at=uint:1",
            historical,
        ],
    );
    succeeded(&certified, "rows");
    let original_bytes = std::fs::read(&certificate).unwrap();

    let overwrite = fixture.robot(
        "query",
        &[
            "--certify-to",
            certificate_str,
            "MATCH (n:Person) RETURN n.id",
        ],
    );
    refused(&overwrite, 2, "usage");
    assert_eq!(std::fs::read(&certificate).unwrap(), original_bytes);
}

#[test]
fn sealed_analytics_reads_beside_a_live_writer_without_mutating_database_files() {
    let fixture = Fixture::new("sealed-live-writer");
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    let commit = contexts.commit();
    runtime.block_on(async {
        let mut writer = Database::create(&commit, fixture.db(), keys())
            .await
            .unwrap();
        let mut first = WriteBatch::new(RelationId(1));
        first.create_vertex(
            VId(1),
            vec![LabelId(1)],
            vec![(PropertyKeyId(1), CanonicalScalar::Int(10))],
        );
        first.create_vertex(
            VId(2),
            vec![LabelId(1)],
            vec![(PropertyKeyId(1), CanonicalScalar::Int(20))],
        );
        first.add_edge(EId(1), VId(1), VId(2), vec![]);
        writer.write(&commit, first).await.unwrap();
        let historical = writer.frontier().unwrap().0.to_string();
        let composed = [
            "CALL fnx.weakly_connected_components({relations:['KNOWS'],parallel:'collapse'}) \
             YIELD vertex, component RETURN vertex, component ORDER BY vertex LIMIT $top",
            "CALL fnx.weakly_connected_components({relations:['KNOWS'],parallel:'collapse'}) \
             YIELD vertex, component MATCH (vertex:Person) \
             RETURN vertex.id AS id, component ORDER BY id LIMIT $top",
            "CALL fnx.weakly_connected_components({relations:['KNOWS'],parallel:'collapse'}) \
             YIELD vertex, component RETURN component, COUNT(*) AS total \
             GROUP BY component ORDER BY component LIMIT $top",
        ];
        let historical_decoded: Vec<_> = composed
            .iter()
            .map(|text| {
                let output = fixture.robot(
                    "query",
                    &["--relation", "KNOWS=1", "--param", "top=int:10", text],
                );
                assert_eq!(
                    succeeded(&output, "rows"),
                    historical.parse::<u64>().unwrap()
                );
                output
            })
            .collect();
        let mut second = WriteBatch::new(RelationId(1));
        second.create_vertex(
            VId(3),
            vec![LabelId(1)],
            vec![(PropertyKeyId(1), CanonicalScalar::Int(30))],
        );
        second.set_vertex_property(VId(1), PropertyKeyId(1), Some(CanonicalScalar::Int(40)));
        second.add_edge(EId(2), VId(2), VId(3), vec![]);
        writer.write(&commit, second).await.unwrap();
        let current = writer.frontier().unwrap().0.to_string();
        let before = directory_bytes(&fixture.db());
        for (text, direction) in [
            (
                "CALL fnx.single_source_shortest_path_length(1) YIELD vertex,distance",
                "directed",
            ),
            (
                "CALL fnx.weakly_connected_components() YIELD vertex,component",
                "directed",
            ),
            (
                "CALL fnx.closeness_centrality() YIELD vertex,score",
                "undirected",
            ),
            (
                "CALL fnx.harmonic_centrality() YIELD vertex,score",
                "undirected",
            ),
            (
                "CALL fnx.betweenness_centrality() YIELD vertex,score",
                "undirected",
            ),
        ] {
            let mut previous_rows = None;
            for cut in [&historical, &current] {
                let mut arguments = vec![
                    "--relation",
                    "KNOWS=1",
                    "--graph-relation",
                    "KNOWS",
                    "--parallel-edges",
                    "collapse",
                    "--direction",
                    direction,
                    "--as-of",
                    cut.as_str(),
                ];
                arguments.push(text);
                let decoded = fixture.robot("query", &arguments);
                assert_eq!(succeeded(&decoded, "rows"), cut.parse::<u64>().unwrap());
                arguments.insert(arguments.len() - 1, "--sealed");
                let sealed = fixture.robot("query", &arguments);
                assert_eq!(succeeded(&sealed, "rows"), cut.parse::<u64>().unwrap());
                assert_eq!(
                    sealed.stdout, decoded.stdout,
                    "complete NDJSON differs at cut {cut}: {text}"
                );
                for extra in [
                    &["--buffered"][..],
                    &["--sealed-quantum", "1"][..],
                    &["--buffered", "--sealed-quantum", "1"][..],
                ] {
                    let mut mode = arguments[..arguments.len() - 1].to_vec();
                    mode.extend_from_slice(extra);
                    mode.push(text);
                    let actual = fixture.robot("query", &mode);
                    assert_eq!(succeeded(&actual, "rows"), cut.parse::<u64>().unwrap());
                    assert_eq!(
                        actual.stdout, decoded.stdout,
                        "complete NDJSON differs for {extra:?} at cut {cut}: {text}"
                    );
                }
                let actual_rows = rows(&sealed);
                assert_eq!(actual_rows.len(), if cut == &historical { 2 } else { 3 });
                if let Some(old) = previous_rows.replace(actual_rows.clone()) {
                    assert_ne!(old, actual_rows, "historical output must remain historical");
                }
                assert_eq!(
                    directory_bytes(&fixture.db()),
                    before,
                    "analytics must neither publish a root nor alter any database file"
                );
            }
        }
        for (text, historical_expected) in composed.iter().zip(&historical_decoded) {
            let current_expected = fixture.robot(
                "query",
                &["--relation", "KNOWS=1", "--param", "top=int:10", text],
            );
            assert_eq!(
                succeeded(&current_expected, "rows"),
                current.parse::<u64>().unwrap()
            );
            assert_ne!(rows(historical_expected), rows(&current_expected));
            for (cut, expected) in [
                (&historical, historical_expected),
                (&current, &current_expected),
            ] {
                let flags = [
                    "--sealed",
                    "--relation",
                    "KNOWS=1",
                    "--graph-relation",
                    "KNOWS",
                    "--as-of",
                    cut.as_str(),
                    "--param",
                    "top=int:10",
                    text,
                ];
                let actual = fixture.robot("query", &flags);
                assert_eq!(succeeded(&actual, "rows"), cut.parse::<u64>().unwrap());
                assert_eq!(
                    actual.stdout, expected.stdout,
                    "composed read at cut {cut}: {text}"
                );
                let human = fixture.run(false, "query", &flags);
                assert!(human.status.success(), "{human:?}");
            }
        }
        let map_query = "CALL fnx.weakly_connected_components({relations:['KNOWS'],parallel:'collapse'}) \
                         YIELD vertex MATCH (vertex:Person {id: $filter.id}) RETURN vertex.id AS id";
        for (cut, expected_rows) in [(&historical, 1), (&current, 0)] {
            let actual = fixture.robot(
                "query",
                &[
                    "--sealed",
                    "--relation",
                    "KNOWS=1",
                    "--graph-relation",
                    "KNOWS",
                    "--as-of",
                    cut.as_str(),
                    "--param",
                    r#"filter=json:{"id":10}"#,
                    map_query,
                ],
            );
            assert_eq!(succeeded(&actual, "rows"), cut.parse::<u64>().unwrap());
            assert_eq!(rows(&actual).len(), expected_rows);
            if expected_rows == 1 {
                assert!(rows(&actual)[0].contains(r#"{"type":"int","value":"10"}"#));
            } else {
                let decoded = fixture.robot(
                    "query",
                    &[
                        "--relation",
                        "KNOWS=1",
                        "--param",
                        r#"filter=json:{"id":10}"#,
                        map_query,
                    ],
                );
                succeeded(&decoded, "rows");
                assert_eq!(actual.stdout, decoded.stdout);
            }
        }
        for (flag, value) in [
            ("--max-snapshot-records", "0"),
            ("--max-result-rows", "0"),
            ("--max-work-units", "0"),
            ("--max-scratch-entries", "0"),
            ("--sealed-kernel-bytes", "0"),
            ("--sealed-result-bytes", "0"),
        ] {
            let output = fixture.robot(
                "query",
                &[
                    "--sealed",
                    "--relation",
                    "KNOWS=1",
                    "--graph-relation",
                    "KNOWS",
                    "--param",
                    "top=int:10",
                    flag,
                    value,
                    composed[0],
                ],
            );
            refused(&output, 3, "query");
            assert!(!String::from_utf8_lossy(&output.stdout).contains("\"event\":\"columns\""));
        }
        let mismatch = fixture.robot(
            "query",
            &[
                "--sealed",
                "--relation",
                "KNOWS=1",
                "--relation",
                "OTHER=2",
                "--graph-relation",
                "KNOWS",
                "CALL fnx.weakly_connected_components({relations:['OTHER']}) \
                 YIELD vertex RETURN vertex LIMIT 0",
            ],
        );
        refused(&mismatch, 3, "query");
        assert!(!String::from_utf8_lossy(&mismatch.stdout).contains("\"event\":\"columns\""));
        assert_eq!(
            directory_bytes(&fixture.db()),
            before,
            "composed reads and refusals must not mutate storage beside the live writer"
        );
        drop(writer);
    });
}

#[test]
fn parameter_file_commits_ten_thousand_rows_beyond_single_argument_capacity() {
    let fixture = Fixture::new("parameter-file-large");
    succeeded(&fixture.robot("create", &[]), "created");
    let rows = (0..10_000)
        .map(|id| format!(r#"{{"id":{id},"name":"person-{id:05}"}}"#))
        .collect::<Vec<_>>()
        .join(",");
    let input = format!("[{rows}]");
    assert!(
        input.len() > 128 * 1024,
        "fixture must exceed a Linux single argv value"
    );
    std::fs::write(fixture.dir.join("rows.json"), input).unwrap();
    let write = fixture.robot(
        "write",
        &[
            "--property",
            "name=2",
            "--param-file",
            "rows=rows.json",
            "UNWIND $rows AS row CREATE (:Person {id: row.id, name: row.name})",
        ],
    );
    assert_eq!(succeeded(&write, "written"), 1, "one durable batch commit");
    let count = fixture.robot("query", &["MATCH (n:Person) RETURN count(*) AS total"]);
    succeeded(&count, "rows");
    assert!(String::from_utf8_lossy(&count.stdout).contains(r#"{"type":"count","value":"10000"}"#));
    let last = fixture.robot(
        "query",
        &[
            "--property",
            "name=2",
            "MATCH (n:Person {id: 9999}) RETURN n.name AS name",
        ],
    );
    succeeded(&last, "rows");
    assert!(
        String::from_utf8_lossy(&last.stdout).contains(r#"{"type":"text","value":"person-09999"}"#)
    );
}

#[test]
fn parameter_files_match_inline_types_and_keep_transaction_scopes_separate() {
    let fixture = Fixture::new("parameter-file-parity");
    succeeded(&fixture.robot("create", &[]), "created");
    let first = r#"[{"id":1,"parts":[2,null,{"active":true}]}]"#;
    let second = r#"[{"id":2,"parts":[3.5,"literal $not_a_parameter"]}]"#;
    std::fs::write(fixture.dir.join("first.json"), first).unwrap();
    std::fs::write(fixture.dir.join("second.json"), second).unwrap();
    let inline_first = format!("rows=json:{first}");
    let inline_second = format!("rows=json:{second}");
    let query = "UNWIND $rows AS row RETURN row.id AS id, row.parts AS parts";
    let file = fixture.robot("query", &["--param-file", "rows=first.json", query]);
    let inline = fixture.robot("query", &["--param", &inline_first, query]);
    succeeded(&file, "rows");
    succeeded(&inline, "rows");
    assert_eq!(file.stdout, inline.stdout);
    let files = fixture.robot(
        "transaction",
        &[
            "--query",
            query,
            "--param-file",
            "rows=first.json",
            "--query",
            query,
            "--param-file",
            "rows=second.json",
        ],
    );
    let inline = fixture.robot(
        "transaction",
        &[
            "--query",
            query,
            "--param",
            &inline_first,
            "--query",
            query,
            "--param",
            &inline_second,
        ],
    );
    assert!(
        files.status.success(),
        "{}",
        String::from_utf8_lossy(&files.stderr)
    );
    assert!(
        inline.status.success(),
        "{}",
        String::from_utf8_lossy(&inline.stderr)
    );
    assert_eq!(files.stdout, inline.stdout);
}

#[test]
fn bad_parameter_files_and_late_transaction_files_leave_storage_unchanged() {
    let fixture = Fixture::new("parameter-file-refusal");
    succeeded(&fixture.robot("create", &[]), "created");
    let before = directory_bytes(&fixture.db());
    for (name, bytes) in [
        ("bad.json", b"[{".to_vec()),
        ("scalar.json", b"42".to_vec()),
        ("utf8.json", vec![b'[', 255, b']']),
        ("large.json", vec![b' '; 4 * 1024 * 1024 + 1]),
        ("good.json", b"[{\"id\":1}]".to_vec()),
        (
            "transaction-limit.json",
            [vec![b' '; 1024 * 1024 - 3], b"[1]".to_vec()].concat(),
        ),
    ] {
        std::fs::write(fixture.dir.join(name), bytes).unwrap();
    }
    for file in ["bad.json", "scalar.json", "utf8.json", "large.json", "."] {
        let raw = format!("rows={file}");
        refused(
            &fixture.robot(
                "write",
                &[
                    "--param-file",
                    &raw,
                    "UNWIND $rows AS row CREATE (:Person {id: row.id})",
                ],
            ),
            2,
            "usage",
        );
        assert_eq!(directory_bytes(&fixture.db()), before);
    }
    refused(
        &fixture.robot(
            "query",
            &["--param-file", "rows=absent.json", "RETURN $rows"],
        ),
        5,
        "io",
    );
    refused(
        &fixture.robot(
            "write",
            &[
                "--param",
                "rows=json:[]",
                "--param-file",
                "rows=absent.json",
                "UNWIND $rows AS row CREATE (:Person {id: row.id})",
            ],
        ),
        2,
        "usage",
    );
    refused(
        &fixture.robot(
            "transaction",
            &[
                "--write",
                "UNWIND $rows AS row CREATE (:Person {id: row.id})",
                "--param-file",
                "rows=good.json",
                "--query",
                "RETURN $rows",
                "--param-file",
                "rows=bad.json",
            ],
        ),
        2,
        "usage",
    );
    refused(
        &fixture.robot(
            "transaction",
            &[
                "--query",
                "UNWIND $rows AS row RETURN row",
                "--param-file",
                "rows=transaction-limit.json",
            ],
        ),
        2,
        "usage",
    );
    assert_eq!(directory_bytes(&fixture.db()), before);
}

#[test]
fn remote_parameter_files_refuse_before_credentials_in_every_single_statement_mode() {
    let fixture = Fixture::new("parameter-file-remote");
    std::fs::write(fixture.dir.join("bad.json"), "[{").unwrap();
    let run = |flags: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_fgdb"))
            .current_dir(&fixture.dir)
            .args([
                "--robot",
                "remote",
                "--addr",
                "127.0.0.1:1",
                "--database",
                "test",
                "--token-file",
                "missing-token",
            ])
            .args(flags)
            .output()
            .unwrap()
    };
    for verb in ["query", "write", "subscribe"] {
        refused(
            &run(&["--param-file", "rows=bad.json", verb, "RETURN $rows"]),
            2,
            "usage",
        );
    }
    refused(
        &run(&[
            "--param-file",
            "rows=bad.json",
            "diff",
            "--before",
            "0",
            "--after",
            "1",
            "RETURN $rows",
        ]),
        2,
        "usage",
    );
    refused(
        &run(&[
            "--param-file",
            "rows=bad.json",
            "--if-current",
            "0",
            "write",
            "RETURN $rows",
        ]),
        2,
        "usage",
    );
    for flags in [
        vec![
            "--param-file",
            "rows=missing.json",
            "--param",
            "rows=json:[]",
            "query",
            "RETURN $rows",
        ],
        vec![
            "--param-file",
            "rows=missing.json",
            "--rows-file",
            "other.json",
            "query",
            "RETURN $rows",
        ],
        vec![
            "--param-file",
            "rows=missing.json",
            "--prepared-jsonl",
            "other.jsonl",
            "write",
            "RETURN $rows",
        ],
    ] {
        refused(&run(&flags), 2, "usage");
    }
}

#[test]
fn embedded_write_and_transaction_if_current_guard_durable_frontier() {
    let fixture = Fixture::new("if-current");
    assert_eq!(succeeded(&fixture.robot("create", &[]), "created"), 0);

    assert_eq!(
        succeeded(
            &fixture.robot("write", &["--if-current", "0", "CREATE (:Person {id: 10})"]),
            "written"
        ),
        1
    );

    let stale_write = fixture.robot("write", &["--if-current", "0", "CREATE (:Person {id: 99})"]);
    refused(&stale_write, 3, "query");
    assert!(
        terminal(&stale_write).contains("\"code\":\"conflict\""),
        "{}",
        terminal(&stale_write)
    );

    assert_eq!(
        succeeded(
            &fixture.robot(
                "transaction",
                &[
                    "--if-current",
                    "1",
                    "--write",
                    "CREATE (:Person {id: 20})",
                    "--query",
                    "MATCH (n:Person) RETURN n.id ORDER BY n.id"
                ]
            ),
            "committed"
        ),
        2
    );

    let stale_txn = fixture.robot(
        "transaction",
        &["--if-current", "1", "--write", "CREATE (:Person {id: 88})"],
    );
    refused(&stale_txn, 3, "query");
    assert!(
        terminal(&stale_txn).contains("\"code\":\"conflict\""),
        "{}",
        terminal(&stale_txn)
    );

    let read = fixture.robot("query", &["MATCH (n:Person) RETURN n.id ORDER BY n.id"]);
    assert_eq!(succeeded(&read, "rows"), 2);
    let stdout = String::from_utf8(read.stdout).unwrap();
    assert!(stdout.contains("\"value\":\"10\""), "{stdout}");
    assert!(stdout.contains("\"value\":\"20\""), "{stdout}");
    assert!(!stdout.contains("\"value\":\"99\""), "{stdout}");
    assert!(!stdout.contains("\"value\":\"88\""), "{stdout}");
}

fn verified_head(fixture: &Fixture, seq: u64) -> String {
    let history = fixture.discovered("verify-history", &["--through", &seq.to_string()]);
    assert_eq!(succeeded(&history, "verified_history"), seq);
    let result = terminal(&history);
    let hash = result
        .split("\"chain_hash\":\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    format!("{seq}@{hash}")
}

#[test]
fn diff_compares_equal_sequence_branch_markers_using_their_own_catalogs() {
    let left = Fixture::new("diff-before-revision");
    let right = Fixture::new("diff-after-revision");
    for (fixture, label, property, write) in [
        (&left, "Person=1", "id=2", "CREATE (:Person {id:10})"),
        (&right, "Person=9", "id=8", "CREATE (:Person {id:20})"),
    ] {
        let created = fixture.discovered(
            "create",
            &[
                "--persist-bindings",
                "--label",
                label,
                "--property",
                property,
            ],
        );
        assert_eq!(succeeded(&created, "created"), 1);
        assert_eq!(
            succeeded(&fixture.discovered("write", &[write]), "written"),
            2
        );
    }
    let before = verified_head(&left, 2);
    let after = verified_head(&right, 2);
    assert_ne!(before, after);
    let query = "MATCH (n:Person) WHERE n.id >= $floor RETURN n.id AS id";
    let args = [
        "--before-revision",
        &before,
        "--after-revision",
        &after,
        "--param",
        "floor=int:0",
        query,
    ];
    let right_path = right.db();
    let mut cross = args.to_vec();
    cross.extend(["--after-database", right_path.to_str().unwrap()]);
    let compared = left.discovered("diff", &cross);
    assert!(compared.status.success(), "{compared:?}");
    let stdout = String::from_utf8(compared.stdout).unwrap();
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!(lines.len(), 5, "{stdout}");
    for line in [lines[1], lines[4]] {
        for (name, marker) in [("before", &before), ("after", &after)] {
            let (_, hash) = marker.split_once('@').unwrap();
            assert!(line.contains(&format!(r#""{name}":"2""#)));
            assert!(line.contains(&format!(r#""{name}_chain_hash":"{hash}""#)));
        }
    }
    assert!(lines[2].contains(r#""weight":"-1","cells":[{"type":"int","value":"10"}]"#));
    assert!(lines[3].contains(r#""weight":"1","cells":[{"type":"int","value":"20"}]"#));
    assert!(lines[4].contains(r#""changed_rows":"2""#));
    let human = Command::new(env!("CARGO_BIN_EXE_fgdb"))
        .current_dir(&left.dir)
        .args(["diff", "--db", "db", "--key-file", "keys"])
        .args(&cross)
        .output()
        .unwrap();
    assert!(human.status.success(), "{human:?}");
    let table = String::from_utf8(human.stdout).unwrap();
    assert!(table.contains(&format!("diff {before} -> {after}")));
    assert!(table.contains(&format!("diff complete {before} -> {after}")));
    // A sequence shared by both databases cannot substitute for a foreign marker.
    let unknown = left.discovered("diff", &args);
    refused(&unknown, 3, "query");
    assert!(terminal(&unknown).contains(r#""code":"not_found""#));
    assert!(
        !String::from_utf8(unknown.stdout)
            .unwrap()
            .contains("diff_columns")
    );
    let earlier = verified_head(&left, 1);
    let same_db = left.discovered(
        "diff",
        &[
            "--before-revision",
            &earlier,
            "--after-revision",
            &before,
            query,
            "--param",
            "floor=int:0",
        ],
    );
    assert!(same_db.status.success(), "{same_db:?}");
    assert!(terminal(&same_db).contains(r#""inserted":"1""#));
}

#[test]
fn revision_read_opens_beside_writer_and_reuses_the_historical_catalog() {
    let fixture = Fixture::new("branch-read");
    assert_eq!(
        succeeded(&fixture.robot("create", &["--persist-bindings", "--relation", "LINK=1"]), "created"),
        1
    );
    assert_eq!(
        succeeded(
            &fixture.discovered("write", &["CREATE (:Person {id:10})"]),
            "written"
        ),
        2
    );
    let at = verified_head(&fixture, 2);
    assert_eq!(
        succeeded(&fixture.discovered("schema", &["--label", "Later"]), "rows"),
        3
    );
    assert_eq!(
        succeeded(
            &fixture.discovered(
                "write",
                &["MATCH (a:Person {id:10}) CREATE (b:Person {id:20}), (a)-[:LINK]->(b)"],
            ),
            "written"
        ),
        4
    );
    let current = verified_head(&fixture, 4);
    let query = "MATCH (n:Person) RETURN n.id ORDER BY n.id";

    // Keep the real OS writer lock across all reader processes.
    let runtime = fgdb::runtime_builder().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let cx = PurposeContexts::narrow_runtime_root(&root).commit();
    let writer = runtime
        .block_on(Database::open(&cx, fixture.db(), keys()))
        .unwrap();
    let before = directory_bytes(&fixture.db());
    let read =
        |marker: &str, text: &str| fixture.discovered("query", &["--at-revision", marker, text]);
    let old_rows = read(&at, query);
    assert_eq!(succeeded(&old_rows, "rows"), 2);
    assert_eq!(rows(&old_rows).len(), 1);
    assert!(rows(&old_rows)[0].contains(r#""value":"10""#));
    let latest = read(&current, query);
    assert_eq!(succeeded(&latest, "rows"), 4);
    assert_eq!(rows(&latest).len(), 2);
    refused(&read(&at, "MATCH (n:Later) RETURN n"), 3, "query");
    assert_eq!(
        succeeded(&read(&current, "MATCH (n:Later) RETURN n"), "rows"),
        4
    );
    let (_, wrong_digest) = current.split_once('@').unwrap();
    let forged = read(&format!("2@{wrong_digest}"), query);
    refused(&forged, 3, "query");
    assert!(terminal(&forged).contains(r#""code":"not_found""#));
    refused(&read("empty", query), 2, "usage");
    refused(
        &read(&at, "MATCH (n) FOR SYSTEM_TIME AS OF SEQ 4 RETURN n"),
        3,
        "query",
    );
    let stream = |marker: &str, text: &str| {
        fixture.discovered("query", &["--at-revision", marker, "--stream", text])
    };
    for statement in [
        "MATCH (n:Person) RETURN n, n.id",
        "MATCH (n:Person) RETURN count(*) AS total",
        "MATCH (a)-[r:LINK]->(b) RETURN r, a, b",
        "MATCH (a)-[r:LINK]->(b) RETURN count(*) AS total",
    ] {
        for (marker, seq) in [(&at, 2), (&current, 4)] {
            let eager = read(marker, statement);
            let pulled = stream(marker, statement);
            assert_eq!(succeeded(&eager, "rows"), seq);
            assert_eq!(succeeded(&pulled, "rows"), seq);
            assert_eq!(rows(&pulled), rows(&eager));
            assert!(terminal(&pulled).contains(r#""stream":true"#));
        }
    }
    let forged = format!("2@{wrong_digest}");
    for (marker, statement) in [
        (forged.as_str(), "MATCH (n) RETURN n LIMIT 0"),
        (&at, "MATCH (n:Later) RETURN n"),
        (&at, "MATCH (n) FOR SYSTEM_TIME AS OF SEQ 4 RETURN n"),
        (&at, "MATCH (n) FOR SYSTEM_TIME AS OF SEQ 4 RETURN count(*)"),
        (&at, query),
    ] {
        let error = stream(marker, statement);
        refused(&error, 3, "query");
        assert!(!String::from_utf8_lossy(&error.stdout).contains(r#""event":"columns""#));
    }
    assert_eq!(directory_bytes(&fixture.db()), before);
    drop(writer);
}

#[test]
fn buffered_revision_keeps_one_cut_for_stream_sort_set_and_aggregate() {
    let fixture = Fixture::new("buffered-branch-read");
    assert_eq!(
        succeeded(&fixture.robot("create", &["--persist-bindings"]), "created"),
        1
    );
    assert_eq!(
        succeeded(
            &fixture.discovered("write", &["CREATE (:Person {id:10})"]),
            "written"
        ),
        2
    );
    let revision = verified_head(&fixture, 2);
    assert_eq!(
        succeeded(
            &fixture.discovered("write", &["CREATE (:Person {id:20})"]),
            "written"
        ),
        3
    );
    assert_eq!(
        succeeded(&fixture.discovered("schema", &["--label", "Later"]), "rows"),
        4
    );
    let current = verified_head(&fixture, 4);
    let scratch = fixture.dir.join("spill");
    std::fs::create_dir(&scratch).unwrap();
    let before = directory_bytes(&fixture.db());
    for (text, spill) in [
        ("MATCH (v:Person) RETURN v, v.id", false),
        ("MATCH (v:Person) RETURN v.id AS x ORDER BY x DESC", true),
        (
            "MATCH (v:Person) RETURN v.id AS x UNION ALL MATCH (w:Person) RETURN w.id AS x",
            true,
        ),
        ("MATCH (v:Person) RETURN count(v) AS total", true),
    ] {
        for (marker, seq) in [(&revision, 2), (&current, 4)] {
            let resident = fixture.discovered("query", &["--at-revision", marker, text]);
            assert_eq!(succeeded(&resident, "rows"), seq);
            let mut args = vec!["--buffered", "--at-revision", marker.as_str()];
            if spill {
                args.extend(["--spill-dir", scratch.to_str().unwrap()]);
            }
            args.push(text);
            let cold = fixture.discovered("query", &args);
            assert_eq!(succeeded(&cold, "rows"), seq);
            assert_eq!(rows(&cold), rows(&resident));
            assert!(std::fs::read_dir(&scratch).unwrap().next().is_none());
        }
    }
    for text in [
        "MATCH (v:Later) RETURN v",
        "MATCH (v) FOR SYSTEM_TIME AS OF SEQ 4 RETURN v",
    ] {
        refused(
            &fixture.discovered("query", &["--at-revision", &revision, "--buffered", text]),
            3,
            "query",
        );
    }
    let forged = format!("2@{}", current.split_once('@').unwrap().1);
    let miss = fixture.discovered(
        "query",
        &["--buffered", "--at-revision", &forged, "MATCH (n) RETURN n"],
    );
    refused(&miss, 3, "query");
    assert!(terminal(&miss).contains(r#""code":"not_found""#));
    let capped = fixture.discovered(
        "query",
        &[
            "--buffered",
            "--buffer-memory-bytes",
            "1",
            "--at-revision",
            &revision,
            "MATCH (n) RETURN n",
        ],
    );
    assert!(!capped.status.success());
    assert!(rows(&capped).is_empty());
    assert_eq!(directory_bytes(&fixture.db()), before);
}

#[test]
fn published_branch_head_is_copyable_while_writer_owns_the_store() {
    let fixture = Fixture::new("discover-branch-head");
    let human_head = || {
        let output = Command::new(env!("CARGO_BIN_EXE_fgdb"))
            .current_dir(&fixture.dir)
            .args(["branch-head", "--db", "db", "--key-file", "keys"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout)
            .unwrap()
            .trim_end()
            .to_owned()
    };
    succeeded(&fixture.robot("create", &[]), "created");
    let empty = fixture.discovered("branch-head", &[]);
    assert_eq!(succeeded(&empty, "branch_head"), 0);
    assert!(!terminal(&empty).contains("chain_hash"));
    assert_eq!(human_head(), "empty");
    let statement = "CREATE (:Person {id: 8})";
    let guarded = |head: &str| fixture.robot("write", &["--if-head", head, statement]);
    assert_eq!(succeeded(&guarded(&human_head()), "written"), 1);
    let expected = verified_head(&fixture, 1);
    let runtime = fgdb::runtime_builder().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let cx = PurposeContexts::narrow_runtime_root(&root).commit();
    let writer = runtime
        .block_on(Database::open(&cx, fixture.db(), keys()))
        .unwrap();
    let before = directory_bytes(&fixture.db());
    assert_eq!(human_head(), expected);
    let result = fixture.discovered("branch-head", &[]);
    assert_eq!(succeeded(&result, "branch_head"), 1);
    assert!(terminal(&result).contains(expected.split_once('@').unwrap().1));
    assert_eq!(directory_bytes(&fixture.db()), before);
    drop(writer);
    assert_eq!(succeeded(&guarded(&expected), "written"), 2);
    refused(&guarded(&expected), 3, "query");
    let current = verified_head(&fixture, 2);
    // Head discovery authenticates the journal and selected manifest, so it can
    // report the write basis while a missing source capsule awaits restoration.
    let capsule = std::fs::read_dir(fixture.db().join("capsules"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "capsule"))
        .unwrap();
    std::fs::rename(&capsule, fixture.dir.join("saved.capsule")).unwrap();
    let damaged = directory_bytes(&fixture.db());
    assert_eq!(human_head(), current);
    assert!(
        !fixture
            .discovered("verify-history", &["--through", "2"])
            .status
            .success()
    );
    assert_eq!(directory_bytes(&fixture.db()), damaged);
}

#[test]
fn local_writes_and_transactions_check_the_exact_verified_marker() {
    let fixture = Fixture::new("branch-head");
    assert_eq!(succeeded(&fixture.robot("create", &[]), "created"), 0);
    let statement = "CREATE (:Person {id: 10})";
    let write = |guard: &str| fixture.robot("write", &["--if-head", guard, statement]);
    assert_eq!(succeeded(&write("empty"), "written"), 1);
    let head = verified_head(&fixture, 1);
    let (_, hash) = head.split_once('@').unwrap();
    let padding = "00".repeat(32);
    for invalid in ["1@123", &format!("0@{padding}"), &format!("+1@{padding}")] {
        refused(&write(invalid), 2, "usage");
    }
    for stale in ["empty", &format!("1@{padding}"), &format!("2@{hash}")] {
        let refused_write = write(stale);
        refused(&refused_write, 3, "query");
        assert!(terminal(&refused_write).contains("\"code\":\"conflict\""));
    }
    let txn = || fixture.robot("transaction", &["--if-head", &head, "--write", statement]);
    assert_eq!(succeeded(&txn(), "committed"), 2);
    let stale = txn();
    refused(&stale, 3, "query");
    assert!(terminal(&stale).contains("\"code\":\"conflict\""));
    let read = fixture.robot("query", &["MATCH (n:Person) RETURN n.id"]);
    assert_eq!(succeeded(&read, "rows"), 2);
    assert_eq!(
        String::from_utf8(read.stdout)
            .unwrap()
            .matches("\"event\":\"row\"")
            .count(),
        2
    );
}

#[test]
fn schema_registration_checks_the_branch_marker_before_allocating_names() {
    let fixture = Fixture::new("schema-branch-head");
    assert_eq!(succeeded(&fixture.discovered("create", &[]), "created"), 0);
    let schema = |args: &[&str]| fixture.discovered("schema", args);
    assert_eq!(
        succeeded(
            &schema(&["--if-head", "empty", "--label", "Person"]),
            "rows"
        ),
        1
    );
    let head = verified_head(&fixture, 1);
    let forged = format!("1@{}", "00".repeat(32));
    let before = directory_bytes(&fixture.db());
    for guard in ["empty", forged.as_str()] {
        let stale = schema(&["--if-head", guard, "--property", "never"]);
        refused(&stale, 3, "query");
        assert!(terminal(&stale).contains("\"code\":\"conflict\""));
        assert_eq!(directory_bytes(&fixture.db()), before);
    }
    let registered = schema(&["--if-head", &head, "--property", "score"]);
    assert_eq!(succeeded(&registered, "rows"), 2);
    let output = String::from_utf8(registered.stdout).unwrap();
    assert!(output.contains("\"value\":\"score\""));
    assert!(!output.contains("\"value\":\"never\""));
    refused(&schema(&["--if-head", &head]), 2, "usage");
    refused(&schema(&["--if-head", &head, "--as-of", "1"]), 2, "usage");
}

#[test]
fn schema_allocates_names_without_reinterpreting_legacy_numeric_data() {
    let fixture = Fixture::new("schema-auto-names");
    assert_eq!(succeeded(&fixture.robot("create", &[]), "created"), 0);
    assert_eq!(
        succeeded(
            &fixture.discovered(
                "write",
                &[
                    "--label",
                    "Person=4294967300",
                    "--property",
                    "id=4294967301",
                    "--relation",
                    "OLD=4294967302",
                    "CREATE (a:Person {id:7}),(a)-[:OLD]->(a)",
                ]
            ),
            "written"
        ),
        1
    );
    let names = [
        "--property",
        "name",
        "--relation",
        "KNOWS",
        "--label",
        "Person",
        "--label",
        "Person",
    ];
    let registered = fixture.discovered("schema", &names);
    assert_eq!(succeeded(&registered, "rows"), 2);
    assert!(terminal(&registered).contains("\"count\":3"));
    assert_eq!(
        rows(&registered),
        [
            r#"{"v":1,"event":"row","cells":[{"type":"text","value":"label"},{"type":"text","value":"Person"},{"type":"int","value":"4294967301"}]}"#,
            r#"{"v":1,"event":"row","cells":[{"type":"text","value":"relation"},{"type":"text","value":"KNOWS"},{"type":"int","value":"4294967303"}]}"#,
            r#"{"v":1,"event":"row","cells":[{"type":"text","value":"property"},{"type":"text","value":"name"},{"type":"int","value":"4294967302"}]}"#,
        ]
    );
    let repeated = fixture.discovered("schema", &names);
    assert_eq!(succeeded(&repeated, "rows"), 2);
    assert!(terminal(&repeated).contains("\"count\":3"));
    assert_eq!(rows(&repeated), rows(&registered));
    let new_label = fixture.discovered("query", &["MATCH (n:Person) RETURN n"]);
    assert_eq!(succeeded(&new_label, "rows"), 2);
    assert!(
        rows(&new_label).is_empty(),
        "automatic names must not alias old numeric data"
    );

    assert_eq!(
        succeeded(
            &fixture.discovered(
                "schema",
                &[
                    "--label",
                    "Legacy=4294967300",
                    "--property",
                    "legacy_id=4294967301",
                    "--relation",
                    "LEGACY_EDGE=4294967302",
                ]
            ),
            "rows",
        ),
        3
    );
    let legacy = fixture.discovered("query", &["MATCH (n:Legacy) RETURN n.legacy_id"]);
    assert_eq!(succeeded(&legacy, "rows"), 3);
    assert_eq!(rows(&legacy).len(), 1);
    assert!(rows(&legacy)[0].contains("\"value\":\"7\""));
    assert_eq!(
        succeeded(
            &fixture.discovered(
                "write",
                &["CREATE (a:Person {name:'Ada'}),(b:Person {name:'Bob'}),(a)-[:KNOWS]->(b)"]
            ),
            "written",
        ),
        4
    );
    let named = fixture.discovered(
        "query",
        &["MATCH (a:Person)-[:KNOWS]->(b:Person) RETURN a.name,b.name"],
    );
    assert_eq!(succeeded(&named, "rows"), 4);
    assert_eq!(
        rows(&named),
        [
            r#"{"v":1,"event":"row","cells":[{"type":"text","value":"Ada"},{"type":"text","value":"Bob"}]}"#
        ]
    );

    // Explicit declarations win independently of their command-line position.
    let mixed = Fixture::new("schema-mixed-names");
    assert_eq!(succeeded(&mixed.discovered("create", &[]), "created"), 0);
    let declared = mixed.discovered(
        "schema",
        &[
            "--label",
            "Person",
            "--label",
            "Person=9",
            "--property",
            "name",
        ],
    );
    assert_eq!(succeeded(&declared, "rows"), 1);
    assert!(terminal(&declared).contains("\"count\":2"));
    succeeded(
        &mixed.discovered(
            "query",
            &["--label", "Person=9", "MATCH (n:Person) RETURN n"],
        ),
        "rows",
    );
    refused(
        &mixed.discovered(
            "query",
            &["--label", "Person=8", "MATCH (n:Person) RETURN n"],
        ),
        2,
        "usage",
    );
}

#[test]
fn schema_registers_legacy_names_and_extends_them_across_processes() {
    let fixture = Fixture::new("schema-register");
    assert_eq!(succeeded(&fixture.robot("create", &[]), "created"), 0);
    assert_eq!(
        succeeded(
            &fixture.robot("write", &["CREATE (:Person {id:7})"]),
            "written"
        ),
        1
    );
    let adopted = fixture.robot("schema", &["--if-current", "1"]);
    assert_eq!(succeeded(&adopted, "rows"), 2);
    assert!(terminal(&adopted).contains("\"count\":2"));
    let query = fixture.discovered("query", &["MATCH (n:Person) RETURN n.id"]);
    assert_eq!(succeeded(&query, "rows"), 2);
    assert_eq!(rows(&query).len(), 1);
    assert!(rows(&query)[0].contains("\"value\":\"7\""));

    // The added label and relationship ordinals cross the u32 boundary.
    // Flags and a file form one durable extension, preserving old names.
    std::fs::write(
        fixture.dir.join("extension"),
        "label Company=4294967300\nrelation WORKS_AT=4294967301\n",
    )
    .unwrap();
    let extension = fixture.discovered(
        "schema",
        &[
            "--bindings-file",
            "extension",
            "--property",
            "name=42",
            "--if-current",
            "2",
        ],
    );
    assert_eq!(succeeded(&extension, "rows"), 3);
    assert!(terminal(&extension).contains("\"count\":5"));
    assert_eq!(
        succeeded(
            &fixture.discovered(
                "write",
                &["MATCH (p:Person {id:7}) CREATE (c:Company {name:'Acme'}),(p)-[:WORKS_AT]->(c)"],
            ),
            "written",
        ),
        4
    );
    let statement = "MATCH (p:Person)-[:WORKS_AT]->(c:Company) RETURN p.id,c.name";
    let current = fixture.discovered("query", &[statement]);
    assert_eq!(succeeded(&current, "rows"), 4);
    assert_eq!(
        rows(&current),
        [
            r#"{"v":1,"event":"row","cells":[{"type":"int","value":"7"},{"type":"text","value":"Acme"}]}"#
        ]
    );
    let historical = fixture.discovered(
        "query",
        &["MATCH (p:Person) FOR SYSTEM_TIME AS OF SEQ 2 RETURN p.id"],
    );
    assert_eq!(succeeded(&historical, "rows"), 2);
    assert_eq!(rows(&historical), rows(&query));
    let hidden = fixture.discovered(
        "query",
        &["MATCH (c:Company) FOR SYSTEM_TIME AS OF SEQ 2 RETURN c"],
    );
    refused(&hidden, 3, "query");
    assert!(terminal(&hidden).contains("\"code\":\"not_found\""));
    succeeded(&fixture.discovered("compact", &[]), "compacted");
    assert_eq!(
        rows(&fixture.discovered("query", &[statement])),
        rows(&current)
    );
    succeeded(&fixture.discovered("scrub", &[]), "scrubbed");
}

#[test]
fn schema_registration_is_atomic_idempotent_and_frontier_guarded() {
    let fixture = Fixture::new("schema-conflicts");
    assert_eq!(
        succeeded(&fixture.robot("create", &["--persist-bindings"]), "created"),
        1
    );
    let before = directory_bytes(&fixture.db());
    let same = fixture.robot("schema", &["--if-current", "1"]);
    assert_eq!(succeeded(&same, "rows"), 1);
    assert!(terminal(&same).contains("\"count\":2"));
    assert_eq!(directory_bytes(&fixture.db()), before);

    // A later conflict cannot publish an earlier otherwise-valid declaration.
    for bindings in [
        [
            "--label", "Fresh", "--label", "Added=9", "--label", "Person=8",
        ],
        [
            "--label", "Fresh", "--label", "Added=9", "--label", "Other=1",
        ],
        [
            "--label",
            "Fresh",
            "--property",
            "added=9",
            "--property",
            "id=8",
        ],
        [
            "--label",
            "Fresh",
            "--property",
            "added=9",
            "--property",
            "other=1",
        ],
    ] {
        refused(&fixture.discovered("schema", &bindings), 3, "query");
        assert_eq!(directory_bytes(&fixture.db()), before);
    }
    let stale = fixture.discovered("schema", &["--label", "Added=9", "--if-current", "0"]);
    refused(&stale, 3, "query");
    assert!(terminal(&stale).contains("\"code\":\"conflict\""));
    assert_eq!(directory_bytes(&fixture.db()), before);
    let added = fixture.discovered("schema", &["--label", "Added=9", "--if-current", "1"]);
    assert_eq!(succeeded(&added, "rows"), 2);
    assert!(terminal(&added).contains("\"count\":3"));
    assert_eq!(
        succeeded(
            &fixture.discovered("query", &["MATCH (n:Added) RETURN n"]),
            "rows"
        ),
        2
    );
}

#[test]
fn schema_refuses_inapplicable_input_and_inspects_without_declarations() {
    let fixture = Fixture::new("schema-preflight");
    for arguments in [
        vec!["--label", ""],
        vec!["--property", "id=1", "RETURN 1"],
        vec!["--property", "id=1", "--param", "x=int:1"],
        vec!["--property", "id=1", "--write-relation", "1"],
        vec!["--property", "id=1", "--persist-bindings"],
        vec![
            "--property",
            "id=1",
            "--if-current",
            "1",
            "--if-current",
            "1",
        ],
        vec!["--property", "id=1", "--stream"],
    ] {
        refused(&fixture.discovered("schema", &arguments), 2, "usage");
        assert!(!fixture.db().exists());
    }
    std::fs::write(fixture.dir.join("empty"), "# no declarations\n").unwrap();
    refused(
        &fixture.discovered("schema", &["--bindings-file", "empty"]),
        4,
        "open",
    );
    // Inspection and registration both require an existing database.
    refused(&fixture.discovered("schema", &[]), 4, "open");
    refused(&fixture.robot("schema", &[]), 4, "open");
    assert!(!fixture.db().exists());
    assert_eq!(succeeded(&fixture.discovered("create", &[]), "created"), 0);
    let before = directory_bytes(&fixture.db());
    for flags in [vec![], vec!["--bindings-file", "empty"]] {
        let inspected = fixture.discovered("schema", &flags);
        assert_eq!(succeeded(&inspected, "rows"), 0);
        assert!(rows(&inspected).is_empty());
        assert_eq!(directory_bytes(&fixture.db()), before);
    }
}

#[test]
fn schema_name_allocation_is_durable_and_usable_without_numeric_flags() {
    let fixture = Fixture::new("allocated-schema");
    assert_eq!(
        succeeded(
            &fixture.discovered(
                "create",
                &[
                    "--persist-bindings",
                    "--label",
                    "Zulu",
                    "--label",
                    "Person",
                    "--label",
                    "Person",
                    "--relation",
                    "KNOWS",
                    "--property",
                    "name",
                    "--property",
                    "id=42",
                ],
            ),
            "created",
        ),
        1
    );
    let initial = fixture.discovered("schema", &[]);
    assert_eq!(succeeded(&initial, "rows"), 1);
    assert_eq!(
        rows(&initial),
        [
            r#"{"v":1,"event":"row","cells":[{"type":"text","value":"label"},{"type":"text","value":"Person"},{"type":"int","value":"1"}]}"#,
            r#"{"v":1,"event":"row","cells":[{"type":"text","value":"label"},{"type":"text","value":"Zulu"},{"type":"int","value":"2"}]}"#,
            r#"{"v":1,"event":"row","cells":[{"type":"text","value":"relation"},{"type":"text","value":"KNOWS"},{"type":"int","value":"1"}]}"#,
            r#"{"v":1,"event":"row","cells":[{"type":"text","value":"property"},{"type":"text","value":"id"},{"type":"int","value":"42"}]}"#,
            r#"{"v":1,"event":"row","cells":[{"type":"text","value":"property"},{"type":"text","value":"name"},{"type":"int","value":"43"}]}"#,
        ]
    );
    assert_eq!(
        succeeded(
            &fixture.discovered("write", &[
                "CREATE (a:Person {id:1,name:'Ada'}),(b:Person {id:2,name:'Bob'}),(a)-[:KNOWS]->(b)",
            ]),
            "written",
        ),
        2
    );
    let query = fixture.discovered(
        "query",
        &["MATCH (a:Person)-[:KNOWS]->(b:Person) RETURN a.name AS name,b.id AS id"],
    );
    assert_eq!(succeeded(&query, "rows"), 2);
    assert_eq!(
        rows(&query),
        [
            r#"{"v":1,"event":"row","cells":[{"type":"text","value":"Ada"},{"type":"int","value":"2"}]}"#,
        ]
    );
    let added = fixture.discovered("schema", &["--if-current", "2", "--property", "score"]);
    assert_eq!(succeeded(&added, "rows"), 3);
    assert!(
        rows(&added)
            .iter()
            .any(|row| row.contains(r#""value":"score"},{"type":"int","value":"44""#))
    );
    assert_eq!(
        succeeded(
            &fixture.discovered("schema", &["--property", "score"]),
            "rows"
        ),
        3,
        "redeclaring a name must not append a schema commit",
    );
    let historical = fixture.discovered("schema", &["--as-of", "2"]);
    assert_eq!(succeeded(&historical, "rows"), 2);
    assert_eq!(rows(&historical), rows(&initial));
    let origin = fixture.discovered("schema", &["--as-of", "0"]);
    assert_eq!(succeeded(&origin, "rows"), 0);
    assert!(rows(&origin).is_empty());
    assert_eq!(
        succeeded(&fixture.discovered("compact", &[]), "compacted"),
        3
    );
    let reopened = fixture.discovered("schema", &[]);
    assert_eq!(succeeded(&reopened, "rows"), 3);
    assert_eq!(rows(&reopened), rows(&added));
}

#[test]
fn schema_registration_skips_unnamed_ordinals_from_deleted_data() {
    let fixture = Fixture::new("schema-retired-ordinals");
    assert_eq!(succeeded(&fixture.discovered("create", &[]), "created"), 0);
    assert_eq!(
        succeeded(
            &fixture.discovered(
                "write",
                &[
                    "--label",
                    "Old=77",
                    "--relation",
                    "LINK=88",
                    "--property",
                    "old=99",
                    "CREATE (a:Old {old:1}),(b:Old {old:2}),(a)-[:LINK]->(b)",
                ]
            ),
            "written"
        ),
        1
    );
    assert_eq!(
        succeeded(
            &fixture.discovered(
                "write",
                &["--label", "Old=77", "MATCH (n:Old) DETACH DELETE n",]
            ),
            "written"
        ),
        2
    );
    assert_eq!(
        succeeded(&fixture.discovered("compact", &[]), "compacted"),
        2
    );
    let allocated = fixture.discovered(
        "schema",
        &[
            "--label",
            "New",
            "--relation",
            "NEW_LINK",
            "--property",
            "new",
        ],
    );
    assert_eq!(succeeded(&allocated, "rows"), 3);
    assert_eq!(
        rows(&allocated),
        [
            r#"{"v":1,"event":"row","cells":[{"type":"text","value":"label"},{"type":"text","value":"New"},{"type":"int","value":"78"}]}"#,
            r#"{"v":1,"event":"row","cells":[{"type":"text","value":"relation"},{"type":"text","value":"NEW_LINK"},{"type":"int","value":"89"}]}"#,
            r#"{"v":1,"event":"row","cells":[{"type":"text","value":"property"},{"type":"text","value":"new"},{"type":"int","value":"100"}]}"#,
        ]
    );
    // An intervening numeric-only write must also advance the next census.
    assert_eq!(
        succeeded(
            &fixture.discovered(
                "write",
                &["--label", "Unregistered=500", "CREATE (:Unregistered)",]
            ),
            "written"
        ),
        4
    );
    let later = fixture.discovered("schema", &["--label", "Later"]);
    assert_eq!(succeeded(&later, "rows"), 5);
    assert!(
        rows(&later)
            .iter()
            .any(|row| row.contains(r#""value":"Later"},{"type":"int","value":"501""#))
    );
}

#[test]
fn schema_registration_conflicts_exhaustion_and_stale_guards_publish_nothing() {
    let fixture = Fixture::new("schema-atomic-refusals");
    assert_eq!(
        succeeded(
            &fixture.discovered(
                "create",
                &[
                    "--persist-bindings",
                    "--label",
                    "Person",
                    "--property",
                    "id",
                ]
            ),
            "created"
        ),
        1
    );
    let before = fixture.discovered("schema", &[]);
    assert_eq!(succeeded(&before, "rows"), 1);
    for flags in [
        vec!["--label", "Other=1", "--property", "never"],
        vec![
            "--label",
            "Last=18446744073709551615",
            "--label",
            "New",
            "--property",
            "never",
        ],
        vec!["--if-current", "0", "--label", "New"],
    ] {
        refused(&fixture.discovered("schema", &flags), 3, "query");
        let after = fixture.discovered("schema", &[]);
        assert_eq!(succeeded(&after, "rows"), 1);
        assert_eq!(rows(&after), rows(&before));
    }
    let conflict = fixture.discovered("schema", &["--if-current", "0", "--label", "New"]);
    assert!(terminal(&conflict).contains(r#""code":"conflict""#));
    let future = fixture.discovered("schema", &["--as-of", "2"]);
    refused(&future, 3, "query");
    assert!(!String::from_utf8_lossy(&future.stdout).contains(r#""event":"columns""#));
}

#[test]
fn schema_cli_rejects_ambiguous_modes_and_preserves_exact_names_and_u64_ids() {
    let fixture = Fixture::new("schema-input-contract");
    for (command, flags) in [
        ("create", vec!["--label", "Person"]),
        ("schema", vec!["--as-of", "0", "--label", "Person"]),
        ("schema", vec!["--as-of", "0", "--if-current", "0"]),
        ("schema", vec!["--param", "x=int:1"]),
        ("schema", vec!["--label", ""]),
        ("schema", vec!["--write-relation", "1"]),
        ("schema", vec!["RETURN 1"]),
        ("query", vec!["--label", "Person", "RETURN 1"]),
    ] {
        refused(&fixture.discovered(command, &flags), 2, "usage");
        assert!(
            !fixture.db().exists(),
            "invalid input must refuse before database creation"
        );
    }
    assert_eq!(succeeded(&fixture.discovered("create", &[]), "created"), 0);
    let registered = fixture.discovered(
        "schema",
        &[
            "--label",
            "étiquette",
            "--property",
            "a=b=18446744073709551615",
            "--relation",
            "line\nbreak",
        ],
    );
    assert_eq!(succeeded(&registered, "rows"), 1);
    assert_eq!(
        rows(&registered),
        [
            r#"{"v":1,"event":"row","cells":[{"type":"text","value":"label"},{"type":"text","value":"étiquette"},{"type":"int","value":"1"}]}"#,
            r#"{"v":1,"event":"row","cells":[{"type":"text","value":"relation"},{"type":"text","value":"line\nbreak"},{"type":"int","value":"1"}]}"#,
            r#"{"v":1,"event":"row","cells":[{"type":"text","value":"property"},{"type":"text","value":"a=b"},{"type":"wideint","value":"18446744073709551615"}]}"#,
        ]
    );
}

#[test]
fn persisted_bindings_reopen_without_flags_across_write_and_read_profiles() {
    let fixture = Fixture::new("persisted-symbols");
    std::fs::write(
        fixture.dir.join("names"),
        "relation KNOWS=7\nproperty name=2\n",
    )
    .unwrap();
    assert_eq!(
        succeeded(
            &fixture.robot(
                "create",
                &["--persist-bindings", "--bindings-file", "names"]
            ),
            "created",
        ),
        1
    );
    assert_eq!(
        succeeded(
            &fixture.discovered(
                "write",
                &["CREATE (a:Person {id:1,name:'Ada'}),(b:Person {id:2,name:'Bob'}),(a)-[:KNOWS]->(b)"],
            ),
            "written",
        ),
        2
    );
    let relation = fixture.discovered(
        "query",
        &["MATCH (a:Person)-[:KNOWS]->(b:Person) RETURN a.name AS name,b.id AS id"],
    );
    assert_eq!(succeeded(&relation, "rows"), 2);
    assert_eq!(
        rows(&relation),
        [
            r#"{"v":1,"event":"row","cells":[{"type":"text","value":"Ada"},{"type":"int","value":"2"}]}"#
        ]
    );

    let statement = "MATCH (n:Person) RETURN n,n.id AS id,n.name AS name";
    let ordinary = fixture.discovered("query", &[statement]);
    assert_eq!(succeeded(&ordinary, "rows"), 2);
    assert_eq!(rows(&ordinary).len(), 2);
    for flags in [&["--stream"][..], &["--buffered"][..]] {
        let mut arguments = flags.to_vec();
        arguments.push(statement);
        let read = fixture.discovered("query", &arguments);
        assert_eq!(succeeded(&read, "rows"), 2);
        assert_eq!(rows(&read), rows(&ordinary));
    }
    let labels = fixture.discovered("query", &["CALL db.labels()"]);
    assert_eq!(succeeded(&labels, "rows"), 2);
    assert_eq!(
        rows(&labels),
        [r#"{"v":1,"event":"row","cells":[{"type":"text","value":"Person"}]}"#]
    );
    let compacted = succeeded(&fixture.discovered("compact", &[]), "compacted");
    let reopened = fixture.discovered("query", &[statement]);
    assert_eq!(succeeded(&reopened, "rows"), compacted);
    assert_eq!(rows(&reopened), rows(&ordinary));
}

#[test]
fn persisted_bindings_refuse_conflicts_and_keep_read_declarations_ephemeral() {
    let fixture = Fixture::new("symbol-conflicts");
    assert_eq!(
        succeeded(&fixture.robot("create", &["--persist-bindings"]), "created"),
        1
    );
    let before = directory_bytes(&fixture.db());
    for (flag, binding) in [
        ("--label", "Person=9"),
        ("--label", "Different=1"),
        ("--property", "id=9"),
        ("--property", "different=1"),
    ] {
        let output = fixture.discovered("write", &[flag, binding, "CREATE (:Person {id:88})"]);
        refused(&output, 2, "usage");
        assert_eq!(directory_bytes(&fixture.db()), before);
    }
    // Exact declarations may be repeated against durable state, while the
    // flags/file themselves keep their original duplicate-input checks.
    let same = fixture.robot("query", &["CALL db.labels()"]);
    assert_eq!(succeeded(&same, "rows"), 1);
    std::fs::write(
        fixture.dir.join("same-names"),
        "label Person=1\nproperty id=1\n",
    )
    .unwrap();
    let from_file = fixture.discovered(
        "query",
        &["--bindings-file", "same-names", "CALL db.labels()"],
    );
    assert_eq!(succeeded(&from_file, "rows"), 1);
    assert_eq!(rows(&from_file), rows(&same));

    let temporary = fixture.discovered("query", &["--label", "Temporary=99", "CALL db.labels()"]);
    assert_eq!(succeeded(&temporary, "rows"), 1);
    assert_eq!(rows(&temporary).len(), 2);
    let unchanged = fixture.discovered("query", &["CALL db.labels()"]);
    assert_eq!(succeeded(&unchanged, "rows"), 1);
    assert_eq!(rows(&unchanged), rows(&same));
    assert_eq!(directory_bytes(&fixture.db()), before);
}

#[test]
fn persisted_bindings_follow_history_and_refuse_cross_catalog_composition() {
    use fgdb_delta_types::catalog::{CatalogSymbol, SymbolCatalog};

    let fixture = Fixture::new("symbol-history");
    assert_eq!(
        succeeded(&fixture.robot("create", &["--persist-bindings"]), "created"),
        1
    );
    assert_eq!(
        succeeded(
            &fixture.discovered("write", &["CREATE (:Person {id:10})"]),
            "written",
        ),
        2
    );
    let certified = fixture.discovered(
        "query",
        &["--certify-to", "labels.cert", "CALL db.labels()"],
    );
    assert_eq!(succeeded(&certified, "rows"), 2);

    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let cx = PurposeContexts::narrow_runtime_root(&root).commit();
    runtime.block_on(async {
        let mut db = Database::open(&cx, fixture.db(), keys()).await.unwrap();
        let mut addition = SymbolCatalog::default();
        addition
            .bind("Later", CatalogSymbol::Label(LabelId(2)))
            .unwrap();
        assert_eq!(db.register_symbols(&cx, &addition).await.unwrap().0, 3);
    });

    let before = directory_bytes(&fixture.db());
    let current = fixture.discovered("query", &["CALL db.labels()"]);
    assert_eq!(succeeded(&current, "rows"), 3);
    assert_eq!(rows(&current).len(), 2);
    let historical = fixture.discovered(
        "query",
        &[
            "--param",
            "cut=uint:2",
            "MATCH (n:Person) FOR SYSTEM_TIME AS OF SEQ $cut CALL db.labels() YIELD label RETURN label",
        ],
    );
    assert_eq!(succeeded(&historical, "rows"), 2);
    assert_eq!(rows(&historical), rows(&certified));
    for statement in [
        "MATCH (n:Later) FOR SYSTEM_TIME AS OF SEQ 2 RETURN n",
        "MATCH (n:Person) FOR SYSTEM_TIME AS OF SEQ 0 RETURN n",
    ] {
        let refused_history = fixture.discovered("query", &[statement]);
        refused(&refused_history, 3, "query");
        assert!(rows(&refused_history).is_empty());
    }
    let replayed = fixture.discovered("replay", &["--certificate", "labels.cert"]);
    assert_eq!(succeeded(&replayed, "replayed"), 2);
    assert_eq!(rows(&replayed), rows(&certified));

    let diff = fixture.discovered(
        "diff",
        &[
            "--before",
            "2",
            "--after",
            "3",
            "MATCH (n:Person) RETURN n.id",
        ],
    );
    refused(&diff, 3, "query");
    assert!(terminal(&diff).contains("\"code\":\"unsupported\""));
    let transaction = fixture.discovered(
        "transaction",
        &[
            "--write",
            "CREATE (:Person {id:88})",
            "--query",
            "MATCH (n:Person) FOR SYSTEM_TIME AS OF SEQ 2 RETURN n.id",
        ],
    );
    refused(&transaction, 3, "query");
    assert!(terminal(&transaction).contains("\"code\":\"unsupported\""));
    assert!(rows(&transaction).is_empty());
    assert_eq!(directory_bytes(&fixture.db()), before);
}

#[test]
fn persist_bindings_flag_is_creation_only_and_legacy_creation_keeps_sequence_zero() {
    let fixture = Fixture::new("legacy-symbols");
    assert_eq!(succeeded(&fixture.robot("create", &[]), "created"), 0);
    refused(
        &fixture.discovered("query", &["MATCH (n:Person) RETURN n.id"]),
        3,
        "query",
    );
    assert_eq!(
        succeeded(
            &fixture.robot("write", &["CREATE (:Person {id:7})"]),
            "written",
        ),
        1
    );
    refused(
        &fixture.discovered("query", &["--persist-bindings", "RETURN 1"]),
        2,
        "usage",
    );
    let empty = Fixture::new("empty-persisted-symbols");
    assert_eq!(
        succeeded(
            &empty.discovered("create", &["--persist-bindings"]),
            "created"
        ),
        0
    );
    let duplicate = Fixture::new("duplicate-persist-option");
    refused(
        &duplicate.robot("create", &["--persist-bindings", "--persist-bindings"]),
        2,
        "usage",
    );
    assert!(!duplicate.db().exists());
}

#[cfg(target_os = "linux")]
#[test]
fn catalog_generation_change_refuses_a_prebound_import_before_effects_or_result() {
    use std::io::Write as _;
    use std::process::Stdio;
    use std::time::Duration;

    let fixture = Fixture::new("symbol-generation-race");
    assert_eq!(
        succeeded(&fixture.robot("create", &["--persist-bindings"]), "created"),
        1
    );
    let fifo = fixture.dir.join("rows.fifo");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_fgdb"))
        .current_dir(&fixture.dir)
        .args(["--robot", "import-csv", "--db"])
        .arg(fixture.db())
        .args([
            "--key-file",
            "keys",
            "--input",
            "rows.fifo",
            "CREATE (:Person {id:$id})",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Opening the writer completes only when the child's CSV reader opens.
    // That happens after catalog admission and statement preparation, before
    // the importer acquires any writer lease. No scheduling delay is guessed.
    let (send, receive) = std::sync::mpsc::channel();
    let opener = std::thread::spawn(move || {
        let opened = std::fs::OpenOptions::new().write(true).open(fifo);
        let _ = send.send(opened);
    });
    let mut input = match receive.recv_timeout(Duration::from_secs(20)) {
        Ok(result) => result.unwrap(),
        Err(error) => {
            child.kill().unwrap();
            let output = child.wait_with_output().unwrap();
            panic!(
                "import did not reach CSV admission: {error}; stdout {}; stderr {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
        }
    };
    opener.join().unwrap();
    assert_eq!(
        succeeded(
            &fixture.discovered("write", &["CREATE (:Person {id:9})"]),
            "written",
        ),
        2
    );
    let after_concurrent_write = directory_bytes(&fixture.db());
    input.write_all(b"id\n22\n").unwrap();
    drop(input);
    let output = child.wait_with_output().unwrap();
    refused(&output, 3, "query");
    assert!(terminal(&output).contains("\"code\":\"conflict\""));
    assert!(rows(&output).is_empty());
    assert_eq!(directory_bytes(&fixture.db()), after_concurrent_write);
    let answer = fixture.discovered("query", &["MATCH (n:Person) RETURN n.id AS id"]);
    assert_eq!(succeeded(&answer, "rows"), 2);
    assert_eq!(
        rows(&answer),
        [r#"{"v":1,"event":"row","cells":[{"type":"int","value":"9"}]}"#]
    );
}

#[test]
fn buffered_catalog_damage_survives_name_binding() {
    use std::fmt::Write as _;

    let fixture = Fixture::new("bounded-symbol-root-damage");
    assert_eq!(
        succeeded(&fixture.robot("create", &["--persist-bindings"]), "created"),
        1
    );
    assert_eq!(
        succeeded(
            &fixture.discovered("write", &["CREATE (:Person {id:7})"]),
            "written",
        ),
        2
    );
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let cx = PurposeContexts::narrow_runtime_root(&root).commit();
    let selected = runtime.block_on(async {
        Database::open(&cx, fixture.db(), keys())
            .await
            .unwrap()
            .partition_root()
            .unwrap()
    });

    let statement = "MATCH (n:Person) RETURN n,n.id AS id";
    let query = |text| fixture.discovered("query", &["--buffered", text]);
    let healthy = query(statement);
    assert_eq!(succeeded(&healthy, "rows"), 2);
    assert_eq!(rows(&healthy).len(), 1);
    let unknown = query("MATCH (n:Absent) RETURN n");
    refused(&unknown, 3, "query");
    assert!(terminal(&unknown).contains("\"code\":\"not_found\""));

    let mut root_name = String::new();
    for byte in selected.0.as_bytes() {
        write!(root_name, "{byte:02x}").unwrap();
    }
    let mut expected = directory_bytes(&fixture.db());
    let root_file = fixture
        .db()
        .join("strata-blocks")
        .join(format!("{root_name}.block"));
    let bytes = expected.get_mut(&root_file).unwrap();
    assert!(bytes.starts_with(b"FGSR"));
    *bytes.last_mut().unwrap() ^= 0x40;
    std::fs::write(&root_file, bytes).unwrap();

    let damaged = query(statement);
    refused(&damaged, 4, "open");
    assert!(terminal(&damaged).contains(&format!("not ObjectId({root_name})")));
    let declared = fixture.robot("query", &["--buffered", statement]);
    assert_eq!(damaged.stdout, declared.stdout);
    assert!(rows(&damaged).is_empty());
    let malformed = query("MATCH (");
    refused(&malformed, 3, "query");
    assert!(terminal(&malformed).contains("\"code\":\"syntax\""));
    assert_eq!(directory_bytes(&fixture.db()), expected);
}

#[test]
fn bounded_catalog_discovery_refuses_lagging_publication_without_resident_recovery() {
    use fgdb_delta_types::catalog::{CatalogSymbol, SymbolCatalog};

    let fixture = Fixture::new("bounded-symbol-recovery");
    assert_eq!(
        succeeded(
            &fixture.robot("create", &["--persist-bindings", "--relation", "KNOWS=7"]),
            "created",
        ),
        1
    );
    assert_eq!(
        succeeded(
            &fixture.discovered("write", &["CREATE (:Person {id:7})"]),
            "written",
        ),
        2
    );
    let query_with_one_byte =
        |text| fixture.discovered("query", &["--buffered", "--buffer-memory-bytes", "1", text]);
    let denied = query_with_one_byte("MATCH (n:Person) RETURN n,n.id");
    refused(&denied, 4, "open");
    assert!(terminal(&denied).contains("ResourceExhausted"));
    assert!(rows(&denied).is_empty());
    let malformed = query_with_one_byte("MATCH (");
    refused(&malformed, 3, "query");
    assert!(terminal(&malformed).contains("\"code\":\"syntax\""));
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let cx = PurposeContexts::narrow_runtime_root(&root).commit();
    runtime.block_on(async {
        let mut db = Database::open(&cx, fixture.db(), keys()).await.unwrap();
        let mut addition = SymbolCatalog::default();
        addition
            .bind("Later", CatalogSymbol::Label(LabelId(2)))
            .unwrap();
        let error = db
            .register_symbols_with_faults(
                &cx,
                &addition,
                None,
                Some(fgdb::DerivedPublicationStage::PublishRootSlot),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            fgdb::SymbolCatalogError::Write(source)
                if matches!(*source, fgdb::WriteError::CommittedNeedsRecovery { .. })
        ));
    });

    let before = directory_bytes(&fixture.db());
    let statement = ["--buffered", "MATCH (n:Person) RETURN n,n.id AS id"];
    let declared = fixture.robot("query", &statement);
    let discovered = fixture.discovered("query", &statement);
    refused(&discovered, 4, "open");
    assert!(terminal(&discovered).contains("published root is missing or behind the commit log"));
    assert_eq!(discovered.stdout, declared.stdout);
    assert_eq!(discovered.status.code(), declared.status.code());
    assert!(rows(&discovered).is_empty());
    assert_eq!(directory_bytes(&fixture.db()), before);

    let malformed = fixture.discovered("query", &["--buffered", "MATCH ("]);
    refused(&malformed, 3, "query");
    assert!(terminal(&malformed).contains("\"code\":\"syntax\""));
    assert_eq!(directory_bytes(&fixture.db()), before);

    let sealed = fixture.robot(
        "query",
        &[
            "--sealed",
            "--graph-relation",
            "KNOWS",
            "--relation",
            "KNOWS=7",
            "CALL fnx.weakly_connected_components() YIELD vertex,component",
        ],
    );
    refused(&sealed, 4, "open");
    assert!(rows(&sealed).is_empty());
    assert_eq!(directory_bytes(&fixture.db()), before);

    // Ordinary admission may recover the committed catalog. A subsequent
    // bounded invocation sees that current checkpoint without a fallback.
    let recovered = fixture.discovered("query", &["CALL db.labels()"]);
    assert_eq!(succeeded(&recovered, "rows"), 3);
    assert_eq!(rows(&recovered).len(), 2);
    let buffered = fixture.discovered("query", &statement);
    assert_eq!(succeeded(&buffered, "rows"), 3);
    assert_eq!(rows(&buffered).len(), 1);
    let absent = fixture.discovered("query", &["--buffered", "MATCH (n:Absent) RETURN n"]);
    refused(&absent, 3, "query");
    assert!(terminal(&absent).contains("\"code\":\"not_found\""));
}
