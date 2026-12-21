//! Black-box acceptance tests for graph catalog DDL and branch operations
//! through the actual `fgdb` CLI binary (issue #9).
//!
//! Every CLI call runs in a fresh OS process, exercising durable reopen across
//! process boundaries.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct CliFixture {
    db: String,
    key: String,
}

struct CliRun {
    code: i32,
    stdout: String,
    stderr: String,
}

impl CliFixture {
    fn new(name: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let root: PathBuf = std::env::temp_dir().join(format!(
            "fgdb-cli-catalog-{}-{}-{name}",
            std::process::id(),
            id
        ));
        std::fs::create_dir(&root).expect("create temp root");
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
        .expect("write keys");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 600 keys");
        }
        Self {
            db: root.join("db").to_str().expect("utf8 db").to_owned(),
            key: key.to_str().expect("utf8 key").to_owned(),
        }
    }

    fn robot(&self, command: &str, extra: &[&str]) -> CliRun {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fgdb"));
        cmd.arg("--robot")
            .arg(command)
            .arg("--db")
            .arg(&self.db)
            .arg("--key-file")
            .arg(&self.key);
        for arg in extra {
            cmd.arg(arg);
        }
        let output = cmd.output().expect("spawn fgdb cli");
        CliRun {
            code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8(output.stdout).expect("utf8 stdout"),
            stderr: String::from_utf8(output.stderr).expect("utf8 stderr"),
        }
    }
}

fn row_lines(run: &CliRun) -> Vec<&str> {
    run.stdout
        .lines()
        .filter(|line| line.contains(r#""event":"row""#))
        .collect()
}

fn error_line(run: &CliRun) -> &str {
    run.stdout
        .lines()
        .find(|line| line.contains(r#""event":"error""#))
        .expect("expected robot error line")
}

#[test]
fn cli_create_graph_insert_branch_mutate_query_reopen_and_merge() {
    let cli = CliFixture::new("lifecycle");
    let created = cli.robot("create", &[]);
    assert_eq!(created.code, 0, "create failed: {}", created.stdout);

    let syms = [
        "--label",
        "Person=1",
        "--property",
        "name=1",
        "--property",
        "born=2",
    ];

    // 1. Create graph `social` and insert initial data on `social@trunk`.
    let mut args = syms.to_vec();
    args.push(
        "CREATE GRAPH social; \
         AT BRANCH social@trunk CREATE (:Person {name: 'Ada', born: 1815}), (:Person {name: 'Charles', born: 1791})",
    );
    let seed = cli.robot("write", &args);
    assert_eq!(seed.code, 0, "seed failed: {} {}", seed.stdout, seed.stderr);

    // 2. Create isolated branch `what_if` from `social@trunk` and mutate ONLY `what_if`.
    let fork = cli.robot("write", &["CREATE BRANCH what_if FROM social@trunk"]);
    assert_eq!(fork.code, 0, "fork failed: {}", fork.stdout);

    let mut edit_args = syms.to_vec();
    edit_args.push(
        "MATCH (p:Person {name: 'Ada'}) AT BRANCH social@what_if SET p.born = 1816; \
         AT BRANCH social@what_if CREATE (:Person {name: 'Grace', born: 1906})",
    );
    let edit = cli.robot("write", &edit_args);
    assert_eq!(edit.code, 0, "edit failed: {}", edit.stdout);

    // 3. Fresh process queries BOTH views (durable reopen across OS processes!):
    //    `social@trunk` must remain completely unchanged (Ada 1815, Charles 1791).
    //    Notice NO `--label`/`--property` flags are needed on query because
    //    the durable branch symbol catalog was persisted atomically!
    let trunk_q = cli.robot(
        "query",
        &["MATCH (p:Person) AT BRANCH social@trunk RETURN p.name AS name, p.born AS born ORDER BY name"],
    );
    assert_eq!(trunk_q.code, 0, "trunk query failed: {}", trunk_q.stdout);
    let trunk_rows = row_lines(&trunk_q);
    assert_eq!(trunk_rows.len(), 2, "trunk rows: {trunk_rows:?}");
    assert!(
        trunk_rows[0].contains(r#""value":"Ada""#) && trunk_rows[0].contains(r#""value":"1815""#)
    );
    assert!(
        trunk_rows[1].contains(r#""value":"Charles""#)
            && trunk_rows[1].contains(r#""value":"1791""#)
    );

    let branch_q = cli.robot(
        "query",
        &["MATCH (p:Person) AT BRANCH social@what_if RETURN p.name AS name, p.born AS born ORDER BY name"],
    );
    assert_eq!(branch_q.code, 0, "branch query failed: {}", branch_q.stdout);
    let branch_rows = row_lines(&branch_q);
    assert_eq!(branch_rows.len(), 3, "branch rows: {branch_rows:?}");
    assert!(
        branch_rows[0].contains(r#""value":"Ada""#) && branch_rows[0].contains(r#""value":"1816""#)
    );
    assert!(
        branch_rows[2].contains(r#""value":"Grace""#)
            && branch_rows[2].contains(r#""value":"1906""#)
    );

    // 4. Merge `social@what_if` into `social@trunk` and verify reopened `trunk` reflects merge.
    let merge = cli.robot("write", &["MERGE BRANCH social@what_if INTO social@trunk"]);
    assert_eq!(merge.code, 0, "merge failed: {}", merge.stdout);

    let merged_q = cli.robot(
        "query",
        &["MATCH (p:Person) AT BRANCH social@trunk RETURN p.name AS name, p.born AS born ORDER BY name"],
    );
    assert_eq!(merged_q.code, 0, "merged query failed: {}", merged_q.stdout);
    let merged_rows = row_lines(&merged_q);
    assert_eq!(merged_rows.len(), 3, "merged rows: {merged_rows:?}");
    assert!(
        merged_rows[0].contains(r#""value":"Ada""#) && merged_rows[0].contains(r#""value":"1816""#)
    );
    assert!(
        merged_rows[2].contains(r#""value":"Grace""#)
            && merged_rows[2].contains(r#""value":"1906""#)
    );
}

#[test]
fn cli_enforces_permission_unsupported_host_conflicts_quoted_names_and_atomic_scripts() {
    let cli = CliFixture::new("security-conflicts");
    assert_eq!(cli.robot("create", &[]).code, 0);

    // 1. Read-only `query` refuses DDL with code "permission" at exact byte offset.
    let ro_ddl = cli.robot("query", &["  CREATE GRAPH forbidden"]);
    assert_eq!(ro_ddl.code, 3);
    let err = error_line(&ro_ddl);
    assert!(err.contains(r#""code":"permission""#), "{err}");
    assert!(err.contains(r#""offset":2"#), "{err}");

    // 2. Unsupported hosts (`query --buffered`, `transaction --write`) remain explicit
    //    with code "unsupported" and exact byte offset.
    let unsup_buf = cli.robot(
        "query",
        &[
            "--buffered",
            "MATCH (p:Person) AT BRANCH what_if RETURN p.name",
        ],
    );
    assert_eq!(unsup_buf.code, 3);
    let err = error_line(&unsup_buf);
    assert!(err.contains(r#""code":"unsupported""#), "{err}");
    assert!(err.contains(r#""offset":17"#), "{err}");

    let unsup_tx = cli.robot("transaction", &["--write", "CREATE GRAPH g"]);
    assert_eq!(unsup_tx.code, 3);
    let err = error_line(&unsup_tx);
    assert!(err.contains(r#""code":"unsupported""#), "{err}");
    assert!(err.contains(r#""offset":0"#), "{err}");

    // 3. Quoted names + keywords in comments and string literals work cleanly.
    let quoted = cli.robot(
        "write",
        &[
            "--label",
            "Person=1",
            "--property",
            "name=1",
            concat!(
                "/* CREATE GRAPH fake */ CREATE GRAPH `my ``graph```; // DROP BRANCH fake\n",
                "CREATE BRANCH \"b \"\"1\"\"\" FROM `my ``graph```@trunk; ",
                "AT BRANCH `my ``graph```@\"b \"\"1\"\"\" ",
                "CREATE (:Person {name: 'CREATE GRAPH literal; DROP BRANCH literal'})"
            ),
        ],
    );
    assert_eq!(quoted.code, 0, "quoted failed: {}", quoted.stdout);
    let quoted_q = cli.robot(
        "query",
        &["MATCH (p:Person) AT BRANCH `my ``graph```@\"b \"\"1\"\"\" RETURN p.name AS name"],
    );
    assert_eq!(quoted_q.code, 0, "quoted query failed: {}", quoted_q.stdout);
    let q_rows = row_lines(&quoted_q);
    assert_eq!(q_rows.len(), 1);
    assert!(q_rows[0].contains("CREATE GRAPH literal; DROP BRANCH literal"));

    // 4. Rejected multi-statement operation preserves exact offset and commits ZERO prefix.
    let bad_multi = "CREATE GRAPH atomic_only; DROP GRAPH missing_target";
    let expected_off = bad_multi.find("DROP GRAPH").expect("offset");
    let rejected = cli.robot("write", &[bad_multi]);
    assert_eq!(rejected.code, 3);
    let err = error_line(&rejected);
    assert!(err.contains(r#""code":"not_found""#), "{err}");
    assert!(
        err.contains(&format!(r#""offset":{expected_off}"#)),
        "{err}"
    );

    // Verify `atomic_only` was NOT committed as an unintended prefix!
    let check_missing = cli.robot("query", &["MATCH (n) AT BRANCH atomic_only@trunk RETURN n"]);
    assert_eq!(check_missing.code, 3);
    assert!(error_line(&check_missing).contains(r#""code":"not_found""#));

    // 5. Merge conflict returns typed `code: "conflict"` with zero partial visibility.
    let setup_conflict = cli.robot(
        "write",
        &[
            "--label",
            "Person=1",
            "--property",
            "name=1",
            "--property",
            "born=2",
            "CREATE GRAPH conflict_g; \
             AT BRANCH conflict_g@trunk CREATE (:Person {name: 'Ada', born: 1815}); \
             CREATE BRANCH c1 FROM conflict_g@trunk; \
             CREATE BRANCH c2 FROM conflict_g@trunk; \
             MATCH (p:Person {name: 'Ada'}) AT BRANCH conflict_g@c1 SET p.born = 1816; \
             MATCH (p:Person {name: 'Ada'}) AT BRANCH conflict_g@c2 SET p.born = 1899; \
             MERGE BRANCH conflict_g@c1 INTO conflict_g@trunk",
        ],
    );
    assert_eq!(
        setup_conflict.code, 0,
        "setup conflict failed: {}",
        setup_conflict.stdout
    );
    let conflict_merge = cli.robot(
        "write",
        &["MERGE BRANCH conflict_g@c2 INTO conflict_g@trunk"],
    );
    assert_eq!(conflict_merge.code, 3);
    assert!(error_line(&conflict_merge).contains(r#""code":"conflict""#));
    let verify_trunk = cli.robot(
        "query",
        &["MATCH (p:Person) AT BRANCH conflict_g@trunk RETURN p.born AS born"],
    );
    assert_eq!(verify_trunk.code, 0);
    assert!(row_lines(&verify_trunk)[0].contains(r#""value":"1816""#));
}
