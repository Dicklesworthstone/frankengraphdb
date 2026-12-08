#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn invoke(root: &Path, cmd: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fgdb"))
        .current_dir(root)
        .args(["--robot", cmd, "--db", "graph", "--key-file", "keys"])
        .args(args)
        .output()
        .unwrap()
}

fn success(root: &Path, cmd: &str, args: &[&str]) -> Vec<u8> {
    let result = invoke(root, cmd, args);
    assert!(
        result.status.success(),
        "{cmd} failed: {} {}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    result.stdout
}

fn fixture(name: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("fgdb-{name}-{}-{nonce}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let key_path = root.join("keys");
    fs::write(
        &key_path,
        format!(
            "{}\n{}\n{}\n",
            "01".repeat(32),
            "02".repeat(32),
            "03".repeat(32)
        ),
    )
    .unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    root
}

#[test]
fn scrub_imports_a_committed_backup_capsule_across_process_opens() {
    let root = fixture("capsule-restart");
    success(
        &root,
        "create",
        &[
            "--persist-bindings",
            "--label",
            "Person=1",
            "--property",
            "id=1",
        ],
    );
    let capsules = root.join("graph/capsules");
    let all_capsules = || -> std::collections::BTreeSet<_> {
        fs::read_dir(&capsules)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "capsule"))
            .collect()
    };
    let write_capsule = |statement| {
        let before = all_capsules();
        success(&root, "write", &[statement]);
        let after = all_capsules();
        let added: Vec<_> = after.difference(&before).collect();
        assert_eq!(added.len(), 1);
        added[0].clone()
    };
    let live = write_capsule("CREATE (:Person {id:1})");
    let second = write_capsule("CREATE (:Person {id:2})");
    let query = ["MATCH (n:Person) RETURN n.id ORDER BY n.id"];
    let expected_rows = success(&root, "query", &query);
    assert_eq!(
        String::from_utf8_lossy(&expected_rows)
            .matches(r#""event":"row""#)
            .count(),
        2
    );
    let oid = live.file_stem().unwrap().to_str().unwrap();
    let oid2 = second.file_stem().unwrap().to_str().unwrap();
    let history_path = root.join("graph/commits.log");
    let history = fs::read(&history_path).unwrap();
    let verified =
        String::from_utf8(success(&root, "verify-history", &["--through", "3"])).unwrap();
    let anchor = verified
        .split(r#""chain_hash":""#)
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let backed_up = success(
        &root,
        "backup-history",
        &[
            "--through",
            "3",
            "--expect-chain",
            anchor,
            "--output",
            "donor",
        ],
    );
    assert!(
        String::from_utf8(backed_up)
            .unwrap()
            .contains(r#""kind":"history_backup""#)
    );
    assert_eq!(fs::read(root.join("donor/commits.log")).unwrap(), history);
    // The backup is a complete database, including immutable catalog objects.
    // Make the original directory unavailable while a separate CLI process
    // resolves persisted names and queries only the independently reopened cut.
    fs::rename(root.join("graph"), root.join("source-unavailable")).unwrap();
    let reopened = Command::new(env!("CARGO_BIN_EXE_fgdb"))
        .current_dir(&root)
        .args([
            "--robot",
            "query",
            "--db",
            "donor",
            "--key-file",
            "keys",
            query[0],
        ])
        .output()
        .unwrap();
    fs::rename(root.join("source-unavailable"), root.join("graph")).unwrap();
    assert!(
        reopened.status.success(),
        "independent backup reopen failed: {} {}",
        String::from_utf8_lossy(&reopened.stdout),
        String::from_utf8_lossy(&reopened.stderr)
    );
    assert_eq!(reopened.stdout, expected_rows);
    let first_backup = format!("donor/capsules/{oid}.capsule");
    let second_backup = format!("donor/capsules/{oid2}.capsule");
    fs::rename(&live, root.join("lost-original.capsule")).unwrap();
    fs::write(&second, b"damaged").unwrap();
    assert!(!invoke(&root, "scrub", &[]).status.success());

    // The keys and capsule data are unnecessary for a marker inventory. An
    // independently retained commitment anchors the list before repair.
    let inventory = |cut, hash| {
        Command::new(env!("CARGO_BIN_EXE_fgdb"))
            .current_dir(&root)
            .args([
                "--robot",
                "list-capsules",
                "--db",
                "graph",
                "--through",
                cut,
                "--expect-chain",
                hash,
            ])
            .output()
            .unwrap()
    };
    let listed = inventory("3", anchor);
    assert!(
        listed.status.success(),
        "{}",
        String::from_utf8_lossy(&listed.stdout)
    );
    let output = String::from_utf8(listed.stdout).unwrap();
    assert_eq!(output.matches(r#""event":"capsule_ref""#).count(), 3);
    for (seq, id) in [(2, oid), (3, oid2)] {
        assert!(output.contains(&format!(
            r#""event":"capsule_ref","seq":{seq},"object":"{id}""#
        )));
    }
    assert!(output.contains(r#""kind":"capsule_inventory""#));
    let invalid_anchor = "00".repeat(32);
    for refused in [inventory("3", &invalid_anchor), inventory("4", anchor)] {
        assert!(!refused.status.success());
        assert!(
            !String::from_utf8_lossy(&refused.stdout).contains(r#""kind":"capsule_inventory""#)
        );
    }

    // The first source is valid but the second file contains the wrong object.
    // Neither missing nor corrupt local data may be replaced by this batch.
    let invalid = [
        "--restore-capsule",
        oid,
        &first_backup,
        "--restore-capsule",
        oid2,
        &first_backup,
    ];
    let rejected = invoke(&root, "scrub", &invalid);
    assert_eq!(rejected.status.code(), Some(4));
    assert!(!live.exists());
    assert_eq!(fs::read(&second).unwrap(), b"damaged");
    assert_eq!(fs::read(&history_path).unwrap(), history);

    let restore = [
        "--restore-capsule",
        oid,
        &first_backup,
        "--restore-capsule",
        oid2,
        &second_backup,
    ];
    for _ in 0..2 {
        let report = String::from_utf8(success(&root, "scrub", &restore)).unwrap();
        for id in [oid, oid2] {
            assert!(report.contains(&format!(
                r#""object":"{id}","kind":"capsule","state":"backup_verified""#
            )));
        }
        assert!(report.contains(r#""kind":"scrubbed""#));
        assert_eq!(success(&root, "query", &query), expected_rows);
        assert_eq!(fs::read(&history_path).unwrap(), history);
    }

    // Advance the local catalog beyond the donor. Only the older committed
    // schema dependencies and one capsule need bytes from that archive.
    success(&root, "schema", &["--label", "Later"]);
    let audit_args = ["--catalogs", "--through", "4"];
    let audit = success(&root, "verify-history", &audit_args);
    let expected = success(&root, "query", &query);
    let journal = fs::read(&history_path).unwrap();
    let mut catalogs = 0;
    let mut transitions = 0;
    let displaced = root.join("displaced-schema");
    fs::create_dir(&displaced).unwrap();
    for entry in fs::read_dir(root.join("donor/strata-blocks")).unwrap() {
        let entry = entry.unwrap();
        if entry.path().extension().is_none_or(|ext| ext != "block") {
            continue;
        }
        let bytes = fs::read(entry.path()).unwrap();
        if bytes.starts_with(b"FGSC") {
            catalogs += 1;
        } else if bytes.starts_with(b"FGST") {
            transitions += 1;
        } else {
            continue;
        }
        fs::rename(
            root.join("graph/strata-blocks").join(entry.file_name()),
            displaced.join(entry.file_name()),
        )
        .unwrap();
    }
    assert!(catalogs > 0 && transitions > 0);
    fs::rename(&live, root.join("withheld-again")).unwrap();
    assert!(
        !invoke(&root, "verify-history", &audit_args)
            .status
            .success()
    );

    fs::create_dir(root.join("empty-archive")).unwrap();
    std::os::unix::fs::symlink(root.join("graph"), root.join("target-alias")).unwrap();
    std::os::unix::fs::symlink(root.join("donor"), root.join("donor-alias")).unwrap();
    for rejected in [
        vec!["--archive-donor", "target-alias"],
        vec!["--archive-donor", "donor", "--archive-donor", "donor-alias"],
        vec!["--archive-donor", "donor", "--rebuild-derived"],
        vec![
            "--archive-donor",
            "donor",
            "--restore-capsule",
            oid,
            &first_backup,
        ],
    ] {
        assert_eq!(invoke(&root, "scrub", &rejected).status.code(), Some(2));
    }
    let many: Vec<_> = (0..9).map(|n| format!("donor-{n}")).collect();
    let too_many: Vec<_> = many
        .iter()
        .flat_map(|name| ["--archive-donor", name.as_str()])
        .collect();
    assert_eq!(invoke(&root, "scrub", &too_many).status.code(), Some(2));
    assert!(!live.exists());
    assert!(
        !invoke(&root, "scrub", &["--archive-donor", "empty-archive"])
            .status
            .success()
    );
    let donors = [
        "--archive-donor",
        "unmounted",
        "--archive-donor",
        "empty-archive",
        "--archive-donor",
        "donor",
    ];
    for _ in 0..2 {
        let result = success(&root, "scrub", &donors);
        assert!(String::from_utf8_lossy(&result).contains(r#""kind":"scrubbed""#));
        assert_eq!(success(&root, "verify-history", &audit_args), audit);
        assert_eq!(success(&root, "query", &query), expected);
        assert_eq!(fs::read(&history_path).unwrap(), journal);
    }
}

#[test]
fn restore_history_rebuilds_the_receipted_cut_without_a_source_graph_publication() {
    let root = fixture("restore-cut");
    success(
        &root,
        "create",
        &["--persist-bindings", "--label", "Doc", "--property", "n"],
    );
    success(&root, "write", &["CREATE (:Doc {n:1})"]);
    let query = ["MATCH (d:Doc) RETURN d.n ORDER BY d.n"];
    let expected = success(&root, "query", &query);
    let receipt = String::from_utf8(success(
        &root,
        "verify-history",
        &["--through", "2", "--catalogs"],
    ))
    .unwrap();
    let hash = receipt
        .split(r#""chain_hash":""#)
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    success(&root, "write", &["CREATE (:Doc {n:2})"]);
    let journal = fs::read(root.join("graph/commits.log")).unwrap();
    fs::rename(root.join("graph/manifest.root"), root.join("lost-root")).unwrap();

    let args = [
        "--through",
        "2",
        "--expect-chain",
        hash,
        "--output",
        "recovered",
    ];
    assert!(!invoke(&root, "backup-history", &args).status.success());
    let wrong = "00".repeat(32);
    assert!(
        !invoke(
            &root,
            "restore-history",
            &[
                "--through",
                "2",
                "--expect-chain",
                &wrong,
                "--output",
                "wrong"
            ]
        )
        .status
        .success()
    );
    assert!(!root.join("wrong/commits.log").exists());
    let restored = success(&root, "restore-history", &args);
    assert!(String::from_utf8_lossy(&restored).contains(r#""kind":"history_restore""#));
    assert!(!invoke(&root, "restore-history", &args).status.success());
    let reopened = Command::new(env!("CARGO_BIN_EXE_fgdb"))
        .current_dir(&root)
        .args([
            "--robot",
            "query",
            "--db",
            "recovered",
            "--key-file",
            "keys",
            query[0],
        ])
        .output()
        .unwrap();
    assert!(reopened.status.success(), "{reopened:?}");
    assert_eq!(reopened.stdout, expected);
    assert_eq!(fs::read(root.join("graph/commits.log")).unwrap(), journal);
    assert!(!root.join("graph/manifest.root").exists());

    // A trusted journal hash cannot substitute for the keyed schema objects.
    fs::rename(root.join("graph/strata-blocks"), root.join("lost-blocks")).unwrap();
    let missing_schema = [
        "--through",
        "2",
        "--expect-chain",
        hash,
        "--output",
        "missing-schema",
    ];
    assert!(
        !invoke(&root, "restore-history", &missing_schema)
            .status
            .success()
    );
    assert!(!root.join("missing-schema/commits.log").exists());
    assert!(!root.join("graph/strata-blocks").exists());

    // Only the primary journal survives. Its named objects can come from a
    // previous restore even if that archive no longer has its own journal.
    fs::rename(root.join("graph/capsules"), root.join("lost-capsules")).unwrap();
    fs::rename(root.join("recovered/commits.log"), root.join("archive-journal")).unwrap();
    let recovered = success(
        &root,
        "restore-history",
        &[
            "--through", "2", "--expect-chain", hash, "--output", "from-donor",
            "--archive-donor", "unavailable", "--archive-donor", "recovered",
        ],
    );
    assert!(String::from_utf8_lossy(&recovered).contains(r#""kind":"history_restore""#));
    let replay = Command::new(env!("CARGO_BIN_EXE_fgdb"))
        .current_dir(&root)
        .args(["--robot", "query", "--db", "from-donor", "--key-file", "keys", query[0]])
        .output()
        .unwrap();
    assert!(replay.status.success(), "{replay:?}");
    assert_eq!(replay.stdout, expected);
    assert_eq!(fs::read(root.join("graph/commits.log")).unwrap(), journal);
    assert!(!root.join("graph/capsules").exists());
    assert!(!root.join("recovered/commits.log").exists());
}

#[test]
fn restore_history_needs_only_markers_and_capsules_for_an_unnamed_graph() {
    let root = fixture("restore-no-strata");
    success(&root, "create", &[]);
    success(&root, "write", &["--label", "Node=1", "CREATE (:Node)"]);
    let receipt = String::from_utf8(success(&root, "verify-history", &["--through", "1"])).unwrap();
    let hash = receipt
        .split(r#""chain_hash":""#)
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let query = ["MATCH (v) RETURN v"];
    let expected = success(&root, "query", &query);
    fs::rename(root.join("graph/manifest.root"), root.join("lost-root")).unwrap();
    fs::rename(root.join("graph/strata-blocks"), root.join("lost-blocks")).unwrap();
    success(
        &root,
        "restore-history",
        &["--through", "1", "--expect-chain", hash, "--output", "new"],
    );
    let reopened = Command::new(env!("CARGO_BIN_EXE_fgdb"))
        .current_dir(&root)
        .args([
            "--robot",
            "query",
            "--db",
            "new",
            "--key-file",
            "keys",
            query[0],
        ])
        .output()
        .unwrap();
    assert!(reopened.status.success(), "{reopened:?}");
    assert_eq!(reopened.stdout, expected);
    assert!(!root.join("graph/strata-blocks").exists());
}

#[test]
fn changes_resume_after_a_missing_capsule_and_confirm_the_exact_endpoint() {
    let root = fixture("changes-export");
    success(&root, "create", &[]);
    let checkpoint = |seq: &str| {
        let receipt = String::from_utf8(success(&root, "verify-history", &["--through", seq])).unwrap();
        let hash = receipt.split(r#""chain_hash":""#).nth(1).unwrap().split('"').next().unwrap();
        format!("{seq}@{hash}")
    };
    let write = || success(&root, "write", &["--label", "Node=1", "CREATE (:Node)"]);
    write();
    let one = checkpoint("1");
    let old = fs::read_dir(root.join("graph/capsules")).unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "capsule")).unwrap();
    write();
    let two = checkpoint("2");
    write();
    let three = checkpoint("3");
    let export = |start: &str, end: &str| invoke(&root, "export-changes", &[
        "--after-revision", start, "--through-revision", end,
    ]);
    let full = export("origin", &three);
    assert!(full.status.success(), "{full:?}");
    let full = String::from_utf8(full.stdout).unwrap();
    let batches: Vec<_> = full.lines().filter(|line| line.contains(r#""event":"change_batch""#)).collect();
    assert_eq!(batches.len(), 3);
    for (line, (start, end)) in batches.iter().zip([("origin", &one), (&one, &two), (&two, &three)]) {
        assert!(line.contains(&format!(r#""previous":"{start}","revision":"{end}""#)));
        let payload = line.split(r#""template_hex":""#).nth(1).unwrap().strip_suffix(r#""}"#).unwrap();
        assert!(!payload.is_empty() && payload.len() % 2 == 0);
        assert!(payload.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }
    let to_file = |start: &str, end: &str, path: &str| invoke(&root, "export-changes", &[
        "--after-revision", start, "--through-revision", end, "--output", path,
    ]);
    let output = to_file("origin", &three, "feed.jsonl");
    assert!(output.status.success(), "{output:?}");
    let receipt = full.lines().last().unwrap();
    assert!(String::from_utf8_lossy(&output.stdout).lines().any(|line| line == receipt));
    assert!(!String::from_utf8_lossy(&output.stdout).contains(r#""event":"change_batch""#));
    let exported = fs::read_to_string(root.join("feed.jsonl")).unwrap();
    let expected: Vec<_> = batches.iter().copied().chain(std::iter::once(receipt)).collect();
    assert_eq!(exported.lines().collect::<Vec<_>>(), expected);
    assert!(!to_file(&one, &two, "feed.jsonl").status.success());
    assert_eq!(fs::read_to_string(root.join("feed.jsonl")).unwrap(), exported);
    let stale_end = format!("3@{}", "00".repeat(32));
    assert!(!to_file("origin", &stale_end, "incomplete.jsonl").status.success());
    assert!(!root.join("incomplete.jsonl").exists());
    fs::rename(old, root.join("missing.capsule")).unwrap();
    fs::rename(root.join("graph/manifest.root"), root.join("missing.root")).unwrap();
    let resumed = export(&one, &two);
    assert!(resumed.status.success(), "{resumed:?}");
    let resumed = String::from_utf8(resumed.stdout).unwrap();
    assert_eq!(resumed.lines().filter(|line| line.contains(r#""event":"change_batch""#)).collect::<Vec<_>>(), [batches[1]]);
    assert!(resumed.contains(&format!(r#""kind":"changes_exported","seq":2,"chain_hash":"{}","count":1"#, &two[2..])));
    let empty = export(&two, &two);
    assert!(empty.status.success(), "{empty:?}");
    assert!(String::from_utf8_lossy(&empty.stdout).contains(r#""count":0"#));
    let stale = format!("2@{}", "00".repeat(32));
    for refused in [export("origin", &two), export(&one, &stale), export(&stale, &three), export(&three, &two)] {
        assert!(!refused.status.success());
        assert!(!String::from_utf8_lossy(&refused.stdout).contains(r#""kind":"changes_exported""#));
    }
}
