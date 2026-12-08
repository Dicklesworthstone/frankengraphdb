//! Export complete authenticated change templates between two journal checkpoints.

use super::{Failure, hex, parse_marker, read_keys};
use asupersync::Budget;
use asupersync::fs::UnixVfs;
use fgdb_types::{MarkerRef, PurposeContexts};
use std::io::{self, Write};
use std::path::Path;

fn revision(marker: MarkerRef) -> String {
    format!("{}@{}", marker.commit_seq.0, hex(&marker.marker_oid.0))
}

fn write_batch(
    out: &mut impl Write,
    robot: bool,
    previous: &str,
    current: &str,
    format: u16,
    bytes: &[u8],
) -> io::Result<()> {
    if robot {
        write!(out, r#"{{"v":1,"event":"change_batch","previous":"{previous}","revision":"{current}","format":{format},"template_hex":""#)?;
    } else {
        write!(out, "{previous} -> {current} (format {format}): ")?;
    }
    for chunk in bytes.chunks(4096) {
        out.write_all(hex(chunk).as_bytes())?;
    }
    out.write_all(if robot { b"\"}\n" } else { b"\n" })?;
    out.flush()
}

pub(crate) fn run(args: &[String], robot: bool, out: &mut impl Write) -> Result<(), Failure> {
    let mut db = None;
    let mut key_file = None;
    let mut passphrase = None;
    let mut output = None;
    let mut after = None;
    let mut through = None;
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        let value = args.next().filter(|v| !v.is_empty())
            .ok_or_else(|| Failure::usage(format!("{flag} requires a value")))?;
        match flag.as_str() {
            "--db" if db.is_none() => db = Some(Path::new(value)),
            "--output" if output.is_none() => output = Some(Path::new(value)),
            "--key-file" if key_file.is_none() => key_file = Some(Path::new(value)),
            "--kek-passphrase-file" if passphrase.is_none() => passphrase = Some(Path::new(value)),
            "--after-revision" if after.is_none() => {
                after = Some(if value == "origin" { None } else {
                    Some(parse_marker(value, "--after-revision requires origin or <seq>@<hash>")?)
                });
            }
            "--through-revision" if through.is_none() => {
                through = Some(parse_marker(value, "--through-revision requires <seq>@<hash>")?);
            }
            _ => return Err(Failure::usage(format!("unknown or repeated export-changes option {flag}"))),
        }
    }
    let db = db.ok_or_else(|| Failure::usage("export-changes requires --db"))?;
    let key_file = key_file.ok_or_else(|| Failure::usage("export-changes requires --key-file"))?;
    let after = after.ok_or_else(|| Failure::usage("export-changes requires --after-revision"))?;
    let through = through.ok_or_else(|| Failure::usage("export-changes requires --through-revision"))?;
    if after.is_some_and(|m| m.commit_seq > through.commit_seq) {
        return Err(Failure::usage("--after-revision exceeds --through-revision"));
    }
    let runtime = fgdb::runtime_builder().build().map_err(Failure::io)?;
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    let mut destination = output.map(crate::export_file::Destination::new).transpose().map_err(Failure::io)?;
    let mut previous = after.map_or_else(|| "origin".to_owned(), revision);
    let mut count = 0u64;
    let digest = runtime.block_on(async {
        let keys = read_keys(&contexts.query(), key_file, passphrase, false).await?;
        fgdb::Database::visit_committed_changes::<Box<dyn std::error::Error>>(
            &contexts.commit(), &UnixVfs::new(), db, &keys, (after, through),
            |marker, template, bytes| {
                let current = revision(marker);
                if let Some(file) = &mut destination {
                    write_batch(file.writer(), true, &previous, &current, template.format(), bytes)?;
                } else {
                    write_batch(out, robot, &previous, &current, template.format(), bytes)?;
                }
                previous = current;
                count += 1;
                Ok(())
            },
        ).await.map_err(Failure::io)
    })?;
    let hash = hex(&digest.0);
    let seq = through.commit_seq.0;
    let receipt = format!(r#"{{"v":1,"event":"result","kind":"changes_exported","seq":{seq},"chain_hash":"{hash}","count":{count}}}"#);
    if let (Some(mut file), Some(path)) = (destination, output) {
        writeln!(file.writer(), "{receipt}").map_err(Failure::io)?;
        file.publish(path).map_err(Failure::io)?;
    }
    if robot {
        writeln!(out, "{receipt}")
    } else {
        writeln!(out, "Exported {count} committed change batches through {seq}@{hash}")
    }.and_then(|()| out.flush()).map_err(Failure::io)
}
