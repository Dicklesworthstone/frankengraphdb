//! Compare the marker ancestry of two independently supplied journal checkpoints.

use super::{Failure, emit, hex, parse_marker};
use asupersync::Budget;
use asupersync::fs::UnixVfs;
use fgdb_chronicle::commit::CommitCoordinator;
use fgdb_chronicle::marker::CHAIN_ORIGIN;
use fgdb_crypto::Digest;
use fgdb_types::{MarkerRef, PurposeContexts};
use std::io::Write;
use std::num::NonZeroU64;
use std::path::Path;

pub(crate) fn run(args: &[String], robot: bool, out: &mut impl Write) -> Result<(), Failure> {
    let mut db = None;
    let mut other = None;
    let mut before = None;
    let mut after = None;
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        let value = args
            .next()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| Failure::usage(format!("{flag} requires a value")))?;
        match flag.as_str() {
            "--db" if db.is_none() => db = Some(Path::new(value)),
            "--after-database" if other.is_none() => other = Some(Path::new(value)),
            "--before-revision" if before.is_none() => {
                before = Some(parse_marker(value, "invalid --before-revision marker")?);
            }
            "--after-revision" if after.is_none() => {
                after = Some(parse_marker(value, "invalid --after-revision marker")?);
            }
            _ => return Err(Failure::usage(format!("unknown or repeated compare-history option {flag}"))),
        }
    }
    let left = db.ok_or_else(|| Failure::usage("compare-history requires --db"))?;
    let before = before.ok_or_else(|| Failure::usage("compare-history requires --before-revision"))?;
    let after = after.ok_or_else(|| Failure::usage("compare-history requires --after-revision"))?;
    let cut = |marker: MarkerRef| (
        NonZeroU64::new(marker.commit_seq.0).expect("parse_marker requires a positive sequence"),
        Digest(marker.marker_oid.0),
    );
    let runtime = fgdb::runtime_builder().build().map_err(Failure::io)?;
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let cx = PurposeContexts::narrow_runtime_root(&root).commit();
    let common = runtime
        .block_on(CommitCoordinator::common_history_through(
            &cx, &UnixVfs::new(), left, cut(before), other.unwrap_or(left), cut(after),
        ))
        .map_err(Failure::io)?;
    let outcome = match common {
        Some(base) if base == before && base == after => "identical",
        Some(base) if base == before => "before_is_ancestor",
        Some(base) if base == after => "after_is_ancestor",
        _ => "diverged",
    };
    let (base_seq, base_hash) = common.map_or((0, CHAIN_ORIGIN.0), |m| (m.commit_seq.0, m.marker_oid.0));
    let hash = hex(&base_hash);
    if robot {
        emit(out, &format!(
            r#"{{"v":1,"event":"result","kind":"history_comparison","outcome":"{outcome}","seq":{base_seq},"chain_hash":"{hash}","before":"{}","before_chain_hash":"{}","after":"{}","after_chain_hash":"{}"}}"#,
            before.commit_seq.0, hex(&before.marker_oid.0), after.commit_seq.0, hex(&after.marker_oid.0),
        ))
    } else if common.is_some() {
        writeln!(out, "{outcome} (common marker {base_seq}@{hash})").map_err(Failure::io)
    } else {
        writeln!(out, "{outcome} (no common marker)").map_err(Failure::io)
    }
}
