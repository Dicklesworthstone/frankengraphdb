//! Read-only revision comparisons through the public native diff engine.
//!
//! Complete endpoint execution precedes transport. Keep the engine's canonical
//! compressed changes and exact cells; never replay writes, expand weights or
//! compare text renderings. Delivery retains one encoded row at a time, not a
//! second result table. Source/result state remains governed in-memory state.

use super::{
    Failure, Options, QueryBudget, cell, emit, execution_failure, human_value, quoted, set_decimal,
};
use fgdb::{EmbeddedReadView, QueryValue};
use fgdb_delta_types::ZWeight;
use fgdb_gql::GqlQueryPolicy;
use fgdb_gql::result_diff::GraphResultDiff;
use fgdb_types::{CommitSeq, MarkerRef, PurposeContexts, QueryCx};
use std::io::Write;
use std::path::PathBuf;

const DEFAULT_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Default)]
pub(super) struct DiffOptions {
    before: Option<u64>,
    after: Option<u64>,
    before_revision: Option<MarkerRef>,
    after_revision: Option<MarkerRef>,
    after_database: Option<PathBuf>,
    budget: QueryBudget,
    output_bytes: Option<u64>,
}
impl DiffOptions {
    pub(super) fn set(&mut self, flag: &str, raw: &str) -> Result<(), Failure> {
        let target = match flag {
            "--before" => &mut self.before,
            "--after" => &mut self.after,
            "--before-revision" | "--after-revision" => {
                let slot = if flag == "--before-revision" {
                    &mut self.before_revision
                } else {
                    &mut self.after_revision
                };
                if slot.is_some() {
                    return Err(Failure::usage(format!("duplicate {flag}")));
                }
                *slot = Some(super::history::parse_marker(
                    raw,
                    "diff revisions require <positive seq>@<64 hexadecimal digits>",
                )?);
                return Ok(());
            }
            "--after-database" => {
                if raw.is_empty() || self.after_database.is_some() {
                    return Err(Failure::usage("--after-database requires one directory"));
                }
                self.after_database = Some(PathBuf::from(raw));
                return Ok(());
            }
            "--max-output-bytes" => &mut self.output_bytes,
            "--max-snapshot-records"
            | "--max-result-rows"
            | "--max-work-units"
            | "--max-scratch-entries" => return self.budget.set(flag, raw),
            _ => return Err(Failure::usage("unknown diff flag")),
        };
        set_decimal(target, flag, raw)
    }

    pub(super) fn validate(&self) -> Result<(), Failure> {
        if self.before_revision.is_some() || self.after_revision.is_some() {
            if self.revisions().is_none() || self.before.is_some() || self.after.is_some() {
                return Err(Failure::usage(
                    "supply both --before-revision and --after-revision without --before or --after",
                ));
            }
            return Ok(());
        }
        if self.after_database.is_some() {
            return Err(Failure::usage(
                "--after-database requires two branch revisions",
            ));
        }
        self.endpoints().map(|_| ())
    }

    pub(super) fn revisions(&self) -> Option<(MarkerRef, MarkerRef)> {
        self.before_revision.zip(self.after_revision)
    }

    fn endpoints(&self) -> Result<(CommitSeq, CommitSeq), Failure> {
        Ok((
            CommitSeq(
                self.before
                    .ok_or_else(|| Failure::usage("diff requires --before"))?,
            ),
            CommitSeq(
                self.after
                    .ok_or_else(|| Failure::usage("diff requires --after"))?,
            ),
        ))
    }

    pub(super) fn catalog_cuts(&self) -> Result<[CommitSeq; 2], Failure> {
        let (before, after) = self.endpoints()?;
        Ok([before, after])
    }

    fn policy(&self) -> GqlQueryPolicy {
        self.budget.policy()
    }
}

pub(super) fn run(
    view: &EmbeddedReadView,
    cx: &QueryCx,
    options: &Options,
    robot: bool,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let (before, after) = options.diff.endpoints()?;
    // This public API owns both revision fences, one frozen binding, full query
    // semantics and cumulative source/work/scratch admission. No write authority
    // or intermediate event stream is acquired by this command.
    let result = view
        .query_diff(
            cx,
            &options.text,
            &options.params,
            options,
            before,
            after,
            options.diff.policy(),
        )
        .map_err(execution_failure)?;
    render(
        &result,
        None,
        robot,
        options.diff.output_bytes.unwrap_or(DEFAULT_OUTPUT_BYTES),
        out,
        &mut || cx.checkpoint().map_err(Failure::query),
    )
}

pub(super) async fn run_revisions(
    contexts: &PurposeContexts,
    options: &Options,
    keys: fgdb::DatabaseKeys,
    markers: (MarkerRef, MarkerRef),
    robot: bool,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let commit = contexts.commit();
    let cx = contexts.query();
    let after_path = options
        .diff
        .after_database
        .as_deref()
        .unwrap_or(&options.db);
    let before =
        super::history::open_revision(&commit, &options.db, keys.clone(), markers.0).await?;
    let after = super::history::open_revision(&commit, after_path, keys, markers.1).await?;
    let diff = before
        .query_diff(
            &after,
            &cx,
            &options.text,
            &options.params,
            options.diff.policy(),
        )
        .map_err(execution_failure)?;
    render(
        &diff.result,
        Some((diff.before, diff.after)),
        robot,
        options.diff.output_bytes.unwrap_or(DEFAULT_OUTPUT_BYTES),
        out,
        &mut || cx.checkpoint().map_err(Failure::query),
    )
}

fn signed(weight: &ZWeight) -> Result<i128, Failure> {
    // GraphResultDiff subtracts two Vec-backed occurrence bags, so each weight
    // fits i128. Refuse a future incompatible carrier, never truncate/saturate.
    weight
        .to_i128()
        .filter(|value| *value != 0)
        .ok_or_else(|| Failure::query("diff has an invalid or unsupported occurrence weight"))
}

fn render(
    result: &GraphResultDiff,
    markers: Option<(MarkerRef, MarkerRef)>,
    robot: bool,
    max_output_bytes: u64,
    out: &mut impl Write,
    checkpoint: &mut impl FnMut() -> Result<(), Failure>,
) -> Result<(), Failure> {
    let (before, after) = (result.before().0, result.after().0);
    let (marker_fields, before_label, after_label) = match markers {
        Some((left, right)) => {
            let left_hash = super::hex(&left.marker_oid.0);
            let right_hash = super::hex(&right.marker_oid.0);
            (
                format!(r#","before_chain_hash":"{left_hash}","after_chain_hash":"{right_hash}""#),
                format!("{before}@{left_hash}"),
                format!("{after}@{right_hash}"),
            )
        }
        None => (String::new(), before.to_string(), after.to_string()),
    };
    let mut inserted = 0_u128;
    let mut retracted = 0_u128;
    // Validate all weight/width assumptions and totals before any diff header.
    // A zero net sum is not an empty change set. Report both signs separately.
    for (row, weight) in result.changes().iter() {
        checkpoint()?;
        if row.len() != result.columns().len() {
            return Err(Failure::query(
                "diff row width does not match its native columns",
            ));
        }
        let value = signed(weight)?;
        let total = if value > 0 {
            &mut inserted
        } else {
            &mut retracted
        };
        *total = total
            .checked_add(value.unsigned_abs())
            .ok_or_else(|| Failure::query("diff delivery occurrence total overflow"))?;
    }
    let mut sent = 0_u64;
    let mut bytes = 0_u64;
    let delivery = (|| {
        checkpoint()?;
        let mut names = Vec::new();
        for name in result.columns() {
            checkpoint()?;
            names.push(if robot {
                quoted(name)
            } else {
                name.chars().flat_map(char::escape_default).collect()
            });
        }
        let header = if robot {
            format!(
                r#"{{"v":1,"event":"diff_columns","before":"{before}","after":"{after}"{marker_fields},"semantics":"after_minus_before_bag","columns":[{}]}}"#,
                names.join(",")
            )
        } else {
            format!(
                "diff {before_label} -> {after_label} (net occurrence changes)\nweight\t{}",
                names.join("\t")
            )
        };
        checkpoint()?;
        frame(out, &header, &mut bytes, max_output_bytes)?;
        for (row, weight) in result.changes().iter() {
            checkpoint()?;
            let weight = signed(weight)?;
            let mut cells = Vec::new();
            for value in row.iter() {
                checkpoint()?;
                cells.push(if robot {
                    cell(value)?
                } else {
                    match value {
                        QueryValue::Value(value) => human_value(value)?,
                        QueryValue::Count(value) => value.to_string(),
                        QueryValue::Integer(value) => value.to_string(),
                        QueryValue::Average(value) => value.to_string(),
                    }
                });
            }
            let line = if robot {
                format!(
                    r#"{{"v":1,"event":"change","weight":"{weight}","cells":[{}]}}"#,
                    cells.join(",")
                )
            } else {
                format!("{weight:+}\t{}", cells.join("\t"))
            };
            let next = sent
                .checked_add(1)
                .ok_or_else(|| Failure::query("diff delivery count overflow"))?;
            checkpoint()?;
            frame(out, &line, &mut bytes, max_output_bytes)?;
            sent = next; // Count only a fully flushed change record.
        }
        checkpoint()?;
        let rows = result.row_stats();
        let stats = result.evaluator_stats();
        let summary = if robot {
            format!(
                r#"{{"v":1,"event":"result","kind":"diff","before":"{before}","after":"{after}"{marker_fields},"changed_rows":"{sent}","inserted":"{inserted}","retracted":"{retracted}","snapshot_records":"{}","work_units":"{}","scratch_entries":"{}"}}"#,
                rows.snapshot_records, stats.work_units, stats.scratch_entries
            )
        } else {
            format!(
                "{sent} changed tuple(s): +{inserted} / -{retracted} occurrence(s) (diff complete {before_label} -> {after_label})"
            )
        };
        frame(out, &summary, &mut bytes, max_output_bytes)
    })();
    delivery.map_err(|error: Failure| Failure {
        message: format!(
            "diff incomplete after {sent} fully flushed change(s); output may contain a partial final frame: {}",
            error.message,
        ),
        ..error
    })
}

// Count actual UTF-8 transport bytes, including every newline and the final
// summary. Invocation/error records are emitted by main, outside this budget.
// Reject a whole frame before writing any of it; transport errors can still
// leave a partial frame. Encoding scratch and source residency are NOT bounded
// by this delivery cap. A failed flush is terminal, not an invitation to retry.
fn frame(out: &mut impl Write, line: &str, used: &mut u64, limit: u64) -> Result<(), Failure> {
    let next = u64::try_from(line.len())
        .ok()
        .and_then(|len| len.checked_add(1))
        .and_then(|len| used.checked_add(len))
        .filter(|next| *next <= limit)
        .ok_or_else(|| Failure::query(format!("diff encoded output exceeds {limit} bytes")))?;
    emit(out, line)?;
    out.flush().map_err(Failure::io)?;
    *used = next;
    Ok(())
}

/// The tests drive [`run`] over a database's current generation, as the CLI
/// drives it over a read-only open; `read_session` is that same view.
#[cfg(test)]
mod over_database {
    use super::{Failure, Options};
    use fgdb_types::QueryCx;
    use std::io::Write;

    pub(super) fn run<V: asupersync::fs::Vfs + Clone>(
        db: &fgdb::Database<V>,
        cx: &QueryCx,
        options: &Options,
        robot: bool,
        out: &mut impl Write,
    ) -> Result<(), Failure> {
        let view = db.read_session().map_err(Failure::io)?;
        super::run(&view, cx, options, robot, out)
    }
}

#[cfg(test)]
mod tests;
