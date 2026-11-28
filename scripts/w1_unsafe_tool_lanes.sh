#!/usr/bin/env bash
# =============================================================================
# w1_unsafe_tool_lanes.sh — execute checked unsafe-boundary tool cells
# =============================================================================
# Owner: fgdb-4s28
#
# The complete site x tool posture lives in
# registries/unsafe_verification_lanes.toml.  This gate asks the authoritative
# Rust checker for the checked plan and executes every distinct returned
# workload, attributing its exit status to every cell that names it. It does not
# infer work from prose and does not treat a declared candidate as a pass.
# Adding a checked cell without teaching this runner its exact command produces
# UNRUN + FAIL rather than silently skipping it.
#
# Evidence directories are retained. Repository policy forbids automated
# deletion, and Miri transcripts are useful for replay.
# =============================================================================

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

# shellcheck source=lib/gate_verdict.sh
. "$ROOT/scripts/lib/gate_verdict.sh"
gate_init "w1_unsafe_tool_lanes"

EVIDENCE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fgdb-unsafe-tool-lanes.XXXXXX")"
PLAN="$EVIDENCE_DIR/checked-plan.tsv"
PLAN_ERR="$EVIDENCE_DIR/checked-plan.err"

if cargo run --quiet --locked -p registry-check --bin unsafe-ledger-check -- \
  --root . --checked-plan >"$PLAN" 2>"$PLAN_ERR"; then
  gate_pass "unsafe verification manifest and ledger form one checked plan"
else
  case "$(gate_env_failure_class "$PLAN_ERR")" in
    rch-refusal | cargo-offline)
      gate_diag "  checker diagnostics: $PLAN_ERR"
      gate_diag "  retained evidence: $EVIDENCE_DIR"
      gate_abort_unrun "unsafe-ledger-check did not execute ($(gate_env_failure_class "$PLAN_ERR")); retryable environment refusal, not a product verdict"
      ;;
    *)
      gate_fail "unsafe verification manifest could not produce a checked plan"
      gate_diag "  checker diagnostics: $PLAN_ERR"
      gate_diag "  retained evidence: $EVIDENCE_DIR"
      gate_verdict
      exit $?
      ;;
  esac
fi

PLAN_COUNT="$(grep -c . "$PLAN" || true)"
if [ "$PLAN_COUNT" -eq 0 ]; then
  gate_unrun "unsafe verification manifest produced zero checked workloads"
  gate_diag "  retained evidence: $EVIDENCE_DIR"
  gate_verdict
  exit $?
fi
gate_pass "checked plan contains $PLAN_COUNT workload(s)"

# miri_outcome_from_rc <exit-status>
#
# Cargo/Miri uses ordinary non-zero statuses for a completed negative verdict,
# including an assertion failure or a Miri UB finding. Those are FAIL. Process
# interruption and runner-invocation statuses say that no verdict completed;
# those are UNRUN. Keeping this translation in one function prevents the
# checked cells that share a workload from classifying the same exit
# differently.
miri_outcome_from_rc() {
  local rc="$1"
  case "$rc" in
    0)
      printf 'passed\n'
      ;;
    124 | 125 | 126 | 127)
      printf 'unrun\n'
      ;;
    *)
      if [ "$rc" -ge 129 ] && [ "$rc" -le 192 ]; then
        printf 'unrun\n'
      else
        printf 'failed\n'
      fi
      ;;
  esac
}

miri_unrun_detail() {
  local rc="$1"
  case "$rc" in
    124)
      printf 'timed out (exit 124)'
      ;;
    125)
      printf 'runner failed to determine an outcome (exit 125)'
      ;;
    126)
      printf 'runner command could not be invoked (exit 126)'
      ;;
    127)
      printf 'runner command was not found (exit 127)'
      ;;
    *)
      printf 'was interrupted by signal %d (exit %d)' "$((rc - 128))" "$rc"
      ;;
  esac
}

if [ "$(miri_outcome_from_rc 0)" = "passed" ] \
  && [ "$(miri_outcome_from_rc 101)" = "failed" ] \
  && [ "$(miri_outcome_from_rc 124)" = "unrun" ] \
  && [ "$(miri_outcome_from_rc 126)" = "unrun" ] \
  && [ "$(miri_outcome_from_rc 130)" = "unrun" ] \
  && [ "$(miri_outcome_from_rc 137)" = "unrun" ] \
  && [ "$(miri_outcome_from_rc 143)" = "unrun" ]; then
  gate_pass "Miri outcome classifier distinguishes completed failures from unrun workloads"
else
  gate_fail "Miri outcome classifier does not preserve pass/fail/unrun"
fi

EXECUTED=0
# A run on the stable backend cannot vouch for the nightly allocator. Cache
# exit codes by backend so cells sharing one workload still run it only once.
miri_status=(not-started not-started)
miri_rc=(0 0)
while IFS=$'\t' read -r tool site workload; do
  [ -n "$tool" ] || continue
  cmd=(cargo miri test --locked -p fgdb-unsafe-arena)
  case "$tool/$site" in
    miri/arena-region-blocks-mut | miri/arena-stable-slice | miri/arena-stable-slice-mut | \
    miri/arena-stable-push | miri/arena-stable-pop | miri/arena-stable-append | miri/arena-stable-truncate)
      backend=0
      log="$EVIDENCE_DIR/miri-arena-stable.log"
      ;;
    miri/arena-region-vec-allocator)
      backend=1
      cmd+=(--features nightly-arena)
      log="$EVIDENCE_DIR/miri-arena-nightly.log"
      ;;
    *)
      gate_unrun "$tool $site: checked workload has no fail-closed runner dispatch"
      gate_diag "  unrecognized workload: $workload"
      continue
      ;;
  esac
  cmd+=(--test edit_path_differential)
  if [ "${cmd[*]}" != "$workload" ]; then
    gate_unrun "$tool $site: unrecognized workload: $workload"
    continue
  fi
  if [ "${miri_status[backend]}" = "not-started" ]; then
    components="$(rustup component list --installed)"
    if ! grep -q '^miri-' <<<"$components" || ! grep -q '^rust-src$' <<<"$components"; then
      gate_unrun "$tool $site: pinned miri and rust-src components required"
      continue
    fi
    if "${cmd[@]}" >"$log" 2>&1; then
      miri_rc[backend]=0
    else
      miri_rc[backend]=$?
      case "$(gate_env_failure_class "$log")" in
        rch-refusal | cargo-offline)
          gate_diag "  Miri transcript: $log"
          gate_abort_unrun "$tool $site: Miri workload did not execute ($(gate_env_failure_class "$log")); retryable environment refusal, not a product verdict"
          ;;
      esac
    fi
    miri_status[backend]="$(miri_outcome_from_rc "${miri_rc[backend]}")"
  fi
  case "${miri_status[backend]}" in
    passed)
      EXECUTED=$((EXECUTED + 1))
      gate_pass "$tool $site: arena differential passed"
      ;;
    failed)
      EXECUTED=$((EXECUTED + 1))
      gate_fail "$tool $site: arena differential failed"
      gate_diag "  Miri transcript: $log"
      ;;
    unrun)
      gate_unrun "$tool $site: Miri workload $(miri_unrun_detail "${miri_rc[backend]}")"
      gate_diag "  Miri transcript: $log"
      ;;
    *)
      gate_unrun "$tool $site: Miri outcome classifier returned an unknown state"
      gate_diag "  Miri transcript: $log"
      ;;
  esac
done <"$PLAN"

if [ "$EXECUTED" -ne "$PLAN_COUNT" ]; then
  gate_diag "  executed $EXECUTED of $PLAN_COUNT checked workload(s)"
else
  gate_pass "executed every checked unsafe verification workload"
fi
gate_diag "  retained evidence: $EVIDENCE_DIR"
gate_verdict
