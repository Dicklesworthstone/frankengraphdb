#!/usr/bin/env bash
# Reproducible end-to-end qualification harness for a versioned, rebuildable
# system-graph projection over `fgdb`'s public Rust API
# (`Dicklesworthstone/frankengraphdb#8`).
#
# Non-destructive: creates a fresh run directory under ${AUDIT08_WORKDIR} (or
# ${TMPDIR:-/tmp}) and never deletes any files or directories.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

CONSUMER_MANIFEST="tests/fixtures/audit08-system-graph-consumer/Cargo.toml"
CONSUMER_SRC="tests/fixtures/audit08-system-graph-consumer/src/main.rs"
CONSUMER_LOCK="tests/fixtures/audit08-system-graph-consumer/Cargo.lock"

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$$"
WORKDIR="${AUDIT08_WORKDIR:-${TMPDIR:-/tmp}/fgdb-audit08-qual-${RUN_ID}}"
mkdir -p "${WORKDIR}"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

REVISION="no-git-metadata"
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  REVISION="$(git rev-parse HEAD)"
fi
RUSTC_VERSION="$(rustc --version)"
HOST_TARGET="$(rustc -vV | awk '/^host:/ {print $2}')"
CARGO_FEATURES="default"
CONSUMER_SRC_SHA256="$(sha256_file "${CONSUMER_SRC}")"
CONSUMER_MANIFEST_SHA256="$(sha256_file "${CONSUMER_MANIFEST}")"
CONSUMER_LOCK_SHA256="$(sha256_file "${CONSUMER_LOCK}")"

PASSED=0
FAILED=0
IGNORED=0
UNRUN=0

record_pass() {
  PASSED=$((PASSED + 1))
  printf '  [PASS] %s | expected=%s | observed=%s\n' "$1" "$2" "$3"
}

record_fail() {
  FAILED=$((FAILED + 1))
  printf '  [FAIL] %s | expected=%s | observed=%s\n' "$1" "$2" "$3" >&2
}

printf '========================================================================\n'
printf 'FrankenGraphDB #8 System-Graph Projection Qualification\n'
printf '========================================================================\n'
printf 'revision:                 %s\n' "${REVISION}"
printf 'rustc:                    %s\n' "${RUSTC_VERSION}"
printf 'target:                   %s\n' "${HOST_TARGET}"
printf 'features:                 %s\n' "${CARGO_FEATURES}"
printf 'workdir:                  %s\n' "${WORKDIR}"
printf 'consumer_src_sha256:      %s\n' "${CONSUMER_SRC_SHA256}"
printf 'consumer_manifest_sha256: %s\n' "${CONSUMER_MANIFEST_SHA256}"
printf 'consumer_lock_sha256:     %s\n' "${CONSUMER_LOCK_SHA256}"
printf '\n'

# 1. Chronicle dual-slot root recovery integration suite
echo "=== [1/5] Chronicle root recovery suite ==="
if cargo test --locked -p fgdb-chronicle --test root_recovery; then
  record_pass "fgdb-chronicle::root_recovery" "exit=0" "exit=0"
else
  record_fail "fgdb-chronicle::root_recovery" "exit=0" "nonzero"
fi

# 2. Storage-format compatibility, typed migration refusals, and backup/restore suite
echo "=== [2/5] Storage format compatibility & backup/restore qualification suite ==="
if cargo test --locked -p fgdb --test storage_format_and_backup_qualification; then
  record_pass "fgdb::storage_format_and_backup_qualification" "exit=0 (2 tests)" "exit=0"
else
  record_fail "fgdb::storage_format_and_backup_qualification" "exit=0 (2 tests)" "nonzero"
fi

# 3. Standalone locked downstream consumer (positive qualification)
echo "=== [3/5] Standalone locked downstream consumer (positive qualification) ==="
POS_LOG="${WORKDIR}/consumer_positive.log"
if cargo run --locked --manifest-path "${CONSUMER_MANIFEST}" -- --workdir "${WORKDIR}/consumer-pos" >"${POS_LOG}" 2>&1; then
  cat "${POS_LOG}"
  FIXTURE_SHA="$(awk -F'fixture_sha256=' '/fixture_sha256=/{split($2,a," "); print a[1]}' "${POS_LOG}" | head -n 1)"
  if grep -q "AUDIT08_CONSUMER_RESULT: PASS" "${POS_LOG}"; then
    record_pass "standalone_consumer::qualify" "exit=0 + AUDIT08_CONSUMER_RESULT: PASS" "exit=0 fixture_sha256=${FIXTURE_SHA:-unknown}"
  else
    record_fail "standalone_consumer::qualify" "AUDIT08_CONSUMER_RESULT: PASS" "missing marker"
  fi
else
  cat "${POS_LOG}" >&2
  record_fail "standalone_consumer::qualify" "exit=0" "nonzero"
fi

# 4. Standalone locked downstream consumer (--failing-control negative check)
echo "=== [4/5] Standalone consumer negative control (--failing-control) ==="
NEG_LOG="${WORKDIR}/consumer_failing_control.log"
set +e
cargo run --locked --manifest-path "${CONSUMER_MANIFEST}" -- --workdir "${WORKDIR}/consumer-neg" --failing-control >"${NEG_LOG}" 2>&1
NEG_RC=$?
set -e
cat "${NEG_LOG}"
if [ "${NEG_RC}" -ne 0 ] && grep -q "FIRST_DIVERGENCE:" "${NEG_LOG}"; then
  record_pass "standalone_consumer::failing_control" "nonzero exit + FIRST_DIVERGENCE:" "exit=${NEG_RC} + FIRST_DIVERGENCE: detected"
else
  record_fail "standalone_consumer::failing_control" "nonzero exit + FIRST_DIVERGENCE:" "exit=${NEG_RC}"
fi

# 5. Documented embedded examples under crates/fgdb/examples/
echo "=== [5/5] Documented embedded examples ==="
EXERCISED_EXAMPLES=(
  open_a_database
  open_a_memory_database
  gql_quickstart
  gql_time_travel
  atomic_relation_writes
  gql_certified_query
)
TOTAL_EXAMPLE_FILES="$(find crates/fgdb/examples -maxdepth 1 -name '*.rs' | wc -l | tr -d ' ')"
for example in "${EXERCISED_EXAMPLES[@]}"; do
  EX_LOG="${WORKDIR}/example_${example}.log"
  if cargo run --locked -p fgdb --example "${example}" >"${EX_LOG}" 2>&1; then
    record_pass "fgdb::example::${example}" "exit=0" "exit=0"
  else
    cat "${EX_LOG}" >&2
    record_fail "fgdb::example::${example}" "exit=0" "nonzero"
  fi
done
EXERCISED_COUNT="${#EXERCISED_EXAMPLES[@]}"
UNRUN=$((TOTAL_EXAMPLE_FILES - EXERCISED_COUNT))
if [ "${UNRUN}" -lt 0 ]; then
  UNRUN=0
fi

printf '\n========================================================================\n'
printf 'Qualification Summary\n'
printf '========================================================================\n'
printf 'PASSED:  %d\n' "${PASSED}"
printf 'FAILED:  %d\n' "${FAILED}"
printf 'IGNORED: %d\n' "${IGNORED}"
printf 'UNRUN:   %d (remaining crates/fgdb/examples/*.rs outside the 6 core documented examples)\n' "${UNRUN}"
printf 'REPLAY:  scripts/verify_audit08_system_graph_projection.sh\n'
printf 'LOGS:    %s\n' "${WORKDIR}"

if [ "${FAILED}" -ne 0 ]; then
  exit 1
fi
