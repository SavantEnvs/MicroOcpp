#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# RUN upstream's Catch2 suite (mo_unit_tests, built by mayhem/build.sh). Its tests drive the library
# end to end through the loopback connection and assert on the exchanged OCPP messages and on the
# resulting state. The suite writes its flash store to ./mo_store/ (MO_FILENAME_PREFIX), so it runs
# in a scratch directory.
RUNNER="$SRC/build/tests/mo_unit_tests"
if [ ! -x "$RUNNER" ]; then
  echo "test runner $RUNNER missing — mayhem/build.sh did not build it" >&2
  emit_ctrf "catch2" 0 1 0
  exit 1
fi
work="$(mktemp -d "${TMPDIR:-/tmp}/mo-tests.XXXXXX")"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/mo_store"
out="$work/out.txt"
( cd "$work" && "$RUNNER" ) > "$out" 2>&1
rc=$?
tail -n 5 "$out"
# Catch2 v2 summary: "All tests passed (A assertions in N test cases)" or
#                    "test cases: N | P passed | F failed"
passed=0; failed=0
if line=$(grep -E '^All tests passed \([0-9]+ assertions? in [0-9]+ test cases?\)' "$out" | tail -1); then
  passed=$(echo "$line" | sed -E 's/.* in ([0-9]+) test case.*/\1/')
elif line=$(grep -E '^test cases: *[0-9]+' "$out" | tail -1); then
  passed=$(echo "$line" | sed -nE 's/.*\| *([0-9]+) passed.*/\1/p'); passed=${passed:-0}
  failed=$(echo "$line" | sed -nE 's/.*\| *([0-9]+) failed.*/\1/p'); failed=${failed:-0}
fi
# no summary, a non-zero exit, or an empty run all mean the suite did not pass
if [ "$passed" -eq 0 ] || { [ "$rc" -ne 0 ] && [ "$failed" -eq 0 ]; }; then
  failed=$(( failed + 1 ))
fi
emit_ctrf "catch2" "$passed" "$failed" 0
