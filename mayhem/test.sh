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

# Runs the plain (non-sanitized) programs mayhem/build.sh put in mayhem/build/test/ and checks
# their OUTPUT against golden files committed in mayhem/testdata/.
T="$SRC/mayhem/build/test"
D="$SRC/mayhem/testdata"
for p in mdb_load mdb_dump mdb_stat mdb_copy mdb_drop mtest mtest2 mtest3 mtest4 mtest5 mtest_enc; do
  [ -x "$T/$p" ] || { echo "missing $T/$p — run mayhem/build.sh first" >&2; emit_ctrf lmdb-golden 0 1; exit 1; }
done
W="$(mktemp -d "${TMPDIR:-/tmp}/lmdbtest-XXXXXX")"
trap 'rm -rf "$W"' EXIT
pass=0 fail=0
ok()  { echo "PASS: $1"; pass=$((pass+1)); }
bad() { echo "FAIL: $1"; fail=$((fail+1)); }
F='^mapaddr=\|^mapsize=\|^maxreaders='
dumpall() { { "$T/mdb_dump" -n "$1" && "$T/mdb_dump" -n -s dups "$1"; } | grep -v "$F"; }

# 1) text dump -> mdb_load -> mdb_dump round-trips byte-for-byte (overflow values, DUPSORT sub-DB)
if "$T/mdb_load" -n -f "$D/sample-dump.txt" "$W/env.mdb" 2>/dev/null && dumpall "$W/env.mdb" > "$W/d.txt" \
   && cmp -s "$W/d.txt" "$D/expected-dump.txt"; then ok "load/dump round-trip"; else bad "load/dump round-trip"; fi
# 2) mdb_stat page/entry counts of the loaded env
if "$T/mdb_stat" -n -a "$W/env.mdb" > "$W/s.txt" 2>&1 && cmp -s "$W/s.txt" "$D/expected-stat.txt"; then
  ok "mdb_stat counts"; else bad "mdb_stat counts"; fi
# 3) plain copy keeps every record
if "$T/mdb_copy" -n "$W/env.mdb" "$W/copy.mdb" && dumpall "$W/copy.mdb" | cmp -s - "$D/expected-dump.txt"; then
  ok "mdb_copy"; else bad "mdb_copy"; fi
# 4) compacting copy keeps every record (lines 6-7 are the main-DB record of sub-DB `dups`,
#    whose root page number compaction legitimately renumbers)
if "$T/mdb_copy" -n -c "$W/env.mdb" "$W/compact.mdb" \
   && dumpall "$W/compact.mdb" | sed '6,7d' | cmp -s - <(sed '6,7d' "$D/expected-dump.txt"); then
  ok "mdb_copy -c"; else bad "mdb_copy -c"; fi
# 5) mdb_drop empties the sub-DB: it reports 0 entries afterwards
if "$T/mdb_drop" -n -s dups "$W/copy.mdb" && "$T/mdb_stat" -n -s dups "$W/copy.mdb" | grep -q '^  Entries: 0$'; then
  ok "mdb_drop"; else bad "mdb_drop"; fi
# 6) upstream's API self-tests (abort on any unexpected API result); each must leave a non-empty DB
for p in mtest mtest2 mtest3 mtest4 mtest5 mtest_enc; do
  rm -rf "$W/run" && mkdir -p "$W/run/testdb"
  if ! (cd "$W/run" && "$T/$p" > out.txt 2>&1); then bad "$p"; continue; fi
  if [ "$p" = mtest_enc ]; then  # encrypted env: mdb_stat cannot read it, check its own report
    grep -q '^Adding [0-9]* values' "$W/run/out.txt" && ok "$p" || bad "$p"
  else
    "$T/mdb_stat" -a "$W/run/testdb" 2>/dev/null | grep -q '^  Entries: [1-9]' && ok "$p" || bad "$p"
  fi
done

emit_ctrf "lmdb-golden" "$pass" "$fail" 0
