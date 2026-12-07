#!/usr/bin/env bash
#
# mayhem/build.sh — build LMDB's fuzz harnesses and its functional test programs.
#
# LMDB is libraries/liblmdb/{mdb.c,midl.c} plus the CLI tools.  Nothing is built
# inside the upstream tree: every object goes to mayhem/build/ (gitignored by
# mayhem/.gitignore), so a re-run is idempotent and `git clean -ffdX` resets it.
#   mayhem/build/fuzz/   sanitized + SanCov-instrumented harnesses (libFuzzer and
#                        -standalone reproducers), and the AFL mdb_load target
#   mayhem/build/test/   plain -O2 build of mtest*, mdb_* tools for mayhem/test.sh
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

L="$SRC/libraries/liblmdb"
H="$SRC/mayhem/harnesses"
B="$SRC/mayhem/build"
F="$B/fuzz"
T="$B/test"
mkdir -p "$F" "$T"

# ---- 1) sanitized, SanCov-instrumented library + harnesses -----------------
# -fsanitize=fuzzer-no-link instruments the LIBRARY (not just the harness TU), unconditionally.
# UBSan relaxation: ONLY the `alignment` check. LMDB stores DUPSORT sub-pages inside leaf nodes at
# 2-byte-aligned offsets and reads them through MDB_page* by design (mdb_xcursor_init1 etc.), so a
# valid DUPSORT database trips -fsanitize=alignment on every access. ASan and the rest of UBSan
# stay on and halting. (Only added when sanitizers are on, so an empty SANITIZER_FLAGS stays empty.)
UBSAN_RELAX=""
case "$SANITIZER_FLAGS" in *undefined*|*alignment*) UBSAN_RELAX="-fno-sanitize=alignment" ;; esac
FFLAGS="-pthread $SANITIZER_FLAGS $UBSAN_RELAX $DEBUG_FLAGS -O1 -fsanitize=fuzzer-no-link -I$L"
$CC $FFLAGS -c "$L/mdb.c"  -o "$F/mdb.o"
$CC $FFLAGS -c "$L/midl.c" -o "$F/midl.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.c" -o "$F/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$F/standalone_main.o"
LIBOBJS="$F/mdb.o $F/midl.o $F/lsan_off.o"

build_fuzzer() { # <name> <source> [extra cflags]
  local name="$1" src="$2"; shift 2
  $CC $FFLAGS "$@" -c "$src" -o "$F/$name.o"
  $CC $FFLAGS $LIB_FUZZING_ENGINE "$F/$name.o" $LIBOBJS -o "$F/$name"
  $CC $FFLAGS "$F/$name.o" "$F/standalone_main.o" $LIBOBJS -o "$F/$name-standalone"
}
build_fuzzer fuzz_env_read  "$H/fuzz_env_read.c"
build_fuzzer fuzz_env_write "$H/fuzz_env_write.c"
build_fuzzer fuzz_env_copy  "$H/fuzz_env_copy.c"
build_fuzzer fuzz_incr_load "$H/fuzz_incr_load.c"
build_fuzzer fuzz_ops       "$H/fuzz_ops.c"
build_fuzzer fuzz_ops_enc   "$H/fuzz_ops.c" -DFZ_ENC

# mdb_load: upstream's tool, unchanged, built with afl-clang-fast (it exit()s on bad input,
# so it is a one-process-per-input AFL target; an AFL binary is its own reproducer).
AFLFLAGS="-pthread $SANITIZER_FLAGS $UBSAN_RELAX $DEBUG_FLAGS -O1 -I$L"
A="$F/afl"; mkdir -p "$A"
afl-clang-fast $AFLFLAGS -c "$L/mdb.c"  -o "$A/mdb.o"
afl-clang-fast $AFLFLAGS -c "$L/midl.c" -o "$A/midl.o"
afl-clang-fast $AFLFLAGS -c "$L/module.c" -o "$A/module.o"
afl-clang-fast $AFLFLAGS -Dmain=mdb_load_main -c "$L/mdb_load.c" -o "$A/mdb_load.o"
afl-clang-fast $AFLFLAGS -c "$H/mdb_load_afl.c" -o "$A/mdb_load_afl.o"
afl-clang-fast $AFLFLAGS "$A/mdb_load_afl.o" "$A/mdb_load.o" "$A/mdb.o" "$A/midl.o" "$A/module.o" "$F/lsan_off.o" \
  -o "$F/mdb_load_afl" -ldl

# ---- 2) test programs with the project's normal flags ----------------------
TFLAGS="-pthread -O2 -g -W -Wall -Wno-unused-parameter $COVERAGE_FLAGS -I$L"
$CC $TFLAGS -c "$L/mdb.c"  -o "$T/mdb.o"
$CC $TFLAGS -c "$L/midl.c" -o "$T/midl.o"
$CC $TFLAGS -c "$L/module.c" -o "$T/module.o"
$CC $TFLAGS -c "$SRC/mayhem/test_clock.c" -o "$T/test_clock.o"
for p in mdb_stat mdb_dump mdb_load mdb_copy mdb_drop; do
  $CC $TFLAGS "$L/$p.c" "$T/mdb.o" "$T/midl.o" "$T/module.o" -o "$T/$p" -ldl
done
# upstream's self-tests seed rand() from time(NULL); pin the clock (mayhem/test_clock.c) so the
# random workload, and therefore mayhem/test.sh, is deterministic.
for p in mtest mtest2 mtest3 mtest4 mtest5; do
  $CC $TFLAGS -Dtime=lmdb_test_time "$L/$p.c" "$T/test_clock.o" "$T/mdb.o" "$T/midl.o" "$T/module.o" -o "$T/$p" -ldl
done
$CC $TFLAGS -Dtime=lmdb_test_time "$L/mtest_enc.c" "$L/chacha8.c" "$T/test_clock.o" "$T/mdb.o" "$T/midl.o" -o "$T/mtest_enc"
echo "build.sh: done"
