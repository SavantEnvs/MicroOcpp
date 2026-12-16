#!/usr/bin/env bash
#
# mayhem/build.sh — build MicroOcpp's fuzz harnesses and its Catch2 unit-test suite.
#
# Runs in the commit image as `mayhem` in /mayhem. Air-gapped and re-runnable: the only external
# dependencies, the ArduinoJson 6 single header and the Mbed TLS source (unit tests only), are baked
# into the image by mayhem/Dockerfile under /opt/toolchains/deps (SPEC §6.2 item 19). All outputs go to the gitignored build/ directory, plus
# the fuzz binaries and their -standalone reproducers in /mayhem.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
: "${ARDUINOJSON_INC:=/opt/toolchains/deps/arduinojson-6.21.3/include}"
: "${MBEDTLS_SRC:=/opt/toolchains/deps/mbedtls-2.28.10/src}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
[ -f "$ARDUINOJSON_INC/ArduinoJson.h" ] || { echo "missing $ARDUINOJSON_INC/ArduinoJson.h" >&2; exit 1; }

# The library sources: upstream's own MO_SRC list in CMakeLists.txt (so new upstream files follow).
mapfile -t MO_SRC < <(sed -n '/^set(MO_SRC$/,/^)/p' CMakeLists.txt | grep -E '^\s+src/.*\.cpp\s*$' | tr -d ' \t')
[ "${#MO_SRC[@]}" -gt 50 ] || { echo "could not read MO_SRC from CMakeLists.txt" >&2; exit 1; }

DEFS=(-DMO_PLATFORM=MO_PLATFORM_UNIX -DMO_CUSTOM_TIMER -DMO_CUSTOM_RNG -DMO_NUMCONNECTORS=3 -DMO_ENABLE_V201=1
      -DMO_ENABLE_CERT_MGMT=1 -DMO_ENABLE_CONNECTOR_LOCK=1 -DMO_DBG_LEVEL=MO_DL_NONE)
# shellcheck disable=SC2206
FUZZ_CXXFLAGS=(-std=c++11 -O1 $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link "${DEFS[@]}"
               -I"$SRC/src" -I"$ARDUINOJSON_INC")

# 1) The library, instrumented (ASan+UBSan+SanCov, DWARF 3), as a static archive.
OBJ=build/mayhem-fuzz/obj
mkdir -p "$OBJ"
rm -f build/mayhem-fuzz/libMicroOcpp.a
export OBJ
printf '%s\n' "${MO_SRC[@]}" | xargs -P "$MAYHEM_JOBS" -I{} bash -c '
  set -e; o="$OBJ/$(echo "{}" | tr / _).o"; '"$CXX"' "$@" -c "{}" -o "$o"' _ "${FUZZ_CXXFLAGS[@]}"
ar rcs build/mayhem-fuzz/libMicroOcpp.a "$OBJ"/*.o

# 2) The harnesses: libFuzzer binary + standalone reproducer per variant.
# shellcheck disable=SC2086
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o build/mayhem-fuzz/lsan_off.o
# shellcheck disable=SC2086
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o build/mayhem-fuzz/standalone_main.o
for variant in ocpp16:"" ocpp201:-DFUZZ_V201 store:-DFUZZ_STORE; do
  name="${variant%%:*}"; def="${variant#*:}"
  # shellcheck disable=SC2086
  $CXX "${FUZZ_CXXFLAGS[@]}" $def -c mayhem/harness/ocpp_fuzz.cpp -o "build/mayhem-fuzz/fuzz_$name.o"
  # shellcheck disable=SC2086
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "build/mayhem-fuzz/fuzz_$name.o" \
    build/mayhem-fuzz/libMicroOcpp.a build/mayhem-fuzz/lsan_off.o -o "/mayhem/fuzz_$name"
  # shellcheck disable=SC2086
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "build/mayhem-fuzz/fuzz_$name.o" build/mayhem-fuzz/standalone_main.o \
    build/mayhem-fuzz/libMicroOcpp.a build/mayhem-fuzz/lsan_off.o -o "/mayhem/fuzz_$name-standalone"
done

# 3) Upstream's unit tests (Catch2, mo_unit_tests), with the project's normal flags and no
#    sanitizers, configured like upstream CI: Mbed TLS v2.28.10 in lib/mbedtls (gitignored; here a
#    link to the source baked into the image) and MO_BUILD_UNIT_MBEDTLS=True, so tests/Certificates.cpp
#    is built too.
[ -f "$MBEDTLS_SRC/CMakeLists.txt" ] || { echo "missing $MBEDTLS_SRC/CMakeLists.txt" >&2; exit 1; }
mkdir -p lib
rm -rf lib/mbedtls
ln -s "$MBEDTLS_SRC" lib/mbedtls
# shellcheck disable=SC2086
cmake -S . -B build/tests -G Ninja -DCMAKE_BUILD_TYPE= -DMO_BUILD_UNIT_MBEDTLS=True \
  -DENABLE_PROGRAMS=OFF -DENABLE_TESTING=OFF \
  -DCMAKE_CXX_FLAGS="-I$ARDUINOJSON_INC $COVERAGE_FLAGS" -DCMAKE_EXE_LINKER_FLAGS="$COVERAGE_FLAGS"
cmake --build build/tests -j"$MAYHEM_JOBS" --target mo_unit_tests
