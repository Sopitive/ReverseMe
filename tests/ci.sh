#!/usr/bin/env bash
# tests/ci.sh [path/to/reverseme] -- the tests that need nothing but this repository and the usual tools (clang, lld,
# llvm, python3, mingw-w64), several at a time. This is what runs on every pull request. Each test gets a home folder of
# its own, so nothing touches your real store. Exit 1 when any fails; its output is printed.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$ROOT"
export BIN; BIN="$(realpath "${1:-$ROOT/build/reverseme}")"
export WORK; WORK="$(mktemp -d)"; trap 'rm -rf "$WORK" 2>/dev/null || { sleep 2; rm -rf "$WORK"; }' EXIT   # a test may still be closing files
TESTS="help_selfcheck help_paths ai arm arm_flow arm_indexed arm_indirect arm_integration arm_types macho
swift_abi swift_arm64 swift_branches swift_closure swift_discovery swift_foundation swift_inputs swift_witnesses
dc_widths xex rpc winapp hermes code crash driver etw sdk sdknames sdkver templates probe"
one() {
  local h="$WORK/$1" r; mkdir -p "$h/.cache"
  HOME="$h" XDG_CACHE_HOME="$h/.cache" REVERSEME_ANNOT_DIR="$h/annot" timeout 300 bash "tests/$1.sh" "$BIN" > "$h.log" 2>&1 < /dev/null; r=$?
  if [ $r = 0 ]; then echo "PASS  $1"; else echo "FAIL  $1 (exit $r)"; tail -60 "$h.log" | sed 's/^/      /'; touch "$WORK/failed"; fi
}
export -f one
printf '%s\n' $TESTS | xargs -P "${JOBS:-$(nproc)}" -I{} bash -c 'one {}'
[ ! -e "$WORK/failed" ]
