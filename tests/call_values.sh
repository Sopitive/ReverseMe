#!/usr/bin/env bash
# tests/call_values.sh [path/to/reverseme] [workdir]
# Values that cross a call, in functions of haloreach.dll whose machine code was read by hand:
#   1. a float loaded for a virtual call is its argument, not the integer register left over from an earlier call
#      (0x87CEA0), also when it is merged from two paths (0x5BBA70, 0x5E6030)
#   2. it is passed as a float, never through a `double` that C would convert (0x622450, 0x8C4A90, 0x10DA70)
#   3. flags returned in eax are the result, not the scratch left in xmm0 (0x903270 and its caller 0x8F0740)
#   4. ... but a float the callers read stays a float (0x2E408, 0x488E3C, 0x88ED90)
#   5. a stack array walked downwards includes the elements below the first address (0x2AEE44)
# Needs haloreach.dll (REVERSEME_HALOREACH, default: the Steam MCC install).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="${1:-$ROOT/build/reverseme}"
W="${2:-$(mktemp -d "${TMPDIR:-/tmp}/rmcallvalues.XXXXXX")}"
DLL="${REVERSEME_HALOREACH:-/path/to/SteamLibrary/steamapps/common/Halo The Master Chief Collection/haloreach/haloreach.dll}"
[ -f "$DLL" ] || { echo "SKIP  haloreach.dll not found (set REVERSEME_HALOREACH)"; exit 0; }
mkdir -p "$W/.reverseme/annotations"
printf 'haloreach.dll\t%s\n' "$DLL" > "$W/.reverseme/dllpaths.txt"
export REVERSEME_ROOT="$W" REVERSEME_QUIET_NAMES=1
unset REVERSEME_ANNOT_DIR
FAIL=0
FNS="0x87CEA0 0x5BBA70 0x5E6030 0x622450 0x8C4A90 0x10DA70 0x903270 0x8F0740 0x2E408 0x488E3C 0x88ED90 0x2AEE44"
printf '%s\n' $FNS > "$W/fns.txt"
"$B" decompile-all haloreach.dll --list "$W/fns.txt" --out "$W/tree" > "$W/dc.log" 2>&1 || { echo "FAIL  decompile-all"; tail -5 "$W/dc.log"; exit 1; }
file() { ls "$W"/tree/fn/*"$(printf '%08X' "$1")"* 2>/dev/null | head -1; }
# has <what> <rva> <extended regex>; hasnt: the same, but it must not match
has()   { local f; f="$(file "$2")"; if [ -n "$f" ] && grep -qE -- "$3" "$f"; then echo "ok    $1"; else echo "FAIL  $1 ($2: no /$3/)"; FAIL=$((FAIL + 1)); fi; }
hasnt() { local f; f="$(file "$2")"; if [ -n "$f" ] && ! grep -qE -- "$3" "$f"; then echo "ok    $1"; else echo "FAIL  $1 ($2: /$3/)"; FAIL=$((FAIL + 1)); fi; }

has   "float argument of a virtual call"          0x87CEA0 '\*\)\(__int64, __int64, float, __int64\)\).*\+ 0x38\)'
has   "float merged from two paths"               0x5BBA70 '\*\)\(__int64, int, float, __int64\)\).*0x70\)'
has   "float merged inside a loop"                0x5E6030 '\*\)\(__int64, __int64, float\)\).*0x70\)'
hasnt "1.0f is not stored in a double"            0x622450 '^ *double '
has   "stack parameter passed on as a float"      0x8C4A90 '^void .*float a5\)'
has   "a vector row's bits, not its value"        0x10DA70 '= _mm_cvtsd_f64\(_mm_castps_pd\(hv_18010DCAC\.r\[0\]\)\)'
has   "flags in eax are the result"               0x903270 '^int .*sub_180903270\('
hasnt "the caller tests them"                     0x8F0740 '\( ?0 == 0 ?\)'
has   "a float read by the callers (sum)"         0x2E408  '^float '
has   "a float read by the callers (compare)"     0x488E3C '^float '
has   "a float read by the callers (distance)"    0x88ED90 '^float '
hasnt "array walked downwards"                    0x2AEE44 '\(char\)0 != 0'
[ "$FAIL" = 0 ] && echo "ALL PASS" || echo "$FAIL FAILED (work: $W)"
exit "$FAIL"
