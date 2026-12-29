#!/usr/bin/env bash
# tests/usertypes.sh [path/to/reverseme] [workdir] [--update]
# User-supplied types (docs/TYPES.md "User-supplied types") on haloreach.dll, in a fresh store:
#   1. no user types: `func` == `func --no-user-types` (nothing changes without them)
#   2. import tests/usertypes/haloreach_types.h (asserts checked), apply the JSON + CSV, TLS rule
#   3. `func` (and `func --types`) of the acceptance functions == tests/usertypes/expected/*.c
#   4. user-header round-trips (C and JSON), check reports, unset / set-local / --dry-run
# Needs haloreach.dll: REVERSEME_HALOREACH=<path> (default: the Steam MCC install). The work
# directory (default: a new mktemp dir) is left in place.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="${1:-$ROOT/build/reverseme}"
W="${2:-$(mktemp -d "${TMPDIR:-/tmp}/rmusertypes.XXXXXX")}"
UPDATE="${3:-}"
T="$ROOT/tests/usertypes"
DLL="${REVERSEME_HALOREACH:-/path/to/SteamLibrary/steamapps/common/Halo The Master Chief Collection/haloreach/haloreach.dll}"
[ -f "$DLL" ] || { echo "SKIP  haloreach.dll not found (set REVERSEME_HALOREACH)"; exit 0; }
mkdir -p "$W/.reverseme/annotations"
printf 'haloreach.dll\t%s\n' "$DLL" > "$W/.reverseme/dllpaths.txt"
export REVERSEME_ROOT="$W" REVERSEME_QUIET_NAMES=1
FAIL=0
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; }
FNS="0x1381C 0x9F3F8 0x6DD40 0x53B88 0x5092C 0x26DBFC 0x57C130"

# 1. nothing imported: the user-type code paths are inert
"$B" func haloreach.dll $FNS > "$W/plain.c" 2>/dev/null
"$B" func haloreach.dll $FNS --no-user-types > "$W/nouser.c" 2>/dev/null
cmp -s "$W/plain.c" "$W/nouser.c" && ok "no user types: func output unchanged" || fail "no user types: func differs"

# 2. import + apply
"$B" types haloreach.dll import "$T/haloreach_types.h" > "$W/import.txt" 2>&1
grep -q '20 struct(s), 105 field(s), 1 typedef(s); 15 assert(s) checked, 0 mismatch(es)' "$W/import.txt" \
  && ok "import: 20 structs, 15 asserts pass" || { cat "$W/import.txt"; fail "import"; }
"$B" types haloreach.dll apply "$T/apply.json" > "$W/apply1.txt" 2>&1 && grep -q '16 applied' "$W/apply1.txt" \
  && ok "apply JSON: 16 records" || { cat "$W/apply1.txt"; fail "apply JSON"; }
"$B" types haloreach.dll apply "$T/apply.csv" > "$W/apply2.txt" 2>&1 && grep -q '4 applied' "$W/apply2.txt" \
  && ok "apply CSV: 4 records" || { cat "$W/apply2.txt"; fail "apply CSV"; }
"$B" types haloreach.dll set-tls-block 0xC17B18 "struct s_tls *" > /dev/null 2>&1 && ok "set-tls-block" || fail "set-tls-block"
"$B" types haloreach.dll set-arg 0x1381C a1 "struct s_nothing *" > /dev/null 2>&1 && fail "unknown type accepted" || ok "unknown type rejected"

# 3. acceptance text
mkdir -p "$W/out"
for f in $FNS; do
  modes=plain; case " 0x1381C 0x9F3F8 0x6DD40 0x53B88 " in *" $f "*) modes="plain types";; esac   # user types win over --types
  for mode in $modes; do
    o="$W/out/${f#0x}.$mode.c"
    if [ $mode = types ]; then "$B" func haloreach.dll $f --types > "$o" 2>/dev/null; else "$B" func haloreach.dll $f > "$o" 2>/dev/null; fi
    e="$T/expected/${f#0x}.c"
    if [ "$UPDATE" = --update ] && [ $mode = plain ]; then cp "$o" "$e"; fi
    cmp -s "$o" "$e" && ok "func $f ($mode) == expected" || { diff "$e" "$o" | head -20; fail "func $f ($mode)"; }
  done
done

# 3b. --no-user-types also turns the user types off together with --types (it was ignored there)
"$B" func haloreach.dll 0x1381C --no-user-types 2>/dev/null | head -3 | grep -q 's_data_iterator' \
  && fail "func --no-user-types still prints user types" || ok "func --no-user-types: no user types"
"$B" func haloreach.dll 0x1381C --types --no-user-types 2>/dev/null | head -3 | grep -q 's_data_iterator' \
  && fail "func --types --no-user-types still prints user types" || ok "func --types --no-user-types: no user types"
"$B" func haloreach.dll 0x1381C --types 2>/dev/null | head -3 | grep -q 's_data_iterator' \
  && ok "func --types keeps the user types" || fail "func --types lost the user types"

# 4. round trip, check, unset / set-local / dry-run
"$B" types haloreach.dll user-header > "$W/rt1.h" 2>/dev/null
mkdir -p "$W/rt/annotations"
REVERSEME_ANNOT_DIR="$W/rt/annotations" "$B" types haloreach.dll import "$W/rt1.h" > /dev/null 2>&1
REVERSEME_ANNOT_DIR="$W/rt/annotations" "$B" types haloreach.dll user-header > "$W/rt2.h" 2>/dev/null
diff <(tail -n +2 "$W/rt1.h") <(tail -n +2 "$W/rt2.h") > /dev/null && ok "user-header round-trips" || fail "user-header round trip"
"$B" types haloreach.dll check --max 5 > "$W/check.txt" 2>/dev/null
grep -q '^// types haloreach.dll check: .* conflict(s): width' "$W/check.txt" && ok "check: $(tail -1 "$W/check.txt" | cut -c1-110)" || fail "check"
"$B" types haloreach.dll set-local 0x1381C v4 "char *" --dry-run > /dev/null 2>&1 && ok "set-local --dry-run" || fail "set-local --dry-run"
"$B" types haloreach.dll unset 0x6D858 > /dev/null 2>&1 && "$B" types haloreach.dll applied 2>/dev/null | grep -q 0x6D858 \
  && fail "unset left 0x6D858" || ok "unset <fn>"
printf '\n%d failure(s); work dir %s\n' "$FAIL" "$W"
exit $FAIL
