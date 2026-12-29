#!/usr/bin/env bash
# tests/sdkver.sh [path/to/reverseme] -- per-library VERSION identification (docs/release/SDK.md
# "version detection"): tier 1 (a version string literally embedded and referenced by a member
# function), tier 2 (best match against cached `sdk refbuild` reference images), tier 3 (an era /
# generation guess from a named legacy/modern symbol), unknown.
#   1. CLI shape (help text, JSON field presence on `sdk detect`/`members`/`auto`)
#   2. a tiny fixture (tests/sdkver_target): v1 carries a zlib-shaped version banner string a function
#      references -> must report "confirmed 1.2.11"; v2 carries a different zlib marker string with no
#      version shape -> tier 1 must fall through, and (no byte-identical real zlib code in two tiny toy
#      functions) tier 2 must also fall through, so the result must be "unknown" with its reasoning shown
#      -- never a guessed value.
#   3. real binaries (haloreach.dll, reach_tag_test.exe) when present: report tier/value/evidence for
#      OpenSSL / libjpeg / zlib / FMOD / Havok / vorbis, cross-binary agreement where both are available.
#      Skipped cleanly when a module, clang-cl/lld-link, or a cached reference is absent.
# Scratch only: $RM_TEST_SCRATCH (default ~/.cache/reverseme-sdkver/test); never touches the real stores.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
FAIL=0; PASS=0; SKIP=0
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; PASS=$((PASS + 1)); }
skip() { printf 'skip  %s\n' "$*"; SKIP=$((SKIP + 1)); }
eq()   { if [ "$2" = "$3" ]; then ok "$1 ($2)"; else fail "$1: '$2' != '$3'"; fi; }
ge()   { if [ "$2" -ge "$3" ] 2>/dev/null; then ok "$1 ($2 >= $3)"; else fail "$1: '$2' < '$3'"; fi; }
W="${RM_TEST_SCRATCH:-$HOME/.cache/reverseme-sdkver/test}"
S="$W/store"; A="$W/annot"; REFS="$W/refs"; TRASH="$W/trash"
mkdir -p "$TRASH"; [ -d "$A" ] && mv "$A" "$TRASH/annot.$(date +%s%N)"          # a fresh annotation store per run (never rm)
mkdir -p "$S/.reverseme/cache" "$A" "$REFS" "$W/tmp"
export REVERSEME_ROOT="$S" REVERSEME_ANNOT_DIR="$A" REVERSEME_CACHE_DIR="$W/cache" REVERSEME_NO_PREFETCH=1 REVERSEME_QUIET_NAMES=1
mkdir -p "$W/cache"; : > "$S/.reverseme/dllpaths.txt"

# 1. CLI shape
h="$("$B" help sdk 2>&1)"
echo "$h" | grep -q -- "--version" && ok "help sdk documents --version" || fail "help sdk lacks --version"
echo "$h" | grep -q -- "--no-version" && ok "help sdk documents --no-version" || fail "help sdk lacks --no-version"

# 2. the fixture
if ! command -v clang-cl >/dev/null 2>&1 || ! command -v lld-link >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
  skip "fixture: needs clang-cl, lld-link and python3"; FIXTURE=0
else FIXTURE=1; fi
if [ "$FIXTURE" = 1 ]; then
  RB() { "$B" sdk refbuild sdkver_fixture --recipe "$ROOT/tests/sdkver_target/recipe.json" --version 0 --src "$1" --toolset clang --out "$2"; }
  RB "$ROOT/tests/sdkver_target/v1" "$REFS/v1" >/dev/null 2>&1
  RB "$ROOT/tests/sdkver_target/v2" "$REFS/v2" >/dev/null 2>&1
  [ -f "$REFS/v1/ref.dll" ] && [ -f "$REFS/v2/ref.dll" ] && ok "fixture builds (v1, v2)" || fail "fixture build (clang-cl/lld-link)"
  V1="$("$B" sdk members "$REFS/v1/ref.dll" zlib --dll "$REFS/v1/ref.dll" --version --json 2>/dev/null)"
  V2="$("$B" sdk members "$REFS/v2/ref.dll" zlib --dll "$REFS/v2/ref.dll" --version --json 2>/dev/null)"
  j() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print(d['version'].get('$2') or '')" <<<"$1"; }
  t1=$(j "$V1" tier); v1=$(j "$V1" value); e1=$(j "$V1" evidence)
  t2=$(j "$V2" tier); v2=$(j "$V2" value)
  eq "v1 (version banner string present): tier" "$t1" "confirmed"; eq "v1: value" "$v1" "1.2.11"
  case "$e1" in *"1.2.11"*) ok "v1: evidence quotes the matched string";; *) fail "v1 evidence: $e1";; esac
  eq "v2 (no version string, tiny non-matching code): tier falls through to unknown (never guessed)" "$t2" "unknown"
  [ -z "$v2" ] && ok "v2: no value is reported (not a guess)" || fail "v2 reported a value: $v2"
  # the JSON shape itself (stable fields the GUI agent will read)
  python3 -I -c "
import json,sys
d=json.loads(sys.argv[1])
v=d['version']
assert set(v) >= {'tier','value','evidence','runner_up'}, sorted(v)
assert v['tier'] in ('confirmed','probable','era','unknown')
" "$V1" && ok "version JSON shape: tier/value/evidence/runner_up" || fail "version JSON shape"
  # --no-version on `sdk members`: the field must be entirely absent (not just null)
  NV="$("$B" sdk members "$REFS/v1/ref.dll" zlib --dll "$REFS/v1/ref.dll" --no-version --json 2>/dev/null)"
  python3 -I -c "import json,sys; d=json.loads(sys.argv[1]); assert 'version' not in d" "$NV" && ok "--no-version omits the field" || fail "--no-version still has a version field"
fi

# 3. real binaries
SRCROOT="${RM_SRC_ROOT:-${REVERSEME_SRC:-$HOME/repos/reverseme}}"
find_mod() { local p="${2:-}"; [ -f "$p" ] && { echo "$p"; return; }; awk -F'\t' -v m="$1" '$1==m{print $2}' "$SRCROOT/.reverseme/dllpaths.txt" 2>/dev/null | head -1; }
HR="$(find_mod haloreach.dll "${RM_TEST_HALOREACH:-}")"; RTT="$(find_mod reach_tag_test.exe "${RM_TEST_RTT:-}")"
for f in "$RTT" "$HR"; do [ -f "$f" ] || continue; printf '%s\t%s\n' "$(basename "$f")" "$f" >> "$S/.reverseme/dllpaths.txt"
  sha="$(sha256sum "$f" | cut -c1-16)"; cp "$SRCROOT/.reverseme/annotations/$sha.jsonl" "$A/" 2>/dev/null || : > "$A/$sha.jsonl"; done

check_binary() {
  local name="$1" mod="$2"
  [ -f "$mod" ] || { skip "$name not available"; return; }
  local J; J="$("$B" sdk detect "$(basename "$mod")" --json 2>/dev/null)"
  [ -n "$J" ] || { fail "$name: sdk detect produced no JSON"; return; }
  python3 -I -c "
import json,sys
d=json.loads(sys.argv[1])
for s in d['sdks']:
    assert 'version' in s, s['sdk']
    v = s['version']
    assert set(v) >= {'tier','value','evidence','runner_up'}, (s['sdk'], sorted(v))
    assert v['tier'] in ('confirmed','probable','era','unknown')
" "$J" && ok "$name: every detected library's JSON carries a version object" || fail "$name: version JSON shape"
  for lib in openssl libjpeg zlib fmod havok vorbis; do
    row="$(printf '%s' "$J" | python3 -I -c "
import json,sys
d=json.loads(sys.stdin.read())
for s in d['sdks']:
    if s['sdk'] == sys.argv[1]:
        v = s['version']; print(v['tier'] + '\x01' + (v['value'] or '') + '\x01' + v['evidence'][:140]); break
else:
    print('absent\x01\x01(library not detected in this binary)')
" "$lib")"
    IFS=$'\x01' read -r tier value ev <<<"$row"
    printf 'info  %-20s %-10s tier=%-10s value=%-10s %s\n' "$name" "$lib" "$tier" "$value" "$ev"
  done
  # FMOD and Havok have no public source: must always be unknown, never a guessed value (whether or not detected)
  for lib in fmod havok; do
    row="$(printf '%s' "$J" | python3 -I -c "
import json,sys
d=json.loads(sys.stdin.read())
for s in d['sdks']:
    if s['sdk'] == sys.argv[1]: print(s['version']['tier'] + '\x01' + (s['version']['value'] or '')); break
else: print('absent\x01')
" "$lib")"
    IFS=$'\x01' read -r tier value <<<"$row"
    if [ "$tier" = "absent" ]; then skip "$name: $lib not detected in this binary"
    else eq "$name: $lib (no public source) is never more than unknown" "$tier" "unknown"; [ -z "$value" ] && ok "$name: $lib has no fabricated value" || fail "$name: $lib value=$value"; fi
  done
}
check_binary haloreach.dll "$HR"
check_binary reach_tag_test.exe "$RTT"

if [ -f "$HR" ] && [ -f "$RTT" ]; then
  JH="$("$B" sdk detect haloreach.dll --json 2>/dev/null)"; JR="$("$B" sdk detect reach_tag_test.exe --json 2>/dev/null)"
  python3 -I -c "
import json,sys
dh=json.loads(sys.argv[1]); dr=json.loads(sys.argv[2])
def val(d,lib):
    for s in d['sdks']:
        if s['sdk']==lib: return s['version']
    return None
bad=[]
for lib in ('openssl','libjpeg','zlib'):
    vh, vr = val(dh,lib), val(dr,lib)
    if vh and vr and vh['tier']!='unknown' and vr['tier']!='unknown' and vh['value'] and vr['value'] and vh['value']!=vr['value']:
        bad.append((lib, vh['value'], vr['value']))
assert not bad, bad
" "$JH" "$JR" && ok "haloreach.dll and reach_tag_test.exe agree on the same library's version where both call one" || fail "cross-binary version disagreement"
else skip "cross-binary agreement check needs both haloreach.dll and reach_tag_test.exe"
fi

echo; echo "$PASS passed, $FAIL failed, $SKIP skipped"; exit "$FAIL"
