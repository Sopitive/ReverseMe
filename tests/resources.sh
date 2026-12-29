#!/usr/bin/env bash
# tests/resources.sh [path/to/reverseme] -- the `resources` verb (docs/RESOURCES.md):
#   1. reach_tag_test.exe by module name: list / tree / version / manifest / icons / rich, the
#      numbers pinned (4 resources, FileVersion 1.903.0.0, 29 Rich entries)
#   2. selectors (index, type/name, type/name/lang, RT_ prefix, ids), --out is the verb's own
#   3. errors: exit 2 for a bad selector / option / module, 3 for a file that is not a PE
#   4. --json is one valid document everywhere
#   5. a file path works without recording anything in the store (dllpaths.txt unchanged)
#   6. (when pefile is installed) every resource, string and version field of reach_tag_test.exe,
#      haloreach.dll, vcruntime140.dll and a Wine DLL equals pefile's (tests/resources_xcheck.py)
# Scratch store and annotation dir under $RM_TEST_SCRATCH (default ~/.cache/reverseme-toolx/rtest).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
FAIL=0; PASS=0
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; PASS=$((PASS + 1)); }
eq()   { local what="$1" a="$2" b="$3"; if [ "$a" = "$b" ]; then ok "$what ($a)"; else fail "$what: '$a' != '$b'"; fi; }

SRC="${RM_SRC_ROOT:-${REVERSEME_ROOT:-}}"
for c in "$SRC" "$ROOT" "$HOME/repos/reverseme"; do [ -n "$c" ] && [ -d "$c/.reverseme/annotations" ] && { SRC="$c"; break; }; done
RTT="${RM_TEST_RTT:-}"
[ -f "$RTT" ] || RTT="$(awk -F'\t' '$1=="reach_tag_test.exe"{print $2}' "$SRC/.reverseme/dllpaths.txt" 2>/dev/null | head -1)"
[ -f "$RTT" ] || { echo "reach_tag_test.exe not found (set RM_TEST_RTT)"; exit 2; }
W="${RM_TEST_SCRATCH:-$HOME/.cache/reverseme-toolx/rtest}"; S="$W/store"
mkdir -p "$S/.reverseme" "$W/annot" "$W/cache" "$W/tmp"
printf 'reach_tag_test.exe\t%s\n' "$RTT" > "$S/.reverseme/dllpaths.txt"
export REVERSEME_ROOT="$S" REVERSEME_ANNOT_DIR="$W/annot" REVERSEME_CACHE_DIR="$W/cache" REVERSEME_NO_PREFETCH=1
unset REVERSEME_PROFILE REVERSEME_DLL_ROOTS
M=reach_tag_test.exe; T="$W/tmp"
r() { "$B" resources "$@" 2>"$T/err"; }

eq "list: header" "$(r $M | head -1)" "// resources reach_tag_test.exe: 4 resource(s) in 4 type(s)"
eq "list: types in order" "$(r $M list | awk 'NR>2{print $2}' | paste -sd' ')" "ICON GROUP_ICON VERSION MANIFEST"
eq "list --type icon (case-insensitive, RT_ prefix ok)" "$(r $M list --type RT_icon | awk 'NR>2{print $2}')" "ICON"
eq "tree: version leaf" "$(r $M tree | grep -A2 '^VERSION' | tail -1 | sed 's/^ *//')" "lang 0x0409  rva 0x62466EC  676 bytes  codepage 1252"
r $M version > "$T/ver"
eq "version: FileVersion (fixed) / ProductVersion" "$(grep -E '^    (File|Product)Version  ' "$T/ver" | awk '{print $2}' | head -2 | paste -sd' ')" "1.903.0.0 1.903.0.0"
eq "version: ProductName / CompanyName strings" "$(grep -E '^    (ProductName|CompanyName)' "$T/ver" | sed 's/^ *[A-Za-z]* *//' | paste -sd'|')" "Microsoft Corporation|HR Tag Test"
eq "manifest: root element" "$(r $M manifest | grep -c '<assembly')" "1"
eq "icons: one 48x48 32bpp image" "$(r $M icons | grep -c '48x48  32 bpp  9640 bytes')" "1"
eq "rich: 29 entries, the C++ LTCG row (265/27050)" "$(r $M rich | grep -c '^  prodid') $(r $M rich | grep -c 'prodid   265  build 27050')" "29 1"
eq "strings: none in this module" "$(r $M strings | head -1)" "// resources reach_tag_test.exe: 0 STRINGTABLE entries"

# 2. selectors and --out
for sel in 3 MANIFEST/1 manifest/1/0x409 rt_manifest/1/1033 24/1/*; do
  outf="$T/m.xml"; : > "$outf"
  r $M extract "$sel" --out "$outf" > /dev/null
  eq "extract $sel: 381 bytes of manifest" "$(stat -c %s "$outf") $(grep -c '<assembly' "$outf")" "381 1"
done
eq "extract: --out is not the global redirect (stdout carries the report)" "$(r $M extract 3 --out "$T/m.xml" | cut -c1-30)" "// wrote 381 byte(s) of MANIFE"
"$B" resources $M extract 9 --out "$T/x" > /dev/null 2>&1; eq "extract: no such index -> exit 2" "$?" "2"
"$B" resources $M extract VERSION/1/0x999 --out "$T/x" > /dev/null 2>&1; eq "extract: no such language -> exit 2" "$?" "2"
"$B" resources $M extract 3 > /dev/null 2>&1; eq "extract: --out missing -> exit 2" "$?" "2"
"$B" resources $M bogus > /dev/null 2>"$T/e"; eq "unknown subcommand -> exit 2" "$?" "2"
grep -q 'did you mean' "$T/e" && ok "  ... with a did-you-mean" || fail "unknown subcommand has no suggestion: $(head -1 "$T/e")"
"$B" resources $M list --bogus > /dev/null 2>&1; eq "unknown option -> exit 2" "$?" "2"
"$B" resources no_such_module.dll > /dev/null 2>&1; eq "unknown module -> exit 2" "$?" "2"
echo "not a pe" > "$T/junk.dll"; "$B" resources "$T/junk.dll" > /dev/null 2>&1; eq "a file that is not a PE -> exit 3" "$?" "3"

# 4. JSON
js() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(sys.argv[1] and eval(sys.argv[1]))' "$1"; }
for sub in list tree version manifest strings icons rich; do
  r $M $sub --json | python3 -c 'import json,sys; json.load(sys.stdin)' 2>/dev/null && ok "$sub --json is one JSON document" || fail "$sub --json is not valid JSON"
done
eq "list --json: count and first row" "$(r $M list --json | js "str(d['count']) + ' ' + d['resources'][0]['type'] + ' ' + d['resources'][0]['rva']")" "4 ICON 0x6244130"
eq "version --json: fixed + string" "$(r $M version --json | js "d['versions'][0]['fixed']['file_version'] + ' ' + d['versions'][0]['strings']['040904b0']['ProductName']")" "1.903.0.0 HR Tag Test"
eq "icons --json: width/height/bpp" "$(r $M icons --json | js "str(d['groups'][0]['images'][0]['width']) + 'x' + str(d['groups'][0]['images'][0]['height']) + 'x' + str(d['groups'][0]['images'][0]['bpp'])")" "48x48x32"

# 5. a path is used as given, nothing recorded
cp "$S/.reverseme/dllpaths.txt" "$T/dp.before"
eq "a file path: same list as by name" "$("$B" resources "$RTT" list 2>/dev/null | tail -n +2 | md5sum)" "$(r $M list | tail -n +2 | md5sum)"
cmp -s "$T/dp.before" "$S/.reverseme/dllpaths.txt" && ok "a path leaves dllpaths.txt byte-identical" || fail "dllpaths.txt changed"
eq "alias rsrc" "$("$B" rsrc $M 2>/dev/null | head -1)" "// resources reach_tag_test.exe: 4 resource(s) in 4 type(s)"

# 6. pefile cross-check
PY=""
for p in python3 "$ROOT/tools/.uvenv/bin/python" "$HOME/repos/reverseme/tools/.uvenv/bin/python"; do
  "$p" -c 'import pefile' 2>/dev/null && { PY="$p"; break; }; done
if [ -n "$PY" ]; then
  FILES=("$RTT")
  for f in "${REVERSEME_HALOREACH:-/path/to/SteamLibrary/steamapps/common/Halo The Master Chief Collection/haloreach/haloreach.dll}" \
           "$HOME/.cache/reverseme-pkg/smoke/vcruntime140.dll" /usr/lib/wine/x86_64-windows/kernelbase.dll; do [ -f "$f" ] && FILES+=("$f"); done
  "$PY" -I "$ROOT/tests/resources_xcheck.py" "$B" "${FILES[@]}" > "$T/x.out" 2>&1; rc=$?
  PASS=$((PASS + $(grep -c '^ok' "$T/x.out"))); n=$(grep -c '^FAIL' "$T/x.out"); FAIL=$((FAIL + n))
  [ $rc -eq 0 ] && printf 'ok    pefile cross-check: %s files, %s checks agree\n' "${#FILES[@]}" "$(grep -c '^ok' "$T/x.out")" || { grep '^FAIL' "$T/x.out"; }
else
  echo "skip  pefile cross-check (no python with pefile)"
fi
echo "// resources: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
