#!/usr/bin/env bash
# tests/inlines.sh [path/to/reverseme] -- `inlines`, the inline_sites table and the `func` comments
# (src/dc/Inline.*, docs/DECOMPILER.md "Inlined functions") on reach_tag_test.exe:
#   1. the JSON is well formed, deterministic, every site lies inside its function, its template is a function
#   2. `db --inlines` holds exactly the verb's sites (same count per confidence), the view of the query agrees
#   3. `func` prints a comment for a conf 2 site; with REVERSEME_DC_NO_INLINES=1 it does not, and
#      removing the comment lines gives exactly the text of that run (the comments are the only change)
#   4. (when the truthbench O2 build, its PDB and llvm-pdbutil exist) the detector against the PDB's inline
#      records: precision and recall stay above the floors recorded in docs/DECOMP_SCORECARD.md
# NEVER touches the real store: scratch store/annotations/cache under $RM_TEST_SCRATCH
# (default ~/.cache/reverseme-inlines/test). reach_tag_test.exe: $RM_TEST_RTT, else dllpaths.txt of
# $RM_SRC_ROOT / $REVERSEME_ROOT / ~/repos/reverseme.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
FAIL=0; PASS=0
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; PASS=$((PASS + 1)); }
eq()   { local what="$1" a="$2" b="$3"; if [ "$a" = "$b" ]; then ok "$what ($a)"; else fail "$what: '$a' != '$b'"; fi; }

SRC="${RM_SRC_ROOT:-${REVERSEME_ROOT:-}}"
for c in "$SRC" "$ROOT" "$HOME/repos/reverseme"; do
  [ -n "$c" ] && [ -d "$c/.reverseme/annotations" ] && { SRC="$c"; break; }
done
RTT="${RM_TEST_RTT:-}"
[ -f "$RTT" ] || RTT="$(awk -F'\t' '$1=="reach_tag_test.exe"{print $2}' "$SRC/.reverseme/dllpaths.txt" 2>/dev/null | head -1)"
[ -f "$RTT" ] || { echo "reach_tag_test.exe not found (set RM_TEST_RTT)"; exit 2; }

W="${RM_TEST_SCRATCH:-$HOME/.cache/reverseme-inlines/test}"
S="$W/store"; A="$W/annot"
mkdir -p "$S/.reverseme" "$A" "$W/cache" "$W/tmp"
SHA="$(sha256sum "$RTT" | cut -c1-16)"
cp "$SRC/.reverseme/annotations/$SHA.jsonl" "$A/" 2>/dev/null || : > "$A/$SHA.jsonl"
printf 'reach_tag_test.exe\t%s\n' "$RTT" > "$S/.reverseme/dllpaths.txt"
export REVERSEME_ROOT="$S" REVERSEME_ANNOT_DIR="$A" REVERSEME_CACHE_DIR="$W/cache" REVERSEME_NO_PREFETCH=1 REVERSEME_QUIET_NAMES=1
unset REVERSEME_PROFILE REVERSEME_SIGDIR REVERSEME_DLL_ROOTS
M=reach_tag_test.exe
PY="${TRUTHBENCH_PY:-$HOME/repos/reverseme/tools/.uvenv/bin/python}"; [ -x "$PY" ] || PY=python3

# ---- 1. the verb ------------------------------------------------------------------------------------
"$B" inlines "$M" --all --json 2>/dev/null | grep -v '^\[ReverseMe\]' > "$W/tmp/a.json"
"$B" inlines "$M" --all --json 2>/dev/null | grep -v '^\[ReverseMe\]' > "$W/tmp/b.json"
cmp -s "$W/tmp/a.json" "$W/tmp/b.json" && ok "two runs print identical JSON ($(wc -c < "$W/tmp/a.json") bytes)" || fail "inlines --json is not deterministic"
"$B" funcs "$M" --all --json 2>/dev/null | grep -v '^\[ReverseMe\]' > "$W/tmp/funcs.json"
R="$(python3 - "$W/tmp/a.json" "$W/tmp/funcs.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); f = json.load(open(sys.argv[2]))["functions"]
ext = {int(x["rva"], 16): int(x["rva"], 16) + x["size"] for x in f}
bad = 0
for s in d["sites"]:
    e = ext.get(s["func"])
    if e is None or not (s["func"] <= s["start"] < s["end"] <= e): bad += 1
    if s["template"] not in ext or s["conf"] not in (0, 1, 2) or s["matched"] > s["len"] or s["matched"] < 1: bad += 1
    if s["kind"] == "t" and s["func"] == s["template"]: bad += 1
c = [sum(1 for s in d["sites"] if s["conf"] == k) for k in (0, 1, 2)]
print(len(d["sites"]), bad, *c)
PY
)"
set -- $R
[ "$2" = 0 ] && ok "$1 sites, all inside their function with a function template, a known confidence, matched <= len" || fail "malformed sites: $R"
[ "$1" -gt 100 ] && ok "the scan finds inlined bodies ($1 sites; conf 0/1/2 = $3/$4/$5)" || fail "too few sites: $R"
NALL=$1; N0=$3; N1=$4; N2=$5

# ---- 2. SQL -----------------------------------------------------------------------------------------
"$B" db "$M" --inlines > "$W/tmp/db.out" 2> "$W/tmp/db.err" && ok "db --inlines built" || { tail -3 "$W/tmp/db.err"; fail "db --inlines"; }
q() { "$B" sql "$M" -q --csv --raw "$@" 2>/dev/null | tail -n +2; }
eq "inline_sites rows == verb's sites" "$(q 'SELECT count(*) FROM inline_sites')" "$NALL"
eq "conf 2 rows" "$(q 'SELECT count(*) FROM inline_sites WHERE conf = 2')" "$N2"
eq "conf 1 rows" "$(q 'SELECT count(*) FROM inline_sites WHERE conf = 1')" "$N1"
eq "conf 0 rows" "$(q 'SELECT count(*) FROM inline_sites WHERE conf = 0')" "$N0"
[ "$(q "SELECT count(*) FROM inline_sites s JOIN functions f ON f.rva = s.template WHERE s.kind = 'function'")" = "$(q "SELECT count(*) FROM inline_sites WHERE kind = 'function'")" ] \
  && ok "every function-kind template is a row of functions" || fail "template not in functions"

# ---- 3. func comments -------------------------------------------------------------------------------
FN="$(python3 - "$W/tmp/a.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
best = {}
for s in d["sites"]:
    if s["kind"] == "t" and s["conf"] >= 2: best[s["func"]] = best.get(s["func"], 0) + 1
print(hex(sorted(best, key=lambda k: (-best[k], k))[0]) if best else "")
PY
)"
if [ -n "$FN" ]; then
  "$B" func "$M" "$FN" 2>/dev/null | grep -v '^\[ReverseMe\]' > "$W/tmp/with.c"
  REVERSEME_DC_NO_INLINES=1 "$B" func "$M" "$FN" 2>/dev/null | grep -v '^\[ReverseMe\]' > "$W/tmp/without.c"
  grep -q 'inlined: \|probably inlined: ' "$W/tmp/with.c" && ok "func $FN prints an inlined-body comment" || fail "func $FN has no inlined comment"
  grep -q 'inlined: \|probably inlined: ' "$W/tmp/without.c" && fail "REVERSEME_DC_NO_INLINES=1 still prints comments" || ok "REVERSEME_DC_NO_INLINES=1 prints none"
  grep -v '^ *// \(probably \)\?inlined: ' "$W/tmp/with.c" > "$W/tmp/with.stripped"
  cmp -s "$W/tmp/with.stripped" "$W/tmp/without.c" && ok "the comments are the only difference" || { diff "$W/tmp/with.stripped" "$W/tmp/without.c" | head -5; fail "text differs beyond the comments"; }
else
  fail "no conf 2 function-template site to test func on"
fi

# ---- 3b. collapse mode (opt-in): every collapsible region passes the semantic gate -----------------------------
python3 - "$W/tmp/a.json" > "$W/tmp/collapse.txt" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for f in sorted({s["func"] for s in d["sites"] if s["collapse"] and s["conf"] >= 1 and s["kind"] == "t"}): print("0x%X  # collapse" % f)
PY
NC="$(wc -l < "$W/tmp/collapse.txt")"
UNI="${REVERSEME_UNICORN:-}"
[ -f "$UNI" ] || UNI="$(ls "$HOME"/repos/reverseme/tools/.uvenv/lib/python3*/site-packages/unicorn/lib/libunicorn.so.2 2>/dev/null | head -1)"
[ -f "$UNI" ] && export REVERSEME_UNICORN="$UNI"
if [ ! -f "${UNI:-/nonexistent}" ] && ! ldconfig -p 2>/dev/null | grep -q libunicorn; then
  echo "skip  collapse mode semantic gate (no libunicorn: set REVERSEME_UNICORN)"
elif [ "$NC" -gt 0 ]; then
  R="$("$B" compare "$M" --corpus "$W/tmp/collapse.txt" --semantic --seeds 32 --jobs 4 --collapse-inlines 2>&1 | grep -E '^ +(ok|MISMATCH|uncheckable) ')"
  echo "$R" | grep -q 'MISMATCH *0' && ok "--collapse-inlines: $NC function(s) with a collapsible region, semantic gate 0 MISMATCH" || { echo "$R"; fail "collapse mode semantic gate"; }
  F1="$(head -1 "$W/tmp/collapse.txt" | awk '{print $1}')"
  "$B" func "$M" "$F1" --collapse-inlines 2>/dev/null | grep -v '^\[ReverseMe\]' > "$W/tmp/col.c"
  REVERSEME_DC_NO_INLINES=1 "$B" func "$M" "$F1" 2>/dev/null | grep -v '^\[ReverseMe\]' > "$W/tmp/nocol.c"
  cmp -s "$W/tmp/col.c" "$W/tmp/nocol.c" && fail "collapse changed nothing in $F1" || ok "collapse mode rewrites $F1 (default mode untouched)"
else
  echo "skip  no collapsible region in $M"
fi

# ---- 4. against the PDB ---------------------------------------------------------------------------------
TB="${TRUTHBENCH_OUT:-$HOME/.cache/reverseme-truthbench/build}/O2"
if [ -f "$TB/truthbench_O2.exe" ] && [ -f "$TB/pdb/truthbench_O2.pdb" ] && command -v llvm-pdbutil > /dev/null && "$PY" -c 'import capstone, pefile' 2> /dev/null; then
  OUT="$W/tmp/tb"; mkdir -p "$OUT"
  R="$(INLINES_OUT="$OUT" RM_BUILD_DIR="$(dirname "$B")" TRUTHBENCH_PY="$PY" bash "$ROOT/tools/inlines/run.sh" O2 --min-conf 1 2>/dev/null | grep -E '^detected|^true sites')"
  P="$(echo "$R" | sed -n 's/^detected [0-9]*: correct [0-9]* (\([0-9.]*\)%).*/\1/p')"
  Rc="$(echo "$R" | sed -n 's/^true sites.*found [0-9]* (\([0-9.]*\)%).*/\1/p')"
  python3 -c "import sys; sys.exit(0 if float('${P:-0}') >= 65 else 1)" && ok "truthbench O2 conf>=1 precision ${P}% (floor 65%)" || fail "truthbench precision ${P:-?}% below 65%"
  python3 -c "import sys; sys.exit(0 if float('${Rc:-0}') >= 20 else 1)" && ok "truthbench O2 conf>=1 recall ${Rc}% (floor 20%)" || fail "truthbench recall ${Rc:-?}% below 20%"
else
  echo "skip  truthbench PDB scoring (no O2 build / PDB / llvm-pdbutil / capstone+pefile)"
fi

printf '// inlines: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ]
