#!/usr/bin/env bash
# tests/import.sh [path/to/reverseme] -- `import` (docs/release/IMPORT.md) on reach_tag_test.exe.
#   A. always: the file path (`--from file tests/import/fixture_rtt.json`, a hand-written rm-import-v1 file with
#      degraded items): dry-run writes nothing, import, idempotent re-import, types / applied / notes / report,
#      kept-without-force, --only, edited comment propagates, wrong build refused (exit 5), --json, SQL rows,
#      `func` before/after.
#   B. with idalib: tests/import/make_ida_fixture.py builds a small IDA database from a small PE
#      (user structs, enum, prototypes, a renamed local, comments, bookmarks), `--from ida` imports it natively and
#      with --idalib,
#      and `names export --format ida-py` -> IDA -> export -> import back is a no-op.
#   C. with Ghidra (analyzeHeadless): a project is made from the same small PE and `--from ghidra` imports it.
# B and C are skipped (and say so) when their tool is missing. NEVER touches the real store: a scratch
# annotation dir under $RM_TEST_SCRATCH (default ~/.cache/reverseme-import/test). reach_tag_test.exe:
# $RM_TEST_RTT, else from the source store's dllpaths.txt ($RM_SRC_ROOT / $REVERSEME_ROOT / ~/repos/reverseme).
# The small PE for B / C: $RM_TEST_SMALLPE, else ~/.cache/reverseme-pkg/smoke/vcruntime140.dll.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
FAIL=0; PASS=0; SKIP=0
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; PASS=$((PASS + 1)); }
skip() { printf 'skip  %s\n' "$*"; SKIP=$((SKIP + 1)); }
# jv <what> <json> <python expr over d> <expected>
jv() { local what="$1" js="$2" ex="$3" want="$4" got; got="$(printf '%s' "$js" | sed -n '/^{/,$p' | python3 -c "import json,sys; d=json.load(sys.stdin); c=d['categories']; print($ex)" 2>&1)"; if [ "$got" = "$want" ]; then ok "$what ($got)"; else fail "$what: got '$got', want '$want'"; fi; }
has()  { local what="$1" text="$2" pat="$3"; if printf '%s\n' "$text" | grep -qE -- "$pat"; then ok "$what"; else fail "$what: no match for /$pat/"; printf '%s\n' "$text" | head -12 | sed 's/^/      /'; fi; }
hasnt() { local what="$1" text="$2" pat="$3"; if printf '%s\n' "$text" | grep -qE -- "$pat"; then fail "$what: unexpected /$pat/"; else ok "$what"; fi; }

SRC="${RM_SRC_ROOT:-${REVERSEME_ROOT:-}}"
for c in "$SRC" "$ROOT" "$HOME/repos/reverseme"; do
  [ -n "$c" ] && [ -f "$c/.reverseme/dllpaths.txt" ] && { SRC="$c"; break; }
done
RTT="${RM_TEST_RTT:-}"
[ -f "$RTT" ] || RTT="$(awk -F'\t' '$1=="reach_tag_test.exe"{print $2}' "$SRC/.reverseme/dllpaths.txt" 2>/dev/null | head -1)"
[ -f "$RTT" ] || { echo "reach_tag_test.exe not found (set RM_TEST_RTT)"; exit 2; }
FIX="$ROOT/tests/import/fixture_rtt.json"

# ---- scratch store: a fresh annotation dir each run (the old one is moved aside, never deleted) ------
W="${RM_TEST_SCRATCH:-$HOME/.cache/reverseme-import/test}"
mkdir -p "$W/trash"
[ -d "$W/annot" ] && mv "$W/annot" "$W/trash/annot.$$.$RANDOM"
mkdir -p "$W/annot"
# the source store supplies dllpaths and the (read-only use) index / fact caches; annotations are the scratch dir
export REVERSEME_ROOT="$SRC" REVERSEME_ANNOT_DIR="$W/annot" REVERSEME_QUIET_NAMES=1 REVERSEME_TYPES_ANY_BUILD_FACTS=1 TMPDIR="$W/tmp"
mkdir -p "$TMPDIR"
M=reach_tag_test.exe
SHA16="$(sha256sum "$RTT" | cut -c1-16)"
STORE="$W/annot/$SHA16.jsonl"
run() { "$B" "$@" 2>&1; }

echo "== A. file path"
before="$(run func $M 0x5A700 | grep -E '^[a-z].*\(' | head -1)"
d="$(run import $M --from file "$FIX" --dry-run)"
has "dry-run prints the names block" "$d" 'names: 7 in the database, 4 new'
has "dry-run says nothing written" "$d" '--dry-run: nothing written'
[ ! -s "$STORE" ] && ok "dry-run wrote no records" || fail "dry-run wrote records"
[ ! -e "$W/annot/usertypes/$SHA16.types.json" ] && ok "dry-run wrote no types" || fail "dry-run wrote types"

oj="$(run import $M --from file "$FIX" --json)"
jv "names: 4 new (auto, non-user data and j_ thunk skipped)" "$oj" "c['names']['new']" 4
jv "names: 2 auto + 1 non-user skipped" "$oj" "(c['names']['skipped: auto names'], c['names']['skipped: non-user data/labels'])" "(2, 1)"
jv "types: 7 structs new" "$oj" "(c['types']['structs/unions in the database'], c['types']['new'])" "(7, 7)"
jv "types: 1 enum as integer typedef" "$oj" "c['types']['enums as integer typedefs']" 1
jv "types: rm_too_small flagged" "$oj" "c['types']['layouts flagged (size)']" 1
jv "protos: 3 user prototypes, usercall skipped" "$oj" "(c['protos']['functions with a user prototype'], c['protos']['skipped: custom calling convention'])" "(3, 1)"
jv "protos: 6 args + 2 returns applied" "$oj" "(c['protos']['args new'], c['protos']['returns new'])" "(6, 2)"
jv "globals: 1 applied (array and function-pointer ones not)" "$oj" "(c['globals']['typed globals in the database'], c['globals']['new'])" "(3, 1)"
jv "comments: 5 of 8 (UWOP, jumptable, outside-image skipped)" "$oj" "(c['comments']['in the database'], c['comments']['imported'])" "(8, 5)"
jv "locals: 1 noted, 1 frame variable" "$oj" "(c['locals']['local variables kept as notes (not applied)'], c['locals']['stack-frame variables kept as notes'])" "(1, 1)"
jv "bookmarks: 1" "$oj" "c['bookmarks']['imported']" 1
printf '%s' "$oj" | grep -q 'bitfield members kept as a storage integer' && printf '%s' "$oj" | grep -q 'function-pointer typedef kept as void' && printf '%s' "$oj" | grep -q 'member type not mappable' \
  && ok "reasons: bitfield, function-pointer typedef, unmappable member" || fail "degrade reasons missing from --json"
o="$oj"
[ -s "$STORE" ] && ok "records written" || fail "no records written"
[ -s "$W/annot/$SHA16.import-report.txt" ] && ok "import-report.txt written" || fail "no import-report.txt"
grep -q 'rm_too_small' "$W/annot/$SHA16.import-report.txt" && grep -q 'rm_mode' "$W/annot/$SHA16.import-report.txt" \
  && ok "report lists the flagged struct and the enum" || fail "report misses items"
[ -s "$W/annot/usertypes/$SHA16.import-enums.h" ] && grep -q 'RM_AUTO = 0x10' "$W/annot/usertypes/$SHA16.import-enums.h" \
  && ok "enumerators kept in the enums header" || fail "enums header"

o2="$(run import $M --from file "$FIX")"
has "re-import: nothing written" "$o2" 'wrote 0 annotation record'
has "re-import: names unchanged" "$o2" '0 new, 0 overwritten, 4 unchanged'
has "re-import: structs unchanged" "$o2" '0 new, 0 replaced, 7 unchanged'

t="$(run types $M user-header)"
has "struct: bitfield storage integer" "$t" 'uint32_t _bits_1C'
has "struct: function pointer is void *" "$t" 'void \*on_event'
has "struct: unmappable member kept as bytes" "$t" 'uint8_t mystery\[4\]'
has "struct: nested struct" "$t" 'rm_vec2 pos'
has "name with :: sanitised, empty member named by offset" "$t" 'Outer_Inner'
has "union kept" "$t" 'union rm_value'
has "typedef of a typedef" "$t" 'rm_flags'

ap="$(run types $M applied)"
has "arg applied (pointer to imported struct)" "$ap" 'arg +0x5D3C0 +rmtest_entry +a1 +rm_widget \*'
has "return applied" "$ap" 'ret +0x5A700 +rmtest_format_wide +int32_t'
has "forward-declared pointer target" "$ap" 'arg +0x5D3C0 +rmtest_entry +a3 +rm_unknown \*'
hasnt "usercall prototype not applied" "$ap" '0xE96EC4'
has "global applied" "$ap" 'global +0x1E04100 +g_rmtest_state +rm_widget'
chk="$(run types $M check rmtest_entry)"
has "types check runs on the imported layouts" "$chk" 'types reach_tag_test.exe check'

after="$(run func $M 0x5A700 | grep -E '^[a-z].*\(' | head -1)"
has "func: typed signature after the import" "$after" 'int rmtest_format_wide\(wchar_t \*Buffer, size_t BufferCount, const wchar_t \*Format, \.\.\.\)'
[ "$before" != "$after" ] && ok "func output changed by the import (before: $before)" || fail "func output unchanged"

s1="$(run show $M 0x5A700)"
has "show: function comment (multi-line)" "$s1" 'function comment: function comment'
has "show: proto text kept" "$s1" 'proto: int\(wchar_t \*const Buffer'
s2="$(run show $M 0x5A704)"
has "show: regular + repeatable comments" "$s2" 'comment: regular comment at \+4'
s3="$(run show $M 0x5D3C0)"
has "show: local variable note" "$s3" 'local: widget_count : int @ stack -0x18'
has "show: frame variable note" "$s3" 'frame: scratch'
s4="$(run show $M 0xE96EC4)"
has "show: bookmark" "$s4" 'bookmark: start here'
has "tag for imported comments" "$s2" 'tags: .*ida-comment'
f="$(run find $M --tag ida-comment)"
has "find --tag ida-comment" "$f" 'rmtest_format_wide'
q="$(run sql $M "select count(*) from annotations where tags like '%ida-comment%'")"
has "sql annotations table sees the comment records" "$q" '[0-9]'

# existing real name is kept without --force
run label $M 0x5D3C0 my_hand_label >/dev/null
o3="$(run import $M --from file "$FIX" --only names)"
has "existing label kept" "$o3" '1 kept \(existing name\)'
"$B" names $M resolve 0x5D3C0 2>&1 | grep -q my_hand_label && ok "hand label survives" || fail "hand label lost"
o4="$(run import $M --from file "$FIX" --only names --force)"
has "--force overwrites" "$o4" '1 overwritten'

# --only, and an edited comment propagates (stale block replaced)
sed 's/regular comment at +4/regular comment, EDITED/' "$FIX" > "$W/edited.json"
o5="$(run import $M --from file "$W/edited.json" --only comments)"
has "edited comment: 1 new block, 1 stale removed" "$o5" '1 note blocks new.*|1 stale blocks removed'
has "edited comment is shown" "$(run show $M 0x5A704)" 'regular comment, EDITED'
hasnt "old comment text gone" "$(run show $M 0x5A704)" 'regular comment at \+4'

# wrong build refused
sed 's/cbdd8448a87a433b0dffc0de47d06db7a18b4bf868b96b057135daa86790aba8/00000000a87a433b0dffc0de47d06db7a18b4bf868b96b057135daa86790aba8/' "$FIX" > "$W/wrong.json"
"$B" import $M --from file "$W/wrong.json" >/dev/null 2>"$W/wrong.err"; rc=$?
[ "$rc" = 5 ] && grep -q 'DIFFERENT file' "$W/wrong.err" && ok "database of another build refused (exit 5)" || fail "wrong build: exit $rc"
n1="$(wc -l < "$STORE")"; "$B" import $M --from file "$W/wrong.json" >/dev/null 2>&1; n2="$(wc -l < "$STORE")"
[ "$n1" = "$n2" ] && ok "refusal wrote nothing" || fail "refusal wrote records"
"$B" import $M --from file "$W/wrong.json" --force --dry-run >/dev/null 2>&1 && ok "--force accepts a mismatched build (dry-run)" || fail "--force dry-run"
# a different binary (the small PE) refuses the rtt database
SMALL="${RM_TEST_SMALLPE:-$HOME/.cache/reverseme-pkg/smoke/vcruntime140.dll}"
if [ -f "$SMALL" ]; then
  REVERSEME_DLL_ROOTS="$(dirname "$SMALL")" "$B" import "$(basename "$SMALL")" --from file "$FIX" --dry-run >/dev/null 2>"$W/wrongmod.err"; rc=$?
  [ "$rc" = 5 ] && ok "rtt database refused for another module (exit 5)" || fail "wrong module: exit $rc"
fi

# --json
j="$(run import $M --from file "$FIX" --json | sed -n '/^{/,$p')"
printf '%s' "$j" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["categories"]["names"]["unchanged"]==4; assert d["tool"]=="ida"; assert "reasons" in d' \
  && ok "--json is one valid document" || fail "--json"
# usage errors
"$B" import $M >/dev/null 2>&1; [ "$?" = 2 ] && ok "no --from: usage, exit 2" || fail "usage exit"
"$B" import $M --from bogus x >/dev/null 2>&1; [ "$?" != 0 ] && ok "unknown --from refused" || fail "unknown --from"
printf '{"format":"nope"}' > "$W/bad.json"; "$B" import $M --from file "$W/bad.json" >/dev/null 2>&1; [ "$?" = 2 ] && ok "a file that is not rm-import-v1: exit 2" || fail "bad format exit"
sc="$("$B" import-script ida | head -3)"; has "import-script ida prints the exporter" "$sc" 'ReverseMe exporter for IDA'
sg="$("$B" import-script ghidra | head -2)"; has "import-script ghidra prints the exporter" "$sg" 'ReverseMe exporter for Ghidra'
"$B" import-script ida --out "$W/ida_export.py" >/dev/null 2>&1 && python3 -c "import ast,sys; ast.parse(open('$W/ida_export.py').read())" && ok "embedded IDA exporter is valid Python" || fail "ida exporter syntax"
cmp -s <("$B" import-script ida) "$ROOT/tools/import/ida_export.py" && ok "embedded exporter == tools/import/ida_export.py" || fail "embedded exporter differs from the source"

PY="${REVERSEME_IDA_PYTHON:-$HOME/.cache/reverseme/idavenv/bin/python}"
IDADIR_="${REVERSEME_IDADIR:-$HOME/ida-pro-9.3}"
echo "== B. idalib"
if [ -f "$SMALL" ] && [ -x "$PY" ] && IDADIR="$IDADIR_" "$PY" -c 'import idapro' >/dev/null 2>&1; then
  export IDADIR="$IDADIR_" REVERSEME_IDADIR="$IDADIR_" REVERSEME_IDA_PYTHON="$PY"
  FX="$W/idafx"; mkdir -p "$W/trash"; [ -d "$FX" ] && mv "$FX" "$W/trash/idafx.$$.$RANDOM"; mkdir -p "$FX"
  if "$PY" "$ROOT/tests/import/make_ida_fixture.py" "$SMALL" "$FX" >"$W/fixture.log" 2>&1 && [ -f "$FX/$(basename "$SMALL").i64" ]; then
    ok "IDA fixture database built"
    SM="$(basename "$SMALL")"; export REVERSEME_DLL_ROOTS="$(dirname "$SMALL")"
    mv "$W/annot" "$W/trash/annot.b.$$.$RANDOM"; mkdir -p "$W/annot"
    h0="$(sha256sum "$FX/$SM.i64" | cut -c1-16)"
    # the default reader (no IDA needed) on the same database, in a store of its own: the same comments and bookmarks,
    # and a plain statement about the Hex-Rays edits it leaves behind
    mv "$W/annot" "$W/trash/annot.n.$$.$RANDOM"; mkdir -p "$W/annot"
    on="$(run import $SM --from ida "$FX/$SM.i64" --json)"
    jv "native: 684 names new" "$on" "c['names']['new']" 684
    jv "native: bookmarks" "$on" "(c['bookmarks']['in the database'], c['bookmarks']['imported'])" "(2, 2)"
    printf '%s' "$on" | grep -q 'NOT imported: your Hex-Rays edits' && ok "native: says the Hex-Rays edits stay behind" || fail "native: silent about Hex-Rays edits"
    has "native: function comment" "$(run show $SM 0x1010)" 'function comment: function comment on rm_widget_update'
    sn="$(run show $SM 0x1060)"
    has "native: anterior comment" "$sn" 'anterior comment: ; anterior comment line 1'
    has "native: posterior comment" "$sn" 'posterior comment: ; posterior comment line'
    has "native: repeatable function comment" "$sn" 'function repeatable comment: repeatable function comment on rm_widget_find'
    has "native: bookmark" "$(run show $SM 0x1090)" 'bookmark: bookmark on rm_plain_helper'
    has "native: bookmark after empty slots" "$(run show $SM 0x1014)" 'bookmark: bookmark in slot 5'
    mv "$W/annot" "$W/trash/annot.i.$$.$RANDOM"; mkdir -p "$W/annot"
    oi="$(run import $SM --from ida "$FX/$SM.i64" --idalib --json)"
    [ "$h0" = "$(sha256sum "$FX/$SM.i64" | cut -c1-16)" ] && ok "the .i64 was not modified (a copy was opened)" || fail ".i64 modified"
    jv "ida: 940 names, 684 new" "$oi" "(c['names']['in the database'], c['names']['new'])" "(940, 684)"
    jv "ida: user structs imported" "$oi" "c['types']['structs/unions in the database'] > 500" True
    jv "ida: 33 user prototypes" "$oi" "c['protos']['functions with a user prototype']" 33
    jv "ida: bookmark" "$oi" "(c['bookmarks']['in the database'], c['bookmarks']['imported'])" "(2, 2)"
    jv "ida: user local variable noted" "$oi" "c['locals']['local variables kept as notes (not applied)']" 1
    jv "ida: typed globals applied (the struct ones), 43 function-pointer slots not" "$oi" "(c['globals']['typed globals in the database'], c['globals']['new'])" "(45, 2)"
    st="$(run types $SM user-header)"
    has "ida: rm_widget layout (bitfield unit)" "$st" '_bits_1C'
    has "ida: rm_widget embeds rm_vec2" "$st" 'rm_vec2 pos'
    has "ida: union and enum typedef" "$st" 'union rm_value'
    sh="$(run show $SM 0x1010)"
    has "ida: local variable renamed in Hex-Rays" "$sh" 'local: my_local_counter'
    has "ida: function comment" "$sh" 'function comment: function comment on rm_widget_update'
    has "ida: prototype text" "$sh" 'proto: int __fastcall\(struct rm_widget \*w'
    has "ida: pseudocode comment" "$(run show $SM 0x1014)" 'pseudocode comment: pseudocode comment at f1\+4'
    has "ida: bookmark note" "$(run show $SM 0x1090)" 'bookmark: bookmark on rm_plain_helper'
    has "ida: anterior comment (2 lines)" "$(run show $SM 0x1060)" 'anterior comment: ; anterior comment line 1'
    has "ida: typed prototype in func" "$(run func $SM 0x1060 | head -3)" 'struct rm_widget \*__fastcall rm_widget_find\(struct rm_widget \*head, int id[,)]'
    oi2="$(run import $SM --from ida "$FX/$SM.i64" --idalib)"
    has "ida: re-import writes nothing" "$oi2" 'wrote 0 annotation record'
    # round trip: our names -> IDA script -> a fresh copy of the database -> export -> import: a no-op
    RT_RVA="$(grep -o 'rm_unnamed=0x[0-9A-F]*' "$W/fixture.log" | head -1 | cut -d= -f2)"
    run label $SM "$RT_RVA" rm_roundtrip_label >/dev/null
    run names $SM export --format ida-py --out "$W/apply_names.py" >/dev/null
    cp "$FX/$SM.i64" "$FX/rt.i64"
    "$PY" - "$FX/rt.i64" "$W/apply_names.py" "$W/rt.json" "$ROOT/tools/import/ida_export.py" >"$W/rt.log" 2>&1 <<'PYEOF'
import sys, runpy
import idapro
db, apply_py, out, exporter = sys.argv[1:5]
assert idapro.open_database(db, run_auto_analysis=False) == 0
exec(compile(open(apply_py).read(), apply_py, "exec"), {"__name__": "__main__"})
sys.argv = [exporter, "-o", out, "--only", "names"]
runpy.run_path(exporter, run_name="__main__")
PYEOF
    if [ -s "$W/rt.json" ]; then
      rt="$(run import $SM --from file "$W/rt.json" --only names --json)"
      jv "round trip: our name reached IDA and came back, nothing new / changed / kept" "$rt" "(c['names']['new'], c['names']['overwritten'], c['names']['kept (existing name)'], c['names']['unchanged'] > 600)" "(0, 0, 0, True)"
      printf '%s' "$rt" | grep -q '"records_written":0' && ok "round trip: nothing to write" || fail "round trip wrote records"
      "$B" names $SM resolve "$RT_RVA" 2>&1 | grep -q rm_roundtrip_label && ok "round trip: label still resolves" || fail "round trip label"
        else fail "round trip: the IDA side produced no file"; tail -5 "$W/rt.log"; fi
    # the GUI path: the same script run with no arguments inside an open database (File > Script file...)
    cp "$FX/$SM.i64" "$FX/gui.i64"
    "$PY" - "$FX/gui.i64" "$ROOT/tools/import/ida_export.py" >"$W/gui.log" 2>&1 <<'PYEOF'
import sys, runpy
import idapro
db, exporter = sys.argv[1:3]
assert idapro.open_database(db, run_auto_analysis=False) == 0
sys.argv = [exporter]
try:
    runpy.run_path(exporter, run_name="__main__")
except SystemExit:
    pass
PYEOF
    GJ="$(ls "$FX"/gui*.rm-import.json 2>/dev/null | head -1)"
    if [ -n "$GJ" ] && [ -s "$GJ" ]; then
      ok "GUI mode: the script wrote $(basename "$GJ") next to the database"
      og="$(run import $SM --from file "$GJ" --dry-run --json)"
      jv "GUI export imports like the idalib one (940 names, 33 user prototypes)" "$og" "(c['names']['in the database'], c['protos']['functions with a user prototype'])" "(940, 33)"
    else fail "GUI mode wrote no file"; tail -5 "$W/gui.log"; fi
  else
    fail "IDA fixture build"; tail -5 "$W/fixture.log"
  fi
else
  skip "B. idalib not available (set REVERSEME_IDA_PYTHON / REVERSEME_IDADIR, or provide $SMALL)"
fi

echo "== C. Ghidra"
GH="${REVERSEME_GHIDRA_HOME:-/opt/ghidra}"
if [ -x "$GH/support/analyzeHeadless" ] && command -v java >/dev/null 2>&1 && [ -f "$SMALL" ]; then
  SM="$(basename "$SMALL")"; export REVERSEME_DLL_ROOTS="$(dirname "$SMALL")" REVERSEME_GHIDRA_HOME="$GH"
  GP="$W/ghproj"; [ -d "$GP" ] && mv "$GP" "$W/trash/ghproj.$$.$RANDOM"; mkdir -p "$GP"
  LINK="${XDG_RUNTIME_DIR:-/tmp}/rm_import_test_$$"; ln -sfn "$GP" "$LINK"
  if "$GH/support/analyzeHeadless" "$LINK" rmtest -import "$SMALL" -noanalysis >"$W/ghimport.log" 2>&1; then
    mv "$W/annot" "$W/trash/annot.c.$$.$RANDOM"; mkdir -p "$W/annot"
    og="$(run import $SM --from ghidra "$GP/rmtest.gpr" "$SM" --dry-run --json)"
    jv "ghidra: names exported" "$og" "c['names']['in the database'] > 20" True
    jv "ghidra: functions exported" "$og" "c['funcs']['functions in the database'] > 100" True
    jv "ghidra: types exported" "$og" "c['types']['structs/unions in the database'] >= 0" True
    og2="$(run import $SM --from ghidra "$GP/rmtest.gpr" "$SM" --json)"
    printf '%s' "$og2" | grep -qE '"records_written":[1-9]' && ok "ghidra: import wrote records" || fail "ghidra import wrote nothing"
    og3="$(run import $SM --from ghidra "$GP/rmtest.gpr" "$SM" --json)"
    printf '%s' "$og3" | grep -q '"records_written":0' && ok "ghidra: re-import writes nothing" || fail "ghidra re-import wrote records"
    "$B" import $SM --from ghidra "$GP/rmtest.gpr" nosuchprogram >/dev/null 2>"$W/gherr"; [ "$?" = 3 ] && ok "ghidra: unknown program -> exit 3" || fail "ghidra unknown program exit"
  else
    fail "ghidra project import"; tail -5 "$W/ghimport.log"
  fi
  rm_link="$LINK"; [ -L "$rm_link" ] && unlink "$rm_link"
else
  skip "C. Ghidra (analyzeHeadless, java) not available"
fi

echo "import.sh: $PASS ok, $FAIL failed, $SKIP skipped"
exit "$FAIL"
