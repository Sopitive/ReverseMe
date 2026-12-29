#!/usr/bin/env bash
# tests/code.sh [path/to/reverseme] -- `reverseme code` (index / search / symbols / refs / stats) and the
# `code` schema attached to `reverseme sql` (docs/release/SQL.md, "Searching code"):
#   0. the binary: FTS5 compiled in, no GLIBC_2.28 symbol (the glibc >= 2.27 rule)
#   1. indexing tests/code/ (C, C++, C#, Rust, Python, JS, Java, Go, shell, Markdown, CMake): file and
#      language counts, symbols per language, .gitignore + --exclude, binary / big-file skips, --max-files
#   2. incremental: nothing changed -> nothing indexed; an edit -> 1 changed; a delete -> 1 removed; --prune
#   3. search: ranking, phrase, NEAR, prefix, path: column, --lang, --json, --context, invalid-FTS fallback
#   4. symbols / refs
#   5. decompiled functions (a synthetic decompile-all tree for real functions of reach_tag_test.exe):
#      ingest, incremental, search, and the JOIN with functions / callers_v in `sql`; read-only enforcement
#   6. (when present) the real thing: this source tree and the haloreach.dll decompile, timings printed
# NEVER touches the real store or cache: everything is under $RM_TEST_SCRATCH (default
# ~/.cache/reverseme-askcode/test-code); reach_tag_test.exe as in tests/sql.sh ($RM_TEST_RTT, else the
# source store's dllpaths.txt).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
FAIL=0; PASS=0
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; PASS=$((PASS + 1)); }
eq()   { local what="$1" a="$2" b="$3"; if [ "$a" = "$b" ]; then ok "$what ($a)"; else fail "$what: '$a' != '$b'"; fi; }
has()  { local what="$1" hay="$2" needle="$3"; if printf '%s' "$hay" | grep -qF -- "$needle"; then ok "$what"; else fail "$what: no '$needle' in: $(printf '%s' "$hay" | head -c 300)"; fi; }
hasnt(){ local what="$1" hay="$2" needle="$3"; if printf '%s' "$hay" | grep -qF -- "$needle"; then fail "$what: unexpected '$needle'"; else ok "$what"; fi; }

SRC="${RM_SRC_ROOT:-${REVERSEME_ROOT:-}}"
for c in "$SRC" "$ROOT" "$HOME/repos/reverseme"; do [ -n "$c" ] && [ -d "$c/.reverseme/annotations" ] && { SRC="$c"; break; }; done
RTT="${RM_TEST_RTT:-}"
[ -f "$RTT" ] || RTT="$(awk -F'\t' '$1=="reach_tag_test.exe"{print $2}' "$SRC/.reverseme/dllpaths.txt" 2>/dev/null | head -1)"

W="${RM_TEST_SCRATCH:-$HOME/.cache/reverseme-askcode/test-code}"
S="$W/store"; A="$W/annot"; TRASH="$W/trash"; F="$W/fixture"
mkdir -p "$S/.reverseme" "$A" "$W/cache" "$W/tmp" "$TRASH"
[ -d "$F" ] && mv "$F" "$TRASH/fixture.$(date +%s%N)"
for f in code.sqlite noignore.sqlite; do [ -f "$W/$f" ] && mv "$W/$f" "$TRASH/$f.$(date +%s%N)"; done
cp -r "$ROOT/tests/code" "$F"
if [ -f "$RTT" ]; then
  printf 'reach_tag_test.exe\t%s\n' "$RTT" > "$S/.reverseme/dllpaths.txt"
  SHA="$(sha256sum "$RTT" | cut -c1-16)"; cp "$SRC/.reverseme/annotations/$SHA.jsonl" "$A/" 2>/dev/null || : > "$A/$SHA.jsonl"
fi
export REVERSEME_ROOT="$S" REVERSEME_ANNOT_DIR="$A" REVERSEME_CACHE_DIR="$W/cache" REVERSEME_CODE_DB="$W/code.sqlite" REVERSEME_NO_PREFETCH=1 REVERSEME_QUIET_NAMES=1
unset REVERSEME_PROFILE REVERSEME_DLL_ROOTS
secs() { python3 -c "print(round(($2 - $1) / 1e9, ${3:-1}))"; }
cs() { "$B" code "$@" 2> "$W/tmp/err"; }    # stdout; stderr kept in $W/tmp/err

# ---- 0. the binary -----------------------------------------------------------------------------------------
if command -v objdump > /dev/null 2>&1 && file "$B" 2> /dev/null | grep -q ELF; then
  [ -z "$(objdump -T "$B" 2> /dev/null | grep GLIBC_2.28)" ] && ok "no GLIBC_2.28 symbol in the binary" || fail "GLIBC_2.28 symbols: $(objdump -T "$B" | grep GLIBC_2.28 | head -3)"
fi
# generated files the walker must skip, added after the copy
printf 'int bin\0ary;\n' > "$F/src/binary.c"
python3 - "$F/src/big.c" <<'PY'
import sys
open(sys.argv[1], "w").write("int big_marker;\n" + "// padding line of the big file to pass the byte limit\n" * 4000)
PY
# the fixtures the walker must skip are git-ignored by tests/code/.gitignore itself, so they are generated here
echo "int ignored_marker_function(void) { return 1; }" > "$F/ignored.c"
mkdir -p "$F/skipdir"; echo "int skipdir_marker_function(void) { return 2; }" > "$F/skipdir/skip.c"
echo "tmp ignored: tmpmarkerword" > "$F/drop.tmp"; echo "tmp kept: keepmarkerword" > "$F/keep.tmp"
echo "unknown extension, only with --all-text: oddextmarker" > "$F/notes.zzz"

# ---- 1. indexing -----------------------------------------------------------------------------------------------
OUT="$(cs index "$F" --max-bytes 20000)"
has "index prints a summary" "$OUT" "// code index: 1 root(s)"
has "FTS5 is compiled in (the index was created)" "$OUT" "code.sqlite"
has "skipped: binary file counted" "$OUT" "1 binary"
has "skipped: the big file counted" "$OUT" "1 over 20000 bytes"
R() { "$B" code stats --json 2> /dev/null; }
eq "files indexed (10 source + README + CMakeLists; ignored, binary, big, unknown-ext excluded)" "$(R | python3 -c 'import json,sys; print(json.load(sys.stdin)["files"])')" "12"
STATS="$(cs stats)"
for l in c cpp csharp rust python js java go shell md cmake; do has "language $l indexed" "$STATS" "  $l "; done
SYM="$(cs symbols '' --limit 500)"
chk() { has "symbol: $1" "$SYM" "$1"; }
chk "src/widget.c:3  macro     WIDGET_MAX"; chk "widget_cb"; chk "widget_kind"; chk "kWidgetLimit"; chk "widget_create"; chk "widget_destroy"
chk "game::Engine::Reset"; chk "game::Engine::Tick"; chk "game::Clamp"; chk "RunEngineFixture"; chk "game::Config"
chk "Fixture.Net::PacketParser::Accept"; chk "IPacketSink"; chk "Inventory::add"; chk "free_function_rust"; chk "Describe"
chk "Scheduler::submit"; chk "helper_python"; chk "renderFrame"; chk "computeScore"; chk "Player::move"; chk "Main::compute"; chk "Server::Listen"
chk "NewServer"; chk "build_all"; chk "clean_all"; chk "fixture_helper"
has "markdown headings nest" "$SYM" "Fixture project::Building"
hasnt "a heading inside a code fence is not a heading" "$SYM" "not a heading inside a fence"
hasnt ".gitignore: ignored.c" "$(cs search ignored_marker_function --in source)" "ignored.c"
REVERSEME_CODE_DB="$W/noignore.sqlite" "$B" code index "$F" --no-ignore > /dev/null 2>&1
has "--no-ignore indexes the ignored file (positive control for the .gitignore checks)" "$(REVERSEME_CODE_DB="$W/noignore.sqlite" "$B" code search ignored_marker_function 2> /dev/null)" "ignored.c"
hasnt ".gitignore: skipdir/" "$(cs search skipdir_marker_function --in source)" "skip.c"
has "engine.h is C++ (sniffed from its content)" "$(cs stats)" "cpp"
eq "a header with namespace/class is language cpp" "$("$B" code search 'Twice' --in source --json 2> /dev/null | python3 -c 'import json,sys; print([h["lang"] for h in json.load(sys.stdin) if h["path"].endswith("engine.h")][0])')" "cpp"
cs index "$F" --all-text --max-bytes 20000 > /dev/null
has "--all-text indexes unknown extensions" "$(cs search oddextmarker)" "notes.zzz"
hasnt "--all-text still honours .gitignore (drop.tmp)" "$(cs search tmpmarkerword)" "drop.tmp"
has "!keep.tmp re-includes" "$(cs search keepmarkerword)" "keep.tmp"
cs index "$F" --exclude 'src/*.go' --exclude 'README.md' --prune --max-bytes 20000 > /dev/null
hasnt "--exclude + --prune drops the files" "$(cs search 'Listen OR zanzibar')" "server.go"
cs index "$F" --max-bytes 20000 > /dev/null          # back to the full set (restores the excluded files)
has "re-index brings the excluded files back" "$(cs search zanzibar)" "README.md"
OUT="$(cs index "$F" --max-files 3 --prune --max-bytes 20000 2>&1)"; has "--max-files is a hard cap and says so" "$(cat "$W/tmp/err")" "stopped at --max-files 3"
cs index "$F" --max-bytes 20000 > /dev/null

# ---- 2. incremental ---------------------------------------------------------------------------------------------
OUT="$(cs index "$F" --max-bytes 20000)"
has "nothing changed: 0 new, 0 changed" "$OUT" "0 new, 0 changed"
sleep 1; printf '\nint widget_added_later(void) { return 7; }\n' >> "$F/src/widget.c"
OUT="$(cs index "$F" --max-bytes 20000)"; has "one edit: 1 changed" "$OUT" "0 new, 1 changed"
has "the new function is searchable" "$(cs search widget_added_later)" "widget.c"
has "and is a symbol" "$(cs symbols widget_added_later)" "function"
mv "$F/src/run.sh" "$TRASH/run.sh.$(date +%s%N)"
OUT="$(cs index "$F" --max-bytes 20000)"; has "a deleted file is dropped (1 removed)" "$OUT" "1 removed"
hasnt "and is gone from search" "$(cs search build_all)" "run.sh"
touch "$F/src/lib.rs"; OUT="$(cs index "$F" --max-bytes 20000)"; has "touch only: still 0 changed" "$OUT" "0 new, 0 changed"

# ---- 3. search ---------------------------------------------------------------------------------------------------------
top() { cs search "$@" --limit 1 | head -1; }
has "unique word ranks its file first" "$(top zanzibar)" "README.md"
has "phrase" "$(top '"engine fixture"')" "engine.cpp"
has "NEAR" "$(top 'NEAR(table id, 6)' --in source)" "widget.c"
has "prefix" "$(top 'widget_cre*' --in source)" "widget.c"
has "path: column filter" "$(top 'path:engine AND Tick')" "engine.cpp"
has "AND/NOT" "$(top 'Clamp NOT widget')" "engine.cpp"
has "--lang filters" "$(top 'return' --lang python)" "util.py"
hasnt "--lang excludes the rest" "$(cs search 'return' --lang python --limit 50)" "widget.c"
has "--json is an array of hits" "$(cs search zanzibar --json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d[0]["in"], d[0]["path"].split("/")[-1])')" "source README.md"
OUT="$(cs search 'snprintf' --context 1 --limit 1)"; has "--context prints numbered lines" "$OUT" "  snprintf(table[id].name"
has "--context marks the hit line" "$OUT" ">"
OUT="$(cs search 'foo.bar(' --limit 1)"; has "invalid FTS5 falls back to a literal AND" "$(cat "$W/tmp/err")" "searching the words as a literal AND"
eq "identifier with underscores is one word" "$(cs search 'kWidgetLimit' --json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')" "1"
eq "0x40 style hex words are words" "$(printf 'x = 0x40;\n' > "$F/src/hex.c"; cs index "$F" --max-bytes 20000 > /dev/null; cs search '0x40' --json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')" "1"

# ---- 4. symbols / refs ------------------------------------------------------------------------------------------------
eq "symbols --exact" "$(cs symbols widget_create --exact | grep -c widget_create)" "1"
has "symbols --kind" "$(cs symbols Engine --kind class)" "class     game::Engine"
has "symbols Class::method" "$(cs symbols 'Engine::Reset')" "game::Engine::Reset"
has "symbols wildcard" "$(cs symbols 'widget_*' --kind function)" "widget_destroy"
has "symbols --lang" "$(cs symbols compute --lang java)" "Main::compute"
has "refs finds uses with their lines" "$(cs refs WIDGET_MAX)" "char name[WIDGET_MAX];"
has "refs in another language" "$(cs refs LIMIT_VALUE)" "return n * LIMIT_VALUE"
eq "refs --json" "$(cs refs WIDGET_MAX --json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)) >= 3)')" "True"

# ---- 5. decompiled functions and the JOIN in sql -------------------------------------------------------------------------
if [ -f "$RTT" ]; then
  M=reach_tag_test.exe; "$B" db $M > /dev/null 2>&1 || fail "db $M"
  q() { "$B" sql $M -q --csv --raw "$@" 2> "$W/tmp/sql.err" | tail -n +2; }
  R1="$(q "SELECT f.rva FROM functions f WHERE f.size > 60 AND f.in_index = 1 AND NOT EXISTS (SELECT 1 FROM xrefs x WHERE x.dst = f.rva AND x.kind <> 'data_read' AND x.kind <> 'data_write') AND f.rva NOT IN (SELECT rva FROM exports WHERE rva IS NOT NULL) ORDER BY f.rva LIMIT 1")"
  R2="$(q "SELECT dst FROM xrefs WHERE kind = 'call' GROUP BY dst ORDER BY count(*) DESC LIMIT 1")"
  R3="$(q "SELECT rva FROM functions WHERE size > 60 AND in_index = 1 AND rva NOT IN ($R1, $R2) ORDER BY rva LIMIT 1")"
  T="$W/emit"; mkdir -p "$T/fn"
  hex8() { printf '%08x' "$1"; }
  printf 'int __fastcall thrower_no_callers(void *a1)\n{\n  if ( !a1 )\n    _CxxThrowException(0, 0);\n  return __readgsqword(0x58) == 0x40;\n}\n' > "$T/fn/$(hex8 $R1).c"
  printf 'int __fastcall thrower_with_callers(void)\n{\n  _CxxThrowException(1, 1);\n  return 0;\n}\n' > "$T/fn/$(hex8 $R2).c"
  printf 'int __fastcall plain_function(int a1)\n{\n  return a1 + sub_180001250(a1) * 0x40;\n}\n' > "$T/fn/$(hex8 $R3).c"
  printf '{"rva":"0x%X","name":"thrower_no_callers"}\n{"rva":"0x%X","name":"thrower_with_callers"}\n{"rva":"0x%X","name":"plain_function"}\n' $R1 $R2 $R3 > "$T/manifest.jsonl"
  printf '{"module":"reach_tag_test.exe","pe":"%s","base":"0x140000000","functions":3,"sample":0}\n' "$RTT" > "$T/meta.json"
  OUT="$(cs index --decompiled "$T")"; has "decompiled tree ingested" "$OUT" "3 function(s) new/changed, 0 unchanged"
  OUT="$(cs index --decompiled "$T")"; has "decompiled: second run skips them" "$OUT" "0 function(s) new/changed, 3 unchanged"
  has "search --in decompiled" "$(cs search '_CxxThrowException' --in decompiled)" "thrower_with_callers"
  has "decompiled hit prints module+rva" "$(cs search 'plain_function' --in decompiled)" "reach_tag_test.exe+0x$(printf '%X' $R3)"
  has "AND of a call and a constant" "$(cs search 'sub_180001250 AND 0x40' --in decompiled)" "plain_function"
  hasnt "AND excludes" "$(cs search 'sub_180001250 AND 0x40' --in decompiled)" "thrower"
  eq "refs --in decompiled" "$(cs refs _CxxThrowException --in decompiled | grep -c '\[decompiled')" "2"
  JOIN="SELECT f.rva FROM functions f JOIN fn_text t ON t.rva = f.rva WHERE t.id IN (SELECT rowid FROM code.fn_fts WHERE fn_fts MATCH '_CxxThrowException') AND NOT EXISTS (SELECT 1 FROM callers_v c WHERE c.func = f.rva) ORDER BY f.rva"
  eq "JOIN: functions whose text mentions _CxxThrowException and that nothing calls" "$(q "$JOIN")" "$R1"
  eq "fn_text view is this module's rows" "$(q "SELECT count(*) FROM fn_text")" "3"
  eq "code_files view = the index" "$(q "SELECT count(*) FROM code_files")" "$("$B" code stats --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["files"])')"
  eq "FTS query from SQL ranks with bm25" "$(q "SELECT count(*) FROM code.code_fts WHERE code_fts MATCH 'zanzibar'")" "1"
  eq "JOIN source lines x binary: a LIKE over code_lines" "$(q "SELECT count(*) FROM code_lines WHERE text LIKE '%WIDGET_MAX%'")" "$(cs refs WIDGET_MAX --limit 500 | grep -c ':')"
  "$B" sql $M -q "INSERT INTO code.code_files(path) VALUES('x')" > /dev/null 2>&1; [ $? -ne 0 ] && ok "the attached code index is read-only" || fail "INSERT into code.* succeeded"
  "$B" sql $M -q "ATTACH '$W/x.sqlite' AS evil" > /dev/null 2>&1; [ $? -ne 0 ] && ok "ATTACH from a query is refused" || fail "ATTACH accepted"
  eq "--no-code attaches nothing" "$("$B" sql $M -q --no-code --csv "SELECT count(*) FROM sqlite_temp_master WHERE name='fn_text'" 2> /dev/null | tail -1)" "0"
  printf 'int __fastcall thrower_no_callers(void *a1)\n{\n  return 1;\n}\n' > "$T/fn/$(hex8 $R1).c"; rm_t="$T/fn/$(hex8 $R3).c"; mv "$rm_t" "$TRASH/gone.c.$(date +%s%N)"
  OUT="$(cs index --decompiled "$T")"; has "decompiled: 1 changed, 1 unchanged, 1 removed" "$OUT" "1 function(s) new/changed, 1 unchanged, 1 removed"
  eq "the changed function no longer matches" "$(q "$JOIN")" ""
else
  echo "skip  section 5: reach_tag_test.exe not found (set RM_TEST_RTT)"
fi

# ---- 6. the real thing (timings printed for the record) -------------------------------------------------------------------
REAL="$W/real.sqlite"; [ -f "$REAL" ] && mv "$REAL" "$TRASH/real.$(date +%s%N).sqlite"
t0=$(date +%s%N); OUT="$(REVERSEME_CODE_DB="$REAL" "$B" code index "$ROOT/src" "$ROOT/docs" "$ROOT/tests" 2> /dev/null)"; t1=$(date +%s%N)
FILES="$(printf '%s' "$OUT" | sed -n 's/.*files: \([0-9,]*\) seen.*/\1/p')"
[ -n "$FILES" ] && ok "this source tree: $FILES files in $(secs $t0 $t1) s, $(printf '%s' "$OUT" | sed -n 's/.*is \([0-9.]* MB\).*/\1/p')" || fail "index of the source tree: $OUT"
has "find a definition in this repository" "$(REVERSEME_CODE_DB="$REAL" "$B" code symbols RunClassify 2> /dev/null)" "RunClassify"
HR="${RM_HR_DECOMP:-$HOME/.cache/reverseme-dcright/hr.plain}"
if [ -d "$HR/fn" ]; then
  t0=$(date +%s%N); OUT="$(REVERSEME_CODE_DB="$REAL" "$B" code index --decompiled "$HR" -q 2> /dev/null)"; t1=$(date +%s%N)
  ok "haloreach decompile: $(printf '%s' "$OUT" | sed -n 's|.*decompiled \(.*\): \([0-9]*\) function.*|\2 functions|p') in $(secs $t0 $t1) s"
  t0=$(date +%s%N); N="$(REVERSEME_CODE_DB="$REAL" "$B" code search '__readgsqword' --in decompiled --limit 1000 --json 2> /dev/null | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')"; t1=$(date +%s%N)
  ok "search __readgsqword in the haloreach decompile: $N hits (limit 1000) in $(secs $t0 $t1 3) s"
fi
echo; echo "code: $PASS passed, $FAIL failed"; [ "$FAIL" -eq 0 ]
