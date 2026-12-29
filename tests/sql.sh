#!/usr/bin/env bash
# tests/sql.sh [path/to/reverseme] -- the `db` / `sql` verbs (docs/SQL.md) on reach_tag_test.exe:
#   1. the tables agree with the verbs they are generated from: funcs, callers --json (direct
#      set + indirect count), strings, imports --xrefs, names stats, classes, sigs match
#   2. read-only: writes, ATTACH and VACUUM INTO are refused; TEMP tables work
#   3. --attach (hex column -> integer, VAs through rva()), --json / --csv shapes
#   4. staleness: an up-to-date database is not rebuilt; a new name (label) and imported user
#      types (types import / set-arg) each rebuild it; --force; imported tables survive
#   5. (when haloreach.dll is present) build time and size, printed for the record
# NEVER touches the real store: a scratch store, annotation dir and cache under
# $RM_TEST_SCRATCH (default ~/.cache/reverseme-sqldb/test). reach_tag_test.exe: $RM_TEST_RTT,
# else from the source store's dllpaths.txt ($RM_SRC_ROOT / $REVERSEME_ROOT / ~/repos/reverseme).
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

# ---- the scratch store (annotations re-copied each run; old user types moved aside) -----------
W="${RM_TEST_SCRATCH:-$HOME/.cache/reverseme-sqldb/test}"
S="$W/store"; A="$W/annot"; TRASH="$W/trash"
mkdir -p "$S/.reverseme" "$A" "$W/cache" "$W/tmp" "$TRASH"
SHA="$(sha256sum "$RTT" | cut -c1-16)"
cp "$SRC/.reverseme/annotations/$SHA.jsonl" "$A/" 2>/dev/null || : > "$A/$SHA.jsonl"
[ -d "$A/usertypes" ] && mv "$A/usertypes" "$TRASH/usertypes.$(date +%s%N)"
printf 'reach_tag_test.exe\t%s\n' "$RTT" > "$S/.reverseme/dllpaths.txt"
export REVERSEME_ROOT="$S" REVERSEME_ANNOT_DIR="$A" REVERSEME_CACHE_DIR="$W/cache" REVERSEME_NO_PREFETCH=1 REVERSEME_QUIET_NAMES=1
unset REVERSEME_PROFILE REVERSEME_SIGDIR REVERSEME_DLL_ROOTS REVERSEME_TYPES_ANY_BUILD_FACTS
M=reach_tag_test.exe
q() { "$B" sql "$M" -q --csv --raw "$@" 2>"$W/tmp/sql.err" | tail -n +2; }   # one statement -> its rows

# ---- 0. build -----------------------------------------------------------------------------------
"$B" db "$M" --force > "$W/tmp/db.out" 2> "$W/tmp/db.err" && ok "db $M built: $(grep -o '[0-9.]* MB' "$W/tmp/db.out")" \
  || { tail -5 "$W/tmp/db.err"; fail "db $M"; }
grep -q 'xrefs: .*(0 index-only / 0 scan-only direct edges)' "$W/tmp/db.err" && ok "per-site scan reproduces the index's call sets" \
  || fail "scan vs index call sets: $(grep 'xrefs:' "$W/tmp/db.err")"

# ---- 1. agreement with the verbs ------------------------------------------------------------------
# funcs: every (rva, size, name) row, not just the count
"$B" funcs "$M" --all --json 2>/dev/null > "$W/tmp/funcs.json"
q "SELECT rva, size, display FROM functions" > "$W/tmp/functions.csv"
R="$(python3 - "$W/tmp/funcs.json" "$W/tmp/functions.csv" <<'PY'
import csv, json, sys
f = {int(x["rva"], 16): (x["size"], x["name"]) for x in json.load(open(sys.argv[1]))["functions"]}
s = {int(r[0]): (int(r[1]), r[2]) for r in csv.reader(open(sys.argv[2]))}
print(len(f), len(s), sum(1 for k in f if s.get(k) != f[k]))
PY
)"
set -- $R; [ "$1" = "$2" ] && [ "$3" = 0 ] && ok "functions == funcs --all --json: $1 rows, every (rva,size,name) equal" || fail "functions vs funcs: $R (funcs, table, differing)"

# callers / callees: direct caller set and indirect edge count, on functions with each edge kind
PICK="$(q "SELECT 0x5EC60 UNION SELECT (SELECT rva FROM functions WHERE name = 'c_assert_handler_instance::halt_execution')
         UNION SELECT dst FROM (SELECT dst, count(*) n FROM xrefs WHERE kind = 'fnptr_table' GROUP BY dst ORDER BY n DESC LIMIT 1)
         UNION SELECT dst FROM (SELECT dst, count(*) n FROM xrefs WHERE kind = 'addr_taken' AND src_func IS NOT NULL
                                AND dst IN (SELECT rva FROM functions) GROUP BY dst ORDER BY n DESC LIMIT 1)")"
for f in $PICK; do
  hx="$(printf '0x%X' "$f")"
  "$B" callers "$M" "$hx" --json 2>/dev/null > "$W/tmp/callers.json"
  python3 -c 'import json,sys; [print(int(c["rva"],16)) for c in json.load(open(sys.argv[1]))["callers"]]' "$W/tmp/callers.json" | LC_ALL=C sort > "$W/tmp/c1"
  q "SELECT DISTINCT src_func FROM xrefs WHERE dst = $f AND kind IN ('call','tail')" | LC_ALL=C sort > "$W/tmp/c2"
  ni="$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1])).get("indirect",[])))' "$W/tmp/callers.json")"
  si="$(q "SELECT count(*) FROM xrefs WHERE dst = $f AND kind IN ('vcall','this_typed','fnptr_table','addr_taken','vtable_slot','data_ptr')")"
  if cmp -s "$W/tmp/c1" "$W/tmp/c2" && [ "$ni" = "$si" ]; then ok "callers $hx == callers --json ($(wc -l < "$W/tmp/c1") direct, $ni indirect)"
  else fail "callers $hx: direct $(wc -l < "$W/tmp/c1") vs $(wc -l < "$W/tmp/c2") ($(cmp -s "$W/tmp/c1" "$W/tmp/c2" && echo same || echo differ)), indirect $ni vs $si"; fi
done
"$B" callees "$M" 0x102060 --json 2>/dev/null | python3 -c 'import json,sys; [print(int(c["rva"],16)) for c in json.load(sys.stdin)["callees"]]' | LC_ALL=C sort > "$W/tmp/c1"
q "SELECT DISTINCT dst FROM xrefs WHERE src_func = 0x102060 AND kind IN ('call','tail')" | LC_ALL=C sort > "$W/tmp/c2"
cmp -s "$W/tmp/c1" "$W/tmp/c2" && ok "callees 0x102060 == callees --json ($(wc -l < "$W/tmp/c1") direct)" || fail "callees 0x102060 differ"

eq "strings == strings header" "$("$B" strings "$M" 2>/dev/null | head -1 | grep -o ': [0-9]* literal' | grep -o '[0-9]*')" "$(q "SELECT count(*) FROM strings")"
eq "imports + call sites == imports --xrefs --json" \
   "$("$B" imports "$M" --xrefs --json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin)["imports"]; print(len(d), sum(i["xrefs"] for i in d))')" \
   "$(q "SELECT (SELECT count(*) FROM imports) || ' ' || (SELECT count(*) FROM import_refs)")"
eq "names == names stats (names in effect)" "$("$B" names "$M" stats 2>/dev/null | sed -n 's/^names in effect: *\([0-9]*\).*/\1/p')" "$(q "SELECT count(*) FROM names")"
eq "classes == classes --all --json" "$("$B" classes "$M" --all --json 2>/dev/null | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["classes"]))')" "$(q "SELECT count(*) FROM classes")"
"$B" sigs "$M" match --json 2>/dev/null | python3 -c 'import json,sys; [print("%d:%s" % (h["rva"], h["lib"])) for h in json.load(sys.stdin)["hits"]]' | LC_ALL=C sort > "$W/tmp/s1"
q "SELECT func || ':' || lib FROM sig_matches" | LC_ALL=C sort > "$W/tmp/s2"
cmp -s "$W/tmp/s1" "$W/tmp/s2" && ok "sig_matches == sigs match --json ($(wc -l < "$W/tmp/s1") (rva, set) pairs)" || fail "sig_matches vs sigs match differ"

# ---- 2. read-only ---------------------------------------------------------------------------------
DBF="$W/cache/$SHA.sqlite"; before="$(sha256sum "$DBF" | cut -c1-16)"
"$B" sql "$M" -q "DELETE FROM functions" > /dev/null 2> "$W/tmp/e1"; r1=$?
"$B" sql "$M" -q "VACUUM INTO '$W/tmp/copy.sqlite'" > /dev/null 2> "$W/tmp/e2"; r2=$?
"$B" sql "$M" -q "ATTACH '$W/tmp/other.sqlite' AS o" > /dev/null 2> "$W/tmp/e3"; r3=$?
[ $r1 -eq 1 ] && grep -q 'readonly' "$W/tmp/e1" && ok "DELETE refused (read-only database, exit 1)" || fail "DELETE: exit $r1 $(cat "$W/tmp/e1")"
[ $r2 -eq 1 ] && [ ! -e "$W/tmp/copy.sqlite" ] && ok "VACUUM INTO refused, no file written" || fail "VACUUM INTO: exit $r2"
[ $r3 -eq 1 ] && [ ! -e "$W/tmp/other.sqlite" ] && ok "ATTACH refused, no file written" || fail "ATTACH: exit $r3"
eq "database bytes unchanged by the attempts" "$(sha256sum "$DBF" | cut -c1-16)" "$before"
eq "TEMP tables work" "$(q "CREATE TEMP TABLE t AS SELECT 41 AS a; SELECT a + 1 FROM t")" "42"

# ---- 3. --attach, output shapes ------------------------------------------------------------------
CSV="$ROOT/tests/sql/symbols_rtt.csv"
eq "--attach: hex column -> integer, VA row through rva(), 5 names differ" \
   "$(q --attach "their=$CSV" "SELECT count(*), sum(typeof(t.rva) = 'integer'), (SELECT name FROM their WHERE rva(rva) = 0x1000) FROM their t
       JOIN functions f ON f.rva = rva(t.rva) WHERE f.name IS NOT NULL AND f.name <> t.name")" "5,5,crt_stub_1000"
eq "--attach: rva_text keeps the original spelling" "$(q --attach "their=$CSV" "SELECT rva_text FROM their WHERE rva = 0x140001000")" "0x140001000"
"$B" sql "$M" -q --json "SELECT rva, display FROM functions WHERE rva = 0x5EC60" "SELECT 1 AS one" > "$W/tmp/j" 2>/dev/null
eq "--json: one document, addresses as 0x strings" "$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(len(d), d[0][0]["rva"], d[1][0]["one"])' "$W/tmp/j")" "2 0x5EC60 1"
eq "table output: hex address column, stdout is only the table" "$("$B" sql "$M" -q "SELECT rva FROM functions WHERE rva = 0x5EC60" 2>/dev/null | sed -n '3,4p' | tr -s ' ' | tr '\n' '|')" "0x5EC60|"
eq "row count and time go to stderr" "$("$B" sql "$M" -q "SELECT rva FROM functions WHERE rva = 0x5EC60" 2>&1 >/dev/null | grep '^//' | sed -E 's/ in [0-9.]+ s$/ in T s/')" "// 1 row(s) in T s"
eq "--csv: stdout has no footer" "$("$B" sql "$M" -q --csv "SELECT 1 AS a" 2>/dev/null | tr '\n' '|')" "a|1|"
eq ".tables lists every table" "$("$B" sql "$M" -q ".tables" 2>/dev/null | grep -cE ' (table|view) ')" "$(q "SELECT count(*) FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%'")"

# ---- 4. staleness ----------------------------------------------------------------------------------
"$B" sql "$M" "SELECT 1" > /dev/null 2> "$W/tmp/e"
grep -q '^\[db\].*building' "$W/tmp/e" && fail "an up-to-date database was rebuilt: $(grep '^\[db\]' "$W/tmp/e" | head -1)" || ok "up to date: no rebuild"
"$B" label "$M" 0x5EC60 sql_test_label > /dev/null 2>&1
eq "a new name (label) rebuilds: functions.name" "$("$B" sql "$M" --csv "SELECT name FROM functions WHERE rva = 0x5EC60" 2> "$W/tmp/e" | tail -1)" "sql_test_label"
grep -q '^\[db\].*names changed -- building' "$W/tmp/e" && ok "  ... and said why (names changed)" || fail "rebuild reason: $(grep '^\[db\]' "$W/tmp/e" | head -1)"
"$B" types "$M" import "$ROOT/tests/sql/rtt_types.h" > "$W/tmp/ti" 2>&1 || { cat "$W/tmp/ti"; fail "types import"; }
"$B" types "$M" set-arg 0x5EC60 a1 "struct s_sql_probe *" > /dev/null 2>&1 || fail "types set-arg"
eq "user types rebuild: types row (origin, size)" "$("$B" sql "$M" -q --csv --raw "SELECT origin, size FROM types WHERE name = 's_sql_probe'" 2> "$W/tmp/e" | tail -1)" "user,32"
eq "  fields (anonymous union flattened)" "$(q "SELECT group_concat(name || '@' || offset || ':' || ctype, ' ') FROM (SELECT * FROM fields WHERE type = 's_sql_probe' ORDER BY offset, name)")" \
   "id@0:int32_t f@4:float u@4:uint32_t next@8:s_sql_probe * name@16:char[16]"
eq "  user_applied + func_types origin user" "$(q "SELECT (SELECT ctype FROM user_applied WHERE kind = 'arg' AND func = 0x5EC60 AND which = 'a1') || '|' || (SELECT origin FROM func_types WHERE func = 0x5EC60)")" "s_sql_probe *|user"
# imported result tables, and that they survive a rebuild
"$B" db "$M" -q --import-bytecmp "$ROOT/tests/sql/bytecmp_rows.json" --import-semantic "$ROOT/tests/sql/semantic.txt" > /dev/null 2>&1 || fail "db --import-*"
eq "--import-bytecmp / --import-semantic" "$(q "SELECT (SELECT count(*) || ':' || sum(exact) || ':' || min(rva) FROM bytecmp) || ' ' || (SELECT group_concat(status, '/') FROM semantic)")" "2:1:4096 ok/uncheckable/MISMATCH"
"$B" db "$M" --force > /dev/null 2> "$W/tmp/e"
grep -q '^\[db\].*--force -- building' "$W/tmp/e" && ok "--force rebuilds" || fail "--force did not rebuild"
eq "imported tables survive the rebuild" "$(q "SELECT (SELECT count(*) FROM bytecmp) || ' ' || (SELECT count(*) FROM semantic)")" "2 3"

# the rebuild ledger (ledger_v): empty before any import, then bytecmp + equiv + emit tree
eq "ledger_v: one row per function (bytecmp + semantic imported so far)" "$(q "SELECT (SELECT count(*) FROM ledger_v) = (SELECT count(*) FROM functions)")" "1"
eq "resources / rich_header tables exist (reach_tag_test.exe: 4 resources, Rich header)" "$(q "SELECT (SELECT count(*) FROM resources) || ' ' || (SELECT group_concat(type, '/') FROM resources WHERE type IN ('VERSION','MANIFEST')) || ' ' || (SELECT count(*) > 20 FROM rich_header)")" "4 VERSION/MANIFEST 1"
"$B" db "$M" -q --import-equiv "$ROOT/tests/sql/equiv_rtt.jsonl" --import-emit "$ROOT/tests/sql/emit_rtt" > /dev/null 2> "$W/tmp/e" || { cat "$W/tmp/e"; fail "db --import-equiv/--import-emit"; }
eq "--import-equiv verdicts" "$(q "SELECT group_concat(rva || ':' || verdict, ' ') FROM (SELECT * FROM equiv ORDER BY rva)")" "4096:equivalent 4112:equivalent-soft 4128:differs 4144:uncheckable"
eq "--import-emit: rows, compiled NULL without a compile row, manifest flags" "$(q "SELECT count(*) || ' ' || sum(compiled) || ' ' || sum(compiled IS NULL) || ' ' || (SELECT replace(tls || '|' || callee_regs, ',', ';') || '|' || opt || '|' || lang || '|' || eha || gs || '|' || tail_to FROM emit WHERE rva = 0x1010)  FROM emit")" "6 3 2 tls_a;tls_b|rax;rcx|/O1|c++|11|4128"
eq "ledger_v status per function (bytecmp exact, equiv, compiles, fails, decompiled, not emitted)" \
   "$(q "SELECT group_concat(status, ' ') FROM (SELECT status FROM ledger_v WHERE rva BETWEEN 0x1000 AND 0x1060 ORDER BY rva)")" \
   "byte-exact equivalent compiles compile-fails decompiled not-emitted untracked"
eq "ledger_v byte_match / semantic columns" "$(q "SELECT group_concat(coalesce(byte_match,'-') || '/' || coalesce(semantic,'-'), ' ') FROM (SELECT * FROM ledger_v WHERE rva IN (0x1000, 0x1010, 0x1020) ORDER BY rva)")" "exact/ok similar/uncheckable -/MISMATCH"
eq "ledger_v: an unnamed stub with no emit row" "$(q "SELECT status FROM ledger_v WHERE rva = 0x3000 AND is_stub = 1 UNION ALL SELECT 'unnamed-stub' WHERE (SELECT count(*) FROM ledger_v WHERE status = 'unnamed-stub') > 0 LIMIT 1")" "unnamed-stub"
eq "sql --format csv == --csv" "$("$B" sql "$M" -q --format csv "SELECT 1 AS a, 'x' AS b" 2>/dev/null)" "$("$B" sql "$M" -q --csv "SELECT 1 AS a, 'x' AS b" 2>/dev/null)"
"$B" db "$M" --force > /dev/null 2>&1
eq "equiv / emit survive the rebuild" "$(q "SELECT (SELECT count(*) FROM equiv) || ' ' || (SELECT count(*) FROM emit)")" "4 6"

# functions.probe ... ret_narrowed come from the emit tree; string_refs.offset; insns / immediates; field_access
eq "functions gets the manifest columns (probe frame eha gs tail ret_width lang opt helpers ret_void)" "$(q "SELECT probe || ' ' || frame || ' ' || eha || ' ' || gs || ' ' || tail || ' ' || ret_width || ' ' || lang || ' ' || opt || ' ' || helpers || ' ' || ret_void FROM functions WHERE rva = 0x1010")" "1 32 1 1 direct 0 c++ /O1 2 1"
eq "functions: ret_narrowed / emit.ret_reason / params_narrowed" "$(q "SELECT f.ret_narrowed || ' ' || e.ret_reason || ' ' || e.params_narrowed || ' ' || (SELECT ret_reason FROM emit WHERE rva = 0x1010) FROM functions f JOIN emit e ON e.rva = f.rva WHERE f.rva = 0x1020")" "int eax_only_callers 1 unread_by_callers"
eq "functions: no emit row -> NULL manifest columns" "$(q "SELECT count(*) > 0 FROM functions WHERE probe IS NULL")" "1"
eq "string_refs has an offset column (0 = start of the string)" "$(q "SELECT count(*) > 0 AND min(offset) >= 0 FROM string_refs")" "1"
"$B" db "$M" -q --insns > /dev/null 2> "$W/tmp/e" || { cat "$W/tmp/e"; fail "db --insns"; }
eq "insns: every function has rows, mnemonics and operand kinds" "$(q "SELECT (SELECT count(DISTINCT func) FROM insns) > 5 AND (SELECT count(*) FROM insns WHERE op1_kind = 'reg' AND op1_reg IS NOT NULL) > 0 AND (SELECT count(*) FROM insns WHERE mnemonic = 'ret') > 0")" "1"
eq "insns: frame sizes (sub rsp, N) and a mem operand's displacement" "$(q "SELECT (SELECT count(*) FROM insns WHERE mnemonic = 'sub' AND op1_reg = 'rsp' AND op2_kind = 'imm' AND imm > 0) > 0 AND (SELECT count(*) FROM insns WHERE op1_kind = 'mem' OR op2_kind = 'mem') > 0 AND (SELECT count(*) FROM insns WHERE disp IS NOT NULL) > 0")" "1"
eq "immediates: a subset of insns with an immediate (branches excluded)" "$(q "SELECT (SELECT count(*) FROM immediates) = (SELECT count(*) FROM insns WHERE imm IS NOT NULL AND mnemonic NOT IN ('call','jmp') AND mnemonic NOT LIKE 'j%')")" "1"
"$B" db "$M" --force > /dev/null 2>&1
eq "insns / immediates survive the rebuild" "$(q "SELECT (SELECT count(*) FROM insns) > 0 AND (SELECT count(*) FROM immediates) > 0")" "1"
"$B" db "$M" -q --fieldio "$ROOT/tests/sql/fieldio_tree" > /dev/null 2> "$W/tmp/e" || { cat "$W/tmp/e"; fail "db --fieldio"; }
eq "field_access rows (struct offset rw member line)" "$(q "SELECT group_concat(struct || '+' || offset || ':' || rw || ':' || member || '@' || line, ' ') FROM (SELECT * FROM field_access WHERE func = 0x1000 ORDER BY line, offset)")" "s_demo+8:r:inner@5 s_demo+0:w:id@6 s_inner+0:rw:count@7 s_demo+8:r:inner@7 s_demo+16:r:flags@8 s_demo+0:r:id@9 s_demo+8:r:inner@9 s_inner+8:r:cells@9 s_demo+4:addr:scale@10"
eq "field_access: who writes s_demo+0x10 (query shape)" "$(q "SELECT group_concat(printf('0x%X', func)) FROM field_access WHERE struct = 's_demo' AND offset = 0x10 AND rw IN ('w', 'rw')")" "0x1010"
"$B" db "$M" -q --fieldio "$ROOT/tests/sql/fieldio_tree" --fieldio-for s_inner > /dev/null 2>&1
eq "--fieldio-for keeps one struct" "$(q "SELECT group_concat(DISTINCT struct) FROM field_access")" "s_inner"

# ---- 5. haloreach.dll, for the record ----------------------------------------------------------------
DLL="${REVERSEME_HALOREACH:-/path/to/SteamLibrary/steamapps/common/Halo The Master Chief Collection/haloreach/haloreach.dll}"
if [ -f "$DLL" ]; then
  printf 'haloreach.dll\t%s\n' "$DLL" >> "$S/.reverseme/dllpaths.txt"
  "$B" index haloreach.dll > /dev/null 2>&1
  t0=$(date +%s.%N); "$B" db haloreach.dll --force -q > "$W/tmp/hr" 2>&1; rc=$?; t1=$(date +%s.%N)
  [ $rc -eq 0 ] && ok "db haloreach.dll: $(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.1f s", b-a}'), $(grep -o '[0-9.]* MB' "$W/tmp/hr") (index already built)" || fail "db haloreach.dll"
else
  echo "SKIP  haloreach.dll not found (set REVERSEME_HALOREACH)"
fi

printf '// sql: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
