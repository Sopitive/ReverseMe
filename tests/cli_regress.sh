#!/usr/bin/env bash
# tests/cli_regress.sh [path/to/reverseme] -- regression tests for the CLI fixes of the
# clifix round. Each block names the bug it guards:
#   1. builddiff / diffreach --dll-a/-b leave .reverseme/dllpaths.txt byte-identical
#      (an explicit --dll still records: the control case)
#   2. next-step hints (tls, tlsslot, ptrchain, vtable, ask) contain no --dll
#   3. func --engine legacy|dc works anywhere on the line
#   4. verb-declared --out stays with the verb (calltree); --out-file is always global
#   5. g_<VA> resolves in addr/readstatic/ripxref/xrefdata; documented exit codes
#   6. xref --json is one JSON document
#   7. compare takes names / VAs / sub_<VA>
#   8. sigs finds sets via <exe>/sigs and REVERSEME_ROOT/sigs, REVERSEME_SIGDIR first
#   9. a name on several addresses is refused (exit 2) with every match; audit --dups
#  10. data_ptr edges (callers/xref/--direct, = the sql rows); `table`
#  11. names check-refs on tests/checkrefs/rtt_refs.cpp
#  12. names list regex; 13. unknown subcommands, func --raw --range
#  14. haloreach.dll when present: duplicates, data_ptr + table, explain <global>, fieldio --via
#  15. --json on list-like verbs; 16. pool push / stats / pull round trip; 17. go / elf; 18. emulate; 19. comment / comments
#
# NEVER touches the real store: everything runs against a scratch copy of the store's
# annotations + profile + dllpaths.txt under $RM_TEST_SCRATCH (default
# ~/.cache/reverseme-clifix/regress), with its own cache. Needs reach_tag_test.exe: taken from
# $RM_TEST_RTT, else from the source store's profile/dllpaths.txt. The source store is
# $RM_SRC_ROOT, else $REVERSEME_ROOT, else this checkout, else ~/repos/reverseme.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
FAIL=0; PASS=0
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; PASS=$((PASS + 1)); }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else fail "$what"; fi; }

SRC="${RM_SRC_ROOT:-${REVERSEME_ROOT:-}}"
for c in "$SRC" "$ROOT" "$HOME/repos/reverseme"; do
  [ -n "$c" ] && [ -d "$c/.reverseme/annotations" ] && { SRC="$c"; break; }
done
[ -d "$SRC/.reverseme/annotations" ] || { echo "no source store with annotations (set RM_SRC_ROOT)"; exit 2; }
RTT="${RM_TEST_RTT:-}"
if [ -z "$RTT" ]; then
  RTT="$(grep -h 'reach_tag_test.exe' "$SRC/.reverseme/profile" 2>/dev/null | sed -n 's/^dll=//p' | head -1)"
  [ -f "$RTT" ] || RTT="$(awk -F'\t' '$1=="reach_tag_test.exe"{print $2}' "$SRC/.reverseme/dllpaths.txt" 2>/dev/null | head -1)"
fi
[ -f "$RTT" ] || { echo "reach_tag_test.exe not found (set RM_TEST_RTT)"; exit 2; }

# ---- the scratch store ---------------------------------------------------------------------
W="${RM_TEST_SCRATCH:-$HOME/.cache/reverseme-clifix/regress}"
S="$W/store"
mkdir -p "$S/.reverseme" "$W/cache" "$W/old" "$W/tmp"
cp -r "$SRC/.reverseme/annotations" "$S/.reverseme/" 2>/dev/null
printf 'dll=%s\n' "$RTT" > "$S/.reverseme/profile"
printf 'reach_tag_test.exe\t%s\n' "$RTT" > "$S/.reverseme/dllpaths.txt"
export REVERSEME_ROOT="$S" REVERSEME_CACHE_DIR="$W/cache" REVERSEME_NO_PREFETCH=1
unset REVERSEME_ANNOT_DIR REVERSEME_PROFILE REVERSEME_SIGDIR REVERSEME_DLL_ROOTS
M=reach_tag_test.exe
DP="$S/.reverseme/dllpaths.txt"
# another "build": a copy with one extra byte (a different SHA-256, so no index exists yet)
if [ ! -f "$W/old/$M" ] || [ "$(stat -c %s "$W/old/$M")" -ne $(( $(stat -c %s "$RTT") + 1 )) ]; then
  cp "$RTT" "$W/old/$M" && printf '\0' >> "$W/old/$M"
fi
# builddiff must really build the old copy's index: truncate it (a 0-byte index is rebuilt)
OLDSHA="$(sha256sum "$W/old/$M" | cut -c1-16)"
OLDIDX="$W/cache/${OLDSHA}/$OLDSHA.idx"
[ -f "$OLDIDX" ] && : > "$OLDIDX"
q() { "$B" "$@" 2>/dev/null; }

# ---- 1. one-shot module paths ----------------------------------------------------------------
cp "$DP" "$W/tmp/dp.before"
"$B" builddiff $M --a "$RTT" --b "$W/old/$M" > "$W/tmp/bd.out" 2> "$W/tmp/bd.err"; r=$?
check "1 builddiff ran (exit $r) and built the missing index" \
  bash -c "[ $r -eq 0 ] && grep -q 'building' '$W/tmp/bd.err' && grep -q '^// builddiff' '$W/tmp/bd.out'"
check "1 builddiff left dllpaths.txt byte-identical" cmp -s "$W/tmp/dp.before" "$DP"
q diffreach $M $M --batch-args object_create --dll-a "$RTT" --dll-b "$W/old/$M" > "$W/tmp/dr.out"
check "1 diffreach --dll-a/--dll-b ran" grep -q 'object_create' "$W/tmp/dr.out"
check "1 diffreach --dll-a/--dll-b left dllpaths.txt byte-identical" cmp -s "$W/tmp/dp.before" "$DP"
q xrefdata $M 0x1E80008 --max 1 > /dev/null
check "1 xrefdata (hands off to dataxref) left dllpaths.txt byte-identical" cmp -s "$W/tmp/dp.before" "$DP"
q ask $M object_create --budget 3000 > "$W/tmp/ask.out"
check "1 ask left dllpaths.txt byte-identical" cmp -s "$W/tmp/dp.before" "$DP"
# control: a --dll the user types IS recorded (in the scratch store only)
q addr $M 0x1000 --dll "$W/old/$M" > /dev/null
check "1 control: an explicit --dll still records the path" grep -qF "$W/old/$M" "$DP"
cp "$W/tmp/dp.before" "$DP"

# ---- 2. next-step hints carry no --dll -------------------------------------------------------
q tls $M > "$W/tmp/tls.out"
check "2 tls prints its tlsslot hint" grep -q 'tlsslot reach_tag_test.exe' "$W/tmp/tls.out"
check "2 tls hints have no --dll" bash -c "! grep -q -- '--dll' '$W/tmp/tls.out'"
IDX="$(grep -oE 'slot index from rva 0x[0-9A-F]+' "$W/tmp/tls.out" | grep -oE '0x[0-9A-F]+$')"
q tlsslot $M "$IDX" --max 3 > "$W/tmp/tlsslot.out"
check "2 tlsslot hints have no --dll" bash -c "grep -q 'ptrchain' '$W/tmp/tlsslot.out' && ! grep -q -- '--dll' '$W/tmp/tlsslot.out'"
q ptrchain $M "gs:[0x58][idx@$IDX]+0x60" > "$W/tmp/pc.out"
check "2 ptrchain hints have no --dll" bash -c "grep -q 'full picture' '$W/tmp/pc.out' && ! grep -q -- '--dll' '$W/tmp/pc.out'"
q vtable $M 0x1982848 8 > "$W/tmp/vt.out"
check "2 vtable hint has no --dll" bash -c "grep -q 'Decompile one' '$W/tmp/vt.out' && ! grep -q -- '--dll' '$W/tmp/vt.out'"
check "2 ask transcript lines have no --dll" \
  bash -c "grep -q '^// \\\$ reverseme' '$W/tmp/ask.out' && ! grep '^// \\\$ reverseme' '$W/tmp/ask.out' | grep -q -- '--dll'"

# ---- 3. --engine anywhere --------------------------------------------------------------------
for form in "func $M object_create --engine legacy" "func --engine legacy $M object_create" \
            "func $M --engine=legacy object_create" "func $M object_create --engine dc"; do
  q $form > "$W/tmp/eng.out"; r=$?
  check "3 '$form' exits 0 and decompiles" bash -c "[ $r -eq 0 ] && grep -q 'object_create' '$W/tmp/eng.out'"
done
q func $M object_create --engine legacy > "$W/tmp/e1.out"; q func $M object_create --raw > /dev/null
check "3 --engine legacy selects the legacy engine" grep -q 'instrs' "$W/tmp/e1.out"

# ---- 4. --out ownership ----------------------------------------------------------------------
q calltree $M object_create --depth 1 --in --out > "$W/tmp/ct.out"
check "4 calltree keeps its own --out (direction: callees)" grep -q '^// calltree OUT' "$W/tmp/ct.out"
F="$W/tmp/ct.file"; : > "$F"
q calltree $M object_create --depth 1 --in --out-file "$F" > "$W/tmp/ct2.out"
check "4 calltree --out-file writes the file, nothing on stdout" \
  bash -c "grep -q '^// calltree IN' '$F' && [ ! -s '$W/tmp/ct2.out' ]"
F2="$W/tmp/func.file"; : > "$F2"
q func $M object_create --out "$F2" > "$W/tmp/f.out"
check "4 the global --out still redirects other verbs" bash -c "grep -q object_create '$F2' && [ ! -s '$W/tmp/f.out' ]"
: > "$F2"; q func $M object_create -o "$F2" > /dev/null
check "4 -o still redirects other verbs" grep -q object_create "$F2"
"$B" help output > "$W/tmp/ho.out" 2>&1
check "4 help output lists the verbs that own --out" \
  bash -c "l=\$(grep -A1 'declare their own --out' '$W/tmp/ho.out'); for v in calltree symbols decompile-all emit sdk; do echo \"\$l\" | grep -qw -- \"\$v\" || exit 1; done"

# ---- 5. g_<VA> and exit codes ----------------------------------------------------------------
for v in addr readstatic ripxref xrefdata; do
  q $v $M g_141E80000 > "$W/tmp/g.out"; r1=$?
  q $v $M 0x141E80000 > "$W/tmp/x.out"; r2=$?
  [ $v = addr ] && sed -i 1d "$W/tmp/g.out" "$W/tmp/x.out"   # addr's first line echoes the input form
  check "5 $v accepts g_<VA> (exit $r1) with the same output as 0x<VA>" \
    bash -c "[ $r1 -eq 0 ] && [ $r2 -eq 0 ] && [ -s '$W/tmp/g.out' ] && cmp -s '$W/tmp/g.out' '$W/tmp/x.out'"
  q $v $M nonexistent_name_zz > /dev/null; r=$?
  check "5 $v: a name that does not resolve exits 1 (got $r)" [ $r -eq 1 ]
  q $v no_such_module_zz.dll 0x1000 > /dev/null; r=$?
  check "5 $v: a module that is not found exits 2 (got $r)" [ $r -eq 2 ]
done

# ---- 6. xref --json --------------------------------------------------------------------------
q xref $M 0xBDDBE0 --json > "$W/tmp/xj.out"
check "6 xref --json is one JSON object with the documented keys" python3 -I -c '
import json, sys
d = json.load(open(sys.argv[1]))
need = {"module", "query", "target", "query_rva", "in_function", "sites", "indirect", "counts", "capped", "max"}
assert need <= set(d), need - set(d)
assert d["counts"]["indirect"] == len(d["indirect"]) and d["target"]["rva"] == "0xBDDBE0"
' "$W/tmp/xj.out"
q xref $M object_create 0xBDDBE0 --json > "$W/tmp/xj2.out"
check "6 xref --json with two targets is one array" python3 -I -c '
import json, sys; d = json.load(open(sys.argv[1])); assert isinstance(d, list) and len(d) == 2' "$W/tmp/xj2.out"
q xref $M 0xBDDBE0 > "$W/tmp/xt.out"
check "6 xref without --json still prints text" grep -q '^// Callers of:' "$W/tmp/xt.out"

# ---- 7. compare takes names ------------------------------------------------------------------
q compare $M 0x678780 --no-fetch --show ours > "$W/tmp/c0.out"
for t in object_create sub_140678780 0x140678780 "$M+object_create"; do
  if [ "$t" = "$M+object_create" ]; then q compare "$t" --no-fetch --show ours > "$W/tmp/c1.out"
  else q compare $M "$t" --no-fetch --show ours > "$W/tmp/c1.out"; fi
  check "7 compare $t == compare 0x678780" bash -c "[ -s '$W/tmp/c0.out' ] && cmp -s '$W/tmp/c0.out' '$W/tmp/c1.out'"
done
q compare $M nonexistent_name_zz --no-fetch > /dev/null; r=$?
check "7 compare: an unresolved name exits 1 (got $r)" [ $r -eq 1 ]

# ---- 8. sigs directory lookup ----------------------------------------------------------------
SIG="$(ls "$ROOT"/sigs/*.sig 2>/dev/null | head -1)"
if [ -z "$SIG" ]; then fail "8 no .sig file in $ROOT/sigs to test with"; else
  mkdir -p "$W/bin/rel/sigs" "$W/bin/outside" "$S/sigs" "$W/sigdir"
  cp "$B" "$W/bin/rel/reverseme"; cp "$B" "$W/bin/outside/reverseme"
  cp "$SIG" "$W/bin/rel/sigs/"; cp "$SIG" "$S/sigs/"; cp "$SIG" "$W/sigdir/"
  # a release archive: sigs/ beside the executable, no store, no REVERSEME_ROOT
  (cd "$W/tmp" && env -u REVERSEME_ROOT -u REVERSEME_CACHE_DIR "$W/bin/rel/reverseme" sigs stats 2>/dev/null) > "$W/tmp/s1.out"
  check "8 release layout: <exe dir>/sigs is searched" grep -q "^// signature dirs: $W/bin/rel/sigs" "$W/tmp/s1.out"
  # a binary outside any checkout, REVERSEME_ROOT pointing at a root that has sigs/
  (cd "$W/tmp" && "$W/bin/outside/reverseme" sigs stats 2>/dev/null) > "$W/tmp/s2.out"
  check "8 binary outside the repo: REVERSEME_ROOT/sigs is searched" grep -q "^// signature dirs: .*$S/sigs" "$W/tmp/s2.out"
  check "8 ... and the sets are found" bash -c "grep -q 'sig(s)' '$W/tmp/s2.out'"
  (cd "$W/tmp" && REVERSEME_SIGDIR="$W/sigdir" "$W/bin/outside/reverseme" sigs stats 2>/dev/null) > "$W/tmp/s3.out"
  check "8 REVERSEME_SIGDIR comes first" grep -q "^// signature dirs: $W/sigdir" "$W/tmp/s3.out"
fi

# ---- 9. a name on several addresses is refused (exit 2, every match), addresses still work ---
q tag $M 0x25D60 --name rmdup_twice > /dev/null; q tag $M 0x25D90 --name rmdup_twice > /dev/null
"$B" func $M rmdup_twice > "$W/tmp/d.out" 2> "$W/tmp/d.err"; r=$?
check "9 func <duplicated name> exits 2 (got $r) and prints nothing on stdout" bash -c "[ $r -eq 2 ] && [ ! -s '$W/tmp/d.out' ]"
check "9 ... and lists both addresses with size and source" bash -c "grep -q '0x140025D60 .* b  store' '$W/tmp/d.err' && grep -q '0x140025D90 .* b  store' '$W/tmp/d.err'"
q callers $M rmdup_twice > /dev/null; r=$?
check "9 callers <duplicated name> exits 2 too (got $r)" [ $r -eq 2 ]
q func $M 0x25D60 > /dev/null; r=$?
check "9 the address still decompiles (exit $r)" [ $r -eq 0 ]
q names $M audit --dups > "$W/tmp/dd.out"
check "9 names audit --dups flags the duplicate" grep -q 'DUPLICATE rmdup_twice .*+0x25D60.*+0x25D90' "$W/tmp/dd.out"

# ---- 10. pointers stored in data are data_ptr edges (index == sql), table decodes them -----
DP_FN="$(q sql $M "SELECT printf('0x%X', dst) FROM xrefs WHERE kind='data_ptr' AND dst NOT IN (SELECT dst FROM xrefs WHERE kind IN ('call','tail')) LIMIT 1" --csv | tail -1)"
DP_TBL="$(q sql $M "SELECT printf('0x%X', aux) FROM xrefs WHERE kind='data_ptr' AND dst=$DP_FN LIMIT 1" --csv | tail -1)"
q callers $M "$DP_FN" > "$W/tmp/dp.out"
check "10 callers shows the sql data_ptr row for $DP_FN" grep -q '\[data_ptr; ' "$W/tmp/dp.out"
q callers $M "$DP_FN" --direct > "$W/tmp/dpd.out"
check "10 callers --direct leaves data_ptr out" bash -c "! grep -q data_ptr '$W/tmp/dpd.out'"
q xref $M "$DP_FN" > "$W/tmp/dpx.out"
check "10 xref lists the data_ptr edge" grep -q 'data_ptr: table' "$W/tmp/dpx.out"
q table $M "$DP_TBL" > "$W/tmp/tb.out"; r=$?
check "10 table $DP_TBL decodes slots (exit $r) incl. $DP_FN" bash -c "[ $r -eq 0 ] && grep -q '^  \[  0\] 0x' '$W/tmp/tb.out' && grep -qi \"$(printf '0x%X' $((0x140000000 + DP_FN)))\" '$W/tmp/tb.out'"
q table $M "$DP_TBL" --count 2 --json > "$W/tmp/tbj.out"
check "10 table --count 2 --json is one document with 2 slots" python3 -I -c '
import json, sys; d = json.load(open(sys.argv[1])); assert d["count"] == 2 and len(d["slots"]) == 2' "$W/tmp/tbj.out"

# ---- 11. names check-refs --------------------------------------------------------------------
q tag $M 0x25D00 --name rmcr_alpha > /dev/null; q tag $M 0x25D30 --name rmcr_beta > /dev/null
q names $M check-refs "$ROOT/tests/checkrefs/rtt_refs.cpp" "$ROOT/tests/checkrefs/rtt_refs.bin" --json > "$W/tmp/cr.out"; r=$?
check "11 check-refs exits 1 when a reference is stale (got $r)" [ $r -eq 1 ]
check "11 check-refs verdicts: OK, MOVED, WRONG, NOT-A-FUNCTION, OK; binary file skipped" python3 -I -c '
import json, sys; d = json.load(open(sys.argv[1]))
got = [(r["line"], r["status"]) for r in d["refs"]]
assert got == [(3, "OK"), (4, "MOVED"), (5, "WRONG"), (6, "NOT-A-FUNCTION"), (7, "OK")], got
assert d["refs"][1]["suggest"] == "0x25D00" and d["binary_files_skipped"] == 1 and d["problems"] == 3' "$W/tmp/cr.out"

# ---- 12. names list: plain substring unchanged, regex on | ^ $ ( [ .* or --regex ------------
q names $M list rmcr_ > "$W/tmp/nl1.out"
check "12 names list <substring> finds both" bash -c "grep -c rmcr_ '$W/tmp/nl1.out' | grep -qx 2"
q names $M list 'rmcr_alpha|rmcr_beta' > "$W/tmp/nl2.out"
check "12 names list 'a|b' is a regex" bash -c "grep -c '^+0x' '$W/tmp/nl2.out' | grep -qx 2"
q names $M list 'ALPHA$' --regex > "$W/tmp/nl3.out"
check "12 names list --regex is case-insensitive" grep -q rmcr_alpha "$W/tmp/nl3.out"

# ---- 13. unknown subcommands: one line + synopsis, exit 2; func --raw --range -------------
for v in names types sigs; do
  "$B" $v $M bogus > /dev/null 2> "$W/tmp/us.err"; r=$?
  check "13 $v $M bogus: exit 2 (got $r), one 'unknown subcommand' line, two lines" \
    bash -c "[ $r -eq 2 ] && [ \$(grep -c 'unknown subcommand' '$W/tmp/us.err') -eq 1 ] && [ \$(grep -vc '^\[ReverseMe\]' '$W/tmp/us.err') -eq 2 ]"
done
"$B" symbols bogus > /dev/null 2> "$W/tmp/us.err"; r=$?
check "13 symbols bogus: exit 2 (got $r) + did you mean" bash -c "[ $r -eq 2 ] && grep -q 'did you mean' '$W/tmp/us.err'"
q func $M 0x25D00 --raw --range 0x4-0x10 > "$W/tmp/rg1.out"
q func $M 0x25D00 --raw --from 0x4 --to 0x10 > "$W/tmp/rg2.out"
check "13 func --raw --range 0x4-0x10 == --from 0x4 --to 0x10" bash -c "[ -s '$W/tmp/rg1.out' ] && cmp -s '$W/tmp/rg1.out' '$W/tmp/rg2.out'"
q func $M 0x25D00 --raw --range 0x25D04-0x25D10 > "$W/tmp/rg3.out"
check "13 func --raw --range takes absolute RVAs" bash -c "grep -v 'read as' '$W/tmp/rg1.out' > '$W/tmp/rg1b'; grep -v 'read as' '$W/tmp/rg3.out' | cmp -s - '$W/tmp/rg1b'"

# ---- 14. haloreach.dll (read-only, when present): duplicates, data_ptr table, explain global
HR="$(awk -F'\t' '$1=="haloreach.dll"{print $2}' "$SRC/.reverseme/dllpaths.txt" 2>/dev/null | head -1)"
if [ -f "$HR" ]; then
  printf 'haloreach.dll\t%s\n' "$HR" >> "$DP"
  "$B" func haloreach.dll vs_cast > /dev/null 2> "$W/tmp/h1.err"; r=$?
  check "14 haloreach: func vs_cast (6 registrations) exits 2 (got $r) listing 6 addresses" \
    bash -c "[ $r -eq 2 ] && [ \$(grep -c '^  0x1801A5' '$W/tmp/h1.err') -eq 6 ]"
  q callers haloreach.dll 0x466C14 > "$W/tmp/h2.out"
  check "14 haloreach: a handler reachable only through a table has a data_ptr caller" grep -q 'data_ptr: table 0x180A50248 \[7\]' "$W/tmp/h2.out"
  q table haloreach.dll 0x180A50248 > "$W/tmp/h3.out"
  check "14 haloreach: table slot 7 says what the handler does" grep -q "\[  7\] 0x180466C14 .*string 'game engine request boot player'" "$W/tmp/h3.out"
  check "14 haloreach: table slot 2 returns 0xC" grep -q '\[  2\] .*returns 0xC' "$W/tmp/h3.out"
  q explain haloreach.dll qword_1824FB710 > "$W/tmp/h4.out"
  check "14 haloreach: explain <global> shows the write with its statement" grep -q 'qword_1824FB710 = .*EngineAlloc(' "$W/tmp/h4.out"
  q fieldio haloreach.dll +0x1EC10 --via 0x1824FB728 > "$W/tmp/h5.out"
  check "14 haloreach: fieldio --via keeps accesses through the loaded pointer" bash -c "grep -q 'via \*g_1824FB728 loaded at 0x180016AD4' '$W/tmp/h5.out'"
else
  printf 'skip  14 haloreach.dll not found (dllpaths.txt of %s)\n' "$SRC"
fi

# ---- 15. --json on the list-like verbs that lacked it: strings, strsearch, sigs stats, calltree
jcheck() {   # jcheck <what> <file> <python expression over d> <expected>
  local got; got="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$2" "$3" 2>&1)"
  if [ "$got" = "$4" ]; then ok "$1 ($got)"; else fail "$1: '$got' != '$4'"; fi; }
q strings $M "object_create" --json --max 3 > "$W/tmp/j1.out"
jcheck "15 strings --json: 3 literals, capped, hex rva/va, section, encoding" "$W/tmp/j1.out" \
  "' '.join(map(str, [d['count'], d['capped'], d['strings'][0]['rva'][:2], d['strings'][0]['va'][:2], d['strings'][0]['section'], d['strings'][0]['encoding']]))" "3 True 0x 0x .rdata ascii"
q strsearch $M "object_create" --json > "$W/tmp/j2.out"
jcheck "15 strsearch --json: hits == len(results) > 0, hex rva" "$W/tmp/j2.out" \
  "d['hits'] == len(d['results']) > 0 and d['results'][0]['rva'].startswith('0x')" "True"
q sigs stats --json > "$W/tmp/j3.out"
jcheck "15 sigs stats --json: total == sum of the sets, dirs present" "$W/tmp/j3.out" \
  "d['total'] == sum(x['sigs'] for x in d['sets']) and len(d['dirs']) > 0" "True"
q calltree $M 0x678780 --depth 1 --json > "$W/tmp/j4.out"
q calltree $M 0x678780 --depth 1 > "$W/tmp/j4.txt"
jcheck "15 calltree --json: as many nodes as the text tree has rows, root first" "$W/tmp/j4.out" \
  "str(len(d['nodes'])) + ' ' + d['nodes'][0]['fn']['rva'] + ' ' + d['direction']" "$(grep -c "^ *$M+0x" "$W/tmp/j4.txt") 0x678780 out"

# ---- 16. pool: push the tag build's names, pull them into the one-byte-longer copy (same code, other SHA)
PL="$W/pool"; mkdir -p "$PL"
q pool $M push --pool "$PL" --as tester > "$W/tmp/p1.out"
q pool stats --pool "$PL" --json > "$W/tmp/p2.out"
jcheck "16 pool push + stats --json: one build, names counted, contributor kept" "$W/tmp/p2.out" \
  "str(len(d['files'])) + ' ' + str(d['names'] > 1000) + ' ' + d['files'][0]['as']" "1 True tester"
"$B" pool $M pull --pool "$PL" > /dev/null 2>&1; r=$?
check "16 pool pull with only this build's own file exits 2 (got $r)" test $r -eq 2
q pool "$W/old/$M" pull --pool "$PL" --json > "$W/tmp/p3.out"
jcheck "16 pool pull into a copy: many exact names, none differ, no fuzzy without --fuzzy" "$W/tmp/p3.out" \
  "str(d['exact'] > 1000) + ' ' + str(d['differs']) + ' ' + str(d['fuzzy'])" "True 0 0"
if ! grep -aq '"name"' "$PL"/*.rmpool || grep -aqE '"(bytes|code)"' "$PL"/*.rmpool; then fail "16 pool file holds names and no code"; else ok "16 pool file holds names and no code"; fi

# ---- 17. go / elf on a Go program from the system (skipped when none is installed)
GOB=""; for c in /usr/bin/fzf /usr/bin/gh /usr/bin/podman /usr/local/bin/fzf; do [ -f "$c" ] && GOB="$c" && break; done
if [ -n "$GOB" ] && q go "$GOB" --json > "$W/tmp/g1.out"; then
  jcheck "17 go $GOB: a Go version and > 1000 function names" "$W/tmp/g1.out" "str(d['go'].startswith('go1')) + ' ' + str(d['functions'] > 1000)" "True True"
  GA="$(q go "$GOB" --funcs --match main.main | awk '$2=="main.main"{print $1; exit}')"
  q elf "$GOB" --dis "$GA" > "$W/tmp/g2.out"
  check "17 go: main.main ($GA) starts with Go's stack check" grep -qE 'r14 \+ 0x10' "$W/tmp/g2.out"
  "$B" go "$ROOT/README.md" > /dev/null 2>&1; r=$?
  check "17 go on a non-Go file exits 2 (got $r)" test $r -eq 2
  q elf "$GOB" > "$W/tmp/g3.out"
  check "17 elf overview names the machine" grep -q 'machine: ' "$W/tmp/g3.out"
else
  printf 'skip  17 no Go program installed (fzf, gh, podman)\n'
fi

# ---- 18. emulate: CRC-32 of "123456789" through haloreach's table routine (needs haloreach + libunicorn)
if [ -f "$HR" ]; then
  q emulate haloreach.dll 0x9F4EC --args 0xFFFFFFFF,0x200000001000,9 --str 0x200000001000=123456789 --mem 0x184E2FE74=00 --json > "$W/tmp/e1.out"
  if grep -q '"end"' "$W/tmp/e1.out"; then
    jcheck "18 emulate: returns ~0xCBF43926 (CRC-32 of 123456789), no calls, wrote the 1 KB table" "$W/tmp/e1.out" \
      "d['end'] + ' ' + d['rax'] + ' ' + str(len(d['calls'])) + ' ' + str(max(len(w['bytes']) for w in d['writes']) // 2)" "return 0x340BC6D9 0 1024"
  else
    printf 'skip  18 emulate: no libunicorn (%s)\n' "$(head -c 200 "$W/tmp/e1.out")"
  fi
fi

# ---- 19. comment / comments: set, replace (previous reported), list in a function, delete
q comment $M 0x678790 "regress first" > /dev/null
q comment $M 0x678790 "regress second" --json > "$W/tmp/c1.out"
jcheck "19 comment --json reports what it replaced" "$W/tmp/c1.out" "d['text'] + '|' + d['previous'] + '|' + str(d['changed'])" "regress second|regress first|True"
q comments $M 0x678780 --user --json > "$W/tmp/c2.out"
jcheck "19 comments <fn> --user lists it once" "$W/tmp/c2.out" "str([c['text'] for c in d['comments'] if c['rva'] == '0x678790'])" "['regress second']"
q comment $M 0x678790 --delete > /dev/null
q comments $M 0x678780 --user --json > "$W/tmp/c3.out"
jcheck "19 comment --delete removes it" "$W/tmp/c3.out" "str(any(c['rva'] == '0x678790' for c in d['comments']))" "False"

echo
printf '%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
