#!/usr/bin/env bash
# tests/templates.sh [path/to/reverseme] -- C++ template support (src/templ/, `templates`, compact names).
#   1. parser: round trip + idempotence over a table of real names; fuzz (no crash, bounded)
#   2. demangler: src/templ/TDecor.h against llvm-undname over every decorated name of sigs/*.sig
#   3. compaction table (std::string, vector<T>, map<K,V>, unique_ptr, delete ...), non-template names unchanged
#   4. the `templates` verb, SQL tables, `names list --template`, --full-names, func header on the MSVC
#      fixture (tests/templ/fixture: 12 Stack<T,N> / 8 Ring<T,N> instantiations built with MSVC 14.29)
#   5. clusters + name transfer: hold-out precision on the fixture, --apply / --dry-run / never over a real name
#   6. ICF: several names on one address -> `also:` aliases that all resolve
# Needs g++ (parts 1-3), python3 (checks). llvm-undname is optional (part 2 is skipped without it).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="${1:-$ROOT/build/reverseme}"
FX="$ROOT/tests/templ/fixture"
FAIL=0
W="$(mktemp -d "${RM_TEST_TMP:-${TMPDIR:-/tmp}}/rmtempl.XXXXXX")"
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; }
check() { local what="$1"; shift; if "$@" > "$W/check.out" 2>&1; then ok "$what"; else cat "$W/check.out" | head -20; fail "$what"; fi; }

# ---- 1-3. the C++ drivers (header-only library: src/templ) --------------------------------------
if command -v g++ > /dev/null 2>&1; then
  CXX="g++ -std=c++17 -O1 -g -fsanitize=address,undefined"
  for t in parse_corpus dem_corpus fuzz_names compact_cases parse_table; do
    $CXX -o "$W/$t" "$ROOT/tests/templ/$t.cpp" 2> "$W/$t.log" || { cat "$W/$t.log" | head; fail "build tests/templ/$t.cpp"; }
  done
  [ -x "$W/parse_corpus" ] && {
    out="$("$W/parse_corpus" "$ROOT/tests/templ/names_real.txt" 2>&1)"
    echo "$out" | tail -1
    echo "$out" | grep -q 'roundtrip-diff 0, not-idempotent 0' && ok "parser: round trip + idempotent over $(wc -l < "$ROOT/tests/templ/names_real.txt") real names" || fail "parser round trip"
    nfail="$(echo "$out" | sed -E 's/.*parse-fail ([0-9]+),.*/\1/')"
    [ "${nfail:-99}" -le 2 ] && ok "parser: $nfail parse failure(s) (<= 2: garbled stored names)" || fail "parser: $nfail parse failures"
  }
  [ -x "$W/compact_cases" ] && check "compaction table" "$W/compact_cases"
  [ -x "$W/parse_table" ] && check "parser table: structure of 24 real names (scope, template, arity, member, canonical print)" "$W/parse_table"
  [ -x "$W/fuzz_names" ] && {
    cat "$ROOT/tests/templ/names_real.txt" > "$W/fz.txt"
    grep -h '^F' "$ROOT"/sigs/*.sig 2>/dev/null | cut -f2 | head -3000 >> "$W/fz.txt"
    check "fuzz: mutated real names never crash or hang the parser / demangler" "$W/fuzz_names" "$W/fz.txt" 6
  }
  if command -v llvm-undname > /dev/null 2>&1 && [ -x "$W/dem_corpus" ]; then
    grep -h '^F' "$ROOT"/sigs/*.sig | cut -f2 | grep '^?' | sort -u > "$W/dec.txt"
    llvm-undname < "$W/dec.txt" > "$W/dec.ref" 2> /dev/null
    out="$("$W/dem_corpus" "$W/dec.txt" "$W/dec.ref" 2>&1 | tail -1)"; echo "$out"
    n="$(echo "$out" | sed -E 's/decorated ([0-9]+):.*/\1/')"; same="$(echo "$out" | sed -E 's/.*equal-to-llvm ([0-9]+).*/\1/')"
    el="$(echo "$out" | sed -E 's/.*symbol-arg-elided ([0-9]+).*/\1/')"; fp="$(echo "$out" | sed -E 's/.*fnptr-return-declarator ([0-9]+).*/\1/')"
    fl="$(echo "$out" | sed -E 's/.*failed ([0-9]+) .*/\1/')"; un="$(echo "$out" | sed -E 's/.*unparsable ([0-9]+).*/\1/')"
    [ $((same + el + fp)) -ge $((n * 97 / 100)) ] && ok "demangler: $((same + el + fp)) of $n sig-set names equal llvm-undname (modulo & symbol / fn-pointer spelling)" || fail "demangler agreement: $out"
    [ "$fl" -le $((n / 100)) ] && [ "$un" -eq 0 ] && ok "demangler: $fl failure(s), printed names re-parse ($un unparsable)" || fail "demangler failures: $out"
  else ok "demangler vs llvm-undname skipped (no llvm-undname)"; fi
else
  ok "C++ drivers skipped (no g++)"
fi

# ---- 4-6. the verbs on the fixture ----------------------------------------------------------------
export REVERSEME_ANNOT_DIR="$W/annot" REVERSEME_CACHE_DIR="$W/cache" REVERSEME_DLL_ROOTS="$FX" REVERSEME_QUIET_NAMES=1
mkdir -p "$W/annot" "$W/cache"
unset REVERSEME_FULL_NAMES
q() { "$B" "$@" 2> "$W/err"; }
if [ ! -x "$B" ]; then fail "no binary at $B"; rm -rf "$W" 2>/dev/null; exit 1; fi
q names tpl_fixture.dll import --from file "$FX/tpl_fixture.names.json" > "$W/imp.out"
check "fixture names imported (258 functions)" grep -q '258 new' "$W/imp.out"

# display: compact by default, stored with --full-names
q names tpl_fixture.dll list 'Stack<int,8>::push' > "$W/l1.out"
check "names list: compact spelling listed (fx::Stack<int,8>::push)" grep -q 'fx::Stack<int,8>::push ' "$W/l1.out"
q names tpl_fixture.dll resolve 'fx::Stack<int,8>::push' > "$W/r1.out"
check "names resolve: compact spelling resolves and shows the stored one" bash -c "grep -q '+0x' '$W/r1.out' && grep -q 'full: fx::Stack<int, 8>::push' '$W/r1.out'"
q names tpl_fixture.dll list 'Stack<int,8>::push' --full-names > "$W/l2.out"
check "--full-names: stored spelling (fx::Stack<int, 8>::push)" grep -q 'fx::Stack<int, 8>::push' "$W/l2.out"
q names tpl_fixture.dll list 'Poly<4>::' > "$W/l3.out"
check "deleting destructor reads 'delete[] fx::Poly<4>'" grep -Eq 'delete(\[\])? fx::Poly<4>' "$W/l3.out"
q names tpl_fixture.dll list --template fx::Ring --json > "$W/l4.json"
check "names list --template fx::Ring: 8 instances x 3 members = 24" bash -c "python3 -I -c \"import json;d=json.load(open('$W/l4.json'));assert d['count']==24,d['count']\""

# templates: list, members, instances, json
q templates tpl_fixture.dll --json > "$W/t1.json"
check "templates --json: Stack and Ring families with the right counts" python3 -I - "$W/t1.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); rows={(r['scope'],r['name']):r for r in d['rows']}
assert rows[('fx','Stack')]['n_instances']==12*6, rows[('fx','Stack')]
assert rows[('fx','Ring')]['n_instances']==8*3, rows[('fx','Ring')]
assert rows[('fx','Stack')]['arity']==2 and rows[('fx','Counter')]['arity']==1
assert d['sources']['names']>100 and d['sources']['rtti']>=4, d['sources']
PY
q templates tpl_fixture.dll --instances fx::Stack::push --json > "$W/t2.json"
check "templates --instances fx::Stack::push: 12 instances with their arguments" python3 -I - "$W/t2.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); assert d['n_instances']==12, d['n_instances']
args={tuple(i['args']) for i in d['instances']}
assert ('int','8') in args and ('S12','4') in args and ('S88','5') in args, sorted(args)
PY
q templates tpl_fixture.dll --instances nosuchtemplate > /dev/null; r=$?
check "templates --instances <unknown> exits 4" bash -c "[ $r -eq 4 ]"
q templates tpl_fixture.dll Ring --members > "$W/t3.out"
check "templates <pattern> --members lists put/get/count" bash -c "grep -q 'fx::Ring<…>::put' '$W/t3.out' && grep -q '::count' '$W/t3.out' && grep -q '::get' '$W/t3.out'"

# SQL
q sql tpl_fixture.dll "SELECT t.name, t.arity, t.n_instances, count(i.rva) AS n FROM templates t JOIN template_instances i ON i.template_id = t.id WHERE t.name = 'Ring' GROUP BY t.id" > "$W/s1.out"
check "sql: templates JOIN template_instances (Ring: arity 2, 24 instances)" bash -c "grep -Eq 'Ring +2 +24 +24' '$W/s1.out'"
q sql tpl_fixture.dll "SELECT args FROM template_instances WHERE member = 'put' AND args LIKE 'S40,%'" > "$W/s2.out"
check "sql: template_instances.args carries the concrete arguments (S40,4)" grep -q 'S40,4' "$W/s2.out"

# func header
q func tpl_fixture.dll 'fx::Stack<int,8>::push' > "$W/f1.out"
check "func: '// template fx::Stack<T0,T1>::push with T0 = int, T1 = 8' above the code" bash -c "head -2 '$W/f1.out' | grep -q 'template fx::Stack<T0,T1>::push with T0 = int, T1 = 8'"
q func tpl_fixture.dll 'fx::clamp3<int>' | grep -v '^//' > "$W/f2.out"
q func tpl_fixture.dll 0x1000 | grep -v '^//' > "$W/f3.out"
check "func: the code itself is the same with and without the header" cmp -s "$W/f2.out" "$W/f3.out"

# clusters + transfer (hold-out: precision, never writes)
q templates tpl_fixture.dll clusters --template --json > "$W/c1.json"
check "clusters: some cluster holds named template members and unnamed twins" python3 -I - "$W/c1.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); assert d['clusters']>20 and d['clusters_with_template_name']>5, d
PY
fails=0; props=0
for sd in 1 2 3 4 5; do
  q templates tpl_fixture.dll transfer --holdout 50,$sd --type-sizes "$FX/../fixture_sizes.json" --json > "$W/h$sd.json"
  read -r w p f <<< "$(python3 -I -c "import json;d=json.load(open('$W/h$sd.json'));print(d['wrong'],d['proposed_on_hidden'],d['family_correct'])")"
  [ "$w" = 0 ] && [ "$p" = "$f" ] && [ "$p" -ge 10 ] || { fails=$((fails + 1)); echo "  seed $sd: wrong=$w proposed=$p family_correct=$f"; }
  props=$((props + p))
done
[ $fails -eq 0 ] && ok "transfer --holdout 50 (5 seeds): $props proposals, template+member always right, no argument wrong" || fail "transfer hold-out precision ($fails seed(s))"

# apply on a half-named copy: the unnamed twins get by=template-transfer names, real names are kept
python3 -I - "$FX/tpl_fixture.names.json" "$W/half.json" <<'PY'
import json,sys,zlib
d=json.load(open(sys.argv[1]))
keep=[n for n in d['names'] if zlib.crc32(n['name'].encode())%2==0]
json.dump({'tool':'truth','names':keep},open(sys.argv[2],'w'))
PY
export REVERSEME_ANNOT_DIR="$W/annot2"; mkdir -p "$W/annot2"
q names tpl_fixture.dll import --from file "$W/half.json" > /dev/null
q templates tpl_fixture.dll transfer --apply --dry-run > "$W/a1.out"
check "transfer --apply --dry-run: proposals counted, nothing written" bash -c "grep -Eq '[1-9][0-9]* proposal' '$W/a1.out' && grep -q 'nothing written' '$W/a1.out' && [ ! -s '$W/annot2/*transfer*' ]"
q templates tpl_fixture.dll transfer --apply > "$W/a2.out"
q names tpl_fixture.dll list --by template-transfer --json > "$W/a3.json"
check "transfer --apply: by=template-transfer names with '?' for unknown arguments" python3 -I - "$W/a3.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); assert d['count']>=10, d['count']
assert all(n['source']=='store' and n['by']=='template-transfer' and n['confidence'] in ('low','med') for n in d['names'])
assert any('?' in n['name'] for n in d['names'])
assert all('Stack' in n['name'] or 'Ring' in n['name'] or 'Counter' in n['name'] or 'clamp3' in n['name'] or 'Poly' in n['name'] or 'drive_stack' in n['name'] for n in d['names']), [n['name'] for n in d['names']][:5]
PY
q templates tpl_fixture.dll transfer > "$W/a4.out"
check "transfer again: nothing new (idempotent), real names kept" bash -c "grep -Eq '0 new, 0 replaced' '$W/a4.out'"
q names tpl_fixture.dll list --by import --json > "$W/a5.json"
check "transfer never replaced an imported (real) name" python3 -I -c "import json;d=json.load(open('$W/a5.json'));assert d['count']>=100,d['count']"

# ICF
export REVERSEME_ANNOT_DIR="$W/annot3"; mkdir -p "$W/annot3"
q names tpl_fixture_icf.dll import --from file "$FX/tpl_fixture_icf.names.json" > "$W/i1.out"
check "ICF import: folded names counted as duplicates, kept as aliases" grep -Eq '[1-9][0-9]* duplicate rva' "$W/i1.out"
q names tpl_fixture_icf.dll resolve 0x2A80 > "$W/i2.out"
check "ICF: names resolve shows '// also:' with the folded names" grep -q '// also: ' "$W/i2.out"
q names tpl_fixture_icf.dll resolve 'fx::Stack<float,16>::clear' 'fx::Stack<char,64>::clear' > "$W/i3.out"
check "ICF: every alias resolves to the shared address" bash -c "[ \$(grep -c '+0x2A80' '$W/i3.out') -eq 2 ]"
q func tpl_fixture_icf.dll 0x2A80 > "$W/i4.out"
check "ICF: func prints '// also:' above the code" bash -c "head -3 '$W/i4.out' | grep -q '^// also: '"

rm -rf "$W" 2>/dev/null
[ $FAIL -eq 0 ] && { echo "templates.sh: all passed"; exit 0; } || { echo "templates.sh: $FAIL failure(s)"; exit 1; }
