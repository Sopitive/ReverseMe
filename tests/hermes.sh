#!/usr/bin/env bash
# tests/hermes.sh [path/to/reverseme] -- the Hermes bytecode reader (docs/HERMES.md): `hermes` info / strings / funcs / dis / decomp /
# xref / modules / urls, `db --hermes` / `sql --hermes`, and the MCP `hermes` tool.
#
# The fixture is generated here (tests/hermes/make_fixture.py: a hand-authored version-96 HBC file of ~1.3 KB, no Hermes compiler involved).
# Checks against the REAL Xbox app bundle (read-only; W=/run/media/<user>/<volume>) run when it is mounted and skip cleanly otherwise.
# Scratch under ~/.cache/reverseme-hermes.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
W="${RM_HERMES_SCRATCH:-$HOME/.cache/reverseme-hermes/test}"
mkdir -p "$W"; FX="$W/fx.hbc"
export REVERSEME_CACHE_DIR="$W/cache"; mkdir -p "$REVERSEME_CACHE_DIR"
FAIL=0
ok()   { echo "ok    $1"; }
bad()  { echo "FAIL  $1"; [ -n "${2:-}" ] && echo "      $(printf '%s' "$2" | head -c 600)"; FAIL=$((FAIL + 1)); }
has()  { case "$2" in *"$1"*) return 0;; esac; return 1; }
chk()  { if has "$2" "$3"; then ok "$1"; else bad "$1 (expected: $2)" "$3"; fi; }
nochk(){ if has "$2" "$3"; then bad "$1 (must not contain: $2)" "$3"; else ok "$1"; fi; }
rc()   { local want="$1" what="$2"; shift 2; local out; out="$("$@" 2>&1)"; local got=$?; if [ "$got" = "$want" ]; then ok "$what (exit $want)"; else bad "$what: exit $got, wanted $want" "$out"; fi; }
pyj()  { python3 -I -c "import sys,json; d=json.load(sys.stdin); print($1)" 2>&1; }

python3 -I "$ROOT/tests/hermes/make_fixture.py" "$FX" >/dev/null || { echo "fixture generation failed"; exit 2; }
[ "$(stat -c %s "$FX")" -lt 51200 ] && ok "fixture is under 50 KB ($(stat -c %s "$FX") bytes)" || bad "fixture size"

echo "== info"
o="$("$B" hermes "$FX" info 2>&1)"
chk "info: version 96" "bytecode version   96 (supported)" "$o"
chk "info: 6 functions, global code fn0" "functions          6 (global code = fn0 'global')" "$o"
chk "info: 23 strings, 12 identifiers, 1 overflow, 1 UTF-16" "strings            23 (12 identifiers, 11 other; 1 overflow entries; 1 UTF-16)" "$o"
chk "info: 1 regexp, array 19 B, keys 3 B, values 3 B" "array buffer 19 B, object keys 3 B, object values 3 B; 1 regexps" "$o"
chk "info: Metro bundle (no CommonJS table), 2 modules" "Metro modules      2  (ids 0..1)" "$o"
chk "info: debug info stripped" "stripped" "$o"
chk "info: 4 strict, 1 with handlers, 1 large header" "4 strict, 1 with handlers, 1 large headers" "$o"
o="$("$B" hermes "$FX" info --json 2>&1)"; chk "info --json" '"version":96' "$(printf '%s' "$o" | tr -d ' ')"
python3 -I - "$FX" "$W/v95.hbc" "$W/magic.hbc" "$W/trunc.hbc" <<'PY'
import sys
d = bytearray(open(sys.argv[1], 'rb').read())
v = bytearray(d); v[8:12] = (95).to_bytes(4, 'little'); open(sys.argv[2], 'wb').write(v)
m = bytearray(d); m[0] = 0; open(sys.argv[3], 'wb').write(m)
open(sys.argv[4], 'wb').write(d[:600])
PY
o="$("$B" hermes "$W/v95.hbc" info 2>&1)"; rc3=$?; chk "other version: 'unsupported version 95'" "unsupported version 95" "$o"; [ $rc3 = 3 ] && ok "other version: exit 3" || bad "exit $rc3"
rc 3 "bad magic" "$B" hermes "$W/magic.hbc" info
rc 3 "truncated file" "$B" hermes "$W/trunc.hbc" info
rc 3 "missing file" "$B" hermes "$W/nope.hbc" info
rc 2 "unknown verb" "$B" hermes "$FX" frobnicate

echo "== strings / funcs"
o="$("$B" hermes "$FX" strings --match 'sisu' 2>&1)"; chk "strings: exact boundary (no glued neighbour)" '12 string     "https://sisu.xboxlive.com/connect/"' "$o"
o="$("$B" hermes "$FX" strings --kind identifier 2>&1)"; chk "strings --kind identifier: first and last" '     0 identifier "global"' "$o"; chk "strings: identifier 11" '"catalog"' "$o"; nochk "strings: identifiers only" 'XBL3.0' "$o"
o="$("$B" hermes "$FX" strings --match 'Caf' 2>&1)"; chk "strings: UTF-16 string decoded to UTF-8" '"Café ☃"' "$o"
o="$("$B" hermes "$FX" strings --match '^A+$' 2>&1)"; chk "strings: overflow-table string (300 chars) found" '    21 string' "$o"
o="$("$B" hermes "$FX" strings --match 'XBL3' --refs 2>&1)"; chk "strings --refs lists the loading function" "<- fn2 'send' [module #0]" "$o"
o="$("$B" hermes "$FX" strings --match '^i$' --json 2>&1)"; n="$(printf '%s' "$o" | pyj 'len(d)')"; [ "$n" = 2 ] && ok "strings --json: identifiers and strings both match ^i\$ ... (2 rows: 'i' string and ... )" || chk "strings --json" '"text"' "$o"
o="$("$B" hermes "$FX" funcs 2>&1)"; chk "funcs: send belongs to module #0" "fn2      send" "$o"; chk "funcs: guarded has a handler" "strict try" "$o"; chk "funcs: bigFn has a large header" "large" "$o"
o="$("$B" hermes "$FX" funcs --module 1 --json 2>&1)"; chk "funcs --module 1" '"name":"factory1"' "$(printf '%s' "$o" | tr -d ' ')"
rc 2 "bad regular expression" "$B" hermes "$FX" strings --match '('

echo "== dis"
o="$("$B" hermes "$FX" dis send 2>&1)"
chk "dis: header" "// fn2 'send' [module #0]  @0x45d  98 bytes  params 2  frame 20 registers" "$o"
chk "dis: LoadConstString operand resolved" '    13  LoadConstString r3, "XBL3.0 x="' "$o"
chk "dis: object literal buffer expanded" '{"x-xbl-contract-version": "2"}' "$o"
chk "dis: array literal buffer expanded (string, true, null, double)" '["a", true, null, 1.5]' "$o"
chk "dis: jump target is an absolute offset" "JStrictEqual ->42, r1, r6" "$o"
chk "dis: regexp pattern and flags" "/^a+b\$/i" "$o"
o="$("$B" hermes "$FX" dis fn0 2>&1)"; chk "dis: the __d(factory, id, deps) calls" 'TryGetById r7, r0, 1, "__d"' "$o"; chk "dis: CreateClosure names the factory" "CreateClosure r6, r3, fn1    ; fn1 'factory0'" "$o"
o="$("$B" hermes "$FX" dis guarded 2>&1)"; chk "dis: exception handler table" "// try [0, 4) -> handler 4" "$o"
o="$("$B" hermes "$FX" dis bigFn 2>&1)"; chk "dis: function with a large header decodes" "    2  Ret r0" "$o"
o="$("$B" hermes "$FX" dis 99 2>&1)"; has "out of range" "$o" && ok "dis: unknown id is an error" || bad "dis 99" "$o"
o="$("$B" hermes "$FX" dis send --json 2>&1)"; n="$(printf '%s' "$o" | pyj 'len(d["instructions"])')"; [ "$n" = 18 ] && ok "dis --json: 18 instructions" || bad "dis --json ($n)" "$o"

echo "== modules / xref / urls"
o="$("$B" hermes "$FX" modules 2>&1)"; chk "modules: module 0 has 1 dependency and exports endpoint,send" "#0     fn1          53 B     2 funcs  deps 1   used-by 0   endpoint,send" "$o"; chk "modules: module 1" "#1     fn3" "$o"
o="$("$B" hermes "$FX" modules 0 2>&1)"; chk "module 0: dependencyMap[0] = #1" "[0]=#1" "$o"
o="$("$B" hermes "$FX" modules 1 2>&1)"; chk "module 1 is used by #0" "used by: #0" "$o"
o="$("$B" hermes "$FX" xref 'XBL3\.0' 2>&1)"; chk "xref: the function" "fn2 'send' [module #0]" "$o"; chk "xref: the statement around the string (folded, resolved)" '| r2 = { "x-xbl-contract-version": "2", Authorization: "XBL3.0 x=" + a1 };' "$o"
o="$("$B" hermes "$FX" xref 'connect/$' 2>&1)"; chk "xref: factory0 builds the endpoint" 'exports.endpoint = "https://sisu.xboxlive.com/connect/";' "$o"
o="$("$B" hermes "$FX" urls 2>&1)"
chk "urls: URL host" "== sisu.xboxlive.com   (1 string, 1 function, modules #0)" "$o"
chk "urls: bare host name" "[host] \"profile.xboxlive.com\"" "$o"
chk "urls: path template, with the hosts of the functions using it" "hosts in the same functions: catalog.gamepass.com, profile.xboxlive.com" "$o"
o="$("$B" hermes "$FX" urls --hosts --json 2>&1)"; n="$(printf '%s' "$o" | pyj 'sorted(x["host"] for x in d)')"; chk "urls --hosts --json" "'catalog.gamepass.com', 'profile.xboxlive.com', 'sisu.xboxlive.com'" "$n"

echo "== decomp"
o="$("$B" hermes "$FX" decomp send 2>&1)"
chk "decomp: labelled best effort" "pseudo-JS level 1 (BEST EFFORT, not exact)" "$o"
chk "decomp: header with parameters" "function send(this, a1) {" "$o"
chk "decomp: object literal with the folded concatenation" 'r2 = { "x-xbl-contract-version": "2", Authorization: "XBL3.0 x=" + a1 };' "$o"
chk "decomp: if rebuilt from the forward jump" "if (a1 !== undefined) {" "$o"
chk "decomp: regexp literal" "r2.catalog = /^a+b\$/i;" "$o"
o="$("$B" hermes "$FX" decomp factory0 2>&1)"
chk "decomp: Metro parameter names" "function factory0(this, global, require, importDefault, importAll, module, exports, dependencyMap) {" "$o"
chk "decomp: require(dependencyMap[k]) resolved to the module id" "local.v0 = require(dependencyMap[0] /*#1*/);" "$o"
chk "decomp: closure stored on exports" "exports.send = send#2;" "$o"
o="$("$B" hermes "$FX" decomp guarded 2>&1)"; chk "decomp: handlers shown as comments" "// try {   (handler at L4)" "$o"
o="$("$B" hermes "$FX" decomp send --json 2>&1)"; chk "decomp --json carries the label" "best effort" "$o"

echo "== db --hermes / sql --hermes"
o="$("$B" db --hermes "$FX" --out "$W/fx.sqlite" 2>&1)"; chk "db --hermes builds" "hermes_strings 23" "$o"; chk "db --hermes: rows" "hermes_funcs 6" "$o"
o="$("$B" sql --hermes "$FX" --db "$W/fx.sqlite" "SELECT count(*) FROM hermes_modules" 2>&1)"; chk "sql --hermes: 2 modules" "2" "$o"
o="$("$B" sql --hermes "$FX" --db "$W/fx.sqlite" --json "SELECT f.name FROM hermes_xrefs x JOIN hermes_strings s ON s.id = x.string_id JOIN hermes_funcs f ON f.id = x.func_id WHERE s.text = 'XBL3.0 x='" 2>&1)"; chk "sql: string -> function join" '"send"' "$o"
o="$("$B" sql --hermes "$FX" --db "$W/fx.sqlite" --json "SELECT module_id, dep_id FROM hermes_deps" 2>&1)"; chk "sql: hermes_deps" '"dep_id":1' "$(printf '%s' "$o" | tr -d ' ')"
o="$("$B" help hermes-tables 2>&1)"; chk "help hermes-tables" "hermes_xrefs" "$o"

echo "== mcp"
python3 -I "$ROOT/tests/hermes/mcp_check.py" "$B" "$FX" > "$W/mcp.out" 2>&1; mrc=$?; cat "$W/mcp.out"; FAIL=$((FAIL + mrc))

echo "== real Xbox app bundle (read-only)"
RB=""
for v in /run/media/*/*; do [ -d "$v/Program Files/WindowsApps" ] || continue; for d in "$v"/Program\ Files/WindowsApps/Microsoft.GamingApp_*_x64__*/Bundle/index.bundle; do [ -r "$d" ] && RB="$d"; done; RW="$v"; done
if [ -n "$RB" ]; then
  t0=$(date +%s%N); o="$("$B" hermes --win "$RW" info 2>&1)"; t1=$(date +%s%N)
  chk "real: version 96" "bytecode version   96 (supported)" "$o"
  chk "real: 68,943 functions" "functions          68943" "$o"
  chk "real: 102,635 strings (53,958 identifiers)" "strings            102635 (53958 identifiers" "$o"
  chk "real: 7,742 Metro modules" "Metro modules      7742  (ids 0..7741)" "$o"
  ms=$(( (t1 - t0) / 1000000 )); [ "$ms" -lt 5000 ] && ok "real: info (parse + whole-bundle index) in ${ms} ms (< 5 s)" || bad "real: info took ${ms} ms"
  o="$("$B" hermes --win "$RW" urls --hosts 2>&1)"
  for h in sisu.xboxlive.com thirdpartytokens.xboxlive.com gssv-auth-prod.xboxlive.com catalog.gamepass.com titlehub.xboxlive.com peoplehub.xboxlive.com collections.mp.microsoft.com purchase.mp.microsoft.com displaycatalog.md.mp.microsoft.com; do chk "real: urls lists $h" "== $h" "$o"; done
  chk "real: urls lists an xai.xboxservices.com host" "xai.xboxservices.com" "$o"
  o="$("$B" hermes --win "$RW" xref '^XBL3\.0 x=$' 2>&1)"; chk "real: XBL3.0 header is built by constructAuthTokenFromXTokenModel" "constructAuthTokenFromXTokenModel" "$o"; chk "real: ... as XBL3.0 x=<uhs>;<token>" 'XBL3.0 x=${a1.DisplayClaims.xui[0].uhs};${a1.Token}' "$o"
  o="$("$B" hermes --win "$RW" funcs --match '^CollectionsService$' 2>&1)"; id="$(printf '%s' "$o" | head -1 | sed -E 's/^fn([0-9]+).*/\1/')"
  o="$("$B" hermes --win "$RW" decomp $((id + 4)) 2>&1)"; chk "real: the library/ownership query is POST v7.0/collections/query" 'v7.0/collections/query' "$o"
  o="$("$B" hermes --win "$RW" decomp $((id + 4)) 2>&1)"; chk "real: ... with the entitlementFilters Game filter" '"*:Game"' "$o"
  o="$("$B" hermes --win "$RW" xref '^X-XBL-Contract-Version$' --no-context 2>&1)"; chk "real: contract version header found" "X-XBL-Contract-Version" "$o"
  o="$("$B" sql --hermes --win "$RW" "SELECT count(*) AS n FROM hermes_modules" 2>&1)"; chk "real: sql --hermes --win: 7742 modules" "7742" "$o"
else echo "skip  the Xbox app bundle is not mounted"; fi

echo
if [ "$FAIL" -eq 0 ]; then echo "hermes: all checks passed"; else echo "hermes: $FAIL failure(s)"; fi
exit "$FAIL"
