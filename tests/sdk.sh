#!/usr/bin/env bash
# tests/sdk.sh [path/to/reverseme] -- `reverseme sdk` (docs/release/SDK.md).
#   1. CLI shape: help, usage errors, `sdk list --json`
#   2. on reach_tag_test.exe (it embeds Havok, FMOD and OpenSSL): detect, determinism, seeds are members,
#      custom seeds (--seed-range / --seed-name / --seed-string) agree with SQL, names --dry-run / --apply
#      / idempotence into a SCRATCH store, classes, entry, extract (--no-decompile and a small real one),
#      db --sdk tables agree with the verb
#   3. (when haloreach.dll is present) the same SDKs are found there; Havok reflection yields classes
# NEVER touches the real store: a scratch store, annotation dir and cache under $RM_TEST_SCRATCH
# (default ~/.cache/reverseme-sdk/test). A missing binary skips its section cleanly.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
FAIL=0; PASS=0; SKIP=0
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; PASS=$((PASS + 1)); }
skip() { printf 'skip  %s\n' "$*"; SKIP=$((SKIP + 1)); }
eq()   { if [ "$2" = "$3" ]; then ok "$1 ($2)"; else fail "$1: '$2' != '$3'"; fi; }
ge()   { if [ "$2" -ge "$3" ] 2>/dev/null; then ok "$1 ($2 >= $3)"; else fail "$1: '$2' < '$3'"; fi; }

SRC="${RM_SRC_ROOT:-${REVERSEME_ROOT:-}}"
for c in "$SRC" "$ROOT" "$HOME/repos/reverseme"; do
  [ -n "$c" ] && [ -d "$c/.reverseme/annotations" ] && { SRC="$c"; break; }
done
W="${RM_TEST_SCRATCH:-$HOME/.cache/reverseme-sdk/test}"
S="$W/store"; A="$W/annot"; TRASH="$W/trash"
mkdir -p "$S/.reverseme" "$A" "$W/cache" "$W/tmp" "$TRASH"
find_mod() {   # find_mod <basename> <env override> -> path or empty
  local p="${2:-}"; [ -f "$p" ] && { echo "$p"; return; }
  awk -F'\t' -v m="$1" '$1==m{print $2}' "$SRC/.reverseme/dllpaths.txt" 2>/dev/null | head -1
}
RTT="$(find_mod reach_tag_test.exe "${RM_TEST_RTT:-}")"; HR="$(find_mod haloreach.dll "${RM_TEST_HALOREACH:-}")"
: > "$S/.reverseme/dllpaths.txt"
[ -f "$RTT" ] && printf 'reach_tag_test.exe\t%s\n' "$RTT" >> "$S/.reverseme/dllpaths.txt"
[ -f "$HR" ] && printf 'haloreach.dll\t%s\n' "$HR" >> "$S/.reverseme/dllpaths.txt"
for f in "$RTT" "$HR"; do   # a scratch COPY of the module's annotations, so --apply cannot reach the real store
  [ -f "$f" ] || continue; sha="$(sha256sum "$f" | cut -c1-16)"
  cp "$SRC/.reverseme/annotations/$sha.jsonl" "$A/" 2>/dev/null || : > "$A/$sha.jsonl"
done
export REVERSEME_ROOT="$S" REVERSEME_ANNOT_DIR="$A" REVERSEME_CACHE_DIR="$W/cache" REVERSEME_NO_PREFETCH=1 REVERSEME_QUIET_NAMES=1
unset REVERSEME_PROFILE REVERSEME_SIGDIR REVERSEME_DLL_ROOTS
pj() { python3 -c "import json,sys; d=json.load(sys.stdin); $1"; }   # pj '<expr using d>' reads JSON on stdin

# ---- 1. CLI shape ------------------------------------------------------------------------------
"$B" help sdk > "$W/tmp/help" 2>&1 && grep -q 'sdk extract' "$W/tmp/help" && ok "help sdk" || fail "help sdk"
"$B" sdk > /dev/null 2> "$W/tmp/err"; eq "sdk with no arguments exits 2" "$?" 2
"$B" sdk bogus x > /dev/null 2> "$W/tmp/err"; r=$?; eq "unknown subcommand exits 2" "$r" 2
grep -q 'unknown subcommand' "$W/tmp/err" && ok "unknown subcommand is named" || fail "unknown subcommand message"
n="$("$B" sdk list --json | pj 'print(len(d["profiles"]))')"; ge "sdk list --json: built-in profiles" "$n" 15
"$B" sdk list --json | pj 'sys.exit(0 if any(p["name"]=="havok" and p["reflection"]=="hkclass" for p in d["profiles"]) else 1)' && ok "havok profile has reflection" || fail "havok profile"

# ---- 2. reach_tag_test.exe -----------------------------------------------------------------------
M=reach_tag_test.exe
if [ ! -f "$RTT" ]; then skip "reach_tag_test.exe not found (set RM_TEST_RTT): sections 2 skipped"; else
REAL="$SRC/.reverseme/annotations/$(sha256sum "$RTT" | cut -c1-16).jsonl"; REAL_SUM="$(sha256sum "$REAL" 2>/dev/null | cut -c1-16)"
"$B" sdk detect "$M" --json > "$W/tmp/detect.json" 2>/dev/null
pj 'sys.exit(0 if {s["sdk"]:s["verdict"] for s in d["sdks"]}.get("havok")=="embedded" else 1)' < "$W/tmp/detect.json" && ok "detect: havok embedded" || fail "detect: havok embedded"
pj 'sys.exit(0 if all(s["verdict"]=="embedded" for s in d["sdks"] if s["sdk"] in ("fmod","openssl")) and sum(1 for s in d["sdks"] if s["sdk"] in ("fmod","openssl"))==2 else 1)' < "$W/tmp/detect.json" && ok "detect: fmod and openssl embedded" || fail "detect: fmod/openssl"

"$B" sdk members "$M" havok --json > "$W/tmp/m1.json" 2>/dev/null; "$B" sdk members "$M" havok --json > "$W/tmp/m2.json" 2>/dev/null
eq "members is deterministic" "$(sha256sum < "$W/tmp/m1.json" | cut -c1-16)" "$(sha256sum < "$W/tmp/m2.json" | cut -c1-16)"
N="$(pj 'print(d["members"])' < "$W/tmp/m1.json")"; ge "havok members" "$N" 5000
"$B" sdk members "$M" havok --seeds-only --json > "$W/tmp/seeds.json" 2>/dev/null
pj 'import json; m={f["rva"] for f in json.load(open("'"$W"'/tmp/m1.json"))["functions"]}; s={f["rva"] for f in d["functions"]}; print(len(s), len(s-m))' < "$W/tmp/seeds.json" > "$W/tmp/ss"
read -r NS MISS < "$W/tmp/ss"; ge "direct-evidence functions" "$NS" 300; eq "every direct-evidence function is a member" "$MISS" 0
ge "growing adds functions" "$N" "$((NS + 1000))"
pj 'import collections; bad=[f for f in d["functions"] if not f["evidence"] or not (0.5 <= f["conf"] <= 1.0)]; sys.exit(1 if bad else 0)' < "$W/tmp/m1.json" && ok "every member has evidence and 0.5 <= conf <= 1" || fail "evidence / confidence range"

# custom seeds agree with SQL
LO="$("$B" sql "$M" -q --csv --raw "select min(rva) from functions where rva >= 0x1036000 and size > 16" 2>/dev/null | tail -1)"
HI="$("$B" sql "$M" -q --csv --raw "select max(rva) + 1 from (select rva from functions where rva >= $LO order by rva limit 6)" 2>/dev/null | tail -1)"
CNT="$("$B" sql "$M" -q --csv --raw "select count(*) from functions where rva >= $LO and rva < $HI" 2>/dev/null | tail -1)"
LOX="$(printf '%x' "$LO")"; HIX="$(printf '%x' "$HI")"
"$B" sdk members "$M" fixture --seed-range "$LOX-$HIX" --seeds-only --json 2>/dev/null | pj 'print(d["members"])' > "$W/tmp/r1"
eq "--seed-range selects exactly the functions in the range" "$(cat "$W/tmp/r1")" "$CNT"
HKN="$("$B" sql "$M" -q --csv --raw "select count(*) from functions where name glob 'hk*' and name not like '%\_PROP' escape '\\'" 2>/dev/null | tail -1)"
"$B" sdk members "$M" fixture --seed-name 'hk*' --seeds-only --json 2>/dev/null | pj 'print(sum(1 for f in d["functions"] if any(e["kind"]=="name" for e in f["evidence"])))' > "$W/tmp/r2"
ge "--seed-name 'hk*' agrees with the store's hk names (SQL: $HKN, _PROP guesses excluded)" "$(cat "$W/tmp/r2")" "$HKN"
"$B" sdk members "$M" fixture --seed-string '^hkpWorld$' --seeds-only --json 2>/dev/null | pj 'print(d["members"])' > "$W/tmp/r3"
ge "--seed-string finds the class-name users" "$(cat "$W/tmp/r3")" 1
"$B" sdk members "$M" nosuchsdk > /dev/null 2> "$W/tmp/err"; eq "unknown sdk without seeds exits 1" "$?" 1
"$B" sdk members "$M" havok --explain "$LOX" 2>/dev/null | grep -q '^// explain' && ok "--explain prints" || fail "--explain"

# names: dry-run, apply into the scratch store, idempotent, real store untouched
"$B" sdk names "$M" havok --json > "$W/tmp/names.json" 2>/dev/null
NN="$(pj 'print(len(d["names"]))' < "$W/tmp/names.json")"; ge "names proposed" "$NN" 100
"$B" sdk names "$M" havok --apply --dry-run > /dev/null 2>&1; BEFORE="$(sha256sum "$A"/*.jsonl | sha256sum | cut -c1-16)"
"$B" sdk names "$M" havok --apply --dry-run > /dev/null 2>&1; eq "--dry-run writes nothing" "$(sha256sum "$A"/*.jsonl | sha256sum | cut -c1-16)" "$BEFORE"
"$B" sdk names "$M" havok --apply > "$W/tmp/apply1" 2>&1; grep -q '^// wrote' "$W/tmp/apply1" && ok "--apply writes records" || fail "--apply"
"$B" names "$M" list --by sdk:havok 2>/dev/null | grep -c . > "$W/tmp/nl"; ge "names list sees by=sdk:havok" "$(cat "$W/tmp/nl")" 10
AFTER1="$(sha256sum "$A"/*.jsonl | sha256sum | cut -c1-16)"
"$B" sdk names "$M" havok --apply > "$W/tmp/apply2" 2>&1; eq "second --apply is idempotent" "$(sha256sum "$A"/*.jsonl | sha256sum | cut -c1-16)" "$AFTER1"
eq "the real annotation store is untouched" "$(sha256sum "$REAL" 2>/dev/null | cut -c1-16)" "$REAL_SUM"

"$B" sdk classes "$M" havok hkpWorld > "$W/tmp/cls" 2>/dev/null; grep -q '^struct hkpWorld {' "$W/tmp/cls" && ok "classes: hkpWorld as a struct" || fail "classes hkpWorld"
ge "hkpWorld struct lines" "$(wc -l < "$W/tmp/cls")" 20
"$B" sdk entry "$M" havok --json > "$W/tmp/entry.json" 2>/dev/null
pj 'sys.exit(0 if d["entry_points"]>0 and d["callbacks"]>0 and d["entries"] and d["callbacks_out"] else 1)' < "$W/tmp/entry.json" && ok "entry: entry points and callbacks" || fail "entry"

# extract: index only, then a small real decompile (the seed-range fixture)
X="$W/extract"; [ -d "$X" ] && mv "$X" "$TRASH/extract.$(date +%s%N)"
"$B" sdk extract "$M" havok --out "$X/full" --no-decompile > "$W/tmp/x1" 2>&1; [ -f "$X/full/index.md" ] && ok "extract --no-decompile: index.md" || fail "extract index"
eq "members.tsv rows == members" "$(($(wc -l < "$X/full/members.tsv") - 1))" "$N"
[ -f "$X/full/entry_points.tsv" ] && [ -f "$X/full/callgraph.tsv" ] && [ -f "$X/full/names.tsv" ] && [ -f "$X/full/classes.h" ] && ok "extract side files" || fail "extract side files"
"$B" sdk extract "$M" fixture --seed-range "$LOX-$HIX" --seeds-only --out "$X/small" --jobs 2 > "$W/tmp/x2" 2>&1
NF="$(find "$X/small" -name '*.c' -not -path '*/.work/*' | wc -l)"; ge "extract wrote source files" "$NF" 1
grep -rl '^{$' "$X/small" --include='*.c' --exclude-dir=.work > /dev/null 2>&1 && ok "extracted files contain decompiled bodies" || fail "decompiled bodies"

# SQL tables agree with the verb
"$B" db "$M" --sdk havok -q > /dev/null 2>&1
eq "sdk_members rows == members" "$("$B" sql "$M" -q --csv --raw "select count(*) from sdk_members where sdk = 'havok'" 2>/dev/null | tail -1)" "$N"
ge "sdk_classes rows" "$("$B" sql "$M" -q --csv --raw "select count(*) from sdk_classes" 2>/dev/null | tail -1)" 50
ge "sdk_fields rows" "$("$B" sql "$M" -q --csv --raw "select count(*) from sdk_fields where class = 'hkpWorld'" 2>/dev/null | tail -1)" 20
ge "sdk_edges 'in' rows" "$("$B" sql "$M" -q --csv --raw "select count(*) from sdk_edges where kind = 'in'" 2>/dev/null | tail -1)" 100
fi

# ---- 3. haloreach.dll ----------------------------------------------------------------------------
if [ ! -f "$HR" ]; then skip "haloreach.dll not found: section 3 skipped"; else
"$B" sdk detect haloreach.dll --json > "$W/tmp/hdetect.json" 2>/dev/null
for s in havok fmod openssl; do
  pj 'sys.exit(0 if {x["sdk"]:x["verdict"] for x in d["sdks"]}.get("'$s'")=="embedded" else 1)' < "$W/tmp/hdetect.json" && ok "haloreach.dll: $s embedded" || fail "haloreach.dll: $s"
done
"$B" sdk members haloreach.dll havok --json > "$W/tmp/hm.json" 2>/dev/null
HN="$(pj 'print(d["members"])' < "$W/tmp/hm.json")"; ge "haloreach.dll havok members" "$HN" 2500; [ "$HN" -le 4000 ] && ok "haloreach.dll havok members bounded ($HN)" || fail "havok members too many ($HN)"
"$B" sdk classes haloreach.dll havok --json 2>/dev/null | pj 'print(len(d["classes"]))' > "$W/tmp/hc"; ge "haloreach.dll reflected classes" "$(cat "$W/tmp/hc")" 50
fi


# ---- 4. auto mode, residual, unknown libraries, stitching, types (sdk2) ---------------------------------
"$B" sdk list --json | pj 'print(len(d["profiles"]))' > "$W/tmp/np"; ge "built-in profiles incl. CRT / STL / middleware" "$(cat "$W/tmp/np")" 40
"$B" sdk list --json | pj 'sys.exit(0 if {"msvc-crt","msvc-stl"} <= {p["name"] for p in d["profiles"]} else 1)' && ok "msvc-crt and msvc-stl profiles" || fail "crt/stl profiles"
"$B" help sdk 2>/dev/null | grep -q 'sdk residual' && "$B" help sdk 2>/dev/null | grep -q -- '--holdout' && ok "help sdk documents auto / residual / --from / --holdout" || fail "help sdk (new verbs)"
"$B" sdk residual > /dev/null 2>&1; eq "sdk residual without a module exits 2" "$?" 2
if [ ! -f "$HR" ]; then skip "haloreach.dll not found: auto / residual checks skipped"; else
"$B" sdk residual haloreach.dll --json > "$W/tmp/res.json" 2>/dev/null; "$B" sdk residual haloreach.dll --json > "$W/tmp/res2.json" 2>/dev/null
eq "residual is deterministic" "$(sha256sum < "$W/tmp/res.json" | cut -c1-16)" "$(sha256sum < "$W/tmp/res2.json" | cut -c1-16)"
pj 'a=d["attributed"]; r=d["residual"]; t=d["functions"]; sys.exit(0 if a+r==t and 6000<=a<=15000 and r>=15000 and len(d["functions_list"])==r else 1)' < "$W/tmp/res.json" && ok "residual + attributed == all functions; sane split" || fail "residual accounting"
RN="$(pj 'print(d["residual"])' < "$W/tmp/res.json")"
eq "residual --rvas lines == residual" "$("$B" sdk residual haloreach.dll --rvas 2>/dev/null | grep -c '^0x')" "$RN"
"$B" sdk detect haloreach.dll --json > "$W/tmp/hdetect2.json" 2>/dev/null
pj 'att=d["attributed"]; tot=sum(x["members"] for x in d["sdks"]); sys.exit(0 if tot==att else 1)' < "$W/tmp/hdetect2.json" && ok "detect: every function has at most one owner (member counts add up)" || fail "detect partition"
pj 'sys.exit(0 if {x["sdk"]:x["kind"] for x in d["sdks"]}.get("msvc-crt")=="crt" else 1)' < "$W/tmp/hdetect2.json" && ok "detect: the C runtime is attributed as a crt library" || fail "detect crt"
AO="$W/auto"; [ -d "$AO" ] && mv "$AO" "$TRASH/auto.$(date +%s%N)"
"$B" sdk auto haloreach.dll --out "$AO" --no-decompile > "$W/tmp/auto1" 2>&1
[ -f "$AO/index.md" ] && [ -f "$AO/libs.tsv" ] && [ -f "$AO/residual.tsv" ] && [ -f "$AO/residual.rvas" ] && ok "auto --out: index.md libs.tsv residual.tsv residual.rvas" || fail "auto --out files"
[ -d "$AO/havok" ] && [ -d "$AO/fmod" ] && [ -d "$AO/openssl" ] && [ -f "$AO/havok/members.tsv" ] && ok "auto --out: one directory per library" || fail "auto per-library dirs"
eq "libs.tsv + residual.tsv == all functions" "$(( $(wc -l < "$AO/libs.tsv") - 1 + $(wc -l < "$AO/residual.tsv") - 1 ))" "$(pj 'print(d["functions"])' < "$W/tmp/res.json")"
eq "residual.rvas == residual" "$(wc -l < "$AO/residual.rvas")" "$RN"
# the other tools take the residual: decompile-all --residual leaves the library functions out
NALL="$("$B" decompile-all haloreach.dll --out "$W/da_all" --range 0x9000-0xd000 --no-warm 2>&1 | grep -o '[0-9]* functions selected' | head -1 | cut -d' ' -f1)"
NRES="$("$B" decompile-all haloreach.dll --out "$W/da_res" --range 0x9000-0xd000 --residual --no-warm 2>&1 | grep -o '[0-9]* functions selected' | head -1 | cut -d' ' -f1)"
[ -n "$NALL" ] && [ -n "$NRES" ] && [ "$NRES" -lt "$NALL" ] && ok "decompile-all --residual selects fewer functions ($NRES < $NALL)" || fail "decompile-all --residual ($NRES vs $NALL)"
# SQL: sdk_members is a partition and game_code_v is the residual
"$B" db haloreach.dll --sdk auto -q > /dev/null 2>&1
# the index can hold a few chunk starts (funclets) that the `functions` table folds into their owner: compare on the functions both know
"$B" sql haloreach.dll -q --csv --raw "select printf('0x%X',rva) from functions" 2>/dev/null | grep '^0x' | sort > "$W/tmp/fn_all"
"$B" sdk residual haloreach.dll --rvas 2>/dev/null | grep '^0x' | sort > "$W/tmp/fn_res"
eq "game_code_v == residual (functions in both)" "$("$B" sql haloreach.dll -q --csv --raw "select count(*) from game_code_v" 2>/dev/null | tail -1)" "$(comm -12 "$W/tmp/fn_all" "$W/tmp/fn_res" | wc -l)"
eq "sdk_members has one row per function" "$("$B" sql haloreach.dll -q --csv --raw "select count(*) - count(distinct func) from sdk_members" 2>/dev/null | tail -1)" 0
fi

if [ ! -f "$RTT" ]; then skip "reach_tag_test.exe not found: ground-truth checks skipped"; else
"$B" sdk auto "$M" --out "$W/auto_rtt" --no-decompile --no-unknown > /dev/null 2>&1
if [ -f "$W/auto_rtt/libs.tsv" ] && [ -f "$A/$(sha256sum "$RTT" | cut -c1-16).jsonl" ]; then
  python3 - "$W/auto_rtt" "$A/$(sha256sum "$RTT" | cut -c1-16).jsonl" > "$W/tmp/prec" <<'PY'
import json,csv,re,sys
out,ann=sys.argv[1:3]; a={}
for l in open(ann):
    r=json.loads(l)
    if r.get('by') in ('proj','registrations') and r.get('name') and not r['name'].startswith('sub_'): a[int(r['rva'],16)]=(r['name'],r['by'])
libs={}; allfn=set()
for r in csv.DictReader(open(out+'/libs.tsv'),delimiter='\t'): libs[int(r['rva'],16)]=r['library']; allfn.add(int(r['rva'],16))
for r in csv.DictReader(open(out+'/residual.tsv'),delimiter='\t'): allfn.add(int(r['rva'],16))
lib=re.compile(r'^(hk|FMOD|fmod|EVP_|BN_|RSA_|ASN1_|X509|SSL_|BIO_|jpeg_|jinit_|inflate|deflate|std::|__scrt|__acrt)'); game=re.compile(r'^(c|s|t)_[a-z]')
gt=[r for r,(n,b) in a.items() if r in allfn and (b=='registrations' or game.match(n))]; lt=[r for r,(n,b) in a.items() if r in allfn and lib.match(n)]
print(len(gt), sum(1 for r in gt if r in libs), len(lt), sum(1 for r in lt if r in libs))
PY
  read -r GT GFP LT LHIT < "$W/tmp/prec"
  [ "${GT:-0}" -ge 1000 ] && [ "$((GFP * 100))" -le "$((GT * 2))" ] && ok "exclusion precision: $GFP of $GT known game-code functions attributed to a library (<= 2%)" || fail "exclusion precision ($GFP of $GT)"
  [ "${LT:-0}" -ge 100 ] && [ "$((LHIT * 100))" -ge "$((LT * 90))" ] && ok "library recall: $LHIT of $LT library-named functions attributed (>= 90%)" || fail "library recall ($LHIT of $LT)"
else skip "no libs.tsv or annotation copy for the ground-truth check"; fi
# unknown libraries: take two profiles away and the search must find them again
"$B" sdk auto "$M" --without fmod,libjpeg --json > "$W/tmp/unk.json" 2>/dev/null
pj 'sys.exit(0 if len(d["unknown"])>=1 and d["unknown"][0]["functions"]>=100 and d["unknown"][0]["evidence"] else 1)' < "$W/tmp/unk.json" && ok "unknown-library search finds a removed profile's library (with evidence)" || fail "unknown-library search"
fi

if [ ! -f "$HR" ] || [ ! -f "$RTT" ]; then skip "name transfer / vtable stitching / types need haloreach.dll and reach_tag_test.exe"; else
"$B" sdk names haloreach.dll havok --from "$M" --json > "$W/tmp/xn.json" 2> "$W/tmp/xn.err"
grep -q '^\[sdk\] vtables:' "$W/tmp/xn.err" && ok "stitching reports its summary" || fail "stitching summary"
LAB="$(grep -o '[0-9]* labeled' "$W/tmp/xn.err" | head -1 | cut -d' ' -f1)"; ge "vtables labeled (reflection + aligned with $M)" "${LAB:-0}" 25
MATCHED="$(grep -o '[0-9]* function(s) matched' "$W/tmp/xn.err" | head -1 | cut -d' ' -f1)"; ge "functions matched to $M by structure" "${MATCHED:-0}" 1500
pj 'sys.exit(0 if sum(1 for n in d["names"] if "matched to reach_tag_test.exe" in n["evidence"])>=100 else 1)' < "$W/tmp/xn.json" && ok "names carried over from $M have their evidence" || fail "carried-over names"
"$B" sdk names haloreach.dll havok --from "$M" --json 2>/dev/null | pj 'import hashlib; print(hashlib.sha256(json.dumps(d,sort_keys=True).encode()).hexdigest()[:16])' > "$W/tmp/xh1" 2>/dev/null
"$B" sdk names haloreach.dll havok --from "$M" --json 2>/dev/null | pj 'import hashlib; print(hashlib.sha256(json.dumps(d,sort_keys=True).encode()).hexdigest()[:16])' > "$W/tmp/xh2" 2>/dev/null
eq "names --from is deterministic" "$(cat "$W/tmp/xh1")" "$(cat "$W/tmp/xh2")"
"$B" sdk names haloreach.dll havok --from "$M" --holdout 1.0 > "$W/tmp/hold" 2>/dev/null
grep -q 'string-oracle pairs' "$W/tmp/hold" && ok "hold-out evaluation runs" || fail "hold-out evaluation"
WORST="$(grep -o 'precision *[0-9.]*%' "$W/tmp/hold" | grep -o '[0-9.]*' | sort -n | head -1)"
python3 -c "import sys; sys.exit(0 if float('${WORST:-0}')>=95.0 else 1)" && ok "hold-out precision >= 95% on every measure (worst ${WORST}%)" || fail "hold-out precision (${WORST}%)"
"$B" sdk types haloreach.dll havok --from "$M" --out "$W/hk.h" > "$W/tmp/ty" 2>&1; ge "types: structs generated" "$(grep -c '^struct hk[A-Za-z0-9_]* {' "$W/hk.h")" 300
grep -q 'hkpWorldCinfo__SimulationType_e32 simulationType' "$W/hk.h" && ok "types: hkEnum<?,int32> became a named enum type (taken from $M)" || fail "types: enum link"
grep -q 'struct hkpSimulation \* simulation' "$W/hk.h" && ok "types: pointers to reflected classes are typed" || fail "types: typed pointers"
if command -v clang > /dev/null 2>&1; then clang -target x86_64-pc-windows-msvc -fsyntax-only "$W/hk.h" > "$W/tmp/clang" 2>&1 && ok "types: the generated header compiles (clang)" || fail "types: header does not compile"; else skip "clang not installed: header compile check skipped"; fi
[ -f "$W/hk.h.apply.json" ] && ok "types: apply.json written" || fail "types apply.json"
X2="$W/extract2"; [ -d "$X2" ] && mv "$X2" "$TRASH/extract2.$(date +%s%N)"
"$B" sdk extract haloreach.dll havok --from "$M" --out "$X2/a" --jobs 4 > "$W/tmp/x3" 2>&1
for f in index.md reading_order.md unresolved.tsv entry_digests.md; do [ -f "$X2/a/$f" ] || fail "extract: $f missing"; done; [ -f "$X2/a/reading_order.md" ] && ok "extract: reading_order.md unresolved.tsv entry_digests.md"
grep -q '^## Subsystems' "$X2/a/index.md" && grep -q '^## Physics step candidates' "$X2/a/index.md" && ok "extract: index.md has subsystems and the physics-step ranking" || fail "extract: index sections"
grep -q 'hkpWorld \*a1' "$X2/a/classes/hkpWorld.c" && ok "extract: this-types reach the decompiler (hkpWorld *a1)" || fail "extract: typed a1"
ge "extract: struct-field accesses printed by name" "$(grep -ho 'a[0-9]->[A-Za-z_]*' "$X2/a"/classes/*.c "$X2/a"/ranges/*.c 2>/dev/null | wc -l)" 500
head -1 "$X2/a/unresolved.tsv" | grep -q '^rva' && ok "unresolved.tsv has a header" || fail "unresolved.tsv"
"$B" sdk extract haloreach.dll havok --from "$M" --out "$X2/b" --jobs 4 > /dev/null 2>&1
diff -rq "$X2/a" "$X2/b" > "$W/tmp/diff" 2>&1 && ok "extract is idempotent (two runs, identical trees)" || fail "extract not idempotent: $(head -2 "$W/tmp/diff")"
fi

# ---- 5. crt-eh / thunk kinds, funclets, fingerprints, tighter CRT (sdkfix) -----------------------------
grep -q 'crt-eh' "$W/tmp/help" && grep -q 'thunk' "$W/tmp/help" && grep -q 'funclets' "$W/tmp/help" && ok "help sdk names crt-eh, thunk and funclets" || fail "help sdk kinds"
printf 'name fp\nfingerprint libjpeg\n' > "$W/tmp/fp.prof"; printf 'name bad\nkind nonsense\nbogus 1\n' > "$W/tmp/bad.prof"
"$B" sdk members "$M" fp --profile "$W/tmp/bad.prof" > /dev/null 2>&1; [ $? -ne 0 ] && ok "a profile file with an unknown directive is refused" || fail "bad profile accepted"
if [ ! -f "$HR" ]; then skip "haloreach.dll not found: section 5 skipped"; else
"$B" sdk auto haloreach.dll --json > "$W/tmp/a5.json" 2>/dev/null
pj 'L={x["name"]:x for x in d["libraries"]}; sys.exit(0 if L["msvc-eh"]["kind"]=="crt-eh" and L["import-thunks"]["kind"]=="thunk" else 1)' < "$W/tmp/a5.json" && ok "auto: msvc-eh is kind crt-eh, import-thunks is kind thunk" || fail "auto: kinds"
n="$(pj 'print({x["name"]:x["functions"] for x in d["libraries"]}.get("msvc-crt",0))' < "$W/tmp/a5.json")"; [ "$n" -le 200 ] && [ "$n" -ge 40 ] && ok "haloreach.dll msvc-crt is bounded ($n; was 862)" || fail "msvc-crt count $n"
n="$(pj 'print({x["name"]:x["functions"] for x in d["libraries"]}.get("libjpeg",0))' < "$W/tmp/a5.json")"; ge "haloreach.dll libjpeg found without strings" "$n" 245; [ "$n" -le 330 ] && ok "libjpeg bounded ($n)" || fail "libjpeg too many ($n)"
n="$(pj 'print({x["name"]:x["functions"] for x in d["libraries"]}.get("zlib",0))' < "$W/tmp/a5.json")"; ge "haloreach.dll zlib found" "$n" 45
"$B" sdk auto haloreach.dll --out "$W/auto5" --no-decompile > /dev/null 2>&1
for r in 0x8EC840 0x904860 0x906260 0x90DE20 0x911CB0; do
  o="$(awk -F'\t' -v r=$r 'toupper($1)==r{print $3}' "$W/auto5/libs.tsv")"; [ "$o" != "msvc-crt" ] && ok "$r (inside the Havok block) is not C runtime ($o)" || fail "$r still msvc-crt"; done
c="$(awk -F'\t' 'NR>1&&$3=="msvc-crt"{v=strtonum($1); if(v>=0x86C940&&v<0x912EDC)n++}END{print n+0}' "$W/auto5/libs.tsv")"; [ "$c" -le 2 ] && ok "at most 2 msvc-crt functions inside the Havok block ($c)" || fail "$c msvc-crt in the Havok block"
"$B" sdk funclets haloreach.dll --json 2>/dev/null | pj 'sys.exit(0 if d["funclets"]>=300 and d["handlers"]>=3 else 1)' && ok "funclets: found from the unwind data" || fail "funclets"
c="$(awk -F'\t' 'NR>1&&$3=="msvc-crt"&&$1~/^0x91A[1-9A-F]|^0x91B|^0x91C[0-2]/{n++}END{print n+0}' "$W/auto5/libs.tsv")"; [ "$c" -le 5 ] && ok "EH funclets in the tail are not C runtime ($c)" || fail "$c funclets claimed by msvc-crt"
a="$("$B" sdk residual haloreach.dll --json 2>/dev/null | pj 'print(d["residual"])')"; b="$("$B" sdk residual haloreach.dll --json --game crt-eh,thunk 2>/dev/null | pj 'print(d["residual"])')"
[ "$b" -gt "$a" ] && ok "--game crt-eh,thunk keeps those functions in the residual ($a -> $b)" || fail "--game ($a -> $b)"
"$B" sdk members haloreach.dll fp --profile "$W/tmp/fp.prof" --json 2>/dev/null | pj 'sys.exit(0 if d["members"]>=200 else 1)' && ok "fingerprint-only libjpeg profile finds >= 200 functions" || fail "fingerprint-only libjpeg"
fi
if [ ! -f "$RTT" ]; then skip "reach_tag_test.exe not found: fingerprint check skipped"; else
"$B" sdk members "$M" fp --profile "$W/tmp/fp.prof" --json 2>/dev/null | pj 'sys.exit(0 if d["members"]>=250 else 1)' && ok "reach_tag_test.exe: fingerprints find the real libjpeg" || fail "rtt fingerprint libjpeg"
fi

printf '\n%d passed, %d failed, %d skipped\n' "$PASS" "$FAIL" "$SKIP"
[ "$FAIL" -eq 0 ]
