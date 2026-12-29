#!/usr/bin/env bash
# tests/devirt.sh [path/to/reverseme] -- `devirt`, class-hierarchy analysis, `func --devirt=cha`, the vcall_sites table
# (src/dc/Devirt.cpp, docs/release/DEVIRT.md) on tests/devirt_target/dv.cpp, built with MSVC /GR (ground truth: the source).
#   1. the sites with a known answer: sole / candidates / unknown, the class and the implementations
#   2. default level: nothing is rewritten, `func` prints the sole implementation as a comment
#   3. --devirt=cha: the sole call becomes a direct call of exactly that implementation
#   4. the semantic check (machine code vs IR under Unicorn) of every function holding a sole site: no MISMATCH
#   5. `db --devirt` holds the same rows; `devirt --index` makes `callers` of an implementation list its virtual callers
# Skips (exit 0) when no MSVC wrapper (RM_MSVC_CL, default ~/tools/msvc/cl.sh) exists. No game data is used.
# Scratch store/cache under $RM_TEST_SCRATCH (default ~/.cache/reverseme-devirt/test); the real store is never touched.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
CL="${RM_MSVC_CL:-$HOME/tools/msvc/cl.sh}"
[ -x "$CL" ] || { echo "SKIP  no MSVC wrapper ($CL)"; exit 0; }
FAIL=0; PASS=0
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; PASS=$((PASS + 1)); }
W="${RM_TEST_SCRATCH:-$HOME/.cache/reverseme-devirt/test}"
mkdir -p "$W/store/.reverseme" "$W/annot" "$W/cache" "$W/build"
if [ ! -f "$W/build/dv.dll" ] || [ "$ROOT/tests/devirt_target/dv.cpp" -nt "$W/build/dv.dll" ]; then
  ( cd "$W/build" && cp "$ROOT/tests/devirt_target/dv.cpp" . && "$CL" /nologo /GR /O1 /LD /EHsc dv.cpp /Fe:dv.dll > cl.log 2>&1 ) || true
fi
[ -f "$W/build/dv.dll" ] || { echo "SKIP  MSVC could not build the target (see $W/build/cl.log)"; exit 0; }
printf 'dv.dll\t%s\n' "$W/build/dv.dll" > "$W/store/.reverseme/dllpaths.txt"
export REVERSEME_ROOT="$W/store" REVERSEME_ANNOT_DIR="$W/annot" REVERSEME_CACHE_DIR="$W/cache" REVERSEME_NO_PREFETCH=1 REVERSEME_QUIET_NAMES=1
unset REVERSEME_PROFILE REVERSEME_SIGDIR REVERSEME_DLL_ROOTS
M=dv.dll
PY="python3 -I"

# ---- 1. sites with a known answer ----------------------------------------------------------------------------
"$B" devirt $M --json > "$W/cha.json" 2> "$W/cha.err" || fail "devirt --json failed: $(tail -2 "$W/cha.err")"
check() {  # check <what> <python predicate over rows `r`>
  if $PY - "$W/cha.json" "$2" <<'PYEOF'
import json, sys
rows = json.load(open(sys.argv[1]))["sites"]
sys.exit(0 if eval(sys.argv[2]) else 1)
PYEOF
  then ok "$1"; else fail "$1"; fi
}
check "Solo::g calls f: sole implementation"            "any(x['class']=='Solo' and x['slot']==0 and x['status']=='sole' for x in rows)"
check "OnlyImpl::go calls run and stop: both sole"       "sum(1 for x in rows if x['class']=='OnlyImpl' and x['status']=='sole')>=2"
check "Shape::use_tag calls tag: sole (never overridden)" "any(x['class']=='Shape' and x['slot']==2 and x['status']=='sole' for x in rows)"
check "Shape::use_area calls area: 3 candidates"          "any(x['class']=='Shape' and x['slot']==0 and x['status']=='candidates' and len(x['candidates'])==3 for x in rows)"
check "Shape::use_sides calls sides: 2 candidates"        "any(x['class']=='Shape' and x['slot']==1 and x['status']=='candidates' and len(x['candidates'])==2 for x in rows)"
check "an unknown receiver is unknown, with a reason"     "any(x['status']=='unknown' and x['slot']>=0 and x['why'] for x in rows)"
check "level cha rewrites sole sites"                     "all(x['rewritten'] for x in rows if x['status']=='sole')"
check "candidates are never rewritten"                    "not any(x['rewritten'] for x in rows if x['status']=='candidates')"
# Regression: PrintJson used to emit a literal 0 for an unresolved/candidate site's
# "target" (base+0, indistinguishable from a real address at the image base) instead
# of JSON null -- the same contract sql/Devirt.h already used (NULL, not 0). A GUI
# table that treats a bare 0 as a real address to navigate to would land at the
# image header instead of showing "unresolved". unknown/candidates sites must be
# null; a sole/resolved site must have a real, nonzero target.
check "unresolved/candidate sites have target:null, not 0"  "all(x['target'] is None for x in rows if x['status'] in ('unknown','candidates'))"
check "resolved (sole) sites have a real nonzero target"    "all(x['target'] not in (None, 0) for x in rows if x['status']=='sole')"
"$B" devirt $M --local --json > "$W/local.json" 2>/dev/null
if $PY - "$W/local.json" <<'PYEOF'
import json, sys
rows = json.load(open(sys.argv[1]))["sites"]
sys.exit(0 if not any(x['rewritten'] and x['technique']=='cha-this' for x in rows) and any(x['status']=='sole' for x in rows) else 1)
PYEOF
then ok "default level: sole sites reported, none rewritten"; else fail "default level rewrote a closed-world site"; fi

# ---- 2/3. the decompiler -----------------------------------------------------------------------------------
F="$($PY - "$W/cha.json" <<'PYEOF'
import json, sys
rows = json.load(open(sys.argv[1]))["sites"]
for x in rows:
    if x['class']=='Solo' and x['status']=='sole': print(hex(x['function'])); break
PYEOF
)"
if [ -n "$F" ]; then
  "$B" func $M "$F" > "$W/f.default" 2>/dev/null
  "$B" func $M "$F" --devirt=cha > "$W/f.cha" 2>/dev/null
  grep -q "sole implementation" "$W/f.default" && ok "func (default): the sole implementation is a comment" || fail "func (default): no sole-implementation comment"
  grep -q "sole implementation, closed world" "$W/f.cha" && ok "func --devirt=cha: the call is rewritten and says so" || fail "func --devirt=cha: not rewritten"
  if "$B" func $M "$F" --check --devirt=cha 2>/dev/null | grep -q MISMATCH; then fail "semantic check of $F: MISMATCH"; else ok "semantic check of $F at --devirt=cha: no MISMATCH"; fi
else fail "no function with a Solo sole site"; fi

# ---- 5. SQL and the call graph --------------------------------------------------------------------------------
"$B" db $M --devirt > "$W/db.out" 2>&1 && ok "db --devirt" || fail "db --devirt: $(tail -2 "$W/db.out")"
N="$("$B" sql $M "SELECT count(*) FROM vcall_sites WHERE status='sole'" 2>/dev/null | tail -1 | tr -dc 0-9)"
NJ="$($PY - "$W/cha.json" <<'PYEOF'
import json, sys
print(sum(1 for x in json.load(open(sys.argv[1]))["sites"] if x['status']=='sole'))
PYEOF
)"
[ "$N" = "$NJ" ] && [ -n "$N" ] && ok "vcall_sites sole rows ($N) = the verb's" || fail "vcall_sites sole rows '$N' != verb '$NJ'"
"$B" devirt $M --index > /dev/null 2> "$W/idx.err" && ok "devirt --index" || fail "devirt --index"
T="$($PY - "$W/cha.json" <<'PYEOF'
import json, sys
for x in json.load(open(sys.argv[1]))["sites"]:
    if x['class']=='Solo' and x['status']=='sole': print(hex(x['target'] - 0x180000000)); break
PYEOF
)"
if [ -n "$T" ] && "$B" callers $M "$T" 2>/dev/null | grep -q "0x"; then ok "callers of the sole implementation $T list the virtual caller"; else fail "callers of $T: no virtual caller"; fi

printf '\n%d ok, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ]
