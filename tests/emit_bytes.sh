#!/usr/bin/env bash
# tests/emit_bytes.sh [path/to/reverseme] [workdir]
# `emit --bytes*` (docs/EMIT.md, "Original bytes") on the small sample vcruntime140.dll:
#   1. default emit writes no bytes files
#   2. selection: --bytes list / equiv.jsonl / ledger csv / --bytes-eh; bytes.json says why; the EH census
#   3. every function as bytes (--bytes all): the tree's own link recipe (make dll: lld-link @link.rsp), then
#      tools/emit/bytesverify.py (identical outside the fixed fields, targets, unwind data, base relocations)
#   4. under Wine: tests/emit_bytes_host.c loads the rebuilt DLL beside the original, compares exports, unwinds
#      every .pdata function in both, raises exceptions inside blob frames
#   5. a mix: memchr, strchr and wcschr as the decompiled C, everything else as original bytes; same checks
# Skips cleanly (exit 0) without clang, lld-link, llvm-dlltool, make, a python with pefile, the MSVC delayimp/CRT
# library folder (MSVC_LIB, default ~/tools/msvc/14.29/lib/x64) or the sample DLL (REVERSEME_VCRUNTIME, default
# ~/.cache/reverseme-pkg/smoke/vcruntime140.dll); the Wine part also needs wine, x86_64-w64-mingw32-gcc and an
# existing WINEPREFIX (default ~/.cache/reverseme-instr/wineprefix; none is created). The work directory
# (default: a new mktemp dir) is left in place.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="${1:-$ROOT/build/reverseme}"
W="${2:-$(mktemp -d "${TMPDIR:-/tmp}/rmemitbytes.XXXXXX")}"
DLL="${REVERSEME_VCRUNTIME:-$HOME/.cache/reverseme-pkg/smoke/vcruntime140.dll}"
export WINEPREFIX="${WINEPREFIX:-$HOME/.cache/reverseme-instr/wineprefix}" WINEDEBUG=-all
MSVC_LIB="${MSVC_LIB:-$HOME/tools/msvc/14.29/lib/x64}"
FAIL=0
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; }
skip() { printf 'SKIP  %s\n' "$*"; exit 0; }
[ -f "$DLL" ] || skip "vcruntime140.dll not found (set REVERSEME_VCRUNTIME)"
[ -x "$B" ] || skip "$B not built"
B="$(cd "$(dirname "$B")" && pwd)/$(basename "$B")"
PY="${REVERSEME_PY:-}"
if [ -z "$PY" ]; then
  for c in "$ROOT/tools/.uvenv/bin/python" "$HOME/repos/reverseme/tools/.uvenv/bin/python" python3; do
    "$c" -c 'import pefile' 2>/dev/null && { PY="$c"; break; }
  done
fi
[ -n "$PY" ] || skip "no python with pefile"
for t in clang lld-link llvm-dlltool make; do command -v $t >/dev/null || skip "$t not installed"; done
[ -d "$MSVC_LIB" ] || skip "MSVC library folder $MSVC_LIB not found (set MSVC_LIB)"
HAVE_WINE=1
command -v wine >/dev/null && command -v x86_64-w64-mingw32-gcc >/dev/null && [ -d "$WINEPREFIX" ] || HAVE_WINE=0

mkdir -p "$W/.reverseme/annotations" "$W/annot"
printf 'vcruntime140.dll\t%s\n' "$DLL" > "$W/.reverseme/dllpaths.txt"
export REVERSEME_ROOT="$W" REVERSEME_ANNOT_DIR="$W/annot" REVERSEME_QUIET_NAMES=1
cd "$W" || exit 1
"$B" decompile-all vcruntime140.dll --out base >/dev/null 2>&1 || { fail "decompile-all"; exit 1; }
"$B" funcs vcruntime140.dll --all > funcs.txt 2>/dev/null
copy() { mkdir -p "$1" && cp -r base/fn base/status.jsonl base/meta.json "$1"/; }

# 1. default output
copy plain
"$B" emit vcruntime140.dll --out plain >/dev/null 2>&1
ls plain | grep -q '^bytes' && fail "plain emit wrote bytes files" || ok "plain emit writes no bytes files"

# 2. selection
copy sel
"$B" emit vcruntime140.dll --out sel --bytes 0x12F0,strstr --bytes-eh catch > sel.log 2>&1
grep -q 'exception handling (293 functions' sel.log && ok "EH census printed" || fail "no EH census"
grep -q 'catch: 15 functions' sel.log && ok "catch policy: 15 functions" || fail "catch policy count ($(grep -o 'catch: [0-9]* functions' sel.log))"
"$PY" -I - sel/bytes.json <<'PYEOF' && ok "bytes.json: user list + eh:catch recorded" || fail "bytes.json reasons"
import json, sys
j = json.load(open(sys.argv[1]))
why = {b["rva"]: b["why"] for b in j["blobs"]}
assert "user" in why["0x12F0"], why
assert any("eh:catch" in w for w in why.values())
assert j["schema"] == 1 and j["totals"]["blobs"] == len(j["blobs"])
PYEOF
cat > eq.jsonl <<'JEOF'
{"rva": 4848, "cls": "call-count", "seeds": 16}
{"rva": 4592, "cls": "eq", "seeds": 16}
{"rva": 8000, "cls": "uncheckable", "seeds": 16}
JEOF
copy eqt
"$B" emit vcruntime140.dll --out eqt --bytes-from-equiv eq.jsonl --bytes-class differs > eqt.log 2>&1
"$PY" -I - eqt/bytes.json <<'PYEOF' && ok "--bytes-from-equiv picks the differing row only" || fail "--bytes-from-equiv selection"
import json, sys
j = json.load(open(sys.argv[1]))
user = [b["rva"] for b in j["blobs"] if any(w.startswith("equiv:") for w in b["why"])]
assert user == ["0x12F0"], user
PYEOF
printf 'rva,status,equivalent\n0x11F0,compile-fails,\n0x1170,byte-exact,equivalent\n' > led.csv
copy led
"$B" emit vcruntime140.dll --out led --bytes-ledger led.csv > led.log 2>&1
grep -q 'ledger:status=compile-fails' led/bytes.json && ok "--bytes-ledger picks compile-fails" || fail "--bytes-ledger selection"

# 3-4. link recipe, byte identity, Wine
link_dll() {   # link_dll <tree>: make dll + a link map next to it
  (cd "$1" && make -j"$(nproc)" > make.log 2>&1; make dll MSVC_LIB="$MSVC_LIB" >> make.log 2>&1 &&
   lld-link @link.rsp "/libpath:$MSVC_LIB" /out:rebuilt/vcruntime140.dll /map:vc.map > /dev/null 2>&1)
}
verify_tree() {   # verify_tree <tree> <label>
  if "$PY" -I "$ROOT/tools/emit/bytesverify.py" "$1" "$DLL" "$1/rebuilt/vcruntime140.dll" "$1/vc.map" --map "$1/pieces.tsv" > "$1/verify.log" 2>&1; then
    ok "bytesverify $2: $(head -1 "$1/verify.log")"
  else fail "bytesverify $2"; head -8 "$1/verify.log"; fi
}
host_run() {   # host_run <tree> <label>
  [ "$HAVE_WINE" = 1 ] || { echo "SKIP  wine / mingw / WINEPREFIX ($WINEPREFIX) missing: no load test ($2)"; return; }
  [ -f host.exe ] || x86_64-w64-mingw32-gcc -O0 -o host.exe "$ROOT/tests/emit_bytes_host.c" 2>&1 | head -5
  cp "$1/rebuilt/vcruntime140.dll" vc_rebuilt.dll; cp "$DLL" vc_orig.dll; cp "$1/pieces.tsv" .
  if timeout 300 wine host.exe vc_rebuilt.dll vc_orig.dll pieces.tsv > "$1/host.log" 2>&1; then ok "wine host $2: $(tail -1 "$1/host.log")"
  else fail "wine host $2"; tail -12 "$1/host.log"; fi
}
copy all
"$B" emit vcruntime140.dll --out all --bytes all > all.log 2>&1
grep -q 'original bytes: 29[0-9] functions' all.log && ok "--bytes all: every function is a blob" || fail "--bytes all summary: $(grep 'original bytes' all.log)"
if link_dll all && [ -f all/rebuilt/vcruntime140.dll ]; then
  ok "make dll: bytes.S + globals.S + import libraries link"
  verify_tree all "(every function)"
  host_run all "(every function)"
else fail "make dll (every function)"; tail -5 all/make.log; fi

# 5. a mix: memchr, strchr, wcschr as the decompiled C, everything else as original bytes
"$PY" -I - "$W" > mix.txt <<'PYEOF'
import re, sys
C = {0x1170, 0x1C10, 0x1FC0}
for l in open(sys.argv[1] + "/funcs.txt"):
    m = re.match(r"\s+0x([0-9A-F]+)\s", l)
    if m and int(m.group(1), 16) - 0x180000000 not in C:
        print("0x%X" % (int(m.group(1), 16) - 0x180000000))
PYEOF
copy mix
"$B" emit vcruntime140.dll --out mix --bytes mix.txt --no-bytes-primitives > mix.log 2>&1
if link_dll mix && [ -f mix/rebuilt/vcruntime140.dll ]; then
  ok "mix: 3 functions of C + $(grep -o 'original bytes: [0-9]* functions' mix.log | grep -o '[0-9]*') blobs link"
  verify_tree mix "(mix)"
  host_run mix "(mix: memchr, strchr, wcschr compiled from the decompiled C)"
else fail "make dll (mix)"; tail -5 mix/make.log; fi
# 6. library primitives (default with --link) and the native differential test of the C half
copy prim
"$B" emit vcruntime140.dll --out prim --link > prim.log 2>&1
grep -q 'primitive  *[0-9]* functions' prim.log && ok "--link keeps library primitives as bytes: $(grep -o 'primitive  *[0-9]* functions' prim.log | tr -s ' ')" || fail "no primitives selected"
if link_dll prim && [ -f prim/rebuilt/vcruntime140.dll ] && [ "$HAVE_WINE" = 1 ]; then
  (cd prim && lld-link @link.rsp "/libpath:$MSVC_LIB" /out:rebuilt/vcruntime140.dll /map:vc.map > /dev/null 2>&1)
  x86_64-w64-mingw32-gcc -O0 -o fnhost.exe "$ROOT/tests/emit_bytes_fn.c" 2>&1 | head -3
  "$PY" -I "$ROOT/tools/emit/fnlist.py" "$DLL" prim prim/vc.map funcs.txt --only-c > fn.tsv 2> /dev/null
  cp "$DLL" vc_orig.dll; cp prim/rebuilt/vcruntime140.dll vc_prim.dll
  python3 -I "$ROOT/tools/emit/fndiff.py" fnhost.exe vc_orig.dll vc_prim.dll fn.tsv 100 --jobs 4 > fndiff.log 2>&1
  tail -1 fndiff.log | grep -q '^functions' && ok "native differential of the C half: $(tail -1 fndiff.log)" || fail "fndiff did not finish"
  [ "$(grep -c '^CRASH' fndiff.log)" = 0 ] && ok "no function kills the host" || fail "a translated function crashes the host"
fi
echo
[ "$FAIL" = 0 ] && echo "all emit_bytes checks passed" || echo "$FAIL failure(s)"
exit "$FAIL"
