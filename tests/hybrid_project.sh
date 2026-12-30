#!/usr/bin/env bash
# tests/hybrid_project.sh [path/to/reverseme] [workdir] -- the project layer (docs/HYBRID.md "Project
# layout"): multiple classes, each a shared multi-function source file, built in one pass. Proved on the
# same fixture as tests/hybrid.sh, never a real module.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="${1:-$ROOT/build/reverseme}"
W="${2:-$(mktemp -d "${TMPDIR:-${HOME}/.cache}/reverseme-hybrid-project-test.XXXXXX")}"
mkdir -p "$W"
FAIL=0
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; }
chk()  { if printf '%s' "$2" | grep -qF "$3"; then ok "$1"; else fail "$1 (expected: $3)" "$2"; fi; }

command -v clang >/dev/null || { echo "SKIP  no clang"; exit 0; }
command -v lld-link >/dev/null || { echo "SKIP  no lld-link"; exit 0; }

cat > "$W/k32.def" <<'EOF'
LIBRARY KERNEL32.dll
EXPORTS
  GetCurrentProcessId
  GetTickCount
EOF
cat > "$W/nt.def" <<'EOF'
LIBRARY ntdll.dll
EXPORTS
  __C_specific_handler
EOF
lld-link /lib /def:"$W/k32.def" /out:"$W/k32.lib" /machine:x64 >/dev/null
lld-link /lib /def:"$W/nt.def" /out:"$W/nt.lib" /machine:x64 >/dev/null
clang -target x86_64-pc-windows-msvc -fuse-ld=lld -nostdlib -Wl,-entry:DllMain -Wl,-dll -fms-extensions -w -O2 \
  -Wl,-defaultlib:"$W/k32.lib" -Wl,-defaultlib:"$W/nt.lib" -Wl,-base:0x180000000 -Wl,-fixed:no -Wl,-dynamicbase:no \
  "$ROOT/tests/hybrid_target/ht.c" -o "$W/ht.dll" || { fail "building the fixture"; exit 1; }

PY="python3 -I $ROOT/tools/hybrid/project_cli.py"
P="$W/proj"
out="$($PY init "$P" ht.dll --dll "$W/ht.dll" 2>&1)"; chk "init" "$out" "initialised"
out="$($PY class-add "$P" math --desc "arithmetic helpers" 2>&1)"; chk "class-add math" "$out" "created"
out="$($PY class-add "$P" logic --desc "control-flow heavy" 2>&1)"; chk "class-add logic" "$out" "created"

out="$($PY class-add "$P" math 2>&1)"; rc=$?
[ "$rc" != 0 ] && chk "class-add refuses a duplicate class" "$out" "already exists" || fail "class-add math (2nd) should have failed" "$out"

out="$($PY add "$P" nosuchclass ht_small --reverseme "$B" 2>&1)"; rc=$?
[ "$rc" != 0 ] && chk "add refuses an undeclared class (the enforced rule)" "$out" "no class" || fail "add to nosuchclass should have failed" "$out"

out="$($PY add "$P" math ht_small ht_loop --reverseme "$B" 2>&1)"
chk "add ht_small to math" "$out" "ht_small"; chk "add ht_loop to math" "$out" "ht_loop"
out="$($PY add "$P" logic ht_switch ht_chain --reverseme "$B" 2>&1)"
chk "add ht_switch to logic" "$out" "ht_switch"; chk "add ht_chain to logic" "$out" "ht_chain"

out="$($PY add "$P" logic ht_small --reverseme "$B" 2>&1)"; rc=$?
[ "$rc" != 0 ] && chk "a function already in another class is refused, not duplicated" "$out" "already in class" || fail "re-adding ht_small under logic should have failed" "$out"

src="$P/classes/math/src.c"
[ -f "$src" ] && grep -q "ht_small" "$src" && grep -q "ht_loop" "$src" \
  && ok "math/src.c holds BOTH functions in one file" \
  || fail "math/src.c missing a function" "$(cat "$src" 2>&1)"

out="$($PY status "$P" --reverseme "$B" 2>&1)"
chk "status: both classes listed" "$out" "class logic"; chk "status: both classes listed (2)" "$out" "class math"
chk "status: 4 of 4 takeable" "$out" "4 of 4 function(s) takeable"

out="$($PY build "$P" --out "$W/out.dll" --reverseme "$B" 2>&1)"
chk "build: wrote one output across both classes" "$out" "wrote $W/out.dll (4 function(s) across 2 class(es))"
[ -f "$W/out.dll" ] && head -c2 "$W/out.dll" | grep -q "MZ" && ok "build wrote a real PE" || fail "$W/out.dll is not a PE"

out="$(python3 -I - "$ROOT" "$W/ht.dll" "$W/out.dll" <<'PYEOF'
import sys
root, orig, patched = sys.argv[1:4]
sys.path.insert(0, root + "/tools/hybrid")
from rmh.peimg import PE
from rmh.pdata import read_table, Unwind
a = open(orig, "rb").read(); b = open(patched, "rb").read()
pa, pb = PE(a), PE(b)
base_len = pa.secs[-1].rawptr + pa.secs[-1].rawsize
A, B = a[:base_len], b[:base_len]
diff_rvas = sorted({pa.off2rva(i) for i in range(base_len) if A[i] != B[i] and pa.off2rva(i) is not None and pa.off2rva(i) >= 0x1000})
owned = [0x1000, 0x1010, 0x1130, 0x1300]
outside = [r for r in diff_rvas if not any(o <= r < o + 0x400 for o in owned)]
print("OUTSIDE_OWNED_SPANS=%d" % len(outside))
table = read_table(pb)
print("SORTED=%s" % (table == sorted(table)))
bad = 0
for bgn, end, uw in table:
    if not (uw & 1):
        try:
            Unwind(pb, uw)
        except Exception:
            bad += 1
print("BAD_UNWIND=%d" % bad)
# cross-class call: ht_chain (logic) must call ht_small (math) and ht_big (not in the project) at their
# REAL addresses, decoded from the raw bytes -- not trusted from the build's own report
import struct
rmx = pb.sec(".rmx")
blob = pb.read(rmx.rva, rmx.vsize)
calls = []
i = 0
while i < len(blob) - 4:
    if blob[i] == 0xE8:
        disp = struct.unpack_from("<i", blob, i + 1)[0]
        target = rmx.rva + i + 5 + disp
        if 0x1000 <= target < 0x2000:
            calls.append(target)
    i += 1
print("CROSS_CALLS=%s" % sorted(set(calls)))
PYEOF
)"
echo "$out"
chk "byte-diff: nothing changed outside the 4 owned spans" "$out" "OUTSIDE_OWNED_SPANS=0"
chk "exception table sorted" "$out" "SORTED=True"
chk "every UNWIND_INFO decodes" "$out" "BAD_UNWIND=0"
chk "cross-class call lands on ht_small (0x1000)" "$out" "4096"
chk "cross-class call lands on ht_big (0x1200, not even in the project)" "$out" "4608"

echo "== the real \`reverseme hybrid project\` verb (not just project_cli.py directly)"
export REVERSEME_TOOLS_DIR="$ROOT/tools"
V="$W/vproj"
out="$("$B" hybrid project init "$V" ht.dll --dll "$W/ht.dll" 2>&1)"; chk "verb: init" "$out" "initialised"
out="$("$B" hybrid project class-add "$V" math --desc "arithmetic helpers" 2>&1)"; chk "verb: class-add" "$out" "created"
out="$("$B" hybrid project class-add "$V" logic 2>&1)"; chk "verb: class-add (2)" "$out" "created"
out="$("$B" hybrid project add "$V" nosuchclass ht_small 2>&1)"; rc=$?
[ "$rc" != 0 ] && chk "verb: add refuses an undeclared class" "$out" "no class" || fail "verb: add to nosuchclass should have failed" "$out"
out="$("$B" hybrid project add "$V" math ht_small ht_loop 2>&1)"; chk "verb: add to math" "$out" "ht_small"
out="$("$B" hybrid project add "$V" logic ht_switch ht_chain 2>&1)"; chk "verb: add to logic" "$out" "ht_chain"
out="$("$B" hybrid project status "$V" 2>&1)"; chk "verb: status" "$out" "4 of 4 function(s) takeable"
out="$("$B" hybrid project build "$V" --out "$W/ht.dll" 2>&1)"; rc=$?
[ "$rc" != 0 ] && chk "verb: build refuses to overwrite the module itself without --apply" "$out" "refusing to write" \
  || fail "verb: build --out <module itself> should have failed" "$out"
out="$("$B" hybrid project build "$V" --out "$W/vout.dll" 2>&1)"
chk "verb: build wrote one output across both classes" "$out" "wrote $W/vout.dll (4 function(s) across 2 class(es))"
[ -f "$W/vout.dll" ] && head -c2 "$W/vout.dll" | grep -q "MZ" && ok "verb: build wrote a real PE" || fail "$W/vout.dll is not a PE"
out="$("$B" hybrid project build "$V" --out "$W/vout2.dll" --json 2>&1)"
chk "verb: --json gives a non-null out on success" "$out" '"out": "'"$W"'/vout2.dll"'
unset REVERSEME_TOOLS_DIR

echo
echo "FAIL=$FAIL  (kept at $W)"
exit $((FAIL > 0))
