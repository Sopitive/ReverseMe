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
  "$ROOT/tests/hybrid_target/ht.c" -o "$W/ht.dll" -Wl,-map:"$W/ht.map" || { fail "building the fixture"; exit 1; }

export REVERSEME_TOOLS_DIR="$ROOT/tools"
V="$W/vproj"
out="$("$B" hybrid project init "$V" ht.dll --dll "$W/ht.dll" 2>&1)"; chk "verb: init" "$out" "initialised"
out="$("$B" hybrid project class-add "$V" math --desc "arithmetic helpers" 2>&1)"; chk "verb: class-add" "$out" "created"
out="$("$B" hybrid project class-add "$V" logic 2>&1)"; chk "verb: class-add (2)" "$out" "created"
out="$("$B" hybrid project add "$V" nosuchclass ht_small 2>&1)"; rc=$?
[ "$rc" != 0 ] && chk "verb: add refuses an undeclared class" "$out" "no class" || fail "verb: add to nosuchclass should have failed" "$out"
out="$("$B" hybrid project add "$V" math ht_small ht_loop 2>&1)"; chk "verb: add to math" "$out" "ht_small"
out="$("$B" hybrid project add "$V" logic ht_switch ht_chain 2>&1)"; chk "verb: add to logic" "$out" "ht_chain"
out="$("$B" hybrid project class-add "$V" math 2>&1)"; rc=$?
[ "$rc" != 0 ] && chk "verb: class-add refuses a duplicate class" "$out" "already exists" || fail "verb: class-add math (2nd) should have failed" "$out"
out="$("$B" hybrid project add "$V" logic ht_small 2>&1)"; rc=$?
[ "$rc" != 0 ] && chk "verb: a function already in another class is refused, not duplicated" "$out" "already in class" || fail "verb: re-adding ht_small under logic should have failed" "$out"
src="$V/classes/math/src.c"; [ -f "$src" ] && grep -q ht_small "$src" && grep -q ht_loop "$src" && ok "math/src.c holds BOTH functions in one file" || fail "math/src.c missing a function"
out="$("$B" hybrid project status "$V" 2>&1)"; chk "verb: status" "$out" "4 of 4 function(s) takeable"
out="$("$B" hybrid project build "$V" --out "$W/ht.dll" 2>&1)"; rc=$?
[ "$rc" != 0 ] && chk "verb: build refuses to overwrite the module itself without --apply" "$out" "refusing to write" \
  || fail "verb: build --out <module itself> should have failed" "$out"
out="$("$B" hybrid project build "$V" --out "$W/vout.dll" 2>&1)"
chk "verb: build wrote one output across both classes" "$out" "wrote $W/vout.dll (4 function(s) across 2 class(es))"
[ -f "$W/vout.dll" ] && head -c2 "$W/vout.dll" | grep -q "MZ" && ok "verb: build wrote a real PE" || fail "$W/vout.dll is not a PE"
for callee in ht_small ht_big; do   # one from the other class, one not in the project at all
  python3 -I "$ROOT/tests/_hybrid_check.py" "$W/ht.dll" "$W/vout.dll" "$W/ht.map" ht_small ht_loop ht_switch ht_chain --calls $callee && ok "the build is sound, ht_chain reaches $callee" || fail "the build ($callee)"
done
out="$("$B" hybrid project build "$V" --out "$W/vout2.dll" --json 2>&1)"
chk "verb: --json gives a non-null out on success" "$out" '"out": "'"$W"'/vout2.dll"'
unset REVERSEME_TOOLS_DIR

echo
echo "FAIL=$FAIL  (kept at $W)"
exit $((FAIL > 0))
