#!/usr/bin/env bash
# tests/hybrid.sh [path/to/reverseme] [workdir] -- the hybrid take-over pipeline (docs/HYBRID.md), proved on
# tests/hybrid_target/ht.c, a self-contained fixture module (-nostdlib, no CRT), never on a real module.
#
# Builds ht.dll TWICE: once at -O2 as the "shipped" original (small; realistic), once through the hybrid
# pipeline's own -O0 recompile of the (optionally edited) source -- which is reliably BIGGER, so every
# placement strategy (inplace / continuation / hook) actually gets exercised, not just the easy case.
#
# Needs clang+lld (ships with LLVM) and wine (for the load-and-call step, in its own throw-away prefix --
# never the game's). Two tiny synthetic import libraries (KERNEL32.GetCurrentProcessId/GetTickCount,
# ntdll.__C_specific_handler) are generated here with lld-link /lib so the fixture's imports resolve without
# a real Windows SDK. The result is checked by tests/_hybrid_check.py, which shares nothing with src/hybrid.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="${1:-$ROOT/build/reverseme}"
W="${2:-$(mktemp -d "${TMPDIR:-${HOME}/.cache}/reverseme-hybrid-test.XXXXXX")}"
mkdir -p "$W"
FAIL=0
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; }

command -v clang >/dev/null || { echo "SKIP  no clang"; exit 0; }
command -v lld-link >/dev/null || { echo "SKIP  no lld-link"; exit 0; }
command -v wine >/dev/null || { echo "SKIP  no wine"; exit 0; }

SRC="$ROOT/tests/hybrid_target/ht.c"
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

CLANG=(clang -target x86_64-pc-windows-msvc -fuse-ld=lld -nostdlib -Wl,-entry:DllMain -Wl,-dll -fms-extensions -w -O2
       -Wl,-defaultlib:"$W/k32.lib" -Wl,-defaultlib:"$W/nt.lib" -Wl,-base:0x180000000 -Wl,-fixed:no -Wl,-dynamicbase:no)
"${CLANG[@]}" "$SRC" -o "$W/ht.dll" -Wl,-map:"$W/ht.map" || { fail "building the original fixture (-O2)"; exit 1; }

mkdir -p "$W/root/.reverseme"
printf 'ht.dll\t%s\n' "$W/ht.dll" > "$W/root/.reverseme/dllpaths.txt"
cp "$W/ht.dll" "$W/root/ht.dll"
out="$(REVERSEME_ROOT="$W/root" REVERSEME_ANNOT_DIR="$W/annot" "$B" funcs ht.dll --all 2>&1)"
echo "$out" > "$W/funcs_all.txt"
if printf '%s' "$out" | grep -q "9 match\|10 match\|11 match"; then ok "funcs --all lists the fixture's exports"
else fail "funcs --all" "$out"; fi

# the edited build: ht_edit's +100 becomes +200, nothing else changes
sed 's/return x + 100 + (x & g_a);/return x + 200 + (x \& g_a);/' "$SRC" > "$W/ht_edited.c"
if ! diff -q "$SRC" "$W/ht_edited.c" >/dev/null; then ok "edited source differs only in ht_edit"
else fail "sed did not change ht_edit (fixture source edited since this test was written?)"; fi

VROOT="$W/vroot"; mkdir -p "$VROOT/.reverseme"
printf 'ht.dll\t%s\n' "$W/ht.dll" > "$VROOT/.reverseme/dllpaths.txt"
export REVERSEME_ROOT="$VROOT" REVERSEME_ANNOT_DIR="$W/vannot" REVERSEME_TOOLS_DIR="$ROOT/tools"
vout="$("$B" hybrid ht.dll ht_small,ht_loop,ht_edit --src "$W/ht_edited.c" --out "$W/v1.dll" --map "$W/ht.map" 2>&1)"
chk2() { if printf '%s' "$vout" | grep -qF "$2"; then ok "$1"; else fail "$1 (expected: $2)" "$vout"; fi; }
chk2 "the verb's own --out (a patched-DLL path) isn't hijacked by the generic --out=redirect-stdout convention" "wrote $W/v1.dll"
if [ -f "$W/v1.dll" ] && head -c2 "$W/v1.dll" | grep -q "MZ"; then ok "verb wrote a real PE"; else fail "$W/v1.dll is not a PE" "$(ls -la "$W/v1.dll" 2>&1)"; fi
TAKEN="ht_small ht_loop ht_switch ht_global ht_big ht_chain ht_edit"
vout="$("$B" hybrid ht.dll ${TAKEN// /,},ht_eh --src "$W/ht_edited.c" --out "$W/all.dll" --map "$W/ht.map" --json 2>/dev/null)"
chk2 "ht_eh refused (needs __try/__except, not yet supported)" '"name": "ht_eh", "status": "refused"'; chk2 "and says why" "needs-eh"
for s in hook inplace continuation; do chk2 "strategy used: $s" "\"strategy\": \"$s\""; done
if python3 -I "$ROOT/tests/_hybrid_check.py" "$W/ht.dll" "$W/all.dll" "$W/ht.map" $TAKEN --run ht_edit; then ok "the patched copy is sound and behaves the same, but for the edit"; else fail "the patched copy"; fi
vout="$("$B" hybrid ht.dll ht_small --src "$W/ht_edited.c" --out "$W/ht.dll" --map "$W/ht.map" 2>&1)"
chk2 "refuses to overwrite the module itself without --apply" "refusing to write"
vout="$("$B" hybrid ht.dll ht_eh --src "$W/ht_edited.c" --out "$W/v2.dll" --map "$W/ht.map" --json 2>/dev/null)"
chk2 "--json reports a null \`out\` when nothing was written" '"out": null'
unset REVERSEME_ROOT REVERSEME_ANNOT_DIR REVERSEME_TOOLS_DIR

echo
echo "FAIL=$FAIL  (log + built DLLs kept at $W)"
exit $((FAIL > 0))
