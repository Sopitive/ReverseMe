#!/usr/bin/env bash
# tests/rebuild_link.sh [path/to/reverseme] [workdir]
# The smallest meaningful rebuild (docs/EMIT.md "Linking the tree"): decompile-all + emit --link a small DLL, compile the
# tree, link it into a DLL with lld-link, check statically that every relocated pointer of the original's data points at the
# same symbol in the rebuilt data (tools/emit/relocverify.py), and load the rebuilt DLL in a throwaway host (tools/emit/loadhost.c)
# under wine: DllMain(DLL_PROCESS_ATTACH) with the CRT's static initialisers must succeed, every export must resolve, and
# FreeLibrary (DLL_PROCESS_DETACH) must work. The original is loaded first as the control.
#
# Module: tests/rebuild_target/rt.c, built here with clang + lld-link (no CRT): a function-pointer table, a vtable, pointers to
# strings, static initialisers in .CRT$XC* sections run between their markers, a .bss global, an import, exports by name and by
# ordinal. rt_selftest() returns 0x1F when every one of those works; the original and the rebuilt DLL must both return it.
# REVERSEME_REBUILD_DLL=<path> tests another DLL instead (loaded and unloaded only; nothing of it is called).
# Wine: RM_WINEPREFIX (default ~/.cache/reverseme-instr/wineprefix; an existing prefix is required, none is created).
# Skips (exit 0) when the module, the prefix or a tool (clang, lld-link, llvm-dlltool, x86_64-w64-mingw32-gcc, wine) is missing.
# The work directory (default: a new mktemp dir) is left in place.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="${1:-$ROOT/build/reverseme}"
W="${2:-$(mktemp -d "${TMPDIR:-/tmp}/rmrebuild.XXXXXX")}"
PFX="${RM_WINEPREFIX:-$HOME/.cache/reverseme-instr/wineprefix}"
[ -d "$PFX" ] || { echo "SKIP  no wine prefix at $PFX (set RM_WINEPREFIX; none is created)"; exit 0; }
for t in clang lld-link llvm-dlltool x86_64-w64-mingw32-gcc wine make python3; do
    command -v "$t" > /dev/null || { echo "SKIP  $t not found"; exit 0; }
done
mkdir -p "$W"
FAIL=0
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; }
if [ -n "${REVERSEME_REBUILD_DLL:-}" ]; then DLL="$REVERSEME_REBUILD_DLL"; FIXTURE=0
else
    FIXTURE=1; DLL="$W/rt.dll"
    printf 'LIBRARY KERNEL32.dll\nEXPORTS\n  GetCurrentProcessId\n' > "$W/k32.def"
    llvm-dlltool -m i386:x86-64 -d "$W/k32.def" -l "$W/k32.lib" &&
        clang -target x86_64-pc-windows-msvc -O1 -c "$ROOT/tests/rebuild_target/rt.c" -o "$W/rt.o" &&
        lld-link /nologo /dll /nodefaultlib /entry:DllMain /out:"$W/rt.dll" /export:rt_selftest,@1 /export:rt_by_ordinal,@7 "$W/rt.o" "$W/k32.lib" &&
        ok "fixture rt.dll built" || { fail "fixture rt.dll"; exit 1; }
fi
[ -f "$DLL" ] || { echo "SKIP  $DLL not found"; exit 0; }
MOD="$(basename "$DLL")"
mkdir -p "$W/root/.reverseme/annotations" "$W/annot"
printf '%s\t%s\n' "$MOD" "$DLL" > "$W/root/.reverseme/dllpaths.txt"
export REVERSEME_ROOT="$W/root" REVERSEME_QUIET_NAMES=1 REVERSEME_ANNOT_DIR="$W/annot"
D="$W/tree"

"$B" decompile-all "$MOD" --out "$D" --jobs 4 > "$W/dall.txt" 2>&1 && ok "decompile-all $MOD" || { tail -3 "$W/dall.txt"; fail "decompile-all"; exit 1; }
"$B" emit "$MOD" --out "$D" --link > "$W/emit.txt" 2>&1 && ok "emit --link" || { tail -3 "$W/emit.txt"; fail "emit"; exit 1; }
tr '\n' ' ' < "$W/emit.txt" | grep -q 'relocations: .*unresolved 0;'   && ok "every base relocation resolved to a symbol" || { grep -A1 'relocations:' "$W/emit.txt"; fail "unresolved relocations"; }
for f in globals.S link.rsp exports.def rm_support.S rm_support.c holes.txt; do [ -s "$D/$f" ] || fail "emit wrote no $f"; done
[ -d "$D/imports" ] && ok "recipe files written" || fail "imports/"

make -C "$D" -j"$(nproc)" > "$W/make.txt" 2>&1 && ok "make: every src/*.c compiles" || { grep -E 'error' "$W/make.txt" | head -3; fail "make"; }
make -C "$D" dll > "$W/dll.txt" 2>&1 && ok "make dll: lld-link produced rebuilt/$MOD" || { tail -8 "$W/dll.txt"; fail "make dll"; }
R="$D/rebuilt/$MOD"
[ -f "$R" ] || { echo "work dir $W"; exit 1; }
( cd "$D" && lld-link @link.rsp /libpath:"${MSVC_LIB:-$HOME/tools/msvc/14.29/lib/x64}" /out:rebuilt/$MOD /lldmap:rebuilt/$MOD.map > /dev/null 2>&1 ) && ok "lld map written" || fail "lld map"

# static: relocated pointers, pointer-free bytes, sections (no execution)
python3 -I "$ROOT/tools/emit/relocverify.py" "$DLL" "$D" "$R" "$D/rebuilt/$MOD.map" > "$W/verify.txt" 2>&1 \
    && ok "relocverify: every relocated pointer resolves to the same symbol + offset, data bytes equal" || { head -12 "$W/verify.txt"; fail "relocverify"; }
sed -n 1,3p "$W/verify.txt"

# dynamic: load in the host
x86_64-w64-mingw32-gcc -O1 -o "$W/loadhost.exe" "$ROOT/tools/emit/loadhost.c" 2> "$W/gcc.txt" && ok "loadhost.exe built" || { head -3 "$W/gcc.txt"; fail "loadhost.c"; exit 1; }
cp "$DLL" "$W/orig_$MOD"; cp "$R" "$W/rebuilt_$MOD"
winpath() { echo "Z:${1//\//\\}"; }
runhost() {   # <label> <dll> [host options]
    WINEPREFIX="$PFX" WINEDEBUG="err+all,warn+module,+loaddll" WINEDLLOVERRIDES="mscoree,mshtml=" \
        timeout 180 wine "$W/loadhost.exe" "$(winpath "$2")" --unload $3 > "$W/$1.out" 2> "$W/$1.wine.log"
}
CALLS=""; [ "$FIXTURE" = 1 ] && CALLS="--call rt_selftest --ord 7:21"
runhost control "$W/orig_$MOD" "$CALLS"
if grep -q '^RESULT: ok' "$W/control.out"; then ok "control: the original loads, its exports resolve, FreeLibrary works"; CONTROL=1
else cat "$W/control.out"; echo "note  the original does not load under bare wine; the rebuilt DLL is judged on its own"; CONTROL=0; fi
runhost rebuilt "$W/rebuilt_$MOD" "$CALLS"
if grep -q '^RESULT: ok' "$W/rebuilt.out" && grep -q '^FreeLibrary: ok' "$W/rebuilt.out"; then ok "rebuilt: loads (DLL_PROCESS_ATTACH true), exports resolve inside the image, DLL_PROCESS_DETACH ok"
else head -14 "$W/rebuilt.out"; fail "rebuilt DLL does not load"; fi
if [ "$FIXTURE" = 1 ]; then   # the selftest: pointer tables, vtable, static initialisers in section order, .bss, import, ordinal export
    grep -q '^call rt_selftest(0) = 31 ' "$W/rebuilt.out" && grep -q '^call 7(21) = 42 ' "$W/rebuilt.out" &&
        ok "rebuilt: rt_selftest = 0x1F (tables, vtable, static initialisers, import) and the ordinal export works" || { cat "$W/rebuilt.out"; fail "rebuilt rt_selftest"; }
fi
NEXP="$(grep -c '^export ' "$W/rebuilt.out")"; NEXPC="$(grep -c '^export ' "$W/control.out")"
[ "$CONTROL" = 0 ] || { [ "$NEXP" = "$NEXPC" ] && ok "rebuilt resolves the same $NEXP exports as the original" || fail "exports: rebuilt $NEXP, original $NEXPC"; }

echo "rebuild_link: $FAIL failure(s)  (work dir $W)"
[ "$FAIL" -eq 0 ]
