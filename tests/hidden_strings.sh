#!/usr/bin/env bash
# tests/hidden_strings.sh [path/to/reverseme] -- `strings --hidden`: text built on the stack, decoded in a loop, and decoded by a shared function,
# in one program built by clang and mingw at -O0 to -O3. Every text must be found in the right function, and nothing else may be reported.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; B="$(realpath "${1:-$ROOT/build/reverseme}")"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT; export REVERSEME_ANNOT_DIR="$W/a" REVERSEME_ROOT="$W" REVERSEME_NO_PREFETCH=1
# libunicorn: the system's, or the copy in this tree's tools/.uvenv (the store above is a temporary one, so name it here)
U="$(ls "$ROOT"/tools/.uvenv/lib/python3*/site-packages/unicorn/lib/libunicorn.so.2 2>/dev/null | head -1)"
[ -z "${REVERSEME_UNICORN:-}" ] && [ -n "$U" ] && export REVERSEME_UNICORN="$U"
LD="$(command -v lld-link || ls /usr/lib/llvm-*/bin/lld-link 2>/dev/null | tail -1)"
python3 -I "$ROOT/tests/hidden_strings.py" gen "$W/enc.h" || exit 1
L=()
for o in 0 1 2 3; do
  clang --target=x86_64-pc-windows-msvc -fno-builtin -mno-stack-arg-probe -O$o -w -I"$W" -c "$ROOT/tests/hidden_strings.c" -o "$W/c$o.obj" &&
  "$LD" /dll /nodefaultlib /entry:DllMain "/out:$W/clang-O$o.dll" "$W/c$o.obj" > "$W/link" 2>&1 || { echo "FAIL  clang -O$o"; cat "$W/link"; exit 1; }
  x86_64-w64-mingw32-gcc -shared -nostdlib -fno-builtin -O$o -w -I"$W" "$ROOT/tests/hidden_strings.c" -o "$W/mingw-O$o.dll" -Wl,-e,DllMain || { echo "FAIL  mingw -O$o"; exit 1; }
  L+=("$W/clang-O$o.dll" "$W/mingw-O$o.dll")
done
python3 -I "$ROOT/tests/hidden_strings.py" check "$B" "${L[@]}" || { echo "FAIL  hidden_strings"; exit 1; }
# damaged files: a clear message or a result, never a crash
for cut in 300 700 2000 5000; do head -c $cut "$W/clang-O2.dll" > "$W/cut.dll"; "$B" strings cut.dll --dll "$W/cut.dll" --hidden > /dev/null 2>&1; [ $? -lt 100 ] || { echo "FAIL  a file cut at $cut bytes"; exit 1; }; done
"$B" strings clang-O0.dll --dll "$W/clang-O0.dll" --hidden --no-emulator | grep -q 'NOT searched' || { echo "FAIL  --no-emulator does not say what was left out"; exit 1; }
"$B" strings clang-O0.dll --dll "$W/clang-O0.dll" --hidden --no-emulator | grep -q 'Volatile parts' || { echo "FAIL  stack text needs the emulator"; exit 1; }
echo "PASS  hidden_strings"
