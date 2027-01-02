#!/usr/bin/env bash
# tests/slice.sh [path/to/reverseme] [functions per optimisation level] -- `slice`: random C functions are compiled, decompiled and sliced; the
# printed slice is compiled again and must give the target line the values the whole function gives it (tests/slice.py).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; B="$(realpath "${1:-$ROOT/build/reverseme}")"; N="${2:-12}"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT; export REVERSEME_ANNOT_DIR="$W/a" REVERSEME_ROOT="$W" REVERSEME_NO_PREFETCH=1 TMPDIR="$W" ASAN_OPTIONS=detect_leaks=0
LD="$(command -v lld-link || ls /usr/lib/llvm-*/bin/lld-link 2>/dev/null | tail -1)"
[ -n "$LD" ] && command -v clang > /dev/null || { echo "SKIP  clang and lld-link are needed"; exit 0; }
python3 -I "$ROOT/tests/slice.py" gen "$W" "$N" "${3:-1}" || exit 1
for o in O0 O1 O2; do
  J=; [ $o = O0 ] && J=-fno-jump-tables
  clang $J --target=x86_64-pc-windows-msvc -fno-builtin -fno-vectorize -fno-slp-vectorize -fno-unroll-loops -fno-stack-protector -mno-stack-arg-probe -$o -w -c "$W/$o.c" -o "$W/$o.obj" &&
  "$LD" /dll /nodefaultlib /noentry "/out:$W/$o.dll" "$W/$o.obj" > "$W/link" 2>&1 || { echo "FAIL  cannot build the $o program"; cat "$W/link"; exit 1; }
done
python3 -I "$ROOT/tests/slice.py" run "$W" "$B"
