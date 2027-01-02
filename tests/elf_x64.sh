#!/usr/bin/env bash
# tests/elf_x64.sh [path/to/reverseme] -- x86-64 Linux programs: the decompiled C does what the program does.
# tests/elf/corpus.c is built by GCC and Clang at four levels and stripped; each function is decompiled, compiled again and both are run
# on the same inputs. Needs gcc or clang.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; B="$(realpath "${1:-$ROOT/build/reverseme}")"
W="$(mktemp -d)"; if [ -z "${KEEP:-}" ]; then trap 'rm -rf "$W"' EXIT; else echo "kept in $W"; fi
export REVERSEME_ANNOT_DIR="$W/a" REVERSEME_CACHE_DIR="$W/c" REVERSEME_ROOT="$W" REVERSEME_NO_PREFETCH=1; mkdir -p "$W/c"
made=""
for cc in gcc clang; do command -v $cc >/dev/null || continue
  for o in 0 1 2 3; do $cc -O$o -shared -fPIC -fno-builtin-malloc -w -o "$W/$cc$o.so" "$ROOT/tests/elf/corpus.c" && cp "$W/$cc$o.so" "$W/$cc$o.full.so" && strip "$W/$cc$o.so" && made="$made $cc$o"; done
done
[ -n "$made" ] || { echo "SKIP  no compiler"; exit 0; }
python3 -I "$ROOT/tests/elf_x64.py" "$B" "$W" $made
