#!/usr/bin/env bash
# tests/unreal.sh [path/to/reverseme] -- Unreal reflection read from the file, for each form the engine's records had since 5.0.
# The game stand-ins are built from tests/unreal_fake.cpp; a form that is not known must be refused, not read wrongly.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; B="$(realpath "${1:-$ROOT/build/reverseme}")"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT; export REVERSEME_ANNOT_DIR="$W/a" REVERSEME_ROOT="$W" REVERSEME_NO_PREFETCH=1
LD="$(command -v lld-link || ls /usr/lib/llvm-*/bin/lld-link 2>/dev/null | tail -1)"
for v in 500 501 505 507 999; do
  clang++ -std=c++17 -target x86_64-pc-windows-msvc -fno-exceptions -fno-rtti -mno-stack-arg-probe -O1 -w -DUE=$v -c "$ROOT/tests/unreal_fake.cpp" -o "$W/$v.o" &&
  "$LD" /dll /noentry /nodefaultlib /opt:noref "/out:$W/ue$v.dll" "$W/$v.o" > "$W/link" 2>&1 || { echo "FAIL  cannot build the $v file"; cat "$W/link"; exit 1; }
done
python3 -I "$ROOT/tests/unreal.py" "$B" "$W"
