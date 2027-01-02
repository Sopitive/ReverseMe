#!/usr/bin/env bash
# tests/mcp_args.sh [path/to/reverseme] -- the MCP tool list every client can load, and calls a model gets slightly wrong.
# Needs only clang and lld (the program is tests/unreal_fake.cpp).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; B="$(realpath "${1:-$ROOT/build/reverseme}")"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
export REVERSEME_ANNOT_DIR="$W/a" REVERSEME_ROOT="$W" REVERSEME_DLL_ROOTS="$W" REVERSEME_NO_PREFETCH=1
LD="$(command -v lld-link || ls /usr/lib/llvm-*/bin/lld-link 2>/dev/null | tail -1)"
clang++ -std=c++17 -target x86_64-pc-windows-msvc -fno-exceptions -fno-rtti -mno-stack-arg-probe -O1 -w -DUE=505 -c "$ROOT/tests/unreal_fake.cpp" -o "$W/o.o" &&
  "$LD" /dll /noentry /nodefaultlib /opt:noref "/out:$W/t.dll" "$W/o.o" || exit 1
cd "$W" && for i in $(seq 0 59); do echo "rule r$i { strings: \$a = /a.*b$i/ condition: \$a }"; done > w.yar
python3 -I "$ROOT/tests/mcp_args.py" "$B" "$("$B" yara scan t.dll w.yar 2>&1 >/dev/null | grep -vc -e '^\[ReverseMe\]' -e '^$')"
