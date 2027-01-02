#!/usr/bin/env bash
# tests/delphi.sh [path/to/reverseme] -- Delphi / Free Pascal class records of every known layout, forms and their handlers.
# The programs are written by tests/delphi.py; what does not fit a layout must be refused, and damaged files must not crash the reader,
# which for that part is built alone with the sanitizers.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; B="$(realpath "${1:-$ROOT/build/reverseme}")"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT; export REVERSEME_ANNOT_DIR="$W/a" REVERSEME_ROOT="$W" REVERSEME_NO_PREFETCH=1
"${CXX:-g++}" -std=c++20 -w -I"$ROOT/src" -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined "$ROOT/tests/delphi.cpp" "$ROOT"/src/delphi/*.cpp -o "$W/driver" || { echo "FAIL  cannot build the reader alone"; exit 1; }
python3 -I "$ROOT/tests/delphi.py" "$B" "$W/driver" "$W"
