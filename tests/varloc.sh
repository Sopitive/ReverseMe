#!/usr/bin/env bash
# tests/varloc.sh [path/to/reverseme] -- where the printed variables live at each instruction (`func --linemap`, "vars").
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; B="$(realpath "${1:-$ROOT/build/reverseme}")"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
python3 -I "$ROOT/tests/varloc.py" "$B" "$W"
