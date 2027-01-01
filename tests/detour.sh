#!/usr/bin/env bash
# tests/detour.sh [path/to/reverseme] -- functions changed by a patch: a jump to added code and back, in every usual form.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; B="$(realpath "${1:-$ROOT/build/reverseme}")"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
python3 -I "$ROOT/tests/detour.py" "$B" "$W"
