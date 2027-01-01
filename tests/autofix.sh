#!/usr/bin/env bash
# tests/autofix.sh [path/to/reverseme] -- auto-fix without a compiler: the edits it makes, and what it does with edits and earlier
# results in a source tree (kept, merged, taken back, searched again).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; B="$(realpath "${1:-$ROOT/build/reverseme}")"; r=0
python3 -I "$ROOT/tests/autofix_edits.py" "$B" || r=1
python3 -I "$ROOT/tests/edits_test.py" "$B" || r=1
exit $r
