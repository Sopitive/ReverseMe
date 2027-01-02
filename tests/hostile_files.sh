#!/usr/bin/env bash
# tests/hostile_files.sh [path/to/reverseme] -- programs, symbol files, dumps and server answers made to harm whoever opens them:
# nothing may be written outside the chosen place, run, or steer the terminal, and damaged headers end in an error (tests/hostile_files.py).
set -u; ROOT="$(cd "$(dirname "$0")/.." && pwd)"
exec python3 -I "$ROOT/tests/hostile_files.py" "${1:-$ROOT/build/reverseme}"
