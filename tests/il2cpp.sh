#!/bin/bash
# tests/il2cpp.sh [reverseme] -- `il2cpp`: Unity games, on small ones made here in every layout of the format (tests/il2cpp.py).
# REVERSEME_IL2CPP=<folder> adds real builds: every GameAssembly.dll in it, compared with the .pdb next to it.
set -u; ROOT="$(cd "$(dirname "$0")/.." && pwd)"
exec python3 "$ROOT/tests/il2cpp.py" "${1:-$ROOT/build/reverseme}"
