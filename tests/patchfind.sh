#!/usr/bin/env bash
# tests/patchfind.sh [path/to/reverseme] -- `patches --find / --against / --live`: a compiled DLL is patched in every usual way; each
# patch has to be found in the right function, and nothing else may be reported. The running side is tested with a small loader on Linux,
# and under Wine when its scratch prefix is there ($RM_INSTR_SCRATCH, as in tests/live_session.sh).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; B="$(realpath "${1:-$ROOT/build/reverseme}")"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT; export REVERSEME_ANNOT_DIR="$W/a" REVERSEME_ROOT="$W" REVERSEME_NO_PREFETCH=1
export LLD="$(command -v lld-link || ls /usr/lib/llvm-*/bin/lld-link 2>/dev/null | tail -1)"
export OBJDUMP="$(command -v llvm-objdump || ls /usr/lib/llvm-*/bin/llvm-objdump 2>/dev/null | tail -1)"
S="${RM_INSTR_SCRATCH:-$HOME/.cache/reverseme-instr}"; [ -d "$S/wineprefix" ] && export PF_PREFIX="$S/wineprefix"
python3 -I "$ROOT/tests/patchfind.py" "$B" "$W" "$ROOT/tests"
