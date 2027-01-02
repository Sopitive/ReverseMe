#!/usr/bin/env bash
# tests/live_data.sh [path/to/reverseme] [--big] -- the live server's pointer scan (ptr_*) and structure view (struct_*)
# against tests/live_target/chain.c, which this compiles and starts: a Linux program, and a Windows one under wine when
# mingw-w64 and the scratch prefix ($RM_TEST_WINEPREFIX, never a Proton prefix) are there.
# --big: also time and memory on a program with 1.2 GB (needs 4 GB free).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; B="$(realpath "${1:-$ROOT/build/reverseme}")"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT; export REVERSEME_ANNOT_DIR="$W/a" REVERSEME_ROOT="$W" REVERSEME_NO_PREFETCH=1
gcc -O1 -fPIE -pie -o "$W/chain" "$ROOT/tests/live_target/chain.c" || exit 1
P="${RM_TEST_WINEPREFIX:-$HOME/.cache/reverseme-instr/wineprefix}"; r=0
python3 -I "$ROOT/tests/live_data.py" "$B" "$W" "$W/chain" "" "${2:-}" || r=1
if command -v x86_64-w64-mingw32-gcc wine > /dev/null && [ -d "$P" ] && x86_64-w64-mingw32-gcc -O1 -o "$W/chain.exe" "$ROOT/tests/live_target/chain.c"; then
  python3 -I "$ROOT/tests/live_data.py" "$B" "$W" "$W/chain.exe" "$P" || r=1
else echo "SKIP  the Windows program (needs mingw-w64, wine and $P)"; fi
exit $r
