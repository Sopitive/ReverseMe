#!/usr/bin/env bash
# tools/inlines/run.sh <O2|O1> [extra eval args]: detect on the truthbench build and score against the PDB.
# env: RM_BUILD_DIR, TRUTHBENCH_OUT (default ~/.cache/reverseme-truthbench/build), INLINES_OUT (scratch)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; repo="$here/../.."
L="${1:-O2}"; shift || true
out="${INLINES_OUT:-$HOME/.cache/reverseme-inlinedet}"; bd="${TRUTHBENCH_OUT:-$HOME/.cache/reverseme-truthbench/build}/$L"
py="${TRUTHBENCH_PY:-$HOME/repos/reverseme/tools/.uvenv/bin/python}"
[ -s "$out/gt_$L.json" ] || "$py" -I "$here/gt.py" "$bd/pdb/truthbench_$L.dbg.exe" "$bd/pdb/truthbench_$L.pdb" --out "$out/gt_$L.json"
REVERSEME_DLL_ROOTS="$bd" REVERSEME_ROOT="$out/root" REVERSEME_ANNOT_DIR="$out/annot" \
    "${RM_BUILD_DIR:-$repo/build}/reverseme" inlines "truthbench_$L.exe" --json --all --any-template | grep -v '^\[ReverseMe\]' > "$out/det_$L.json"
"$py" -I "$here/eval.py" "$out/gt_$L.json" "$out/det_$L.json" "$@"
