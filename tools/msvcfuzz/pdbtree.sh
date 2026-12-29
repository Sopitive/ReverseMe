#!/usr/bin/env bash
# tools/msvcfuzz/pdbtree.sh <corpus dir> <seed> <tree out> -- the PDB-informed twin of a corpus program's tree (plan M4
# Stage 2, source 3): the program's true prototypes and types (its PDB; names stay sub_<VA>, as in the blind tree) go into
# the annotation store, then decompile-all / emit --types / msvcbuild (the true flags) / bytecmp as the blind pipeline.
# tools/edit_model/pdbpairs.py pairs each function the blind tree gets wrong with this tree's version where it matches.
set -uo pipefail
work="$1"; s="$2"; tree="$3"
R="${RM_BIN:-$HOME/repos/reverseme/build/reverseme}"
m="prog_$s.exe"
mkdir -p "$tree"
"$R" import "$m" --from pdb "$work/prog_$s.pdb" --only types,protos --by pdb > "$tree/import.log" 2>&1 || { echo "import failed"; exit 1; }
"$R" decompile-all "$m" --out "$tree" --jobs 10 --types > "$tree/decompile.log" 2>&1 &&
"$R" emit "$m" --out "$tree" --target msvc --bytes none --types > "$tree/emit.log" 2>&1 &&
sed -i 's|^CFLAGS ?= .*|CFLAGS ?= /O2 /Gy /Oi /fp:precise /GF /GS /Ob1|; s|^MSVC_CL_BUILD ?= .*|MSVC_CL_BUILD ?= 27050|' "$tree/Makefile" &&
"$R" msvcbuild "$tree" "$tree/build" --jobs 8 > "$tree/build.log" 2>&1 &&   # objects only: the pairs need per-function bytes (the typed tree does not always link yet)
"$R" bytecmp "$m" "$tree" "$tree/build/obj" > "$tree/bytecmp.log" 2>&1
rc=$?
grep -E "identical outside|registers only" "$tree/bytecmp.log" 2>/dev/null
exit $rc
