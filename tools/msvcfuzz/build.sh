#!/usr/bin/env bash
# tools/msvcfuzz/build.sh <seed> <out dir> [--funcs N] -- one generated program (gen.py), built like reach_tag_test's code:
# cl 14.16.27050 (Reach's toolset, ~/tools/msvc/14.16.27050), /TP /O2 /Gy /Oi /fp:precise /GF /GS /Ob1 /EHsc /MD, with a PDB
# (the truth: real prototypes and types) and base relocations (pointer labels). Also runs it once under the MSVC wine prefix
# (never the Proton one) and keeps its output: the program prints a checksum of every function's results.
#
#   <out>/prog_<seed>.cpp   the source          <out>/prog_<seed>.exe   the image (debug directory intact)
#   <out>/prog_<seed>.pdb   the truth            <out>/prog_<seed>.out   what the run printed
#   <out>/prog_<seed>.map   the linker map (each source function's address: pairs the decompiled function with its source)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
seed="$1"; out="$2"; shift 2
funcs=40
while [ $# -gt 0 ]; do case "$1" in --funcs) funcs="$2"; shift 2;; *) echo "build.sh: unknown arg $1" >&2; exit 2;; esac; done
cl="$here/../msvc/cl_wine.sh"
export RM_MSVC_VER="${RM_MSVC_VER:-14.16.27050}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
p="$out/prog_$seed"
winpath() { echo "Z:${1//\//\\}"; }
python3 -I "$here/gen.py" "$seed" --funcs "$funcs" > "$p.cpp"
"$cl" /nologo /Brepro /c /TP /EHsc /O2 /Gy /Oi /fp:precise /GF /GS /Ob1 /Zi /MD /W0 \
    "/Fd$(winpath "$p.vc.pdb")" "/Fo$(winpath "$p.obj")" "$(winpath "$p.cpp")" > "$p.cl.log" 2>&1 || { cat "$p.cl.log" >&2; exit 1; }
RM_MSVC_TOOL=link.exe "$cl" /nologo /Brepro /DEBUG:FULL /INCREMENTAL:NO /OPT:NOREF /OPT:NOICF /SUBSYSTEM:CONSOLE \
    "/OUT:$(winpath "$p.exe")" "/PDB:$(winpath "$p.pdb")" "/MAP:$(winpath "$p.map")" "$(winpath "$p.obj")" > "$p.link.log" 2>&1 || { cat "$p.link.log" >&2; exit 1; }
# run it (the MSVC prefix has the VC runtime the toolset ships? fall back to noting the failure)
T="${RM_MSVC_DIR:-$HOME/tools/msvc}"
( export WINEPREFIX="$T/prefix" WINEDEBUG=-all
  for d in "$T/$RM_MSVC_VER/bin/x64" "$T/$RM_MSVC_VER/redist/x64"/*; do [ -d "$d" ] && WINEPATH="${WINEPATH:+$WINEPATH;}$(winpath "$d")"; done
  export WINEPATH
  timeout 60 wine "$p.exe" > "$p.out" 2> "$p.run.log" ) || echo "build.sh: running prog_$seed failed (see $p.run.log)" >&2
echo "prog_$seed: $(wc -l < "$p.cpp") lines, $(stat -c %s "$p.exe") bytes, output: $(head -c 80 "$p.out" 2>/dev/null)"
