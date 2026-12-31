#!/usr/bin/env bash
# tools/truthbench/build.sh -- compile the truthbench corpus into Windows x64 PEs with MSVC 14.29 (wine).
#
#   bash tools/truthbench/build.sh [--out DIR] [--opt O2|O1|both|LTCG]
#
# Per optimisation level L, DIR/L/ holds:
#   truthbench_L.exe      the benchmark input: the PE with its debug directory zeroed (no PDB path,
#                         so no decompiler can find or auto-load the PDB)
#   pdb/truthbench_L.pdb  the truth (kept out of the exe's directory)
#   pdb/truthbench_L.dbg.exe  the linker's PE (debug directory intact; never given to an engine)
#   obj/                  objects and the per-object PDB
# Flags: cl /Brepro /c /<L> /Zi /GS /MD /W0 /DNDEBUG /DCJSON_HIDE_SYMBOLS (no export table) (C++: /EHsc), link /Brepro /DEBUG:FULL /OPT:NOREF /OPT:NOICF
# (keep every function, fold none: one address per source function).
# LTCG = /O2 with /GL, linked with /LTCG and /OPT:REF: the linker inlines across source files and drops what nothing calls any more
# (for tools/inlines; not a decompiler benchmark level).
# env: RM_MSVC (default ~/tools/msvc/cl.sh), TRUTHBENCH_OUT (default ~/.cache/reverseme-truthbench/build)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
src="$here/src"
cl="${RM_MSVC:-$HOME/tools/msvc/cl.sh}"
out="${TRUTHBENCH_OUT:-$HOME/.cache/reverseme-truthbench/build}"
opts="O2 O1"
while [ $# -gt 0 ]; do
    case "$1" in
        --out) out="$2"; shift 2;;
        --opt) [ "$2" = both ] && opts="O2 O1" || opts="$2"; shift 2;;
        -h|--help) sed -n '2,16p' "$0"; exit 0;;
        *) echo "build.sh: unknown arg $1" >&2; exit 2;;
    esac
done
winpath() { echo "Z:${1//\//\\}"; }
units=()
for f in "$src"/lua/*.c "$src"/zlib/*.c "$src"/cjson/*.c "$src"/algo/*.c "$src"/algo/*.cpp "$src"/main.c; do
    units+=("$f")
done
for L in $opts; do
    d="$out/$L"
    mkdir -p "$d/obj" "$d/pdb"
    objs=(); cc="/$L"; ll=(/OPT:NOREF); [ "$L" = LTCG ] && { cc="/O2 /GL"; ll=(/LTCG /OPT:REF); }
    for f in "${units[@]}"; do
        rel="${f#$src/}"
        o="$d/obj/${rel//\//_}.obj"
        objs+=("$(winpath "$o")")
        [ "$o" -nt "$f" ] && continue
        extra=()
        case "$f" in *.cpp) extra=(/EHsc /TP);; *) extra=(/TC);; esac
        "$cl" /nologo /Brepro /c $cc /Zi /GS /MD /W0 /DNDEBUG /D_CRT_SECURE_NO_WARNINGS /DCJSON_HIDE_SYMBOLS "${extra[@]}" \
            "/I$(winpath "$src")" "/Fd$(winpath "$d/obj/vc.pdb")" "/Fo$(winpath "$o")" "$(winpath "$f")" \
            > "$d/obj/${rel//\//_}.log" 2>&1 || { cat "$d/obj/${rel//\//_}.log" >&2; exit 1; }
    done
    exe="$d/pdb/truthbench_$L.dbg.exe"
    newest="$(ls -t "$d"/obj/*.obj | head -n1)"
    if [ -f "$d/truthbench_$L.exe" ] && [ "$d/truthbench_$L.exe" -nt "$newest" ]; then
        echo "build.sh: $L up to date -> $d/truthbench_$L.exe ($(sha256sum "$d/truthbench_$L.exe" | cut -c1-16))"
        continue
    fi
    RM_MSVC_TOOL=link.exe "$cl" /nologo /Brepro /DEBUG:FULL /INCREMENTAL:NO "${ll[@]}" /OPT:NOICF /SUBSYSTEM:CONSOLE \
        "/OUT:$(winpath "$exe")" "/PDB:$(winpath "$d/pdb/truthbench_$L.pdb")" "/PDBALTPATH:truthbench_$L.pdb" \
        "${objs[@]}" > "$d/link.log" 2>&1 || { cat "$d/link.log" >&2; exit 1; }
    python3 -I "$here/strip_debugdir.py" "$exe" "$d/truthbench_$L.exe"
    echo "build.sh: $L -> $d/truthbench_$L.exe ($(sha256sum "$d/truthbench_$L.exe" | cut -c1-16))"
done
