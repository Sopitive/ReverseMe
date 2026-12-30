#!/usr/bin/env bash
# ghidra_export.sh -- Ghidra 12.1.2 export for the truthbench (wraps ghidra/TbExport.java).
#   bash tools/truthbench/ghidra_export.sh --exe <exe> --rvas <file> --out <jsonl> --types <h> --proj <dir>
#        [--from-project <dir>/<name>]   (reach_tag_test: a COPY of an analyzed project is used, -readOnly)
# A new project is a full default auto-analysis with the PDB analyzers off (ghidra/TbNoPdb.java).
# env: REVERSEME_GHIDRA (default /opt/ghidra), REVERSEME_GHIDRA_MAXMEM (default 6G)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ghidra="${REVERSEME_GHIDRA:-/opt/ghidra}"
exe="" rvas="" out="" types="" proj="" from=""
while [ $# -gt 0 ]; do
    case "$1" in
        --exe) exe="$(realpath "$2")"; shift 2;;
        --rvas) rvas="$(realpath "$2")"; shift 2;;
        --out) out="$(realpath -m "$2")"; shift 2;;
        --types) types="$(realpath -m "$2")"; shift 2;;
        --proj) proj="$(realpath -m "$2")"; shift 2;;
        --from-project) from="$2"; shift 2;;
        *) echo "ghidra_export.sh: unknown arg $1" >&2; exit 2;;
    esac
done
mkdir -p "$proj"
# Ghidra refuses project paths with an element starting with '.': reach it through a dot-free symlink
link="${XDG_RUNTIME_DIR:-/tmp}/tb_ghidra_$(printf '%s' "$proj" | sha256sum | cut -c1-12)"
ln -sfn "$proj" "$link"
prog="$(basename "$exe")"
name="tb"
if [ -n "$from" ]; then
    name="$(basename "$from")"
    if [ ! -f "$proj/$name.gpr" ]; then
        cp -r --reflink=auto "$from.gpr" "$from.rep" "$proj/"
    fi
fi
log="$proj/export.log"
if [ ! -f "$proj/$name.gpr" ]; then
    GHIDRA_HEADLESS_MAXMEM="${REVERSEME_GHIDRA_MAXMEM:-6G}" "$ghidra/support/analyzeHeadless" "$link" "$name" \
        -import "$exe" -scriptPath "$here/ghidra" -preScript TbNoPdb.java -analysisTimeoutPerFile 7200 \
        > "$proj/analyze.log" 2>&1 || { tail -n 30 "$proj/analyze.log" >&2; exit 1; }
fi
GHIDRA_HEADLESS_MAXMEM="${REVERSEME_GHIDRA_MAXMEM:-6G}" "$ghidra/support/analyzeHeadless" "$link" "$name" \
    -process "$prog" -noanalysis -readOnly -scriptPath "$here/ghidra" \
    -postScript TbExport.java "out=$out" "rvas=$rvas" "types=$types" timeout=120 > "$log" 2>&1 \
    || { tail -n 40 "$log" >&2; exit 1; }
grep -o 'TbExport: .*' "$log" | sed 's/ (GhidraScript).*//' >&2 || true
grep -q "TbExport: [0-9]* functions" "$log" || { tail -n 40 "$log" >&2; exit 1; }
