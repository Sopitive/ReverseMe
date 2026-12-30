#!/usr/bin/env bash
# ref_ghidra.sh -- Ghidra REFERENCE exporter (wraps tools/ghidra/RefDecomp.java).
#
#   bash tools/ref_ghidra.sh --exe <exe> --out <jsonl> (--rvas 0x678780,0x3D1F20 | --rva-file f)
#        [--skip-existing | --append] [--mode auto|bare|analyzed] [--timeout 60]
#   bash tools/ref_ghidra.sh --exe <exe> --analyze      # one-time full auto-analysis (slow, see below)
#
# Output JSON shape = tools/ref_ida.py with "tool":"ghidra" (+ "mode": bare|analyzed).
#
# PROJECTS (Ghidra refuses any path element starting with '.', so the project directory is
# reached through a dot-free symlink under $XDG_RUNTIME_DIR; the data lives where listed):
#   analyzed : ref_<sha16>_full in the first of  $REVERSEME_GHIDRA_PROJ_DIR,
#              <store>/.reverseme/ghidra (store = nearest ancestor of the exe holding .reverseme/),
#              ~/.cache/reverseme/ghidra   that has the marker ref_<sha16>_full.analyzed
#   bare     : ref_<sha16> (import -noanalysis) in $REVERSEME_GHIDRA_PROJ_DIR or
#              ~/.cache/reverseme/ghidra, created on first use.
#   --mode auto (default) uses the analyzed project when its marker exists, else bare.
#
# MEASURED on reach_tag_test.exe (37 MB, 98k IDA functions), Ghidra 12.1.2, Java 27, 2026-10-09:
#   full auto-analysis (--analyze, 6 GB heap, default analyzers incl. PDB/FID/Stack): 1005 s
#     wall (Ghidra "Total Time 990 secs"), peak RSS ~2.3 GB, project 510 MB.  <-- IN PLACE,
#     at ~/repos/reverseme/.reverseme/ghidra/ref_cbdd8448a87a433b_full
#   analyzed per-function export: 342 corpus fns in 42.6 s = 8.0 fn/s (+ ~6 s JVM/project open)
#   bare import (-noanalysis): 12 s, project 101 MB
#   bare per-function export: 342 fns in 57.4 s = 6.0 fn/s (function recovery included)
# Quality trade-off: bare mode gets exact .pdata function bounds, FUN_ callee names, string
# literals, __chkstk/__security_check_cookie fixups and tail-jump-as-call, but no callee
# prototypes (decompiler infers call-site args), no import/FID names, no global data types.
# Agreement with IDA on the corpus (analyzed / bare): size 301 / 338, insn callees 321 / 299,
# nparams 325 / 325 of 342.  Analyzed mode is Ghidra's normal output -- prefer it.
# env: REVERSEME_GHIDRA (default /opt/ghidra), REVERSEME_GHIDRA_MAXMEM (default 4G),
#      REVERSEME_GHIDRA_PROJ_DIR (project root override)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ghidra="${REVERSEME_GHIDRA:-/opt/ghidra}"
maxmem="${REVERSEME_GHIDRA_MAXMEM:-4G}"

exe="" out="" rvas="" rvafile="" skip=0 append=0 mode=auto timeout=60 analyze=0
while [ $# -gt 0 ]; do
    case "$1" in
        --exe) exe="$2"; shift 2;;
        --out) out="$2"; shift 2;;
        --rvas) rvas="$2"; shift 2;;
        --rva-file) rvafile="$2"; shift 2;;
        --skip-existing) skip=1; shift;;
        --append) append=1; shift;;
        --mode) mode="$2"; shift 2;;
        --timeout) timeout="$2"; shift 2;;
        --analyze) analyze=1; shift;;
        -h|--help) sed -n '2,35p' "$0"; exit 0;;
        *) echo "ref_ghidra.sh: unknown arg $1" >&2; exit 2;;
    esac
done
[ -n "$exe" ] && [ -f "$exe" ] || { echo "ref_ghidra.sh: --exe <file> required" >&2; exit 2; }
exe="$(realpath "$exe")"
prog="$(basename "$exe")"
sha="$(sha256sum "$exe" | cut -c1-16)"

# ---- locate the project roots
store=""
d="$(dirname "$exe")"
while [ "$d" != "/" ]; do
    if [ -d "$d/.reverseme" ]; then store="$d/.reverseme"; break; fi
    d="$(dirname "$d")"
done
cands=()
[ -n "${REVERSEME_GHIDRA_PROJ_DIR:-}" ] && cands+=("$REVERSEME_GHIDRA_PROJ_DIR")
[ -n "$store" ] && cands+=("$store/ghidra")
cands+=("$HOME/.cache/reverseme/ghidra")
full_dir=""
for c in "${cands[@]}"; do
    if [ -f "$c/ref_${sha}_full.analyzed" ]; then full_dir="$c"; break; fi
done
bare_dir="${REVERSEME_GHIDRA_PROJ_DIR:-$HOME/.cache/reverseme/ghidra}"

link_for() {  # dot-free symlink to a project directory
    local real="$1" rt="${XDG_RUNTIME_DIR:-/tmp}" h
    h="$(printf '%s' "$real" | sha256sum | cut -c1-12)"
    local l="$rt/reverseme_ghidra_$h"
    ln -sfn "$real" "$l"
    printf '%s' "$l"
}

headless() {  # dir projname args...
    local dir="$1" proj="$2"; shift 2
    mkdir -p "$dir"
    local link; link="$(link_for "$dir")"
    exec 9>"$dir/$proj.rmlock"  # not <proj>.lock: that name is Ghidra's own project lock
    flock 9
    GHIDRA_HEADLESS_MAXMEM="$maxmem" "$ghidra/support/analyzeHeadless" "$link" "$proj" "$@"
}

if [ "$analyze" = 1 ]; then
    dir="${REVERSEME_GHIDRA_PROJ_DIR:-${store:+$store/ghidra}}"
    dir="${dir:-$HOME/.cache/reverseme/ghidra}"
    log="$dir/ref_${sha}_full.analyze.log"
    mkdir -p "$dir"
    start=$(date +%s)
    if [ -f "$dir/ref_${sha}_full.gpr" ]; then
        headless "$dir" "ref_${sha}_full" -process "$prog" >"$log" 2>&1
    else
        headless "$dir" "ref_${sha}_full" -import "$exe" -analysisTimeoutPerFile 86400 >"$log" 2>&1
    fi
    end=$(date +%s)
    if grep -q "REPORT: Save succeeded\|REPORT: Analysis succeeded\|Import succeeded" "$log" && ! grep -q "Analysis timed out" "$log"; then
        echo "analyzed in $((end-start)) s on $(date -Is)" > "$dir/ref_${sha}_full.analyzed"
        echo "ref_ghidra.sh: full analysis done in $((end-start)) s -> $dir/ref_${sha}_full" >&2
    else
        echo "ref_ghidra.sh: analysis did not complete, see $log" >&2; exit 1
    fi
    exit 0
fi

[ -n "$out" ] || { echo "ref_ghidra.sh: --out required" >&2; exit 2; }
[ -n "$rvas$rvafile" ] || { echo "ref_ghidra.sh: --rvas or --rva-file required" >&2; exit 2; }
mkdir -p "$(dirname "$out")"
out="$(realpath -m "$out")"
tmp="$(mktemp "${TMPDIR:-/tmp}/ref_ghidra_rvas.XXXXXX")"
trap 'unlink "$tmp" 2>/dev/null || true' EXIT
{ [ -n "$rvas" ] && printf '%s\n' "$rvas" | tr ', ' '\n\n'; [ -n "$rvafile" ] && cat "$rvafile"; } > "$tmp" || true

if [ "$mode" = analyzed ] || { [ "$mode" = auto ] && [ -n "$full_dir" ]; }; then
    [ -n "$full_dir" ] || { echo "ref_ghidra.sh: no analyzed project (run --analyze)" >&2; exit 1; }
    dir="$full_dir" proj="ref_${sha}_full" prep=0
else
    dir="$bare_dir" proj="ref_${sha}" prep=1
    if [ ! -f "$dir/$proj.gpr" ]; then
        echo "ref_ghidra.sh: importing $prog (no analysis) into $dir/$proj" >&2
        headless "$dir" "$proj" -import "$exe" -noanalysis >"$dir/$proj.import.log" 2>&1
    fi
fi
log="$dir/$proj.last.log"
headless "$dir" "$proj" -process "$prog" -noanalysis -scriptPath "$here/ghidra" \
    -postScript RefDecomp.java "out=$out" "rvas=$tmp" "skip=$skip" "append=$append" "prep=$prep" "timeout=$timeout" \
    >"$log" 2>&1 || { tail -n 30 "$log" >&2; exit 1; }
grep -o 'RefDecomp: .*' "$log" | sed 's/ (GhidraScript).*//' >&2 || true
if grep -q "ERROR.*RefDecomp\|Script.*error\|compile" "$log" && ! grep -q "RefDecomp: [0-9]* functions (" "$log"; then
    tail -n 30 "$log" >&2; exit 1
fi
