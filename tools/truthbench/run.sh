#!/usr/bin/env bash
# tools/truthbench/run.sh -- the ground-truth decompiler benchmark (docs/DECOMP_SCORECARD.md, "Ground truth").
#
#   bash tools/truthbench/run.sh [--engines dc,ida,ghidra] [--corpus truthbench|reach_tag_test] [--json FILE]
#                                [--worst N] [--seeds 8] [--jobs 10] [--force STEP] [--no-arena] [--determinism]
#   BINJA_PY=python3 bash tools/truthbench/run.sh --engines dc,ida,ghidra,binja   (binja: text + discovery only)
#   bash tools/truthbench/run.sh --diff A.json B.json   per-metric deltas and the functions that flipped between two --json runs
#
# truthbench: build (MSVC /O2 + /O1, build.sh) -> truth (PDB) -> per engine: export, compile units, run
# beside the original (correct.py) -> bench.py (table + worklists ida_wins.txt / dc_wins.txt / all_fail.txt).
# Equivalence runs in the structure-aware arena (arena.py: typed object graphs behind struct-pointer parameters, from the
# PDB via truth.py --argtypes; --no-arena = the old random arena, rows cached apart). reach_tag_test has no PDB: random arena.
# reach_tag_test: the 342-function corpus (tools/corpus/reach_tag_test.txt); no source, so no truth
# metrics: compile/equivalence (widths from dc's summaries, upper-bit differences soft for all) and readability.
# Everything is cached in $TRUTHBENCH_CACHE (default ~/.cache/reverseme-truthbench/bench) under the
# binary's sha16: IDA/Ghidra exports and analyses once per binary, dc's output per reverseme build
# (sha16 of build/reverseme), equivalence rows per engine output. --force dc|ida|ghidra|eq redoes that step.
# env: RM_BUILD_DIR (default <repo>/build), REVERSEME_IDADIR (~/ida-pro-9.3), REVERSEME_GHIDRA (/opt/ghidra),
#      TRUTHBENCH_PY (default ~/repos/reverseme/tools/.uvenv/bin/python; needs unicorn, capstone, pefile),
#      REVERSEME_IDA_VENV (~/.cache/reverseme/idavenv), RTT_EXE (reach_tag_test.exe path),
#      RTT_GHIDRA_PROJECT (its analyzed Ghidra project, copied before use)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
rmbin="${RM_BUILD_DIR:-$repo/build}/reverseme"
py="${TRUTHBENCH_PY:-$HOME/repos/reverseme/tools/.uvenv/bin/python}"
idapy="${REVERSEME_IDA_VENV:-$HOME/.cache/reverseme/idavenv}/bin/python"
export IDADIR="${REVERSEME_IDADIR:-$HOME/ida-pro-9.3}"
cache="${TRUTHBENCH_CACHE:-$HOME/.cache/reverseme-truthbench/bench}"
engines="dc,ida,ghidra" corpus="truthbench" json="" worst=5 seeds=8 jobs=10 force="" arena=arena diff="" determ=""
while [ $# -gt 0 ]; do
    case "$1" in
        --engines) engines="$2"; shift 2;;
        --corpus) corpus="$2"; shift 2;;
        --json) json="$2"; shift 2;;
        --worst) worst="$2"; shift 2;;
        --seeds) seeds="$2"; shift 2;;
        --jobs) jobs="$2"; shift 2;;
        --force) force="$force $2"; shift 2;;
        --no-arena) arena=""; shift;;
        --determinism) determ=1; shift;;
        --diff) diff="$2 $3"; shift 3;;
        -h|--help) sed -n '2,20p' "$0"; exit 0;;
        *) echo "run.sh: unknown arg $1" >&2; exit 2;;
    esac
done
forced() { case " $force " in *" $1 "*) return 0;; esac; return 1; }
has() { case ",$engines," in *",$1,"*) return 0;; esac; return 1; }
sha16() { sha256sum "$1" | cut -c1-16; }
fresh() { if [ -e "$1" ]; then mkdir -p "$cache/trash"; mv "$1" "$cache/trash/$(basename "$1").$(date +%s%N)"; fi; }
rmsha="$(sha16 "$(readlink -f "$rmbin")")"

# ---- one binary: engines' exports, units, equivalence (cached under $cache/<sha16>)
export_engines() {   # exe dir rvas funcs facts_args...
    local exe="$1" d="$2" rvas="$3" mod; mod="$(basename "$exe")"
    local env=(REVERSEME_ROOT="$cache/store" REVERSEME_ANNOT_DIR="$cache/store/.reverseme/annotations"
               REVERSEME_DLL_ROOTS="$(dirname "$exe")")
    mkdir -p "$cache/store/.reverseme/annotations" "$cache/store_native/.reverseme/annotations"
    if has binja; then
        if forced binja || [ ! -s "$d/eng_binja/manifest.json" ]; then
            fresh "$d/eng_binja"
            "${BINJA_PY:-python3}" "$here/binja_export.py" --exe "$exe" --rvas "$rvas" --out "$d/eng_binja" >&2
        fi
    fi
    if has dc; then
        local dcd="$d/dc.$rmsha"
        if forced dc || [ ! -f "$dcd/compile.jsonl" ]; then
            fresh "$dcd"
            (cd "$d" && env "${env[@]}" "$rmbin" decompile-all "$mod" --out "$dcd" --list "$rvas" --jobs "$jobs" >"$d/dc.log" 2>&1 \
                && env "${env[@]}" "$rmbin" emit "$mod" --out "$dcd" --compile --jobs "$jobs" >>"$d/dc.log" 2>&1)
        fi
        [ -s "$d/dc_native.txt" ] || (cd "$d" && env REVERSEME_ROOT="$cache/store_native" \
            REVERSEME_ANNOT_DIR="$cache/store_native/.reverseme/annotations" REVERSEME_DLL_ROOTS="$(dirname "$exe")" \
            "$rmbin" funcs "$mod" --all 2>/dev/null > "$d/dc_native.txt")
        [ -f "$d/eng_dc.$rmsha/lang" ] || "$py" -I "$here/units.py" dc --emit "$dcd" --out "$d/eng_dc.$rmsha" >/dev/null
        ln -sfn "eng_dc.$rmsha" "$d/eng_dc"
    fi
    if has ida; then
        if forced ida || [ ! -s "$d/ida/ida.jsonl" ]; then
            mkdir -p "$d/ida"
            "$idapy" "$here/ida_export.py" "$exe" --rvas "$rvas" --out "$d/ida/ida.jsonl" --types "$d/ida/ida_types.h" \
                --db-dir "$d/ida" 2>"$d/ida/export.log"
            fresh "$d/eng_ida"
        fi
        [ -f "$d/eng_ida/lang" ] || "$py" -I "$here/units.py" ida --jsonl "$d/ida/ida.jsonl" --types "$d/ida/ida_types.h" --out "$d/eng_ida" >/dev/null
    fi
    if has ghidra; then
        if forced ghidra || [ ! -s "$d/ghidra/ghidra.jsonl" ]; then
            mkdir -p "$d/ghidra"
            local from=()
            [ -n "${GHIDRA_FROM:-}" ] && from=(--from-project "$GHIDRA_FROM")
            bash "$here/ghidra_export.sh" --exe "$exe" --rvas "$rvas" --out "$d/ghidra/ghidra.jsonl" --types "$d/ghidra/types.h" \
                --proj "$d/ghidra/proj" "${from[@]}" 2>"$d/ghidra/export.log"
            fresh "$d/eng_ghidra"
        fi
        [ -f "$d/eng_ghidra/lang" ] || "$py" -I "$here/units.py" ghidra --jsonl "$d/ghidra/ghidra.jsonl" --types "$d/ghidra/types.h" --out "$d/eng_ghidra" >/dev/null
    fi
    for e in ida ghidra; do
        has "$e" && [ ! -s "$d/$e/native.txt" ] && "$py" -I -c "
import json, sys
with open(sys.argv[2], 'w') as w:
    for l in open(sys.argv[1]):
        r = json.loads(l)
        if r.get('native'): w.write('0x%X\n' % r['rva'])" "$d/$e/${e}.jsonl" "$d/$e/native.txt"
    done
    return 0
}

run_eq() {   # exe dir widths-args...
    local exe="$1" d="$2"; shift 2
    for e in ${engines//,/ }; do
        [ "$e" != binja ] || continue
        local tag="$e"; [ "$e" = dc ] && tag="dc.$rmsha"
        local rows="$d/eq_$tag.jsonl" extra=()
        if [ -n "$arena" ] && [ -s "$d/argtypes.json" ]; then rows="$d/eq_$tag.arena.jsonl"; extra=(--argtypes "$d/argtypes.json"); fi
        if forced eq || [ ! -s "$rows" ]; then
            echo "run.sh: equivalence $e $(basename "$exe")" >&2
            "$py" -I "$here/correct.py" "$d/eng_$tag" "$exe" --facts "$d/facts.json" --funcs "$d/funcs.txt" "$@" "${extra[@]}" \
                --seeds "$seeds" --jobs "$jobs" --out "$rows" 2>"${rows%.jsonl}.log" | head -n1 >&2
        fi
    done
}

determinism() {   # exe dir: 80 functions through the harness twice (fresh worker pools), rows must be identical
    local exe="$1" d="$2"; shift 2
    local extra=(); [ -n "$arena" ] && [ -s "$d/argtypes.json" ] && extra=(--argtypes "$d/argtypes.json")
    head -n 80 "$d/rvas.txt" > "$d/determinism.txt"
    for e in ${engines//,/ }; do
        [ "$e" != binja ] || continue
        local tag="$e"; [ "$e" = dc ] && tag="dc.$rmsha"
        "$py" -I "$here/correct.py" "$d/eng_$tag" "$exe" --facts "$d/facts.json" --funcs "$d/funcs.txt" "$@" "${extra[@]}" \
            --list "$d/determinism.txt" --seeds "$seeds" --jobs "$jobs" --twice | grep '^determinism' | sed "s/^/$e $(basename "$exe") /" >&2
    done
}

engine_args() {   # dirs... -> --engine/--eq/--native for bench.py (one entry per binary dir, comma-joined)
    local args=() e d tag ed eq nat
    for e in ${engines//,/ }; do
        ed="" eq="" nat=""
        for d in "$@"; do
            tag="$e"; [ "$e" = dc ] && tag="dc.$rmsha"
            local rows="$d/eq_$tag.jsonl"; [ -n "$arena" ] && [ -s "$d/argtypes.json" ] && rows="$d/eq_$tag.arena.jsonl"
            ed="$ed,$d/eng_$tag"; eq="$eq,$rows"
            if [ "$e" = dc ]; then nat="$nat,$d/dc_native.txt"; elif [ "$e" = binja ]; then nat="$nat,$d/eng_binja/native.txt"; else nat="$nat,$d/$e/native.txt"; fi
        done
        args+=(--engine "$e=${ed#,}" --native "$e=${nat#,}")
        [ "$e" = binja ] || args+=(--eq "$e=${eq#,}")
    done
    printf '%s\n' "${args[@]}"
}

if [ -n "$diff" ]; then exec "$py" -I "$here/bench.py" --diff $diff; fi
if has binja && [ "$corpus" != truthbench ]; then
    echo "binja requires the source-backed truthbench corpus" >&2
    exit 2
fi
mkdir -p "$cache"
if [ "$corpus" = truthbench ]; then
    [ -n "${TRUTHBENCH_SKIP_BUILD:-}" ] || bash "$here/build.sh" >&2   # SKIP_BUILD: TRUTHBENCH_OUT already holds the exes (a pinned baseline)
    out="${TRUTHBENCH_OUT:-$HOME/.cache/reverseme-truthbench/build}"
    dirs=() truths=()
    for L in O2 O1; do
        exe0="$out/$L/truthbench_$L.exe"
        s="$(sha16 "$exe0")"; d="$cache/$s"; mkdir -p "$d/bin"
        exe="$d/bin/truthbench_$L.exe"; [ -f "$exe" ] || cp "$exe0" "$exe"
        if [ ! -s "$d/truth.json" ]; then
            "$py" -I "$here/truth.py" "$out/$L/pdb/truthbench_$L.dbg.exe" "$out/$L/pdb/truthbench_$L.pdb" "$here/src" \
                --out "$d/truth.json" --funcs "$d/funcs.txt" >&2
            "$py" -I -c "import json,sys; t=json.load(open(sys.argv[1])); open(sys.argv[2],'w').write(''.join('0x%s\n' % k for k in sorted(t, key=lambda x: int(x, 16))))" "$d/truth.json" "$d/rvas.txt"
        fi
        [ -s "$d/facts.json" ] || "$py" -I "$repo/tools/emit/machfacts.py" "$exe" "$d/funcs.txt" --out "$d/facts.json"
        [ -s "$d/argtypes.json" ] || "$py" -I "$here/truth.py" "$out/$L/pdb/truthbench_$L.dbg.exe" "$out/$L/pdb/truthbench_$L.pdb" \
            "$here/src" --out "$d/truth.check.json" --argtypes "$d/argtypes.json" >&2
        export_engines "$exe" "$d" "$d/rvas.txt"
        run_eq "$exe" "$d" --truth "$d/truth.json"
        [ -z "$determ" ] || determinism "$exe" "$d" --truth "$d/truth.json"
        dirs+=("$d"); truths+=("$d/truth.json")
    done
    report="$cache/report-truthbench"
    mapfile -t eargs < <(engine_args "${dirs[@]}")
    "$py" -I "$here/bench.py" --corpus "truthbench (MSVC 14.29 /O2 + /O1)" --truth "$(IFS=,; echo "${truths[*]}")" \
        "${eargs[@]}" --worklists "$report" --worst "$worst" ${json:+--json "$json"}
else
    exe="$(readlink -f "${RTT_EXE:-$HOME/repos/reverseme/bins/reach_tag_test.exe}")"
    s="$(sha16 "$exe")"; d="$cache/$s"; mkdir -p "$d"
    grep -o '^0x[0-9A-Fa-f]*' "$repo/tools/corpus/reach_tag_test.txt" > "$d/rvas.txt"
    mkdir -p "$cache/store/.reverseme/annotations"
    export GHIDRA_FROM="${RTT_GHIDRA_PROJECT:-$HOME/repos/reverseme/.reverseme/ghidra/ref_${s}_full}"
    export_engines "$exe" "$d" "$d/rvas.txt"
    [ -s "$d/funcs.txt" ] || cp "$d/dc_native.txt" "$d/funcs.txt"
    dcsum="$cache/store/.reverseme/cache/$s.c.dcsum"   # the compilable mode decompile-all/emit use (void where no caller reads rax)
    [ -s "$dcsum" ] || dcsum="$cache/store/.reverseme/cache/$s.dcsum"
    if [ ! -s "$d/facts.json" ]; then   # machine facts of the corpus and its callees to depth 3 (all 100k: >11 GB)
        "$py" -I "$here/closure.py" "$exe" "$d/funcs.txt" "$d/rvas.txt" --depth 3 > "$d/only.txt"
        "$py" -I "$repo/tools/emit/machfacts.py" "$exe" "$d/funcs.txt" --out "$d/facts.json" --imports "$dcsum" --only "$(cat "$d/only.txt")"
    fi
    if [ -n "$arena" ] && [ ! -s "$d/argtypes.json" ]; then   # no PDB: the struct types are dc's own inference (dctypes.py)
        [ -s "$d/dctypes.jsonl" ] || (cd "$d" && env REVERSEME_ROOT="$cache/store" REVERSEME_ANNOT_DIR="$cache/store/.reverseme/annotations" \
            REVERSEME_DLL_ROOTS="$(dirname "$exe")" "$rmbin" types "$(basename "$exe")" dump --out "$d/dctypes.jsonl" >"$d/dctypes.log" 2>&1)
        "$py" -I "$here/dctypes.py" "$d/dctypes.jsonl" "$d/rvas.txt" --out "$d/argtypes.json" >&2
    fi
    run_eq "$exe" "$d" --dcsum "$dcsum"
    [ -z "$determ" ] || determinism "$exe" "$d" --dcsum "$dcsum"
    report="$cache/report-reach_tag_test"
    mapfile -t eargs < <(engine_args "$d")
    "$py" -I "$here/bench.py" --corpus "reach_tag_test (342, no source)" "${eargs[@]}" --worklists "$report" \
        --worst "$worst" ${json:+--json "$json"}
fi
