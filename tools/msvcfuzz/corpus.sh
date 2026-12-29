#!/usr/bin/env bash
# tools/msvcfuzz/corpus.sh <first seed> <count> <work dir> [--keep] -- the streamed corpus loop (plan M4 Stage 2):
# per seed: generate + build (build.sh) -> decompile-all / emit / msvcbuild --link / bytecmp (with the true flags) ->
# run the rebuilt program and compare its checksum with the original's -> training rows (tools/edit_model/pairs.py,
# with the aligned listing of every non-matching function) -> mutation-reversal pairs of its matching functions
# (tools/edit_model/mutpairs.py) -> the PDB-informed twin tree (pdbtree.sh) and its pairs (pdbpairs.py) -> delete the
# trees (disk: only rows and summaries stay).
#
#   <work>/rows/prog_<seed>.jsonl    per-function rows     <work>/rows/mut_<seed>.jsonl   mutation pairs
#   <work>/rows/src_<seed>.jsonl     real-error pairs (true source translated into the tree)
#   <work>/rows/pdb_<seed>.jsonl     PDB-guided pairs      <work>/summary.tsv   seed, functions, matching, run verdict
# A checksum mismatch (the rebuilt program computes something else) is a dc / emit bug: that seed's tree is kept and the
# summary says BEHAVIOUR-DIFFERS. RM_BIN picks the reverseme binary (default build/reverseme).
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
first="$1"; count="$2"; work="$3"; keep="${4:-}"
R="${RM_BIN:-$HOME/repos/reverseme/build/reverseme}"
mkdir -p "$work/rows"
work="$(cd "$work" && pwd)"
T="${RM_MSVC_DIR:-$HOME/tools/msvc}"
for ((s = first; s < first + count; ++s)); do
    m="prog_$s.exe"; tree="$work/t$s"
    bash "$here/build.sh" "$s" "$work" > "$work/build_$s.log" 2>&1 || { printf '%s\t-\t-\tBUILD-FAILED\n' "$s" >> "$work/summary.tsv"; continue; }
    # remember the module's path for the verbs below (one writer at a time: parallel corpus loops share dllpaths.txt)
    flock "$HOME/repos/reverseme/.reverseme/dllpaths.lock" "$R" sections "$m" --dll "$work/$m" > /dev/null 2>&1
    # the pipeline (as variants/linkrun.sh) with the program's TRUE flags written into the tree's Makefile: emit infers
    # them from the image, and in a small /MD program the CRT startup objects dominate that guess (prog_1: /O1 and cl
    # 26706 inferred for code built /O2 by cl 27050 -- most of the corpus "differs" was that, not dc)
    {
        mkdir -p "$tree"
        "$R" decompile-all "$m" --out "$tree" --jobs 10 > "$tree/decompile.log" 2>&1 &&
        "$R" emit "$m" --out "$tree" --target msvc --bytes none > "$tree/emit.log" 2>&1 &&
        sed -i 's|^CFLAGS ?= .*|CFLAGS ?= /O2 /Gy /Oi /fp:precise /GF /GS /Ob1|; s|^MSVC_CL_BUILD ?= .*|MSVC_CL_BUILD ?= 27050|' "$tree/Makefile" &&
        "$R" msvcbuild "$tree" "$tree/build" --jobs 8 --link > "$tree/build.log" 2>&1 &&
        "$R" bytecmp "$m" "$tree" "$tree/build/obj" > "$tree/bytecmp.log" 2>&1
    } > "$work/pipe_$s.log" 2>&1
    img="$tree/build/rebuilt/$m"
    verdict=LINK-FAILED
    if [ -f "$img" ]; then
        got="$(WINEPREFIX="$T/prefix" WINEDEBUG=-all timeout 60 wine "$img" 2>/dev/null)"
        if [ "$got" = "$(cat "$work/prog_$s.out")" ]; then verdict=same; else verdict=BEHAVIOUR-DIFFERS; fi
    fi
    if [ -f "$tree/build/rows.json" ]; then
        python3 "$here/../edit_model/pairs.py" "$work" "$s" "$tree" "$m" --listing --out "$work/rows/prog_$s.jsonl" 2> "$work/pairs_$s.log"
    fi
    if [ -f "$tree/build/rows.json" ]; then
        # source 2: mutants of each function that matches here
        python3 -c "
import json,sys
for l in open(sys.argv[1]):
    r=json.loads(l)
    if r['verdict'] in ('exact','exact_reloc','regs_only'): print(r['va'])" "$work/rows/prog_$s.jsonl" > "$work/match_$s.txt" 2>/dev/null
        [ -s "$work/match_$s.txt" ] && "$HOME/repos/reverseme/tools/.uvenv/bin/python" "$here/../edit_model/mutpairs.py" "$m" "$tree" "$work/match_$s.txt" \
            --per 8 --seed "$s" --jobs 6 --tag "prog_$s" --out "$work/rows/mut_$s.jsonl" 2>> "$work/pairs_$s.log"
        # v2: real-error pairs -- each non-matching function's TRUE source, translated into the tree (srcpairs.py)
        "$HOME/repos/reverseme/tools/.uvenv/bin/python" "$here/../edit_model/srcpairs.py" "$work" "$s" "$tree" "$m" \
            --out "$work/rows/src_$s.jsonl" 2>> "$work/pairs_$s.log"
        # source 3 (CORPUS_PDB=1): the PDB-informed twin. Off by default: on seeds 40-41 the true prototypes and types matched
        # exactly the functions the blind tree already matched (11 of 48 each) -- what the corpus gets wrong is shape, not
        # types -- for a whole second pipeline per program
        if [ "${CORPUS_PDB:-0}" = 1 ]; then
            RM_BIN="$R" bash "$here/pdbtree.sh" "$work" "$s" "$work/p$s" > "$work/pdbtree_$s.log" 2>&1 &&
                python3 "$here/../edit_model/pdbpairs.py" "$work" "$s" "$tree" "$work/p$s" "$m" --out "$work/rows/pdb_$s.jsonl" 2>> "$work/pairs_$s.log"
        fi
    fi
    n=$(wc -l < "$work/rows/prog_$s.jsonl" 2>/dev/null || echo 0)
    ok=$(grep -cE '"verdict": "(exact|exact_reloc|regs_only)"' "$work/rows/prog_$s.jsonl" 2>/dev/null || echo 0)
    printf '%s\t%s\t%s\t%s\n' "$s" "$n" "$ok" "$verdict" >> "$work/summary.tsv"
    echo "seed $s: $ok/$n functions match, run $verdict; pairs: mutation $(wc -l < "$work/rows/mut_$s.jsonl" 2>/dev/null || echo 0), source $(wc -l < "$work/rows/src_$s.jsonl" 2>/dev/null || echo 0), pdb $(wc -l < "$work/rows/pdb_$s.jsonl" 2>/dev/null || echo 0)"
    if [ "$verdict" = same ] && [ "$keep" != --keep ] && [ -n "$work" ] && [ "$tree" = "$work/t$s" ]; then
        rm -rf "$tree" "$work/p$s"
        rm -f "$work/prog_$s.exe" "$work/prog_$s.obj" "$work/prog_$s.pdb" "$work/prog_$s.vc.pdb" "$work/prog_$s.ilk"
    fi
done
