// HelpVerbsCompare.cpp -- help entries (category: compare): compare, builddiff.
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsCompare(std::vector<VerbDoc>& v) {
    v.push_back({"compare", "", "compare",
        "score our decompile against IDA/Ghidra, or check it semantically",
        "reverseme compare <module>+<fn> [<fn>...] [--side-by-side] [--show W] [--no-fetch]\n"
        "reverseme compare <module> --corpus [file] [--no-fetch] [--jobs N] [--worst N]\n"
        "reverseme compare <module> --sample N [--seed S] [--size-range a-b] [--no-fetch]\n"
        "reverseme compare <module> --corpus [file] | <fn>... --semantic [--seeds N] [--jobs N]\n",
        "<module>   the binary (file name)\n"
        "<fn>       functions, in any form `func` takes: RVA (0x678780), VA (0x140678780), a\n"
        "           name (object_create), sub_<VA>, or name+0x10\n"
        "file       a corpus list (`0xRVA  # category` per line); default\n"
        "           tools/corpus/<module stem>.txt next to the tools\n",
        "--ref ida|ghidra|both     reference decompilers to score against (default both)\n"
        "--engine dc|legacy|both|ida|ghidra   our engine to score (default dc); ida/ghidra score\n"
        "                          that tool's own text, for calibration\n"
        "--types                   decompile with the whole-program type DB (see `types`)\n"
        "--side-by-side, --sbs     single function: panes next to each other (--width N, 70)\n"
        "--show ours|ida|ghidra|all   single function: which panes to print (default all)\n"
        "--corpus [file]           score a benchmark list of functions\n"
        "--sample N                score N random functions (--seed S, default 1;\n"
        "                          --size-range a-b bytes)\n"
        "--per-fn                  with --json: per-function scores too\n"
        "--worst N                 corpus: list the N lowest-scoring functions\n"
        "--no-fetch                never run IDA/Ghidra; use cached reference text only\n"
        "--jobs N, -j N            parallel workers (legacy engine, --semantic; Linux only)\n"
        "--arity-check             parameter/return recovery vs the references (development)\n"
        "--semantic                run the machine code (Unicorn) and dc's IR on the same seeded\n"
        "                          inputs and compare what they do (needs libunicorn 2)\n"
        "--seeds N                 seeds per function for --semantic (default 8)\n"
        "--collapse-inlines        dc: lift inlined regions the scan proves collapsible as calls of their\n"
        "                          template (`help inlines`); the gate runs the callee in place\n"
        "--devirt=local|cha        dc: virtual-call resolution level (`help devirt`); at cha a function with a\n"
        "                          closed-world rewrite is uncheckable in --semantic (random memory breaks its premise)\n"
        "--annotate, --verbose     legacy: score the annotated text; --semantic: list every fn\n"
        "--json                    one document: {module, sha16, overall, by_category,\n"
        "                          functions[]}\n",
        "Measures decompiler quality against reference pseudocode. Reference text is looked up\n"
        "in $REVERSEME_REF_DIR, then .reverseme/ref/, then .refcache/ beside .reverseme; on a\n"
        "miss it runs your IDA exporter (ref_ida.sh, needs the .i64 next to the binary) or Ghidra\n"
        "(ref_ghidra.sh) from the tools folder unless --no-fetch is given (these helper scripts are\n"
        "not part of the release; reference files already in the ref folder need none).\n"
        "REVERSEME_TOOLS_DIR overrides where\n"
        "tools/ is. Functions without a reference are skipped.\n"
        "--semantic does not use references: it executes each function both ways and reports ok,\n"
        "MISMATCH (with the first difference) or uncheckable. Exit status: 0, or 7 when any\n"
        "function MISMATCHes; 2 when libunicorn is missing (set REVERSEME_UNICORN). Other errors\n"
        "(module not found, empty corpus) exit 2, a bad command line 1.\n",
        "Single function: one score line per engine x reference, e.g.\n"
        "  // mylib.dll+0x678780  dc vs ida  composite 85.3 | callees R 1.00 P 1.00 | args 0.67 (3)\n"
        "     | str 1.00 | const 1.00 | params DIFF | ret ok | goto 0 (ref 0) | junk 0 | lines x1.00\n"
        "  composite = 0-100 overall; callees R/P = recall/precision of called functions; args =\n"
        "  share of call arguments that agree (count checked); str/const = recall of strings and\n"
        "  constants; params/ret = parameter count and return kind agree (ok/DIFF); goto = gotos\n"
        "  (reference's); junk = leftover artefacts; lines = length ratio.\n"
        "  Then the text panes: `===== ReverseMe (dc) =====`, `===== ida =====`, ... (raw sub_\n"
        "  names: compare does not apply the name store).\n"
        "Corpus: a metric table (one column per engine vs reference), `composite by category`\n"
        "(score and n per category), and with --worst `0xRVA score key category` lines.\n"
        "Progress `[compare] N/M` goes to stderr.\n"
        "--semantic: `0xRVA: MISMATCH (k/n seeds compared, m mismatched)` lines for non-ok\n"
        "functions, then `semantic gate: N function(s)` with ok / MISMATCH / uncheckable counts.\n",
        "reverseme compare mylib.dll+0x1A30 --side-by-side --no-fetch\n"
        "reverseme compare reach_tag_test.exe+0x678780 --no-fetch\n"
        "    (example on a Halo tool build) dc vs ida composite 85.3, dc vs ghidra 81.3, then the\n"
        "    dc, IDA and Ghidra text\n"
        "reverseme compare reach_tag_test.exe object_create --no-fetch\n"
        "    the same function by name\n"
        "reverseme compare reach_tag_test.exe --corpus --no-fetch --worst 3\n"
        "    the 342-function benchmark (~15 s): composite vs IDA 92.4\n"
        "reverseme compare reach_tag_test.exe 0x678780 0x7B6A70 --semantic\n"
        "    semantic gate: 2 ok, 0 MISMATCH\n",
        "func types topic:decompiler howto:decompile-check",
        "all (Windows: --jobs runs serially)"});

    v.push_back({"builddiff", "bdiff", "compare",
        "match functions across two builds; port names to the new one",
        "reverseme builddiff <module> --a <old file> --b <new file> [--changed [--top N]]\n"
        "reverseme builddiff <module> --a <old file> --b <new file> --port\n"
        "reverseme builddiff <module> --a <old file> --b <new file> --json\n",
        "<module>      the module name both builds go by (e.g. mylib.dll)\n"
        "--a <file>    path to the OLD build (the one with names)\n"
        "--b <file>    path to the NEW build\n",
        "--changed     list matched functions whose structure changed, largest first\n"
        "--top N       how many --changed rows (default 40)\n"
        "--port        copy A's annotation records (names, tags, notes) onto their matches in\n"
        "              B's store (by=builddiff). Never overwrites a name B already has (except\n"
        "              earlier builddiff/sig names); skips SUSPECT matches; a `high` record on a\n"
        "              CHANGED function is lowered to `med`\n"
        "--no-names    do not use existing names as match anchors\n"
        "--json        {module, a, b, fnA, fnB, matched, tierN..tierC, changed, suspect, onlyA,\n"
        "              onlyB, matches:[{a,b,tier,changed,suspect,insnsA,insnsB}]}\n",
        "Matches every function of build A to build B from their analysis indexes: by names,\n"
        "then unique strings, then structure, then propagation along the call graph, callee\n"
        "tuples and thunks. Names are keyed by each binary's SHA-256, so a new build starts with\n"
        "none; --port is how names follow you to a new build.\n"
        "A build without an index is indexed first (`// index for <file>: ... -- building`).\n"
        "--a/--b are one-shot paths: neither they nor that indexing step change\n"
        ".reverseme/dllpaths.txt, so <module> keeps meaning the file it meant before.\n"
        "Exit status: 0 ok, 1 bad command line, 2 a build could not be read or indexed.\n",
        "  // builddiff <module>: A=<sha16>... (N fns)  B=<sha16>... (M fns)\n"
        "  // matched K (P% of A): names a, strings b, structure c, propagated d, callee-tuple e,\n"
        "     thunks f; X CHANGED structurally, Y SUSPECT (body size differs >2x)\n"
        "  // only in A (removed or unmatched): N   only in B (added or unmatched): M\n"
        "--changed rows: `<module>+0xA -> +0xB  <name in A>  insns a->b  calls a->b  disps a->b\n"
        "[tier X]` (tier letter = how it was matched: N names, S strings, H structure,\n"
        "P propagated, C callee tuple, T thunk).\n"
        "--port ends with `// ported N record(s) into build <sha16>... (K left alone: B already had\n"
        "a verdict; U had no match)`.\n",
        "reverseme builddiff mylib.dll --a old/mylib.dll --b new/mylib.dll --changed\n"
        "reverseme builddiff mylib.dll --a old/mylib.dll --b new/mylib.dll --port\n"
        "    then `reverseme names mylib.dll stats` on the new build shows by=builddiff names\n"
        "reverseme bdiff reach_tag_test.exe --a bins/reach_tag_test.exe --b bins/reach_tag_test.exe\n"
        "    (example on a Halo tool build compared with itself, run from the repo directory;\n"
        "    bdiff = builddiff) matched\n"
        "    74737 of 102268 functions, 0 CHANGED: the unmatched rest has no unique anchor\n",
        "diffreach names label howto:compare-builds topic:naming",
        "all"});
}

} // namespace rmhelp
